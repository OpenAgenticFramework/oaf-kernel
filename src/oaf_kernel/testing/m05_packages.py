# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""A signing kit for extension-package tests: **test keys only, never a credential.**

Every key here is derived from a public label (``sha256(label)`` as the Ed25519 seed), so anyone
can recompute it: that is the point. Nothing signed with them may ever be trusted outside a test,
and no installation pins ``TEST_ROOT`` unless a test harness does so on purpose.

What it offers: the test root and a second, unpinned root; publisher keys; certificates and
revocation lists signed by a root; package signatures; manifests and trees; and ``pack``, which
writes a ``.oafx`` tar archive deterministically, including the entries a filesystem would make
awkward (symlinks, hardlinks, devices, setuid files, non-NFC names, ``..``), so refusal tests need
no special privileges. ``M05ToolsSuite`` and ``tests/packages`` both use it.
"""

import hashlib
import io
import json
import tarfile
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from oaf_kernel.contracts.m05_tools import PLATFORM_PUBLISHER, ApprovedPublisher, TrustRoot
from oaf_kernel.packages.identity import identity_digest
from oaf_kernel.packages.manifest import MANIFEST_FILE
from oaf_kernel.packages.verify import (
    CERTIFICATE_PAYLOAD_TYPE,
    PACKAGE_PAYLOAD_TYPE,
    REVOCATION_PAYLOAD_TYPE,
    certificate_payload,
    envelope_bytes,
    identity_payload,
    pae,
    revocation_payload,
    root_fingerprint,
)

__all__ = [
    "NOT_AFTER",
    "NOT_BEFORE",
    "OTHER_ROOT",
    "PUBLISHER",
    "TEST_ROOT",
    "Archived",
    "Member",
    "TestKey",
    "certificate",
    "default_trust",
    "pack",
    "revocation_list",
    "sample_manifest",
    "sign_identity",
    "signed_package",
    "tree_members",
    "write_tree",
]

#: A certificate's validity in the kit: wide, so golden files stay valid for a century.
NOT_BEFORE = datetime(2026, 1, 1, tzinfo=UTC)
NOT_AFTER = datetime(2126, 1, 1, tzinfo=UTC)
#: The publisher the kit's sample packages name.
PUBLISHER = "acme"


@dataclass(frozen=True)
class TestKey:
    """An Ed25519 key derived from ``label``: a test key, recomputable by anyone."""

    label: str

    __test__ = False  # not a pytest class

    @property
    def private(self) -> Ed25519PrivateKey:
        seed = hashlib.sha256(f"oaf-test-key:{self.label}".encode()).digest()
        return Ed25519PrivateKey.from_private_bytes(seed)

    @property
    def public(self) -> bytes:
        return self.private.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)

    @property
    def fingerprint(self) -> str:
        return root_fingerprint(self.public)

    def sign(self, message: bytes) -> bytes:
        return self.private.sign(message)


#: The root the fake trusts by default (section 6: "one test root and the platform publisher").
TEST_ROOT = TestKey("root")
#: A root nobody pins.
OTHER_ROOT = TestKey("other-root")


def certificate(
    root: TestKey,
    publisher: str,
    key: TestKey,
    key_id: str,
    *,
    not_before: datetime = NOT_BEFORE,
    not_after: datetime = NOT_AFTER,
    payload_type: str = CERTIFICATE_PAYLOAD_TYPE,
) -> bytes:
    """A publisher key certificate for ``key``, signed by ``root``."""
    payload = certificate_payload(
        publisher=publisher,
        key_id=key_id,
        public_key=key.public,
        not_before=not_before,
        not_after=not_after,
        root_public_key=root.public,
    )
    return envelope_bytes(
        payload_type, payload, [(root.fingerprint, root.sign(pae(payload_type, payload)))]
    )


def revocation_list(root: TestKey, key_ids: Iterable[str], issued_at: datetime = NOT_BEFORE) -> str:
    """A revocation list revoking ``key_ids``, signed by ``root``, as the trust root carries it."""
    payload = revocation_payload(
        root_public_key=root.public, issued_at=issued_at, revoked_key_ids=key_ids
    )
    sig = root.sign(pae(REVOCATION_PAYLOAD_TYPE, payload))
    return envelope_bytes(REVOCATION_PAYLOAD_TYPE, payload, [(root.fingerprint, sig)]).decode()


def sign_identity(
    identity: str,
    name: str,
    version: str,
    key: TestKey,
    key_id: str,
    *,
    payload_type: str = PACKAGE_PAYLOAD_TYPE,
    field: str = "package",
) -> bytes:
    """A detached signature (a DSSE envelope) over ``{identity, package, version}``."""
    payload = identity_payload(identity, name, version, field=field)
    return envelope_bytes(payload_type, payload, [(key_id, key.sign(pae(payload_type, payload)))])


def default_trust(*, revocation_lists: Mapping[str, str] | None = None) -> TrustRoot:
    """``TEST_ROOT`` pinned, with ``PUBLISHER`` and the platform publisher approved for it;
    ``revocation_lists`` maps a pinned root's fingerprint to its list."""
    fp = TEST_ROOT.fingerprint
    return TrustRoot(
        pinned_roots=frozenset({fp}),
        approved_publishers=frozenset(
            {
                ApprovedPublisher(publisher=PUBLISHER, root_fingerprint=fp),
                ApprovedPublisher(publisher=PLATFORM_PUBLISHER, root_fingerprint=fp),
            }
        ),
        revocation_lists=dict(revocation_lists or {}),
    )


def sample_manifest(
    name: str = f"{PUBLISHER}/echo",
    version: str = "1.0.0",
    *,
    tools: Iterable[Mapping[str, Any]] | None = None,
) -> dict[str, Any]:
    """A valid schema-version-1 manifest; one ``read`` tool unless ``tools`` says otherwise."""
    listed = (
        list(tools)
        if tools is not None
        else [
            {
                "name": "acme.echo",
                "description": "Echoes its input.",
                "schema_version": 1,
                "input_schema": {"type": "object", "properties": {"text": {"type": "string"}}},
                "output_schema": {"type": "object", "properties": {"text": {"type": "string"}}},
                "effect": "read",
            }
        ]
    )
    return {
        "name": name,
        "version": version,
        "manifest_schema_version": 1,
        "min_platform_version": "0.1.0",
        "runtime": "python",
        "architectures": ["x86_64"],
        "python": "cp312",
        "abi": "manylinux_2_28_x86_64",
        "tools": [dict(t) for t in listed],
    }


def _sample_files(
    manifest: Mapping[str, Any], extra: Mapping[str, bytes] | None
) -> dict[str, bytes]:
    files = {
        MANIFEST_FILE: json.dumps(manifest, indent=2, sort_keys=True).encode() + b"\n",
        "wheels/acme_echo-1.0.0-py3-none-any.whl": b"PK\x03\x04 a planted wheel, never run\n",
        "bin/start": b"#!/bin/sh\nexit 0\n",
    }
    files.update(extra or {})
    return files


def write_tree(
    root: Path, manifest: Mapping[str, Any], extra: Mapping[str, bytes] | None = None
) -> Path:
    """A package tree under ``root`` (created): the manifest, a planted wheel and an
    executable ``bin/start``."""
    root.mkdir(parents=True)
    for path, data in _sample_files(manifest, extra).items():
        target = root.joinpath(*path.split("/"))
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(data)
        target.chmod(0o755 if path.startswith("bin/") else 0o644)
    return root


@dataclass(frozen=True)
class Member:
    """One archive entry. ``kind`` is ``file``, ``dir``, ``symlink``, ``hardlink``, ``chr``,
    ``blk`` or ``fifo``; ``link`` is a link's target."""

    name: str
    data: bytes = b""
    mode: int = 0o644
    kind: str = "file"
    link: str = ""


_TYPES = {
    "file": tarfile.REGTYPE,
    "dir": tarfile.DIRTYPE,
    "symlink": tarfile.SYMTYPE,
    "hardlink": tarfile.LNKTYPE,
    "chr": tarfile.CHRTYPE,
    "blk": tarfile.BLKTYPE,
    "fifo": tarfile.FIFOTYPE,
}


def pack(archive: Path, members: Iterable[Member]) -> Path:
    """Write ``members``, in the order given, as a deterministic tar archive (fixed times and
    owners), whatever the members are."""
    with tarfile.open(archive, mode="w", format=tarfile.PAX_FORMAT) as tar:
        for member in members:
            info = tarfile.TarInfo(member.name)
            info.type = _TYPES[member.kind]
            info.mode = member.mode
            info.mtime = 0
            info.uid = info.gid = 0
            info.uname = info.gname = ""
            info.linkname = member.link
            if member.kind == "file":
                info.size = len(member.data)
                tar.addfile(info, io.BytesIO(member.data))
            else:
                tar.addfile(info)
    return archive


def tree_members(
    manifest: Mapping[str, Any], extra: Mapping[str, bytes] | None = None
) -> list[Member]:
    """The archive members of ``write_tree``'s tree, sorted by path."""
    return [
        Member(path, data, 0o755 if path.startswith("bin/") else 0o644)
        for path, data in sorted(_sample_files(manifest, extra).items())
    ]


@dataclass(frozen=True)
class Archived:
    """A packed, signed package: the archive, its identity, and its signature and certificate."""

    archive: Path
    identity: str
    signature: bytes
    certificate: bytes


def signed_package(
    workdir: Path,
    manifest: Mapping[str, Any] | None = None,
    *,
    extra: Mapping[str, bytes] | None = None,
    key: TestKey | None = None,
    key_id: str = "acme-1",
    root: TestKey = TEST_ROOT,
    publisher: str = PUBLISHER,
) -> Archived:
    """A package archive under ``workdir`` signed by ``key`` (a fresh publisher key per
    ``key_id`` by default) with a certificate from ``root``."""
    manifest = dict(manifest or sample_manifest())
    signer = key or TestKey(f"publisher:{publisher}:{key_id}")
    stem = f"{manifest['name'].replace('/', '-')}-{manifest['version']}-{key_id}"
    workdir.mkdir(parents=True, exist_ok=True)
    tree = write_tree(workdir / f"{stem}.tree", manifest, extra)
    identity = identity_digest(tree)
    archive = pack(workdir / f"{stem}.oafx", tree_members(manifest, extra))
    return Archived(
        archive=archive,
        identity=identity,
        signature=sign_identity(identity, manifest["name"], manifest["version"], signer, key_id),
        certificate=certificate(root, publisher, signer, key_id),
    )
