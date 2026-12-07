# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""Writes the golden packages in this directory. Deterministic: every key is a test key derived
from a public label, every archive has fixed times and owners, so running it again reproduces the
same bytes (``test_golden_files_are_reproducible`` holds that).

    uv run python tests/packages/golden/make_golden.py

Files:
- ``sample.oafx``, ``sample.sig``, ``sample.cert``: a package of publisher ``acme`` signed by key
  ``acme-1``, whose certificate the test root signed.
- ``tampered.oafx``: the same package with one payload byte changed (``sample.sig`` no longer
  matches it).
- ``bundle-type.sig``: a valid signature by the same key over the same payload, made with the
  bundle ``payloadType``.
- ``symlink.oafx``, ``hardlink.oafx``, ``dotdot.oafx``, ``absolute.oafx``, ``setuid.oafx``,
  ``non_nfc.oafx``, ``device.oafx``, ``fifo.oafx``, ``duplicate.oafx``: the sample plus one entry
  that safe extraction refuses.
"""

import sys
import tempfile
from pathlib import Path

from oaf_kernel.packages.identity import identity_digest
from oaf_kernel.packages.verify import BUNDLE_PAYLOAD_TYPE
from oaf_kernel.testing.m05_packages import (
    PUBLISHER,
    TEST_ROOT,
    Member,
    TestKey,
    certificate,
    pack,
    sample_manifest,
    sign_identity,
    tree_members,
    write_tree,
)

KEY = TestKey(f"publisher:{PUBLISHER}:acme-1")
KEY_ID = "acme-1"
_STEM = "wheels/acme_echo-1.0.0-py3-none-any.whl"

BAD_ENTRIES: dict[str, Member] = {
    "symlink": Member("payload/link", kind="symlink", link="../../etc/passwd"),
    "hardlink": Member("payload/hard", kind="hardlink", link="bin/start"),
    "dotdot": Member("payload/../../escape.txt", b"out"),
    "absolute": Member("/tmp/oaf-absolute.txt", b"out"),
    "setuid": Member("payload/suid", b"#!/bin/sh\n", mode=0o4755),
    "non_nfc": Member("payload/café.txt", b"decomposed"),
    "device": Member("payload/null", kind="chr"),
    "fifo": Member("payload/pipe", kind="fifo"),
    "duplicate": Member("bin/start", b"#!/bin/sh\nexit 1\n", mode=0o755),
}


def write_all(out: Path) -> None:
    manifest = sample_manifest()
    members = tree_members(manifest)
    with tempfile.TemporaryDirectory() as scratch:
        identity = identity_digest(write_tree(Path(scratch) / "tree", manifest))
    pack(out / "sample.oafx", members)
    name, version = manifest["name"], manifest["version"]
    (out / "sample.sig").write_bytes(sign_identity(identity, name, version, KEY, KEY_ID))
    (out / "sample.cert").write_bytes(certificate(TEST_ROOT, PUBLISHER, KEY, KEY_ID))
    (out / "bundle-type.sig").write_bytes(
        sign_identity(identity, name, version, KEY, KEY_ID, payload_type=BUNDLE_PAYLOAD_TYPE)
    )
    tampered = [
        Member(m.name, m.data.replace(b"never run", b"never ran"), m.mode) if m.name == _STEM else m
        for m in members
    ]
    pack(out / "tampered.oafx", tampered)
    for bad, member in BAD_ENTRIES.items():
        pack(out / f"{bad}.oafx", [*members, member])


if __name__ == "__main__":
    write_all(Path(sys.argv[1]) if len(sys.argv) > 1 else Path(__file__).parent)
