# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""The one verifier (ADR 0018 *Checks*; ADR 0002 rules 1, 4 and 5).

Shared by extension packages (here, phase 3) and bundles (phase 5, with its own ``payloadType``
through ``verify_signed_identity``). The trust root is **passed in by the caller** and never read
from what is being verified. Verification is pure computation over the bytes given: it reads no
file but the tree, and **fetches nothing** -- no certificate, revocation list or key is looked up
anywhere, so a reference inside a signature or certificate cannot make it reach out.

**Signatures.** Ed25519 in a DSSE envelope (``{"payloadType", "payload", "signatures":
[{"keyid", "sig"}]}``, standard base64, signed over DSSE's ``PAE``). A package signature's
``payloadType`` is pinned to ``PACKAGE_PAYLOAD_TYPE`` and its payload is exactly ``{"identity",
"package", "version"}``; a bundle's type, or any other, is refused.

**The chain** (worker ruling: ADR 0018 lists a publisher key certificate's fields, "publisher id,
keyId, public key, validity", signed by the installation root, and names no encoding). A
certificate is itself a DSSE envelope of ``CERTIFICATE_PAYLOAD_TYPE`` whose payload is exactly
``{"publisher", "key_id", "public_key", "not_before", "not_after", "root_public_key"}``, signed by
the root, with the signature's ``keyid`` the root's fingerprint. The root's public key travels in
the certificate, and is trusted only because its fingerprint (``root_fingerprint``) is pinned:
pinning a fingerprint obtained out of band is what ADR 0018 asks of an operator. A revocation list
is a DSSE envelope of ``REVOCATION_PAYLOAD_TYPE``, payload exactly ``{"root_public_key",
"issued_at", "revoked_key_ids"}``, signed the same way, and handed in filed under its root.

**What refuses, and with which code.** Every check fails closed:

- ``package.signature_invalid``: no signature; an envelope that does not parse; a ``payloadType``
  other than the pinned one; a signature that does not verify under the certified key; a payload
  that does not parse; a payload whose ``package`` or ``version`` is not the manifest's.
- ``package.untrusted_publisher``: no certificate for the signature's key id; a certificate that
  does not parse, is not of the certificate type, whose root is not pinned, whose root signature
  does not verify, that is not valid now, whose key is on its root's revocation list, or whose
  publisher is not approved for that root; a certificate whose publisher is not the manifest
  name's ``publisher/`` prefix; and every certificate of a root whose revocation list in the trust
  root fails to parse or verify against that root (what it revoked cannot be known, so none of its
  keys is trusted). Lists are filed per root by the caller, never matched by what they claim.
- ``package.digest_mismatch``: a payload whose ``identity`` is not the tree's identity digest.

A package is accepted only when **every** signature supplied, and every entry in each envelope,
passes every check (review round 2). ADR 0002 lets a package carry more than one valid signature,
after a key rotation; a signature that does not verify is never set aside for another that does.
The refusal raised is the first one met, in the order the signatures were given.
"""

import base64
import binascii
import hashlib
import json
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from oaf_kernel.contracts.m05_tools import ApprovedPublisher, TrustRoot
from oaf_kernel.errors import ApiError
from oaf_kernel.packages.identity import identity_digest
from oaf_kernel.packages.manifest import ExtensionManifest, load_manifest
from oaf_kernel.time import isoformat_z, utcnow

__all__ = [
    "BUNDLE_PAYLOAD_TYPE",
    "CERTIFICATE_PAYLOAD_TYPE",
    "ENVELOPE_MAX_BYTES",
    "PACKAGE_PAYLOAD_TYPE",
    "REVOCATION_PAYLOAD_TYPE",
    "Certificate",
    "Envelope",
    "VerifiedPackage",
    "VerifiedSignature",
    "certificate_payload",
    "envelope_bytes",
    "identity_payload",
    "pae",
    "parse_envelope",
    "revocation_payload",
    "revoked_key_ids",
    "root_fingerprint",
    "verify_certificate",
    "verify_package",
    "verify_signed_identity",
]

PACKAGE_PAYLOAD_TYPE = "application/vnd.openagenticframework.extension-identity.v1+json"
#: ADR 0018's bundle type: refused for a package, and the type phase 5's bundle side pins.
BUNDLE_PAYLOAD_TYPE = "application/vnd.openagenticframework.bundle-identity.v1+json"
CERTIFICATE_PAYLOAD_TYPE = "application/vnd.openagenticframework.publisher-key-certificate.v1+json"
REVOCATION_PAYLOAD_TYPE = "application/vnd.openagenticframework.revocation-list.v1+json"
#: No envelope (signature, certificate or revocation list) is read past this size.
ENVELOPE_MAX_BYTES = 1 << 20

_SIGNATURE_INVALID = "package.signature_invalid"
_UNTRUSTED = "package.untrusted_publisher"
_DIGEST_MISMATCH = "package.digest_mismatch"
_STATUS = {_SIGNATURE_INVALID: 400, _UNTRUSTED: 403, _DIGEST_MISMATCH: 400}


def _error(code: str) -> ApiError:
    return ApiError(code, status=_STATUS[code])


class _Refused(Exception):
    """Internal: one candidate signature failed with ``code``."""

    def __init__(self, code: str) -> None:
        super().__init__(code)
        self.code = code


# ---------------------------------------------------------------- the envelope


def pae(payload_type: str, payload: bytes) -> bytes:
    """DSSE v1's pre-authentication encoding: what is actually signed."""
    kind = payload_type.encode("utf-8")
    return b"DSSEv1 %d %b %d %b" % (len(kind), kind, len(payload), payload)


@dataclass(frozen=True)
class Envelope:
    payload_type: str
    payload: bytes
    signatures: tuple[tuple[str, bytes], ...]


def _no_repeated_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("a repeated key")
        result[key] = value
    return result


def _no_constant(name: str) -> Any:
    raise ValueError("NaN and Infinity are not JSON")


def _strict_json(raw: bytes) -> Any:
    if len(raw) > ENVELOPE_MAX_BYTES:
        raise ValueError("too large")
    return json.loads(
        raw.decode("utf-8"), object_pairs_hook=_no_repeated_keys, parse_constant=_no_constant
    )


def _b64(text: object) -> bytes:
    if not isinstance(text, str):
        raise ValueError("not base64 text")
    return base64.b64decode(text.encode("ascii"), validate=True)


def parse_envelope(raw: bytes) -> Envelope:
    """A DSSE envelope, strictly: exactly its three fields, standard base64, at least one
    signature, each exactly ``keyid`` and ``sig``. ``ValueError`` otherwise."""
    try:
        data = _strict_json(raw)
        if not isinstance(data, dict) or set(data) != {"payloadType", "payload", "signatures"}:
            raise ValueError("not a DSSE envelope")
        payload_type, entries = data["payloadType"], data["signatures"]
        if not isinstance(payload_type, str) or not isinstance(entries, list) or not entries:
            raise ValueError("not a DSSE envelope")
        signatures: list[tuple[str, bytes]] = []
        for entry in entries:
            if not isinstance(entry, dict) or set(entry) != {"keyid", "sig"}:
                raise ValueError("not a DSSE signature")
            if not isinstance(entry["keyid"], str):
                raise ValueError("not a DSSE signature")
            signatures.append((entry["keyid"], _b64(entry["sig"])))
        return Envelope(payload_type, _b64(data["payload"]), tuple(signatures))
    except (UnicodeError, binascii.Error, ValueError) as exc:
        raise ValueError("not a DSSE envelope") from exc


def envelope_bytes(
    payload_type: str, payload: bytes, signatures: Iterable[tuple[str, bytes]]
) -> bytes:
    """The DSSE envelope for ``payload`` with ``(keyid, signature over pae(...))`` entries. The
    signer is the caller's (M3's ``sign``, a release key, a test key): this module never holds a
    private key."""
    data = {
        "payloadType": payload_type,
        "payload": base64.b64encode(payload).decode("ascii"),
        "signatures": [
            {"keyid": keyid, "sig": base64.b64encode(sig).decode("ascii")}
            for keyid, sig in signatures
        ],
    }
    return json.dumps(data, separators=(",", ":"), sort_keys=True).encode("utf-8")


def _canonical(payload: Mapping[str, Any]) -> bytes:
    return json.dumps(payload, separators=(",", ":"), sort_keys=True, ensure_ascii=False).encode(
        "utf-8"
    )


def identity_payload(identity: str, name: str, version: str, *, field: str = "package") -> bytes:
    """``{"identity", "package", "version"}`` (``field="bundle"`` for a bundle), canonical JSON."""
    return _canonical({"identity": identity, field: name, "version": version})


def root_fingerprint(public_key: bytes) -> str:
    """ADR 0018's key encoding of a root: ``sha256:`` + the hex SHA-256 of the raw public key."""
    if len(public_key) != 32:
        raise ValueError("an Ed25519 public key is 32 bytes")
    return "sha256:" + hashlib.sha256(public_key).hexdigest()


def certificate_payload(
    *,
    publisher: str,
    key_id: str,
    public_key: bytes,
    not_before: datetime,
    not_after: datetime,
    root_public_key: bytes,
) -> bytes:
    """A publisher key certificate's payload, for the root to sign."""
    return _canonical(
        {
            "publisher": publisher,
            "key_id": key_id,
            "public_key": base64.b64encode(public_key).decode("ascii"),
            "not_before": isoformat_z(not_before),
            "not_after": isoformat_z(not_after),
            "root_public_key": base64.b64encode(root_public_key).decode("ascii"),
        }
    )


def revocation_payload(
    *, root_public_key: bytes, issued_at: datetime, revoked_key_ids: Iterable[str]
) -> bytes:
    """A revocation list's payload, for the root to sign (``REVOCATION_PAYLOAD_TYPE``)."""
    return _canonical(
        {
            "root_public_key": base64.b64encode(root_public_key).decode("ascii"),
            "issued_at": isoformat_z(issued_at),
            "revoked_key_ids": sorted(set(revoked_key_ids)),
        }
    )


def _verifies(public_key: bytes, signature: bytes, message: bytes) -> bool:
    try:
        Ed25519PublicKey.from_public_bytes(public_key).verify(signature, message)
    except (InvalidSignature, ValueError):
        return False
    return True


def _object(payload: bytes, keys: set[str]) -> dict[str, Any]:
    data = _strict_json(payload)
    if not isinstance(data, dict) or set(data) != keys:
        raise ValueError("unexpected payload fields")
    return data


def _instant(text: object) -> datetime:
    if not isinstance(text, str) or not text.endswith("Z"):
        raise ValueError("a time is ISO-8601 UTC with Z")
    value = datetime.fromisoformat(text[:-1] + "+00:00")
    return value.astimezone(UTC)


def _root_signed(
    raw: bytes, payload_type: str, pinned: frozenset[str]
) -> tuple[dict[str, Any], str]:
    """A root-signed envelope's payload object and the root's fingerprint, if the root is
    pinned and one of the envelope's signatures by it verifies. ``ValueError`` otherwise."""
    envelope = parse_envelope(raw)
    if envelope.payload_type != payload_type:
        raise ValueError("another payload type")
    keys = (
        {"publisher", "key_id", "public_key", "not_before", "not_after", "root_public_key"}
        if payload_type == CERTIFICATE_PAYLOAD_TYPE
        else {"root_public_key", "issued_at", "revoked_key_ids"}
    )
    data = _object(envelope.payload, keys)
    root_key = _b64(data["root_public_key"])
    fingerprint = root_fingerprint(root_key)
    if fingerprint not in pinned:
        raise ValueError("the root is not pinned")
    message = pae(envelope.payload_type, envelope.payload)
    if not any(
        k == fingerprint and _verifies(root_key, s, message) for k, s in envelope.signatures
    ):
        raise ValueError("no root signature verifies")
    return data, fingerprint


# ---------------------------------------------------------------- the trust root


def revoked_key_ids(trust: TrustRoot) -> tuple[dict[str, frozenset[str]], frozenset[str]]:
    """Per pinned root fingerprint, the key ids its revocation list revokes; and the roots whose
    list does not verify, none of whose keys is then trusted.

    Each list is checked against the root it is **filed under** (where the caller obtained it),
    never against a root the list names: a list that does not parse, is of another type, is not
    signed by that root's key, or carries a malformed payload puts that root in the broken set.
    Nothing is skipped."""
    revoked: dict[str, frozenset[str]] = {}
    broken: set[str] = set()
    for fingerprint, text in trust.revocation_lists.items():
        try:
            # Only the root it is filed under may have signed it: that root alone is passed.
            data, _ = _root_signed(
                text.encode("utf-8"), REVOCATION_PAYLOAD_TYPE, frozenset({fingerprint})
            )
            _instant(data["issued_at"])
            ids = data["revoked_key_ids"]
            if not isinstance(ids, list) or not all(isinstance(i, str) for i in ids):
                raise ValueError("revoked key ids are strings")
        except (ValueError, KeyError, TypeError, UnicodeError, binascii.Error):
            broken.add(fingerprint)
            continue
        revoked[fingerprint] = frozenset(ids)
    return revoked, frozenset(broken)


@dataclass(frozen=True)
class Certificate:
    """A publisher key certificate that chains to a pinned root, is valid now and unrevoked, and
    whose publisher is approved for that root."""

    publisher: str
    key_id: str
    public_key: bytes
    root_fingerprint: str
    not_before: datetime
    not_after: datetime


def verify_certificate(raw: bytes, trust: TrustRoot, *, now: datetime | None = None) -> Certificate:
    """``raw`` as a ``Certificate``, or ``ApiError("package.untrusted_publisher")``."""
    revoked, broken = revoked_key_ids(trust)
    try:
        return _certificate(raw, trust, revoked, broken, now or utcnow())
    except _Refused as refused:
        raise _error(refused.code) from None


def _certificate(
    raw: bytes,
    trust: TrustRoot,
    revoked: Mapping[str, frozenset[str]],
    broken: frozenset[str],
    now: datetime,
) -> Certificate:
    try:
        data, fingerprint = _root_signed(raw, CERTIFICATE_PAYLOAD_TYPE, trust.pinned_roots)
        publisher, key_id = data["publisher"], data["key_id"]
        if not isinstance(publisher, str) or not isinstance(key_id, str) or not key_id:
            raise ValueError("publisher and key id are text")
        public_key = _b64(data["public_key"])
        if len(public_key) != 32:
            raise ValueError("an Ed25519 public key is 32 bytes")
        not_before, not_after = _instant(data["not_before"]), _instant(data["not_after"])
    except (ValueError, KeyError, TypeError, binascii.Error):
        raise _Refused(_UNTRUSTED) from None
    if not (not_before <= now < not_after):
        raise _Refused(_UNTRUSTED)
    if fingerprint in broken or key_id in revoked.get(fingerprint, frozenset()):
        raise _Refused(_UNTRUSTED)
    approval = (
        ApprovedPublisher(publisher=publisher, root_fingerprint=fingerprint)
        if _slug(publisher)
        else None
    )
    if approval is None or approval not in trust.approved_publishers:
        raise _Refused(_UNTRUSTED)
    return Certificate(publisher, key_id, public_key, fingerprint, not_before, not_after)


def _slug(publisher: str) -> bool:
    try:
        ApprovedPublisher(publisher=publisher, root_fingerprint="sha256:" + "0" * 64)
    except ValueError:
        return False
    return True


# ---------------------------------------------------------------- the one verifier


@dataclass(frozen=True)
class VerifiedSignature:
    """Who vouched for an identity: the certified key, its publisher and its root."""

    identity: str
    publisher: str
    key_id: str
    root_fingerprint: str


@dataclass(frozen=True)
class VerifiedPackage:
    """A package tree that passed the one verifier: its identity, manifest and signer."""

    identity: str
    manifest: ExtensionManifest
    signer: VerifiedSignature


def verify_signed_identity(
    *,
    payload_type: str,
    subject_field: str,
    identity: str,
    name: str,
    version: str,
    signatures: list[bytes],
    certs: list[bytes],
    trust: TrustRoot,
    now: datetime | None = None,
) -> VerifiedSignature:
    """The shared core: some signature of ``payload_type`` over ``{identity, <subject_field>,
    version}`` equal to these, by a key whose certificate chains to ``trust`` for the publisher
    that prefixes ``name``. Raises the codes the module docstring lists."""
    at = now or utcnow()
    revoked, broken = revoked_key_ids(trust)
    publisher = name.split("/", 1)[0]
    if not signatures:
        raise _error(_SIGNATURE_INVALID)
    verified: list[VerifiedSignature] = []
    for raw in signatures:
        try:
            verified.append(
                _one_envelope(
                    raw,
                    payload_type=payload_type,
                    subject_field=subject_field,
                    identity=identity,
                    name=name,
                    version=version,
                    publisher=publisher,
                    certs=certs,
                    trust=trust,
                    revoked=revoked,
                    broken=broken,
                    now=at,
                )
            )
        except _Refused as refused:
            raise _error(refused.code) from None
    return verified[0]


def _one_envelope(
    raw: bytes,
    *,
    payload_type: str,
    subject_field: str,
    identity: str,
    name: str,
    version: str,
    publisher: str,
    certs: list[bytes],
    trust: TrustRoot,
    revoked: Mapping[str, frozenset[str]],
    broken: frozenset[str],
    now: datetime,
) -> VerifiedSignature:
    try:
        envelope = parse_envelope(raw)
    except ValueError:
        raise _Refused(_SIGNATURE_INVALID) from None
    if envelope.payload_type != payload_type:  # the pin: another purpose's signature is refused
        raise _Refused(_SIGNATURE_INVALID)
    message = pae(envelope.payload_type, envelope.payload)
    verified: list[VerifiedSignature] = []
    for keyid, signature in envelope.signatures:
        verified.append(
            _one_signature(
                keyid,
                signature,
                message,
                envelope.payload,
                subject_field=subject_field,
                identity=identity,
                name=name,
                version=version,
                publisher=publisher,
                certs=certs,
                trust=trust,
                revoked=revoked,
                broken=broken,
                now=now,
            )
        )
    return verified[0]


def _one_signature(
    keyid: str,
    signature: bytes,
    message: bytes,
    payload: bytes,
    *,
    subject_field: str,
    identity: str,
    name: str,
    version: str,
    publisher: str,
    certs: list[bytes],
    trust: TrustRoot,
    revoked: Mapping[str, frozenset[str]],
    broken: frozenset[str],
    now: datetime,
) -> VerifiedSignature:
    # 1. A certificate for this key id that chains, is valid, unrevoked and approved.
    certified: Certificate | None = None
    for raw in certs:
        try:
            candidate = _certificate(raw, trust, revoked, broken, now)
        except _Refused:
            continue
        if candidate.key_id == keyid:
            certified = candidate
            break
    if certified is None:
        raise _Refused(_UNTRUSTED)
    # 2. The signature verifies under the certified key.
    if not _verifies(certified.public_key, signature, message):
        raise _Refused(_SIGNATURE_INVALID)
    # 3. The payload says what this package is, and which version.
    try:
        data = _object(payload, {"identity", subject_field, "version"})
    except (ValueError, UnicodeError):
        raise _Refused(_SIGNATURE_INVALID) from None
    if data[subject_field] != name or data["version"] != version:
        raise _Refused(_SIGNATURE_INVALID)
    # 4. The certified publisher is the one the package names.
    if certified.publisher != publisher:
        raise _Refused(_UNTRUSTED)
    # 5. The signed identity is this tree's.
    if data["identity"] != identity:
        raise _Refused(_DIGEST_MISMATCH)
    return VerifiedSignature(
        identity, certified.publisher, certified.key_id, certified.root_fingerprint
    )


def verify_package(
    tree: Path,
    signatures: list[bytes],
    certs: list[bytes],
    trust: TrustRoot,
    *,
    now: datetime | None = None,
) -> VerifiedPackage:
    """The one verifier for an extension package tree (already extracted with
    ``safe_extract``): recompute the identity digest (``package.entry_refused``), read the
    manifest (``package.manifest_invalid``), then verify a signature over that identity against
    ``trust`` (the module docstring's codes). Nothing in the package is executed."""
    identity = identity_digest(tree)
    manifest = load_manifest(tree)
    signer = verify_signed_identity(
        payload_type=PACKAGE_PAYLOAD_TYPE,
        subject_field="package",
        identity=identity,
        name=manifest.name,
        version=manifest.version,
        signatures=signatures,
        certs=certs,
        trust=trust,
        now=now,
    )
    return VerifiedPackage(identity=identity, manifest=manifest, signer=signer)
