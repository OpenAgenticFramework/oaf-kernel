# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""The one verifier (ADR 0018 *Checks*): every refusal path, each against the golden sample whose
control case verifies, so each refusal is the planted fault's and nothing else's.

Every key is a test key from ``oaf_kernel.testing.m05_packages``; none is a credential.
"""

import base64
import json
import socket
from datetime import UTC, datetime
from pathlib import Path

import pytest

from oaf_kernel.contracts.m05_tools import ApprovedPublisher, TrustRoot
from oaf_kernel.errors import ApiError
from oaf_kernel.packages.extract import safe_extract
from oaf_kernel.packages.verify import (
    BUNDLE_PAYLOAD_TYPE,
    PACKAGE_PAYLOAD_TYPE,
    REVOCATION_PAYLOAD_TYPE,
    envelope_bytes,
    pae,
    parse_envelope,
    revocation_payload,
    verify_certificate,
    verify_package,
)
from oaf_kernel.testing.m05_packages import (
    NOT_BEFORE,
    OTHER_ROOT,
    PUBLISHER,
    TEST_ROOT,
    TestKey,
    certificate,
    default_trust,
    revocation_list,
    sign_identity,
)

from .golden.make_golden import KEY, KEY_ID, write_all

NAME, VERSION = "acme/echo", "1.0.0"


@pytest.fixture
def sample(golden: Path, tmp_path: Path) -> Path:
    return safe_extract(golden / "sample.oafx", tmp_path / "sample")


@pytest.fixture
def sig(golden: Path) -> bytes:
    return (golden / "sample.sig").read_bytes()


@pytest.fixture
def cert(golden: Path) -> bytes:
    return (golden / "sample.cert").read_bytes()


def _refused(code: str, tree: Path, sigs: list[bytes], certs: list[bytes], trust=None, **kw):
    with pytest.raises(ApiError) as raised:
        verify_package(tree, sigs, certs, trust or default_trust(), **kw)
    assert raised.value.code == code
    return raised.value


def _identity(tree: Path) -> str:
    from oaf_kernel.packages.identity import identity_digest

    return identity_digest(tree)


def test_golden_files_are_reproducible(golden: Path, tmp_path: Path):
    write_all(tmp_path)
    for path in golden.iterdir():
        if path.suffix in (".oafx", ".sig", ".cert"):
            assert (tmp_path / path.name).read_bytes() == path.read_bytes(), path.name


def test_the_signed_sample_verifies(sample: Path, sig: bytes, cert: bytes):
    verified = verify_package(sample, [sig], [cert], default_trust())
    assert verified.identity == _identity(sample)
    assert (verified.manifest.name, verified.manifest.version) == (NAME, VERSION)
    assert (verified.signer.publisher, verified.signer.key_id) == (PUBLISHER, KEY_ID)
    assert verified.signer.root_fingerprint == TEST_ROOT.fingerprint


def test_tampered_package_is_a_digest_mismatch(golden: Path, tmp_path: Path, sig, cert):
    tree = safe_extract(golden / "tampered.oafx", tmp_path / "t")
    error = _refused("package.digest_mismatch", tree, [sig], [cert])
    assert error.status == 400


def test_bundle_payload_type_refused_for_package(golden: Path, sample: Path, cert: bytes):
    bundle_sig = (golden / "bundle-type.sig").read_bytes()
    assert parse_envelope(bundle_sig).payload_type == BUNDLE_PAYLOAD_TYPE
    _refused("package.signature_invalid", sample, [bundle_sig], [cert])


def test_any_other_payload_type_is_refused(sample: Path, cert: bytes):
    other = sign_identity(_identity(sample), NAME, VERSION, KEY, KEY_ID, payload_type="text/plain")
    _refused("package.signature_invalid", sample, [other], [cert])


def test_a_flipped_signature_byte_is_refused(sample: Path, sig: bytes, cert: bytes):
    data = json.loads(sig)
    raw = bytearray(parse_envelope(sig).signatures[0][1])
    raw[0] ^= 1
    data["signatures"][0]["sig"] = base64.b64encode(bytes(raw)).decode()
    _refused("package.signature_invalid", sample, [json.dumps(data).encode()], [cert])


def test_a_signature_by_another_key_under_the_certified_key_id_is_refused(sample: Path, cert):
    forged = sign_identity(_identity(sample), NAME, VERSION, TestKey("intruder"), KEY_ID)
    _refused("package.signature_invalid", sample, [forged], [cert])


def test_no_signature_or_a_malformed_one_is_refused(sample: Path, cert: bytes):
    _refused("package.signature_invalid", sample, [], [cert])
    for junk in (b"", b"{}", b"not json", b'{"payloadType":"x","payload":"!","signatures":[]}'):
        _refused("package.signature_invalid", sample, [junk], [cert])


@pytest.mark.parametrize(("name", "version"), [("acme/other", VERSION), (NAME, "1.0.1")])
def test_a_payload_for_another_package_or_version_is_refused(sample: Path, cert, name, version):
    other = sign_identity(_identity(sample), name, version, KEY, KEY_ID)
    _refused("package.signature_invalid", sample, [other], [cert])


def test_a_payload_with_an_extra_field_is_refused(sample: Path, cert: bytes):
    payload = json.dumps(
        {"identity": _identity(sample), "package": NAME, "version": VERSION, "extra": 1}
    ).encode()
    envelope = envelope_bytes(
        PACKAGE_PAYLOAD_TYPE, payload, [(KEY_ID, KEY.sign(pae(PACKAGE_PAYLOAD_TYPE, payload)))]
    )
    _refused("package.signature_invalid", sample, [envelope], [cert])


def test_a_key_that_does_not_chain_to_a_pinned_root_is_refused(sample: Path, sig: bytes):
    foreign = certificate(OTHER_ROOT, PUBLISHER, KEY, KEY_ID)
    _refused("package.untrusted_publisher", sample, [sig], [foreign])
    _refused("package.untrusted_publisher", sample, [sig], [])


def test_a_certificate_whose_root_signature_is_forged_is_refused(sample: Path, sig: bytes, cert):
    # The payload names the pinned root's key, but the other root signed it.
    real = parse_envelope(cert)
    forged = envelope_bytes(
        real.payload_type,
        real.payload,
        [(TEST_ROOT.fingerprint, OTHER_ROOT.sign(pae(real.payload_type, real.payload)))],
    )
    _refused("package.untrusted_publisher", sample, [sig], [forged])


def test_a_certificate_of_another_payload_type_is_refused(sample: Path, sig: bytes):
    wrong = certificate(TEST_ROOT, PUBLISHER, KEY, KEY_ID, payload_type=PACKAGE_PAYLOAD_TYPE)
    _refused("package.untrusted_publisher", sample, [sig], [wrong])


def test_a_chained_key_whose_publisher_is_not_approved_is_refused(sample: Path, sig, cert):
    unapproved = TrustRoot(pinned_roots=frozenset({TEST_ROOT.fingerprint}))
    _refused("package.untrusted_publisher", sample, [sig], [cert], unapproved)
    # Approval binds a root: approved for another root is not approved for this one.
    elsewhere = TrustRoot(
        pinned_roots=frozenset({TEST_ROOT.fingerprint}),
        approved_publishers=frozenset(
            {ApprovedPublisher(publisher=PUBLISHER, root_fingerprint=OTHER_ROOT.fingerprint)}
        ),
    )
    _refused("package.untrusted_publisher", sample, [sig], [cert], elsewhere)


def test_a_certificate_for_another_publisher_cannot_vouch_for_this_package(sample: Path):
    # ``oaf`` is approved for the test root, but the package names publisher ``acme``.
    oaf_key = TestKey("publisher:oaf:oaf-1")
    sig = sign_identity(_identity(sample), NAME, VERSION, oaf_key, "oaf-1")
    _refused(
        "package.untrusted_publisher",
        sample,
        [sig],
        [certificate(TEST_ROOT, "oaf", oaf_key, "oaf-1")],
    )


def test_the_signature_key_id_must_match_the_certificate(sample: Path, cert: bytes):
    renamed = sign_identity(_identity(sample), NAME, VERSION, KEY, "acme-2")
    _refused("package.untrusted_publisher", sample, [renamed], [cert])


@pytest.mark.parametrize(
    "now", [datetime(2025, 12, 31, tzinfo=UTC), datetime(2126, 1, 1, tzinfo=UTC)]
)
def test_a_certificate_outside_its_validity_is_refused(sample: Path, sig, cert, now):
    _refused("package.untrusted_publisher", sample, [sig], [cert], now=now)


def test_revoked_key_refused_even_with_valid_chain(sample: Path, sig: bytes, cert: bytes):
    trust = default_trust(
        revocation_lists={TEST_ROOT.fingerprint: revocation_list(TEST_ROOT, [KEY_ID])}
    )
    _refused("package.untrusted_publisher", sample, [sig], [cert], trust)
    # The control: a list revoking another key leaves this one trusted.
    other = default_trust(
        revocation_lists={TEST_ROOT.fingerprint: revocation_list(TEST_ROOT, ["acme-9"])}
    )
    assert verify_package(sample, [sig], [cert], other).signer.key_id == KEY_ID


def test_a_revocation_list_can_only_be_filed_under_a_pinned_root():
    with pytest.raises(ValueError):
        default_trust(revocation_lists={OTHER_ROOT.fingerprint: revocation_list(OTHER_ROOT, [])})


def test_a_list_signed_by_another_root_filed_under_this_one_distrusts_this_root(
    sample: Path, sig: bytes, cert: bytes
):
    # Bound by where it came from: the other root's own, validly signed list, filed under the
    # test root, is not the test root's list. It revokes nothing, and still fails closed.
    misfiled = {TEST_ROOT.fingerprint: revocation_list(OTHER_ROOT, [])}
    _refused(
        "package.untrusted_publisher",
        sample,
        [sig],
        [cert],
        default_trust(revocation_lists=misfiled),
    )


@pytest.mark.parametrize(
    "corrupt",
    [
        "corrupted-signature",
        "not json at all",
        "",
        '{"payloadType":"x"}',
        "truncated",
    ],
)
def test_a_revocation_list_that_cannot_be_read_refuses_its_roots_keys(
    sample: Path, sig: bytes, cert: bytes, corrupt: str
):
    """A package signed by a key on a list whose signature is corrupt -- or a list that cannot be
    parsed at all, so its root cannot be read from it -- is refused, never skipped."""
    good = revocation_list(TEST_ROOT, [KEY_ID])
    if corrupt == "corrupted-signature":
        data = json.loads(good)
        raw = bytearray(base64.b64decode(data["signatures"][0]["sig"]))
        raw[5] ^= 0xFF
        data["signatures"][0]["sig"] = base64.b64encode(bytes(raw)).decode()
        text = json.dumps(data)
    elif corrupt == "truncated":
        text = good[: len(good) // 2]
    else:
        text = corrupt
    trust = default_trust(revocation_lists={TEST_ROOT.fingerprint: text})
    _refused("package.untrusted_publisher", sample, [sig], [cert], trust)
    # The control: the same list, intact, revokes another key and this one verifies.
    intact = default_trust(
        revocation_lists={TEST_ROOT.fingerprint: revocation_list(TEST_ROOT, ["acme-9"])}
    )
    assert verify_package(sample, [sig], [cert], intact).signer.key_id == KEY_ID


def test_a_revocation_list_that_does_not_verify_distrusts_its_whole_root(sample, sig, cert):
    payload = revocation_payload(
        root_public_key=TEST_ROOT.public, issued_at=NOT_BEFORE, revoked_key_ids=[]
    )
    forged = envelope_bytes(
        REVOCATION_PAYLOAD_TYPE,
        payload,
        [(TEST_ROOT.fingerprint, OTHER_ROOT.sign(pae(REVOCATION_PAYLOAD_TYPE, payload)))],
    ).decode()
    trust = default_trust(revocation_lists={TEST_ROOT.fingerprint: forged})
    _refused("package.untrusted_publisher", sample, [sig], [cert], trust)


def test_one_bad_signature_beside_a_good_one_refuses_the_package(
    golden: Path, sample: Path, sig: bytes, cert: bytes
):
    bundle_sig = (golden / "bundle-type.sig").read_bytes()
    for extra in (b"junk", bundle_sig):
        _refused("package.signature_invalid", sample, [sig, extra], [cert])
        _refused("package.signature_invalid", sample, [extra, sig], [cert])
    # Two good signatures (a key rotation: the same key re-signing) verify.
    assert verify_package(sample, [sig, sig], [cert], default_trust())


def test_one_bad_entry_in_a_multi_signature_envelope_refuses_the_package(
    sample: Path, sig: bytes, cert: bytes
):
    good = parse_envelope(sig)
    forged = TestKey("intruder").sign(pae(good.payload_type, good.payload))
    both = envelope_bytes(good.payload_type, good.payload, [*good.signatures, (KEY_ID, forged)])
    _refused("package.signature_invalid", sample, [both], [cert])


def test_the_first_refusal_is_raised_when_none_verifies(golden: Path, sample: Path, cert):
    bundle_sig = (golden / "bundle-type.sig").read_bytes()
    renamed = sign_identity(_identity(sample), NAME, VERSION, KEY, "acme-2")
    _refused("package.untrusted_publisher", sample, [renamed, bundle_sig], [cert])
    _refused("package.signature_invalid", sample, [bundle_sig, renamed], [cert])


def test_verify_certificate_refuses_with_the_api_error(cert: bytes):
    foreign = certificate(OTHER_ROOT, PUBLISHER, KEY, KEY_ID)
    for bad in (foreign, b"junk"):
        with pytest.raises(ApiError) as raised:
            verify_certificate(bad, default_trust())
        assert (raised.value.code, raised.value.status) == ("package.untrusted_publisher", 403)
    with pytest.raises(ApiError):
        verify_certificate(cert, default_trust(), now=datetime(2200, 1, 1, tzinfo=UTC))


def test_verify_certificate_returns_the_chained_key(cert: bytes):
    certified = verify_certificate(cert, default_trust())
    assert (certified.publisher, certified.key_id, certified.public_key) == (
        PUBLISHER,
        KEY_ID,
        KEY.public,
    )


def test_verification_fetches_nothing(monkeypatch, sample: Path, sig: bytes, cert: bytes):
    def no_network(*args, **kwargs):
        raise AssertionError("the verifier reached for the network")

    for name in ("socket", "create_connection", "getaddrinfo"):
        monkeypatch.setattr(socket, name, no_network)
    trust = default_trust(
        revocation_lists={TEST_ROOT.fingerprint: revocation_list(TEST_ROOT, ["acme-9"])}
    )
    assert verify_package(sample, [sig], [cert], trust).identity == _identity(sample)


def test_an_entry_refused_tree_is_refused_before_any_signature_check(tmp_path: Path, sig, cert):
    tree = tmp_path / "t"
    tree.mkdir()
    (tree / "oaf-extension.json").write_text("{}")
    (tree / "link").symlink_to("oaf-extension.json")
    _refused("package.entry_refused", tree, [sig], [cert])


def test_a_tree_without_a_manifest_is_manifest_invalid(tmp_path: Path, sig, cert):
    tree = tmp_path / "t"
    tree.mkdir()
    (tree / "a.txt").write_text("a")
    _refused("package.manifest_invalid", tree, [sig], [cert])


def test_an_approval_for_a_root_that_is_not_pinned_does_not_trust_it(sample: Path, sig: bytes):
    # The publisher is approved for the other root, but that root was never pinned (or was
    # unpinned since): its certificates do not chain.
    foreign = certificate(OTHER_ROOT, PUBLISHER, KEY, KEY_ID)
    trust = TrustRoot(
        pinned_roots=frozenset({TEST_ROOT.fingerprint}),
        approved_publishers=frozenset(
            {ApprovedPublisher(publisher=PUBLISHER, root_fingerprint=OTHER_ROOT.fingerprint)}
        ),
    )
    _refused("package.untrusted_publisher", sample, [sig], [foreign], trust)
