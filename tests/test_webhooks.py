# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""``oaf_kernel.webhooks``: the outbound delivery signature both SDKs test against."""

import enum
import hashlib
import hmac
import json
import unittest

from oaf_kernel.webhooks import (
    _MAX_T,
    _MAX_T_DIGITS,
    DEFAULT_TOLERANCE_SECONDS,
    sign_payload,
    verify_payload,
)

SECRET = b"whsec_a_test_secret"
OTHER = b"whsec_a_different_secret"
BODY = b'{"event":"run.finished","run_id":"run_01"}'
T = 1_700_000_000


def reason(cm: unittest.case._AssertRaisesContext) -> str:  # type: ignore[type-arg]
    return str(cm.exception)


class AgainstAnIndependentOracle(unittest.TestCase):
    """The one test that is not self-consistent with the implementation.

    Every other test here signs with this module and verifies with this module, so the two
    halves can only agree. Replacing the construction with
    ``hmac.new(secret, body + f".{t}".encode(), sha256)`` passed all forty-six of them: a
    scheme that is internally consistent and wrong on the wire, which is the one failure a
    suite like this cannot see. The vectors below were produced outside Python, with

        printf '1700000000.{"event":"run.finished"}' |
            openssl dgst -sha256 -hmac "whsec_test" -r

    so they pin the construction itself, not merely its agreement with the verifier. If one of
    these ever fails, the wire format has changed and every SDK and every subscriber's endpoint
    needs telling; do not update the constant to match the code.
    """

    VECTORS = (
        (
            b"whsec_test",
            b'{"event":"run.finished"}',
            1700000000,
            "22b7ae6dad50ff6224b02945c874b316f585b557d161f68b5a6e9347972d5112",
        ),
    )

    def test_the_digest_matches_one_computed_outside_this_module(self) -> None:
        for secret, body, t, expected in self.VECTORS:
            self.assertEqual(sign_payload(secret, body, t), f"t={t},v1={expected}")

    def test_the_message_is_the_timestamp_then_a_dot_then_the_body(self) -> None:
        """Stated as the construction rather than as a digest, so the order is pinned too."""
        secret, body, t, expected = self.VECTORS[0]
        self.assertEqual(
            hmac.new(secret, f"{t}.".encode() + body, hashlib.sha256).hexdigest(), expected
        )
        self.assertNotEqual(
            hmac.new(secret, body + f".{t}".encode(), hashlib.sha256).hexdigest(), expected
        )


class RoundTrip(unittest.TestCase):
    def test_a_signature_verifies_the_body_it_was_made_for(self) -> None:
        verify_payload(SECRET, BODY, sign_payload(SECRET, BODY, T), T)

    def test_the_header_has_the_documented_shape(self) -> None:
        self.assertRegex(sign_payload(SECRET, BODY, T), r"^t=1700000000,v1=[0-9a-f]{64}$")

    def test_an_empty_body_still_round_trips(self) -> None:
        verify_payload(SECRET, b"", sign_payload(SECRET, b"", T), T)

    def test_signing_is_deterministic(self) -> None:
        self.assertEqual(sign_payload(SECRET, BODY, T), sign_payload(SECRET, BODY, T))

    def test_a_different_secret_gives_a_different_signature(self) -> None:
        self.assertNotEqual(sign_payload(SECRET, BODY, T), sign_payload(OTHER, BODY, T))


class Refuses(unittest.TestCase):
    def test_a_stale_delivery_is_expired(self) -> None:
        h = sign_payload(SECRET, BODY, T)
        with self.assertRaises(ValueError) as cm:
            verify_payload(SECRET, BODY, h, T + DEFAULT_TOLERANCE_SECONDS + 1)
        self.assertEqual(reason(cm), "expired")

    def test_a_delivery_dated_into_the_future_is_expired_too(self) -> None:
        """Clock skew is symmetric; a future timestamp is not more trustworthy than a past one."""
        h = sign_payload(SECRET, BODY, T)
        with self.assertRaises(ValueError) as cm:
            verify_payload(SECRET, BODY, h, T - DEFAULT_TOLERANCE_SECONDS - 1)
        self.assertEqual(reason(cm), "expired")

    def test_the_window_edge_is_inclusive_on_both_sides(self) -> None:
        h = sign_payload(SECRET, BODY, T)
        verify_payload(SECRET, BODY, h, T + DEFAULT_TOLERANCE_SECONDS)
        verify_payload(SECRET, BODY, h, T - DEFAULT_TOLERANCE_SECONDS)

    def test_a_re_serialised_body_does_not_verify(self) -> None:
        """The signature covers the bytes sent, so a receiver that re-encodes gets mismatch.

        This is the case the contract names: the two payloads below are the same object and
        different bytes, and only one of them was signed.
        """
        payload = {"event": "run.finished", "run_id": "run_01"}
        original = json.dumps(payload, separators=(",", ":")).encode()
        respaced = json.dumps(payload).encode()  # stdlib default is ", " and ": "
        self.assertNotEqual(original, respaced)
        h = sign_payload(SECRET, original, T)
        verify_payload(SECRET, original, h, T)
        with self.assertRaises(ValueError) as cm:
            verify_payload(SECRET, respaced, h, T)
        self.assertEqual(reason(cm), "mismatch")

    def test_reordered_keys_do_not_verify(self) -> None:
        a = b'{"a":1,"b":2}'
        b = b'{"b":2,"a":1}'
        with self.assertRaises(ValueError) as cm:
            verify_payload(SECRET, b, sign_payload(SECRET, a, T), T)
        self.assertEqual(reason(cm), "mismatch")

    def test_a_wrong_secret_is_a_mismatch(self) -> None:
        with self.assertRaises(ValueError) as cm:
            verify_payload(OTHER, BODY, sign_payload(SECRET, BODY, T), T)
        self.assertEqual(reason(cm), "mismatch")

    def test_a_tampered_body_is_a_mismatch(self) -> None:
        with self.assertRaises(ValueError) as cm:
            verify_payload(SECRET, BODY + b" ", sign_payload(SECRET, BODY, T), T)
        self.assertEqual(reason(cm), "mismatch")


class TimestampIsSigned(unittest.TestCase):
    """The replay defence: editing ``t`` to look fresh must break the digest."""

    def test_moving_the_timestamp_forward_invalidates_the_signature(self) -> None:
        digest = sign_payload(SECRET, BODY, T).split("v1=")[1]
        forged = f"t={T + 10_000},v1={digest}"
        with self.assertRaises(ValueError) as cm:
            verify_payload(SECRET, BODY, forged, T + 10_000)
        self.assertEqual(reason(cm), "mismatch")

    def test_two_timestamps_give_two_digests(self) -> None:
        self.assertNotEqual(
            sign_payload(SECRET, BODY, T).split("v1=")[1],
            sign_payload(SECRET, BODY, T + 1).split("v1=")[1],
        )


class Malformed(unittest.TestCase):
    def bad(self, header: str) -> None:
        with self.assertRaises(ValueError, msg=header) as cm:
            verify_payload(SECRET, BODY, header, T)
        self.assertEqual(reason(cm), "malformed", msg=header)

    def test_structurally_broken_headers(self) -> None:
        good = sign_payload(SECRET, BODY, T)
        digest = good.split("v1=")[1]
        for header in (
            "",
            "garbage",
            f"v1={digest}",  # no t
            f"t={T}",  # no v1
            f"t={T},v1={digest},t={T}",  # repeated t
            f"t={T},v1={digest},v1={digest}",  # repeated v1
            f"t={T},v1=",  # empty digest
            f"t=,v1={digest}",  # empty t
        ):
            self.bad(header)

    def test_timestamps_that_int_would_accept_but_nobody_signed(self) -> None:
        """Spellings a lenient parser would fold together; only plain digits are signed.

        ``int()`` itself reads five of the eight: ``0x65``, ``1.0`` and ``1e9`` it refuses, and
        the claim that it accepts all of them was wrong. The header pattern refuses all eight,
        which is the property worth holding.
        """
        digest = sign_payload(SECRET, BODY, T).split("v1=")[1]
        for raw in (
            "1_700000000",
            "+1700000000",
            "-1700000000",
            " 1700000000",
            "0x65",
            "１７００",
            "1.0",
            "1e9",
        ):
            self.bad(f"t={raw},v1={digest}")

    def test_no_whitespace_is_tolerated_anywhere(self) -> None:
        """Every tolerance is another pair of byte strings that share one signature.

        `str.strip()` removes all Unicode whitespace and the C0 separators, not only space and
        tab, so an earlier lenient version accepted a non-breaking space and U+2028 beside the
        digits. The header is one we generate, so there is nothing to be lenient towards.
        """
        h = sign_payload(SECRET, BODY, T)
        digest = h.split("v1=")[1]
        for header in (
            h.replace(",", ", "),
            f"  {h}  ",
            f"t={T} ,v1={digest}",
            f"t= {T},v1={digest}",
            f"t={T}\xa0,v1={digest}",
            f"t={T},\nv1={digest}",
            f"t ={T},v1={digest}",
            f"t={T},v1 ={digest}",
        ):
            self.bad(header)

    def test_the_order_is_fixed_so_two_spellings_cannot_share_a_signature(self) -> None:
        digest = sign_payload(SECRET, BODY, T).split("v1=")[1]
        self.bad(f"v1={digest},t={T}")

    def test_a_repeated_key_cannot_arrive_through_the_forward_compatible_tail(self) -> None:
        """`t =5` once slipped past the duplicate check by not being spelled `t`."""
        h = sign_payload(SECRET, BODY, T)
        for header in (f"{h},t=5", f"{h},v1=00", f"{h},t =5,v1 =zz"):
            self.bad(header)

    def test_an_absent_header_reads_as_malformed_not_as_a_crash(self) -> None:
        """`headers.get(...)` gives None, and a receiver catching ValueError must not get a 500."""
        for header in (None, b"t=1,v1=x", 17):
            with self.assertRaises(ValueError) as cm:
                verify_payload(SECRET, BODY, header, T)  # type: ignore[arg-type]
            self.assertEqual(reason(cm), "malformed")

    def test_a_trailing_or_junk_token_is_malformed(self) -> None:
        h = sign_payload(SECRET, BODY, T)
        for header in (f"{h},", f"{h},junk", f"{h},=", f"{h},V2=x"):
            self.bad(header)

    def test_digests_of_the_wrong_shape(self) -> None:
        digest = sign_payload(SECRET, BODY, T).split("v1=")[1]
        for raw in (digest[:-1], digest + "a", digest.upper(), "z" * 64, digest[:63] + "g"):
            self.bad(f"t={T},v1={raw}")

    def test_an_unknown_key_is_ignored_so_a_later_version_can_be_added(self) -> None:
        h = sign_payload(SECRET, BODY, T)
        verify_payload(SECRET, BODY, f"{h},v2=anything", T)
        verify_payload(SECRET, BODY, f"{h},v2=anything,v3=more", T)


class CanonicalSpelling(unittest.TestCase):
    """Two header spellings must never share one signature, and none do: the pattern is
    anchored, so the only spelling that verifies is the one the signer writes."""

    def test_a_leading_zero_does_not_verify_a_signature_made_without_one(self) -> None:
        h = sign_payload(SECRET, BODY, T)
        digest = h.split("v1=")[1]
        with self.assertRaises(ValueError) as cm:
            verify_payload(SECRET, BODY, f"t=0{T},v1={digest}", T)
        self.assertEqual(reason(cm), "malformed")

    def test_zero_itself_is_still_a_timestamp(self) -> None:
        verify_payload(SECRET, BODY, sign_payload(SECRET, BODY, 0), 0)

    def test_a_timestamp_longer_than_int_will_parse_says_malformed(self) -> None:
        """Past 4300 digits int() raises its own ValueError, which is not one of the reasons."""
        with self.assertRaises(ValueError) as cm:
            verify_payload(SECRET, BODY, f"t={'1' * 5000},v1={'0' * 64}", T)
        self.assertEqual(reason(cm), "malformed")


class SignerAndVerifierAgree(unittest.TestCase):
    """A header the signer emits must be one the verifier accepts. No exceptions."""

    def test_every_timestamp_the_signer_accepts_round_trips(self) -> None:
        for t in (0, 1, 999, T, 10**18, 10**19 - 1, 10**19):
            verify_payload(SECRET, BODY, sign_payload(SECRET, BODY, t), t, tolerance=0)

    def test_the_signer_refuses_what_the_verifier_would_call_malformed(self) -> None:
        """A bound on one side only would emit headers the other side calls malformed."""
        with self.assertRaises(ValueError):
            sign_payload(SECRET, BODY, 10**20)

    def test_the_boundary_is_the_same_on_both_sides(self) -> None:
        widest = int("9" * 20)
        verify_payload(SECRET, BODY, sign_payload(SECRET, BODY, widest), widest, tolerance=0)
        with self.assertRaises(ValueError):
            sign_payload(SECRET, BODY, widest + 1)
        with self.assertRaises(ValueError) as cm:
            verify_payload(SECRET, BODY, f"t={widest + 1},v1={'0' * 64}", T)
        self.assertEqual(reason(cm), "malformed")


class OneRuleNotTwo(unittest.TestCase):
    """The signer screens a number and the parser a string; these hold them to one answer."""

    def test_an_int_subclass_cannot_change_what_gets_written(self) -> None:
        """`f"t={t}"` calls __str__, so a subclass could write something it did not sign.

        An IntEnum whose __str__ returns its name produced `t=invalid` beside a digest over 1.
        """

        class Timestamp(enum.IntEnum):
            ONE = 1

            def __str__(self) -> str:
                return "invalid"

        h = sign_payload(SECRET, BODY, Timestamp.ONE)
        self.assertTrue(h.startswith("t=1,"), h)
        verify_payload(SECRET, BODY, h, 1, tolerance=0)

    def test_an_enormous_timestamp_is_refused_without_rendering_it(self) -> None:
        """`len(str(t))` raises int()'s own error past 4300 digits, which is not our reason."""
        with self.assertRaises(ValueError) as cm:
            sign_payload(SECRET, BODY, 10**5000)
        self.assertIn("unix timestamp", reason(cm))

    def test_a_timestamp_past_the_bound_reads_as_malformed(self) -> None:
        over = _MAX_T + 1
        self.assertEqual(len(str(over)), 21)
        with self.assertRaises(ValueError) as cm:
            verify_payload(SECRET, BODY, f"t={over},v1={'0' * 64}", T)
        self.assertEqual(reason(cm), "malformed")

    def test_the_digit_bound_and_the_numeric_bound_describe_the_same_set(self) -> None:
        """The parser screens by digit count and `_check_t` by value, and only this holds them
        to the same answer.

        Asserting that a 21-digit timestamp is malformed does not hold this: the digit shape in the
        header pattern catches that on its own, whichever bound `_check_t` carries. What is worth
        holding is that the two constants cannot be changed apart, since that is what would make
        the string screen and the numeric one disagree.
        """
        self.assertEqual(_MAX_T, 10**_MAX_T_DIGITS - 1)
        self.assertEqual(len(str(_MAX_T)), _MAX_T_DIGITS)
        self.assertEqual(len(str(_MAX_T + 1)), _MAX_T_DIGITS + 1)

    def test_the_largest_accepted_timestamp_is_the_same_number_on_both_sides(self) -> None:
        verify_payload(SECRET, BODY, sign_payload(SECRET, BODY, _MAX_T), _MAX_T, tolerance=0)
        with self.assertRaises(ValueError):
            sign_payload(SECRET, BODY, _MAX_T + 1)


class NotWholeSeconds(unittest.TestCase):
    """NaN compares false against every bound, so it would switch expiry off entirely."""

    def test_a_nan_tolerance_is_refused_rather_than_disabling_expiry(self) -> None:
        h = sign_payload(SECRET, BODY, T)
        with self.assertRaises(TypeError):
            verify_payload(SECRET, BODY, h, T, tolerance=float("nan"))  # type: ignore[arg-type]

    def test_a_nan_clock_is_refused_rather_than_disabling_expiry(self) -> None:
        h = sign_payload(SECRET, BODY, T)
        with self.assertRaises(TypeError):
            verify_payload(SECRET, BODY, h, float("nan"))  # type: ignore[arg-type]

    def test_a_boolean_is_not_a_clock_or_a_window(self) -> None:
        """True is an int in Python, and would read as the second after the epoch."""
        h = sign_payload(SECRET, BODY, 1)
        with self.assertRaises(TypeError):
            verify_payload(SECRET, BODY, h, True)  # type: ignore[arg-type]
        with self.assertRaises(TypeError):
            verify_payload(SECRET, BODY, h, 1, tolerance=True)  # type: ignore[arg-type]

    def test_a_float_clock_is_refused_even_when_it_is_a_whole_number(self) -> None:
        h = sign_payload(SECRET, BODY, T)
        with self.assertRaises(TypeError):
            verify_payload(SECRET, BODY, h, float(T))  # type: ignore[arg-type]


class ArgumentFaultsTheDocstringPromised(unittest.TestCase):
    def test_a_negative_clock_is_refused(self) -> None:
        """The docstring called this an argument fault before the code checked for it."""
        h = sign_payload(SECRET, BODY, 0)
        with self.assertRaises(ValueError) as cm:
            verify_payload(SECRET, BODY, h, -1)
        self.assertIn("non-negative", reason(cm))

    def test_an_int_subclass_cannot_move_the_value_after_it_is_checked(self) -> None:
        """__int__ can differ from the object checked, so coercion has to come first."""

        class Timestamp(int):
            def __int__(self) -> int:
                return -1

        with self.assertRaises(ValueError):
            sign_payload(SECRET, BODY, Timestamp(1))


class HeaderTailIsStrictToo(unittest.TestCase):
    def test_a_trailing_newline_does_not_verify(self) -> None:
        r"""Python's `$` also matches before a final newline; the pattern ends `\Z`."""
        h = sign_payload(SECRET, BODY, T)
        for suffix in ("\n", "\r\n", "\n\n"):
            with self.assertRaises(ValueError) as cm:
                verify_payload(SECRET, BODY, h + suffix, T)
            self.assertEqual(reason(cm), "malformed")

    def test_whitespace_cannot_return_through_an_extension_value(self) -> None:
        h = sign_payload(SECRET, BODY, T)
        for suffix in (",v2=\xa0", ",v2=\u2028", ",v2=\x1c", ",v2=x\r\n", ",v2=a b"):
            with self.assertRaises(ValueError) as cm:
                verify_payload(SECRET, BODY, h + suffix, T)
            self.assertEqual(reason(cm), "malformed")

    def test_an_empty_extension_value_is_still_accepted(self) -> None:
        """`v2=` with nothing after it is a present-but-empty parameter, not a broken header."""
        verify_payload(SECRET, BODY, sign_payload(SECRET, BODY, T) + ",v2=", T)


class EmptySecret(unittest.TestCase):
    def test_neither_half_works_with_an_unset_secret(self) -> None:
        """b"" would let anyone compute a signature that verifies, and read as success."""
        with self.assertRaises(ValueError) as cm:
            sign_payload(b"", BODY, T)
        self.assertIn("must not be empty", reason(cm))
        with self.assertRaises(ValueError) as cm:
            verify_payload(b"", BODY, sign_payload(SECRET, BODY, T), T)
        self.assertIn("must not be empty", reason(cm))


class KnownLimit(unittest.TestCase):
    def test_a_delivery_replays_freely_inside_the_window(self) -> None:
        """Recorded on purpose, not an oversight.

        A signature is a statement about bytes, not about how many times they arrive, so the
        window bounds how long a replay stays useful and nothing else. A receiver that must not
        act twice needs idempotency on the delivery id. If this ever starts raising, that is a
        deliberate change of contract and the SDKs need telling.
        """
        h = sign_payload(SECRET, BODY, T)
        for offset in (0, 1, DEFAULT_TOLERANCE_SECONDS):
            verify_payload(SECRET, BODY, h, T + offset)


class CheckOrder(unittest.TestCase):
    def test_a_bad_digest_on_a_stale_timestamp_reports_mismatch_not_expired(self) -> None:
        """Otherwise the reason leaks whether a chosen timestamp was inside the window."""
        digest = sign_payload(OTHER, BODY, T).split("v1=")[1]
        with self.assertRaises(ValueError) as cm:
            verify_payload(SECRET, BODY, f"t={T},v1={digest}", T + 100_000)
        self.assertEqual(reason(cm), "mismatch")


class Arguments(unittest.TestCase):
    def test_tolerance_zero_accepts_only_the_exact_second(self) -> None:
        h = sign_payload(SECRET, BODY, T)
        verify_payload(SECRET, BODY, h, T, tolerance=0)
        with self.assertRaises(ValueError) as cm:
            verify_payload(SECRET, BODY, h, T + 1, tolerance=0)
        self.assertEqual(reason(cm), "expired")

    def test_a_negative_tolerance_is_refused_rather_than_refusing_everything(self) -> None:
        h = sign_payload(SECRET, BODY, T)
        with self.assertRaises(ValueError) as cm:
            verify_payload(SECRET, BODY, h, T, tolerance=-1)
        self.assertIn("non-negative", reason(cm))

    def test_signing_refuses_a_timestamp_that_is_not_whole_seconds(self) -> None:
        for bad in (1.0, "1700000000", None, True):
            with self.assertRaises(TypeError, msg=repr(bad)):
                sign_payload(SECRET, BODY, bad)  # type: ignore[arg-type]

    def test_signing_refuses_a_negative_timestamp(self) -> None:
        with self.assertRaises(ValueError):
            sign_payload(SECRET, BODY, -1)

    def test_the_default_tolerance_is_five_minutes(self) -> None:
        self.assertEqual(DEFAULT_TOLERANCE_SECONDS, 300)


if __name__ == "__main__":
    unittest.main()
