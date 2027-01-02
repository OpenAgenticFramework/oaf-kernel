# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""Signing and verification for outbound webhook deliveries.

A delivery carries ``OAF-Signature: t=<unix>,v1=<hex>``. ``v1`` is
``HMAC-SHA256(secret, b"<t>." + body)`` in lowercase hex, so the timestamp is **inside** the
signed message: a replayer who edits ``t`` to look fresh invalidates the digest, and one who
keeps ``t`` is refused by the tolerance window.

The signature covers the **raw bytes that go on the wire**, never a parsed object. A receiver
that re-serialises the body before checking it gets ``mismatch``, which is the intended answer:
key order, separator spacing and unicode escaping are all free to differ between JSON writers,
so a signature over re-serialised text would verify payloads nobody sent.

This is deliberately **not** the inbound scheme. ``m11``'s trigger endpoints verify
``HMAC-SHA256(secret, endpoint_id + b"." + body)`` with no timestamp, because an inbound caller
is a third party whose clock we do not control. Outbound, the sending clock is ours, so a
replay window is both meaningful and cheap. The two schemes are not interchangeable and neither
helper accepts the other's header.
"""

import hmac
from hashlib import sha256

__all__ = ["DEFAULT_TOLERANCE_SECONDS", "sign_payload", "verify_payload"]

DEFAULT_TOLERANCE_SECONDS = 300
"""How far ``t`` may sit from the receiver's clock, in seconds, in **either** direction."""

_MAX_T_DIGITS = 20
"""Longer than any unix second this side of the heat death, and short of int()'s own limit."""


def _check_t(t: int) -> None:
    """The rule both halves obey, in one place so they cannot drift apart.

    ``sign_payload`` and ``verify_payload`` have to agree about which timestamps exist: a
    signer that emits a header its own verifier calls ``malformed`` is worse than either bound
    alone, because the round trip is the one property every caller assumes.
    """
    if isinstance(t, bool) or not isinstance(t, int):
        raise TypeError("t is a unix timestamp in whole seconds")
    if t < 0 or len(str(t)) > _MAX_T_DIGITS:
        raise ValueError("t is a unix timestamp in whole seconds")


def _digest(secret: bytes, body: bytes, t: int) -> str:
    return hmac.new(secret, f"{t}.".encode() + body, sha256).hexdigest()


def sign_payload(secret: bytes, body: bytes, t: int) -> str:
    """The ``OAF-Signature`` value for ``body`` at unix second ``t``.

    ``t`` must be a non-negative integer of seconds. ``body`` is the exact bytes that will be
    sent; callers must not re-encode it afterwards.
    """
    _check_t(t)
    return f"t={t},v1={_digest(secret, body, t)}"


def _parse(header: str) -> tuple[int, str]:
    """``(t, v1)`` from a header value, or ``ValueError("malformed")``.

    Exactly one ``t`` and one ``v1`` are required. Any other key is **ignored**, so a future
    ``v2`` can be added beside ``v1`` without this function refusing the deliveries of senders
    that have already adopted it. A repeated ``t`` or ``v1`` is refused rather than resolved:
    picking one of two candidate digests is how a verifier is talked into checking the weaker.
    """
    seen: dict[str, str] = {}
    for part in header.split(","):
        # Strip the whole token, never the value inside it. `t=1, v1=x` is an ordinary way to
        # write a comma-separated header, while `t= 1` is a timestamp nobody signed: stripping
        # the value would make those two spellings verify the same payload.
        key, sep, value = part.strip().partition("=")
        if not sep:
            raise ValueError("malformed")
        if key in ("t", "v1"):
            if key in seen:
                raise ValueError("malformed")
            seen[key] = value
    if seen.keys() != {"t", "v1"}:
        raise ValueError("malformed")
    raw_t, v1 = seen["t"], seen["v1"]
    # `str.isdigit` rather than a bare `int()`: int() accepts "1_700" as 1700, a leading "+",
    # surrounding whitespace and unicode digits, so it would read several spellings of a
    # timestamp as the same number while only one of them was signed.
    # `str.isdigit` rather than a bare `int()`: int() accepts "1_700" as 1700, a leading "+",
    # surrounding whitespace and unicode digits, so it would read several spellings of a
    # timestamp as the same number while only one of them was signed. The length bound is for
    # the same reason one layer down: past 4300 digits int() raises its own ValueError, whose
    # message is not one of this function's three reasons.
    if not raw_t.isascii() or not raw_t.isdigit() or len(raw_t) > _MAX_T_DIGITS:
        raise ValueError("malformed")
    # A leading zero is the same canonicalisation fault again: "01700000000" and "1700000000"
    # are different header bytes that int() maps to one number, so a signature over one would
    # verify the other. Only the spelling that was signed is accepted.
    if len(raw_t) > 1 and raw_t[0] == "0":
        raise ValueError("malformed")
    if not v1 or not v1.isascii() or len(v1) != 64 or not all(c in "0123456789abcdef" for c in v1):
        raise ValueError("malformed")
    return int(raw_t), v1


def verify_payload(
    secret: bytes,
    body: bytes,
    header: str,
    now: int,
    tolerance: int = DEFAULT_TOLERANCE_SECONDS,
) -> None:
    """Return ``None`` if ``header`` signs ``body``; otherwise raise ``ValueError``.

    The exception's only argument is the reason, one of:

    - ``malformed`` — the header is not ``t=<digits>,v1=<64 lowercase hex>``.
    - ``mismatch`` — well-formed, and not this body under this secret.
    - ``expired`` — authentic, and ``t`` is further than ``tolerance`` from ``now``. This covers
      a stale delivery **and** one dated past the window into the future; both mean the sender's
      clock and ours disagree by more than the window allows, and neither is safe to accept.

    **This does not stop a replay inside the window.** A captured delivery verifies on every
    submission until ``t`` falls outside ``tolerance``, by construction: a signature is a
    statement about bytes, not about how many times they arrive. A receiver that must not act
    twice needs its own idempotency on the delivery id, and this helper gives it no help with
    that. The window bounds how long a replay stays useful, nothing more.

    The digest is checked **before** the clock. A caller holding no valid secret therefore
    cannot use the difference between ``expired`` and ``mismatch`` to learn whether a timestamp
    it chose was inside the window.
    """
    # Not just `< 0`: a float NaN compares false against every bound, so `nan < 0` passes the
    # guard and `abs(now - t) > nan` is false, which silently disables expiry altogether. The
    # annotations say int; nothing enforces them at runtime, so this does.
    if isinstance(now, bool) or not isinstance(now, int):
        raise TypeError("now is a unix timestamp in whole seconds")
    if isinstance(tolerance, bool) or not isinstance(tolerance, int):
        raise TypeError("tolerance is a whole number of seconds")
    if tolerance < 0:
        raise ValueError("tolerance is a non-negative number of seconds")
    t, v1 = _parse(header)
    if not hmac.compare_digest(_digest(secret, body, t), v1):
        raise ValueError("mismatch")
    if abs(now - t) > tolerance:
        raise ValueError("expired")
