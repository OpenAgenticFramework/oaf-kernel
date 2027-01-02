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
import re
from hashlib import sha256

__all__ = ["DEFAULT_TOLERANCE_SECONDS", "sign_payload", "verify_payload"]

DEFAULT_TOLERANCE_SECONDS = 300
"""How far ``t`` may sit from the receiver's clock, in seconds, in **either** direction."""

_MAX_T_DIGITS = 20
"""How many decimal digits a ``t`` may have: longer than any unix second this side of the heat
death, and short of the 4300 at which ``int()`` refuses a decimal string of its own accord."""

_MAX_T = 10**_MAX_T_DIGITS - 1
"""The same bound as a number. The rule is expressed numerically because a rule about digits has
to render the integer to count them, and rendering an arbitrarily large integer is the very thing
the digit limit exists to avoid: ``len(str(10**5000))`` raises before any check of ours runs."""


def _check_t(t: int) -> int:
    """The one rule both halves obey, returning ``t`` as a plain ``int``.

    ``sign_payload`` and ``verify_payload`` have to agree about which timestamps exist: a signer
    that emits a header its own verifier calls ``malformed`` is worse than either bound alone,
    because the round trip is the one property every caller assumes. Both call this, so there is
    no second copy of the rule to drift.

    The return value is deliberately a **plain** int and callers use it in place of their
    argument. An ``int`` subclass may override ``__str__``, and ``f"t={t}"`` would then write
    something other than the number signed: an ``IntEnum`` printing as its name yields
    ``t=invalid`` beside a digest over ``1``.
    """
    if isinstance(t, bool) or not isinstance(t, int):
        raise TypeError("t is a unix timestamp in whole seconds")
    # Coerce first, then check. A subclass may override __int__ as well as __str__, so checking
    # the argument and returning int(t) would validate one number and hand back another: an int
    # subclass returning -1 from __int__ made the signer write t=-1.
    t = int(t)
    if not 0 <= t <= _MAX_T:
        raise ValueError("t is a unix timestamp in whole seconds")
    return t


def _digest(secret: bytes, body: bytes, t: int) -> str:
    return hmac.new(secret, f"{t}.".encode() + body, sha256).hexdigest()


def sign_payload(secret: bytes, body: bytes, t: int) -> str:
    """The ``OAF-Signature`` value for ``body`` at unix second ``t``.

    ``t`` must be a non-negative integer of seconds. ``body`` is the exact bytes that will be
    sent; callers must not re-encode it afterwards.
    """
    if not secret:
        raise ValueError("secret must not be empty")
    t = _check_t(t)
    return f"t={t},v1={_digest(secret, body, t)}"


_HEADER_RE = re.compile(
    r"^t=(?P<t>0|[1-9][0-9]{0,19}),v1=(?P<v1>[0-9a-f]{64})"
    r"(?:,(?!t=|v1=)[a-z][a-z0-9]*=[\x21-\x2b\x2d-\x7e]*)*\Z"
)
r"""The only header spelling that exists.

Anchored, ordered and exact, which is the point: every tolerance a parser offers is another
pair of byte strings that share one signature, and this header is one we generate ourselves,
so there is nothing to be lenient towards. No whitespace anywhere, ``t`` before ``v1``, no
leading zero, at most 20 digits, 64 lowercase hex, and ``t`` and ``v1`` each exactly once.

The trailing group admits further ``key=value`` parameters so a future ``v2`` can be added
beside ``v1`` without this refusing the deliveries of senders that have adopted it. Its
lookahead keeps ``t`` and ``v1`` out of that group, so a repeated key cannot arrive through it,
and its value is printable ASCII without a comma, so the whitespace this pattern refuses in the
mandatory fields cannot walk back in through an extension.

It ends ``\Z`` and not ``$``. In Python ``$`` also matches immediately **before** a final
newline, so ``$`` would accept a header with ``\n`` on the end: one more pair of byte strings
sharing a signature, arriving through the one character that is easiest to append by accident.

The digit shape here and ``_check_t``'s numeric bound have to describe the same set of
timestamps, or the signer would emit a header this refuses. They are not one expression
because one screens a string and the other a number; what holds them together is that
``_MAX_T`` is derived from ``_MAX_T_DIGITS``, and a test asserts the two agree.
"""


def _parse(header: str) -> tuple[int, str]:
    """``(t, v1)`` from a header value, or ``ValueError("malformed")``.

    A header that is absent reaches callers as ``None`` rather than as a string, so its type is
    checked here: without that, a receiver catching ``ValueError`` to answer "unsigned" gets an
    ``AttributeError`` instead and returns a server error for an ordinary unsigned request.
    """
    if not isinstance(header, str):
        raise ValueError("malformed")
    m = _HEADER_RE.match(header)
    if m is None:
        raise ValueError("malformed")
    return int(m["t"]), m["v1"]


def verify_payload(
    secret: bytes,
    body: bytes,
    header: str,
    now: int,
    tolerance: int = DEFAULT_TOLERANCE_SECONDS,
) -> None:
    """Return ``None`` if ``header`` signs ``body``; otherwise raise ``ValueError``.

    Three reasons describe the **header**, and a caller routing on them should match these
    exactly. Arguments that are wrong in themselves, a negative or non-integer ``tolerance`` or
    ``now`` and an empty ``secret``, raise ``ValueError`` or ``TypeError`` carrying a sentence
    instead: those are faults in the caller, not statements about the delivery, and a receiver
    that answered "unsigned" to them would hide its own misconfiguration. The reasons are:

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
    # A float NaN compares false against every bound, so `nan < 0` would pass a non-negative
    # guard and `abs(now - t) > nan` is false as well, disabling expiry entirely while reporting
    # nothing. The annotations say int; nothing enforces them at runtime, so this does.
    # An unset secret arriving as b"" would let anyone compute a signature this accepts, and
    # the verification would read as success rather than as the configuration fault it is.
    if not secret:
        raise ValueError("secret must not be empty")
    if isinstance(now, bool) or not isinstance(now, int):
        raise TypeError("now is a unix timestamp in whole seconds")
    if isinstance(tolerance, bool) or not isinstance(tolerance, int):
        raise TypeError("tolerance is a whole number of seconds")
    if now < 0 or tolerance < 0:
        raise ValueError("now and tolerance are non-negative numbers of seconds")
    t, v1 = _parse(header)
    if not hmac.compare_digest(_digest(secret, body, t), v1):
        raise ValueError("mismatch")
    if abs(now - t) > tolerance:
        raise ValueError("expired")
