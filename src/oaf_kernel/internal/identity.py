# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""Who is calling, for whom, and by when (ADR 0020 points 3, 4 and 6).

Everything a callee learns about one call lives in a ``ContextVar`` set for that call and reset
when it ends, so concurrent calls never see each other's values. The forwarded credential hash is
a bearer value at the database layer: it is parsed here and handed to ``scoped_transaction``;
the only other place it is held is the masking filter, so that no log line can carry it. Refusals
name the header, never its value.
"""

import math
import re
import time
from contextvars import ContextVar
from typing import get_args

from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncEngine
from starlette.datastructures import Headers

from oaf_kernel.context import AuditSource
from oaf_kernel.db import EngineNotSupported, NoTenantScopeViolation, no_tenant_transaction
from oaf_kernel.errors import ApiError
from oaf_kernel.ids import parse_id
from oaf_kernel.logmask import MIN_LENGTH

AUTHORIZATION = "Authorization"
ON_BEHALF_OF = "OAF-On-Behalf-Of"
DEADLINE = "OAF-Deadline"
IDEMPOTENCY_KEY = "Idempotency-Key"
TRACEPARENT = "traceparent"
SOURCE = "OAF-Source"
MAX_HEADER_LENGTH = 1024  # every header this adapter reads, checked before it is parsed

# The service that called this operation, as ``oaf.verify_service_token`` named it.
current_service: ContextVar[str | None] = ContextVar("oaf_internal_service", default=None)
# Unix time (seconds) by which the whole call chain must be done. A client forwards it as is.
call_deadline: ContextVar[float | None] = ContextVar("oaf_internal_deadline", default=None)
# The W3C trace context of the call, passed through unchanged.
call_traceparent: ContextVar[str | None] = ContextVar("oaf_internal_traceparent", default=None)
# The key of a mutating call. A client sends this one when set, else a fresh one.
current_idempotency_key: ContextVar[str | None] = ContextVar("oaf_internal_key", default=None)

_VERIFY = text("SELECT oaf.verify_service_token(:token)")
_HEADER_VALUE = re.compile(r"[\x21-\x7e]+")  # visible ASCII: no space, no control characters
# ADR 0014: the credential hash is the sha256 of the bearer value, written as lowercase hex.
_CREDENTIAL_HASH = re.compile(r"[0-9a-f]{64}")
_SCHEME = "Service "
_HASH_PREFIX = re.compile(r"[0-9a-f]{64}")
# W3C trace context, version 00: version-trace_id-parent_id-flags.
_TRACEPARENT = re.compile(r"00-([0-9a-f]{32})-([0-9a-f]{16})-[0-9a-f]{2}")
_SOURCES = frozenset(get_args(AuditSource))


class ServiceLookupError(RuntimeError):
    """The service-token lookup failed. Carries the failure's type only: never the token."""


def _unauthenticated() -> ApiError:
    return ApiError("auth.unauthenticated", status=401)


def single(headers: Headers, name: str, *, authentication: bool = False) -> str | None:
    """The one value of a singleton header; ``None`` when absent.

    A repeated header or an oversized one is refused before it is parsed: 401
    ``auth.unauthenticated`` for ``Authorization``, 400 ``request.validation`` for the rest.
    """
    values = headers.getlist(name)
    if not values:
        return None
    if len(values) > 1 or len(values[0]) > MAX_HEADER_LENGTH:
        raise _unauthenticated() if authentication else _malformed(name)
    return values[0]


_SIZED = (
    SOURCE,
    DEADLINE,
    TRACEPARENT,
    IDEMPOTENCY_KEY,
    ON_BEHALF_OF,
)


def check_sizes(headers: Headers) -> None:
    """Refuse an oversized header before anything else is done with the call.

    Every header this adapter reads is checked, in every occurrence: ``Authorization`` first (401
    ``auth.unauthenticated``), then the others (400 ``request.validation``). Nothing is parsed,
    looked up or queried before this has passed.
    """
    if any(len(v) > MAX_HEADER_LENGTH for v in headers.getlist(AUTHORIZATION)):
        raise _unauthenticated()
    for name in _SIZED:
        if any(len(v) > MAX_HEADER_LENGTH for v in headers.getlist(name)):
            raise _malformed(name)


def _authorization_candidates(value: str) -> list[str]:
    """Candidate credentials in an ``Authorization`` value, read from a bounded prefix.

    Split on any whitespace after the scheme: the first token, then (within the cap) the whole
    remainder. When nothing can be extracted (no whitespace, or a token past the cap) the stripped
    prefix up to the cap, so that whatever the header opens with is still masked.
    """
    prefix = value[: len(_SCHEME) + MAX_HEADER_LENGTH + 1]
    found: list[str] = []
    parts = prefix.split(None, 1)
    if len(parts) == 2:
        rest = parts[1]
        token = rest.split(None, 1)[0]
        if len(token) <= MAX_HEADER_LENGTH:
            found.append(token)
        if len(value) <= MAX_HEADER_LENGTH:
            found.append(rest.strip())
    if not found:
        found.append(prefix[:MAX_HEADER_LENGTH].strip())
    return found


def secrets_in(headers: Headers) -> list[str]:
    """The candidate bearer values in the credential headers, whether or not the call is valid.

    Read tolerantly (every occurrence, no validation) so a value can be held by the masking
    filter before any refusal path runs. Within the size cap, the part of ``Authorization`` after
    the scheme (split on any whitespace; see ``_authorization_candidates``) and the part of
    ``OAF-On-Behalf-Of`` before its ``;``. A header past the cap is never split or stripped whole;
    a bounded prefix is read instead. In every ``OAF-On-Behalf-Of``, oversized or not, a leading
    credential hash (64 lowercase hex characters) is held whatever character follows it. Nothing
    else in an oversized header is read.
    """
    found: list[str] = []
    for value in headers.getlist(AUTHORIZATION):
        found += _authorization_candidates(value)
    for value in headers.getlist(ON_BEHALF_OF):
        if len(value) <= MAX_HEADER_LENGTH:
            found.append(value.partition(";")[0].strip())
        if (match := _HASH_PREFIX.match(value[:64])) is not None:
            found.append(match.group(0))  # a leading hash, whatever character follows it
    return [v for v in found if len(v) >= MIN_LENGTH]


def parse_service_token(authorization: str | None) -> str:
    """The token in ``Service <token>``; 401 ``auth.unauthenticated`` when absent or malformed."""
    scheme, _, rest = (authorization or "").partition(" ")
    token = rest.strip()
    if scheme != "Service" or len(token) < MIN_LENGTH or not _HEADER_VALUE.fullmatch(token):
        raise _unauthenticated()
    return token


async def verify_service_token(engine: AsyncEngine, token: str) -> str:
    """The calling service's name, from ``oaf.verify_service_token``; 401 when unknown.

    A no-credential lookup, so it runs on a ``no_tenant_transaction`` and, by that door's own
    rule, only before any credential is bound. A driver or database failure carries the statement's
    parameters, which hold the token, so the original error is discarded and a
    ``ServiceLookupError`` naming only its type is raised outside the ``except``.
    """
    failure: str | None = None
    service = None
    try:
        async with no_tenant_transaction(engine) as conn:
            service = (await conn.execute(_VERIFY, {"token": token})).scalar_one()
    except (NoTenantScopeViolation, EngineNotSupported):
        raise  # kernel misuse, whose messages never hold a value
    except Exception as exc:
        failure = type(exc).__name__
    if failure is not None:
        raise ServiceLookupError(f"could not verify the service token ({failure})")
    if service is None:
        raise _unauthenticated()
    return str(service)


def parse_on_behalf_of(value: str) -> tuple[str, str]:
    """``<credential hash>;<tenant id>`` -> ``(hash, tenant)``. 400 ``request.validation``."""
    hash_, sep, tenant = value.partition(";")
    if not sep or not _CREDENTIAL_HASH.fullmatch(hash_):
        raise _malformed(ON_BEHALF_OF)
    try:
        parse_id(tenant, "ten")
    except ApiError:
        raise _malformed(ON_BEHALF_OF) from None
    return hash_, tenant


def parse_traceparent(value: str) -> str:
    """A W3C ``traceparent`` of version 00 with non-zero ids; 400 ``request.validation``."""
    match = _TRACEPARENT.fullmatch(value)
    if match is None or set(match.group(1)) == {"0"} or set(match.group(2)) == {"0"}:
        raise _malformed(TRACEPARENT)
    return value


def parse_source(value: str | None) -> AuditSource:
    """The forwarded audit source; a missing or unknown one is 400 ``request.validation``."""
    if value is None or value not in _SOURCES:
        raise _malformed(SOURCE)
    return value  # type: ignore[return-value]


def parse_idempotency_key(value: str) -> str:
    if not re.fullmatch(r"[\x21-\x7e]{1,255}", value):
        raise _malformed(IDEMPOTENCY_KEY)
    return value


def parse_deadline(value: str) -> float:
    try:
        deadline = float(value)
    except ValueError:
        raise _malformed(DEADLINE) from None
    if not math.isfinite(deadline):  # ``nan`` and either infinity parse as floats and are not times
        raise _malformed(DEADLINE)
    return deadline


def format_deadline(deadline: float) -> str:
    """``deadline`` as an ``OAF-Deadline`` value, under the same rule ``parse_deadline`` applies.

    A non-finite deadline is a fault in the caller, not in its peer: ``float("inf")`` is the
    obvious way to write an unbounded timeout and ``nan`` the usual result of arithmetic on a
    missing one, and ``repr`` of either is a string ``float()`` accepts and ``parse_deadline``
    then refuses. Sending it would answer every call 400 ``request.validation`` naming a header,
    three services from the code that chose the value, so it is refused here instead.
    """
    if not math.isfinite(deadline):
        raise ValueError(f"deadline must be a finite unix time in seconds, not {deadline!r}")
    return repr(deadline)


def remaining(deadline: float | None) -> float | None:
    """Seconds left before ``deadline`` (negative when past); ``None`` when there is none."""
    return None if deadline is None else deadline - time.time()


def _malformed(header: str) -> ApiError:
    return ApiError("request.validation", status=400, details={"header": header})
