# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""Idempotent mutating internal calls (ADR 0020 point 6, amendment 7).

**Where it applies.** Deduplication is a property of the HTTP adapter only, because only a call
over the network can lose its response. A fake (``oaf_kernel.fakes``) and an in-process call (the
implementation object called directly) do not deduplicate: calling either twice runs it twice.

**Caller.** A mutating call is sent only with a key the caller bound with ``idempotency_key``; the
client never mints one and raises ``TypeError`` when none is bound. A key bound around a call does
not reach the handler that serves it, nor a key received by that handler
(``current_idempotency_key``) its outgoing calls: a handler that makes a mutating call binds a key
of its own. Derive the key from the logical operation, never from the attempt, so a retry after a
lost response, a timeout or a process restart sends the same key:

* from durable state the caller already has, for example ``f"{run_id}:{step}:{operation}"``, or a
  key stored with the caller's own pending work in the same transaction that records the work;
* never from a clock, a random value, a counter in memory or anything else a restart changes;
* one key per logical mutation: two different mutations under one key are refused as a mismatch.

**Callee.** Each callee creates two tables in its own schema by running
``create_idempotency_tables(schema, login)`` (or the statements of ``idempotency_tables_sql``) in
one of its own migrations; the kernel creates no table and owns no runtime data. ``login`` is the
callee's own service login, which gets ``SELECT`` and ``INSERT`` on both tables and nothing else;
nobody gets ``UPDATE`` or ``DELETE``, and rows leave only through the callee's sweeping definer.
``mount_internal`` takes the schema as ``idempotency_schema`` and, for every mutating operation,
inside the handler's transaction:

1. takes ``pg_advisory_xact_lock`` on a hash of (tenant or none, service, operation, key), before
   the handler, waiting for a duplicate still running, bounded by the call's deadline (504
   ``platform.deadline_exceeded``); the lock ends with the transaction;
2. holding it, replays the stored response, without running the handler, when a committed row has
   the key and the same request hash and (for a tenant call) the same actor; the tenant is part of
   the key, so a row never crosses a tenant. A different request hash or actor is 422
   ``request.idempotency_mismatch``;
3. otherwise runs the handler, then inserts the row with its response, so the mutation and its
   record commit or roll back together.

So a duplicate never runs its handler, and effects outside the database happen once.

**Operations that return a secret** (``returns_secret=True``) are not deduplicated: the response
is never stored, and a retry mints or reads again.

``oaf_internal_idempotency`` holds the rows of operations that take a credential: tenant in the
primary key, FORCE row-level security, one policy, ``TENANT_POLICY`` as Postgres 16 deparses it.
``oaf_internal_idempotency_installation`` holds the rows of no-tenant operations and has no tenant
column. The callee's guard-manifest entries (``guard_entries``) and the sweeping definer
``<schema>.sweep_internal_idempotency()`` (rows older than 24 hours, from both tables) belong to
the callee. The transaction must be ``READ COMMITTED`` (Postgres's default), so the lookup after a
wait sees the row the other call committed.
"""

import hashlib
import json
import re
import uuid
from collections.abc import Iterator, Mapping
from contextlib import contextmanager
from contextvars import ContextVar, Token
from dataclasses import dataclass
from typing import Any

from sqlalchemy import text
from sqlalchemy.exc import DBAPIError
from sqlalchemy.ext.asyncio import AsyncConnection

from oaf_kernel.errors import ApiError

IDEMPOTENCY_TABLE = "oaf_internal_idempotency"
INSTALLATION_TABLE = "oaf_internal_idempotency_installation"
TENANT_POLICY_NAME = "oaf_internal_idempotency_tenant"
# The Postgres 16 deparse of ``tenant_id = (SELECT oaf.current_tenant())``, pinned by hand: the
# ``USING`` and ``WITH CHECK`` of the one policy on ``IDEMPOTENCY_TABLE``.
TENANT_POLICY = "(tenant_id = ( SELECT oaf.current_tenant() AS current_tenant))"

_SCHEMA = re.compile(r"oaf|m\d{2}_[a-z0-9_]+")
_LOGIN = re.compile(r"[a-z_][a-z0-9_]*")
# What the callee's own service login holds on both tables; nobody else holds anything.
LOGIN_PRIVILEGES = frozenset({"SELECT", "INSERT"})
_KEY = re.compile(r"[\x21-\x7e]{1,255}")  # the same rule the server applies to the header
_MAX_IDENTIFIER_BYTES = 63
_LOCK_NOT_AVAILABLE = "55P03"

# The key the caller bound for its next mutating calls. Only ``idempotency_key`` sets it.
_bound_key: ContextVar[str | None] = ContextVar("oaf_bound_idempotency_key", default=None)


@contextmanager
def idempotency_key(key: str) -> Iterator[None]:
    """Bind ``key`` to the mutating internal calls made inside the block.

    ``key`` is 1 to 255 visible ASCII characters (``ValueError`` otherwise). See the module
    docstring for how to derive it.
    """
    if not isinstance(key, str) or not _KEY.fullmatch(key):
        raise ValueError("an idempotency key is 1 to 255 visible ASCII characters")
    token = _bound_key.set(key)
    try:
        yield
    finally:
        _bound_key.reset(token)


def bound_idempotency_key() -> str | None:
    """The key bound by the innermost ``idempotency_key`` block, or ``None``."""
    return _bound_key.get()


def unbind_idempotency_key() -> Token[str | None]:
    """Unbind the caller's key while a handler runs; pass the result to ``restore_...``."""
    return _bound_key.set(None)


def restore_idempotency_key(token: Token[str | None]) -> None:
    _bound_key.reset(token)


def check_schema(schema: str) -> str:
    """``schema`` if it is a module schema name (``oaf`` or ``mNN_name``); else ``ValueError``."""
    if not (
        isinstance(schema, str)
        and _SCHEMA.fullmatch(schema)
        and len(schema.encode()) <= _MAX_IDENTIFIER_BYTES
    ):
        raise ValueError(f"not a module schema name: {schema!r}")
    return schema


def _check_login(login: str) -> str:
    if not (
        isinstance(login, str)
        and _LOGIN.fullmatch(login)
        and len(login.encode()) <= _MAX_IDENTIFIER_BYTES
    ):
        raise ValueError(f"not a role name: {login!r}")
    return login


def idempotency_tables_sql(schema: str, login: str) -> tuple[str, ...]:
    """The statements that create both tables in ``schema`` and grant ``login`` its privileges."""
    s = check_schema(schema)
    role = _check_login(login)
    t = f"{s}.{IDEMPOTENCY_TABLE}"
    i = f"{s}.{INSTALLATION_TABLE}"
    wall = "tenant_id = (SELECT oaf.current_tenant())"
    return (
        f"""CREATE TABLE {t} (
  tenant_id uuid NOT NULL,
  service text NOT NULL,
  operation text NOT NULL,
  key text NOT NULL,
  actor_id text NOT NULL,
  request_hash text NOT NULL,
  response_json jsonb NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (tenant_id, service, operation, key)
)""",
        f"ALTER TABLE {t} ENABLE ROW LEVEL SECURITY",
        f"ALTER TABLE {t} FORCE ROW LEVEL SECURITY",
        f"CREATE POLICY {TENANT_POLICY_NAME} ON {t} AS PERMISSIVE FOR ALL TO PUBLIC "
        f"USING ({wall}) WITH CHECK ({wall})",
        f"CREATE INDEX {IDEMPOTENCY_TABLE}_created_at ON {t} (created_at)",
        f"""CREATE TABLE {i} (
  service text NOT NULL,
  operation text NOT NULL,
  key text NOT NULL,
  request_hash text NOT NULL,
  response_json jsonb NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (service, operation, key)
)""",
        f"CREATE INDEX {INSTALLATION_TABLE}_created_at ON {i} (created_at)",
        f"REVOKE ALL ON {t}, {i} FROM PUBLIC",
        f"GRANT {', '.join(sorted(LOGIN_PRIVILEGES))} ON {t}, {i} TO {role}",
    )


def drop_idempotency_tables_sql(schema: str) -> tuple[str, ...]:
    """The statements that drop both tables from ``schema`` (a migration's downgrade)."""
    s = check_schema(schema)
    return (
        f"DROP TABLE {s}.{INSTALLATION_TABLE}",
        f"DROP TABLE {s}.{IDEMPOTENCY_TABLE}",
    )


def create_idempotency_tables(schema: str, login: str) -> None:
    """Run ``idempotency_tables_sql(schema, login)`` inside an Alembic migration."""
    from alembic import op

    for statement in idempotency_tables_sql(schema, login):
        op.execute(statement)


@dataclass(frozen=True)
class GuardEntries:
    """What the callee pins in its guard manifest for the two tables of ``schema``."""

    tenant_table: str  # schema-qualified; one policy, ``tenant_policy``, ENABLE + FORCE
    tenant_policy: str
    installation_table: str  # schema-qualified; installation-table allowlist, no tenant wall
    # On both tables: exactly these privileges, held by the callee's own login, and none by anyone
    # else (no UPDATE or DELETE for anybody).
    login: str
    login_privileges: frozenset[str]


def guard_entries(schema: str, login: str) -> GuardEntries:
    s = check_schema(schema)
    return GuardEntries(
        f"{s}.{IDEMPOTENCY_TABLE}",
        TENANT_POLICY,
        f"{s}.{INSTALLATION_TABLE}",
        _check_login(login),
        LOGIN_PRIVILEGES,
    )


class _Number(str):
    """A JSON number kept as the literal the caller sent, never converted to a float or int."""


def _canonical(value: Any) -> str:
    if isinstance(value, _Number):
        return str(value)
    if isinstance(value, dict):
        items = sorted(value.items())
        return "{" + ",".join(f"{_canonical(k)}:{_canonical(v)}" for k, v in items) + "}"
    if isinstance(value, list):
        return "[" + ",".join(_canonical(v) for v in value) + "]"
    return json.dumps(value, ensure_ascii=False)  # str, true, false, null


def request_hash(raw_body: bytes | bytearray) -> str:
    """sha256, lowercase hex, of the request body as received, in canonical JSON.

    Canonical: parsed, object keys sorted, no insignificant whitespace, and **every number kept as
    the literal sent** (never converted to a float, which would make ``9007199254740992.0`` and
    ``9007199254740993.0`` one value). So ``1``, ``1.0`` and ``1.00`` are three different requests:
    a key reused with any of them in place of another is refused as a mismatch, never replayed.
    Taken from the body the caller sent, not from the validated model, so a field the model drops
    or masks when dumped (an extra field, a ``SecretStr``) still tells two requests apart.
    ``ValueError`` for a body that is not JSON (the server validates the body before it gets here).
    """
    parsed = json.loads(raw_body, parse_float=_Number, parse_int=_Number, parse_constant=_Number)
    return hashlib.sha256(_canonical(parsed).encode()).hexdigest()


@dataclass(frozen=True)
class CallKey:
    """One mutating call as the callee records it. ``tenant`` ``None``: a no-tenant operation."""

    service: str
    operation: str
    key: str
    request_hash: str
    tenant: uuid.UUID | None
    actor_id: str | None

    def __post_init__(self) -> None:
        if (self.tenant is None) != (self.actor_id is None):
            raise ValueError("a tenant call records its actor; a no-tenant call has neither")


def _mismatch() -> ApiError:
    return ApiError("request.idempotency_mismatch", status=422)


def _deadline_exceeded() -> ApiError:
    return ApiError("platform.deadline_exceeded", status=504)


def _where(call: CallKey) -> tuple[str, dict[str, Any]]:
    params: dict[str, Any] = {"s": call.service, "o": call.operation, "k": call.key}
    clause = "service = :s AND operation = :o AND key = :k"
    if call.tenant is not None:
        params["t"] = call.tenant
        clause = "tenant_id = :t AND " + clause
    return clause, params


def _table(schema: str, call: CallKey) -> str:
    s = check_schema(schema)
    return f"{s}.{IDEMPOTENCY_TABLE if call.tenant is not None else INSTALLATION_TABLE}"


async def find(conn: AsyncConnection, schema: str, call: CallKey) -> Mapping[str, Any] | None:
    """The stored response of a committed call with ``call``'s key, or ``None`` when there is none.

    A row with a different request hash, or (for a tenant call) another actor, raises 422
    ``request.idempotency_mismatch``: a response is never replayed for another request or to
    someone else. Sees only committed rows and this transaction's own; never waits.
    """
    where, params = _where(call)
    columns = "request_hash, response_json" + (", actor_id" if call.tenant is not None else "")
    row = (
        (
            await conn.execute(
                text(f"SELECT {columns} FROM {_table(schema, call)} WHERE {where}"), params
            )
        )
        .mappings()
        .first()
    )
    if row is None:
        return None
    if row["request_hash"] != call.request_hash:
        raise _mismatch()
    if call.tenant is not None and row["actor_id"] != call.actor_id:
        raise _mismatch()
    stored = row["response_json"]
    if not isinstance(stored, dict):
        raise RuntimeError("an idempotency row holds no response object")
    return stored


def lock_key(call: CallKey) -> int:
    """The advisory lock of ``call``'s key: a signed 64-bit hash of (tenant or none, service,
    operation, key). Two keys sharing a hash only serialise two unrelated calls."""
    parts = (str(call.tenant) if call.tenant is not None else "", call.service, call.operation)
    digest = hashlib.sha256("\x00".join((*parts, call.key)).encode()).digest()
    return int.from_bytes(digest[:8], "big", signed=True)


async def lock(conn: AsyncConnection, call: CallKey, *, wait: float | None) -> None:
    """Take ``call``'s advisory transaction lock, before the handler; it ends with the transaction.

    A duplicate still running holds it: this waits for at most ``wait`` seconds (``None``: until
    that transaction ends), and running out raises 504 ``platform.deadline_exceeded``. The bound is
    set in the database (``lock_timeout``), so the wait stops even where nothing cancels it.
    """
    previous: str | None = None
    if wait is not None:
        if wait <= 0:
            raise _deadline_exceeded()
        previous = str((await conn.execute(text("SHOW lock_timeout"))).scalar_one())
        await conn.execute(text(f"SET LOCAL lock_timeout = '{max(1, int(wait * 1000))}ms'"))
    try:
        await conn.execute(text("SELECT pg_advisory_xact_lock(:k)"), {"k": lock_key(call)})
    except DBAPIError as exc:
        if getattr(exc.orig, "sqlstate", None) == _LOCK_NOT_AVAILABLE:
            raise _deadline_exceeded() from None
        raise
    if previous is not None:
        quoted = previous.replace("'", "''")
        await conn.execute(text(f"SET LOCAL lock_timeout = '{quoted}'"))


async def insert(
    conn: AsyncConnection, schema: str, call: CallKey, response: Mapping[str, Any]
) -> None:
    """Insert ``call``'s row with its response, in the handler's transaction, under ``lock``.

    Holding the lock, ``find`` saw no row, so the key is free; a primary-key violation here is a
    bug (the lock was not taken) and propagates.
    """
    params: dict[str, Any] = {
        "s": call.service,
        "o": call.operation,
        "k": call.key,
        "h": call.request_hash,
        "r": json.dumps(response),
    }
    if call.tenant is None:
        columns, values = "service, operation, key, request_hash, response_json", ":s, :o, :k, :h"
    else:
        params["t"], params["a"] = call.tenant, call.actor_id
        columns = "tenant_id, service, operation, key, actor_id, request_hash, response_json"
        values = ":t, :s, :o, :k, :a, :h"
    await conn.execute(
        text(
            f"INSERT INTO {_table(schema, call)} ({columns}) VALUES ({values}, CAST(:r AS jsonb))"
        ),
        params,
    )
