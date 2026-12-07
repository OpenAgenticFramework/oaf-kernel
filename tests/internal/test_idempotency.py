# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""Idempotent mutating internal calls (ADR 0020 point 6, amendment 7; oaf-kernel#43).

The callee's tables are made by applying the kernel helper's own SQL, grants included, to a fresh
schema of the stub database (``idempotency_schema``). The server runs as the login the helper
granted (``idempotency_login``): no superuser, no ``BYPASSRLS``, ``SELECT`` and ``INSERT`` only, so
the tenant policy and the privileges are in force exactly as they are for ``oaf_app``.
"""

import asyncio
import contextvars
import logging
import time
import uuid
from collections.abc import AsyncIterator
from typing import Any, Protocol

import httpx
import psycopg
import pytest
from fastapi import FastAPI
from helpers import SERVICE_TOKENS, TENANT_B_HASH, TENANT_B_ID, TENANT_ID, TOKEN_HASH_BY_KIND
from pydantic import BaseModel, SecretStr
from sqlalchemy import text
from sqlalchemy.engine import make_url
from sqlalchemy.ext.asyncio import AsyncConnection, AsyncEngine

from oaf_kernel.context import Actor, TenantContext
from oaf_kernel.db import (
    bind_credential,
    create_engine,
    current_tenant_context,
    no_tenant_transaction,
)
from oaf_kernel.errors import ApiError, install_error_handler
from oaf_kernel.ids import to_uuid
from oaf_kernel.internal import (
    IDEMPOTENCY_TABLE,
    INSTALLATION_TABLE,
    LOGIN_PRIVILEGES,
    TENANT_POLICY,
    ForwardedCall,
    call_deadline,
    contract,
    current_connection,
    current_idempotency_key,
    guard_entries,
    idempotency_key,
    internal_client,
    mount_internal,
    operation,
)
from oaf_kernel.internal.idempotency import CallKey, bound_idempotency_key, lock, request_hash

ORCH = next(t for t, s in SERVICE_TOKENS.items() if s == "orchestrator")
SESSION_A = TOKEN_HASH_BY_KIND["session"]


class Note(BaseModel):
    text: str


class Rotate(BaseModel):
    name: str
    value: SecretStr


class Minted(BaseModel):
    token: SecretStr


class Done(BaseModel):
    text: str
    token: str  # minted by the handler run: equal tokens mean the same run's answer
    tenant: str | None
    actor: str | None


@contract(module="m97", major=1)
class Ledger(Protocol):
    @operation(
        callers=frozenset({"orchestrator"}),
        kinds=frozenset({"session"}),
        mutating=True,
        errors=("request.idempotency_mismatch",),
    )
    async def write(self, request: Note) -> Done: ...

    @operation(
        callers=frozenset({"orchestrator"}),
        kinds=frozenset({"session"}),
        mutating=False,
        errors=(),
    )
    async def read(self, request: Note) -> Done: ...

    @operation(
        callers=frozenset({"orchestrator"}),
        kinds=frozenset({"session"}),
        mutating=True,
        errors=("request.idempotency_mismatch",),
    )
    async def rotate(self, request: Rotate) -> Done: ...

    @operation(
        callers=frozenset({"orchestrator"}),
        kinds=None,
        mutating=True,
        errors=("request.idempotency_mismatch",),
    )
    async def setup(self, request: Note) -> Done: ...

    @operation(
        callers=frozenset({"orchestrator"}),
        kinds=frozenset({"session"}),
        mutating=True,
        errors=(),
        returns_secret=True,
    )
    async def mint(self, request: Rotate) -> Minted: ...

    @operation(
        callers=frozenset({"orchestrator"}),
        kinds=frozenset({"session"}),
        mutating=False,
        errors=(),
    )
    async def peek(self, request: Rotate) -> Minted: ...

    @operation(
        callers=frozenset({"orchestrator"}),
        kinds=frozenset({"session"}),
        mutating=True,
        errors=(),
        deduplicated=False,
    )
    async def teardown(self, request: Note) -> Done: ...


class LedgerImpl:
    """Each run writes one ``effects`` row on the call's own connection and mints a token.

    ``hold`` names the run (1-based) that waits for ``release`` after its write; ``fail`` the run
    that then raises.
    """

    def __init__(self, schema: str) -> None:
        self.schema = schema
        self.calls: list[str] = []
        self.entered = asyncio.Event()
        self.release = asyncio.Event()
        self.hold: int | None = None
        self.fail: int | None = None
        self.bound_inside: list[str | None] = []
        self.secrets_seen: list[str] = []

    async def _apply(self, name: str, text_: str) -> Done:
        self.calls.append(name)
        run = len(self.calls)
        self.bound_inside.append(bound_idempotency_key())
        conn = current_connection.get()
        assert conn is not None
        ctx = current_tenant_context.get()
        token = uuid.uuid4().hex
        await conn.execute(
            text(f"INSERT INTO {self.schema}.effects (tenant, token, note) VALUES (:t, :k, :n)"),
            {"t": ctx.tenant_id if ctx else None, "k": token, "n": text_},
        )
        if run == self.hold:
            self.entered.set()
            async with asyncio.timeout(10):
                await self.release.wait()
        if run == self.fail:
            raise RuntimeError("the handler failed after its write")
        return Done(
            text=text_,
            token=token,
            tenant=ctx.tenant_id if ctx else None,
            actor=ctx.actor.id if ctx else None,
        )

    async def write(self, request: Note) -> Done:
        return await self._apply("write", request.text)

    async def read(self, request: Note) -> Done:
        self.calls.append("read")
        return Done(text=request.text, token="", tenant=None, actor=None)

    async def rotate(self, request: Rotate) -> Done:
        return await self._apply("rotate", request.name)

    async def setup(self, request: Note) -> Done:
        return await self._apply("setup", request.text)

    async def mint(self, request: Rotate) -> Minted:
        self.calls.append("mint")
        self.secrets_seen.append(request.value.get_secret_value())
        return Minted(token=SecretStr(f"brk_{uuid.uuid4().hex}"))

    async def teardown(self, request: Note) -> Done:
        return await self._apply("teardown", request.text)

    async def peek(self, request: Rotate) -> Minted:
        self.calls.append("peek")
        self.secrets_seen.append(request.value.get_secret_value())
        return Minted(token=SecretStr("brk_never_on_the_wire"))


class Resolver:
    """Stands in for M1's resolver; ``actor`` is the actor every credential resolves to."""

    def __init__(self) -> None:
        self.actor = "usr_a"

    async def __call__(self, conn: AsyncConnection, forwarded: ForwardedCall) -> TenantContext:
        return TenantContext(
            tenant_id=forwarded.tenant_id,
            actor=Actor(kind="user", id=self.actor),
            credential=forwarded.kind,
            credential_hash=forwarded.credential_hash,
            source=forwarded.source,
            request_id="req_resolved",
        )


def ctx_for(tenant: str, credential_hash: str) -> TenantContext:
    return TenantContext(
        tenant_id=tenant,
        actor=Actor(kind="user", id="usr_caller"),
        credential="session",
        credential_hash=SecretStr(credential_hash),
        source="ui",
        request_id="req_caller",
    )


CTX_A = ctx_for(TENANT_ID, SESSION_A)
CTX_B = ctx_for(TENANT_B_ID, TENANT_B_HASH)


@pytest.fixture
def app_url(stub_db_url: str, idempotency_login: str, idempotency_schema: str) -> str:
    """The login's URL, with the test's own tables (not the helper's) granted to it as well."""
    s = idempotency_schema
    with psycopg.connect(stub_db_url, autocommit=True) as conn:
        conn.execute(f"CREATE TABLE {s}.effects (tenant text, token text, note text)")
        conn.execute(f"CREATE TABLE {s}.pending (run_id text, step int)")
        conn.execute(f"GRANT SELECT, INSERT ON {s}.effects TO {idempotency_login}")
        conn.execute(f"GRANT SELECT ON {s}.pending TO {idempotency_login}")
    return (
        make_url(stub_db_url)
        .set(username=idempotency_login, password="pw")
        .render_as_string(hide_password=False)
    )


@pytest.fixture
async def app_engine(app_url: str) -> AsyncIterator[AsyncEngine]:
    eng = create_engine(app_url, pool_size=4, max_overflow=0)
    try:
        yield eng
    finally:
        await eng.dispose()


@pytest.fixture
def impl(idempotency_schema: str) -> LedgerImpl:
    return LedgerImpl(idempotency_schema)


@pytest.fixture
def resolver() -> Resolver:
    return Resolver()


def build_app(engine: AsyncEngine, impl: LedgerImpl, resolver: Resolver, schema: str) -> FastAPI:
    app = FastAPI()
    install_error_handler(app)
    mount_internal(
        app,
        "m97",
        1,
        impl,
        Ledger,
        engine=engine,
        context_resolver=resolver,
        idempotency_schema=schema,
    )
    return app


@pytest.fixture
def ledger_app(
    app_engine: AsyncEngine, impl: LedgerImpl, resolver: Resolver, idempotency_schema: str
) -> FastAPI:
    return build_app(app_engine, impl, resolver, idempotency_schema)


class Callee(httpx.AsyncBaseTransport):
    """The app in a context of its own, as in another process: nothing the caller bound leaks in."""

    def __init__(self, app: FastAPI) -> None:
        self.inner = httpx.ASGITransport(app=app, raise_app_exceptions=False)

    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        call = self.inner.handle_async_request(request)
        return await asyncio.create_task(call, context=contextvars.Context())


def client_for(app: FastAPI, transport: httpx.AsyncBaseTransport | None = None) -> Ledger:
    inner = transport or Callee(app)
    return internal_client(Ledger, "http://internal", SecretStr(ORCH), transport=inner)


@pytest.fixture
async def ledger(ledger_app: FastAPI) -> AsyncIterator[Ledger]:
    client = client_for(ledger_app)
    try:
        yield client
    finally:
        await client.aclose()  # type: ignore[attr-defined]


@pytest.fixture
async def raw(ledger_app: FastAPI) -> AsyncIterator[httpx.AsyncClient]:
    """Plain HTTP to the callee, for bodies the typed client would never send."""
    async with httpx.AsyncClient(transport=Callee(ledger_app), base_url="http://internal") as c:
        yield c


def raw_headers(key: str) -> dict[str, str]:
    return {
        "Authorization": f"Service {ORCH}",
        "OAF-On-Behalf-Of": f"{SESSION_A};{TENANT_ID}",
        "OAF-Source": "ui",
        "Idempotency-Key": key,
        "Content-Type": "application/json",
    }


async def write_as(client: Ledger, ctx: TenantContext, key: str, note: str = "x") -> Done:
    with bind_credential(ctx), idempotency_key(key):
        return await client.write(Note(text=note))


def query(url: str, sql: str, params: tuple[Any, ...] = ()) -> list[tuple[Any, ...]]:
    """Read as the database superuser: sees every tenant's rows, so a count here is a total."""
    with psycopg.connect(url, autocommit=True) as conn:
        return list(conn.execute(sql, params).fetchall())


class DropFirstResponse(httpx.AsyncBaseTransport):
    """The callee answers, then the connection drops before the caller reads the answer."""

    def __init__(self, inner: httpx.AsyncBaseTransport) -> None:
        self.inner = inner
        self.dropped = 0

    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        response = await self.inner.handle_async_request(request)
        if self.dropped == 0:
            self.dropped += 1
            await response.aread()
            raise httpx.ReadError("the connection dropped after the callee answered")
        return response


LOCK_QUERY = "SELECT pg_advisory_xact_lock%"


async def wait_until_blocked_on_the_key(stub_db_url: str, role: str) -> int:
    """The pid of a backend of ``role`` waiting for a call's advisory key lock; 5 s at most."""
    sql = (
        "SELECT pid FROM pg_stat_activity WHERE usename = %s AND wait_event_type = 'Lock' "
        "AND wait_event = 'advisory' AND query LIKE %s"
    )
    async with await psycopg.AsyncConnection.connect(stub_db_url, autocommit=True) as conn:
        for _ in range(100):
            cur = await conn.execute(sql, (role, LOCK_QUERY))
            if (row := await cur.fetchone()) is not None:
                return int(row[0])
            await asyncio.sleep(0.05)
    raise AssertionError("no call ever waited on another call's key lock")


async def entered(impl: LedgerImpl) -> None:
    async with asyncio.timeout(5):
        await impl.entered.wait()


def tokens(url: str, schema: str) -> list[tuple[Any, ...]]:
    return query(url, f"SELECT token FROM {schema}.effects ORDER BY token")


# ---- Done when -------------------------------------------------------------------------------


async def test_retry_after_lost_response_runs_once(
    ledger_app: FastAPI, impl: LedgerImpl, stub_db_url: str, idempotency_schema: str
) -> None:
    dropping = DropFirstResponse(Callee(ledger_app))
    client = client_for(ledger_app, dropping)
    try:
        with bind_credential(CTX_A), idempotency_key("run_1:step_2:write"):
            with pytest.raises(httpx.ReadError):
                await client.write(Note(text="pay"))  # committed; the answer is lost
            again = await client.write(Note(text="pay"))  # the caller's retry, same key
    finally:
        await client.aclose()  # type: ignore[attr-defined]
    assert dropping.dropped == 1
    assert impl.calls == ["write"]
    assert tokens(stub_db_url, idempotency_schema) == [(again.token,)]  # the first run's answer
    assert again.tenant == TENANT_ID and again.text == "pay"


async def test_mutating_call_without_bound_key_raises() -> None:
    sent: list[httpx.Request] = []

    def respond(request: httpx.Request) -> httpx.Response:
        sent.append(request)
        return httpx.Response(200, json={"text": "r", "token": "t", "tenant": None, "actor": None})

    client = internal_client(
        Ledger, "http://callee", SecretStr(ORCH), transport=httpx.MockTransport(respond)
    )
    with bind_credential(CTX_A):
        with pytest.raises(TypeError):
            await client.write(Note(text="x"))
        # A key the server bound for its own handler is not the caller's key.
        inbound = current_idempotency_key.set("inbound-key")
        try:
            with pytest.raises(TypeError):
                await client.write(Note(text="x"))
        finally:
            current_idempotency_key.reset(inbound)
        assert sent == []  # refused before anything was sent
        await client.read(Note(text="x"))  # a non-mutating call needs no key
        with idempotency_key("run_1:step_1:write"):
            await client.write(Note(text="x"))
    with pytest.raises(TypeError):
        await client.setup(Note(text="x"))  # no-tenant mutating operations too
    assert [r.url.path for r in sent] == ["/internal/m97/v1/read", "/internal/m97/v1/write"]
    assert "Idempotency-Key" not in sent[0].headers
    assert sent[1].headers["Idempotency-Key"] == "run_1:step_1:write"


async def test_same_key_different_body_is_422(
    ledger: Ledger, impl: LedgerImpl, stub_db_url: str, idempotency_schema: str
) -> None:
    first = await write_as(ledger, CTX_A, "k-body", "one")
    with pytest.raises(ApiError) as refused:
        await write_as(ledger, CTX_A, "k-body", "two")
    assert (refused.value.code, refused.value.status) == ("request.idempotency_mismatch", 422)
    assert impl.calls == ["write"]  # refused before the handler
    assert tokens(stub_db_url, idempotency_schema) == [(first.token,)]
    # The original request still replays: the refusal changed nothing.
    assert await write_as(ledger, CTX_A, "k-body", "one") == first


async def test_concurrent_duplicate(
    ledger: Ledger, impl: LedgerImpl, stub_db_url: str, idempotency_login: str
) -> None:
    """The duplicate waits on the first call's key lock and never runs its handler; it answers
    with the first call's committed response."""
    impl.hold = 1
    first = asyncio.create_task(write_as(ledger, CTX_A, "k-race"))
    await entered(impl)
    second = asyncio.create_task(write_as(ledger, CTX_A, "k-race"))
    await wait_until_blocked_on_the_key(stub_db_url, idempotency_login)
    assert not second.done()
    impl.release.set()
    async with asyncio.timeout(10):
        a, b = await asyncio.gather(first, second)
    assert a == b
    assert impl.calls == ["write"]  # the duplicate's handler never ran


async def test_concurrent_duplicate_runs_when_the_first_rolls_back(
    ledger: Ledger,
    impl: LedgerImpl,
    stub_db_url: str,
    idempotency_login: str,
    idempotency_schema: str,
) -> None:
    impl.hold = impl.fail = 1
    first = asyncio.create_task(write_as(ledger, CTX_A, "k-rollback"))
    await entered(impl)
    second = asyncio.create_task(write_as(ledger, CTX_A, "k-rollback"))
    await wait_until_blocked_on_the_key(stub_db_url, idempotency_login)
    assert impl.calls == ["write"]
    impl.release.set()  # the first run fails now and rolls back, releasing the key
    async with asyncio.timeout(10):
        results = await asyncio.gather(first, second, return_exceptions=True)
    assert isinstance(results[0], ApiError) and results[0].status == 500
    assert isinstance(results[1], Done)
    assert impl.calls == ["write", "write"]
    assert tokens(stub_db_url, idempotency_schema) == [(results[1].token,)]
    assert await write_as(ledger, CTX_A, "k-rollback") == results[1]  # its row is the one


async def test_concurrent_duplicate_past_its_deadline_is_504(
    ledger: Ledger,
    impl: LedgerImpl,
    stub_db_url: str,
    idempotency_login: str,
    idempotency_schema: str,
) -> None:
    impl.hold = 1
    first = asyncio.create_task(write_as(ledger, CTX_A, "k-slow"))
    await entered(impl)

    async def bounded() -> Done:
        token = call_deadline.set(time.time() + 1.0)
        try:
            return await write_as(ledger, CTX_A, "k-slow")
        finally:
            call_deadline.reset(token)

    late = asyncio.create_task(bounded())
    # It is waiting on the first call's key lock, not on anything else, while its deadline runs out.
    await wait_until_blocked_on_the_key(stub_db_url, idempotency_login)
    with pytest.raises(ApiError) as refused:
        async with asyncio.timeout(5):
            await late
    assert (refused.value.code, refused.value.status) == ("platform.deadline_exceeded", 504)
    assert impl.calls == ["write"]
    impl.release.set()
    done = await first
    assert tokens(stub_db_url, idempotency_schema) == [(done.token,)]
    assert await write_as(ledger, CTX_A, "k-slow") == done  # after the wait, a retry replays


async def test_key_lock_bounds_its_wait_in_the_database(app_engine: AsyncEngine) -> None:
    """With no asyncio deadline around it, the database itself stops the wait (lock_timeout)."""
    call = CallKey(
        service="orchestrator",
        operation="/internal/m97/v1/setup",
        key="k-bound",
        request_hash=request_hash(b'{"text":"x"}'),
        tenant=None,
        actor_id=None,
    )
    async with no_tenant_transaction(app_engine) as holder:
        await lock(holder, call, wait=None)
        started = time.monotonic()
        with pytest.raises(ApiError) as late:
            # The outer bound only turns a wait that never ends into a failure (TimeoutError).
            async with asyncio.timeout(5), no_tenant_transaction(app_engine) as waiter:
                await lock(waiter, call, wait=0.3)
        waited = time.monotonic() - started
        await holder.rollback()
    assert (late.value.code, late.value.status) == ("platform.deadline_exceeded", 504)
    assert 0.25 <= waited < 3


async def test_row_inserted_in_handler_transaction(
    ledger: Ledger, impl: LedgerImpl, stub_db_url: str, idempotency_schema: str
) -> None:
    s = idempotency_schema
    done = await write_as(ledger, CTX_A, "k-tx")
    # One transaction wrote both: the handler's row and the call's record carry the same xmin.
    ((effect_xid,),) = query(stub_db_url, f"SELECT xmin::text FROM {s}.effects")
    rows = query(
        stub_db_url,
        f"SELECT xmin::text, tenant_id, actor_id, response_json FROM {s}.{IDEMPOTENCY_TABLE}",
    )
    assert rows == [(effect_xid, to_uuid(TENANT_ID, "ten"), "usr_a", done.model_dump(mode="json"))]

    # A handler that fails takes nothing with it, so the retry runs.
    impl.fail = 2
    with pytest.raises(ApiError) as failed:
        await write_as(ledger, CTX_A, "k-tx-fail")
    assert failed.value.status == 500
    assert (
        query(stub_db_url, f"SELECT 1 FROM {s}.{IDEMPOTENCY_TABLE} WHERE key = 'k-tx-fail'") == []
    )
    retried = await write_as(ledger, CTX_A, "k-tx-fail")
    assert impl.calls == ["write", "write", "write"]
    assert tokens(stub_db_url, s) == sorted([(done.token,), (retried.token,)])


async def test_restart_derived_key_replays_with_a_fresh_client(
    app_engine: AsyncEngine,
    resolver: Resolver,
    idempotency_schema: str,
    stub_db_url: str,
) -> None:
    """A key derived from the caller's stored work is the same after a restart of either side."""
    s = idempotency_schema
    with psycopg.connect(stub_db_url, autocommit=True) as conn:
        conn.execute(f"INSERT INTO {s}.pending VALUES ('run_7', 3)")

    def derive_key() -> str:
        ((run_id, step),) = query(stub_db_url, f"SELECT run_id, step FROM {s}.pending")
        return f"{run_id}:{step}:write"

    before = LedgerImpl(s)
    client = client_for(build_app(app_engine, before, resolver, s))
    try:
        first = await write_as(client, CTX_A, derive_key())
    finally:
        await client.aclose()  # type: ignore[attr-defined]

    after = LedgerImpl(s)  # a new process on both sides: nothing carried over in memory
    client = client_for(build_app(app_engine, after, resolver, s))
    try:
        again = await write_as(client, CTX_A, derive_key())
    finally:
        await client.aclose()  # type: ignore[attr-defined]
    assert derive_key() == "run_7:3:write"
    assert again == first
    assert before.calls == ["write"] and after.calls == []
    assert len(query(stub_db_url, f"SELECT 1 FROM {s}.effects")) == 1


# ---- what the request hash is taken from -------------------------------------------------------


async def test_bodies_differing_only_in_a_masked_or_dropped_field_are_a_mismatch(
    raw: httpx.AsyncClient, impl: LedgerImpl
) -> None:
    # A SecretStr dumps to the same mask whatever its value; an extra field is dropped by the
    # model. Neither may make two requests look the same.
    first = await raw.post(
        "/internal/m97/v1/rotate", content=b'{"name":"n","value":"s1"}', headers=raw_headers("k-s")
    )
    other_secret = await raw.post(
        "/internal/m97/v1/rotate", content=b'{"name":"n","value":"s2"}', headers=raw_headers("k-s")
    )
    await raw.post("/internal/m97/v1/write", content=b'{"text":"x"}', headers=raw_headers("k-e"))
    extra = await raw.post(
        "/internal/m97/v1/write", content=b'{"text":"x","more":1}', headers=raw_headers("k-e")
    )
    assert first.status_code == 200
    assert (other_secret.status_code, other_secret.json()["error"]["code"]) == (
        422,
        "request.idempotency_mismatch",
    )
    assert (extra.status_code, extra.json()["error"]["code"]) == (
        422,
        "request.idempotency_mismatch",
    )
    assert impl.calls == ["rotate", "write"]


async def test_bodies_equal_after_canonicalisation_replay(
    raw: httpx.AsyncClient, impl: LedgerImpl
) -> None:
    first = await raw.post(
        "/internal/m97/v1/rotate", content=b'{"name":"n","value":"s1"}', headers=raw_headers("k-c")
    )
    reordered = await raw.post(
        "/internal/m97/v1/rotate",
        content=b'{ "value" : "s1",\n  "name": "n" }',
        headers=raw_headers("k-c"),
    )
    assert first.status_code == reordered.status_code == 200
    assert reordered.json() == first.json() and impl.calls == ["rotate"]


def test_request_hash_keeps_every_number_literal() -> None:
    # Equal as binary floats, different as sent: they must not be one request.
    assert 9007199254740992.0 == 9007199254740993.0
    assert request_hash(b'{"n": 9007199254740992.0}') != request_hash(b'{"n": 9007199254740993.0}')
    assert request_hash(b'{"n": 12345678901234567890}') != request_hash(
        b'{"n": 12345678901234567891}'
    )
    # Documented: a number is its literal, so 1.0 and 1.00 (and 1) are different requests.
    assert request_hash(b'{"n": 1.0}') != request_hash(b'{"n": 1.00}')
    assert request_hash(b'{"n": 1}') != request_hash(b'{"n": 1.0}')
    # The same literal still hashes alike whatever the spacing and key order around it.
    assert request_hash(b'{"n": 1.50, "m": [2e3]}') == request_hash(b'{"m":[2e3],"n":1.50}')


async def test_a_number_differing_beyond_float_precision_is_a_mismatch(
    raw: httpx.AsyncClient, impl: LedgerImpl
) -> None:
    first = await raw.post(
        "/internal/m97/v1/write",
        content=b'{"text":"x","n":9007199254740992.0}',
        headers=raw_headers("k-num"),
    )
    other = await raw.post(
        "/internal/m97/v1/write",
        content=b'{"text":"x","n":9007199254740993.0}',
        headers=raw_headers("k-num"),
    )
    assert first.status_code == 200
    assert (other.status_code, other.json()["error"]["code"]) == (
        422,
        "request.idempotency_mismatch",
    )
    assert impl.calls == ["write"]


def test_request_hash_is_canonical_json_of_the_raw_body() -> None:
    assert request_hash(b'{"a": 1, "b": [1, 2]}') == request_hash(b'{"b":[1,2],"a":1}')
    assert request_hash(b'{"a": 1}') != request_hash(b'{"a": 2}')
    assert request_hash(b'{"a": 1}') != request_hash(b'{"a": 1, "c": null}')
    assert request_hash('{"é": "ü"}'.encode()) == request_hash('{ "é" : "ü" }'.encode())
    assert request_hash(b'{"a": "x"}') != request_hash(b'{"a": ["x"]}')
    assert len(request_hash(b"{}")) == 64


# ---- a caller's bound key and the handler ------------------------------------------------------


async def test_a_bound_key_does_not_reach_the_handler_in_process(
    ledger_app: FastAPI, impl: LedgerImpl
) -> None:
    # The plain ASGI transport runs the app in the caller's own context, as an in-process mount
    # would; the caller's key must still not become the handler's.
    client = internal_client(
        Ledger,
        "http://internal",
        SecretStr(ORCH),
        transport=httpx.ASGITransport(app=ledger_app, raise_app_exceptions=False),
    )
    try:
        with idempotency_key("outer"):
            await client.setup(Note(text="x"))
            assert bound_idempotency_key() == "outer"  # restored for the caller afterwards
    finally:
        await client.aclose()  # type: ignore[attr-defined]
    assert impl.bound_inside == [None]


# ---- operations that return a secret (ADR 0020 amendment 7) ------------------------------------


async def test_returns_secret_operation_is_never_deduplicated(
    ledger: Ledger, impl: LedgerImpl, stub_db_url: str, idempotency_schema: str
) -> None:
    with bind_credential(CTX_A), idempotency_key("run_1:broker"):
        first = await ledger.mint(Rotate(name="n", value=SecretStr("s")))
        again = await ledger.mint(Rotate(name="n", value=SecretStr("s")))  # a retry mints again
    assert impl.calls == ["mint", "mint"]
    assert first.token.get_secret_value() != again.token.get_secret_value()
    for table in (IDEMPOTENCY_TABLE, INSTALLATION_TABLE):
        assert query(stub_db_url, f"SELECT 1 FROM {idempotency_schema}.{table}") == []
    # A deduplicated operation on the same tables does store its row: the absence above is real.
    await write_as(ledger, CTX_A, "run_1:write")
    assert len(query(stub_db_url, f"SELECT 1 FROM {idempotency_schema}.{IDEMPOTENCY_TABLE}")) == 1


async def test_returns_secret_operation_sends_its_secret_unmasked(
    ledger: Ledger, impl: LedgerImpl
) -> None:
    with bind_credential(CTX_A), idempotency_key("run_2:broker"):
        minted = await ledger.mint(Rotate(name="n", value=SecretStr("plain-in")))
        peeked = await ledger.peek(Rotate(name="n", value=SecretStr("plain-in")))
    assert minted.token.get_secret_value().startswith("brk_")  # the real value, both ways
    # Every other operation keeps masking, in both directions.
    assert peeked.token.get_secret_value() == "**********"
    assert impl.secrets_seen == ["plain-in", "**********"]


async def test_returns_secret_call_is_never_logged(
    ledger: Ledger, impl: LedgerImpl, caplog: pytest.LogCaptureFixture
) -> None:
    with caplog.at_level(logging.DEBUG):
        with bind_credential(CTX_A), idempotency_key("run_3:broker"):
            minted = await ledger.mint(Rotate(name="n", value=SecretStr("in-secret-42")))
    assert impl.secrets_seen == ["in-secret-42"]  # it did cross the wire
    out = minted.token.get_secret_value()
    logged = "\n".join(f"{r.getMessage()} {r.args!r} {r.__dict__!r}" for r in caplog.records)
    assert "in-secret-42" not in logged and out not in logged


async def test_a_contract_whose_only_mutating_operation_returns_a_secret_needs_no_schema() -> None:
    @contract(module="m96", major=1)
    class Broker(Protocol):
        @operation(
            callers=frozenset({"orchestrator"}),
            kinds=frozenset({"run"}),
            mutating=True,
            errors=(),
            returns_secret=True,
        )
        async def issue(self, request: Note) -> Minted: ...

    class BrokerImpl:
        async def issue(self, request: Note) -> Minted:
            return Minted(token=SecretStr("t"))

    eng = create_engine("postgresql://nobody@127.0.0.1:9/none", pool_size=1, max_overflow=0)
    try:
        mount_internal(
            FastAPI(), "m96", 1, BrokerImpl(), Broker, engine=eng, context_resolver=Resolver()
        )
    finally:
        await eng.dispose()
    with pytest.raises(ValueError):
        operation(
            callers=frozenset({"x"}),
            kinds=None,
            mutating=True,
            errors=(),
            returns_secret="yes",  # type: ignore[arg-type]
        )


# ---- mutating operations declared deduplicated=False ------------------------------------------


async def test_a_not_deduplicated_operation_runs_again_and_stores_no_row(
    ledger: Ledger, impl: LedgerImpl, stub_db_url: str, idempotency_schema: str
) -> None:
    with bind_credential(CTX_A), idempotency_key("run_1:stop"):
        first = await ledger.teardown(Note(text="x"))
        again = await ledger.teardown(Note(text="x"))  # same key: runs again, no stored answer
    assert impl.calls == ["teardown", "teardown"]
    assert first.token != again.token
    for table in (IDEMPOTENCY_TABLE, INSTALLATION_TABLE):
        assert query(stub_db_url, f"SELECT 1 FROM {idempotency_schema}.{table}") == []
    # A deduplicated operation on the same tables does store its row: the absence above is real.
    await write_as(ledger, CTX_A, "run_1:write")
    assert len(query(stub_db_url, f"SELECT 1 FROM {idempotency_schema}.{IDEMPOTENCY_TABLE}")) == 1


async def test_a_not_deduplicated_operation_still_needs_a_key(ledger: Ledger) -> None:
    with bind_credential(CTX_A), pytest.raises(TypeError):
        await ledger.teardown(Note(text="x"))


async def test_a_contract_whose_only_mutating_operation_is_not_deduplicated_needs_no_schema() -> (
    None
):
    @contract(module="m95", major=1)
    class Stopper(Protocol):
        @operation(
            callers=frozenset({"orchestrator"}),
            kinds=frozenset({"run"}),
            mutating=True,
            errors=(),
            deduplicated=False,
        )
        async def stop(self, request: Note) -> Note: ...

    class StopperImpl:
        async def stop(self, request: Note) -> Note:
            return request

    eng = create_engine("postgresql://nobody@127.0.0.1:9/none", pool_size=1, max_overflow=0)
    try:
        mount_internal(
            FastAPI(), "m95", 1, StopperImpl(), Stopper, engine=eng, context_resolver=Resolver()
        )
    finally:
        await eng.dispose()
    with pytest.raises(ValueError):  # a read is never deduplicated: the flag would mean nothing
        operation(
            callers=frozenset({"x"}), kinds=None, mutating=False, errors=(), deduplicated=False
        )
    with pytest.raises(ValueError):
        operation(
            callers=frozenset({"x"}),
            kinds=None,
            mutating=True,
            errors=(),
            deduplicated="no",  # type: ignore[arg-type]
        )


# ---- tenant and actor (ADR 0020 amendment 7) ---------------------------------------------------


async def test_idempotency_key_never_replays_across_tenants(
    ledger: Ledger,
    impl: LedgerImpl,
    stub_db_url: str,
    idempotency_login: str,
    idempotency_schema: str,
) -> None:
    # The wall is in force for this login: it is no superuser and cannot bypass the policy.
    ((superuser, bypass),) = query(
        stub_db_url,
        "SELECT rolsuper, rolbypassrls FROM pg_roles WHERE rolname = %s",
        (idempotency_login,),
    )
    assert (superuser, bypass) == (False, False)
    a = await write_as(ledger, CTX_A, "k-shared")
    b = await write_as(ledger, CTX_B, "k-shared")  # same key, same body, other tenant
    assert impl.calls == ["write", "write"]
    assert (a.tenant, b.tenant) == (TENANT_ID, TENANT_B_ID) and a.token != b.token
    rows = query(
        stub_db_url,
        f"SELECT tenant_id FROM {idempotency_schema}.{IDEMPOTENCY_TABLE} ORDER BY tenant_id",
    )
    assert rows == sorted([(to_uuid(TENANT_ID, "ten"),), (to_uuid(TENANT_B_ID, "ten"),)])
    # Each tenant replays its own.
    assert await write_as(ledger, CTX_B, "k-shared") == b
    assert await write_as(ledger, CTX_A, "k-shared") == a
    assert impl.calls == ["write", "write"]


async def test_idempotency_same_tenant_other_actor_is_mismatch(
    ledger: Ledger, impl: LedgerImpl, resolver: Resolver
) -> None:
    first = await write_as(ledger, CTX_A, "k-actor")
    resolver.actor = "usr_other"
    with pytest.raises(ApiError) as refused:
        await write_as(ledger, CTX_A, "k-actor")
    assert (refused.value.code, refused.value.status) == ("request.idempotency_mismatch", 422)
    assert impl.calls == ["write"]
    resolver.actor = "usr_a"
    assert await write_as(ledger, CTX_A, "k-actor") == first


async def test_no_tenant_operation_replays_from_the_installation_table(
    ledger: Ledger, impl: LedgerImpl, stub_db_url: str, idempotency_schema: str
) -> None:
    with idempotency_key("install:setup:1"):
        first = await ledger.setup(Note(text="init"))
        again = await ledger.setup(Note(text="init"))
        with pytest.raises(ApiError) as refused:
            await ledger.setup(Note(text="other"))
    assert again == first and impl.calls == ["setup"]
    assert refused.value.code == "request.idempotency_mismatch"
    rows = query(
        stub_db_url,
        f"SELECT key, response_json FROM {idempotency_schema}.{INSTALLATION_TABLE}",
    )
    assert rows == [("install:setup:1", first.model_dump(mode="json"))]
    tenant_rows = f"SELECT 1 FROM {idempotency_schema}.{IDEMPOTENCY_TABLE}"
    assert query(stub_db_url, tenant_rows) == []


# ---- the helper's tables ----------------------------------------------------------------------


def test_helper_tables_carry_the_pinned_policy_and_grants(
    stub_db_url: str, idempotency_schema: str, idempotency_login: str
) -> None:
    s = idempotency_schema
    pins = guard_entries(s, idempotency_login)
    assert (pins.tenant_table, pins.installation_table) == (
        f"{s}.{IDEMPOTENCY_TABLE}",
        f"{s}.{INSTALLATION_TABLE}",
    )
    policies = query(
        stub_db_url,
        "SELECT permissive, roles::text[], cmd, qual, with_check FROM pg_policies "
        "WHERE schemaname = %s AND tablename = %s",
        (s, IDEMPOTENCY_TABLE),
    )
    assert policies == [("PERMISSIVE", ["public"], "ALL", pins.tenant_policy, pins.tenant_policy)]
    assert pins.tenant_policy == TENANT_POLICY
    rls = query(
        stub_db_url,
        "SELECT c.relname, c.relrowsecurity, c.relforcerowsecurity FROM pg_class c "
        "JOIN pg_namespace n ON n.oid = c.relnamespace WHERE n.nspname = %s AND c.relkind = 'r' "
        "AND c.relname IN (%s, %s) ORDER BY 1",
        (s, IDEMPOTENCY_TABLE, INSTALLATION_TABLE),
    )
    assert rls == [(IDEMPOTENCY_TABLE, True, True), (INSTALLATION_TABLE, False, False)]
    keys = query(
        stub_db_url,
        "SELECT c.conrelid::regclass::text, array_agg(a.attname::text ORDER BY k.ord) "
        "FROM pg_constraint c CROSS JOIN LATERAL unnest(c.conkey) WITH ORDINALITY k(attnum, ord) "
        "JOIN pg_attribute a ON a.attrelid = c.conrelid AND a.attnum = k.attnum "
        "WHERE c.contype = 'p' AND c.connamespace = %s::regnamespace GROUP BY 1 ORDER BY 1",
        (s,),
    )
    assert keys == [
        (f"{s}.{IDEMPOTENCY_TABLE}", ["tenant_id", "service", "operation", "key"]),
        (f"{s}.{INSTALLATION_TABLE}", ["service", "operation", "key"]),
    ]
    installation_columns = query(
        stub_db_url,
        "SELECT column_name FROM information_schema.columns "
        "WHERE table_schema = %s AND table_name = %s ORDER BY ordinal_position",
        (s, INSTALLATION_TABLE),
    )
    assert ("tenant_id",) not in installation_columns and ("actor_id",) not in installation_columns
    # Privileges, from the catalog (no row policy reaches it): the login holds SELECT and INSERT on
    # both tables, PUBLIC and every other role nothing; the owner (who ran the helper) aside.
    for table in (IDEMPOTENCY_TABLE, INSTALLATION_TABLE):
        acl = query(
            stub_db_url,
            "SELECT CASE WHEN a.grantee = 0 THEN 'PUBLIC' ELSE a.grantee::regrole::text END, "
            "a.privilege_type FROM pg_class c CROSS JOIN LATERAL aclexplode(c.relacl) a "
            "WHERE c.oid = %s::regclass AND a.grantee <> c.relowner ORDER BY 1, 2",
            (f"{s}.{table}",),
        )
        assert acl == sorted((idempotency_login, p) for p in pins.login_privileges), table
    assert pins.login_privileges == LOGIN_PRIVILEGES == frozenset({"SELECT", "INSERT"})


# ---- no database -------------------------------------------------------------------------------


@pytest.mark.parametrize("bad", ["", "has space", "x" * 256, "clé", "tab\there"])
def test_idempotency_key_refuses_a_malformed_key(bad: str) -> None:
    with pytest.raises(ValueError):
        with idempotency_key(bad):
            pass


async def test_idempotency_key_nests_and_restores() -> None:
    assert bound_idempotency_key() is None
    with idempotency_key("outer"):
        with idempotency_key("inner"):
            assert bound_idempotency_key() == "inner"
        assert bound_idempotency_key() == "outer"
    assert bound_idempotency_key() is None


async def test_mount_refuses_a_mutating_contract_without_a_schema() -> None:
    eng = create_engine("postgresql://nobody@127.0.0.1:9/none", pool_size=1, max_overflow=0)
    impl = LedgerImpl("m97_unused")
    try:
        with pytest.raises(ValueError, match="idempotency_schema"):
            mount_internal(
                FastAPI(), "m97", 1, impl, Ledger, engine=eng, context_resolver=Resolver()
            )
        for bad in ("public", "M97_x", "m97_x; DROP TABLE y"):
            with pytest.raises(ValueError):
                mount_internal(
                    FastAPI(),
                    "m97",
                    1,
                    impl,
                    Ledger,
                    engine=eng,
                    context_resolver=Resolver(),
                    idempotency_schema=bad,
                )
    finally:
        await eng.dispose()


def test_helper_refuses_names_that_are_not_identifiers() -> None:
    from oaf_kernel.internal import idempotency_tables_sql

    for schema, login in (("public", "oaf_app"), ("m97_x", "oaf_app; DROP ROLE x"), ("m97_x", "")):
        with pytest.raises(ValueError):
            idempotency_tables_sql(schema, login)
    assert idempotency_tables_sql("m97_x", "oaf_app")[-1] == (
        "GRANT INSERT, SELECT ON m97_x.oaf_internal_idempotency, "
        "m97_x.oaf_internal_idempotency_installation TO oaf_app"
    )
