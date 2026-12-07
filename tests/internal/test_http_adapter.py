# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""The internal-call adapter (ADR 0020): server mount and typed client from one declaration."""

import asyncio
import json
import math
import sys
import time
import traceback
from collections.abc import AsyncIterator
from typing import Any, Protocol

import httpx
import pytest
from fastapi import FastAPI
from helpers import (
    SERVICE_TOKENS,
    TENANT_B_HASH,
    TENANT_B_ID,
    TENANT_ID,
    TOKEN_HASH_BY_KIND,
)
from pydantic import BaseModel, SecretStr, ValidationError
from sqlalchemy import event, text
from sqlalchemy.ext.asyncio import AsyncConnection, AsyncEngine

from oaf_kernel.context import Actor, TenantContext
from oaf_kernel.db import bind_credential, create_engine, current_tenant_context
from oaf_kernel.errors import ApiError, install_error_handler
from oaf_kernel.internal import (
    ForwardedCall,
    ServiceLookupError,
    call_deadline,
    call_traceparent,
    contract,
    current_connection,
    current_idempotency_key,
    current_service,
    declared_operations,
    idempotency_key,
    internal_client,
    mount_internal,
    operation,
    operation_path,
)
from oaf_kernel.internal.identity import format_deadline, parse_deadline
from oaf_kernel.logmask import MaskingFilter

ORCH = "svc-token-orchestrator-0001"
RUNNER = "svc-token-runner-0001"


class Req(BaseModel):
    text: str


class Resp(BaseModel):
    text: str
    tenant: str | None = None
    kind: str | None = None


class Empty(BaseModel):
    pass


class Probe(BaseModel):
    scope_hash: str
    scope_tenant: str
    ctx_tenant: str


@contract(module="m99", major=1)
class Demo(Protocol):
    @operation(
        callers=frozenset({"orchestrator", "runner"}),
        kinds=frozenset({"session"}),
        mutating=False,
        errors=("tenant.not_found",),
    )
    async def read(self, request: Req) -> Resp: ...

    @operation(
        callers=frozenset({"orchestrator"}),
        kinds=frozenset({"session", "job"}),
        mutating=True,
        errors=(),
    )
    async def write(self, request: Req) -> Resp: ...

    @operation(
        callers=frozenset({"runner"}),
        kinds=frozenset({"session"}),
        mutating=False,
        errors=(),
    )
    async def runner_only(self, request: Req) -> Resp: ...

    @operation(
        callers=frozenset({"orchestrator"}),
        kinds=frozenset({"session", "api_key", "run", "job"}),
        mutating=False,
        errors=(),
    )
    async def any_kind(self, request: Req) -> Resp: ...

    @operation(
        callers=frozenset({"orchestrator"}),
        kinds=frozenset({"session"}),
        mutating=False,
        errors=(),
    )
    async def probe(self, request: Empty) -> Probe: ...

    @operation(callers=frozenset({"orchestrator"}), kinds=None, mutating=False, errors=())
    async def health(self, request: Empty) -> Resp: ...


class Impl:
    def __init__(self) -> None:
        self.calls: list[str] = []
        self.seen: dict[str, Any] = {}
        self.delay = 0.0
        self.barrier: asyncio.Barrier | None = None
        self.read_hook: Any = None

    def _record(self, name: str) -> None:
        self.calls.append(name)
        ctx = current_tenant_context.get()
        self.seen[name] = {
            "ctx": ctx,
            "conn": current_connection.get(),
            "service": current_service.get(),
            "key": current_idempotency_key.get(),
            "deadline": call_deadline.get(),
            "traceparent": call_traceparent.get(),
        }

    async def read(self, request: Req) -> Resp:
        self._record("read")
        ctx = current_tenant_context.get()
        assert ctx is not None
        if self.delay:
            await asyncio.sleep(self.delay)
        if self.read_hook is not None:
            await self.read_hook(request)
        return Resp(text=request.text, tenant=ctx.tenant_id, kind=ctx.credential)

    async def any_kind(self, request: Req) -> Resp:
        self._record("any_kind")
        ctx = current_tenant_context.get()
        assert ctx is not None
        return Resp(text=request.text, tenant=ctx.tenant_id, kind=ctx.credential)

    async def probe(self, request: Empty) -> Probe:
        self._record("probe")
        ctx = current_tenant_context.get()
        conn = current_connection.get()
        assert ctx is not None and conn is not None
        if self.barrier is not None:
            async with asyncio.timeout(5):
                await self.barrier.wait()  # both calls are inside their handlers from here on
        row = (
            await conn.execute(
                text(
                    "SELECT current_setting('app.credential_hash', true),"
                    " current_setting('app.tenant_id', true)"
                )
            )
        ).one()
        return Probe(scope_hash=row[0], scope_tenant=row[1], ctx_tenant=ctx.tenant_id)

    async def write(self, request: Req) -> Resp:
        self._record("write")
        return Resp(text=request.text)

    async def runner_only(self, request: Req) -> Resp:
        self._record("runner_only")
        return Resp(text=request.text)

    async def health(self, request: Empty) -> Resp:
        self._record("health")
        return Resp(text="ok")


@pytest.fixture
async def pool(stub_db_url: str) -> AsyncIterator[AsyncEngine]:
    eng = create_engine(stub_db_url, pool_size=5, max_overflow=0)
    try:
        yield eng
    finally:
        await eng.dispose()


@pytest.fixture
def impl() -> Impl:
    return Impl()


@pytest.fixture
def masking() -> MaskingFilter:
    return MaskingFilter()


class StubResolver:
    """Stands in for M1's resolver: the actor comes from here, never from the adapter."""

    def __init__(self) -> None:
        self.calls: list[ForwardedCall] = []
        self.bound_during_call: list[TenantContext | None] = []
        self.override: Any = None

    async def __call__(self, conn: AsyncConnection, forwarded: ForwardedCall) -> TenantContext:
        self.calls.append(forwarded)
        self.bound_during_call.append(current_tenant_context.get())
        await conn.execute(text("SELECT 1"))
        ctx = TenantContext(
            tenant_id=forwarded.tenant_id,
            actor=Actor(kind="user", id="usr_resolved"),
            credential=forwarded.kind,
            credential_hash=forwarded.credential_hash,
            source=forwarded.source,
            request_id="req_resolved",
        )
        return ctx if self.override is None else self.override(ctx)


class FakeClock:
    """Unix seconds the adapter measures ``OAF-Deadline`` against; only the test moves it."""

    def __init__(self) -> None:
        self.now = 1_800_000_000.0

    def __call__(self) -> float:
        return self.now

    def advance(self, seconds: float) -> None:
        self.now += seconds


@pytest.fixture
def clock() -> FakeClock:
    return FakeClock()


@pytest.fixture
def resolver() -> StubResolver:
    return StubResolver()


@pytest.fixture
def internal_app(
    pool: AsyncEngine,
    impl: Impl,
    masking: MaskingFilter,
    resolver: StubResolver,
    clock: FakeClock,
    idempotency_schema: str,
) -> FastAPI:
    app = FastAPI()
    install_error_handler(app)
    mount_internal(
        app,
        "m99",
        1,
        impl,
        Demo,
        engine=pool,
        context_resolver=resolver,
        masking_filter=masking,
        clock=clock,
        idempotency_schema=idempotency_schema,
    )
    return app


@pytest.fixture
def handler_calls(impl: Impl) -> list[str]:
    return impl.calls


@pytest.fixture
async def http(internal_app: FastAPI) -> AsyncIterator[httpx.AsyncClient]:
    transport = httpx.ASGITransport(app=internal_app)
    async with httpx.AsyncClient(transport=transport, base_url="http://internal") as c:
        yield c


def behalf(kind: str, tenant: str = TENANT_ID) -> str:
    return f"{TOKEN_HASH_BY_KIND[kind]};{tenant}"


def headers(token: str | None = ORCH, kind: str | None = "session", **extra: str) -> dict[str, str]:
    h = dict(extra)
    if token is not None:
        h["Authorization"] = f"Service {token}"
    if kind is not None:
        h["OAF-On-Behalf-Of"] = behalf(kind)
        h.setdefault("OAF-Source", "ui")
    return h


async def warm(http: httpx.AsyncClient) -> None:
    """One ordinary call, so the deadline tests below time the call and not the first connect."""
    assert (await http.post(READ, json={"text": "w"}, headers=headers())).status_code == 200


def code_of(r: httpx.Response) -> str:
    return str(r.json()["error"]["code"])


READ = "/internal/m99/v1/read"
WRITE = "/internal/m99/v1/write"
# The idempotency schema of apps whose tests never call a mutating operation: mounting needs one,
# and nothing is written to it.
UNUSED_SCHEMA = "m99_unused"


async def test_happy_path_runs_handler_in_the_forwarded_scope(
    http: httpx.AsyncClient, impl: Impl
) -> None:
    r = await http.post(READ, json={"text": "hi"}, headers=headers())
    assert r.status_code == 200, r.text
    assert r.json() == {"text": "hi", "tenant": TENANT_ID, "kind": "session"}
    seen = impl.seen["read"]
    assert seen["service"] == "orchestrator" and seen["conn"] is not None
    assert current_tenant_context.get() is None and current_connection.get() is None


async def test_disallowed_kind_refused_before_handler_runs(
    http: httpx.AsyncClient, handler_calls: list[str]
) -> None:
    r = await http.post(READ, json={"text": "hi"}, headers=headers(kind="job"))
    assert r.status_code == 403
    assert code_of(r) == "auth.credential_kind_not_accepted" and handler_calls == []


async def test_missing_forwarded_credential_refused_before_handler_runs(
    http: httpx.AsyncClient, handler_calls: list[str]
) -> None:
    r = await http.post(READ, json={"text": "hi"}, headers=headers(kind=None))
    assert r.status_code == 403
    assert code_of(r) == "auth.credential_kind_not_accepted" and handler_calls == []


async def test_unknown_credential_hash_is_unauthenticated(
    http: httpx.AsyncClient, handler_calls: list[str]
) -> None:
    h = headers(kind=None, **{"OAF-On-Behalf-Of": f"{'ab' * 32};{TENANT_ID}", "OAF-Source": "ui"})
    r = await http.post(READ, json={"text": "hi"}, headers=h)
    assert r.status_code == 401 and code_of(r) == "auth.unauthenticated"
    assert handler_calls == []


@pytest.mark.parametrize("value", ["", "nosemicolon", f";{TENANT_ID}", "abcd1234;", "abcd1234;x"])
async def test_malformed_on_behalf_of_refused(
    http: httpx.AsyncClient, handler_calls: list[str], value: str
) -> None:
    h = headers(kind=None, **{"OAF-On-Behalf-Of": value})
    r = await http.post(READ, json={"text": "hi"}, headers=h)
    assert r.status_code in (400, 403) and handler_calls == []


async def test_unknown_service_token_refused(
    http: httpx.AsyncClient, handler_calls: list[str]
) -> None:
    r = await http.post(READ, json={"text": "hi"}, headers=headers(token="not-a-token"))
    assert r.status_code == 401 and code_of(r) == "auth.unauthenticated"
    assert handler_calls == []


@pytest.mark.parametrize("auth", [None, "Bearer " + ORCH, "Service", "Service  "])
async def test_missing_or_malformed_authorization_refused(
    http: httpx.AsyncClient, handler_calls: list[str], auth: str | None
) -> None:
    h = headers(token=None)
    if auth is not None:
        h["Authorization"] = auth
    r = await http.post(READ, json={"text": "hi"}, headers=h)
    assert r.status_code == 401 and code_of(r) == "auth.unauthenticated"
    assert handler_calls == []


async def test_caller_not_on_allow_list_refused(
    http: httpx.AsyncClient, handler_calls: list[str]
) -> None:
    # The orchestrator holds a valid token and a valid credential, but is not a caller here.
    r = await http.post(
        "/internal/m99/v1/runner_only", json={"text": "hi"}, headers=headers(token=ORCH)
    )
    assert r.status_code == 403 and code_of(r) == "auth.forbidden" and handler_calls == []
    ok = await http.post(
        "/internal/m99/v1/runner_only", json={"text": "hi"}, headers=headers(token=RUNNER)
    )
    assert ok.status_code == 200


async def test_no_tenant_operation_refuses_forwarded_credential(
    http: httpx.AsyncClient, handler_calls: list[str]
) -> None:
    path = "/internal/m99/v1/health"
    r = await http.post(path, json={}, headers=headers(kind="session"))
    assert r.status_code == 403
    assert code_of(r) == "auth.credential_kind_not_accepted" and handler_calls == []
    ok = await http.post(path, json={}, headers=headers(kind=None))
    assert ok.status_code == 200 and handler_calls == ["health"]


async def test_no_tenant_operation_runs_with_no_scope(http: httpx.AsyncClient, impl: Impl) -> None:
    await http.post("/internal/m99/v1/health", json={}, headers=headers(kind=None))
    assert impl.seen["health"]["ctx"] is None and impl.seen["health"]["conn"] is not None


async def test_mutating_operation_needs_idempotency_key(
    http: httpx.AsyncClient, handler_calls: list[str]
) -> None:
    r = await http.post(WRITE, json={"text": "x"}, headers=headers())
    assert r.status_code == 400 and code_of(r) == "request.validation"
    assert handler_calls == []
    ok = await http.post(WRITE, json={"text": "x"}, headers=headers(**{"Idempotency-Key": "k-1"}))
    assert ok.status_code == 200 and handler_calls == ["write"]


async def test_idempotency_key_reaches_the_handler_and_non_mutating_needs_none(
    http: httpx.AsyncClient, impl: Impl
) -> None:
    await http.post(WRITE, json={"text": "x"}, headers=headers(**{"Idempotency-Key": "k-1"}))
    assert impl.seen["write"]["key"] == "k-1"
    r = await http.post(READ, json={"text": "x"}, headers=headers())
    assert r.status_code == 200


async def test_expired_deadline_refused_before_handler_runs(
    http: httpx.AsyncClient, handler_calls: list[str], pool: AsyncEngine, clock: FakeClock
) -> None:
    statements: list[str] = []

    @event.listens_for(pool.sync_engine, "before_cursor_execute")
    def _log(conn: Any, cursor: Any, statement: str, *rest: Any) -> None:
        statements.append(statement)

    r = await http.post(
        READ, json={"text": "x"}, headers=headers(**{"OAF-Deadline": str(clock() - 1)})
    )
    assert r.status_code == 504 and code_of(r) == "platform.deadline_exceeded"
    assert handler_calls == []
    # Refused up front: after the token lookup, no transaction was opened for the call.
    assert [s for s in statements if "verify_service_token" not in s] == []


async def test_deadline_and_traceparent_reach_the_handler_unchanged(
    http: httpx.AsyncClient, impl: Impl, clock: FakeClock
) -> None:
    deadline = clock() + 30
    tp = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01"
    r = await http.post(
        READ,
        json={"text": "x"},
        headers=headers(**{"OAF-Deadline": repr(deadline), "traceparent": tp}),
    )
    assert r.status_code == 200
    assert impl.seen["read"]["deadline"] == deadline and impl.seen["read"]["traceparent"] == tp
    assert call_deadline.get() is None and call_traceparent.get() is None


async def test_deadline_is_enforced_while_the_handler_runs(
    http: httpx.AsyncClient, impl: Impl, clock: FakeClock
) -> None:
    impl.delay = 10
    start = time.monotonic()
    r = await http.post(
        READ, json={"text": "x"}, headers=headers(**{"OAF-Deadline": str(clock() + 0.3)})
    )
    assert r.status_code == 504 and code_of(r) == "platform.deadline_exceeded"
    assert time.monotonic() - start < 8


async def test_malformed_deadline_refused(
    http: httpx.AsyncClient, handler_calls: list[str]
) -> None:
    r = await http.post(READ, json={"text": "x"}, headers=headers(**{"OAF-Deadline": "soon"}))
    assert r.status_code == 400 and code_of(r) == "request.validation" and handler_calls == []


async def test_invalid_body_is_a_validation_error_after_authentication(
    http: httpx.AsyncClient, handler_calls: list[str]
) -> None:
    r = await http.post(READ, json={"nope": 1}, headers=headers())
    assert r.status_code == 422 and code_of(r) == "request.validation"
    unauth = await http.post(READ, json={"nope": 1}, headers=headers(token="x"))
    assert unauth.status_code == 401  # a caller that cannot authenticate learns nothing else
    assert handler_calls == []


async def test_forwarded_hash_is_masked_and_never_echoed(
    http: httpx.AsyncClient, masking: MaskingFilter
) -> None:
    hash_ = TOKEN_HASH_BY_KIND["session"]
    assert masking.mask(f"h={hash_}") == f"h={hash_}"
    r = await http.post(READ, json={"text": "x"}, headers=headers())
    assert hash_ not in r.text and hash_ not in json.dumps(dict(r.headers))
    assert hash_ not in masking.mask(f"h={hash_}")
    assert ORCH not in masking.mask(f"t={ORCH}")


async def test_unknown_operation_is_not_found(http: httpx.AsyncClient) -> None:
    r = await http.post("/internal/m99/v1/nothing", json={}, headers=headers())
    assert r.status_code == 404


async def test_mount_refuses_mismatched_declaration(
    pool: AsyncEngine, impl: Impl, resolver: StubResolver
) -> None:
    app = FastAPI()
    with pytest.raises(ValueError):
        mount_internal(
            app,
            "m98",
            1,
            impl,
            Demo,
            engine=pool,
            context_resolver=resolver,
            idempotency_schema=UNUSED_SCHEMA,
        )
    with pytest.raises(ValueError):
        mount_internal(
            app,
            "m99",
            2,
            impl,
            Demo,
            engine=pool,
            context_resolver=resolver,
            idempotency_schema=UNUSED_SCHEMA,
        )


def test_unknown_error_code_in_declaration_is_refused() -> None:
    with pytest.raises(ValueError):

        @contract(module="m97", major=1)
        class Bad(Protocol):
            @operation(
                callers=frozenset({"x"}),
                kinds=None,
                mutating=False,
                errors=("not.a_code",),
            )
            async def f(self, request: Empty) -> Resp: ...


def test_new_error_codes_have_both_languages() -> None:
    from oaf_kernel.errors import assert_known_code

    for code in ("auth.credential_kind_not_accepted", "platform.deadline_exceeded"):
        assert_known_code(code)


# ---- client ----------------------------------------------------------------------------


def _client_ctx(kind: str = "session") -> TenantContext:
    return TenantContext(
        tenant_id=TENANT_ID,
        actor=Actor(kind="user", id="usr_1"),
        credential="session",
        credential_hash=SecretStr(TOKEN_HASH_BY_KIND[kind]),
        source="ui",
        request_id="req_1",
    )


async def test_client_and_server_share_one_declaration(internal_app: FastAPI, impl: Impl) -> None:
    # Path and method: the server's routes are exactly the declaration's.
    routes = {
        (r.path, tuple(sorted(r.methods or ())))  # type: ignore[attr-defined]
        for r in internal_app.routes
        if r.path.startswith("/internal/")  # type: ignore[attr-defined]
    }
    ops = declared_operations(Demo)
    assert routes == {(operation_path("m99", 1, o.name), ("POST",)) for o in ops}

    # The client sends what the declaration says: same path, same method, request model.
    sent: list[httpx.Request] = []

    def respond(request: httpx.Request) -> httpx.Response:
        sent.append(request)
        return httpx.Response(200, json={"text": "r", "tenant": None, "kind": None})

    client = internal_client(
        Demo, "http://callee", SecretStr(ORCH), transport=httpx.MockTransport(respond)
    )
    with idempotency_key("k-shared-1"):
        out = await client.write(Req(text="w"))
    assert isinstance(out, Resp) and out.text == "r"  # response model
    (req,) = sent
    assert req.method == "POST" and req.url.path == "/internal/m99/v1/write"
    assert json.loads(req.content) == {"text": "w"}
    assert req.headers["Authorization"] == f"Service {ORCH}"
    assert req.headers["Idempotency-Key"] == "k-shared-1"


async def test_client_round_trips_through_the_server(internal_app: FastAPI, impl: Impl) -> None:
    client = internal_client(
        Demo,
        "http://internal",
        SecretStr(ORCH),
        transport=httpx.ASGITransport(app=internal_app),
    )
    got = await client.health(Empty())
    assert got.text == "ok"
    with pytest.raises(ApiError) as e:
        await client.runner_only(Req(text="x"))
    assert e.value.code == "auth.forbidden" and e.value.status == 403


async def test_client_forwards_hash_and_tenant_deadline_and_trace() -> None:
    sent: list[httpx.Request] = []

    def respond(request: httpx.Request) -> httpx.Response:
        sent.append(request)
        return httpx.Response(200, json={"text": "r"})

    client = internal_client(
        Demo, "http://callee", SecretStr(ORCH), transport=httpx.MockTransport(respond)
    )
    tp = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01"
    d_tok = call_deadline.set(time.time() + 20)
    t_tok = call_traceparent.set(tp)
    try:
        with bind_credential(_client_ctx()):
            await client.read(Req(text="a"))
            await client.health(Empty())
    finally:
        call_deadline.reset(d_tok)
        call_traceparent.reset(t_tok)
    read, health = sent
    assert read.headers["OAF-On-Behalf-Of"] == f"{TOKEN_HASH_BY_KIND['session']};{TENANT_ID}"
    assert read.headers["OAF-Source"] == "ui"
    assert "OAF-Source" not in health.headers
    assert "OAF-On-Behalf-Of" not in health.headers  # no-tenant operations forward nothing
    for r in sent:
        assert r.headers["traceparent"] == tp
        assert abs(float(r.headers["OAF-Deadline"]) - (time.time() + 20)) < 5


async def test_client_without_context_sends_no_credential_and_no_deadline() -> None:
    sent: list[httpx.Request] = []

    def respond(request: httpx.Request) -> httpx.Response:
        sent.append(request)
        return httpx.Response(200, json={"text": "r"})

    client = internal_client(
        Demo, "http://callee", SecretStr(ORCH), transport=httpx.MockTransport(respond)
    )
    await client.read(Req(text="a"))
    (r,) = sent
    assert "OAF-On-Behalf-Of" not in r.headers and "OAF-Deadline" not in r.headers
    assert "traceparent" not in r.headers


@pytest.mark.parametrize("value", [float("inf"), float("-inf"), float("nan")])
async def test_client_refuses_a_non_finite_deadline_before_it_sends_one(value: float) -> None:
    """``float("inf")`` is the obvious way to write an unbounded timeout and ``nan`` the usual
    result of arithmetic on a missing one. Neither is a time, so the call stops here, in the
    caller's own stack, rather than at a peer that answers 400 naming a header."""
    sent: list[httpx.Request] = []

    def respond(request: httpx.Request) -> httpx.Response:
        sent.append(request)
        return httpx.Response(200, json={"text": "r"})

    client = internal_client(
        Demo, "http://callee", SecretStr(ORCH), transport=httpx.MockTransport(respond)
    )
    tok = call_deadline.set(value)
    try:
        with pytest.raises(ValueError) as refused:
            await client.read(Req(text="a"))
    finally:
        call_deadline.reset(tok)
    assert not isinstance(refused.value, ApiError)  # not a refusal anybody should answer with
    assert "deadline" in str(refused.value)
    assert sent == []  # nothing left the process


# Values the two sides must agree about: finite ones either may see, and the three that are not
# times. The pair is the control; nothing in the parser's own tests can see what the client is
# willing to send, and nothing in the client's can see what the parser does with it.
_DEADLINE_VALUES = [
    0.0,
    -0.0,
    1.0,
    -1.0,
    1793000000.0,
    1793000000.5,
    1e300,
    -1e300,
    5e-324,
    sys.float_info.max,  # the finite values nearest the boundary: these must not round to infinity
    -sys.float_info.max,
    float("inf"),
    float("-inf"),
    float("nan"),
]


@pytest.mark.parametrize("value", _DEADLINE_VALUES)
def test_every_deadline_the_client_formats_is_one_the_server_parses(value: float) -> None:
    """One rule, applied on both sides: the client formats exactly the values ``parse_deadline``
    accepts, and what it formats parses back to the same instant."""
    try:
        wire = format_deadline(value)
    except ValueError:
        with pytest.raises(ApiError) as refused:
            parse_deadline(repr(value))
        assert refused.value.code == "request.validation" and refused.value.status == 400
        assert refused.value.details == {"header": "OAF-Deadline"}
        return
    parsed = parse_deadline(wire)
    assert parsed == value and math.copysign(1.0, parsed) == math.copysign(1.0, value)


async def test_client_token_never_in_repr() -> None:
    client = internal_client(
        Demo,
        "http://callee",
        SecretStr(ORCH),
        transport=httpx.MockTransport(lambda r: httpx.Response(200, json={})),
    )
    assert ORCH not in repr(client) and ORCH not in str(vars(client))


async def test_client_raises_the_servers_error_code() -> None:
    body = {"error": {"code": "tenant.not_found", "message": "m", "request_id": "r"}}
    client = internal_client(
        Demo,
        "http://callee",
        SecretStr(ORCH),
        transport=httpx.MockTransport(lambda r: httpx.Response(404, json=body)),
    )
    with pytest.raises(ApiError) as e:
        await client.read(Req(text="a"))
    assert e.value.code == "tenant.not_found" and e.value.status == 404


@pytest.mark.parametrize("status", [301, 302, 307, 399, 100])
async def test_client_treats_any_non_2xx_as_an_error(status: int) -> None:
    # A redirect whose body happens to be valid for the response model is still an error.
    client = internal_client(
        Demo,
        "http://callee",
        SecretStr(ORCH),
        transport=httpx.MockTransport(
            lambda r: httpx.Response(status, json={"text": "r"}, headers={"Location": "/x"})
        ),
    )
    with pytest.raises(ApiError) as e:
        await client.read(Req(text="a"))
    assert e.value.status == status and e.value.code == "platform.internal"


@pytest.mark.parametrize("status", [200, 201, 202, 203, 206, 299])
async def test_client_accepts_every_2xx(status: int) -> None:
    client = internal_client(
        Demo,
        "http://callee",
        SecretStr(ORCH),
        transport=httpx.MockTransport(lambda r: httpx.Response(status, json={"text": "r"})),
    )
    assert (await client.read(Req(text="a"))).text == "r"


class Nothing(BaseModel):
    pass


@contract(module="m96", major=1)
class Pinger(Protocol):
    @operation(callers=frozenset({"orchestrator"}), kinds=None, mutating=False, errors=())
    async def ping(self, request: Empty) -> Nothing: ...


async def test_client_accepts_204_with_no_body_for_an_empty_model() -> None:
    client = internal_client(
        Pinger,
        "http://callee",
        SecretStr(ORCH),
        transport=httpx.MockTransport(lambda r: httpx.Response(204)),
    )
    assert type(await client.ping(Empty())) is Nothing


async def test_an_empty_body_is_refused_for_any_other_status() -> None:
    client = internal_client(
        Pinger,
        "http://callee",
        SecretStr(ORCH),
        transport=httpx.MockTransport(lambda r: httpx.Response(200)),
    )
    with pytest.raises(ValidationError):
        await client.ping(Empty())


def test_service_token_fixture_is_consistent() -> None:
    assert SERVICE_TOKENS[ORCH] == "orchestrator"


# ---- attribution (the actor is the resolver's, never the adapter's) ----------------------


async def test_forwarded_session_yields_the_resolvers_actor_and_the_forwarded_source(
    http: httpx.AsyncClient, impl: Impl, resolver: StubResolver
) -> None:
    r = await http.post(READ, json={"text": "x"}, headers=headers(**{"OAF-Source": "mcp"}))
    assert r.status_code == 200
    ctx = impl.seen["read"]["ctx"]
    assert ctx.actor == Actor(kind="user", id="usr_resolved")
    assert ctx.source == "mcp" and ctx.credential == "session" and ctx.tenant_id == TENANT_ID
    assert ctx.actor.kind != "system" and ctx.request_id == "req_resolved"
    (forwarded,) = resolver.calls
    assert forwarded.service == "orchestrator" and forwarded.kind == "session"
    assert forwarded.source == "mcp" and forwarded.tenant_id == TENANT_ID
    assert forwarded.credential_hash.get_secret_value() == TOKEN_HASH_BY_KIND["session"]
    # The calling service is a separate fact, not the actor.
    assert impl.seen["read"]["service"] == "orchestrator" and ctx.actor.id != "orchestrator"
    # Neither a placeholder nor anything else was bound while the resolver ran.
    assert resolver.bound_during_call == [None]


@pytest.mark.parametrize("kind", ["session", "api_key", "run", "job"])
async def test_no_system_actor_is_ever_made_for_a_forwarded_credential(
    http: httpx.AsyncClient, impl: Impl, kind: str
) -> None:
    path = "/internal/m99/v1/any_kind"
    r = await http.post(path, json={"text": "x"}, headers=headers(kind=kind))
    assert r.status_code == 200, r.text
    assert impl.calls == ["any_kind"]  # the handler ran, once, for this request
    ctx = impl.seen["any_kind"]["ctx"]
    assert ctx.credential == kind and r.json()["kind"] == kind
    assert ctx.actor == Actor(kind="user", id="usr_resolved") and ctx.actor.kind != "system"


async def test_no_placeholder_context_is_observable_at_any_point_of_a_call(
    http: httpx.AsyncClient, pool: AsyncEngine, impl: Impl, resolver: StubResolver
) -> None:
    seen: list[tuple[str, TenantContext | None]] = []

    @event.listens_for(pool.sync_engine, "before_cursor_execute")
    def _statement(conn: Any, cursor: Any, statement: str, *rest: Any) -> None:
        seen.append((statement, current_tenant_context.get()))

    @event.listens_for(pool.sync_engine, "commit")
    def _commit(conn: Any) -> None:
        seen.append(("COMMIT", current_tenant_context.get()))

    r = await http.post(
        "/internal/m99/v1/any_kind", json={"text": "x"}, headers=headers(kind="job")
    )
    assert r.status_code == 200
    contexts = [c for _, c in seen if c is not None]
    assert contexts, "the listeners never saw a bound context"
    for c in contexts:
        assert c.actor == Actor(kind="user", id="usr_resolved") and c.credential == "job"
    kind_lookup = [c for st, c in seen if "current_credential_kind" in st]
    assert len(kind_lookup) == 1 and kind_lookup[0] is None  # nothing bound at the kind lookup
    assert resolver.bound_during_call == [None]
    # The resolver's context stays bound through the transaction's own clean-up (the commit).
    commits = [c for st, c in seen if st == "COMMIT"]
    # (An earlier None is the pool's own clearing commit at checkout, before the call's scope.)
    assert commits and commits[-1] is not None and commits[-1].actor.id == "usr_resolved"
    assert all(c is None or c.actor.id == "usr_resolved" for c in commits)


def test_mount_requires_a_context_resolver(pool: AsyncEngine, impl: Impl) -> None:
    with pytest.raises(TypeError):
        mount_internal(FastAPI(), "m99", 1, impl, Demo, engine=pool)  # type: ignore[call-arg]
    with pytest.raises(TypeError):
        mount_internal(
            FastAPI(),
            "m99",
            1,
            impl,
            Demo,
            engine=pool,
            context_resolver=None,  # type: ignore[arg-type]
        )


async def test_resolver_context_for_another_credential_is_refused(
    http: httpx.AsyncClient, handler_calls: list[str], resolver: StubResolver
) -> None:
    # A resolver bug is a server error (the ASGI transport re-raises it), never a handler run.
    resolver.override = lambda ctx: ctx.model_copy(update={"tenant_id": TENANT_B_ID})
    with pytest.raises(RuntimeError):
        await http.post(READ, json={"text": "x"}, headers=headers())
    resolver.override = lambda ctx: ctx.model_copy(update={"credential": "api_key"})
    with pytest.raises(RuntimeError):
        await http.post(READ, json={"text": "x"}, headers=headers())
    assert handler_calls == []


@pytest.mark.parametrize("source", [None, "", "root", "UI", "system "])
async def test_missing_or_invalid_source_refused(
    http: httpx.AsyncClient, handler_calls: list[str], source: str | None
) -> None:
    h = headers()
    del h["OAF-Source"]
    if source is not None:
        h["OAF-Source"] = source
    r = await http.post(READ, json={"text": "x"}, headers=h)
    assert r.status_code == 400 and code_of(r) == "request.validation"
    assert handler_calls == []
    assert "root" not in r.text


async def test_source_is_not_needed_without_a_credential(http: httpx.AsyncClient) -> None:
    r = await http.post("/internal/m99/v1/health", json={}, headers=headers(kind=None))
    assert r.status_code == 200


# ---- deadline across the body --------------------------------------------------------------


async def test_slow_body_cannot_outlive_the_deadline(
    http: httpx.AsyncClient, handler_calls: list[str], clock: FakeClock
) -> None:
    await warm(http)
    handler_calls.clear()

    async def slow() -> AsyncIterator[bytes]:
        yield b'{"te'
        await asyncio.sleep(1.5)
        yield b'xt": "x"}'

    h = headers(**{"OAF-Deadline": str(clock() + 0.4), "Content-Type": "application/json"})
    start = time.monotonic()
    r = await http.post(READ, content=slow(), headers=h)
    assert r.status_code == 504 and code_of(r) == "platform.deadline_exceeded"
    assert handler_calls == [] and time.monotonic() - start < 1.2


async def test_deadline_passing_during_setup_stops_the_handler(
    http: httpx.AsyncClient, handler_calls: list[str], resolver: StubResolver, clock: FakeClock
) -> None:
    # The clock jumps past the deadline inside the resolver, where no await can cancel anything:
    # only the check made immediately before the handler can stop the call. The test moves the
    # clock, so no round trip to the database can use the time up.
    resolver.override = lambda ctx: (clock.advance(100), ctx)[1]
    h = headers(**{"OAF-Deadline": str(clock() + 10)})
    r = await http.post(READ, json={"text": "x"}, headers=h)
    assert len(resolver.calls) == 1  # the call got as far as the resolver, so it is this check
    assert r.status_code == 504 and code_of(r) == "platform.deadline_exceeded"
    assert handler_calls == []


# ---- masking over the request's life --------------------------------------------------------


async def test_credential_values_are_masked_from_the_first_statement_and_when_refused(
    http: httpx.AsyncClient, masking: MaskingFilter, pool: AsyncEngine
) -> None:
    hash_ = TOKEN_HASH_BY_KIND["session"]
    bad_token = "svc-token-not-registered"
    masked_at_first_statement: list[bool] = []

    @event.listens_for(pool.sync_engine, "before_cursor_execute")
    def _first(conn: Any, cursor: Any, statement: str, *rest: Any) -> None:
        # The token lookup is the first thing the call does; nothing has parsed the hash yet.
        masked_at_first_statement.append(
            hash_ not in masking.mask(f"h={hash_}") and bad_token not in masking.mask(bad_token)
        )

    r = await http.post(READ, json={"text": "x"}, headers=headers(token=bad_token))
    assert r.status_code == 401
    assert masked_at_first_statement and masked_at_first_statement[0] is True
    assert hash_ not in masking.mask(f"h={hash_}")
    assert bad_token not in masking.mask(f"t={bad_token}")


def _masked_app(
    pool: AsyncEngine, impl: Impl, resolver: StubResolver, masking: MaskingFilter
) -> FastAPI:
    app = FastAPI()
    install_error_handler(app)
    mount_internal(
        app,
        "m99",
        1,
        impl,
        Demo,
        engine=pool,
        context_resolver=resolver,
        masking_filter=masking,
        idempotency_schema=UNUSED_SCHEMA,
    )
    return app


async def test_masking_holds_inside_a_handler_that_outlives_the_ttl(
    pool: AsyncEngine, impl: Impl, resolver: StubResolver
) -> None:
    now = [1000.0]
    masking = MaskingFilter(clock=lambda: now[0])
    hash_ = TOKEN_HASH_BY_KIND["session"]
    inside: list[bool] = []

    async def hook(request: Req) -> None:
        now[0] += 10_000  # far past the filter's ttl, with the handler still running
        inside.append(hash_ not in masking.mask(f"h={hash_}") and ORCH not in masking.mask(ORCH))

    impl.read_hook = hook
    app = _masked_app(pool, impl, resolver, masking)
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app), base_url="http://internal"
    ) as c:
        r = await c.post(READ, json={"text": "x"}, headers=headers())
    assert r.status_code == 200 and inside == [True]


async def test_overlapping_requests_keep_a_shared_value_masked_until_the_last_ends(
    pool: AsyncEngine, impl: Impl, resolver: StubResolver
) -> None:
    now = [1000.0]
    masking = MaskingFilter(clock=lambda: now[0])
    hash_ = TOKEN_HASH_BY_KIND["session"]  # both requests carry the same token and credential
    fast_done = asyncio.Event()
    inside: list[bool] = []

    async def hook(request: Req) -> None:
        if request.text != "slow":
            return
        await asyncio.wait_for(fast_done.wait(), 5)  # the fast request has finished and released
        now[0] += 10_000  # past the ttl and past the linger of the finished request
        inside.append(hash_ not in masking.mask(hash_) and ORCH not in masking.mask(ORCH))

    impl.read_hook = hook
    app = _masked_app(pool, impl, resolver, masking)
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app), base_url="http://internal"
    ) as c:
        slow = asyncio.create_task(c.post(READ, json={"text": "slow"}, headers=headers()))
        await asyncio.sleep(0.2)
        fast = await c.post(READ, json={"text": "fast"}, headers=headers())
        fast_done.set()
        r = await slow
    assert fast.status_code == r.status_code == 200 and inside == [True]
    now[0] += 10_000
    assert masking.mask(hash_) == hash_ and masking.entry_count == 0  # all released, lingered, gone


async def test_a_token_in_an_oversized_authorization_header_is_held_and_masked(
    http: httpx.AsyncClient, masking: MaskingFilter, pool: AsyncEngine
) -> None:
    statements: list[str] = []

    @event.listens_for(pool.sync_engine, "before_cursor_execute")
    def _log(conn: Any, cursor: Any, statement: str, *rest: Any) -> None:
        statements.append(statement)

    h = headers(token=None, kind=None)
    h["Authorization"] = f"Service {ORCH}{' ' * 2000}"  # a real token, then padding
    assert ORCH in masking.mask(ORCH)  # nothing held yet
    r = await http.post(READ, json={"text": "x"}, headers=h)
    assert r.status_code == 401 and statements == []
    assert ORCH not in masking.mask(f"rejected header: Service {ORCH}")


@pytest.mark.parametrize(
    "value",
    [
        "Basic " + "s3cr3t-credential-value" + " " * 2000,  # another scheme: nothing to extract
        "Service " + "q" * 5000,  # a token that itself passes the cap
        "Service\t" + "tabbed-credential-value" + "\t" * 2000,
    ],
)
async def test_an_oversized_authorization_that_cannot_be_split_is_held_by_its_start(
    http: httpx.AsyncClient, masking: MaskingFilter, value: str
) -> None:
    h = headers(token=None, kind=None)
    h["Authorization"] = value
    r = await http.post(READ, json={"text": "x"}, headers=h)
    assert r.status_code == 401
    opening = value[:1024].strip()
    assert masking.entry_count >= 1 and opening not in masking.mask(opening)


# ---- header hygiene ----------------------------------------------------------------------


@pytest.mark.parametrize(
    "value",
    ["z" * 64, "A" * 64, "ab" * 31, "ab" * 33, "a" * 2000],
)
async def test_forwarded_hash_must_be_sha256_lowercase_hex(
    http: httpx.AsyncClient, handler_calls: list[str], value: str
) -> None:
    h = headers(kind=None, **{"OAF-On-Behalf-Of": f"{value};{TENANT_ID}", "OAF-Source": "ui"})
    r = await http.post(READ, json={"text": "x"}, headers=h)
    assert r.status_code == 400 and code_of(r) == "request.validation"
    assert handler_calls == [] and value not in r.text


async def test_oversized_headers_are_refused_without_being_echoed(
    http: httpx.AsyncClient, handler_calls: list[str], pool: AsyncEngine
) -> None:
    big = "q" * 5000
    statements: list[str] = []

    @event.listens_for(pool.sync_engine, "before_cursor_execute")
    def _log(conn: Any, cursor: Any, statement: str, *rest: Any) -> None:
        statements.append(statement)

    r = await http.post(READ, json={"text": "x"}, headers=headers(token=big))
    assert r.status_code == 401 and big not in r.text
    assert statements == []  # refused on size alone: the database was never asked
    for name in ("OAF-Deadline", "traceparent", "Idempotency-Key", "OAF-Source"):
        r = await http.post(READ, json={"text": "x"}, headers=headers(**{name: big}))
        assert r.status_code == 400 and big not in r.text, name
    assert handler_calls == []


@pytest.mark.parametrize(
    "name",
    [
        "Authorization",
        "OAF-On-Behalf-Of",
        "OAF-Source",
        "OAF-Deadline",
        "traceparent",
        "Idempotency-Key",
    ],
)
async def test_duplicate_singleton_headers_are_refused(
    http: httpx.AsyncClient, handler_calls: list[str], name: str, clock: FakeClock
) -> None:
    base = headers(
        **{
            "OAF-Deadline": str(clock() + 30),
            "traceparent": "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01",
            "Idempotency-Key": "k-1",
        }
    )
    pairs = list(base.items())
    pairs.append((name, base[name]))  # the same valid value twice
    r = await http.post(READ, json={"text": "x"}, headers=pairs)
    assert r.status_code == (401 if name == "Authorization" else 400)
    assert code_of(r) == (
        "auth.unauthenticated" if name == "Authorization" else "request.validation"
    )
    assert handler_calls == []
    ok = await http.post(READ, json={"text": "x"}, headers=list(base.items()))
    assert ok.status_code == 200


@pytest.mark.parametrize(
    "value",
    [
        "garbage",
        "00-00000000000000000000000000000000-00f067aa0ba902b7-01",
        "00-4bf92f3577b34da6a3ce929d0e0e4736-0000000000000000-01",
        "ff-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01",
        "00-4BF92F3577B34DA6A3CE929D0E0E4736-00f067aa0ba902b7-01",
        "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01-extra",
        "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7",
    ],
)
async def test_malformed_traceparent_refused(
    http: httpx.AsyncClient, handler_calls: list[str], value: str
) -> None:
    r = await http.post(READ, json={"text": "x"}, headers=headers(traceparent=value))
    assert r.status_code == 400 and code_of(r) == "request.validation"
    assert handler_calls == []


# ---- the database scope is the forwarded pair, per call --------------------------------------


async def test_interleaved_calls_with_distinct_pairs_each_see_their_own_scope(
    http: httpx.AsyncClient, impl: Impl
) -> None:
    impl.barrier = asyncio.Barrier(2)
    a = {"OAF-On-Behalf-Of": f"{TOKEN_HASH_BY_KIND['session']};{TENANT_ID}"}
    b = {"OAF-On-Behalf-Of": f"{TENANT_B_HASH};{TENANT_B_ID}"}
    path = "/internal/m99/v1/probe"
    ra, rb = await asyncio.gather(
        http.post(path, json={}, headers=headers(kind=None, **a, **{"OAF-Source": "ui"})),
        http.post(path, json={}, headers=headers(kind=None, **b, **{"OAF-Source": "ui"})),
    )
    assert ra.status_code == rb.status_code == 200
    # Read after the barrier, from the database's own settings and the bound context.
    to_uuid_a = "00000000-0000-0000-0000-000000000001"
    to_uuid_b = "00000000-0000-0000-0000-000000000002"
    assert ra.json() == {
        "scope_hash": TOKEN_HASH_BY_KIND["session"],
        "scope_tenant": to_uuid_a,
        "ctx_tenant": TENANT_ID,
    }
    assert rb.json() == {
        "scope_hash": TENANT_B_HASH,
        "scope_tenant": to_uuid_b,
        "ctx_tenant": TENANT_B_ID,
    }


async def test_a_hash_paired_with_another_tenant_is_refused_before_the_handler(
    http: httpx.AsyncClient, handler_calls: list[str], resolver: StubResolver
) -> None:
    h = headers(kind=None, **{"OAF-Source": "ui"})
    h["OAF-On-Behalf-Of"] = f"{TOKEN_HASH_BY_KIND['session']};{TENANT_B_ID}"  # A's hash, B's tenant
    r = await http.post(READ, json={"text": "x"}, headers=h)
    assert r.status_code == 401 and code_of(r) == "auth.unauthenticated"
    assert handler_calls == [] and resolver.calls == []
    ok = await http.post(READ, json={"text": "x"}, headers=headers())
    assert ok.status_code == 200


# ---- a lookup failure must not carry the token ---------------------------------------------------


async def test_service_token_lookup_failure_is_sanitised(
    http: httpx.AsyncClient, pool: AsyncEngine, handler_calls: list[str]
) -> None:
    fired: list[bool] = []

    @event.listens_for(pool.sync_engine, "before_cursor_execute")
    def _fail(conn: Any, cursor: Any, statement: str, parameters: Any, *rest: Any) -> None:
        if "verify_service_token" in statement:
            fired.append(True)
            raise RuntimeError(f"driver failed with parameters {parameters!r}")

    with pytest.raises(ServiceLookupError) as caught:
        await http.post(READ, json={"text": "x"}, headers=headers(kind=None))
    assert fired == [True]  # the driver error was raised, and it did carry the token
    exc = caught.value
    rendered = "".join(traceback.format_exception(exc))
    assert ORCH not in str(exc) and ORCH not in repr(exc) and ORCH not in rendered
    assert exc.__cause__ is None
    # Whatever the framework wrapped around it, no exception in the chain is the driver's own.
    chain, seen = [exc], set()
    while chain:
        e = chain.pop()
        if id(e) in seen:
            continue
        seen.add(id(e))
        assert not (type(e) is RuntimeError and "driver failed" in str(e))
        chain += [x for x in (e.__cause__, e.__context__, *getattr(e, "exceptions", ())) if x]
    assert "RuntimeError" in str(exc) and handler_calls == []


# ---- size caps come first, and a hash in an oversized header is still held --------------------


async def test_oversized_forwarded_header_is_refused_before_any_work_and_its_hash_is_held(
    http: httpx.AsyncClient, pool: AsyncEngine, masking: MaskingFilter, handler_calls: list[str]
) -> None:
    statements: list[str] = []

    @event.listens_for(pool.sync_engine, "before_cursor_execute")
    def _log(conn: Any, cursor: Any, statement: str, *rest: Any) -> None:
        statements.append(statement)

    hash_ = TOKEN_HASH_BY_KIND["session"]
    h = headers(kind=None, **{"OAF-On-Behalf-Of": f"{hash_};{'x' * 2000}", "OAF-Source": "ui"})
    r = await http.post(READ, json={"text": "x"}, headers=h)
    assert r.status_code == 400 and code_of(r) == "request.validation"
    assert statements == []  # refused before the service-token lookup, with a valid token sent
    assert handler_calls == []
    assert hash_ not in masking.mask(f"h={hash_}")  # held, though the header was never parsed
    assert "x" * 2000 not in r.text


@pytest.mark.parametrize("prefix", ["z" * 64, "AB" * 32, "ab" * 31])
async def test_only_a_well_formed_hash_prefix_of_an_oversized_header_is_held(
    http: httpx.AsyncClient, masking: MaskingFilter, prefix: str
) -> None:
    h = headers(kind=None, **{"OAF-On-Behalf-Of": f"{prefix};{'x' * 2000}", "OAF-Source": "ui"})
    r = await http.post(READ, json={"text": "x"}, headers=h)
    assert r.status_code == 400
    assert masking.entry_count == 1  # the service token only: nothing else was read


# ---- inherited operations ------------------------------------------------------------------------


class Extra(BaseModel):
    note: str


@contract(module="m99", major=1)
class Extended(Demo, Protocol):
    @operation(
        callers=frozenset({"orchestrator"}), kinds=frozenset({"session"}), mutating=False, errors=()
    )
    async def extra(self, request: Extra) -> Resp: ...


class OtherReq(BaseModel):
    other: int


@contract(module="m99", major=1)
class Overriding(Demo, Protocol):
    @operation(
        callers=frozenset({"orchestrator"}), kinds=frozenset({"session"}), mutating=False, errors=()
    )
    async def read(self, request: OtherReq) -> Resp: ...  # type: ignore[override]


class ExtendedImpl(Impl):
    async def extra(self, request: Extra) -> Resp:
        self._record("extra")
        return Resp(text=request.note)


class OverridingImpl(Impl):
    async def read(self, request: OtherReq) -> Resp:  # type: ignore[override]
        self._record("read")
        return Resp(text=f"other={request.other}")


def test_declared_operations_include_the_inherited_ones_in_order() -> None:
    names = [o.name for o in declared_operations(Extended)]
    assert names == [o.name for o in declared_operations(Demo)] + ["extra"]
    assert [o.name for o in declared_operations(Overriding)].count("read") == 1


def test_an_override_replaces_the_inherited_operation_everywhere() -> None:
    (read,) = [o for o in declared_operations(Overriding) if o.name == "read"]
    assert read.request_model is OtherReq
    (base,) = [o for o in declared_operations(Demo) if o.name == "read"]
    assert base.request_model is Req


def test_an_undeclared_override_of_an_operation_is_an_error() -> None:
    @contract(module="m99", major=1)
    class Quiet(Demo, Protocol):
        async def read(self, request: Req) -> Resp: ...  # type: ignore[override]

    with pytest.raises(TypeError):
        declared_operations(Quiet)


@pytest.mark.parametrize("replacement", ["None", "42", "'text'", "property(lambda self: 1)"])
def test_a_non_callable_override_of_an_operation_is_an_error(replacement: str) -> None:
    namespace: dict[str, Any] = {"Demo": Demo, "Protocol": Protocol, "contract": contract}
    exec(
        "@contract(module='m99', major=1)\n"
        f"class Quiet(Demo, Protocol):\n    read = {replacement}\n",
        namespace,
    )
    with pytest.raises(TypeError):
        declared_operations(namespace["Quiet"])


async def test_an_inherited_operation_works_through_both_adapters(
    pool: AsyncEngine, resolver: StubResolver
) -> None:
    impl = ExtendedImpl()
    app = FastAPI()
    install_error_handler(app)
    mount_internal(
        app,
        "m99",
        1,
        impl,
        Extended,
        engine=pool,
        context_resolver=resolver,
        idempotency_schema=UNUSED_SCHEMA,
    )
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app), base_url="http://internal"
    ) as c:
        server_read = await c.post(READ, json={"text": "inherited"}, headers=headers())
        server_extra = await c.post(
            "/internal/m99/v1/extra", json={"note": "own"}, headers=headers()
        )
    assert server_read.status_code == 200 and server_read.json()["text"] == "inherited"
    assert server_extra.status_code == 200 and server_extra.json()["text"] == "own"

    sent: list[httpx.Request] = []

    def respond(request: httpx.Request) -> httpx.Response:
        sent.append(request)
        return httpx.Response(200, json={"text": "r"})

    client = internal_client(
        Extended, "http://callee", SecretStr(ORCH), transport=httpx.MockTransport(respond)
    )
    assert (await client.read(Req(text="a"))).text == "r"  # inherited
    assert (await client.extra(Extra(note="n"))).text == "r"  # own
    assert [r.url.path for r in sent] == ["/internal/m99/v1/read", "/internal/m99/v1/extra"]


async def test_an_overriding_operation_uses_the_derived_models_on_both_sides(
    pool: AsyncEngine, resolver: StubResolver
) -> None:
    impl = OverridingImpl()
    app = FastAPI()
    install_error_handler(app)
    mount_internal(
        app,
        "m99",
        1,
        impl,
        Overriding,
        engine=pool,
        context_resolver=resolver,
        idempotency_schema=UNUSED_SCHEMA,
    )
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app), base_url="http://internal"
    ) as c:
        new = await c.post(READ, json={"other": 7}, headers=headers())
        old = await c.post(READ, json={"text": "old shape"}, headers=headers())
    assert new.status_code == 200 and new.json()["text"] == "other=7"
    assert old.status_code == 422  # the base request model is no longer the contract
    sent: list[httpx.Request] = []

    def respond(request: httpx.Request) -> httpx.Response:
        sent.append(request)
        return httpx.Response(200, json={"text": "r"})

    client = internal_client(
        Overriding, "http://callee", SecretStr(ORCH), transport=httpx.MockTransport(respond)
    )
    await client.read(OtherReq(other=3))
    assert json.loads(sent[0].content) == {"other": 3}
    with pytest.raises(TypeError):
        await client.read(Req(text="x"))  # type: ignore[arg-type]


# ---- every client operation answers with its own declared model ----------------------------------


async def test_client_operations_validate_their_own_response_models() -> None:
    bodies = {
        "/internal/m99/v1/read": {"text": "r", "tenant": "ten_x", "kind": "session"},
        "/internal/m99/v1/probe": {"scope_hash": "h", "scope_tenant": "t", "ctx_tenant": "c"},
        "/internal/m99/v1/health": {"text": "ok"},
    }

    def respond(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json=bodies[request.url.path])

    client = internal_client(
        Demo, "http://callee", SecretStr(ORCH), transport=httpx.MockTransport(respond)
    )
    probe = await client.probe(Empty())
    assert type(probe) is Probe
    assert (probe.scope_hash, probe.scope_tenant, probe.ctx_tenant) == ("h", "t", "c")
    read = await client.read(Req(text="a"))
    assert type(read) is Resp and read.kind == "session" and read.tenant == "ten_x"
    health = await client.health(Empty())
    assert type(health) is Resp and health.text == "ok"


async def test_a_response_of_another_operations_shape_is_refused() -> None:
    client = internal_client(
        Demo,
        "http://callee",
        SecretStr(ORCH),
        transport=httpx.MockTransport(lambda r: httpx.Response(200, json={"text": "a Resp"})),
    )
    with pytest.raises(ValidationError):
        await client.probe(Empty())  # declares Probe, got a Resp-shaped body


# ---- round 5: whitespace, leading hashes, source, tenant, plaintext ----------------------------


@pytest.mark.parametrize("separator", ["\t", "  ", " \t "])
@pytest.mark.parametrize("padding", [0, 2000])
async def test_authorization_is_split_on_any_whitespace_for_masking(
    http: httpx.AsyncClient, masking: MaskingFilter, separator: str, padding: int
) -> None:
    h = headers(token=None, kind=None)
    h["Authorization"] = f"Service{separator}{ORCH}{' ' * padding}"
    r = await http.post(READ, json={"text": "x"}, headers=h)
    assert r.status_code in (401, 403)  # refused, or accepted and then refused for the credential
    assert ORCH not in masking.mask(f"rejected header: Service {ORCH}")


@pytest.mark.parametrize("follower", ["!", "?", ",", " ", "x"])
@pytest.mark.parametrize("padding", [0, 2000])
async def test_a_leading_hash_is_held_whatever_follows_it(
    http: httpx.AsyncClient, masking: MaskingFilter, follower: str, padding: int
) -> None:
    hash_ = TOKEN_HASH_BY_KIND["session"]
    h = headers(kind=None, **{"OAF-On-Behalf-Of": f"{hash_}{follower}{'x' * padding}"})
    r = await http.post(READ, json={"text": "x"}, headers=h)
    assert r.status_code == 400
    assert hash_ not in masking.mask(f"h={hash_}")


async def test_resolver_cannot_replace_the_forwarded_source(
    http: httpx.AsyncClient, handler_calls: list[str], resolver: StubResolver
) -> None:
    resolver.override = lambda ctx: ctx.model_copy(update={"source": "system"})
    with pytest.raises(RuntimeError):
        await http.post(READ, json={"text": "x"}, headers=headers(**{"OAF-Source": "mcp"}))
    assert handler_calls == []


@pytest.mark.parametrize(
    "tenant",
    ["", "ten_zz", f"{TENANT_ID};x", f"{TENANT_ID};", "usr_" + "0" * 31 + "1", TENANT_ID.upper()],
)
async def test_a_valid_hash_with_a_bad_tenant_is_exactly_a_validation_error(
    http: httpx.AsyncClient, handler_calls: list[str], tenant: str
) -> None:
    pair = f"{TOKEN_HASH_BY_KIND['session']};{tenant}"
    h = headers(kind=None, **{"OAF-On-Behalf-Of": pair, "OAF-Source": "ui"})
    r = await http.post(READ, json={"text": "x"}, headers=h)
    assert r.status_code == 400 and code_of(r) == "request.validation"
    assert handler_calls == []
