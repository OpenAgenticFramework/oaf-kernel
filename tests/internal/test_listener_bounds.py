# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""The internal listener's bounds (ADR 0020 amendment 8): deadline before auth, a bounded token
lookup, and a byte cap on the body.

Most of these replace the service-token lookup with a stub, so they need no database: the refusal
under test happens before any transaction would open. The two that are about a real pool and a real
stalled statement use the stub database like the rest of ``tests/internal``.
"""

import asyncio
import time
import tracemalloc
from collections.abc import AsyncIterator
from typing import Any, Protocol

import httpx
import pytest
from fastapi import FastAPI
from helpers import TENANT_ID, TOKEN_HASH_BY_KIND
from pydantic import BaseModel
from sqlalchemy import event, text
from sqlalchemy.ext.asyncio import AsyncConnection, AsyncEngine

from oaf_kernel.context import Actor, TenantContext
from oaf_kernel.db import create_engine
from oaf_kernel.errors import install_error_handler, load_messages
from oaf_kernel.internal import (
    AUTH_TIMEOUT,
    DEFAULT_MAX_BODY_BYTES,
    ForwardedCall,
    contract,
    declared_operations,
    mount_internal,
    operation,
)
from oaf_kernel.internal import http as internal_http

ORCH = "svc-token-orchestrator-0001"
SMALL_CAP = 1024
CHUNK = 64 * 1024


class Req(BaseModel):
    text: str


class Resp(BaseModel):
    text: str


@contract(module="m98", major=1)
class Bounded(Protocol):
    @operation(
        callers=frozenset({"orchestrator"}),
        kinds=frozenset({"session"}),
        mutating=False,
        errors=(),
    )
    async def read(self, request: Req) -> Resp: ...

    @operation(
        callers=frozenset({"orchestrator"}),
        kinds=frozenset({"session"}),
        mutating=False,
        errors=(),
        max_body_bytes=SMALL_CAP,
    )
    async def small(self, request: Req) -> Resp: ...


class Impl:
    def __init__(self) -> None:
        self.calls: list[str] = []

    async def read(self, request: Req) -> Resp:
        self.calls.append("read")
        return Resp(text=request.text)

    async def small(self, request: Req) -> Resp:
        self.calls.append("small")
        return Resp(text=request.text)


class FakeClock:
    def __init__(self) -> None:
        self.now = 1_800_000_000.0

    def __call__(self) -> float:
        return self.now


class StalledLookup:
    """Stands in for ``verify_service_token``: blocks forever, or answers at once when told to."""

    def __init__(self, answer: str | None = None) -> None:
        self.answer = answer
        self.entered = 0
        self.cancelled = 0

    async def __call__(self, engine: AsyncEngine, token: str) -> str:
        self.entered += 1
        if self.answer is not None:
            await asyncio.sleep(0)  # a real lookup suspends; so does this, letting calls overlap
            return self.answer
        try:
            await asyncio.Event().wait()  # nothing ever sets it
        except asyncio.CancelledError:
            self.cancelled += 1
            raise
        raise AssertionError("unreachable")


async def _resolver(conn: AsyncConnection, forwarded: ForwardedCall) -> TenantContext:
    return TenantContext(
        tenant_id=forwarded.tenant_id,
        actor=Actor(kind="user", id="usr_resolved"),
        credential=forwarded.kind,
        credential_hash=forwarded.credential_hash,
        source=forwarded.source,
        request_id="req_resolved",
    )


def _app(engine: AsyncEngine, impl: Impl, clock: FakeClock, **kw: Any) -> FastAPI:
    app = FastAPI()
    install_error_handler(app)
    mount_internal(
        app, "m98", 1, impl, Bounded, engine=engine, context_resolver=_resolver, clock=clock, **kw
    )
    return app


@pytest.fixture
async def unreachable_engine() -> AsyncIterator[AsyncEngine]:
    """An engine that is never connected: any statement on it would fail, not succeed."""
    eng = create_engine("postgresql://nobody@127.0.0.1:9/none", pool_size=1, max_overflow=0)
    try:
        yield eng
    finally:
        await eng.dispose()


@pytest.fixture
def impl() -> Impl:
    return Impl()


@pytest.fixture
def clock() -> FakeClock:
    return FakeClock()


def _client(app: FastAPI) -> httpx.AsyncClient:
    return httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://internal")


def _headers(**extra: str) -> dict[str, str]:
    return {
        "Authorization": f"Service {ORCH}",
        "OAF-On-Behalf-Of": f"{TOKEN_HASH_BY_KIND['session']};{TENANT_ID}",
        "OAF-Source": "ui",
        **extra,
    }


def _code(r: httpx.Response) -> str:
    return str(r.json()["error"]["code"])


READ = "/internal/m98/v1/read"
SMALL = "/internal/m98/v1/small"


# ---- the catalogue ------------------------------------------------------------------------------


def test_the_new_codes_carry_the_contract_text() -> None:
    en, es = load_messages("en"), load_messages("es")
    assert en["request.too_large"] == "The request body is too large."
    assert es["request.too_large"] == "El cuerpo de la solicitud es demasiado grande."
    assert en["platform.unavailable"] == (
        "The service is not available right now. Try again shortly."
    )
    assert es["platform.unavailable"] == (
        "El servicio no está disponible en este momento. Inténtalo de nuevo en un momento."
    )


def test_the_defaults_are_the_contract_numbers() -> None:
    assert AUTH_TIMEOUT == 2.0
    assert DEFAULT_MAX_BODY_BYTES == 1024 * 1024
    caps = {op.name: op.spec.max_body_bytes for op in declared_operations(Bounded)}
    assert caps == {"read": DEFAULT_MAX_BODY_BYTES, "small": SMALL_CAP}


@pytest.mark.parametrize("bad", [0, -1, True, 1.5])
def test_a_body_cap_must_be_a_positive_integer(bad: Any) -> None:
    with pytest.raises(ValueError, match="max_body_bytes"):
        operation(
            callers=frozenset({"x"}), kinds=None, mutating=False, errors=(), max_body_bytes=bad
        )


@pytest.mark.parametrize("bad", [0, -1.0, float("nan"), float("inf")])
def test_an_auth_timeout_must_be_positive_and_finite(
    unreachable_engine: AsyncEngine, impl: Impl, clock: FakeClock, bad: float
) -> None:
    with pytest.raises(ValueError):
        _app(unreachable_engine, impl, clock, auth_timeout=bad)


# ---- deadline before auth -----------------------------------------------------------------------


async def test_expired_deadline_refused_without_db(
    unreachable_engine: AsyncEngine,
    impl: Impl,
    clock: FakeClock,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    lookup = StalledLookup()  # the lookup would block forever if it were ever reached
    monkeypatch.setattr(internal_http, "verify_service_token", lookup)
    async with _client(_app(unreachable_engine, impl, clock)) as http:
        async with asyncio.timeout(3):
            r = await http.post(
                READ, json={"text": "x"}, headers=_headers(**{"OAF-Deadline": str(clock() - 1)})
            )
    assert r.status_code == 504 and _code(r) == "platform.deadline_exceeded"
    assert lookup.entered == 0 and impl.calls == []


async def test_a_malformed_deadline_is_refused_without_db(
    unreachable_engine: AsyncEngine,
    impl: Impl,
    clock: FakeClock,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    lookup = StalledLookup()
    monkeypatch.setattr(internal_http, "verify_service_token", lookup)
    async with _client(_app(unreachable_engine, impl, clock)) as http:
        async with asyncio.timeout(3):
            r = await http.post(READ, json={"text": "x"}, headers=_headers(**{"OAF-Deadline": "x"}))
    assert r.status_code == 400 and _code(r) == "request.validation"
    assert lookup.entered == 0


async def test_a_missing_service_token_is_still_401_before_the_deadline(
    unreachable_engine: AsyncEngine,
    impl: Impl,
    clock: FakeClock,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    lookup = StalledLookup()
    monkeypatch.setattr(internal_http, "verify_service_token", lookup)
    connects: list[bool] = []

    @event.listens_for(unreachable_engine.sync_engine, "do_connect")
    def _connect(*args: Any) -> None:
        connects.append(True)

    h = _headers(**{"OAF-Deadline": str(clock() - 1)})
    del h["Authorization"]
    async with _client(_app(unreachable_engine, impl, clock)) as http:
        async with asyncio.timeout(3):
            missing = await http.post(READ, json={"text": "x"}, headers=h)
            malformed = await http.post(
                READ, json={"text": "x"}, headers={**h, "Authorization": "Bearer x"}
            )
    for r in (missing, malformed):
        assert r.status_code == 401 and _code(r) == "auth.unauthenticated"
    # The header parse that answered 401 touched no database: no lookup, no connection attempt.
    assert lookup.entered == 0 and connects == []


# ---- the bounded token lookup -------------------------------------------------------------------


async def test_stalled_token_lookup_times_out(
    unreachable_engine: AsyncEngine,
    impl: Impl,
    clock: FakeClock,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # No deadline at all: before this bound, nothing limited the lookup.
    lookup = StalledLookup()
    monkeypatch.setattr(internal_http, "verify_service_token", lookup)
    async with _client(_app(unreachable_engine, impl, clock)) as http:
        start = time.monotonic()
        async with asyncio.timeout(AUTH_TIMEOUT + 3):
            r = await http.post(READ, json={"text": "x"}, headers=_headers())
        took = time.monotonic() - start
    assert r.status_code == 503 and _code(r) == "platform.unavailable"
    assert AUTH_TIMEOUT - 0.1 <= took < AUTH_TIMEOUT + 1.0
    assert lookup.entered == 1 and lookup.cancelled == 1  # cut, not left running
    assert impl.calls == []


async def test_the_lookup_bound_is_the_time_left_when_that_is_shorter(
    unreachable_engine: AsyncEngine,
    impl: Impl,
    clock: FakeClock,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    lookup = StalledLookup()
    monkeypatch.setattr(internal_http, "verify_service_token", lookup)
    async with _client(_app(unreachable_engine, impl, clock, auth_timeout=30)) as http:
        start = time.monotonic()
        async with asyncio.timeout(5):
            r = await http.post(
                READ, json={"text": "x"}, headers=_headers(**{"OAF-Deadline": str(clock() + 0.3)})
            )
        took = time.monotonic() - start
    assert r.status_code == 503 and _code(r) == "platform.unavailable"
    assert took < 1.5 and lookup.cancelled == 1


async def test_the_auth_timeout_is_configurable(
    unreachable_engine: AsyncEngine,
    impl: Impl,
    clock: FakeClock,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    lookup = StalledLookup()
    monkeypatch.setattr(internal_http, "verify_service_token", lookup)
    async with _client(_app(unreachable_engine, impl, clock, auth_timeout=0.2)) as http:
        start = time.monotonic()
        async with asyncio.timeout(3):
            r = await http.post(READ, json={"text": "x"}, headers=_headers())
        took = time.monotonic() - start
    assert r.status_code == 503 and _code(r) == "platform.unavailable" and took < 1.0


@pytest.fixture
async def one_conn_pool(stub_db_url: str) -> AsyncIterator[AsyncEngine]:
    eng = create_engine(stub_db_url, pool_size=1, max_overflow=0, pool_timeout=30)
    try:
        yield eng
    finally:
        await eng.dispose()


async def test_pool_exhausted_does_not_exceed_deadline(
    one_conn_pool: AsyncEngine, impl: Impl, clock: FakeClock
) -> None:
    app = _app(one_conn_pool, impl, clock)
    async with _client(app) as http:
        # Warm: the single connection is opened, used and returned.
        ok = await http.post(READ, json={"text": "w"}, headers=_headers())
        assert ok.status_code == 200 and impl.calls == ["read"]
        async with one_conn_pool.connect() as held:  # the pool's only connection, taken
            await held.execute(text("SELECT 1"))
            start = time.monotonic()
            async with asyncio.timeout(5):  # the pool's own wait is 30 s
                r = await http.post(
                    READ,
                    json={"text": "x"},
                    headers=_headers(**{"OAF-Deadline": str(clock() + 0.5)}),
                )
            took = time.monotonic() - start
            assert r.status_code == 503 and _code(r) == "platform.unavailable"
            assert took < 0.5 + 0.7
            await held.rollback()
        # The abandoned checkout did not leak the connection: the next call gets it.
        again = await http.post(READ, json={"text": "y"}, headers=_headers())
        assert again.status_code == 200 and impl.calls == ["read", "read"]


async def test_a_lookup_stalled_in_the_database_is_cut_and_the_pool_recovers(
    one_conn_pool: AsyncEngine, stub_db_url: str, impl: Impl, clock: FakeClock
) -> None:
    import psycopg

    app = _app(one_conn_pool, impl, clock, auth_timeout=0.5)
    async with _client(app) as http:
        assert (await http.post(READ, json={"text": "w"}, headers=_headers())).status_code == 200
        # A second session holds a lock the lookup's own statement must wait for, in Postgres.
        async with await psycopg.AsyncConnection.connect(stub_db_url) as locker:
            await locker.execute("LOCK TABLE oaf.stub_service_tokens IN ACCESS EXCLUSIVE MODE")
            start = time.monotonic()
            async with asyncio.timeout(5):
                r = await http.post(READ, json={"text": "x"}, headers=_headers())
            took = time.monotonic() - start
            assert r.status_code == 503 and _code(r) == "platform.unavailable"
            assert took < 0.5 + 1.0
            await locker.rollback()
        again = await http.post(READ, json={"text": "y"}, headers=_headers())
        assert again.status_code == 200 and impl.calls == ["read", "read"]


# ---- the body cap -------------------------------------------------------------------------------


def _build(http: httpx.AsyncClient, url: str, mode: str, size: int) -> httpx.Request:
    """A request carrying ``size`` bytes, framed as ``mode`` says."""
    body = b"x" * size
    if mode == "chunked":

        async def gen() -> AsyncIterator[bytes]:
            for i in range(0, size, 4096):
                yield body[i : i + 4096]

        req = http.build_request("POST", url, content=gen(), headers=_headers())
        assert "content-length" not in req.headers
        assert req.headers["transfer-encoding"] == "chunked"
        return req
    req = http.build_request("POST", url, content=body, headers=_headers())
    if mode == "absent":
        del req.headers["Content-Length"]
    elif mode == "lying":
        req.headers["Content-Length"] = "10"
    else:
        assert mode == "correct" and req.headers["content-length"] == str(size)
    return req


MODES = ["correct", "absent", "lying", "chunked"]


@pytest.mark.parametrize("mode", MODES)
@pytest.mark.parametrize(("url", "cap"), [(READ, DEFAULT_MAX_BODY_BYTES), (SMALL, SMALL_CAP)])
async def test_body_over_cap_413(
    unreachable_engine: AsyncEngine,
    impl: Impl,
    clock: FakeClock,
    monkeypatch: pytest.MonkeyPatch,
    mode: str,
    url: str,
    cap: int,
) -> None:
    lookup = StalledLookup(answer="orchestrator")
    monkeypatch.setattr(internal_http, "verify_service_token", lookup)
    async with _client(_app(unreachable_engine, impl, clock)) as http:
        over = await http.send(_build(http, url, mode, cap + 1))
        # Exactly at the cap the body is read whole and judged as JSON: the cap did not fire.
        at = await http.send(_build(http, url, mode, cap))
    assert over.status_code == 413 and _code(over) == "request.too_large"
    assert at.status_code == 422 and _code(at) == "request.validation"
    assert lookup.entered == 2 and impl.calls == []


async def test_an_unauthenticated_oversized_body_is_401_not_413(
    unreachable_engine: AsyncEngine, impl: Impl, clock: FakeClock
) -> None:
    async with _client(_app(unreachable_engine, impl, clock)) as http:
        h = {**_headers(), "Authorization": "Service x"}
        r = await http.post(SMALL, content=b"x" * (SMALL_CAP + 1), headers=h)
    assert r.status_code == 401 and _code(r) == "auth.unauthenticated"


async def test_concurrent_oversized_bodies_bounded_memory(
    unreachable_engine: AsyncEngine,
    impl: Impl,
    clock: FakeClock,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """N callers each send an endless body at once. The listener reads each one only until it
    passes the cap: what it pulled from a caller is the cap plus the one chunk that crossed it,
    and the buffer it keeps for a request never grows past the cap."""
    monkeypatch.setattr(internal_http, "verify_service_token", StalledLookup(answer="orchestrator"))
    peaks: list[int] = []

    class TrackedBuffer(bytearray):
        """The listener's body buffer, recording its size each time it grows."""

        def __init__(self) -> None:
            super().__init__()
            self.slot = len(peaks)
            peaks.append(0)

        def __iadd__(self, other: Any) -> "TrackedBuffer":  # type: ignore[misc]
            super().__iadd__(other)
            peaks[self.slot] = max(peaks[self.slot], len(self))
            return self

    monkeypatch.setattr(internal_http, "bytearray", TrackedBuffer, raising=False)
    n = 8
    pulled = [0] * n
    # Requests whose body the listener has begun and not yet stopped reading: from the first
    # chunk it pulls to the one that crosses the cap, after which it pulls nothing more.
    reading: set[int] = set()
    most_at_once = [0]

    def endless(i: int) -> AsyncIterator[bytes]:
        async def gen() -> AsyncIterator[bytes]:
            while True:
                pulled[i] += CHUNK
                if pulled[i] > DEFAULT_MAX_BODY_BYTES:
                    reading.discard(i)
                else:
                    reading.add(i)
                    most_at_once[0] = max(most_at_once[0], len(reading))
                yield b"x" * CHUNK
                await asyncio.sleep(0)  # a network body arrives over time: let others run

        return gen()

    async with _client(_app(unreachable_engine, impl, clock)) as http:

        async def one(i: int) -> httpx.Response:
            return await http.post(READ, content=endless(i), headers=_headers())

        async with asyncio.timeout(10):
            responses = await asyncio.gather(*(one(i) for i in range(n)))
    # The bodies were really read side by side: every request was mid-body at the same moment.
    assert most_at_once == [n]
    assert [r.status_code for r in responses] == [413] * n
    assert all(_code(r) == "request.too_large" for r in responses)
    assert DEFAULT_MAX_BODY_BYTES % CHUNK == 0
    # The cap is a whole number of chunks, so the read that crosses it is the one after them.
    assert pulled == [DEFAULT_MAX_BODY_BYTES + CHUNK] * n
    # One buffer per request, each filled to the cap and no further. An empty list here would
    # mean the listener stopped using the tracked buffer, not that it buffered nothing.
    assert peaks == [DEFAULT_MAX_BODY_BYTES] * n
    assert impl.calls == []


async def test_a_body_at_the_cap_is_held_once(
    unreachable_engine: AsyncEngine,
    impl: Impl,
    clock: FakeClock,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A body exactly at the cap, in small chunks, is read whole and handed to validation
    without a second copy: the most the listener allocates is about one cap, not two."""
    monkeypatch.setattr(internal_http, "verify_service_token", StalledLookup(answer="orchestrator"))
    small = 16 * 1024
    cap = DEFAULT_MAX_BODY_BYTES

    async def gen() -> AsyncIterator[bytes]:
        for _ in range(cap // small):
            yield b"x" * small

    async with _client(_app(unreachable_engine, impl, clock)) as http:
        warm = await http.post(READ, content=b"x", headers=_headers())  # imports, caches
        assert warm.status_code == 422
        tracemalloc.start()
        try:
            base = tracemalloc.get_traced_memory()[0]
            tracemalloc.reset_peak()
            r = await http.post(READ, content=gen(), headers=_headers())
            peak = tracemalloc.get_traced_memory()[1] - base
        finally:
            tracemalloc.stop()
    # Read whole and judged (422 on non-JSON): the cap did not fire on a body at the cap.
    assert r.status_code == 422 and _code(r) == "request.validation"
    assert peak < 1.5 * cap, f"peak {peak} bytes for a {cap}-byte body"


async def test_a_declared_length_over_the_cap_is_refused_before_reading(
    unreachable_engine: AsyncEngine,
    impl: Impl,
    clock: FakeClock,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(internal_http, "verify_service_token", StalledLookup(answer="orchestrator"))
    pulled = [0]

    async def gen() -> AsyncIterator[bytes]:
        while True:
            pulled[0] += CHUNK
            yield b"x" * CHUNK

    async with _client(_app(unreachable_engine, impl, clock)) as http:
        req = http.build_request("POST", SMALL, content=gen(), headers=_headers())
        req.headers["Content-Length"] = str(SMALL_CAP + 1)
        async with asyncio.timeout(5):
            r = await http.send(req)
    assert r.status_code == 413 and _code(r) == "request.too_large" and pulled == [0]
