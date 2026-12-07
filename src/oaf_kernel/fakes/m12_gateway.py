# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""``FakeGateway``: contract M12 section 6 (phase 1).

It mounts routers on a test FastAPI app with the kernel error handler and a bearer-keyed context
resolver, so any module's tests run "behind the gateway" without M1. Its ``RateLimiter`` counts in
memory per tenant and per API key in fixed one-minute windows, with configurable limits, and can be
told to answer ``api.rate_limited`` on the next N calls. Its auth-origin check and CORS use a
configured UI origin list (by default the one ``Setup.get_public_origins`` returns). Its
``StreamGuard`` closes on a fake clock and after an explicit ``revoke``, so streams can be tested
without waiting 5 s. It can be told to raise ``api.rate_limited``, ``api.database_unreachable``,
``auth.origin_refused`` and ``auth.auth_header_required``.

Section 6 control hooks (they take a tenant id, as seeding does): ``issue`` mints a credential for
a tenant; ``revoke``, ``advance``, ``set_ui_origins``, ``set_versions``, ``fail_next`` and
``rate_limiter.set_limits`` / ``rate_limiter.refuse_next`` steer the fake. No operation the gateway
serves takes a tenant id: the tenant always comes from the credential.
"""

import asyncio
import contextlib
import hashlib
import math
import secrets
from collections.abc import AsyncIterator, Sequence
from dataclasses import dataclass, field
from datetime import UTC, date, datetime, time, timedelta
from email.utils import format_datetime
from typing import Any, Literal

from fastapi import APIRouter, Depends, FastAPI, Request
from fastapi.responses import JSONResponse, Response
from pydantic import SecretStr
from starlette.datastructures import Headers, MutableHeaders
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from oaf_kernel.context import Actor, TenantContext, current_context
from oaf_kernel.contracts.m01_identity import COOKIE_GUARDED_OPERATIONS
from oaf_kernel.contracts.m12_gateway import (
    CORS_ALLOWED_HEADERS,
    CORS_EXPOSED_HEADERS,
    DEFAULT_RATE_LIMIT_PER_API_KEY,
    DEFAULT_RATE_LIMIT_PER_TENANT,
    RATE_LIMIT_WINDOW_SECONDS,
    STREAM_RECHECK_SECONDS,
    ApiVersionInfo,
    RateDecision,
)
from oaf_kernel.contracts.m17_setup import Setup
from oaf_kernel.errors import (
    REQUEST_ID_HEADER,
    ApiError,
    error_body,
    install_error_handler,
    preferred_language,
    request_id_of,
)
from oaf_kernel.fakes.clock import FakeClock
from oaf_kernel.ids import new_id

__all__ = [
    "STATUS",
    "FakeApiVersions",
    "FakeGateway",
    "FakeRateLimiter",
    "FakeStreamGuard",
    "RateLimitedError",
]

# The status of every code this fake raises (M12 section 5; the two auth codes are M01's).
STATUS: dict[str, int] = {
    "api.rate_limited": 429,
    "api.database_unreachable": 503,
    "auth.origin_refused": 403,
    "auth.auth_header_required": 403,
    "auth.unauthenticated": 401,
}
InjectableCode = Literal[
    "api.rate_limited",
    "api.database_unreachable",
    "auth.origin_refused",
    "auth.auth_header_required",
]
_WINDOW = timedelta(seconds=RATE_LIMIT_WINDOW_SECONDS)
_SWEEP_AFTER = timedelta(minutes=10)  # section 1: buckets older than ten minutes are swept
_RECHECK = timedelta(seconds=STREAM_RECHECK_SECONDS)
_ALLOWED_METHODS = "GET, POST, PUT, PATCH, DELETE"


def _sha256(value: str) -> str:
    return hashlib.sha256(value.encode()).hexdigest()


class RateLimitedError(ApiError):
    """``api.rate_limited`` with the ``Retry-After`` header the gateway sends with it."""

    def __init__(self, scope: Literal["api_key", "tenant"], retry_after_seconds: int) -> None:
        super().__init__(
            "api.rate_limited",
            status=STATUS["api.rate_limited"],
            details={"scope": scope, "retry_after_seconds": retry_after_seconds},
        )
        self.retry_after_seconds = retry_after_seconds


# --- rate limits ---------------------------------------------------------------------------------


class FakeRateLimiter:
    """``RateLimiter`` in memory: one counter per (tenant, scope, subject, one-minute window).

    An API key counts toward its own limit and its tenant's; every other credential (a session)
    counts toward the tenant's only. Each request is counted before it is judged, as one
    ``INSERT … ON CONFLICT DO UPDATE`` per scope would count it.
    """

    def __init__(
        self,
        clock: FakeClock,
        *,
        per_api_key: int = DEFAULT_RATE_LIMIT_PER_API_KEY,
        per_tenant: int = DEFAULT_RATE_LIMIT_PER_TENANT,
    ) -> None:
        self._clock = clock
        self.per_api_key = per_api_key
        self.per_tenant = per_tenant
        self._counts: dict[tuple[str, str, str, datetime], int] = {}
        self._refusals = 0

    def set_limits(self, *, per_api_key: int, per_tenant: int) -> None:
        self.per_api_key, self.per_tenant = per_api_key, per_tenant

    def refuse_next(self, calls: int = 1) -> None:
        """Answer ``api.rate_limited`` on the next ``calls`` checks, whatever the counts."""
        self._refusals += calls

    def window_start(self) -> datetime:
        now = self._clock.now()
        return now - timedelta(seconds=now.second, microseconds=now.microsecond)

    def _bump(self, key: tuple[str, str, str, datetime]) -> int:
        self._counts[key] = self._counts.get(key, 0) + 1
        return self._counts[key]

    async def check(self, ctx: TenantContext) -> RateDecision:
        start = self.window_start()
        for key in [k for k in self._counts if k[3] < start - _SWEEP_AFTER]:
            del self._counts[key]
        retry_after = max(1, math.ceil((start + _WINDOW - self._clock.now()).total_seconds()))
        is_key = ctx.credential == "api_key"
        tenant_count = self._bump((ctx.tenant_id, "tenant", ctx.tenant_id, start))
        key_count = self._bump((ctx.tenant_id, "api_key", ctx.actor.id, start)) if is_key else 0
        if self._refusals:
            self._refusals -= 1
            raise RateLimitedError("api_key" if is_key else "tenant", retry_after)
        if is_key and key_count > self.per_api_key:
            raise RateLimitedError("api_key", retry_after)
        if tenant_count > self.per_tenant:
            raise RateLimitedError("tenant", retry_after)
        tenant_left = self.per_tenant - tenant_count
        if is_key and self.per_api_key - key_count <= tenant_left:
            return RateDecision(
                scope="api_key",
                limit=self.per_api_key,
                remaining=self.per_api_key - key_count,
                window_start=start,
            )
        return RateDecision(
            scope="tenant", limit=self.per_tenant, remaining=tenant_left, window_start=start
        )


# --- API versions --------------------------------------------------------------------------------


def _one_year_after(day: date) -> date:
    try:
        return day.replace(year=day.year + 1)
    except ValueError:  # 29 February
        return day.replace(year=day.year + 1, day=28)


class FakeApiVersions:
    """``ApiVersions`` over a configured versions file.

    M12 OQ 3 (ruled 2026-10-31): while a version's successor is released, exactly ``Deprecation``
    (RFC 9745, ``@`` and the unix seconds of the successor's release) and ``Sunset`` (RFC 8594, the
    IMF-fixdate twelve months after that release), and no other deprecation header.
    """

    def __init__(self, versions: Sequence[ApiVersionInfo]) -> None:
        self._versions = [v.model_copy() for v in versions]

    def set(self, versions: Sequence[ApiVersionInfo]) -> None:
        self._versions = [v.model_copy() for v in versions]

    def served(self) -> list[ApiVersionInfo]:
        return [v.model_copy() for v in self._versions]

    def response_headers(self, version: str) -> dict[str, str]:
        info = next((v for v in self._versions if v.version == version), None)
        if info is None or info.successor_released_on is None:
            return {}
        successor = datetime.combine(info.successor_released_on, time(), UTC)
        sunset = datetime.combine(_one_year_after(info.successor_released_on), time(), UTC)
        return {
            "Deprecation": f"@{int(successor.timestamp())}",
            "Sunset": format_datetime(sunset, usegmt=True),
        }


# --- credentials and streams ---------------------------------------------------------------------


@dataclass
class _Credential:
    ctx: TenantContext  # its credential hash is excluded from repr by TenantContext itself
    expires_at: datetime
    revoked: bool = field(default=False)


class FakeStreamGuard:
    """``StreamGuard`` on the fake clock: a stream ends once the clock reaches the credential's
    expiry, and at the first 5-second re-check after the credential is revoked. The clock moving
    (``FakeGateway.advance``) wakes every open stream, so a stream closes with nothing more sent."""

    def __init__(self, gateway: "FakeGateway") -> None:
        self._gateway = gateway
        self._wakers: set[asyncio.Event] = set()

    def wake(self) -> None:
        for event in self._wakers:
            event.set()

    async def guard(self, ctx: TenantContext, stream: AsyncIterator[bytes]) -> AsyncIterator[bytes]:
        credential = self._gateway._live(ctx.credential_hash.get_secret_value())
        if credential is None:
            raise ApiError("auth.unauthenticated", status=STATUS["auth.unauthenticated"])
        return self._guarded(credential, stream)

    async def _guarded(
        self, credential: _Credential, stream: AsyncIterator[bytes]
    ) -> AsyncIterator[bytes]:
        clock = self._gateway.clock
        next_check = clock.now() + _RECHECK
        wake = asyncio.Event()
        self._wakers.add(wake)
        pending: asyncio.Future[bytes] | None = None

        def must_close() -> bool:
            nonlocal next_check
            now = clock.now()
            if now >= credential.expires_at:
                return True
            while now >= next_check:  # the 5-second re-check of the credential's row
                if credential.revoked:
                    return True
                next_check += _RECHECK
            return False

        try:
            while not must_close():
                if pending is None:
                    pending = asyncio.ensure_future(anext(stream))
                waiter = asyncio.ensure_future(wake.wait())
                racing: set[asyncio.Future[Any]] = {pending, waiter}
                try:
                    await asyncio.wait(racing, return_when=asyncio.FIRST_COMPLETED)
                finally:
                    waiter.cancel()
                wake.clear()
                if pending.done():
                    done, pending = pending, None
                    try:
                        chunk = done.result()
                    except StopAsyncIteration:
                        return
                    if must_close():
                        return
                    yield chunk
        finally:
            self._wakers.discard(wake)
            if pending is not None:
                pending.cancel()
                with contextlib.suppress(BaseException):
                    await pending
            aclose = getattr(stream, "aclose", None)
            if aclose is not None:
                await aclose()


# --- the gateway ---------------------------------------------------------------------------------


class _Edge:
    """Pure ASGI middleware: CORS for the recorded UI origins and the version's deprecation
    headers, on every response (errors and 404s included)."""

    def __init__(self, app: ASGIApp, gateway: "FakeGateway") -> None:
        self.app = app
        self.gateway = gateway

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        gateway = self.gateway
        request_headers = Headers(scope=scope)
        origin = request_headers.get("origin")
        path: str = scope["path"]
        version = path.split("/")[1] if path.startswith("/") else ""
        extra = dict(gateway.versions.response_headers(version))
        allowed = origin is not None and origin in await gateway.ui_origins()
        if allowed:
            assert origin is not None
            extra["Access-Control-Allow-Origin"] = origin
            extra["Vary"] = "Origin"
            if path.startswith(f"/{version}/auth/"):
                extra["Access-Control-Allow-Credentials"] = "true"
            preflight = scope["method"] == "OPTIONS" and (
                "access-control-request-method" in request_headers
            )
            if preflight:
                extra["Access-Control-Allow-Methods"] = _ALLOWED_METHODS
                extra["Access-Control-Allow-Headers"] = ", ".join(CORS_ALLOWED_HEADERS)
                extra["Access-Control-Max-Age"] = "600"
                await Response(status_code=204, headers=extra)(scope, receive, send)
                return
            extra["Access-Control-Expose-Headers"] = ", ".join(CORS_EXPOSED_HEADERS)
        # A preflight from any other origin goes on to the app, which answers it in the one error
        # shape (405 on a route without OPTIONS, 404 on an unknown path) and with no CORS header.

        async def send_with_headers(message: Message) -> None:
            if message["type"] == "http.response.start":
                headers = MutableHeaders(scope=message)
                for name, value in extra.items():
                    headers[name] = value
            await send(message)

        await self.app(scope, receive, send_with_headers)


class FakeGateway:
    """``Gateway`` (M12 section 6) over its own test app, ``self.app``."""

    def __init__(
        self,
        *,
        clock: FakeClock | None = None,
        setup: Setup | None = None,
        versions: Sequence[ApiVersionInfo] | None = None,
        release: str = "0.0.0",
    ) -> None:
        from oaf_kernel.fakes.m17_setup import FakeSetup  # its defaults: the same-site local layout

        self.clock = clock or FakeClock()
        self.setup: Setup = setup or FakeSetup(clock=self.clock)
        self.release = release
        self.rate_limiter = FakeRateLimiter(self.clock)
        self.stream_guard = FakeStreamGuard(self)
        self.versions = FakeApiVersions(
            versions
            if versions is not None
            else [
                ApiVersionInfo(
                    version="v1", released_on=date(2026, 1, 1), successor_released_on=None
                )
            ]
        )
        # M12 section 2a point 5: the list is M01's, never a copy.
        self.guarded_operations: frozenset[str] = COOKIE_GUARDED_OPERATIONS
        self._ui_origins: list[str] | None = None
        self._credentials: dict[str, _Credential] = {}
        self._failures: list[InjectableCode] = []
        self.app = FastAPI(openapi_url="/v1/openapi.json", docs_url="/v1/docs", redoc_url=None)
        self.install(self.app)

    # --- Gateway -----------------------------------------------------------------------------

    def install(self, app: FastAPI) -> None:
        install_error_handler(app)
        app.add_exception_handler(RateLimitedError, _render_rate_limited)
        app.dependency_overrides[current_context] = self._current_context
        app.add_middleware(_Edge, gateway=self)
        own = APIRouter(dependencies=[Depends(self._injected)])
        own.add_api_route("/health", self._health, methods=["GET"], operation_id="getHealth")
        app.include_router(own, prefix="/v1")
        self.app = app

    def mount(self, module: str, router: APIRouter, version: str = "v1") -> None:
        self.app.include_router(router, prefix=f"/{version}", dependencies=[Depends(self._gate)])
        self.app.openapi_schema = None  # FastAPI before 0.116 caches the document: regenerate it

    # --- section 6 control hooks -------------------------------------------------------------

    def issue(
        self,
        tenant_id: str,
        kind: Literal["session", "api_key"] = "session",
        *,
        lifetime: timedelta = timedelta(minutes=15),
    ) -> tuple[SecretStr, TenantContext]:
        """Mint a credential the gateway resolves (seeding: it names the tenant)."""
        value = SecretStr(f"planted-{kind}-{secrets.token_hex(16)}")
        actor = (
            Actor(kind="api_key", id=new_id("key"))
            if kind == "api_key"
            else Actor(kind="user", id=new_id("usr"))
        )
        ctx = TenantContext(
            tenant_id=tenant_id,
            actor=actor,
            credential=kind,
            credential_hash=SecretStr(_sha256(value.get_secret_value())),
            source="api_key" if kind == "api_key" else "ui",
            request_id=new_id("req"),
        )
        self._credentials[ctx.credential_hash.get_secret_value()] = _Credential(
            ctx=ctx, expires_at=self.clock.now() + lifetime
        )
        return value, ctx

    def revoke(self, ctx: TenantContext) -> None:
        credential = self._credentials.get(ctx.credential_hash.get_secret_value())
        if credential is not None:
            credential.revoked = True
        self.stream_guard.wake()

    def advance(self, delta: timedelta) -> None:
        self.clock.advance(delta)
        self.stream_guard.wake()

    def set_ui_origins(self, origins: Sequence[str]) -> None:
        """Use this list instead of ``Setup.get_public_origins``."""
        self._ui_origins = list(origins)

    def set_versions(self, versions: Sequence[ApiVersionInfo]) -> None:
        self.versions.set(versions)

    def fail_next(self, code: InjectableCode, calls: int = 1) -> None:
        """Raise ``code`` on the next ``calls`` requests the gateway handles."""
        if code == "api.rate_limited":
            self.rate_limiter.refuse_next(calls)
        else:
            self._failures.extend([code] * calls)

    async def ui_origins(self) -> list[str]:
        if self._ui_origins is not None:
            return list(self._ui_origins)
        return list((await self.setup.get_public_origins()).ui_origins)

    # --- request handling --------------------------------------------------------------------

    def _live(self, credential_hash: str) -> _Credential | None:
        credential = self._credentials.get(credential_hash)
        if credential is None or credential.revoked:
            return None
        if self.clock.now() >= credential.expires_at:
            return None
        return credential

    def _resolve(self, request: Request) -> TenantContext | None:
        scheme, _, value = request.headers.get("authorization", "").partition(" ")
        if scheme.lower() != "bearer" or not value:
            return None
        credential = self._live(_sha256(value.strip()))
        if credential is None:
            return None
        return credential.ctx.model_copy(update={"request_id": request_id_of(request)})

    def _raise_injected(self, *codes: InjectableCode) -> None:
        for code in codes:
            if code in self._failures:
                self._failures.remove(code)
                raise ApiError(code, status=STATUS[code])

    async def _injected(self, request: Request) -> None:
        self._raise_injected("api.database_unreachable")

    async def _gate(self, request: Request) -> None:
        """In front of every mounted route: injected failures, the auth-origin check on M01's
        guarded operations, then the caller's context and its rate limits."""
        self._raise_injected(
            "api.database_unreachable", "auth.origin_refused", "auth.auth_header_required"
        )
        operation = getattr(request.scope.get("route"), "operation_id", None)
        if operation in self.guarded_operations:
            if request.headers.get("origin") not in await self.ui_origins():
                raise ApiError("auth.origin_refused", status=STATUS["auth.origin_refused"])
            if request.headers.get("x-oaf-auth") != "1":
                raise ApiError(
                    "auth.auth_header_required", status=STATUS["auth.auth_header_required"]
                )
        ctx = self._resolve(request)
        if ctx is not None:
            request.state.oaf_context = ctx
            await self.rate_limiter.check(ctx)

    async def _current_context(self, request: Request) -> TenantContext:
        ctx: TenantContext | None = getattr(request.state, "oaf_context", None)
        if ctx is None:
            ctx = self._resolve(request)
        if ctx is None:
            raise ApiError("auth.unauthenticated", status=STATUS["auth.unauthenticated"])
        return ctx

    async def _health(self) -> dict[str, str]:
        return {"status": "ok", "version": self.release}


async def _render_rate_limited(request: Request, exc: Exception) -> JSONResponse:
    assert isinstance(exc, RateLimitedError)
    request_id = request_id_of(request)
    language = preferred_language(request.headers.get("accept-language"))
    body = error_body(exc.code, language=language, request_id=request_id, details=exc.details)
    return JSONResponse(
        body,
        status_code=exc.status,
        headers={"Retry-After": str(exc.retry_after_seconds), REQUEST_ID_HEADER: request_id},
    )
