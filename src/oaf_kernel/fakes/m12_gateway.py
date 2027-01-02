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
import json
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
    RETRY_DELAYS,
    STREAM_RECHECK_SECONDS,
    SUBSCRIBABLE_EVENTS,
    ApiVersionInfo,
    RateDecision,
    WebhookAttempt,
    WebhookDelivery,
    WebhookSubscription,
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
from oaf_kernel.events import Event
from oaf_kernel.fakes.clock import FakeClock
from oaf_kernel.ids import new_id
from oaf_kernel.webhooks import sign_payload

__all__ = [
    "STATUS",
    "FakeApiVersions",
    "FakeGateway",
    "FakeOutboundWebhooks",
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


@dataclass
class _Attempt:
    """One send, kept because section 1 promises a row per attempt and never an update."""

    no: int
    at: datetime
    response_code: int | None
    error: str | None
    outcome: Literal["delivered", "retrying", "failed", "dropped"]


@dataclass
class _Delivery:
    id: str
    subscription_id: str
    event_type: str
    emitter: str
    event_id: str
    body: dict[str, Any]
    signature: str
    status: Literal["queued", "sending", "delivered", "failed", "dropped"]
    next_attempt_at: datetime | None
    resend_of: str | None
    created_at: datetime
    delivered_at: datetime | None = None
    attempts: list[_Attempt] = field(default_factory=list)


class FakeOutboundWebhooks:
    """Records deliveries instead of sending them, and runs the retry schedule against a clock.

    Not a transport. ``advance`` is the only thing that makes an attempt happen, so a test states
    the passage of time rather than waiting for it, and the schedule under test is
    ``RETRY_DELAYS`` rather than whatever the machine's clock did.

    The signing secret is fixed (``SIGNING_SECRET``) so a test can check a signature against
    ``oaf_kernel.webhooks.verify_payload`` without reaching into M3.
    """

    SIGNING_SECRET = b"whsec_fake"

    def __init__(self, now: datetime | None = None) -> None:
        self._now = now or datetime(2027, 1, 1, tzinfo=UTC)
        self._subs: dict[str, WebhookSubscription] = {}
        # The owning tenant, kept beside the row rather than read off ``created_by``: that field
        # names the actor who created the subscription, which is a different question and on a
        # real row is a user id rather than a tenant id.
        self._tenant_of: dict[str, str] = {}
        self._deliveries: dict[str, _Delivery] = {}
        self._fail: dict[str, int] = {}
        self._status: dict[str, int | None] = {}
        self._n = 0

    # --- setting a test up -----------------------------------------------------------------

    def subscribe(
        self, tenant_id: str, url: str, event_types: Sequence[str]
    ) -> WebhookSubscription:
        """Create a subscription, refusing an unlisted event type **here** rather than at delivery.

        Section 2b: a subscription that never fires is indistinguishable from a platform that
        never delivers, so the refusal is at subscribe time and carries
        ``webhook.event_type_unknown``.
        """
        if not url.startswith("https://"):
            raise ApiError("webhook.url_invalid", status=400)
        unknown = [t for t in event_types if t not in SUBSCRIBABLE_EVENTS]
        if unknown:
            raise ApiError("webhook.event_type_unknown", status=400)
        self._n += 1
        sub = WebhookSubscription(
            id=f"whs_{self._n}",
            url=url,
            event_types=list(event_types),
            active=True,
            paused_by_suspension=False,
            created_by=tenant_id,
            created_at=self._now,
        )
        self._subs[sub.id] = sub
        self._tenant_of[sub.id] = tenant_id
        return sub

    def fail_target(self, url: str, times: int, *, status: int | None = 500) -> None:
        """Make the next ``times`` sends to ``url`` fail.

        ``status`` is the response code the target answers with; ``None`` stands for a transport
        failure, where no response arrived at all and the attempt row carries no response code.
        """
        self._fail[url] = times
        self._status[url] = status

    # --- the protocol ----------------------------------------------------------------------

    async def deliver(self, event: Event) -> None:
        """One delivery row per matching active subscription, then return. Sending is the job's.

        Idempotent per (subscription, emitter, event id): running the consumer loop twice over the
        same event produces the one delivery it produced the first time, which is what the
        ``NULLS NOT DISTINCT`` uniqueness on the real table is for.
        """
        if event.type not in SUBSCRIBABLE_EVENTS:
            return
        for sub in self._subs.values():
            if self._tenant_of.get(sub.id) != event.tenant_id:
                continue
            if not sub.active or sub.paused_by_suspension or event.type not in sub.event_types:
                continue
            if any(
                d.subscription_id == sub.id
                and d.event_id == event.id
                and d.emitter == _emitter_of(event.type)
                and d.resend_of is None
                for d in self._deliveries.values()
            ):
                continue
            self._enqueue(sub, event.type, _emitter_of(event.type), event.id, _curated(event))

    async def resend(self, ctx: TenantContext, delivery_id: str) -> WebhookDelivery:
        """A new row naming the one it repeats, same emitter, event id and body, attempts at 0.

        **Known limit.** Resending the same original twice produces two rows whose
        ``(subscription_id, emitter, event_id, resend_of)`` are identical, which the real table
        refuses: it is unique on exactly that tuple, ``NULLS NOT DISTINCT``. This fake accepts a
        state the database would reject.

        Not fixed here on purpose. The contract gives ``resendWebhookDelivery`` one error,
        ``webhook.delivery_not_found``, and says nothing about a repeat; refusing with a code no
        contract names would be a published shape invented in this repository, which is the same
        reason the m01 scope types in #17 are not here either. It needs an answer in
        ``M12-outside-doors.md`` first: either a second resend is refused, and with which code, or
        it chains to the latest row rather than the original.
        """
        old = self._deliveries.get(delivery_id)
        if old is None or self._tenant_of.get(old.subscription_id) != ctx.tenant_id:
            # The same answer for another tenant's delivery as for one that does not exist, so a
            # caller cannot tell the two apart and probe for ids.
            raise ApiError("webhook.delivery_not_found", status=404)
        new = self._enqueue(
            self._subs[old.subscription_id],
            old.event_type,
            old.emitter,
            old.event_id,
            old.body,
            resend_of=old.id,
        )
        return self.delivery(new.id)

    # --- the clock, which is what makes an attempt happen -----------------------------------

    def advance(self, delta: timedelta) -> None:
        """Move the clock and send everything that has come due, repeatedly.

        A loop rather than one pass: a 24-hour jump has to run every attempt the schedule put
        inside that window, not just the first, or the nine-attempt schedule could never be
        exercised in a single step.
        """
        target = self._now + delta
        while True:
            due = [
                d
                for d in self._deliveries.values()
                if d.status in ("queued", "sending")
                and d.next_attempt_at is not None
                and d.next_attempt_at <= target
            ]
            if not due:
                break
            # Ordered by the numeric suffix, not the id string: sorting "whd_10" before "whd_9"
            # lets a later delivery's 410 deactivate the subscription before an earlier one is
            # sent, which changes the outcome of the earlier delivery.
            due.sort(key=lambda d: (d.next_attempt_at or target, int(d.id.rsplit("_", 1)[1])))
            head = due[0]
            self._now = max(self._now, head.next_attempt_at or self._now)
            self._send(head)
        self._now = target

    # --- reading the log -------------------------------------------------------------------

    def delivery(self, delivery_id: str) -> WebhookDelivery:
        d = self._deliveries[delivery_id]
        return WebhookDelivery(
            id=d.id,
            subscription_id=d.subscription_id,
            event_type=d.event_type,
            emitter=d.emitter,
            event_id=d.event_id,
            attempt_count=len(d.attempts),
            status=d.status,
            next_attempt_at=d.next_attempt_at,
            resend_of=d.resend_of,
            created_at=d.created_at,
            delivered_at=d.delivered_at,
        )

    def deliveries(self) -> list[WebhookDelivery]:
        return [self.delivery(i) for i in self._deliveries]

    def attempts(self, delivery_id: str) -> list[WebhookAttempt]:
        d = self._deliveries[delivery_id]
        return [
            WebhookAttempt(
                id=f"wha_{d.id}_{a.no}",
                delivery_id=d.id,
                attempt_no=a.no,
                started_at=a.at,
                finished_at=a.at,
                response_code=a.response_code,
                error=a.error,
                outcome=a.outcome,
            )
            for a in d.attempts
        ]

    def subscription(self, subscription_id: str) -> WebhookSubscription:
        sub = self._subs.get(subscription_id)
        if sub is None:
            raise ApiError("webhook.not_found", status=404)
        return sub

    def subscriptions(self) -> list[WebhookSubscription]:
        """Every stored subscription. A test needs this to say that a refusal stored nothing."""
        return list(self._subs.values())

    def sent_body(self, delivery_id: str) -> dict[str, Any]:
        """The body as it went on the wire, for a test that checks what a subscriber can read."""
        return dict(self._deliveries[delivery_id].body)

    def signature(self, delivery_id: str) -> str:
        return self._deliveries[delivery_id].signature

    # --- internals -------------------------------------------------------------------------

    def _enqueue(
        self,
        sub: WebhookSubscription,
        event_type: str,
        emitter: str,
        event_id: str,
        body: dict[str, Any],
        *,
        resend_of: str | None = None,
    ) -> _Delivery:
        self._n += 1
        raw = json.dumps(body, sort_keys=True, separators=(",", ":")).encode()
        d = _Delivery(
            id=f"whd_{self._n}",
            subscription_id=sub.id,
            event_type=event_type,
            emitter=emitter,
            event_id=event_id,
            body=dict(body),
            signature=sign_payload(self.SIGNING_SECRET, raw, int(self._now.timestamp())),
            status="queued",
            next_attempt_at=self._now,
            resend_of=resend_of,
            created_at=self._now,
        )
        self._deliveries[d.id] = d
        return d

    def _send(self, d: _Delivery) -> None:
        sub = self._subs[d.subscription_id]
        no = len(d.attempts) + 1
        if not sub.active or sub.paused_by_suspension:
            # Checked here and not only in ``deliver``: a delivery queued while the subscription
            # was live must not be sent after it is deactivated or the tenant is suspended, and a
            # 410 on one delivery deactivates the subscription while others are still queued.
            d.attempts.append(_Attempt(no, self._now, None, "subscription inactive", "dropped"))
            d.status, d.next_attempt_at = "dropped", None
            return
        # Re-signed for every attempt: the signature covers ``<t>.<body>`` and a verifier refuses
        # a timestamp more than five minutes old, so a signature minted at enqueue would be
        # rejected by every retry after the first five minutes.
        raw = json.dumps(d.body, sort_keys=True, separators=(",", ":")).encode()
        d.signature = sign_payload(self.SIGNING_SECRET, raw, int(self._now.timestamp()))
        left = self._fail.get(sub.url, 0)
        if left > 0:
            self._fail[sub.url] = left - 1
            code = self._status.get(sub.url)
            if code == 410:
                d.attempts.append(_Attempt(no, self._now, 410, "gone", "dropped"))
                d.status, d.next_attempt_at = "dropped", None
                self._subs[sub.id] = sub.model_copy(update={"active": False})
                return
            retries_used = no - 1
            if retries_used < len(RETRY_DELAYS):
                d.attempts.append(_Attempt(no, self._now, code, "refused", "retrying"))
                d.next_attempt_at = self._now + RETRY_DELAYS[retries_used]
                d.status = "queued"
            else:
                d.attempts.append(_Attempt(no, self._now, code, "refused", "failed"))
                d.status, d.next_attempt_at = "failed", None
            return
        d.attempts.append(_Attempt(no, self._now, 200, None, "delivered"))
        d.status, d.next_attempt_at, d.delivered_at = "delivered", None, self._now


def _emitter_of(event_type: str) -> str:
    """The schema an event type came from. ``run.*`` is M9's; the rest name their own module."""
    head = event_type.split(".", 1)[0]
    return "m09_orchestrator" if head == "run" else head


def _curated(event: Event) -> dict[str, Any]:
    """Type, event id, occurred-at, tenant id and the id fields, and **no data fields**.

    The suffix rule is a heuristic and is named as one here rather than patched again. A payload
    field called ``secret_id`` whose value is a string is, by the contract's own wording, an id
    field: nothing in this function can tell it from ``run_id``, and three successive attempts to
    make it tell were each a narrowing of the same guess. The real discriminator is the per-event
    list of id fields the contract owes and does not yet give, and M12 section 2b specifies a
    reader that returns no payload body at all rather than a filter over one. Until that list
    exists, a field ending ``_id`` that is not an id is a naming defect in the emitting module,
    and this is where it will surface.

    Section 2b: a run's output, a log line or a tool call's arguments are the tenant's and the
    subscriber is outside the platform, so the body names the run and the subscriber fetches what
    its own credential allows. Anything in the payload whose key does not end in ``_id`` is
    dropped here, which is the fake's stand-in for a reader that cannot return a payload body.
    """
    ids = {
        k: v
        for k, v in event.payload.items()
        if k.endswith("_id") and isinstance(v, str | int) and not isinstance(v, bool)
    }
    # The envelope is written last, so a payload field named ``tenant_id`` or ``event_id`` cannot
    # overwrite it: a subscriber told the wrong tenant is worse than one told nothing. And the
    # value is admitted by type as well as by name, because a key ending ``_id`` whose value is an
    # object would otherwise pass the whole object through.
    return {
        **ids,
        "type": event.type,
        "event_id": event.id,
        "occurred_at": event.time.isoformat(),
        "tenant_id": event.tenant_id,
    }
