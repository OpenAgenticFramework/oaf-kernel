# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""M12 Outside doors: the contract's section 2a types and Protocols (phase 1), verbatim.

Source: the glue repository's ``docs/architecture/contracts/M12-outside-doors.md``. A change here is
a design change: fix the contract there first. Docstrings and comments keep the contract's wording,
so some lines run past the length limit. Section 2b (phase 5) is below section 2a's types.
"""

# ruff: noqa: E501

from collections.abc import AsyncIterator
from datetime import date, datetime, timedelta
from typing import Any, Literal, Protocol

from fastapi import APIRouter, FastAPI
from pydantic import BaseModel

from oaf_kernel.context import TenantContext
from oaf_kernel.events import Event

__all__ = [
    "CORS_ALLOWED_HEADERS",
    "CORS_EXPOSED_HEADERS",
    "DEFAULT_RATE_LIMIT_PER_API_KEY",
    "DEFAULT_RATE_LIMIT_PER_TENANT",
    "RATE_LIMIT_WINDOW_SECONDS",
    "STREAM_RECHECK_SECONDS",
    "RETRY_DELAYS",
    "SUBSCRIBABLE_EVENTS",
    "ApiVersionInfo",
    "ApiVersions",
    "Gateway",
    "McpResult",
    "McpServer",
    "McpTool",
    "OutboundWebhooks",
    "RateDecision",
    "RateLimiter",
    "StreamGuard",
    "WebhookAttempt",
    "WebhookDelivery",
    "WebhookSubscription",
]

# Section 1: defaults (installation settings): 300 requests per minute per API key and 1,200 per
# minute per tenant; fixed one-minute windows; sessions count toward the tenant limit only.
DEFAULT_RATE_LIMIT_PER_API_KEY = 300
DEFAULT_RATE_LIMIT_PER_TENANT = 1200
RATE_LIMIT_WINDOW_SECONDS = 60
# Section 2a point 7 (ADR 0009 point 6): the token's row re-checked every 5 s while a stream is open.
STREAM_RECHECK_SECONDS = 5
# Section 2a point 4 (ADR 0009 point 5): the allowed request headers. ``If-Match`` and
# ``Idempotency-Key`` are request headers of the public API itself (an optimistic write and a
# retried POST), so a browser on the UI's origin must be allowed to send them. ``If-None-Match`` is
# the conditional read of ``getAgent`` / ``getWorkflow`` the UI's edit-lock refresh sends (amended
# 2026-11-26, oaf-api#605).
CORS_ALLOWED_HEADERS: tuple[str, ...] = (
    "Authorization",
    "Content-Type",
    "Idempotency-Key",
    "If-Match",
    "If-None-Match",
    "Last-Event-ID",
    "X-OAF-Auth",
    "traceparent",
)
# The response headers a browser on a UI origin may read. ``ETag`` is what a client sends back as
# ``If-Match`` on its next write, so a cross-origin UI cannot edit anything without it.
CORS_EXPOSED_HEADERS: tuple[str, ...] = (
    "Deprecation",
    "ETag",
    "Retry-After",
    "Sunset",
    "X-Request-ID",
)


class Gateway(Protocol):
    def mount(self, module: str, router: APIRouter, version: str = "v1") -> None:
        """Serve a module's router under /<version>; every route then gets context, limits, errors, CORS."""

    def install(self, app: FastAPI) -> None:
        """Install the error handler, request id, context resolver, CORS, auth-origin check, rate limits, version headers."""


class RateDecision(BaseModel):
    """An allowed request's count; the gateway turns it into the rate-limit response headers."""

    scope: Literal["api_key", "tenant"]  # the tighter of the two limits that applied
    limit: int  # requests per window for that scope
    remaining: int  # left in the window after this request
    window_start: datetime  # start of the one-minute window


class RateLimiter(Protocol):
    async def check(self, ctx: TenantContext) -> RateDecision:
        """Count this request against the caller's key and tenant limits; raise `api.rate_limited` (429) when over."""


class StreamGuard(Protocol):
    # As written in the contract: a coroutine that returns the guarded iterator, so a caller does
    # ``async for chunk in await guard.guard(ctx, stream)``.
    async def guard(self, ctx: TenantContext, stream: AsyncIterator[bytes]) -> AsyncIterator[bytes]:
        """Close the stream at the access token's expiry, and within 5 s of its revocation."""


class ApiVersionInfo(BaseModel):
    version: str  # "v1"
    released_on: date
    successor_released_on: date | None  # set once the next version is released (deprecation starts)


class ApiVersions(Protocol):
    def served(self) -> list[ApiVersionInfo]:
        """Each served version, its release date and its successor's release date (from the versions file)."""

    def response_headers(self, version: str) -> dict[str, str]:
        """Deprecation headers for a version whose successor is released; empty otherwise."""


# --- Section 2b: outbound webhooks and the MCP server (phase 5) ----------------------------------

# Section 2b: the subscribable set is every event type section 4 names as a phase 5 consumer, and
# nothing else. A type outside it is ``webhook.event_type_unknown`` (400) **at subscribe time**, not
# silently ignored at delivery time, because a subscription that never fires is indistinguishable
# from a platform that never delivers.
SUBSCRIBABLE_EVENTS: frozenset[str] = frozenset(
    {
        "run.run.succeeded",
        "run.run.failed",
        "run.pending_action.created",
        "templates.version.published",
        "observability.alert.raised",
    }
)

# Delay before each attempt **after the first**, which is sent immediately: nine attempts in all,
# the last about 23 hours after the event.
#
# The M12 contract's section 2b says six retries at 1 min, 5 min, 30 min, 2 h, 6 h and 24 h, and
# gives a reason tied to that schedule ("about 33 hours"). Three other records say this one instead:
# glue's own ``docs/overview/decisions.md`` row for P5-1b, ``oaf-api``'s SPEC, and the design comment
# on oaf-kernel#17. Ruled 2027-01-02 in favour of these nine; the contract is being amended to match
# rather than this file diverging from it quietly. If the amendment lands the other way, this tuple
# is what changes, and ``test_retry_delays_match_the_ruling`` is where it is written down.
RETRY_DELAYS: tuple[timedelta, ...] = (
    timedelta(seconds=30),
    timedelta(minutes=2),
    timedelta(minutes=10),
    timedelta(minutes=30),
    timedelta(hours=1),
    timedelta(hours=3),
    timedelta(hours=6),
    timedelta(hours=12),
)


class WebhookSubscription(BaseModel):
    id: str  # whs_…
    url: str  # https only, re-checked at every delivery
    event_types: list[str]  # from the subscribable set above
    active: bool
    paused_by_suspension: bool  # the tenant is suspended; the tenant cannot clear this
    created_by: str
    created_at: datetime


class WebhookDelivery(BaseModel):
    id: str  # whd_…
    subscription_id: str
    event_type: str
    emitter: str  # the schema the event came from
    event_id: str  # unique only within that emitter, so both are carried
    attempt_count: int  # 0 before the first send; the attempts themselves are rows
    status: Literal["queued", "sending", "delivered", "failed", "dropped"]
    next_attempt_at: datetime | None
    resend_of: str | None  # the delivery this one repeats
    created_at: datetime
    delivered_at: datetime | None


class WebhookAttempt(BaseModel):
    """One attempt at a delivery. Section 1: inserted and never updated.

    The delivery row carries the current state and ``attempt_count``; the history lives here. A
    mutable last-response field on the delivery row cannot answer "what did this endpoint do the last
    six times", which is the question a tenant debugging a webhook actually has.

    ``response_code`` is null for a transport failure, and that is why section 2b point 5 takes the
    status rather than a boolean: a 410 and a connection reset both arrive as "false", and only one
    of them deactivates the subscription.
    """

    id: str
    delivery_id: str
    attempt_no: int
    started_at: datetime
    finished_at: datetime | None
    response_code: int | None  # null for a transport failure
    error: str | None
    outcome: Literal["delivered", "retrying", "failed", "dropped"]


class OutboundWebhooks(Protocol):
    async def deliver(self, event: Event) -> None:
        """Fan an event out to the tenant's matching subscriptions; signed, retried with back-off.
        Called by the event job, under a credential whose tenant the emitter's own definer set: it
        enqueues one delivery row and one job per matching subscription through
        ``oaf.enqueue_webhook_delivery(uuid, text, text)`` (A18) and returns. The consumer loop itself holds
        nothing and only turns a subscribable event into that job. The sending is the job's."""

    async def resend(self, ctx: TenantContext, delivery_id: str) -> WebhookDelivery:
        """Queue a new attempt of a logged delivery: a new row naming the one it repeats, with the
        same emitter, event id and body, attempt count back to 0."""


class McpTool(BaseModel):
    name: str  # the public operationId, or an agent's mcp_tool_name()
    title: str
    description: str
    input_schema: dict[str, Any]  # JSON Schema, from the published OpenAPI document
    operation_id: str  # the one public operation it maps to
    effect: Literal["read", "write_act"]  # M05's word, so one vocabulary covers both MCP sides


class McpResult(BaseModel):
    content: list[dict[str, Any]]  # MCP content blocks
    is_error: bool
    structured: dict[str, Any] | None  # the operation's response body, unchanged


class McpServer(Protocol):
    async def list_tools(self, ctx: TenantContext) -> list[McpTool]:
        """Tools the caller's role (and key scope) allows; each maps to one public operationId."""

    async def call_tool(
        self, ctx: TenantContext, name: str, arguments: dict[str, Any]
    ) -> McpResult:
        """Run the mapped public operation with the caller's own context and permissions."""
