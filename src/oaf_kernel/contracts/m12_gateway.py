# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""M12 Outside doors: the contract's section 2a types and Protocols (phase 1), verbatim.

Source: the glue repository's ``docs/architecture/contracts/M12-outside-doors.md``. A change here is
a design change: fix the contract there first. Docstrings and comments keep the contract's wording,
so some lines run past the length limit. Section 2b (phase 5, draft) is not here yet.
"""

# ruff: noqa: E501

from collections.abc import AsyncIterator
from datetime import date, datetime
from typing import Literal, Protocol

from fastapi import APIRouter, FastAPI
from pydantic import BaseModel

from oaf_kernel.context import TenantContext

__all__ = [
    "CORS_ALLOWED_HEADERS",
    "CORS_EXPOSED_HEADERS",
    "DEFAULT_RATE_LIMIT_PER_API_KEY",
    "DEFAULT_RATE_LIMIT_PER_TENANT",
    "RATE_LIMIT_WINDOW_SECONDS",
    "STREAM_RECHECK_SECONDS",
    "ApiVersionInfo",
    "ApiVersions",
    "Gateway",
    "RateDecision",
    "RateLimiter",
    "StreamGuard",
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
