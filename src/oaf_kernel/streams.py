# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""Streams: ``TokenStreamGuard``, SSE frames and SSE headers.

``TokenStreamGuard`` (M12 section 2a point 7; ADR 0009 point 6) moved here unchanged from
``oaf-api``'s ``m12_outside_doors/stream_guard.py``, so every service that streams (``oaf-api``'s
gateway, ``oaf-orchestrator``'s run events) closes a stream the same way; ``oaf-api`` re-exports it.

While a stream is open, the presenting credential is re-checked through
``M01.is_credential_live`` every 5 seconds (``RECHECK_SECONDS``), on a fixed grid from the moment
the stream opened; the stream closes, with nothing more sent, at the first re-check that finds it
revoked or expired. A chunk that arrives once a re-check is due waits for that re-check, so nothing
is sent past a due check that would have closed the stream.

``TenantContext`` carries no expiry and M01 offers no call that returns one, so expiry is seen by
the same re-check: the stream closes within 5 seconds of the token's ``expires_at`` (exactly at it
when the expiry falls on the grid). Closing exactly at ``expires_at`` needs the expiry in the
context or from M01; recorded on oaf-api#7.

``wake()`` makes every open stream look at the clock now instead of at its next timer; a test that
moves an injected clock calls it, as ``FakeGateway.advance`` does for the fake.

``sse_frame`` writes one Server-Sent Events frame and ``SSE_HEADERS`` are the response headers
every event stream sends (phase 2 global constraints: no caching, no proxy buffering).
"""

import asyncio
import contextlib
import re
from collections.abc import AsyncIterator, Callable, Mapping
from datetime import datetime, timedelta
from types import MappingProxyType
from typing import Any, ClassVar, Protocol

from oaf_kernel.context import TenantContext
from oaf_kernel.contracts.m12_gateway import STREAM_RECHECK_SECONDS
from oaf_kernel.errors import ApiError

__all__ = ["SSE_HEADERS", "CredentialLiveness", "TokenStreamGuard", "sse_frame"]


class CredentialLiveness(Protocol):
    async def is_credential_live(self, ctx: TenantContext) -> bool: ...


class TokenStreamGuard:
    """``StreamGuard`` over M01's liveness check and a clock."""

    RECHECK_SECONDS: ClassVar[int] = STREAM_RECHECK_SECONDS

    def __init__(self, credentials: CredentialLiveness, clock: Callable[[], datetime]) -> None:
        self._credentials = credentials
        self._clock = clock
        self._wakers: set[asyncio.Event] = set()

    def wake(self) -> None:
        for event in self._wakers:
            event.set()

    async def guard(self, ctx: TenantContext, stream: AsyncIterator[bytes]) -> AsyncIterator[bytes]:
        if not await self._credentials.is_credential_live(ctx):
            raise ApiError("auth.unauthenticated", status=401)
        return self._guarded(ctx, stream)

    async def _guarded(
        self, ctx: TenantContext, stream: AsyncIterator[bytes]
    ) -> AsyncIterator[bytes]:
        recheck = timedelta(seconds=self.RECHECK_SECONDS)
        next_check = self._clock() + recheck
        wake = asyncio.Event()
        self._wakers.add(wake)
        pending: asyncio.Future[bytes] | None = None

        async def must_close() -> bool:
            nonlocal next_check
            now = self._clock()
            if now < next_check:
                return False
            while next_check <= now:  # catch up the grid; one look at the row covers it
                next_check += recheck
            return not await self._credentials.is_credential_live(ctx)

        try:
            while not await must_close():
                if pending is None:
                    pending = asyncio.ensure_future(anext(stream))
                waiter = asyncio.ensure_future(wake.wait())
                racing: set[asyncio.Future[Any]] = {pending, waiter}
                timeout = max(0.0, (next_check - self._clock()).total_seconds())
                try:
                    await asyncio.wait(racing, timeout=timeout, return_when=asyncio.FIRST_COMPLETED)
                finally:
                    waiter.cancel()
                wake.clear()
                if pending.done():
                    done, pending = pending, None
                    try:
                        chunk = done.result()
                    except StopAsyncIteration:
                        return
                    if await must_close():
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


SSE_HEADERS: Mapping[str, str] = MappingProxyType(
    {"Cache-Control": "no-cache", "X-Accel-Buffering": "no"}
)

# What would end a field early (CR, LF) or, in an id, make a browser ignore it (NUL).
_FIELD_BREAK = re.compile(r"[\r\n\x00]")
_LINE_BREAK = re.compile(r"\r\n|\r|\n")


def sse_frame(id: str | None, event: str | None, data: str) -> bytes:
    """One SSE frame: ``id:`` and ``event:`` when given, a ``data:`` line per line of ``data``,
    then the blank line that ends it, as UTF-8.

    ``data`` is split on every CR, LF and CRLF, so nothing in it can end the frame or start a field
    of its own. An ``id`` or ``event`` holding CR, LF or NUL is refused (``ValueError``): those are
    the server's own values, and a break in one is a bug, not something to repair.
    """
    lines: list[str] = []
    for name, value in (("id", id), ("event", event)):
        if value is None:
            continue
        if _FIELD_BREAK.search(value):
            raise ValueError(f"an SSE {name} cannot hold CR, LF or NUL")
        lines.append(f"{name}: {value}")
    lines += [f"data: {line}" for line in _LINE_BREAK.split(data)]
    return ("\n".join(lines) + "\n\n").encode()
