# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""Streams: the token stream guard (moved from oaf-api), SSE frames and headers."""

import asyncio
from collections.abc import AsyncIterator
from datetime import UTC, datetime, timedelta

import pytest

from oaf_kernel.context import TenantContext
from oaf_kernel.contracts.m12_gateway import STREAM_RECHECK_SECONDS, StreamGuard
from oaf_kernel.errors import ApiError
from oaf_kernel.streams import SSE_HEADERS, TokenStreamGuard, sse_frame


class FakeClock:
    def __init__(self) -> None:
        self.now = datetime(2026, 11, 3, 12, 0, tzinfo=UTC)

    def __call__(self) -> datetime:
        return self.now

    def advance(self, seconds: float) -> None:
        self.now += timedelta(seconds=seconds)


class LiveCheck:
    """M01's ``is_credential_live``, answering from a flag; counts its lookups."""

    def __init__(self) -> None:
        self.live = True
        self.checks = 0

    async def is_credential_live(self, ctx: TenantContext) -> bool:
        self.checks += 1
        return self.live


@pytest.fixture
def fake_clock() -> FakeClock:
    return FakeClock()


@pytest.fixture
def live_check() -> LiveCheck:
    return LiveCheck()


async def source(queue: asyncio.Queue[bytes | None]) -> AsyncIterator[bytes]:
    while (chunk := await queue.get()) is not None:
        yield chunk


async def settle() -> None:
    for _ in range(5):
        await asyncio.sleep(0)


def test_recheck_is_five_seconds_and_matches_the_m12_contract():
    assert TokenStreamGuard.RECHECK_SECONDS == 5 == STREAM_RECHECK_SECONDS


def test_token_stream_guard_is_a_stream_guard(fake_clock: FakeClock, live_check: LiveCheck):
    guard: StreamGuard = TokenStreamGuard(live_check, fake_clock)
    assert callable(guard.guard)


async def test_stream_guard_refuses_a_credential_already_revoked(
    fake_clock: FakeClock, live_check: LiveCheck, ctx: TenantContext
):
    live_check.live = False
    queue: asyncio.Queue[bytes | None] = asyncio.Queue()
    with pytest.raises(ApiError) as e:
        await TokenStreamGuard(live_check, fake_clock).guard(ctx, source(queue))
    assert e.value.code == "auth.unauthenticated" and e.value.status == 401


async def test_stream_guard_closes_within_five_seconds_of_revocation(
    fake_clock: FakeClock, live_check: LiveCheck, ctx: TenantContext
):
    guard = TokenStreamGuard(live_check, fake_clock)
    queue: asyncio.Queue[bytes | None] = asyncio.Queue()
    stream = await guard.guard(ctx, source(queue))
    got: list[bytes] = []

    async def read() -> None:
        async for chunk in stream:
            got.append(chunk)

    reader = asyncio.create_task(read())
    await queue.put(b"a")
    await settle()
    assert got == [b"a"]

    fake_clock.advance(1)
    live_check.live = False  # revoked one second in
    await queue.put(b"b")  # before the next re-check is due: still sent
    await settle()
    assert got == [b"a", b"b"] and not reader.done()

    fake_clock.advance(4)  # five seconds after the stream opened: the re-check is due
    guard.wake()
    await asyncio.wait_for(reader, timeout=2)
    await queue.put(b"c")
    await settle()
    assert got == [b"a", b"b"]  # closed at the re-check, nothing after it


async def test_a_chunk_arriving_once_a_check_is_due_waits_for_it(
    fake_clock: FakeClock, live_check: LiveCheck, ctx: TenantContext
):
    guard = TokenStreamGuard(live_check, fake_clock)
    queue: asyncio.Queue[bytes | None] = asyncio.Queue()
    stream = await guard.guard(ctx, source(queue))
    got: list[bytes] = []

    async def read() -> None:
        async for chunk in stream:
            got.append(chunk)

    reader = asyncio.create_task(read())  # the grid starts when the stream is first read
    await settle()
    live_check.live = False
    fake_clock.advance(5)
    await queue.put(b"late")  # wakes the reader with a check due: the check runs first
    await asyncio.wait_for(reader, timeout=2)
    assert got == []


async def test_stream_guard_passes_everything_while_live_and_ends_with_the_source(
    fake_clock: FakeClock, live_check: LiveCheck, ctx: TenantContext
):
    guard = TokenStreamGuard(live_check, fake_clock)
    queue: asyncio.Queue[bytes | None] = asyncio.Queue()
    for chunk in (b"1", b"2", b"3", None):
        await queue.put(chunk)
    stream = await guard.guard(ctx, source(queue))
    out = []
    async for chunk in stream:
        out.append(chunk)
        fake_clock.advance(3)
    assert out == [b"1", b"2", b"3"]
    assert live_check.checks >= 2  # the open check, then the grid


def test_sse_frame_with_id_event_and_data():
    assert sse_frame("1.7", "run.step.started", '{"a":1}') == (
        b'id: 1.7\nevent: run.step.started\ndata: {"a":1}\n\n'
    )


def test_sse_frame_without_id_or_event():
    assert sse_frame(None, None, "x") == b"data: x\n\n"
    assert sse_frame(None, "reset", "") == b"event: reset\ndata: \n\n"


def test_sse_frame_splits_data_on_every_line_break():
    # A line break inside the data can never end the frame or start a field of its own.
    assert sse_frame("1.1", None, "a\nb\r\nc\rid: 9.9") == (
        b"id: 1.1\ndata: a\ndata: b\ndata: c\ndata: id: 9.9\n\n"
    )


@pytest.mark.parametrize("bad", ["1\n2", "1\r2", "a\x00b"])
def test_sse_frame_refuses_a_line_break_in_id_or_event(bad: str):
    with pytest.raises(ValueError):
        sse_frame(bad, None, "x")
    with pytest.raises(ValueError):
        sse_frame(None, bad, "x")


def test_sse_frame_is_utf8():
    assert sse_frame(None, None, "posición") == "data: posición\n\n".encode()


def test_sse_headers_are_exactly_the_two_of_the_contract():
    assert dict(SSE_HEADERS) == {"Cache-Control": "no-cache", "X-Accel-Buffering": "no"}
    with pytest.raises(TypeError):
        SSE_HEADERS["X-Accel-Buffering"] = "yes"  # type: ignore[index]
