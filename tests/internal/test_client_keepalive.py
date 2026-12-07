# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""The internal client and a callee that closes idle connections (oaf-kernel#329).

Against a real uvicorn server with its default ``timeout_keep_alive``, as every callee runs it.
"""

import asyncio
import json
import threading
import time
from collections import Counter
from collections.abc import Iterator
from typing import Any, Protocol

import httpx
import pytest
import uvicorn
from pydantic import BaseModel, SecretStr

from oaf_kernel.internal import contract, idempotency_key, internal_client, operation
from oaf_kernel.internal.http import CLIENT_LIMITS, KEEPALIVE_EXPIRY_S

SERVER_KEEP_ALIVE_S = 5.0


class Ask(BaseModel):
    text: str


class Answer(BaseModel):
    port: int  # the caller's own port, so a test sees which connection carried the call


@contract(module="m99", major=1)
class Calls(Protocol):
    @operation(callers=frozenset({"orchestrator"}), kinds=None, mutating=False, errors=())
    async def read(self, request: Ask) -> Answer: ...

    @operation(callers=frozenset({"orchestrator"}), kinds=None, mutating=True, errors=())
    async def write(self, request: Ask) -> Answer: ...


async def callee(scope: Any, receive: Any, send: Any) -> None:
    while (await receive()).get("more_body"):
        pass
    body = json.dumps({"port": scope["client"][1]}).encode()
    headers = [(b"content-type", b"application/json"), (b"content-length", b"%d" % len(body))]
    await send({"type": "http.response.start", "status": 200, "headers": headers})
    await send({"type": "http.response.body", "body": body})


@pytest.fixture(scope="module")
def callee_url() -> Iterator[str]:
    config = uvicorn.Config(
        callee, host="127.0.0.1", port=0, lifespan="off", log_config=None, access_log=False
    )
    # The premise of the test: a uvicorn that moves this default must fail here.
    assert config.timeout_keep_alive == SERVER_KEEP_ALIVE_S
    server = uvicorn.Server(config)
    sock = config.bind_socket()
    thread = threading.Thread(target=server.run, kwargs={"sockets": [sock]}, daemon=True)
    thread.start()
    for _ in range(1000):
        if server.started:
            break
        time.sleep(0.01)
    assert server.started
    yield f"http://127.0.0.1:{sock.getsockname()[1]}"
    server.should_exit = True
    thread.join(timeout=10)
    sock.close()


def client_for(url: str) -> Any:
    return internal_client(Calls, url, SecretStr("svc-token-orchestrator-0001"))


async def test_a_call_at_the_callees_keep_alive_limit_is_answered(callee_url: str) -> None:
    """Idle for just about the callee's limit, the second call is sent as the callee closes."""
    count = 400
    outcomes: Counter[str] = Counter()

    async def two_calls(idle: float) -> None:
        client = client_for(callee_url)
        try:
            first = await client.read(Ask(text="first"))
            await asyncio.sleep(idle)
            try:
                second = await client.read(Ask(text="second"))
            except httpx.TransportError as exc:
                outcomes[type(exc).__name__] += 1
            else:
                outcomes["reused" if second.port == first.port else "fresh"] += 1
        finally:
            await client.aclose()

    async with asyncio.TaskGroup() as group:
        for i in range(count):
            group.create_task(two_calls(SERVER_KEEP_ALIVE_S - 0.010 + 0.015 * i / count))
            await asyncio.sleep(0.004)  # one at a time: a burst is late for the limit, not at it
    assert outcomes == {"fresh": count}


@pytest.mark.parametrize("op", ["read", "write"])
async def test_a_connection_is_kept_between_close_calls_and_not_past_the_expiry(
    callee_url: str, op: str
) -> None:
    client = client_for(callee_url)
    try:
        with idempotency_key("run_1:step_1"):
            call = getattr(client, op)
            first = await call(Ask(text="a"))
            soon = await call(Ask(text="b"))
            await asyncio.sleep(KEEPALIVE_EXPIRY_S + 0.5)
            later = await call(Ask(text="c"))
    finally:
        await client.aclose()
    assert soon.port == first.port
    assert later.port != first.port


def test_the_expiry_is_well_under_the_callees_limit_and_the_pool_is_still_bounded() -> None:
    assert 0 < KEEPALIVE_EXPIRY_S <= SERVER_KEEP_ALIVE_S / 2
    # httpx's own defaults, which naming any limit replaces with "no limit".
    assert (CLIENT_LIMITS.max_connections, CLIENT_LIMITS.max_keepalive_connections) == (100, 20)


async def test_a_dropped_call_is_not_resent_and_stays_a_transport_error() -> None:
    """No answer is not a refusal: callers retry on the one and end on the other."""
    arrived = 0

    async def drop(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        nonlocal arrived
        await reader.readuntil(b"\r\n\r\n")
        arrived += 1
        writer.transport.abort()

    server = await asyncio.start_server(drop, "127.0.0.1", 0)
    port = server.sockets[0].getsockname()[1]
    client = client_for(f"http://127.0.0.1:{port}")
    try:
        with idempotency_key("run_1:step_1"), pytest.raises(httpx.TransportError):
            await client.write(Ask(text="pay"))
    finally:
        await client.aclose()
        server.close()
        await server.wait_closed()
    assert arrived == 1
