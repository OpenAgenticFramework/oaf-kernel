# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""An internal call that gets no answer is answered ``platform.unavailable`` (oaf-kernel#329).

The internal client keeps a transport failure the ``httpx`` error it is and never resends
(``test_client_keepalive.py``). Every service answers its own callers through
``install_error_handler``, and there that error used to reach the catch-all: ``500
platform.internal`` for a callee that closed a reused connection, which a person read as a fault
rather than as "try again". Here the callee is a fake server that closes the kept connection when
the next call arrives on it: the keep-alive race, made to happen every time.
"""

import asyncio
import socket
import struct
from collections.abc import AsyncIterator, Awaitable, Callable
from typing import Any, Protocol

import httpx
import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from pydantic import BaseModel, SecretStr

from oaf_kernel.errors import install_error_handler, load_messages
from oaf_kernel.internal import contract, idempotency_key, internal_client, operation


class Ask(BaseModel):
    text: str


class Answer(BaseModel):
    text: str


@contract(module="m99", major=1)
class Calls(Protocol):
    @operation(callers=frozenset({"orchestrator"}), kinds=None, mutating=True, errors=())
    async def write(self, request: Ask) -> Answer: ...


LINGER_ZERO = struct.pack("ii", 1, 0)
ANSWER = b'{"text": "ok"}'
OK = (
    b"HTTP/1.1 200 OK\r\ncontent-type: application/json\r\n"
    b"content-length: %d\r\nconnection: keep-alive\r\n\r\n%s" % (len(ANSWER), ANSWER)
)


class Callee:
    """Answers the first request on a connection and keeps it open; closes it when the next
    request arrives on it, unanswered: by a reset (``ReadError``) or a plain close
    (``RemoteProtocolError``), the two ways a callee closing an idle connection is met."""

    def __init__(self, close: str) -> None:
        self.close = close
        self.requests = 0
        self.connections = 0

    async def __call__(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        self.connections += 1
        served = 0
        try:
            while True:
                head = await reader.readuntil(b"\r\n\r\n")
                length = next(
                    (
                        int(line.split(b":", 1)[1])
                        for line in head.split(b"\r\n")
                        if line.lower().startswith(b"content-length:")
                    ),
                    0,
                )
                await reader.readexactly(length)
                self.requests += 1
                if served:
                    if self.close == "reset":
                        # Linger zero: the close is a reset (RST), met as ``httpx.ReadError``.
                        sock = writer.get_extra_info("socket")
                        sock.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, LINGER_ZERO)
                        writer.transport.abort()
                    else:
                        # An orderly close (FIN), met as ``httpx.RemoteProtocolError``.
                        writer.close()
                    return
                writer.write(OK)
                await writer.drain()
                served += 1
        except (asyncio.IncompleteReadError, ConnectionError):
            writer.close()


async def serve(callee: Callee) -> tuple[asyncio.Server, str]:
    server = await asyncio.start_server(callee, "127.0.0.1", 0)
    return server, f"http://127.0.0.1:{server.sockets[0].getsockname()[1]}"


def service(callee_url: str) -> tuple[FastAPI, Any]:
    """A service whose route makes one internal call on a client it keeps, as services do."""
    client = internal_client(Calls, callee_url, SecretStr("svc-token-orchestrator-0001"))
    app = FastAPI()
    install_error_handler(app)

    @app.post("/v1/runs")
    async def start() -> dict[str, str]:
        with idempotency_key("run_1:start"):
            answer = await client.write(Ask(text="start"))
        return {"callee": answer.text}

    return app, client


@pytest.fixture
async def started() -> AsyncIterator[Callable[[str], Awaitable[tuple[httpx.AsyncClient, Callee]]]]:
    cleanup: list[Callable[[], Awaitable[None]]] = []

    async def start(close: str) -> tuple[httpx.AsyncClient, Callee]:
        callee = Callee(close)
        server, url = await serve(callee)
        app, client = service(url)
        outside = httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app, raise_app_exceptions=False),
            base_url="http://service",
        )

        async def stop() -> None:
            await outside.aclose()
            await client.aclose()
            server.close()
            await server.wait_closed()

        cleanup.append(stop)
        return outside, callee

    yield start
    for stop in cleanup:
        await stop()


@pytest.mark.parametrize(
    ("close", "error"), [("reset", httpx.ReadError), ("close", httpx.RemoteProtocolError)]
)
async def test_the_callee_closing_the_kept_connection_is_the_transport_error_seen_in_chaos(
    close: str, error: type[Exception]
) -> None:
    """The premise: the internal client meets this callee's close as the error of the issue."""
    callee = Callee(close)
    server, url = await serve(callee)
    client = internal_client(Calls, url, SecretStr("svc-token-orchestrator-0001"))
    try:
        with idempotency_key("run_1:start"):
            await client.write(Ask(text="first"))
            with pytest.raises(error):
                await client.write(Ask(text="second"))
    finally:
        await client.aclose()
        server.close()
        await server.wait_closed()
    assert (callee.connections, callee.requests) == (1, 2)


@pytest.mark.parametrize("close", ["reset", "close"])
async def test_a_call_on_a_connection_the_callee_closed_is_answered_unavailable(
    started: Callable[[str], Awaitable[tuple[httpx.AsyncClient, Callee]]],
    close: str,
    caplog: pytest.LogCaptureFixture,
) -> None:
    outside, callee = await started(close)

    first = await outside.post("/v1/runs", headers={"X-Request-ID": "rid-1"})
    second = await outside.post(
        "/v1/runs", headers={"X-Request-ID": "rid-2", "Accept-Language": "es"}
    )

    assert (first.status_code, first.json()) == (200, {"callee": "ok"})
    error = second.json()["error"]
    assert second.status_code == 503
    assert error["code"] == "platform.unavailable"
    assert error["message"] == load_messages("es")["platform.unavailable"]
    assert error["request_id"] == "rid-2" and second.headers["X-Request-ID"] == "rid-2"
    # The second call went out on the kept connection, met the close, and was not resent: the
    # caller's own retry, under the same key, is what makes a mutating call safe to send again.
    assert (callee.connections, callee.requests) == (1, 2)
    # Handled, the error no longer reaches the server's log as a 500 did: the handler says which
    # call got no answer, and never the service token it carried.
    [logged] = [r for r in caplog.records if r.name == "oaf_kernel.errors"]
    assert logged.levelname == "WARNING"
    message = logged.getMessage()
    assert "POST http://127.0.0.1:" in message and "/internal/m99/v1/write" in message
    expected = {"reset": "ReadError", "close": "RemoteProtocolError"}[close]
    assert f"({expected}, errno " in message and "rid-2" in message
    assert logged.exc_info is None  # no traceback: its messages can carry the callee's bytes
    assert "svc-token" not in message


def _raising(exc: Exception) -> TestClient:
    app = FastAPI()
    install_error_handler(app)

    @app.get("/call")
    def call() -> None:
        raise exc

    return TestClient(app, raise_server_exceptions=False)


REQUEST = httpx.Request("POST", "http://oaf-api:8081/internal/m01/v1/authorize")

NO_ANSWER = [
    httpx.ReadError("reset", request=REQUEST),
    httpx.WriteError("broken pipe", request=REQUEST),
    httpx.CloseError("close", request=REQUEST),
    httpx.ConnectError("refused", request=REQUEST),
    httpx.RemoteProtocolError("Server disconnected without sending a response.", request=REQUEST),
    httpx.ConnectTimeout("connect", request=REQUEST),
    httpx.ReadTimeout("read", request=REQUEST),
    httpx.WriteTimeout("write", request=REQUEST),
    httpx.PoolTimeout("pool", request=REQUEST),
    httpx.ReadError("raised with no request"),  # the handler must not fail on the missing request
]


@pytest.mark.parametrize("exc", NO_ANSWER, ids=lambda e: f"{type(e).__name__}-{e}")
def test_every_way_of_getting_no_answer_is_unavailable(exc: Exception) -> None:
    r = _raising(exc).get("/call")
    assert (r.status_code, r.json()["error"]["code"]) == (503, "platform.unavailable")
    assert r.json()["error"]["details"] == {}
    assert "oaf-api" not in r.text  # the callee is not named to the caller


# Not "the callee did not answer": the caller built a request no server could be sent, which is
# this service's own fault and stays one.
OWN_FAULT = [
    httpx.LocalProtocolError("bad header", request=REQUEST),
    httpx.UnsupportedProtocol("Request URL is missing an 'http://' or 'https://' protocol."),
    httpx.ProxyError("proxy", request=REQUEST),
]


@pytest.mark.parametrize("exc", OWN_FAULT, ids=lambda e: type(e).__name__)
def test_a_request_this_service_could_not_build_stays_internal(exc: Exception) -> None:
    r = _raising(exc).get("/call")
    assert (r.status_code, r.json()["error"]["code"]) == (500, "platform.internal")


def test_the_warning_names_the_error_and_its_errno_and_never_its_message(
    caplog: pytest.LogCaptureFixture,
) -> None:
    """An httpx message can carry what the callee sent (a malformed status line, say): the log
    gets the error's type and errno, never its text, its cause's text or a traceback."""
    planted = "Bearer planted-secret-0123456789"
    reset = ConnectionResetError(104, f"reset after {planted}")
    exc = httpx.RemoteProtocolError(f"illegal status line: b'HTTP/1.1 {planted}'", request=REQUEST)
    exc.__cause__ = reset

    r = _raising(exc).get("/call", headers={"X-Request-ID": "rid-7"})

    assert r.status_code == 503 and planted not in r.text
    [logged] = [rec for rec in caplog.records if rec.name == "oaf_kernel.errors"]
    assert logged.getMessage() == (
        "no answer from POST http://oaf-api:8081/internal/m01/v1/authorize "
        "(RemoteProtocolError, errno 104); answered platform.unavailable to request rid-7"
    )
    assert logged.exc_info is None
    assert "planted-secret" not in caplog.text
