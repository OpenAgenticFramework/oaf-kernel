# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""Wiring the four adapters into ``M04LLMProviderSuite``.

The suite asks for a provider built from a script. An adapter cannot be handed a script, so each one
is pointed at a ``ReplayServer`` speaking its protocol.

**Why the transport rewrites the host.** ``test_base_url_override_reaches_broker_route`` pins a
literal route, ``http://broker.test/c/<connection>``, and requires the call to *succeed* with every
recorded URL under that route. ``broker.test`` resolves nowhere, so the request is built against the
route and delivered to the replay server instead: the URL recorded is the one the SDK composed, and
the bytes reach something that answers. Rewriting the destination rather than the URL is the whole
point — if the adapter ignored ``base_url`` and used the vendor's own endpoint, the recorded URL
would say so and the test would fail, which is the behaviour ADR 0001's acceptance condition turns
on.
"""

import io
from collections.abc import Sequence
from datetime import timedelta
from typing import Any, Literal

import httpx
import httpx2
from pydantic import SecretStr

from oaf_kernel.context import Actor, CredentialKind, TenantContext
from oaf_kernel.ids import new_id
from oaf_kernel.providers._adapter import record_sent_url
from oaf_kernel.providers.types import ModelInfo
from oaf_kernel.testing.harness import Role
from providers.replay import ReplayServer

#: Short on purpose: a replay server that stops answering must fail a test quickly
#: rather than hold the run open for the length of a production timeout.
TEST_TIMEOUT = 5.0

CREDENTIAL = SecretStr("brk_0190c0de00007000800000000000000b")
#: Bedrock's credential is an access key pair, which is how its adapter knows to sign (SigV4) rather
#: than send unsigned to a broker. The suite drives the platform-side path, so a pair is used.
BEDROCK_CREDENTIAL = SecretStr("AKIAPLANTEDPLANTED00:plantedsecretplantedsecretplanted00")


def _rewriting_transport(wire: Any, target: str) -> Any:
    """A transport class for ``wire`` that sends everywhere to ``target``, URL untouched.

    Built per library because the SDKs do not share one: ``openai`` and ``anthropic`` are on
    ``httpx2``, ``google-genai`` on ``httpx``, and a transport must subclass the
    ``AsyncBaseTransport`` of the library whose client will hold it.
    """
    destination = wire.URL(target)

    class Rewriting(wire.AsyncBaseTransport):  # type: ignore[misc, name-defined]
        def __init__(self) -> None:
            self._inner = wire.AsyncHTTPTransport()

        async def handle_async_request(self, request: Any) -> Any:
            rewritten = wire.Request(
                method=request.method,
                url=request.url.copy_with(
                    scheme=destination.scheme, host=destination.host, port=destination.port
                ),
                headers=request.headers,
                content=request.content,
                extensions=request.extensions,
            )
            return await self._inner.handle_async_request(rewritten)

        async def aclose(self) -> None:
            await self._inner.aclose()

    return Rewriting()


def rewriting_client(wire: Any, target: str, hook: Any) -> Any:
    """A client of ``wire`` that records the composed URL and delivers to ``target``."""
    return wire.AsyncClient(
        transport=_rewriting_transport(wire, target),
        event_hooks={"request": [hook]},
        timeout=TEST_TIMEOUT,
    )


class _Raw:
    """The minimum of urllib3's response that botocore reads, over bytes already in hand."""

    def __init__(self, data: bytes) -> None:
        self._buffer = io.BytesIO(data)

    def read(self, amt: int | None = None) -> bytes:
        return self._buffer.read() if amt is None else self._buffer.read(amt)

    def stream(self, amt: int = 1024, decode_content: bool = False) -> Any:
        while chunk := self._buffer.read(amt):
            yield chunk

    def close(self) -> None:
        self._buffer.close()

    @property
    def closed(self) -> bool:
        return self._buffer.closed


def bedrock_forwarder(target: str, adapter: Any) -> Any:
    """A botocore ``before-send`` handler: record the URL, deliver to ``target``, return the answer.

    Returning a response from ``before-send`` is botocore's own interception point, so the request
    is signed (or deliberately unsigned) and serialised by botocore exactly as it would be on the
    wire before this sees it.
    """
    from botocore.awsrequest import AWSResponse
    from botocore.exceptions import EndpointConnectionError

    destination = httpx.URL(target)

    def handler(request: Any, **_: Any) -> AWSResponse:
        record_sent_url(str(request.url))
        url = httpx.URL(str(request.url)).copy_with(
            scheme=destination.scheme, host=destination.host, port=destination.port
        )
        body = request.body
        if hasattr(body, "read"):
            body = body.read()
        try:
            answer = httpx.request(
                request.method,
                str(url),
                headers={k: v for k, v in dict(request.headers).items() if k.lower() != "host"},
                content=body or b"",
                timeout=TEST_TIMEOUT,
            )
        except httpx.TransportError:
            # What botocore's own transport raises when nothing answers.
            raise EndpointConnectionError(endpoint_url=str(request.url)) from None
        return AWSResponse(
            str(request.url), answer.status_code, dict(answer.headers), _Raw(answer.content)
        )

    return handler


class AdapterHarness:
    """One protocol's harness. ``kind`` is ``http``: these adapters speak to a real socket."""

    kind: Literal["http"] = "http"
    protocol: str
    #: Whether this protocol's response names the model that answered. See each subclass.
    echoes_answered_model: bool = True
    #: Whether this protocol has an embeddings endpoint (ADR 0001 rule 5).
    embeds: bool = True
    #: Whether a streamed tool call's arguments arrive as raw JSON fragments.
    streams_tool_call_arguments_verbatim: bool = True

    def __init__(self) -> None:
        self._servers: list[ReplayServer] = []

    async def context(
        self, tenant: str, kind: CredentialKind, role: Role | None = None
    ) -> TenantContext:
        return TenantContext(
            tenant_id=tenant,
            actor=Actor(kind="user", id=f"user-{tenant}"),
            credential=kind,
            credential_hash=SecretStr(f"planted-hash-{tenant}-{kind}"),
            source="ui",
            request_id=new_id("req"),
        )

    async def advance(self, delta: timedelta) -> None:
        return None

    def close(self) -> None:
        for server in self._servers:
            server.close()
        self._servers.clear()

    def provider_with_script(
        self,
        script: Sequence[Any],
        *,
        models: Sequence[ModelInfo] = (),
        base_url: str | None = None,
    ) -> Any:
        server = ReplayServer(self.protocol, script)
        self._servers.append(server)
        return self._build(server, models, base_url or server.url)

    def _build(self, server: ReplayServer, models: Sequence[ModelInfo], base_url: str) -> Any:
        raise NotImplementedError


class OpenAIHarness(AdapterHarness):
    protocol = "openai_chat"

    def _build(self, server: ReplayServer, models: Sequence[ModelInfo], base_url: str) -> Any:
        from oaf_kernel.providers._adapter import httpx_url_hook
        from oaf_kernel.providers.openai_chat import OpenAIChatAdapter

        adapter = OpenAIChatAdapter(base_url, CREDENTIAL, models=models, timeout=TEST_TIMEOUT)
        adapter._client = adapter._client.with_options(
            http_client=rewriting_client(httpx2, server.url, httpx_url_hook(adapter))
        )
        return adapter


class AnthropicHarness(AdapterHarness):
    protocol = "anthropic_messages"
    #: ``AsyncAnthropic`` exposes no ``embeddings`` resource on 2.4.0; ADR 0001 rule 5 records the
    #: same. The adapter refuses by capability rather than reaching a route that does not exist.
    embeds = False

    def _build(self, server: ReplayServer, models: Sequence[ModelInfo], base_url: str) -> Any:
        from oaf_kernel.providers._adapter import httpx_url_hook
        from oaf_kernel.providers.anthropic_messages import AnthropicMessagesAdapter

        adapter = AnthropicMessagesAdapter(
            base_url, CREDENTIAL, models=models, timeout=TEST_TIMEOUT
        )
        adapter._client = adapter._client.with_options(
            http_client=rewriting_client(httpx2, server.url, httpx_url_hook(adapter))
        )
        return adapter


class GeminiHarness(AdapterHarness):
    protocol = "gemini"
    #: ``FunctionCall.partial_args`` streams typed values at JSON paths (``PartialArg``), so a raw
    #: fragment such as ``'{"city":'`` cannot be sent or received on this wire.
    streams_tool_call_arguments_verbatim = False

    def _build(self, server: ReplayServer, models: Sequence[ModelInfo], base_url: str) -> Any:
        from google.genai import types as genai_types

        from oaf_kernel.providers._adapter import httpx_url_hook
        from oaf_kernel.providers.gemini import GeminiAdapter

        adapter = GeminiAdapter(base_url, CREDENTIAL, models=models, timeout=TEST_TIMEOUT)
        # The SDK holds its own client, built from httpx; replace it with one that delivers to the
        # replay server while leaving each request's own URL alone.
        adapter._client._api_client._async_httpx_client = rewriting_client(
            httpx, server.url, httpx_url_hook(adapter)
        )
        assert genai_types is not None
        return adapter


class BedrockHarness(AdapterHarness):
    protocol = "bedrock_converse"
    #: Converse returns no model identifier, so this adapter reports ``None`` (oaf-kernel#73).
    echoes_answered_model = False

    def _build(self, server: ReplayServer, models: Sequence[ModelInfo], base_url: str) -> Any:
        from oaf_kernel.providers.bedrock_converse import BedrockConverseAdapter

        adapter = BedrockConverseAdapter(
            base_url,
            BEDROCK_CREDENTIAL,
            models=models,
            timeout=TEST_TIMEOUT,
            # The suite's catalogue names its embedding model "fixture-embed", which announces no
            # Bedrock family; a real deployment addressing a provisioned model by ARN is in the
            # same position, which is why the adapter takes this rather than guessing.
            #
            # Cohere's shape, because the suite scripts ONE provider response carrying the whole
            # batch of vectors, and that is the family that embeds a batch in one call. Titan
            # embeds one string per call, so the same script would answer the first text and run
            # out on the second.
            embed_family="cohere",
        )
        # Replace the recording handler with one that also delivers; botocore allows one
        # ``before-send`` to answer the request outright.
        adapter._client.meta.events.unregister("before-send.*", adapter._before_send)
        adapter._client.meta.events.register(
            "before-send.*", bedrock_forwarder(server.url, adapter)
        )
        return adapter


HARNESSES: dict[str, type[AdapterHarness]] = {
    "openai_chat": OpenAIHarness,
    "anthropic_messages": AnthropicHarness,
    "bedrock_converse": BedrockHarness,
    "gemini": GeminiHarness,
}
