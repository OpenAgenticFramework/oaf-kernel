# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""``M04LLMProviderSuite`` against each of the four protocol adapters (P1-23, ADR 0001 rule 10).

One class per protocol: the same fifteen tests the fake passes, run over a real socket against
recorded-shape responses. The suite's own ``REAL_ONLY`` marking means
``test_base_url_override_reaches_broker_route`` runs here and is skipped against the fake, because
a fake has no URL to check.
"""

import json
from typing import Any

import pytest
from pydantic import SecretStr

from oaf_kernel.errors import ApiError
from oaf_kernel.providers.registry import ADAPTERS, adapter_for, adapter_for_kind
from oaf_kernel.providers.types import (
    PROTOCOL_BY_KIND,
    ChatRequest,
    ChatResponse,
    Message,
    ModelCapabilities,
    ModelInfo,
    TextDelta,
    TextPart,
    ToolSpec,
)
from oaf_kernel.testing.m04_llm_provider import M04LLMProviderSuite
from providers.conftest import PROTOCOLS, minimal_request
from providers.harness import (
    BEDROCK_CREDENTIAL,
    AnthropicHarness,
    BedrockHarness,
    GeminiHarness,
    OpenAIHarness,
    bedrock_forwarder,
    rewriting_client,
)
from providers.replay import Refusal, ReplayServer


def _answer() -> ChatResponse:
    return ChatResponse(
        answered_model="fixture-chat",
        message=Message(role="assistant", parts=[TextPart(text="hi")]),
        stop_reason="end",
        input_tokens=11,
        output_tokens=7,
    )


class TestOpenAIChatAdapter(M04LLMProviderSuite):
    @pytest.fixture
    def harness(self) -> OpenAIHarness:
        harness = OpenAIHarness()
        yield harness  # type: ignore[misc]
        harness.close()


class TestAnthropicMessagesAdapter(M04LLMProviderSuite):
    @pytest.fixture
    def harness(self) -> AnthropicHarness:
        harness = AnthropicHarness()
        yield harness  # type: ignore[misc]
        harness.close()


class TestBedrockConverseAdapter(M04LLMProviderSuite):
    @pytest.fixture
    def harness(self) -> BedrockHarness:
        harness = BedrockHarness()
        yield harness  # type: ignore[misc]
        harness.close()


class TestGeminiAdapter(M04LLMProviderSuite):
    @pytest.fixture
    def harness(self) -> GeminiHarness:
        harness = GeminiHarness()
        yield harness  # type: ignore[misc]
        harness.close()


# --- the gate of ADR 0001's acceptance condition ---------------------------------------------


@pytest.mark.parametrize("protocol", PROTOCOLS)
async def test_base_url_override_reaches_broker_route(
    protocol: str, replay_factory: list[ReplayServer]
) -> None:
    """Every adapter puts its request under the broker route it was given.

    This is the form the ticket specifies, and it asserts from the **server's** side: the path the
    replay server was actually asked for, not a URL the adapter reported about itself. ADR 0001's
    acceptance turns on this holding for ``gemini``, whose SDK's base-URL option the ADR records as
    unverified.
    """
    server = ReplayServer(protocol, [_answer()])
    replay_factory.append(server)
    route = f"{server.url}/c/con_test"
    credential = BEDROCK_CREDENTIAL if protocol == "bedrock_converse" else SecretStr("brk_x")
    adapter = adapter_for(protocol, route, credential)
    await adapter.chat(minimal_request())
    assert server.paths, "the adapter sent nothing"
    assert server.paths[-1].startswith("/c/con_test/"), server.paths


@pytest.mark.parametrize("protocol", PROTOCOLS)
async def test_the_recorded_url_is_the_one_the_sdk_composed(
    protocol: str, replay_factory: list[ReplayServer]
) -> None:
    """``requests[].url`` is observed from the transport, so it names the route, not the vendor.

    The negative control for the test above: a protocol whose SDK ignored ``base_url`` would reach
    its own endpoint and record that, and this would fail even though the replay server — never
    asked for anything — could not tell.
    """
    server = ReplayServer(protocol, [_answer()])
    replay_factory.append(server)
    route = f"{server.url}/c/con_test"
    credential = BEDROCK_CREDENTIAL if protocol == "bedrock_converse" else SecretStr("brk_x")
    adapter = adapter_for(protocol, route, credential)
    await adapter.chat(minimal_request())
    urls = [r.url for r in adapter.requests]  # type: ignore[attr-defined]
    assert urls and all(u is not None and u.startswith(route + "/") for u in urls), urls


@pytest.mark.parametrize("protocol", PROTOCOLS)
async def test_no_recorded_url_carries_the_credential(
    protocol: str, replay_factory: list[ReplayServer]
) -> None:
    """No credential reaches a recorded URL, whatever the protocol does with it.

    Measured for all four SDKs: each sends its key in a header. This holds that line for a protocol
    that later moves it into a query string, where recording the URL would write a secret into an
    object a caller can serialise.
    """
    secret = "brk_a_very_distinctive_secret_value"
    server = ReplayServer(protocol, [_answer()])
    replay_factory.append(server)
    credential = BEDROCK_CREDENTIAL if protocol == "bedrock_converse" else SecretStr(secret)
    adapter = adapter_for(protocol, f"{server.url}/c/con_test", credential)
    await adapter.chat(minimal_request())
    for record in adapter.requests:  # type: ignore[attr-defined]
        assert record.url is None or secret not in record.url
        assert credential.get_secret_value() not in (record.url or "")


# --- the registry ----------------------------------------------------------------------------


def test_every_protocol_has_an_adapter() -> None:
    """The four protocols of ``ProviderProtocol`` and the adapter table are the same set."""
    assert set(ADAPTERS) == set(PROTOCOLS)
    assert set(PROTOCOL_BY_KIND.values()) == set(ADAPTERS)


@pytest.mark.parametrize("kind", sorted(PROTOCOL_BY_KIND))
def test_every_provider_kind_reaches_an_adapter(kind: str) -> None:
    """Every kind of 6.4 resolves, so a kind is configuration and not code (ADR 0001 rule 3)."""
    credential = BEDROCK_CREDENTIAL if kind == "bedrock" else SecretStr("brk_x")
    adapter = adapter_for_kind(kind, "http://broker.test/c/con_x", credential)  # type: ignore[arg-type]
    assert adapter.protocol == PROTOCOL_BY_KIND[kind]  # type: ignore[attr-defined]


def test_an_unknown_protocol_is_refused_by_name() -> None:
    with pytest.raises(ApiError) as error:
        adapter_for("telepathy", "http://broker.test/c/con_x", SecretStr("brk_x"))
    assert error.value.code == "provider.kind_unsupported"


@pytest.mark.parametrize("protocol", PROTOCOLS)
def test_a_missing_base_url_is_refused_rather_than_defaulted(protocol: str) -> None:
    """An adapter never falls back to the vendor's endpoint.

    In a box the base URL *is* the broker route; defaulting would send the call straight to the
    provider with the credential, which is what ADR 0019 exists to prevent.
    """
    with pytest.raises(ApiError) as error:
        adapter_for(protocol, "", SecretStr("brk_x"))
    assert error.value.code == "provider.base_url_required"


def test_unused_helpers_are_importable() -> None:
    """The harness helpers the suite classes do not touch are still exercised by name."""
    assert callable(rewriting_client) and callable(bedrock_forwarder)


# --- a model that reasons by default, asked to use tools (oaf-kernel#38) ---------------------

_REASONING_WITH_TOOLS = (
    b'{"error": {"message": "Function tools with reasoning_effort are not supported for '
    b"gpt-5.6-terra in /v1/chat/completions. To use function tools, use /v1/responses or set "
    b'reasoning_effort to \'none\'.", "type": "invalid_request_error", '
    b'"param": "reasoning_effort", "code": null}}'
)


def _with_tool(**fields: object) -> ChatRequest:
    tool = ToolSpec(name="look", parameters={"type": "object", "properties": {}})
    return minimal_request().model_copy(update={"tools": [tool], **fields})


def _sent(server: ReplayServer) -> list[dict[str, object]]:
    return [json.loads(body) for body in server.bodies if body]


async def test_openai_retries_once_with_no_reasoning_when_the_model_reasons_by_default(
    replay_factory: list[ReplayServer],
) -> None:
    server = ReplayServer("openai_chat", [Refusal(400, body=_REASONING_WITH_TOOLS), _answer()])
    replay_factory.append(server)
    adapter = adapter_for("openai_chat", server.url, SecretStr("brk_x"))
    answer = await adapter.chat(_with_tool())
    assert answer.message.parts == [TextPart(text="hi")]
    sent = _sent(server)
    assert len(sent) == 2, sent
    assert "reasoning_effort" not in sent[0]
    assert sent[1]["reasoning_effort"] == "none"
    assert sent[1]["tools"] == sent[0]["tools"]


async def test_openai_stream_retries_once_with_no_reasoning(
    replay_factory: list[ReplayServer],
) -> None:
    server = ReplayServer(
        "openai_chat", [Refusal(400, body=_REASONING_WITH_TOOLS), [TextDelta(text="hi")]]
    )
    replay_factory.append(server)
    adapter = adapter_for("openai_chat", server.url, SecretStr("brk_x"))
    events = [event async for event in adapter.stream_chat(_with_tool())]
    assert TextDelta(text="hi") in events, events
    sent = _sent(server)
    assert len(sent) == 2, sent
    assert sent[1]["reasoning_effort"] == "none"
    assert sent[1]["stream"] is True


@pytest.mark.parametrize(
    "request_fields",
    [
        pytest.param({"reasoning": "high"}, id="the caller asked for a mode"),
        pytest.param({"tools": []}, id="no tools"),
    ],
)
async def test_openai_keeps_the_refusal_when_the_retry_does_not_apply(
    request_fields: dict[str, object], replay_factory: list[ReplayServer]
) -> None:
    server = ReplayServer("openai_chat", [Refusal(400, body=_REASONING_WITH_TOOLS), _answer()])
    replay_factory.append(server)
    # The catalogue lists the mode, so the request reaches the provider (oaf-kernel#14).
    adapter = adapter_for("openai_chat", server.url, SecretStr("brk_x"), models=_catalogue("high"))
    with pytest.raises(ApiError) as caught:
        await adapter.chat(_with_tool(**request_fields))
    assert caught.value.status == 400
    assert len(_sent(server)) == 1


async def test_openai_keeps_another_400(replay_factory: list[ReplayServer]) -> None:
    other = b'{"error": {"message": "Unknown parameter: foo.", "type": "invalid_request_error"}}'
    server = ReplayServer("openai_chat", [Refusal(400, body=other), _answer()])
    replay_factory.append(server)
    adapter = adapter_for("openai_chat", server.url, SecretStr("brk_x"))
    with pytest.raises(ApiError):
        await adapter.chat(_with_tool())
    assert len(_sent(server)) == 1


# --- a reasoning mode the model's catalogue entry does not list (oaf-kernel#14) --------------

_HARNESSES = {
    "openai_chat": OpenAIHarness,
    "anthropic_messages": AnthropicHarness,
    "bedrock_converse": BedrockHarness,
    "gemini": GeminiHarness,
}


def _catalogue(*modes: str) -> list[ModelInfo]:
    return [
        ModelInfo(
            model_name="fixture-chat",
            capabilities=ModelCapabilities(tools=True, reasoning_modes=list(modes)),
        )
    ]


def _effort(protocol: str, body: dict[str, Any]) -> object:
    """The reasoning value as this protocol carries it on the wire, or ``None``."""
    if protocol == "openai_chat":
        return body.get("reasoning_effort")
    if protocol == "anthropic_messages":
        return (body.get("output_config") or {}).get("effort")
    if protocol == "bedrock_converse":
        return (body.get("outputConfig") or {}).get("effort")
    return None


@pytest.mark.parametrize(
    "catalogue",
    [
        pytest.param(_catalogue(), id="the entry lists no modes"),
        pytest.param(_catalogue("low"), id="the entry lists other modes"),
        pytest.param([], id="the model has no entry"),
    ],
)
@pytest.mark.parametrize("stream", [False, True], ids=["chat", "stream"])
async def test_a_mode_the_catalogue_does_not_list_is_refused_before_any_call(
    protocol: str, catalogue: list[ModelInfo], stream: bool
) -> None:
    harness = _HARNESSES[protocol]()
    try:
        adapter = harness.provider_with_script([_answer()], models=catalogue)
        request = minimal_request().model_copy(update={"reasoning": "high"})
        with pytest.raises(ApiError) as refused:
            if stream:
                [event async for event in adapter.stream_chat(request)]
            else:
                await adapter.chat(request)
        assert refused.value.code == "llm.capability_missing"
        assert refused.value.status == 400
        assert refused.value.details == {"capability": "reasoning_modes", "reasoning": "high"}
        assert harness._servers[0].bodies == []
        assert adapter.requests == []
    finally:
        harness.close()


async def test_a_mode_the_catalogue_lists_reaches_the_provider(protocol: str) -> None:
    harness = _HARNESSES[protocol]()
    try:
        adapter = harness.provider_with_script([_answer()], models=_catalogue("low", "high"))
        request = minimal_request().model_copy(update={"reasoning": "high"})
        answer = await adapter.chat(request)
        assert answer.message.parts == [TextPart(text="hi")]
        sent = _sent(harness._servers[0])
        assert len(sent) == 1, sent
        if protocol != "gemini":
            assert _effort(protocol, sent[0]) == "high"
    finally:
        harness.close()


@pytest.mark.parametrize(
    "catalogue",
    [pytest.param(_catalogue(), id="no modes"), pytest.param([], id="no entry")],
)
async def test_no_mode_asked_is_never_refused(protocol: str, catalogue: list[ModelInfo]) -> None:
    harness = _HARNESSES[protocol]()
    try:
        adapter = harness.provider_with_script([_answer()], models=catalogue)
        await adapter.chat(minimal_request())
        sent = _sent(harness._servers[0])
        assert len(sent) == 1, sent
        assert _effort(protocol, sent[0]) is None
    finally:
        harness.close()


async def test_an_empty_mode_is_no_mode(protocol: str) -> None:
    """``reasoning=""`` means no reasoning, as Bedrock's encoder already reads it: never refused,
    and the provider sees no reasoning parameter at all."""
    harness = _HARNESSES[protocol]()
    try:
        adapter = harness.provider_with_script([_answer()], models=_catalogue())
        await adapter.chat(minimal_request().model_copy(update={"reasoning": ""}))
        sent = _sent(harness._servers[0])
        assert len(sent) == 1, sent
        assert "reasoning_effort" not in sent[0]
        assert _effort(protocol, sent[0]) is None
    finally:
        harness.close()
