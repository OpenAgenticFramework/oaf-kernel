# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""``M04LLMProviderSuite`` against each of the four protocol adapters (P1-23, ADR 0001 rule 10).

One class per protocol: the same fifteen tests the fake passes, run over a real socket against
recorded-shape responses. The suite's own ``REAL_ONLY`` marking means
``test_base_url_override_reaches_broker_route`` runs here and is skipped against the fake, because
a fake has no URL to check.
"""

import pytest
from pydantic import SecretStr

from oaf_kernel.errors import ApiError
from oaf_kernel.providers.registry import ADAPTERS, adapter_for, adapter_for_kind
from oaf_kernel.providers.types import PROTOCOL_BY_KIND, ChatResponse, Message, TextPart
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
from providers.replay import ReplayServer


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
