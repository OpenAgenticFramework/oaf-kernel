# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""Each protocol's decoder against a **recorded** provider response (ADR 0001 rule 10).

This is the test that keeps the replay rig honest. ``replay.py``'s encoders are close to the inverse
of the decoders they feed, so the contract suite passing over them shows the two agree — not that
either matches a real provider. Here the input is committed JSON in the provider's own shape, and
two things are asserted about it:

1. **It is really that shape.** Each fixture is validated by the vendor SDK's own response model
(or,
   for Bedrock, against botocore's service model), so a fixture with an invented or renamed field
   fails here rather than quietly teaching the decoder a shape that does not exist.
2. **The decoder reads it the way the contract says.** Field by field, including the cached-token
   count and the stop reason, which are the two every protocol spells differently.

A fixture is a tool-calling answer because that is where the protocols diverge most: ids, argument
encoding and the stop reason are all protocol-specific, and all three have to arrive in the neutral
format identically.
"""

import json
from pathlib import Path
from typing import Any

import pytest

from oaf_kernel.providers import anthropic_messages, bedrock_converse, gemini, openai_chat
from oaf_kernel.providers.types import ChatResponse, TextPart, ToolCallPart

RECORDED = Path(__file__).parent / "recorded"


def load(protocol: str, name: str) -> dict[str, Any]:
    payload: dict[str, Any] = json.loads(
        (RECORDED / protocol / f"{name}.json").read_text(encoding="utf-8")
    )
    return payload


# --- each fixture is really its protocol's shape ---------------------------------------------


def test_openai_fixture_validates_as_the_sdks_own_response_model() -> None:
    from openai.types.chat import ChatCompletion

    ChatCompletion.model_validate(load("openai_chat", "chat_with_tool_call"))


def test_anthropic_fixture_validates_as_the_sdks_own_response_model() -> None:
    from anthropic.types import Message as AnthropicMessage

    AnthropicMessage.model_validate(load("anthropic_messages", "chat_with_tool_call"))


def test_gemini_fixture_validates_as_the_sdks_own_response_model() -> None:
    from google.genai import types as genai_types

    genai_types.GenerateContentResponse.model_validate(load("gemini", "chat_with_tool_call"))


def test_bedrock_fixture_names_only_declared_converse_members() -> None:
    """botocore has no response model to validate against, so the service model is the check.

    Every top-level key and every content-block key must be a member Converse declares. That is the
    same table botocore validates a *request* against, and the one that caught ``jsonSchema``
    being a wrapper rather than the schema itself.
    """
    from botocore.session import get_session

    model = get_session().get_service_model("bedrock-runtime")
    output = model.operation_model("Converse").output_shape
    fixture = load("bedrock_converse", "chat_with_tool_call")
    assert set(fixture) <= set(output.members), set(fixture) - set(output.members)
    blocks = output.members["output"].members["message"].members["content"].member
    for block in fixture["output"]["message"]["content"]:
        assert set(block) <= set(blocks.members), set(block) - set(blocks.members)


# --- and each decoder reads it as the contract says ------------------------------------------

EXPECTED_CALL = ToolCallPart(id="", name="weather", arguments={"city": "Lima"})


def check(response: ChatResponse, *, call_id: str, model: str, text: str | None) -> None:
    """The fields every protocol must land in the same place, whatever it calls them."""
    assert response.answered_model == model
    assert response.stop_reason == "tool_call"
    assert (response.input_tokens, response.output_tokens, response.cached_tokens) == (61, 17, 32)
    expected: list[Any] = ([TextPart(text=text)] if text else []) + [
        EXPECTED_CALL.model_copy(update={"id": call_id})
    ]
    assert list(response.message.parts) == expected


def test_openai_decodes_its_recorded_answer() -> None:
    from openai.types.chat import ChatCompletion

    payload = ChatCompletion.model_validate(load("openai_chat", "chat_with_tool_call"))
    # `content` is null on a tool-call turn, so there is no text part at all.
    check(
        openai_chat.decode_response(payload),
        call_id="call_9kQ2vXnR",
        model="gpt-4o-2024-08-06",
        text=None,
    )


def test_anthropic_decodes_its_recorded_answer() -> None:
    from anthropic.types import Message as AnthropicMessage

    payload = AnthropicMessage.model_validate(load("anthropic_messages", "chat_with_tool_call"))
    check(
        anthropic_messages.decode_response(payload),
        call_id="toolu_01A9FgTbVkWq",
        model="claude-sonnet-4-5-20250929",
        text="Let me check.",
    )


def test_gemini_decodes_its_recorded_answer() -> None:
    """Also the case that proves ``tool_call`` is read from the answer, not the finish reason.

    The fixture's ``finishReason`` is ``STOP`` — this protocol has no tool-call finish reason — so a
    decoder reading only that field would report ``end`` and the engine would never run the call.
    """
    from google.genai import types as genai_types

    payload = genai_types.GenerateContentResponse.model_validate(
        load("gemini", "chat_with_tool_call")
    )
    assert payload.candidates is not None
    assert payload.candidates[0].finish_reason == genai_types.FinishReason.STOP
    check(
        gemini.decode_response(payload, "gemini-2.5-flash"),
        call_id="fc_7Kq2Vn",
        model="gemini-2.5-flash-001",
        text="Let me check.",
    )


def test_bedrock_decodes_its_recorded_answer() -> None:
    """Bedrock's is the one that reports no model: ``answered_model`` is ``None``
    (oaf-kernel#73)."""
    payload = load("bedrock_converse", "chat_with_tool_call")
    response = bedrock_converse.decode_response(payload, "anthropic.claude-sonnet-4-5")
    assert response.answered_model is None
    assert response.stop_reason == "tool_call"
    assert (response.input_tokens, response.output_tokens, response.cached_tokens) == (61, 17, 32)
    assert list(response.message.parts) == [
        TextPart(text="Let me check."),
        EXPECTED_CALL.model_copy(update={"id": "tooluse_9kQ2vXnR"}),
    ]


# --- negative control ------------------------------------------------------------------------


@pytest.mark.parametrize(
    "protocol, token_field",
    [
        ("openai_chat", "prompt_tokens"),
        ("anthropic_messages", "input_tokens"),
        ("gemini", "promptTokenCount"),
        ("bedrock_converse", "inputTokens"),
    ],
)
def test_the_decoders_read_the_fixture_and_not_a_constant(protocol: str, token_field: str) -> None:
    """Change the recorded input count and every decoder must report the change.

    Without this, a decoder that returned a fixed 61 would pass every assertion above. The field is
    named per protocol because that is the point: each one spells the same count differently, and
    the test fails if a decoder is reading a field that is not the one being mutated.
    """
    fixture = load(protocol, "chat_with_tool_call")
    usage = fixture["usage" if protocol != "gemini" else "usageMetadata"]
    usage[token_field] = 999
    decoded = _decode(protocol, fixture)
    assert decoded.input_tokens == 999


def _decode(protocol: str, fixture: dict[str, Any]) -> ChatResponse:
    if protocol == "openai_chat":
        from openai.types.chat import ChatCompletion

        return openai_chat.decode_response(ChatCompletion.model_validate(fixture))
    if protocol == "anthropic_messages":
        from anthropic.types import Message as AnthropicMessage

        return anthropic_messages.decode_response(AnthropicMessage.model_validate(fixture))
    if protocol == "gemini":
        from google.genai import types as genai_types

        return gemini.decode_response(
            genai_types.GenerateContentResponse.model_validate(fixture), "m"
        )
    return bedrock_converse.decode_response(fixture, "m")
