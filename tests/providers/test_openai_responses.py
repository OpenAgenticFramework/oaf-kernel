# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians
"""The ``openai_chat`` adapter's move to OpenAI's Responses API (oaf-engines#87).

Each test drives the real ``openai`` SDK over a socket. A call goes to ``/responses`` only after
Chat Completions refused it for its tools beside reasoning, and only on a route to OpenAI itself.
The refusals are OpenAI's own words, measured on the hosted install on 29 Dec 2026.
"""

import json
from typing import Any

import pytest
from pydantic import SecretStr

from oaf_kernel.errors import ApiError
from oaf_kernel.providers.openai_chat import OpenAIChatAdapter
from oaf_kernel.providers.openai_responses import (
    MIN_OUTPUT_TOKENS,
    decode_responses,
    encode_responses_request,
)
from oaf_kernel.providers.registry import adapter_for, adapter_for_kind
from oaf_kernel.providers.types import (
    ChatRequest,
    Message,
    StopEvent,
    TextDelta,
    TextPart,
    ToolCallArgumentDelta,
    ToolCallEnd,
    ToolCallPart,
    ToolCallStart,
    ToolResultPart,
    ToolSpec,
    UsageEvent,
)
from providers.conftest import minimal_request
from providers.replay import Refusal, ReplayServer


def _refusal(message: str) -> Refusal:
    body = {"error": {"message": message, "type": "invalid_request_error", "param": None}}
    return Refusal(400, body=json.dumps(body).encode())


#: gpt-6.2-sol on Chat Completions with tools, no effort asked.
TOOLS_CONFLICT = _refusal(
    "On this model, function tools conflict with the default 'reasoning_effort' in Chat "
    "Completions. For reasoning across tool turns, check whether /v1/responses supports your "
    "model and settings."
)
#: gpt-6.2-sol when told ``reasoning_effort: none``.
NONE_REFUSED = _refusal(
    "Unsupported value: 'reasoning_effort' does not support 'none' with this model. Supported "
    "values are: 'low', 'medium', 'high', and 'xhigh'."
)
#: gpt-5.6's older wording, which a retry with ``none`` answers (oaf-kernel#38).
NONE_HINTED = _refusal(
    "Function tools with reasoning_effort are not supported for gpt-5.6-terra in "
    "/v1/chat/completions. To use function tools, use /v1/responses or set reasoning_effort to "
    "'none'."
)


def _ok(answer: dict[str, Any]) -> Refusal:
    return Refusal(200, body=json.dumps(answer).encode())


RESPONSE = {
    "id": "resp_1",
    "object": "response",
    "model": "gpt-6.2-sol-2026",
    "status": "completed",
    "output": [
        {"type": "reasoning", "id": "rs_1", "summary": []},
        {
            "type": "message",
            "id": "msg_1",
            "role": "assistant",
            "status": "completed",
            "content": [{"type": "output_text", "text": "on it", "annotations": []}],
        },
        {
            "type": "function_call",
            "id": "fc_1",
            "call_id": "call_1",
            "name": "look",
            "arguments": '{"path": "a.txt"}',
            "status": "completed",
        },
    ],
    "usage": {
        "input_tokens": 30,
        "output_tokens": 9,
        "total_tokens": 39,
        "input_tokens_details": {"cached_tokens": 4},
        "output_tokens_details": {"reasoning_tokens": 2},
    },
}

CHAT_ANSWER = {
    "id": "c1",
    "object": "chat.completion",
    "created": 0,
    "model": "gpt-5.6-terra",
    "choices": [
        {"index": 0, "message": {"role": "assistant", "content": "hi"}, "finish_reason": "stop"}
    ],
    "usage": {"prompt_tokens": 3, "completion_tokens": 1, "total_tokens": 4},
}


def _sse(events: list[dict[str, Any]]) -> Refusal:
    seq = [{"sequence_number": n, **e} for n, e in enumerate(events)]
    body = "".join(f"event: {e['type']}\ndata: {json.dumps(e)}\n\n" for e in seq).encode()
    return Refusal(200, body=body, headers={"content-type": "text/event-stream"})


def _tool_request(**fields: Any) -> ChatRequest:
    tool = ToolSpec(name="look", parameters={"type": "object", "properties": {}})
    return minimal_request("gpt-6.2-sol").model_copy(
        update={"tools": [tool], "max_tokens": 200, **fields}
    )


def _sent(server: ReplayServer) -> list[tuple[str, dict[str, Any]]]:
    return [(p, json.loads(b)) for p, b in zip(server.paths, server.bodies, strict=True) if b]


def _openai(server: ReplayServer) -> Any:
    return adapter_for("openai_chat", server.url, SecretStr("brk_x"), provider_kind="openai")


async def test_a_call_chat_refuses_for_its_tools_is_sent_on_the_responses_api(
    replay_factory: list[ReplayServer],
) -> None:
    server = ReplayServer("openai_chat", [TOOLS_CONFLICT, _ok(RESPONSE)])
    replay_factory.append(server)
    answer = await _openai(server).chat(_tool_request())
    (first_path, _), (path, body) = _sent(server)
    assert first_path.endswith("/chat/completions") and path.endswith("/responses")
    assert body["store"] is False and body["max_output_tokens"] == 200
    assert body["input"] == [{"role": "user", "content": "hello"}]
    assert body["tools"] == [
        {
            "type": "function",
            "name": "look",
            "parameters": {"type": "object", "properties": {}},
            "strict": False,
        }
    ]
    assert "reasoning" not in body and "reasoning_effort" not in body
    assert answer.message.parts == [
        TextPart(text="on it"),
        ToolCallPart(id="call_1", name="look", arguments={"path": "a.txt"}),
    ]
    assert answer.stop_reason == "tool_call"
    assert (answer.input_tokens, answer.output_tokens, answer.cached_tokens) == (30, 9, 4)
    assert answer.answered_model == "gpt-6.2-sol-2026"


async def test_that_models_later_calls_start_on_the_responses_api(
    replay_factory: list[ReplayServer],
) -> None:
    server = ReplayServer("openai_chat", [TOOLS_CONFLICT, _ok(RESPONSE), _ok(RESPONSE)])
    replay_factory.append(server)
    adapter = _openai(server)
    await adapter.chat(_tool_request())
    await adapter.chat(_tool_request())
    assert [p.rsplit("/", 1)[1] for p, _ in _sent(server)] == [
        "completions",
        "responses",
        "responses",
    ]


async def test_none_refused_after_the_retry_goes_to_the_responses_api(
    replay_factory: list[ReplayServer],
) -> None:
    """A model that says to send ``none`` and then refuses it: three calls, the last one there."""
    hinted_then_refused = [NONE_HINTED, NONE_REFUSED, _ok(RESPONSE)]
    server = ReplayServer("openai_chat", hinted_then_refused)
    replay_factory.append(server)
    await _openai(server).chat(_tool_request())
    sent = _sent(server)
    assert [p.rsplit("/", 1)[1] for p, _ in sent] == ["completions", "completions", "responses"]
    assert sent[1][1]["reasoning_effort"] == "none"


async def test_a_model_the_none_retry_answers_stays_on_chat(
    replay_factory: list[ReplayServer],
) -> None:
    """oaf-kernel#38's models keep working exactly as before on a route to OpenAI."""
    server = ReplayServer("openai_chat", [NONE_HINTED, _ok(CHAT_ANSWER)])
    replay_factory.append(server)
    answer = await _openai(server).chat(_tool_request())
    assert answer.message.parts == [TextPart(text="hi")]
    assert all(p.endswith("/chat/completions") for p, _ in _sent(server))


async def test_a_mode_the_caller_asked_for_is_kept_on_the_responses_api(
    replay_factory: list[ReplayServer],
) -> None:
    server = ReplayServer("openai_chat", [NONE_HINTED, _ok(RESPONSE)])
    replay_factory.append(server)
    adapter = adapter_for(
        "openai_chat",
        server.url,
        SecretStr("brk_x"),
        provider_kind="openai",
        models=[_info("gpt-6.2-sol", "high")],
    )
    await adapter.chat(_tool_request(reasoning="high"))
    (_, _), (path, body) = _sent(server)
    assert path.endswith("/responses") and body["reasoning"] == {"effort": "high"}
    # Chat still takes this model's calls that ask for no mode (its ``none`` retry): not moved.
    assert "gpt-6.2-sol" not in adapter._responses_models


@pytest.mark.parametrize("kind", [None, "openrouter", "ollama", "openai_compatible"])
async def test_another_route_keeps_the_refusal(
    kind: str | None, replay_factory: list[ReplayServer]
) -> None:
    """Only OpenAI itself is known to have the API; another server's refusal is passed on."""
    server = ReplayServer("openai_chat", [TOOLS_CONFLICT, _ok(RESPONSE)])
    replay_factory.append(server)
    adapter = adapter_for("openai_chat", server.url, SecretStr("brk_x"), provider_kind=kind)
    with pytest.raises(ApiError) as caught:
        await adapter.chat(_tool_request())
    assert caught.value.status == 400 and len(_sent(server)) == 1


async def test_a_call_without_tools_is_never_moved(replay_factory: list[ReplayServer]) -> None:
    server = ReplayServer("openai_chat", [TOOLS_CONFLICT, _ok(RESPONSE)])
    replay_factory.append(server)
    with pytest.raises(ApiError):
        await _openai(server).chat(_tool_request(tools=[]))
    assert len(_sent(server)) == 1


async def test_a_stream_moves_too_and_reads_the_call_and_the_counts(
    replay_factory: list[ReplayServer],
) -> None:
    events = [
        {
            "type": "response.created",
            "response": {**RESPONSE, "status": "in_progress", "output": [], "usage": None},
        },
        {
            "type": "response.output_text.delta",
            "item_id": "msg_1",
            "output_index": 1,
            "content_index": 0,
            "delta": "on ",
            "logprobs": [],
        },
        {
            "type": "response.output_text.delta",
            "item_id": "msg_1",
            "output_index": 1,
            "content_index": 0,
            "delta": "it",
            "logprobs": [],
        },
        {
            "type": "response.output_item.added",
            "output_index": 2,
            "item": {
                "type": "function_call",
                "id": "fc_1",
                "call_id": "call_1",
                "name": "look",
                "arguments": "",
                "status": "in_progress",
            },
        },
        {
            "type": "response.function_call_arguments.delta",
            "item_id": "fc_1",
            "output_index": 2,
            "delta": '{"path": ',
        },
        {
            "type": "response.function_call_arguments.delta",
            "item_id": "fc_1",
            "output_index": 2,
            "delta": '"a.txt"}',
        },
        {"type": "response.output_item.done", "output_index": 2, "item": RESPONSE["output"][2]},
        {"type": "response.completed", "response": RESPONSE},
    ]
    server = ReplayServer("openai_chat", [TOOLS_CONFLICT, _sse(events)])
    replay_factory.append(server)
    got = [e async for e in _openai(server).stream_chat(_tool_request())]
    assert got == [
        TextDelta(text="on "),
        TextDelta(text="it"),
        ToolCallStart(id="call_1", name="look"),
        ToolCallArgumentDelta(id="call_1", delta='{"path": '),
        ToolCallArgumentDelta(id="call_1", delta='"a.txt"}'),
        ToolCallEnd(id="call_1"),
        UsageEvent(
            answered_model="gpt-6.2-sol-2026", input_tokens=30, output_tokens=9, cached_tokens=4
        ),
        StopEvent(reason="tool_call"),
    ]
    (_, _), (path, body) = _sent(server)
    assert path.endswith("/responses") and body["stream"] is True


@pytest.mark.parametrize(
    ("code", "expected"),
    [("server_error", "llm.provider_error"), ("invalid_prompt", "request.validation")],
)
async def test_a_failed_stream_is_the_providers_error_of_its_kind(
    code: str, expected: str, replay_factory: list[ReplayServer]
) -> None:
    failed = {
        **RESPONSE,
        "status": "failed",
        "output": [],
        "usage": None,
        "error": {"code": code, "message": "the model broke"},
    }
    server = ReplayServer(
        "openai_chat", [TOOLS_CONFLICT, _sse([{"type": "response.failed", "response": failed}])]
    )
    replay_factory.append(server)
    with pytest.raises(ApiError) as caught:
        _ = [e async for e in _openai(server).stream_chat(_tool_request())]
    assert caught.value.code == expected


def test_adapter_for_kind_tells_the_openai_adapter_its_kind() -> None:
    openai = adapter_for_kind("openai", "http://x.test/v1", SecretStr("k"))
    openrouter = adapter_for_kind("openrouter", "http://x.test/v1", SecretStr("k"))
    assert isinstance(openai, OpenAIChatAdapter) and openai._provider_kind == "openai"
    assert isinstance(openrouter, OpenAIChatAdapter)
    assert openrouter._provider_kind == "openrouter"


def test_the_conversation_is_encoded_as_responses_items() -> None:
    req = ChatRequest(
        model="m",
        messages=[
            Message(role="system", parts=[TextPart(text="be brief")]),
            Message(role="user", parts=[TextPart(text="look")]),
            Message(
                role="assistant",
                parts=[TextPart(text="ok"), ToolCallPart(id="c1", name="look", arguments={"a": 1})],
            ),
            Message(role="tool", parts=[ToolResultPart(tool_call_id="c1", content="found")]),
        ],
        response_schema={"type": "object"},
        max_tokens=3,
    )
    body = encode_responses_request(req)
    assert body["input"] == [
        {"role": "system", "content": "be brief"},
        {"role": "user", "content": "look"},
        {"role": "assistant", "content": "ok"},
        {"type": "function_call", "call_id": "c1", "name": "look", "arguments": '{"a": 1}'},
        {"type": "function_call_output", "call_id": "c1", "output": "found"},
    ]
    assert body["text"]["format"]["type"] == "json_schema"
    assert body["max_output_tokens"] == MIN_OUTPUT_TOKENS


def test_an_answer_cut_at_its_cap_says_so() -> None:
    from openai.types.responses import Response

    usage = {
        **RESPONSE["usage"],
        "input_tokens_details": {"cached_tokens": 4, "cache_write_tokens": 0},
    }
    cut = Response.model_validate(
        {
            **RESPONSE,
            "usage": usage,
            "status": "incomplete",
            "incomplete_details": {"reason": "max_output_tokens"},
            "output": [RESPONSE["output"][1]],
            "created_at": 0,
            "parallel_tool_calls": True,
            "tool_choice": "auto",
            "tools": [],
        }
    )
    assert decode_responses(cut).stop_reason == "max_tokens"


def _info(name: str, *modes: str) -> Any:
    from oaf_kernel.providers.types import ModelCapabilities, ModelInfo

    return ModelInfo(
        model_name=name,
        capabilities=ModelCapabilities(tools=True, reasoning_modes=list(modes)),
    )
