# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""A local HTTP server that answers each adapter in its own wire protocol.

The contract suite (``M04LLMProviderSuite``) is written against a *script* of neutral objects. The
fake answers from that script directly; an adapter has to be answered over the wire, so this module
renders each script item into the protocol's real response shape and serves it at the protocol's own
path. The adapter under test is pointed here with ``base_url``, which is also how
``test_base_url_override_reaches_broker_route`` learns whether the SDK honours the override at all.

**The shape anchor.** An encoder here is, by construction, close to the inverse of the decoder it is
testing, so on its own it would prove only that the two agree. What stops that is
``recorded/<protocol>/*.json``: provider responses in their documented shape, committed as literal
JSON, with ``test_recorded.py`` asserting each one decodes to the expected neutral object, and
``test_wire_shape.py`` asserting that what these encoders emit has the **same keys** as the recorded
file. A field this module invents, or renames, fails there.
"""

import json
import threading
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any

from oaf_kernel.providers.fake import ScriptedError, ScriptItem
from oaf_kernel.providers.types import (
    ChatResponse,
    EmbedResponse,
    ReasoningDelta,
    StopEvent,
    StopReason,
    TextDelta,
    TextPart,
    ToolCallArgumentDelta,
    ToolCallEnd,
    ToolCallPart,
    ToolCallStart,
    UsageEvent,
)
from providers import eventstream

#: The HTTP status each scripted failure is served as. 429, 408 and 503 are the ones the adapters
#: must read as transient (ADR 0001 rule 6); 400 is the one they must not retry.
#: ``llm.provider_unavailable`` has no status: it is no answer at all, so the server closes the
#: connection (``NO_ANSWER``).
ERROR_STATUS: dict[str, int] = {
    "llm.rate_limited": 429,
    "llm.provider_timeout": 408,
    "llm.provider_error": 503,
    "llm.capability_missing": 400,
}


#: In a script, and from ``ReplayServer._next``: read the request, then close without answering.
NO_ANSWER = 0

#: ``ERROR_STATUS`` read backwards: the neutral code whose refusal a status is, so a ``Refusal``
#: can borrow that protocol's error shape. Built from the table rather than typed out again, so the
#: two cannot drift.
_CODE_FOR_STATUS: dict[int, str] = {status: code for code, status in ERROR_STATUS.items()}


@dataclass(frozen=True)
class Refusal:
    """A refusal with chosen response headers.

    ``ScriptedError`` names a neutral failure and lets the encoder pick the status; a bare ``int``
    picks the status and sends no headers. Neither can carry a ``Retry-After``, and a provider's
    ``Retry-After`` is a header rather than a body field — so a test about honouring it has to be
    able to set one. It lives here rather than in ``oaf_kernel.providers.fake`` because that fake is
    a published shape every dependent uses, and this is a rig for this repository's own tests.
    """

    status: int
    headers: Mapping[str, str] = field(default_factory=dict)
    #: A body sent exactly as given (``application/json``), for a refusal that is not the
    #: provider's own -- the broker's, which is the kernel error shape whatever the protocol.
    body: bytes | None = None


def operation(path: str, body: str = "") -> str:
    """Which operation a request is, for every protocol at once.

    Classified by substring rather than by an exact route per protocol: the SDKs choose their own
    paths and versions (``/v1/messages``, ``:generateContent``, ``/model/<id>/converse``), and a
    table of exact paths here would turn an SDK's version bump into a confusing 404 in a test.

    **The body matters as much as the path.** ``openai_chat`` and ``anthropic_messages`` stream from
    the *same* path as a unary call and say so with ``"stream": true`` in the request body; only
    ``gemini`` and ``bedrock_converse`` put it in the path. Reading the path alone answered a
    streaming call with a unary response, and the SDK reported that as a transport failure — which
    this layer maps to ``llm.provider_unavailable``, the same code a real outage gives. The three
    streaming tests failed looking exactly like a flaky provider.
    """
    lowered = path.lower()
    if "embed" in lowered or "/invoke" in lowered:
        # ``/model/<id>/invoke`` is Bedrock's ``InvokeModel``, which this layer calls only for
        # embeddings (ADR 0001 rule 3 routes Bedrock embeddings through it).
        return "embed"
    if "stream" in lowered or _streaming_body(body):
        return "stream"
    return "chat"


def _streaming_body(body: str) -> bool:
    """Whether a request body asks for a stream."""
    if not body:
        return False
    try:
        parsed = json.loads(body)
    except ValueError:
        return False
    return isinstance(parsed, dict) and parsed.get("stream") is True


class WireEncoder:
    """Renders neutral script items into one protocol's wire shape."""

    protocol: str
    content_type = "application/json"
    stream_content_type = "text/event-stream"

    def chat(self, response: ChatResponse) -> bytes:
        raise NotImplementedError

    def stream(self, events: Sequence[Any]) -> bytes:
        raise NotImplementedError

    def embed(self, response: EmbedResponse, body: str = "") -> bytes:
        raise NotImplementedError

    def error(self, code: str) -> tuple[int, bytes, dict[str, str]]:
        """The failure as this protocol serves it: status, body, extra headers."""
        return ERROR_STATUS[code], json.dumps({"error": {"message": code}}).encode(), {}


# --- openai_chat ------------------------------------------------------------------------------


def _sse(payloads: Sequence[Any], *, done: bool = True, event_names: bool = False) -> bytes:
    lines: list[str] = []
    for payload in payloads:
        if event_names:
            lines.append(f"event: {payload['type']}")
        lines.append(f"data: {json.dumps(payload)}")
        lines.append("")
    if done:
        lines.append("data: [DONE]")
        lines.append("")
    return ("\n".join(lines) + "\n").encode()


_OPENAI_FINISH: dict[StopReason, str] = {
    "end": "stop",
    "tool_call": "tool_calls",
    "max_tokens": "length",
    "content_filter": "content_filter",
    "other": "stop",
}


class OpenAIChatEncoder(WireEncoder):
    protocol = "openai_chat"

    def chat(self, response: ChatResponse) -> bytes:
        message: dict[str, Any] = {"role": "assistant", "content": None}
        text = "".join(p.text for p in response.message.parts if isinstance(p, TextPart))
        if text:
            message["content"] = text
        calls = [p for p in response.message.parts if isinstance(p, ToolCallPart)]
        if calls:
            message["tool_calls"] = [
                {
                    "id": c.id,
                    "type": "function",
                    "function": {"name": c.name, "arguments": json.dumps(c.arguments)},
                }
                for c in calls
            ]
        return json.dumps(
            {
                "id": "chatcmpl-replay",
                "object": "chat.completion",
                "created": 1762000000,
                "model": response.answered_model,
                "choices": [
                    {
                        "index": 0,
                        "message": message,
                        "finish_reason": _OPENAI_FINISH[response.stop_reason],
                    }
                ],
                "usage": self._usage(response),
            }
        ).encode()

    def _usage(self, response: ChatResponse) -> dict[str, Any] | None:
        if response.input_tokens is None and response.output_tokens is None:
            return None
        usage: dict[str, Any] = {
            "prompt_tokens": response.input_tokens,
            "completion_tokens": response.output_tokens,
            "total_tokens": (response.input_tokens or 0) + (response.output_tokens or 0),
        }
        if response.cached_tokens is not None:
            usage["prompt_tokens_details"] = {"cached_tokens": response.cached_tokens}
        return usage

    def stream(self, events: Sequence[Any]) -> bytes:
        """The chunk sequence a real stream sends: deltas, then ``finish_reason``, then usage.

        Usage last and in its own choice-less chunk is what ``stream_options.include_usage``
        produces; it is the ordering the decoder has to cope with.
        """
        base = {"id": "chatcmpl-replay", "object": "chat.completion.chunk", "created": 1762000000}
        model = next((e.answered_model for e in events if isinstance(e, UsageEvent)), "")
        chunks: list[dict[str, Any]] = []
        indices: dict[str, int] = {}
        usage_event: UsageEvent | None = None
        stop_event: StopEvent | None = None
        for event in events:
            delta: dict[str, Any] | None = None
            if isinstance(event, TextDelta):
                delta = {"content": event.text}
            elif isinstance(event, ReasoningDelta):
                delta = {"reasoning_content": event.text}
            elif isinstance(event, ToolCallStart):
                indices[event.id] = len(indices)
                delta = {
                    "tool_calls": [
                        {
                            "index": indices[event.id],
                            "id": event.id,
                            "type": "function",
                            "function": {"name": event.name, "arguments": ""},
                        }
                    ]
                }
            elif isinstance(event, ToolCallArgumentDelta):
                delta = {
                    "tool_calls": [
                        {
                            "index": indices.get(event.id, 0),
                            "function": {"arguments": event.delta},
                        }
                    ]
                }
            elif isinstance(event, ToolCallEnd):
                continue  # this protocol has no per-call end frame
            elif isinstance(event, UsageEvent):
                usage_event = event
                continue
            elif isinstance(event, StopEvent):
                stop_event = event
                continue
            if delta is not None:
                chunks.append(
                    {
                        **base,
                        "model": model,
                        "choices": [{"index": 0, "delta": delta, "finish_reason": None}],
                    }
                )
        if stop_event is not None:
            chunks.append(
                {
                    **base,
                    "model": model,
                    "choices": [
                        {
                            "index": 0,
                            "delta": {},
                            "finish_reason": _OPENAI_FINISH[stop_event.reason],
                        }
                    ],
                }
            )
        if usage_event is not None:
            usage: dict[str, Any] = {
                "prompt_tokens": usage_event.input_tokens,
                "completion_tokens": usage_event.output_tokens,
                "total_tokens": (usage_event.input_tokens or 0) + (usage_event.output_tokens or 0),
            }
            if usage_event.cached_tokens is not None:
                usage["prompt_tokens_details"] = {"cached_tokens": usage_event.cached_tokens}
            chunks.append({**base, "model": model, "choices": [], "usage": usage})
        return _sse(chunks)

    def embed(self, response: EmbedResponse, body: str = "") -> bytes:
        return json.dumps(
            {
                "object": "list",
                "model": response.answered_model,
                "data": [
                    {"object": "embedding", "index": i, "embedding": v}
                    for i, v in enumerate(response.vectors)
                ],
                "usage": {
                    "prompt_tokens": response.input_tokens,
                    "total_tokens": response.input_tokens,
                },
            }
        ).encode()


# --- anthropic_messages -----------------------------------------------------------------------

_ANTHROPIC_STOP: dict[StopReason, str] = {
    "end": "end_turn",
    "tool_call": "tool_use",
    "max_tokens": "max_tokens",
    "content_filter": "refusal",
    "other": "end_turn",
}


class AnthropicMessagesEncoder(WireEncoder):
    protocol = "anthropic_messages"

    def chat(self, response: ChatResponse) -> bytes:
        blocks: list[dict[str, Any]] = []
        for part in response.message.parts:
            if isinstance(part, TextPart):
                blocks.append({"type": "text", "text": part.text})
            elif isinstance(part, ToolCallPart):
                blocks.append(
                    {"type": "tool_use", "id": part.id, "name": part.name, "input": part.arguments}
                )
        usage: dict[str, Any] = {
            "input_tokens": response.input_tokens,
            "output_tokens": response.output_tokens,
        }
        if response.cached_tokens is not None:
            usage["cache_read_input_tokens"] = response.cached_tokens
        return json.dumps(
            {
                "id": "msg_replay",
                "type": "message",
                "role": "assistant",
                "model": response.answered_model,
                "content": blocks,
                "stop_reason": _ANTHROPIC_STOP[response.stop_reason],
                "stop_sequence": None,
                "usage": usage,
            }
        ).encode()

    def stream(self, events: Sequence[Any]) -> bytes:
        """The event sequence a real stream sends.

        Input tokens arrive on ``message_start`` and output tokens on ``message_delta``, which is
        the split the decoder has to join back into one usage event.
        """
        usage_event = next((e for e in events if isinstance(e, UsageEvent)), None)
        stop_event = next((e for e in events if isinstance(e, StopEvent)), None)
        model = usage_event.answered_model if usage_event else ""
        start_usage: dict[str, Any] = {
            "input_tokens": usage_event.input_tokens if usage_event else None,
            "output_tokens": 0,
        }
        if usage_event and usage_event.cached_tokens is not None:
            start_usage["cache_read_input_tokens"] = usage_event.cached_tokens
        frames: list[dict[str, Any]] = [
            {
                "type": "message_start",
                "message": {
                    "id": "msg_replay",
                    "type": "message",
                    "role": "assistant",
                    "model": model,
                    "content": [],
                    "stop_reason": None,
                    "usage": start_usage,
                },
            }
        ]
        index = -1
        open_kind: str | None = None

        def close() -> None:
            nonlocal open_kind
            if open_kind is not None:
                frames.append({"type": "content_block_stop", "index": index})
                open_kind = None

        for event in events:
            if isinstance(event, TextDelta | ReasoningDelta):
                kind = "text" if isinstance(event, TextDelta) else "thinking"
                if open_kind != kind:
                    close()
                    index += 1
                    block = (
                        {"type": "text", "text": ""}
                        if kind == "text"
                        else {"type": "thinking", "thinking": "", "signature": ""}
                    )
                    frames.append(
                        {"type": "content_block_start", "index": index, "content_block": block}
                    )
                    open_kind = kind
                delta = (
                    {"type": "text_delta", "text": event.text}
                    if kind == "text"
                    else {"type": "thinking_delta", "thinking": event.text}
                )
                frames.append({"type": "content_block_delta", "index": index, "delta": delta})
            elif isinstance(event, ToolCallStart):
                close()
                index += 1
                frames.append(
                    {
                        "type": "content_block_start",
                        "index": index,
                        "content_block": {
                            "type": "tool_use",
                            "id": event.id,
                            "name": event.name,
                            "input": {},
                        },
                    }
                )
                open_kind = "tool_use"
            elif isinstance(event, ToolCallArgumentDelta):
                frames.append(
                    {
                        "type": "content_block_delta",
                        "index": index,
                        "delta": {"type": "input_json_delta", "partial_json": event.delta},
                    }
                )
            elif isinstance(event, ToolCallEnd):
                close()
        close()
        frames.append(
            {
                "type": "message_delta",
                "delta": {
                    "stop_reason": _ANTHROPIC_STOP[stop_event.reason] if stop_event else "end_turn",
                    "stop_sequence": None,
                },
                "usage": {"output_tokens": usage_event.output_tokens if usage_event else None},
            }
        )
        frames.append({"type": "message_stop"})
        return _sse(frames, done=False, event_names=True)

    def embed(
        self, response: EmbedResponse, body: str = ""
    ) -> bytes:  # pragma: no cover - refused before the wire
        raise AssertionError("this protocol has no embeddings endpoint (ADR 0001 rule 5)")

    def error(self, code: str) -> tuple[int, bytes, dict[str, str]]:
        body = json.dumps({"type": "error", "error": {"type": code, "message": code}}).encode()
        return ERROR_STATUS[code], body, {}


# --- bedrock_converse -------------------------------------------------------------------------

_BEDROCK_STOP: dict[StopReason, str] = {
    "end": "end_turn",
    "tool_call": "tool_use",
    "max_tokens": "max_tokens",
    "content_filter": "content_filtered",
    "other": "end_turn",
}

#: Bedrock names its failures in a header botocore reads before the body.
_BEDROCK_ERROR_TYPE: dict[str, str] = {
    "llm.rate_limited": "ThrottlingException",
    "llm.provider_timeout": "ModelTimeoutException",
    "llm.provider_error": "ServiceUnavailableException",
    "llm.capability_missing": "ValidationException",
}


class BedrockConverseEncoder(WireEncoder):
    protocol = "bedrock_converse"
    stream_content_type = "application/vnd.amazon.eventstream"

    def chat(self, response: ChatResponse) -> bytes:
        blocks: list[dict[str, Any]] = []
        for part in response.message.parts:
            if isinstance(part, TextPart):
                blocks.append({"text": part.text})
            elif isinstance(part, ToolCallPart):
                blocks.append(
                    {
                        "toolUse": {
                            "toolUseId": part.id,
                            "name": part.name,
                            "input": part.arguments,
                        }
                    }
                )
        payload: dict[str, Any] = {
            "output": {"message": {"role": "assistant", "content": blocks}},
            "stopReason": _BEDROCK_STOP[response.stop_reason],
        }
        # Omitted entirely when nothing was reported: Converse has no null-usage spelling, and a
        # zero here would be the estimate ADR 0001 rule 7 forbids.
        if response.input_tokens is not None or response.output_tokens is not None:
            usage: dict[str, Any] = {
                "inputTokens": response.input_tokens or 0,
                "outputTokens": response.output_tokens or 0,
                "totalTokens": (response.input_tokens or 0) + (response.output_tokens or 0),
            }
            if response.cached_tokens is not None:
                usage["cacheReadInputTokens"] = response.cached_tokens
            payload["usage"] = usage
        return json.dumps(payload).encode()

    def stream(self, events: Sequence[Any]) -> bytes:
        frames: list[tuple[str, dict[str, Any]]] = [("messageStart", {"role": "assistant"})]
        index = -1
        open_text = False
        usage_event: UsageEvent | None = None
        stop_event: StopEvent | None = None
        for event in events:
            if isinstance(event, TextDelta):
                if not open_text:
                    index += 1
                    open_text = True
                frames.append(
                    (
                        "contentBlockDelta",
                        {"contentBlockIndex": index, "delta": {"text": event.text}},
                    )
                )
            elif isinstance(event, ReasoningDelta):
                frames.append(
                    (
                        "contentBlockDelta",
                        {
                            "contentBlockIndex": index,
                            "delta": {"reasoningContent": {"text": event.text}},
                        },
                    )
                )
            elif isinstance(event, ToolCallStart):
                if open_text:
                    frames.append(("contentBlockStop", {"contentBlockIndex": index}))
                    open_text = False
                index += 1
                frames.append(
                    (
                        "contentBlockStart",
                        {
                            "contentBlockIndex": index,
                            "start": {"toolUse": {"toolUseId": event.id, "name": event.name}},
                        },
                    )
                )
            elif isinstance(event, ToolCallArgumentDelta):
                frames.append(
                    (
                        "contentBlockDelta",
                        {
                            "contentBlockIndex": index,
                            "delta": {"toolUse": {"input": event.delta}},
                        },
                    )
                )
            elif isinstance(event, ToolCallEnd):
                frames.append(("contentBlockStop", {"contentBlockIndex": index}))
            elif isinstance(event, UsageEvent):
                usage_event = event
            elif isinstance(event, StopEvent):
                stop_event = event
        if open_text:
            frames.append(("contentBlockStop", {"contentBlockIndex": index}))
        frames.append(
            (
                "messageStop",
                {"stopReason": _BEDROCK_STOP[stop_event.reason] if stop_event else "end_turn"},
            )
        )
        metadata: dict[str, Any] = {"metrics": {"latencyMs": 12}}
        if usage_event and (
            usage_event.input_tokens is not None or usage_event.output_tokens is not None
        ):
            usage: dict[str, Any] = {
                "inputTokens": usage_event.input_tokens or 0,
                "outputTokens": usage_event.output_tokens or 0,
                "totalTokens": (usage_event.input_tokens or 0) + (usage_event.output_tokens or 0),
            }
            if usage_event.cached_tokens is not None:
                usage["cacheReadInputTokens"] = usage_event.cached_tokens
            metadata["usage"] = usage
        frames.append(("metadata", metadata))
        return eventstream.stream(frames)

    def embed(self, response: EmbedResponse, body: str = "") -> bytes:
        """``InvokeModel``, answered in the shape the request asked in.

        Bedrock has no single embedding shape: Titan takes ``inputText`` and answers with one
        ``embedding``; Cohere takes ``texts`` and answers with a list of ``embeddings``. A real
        endpoint distinguishes them the same way this does — by the request body — and answering
        both shapes at once would let a decoder that reads the wrong field still pass.
        """
        try:
            asked = json.loads(body) if body else {}
        except ValueError:
            asked = {}
        if isinstance(asked, dict) and "texts" in asked:
            return json.dumps(
                {"embeddings": [list(v) for v in response.vectors], "id": "replay"}
            ).encode()
        vector = response.vectors[0] if response.vectors else []
        payload: dict[str, Any] = {"embedding": vector, "embeddingsByType": {"float": vector}}
        if response.input_tokens is not None:
            payload["inputTextTokenCount"] = response.input_tokens
        return json.dumps(payload).encode()

    def error(self, code: str) -> tuple[int, bytes, dict[str, str]]:
        kind = _BEDROCK_ERROR_TYPE[code]
        body = json.dumps({"__type": kind, "message": code}).encode()
        return ERROR_STATUS[code], body, {"x-amzn-errortype": kind}


# --- gemini -----------------------------------------------------------------------------------

_GEMINI_FINISH: dict[StopReason, str] = {
    "end": "STOP",
    "tool_call": "STOP",
    "max_tokens": "MAX_TOKENS",
    "content_filter": "SAFETY",
    "other": "OTHER",
}


class GeminiEncoder(WireEncoder):
    protocol = "gemini"

    def _candidate(self, response: ChatResponse) -> dict[str, Any]:
        parts: list[dict[str, Any]] = []
        for part in response.message.parts:
            if isinstance(part, TextPart):
                parts.append({"text": part.text})
            elif isinstance(part, ToolCallPart):
                parts.append(
                    {"functionCall": {"id": part.id, "name": part.name, "args": part.arguments}}
                )
        return {
            "content": {"parts": parts, "role": "model"},
            "finishReason": _GEMINI_FINISH[response.stop_reason],
            "index": 0,
        }

    def chat(self, response: ChatResponse) -> bytes:
        payload: dict[str, Any] = {
            "candidates": [self._candidate(response)],
            "modelVersion": response.answered_model,
            "responseId": "replay",
        }
        if response.input_tokens is not None or response.output_tokens is not None:
            usage: dict[str, Any] = {
                "promptTokenCount": response.input_tokens,
                "candidatesTokenCount": response.output_tokens,
                "totalTokenCount": (response.input_tokens or 0) + (response.output_tokens or 0),
            }
            if response.cached_tokens is not None:
                usage["cachedContentTokenCount"] = response.cached_tokens
            payload["usageMetadata"] = usage
        return json.dumps(payload).encode()

    def stream(self, events: Sequence[Any]) -> bytes:
        """One chunk per event, with each tool call sent whole when it closes.

        A streamed ``functionCall`` on this wire carries either complete ``args`` or
        ``partial_args``
        pieces, each a typed value at a JSON path — never a raw JSON fragment. So the neutral
        fragments are accumulated and the call is emitted once, with its id, when its end arrives.
        That is what a real stream delivers, and it is why a decoded Gemini stream reports one
        argument delta per call where the other two protocols report several.
        """
        usage_event = next((e for e in events if isinstance(e, UsageEvent)), None)
        stop_event = next((e for e in events if isinstance(e, StopEvent)), None)
        model = usage_event.answered_model if usage_event else ""
        chunks: list[dict[str, Any]] = []
        names: dict[str, str] = {}
        buffered: dict[str, str] = {}
        for event in events:
            parts: list[dict[str, Any]] = []
            if isinstance(event, TextDelta):
                parts = [{"text": event.text}]
            elif isinstance(event, ToolCallStart):
                names[event.id] = event.name
                buffered[event.id] = ""
                continue
            elif isinstance(event, ToolCallArgumentDelta):
                buffered[event.id] = buffered.get(event.id, "") + event.delta
                continue
            elif isinstance(event, ToolCallEnd):
                raw = buffered.pop(event.id, "") or "{}"
                try:
                    args = json.loads(raw)
                except ValueError:
                    args = {}
                parts = [
                    {
                        "functionCall": {
                            "id": event.id,
                            "name": names.get(event.id, ""),
                            "args": args,
                        }
                    }
                ]
            elif isinstance(event, UsageEvent | StopEvent | ReasoningDelta):
                continue
            if parts:
                chunks.append(
                    {
                        "candidates": [{"content": {"parts": parts, "role": "model"}, "index": 0}],
                        "modelVersion": model,
                    }
                )
        last: dict[str, Any] = {
            "candidates": [
                {
                    "content": {"parts": [], "role": "model"},
                    "finishReason": _GEMINI_FINISH[stop_event.reason] if stop_event else "STOP",
                    "index": 0,
                }
            ],
            "modelVersion": model,
        }
        if usage_event and (
            usage_event.input_tokens is not None or usage_event.output_tokens is not None
        ):
            usage: dict[str, Any] = {
                "promptTokenCount": usage_event.input_tokens,
                "candidatesTokenCount": usage_event.output_tokens,
                "totalTokenCount": (usage_event.input_tokens or 0)
                + (usage_event.output_tokens or 0),
            }
            if usage_event.cached_tokens is not None:
                usage["cachedContentTokenCount"] = usage_event.cached_tokens
            last["usageMetadata"] = usage
        chunks.append(last)
        return _sse(chunks, done=False)

    def embed(self, response: EmbedResponse, body: str = "") -> bytes:
        return json.dumps(
            {"embeddings": [{"values": vector} for vector in response.vectors]}
        ).encode()

    def error(self, code: str) -> tuple[int, bytes, dict[str, str]]:
        status = ERROR_STATUS[code]
        body = json.dumps(
            {"error": {"code": status, "message": code, "status": code.upper()}}
        ).encode()
        return status, body, {}


#: Protocol to encoder **class**. Instantiated per server rather than shared: a test that adjusts
#: an encoder would otherwise adjust it for every other test in the run, and the symptom is a
#: failure in an unrelated test that passes on its own.
ENCODERS: dict[str, type[WireEncoder]] = {
    "openai_chat": OpenAIChatEncoder,
    "anthropic_messages": AnthropicMessagesEncoder,
    "bedrock_converse": BedrockConverseEncoder,
    "gemini": GeminiEncoder,
}


class ReplayServer:
    """Serves one script in one protocol's wire shape, on localhost.

    ``paths`` is every path that was asked for, in order — the evidence the broker-route test reads.
    ``ScriptExhausted`` is not raised here: a request past the end of the script is answered 500, so
    the adapter's own error path runs rather than the server thread dying with a traceback that
    pytest cannot attribute to a test.

    **Threaded, and that is not an optimisation.** The SDKs keep connections alive, and a retry or a
    second call can open another while the first is still held open. A single-threaded server
    accepts one connection at a time, so the second request is never accepted and the client waits
    for a reply that cannot come: the run hangs rather than failing, which is the worst shape for a
    test rig to fail in.
    """

    def __init__(self, protocol: str, script: Sequence[ScriptItem | int | Refusal]) -> None:
        self.encoder = ENCODERS[protocol]()
        #: A plain ``int`` in the script means "answer with this HTTP status and a short body",
        #: for a refusal the neutral ``ScriptedError`` vocabulary does not name — a 403 or a 404,
        #: which this layer must translate rather than retry.
        self.script: list[ScriptItem | int | Refusal] = list(script)
        self.paths: list[str] = []
        self.bodies: list[str] = []
        self._server = ThreadingHTTPServer(("127.0.0.1", 0), self._handler())
        self._server.daemon_threads = True
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)
        self._thread.start()

    @property
    def url(self) -> str:
        host, port = self._server.server_address[:2]
        return f"http://{host}:{port}"

    def close(self) -> None:
        self._server.shutdown()
        self._server.server_close()
        self._thread.join(timeout=5)

    def _next(self, path: str, body: str) -> tuple[int, bytes, dict[str, str]]:
        self.paths.append(path)
        self.bodies.append(body)
        if not self.script:
            return 500, b'{"error":{"message":"the script has no response left"}}', {}
        item = self.script.pop(0)
        if isinstance(item, int):
            return item, json.dumps({"error": {"message": f"status {item}"}}).encode(), {}
        if isinstance(item, Refusal) and item.body is not None:
            return item.status, item.body, {"content-type": "application/json", **item.headers}
        if isinstance(item, Refusal):
            # **The body comes from the protocol's own encoder, not from a generic shape.**
            # A refusal has to look like that provider's refusal or the SDK does not recognise it:
            # botocore needs ``{"__type": ...}`` and an ``x-amzn-errortype`` header, and given a
            # neutral ``{"error": {"message": ...}}`` it raised nothing at all -- the adapter read
            # a 429 as a success with an empty embedding, so a test asserting one vector got one.
            # A rig that refuses in a shape the SDK cannot read tests nothing and says so quietly.
            code = _CODE_FOR_STATUS.get(item.status)
            if code is None:
                generic = json.dumps({"error": {"message": f"status {item.status}"}}).encode()
                return item.status, generic, dict(item.headers)
            _, body, headers = self.encoder.error(code)
            return item.status, body, {**headers, **dict(item.headers)}
        if isinstance(item, ScriptedError):
            if item.code == "llm.provider_unavailable":
                return NO_ANSWER, b"", {}
            return self.encoder.error(item.code)
        kind = operation(path, body)
        if kind == "embed":
            if isinstance(item, EmbedResponse):
                return 200, self.encoder.embed(item, body), {}
            return 500, b'{"error":{"message":"the script has no embedding here"}}', {}
        if kind == "stream":
            if isinstance(item, ChatResponse | EmbedResponse):
                return 500, b'{"error":{"message":"the script has no stream here"}}', {}
            return (
                200,
                self.encoder.stream(list(item)),
                {"content-type": self.encoder.stream_content_type},
            )
        if isinstance(item, ChatResponse):
            return 200, self.encoder.chat(item), {}
        return 500, b'{"error":{"message":"the script has no chat response here"}}', {}

    def _handler(self) -> type[BaseHTTPRequestHandler]:
        server = self

        class Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, *args: Any) -> None:
                return None  # pytest captures enough; this would interleave with its output

            def _respond(self) -> None:
                length = int(self.headers.get("content-length") or 0)
                raw = self.rfile.read(length) if length else b""
                status, body, headers = server._next(self.path, raw.decode("utf-8", "replace"))
                if status == NO_ANSWER:
                    self.close_connection = True
                    return
                self.send_response(status)
                for key, value in headers.items():
                    self.send_header(key, value)
                if "content-type" not in {k.lower() for k in headers}:
                    self.send_header("content-type", server.encoder.content_type)
                self.send_header("content-length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            do_POST = _respond
            do_GET = _respond

        return Handler
