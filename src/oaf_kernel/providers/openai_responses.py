# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians
"""OpenAI's Responses API, for the ``openai_chat`` adapter (oaf-engines#87).

OpenAI's newer models take function tools only here: gpt-6.2-sol refuses them on Chat Completions
at every reasoning effort (*"function tools conflict with the default 'reasoning_effort' in Chat
Completions ... check whether /v1/responses supports your model"*, then *"'reasoning_effort' does
not support 'none' with this model"*). The adapter sends a call here only after Chat Completions
refused it that way, and only on a route to OpenAI itself (``OpenAIChatAdapter``), so every model
that works on chat today keeps working there unchanged.

Same route, same credential, ``POST <base>/responses``. Nothing is stored at OpenAI
(``store: false``) and no earlier response is referred to: each call carries the whole
conversation, as a chat call does. Reasoning items are not carried between calls; the model
reasons again on each turn.
"""

import json
from collections.abc import Sequence
from typing import Any

from oaf_kernel.providers.tool_schema import tool_parameters
from oaf_kernel.providers.types import (
    ChatRequest,
    ChatResponse,
    FilePart,
    ForceTool,
    ImagePart,
    Message,
    ReasoningDelta,
    StopEvent,
    StopReason,
    StreamEvent,
    TextDelta,
    TextPart,
    ToolCallArgumentDelta,
    ToolCallEnd,
    ToolCallPart,
    ToolCallStart,
    ToolResultPart,
    UsageEvent,
)

__all__ = [
    "MIN_OUTPUT_TOKENS",
    "ResponsesStreamDecoder",
    "decode_responses",
    "encode_responses_request",
]

#: The smallest ``max_output_tokens`` the API takes; a smaller cap is raised to it rather than
#: refused, since the call cannot be sent with the cap the caller asked for either way.
MIN_OUTPUT_TOKENS = 16

_STRUCTURED_SCHEMA_NAME = "structured_answer"

#: ``incomplete_details.reason`` to the neutral stop reason.
_INCOMPLETE: dict[str, StopReason] = {
    "max_output_tokens": "max_tokens",
    "content_filter": "content_filter",
}


def _content(message: Message) -> list[dict[str, Any]] | str:
    """A user or system message's content: a bare string when it is only text, else typed parts."""
    typed: list[dict[str, Any]] = []
    for part in message.parts:
        if isinstance(part, TextPart):
            typed.append({"type": "input_text", "text": part.text})
        elif isinstance(part, ImagePart):
            url = (
                part.data
                if part.data is None or part.data.startswith("data:")
                else f"data:{part.media_type};base64,{part.data}"
            )
            typed.append({"type": "input_image", "image_url": url or part.file_id})
        elif isinstance(part, FilePart):
            # This API takes the file as a ``data:`` address, not bare base64.
            data = (
                part.data
                if part.data is None or part.data.startswith("data:")
                else f"data:{part.media_type};base64,{part.data}"
            )
            typed.append({"type": "input_file", "filename": part.name, "file_data": data})
    if len(typed) == 1 and typed[0]["type"] == "input_text":
        return str(typed[0]["text"])
    return typed


def encode_input(messages: Sequence[Message]) -> list[dict[str, Any]]:
    """The neutral conversation as Responses input items.

    A tool call is an item of its own (``function_call``) after the assistant's text, and each
    result is one ``function_call_output`` keyed to its call by ``call_id``. An opaque part is
    another API's state (a chat answer's), so it is not sent here.
    """
    items: list[dict[str, Any]] = []
    for message in messages:
        if message.role == "tool":
            for part in message.parts:
                if isinstance(part, ToolResultPart):
                    items.append(
                        {
                            "type": "function_call_output",
                            "call_id": part.tool_call_id,
                            "output": part.content,
                        }
                    )
            continue
        if message.role == "assistant":
            text = "".join(p.text for p in message.parts if isinstance(p, TextPart))
            if text:
                items.append({"role": "assistant", "content": text})
            for call in message.parts:
                if isinstance(call, ToolCallPart):
                    items.append(
                        {
                            "type": "function_call",
                            "call_id": call.id,
                            "name": call.name,
                            "arguments": json.dumps(call.arguments),
                        }
                    )
            continue
        items.append({"role": message.role, "content": _content(message)})
    return items


def encode_tools(req: ChatRequest) -> dict[str, Any]:
    """``tools`` and ``tool_choice`` as the Responses API spells them; empty with no tools.

    ``strict`` is said, and said ``false``: this API defaults it to true, which refuses any schema
    that is not closed and fully required, and the platform's tool schemas are neither.
    """
    if not req.tools:
        return {}
    encoded = [(t.name, *tool_parameters(t)) for t in req.tools]
    tools = [
        {
            "type": "function",
            "name": name,
            **({"description": description} if description else {}),
            "parameters": parameters,
            "strict": False,
        }
        for name, parameters, description in encoded
    ]
    if isinstance(req.tool_choice, ForceTool):
        choice: Any = {"type": "function", "name": req.tool_choice.name}
    else:
        choice = req.tool_choice
    return {"tools": tools, "tool_choice": choice}


def encode_responses_request(req: ChatRequest) -> dict[str, Any]:
    """The request body, without ``stream``."""
    body: dict[str, Any] = {
        "model": req.model,
        "input": encode_input(req.messages),
        "store": False,
    }
    body.update(encode_tools(req))
    if req.response_schema is not None:
        body["text"] = {
            "format": {
                "type": "json_schema",
                "name": _STRUCTURED_SCHEMA_NAME,
                "schema": req.response_schema,
                "strict": False,
            }
        }
    if req.max_tokens is not None:
        body["max_output_tokens"] = max(req.max_tokens, MIN_OUTPUT_TOKENS)
    if req.temperature is not None:
        body["temperature"] = req.temperature
    if req.reasoning:
        body["reasoning"] = {"effort": req.reasoning}
    return body


def _usage(usage: Any) -> tuple[int | None, int | None, int | None]:
    """Input, output and cached tokens as reported; an omitted count stays ``None``."""
    if usage is None:
        return None, None, None
    details = getattr(usage, "input_tokens_details", None)
    return (
        getattr(usage, "input_tokens", None),
        getattr(usage, "output_tokens", None),
        getattr(details, "cached_tokens", None) if details is not None else None,
    )


def _stop(status: str | None, incomplete: Any, called: bool) -> StopReason:
    if status == "completed":
        return "tool_call" if called else "end"
    if status == "incomplete":
        return _INCOMPLETE.get(getattr(incomplete, "reason", None) or "", "other")
    return "other"


def _arguments(raw: str | None) -> dict[str, Any]:
    try:
        arguments = json.loads(raw or "{}")
    except ValueError:
        # Kept verbatim under the reserved key the chat decoder uses: nothing pretends it parsed.
        return {"_unparsed_arguments": raw}
    return arguments if isinstance(arguments, dict) else {"value": arguments}


def decode_responses(payload: Any) -> ChatResponse:
    """One whole ``response`` as a ``ChatResponse``."""
    parts: list[Any] = []
    text = ""
    calls: list[ToolCallPart] = []
    for item in getattr(payload, "output", None) or []:
        kind = getattr(item, "type", None)
        if kind == "message":
            for content in getattr(item, "content", None) or []:
                if getattr(content, "type", None) == "output_text":
                    text += getattr(content, "text", "") or ""
                elif getattr(content, "type", None) == "refusal":
                    # The model declining, in its own words: an answer, not an empty one.
                    text += getattr(content, "refusal", "") or ""
        elif kind == "function_call":
            calls.append(
                ToolCallPart(
                    id=getattr(item, "call_id", "") or "",
                    name=getattr(item, "name", "") or "",
                    arguments=_arguments(getattr(item, "arguments", None)),
                )
            )
    if text:
        parts.append(TextPart(text=text))
    parts.extend(calls)
    input_tokens, output_tokens, cached = _usage(getattr(payload, "usage", None))
    return ChatResponse(
        answered_model=getattr(payload, "model", None) or None,
        message=Message(role="assistant", parts=parts),
        stop_reason=_stop(
            getattr(payload, "status", None),
            getattr(payload, "incomplete_details", None),
            bool(calls),
        ),
        input_tokens=input_tokens,
        output_tokens=output_tokens,
        cached_tokens=cached,
    )


#: A streamed failure's ``error.code`` as the HTTP status it would have answered with, so the
#: caller reads the same kind of failure as a refused call. Any other code is the provider's own.
_FAILED_STATUS: dict[str, int] = {
    "rate_limit_exceeded": 429,
    "insufficient_quota": 429,
    "invalid_prompt": 400,
    "invalid_request_error": 400,
    "context_length_exceeded": 400,
}


class ResponseFailed(Exception):
    """The stream ended in a ``response.failed`` or ``error`` event: the provider's words, and
    the status its code stands for."""

    def __init__(self, message: str, code: str | None = None) -> None:
        super().__init__(message)
        self.message = message
        self.status = _FAILED_STATUS.get(code or "", 500)


class ResponsesStreamDecoder:
    """Responses stream events to neutral stream events.

    A tool call is announced by ``response.output_item.added`` under the item's own id, its
    arguments arrive as deltas naming that item, and ``response.output_item.done`` closes it. This
    keeps the item id to call id mapping. An item closed without any argument delta gets its whole
    arguments as one delta, so the engine never sees a call with none. Usage and stop are held to
    ``tail()``, as on the chat path: one usage event and one stop event, in that order.
    """

    def __init__(self) -> None:
        self._calls: dict[str, str] = {}
        self._streamed: set[str] = set()
        self._called = False
        self._model: str | None = None
        self._usage: tuple[int | None, int | None, int | None] = (None, None, None)
        self._status: str | None = None
        self._incomplete: Any = None

    def event(self, event: Any) -> list[StreamEvent]:
        kind = getattr(event, "type", None)
        if kind in ("response.created", "response.in_progress"):
            self._model = getattr(getattr(event, "response", None), "model", None) or self._model
            return []
        if kind in ("response.output_text.delta", "response.refusal.delta"):
            # A refusal is the model's answer in its own words, not an empty one.
            delta = getattr(event, "delta", "")
            return [TextDelta(text=delta)] if delta else []
        if kind in ("response.reasoning_summary_text.delta", "response.reasoning_text.delta"):
            delta = getattr(event, "delta", "")
            return [ReasoningDelta(text=delta)] if delta else []
        if kind == "response.output_item.added":
            item = getattr(event, "item", None)
            if getattr(item, "type", None) == "function_call":
                call_id = getattr(item, "call_id", "") or ""
                self._calls[getattr(item, "id", "") or call_id] = call_id
                return [ToolCallStart(id=call_id, name=getattr(item, "name", "") or "")]
            return []
        if kind == "response.function_call_arguments.delta":
            item_id = getattr(event, "item_id", "") or ""
            call_id = self._calls.get(item_id)
            delta = getattr(event, "delta", "")
            if call_id is None or not delta:
                return []
            self._streamed.add(item_id)
            return [ToolCallArgumentDelta(id=call_id, delta=delta)]
        if kind == "response.output_item.done":
            item = getattr(event, "item", None)
            if getattr(item, "type", None) != "function_call":
                return []
            item_id = getattr(item, "id", "") or getattr(item, "call_id", "") or ""
            call_id = self._calls.pop(item_id, None)
            if call_id is None:
                return []
            self._called = True
            out: list[StreamEvent] = []
            whole = getattr(item, "arguments", None)
            if item_id not in self._streamed and whole:
                out.append(ToolCallArgumentDelta(id=call_id, delta=whole))
            out.append(ToolCallEnd(id=call_id))
            return out
        if kind in ("response.completed", "response.incomplete"):
            response = getattr(event, "response", None)
            self._model = getattr(response, "model", None) or self._model
            self._usage = _usage(getattr(response, "usage", None))
            self._status = getattr(response, "status", None)
            self._incomplete = getattr(response, "incomplete_details", None)
            return []
        if kind == "response.failed":
            error = getattr(getattr(event, "response", None), "error", None)
            raise ResponseFailed(
                str(getattr(error, "message", None) or "the response failed"),
                getattr(error, "code", None),
            )
        if kind == "error":
            raise ResponseFailed(
                str(getattr(event, "message", None) or "the response failed"),
                getattr(event, "code", None),
            )
        return []

    def tail(self) -> list[StreamEvent]:
        """The usage and stop events, once the events run out."""
        input_tokens, output_tokens, cached = self._usage
        return [
            *(ToolCallEnd(id=i) for i in self._calls.values()),
            UsageEvent(
                answered_model=self._model,
                input_tokens=input_tokens,
                output_tokens=output_tokens,
                cached_tokens=cached,
            ),
            StopEvent(reason=_stop(self._status, self._incomplete, self._called)),
        ]
