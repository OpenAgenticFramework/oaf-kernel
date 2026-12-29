# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""``openai_chat``: OpenAI Chat Completions (ADR 0001 rule 3).

Covers OpenAI, OpenRouter, Ollama's OpenAI-compatible endpoint and any OpenAI-compatible endpoint —
each a base URL and a credential, not code of its own.

The SDK's own retrying is switched off (``max_retries=0``). ADR 0001 rule 6 asks for a *bounded*
number of attempts on the same model; leaving the SDK's two in place under this layer's two gives
up to nine, and the bound the contract suite measures would not be the bound the tenant pays for.
"""

import json
from collections.abc import AsyncIterator, Sequence
from typing import Any, ClassVar

from pydantic import SecretStr

from oaf_kernel.errors import ApiError
from oaf_kernel.providers._adapter import (
    HttpLLMAdapter,
    TransientProviderError,
    failure_for_status,
    httpx_url_hook,
    missing_extra,
    response_retry_after,
    transient_for_status,
)
from oaf_kernel.providers.openai_responses import (
    ResponseFailed,
    ResponsesStreamDecoder,
    decode_responses,
    encode_responses_request,
)
from oaf_kernel.providers.tool_schema import tool_parameters
from oaf_kernel.providers.types import (
    DEFAULT_MAX_RETRIES,
    ChatRequest,
    ChatResponse,
    EmbedRequest,
    EmbedResponse,
    FilePart,
    ForceTool,
    ImagePart,
    Message,
    ModelInfo,
    OpaquePart,
    ProviderProtocol,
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

#: OpenAI's ``finish_reason`` to the neutral stop reason. An unknown value becomes ``other``
#: rather than ``end``: a reason we do not recognise is not evidence the model finished its answer.
_STOP: dict[str, StopReason] = {
    "stop": "end",
    "tool_calls": "tool_call",
    "function_call": "tool_call",
    "length": "max_tokens",
    "content_filter": "content_filter",
}

_STRUCTURED_SCHEMA_NAME = "structured_answer"


def _stop_reason(finish: str | None) -> StopReason:
    return _STOP.get(finish or "", "other")


def _content_parts(message: Message) -> list[dict[str, Any]] | str:
    """A user or system message's content: a bare string when it is only text, else typed parts."""
    typed: list[dict[str, Any]] = []
    for part in message.parts:
        if isinstance(part, TextPart):
            typed.append({"type": "text", "text": part.text})
        elif isinstance(part, ImagePart):
            url = (
                part.data
                if part.data is None or part.data.startswith("data:")
                else (f"data:{part.media_type};base64,{part.data}")
            )
            typed.append({"type": "image_url", "image_url": {"url": url or part.file_id}})
        elif isinstance(part, FilePart):
            typed.append({"type": "file", "file": {"filename": part.name, "file_data": part.data}})
    if len(typed) == 1 and typed[0]["type"] == "text":
        return str(typed[0]["text"])
    return typed


def encode_messages(messages: Sequence[Message]) -> list[dict[str, Any]]:
    """The neutral format as OpenAI chat messages.

    A tool message becomes one ``role: tool`` entry per result, because OpenAI keys a result to the
    call by ``tool_call_id`` and one entry can carry only one id. Collapsing several results into
    one entry would silently attribute them all to the first call.
    """
    out: list[dict[str, Any]] = []
    for message in messages:
        if message.role == "tool":
            for part in message.parts:
                if isinstance(part, ToolResultPart):
                    out.append(
                        {
                            "role": "tool",
                            "tool_call_id": part.tool_call_id,
                            "content": part.content,
                        }
                    )
            continue
        if message.role == "assistant":
            entry: dict[str, Any] = {"role": "assistant"}
            text = "".join(p.text for p in message.parts if isinstance(p, TextPart))
            calls = [p for p in message.parts if isinstance(p, ToolCallPart)]
            entry["content"] = text or None
            if calls:
                entry["tool_calls"] = [
                    {
                        "id": c.id,
                        "type": "function",
                        "function": {"name": c.name, "arguments": json.dumps(c.arguments)},
                    }
                    for c in calls
                ]
            # An opaque part is sent back verbatim (ADR 0001 rule 2). The replay filter upstream has
            # already dropped any that this model did not produce, so whatever is here belongs here.
            for part in message.parts:
                if isinstance(part, OpaquePart):
                    entry.update(part.data)
            out.append(entry)
            continue
        out.append({"role": message.role, "content": _content_parts(message)})
    return out


def encode_tools(req: ChatRequest) -> dict[str, Any]:
    """``tools`` and ``tool_choice`` as OpenAI spells them; empty when the request has no tools.

    The parameters go through :func:`tool_parameters`: this API refuses
    ``oneOf``/``anyOf``/``allOf``/``enum``/``const``/``not`` at the top level of a function's
    schema with a 400 on the model call, and three built-in tools carry one
    (OpenAgenticFramework#340). What the keyword said moves into the description.
    """
    if not req.tools:
        return {}
    encoded = [(t.name, *tool_parameters(t)) for t in req.tools]
    tools = [
        {
            "type": "function",
            "function": {
                "name": name,
                **({"description": description} if description else {}),
                "parameters": parameters,
            },
        }
        for name, parameters, description in encoded
    ]
    if isinstance(req.tool_choice, ForceTool):
        choice: Any = {"type": "function", "function": {"name": req.tool_choice.name}}
    else:
        choice = req.tool_choice
    return {"tools": tools, "tool_choice": choice}


def encode_request(req: ChatRequest) -> dict[str, Any]:
    """The request body, without ``stream``-only fields."""
    body: dict[str, Any] = {"model": req.model, "messages": encode_messages(req.messages)}
    body.update(encode_tools(req))
    if req.response_schema is not None:
        body["response_format"] = {
            "type": "json_schema",
            "json_schema": {"name": _STRUCTURED_SCHEMA_NAME, "schema": req.response_schema},
        }
    if req.max_tokens is not None:
        body["max_tokens"] = req.max_tokens
    if req.temperature is not None:
        body["temperature"] = req.temperature
    if req.reasoning:
        body["reasoning_effort"] = req.reasoning
    return body


def refused_default_reasoning(exc: Exception, req: ChatRequest) -> bool:
    """Whether a 400 is the provider refusing tools beside a reasoning mode nobody asked for.

    Some OpenAI models reason by default, and Chat Completions refuses function tools together
    with ``reasoning_effort`` for them (measured 11 Dec 2026 on gpt-5.6-terra and gpt-5.6-sol:
    *"Function tools with reasoning_effort are not supported ... set reasoning_effort to
    'none'"*). Nothing here sent a mode: the model chose one. So the call is sent once more with
    ``reasoning_effort: "none"``, which is what the provider asks for.

    Only that refusal qualifies. A request that asked for a mode keeps the refusal, because
    turning the caller's choice off without saying so would be a silent change. Sending ``"none"``
    up front is not an option either: older models refuse the field altogether.
    """
    if req.reasoning or not req.tools:
        return False
    if not isinstance(exc, ApiError) or exc.status != 400:
        return False
    said = str(exc.details.get("provider_message", ""))
    return "reasoning_effort" in said and "'none'" in said


def needs_responses(exc: Exception, req: ChatRequest) -> bool:
    """Whether a 400 is OpenAI saying this call's tools cannot go beside reasoning on Chat
    Completions at all: tools refused beside the effort with no value to turn it off
    (gpt-6.2-sol: *"function tools conflict with the default 'reasoning_effort'"*), or ``none``
    itself refused (*"'reasoning_effort' does not support 'none' with this model"*), or a mode the
    caller asked for refused beside tools. OpenAI takes such a call on its Responses API.

    Only for a route to OpenAI itself (``OpenAIChatAdapter``'s ``provider_kind``): another
    server on this protocol may not have that API, and its own refusal is passed on as it came.
    """
    if not req.tools or not isinstance(exc, ApiError) or exc.status != 400:
        return False
    said = str(exc.details.get("provider_message", ""))
    if "reasoning_effort" not in said:
        return False
    return "function tools" in said.lower() or "does not support 'none'" in said


def _usage(usage: Any) -> tuple[int | None, int | None, int | None]:
    """Input, output and cached tokens as reported. A field the provider omitted stays ``None``
    (ADR 0001 rule 7): an absent count is not a zero, and it is never derived from the text."""
    if usage is None:
        return None, None, None
    details = getattr(usage, "prompt_tokens_details", None)
    return (
        getattr(usage, "prompt_tokens", None),
        getattr(usage, "completion_tokens", None),
        getattr(details, "cached_tokens", None) if details is not None else None,
    )


def decode_response(payload: Any) -> ChatResponse:
    """One ``chat.completion`` as a ``ChatResponse``."""
    choice = payload.choices[0] if payload.choices else None
    message = getattr(choice, "message", None)
    parts: list[Any] = []
    text = getattr(message, "content", None)
    if text:
        parts.append(TextPart(text=text))
    for call in getattr(message, "tool_calls", None) or []:
        function = getattr(call, "function", None)
        raw = getattr(function, "arguments", None) or "{}"
        try:
            arguments = json.loads(raw)
        except ValueError:
            # The model's arguments are not JSON. Kept verbatim under a reserved key rather than
            # dropped: the engine can show what was attempted, and nothing pretends it parsed.
            arguments = {"_unparsed_arguments": raw}
        parts.append(
            ToolCallPart(
                id=getattr(call, "id", "") or "",
                name=getattr(function, "name", "") or "",
                arguments=arguments if isinstance(arguments, dict) else {"value": arguments},
            )
        )
    input_tokens, output_tokens, cached = _usage(getattr(payload, "usage", None))
    return ChatResponse(
        answered_model=getattr(payload, "model", None) or None,
        message=Message(role="assistant", parts=parts),
        stop_reason=_stop_reason(getattr(choice, "finish_reason", None)),
        input_tokens=input_tokens,
        output_tokens=output_tokens,
        cached_tokens=cached,
    )


class _StreamDecoder:
    """Chat-completion chunks to neutral stream events.

    OpenAI identifies a streamed tool call by its position (``index``), sends its id and name once
    and its arguments in pieces. This keeps the index to id mapping so the argument deltas can be
    attributed, and closes every open call when ``finish_reason`` arrives — a call left unclosed
    would read to the engine as a tool invocation still being written.

    **Usage and stop are held back to ``tail()``.** With ``stream_options.include_usage`` the counts
    arrive in a *later*, choice-less chunk than ``finish_reason``. Emitting usage when the finish
    reason lands would report the counts as unreported and then report them again, and would put the
    stop event before the usage it describes. One call produces one usage event and one stop event,
    in that order, whichever chunk each fact arrived in.
    """

    def __init__(self) -> None:
        self._ids: dict[int, str] = {}
        # None, not "": a stream whose chunks name no model has none to report, and an empty
        # string reads downstream as a model whose name happens to be blank.
        self._model: str | None = None
        self._usage: tuple[int | None, int | None, int | None] = (None, None, None)
        self._finish: str | None = None

    def chunk(self, chunk: Any) -> list[StreamEvent]:
        events: list[StreamEvent] = []
        self._model = getattr(chunk, "model", None) or self._model
        if getattr(chunk, "usage", None) is not None:
            self._usage = _usage(chunk.usage)
        for choice in getattr(chunk, "choices", None) or []:
            delta = getattr(choice, "delta", None)
            if delta is not None:
                events.extend(self._delta(delta))
            if finish := getattr(choice, "finish_reason", None):
                self._finish = finish
                events.extend(ToolCallEnd(id=i) for i in self._ids.values())
                self._ids.clear()
        return events

    def _delta(self, delta: Any) -> list[StreamEvent]:
        events: list[StreamEvent] = []
        if text := getattr(delta, "content", None):
            events.append(TextDelta(text=text))
        if reasoning := getattr(delta, "reasoning_content", None):
            events.append(ReasoningDelta(text=reasoning))
        for call in getattr(delta, "tool_calls", None) or []:
            index = getattr(call, "index", 0) or 0
            function = getattr(call, "function", None)
            call_id = getattr(call, "id", None)
            if call_id and index not in self._ids:
                self._ids[index] = call_id
                events.append(ToolCallStart(id=call_id, name=getattr(function, "name", "") or ""))
            if (piece := getattr(function, "arguments", None)) and index in self._ids:
                events.append(ToolCallArgumentDelta(id=self._ids[index], delta=piece))
        return events

    def tail(self) -> list[StreamEvent]:
        """The usage and stop events, once the chunks run out."""
        input_tokens, output_tokens, cached = self._usage
        return [
            *(ToolCallEnd(id=i) for i in self._ids.values()),
            UsageEvent(
                answered_model=self._model,
                input_tokens=input_tokens,
                output_tokens=output_tokens,
                cached_tokens=cached,
            ),
            StopEvent(reason=_stop_reason(self._finish)),
        ]


class OpenAIChatAdapter(HttpLLMAdapter):
    """OpenAI Chat Completions over the ``openai`` SDK.

    ``provider_kind`` is the route's provider kind. On ``openai`` a call Chat Completions refuses
    for its tools beside reasoning (``needs_responses``) is sent again on OpenAI's Responses API,
    and that model's later calls go there from the start. Any other kind, or none, keeps Chat
    Completions only.
    """

    protocol: ClassVar[ProviderProtocol] = "openai_chat"

    def __init__(
        self,
        base_url: str,
        credential: SecretStr,
        *,
        models: Sequence[ModelInfo] = (),
        max_retries: int = DEFAULT_MAX_RETRIES,
        timeout: float = 60.0,
        provider_kind: str | None = None,
    ) -> None:
        super().__init__(base_url, credential, models=models, max_retries=max_retries)
        self._provider_kind = provider_kind
        #: Models this adapter has sent to the Responses API: their later calls start there.
        self._responses_models: set[str] = set()
        try:
            from openai import AsyncOpenAI
        except ModuleNotFoundError as exc:  # pragma: no cover - exercised by the extras test
            raise missing_extra("openai") from exc
        self._client = AsyncOpenAI(
            api_key=credential.get_secret_value(),
            base_url=self.base_url,
            max_retries=0,
            timeout=timeout,
            http_client=transport().AsyncClient(
                timeout=timeout, event_hooks={"request": [httpx_url_hook(self)]}
            ),
        )

    # --- failures ----------------------------------------------------------------------------

    def _translate(self, exc: Exception) -> Exception:
        """The SDK's failure as a retried transient one, or as this layer's own error.

        The vendor exception is never returned: it holds the request, and the request holds
        the credential (``failure_for_status``). An ``ApiError`` this layer raised itself is
        passed through unchanged.
        """
        import openai

        if isinstance(exc, ApiError):
            return exc
        if isinstance(exc, openai.APIStatusError):
            status = getattr(exc, "status_code", None)
            body = getattr(exc, "body", None)
            return transient_for_status(
                status, response_retry_after(exc), body
            ) or failure_for_status(status, body, (self._credential.get_secret_value(),))
        if isinstance(exc, openai.APIConnectionError | openai.APITimeoutError):
            return TransientProviderError("llm.provider_unavailable")
        return ApiError("platform.internal", status=500)

    # --- the wire ----------------------------------------------------------------------------

    def _responses_after(self, exc: Exception, req: ChatRequest) -> bool:
        return self._provider_kind == "openai" and needs_responses(exc, req)

    def _starts_on_responses(self, req: ChatRequest) -> bool:
        return self._provider_kind == "openai" and req.model in self._responses_models

    async def _chat_completion(self, req: ChatRequest, body: dict[str, Any]) -> Any:
        """The chat call, sent once more with reasoning off when the model chose a mode nobody
        asked for. ``None`` when the call belongs on the Responses API instead.

        The model is remembered for the Responses API only when chat cannot take its tools at all:
        refused with no value to turn reasoning off, or refused ``none`` itself. A model refused
        only because the caller asked for a mode still takes a call that asks for none on chat."""
        try:
            return await self.guard(self._client.chat.completions.create(**body))
        except ApiError as exc:
            if self._responses_after(exc, req) and not refused_default_reasoning(exc, req):
                if not req.reasoning:
                    self._responses_models.add(req.model)
                return None
            if not refused_default_reasoning(exc, req):
                raise
        try:
            return await self.guard(
                self._client.chat.completions.create(**body, reasoning_effort="none")
            )
        except ApiError as exc:
            if self._responses_after(exc, req):
                self._responses_models.add(req.model)
                return None
            raise

    async def _send_chat(self, req: ChatRequest) -> ChatResponse:
        if not self._starts_on_responses(req):
            payload = await self._chat_completion(req, encode_request(req))
            if payload is not None:
                return decode_response(payload)
        answer = await self.guard(self._client.responses.create(**encode_responses_request(req)))
        return decode_responses(answer)

    async def _send_stream(self, req: ChatRequest) -> AsyncIterator[StreamEvent]:
        stream: Any = None
        if not self._starts_on_responses(req):
            # ADR 0001 rule 7: a stream always asks for usage, or the broker has none to record.
            body = {
                **encode_request(req),
                "stream": True,
                "stream_options": {"include_usage": True},
            }
            stream = await self._chat_completion(req, body)
        if stream is None:
            async for event in self._responses_stream(req):
                yield event
            return
        decoder = _StreamDecoder()
        # The raise is after the handler for the reason ``guard`` documents: inside it,
        # ``__context__`` would keep the vendor exception, which holds the credential.
        failure: Exception | None = None
        try:
            async for chunk in stream:
                for event in decoder.chunk(chunk):
                    yield event
        except Exception as exc:
            failure = self._translate(exc)
        if failure is not None:
            raise failure from None
        for event in decoder.tail():
            yield event

    async def _responses_stream(self, req: ChatRequest) -> AsyncIterator[StreamEvent]:
        """One call on the Responses API, streamed. Its usage arrives on the closing event, so
        nothing extra is asked for; a ``response.failed`` is the provider's error, redacted."""
        stream = await self.guard(
            self._client.responses.create(**encode_responses_request(req), stream=True)
        )
        decoder = ResponsesStreamDecoder()
        failure: Exception | None = None
        try:
            async for event in stream:
                for out in decoder.event(event):
                    yield out
        except ResponseFailed as failed:
            failure = failure_for_status(
                failed.status,
                {"error": {"message": failed.message}},
                (self._credential.get_secret_value(),),
            )
        except Exception as exc:
            failure = self._translate(exc)
        if failure is not None:
            raise failure from None
        for out in decoder.tail():
            yield out

    async def aclose(self) -> None:
        await self._client.close()

    async def _send_embed(self, req: EmbedRequest) -> EmbedResponse:
        payload = await self.guard(self._client.embeddings.create(model=req.model, input=req.texts))
        usage = getattr(payload, "usage", None)
        return EmbedResponse(
            # The requested id, and not the substitution the chat path refuses: an embeddings call
            # addresses one model and OpenAI echoes it, so this fires only if the field is absent.
            # ``EmbedResponse.answered_model`` is non-nullable (oaf-kernel#73's ruling) either way.
            answered_model=getattr(payload, "model", None) or req.model,
            vectors=[list(item.embedding) for item in payload.data],
            input_tokens=getattr(usage, "prompt_tokens", None) if usage is not None else None,
        )


def transport() -> Any:
    """The HTTP library this SDK is built on, imported on use.

    Measured on 2026-11-03: ``openai`` 3.42.1 and ``anthropic`` 2.4.0 are built on **httpx2**
    2.16.0 and ``anthropic`` rejects an ``httpx`` client outright with a ``TypeError``, while
    ``google-genai`` 2.34.0's own client still derives from **httpx** 0.28. Both are installed in
    this environment, so picking the wrong one fails at construction rather than at a type check,
    and it is named per adapter instead of guessed once.

    Imported here and not at module level so a missing extra reports
    ``provider.kind_unsupported`` naming it, rather than ``ModuleNotFoundError``.
    """
    import httpx2

    return httpx2
