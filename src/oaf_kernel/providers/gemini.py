# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""``gemini``: Google Gemini ``generateContent`` (ADR 0001 rule 3).

**This adapter carries ADR 0001's acceptance condition.** The ADR was accepted conditional on this
adapter passing its contract tests with the base URL set to a broker route, and names no fallback if
it cannot (the architecture document proposed not offering Gemini at all). Measured on
``google-genai`` 2.34.0: ``HttpOptions(base_url=...)`` is honoured and the request arrives at
``<route>/v1beta/models/<model>:generateContent``, with the key in an ``x-goog-api-key`` header and
never in the URL. The condition is met and the fallback is not needed.

**Tool calls carry an id on these versions**, and the id is what a result is matched by:
``FunctionCall.id`` is *"the unique id of the function call. If populated, the client to execute the
function_call and return the response with the matching id"*, and ``FunctionResponse.id`` is *"the
id
of the function call this response is for"* (``google-genai`` 2.34.0). So an id round-trips, and
``synthetic_call_id`` is only the fallback for a response that populated none. ``FunctionResponse``
also requires ``name``, which is looked up from the call earlier in the conversation rather than
guessed.

**Streamed tool-call arguments are structured here, not text.** ``FunctionCall.partial_args`` is a
list of ``PartialArg``, each a typed value at a JSON path (``json_path`` plus one of
``string_value`` / ``number_value`` / ``bool_value`` / ``null_value``) — not the raw JSON fragments
``openai_chat`` and ``anthropic_messages`` stream. A partial is therefore rendered into the neutral
``ToolCallArgumentDelta`` as the JSON of what it assigns, and an arbitrary fragment such as
``'{"city":'`` has no spelling on this wire at all.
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
from oaf_kernel.providers.tool_schema import tool_parameters
from oaf_kernel.providers.types import (
    DEFAULT_MAX_RETRIES,
    ChatRequest,
    ChatResponse,
    EmbedRequest,
    EmbedResponse,
    ForceTool,
    ImagePart,
    Message,
    ModelInfo,
    OpaquePart,
    ProviderProtocol,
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

DEFAULT_MAX_TOKENS = 4096

#: ``FinishReason`` to the neutral stop reason. Read from the SDK's own enum on 2.34.0, which has
#: **no** value for "stopped in order to call a tool": its three tool-related reasons
#: (``MALFORMED_FUNCTION_CALL``, ``UNEXPECTED_TOOL_CALL``, ``TOO_MANY_TOOL_CALLS``) are all
#: failures, and an ordinary tool call finishes ``STOP``. So ``tool_call`` is read from the answer
#: carrying a function call, not from this table — see ``_stop_with_calls``. The three failures map
#: to ``other`` deliberately: reporting them as ``tool_call`` would tell the engine to go and run a
#: call that the provider is saying it could not produce.
_STOP: dict[str, StopReason] = {
    "STOP": "end",
    "MAX_TOKENS": "max_tokens",
    "SAFETY": "content_filter",
    "PROHIBITED_CONTENT": "content_filter",
    "BLOCKLIST": "content_filter",
    "SPII": "content_filter",
    "RECITATION": "content_filter",
    "IMAGE_SAFETY": "content_filter",
    "IMAGE_PROHIBITED_CONTENT": "content_filter",
    "IMAGE_RECITATION": "content_filter",
    "MALFORMED_FUNCTION_CALL": "other",
    "UNEXPECTED_TOOL_CALL": "other",
    "TOO_MANY_TOOL_CALLS": "other",
}


def _stop_reason(value: Any) -> StopReason:
    name = getattr(value, "name", None) or (str(value) if value is not None else "")
    return _STOP.get(name.upper(), "other")


def _stop_with_calls(value: Any, *, has_call: bool) -> StopReason:
    """``_stop_reason``, but an answer carrying a function call stopped to make it.

    This protocol has no finish reason for that, so the call's presence is the only thing that says
    so. Only a plain ``end`` is reclaimed: a turn cut off by ``MAX_TOKENS`` or a content filter did
    not stop in order to call anything, and saying it did would send the engine to run a call out
    of a truncated answer.
    """
    reason = _stop_reason(value)
    return "tool_call" if has_call and reason == "end" else reason


def synthetic_call_id(name: str, index: int) -> str:
    """The id a decoded Gemini function call is given, since the wire carries none.

    Deterministic in the call's name and its position in the answer, so the same answer decodes to
    the same ids twice and a conversation replayed from storage keeps its pairing.
    """
    return f"gemini_{index}_{name}"


def tool_name_for(messages: Sequence[Message], tool_call_id: str) -> str:
    """The function name the call with ``tool_call_id`` used, from earlier in the conversation."""
    for message in messages:
        for part in message.parts:
            if isinstance(part, ToolCallPart) and part.id == tool_call_id:
                return part.name
    raise ApiError(
        "llm.capability_missing",
        status=400,
        details={"capability": "tool_result_without_its_call"},
    )


def _parts(message: Message, conversation: Sequence[Message]) -> list[dict[str, Any]]:
    parts: list[dict[str, Any]] = []
    for part in message.parts:
        if isinstance(part, TextPart):
            parts.append({"text": part.text})
        elif isinstance(part, ImagePart):
            parts.append({"inline_data": {"mime_type": part.media_type, "data": part.data}})
        elif isinstance(part, ToolCallPart):
            parts.append(
                {"function_call": {"id": part.id, "name": part.name, "args": part.arguments}}
            )
        elif isinstance(part, ToolResultPart):
            parts.append(
                {
                    "function_response": {
                        "id": part.tool_call_id,
                        "name": tool_name_for(conversation, part.tool_call_id),
                        "response": {"content": part.content, "is_error": part.is_error},
                    }
                }
            )
        elif isinstance(part, OpaquePart):
            if kept := _part_fields(part.data):
                parts.append(kept)
    return parts


def _part_fields(data: dict[str, Any]) -> dict[str, Any]:
    """``data`` narrowed to the keys a Gemini ``Part`` declares.

    What must survive a round trip here is ``thought`` and ``thought_signature``, the continuation
    data this protocol produces. The SDK validates a ``Part`` strictly and refuses an unknown key,
    so a part carrying anything else was not produced by this protocol — which the opaque part's own
    provider tag was supposed to guarantee — and the unknown keys are dropped rather than sent as a
    request the SDK will reject outright.
    """
    from google.genai import types as genai_types

    allowed = set(genai_types.Part.model_fields)
    return {k: v for k, v in data.items() if k in allowed}


def encode_contents(messages: Sequence[Message]) -> tuple[list[dict[str, Any]], list[str]]:
    """``(contents, system_instruction_texts)``. Gemini's assistant role is ``model``."""
    contents: list[dict[str, Any]] = []
    system: list[str] = []
    for message in messages:
        if message.role == "system":
            system.extend(p.text for p in message.parts if isinstance(p, TextPart))
            continue
        role = "model" if message.role == "assistant" else "user"
        parts = _parts(message, messages)
        if not parts:
            continue
        contents.append({"role": role, "parts": parts})
    return contents, system


def encode_config(req: ChatRequest, system: Sequence[str]) -> dict[str, Any]:
    """The ``GenerateContentConfig`` fields for this request, as a plain mapping."""
    config: dict[str, Any] = {"max_output_tokens": req.max_tokens or DEFAULT_MAX_TOKENS}
    if req.temperature is not None:
        config["temperature"] = req.temperature
    if system:
        config["system_instruction"] = "\n".join(system)
    if req.response_schema is not None:
        # Gemini's native JSON-Schema mode (ADR 0001 rule 4).
        config["response_mime_type"] = "application/json"
        config["response_schema"] = req.response_schema
    if req.tools:
        # Gemini's function declarations refuse a top-level combinator, as OpenAI's do, so the
        # parameters go through ``tool_parameters`` and what the keyword said moves into the
        # description (OpenAgenticFramework#340).
        declared = [(t.name, *tool_parameters(t)) for t in req.tools]
        config["tools"] = [
            {
                "function_declarations": [
                    {
                        "name": name,
                        **({"description": description} if description else {}),
                        "parameters": parameters,
                    }
                    for name, parameters, description in declared
                ]
            }
        ]
        config["tool_config"] = {"function_calling_config": _calling_config(req)}
    return config


def _calling_config(req: ChatRequest) -> dict[str, Any]:
    if isinstance(req.tool_choice, ForceTool):
        return {"mode": "ANY", "allowed_function_names": [req.tool_choice.name]}
    return {"auto": {"mode": "AUTO"}, "required": {"mode": "ANY"}, "none": {"mode": "NONE"}}[
        req.tool_choice
    ]


def _usage(metadata: Any) -> tuple[int | None, int | None, int | None]:
    """Reported counts only (ADR 0001 rule 7)."""
    if metadata is None:
        return None, None, None
    return (
        getattr(metadata, "prompt_token_count", None),
        getattr(metadata, "candidates_token_count", None),
        getattr(metadata, "cached_content_token_count", None),
    )


def decode_response(payload: Any, model: str) -> ChatResponse:
    candidates = getattr(payload, "candidates", None) or []
    candidate = candidates[0] if candidates else None
    content = getattr(candidate, "content", None)
    parts: list[Any] = []
    for index, part in enumerate(getattr(content, "parts", None) or []):
        if text := getattr(part, "text", None):
            parts.append(TextPart(text=text))
        if call := getattr(part, "function_call", None):
            name = getattr(call, "name", "") or ""
            args = getattr(call, "args", None)
            parts.append(
                ToolCallPart(
                    id=getattr(call, "id", None) or synthetic_call_id(name, index),
                    name=name,
                    arguments=dict(args) if isinstance(args, dict) else {},
                )
            )
    input_tokens, output_tokens, cached = _usage(getattr(payload, "usage_metadata", None))
    return ChatResponse(
        answered_model=getattr(payload, "model_version", None) or None,
        message=Message(role="assistant", parts=parts),
        stop_reason=_stop_with_calls(
            getattr(candidate, "finish_reason", None),
            has_call=any(isinstance(p, ToolCallPart) for p in parts),
        ),
        input_tokens=input_tokens,
        output_tokens=output_tokens,
        cached_tokens=cached,
    )


class _StreamDecoder:
    """Gemini chunks to neutral stream events.

    A function call arrives either whole (``args``) or in ``partial_args`` pieces, each a typed
    value
    at a JSON path. A whole call becomes a start, one argument delta holding its complete JSON, and
    an end; a partial becomes one delta per piece, with the end withheld until ``will_continue`` is
    no longer set. Nothing invents fragment boundaries the provider did not send.
    """

    def __init__(self, model: str) -> None:
        # The requested model is NOT a starting value for the answered one: a chunk that names no
        # model leaves this None, which is what "the provider did not say" has to look like.
        del model  # a chunk that names no model leaves this None, never the request's
        self._model: str | None = None
        self._usage: tuple[int | None, int | None, int | None] = (None, None, None)
        self._stop: Any = None
        self._seen = 0
        self._open: set[str] = set()
        self._called = False

    def chunk(self, chunk: Any) -> list[StreamEvent]:
        events: list[StreamEvent] = []
        candidates = getattr(chunk, "candidates", None) or []
        candidate = candidates[0] if candidates else None
        content = getattr(candidate, "content", None)
        for part in getattr(content, "parts", None) or []:
            if text := getattr(part, "text", None):
                events.append(TextDelta(text=text))
            if (call := getattr(part, "function_call", None)) is not None:
                self._called = True
                events.extend(self._call(call))
        if (metadata := getattr(chunk, "usage_metadata", None)) is not None:
            self._usage = _usage(metadata)
        self._model = getattr(chunk, "model_version", None) or self._model
        if (reason := getattr(candidate, "finish_reason", None)) is not None:
            self._stop = reason
        return events

    def _call(self, call: Any) -> list[StreamEvent]:
        name = getattr(call, "name", "") or ""
        call_id = getattr(call, "id", None) or synthetic_call_id(name, self._seen)
        events: list[StreamEvent] = []
        if call_id not in self._open:
            self._open.add(call_id)
            self._seen += 1
            events.append(ToolCallStart(id=call_id, name=name))
        for piece in getattr(call, "partial_args", None) or []:
            events.append(ToolCallArgumentDelta(id=call_id, delta=_partial_json(piece)))
        if (args := getattr(call, "args", None)) is not None:
            events.append(ToolCallArgumentDelta(id=call_id, delta=json.dumps(dict(args))))
        if not getattr(call, "will_continue", False):
            self._open.discard(call_id)
            events.append(ToolCallEnd(id=call_id))
        return events

    def tail(self) -> list[StreamEvent]:
        """The usage and stop events, emitted once the chunks run out.

        Gemini repeats ``usage_metadata`` on every chunk and sets ``finish_reason`` on the last one,
        so emitting per chunk would produce a usage event per token. One call, one usage event. Any
        tool call still open is closed first: a call left open would read to the engine as arguments
        still being written.
        """
        closing = [ToolCallEnd(id=i) for i in sorted(self._open)]
        self._open.clear()
        input_tokens, output_tokens, cached = self._usage
        return [
            *closing,
            UsageEvent(
                answered_model=self._model,
                input_tokens=input_tokens,
                output_tokens=output_tokens,
                cached_tokens=cached,
            ),
            StopEvent(reason=_stop_with_calls(self._stop, has_call=self._called)),
        ]


def _partial_json(piece: Any) -> str:
    """One ``PartialArg`` as the JSON of what it assigns, keyed by its path.

    The neutral event carries text, and this wire carries a typed value at a JSON path, so the path
    is kept: dropping it would merge two arguments streamed in parallel into one unattributable run
    of characters.
    """
    for field in ("string_value", "number_value", "bool_value", "null_value"):
        value = getattr(piece, field, None)
        if value is not None:
            return json.dumps({getattr(piece, "json_path", "$") or "$": value})
    return json.dumps({getattr(piece, "json_path", "$") or "$": None})


class GeminiAdapter(HttpLLMAdapter):
    """Google Gemini over the ``google-genai`` SDK."""

    protocol: ClassVar[ProviderProtocol] = "gemini"

    def __init__(
        self,
        base_url: str,
        credential: SecretStr,
        *,
        models: Sequence[ModelInfo] = (),
        max_retries: int = DEFAULT_MAX_RETRIES,
        timeout: float = 60.0,
    ) -> None:
        super().__init__(base_url, credential, models=models, max_retries=max_retries)
        try:
            from google import genai
            from google.genai import types as genai_types
        except ModuleNotFoundError as exc:  # pragma: no cover - exercised by the extras test
            raise missing_extra("google-genai") from exc
        self._types = genai_types
        self._client = genai.Client(
            api_key=credential.get_secret_value(),
            http_options=genai_types.HttpOptions(
                base_url=self.base_url,
                timeout=int(timeout * 1000),
                # The SDK builds its own httpx client from these; the hook is how this adapter
                # learns the URL the SDK chose rather than assuming it.
                async_client_args={"event_hooks": {"request": [httpx_url_hook(self)]}},
                retry_options=genai_types.HttpRetryOptions(attempts=1),
            ),
        )

    def _translate(self, exc: Exception) -> Exception:
        """As ``openai_chat``'s: never the vendor exception, which holds the credential."""
        from google.genai import errors as genai_errors

        if isinstance(exc, ApiError):
            return exc
        if isinstance(exc, genai_errors.APIError):
            status = getattr(exc, "code", None)
            body = getattr(exc, "details", None)
            return transient_for_status(
                status, response_retry_after(exc), body
            ) or failure_for_status(status, body, (self._credential.get_secret_value(),))
        wire = transport()
        if isinstance(exc, wire.TimeoutException | wire.TransportError):
            return TransientProviderError("llm.provider_unavailable")
        return ApiError("platform.internal", status=500)

    def _config(self, req: ChatRequest) -> tuple[list[dict[str, Any]], Any]:
        contents, system = encode_contents(req.messages)
        return contents, self._types.GenerateContentConfig(**encode_config(req, system))

    async def _send_chat(self, req: ChatRequest) -> ChatResponse:
        contents, config = self._config(req)
        payload = await self.guard(
            self._client.aio.models.generate_content(
                model=req.model, contents=contents, config=config
            )
        )
        return decode_response(payload, req.model)

    async def _send_stream(self, req: ChatRequest) -> AsyncIterator[StreamEvent]:
        contents, config = self._config(req)
        decoder = _StreamDecoder(req.model)
        stream = await self.guard(
            self._client.aio.models.generate_content_stream(
                model=req.model, contents=contents, config=config
            )
        )
        # The raise is after the handler for the reason ``guard`` documents.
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

    async def aclose(self) -> None:
        await self._client.aio.aclose()

    async def _send_embed(self, req: EmbedRequest) -> EmbedResponse:
        payload = await self.guard(
            self._client.aio.models.embed_content(model=req.model, contents=list(req.texts))
        )
        vectors = [
            [float(v) for v in (getattr(e, "values", None) or [])]
            for e in getattr(payload, "embeddings", None) or []
        ]
        metadata = getattr(payload, "metadata", None)
        return EmbedResponse(
            answered_model=req.model,
            vectors=vectors,
            input_tokens=getattr(metadata, "billable_character_count", None),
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
    import httpx

    return httpx
