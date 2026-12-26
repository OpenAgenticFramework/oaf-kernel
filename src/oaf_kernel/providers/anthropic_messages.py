# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""``anthropic_messages``: the Anthropic Messages API (ADR 0001 rule 3).

Two shapes of this protocol matter to the layer above:

* **A system turn is not a message.** Anthropic takes it as a top-level ``system`` field, so the
  neutral format's system messages are lifted out rather than sent in the list.
* **A signed thinking block must come back verbatim** to continue a tool-using conversation. That is
  what the neutral format's opaque part is for (ADR 0001 rule 2): the block is kept whole, tagged
  with this protocol and the model that produced it, and replayed only to that model.

Anthropic **does** have a native JSON-Schema mode on these versions — ``messages.create``'s
``output_config.format`` with ``type: "json_schema"`` (``anthropic`` 2.4.0,
``JSONOutputFormatParam``)
— so ADR 0001 rule 4's native path is taken where the catalogue says a model has one, and the forced
tool call is only the fallback.

It has **no embeddings endpoint**: ``AsyncAnthropic`` exposes no ``embeddings`` resource at all
(checked on 2.4.0), which is what ADR 0001 rule 5 records. That is not worked around here: an embed
request reaching this adapter is refused with ``llm.capability_missing``, so a catalogue that marks
an Anthropic model as embedding produces an error naming the cause instead of a provider 4xx about
something else.
"""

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

#: Anthropic requires ``max_tokens``. Used only when the request names none; it is a ceiling, not a
#: target, and a request that cares sets its own.
DEFAULT_MAX_TOKENS = 4096

_STOP: dict[str, StopReason] = {
    "end_turn": "end",
    "stop_sequence": "end",
    "tool_use": "tool_call",
    "max_tokens": "max_tokens",
    "refusal": "content_filter",
}


def _stop_reason(value: str | None) -> StopReason:
    return _STOP.get(value or "", "other")


def _blocks(message: Message) -> list[dict[str, Any]]:
    blocks: list[dict[str, Any]] = []
    for part in message.parts:
        if isinstance(part, TextPart):
            blocks.append({"type": "text", "text": part.text})
        elif isinstance(part, ImagePart):
            blocks.append(
                {
                    "type": "image",
                    "source": {
                        "type": "base64",
                        "media_type": part.media_type,
                        "data": part.data,
                    },
                }
            )
        elif isinstance(part, ToolCallPart):
            blocks.append(
                {"type": "tool_use", "id": part.id, "name": part.name, "input": part.arguments}
            )
        elif isinstance(part, ToolResultPart):
            blocks.append(
                {
                    "type": "tool_result",
                    "tool_use_id": part.tool_call_id,
                    "content": part.content,
                    "is_error": part.is_error,
                }
            )
        elif isinstance(part, OpaquePart):
            # A thinking block and its signature, exactly as the model produced it.
            blocks.append(dict(part.data))
    return blocks


def encode_messages(messages: Sequence[Message]) -> tuple[list[dict[str, Any]], list[Any]]:
    """``(messages, system)``: system turns lifted out, tool results carried as user turns.

    A tool result is a ``user`` turn in this protocol, not a role of its own.
    """
    out: list[dict[str, Any]] = []
    system: list[Any] = []
    for message in messages:
        if message.role == "system":
            system.extend(
                {"type": "text", "text": p.text} for p in message.parts if isinstance(p, TextPart)
            )
            continue
        role = "user" if message.role in ("user", "tool") else "assistant"
        blocks = _blocks(message)
        if not blocks:
            continue
        if out and out[-1]["role"] == role:
            # Anthropic refuses two turns of the same role in a row; a tool result following a
            # user turn is the ordinary way this happens.
            out[-1]["content"].extend(blocks)
            continue
        out.append({"role": role, "content": blocks})
    return out, system


#: The reasoning efforts ``output_config.effort`` accepts. A ``reasoning`` value outside this set is
#: a mode this protocol does not express, and is left off rather than coerced to a neighbour.
EFFORTS = frozenset({"low", "medium", "high", "xhigh", "max"})


def encode_request(req: ChatRequest) -> dict[str, Any]:
    messages, system = encode_messages(req.messages)
    body: dict[str, Any] = {
        "model": req.model,
        "messages": messages,
        "max_tokens": req.max_tokens or DEFAULT_MAX_TOKENS,
    }
    if system:
        body["system"] = system
    if req.tools:
        body["tools"] = [
            {
                "name": t.name,
                **({"description": t.description} if t.description else {}),
                "input_schema": t.parameters,
            }
            for t in req.tools
        ]
        body["tool_choice"] = _tool_choice(req)
    if req.temperature is not None:
        body["temperature"] = req.temperature
    if (output_config := _output_config(req)) is not None:
        body["output_config"] = output_config
    return body


def _output_config(req: ChatRequest) -> dict[str, Any] | None:
    """``output_config``: the native JSON-Schema mode, and the reasoning effort if one was asked
    for.

    One field carries both on this protocol (``OutputConfigParam`` holds ``format`` and ``effort``),
    so they are built together rather than overwriting each other.
    """
    config: dict[str, Any] = {}
    if req.response_schema is not None:
        config["format"] = {"type": "json_schema", "schema": req.response_schema}
    if req.reasoning in EFFORTS:
        config["effort"] = req.reasoning
    return config or None


def _tool_choice(req: ChatRequest) -> dict[str, Any]:
    if isinstance(req.tool_choice, ForceTool):
        return {"type": "tool", "name": req.tool_choice.name}
    return {"auto": {"type": "auto"}, "required": {"type": "any"}, "none": {"type": "none"}}[
        req.tool_choice
    ]


def _usage(usage: Any) -> tuple[int | None, int | None, int | None]:
    """Reported counts only (ADR 0001 rule 7). Anthropic reports cache reads separately."""
    if usage is None:
        return None, None, None
    return (
        getattr(usage, "input_tokens", None),
        getattr(usage, "output_tokens", None),
        getattr(usage, "cache_read_input_tokens", None),
    )


def decode_response(payload: Any) -> ChatResponse:
    parts: list[Any] = []
    for block in getattr(payload, "content", None) or []:
        kind = getattr(block, "type", None)
        if kind == "text":
            parts.append(TextPart(text=getattr(block, "text", "") or ""))
        elif kind == "tool_use":
            raw = getattr(block, "input", None)
            parts.append(
                ToolCallPart(
                    id=getattr(block, "id", "") or "",
                    name=getattr(block, "name", "") or "",
                    arguments=raw if isinstance(raw, dict) else {"value": raw},
                )
            )
        elif kind in ("thinking", "redacted_thinking"):
            # Kept whole so it can be replayed to this model; tagged by the caller's protocol.
            data = block.model_dump() if hasattr(block, "model_dump") else dict(block)
            parts.append(
                OpaquePart(
                    provider="anthropic_messages",
                    model=getattr(payload, "model", None) or "",
                    data=data,
                )
            )
    input_tokens, output_tokens, cached = _usage(getattr(payload, "usage", None))
    return ChatResponse(
        answered_model=getattr(payload, "model", None) or None,
        message=Message(role="assistant", parts=parts),
        stop_reason=_stop_reason(getattr(payload, "stop_reason", None)),
        input_tokens=input_tokens,
        output_tokens=output_tokens,
        cached_tokens=cached,
    )


class _StreamDecoder:
    """Anthropic's server-sent events to neutral stream events.

    Usage arrives twice: input tokens on ``message_start`` and output tokens on ``message_delta``.
    They are joined and emitted once, before the stop event, so a consumer sees one usage event per
    call however the provider split it.
    """

    def __init__(self) -> None:
        self._model: str | None = None
        self._input: int | None = None
        self._cached: int | None = None
        self._output: int | None = None
        self._stop: str | None = None
        self._blocks: dict[int, str] = {}
        self._told = False

    def event(self, event: Any) -> list[StreamEvent]:
        kind = getattr(event, "type", None)
        if kind == "message_start":
            message = getattr(event, "message", None)
            self._model = getattr(message, "model", None) or self._model
            self._input, _, self._cached = _usage(getattr(message, "usage", None))
            return []
        if kind == "content_block_start":
            return self._block_start(event)
        if kind == "content_block_delta":
            return self._block_delta(event)
        if kind == "content_block_stop":
            index = getattr(event, "index", 0) or 0
            call_id = self._blocks.pop(index, None)
            return [ToolCallEnd(id=call_id)] if call_id else []
        if kind == "message_delta":
            delta = getattr(event, "delta", None)
            self._stop = getattr(delta, "stop_reason", None) or self._stop
            _, output, _ = _usage(getattr(event, "usage", None))
            self._output = output if output is not None else self._output
            return []
        if kind == "message_stop":
            return self.tail()
        return []

    def tail(self) -> list[StreamEvent]:
        """The usage and stop events, emitted exactly once.

        Normally on ``message_stop``. Called again when the stream ends so that a stream cut short
        before that frame still yields a stop: a consumer waiting for one would otherwise wait for
        an event that is never coming, and this protocol was the only one of the four without that
        guard. ``_stop`` is still unset in that case, so the reason is ``other`` rather than
        ``end`` — a truncated answer does not report as a finished one.
        """
        if self._told:
            return []
        self._told = True
        return [
            *(ToolCallEnd(id=i) for i in self._blocks.values()),
            UsageEvent(
                answered_model=self._model,
                input_tokens=self._input,
                output_tokens=self._output,
                cached_tokens=self._cached,
            ),
            StopEvent(reason=_stop_reason(self._stop)),
        ]

    def _block_start(self, event: Any) -> list[StreamEvent]:
        block = getattr(event, "content_block", None)
        if getattr(block, "type", None) != "tool_use":
            return []
        index = getattr(event, "index", 0) or 0
        call_id = getattr(block, "id", "") or ""
        self._blocks[index] = call_id
        return [ToolCallStart(id=call_id, name=getattr(block, "name", "") or "")]

    def _block_delta(self, event: Any) -> list[StreamEvent]:
        delta = getattr(event, "delta", None)
        kind = getattr(delta, "type", None)
        if kind == "text_delta":
            return [TextDelta(text=getattr(delta, "text", "") or "")]
        if kind == "thinking_delta":
            return [ReasoningDelta(text=getattr(delta, "thinking", "") or "")]
        if kind == "input_json_delta":
            index = getattr(event, "index", 0) or 0
            if call_id := self._blocks.get(index):
                return [
                    ToolCallArgumentDelta(
                        id=call_id, delta=getattr(delta, "partial_json", "") or ""
                    )
                ]
        return []


class AnthropicMessagesAdapter(HttpLLMAdapter):
    """Anthropic Messages over the ``anthropic`` SDK."""

    protocol: ClassVar[ProviderProtocol] = "anthropic_messages"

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
            from anthropic import AsyncAnthropic
        except ModuleNotFoundError as exc:  # pragma: no cover - exercised by the extras test
            raise missing_extra("anthropic") from exc
        # The SDK's own retries are off: this layer owns the bound (ADR 0001 rule 6).
        self._client = AsyncAnthropic(
            api_key=credential.get_secret_value(),
            base_url=self.base_url,
            max_retries=0,
            timeout=timeout,
            http_client=transport().AsyncClient(
                timeout=timeout, event_hooks={"request": [httpx_url_hook(self)]}
            ),
        )

    def _translate(self, exc: Exception) -> Exception:
        """As ``openai_chat``'s: never the vendor exception, which holds the credential."""
        import anthropic

        if isinstance(exc, ApiError):
            return exc
        if isinstance(exc, anthropic.APIStatusError):
            status = getattr(exc, "status_code", None)
            body = getattr(exc, "body", None)
            return transient_for_status(
                status, response_retry_after(exc), body
            ) or failure_for_status(status, body, (self._credential.get_secret_value(),))
        if isinstance(exc, anthropic.APIConnectionError | anthropic.APITimeoutError):
            return TransientProviderError("llm.provider_unavailable")
        return ApiError("platform.internal", status=500)

    async def _send_chat(self, req: ChatRequest) -> ChatResponse:
        payload = await self.guard(self._client.messages.create(**encode_request(req)))
        return decode_response(payload)

    async def _send_stream(self, req: ChatRequest) -> AsyncIterator[StreamEvent]:
        decoder = _StreamDecoder()
        # This protocol reports usage in every stream without being asked, so there is no
        # include-usage flag to set; ADR 0001 rule 7 is satisfied by the decoder emitting it.
        stream = await self.guard(self._client.messages.create(**encode_request(req), stream=True))
        # The raise is after the handler for the reason ``guard`` documents.
        failure: Exception | None = None
        try:
            async for event in stream:
                for decoded in decoder.event(event):
                    yield decoded
        except Exception as exc:
            failure = self._translate(exc)
        if failure is not None:
            raise failure from None
        for decoded in decoder.tail():
            yield decoded

    async def aclose(self) -> None:
        await self._client.close()

    async def _send_embed(self, req: EmbedRequest) -> EmbedResponse:
        """Refused: this provider has no embeddings endpoint (ADR 0001 rule 5).

        Reached only when a catalogue marks an Anthropic model as embedding, which is wrong; the
        refusal names the capability rather than letting the SDK fail on a route that does not
        exist.
        """
        raise ApiError("llm.capability_missing", status=400, details={"capability": "embeddings"})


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
