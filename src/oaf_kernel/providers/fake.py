# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""``FakeLLMProvider``: the scripted fake of ADR 0001 rule 10 (M04 section 6).

Constructed with a script: responses returned in order, each a ``ChatResponse``, a list of
``StreamEvent``s, an ``EmbedResponse`` (a vector batch) or a ``ScriptedError``. It records every
request it sent, reports ``answered_model`` and usage exactly as scripted (``None`` included), runs
structured output through the kernel's one implementation, and never falls back: every request it
records names the model it was asked for.
"""

from collections.abc import AsyncIterator, Sequence
from dataclasses import dataclass
from typing import Literal

from oaf_kernel.errors import ApiError
from oaf_kernel.providers.structured import run_structured
from oaf_kernel.providers.types import (
    DEFAULT_MAX_RETRIES,
    ChatRequest,
    ChatResponse,
    EmbedRequest,
    EmbedResponse,
    JsonSchema,
    ModelInfo,
    StreamEvent,
    StructuredResponse,
    replay_filter,
)

# The errors an adapter retries on the same model (provider 429 / 408 / 5xx, transport) and their
# status.
RETRIED: dict[str, int] = {
    "llm.rate_limited": 429,
    "llm.provider_timeout": 504,
    "llm.provider_error": 502,
    "llm.provider_unavailable": 502,
}
_STATUS: dict[str, int] = {**RETRIED, "llm.capability_missing": 400}


@dataclass(frozen=True)
class ScriptedError:
    """One scripted failure. The codes in ``RETRIED`` use one attempt each and are retried on the
    same model; ``llm.capability_missing`` is raised at once."""

    code: Literal[
        "llm.rate_limited",
        "llm.provider_timeout",
        "llm.provider_error",
        "llm.provider_unavailable",
        "llm.capability_missing",
    ]


ScriptItem = ChatResponse | Sequence[StreamEvent] | EmbedResponse | ScriptedError


@dataclass(frozen=True)
class RecordedRequest:
    """One request as it was sent: after ``replay_filter``, once per attempt.

    ``stream_usage`` is whether the request asked the provider to report usage (ADR 0001 rule 7);
    ``url`` is where it went (``None`` for the fake, which goes nowhere).
    """

    operation: Literal["chat", "stream_chat", "embed", "list_models"]
    chat: ChatRequest | None = None
    embed: EmbedRequest | None = None
    stream_usage: bool = False
    url: str | None = None


class ScriptExhausted(AssertionError):
    """The code under test made more calls than the script holds, or a call of another kind."""


class FakeLLMProvider:
    """An ``LLMProvider`` that answers from ``script``.

    ``models`` is what ``list_models`` returns; it is also the catalogue the layer consults: native
    structured output where a model has ``structured_output_native``, embeddings only for a model
    marked ``embeddings``.
    """

    def __init__(
        self,
        script: Sequence[ScriptItem],
        *,
        models: Sequence[ModelInfo] = (),
        provider: str = "fake",
        max_retries: int = DEFAULT_MAX_RETRIES,
    ) -> None:
        self._script: list[ScriptItem] = list(script)
        self.models = list(models)
        self.provider = provider
        self.max_retries = max_retries
        self.requests: list[RecordedRequest] = []

    # --- script plumbing ---------------------------------------------------------------------

    def _next(self) -> ScriptItem:
        if not self._script:
            raise ScriptExhausted("the script has no response left")
        return self._script.pop(0)

    def _model(self, name: str) -> ModelInfo | None:
        return next((m for m in self.models if m.model_name == name), None)

    def _attempt[T](
        self, record: RecordedRequest, expected: type[T] | None
    ) -> T | list[StreamEvent]:
        """Record one attempt and take its scripted answer; retry transient errors, bounded."""
        last: ScriptedError | None = None
        for _ in range(self.max_retries + 1):
            self.requests.append(record)
            item = self._next()
            if isinstance(item, ScriptedError):
                if item.code not in RETRIED:
                    raise ApiError(item.code, status=_STATUS[item.code])
                last = item
                continue
            if expected is None:
                if isinstance(item, ChatResponse | EmbedResponse):
                    raise ScriptExhausted(f"a stream was called, the script has {type(item)}")
                return list(item)
            if not isinstance(item, expected):
                raise ScriptExhausted(f"expected {expected.__name__}, the script has {type(item)}")
            return item
        assert last is not None
        raise ApiError(last.code, status=_STATUS[last.code])

    def _sent(self, req: ChatRequest) -> tuple[ChatRequest, list]:  # type: ignore[type-arg]
        messages, notes = replay_filter(req.messages, self.provider, req.model)
        return req.model_copy(update={"messages": messages}), notes

    # --- LLMProvider -------------------------------------------------------------------------

    async def chat(self, req: ChatRequest) -> ChatResponse:
        sent, notes = self._sent(req)
        response = self._attempt(RecordedRequest("chat", chat=sent), ChatResponse)
        assert isinstance(response, ChatResponse)
        if notes:
            response = response.model_copy(update={"notes": [*response.notes, *notes]})
        return response

    async def stream_chat(self, req: ChatRequest) -> AsyncIterator[StreamEvent]:
        sent, _ = self._sent(req)
        events = self._attempt(RecordedRequest("stream_chat", chat=sent, stream_usage=True), None)
        assert isinstance(events, list)
        for event in events:
            yield event

    async def structured(self, req: ChatRequest, schema: JsonSchema) -> StructuredResponse:
        info = self._model(req.model)
        native = info is not None and info.capabilities.structured_output_native
        return await run_structured(self.chat, req, schema, native=native)

    async def embed(self, req: EmbedRequest) -> EmbedResponse:
        info = self._model(req.model)
        if info is None or not info.capabilities.embeddings:
            raise ApiError("llm.capability_missing", status=400)
        response = self._attempt(RecordedRequest("embed", embed=req), EmbedResponse)
        assert isinstance(response, EmbedResponse)
        return response

    async def list_models(self) -> list[ModelInfo]:
        self.requests.append(RecordedRequest("list_models"))
        return list(self.models)
