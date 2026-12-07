# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""M04 section 2a: the one provider interface (ADR 0001 rule 1) and its neutral types.

``Message`` is the neutral message format M6 stores as conversation memory (ADR 0001 rule 2): roles
system, user, assistant and tool; text, image, file, tool-call and tool-result parts; plus opaque
parts tagged with the provider protocol and the model that produced them, replayed only to that same
model (``replay_filter``).
"""

from collections.abc import AsyncIterator, Sequence
from decimal import Decimal
from typing import Annotated, Any, Literal, Protocol

from pydantic import BaseModel, ConfigDict, Field

JsonSchema = dict[str, Any]

ProviderKind = Literal[
    "anthropic", "openai", "openrouter", "bedrock", "gemini", "ollama", "openai_compatible"
]
ProviderProtocol = Literal["openai_chat", "anthropic_messages", "bedrock_converse", "gemini"]

# M04 section 1: ``protocol`` is derived from ``kind``.
PROTOCOL_BY_KIND: dict[ProviderKind, ProviderProtocol] = {
    "anthropic": "anthropic_messages",
    "openai": "openai_chat",
    "openrouter": "openai_chat",
    "bedrock": "bedrock_converse",
    "gemini": "gemini",
    "ollama": "openai_chat",
    "openai_compatible": "openai_chat",
}

# ADR 0001 rule 6: an adapter retries the same call to the same model a bounded number of times.
# The contract leaves the count open; this is the kernel's default.
DEFAULT_MAX_RETRIES = 2


class _Model(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")


# --- the neutral message format --------------------------------------------------------------


class TextPart(_Model):
    type: Literal["text"] = "text"
    text: str


class ImagePart(_Model):
    type: Literal["image"] = "image"
    media_type: str
    file_id: str | None = None  # an M18 file, or inline base64 data
    data: str | None = None


class FilePart(_Model):
    type: Literal["file"] = "file"
    media_type: str
    file_id: str | None = None
    data: str | None = None
    name: str | None = None


class ToolCallPart(_Model):
    type: Literal["tool_call"] = "tool_call"
    id: str
    name: str
    arguments: dict[str, Any]


class ToolResultPart(_Model):
    # One tool call's result.
    #
    # ``untrusted`` records whether the result may carry outside content (M07 rule 7), as the engine
    # that produced it decided when it acted on it (M04 *Amendments (2026-11-25)*,
    # OpenAgenticFramework#456). ``None`` means **nobody recorded it**, and every reader must
    # treat that exactly like ``True``: a stored turn without a verdict is outside content, never
    # trusted by default. Only an engine sets it; adapters never send it to a provider. It is left
    # out of the serialized part while ``None``, so a part without it reads the same to an older
    # kernel. Strict, so no string or number is ever read as a recorded ``False``.

    type: Literal["tool_result"] = "tool_result"
    tool_call_id: str
    content: str
    is_error: bool = False
    untrusted: bool | None = Field(
        default=None, strict=True, exclude_if=lambda value: value is None
    )

    @property
    def maybe_outside(self) -> bool:
        """Whether this result counts as outside content: recorded ``True``, or not recorded."""
        return self.untrusted is not False


class OpaquePart(_Model):
    """A provider-specific part sent back verbatim (signed reasoning blocks, tool-call ids).

    Tagged with the provider protocol and the model that produced it; replayed only to that model.
    """

    type: Literal["opaque"] = "opaque"
    provider: str
    model: str
    data: dict[str, Any]


Part = Annotated[
    TextPart | ImagePart | FilePart | ToolCallPart | ToolResultPart | OpaquePart,
    Field(discriminator="type"),
]


class Message(_Model):
    role: Literal["system", "user", "assistant", "tool"]
    parts: list[Part]


class TraceNote(_Model):
    """A note for the run trace; ``opaque_part_dropped`` names the part's tag, never its data."""

    code: Literal["opaque_part_dropped"]
    provider: str
    model: str


def replay_filter(
    messages: Sequence[Message], provider: str, model: str
) -> tuple[list[Message], list[TraceNote]]:
    """Keep opaque parts tagged ``(provider, model)``; drop every other one with a trace note.

    A message left with no part is dropped too (an assistant turn that held only a reasoning block).
    """
    kept: list[Message] = []
    notes: list[TraceNote] = []
    for message in messages:
        parts: list[Part] = []
        for part in message.parts:
            if isinstance(part, OpaquePart) and (part.provider, part.model) != (provider, model):
                notes.append(
                    TraceNote(code="opaque_part_dropped", provider=part.provider, model=part.model)
                )
                continue
            parts.append(part)
        if parts:
            kept.append(
                message
                if len(parts) == len(message.parts)
                else Message(role=message.role, parts=parts)
            )
    return kept, notes


# --- requests and responses ------------------------------------------------------------------


class ToolSpec(_Model):
    name: str
    description: str | None = None
    parameters: JsonSchema


class ForceTool(_Model):
    """``tool_choice`` naming the one tool the model must call."""

    name: str


ToolChoice = Literal["auto", "none", "required"] | ForceTool


class ChatRequest(_Model):
    model: str
    messages: list[Message]
    tools: list[ToolSpec] = Field(default_factory=list)
    tool_choice: ToolChoice = "auto"
    response_schema: JsonSchema | None = None  # native structured output
    max_tokens: int | None = None
    temperature: float | None = None
    reasoning: str | None = None  # one of the model's ``reasoning_modes``


StopReason = Literal["end", "tool_call", "max_tokens", "content_filter", "other"]


class ChatResponse(_Model):
    """One answer. ``answered_model`` and the token counts are as the provider reported them;
    a count it did not report is ``None``, never estimated (ADR 0001 rule 7).

    ``answered_model`` is ``None`` when the protocol reports no model at all. Bedrock's Converse is
    the case: its response carries ``output``, ``stopReason``, ``usage``, ``metrics``, ``trace``,
    ``performanceConfig``, ``serviceTier`` and ``additionalModelResponseFields``, and no model
    identifier anywhere, in either the unary or the streaming form. Substituting the **requested**
    model there would be the estimate the same sentence forbids: a request for an alias and the
    answer from whatever served it are exactly what this field exists to tell apart, so a protocol
    that cannot tell them apart has to say so rather than assert they are equal.
    """

    answered_model: str | None
    message: Message
    stop_reason: StopReason
    input_tokens: int | None
    output_tokens: int | None
    cached_tokens: int | None = None
    notes: list[TraceNote] = Field(default_factory=list)


class StructuredResponse(_Model):
    """A validated answer. ``responses`` holds each call made: one, or two after a repair turn."""

    value: Any
    mode: Literal["native", "tool"]
    responses: list[ChatResponse]


class TextDelta(_Model):
    type: Literal["text_delta"] = "text_delta"
    text: str


class ReasoningDelta(_Model):
    type: Literal["reasoning_delta"] = "reasoning_delta"
    text: str


class ToolCallStart(_Model):
    type: Literal["tool_call_start"] = "tool_call_start"
    id: str
    name: str


class ToolCallArgumentDelta(_Model):
    type: Literal["tool_call_argument_delta"] = "tool_call_argument_delta"
    id: str
    delta: str


class ToolCallEnd(_Model):
    type: Literal["tool_call_end"] = "tool_call_end"
    id: str


class UsageEvent(_Model):
    """A stream's usage, reported once per call.

    ``answered_model`` is nullable for the same reason as ``ChatResponse``'s: a stream whose
    protocol names no model has none to report.
    """

    type: Literal["usage"] = "usage"
    answered_model: str | None
    input_tokens: int | None
    output_tokens: int | None
    cached_tokens: int | None = None


class StopEvent(_Model):
    type: Literal["stop"] = "stop"
    reason: StopReason


StreamEvent = Annotated[
    TextDelta
    | ReasoningDelta
    | ToolCallStart
    | ToolCallArgumentDelta
    | ToolCallEnd
    | UsageEvent
    | StopEvent,
    Field(discriminator="type"),
]


class EmbedRequest(_Model):
    model: str
    texts: list[str]


class EmbedResponse(_Model):
    answered_model: str
    vectors: list[list[float]]
    input_tokens: int | None


# --- the catalogue ---------------------------------------------------------------------------

Capability = Literal[
    "tools", "images", "long_context", "reasoning_modes", "structured_output_native", "embeddings"
]


class ModelCapabilities(_Model):
    tools: bool = False
    images: bool = False
    long_context: bool = False
    reasoning_modes: list[str] = Field(default_factory=list)  # empty when none (6.4)
    structured_output_native: bool = False
    embeddings: bool = False

    def has(self, capability: Capability) -> bool:
        return bool(getattr(self, capability))


class ModelInfo(_Model):
    """One catalogue entry. ``provider_id`` is ``None`` from an adapter, which has no provider id;
    the M4 service fills it in."""

    provider_id: str | None = None
    model_name: str
    capabilities: ModelCapabilities = Field(default_factory=ModelCapabilities)
    context_window: int | None = None
    embedding_dimensions: int | None = None
    price_per_input_token: Decimal | None = None
    price_per_output_token: Decimal | None = None
    price_per_cached_token: Decimal | None = None


class LLMProvider(Protocol):
    async def chat(self, req: ChatRequest) -> ChatResponse:
        """One non-streaming call; tools and a response schema are optional fields of `req`."""
        ...

    def stream_chat(self, req: ChatRequest) -> AsyncIterator[StreamEvent]:
        """Typed events: text delta, reasoning delta, tool-call start / argument delta / end, usage, stop."""  # noqa: E501
        ...

    async def structured(self, req: ChatRequest, schema: JsonSchema) -> StructuredResponse:
        """Answer validated against `schema`; native mode or forced tool call; at most one repair turn."""  # noqa: E501
        ...

    async def embed(self, req: EmbedRequest) -> EmbedResponse:
        """A batch of texts to vectors; raises `llm.capability_missing` on a model that does not embed."""  # noqa: E501
        ...

    async def list_models(self) -> list[ModelInfo]:
        """Models the credential can reach, with the capabilities the provider reports."""
        ...
