# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""The LLM provider layer (M04 section 2a, ADR 0001): the interface, neutral types, the fake and
the four protocol adapters.

The adapters import their vendor SDKs lazily, inside ``__init__``, so importing this package needs
none of them: a service that only uses the fake, or only one protocol, installs only what it calls.
"""

from oaf_kernel.providers._adapter import (
    BACKOFF_BASE_S,
    JITTER_FRACTION,
    RETRY_BUDGET,
    RETRY_STATUS,
    RETRY_WAIT_CAP_S,
    HttpLLMAdapter,
    RetryBudget,
    TransientProviderError,
    forbid_credential_in_url,
    jitter,
    response_retry_after,
    retry_after_seconds,
    sleep_for,
    transient_for_status,
    wait_before_next_attempt,
)
from oaf_kernel.providers.fake import FakeLLMProvider, RecordedRequest, ScriptedError, ScriptItem
from oaf_kernel.providers.structured import (
    STRUCTURED_TOOL_NAME,
    check_schema,
    run_structured,
    schema_errors,
)
from oaf_kernel.providers.tool_schema import (
    TOP_LEVEL_UNSUPPORTED,
    flatten_tool_schema,
    tool_parameters,
)
from oaf_kernel.providers.types import (
    DEFAULT_MAX_RETRIES,
    PROTOCOL_BY_KIND,
    Capability,
    ChatRequest,
    ChatResponse,
    EmbedRequest,
    EmbedResponse,
    FilePart,
    ForceTool,
    ImagePart,
    JsonSchema,
    LLMProvider,
    Message,
    ModelCapabilities,
    ModelInfo,
    OpaquePart,
    Part,
    ProviderKind,
    ProviderProtocol,
    ReasoningDelta,
    StopEvent,
    StopReason,
    StreamEvent,
    StructuredResponse,
    TextDelta,
    TextPart,
    ToolCallArgumentDelta,
    ToolCallEnd,
    ToolCallPart,
    ToolCallStart,
    ToolChoice,
    ToolResultPart,
    ToolSpec,
    TraceNote,
    UsageEvent,
    replay_filter,
)

__all__ = [
    "ADAPTERS",
    "DEFAULT_MAX_RETRIES",
    "PROTOCOL_BY_KIND",
    "BACKOFF_BASE_S",
    "JITTER_FRACTION",
    "RETRY_BUDGET",
    "RETRY_STATUS",
    "RETRY_WAIT_CAP_S",
    "STRUCTURED_TOOL_NAME",
    "TOP_LEVEL_UNSUPPORTED",
    "AnthropicMessagesAdapter",
    "BedrockConverseAdapter",
    "Capability",
    "ChatRequest",
    "ChatResponse",
    "EmbedRequest",
    "EmbedResponse",
    "FakeLLMProvider",
    "FilePart",
    "GeminiAdapter",
    "HttpLLMAdapter",
    "ForceTool",
    "ImagePart",
    "JsonSchema",
    "LLMProvider",
    "Message",
    "ModelCapabilities",
    "ModelInfo",
    "OpaquePart",
    "OpenAIChatAdapter",
    "Part",
    "ProviderKind",
    "ProviderProtocol",
    "ReasoningDelta",
    "RecordedRequest",
    "ScriptItem",
    "ScriptedError",
    "StopEvent",
    "StopReason",
    "StreamEvent",
    "StructuredResponse",
    "TextDelta",
    "TextPart",
    "ToolCallArgumentDelta",
    "ToolCallEnd",
    "ToolCallPart",
    "ToolCallStart",
    "ToolChoice",
    "ToolResultPart",
    "ToolSpec",
    "TraceNote",
    "TransientProviderError",
    "UsageEvent",
    "adapter_for",
    "adapter_for_kind",
    "check_schema",
    "flatten_tool_schema",
    "forbid_credential_in_url",
    "replay_filter",
    "run_structured",
    "schema_errors",
    "tool_parameters",
    "RetryBudget",
    "jitter",
    "response_retry_after",
    "retry_after_seconds",
    "sleep_for",
    "transient_for_status",
    "wait_before_next_attempt",
]


#: Names that live in a module importing a vendor SDK. Resolved on first use (PEP 562) so that
#: ``import oaf_kernel.providers`` needs no SDK at all: a service using only the fake, or only one
#: protocol, installs only what it calls.
_LAZY: dict[str, str] = {
    "ADAPTERS": "registry",
    "AnthropicMessagesAdapter": "anthropic_messages",
    "BedrockConverseAdapter": "bedrock_converse",
    "GeminiAdapter": "gemini",
    "OpenAIChatAdapter": "openai_chat",
    "adapter_for": "registry",
    "adapter_for_kind": "registry",
}


def __getattr__(name: str) -> object:
    if (module := _LAZY.get(name)) is None:
        raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
    import importlib

    return getattr(importlib.import_module(f"{__name__}.{module}"), name)


def __dir__() -> list[str]:
    return sorted(set(__all__) | set(_LAZY))
