# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""``adapter_for``: one protocol name to its adapter (ADR 0001 rule 3).

A provider kind is configuration, not code: ``PROTOCOL_BY_KIND`` maps the seven kinds of 6.4 onto
these four protocols, and ``adapter_for_kind`` is the path a caller holding a kind takes. Adding an
OpenAI-compatible provider adds a row there and nothing here.
"""

from collections.abc import Sequence
from typing import Any

from pydantic import SecretStr

from oaf_kernel.errors import ApiError
from oaf_kernel.providers._adapter import HttpLLMAdapter
from oaf_kernel.providers.anthropic_messages import AnthropicMessagesAdapter
from oaf_kernel.providers.bedrock_converse import BedrockConverseAdapter
from oaf_kernel.providers.gemini import GeminiAdapter
from oaf_kernel.providers.openai_chat import OpenAIChatAdapter
from oaf_kernel.providers.types import (
    PROTOCOL_BY_KIND,
    LLMProvider,
    ModelInfo,
    ProviderKind,
)

#: Keyed by ``str`` and not by ``ProviderProtocol``: ``adapter_for`` takes whatever a caller has,
#: and the lookup failing is how an unknown protocol is refused by name. Typing the key as the
#: literal union would make the miss a type error at the one call site whose job is to handle it.
ADAPTERS: dict[str, type[HttpLLMAdapter]] = {
    "openai_chat": OpenAIChatAdapter,
    "anthropic_messages": AnthropicMessagesAdapter,
    "bedrock_converse": BedrockConverseAdapter,
    "gemini": GeminiAdapter,
}


def adapter_for(
    protocol: str,
    base_url: str,
    credential: SecretStr,
    *,
    models: Sequence[ModelInfo] = (),
    **options: Any,
) -> LLMProvider:
    """The adapter for ``protocol``, pointed at ``base_url``.

    ``base_url`` is the provider's endpoint on the platform side and the run's broker route
    ``.../c/<connection>`` inside a box (ADR 0001 rule 8). It is required, not defaulted: an adapter
    that fell back to the vendor's public endpoint when the route was missing would send a box's
    call straight to the provider, with the credential, which is the one thing ADR 0019 forbids.

    ``options`` reaches the adapter; ``region`` is Bedrock's.
    """
    if not base_url:
        raise ApiError("provider.base_url_required", status=400, details={"field": "base_url"})
    adapter = ADAPTERS.get(protocol)
    if adapter is None:
        raise ApiError("provider.kind_unsupported", status=400, details={"protocol": protocol})
    built: LLMProvider = adapter(base_url, credential, models=models, **options)
    return built


def adapter_for_kind(
    kind: ProviderKind,
    base_url: str,
    credential: SecretStr,
    *,
    models: Sequence[ModelInfo] = (),
    **options: Any,
) -> LLMProvider:
    """The adapter for a provider *kind*, through the kind-to-protocol table of M04 section 1."""
    protocol = PROTOCOL_BY_KIND.get(kind)
    if protocol is None:
        raise ApiError("provider.kind_unsupported", status=400, details={"kind": kind})
    if protocol == "openai_chat":
        # The one adapter that acts on the kind: OpenAI itself has the Responses API.
        options.setdefault("provider_kind", kind)
    return adapter_for(protocol, base_url, credential, models=models, **options)
