# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""One live smoke test per provider, against the real endpoint with a real key (ADR 0001 rule 10).

**Off by default.** ``pyproject.toml`` sets ``addopts = "-m 'not live'"``, so a plain ``pytest`` run
never reaches a provider and never spends a tenant's budget. Run them deliberately:

```
OAF_LIVE_OPENAI_KEY=…  uv run pytest -m live tests/providers/test_live.py -v
```

Each test skips unless **its own** key is set, so one provider's keys are enough to smoke that one.
The skip is by design and is not the ``real_only`` mechanism: these need a credential and the
internet, which no amount of harness wiring supplies.

**What a live test is for, and what it is not.** The recorded tests
(``test_recorded.py``) pin how a response is read; the contract suite pins behaviour. A live test
answers the one question neither can: whether the request this adapter composes is one the provider
actually accepts today. So it asserts little — that a real answer came back and decoded — and it
asserts it against a real endpoint. A field renamed upstream shows up here first.

Each sends the smallest call that still exercises the path: one short prompt, a low token cap, no
tools. ``max_tokens`` is small on purpose — this is a smoke test, not a benchmark, and it runs on
somebody's account.
"""

import os

import pytest
from pydantic import SecretStr

from oaf_kernel.providers.registry import adapter_for
from oaf_kernel.providers.types import (
    ChatRequest,
    Message,
    ModelCapabilities,
    ModelInfo,
    TextPart,
)

pytestmark = pytest.mark.live

#: Each provider's public endpoint and the environment variable holding its credential. The base
#: URL is explicit because ``adapter_for`` requires one: an adapter never falls back to a vendor
#: default, so a box's call cannot escape its broker route (ADR 0019).
LIVE = {
    "openai_chat": ("OAF_LIVE_OPENAI_KEY", "https://api.openai.com/v1", "OAF_LIVE_OPENAI_MODEL"),
    "anthropic_messages": (
        "OAF_LIVE_ANTHROPIC_KEY",
        "https://api.anthropic.com",
        "OAF_LIVE_ANTHROPIC_MODEL",
    ),
    "gemini": (
        "OAF_LIVE_GEMINI_KEY",
        "https://generativelanguage.googleapis.com",
        "OAF_LIVE_GEMINI_MODEL",
    ),
    "bedrock_converse": (
        "OAF_LIVE_BEDROCK_KEY",
        "https://bedrock-runtime.us-east-1.amazonaws.com",
        "OAF_LIVE_BEDROCK_MODEL",
    ),
}


def _adapter(protocol: str) -> tuple[object, str]:
    key_var, base_url, model_var = LIVE[protocol]
    key = os.environ.get(key_var)
    model = os.environ.get(model_var)
    if not key or not model:
        pytest.skip(f"{key_var} and {model_var} are not set")
    models = (ModelInfo(model_name=model, capabilities=ModelCapabilities(tools=True)),)
    return adapter_for(protocol, base_url, SecretStr(key), models=models), model


def _prompt(model: str) -> ChatRequest:
    return ChatRequest(
        model=model,
        messages=[Message(role="user", parts=[TextPart(text="Reply with the single word: ready")])],
        max_tokens=16,
    )


@pytest.mark.parametrize("protocol", sorted(LIVE))
async def test_a_real_provider_answers_and_the_answer_decodes(protocol: str) -> None:
    adapter, model = _adapter(protocol)
    response = await adapter.chat(_prompt(model))  # type: ignore[attr-defined]
    assert response.stop_reason in ("end", "max_tokens")
    assert any(isinstance(p, TextPart) and p.text.strip() for p in response.message.parts)
    # Usage as reported. Not asserted non-null: a provider that reports none must come back None
    # rather than a zero (ADR 0001 rule 7), and that is the behaviour under test.
    assert response.input_tokens is None or response.input_tokens > 0
    if protocol == "bedrock_converse":
        # This protocol names no model; every other one must name the model that served the call.
        assert response.answered_model is None
    else:
        assert response.answered_model


@pytest.mark.parametrize("protocol", sorted(LIVE))
async def test_a_real_stream_ends_with_usage_then_stop(protocol: str) -> None:
    """The ordering every adapter normalises to, against a real stream.

    Each protocol delivers usage at a different point — a trailing choice-less chunk, a
    ``message_delta``, a ``metadata`` event, or repeated on every chunk — and this is the only test
    that sees the real thing do it.
    """
    adapter, model = _adapter(protocol)
    events = [e async for e in adapter.stream_chat(_prompt(model))]  # type: ignore[attr-defined]
    assert events, "the stream produced nothing"
    assert [e.type for e in events[-2:]] == ["usage", "stop"]
    assert sum(1 for e in events if e.type == "usage") == 1
