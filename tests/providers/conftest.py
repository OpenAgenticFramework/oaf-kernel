# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""Fixtures for the adapter tests."""

from collections.abc import Iterator

import pytest

from oaf_kernel.providers.types import ChatRequest, Message, TextPart
from providers.harness import HARNESSES, AdapterHarness
from providers.replay import ReplayServer

PROTOCOLS = ("openai_chat", "anthropic_messages", "bedrock_converse", "gemini")


@pytest.fixture(params=PROTOCOLS)
def protocol(request: pytest.FixtureRequest) -> str:
    return str(request.param)


@pytest.fixture
def adapter_harness(protocol: str) -> Iterator[AdapterHarness]:
    harness = HARNESSES[protocol]()
    yield harness
    harness.close()


def minimal_request(model: str = "fixture-chat") -> ChatRequest:
    return ChatRequest(model=model, messages=[Message(role="user", parts=[TextPart(text="hello")])])


@pytest.fixture
def replay_factory() -> Iterator[list[ReplayServer]]:
    """Servers started directly by a test, closed when it ends."""
    started: list[ReplayServer] = []
    yield started
    for server in started:
        server.close()
