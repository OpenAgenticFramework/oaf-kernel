# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""A tool result part records whether it is outside content (M04 *Amendments (2026-11-25)*,
OpenAgenticFramework#456).

The property under test is the safe default: a part whose verdict nobody recorded counts as
outside content. A reader that took "not recorded" for "trusted" would let a replayed conversation
switch the approval guard off, which is the failure this field exists to prevent without causing.
"""

import json

import pytest
from pydantic import BaseModel, ConfigDict, ValidationError

from oaf_kernel.providers import (
    Message,
    ToolCallPart,
    ToolResultPart,
    anthropic_messages,
    bedrock_converse,
    gemini,
    openai_chat,
)


def test_a_result_nobody_recorded_counts_as_outside_content() -> None:
    part = ToolResultPart(tool_call_id="c1", content="x")
    assert part.untrusted is None
    assert part.maybe_outside is True


def test_only_a_recorded_false_counts_as_inside() -> None:
    assert ToolResultPart(tool_call_id="c1", content="x", untrusted=True).maybe_outside is True
    assert ToolResultPart(tool_call_id="c1", content="x", untrusted=False).maybe_outside is False


@pytest.mark.parametrize("value", ["no", "false", 0, "0"])
def test_the_field_takes_only_a_boolean_or_nothing(value: object) -> None:
    # Strict: a lax bool would read the string "no" or the number 0 as a recorded ``False``,
    # which is the one value that trusts the result.
    with pytest.raises(ValidationError):
        ToolResultPart.model_validate(
            {"type": "tool_result", "tool_call_id": "c1", "content": "x", "untrusted": value}
        )
    with pytest.raises(ValidationError):
        Message.model_validate_json(
            json.dumps(
                {
                    "role": "tool",
                    "parts": [
                        {
                            "type": "tool_result",
                            "tool_call_id": "c",
                            "content": "x",
                            "untrusted": value,
                        }
                    ],
                }
            )
        )


@pytest.mark.parametrize("verdict", [True, False])
def test_a_recorded_verdict_survives_storage(verdict: bool) -> None:
    message = Message(
        role="tool", parts=[ToolResultPart(tool_call_id="c1", content="x", untrusted=verdict)]
    )
    stored = message.model_dump_json()
    assert json.loads(stored)["parts"][0]["untrusted"] is verdict
    back = Message.model_validate_json(stored)
    assert back == message
    part = back.parts[0]
    assert isinstance(part, ToolResultPart) and part.untrusted is verdict


class _OlderToolResultPart(BaseModel):
    """The part as a kernel before this field reads it: the same ``extra="forbid"``."""

    model_config = ConfigDict(frozen=True, extra="forbid")
    type: str
    tool_call_id: str
    content: str
    is_error: bool = False


@pytest.mark.parametrize("mode", ["python", "json"])
def test_an_unrecorded_part_serializes_without_the_key(mode: str) -> None:
    part = ToolResultPart(tool_call_id="c1", content="x")
    dumped = part.model_dump(mode=mode)
    assert "untrusted" not in dumped
    assert "untrusted" not in json.loads(part.model_dump_json())
    # A reader on an older kernel still reads it.
    _OlderToolResultPart.model_validate(dumped)


def _turns(verdict: bool | None) -> list[Message]:
    return [
        Message(role="user", parts=[]),
        Message(role="assistant", parts=[ToolCallPart(id="c1", name="t", arguments={})]),
        Message(
            role="tool", parts=[ToolResultPart(tool_call_id="c1", content="r", untrusted=verdict)]
        ),
    ]


@pytest.mark.parametrize("verdict", [True, False, None])
def test_no_adapter_sends_the_verdict_to_a_provider(verdict: bool | None) -> None:
    turns = _turns(verdict)
    encoded = [
        openai_chat.encode_messages(turns),
        anthropic_messages.encode_messages(turns),
        bedrock_converse.encode_messages(turns),
        gemini.encode_contents(turns),
    ]
    for wire in encoded:
        assert "untrusted" not in json.dumps(wire, default=str)
