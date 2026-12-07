# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""A refused quick agent names the step, the setting and the rule (OpenAgenticFramework#769).

Each case plants one kind of invalid quick-agent setting and asserts the whole refusal as a caller
receives it. The bench run behind the issue was refused at publish with only the node and the
engine's code, and the assistant could not tell which setting to change.
"""

from typing import Any

import pytest
from pydantic import ValidationError

from oaf_kernel.contracts.m07_engines import EngineDescriptor
from oaf_kernel.contracts.m08_workflows import QuickAgent
from oaf_kernel.errors import ApiError
from oaf_kernel.workflows.quick_agent_refusal import (
    QUICK_AGENT_RULES,
    passes_through,
    quick_agent_engine_not_found,
    quick_agent_refusal,
    quick_agent_shape_refusal,
)

MINIMAL = EngineDescriptor(
    engine_id="minimal",
    version="0.4.0",
    image_digest="sha256:" + "a" * 64,
    supported_settings=frozenset({"git", "memory.conversation"}),
    supported_provider_protocols=frozenset({"openai_chat"}),
)
MODEL = {"provider_id": "prv_" + "1" * 32, "model_name": "m"}


def _shape(sent: Any) -> dict[str, Any]:
    with pytest.raises(ValidationError) as caught:
        QuickAgent.model_validate(sent)
    refusal = quick_agent_shape_refusal("classify", sent, caught.value)
    assert refusal.code == "workflow.quick_agent_invalid"
    return refusal.details


@pytest.mark.parametrize(
    ("sent", "setting", "reason"),
    [
        (None, "quick_agent", "required"),
        ({"prompt": "Classify."}, "quick_agent.model", "required"),
        ({"prompt": "", "model": MODEL}, "quick_agent.prompt", "invalid"),
        ({"prompt": "Classify.", "model": MODEL, "tools": []}, "quick_agent.tools", "not_allowed"),
        (
            {"prompt": "Classify.", "model": {"provider_id": "p"}},
            "quick_agent.model.model_name",
            "required",
        ),
    ],
)
def test_a_wrong_shape_names_its_setting(sent: Any, setting: str, reason: str) -> None:
    assert _shape(sent) == {
        "node_id": "classify",
        "cause": "request.validation",
        "setting": setting,
        "reason": reason,
    }


def test_engine_settings_the_engine_does_not_take_are_all_named_with_what_it_takes() -> None:
    refused = ApiError(
        "engine.setting_unsupported",
        details={"engine": "minimal", "settings": ["temperature", "max_tokens"]},
    )
    assert quick_agent_refusal("classify", refused, MINIMAL).details == {
        "node_id": "classify",
        "cause": "engine.setting_unsupported",
        "setting": "quick_agent.settings.max_tokens",
        "reason": "unsupported",
        "unsupported": ["max_tokens", "temperature"],
        "supported": ["git", "memory.conversation"],
    }


def test_a_setting_name_that_is_not_a_plain_name_is_never_repeated() -> None:
    refused = ApiError("engine.setting_unsupported", details={"settings": ["say: hello there"]})
    details = quick_agent_refusal("classify", refused, MINIMAL).details
    assert (details["setting"], details["unsupported"]) == ("quick_agent.settings", [])


@pytest.mark.parametrize(
    ("code", "setting", "reason"),
    [
        ("model.not_found", "quick_agent.model", "not_found"),
        ("provider.not_found", "quick_agent.model.provider_id", "not_found"),
        ("engine.provider_unsupported", "quick_agent.model.provider_id", "provider_unsupported"),
    ],
)
def test_m4_and_m7_refusals_name_the_model_setting(code: str, setting: str, reason: str) -> None:
    assert quick_agent_refusal("classify", ApiError(code), MINIMAL).details == {
        "node_id": "classify",
        "cause": code,
        "setting": setting,
        "reason": reason,
    }


def test_no_engine_to_check_on_is_its_own_rule() -> None:
    assert quick_agent_engine_not_found("classify").details == {
        "node_id": "classify",
        "cause": "engine.not_found",
        "setting": "quick_agent",
        "reason": "engine_not_found",
    }


def test_the_rules_are_the_seven_a_reader_translates() -> None:
    """The UI and the assistant's tool text say each rule in words; a new one must reach both."""
    assert QUICK_AGENT_RULES == (
        "required",
        "invalid",
        "not_allowed",
        "not_found",
        "unsupported",
        "provider_unsupported",
        "engine_not_found",
    )


def test_a_dotted_engine_setting_is_named() -> None:
    refused = ApiError("engine.setting_unsupported", details={"settings": ["memory.conversation"]})
    details = quick_agent_refusal("classify", refused, MINIMAL).details
    assert (details["setting"], details["unsupported"]) == (
        "quick_agent.settings.memory.conversation",
        ["memory.conversation"],
    )


@pytest.mark.parametrize(
    ("code", "through"),
    [
        ("platform.unavailable", True),
        ("auth.credential_kind_not_accepted", True),
        ("auth.unauthenticated", True),
        ("model.not_found", False),
        ("engine.setting_unsupported", False),
    ],
)
def test_an_answer_about_the_caller_is_not_the_nodes(code: str, through: bool) -> None:
    assert passes_through(ApiError(code)) is through
