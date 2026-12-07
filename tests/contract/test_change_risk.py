# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""M09's one change classification and the M06 / M08 ``classify_change`` that apply it
(amended 2026-11-27, OpenAgenticFramework#597).

The orchestrator's gate tests (M09 section 7, *Changing a target that has been published*) hold the
gate; these hold the kernel's part: the allowlist, the limit rule, the shape the gate stores, and
that both fakes answer from ``CHANGE_RISK`` itself rather than a copy.
"""

from datetime import UTC, datetime
from decimal import Decimal
from typing import Any

import pytest

from oaf_kernel.contracts import m09_orchestrator as m09
from oaf_kernel.contracts.m06_agents import ChangeClass, ChangedElement
from oaf_kernel.contracts.m09_orchestrator import (
    CHANGE_RISK,
    CHANGE_RISK_UNCLASSIFIED_TOOLS,
    ChangeRisk,
    LedgerEntry,
    ToolPin,
    classify_elements,
)
from oaf_kernel.errors import ApiError

from .test_m06_fake import FakeAgentsHarness

# --- the list ------------------------------------------------------------------------------


def test_the_agent_allowlist_is_the_owner_decision() -> None:
    assert CHANGE_RISK["agents.update_draft"] == {
        "name",
        "specialisation",
        "role",
        "purpose",
        "avatar_file_id",
        "prompt",
        "background_knowledge",
        "guidelines",
        "examples",
        "output_schema",
        "memory",
        "reasoning_strategy",
        "creativity",
        "max_tokens",
        "summary_only",
        "max_steps",
        "max_run_time_s",
        "max_spend",
    }
    for tool in (
        "agents.add_tool",
        "agents.remove_tool",
        "workflows.add_node",
        "workflows.remove_node",
        "workflows.connect_nodes",
        "workflows.disconnect",
        "workflows.set_mapping",
    ):
        assert CHANGE_RISK[tool] == frozenset(), tool
    assert not set(CHANGE_RISK) & CHANGE_RISK_UNCLASSIFIED_TOOLS
    assert len(CHANGE_RISK_UNCLASSIFIED_TOOLS) == 10


@pytest.mark.parametrize(
    "element",
    ["tools", "allowed_hosts", "model", "fallback", "child_agents", "runner_labels", "long_lived"],
)
def test_what_widens_reach_asks(element: str) -> None:
    (got,) = classify_elements("agents.update_draft", {element: (None, ["x"])})
    assert got.risky and got.element == element and got.value == ["x"]


def test_an_unknown_element_or_a_tool_without_a_row_asks() -> None:
    assert classify_elements("agents.update_draft", {"brand_new": (1, 2)})[0].risky
    assert classify_elements("agents.future_tool", {"prompt": ("a", "b")})[0].risky
    assert classify_elements(None, {"name": ("a", "b")})[0].risky


@pytest.mark.parametrize(
    ("before", "after", "risky"),
    [
        (50, 10, False),  # lowered
        (None, 10, False),  # a limit where there was none
        (10, 50, True),  # raised
        (10, None, True),  # removed: no limit is above every number
        (Decimal("5"), Decimal("4.5"), False),
        ("9", "10", True),  # decimal strings, as a draft read as JSON carries them
        ("10", 9, False),
        (5, "not a number", True),
    ],
)
def test_a_limit_asks_only_when_raised(before: object, after: object, risky: bool) -> None:
    for limit in ("max_steps", "max_run_time_s", "max_spend"):
        (got,) = classify_elements("agents.update_draft", {limit: (before, after)})
        assert got.risky is risky, (limit, before, after)


def test_every_element_is_named_with_its_new_value_sorted() -> None:
    got = classify_elements(
        "agents.update_draft", {"prompt": ("a", "b"), "allowed_hosts": ([], ["x.example"])}
    )
    assert got == [
        ChangedElement(element="allowed_hosts", value=["x.example"], risky=True),
        ChangedElement(element="prompt", value="b", risky=False),
    ]


# --- the shapes ----------------------------------------------------------------------------


def test_a_card_is_derived_never_chosen() -> None:
    risky = [ChangedElement(element="model", value="m", risky=True)]
    assert ChangeClass(elements=risky, card=True, ever_published=True, revision=3).card
    assert not ChangeClass(elements=risky, card=False, ever_published=False, revision=3).card
    with pytest.raises(ValueError):
        ChangeClass(elements=risky, card=False, ever_published=True, revision=3)
    with pytest.raises(ValueError):
        ChangeClass(elements=[], card=True, ever_published=True, revision=3)
    with pytest.raises(ValueError):
        ChangeClass(elements=risky * 2, card=True, ever_published=True, revision=3)


def test_only_a_person_or_the_setting_authorises_a_stored_change() -> None:
    changes = [ChangedElement(element="model", value="m", risky=True)]
    assert not ChangeRisk(revision=2, changes=changes).authorises()
    for kind in ("session", "api_key", "approval_link"):
        assert ChangeRisk(revision=2, changes=changes, approved_by_kind=kind).authorises()
    for kind in ("delegation", "deadline", "setting"):
        assert not ChangeRisk(revision=2, changes=changes, approved_by_kind=kind).authorises()
    assert ChangeRisk(revision=2, changes=changes, waived_by="setting").authorises()
    with pytest.raises(ValueError):
        ChangeRisk(revision=2, changes=changes, waived_by="setting", approved_by_kind="session")
    with pytest.raises(ValueError):
        ChangeRisk(revision=2, changes=[])


def test_a_ledger_entry_carries_its_change_risk_and_defaults_to_none() -> None:
    now = datetime(2026, 11, 27, tzinfo=UTC)
    base = {
        "key": "k",
        "run_id": "run_x",
        "step_id": "s",
        "item_index": 0,
        "tool": ToolPin(
            package=None, package_version=None, tool_id="t", schema_version=1, identity_digest=None
        ),
        "state": "intended",
        "fencing": 1,
        "created_at": now,
        "updated_at": now,
    }
    assert LedgerEntry(**base).change_risk is None
    stored = ChangeRisk(
        revision=4,
        changes=[ChangedElement(element="model", value="m", risky=True)],
        target="agt_0000000000000000000000000a",
    )
    entry = LedgerEntry(**base, change_risk=stored)
    assert LedgerEntry.model_validate_json(entry.model_dump_json()).change_risk == stored
    assert ChangeRisk(revision=4, changes=stored.changes).target is None


# --- the fakes apply it --------------------------------------------------------------------


async def _published_agent(harness: FakeAgentsHarness) -> str:
    agent = await harness.create("A", prompt="one")
    assert (await harness.publish(agent)).error_code is None
    return agent


async def test_m06_classify_change_asks_only_for_what_widens_reach() -> None:
    harness = FakeAgentsHarness()
    agent = await _published_agent(harness)
    run = await harness.as_assistant("usr_default").caller()
    agents = harness.agents
    calm = await agents.classify_change(
        run,
        agent,
        "updateAgentDraft",
        {"prompt": "two", "guidelines": "g", "limits": {"max_steps": 5}},
    )
    assert calm.ever_published and not calm.card
    assert [e.element for e in calm.elements] == ["guidelines", "max_steps", "prompt"]
    assert calm.revision == await harness.revision(agent)
    risky = await agents.classify_change(
        run, agent, "updateAgentDraft", {"allowed_hosts": ["api.example.com"], "prompt": "two"}
    )
    assert risky.card and [e.element for e in risky.elements if e.risky] == ["allowed_hosts"]
    # An unchanged value is not a change.
    assert (await agents.classify_change(run, agent, "updateAgentDraft", {"prompt": "one"})) == (
        ChangeClass(elements=[], card=False, ever_published=True, revision=calm.revision)
    )


async def test_m06_classify_change_never_asks_for_a_target_never_published() -> None:
    harness = FakeAgentsHarness()
    agent = await harness.create("A")
    run = await harness.as_assistant("usr_default").caller()
    got = await harness.agents.classify_change(
        run, agent, "updateAgentDraft", {"allowed_hosts": ["api.example.com"]}
    )
    assert not got.ever_published and not got.card and got.elements[0].risky


async def test_m06_classify_change_is_the_assistants_run_only() -> None:
    harness = FakeAgentsHarness()
    agent = await _published_agent(harness)
    with pytest.raises(ApiError) as refused:
        await harness.agents.classify_change(
            await harness.caller(), agent, "updateAgentDraft", {"prompt": "x"}
        )
    assert refused.value.code == "auth.credential_kind_not_accepted"
    stranger = await harness.as_assistant("usr_nobody").caller()
    with pytest.raises(ApiError) as hidden:
        await harness.agents.classify_change(stranger, agent, "updateAgentDraft", {"prompt": "x"})
    assert hidden.value.code == "agent.not_found"


async def test_change_risk_is_one_list(monkeypatch: pytest.MonkeyPatch) -> None:
    """Both fakes answer from ``CHANGE_RISK`` itself: changing the kernel constant changes their
    answers, so neither keeps a copy."""
    harness = FakeAgentsHarness()
    agent = await _published_agent(harness)
    run = await harness.as_assistant("usr_default").caller()
    body = {"prompt": "two"}
    assert not (await harness.agents.classify_change(run, agent, "updateAgentDraft", body)).card
    monkeypatch.setattr(
        m09, "CHANGE_RISK", {**CHANGE_RISK, "agents.update_draft": frozenset({"name"})}
    )
    assert (await harness.agents.classify_change(run, agent, "updateAgentDraft", body)).card


async def test_the_proposed_body_never_chooses_the_row() -> None:
    """Only the classified operation chooses the allowlist: a body naming the widest tool
    changes nothing, and a tool without a row asks for every call."""
    harness = FakeAgentsHarness()
    agent = await _published_agent(harness)
    run = await harness.as_assistant("usr_default").caller()
    smuggled = {"tool": "agents.update_draft", "changes": {"prompt": "two"}}
    got = await harness.agents.classify_change(run, agent, "agents.future_tool", smuggled)
    assert got.card and all(e.risky for e in got.elements)
    # A tool whose row is empty asks even when it sets no draft field by name.
    added = await harness.agents.classify_change(run, agent, "agents.add_tool", {"agent_id": agent})
    assert added.card and [e.element for e in added.elements] == ["agents.add_tool"]
    # The tool's own input: ``agents.update_draft`` carries its write under ``changes``.
    calm = await harness.agents.classify_change(
        run, agent, "agents.update_draft", {"agent_id": agent, "changes": {"prompt": "two"}}
    )
    assert not calm.card and [e.element for e in calm.elements] == ["prompt"]


def test_a_field_the_draft_does_not_carry_is_a_change_even_to_null() -> None:
    from oaf_kernel.contracts.m09_orchestrator import classify_call

    (got,) = classify_call("updateAgentDraft", {"prompt": "a"}, {"fallback": None}, "agent_id")
    assert got.element == "fallback" and got.risky
    assert classify_call("updateAgentDraft", {"prompt": "a"}, {"prompt": "a"}, "agent_id") == []


# --- the gate and the write boundary agree -------------------------------------------------

_AGENT: dict[str, Any] = {
    "name": "A",
    "prompt": "one",
    "limits": {"max_steps": 10, "max_run_time_s": 60, "max_spend": "1.00"},
    "tools": [
        {
            "tool_id": "tl_a",
            "schema_version": 1,
            "approval_off": True,
            "safe_after_untrusted": False,
        }
    ],
}
_WORKFLOW: dict[str, Any] = {
    "name": "W",
    "description": None,
    "graph": {
        "nodes": [
            {"id": "n1", "kind": "trigger", "settings": {}, "position": {"x": 0, "y": 0}},
            {"id": "n2", "kind": "agent", "settings": {"fields": {"fields": {"a": "1"}}}},
        ],
        "edges": [{"from_node": "n1", "from_port": "main", "to_node": "n2", "to_port": "main"}],
    },
}
_N1, _N2 = _WORKFLOW["graph"]["nodes"]
_EDGE = _WORKFLOW["graph"]["edges"][0]

#: Per classified tool: the draft, the tool's input, and -- written out by hand, not computed --
#: the body the box's tool sends to the draft write for it.
_CALLS: dict[str, tuple[dict[str, Any], dict[str, Any], dict[str, Any]]] = {
    "agents.update_draft": (
        _AGENT,
        {
            "agent_id": "agt_1",
            "changes": {"prompt": "two", "name": "A", "allowed_hosts": ["x.example"]},
        },
        {"prompt": "two", "allowed_hosts": ["x.example"]},
    ),
    "agents.add_tool": (
        _AGENT,
        {"agent_id": "agt_1", "tool_id": "tl_b", "schema_version": 2},
        {"tools": [*_AGENT["tools"], {"tool_id": "tl_b", "schema_version": 2}]},
    ),
    "agents.remove_tool": (_AGENT, {"agent_id": "agt_1", "tool_id": "tl_a"}, {"tools": []}),
    "workflows.add_node": (
        _WORKFLOW,
        {"workflow_id": "wf_1", "node_id": "n3", "kind": "code"},
        {
            "graph": {
                "nodes": [
                    _N1,
                    _N2,
                    {"id": "n3", "kind": "code", "settings": {}, "position": {"x": 0, "y": 240}},
                ],
                "edges": [_EDGE],
            }
        },
    ),
    "workflows.remove_node": (
        _WORKFLOW,
        {"workflow_id": "wf_1", "node_id": "n2"},
        {"graph": {"nodes": [_N1], "edges": []}},
    ),
    "workflows.connect_nodes": (
        _WORKFLOW,
        {"workflow_id": "wf_1", "from_node": "n2", "to_node": "n1", "mapping": {"x": "y"}},
        {
            "graph": {
                "nodes": [_N1, _N2],
                "edges": [
                    _EDGE,
                    {
                        "from_node": "n2",
                        "from_port": "main",
                        "to_node": "n1",
                        "to_port": "main",
                        "mapping": {"fields": {"x": "y"}},
                    },
                ],
            }
        },
    ),
    "workflows.disconnect": (
        _WORKFLOW,
        {"workflow_id": "wf_1", "from_node": "n1", "to_node": "n2"},
        {"graph": {"nodes": [_N1, _N2], "edges": []}},
    ),
    "workflows.set_mapping": (
        _WORKFLOW,
        {"workflow_id": "wf_1", "node_id": "n2", "value": {"a": "2"}},
        {
            "graph": {
                "nodes": [_N1, {**_N2, "settings": {"fields": {"fields": {"a": "2"}}}}],
                "edges": [_EDGE],
            }
        },
    ),
}


def test_every_classified_tool_has_a_write_and_a_case() -> None:
    assert set(CHANGE_RISK) == set(m09.CHANGE_RISK_TOOL_WRITES) == set(_CALLS)
    assert set(m09.CHANGE_RISK_TOOL_WRITES.values()) == set(m09.CHANGE_RISK_WRITES)


@pytest.mark.parametrize("tool", sorted(_CALLS))
def test_the_gate_and_the_write_boundary_agree(tool: str) -> None:
    """The gate classifies the tool's input; the write boundary classifies the body the tool
    sends. They must name the same elements with the same values and the same risk, or the write
    boundary refuses every approved change (and a card describes something other than the
    write)."""
    current, tool_input, sent = _CALLS[tool]
    key = "agent_id" if tool.startswith("agents.") else "workflow_id"
    write = m09.CHANGE_RISK_TOOL_WRITES[tool]
    assert m09.draft_write(tool, current, tool_input) == sent
    at_gate = m09.classify_call(tool, current, tool_input, key)
    at_write = m09.classify_call(write, current, sent, key)
    assert at_gate, tool
    assert at_gate == at_write, tool


def test_a_call_that_writes_nothing_changes_nothing() -> None:
    already = {"agent_id": "agt_1", "tool_id": "tl_a", "schema_version": 1}
    assert m09.draft_write("agents.add_tool", _AGENT, already) is None
    assert m09.classify_call("agents.add_tool", _AGENT, already, "agent_id") == []
    gone = {"workflow_id": "wf_1", "node_id": "nope"}
    assert m09.classify_call("workflows.remove_node", _WORKFLOW, gone, "workflow_id") == []


def test_an_input_the_tool_refuses_asks() -> None:
    clash = {"workflow_id": "wf_1", "node_id": "n1", "kind": "code"}
    (got,) = m09.classify_call("workflows.add_node", _WORKFLOW, clash, "workflow_id")
    assert got.element == "workflows.add_node" and got.risky


def test_a_null_for_a_field_the_draft_lacks_asks_at_the_gate_as_at_the_write() -> None:
    proposed = {"agent_id": "agt_1", "changes": {"fallback": None}}
    assert m09.draft_write("agents.update_draft", _AGENT, proposed) == {"fallback": None}
    at_gate = m09.classify_call("agents.update_draft", _AGENT, proposed, "agent_id")
    at_write = m09.classify_call("updateAgentDraft", _AGENT, {"fallback": None}, "agent_id")
    assert at_gate == at_write
    assert [(e.element, e.risky) for e in at_gate] == [("fallback", True)]
