# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""``oaf_kernel.definitions`` (P3-0a; rules.md Gap 10, P3S-20) and M09's conversion helpers."""

import pytest
from pydantic import TypeAdapter, ValidationError

from oaf_kernel.contracts import m05_tools, m06_agents, m09_orchestrator
from oaf_kernel.contracts.m09_orchestrator import DefinitionRef, to_definition_ref
from oaf_kernel.definitions import DefinitionVersionRef, PinnedRef, ToolPin

AGENT = "agt_0190f6a1b2c3d4e5f60718293a4b5c6d"


def test_definition_version_ref_round_trips_and_refuses_version_zero():
    ref = DefinitionVersionRef(kind="agent", id=AGENT, version=3)
    assert DefinitionVersionRef.model_validate_json(ref.model_dump_json()) == ref
    assert ref.model_dump() == {"kind": "agent", "id": AGENT, "version": 3}
    for bad in (0, -1):
        with pytest.raises(ValidationError):
            DefinitionVersionRef(kind="agent", id=AGENT, version=bad)


def test_definition_version_ref_is_frozen_and_hashes_by_value():
    a = DefinitionVersionRef(kind="workflow", id="wf_1", version=1)
    assert {a, DefinitionVersionRef(kind="workflow", id="wf_1", version=1)} == {a}
    with pytest.raises(ValidationError):
        a.version = 2  # type: ignore[misc]


@pytest.mark.parametrize(
    "fields",
    [
        {"kind": "assistant", "id": AGENT, "version": 1},  # no published versions to pin
        {"kind": "agent", "id": "", "version": 1},
        {"kind": "agent", "id": AGENT, "version": "1"},  # strict: a string is not a version
        {"kind": "agent", "id": AGENT, "version": 1, "extra": True},
    ],
)
def test_definition_version_ref_refuses_malformed(fields):
    with pytest.raises(ValidationError):
        DefinitionVersionRef.model_validate(fields)


def test_tool_pin_shape_matches_m05_pinned_tool():
    # One class under three names: no second answer to "what a pin is".
    assert m05_tools.PinnedTool is ToolPin
    assert m09_orchestrator.ToolPin is ToolPin
    assert m06_agents.ToolPin is ToolPin
    assert set(ToolPin.model_fields) == {
        "package",
        "package_version",
        "tool_id",
        "schema_version",
        "identity_digest",
    }


def test_pinned_ref_parses_either_kind_of_pin():
    adapter: TypeAdapter[PinnedRef] = TypeAdapter(PinnedRef)
    tool = ToolPin(
        package=None, package_version=None, tool_id="http", schema_version=1, identity_digest=None
    )
    ref = DefinitionVersionRef(kind="agent", id=AGENT, version=2)
    assert adapter.validate_python(tool.model_dump()) == tool
    assert adapter.validate_python(ref.model_dump()) == ref
    assert isinstance(adapter.validate_python(ref.model_dump()), DefinitionVersionRef)
    assert isinstance(adapter.validate_python(tool.model_dump()), ToolPin)


def test_to_definition_ref_and_back():
    ref = DefinitionVersionRef(kind="agent", id=AGENT, version=4)
    run_ref = to_definition_ref(ref)
    assert run_ref == DefinitionRef(kind="agent", id=AGENT, version=4)
    assert run_ref.to_version_ref() == ref
    assert to_definition_ref(ref, node_id="n1").node_id == "n1"


@pytest.mark.parametrize(
    "run_ref",
    [
        DefinitionRef(kind="agent", id=AGENT, version=None, test_snapshot_id="snap_1"),
        DefinitionRef(kind="agent", id=AGENT, version=2, test_snapshot_id="snap_1"),
        DefinitionRef(kind="diagnostic", id="diag", version=1),
        DefinitionRef(kind="quick_agent", id=AGENT, version=1),
    ],
)
def test_to_version_ref_refuses_what_is_not_a_published_version(run_ref):
    with pytest.raises(ValueError):
        run_ref.to_version_ref()
