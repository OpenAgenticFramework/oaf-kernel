# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""``OperationReads`` (M01 section 2, R12 option A, amended 2026-11-19) and the four section 3
tables of secondary reads for an on-behalf-of run: M06, M08, M09 and M15."""

from typing import get_args

import pytest
from pydantic import ValidationError

from oaf_kernel.contracts import m06_agents, m08_workflows, m09_orchestrator, m15_assistant
from oaf_kernel.contracts.m01_identity import OperationReads, ReadBinding

ALL_ROWS = (
    *m06_agents.OPERATION_READS,
    *m08_workflows.OPERATION_READS,
    *m09_orchestrator.OPERATION_READS,
    *m15_assistant.OPERATION_READS,
)


@pytest.mark.parametrize("action", ["workflow.edit", "agent.publish", "read", ".read", "agent"])
def test_operation_reads_names_only_reads(action: str) -> None:
    with pytest.raises(ValidationError):
        OperationReads(
            operation_id="publishWorkflow",
            reads=frozenset({"agent.read", action}),
            bound_to="target_pins",
        )


def test_operation_reads_binding_is_one_of_the_four() -> None:
    assert set(get_args(ReadBinding)) == {
        "target_pins",
        "confirmed_target",
        "run_workflows",
        "catalogue",
    }
    with pytest.raises(ValidationError):
        OperationReads(
            operation_id="getWorkflow", reads=frozenset({"workflow.read"}), bound_to="any"
        )
    with pytest.raises(ValidationError):
        OperationReads(operation_id="getWorkflow", reads=frozenset({"workflow.read"}))


def test_section_3_tables_match_the_contract() -> None:
    def table(rows: tuple[OperationReads, ...]) -> dict[str, tuple[frozenset[str], str]]:
        return {row.operation_id: (row.reads, row.bound_to) for row in rows}

    agent = frozenset({"agent.read"})
    workflow = frozenset({"workflow.read"})
    both = frozenset({"workflow.read", "agent.read"})
    assert table(m06_agents.OPERATION_READS) == {
        "publishAgent": (agent, "target_pins"),
        "startAgentTestRun": (agent, "target_pins"),
    }
    assert table(m08_workflows.OPERATION_READS) == {
        "publishWorkflow": (both, "target_pins"),
        "startWorkflowTestRun": (both, "target_pins"),
    }
    assert table(m09_orchestrator.OPERATION_READS) == {
        "createPendingAction": (both, "confirmed_target"),
    }
    assert table(m15_assistant.OPERATION_READS) == {
        "getWorkflow": (workflow, "run_workflows"),
        "listNodeKinds": (workflow, "catalogue"),
        # OpenAgenticFramework#743: the recipe catalogue, bound as the node kinds are.
        "listRecipes": (workflow, "catalogue"),
        # glue#367: the assistant's expression tools.
        "previewExpression": (workflow, "run_workflows"),
        "checkExpression": (workflow, "run_workflows"),
    }


def test_only_a_source_free_check_expression_reads_with_no_target() -> None:
    """M01 ``OperationReads.bound_to`` (glue#367 round 1): the targetless exception under
    ``run_workflows`` is ``checkExpression`` alone, and it is a row bound to ``run_workflows``."""
    from oaf_kernel.contracts.m01_identity import RUN_WORKFLOWS_TARGETLESS_OPERATIONS

    assert RUN_WORKFLOWS_TARGETLESS_OPERATIONS == frozenset({"checkExpression"})
    rows = {row.operation_id: row for row in m15_assistant.OPERATION_READS}
    for operation in RUN_WORKFLOWS_TARGETLESS_OPERATIONS:
        assert rows[operation].bound_to == "run_workflows"


def test_every_row_names_a_served_operation_the_assistant_may_call() -> None:
    """Each row is keyed by the public operationId the gateway binds as ``CURRENT_OPERATION``
    for the assistant's request -- the served operation, never an internal callee such as
    ``approval_view`` or ``create_pending_action`` -- and the assistant's run is allowed it."""
    for row in ALL_ROWS:
        assert row.operation_id in m15_assistant.ASSISTANT_ALLOWED_OPERATIONS, row.operation_id


def test_every_named_read_is_a_declared_pinned_child_read() -> None:
    """Each named read is an action its module declares, with the ``pinned_child`` run scope
    that the named read sets aside."""
    declared = {spec.name: spec for spec in (*m06_agents.ACTIONS, *m08_workflows.ACTIONS)}
    for row in ALL_ROWS:
        for action in row.reads:
            spec = declared[action]
            assert spec.reads_only and spec.run_scope == "pinned_child", action


def test_a_confirmation_read_decides_on_the_calls_own_operation_and_binding() -> None:
    """``serving_confirmed_read`` (oaf-kernel#228) is what a receiving module enters around the
    read, and the **call** decides both values: a request that names neither leaves no operation
    and no binding in scope, even inside a context where something else had set one. Otherwise an
    ambient operation the handler cannot see would admit a read its caller never asked for."""
    from oaf_kernel.contracts.m01_identity import (
        CURRENT_BOUND_TARGETS,
        CURRENT_OPERATION,
        Target,
        TargetRef,
        serving_bound_targets,
        serving_confirmed_read,
        serving_operation,
    )

    workflow = TargetRef(kind="workflow", id="wfl_" + "0" * 32)
    with serving_confirmed_read("createPendingAction", workflow):
        assert CURRENT_OPERATION.get() == "createPendingAction"
        bound = CURRENT_BOUND_TARGETS.get()
        assert bound is not None
        assert (bound.bound_to, bound.target_ids) == ("confirmed_target", frozenset({workflow.id}))
    assert CURRENT_OPERATION.get() is None and CURRENT_BOUND_TARGETS.get() is None

    # Inside another operation's own scope: the call's values hold while the read is served, and
    # the outer ones are back afterwards.
    other = Target(ref=TargetRef(kind="agent", id="agt_" + "1" * 32))
    with serving_operation("publishWorkflow"), serving_bound_targets("target_pins", [other.ref.id]):
        with serving_confirmed_read(None, None):
            assert CURRENT_OPERATION.get() is None
            assert CURRENT_BOUND_TARGETS.get() is None
        assert CURRENT_OPERATION.get() == "publishWorkflow"
        outer = CURRENT_BOUND_TARGETS.get()
        assert outer is not None and outer.bound_to == "target_pins"
