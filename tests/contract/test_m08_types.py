# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""M08's section 2 types, the section 3 actions and the internal listener's declaration.

The expected tables are typed from the glue repository's ``M08-workflows.md`` section 2 *Callers,
credential kinds and refusals* and section 3 *Actions declared for M1* (P4S-6), not read back
from the declaration.
"""

import json

import pytest
from pydantic import ValidationError

from oaf_kernel.contracts.m08_workflows import (
    ACTIONS,
    ERROR_CODES,
    FrozenWorkflow,
    Mapping,
    Node,
    NodeKindRef,
    Position,
    RetryPolicy,
    WorkflowSettings,
    WorkflowsInternalV1,
)
from oaf_kernel.errors import assert_known_code
from oaf_kernel.internal.contract import contract_id, declared_operations

#: Section 2's table for the operations another service calls (callers as bare service names,
#: ADR 0020 point 3; ``oaf-api`` calls in process), each row's errors then ``auth.forbidden``.
LISTENER = {
    # oaf-kernel#218: ``job`` is the trigger firing's credential a triggered start runs under,
    # admitted for the one version that firing's trigger pins. Gap: the glue repository's section 2
    # table needs the same addition.
    "get_frozen": (
        {"orchestrator"},
        {"run", "job", "session", "api_key", "delegation"},
        ("workflow.version_not_found", "auth.forbidden"),
    ),
    "get_test_snapshot": (
        {"orchestrator"},
        {"run", "session", "api_key"},
        ("workflow.snapshot_not_found", "auth.forbidden"),
    ),
    "approval_view": (
        {"orchestrator"},
        {"run", "session", "api_key"},
        ("workflow.not_found", "pending_action.changed_since_approval", "auth.forbidden"),
    ),
    "current_published": (
        {"orchestrator", "triggers"},
        {"run", "job", "session", "api_key", "delegation"},
        ("workflow.not_found", "workflow.not_published", "auth.forbidden"),
    ),
    "trigger_nodes": (
        {"orchestrator", "triggers"},
        {"run", "job", "session", "api_key", "delegation"},
        ("workflow.version_not_found", "auth.forbidden"),
    ),
    # OpenAgenticFramework#597: M9's gate, under the assistant's own run only.
    "classify_change": ({"orchestrator"}, {"run"}, ("workflow.not_found",)),
}


def test_the_listener_declares_section_2s_callers_kinds_and_refusals() -> None:
    assert (contract_id(WorkflowsInternalV1).module, contract_id(WorkflowsInternalV1).major) == (
        "m08",
        1,
    )
    ops = {op.name: op for op in declared_operations(WorkflowsInternalV1)}
    assert set(ops) == set(LISTENER)
    for name, (callers, kinds, errors) in LISTENER.items():
        spec = ops[name].spec
        assert spec.callers == frozenset(callers), name
        assert spec.kinds == frozenset(kinds), name
        assert spec.errors == errors, name
        assert spec.mutating is False and spec.returns_secret is False, name
        for model in (ops[name].request_model, ops[name].response_model):
            assert "tenant_id" not in model.model_fields, name


def test_actions_are_p4s_6() -> None:
    rows = {a.name: (a.min_role, a.shareable, a.reads_only, a.run_scope, a.job_ok) for a in ACTIONS}
    assert rows == {
        "workflow.read": ("viewer", True, True, "pinned_child", True),
        "workflow.edit": ("builder", True, False, "none", False),
        "workflow.publish": ("builder", True, False, "none", False),
        "workflow.delete": ("builder", True, False, "none", False),
        "workflow.lock_takeover": ("admin", False, False, "none", False),
        # glue#372, P4S-40: checked only by M9's start_run under a job bound to an alert rule.
        "workflow.run": ("admin", False, False, "none", True),
    }


def test_every_code_is_in_both_catalogues() -> None:
    for code in ERROR_CODES:
        assert_known_code(code)


def _node(**update: object) -> Node:
    base = {
        "id": "keep",
        "kind": {"slug": "data.filter", "version": 1},
        "settings": {"keep": "item.keep"},
        "position": {"x": 0, "y": 0},
        "mode": "per_item",
    }
    return Node.model_validate({**base, **update})


@pytest.mark.parametrize(
    "bad",
    [
        {"id": "Upper"},
        {"id": "1starts_with_digit"},
        {"id": "x" * 65},
        {"kind": {"slug": "nodot", "version": 1}},
        {"kind": {"slug": "data.filter", "version": 0}},
        {"mode": "sometimes"},
        {"extra": True},
    ],
)
def test_node_refuses_what_section_2_forbids(bad: dict[str, object]) -> None:
    with pytest.raises(ValidationError):
        _node(**bad)


def test_retry_mapping_and_settings_bounds() -> None:
    assert RetryPolicy().count == 0  # P4S-4: retries are opt-in
    with pytest.raises(ValidationError):
        RetryPolicy(count=11)
    with pytest.raises(ValidationError):
        RetryPolicy(delay_s=60, max_delay_s=30)
    with pytest.raises(ValidationError):
        Mapping(fields={"bad-key": "x"})
    with pytest.raises(ValidationError):
        Mapping(fields={f"k{i}": "x" for i in range(201)})
    with pytest.raises(ValidationError):
        WorkflowSettings(vars={"big": "x" * (64 * 1024)})
    with pytest.raises(ValidationError):
        WorkflowSettings(max_run_time_s=7 * 24 * 3600 + 1)


def _frozen(**update: object) -> FrozenWorkflow:
    base: dict[str, object] = {
        "workflow_id": "wf_1",
        "version": 1,
        "test_snapshot_id": None,
        "name": "wf",
        "nodes": [_node()],
        "edges": [],
        "settings": WorkflowSettings(),
        "agent_pins": {},
        "workflow_pins": {},
        "error_workflow": None,
        "tool_pins": {},
        "bound_connections": [],
        "expression_language_version": "cel-1",
        "workflow_image_version": "oaf-box:1",
        "content_hash": "0" * 64,
    }
    return FrozenWorkflow.model_validate({**base, **update})


def test_frozen_is_a_version_or_a_snapshot_never_both_or_neither() -> None:
    assert _frozen().node("keep").kind == NodeKindRef(slug="data.filter", version=1)
    assert _frozen(version=None, test_snapshot_id="wfs_1").version is None
    with pytest.raises(ValidationError):
        _frozen(test_snapshot_id="wfs_1")
    with pytest.raises(ValidationError):
        _frozen(version=None)
    with pytest.raises(KeyError):
        _frozen().node("missing")
    assert Position(x=1, y=2).x == 1


def test_the_confirmation_read_carries_the_operation_and_the_target_it_confirms() -> None:
    """oaf-kernel#228: M09 creates the pending action in ``oaf-orchestrator`` and reaches this read
    over the listener, where the gateway's ``CURRENT_OPERATION`` and the owning module's resolved
    binding were never set -- a ``ContextVar`` does not cross a process boundary. Both travel on
    the request instead, and both are optional and additive (ADR 0021 point 8), as
    ``AuthorizeRequest.operation_id`` is (oaf-kernel#212)."""
    from oaf_kernel.contracts.m01_identity import TargetRef
    from oaf_kernel.contracts.m08_workflows import ApprovalViewRequest

    fields = ApprovalViewRequest.model_fields
    assert fields["operation_id"].annotation == str | None
    assert fields["confirmed_target"].annotation == TargetRef | None
    assert not fields["operation_id"].is_required()
    assert not fields["confirmed_target"].is_required()
    # A caller on an earlier kernel sends neither, and still validates.
    earlier = ApprovalViewRequest(workflow_id="wfl_1", revision=2)
    assert (earlier.operation_id, earlier.confirmed_target) == (None, None)
    # An id that is present and names nothing is not an operation.
    with pytest.raises(ValidationError):
        ApprovalViewRequest(workflow_id="wfl_1", revision=2, operation_id="")
    carried = ApprovalViewRequest(
        workflow_id="wfl_1",
        revision=2,
        operation_id="createPendingAction",
        confirmed_target=TargetRef(kind="workflow", id="wfl_1"),
    )
    assert carried.confirmed_target == TargetRef(kind="workflow", id="wfl_1")


def test_both_confirmation_reads_are_bound_by_one_m09_row() -> None:
    """The rule has three parts in three contracts: M09's section 3 row names the two reads and
    binds them to the ``confirmed_target``, and M06's and M08's listeners each serve one of them.
    A rename or a narrowing on one side alone would leave every assistant confirmation refused
    with nothing failing, so they are compared here."""
    from oaf_kernel.contracts.m06_agents import AgentsInternalV1
    from oaf_kernel.contracts.m09_orchestrator import OPERATION_READS

    (row,) = [r for r in OPERATION_READS if r.bound_to == "confirmed_target"]
    assert row.operation_id == "createPendingAction"
    assert row.reads == frozenset({"workflow.read", "agent.read"})
    for protocol in (AgentsInternalV1, WorkflowsInternalV1):
        op = {o.name: o for o in declared_operations(protocol)}["approval_view"]
        assert op.spec.callers == frozenset({"orchestrator"}), protocol
        # ``run`` is the assistant's, on behalf of a user; a person's session or API key reads the
        # draft without a confirmation at all.
        assert op.spec.kinds == frozenset({"run", "session", "api_key"}), protocol
        assert not op.spec.mutating and not op.spec.returns_secret, protocol
        assert {"operation_id", "confirmed_target"} <= set(op.request_model.model_fields), protocol


def test_the_draft_revision_is_an_integer_as_m09s_confirmed_call() -> None:
    """Review round 1: one counter type across M08 and M09's ``ConfirmedCall.revision``."""
    import inspect
    import typing

    from oaf_kernel.contracts.m08_workflows import ApprovalViewRequest, WorkflowDefinitions
    from oaf_kernel.contracts.m09_orchestrator import ConfirmedCall

    assert ApprovalViewRequest.model_fields["revision"].annotation is int
    assert ConfirmedCall.model_fields["revision"].annotation is int
    hints = typing.get_type_hints(WorkflowDefinitions.approval_view)
    assert hints["revision"] is int
    assert "revision" in inspect.signature(WorkflowDefinitions.approval_view).parameters
    with pytest.raises(ValidationError):
        ApprovalViewRequest(workflow_id="wf_1", revision=0)


def test_quick_agent_engines_pins_only_quick_nodes() -> None:
    """P4S-39: node id -> minimal-engine version, a plain string; empty for a version frozen before
    the pin, and never an entry for a node that is not ``agent.quick`` or an empty version."""
    field = FrozenWorkflow.model_fields["quick_agent_engines"]
    assert field.annotation == dict[str, str]
    assert _frozen().quick_agent_engines == {}
    quick = _node(id="summary", kind={"slug": "agent.quick", "version": 1}, settings={})
    pinned = _frozen(nodes=[_node(), quick], quick_agent_engines={"summary": "0.3.0"})
    assert pinned.quick_agent_engines == {"summary": "0.3.0"}
    with pytest.raises(ValidationError):
        _frozen(nodes=[_node(), quick], quick_agent_engines={"keep": "0.3.0"})
    with pytest.raises(ValidationError):
        _frozen(nodes=[_node(), quick], quick_agent_engines={"missing": "0.3.0"})
    with pytest.raises(ValidationError):
        _frozen(nodes=[_node(), quick], quick_agent_engines={"summary": ""})


def test_a_frozen_workflow_records_its_release_generation_and_omits_it_while_none() -> None:
    """OpenAgenticFramework#34 (M08 point 1): as ``FrozenAgent``."""
    from pydantic import ConfigDict, create_model

    old_frozen = create_model(
        "OldFrozenWorkflow",
        __config__=ConfigDict(frozen=True, extra="forbid"),
        **{
            name: (info.annotation, info)
            for name, info in FrozenWorkflow.model_fields.items()
            if name != "release_generation"
        },
    )
    base = _frozen()
    assert base.release_generation is None
    for dumped in (base.model_dump(), json.loads(base.model_dump_json())):
        assert "release_generation" not in dumped
        old_frozen.model_validate(dumped)
    generation = "sha256:" + "cd" * 32
    pinned = _frozen(release_generation=generation)
    assert pinned.model_dump(mode="json")["release_generation"] == generation
    assert FrozenWorkflow.model_validate_json(pinned.model_dump_json()) == pinned
    with pytest.raises(ValidationError):
        old_frozen.model_validate(json.loads(pinned.model_dump_json()))
    with pytest.raises(ValidationError):
        _frozen(release_generation="cd" * 32)
