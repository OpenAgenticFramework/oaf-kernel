# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""The undo table (M15 rule 7, ruling R19): each row's exact inverse, and everything else refused.

Each row of ``UNDO_TABLE`` has a test of its own below, and
``test_the_table_has_exactly_the_phase_3_and_4_rows`` fails when a row is added or removed without
one.
"""

from datetime import UTC, datetime
from typing import Any

import pytest

from oaf_kernel.audit import AuditEntry
from oaf_kernel.context import Actor
from oaf_kernel.contracts.m15_assistant import (
    ASSISTANT_ALLOWED_OPERATIONS,
    ChangeIn,
    ReversingCall,
)
from oaf_kernel.undo import UNDO_TABLE, derive_reversal

_AT = datetime(2026, 11, 18, tzinfo=UTC)
_RUN = "run_0000000000000000000000000000000a"
_AGENT = "agt_0000000000000000000000000000000b"
_WORKFLOW = "wf_0000000000000000000000000000000d"
_ACTIONS = {
    "createAgent": "agents.agent.created",
    "updateAgentDraft": "agents.agent.updated",
    "createWorkflow": "workflows.workflow.created",
    "updateWorkflowDraft": "workflows.draft.updated",
}


def entry(
    op: str,
    *,
    before: dict[str, Any] | None = None,
    after: dict[str, Any] | None = None,
    source: str = "assistant",
    target_id: str = _AGENT,
    action: str | None = None,
    request_id: str = "req_forward",
    target_kind: str = "agent",
) -> AuditEntry:
    if after is not None and "revision" not in after:
        after = {**after, "revision": 4}
    return AuditEntry(
        tenant_id="t1",
        actor=Actor(kind="run", id=_RUN),
        source=source,  # type: ignore[arg-type]
        action=action or _ACTIONS.get(op, f"op.{op}"),
        target_kind=target_kind,
        target_id=target_id,
        before=before,
        after=after,
        at=_AT,
        request_id=request_id,
    )


def change(
    op: str, *, revision_after: int = 4, target_id: str = _AGENT, target_kind: str = "agent"
) -> ChangeIn:
    """A reference to the forward call; its revision is the one ``entry`` audits (4)."""
    return ChangeIn(
        request_id="req_forward",
        operation_id=op,
        target_kind=target_kind,
        target_id=target_id,
        revision_after=revision_after,
    )


def test_the_table_has_exactly_the_phase_3_and_4_rows() -> None:
    assert {op: rule.reverse_operation for op, rule in UNDO_TABLE.items()} == {
        "createAgent": "deleteAgent",
        "updateAgentDraft": "updateAgentDraft",
        "createWorkflow": "deleteWorkflow",
        "updateWorkflowDraft": "updateWorkflowDraft",
    }
    assert all(op == rule.forward_operation for op, rule in UNDO_TABLE.items())
    # Every forward call is one the assistant's run may make; the delete is not (R32).
    assert set(UNDO_TABLE) <= ASSISTANT_ALLOWED_OPERATIONS
    assert "deleteAgent" not in ASSISTANT_ALLOWED_OPERATIONS
    assert "deleteWorkflow" not in ASSISTANT_ALLOWED_OPERATIONS


def test_the_table_cannot_be_changed_at_run_time() -> None:
    with pytest.raises(TypeError):
        UNDO_TABLE["publishAgent"] = UNDO_TABLE["createAgent"]  # type: ignore[index]


def test_create_agent_reverses_to_delete_agent_of_that_agent() -> None:
    reversal = derive_reversal(entry("createAgent", after={"name": "n"}), change("createAgent"))
    assert reversal == ReversingCall(
        operation_id="deleteAgent", target_kind="agent", target_id=_AGENT, body={}, if_match=4
    )


def test_create_workflow_reverses_to_delete_workflow_of_that_workflow() -> None:
    created = entry(
        "createWorkflow", after={"name": "n"}, target_id=_WORKFLOW, target_kind="workflow"
    )
    reversal = derive_reversal(
        created, change("createWorkflow", target_id=_WORKFLOW, target_kind="workflow")
    )
    assert reversal == ReversingCall(
        operation_id="deleteWorkflow",
        target_kind="workflow",
        target_id=_WORKFLOW,
        body={},
        if_match=4,
    )
    # A workflow create claimed as an agent's, or audited as an agent's, gives nothing.
    as_agent = change("createWorkflow", target_id=_WORKFLOW)
    assert derive_reversal(created, as_agent) is None
    agent_entry = entry("createWorkflow", after={"name": "n"}, target_id=_WORKFLOW)
    claimed = change("createWorkflow", target_id=_WORKFLOW, target_kind="workflow")
    assert derive_reversal(agent_entry, claimed) is None


def test_update_workflow_draft_restores_the_changed_graph() -> None:
    before_graph = {"nodes": [{"id": "hook"}], "edges": []}
    after_graph = {"nodes": [{"id": "hook"}, {"id": "keep"}], "edges": []}
    e = entry(
        "updateWorkflowDraft",
        before={"graph": before_graph, "name": "n"},
        after={"graph": after_graph, "name": "n"},
        target_id=_WORKFLOW,
        target_kind="workflow",
    )
    reversal = derive_reversal(
        e, change("updateWorkflowDraft", target_id=_WORKFLOW, target_kind="workflow")
    )
    assert reversal is not None
    assert (reversal.operation_id, reversal.target_kind) == ("updateWorkflowDraft", "workflow")
    assert reversal.body == {"graph": before_graph}
    assert (reversal.target_id, reversal.if_match) == (_WORKFLOW, 4)


def test_update_reversal_uses_only_changed_fields_before_values() -> None:
    e = entry(
        "updateAgentDraft", before={"prompt": "a", "name": "n"}, after={"prompt": "b", "name": "n"}
    )
    reversal = derive_reversal(e, change("updateAgentDraft"))
    assert reversal is not None
    assert reversal.operation_id == "updateAgentDraft"
    assert reversal.body == {"prompt": "a"}
    assert (reversal.target_id, reversal.if_match) == (_AGENT, 4)


def test_update_reversal_restores_a_field_that_was_empty() -> None:
    e = entry("updateAgentDraft", before={"guidelines": None}, after={"guidelines": "be brief"})
    reversal = derive_reversal(e, change("updateAgentDraft"))
    assert reversal is not None and reversal.body == {"guidelines": None}


def test_update_reversal_body_is_a_copy_of_the_audit() -> None:
    e = entry("updateAgentDraft", before={"limits": {"max_steps": 50}}, after={"limits": {}})
    reversal = derive_reversal(e, change("updateAgentDraft"))
    assert reversal is not None
    reversal.body["limits"]["max_steps"] = 1
    assert e.before == {"limits": {"max_steps": 50}}


def test_undo_table_never_reverses_publish_stop_lock_or_connection() -> None:
    for op in (
        "publishAgent",
        "stopAgent",
        "acquireAgentLock",
        "renewAgentLock",
        "releaseAgentLock",
        "startAgentTestRun",
        "createConnection",
        "deleteConnection",
        "createPendingAction",
        "approvePendingAction",
        "rejectPendingAction",
        "deleteAgent",
        "saveOnboardingProfile",
        "publishWorkflow",
        "startWorkflowTestRun",
        "acquireWorkflowLock",
        "deleteWorkflow",
    ):
        assert derive_reversal(entry(op), change(op)) is None, op


@pytest.mark.parametrize(
    ("why", "audit", "claimed"),
    [
        (
            "made by a person",
            entry("createAgent", source="ui", after={"name": "n"}),
            change("createAgent"),
        ),
        (
            "an update claimed as a create",
            entry("updateAgentDraft", before={"prompt": "a"}, after={"prompt": "b"}),
            change("createAgent"),
        ),
        (
            "another target",
            entry(
                "createAgent", target_id="agt_0000000000000000000000000000000c", after={"name": "n"}
            ),
            change("createAgent"),
        ),
        (
            "another request",
            entry("createAgent", request_id="req_other", after={"name": "n"}),
            change("createAgent"),
        ),
        (
            "an update that changed nothing",
            entry("updateAgentDraft", before={"prompt": "a"}, after={"prompt": "a"}),
            change("updateAgentDraft"),
        ),
        (
            "a changed field with no before",
            entry("updateAgentDraft", before={}, after={"prompt": "b"}),
            change("updateAgentDraft"),
        ),
        (
            "no before or after at all",
            entry("updateAgentDraft"),
            change("updateAgentDraft"),
        ),
        (
            "a redacted before",
            entry(
                "updateAgentDraft",
                before={"settings": {"token": "x", "temperature": 1}},
                after={"settings": {"token": "y", "temperature": 2}},
            ),
            change("updateAgentDraft"),
        ),
    ],
)
def test_an_entry_that_does_not_describe_the_change_gives_no_reversal(
    why: str, audit: AuditEntry, claimed: ChangeIn
) -> None:
    assert derive_reversal(audit, claimed) is None, why


def test_the_redaction_control_without_a_secret_is_undoable() -> None:
    """The negative control of the redacted case: the same shape with no secret-named key."""
    e = entry(
        "updateAgentDraft",
        before={"settings": {"temperature": 1}},
        after={"settings": {"temperature": 2}},
    )
    reversal = derive_reversal(e, change("updateAgentDraft"))
    assert reversal is not None and reversal.body == {"settings": {"temperature": 1}}


def test_the_reversal_takes_its_revision_from_the_audit_not_the_box() -> None:
    e = entry("updateAgentDraft", before={"prompt": "a", "revision": 3}, after={"prompt": "b"})
    reversal = derive_reversal(e, change("updateAgentDraft"))
    assert reversal is not None and reversal.if_match == 4
    assert "revision" not in reversal.body  # the revision is If-Match, never a field to restore
    # A box claiming a later revision -- one a person's edit produced -- gets nothing.
    assert derive_reversal(e, change("updateAgentDraft", revision_after=6)) is None
    created = entry("createAgent", after={"name": "n"})
    assert derive_reversal(created, change("createAgent", revision_after=6)) is None


def test_an_entry_with_no_audited_revision_gives_no_reversal() -> None:
    e = entry("createAgent", after={"name": "n", "revision": None})
    assert derive_reversal(e, change("createAgent")) is None
    assert derive_reversal(entry("createAgent"), change("createAgent")) is None  # no after


def test_a_changed_secret_makes_the_whole_update_not_undoable() -> None:
    """The secret changed but reads as the marker on both sides; restoring only the prompt
    would be a partial reversal, so there is none."""
    e = entry(
        "updateAgentDraft",
        before={"prompt": "a", "api_key": "old"},
        after={"prompt": "b", "api_key": "new"},
    )
    assert e.before is not None and e.after is not None
    assert e.before["api_key"] == e.after["api_key"]  # the audit cannot show the change
    assert derive_reversal(e, change("updateAgentDraft")) is None
