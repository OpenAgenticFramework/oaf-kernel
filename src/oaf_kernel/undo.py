# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""The meta assistant's undo table (M15 rule 7, ruling R19): the one place a reversal comes from.

After each change the assistant's tool records only a reference to the forward call
(``ChangeIn``). M15 reads that call's audit entry and derives the reversing call here, server
side, through a fixed table; anything the table does not name is recorded as not undoable.

| Forward call (made by this run, source ``assistant``) | Reversing call |
|---|---|
| ``createAgent`` | ``deleteAgent`` of that agent (refused once it has a published version) |
| ``updateAgentDraft`` | ``updateAgentDraft`` with the audited ``before`` values of exactly the
  fields the forward call changed |
| ``createWorkflow`` (phase 4) | ``deleteWorkflow`` of that workflow (refused once it has a
  published version) |
| ``updateWorkflowDraft`` (phase 4) | ``updateWorkflowDraft`` with the audited ``before`` values |

The workflow rows take M08's audit actions: ``workflows.workflow.created`` and
``workflows.draft.updated``, with the changed fields (``graph``, ``settings``, ``name``,
``description``) in ``before`` and ``after`` (M15 section 3, P4S-34).

Never undoable: publish, stop, test runs, lock operations, any pending-action answer, any
connection change, any delete the assistant did not cause by its own create.

**The revision comes from the audit, never from the box.** The receiving module audits the
target's draft revision after the call as ``after["revision"]`` (and the one before as
``before["revision"]``); the reversal's ``If-Match`` is that audited revision. A ``ChangeIn``
whose ``revision_after`` differs from it does not describe the call, so a box cannot claim a
later revision -- one a person's edit produced -- and have the undo overwrite that edit.

``derive_reversal`` is pure and refuses (answers ``None``) rather than guesses: an entry that does
not describe the referenced call (another action, another target, another request, a source other
than ``assistant``, no audited revision or another one), an update that changed nothing, a changed
field with no audited ``before`` value, or **any** redacted value in the entry's ``before`` or
``after``. A redacted field may have changed without showing it (both sides read as the marker),
so a reversal of the other fields would be partial: the whole change is not undoable. Who made the
call (this run, and no other) is checked by the caller, which knows the run.
"""

import copy
import hashlib
import json
from collections.abc import Mapping
from dataclasses import dataclass
from types import MappingProxyType
from typing import Any, Literal

from oaf_kernel.audit import AuditEntry
from oaf_kernel.contracts.m15_assistant import ChangeIn, ReversingCall
from oaf_kernel.redaction import REDACTED

__all__ = [
    "REVISION_KEY",
    "body_digest",
    "UNDO_TABLE",
    "ReversingCall",
    "UndoRule",
    "audited_revision",
    "derive_reversal",
]


@dataclass(frozen=True)
class UndoRule:
    """One row: the forward operation, the audit action its module records for it, and its exact
    inverse."""

    forward_operation: str
    audit_action: str  # what the receiving module records for the forward call
    target_kind: str
    reverse_operation: str
    #: ``delete_created``: delete what the forward call created (an empty body).
    #: ``restore_before``: the audited ``before`` values of exactly the changed fields.
    how: Literal["delete_created", "restore_before"]


UNDO_TABLE: Mapping[str, UndoRule] = MappingProxyType(
    {
        "createAgent": UndoRule(
            forward_operation="createAgent",
            audit_action="agents.agent.created",
            target_kind="agent",
            reverse_operation="deleteAgent",
            how="delete_created",
        ),
        "updateAgentDraft": UndoRule(
            forward_operation="updateAgentDraft",
            audit_action="agents.agent.updated",
            target_kind="agent",
            reverse_operation="updateAgentDraft",
            how="restore_before",
        ),
        "createWorkflow": UndoRule(
            forward_operation="createWorkflow",
            audit_action="workflows.workflow.created",
            target_kind="workflow",
            reverse_operation="deleteWorkflow",
            how="delete_created",
        ),
        "updateWorkflowDraft": UndoRule(
            forward_operation="updateWorkflowDraft",
            audit_action="workflows.draft.updated",
            target_kind="workflow",
            reverse_operation="updateWorkflowDraft",
            how="restore_before",
        ),
    }
)

_ABSENT = object()

#: Where the receiving module audits the target's draft revision.
REVISION_KEY = "revision"


def body_digest(body: Mapping[str, Any]) -> str:
    """A digest of a reversing call's body (sha256 of canonical JSON), so an undo context can be
    bound to the exact call it allows and admit no other body."""
    canonical = json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(canonical.encode()).hexdigest()


def audited_revision(entry: AuditEntry) -> int | None:
    """The target's revision after the audited call, or ``None`` when the entry does not say."""
    value = (entry.after or {}).get(REVISION_KEY)
    if isinstance(value, bool) or not isinstance(value, int) or value < 1:
        return None
    return value


def _redacted(value: Any) -> bool:
    if isinstance(value, str):
        return value == REDACTED
    if isinstance(value, Mapping):
        return any(_redacted(v) for v in value.values())
    if isinstance(value, list | tuple):
        return any(_redacted(v) for v in value)
    return False


def _restore_body(entry: AuditEntry) -> dict[str, Any] | None:
    before, after = entry.before, entry.after
    if before is None or after is None:
        return None
    if _redacted(before) or _redacted(after):
        return None  # never a partial reversal
    changed = sorted(
        key
        for key in (before.keys() | after.keys()) - {REVISION_KEY}
        if before.get(key, _ABSENT) != after.get(key, _ABSENT)
    )
    if not changed:
        return None
    if any(key not in before for key in changed):
        return None
    return {key: copy.deepcopy(before[key]) for key in changed}


def derive_reversal(audit_entry: AuditEntry, change: ChangeIn) -> ReversingCall | None:
    """The reversing call of ``change``, from the audit entry of the forward call it references;
    ``None`` when the change is not undoable."""
    rule = UNDO_TABLE.get(change.operation_id)
    if rule is None:
        return None
    if (
        audit_entry.source != "assistant"
        or audit_entry.request_id != change.request_id
        or audit_entry.action != rule.audit_action
        or audit_entry.target_kind != rule.target_kind
        or change.target_kind != rule.target_kind
        or audit_entry.target_id != change.target_id
        or audited_revision(audit_entry) != change.revision_after
    ):
        return None
    if rule.how == "delete_created":
        body: dict[str, Any] = {}
    else:
        restored = _restore_body(audit_entry)
        if restored is None:
            return None
        body = restored
    return ReversingCall(
        operation_id=rule.reverse_operation,
        target_kind=rule.target_kind,
        target_id=change.target_id,
        body=body,
        if_match=change.revision_after,  # equal to the audited revision, checked above
    )
