# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""The M09 contract suite (contract section 7) and the driver every implementation supplies.

``M09OrchestratorSuite`` holds every section 7 phase 2 name: **runs, events, claims, triggered
starts, settings, the operation ledger and pending actions**; ``M09Harness`` is the driver. The fake
supplies one over ``FakeOrchestrator`` (``tests/contract/test_m09_fake.py``); ``oaf-orchestrator``
supplies the in-process and HTTP ones.

``REAL_ONLY`` and ``DEFERRED`` are the complete registries, reconciled against the whole section 7
list in ``tests/contract/test_m09_fake.py``.

Every expected value comes from the contract, never from the implementation under test: the error
codes and statuses are section 5's, the event types and their payload keys are section 4's, the
lifecycle order is section 2's, and the numbers (lease 30 s, cap default 10, retention default 30,
event payload 64 KiB, attempts 3) are section 2 *Phase 2 values*. Tenants are short labels
("A", "B").

Worker rulings (oaf-kernel#79; the contract is silent on each, and none is a security property):

- **The suite drives a run explicitly.** The plan's sketch reads the lifecycle straight off
  ``start_diagnostic``; here ``start_diagnostic`` only queues the run and ``drive`` claims it and
  plays the box's reports, because the cap and claim names need a run that is queued and *not* yet
  claimed. The assertion the sketch makes is unchanged.
- **``REAL_ONLY`` is the plan's nine names** (task P2-0b). ``test_sse_epoch_change_sends_reset`` is
  among them even though the fake has ``bump_epoch``: the suite asserts what an SSE frame carries,
  which only the HTTP layer has. ``bump_epoch`` is still exercised, by a unit test next to the fake.
  One of the nine is split (review round 1, oaf-kernel#103): ``test_run_committed_returns_boolean_only``
  was real-only only for its "called as the one allowed owner" half, so the boolean half keeps the
  section 7 name and runs against the fake, and the grant half is
  ``test_run_committed_executable_only_by_firing_outcome_owner``, which takes its place in
  ``REAL_ONLY``.
- **The run-end order is read from the outward-call log**, as ``(module, operation, run_id)``
  triples, so the suite never names the fake's own types.

Worker rulings (oaf-kernel#80; again the contract is silent and none is a security property):

- **A tool is planted through the harness, by primitive values.** ``add_tool`` takes the tool id and
  the three gate inputs plus ``has_reconcile`` and hands back the ``ToolPin`` to put in an
  ``OperationIntent``, so the suite names no fake type. ``diag_tool`` returns one of the three
  diagnostic pseudo-tools with its declared settings — in ``oaf-orchestrator`` those are declared,
  and against the fake the harness plants them.
- **The ledger key is opaque to the suite.** Every name reads it from ``LedgerDecision.key`` and
  compares keys with each other, never against a spelling, because section 2 only fixes what the
  key is derived from.
- **``expire`` is the deadline job**, ``oaf.enqueue_due_waits()``'s half that applies an outcome; the
  suite never advances a clock to reach a deadline, because a real deadline job is a separate pass.

Worker rulings (review round 1 on oaf-kernel#105):

- **The review's checks live in the section 7 names whose subject they are,** so the partition
  stays section 7's list: the takeover's unknown outcome in ``test_ledger_rejects_stale_fencing``
  (await a person) and ``test_ledger_unknown_outcome_reconciles_before_retry`` (reconcile), the
  one-retry approval and the refused reconcile result in
  ``test_ledger_unknown_outcome_without_reconcile_waits_for_person``, and the approval bound to
  its tool and arguments in ``test_one_approval_gate_creates_tool_approval_in_begin_operation``.
- **A refused reconcile result is ``run_operation.already_completed``**, the declared code the fake
  rules closest (see its docstring); a box waiting for a person holds no live credential, so the
  suite reaches that refusal on an ``intended`` entry of a tool with no reconcile operation.
"""

# ruff: noqa: E501

from collections.abc import Iterable, Mapping, Sequence
from contextlib import AbstractContextManager
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Any, Literal, Protocol, get_args

import pytest
from pydantic import SecretStr, ValidationError

from oaf_kernel.context import CredentialKind, TenantContext
from oaf_kernel.contracts.m01_identity import serving_operation
from oaf_kernel.contracts.m08_workflows import NodeKindRef
from oaf_kernel.contracts.m09_orchestrator import (
    ANSWER_OPERATIONS,
    BOX_REPORTABLE_TYPES,
    BYTES_PER_MB,
    DEFAULT_RETENTION_DAYS,
    LEASE_SECONDS,
    STEP_ERROR_CODES,
    STEP_ITEMS_ON_BEHALF_OF_OPERATION,
    BoxReports,
    ConfirmedCall,
    DefinitionRef,
    FileRef,
    ItemsRef,
    ItemsSummary,
    LedgerDecision,
    OperationIntent,
    OperationLedger,
    OperationOutcome,
    PendingAction,
    PendingActionAnswer,
    PendingActionCreate,
    PendingActionFilter,
    PendingActionKind,
    PendingActions,
    ProposedCall,
    ResolvedSettings,
    RunEvent,
    RunEventIn,
    RunEvents,
    RunFilter,
    Runs,
    RunSettings,
    RunSettingsApi,
    RunSummary,
    StartRunRequest,
    Step,
    StepAssignment,
    StepError,
    StepResult,
    StepRoute,
    StepRowStatus,
    StepWork,
    ToolPin,
    TriggeredRuns,
    TriggerLimits,
    args_digest,
)
from oaf_kernel.contracts.m11_triggers import TriggerTarget
from oaf_kernel.errors import ApiError, load_messages
from oaf_kernel.ids import new_id
from oaf_kernel.pagination import MAX_LIMIT, Page, PageParams
from oaf_kernel.run_events import EventCursor
from oaf_kernel.testing.harness import REAL_ONLY as _REAL_ONLY
from oaf_kernel.testing.harness import ContractHarness, ContractSuite, defer, register_suite
from oaf_kernel.undo import body_digest

__all__ = [
    "DEFERRED",
    "DIAG_TOOL_IDS",
    "EXTRA_TESTS",
    "REAL_ONLY",
    "STEP_ROWS_REAL_ONLY",
    "STEP_ROWS_SUITE",
    "STEP_WORK_REAL_ONLY",
    "STEP_WORK_SUITE",
    "SUITE",
    "Claim",
    "M09Harness",
    "M09OrchestratorSuite",
    "M09StepRowsHarness",
    "M09StepRowsSuite",
    "M09StepWorkHarness",
    "M09StepWorkSuite",
    "OutwardCall",
]

SUITE = "M09OrchestratorSuite"

# One call M9 made to another module: ``(module, operation, run_id)``. No tenant data.
OutwardCall = tuple[str, str, str | None]

SUCCEED: dict[str, Any] = {"kind": "succeed"}
SLEEP: dict[str, Any] = {"kind": "sleep", "seconds": 60}

# Section 2 *The diagnostic task*: the three write/act pseudo-tools, one per tool class ADR 0013
# gate (g) asks for. Only ``diag.effect.reconcile`` has a reconcile operation.
DIAG_TOOL_IDS: tuple[str, ...] = ("diag.effect.keyed", "diag.effect.reconcile", "diag.effect.plain")

# Section 6's one gate, as a table: approval is required when the effect is ``write_act`` **and**
# (``not approval_off`` **or** (``untrusted_input_seen`` **and** ``not safe_after_untrusted``)).
# (approval_off, untrusted_input_seen, safe_after_untrusted, approval required)
APPROVAL_TABLE: tuple[tuple[bool, bool, bool, bool], ...] = (
    (False, False, False, True),
    (False, False, True, True),
    (False, True, False, True),
    (False, True, True, True),
    (True, False, False, False),
    (True, False, True, False),
    (True, True, False, True),
    (True, True, True, False),
)


DIAGNOSTIC_TARGET = TriggerTarget(kind="diagnostic", id="diagnostic", version=1)


@dataclass(frozen=True)
class Claim:
    """What a claim hands a box: the run credential of that claim and its fencing generation."""

    ctx: TenantContext
    fencing: int


class M09Harness(ContractHarness, Protocol):
    """The steps the M09 suite drives. Steps marked *real only* serve only ``REAL_ONLY`` tests and
    are never called against a fake."""

    @property
    def runs(self) -> Runs: ...
    @property
    def run_events(self) -> RunEvents: ...
    @property
    def box_reports(self) -> BoxReports: ...
    @property
    def triggered(self) -> TriggeredRuns: ...
    @property
    def settings(self) -> RunSettingsApi: ...
    @property
    def ledger(self) -> OperationLedger: ...
    @property
    def pending(self) -> PendingActions: ...

    def tenant_id(self, label: str) -> str:
        """The tenant id behind a short label ("A", "B")."""
        ...

    async def now(self) -> datetime:
        """The implementation's current time, for a deadline a test puts in the future."""
        ...

    # --- starting and driving a run -------------------------------------------------------------

    async def start_diagnostic(
        self,
        tenant: str = "A",
        *,
        actions: list[dict[str, Any]] | None = None,
        summary_only: bool = False,
        long_lived: bool = False,
        run_time_s: int | None = None,
        max_attempts: int | None = None,
        parent: str | None = None,
        awaited: bool = True,
        idempotency_key: str | None = None,
    ) -> str:
        """``start_run`` of the built-in diagnostic definition under an admin session. The run is
        **queued and unclaimed**; it moves when the test drives it."""
        ...

    async def claim(self, run_id: str) -> Claim:
        """``oaf.claim_run()``: lease, a fresh fencing generation and the claim's run credential."""
        ...

    async def reclaim(self, run_id: str) -> Claim:
        """Another worker takes the run over at a higher generation."""
        ...

    async def renew_lease(self, run_id: str, fencing: int) -> datetime:
        """``oaf.renew_run_lease``: the new lease expiry. A stale generation is refused."""
        ...

    async def drive(
        self, run_id: str, *, outcome: str = "succeeded", limit: str | None = None
    ) -> Claim:
        """Claim the run and play the box's reports through to ``outcome`` (``succeeded``,
        ``failed`` or ``timed_out``, the last naming ``limit``). Returns the claim it used."""
        ...

    async def kill_box(self, run_id: str) -> None:
        """The box dies with no report (crash, runner offline)."""
        ...

    async def resume(self, run_id: str) -> bool:
        """End a wait and put the run back in the queue; False when its tenant forbids resuming."""
        ...

    async def tick(self) -> list[str]:
        """Apply run-time limits at the clock's current time; the runs that ended."""
        ...

    async def claim_all(self) -> list[str]:
        """One round-robin claim pass across tenants, each within its own cap, in claim order."""
        ...

    # --- reading state ---------------------------------------------------------------------------

    async def events(self, run_id: str) -> list[RunEvent]:
        """The run's stored events in commit order, read with no credential."""
        ...

    async def box_of(self, run_id: str) -> str | None:
        """The box the run holds now, or None."""
        ...

    async def outward_calls(self) -> list[OutwardCall]:
        """Every call to another module, in order."""
        ...

    async def bump_epoch(self) -> int:
        """The event-store failover epoch moves (ADR 0015 rule 8)."""
        ...

    async def set_engine_can_resume(self, can_resume: bool) -> None:
        """``M07.get_engine(...).can_resume`` for the runs started after this."""
        ...

    # --- credentials ----------------------------------------------------------------------------

    async def credential_of(self, run_id: str) -> TenantContext | None:
        """The current claim's run credential, or None when the run holds no claim."""
        ...

    async def credential_live(self, ctx: TenantContext) -> bool:
        """Whether that credential is still live (not revoked, not expired)."""
        ...

    async def revoke(self, ctx: TenantContext) -> None:
        """Revoke that credential, as M11 revokes a firing's job credential."""
        ...

    async def pin_children(self, ctx: TenantContext, child_refs: set[str]) -> None:
        """Record the run scope of a run credential: the children its version pins."""
        ...

    async def operator_context(self) -> TenantContext:
        """An operator session, for the installation-scope run-cap operations."""
        ...

    async def job_context(
        self,
        tenant: str = "A",
        trigger_id: str = "trg_planted",
        target: TriggerTarget = DIAGNOSTIC_TARGET,
        *,
        source_node_id: str | None = None,
    ) -> TenantContext:
        """A fresh ``job`` credential of ``tenant``, as a firing of ``trigger_id`` holds: bound to
        that trigger, which pins ``target`` (oaf-kernel#216) and belongs to the workflow trigger
        node ``source_node_id``, or to none (oaf-orchestrator#104)."""
        ...

    async def alert_job_context(self, tenant: str, workflow_id: str | None) -> TenantContext:
        """A fresh ``job`` credential of ``tenant`` as M13's delivery of an alert holds one
        (glue#372, P4S-40): bound to a new alert rule of ``tenant`` whose channel targets
        ``workflow_id`` (M01 ``bound_source_kind = "alert_rule"``, scope ``{alert_rule_id,
        workflow_id}``). ``workflow_id=None`` is a plain ``job`` of the tenant, bound to nothing."""
        ...

    async def broker_token(self) -> tuple[SecretStr, TenantContext | None]:
        """A broker token and the context it resolves to — None, because no platform API takes
        one (M01 section 2)."""
        ...

    # --- settings, caps and tenancy ---------------------------------------------------------------

    async def set_cap(self, tenant: str, cap: int) -> None:
        """The operator's per-tenant cap on runs going at once."""
        ...

    async def apply_tenant_event(self, event_type: str, tenant: str) -> list[str]:
        """Apply one of M2's ``tenancy.tenant.*`` events (section 4 *Consumed*)."""
        ...

    async def respond(
        self, run_id: str, body: Any, headers: Mapping[str, str] | None = None
    ) -> None:
        """The webhook response a triggered run produced. ``headers`` is the respond node's header
        mapping as written, allow-list and all: ``TriggerResponse`` keeps ``Content-Type`` and
        ``Cache-Control`` and drops the rest (oaf-kernel#229)."""
        ...

    async def time_out_responses(self) -> None:
        """Every later ``await_trigger_response`` times out at once."""
        ...

    # --- tools, the ledger and pending actions ----------------------------------------------------

    async def add_tool(
        self,
        tool_id: str,
        *,
        effect: Literal["read", "write_act"] = "write_act",
        approval_off: bool = False,
        safe_after_untrusted: bool = False,
        has_reconcile: bool = False,
        from_outside: bool = False,
        accepts_idempotency_key: bool = False,
    ) -> ToolPin:
        """Pin a tool with those approval inputs and reconcile operation, and return its pin.
        ``accepts_idempotency_key``: the pinned tool takes one (OpenAgenticFramework#629).
        ``from_outside``: its pinned descriptor has a connection or hosts (phase 3)."""
        ...

    # --- phase 3: agent and assistant runs ------------------------------------------------------

    async def pin_run_models(self, run_id: str, models: Sequence[tuple[str, str]]) -> None:
        """The run's frozen definition pins these ``(provider_id, model_name)`` pairs (its model,
        then its fallback list), which M9 reads at claim and checks ``run.llm_call.started``
        against (review round 2 of oaf-kernel#178). A real harness arranges a definition that pins
        exactly these."""
        ...

    async def publish_agent(self, agent_id: str, version: int, tenant: str = "A") -> None:
        """M06 (its fake until the real module): ``version`` becomes the agent's current published
        one."""
        ...

    async def publish_workflow(self, workflow_id: str, version: int, tenant: str = "A") -> None:
        """M08 (its fake until the real module): ``version`` becomes the workflow's current
        published one (oaf-kernel#216). A workflow never published here does not exist."""
        ...

    async def stop_workflow(self, workflow_id: str, tenant: str = "A") -> None:
        """M08: the workflow is stopped, so ``current_published`` answers
        ``workflow.not_published`` (oaf-kernel#216). It still exists."""
        ...

    async def add_approval_view(
        self, target_kind: str, target_id: str, revision: int, content_hash: str, change_diff: str
    ) -> None:
        """What the target module's ``approval_view`` answers for that draft revision (R26): its
        content hash and the platform-rendered diff."""
        ...

    async def start_assistant(self, user: TenantContext) -> str:
        """M15 starts the assistant's run (``kind="assistant"``) for ``user``'s session, acting on
        that user's behalf (R12). The run is queued and unclaimed."""
        ...

    async def diag_tool(self, tool_id: str) -> ToolPin:
        """One of ``DIAG_TOOL_IDS`` with its declared settings (``write_act``, approval on, not
        safe after untrusted input; a reconcile operation only for ``diag.effect.reconcile``)."""
        ...

    async def expire(self, action_id: str) -> PendingAction:
        """The deadline job (``oaf.enqueue_due_waits()``) applies that action's deadline
        outcome."""
        ...

    # --- phase 4: approval links (R16) ----------------------------------------------------------

    async def approval_link(self, action_id: str, recipient: TenantContext) -> TenantContext:
        """The context M9 serves an answer under when the recipient follows M13's chat or email
        approval link for that pending action: an ``approval_link`` credential, bound to the one
        action and to ``recipient`` (``M01.issue_approval_link``, R16). A real harness has M13
        notify the recipient and reads the link out of the delivered message; nothing but M13
        mints one, so the suite never issues the credential itself."""
        ...

    # --- real only --------------------------------------------------------------------------------

    async def roll_back_a_transition(self, run_id: str) -> None:
        """Real only: run a state transition and roll its transaction back."""
        ...

    async def sse(self, run_id: str, last_event_id: str | None = None) -> list[tuple[str, str]]:
        """Real only: the ``(id, event)`` frames the SSE endpoint sends from that position."""
        ...

    async def sse_status(self, run_id: str, last_event_id: str) -> tuple[int, str]:
        """Real only: the status and error code the SSE endpoint answers for that position."""
        ...

    async def role_tables(self, role: str) -> set[str]:
        """Real only: the tables a database role may ``SELECT``."""
        ...

    async def emit_tenant_lifecycle_event(self, tenant: str, event_type: str) -> str:
        """Real only: write M2's outbox row; returns its event id."""
        ...

    async def lifecycle_definer(self, event_id: str) -> None:
        """Real only: call ``m09_orchestrator.on_tenant_lifecycle(event_id)`` with no credential."""
        ...

    async def job_credential_reaches(self, table: str) -> bool:
        """Real only: whether a ``job`` credential's policy admits it on that M9 table."""
        ...

    async def claim_with_failing_mint(self, run_id: str) -> None:
        """Real only: claim the run with the credential mint made to fail."""
        ...

    async def lease_holder(self, run_id: str) -> str | None:
        """Real only: the lease owner on the ``runs`` row, read as M9's maintenance role."""
        ...

    async def revoke_firing_credential_mid_commit(self, ctx: TenantContext) -> None:
        """Real only: arm a revocation of that credential inside the transaction that would commit
        the next triggered start."""
        ...

    async def run_committed(self, run_id: str) -> object:
        """``m09_orchestrator.run_committed(uuid)``, called as its one allowed owner (the fake
        has no roles, so it simply calls it)."""
        ...

    async def run_committed_executors(self) -> set[str]:
        """Real only: the roles holding ``EXECUTE`` on ``m09_orchestrator.run_committed``."""
        ...

    async def firing_outcome_owner(self) -> str:
        """Real only: the role that owns M11's ``oaf.firing_outcome``."""
        ...


# Plan task P2-0b's nine ``REAL_ONLY`` names, with ``run_committed``'s grant half split out.
REAL_ONLY: frozenset[str] = frozenset(
    {
        "test_event_inserted_only_when_state_transaction_commits",
        "test_sse_epoch_change_sends_reset",
        "test_malformed_last_event_id_is_400",
        "test_m9_event_readers_have_no_grant_outside_their_table",
        "test_claim_mints_run_credential_in_same_transaction_as_lease",
        "test_lifecycle_definer_takes_tenant_from_event_row",
        "test_job_credential_admitted_only_on_listed_tables",
        "test_run_committed_executable_only_by_firing_outcome_owner",
        "test_triggered_start_cannot_commit_after_its_firing_credential_is_revoked",
    }
)
_REAL_ONLY[SUITE] = REAL_ONLY

# Section 7 names a later phase writes; they are registered with their phase and not written.
DEFERRED: dict[str, int] = {
    # phase 4: the workflow interpreter and step executor
    "test_run_workflow_approval_outcome_comes_from_pinned_node": 4,
    # oaf-orchestrator#104: where a workflow run starts. Only an interpreter can show it, so the
    # orchestrator's own interpreter tests write these; the binding check is in the suite.
    "test_triggered_start_begins_at_the_bound_source_node": 4,
    "test_triggered_start_resolves_only_the_other_trigger_nodes_as_not_run": 4,
    "test_triggered_start_source_node_missing_from_version_fails_the_run": 4,
    "test_triggered_start_without_source_node_starts_at_first_trigger_node": 4,
    "test_start_run_workflow_begins_at_its_api_trigger_node": 4,
    "test_child_run_begins_at_its_workflow_trigger_node": 4,
    # OpenAgenticFramework#655: it spans the box's executor, M9 and M18, so oaf-box writes it over
    # both fakes; each module's half is in its suite.
    "test_a_file_output_retried_after_a_box_exit_stores_exactly_one_file": 4,
}
defer(DEFERRED, __name__)

#: Tests beyond section 7's names. Section 7 should absorb them.
EXTRA_TESTS: frozenset[str] = frozenset(
    {
        # oaf-kernel#229: the webhook reply's header allow-list, which section 7 does not name.
        "test_trigger_response_carries_allow_listed_headers_and_drops_the_rest",
        # oaf-kernel#253: ``listRunOperations``, so a resuming box can see the row it would
        # otherwise collide with. Not in section 7 yet.
        "test_run_operations_are_ordered_by_step_then_item",
        "test_run_operations_page_without_skipping_a_shared_item_index",
        "test_the_states_filter_leaves_out_only_what_does_not_match",
        "test_a_cursor_may_not_be_reused_under_another_filter",
        "test_the_row_a_dead_box_left_is_visible_to_the_next_one",
        "test_results_and_errors_are_not_handed_back_by_the_list",
        "test_another_runs_rows_are_not_listed",
        "test_a_run_with_no_operations_is_empty_not_refused",
    }
)


def _codes(raised: pytest.ExceptionInfo[ApiError]) -> tuple[str, int]:
    return raised.value.code, raised.value.status


@register_suite
class M09OrchestratorSuite(ContractSuite):
    """Contract M09 section 7: the run, event, claim, trigger and settings names (phase 2)."""

    # --- starting a run -------------------------------------------------------------------------

    async def test_start_run_is_idempotent_on_key(self, harness: M09Harness) -> None:
        first = await harness.start_diagnostic(idempotency_key="idem-planted-1")
        again = await harness.start_diagnostic(idempotency_key="idem-planted-1")
        other = await harness.start_diagnostic(idempotency_key="idem-planted-2")

        assert again == first
        assert other != first
        # The second call started nothing: one queued run per key, one queued event each.
        assert [e.type for e in await harness.events(first)] == ["run.run.queued"]

    async def test_run_token_may_start_only_pinned_children(self, harness: M09Harness) -> None:
        parent = await harness.start_diagnostic()
        claim = await harness.claim(parent)
        await harness.pin_children(claim.ctx, {"diagnostic:1"})
        pinned = StartRunRequest(
            definition=DefinitionRef(kind="diagnostic", id="diagnostic", version=1),
            input={"actions": [SUCCEED]},
            idempotency_key="child-pinned",
        )
        child = await harness.runs.start_run(claim.ctx, pinned)
        assert child.status == "queued"

        unpinned = pinned.model_copy(
            update={
                "definition": DefinitionRef(kind="agent", id="agt_planted", version=3),
                "idempotency_key": "child-unpinned",
            }
        )
        with pytest.raises(ApiError) as refused:
            await harness.runs.start_run(claim.ctx, unpinned)
        assert _codes(refused) == ("run.child_not_pinned", 403)

    async def test_run_states_follow_the_lifecycle_exactly(self, harness: M09Harness) -> None:
        run = await harness.start_diagnostic(actions=[SUCCEED])
        await harness.drive(run)

        assert [e.type for e in await harness.events(run)] == [
            "run.run.queued",
            "run.run.starting",
            "run.run.started",
            "run.engine.started",
            "run.engine.finished",
            "run.run.succeeded",
        ]
        ctx = await harness.context("A", "session", "admin")
        assert (await harness.runs.get_run(ctx, run)).status == "succeeded"

    # --- cancelling, children and limits --------------------------------------------------------

    async def test_cancel_destroys_box_and_cancels_awaited_children(
        self, harness: M09Harness
    ) -> None:
        parent = await harness.start_diagnostic(actions=[SLEEP])
        await harness.claim(parent)
        child = await harness.start_diagnostic(parent=parent, awaited=True)
        assert await harness.box_of(parent) is None  # an awaited wait stops a resumable box
        await harness.resume(parent)
        claim = await harness.claim(parent)
        await harness.box_reports.report_box_state(
            claim.ctx, parent, claim.fencing, "started", None
        )
        box = await harness.box_of(parent)
        assert box is not None

        ctx = await harness.context("A", "session", "admin")
        cancelled = await harness.runs.cancel_run(ctx, parent, "by_hand")

        assert cancelled.status == "cancelled" and cancelled.status_reason == "by_hand"
        assert await harness.box_of(parent) is None
        assert ("m10", "stop_box", parent) in await harness.outward_calls()
        assert (await harness.runs.get_run(ctx, child)).status == "cancelled"

    async def test_cancel_of_ended_run_is_refused(self, harness: M09Harness) -> None:
        run = await harness.start_diagnostic(actions=[SUCCEED])
        await harness.drive(run)
        ctx = await harness.context("A", "session", "admin")

        with pytest.raises(ApiError) as refused:
            await harness.runs.cancel_run(ctx, run, None)

        assert _codes(refused) == ("run.not_cancellable", 409)
        assert (await harness.runs.get_run(ctx, run)).status == "succeeded"

    async def test_detached_child_survives_parent_cancel(self, harness: M09Harness) -> None:
        parent = await harness.start_diagnostic(actions=[SLEEP])
        await harness.claim(parent)
        detached = await harness.start_diagnostic(parent=parent, awaited=False)
        awaited = await harness.start_diagnostic(parent=parent, awaited=True)
        ctx = await harness.context("A", "session", "admin")

        await harness.runs.cancel_run(ctx, parent, "by_hand")

        assert (await harness.runs.get_run(ctx, awaited)).status == "cancelled"
        assert (await harness.runs.get_run(ctx, detached)).status == "queued"

    async def test_failed_lost_or_timed_out_child_resolves_parent_wait(
        self, harness: M09Harness
    ) -> None:
        ctx = await harness.context("A", "session", "admin")
        for outcome, drive in (
            ("failed", "failed"),
            ("timed_out", "timed_out"),
            ("failed", "lost"),
        ):
            parent = await harness.start_diagnostic(actions=[SLEEP])
            await harness.claim(parent)
            child = await harness.start_diagnostic(
                parent=parent, awaited=True, max_attempts=1 if drive == "lost" else None
            )
            assert (await harness.runs.get_run(ctx, parent)).status == "waiting"

            if drive == "lost":
                await harness.claim(child)
                await harness.kill_box(child)
            else:
                await harness.drive(child, outcome=drive, limit="max_run_time")

            assert (await harness.runs.get_run(ctx, child)).status == outcome
            resolved = [e for e in await harness.events(parent) if e.type == "run.child.resolved"]
            assert [e.payload["child_run_id"] for e in resolved] == [child]
            assert resolved[0].payload["outcome"] == outcome
            # The wait ended: the parent is queued again, for a new claim.
            assert (await harness.runs.get_run(ctx, parent)).status == "queued"

    async def test_parent_never_waits_past_its_time_limit(self, harness: M09Harness) -> None:
        parent = await harness.start_diagnostic(actions=[SLEEP], run_time_s=60)
        await harness.claim(parent)
        child = await harness.start_diagnostic(parent=parent, awaited=True, run_time_s=3600)
        ctx = await harness.context("A", "session", "admin")
        assert (await harness.runs.get_run(ctx, parent)).status == "waiting"

        await harness.advance(timedelta(seconds=61))
        assert parent in await harness.tick()

        ended = await harness.runs.get_run(ctx, parent)
        assert (ended.status, ended.limit_hit) == ("timed_out", "max_run_time")
        timed_out = [e for e in await harness.events(parent) if e.type == "run.run.timed_out"]
        assert [e.payload["limit"] for e in timed_out] == ["max_run_time"]
        # The child is untouched: the parent stopped waiting, it did not cancel it.
        assert (await harness.runs.get_run(ctx, child)).status == "queued"

    async def test_late_child_result_is_recorded_and_ignored(self, harness: M09Harness) -> None:
        parent = await harness.start_diagnostic(actions=[SLEEP], run_time_s=60)
        await harness.claim(parent)
        child = await harness.start_diagnostic(parent=parent, awaited=True)
        await harness.advance(timedelta(seconds=61))
        await harness.tick()  # the parent moved on while the child was still going
        ctx = await harness.context("A", "session", "admin")
        before = await harness.runs.get_run(ctx, parent)

        await harness.drive(child, outcome="succeeded")

        ignored = [e for e in await harness.events(parent) if e.type == "run.child_result.ignored"]
        assert [e.payload["child_run_id"] for e in ignored] == [child]
        after = await harness.runs.get_run(ctx, parent)
        assert (after.status, after.ended_at) == (before.status, before.ended_at)
        assert not [e for e in await harness.events(parent) if e.type == "run.child.resolved"]

    async def test_limit_hit_ends_run_timed_out_naming_the_limit(self, harness: M09Harness) -> None:
        ctx = await harness.context("A", "session", "admin")
        for limit in ("max_run_time", "max_steps", "max_spend"):
            run = await harness.start_diagnostic()
            await harness.drive(run, outcome="timed_out", limit=limit)

            ended = await harness.runs.get_run(ctx, run)
            assert (ended.status, ended.limit_hit) == ("timed_out", limit)
            (event,) = [e for e in await harness.events(run) if e.type == "run.run.timed_out"]
            assert event.payload["limit"] == limit

    # --- events ----------------------------------------------------------------------------------

    async def test_events_seq_contiguous_and_in_commit_order(self, harness: M09Harness) -> None:
        run = await harness.start_diagnostic()
        claim = await harness.claim(run)
        await harness.box_reports.report_box_state(claim.ctx, run, claim.fencing, "started", None)
        lines = [
            RunEventIn(type="run.log.appended", payload={"line": f"planted {n}"})
            for n in range(1, 4)
        ]

        stored = await harness.run_events.append_events(claim.ctx, run, claim.fencing, lines)

        assert [e.payload["line"] for e in stored] == ["planted 1", "planted 2", "planted 3"]
        stream = await harness.events(run)
        assert [e.seq for e in stream] == list(range(1, len(stream) + 1))
        assert all(e.epoch == stream[0].epoch for e in stream)
        assert [e.run_id for e in stream] == [run] * len(stream)

    async def test_sse_resume_by_last_event_id_no_gap_no_duplicate(
        self, harness: M09Harness
    ) -> None:
        run = await harness.start_diagnostic(actions=[SUCCEED])
        await harness.drive(run)
        whole = await harness.events(run)
        assert len(whole) > 3, (
            "the stream must be longer than one page for a resume to mean anything"
        )
        ctx = await harness.context("A", "session", "admin")

        first = await harness.run_events.read_events(ctx, run, None, 2)
        last = EventCursor(first.items[-1].epoch, first.items[-1].seq)
        rest = await harness.run_events.read_events(ctx, run, last, 100)

        assert first.reset is False and rest.reset is False
        seen = [e.id for e in first.items] + [e.id for e in rest.items]
        assert seen == [e.id for e in whole]  # no gap
        assert len(set(seen)) == len(seen)  # no duplicate

    async def test_event_fanout_never_crosses_tenants(self, harness: M09Harness) -> None:
        mine = await harness.start_diagnostic("A", actions=[SUCCEED])
        await harness.drive(mine)
        theirs = await harness.context("B", "session", "admin")

        with pytest.raises(ApiError) as refused:
            await harness.run_events.read_events(theirs, mine, None, 100)
        assert _codes(refused) == ("run.not_found", 404)

        with pytest.raises(ApiError) as hidden:
            await harness.runs.get_run(theirs, mine)
        assert _codes(hidden) == ("run.not_found", 404)
        # Control: the owning tenant does see it.
        ours = await harness.context("A", "session", "admin")
        assert (await harness.run_events.read_events(ours, mine, None, 100)).items

    async def test_only_box_reportable_event_types_accepted_from_run_credential(
        self, harness: M09Harness
    ) -> None:
        run = await harness.start_diagnostic()
        claim = await harness.claim(run)
        # Positive control: a box-reportable type is stored.
        assert "run.progress.reported" in BOX_REPORTABLE_TYPES
        await harness.run_events.append_events(
            claim.ctx,
            run,
            claim.fencing,
            [RunEventIn(type="run.progress.reported", payload={"message": "diag:1:done"})],
        )
        before = len(await harness.events(run))

        for refused_type in ("run.step.started", "run.run.succeeded", "run.pending_action.created"):
            assert refused_type not in BOX_REPORTABLE_TYPES
            with pytest.raises(ApiError) as refused:
                await harness.run_events.append_events(
                    claim.ctx, run, claim.fencing, [RunEventIn(type=refused_type, payload={})]
                )
            assert _codes(refused) == ("run.event_type_invalid", 400)
        assert len(await harness.events(run)) == before  # nothing was stored

    async def test_run_credential_reads_only_its_own_run(self, harness: M09Harness) -> None:
        mine = await harness.start_diagnostic("A")
        other = await harness.start_diagnostic("A")
        claim = await harness.claim(mine)

        assert (await harness.runs.get_run(claim.ctx, mine)).id == mine

        with pytest.raises(ApiError) as refused:
            await harness.runs.get_run(claim.ctx, other)
        assert _codes(refused) == ("auth.forbidden", 403)

        with pytest.raises(ApiError) as hidden:
            await harness.run_events.read_events(claim.ctx, other, None, 100)
        assert _codes(hidden) == ("auth.forbidden", 403)

    async def test_broker_token_is_refused_by_every_endpoint(self, harness: M09Harness) -> None:
        token, ctx = await harness.broker_token()
        # A broker token resolves to no context at all, so no M9 operation can be called with one:
        # ``broker`` is not a credential kind, and every operation takes a ``TenantContext``.
        assert ctx is None
        assert "broker" not in get_args(CredentialKind)
        assert token.get_secret_value() not in repr(token)

    # --- claims, fencing and the lease ----------------------------------------------------------

    async def test_stale_claim_box_events_and_inputs_refused(self, harness: M09Harness) -> None:
        run = await harness.start_diagnostic(long_lived=True)
        stale = await harness.claim(run)
        fresh = await harness.reclaim(run)
        assert fresh.fencing > stale.fencing
        line = [RunEventIn(type="run.log.appended", payload={"line": "from the zombie"})]

        # A live credential with a superseded generation: the fencing comparison refuses it.
        with pytest.raises(ApiError) as events_refused:
            await harness.run_events.append_events(fresh.ctx, run, stale.fencing, line)
        assert _codes(events_refused) == ("run_operation.stale_fencing", 409)

        with pytest.raises(ApiError) as inputs_refused:
            await harness.runs.list_inputs(fresh.ctx, run, stale.fencing, 0)
        assert _codes(inputs_refused) == ("run_operation.stale_fencing", 409)

        with pytest.raises(ApiError) as report_refused:
            await harness.box_reports.report_box_state(
                fresh.ctx, run, stale.fencing, "exited", None
            )
        assert _codes(report_refused) == ("run_operation.stale_fencing", 409)

        # The superseded claim's own credential was revoked by the new claim, so it is refused
        # before any fencing check, whichever generation it sends (section 6, "never a silent
        # success").
        for fencing in (stale.fencing, fresh.fencing):
            with pytest.raises(ApiError) as dead_events:
                await harness.run_events.append_events(stale.ctx, run, fencing, line)
            assert _codes(dead_events) == ("auth.unauthenticated", 401)

            with pytest.raises(ApiError) as dead_inputs:
                await harness.runs.list_inputs(stale.ctx, run, fencing, 0)
            assert _codes(dead_inputs) == ("auth.unauthenticated", 401)

            with pytest.raises(ApiError) as dead_report:
                await harness.box_reports.report_box_state(stale.ctx, run, fencing, "exited", None)
            assert _codes(dead_report) == ("auth.unauthenticated", 401)

        # The current claim is served, so "refused" means stale, not broken.
        assert await harness.run_events.append_events(fresh.ctx, run, fresh.fencing, line)
        assert await harness.box_reports.claim_is_current(run, fresh.fencing) is True
        assert await harness.box_reports.claim_is_current(run, stale.fencing) is False

    async def test_new_claim_revokes_previous_claims_credential(self, harness: M09Harness) -> None:
        run = await harness.start_diagnostic()
        first = await harness.claim(run)
        assert await harness.credential_live(first.ctx) is True

        second = await harness.reclaim(run)

        assert await harness.credential_live(first.ctx) is False
        assert await harness.credential_live(second.ctx) is True
        assert (await harness.credential_of(run)) is not None

    async def test_run_credential_expiry_follows_lease_renewal(self, harness: M09Harness) -> None:
        run = await harness.start_diagnostic()
        claim = await harness.claim(run)

        await harness.advance(timedelta(seconds=LEASE_SECONDS - 5))
        renewed = await harness.renew_lease(run, claim.fencing)
        await harness.advance(timedelta(seconds=10))

        # Past the original expiry, and the credential is still live because the lease moved.
        assert await harness.credential_live(claim.ctx) is True
        await harness.advance(timedelta(seconds=LEASE_SECONDS))
        assert await harness.credential_live(claim.ctx) is False

        # A stale generation renews nothing.
        later = await harness.reclaim(run)
        with pytest.raises(ApiError) as refused:
            await harness.renew_lease(run, claim.fencing)
        assert _codes(refused) == ("run_operation.stale_fencing", 409)
        assert (await harness.renew_lease(run, later.fencing)) > renewed

    async def test_box_stopped_before_credentials_revoked_at_run_end(
        self, harness: M09Harness
    ) -> None:
        run = await harness.start_diagnostic(actions=[SUCCEED])
        await harness.drive(run)

        calls = [c for c in await harness.outward_calls() if c[2] == run]
        stopped = calls.index(("m10", "stop_box", run))
        revokes = [
            i
            for i, c in enumerate(calls)
            if c[1] in {"revoke_run_credential", "revoke_broker_tokens", "revoke_minted_for_run"}
        ]
        assert revokes, "run end must revoke the run's credentials"
        assert stopped < min(revokes)

    async def test_box_lost_fails_or_resumes_with_reason(self, harness: M09Harness) -> None:
        ctx = await harness.context("A", "session", "admin")

        resumable = await harness.start_diagnostic(max_attempts=3)
        claim = await harness.claim(resumable)
        await harness.box_reports.report_box_state(
            claim.ctx, resumable, claim.fencing, "lost", "runner_offline"
        )
        after = await harness.runs.get_run(ctx, resumable)
        assert (after.status, after.status_reason) == ("queued", "runner_offline")
        (lost,) = [e for e in await harness.events(resumable) if e.type == "run.box.lost"]
        assert lost.payload["reason"] == "runner_offline"
        assert await harness.box_of(resumable) is None

        # The lost box's claim is over: its late report cannot end the queued run.
        assert await harness.box_reports.claim_is_current(resumable, claim.fencing) is False
        with pytest.raises(ApiError) as zombie:
            await harness.run_events.append_events(
                claim.ctx,
                resumable,
                claim.fencing,
                [RunEventIn(type="run.engine.finished", payload={"usage": "unknown"})],
            )
        assert _codes(zombie) == ("auth.unauthenticated", 401)
        assert (await harness.runs.get_run(ctx, resumable)).status == "queued"

        done = await harness.start_diagnostic(max_attempts=1)
        last = await harness.claim(done)
        await harness.box_reports.report_box_state(last.ctx, done, last.fencing, "lost", "crash")
        ended = await harness.runs.get_run(ctx, done)
        assert (ended.status, ended.status_reason) == ("failed", "box_lost")

    async def test_waiting_run_holds_no_box(self, harness: M09Harness) -> None:
        await harness.set_engine_can_resume(True)
        run = await harness.start_diagnostic(actions=[SLEEP])
        claim = await harness.claim(run)
        await harness.box_reports.report_box_state(claim.ctx, run, claim.fencing, "started", None)
        assert await harness.box_of(run) is not None

        await harness.start_diagnostic(parent=run, awaited=True)

        ctx = await harness.context("A", "session", "admin")
        assert (await harness.runs.get_run(ctx, run)).status == "waiting"
        assert await harness.box_of(run) is None
        assert ("m10", "stop_box", run) in await harness.outward_calls()

        # Section 2: a run in ``waiting`` without a box holds no claim and no credential.
        assert await harness.credential_of(run) is None
        assert await harness.credential_live(claim.ctx) is False
        assert await harness.box_reports.claim_is_current(run, claim.fencing) is False
        with pytest.raises(ApiError) as refused:
            await harness.run_events.append_events(
                claim.ctx,
                run,
                claim.fencing,
                [RunEventIn(type="run.log.appended", payload={"line": "from the stopped box"})],
            )
        assert _codes(refused) == ("auth.unauthenticated", 401)

    # --- caps and fairness ------------------------------------------------------------------------

    async def test_tenant_over_cap_does_not_delay_another_tenant(self, harness: M09Harness) -> None:
        await harness.set_cap("A", 2)
        for _ in range(5):
            await harness.start_diagnostic(tenant="A", actions=[SLEEP])
        # A fills its cap first, so the next pass meets a tenant that is already at its limit:
        # a cap or count read against the wrong tenant then shuts the other tenant out.
        await harness.claim_all()
        a_ctx = await harness.context("A", "session", "admin")
        assert await _going(harness, a_ctx) == 2

        b = await harness.start_diagnostic(tenant="B", actions=[SUCCEED])
        await harness.claim_all()

        b_ctx = await harness.context("B", "session", "admin")
        assert (await harness.runs.get_run(b_ctx, b)).status in (
            "starting",
            "running",
            "succeeded",
        )
        # And A is still at its cap, never over it.
        assert await _going(harness, a_ctx) == 2
        assert await _going(harness, b_ctx) == 1

    async def test_claim_round_robin_across_tenants_within_cap(self, harness: M09Harness) -> None:
        await harness.set_cap("A", 10)
        await harness.set_cap("B", 10)
        a_runs = [await harness.start_diagnostic("A", actions=[SLEEP]) for _ in range(3)]
        b_runs = [await harness.start_diagnostic("B", actions=[SLEEP]) for _ in range(2)]

        claimed = await harness.claim_all()

        assert set(claimed) == set(a_runs) | set(b_runs)
        tenants = ["A" if r in a_runs else "B" for r in claimed]
        assert (tenants.count("A"), tenants.count("B")) == (3, 2)
        # One per tenant per pass: while both still have runs queued, neither is ever more than
        # one claim ahead. Which tenant goes first in a pass is the implementation's.
        for n in range(1, len(a_runs) + len(b_runs)):
            prefix = tenants[:n]
            assert abs(prefix.count("A") - prefix.count("B")) <= 1, prefix

    async def test_operator_run_cap_override_applies_to_that_tenant_only(
        self, harness: M09Harness
    ) -> None:
        operator = await harness.operator_context()
        await harness.settings.set_default_run_cap(operator, 10)
        await harness.settings.set_tenant_run_cap(operator, harness.tenant_id("A"), 1)
        for _ in range(3):
            await harness.start_diagnostic("A", actions=[SLEEP])
        for _ in range(3):
            await harness.start_diagnostic("B", actions=[SLEEP])

        claimed = await harness.claim_all()

        a_ctx = await harness.context("A", "session", "admin")
        b_ctx = await harness.context("B", "session", "admin")
        assert (
            len(
                [
                    r
                    for r in claimed
                    if r in _ids(await harness.runs.list_runs(a_ctx, _no_filter(), _page()))
                ]
            )
            == 1
        )
        assert (
            len(
                [
                    r
                    for r in claimed
                    if r in _ids(await harness.runs.list_runs(b_ctx, _no_filter(), _page()))
                ]
            )
            == 3
        )

        with pytest.raises(ApiError) as refused:
            await harness.settings.set_tenant_run_cap(operator, harness.tenant_id("A"), 0)
        assert _codes(refused) == ("run_settings.cap_out_of_range", 400)

    async def test_queue_health_has_no_tenant_data(self, harness: M09Harness) -> None:
        a = await harness.start_diagnostic("A")
        b = await harness.start_diagnostic("B")

        health = await harness.runs.queue_health()

        assert set(type(health).model_fields) == {"depth", "oldest_wait_s"}
        assert health.depth >= 2  # it counts every tenant's queue
        dumped = health.model_dump_json() + repr(health)
        for value in (a, b, harness.tenant_id("A"), harness.tenant_id("B")):
            assert value not in dumped

    # --- summary-only runs and retention ----------------------------------------------------------

    async def test_summary_only_run_stores_no_inputs_outputs_or_item_data(
        self, harness: M09Harness
    ) -> None:
        run = await harness.start_diagnostic(summary_only=True, long_lived=True)
        ctx = await harness.context("A", "session", "admin")
        await harness.runs.send_input(ctx, run, {"secret_planted": "do not keep me"})
        claim = await harness.claim(run)
        await harness.box_reports.report_box_state(claim.ctx, run, claim.fencing, "started", None)
        # Read while the claim is live: at run end its credential is revoked.
        queued = await harness.runs.list_inputs(claim.ctx, run, claim.fencing, 0)
        assert [i.payload for i in queued] == [{}]
        await harness.run_events.append_events(
            claim.ctx,
            run,
            claim.fencing,
            [
                RunEventIn(type="run.log.appended", payload={"line": "do not keep me"}),
                RunEventIn(
                    type="run.output.produced", payload={"answer": "do not keep me", "file_ids": []}
                ),
                RunEventIn(type="run.engine.finished", payload={"usage": "unknown"}),
            ],
        )

        ended = await harness.runs.get_run(ctx, run)
        assert (ended.status, ended.data_kept) == ("succeeded", False)
        assert ended.input is None and ended.output is None
        for event in await harness.events(run):
            assert "do not keep me" not in str(event.payload)
            assert not {"answer", "data", "input", "line", "output"} & set(event.payload)

    async def test_summary_only_run_keeps_step_and_write_record_across_a_new_box(
        self, harness: M09Harness
    ) -> None:
        """Amended 2026-11-18 (oaf-kernel#176). A summary-only run keeps no log line, so a box that
        resumes it counts the steps already spent from ``run.llm_call.started`` (kept whole: its
        payload has no *data* field) and tells which call an unsettled write is from the ledger
        entry's tool pin and ``args_digest``. Both survive a lost box and are readable under the
        next claim's own credential; the data around them is still not kept."""
        run = await harness.start_diagnostic(summary_only=True, actions=[SLEEP])
        await harness.pin_run_models(run, [("prv_planted", "planted-model")])
        claim = await harness.claim(run)
        await harness.box_reports.report_box_state(claim.ctx, run, claim.fencing, "started", None)
        tool = await harness.add_tool("tool.planted.summary_write", approval_off=True)
        started = {"provider": "prv_planted", "requested_model": "planted-model"}
        await harness.run_events.append_events(
            claim.ctx,
            run,
            claim.fencing,
            [
                RunEventIn(type="run.llm_call.started", payload=started),
                RunEventIn(type="run.log.appended", payload={"line": "do not keep me"}),
                RunEventIn(type="run.llm_call.started", payload=started),
            ],
        )
        begun = await harness.ledger.begin_operation(
            claim.ctx, _intent(run, tool, claim.fencing, args="sha256:planted-summary-args")
        )
        assert begun.action == "proceed"

        await harness.kill_box(run)  # the tool's outcome is never reported
        again = await harness.claim(run)
        assert again.fencing > claim.fencing
        batch = await harness.run_events.read_events(again.ctx, run, None, 1000)

        steps = [e for e in batch.items if e.type == "run.llm_call.started"]
        assert len(steps) == 2
        assert all(e.payload["requested_model"] == "planted-model" for e in steps)
        logs = [e for e in batch.items if e.type == "run.log.appended"]
        assert len(logs) == 1 and "line" not in logs[0].payload  # data is still not kept
        intended = [e for e in batch.items if e.type == "run.operation.intended"]
        assert [e.payload["key"] for e in intended] == [begun.key]
        entry = await harness.ledger.get_operation(again.ctx, begun.key)
        # Unsettled: the intent was recorded and its outcome never was (a lost box makes it
        # ``outcome_unknown``; an implementation that leaves it ``intended`` is as unsettled).
        assert entry.state in ("intended", "outcome_unknown")
        assert (entry.item_index, entry.tool) == (0, tool)
        assert entry.args_digest == "sha256:planted-summary-args"
        # The decision a resumed box gets for the same call carries the same record.
        decision = await harness.ledger.begin_operation(
            again.ctx, _intent(run, tool, again.fencing, args="sha256:planted-summary-args")
        )
        assert decision.key == begun.key
        assert decision.entry is None or decision.entry.args_digest == "sha256:planted-summary-args"

    async def test_llm_call_started_refuses_any_field_outside_its_schema(
        self, harness: M09Harness
    ) -> None:
        """Review round 1 of oaf-kernel#178. ``run.llm_call.started`` is kept whole on every run,
        summary-only included, so its payload is a closed schema of identifiers: an extra field, or
        free text in an identifier, is refused before anything is stored, and the refusal does not
        echo the value."""
        run = await harness.start_diagnostic(summary_only=True, actions=[SLEEP])
        await harness.pin_run_models(
            run, [("prv_planted", "planted-model"), ("prv_backup", "planted-fallback")]
        )
        claim = await harness.claim(run)
        await harness.box_reports.report_box_state(claim.ctx, run, claim.fencing, "started", None)
        good = {"provider": "prv_planted", "requested_model": "planted-model", "step": 1}
        leak = "PLANTED-PROMPT-do-not-store"
        # Shaped like a model id, so the patterns pass it; only the pinned list refuses it.
        secret = "sk-proj-PLANTEDsecret0123456789"
        refused_payloads = [
            {**good, "prompt": leak},
            {**good, leak: "x"},  # the field's name is the leak
            {**good, "requested_model": f"planted model {leak}"},
            {**good, "step": "1"},
            {"requested_model": "planted-model"},
            {**good, "requested_model": secret},
            {**good, "provider": "prv_backup"},  # a pinned provider with another's model
            {**good, "fallback_of": secret},
        ]
        for payload in refused_payloads:
            with pytest.raises(ApiError) as refused:
                await harness.run_events.append_events(
                    claim.ctx,
                    run,
                    claim.fencing,
                    [RunEventIn(type="run.llm_call.started", payload=payload)],
                )
            assert _codes(refused) == ("request.validation", 400), payload
            said = str(refused.value) + repr(refused.value.details)
            assert leak not in said and secret not in said
        assert not [e for e in await harness.events(run) if e.type == "run.llm_call.started"]

        # Control: a pinned model, and the pinned fallback of the pinned model, are kept whole.
        fallback = {
            "provider": "prv_backup",
            "requested_model": "planted-fallback",
            "fallback_of": "planted-model",
        }
        await harness.run_events.append_events(
            claim.ctx,
            run,
            claim.fencing,
            [
                RunEventIn(type="run.llm_call.started", payload=good),
                RunEventIn(type="run.llm_call.started", payload=fallback),
            ],
        )
        kept = [e for e in await harness.events(run) if e.type == "run.llm_call.started"]
        assert [e.payload for e in kept] == [{"run_id": run, **good}, {"run_id": run, **fallback}]

    async def test_llm_call_started_refused_for_a_run_that_pins_no_model(
        self, harness: M09Harness
    ) -> None:
        """Review round 2: with nothing pinned, nothing is platform-known, so nothing is stored."""
        run, claim = await _claimed(harness)
        with pytest.raises(ApiError) as refused:
            await harness.run_events.append_events(
                claim.ctx,
                run,
                claim.fencing,
                [
                    RunEventIn(
                        type="run.llm_call.started",
                        payload={"provider": "prv_planted", "requested_model": "planted-model"},
                    )
                ],
            )
        assert _codes(refused) == ("request.validation", 400)
        assert not [e for e in await harness.events(run) if e.type == "run.llm_call.started"]

    async def test_retention_change_pushes_expiry_to_files(self, harness: M09Harness) -> None:
        ended = await harness.start_diagnostic(actions=[SUCCEED])
        await harness.drive(ended)
        going = await harness.start_diagnostic(actions=[SLEEP])
        await harness.claim(going)
        ctx = await harness.context("A", "session", "admin")
        assert (await harness.settings.get_run_settings(ctx)).retention_days == (
            DEFAULT_RETENTION_DAYS
        )

        changed = await harness.settings.update_run_settings(ctx, RunSettings(retention_days=7))

        assert changed.retention_days == 7
        assert (await harness.settings.get_run_settings(ctx)).retention_days == 7
        pushed = [c for c in await harness.outward_calls() if c[1] == "set_owner_expiry"]
        assert [c[2] for c in pushed] == [ended]  # only the ended run has a retain_until

    # --- tenancy -----------------------------------------------------------------------------------

    async def test_suspended_tenant_runs_cancelled_waiting_kept(self, harness: M09Harness) -> None:
        ctx = await harness.context("A", "session", "admin")
        queued = await harness.start_diagnostic("A")
        running = await harness.start_diagnostic("A", actions=[SLEEP])
        claim = await harness.claim(running)
        await harness.box_reports.report_box_state(
            claim.ctx, running, claim.fencing, "started", None
        )
        waiting = await harness.start_diagnostic("A", actions=[SLEEP])
        await harness.claim(waiting)
        await harness.start_diagnostic("A", parent=waiting, awaited=True)
        assert (await harness.runs.get_run(ctx, waiting)).status == "waiting"
        elsewhere = await harness.start_diagnostic("B")

        await harness.apply_tenant_event("tenancy.tenant.suspended", "A")

        assert (await harness.runs.get_run(ctx, queued)).status == "cancelled"
        assert (await harness.runs.get_run(ctx, running)).status == "cancelled"
        kept = await harness.runs.get_run(ctx, waiting)
        assert (kept.status, kept.status_reason) == ("waiting", None)
        assert await harness.resume(waiting) is False  # it cannot resume while suspended
        b_ctx = await harness.context("B", "session", "admin")
        assert (await harness.runs.get_run(b_ctx, elsewhere)).status == "queued"

        await harness.apply_tenant_event("tenancy.tenant.reactivated", "A")
        assert await harness.resume(waiting) is True

    async def test_deleted_tenant_waiting_runs_cancelled_and_restore_resumes_nothing(
        self, harness: M09Harness
    ) -> None:
        ctx = await harness.context("A", "session", "admin")
        waiting = await harness.start_diagnostic("A", actions=[SLEEP])
        await harness.claim(waiting)
        await harness.start_diagnostic("A", parent=waiting, awaited=True)
        assert (await harness.runs.get_run(ctx, waiting)).status == "waiting"

        await harness.apply_tenant_event("tenancy.tenant.deleted", "A")

        deleted = await harness.runs.get_run(ctx, waiting)
        assert (deleted.status, deleted.status_reason) == ("cancelled", "tenant_deleted")

        await harness.apply_tenant_event("tenancy.tenant.restored", "A")
        assert (await harness.runs.get_run(ctx, waiting)).status == "cancelled"
        assert await harness.claim_all() == []  # restore switches no run back on

    # --- triggered starts --------------------------------------------------------------------------

    async def test_triggered_start_same_firing_key_same_run(self, harness: M09Harness) -> None:
        job = await harness.job_context("A")
        allocated = _run_id()

        first = await harness.triggered.start_triggered_run(
            job,
            "trg_planted",
            "firing-1",
            {"body": "hi"},
            TriggerLimits(),
            allocated,
            DIAGNOSTIC_TARGET,
            None,
        )
        again = await harness.triggered.start_triggered_run(
            job,
            "trg_planted",
            "firing-1",
            {"body": "hi"},
            TriggerLimits(),
            _run_id(),
            DIAGNOSTIC_TARGET,
            None,
        )
        other = await harness.triggered.start_triggered_run(
            job,
            "trg_planted",
            "firing-2",
            {"body": "hi"},
            TriggerLimits(),
            _run_id(),
            DIAGNOSTIC_TARGET,
            None,
        )

        assert (first.run_id, first.created) == (allocated, True)
        assert (again.run_id, again.created) == (allocated, False)
        assert other.run_id != allocated and other.created is True

        # Authentication comes before the idempotency lookup: a revoked credential replaying a
        # committed firing key is refused, not handed the run.
        await harness.revoke(job)
        with pytest.raises(ApiError) as refused:
            await harness.triggered.start_triggered_run(
                job,
                "trg_planted",
                "firing-1",
                {"body": "hi"},
                TriggerLimits(),
                _run_id(),
                DIAGNOSTIC_TARGET,
                None,
            )
        assert _codes(refused) == ("auth.unauthenticated", 401)

    async def test_triggered_start_sets_untrusted_input_seen(self, harness: M09Harness) -> None:
        job = await harness.job_context("A")
        started = await harness.triggered.start_triggered_run(
            job,
            "trg_planted",
            "firing-1",
            {"body": "<outside text>"},
            TriggerLimits(),
            _run_id(),
            DIAGNOSTIC_TARGET,
            None,
        )

        ctx = await harness.context("A", "session", "admin")
        run = await harness.runs.get_run(ctx, started.run_id)
        assert run.untrusted_input_seen is True
        assert run.trigger is not None and run.trigger["firing_key"] == "firing-1"
        # Control: a run started by a person has not seen outside text.
        by_hand = await harness.start_diagnostic("A")
        assert (await harness.runs.get_run(ctx, by_hand)).untrusted_input_seen is False

    async def test_triggered_start_refused_at_trigger_running_limit(
        self, harness: M09Harness
    ) -> None:
        job = await harness.job_context("A")
        limits = TriggerLimits(max_running=2)
        for n in range(2):
            await harness.triggered.start_triggered_run(
                job,
                "trg_planted",
                f"firing-{n}",
                {},
                limits,
                _run_id(),
                DIAGNOSTIC_TARGET,
                None,
            )

        with pytest.raises(ApiError) as refused:
            await harness.triggered.start_triggered_run(
                job,
                "trg_planted",
                "firing-over",
                {},
                limits,
                _run_id(),
                DIAGNOSTIC_TARGET,
                None,
            )
        assert _codes(refused) == ("run.trigger_limit_reached", 429)

        # Nothing committed, and another trigger is unaffected.
        assert await harness.triggered.get_triggered_run(job, "trg_planted", "firing-over") is None
        other_job = await harness.job_context("A", "trg_other")
        elsewhere = await harness.triggered.start_triggered_run(
            other_job,
            "trg_other",
            "firing-over",
            {},
            limits,
            _run_id(),
            DIAGNOSTIC_TARGET,
            None,
        )
        assert elsewhere.created is True

        # Authentication comes before the limit check: at the limit, a revoked credential is
        # 401, not 429.
        await harness.revoke(job)
        with pytest.raises(ApiError) as dead:
            await harness.triggered.start_triggered_run(
                job,
                "trg_planted",
                "firing-over",
                {},
                limits,
                _run_id(),
                DIAGNOSTIC_TARGET,
                None,
            )
        assert _codes(dead) == ("auth.unauthenticated", 401)

    async def test_get_triggered_run_returns_committed_run_or_none(
        self, harness: M09Harness
    ) -> None:
        job = await harness.job_context("A")
        assert await harness.triggered.get_triggered_run(job, "trg_planted", "firing-1") is None

        started = await harness.triggered.start_triggered_run(
            job,
            "trg_planted",
            "firing-1",
            {},
            TriggerLimits(),
            _run_id(),
            DIAGNOSTIC_TARGET,
            None,
        )
        found = await harness.triggered.get_triggered_run(job, "trg_planted", "firing-1")

        assert found is not None and found.run_id == started.run_id
        assert await harness.triggered.get_triggered_run(job, "trg_planted", "firing-2") is None
        assert await harness.triggered.get_triggered_run(job, "trg_other", "firing-1") is None

    async def test_get_triggered_run_none_after_revocation_stays_none_for_that_credential(
        self, harness: M09Harness
    ) -> None:
        revoked = await harness.job_context("A")
        await harness.revoke(revoked)

        with pytest.raises(ApiError) as refused:
            await harness.triggered.start_triggered_run(
                revoked,
                "trg_planted",
                "firing-1",
                {},
                TriggerLimits(),
                _run_id(),
                DIAGNOSTIC_TARGET,
                None,
            )
        assert _codes(refused) == ("auth.unauthenticated", 401)
        with pytest.raises(ApiError) as lookup:
            await harness.triggered.get_triggered_run(revoked, "trg_planted", "firing-1")
        assert _codes(lookup) == ("auth.unauthenticated", 401)

        # Only a start under a reopened firing's new credential can commit, and until it does
        # that credential reads None: nothing committed under the revoked one.
        reopened = await harness.job_context("A")
        assert (
            await harness.triggered.get_triggered_run(reopened, "trg_planted", "firing-1") is None
        )
        allocated = _run_id()
        started = await harness.triggered.start_triggered_run(
            reopened,
            "trg_planted",
            "firing-1",
            {},
            TriggerLimits(),
            allocated,
            DIAGNOSTIC_TARGET,
            None,
        )
        assert (started.run_id, started.created) == (allocated, True)
        found = await harness.triggered.get_triggered_run(reopened, "trg_planted", "firing-1")
        assert found is not None and found.run_id == allocated
        with pytest.raises(ApiError) as still:
            await harness.triggered.get_triggered_run(revoked, "trg_planted", "firing-1")
        assert _codes(still) == ("auth.unauthenticated", 401)

    async def test_fake_triggered_start_refused_after_firing_credential_revoked(
        self, harness: M09Harness
    ) -> None:
        job = await harness.job_context("A")
        await harness.revoke(job)
        ctx = await harness.context("A", "session", "admin")
        before = len((await harness.runs.list_runs(ctx, _no_filter(), _page())).items)

        with pytest.raises(ApiError) as refused:
            await harness.triggered.start_triggered_run(
                job,
                "trg_planted",
                "firing-1",
                {"body": "hi"},
                TriggerLimits(),
                _run_id(),
                DIAGNOSTIC_TARGET,
                None,
            )

        assert _codes(refused) == ("auth.unauthenticated", 401)  # never a silent success
        with pytest.raises(ApiError) as lookup:
            await harness.triggered.get_triggered_run(job, "trg_planted", "firing-1")
        assert _codes(lookup) == ("auth.unauthenticated", 401)
        fresh = await harness.job_context("A")
        assert await harness.triggered.get_triggered_run(fresh, "trg_planted", "firing-1") is None
        assert len((await harness.runs.list_runs(ctx, _no_filter(), _page())).items) == before

    async def test_trigger_response_timeout_returns_none_and_run_continues(
        self, harness: M09Harness
    ) -> None:
        job = await harness.job_context("A")
        started = await harness.triggered.start_triggered_run(
            job,
            "trg_planted",
            "firing-1",
            {},
            TriggerLimits(),
            _run_id(),
            DIAGNOSTIC_TARGET,
            None,
        )
        await harness.claim(started.run_id)
        await harness.time_out_responses()

        assert (
            await harness.triggered.await_trigger_response(job, "trg_planted", started.run_id, 1.0)
            is None
        )

        ctx = await harness.context("A", "session", "admin")
        assert (await harness.runs.get_run(ctx, started.run_id)).status not in (
            "succeeded",
            "failed",
            "cancelled",
            "timed_out",
        )
        await harness.respond(started.run_id, {"ok": True})
        answered = await harness.triggered.await_trigger_response(
            job, "trg_planted", started.run_id, 1.0
        )
        assert answered is not None and answered.body == {"ok": True}
        assert answered.headers == {}  # a reply that named no header carries none

    async def test_trigger_response_carries_allow_listed_headers_and_drops_the_rest(
        self, harness: M09Harness
    ) -> None:
        """oaf-kernel#229: a respond node's header mapping reaches the webhook handler, filtered.
        ``Content-Type`` and ``Cache-Control`` are the allow-list; every other header is dropped,
        and dropping one never refuses the reply."""
        job = await harness.job_context("A")
        started = await harness.triggered.start_triggered_run(
            job,
            "trg_planted",
            "firing-1",
            {},
            TriggerLimits(),
            _run_id(),
            DIAGNOSTIC_TARGET,
            None,
        )
        await harness.claim(started.run_id)
        await harness.respond(
            started.run_id,
            {"ok": True},
            headers={
                "Content-Type": "application/json",
                "Cache-Control": "no-store",
                "Set-Cookie": "session=planted",
                "X-Planted": "1",
            },
        )

        answered = await harness.triggered.await_trigger_response(
            job, "trg_planted", started.run_id, 1.0
        )
        assert answered is not None
        # The two allow-listed names, and no third: ``Set-Cookie`` is gone, by name and by value.
        assert answered.headers == {
            "content-type": "application/json",
            "cache-control": "no-store",
        }
        assert "session=planted" not in answered.headers.values()
        assert (answered.status, answered.body) == (200, {"ok": True})

        # Nothing but dropped headers is still an answer, not a refusal.
        await harness.respond(started.run_id, {"ok": True}, headers={"Set-Cookie": "s=1"})
        only_dropped = await harness.triggered.await_trigger_response(
            job, "trg_planted", started.run_id, 1.0
        )
        assert only_dropped is not None and only_dropped.headers == {}

    async def test_triggered_start_runs_the_targets_frozen_version(
        self, harness: M09Harness
    ) -> None:
        workflow, agent = "wf_" + "1" * 32, "agt_" + "1" * 32
        await harness.publish_workflow(workflow, 3)
        await harness.publish_agent(agent, 2)
        ctx = await harness.context("A", "session", "admin")

        payload = {"body": "<outside text>"}
        target = TriggerTarget(kind="workflow", id=workflow, version=3)
        job = await harness.job_context("A", "trg_wf", target)
        allocated = _run_id()
        started = await harness.triggered.start_triggered_run(
            job,
            "trg_wf",
            "firing-1",
            payload,
            TriggerLimits(),
            allocated,
            target,
            None,
        )
        assert (started.run_id, started.created) == (allocated, True)
        run = await harness.runs.get_run(ctx, allocated)
        assert run.definition == DefinitionRef(kind="workflow", id=workflow, version=3)
        assert run.kind == "workflow"
        # The firing payload is the workflow's input, unchanged: no diagnostic script around it.
        assert run.input == payload
        assert run.untrusted_input_seen is True
        assert run.trigger is not None and run.trigger["firing_key"] == "firing-1"
        # Same firing key, same run, whatever is published meanwhile.
        await harness.publish_workflow(workflow, 4)
        again = await harness.triggered.start_triggered_run(
            job,
            "trg_wf",
            "firing-1",
            payload,
            TriggerLimits(),
            _run_id(),
            target,
            None,
        )
        assert (again.run_id, again.created) == (allocated, False)

        agent_target = TriggerTarget(kind="agent", id=agent, version=2)
        agent_job = await harness.job_context("A", "trg_agent", agent_target)
        by_agent = await harness.triggered.start_triggered_run(
            agent_job,
            "trg_agent",
            "firing-1",
            {},
            TriggerLimits(),
            _run_id(),
            agent_target,
            None,
        )
        agent_run = await harness.runs.get_run(ctx, by_agent.run_id)
        assert agent_run.definition == DefinitionRef(kind="agent", id=agent, version=2)

        # Control: the diagnostic target still starts the built-in definition.
        diag_job = await harness.job_context("A", "trg_diag", DIAGNOSTIC_TARGET)
        diag = await harness.triggered.start_triggered_run(
            diag_job,
            "trg_diag",
            "firing-1",
            {},
            TriggerLimits(),
            _run_id(),
            DIAGNOSTIC_TARGET,
            None,
        )
        diag_run = await harness.runs.get_run(ctx, diag.run_id)
        assert diag_run.definition == DefinitionRef(kind="diagnostic", id="diagnostic", version=1)

    async def test_triggered_start_refuses_a_target_that_is_not_live(
        self, harness: M09Harness
    ) -> None:
        workflow, agent = "wf_" + "2" * 32, "agt_" + "2" * 32
        stopped, only_a = "wf_" + "3" * 32, "wf_" + "4" * 32
        await harness.publish_workflow(workflow, 2)
        await harness.publish_agent(agent, 2)
        await harness.publish_workflow(stopped, 1)
        await harness.stop_workflow(stopped)
        await harness.publish_workflow(only_a, 1)

        refusals = [
            # Live at another version: the trigger still names the old one.
            ("A", TriggerTarget(kind="workflow", id=workflow, version=1), "not_published"),
            ("A", TriggerTarget(kind="agent", id=agent, version=1), "not_published"),
            # Stopped: it exists, and no version of it is live.
            ("A", TriggerTarget(kind="workflow", id=stopped, version=1), "not_published"),
            # A workflow that does not exist, and one that is live only in another tenant: a
            # credential of tenant B never reaches tenant A's workflow, at its live version.
            ("A", TriggerTarget(kind="workflow", id="wf_" + "9" * 32, version=1), "not_found"),
            ("B", TriggerTarget(kind="workflow", id=only_a, version=1), "not_found"),
        ]
        for n, (tenant, target, code) in enumerate(refusals):
            # The trigger really pins the stale target, so the binding check passes and the
            # refusal is the definition's.
            caller = await harness.job_context(tenant, "trg_stale", target)
            allocated = _run_id()
            with pytest.raises(ApiError) as refused:
                await harness.triggered.start_triggered_run(
                    caller,
                    "trg_stale",
                    f"firing-{n}",
                    {},
                    TriggerLimits(),
                    allocated,
                    target,
                    None,
                )
            assert _codes(refused) == (
                f"run.definition_{code}",
                409 if code == "not_published" else 404,
            ), target
            # Nothing committed: the firing key has no run, so a later start may still commit.
            assert (
                await harness.triggered.get_triggered_run(caller, "trg_stale", f"firing-{n}")
                is None
            )

        # Control: once the trigger pins the live version, it starts.
        current = TriggerTarget(kind="workflow", id=workflow, version=2)
        job = await harness.job_context("A", "trg_stale", current)
        live = await harness.triggered.start_triggered_run(
            job,
            "trg_stale",
            "firing-0",
            {},
            TriggerLimits(),
            _run_id(),
            current,
            None,
        )
        assert live.created is True

    async def test_triggered_start_refuses_a_target_its_trigger_does_not_pin(
        self, harness: M09Harness
    ) -> None:
        """M9 resolves the trigger from the job's binding and starts only the target that trigger
        pins (oaf-kernel#216): a job for trigger A naming B's target, or any other live target of
        the tenant, starts nothing."""
        wf_a, wf_b = "wf_" + "5" * 32, "wf_" + "6" * 32
        await harness.publish_workflow(wf_a, 1)
        await harness.publish_workflow(wf_b, 1)
        pin_a = TriggerTarget(kind="workflow", id=wf_a, version=1)
        pin_b = TriggerTarget(kind="workflow", id=wf_b, version=1)
        job_a = await harness.job_context("A", "trg_a", pin_a)
        await harness.job_context("A", "trg_b", pin_b)

        attempts = [
            # Trigger A's own id, B's target: the request's target is not A's pin.
            ("trg_a", pin_b, "firing-1"),
            # The diagnostic target, live always, is still not what A pins.
            ("trg_a", DIAGNOSTIC_TARGET, "firing-2"),
            # B's id and B's target, under A's credential: the binding is A's.
            ("trg_b", pin_b, "firing-3"),
        ]
        for trigger, named, key in attempts:
            allocated = _run_id()
            with pytest.raises(ApiError) as refused:
                await harness.triggered.start_triggered_run(
                    job_a,
                    trigger,
                    key,
                    {},
                    TriggerLimits(),
                    allocated,
                    named,
                    None,
                )
            assert _codes(refused) == ("auth.forbidden", 403), (trigger, named)
            assert await harness.run_committed(allocated) is False

        # Control: A's own pin, under A's credential, starts.
        started = await harness.triggered.start_triggered_run(
            job_a,
            "trg_a",
            "firing-4",
            {},
            TriggerLimits(),
            _run_id(),
            pin_a,
            None,
        )
        assert started.created is True

    async def test_triggered_start_refuses_a_source_node_other_than_the_bound_one(
        self, harness: M09Harness
    ) -> None:
        """The start's ``source_node_id`` is checked against the bound trigger's row exactly as
        its target is (oaf-orchestrator#104): another node of the same workflow, a node where the
        row names none, and none where the row names one all start nothing."""
        workflow = "wf_" + "7" * 32
        await harness.publish_workflow(workflow, 1)
        pin = TriggerTarget(kind="workflow", id=workflow, version=1)
        on_node = await harness.job_context("A", "trg_hook", pin, source_node_id="webhook_1")
        no_node = await harness.job_context("A", "trg_plain", pin)

        attempts = [
            # The same workflow's other trigger node: the row's node is webhook_1.
            (on_node, "trg_hook", "schedule_1", "firing-1"),
            # None, where the row names a node.
            (on_node, "trg_hook", None, "firing-2"),
            # A node, where the row names none.
            (no_node, "trg_plain", "webhook_1", "firing-3"),
        ]
        for job, trigger, named, key in attempts:
            allocated = _run_id()
            with pytest.raises(ApiError) as refused:
                await harness.triggered.start_triggered_run(
                    job, trigger, key, {}, TriggerLimits(), allocated, pin, named
                )
            assert _codes(refused) == ("auth.forbidden", 403), (trigger, named)
            assert await harness.run_committed(allocated) is False
            # Nothing committed: the firing key is still free for the right start.
            assert await harness.triggered.get_triggered_run(job, trigger, key) is None

        # Controls: each row's own node, or its own None, starts.
        hooked = await harness.triggered.start_triggered_run(
            on_node, "trg_hook", "firing-1", {}, TriggerLimits(), _run_id(), pin, "webhook_1"
        )
        plain = await harness.triggered.start_triggered_run(
            no_node, "trg_plain", "firing-3", {}, TriggerLimits(), _run_id(), pin, None
        )
        assert hooked.created is True and plain.created is True

    async def test_triggered_run_records_the_bound_source_node_in_its_trigger_reference(
        self, harness: M09Harness
    ) -> None:
        """The run's trigger reference carries the row's node as ``node_id``, and leaves the key
        out for a trigger that names none, so ``Run.trigger`` stays a string map
        (oaf-orchestrator#104)."""
        workflow = "wf_" + "8" * 32
        await harness.publish_workflow(workflow, 1)
        ctx = await harness.context("A", "session", "admin")
        pin = TriggerTarget(kind="workflow", id=workflow, version=1)

        on_node = await harness.job_context("A", "trg_hook", pin, source_node_id="webhook_1")
        hooked = await harness.triggered.start_triggered_run(
            on_node, "trg_hook", "firing-1", {}, TriggerLimits(), _run_id(), pin, "webhook_1"
        )
        run = await harness.runs.get_run(ctx, hooked.run_id)
        assert run.trigger is not None
        assert run.trigger["node_id"] == "webhook_1"
        assert run.trigger["firing_key"] == "firing-1"

        no_node = await harness.job_context("A", "trg_diag", DIAGNOSTIC_TARGET)
        diag = await harness.triggered.start_triggered_run(
            no_node,
            "trg_diag",
            "firing-1",
            {},
            TriggerLimits(),
            _run_id(),
            DIAGNOSTIC_TARGET,
            None,
        )
        diag_run = await harness.runs.get_run(ctx, diag.run_id)
        assert diag_run.trigger is not None and "node_id" not in diag_run.trigger

    # --- the operation ledger -------------------------------------------------------------------

    async def test_ledger_key_stable_across_retries(self, harness: M09Harness) -> None:
        run, claim = await _claimed(harness)
        tool = await harness.add_tool("tool.planted.retried", approval_off=True, has_reconcile=True)
        first = await harness.ledger.begin_operation(claim.ctx, _intent(run, tool, claim.fencing))
        assert first.action == "proceed"

        await harness.kill_box(run)
        again = await harness.claim(run)
        assert again.fencing > claim.fencing
        second = await harness.ledger.begin_operation(again.ctx, _intent(run, tool, again.fencing))

        # Same (run, step, item) on the retry, so the same key and the same one entry.
        assert second.key == first.key
        assert second.action == "reconcile"
        # Another item of the same step is another operation.
        other = await harness.ledger.begin_operation(
            again.ctx, _intent(run, tool, again.fencing, item=1)
        )
        assert other.key != first.key and other.action == "proceed"

    async def test_ledger_succeeded_returns_stored_result(self, harness: M09Harness) -> None:
        run, claim = await _claimed(harness)
        tool = await harness.add_tool("tool.planted.once", approval_off=True)
        begun = await harness.ledger.begin_operation(claim.ctx, _intent(run, tool, claim.fencing))
        assert begun.action == "proceed"

        done = await harness.ledger.complete_operation(
            claim.ctx,
            begun.key,
            claim.fencing,
            OperationOutcome(state="succeeded", result={"receipt": "planted-1"}),
        )
        assert done.state == "succeeded"

        again = await harness.ledger.begin_operation(claim.ctx, _intent(run, tool, claim.fencing))

        assert again.action == "return_result"
        assert again.entry is not None and again.entry.result == {"receipt": "planted-1"}
        with pytest.raises(ApiError) as twice:
            await harness.ledger.complete_operation(
                claim.ctx,
                begun.key,
                claim.fencing,
                OperationOutcome(state="succeeded", result={"receipt": "planted-2"}),
            )
        assert _codes(twice) == ("run_operation.already_completed", 409)
        stored = await harness.ledger.get_operation(claim.ctx, begun.key)
        assert stored.result == {"receipt": "planted-1"}

    async def test_ledger_unknown_outcome_reconciles_before_retry(
        self, harness: M09Harness
    ) -> None:
        run, claim = await _claimed(harness)
        tool = await harness.add_tool(
            "tool.planted.reconcilable", approval_off=True, has_reconcile=True
        )
        begun = await harness.ledger.begin_operation(claim.ctx, _intent(run, tool, claim.fencing))
        assert begun.action == "proceed"
        # No reconcile was asked for, so there is no reconcile result to report.
        with pytest.raises(ApiError) as unasked:
            await harness.ledger.complete_operation(
                claim.ctx, begun.key, claim.fencing, OperationOutcome(state="reconciled")
            )
        assert _codes(unasked) == ("run_operation.already_completed", 409)

        await harness.kill_box(run)
        second = await harness.claim(run)
        decision = await harness.ledger.begin_operation(
            second.ctx, _intent(run, tool, second.fencing)
        )

        assert decision.action == "reconcile"
        assert decision.entry is not None and decision.entry.state == "outcome_unknown"

        # Not found: back to ``intended`` under the current fencing, so the call happens once.
        back = await harness.ledger.complete_operation(
            second.ctx, decision.key, second.fencing, OperationOutcome(state="reconciled")
        )
        assert back.state == "intended" and back.fencing == second.fencing
        retried = await harness.ledger.begin_operation(
            second.ctx, _intent(run, tool, second.fencing)
        )
        assert retried.action == "proceed"

        # Found: the entry is ``reconciled`` with the result, which the next call returns.
        await harness.kill_box(run)
        third = await harness.claim(run)
        assert (
            await harness.ledger.begin_operation(third.ctx, _intent(run, tool, third.fencing))
        ).action == "reconcile"
        found = await harness.ledger.complete_operation(
            third.ctx,
            decision.key,
            third.fencing,
            OperationOutcome(state="reconciled", result={"receipt": "planted-found"}),
        )
        assert found.state == "reconciled" and found.result == {"receipt": "planted-found"}
        last = await harness.ledger.begin_operation(third.ctx, _intent(run, tool, third.fencing))
        assert last.action == "return_result"
        assert last.entry is not None and last.entry.result == {"receipt": "planted-found"}

        # A takeover of a live claim is an unknown outcome too: reconcile, never a retry.
        item = await harness.ledger.begin_operation(
            third.ctx, _intent(run, tool, third.fencing, item=1)
        )
        assert item.action == "proceed"
        taken = await harness.reclaim(run)
        after = await harness.ledger.begin_operation(
            taken.ctx, _intent(run, tool, taken.fencing, item=1)
        )
        assert after.action == "reconcile" and after.key == item.key
        assert after.entry is not None and after.entry.state == "outcome_unknown"

    async def test_ledger_unknown_outcome_without_reconcile_waits_for_person(
        self, harness: M09Harness
    ) -> None:
        ctx = await harness.context("A", "session", "admin")
        tool = await harness.add_tool("tool.planted.plain", approval_off=True)
        run, claim = await _claimed(harness)
        assert (
            await harness.ledger.begin_operation(claim.ctx, _intent(run, tool, claim.fencing))
        ).action == "proceed"

        await harness.kill_box(run)
        second = await harness.claim(run)
        waiting = await harness.ledger.begin_operation(
            second.ctx, _intent(run, tool, second.fencing)
        )

        # No reconcile operation, so a person decides. Never an automatic retry.
        assert waiting.action == "await_approval"
        assert waiting.entry is not None and waiting.entry.state == "outcome_unknown"
        assert waiting.pending_action_id is not None
        action = await harness.pending.get_pending_action(ctx, waiting.pending_action_id)
        assert action.kind == "unknown_outcome"
        assert (action.ledger_key, action.created_by_kind) == (waiting.key, "run")
        assert action.tool_id == tool.tool_id  # oaf-orchestrator#76
        assert action.created_by_run == run and action.created_by_subject is None
        assert (await harness.runs.get_run(ctx, run)).status == "waiting"
        # Approve means "send it again".
        await harness.pending.answer_pending_action(
            ctx, action.id, PendingActionAnswer(decision="approve")
        )
        assert (await harness.runs.get_run(ctx, run)).status == "queued"
        third = await harness.claim(run)
        assert (
            await harness.ledger.begin_operation(third.ctx, _intent(run, tool, third.fencing))
        ).action == "proceed"
        # The tool has no reconcile operation, so the box has no reconcile result to report.
        with pytest.raises(ApiError) as no_reconcile:
            await harness.ledger.complete_operation(
                third.ctx, waiting.key, third.fencing, OperationOutcome(state="reconciled")
            )
        assert _codes(no_reconcile) == ("run_operation.already_completed", 409)

        # One approval allows one retry: a second unknown outcome waits for a person again.
        await harness.ledger.complete_operation(
            third.ctx, waiting.key, third.fencing, OperationOutcome(state="outcome_unknown")
        )
        again = await harness.ledger.begin_operation(third.ctx, _intent(run, tool, third.fencing))
        assert again.action == "await_approval" and again.key == waiting.key
        assert again.pending_action_id is not None and again.pending_action_id != action.id
        assert (await harness.runs.get_run(ctx, run)).status == "waiting"

        # Reject means "do not retry": the engine turns it into a tool error.
        other, oclaim = await _claimed(harness)
        await harness.ledger.begin_operation(oclaim.ctx, _intent(other, tool, oclaim.fencing))
        await harness.kill_box(other)
        onext = await harness.claim(other)
        refused = await harness.ledger.begin_operation(
            onext.ctx, _intent(other, tool, onext.fencing)
        )
        assert refused.pending_action_id is not None
        await harness.pending.answer_pending_action(
            ctx, refused.pending_action_id, PendingActionAnswer(decision="reject")
        )
        olast = await harness.claim(other)
        assert (
            await harness.ledger.begin_operation(olast.ctx, _intent(other, tool, olast.fencing))
        ).action == "rejected"

    async def test_ledger_a_completed_unknown_outcome_proceeds_only_after_a_reconcile_or_an_approval(  # noqa: E501
        self, harness: M09Harness
    ) -> None:
        """OpenAgenticFramework#629: ``outcome_unknown`` is one state however the entry reached it.
        Here a **box** completed it, and the same claim asks again."""
        ctx = await harness.context("A", "session", "admin")
        unknown = OperationOutcome(state="outcome_unknown")

        async def lost(run: str, claim: Any, tool: ToolPin) -> LedgerDecision:
            """Begin, complete ``outcome_unknown`` and ask again, all under one claim."""
            intent = _intent(run, tool, claim.fencing)
            begun = await harness.ledger.begin_operation(claim.ctx, intent)
            assert begun.action == "proceed"
            done = await harness.ledger.complete_operation(
                claim.ctx, begun.key, claim.fencing, unknown
            )
            assert done.state == "outcome_unknown"
            asked = await harness.ledger.begin_operation(claim.ctx, intent)
            assert asked.key == begun.key
            assert asked.entry is not None and asked.entry.state == "outcome_unknown"
            return asked

        # A keyed tool with a reconcile operation: reconcile, and again until it reports.
        keyed = await harness.add_tool(
            "tool.planted.keyed",
            approval_off=True,
            has_reconcile=True,
            accepts_idempotency_key=True,
        )
        run, claim = await _claimed(harness)
        asked = await lost(run, claim, keyed)
        assert asked.action == "reconcile"
        intent = _intent(run, keyed, claim.fencing)
        assert (await harness.ledger.begin_operation(claim.ctx, intent)).action == "reconcile"
        # Only the reconcile settles it: a plain report is refused and changes nothing.
        with pytest.raises(ApiError) as late:
            await harness.ledger.complete_operation(
                claim.ctx, asked.key, claim.fencing, OperationOutcome(state="succeeded", result={})
            )
        assert _codes(late) == ("run_operation.already_completed", 409)
        back = await harness.ledger.complete_operation(
            claim.ctx, asked.key, claim.fencing, OperationOutcome(state="reconciled")
        )
        assert back.state == "intended"  # never happened
        assert (await harness.ledger.begin_operation(claim.ctx, intent)).action == "proceed"

        # A reconcile operation but no key: this claim's call may still be in flight, so "not
        # found" proves nothing and a person is asked.
        unkeyed = await harness.add_tool("tool.planted.unkeyed", approval_off=True)
        looked = await harness.add_tool(
            "tool.planted.lookup", approval_off=True, has_reconcile=True
        )
        for tool in (looked, unkeyed):
            run, claim = await _claimed(harness)
            asked = await lost(run, claim, tool)
            assert asked.action == "await_approval", tool.tool_id
            assert asked.pending_action_id is not None
            action = await harness.pending.get_pending_action(ctx, asked.pending_action_id)
            assert (action.kind, action.ledger_key) == ("unknown_outcome", asked.key)
            # Approved: one proceed, under the next claim, and the approval is spent.
            await harness.pending.answer_pending_action(
                ctx, action.id, PendingActionAnswer(decision="approve")
            )
            following = await harness.claim(run)
            again = await lost(run, following, tool)
            assert again.action == "await_approval"
            assert again.pending_action_id is not None and again.pending_action_id != action.id
            # Declined: ``rejected`` from then on, and the entry stays ``outcome_unknown``.
            await harness.pending.answer_pending_action(
                ctx, again.pending_action_id, PendingActionAnswer(decision="reject")
            )
            last = await harness.claim(run)
            for _ in range(2):
                refused = await harness.ledger.begin_operation(
                    last.ctx, _intent(run, tool, last.fencing)
                )
                assert refused.action == "rejected"
                assert refused.entry is not None and refused.entry.state == "outcome_unknown"
            with pytest.raises(ApiError) as overwritten:
                await harness.ledger.complete_operation(
                    last.ctx, again.key, last.fencing, OperationOutcome(state="failed")
                )
            assert _codes(overwritten) == ("run_operation.already_completed", 409)

        # While the action is open the same question carries the same action, never a second one.
        # Only a box that is kept while it waits can ask again (a resumable one was stopped).
        await harness.set_engine_can_resume(False)
        run, claim = await _claimed(harness)
        asked = await lost(run, claim, unkeyed)
        assert asked.action == "await_approval"
        repeat = await harness.ledger.begin_operation(
            claim.ctx, _intent(run, unkeyed, claim.fencing)
        )
        assert (repeat.action, repeat.pending_action_id) == (
            "await_approval",
            asked.pending_action_id,
        )
        opened = await harness.pending.list_pending_actions(
            ctx, PendingActionFilter(run_id=run), PageParams(limit=100)
        )
        assert [a.id for a in opened.items] == [asked.pending_action_id]

    async def test_ledger_rejects_stale_fencing(self, harness: M09Harness) -> None:
        run, claim = await _claimed(harness)
        tool = await harness.add_tool("tool.planted.fenced", approval_off=True)
        begun = await harness.ledger.begin_operation(claim.ctx, _intent(run, tool, claim.fencing))
        taken = await harness.reclaim(run)
        assert taken.fencing > claim.fencing

        # The new claim's credential, the old claim's generation (ADR 0013 condition (c)).
        with pytest.raises(ApiError) as beginning:
            await harness.ledger.begin_operation(taken.ctx, _intent(run, tool, claim.fencing))
        assert _codes(beginning) == ("run_operation.stale_fencing", 409)
        with pytest.raises(ApiError) as completing:
            await harness.ledger.complete_operation(
                taken.ctx,
                begun.key,
                claim.fencing,
                OperationOutcome(state="succeeded", result={"receipt": "planted"}),
            )
        assert _codes(completing) == ("run_operation.stale_fencing", 409)

        # The superseded box may have made the call: a takeover never retries it on its own.
        ctx = await harness.context("A", "session", "admin")
        current = await harness.ledger.begin_operation(taken.ctx, _intent(run, tool, taken.fencing))
        assert current.action == "await_approval" and current.key == begun.key
        assert current.entry is not None and current.entry.state == "outcome_unknown"
        assert current.pending_action_id is not None
        unknown = await harness.pending.get_pending_action(ctx, current.pending_action_id)
        assert (unknown.kind, unknown.ledger_key) == ("unknown_outcome", begun.key)

    # --- the one approval gate ------------------------------------------------------------------

    async def test_write_act_after_untrusted_input_needs_approval(
        self, harness: M09Harness
    ) -> None:
        ctx = await harness.context("A", "session", "admin")
        tool = await harness.add_tool(
            "tool.planted.offuntiluntrusted", approval_off=True, safe_after_untrusted=False
        )
        clean, first = await _claimed(harness)
        assert (
            await harness.ledger.begin_operation(first.ctx, _intent(clean, tool, first.fencing))
        ).action == "proceed"

        # A triggered start is phase 2's one source of outside text (plan gap G31).
        run, claim = await _triggered_claimed(harness, "untrusted")
        assert (await harness.runs.get_run(ctx, run)).untrusted_input_seen is True

        decision = await harness.ledger.begin_operation(
            claim.ctx, _intent(run, tool, claim.fencing)
        )

        assert decision.action == "await_approval" and decision.pending_action_id is not None
        assert decision.entry is None  # nothing recorded: the call has not been made

    async def test_one_approval_gate_creates_tool_approval_in_begin_operation(
        self, harness: M09Harness
    ) -> None:
        ctx = await harness.context("A", "session", "admin")
        run, claim = await _claimed(harness)
        tool = await harness.add_tool("tool.planted.act")  # approval on: a write_act always waits

        decision = await harness.ledger.begin_operation(
            claim.ctx, _intent(run, tool, claim.fencing)
        )

        assert decision.action == "await_approval"
        assert decision.entry is None and decision.pending_action_id is not None
        action = await harness.pending.get_pending_action(ctx, decision.pending_action_id)
        assert action.kind == "tool_approval"
        assert action.created_by_kind == "run" and action.created_by_subject is None
        assert (action.created_by_run, action.ledger_key) == (run, decision.key)
        # The tool it asks about, so a client can say so in its reader's language
        # (oaf-orchestrator#76); the list carries it too.
        assert action.tool_id == tool.tool_id
        listed = await harness.pending.list_pending_actions(
            ctx, PendingActionFilter(kind="tool_approval", run_id=run), _page()
        )
        assert [(a.id, a.tool_id) for a in listed.items] == [(action.id, tool.tool_id)]
        assert (await harness.runs.get_run(ctx, run)).status == "waiting"

        await harness.pending.answer_pending_action(
            ctx, action.id, PendingActionAnswer(decision="approve")
        )
        resumed = await harness.claim(run)

        # The approval is for the call it was shown: not another tool, not other arguments.
        other_tool = await harness.add_tool("tool.planted.otheract")
        for changed in (
            _intent(run, other_tool, resumed.fencing),
            _intent(run, tool, resumed.fencing, args="sha256:planted-other-args"),
        ):
            with pytest.raises(ApiError) as mismatch:
                await harness.ledger.begin_operation(resumed.ctx, changed)
            assert _codes(mismatch) == ("run_operation.intent_mismatch", 409)

        proceeded = await harness.ledger.begin_operation(
            resumed.ctx, _intent(run, tool, resumed.fencing)
        )

        assert proceeded.action == "proceed" and proceeded.key == decision.key
        assert (await harness.ledger.get_operation(resumed.ctx, decision.key)).state == "intended"

    async def test_tool_approval_shows_its_approver_the_call_it_gates(
        self, harness: M09Harness
    ) -> None:
        """OpenAgenticFramework#27: the call shown is the one the approval is bound to, and only
        a credential that may read the run's events reads it."""
        ctx = await harness.context("A", "session", "admin")
        run, claim = await _claimed(harness)
        tool = await harness.add_tool("tool.planted.send")
        credential = f"oafr_ten_{'0' * 32}_{'a' * 64}"
        # A number no double holds exactly: shown as sent, it keeps every digit.
        args = {"to": "planted@example.com", "channel": 1234567890123456789, "auth": credential}
        intent = _calling(run, tool, claim.fencing, args)

        decision = await harness.ledger.begin_operation(claim.ctx, intent)

        assert decision.action == "await_approval" and decision.pending_action_id is not None
        action = await harness.pending.get_pending_action(ctx, decision.pending_action_id)
        call = action.proposed_call
        assert call is not None
        assert (call.tool_id, call.schema_version) == (tool.tool_id, tool.schema_version)
        assert call.args_digest == intent.args_digest
        assert '"channel":1234567890123456789' in call.arguments
        assert '"to":"planted@example.com"' in call.arguments
        # A platform credential is masked, as it is in the run's events, and the call says so.
        assert call.masked and credential not in call.arguments
        assert '"auth":"[secret]"' in call.arguments

        # Never in a list, nor through a chat or email link (which reads no event).
        listed = await harness.pending.list_pending_actions(
            ctx, PendingActionFilter(run_id=run), _page()
        )
        assert [(a.id, a.proposed_call) for a in listed.items] == [(action.id, None)]
        link = await harness.approval_link(
            action.id, await harness.context("A", "session", "builder")
        )
        through_link = await harness.pending.get_pending_action(link, action.id)
        assert through_link.id == action.id and through_link.proposed_call is None
        for shown in (through_link, *listed.items):
            assert "planted@example.com" not in shown.model_dump_json()
        # Nor does an event M9 writes about it carry an argument.
        for event in await harness.events(run):
            assert "planted@example.com" not in str(event.payload)

        # Kept until the approval is used, then gone with the stored call.
        approved = await harness.pending.answer_pending_action(
            ctx, action.id, PendingActionAnswer(decision="approve")
        )
        assert approved.proposed_call == call
        resumed = await harness.claim(run)
        # Nor to the run itself, whose call it is: it asks ``getOperation``.
        own = await harness.pending.get_pending_action(resumed.ctx, action.id)
        assert own.proposed_call is None and "proposed_call" not in own.model_dump()
        again = await harness.ledger.begin_operation(
            resumed.ctx, _calling(run, tool, resumed.fencing, args)
        )
        assert again.action == "proceed"
        used = await harness.pending.get_pending_action(ctx, action.id)
        assert used.status == "approved" and used.proposed_call is None

    async def test_tool_approval_shows_no_call_its_run_does_not_keep(
        self, harness: M09Harness
    ) -> None:
        """OpenAgenticFramework#27: a summary-only run keeps no arguments, so its card has none;
        nor has the card of an engine that sent no call. The control is the same call kept."""
        ctx = await harness.context("A", "session", "admin")
        tool = await harness.add_tool("tool.planted.send")
        shown = []
        for summary_only, sent in ((True, True), (False, False), (False, True)):
            run = await harness.start_diagnostic(actions=[SLEEP], summary_only=summary_only)
            claim = await harness.claim(run)
            await harness.box_reports.report_box_state(
                claim.ctx, run, claim.fencing, "started", None
            )
            intent = _calling(run, tool, claim.fencing, {"to": "planted@example.com"})
            if not sent:
                intent = intent.model_copy(update={"proposed_call": None})
            decision = await harness.ledger.begin_operation(claim.ctx, intent)
            assert decision.pending_action_id is not None
            action = await harness.pending.get_pending_action(ctx, decision.pending_action_id)
            assert action.tool_id == tool.tool_id
            shown.append(action.proposed_call is not None)
        assert shown == [False, False, True]

    async def test_rejected_tool_approval_returns_rejected_decision(
        self, harness: M09Harness
    ) -> None:
        ctx = await harness.context("A", "session", "admin")
        tool = await harness.add_tool("tool.planted.act")
        run, claim = await _claimed(harness)
        decision = await harness.ledger.begin_operation(
            claim.ctx, _intent(run, tool, claim.fencing)
        )
        assert decision.pending_action_id is not None

        await harness.pending.answer_pending_action(
            ctx, decision.pending_action_id, PendingActionAnswer(decision="reject")
        )
        again = await harness.claim(run)
        after = await harness.ledger.begin_operation(again.ctx, _intent(run, tool, again.fencing))

        assert after.action == "rejected"
        assert after.entry is None  # the call never happened
        assert after.pending_action_id == decision.pending_action_id

        # An expired approval is a rejection too: a timeout is never a yes.
        other, oclaim = await _claimed(harness)
        waiting = await harness.ledger.begin_operation(
            oclaim.ctx, _intent(other, tool, oclaim.fencing)
        )
        assert waiting.pending_action_id is not None
        expired = await harness.expire(waiting.pending_action_id)
        assert expired.status == "expired" and expired.answered_by_kind == "deadline"
        onext = await harness.claim(other)
        assert (
            await harness.ledger.begin_operation(onext.ctx, _intent(other, tool, onext.fencing))
        ).action == "rejected"

    # --- pending actions ------------------------------------------------------------------------

    async def test_run_cannot_create_tool_approval_or_unknown_outcome_directly(
        self, harness: M09Harness
    ) -> None:
        ctx = await harness.context("A", "session", "admin")
        run, claim = await _claimed(harness)
        ledger_kinds: tuple[PendingActionKind, ...] = ("tool_approval", "unknown_outcome")

        for kind in ledger_kinds:
            for caller in (claim.ctx, ctx):
                with pytest.raises(ApiError) as refused:
                    await harness.pending.create_pending_action(
                        caller, _create(kind, run_id=run, step_id="step-1")
                    )
                assert _codes(refused) == ("pending_action.kind_not_allowed", 403)

        # Nor may a run create an action for a run that is not its own.
        somebody_elses = await harness.start_diagnostic("A", actions=[SLEEP])
        with pytest.raises(ApiError) as other_run:
            await harness.pending.create_pending_action(
                claim.ctx, _create("workflow_approval", run_id=somebody_elses, step_id="step-1")
            )
        assert _codes(other_run) == ("auth.forbidden", 403)

    async def test_pending_action_answered_once(self, harness: M09Harness) -> None:
        ctx = await harness.context("A", "session", "admin")
        run, claim = await _claimed(harness)
        created = await harness.pending.create_pending_action(
            claim.ctx, _create("workflow_approval", run_id=run, step_id="step-1")
        )

        assert created.tool_id is None  # not a ledger kind: no tool (oaf-orchestrator#76)
        answered = await harness.pending.answer_pending_action(
            ctx, created.id, PendingActionAnswer(decision="approve", comment="planted")
        )
        assert answered.status == "approved" and answered.answered_by_kind == "session"

        with pytest.raises(ApiError) as twice:
            await harness.pending.answer_pending_action(
                ctx, created.id, PendingActionAnswer(decision="reject")
            )
        assert _codes(twice) == ("pending_action.already_answered", 409)
        anyone_else = await harness.context("A", "api_key")
        with pytest.raises(ApiError) as also:
            await harness.pending.answer_pending_action(
                anyone_else, created.id, PendingActionAnswer(decision="approve")
            )
        assert _codes(also) == ("pending_action.already_answered", 409)
        read_back = await harness.pending.get_pending_action(ctx, created.id)
        assert (read_back.status, read_back.comment) == ("approved", "planted")

    async def test_pending_action_creator_cannot_answer(self, harness: M09Harness) -> None:
        """A person-created action: the creator rule compares the answering subject with
        ``created_by_subject`` and refuses only there (ruling R12)."""
        creator = await harness.context("A", "session", "admin")
        run, _ = await _claimed(harness)
        created = await harness.pending.create_pending_action(
            creator, _create("form", run_id=run, form_schema={"type": "object"})
        )
        assert created.created_by_kind == "session"
        assert created.created_by_subject == creator.actor.id

        with pytest.raises(ApiError) as mine:
            await harness.pending.answer_pending_action(
                creator, created.id, PendingActionAnswer(decision="approve")
            )
        assert _codes(mine) == ("pending_action.self_answer", 403)

        # Another person, under the same credential kind: the rule compares subjects, not kinds.
        somebody_else = await harness.context("A", "session", "builder")
        assert somebody_else.credential == creator.credential
        assert somebody_else.actor.id != creator.actor.id
        answered = await harness.pending.answer_pending_action(
            somebody_else, created.id, PendingActionAnswer(decision="approve")
        )
        assert answered.status == "approved"
        assert answered.answered_by is not None
        assert answered.answered_by.id != creator.actor.id

    async def test_starter_may_answer_action_created_by_their_run(
        self, harness: M09Harness
    ) -> None:
        """Fix I5: a run-created action has the run as its creator, so the person who started the
        run may answer it; the run's own credential never can."""
        starter = await harness.context("A", "session", "admin")
        run = await harness.start_diagnostic("A", actions=[SLEEP])
        assert (await harness.runs.get_run(starter, run)).started_by.id == starter.actor.id
        claim = await harness.claim(run)
        created = await harness.pending.create_pending_action(
            claim.ctx, _create("workflow_approval", run_id=run, step_id="step-1")
        )
        assert created.created_by_kind == "run" and created.created_by_subject is None
        assert created.created_by_run == run
        assert (await harness.runs.get_run(starter, run)).status == "waiting"

        answered = await harness.pending.answer_pending_action(
            starter, created.id, PendingActionAnswer(decision="approve")
        )

        assert answered.status == "approved" and answered.answered_by_kind == "session"
        assert (await harness.runs.get_run(starter, run)).status == "queued"

    async def test_run_credential_cannot_answer_any_pending_action(
        self, harness: M09Harness
    ) -> None:
        ctx = await harness.context("A", "session", "admin")
        waiting_run, _ = await _claimed(harness)
        theirs = await harness.pending.create_pending_action(
            ctx, _create("form", run_id=waiting_run, form_schema={"type": "object"})
        )

        run, box = await _claimed(harness)
        with pytest.raises(ApiError) as refused:
            await harness.pending.answer_pending_action(
                box.ctx, theirs.id, PendingActionAnswer(decision="approve")
            )
        assert _codes(refused) == ("auth.forbidden", 403)
        assert (await harness.pending.get_pending_action(ctx, theirs.id)).status == "open"

        # Nor its own, which is how the assistant can never approve its own change (R12).
        own = await harness.pending.create_pending_action(
            box.ctx, _create("workflow_approval", run_id=run, step_id="step-1")
        )
        assert await harness.resume(run) is True
        mine = await harness.claim(run)
        with pytest.raises(ApiError) as its_own:
            await harness.pending.answer_pending_action(
                mine.ctx, own.id, PendingActionAnswer(decision="approve")
            )
        assert _codes(its_own) == ("auth.forbidden", 403)
        assert (await harness.pending.get_pending_action(ctx, own.id)).status == "open"

    async def test_approval_link_answers_only_its_pending_action(self, harness: M09Harness) -> None:
        """R16 and oaf-api#495: a link answers the one pending action it was sent for, as its
        recipient. M9 resolves the credential with M1 and the resolution names the operation it is
        serving (``ANSWER_OPERATIONS``): the action alone does not say whether this is an approve,
        a reject or something else that checks ``pending_action.answer``, so a resolution that
        carries no operation admits no link at all. Here one link answers its own action and is
        refused for every other action and every other operation. It may also read its own action
        while that action is open (oaf-kernel#220, ``APPROVAL_LINK_READ_OPERATIONS``), so the
        approval page can show what it asks; the read spends nothing.
        """
        admin = await harness.context("A", "session", "admin")
        recipient = await harness.context("A", "session", "builder")
        run, claim = await _claimed(harness)
        mine = await harness.pending.create_pending_action(
            claim.ctx, _create("workflow_approval", run_id=run, step_id="step-1")
        )
        # A second action of the same tenant, on its own run: the one this link may not answer.
        elsewhere_run, elsewhere_claim = await _claimed(harness)
        other = await harness.pending.create_pending_action(
            elsewhere_claim.ctx,
            _create("workflow_approval", run_id=elsewhere_run, step_id="step-1"),
        )
        link = await harness.approval_link(mine.id, recipient)
        assert link.credential == "approval_link"
        assert link.actor.id == recipient.actor.id  # it answers as its recipient, never as M13

        # Never another pending action of the same tenant, however it is asked for.
        for decision in ANSWER_OPERATIONS:
            with pytest.raises(ApiError) as not_mine:
                await harness.pending.answer_pending_action(
                    link, other.id, PendingActionAnswer(decision=decision)
                )
            assert _codes(not_mine) == ("auth.forbidden", 403)

        # Never another operation: a form submit is neither approve nor reject, so the credential
        # is refused before the form is looked at; listing and creating do not admit the kind at
        # all, and reading admits only its own action (oaf-kernel#220).
        with pytest.raises(ApiError) as submitted:
            await harness.pending.answer_pending_action(
                link, mine.id, PendingActionAnswer(decision="submit", form_values={})
            )
        assert _codes(submitted) == ("auth.forbidden", 403)
        with pytest.raises(ApiError) as read_other:
            await harness.pending.get_pending_action(link, other.id)
        assert _codes(read_other) == ("auth.forbidden", 403)
        with pytest.raises(ApiError) as listed:
            await harness.pending.list_pending_actions(
                link, PendingActionFilter(), PageParams(limit=10)
            )
        assert _codes(listed) == ("auth.forbidden", 403)
        with pytest.raises(ApiError) as created:
            await harness.pending.create_pending_action(
                link, _create("form", run_id=run, form_schema={"type": "object"})
            )
        assert _codes(created) == ("auth.forbidden", 403)

        # Its own action, read first: what the approval page shows. Reading twice spends nothing.
        for _ in range(2):
            shown = await harness.pending.get_pending_action(link, mine.id)
            assert (shown.id, shown.status) == (mine.id, "open")

        # Its own action, end to end: approved under the link's own credential, by its recipient.
        # It follows four refusals and two reads, so none of those used the link up.
        answered = await harness.pending.answer_pending_action(
            link, mine.id, PendingActionAnswer(decision="approve", comment="planted")
        )
        assert answered.status == "approved" and answered.answered_by_kind == "approval_link"
        assert answered.answered_by is not None
        assert answered.answered_by.id == recipient.actor.id
        assert (await harness.pending.get_pending_action(admin, mine.id)).comment == "planted"

        # Once: the action is answered, so M9 refuses a second answer before the credential is
        # weighed at all -- the same code any twice-answered action gives. That the link itself is
        # now spent is M1's half of R16, which M1's own suite measures.
        for again in ANSWER_OPERATIONS:
            with pytest.raises(ApiError) as twice:
                await harness.pending.answer_pending_action(
                    link, mine.id, PendingActionAnswer(decision=again)
                )
            assert _codes(twice) == ("pending_action.already_answered", 409)
        # Nor does it read its action any more: a link reads only an action still open.
        with pytest.raises(ApiError) as read_answered:
            await harness.pending.get_pending_action(link, mine.id)
        assert _codes(read_answered) == ("auth.forbidden", 403)
        # And nothing else moved: the action this link may not answer is still open, and the run
        # waiting on that one is still waiting.
        assert (await harness.pending.get_pending_action(admin, other.id)).status == "open"
        assert (await harness.runs.get_run(admin, elsewhere_run)).status == "waiting"

    async def test_pending_action_deadline_applies_its_outcome(self, harness: M09Harness) -> None:
        ctx = await harness.context("A", "session", "admin")
        later = await harness.now() + timedelta(hours=1)
        run, claim = await _claimed(harness)

        # "A timeout is never a yes": a run may name only reject or fail_run (ruling R25).
        with pytest.raises(ApiError) as not_allowed:
            await harness.pending.create_pending_action(
                claim.ctx,
                _create(
                    "workflow_approval",
                    run_id=run,
                    step_id="step-1",
                    deadline=later,
                    deadline_outcome="approve",
                ),
            )
        assert _codes(not_allowed) == ("pending_action.deadline_outcome_not_allowed", 403)

        rejecting = await harness.pending.create_pending_action(
            claim.ctx,
            _create(
                "workflow_approval",
                run_id=run,
                step_id="step-1",
                deadline=later,
                deadline_outcome="reject",
            ),
        )
        applied = await harness.expire(rejecting.id)
        assert applied.status == "rejected" and applied.answered_by_kind == "deadline"
        assert (await harness.runs.get_run(ctx, run)).status == "queued"

        doomed, dclaim = await _claimed(harness)
        failing = await harness.pending.create_pending_action(
            dclaim.ctx,
            _create(
                "workflow_approval",
                run_id=doomed,
                step_id="step-1",
                deadline=later,
                deadline_outcome="fail_run",
            ),
        )
        ended = await harness.expire(failing.id)
        assert ended.status == "expired" and ended.answered_by_kind == "deadline"
        assert (await harness.runs.get_run(ctx, doomed)).status == "failed"

        # A person's own action may still name approve; its answer is still by ``deadline``.
        theirs = await harness.pending.create_pending_action(
            ctx,
            _create(
                "form",
                form_schema={"type": "object"},
                deadline=later,
                deadline_outcome="approve",
            ),
        )
        by_deadline = await harness.expire(theirs.id)
        assert by_deadline.status == "approved" and by_deadline.answered_by_kind == "deadline"

    async def test_approval_resumes_waiting_run_in_fresh_box(self, harness: M09Harness) -> None:
        ctx = await harness.context("A", "session", "admin")
        run, claim = await _claimed(harness)
        first_box = await harness.box_of(run)
        assert first_box is not None
        tool = await harness.add_tool("tool.planted.act")

        decision = await harness.ledger.begin_operation(
            claim.ctx, _intent(run, tool, claim.fencing)
        )
        assert decision.pending_action_id is not None

        # A resumable engine's wait holds no box, no claim and no credential.
        assert (await harness.runs.get_run(ctx, run)).status == "waiting"
        assert await harness.box_of(run) is None
        assert await harness.credential_of(run) is None
        assert await harness.credential_live(claim.ctx) is False

        await harness.pending.answer_pending_action(
            ctx, decision.pending_action_id, PendingActionAnswer(decision="approve")
        )
        assert (await harness.runs.get_run(ctx, run)).status == "queued"

        fresh = await harness.claim(run)
        assert fresh.fencing > claim.fencing
        await harness.box_reports.report_box_state(fresh.ctx, run, fresh.fencing, "started", None)
        second_box = await harness.box_of(run)

        assert second_box is not None and second_box != first_box

    async def test_begin_operation_after_approval_is_answered_from_ledger_state_not_replayed(
        self, harness: M09Harness
    ) -> None:
        """Review round 1: ``begin_operation``'s idempotency key includes the entry's state, so the
        box's second call is answered from the ledger now, never replayed from the first reply."""
        ctx = await harness.context("A", "session", "admin")
        run, claim = await _claimed(harness)
        tool = await harness.add_tool("tool.planted.act")
        first = await harness.ledger.begin_operation(claim.ctx, _intent(run, tool, claim.fencing))
        assert first.action == "await_approval" and first.pending_action_id is not None

        await harness.pending.answer_pending_action(
            ctx, first.pending_action_id, PendingActionAnswer(decision="approve")
        )
        resumed = await harness.claim(run)

        second = await harness.ledger.begin_operation(
            resumed.ctx, _intent(run, tool, resumed.fencing)
        )
        assert second.key == first.key and second.action == "proceed"
        assert second.entry is not None and second.entry.state == "intended"

        await harness.ledger.complete_operation(
            resumed.ctx,
            second.key,
            resumed.fencing,
            OperationOutcome(state="succeeded", result={"receipt": "planted"}),
        )
        third = await harness.ledger.begin_operation(
            resumed.ctx, _intent(run, tool, resumed.fencing)
        )

        # The same request again, and the answer moved with the state.
        assert third.key == first.key and third.action == "return_result"
        assert third.entry is not None and third.entry.result == {"receipt": "planted"}

    async def test_fake_approval_rule_requires_approval_for_write_act_unless_off_and_not_untrusted_or_safe_after_untrusted(
        self, harness: M09Harness
    ) -> None:
        """Every row of the gate, plus a read tool and the three diagnostic pseudo-tools."""
        for index, (off, untrusted, safe, required) in enumerate(APPROVAL_TABLE):
            run, claim = await _untrusted_if(harness, untrusted, f"act{index}")
            tool = await harness.add_tool(
                f"tool.planted.act{index}", approval_off=off, safe_after_untrusted=safe
            )
            decision = await harness.ledger.begin_operation(
                claim.ctx, _intent(run, tool, claim.fencing)
            )
            assert decision.action == ("await_approval" if required else "proceed"), (
                off,
                untrusted,
                safe,
            )

        for index, (off, untrusted, safe, _) in enumerate(APPROVAL_TABLE):
            run, claim = await _untrusted_if(harness, untrusted, f"read{index}")
            tool = await harness.add_tool(
                f"tool.planted.read{index}",
                effect="read",
                approval_off=off,
                safe_after_untrusted=safe,
            )
            decision = await harness.ledger.begin_operation(
                claim.ctx, _intent(run, tool, claim.fencing)
            )
            assert decision.action == "proceed", (off, untrusted, safe)  # a read never passes it

        for tool_id in DIAG_TOOL_IDS:
            run, claim = await _claimed(harness)
            pin = await harness.diag_tool(tool_id)
            decision = await harness.ledger.begin_operation(
                claim.ctx, _intent(run, pin, claim.fencing)
            )
            assert decision.action == "await_approval", tool_id

    # --- REAL_ONLY: these need a real database, a real role or the HTTP layer -----------------------

    async def test_event_inserted_only_when_state_transaction_commits(
        self, harness: M09Harness
    ) -> None:
        run = await harness.start_diagnostic()
        before = [e.id for e in await harness.events(run)]

        await harness.roll_back_a_transition(run)

        assert [e.id for e in await harness.events(run)] == before

    async def test_sse_epoch_change_sends_reset(self, harness: M09Harness) -> None:
        run = await harness.start_diagnostic(actions=[SUCCEED])
        await harness.drive(run)
        frames = await harness.sse(run)
        assert frames, "the stream must have sent something to resume from"
        last_id = frames[-1][0]

        await harness.bump_epoch()
        after = await harness.sse(run, last_id)

        assert [name for _, name in after][:1] == ["reset"]

    async def test_malformed_last_event_id_is_400(self, harness: M09Harness) -> None:
        run = await harness.start_diagnostic()
        for malformed in ("", "1", "1.", ".1", "a.1", "1.b", "1.2.3", "-1.2", " 1.2"):
            assert await harness.sse_status(run, malformed) == (400, "run.event_cursor_invalid")

    async def test_m9_event_readers_have_no_grant_outside_their_table(
        self, harness: M09Harness
    ) -> None:
        assert await harness.role_tables("m09_orchestrator_outbox_reader") == {
            "m09_orchestrator.outbox"
        }
        assert await harness.role_tables("m09_orchestrator_run_events_reader") == {
            "m09_orchestrator.run_events"
        }

    async def test_claim_mints_run_credential_in_same_transaction_as_lease(
        self, harness: M09Harness
    ) -> None:
        run = await harness.start_diagnostic()

        with pytest.raises(ApiError):
            await harness.claim_with_failing_mint(run)

        # One transaction: no credential means no lease and no new generation either.
        assert await harness.lease_holder(run) is None
        assert await harness.credential_of(run) is None
        assert await harness.box_reports.claim_is_current(run, 1) is False

    async def test_lifecycle_definer_takes_tenant_from_event_row(self, harness: M09Harness) -> None:
        mine = await harness.start_diagnostic("A")
        theirs = await harness.start_diagnostic("B")
        event_id = await harness.emit_tenant_lifecycle_event("A", "tenancy.tenant.suspended")

        await harness.lifecycle_definer(event_id)  # no credential: the tenant is the row's

        a_ctx = await harness.context("A", "session", "admin")
        b_ctx = await harness.context("B", "session", "admin")
        assert (await harness.runs.get_run(a_ctx, mine)).status == "cancelled"
        assert (await harness.runs.get_run(b_ctx, theirs)).status == "queued"

    async def test_job_credential_admitted_only_on_listed_tables(self, harness: M09Harness) -> None:
        for table in ("runs", "run_seq", "run_events", "waits", "pending_actions", "outbox"):
            assert await harness.job_credential_reaches(table) is True
        for table in ("steps", "run_inputs", "operation_ledger", "run_settings"):
            assert await harness.job_credential_reaches(table) is False

    async def test_run_committed_returns_boolean_only(self, harness: M09Harness) -> None:
        job = await harness.job_context("A")
        allocated = _run_id()
        assert await harness.run_committed(allocated) is False

        await harness.triggered.start_triggered_run(
            job,
            "trg_planted",
            "firing-1",
            {},
            TriggerLimits(),
            allocated,
            DIAGNOSTIC_TARGET,
            None,
        )

        answer = await harness.run_committed(allocated)
        assert answer is True and type(answer) is bool  # no tenant data, just the boolean

    async def test_run_committed_executable_only_by_firing_outcome_owner(
        self, harness: M09Harness
    ) -> None:
        # Section 1: executable only by the owner of M11's ``oaf.firing_outcome``.
        assert await harness.run_committed_executors() == {await harness.firing_outcome_owner()}

    async def test_triggered_start_cannot_commit_after_its_firing_credential_is_revoked(
        self, harness: M09Harness
    ) -> None:
        job = await harness.job_context("A")
        allocated = _run_id()
        await harness.revoke_firing_credential_mid_commit(job)

        with pytest.raises(ApiError) as refused:
            await harness.triggered.start_triggered_run(
                job,
                "trg_planted",
                "firing-1",
                {},
                TriggerLimits(),
                allocated,
                DIAGNOSTIC_TARGET,
                None,
            )

        assert _codes(refused) == ("auth.unauthenticated", 401)
        assert await harness.run_committed(allocated) is False
        with pytest.raises(ApiError) as lookup:
            await harness.triggered.get_triggered_run(job, "trg_planted", "firing-1")
        assert _codes(lookup) == ("auth.unauthenticated", 401)
        fresh = await harness.job_context("A")
        assert await harness.triggered.get_triggered_run(fresh, "trg_planted", "firing-1") is None

    # --- phase 3: agent runs, test snapshots and long-lived input ------------------------------

    async def test_start_run_refuses_unpublished_version_outside_test(
        self, harness: M09Harness
    ) -> None:
        ctx = await harness.context("A", "session", "admin")
        agent = "agt_" + "a" * 32
        with pytest.raises(ApiError) as draft:
            await harness.runs.start_run(ctx, _agent_start(agent, 1))
        assert _codes(draft) == ("run.definition_not_published", 409)
        # A test run of the draft names its snapshot and is not refused.
        snapshot = DefinitionRef(kind="agent", id=agent, test_snapshot_id="snp_planted_1")
        tested = await harness.runs.start_run(ctx, _agent_start(agent, None, snapshot=snapshot))
        assert tested.test is True and tested.definition.test_snapshot_id == "snp_planted_1"
        await harness.publish_agent(agent, 1)
        assert (await harness.runs.start_run(ctx, _agent_start(agent, 1))).definition.version == 1
        # A version not published is refused; an omitted one is the current published version,
        # resolved and stored at queue time.
        with pytest.raises(ApiError) as unpublished:
            await harness.runs.start_run(ctx, _agent_start(agent, 2))
        assert _codes(unpublished) == ("run.definition_not_published", 409)
        latest = await harness.runs.start_run(ctx, _agent_start(agent, None))
        assert latest.definition.version == 1

    async def test_test_run_resumes_on_its_snapshot(self, harness: M09Harness) -> None:
        ctx = await harness.context("A", "session", "admin")
        agent = "agt_" + "b" * 32
        snapshot = DefinitionRef(kind="agent", id=agent, test_snapshot_id="snp_planted_2")
        run = (await harness.runs.start_run(ctx, _agent_start(agent, None, snapshot=snapshot))).id
        claim = await harness.claim(run)
        await harness.box_reports.report_box_state(claim.ctx, run, claim.fencing, "started", None)
        await harness.start_diagnostic(parent=run, awaited=True)  # the run waits
        assert (await harness.runs.get_run(ctx, run)).status == "waiting"
        await harness.publish_agent(agent, 1)  # the agent moves on meanwhile
        assert await harness.resume(run) is True
        again = await harness.claim(run)
        resumed = await harness.runs.get_run(ctx, run)
        assert (resumed.test, resumed.definition) == (True, snapshot)
        assert (await harness.runs.get_run_pins(again.ctx, run)).definition == snapshot

    async def test_waiting_run_of_non_resumable_engine_keeps_its_box(
        self, harness: M09Harness
    ) -> None:
        await harness.set_engine_can_resume(False)
        run = await harness.start_diagnostic(actions=[SLEEP])
        claim = await harness.claim(run)
        await harness.box_reports.report_box_state(claim.ctx, run, claim.fencing, "started", None)
        box = await harness.box_of(run)
        assert box is not None

        await harness.start_diagnostic(parent=run, awaited=True)

        ctx = await harness.context("A", "session", "admin")
        assert (await harness.runs.get_run(ctx, run)).status == "waiting"
        # Its engine cannot resume, so the box, the claim and the credential stay.
        assert await harness.box_of(run) == box
        assert ("m10", "stop_box", run) not in await harness.outward_calls()
        assert await harness.credential_live(claim.ctx) is True
        assert await harness.box_reports.claim_is_current(run, claim.fencing) is True

    async def test_long_lived_input_acknowledged_in_sequence_order(
        self, harness: M09Harness
    ) -> None:
        ctx = await harness.context("A", "session", "admin")
        run = await harness.start_diagnostic(actions=[SLEEP], long_lived=True)
        claim = await harness.claim(run)
        acks = [
            (await harness.runs.send_input(ctx, run, {"message": f"planted {n}"})).seq
            for n in range(3)
        ]
        assert acks == [1, 2, 3]
        inputs = await harness.runs.list_inputs(claim.ctx, run, claim.fencing, 0)
        assert [(i.seq, i.payload) for i in inputs] == [
            (n + 1, {"message": f"planted {n}"}) for n in range(3)
        ]
        later = await harness.runs.list_inputs(claim.ctx, run, claim.fencing, 2)
        assert [i.seq for i in later] == [3]
        received = [
            e.payload["seq"] for e in await harness.events(run) if e.type == "run.input.received"
        ]
        assert received == [1, 2, 3]
        one_shot = await harness.start_diagnostic(actions=[SLEEP])
        with pytest.raises(ApiError) as refused:
            await harness.runs.send_input(ctx, one_shot, {"message": "planted"})
        assert refused.value.code == "run.not_long_lived"

    async def test_cancel_runs_of_cancels_every_running_run_of_definition(
        self, harness: M09Harness
    ) -> None:
        ctx = await harness.context("A", "session", "admin")
        stopped, kept = "agt_" + "c" * 32, "agt_" + "d" * 32
        for agent in (stopped, kept):
            await harness.publish_agent(agent, 1)
        doomed = [
            (await harness.runs.start_run(ctx, _agent_start(stopped, 1))).id for _ in range(2)
        ]
        running = await harness.claim(doomed[0])
        await harness.box_reports.report_box_state(
            running.ctx, doomed[0], running.fencing, "started", None
        )
        finished = (await harness.runs.start_run(ctx, _agent_start(stopped, 1))).id
        await harness.drive(finished)
        other = (await harness.runs.start_run(ctx, _agent_start(kept, 1))).id

        assert await harness.runs.cancel_runs_of(ctx, "agent", stopped) == 2
        for run in doomed:
            assert (await harness.runs.get_run(ctx, run)).status == "cancelled"
        assert (await harness.runs.get_run(ctx, finished)).status == "succeeded"
        assert (await harness.runs.get_run(ctx, other)).status == "queued"
        assert await harness.runs.cancel_runs_of(ctx, "agent", stopped) == 0

    # --- phase 3: untrusted input from tools (section 2, (b) and (c)) ----------------------------

    async def test_read_tool_result_from_outside_sets_untrusted_input_seen(
        self, harness: M09Harness
    ) -> None:
        ctx = await harness.context("A", "session", "admin")
        inside = await harness.add_tool("tool.planted.local", effect="read")
        run, claim = await _claimed(harness)
        # The box's flag decides nothing: with only local tools pinned, a result it calls
        # untrusted leaves the run clean.
        await harness.run_events.append_events(
            claim.ctx, run, claim.fencing, [_tool_completed(run, inside, untrusted=True)]
        )
        assert (await harness.runs.get_run(ctx, run)).untrusted_input_seen is False
        # Nor does the tool id it reports: with an outside read tool pinned, a result reported
        # under the local tool's id, and as not untrusted, still marks the run. A read call has
        # no platform record tying it to one tool, so the pinned tools decide.
        await harness.add_tool("tool.planted.search", effect="read", from_outside=True)
        other, box = await _claimed(harness)
        await harness.run_events.append_events(
            box.ctx, other, box.fencing, [_tool_completed(other, inside, untrusted=False)]
        )
        assert (await harness.runs.get_run(ctx, other)).untrusted_input_seen is True

    async def test_outside_tool_completion_sets_untrusted_input_seen(
        self, harness: M09Harness
    ) -> None:
        ctx = await harness.context("A", "session", "admin")
        fetch = await harness.add_tool(
            "tool.planted.fetch", approval_off=True, safe_after_untrusted=True, from_outside=True
        )
        act = await harness.add_tool("tool.planted.post", approval_off=True)
        run, claim = await _claimed(harness)
        begun = await harness.ledger.begin_operation(claim.ctx, _intent(run, fetch, claim.fencing))
        assert begun.action == "proceed"
        assert (await harness.runs.get_run(ctx, run)).untrusted_input_seen is False
        await harness.ledger.complete_operation(
            claim.ctx,
            begun.key,
            claim.fencing,
            OperationOutcome(state="succeeded", result={"body": "planted outside text"}),
        )
        assert (await harness.runs.get_run(ctx, run)).untrusted_input_seen is True
        # From here a write/act whose approval is off needs one again.
        after = await harness.ledger.begin_operation(
            claim.ctx, _intent(run, act, claim.fencing, step="step-2")
        )
        assert after.action == "await_approval"

    # --- phase 3: the assistant's changes (R12, R14, R20, R25, R26) -----------------------------

    async def _assistant_change(
        self,
        harness: M09Harness,
        user: TenantContext,
        revision: int = 4,
        *,
        operation_id: str = "updateAgentDraft",
        request_digest: str | None = None,
        **create: Any,
    ) -> tuple[str, Claim, ConfirmedCall, PendingAction]:
        """The assistant's run for ``user`` asks to change agent ``agt_planted`` at ``revision``.

        ``operation_id`` and ``request_digest`` shape the ``ConfirmedCall`` the action confirms;
        the digest is the optional binding to one request body (oaf-kernel#204).
        """
        target = "agt_" + "e" * 32
        await harness.add_approval_view(
            "agent", target, revision, f"sha256:draft-{revision}", "- old\n+ new"
        )
        run = await harness.start_assistant(user)
        claim = await harness.claim(run)
        await harness.box_reports.report_box_state(claim.ctx, run, claim.fencing, "started", None)
        call = ConfirmedCall(
            operation_id=operation_id,
            target_kind="agent",
            target_id=target,
            revision=revision,
            request_digest=request_digest,
        )
        created = await harness.pending.create_pending_action(
            claim.ctx, _create("assistant_change", run_id=run, confirms=call, **create)
        )
        return run, claim, call, created

    async def test_on_behalf_of_user_may_answer_the_assistants_action(
        self, harness: M09Harness
    ) -> None:
        user = await harness.context("A", "session", "builder")
        run, _, _, created = await self._assistant_change(harness, user)
        assert (created.created_by_kind, created.created_by_run) == ("run", run)
        # Never the assistant's own run (R12), under a live claim of it.
        assert await harness.resume(run) is True
        live = await harness.claim(run)
        with pytest.raises(ApiError) as own:
            await harness.pending.answer_pending_action(
                live.ctx, created.id, PendingActionAnswer(decision="approve")
            )
        assert _codes(own) == ("auth.forbidden", 403)
        answered = await harness.pending.answer_pending_action(
            user, created.id, PendingActionAnswer(decision="approve")
        )
        assert answered.status == "approved" and answered.answered_by_kind == "session"
        assert answered.answered_by is not None and answered.answered_by.id == user.actor.id

    async def test_assistant_change_shows_platform_rendered_diff(self, harness: M09Harness) -> None:
        user = await harness.context("A", "session", "builder")
        _, _, _, created = await self._assistant_change(harness, user)
        assert created.change_diff == "- old\n+ new"  # the platform's diff, not the assistant's
        assert created.change_diff != created.description
        assert created.content_hash == "sha256:draft-4"
        shown = await harness.pending.get_pending_action(user, created.id)
        assert (shown.change_diff, shown.content_hash) == ("- old\n+ new", "sha256:draft-4")

    async def test_approved_assistant_change_is_signalled_to_assistant_run(
        self, harness: M09Harness
    ) -> None:
        user = await harness.context("A", "session", "builder")
        run, _, _, created = await self._assistant_change(harness, user)
        await harness.pending.answer_pending_action(
            user, created.id, PendingActionAnswer(decision="approve")
        )
        box = await harness.claim(run)
        inputs = await harness.runs.list_inputs(box.ctx, run, box.fencing, 0)
        assert [i.payload for i in inputs] == [{"approved_action_id": created.id}]
        signalled = [e for e in await harness.events(run) if e.type == "run.input.received"]
        assert [e.payload.get("pending_action_id") for e in signalled] == [created.id]
        # A rejected change signals nothing.
        other, _, _, rejected = await self._assistant_change(harness, user, revision=5)
        await harness.pending.answer_pending_action(
            user, rejected.id, PendingActionAnswer(decision="reject")
        )
        again = await harness.claim(other)
        assert await harness.runs.list_inputs(again.ctx, other, again.fencing, 0) == []

    async def test_consume_approved_action_once_for_its_call_only(
        self, harness: M09Harness
    ) -> None:
        user = await harness.context("A", "session", "builder")
        run, _, call, created = await self._assistant_change(harness, user)
        await harness.pending.answer_pending_action(
            user, created.id, PendingActionAnswer(decision="approve")
        )
        box = await harness.claim(run)
        other_call = call.model_copy(update={"revision": 5})
        with pytest.raises(ApiError) as elsewhere:
            await harness.pending.consume_approved_action(
                box.ctx, created.id, other_call, "sha256:draft-4"
            )
        assert _codes(elsewhere) == ("pending_action.not_approved", 403)
        await harness.pending.consume_approved_action(box.ctx, created.id, call, "sha256:draft-4")
        with pytest.raises(ApiError) as twice:
            await harness.pending.consume_approved_action(
                box.ctx, created.id, call, "sha256:draft-4"
            )
        assert _codes(twice) == ("pending_action.already_used", 409)
        assert (await harness.pending.get_pending_action(user, created.id)).used_at is not None

    async def test_consume_refused_when_draft_changed_since_approval(
        self, harness: M09Harness
    ) -> None:
        user = await harness.context("A", "session", "builder")
        run, _, call, created = await self._assistant_change(harness, user)
        await harness.pending.answer_pending_action(
            user, created.id, PendingActionAnswer(decision="approve")
        )
        box = await harness.claim(run)
        # Written after the approval: same operation, target and revision, another draft.
        with pytest.raises(ApiError) as changed:
            await harness.pending.consume_approved_action(
                box.ctx, created.id, call, "sha256:draft-4-edited"
            )
        assert _codes(changed) == ("pending_action.changed_since_approval", 409)
        assert (await harness.pending.get_pending_action(user, created.id)).used_at is None
        # And a revision that is not the current draft cannot be put up for approval at all.
        stale = call.model_copy(update={"revision": 3})
        with pytest.raises(ApiError) as not_current:
            await harness.pending.create_pending_action(
                box.ctx, _create("assistant_change", run_id=run, confirms=stale)
            )
        assert _codes(not_current) == ("pending_action.changed_since_approval", 409)

    async def test_consume_refused_when_the_request_differs_from_the_approved_one(
        self, harness: M09Harness
    ) -> None:
        """R26 with a request digest (oaf-kernel#204): the assistant asks to start a test run with
        one request body; the approval binds that body, so the same operation on the same target at
        the same revision with **another** body is refused. The assistant cannot have one input
        approved and run another.

        The refusal is ``pending_action.not_approved``: the approval does not cover this call, as
        for another revision. A call that names no body at all is refused too -- a bound approval
        admits one body, never an unnamed one.

        The two bodies below are **planted**, and the suite reads nothing into their shape: which
        fields of a request are digested belongs to the receiving operation's own contract, and
        M9's rule is only that one digest is the approved one and every other is not.
        """
        user = await harness.context("A", "session", "builder")
        approved = {"planted": "the approved request body"}
        other = {"planted": "another request body"}
        run, _, call, created = await self._assistant_change(
            harness,
            user,
            operation_id="startAgentTestRun",
            request_digest=body_digest(approved),
        )
        # The digest the approver answered is the one the action carries.
        assert created.confirms is not None
        assert created.confirms.request_digest == body_digest(approved)
        await harness.pending.answer_pending_action(
            user, created.id, PendingActionAnswer(decision="approve")
        )
        box = await harness.claim(run)
        for changed in (
            call.model_copy(update={"request_digest": body_digest(other)}),
            call.model_copy(update={"request_digest": None}),
        ):
            with pytest.raises(ApiError) as refused:
                await harness.pending.consume_approved_action(
                    box.ctx, created.id, changed, "sha256:draft-4"
                )
            assert _codes(refused) == ("pending_action.not_approved", 403)
            # A refusal does not use the approval up.
            assert (await harness.pending.get_pending_action(user, created.id)).used_at is None
        # The approved body goes through.
        await harness.pending.consume_approved_action(box.ctx, created.id, call, "sha256:draft-4")
        assert (await harness.pending.get_pending_action(user, created.id)).used_at is not None

        # An approval that names no body is not bound to one, so a caller that recomputes a digest
        # for it is still making the approved call (additive, ADR 0021 point 8).
        unbound_run, _, unbound, created_unbound = await self._assistant_change(
            harness, user, revision=5, operation_id="startAgentTestRun"
        )
        assert created_unbound.confirms is not None
        assert created_unbound.confirms.request_digest is None
        await harness.pending.answer_pending_action(
            user, created_unbound.id, PendingActionAnswer(decision="approve")
        )
        unbound_box = await harness.claim(unbound_run)
        await harness.pending.consume_approved_action(
            unbound_box.ctx,
            created_unbound.id,
            unbound.model_copy(update={"request_digest": body_digest(other)}),
            "sha256:draft-5",
        )
        assert (
            await harness.pending.get_pending_action(user, created_unbound.id)
        ).used_at is not None

    async def test_alert_job_starts_its_rules_published_workflow(self, harness: M09Harness) -> None:
        """glue#372, P4S-40: a ``job`` bound to an alert rule whose channel targets workflow W
        starts W at the version ``M08.current_published`` answers, in the credential's tenant;
        the same idempotency key returns the same run."""
        wf = new_id("wf")
        await harness.publish_workflow(wf, 2, "A")
        job = await harness.alert_job_context("A", wf)
        request = _alert_start(wf, 2)

        run = await harness.runs.start_run(job, request)
        assert run.status == "queued"
        assert (run.definition.kind, run.definition.id, run.definition.version) == (
            "workflow",
            wf,
            2,
        )
        session = await harness.context("A", "session", "admin")
        assert (await harness.runs.get_run(session, run.id)).id == run.id
        assert (await harness.runs.start_run(job, request)).id == run.id

    async def test_alert_job_start_refused_for_another_workflow_version_or_tenant(
        self, harness: M09Harness
    ) -> None:
        """glue#372, P4S-40: the binding admits, never the kind. Under the alert job, another
        workflow, another version of W, an agent, a test run and a thread are each
        ``auth.forbidden`` with the same body whether or not the target exists; a job bound to a
        trigger firing, a plain job, and a job of another tenant bound to a rule there naming W's
        id are refused; and no run is created in any tenant."""
        wf, other, agent = new_id("wf"), new_id("wf"), new_id("agt")
        await harness.publish_workflow(wf, 2, "A")
        await harness.publish_workflow(other, 1, "A")
        await harness.publish_agent(agent, 1, "A")
        a_session = await harness.context("A", "session", "admin")
        b_session = await harness.context("B", "session", "admin")

        async def runs() -> set[str]:
            return _ids(await harness.runs.list_runs(a_session, _no_filter(), _page())) | _ids(
                await harness.runs.list_runs(b_session, _no_filter(), _page())
            )

        before = await runs()
        job = await harness.alert_job_context("A", wf)
        refused = [
            _alert_start(other, 1),  # another workflow that exists
            _alert_start(new_id("wf"), 1),  # and one that does not
            _alert_start(wf, 1),  # another version of W
            _alert_start(wf, 3),  # and one that does not exist yet
            _agent_start(agent, 1),
            _alert_start(wf, 2).model_copy(update={"test": True}),
            _alert_start(wf, 2).model_copy(update={"thread_key": "planted-thread"}),
        ]
        for request in refused:
            with pytest.raises(ApiError) as forbidden:
                await harness.runs.start_run(job, request)
            assert _codes(forbidden) == ("auth.forbidden", 403), request.definition

        firing = await harness.job_context(
            "A", target=TriggerTarget(kind="workflow", id=wf, version=2)
        )
        plain = await harness.alert_job_context("A", None)
        for wrong in (firing, plain):
            with pytest.raises(ApiError) as forbidden:
                await harness.runs.start_run(wrong, _alert_start(wf, 2))
            assert _codes(forbidden) == ("auth.forbidden", 403)

        # Tenant B's rule names W's id, which is no workflow of B: nothing starts in either.
        elsewhere = await harness.alert_job_context("B", wf)
        with pytest.raises(ApiError):
            await harness.runs.start_run(elsewhere, _alert_start(wf, 2))

        assert await runs() == before

        # The idempotency key is tenant-wide: a key a session already used for another workflow
        # does not replay that run to the alert job, even with an otherwise admitted request.
        taken = _alert_start(other, 1)
        await harness.runs.start_run(a_session, taken)
        with pytest.raises(ApiError) as forbidden:
            await harness.runs.start_run(
                job,
                _alert_start(wf, 2).model_copy(update={"idempotency_key": taken.idempotency_key}),
            )
        assert _codes(forbidden) == ("auth.forbidden", 403)

        # The control: the same credential does start W at its published version.
        assert (await harness.runs.start_run(job, _alert_start(wf, 2))).definition.id == wf

    async def test_job_credential_reads_a_run_of_its_own_tenant(self, harness: M09Harness) -> None:
        """oaf-kernel#208: M6's run-end job runs under the event's ``job`` credential in the run's
        own tenant and reads the run to grade a test. A job acts for the module, not a person, so
        no visibility check applies beyond the tenant wall: a run another user started is read."""
        run = await harness.start_diagnostic("A", actions=[SUCCEED])
        await harness.drive(run)
        job = await harness.job_context("A")

        read = await harness.runs.get_run(job, run)
        assert read.id == run
        assert read.status == "succeeded"

    async def test_job_credential_gets_not_found_for_another_tenants_run(
        self, harness: M09Harness
    ) -> None:
        """oaf-kernel#208: the tenant wall holds for a ``job`` credential. Another tenant's run is
        ``run.not_found``, which says nothing about whether it exists."""
        theirs = await harness.start_diagnostic("B", actions=[SUCCEED])
        await harness.drive(theirs)
        job = await harness.job_context("A")

        with pytest.raises(ApiError) as hidden:
            await harness.runs.get_run(job, theirs)
        assert _codes(hidden) == ("run.not_found", 404)
        # Control: a job of the owning tenant does read it.
        assert (await harness.runs.get_run(await harness.job_context("B"), theirs)).id == theirs

    async def test_assistant_change_cannot_be_approved_by_deadline(
        self, harness: M09Harness
    ) -> None:
        user = await harness.context("A", "session", "builder")
        later = await harness.now() + timedelta(hours=1)
        run = await harness.start_assistant(user)
        claim = await harness.claim(run)
        target = "agt_" + "f" * 32
        await harness.add_approval_view("agent", target, 1, "sha256:draft-1", "- a\n+ b")
        call = ConfirmedCall(
            operation_id="updateAgentDraft", target_kind="agent", target_id=target, revision=1
        )
        with pytest.raises(ApiError) as yes:
            await harness.pending.create_pending_action(
                claim.ctx,
                _create(
                    "assistant_change",
                    run_id=run,
                    confirms=call,
                    deadline=later,
                    deadline_outcome="approve",
                ),
            )
        assert _codes(yes) == ("pending_action.deadline_outcome_not_allowed", 403)
        created = await harness.pending.create_pending_action(
            claim.ctx,
            _create(
                "assistant_change",
                run_id=run,
                confirms=call,
                deadline=later,
                deadline_outcome="reject",
            ),
        )
        expired = await harness.expire(created.id)
        assert (expired.status, expired.answered_by_kind) == ("rejected", "deadline")
        box = await harness.claim(run)
        with pytest.raises(ApiError) as never:
            await harness.pending.consume_approved_action(
                box.ctx, created.id, call, "sha256:draft-1"
            )
        assert _codes(never) == ("pending_action.not_approved", 403)

    async def test_assistant_run_reads_only_runs_its_user_may_see(
        self, harness: M09Harness
    ) -> None:
        builder = await harness.context("A", "session", "builder")
        admin = await harness.context("A", "session", "admin")
        mine = (await harness.runs.start_run(builder, _diagnostic_start())).id
        theirs = (await harness.runs.start_run(admin, _diagnostic_start())).id

        run = await harness.start_assistant(builder)
        assistant = (await harness.claim(run)).ctx
        assert (await harness.runs.get_run(assistant, mine)).id == mine
        with pytest.raises(ApiError) as hidden:
            await harness.runs.get_run(assistant, theirs)
        assert _codes(hidden) == ("auth.forbidden", 403)
        listed = await harness.runs.list_runs(assistant, RunFilter(), PageParams(limit=MAX_LIMIT))
        seen = {r.id for r in listed.items}
        assert mine in seen and theirs not in seen
        # An admin's assistant sees what the admin sees.
        admins = await harness.start_assistant(admin)
        theirs_seen = (await harness.claim(admins)).ctx
        assert (await harness.runs.get_run(theirs_seen, theirs)).id == theirs
        # Any other run credential still reads only its own run.
        _, plain = await _claimed(harness)
        with pytest.raises(ApiError) as own_only:
            await harness.runs.get_run(plain.ctx, mine)
        assert _codes(own_only) == ("auth.forbidden", 403)

    async def _listing_run(self, harness: "M09Harness") -> tuple[str, Any, Any]:
        """A started run with a live box claim, and an approval-free write/act tool."""
        tool = await harness.add_tool("tool.planted.act", approval_off=True)
        run = await harness.start_diagnostic(actions=[SLEEP])
        claim = await harness.claim(run)
        await harness.box_reports.report_box_state(claim.ctx, run, claim.fencing, "started", None)
        return run, claim, tool

    async def test_run_operations_are_ordered_by_step_then_item(self, harness: M09Harness) -> None:
        """``listRunOperations`` (oaf-kernel#253): a resuming box enumerates its own run's rows.

        **Why an implementation must pass this group.** A box rebuilds its item indexes from its own
        write markers, and a marker is written only after ``beginOperation`` returned the key. A box
        that died in that window left a row no marker names; the next box computes its next index
        from markers alone, lands on that index, and is refused ``run_operation.intent_mismatch``.
        This read is how it sees the row instead.

        **Inserted out of order on purpose**, and across two steps, because a row's identity is
        ``(run_id, step_id, item_index)``: an implementation returning insertion order, or ordering
        on ``item_index`` alone, is not ordered.
        """
        run, claim, tool = await self._listing_run(harness)
        planted = [("step-2", 1), ("step-1", 1), ("step-2", 0), ("step-1", 0)]
        for step, item in planted:
            await harness.ledger.begin_operation(
                claim.ctx, _intent(run, tool, claim.fencing, step=step, item=item)
            )

        page = await harness.ledger.list_run_operations(
            claim.ctx, run, None, PageParams(limit=MAX_LIMIT)
        )

        assert [(e.step_id, e.item_index) for e in page.items] == sorted(planted)

    async def test_run_operations_page_without_skipping_a_shared_item_index(
        self, harness: M09Harness
    ) -> None:
        """**The lossy-cursor case.** Two steps each hold item 0, split by a page boundary.

        A cursor carrying only ``item_index`` records 0, the next page asks for ``> 0``, and the
        second step's item 0 is skipped for good. Traversing every page must return every row
        exactly once.
        """
        run, claim, tool = await self._listing_run(harness)
        planted = [("step-1", 0), ("step-2", 0), ("step-2", 1)]
        for step, item in planted:
            await harness.ledger.begin_operation(
                claim.ctx, _intent(run, tool, claim.fencing, step=step, item=item)
            )

        seen: list[tuple[str, int]] = []
        cursor: str | None = None
        for _ in range(len(planted) + 2):  # bounded: a wrong cursor must not loop for ever
            page = await harness.ledger.list_run_operations(
                claim.ctx, run, None, PageParams(limit=1, cursor=cursor)
            )
            seen.extend((e.step_id, e.item_index) for e in page.items)
            cursor = page.next_cursor
            if cursor is None:
                break

        assert cursor is None, "paging did not finish within the expected number of pages"
        assert seen == sorted(planted), f"a row was skipped or repeated: {seen}"

    async def test_the_states_filter_leaves_out_only_what_does_not_match(
        self, harness: M09Harness
    ) -> None:
        """A filter with rows on BOTH sides of it, so ignoring it cannot pass."""
        run, claim, tool = await self._listing_run(harness)
        settled = await harness.ledger.begin_operation(
            claim.ctx, _intent(run, tool, claim.fencing, item=0)
        )
        await harness.ledger.complete_operation(
            claim.ctx, settled.key, claim.fencing, OperationOutcome(state="succeeded", result=None)
        )
        await harness.ledger.begin_operation(claim.ctx, _intent(run, tool, claim.fencing, item=1))

        everything = await harness.ledger.list_run_operations(
            claim.ctx, run, None, PageParams(limit=MAX_LIMIT)
        )
        narrowed = await harness.ledger.list_run_operations(
            claim.ctx, run, frozenset({"intended"}), PageParams(limit=MAX_LIMIT)
        )

        states = {e.state for e in everything.items}
        assert len(states) > 1, f"the fixture made only {states}; the filter cannot be tested"
        assert [e.item_index for e in narrowed.items] == [1]
        assert all(e.state == "intended" for e in narrowed.items)

    async def test_a_cursor_may_not_be_reused_under_another_filter(
        self, harness: M09Harness
    ) -> None:
        """Paging on with a different ``states`` would skip that filter's earlier matches."""
        run, claim, tool = await self._listing_run(harness)
        for item in (0, 1):
            await harness.ledger.begin_operation(
                claim.ctx, _intent(run, tool, claim.fencing, item=item)
            )
        first = await harness.ledger.list_run_operations(claim.ctx, run, None, PageParams(limit=1))
        assert first.next_cursor is not None, "the fixture produced no second page"

        with pytest.raises(ApiError) as refused:
            await harness.ledger.list_run_operations(
                claim.ctx,
                run,
                frozenset({"intended"}),
                PageParams(limit=1, cursor=first.next_cursor),
            )

        assert _codes(refused) == ("request.bad_cursor", 400)

    async def test_the_row_a_dead_box_left_is_visible_to_the_next_one(
        self, harness: M09Harness
    ) -> None:
        """**The case this read exists for**: the row the successor would otherwise collide with.

        It asserts the row is *visible and identifiable*, not what state it is in. A dead box's row
        may be ``intended`` or ``outcome_unknown`` depending on how far the call got, and
        ``LedgerState`` says plainly that neither proves the call never ran -- so an engine must not
        skip on state, and this test must not require one.
        """
        run, claim, tool = await self._listing_run(harness)
        begun = await harness.ledger.begin_operation(
            claim.ctx, _intent(run, tool, claim.fencing, item=7)
        )

        # The box dies holding the row, which is how the row comes to have no marker at all.
        await harness.kill_box(run)
        resumed = await harness.claim(run)
        await harness.box_reports.report_box_state(
            resumed.ctx, run, resumed.fencing, "started", None
        )
        page = await harness.ledger.list_run_operations(
            resumed.ctx, run, None, PageParams(limit=MAX_LIMIT)
        )

        held = [e for e in page.items if e.item_index == 7]
        assert held, "the row is invisible to the box that must not collide with it"
        assert held[0].key == begun.key
        assert held[0].state in ("intended", "outcome_unknown"), held[0].state
        # And it says WHICH call holds the index, which is how a box tells its own from another's.
        assert held[0].tool == tool and held[0].args_digest is not None

    async def test_results_and_errors_are_not_handed_back_by_the_list(
        self, harness: M09Harness
    ) -> None:
        """Summary-only: a result is tool output, and an error can carry the tool's own response."""
        run, claim, tool = await self._listing_run(harness)
        ok = await harness.ledger.begin_operation(
            claim.ctx, _intent(run, tool, claim.fencing, item=0)
        )
        await harness.ledger.complete_operation(
            claim.ctx,
            ok.key,
            claim.fencing,
            OperationOutcome(state="succeeded", result={"planted": "output"}),
        )
        bad = await harness.ledger.begin_operation(
            claim.ctx, _intent(run, tool, claim.fencing, item=1)
        )
        await harness.ledger.complete_operation(
            claim.ctx,
            bad.key,
            claim.fencing,
            OperationOutcome(state="failed", error={"code": "planted.failed", "message": "body"}),
        )

        page = await harness.ledger.list_run_operations(
            claim.ctx, run, None, PageParams(limit=MAX_LIMIT)
        )

        assert {e.state for e in page.items} == {"succeeded", "failed"}
        assert all(e.result is None for e in page.items), "a tool result came back on a list"
        assert all(e.error is None for e in page.items), "a tool error came back on a list"
        # Both are still readable the one way that handles them as untrusted.
        assert (await harness.ledger.get_operation(claim.ctx, ok.key)).result == {
            "planted": "output"
        }

    async def test_another_runs_rows_are_not_listed(self, harness: M09Harness) -> None:
        """A box may enumerate its own run and nothing else -- including in its own tenant."""
        tool = await harness.add_tool("tool.planted.act", approval_off=True)
        mine = await harness.start_diagnostic(actions=[SLEEP])
        theirs = await harness.start_diagnostic(actions=[SLEEP])
        my_claim, their_claim = await harness.claim(mine), await harness.claim(theirs)
        for run_id, c in ((mine, my_claim), (theirs, their_claim)):
            await harness.box_reports.report_box_state(c.ctx, run_id, c.fencing, "started", None)
        await harness.ledger.begin_operation(
            their_claim.ctx, _intent(theirs, tool, their_claim.fencing)
        )
        await harness.ledger.begin_operation(my_claim.ctx, _intent(mine, tool, my_claim.fencing))

        # Its own run answers, so a stub refusing everything does not pass this.
        own = await harness.ledger.list_run_operations(
            my_claim.ctx, mine, None, PageParams(limit=MAX_LIMIT)
        )
        assert [e.run_id for e in own.items] == [mine]

        with pytest.raises(ApiError) as refused:
            await harness.ledger.list_run_operations(
                my_claim.ctx, theirs, None, PageParams(limit=MAX_LIMIT)
            )

        assert _codes(refused) == ("run.not_found", 404)

    async def test_a_run_with_no_operations_is_empty_not_refused(self, harness: M09Harness) -> None:
        """The one empty answer that is honest -- distinguishing it from "I could not look"."""
        run, claim, _tool = await self._listing_run(harness)

        page = await harness.ledger.list_run_operations(
            claim.ctx, run, None, PageParams(limit=MAX_LIMIT)
        )

        assert page.items == [] and page.next_cursor is None


# ================================================================ phase 4: step work
#
# Section 7's phase 4 additions (P4S-17, P4S-18, P4S-19, P4S-25; oaf-kernel#32). A suite of its
# own, so an implementation runs it when it builds step work, without a harness step it cannot
# serve yet failing the phase 2 and 3 suite it already passes.

STEP_WORK_SUITE = "M09StepWorkSuite"
STEP_WORK_REAL_ONLY: frozenset[str] = frozenset()
_REAL_ONLY[STEP_WORK_SUITE] = STEP_WORK_REAL_ONLY

# Section 2 *Step error keys*, copied from the contract: the kernel catalogue must hold each.
STEP_ERROR_TEXT: tuple[tuple[str, str, str], ...] = (
    (
        "step.timeout",
        "The step took longer than its time limit.",
        "El paso tardó más que su límite de tiempo.",
    ),
    (
        "step.process_limit",
        "Process limit reached in a code node.",
        "Se alcanzó el límite de procesos en un nodo de código.",
    ),
    (
        "step.code_error",
        "The code in this step raised an error.",
        "El código de este paso produjo un error.",
    ),
    ("step.tool_error", "The tool returned an error.", "La herramienta devolvió un error."),
    (
        "step.output_too_large",
        "The output is too large; return a file instead.",
        "La salida es demasiado grande; devuelve un archivo en su lugar.",
    ),
    (
        "step.file_unreadable",
        "A file this step needs could not be read.",
        "No se pudo leer un archivo que este paso necesita.",
    ),
)


class M09StepWorkHarness(M09Harness, Protocol):
    """``M09Harness`` plus the steps the phase 4 step-work names drive (section 6 *Phase 4
    controls*). A real harness arranges a workflow whose interpreter decides these steps."""

    @property
    def step_work(self) -> StepWork: ...

    async def start_workflow(
        self,
        tenant: str = "A",
        *,
        summary_only: bool = False,
        test: bool = False,
        snapshot: bool = True,
    ) -> str:
        """``start_run`` of a published workflow version under an admin session; queued and
        unclaimed, like ``start_diagnostic``. ``test=True`` starts a test run of a frozen test
        snapshot instead (``DefinitionRef(kind="workflow", test_snapshot_id=...)``, ``test``),
        as M08's workflow tests do (glue#507); with ``snapshot=False`` it is a ``test`` run of the
        published version, naming no snapshot."""
        ...

    async def assign_step(self, run_id: str, assignment: StepAssignment) -> None:
        """The interpreter decided this box step for the run (``fake.assign_step``)."""
        ...

    async def plant_node_use(
        self,
        run_id: str,
        node_id: str,
        *,
        approval_off: bool = False,
        safe_after_untrusted: bool = False,
    ) -> None:
        """That node of the run's frozen graph carries those per-tool settings
        (``fake.plant_node_use``; M09 *Amendments (2026-11-29, OpenAgenticFramework#671)* item 1).

        The gate reads the **node's** settings, not the tool's, because two nodes may use one tool
        with different settings. A real harness arranges a frozen graph whose node says this.
        """
        ...

    async def step_results(self, run_id: str) -> list[StepResult]:
        """The results M9 accepted for the run, in order (``fake.step_results``)."""
        ...

    async def pin_step_items(
        self, run_id: str, node_id: str, items: list[dict[str, Any]], summary_only: bool = False
    ) -> None:
        """That node's output items in that run (``fake.pin_step_items``)."""
        ...

    async def wait_event(self, run_id: str, key: str) -> None:
        """The run reaches a ``logic.wait`` node waiting on that event key (``fake.wait_event``)."""
        ...

    # glue#367: the assistant's preview by run reads ``get_step_items`` under its own credential.

    async def bound_job_context(
        self, tenant: str, source_kind: Literal["oauth_flow", "webhook_firing"]
    ) -> TenantContext:
        """A fresh ``job`` credential of ``tenant`` bound on M01's side to a new row of
        ``source_kind`` (``oaf.mint_bound_job_credential``), so ``oaf.current_job_binding()``
        names that source (glue#507)."""
        ...

    async def orphaned_firing_job_context(self, tenant: str = "A") -> TenantContext:
        """A live ``job`` credential minted for a firing whose trigger has since been deleted:
        still bound to that firing (M01 keeps the binding on the credential), though no trigger row
        answers for it any more (glue#507)."""
        ...

    async def start_workflow_of(self, user: TenantContext, workflow_id: str) -> str:
        """``user`` (a member's session) created the workflow ``workflow_id`` and starts a run of
        a published version of it; queued and unclaimed, like ``start_workflow``."""
        ...

    async def assistant_previewing(self, user: TenantContext) -> TenantContext:
        """The run credential of a claimed assistant run started by ``user``'s session, with the
        scope M9 records for it at start (on-behalf-of ``user``, ``allowed_operations`` exactly
        ``ASSISTANT_ALLOWED_OPERATIONS``) held by M1 as M1 decides it: M15's ``OPERATION_READS``
        and the M08 operations the assistant's tools serve."""
        ...

    async def plain_run_pinning(self, user: TenantContext, workflow_id: str) -> TenantContext:
        """The run credential of a claimed run started by ``user``'s session with **no**
        on-behalf-of user, whose M1 scope pins ``workflow_id`` as a child: M1 alone admits its
        ``workflow.read`` on that workflow (``pinned_child``), so only M9 refuses its item read."""
        ...

    def run_workflows(self, workflow_ids: Iterable[str]) -> AbstractContextManager[None]:
        """While entered, the request being served has its ``run_workflows`` binding resolved to
        these workflows (what the run created and the conversation's ``change_workflow`` target),
        as M15 resolves it for the request (``serving_bound_targets`` in process)."""
        ...


@register_suite
class M09StepWorkSuite(ContractSuite):
    """Section 7's phase 4 names: step work, event input, forms and workflow approvals, and the
    item-reference threshold."""

    async def test_get_step_items_refuses_summary_only_run(
        self, harness: M09StepWorkHarness
    ) -> None:
        ctx = await harness.context("A", "session", "admin")
        items = [{"n": 1, "tags": ["a"]}, {"n": 2, "tags": ["b"]}]
        kept = await harness.start_workflow()
        await harness.pin_step_items(kept, "fetch", items)
        read = await harness.step_work.get_step_items(ctx, kept, "fetch", None)
        assert read == items
        one = await harness.step_work.get_step_items(ctx, kept, "fetch", 1)
        assert one == [{"n": 2, "tags": ["b"]}]
        # What a reader does with its copy never reaches the stored items, nested values included.
        read[0]["tags"].append("changed")
        one[0]["tags"].append("changed")
        assert await harness.step_work.get_step_items(ctx, kept, "fetch", None) == [
            {"n": 1, "tags": ["a"]},
            {"n": 2, "tags": ["b"]},
        ]
        for node, index in (("fetch", 2), ("absent", None)):
            with pytest.raises(ApiError) as missing:
                await harness.step_work.get_step_items(ctx, kept, node, index)
            assert _codes(missing) == ("run.step_not_found", 404)

        summary = await harness.start_workflow(summary_only=True)
        await harness.pin_step_items(summary, "fetch", items)
        dropped = await harness.start_workflow()
        await harness.pin_step_items(dropped, "fetch", items, summary_only=True)
        for run in (summary, dropped):
            with pytest.raises(ApiError) as not_kept:
                await harness.step_work.get_step_items(ctx, run, "fetch", None)
            assert _codes(not_kept) == ("run.data_not_kept", 409)

        # A person's read: the box never calls it, so a run credential is refused.
        claim = await harness.claim(kept)
        with pytest.raises(ApiError) as box:
            await harness.step_work.get_step_items(claim.ctx, kept, "fetch", None)
        assert _codes(box) == ("auth.forbidden", 403)

    async def test_get_step_items_admits_on_behalf_of_run_only_serving_preview_on_a_bound_run(
        self, harness: M09StepWorkHarness
    ) -> None:
        """glue#367 round 1: the assistant's run serving ``previewExpression`` reads the items of a
        run whose workflow is in its ``run_workflows`` binding; a run its user may not see answers
        ``run.not_found`` exactly as an unknown one; a plain run credential is refused."""
        builder = await harness.context("A", "session", "builder")
        admin = await harness.context("A", "session", "admin")
        items = [{"n": 1}, {"n": 2}]
        workflow = new_id("wf")
        run = await harness.start_workflow_of(builder, workflow)
        await harness.pin_step_items(run, "fetch", items)
        hidden = await harness.start_workflow_of(admin, workflow)  # the builder never sees it
        await harness.pin_step_items(hidden, "fetch", items)
        assistant = await harness.assistant_previewing(builder)
        read = harness.step_work.get_step_items
        with (
            serving_operation(STEP_ITEMS_ON_BEHALF_OF_OPERATION),
            harness.run_workflows({workflow}),
        ):
            assert await read(assistant, run, "fetch", None) == items
            assert await read(assistant, run, "fetch", 1) == [{"n": 2}]
            refusals = []
            for target in (hidden, new_id("run")):
                with pytest.raises(ApiError) as missing:
                    await read(assistant, target, "fetch", None)
                refusals.append((_codes(missing), missing.value.details))
            assert refusals[0] == refusals[1]
            assert refusals[0][0] == ("run.not_found", 404)
        # A plain run credential (no on-behalf-of user) is refused, even serving the operation,
        # and even one whose own scope pins the workflow, which M1 alone would admit.
        plain = await harness.plain_run_pinning(builder, workflow)
        with (
            serving_operation(STEP_ITEMS_ON_BEHALF_OF_OPERATION),
            harness.run_workflows({workflow}),
        ):
            with pytest.raises(ApiError) as box:
                await read(plain, run, "fetch", None)
        assert _codes(box) == ("auth.forbidden", 403)

    async def test_get_step_items_refuses_on_behalf_of_run_outside_preview_or_on_an_unbound_run(
        self, harness: M09StepWorkHarness
    ) -> None:
        """glue#367 round 1: visibility to the user alone admits nothing. The same on-behalf-of run
        is refused for a run of another workflow its user can see while serving
        ``previewExpression``, and for its own bound run with nothing served or while any other
        operation is served."""
        builder = await harness.context("A", "session", "builder")
        items = [{"n": 1}]
        bound, other = new_id("wf"), new_id("wf")
        run = await harness.start_workflow_of(builder, bound)
        theirs = await harness.start_workflow_of(builder, other)
        for target in (run, theirs):
            await harness.pin_step_items(target, "fetch", items)
        assistant = await harness.assistant_previewing(builder)
        read = harness.step_work.get_step_items

        async def refused(target: str) -> None:
            with pytest.raises(ApiError) as refusal:
                await read(assistant, target, "fetch", None)
            assert _codes(refusal) == ("auth.forbidden", 403)

        # Its user may see both runs (R20).
        assert (await harness.runs.get_run(assistant, theirs)).id == theirs
        with serving_operation(STEP_ITEMS_ON_BEHALF_OF_OPERATION), harness.run_workflows({bound}):
            assert await read(assistant, run, "fetch", None) == items  # the control
            await refused(theirs)
        with harness.run_workflows({bound}):
            await refused(run)  # nothing served
        for operation in ("getRun", "checkExpression", "getWorkflow"):
            with serving_operation(operation), harness.run_workflows({bound}):
                await refused(run)
        with serving_operation(STEP_ITEMS_ON_BEHALF_OF_OPERATION):
            await refused(run)  # no binding resolved for the request

    async def test_get_step_items_admits_job_only_for_a_workflow_test_run(
        self, harness: M09StepWorkHarness
    ) -> None:
        """glue#507: M08's ``run.run.*`` consumer grades a node-named workflow test at its run's
        end under the event job's credential, so a plain (unbound) ``job`` reads the items of an
        **ended** workflow test run of its own tenant. Refused ``auth.forbidden``: the same run
        before it ends (queued or running), a published workflow run (test or not), an agent's
        test snapshot run, a diagnostic run, and a job bound
        to an alert rule, a trigger firing (its trigger deleted or not), an OAuth flow or a webhook
        firing -- for any run it names, so a bound job learns nothing about which runs exist. Another tenant's run answers
        ``run.not_found`` to a plain job exactly as an unknown one."""
        items = [{"n": 1}, {"n": 2}]
        admin = await harness.context("A", "session", "admin")
        job = await harness.alert_job_context("A", None)  # a plain job, bound to nothing
        read = harness.step_work.get_step_items

        async def refused(ctx: TenantContext, target: str) -> None:
            with pytest.raises(ApiError) as refusal:
                await read(ctx, target, "fetch", None)
            assert _codes(refusal) == ("auth.forbidden", 403)

        tested = await harness.start_workflow(test=True)
        await harness.pin_step_items(tested, "fetch", items)
        await refused(job, tested)  # queued: nothing to grade yet
        running = await harness.start_workflow(test=True)
        await harness.pin_step_items(running, "fetch", items)
        box = await harness.claim(running)
        await harness.box_reports.report_box_state(box.ctx, running, box.fencing, "started", None)
        assert (await harness.runs.get_run(admin, running)).status == "running"
        await refused(job, running)  # claimed and running: not ended either
        await harness.drive(tested)  # it succeeds, the case M08 grades a node test on
        assert (await harness.runs.get_run(admin, tested)).status == "succeeded"
        assert await read(job, tested, "fetch", None) == items
        assert await read(job, tested, "fetch", 0) == [{"n": 1}]
        with pytest.raises(ApiError) as absent:
            await read(job, tested, "absent", None)
        assert _codes(absent) == ("run.step_not_found", 404)

        # Any end is graded, not only success: failed, timed out and cancelled test runs too.
        for outcome in ("failed", "timed_out", "cancelled"):
            ended = await harness.start_workflow(test=True)
            await harness.pin_step_items(ended, "fetch", items)
            if outcome == "cancelled":
                await harness.runs.cancel_run(admin, ended, None)
            else:
                await harness.drive(ended, outcome=outcome)
            assert (await harness.runs.get_run(admin, ended)).status == outcome
            assert await read(job, ended, "fetch", None) == items, outcome

        published = await harness.start_workflow()
        await harness.pin_step_items(published, "fetch", items)
        await harness.runs.cancel_run(admin, published, None)
        await refused(job, published)
        # ``test`` alone is not enough: a test run of the published version names no snapshot.
        unfrozen = await harness.start_workflow(test=True, snapshot=False)
        await harness.pin_step_items(unfrozen, "fetch", items)
        await harness.runs.cancel_run(admin, unfrozen, None)
        await refused(job, unfrozen)
        # A test run of a frozen snapshot that is not a workflow's: an agent's.
        agent_test = (
            await harness.runs.start_run(
                admin,
                StartRunRequest(
                    definition=DefinitionRef(
                        kind="agent", id=new_id("agt"), test_snapshot_id=new_id("snp")
                    ),
                    input={},
                    idempotency_key=new_id("idem"),
                    test=True,
                ),
            )
        ).id
        await harness.pin_step_items(agent_test, "fetch", items)
        await harness.runs.cancel_run(admin, agent_test, None)
        await refused(job, agent_test)
        diagnostic = await harness.start_diagnostic(actions=[SUCCEED])
        await harness.drive(diagnostic)
        await harness.pin_step_items(diagnostic, "fetch", items)
        await refused(job, diagnostic)
        bound = [
            await harness.alert_job_context("A", new_id("wf")),
            await harness.job_context("A"),
            await harness.bound_job_context("A", "oauth_flow"),
            await harness.bound_job_context("A", "webhook_firing"),
            await harness.orphaned_firing_job_context("A"),
            # Not a job at all: a file link's own credential kind, never admitted here.
            await harness.context("A", "file_link"),
        ]
        theirs = await harness.start_workflow("B", test=True)
        await harness.pin_step_items(theirs, "fetch", items)
        await harness.runs.cancel_run(await harness.context("B", "session", "admin"), theirs, None)
        # A bound job is refused before any run is read: the same answer for an eligible run,
        # another tenant's and an unknown one, so it cannot probe run ids either.
        for credential in bound:
            for target in (tested, theirs, new_id("run")):
                await refused(credential, target)

        refusals = []
        for target in (theirs, new_id("run")):
            with pytest.raises(ApiError) as missing:
                await read(job, target, "fetch", None)
            refusals.append((_codes(missing), missing.value.details))
        assert refusals[0] == refusals[1]
        assert refusals[0][0] == ("run.not_found", 404)

    async def test_step_work_refused_with_stale_fencing(self, harness: M09StepWorkHarness) -> None:
        run = await harness.start_workflow()
        first = await harness.claim(run)
        step = _assignment("stp_planted_1", await _threshold(harness))
        await harness.assign_step(run, step)
        assert await harness.step_work.get_step_work(first.ctx, run, first.fencing, "k1") == step
        second = await harness.reclaim(run)
        assert second.fencing > first.fencing

        with pytest.raises(ApiError) as stale_get:
            await harness.step_work.get_step_work(second.ctx, run, first.fencing, "k2")
        assert _codes(stale_get) == ("run_operation.stale_fencing", 409)
        again = await harness.step_work.get_step_work(second.ctx, run, second.fencing, "k3")
        assert again is not None and again.step_id == step.step_id

        with pytest.raises(ApiError) as stale_report:
            await harness.step_work.report_step_result(
                second.ctx, run, step.step_id, first.fencing, _ok({"main": [{"n": 1}]})
            )
        assert _codes(stale_report) == ("run_operation.stale_fencing", 409)
        assert await harness.step_results(run) == []  # nothing recorded for the stale claim
        await harness.step_work.report_step_result(
            second.ctx, run, step.step_id, second.fencing, _ok({"main": [{"n": 1}]})
        )
        assert len(await harness.step_results(run)) == 1

    async def test_get_step_work_repeat_returns_same_assignment(
        self, harness: M09StepWorkHarness
    ) -> None:
        run = await harness.start_workflow()
        claim = await harness.claim(run)
        threshold = await _threshold(harness)
        one, two = _assignment("stp_planted_1", threshold), _assignment("stp_planted_2", threshold)
        await harness.assign_step(run, one)
        await harness.assign_step(run, two)
        work = harness.step_work

        # The same key, and any other call before the step is reported, answer the same step.
        assert await work.get_step_work(claim.ctx, run, claim.fencing, "k1") == one
        assert await work.get_step_work(claim.ctx, run, claim.fencing, "k1") == one
        assert await work.get_step_work(claim.ctx, run, claim.fencing, "k2") == one
        await work.report_step_result(claim.ctx, run, one.step_id, claim.fencing, _ok({}))
        assert await work.get_step_work(claim.ctx, run, claim.fencing, "k3") == two

        # A new claim gets the unreported step again, as a new attempt of the same step.
        fresh = await harness.reclaim(run)
        retried = await work.get_step_work(fresh.ctx, run, fresh.fencing, "k4")
        assert retried is not None
        assert (retried.step_id, retried.attempt) == (two.step_id, two.attempt + 1)
        await work.report_step_result(fresh.ctx, run, two.step_id, fresh.fencing, _ok({}))
        assert await work.get_step_work(fresh.ctx, run, fresh.fencing, "k5") is None

    async def test_partial_item_failure_keeps_successful_items(
        self, harness: M09StepWorkHarness
    ) -> None:
        run = await harness.start_workflow()
        claim = await harness.claim(run)
        threshold = await _threshold(harness)
        items = [{"n": 0}, {"n": 1}, {"n": 2}]
        step = _assignment("stp_planted_1", threshold, items=items)
        await harness.assign_step(run, step)
        await harness.step_work.get_step_work(claim.ctx, run, claim.fencing, "k1")

        # Each item is in exactly one of outputs and item_errors (P4S-25).
        out_of_range = _partial([{"n": 0}, {"n": 2}], failed=3)
        with pytest.raises(ApiError) as bad_index:
            await harness.step_work.report_step_result(
                claim.ctx, run, step.step_id, claim.fencing, out_of_range
            )
        assert _codes(bad_index) == ("request.validation", 400)

        partial = _partial([{"n": 0}, {"n": 2}], failed=1)
        await harness.step_work.report_step_result(
            claim.ctx, run, step.step_id, claim.fencing, partial
        )
        (recorded,) = await harness.step_results(run)
        assert recorded.outputs == {"main": [{"n": 0}, {"n": 2}]}
        assert [e.item_index for e in recorded.item_errors] == [1]

        # By reference the count is the ItemsRef's: index 99 of 3 is refused, index 2 accepted.
        stored = ItemsRef(file_id=new_id("file"), count=3, size_bytes=30)
        referenced = _assignment("stp_planted_3", threshold, by_reference=stored)
        await harness.assign_step(run, referenced)
        await harness.step_work.get_step_work(claim.ctx, run, claim.fencing, "k3")
        with pytest.raises(ApiError) as ref_index:
            await harness.step_work.report_step_result(
                claim.ctx, run, referenced.step_id, claim.fencing, _partial([], failed=99)
            )
        assert _codes(ref_index) == ("request.validation", 400)
        await harness.step_work.report_step_result(
            claim.ctx, run, referenced.step_id, claim.fencing, _partial([], failed=2)
        )
        assert [e.item_index for e in (await harness.step_results(run))[-1].item_errors] == [2]

        # Item errors belong to per_item mode only.
        whole = _assignment("stp_planted_2", threshold, items=items, mode="all_items")
        await harness.assign_step(run, whole)
        await harness.step_work.get_step_work(claim.ctx, run, claim.fencing, "k2")
        with pytest.raises(ApiError) as all_items:
            await harness.step_work.report_step_result(
                claim.ctx, run, whole.step_id, claim.fencing, _partial([], failed=0)
            )
        assert _codes(all_items) == ("request.validation", 400)

        # What a result means, as the model holds it.
        error = _step_error(None)
        for shape in (
            {"status": "succeeded", "error": error},
            {"status": "succeeded", "item_errors": [_step_error(0)]},
            {"status": "failed", "error": error, "outputs": {"main": [{"n": 0}]}},
            {"status": "failed"},
            {"status": "failed", "item_errors": [_step_error(0), _step_error(0)]},
            {"status": "failed", "item_errors": [_step_error(None)]},
        ):
            body: dict[str, Any] = {
                "outputs": {},
                "error": None,
                "duration_ms": 1,
                "tokens": None,
                **shape,
            }
            with pytest.raises(ValidationError):
                StepResult.model_validate(body)

    @pytest.mark.parametrize("kind", ["output.write_file", "output.artifact"])
    async def test_an_unknown_file_output_proceeds_and_asks_nobody(
        self, harness: M09StepWorkHarness, kind: str
    ) -> None:
        """OpenAgenticFramework#655: the write is keyed in M18, so an unknown outcome is made
        again, whether an earlier claim left it or this claim's box completed it unknown."""
        ctx = await harness.context("A", "session", "admin")
        pin = ToolPin(
            package=None, package_version=None, tool_id=kind, schema_version=1, identity_digest=None
        )
        run = await harness.start_workflow()
        first = await harness.claim(run)
        begun = await harness.ledger.begin_operation(first.ctx, _intent(run, pin, first.fencing))
        assert begun.action == "proceed"
        await harness.kill_box(run)
        second = await harness.claim(run)
        intent = _intent(run, pin, second.fencing)
        again = await harness.ledger.begin_operation(second.ctx, intent)
        assert (again.action, again.key, again.pending_action_id) == ("proceed", begun.key, None)
        assert again.entry is not None
        assert (again.entry.state, again.entry.fencing) == ("intended", second.fencing)
        await harness.ledger.complete_operation(
            second.ctx, again.key, second.fencing, OperationOutcome(state="outcome_unknown")
        )
        third = await harness.ledger.begin_operation(second.ctx, intent)
        assert (third.action, third.pending_action_id) == ("proceed", None)
        assert (await harness.runs.get_run(ctx, run)).status != "waiting"
        # It settles as any call does, and another file under the key is still refused.
        stored = {"$file": new_id("fil"), "name": "a", "content_type": "t/p", "size": 1}
        await harness.ledger.complete_operation(
            second.ctx,
            third.key,
            second.fencing,
            OperationOutcome(state="succeeded", result=stored),
        )
        replay = await harness.ledger.begin_operation(second.ctx, intent)
        assert replay.action == "return_result"
        assert replay.entry is not None and replay.entry.result == stored
        with pytest.raises(ApiError) as other:
            await harness.ledger.begin_operation(
                second.ctx, _intent(run, pin, second.fencing, args="sha256:other-args")
            )
        assert _codes(other)[0] == "run_operation.intent_mismatch"

    async def test_report_step_result_advances_once_per_step(
        self, harness: M09StepWorkHarness
    ) -> None:
        run = await harness.start_workflow()
        claim = await harness.claim(run)
        step = _assignment("stp_planted_1", await _threshold(harness))
        await harness.assign_step(run, step)

        with pytest.raises(ApiError) as unassigned:
            await harness.step_work.report_step_result(
                claim.ctx, run, step.step_id, claim.fencing, _ok({})
            )
        assert _codes(unassigned) == ("run.step_not_found", 404)

        await harness.step_work.get_step_work(claim.ctx, run, claim.fencing, "k1")
        await harness.step_work.report_step_result(
            claim.ctx, run, step.step_id, claim.fencing, _ok({"main": [{"n": 1}]})
        )
        with pytest.raises(ApiError) as twice:
            await harness.step_work.report_step_result(
                claim.ctx, run, step.step_id, claim.fencing, _ok({"main": [{"n": 2}]})
            )
        assert _codes(twice) == ("run.step_not_found", 404)
        (recorded,) = await harness.step_results(run)
        assert recorded.outputs == {"main": [{"n": 1}]}

    async def test_submit_form_validates_against_form_schema(
        self, harness: M09StepWorkHarness
    ) -> None:
        person = await harness.context("A", "session", "admin")
        run = await harness.start_workflow()
        claim = await harness.claim(run)
        schema = {
            "type": "object",
            "properties": {"name": {"type": "string"}},
            "required": ["name"],
            "additionalProperties": False,
        }
        form = await harness.pending.create_pending_action(
            claim.ctx, _create("form", run_id=run, step_id="ask", form_schema=schema)
        )
        for values in ({"name": 5}, {}, {"name": "x", "other": 1}, None):
            with pytest.raises(ApiError) as invalid:
                await harness.pending.answer_pending_action(
                    person, form.id, PendingActionAnswer(decision="submit", form_values=values)
                )
            assert _codes(invalid) == ("pending_action.form_invalid", 422)
        assert (await harness.pending.get_pending_action(person, form.id)).status == "open"

        done = await harness.pending.answer_pending_action(
            person, form.id, PendingActionAnswer(decision="submit", form_values={"name": "Ada"})
        )
        assert done.form_values == {"name": "Ada"}
        assert done.status == "approved"

    async def test_form_deadline_outcome_never_approve(self, harness: M09StepWorkHarness) -> None:
        person = await harness.context("A", "session", "admin")
        later = await harness.now() + timedelta(hours=1)
        run = await harness.start_workflow()
        claim = await harness.claim(run)
        schema = {"type": "object"}
        with pytest.raises(ApiError) as approve:
            await harness.pending.create_pending_action(
                claim.ctx,
                _create(
                    "form",
                    run_id=run,
                    step_id="ask",
                    form_schema=schema,
                    deadline=later,
                    deadline_outcome="approve",
                ),
            )
        assert _codes(approve) == ("pending_action.deadline_outcome_not_allowed", 403)

        # A form deadline with reject routes to rejected; the run goes on (section 9).
        form = await harness.pending.create_pending_action(
            claim.ctx,
            _create(
                "form",
                run_id=run,
                step_id="ask",
                form_schema=schema,
                deadline=later,
                deadline_outcome="reject",
            ),
        )
        expired = await harness.expire(form.id)
        assert (expired.status, expired.answered_by_kind) == ("rejected", "deadline")
        assert (await harness.runs.get_run(person, run)).status == "queued"

    async def test_workflow_approval_outcome_from_pinned_node(
        self, harness: M09StepWorkHarness
    ) -> None:
        person = await harness.context("A", "session", "admin")
        later = await harness.now() + timedelta(hours=1)
        outcomes: dict[str, tuple[str, str]] = {
            "reject": ("rejected", "queued"),
            "fail_run": ("expired", "failed"),
        }
        for outcome, (status, run_status) in outcomes.items():
            run = await harness.start_workflow()
            claim = await harness.claim(run)
            action = await harness.pending.create_pending_action(
                claim.ctx,
                _create(
                    "workflow_approval",
                    run_id=run,
                    step_id="approve",
                    deadline=later,
                    deadline_outcome=outcome,
                ),
            )
            assert action.deadline_outcome == outcome
            applied = await harness.expire(action.id)
            assert (applied.status, applied.answered_by_kind) == (status, "deadline"), outcome
            assert (await harness.runs.get_run(person, run)).status == run_status, outcome

        run = await harness.start_workflow()
        claim = await harness.claim(run)
        with pytest.raises(ApiError) as approve:
            await harness.pending.create_pending_action(
                claim.ctx,
                _create(
                    "workflow_approval",
                    run_id=run,
                    step_id="approve",
                    deadline=later,
                    deadline_outcome="approve",
                ),
            )
        assert _codes(approve) == ("pending_action.deadline_outcome_not_allowed", 403)

    async def test_input_accepted_by_workflow_run_waiting_on_event(
        self, harness: M09StepWorkHarness
    ) -> None:
        person = await harness.context("A", "session", "admin")
        run = await harness.start_workflow()
        await harness.claim(run)
        await harness.wait_event(run, "order-42")
        assert (await harness.runs.get_run(person, run)).status == "waiting"

        ack = await harness.runs.send_input(person, run, {"paid": True}, event_key="order-42")
        assert ack.seq == 1
        assert (await harness.runs.get_run(person, run)).status == "queued"
        received = [e for e in await harness.events(run) if e.type == "run.input.received"]
        assert [e.payload["seq"] for e in received] == [1]

        # Resumed: the run waits on nothing now, so the same key is refused.
        with pytest.raises(ApiError) as resumed:
            await harness.runs.send_input(person, run, {"paid": True}, event_key="order-42")
        assert _codes(resumed) == ("run.not_long_lived", 409)

    async def test_input_refused_by_workflow_run_not_waiting_on_event(
        self, harness: M09StepWorkHarness
    ) -> None:
        person = await harness.context("A", "session", "admin")
        waiting = await harness.start_workflow()
        await harness.claim(waiting)
        await harness.wait_event(waiting, "order-42")
        running = await harness.start_workflow()
        await harness.claim(running)
        diagnostic = await harness.start_diagnostic(actions=[SLEEP])
        # Waited on that key once, resumed, and now waits for a person: no longer on the event.
        moved_on = await harness.start_workflow()
        await harness.claim(moved_on)
        await harness.wait_event(moved_on, "order-42")
        assert await harness.resume(moved_on)
        again = await harness.claim(moved_on)
        await harness.pending.create_pending_action(
            again.ctx, _create("workflow_approval", run_id=moved_on, step_id="approve")
        )

        cases: tuple[tuple[str, str | None], ...] = (
            (waiting, "order-43"),  # another key
            (waiting, None),  # no key: a workflow run is not long-lived
            (running, "order-42"),  # not waiting at all
            (diagnostic, "order-42"),  # not a workflow run
            (moved_on, "order-42"),  # waiting, but on a pending action
        )
        for run, key in cases:
            with pytest.raises(ApiError) as refused:
                await harness.runs.send_input(person, run, {"x": 1}, event_key=key)
            assert _codes(refused) == ("run.not_long_lived", 409), (run, key)
        assert (await harness.runs.get_run(person, waiting)).status == "waiting"
        assert not [e for e in await harness.events(waiting) if e.type == "run.input.received"]

    async def test_item_reference_threshold_capped_at_installation_maximum(
        self, harness: M09StepWorkHarness
    ) -> None:
        ctx = await harness.context("A", "session", "admin")
        assert (await harness.settings.get_run_settings(ctx)).item_reference_threshold_mb == 10
        top = RunSettings(retention_days=30, item_reference_threshold_mb=100)
        assert (
            await harness.settings.update_run_settings(ctx, top)
        ).item_reference_threshold_mb == 100

        for value in (0, 101):
            with pytest.raises(ValidationError):
                RunSettings(retention_days=30, item_reference_threshold_mb=value)
            # Built by hand past the model: the callee answers request.validation, never the
            # retention code (P4S-17).
            by_hand = RunSettings.model_construct(
                retention_days=30, item_reference_threshold_mb=value
            )
            with pytest.raises(ApiError) as refused:
                await harness.settings.update_run_settings(ctx, by_hand)
            assert _codes(refused) == ("request.validation", 400)
        assert (await harness.settings.get_run_settings(ctx)).item_reference_threshold_mb == 100

    async def test_inline_output_over_threshold_refused(self, harness: M09StepWorkHarness) -> None:
        ctx = await harness.context("A", "session", "admin")
        await harness.settings.update_run_settings(
            ctx, RunSettings(retention_days=30, item_reference_threshold_mb=1)
        )
        run = await harness.start_workflow()
        claim = await harness.claim(run)
        threshold = await _threshold(harness)
        assert threshold == BYTES_PER_MB
        step = _assignment("stp_planted_1", threshold)
        await harness.assign_step(run, step)
        await harness.step_work.get_step_work(claim.ctx, run, claim.fencing, "k1")

        # Measured as compact UTF-8 JSON: '[{"x":""}]' is 10 bytes around the string.
        over = {"main": [{"x": "a" * (threshold - 9)}]}
        with pytest.raises(ApiError) as refused:
            await harness.step_work.report_step_result(
                claim.ctx, run, step.step_id, claim.fencing, _ok(over)
            )
        assert _codes(refused) == ("request.validation", 400)
        assert await harness.step_results(run) == []

        # A limit_hit result's outputs and errors are ignored, so nothing in them is refused.
        stopped = _assignment("stp_planted_0", threshold)
        stopped_run = await harness.start_workflow()
        stopped_claim = await harness.claim(stopped_run)
        await harness.assign_step(stopped_run, stopped)
        await harness.step_work.get_step_work(
            stopped_claim.ctx, stopped_run, stopped_claim.fencing, "k0"
        )
        limit = StepResult(
            status="limit_hit",
            outputs=over,
            error=None,
            item_errors=[_step_error(99)],
            duration_ms=5,
            tokens=None,
        )
        await harness.step_work.report_step_result(
            stopped_claim.ctx, stopped_run, stopped.step_id, stopped_claim.fencing, limit
        )
        assert [r.status for r in await harness.step_results(stopped_run)] == ["limit_hit"]

        at = {"main": [{"x": "a" * (threshold - 10)}]}
        by_reference = ItemsRef(file_id=new_id("file"), count=1, size_bytes=threshold + 1)
        await harness.step_work.report_step_result(
            claim.ctx,
            run,
            step.step_id,
            claim.fencing,
            _ok({**at, "big": by_reference}),
        )
        assert len(await harness.step_results(run)) == 1

    async def test_step_errors_have_en_and_es(self, harness: M09StepWorkHarness) -> None:
        en, es = load_messages("en"), load_messages("es")
        assert {code for code, _, _ in STEP_ERROR_TEXT} == set(STEP_ERROR_CODES)
        for code, english, spanish in STEP_ERROR_TEXT:
            assert en.get(code) == english, code
            assert es.get(code) == spanish, code

    # --- a workflow step's pin, routes and gate (2026-11-29, OpenAgenticFramework#671) ---------

    async def test_workflow_step_carries_its_nodes_pin_and_only_its_connections_routes(
        self, harness: M09StepWorkHarness
    ) -> None:
        """M09 *Amendments (2026-11-29, OpenAgenticFramework#671)* item 1: a step carries the
        node's own ``tool_pins`` entry and the box routes of **the node's ``connection_id``** and
        no other.

        Two nodes of one run, each on its own connection: neither step may see the other's route.
        A node with no connection gets an empty list, and an empty list is left off the wire, so
        the step a box on an older kernel still has to read is byte-for-byte the step it reads
        today.

        **What this can and cannot prove.** The assignments are handed in, so the suite cannot test
        that M9 *chose* the node's connection -- that is M9's own interpreter, and
        ``StepAssignment`` carries no node connection to check it against (see
        ``test_the_model_cannot_see_whose_connection_the_routes_are``). What the suite does test is
        the hand-out: each step comes back with exactly its own routes and **no trace of another
        step's**, which is a property of ``get_step_work`` and a real way for one connection's
        address to reach the wrong box call. Each assertion below is therefore made twice -- the
        route that must be there, and the other connection's that must not.
        """
        run = await harness.start_workflow()
        claim = await harness.claim(run)
        threshold = await _threshold(harness)
        tool = await harness.add_tool("tool.planted.routed", approval_off=True)
        left, right = new_id("conn"), new_id("conn")
        first = _tool_step(
            "stp_planted_1", threshold, node_id="call_left", tool=tool, connection_id=left
        )
        second = _tool_step(
            "stp_planted_2", threshold, node_id="call_right", tool=tool, connection_id=right
        )
        bare = _tool_step("stp_planted_3", threshold, node_id="call_bare", tool=tool)
        for step in (first, second, bare):
            await harness.assign_step(run, step)
        work = harness.step_work

        handed = await work.get_step_work(claim.ctx, run, claim.fencing, "k1")
        assert handed is not None
        assert handed.node_id == "call_left" and handed.tool == tool
        assert [(r.route, r.connection_id) for r in handed.routes] == [(f"{left}.api", left)]
        # The other node's connection appears nowhere in this step, base URL included.
        assert right not in handed.model_dump_json()
        await work.report_step_result(claim.ctx, run, first.step_id, claim.fencing, _ok({}))

        handed = await work.get_step_work(claim.ctx, run, claim.fencing, "k2")
        assert handed is not None
        assert handed.node_id == "call_right"
        assert [(r.route, r.connection_id) for r in handed.routes] == [(f"{right}.api", right)]
        assert left not in handed.model_dump_json()
        await work.report_step_result(claim.ctx, run, second.step_id, claim.fencing, _ok({}))

        handed = await work.get_step_work(claim.ctx, run, claim.fencing, "k3")
        assert handed is not None and handed.routes == []
        # A node with no connection is given neither connection's address.
        assert left not in handed.model_dump_json() and right not in handed.model_dump_json()
        # Left off the wire when empty: an older box forbids an unknown key.
        assert "routes" not in handed.model_dump()
        assert "routes" not in handed.model_dump_json()

    async def test_gate_decides_a_workflow_call_by_its_own_node(
        self, harness: M09StepWorkHarness
    ) -> None:
        """M09 amendment item 1: the node's own ``approval_off`` and ``safe_after_untrusted``
        apply, **because two nodes may use one tool with different settings.**

        One tool, two nodes, one of them with approval off: that one's call proceeds and the
        other's waits. Read off the tool instead, both would answer the same.
        """
        run = await harness.start_workflow()
        claim = await harness.claim(run)
        threshold = await _threshold(harness)
        # Approval ON for the tool, so the node is the only thing that can turn it off.
        tool = await harness.add_tool("tool.planted.two_nodes")
        await harness.plant_node_use(run, "call_off", approval_off=True)
        off = _tool_step("stp_planted_1", threshold, node_id="call_off", tool=tool)
        on = _tool_step("stp_planted_2", threshold, node_id="call_on", tool=tool)
        work = harness.step_work
        for step in (off, on):
            await harness.assign_step(run, step)

        await work.get_step_work(claim.ctx, run, claim.fencing, "k1")
        proceeds = await harness.ledger.begin_operation(
            claim.ctx, _intent(run, tool, claim.fencing, step=off.step_id)
        )
        assert proceeds.action == "proceed"
        await work.report_step_result(claim.ctx, run, off.step_id, claim.fencing, _ok({}))

        await work.get_step_work(claim.ctx, run, claim.fencing, "k2")
        waits = await harness.ledger.begin_operation(
            claim.ctx, _intent(run, tool, claim.fencing, step=on.step_id)
        )
        assert waits.action == "await_approval"
        assert waits.pending_action_id is not None

    async def test_gate_refuses_a_workflow_call_with_another_nodes_pin(
        self, harness: M09StepWorkHarness
    ) -> None:
        """M09 amendment item 1: a step that is not this run's live activation, a pin that is
        another node's, and a node with no pin are each refused, as an unpinned call is now.

        **And the boundary of that refusal: a recorded operation stays replayable.** The node gate
        belongs where an entry is created, not on the replay of one. A box whose first response was
        lost retries ``begin_operation`` after the assignment has advanced or been released, so a
        gate applied before the ledger lookup would refuse the idempotent replay precisely when it
        is needed. That case is checked below, because it is the one that makes the three refusals
        above safe rather than merely strict.
        """
        run = await harness.start_workflow()
        claim = await harness.claim(run)
        threshold = await _threshold(harness)
        mine = await harness.add_tool("tool.planted.mine", approval_off=True)
        theirs = await harness.add_tool("tool.planted.theirs", approval_off=True)
        live = _tool_step("stp_planted_1", threshold, node_id="call_live", tool=mine)
        later = _tool_step("stp_planted_2", threshold, node_id="call_later", tool=theirs)
        unpinned = _tool_step("stp_planted_3", threshold, node_id="call_unpinned", tool=None)
        work = harness.step_work
        for step in (live, later, unpinned):
            await harness.assign_step(run, step)
        await work.get_step_work(claim.ctx, run, claim.fencing, "k1")

        # Another node's pin, under the live step's own key.
        with pytest.raises(ApiError) as other_pin:
            await harness.ledger.begin_operation(
                claim.ctx, _intent(run, theirs, claim.fencing, step=live.step_id)
            )
        assert _codes(other_pin) == ("request.validation", 400)

        # A step that is not the live activation, even with that step's own pin.
        with pytest.raises(ApiError) as not_live:
            await harness.ledger.begin_operation(
                claim.ctx, _intent(run, theirs, claim.fencing, step=later.step_id)
            )
        assert _codes(not_live) == ("request.validation", 400)

        # The node's own pin under the live step is admitted, so the three refusals above are
        # about the node and not about every call.
        decision = await harness.ledger.begin_operation(
            claim.ctx, _intent(run, mine, claim.fencing, step=live.step_id)
        )
        assert decision.action == "proceed"
        done = await harness.ledger.complete_operation(
            claim.ctx,
            decision.key,
            claim.fencing,
            OperationOutcome(state="succeeded", result={"receipt": "planted-live"}),
        )
        assert done.state == "succeeded"
        await work.report_step_result(claim.ctx, run, live.step_id, claim.fencing, _ok({}))

        # The replay, now that the assignment has been released: the recorded entry answers, and
        # the gate does not run. Before the gate moved behind the ledger lookup this raised
        # ``request.validation`` -- the step is no longer the live activation -- and the box could
        # never recover a lost response.
        replay = await harness.ledger.begin_operation(
            claim.ctx, _intent(run, mine, claim.fencing, step=live.step_id)
        )
        assert replay.action == "return_result"
        assert replay.key == decision.key
        assert replay.entry is not None and replay.entry.result == {"receipt": "planted-live"}

        # A node with no pin at all: refused, as an unpinned call is refused now.
        await work.get_step_work(claim.ctx, run, claim.fencing, "k2")  # ``later``
        await work.report_step_result(claim.ctx, run, later.step_id, claim.fencing, _ok({}))
        await work.get_step_work(claim.ctx, run, claim.fencing, "k3")  # ``unpinned``
        with pytest.raises(ApiError) as no_pin:
            await harness.ledger.begin_operation(
                claim.ctx, _intent(run, mine, claim.fencing, step=unpinned.step_id)
            )
        assert _codes(no_pin) == ("request.validation", 400)


# ================================================================ step rows: listRunSteps
#
# Section 7's step-row names (amended 2026-11-19, glue#356, round 1; oaf-kernel#223). A suite of
# its own, as step work is, so an implementation runs it once it serves ``listRunSteps``.

STEP_ROWS_SUITE = "M09StepRowsSuite"
STEP_ROWS_REAL_ONLY: frozenset[str] = frozenset()
_REAL_ONLY[STEP_ROWS_SUITE] = STEP_ROWS_REAL_ONLY

_SKIP_REASONS = ("no_items", "branch_not_taken", "upstream_skipped", "already_responded")


class M09StepRowsHarness(M09StepWorkHarness, Protocol):
    """``M09StepWorkHarness`` plus section 6's two step-row controls. A real harness writes the
    rows the way its interpreter does; ``node_finished`` may be derived there, and the suite only
    passes ``node_finished=True`` once every activation of that node has ended, so a recorded
    value and a derived one agree."""

    async def add_step(self, run_id: str, step: Step) -> Step:
        """Insert a row (``fake.add_step``); its ``seq`` is assigned, the one passed in ignored.
        An item row whose ``parent_step_id`` is not a node row of the same run raises
        ``ValueError``."""
        ...

    async def update_step(self, run_id: str, step_id: str, **fields: Any) -> Step:
        """Change a row's status, outputs, times or ``node_finished`` (``fake.update_step``)."""
        ...


def _row(
    run_id: str,
    *,
    node_id: str | None = "fetch",
    parent: Step | None = None,
    item_index: int | None = None,
    attempt: int = 1,
    status: str = "queued",
    seq: int = 1,
    started_at: datetime | None = None,
    **fields: Any,
) -> Step:
    """A ``Step`` row as an interpreter inserts it: a node row unless ``parent`` is given."""
    return Step.model_validate(
        {
            "id": new_id("stp"),
            "run_id": run_id,
            "seq": seq,
            "node_id": node_id,
            "parent_step_id": parent.id if parent is not None else None,
            "item_index": item_index,
            "attempt": attempt,
            "status": status,
            "node_finished": False,
            "port": None,
            "outputs": None,
            "skip_reason": None,
            "started_at": started_at,
            "ended_at": None,
            **fields,
        }
    )


async def _all_rows(harness: M09StepRowsHarness, ctx: TenantContext, run_id: str) -> list[Step]:
    page = await harness.runs.list_run_steps(ctx, run_id, PageParams(limit=MAX_LIMIT))
    assert page.next_cursor is None
    return page.items


@register_suite
class M09StepRowsSuite(ContractSuite):
    """Section 7's step-row names: ``listRunSteps`` ordering, grouping, paging, summary-only
    outputs, ``node_finished`` and ``skip_reason``."""

    async def test_list_run_steps_ordered_by_seq_assigned_at_insert(
        self, harness: M09StepRowsHarness
    ) -> None:
        ctx = await harness.context("A", "session", "admin")
        run = await harness.start_workflow()
        now = await harness.now()
        # The seq a caller passes is ignored: the row's place is its insert order.
        planted = [
            _row(run, node_id="a", seq=99),
            _row(run, node_id="b", seq=1),
            _row(run, node_id="c", seq=50),
        ]
        stored = [await harness.add_step(run, step) for step in planted]
        assert [s.seq for s in stored] == [1, 2, 3]
        listed = await _all_rows(harness, ctx, run)
        assert [s.id for s in listed] == [s.id for s in planted]
        assert [s.seq for s in listed] == [1, 2, 3]

        # A later status change never moves a row.
        await harness.update_step(run, planted[0].id, status="running", started_at=now)
        await harness.update_step(run, planted[0].id, status="succeeded", ended_at=now, outputs={})
        again = await _all_rows(harness, ctx, run)
        assert [(s.id, s.seq) for s in again] == [(s.id, s.seq) for s in listed]
        assert again[0].status == "succeeded"

        # Who may read it: the people who may see the run (6.1). Another tenant's run, and a run
        # that does not exist, are not found; a run credential, which no row admits, is refused.
        other = await harness.context("B", "session", "admin")
        for caller, run_id in ((other, run), (ctx, _run_id())):
            with pytest.raises(ApiError) as hidden:
                await harness.runs.list_run_steps(caller, run_id, PageParams())
            assert _codes(hidden) == ("run.not_found", 404)
        claim = await harness.claim(run)
        with pytest.raises(ApiError) as box:
            await harness.runs.list_run_steps(claim.ctx, run, PageParams())
        assert _codes(box) == ("auth.forbidden", 403)

    async def test_item_rows_name_their_node_row_by_parent_step_id(
        self, harness: M09StepRowsHarness
    ) -> None:
        ctx = await harness.context("A", "session", "admin")
        run = await harness.start_workflow()
        node = await harness.add_step(run, _row(run))
        items = [
            await harness.add_step(run, _row(run, parent=node, item_index=i)) for i in range(2)
        ]
        listed = {s.id: s for s in await _all_rows(harness, ctx, run)}
        assert listed[node.id].parent_step_id is None and listed[node.id].item_index is None
        assert [listed[i.id].parent_step_id for i in items] == [node.id, node.id]
        assert [listed[i.id].item_index for i in items] == [0, 1]

        # An agent run's engine steps have no node id, and their item rows still group.
        agent = await harness.start_diagnostic()
        engine = await harness.add_step(agent, _row(agent, node_id=None))
        engine_item = await harness.add_step(
            agent, _row(agent, node_id=None, parent=engine, item_index=0)
        )
        rows = await _all_rows(harness, ctx, agent)
        assert [(s.id, s.node_id, s.parent_step_id) for s in rows] == [
            (engine.id, None, None),
            (engine_item.id, None, engine.id),
        ]

        # The model itself holds the shape: a node row has no parent, an item row has one.
        with pytest.raises(ValidationError):
            Step.model_validate({**node.model_dump(), "parent_step_id": items[0].id})
        with pytest.raises(ValidationError):
            Step.model_validate({**items[0].model_dump(), "parent_step_id": None})

    async def test_add_step_refuses_parent_that_is_not_a_node_row_of_the_run(
        self, harness: M09StepRowsHarness
    ) -> None:
        ctx = await harness.context("A", "session", "admin")
        run = await harness.start_workflow()
        other_run = await harness.start_workflow()
        node = await harness.add_step(run, _row(run))
        item = await harness.add_step(run, _row(run, parent=node, item_index=0))
        foreign = await harness.add_step(other_run, _row(other_run))

        for parent in (item, foreign, _row(run)):  # an item row, another run's, never inserted
            with pytest.raises(ValueError):
                await harness.add_step(run, _row(run, parent=parent, item_index=1))
        # Nothing refused was stored; the accepted rows are unchanged.
        assert [s.id for s in await _all_rows(harness, ctx, run)] == [node.id, item.id]
        assert [s.id for s in await _all_rows(harness, ctx, other_run)] == [foreign.id]

    async def test_list_run_steps_pages_by_seq_without_gap_or_duplicate(
        self, harness: M09StepRowsHarness
    ) -> None:
        ctx = await harness.context("A", "session", "admin")
        run = await harness.start_workflow()
        planted = [await harness.add_step(run, _row(run, node_id=f"n{i}")) for i in range(5)]

        seen: list[Step] = []
        pages: list[list[int]] = []
        cursor: str | None = None
        for _ in range(10):  # bounded: five rows at two a page is three pages
            page = await harness.runs.list_run_steps(ctx, run, PageParams(limit=2, cursor=cursor))
            pages.append([s.seq for s in page.items])
            seen.extend(page.items)
            cursor = page.next_cursor
            if cursor is None:
                break
        assert pages == [[1, 2], [3, 4], [5]]
        assert [s.id for s in seen] == [s.id for s in planted]
        # A page that ends exactly on the last row says so: no cursor to an empty page.
        exact = await harness.runs.list_run_steps(ctx, run, PageParams(limit=5))
        assert len(exact.items) == 5 and exact.next_cursor is None

    async def test_list_run_steps_row_added_mid_listing_comes_after_the_cursor(
        self, harness: M09StepRowsHarness
    ) -> None:
        ctx = await harness.context("A", "session", "admin")
        run = await harness.start_workflow()
        claim = await harness.claim(run)
        assert claim.fencing >= 1  # a live run, mid-flight
        now = await harness.now()
        first = [await harness.add_step(run, _row(run, node_id=f"n{i}")) for i in range(3)]

        page_one = await harness.runs.list_run_steps(ctx, run, PageParams(limit=2))
        assert [s.id for s in page_one.items] == [first[0].id, first[1].id]
        # Between two pages: a new row, and a status change on a row already listed.
        late = await harness.add_step(run, _row(run, node_id="late"))
        await harness.update_step(run, first[0].id, status="running", started_at=now)

        rest: list[Step] = []
        cursor = page_one.next_cursor
        for _ in range(10):
            assert cursor is not None
            page = await harness.runs.list_run_steps(ctx, run, PageParams(limit=2, cursor=cursor))
            rest.extend(page.items)
            cursor = page.next_cursor
            if cursor is None:
                break
        assert [s.id for s in rest] == [first[2].id, late.id]
        everything = [s.id for s in page_one.items] + [s.id for s in rest]
        assert len(everything) == len(set(everything)) == 4  # none skipped, none twice
        assert late.seq > max(s.seq for s in first)

    async def test_list_run_steps_summary_only_run_has_null_outputs(
        self, harness: M09StepRowsHarness
    ) -> None:
        ctx = await harness.context("A", "session", "admin")
        now = await harness.now()
        file_ref = FileRef.model_validate(
            {"$file": new_id("file"), "name": "report.csv", "content_type": "text/csv", "size": 12}
        )
        outputs: dict[str, Any] = {
            "main": ItemsSummary(count=2, items=[{"n": 1}, {"n": 2}]),
            "big": ItemsSummary(
                count=3, items=ItemsRef(file_id=new_id("file"), count=3, size_bytes=40)
            ),
            "file": file_ref,
        }
        listed: dict[bool, Step] = {}
        for summary_only in (False, True):
            run = await harness.start_workflow(summary_only=summary_only)
            node = await harness.add_step(run, _row(run, status="running", started_at=now))
            await harness.update_step(
                run, node.id, status="succeeded", ended_at=now, outputs=outputs, port="main"
            )
            (listed[summary_only],) = await _all_rows(harness, ctx, run)

        kept, summary = listed[False], listed[True]
        assert kept.outputs == outputs
        assert isinstance(kept.outputs["big"], ItemsSummary)
        assert isinstance(kept.outputs["big"].items, ItemsRef)
        assert isinstance(kept.outputs["file"], FileRef)
        # Summary-only: no item data, but the step's record (status, port, times) is kept.
        assert summary.outputs is None
        assert (summary.status, summary.port, summary.ended_at) == ("succeeded", "main", now)
        # A row that has not ended carries no outputs, in any run.
        with pytest.raises(ValidationError):
            _row(_run_id(), status="running", started_at=now, outputs=outputs)

    async def test_node_finished_true_only_after_every_activation_ends(
        self, harness: M09StepRowsHarness
    ) -> None:
        ctx = await harness.context("A", "session", "admin")
        run = await harness.start_workflow()
        now = await harness.now()

        def finished(rows: list[Step]) -> dict[str, bool]:
            return {r.id: r.node_finished for r in rows}

        first = await harness.add_step(run, _row(run, status="running", started_at=now))
        item = await harness.add_step(
            run, _row(run, parent=first, item_index=0, status="running", started_at=now)
        )
        await harness.update_step(run, item.id, status="failed", ended_at=now)
        await harness.update_step(run, first.id, status="failed", ended_at=now)
        # The first activation ended, and a second (the retry) is still to run: not finished.
        second = await harness.add_step(run, _row(run, attempt=2, status="running", started_at=now))
        retried = await harness.add_step(
            run, _row(run, parent=second, item_index=0, attempt=2, status="running", started_at=now)
        )
        rows = await _all_rows(harness, ctx, run)
        assert not any(finished(rows).values())

        await harness.update_step(run, retried.id, status="succeeded", ended_at=now, outputs={})
        assert not any(finished(await _all_rows(harness, ctx, run)).values())  # node row running

        # Every activation of the node has ended: its node rows say so, its item rows never do.
        await harness.update_step(run, second.id, status="succeeded", ended_at=now, outputs={})
        for node_row in (first, second):
            await harness.update_step(run, node_row.id, node_finished=True)
        done = finished(await _all_rows(harness, ctx, run))
        assert done == {first.id: True, item.id: False, second.id: True, retried.id: False}

        # The model holds the per-row half: never on an item row, never on a row still going.
        with pytest.raises(ValidationError):
            Step.model_validate(
                {
                    **retried.model_dump(),
                    "status": "succeeded",
                    "ended_at": now,
                    "node_finished": True,
                }
            )
        with pytest.raises(ValidationError):
            _row(run, status="running", started_at=now, node_finished=True)

    async def test_list_run_steps_skip_reason_only_on_skipped_rows(
        self, harness: M09StepRowsHarness
    ) -> None:
        ctx = await harness.context("A", "session", "admin")
        run = await harness.start_workflow()
        now = await harness.now()
        skipped = [
            await harness.add_step(
                run,
                _row(run, node_id=f"s{i}", status="skipped", ended_at=now, skip_reason=reason),
            )
            for i, reason in enumerate(_SKIP_REASONS)
        ]
        ran = await harness.add_step(
            run, _row(run, node_id="ran", status="running", started_at=now)
        )
        await harness.update_step(run, ran.id, status="succeeded", ended_at=now, outputs={})

        rows = {r.id: r for r in await _all_rows(harness, ctx, run)}
        assert [rows[s.id].skip_reason for s in skipped] == list(_SKIP_REASONS)
        assert {rows[s.id].status for s in skipped} == {"skipped"}
        assert rows[ran.id].skip_reason is None
        # A reason on any other status, or a reason outside the four, is refused.
        for status in ("queued", "running", "waiting", "succeeded", "failed", "cancelled"):
            with pytest.raises(ValidationError):
                Step.model_validate(
                    {**rows[ran.id].model_dump(), "status": status, "skip_reason": "no_items"}
                )
        with pytest.raises(ValidationError):
            _row(run, status="skipped", ended_at=now, skip_reason="because")
        assert get_args(StepRowStatus) == (
            "queued",
            "running",
            "waiting",
            "succeeded",
            "failed",
            "skipped",
            "cancelled",
        )


async def _threshold(harness: M09StepWorkHarness, tenant: str = "A") -> int:
    """The tenant's threshold in bytes, as the interpreter puts it in an assignment."""
    ctx = await harness.context(tenant, "session", "admin")
    settings = await harness.settings.get_run_settings(ctx)
    return settings.item_reference_threshold_mb * BYTES_PER_MB


def _tool_step(
    step_id: str,
    threshold_bytes: int,
    *,
    node_id: str,
    tool: ToolPin | None,
    connection_id: str | None = None,
) -> StepAssignment:
    """A ``tool.call`` step of one node: that node's own pin, and the routes of that node's own
    connection and no other (M09 *Amendments (2026-11-29, OpenAgenticFramework#671)* item 1).

    With no connection it carries no routes at all, so the key is left off the wire.
    """
    routes = (
        []
        if connection_id is None
        else [
            StepRoute(
                route=f"{connection_id}.api",
                base_url="https://api.example.test",
                connection_id=connection_id,
            )
        ]
    )
    return StepAssignment(
        step_id=step_id,
        node_id=node_id,
        node_kind=NodeKindRef(slug="tool.call", version=1),
        mode="per_item",
        items=[{"n": 1}],
        resolved_settings=[{"args": {}}],
        tool=tool,
        code=None,
        attempt=1,
        timeout_s=300,
        item_reference_threshold_bytes=threshold_bytes,
        routes=routes,
    )


def _assignment(
    step_id: str,
    threshold_bytes: int,
    *,
    items: list[dict[str, Any]] | None = None,
    mode: Literal["per_item", "all_items"] = "per_item",
    by_reference: ItemsRef | None = None,
) -> StepAssignment:
    """A ``data.set`` step over planted items (or a stored list), settings already resolved by
    M9; by reference the resolved settings are a stored list too (P4S-25)."""
    planted = items if items is not None else [{"n": 1}]
    settings: ResolvedSettings = (
        [{"fields": {"ok": True}} for _ in planted]
        if mode == "per_item"
        else {"fields": {"ok": True}}
    )
    if by_reference is not None:
        settings = ItemsRef(file_id=new_id("file"), count=by_reference.count, size_bytes=10)
    return StepAssignment(
        step_id=step_id,
        node_id="set_fields",
        node_kind=NodeKindRef(slug="data.set", version=1),
        mode=mode,
        items=planted if by_reference is None else by_reference,
        resolved_settings=settings,
        tool=None,
        code=None,
        attempt=1,
        timeout_s=300,
        item_reference_threshold_bytes=threshold_bytes,
    )


def _ok(outputs: dict[str, Any]) -> StepResult:
    return StepResult(status="succeeded", outputs=outputs, error=None, duration_ms=5, tokens=None)


def _step_error(item_index: int | None) -> StepError:
    """A planted code-step failure; it carries ``exception_type`` as a box sends it (#52)."""
    return StepError(
        code="step.code_error",
        message="planted",
        item_index=item_index,
        details={"exception_type": "KeyError"},
    )


def _partial(succeeded: list[dict[str, Any]], *, failed: int) -> StepResult:
    return StepResult(
        status="failed",
        outputs={"main": succeeded},
        error=None,
        item_errors=[_step_error(failed)],
        duration_ms=5,
        tokens=None,
    )


def _run_id() -> str:
    """A run id M11's firing definer would have pre-allocated."""
    return new_id("run")


def _agent_start(
    agent_id: str, version: int | None, *, snapshot: DefinitionRef | None = None
) -> StartRunRequest:
    """``start_run`` of an agent version, or (``snapshot``) a test run of its draft."""
    return StartRunRequest(
        definition=snapshot or DefinitionRef(kind="agent", id=agent_id, version=version),
        input={},
        test=snapshot is not None,
        idempotency_key=new_id("idm"),
    )


def _alert_start(workflow_id: str, version: int) -> StartRunRequest:
    """M13's delivery of an alert whose channel is a workflow (glue#372): ``start_run`` of that
    published version with the alert as its input."""
    return StartRunRequest(
        definition=DefinitionRef(kind="workflow", id=workflow_id, version=version),
        input={
            "condition": "workflow_failed",
            "subject_kind": "workflow",
            "subject_id": workflow_id,
            "details": {},
        },
        idempotency_key=new_id("idm"),
    )


def _diagnostic_start() -> StartRunRequest:
    return StartRunRequest(
        definition=DefinitionRef(kind="diagnostic", id="diagnostic", version=1),
        input={"actions": [SLEEP]},
        idempotency_key=new_id("idm"),
    )


def _tool_completed(run_id: str, tool: ToolPin, *, untrusted: bool) -> RunEventIn:
    """The box's ``run.tool_call.completed`` for that tool, saying ``untrusted`` of its result."""
    return RunEventIn(
        type="run.tool_call.completed",
        payload={
            "run_id": run_id,
            "step_id": "step-1",
            "tool_id": tool.tool_id,
            "schema_version": tool.schema_version,
            "output": {"text": "planted"},
            "untrusted": untrusted,
        },
    )


def _intent(
    run_id: str,
    tool: ToolPin,
    fencing: int,
    *,
    step: str = "step-1",
    item: int = 0,
    args: str = "sha256:planted-args",
) -> OperationIntent:
    """One write/act call the box is about to make. The key is M9's, from (run, step, item)."""
    return OperationIntent(
        run_id=run_id,
        step_id=step,
        item_index=item,
        tool=tool,
        fencing=fencing,
        args_digest=args,
    )


def _calling(run_id: str, tool: ToolPin, fencing: int, args: dict[str, Any]) -> OperationIntent:
    """``_intent`` for a real call: its arguments and their own digest."""
    return OperationIntent(
        run_id=run_id,
        step_id="step-1",
        item_index=0,
        tool=tool,
        fencing=fencing,
        args_digest=args_digest(args),
        proposed_call=ProposedCall(schema_version=tool.schema_version, input=args),
    )


def _create(
    kind: PendingActionKind,
    *,
    run_id: str | None = None,
    step_id: str | None = None,
    form_schema: dict[str, Any] | None = None,
    deadline: datetime | None = None,
    deadline_outcome: str | None = None,
    confirms: ConfirmedCall | None = None,
) -> PendingActionCreate:
    """A pending action to create, with planted subject and description."""
    return PendingActionCreate.model_validate(
        {
            "kind": kind,
            "run_id": run_id,
            "step_id": step_id,
            "subject": "Planted subject",
            "description": "Planted description.",
            "form_schema": form_schema,
            "deadline": deadline,
            "deadline_outcome": deadline_outcome,
            "confirms": confirms,
        }
    )


async def _claimed(harness: M09Harness, tenant: str = "A") -> tuple[str, Claim]:
    """A diagnostic run claimed and running in its box: where a box call starts."""
    run = await harness.start_diagnostic(tenant, actions=[SLEEP])
    claim = await harness.claim(run)
    await harness.box_reports.report_box_state(claim.ctx, run, claim.fencing, "started", None)
    return run, claim


async def _triggered_claimed(harness: M09Harness, label: str) -> tuple[str, Claim]:
    """A triggered run, claimed and running. A triggered start is the only phase 2 path that sets
    ``untrusted_input_seen`` (webhook payloads and polled items are outside text, 6.5, plan gap
    G31); tool-result and engine marking arrive with the tools and engines in phase 3. Each call
    uses its own trigger so no test runs into one trigger's ``max_running``."""
    job = await harness.job_context("A", f"trg_planted_{label}")
    started = await harness.triggered.start_triggered_run(
        job,
        f"trg_planted_{label}",
        "firing-1",
        {"body": "planted"},
        TriggerLimits(),
        _run_id(),
        DIAGNOSTIC_TARGET,
        None,
    )
    claim = await harness.claim(started.run_id)
    await harness.box_reports.report_box_state(
        claim.ctx, started.run_id, claim.fencing, "started", None
    )
    return started.run_id, claim


async def _untrusted_if(harness: M09Harness, untrusted: bool, label: str) -> tuple[str, Claim]:
    """A claimed run, started the way that sets ``untrusted_input_seen`` when the row asks."""
    if not untrusted:
        return await _claimed(harness)
    return await _triggered_claimed(harness, label)


def _no_filter() -> RunFilter:
    return RunFilter()


def _page() -> PageParams:
    return PageParams(limit=MAX_LIMIT)


def _ids(page: Page[RunSummary]) -> set[str]:
    return {row.id for row in page.items}


async def _going(harness: M09Harness, ctx: TenantContext) -> int:
    """Runs of that tenant going at once: what a per-tenant cap counts."""
    page = await harness.runs.list_runs(ctx, _no_filter(), _page())
    return len([r for r in page.items if r.status in ("starting", "running")])
