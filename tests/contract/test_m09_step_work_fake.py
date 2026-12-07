# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""Runs ``M09StepWorkSuite`` (section 7's phase 4 names) against ``FakeOrchestrator``, plus the
fake's phase 4 controls (section 6 *Phase 4 controls*, oaf-kernel#32).

The harness is the phase 2 and 3 one with the phase 4 steps added; every step is one of the
section 6 controls, so the suite drives nothing the contract does not name.
"""

from collections.abc import Iterable
from contextlib import AbstractContextManager
from datetime import timedelta
from typing import Any, Literal

import pytest

from contract.test_m09_fake import FakeM09Harness
from oaf_kernel.context import TenantContext
from oaf_kernel.contracts import m08_workflows, m15_assistant
from oaf_kernel.contracts.m01_identity import (
    RunScope,
    Target,
    TargetRef,
    serving_bound_targets,
    serving_operation,
)
from oaf_kernel.contracts.m09_orchestrator import (
    DefinitionRef,
    StartRunRequest,
    StepAssignment,
    StepResult,
    StepWork,
)
from oaf_kernel.errors import ApiError
from oaf_kernel.fakes.m09_orchestrator import OPERATIONS, ToolUseSetting
from oaf_kernel.ids import new_id
from oaf_kernel.testing.harness import REAL_ONLY as ALL_REAL_ONLY
from oaf_kernel.testing.harness import SUITES
from oaf_kernel.testing.m09_orchestrator import (
    STEP_WORK_REAL_ONLY,
    STEP_WORK_SUITE,
    M09StepWorkSuite,
)


class FakeStepWorkHarness(FakeM09Harness):
    @property
    def step_work(self) -> StepWork:
        return self.fake

    async def start_workflow(
        self,
        tenant: str = "A",
        *,
        summary_only: bool = False,
        test: bool = False,
        snapshot: bool = True,
    ) -> str:
        self._keys += 1
        definition = (
            DefinitionRef(kind="workflow", id=new_id("wf"), test_snapshot_id=new_id("wfs"))
            if test and snapshot
            else DefinitionRef(kind="workflow", id=new_id("wf"), version=1)
        )
        request = StartRunRequest(
            definition=definition,
            test=test,
            input={"summary_only": True} if summary_only else {},
            idempotency_key=f"idem-planted-wf-{self._keys}",
        )
        ctx = await self.context(tenant, "session", "admin")
        return (await self.fake.start_run(ctx, request)).id

    async def assign_step(self, run_id: str, assignment: StepAssignment) -> None:
        self.fake.assign_step(run_id, assignment)

    async def plant_node_use(
        self,
        run_id: str,
        node_id: str,
        *,
        approval_off: bool = False,
        safe_after_untrusted: bool = False,
    ) -> None:
        self.fake.plant_node_use(
            run_id,
            node_id,
            ToolUseSetting(approval_off=approval_off, safe_after_untrusted=safe_after_untrusted),
        )

    async def step_results(self, run_id: str) -> list[StepResult]:
        return self.fake.step_results(run_id)

    async def pin_step_items(
        self, run_id: str, node_id: str, items: list[dict[str, Any]], summary_only: bool = False
    ) -> None:
        self.fake.pin_step_items(run_id, node_id, items, summary_only=summary_only)

    async def wait_event(self, run_id: str, key: str) -> None:
        self.fake.wait_event(run_id, key)

    async def bound_job_context(
        self, tenant: str, source_kind: Literal["oauth_flow", "webhook_firing"]
    ) -> TenantContext:
        scopes = {
            "oauth_flow": {
                "client_secret_id": new_id("sec"),
                "connection_secret_id": new_id("sec"),
            },
            "webhook_firing": {"trigger_id": new_id("trg")},
        }
        return self.identity.mint_bound_job(
            self.tenant_id(tenant), source_kind, new_id("src"), scopes[source_kind]
        )

    async def orphaned_firing_job_context(self, tenant: str = "A") -> TenantContext:
        ctx = await self.job_context(tenant)
        self.bindings.delete_trigger_of(ctx)
        return ctx

    async def start_workflow_of(self, user: TenantContext, workflow_id: str) -> str:
        self._keys += 1
        await self.identity.register_resource(user, TargetRef(kind="workflow", id=workflow_id))
        request = StartRunRequest(
            definition=DefinitionRef(kind="workflow", id=workflow_id, version=1),
            input={},
            idempotency_key=f"idem-planted-wf-{self._keys}",
        )
        return (await self.fake.start_run(user, request)).id

    def _declare_m01(self) -> None:
        """M1 as it decides the assistant's reads: the M08 actions, the operation each of the
        assistant's M08 tools checks, and M15's section 3 rows."""
        self.identity.declare_actions(m08_workflows.ACTIONS)
        self.identity.declare_operations(
            {op: "workflow.read" for op in ("getWorkflow", "previewExpression", "checkExpression")}
        )
        self.identity.declare_operation_reads(m15_assistant.OPERATION_READS)

    async def assistant_previewing(self, user: TenantContext) -> TenantContext:
        self._declare_m01()
        run = await self.start_assistant(user)
        await self.identity.record_run_scope(
            user,
            run,
            RunScope(
                version_ref="assistant:assistant:1",
                started_by=user.actor.id,
                bound_connection_ids=frozenset(),
                providers=frozenset(),
                child_refs=frozenset(),
                on_behalf_of_user_id=user.actor.id,
                allowed_operations=m15_assistant.ASSISTANT_ALLOWED_OPERATIONS,
            ),
        )
        return (await self.claim(run)).ctx

    async def plain_run_pinning(self, user: TenantContext, workflow_id: str) -> TenantContext:
        self._declare_m01()
        self._keys += 1
        request = StartRunRequest(
            definition=DefinitionRef(kind="workflow", id=new_id("wf"), version=1),
            input={},
            idempotency_key=f"idem-planted-plain-{self._keys}",
        )
        run = (await self.fake.start_run(user, request)).id
        await self.identity.record_run_scope(
            user,
            run,
            RunScope(
                version_ref="workflow:planted:1",
                started_by=user.actor.id,
                bound_connection_ids=frozenset(),
                providers=frozenset(),
                child_refs=frozenset({workflow_id}),
            ),
        )
        ctx = (await self.claim(run)).ctx
        # The control: M1 alone admits this run's read of the workflow it pins.
        with serving_operation("previewExpression"):
            await self.identity.authorize(
                ctx, "workflow.read", Target(ref=TargetRef(kind="workflow", id=workflow_id))
            )
        return ctx

    def run_workflows(self, workflow_ids: Iterable[str]) -> AbstractContextManager[None]:
        return serving_bound_targets("run_workflows", workflow_ids)


@pytest.fixture
def harness() -> FakeStepWorkHarness:
    return FakeStepWorkHarness()


class TestM09StepWorkFake(M09StepWorkSuite):
    pass


# --- the registries and the fake's own controls ------------------------------------------------

# Contract section 7's phase 4 names this suite writes, copied from the contract (glue#348).
STEP_WORK_NAMES = frozenset(
    {
        "test_get_step_items_refuses_summary_only_run",
        "test_get_step_items_admits_on_behalf_of_run_only_serving_preview_on_a_bound_run",
        "test_get_step_items_refuses_on_behalf_of_run_outside_preview_or_on_an_unbound_run",
        "test_get_step_items_admits_job_only_for_a_workflow_test_run",
        "test_step_work_refused_with_stale_fencing",
        "test_get_step_work_repeat_returns_same_assignment",
        "test_partial_item_failure_keeps_successful_items",
        "test_report_step_result_advances_once_per_step",
        "test_submit_form_validates_against_form_schema",
        "test_form_deadline_outcome_never_approve",
        "test_workflow_approval_outcome_from_pinned_node",
        "test_input_accepted_by_workflow_run_waiting_on_event",
        "test_input_refused_by_workflow_run_not_waiting_on_event",
        "test_item_reference_threshold_capped_at_installation_maximum",
        "test_inline_output_over_threshold_refused",
        "test_step_errors_have_en_and_es",
        # OpenAgenticFramework#655.
        "test_an_unknown_file_output_proceeds_and_asks_nobody",
        # M09 *Amendments (2026-11-29, OpenAgenticFramework#671)* item 5.
        "test_workflow_step_carries_its_nodes_pin_and_only_its_connections_routes",
        "test_gate_decides_a_workflow_call_by_its_own_node",
        "test_gate_refuses_a_workflow_call_with_another_nodes_pin",
    }
)


def test_the_step_work_suite_writes_exactly_these_names() -> None:
    written = {n for n in dir(M09StepWorkSuite) if n.startswith("test_")}
    assert written == STEP_WORK_NAMES
    assert SUITES[STEP_WORK_SUITE] is M09StepWorkSuite
    assert ALL_REAL_ONLY[STEP_WORK_SUITE] == STEP_WORK_REAL_ONLY == frozenset()


def test_fail_next_reaches_the_step_work_operations() -> None:
    assert {"get_step_work", "report_step_result", "get_step_items"} <= OPERATIONS


async def test_fail_next_fails_get_step_work_once() -> None:
    harness = FakeStepWorkHarness()
    run = await harness.start_workflow()
    claim = await harness.claim(run)
    harness.fake.fail_next("get_step_work", "run.ended")
    with pytest.raises(ApiError) as told:
        await harness.fake.get_step_work(claim.ctx, run, claim.fencing, "k1")
    assert (told.value.code, told.value.status) == ("run.ended", 409)
    assert await harness.fake.get_step_work(claim.ctx, run, claim.fencing, "k1") is None


async def test_assign_step_and_wait_event_need_a_workflow_run() -> None:
    harness = FakeStepWorkHarness()
    diagnostic = await harness.start_diagnostic()
    with pytest.raises(ValueError):
        harness.fake.wait_event(diagnostic, "k")
    with pytest.raises(ValueError):
        harness.fake.assign_step(diagnostic, None)  # type: ignore[arg-type]


async def test_ended_run_refuses_step_work_with_run_ended() -> None:
    harness = FakeStepWorkHarness()
    run = await harness.start_workflow()
    claim = await harness.claim(run)
    session = await harness.context("A", "session", "admin")
    await harness.fake.cancel_run(session, run, None)
    # The run end revoked the claim's credential, so a fresh run context of that run is needed
    # to reach the status check behind authentication.
    _, live = harness.identity.issue("run", harness.tenant_id("A"), run, timedelta(minutes=5))
    assert live is not None
    for call in (
        harness.fake.get_step_work(live, run, claim.fencing, "k1"),
        harness.fake.report_step_result(
            live,
            run,
            "stp_planted",
            claim.fencing,
            StepResult(status="succeeded", outputs={}, error=None, duration_ms=1, tokens=None),
        ),
    ):
        with pytest.raises(ApiError) as ended:
            await call
        assert ended.value.code == "run.ended"
