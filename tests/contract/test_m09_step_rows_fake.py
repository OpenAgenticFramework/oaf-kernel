# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""Runs ``M09StepRowsSuite`` (section 7's step-row names, glue#356) against ``FakeOrchestrator``,
plus the fake's step-row controls (section 6 *Step rows*, oaf-kernel#223)."""

from typing import Any

import pytest

from contract.test_m09_step_work_fake import FakeStepWorkHarness
from oaf_kernel.contracts.m09_orchestrator import Step
from oaf_kernel.errors import ApiError
from oaf_kernel.fakes.m09_orchestrator import OPERATIONS
from oaf_kernel.ids import new_id
from oaf_kernel.pagination import PageParams, encode_cursor
from oaf_kernel.testing.harness import REAL_ONLY as ALL_REAL_ONLY
from oaf_kernel.testing.harness import SUITES
from oaf_kernel.testing.m09_orchestrator import (
    STEP_ROWS_REAL_ONLY,
    STEP_ROWS_SUITE,
    M09StepRowsSuite,
)


class FakeStepRowsHarness(FakeStepWorkHarness):
    async def add_step(self, run_id: str, step: Step) -> Step:
        return self.fake.add_step(run_id, step)

    async def update_step(self, run_id: str, step_id: str, **fields: Any) -> Step:
        return self.fake.update_step(run_id, step_id, **fields)


@pytest.fixture
def harness() -> FakeStepRowsHarness:
    return FakeStepRowsHarness()


class TestM09StepRowsFake(M09StepRowsSuite):
    pass


# Contract section 7's step-row names, copied from the contract (glue#356, round 1).
STEP_ROWS_NAMES = frozenset(
    {
        "test_list_run_steps_ordered_by_seq_assigned_at_insert",
        "test_item_rows_name_their_node_row_by_parent_step_id",
        "test_add_step_refuses_parent_that_is_not_a_node_row_of_the_run",
        "test_list_run_steps_pages_by_seq_without_gap_or_duplicate",
        "test_list_run_steps_row_added_mid_listing_comes_after_the_cursor",
        "test_list_run_steps_summary_only_run_has_null_outputs",
        "test_node_finished_true_only_after_every_activation_ends",
        "test_list_run_steps_skip_reason_only_on_skipped_rows",
    }
)


def test_the_step_rows_suite_writes_exactly_these_names() -> None:
    written = {n for n in dir(M09StepRowsSuite) if n.startswith("test_")}
    assert written == STEP_ROWS_NAMES
    assert SUITES[STEP_ROWS_SUITE] is M09StepRowsSuite
    assert ALL_REAL_ONLY[STEP_ROWS_SUITE] == STEP_ROWS_REAL_ONLY == frozenset()


def _node(run_id: str) -> Step:
    return Step.model_validate(
        {
            "id": new_id("stp"),
            "run_id": run_id,
            "seq": 1,
            "node_id": "fetch",
            "parent_step_id": None,
            "item_index": None,
            "attempt": 1,
            "status": "queued",
            "node_finished": False,
            "port": None,
            "outputs": None,
            "skip_reason": None,
            "started_at": None,
            "ended_at": None,
        }
    )


async def test_fail_next_reaches_list_run_steps_once() -> None:
    harness = FakeStepRowsHarness()
    assert "list_run_steps" in OPERATIONS
    run = await harness.start_workflow()
    ctx = await harness.context("A", "session", "admin")
    harness.fake.fail_next("list_run_steps", "run.not_found")
    with pytest.raises(ApiError) as told:
        await harness.fake.list_run_steps(ctx, run, PageParams())
    assert (told.value.code, told.value.status) == ("run.not_found", 404)
    assert (await harness.fake.list_run_steps(ctx, run, PageParams())).items == []


async def test_update_step_never_moves_a_row_or_its_place() -> None:
    harness = FakeStepRowsHarness()
    run = await harness.start_workflow()
    row = harness.fake.add_step(run, _node(run))
    for field, value in (("seq", 9), ("id", "stp_other"), ("parent_step_id", row.id)):
        with pytest.raises(ValueError):
            harness.fake.update_step(run, row.id, **{field: value})
    with pytest.raises(ValueError):
        harness.fake.update_step(run, "stp_absent", status="running")
    # A row naming another run, or inserted twice, is a test bug.
    other = await harness.start_workflow()
    with pytest.raises(ValueError):
        harness.fake.add_step(other, _node(run))
    with pytest.raises(ValueError):
        harness.fake.add_step(run, row)


async def test_a_cursor_that_is_not_a_seq_is_a_bad_cursor() -> None:
    harness = FakeStepRowsHarness()
    run = await harness.start_workflow()
    ctx = await harness.context("A", "session", "admin")
    harness.fake.add_step(run, _node(run))
    for position in ({"seq": "1"}, {"seq": True}, {"seq": -1}, {"after": 1}):
        with pytest.raises(ApiError) as bad:
            await harness.fake.list_run_steps(
                ctx, run, PageParams(cursor=encode_cursor(position, ctx))
            )
        assert bad.value.code == "request.bad_cursor"
    # Another tenant's cursor is refused by the kernel's cursor rule.
    other = await harness.context("B", "session", "admin")
    with pytest.raises(ApiError) as foreign:
        await harness.fake.list_run_steps(
            ctx, run, PageParams(cursor=encode_cursor({"seq": 0}, other))
        )
    assert foreign.value.code == "request.bad_cursor"
