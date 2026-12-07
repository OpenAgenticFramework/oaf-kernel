# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""``M09AssignmentsSuite`` on ``FakeOrchestrator`` over ``FakeTools`` (OpenAgenticFramework#671),
and wrong implementations of it."""

from typing import Any

import pytest

from contract.test_assignments_wrong import must_fail
from contract.test_m05_assignments_fake import ctx_of
from contract.test_m09_step_work_fake import FakeStepWorkHarness
from oaf_kernel.contracts.m05_tools import AssignmentTarget
from oaf_kernel.contracts.m09_orchestrator import DefinitionRef, StartRunRequest
from oaf_kernel.errors import ApiError
from oaf_kernel.fakes.m05_tools import FakeTools
from oaf_kernel.fakes.m09_orchestrator import FakeOrchestrator
from oaf_kernel.ids import new_id
from oaf_kernel.testing.harness import REAL_ONLY, SUITES
from oaf_kernel.testing.m09_assignments import ASSIGNMENTS_NAMES, M09AssignmentsSuite
from oaf_kernel.testing.m09_orchestrator import Claim


def _target(kind: str, target_id: str) -> AssignmentTarget:
    return AssignmentTarget.model_validate({"target_kind": kind, "target_id": target_id})


class FakeM09AssignmentsHarness(FakeStepWorkHarness):
    def __init__(self) -> None:
        super().__init__()
        self.tools = FakeTools(identity=self.identity)  # M05 reads what M9 recorded in M1
        self.fake.tools = self.tools

    async def start_bound(
        self, kind: Any, target_id: str, connection_ids: list[str], *, test: bool = False
    ) -> str:
        self._keys += 1
        await self.publish_agent(target_id, 1)
        definition = (
            DefinitionRef(kind=kind, id=target_id, test_snapshot_id=new_id("snap"))
            if test
            else DefinitionRef(kind=kind, id=target_id, version=1)
        )
        request = StartRunRequest(
            definition=definition,
            test=test,
            input={},
            idempotency_key=f"idem-planted-bound-{self._keys}",
        )
        ctx = await self.context("A", "session", "admin")
        run = (await self.fake.start_run(ctx, request)).id
        self.fake.plant_bound_connections(run, connection_ids)
        return run

    async def launch(self, run_id: str) -> Claim | None:
        ctx = await self.fake.launch(run_id)
        if ctx is None:
            return None
        return Claim(ctx=ctx, fencing=self.fake.current_fencing(run_id))

    async def add_connection(self, *, name: str, restricted: bool) -> str:
        owner = ctx_of(self.tenant_id("A"), "session")
        conn = self.tools.add_connection(owner, name=name, kind="http_bearer").connection_id
        if restricted:
            self.tools.restrict(conn)
        return conn

    async def assign(self, connection_id: str, kind: str, target_id: str) -> None:
        self.tools.plant_assignment(self.tenant_id("A"), connection_id, _target(kind, target_id))

    async def unassign(self, connection_id: str, kind: str, target_id: str) -> None:
        self.tools.remove_assignment(self.tenant_id("A"), connection_id, _target(kind, target_id))

    async def plant_node_connection(self, run_id: str, node_id: str, connection_id: str) -> None:
        self.fake.plant_node_connection(run_id, node_id, connection_id)


class TestM09AssignmentsFake(M09AssignmentsSuite):
    @pytest.fixture
    def harness(self) -> FakeM09AssignmentsHarness:
        return FakeM09AssignmentsHarness()


def test_the_suite_is_registered_and_holds_its_names() -> None:
    assert SUITES["M09AssignmentsSuite"] is M09AssignmentsSuite
    assert "M09AssignmentsSuite" not in REAL_ONLY
    assert {n for n in dir(M09AssignmentsSuite) if n.startswith("test_")} == set(ASSIGNMENTS_NAMES)


async def test_a_launch_with_bound_connections_and_no_m05_never_starts_unchecked() -> None:
    h = FakeM09AssignmentsHarness()
    h.fake.tools = None
    run = await h.start_bound("workflow", new_id("wf"), ["conn_1"])
    with pytest.raises(ValueError):
        await h.launch(run)
    assert await h.box_of(run) is None


# --- wrong implementations -----------------------------------------------------------------------


class NeverAsks(FakeOrchestrator):
    """Starts the box without M05's routes."""

    async def launch(self, run_id):
        self._bound_connections.pop(run_id, None)
        return await super().launch(run_id)


class _Routes:
    def __init__(self, tools: FakeTools) -> None:
        self._tools = tools

    async def route_specs(self, ctx: Any, connection_ids: list[str]) -> Any:
        return await self._tools.route_specs(ctx, connection_ids)


class _ChangedRoutes(FakeOrchestrator):
    routes: type[_Routes] = _Routes

    async def launch(self, run_id):
        kept = self.tools
        self.tools = self.routes(kept)  # type: ignore[arg-type]
        try:
            return await super().launch(run_id)
        finally:
            self.tools = kept


class IgnoresTheRefusal(_ChangedRoutes):
    class routes(_Routes):
        async def route_specs(self, ctx, connection_ids):
            try:
                return await super().route_specs(ctx, connection_ids)
            except ApiError:
                return []


class AsksOneOnly(_ChangedRoutes):
    class routes(_Routes):
        async def route_specs(self, ctx, connection_ids):
            return await super().route_specs(ctx, connection_ids[:1])


class AsksTheLastOnly(_ChangedRoutes):
    class routes(_Routes):
        async def route_specs(self, ctx, connection_ids):
            return await super().route_specs(ctx, connection_ids[-1:])


class AnotherReason(_ChangedRoutes):
    class routes(_Routes):
        async def route_specs(self, ctx, connection_ids):
            try:
                return await super().route_specs(ctx, connection_ids)
            except ApiError as exc:
                raise ApiError("box.start_failed", status=503, details=exc.details) from None


class NamesNothing(FakeOrchestrator):
    def _end(self, row, status, **more):
        more.pop("details", None)
        super()._end(row, status, **more)


class AlwaysDetails(FakeOrchestrator):
    def _end(self, row, status, **more):
        more["details"] = more.get("details") or {"none": True}
        super()._end(row, status, **more)


class BoxFirst(FakeOrchestrator):
    """The box is started and then the routes are asked."""

    async def launch(self, run_id):
        bound = self._bound_connections.pop(run_id, frozenset())
        ctx = await super().launch(run_id)
        self._bound_connections[run_id] = bound
        row = self._own_row(run_id)
        if bound:
            try:
                await self.tools.route_specs(ctx, sorted(bound))
            except ApiError as refused:
                self._end(row, "failed", reason=refused.code, details=refused.details)
                return None
        return ctx


class KeepsTheRunCredential(FakeOrchestrator):
    def _run_end(self, row):
        if row.status_reason != "connection.not_assigned":
            super()._run_end(row)


class RecordsNoTarget(FakeOrchestrator):
    """Records a scope that names no agent or workflow."""

    async def launch(self, run_id):
        row = self._own_row(run_id)
        kept = row.definition
        row.definition = kept.model_copy(update={"kind": "diagnostic"})
        try:
            return await super().launch(run_id)
        finally:
            row.definition = kept


class NoConnectionNamed(FakeOrchestrator):
    def _names_its_connection(self, run_id, node_id, error):
        return error


class BelievesTheBox(FakeOrchestrator):
    def _names_its_connection(self, run_id, node_id, error):
        if error is not None and "connection_id" in error.details:
            return error
        return super()._names_its_connection(run_id, node_id, error)


class NamesEveryRefusal(FakeOrchestrator):
    def _names_its_connection(self, run_id, node_id, error):
        named = self._node_connection.get((run_id, node_id))
        if error is None or named is None:
            return super()._names_its_connection(run_id, node_id, error)
        return error.model_copy(update={"details": {**error.details, "connection_id": named}})


class NamesAnyConnection(FakeOrchestrator):
    """The run's first, not the node's."""

    def _names_its_connection(self, run_id, node_id, error):
        first = next((n for r, n in self._node_connection if r == run_id), node_id)
        return super()._names_its_connection(run_id, first, error)


class WholeStepOnly(FakeOrchestrator):
    def _names_its_connection(self, run_id, node_id, error):
        if error is not None and error.item_index is not None:
            return error
        return super()._names_its_connection(run_id, node_id, error)


class Retries(FakeOrchestrator):
    async def report_step_result(self, ctx, run_id, step_id, fencing, result):
        held = self._assigned[run_id].assignment
        await super().report_step_result(ctx, run_id, step_id, fencing, result)
        if result.status == "failed":
            again = held.model_copy(update={"attempt": held.attempt + 1})
            self._step_queue.setdefault(run_id, []).append(again)


_START, _REFUSAL = ASSIGNMENTS_NAMES


@pytest.mark.parametrize(
    ("wrong", "name"),
    [
        (NeverAsks, _START),
        (IgnoresTheRefusal, _START),
        (AsksOneOnly, _START),
        (AsksTheLastOnly, _START),
        (AnotherReason, _START),
        (NamesNothing, _START),
        (AlwaysDetails, _START),
        (BoxFirst, _START),
        (KeepsTheRunCredential, _START),
        (RecordsNoTarget, _START),
        (NoConnectionNamed, _REFUSAL),
        (BelievesTheBox, _REFUSAL),
        (NamesEveryRefusal, _REFUSAL),
        (NamesAnyConnection, _REFUSAL),
        (WholeStepOnly, _REFUSAL),
        (Retries, _REFUSAL),
    ],
)
async def test_a_wrong_orchestrator_fails_its_suite_test(
    wrong: type[FakeOrchestrator], name: str
) -> None:
    class Harness(FakeM09AssignmentsHarness):
        def __init__(self) -> None:
            super().__init__()
            right = self.fake
            self.fake = wrong(
                self.identity,
                self.clock,
                agents=self,
                workflows=self.workflows,
                triggers=self.bindings,
            )
            self.fake.tools = right.tools

    await must_fail(M09AssignmentsSuite, name, Harness)
