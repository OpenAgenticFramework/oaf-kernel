# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""``M06AssignmentsSuite`` and ``M08AssignmentsSuite`` on ``FakeAgents`` and ``FakeWorkflows``, each
over ``FakeTools`` (OpenAgenticFramework#671), and wrong implementations of each."""

from typing import Any, Literal

import pytest

from contract.test_assignments_wrong import must_fail
from contract.test_m06_fake import FakeAgentsHarness
from contract.test_m08_fake import FakeWorkflowsHarness
from oaf_kernel.contracts.m05_tools import AssignmentTarget
from oaf_kernel.testing import m06_assignments, m08_assignments
from oaf_kernel.testing.harness import REAL_ONLY, SUITES
from oaf_kernel.testing.m06_assignments import M06AssignmentsSuite
from oaf_kernel.testing.m08_assignments import M08AssignmentsSuite


def _target(kind: str, target_id: str) -> AssignmentTarget:
    return AssignmentTarget.model_validate({"target_kind": kind, "target_id": target_id})


class _Assignments:
    world: Any
    tenant: str
    _user: str

    async def add_restricted_connection(self, *, created_by: str | None = None) -> str:
        await self.world.setup()
        creator = self.world.user(created_by or self._user)
        conn = self.world.tools.add_connection(
            creator, name="Planted key", kind="http_bearer", secret=self.world.secret
        ).connection_id
        self.world.tools.restrict(conn)
        return conn

    async def assign(self, connection_id: str, target_kind: str, target_id: str) -> None:
        self.world.tools.plant_assignment(
            self.tenant, connection_id, _target(target_kind, target_id)
        )

    async def unassign(self, connection_id: str, target_kind: str, target_id: str) -> None:
        self.world.tools.remove_assignment(
            self.tenant, connection_id, _target(target_kind, target_id)
        )


class AgentsHarness(_Assignments, FakeAgentsHarness):
    pass


class WorkflowsHarness(_Assignments, FakeWorkflowsHarness):
    pass


class TestM06AssignmentsFake(M06AssignmentsSuite):
    @pytest.fixture
    def harness(self) -> AgentsHarness:
        return AgentsHarness()


class TestM08AssignmentsFake(M08AssignmentsSuite):
    @pytest.fixture
    def harness(self) -> WorkflowsHarness:
        return WorkflowsHarness()


def test_the_suites_are_registered_and_hold_section_7s_names() -> None:
    for suite, module in (
        (M06AssignmentsSuite, m06_assignments),
        (M08AssignmentsSuite, m08_assignments),
    ):
        assert SUITES[suite.__name__] is suite
        assert suite.__name__ not in REAL_ONLY
        written = {n for n in dir(suite) if n.startswith("test_")}
        assert written == set(module.ASSIGNMENTS_SECTION_7)


# --- wrong implementations: what M06 and M08 hand to M05, changed on its way ---------------------

Wrong = Literal["none", "swapped_kind", "not_at_test", "not_at_rollback", "not_at_publish", "fixed"]
ALL: tuple[Wrong, ...] = (
    "none",
    "swapped_kind",
    "not_at_test",
    "not_at_rollback",
    "not_at_publish",
    "fixed",
)


class _Changed:
    """M05 as a wrong M06 or M08 asks it."""

    def __init__(self, tools: Any, wrong: Wrong) -> None:
        self._tools, self._wrong = tools, wrong
        self.during = "publish"
        self._first: Any = None

    def __getattr__(self, name: str) -> Any:
        return getattr(self._tools, name)

    async def check_usable(self, ctx: Any, connection_ids: list[str], target: Any) -> None:
        self._first = self._first or target
        if self._wrong == "none" or self._wrong == f"not_at_{self.during}":
            target = None
        elif self._wrong == "swapped_kind":
            kind = "workflow" if target.target_kind == "agent" else "agent"
            target = _target(kind, target.target_id)
        elif self._wrong == "fixed":  # whatever was asked about first
            target = self._first
        await self._tools.check_usable(ctx, connection_ids, target)


def _wrong(base: type, module: str, wrong: Wrong) -> type:
    class Harness(base):  # type: ignore[misc]
        def __init__(self) -> None:
            super().__init__()
            self.asked = _Changed(self.world.tools, wrong)
            getattr(self, module).tools = self.asked

        async def start_test_run(self, *args: Any, **kwargs: Any) -> Any:
            return await self._during("test", super().start_test_run(*args, **kwargs))

        async def rollback(self, *args: Any, **kwargs: Any) -> Any:
            return await self._during("rollback", super().rollback(*args, **kwargs))

        async def _during(self, what: str, call: Any) -> Any:
            self.asked.during = what
            try:
                return await call
            finally:
                self.asked.during = "publish"

    return Harness


@pytest.mark.parametrize("wrong", ALL)
async def test_a_wrong_m06_fails_its_suite_test(wrong: Wrong) -> None:
    name = m06_assignments.ASSIGNMENTS_SECTION_7[0]
    await must_fail(M06AssignmentsSuite, name, _wrong(AgentsHarness, "agents", wrong))


@pytest.mark.parametrize("wrong", ALL)
async def test_a_wrong_m08_fails_its_suite_test(wrong: Wrong) -> None:
    name = m08_assignments.ASSIGNMENTS_SECTION_7[0]
    await must_fail(M08AssignmentsSuite, name, _wrong(WorkflowsHarness, "workflows", wrong))


@pytest.mark.parametrize(
    ("base", "module", "suite"),
    [
        (AgentsHarness, "agents", M06AssignmentsSuite),
        (WorkflowsHarness, "workflows", M08AssignmentsSuite),
    ],
)
async def test_the_changed_m05_itself_passes_when_nothing_is_changed(
    base: type, module: str, suite: type
) -> None:
    """The control: the wrapper alone breaks nothing, so each failure above is the wrong rule's."""
    harness = _wrong(base, module, "unchanged")()  # type: ignore[arg-type]
    (name,) = (n for n in dir(suite) if n.startswith("test_"))
    await getattr(suite(), name)(harness)
