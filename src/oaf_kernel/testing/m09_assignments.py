# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""M09 and a secret's assignments (OpenAgenticFramework#671): ``M09AssignmentsSuite``.

Source: M09 *Amendments (2026-11-29, OpenAgenticFramework#671)* items 2 and 3. Item 5 names the
first test; the second holds item 3, which adds no name. A suite of its own, so an implementer
takes a kernel that carries it without writing these steps first.

**Where the failure's details are.** Item 2 says the run fails "with that code and its ``details``".
``Run`` has a ``status_reason`` and no details, so the suite reads them where a run's readers can:
the ``details`` of its one ``run.run.failed`` event, a key written only when the refusal has any.
"""

from typing import Any, Literal, Protocol

from oaf_kernel.contracts.m09_orchestrator import StepError, StepResult
from oaf_kernel.ids import new_id
from oaf_kernel.run_events import RunEvent
from oaf_kernel.testing.harness import ContractSuite, register_suite
from oaf_kernel.testing.m09_orchestrator import (
    Claim,
    M09StepWorkHarness,
    _threshold,
    _tool_step,
)

__all__ = [
    "ASSIGNMENTS_NAMES",
    "ASSIGNMENTS_SECTION_7",
    "M09AssignmentsHarness",
    "M09AssignmentsSuite",
]

#: Section 7's name.
ASSIGNMENTS_SECTION_7 = ("test_run_of_an_unassigned_target_fails_at_start_naming_the_connection",)
ASSIGNMENTS_NAMES = (
    *ASSIGNMENTS_SECTION_7,
    "test_the_brokers_refusal_is_the_steps_tool_error_and_names_the_nodes_connection",
)

NAME = "Planted key"
TargetKind = Literal["agent", "workflow"]


class M09AssignmentsHarness(M09StepWorkHarness, Protocol):
    async def start_bound(
        self, kind: TargetKind, target_id: str, connection_ids: list[str], *, test: bool = False
    ) -> str:
        """``start_run`` in tenant ``A`` of a published version (``test``: a test snapshot) of that
        agent or workflow, whose frozen definition binds those connections. Queued."""
        ...

    async def launch(self, run_id: str) -> Claim | None:
        """A worker claims the queued run and starts it, up to its box: the claim, or ``None`` when
        the run ended before a box."""
        ...

    async def add_connection(self, *, name: str, restricted: bool) -> str:
        """A connection of tenant ``A`` in the M05 the orchestrator asks."""
        ...

    async def assign(self, connection_id: str, kind: TargetKind, target_id: str) -> None: ...
    async def unassign(self, connection_id: str, kind: TargetKind, target_id: str) -> None: ...

    async def plant_node_connection(self, run_id: str, node_id: str, connection_id: str) -> None:
        """The ``connection_id`` the run's frozen graph names on that node."""
        ...


def _failed(events: list[RunEvent]) -> list[dict[str, Any]]:
    return [e.payload for e in events if e.type == "run.run.failed"]


def _refused(tool_code: str, *, per_item: bool = False, **details: Any) -> StepResult:
    """What a box reports for a tool the broker refused, for the step or for its one item."""
    error = StepError(
        code="step.tool_error",
        message="The tool returned an error.",
        item_index=0 if per_item else None,
        details={"tool_code": tool_code, **details},
    )
    if per_item:
        return StepResult(
            status="failed", outputs={}, error=None, item_errors=[error], duration_ms=1, tokens=None
        )
    return StepResult(status="failed", outputs={}, error=error, duration_ms=1, tokens=None)


@register_suite
class M09AssignmentsSuite(ContractSuite):
    """``harness`` is an ``M09AssignmentsHarness``."""

    async def test_run_of_an_unassigned_target_fails_at_start_naming_the_connection(
        self, harness: M09AssignmentsHarness
    ) -> None:
        admin = await harness.context("A", "session", "admin")
        kinds: tuple[tuple[TargetKind, str], ...] = (("agent", "agt"), ("workflow", "wf"))
        for kind, prefix in kinds:
            for test in (False, True):
                target, other = new_id(prefix), new_id(prefix)
                older = await harness.add_connection(name="Older", restricted=True)
                await harness.assign(older, kind, target)
                secret = await harness.add_connection(name=NAME, restricted=True)
                free = await harness.add_connection(name="Free", restricted=False)
                await harness.assign(secret, kind, other)  # somebody else's

                run = await harness.start_bound(kind, target, [older, secret, free], test=test)
                assert await harness.launch(run) is None
                ended = await harness.runs.get_run(admin, run)
                assert (ended.status, ended.status_reason) == ("failed", "connection.not_assigned")
                events = await harness.events(run)
                (payload,) = _failed(events)
                assert payload["reason"] == "connection.not_assigned"
                assert payload.get("details") == {
                    "connection_id": secret,
                    "connection_name": "Planted key",
                    "target_kind": kind,
                    "target_id": target,
                }
                # Before a box exists, and nothing of the run stays usable.
                assert await harness.box_of(run) is None
                assert "run.run.started" not in [e.type for e in events]
                assert ("m01", "revoke_run_credential", run) in await harness.outward_calls()
                assert await harness.credential_of(run) is None

                # Assigned, the next run of the same definition starts.
                await harness.assign(secret, kind, target)
                run = await harness.start_bound(kind, target, [older, secret, free], test=test)
                assert await harness.launch(run) is not None
                assert await harness.box_of(run) is not None
                assert _failed(await harness.events(run)) == []
                # A running box is not told of a removal: its next call meets it.
                await harness.unassign(secret, kind, target)
                assert await harness.box_of(run) is not None
                again = await harness.start_bound(kind, target, [secret], test=test)
                assert await harness.launch(again) is None

                # Whichever one of several is refused: M9 may ask in any order (ids sort by nothing
                # the test controls), so each in turn is the one that is not assigned.
                several = [
                    await harness.add_connection(name=NAME, restricted=True) for _ in range(3)
                ]
                for conn in several:
                    await harness.assign(conn, kind, target)
                for conn in several:
                    await harness.unassign(conn, kind, target)
                    run = await harness.start_bound(kind, target, several, test=test)
                    assert await harness.launch(run) is None
                    (payload,) = _failed(await harness.events(run))
                    assert payload.get("details", {}).get("connection_id") == conn
                    await harness.assign(conn, kind, target)
                run = await harness.start_bound(kind, target, several, test=test)
                assert await harness.launch(run) is not None

                # Unrestricted connections, and none at all, start as before.
                for bound in ([free], []):
                    run = await harness.start_bound(kind, target, bound, test=test)
                    assert await harness.launch(run) is not None, bound
        # A failure that carries no details carries no key for them.
        run = await harness.start_diagnostic()
        await harness.drive(run, outcome="failed")
        (payload,) = _failed(await harness.events(run))
        assert "details" not in payload

    async def test_the_brokers_refusal_is_the_steps_tool_error_and_names_the_nodes_connection(
        self, harness: M09AssignmentsHarness
    ) -> None:
        """Item 3: ``step.tool_error`` with ``details.tool_code = "broker.connection_not_assigned"``
        and ``details.connection_id``, which M9 sets from the node and never from the box. Not
        retried: the step is reported once and is not handed out again."""
        run = await harness.start_workflow()
        claim = await harness.claim(run)
        tool = await harness.add_tool("tool.planted.secret", approval_off=True)
        mine, theirs = new_id("conn"), new_id("conn")
        bound = (("call_a", mine), ("call_b", theirs), ("call_d", mine), ("call_e", theirs))
        for node_id, conn in bound:
            await harness.plant_node_connection(run, node_id, conn)
        threshold = await _threshold(harness)
        reports = (
            ("call_a", _refused("broker.connection_not_assigned")),
            # A box naming another connection is not believed.
            ("call_b", _refused("broker.connection_not_assigned", connection_id=mine)),
            # A node that names none: nothing is made up, and the box's is not kept.
            ("call_c", _refused("broker.connection_not_assigned", connection_id=mine)),
            # Any other refusal is kept exactly as it was.
            ("call_d", _refused("broker.path_refused")),
            ("call_e", _refused("broker.connection_not_assigned", per_item=True)),
        )
        for n, (node_id, _result) in enumerate(reports):
            await harness.assign_step(
                run, _tool_step(f"stp_planted_{n}", threshold, node_id=node_id, tool=tool)
            )
        work = harness.step_work
        for n, (node_id, result) in enumerate(reports):
            handed = await work.get_step_work(claim.ctx, run, claim.fencing, f"k{n}")
            assert handed is not None and (handed.node_id, handed.attempt) == (node_id, 1)
            await work.report_step_result(claim.ctx, run, handed.step_id, claim.fencing, result)
        assert await work.get_step_work(claim.ctx, run, claim.fencing, "k-last") is None

        stored = await harness.step_results(run)
        errors = [e for r in stored for e in ([r.error] if r.error else r.item_errors)]
        assert [(e.code, e.details) for e in errors] == [
            (
                "step.tool_error",
                {"tool_code": "broker.connection_not_assigned", "connection_id": mine},
            ),
            (
                "step.tool_error",
                {"tool_code": "broker.connection_not_assigned", "connection_id": theirs},
            ),
            ("step.tool_error", {"tool_code": "broker.connection_not_assigned"}),
            ("step.tool_error", {"tool_code": "broker.path_refused"}),
            (
                "step.tool_error",
                {"tool_code": "broker.connection_not_assigned", "connection_id": theirs},
            ),
        ]
        assert (stored[4].error, stored[4].item_errors[0].item_index) == (None, 0)
