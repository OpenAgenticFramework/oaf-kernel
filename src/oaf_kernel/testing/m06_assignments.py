# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""M06 and a secret's assignments (OpenAgenticFramework#671): ``M06AssignmentsSuite``.

Source: M06 *Amendments (2026-11-29, OpenAgenticFramework#671)*: ``publishAgent``,
``rollbackAgent`` and ``startAgentTestRun`` pass **the agent** as ``M05.check_usable``'s target. A
suite of its own, so a harness adds only the steps the rule needs.
"""

from typing import Protocol

from oaf_kernel.testing.harness import ContractSuite, register_suite
from oaf_kernel.testing.m06_agents import M06Harness, Outcome

__all__ = ["ASSIGNMENTS_SECTION_7", "M06AssignmentsHarness", "M06AssignmentsSuite"]

ASSIGNMENTS_SECTION_7 = ("test_publish_and_test_run_refuse_a_connection_not_assigned_to_the_agent",)


class M06AssignmentsHarness(M06Harness, Protocol):
    async def add_restricted_connection(self, *, created_by: str | None = None) -> str:
        """A restricted connection named ``Planted key``, assigned to nothing, usable by its
        creator (default: the caller)."""
        ...

    async def assign(self, connection_id: str, target_kind: str, target_id: str) -> None: ...
    async def unassign(self, connection_id: str, target_kind: str, target_id: str) -> None: ...


def _not_assigned(out: Outcome, connection_id: str, agent: str) -> None:
    assert out.error_code == "connection.not_assigned", out
    assert {
        "connection_id": connection_id,
        "connection_name": "Planted key",
        "target_kind": "agent",
        "target_id": agent,
    }.items() <= dict(out.details).items(), out.details


@register_suite
class M06AssignmentsSuite(ContractSuite):
    async def test_publish_and_test_run_refuse_a_connection_not_assigned_to_the_agent(
        self, harness: M06AssignmentsHarness
    ) -> None:
        secret = await harness.add_restricted_connection()
        free = await harness.add_connection()
        a = await harness.create("A", connections=[free, secret])
        b = await harness.create("B", connections=[secret])
        say = {"message": "hi"}
        for out in (await harness.publish(a), await harness.start_test_run(a, say)):
            _not_assigned(out, secret, a)
        # Another agent's assignment, and a workflow of the same id, are not this agent's.
        await harness.assign(secret, "agent", b)
        await harness.assign(secret, "workflow", a)
        for out in (await harness.publish(a), await harness.start_test_run(a, say)):
            _not_assigned(out, secret, a)
        assert (await harness.publish(b)).error_code is None

        await harness.assign(secret, "agent", a)
        assert (await harness.start_test_run(a, say)).error_code is None
        assert (await harness.publish(a)).error_code is None
        # It covers a later version and a roll back.
        await harness.edit(a, connections=[secret])
        assert (await harness.publish(a)).error_code is None
        assert (await harness.rollback(a, 1)).error_code is None
        assert (await harness.rollback(a, 2)).error_code is None

        await harness.unassign(secret, "agent", a)
        for out in (
            await harness.publish(a),
            await harness.start_test_run(a, say),
            await harness.rollback(a, 1),
        ):
            _not_assigned(out, secret, a)
        # A version that binds nothing restricted goes live as before.
        await harness.edit(a, connections=[free])
        assert (await harness.start_test_run(a, say)).error_code is None
        assert (await harness.publish(a)).error_code is None

        # ``connection.use_forbidden`` first, assigned or not.
        theirs = await harness.add_restricted_connection(created_by="usr_other")
        c = await harness.create("C", connections=[theirs])
        for _ in range(2):
            for out in (await harness.publish(c), await harness.start_test_run(c, say)):
                assert out.error_code == "connection.use_forbidden", out
            await harness.assign(theirs, "agent", c)
