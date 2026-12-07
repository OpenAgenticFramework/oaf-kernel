# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""M08 and a secret's assignments (OpenAgenticFramework#671): ``M08AssignmentsSuite``.

Source: M08 *Amendments (2026-11-29, OpenAgenticFramework#671)* item 2: publish,
``rollbackWorkflow`` and the test freeze pass **the workflow** as ``M05.check_usable``'s target. A
suite of its own, so a harness adds only the steps the rule needs.
"""

from typing import Protocol

from oaf_kernel.contracts.m08_workflows import WorkflowGraph
from oaf_kernel.testing.harness import ContractSuite, register_suite
from oaf_kernel.testing.m08_workflows import M08Harness, Outcome, graph, node

__all__ = ["ASSIGNMENTS_SECTION_7", "M08AssignmentsHarness", "M08AssignmentsSuite"]

ASSIGNMENTS_SECTION_7 = (
    "test_publish_and_test_run_refuse_a_connection_not_assigned_to_the_workflow",
)


class M08AssignmentsHarness(M08Harness, Protocol):
    async def add_restricted_connection(self, *, created_by: str | None = None) -> str:
        """A restricted ``http_bearer`` connection named ``Planted key``, assigned to nothing,
        usable by its creator (default: the caller)."""
        ...

    async def assign(self, connection_id: str, target_kind: str, target_id: str) -> None: ...
    async def unassign(self, connection_id: str, target_kind: str, target_id: str) -> None: ...


def _not_assigned(out: Outcome, connection_id: str, wf: str) -> None:
    assert out.error_code == "connection.not_assigned", out
    assert {
        "connection_id": connection_id,
        "connection_name": "Planted key",
        "target_kind": "workflow",
        "target_id": wf,
    }.items() <= dict(out.details or {}).items(), out.details


@register_suite
class M08AssignmentsSuite(ContractSuite):
    async def test_publish_and_test_run_refuse_a_connection_not_assigned_to_the_workflow(
        self, harness: M08AssignmentsHarness
    ) -> None:
        await harness.add_tool("http.request", 1)
        secret = await harness.add_restricted_connection()
        free = await harness.add_connection()

        async def made(*connections: str) -> str:
            out = await harness.create(_calls(*connections))
            assert out.error_code is None and out.workflow_id, out
            return out.workflow_id

        wf, other = await made(free, secret), await made(secret)
        for out in (await harness.publish(wf), await harness.start_test_run(wf, {})):
            _not_assigned(out, secret, wf)
        # Another workflow's assignment, and an agent of the same id, are not this workflow's.
        await harness.assign(secret, "workflow", other)
        await harness.assign(secret, "agent", wf)
        for out in (await harness.publish(wf), await harness.start_test_run(wf, {})):
            _not_assigned(out, secret, wf)
        assert (await harness.publish(other)).error_code is None

        await harness.assign(secret, "workflow", wf)
        assert (await harness.start_test_run(wf, {})).error_code is None
        assert (await harness.publish(wf)).error_code is None
        # It covers a later version and a roll back.
        await harness.edit(wf, g=_calls(secret))
        assert (await harness.publish(wf)).error_code is None
        assert (await harness.rollback(wf, 1)).error_code is None
        assert (await harness.rollback(wf, 2)).error_code is None

        await harness.unassign(secret, "workflow", wf)
        for out in (
            await harness.publish(wf),
            await harness.start_test_run(wf, {}),
            await harness.rollback(wf, 1),
        ):
            _not_assigned(out, secret, wf)
        # A version that binds nothing restricted goes live as before.
        await harness.edit(wf, g=_calls(free))
        assert (await harness.start_test_run(wf, {})).error_code is None
        assert (await harness.publish(wf)).error_code is None

        # ``connection.use_forbidden`` first, assigned or not.
        theirs = await harness.add_restricted_connection(created_by="usr_other")
        third = await made(theirs)
        for _ in range(2):
            for out in (await harness.publish(third), await harness.start_test_run(third, {})):
                assert out.error_code == "connection.use_forbidden", out
            await harness.assign(theirs, "workflow", third)


def _calls(*connections: str) -> WorkflowGraph:
    """A webhook into one ``tool.call`` step per connection."""
    steps = [node(f"tool.call:call{n}", connection_id=c) for n, c in enumerate(connections)]
    return graph(
        ["trigger.webhook:hook", *steps], [("hook", f"call{n}") for n in range(len(steps))]
    )
