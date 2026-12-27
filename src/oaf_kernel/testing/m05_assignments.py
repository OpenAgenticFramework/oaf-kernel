# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""M05 secret assignments (OpenAgenticFramework#671): ``M05AssignmentsSuite`` and
``M05AssignmentWritesSuite``.

Source: M05 *Amendments (2026-11-29, OpenAgenticFramework#671)* and the names that amendment adds
to section 7. Two suites, because the rollout is two releases (item 9): **release 1** enforces and
has no write operation, so its restricted connections and assignments are planted
(``M05AssignmentsSuite``); **release 2** registers the writes (``M05AssignmentWritesSuite``, its
harness is the first one's plus those operations). An implementer runs the first from release 1 and
the second from release 2.

Every expected code, status and detail here is written out, never read from the module under test,
and every refusal has the same call admitted beside it: a check that refuses everything, or nothing,
fails. ``tests/contract/test_assignments_wrong.py`` runs deliberately wrong implementations through
these tests and requires each to fail.
"""

from collections.abc import Awaitable, Iterable, Sequence
from typing import Any, Literal, Protocol

from oaf_kernel.audit import AuditEntry
from oaf_kernel.context import TenantContext
from oaf_kernel.contracts.m05_tools import AssignmentTarget, Connections
from oaf_kernel.errors import ApiError
from oaf_kernel.ids import new_id
from oaf_kernel.testing.harness import ContractHarness, ContractSuite, register_suite

__all__ = [
    "ASSIGNMENTS_SECTION_7",
    "ASSIGNMENT_READS_NAMES",
    "ASSIGNMENT_WRITES_SECTION_7",
    "M05AssignmentReadsHarness",
    "M05AssignmentReadsSuite",
    "M05AssignmentWritesHarness",
    "M05AssignmentWritesSuite",
    "M05AssignmentsHarness",
    "M05AssignmentsSuite",
    "RefusedKind",
    "agent",
    "refusal",
    "workflow",
]

#: Section 7's names release 1 must pass, typed from the contract.
ASSIGNMENTS_SECTION_7 = (
    "test_check_usable_refuses_a_connection_not_assigned_to_the_target",
    "test_a_run_of_an_unassigned_target_gets_no_route_handle_or_mcp_secret",
    "test_unassigning_refuses_the_running_runs_next_call",
    "test_a_test_run_is_refused_an_unassigned_connection",
    "test_the_target_is_read_from_the_run_scope_and_never_from_the_request",
    "test_a_child_agents_use_is_decided_by_the_childs_own_assignment",
    "test_an_assignment_does_not_replace_connection_use",
    "test_an_unrestricted_connection_is_used_as_before",
    "test_no_connection_is_restricted_before_every_process_enforces",
    "test_first_use_is_recorded_on_the_checked_assignment_instance_only",
    "test_another_tenants_target_or_connection_is_never_assigned",
)
#: Section 7's names release 2 adds.
ASSIGNMENT_WRITES_SECTION_7 = (
    "test_only_the_two_key_kinds_are_created_restricted",
    "test_assign_and_unassign_are_refused_on_an_unrestricted_connection",
    "test_only_the_creator_or_an_admin_who_may_edit_the_target_assigns",
    "test_assign_and_unassign_refuse_an_api_key",
    "test_assign_and_unassign_refuse_a_run",
    "test_assign_and_unassign_refuse_the_assistants_run_on_behalf_of_an_admin",
    "test_assign_and_unassign_refuse_a_delegation",
    "test_assign_and_unassign_refuse_a_job",
    "test_assign_and_unassign_refuse_an_approval_link",
    "test_assign_and_unassign_refuse_a_file_link",
    "test_create_connection_refuses_assign_to_from_an_api_key_and_stores_nothing",
    "test_a_refused_kind_learns_nothing_about_the_connection_or_target",
    "test_assign_unassign_and_first_use_are_audited_once",
)

#: The two list operations of release 1 (items 8 and 9). Section 7 names no test for them, so these
#: are this suite's own.
ASSIGNMENT_READS_NAMES = (
    "test_a_connections_assignments_are_listed_only_for_who_may_read_it",
    "test_a_listing_leaves_out_the_targets_the_caller_may_not_read",
    "test_a_targets_connections_are_listed_only_for_who_may_read_the_target",
    "test_a_targets_listing_leaves_out_the_connections_the_caller_may_not_read",
    "test_the_lists_admit_a_session_and_an_api_key_only",
)

#: The credential kinds that may not assign (owner decision 5), ``assistant`` being the
#: ``run (on-behalf-of)``.
RefusedKind = Literal[
    "api_key", "run", "assistant", "delegation", "job", "approval_link", "file_link"
]
REFUSED_KINDS: tuple[RefusedKind, ...] = (
    "api_key",
    "run",
    "assistant",
    "delegation",
    "job",
    "approval_link",
    "file_link",
)
NAME = "Planted key"
Refusal = tuple[str, int, dict[str, Any]]


def agent() -> AssignmentTarget:
    return AssignmentTarget(target_kind="agent", target_id=new_id("agt"))


def workflow() -> AssignmentTarget:
    return AssignmentTarget(target_kind="workflow", target_id=new_id("wf"))


async def refusal(call: Awaitable[object]) -> Refusal | None:
    """The code, status and details a call is refused with, or ``None`` when it is admitted."""
    try:
        await call
    except ApiError as exc:
        return exc.code, exc.status, exc.details
    return None


async def _code(call: Awaitable[object]) -> str | None:
    refused = await refusal(call)
    return None if refused is None else refused[0]


def _not_assigned(connection_id: str, target: AssignmentTarget) -> Refusal:
    """The refusal as the contract writes it (item 4)."""
    return (
        "connection.not_assigned",
        403,
        {
            "connection_id": connection_id,
            "connection_name": NAME,
            "target_kind": target.target_kind,
            "target_id": target.target_id,
        },
    )


class M05AssignmentsHarness(ContractHarness, Protocol):
    """What ``M05AssignmentsSuite`` needs. Restricted rows and assignments are **planted**: release
    1 has no operation that writes either. A real harness plants a restricted row behind release
    1's ``CHECK (NOT assignment_required)``, which it drops in the test's own schema only."""

    connections: Connections

    async def create_connection(
        self, ctx: TenantContext, kind: str, *, name: str, restricted: bool
    ) -> str:
        """``createConnection`` by ``ctx``, of an HTTP kind with an address, one literal path and a
        secret (so ``route_specs`` has a route for it), then ``assignment_required = restricted``
        planted on the row."""
        ...

    async def run_of(
        self,
        tenant: str,
        version_ref: str,
        connection_ids: Sequence[str] = (),
        *,
        tool_ids: Sequence[str] = (),
        agent_id: str | None = None,
        child_refs: Iterable[str] = (),
    ) -> TenantContext:
        """A fresh run credential of ``tenant`` whose scope, as M01 records it, is exactly this:
        ``version_ref``, the bound connections, ``agent_id`` and ``child_refs``. Its version pins
        ``tool_ids``."""
        ...

    async def assign(self, tenant: str, connection_id: str, target: AssignmentTarget) -> str:
        """Plant a committed ``connection_assignments`` row; its ``asg_`` id. A pair already
        assigned keeps its instance."""
        ...

    async def unassign(self, tenant: str, connection_id: str, target: AssignmentTarget) -> None:
        """Delete the row and commit."""
        ...

    async def fail_next_assignment_read(self) -> None:
        """The next read of ``connection_assignments`` fails (a lost database, a timeout)."""
        ...

    async def first_use(
        self, tenant: str, connection_id: str, target: AssignmentTarget
    ) -> tuple[str, str | None]:
        """The pair's current row: its ``asg_`` id and ``first_used_run``."""
        ...

    async def register_server(self, ctx: TenantContext, connection_id: str) -> str:
        """``registerMcpServer`` with that connection, whose ``secret_hosts`` then hold the
        server's host, serving one tool ``lookup``; the ``mcps_`` id."""
        ...

    async def mcp_secret_connection(self, run: TenantContext, server_id: str) -> str | None:
        """The read behind ``M03.credential_for_broker_mcp``: the connection whose secret the
        server's route injects, ``None`` when there is none for this run."""
        ...

    async def deny_use(self, connection_id: str, ctx: TenantContext) -> None:
        """``ctx``'s subject may read the connection and not use it."""
        ...

    async def allow_use(self, connection_id: str, ctx: TenantContext) -> None:
        """Share ``connection.use`` with ``ctx``'s subject, and nothing else."""
        ...

    async def audit(self, tenant: str) -> list[AuditEntry]: ...

    def database_admits_a_restricted_row(self) -> bool:
        """Whether a row with ``assignment_required = true`` can be written through the schema as
        the release ships it, with nothing dropped for a test."""
        ...

    def assignment_writes_registered(self) -> bool:
        """Whether the process serves ``assignConnection`` and ``unassignConnection``."""
        ...


@register_suite
class M05AssignmentsSuite(ContractSuite):
    """Enforcement (release 1). ``harness`` is an ``M05AssignmentsHarness``."""

    async def _restricted(
        self, harness: M05AssignmentsHarness, kind: str = "http_api_key", tenant: str = "t1"
    ) -> tuple[TenantContext, str]:
        owner = await harness.context(tenant, "session", "builder")
        return owner, await harness.create_connection(owner, kind, name=NAME, restricted=True)

    async def test_check_usable_refuses_a_connection_not_assigned_to_the_target(
        self, harness: M05AssignmentsHarness
    ) -> None:
        owner, conn = await self._restricted(harness)
        check = harness.connections.check_usable
        for mine, other in ((agent(), agent()), (workflow(), workflow())):
            assert await refusal(check(owner, [conn], mine)) == _not_assigned(conn, mine)
            await harness.assign("t1", conn, other)  # another target's assignment is not this one's
            assert await refusal(check(owner, [conn], mine)) == _not_assigned(conn, mine)
            await harness.assign("t1", conn, mine)
            assert await refusal(check(owner, [conn], mine)) is None
        # The same id under the other kind is another target.
        one = agent()
        await harness.assign("t1", conn, one)
        twin = AssignmentTarget(target_kind="workflow", target_id=one.target_id)
        assert await refusal(check(owner, [conn], one)) is None
        assert await refusal(check(owner, [conn], twin)) == _not_assigned(conn, twin)
        # One of several is enough to refuse, wherever it stands in the list.
        more = await harness.create_connection(owner, "http_bearer", name=NAME, restricted=True)
        for order in ([conn, more], [more, conn]):
            assert await refusal(check(owner, order, one)) == _not_assigned(more, one)
        # None is M14's check of a binding before the installed item exists: ``connection.use``.
        assert await refusal(check(owner, [conn, more], None)) is None

    async def test_a_run_of_an_unassigned_target_gets_no_route_handle_or_mcp_secret(
        self, harness: M05AssignmentsHarness
    ) -> None:
        for target, kind in ((agent(), "http_api_key"), (workflow(), "http_bearer")):
            owner, conn = await self._restricted(harness, kind)
            free = await harness.create_connection(owner, kind, name="Free", restricted=False)
            server = await harness.register_server(owner, conn)
            run = await harness.run_of(
                "t1",
                f"{target.target_kind}:{target.target_id}:3",
                [conn, free],
                tool_ids=[f"{server}.lookup"],
            )
            api = harness.connections
            expected = _not_assigned(conn, target)
            assert await refusal(api.get_connection(run, conn)) == expected
            assert await refusal(api.route_specs(run, [conn])) == expected
            # The whole list, as for a deleted connection, and not only the one route.
            for order in ([free, conn], [conn, free]):
                assert await refusal(api.route_specs(run, order)) == expected
            assert await refusal(api.mcp_server_route(run, server)) == expected
            assert await refusal(harness.mcp_secret_connection(run, server)) == expected

            # An assignment of another target, of another connection, or of this target under the
            # other kind, changes nothing.
            await harness.assign("t1", conn, agent())
            await harness.assign("t1", conn, workflow())
            other = await harness.create_connection(owner, kind, name="Other", restricted=True)
            await harness.assign("t1", other, target)
            swapped = "workflow" if target.target_kind == "agent" else "agent"
            await harness.assign(
                "t1",
                conn,
                AssignmentTarget.model_validate(
                    {"target_kind": swapped, "target_id": target.target_id}
                ),
            )
            assert await refusal(api.get_connection(run, conn)) == expected
            assert await refusal(api.route_specs(run, [conn])) == expected
            assert await refusal(harness.mcp_secret_connection(run, server)) == expected

            # Assigned: every one of them answers.
            instance = await harness.assign("t1", conn, target)
            info = await api.get_connection(run, conn)
            assert (info.connection_id, info.assignment_id) == (conn, instance)
            assert {s.connection_id for s in await api.route_specs(run, [free, conn])} == {
                free,
                conn,
            }
            assert (await api.mcp_server_route(run, server)).inject_header is not None
            assert await harness.mcp_secret_connection(run, server) == conn

            # The run's bound scope is asked first: an unbound restricted connection answers as an
            # unbound unrestricted one, so it stays indistinguishable.
            unbound = await harness.run_of("t1", f"{target.target_kind}:{target.target_id}:3", [])
            answers = []
            for c in (other, conn, free):
                answers.append(await refusal(api.get_connection(unbound, c)))
                answers.append(await refusal(api.route_specs(unbound, [c])))
            assert {a[0] if a else None for a in answers} == {"auth.forbidden"}
            assert all(a == answers[0] for a in answers)
            mixed = await harness.run_of("t1", "agent:" + new_id("agt") + ":1", [conn])
            assert await _code(api.route_specs(mixed, [conn, free])) == "auth.forbidden"

            # A check that cannot be read is never an answer.
            await harness.fail_next_assignment_read()
            assert await _code(api.route_specs(run, [conn])) == "platform.unavailable"
            assert await _code(api.route_specs(run, [conn])) is None
            await harness.fail_next_assignment_read()
            assert await _code(api.get_connection(run, conn)) == "platform.unavailable"

    async def test_unassigning_refuses_the_running_runs_next_call(
        self, harness: M05AssignmentsHarness
    ) -> None:
        """Item 5: for every request whose check begins after the removal. The same credential, so
        nothing decided at the run's start and no answer kept between requests can pass."""
        target = agent()
        owner, conn = await self._restricted(harness)
        server = await harness.register_server(owner, conn)
        run = await harness.run_of(
            "t1", f"agent:{target.target_id}:1", [conn], tool_ids=[f"{server}.lookup"]
        )
        api = harness.connections
        await harness.assign("t1", conn, target)
        assert await api.route_specs(run, [conn])
        assert (await api.get_connection(run, conn)).connection_id == conn
        assert await harness.mcp_secret_connection(run, server) == conn
        assert (await api.mcp_server_route(run, server)).server_id == server

        await harness.unassign("t1", conn, target)
        expected = _not_assigned(conn, target)
        assert await refusal(api.route_specs(run, [conn])) == expected
        assert await refusal(api.get_connection(run, conn)) == expected
        assert await refusal(api.mcp_server_route(run, server)) == expected
        assert await refusal(harness.mcp_secret_connection(run, server)) == expected

        # Assigned again, the same run goes on; a refusal is not kept either.
        await harness.assign("t1", conn, target)
        assert await _code(api.route_specs(run, [conn])) is None
        assert await _code(api.get_connection(run, conn)) is None

    async def test_a_test_run_is_refused_an_unassigned_connection(
        self, harness: M05AssignmentsHarness
    ) -> None:
        """A test run runs a snapshot of its own definition and is decided by that definition. One
        assignment covers every version and every snapshot (decision 4)."""
        _owner, conn = await self._restricted(harness)
        api = harness.connections
        for target, snapshot in ((agent(), new_id("snap")), (workflow(), new_id("wfs"))):
            refs = [
                f"{target.target_kind}:{target.target_id}:{pinned}"
                for pinned in (snapshot, "1", "2", "41")
            ]
            for ref in refs:
                run = await harness.run_of("t1", ref, [conn])
                assert await refusal(api.route_specs(run, [conn])) == _not_assigned(conn, target)
            await harness.assign("t1", conn, target)
            for ref in refs:
                run = await harness.run_of("t1", ref, [conn])
                assert await _code(api.route_specs(run, [conn])) is None, ref

    async def test_the_target_is_read_from_the_run_scope_and_never_from_the_request(
        self, harness: M05AssignmentsHarness
    ) -> None:
        """Only ``version_ref`` of the credential's own run, in exactly its two shapes. Nothing
        else the scope carries, and no near spelling, names a target."""
        assigned, flow = agent(), workflow()
        _owner, conn = await self._restricted(harness)
        await harness.assign("t1", conn, assigned)
        await harness.assign("t1", conn, flow)
        api = harness.connections
        for ref in (f"agent:{assigned.target_id}:1", f"workflow:{flow.target_id}:1"):
            run = await harness.run_of("t1", ref, [conn])
            assert await _code(api.get_connection(run, conn)) is None  # the control

        # The scope's other fields name the assigned agent; its version_ref names another.
        other = agent()
        run = await harness.run_of(
            "t1",
            f"agent:{other.target_id}:1",
            [conn],
            agent_id=assigned.target_id,
            child_refs=[f"agent:{assigned.target_id}:1", f"workflow:{flow.target_id}:1"],
        )
        assert await refusal(api.get_connection(run, conn)) == _not_assigned(conn, other)
        assert await refusal(api.route_specs(run, [conn])) == _not_assigned(conn, other)

        a, w = assigned.target_id, flow.target_id
        for shape in (
            "",
            "agent",
            f"agent:{a}",
            f"agent:{a}:",
            "agent::1",
            f":{a}:1",
            f"agent:{a}:1:2",
            f"agent:x:{a}",
            f"Agent:{a}:1",
            f"agents:{a}:1",
            f" agent:{a}:1",
            f"agent: {a}:1",
            f"workflow:{a}:1",
            f"agent:{w}:1",
            f"quick_agent:{w}:1",
            f"workflow:{w}",
            f"workflow:{w}:1:agent:{a}:1",
            "assistant:assistant:1",
            f"assistant:{a}:1",
            "diagnostic:1",
            f"system:{a}:1",
        ):
            run = await harness.run_of("t1", shape, [conn], agent_id=a)
            assert await _code(api.get_connection(run, conn)) == "connection.not_assigned", shape
            assert await _code(api.route_specs(run, [conn])) == "connection.not_assigned", shape

    async def test_a_child_agents_use_is_decided_by_the_childs_own_assignment(
        self, harness: M05AssignmentsHarness
    ) -> None:
        """Decision 3: a workflow reaches a secret through an agent it calls, by that agent's own
        assignment. So the caller's never lends itself, in either direction."""
        caller, child = workflow(), agent()
        _owner, conn = await self._restricted(harness)
        api = harness.connections
        child_ref = f"agent:{child.target_id}:2"
        parent = await harness.run_of(
            "t1", f"workflow:{caller.target_id}:1", [conn], child_refs=[child_ref]
        )
        own = await harness.run_of("t1", child_ref, [conn], agent_id=child.target_id)

        await harness.assign("t1", conn, caller)
        assert await _code(api.route_specs(parent, [conn])) is None
        assert await refusal(api.route_specs(own, [conn])) == _not_assigned(conn, child)

        await harness.unassign("t1", conn, caller)
        await harness.assign("t1", conn, child)
        assert await _code(api.route_specs(own, [conn])) is None
        assert await refusal(api.route_specs(parent, [conn])) == _not_assigned(conn, caller)

    async def test_an_assignment_does_not_replace_connection_use(
        self, harness: M05AssignmentsHarness
    ) -> None:
        """Item 3: it only narrows. ``connection.use_forbidden`` comes first, assigned or not, and
        an assigned connection the run does not bind is still ``auth.forbidden``."""
        target = agent()
        owner, conn = await self._restricted(harness)
        other = await harness.context("t1", "session", "builder")
        await harness.deny_use(conn, other)
        check = harness.connections.check_usable
        assert await _code(check(other, [conn], target)) == "connection.use_forbidden"
        await harness.assign("t1", conn, target)
        assert await _code(check(other, [conn], target)) == "connection.use_forbidden"
        assert await _code(check(other, [conn], None)) == "connection.use_forbidden"
        assert await _code(check(owner, [conn], target)) is None
        # Unassigned and first in the list, against not usable and second: use is still first.
        unassigned = await harness.create_connection(
            owner, "http_bearer", name=NAME, restricted=True
        )
        theirs = await harness.create_connection(other, "http_bearer", name=NAME, restricted=True)
        await harness.deny_use(theirs, owner)
        refused = await _code(check(owner, [unassigned, theirs], target))
        assert refused == "connection.use_forbidden"

        unbound = await harness.run_of("t1", f"agent:{target.target_id}:1", [])
        assert await _code(harness.connections.get_connection(unbound, conn)) == "auth.forbidden"
        assert await _code(harness.connections.route_specs(unbound, [conn])) == "auth.forbidden"

    async def test_an_unrestricted_connection_is_used_as_before(
        self, harness: M05AssignmentsHarness
    ) -> None:
        """Item 1: no assignment is needed, whatever the kind of run, and the metadata is exactly
        what it was: no ``assignment_id`` key at all."""
        owner = await harness.context("t1", "session", "builder")
        api = harness.connections
        for kind in ("http_api_key", "http_bearer"):
            conn = await harness.create_connection(owner, kind, name=NAME, restricted=False)
            server = await harness.register_server(owner, conn)
            for ref in (
                f"agent:{new_id('agt')}:1",
                f"workflow:{new_id('wf')}:{new_id('wfs')}",
                "assistant:assistant:1",
                "diagnostic:1",
            ):
                run = await harness.run_of("t1", ref, [conn], tool_ids=[f"{server}.lookup"])
                info = await api.get_connection(run, conn)
                assert info.assignment_id is None
                assert "assignment_id" not in info.model_dump()
                assert "assignment_id" not in info.model_dump_json()
                assert [s.connection_id for s in await api.route_specs(run, [conn])] == [conn]
                assert (await api.mcp_server_route(run, server)).server_id == server
                assert await harness.mcp_secret_connection(run, server) == conn
            for target in (agent(), workflow(), None):
                assert await refusal(api.check_usable(owner, [conn], target)) is None
        # A restricted one read by a person carries none either.
        restricted = await harness.create_connection(
            owner, "http_api_key", name=NAME, restricted=True
        )
        seen = await api.get_connection(owner, restricted)
        assert seen.assignment_id is None and "assignment_id" not in seen.model_dump()

    async def test_no_connection_is_restricted_before_every_process_enforces(
        self, harness: M05AssignmentsHarness
    ) -> None:
        """Item 9: while no process serves the writes (release 1), the schema itself refuses a
        restricted row, so an older process that ignores the table can never meet one. Release 2
        opens both together."""
        assert harness.database_admits_a_restricted_row() is harness.assignment_writes_registered()

    async def test_first_use_is_recorded_on_the_checked_assignment_instance_only(
        self, harness: M05AssignmentsHarness
    ) -> None:
        target = agent()
        owner, conn = await self._restricted(harness)
        other = await harness.create_connection(owner, "http_bearer", name=NAME, restricted=True)
        api = harness.connections
        ref = f"agent:{target.target_id}:1"
        run = await harness.run_of("t1", ref, [conn, other])
        first = await harness.assign("t1", conn, target)
        elsewhere = await harness.assign("t1", other, target)
        stranger = agent()
        theirs = await harness.assign("t1", conn, stranger)

        # Another connection's instance, another target's, one that never was: nothing is written.
        for wrong in (elsewhere, theirs, new_id("asg")):
            assert await _code(api.record_first_use(run, conn, wrong)) == "connection.not_assigned"
        assert await harness.first_use("t1", conn, target) == (first, None)
        assert await harness.first_use("t1", conn, stranger) == (theirs, None)
        assert await harness.first_use("t1", other, target) == (elsewhere, None)
        assert await _code(api.record_first_use(run, new_id("conn"), first)) == (
            "connection.not_assigned"
        )

        await api.record_first_use(run, conn, first)
        assert await harness.first_use("t1", conn, target) == (first, run.actor.id)
        # A later use, by another run of the same target, confirms and rewrites nothing.
        later = await harness.run_of("t1", f"agent:{target.target_id}:2", [conn])
        await api.record_first_use(later, conn, first)
        assert await harness.first_use("t1", conn, target) == (first, run.actor.id)

        # Removed and assigned again is another instance: the old one is refused, and the new one
        # records its own first use.
        await harness.unassign("t1", conn, target)
        assert await _code(api.record_first_use(run, conn, first)) == "connection.not_assigned"
        second = await harness.assign("t1", conn, target)
        assert second != first
        assert await _code(api.record_first_use(run, conn, first)) == "connection.not_assigned"
        assert await harness.first_use("t1", conn, target) == (second, None)
        await api.record_first_use(later, conn, second)
        assert await harness.first_use("t1", conn, target) == (second, later.actor.id)

        # One audit entry per instance, naming the run that used it first.
        entries = [e for e in await harness.audit("t1") if e.action == "connection.first_use"]
        assert [(e.target_kind, e.target_id) for e in entries] == [("connection", conn)] * 2
        named = [str(e.after) for e in entries]
        assert run.actor.id in named[0] and later.actor.id in named[1]

        # A run credential only.
        for who in (owner, await harness.context("t1", "job")):
            assert await _code(api.record_first_use(who, conn, second)) == (
                "auth.credential_kind_not_accepted"
            )
        # An unrestricted connection has no instance to confirm.
        free = await harness.create_connection(owner, "http_bearer", name="F", restricted=False)
        loose = await harness.run_of("t1", ref, [free])
        assert await _code(api.record_first_use(loose, free, second)) == "connection.not_assigned"

    async def test_another_tenants_target_or_connection_is_never_assigned(
        self, harness: M05AssignmentsHarness
    ) -> None:
        """The same target id in two tenants: one tenant's row is nothing in the other."""
        target = agent()
        _mine, conn = await self._restricted(harness, tenant="t1")
        _theirs, far = await self._restricted(harness, tenant="t2")
        ref = f"agent:{target.target_id}:1"
        api = harness.connections
        run1 = await harness.run_of("t1", ref, [conn, far])
        run2 = await harness.run_of("t2", ref, [conn, far])
        instance = await harness.assign("t1", conn, target)
        assert await _code(api.get_connection(run1, conn)) is None
        assert await refusal(api.get_connection(run2, far)) == _not_assigned(far, target)
        # The other tenant's connection is not there at all.
        assert await _code(api.get_connection(run2, conn)) == "connection.not_found"
        assert await _code(api.record_first_use(run2, conn, instance)) == "connection.not_assigned"
        assert await _code(api.record_first_use(run2, far, instance)) == "connection.not_assigned"
        assert await harness.first_use("t1", conn, target) == (instance, None)
        # A row of tenant t2 that names t1's connection grants nothing on either side.
        await harness.unassign("t1", conn, target)
        owner2 = await harness.context("t2", "session", "builder")
        assert await _code(api.check_usable(owner2, [conn], target)) == "connection.not_found"
        assert await _code(api.get_connection(run1, conn)) == "connection.not_assigned"


# --- release 1: the lists ------------------------------------------------------------------------


class M05AssignmentReadsHarness(M05AssignmentsHarness, Protocol):
    """``M05AssignmentsHarness`` plus the two lists, each whole (every page)."""

    async def list_connection_assignments(
        self, ctx: TenantContext, connection_id: str
    ) -> list[tuple[str, str, str]]:
        """``listConnectionAssignments``: each row's ``(target_kind, target_id, assigned_by)``."""
        ...

    async def list_target_connections(
        self, ctx: TenantContext, target: AssignmentTarget
    ) -> list[tuple[str, bool, bool]]:
        """``listTargetConnections``: each ``(connection id, assigned, restricted)``."""
        ...

    async def add_target(
        self, tenant: str, target: AssignmentTarget, *, editors: Sequence[TenantContext]
    ) -> None:
        """The agent or workflow exists in ``tenant`` and ``editors`` may edit it."""
        ...

    async def let_read_target(
        self, tenant: str, target: AssignmentTarget, ctx: TenantContext
    ) -> None:
        """``ctx``'s subject may read the target, and not edit it."""
        ...

    async def let_read_connection(self, connection_id: str, ctx: TenantContext) -> None:
        """``ctx``'s subject is given ``connection.read`` and nothing else. Before it, only the
        creator and an admin hold it."""
        ...

    async def name_connection(
        self, tenant: str, target: AssignmentTarget, connection_id: str
    ) -> None:
        """The target's draft names the connection."""
        ...


@register_suite
class M05AssignmentReadsSuite(ContractSuite):
    """``harness`` is an ``M05AssignmentReadsHarness``. A list discloses no connection, target or
    assigner its caller may not see, and answers what they may not see as what is not there."""

    async def test_a_connections_assignments_are_listed_only_for_who_may_read_it(
        self, harness: M05AssignmentReadsHarness
    ) -> None:
        owner = await harness.context("t1", "session", "builder")
        admin = await harness.context("t1", "session", "admin")
        conn = await harness.create_connection(owner, "http_bearer", name=NAME, restricted=True)
        target = agent()
        stranger = await harness.context("t1", "session", "builder")
        key = await harness.context("t1", "api_key", "builder")
        far = await harness.context("t2", "session", "admin")
        # Every one of them may read the target: only the connection is withheld.
        await harness.add_target("t1", target, editors=[owner, admin, stranger, key])
        await harness.assign("t1", conn, target)

        for outsider in (stranger, key, far):
            hidden = await refusal(harness.list_connection_assignments(outsider, conn))
            absent = await refusal(harness.list_connection_assignments(outsider, new_id("conn")))
            assert hidden == absent == ("connection.not_found", 404, {})
        for reader in (owner, admin):
            rows = await harness.list_connection_assignments(reader, conn)
            assert [(kind, tid) for kind, tid, _by in rows] == [("agent", target.target_id)]
        # ``connection.use`` is another permission and shows nothing here.
        await harness.allow_use(conn, stranger)
        assert await _code(harness.list_connection_assignments(stranger, conn)) == (
            "connection.not_found"
        )
        # A share names a user or a team, so the key cannot be given one (oaf-kernel#13).
        await harness.let_read_connection(conn, stranger)
        assert len(await harness.list_connection_assignments(stranger, conn)) == 1
        assert await _code(harness.list_connection_assignments(key, conn)) == (
            "connection.not_found"
        )
        # An unrestricted one has none, and is withheld the same way.
        free = await harness.create_connection(owner, "http_bearer", name="F", restricted=False)
        assert await harness.list_connection_assignments(owner, free) == []
        assert await _code(harness.list_connection_assignments(stranger, free)) == (
            "connection.not_found"
        )

    async def test_a_listing_leaves_out_the_targets_the_caller_may_not_read(
        self, harness: M05AssignmentReadsHarness
    ) -> None:
        owner = await harness.context("t1", "session", "builder")
        reader = await harness.context("t1", "session", "builder")
        conn = await harness.create_connection(owner, "http_bearer", name=NAME, restricted=True)
        other = await harness.create_connection(owner, "http_bearer", name=NAME, restricted=True)
        await harness.let_read_connection(conn, reader)
        mine, shared, hidden = agent(), workflow(), agent()
        await harness.add_target("t1", mine, editors=[owner])
        await harness.add_target("t1", shared, editors=[owner])
        await harness.add_target("t1", hidden, editors=[])
        await harness.let_read_target("t1", shared, reader)  # reads it, and may not edit it
        for target in (mine, shared, hidden):
            await harness.assign("t1", conn, target)
        # Another connection's rows, one of them of a target both may read, are not this one's.
        elsewhere = agent()
        await harness.add_target("t1", elsewhere, editors=[owner, reader])
        await harness.assign("t1", other, mine)
        await harness.assign("t1", other, elsewhere)

        def seen(rows: list[tuple[str, str, str]]) -> list[tuple[str, str]]:
            return sorted((kind, tid) for kind, tid, _by in rows)

        assert seen(await harness.list_connection_assignments(owner, conn)) == [
            ("agent", mine.target_id),
            ("workflow", shared.target_id),
        ]
        assert seen(await harness.list_connection_assignments(reader, conn)) == [
            ("workflow", shared.target_id)
        ]
        # The same id under the other kind is another target, and is not shown by it.
        twin = AssignmentTarget(target_kind="agent", target_id=shared.target_id)
        await harness.assign("t1", conn, twin)
        assert seen(await harness.list_connection_assignments(reader, conn)) == [
            ("workflow", shared.target_id)
        ]

    async def test_a_targets_connections_are_listed_only_for_who_may_read_the_target(
        self, harness: M05AssignmentReadsHarness
    ) -> None:
        owner = await harness.context("t1", "session", "builder")
        admin = await harness.context("t1", "session", "admin")
        far = await harness.context("t2", "session", "admin")
        conn = await harness.create_connection(owner, "http_bearer", name=NAME, restricted=True)
        target = workflow()
        await harness.add_target("t1", target, editors=[owner])
        await harness.assign("t1", conn, target)
        # An admin reads the connection; the target is withheld from them in this test.
        for outsider in (admin, far):
            hidden = await refusal(harness.list_target_connections(outsider, target))
            absent = await refusal(harness.list_target_connections(outsider, workflow()))
            assert hidden == absent == ("connection.assign_target_not_found", 404, {})
        assert await harness.list_target_connections(owner, target) == [(conn, True, True)]
        twin = AssignmentTarget(target_kind="agent", target_id=target.target_id)
        assert await _code(harness.list_target_connections(owner, twin)) == (
            "connection.assign_target_not_found"
        )
        await harness.let_read_target("t1", target, admin)
        assert await harness.list_target_connections(admin, target) == [(conn, True, True)]

    async def test_a_targets_listing_leaves_out_the_connections_the_caller_may_not_read(
        self, harness: M05AssignmentReadsHarness
    ) -> None:
        owner = await harness.context("t1", "session", "builder")
        reader = await harness.context("t1", "session", "builder")
        target = agent()
        await harness.add_target("t1", target, editors=[owner, reader])
        made = []
        for name, restricted in (("a", True), ("b", True), ("c", False), ("d", True)):
            conn = await harness.create_connection(
                owner, "http_bearer", name=name, restricted=restricted
            )
            made.append(conn)
        both, named, free, elsewhere = made
        await harness.assign("t1", both, target)
        await harness.assign("t1", elsewhere, agent())
        for conn in (both, named, free):
            await harness.name_connection("t1", target, conn)
        # Assigned or named, with whether it is assigned and whether it is restricted.
        assert set(await harness.list_target_connections(owner, target)) == {
            (both, True, True),
            (named, False, True),
            (free, False, False),
        }
        assert await harness.list_target_connections(reader, target) == []
        await harness.allow_use(both, reader)  # use is not read
        assert await harness.list_target_connections(reader, target) == []
        await harness.let_read_connection(named, reader)
        assert await harness.list_target_connections(reader, target) == [(named, False, True)]

    async def test_the_lists_admit_a_session_and_an_api_key_only(
        self, harness: M05AssignmentReadsHarness
    ) -> None:
        owner = await harness.context("t1", "session", "builder")
        key = await harness.context("t1", "api_key", "admin")
        conn = await harness.create_connection(owner, "http_bearer", name=NAME, restricted=True)
        target = agent()
        others = [await harness.context("t1", "delegation", "admin")]
        others.append(await harness.context("t1", "job"))
        others.append(await harness.run_of("t1", f"agent:{target.target_id}:1", [conn]))
        await harness.add_target("t1", target, editors=[owner, key, *others])
        await harness.assign("t1", conn, target)
        for caller in (owner, key):
            assert len(await harness.list_connection_assignments(caller, conn)) == 1
            assert len(await harness.list_target_connections(caller, target)) == 1
        for caller in others:
            for c, t in ((conn, target), (new_id("conn"), agent())):  # on the kind alone
                expected: Refusal = ("auth.credential_kind_not_accepted", 403, {})
                assert await refusal(harness.list_connection_assignments(caller, c)) == expected
                assert await refusal(harness.list_target_connections(caller, t)) == expected


# --- release 2: the writes -----------------------------------------------------------------------


class M05AssignmentWritesHarness(M05AssignmentReadsHarness, Protocol):
    """``M05AssignmentReadsHarness`` plus release 2's operations, each as its public route
    serves it. A step raises ``ApiError`` for a refusal."""

    async def assign_connection(
        self, ctx: TenantContext, connection_id: str, target: AssignmentTarget
    ) -> tuple[str, str]:
        """``assignConnection``: the answer's ``(target_id, assigned_by)``."""
        ...

    async def unassign_connection(
        self, ctx: TenantContext, connection_id: str, target: AssignmentTarget
    ) -> None: ...

    async def create_as_released(
        self,
        ctx: TenantContext,
        kind: str,
        *,
        name: str = NAME,
        assign_to: Sequence[AssignmentTarget] = (),
    ) -> str:
        """``createConnection`` with nothing planted: the id."""
        ...

    async def connection_ids(self, tenant: str) -> set[str]:
        """Every stored connection of the tenant."""
        ...

    async def secret_count(self, tenant: str) -> int:
        """How many secrets M03 holds for the tenant's connections."""
        ...

    async def assigned(self, tenant: str, connection_id: str) -> set[AssignmentTarget]:
        """The stored rows."""
        ...

    async def is_restricted(self, tenant: str, connection_id: str) -> bool: ...

    async def credential_of(self, person: TenantContext, kind: RefusedKind) -> TenantContext:
        """A live credential of that kind with everything ``person`` (a creator or an admin) could
        give it: their API key, a run they started, the assistant's run on their behalf, their
        delegation, a job, an approval link and a file link of their tenant."""
        ...

    async def events(self, tenant: str, event_type: str) -> list[dict[str, Any]]: ...


@register_suite
class M05AssignmentWritesSuite(ContractSuite):
    """Assigning (release 2). ``harness`` is an ``M05AssignmentWritesHarness``."""

    async def _ready(
        self, harness: M05AssignmentWritesHarness, role: Literal["builder", "admin"] = "builder"
    ) -> tuple[TenantContext, str, AssignmentTarget]:
        person = await harness.context("t1", "session", role)
        conn = await harness.create_as_released(person, "http_bearer")
        target = agent()
        await harness.add_target("t1", target, editors=[person])
        return person, conn, target

    async def test_only_the_two_key_kinds_are_created_restricted(
        self, harness: M05AssignmentWritesHarness
    ) -> None:
        person = await harness.context("t1", "session", "admin")
        for kind, restricted in (
            ("http_api_key", True),
            ("http_bearer", True),
            ("imap_smtp", False),
            ("gmail", False),
        ):
            conn = await harness.create_as_released(person, kind)
            assert (kind, await harness.is_restricted("t1", conn)) == (kind, restricted)
        # An API key still creates one; it is restricted, and assigned to nothing.
        key = await harness.credential_of(person, "api_key")
        made = await harness.create_as_released(key, "http_bearer")
        assert await harness.is_restricted("t1", made)
        assert await harness.assigned("t1", made) == set()

    async def test_assign_and_unassign_are_refused_on_an_unrestricted_connection(
        self, harness: M05AssignmentWritesHarness
    ) -> None:
        person, conn, target = await self._ready(harness)
        for kind in ("imap_smtp", "gmail"):
            other = await harness.create_as_released(person, kind)
            for call in (harness.assign_connection, harness.unassign_connection):
                refused = await refusal(call(person, other, target))
                assert refused is not None and refused[:2] == ("connection.not_restricted", 409)
            assert await harness.assigned("t1", other) == set()
            refused = await refusal(harness.create_as_released(person, kind, assign_to=[target]))
            assert refused is not None and refused[:2] == ("connection.not_restricted", 409)
        # A restricted kind's row of an earlier release is unrestricted and stays so.
        old = await harness.create_connection(person, "http_bearer", name="Old", restricted=False)
        assert await _code(harness.assign_connection(person, old, target)) == (
            "connection.not_restricted"
        )
        assert not await harness.is_restricted("t1", old)
        assert await _code(harness.assign_connection(person, conn, target)) is None

    async def test_only_the_creator_or_an_admin_who_may_edit_the_target_assigns(
        self, harness: M05AssignmentWritesHarness
    ) -> None:
        creator, conn, target = await self._ready(harness)
        admin = await harness.context("t1", "session", "admin")
        builder = await harness.context("t1", "session", "builder")
        await harness.add_target("t1", target, editors=[creator, builder])
        # A builder who may edit the target and may not read the connection: it is not there,
        # restricted or not, as an unknown one is not.
        free = await harness.create_as_released(creator, "imap_smtp")
        for call in (harness.assign_connection, harness.unassign_connection):
            for c in (conn, free, new_id("conn")):
                for t in (target, agent()):
                    refused = await refusal(call(builder, c, t))
                    assert refused == ("connection.not_found", 404, {})
        # One who may read it, or use it, and is neither creator nor admin: the same refusal for
        # every target, so it says nothing of one, assigned or not.
        await harness.allow_use(conn, builder)
        assert await _code(harness.assign_connection(builder, conn, target)) == (
            "connection.not_found"
        )
        await harness.let_read_connection(conn, builder)
        there = workflow()
        await harness.add_target("t1", there, editors=[creator])
        await harness.assign_connection(creator, conn, there)
        for call in (harness.assign_connection, harness.unassign_connection):
            for t in (target, there, agent()):
                refused = await refusal(call(builder, conn, t))
                assert refused == ("connection.assign_forbidden", 403, {})
        assert await harness.assigned("t1", conn) == {there}
        await harness.unassign_connection(creator, conn, there)
        # An admin who may not read the target: it is not there, as an unknown one is not.
        unknown, far = agent(), agent()
        await harness.add_target("t2", far, editors=[admin])  # another tenant's
        for t in (target, unknown, far):
            refused = await refusal(harness.assign_connection(admin, conn, t))
            assert refused == ("connection.assign_target_not_found", 404, {})
        # Removing answers the same for one that is assigned, one that is not and one that is not
        # there: nothing of a target they may not read.
        await harness.assign("t1", conn, target)
        for t in (target, unknown, far):
            assert await refusal(harness.unassign_connection(admin, conn, t)) is None
        # One who may read it and not edit it.
        await harness.let_read_target("t1", target, admin)
        refused = await refusal(harness.assign_connection(admin, conn, target))
        assert refused is not None and refused[:2] == ("connection.assign_forbidden", 403)
        assert await harness.assigned("t1", conn) == set()
        # The creator who may edit it, twice: idempotent, the instance kept.
        for _ in range(2):
            assert await harness.assign_connection(creator, conn, target) == (
                target.target_id,
                creator.actor.id,
            )
        assert await harness.assigned("t1", conn) == {target}
        kept = (await harness.first_use("t1", conn, target))[0]
        await harness.add_target("t1", target, editors=[admin])
        assert await harness.assign_connection(admin, conn, target) == (
            target.target_id,
            creator.actor.id,
        )
        assert (await harness.first_use("t1", conn, target))[0] == kept
        # Removing needs the creator or an admin, and nothing on the target.
        stranger = await harness.context("t1", "session", "admin")
        await harness.unassign_connection(stranger, conn, target)
        await harness.unassign_connection(stranger, conn, target)
        assert await harness.assigned("t1", conn) == set()
        # ``assign_to`` is checked as an assignment, in the row's own transaction.
        mine, theirs = agent(), workflow()
        await harness.add_target("t1", mine, editors=[creator])
        await harness.add_target("t1", theirs, editors=[builder])
        before = await harness.connection_ids("t1")
        for bad in (theirs, unknown, far):
            refused = await refusal(
                harness.create_as_released(creator, "http_bearer", assign_to=[mine, bad])
            )
            assert refused == ("connection.assign_target_not_found", 404, {})
        many = [agent() for _ in range(21)]
        for t in many:
            await harness.add_target("t1", t, editors=[creator])
        assert await _code(harness.create_as_released(creator, "http_bearer", assign_to=many)) == (
            "request.validation"
        )
        # "At most 20 targets" bounds what is submitted, so a repeat counts: 21 entries of 20, or of
        # one, are refused and store nothing.
        for repeated in ([*many[:20], many[0]], [many[0]] * 21):
            refused = await refusal(
                harness.create_as_released(creator, "http_bearer", assign_to=repeated)
            )
            assert refused is not None and refused[0] == "request.validation"
        assert await harness.connection_ids("t1") == before
        # Within the bound a repeat is one assignment.
        twice = await harness.create_as_released(
            creator, "http_bearer", assign_to=[many[0]] * 19 + [many[1]]
        )
        assert await harness.assigned("t1", twice) == {many[0], many[1]}
        entries = [
            e
            for e in await harness.audit("t1")
            if e.action == "connection.assign" and e.target_id == twice
        ]
        assert len(entries) == 2
        made = await harness.create_as_released(creator, "http_bearer", assign_to=many[:20])
        assert await harness.assigned("t1", made) == set(many[:20])

    async def _refuses(self, harness: M05AssignmentWritesHarness, kind: RefusedKind) -> None:
        person, conn, target = await self._ready(harness, "admin")
        other = agent()
        await harness.add_target("t1", other, editors=[person])
        await harness.assign_connection(person, conn, target)
        caller = await harness.credential_of(person, kind)
        expected = ("auth.credential_kind_not_accepted", 403)
        for call, t in ((harness.assign_connection, other), (harness.unassign_connection, target)):
            refused = await refusal(call(caller, conn, t))
            assert refused is not None and refused[:2] == expected, kind
        assert await harness.assigned("t1", conn) == {target}
        # The control: the same person's session does both.
        await harness.assign_connection(person, conn, other)
        await harness.unassign_connection(person, conn, target)
        assert await harness.assigned("t1", conn) == {other}

    async def test_assign_and_unassign_refuse_an_api_key(
        self, harness: M05AssignmentWritesHarness
    ) -> None:
        await self._refuses(harness, "api_key")

    async def test_assign_and_unassign_refuse_a_run(
        self, harness: M05AssignmentWritesHarness
    ) -> None:
        await self._refuses(harness, "run")

    async def test_assign_and_unassign_refuse_the_assistants_run_on_behalf_of_an_admin(
        self, harness: M05AssignmentWritesHarness
    ) -> None:
        await self._refuses(harness, "assistant")

    async def test_assign_and_unassign_refuse_a_delegation(
        self, harness: M05AssignmentWritesHarness
    ) -> None:
        await self._refuses(harness, "delegation")

    async def test_assign_and_unassign_refuse_a_job(
        self, harness: M05AssignmentWritesHarness
    ) -> None:
        await self._refuses(harness, "job")

    async def test_assign_and_unassign_refuse_an_approval_link(
        self, harness: M05AssignmentWritesHarness
    ) -> None:
        await self._refuses(harness, "approval_link")

    async def test_assign_and_unassign_refuse_a_file_link(
        self, harness: M05AssignmentWritesHarness
    ) -> None:
        await self._refuses(harness, "file_link")

    async def test_create_connection_refuses_assign_to_from_an_api_key_and_stores_nothing(
        self, harness: M05AssignmentWritesHarness
    ) -> None:
        person, _conn, target = await self._ready(harness, "admin")
        key = await harness.credential_of(person, "api_key")
        before = (await harness.connection_ids("t1"), await harness.secret_count("t1"))
        for targets in ([target], [agent()]):  # one it could edit, one that does not exist
            refused = await refusal(
                harness.create_as_released(key, "http_bearer", assign_to=targets)
            )
            assert refused is not None
            assert refused[:2] == ("auth.credential_kind_not_accepted", 403)
        assert (await harness.connection_ids("t1"), await harness.secret_count("t1")) == before
        made = await harness.create_as_released(key, "http_bearer")  # the rest keeps its kinds
        assert made in await harness.connection_ids("t1")
        done = await harness.create_as_released(person, "http_bearer", assign_to=[target])
        assert await harness.assigned("t1", done) == {target}

    async def test_a_refused_kind_learns_nothing_about_the_connection_or_target(
        self, harness: M05AssignmentWritesHarness
    ) -> None:
        """Decided on the kind alone, before either is read: one answer for a connection that
        exists, one that does not, one of another kind, and a target that does not exist."""
        person, conn, target = await self._ready(harness, "admin")
        unrestricted = await harness.create_as_released(person, "imap_smtp")
        for kind in REFUSED_KINDS:
            caller = await harness.credential_of(person, kind)
            answers = []
            for c in (conn, unrestricted, new_id("conn")):
                for t in (target, agent(), workflow()):
                    answers.append(await refusal(harness.assign_connection(caller, c, t)))
                    answers.append(await refusal(harness.unassign_connection(caller, c, t)))
            assert all(a == answers[0] for a in answers), kind
            assert answers[0] is not None
            assert answers[0] == ("auth.credential_kind_not_accepted", 403, {}), kind

    async def test_assign_unassign_and_first_use_are_audited_once(
        self, harness: M05AssignmentWritesHarness
    ) -> None:
        person, conn, target = await self._ready(harness)
        for _ in range(2):  # idempotent: one entry, one event
            await harness.assign_connection(person, conn, target)
        run = await harness.run_of("t1", f"agent:{target.target_id}:1", [conn])
        found = (await harness.connections.get_connection(run, conn)).assignment_id
        assert found is not None
        for _ in range(2):
            await harness.connections.record_first_use(run, conn, found)
        for _ in range(2):
            await harness.unassign_connection(person, conn, target)
        builder = await harness.context("t1", "session", "builder")
        assert await _code(harness.assign_connection(builder, conn, target)) is not None
        ours = ("connection.assign", "connection.first_use", "connection.unassign")
        entries = [e for e in await harness.audit("t1") if e.action in ours]
        assert [e.action for e in entries] == list(ours)
        assert {(e.target_kind, e.target_id) for e in entries} == {("connection", conn)}
        assert [e.actor.id for e in entries] == [person.actor.id, run.actor.id, person.actor.id]
        payload = {
            "connection_id": conn,
            "target_kind": "agent",
            "target_id": target.target_id,
        }
        assert await harness.events("t1", "tools.connection.assigned") == [payload]
        assert await harness.events("t1", "tools.connection.unassigned") == [payload]
