# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""M03 and a secret's assignments (OpenAgenticFramework#671): ``M03AssignmentsSuite``.

Source: M03 *Amendments (2026-11-29, OpenAgenticFramework#671)*, items 1 to 3. That amendment adds
no section 7 name, so these names are this suite's own. What it holds: M05's refusal passes through
unchanged and reads nothing; the value is dropped when the assignment goes while it is being read;
and ``record_first_use`` on the instance that was checked is the last thing before a release.
"""

from collections.abc import Awaitable, Callable
from typing import Literal, Protocol

from oaf_kernel.context import TenantContext
from oaf_kernel.contracts.m03_vault import SecretValue
from oaf_kernel.contracts.m05_tools import AssignmentTarget
from oaf_kernel.errors import ApiError
from oaf_kernel.ids import new_id
from oaf_kernel.testing.harness import ContractHarness, ContractSuite, register_suite
from oaf_kernel.testing.m03_vault import PLANT, plain

__all__ = ["ASSIGNMENTS_NAMES", "M03AssignmentsHarness", "M03AssignmentsSuite", "Way"]

ASSIGNMENTS_NAMES = (
    "test_an_unassigned_secret_is_refused_as_m05_refuses_it_and_never_read",
    "test_an_unbound_connection_is_not_bound_before_its_assignment_is_asked",
    "test_a_removal_while_the_value_is_read_drops_the_value",
    "test_a_removal_before_first_use_is_recorded_drops_the_value",
    "test_a_removal_after_first_use_is_recorded_lets_that_request_finish",
    "test_first_use_is_recorded_on_the_instance_the_second_check_found",
    "test_any_other_first_use_failure_is_unavailable_and_releases_nothing",
    "test_an_unrestricted_connection_is_released_as_before",
)

#: The two ways the broker reads a connection's secret.
Way = Literal["connection", "mcp"]
WAYS: tuple[Way, ...] = ("connection", "mcp")
Hook = Callable[[], Awaitable[None]]


class M03AssignmentsHarness(ContractHarness, Protocol):
    """A vault over an M05 that enforces assignments."""

    async def bound(
        self, tenant: str, target: AssignmentTarget, way: Way, *, restricted: bool
    ) -> tuple[TenantContext, str, str]:
        """A connection with the secret ``{"api_key": PLANT}`` of ``tenant``, bound to a fresh run
        of ``target`` (``way`` ``connection``), or the connection of an MCP server that run pins
        (``mcp``): ``(run, connection id, what the broker names)``, the last being the connection
        id or the server id."""
        ...

    async def fresh_run(self, tenant: str, target: AssignmentTarget) -> TenantContext:
        """A run of ``target`` that binds no connection and pins no server."""
        ...

    async def credential(self, run: TenantContext, way: Way, named: str) -> SecretValue:
        """``credential_for_broker`` or ``credential_for_broker_mcp``."""
        ...

    async def assign(self, tenant: str, connection_id: str, target: AssignmentTarget) -> str: ...
    async def unassign(self, tenant: str, connection_id: str, target: AssignmentTarget) -> None: ...
    async def first_use(
        self, tenant: str, connection_id: str, target: AssignmentTarget
    ) -> tuple[str, str | None]:
        """The pair's row: its ``asg_`` id and the run its first use names."""
        ...

    async def first_use_audits(self, tenant: str) -> int:
        """How many ``connection.first_use`` entries the tenant has."""
        ...

    def between_read_and_second_check(self, hook: Hook | None) -> None:
        """Run ``hook`` in every later request after the value is read and before M05 is asked
        again (``None``: no hook)."""
        ...

    def between_second_check_and_first_use(self, hook: Hook | None) -> None: ...

    def after_first_use(self, hook: Hook | None) -> None:
        """Run ``hook`` after ``record_first_use`` answers and before the value is released."""
        ...

    async def fail_next_first_use(self, how: Literal["unavailable", "lost"]) -> None:
        """The next ``record_first_use`` answers ``platform.unavailable``, or raises an error that
        is no ``ApiError`` (a lost connection)."""
        ...

    def secret_reads(self) -> int:
        """How many times a secret's value was read, by anybody."""
        ...


async def _code(call: Awaitable[SecretValue]) -> str | None:
    """The code a call is refused with; ``None`` when a value was released."""
    try:
        value = await call
    except ApiError as exc:
        return exc.code
    assert plain(value) == {"api_key": PLANT}
    return None


def _agent() -> AssignmentTarget:
    return AssignmentTarget(target_kind="agent", target_id=new_id("agt"))


@register_suite
class M03AssignmentsSuite(ContractSuite):
    """``harness`` is an ``M03AssignmentsHarness``. Each rule is run for both ways."""

    async def test_an_unassigned_secret_is_refused_as_m05_refuses_it_and_never_read(
        self, harness: M03AssignmentsHarness
    ) -> None:
        for way in WAYS:
            target = _agent()
            run, conn, named = await harness.bound("t1", target, way, restricted=True)
            before = harness.secret_reads()
            try:
                await harness.credential(run, way, named)
            except ApiError as exc:
                got = (
                    exc.code,
                    exc.status,
                    exc.details.get("connection_id"),
                    exc.details.get("target_id"),
                )
                assert got == ("connection.not_assigned", 403, conn, target.target_id), way
            else:
                raise AssertionError(f"{way}: a value was released")
            assert harness.secret_reads() == before, way
            await harness.assign("t1", conn, _agent())  # somebody else's
            assert await _code(harness.credential(run, way, named)) == "connection.not_assigned"
            await harness.assign("t1", conn, target)
            assert await _code(harness.credential(run, way, named)) is None, way
            assert harness.secret_reads() == before + 1, way
            await harness.unassign("t1", conn, target)
            assert await _code(harness.credential(run, way, named)) == "connection.not_assigned"
            assert harness.secret_reads() == before + 1, way

    async def test_an_unbound_connection_is_not_bound_before_its_assignment_is_asked(
        self, harness: M03AssignmentsHarness
    ) -> None:
        for way in WAYS:
            target = _agent()
            _run, conn, named = await harness.bound("t1", target, way, restricted=True)
            stranger = await harness.fresh_run("t1", target)
            for _ in range(2):  # unassigned, then assigned: the same answer
                assert await _code(harness.credential(stranger, way, named)) == (
                    "vault.not_bound_to_run"
                ), way
                await harness.assign("t1", conn, target)
            assert await harness.first_use("t1", conn, target) == (
                await harness.assign("t1", conn, target),
                None,
            )

    async def test_a_removal_while_the_value_is_read_drops_the_value(
        self, harness: M03AssignmentsHarness
    ) -> None:
        for way in WAYS:
            target = _agent()
            run, conn, named = await harness.bound("t1", target, way, restricted=True)
            await harness.assign("t1", conn, target)
            ran: list[str] = []

            async def remove(
                conn: str = conn, target: AssignmentTarget = target, ran: list[str] = ran
            ) -> None:
                ran.append(conn)
                await harness.unassign("t1", conn, target)

            harness.between_read_and_second_check(remove)
            before = harness.secret_reads()
            assert await _code(harness.credential(run, way, named)) == "connection.not_assigned"
            harness.between_read_and_second_check(None)
            assert ran == [conn], way  # the removal really fell inside the request
            assert harness.secret_reads() == before + 1, way  # and after the value was read
            await harness.assign("t1", conn, target)
            assert await _code(harness.credential(run, way, named)) is None, way

    async def test_a_removal_before_first_use_is_recorded_drops_the_value(
        self, harness: M03AssignmentsHarness
    ) -> None:
        """Removed, or removed and assigned again: the instance that was checked is gone, and the
        new one is not told of a use it never had."""
        for way in WAYS:
            for again in (False, True):
                target = _agent()
                run, conn, named = await harness.bound("t1", target, way, restricted=True)
                await harness.assign("t1", conn, target)

                async def change(
                    conn: str = conn, target: AssignmentTarget = target, again: bool = again
                ) -> None:
                    await harness.unassign("t1", conn, target)
                    if again:
                        await harness.assign("t1", conn, target)

                harness.between_second_check_and_first_use(change)
                audits = await harness.first_use_audits("t1")
                refused = await _code(harness.credential(run, way, named))
                harness.between_second_check_and_first_use(None)
                assert refused == "connection.not_assigned", (way, again)
                assert await harness.first_use_audits("t1") == audits
                if again:
                    assert (await harness.first_use("t1", conn, target))[1] is None

    async def test_a_removal_after_first_use_is_recorded_lets_that_request_finish(
        self, harness: M03AssignmentsHarness
    ) -> None:
        """``record_first_use`` is the point a removal is ordered against: a later one lets that
        one request finish and refuses the next."""
        for way in WAYS:
            target = _agent()
            run, conn, named = await harness.bound("t1", target, way, restricted=True)
            await harness.assign("t1", conn, target)

            async def remove(conn: str = conn, target: AssignmentTarget = target) -> None:
                await harness.unassign("t1", conn, target)

            harness.after_first_use(remove)
            assert await _code(harness.credential(run, way, named)) is None, way
            harness.after_first_use(None)
            assert await _code(harness.credential(run, way, named)) == "connection.not_assigned"

    async def test_first_use_is_recorded_on_the_instance_the_second_check_found(
        self, harness: M03AssignmentsHarness
    ) -> None:
        for way in WAYS:
            target = _agent()
            run, conn, named = await harness.bound("t1", target, way, restricted=True)
            first = await harness.assign("t1", conn, target)
            found: list[str] = []

            async def swap(
                conn: str = conn, target: AssignmentTarget = target, found: list[str] = found
            ) -> None:
                await harness.unassign("t1", conn, target)
                found.append(await harness.assign("t1", conn, target))

            # Swapped while the value is read: the second check finds the new instance, so the use
            # is the new one's.
            harness.between_read_and_second_check(swap)
            audits = await harness.first_use_audits("t1")
            assert await _code(harness.credential(run, way, named)) is None, way
            harness.between_read_and_second_check(None)
            assert found[0] != first
            assert await harness.first_use("t1", conn, target) == (found[0], run.actor.id), way
            # A second use of the same instance records nothing more.
            assert await _code(harness.credential(run, way, named)) is None, way
            assert await harness.first_use("t1", conn, target) == (found[0], run.actor.id)
            assert await harness.first_use_audits("t1") == audits + 1, way

    async def test_any_other_first_use_failure_is_unavailable_and_releases_nothing(
        self, harness: M03AssignmentsHarness
    ) -> None:
        for way in WAYS:
            hows: tuple[Literal["unavailable", "lost"], ...] = ("unavailable", "lost")
            for how in hows:
                target = _agent()
                run, conn, named = await harness.bound("t1", target, way, restricted=True)
                await harness.assign("t1", conn, target)
                await harness.fail_next_first_use(how)
                assert await _code(harness.credential(run, way, named)) == "vault.unavailable"
                assert (await harness.first_use("t1", conn, target))[1] is None
                assert await _code(harness.credential(run, way, named)) is None, (way, how)

    async def test_an_unrestricted_connection_is_released_as_before(
        self, harness: M03AssignmentsHarness
    ) -> None:
        """No assignment, no first-use record, and a first-use that would fail is never asked."""
        for way in WAYS:
            target = _agent()
            run, _conn, named = await harness.bound("t1", target, way, restricted=False)
            audits = await harness.first_use_audits("t1")
            await harness.fail_next_first_use("unavailable")
            reads = harness.secret_reads()
            assert await _code(harness.credential(run, way, named)) is None, way
            assert harness.secret_reads() == reads + 1
            assert await harness.first_use_audits("t1") == audits
            # The planted failure is still waiting: nothing consumed it.
            own = _agent()
            other, conn, also = await harness.bound("t1", own, way, restricted=True)
            await harness.assign("t1", conn, own)
            assert await _code(harness.credential(other, way, also)) == "vault.unavailable"
