# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""Deliberately wrong implementations, run through the assignment suites (OpenAgenticFramework#671).

Each entry breaks one rule and names the suite test that owns it. The test must fail on it. It must
also still pass at least one other test of its suite, so an entry is a wrong rule and not a broken
fake. ``*_fake.py`` beside this file is the other half: the right fake passes every one.

A suite that supplies its own expected value, or a fake that falls back to something else when
nothing is planted, shows here as a wrong implementation that passes.
"""

from collections.abc import Callable
from typing import Any, ClassVar

import pytest

from contract.test_m05_assignments_fake import FakeAssignmentsHarness, FakeAssignmentWritesHarness
from oaf_kernel.contracts.m05_tools import AssignmentTarget, run_target
from oaf_kernel.errors import ApiError
from oaf_kernel.fakes.m05_tools import FakeTools, _Assignment
from oaf_kernel.testing.harness import REAL_ONLY
from oaf_kernel.testing.m05_assignments import (
    M05AssignmentReadsSuite,
    M05AssignmentsSuite,
    M05AssignmentWritesSuite,
)

_FAILS = (AssertionError, ApiError)


async def _passes(suite: type, name: str, harness: Any) -> bool:
    try:
        await getattr(suite(), name)(harness)
    except _FAILS:
        return False
    return True


async def must_fail(suite: type, name: str, harness: Callable[[], Any]) -> None:
    assert not await _passes(suite, name, harness()), f"{name} passed a wrong implementation"
    skipped = REAL_ONLY.get(suite.__name__, frozenset())
    others = [n for n in dir(suite) if n.startswith("test_") and n != name and n not in skipped]
    passed = [n for n in others if await _passes(suite, n, harness())]
    assert passed or not others, "the wrong implementation fails everything: it is only broken"


# ---------------------------------------------------------------- M05: enforcement


class _NoCheckIn(FakeTools):
    """One operation does not check."""

    operation: ClassVar[str]

    def _checked(self, ctx, row):
        if self.calls and self.calls[-1][0] == self.operation:
            return row.info
        return super()._checked(ctx, row)


class NoRouteCheck(_NoCheckIn):
    operation = "route_specs"


class NoHandleCheck(_NoCheckIn):
    operation = "get_connection"


class NoMcpRouteCheck(_NoCheckIn):
    operation = "mcp_server_route"


class NoMcpSecretCheck(FakeTools):
    def mcp_secret_connection(self, ctx, server_id):
        kept, self._checked = self._checked, lambda ctx, row: row.info  # type: ignore[method-assign]
        try:
            return super().mcp_secret_connection(ctx, server_id)
        finally:
            self._checked = kept  # type: ignore[method-assign]


class LeavesTheRouteOut(FakeTools):
    """Answers the other routes and drops the refused one."""

    async def route_specs(self, ctx, connection_ids):
        specs = []
        for one in connection_ids:
            try:
                specs.extend(await super().route_specs(ctx, [one]))
            except ApiError as exc:
                if exc.code != "connection.not_assigned":
                    raise
        return specs


class AssignmentBeforeScope(FakeTools):
    """An unbound restricted connection answers ``not_assigned``: it can be told apart."""

    def _in_run_scope(self, ctx, connection_id):
        self._checked(ctx, self._connection(ctx, connection_id))
        super()._in_run_scope(ctx, connection_id)


class FailedReadIsYes(FakeTools):
    def _assignment(self, ctx, row, target):
        if self._fail_next.pop("assignment_check", None) is not None:
            return _Assignment("asg_made_up", "usr", self.clock.now())
        return super()._assignment(ctx, row, target)


class FailedReadIsNo(FakeTools):
    def _assignment(self, ctx, row, target):
        if self._fail_next.pop("assignment_check", None) is not None:
            return super()._assignment(ctx, row, None)
        return super()._assignment(ctx, row, target)


class DecidedOnce(FakeTools):
    """Keeps an admitted answer for the run."""

    def _checked(self, ctx, row):
        kept = self.__dict__.setdefault("_kept", {})
        key = (ctx.actor.id, row.info.connection_id)
        if key not in kept:
            kept[key] = super()._checked(ctx, row)
        return kept[key]


class RefusedForGood(FakeTools):
    """Keeps a refusal for the run."""

    def _checked(self, ctx, row):
        kept = self.__dict__.setdefault("_kept", {})
        key = (ctx.actor.id, row.info.connection_id)
        if key in kept:
            raise kept[key]
        try:
            return super()._checked(ctx, row)
        except ApiError as exc:
            kept[key] = exc
            raise


class TestRunsPass(FakeTools):
    __test__ = False

    def _checked(self, ctx, row):
        scope = self._identity.recorded_scope(ctx.tenant_id, ctx.actor.id)
        if scope is not None and scope.version_ref.split(":")[-1].startswith(("snap_", "wfs_")):
            return row.info
        return super()._checked(ctx, row)


class OneVersionOnly(FakeTools):
    """An assignment covers the first version it is used by."""

    def _run_target(self, ctx):
        target = super()._run_target(ctx)
        scope = self._identity.recorded_scope(ctx.tenant_id, ctx.actor.id)
        if target is None or scope is None:
            return None
        first = self.__dict__.setdefault("_first", {})
        pinned = first.setdefault(target, scope.version_ref)
        return target if pinned == scope.version_ref else None


class ReadsAgentId(FakeTools):
    def _run_target(self, ctx):
        scope = self._identity.recorded_scope(ctx.tenant_id, ctx.actor.id)
        if scope is not None and scope.agent_id is not None:
            return AssignmentTarget(target_kind="agent", target_id=scope.agent_id)
        return super()._run_target(ctx)


class SloppySplit(FakeTools):
    def _run_target(self, ctx):
        scope = self._identity.recorded_scope(ctx.tenant_id, ctx.actor.id)
        parts = (scope.version_ref if scope else "").split(":")
        if len(parts) >= 2 and parts[0] in ("agent", "workflow") and parts[1]:
            return AssignmentTarget.model_validate({"target_kind": parts[0], "target_id": parts[1]})
        return None


class OtherShapesPass(FakeTools):
    """A run that executes no agent or workflow is let through."""

    def _checked(self, ctx, row):
        scope = self._identity.recorded_scope(ctx.tenant_id, ctx.actor.id)
        if scope is not None and run_target(scope.version_ref) is None:
            return row.info
        return super()._checked(ctx, row)


class LendsToChildren(FakeTools):
    """The caller may use what a child it pins may use."""

    def _assignment(self, ctx, row, target):
        scope = self._identity.recorded_scope(ctx.tenant_id, ctx.actor.id)
        for ref in scope.child_refs if scope else ():
            try:
                return super()._assignment(ctx, row, run_target(ref))
            except ApiError:
                continue
        return super()._assignment(ctx, row, target)


class AnyAssignmentWillDo(FakeTools):
    """The connection is assigned to somebody."""

    def _assignment(self, ctx, row, target):
        for (tenant, conn, _, _), found in self._assignments.items():
            if (tenant, conn) == (ctx.tenant_id, row.info.connection_id):
                return found
        return super()._assignment(ctx, row, target)


class _LookupWithout(FakeTools):
    def _same(self, key, wanted) -> bool:
        raise NotImplementedError

    def _assignment(self, ctx, row, target):
        if target is not None:
            wanted = (
                ctx.tenant_id,
                row.info.connection_id,
                target.target_kind,
                target.target_id,
            )
            for key, found in self._assignments.items():
                if self._same(key, wanted):
                    return found
        return super()._assignment(ctx, row, target)


class KindIgnored(_LookupWithout):
    def _same(self, key, wanted):
        return (key[0], key[1], key[3]) == (wanted[0], wanted[1], wanted[3])


class ConnectionIgnored(_LookupWithout):
    def _same(self, key, wanted):
        return (key[0], key[2], key[3]) == (wanted[0], wanted[2], wanted[3])


class TenantIgnored(_LookupWithout):
    def _same(self, key, wanted):
        return key[2:] == wanted[2:]  # another tenant's row for the same target


class PublishIgnoresTarget(FakeTools):
    async def check_usable(self, ctx, connection_ids, target):
        await super().check_usable(ctx, connection_ids, None)


class PublishChecksTheFirstOnly(FakeTools):
    async def check_usable(self, ctx, connection_ids, target):
        await super().check_usable(ctx, connection_ids, None)
        await super().check_usable(ctx, connection_ids[:1], target)


class BindingCheckNeedsAnAssignment(FakeTools):
    async def check_usable(self, ctx, connection_ids, target):
        nobody = AssignmentTarget(target_kind="agent", target_id="agt_none")
        await super().check_usable(ctx, connection_ids, target or nobody)


class AssignmentIsPermission(FakeTools):
    async def check_usable(self, ctx, connection_ids, target):
        try:
            await super().check_usable(ctx, connection_ids, target)
        except ApiError as exc:
            if exc.code != "connection.use_forbidden" or target is None:
                raise
            for one in connection_ids:
                self._assignment(ctx, self._connection(ctx, one), target)


class AssignmentBindsIt(FakeTools):
    def _in_run_scope(self, ctx, connection_id):
        try:
            self._checked(ctx, self._connection(ctx, connection_id))
        except ApiError:
            super()._in_run_scope(ctx, connection_id)


class AssignmentBeforeUse(FakeTools):
    async def check_usable(self, ctx, connection_ids, target):
        for one in connection_ids if target is not None else ():
            row = self._connection(ctx, one)
            if self._restricted(ctx, row):
                self._assignment(ctx, row, target)
        await super().check_usable(ctx, connection_ids, target)


class EverythingIsRestricted(FakeTools):
    def _restricted(self, ctx, row):
        return True


class AnswersAPersonsInstance(FakeTools):
    def _checked(self, ctx, row):
        info = super()._checked(ctx, row)
        return info.model_copy(update={"assignment_id": info.assignment_id or "asg_none"})


class OpensTheSchemaEarly(FakeTools):
    def database_admits_a_restricted_row(self):
        return True


class NeverOpens(FakeTools):
    def database_admits_a_restricted_row(self):
        return False


class FirstUseOfThePair(FakeTools):
    """Records on whatever instance the pair has now."""

    async def record_first_use(self, ctx, connection_id, assignment_id):
        row = self._connection(ctx, connection_id)
        now = self._assignment(ctx, row, self._run_target(ctx))
        await super().record_first_use(ctx, connection_id, now.id)


class FirstUseOfAnyInstance(FakeTools):
    """Finds the instance by its id alone."""

    async def record_first_use(self, ctx, connection_id, assignment_id):
        for found in self._assignments.values():
            if found.id == assignment_id:
                found.first_used_run = found.first_used_run or ctx.actor.id
                return
        await super().record_first_use(ctx, connection_id, assignment_id)


class LastUseWins(FakeTools):
    async def record_first_use(self, ctx, connection_id, assignment_id):
        await super().record_first_use(ctx, connection_id, assignment_id)
        for found in self._assignments.values():
            if found.id == assignment_id:
                found.first_used_run = ctx.actor.id


class AuditsEveryUse(FakeTools):
    async def record_first_use(self, ctx, connection_id, assignment_id):
        before = len(self.audit)
        await super().record_first_use(ctx, connection_id, assignment_id)
        if len(self.audit) == before:
            self._audit(ctx, "connection.first_use", "connection", connection_id)


class NoFirstUseAudit(FakeTools):
    async def record_first_use(self, ctx, connection_id, assignment_id):
        kept = list(self.audit)
        await super().record_first_use(ctx, connection_id, assignment_id)
        self.audit = kept


_RUN = "test_a_run_of_an_unassigned_target_gets_no_route_handle_or_mcp_secret"
_USABLE = "test_check_usable_refuses_a_connection_not_assigned_to_the_target"
_NEXT = "test_unassigning_refuses_the_running_runs_next_call"
_SCOPE = "test_the_target_is_read_from_the_run_scope_and_never_from_the_request"
_CHILD = "test_a_child_agents_use_is_decided_by_the_childs_own_assignment"
_TESTRUN = "test_a_test_run_is_refused_an_unassigned_connection"
_NARROW = "test_an_assignment_does_not_replace_connection_use"
_FREE = "test_an_unrestricted_connection_is_used_as_before"
_FIRST = "test_first_use_is_recorded_on_the_checked_assignment_instance_only"
_TENANT = "test_another_tenants_target_or_connection_is_never_assigned"
_ROLLOUT = "test_no_connection_is_restricted_before_every_process_enforces"


@pytest.mark.parametrize(
    ("wrong", "name"),
    [
        (NoRouteCheck, _RUN),
        (NoHandleCheck, _RUN),
        (NoMcpRouteCheck, _RUN),
        (NoMcpSecretCheck, _RUN),
        (LeavesTheRouteOut, _RUN),
        (AssignmentBeforeScope, _RUN),
        (FailedReadIsYes, _RUN),
        (FailedReadIsNo, _RUN),
        (AnyAssignmentWillDo, _RUN),
        (KindIgnored, _RUN),
        (ConnectionIgnored, _RUN),
        (PublishIgnoresTarget, _USABLE),
        (PublishChecksTheFirstOnly, _USABLE),
        (BindingCheckNeedsAnAssignment, _USABLE),
        (KindIgnored, _USABLE),
        (AnyAssignmentWillDo, _USABLE),
        (DecidedOnce, _NEXT),
        (RefusedForGood, _NEXT),
        (NoRouteCheck, _NEXT),
        (NoMcpSecretCheck, _NEXT),
        (TestRunsPass, _TESTRUN),
        (OneVersionOnly, _TESTRUN),
        (ReadsAgentId, _SCOPE),
        (SloppySplit, _SCOPE),
        (OtherShapesPass, _SCOPE),
        (LendsToChildren, _SCOPE),
        (LendsToChildren, _CHILD),
        (AnyAssignmentWillDo, _CHILD),
        (AssignmentIsPermission, _NARROW),
        (AssignmentBindsIt, _NARROW),
        (AssignmentBeforeUse, _NARROW),
        (EverythingIsRestricted, _FREE),
        (AnswersAPersonsInstance, _FREE),
        (FirstUseOfThePair, _FIRST),
        (FirstUseOfAnyInstance, _FIRST),
        (LastUseWins, _FIRST),
        (AuditsEveryUse, _FIRST),
        (NoFirstUseAudit, _FIRST),
        (TenantIgnored, _TENANT),
        (OpensTheSchemaEarly, _ROLLOUT),
    ],
)
async def test_a_wrong_enforcement_fails_its_suite_test(wrong: type[FakeTools], name: str) -> None:
    class Harness(FakeAssignmentsHarness):
        tools = wrong

    await must_fail(M05AssignmentsSuite, name, Harness)


async def test_a_release_2_that_never_opens_the_schema_fails() -> None:
    class Harness(FakeAssignmentWritesHarness):
        tools = NeverOpens

    await must_fail(M05AssignmentsSuite, _ROLLOUT, Harness)


# ---------------------------------------------------------------- M05: the writes


def _admits(kind: str) -> type[FakeTools]:
    class Admits(FakeTools):
        _ASSIGN_KINDS = frozenset({"session", kind})  # type: ignore[assignment]

    Admits.__name__ = f"Admits_{kind}"
    return Admits


class ReadsBeforeTheKind(FakeTools):
    def _assigner(self, ctx, connection_id):
        self._connection(ctx, connection_id)
        return super()._assigner(ctx, connection_id)


class ReadsTheTargetBeforeTheKind(FakeTools):
    async def assign_connection(self, ctx, connection_id, target):
        self._assignable(ctx, target)
        return await super().assign_connection(ctx, connection_id, target)


class KeyCreatesWithoutTargets(FakeTools):
    """Drops ``assign_to`` from an API key and stores the connection."""

    def add_connection(self, ctx, *, assign_to=(), **fields):
        targets = assign_to if ctx.credential == "session" else ()
        return super().add_connection(ctx, assign_to=targets, **fields)


class KeyStoresThenRefuses(FakeTools):
    def add_connection(self, ctx, *, assign_to=(), **fields):
        if assign_to and ctx.credential != "session":
            super().add_connection(ctx, **fields)
        return super().add_connection(ctx, assign_to=assign_to, **fields)


class KeyAssignsAtCreate(FakeTools):
    """The kind is checked on the operation and not on ``assign_to``."""

    def add_connection(self, ctx, *, assign_to=(), **fields):
        if ctx.credential == "api_key":
            self._ASSIGN_KINDS = frozenset({"session", "api_key"})  # type: ignore[misc]
        return super().add_connection(ctx, assign_to=assign_to, **fields)


class EveryKindRestricted(FakeTools):
    def _created_restricted(self, kind):
        return True


class OnlyOneKindRestricted(FakeTools):
    def _created_restricted(self, kind):
        return kind == "http_api_key"


class UnrestrictedTakesAssignments(FakeTools):
    def _restricted(self, ctx, row):
        return True


class AssigningRestricts(FakeTools):
    """Assigning an unrestricted connection turns it restricted."""

    def _assigner(self, ctx, connection_id):
        try:
            return super()._assigner(ctx, connection_id)
        except ApiError as exc:
            if exc.code != "connection.not_restricted":
                raise
            self._assignment_required.add((ctx.tenant_id, connection_id))
            return super()._assigner(ctx, connection_id)


class AnyBuilderAssigns(FakeTools):
    def _assigner(self, ctx, connection_id):
        self._roles[ctx.actor.id] = "admin"
        return super()._assigner(ctx, connection_id)


class AnyAdminMayEdit(FakeTools):
    """Permission to edit the target is not asked."""

    def _assignable(self, ctx, target):
        try:
            super()._assignable(ctx, target)
        except ApiError as exc:
            if exc.code != "connection.assign_forbidden":
                raise


class UnreadableIsForbidden(FakeTools):
    """A target that exists and may not be read answers differently from an unknown one."""

    def _assignable(self, ctx, target):
        if (ctx.tenant_id, target.target_kind, target.target_id) in self._targets:
            readers, _ = self._targets[(ctx.tenant_id, target.target_kind, target.target_id)]
            if ctx.actor.id not in readers:
                raise ApiError("connection.assign_forbidden", status=403)
        super()._assignable(ctx, target)


class NewInstanceEachTime(FakeTools):
    def _assign(self, ctx, connection_id, target):
        key = (ctx.tenant_id, connection_id, target.target_kind, target.target_id)
        self._assignments.pop(key, None)
        return super()._assign(ctx, connection_id, target)


class UnassignNeedsTheTarget(FakeTools):
    async def unassign_connection(self, ctx, connection_id, target):
        self._assigner(ctx, connection_id)
        self._assignable(ctx, target)
        await super().unassign_connection(ctx, connection_id, target)


class AssignToStoresFirst(FakeTools):
    """Each target of ``assign_to`` is checked after the row is stored."""

    def add_connection(self, ctx, *, assign_to=(), **fields):
        info = super().add_connection(ctx, **fields)
        for target in assign_to:
            self._assigner(ctx, info.connection_id)
            self._assignable(ctx, target)
            self._assign(ctx, info.connection_id, target)
        return info


class NoLimitOnAssignTo(FakeTools):
    def add_connection(self, ctx, *, assign_to=(), **fields):
        if len(assign_to) <= 20:
            return super().add_connection(ctx, assign_to=assign_to, **fields)
        info = super().add_connection(ctx, assign_to=assign_to[:20], **fields)
        for target in assign_to[20:]:
            self._assign(ctx, info.connection_id, target)
        return info


class AuditsARepeat(FakeTools):
    async def assign_connection(self, ctx, connection_id, target):
        answer = await super().assign_connection(ctx, connection_id, target)
        self._audit(ctx, "connection.assign", "connection", connection_id)
        return answer


class EmitsNothing(FakeTools):
    def _emit(self, tenant, event_type, payload):
        if "assigned" not in event_type:
            super()._emit(tenant, event_type, payload)


class OutsiderIsForbidden(FakeTools):
    """A connection the caller may not read answers differently from one that is not there."""

    def _readable_connection(self, ctx, connection_id):
        return self._connection(ctx, connection_id)


class ReaderIsNotFound(FakeTools):
    """One who may read the connection is told it is not there."""

    def _may_read_connection(self, ctx, row):
        return ctx.actor.id == row.creator or self._role_at_least(ctx, "admin")


class TargetBeforeWho(FakeTools):
    """Somebody who may not assign learns whether the target is there."""

    async def assign_connection(self, ctx, connection_id, target):
        self._admit(ctx, self._ASSIGN_KINDS)
        self._readable_connection(ctx, connection_id)
        self._assignable(ctx, target)
        return await super().assign_connection(ctx, connection_id, target)


class UnassignSaysWhatWasThere(FakeTools):
    async def unassign_connection(self, ctx, connection_id, target):
        key = (ctx.tenant_id, connection_id, target.target_kind, target.target_id)
        there = key in self._assignments
        await super().unassign_connection(ctx, connection_id, target)
        if not there:
            raise ApiError("connection.assign_target_not_found", status=404)


class AnotherTenantsTarget(FakeTools):
    def _assignable(self, ctx, target):
        for tenant, kind, target_id in self._targets:
            if (kind, target_id) == (target.target_kind, target.target_id):
                readers = self._targets[(tenant, kind, target_id)][0]
                if tenant != ctx.tenant_id and ctx.actor.id in readers:
                    return
        super()._assignable(ctx, target)


class BoundsDistinctTargets(FakeTools):
    def add_connection(self, ctx, *, assign_to=(), **fields):
        return super().add_connection(ctx, assign_to=dict.fromkeys(assign_to), **fields)


class RepeatIsRefused(FakeTools):
    def add_connection(self, ctx, *, assign_to=(), **fields):
        if len(set(assign_to)) != len(assign_to):
            raise ApiError("request.validation", status=400)
        return super().add_connection(ctx, assign_to=assign_to, **fields)


class RepeatIsAuditedAgain(FakeTools):
    def add_connection(self, ctx, *, assign_to=(), **fields):
        info = super().add_connection(ctx, assign_to=assign_to, **fields)
        for _ in range(len(assign_to) - len(set(assign_to))):
            self._audit(ctx, "connection.assign", "connection", info.connection_id)
        return info


# ---------------------------------------------------------------- M05: the lists


class ListsToAnyone(FakeTools):
    """The finding of review round 1: the connection exists, and nobody asked who reads it."""

    def _readable_connection(self, ctx, connection_id):
        return self._connection(ctx, connection_id)


class ListsAsForbidden(FakeTools):
    def _readable_connection(self, ctx, connection_id):
        row = self._connection(ctx, connection_id)
        if not self._may_read_connection(ctx, row):
            raise ApiError("auth.forbidden", status=403)
        return row


class EmptyInsteadOfNotFound(FakeTools):
    async def list_connection_assignments(self, ctx, connection_id):
        try:
            return await super().list_connection_assignments(ctx, connection_id)
        except ApiError as exc:
            if exc.code != "connection.not_found":
                raise
            return []


class UseIsRead(FakeTools):
    def _may_read_connection(self, ctx, row):
        return super()._may_read_connection(ctx, row) or row.usable.get(ctx.actor.id, False)


class SharesAreNotRead(FakeTools):
    def _may_read_connection(self, ctx, row):
        return ctx.actor.id == row.creator or self._role_at_least(ctx, "admin")


class CreatorOnly(FakeTools):
    """Not an admin."""

    def _may_read_connection(self, ctx, row):
        return ctx.actor.id == row.creator or ctx.actor.id in row.readers


class ShowsEveryTarget(FakeTools):
    def _may_read_target(self, ctx, kind, target_id):
        return True


class ShowsTargetsItMayEdit(FakeTools):
    def _may_read_target(self, ctx, kind, target_id):
        return ctx.actor.id in self._targets.get((ctx.tenant_id, kind, target_id), ((), ()))[1]


class ShowsByIdAlone(FakeTools):
    def _may_read_target(self, ctx, kind, target_id):
        return any(
            ctx.actor.id in readers
            for (tenant, _kind, tid), (readers, _e) in self._targets.items()
            if (tenant, tid) == (ctx.tenant_id, target_id)
        )


class OtherConnectionsRows(FakeTools):
    async def list_connection_assignments(self, ctx, connection_id):
        await super().list_connection_assignments(ctx, connection_id)
        rows = []
        for tenant, cid in self._connections:
            if tenant == ctx.tenant_id and self._may_read_connection(
                ctx, self._connections[(tenant, cid)]
            ):
                rows += await super().list_connection_assignments(ctx, cid)
        return rows


class TargetListToAnyone(FakeTools):
    async def list_target_connections(self, ctx, target):
        self._admit(ctx, self._ASSIGNMENT_READ_KINDS)
        kept, self._may_read_target = self._may_read_target, lambda *a: True  # type: ignore[method-assign]
        try:
            return await super().list_target_connections(ctx, target)
        finally:
            self._may_read_target = kept  # type: ignore[method-assign]


class TargetListShowsEveryConnection(FakeTools):
    async def list_target_connections(self, ctx, target):
        kept, self._may_read_connection = self._may_read_connection, lambda *a: True  # type: ignore[method-assign]
        try:
            return await super().list_target_connections(ctx, target)
        finally:
            self._may_read_connection = kept  # type: ignore[method-assign]


class TargetListAssignedOnly(FakeTools):
    async def list_target_connections(self, ctx, target):
        return [r for r in await super().list_target_connections(ctx, target) if r[1]]


class TargetListSaysAllAssigned(FakeTools):
    async def list_target_connections(self, ctx, target):
        rows = await super().list_target_connections(ctx, target)
        return [(cid, True, restricted) for cid, _, restricted in rows]


class ListsToADelegation(FakeTools):
    _ASSIGNMENT_READ_KINDS = frozenset({"session", "api_key", "delegation"})


class ListsToARun(FakeTools):
    _ASSIGNMENT_READ_KINDS = frozenset({"session", "api_key", "run"})


class ListsToASessionOnly(FakeTools):
    _ASSIGNMENT_READ_KINDS = frozenset({"session"})


class ListsReadBeforeTheKind(FakeTools):
    async def list_connection_assignments(self, ctx, connection_id):
        self._readable_connection(ctx, connection_id)
        return await super().list_connection_assignments(ctx, connection_id)


_LIST = "test_a_connections_assignments_are_listed_only_for_who_may_read_it"
_LEFT_OUT = "test_a_listing_leaves_out_the_targets_the_caller_may_not_read"
_TARGET = "test_a_targets_connections_are_listed_only_for_who_may_read_the_target"
_TARGET_LEFT = "test_a_targets_listing_leaves_out_the_connections_the_caller_may_not_read"
_LIST_KINDS = "test_the_lists_admit_a_session_and_an_api_key_only"


@pytest.mark.parametrize(
    ("wrong", "name"),
    [
        (ListsToAnyone, _LIST),
        (ListsAsForbidden, _LIST),
        (EmptyInsteadOfNotFound, _LIST),
        (UseIsRead, _LIST),
        (SharesAreNotRead, _LIST),
        (CreatorOnly, _LIST),
        (ShowsEveryTarget, _LEFT_OUT),
        (ShowsTargetsItMayEdit, _LEFT_OUT),
        (ShowsByIdAlone, _LEFT_OUT),
        (OtherConnectionsRows, _LEFT_OUT),
        (TargetListToAnyone, _TARGET),
        (ShowsTargetsItMayEdit, _TARGET),
        (ShowsByIdAlone, _TARGET),
        (TargetListShowsEveryConnection, _TARGET_LEFT),
        (UseIsRead, _TARGET_LEFT),
        (TargetListAssignedOnly, _TARGET_LEFT),
        (TargetListSaysAllAssigned, _TARGET_LEFT),
        (ListsToADelegation, _LIST_KINDS),
        (ListsToARun, _LIST_KINDS),
        (ListsToASessionOnly, _LIST_KINDS),
        (ListsReadBeforeTheKind, _LIST_KINDS),
    ],
)
async def test_a_wrong_list_fails_its_suite_test(wrong: type[FakeTools], name: str) -> None:
    class Harness(FakeAssignmentsHarness):
        tools = wrong

    await must_fail(M05AssignmentReadsSuite, name, Harness)


_KINDS = {
    "api_key": "test_assign_and_unassign_refuse_an_api_key",
    "run": "test_assign_and_unassign_refuse_a_run",
    "assistant": "test_assign_and_unassign_refuse_the_assistants_run_on_behalf_of_an_admin",
    "delegation": "test_assign_and_unassign_refuse_a_delegation",
    "job": "test_assign_and_unassign_refuse_a_job",
    "approval_link": "test_assign_and_unassign_refuse_an_approval_link",
    "file_link": "test_assign_and_unassign_refuse_a_file_link",
}
_LEARNS = "test_a_refused_kind_learns_nothing_about_the_connection_or_target"
_CREATE = "test_create_connection_refuses_assign_to_from_an_api_key_and_stores_nothing"
_CREATED = "test_only_the_two_key_kinds_are_created_restricted"
_UNRESTRICTED = "test_assign_and_unassign_are_refused_on_an_unrestricted_connection"
_WHO = "test_only_the_creator_or_an_admin_who_may_edit_the_target_assigns"
_AUDIT = "test_assign_unassign_and_first_use_are_audited_once"


@pytest.mark.parametrize(
    ("wrong", "name"),
    [
        *((_admits("run" if k == "assistant" else k), name) for k, name in _KINDS.items()),
        *((_admits(k), _LEARNS) for k in ("api_key", "run", "delegation", "job")),
        (ReadsBeforeTheKind, _LEARNS),
        (ReadsTheTargetBeforeTheKind, _LEARNS),
        (KeyCreatesWithoutTargets, _CREATE),
        (KeyStoresThenRefuses, _CREATE),
        (KeyAssignsAtCreate, _CREATE),
        (EveryKindRestricted, _CREATED),
        (OnlyOneKindRestricted, _CREATED),
        (UnrestrictedTakesAssignments, _UNRESTRICTED),
        (AssigningRestricts, _UNRESTRICTED),
        (AnyBuilderAssigns, _WHO),
        (AnyAdminMayEdit, _WHO),
        (UnreadableIsForbidden, _WHO),
        (NewInstanceEachTime, _WHO),
        (UnassignNeedsTheTarget, _WHO),
        (AssignToStoresFirst, _WHO),
        (NoLimitOnAssignTo, _WHO),
        (OutsiderIsForbidden, _WHO),
        (ReaderIsNotFound, _WHO),
        (TargetBeforeWho, _WHO),
        (UnassignSaysWhatWasThere, _WHO),
        (AnotherTenantsTarget, _WHO),
        (BoundsDistinctTargets, _WHO),
        (RepeatIsRefused, _WHO),
        (RepeatIsAuditedAgain, _WHO),
        (AuditsARepeat, _AUDIT),
        (EmitsNothing, _AUDIT),
        (AuditsEveryUse, _AUDIT),
    ],
)
async def test_a_wrong_write_fails_its_suite_test(wrong: type[FakeTools], name: str) -> None:
    class Harness(FakeAssignmentWritesHarness):
        tools = wrong

    await must_fail(M05AssignmentWritesSuite, name, Harness)
