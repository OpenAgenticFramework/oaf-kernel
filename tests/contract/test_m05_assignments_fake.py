# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""Runs ``M05AssignmentsSuite`` and ``M05AssignmentWritesSuite`` against ``FakeTools``
(OpenAgenticFramework#671), and the fake's own closed answers."""

import itertools
from collections.abc import Iterable, Sequence
from typing import Any, Literal

import pytest
from pydantic import SecretStr, ValidationError

from oaf_kernel.context import Actor, CredentialKind, TenantContext
from oaf_kernel.contracts.m01_identity import RunScope
from oaf_kernel.contracts.m05_tools import (
    CONNECTION_ASSIGNED_EVENT,
    CONNECTION_UNASSIGNED_EVENT,
    MAX_ASSIGN_TO,
    RESTRICTED_CONNECTION_KINDS,
    AssignmentTarget,
    ConnectionInfo,
    RouteSpecs,
    run_target,
)
from oaf_kernel.errors import ApiError
from oaf_kernel.fakes.m05_tools import FakeTools
from oaf_kernel.testing.harness import REAL_ONLY, SUITES
from oaf_kernel.testing.m05_assignments import (
    ASSIGNMENT_READS_NAMES,
    ASSIGNMENT_WRITES_SECTION_7,
    ASSIGNMENTS_SECTION_7,
    M05AssignmentReadsSuite,
    M05AssignmentsSuite,
    M05AssignmentWritesSuite,
    RefusedKind,
)
from oaf_kernel.testing.m05_tools import MCP_HOST, MCP_URL

_SEQ = itertools.count(1)
_ACTOR_KIND = {"api_key": "api_key", "run": "run", "job": "job"}


def ctx_of(tenant: str, kind: CredentialKind, actor_id: str | None = None) -> TenantContext:
    return TenantContext(
        tenant_id=tenant,
        actor=Actor(kind=_ACTOR_KIND.get(kind, "user"), id=actor_id or f"act_{next(_SEQ)}"),  # type: ignore[arg-type]
        credential=kind,
        credential_hash=SecretStr("hash-planted"),
        source="ui",
        request_id="req_1",
    )


class RecordedScopes:
    """M01's recorded run scopes, whole: what a wrong implementation could read instead of
    ``version_ref`` is here to be read."""

    def __init__(self) -> None:
        self._scopes: dict[tuple[str, str], RunScope] = {}

    def record(self, run: TenantContext, scope: RunScope) -> None:
        self._scopes[(run.tenant_id, run.actor.id)] = scope

    def recorded_scope(self, tenant_id: str, run_id: str) -> RunScope | None:
        return self._scopes.get((tenant_id, run_id))


class FakeAssignmentsHarness:
    kind = "fake"
    release: Literal[1, 2] = 1
    tools: type[FakeTools] = FakeTools

    def __init__(self) -> None:
        self.scopes = RecordedScopes()
        self.fake = self.tools(assignments_release=self.release, identity=self.scopes)
        self.connections = self.fake

    async def context(self, tenant: str, kind: CredentialKind, role: str | None = None):
        ctx = ctx_of(tenant, kind)
        self.fake.set_role(ctx.actor.id, role or "builder")
        return ctx

    async def create_connection(
        self, ctx: TenantContext, kind: str, *, name: str, restricted: bool
    ) -> str:
        conn = self.fake.add_connection(ctx, name=name, kind=kind).connection_id
        self.fake._assignment_required.discard((ctx.tenant_id, conn))
        if restricted:
            self.fake.restrict(conn)
        return conn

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
        run = ctx_of(tenant, "run", actor_id=f"run_{next(_SEQ):032x}")
        self.scopes.record(
            run,
            RunScope(
                version_ref=version_ref,
                started_by="usr_planted",
                bound_connection_ids=frozenset(connection_ids),
                providers=frozenset(),
                child_refs=frozenset(child_refs),
                agent_id=agent_id,
            ),
        )
        self.fake.pin_run_tools(tenant, run.actor.id, tool_ids)
        return run

    async def assign(self, tenant: str, connection_id: str, target: AssignmentTarget) -> str:
        return self.fake.plant_assignment(tenant, connection_id, target)

    async def unassign(self, tenant: str, connection_id: str, target: AssignmentTarget) -> None:
        self.fake.remove_assignment(tenant, connection_id, target)

    async def fail_next_assignment_read(self) -> None:
        self.fake.fail_next("assignment_check", "platform.unavailable")

    async def first_use(self, tenant: str, connection_id: str, target: AssignmentTarget):
        return self.fake.first_use(tenant, connection_id, target)

    async def register_server(self, ctx: TenantContext, connection_id: str) -> str:
        self.fake.serve_mcp(MCP_URL, [{"name": "lookup", "inputSchema": {"type": "object"}}])
        await self.fake.update_connection(
            ctx, connection_id, secret_hosts=["api.example.test", MCP_HOST]
        )
        return await self.fake.register_mcp_server(ctx, MCP_URL, connection_id=connection_id)

    async def mcp_secret_connection(self, run: TenantContext, server_id: str) -> str | None:
        info = self.fake.mcp_secret_connection(run, server_id)
        return None if info is None else info.connection_id

    async def deny_use(self, connection_id: str, ctx: TenantContext) -> None:
        self.fake.set_usable(connection_id, ctx.actor.id, False)

    async def allow_use(self, connection_id: str, ctx: TenantContext) -> None:
        self.fake.set_usable(connection_id, ctx.actor.id, True)

    async def list_connection_assignments(self, ctx, connection_id):
        rows = await self.fake.list_connection_assignments(ctx, connection_id)
        return [(r.target_kind, r.target_id, r.assigned_by) for r in rows]

    async def list_target_connections(self, ctx, target):
        return await self.fake.list_target_connections(ctx, target)

    async def add_target(self, tenant, target, *, editors) -> None:
        self.fake.add_target(tenant, target, editors=[e.actor.id for e in editors])

    async def let_read_target(self, tenant, target, ctx) -> None:
        self.fake.let_read_target(tenant, target, ctx.actor.id)

    async def let_read_connection(self, connection_id: str, ctx: TenantContext) -> None:
        self.fake.let_read_connection(connection_id, ctx.actor.id)

    async def name_connection(self, tenant, target, connection_id) -> None:
        self.fake.name_connection(tenant, target, connection_id)

    async def audit(self, tenant: str):
        return [e for e in self.fake.audit if e.scope == "tenant" and e.tenant_id == tenant]

    def database_admits_a_restricted_row(self) -> bool:
        return self.fake.database_admits_a_restricted_row()

    def assignment_writes_registered(self) -> bool:
        return self.fake.assignment_writes_registered()


class FakeAssignmentWritesHarness(FakeAssignmentsHarness):
    release: Literal[1, 2] = 2

    async def assign_connection(self, ctx, connection_id, target):
        row = await self.fake.assign_connection(ctx, connection_id, target)
        return row.target_id, row.assigned_by

    async def unassign_connection(self, ctx, connection_id, target) -> None:
        await self.fake.unassign_connection(ctx, connection_id, target)

    async def create_as_released(self, ctx, kind, *, name="Planted key", assign_to=()) -> str:
        return self.fake.add_connection(
            ctx, name=name, kind=kind, assign_to=assign_to
        ).connection_id

    async def connection_ids(self, tenant: str) -> set[str]:
        return {cid for t, cid in self.fake._connections if t == tenant}

    async def secret_count(self, tenant: str) -> int:
        return len(self.fake.vault._values)

    async def assigned(self, tenant: str, connection_id: str) -> set[AssignmentTarget]:
        return {
            AssignmentTarget.model_validate({"target_kind": kind, "target_id": target_id})
            for t, cid, kind, target_id in self.fake._assignments
            if (t, cid) == (tenant, connection_id)
        }

    async def is_restricted(self, tenant: str, connection_id: str) -> bool:
        return (tenant, connection_id) in self.fake._assignment_required

    async def credential_of(self, person: TenantContext, kind: RefusedKind) -> TenantContext:
        # The person's own actor id, so role, creation and every target right are theirs: only the
        # credential kind can refuse.
        credential: CredentialKind = "run" if kind == "assistant" else kind
        if kind == "assistant":
            self.fake.bind_assistant(
                person.actor.id, {"assignConnection", "unassignConnection", "getConnection"}
            )
        caller = ctx_of(person.tenant_id, credential, actor_id=person.actor.id)
        return caller

    async def events(self, tenant: str, event_type: str) -> list[dict[str, Any]]:
        return [p for t, kind, p in self.fake.events if t == tenant and kind == event_type]


class TestM05AssignmentsFake(M05AssignmentsSuite):
    @pytest.fixture
    def harness(self) -> FakeAssignmentsHarness:
        return FakeAssignmentsHarness()


class TestM05AssignmentsFakeRelease2(M05AssignmentsSuite):
    """Enforcement is the same in release 2."""

    @pytest.fixture
    def harness(self) -> FakeAssignmentWritesHarness:
        return FakeAssignmentWritesHarness()


class TestM05AssignmentReadsFake(M05AssignmentReadsSuite):
    @pytest.fixture
    def harness(self) -> FakeAssignmentsHarness:
        return FakeAssignmentsHarness()


class TestM05AssignmentWritesFake(M05AssignmentWritesSuite):
    @pytest.fixture
    def harness(self) -> FakeAssignmentWritesHarness:
        return FakeAssignmentWritesHarness()


def test_the_suites_are_registered_and_hold_section_7s_names() -> None:
    for suite, names in (
        (M05AssignmentsSuite, ASSIGNMENTS_SECTION_7),
        (M05AssignmentReadsSuite, ASSIGNMENT_READS_NAMES),
        (M05AssignmentWritesSuite, ASSIGNMENT_WRITES_SECTION_7),
    ):
        assert SUITES[suite.__name__] is suite
        assert suite.__name__ not in REAL_ONLY
        assert {n for n in dir(suite) if n.startswith("test_")} == set(names)
    # The amendment adds 24 names to M05's section 7, and each is in exactly one of the two.
    assert len(ASSIGNMENTS_SECTION_7) + len(ASSIGNMENT_WRITES_SECTION_7) == 24
    assert not set(ASSIGNMENTS_SECTION_7) & set(ASSIGNMENT_WRITES_SECTION_7)


def test_the_published_constants_are_the_contracts() -> None:
    assert RESTRICTED_CONNECTION_KINDS == {"http_api_key", "http_bearer"}
    assert MAX_ASSIGN_TO == 20
    assert (CONNECTION_ASSIGNED_EVENT, CONNECTION_UNASSIGNED_EVENT) == (
        "tools.connection.assigned",
        "tools.connection.unassigned",
    )


@pytest.mark.parametrize(
    ("ref", "expected"),
    [
        ("agent:agt_1:3", ("agent", "agt_1")),
        ("workflow:wf_1:wfs_9", ("workflow", "wf_1")),
        ("agent:agt_1", None),
        ("agent:agt_1:3:4", None),
        ("agent::3", None),
        ("assistant:assistant:1", None),
        ("", None),
    ],
)
def test_run_target_reads_exactly_two_shapes(ref: str, expected: tuple[str, str] | None) -> None:
    got = run_target(ref)
    assert (None if got is None else (got.target_kind, got.target_id)) == expected


def _older_reader() -> type:
    """``ConnectionInfo`` as the previous kernel (7a0c6d8) has it, typed out: extra-forbid, and no
    ``assignment_id``."""
    from pydantic import BaseModel, ConfigDict

    class Older(BaseModel):
        model_config = ConfigDict(frozen=True, extra="forbid")

        connection_id: str
        name: str
        kind: str
        status: str
        repository: str | None = None
        secret_hosts: tuple[str, ...] = ()
        enters_box: bool = False
        secret_id: str

    return Older


def _info(**more: Any) -> ConnectionInfo:
    return ConnectionInfo.model_validate(
        {
            "connection_id": "conn_1",
            "name": "n",
            "kind": "http_bearer",
            "status": "ok",
            "secret_hosts": ("api.example.test",),
            "secret_id": "sec_1",
            **more,
        }
    )


def test_an_older_reader_still_reads_every_unrestricted_connection_byte_for_byte() -> None:
    older = _older_reader()
    wire = _info().model_dump_json()
    assert wire == (
        '{"connection_id":"conn_1","name":"n","kind":"http_bearer","status":"ok",'
        '"repository":null,"secret_hosts":["api.example.test"],"enters_box":false,'
        '"secret_id":"sec_1"}'
    )
    assert older.model_validate_json(wire).model_dump_json() == wire
    assert ConnectionInfo.model_validate_json(wire) == _info()


def test_an_older_reader_refuses_a_restricted_one_and_the_instance_survives_a_round_trip() -> None:
    restricted = _info(assignment_id="asg_1")
    with pytest.raises(ValidationError):
        _older_reader().model_validate_json(restricted.model_dump_json())
    # Never lost on the way: a reader that dropped it would take a restricted one for unrestricted.
    assert ConnectionInfo.model_validate_json(restricted.model_dump_json()) == restricted


async def test_the_fake_refuses_when_nothing_is_planted() -> None:
    """A run with no recorded version, a connection with no assignment, a target nobody added."""
    fake = FakeTools(assignments_release=2)
    owner = ctx_of("t1", "session")
    conn = fake.add_connection(owner, name="k", kind="http_bearer").connection_id
    run = ctx_of("t1", "run")
    fake.bind(run.actor.id, [conn])
    with pytest.raises(ApiError) as refused:
        await fake.get_connection(run, conn)
    assert refused.value.code == "connection.not_assigned"
    assert (
        refused.value.details["target_kind"] is None and refused.value.details["target_id"] is None
    )
    target = AssignmentTarget(target_kind="agent", target_id="agt_1")
    with pytest.raises(ApiError) as unknown:
        await fake.assign_connection(owner, conn, target)
    assert unknown.value.code == "connection.assign_target_not_found"
    fake.plant_assignment("t1", conn, target)
    with pytest.raises(ApiError):  # assigned, and still no version recorded for this run
        await fake.get_connection(run, conn)
    with pytest.raises(ValueError):
        fake.restrict(fake.add_connection(owner, name="m", kind="imap_smtp").connection_id)


async def test_release_1_serves_no_write() -> None:
    fake = FakeTools()
    owner = ctx_of("t1", "session")
    conn = fake.add_connection(owner, name="k", kind="http_bearer").connection_id
    target = AssignmentTarget(target_kind="agent", target_id="agt_1")
    fake.add_target("t1", target, editors=[owner.actor.id])
    for call in (fake.assign_connection, fake.unassign_connection):
        with pytest.raises(ApiError) as refused:
            await call(owner, conn, target)
        assert refused.value.code == "request.not_found"
    with pytest.raises(ApiError):
        fake.add_connection(owner, name="k2", kind="http_bearer", assign_to=[target])
    assert ("t1", conn) not in fake._assignment_required


async def test_the_list_leaves_out_targets_the_caller_may_not_read() -> None:
    fake = FakeTools(assignments_release=2)
    owner = ctx_of("t1", "session")
    conn = fake.add_connection(owner, name="k", kind="http_bearer").connection_id
    seen = AssignmentTarget(target_kind="agent", target_id="agt_1")
    hidden = AssignmentTarget(target_kind="workflow", target_id="wf_1")
    fake.add_target("t1", seen, editors=[owner.actor.id])
    fake.plant_assignment("t1", conn, seen)
    fake.plant_assignment("t1", conn, hidden)
    rows = await fake.list_connection_assignments(owner, conn)
    assert [(r.target_kind, r.target_id, r.first_used_at) for r in rows] == [
        ("agent", "agt_1", None)
    ]


def test_route_specs_carry_no_assignment() -> None:
    """The route answer's shape is unchanged, so the broker's older reader keeps reading it."""
    assert "assignment_id" not in str(RouteSpecs.model_json_schema())
