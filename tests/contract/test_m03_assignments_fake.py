# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""``M03AssignmentsSuite`` on ``FakeVault`` over ``FakeTools`` (OpenAgenticFramework#671)."""

import itertools
import secrets
from typing import Any, Literal

import pytest
from pydantic import SecretStr

from contract.test_assignments_wrong import must_fail
from contract.test_m05_assignments_fake import RecordedScopes, ctx_of
from oaf_kernel.context import Actor, TenantContext
from oaf_kernel.contracts.m01_identity import RunScope
from oaf_kernel.contracts.m05_tools import AssignmentTarget
from oaf_kernel.errors import ApiError
from oaf_kernel.fakes.m03_vault import FakeVault
from oaf_kernel.fakes.m05_tools import FakeTools
from oaf_kernel.ids import new_id
from oaf_kernel.testing.harness import REAL_ONLY, SUITES
from oaf_kernel.testing.m03_assignments import ASSIGNMENTS_NAMES, M03AssignmentsSuite, Way
from oaf_kernel.testing.m03_vault import api_key
from oaf_kernel.testing.m05_tools import MCP_HOST, MCP_URL

_SEQ = itertools.count(1)


class _Tools(FakeTools):
    """``record_first_use`` with the harness's hooks around it."""

    fail: str | None = None
    then: Any = None

    async def record_first_use(self, ctx, connection_id, assignment_id):
        how, self.fail = self.fail, None
        if how == "unavailable":
            raise ApiError("platform.unavailable", status=503)
        if how == "lost":
            raise ConnectionResetError("planted")
        await super().record_first_use(ctx, connection_id, assignment_id)
        if self.then is not None:
            await self.then()


class FakeM03AssignmentsHarness:
    kind: Literal["fake"] = "fake"
    vault_type: type[FakeVault] = FakeVault

    def __init__(self) -> None:
        self.scopes = RecordedScopes()
        self.tools = _Tools(identity=self.scopes)
        self.vault = self.vault_type(connections=self.tools)
        self._tenants: set[str] = set()

    async def context(self, tenant, kind, role=None) -> TenantContext:
        return ctx_of(tenant, kind)

    async def _admin(self, tenant: str) -> TenantContext:
        if tenant not in self._tenants:
            if self.vault._active_key_id is None:
                await self.vault.create_initial_master_key()
            self._tenants.add(tenant)
            await self.vault.create_tenant_key(ctx_of(tenant, "session", "usr_admin"))
        return ctx_of(tenant, "session", "usr_admin")

    def _run(
        self, tenant: str, target: AssignmentTarget, bound: frozenset[str] = frozenset()
    ) -> TenantContext:
        run = TenantContext(
            tenant_id=tenant,
            actor=Actor(kind="run", id=f"run_{next(_SEQ):032x}"),
            credential="run",
            credential_hash=SecretStr(secrets.token_hex(8)),
            source="system",
            request_id="req_1",
        )
        self.scopes.record(
            run,
            RunScope(
                version_ref=f"{target.target_kind}:{target.target_id}:1",
                started_by="usr_admin",
                bound_connection_ids=bound,
                providers=frozenset(),
                child_refs=frozenset(),
            ),
        )
        return run

    async def bound(self, tenant, target, way: Way, *, restricted: bool):
        admin = await self._admin(tenant)
        secret = await self.vault.create_secret(admin, f"k-{new_id('con')}", api_key())
        info = self.tools.add_connection(admin, name="Planted key", kind="http_bearer")
        conn = info.connection_id
        row = self.tools._connections[(tenant, conn)]
        row.info = row.info.model_copy(update={"secret_id": secret.id})
        if restricted:
            self.tools.restrict(conn)
        if way == "connection":
            run = self._run(tenant, target, frozenset({conn}))
            self.vault.bind(run.actor.id, conn, secret.id)
            return run, conn, conn
        self.tools.serve_mcp(MCP_URL, [{"name": "lookup", "inputSchema": {"type": "object"}}])
        await self.tools.update_connection(admin, conn, secret_hosts=["api.example.test", MCP_HOST])
        server = await self.tools.register_mcp_server(admin, MCP_URL, connection_id=conn)
        run = self._run(tenant, target)
        self.tools.pin_run_tools(tenant, run.actor.id, [f"{server}.lookup"])
        return run, conn, server

    async def fresh_run(self, tenant, target) -> TenantContext:
        return self._run(tenant, target)

    async def credential(self, run, way: Way, named: str):
        if way == "connection":
            return await self.vault.credential_for_broker(run, named)
        return await self.vault.credential_for_broker_mcp(run, named)

    async def assign(self, tenant, connection_id, target) -> str:
        return self.tools.plant_assignment(tenant, connection_id, target)

    async def unassign(self, tenant, connection_id, target) -> None:
        self.tools.remove_assignment(tenant, connection_id, target)

    async def first_use(self, tenant, connection_id, target):
        return self.tools.first_use(tenant, connection_id, target)

    async def first_use_audits(self, tenant: str) -> int:
        return sum(
            e.action == "connection.first_use" and e.tenant_id == tenant for e in self.tools.audit
        )

    def between_read_and_second_check(self, hook) -> None:
        self.vault.after_read = hook

    def between_second_check_and_first_use(self, hook) -> None:
        self.vault.before_first_use = hook

    def after_first_use(self, hook) -> None:
        self.tools.then = hook

    async def fail_next_first_use(self, how) -> None:
        self.tools.fail = how

    def secret_reads(self) -> int:
        return len(self.vault.reads)


@pytest.fixture
def harness() -> FakeM03AssignmentsHarness:
    return FakeM03AssignmentsHarness()


class TestM03AssignmentsFake(M03AssignmentsSuite):
    pass


def test_the_suite_is_registered_and_holds_its_names() -> None:
    assert SUITES["M03AssignmentsSuite"] is M03AssignmentsSuite
    assert "M03AssignmentsSuite" not in REAL_ONLY
    written = {n for n in dir(M03AssignmentsSuite) if n.startswith("test_")}
    assert written == set(ASSIGNMENTS_NAMES)


async def test_a_vault_over_m05_never_falls_back_to_what_was_bound() -> None:
    """``bind`` and ``bind_mcp`` plant what stood for M05 before; with M05 given, M05 decides."""
    h = FakeM03AssignmentsHarness()
    admin = await h._admin("t1")
    secret = await h.vault.create_secret(admin, "k", api_key())
    target = AssignmentTarget(target_kind="agent", target_id="agt_1")
    run = h._run("t1", target, frozenset({"conn_unknown"}))
    h.vault.bind(run.actor.id, "conn_unknown", secret.id)
    with pytest.raises(ApiError) as refused:
        await h.vault.credential_for_broker(run, "conn_unknown")
    assert refused.value.code == "vault.secret_not_found"
    server = "mcps_" + "a" * 32
    h.vault.bind_mcp("t1", run.actor.id, server, secret.id)
    with pytest.raises(ApiError) as unknown:
        await h.vault.credential_for_broker_mcp(run, server)
    assert unknown.value.code == "vault.not_bound_to_run"
    assert h.secret_reads() == 0


# --- wrong implementations: one rule each, and the suite test that owns it -----------------------


class _M05:
    """M05 as a wrong M03 takes it: one request asks it twice, before and after the read."""

    def __init__(self, tools: Any) -> None:
        self._tools = tools
        self._first: Any = None

    def __getattr__(self, name: str) -> Any:
        return getattr(self._tools, name)

    def _answer(self, info: Any) -> Any:
        return info

    async def get_connection(self, ctx: Any, connection_id: str) -> Any:
        return self._answer(await self._tools.get_connection(ctx, connection_id))

    def mcp_secret_connection(self, ctx: Any, server_id: str) -> Any:
        return self._answer(self._tools.mcp_secret_connection(ctx, server_id))

    async def record_first_use(self, ctx: Any, connection_id: str, assignment_id: str) -> None:
        await self._tools.record_first_use(ctx, connection_id, assignment_id)


class NoSecondCheck(_M05):
    """Trusts the answer it had before the read, and never records on it."""

    async def get_connection(self, ctx, connection_id):
        kept, self._first = self._first, None
        if kept is None:
            kept = self._first = await self._tools.get_connection(ctx, connection_id)
        return kept

    def mcp_secret_connection(self, ctx, server_id):
        kept, self._first = self._first, None
        if kept is None:
            kept = self._first = self._tools.mcp_secret_connection(ctx, server_id)
        return kept

    async def record_first_use(self, ctx, connection_id, assignment_id):
        try:
            await super().record_first_use(ctx, connection_id, assignment_id)
        except ApiError as exc:
            if exc.code != "connection.not_assigned":
                raise


class RecordsTheFirstAnswersInstance(_M05):
    def _answer(self, info):
        kept, self._first = self._first, None
        if kept is None or info is None or kept.connection_id != info.connection_id:
            self._first = info
            return info
        return info.model_copy(update={"assignment_id": kept.assignment_id})


class NoFirstUse(_M05):
    async def record_first_use(self, ctx, connection_id, assignment_id):
        return None


class ReleasesOnAnyFailure(_M05):
    async def record_first_use(self, ctx, connection_id, assignment_id):
        try:
            await super().record_first_use(ctx, connection_id, assignment_id)
        except Exception as exc:
            if isinstance(exc, ApiError) and exc.code == "connection.not_assigned":
                raise


class FailureAsNotAssigned(_M05):
    async def record_first_use(self, ctx, connection_id, assignment_id):
        try:
            await super().record_first_use(ctx, connection_id, assignment_id)
        except Exception:
            raise ApiError("connection.not_assigned", status=403) from None


class AnotherCode(_M05):
    """M05's refusal is answered as an unbound connection."""

    async def get_connection(self, ctx, connection_id):
        try:
            return await super().get_connection(ctx, connection_id)
        except ApiError:
            raise ApiError("vault.not_bound_to_run", status=403) from None


class EveryConnectionRecords(_M05):
    def _answer(self, info):
        return info and info.model_copy(
            update={"assignment_id": info.assignment_id or "asg_made_up"}
        )


class ReadsFirst(FakeVault):
    """Reads the value before M05 is asked."""

    async def _connection_now(self, m05, ctx, connection_id):  # type: ignore[override]
        self.reads.append(None)  # type: ignore[arg-type]
        return await FakeVault._connection_now(m05, ctx, connection_id)


class AsksTheAssignmentFirst(FakeVault):
    """Before the run's scope, so an unbound connection can be told apart."""

    def _binding(self, ctx, connection_id):
        tools = self._connections
        row = tools._connections[(ctx.tenant_id, connection_id)]
        tools._checked(ctx, row)
        return super()._binding(ctx, connection_id)


class IgnoresTheMcpAnswer(_M05):
    """Checks only ``credential_for_broker``."""

    def mcp_secret_connection(self, ctx, server_id):
        kept, self._tools._checked = self._tools._checked, lambda ctx, row: row.info
        try:
            return self._tools.mcp_secret_connection(ctx, server_id)
        finally:
            self._tools._checked = kept


_READ, _BEFORE, _REMOVED, _RACED, _INSTANCE, _OTHER, _FREE_ = (
    ASSIGNMENTS_NAMES[i] for i in (0, 1, 2, 3, 5, 6, 7)
)


@pytest.mark.parametrize(
    ("wrong", "name"),
    [
        (AnotherCode, _READ),
        (ReadsFirst, _READ),
        (IgnoresTheMcpAnswer, _READ),
        (AsksTheAssignmentFirst, _BEFORE),
        (NoSecondCheck, _REMOVED),
        (NoFirstUse, _RACED),
        (RecordsTheFirstAnswersInstance, _INSTANCE),
        (NoFirstUse, _INSTANCE),
        (ReleasesOnAnyFailure, _OTHER),
        (FailureAsNotAssigned, _OTHER),
        (EveryConnectionRecords, _FREE_),
    ],
)
async def test_a_wrong_vault_fails_its_suite_test(wrong: type, name: str) -> None:
    class Harness(FakeM03AssignmentsHarness):
        def __init__(self) -> None:
            if issubclass(wrong, FakeVault):
                self.vault_type = wrong
            super().__init__()
            if not issubclass(wrong, FakeVault):
                self.vault._connections = wrong(self.tools)

    await must_fail(M03AssignmentsSuite, name, Harness)


async def test_the_wrapped_m05_passes_when_nothing_is_changed() -> None:
    """The control for the wrapper above."""
    for name in ASSIGNMENTS_NAMES:
        h = FakeM03AssignmentsHarness()
        h.vault._connections = _M05(h.tools)  # type: ignore[assignment]
        await getattr(M03AssignmentsSuite(), name)(h)
