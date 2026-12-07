# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""Runs ``M02TenancySuite`` against ``FakeTenancy`` (with the real M1 and M3 fakes), plus the fake's
own checks outside the suite."""

import inspect
import re
from collections.abc import Sequence
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any, Literal

import pytest
from pydantic import SecretStr

from oaf_kernel.context import CredentialKind, TenantContext
from oaf_kernel.contracts.m01_identity import ActionSpec, BuyerApiKey, Role
from oaf_kernel.contracts.m11_triggers import (
    ScheduleSpec,
    TriggerCreate,
    TriggerFilter,
    TriggerTarget,
)
from oaf_kernel.errors import ApiError, load_messages
from oaf_kernel.events import Event
from oaf_kernel.fakes.clock import FakeClock
from oaf_kernel.fakes.m01_identity import FakeIdentity
from oaf_kernel.fakes.m02_tenancy import STATUS, FakeTenancy
from oaf_kernel.fakes.m03_vault import FakeVault
from oaf_kernel.fakes.m09_orchestrator import FakeOrchestrator
from oaf_kernel.fakes.m11_triggers import FakeTriggers
from oaf_kernel.fakes.m13_observability import FakeObservability
from oaf_kernel.ids import new_id
from oaf_kernel.pagination import PageParams
from oaf_kernel.testing import m02_tenancy
from oaf_kernel.testing.harness import DEFERRED, REAL_ONLY
from oaf_kernel.testing.m02_tenancy import (
    DELETION_STEPS,
    IDENTITY_REFUSALS,
    IDENTITY_REFUSALS_NOT_SWEPT,
    MALFORMED_ID,
    UNKNOWN_IDS,
    AuditItem,
    M02TenancySuite,
    error_code,
)

PASSWORD = "planted-password-m02"

# Where each named deletion step is made to fail: (which fake, its operation, the code).
_FAIL_AT: dict[str, tuple[Literal["tenancy", "identity", "vault"], str, str]] = {
    "state": ("tenancy", "delete_current_tenant", "tenant.invalid_state"),
    "event": ("tenancy", "emit_event", "tenant.invalid_state"),
    "audit": ("tenancy", "record_audit", "tenant.invalid_state"),
    "destroy_tenant_keys": ("vault", "destroy_tenant_keys", "vault.unavailable"),
    "enqueue_tenant_purge": ("tenancy", "enqueue_tenant_purge", "tenant.invalid_state"),
    "revoke_tenant_credentials": ("identity", "revoke_tenant_credentials", "auth.forbidden"),
}

assert set(_FAIL_AT) == set(DELETION_STEPS)  # every named step can be made to fail


class FakeM02Harness:
    kind: Literal["fake"] = "fake"

    def __init__(self) -> None:
        self.clock = FakeClock(datetime(2026, 11, 2, 9, 0, tzinfo=UTC))
        self.identity = FakeIdentity(self.clock.now)
        self.vault = FakeVault(clock=self.clock.now)
        self.observability = FakeObservability(clock=self.clock.now)
        self.observability.configure_email(True)
        self.fake = FakeTenancy(self.identity, self.vault, self.clock, self.observability)
        self.tenancy = self.fake
        self._emails: dict[str, str] = {}
        # M11, a consumer of M2's lifecycle events (section 4): it reads them from M2's stream.
        orchestrator = FakeOrchestrator(clock=self.clock, identity=self.identity)
        self.triggers = FakeTriggers(
            self.clock, orchestrator=orchestrator, credentials=self.identity
        )
        self._consumed = 0

    # --- ContractHarness ---------------------------------------------------------------------

    async def context(
        self, tenant: str, kind: CredentialKind, role: Role | None = None
    ) -> TenantContext:
        if kind == "session":
            return await self.member(tenant, role or "viewer")
        if kind == "api_key":  # a real key, so M1 reads its role as authorize does
            _, value = await self.identity.create_api_key(
                await self.member(tenant, "owner"),
                "planted key",
                role or "viewer",
                self.identity.now() + timedelta(days=1),
            )
            return self.identity.resolve_bearer(value)
        prefix = {"api_key": "key", "run": "run", "job": "job"}.get(kind, "sub")
        _, ctx = self.identity.issue(kind, tenant, new_id(prefix), timedelta(minutes=15))
        assert ctx is not None
        return ctx

    async def advance(self, delta: timedelta) -> None:
        self.clock.advance(delta)

    def now(self) -> datetime:
        return self.clock.now()

    # --- seeding and control -----------------------------------------------------------------

    async def seed_tenant(
        self,
        name: str,
        *,
        kind: Literal["standard", "buyer"] = "standard",
        parent: str | None = None,
        is_publisher: bool = False,
        state: Literal["active", "suspended", "deleted"] = "active",
    ) -> str:
        return self.fake.seed_tenant(name, kind, parent, is_publisher, state).id

    async def seed_installation(self, buyer: str, publisher: str) -> str:
        installation_id = new_id("inst")
        self.fake.seed_installation(installation_id, buyer, publisher)
        return installation_id

    async def suspend(self, tenant: str, by: Literal["operator", "publisher"]) -> None:
        self.fake.suspend(tenant, by)

    async def user(self, *, operator: bool = False) -> str:
        email = f"{new_id('usr')}@example.com"
        user_id = self.identity.add_user(
            email, "planted", operator=operator, two_factor=operator, password=PASSWORD
        )
        self._emails[user_id] = email
        return user_id

    async def member(self, tenant: str, role: Role, *, user: str | None = None) -> TenantContext:
        user = user or await self.user()
        self.identity.add_member(user, tenant, role)
        return await self.session(user, tenant)

    async def session(self, user: str, tenant: str) -> TenantContext:
        _, ctx = self.identity.issue("session", tenant, user, timedelta(minutes=15))
        assert ctx is not None
        return ctx

    async def owners(self, tenant: str) -> list[str]:
        return [
            m.user_id
            for m in self.identity.memberships.values()
            if m.tenant_id == tenant and m.role == "owner" and not m.removed
        ]

    async def operator(self) -> TenantContext:
        home = await self.seed_tenant("Installation")
        user = await self.user(operator=True)
        self.identity.add_member(user, home, "viewer")
        result = await self.identity.login_with_password(self._emails[user], SecretStr(PASSWORD))
        assert result.attempt_id is not None
        tokens = await self.identity.complete_second_factor(
            result.attempt_id, self.identity.totp_now(user)
        )
        return self.identity.resolve_bearer(tokens.access_token)

    async def bearer(self, kind: CredentialKind, tenant: str) -> SecretStr:
        prefix = {"api_key": "key", "run": "run", "job": "job"}.get(kind, "sub")
        value, _ = self.identity.issue(kind, tenant, new_id(prefix), timedelta(minutes=15))
        return value

    async def resolve(self, value: SecretStr) -> TenantContext:
        return self.identity.resolve_bearer(value)

    async def restore_session(self, user: str, tenant: str) -> TenantContext:
        result = await self.identity.login_with_password(self._emails[user], SecretStr(PASSWORD))
        assert result.tokens is not None and result.tokens.refresh_token is not None
        membership = self.identity._membership(user, tenant)
        assert membership is not None
        tokens = await self.identity.create_restore_session(
            result.tokens.refresh_token, membership.id
        )
        return self.identity.resolve_bearer(tokens.access_token)

    async def rotate_key(self, ctx: TenantContext) -> SecretStr:
        _, value = await self.identity.rotate_current_api_key(ctx)
        return value

    async def declare_actions(self, specs: Sequence[ActionSpec]) -> None:
        self.identity.declare_actions(specs)

    async def authorize(self, ctx: TenantContext, action: str) -> None:
        await self.identity.authorize(ctx, action)

    async def plant_next_tenant_id(self, tenant_id: str) -> None:
        self.fake.plant_next_tenant_id(tenant_id)

    async def fail_step(self, step: str) -> None:
        where, operation, code = _FAIL_AT[step]
        target = {"tenancy": self.fake, "identity": self.identity, "vault": self.vault}[where]
        target.fail_next(operation, code)

    async def run_grace_end(self) -> None:
        await self.fake.run_grace_end()

    async def run_key_worker(self) -> int:
        return await self.vault.run_key_worker()

    # --- observation -------------------------------------------------------------------------

    async def events(self) -> list[Event]:
        return list(self.fake.events)

    # --- M11 as a lifecycle consumer (phase 2) ---------------------------------------------

    async def seed_trigger(self, tenant: str) -> str:
        admin = await self.member(tenant, "admin")
        spec = TriggerCreate(
            target=TriggerTarget(kind="workflow", id="wfl_planted", version=1),
            schedule=ScheduleSpec(time_zone="UTC", every_minutes=60),
        )
        trigger, _ = await self.triggers.create_trigger(admin, spec)
        return trigger.id

    async def enabled_triggers(self, tenant: str) -> list[str]:
        consumers = {
            "tenancy.tenant.suspended": self.triggers.on_tenant_suspended,
            "tenancy.tenant.reactivated": self.triggers.on_tenant_reactivated,
            "tenancy.tenant.deleted": self.triggers.on_tenant_deleted,
            "tenancy.tenant.restored": self.triggers.on_tenant_restored,
        }
        for event in self.fake.events[self._consumed :]:
            consume = consumers.get(event.type)
            if consume is not None and event.tenant_id is not None:
                consume(event.tenant_id)
        self._consumed = len(self.fake.events)
        reader = await self.context(tenant, "job")
        page = await self.triggers.list_triggers(reader, TriggerFilter(), PageParams(limit=100))
        return [t.id for t in page.items if t.enabled]

    async def audit(self) -> list[AuditItem]:
        items = [
            AuditItem(a.scope, a.tenant_id, a.action, a.target_id, a.model_dump_json())
            for a in (*self.fake.audit, *self.vault.audit)
        ]
        items += [
            AuditItem(r.scope, r.tenant_id, r.action, r.actor_id, repr(r))
            for r in self.identity.audit
        ]
        return items

    async def tombstoned(self, tenant: str) -> bool:
        return tenant in self.fake.tombstones

    async def deletion_steps(self, tenant: str) -> list[str]:
        return [step for t, step in self.fake.deletion_log if t == tenant]

    async def purge_steps(self, tenant: str) -> list[str]:
        return [step for t, step in self.fake.purge_log if t == tenant]

    async def tenant_row_exists(self, tenant: str) -> bool:
        return tenant in self.fake.tenants

    async def key_versions(self, tenant: str) -> list[int]:
        return self.vault.tenant_key_versions(tenant)

    async def secret_stored(self, tenant: str, secret_id: str) -> bool:
        try:
            self.vault.ciphertext_of(tenant, secret_id)
        except ApiError:
            return False
        return True

    async def live_credentials(self, tenant: str) -> int:
        now = self.now()
        return sum(
            1
            for c in self.identity._credentials.values()
            if c.tenant_id == tenant and not c.revoked and c.expires_at > now
        )

    async def create_row(self, tenant: str) -> str:
        [row] = [r for r in self.fake.lifecycle_rows[tenant] if r.op == "create"]
        return row.identity_id

    async def plant_create_row(
        self,
        tenant: str,
        owner_user: str,
        *,
        op: Literal["create", "delete"] = "create",
        earlier_transaction: bool = False,
    ) -> str:
        row = self.identity.record_lifecycle(None, tenant, op, "signup", owner_user_id=owner_user)
        if earlier_transaction:
            self.identity.end_transaction()
        return row

    async def create_owner_membership(self, lifecycle_id: str) -> None:
        try:
            self.identity.create_owner_membership(lifecycle_id)
        finally:
            self.identity.end_transaction()

    async def email_of(self, user: str) -> str:
        return self._emails[user]

    async def sent_emails(self, template: str) -> list[str]:
        return [m.to for m in self.observability.outbox if m.template == template]

    async def mint_buyer_key(self, ctx: TenantContext, lifecycle_id: str) -> BuyerApiKey:
        return await self.identity.mint_buyer_api_key(ctx, lifecycle_id)

    async def lifecycle_definer_refusals(
        self, ctx: TenantContext, target: str
    ) -> dict[str, str | None]:
        identity_row = self.identity.record_lifecycle(ctx, target, "delete", "publisher")
        vault_row = self.vault.plant_lifecycle_row(op="delete", tenant=target, by="publisher")
        out = {
            "m03_vault.destroy_tenant_keys_for": await error_code(
                self.vault.destroy_tenant_keys_for(ctx, vault_row)
            ),
            "oaf.revoke_tenant_credentials_for": await error_code(
                self.identity.revoke_tenant_credentials_for(ctx, identity_row)
            ),
        }
        self.identity.end_transaction()
        return out


async def _new_harness() -> FakeM02Harness:
    h = FakeM02Harness()
    await h.vault.create_initial_master_key()  # M17's first run
    return h


@pytest.fixture
async def harness() -> FakeM02Harness:
    return await _new_harness()


class TestM02Fake(M02TenancySuite):
    pass


# --- outside the suite: the catalogue, the registries and the fake's own seams ---

# Contract M02 section 5, copied as a committed expectation: code -> (status, en, es).
_SECTION_5: dict[str, tuple[int, str, str]] = {
    "tenant.not_found": (404, "Workspace not found.", "No se encontró el espacio de trabajo."),
    "tenant.suspended": (
        403,
        "This workspace is suspended. You can still sign in, read and export, but nothing can be "
        "changed or run.",
        "Este espacio de trabajo está suspendido. Todavía puedes iniciar sesión, leer y exportar, "
        "pero no se puede cambiar ni ejecutar nada.",
    ),
    "tenant.deleted": (
        410,
        "This workspace has been deleted.",
        "Este espacio de trabajo fue eliminado.",
    ),
    "tenant.invalid_state": (
        409,
        "The workspace is not in a state that allows this.",
        "El espacio de trabajo no está en un estado que permita esta acción.",
    ),
    "tenant.suspended_by_operator": (
        409,
        "The server operator suspended this workspace, so only the operator can reactivate it.",
        "El operador del servidor suspendió este espacio de trabajo, así que solo él puede "
        "reactivarlo.",
    ),
    "tenant.confirmation_mismatch": (
        400,
        "The name you typed does not match the workspace name.",
        "El nombre que escribiste no coincide con el del espacio de trabajo.",
    ),
    "tenant.has_buyers": (
        409,
        "Delete this workspace's buyer workspaces first.",
        "Elimina primero los espacios de trabajo de tus compradores.",
    ),
    "tenant.grace_expired": (
        410,
        "The 30-day period to undo this deletion has ended.",
        "El plazo de 30 días para deshacer esta eliminación ya terminó.",
    ),
    "tenant.buyer_cannot_have_children": (
        403,
        "A buyer workspace cannot create workspaces of its own.",
        "Un espacio de trabajo comprador no puede crear sus propios espacios de trabajo.",
    ),
    "tenant.not_publisher": (
        403,
        "Only a publisher workspace can do this.",
        "Solo un espacio de trabajo publicador puede hacer esto.",
    ),
    "tenant.not_parent": (
        403,
        "This workspace is not one of your buyers.",
        "Este espacio de trabajo no es uno de tus compradores.",
    ),
    "tenant.id_tombstoned": (
        409,
        "This workspace id was used before and cannot be reused.",
        "Este identificador de espacio de trabajo ya se usó y no puede reutilizarse.",
    ),
    "tenant.no_access": (
        403,
        "You have no access to this buyer's data.",
        "No tienes acceso a los datos de este comprador.",
    ),
    "tenant.action_not_allowed": (
        403,
        "This access does not allow that action.",
        "Este acceso no permite esa acción.",
    ),
    "tenant.installation_not_allowed": (
        403,
        "This publisher cannot be given access to that installation.",
        "No se puede dar acceso a este publicador sobre esa instalación.",
    ),
    "tenant.grant_not_found": (
        404,
        "Support access request not found.",
        "No se encontró la solicitud de acceso de soporte.",
    ),
    "tenant.grant_invalid_state": (
        409,
        "This support access request can no longer be changed.",
        "Esta solicitud de acceso de soporte ya no se puede cambiar.",
    ),
    "tenant.grant_not_active": (
        403,
        "This support access is not active.",
        "Este acceso de soporte no está activo.",
    ),
    "tenant.grant_duration_too_long": (
        400,
        "Support access cannot last that long.",
        "El acceso de soporte no puede durar tanto tiempo.",
    ),
    "tenant.export_not_found": (404, "Export not found.", "No se encontró la exportación."),
    "tenant.export_in_progress": (
        409,
        "An export is already being prepared.",
        "Ya se está preparando una exportación.",
    ),
}


def test_m02_error_codes_carry_the_contract_text_and_status() -> None:
    en, es = load_messages("en"), load_messages("es")
    assert {c for c in en if c.startswith("tenant.")} == set(_SECTION_5)
    assert {c for c in es if c.startswith("tenant.")} == set(_SECTION_5)
    for code, (status, en_text, es_text) in _SECTION_5.items():
        assert (en[code], es[code], STATUS[code]) == (en_text, es_text, status), code


def test_every_code_the_fake_raises_is_catalogued() -> None:
    src = Path(__file__).parents[2] / "src" / "oaf_kernel" / "fakes" / "m02_tenancy.py"
    raised = set(re.findall(r'_err\(\s*"([a-z_]+\.[a-z_]+)"', src.read_text()))
    assert "tenant.grace_expired" in raised and len(raised) >= 15
    en = load_messages("en")
    assert sorted(raised - set(STATUS)) == []
    assert sorted(set(STATUS) - set(en)) == []


def test_m02_registries_partition_section_7() -> None:
    real_only = REAL_ONLY["M02TenancySuite"]
    written = {n for n in dir(M02TenancySuite) if n.startswith("test_")}
    # Phase 2 wrote the last two, so M02 no longer registers a deferral at all.
    deferred = {n for n in DEFERRED.get(m02_tenancy.__name__, {}) if n in _SECTION_7}
    assert written | deferred == _SECTION_7 | _SECTION_3_TESTS
    assert not written & deferred
    assert not _SECTION_7 & _SECTION_3_TESTS
    assert real_only <= written
    assert (len(_SECTION_7), len(_SECTION_3_TESTS), len(deferred), len(real_only)) == (57, 10, 0, 8)


async def test_fail_next_raises_a_section_5_code_with_its_status(
    harness: FakeM02Harness,
) -> None:
    owner = await harness.member(await harness.seed_tenant("Home"), "owner")
    with pytest.raises(ValueError):
        harness.fake.fail_next("get_tenant_state", "vault.unavailable")
    harness.fake.fail_next("get_tenant_state", "tenant.export_in_progress")
    with pytest.raises(ApiError) as raised:
        await harness.fake.get_tenant_state(owner)
    assert (raised.value.code, raised.value.status) == ("tenant.export_in_progress", 409)
    assert (await harness.fake.get_tenant_state(owner)).name == "Home"  # once only


async def test_publisher_with_live_buyer_cannot_delete_itself(harness: FakeM02Harness) -> None:
    pub = await harness.seed_tenant("Pub", is_publisher=True)
    owner = await harness.member(pub, "owner")
    buyer = await harness.seed_tenant("B", kind="buyer", parent=pub)
    await harness.seed_tenant("Gone", kind="buyer", parent=pub, state="deleted")
    with pytest.raises(ApiError) as raised:
        await harness.fake.delete_current_tenant(owner, "Pub")
    assert (raised.value.code, raised.value.status) == ("tenant.has_buyers", 409)
    assert harness.fake.tenants[pub].state == "active"  # nothing changed
    await harness.fake.delete_buyer_tenant(owner, buyer)
    # a suspended buyer is still a live one
    held = await harness.seed_tenant("S", kind="buyer", parent=pub, state="suspended")
    with pytest.raises(ApiError) as raised:
        await harness.fake.delete_current_tenant(owner, "Pub")
    assert raised.value.code == "tenant.has_buyers"
    await harness.fake.delete_buyer_tenant(owner, held)
    assert (await harness.fake.delete_current_tenant(owner, "Pub")).state == "deleted"


async def test_seeded_states_reach_the_identity_and_vault_fakes(harness: FakeM02Harness) -> None:
    pub = await harness.seed_tenant("Pub", is_publisher=True)
    buyer = await harness.seed_tenant("B", kind="buyer", parent=pub, state="suspended")
    assert harness.identity.tenants[buyer].state == "suspended"
    assert harness.identity.tenants[buyer].parent_id == pub
    assert harness.identity.tenants[pub].is_publisher
    assert harness.vault.tenant_key_versions(buyer) == [1]
    gone = await harness.seed_tenant("Gone", state="deleted")
    assert harness.identity.tenants[gone].state == "deleted"
    with pytest.raises(ValueError):
        harness.fake.seed_tenant("Orphan", "buyer")


async def test_a_failed_transaction_leaves_no_event_audit_or_key_behind(
    harness: FakeM02Harness,
) -> None:
    pub = await harness.member(await harness.seed_tenant("Pub", is_publisher=True), "owner")
    harness.identity.fail_next("mint_buyer_api_key", "auth.forbidden")
    events, audit = len(harness.fake.events), len(harness.fake.audit)
    assert await error_code(harness.fake.create_buyer_tenant(pub, "Acme", "en")) == (
        "auth.forbidden"
    )
    assert (len(harness.fake.events), len(harness.fake.audit)) == (events, audit)
    assert [t.name for t in harness.fake.tenants.values()] == ["Pub"]
    assert sorted(harness.vault.tenant_key_master_ids()) == [(pub.tenant_id, 1)]
    out = await harness.fake.create_buyer_tenant(pub, "Acme", "en")  # not told to fail: commits
    assert harness.vault.tenant_key_versions(out.tenant.id) == [1]


def test_delegation_record_keeps_its_credential_out_of_repr() -> None:
    from oaf_kernel.fakes.m02_tenancy import _Delegation

    row = _Delegation(
        "dlg_1", "ten_b", "ten_p", "inst_1", None, frozenset(), "usr_1", datetime.now(UTC), "abc123"
    )
    assert "abc123" not in repr(row)


# --- the identity-refusal tests, and the oracle they have to catch ------------------------

# The suite's identity-refusal tests: one per IDENTITY_REFUSALS row that is not declared
# unsweepable, named after the row's operation.
_REFUSAL_PREFIX = "test_identity_refusal_"
_REFUSAL_TESTS: dict[str, str] = {
    operation: _REFUSAL_PREFIX + operation
    for operation in sorted(set(IDENTITY_REFUSALS) - set(IDENTITY_REFUSALS_NOT_SWEPT))
}


def test_every_identity_refusal_row_has_exactly_one_suite_test() -> None:
    """A row added to the mapping without a suite test fails here, and so does a test whose row
    is gone. The declared not-swept rows are real rows and have no test."""
    written = {n for n in dir(M02TenancySuite) if n.startswith(_REFUSAL_PREFIX)}
    assert written == set(_REFUSAL_TESTS.values())
    assert set(IDENTITY_REFUSALS_NOT_SWEPT) < set(IDENTITY_REFUSALS)
    assert not {_REFUSAL_PREFIX + op for op in IDENTITY_REFUSALS_NOT_SWEPT} & written


# Each operation with a suite test, and the id arguments it takes with the registry each names.
# Read by _restore_the_oracle below to put back the two-code shape the contract forbids, so the
# claim "the test would catch this" is measured on each operation rather than asserted once.
_ID_PARAMS: dict[str, tuple[tuple[str, str], ...]] = {
    "suspend_buyer": (("buyer_id", "tenants"),),
    "reactivate_buyer": (("buyer_id", "tenants"),),
    "delete_buyer_tenant": (("buyer_id", "tenants"),),
    "issue_install_delegation": (("buyer_id", "tenants"),),
    "request": (("buyer_id", "tenants"),),
    "decide": (("grant_id", "grants"),),
    "revoke": (("grant_id", "grants"),),
    "get_export": (("export_id", "exports"),),
    "end_installation_access": (("installation_id", "installations"),),
    "issue_delegation_token": (
        ("installation_id", "installations"),
        ("support_grant_id", "grants"),
    ),
}
# This file mutates every id argument of every operation with a suite test. Checked at import, so
# adding a row to the mapping without a control here fails collection rather than quietly
# narrowing the measurement.
assert set(_ID_PARAMS) == set(_REFUSAL_TESTS)


# The second code each mutant answers for an id that names nothing. ``tenant.not_found`` is the
# one every lookup reaches for, and is what ``_child`` defaulted to before this; where that is
# already the operation's own answer (``delete_buyer_tenant``) the mutant leaks the other way
# round, with ``tenant.not_parent``. Which of the two cases carries the odd code does not matter:
# what a caller reads is the **difference**, and either direction is the same oracle.
_ORACLE_CODES: dict[str, tuple[str, int]] = {
    operation: (
        ("tenant.not_parent", 403)
        if IDENTITY_REFUSALS[operation][0] == "tenant.not_found"
        else ("tenant.not_found", 404)
    )
    for operation in _ID_PARAMS
}
assert {c for c, _ in _ORACLE_CODES.values()} == {"tenant.not_found", "tenant.not_parent"}
assert all(_ORACLE_CODES[op] != IDENTITY_REFUSALS[op] for op in _ID_PARAMS)


# One mutant per **id argument**, not per operation: issue_delegation_token takes two, its test
# drives each on its own, and a mutant that leaked on both at once would trip on the first and
# leave the second's sensitivity unmeasured while reading as if it had covered it.
_ORACLE_TARGETS: tuple[tuple[str, str], ...] = tuple(
    (operation, name) for operation, params in _ID_PARAMS.items() for name, _ in params
)


def _restore_the_oracle(fake: FakeTenancy, operation: str, param: str) -> None:
    """Give one id argument back the two-code shape: a second code when the id names nothing.

    That is what ``_child`` did before this, by defaulting ``unknown="tenant.not_found"`` — and
    what every operation that looks an object up by id writes by accident. It is planted on the
    instance, one argument at a time, so a red test names the operation that was mutated and no
    other. An id not in the registry is both "names nothing" and "malformed", so those are the two
    cases the mutant moves.
    """
    original = getattr(fake, operation)
    registry = dict(_ID_PARAMS[operation])[param]
    code, status = _ORACLE_CODES[operation]

    async def patched(*args: Any, **kwargs: Any) -> Any:
        bound = inspect.signature(original).bind(*args, **kwargs)
        value = bound.arguments.get(param)
        if value is not None and value not in getattr(fake, registry):
            raise ApiError(code, status=status)
        return await original(*args, **kwargs)

    setattr(fake, operation, patched)


@pytest.mark.parametrize(("operation", "param"), sorted(_ORACLE_TARGETS))
async def test_a_restored_existence_oracle_turns_exactly_its_own_test_red(
    operation: str, param: str
) -> None:
    """One mutant per id argument; every identity-refusal test runs against it on a fresh fake.

    Exactly one must go red — the mutated operation's own — and its message must start with that
    operation, that argument and the two cases the mutant moves. The other tests passing under the
    mutant is the positive half: each test drives only its own operation, so an implementation
    that has not built one operation still gets an answer from the rest. Matching the message from
    its **start** matters: ``operation in message`` passes on a ``request.bad_id`` raised by some
    other operation, which is exactly the regression these tests exist to catch.
    """
    suite: Any = M02TenancySuite()
    failures: dict[str, str] = {}
    for test_name in _REFUSAL_TESTS.values():
        h = await _new_harness()
        _restore_the_oracle(h.fake, operation, param)
        try:
            await getattr(suite, test_name)(h)
        except AssertionError as exc:
            failures[test_name] = str(exc)
    assert set(failures) == {_REFUSAL_TESTS[operation]}, failures
    message = failures[_REFUSAL_TESTS[operation]]
    assert message.startswith(f"{operation}({param}): malformed, names nothing answered "), message


async def test_no_suite_test_seeds_a_publisher_as_its_own_buyer() -> None:
    """The suite runs against real implementations, and every real one forbids an installation
    whose buyer is its publisher (``CHECK (tenant_id <> publisher_tenant_id)`` in oaf-api). A test
    that seeds one fails at setup there, before any assertion, so no suite test may ask for it.
    Every suite test runs here on a harness that records what it seeds."""
    suite: Any = M02TenancySuite()
    names = sorted(n for n in dir(M02TenancySuite) if n.startswith("test_"))
    seeded: dict[str, list[tuple[str, str]]] = {}
    for name in names:
        h = await _new_harness()
        calls: list[tuple[str, str]] = []
        real = h.seed_installation

        async def recording(
            buyer: str,
            publisher: str,
            calls: list[tuple[str, str]] = calls,
            real: Any = real,
        ) -> str:
            calls.append((buyer, publisher))
            return str(await real(buyer, publisher))

        h.seed_installation = recording  # type: ignore[method-assign]
        try:
            await getattr(suite, name)(h)
        except BaseException:  # a skip or a failure is reported by the test itself
            pass
        seeded[name] = calls
    assert any(seeded.values()), "the recorder saw no installation seeded at all"
    selfish = {n: c for n, c in seeded.items() if any(b == p for b, p in c)}
    assert not selfish, selfish


async def test_fake_refuses_a_delegation_onto_a_self_installation(harness: FakeM02Harness) -> None:
    """The fake still refuses a publisher's delegation onto an installation with itself as buyer,
    with the one identity-refusal code. Measured here, on the fake only: the state is one every
    real implementation forbids, so the suite does not seed it."""
    pub = await harness.member(await harness.seed_tenant("Pub", is_publisher=True), "owner")
    own = await harness.seed_installation(pub.tenant_id, pub.tenant_id)
    with pytest.raises(ApiError) as caught:
        await harness.fake.issue_delegation_token(
            pub, installation_id=own, actions=["installation.manage"]
        )
    assert (caught.value.code, caught.value.status) == IDENTITY_REFUSALS["issue_delegation_token"]


async def test_get_buyer_tenant_answers_one_code_too(harness: FakeM02Harness) -> None:
    """The one mapped operation the suite cannot drive: a route, not a section 2 method.

    It is on the fake, so the kernel measures it here instead of leaving the row unmeasured.
    """
    pub = await harness.member(await harness.seed_tenant("Pub", is_publisher=True), "owner")
    rival = await harness.member(await harness.seed_tenant("P2", is_publisher=True), "owner")
    theirs = await harness.seed_tenant("Rival", kind="buyer", parent=rival.tenant_id)
    expected = IDENTITY_REFUSALS["get_buyer_tenant"]
    seen = {}
    for case, buyer_id in (
        ("names nothing", UNKNOWN_IDS["ten"]),
        ("malformed", MALFORMED_ID),
        ("another publisher's buyer", theirs),
        ("the caller's own tenant", pub.tenant_id),
    ):
        with pytest.raises(ApiError) as caught:
            await harness.fake.get_buyer_tenant(pub, buyer_id)
        seen[case] = (caught.value.code, caught.value.status)
    assert set(seen.values()) == {expected}, seen
    mine = await harness.fake.create_buyer_tenant(pub, "Acme", "en")
    assert (await harness.fake.get_buyer_tenant(pub, mine.tenant.id)).id == mine.tenant.id


# The suite tests whose names come from section 3's *Identity refusals* rule rather than from
# section 7's list. That rule (OpenAgenticFramework#170) adds no section 7 line for them. The names
# are recorded here, and not written into _SECTION_7, because _SECTION_7 is a copy of the
# contract's list and stays one. Follow-up for the glue repository: name these tests in M02
# section 7, and this set goes away.
_SECTION_3_TESTS = frozenset(_REFUSAL_TESTS.values())

# Section 7 of M02, copied from the contract text: the suite, DEFERRED and the blocked names must
# cover it exactly.
_SECTION_7 = frozenset(
    {
        "test_create_buyer_sits_under_its_publisher",
        "test_buyer_cannot_create_children",
        "test_create_buyer_takes_no_tenant_from_input",
        "test_create_tenant_refuses_tombstoned_id",
        "test_tenant_sees_only_its_own_row",
        "test_publisher_without_grant_is_refused_and_audited",
        "test_installation_access_covers_that_installation_only",
        "test_installation_access_ends_at_uninstall",
        "test_installation_access_never_reaches_secrets",
        "test_support_grant_needs_buyer_admin_approval",
        "test_support_grant_expires_at_its_time",
        "test_support_grant_revocation_is_immediate",
        "test_publisher_cannot_approve_its_own_grant",
        "test_delegation_token_bound_to_one_buyer",
        "test_delegation_token_actions_are_enforced",
        "test_delegation_token_shown_once",
        "test_suspension_stops_every_token_kind",
        "test_suspended_tenant_refuses_changes",
        "test_reactivation_by_operator_or_publisher_only",
        "test_publisher_cannot_reactivate_operator_suspension",
        "test_operator_suspension_audited_in_installation_stream",
        "test_delegation_expiry_capped_at_grant_expiry",
        "test_end_installation_access_revokes_outstanding_delegations_at_once",
        "test_install_delegation_reaches_only_its_new_installation",
        "test_buyer_key_rotates_itself_and_rotation_is_audited_in_buyers_log",
        "test_publisher_cannot_mint_buyer_key_after_creation",
        "test_tenancy_definers_refuse_delegation_run_and_job_at_the_database",
        "test_create_owner_membership_takes_tenant_and_user_from_lifecycle_row",
        "test_lifecycle_event_reaches_consumer_through_m2_reader",
        "test_grace_end_purge_removes_oaf_authority_rows",
        "test_deletion_destroys_tenant_key_at_once",
        "test_deletion_removes_queued_jobs_and_credentials",
        "test_deletion_writes_tombstone",
        "test_deletion_audit_entry_committed_with_deletion",
        "test_deletion_is_atomic",
        "test_delete_buyer_destroys_buyer_keys_not_publishers",
        "test_publisher_cannot_destroy_own_keys_through_buyer_operation",
        "test_lifecycle_row_from_another_transaction_refused",
        "test_operator_cannot_read_workspace_data_through_lifecycle_definers",
        "test_create_buyer_creates_the_buyers_key_not_the_publishers",
        "test_sign_up_tenant_created_with_owner_and_key_without_credential",
        "test_tenant_lifecycle_event_returns_tenant_and_type_only",
        "test_restore_within_grace",
        "test_restored_tenant_can_store_new_secrets",
        "test_restore_reenables_no_triggers_or_deliveries",
        "test_restore_after_grace_refused",
        "test_buyer_owner_restores_publisher_deletion_and_publisher_is_notified",
        "test_grace_end_emits_purged",
        "test_events_emitted_in_same_transaction",
        "test_operator_list_shows_no_tenant_data",
        "test_operator_endpoints_refuse_non_operator",
        "test_create_buyer_returns_its_api_key_once",
        "test_create_buyer_refused_unless_operator_made_caller_a_publisher",
        "test_publisher_status_set_by_operator_only",
        "test_grace_end_purge_runs_every_module_purge_then_deletes_tenant_row",
        "test_module_purge_definer_refuses_unclaimed_tenant",
        "test_restore_login_within_grace_admits_restore_and_reads_only",
    }
)
