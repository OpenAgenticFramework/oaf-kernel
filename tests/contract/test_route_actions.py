# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""Each module's route ``ActionSpec``s live in its contract module (ruled 2026-11-01), and each fake
gates its section 3 routes on them through M1's ``authorize``.

The expected tables are written here from the contract text (section 3, "Actions", of M02, M03, M04
and M13 in the glue repository), not read from the modules under test.
"""

from datetime import UTC, datetime, timedelta

import pytest
from pydantic import SecretStr

from oaf_kernel.context import TenantContext
from oaf_kernel.contracts import m02_tenancy, m03_vault, m04_providers, m13_observability
from oaf_kernel.contracts.m01_identity import ActionSpec, Role, RunScope, serving_operation
from oaf_kernel.contracts.m03_vault import SecretValue
from oaf_kernel.contracts.m04_providers import ModelDefaultsUpdate, ProviderCreate, SpendLimits
from oaf_kernel.contracts.m13_observability import AuditFilter
from oaf_kernel.errors import ApiError
from oaf_kernel.fakes.clock import FakeClock
from oaf_kernel.fakes.m01_identity import FakeIdentity
from oaf_kernel.fakes.m02_tenancy import FakeTenancy
from oaf_kernel.fakes.m03_vault import FakeVault
from oaf_kernel.fakes.m04_providers import FakeProviders
from oaf_kernel.fakes.m13_observability import FakeObservability
from oaf_kernel.ids import new_id
from oaf_kernel.pagination import PageParams

# (name, min_role, reads_only, shareable, run_scope, job_ok), in the contract's row order.
Row = tuple[str, Role, bool, bool, str, bool]

M02_SECTION_3: list[Row] = [
    ("tenancy.read", "viewer", True, False, "none", False),
    ("tenancy.manage", "admin", False, False, "none", False),
    ("tenancy.support_grants.read", "admin", True, False, "none", False),
    ("tenancy.delete", "owner", False, False, "none", False),
    ("tenancy.export", "owner", True, False, "none", False),
]
M03_SECTION_3: list[Row] = [
    ("secret.read", "admin", True, False, "none", False),
    ("secret.create", "admin", False, False, "none", False),
    ("secret.update", "admin", False, False, "none", False),
    ("secret.delete", "admin", False, False, "none", False),
    ("vault.rotate", "admin", False, False, "none", False),
]
M04_SECTION_3: list[Row] = [
    ("provider.read", "viewer", True, False, "none", False),
    ("provider.manage", "admin", False, False, "none", False),
]
M13_SECTION_3: list[Row] = [
    ("audit.read", "admin", True, False, "none", False),
    ("audit.export", "admin", True, False, "none", False),
    ("usage.read", "admin", True, False, "none", False),
    ("alert.read", "admin", True, False, "none", False),
    ("alert_rule.manage", "admin", False, False, "none", False),
    ("notification_settings.manage", "admin", False, False, "none", False),
]


def _rows(actions: tuple[ActionSpec, ...]) -> list[Row]:
    return [(a.name, a.min_role, a.reads_only, a.shareable, a.run_scope, a.job_ok) for a in actions]


@pytest.mark.parametrize(
    ("actions", "expected"),
    [
        (m02_tenancy.ACTIONS, M02_SECTION_3),
        (m03_vault.ACTIONS, M03_SECTION_3),
        (m04_providers.ACTIONS, M04_SECTION_3),
        (m13_observability.ACTIONS, M13_SECTION_3),
    ],
    ids=["M02", "M03", "M04", "M13"],
)
def test_contract_actions_equal_section_3(
    actions: tuple[ActionSpec, ...], expected: list[Row]
) -> None:
    assert _rows(actions) == expected


def test_fakes_and_suites_use_the_contract_tuples() -> None:
    """The old homes re-export the contract's tuple rather than keeping a copy of their own."""
    from oaf_kernel.fakes import m02_tenancy as fake_m02
    from oaf_kernel.testing import m13_observability as suite_m13

    assert fake_m02.ACTIONS is m02_tenancy.ACTIONS
    assert suite_m13.ACTIONS is m13_observability.ACTIONS


async def _decided(identity: FakeIdentity, call: object) -> list[str]:
    """The actions ``call`` asked M1 to authorize, whatever it then answered."""
    before = len(identity.decisions)
    try:
        await call  # type: ignore[misc]
    except ApiError:
        pass
    return [d.action for d in identity.decisions[before:]]


async def _refused(call: object) -> str:
    try:
        await call  # type: ignore[misc]
    except ApiError as exc:
        return exc.code
    return "allowed"


class _World:
    """M1's fake with one tenant and a session per role in it."""

    def __init__(self) -> None:
        self.clock = FakeClock(datetime(2026, 11, 2, 9, 0, tzinfo=UTC))
        self.identity = FakeIdentity(self.clock.now)

    def tenant(self) -> str:
        tenant = new_id("ten")
        self.identity.set_tenant(tenant)
        return tenant

    def session(self, tenant: str, role: Role) -> TenantContext:
        user = self.identity.add_user(f"{new_id('usr')}@example.com", "planted")
        self.identity.add_member(user, tenant, role)
        _, ctx = self.identity.issue("session", tenant, user, timedelta(minutes=15))
        assert ctx is not None
        return ctx

    def other(self, kind: str, tenant: str) -> TenantContext:
        _, ctx = self.identity.issue(
            kind, tenant, new_id({"delegation": "pub"}.get(kind, kind)), timedelta(minutes=15)
        )  # type: ignore[arg-type]
        assert ctx is not None
        return ctx


# --- M02 ---------------------------------------------------------------------------------------


async def _m02() -> tuple[_World, FakeTenancy]:
    world = _World()
    vault = FakeVault(clock=world.clock.now)
    await vault.create_initial_master_key()
    return world, FakeTenancy(world.identity, vault, world.clock)


async def test_m02_tenancy_read_admits_a_viewer_and_tenancy_manage_refuses_a_builder() -> None:
    world, tenancy = await _m02()
    tenant = tenancy.seed_tenant("Pub", is_publisher=True).id
    viewer, builder, admin = (world.session(tenant, r) for r in ("viewer", "builder", "admin"))
    # tenancy.read (viewer): getCurrentTenant, listBuyerTenants, listRequestedSupportGrants
    assert (await tenancy.get_tenant_state(viewer)).id == tenant
    assert (await tenancy.list_buyer_tenants(viewer, PageParams())).items == []
    assert (await tenancy.list_for_publisher(viewer, PageParams())).items == []
    # tenancy.support_grants.read (admin): listSupportGrants
    assert await _refused(tenancy.list_for_buyer(viewer, PageParams())) == "auth.forbidden"
    assert await _refused(tenancy.list_for_buyer(admin, PageParams())) == "allowed"
    # tenancy.manage (admin): createBuyerTenant, createDelegationToken
    assert await _refused(tenancy.create_buyer_tenant(builder, "B", "en")) == "auth.forbidden"
    assert await _refused(tenancy.create_buyer_tenant(admin, "B", "en")) == "allowed"
    no_such = new_id("inst")
    issue = tenancy.issue_delegation_token
    assert (
        await _refused(issue(builder, installation_id=no_such, actions=["installation.manage"]))
        == "auth.forbidden"
    )
    # past authorize, the publisher check of M2's own answers
    assert (
        await _refused(issue(admin, installation_id=no_such, actions=["installation.manage"]))
        == "tenant.no_access"
    )


async def test_m02_reads_follow_tenancy_read_in_a_suspended_tenant() -> None:
    """tenancy.read is reads_only: a suspended tenant's owner still reads, a viewer does not
    (M1 step 3); a run credential reads getCurrentTenant by its kind, with no role."""
    world, tenancy = await _m02()
    tenant = tenancy.seed_tenant("Acme").id
    owner, viewer = world.session(tenant, "owner"), world.session(tenant, "viewer")
    tenancy.suspend(tenant)
    assert await _refused(tenancy.get_tenant_state(owner)) == "allowed"
    assert await _refused(tenancy.list_buyer_tenants(owner, PageParams())) == "allowed"
    assert await _refused(tenancy.get_tenant_state(viewer)) == "auth.forbidden"
    assert await _refused(tenancy.list_buyer_tenants(viewer, PageParams())) == "auth.forbidden"
    run = world.other("run", tenant)
    assert (await tenancy.get_tenant_state(run)).id == tenant


# --- M03 ---------------------------------------------------------------------------------------


async def _m03() -> tuple[_World, FakeVault, str]:
    world = _World()
    vault = FakeVault(clock=world.clock.now, identity=world.identity)
    tenant = world.tenant()
    await vault.create_initial_master_key()
    await vault.create_tenant_key(world.session(tenant, "owner"))
    return world, vault, tenant


def _value() -> SecretValue:
    return SecretValue(kind="api_key", fields={"api_key": SecretStr("planted-value")})


async def test_m03_declares_its_actions_on_the_identity_it_is_given() -> None:
    world, _, _ = await _m03()
    assert {s.name for s in world.identity.declared_actions()} >= {
        a.name for a in m03_vault.ACTIONS
    }


async def test_m03_secret_routes_are_admin_only() -> None:
    world, vault, tenant = await _m03()
    viewer, builder, admin = (world.session(tenant, r) for r in ("viewer", "builder", "admin"))
    # secret.read (admin): listSecrets, getSecret
    assert await _refused(vault.list_secrets(viewer, PageParams())) == "auth.forbidden"
    meta = await vault.create_secret(admin, "planted", _value())  # secret.create (admin)
    assert await _refused(vault.get_secret_meta(builder, meta.id)) == "auth.forbidden"
    assert [m.id for m in (await vault.list_secrets(admin, PageParams())).items] == [meta.id]
    assert (await vault.get_secret_meta(admin, meta.id)).id == meta.id
    # secret.create, secret.update, secret.delete, vault.rotate: a builder is refused
    for call in (
        vault.create_secret(builder, "other", _value()),
        vault.update_secret_meta(builder, meta.id, description="x"),
        vault.replace_secret_value(builder, meta.id, _value()),
        vault.delete_secret(builder, meta.id),
        vault.rotate_tenant_key(builder),
    ):
        assert await _refused(call) == "auth.forbidden"
    assert (await vault.update_secret_meta(admin, meta.id, description="x")).id == meta.id
    assert await _refused(vault.rotate_tenant_key(admin)) == "allowed"
    # a scheduled rotation runs as a job, admitted by its kind (section 2)
    assert await _refused(vault.rotate_tenant_key(world.other("job", tenant))) == "allowed"
    assert await _refused(vault.delete_secret(admin, meta.id)) == "allowed"


# --- M04 ---------------------------------------------------------------------------------------


async def _m04() -> tuple[_World, FakeProviders, str]:
    world = _World()
    vault = FakeVault(clock=world.clock.now)
    providers = FakeProviders(vault=vault, identity=world.identity)
    providers.resolve("ollama.example", "93.184.216.34")
    return world, providers, world.tenant()


def _ollama() -> ProviderCreate:
    return ProviderCreate(kind="ollama", name="local", base_url="http://ollama.example:11434")


async def test_m04_provider_read_admits_a_viewer_and_provider_manage_refuses_a_builder() -> None:
    world, providers, tenant = await _m04()
    viewer, builder, admin = (world.session(tenant, r) for r in ("viewer", "builder", "admin"))
    # provider.manage (admin)
    assert await _refused(providers.create_provider(builder, _ollama())) == "auth.forbidden"
    created = await providers.create_provider(admin, _ollama())
    for call in (
        providers.update_provider(builder, created.id, body=_update()),
        providers.test_provider(builder, created.id),
        providers.refresh_provider_models(builder, created.id),
        providers.set_spend_limits(builder, SpendLimits(limits=[])),
        providers.delete_provider(builder, created.id),
    ):
        assert await _refused(call) == "auth.forbidden"
    assert await _refused(providers.set_spend_limits(admin, SpendLimits(limits=[]))) == "allowed"
    # provider.read (viewer): the six routes
    assert [p.id for p in (await providers.list_providers(viewer, PageParams())).items] == [
        created.id
    ]
    assert (await providers.public_get_provider(viewer, created.id)).id == created.id
    await providers.list_provider_models(viewer, created.id, PageParams())
    await providers.public_list_models(viewer, None, PageParams())
    await providers.get_model_defaults(viewer)
    await providers.get_spend_limits(viewer)
    assert await _refused(providers.delete_provider(admin, created.id)) == "allowed"


async def test_m04_reads_follow_provider_read_in_a_suspended_tenant() -> None:
    """provider.read is reads_only: a suspended tenant's owner still reads, a viewer does not; a
    run reaches list_models (a Protocol method) by its own scope, not by a role."""
    world, providers, tenant = await _m04()
    owner, viewer = world.session(tenant, "owner"), world.session(tenant, "viewer")
    world.identity.set_tenant(tenant, state="suspended")
    assert await _refused(providers.list_providers(owner, PageParams())) == "allowed"
    assert await _refused(providers.get_spend_limits(owner)) == "allowed"
    assert await _refused(providers.list_providers(viewer, PageParams())) == "auth.forbidden"
    assert await _refused(providers.get_model_defaults(viewer)) == "auth.forbidden"
    run = world.other("run", tenant)
    assert await _refused(providers.list_models(run, None, PageParams())) == "allowed"


def _update() -> "m04_providers.ProviderUpdate":
    return m04_providers.ProviderUpdate(name="renamed")


# --- M13 ---------------------------------------------------------------------------------------


async def test_m13_audit_reads_are_admin_and_reads_only() -> None:
    """audit.read and audit.export (admin, reads_only per the ruling): a viewer is refused, an
    admin reads, and a suspended tenant's owner can still export."""
    world = _World()  # the fake declares M13's actions itself on the identity it is given
    m13 = FakeObservability(identity=world.identity, clock=world.clock.now)
    assert {s.name for s in world.identity.declared_actions()} == {
        a.name for a in m13_observability.ACTIONS
    }
    tenant = world.tenant()
    viewer, admin, owner = (world.session(tenant, r) for r in ("viewer", "admin", "owner"))
    flt = AuditFilter()
    assert await _refused(m13.query_audit(viewer, flt, PageParams())) == "auth.forbidden"
    assert await _refused(m13.export_audit(viewer, flt, "jsonl")) == "auth.forbidden"
    assert await _refused(m13.query_audit(admin, flt, PageParams())) == "allowed"
    world.identity.set_tenant(tenant, state="suspended")
    assert await _refused(m13.export_audit(owner, flt, "jsonl")) == "allowed"
    assert await _refused(m13.query_audit(owner, flt, PageParams())) == "allowed"


# --- which action each operation asks for (section 3's mapping, operation by operation) ---------


async def test_m02_each_operation_asks_for_its_section_3_action() -> None:
    world, tenancy = await _m02()
    pub = tenancy.seed_tenant("Pub", is_publisher=True).id
    buyer = tenancy.seed_tenant("Buyer", "buyer", parent=pub).id
    p_owner, b_owner = world.session(pub, "owner"), world.session(buyer, "owner")
    hour = timedelta(hours=1)

    async def grant() -> str:
        return (await tenancy.request(p_owner, buyer, ["definitions.read"], hour, "planted")).id

    first, second = await grant(), await grant()
    calls = {
        # getCurrentTenant, listBuyerTenants, getBuyerTenant, listRequestedSupportGrants
        "tenancy.read": [
            tenancy.get_tenant_state(p_owner),
            tenancy.list_buyer_tenants(p_owner, PageParams()),
            tenancy.get_buyer_tenant(p_owner, buyer),
            tenancy.list_for_publisher(p_owner, PageParams()),
        ],
        # createBuyerTenant, suspendBuyerTenant, reactivateBuyerTenant, requestSupportGrant,
        # approveSupportGrant, rejectSupportGrant, revokeSupportGrant, createDelegationToken
        "tenancy.manage": [
            tenancy.create_buyer_tenant(p_owner, "Other", "en"),
            tenancy.suspend_buyer(p_owner, buyer, None),
            tenancy.reactivate_buyer(p_owner, buyer),
            tenancy.request(p_owner, buyer, ["definitions.read"], hour, "planted"),
            tenancy.decide(b_owner, first, True),
            tenancy.decide(b_owner, second, False),
            tenancy.revoke(b_owner, first),
            tenancy.issue_delegation_token(
                p_owner, installation_id=new_id("inst"), actions=["installation.manage"]
            ),
        ],
        # listSupportGrants
        "tenancy.support_grants.read": [tenancy.list_for_buyer(b_owner, PageParams())],
        # createTenantExport, getTenantExport
        "tenancy.export": [
            tenancy.start_export(p_owner),
            tenancy.get_export(p_owner, new_id("exp")),
        ],
        # deleteCurrentTenant (refused after authorize by the name check), deleteBuyerTenant
        "tenancy.delete": [
            tenancy.delete_current_tenant(p_owner, "not the name"),
            tenancy.delete_buyer_tenant(p_owner, buyer),
        ],
    }
    for action, coros in calls.items():
        for coro in coros:
            assert await _decided(world.identity, coro) == [action], (action, coro)


async def test_m02_restore_declares_no_action() -> None:
    """restoreCurrentTenant is admitted by the owner's restore session, not by an action."""
    world, tenancy = await _m02()
    tenant = tenancy.seed_tenant("Acme").id
    owner = world.session(tenant, "owner")
    tenancy.delete(tenant)
    assert await _decided(world.identity, tenancy.restore_current_tenant(owner)) == []


async def test_m03_each_operation_asks_for_its_section_3_action() -> None:
    world, vault, tenant = await _m03()
    admin = world.session(tenant, "admin")
    meta = await vault.create_secret(admin, "planted", _value())
    calls = {
        "secret.read": [
            vault.list_secrets(admin, PageParams()),
            vault.get_secret_meta(admin, meta.id),
        ],
        "secret.create": [vault.create_secret(admin, "second", _value())],
        "secret.update": [
            vault.update_secret_meta(admin, meta.id, description="x"),
            vault.replace_secret_value(admin, meta.id, _value()),
        ],
        "vault.rotate": [vault.rotate_tenant_key(admin)],
        "secret.delete": [vault.delete_secret(admin, meta.id)],
    }
    for action, coros in calls.items():
        for coro in coros:
            assert await _decided(world.identity, coro) == [action], (action, coro)


async def test_m04_each_route_asks_for_its_section_3_action() -> None:
    world, providers, tenant = await _m04()
    admin = world.session(tenant, "admin")
    created = await providers.create_provider(admin, _ollama())
    pid = created.id
    calls = {
        "provider.read": [
            providers.list_providers(admin, PageParams()),
            providers.public_get_provider(admin, pid),
            providers.list_provider_models(admin, pid, PageParams()),
            providers.public_list_models(admin, None, PageParams()),
            providers.get_model_defaults(admin),
            providers.get_spend_limits(admin),
        ],
        "provider.manage": [
            providers.create_provider(admin, _ollama()),
            providers.update_provider(admin, pid, body=_update()),
            providers.replace_provider_key(admin, pid, SecretStr("planted-key")),
            providers.test_provider(admin, pid),
            providers.refresh_provider_models(admin, pid),
            providers.set_model_defaults(admin, ModelDefaultsUpdate(fallback_order=[])),
            providers.set_spend_limits(admin, SpendLimits(limits=[])),
            providers.delete_provider(admin, pid),
        ],
    }
    for action, coros in calls.items():
        for coro in coros:
            assert await _decided(world.identity, coro) == [action], (action, coro)


async def test_m04_in_service_reads_under_a_run_are_not_role_checked() -> None:
    """Actions guard the public routes only (ruled 2026-11-01): a run's in-service list_models
    asks M1 for nothing."""
    world, providers, tenant = await _m04()
    run = world.other("run", tenant)
    assert await _decided(world.identity, providers.list_models(run, None, PageParams())) == []


async def test_m13_each_operation_asks_for_its_section_3_action() -> None:
    world = _World()
    m13 = FakeObservability(identity=world.identity, clock=world.clock.now)
    admin = world.session(world.tenant(), "admin")
    flt = AuditFilter()
    assert await _decided(world.identity, m13.query_audit(admin, flt, PageParams())) == [
        "audit.read"
    ]
    assert await _decided(world.identity, m13.export_audit(admin, flt, "csv")) == ["audit.export"]


async def test_m04_in_service_reads_are_not_checked_and_their_routes_are() -> None:
    """The section 2b get_provider and list_models ask M1 for nothing under any credential (only
    M14's in-service call reaches them); getProvider and listModels ask for provider.read."""
    world, providers, tenant = await _m04()
    admin = world.session(tenant, "admin")
    pid = (await providers.create_provider(admin, _ollama())).id
    for coro in (
        providers.get_provider(admin, pid),
        providers.list_models(admin, None, PageParams()),
    ):
        assert await _decided(world.identity, coro) == []


def _delegation(world: _World, tenant: str, actions: set[str]) -> TenantContext:
    """A delegation credential whose M02.delegation_actions are ``actions``."""
    ctx = world.other("delegation", tenant)
    world.identity.set_credential_actions(ctx.credential_hash.get_secret_value(), actions)
    return ctx


async def test_m04_a_delegation_reaches_a_route_only_with_provider_read() -> None:
    """listModels and listProviderModels admit a delegation, which M1 admits only if provider.read
    is in its delegation_actions (M01 section 2); the in-service list_models stays open to it."""
    world, providers, tenant = await _m04()
    pid = (await providers.create_provider(world.session(tenant, "admin"), _ollama())).id
    without = _delegation(world, tenant, {"installation.data.read"})
    with_read = _delegation(world, tenant, {"installation.data.read", "provider.read"})
    for ctx, expected in ((without, "auth.forbidden"), (with_read, "allowed")):
        assert await _refused(providers.public_list_models(ctx, None, PageParams())) == expected
        assert await _refused(providers.list_provider_models(ctx, pid, PageParams())) == expected
    assert await _refused(providers.list_models(without, None, PageParams())) == "allowed"
    assert await _refused(providers.get_provider(without, pid)) == "allowed"


async def test_list_models_and_list_providers_admit_an_on_behalf_of_run_and_refuse_a_plain_run() -> None:  # noqa: E501  # fmt: skip
    """OpenAgenticFramework#653: the assistant's run reaches the two routes through its
    ``allowed_operations`` while serving them, under its user's ``provider.read``; a plain run
    reaches neither, and no other route of M04 is opened to either."""
    world, providers, tenant = await _m04()
    await providers.create_provider(world.session(tenant, "admin"), _ollama())
    user = world.identity.add_user(f"{new_id('usr')}@example.com", "planted")
    world.identity.add_member(user, tenant, "viewer")
    routes = {
        "listModels": lambda ctx: providers.public_list_models(ctx, None, PageParams()),
        "listProviders": lambda ctx: providers.list_providers(ctx, PageParams()),
    }
    world.identity.declare_operations(dict.fromkeys(routes, "provider.read"))

    async def run(on_behalf_of: str | None, allowed: frozenset[str]) -> TenantContext:
        ctx = world.other("run", tenant)
        await world.identity.record_run_scope(
            ctx,
            ctx.actor.id,
            RunScope(
                version_ref="assistant:1",
                started_by=user,
                bound_connection_ids=frozenset(),
                providers=frozenset(),
                child_refs=frozenset(),
                on_behalf_of_user_id=on_behalf_of,
                allowed_operations=allowed,
            ),
        )
        return ctx

    both = frozenset(routes)
    assistant, plain = await run(user, both), await run(None, frozenset())
    for operation, route in routes.items():
        with serving_operation(operation):
            assert await _refused(route(assistant)) == "allowed", operation
            assert await _refused(route(plain)) == "auth.forbidden", operation
            # Only while it serves an operation in its own list.
            other = await run(user, both - {operation})
            assert await _refused(route(other)) == "auth.forbidden", operation
        assert await _refused(route(assistant)) == "auth.forbidden", operation
    # The user's role is the ceiling: no longer a member, no longer allowed.
    nobody = await run(new_id("usr"), both)
    with serving_operation("listModels"):
        assert await _refused(routes["listModels"](nobody)) == "auth.forbidden"
        # Every other read of the module still refuses the kind.
        assert (
            await _refused(providers.get_spend_limits(assistant))
            == "auth.credential_kind_not_accepted"
        )


async def test_m02_get_buyer_tenant_reads_only_the_callers_children() -> None:
    world, tenancy = await _m02()
    pub = tenancy.seed_tenant("Pub", is_publisher=True).id
    buyer = tenancy.seed_tenant("Buyer", "buyer", parent=pub).id
    other = tenancy.seed_tenant("Other").id
    viewer = world.session(pub, "viewer")
    assert (await tenancy.get_buyer_tenant(viewer, buyer)).id == buyer
    assert await _refused(tenancy.get_buyer_tenant(viewer, other)) == "tenant.not_found"
    assert await _refused(tenancy.get_buyer_tenant(viewer, pub)) == "tenant.not_found"
