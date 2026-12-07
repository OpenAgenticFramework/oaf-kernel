# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""``FakeTenancy``: M02 Tenancy in memory (contract section 6).

It implements ``Tenants``, ``PublisherAccess``, ``SupportGrants`` and ``TenantExports`` over dicts
keyed by tenant id, on the clock it is given, and calls the real M1 and M3 fakes it is built with
for these steps of the contract: ``authorize``, ``require_operator``, the delegation minting and
revocation, ``mint_buyer_api_key``, ``create_owner_membership``, ``revoke_tenant_credentials``
(and its ``…_for`` form) on ``FakeIdentity``; the tenant-key operations on ``FakeVault``.
``list_members_with_role`` serves restore's owner check and the support-grant request email.

**The support-grant request email** goes to the buyer's owners and admins through M13's
``send_email`` (the ``support_grant_requested`` template, in each recipient's language), when the
fake is given an ``observability`` (M13's fake). It runs after the request commits, as the module
event worker's notification job does (M01 amendment 2026-10-29): under a ``job`` credential in the
buyer, minted by ``FakeIdentity.issue`` as ``oaf.dequeue_job()`` would mint it, with which
``list_members_with_role`` finds the recipients in the buyer only.
Each delegation's own actions are handed to M1 per credential (``set_credential_actions``), so two
delegations of one installation or grant never share each other's actions.

It keeps both fakes' view of each tenant (state, parent, publisher flag, purge time) in step
with its own, as the ``oaf.tenant_links`` copy is kept in step.

**Transactions.** Each mutating operation runs as one transaction: if any step raises, M2's rows,
``FakeIdentity`` and ``FakeVault`` are all put back as they were (``fail_next`` entries
excepted), and nothing it emitted or audited survives. ``FakeIdentity.end_transaction`` is called
at the end of every one, so a lifecycle row is "of this transaction" only inside its own.

**Stand-ins** for modules with no fake in this kernel yet: M13's audit streams (``audit``, kernel
``AuditEntry`` rows); M18's
tombstones (``tombstones``); each module's ``purge_tenant_rows`` and M1's
``oaf.purge_tenant_authority_rows`` at grace end are recorded in ``purge_log``.

**Seams** beyond section 6, for the contract suite: ``plant_next_tenant_id`` (the id the next
created tenant gets, so a tombstoned id can be offered), ``deletion_log`` (the deletion steps in
the order they ran), ``lifecycle_rows`` (the lifecycle rows written for a tenant),
``accept_setup_token`` (M17's setup-token check). ``fail_next`` also takes the internal step names
``record_audit``, ``emit_event`` and ``enqueue_tenant_purge``.

Permission checks go through ``FakeIdentity.authorize`` with the contract module's ``ACTIONS``
(section 3, ruled 2026-11-01), which this fake declares on the identity fake it is given.

**Identity refusals** (section 3, *one code for "not yours" and "no such id"*): every operation
that takes an id answers **one** code for all four ways the id can be refused — it names nothing,
it is not an id at all, it is another workspace's, or it is the caller's own where that is refused.
A refusal therefore never tells a caller whether an id exists. ``_child`` takes that one code and
has no second one to fall back to; the operations that look a grant, an export or an installation
up do the same in one condition.

Phase 1 exports stay ``queued``: the archive is stored through M18 from phase 2 (section 8).
"""

import copy
import hashlib
import secrets
from collections.abc import Callable, Iterable, Iterator, Sequence
from contextlib import contextmanager
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import Any, Literal, get_args

from pydantic import SecretStr

from oaf_kernel.audit import AuditEntry
from oaf_kernel.context import Actor, AuditSource, CredentialKind, TenantContext
from oaf_kernel.contracts.m02_tenancy import (
    ACTIONS,
    BuyerApiKey,
    BuyerCreated,
    DelegationToken,
    PublisherAction,
    PublisherDecision,
    SupportAction,
    SupportGrant,
    TenantExport,
    TenantRef,
    TenantState,
    TenantStateName,
    WorkspaceSummary,
)
from oaf_kernel.errors import ApiError
from oaf_kernel.events import Event
from oaf_kernel.fakes.clock import FakeClock
from oaf_kernel.fakes.m01_identity import FakeIdentity
from oaf_kernel.fakes.m03_vault import FakeVault
from oaf_kernel.fakes.m13_observability import FakeObservability
from oaf_kernel.ids import new_id
from oaf_kernel.pagination import Page, PageParams, decode_cursor, encode_cursor

__all__ = [
    "ACTIONS",
    "DELEGATION_LIFETIME",
    "GRACE",
    "INSTALLATION_ACTIONS",
    "MAX_GRANT_DURATION",
    "MODULE_PURGE_SCHEMAS",
    "STATUS",
    "FakeTenancy",
]

# Exact values: design 6.2 (30-day grace); open question 7 (15 minutes, 24 hours).
GRACE = timedelta(days=30)
DELEGATION_LIFETIME = timedelta(minutes=15)
MAX_GRANT_DURATION = timedelta(hours=24)

# The PublisherActions an installation delegation can carry; a support grant carries its own
# SupportActions; ``buyer.*`` actions are the publisher's own credential's, never a delegation's.
INSTALLATION_ACTIONS: frozenset[str] = frozenset(
    {"installation.manage", "installation.settings.publisher_managed", "installation.data.read"}
)
SUPPORT_ACTIONS: frozenset[str] = frozenset(get_args(SupportAction))

# Every module schema with tenant tables, each with its own ``purge_tenant_rows(uuid)``
# (contracts README, after A109; ruling R16). M02's own rows go last, with the tenant row.
MODULE_PURGE_SCHEMAS: tuple[str, ...] = (
    "m01_identity",
    "m03_vault",
    "m04_providers",
    "m05_tools",
    "m06_agents",
    "m08_workflows",
    "m09_orchestrator",
    "m10_runner",
    "m11_triggers",
    "m12_outside_doors",
    "m13_observability",
    "m14_templates",
    "m15_assistant",
    "m18_files",
)

# Section 5, plus the kernel codes M2 raises as-is.
STATUS: dict[str, int] = {
    "tenant.not_found": 404,
    "tenant.suspended": 403,
    "tenant.deleted": 410,
    "tenant.invalid_state": 409,
    "tenant.suspended_by_operator": 409,
    "tenant.confirmation_mismatch": 400,
    "tenant.has_buyers": 409,
    "tenant.grace_expired": 410,
    "tenant.buyer_cannot_have_children": 403,
    "tenant.not_publisher": 403,
    "tenant.not_parent": 403,
    "tenant.id_tombstoned": 409,
    "tenant.no_access": 403,
    "tenant.action_not_allowed": 403,
    "tenant.installation_not_allowed": 403,
    "tenant.grant_not_found": 404,
    "tenant.grant_invalid_state": 409,
    "tenant.grant_not_active": 403,
    "tenant.grant_duration_too_long": 400,
    "tenant.export_not_found": 404,
    "tenant.export_in_progress": 409,
    "auth.unauthenticated": 401,
    "auth.forbidden": 403,
    "auth.credential_kind_not_accepted": 403,
    "request.bad_id": 400,
    "request.validation": 422,
    "request.bad_cursor": 400,
}

_INTERNAL_STEPS = frozenset({"record_audit", "emit_event", "enqueue_tenant_purge"})
# Attributes a rollback leaves alone: the clocks, the other fakes, and pending fail_next entries.
_KEEP_ON_ROLLBACK = frozenset(
    {
        "_clock",
        "_own_clock",
        "_identity",
        "_vault",
        "_observability",
        "_fail_next",
        "_next_tenant_ids",
    }
)

_OWN: frozenset[CredentialKind] = frozenset({"session", "api_key"})
_STATE_READERS: frozenset[CredentialKind] = frozenset(
    {"session", "api_key", "run", "delegation", "job"}
)
_INSTALL_CALLERS: frozenset[CredentialKind] = frozenset({"session", "api_key", "delegation"})

GrantState = Literal["requested", "approved", "rejected", "revoked", "expired"]


def _err(code: str) -> ApiError:
    return ApiError(code, status=STATUS.get(code, 400))


def _sha256(value: str) -> str:
    return hashlib.sha256(value.encode()).hexdigest()


# --- rows -----------------------------------------------------------------------------------


@dataclass
class _Tenant:
    id: str
    name: str
    kind: Literal["standard", "buyer"]
    parent_id: str | None
    is_publisher: bool
    language: str
    created_at: datetime
    state: TenantStateName = "active"
    suspended_at: datetime | None = None
    suspended_by: Literal["operator", "publisher"] | None = None
    deleted_at: datetime | None = None
    deleted_by: Literal["owner", "publisher"] | None = None
    purge_after: datetime | None = None


@dataclass
class _Installation:
    id: str
    buyer_id: str
    publisher_id: str
    active: bool = True


@dataclass
class _Grant:
    id: str
    buyer_id: str
    publisher_id: str
    actions: frozenset[SupportAction]
    reason: str
    requested_by: str
    requested_at: datetime
    duration_hours: int
    state: GrantState = "requested"
    approved_by: str | None = None
    approved_at: datetime | None = None
    expires_at: datetime | None = None
    revoked_by: str | None = None
    revoked_at: datetime | None = None


@dataclass
class _Delegation:
    """``m02_tenancy.delegations`` (metadata only). ``credential`` stands in for M1's
    ``oaf.credential_grants`` link from the credential row to this record; it is a hash, never
    the token, and is kept out of ``repr``."""

    id: str
    buyer_id: str
    publisher_id: str
    installation_id: str | None
    grant_id: str | None
    actions: frozenset[str]
    issued_to: str
    expires_at: datetime
    credential: str = field(repr=False)


@dataclass
class _Export:
    id: str
    tenant_id: str
    requested_by: str
    created_at: datetime
    state: Literal["queued", "running", "done", "failed"] = "queued"


@dataclass(frozen=True)
class _LifecycleRow:
    """One ``oaf.lifecycle_ops`` row, as each fake records it (M1's id, M3's id)."""

    op: Literal["create", "delete", "restore"]
    by: str
    identity_id: str
    vault_id: str | None


class FakeTenancy:
    """M02 in memory. See the module docstring for what is called, stood in for and seamed."""

    def __init__(
        self,
        identity: FakeIdentity,
        vault: FakeVault,
        clock: FakeClock | Callable[[], datetime],
        observability: FakeObservability | None = None,
    ) -> None:
        self._identity = identity
        self._vault = vault
        self._observability = observability
        self._own_clock = clock if isinstance(clock, FakeClock) else None
        self._clock: Callable[[], datetime] = clock.now if isinstance(clock, FakeClock) else clock
        identity.declare_actions(ACTIONS)

        self.tenants: dict[str, _Tenant] = {}
        self.installations: dict[str, _Installation] = {}
        self.grants: dict[str, _Grant] = {}
        self.delegations: dict[str, _Delegation] = {}
        self.exports: dict[str, _Export] = {}
        self.purge_schedule: dict[str, datetime] = {}
        self.tombstones: set[str] = set()
        self.lifecycle_rows: dict[str, list[_LifecycleRow]] = {}
        self.events: list[Event] = []
        self.audit: list[AuditEntry] = []
        self.deletion_log: list[tuple[str, str]] = []
        self.purge_log: list[tuple[str, str]] = []
        self._setup_tokens: set[str] = set()
        self._next_tenant_ids: list[str] = []
        self._fail_next: dict[str, str] = {}

    # --- clock ---------------------------------------------------------------------------------

    def now(self) -> datetime:
        return self._clock()

    def advance(self, delta: timedelta) -> None:
        if self._own_clock is None:
            raise RuntimeError("this fake uses an injected clock function: advance that instead")
        self._own_clock.advance(delta)

    # --- seeding and control (section 6) -------------------------------------------------------

    def seed_tenant(
        self,
        name: str,
        kind: Literal["standard", "buyer"] = "standard",
        parent: TenantRef | str | None = None,
        is_publisher: bool = False,
        state: TenantStateName = "active",
    ) -> TenantRef:
        """A tenant, its link copy in the M1 fake and its key in the M3 fake."""
        parent_id = parent.id if isinstance(parent, TenantRef) else parent
        if (kind == "buyer") != (parent_id is not None):
            raise ValueError("a buyer has a parent and only a buyer has one")
        tenant = self._new_tenant(name, kind, parent_id, is_publisher, "en")
        # The key through the vault's own sign-up definer: a seeded tenant has its key at once.
        row = self._vault.plant_lifecycle_row(op="create", tenant=tenant.id, by="signup")
        self._vault.create_signup_tenant_key(row, self._vault.wrap_tenant_key_for(tenant.id))
        if state == "suspended":
            self.suspend(tenant.id)
        elif state == "deleted":
            self.delete(tenant.id)
        return TenantRef(id=tenant.id)

    def seed_installation(
        self, installation_id: str, buyer: TenantRef | str, publisher: TenantRef | str
    ) -> None:
        buyer_id = buyer.id if isinstance(buyer, TenantRef) else buyer
        publisher_id = publisher.id if isinstance(publisher, TenantRef) else publisher
        self.installations[installation_id] = _Installation(installation_id, buyer_id, publisher_id)
        self._identity.add_installation(buyer_id, publisher_id, installation_id)

    def suspend(
        self, tenant: TenantRef | str, by: Literal["operator", "publisher"] = "operator"
    ) -> None:
        row = self._tenant(tenant.id if isinstance(tenant, TenantRef) else tenant)
        row.state, row.suspended_at, row.suspended_by = "suspended", self.now(), by
        self._sync(row)

    def delete(self, tenant: TenantRef | str) -> None:
        row = self._tenant(tenant.id if isinstance(tenant, TenantRef) else tenant)
        self._mark_deleted(row, "owner")

    def fail_next(self, operation: str, code: str) -> None:
        """The next call of ``operation`` (a method name, or one of the internal steps
        ``record_audit``, ``emit_event``, ``enqueue_tenant_purge``) raises ``code``."""
        if code not in STATUS:
            raise ValueError(f"not an M02 or kernel code: {code!r}")
        self._fail_next[operation] = code

    def plant_next_tenant_id(self, tenant_id: str) -> None:
        self._next_tenant_ids.append(tenant_id)

    def accept_setup_token(self, token_hash: str) -> None:
        """M17's setup token, as ``oaf.check_setup_token`` would accept it."""
        self._setup_tokens.add(token_hash)

    async def run_grace_end(self) -> list[str]:
        """Installation maintenance: purge every tenant whose grace has ended; their ids."""
        purged: list[str] = []
        for tenant_id, purge_after in sorted(self.purge_schedule.items()):
            if purge_after > self.now():
                continue
            with self._transaction():
                for schema in MODULE_PURGE_SCHEMAS:  # each module's purge_tenant_rows(uuid)
                    self.purge_log.append((tenant_id, schema))
                self.purge_log.append((tenant_id, "oaf"))  # oaf.purge_tenant_authority_rows
                for inst in [
                    i
                    for i in self.installations.values()
                    if tenant_id in (i.buyer_id, i.publisher_id)
                ]:
                    del self.installations[inst.id]
                for grant in [
                    g for g in self.grants.values() if tenant_id in (g.buyer_id, g.publisher_id)
                ]:
                    del self.grants[grant.id]
                self.lifecycle_rows.pop(tenant_id, None)
                del self.tenants[tenant_id]  # oaf.complete_grace_end_purge
                del self.purge_schedule[tenant_id]
                self.purge_log.append((tenant_id, "m02_tenancy"))
                self._emit(None, "tenancy.tenant.purged", None, {"tenant_id": tenant_id})
            purged.append(tenant_id)
        return purged

    # --- Tenants -----------------------------------------------------------------------------

    async def get_tenant_state(self, ctx: TenantContext) -> TenantState:
        self._enter("get_tenant_state")
        self._kinds(ctx, _STATE_READERS)
        if ctx.credential in _OWN:  # a run or delegation credential reads by its kind (section 3)
            await self._identity.authorize(ctx, "tenancy.read")
        return self._view(self._tenant(ctx.tenant_id))

    async def create_personal_tenant(
        self, name: str, language: str, owner_user_id: str, setup_token_hash: str | None = None
    ) -> TenantRef:
        self._enter("create_personal_tenant")
        if setup_token_hash is not None and setup_token_hash not in self._setup_tokens:
            raise _err("auth.forbidden")
        by = "signup" if setup_token_hash is None else "setup"
        with self._transaction():
            tenant = self._new_tenant(name, "standard", None, False, language)
            row = self._lifecycle(None, tenant.id, "create", by, owner_user_id=owner_user_id)
            # oaf.create_owner_membership(lifecycle_id): tenant and user from the row (R36)
            self._identity.create_owner_membership(row.identity_id)
            self._emit(None, "tenancy.tenant.created", tenant.id, self._created_payload(tenant))
            assert row.vault_id is not None
            if by == "signup":  # oaf-auth: the key after commit, from the durable job (T13)
                self._vault.enqueue_signup_key_job(row.vault_id)
            else:  # oaf-api: in this transaction
                await self._vault.create_tenant_key_for(None, row.vault_id)
        return TenantRef(id=tenant.id)

    async def create_buyer_tenant(
        self, ctx: TenantContext, name: str, language: str
    ) -> BuyerCreated:
        self._enter("create_buyer_tenant")
        self._kinds(ctx, _OWN)
        caller = self._writable(ctx)
        if caller.kind == "buyer":
            raise _err("tenant.buyer_cannot_have_children")
        if not caller.is_publisher:
            raise _err("tenant.not_publisher")
        await self._identity.authorize(ctx, "tenancy.manage")
        with self._transaction():
            buyer = self._new_tenant(name, "buyer", caller.id, False, language)
            row = self._lifecycle(ctx, buyer.id, "create", "publisher")
            assert row.vault_id is not None
            await self._vault.create_tenant_key_for(ctx, row.vault_id)
            key = await self._identity.mint_buyer_api_key(ctx, row.identity_id)
            self._emit(ctx, "tenancy.tenant.created", buyer.id, self._created_payload(buyer))
            self._record(ctx, caller.id, "tenancy.buyer.created", "tenant", buyer.id)
        return BuyerCreated(
            tenant=self._view(buyer),
            api_key=BuyerApiKey(
                api_key_id=key.api_key_id, value=key.value, role=key.role, expires_at=key.expires_at
            ),
        )

    async def list_buyer_tenants(self, ctx: TenantContext, params: PageParams) -> Page[TenantState]:
        self._enter("list_buyer_tenants")
        self._kinds(ctx, _OWN)
        await self._identity.authorize(ctx, "tenancy.read")
        rows = [t for t in self.tenants.values() if t.parent_id == ctx.tenant_id]
        page, cursor = self._page(ctx, params, rows)
        return Page[TenantState](items=[self._view(t) for t in page], next_cursor=cursor)

    async def get_buyer_tenant(self, ctx: TenantContext, buyer_id: str) -> TenantState:
        """``getBuyerTenant`` (section 3; a route, not a section 2 method): one of the caller's own
        children, read through ``get_buyer_tenant(uuid)`` (``parent_id`` = the caller's tenant).

        ``tenant.not_found`` covers an unknown id, a malformed one, another publisher's buyer and
        the caller's own tenant alike (section 3, *Identity refusals*)."""
        self._enter("get_buyer_tenant")
        self._kinds(ctx, _OWN)
        await self._identity.authorize(ctx, "tenancy.read")
        target = self.tenants.get(buyer_id)
        if target is None or target.id == ctx.tenant_id or target.parent_id != ctx.tenant_id:
            raise _err("tenant.not_found")
        return self._view(target)

    async def suspend_buyer(
        self, ctx: TenantContext, buyer_id: str, reason: str | None
    ) -> TenantState:
        self._enter("suspend_buyer")
        buyer = await self._child(ctx, buyer_id, code="tenant.not_parent")
        if buyer.state != "active":
            raise _err("tenant.invalid_state")
        with self._transaction():
            buyer.state, buyer.suspended_at, buyer.suspended_by = (
                "suspended",
                self.now(),
                "publisher",
            )
            self._sync(buyer)
            payload = {"tenant_id": buyer.id, "by": "publisher", "reason": reason}
            self._emit(ctx, "tenancy.tenant.suspended", buyer.id, payload)
            self._record(ctx, ctx.tenant_id, "tenancy.buyer.suspended", "tenant", buyer.id)
        return self._view(buyer)

    async def reactivate_buyer(self, ctx: TenantContext, buyer_id: str) -> TenantState:
        self._enter("reactivate_buyer")
        buyer = await self._child(ctx, buyer_id, code="tenant.not_parent")
        if buyer.state != "suspended":
            raise _err("tenant.invalid_state")
        if buyer.suspended_by != "publisher":
            raise _err("tenant.suspended_by_operator")
        with self._transaction():
            self._reactivate(buyer)
            self._emit(
                ctx,
                "tenancy.tenant.reactivated",
                buyer.id,
                {"tenant_id": buyer.id, "by": "publisher"},
            )
            self._record(ctx, ctx.tenant_id, "tenancy.buyer.reactivated", "tenant", buyer.id)
        return self._view(buyer)

    async def suspend_as_operator(
        self, ctx: TenantContext, workspace_id: str, reason: str | None
    ) -> TenantState:
        self._enter("suspend_as_operator")
        ws = await self._operator_target(ctx, workspace_id)
        if ws.state != "active":
            raise _err("tenant.invalid_state")
        with self._transaction():
            ws.state, ws.suspended_at, ws.suspended_by = "suspended", self.now(), "operator"
            self._sync(ws)
            payload = {"tenant_id": ws.id, "by": "operator", "reason": reason}
            self._emit(ctx, "tenancy.tenant.suspended", ws.id, payload)
            self._record(ctx, None, "tenancy.tenant.suspended", "tenant", ws.id)
        return self._view(ws)

    async def reactivate_as_operator(self, ctx: TenantContext, workspace_id: str) -> TenantState:
        self._enter("reactivate_as_operator")
        ws = await self._operator_target(ctx, workspace_id)
        if ws.state != "suspended":
            raise _err("tenant.invalid_state")
        with self._transaction():
            self._reactivate(ws)
            self._emit(
                ctx, "tenancy.tenant.reactivated", ws.id, {"tenant_id": ws.id, "by": "operator"}
            )
            self._record(ctx, None, "tenancy.tenant.reactivated", "tenant", ws.id)
        return self._view(ws)

    async def set_publisher_status_as_operator(
        self, ctx: TenantContext, workspace_id: str, is_publisher: bool
    ) -> TenantState:
        self._enter("set_publisher_status_as_operator")
        ws = await self._operator_target(ctx, workspace_id)
        if ws.state == "deleted" or (is_publisher and ws.kind == "buyer"):  # one level only
            raise _err("tenant.invalid_state")
        with self._transaction():
            ws.is_publisher = is_publisher
            self._sync(ws)
            payload = {"tenant_id": ws.id, "is_publisher": is_publisher}
            self._emit(ctx, "tenancy.tenant.publisher_status_changed", None, payload)
            self._record(ctx, None, "tenancy.tenant.publisher_status_changed", "tenant", ws.id)
        return self._view(ws)

    async def list_workspaces_for_operator(
        self, ctx: TenantContext, params: PageParams, state: TenantStateName | None = None
    ) -> Page[WorkspaceSummary]:
        self._enter("list_workspaces_for_operator")
        self._kinds(ctx, frozenset({"session"}))
        await self._identity.require_operator(ctx)
        rows = [t for t in self.tenants.values() if state is None or t.state == state]
        page, cursor = self._page(ctx, params, rows)
        items = [
            WorkspaceSummary(
                id=t.id, name=t.name, kind=t.kind, state=t.state, created_at=t.created_at
            )
            for t in page
        ]
        return Page[WorkspaceSummary](items=items, next_cursor=cursor)

    async def delete_current_tenant(self, ctx: TenantContext, confirm_name: str) -> TenantState:
        self._enter("delete_current_tenant")
        self._kinds(ctx, frozenset({"session"}))
        tenant = self._writable(ctx)
        await self._identity.authorize(ctx, "tenancy.delete")
        if confirm_name != tenant.name:
            raise _err("tenant.confirmation_mismatch")
        # the maintainer, 2026-11-04 (OpenAgenticFramework#194): a publisher deletes its live
        # buyers first.
        if any(t.parent_id == tenant.id and t.state != "deleted" for t in self.tenants.values()):
            raise _err("tenant.has_buyers")
        with self._transaction():
            # 1. state, deleted_at, purge_after, purge_schedule, tenant_links
            self._mark_deleted(tenant, "owner")
            self._lifecycle(ctx, tenant.id, "delete", "self")
            self._step(tenant.id, "state")
            # 2. the event, in this transaction
            self._emit(ctx, "tenancy.tenant.deleted", tenant.id, self._deleted_payload(tenant))
            self._step(tenant.id, "event")
            # 3. M13.record_audit
            self._record(ctx, tenant.id, "tenancy.tenant.deleted", "tenant", tenant.id)
            self._step(tenant.id, "audit")
            # 4. M03.destroy_tenant_keys (ctx-based: the tenant acting on itself)
            await self._vault.destroy_tenant_keys(ctx)
            self._step(tenant.id, "destroy_tenant_keys")
            # 5. oaf.enqueue_tenant_purge
            self._tombstone(tenant.id)
            self._step(tenant.id, "enqueue_tenant_purge")
            # 6. M01.revoke_tenant_credentials, last
            await self._identity.revoke_tenant_credentials(ctx)
            self._step(tenant.id, "revoke_tenant_credentials")
        return self._view(tenant)

    async def delete_buyer_tenant(self, ctx: TenantContext, buyer_id: str) -> TenantState:
        self._enter("delete_buyer_tenant")
        buyer = await self._child(ctx, buyer_id, code="tenant.not_found", action="tenancy.delete")
        if buyer.state == "deleted":
            raise _err("tenant.invalid_state")
        with self._transaction():
            # 3. the audit entry in the publisher's log, before the definer runs
            self._record(ctx, ctx.tenant_id, "tenancy.buyer.deleted", "tenant", buyer.id)
            self._step(buyer.id, "audit")
            # m02_tenancy.delete_buyer_tenant: every step on the child read from the link row
            self._mark_deleted(buyer, "publisher")
            row = self._lifecycle(ctx, buyer.id, "delete", "publisher")
            self._step(buyer.id, "state")
            self._emit(ctx, "tenancy.tenant.deleted", buyer.id, self._deleted_payload(buyer))
            self._step(buyer.id, "event")
            assert row.vault_id is not None
            await self._vault.destroy_tenant_keys_for(ctx, row.vault_id)
            self._step(buyer.id, "destroy_tenant_keys")
            self._tombstone(buyer.id)  # oaf.enqueue_tenant_purge_for(lifecycle_id)
            self._step(buyer.id, "enqueue_tenant_purge")
            await self._identity.revoke_tenant_credentials_for(ctx, row.identity_id)
            self._step(buyer.id, "revoke_tenant_credentials")
        return self._view(buyer)

    async def restore_current_tenant(self, ctx: TenantContext) -> TenantState:
        self._enter("restore_current_tenant")
        self._kinds(ctx, frozenset({"session"}))
        await self._require_owner(ctx)
        tenant = self._tenant(ctx.tenant_id)
        if tenant.state != "deleted":
            raise _err("tenant.invalid_state")
        if tenant.purge_after is None or self.now() >= tenant.purge_after:
            raise _err("tenant.grace_expired")
        deleted_by = tenant.deleted_by
        with self._transaction():
            tenant.state, tenant.deleted_at, tenant.deleted_by, tenant.purge_after = (
                "active",
                None,
                None,
                None,
            )
            tenant.suspended_at = tenant.suspended_by = None
            self.purge_schedule.pop(tenant.id, None)
            self._sync(tenant)
            self._lifecycle(ctx, tenant.id, "restore", "self")
            pending = self._vault.pending_signup_rows(tenant.id)
            if pending:  # T16: the sign-up key was never created; a fresh job, not a key
                for row_id in pending:
                    self._vault.enqueue_signup_key_job(row_id)
            else:
                await self._vault.create_tenant_key(ctx)
            self._emit(ctx, "tenancy.tenant.restored", tenant.id, {"tenant_id": tenant.id})
            self._record(ctx, tenant.id, "tenancy.tenant.restored", "tenant", tenant.id)
            if deleted_by == "publisher" and tenant.parent_id is not None:  # R39
                payload = {"buyer_id": tenant.id, "restored_at": self.now().isoformat()}
                self._emit(ctx, "tenancy.buyer.restored", tenant.parent_id, payload)
        return self._view(tenant)

    # --- PublisherAccess -----------------------------------------------------------------------

    async def may_publisher(
        self, ctx: TenantContext, action: PublisherAction, item_installation_id: str | None = None
    ) -> PublisherDecision:
        self._enter("may_publisher")
        self._kinds(ctx, frozenset({"session", "api_key", "delegation"}))
        decision = PublisherDecision(allowed=False, basis="none")
        if ctx.credential == "delegation":
            dlg = await self._live_delegation(ctx)
            if dlg is not None and action in dlg.actions:
                if dlg.installation_id is not None:
                    inst = self.installations.get(dlg.installation_id)
                    if (
                        inst is not None
                        and inst.active
                        and action in INSTALLATION_ACTIONS
                        and item_installation_id == inst.id
                    ):
                        decision = PublisherDecision(allowed=True, basis="installation")
                elif dlg.grant_id is not None:
                    grant = self._active_grant(dlg.grant_id)
                    if grant is not None and action in grant.actions:
                        decision = PublisherDecision(
                            allowed=True, basis="support_grant", grant_id=grant.id
                        )
        elif action.startswith("buyer."):
            caller = self.tenants.get(ctx.tenant_id)
            if caller is not None and caller.is_publisher and caller.kind != "buyer":
                decision = PublisherDecision(allowed=True, basis="parent_link")
        if not decision.allowed:
            after: dict[str, object] = {"action": action, "installation_id": item_installation_id}
            self._record(
                ctx,
                ctx.tenant_id,
                "tenancy.publisher_access.refused",
                "publisher_action",
                action,
                after,
            )
        return decision

    async def delegation_actions(self, ctx: TenantContext) -> frozenset[str]:
        self._enter("delegation_actions")
        self._kinds(ctx, frozenset({"delegation"}))
        dlg = await self._live_delegation(ctx)
        return dlg.actions if dlg is not None else frozenset()

    async def issue_delegation_token(
        self,
        ctx: TenantContext,
        *,
        installation_id: str | None = None,
        support_grant_id: str | None = None,
        actions: Sequence[str],
    ) -> DelegationToken:
        self._enter("issue_delegation_token")
        self._kinds(ctx, _OWN)
        if (installation_id is None) == (support_grant_id is None) or not actions:
            raise _err("request.validation")
        self._writable(ctx)
        await self._identity.authorize(ctx, "tenancy.manage")
        wanted = frozenset(actions)
        expires_at = self.now() + DELEGATION_LIFETIME
        if installation_id is not None:
            inst = self.installations.get(installation_id)
            if inst is None or not inst.active or inst.publisher_id != ctx.tenant_id:
                raise _err("tenant.no_access")
            buyer_id, allowed = inst.buyer_id, INSTALLATION_ACTIONS
        else:
            grant = self.grants.get(support_grant_id or "")
            if grant is None or grant.publisher_id != ctx.tenant_id:
                raise _err("tenant.no_access")
            self._expire(grant)
            if grant.state != "approved" or grant.expires_at is None:
                raise _err("tenant.grant_not_active")
            buyer_id, allowed = grant.buyer_id, frozenset(grant.actions)
            expires_at = min(expires_at, grant.expires_at)  # never outlives the grant
        if not wanted <= allowed:
            raise _err("tenant.action_not_allowed")
        if buyer_id == ctx.tenant_id:
            raise _err("tenant.no_access")
        with self._transaction():
            token = SecretStr(secrets.token_urlsafe(32))
            credential = _sha256(token.get_secret_value())
            await self._identity.mint_delegation_credential(
                ctx, credential, installation_id, support_grant_id, expires_at
            )
            dlg = _Delegation(
                id=new_id("dlg"),
                buyer_id=buyer_id,
                publisher_id=ctx.tenant_id,
                installation_id=installation_id,
                grant_id=support_grant_id,
                actions=wanted,
                issued_to=ctx.actor.id,
                expires_at=expires_at,
                credential=credential,
            )
            self.delegations[dlg.id] = dlg
            self._identity.set_credential_actions(credential, wanted)
        return DelegationToken(
            token=token,
            delegation_id=dlg.id,
            buyer_id=buyer_id,
            actions=wanted,
            expires_at=expires_at,
        )

    async def issue_install_delegation(
        self, ctx: TenantContext, buyer_id: str
    ) -> tuple[DelegationToken, str]:
        self._enter("issue_install_delegation")
        buyer = await self._child(ctx, buyer_id, code="tenant.not_parent", action=None)
        if buyer.state != "active":
            raise _err("tenant.invalid_state")
        expires_at = self.now() + DELEGATION_LIFETIME
        actions = frozenset({"installation.manage"})
        with self._transaction():
            token = SecretStr(secrets.token_urlsafe(32))
            credential = _sha256(token.get_secret_value())
            installation_id = await self._identity.mint_install_delegation(
                ctx, credential, buyer.id, expires_at
            )
            self.installations[installation_id] = _Installation(
                installation_id, buyer.id, ctx.tenant_id
            )
            dlg = _Delegation(
                id=new_id("dlg"),
                buyer_id=buyer.id,
                publisher_id=ctx.tenant_id,
                installation_id=installation_id,
                grant_id=None,
                actions=actions,
                issued_to=ctx.actor.id,
                expires_at=expires_at,
                credential=credential,
            )
            self.delegations[dlg.id] = dlg
            self._identity.set_credential_actions(credential, actions)
        out = DelegationToken(
            token=token,
            delegation_id=dlg.id,
            buyer_id=buyer.id,
            actions=actions,
            expires_at=expires_at,
        )
        return out, installation_id

    async def record_installation_access(
        self, ctx: TenantContext, installation_id: str, publisher: TenantRef
    ) -> None:
        self._enter("record_installation_access")
        self._kinds(ctx, _INSTALL_CALLERS)
        buyer = self._writable(ctx)
        # OQ 3 (ruled yes): only the buyer's parent publisher, and never the acting tenant itself
        if publisher.id == buyer.id or buyer.parent_id != publisher.id:
            raise _err("tenant.installation_not_allowed")
        existing = self.installations.get(installation_id)
        if existing is not None and (existing.buyer_id, existing.publisher_id) != (
            buyer.id,
            publisher.id,
        ):
            raise _err("tenant.installation_not_allowed")
        with self._transaction():
            self.installations[installation_id] = _Installation(
                installation_id, buyer.id, publisher.id
            )
            self._identity.add_installation(buyer.id, publisher.id, installation_id)
            payload = {"installation_id": installation_id, "publisher_tenant_id": publisher.id}
            self._emit(ctx, "tenancy.installation_access.granted", buyer.id, payload)
            self._record(
                ctx,
                buyer.id,
                "tenancy.installation_access.granted",
                "installation",
                installation_id,
            )

    async def end_installation_access(self, ctx: TenantContext, installation_id: str) -> None:
        self._enter("end_installation_access")
        self._kinds(ctx, _INSTALL_CALLERS)
        self._writable(ctx)
        inst = self.installations.get(installation_id)
        if inst is None or inst.buyer_id != ctx.tenant_id:
            raise _err("tenant.installation_not_allowed")
        with self._transaction():
            inst.active = False
            await self._identity.revoke_delegations(ctx, installation_id=installation_id)
            payload = {"installation_id": inst.id, "publisher_tenant_id": inst.publisher_id}
            self._emit(ctx, "tenancy.installation_access.ended", inst.buyer_id, payload)
            self._record(
                ctx, inst.buyer_id, "tenancy.installation_access.ended", "installation", inst.id
            )

    # --- SupportGrants -------------------------------------------------------------------------

    async def request(
        self,
        ctx: TenantContext,
        buyer_id: str,
        actions: Sequence[SupportAction],
        duration: timedelta,
        reason: str,
    ) -> SupportGrant:
        self._enter("request")
        buyer = await self._child(ctx, buyer_id, code="tenant.not_parent")
        if duration > MAX_GRANT_DURATION:
            raise _err("tenant.grant_duration_too_long")
        hours, rest = divmod(duration, timedelta(hours=1))
        wanted = frozenset(actions)
        if hours < 1 or rest or not wanted or not wanted <= SUPPORT_ACTIONS or not reason.strip():
            raise _err("request.validation")
        with self._transaction():
            grant = _Grant(
                id=new_id("sgr"),
                buyer_id=buyer.id,
                publisher_id=ctx.tenant_id,
                actions=wanted,
                reason=reason,
                requested_by=ctx.actor.id,
                requested_at=self.now(),
                duration_hours=hours,
            )
            self.grants[grant.id] = grant
            self._link_grant(grant)
            payload = {
                "grant_id": grant.id,
                "publisher_tenant_id": ctx.tenant_id,
                "actions": sorted(wanted),
                "duration_hours": hours,
            }
            self._emit(ctx, "tenancy.support_grant.requested", buyer.id, payload)
            self._record(
                ctx, ctx.tenant_id, "tenancy.support_grant.requested", "support_grant", grant.id
            )
        await self._email_grant_request(grant)
        return self._grant_view(grant, for_publisher=True)

    async def _email_grant_request(self, grant: _Grant) -> None:
        """The notification job for ``tenancy.support_grant.requested``: the buyer's owners and
        admins, read under a ``job`` credential in the buyer, each mailed in their language."""
        if self._observability is None:
            return
        _, job = self._identity.issue("job", grant.buyer_id, new_id("job"), timedelta(minutes=5))
        assert job is not None
        for member in await self._identity.list_members_with_role(job, ["owner", "admin"]):
            await self._observability.send_email(
                job,
                "support_grant_requested",
                member.email,
                member.language,
                {"link": f"/support-grants/{grant.id}"},
            )

    async def decide(self, ctx: TenantContext, grant_id: str, approve: bool) -> SupportGrant:
        self._enter("decide")
        self._kinds(ctx, frozenset({"session"}))  # never delegation: a publisher cannot approve
        grant = self.grants.get(grant_id)
        if grant is None or grant.buyer_id != ctx.tenant_id:
            raise _err("tenant.grant_not_found")
        self._writable(ctx)
        await self._identity.authorize(ctx, "tenancy.manage")
        self._expire(grant)
        if grant.state != "requested":
            raise _err("tenant.grant_invalid_state")
        with self._transaction():
            now = self.now()
            if approve:
                grant.state, grant.approved_by, grant.approved_at = "approved", ctx.actor.id, now
                grant.expires_at = now + timedelta(hours=grant.duration_hours)
                payload: dict[str, Any] = {
                    "grant_id": grant.id,
                    "expires_at": grant.expires_at.isoformat(),
                }
                self._emit(ctx, "tenancy.support_grant.approved", grant.buyer_id, payload)
            else:
                grant.state = "rejected"
                self._emit(
                    ctx, "tenancy.support_grant.rejected", grant.buyer_id, {"grant_id": grant.id}
                )
            self._link_grant(grant)
            self._record(
                ctx,
                grant.buyer_id,
                f"tenancy.support_grant.{grant.state}",
                "support_grant",
                grant.id,
            )
        return self._grant_view(grant, for_publisher=False)

    async def revoke(self, ctx: TenantContext, grant_id: str) -> SupportGrant:
        self._enter("revoke")
        self._kinds(ctx, _OWN)
        grant = self.grants.get(grant_id)
        if grant is None or ctx.tenant_id not in (grant.buyer_id, grant.publisher_id):
            raise _err("tenant.grant_not_found")
        self._writable(ctx)
        await self._identity.authorize(ctx, "tenancy.manage")
        self._expire(grant)
        if grant.state not in ("requested", "approved"):
            raise _err("tenant.grant_invalid_state")
        by = "buyer" if ctx.tenant_id == grant.buyer_id else "publisher"
        with self._transaction():
            grant.state, grant.revoked_by, grant.revoked_at = "revoked", ctx.actor.id, self.now()
            self._link_grant(grant)
            await self._identity.revoke_delegations(ctx, support_grant_id=grant.id)
            payload = {"grant_id": grant.id, "by": by}
            self._emit(ctx, "tenancy.support_grant.revoked", grant.buyer_id, payload)
            self._record(
                ctx, ctx.tenant_id, "tenancy.support_grant.revoked", "support_grant", grant.id
            )
        return self._grant_view(grant, for_publisher=by == "publisher")

    async def list_for_buyer(self, ctx: TenantContext, params: PageParams) -> Page[SupportGrant]:
        self._enter("list_for_buyer")
        self._kinds(ctx, _OWN)
        await self._identity.authorize(ctx, "tenancy.support_grants.read")  # admin+ (section 3)
        rows = [g for g in self.grants.values() if g.buyer_id == ctx.tenant_id]
        for grant in rows:
            self._expire(grant)
        page, cursor = self._page(ctx, params, rows)
        return Page[SupportGrant](
            items=[self._grant_view(g, for_publisher=False) for g in page], next_cursor=cursor
        )

    async def list_for_publisher(
        self, ctx: TenantContext, params: PageParams
    ) -> Page[SupportGrant]:
        self._enter("list_for_publisher")
        self._kinds(ctx, _OWN)
        await self._identity.authorize(ctx, "tenancy.read")
        rows = [g for g in self.grants.values() if g.publisher_id == ctx.tenant_id]
        for grant in rows:
            self._expire(grant)
        page, cursor = self._page(ctx, params, rows)
        return Page[SupportGrant](
            items=[self._grant_view(g, for_publisher=True) for g in page], next_cursor=cursor
        )

    # --- TenantExports -------------------------------------------------------------------------

    async def start_export(self, ctx: TenantContext) -> TenantExport:
        self._enter("start_export")
        self._kinds(ctx, frozenset({"session"}))
        tenant = self._tenant(ctx.tenant_id)
        if tenant.state == "deleted":
            raise _err("tenant.deleted")
        await self._identity.authorize(ctx, "tenancy.export")  # allowed while suspended (6.2)
        if any(
            e.tenant_id == tenant.id and e.state in ("queued", "running")
            for e in self.exports.values()
        ):
            raise _err("tenant.export_in_progress")
        export = _Export(new_id("exp"), tenant.id, ctx.actor.id, self.now())
        self.exports[export.id] = export
        return self._export_view(export)

    async def get_export(self, ctx: TenantContext, export_id: str) -> TenantExport:
        self._enter("get_export")
        self._kinds(ctx, frozenset({"session"}))
        await self._identity.authorize(ctx, "tenancy.export")
        export = self.exports.get(export_id)
        if export is None or export.tenant_id != ctx.tenant_id:
            raise _err("tenant.export_not_found")
        return self._export_view(export)

    # --- internals -----------------------------------------------------------------------------

    def _enter(self, operation: str) -> None:
        code = self._fail_next.pop(operation, None)
        if code is not None:
            raise _err(code)

    @staticmethod
    def _kinds(ctx: TenantContext, kinds: Iterable[CredentialKind]) -> None:
        if ctx.credential not in kinds:
            raise _err("auth.credential_kind_not_accepted")

    @contextmanager
    def _transaction(self) -> Iterator[None]:
        saved = [(obj, self._snapshot(obj)) for obj in (self, self._identity, self._vault)]
        try:
            yield
        except BaseException:
            for obj, state in saved:
                obj.__dict__.update(state)
            raise
        finally:
            self._identity.end_transaction()

    @staticmethod
    def _snapshot(obj: object) -> dict[str, Any]:
        return copy.deepcopy({k: v for k, v in vars(obj).items() if k not in _KEEP_ON_ROLLBACK})

    def _tenant(self, tenant_id: str) -> _Tenant:
        row = self.tenants.get(tenant_id)
        if row is None:
            raise _err("tenant.not_found")
        return row

    def _writable(self, ctx: TenantContext) -> _Tenant:
        """The caller's own tenant, refused unless it is active (section 3: every state-changing
        call in a suspended tenant is refused)."""
        row = self._tenant(ctx.tenant_id)
        if row.state == "suspended":
            raise _err("tenant.suspended")
        if row.state == "deleted":
            raise _err("tenant.deleted")
        return row

    async def _child(
        self,
        ctx: TenantContext,
        buyer_id: str,
        *,
        code: str,
        action: str | None = "tenancy.manage",
    ) -> _Tenant:
        """A publisher operation on one of its buyers: the target from the link row, never the
        caller's own tenant (ruling R21).

        ``code`` is the operation's **one** identity-refusal code (contract section 3, *Identity
        refusals*): an id that names nothing, a malformed id, another publisher's buyer and the
        caller's own id all answer it, so a refusal never says whether the id exists. There is no
        second code and no default: the shape this replaced took ``unknown="tenant.not_found"``
        unless a caller said otherwise, which made the oracle the thing a new operation inherited
        by writing nothing.
        """
        self._kinds(ctx, _OWN)
        self._writable(ctx)
        if action is not None:
            await self._identity.authorize(ctx, action)
        target = self.tenants.get(buyer_id)
        if target is None or target.id == ctx.tenant_id or target.parent_id != ctx.tenant_id:
            raise _err(code)
        return target

    async def _operator_target(self, ctx: TenantContext, workspace_id: str) -> _Tenant:
        self._kinds(ctx, frozenset({"session"}))
        await self._identity.require_operator(ctx)
        target = self._tenant(workspace_id)
        if target.id == ctx.tenant_id:
            raise _err("tenant.invalid_state")
        return target

    async def _require_owner(self, ctx: TenantContext) -> None:
        owners = await self._identity.list_members_with_role(ctx, ["owner"])
        if ctx.actor.kind != "user" or ctx.actor.id not in {m.user_id for m in owners}:
            raise _err("auth.forbidden")

    async def _live_delegation(self, ctx: TenantContext) -> _Delegation | None:
        if not await self._identity.is_credential_live(ctx):
            return None
        credential = ctx.credential_hash.get_secret_value()
        for dlg in self.delegations.values():
            if dlg.credential == credential and dlg.buyer_id == ctx.tenant_id:
                return dlg
        return None

    def _active_grant(self, grant_id: str) -> _Grant | None:
        grant = self.grants.get(grant_id)
        if grant is None:
            return None
        self._expire(grant)
        return grant if grant.state == "approved" else None

    def _expire(self, grant: _Grant) -> None:
        if (
            grant.state == "approved"
            and grant.expires_at is not None
            and self.now() >= grant.expires_at
        ):
            grant.state = "expired"
            self._link_grant(grant)
            self._emit(
                None, "tenancy.support_grant.expired", grant.buyer_id, {"grant_id": grant.id}
            )

    def _link_grant(self, grant: _Grant) -> None:
        """``oaf.support_grant_links``, kept in step with the grant row."""
        self._identity.add_support_grant(
            grant.buyer_id,
            grant.publisher_id,
            grant.expires_at or grant.requested_at,
            grant.state,
            grant_id=grant.id,
        )

    def _new_tenant(
        self,
        name: str,
        kind: Literal["standard", "buyer"],
        parent_id: str | None,
        is_publisher: bool,
        language: str,
    ) -> _Tenant:
        tenant_id = self._next_tenant_ids.pop(0) if self._next_tenant_ids else new_id("ten")
        if tenant_id in self.tenants:
            raise ValueError(f"tenant id in use: {tenant_id}")
        if tenant_id in self.tombstones:  # M18.is_tenant_id_tombstoned (ADR 0006 A6)
            raise _err("tenant.id_tombstoned")
        row = _Tenant(tenant_id, name, kind, parent_id, is_publisher, language, self.now())
        self.tenants[tenant_id] = row
        self._sync(row)
        return row

    def _sync(self, row: _Tenant) -> None:
        """The M1 and M3 fakes' copy of the link row (``oaf.tenant_links``)."""
        self._identity.set_tenant(
            row.id,
            state=row.state,
            is_publisher=row.is_publisher,
            parent_id=row.parent_id,
            purge_after=row.purge_after,
        )
        self._vault.set_tenant_state(row.id, "deleted" if row.state == "deleted" else "live")

    def _reactivate(self, row: _Tenant) -> None:
        row.state, row.suspended_at, row.suspended_by = "active", None, None
        self._sync(row)

    def _mark_deleted(self, row: _Tenant, by: Literal["owner", "publisher"]) -> None:
        now = self.now()
        row.state, row.deleted_at, row.deleted_by, row.purge_after = "deleted", now, by, now + GRACE
        self.purge_schedule[row.id] = row.purge_after
        self._sync(row)

    def _tombstone(self, tenant_id: str) -> None:
        self._enter("enqueue_tenant_purge")
        self.tombstones.add(tenant_id)

    def _step(self, tenant_id: str, step: str) -> None:
        self.deletion_log.append((tenant_id, step))

    def _lifecycle(
        self,
        ctx: TenantContext | None,
        target: str,
        op: Literal["create", "delete", "restore"],
        by: str,
        *,
        owner_user_id: str | None = None,
    ) -> _LifecycleRow:
        identity_id = self._identity.record_lifecycle(
            ctx, target, op, by, owner_user_id=owner_user_id
        )
        vault_id = (
            self._vault.plant_lifecycle_row(op=op, tenant=target, by=by)
            if op != "restore"
            else None
        )
        row = _LifecycleRow(op, by, identity_id, vault_id)
        self.lifecycle_rows.setdefault(target, []).append(row)
        return row

    def _view(self, row: _Tenant) -> TenantState:
        return TenantState(
            id=row.id,
            name=row.name,
            state=row.state,
            kind=row.kind,
            is_publisher=row.is_publisher,
            has_parent=row.parent_id is not None,
            purge_after=row.purge_after,
        )

    def _grant_view(self, grant: _Grant, *, for_publisher: bool) -> SupportGrant:
        publisher = self.tenants.get(grant.publisher_id)
        return SupportGrant(
            id=grant.id,
            publisher_name=publisher.name if publisher is not None else "",
            buyer_id=grant.buyer_id if for_publisher else None,
            actions=grant.actions,
            reason=grant.reason,
            state=grant.state,
            requested_at=grant.requested_at,
            duration_hours=grant.duration_hours,
            expires_at=grant.expires_at,
        )

    @staticmethod
    def _export_view(export: _Export) -> TenantExport:
        return TenantExport(id=export.id, state=export.state, download_url=None, error_key=None)

    @staticmethod
    def _created_payload(row: _Tenant) -> dict[str, Any]:
        return {
            "tenant_id": row.id,
            "kind": row.kind,
            "parent_id": row.parent_id,
            "language": row.language,
        }

    @staticmethod
    def _deleted_payload(row: _Tenant) -> dict[str, Any]:
        assert row.deleted_at is not None and row.purge_after is not None
        return {
            "tenant_id": row.id,
            "deleted_at": row.deleted_at.isoformat(),
            "purge_after": row.purge_after.isoformat(),
            "by": row.deleted_by,
        }

    def _page[R: (_Tenant, _Grant)](
        self, ctx: TenantContext, params: PageParams, rows: list[R]
    ) -> tuple[list[R], str | None]:
        after = decode_cursor(params.cursor, ctx)["after"] if params.cursor else ""
        ordered = sorted((r for r in rows if r.id > after), key=lambda r: r.id)
        page = ordered[: params.limit]
        more = len(ordered) > params.limit
        return page, encode_cursor({"after": page[-1].id}, ctx) if more else None

    def _emit(
        self, ctx: TenantContext | None, type_: str, tenant_id: str | None, payload: dict[str, Any]
    ) -> None:
        self._enter("emit_event")
        self.events.append(
            Event(
                id=new_id("evt"),
                scope="tenant" if tenant_id is not None else "installation",
                tenant_id=tenant_id,
                type=type_,
                time=self.now(),
                actor=ctx.actor if ctx is not None else Actor(kind="system", id="oaf-api"),
                payload=payload,
            )
        )

    def _record(
        self,
        ctx: TenantContext,
        tenant_id: str | None,
        action: str,
        target_kind: str,
        target_id: str,
        after: dict[str, object] | None = None,
    ) -> None:
        """M13.record_audit (a tenant's log) or record_installation_audit (``tenant_id`` None)."""
        self._enter("record_audit")
        source: AuditSource = ctx.source
        self.audit.append(
            AuditEntry(
                scope="tenant" if tenant_id is not None else "installation",
                tenant_id=tenant_id,
                actor=ctx.actor,
                source=source,
                action=action,
                target_kind=target_kind,
                target_id=target_id,
                before=None,
                after=after,
                at=self.now(),
                request_id=ctx.request_id,
            )
        )
