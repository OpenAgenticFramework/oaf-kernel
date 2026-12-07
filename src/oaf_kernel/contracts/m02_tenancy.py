# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""M02 Tenancy: the contract's section 2 types and Protocols, verbatim.

Source: the glue repository's ``docs/architecture/contracts/M02-tenancy.md``. A change here is a
design change: fix the contract there first. Docstrings and comments keep the contract's wording,
so some lines run past the length limit. ``TenantContext``, ``Page`` and ``PageParams`` are the
kernel's own (``oaf_kernel.context``, ``oaf_kernel.pagination``).
"""

# ruff: noqa: E501

from collections.abc import Sequence
from datetime import datetime, timedelta
from typing import Literal, Protocol

from pydantic import BaseModel, SecretStr

from oaf_kernel.context import TenantContext
from oaf_kernel.contracts.m01_identity import ActionSpec
from oaf_kernel.pagination import Page, PageParams

__all__ = [
    "ACTIONS",
    "BuyerApiKey",
    "BuyerCreated",
    "DelegationToken",
    "PublisherAccess",
    "PublisherAction",
    "PublisherDecision",
    "SupportAction",
    "SupportGrant",
    "SupportGrants",
    "TenantExport",
    "TenantExports",
    "TenantRef",
    "TenantState",
    "TenantStateName",
    "Tenants",
    "WorkspaceSummary",
]

TenantStateName = Literal["active", "suspended", "deleted"]
SupportAction = Literal[
    "runs.read_outside_installations",  # 6.2: see runs, inputs/outputs, logs outside its installations
    "definitions.read",  # 6.2: see the buyer's own agents and workflows
    "definitions.write",  # 6.2: change the buyer's own agents and workflows
]
PublisherAction = (
    Literal[
        "buyer.create",
        "buyer.suspend",
        "buyer.reactivate",
        "buyer.delete",
        "installation.manage",  # install, update, remove its own templates
        "installation.settings.publisher_managed",
        "buyer.health.read",
        "installation.data.read",  # runs, inputs/outputs, logs, files of its own installations
    ]
    | SupportAction
)


class TenantState(BaseModel):
    id: str  # ten_…
    name: str
    state: TenantStateName
    kind: Literal["standard", "buyer"]
    is_publisher: bool
    has_parent: bool  # a buyer; never the parent's id to a buyer caller
    purge_after: datetime | None


class WorkspaceSummary(BaseModel):
    """The operator's view of a workspace: lifecycle only, no tenant data (ruled 2026-10-31)."""

    id: str  # ten_…
    name: str
    kind: Literal["standard", "buyer"]
    state: TenantStateName
    created_at: datetime


class TenantRef(BaseModel):
    id: str  # ten_…; only ever returned, never accepted as "where to act"


class PublisherDecision(BaseModel):
    allowed: bool
    basis: Literal["parent_link", "installation", "support_grant", "none"]
    grant_id: str | None = None


class DelegationToken(BaseModel):
    token: SecretStr  # shown once; its sha256 is the oaf.credentials row
    delegation_id: str  # dlg_…
    buyer_id: str  # ten_… of the buyer, for the publisher's own bookkeeping
    actions: frozenset[str]
    expires_at: datetime


class SupportGrant(BaseModel):
    id: str  # sgr_…
    publisher_name: str  # shown to the buyer; the buyer sees no publisher id
    buyer_id: str | None  # ten_…; set only in the publisher's own listing
    actions: frozenset[SupportAction]
    reason: str
    state: Literal["requested", "approved", "rejected", "revoked", "expired"]
    requested_at: datetime
    duration_hours: int
    expires_at: datetime | None  # set on approval


class BuyerApiKey(BaseModel):
    api_key_id: str  # key_…
    value: SecretStr  # shown once
    role: Literal["admin"]  # buyer's-first-key ruling: an admin-role key of the buyer
    expires_at: datetime  # created + the buyer first-key lifetime (M01, default 90 days)


class BuyerCreated(BaseModel):
    tenant: TenantState  # the new buyer, incl. its id
    api_key: BuyerApiKey  # ruling R16: the buyer's first credential, shown once


class TenantExport(BaseModel):
    id: str  # exp_…
    state: Literal["queued", "running", "done", "failed"]
    download_url: str | None  # an M18 short-lived link once done
    error_key: str | None


class Tenants(Protocol):
    async def get_tenant_state(self, ctx: TenantContext) -> TenantState:
        """State of the caller's derived tenant (M1 uses it to admit or refuse every credential)."""
        ...

    async def create_personal_tenant(
        self, name: str, language: str, owner_user_id: str, setup_token_hash: str | None = None
    ) -> TenantRef:
        """Sign-up (oaf-auth, after the email is verified) or the first admin (M17's setup token): a standard
        tenant, its owner membership and (in oaf-api) its key, in one transaction; no credential exists yet. In oaf-auth
        this transaction enqueues the durable `create_tenant_key` job (oaf.enqueue_signup_key_job) and the
        key is created after it commits, by M03.create_tenant_key_for_signup (M3's key worker, or an
        internal call from oaf-auth as a fast path; rulings R23, T11, T13); in oaf-api,
        M03.create_tenant_key_for runs in-process."""
        ...

    async def create_buyer_tenant(
        self, ctx: TenantContext, name: str, language: str
    ) -> BuyerCreated:
        """Create a buyer under the caller's publisher tenant, with its key and its first API key
        (M01.mint_buyer_api_key with the `create` lifecycle row of this transaction, rulings R16, R34);
        refuses a caller that is a buyer or not a publisher. The publisher receives a buyer key only here,
        once; rotation is the key's own (M01 rotateCurrentApiKey, audited in the buyer's log), and any
        later publisher access goes through installation-scoped access or a buyer-approved support grant."""
        ...

    async def list_buyer_tenants(self, ctx: TenantContext, params: PageParams) -> Page[TenantState]:
        """The caller's children, lifecycle state only."""
        ...

    async def suspend_buyer(
        self, ctx: TenantContext, buyer_id: str, reason: str | None
    ) -> TenantState:
        """The publisher (ctx) suspends one of its buyers."""
        ...

    async def reactivate_buyer(self, ctx: TenantContext, buyer_id: str) -> TenantState:
        """The publisher (ctx) reactivates one of its buyers (6.2); refused with
        tenant.suspended_by_operator unless the publisher suspended it (suspended_by = 'publisher')."""
        ...

    async def suspend_as_operator(
        self, ctx: TenantContext, workspace_id: str, reason: str | None
    ) -> TenantState:
        """The installation operator suspends any workspace; no tenant scope (ADR 0020 point 4)."""
        ...

    async def reactivate_as_operator(self, ctx: TenantContext, workspace_id: str) -> TenantState:
        """The installation operator reactivates any workspace."""
        ...

    async def set_publisher_status_as_operator(
        self, ctx: TenantContext, workspace_id: str, is_publisher: bool
    ) -> TenantState:
        """The installation operator makes a workspace a publisher, or not (ruling R16)."""
        ...

    async def list_workspaces_for_operator(
        self, ctx: TenantContext, params: PageParams, state: TenantStateName | None = None
    ) -> Page[WorkspaceSummary]:
        """The installation operator lists every workspace (listWorkspacesForOperator), through the
        list_workspaces_for_operator definer; returns only WorkspaceSummary's fields; no tenant scope."""
        ...

    async def delete_current_tenant(self, ctx: TenantContext, confirm_name: str) -> TenantState:
        """Owner deletes; runs the deletion transaction below; 30-day grace starts. A publisher
        with any buyer that is not ``deleted`` is refused ``tenant.has_buyers``."""
        ...

    async def delete_buyer_tenant(self, ctx: TenantContext, buyer_id: str) -> TenantState:
        """Publisher deletes its buyer, under the **publisher's** credential, through
        m02_tenancy.delete_buyer_tenant (ruling R21): every step acts on the buyer read from the verified
        link row; nothing ctx-keyed runs, so the publisher's own keys and credentials are never touched."""
        ...

    async def restore_current_tenant(self, ctx: TenantContext) -> TenantState:
        """Owner undoes a deletion inside the grace, signed in through createRestoreSession
        (oaf.mint_restore_session, ruling R16); creates a new tenant key (M03.create_tenant_key), or, when
        the tenant's signup row is still `pending_key`, enqueues a fresh create_tenant_key job instead
        (oaf.enqueue_signup_key_job; T16); secrets and files stay destroyed."""
        ...


class PublisherAccess(Protocol):
    async def may_publisher(
        self, ctx: TenantContext, action: PublisherAction, item_installation_id: str | None = None
    ) -> PublisherDecision:
        """'May publisher P do X in buyer B': ctx is the publisher's credential in the buyer
        (delegation) or the publisher's own credential for buyer.* actions; audits a refusal."""
        ...

    async def delegation_actions(self, ctx: TenantContext) -> frozenset[str]:
        """Actions the presented delegation credential allows (M1 calls this inside authorize)."""
        ...

    async def issue_delegation_token(
        self,
        ctx: TenantContext,
        *,
        installation_id: str | None = None,
        support_grant_id: str | None = None,
        actions: Sequence[str],
    ) -> DelegationToken:
        """Publisher asks to act in one buyer; checks link, installation or grant, and actions; a grant's
        delegation never outlives the grant."""
        ...

    async def issue_install_delegation(
        self, ctx: TenantContext, buyer_id: str
    ) -> tuple[DelegationToken, str]:
        """M14 only, in-process: the publisher's first install into its own buyer (6.2: no grant needed).
        A delegation with action `installation.manage`, scoped to a **new** installation id that
        oaf.mint_install_delegation allocates and records; returns (token, installation_id). M14 uses that
        id for the installation it creates."""
        ...

    async def record_installation_access(
        self, ctx: TenantContext, installation_id: str, publisher: TenantRef
    ) -> None:
        """M14, at install: the buyer (ctx) gives `publisher` standing access to this installation only."""
        ...

    async def end_installation_access(self, ctx: TenantContext, installation_id: str) -> None:
        """M14, at uninstall: access ends at once; outstanding delegations for it are revoked through
        M01.revoke_delegations(installation_id=…) in the same transaction."""
        ...


class SupportGrants(Protocol):
    async def request(
        self,
        ctx: TenantContext,
        buyer_id: str,
        actions: Sequence[SupportAction],
        duration: timedelta,
        reason: str,
    ) -> "SupportGrant":
        """Publisher requests time-boxed access beyond its installations."""
        ...

    async def decide(self, ctx: TenantContext, grant_id: str, approve: bool) -> "SupportGrant":
        """A buyer admin approves or rejects; approval starts the clock."""
        ...

    async def revoke(self, ctx: TenantContext, grant_id: str) -> "SupportGrant":
        """Buyer admin (or the requesting publisher) ends the grant; its delegations are revoked at once
        through M01.revoke_delegations(support_grant_id=…) in the same transaction."""
        ...

    async def list_for_buyer(self, ctx: TenantContext, params: PageParams) -> Page["SupportGrant"]:
        """Grants in the caller's tenant, all states."""
        ...

    async def list_for_publisher(
        self, ctx: TenantContext, params: PageParams
    ) -> Page["SupportGrant"]:
        """Grants the caller's tenant requested."""
        ...


class TenantExports(Protocol):
    async def start_export(self, ctx: TenantContext) -> "TenantExport":
        """Owner starts an export of agents, workflows and run history."""
        ...

    async def get_export(self, ctx: TenantContext, export_id: str) -> "TenantExport":
        """State of one export, with a download link (M18) once done."""
        ...


# Section 3, "Actions" (ruled 2026-11-01): declared here, not in a fake, and checked with
# M01.authorize; operator routes use M01.require_operator and declare none. The publisher,
# parent-link and grant checks stay M2's own, after authorize. A run or delegation credential reads
# getCurrentTenant by its credential kind, not by role. restoreCurrentTenant declares no action: it
# is admitted only by the owner's restore session, by M2's own owner check (ruled 2026-11-01).
ACTIONS: tuple[ActionSpec, ...] = (
    # getCurrentTenant, listBuyerTenants, getBuyerTenant, listRequestedSupportGrants
    ActionSpec(name="tenancy.read", min_role="viewer", reads_only=True),
    # updateCurrentTenant, createBuyerTenant, suspendBuyerTenant, reactivateBuyerTenant,
    # requestSupportGrant, approveSupportGrant, rejectSupportGrant, revokeSupportGrant,
    # createDelegationToken
    ActionSpec(name="tenancy.manage", min_role="admin"),
    # listSupportGrants
    ActionSpec(name="tenancy.support_grants.read", min_role="admin", reads_only=True),
    # deleteCurrentTenant, deleteBuyerTenant
    ActionSpec(name="tenancy.delete", min_role="owner"),
    # createTenantExport, getTenantExport (reads_only so a suspended tenant can still take its
    # data out, 6.2)
    ActionSpec(name="tenancy.export", min_role="owner", reads_only=True),
)
