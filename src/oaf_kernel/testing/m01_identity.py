# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""The M01 contract suite (contract section 7) and the driver every implementation supplies.

``M01IdentitySuite`` holds the section 7 tests by their exact names. ``M01Harness`` is the driver:
the module-specific steps those tests call. The fake supplies one over ``FakeIdentity``
(``tests/contract/test_m01_fake.py``); ``oaf-api`` supplies one over the real module, in process
and over HTTP. A refused step raises ``ApiError`` with the contract's code; ``error_code`` turns
that into a value to compare.

Tenants are named by short labels ("A", "B", ...); ``harness.tenant(label)`` is the tenant id
behind one. Every planted value is a test value, never a real key.
"""

import asyncio
import hashlib
import uuid
from collections.abc import Awaitable, Mapping, Sequence
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Any, Literal, Protocol

import pytest
from pydantic import SecretStr

from oaf_kernel.context import CredentialKind, TenantContext
from oaf_kernel.contracts import m05_tools, m06_agents
from oaf_kernel.contracts.m01_identity import (
    COOKIE_GUARDED_OPERATIONS,
    ROLE_ORDER,
    ActionSpec,
    ApiKeyScope,
    BrokerBinding,
    BuyerApiKey,
    Credentials,
    FirstAdmin,
    MemberContact,
    OperationReads,
    OperatorRecovery,
    ReadBinding,
    Role,
    RunScope,
    Target,
    TargetRef,
    serving_bound_targets,
    serving_request,
)
from oaf_kernel.errors import ApiError
from oaf_kernel.ids import new_id
from oaf_kernel.testing.harness import (
    REAL_ONLY,
    ContractHarness,
    ContractSuite,
    defer,
    register_suite,
)
from oaf_kernel.undo import body_digest

PASSWORD = "planted-password-1"

# Planted actions for the suite (each module declares its own in its contract; these stand for
# them). The role table test walks every one of them.
ACTIONS: tuple[ActionSpec, ...] = (
    ActionSpec(name="agent.read", min_role="viewer", shareable=True, reads_only=True),
    ActionSpec(name="agent.edit", min_role="builder", shareable=True),
    ActionSpec(name="run.read", min_role="viewer", shareable=True, reads_only=True),
    ActionSpec(name="workflow.read", min_role="builder", shareable=True, reads_only=True),
    ActionSpec(name="run.start", min_role="operator"),
    ActionSpec(name="connection.use", min_role="builder", shareable=True),
    ActionSpec(name="connection.read", min_role="admin"),
    ActionSpec(name="secret.use", min_role="builder", job_ok=True),
    ActionSpec(name="tenant.settings", min_role="admin"),
    ActionSpec(name="tenant.delete", min_role="owner"),
)


# Phase 2's run-scoped actions, one per ``run_scope`` the run token is confined to (section 2,
# *How ``authorize`` decides*, step 1), declared by the test as ``ACTIONS`` is.
RUN_ACTIONS: tuple[ActionSpec, ...] = (
    ActionSpec(name="connection.call", min_role="builder", run_scope="bound_connection"),
    ActionSpec(name="agent.start_child", min_role="operator", run_scope="pinned_child"),
    ActionSpec(name="run.read_events", min_role="viewer", reads_only=True, run_scope="own_run"),
)
# What a bound ``job`` may reach (fix round 3): ``secret.use`` and ``secret.replace`` for an OAuth
# flow, the firing's own actions on its trigger for a webhook firing. ``secret.use`` is in ACTIONS.
# Phase 3's run scopes for an agent's run (ruling R13): its own thread's memory and its own agent's
# knowledge search.
AGENT_RUN_ACTIONS: tuple[ActionSpec, ...] = (
    ActionSpec(
        name="thread.read_memory", min_role="viewer", reads_only=True, run_scope="own_thread"
    ),
    ActionSpec(
        name="knowledge.search", min_role="viewer", reads_only=True, run_scope="own_agent_knowledge"
    ),
)
# The public operations the assistant's tools wrap stand for M06's and M02's (R12): each names the
# action its route checks.
OPERATIONS: dict[str, str] = {
    "getAgent": "agent.read",
    "updateAgent": "agent.edit",
    "deleteAgent": "agent.edit",
    "startRun": "run.start",
    "deleteTenant": "tenant.delete",
    "getThreadMemory": "thread.read_memory",
}
# Ruling R12 option A (amended 2026-11-19, glue#357): the reads a publish takes on what it is about
# to pin carry ``run_scope = "pinned_child"`` as M06's and M08's do, and the operations a publish,
# a draft edit, a confirmation and the assistant's two workflow reads check. They stand for M06's,
# M08's, M09's and M15's section 3 rows, each with its binding (amended 2026-11-19 round 1).
PINNED_READ_ACTIONS: tuple[ActionSpec, ...] = (
    ActionSpec(
        name="agent.read",
        min_role="viewer",
        shareable=True,
        reads_only=True,
        run_scope="pinned_child",
    ),
    ActionSpec(
        name="workflow.read",
        min_role="viewer",
        shareable=True,
        reads_only=True,
        run_scope="pinned_child",
    ),
    ActionSpec(name="workflow.edit", min_role="builder", shareable=True),
    ActionSpec(name="workflow.publish", min_role="builder", shareable=True),
    ActionSpec(name="pending_action.create", min_role="viewer"),
)
PUBLISH_OPERATIONS: dict[str, str] = {
    "publishWorkflow": "workflow.publish",
    "updateWorkflowDraft": "workflow.edit",
    "createPendingAction": "pending_action.create",
    "getWorkflow": "workflow.read",
    "listNodeKinds": "workflow.read",
    "previewExpression": "workflow.read",
    "checkExpression": "workflow.read",
}
SECONDARY_READS: tuple[OperationReads, ...] = (
    OperationReads(
        operation_id="publishWorkflow",
        reads=frozenset({"workflow.read", "agent.read"}),
        bound_to="target_pins",
    ),
    OperationReads(
        operation_id="createPendingAction",
        reads=frozenset({"workflow.read", "agent.read"}),
        bound_to="confirmed_target",
    ),
    OperationReads(
        operation_id="getWorkflow", reads=frozenset({"workflow.read"}), bound_to="run_workflows"
    ),
    OperationReads(
        operation_id="listNodeKinds", reads=frozenset({"workflow.read"}), bound_to="catalogue"
    ),
    # glue#367: the assistant's expression tools, bound as ``getWorkflow`` is.
    OperationReads(
        operation_id="previewExpression",
        reads=frozenset({"workflow.read"}),
        bound_to="run_workflows",
    ),
    OperationReads(
        operation_id="checkExpression", reads=frozenset({"workflow.read"}), bound_to="run_workflows"
    ),
)
JOB_ACTIONS: tuple[ActionSpec, ...] = (
    ActionSpec(name="secret.replace", min_role="admin", job_ok=True),
    ActionSpec(name="trigger.fire", min_role="operator", job_ok=True),
)
# The two actions a ``file_link`` credential may take, one per method (R27).
# Phase 4 (R16): the answer an ``approval_link`` is accepted for, under M9's two operations.
ANSWER = ActionSpec(name="pending_action.answer", min_role="builder")
APPROVAL_OPERATIONS = frozenset({"approvePendingAction", "rejectPendingAction"})
# oaf-kernel#220: the one read a link is also accepted for -- its own action -- spending nothing.
APPROVAL_READ_OPERATIONS = frozenset({"getPendingAction"})

FILE_ACTIONS: tuple[ActionSpec, ...] = (
    ActionSpec(name="file.read_content", min_role="viewer", reads_only=True, shareable=True),
    ActionSpec(name="file.write_content", min_role="builder", shareable=True),
)


@dataclass(frozen=True)
class Session:
    """A signed-in browser: its access token and the refresh token its cookie holds."""

    access_token: SecretStr
    refresh_token: SecretStr


@dataclass(frozen=True)
class Refreshed:
    session: Session
    rotated: bool  # False inside the 10-second grace: no new refresh token was issued


@dataclass(frozen=True)
class LoginOutcome:
    session: Session | None
    attempt_id: str | None  # set when the second factor is required


@dataclass(frozen=True)
class Workspace:
    membership_id: str
    state: str


@dataclass(frozen=True)
class Membership:
    membership_id: str
    tenant_id: str
    role: Role
    state: str


@dataclass(frozen=True)
class Invitation:
    invitation_id: str
    token: SecretStr  # from the email, or from the copyable link
    link: str | None  # returned only when email delivery is not configured


@dataclass(frozen=True)
class ResetLink:
    link: str | None
    sent: bool


@dataclass(frozen=True)
class ApiKeyInfo:
    api_key_id: str
    role: Role
    expires_at: datetime
    revoked: bool


@dataclass(frozen=True)
class AuditItem:
    scope: Literal["tenant", "installation"]
    tenant_id: str | None
    action: str
    source: str | None
    text: str  # the whole entry as stored, for "never in clear" checks


@dataclass(frozen=True)
class Cookie:
    name: str
    secure: bool


@dataclass(frozen=True)
class HttpReply:
    status: int
    error_code: str | None
    set_cookies: tuple[Cookie, ...]
    body: Mapping[str, Any]


class DbRefused(Exception):
    """A database statement refused. ``privilege`` is True when the role may not run it at all
    (no ``EXECUTE`` or no grant), False when it ran and a definer's own check refused it."""

    def __init__(self, message: str, *, privilege: bool) -> None:
        super().__init__(message)
        self.privilege = privilege


@dataclass(frozen=True)
class RunClaim:
    """One ``oaf.claim_run()``: the run credential it minted and the lease it took."""

    ctx: TenantContext
    run_id: str
    fencing: int
    lease_expires_at: datetime


@dataclass(frozen=True)
class MintedLink:
    """``oaf.mint_file_link_credential``'s answer: the bearer value and its ``credential_id``."""

    value: SecretStr
    credential_id: str


@dataclass(frozen=True)
class BoundJobSource:
    """A source row ``oaf.mint_bound_job_credential(kind, id)`` may bind a job to (README A95).

    ``in_transaction`` are the statements, run as the schema owner, that insert, consume or reopen
    the row **in the current transaction**, as the source module's own path does; ``owner_role``
    is the role that path runs the mint as (the owner of ``m05_tools.consume_oauth_flow`` or of
    ``oaf.enqueue_webhook_firing``)."""

    kind: Literal["oauth_flow", "webhook_firing"]
    source_id: str
    owner_role: str
    in_transaction: Sequence[tuple[str, Mapping[str, Any]]]


@dataclass(frozen=True)
class FiringCredentials:
    """Two credentials bound to one webhook firing (an expired one and the one its reopening
    minted) and one bound to another firing of the same trigger."""

    firing_id: str
    expired: TenantContext
    reopened: TenantContext
    other_firing: TenantContext


class M01Harness(ContractHarness, Protocol):
    """The steps ``M01IdentitySuite`` drives. Steps marked *real only* serve only ``REAL_ONLY``
    tests and are never called against the fake."""

    # seeding
    def tenant(self, label: str) -> str: ...
    def now(self) -> datetime: ...
    async def user(
        self,
        email: str,
        *,
        password: str = PASSWORD,
        verified: bool = True,
        operator: bool = False,
        two_factor: bool = False,
    ) -> str: ...
    async def member(self, email: str, tenant: str, role: Role) -> str: ...
    async def team(self, tenant: str, name: str, emails: Sequence[str]) -> str: ...
    async def set_tenant(
        self,
        label: str,
        *,
        state: Literal["active", "suspended", "deleted"] | None = None,
        is_publisher: bool | None = None,
        parent: str | None = None,
        purge_after: datetime | None = None,
        require_two_factor: bool | None = None,
    ) -> None: ...
    async def set_email_configured(self, configured: bool) -> None: ...
    async def set_sign_up_policy(
        self, mode: Literal["invite_only", "open"], domains: Sequence[str] = ()
    ) -> None: ...
    async def set_buyer_first_key_lifetime(self, lifetime: timedelta) -> None: ...
    async def declare_actions(self, specs: Sequence[ActionSpec]) -> None: ...
    def declared_actions(self) -> list[ActionSpec]: ...
    async def declare_operations(self, operations: Mapping[str, str]) -> None:
        """Which action each public ``operationId`` checks (the gateway's route table, R12)."""
        ...

    async def declare_operation_reads(self, reads: Sequence[OperationReads]) -> None:
        """The secondary reads each operation names (``OperationReads``, R12 option A)."""
        ...

    # sessions
    async def login(self, email: str, tenant: str | None = None) -> Session: ...
    async def login_with_password(self, email: str, password: str) -> LoginOutcome: ...
    async def complete_second_factor(self, attempt_id: str, code: str) -> Session: ...
    def totp(self, email: str) -> str: ...
    async def switch(self, session: Session, tenant: str) -> Session: ...
    async def refresh(
        self, session: Session, *, access_token: SecretStr | None = None
    ) -> Refreshed: ...  # ``access_token``: an Authorization header sent with the cookie
    async def step_up(self, session: Session, code: str) -> None: ...
    async def logout(self, session: Session) -> None: ...
    async def logout_everywhere(self, session: Session) -> None: ...
    async def resolve(self, session: Session) -> TenantContext: ...
    async def resolve_bearer(self, value: SecretStr, *, mcp: bool = False) -> TenantContext: ...
    async def auth_time(self, session: Session) -> datetime: ...
    async def plant_row(self, tenant: str) -> str: ...
    async def read_as(self, session: Session, tenant: str) -> list[str]: ...
    async def handoff(self, email: str, verifier: str) -> SecretStr: ...
    async def complete_login(self, code: SecretStr, verifier: str) -> Session: ...
    async def restore_session(self, session: Session, tenant: str) -> Session: ...
    async def stored_totp(self, email: str) -> bytes: ...
    async def totp_seed(self, email: str) -> bytes: ...
    async def move_totp(self, from_email: str, to_email: str) -> None: ...

    # accounts
    async def sign_up(self, email: str, *, invitation_token: SecretStr | None = None) -> str: ...
    def emailed_token(
        self, email: str, purpose: Literal["verify_email", "reset_password"]
    ) -> SecretStr | None: ...
    async def confirm_email(self, token: SecretStr) -> Workspace | None: ...
    async def workspace_state(self, membership_id: str) -> str: ...
    async def create_signup_key(self, membership_id: str) -> None: ...
    async def memberships(self, session: Session) -> list[Membership]: ...
    async def current_user(self, session: Session) -> Mapping[str, Any]: ...
    async def invite(
        self, email: str, role: Role, *, tenant: str = "A", by: TenantContext | None = None
    ) -> Invitation: ...
    async def accept(self, invitation: Invitation) -> str: ...
    async def request_password_reset(self, email: str) -> None: ...
    async def confirm_password_reset(self, token: SecretStr, password: str) -> None: ...
    async def reset_link(self, ctx: TenantContext, membership_id: str) -> ResetLink: ...
    async def start_two_factor(self, session: Session) -> str: ...
    async def confirm_two_factor(self, session: Session, enrollment_id: str, code: str) -> None: ...
    async def remove_two_factor(self, session: Session, code: str) -> None: ...
    async def update_role(self, ctx: TenantContext, membership_id: str, role: Role) -> None: ...
    async def remove_member(self, ctx: TenantContext, membership_id: str) -> None: ...

    # permission checks
    async def allowed(self, role: Role, action: str) -> bool: ...
    async def authorize(
        self, ctx: TenantContext, action: str, target: Target | None = None
    ) -> None: ...
    async def can(
        self,
        ctx: TenantContext,
        action: str,
        target: Target | None = None,
        *,
        operation: str | None = None,
    ) -> bool:
        """``authorize``'s answer; ``operation`` is the public operationId the request serves
        (``CURRENT_OPERATION``, set by the gateway), ``None`` for an in-process call."""
        ...

    async def register(self, ctx: TenantContext, ref: TargetRef) -> None: ...
    async def share(self, ref: TargetRef, grantee: str, actions: Sequence[str]) -> None: ...
    async def member_context(self, email: str, tenant: str) -> TenantContext: ...

    # API keys and the operator
    async def create_api_key(
        self,
        ctx: TenantContext,
        role: Role,
        expires_at: datetime | None,
        scope: ApiKeyScope | None = None,
    ) -> tuple[ApiKeyInfo, SecretStr]: ...
    async def allows(self, value: SecretStr, action: str, target: Target | None = None) -> bool:
        """Whether ``authorize`` admits ``action`` for the credential behind ``value``."""
        ...

    async def list_api_keys(self, ctx: TenantContext) -> list[ApiKeyInfo]: ...
    async def revoke_api_key(self, ctx: TenantContext, api_key_id: str) -> None: ...
    async def update_api_key(self, ctx: TenantContext, api_key_id: str, role: Role) -> None: ...
    async def rotate_api_key(self, ctx: TenantContext) -> tuple[ApiKeyInfo, SecretStr]: ...
    async def first_admin(self, email: str, verifier: str) -> FirstAdmin: ...
    async def reset_operator(
        self, email: str, password: str, verifier: str
    ) -> OperatorRecovery: ...
    async def require_operator(self, session: Session) -> None: ...

    # credentials
    async def bearer(
        self, kind: CredentialKind | Literal["broker"], tenant: str, *, subject: str | None = None
    ) -> SecretStr: ...
    async def record_run_scope(
        self, ctx: TenantContext, run_id: str, scope: RunScope, *, trigger_id: str | None = None
    ) -> None: ...
    async def is_live(self, ctx: TenantContext) -> bool: ...
    async def describe_users(
        self, ctx: TenantContext, user_ids: Sequence[str]
    ) -> list[MemberContact]: ...
    async def members_with_role(
        self, ctx: TenantContext, roles: Sequence[Role]
    ) -> list[MemberContact]: ...
    async def lifecycle(
        self, ctx: TenantContext, target: str, op: Literal["create", "delete", "restore"] = "create"
    ) -> str: ...
    async def new_transaction(self) -> None: ...
    async def mint_buyer_key(self, ctx: TenantContext, lifecycle_id: str) -> BuyerApiKey: ...
    async def audit(self) -> list[AuditItem]: ...
    async def counter(self, name: Literal["failed_logins", "refresh_grace_hits"]) -> int: ...
    async def installation(self, buyer: str, publisher: str) -> str: ...
    async def support_grant(self, buyer: str, publisher: str, expires_at: datetime) -> str: ...
    async def delegation_actions(
        self, installation_or_grant: str, actions: Sequence[str]
    ) -> None: ...
    async def mint_delegation(
        self,
        ctx: TenantContext,
        *,
        installation_id: str | None = None,
        support_grant_id: str | None = None,
        expires_at: datetime,
    ) -> SecretStr: ...
    async def mint_install_delegation(
        self, ctx: TenantContext, buyer: str, expires_at: datetime
    ) -> tuple[SecretStr, str]: ...
    async def revoke_delegations(
        self,
        ctx: TenantContext,
        *,
        installation_id: str | None = None,
        support_grant_id: str | None = None,
    ) -> None: ...

    # credentials for runs (phase 2): the in-process ``Credentials`` protocol, and the seams of
    # the definers other modules call (``oaf.claim_run``, ``oaf.mint_bound_job_credential``,
    # ``oaf.mint_file_link_credential``) the way those modules' paths reach them
    credentials: Credentials

    async def claim_run(self, tenant: str, run_id: str) -> RunClaim:
        """``oaf.claim_run()`` for that queued run in ``tenant``: its lease and fresh credential."""
        ...

    async def renew_run_lease(self, claim: RunClaim) -> datetime:
        """``oaf.renew_run_lease(run, fencing)`` with that claim's fencing: the new lease expiry."""
        ...

    async def credential_expires_at(self, ctx: TenantContext) -> datetime:
        """``expires_at`` of the credential row behind ``ctx``."""
        ...

    async def credential_revoked(self, credential_hash: str) -> bool:
        """``oaf.credentials.revoked`` of the row with that hash (a broker token's too), whatever
        its expiry: expiry never sets it, so it tells a revocation from a lapse."""
        ...

    async def bound_job(
        self,
        tenant: str,
        kind: Literal["oauth_flow", "webhook_firing"],
        scope: Mapping[str, str],
    ) -> TenantContext:
        """A ``job`` credential ``oaf.mint_bound_job_credential`` bound to a new source row of
        that kind whose binding definer answers ``scope``: ``client_secret_id`` and
        ``connection_secret_id`` for an OAuth flow, ``trigger_id`` for a webhook firing."""
        ...

    async def store_token(self, ctx: TenantContext, secret_id: str, *, fails: bool = False) -> None:
        """The OAuth callback's token store under its bound credential: M3's replace of that
        secret, admitted by ``authorize(ctx, "secret.replace", …)``. With ``fails`` the write fails
        after the decision and its transaction rolls back (raise that ``ApiError``). A refused
        decision raises ``auth.forbidden``."""
        ...

    async def end_oauth_callback(self, ctx: TenantContext) -> None:
        """The OAuth callback that holds ``ctx`` ends (M5), whether or not it stored a token."""
        ...

    async def file_link_credential(
        self, issuer: TenantContext, file_id: str, method: Literal["GET", "PUT"]
    ) -> TenantContext:
        """M18 redeems a link ``issuer`` issued for that file and method in its own tenant: the
        ``file_link`` credential ``oaf.mint_file_link_credential`` minted."""
        ...

    async def issue_approval_link(
        self,
        issuer: TenantContext,
        pending_action_id: str,
        recipient_user_id: str,
        expires_at: datetime,
    ) -> SecretStr:
        """M13's service credential asks for a chat or email approval link inside
        ``notify_pending_action``, under the notifying caller's context ``issuer`` (phase 4, R16;
        only M13 may, oaf-kernel#199 round 1)."""
        ...

    # real only
    async def mint_file_link(
        self,
        issuer: TenantContext,
        *,
        tenant: str,  # a label, as everywhere in this harness
        link_id: str,
        file_id: str,
        method: Literal["GET", "PUT"],
        link_expires_at: datetime,
    ) -> MintedLink:
        """``oaf.mint_file_link_credential(tenant, link, issuer's credential_id, file, method,
        expiry)`` as the owner of ``oaf.redeem_file_link``. Raises ``DbRefused``."""
        ...

    async def bound_job_source(
        self, tenant: str, kind: Literal["oauth_flow", "webhook_firing"]
    ) -> BoundJobSource: ...

    async def reopened_firing(self, tenant: str, *, run_committed: bool) -> BoundJobSource:
        """A firing committed by an earlier transaction whose pre-allocated run did (or did not)
        commit; ``in_transaction`` reopens it as A80's keyed retry does once A100 answered."""
        ...

    async def firing_credentials(self, tenant: str) -> FiringCredentials: ...

    async def firing_outcome_owner(self) -> str:
        """The role that owns ``oaf.firing_outcome(uuid)`` (README A100)."""
        ...

    async def revocation_waits_for_scoped_transaction(
        self, firing_id: str, ctx: TenantContext
    ) -> tuple[bool, bool]:
        """Open a transaction scoped by ``ctx`` (a credential of that firing) and hold it; call
        ``oaf.revoke_firing_credentials(firing_id)`` as the firing-outcome owner from another
        connection. ``(still waiting while the scoped transaction is open, ctx revoked once it
        committed)``."""
        ...

    async def guard_failures_after(
        self,
        change: Literal[
            "overload_firing_outcome",
            "overload_complete_link_upload",
            "rewrite_firing_outcome_body",
            "rewrite_complete_link_upload_body",
        ],
    ) -> list[str]:
        """Make that change to the database as its owner, run ``oaf-api``'s guard at phase 2, undo
        the change: the guard's failures, empty when it passed."""
        ...

    async def http(
        self,
        operation_id: str,
        *,
        session: Session | None = None,
        headers: Mapping[str, str] | None = None,
        body: Mapping[str, Any] | None = None,
    ) -> HttpReply: ...
    async def db(
        self, role: str, statement: str, params: Mapping[str, Any] | None = None
    ) -> Any: ...
    # One transaction: ``setup`` runs first as the schema owner, then ``statements`` as ``role``
    # (scoped to ``ctx``'s credential when given). Raises ``DbRefused``.
    async def db_transaction(
        self,
        role: str,
        statements: Sequence[tuple[str, Mapping[str, Any]]],
        *,
        setup: Sequence[tuple[str, Mapping[str, Any]]] = (),
        ctx: TenantContext | None = None,
    ) -> list[Any]: ...
    async def set_api_origin(self, origin: str) -> None: ...
    def logs(self) -> str: ...
    async def statement_count(self) -> int: ...


async def error_code(step: Awaitable[Any]) -> str | None:
    """The ``ApiError`` code a step raised, or ``None`` when it succeeded."""
    try:
        await step
    except ApiError as exc:
        return exc.code
    return None


async def refusal(
    harness: "M01Harness",
    role: str,
    statements: Sequence[tuple[str, Mapping[str, Any]]],
    *,
    setup: Sequence[tuple[str, Mapping[str, Any]]] = (),
    ctx: TenantContext | None = None,
) -> DbRefused | None:
    """Run the statements in one transaction as ``role``; the refusal, or None when they ran."""
    try:
        await harness.db_transaction(role, statements, setup=setup, ctx=ctx)
    except DbRefused as exc:
        return exc
    return None


def _sha256(value: str) -> str:
    return hashlib.sha256(value.encode()).hexdigest()


def _uuid() -> str:
    """A random id for a row M1 never reads (an M18 link or file): its definers take it as given."""
    return str(uuid.uuid4())


def _ref(kind: str, n: int) -> TargetRef:
    return TargetRef(kind=kind, id=f"{kind[:3]}_{n:032x}")


SUITE = "M01IdentitySuite"

REAL_ONLY[SUITE] = frozenset(
    {
        "test_app_role_cannot_call_mint_session",
        "test_mint_session_refuses_non_member_tenant",
        "test_create_owner_membership_executable_only_by_oaf_tenancy",
        "test_oaf_definers_read_no_module_outbox",
        "test_oaf_auth_cannot_execute_installation_secret_or_key_definers",
        "test_enqueue_signup_key_job_only_for_current_transaction_signup_or_restore_row",
        "test_enqueue_event_job_row_once_per_consumer_and_event",
        "test_disallowed_credential_kind_refused_before_any_data_query",
        "test_forwarded_pair_never_logged_or_kept_after_call",
        "test_concurrent_logins_in_different_tenants_never_cross",
        "test_lifecycle_definers_refuse_callers_own_tenant_as_target",
        "test_credential_id_is_not_the_hash",
        # the fake has no HTTP layer: cookies, Origin, X-Forwarded-Proto, plain-HTTP fallback
        "test_refresh_grace_returns_access_token_sets_no_cookie_and_is_logged",
        "test_session_and_cookie_from_different_families",
        "test_each_cookie_endpoint_refuses_wrong_origin",
        "test_each_cookie_endpoint_refuses_missing_auth_header",
        "test_plain_http_origin_uses_oaf_refresh_without_secure",
        "test_provider_callback_sets_no_cookie",
        "test_forwarded_proto_does_not_drop_secure_cookie",
        "test_first_admin_returns_handoff_code_and_sets_no_cookie",
        # phase 2: the definers that mint bound jobs and file links, and revoke a firing's
        # credentials, take their facts from rows of the current transaction, and the guard is the
        # database's (README A93, A95, A98, A100, A102, A105)
        "test_mint_bound_job_refuses_source_row_not_of_this_transaction",
        "test_mint_bound_job_accepts_reopened_uncommitted_firing_only",
        "test_mint_bound_job_executable_only_by_its_two_owner_roles",
        "test_file_link_mint_refuses_issuer_of_another_tenant",
        "test_issuing_credential_id_cannot_be_written_by_application",
        "test_redeem_file_link_refused_when_issuing_credential_dead",
        "test_mint_file_link_credential_returns_its_credential_id",
        "test_mint_file_link_credential_refuses_second_credential_for_put_link",
        "test_file_link_row_records_issuer_actor_from_m1_row_and_is_kept_until_link_expiry",
        "test_current_file_link_returns_link_file_and_method",
        "test_revoke_firing_credentials_revokes_every_credential_of_the_firing",
        "test_revoke_firing_credentials_waits_for_a_start_holding_the_row_for_share",
        "test_revoke_firing_credentials_executable_only_by_firing_outcome_owner",
        "test_guard_pins_module_owned_oaf_definers_by_signature",
    }
)

defer(
    {
        # phase 6
        "test_runner_bound_run_credential_refused_off_its_runner_channel": 6,
        "test_bind_run_credential_only_own_run_and_once": 6,
    },
    __name__,
)


@register_suite
class M01IdentitySuite(ContractSuite):
    """Contract M01 section 7, phase 1 names. ``harness`` is an ``M01Harness``."""

    # --- Sessions and login (ADR 0009) ---------------------------------------------------------

    async def test_switched_session_old_token_valid_only_for_old_tenant(
        self, harness: M01Harness
    ) -> None:
        await harness.member("ana@example.com", "A", "builder")
        await harness.member("ana@example.com", "B", "builder")
        row_a, row_b = await harness.plant_row("A"), await harness.plant_row("B")
        a = await harness.login("ana@example.com", tenant="A")
        b = await harness.switch(a, tenant="B")
        assert (await harness.resolve(a)).tenant_id == harness.tenant("A")
        assert (await harness.resolve(b)).tenant_id == harness.tenant("B")
        assert await harness.read_as(b, tenant="B") == [row_b]
        assert await harness.read_as(a, tenant="A") == [row_a]
        assert await harness.read_as(a, tenant="B") == []  # never B's rows

    async def test_revoked_session_fails_on_next_call(self, harness: M01Harness) -> None:
        await harness.member("ana@example.com", "A", "builder")
        first, second = (
            await harness.login("ana@example.com"),
            await harness.login("ana@example.com"),
        )
        assert (await harness.resolve(first)).tenant_id == harness.tenant("A")
        await harness.logout(first)
        assert await error_code(harness.resolve(first)) == "auth.unauthenticated"
        assert (await harness.resolve(second)).tenant_id == harness.tenant("A")

    async def test_logout_everywhere_revokes_every_session_and_family(
        self, harness: M01Harness
    ) -> None:
        await harness.member("ana@example.com", "A", "builder")
        await harness.member("ana@example.com", "B", "viewer")
        laptop, phone = (
            await harness.login("ana@example.com"),
            await harness.login("ana@example.com"),
        )
        phone_b = await harness.switch(phone, tenant="B")
        for s in (laptop, phone, phone_b):
            await harness.resolve(s)
        await harness.logout_everywhere(laptop)
        for s in (laptop, phone, phone_b):
            assert await error_code(harness.resolve(s)) == "auth.unauthenticated"
        for s in (laptop, phone):
            assert await error_code(harness.refresh(s)) == "auth.refresh_invalid"

    async def test_refresh_rotates_and_reuse_outside_grace_revokes_family(
        self, harness: M01Harness
    ) -> None:
        await harness.member("ana@example.com", "A", "builder")
        s = await harness.login("ana@example.com")
        r = await harness.refresh(s)
        assert r.rotated
        assert r.session.refresh_token.get_secret_value() != s.refresh_token.get_secret_value()
        assert (await harness.resolve(r.session)).tenant_id == harness.tenant("A")
        await harness.advance(timedelta(seconds=11))
        assert await error_code(harness.refresh(s)) == "auth.refresh_reused"
        assert await error_code(harness.refresh(r.session)) == "auth.refresh_invalid"

    async def test_refresh_reuse_also_revokes_access_tokens_the_family_issued(
        self, harness: M01Harness
    ) -> None:
        await harness.member("ana@example.com", "A", "builder")
        await harness.member("ana@example.com", "B", "builder")
        stolen = await harness.login("ana@example.com", tenant="A")
        switched = await harness.switch(stolen, tenant="B")
        rotated = (await harness.refresh(stolen)).session
        other = await harness.login("ana@example.com", tenant="A")  # another family, same user
        for s in (stolen, switched, rotated, other):
            await harness.resolve(s)
        await harness.advance(timedelta(seconds=11))
        assert await error_code(harness.refresh(stolen)) == "auth.refresh_reused"
        for s in (stolen, switched, rotated):
            assert await error_code(harness.resolve(s)) == "auth.unauthenticated"
        assert (await harness.resolve(other)).tenant_id == harness.tenant("A")

    async def test_refresh_ignores_any_access_token_sent_with_it(self, harness: M01Harness) -> None:
        await harness.member("ana@example.com", "A", "builder")
        await harness.member("bo@example.com", "B", "builder")
        ana, bo = await harness.login("ana@example.com"), await harness.login("bo@example.com")
        ana_id = (await harness.resolve(ana)).actor.id
        live_bo = await harness.login("bo@example.com")
        await harness.logout(bo)  # bo's first access token is now revoked
        for sent in (live_bo.access_token, bo.access_token, SecretStr("not-a-token"), None):
            ana = (await harness.refresh(ana, access_token=sent)).session
            ctx = await harness.resolve(ana)  # the cookie's family: ana in A, whatever was sent
            assert (ctx.tenant_id, ctx.actor.id) == (harness.tenant("A"), ana_id)
        refused = harness.refresh(bo, access_token=ana.access_token)  # the cookie decides
        assert await error_code(refused) == "auth.refresh_invalid"

    async def test_session_and_cookie_from_different_families(self, harness: M01Harness) -> None:
        await harness.user("ana@example.com", two_factor=True)
        await harness.member("ana@example.com", "A", "builder")
        await harness.member("ana@example.com", "B", "builder")
        first = await harness.login("ana@example.com")
        await harness.advance(timedelta(seconds=30))  # each login uses one step's code
        second = await harness.login("ana@example.com")
        mixed = Session(first.access_token, second.refresh_token)
        await harness.advance(timedelta(seconds=30))
        code = harness.totp("ana@example.com")
        assert await error_code(harness.switch(mixed, "B")) == "auth.refresh_invalid"
        assert await error_code(harness.step_up(mixed, code)) == "auth.refresh_invalid"
        matched = await harness.login("ana@example.com")  # same family: both still work
        await harness.switch(matched, "B")
        await harness.advance(timedelta(seconds=30))  # the login used this step's code
        await harness.step_up(matched, harness.totp("ana@example.com"))
        await harness.logout(mixed)  # refuses nothing: revokes the access token and the family
        assert await error_code(harness.resolve(first)) == "auth.unauthenticated"
        assert await error_code(harness.resolve(second)) == "auth.unauthenticated"
        assert await error_code(harness.refresh(second)) == "auth.refresh_invalid"
        assert (await harness.resolve(matched)).tenant_id == harness.tenant("A")
        # Different users: logout still refuses nothing and revokes both halves.
        await harness.member("bo@example.com", "A", "builder")
        bo = await harness.login("bo@example.com")
        await harness.logout(Session(matched.access_token, bo.refresh_token))
        assert await error_code(harness.resolve(matched)) == "auth.unauthenticated"
        assert await error_code(harness.refresh(bo)) == "auth.refresh_invalid"
        assert await error_code(harness.resolve(bo)) == "auth.unauthenticated"

    async def test_refresh_grace_returns_access_token_sets_no_cookie_and_is_logged(
        self, harness: M01Harness
    ) -> None:
        await harness.member("ana@example.com", "A", "builder")
        s = await harness.login("ana@example.com")
        rotated = await harness.http("refreshSession", session=s)
        assert rotated.status == 200 and rotated.set_cookies
        before = await harness.counter("refresh_grace_hits")
        grace = await harness.http("refreshSession", session=s)  # the previous token, within 10 s
        assert grace.status == 200 and grace.body.get("access_token")
        assert grace.set_cookies == ()
        assert await harness.counter("refresh_grace_hits") == before + 1

    async def test_second_grace_hit_revokes_family(self, harness: M01Harness) -> None:
        await harness.member("ana@example.com", "A", "builder")
        s = await harness.login("ana@example.com")
        successor = await harness.refresh(s)
        first_hit = await harness.refresh(s)
        assert not first_hit.rotated
        assert (await harness.resolve(first_hit.session)).tenant_id == harness.tenant("A")
        assert await error_code(harness.refresh(s)) == "auth.refresh_reused"
        assert await error_code(harness.refresh(successor.session)) == "auth.refresh_invalid"
        for minted in (first_hit.session, successor.session):
            assert await error_code(harness.resolve(minted)) == "auth.unauthenticated"

    async def test_refresh_keeps_original_auth_time(self, harness: M01Harness) -> None:
        await harness.member("ana@example.com", "A", "builder")
        s = await harness.login("ana@example.com")
        login_time = await harness.auth_time(s)
        await harness.advance(timedelta(minutes=10))
        later = (await harness.refresh(s)).session
        assert await harness.auth_time(later) == login_time
        await harness.advance(timedelta(days=5))
        latest = (await harness.refresh(later)).session
        assert await harness.auth_time(latest) == login_time
        assert harness.now() - login_time > timedelta(days=5)

    async def test_each_cookie_endpoint_refuses_wrong_origin(self, harness: M01Harness) -> None:
        await harness.member("ana@example.com", "A", "owner")
        for operation in sorted(COOKIE_GUARDED_OPERATIONS):
            s = await harness.login("ana@example.com")
            reply = await harness.http(
                operation, session=s, headers={"Origin": "https://evil.example", "X-OAF-Auth": "1"}
            )
            assert (operation, reply.error_code) == (operation, "auth.origin_refused")

    async def test_each_cookie_endpoint_refuses_missing_auth_header(
        self, harness: M01Harness
    ) -> None:
        await harness.member("ana@example.com", "A", "owner")
        for operation in sorted(COOKIE_GUARDED_OPERATIONS):
            s = await harness.login("ana@example.com")
            reply = await harness.http(operation, session=s, headers={"X-OAF-Auth": ""})
            assert (operation, reply.error_code) == (operation, "auth.auth_header_required")

    async def test_plain_http_origin_uses_oaf_refresh_without_secure(
        self, harness: M01Harness
    ) -> None:
        await harness.user("ana@example.com")
        await harness.member("ana@example.com", "A", "builder")
        await harness.set_api_origin("http://10.0.0.5:8000")
        reply = await harness.http(
            "loginWithPassword", body={"email": "ana@example.com", "password": PASSWORD}
        )
        assert reply.set_cookies == (Cookie(name="oaf_refresh", secure=False),)

    async def test_refresh_refused_after_7_days_idle_and_30_days_absolute(
        self, harness: M01Harness
    ) -> None:
        await harness.member("ana@example.com", "A", "builder")
        idle = await harness.login("ana@example.com")
        active = await harness.login("ana@example.com")
        for _ in range(4):  # day 24: still inside the absolute limit
            await harness.advance(timedelta(days=6))
            active = (await harness.refresh(active)).session
        assert await error_code(harness.refresh(idle)) == "auth.refresh_invalid"  # 24 days idle
        fresh = await harness.login("ana@example.com")
        await harness.advance(timedelta(days=6, seconds=1))  # 30 days and 1 s after the login
        assert await error_code(harness.refresh(active)) == "auth.refresh_invalid"
        assert (await harness.refresh(fresh)).rotated  # 6 days idle: still good
        await harness.advance(timedelta(days=7, seconds=1))
        assert await error_code(harness.refresh(fresh)) == "auth.refresh_invalid"

    async def test_logout_revokes_its_refresh_family_and_access_token(
        self, harness: M01Harness
    ) -> None:
        await harness.member("ana@example.com", "A", "builder")
        s, other = await harness.login("ana@example.com"), await harness.login("ana@example.com")
        await harness.logout(s)
        assert await error_code(harness.resolve(s)) == "auth.unauthenticated"
        assert await error_code(harness.refresh(s)) == "auth.refresh_invalid"
        assert (await harness.resolve(other)).tenant_id == harness.tenant("A")
        assert (await harness.refresh(other)).rotated

    async def test_totp_code_for_used_step_refused(self, harness: M01Harness) -> None:
        await harness.user("ana@example.com", two_factor=True)
        await harness.member("ana@example.com", "A", "builder")
        code = harness.totp("ana@example.com")
        first = await harness.login_with_password("ana@example.com", PASSWORD)
        assert first.attempt_id is not None and first.session is None
        await harness.complete_second_factor(first.attempt_id, code)
        again = await harness.login_with_password("ana@example.com", PASSWORD)
        assert again.attempt_id is not None
        replay = harness.complete_second_factor(again.attempt_id, code)
        assert await error_code(replay) == "auth.second_factor_invalid"
        await harness.advance(timedelta(seconds=30))
        await harness.complete_second_factor(again.attempt_id, harness.totp("ana@example.com"))

    async def test_totp_seed_sealed_and_bound_to_its_user(self, harness: M01Harness) -> None:
        await harness.user("ana@example.com", two_factor=True)
        await harness.user("bo@example.com", two_factor=True)
        await harness.member("bo@example.com", "A", "builder")
        seed = await harness.totp_seed("ana@example.com")
        assert len(seed) >= 16 and seed not in await harness.stored_totp("ana@example.com")
        ana_code = harness.totp("ana@example.com")
        await harness.move_totp("ana@example.com", "bo@example.com")
        attempt = await harness.login_with_password("bo@example.com", PASSWORD)
        assert attempt.attempt_id is not None
        moved = harness.complete_second_factor(attempt.attempt_id, ana_code)
        assert await error_code(moved) == "auth.second_factor_invalid"

    async def test_failed_login_counted_and_written_to_installation_stream_only(
        self, harness: M01Harness
    ) -> None:
        await harness.member("ana@example.com", "A", "builder")
        await harness.login("ana@example.com")
        entries = await harness.audit()
        assert any(e.scope == "tenant" and e.tenant_id == harness.tenant("A") for e in entries)
        count = await harness.counter("failed_logins")
        wrong = "planted-wrong-password"
        refused = harness.login_with_password("ana@example.com", wrong)
        assert await error_code(refused) == "auth.invalid_credentials"
        new = (await harness.audit())[len(entries) :]
        assert [e.scope for e in new] == ["installation"] and new[0].tenant_id is None
        assert wrong not in new[0].text and "ana@example.com" not in new[0].text
        assert await harness.counter("failed_logins") == count + 1

    async def test_provider_callback_sets_no_cookie(self, harness: M01Harness) -> None:
        await harness.member("ana@example.com", "A", "builder")
        reply = await harness.http("handleProviderCallback", body={"email": "ana@example.com"})
        assert reply.status == 302 and reply.set_cookies == ()

    async def test_handoff_code_refused_on_reuse_after_60s_without_and_with_wrong_verifier(
        self, harness: M01Harness
    ) -> None:
        await harness.member("ana@example.com", "A", "builder")
        code = await harness.handoff("ana@example.com", "v-1")
        await harness.complete_login(code, "v-1")
        assert await error_code(harness.complete_login(code, "v-1")) == "auth.handoff_invalid"
        late = await harness.handoff("ana@example.com", "v-2")
        await harness.advance(timedelta(seconds=61))
        assert await error_code(harness.complete_login(late, "v-2")) == "auth.handoff_invalid"
        bare = await harness.handoff("ana@example.com", "v-3")
        assert await error_code(harness.complete_login(bare, "")) == "auth.verifier_mismatch"
        other = await harness.handoff("ana@example.com", "v-4")
        assert await error_code(harness.complete_login(other, "v-5")) == "auth.verifier_mismatch"

    async def test_switch_into_two_factor_tenant_requires_step_up(
        self, harness: M01Harness
    ) -> None:
        await harness.member("ana@example.com", "A", "builder")
        await harness.member("ana@example.com", "P", "owner")
        await harness.member("ana@example.com", "T", "viewer")
        await harness.set_tenant("P", is_publisher=True)
        await harness.set_tenant("T", require_two_factor=True)
        before = await harness.login("ana@example.com", tenant="A")  # no factor in this family
        enrolling = await harness.login("ana@example.com", tenant="A")
        enrollment = await harness.start_two_factor(enrolling)
        await harness.confirm_two_factor(enrolling, enrollment, harness.totp("ana@example.com"))
        for tenant in ("P", "T"):
            assert await error_code(harness.switch(before, tenant)) == "auth.step_up_required"
            assert (await harness.resolve(await harness.switch(enrolling, tenant))).tenant_id
        await harness.advance(timedelta(seconds=30))
        await harness.step_up(before, harness.totp("ana@example.com"))
        assert (await harness.resolve(await harness.switch(before, "T"))).tenant_id == (
            harness.tenant("T")
        )

    async def test_step_up_valid_code_succeeds_wrong_code_refused(
        self, harness: M01Harness
    ) -> None:
        await harness.member("ana@example.com", "A", "builder")
        await harness.member("ana@example.com", "T", "viewer")
        await harness.set_tenant("T", require_two_factor=True)
        before = await harness.login("ana@example.com", tenant="A")
        enrolling = await harness.login("ana@example.com", tenant="A")
        enrollment = await harness.start_two_factor(enrolling)
        await harness.confirm_two_factor(enrolling, enrollment, harness.totp("ana@example.com"))
        await harness.advance(timedelta(seconds=30))
        wrong = "000000" if harness.totp("ana@example.com") != "000000" else "111111"
        assert await error_code(harness.step_up(before, wrong)) == "auth.second_factor_invalid"
        assert await error_code(harness.switch(before, "T")) == "auth.step_up_required"
        await harness.step_up(before, harness.totp("ana@example.com"))
        await harness.switch(before, "T")

    async def test_forwarded_proto_does_not_drop_secure_cookie(self, harness: M01Harness) -> None:
        await harness.member("ana@example.com", "A", "builder")
        await harness.set_api_origin("https://api.example.com")
        reply = await harness.http(
            "loginWithPassword",
            headers={"X-Forwarded-Proto": "http"},
            body={"email": "ana@example.com", "password": PASSWORD},
        )
        assert reply.set_cookies == (Cookie(name="__Secure-oaf_refresh", secure=True),)

    async def test_mint_session_refuses_non_member_tenant(self, harness: M01Harness) -> None:
        user_id = await harness.user("ana@example.com")
        await harness.member("ana@example.com", "A", "builder")
        await harness.member("bo@example.com", "B", "owner")
        mint = "SELECT oaf.mint_session(:user, :hash, :tenant)"
        member = {"user": user_id, "hash": _sha256("planted-a"), "tenant": harness.tenant("A")}
        assert await refusal(harness, "oaf_auth", [(mint, member)]) is None
        other = {"user": user_id, "hash": _sha256("planted-b"), "tenant": harness.tenant("B")}
        refused = await refusal(harness, "oaf_auth", [(mint, other)])
        assert refused is not None and not refused.privilege

    async def test_app_role_cannot_call_mint_session(self, harness: M01Harness) -> None:
        user_id = await harness.user("ana@example.com")
        await harness.member("ana@example.com", "A", "builder")
        params = {"user": user_id, "hash": _sha256("planted"), "tenant": harness.tenant("A")}
        mint = "SELECT oaf.mint_session(:user, :hash, :tenant)"
        for role in ("oaf_app", "oaf_worker"):
            refused = await refusal(harness, role, [(mint, params)])
            assert refused is not None and refused.privilege, role
        assert await refusal(harness, "oaf_auth", [(mint, params)]) is None

    async def test_broker_token_refused_by_platform_api(self, harness: M01Harness) -> None:
        session = await harness.bearer("session", "A")
        assert (await harness.resolve_bearer(session)).tenant_id == harness.tenant("A")
        broker = await harness.bearer("broker", "A")
        assert await error_code(harness.resolve_bearer(broker)) == "auth.unauthenticated"

    # --- Accounts and sign-up ---------------------------------------------------------------------

    async def test_sign_up_invite_only_by_default_on_self_hosted(self, harness: M01Harness) -> None:
        assert await error_code(harness.sign_up("ana@example.com")) == "auth.signup_closed"
        await harness.set_sign_up_policy("open")
        assert await harness.sign_up("ana@example.com") == "sent"

    async def test_open_sign_up_limited_to_email_domains(self, harness: M01Harness) -> None:
        await harness.set_sign_up_policy("open", ["example.com"])
        refused = harness.sign_up("ana@other.example.org")
        assert await error_code(refused) == "auth.signup_domain_not_allowed"
        assert await harness.sign_up("bo@example.com") == "sent"

    async def test_sign_up_creates_personal_tenant_unless_invited(
        self, harness: M01Harness
    ) -> None:
        await harness.member("owner@example.com", "A", "owner")
        await harness.set_sign_up_policy("open")
        await harness.sign_up("ana@example.com")
        token = harness.emailed_token("ana@example.com", "verify_email")
        assert token is not None
        workspace = await harness.confirm_email(token)
        assert workspace is not None
        ana = await harness.memberships(await harness.login("ana@example.com"))
        assert [(m.membership_id, m.role) for m in ana] == [(workspace.membership_id, "owner")]
        assert ana[0].tenant_id != harness.tenant("A")

        invitation = await harness.invite("bo@example.com", "builder", tenant="A")
        await harness.sign_up("bo@example.com", invitation_token=invitation.token)
        bo_token = harness.emailed_token("bo@example.com", "verify_email")
        assert bo_token is not None and await harness.confirm_email(bo_token) is None
        bo = await harness.memberships(await harness.login("bo@example.com"))
        assert [(m.tenant_id, m.role) for m in bo] == [(harness.tenant("A"), "builder")]

    async def test_password_login_needs_verified_email(self, harness: M01Harness) -> None:
        await harness.set_sign_up_policy("open")
        await harness.sign_up("ana@example.com")
        refused = harness.login_with_password("ana@example.com", PASSWORD)
        assert await error_code(refused) == "auth.email_not_verified"
        token = harness.emailed_token("ana@example.com", "verify_email")
        assert token is not None
        await harness.confirm_email(token)
        assert (await harness.login_with_password("ana@example.com", PASSWORD)).session

    async def test_invitation_refused_at_seven_days_plus_one_second(
        self, harness: M01Harness
    ) -> None:
        early = await harness.invite("ana@example.com", role="builder")
        inv = await harness.invite("bo@example.com", role="builder")
        await harness.advance(timedelta(days=7))
        await harness.accept(early)  # exactly seven days: still valid
        await harness.advance(timedelta(seconds=1))
        assert await error_code(harness.accept(inv)) == "auth.invitation_expired"

    async def test_invitation_and_reset_return_link_when_email_not_configured(
        self, harness: M01Harness
    ) -> None:
        await harness.member("owner@example.com", "A", "owner")
        owner = await harness.member_context("owner@example.com", "A")
        bo = await harness.member("bo@example.com", "A", "builder")
        await harness.set_email_configured(False)
        inv = await harness.invite("ana@example.com", "viewer")
        assert inv.link is not None
        assert await harness.accept(inv)
        reset = await harness.reset_link(owner, bo)
        assert reset.link is not None and not reset.sent
        await harness.set_email_configured(True)
        assert (await harness.invite("cy@example.com", "viewer")).link is None
        sent = await harness.reset_link(owner, bo)
        assert sent.link is None and sent.sent
        assert harness.emailed_token("bo@example.com", "reset_password") is not None

    async def _refused_reset(
        self, harness: M01Harness, caller: TenantContext, target: str, email: str, code: str
    ) -> None:
        """The refusal sends no email (delivery on: a missing check would send one) and returns
        no link (delivery off: a missing check would return one). Delivery ends off."""
        await harness.set_email_configured(True)
        assert await error_code(harness.reset_link(caller, target)) == code
        assert harness.emailed_token(email, "reset_password") is None
        await harness.set_email_configured(False)
        assert await error_code(harness.reset_link(caller, target)) == code

    async def test_reset_link_refused_for_member_of_another_tenant(
        self, harness: M01Harness
    ) -> None:
        await harness.member("owner@example.com", "A", "owner")
        owner = await harness.member_context("owner@example.com", "A")
        shared = await harness.member("shared@example.com", "A", "builder")
        alone = await harness.member("alone@example.com", "A", "builder")
        await harness.member("shared@example.com", "B", "owner")  # the same user, another tenant
        await self._refused_reset(
            harness, owner, shared, "shared@example.com", "auth.reset_link_not_allowed"
        )
        # The control: the same call for a member of this tenant alone is allowed.
        assert (await harness.reset_link(owner, alone)).link is not None

    async def test_reset_link_refused_for_operator_or_two_factor_user(
        self, harness: M01Harness
    ) -> None:
        await harness.member("owner@example.com", "A", "owner")
        owner = await harness.member_context("owner@example.com", "A")
        await harness.user("op@example.com", operator=True, two_factor=True)
        operator = await harness.member("op@example.com", "A", "viewer")
        await harness.user("plain-op@example.com", operator=True)
        plain_operator = await harness.member("plain-op@example.com", "A", "viewer")
        await harness.user("tf@example.com", two_factor=True)
        enrolled = await harness.member("tf@example.com", "A", "viewer")
        free = await harness.member("free@example.com", "A", "viewer")
        for target, email in (
            (operator, "op@example.com"),
            (plain_operator, "plain-op@example.com"),
            (enrolled, "tf@example.com"),
        ):
            await self._refused_reset(harness, owner, target, email, "auth.reset_link_not_allowed")
        assert (await harness.reset_link(owner, free)).link is not None

    async def test_reset_link_requires_strictly_lower_role(self, harness: M01Harness) -> None:
        owner_id = await harness.member("owner@example.com", "A", "owner")
        owner = await harness.member_context("owner@example.com", "A")
        admin_id = await harness.member("admin@example.com", "A", "admin")
        admin = await harness.member_context("admin@example.com", "A")
        other_owner = await harness.member("owner2@example.com", "A", "owner")
        other_admin = await harness.member("admin2@example.com", "A", "admin")
        builder = await harness.member("bo@example.com", "A", "builder")
        await harness.set_email_configured(False)  # so an allowed call returns its link
        # An owner may reset an admin, and anyone below; not another owner or themselves.
        assert (await harness.reset_link(owner, admin_id)).link is not None
        assert (await harness.reset_link(owner, builder)).link is not None
        await self._refused_reset(
            harness, owner, other_owner, "owner2@example.com", "auth.role_too_high"
        )
        await self._refused_reset(
            harness, owner, owner_id, "owner@example.com", "auth.role_too_high"
        )
        # An admin may reset a builder, not an admin or an owner.
        assert (await harness.reset_link(admin, builder)).link is not None
        await self._refused_reset(
            harness, admin, other_admin, "admin2@example.com", "auth.role_too_high"
        )
        await self._refused_reset(
            harness, admin, owner_id, "owner@example.com", "auth.role_too_high"
        )

    async def test_password_reset_request_reveals_no_account(self, harness: M01Harness) -> None:
        await harness.member("ana@example.com", "A", "builder")
        # The same answer either way: accepted, nothing returned.
        assert await error_code(harness.request_password_reset("ana@example.com")) is None
        assert await error_code(harness.request_password_reset("nobody@example.com")) is None
        assert harness.emailed_token("ana@example.com", "reset_password") is not None
        assert harness.emailed_token("nobody@example.com", "reset_password") is None

    async def test_password_reset_revokes_sessions(self, harness: M01Harness) -> None:
        await harness.member("ana@example.com", "A", "builder")
        s = await harness.login("ana@example.com")
        await harness.request_password_reset("ana@example.com")
        token = harness.emailed_token("ana@example.com", "reset_password")
        assert token is not None
        await harness.resolve(s)
        await harness.confirm_password_reset(token, "planted-new-password-2")
        assert await error_code(harness.resolve(s)) == "auth.unauthenticated"
        assert await error_code(harness.refresh(s)) == "auth.refresh_invalid"
        old = harness.login_with_password("ana@example.com", PASSWORD)
        assert await error_code(old) == "auth.invalid_credentials"
        assert (
            await harness.login_with_password("ana@example.com", "planted-new-password-2")
        ).session

    async def test_two_factor_required_for_operator_and_publisher_owners(
        self, harness: M01Harness
    ) -> None:
        await harness.user("op@example.com", operator=True, two_factor=True)
        await harness.member("op@example.com", "A", "viewer")
        await harness.user("owner@example.com", two_factor=True)
        await harness.member("owner@example.com", "P", "owner")
        await harness.user("admin@example.com", two_factor=True)
        await harness.member("admin@example.com", "P", "admin")
        await harness.set_tenant("P", is_publisher=True)
        for email in ("op@example.com", "owner@example.com"):
            outcome = await harness.login_with_password(email, PASSWORD)
            assert outcome.session is None and outcome.attempt_id is not None
        owner = await harness.login("owner@example.com")
        admin = await harness.login("admin@example.com")
        await harness.advance(timedelta(seconds=30))
        removal = harness.remove_two_factor(owner, harness.totp("owner@example.com"))
        assert await error_code(removal) == "auth.two_factor_required_for_role"
        await harness.remove_two_factor(admin, harness.totp("admin@example.com"))  # optional

    async def test_remove_two_factor_refused_for_operator(self, harness: M01Harness) -> None:
        await harness.user("op@example.com", operator=True, two_factor=True)
        await harness.member("op@example.com", "A", "viewer")
        await harness.user("ana@example.com", two_factor=True)
        await harness.member("ana@example.com", "A", "builder")
        op, ana = await harness.login("op@example.com"), await harness.login("ana@example.com")
        await harness.advance(timedelta(seconds=30))
        removal = harness.remove_two_factor(op, harness.totp("op@example.com"))
        assert await error_code(removal) == "auth.two_factor_required_for_role"
        await harness.remove_two_factor(ana, harness.totp("ana@example.com"))
        assert not (await harness.current_user(ana))["two_factor_enrolled"]
        assert (await harness.current_user(op))["two_factor_enrolled"]

    async def test_restore_session_endpoint_owner_only_within_grace(
        self, harness: M01Harness
    ) -> None:
        people: tuple[tuple[str, Role], ...] = (
            ("ana@example.com", "owner"),
            ("bo@example.com", "admin"),
        )
        for email, role in people:
            await harness.member(email, "H", "viewer")
            await harness.member(email, "D", role)
            await harness.member(email, "A", role)
        await harness.set_tenant(
            "D", state="deleted", purge_after=harness.now() + timedelta(days=30)
        )
        ana = await harness.login("ana@example.com", tenant="H")
        bo = await harness.login("bo@example.com", tenant="H")
        restored = await harness.restore_session(ana, "D")
        assert (await harness.resolve(restored)).tenant_id == harness.tenant("D")
        assert await error_code(harness.restore_session(bo, "D")) == "auth.restore_not_allowed"
        assert await error_code(harness.restore_session(ana, "A")) == "tenant.invalid_state"
        await harness.advance(timedelta(days=30, seconds=1))
        ana = await harness.login("ana@example.com", tenant="H")
        assert await error_code(harness.restore_session(ana, "D")) == "tenant.grace_expired"

    # --- Roles, teams, permission checks ---------------------------------------------------------

    async def test_role_action_table(self, harness: M01Harness) -> None:
        # The suite's planted table first, then the module tables that own real actions (P3-0c:
        # M05's and M06's ``ACTIONS``, declared in their contracts). Each is declared and walked
        # on its own, because the planted table reuses some of their names with other values.
        for table in (ACTIONS, m05_tools.ACTIONS + m06_agents.ACTIONS):
            await harness.declare_actions(table)
            assert {s.name for s in harness.declared_actions()} >= {a.name for a in table}
            for role in ROLE_ORDER:
                for spec in table:  # the expectation comes from the table, not the harness's
                    expected = ROLE_ORDER.index(role) >= ROLE_ORDER.index(spec.min_role)
                    assert (role, spec.name, await harness.allowed(role, spec.name)) == (
                        role,
                        spec.name,
                        expected,
                    )

    async def _members(self, harness: M01Harness, **roles: Role) -> dict[str, TenantContext]:
        await harness.declare_actions(ACTIONS)
        out: dict[str, TenantContext] = {}
        for name, role in roles.items():
            await harness.member(f"{name}@example.com", "A", role)
            out[name] = await harness.member_context(f"{name}@example.com", "A")
        return out

    async def test_admin_sees_everything_in_tenant(self, harness: M01Harness) -> None:
        m = await self._members(harness, maker="builder", other="builder", adm="admin", own="owner")
        agent = _ref("agent", 1)
        await harness.register(m["maker"], agent)
        target = Target(ref=agent)
        assert await harness.can(m["maker"], "agent.edit", target)
        assert not await harness.can(m["other"], "agent.edit", target)
        for name in ("adm", "own"):
            assert await harness.can(m[name], "agent.edit", target)
            assert await harness.can(m[name], "agent.read", target)

    async def test_shareable_target_kept_to_creator_by_default(self, harness: M01Harness) -> None:
        m = await self._members(harness, maker="builder", other="builder", watcher="viewer")
        agent = _ref("agent", 2)
        await harness.register(m["maker"], agent)
        target = Target(ref=agent)
        assert await harness.can(m["maker"], "agent.edit", target)
        assert await harness.can(m["maker"], "agent.read", target)
        assert not await harness.can(m["other"], "agent.read", target)
        assert not await harness.can(m["watcher"], "agent.read", target)

    async def test_team_share_grants_listed_actions_only(self, harness: M01Harness) -> None:
        m = await self._members(harness, maker="builder", inside="builder", outside="builder")
        team = await harness.team("A", "planted-team", ["inside@example.com"])
        agent = _ref("agent", 3)
        await harness.register(m["maker"], agent)
        await harness.share(agent, team, ["agent.read"])
        target = Target(ref=agent)
        assert await harness.can(m["inside"], "agent.read", target)
        assert not await harness.can(m["inside"], "agent.edit", target)
        assert not await harness.can(m["outside"], "agent.read", target)

    async def test_builder_can_use_connection_without_seeing_settings(
        self, harness: M01Harness
    ) -> None:
        m = await self._members(harness, adm="admin", dev="builder")
        connection = _ref("connection", 4)
        await harness.register(m["adm"], connection)
        await harness.share(connection, m["dev"].actor.id, ["connection.use"])
        target = Target(ref=connection)
        assert await harness.can(m["dev"], "connection.use", target)
        assert not await harness.can(m["dev"], "connection.read", target)
        assert await harness.can(m["adm"], "connection.read", target)

    async def test_run_visible_to_parent_viewers_starter_and_admins(
        self, harness: M01Harness
    ) -> None:
        m = await self._members(
            harness,
            maker="builder",
            reader="viewer",
            starter="operator",
            adm="admin",
            other="viewer",
        )
        agent = _ref("agent", 5)
        await harness.register(m["maker"], agent)
        await harness.share(agent, m["reader"].actor.id, ["agent.read"])
        run = Target(ref=_ref("run", 6), parents=(agent,), started_by=m["starter"].actor.id)
        for name in ("reader", "starter", "adm", "maker"):
            assert await harness.can(m[name], "run.read", run), name
        # a parent the caller may not read (its read action needs builder) gives nothing
        workflow = _ref("workflow", 9)
        await harness.register(m["maker"], workflow)
        await harness.share(workflow, m["reader"].actor.id, ["workflow.read"])
        by_workflow = Target(ref=_ref("run", 10), parents=(workflow,))
        assert not await harness.can(m["reader"], "run.read", by_workflow)
        assert await harness.can(m["maker"], "run.read", by_workflow)
        assert not await harness.can(m["other"], "run.read", run)

    async def test_child_run_visible_through_parent(self, harness: M01Harness) -> None:
        m = await self._members(harness, starter="operator", reader="viewer", other="viewer")
        parent = _ref("run", 7)
        await harness.register(m["starter"], parent)
        child = Target(ref=_ref("run", 8), parents=(parent,))
        assert await harness.can(m["starter"], "run.read", child)
        assert not await harness.can(m["reader"], "run.read", child)
        await harness.share(parent, m["reader"].actor.id, ["run.read"])
        assert await harness.can(m["reader"], "run.read", child)
        assert not await harness.can(m["other"], "run.read", child)
        # ``parents`` is the owning module's full, flat ancestor chain: any listed ancestor the
        # caller may read admits it, and an ancestor left off the list is never looked up.
        agent = _ref("agent", 11)
        await harness.register(m["starter"], agent)
        await harness.share(agent, m["other"].actor.id, ["agent.read"])
        unlisted = Target(ref=_ref("run", 12), parents=(child.ref, parent))
        assert not await harness.can(m["other"], "run.read", unlisted)
        grandchild = Target(ref=_ref("run", 12), parents=(child.ref, parent, agent))
        assert await harness.can(m["other"], "run.read", grandchild)
        await harness.member("none@example.com", "A", "viewer")
        nobody = await harness.member_context("none@example.com", "A")
        assert not await harness.can(nobody, "run.read", grandchild)

    async def test_role_cannot_be_granted_above_own(self, harness: M01Harness) -> None:
        await harness.member("adm@example.com", "A", "admin")
        await harness.member("owner@example.com", "A", "owner")
        bo = await harness.member("bo@example.com", "A", "builder")
        adm = await harness.member_context("adm@example.com", "A")
        late = harness.now() + timedelta(days=30)
        assert await error_code(harness.invite("x@example.com", "owner", by=adm)) == (
            "auth.role_too_high"
        )
        assert await error_code(harness.update_role(adm, bo, "owner")) == "auth.role_too_high"
        assert await error_code(harness.create_api_key(adm, "owner", late)) == "auth.role_too_high"
        await harness.invite("y@example.com", "admin", by=adm)
        await harness.update_role(adm, bo, "admin")
        await harness.create_api_key(adm, "admin", late)

    async def test_last_owner_cannot_be_removed_or_demoted(self, harness: M01Harness) -> None:
        sole = await harness.member("owner@example.com", "A", "owner")
        owner = await harness.member_context("owner@example.com", "A")
        assert await error_code(harness.update_role(owner, sole, "admin")) == "auth.last_owner"
        assert await error_code(harness.remove_member(owner, sole)) == "auth.last_owner"
        await harness.member("second@example.com", "A", "owner")
        await harness.update_role(owner, sole, "admin")

    async def test_suspended_tenant_allows_owner_reads_only(self, harness: M01Harness) -> None:
        await harness.declare_actions(ACTIONS)
        await harness.member("owner@example.com", "A", "owner")
        await harness.member("adm@example.com", "A", "admin")
        owner, adm = (
            await harness.login("owner@example.com"),
            await harness.login("adm@example.com"),
        )
        assert await harness.can(await harness.resolve(owner), "tenant.settings")
        await harness.set_tenant("A", state="suspended")
        ctx = await harness.resolve(owner)
        assert await harness.can(ctx, "agent.read")
        assert not await harness.can(ctx, "tenant.settings")
        assert not await harness.can(ctx, "agent.edit")
        assert await error_code(harness.resolve(adm)) == "tenant.suspended"

    # --- API keys and operator ---------------------------------------------------------------

    async def test_api_key_scope_narrows_never_widens(self, harness: M01Harness) -> None:
        """Phase 5: ``allowed = role ∩ scope``. A table over every role and every declared
        action, with a scope naming **all** of them — owner-only ones included.

        The property is not "the scope works" but "the scope cannot widen": for every role, a key
        whose scope names everything must allow **exactly** what a key of that role with no scope
        allows, and never more. A scope that admitted one extra action would be a key escalating
        itself past the role it was issued with.
        """
        await harness.declare_actions(ACTIONS)
        await harness.member("owner@example.com", "A", "owner")
        owner = await harness.member_context("owner@example.com", "A")
        late = harness.now() + timedelta(days=1)
        every = frozenset(spec.name for spec in ACTIONS)
        for role in ROLE_ORDER:
            _, plain = await harness.create_api_key(owner, role, late)
            _, scoped = await harness.create_api_key(
                owner, role, late, scope=ApiKeyScope(actions=every)
            )
            for spec in ACTIONS:
                allowed_plain = await harness.allows(plain, spec.name)
                allowed_scoped = await harness.allows(scoped, spec.name)
                assert allowed_scoped == allowed_plain, (
                    f"{role} key with an all-actions scope disagrees with the same role "
                    f"unscoped on {spec.name}: scoped={allowed_scoped} plain={allowed_plain}"
                )
                # And the role is still the ceiling, whatever the scope said.
                if ROLE_ORDER.index(role) < ROLE_ORDER.index(spec.min_role):
                    assert not allowed_scoped, (
                        f"{role} key was allowed {spec.name}, which needs {spec.min_role}"
                    )

        # The half the "never widens" property cannot see: an implementation that **ignores**
        # scopes satisfies everything above, because an all-actions scope and no scope permit the
        # same things. So narrow one to a single action and require the others to be refused,
        # for every role that could otherwise reach them.
        one = min(ACTIONS, key=lambda s: ROLE_ORDER.index(s.min_role))
        for role in ROLE_ORDER:
            _, narrow = await harness.create_api_key(
                owner, role, late, scope=ApiKeyScope(actions=frozenset({one.name}))
            )
            assert await harness.allows(narrow, one.name) == (
                ROLE_ORDER.index(role) >= ROLE_ORDER.index(one.min_role)
            ), f"{role} key scoped to {one.name} disagrees with its role on that action"
            for spec in ACTIONS:
                if spec.name != one.name:
                    assert not await harness.allows(narrow, spec.name), (
                        f"{role} key scoped to {one.name} alone was allowed {spec.name}: "
                        "the scope is not narrowing"
                    )

    async def test_lowered_api_key_role_applies_at_once(self, harness: M01Harness) -> None:
        await harness.declare_actions(ACTIONS)
        await harness.member("owner@example.com", "A", "owner")
        owner = await harness.member_context("owner@example.com", "A")
        info, value = await harness.create_api_key(
            owner, "admin", harness.now() + timedelta(days=1)
        )
        key = await harness.resolve_bearer(value)
        assert await harness.can(key, "tenant.settings")
        await harness.update_api_key(owner, info.api_key_id, "viewer")
        assert not await harness.can(key, "tenant.settings")
        assert await harness.can(key, "agent.read")

    async def test_api_key_value_never_returned_after_creation(self, harness: M01Harness) -> None:
        await harness.member("owner@example.com", "A", "owner")
        owner = await harness.member_context("owner@example.com", "A")
        info, value = await harness.create_api_key(
            owner, "builder", harness.now() + timedelta(days=1)
        )
        listed = await harness.list_api_keys(owner)
        assert [k.api_key_id for k in listed] == [info.api_key_id]
        assert value.get_secret_value() not in repr(listed)
        assert (await harness.resolve_bearer(value)).actor.id == info.api_key_id

    async def test_run_delegation_and_job_credentials_cannot_mint_keys(
        self, harness: M01Harness
    ) -> None:
        late = harness.now() + timedelta(days=1)
        await harness.member("owner@example.com", "A", "owner")
        owner = await harness.member_context("owner@example.com", "A")
        await harness.create_api_key(owner, "viewer", late)
        kinds: tuple[CredentialKind, ...] = ("run", "delegation", "job")
        for kind in kinds:
            ctx = await harness.context("A", kind)
            code = await error_code(harness.create_api_key(ctx, "viewer", late))
            assert (kind, code) == (kind, "auth.credential_kind_not_accepted")

    async def test_expired_api_key_refused(self, harness: M01Harness) -> None:
        await harness.member("owner@example.com", "A", "owner")
        owner = await harness.member_context("owner@example.com", "A")
        _, value = await harness.create_api_key(owner, "viewer", harness.now() + timedelta(hours=1))
        assert (await harness.resolve_bearer(value)).tenant_id == harness.tenant("A")
        await harness.advance(timedelta(hours=1, seconds=1))
        assert await error_code(harness.resolve_bearer(value)) == "auth.unauthenticated"

    async def test_operator_forbidden_in_tenant_without_membership(
        self, harness: M01Harness
    ) -> None:
        await harness.declare_actions(ACTIONS)
        await harness.user("op@example.com", operator=True, two_factor=True)
        await harness.member("op@example.com", "A", "viewer")
        await harness.member("owner@example.com", "B", "owner")
        op = await harness.login("op@example.com")
        ctx = await harness.resolve(op)
        await harness.require_operator(op)
        assert await harness.can(ctx, "agent.read") and not await harness.can(
            ctx, "tenant.settings"
        )
        assert harness.tenant("B") not in {m.tenant_id for m in await harness.memberships(op)}
        assert await error_code(harness.switch(op, "B")) == "auth.membership_not_found"

    async def test_operator_endpoints_need_recent_second_factor(self, harness: M01Harness) -> None:
        await harness.user("op@example.com", operator=True, two_factor=True)
        await harness.member("op@example.com", "A", "owner")
        op = await harness.login("op@example.com")
        await harness.require_operator(op)
        await harness.advance(timedelta(minutes=15, seconds=1))
        op = (await harness.refresh(op)).session
        assert await error_code(harness.require_operator(op)) == "auth.step_up_required"
        await harness.step_up(op, harness.totp("op@example.com"))
        await harness.require_operator(op)

    async def test_enrolment_confirmation_counts_as_recent_second_factor(
        self, harness: M01Harness
    ) -> None:
        setup = await harness.first_admin("op@example.com", "v-1")
        op = await harness.complete_login(setup.handoff_code, "v-1")
        enrollment = await harness.start_two_factor(op)
        await harness.confirm_two_factor(op, enrollment, harness.totp("op@example.com"))
        await harness.require_operator(op)

    async def test_first_admin_session_admitted_only_to_enrolment_until_enrolled(
        self, harness: M01Harness
    ) -> None:
        await harness.declare_actions(ACTIONS)
        setup = await harness.first_admin("op@example.com", "v-1")
        op = await harness.complete_login(setup.handoff_code, "v-1")
        ctx = await harness.resolve(op)
        assert (await harness.current_user(op))["is_operator"]
        refused = "auth.two_factor_enrolment_required"
        assert await error_code(harness.authorize(ctx, "agent.read")) == refused
        assert await error_code(harness.invite("x@example.com", "viewer", by=ctx)) == refused
        assert await error_code(harness.require_operator(op)) == refused
        enrollment = await harness.start_two_factor(op)
        await harness.confirm_two_factor(op, enrollment, harness.totp("op@example.com"))
        await harness.authorize(ctx, "agent.read")
        await harness.invite("x@example.com", "viewer", by=ctx)

    async def test_first_admin_created_once(self, harness: M01Harness) -> None:
        await harness.first_admin("op@example.com", "v-1")
        again = harness.first_admin("op2@example.com", "v-2")
        assert await error_code(again) == "auth.setup_already_done"

    async def test_operator_reset_requires_two_factor_reenrolment(
        self, harness: M01Harness
    ) -> None:
        await harness.user("op@example.com", operator=True, two_factor=True)
        await harness.member("op@example.com", "A", "owner")
        recovery = await harness.reset_operator("op@example.com", "planted-new-password-2", "v-1")
        op = await harness.complete_login(recovery.handoff_code, "v-1")
        assert not (await harness.current_user(op))["two_factor_enrolled"]
        ctx = await harness.resolve(op)
        refused = harness.invite("x@example.com", "viewer", by=ctx)
        assert await error_code(refused) == "auth.two_factor_enrolment_required"
        enrollment = await harness.start_two_factor(op)
        await harness.confirm_two_factor(op, enrollment, harness.totp("op@example.com"))
        await harness.invite("x@example.com", "viewer", by=ctx)

    async def test_operator_reset_revokes_sessions_and_returns_handoff_code(
        self, harness: M01Harness
    ) -> None:
        await harness.user("op@example.com", operator=True, two_factor=True)
        await harness.member("op@example.com", "A", "owner")
        old = await harness.login("op@example.com")
        await harness.resolve(old)
        recovery = await harness.reset_operator("op@example.com", "planted-new-password-2", "v-1")
        assert await error_code(harness.resolve(old)) == "auth.unauthenticated"
        assert await error_code(harness.refresh(old)) == "auth.refresh_invalid"
        new = await harness.complete_login(recovery.handoff_code, "v-1")
        assert (await harness.resolve(new)).actor.id == recovery.user_id
        assert (
            await harness.login_with_password("op@example.com", "planted-new-password-2")
        ).session

    async def test_api_key_can_revoke_and_list_but_not_create_keys(
        self, harness: M01Harness
    ) -> None:
        late = harness.now() + timedelta(days=1)
        await harness.member("owner@example.com", "A", "owner")
        owner = await harness.member_context("owner@example.com", "A")
        _, admin_value = await harness.create_api_key(owner, "admin", late)
        other, other_value = await harness.create_api_key(owner, "viewer", late)
        key = await harness.resolve_bearer(admin_value)
        assert len(await harness.list_api_keys(key)) == 2
        await harness.revoke_api_key(key, other.api_key_id)
        assert await error_code(harness.resolve_bearer(other_value)) == "auth.unauthenticated"
        created = harness.create_api_key(key, "viewer", late)
        assert await error_code(created) == "auth.credential_kind_not_accepted"

    # --- Credentials for runs and internal calls ----------------------------------------------

    async def test_job_credential_admitted_only_for_job_ok_actions(
        self, harness: M01Harness
    ) -> None:
        await harness.declare_actions(ACTIONS)
        job = await harness.context("A", "job")
        assert await harness.can(job, "secret.use")
        for spec in ACTIONS:
            if not spec.job_ok:
                assert not await harness.can(job, spec.name), spec.name

    async def test_directory_reads_admitted_for_job_credential(self, harness: M01Harness) -> None:
        ana = await harness.user("ana@example.com")
        await harness.member("ana@example.com", "A", "owner")
        await harness.member("bo@example.com", "A", "admin")
        await harness.member("vi@example.com", "A", "viewer")
        cy = await harness.user("cy@example.com")
        await harness.member("cy@example.com", "B", "owner")
        job = await harness.context("A", "job")
        notify = await harness.members_with_role(job, ["owner", "admin"])
        assert sorted(c.email for c in notify) == ["ana@example.com", "bo@example.com"]
        described = await harness.describe_users(job, [ana, cy])
        assert [c.user_id for c in described] == [ana]

    async def test_delegation_limited_to_its_actions(self, harness: M01Harness) -> None:
        await harness.declare_actions(ACTIONS)
        await harness.member("pub@example.com", "P", "admin")
        publisher = await harness.member_context("pub@example.com", "P")
        installation = await harness.installation("A", "P")
        await harness.delegation_actions(installation, ["agent.read"])
        value = await harness.mint_delegation(
            publisher,
            installation_id=installation,
            expires_at=harness.now() + timedelta(minutes=15),
        )
        delegation = await harness.resolve_bearer(value)
        assert delegation.tenant_id == harness.tenant("A")
        assert await harness.can(delegation, "agent.read")
        assert not await harness.can(delegation, "agent.edit")
        assert not await harness.can(delegation, "tenant.settings")

    async def test_disallowed_credential_kind_refused_before_any_data_query(
        self, harness: M01Harness
    ) -> None:
        await harness.member("owner@example.com", "A", "owner")
        job = await harness.bearer("job", "A")
        before = await harness.statement_count()
        reply = await harness.http(
            "createApiKey", headers={"Authorization": f"Bearer {job.get_secret_value()}"}
        )
        assert reply.error_code == "auth.credential_kind_not_accepted"
        assert await harness.statement_count() == before

    async def test_forwarded_pair_never_logged_or_kept_after_call(
        self, harness: M01Harness
    ) -> None:
        await harness.member("ana@example.com", "A", "builder")
        s = await harness.login("ana@example.com")
        ctx = await harness.resolve(s)
        await harness.http("listMembers", session=s)
        assert ctx.credential_hash.get_secret_value() not in harness.logs()
        assert s.access_token.get_secret_value() not in harness.logs()

    async def test_concurrent_logins_in_different_tenants_never_cross(
        self, harness: M01Harness
    ) -> None:
        for label in ("A", "B"):
            await harness.member(f"user-{label}@example.com", label, "builder")
            await harness.plant_row(label)
        labels = ["A", "B"] * 10
        sessions = await asyncio.gather(
            *(harness.login(f"user-{label}@example.com") for label in labels)
        )
        contexts = await asyncio.gather(*(harness.resolve(s) for s in sessions))
        assert [c.tenant_id for c in contexts] == [harness.tenant(label) for label in labels]
        for label, s in zip(labels, sessions, strict=True):
            other = "B" if label == "A" else "A"
            assert await harness.read_as(s, tenant=other) == []

    async def test_is_credential_live_false_after_revocation_and_expiry(
        self, harness: M01Harness
    ) -> None:
        await harness.member("ana@example.com", "A", "builder")
        revoked, expiring = (
            await harness.login("ana@example.com"),
            await harness.login("ana@example.com"),
        )
        revoked_ctx, expiring_ctx = await harness.resolve(revoked), await harness.resolve(expiring)
        assert await harness.is_live(revoked_ctx) and await harness.is_live(expiring_ctx)
        await harness.logout(revoked)
        assert not await harness.is_live(revoked_ctx)
        assert await harness.is_live(expiring_ctx)
        await harness.advance(timedelta(minutes=15, seconds=1))
        assert not await harness.is_live(expiring_ctx)

    async def _publisher(self, harness: M01Harness, *buyers: str) -> TenantContext:
        await harness.member("pub@example.com", "P", "admin")
        await harness.set_tenant("P", is_publisher=True)
        for buyer in buyers:
            await harness.set_tenant(buyer, parent="P")
        return await harness.member_context("pub@example.com", "P")

    async def test_buyer_api_key_minted_only_for_own_child(self, harness: M01Harness) -> None:
        publisher = await self._publisher(harness, "B")
        await harness.member("other@example.com", "Q", "admin")
        await harness.set_tenant("C", parent="Q")
        stranger = await harness.lifecycle(publisher, "C")
        assert await error_code(harness.mint_buyer_key(publisher, stranger)) == "auth.forbidden"
        own = await harness.lifecycle(publisher, "B")
        key = await harness.mint_buyer_key(publisher, own)
        assert (await harness.resolve_bearer(key.value)).tenant_id == harness.tenant("B")

    async def test_buyer_api_key_minted_only_with_create_lifecycle_row_of_this_transaction(
        self, harness: M01Harness
    ) -> None:
        publisher = await self._publisher(harness, "B1", "B2", "B3")
        earlier = await harness.lifecycle(publisher, "B1")
        await harness.new_transaction()
        assert await error_code(harness.mint_buyer_key(publisher, earlier)) == "auth.forbidden"
        current = await harness.lifecycle(publisher, "B2")
        await harness.mint_buyer_key(publisher, current)
        assert await error_code(harness.mint_buyer_key(publisher, current)) == "auth.forbidden"
        deletion = await harness.lifecycle(publisher, "B3", op="delete")
        assert await error_code(harness.mint_buyer_key(publisher, deletion)) == "auth.forbidden"

    async def test_buyer_api_key_is_admin_role_and_expires(self, harness: M01Harness) -> None:
        await harness.declare_actions(ACTIONS)
        publisher = await self._publisher(harness, "B")
        key = await harness.mint_buyer_key(publisher, await harness.lifecycle(publisher, "B"))
        assert key.role == "admin"
        assert key.expires_at == harness.now() + timedelta(days=90)
        ctx = await harness.resolve_bearer(key.value)
        assert await harness.can(ctx, "tenant.settings") and not await harness.can(
            ctx, "tenant.delete"
        )
        await harness.advance(timedelta(days=90, seconds=1))
        assert await error_code(harness.resolve_bearer(key.value)) == "auth.unauthenticated"

    async def test_self_rotating_key_rotates_itself_once_and_old_is_revoked(
        self, harness: M01Harness
    ) -> None:
        publisher = await self._publisher(harness, "B")
        key = await harness.mint_buyer_key(publisher, await harness.lifecycle(publisher, "B"))
        old = await harness.resolve_bearer(key.value)
        seen = len(await harness.audit())
        info, value = await harness.rotate_api_key(old)
        assert info.api_key_id != key.api_key_id and info.role == "admin"
        assert await error_code(harness.resolve_bearer(key.value)) == "auth.unauthenticated"
        assert (await harness.resolve_bearer(value)).tenant_id == harness.tenant("B")
        assert await error_code(harness.rotate_api_key(old)) is not None  # once
        new = (await harness.audit())[seen:]
        assert new and {e.tenant_id for e in new} == {harness.tenant("B")}

    async def test_buyer_key_expiry_never_more_than_one_year_first_or_rotated(
        self, harness: M01Harness
    ) -> None:
        refused = harness.set_buyer_first_key_lifetime(timedelta(days=366))
        assert await error_code(refused) == "request.validation"
        await harness.set_buyer_first_key_lifetime(timedelta(days=365))
        publisher = await self._publisher(harness, "B")
        key = await harness.mint_buyer_key(publisher, await harness.lifecycle(publisher, "B"))
        assert key.expires_at <= harness.now() + timedelta(days=365)
        await harness.advance(timedelta(days=100))
        info, _ = await harness.rotate_api_key(await harness.resolve_bearer(key.value))
        assert info.expires_at <= harness.now() + timedelta(days=365)

    async def test_ordinary_api_key_cannot_rotate_itself(self, harness: M01Harness) -> None:
        await harness.member("owner@example.com", "A", "owner")
        owner = await harness.member_context("owner@example.com", "A")
        _, value = await harness.create_api_key(owner, "admin", harness.now() + timedelta(days=1))
        key = await harness.resolve_bearer(value)
        assert await error_code(harness.rotate_api_key(key)) == "auth.rotation_not_allowed"
        assert (await harness.resolve_bearer(value)).tenant_id == harness.tenant("A")

    async def test_create_owner_membership_executable_only_by_oaf_tenancy(
        self, harness: M01Harness
    ) -> None:
        user_id = await harness.user("ana@example.com")
        tenant_id = harness.tenant("N")
        row = "00000000-0000-7000-8000-0000000000a1"
        insert = (
            "INSERT INTO oaf.lifecycle_ops (id, target_tenant_id, op, by, owner_user_id, txid, "
            "created_at) VALUES (:row, :tenant, 'create', 'signup', :user, txid_current(), now())"
        )
        values = {"row": row, "tenant": tenant_id, "user": user_id}
        call = ("SELECT oaf.create_owner_membership(:row)", {"row": row})
        for role in ("oaf_app", "oaf_auth"):
            refused = await refusal(harness, role, [call])
            assert refused is not None and refused.privilege, role
        # oaf_tenancy may call it: with a create row of this transaction it makes the owner ...
        assert await refusal(harness, "oaf_tenancy", [call], setup=[(insert, values)]) is None
        # ... and a row of another transaction (the one just committed) is refused by its check
        refused = await refusal(harness, "oaf_tenancy", [call])
        assert refused is not None and not refused.privilege

    async def test_oaf_definers_read_no_module_outbox(self, harness: M01Harness) -> None:
        rows = await harness.db(
            "oaf_owner",
            "SELECT p.proname, t.table_schema FROM pg_proc p JOIN pg_namespace n ON n.oid = "
            "p.pronamespace JOIN information_schema.role_table_grants t ON t.grantee = "
            "pg_get_userbyid(p.proowner) WHERE n.nspname = 'oaf' AND t.table_name = 'outbox'",
        )
        assert list(rows) == []

    async def test_enqueue_signup_key_job_only_for_current_transaction_signup_or_restore_row(
        self, harness: M01Harness
    ) -> None:
        tenant_id = harness.tenant("N")
        row = "00000000-0000-7000-8000-0000000000b1"
        insert = (
            "INSERT INTO oaf.lifecycle_ops (id, target_tenant_id, op, by, key_state, txid, "
            "created_at) VALUES (:row, :tenant, 'create', 'signup', 'pending_key', "
            "txid_current(), now())"
        )
        values = {"row": row, "tenant": tenant_id}
        call = ("SELECT oaf.enqueue_signup_key_job(:row)", {"row": row})
        refused = await refusal(harness, "oaf_app", [call])
        assert refused is not None and refused.privilege
        assert await refusal(harness, "oaf_auth", [call], setup=[(insert, values)]) is None
        later = await refusal(harness, "oaf_auth", [call])  # the same row, another transaction
        assert later is not None and not later.privilege
        jobs = await harness.db(
            "oaf_owner",
            "SELECT count(*) FROM oaf.jobs "
            "WHERE tenant_id = :tenant AND kind = 'create_tenant_key'",
            values,
        )
        assert list(jobs) == [(1,)]  # one job per row

    async def test_email_verification_reports_setting_up_until_key_exists(
        self, harness: M01Harness
    ) -> None:
        await harness.set_sign_up_policy("open")
        await harness.sign_up("ana@example.com")
        token = harness.emailed_token("ana@example.com", "verify_email")
        assert token is not None
        workspace = await harness.confirm_email(token)
        assert workspace is not None and workspace.state == "setting_up"
        listed = await harness.memberships(await harness.login("ana@example.com"))
        assert [m.state for m in listed] == ["setting_up"]
        await harness.create_signup_key(workspace.membership_id)
        assert await harness.workspace_state(workspace.membership_id) == "active"

    async def test_enqueue_event_job_row_once_per_consumer_and_event(
        self, harness: M01Harness
    ) -> None:
        statement = "SELECT oaf.enqueue_event_job_row(:tenant, 'm13', :event)"
        params = {"tenant": harness.tenant("A"), "event": "00000000-0000-7000-8000-000000000001"}
        await harness.db("m01_identity_event_jobs", statement, params)
        await harness.db("m01_identity_event_jobs", statement, params)
        rows = await harness.db(
            "oaf_owner", "SELECT count(*) FROM oaf.jobs WHERE tenant_id = :tenant", params
        )
        assert list(rows) == [(1,)]
        unknown = [(statement.replace("'m13'", "'m99'"), params)]
        refused = await refusal(harness, "m01_identity_event_jobs", unknown)
        assert refused is not None and not refused.privilege

    async def test_oaf_auth_cannot_execute_installation_secret_or_key_definers(
        self, harness: M01Harness
    ) -> None:
        for statement in (
            "SELECT oaf.read_installation_secret(gen_random_uuid())",
            "SELECT oaf.read_installation_key(NULL)",
        ):
            refused = await refusal(harness, "oaf_auth", [(statement, {})])
            assert refused is not None and refused.privilege, statement

    async def test_source_set_for_every_credential_kind(self, harness: M01Harness) -> None:
        ana = await harness.user("ana@example.com")
        await harness.member("ana@example.com", "A", "builder")
        session = await harness.member_context("ana@example.com", "A")
        run_id, assistant_id, job_id = "run_" + "1" * 32, "run_" + "2" * 32, "job_" + "3" * 32
        await harness.record_run_scope(
            session,
            assistant_id,
            RunScope(
                version_ref="agv_" + "4" * 32,
                started_by=ana,
                bound_connection_ids=frozenset(),
                providers=frozenset(),
                child_refs=frozenset(),
                on_behalf_of_user_id=ana,
                allowed_operations=frozenset({"listAgents"}),
            ),
        )
        await harness.member("pub@example.com", "P", "admin")
        publisher = await harness.member_context("pub@example.com", "P")
        installation = await harness.installation("A", "P")
        delegation = await harness.mint_delegation(
            publisher,
            installation_id=installation,
            expires_at=harness.now() + timedelta(minutes=15),
        )
        await harness.member("owner@example.com", "A", "owner")
        owner = await harness.member_context("owner@example.com", "A")
        _, key = await harness.create_api_key(owner, "viewer", harness.now() + timedelta(days=1))
        cases: list[tuple[SecretStr, bool, str, str, str]] = [
            (await harness.bearer("session", "A", subject=ana), True, "mcp", "user", ana),
            (key, True, "mcp", "api_key", ""),
            (
                await harness.bearer("run", "A", subject=assistant_id),
                False,
                "assistant",
                "user",
                ana,
            ),
            (delegation, False, "publisher", "publisher", publisher.actor.id),
            (await harness.bearer("job", "A", subject=job_id), False, "system", "job", job_id),
            (await harness.bearer("run", "A", subject=run_id), False, "system", "run", run_id),
            (await harness.bearer("approval_link", "A", subject=ana), False, "ui", "user", ana),
            (await harness.bearer("session", "A", subject=ana), False, "ui", "user", ana),
            (key, False, "api_key", "api_key", ""),
        ]
        for value, mcp, source, actor_kind, actor_id in cases:
            ctx = await harness.resolve_bearer(value, mcp=mcp)
            assert (ctx.source, ctx.actor.kind) == (source, actor_kind)
            if actor_id:
                assert ctx.actor.id == actor_id

    async def test_delegations_revoked_at_once_by_installation_and_by_grant(
        self, harness: M01Harness
    ) -> None:
        await harness.member("pub@example.com", "P", "admin")
        await harness.member("buyer@example.com", "A", "admin")
        await harness.member("third@example.com", "C", "admin")
        publisher = await harness.member_context("pub@example.com", "P")
        buyer = await harness.member_context("buyer@example.com", "A")
        third = await harness.member_context("third@example.com", "C")
        later = harness.now() + timedelta(minutes=15)
        installation = await harness.installation("A", "P")
        grant = await harness.support_grant("A", "P", harness.now() + timedelta(hours=1))
        d1 = await harness.mint_delegation(
            publisher, installation_id=installation, expires_at=later
        )
        d2 = await harness.mint_delegation(
            publisher, installation_id=installation, expires_at=later
        )
        d3 = await harness.mint_delegation(publisher, support_grant_id=grant, expires_at=later)
        stranger = harness.revoke_delegations(third, installation_id=installation)
        assert await error_code(stranger) == "auth.forbidden"
        await harness.revoke_delegations(buyer, installation_id=installation)
        for value in (d1, d2):
            assert await error_code(harness.resolve_bearer(value)) == "auth.unauthenticated"
        assert (await harness.resolve_bearer(d3)).tenant_id == harness.tenant("A")
        await harness.revoke_delegations(publisher, support_grant_id=grant)
        assert await error_code(harness.resolve_bearer(d3)) == "auth.unauthenticated"

    async def test_delegation_expiry_capped_at_grant_expiry(self, harness: M01Harness) -> None:
        await harness.member("pub@example.com", "P", "admin")
        publisher = await harness.member_context("pub@example.com", "P")
        grant = await harness.support_grant("A", "P", harness.now() + timedelta(hours=1))
        value = await harness.mint_delegation(
            publisher, support_grant_id=grant, expires_at=harness.now() + timedelta(hours=5)
        )
        await harness.advance(timedelta(minutes=59))
        assert (await harness.resolve_bearer(value)).tenant_id == harness.tenant("A")
        await harness.advance(timedelta(minutes=1, seconds=1))
        assert await error_code(harness.resolve_bearer(value)) == "auth.unauthenticated"

    async def test_install_delegation_only_for_own_child_and_only_its_new_installation(
        self, harness: M01Harness
    ) -> None:
        publisher = await self._publisher(harness, "B")
        await harness.member("other@example.com", "Q", "admin")
        await harness.set_tenant("C", parent="Q")
        later = harness.now() + timedelta(minutes=15)
        refused = harness.mint_install_delegation(publisher, "C", later)
        assert await error_code(refused) == "auth.forbidden"
        first, first_id = await harness.mint_install_delegation(publisher, "B", later)
        second, second_id = await harness.mint_install_delegation(publisher, "B", later)
        assert first_id != second_id
        await harness.revoke_delegations(publisher, installation_id=second_id)
        assert await error_code(harness.resolve_bearer(second)) == "auth.unauthenticated"
        assert (await harness.resolve_bearer(first)).tenant_id == harness.tenant("B")
        await harness.revoke_delegations(publisher, installation_id=first_id)
        assert await error_code(harness.resolve_bearer(first)) == "auth.unauthenticated"

    async def test_lifecycle_definers_refuse_callers_own_tenant_as_target(
        self, harness: M01Harness
    ) -> None:
        await harness.member("owner@example.com", "A", "owner")
        owner = await harness.member_context("owner@example.com", "A")
        insert = (
            "INSERT INTO oaf.lifecycle_ops (id, target_tenant_id, op, by, txid, created_at) "
            "VALUES (:row, :tenant, 'delete', 'publisher', txid_current(), now())"
        )
        statements = (
            "SELECT oaf.revoke_tenant_credentials_for(:row)",
            "SELECT oaf.enqueue_tenant_purge_for(:row)",
        )
        for n, statement in enumerate(statements):
            row = {"row": f"00000000-0000-7000-8000-0000000000c{n}", "tenant": harness.tenant("A")}
            # a delete row of this transaction whose target is the caller's own tenant
            refused = await refusal(
                harness, "oaf_tenancy", [(statement, row)], setup=[(insert, row)], ctx=owner
            )
            assert refused is not None and not refused.privilege, statement

    async def test_credential_id_is_not_the_hash(self, harness: M01Harness) -> None:
        await harness.member("ana@example.com", "A", "builder")
        s = await harness.login("ana@example.com")
        ctx = await harness.resolve(s)
        rows = await harness.db(
            "oaf_owner",
            "SELECT credential_id::text, hash FROM oaf.credentials WHERE hash = :hash",
            {"hash": ctx.credential_hash.get_secret_value()},
        )
        [(credential_id, hash_)] = list(rows)
        assert credential_id and credential_id != hash_ and hash_ not in credential_id

    async def test_restore_session_only_for_owner_within_grace(self, harness: M01Harness) -> None:
        await harness.declare_actions(ACTIONS)
        await harness.member("ana@example.com", "H", "viewer")
        await harness.member("ana@example.com", "D", "owner")
        await harness.set_tenant(
            "D", state="deleted", purge_after=harness.now() + timedelta(days=30)
        )
        ana = await harness.login("ana@example.com", tenant="H")
        user_id = (await harness.resolve(ana)).actor.id
        plain = await harness.bearer("session", "D", subject=user_id)  # not a restore session
        assert await error_code(harness.resolve_bearer(plain)) == "tenant.deleted"
        restored = await harness.resolve(await harness.restore_session(ana, "D"))
        assert await harness.can(restored, "agent.read")
        assert not await harness.can(restored, "agent.edit")
        assert not await harness.can(restored, "tenant.settings")

    async def test_first_admin_returns_handoff_code_and_sets_no_cookie(
        self, harness: M01Harness
    ) -> None:
        reply = await harness.http(
            "createFirstAdmin",
            body={"email": "op@example.com", "password": PASSWORD, "verifier_hash": _sha256("v")},
        )
        assert reply.status == 200 and reply.set_cookies == ()
        code = SecretStr(str(reply.body["handoff_code"]))
        assert (await harness.resolve(await harness.complete_login(code, "v"))).tenant_id

    # --- Credentials for runs (phase 2) -----------------------------------------------------------

    async def _queued_run(self, harness: M01Harness, tenant: str = "A", **scope: Any) -> str:
        """A queued run with its scope recorded, as M9 records it before enqueueing; unclaimed."""
        email = f"starter-{new_id('usr')}@example.com"
        await harness.member(email, tenant, "builder")
        starter = await harness.member_context(email, tenant)
        run_id = new_id("run")
        values: dict[str, Any] = {
            "version_ref": "wfv_planted",
            "started_by": starter.actor.id,
            "bound_connection_ids": frozenset(),
            "providers": frozenset(),
            "child_refs": frozenset(),
        }
        values.update(scope)
        await harness.record_run_scope(starter, run_id, RunScope(**values))
        return run_id

    async def _run(
        self, harness: M01Harness, tenant: str = "A", **scope: Any
    ) -> tuple[str, TenantContext]:
        """A queued run and its first claim's run credential."""
        run_id = await self._queued_run(harness, tenant, **scope)
        return run_id, (await harness.claim_run(tenant, run_id)).ctx

    async def test_run_token_allows_only_bound_connections_pinned_children_and_own_run(
        self, harness: M01Harness
    ) -> None:
        await harness.declare_actions(ACTIONS + RUN_ACTIONS)
        conn, other_conn = _ref("connection", 1), _ref("connection", 2)
        child, other_child = _ref("agent", 3), _ref("agent", 4)
        run_id, run = await self._run(
            harness, bound_connection_ids=frozenset({conn.id}), child_refs=frozenset({child.id})
        )
        own = TargetRef(kind="run", id=run_id)
        assert await harness.can(run, "connection.call", Target(ref=conn))
        assert not await harness.can(run, "connection.call", Target(ref=other_conn))
        assert await harness.can(run, "agent.start_child", Target(ref=child))
        assert not await harness.can(run, "agent.start_child", Target(ref=other_child))
        assert await harness.can(run, "run.read_events", Target(ref=own))
        other_run = TargetRef(kind="run", id=_ref("run", 9).id)
        assert not await harness.can(run, "run.read_events", Target(ref=other_run))
        # Nothing outside its scope, whatever the role a member starting it holds.
        for spec in ACTIONS:
            assert not await harness.can(run, spec.name, Target(ref=conn)), spec.name

    async def test_revoked_run_credential_fails(self, harness: M01Harness) -> None:
        await harness.declare_actions(ACTIONS + RUN_ACTIONS)
        run_id, run = await self._run(harness)
        own = Target(ref=TargetRef(kind="run", id=run_id))
        assert await harness.is_live(run) and await harness.can(run, "run.read_events", own)
        await harness.credentials.revoke_run_credential(run)
        assert not await harness.is_live(run)
        assert not await harness.can(run, "run.read_events", own)
        assert await error_code(harness.credentials.issue_broker_token(run, run_id)) == (
            "auth.unauthenticated"
        )

    async def test_broker_token_unusable_until_bound(self, harness: M01Harness) -> None:
        run_id, run = await self._run(harness)
        token = await harness.credentials.issue_broker_token(run, run_id)
        box = BrokerBinding(box_address="10.88.0.2")
        before = harness.credentials.resolve_broker_token(_sha256(token.get_secret_value()), box)
        assert await error_code(before) == "auth.broker_token_unbound"
        await harness.credentials.bind_broker_token(run, run_id, box)
        grant = await harness.credentials.resolve_broker_token(
            _sha256(token.get_secret_value()), box
        )
        assert grant.run_id == run_id
        # The token's own expiry, when the grant carries one, is in the future and never past the
        # run credential's (ruled 2026-11-16, oaf-runner#4, oaf-runner#53): the broker caps its
        # cache at it. A grant without one is allowed and is simply not cached.
        if grant.expires_at is not None:
            assert harness.now() < grant.expires_at <= await harness.credential_expires_at(run)
        # The binding is set once.
        again = harness.credentials.bind_broker_token(
            run, run_id, BrokerBinding(box_address="10.88.0.3")
        )
        assert await error_code(again) == "auth.broker_token_already_bound"

    async def test_broker_token_refused_from_other_source(self, harness: M01Harness) -> None:
        run_id, run = await self._run(harness)
        token = _sha256(
            (await harness.credentials.issue_broker_token(run, run_id)).get_secret_value()
        )
        box = BrokerBinding(box_address="10.88.0.2")
        await harness.credentials.bind_broker_token(run, run_id, box)
        for elsewhere in (
            BrokerBinding(box_address="10.88.0.3"),
            BrokerBinding(runner_id="rnr_planted"),
            BrokerBinding(),
        ):
            refused = harness.credentials.resolve_broker_token(token, elsewhere)
            # Section 5 names no code of its own for a wrong source: the token is not bound to
            # this box, or not accepted at all. Either refuses; what matters is no grant.
            assert await error_code(refused) in (
                "auth.broker_token_unbound",
                "auth.broker_token_invalid",
            ), elsewhere
        assert (await harness.credentials.resolve_broker_token(token, box)).run_id == run_id

    async def test_broker_token_dies_at_run_end(self, harness: M01Harness) -> None:
        run_id, run = await self._run(harness)
        token = _sha256(
            (await harness.credentials.issue_broker_token(run, run_id)).get_secret_value()
        )
        box = BrokerBinding(box_address="10.88.0.2")
        await harness.credentials.bind_broker_token(run, run_id, box)
        assert (await harness.credentials.resolve_broker_token(token, box)).run_id == run_id
        await harness.credentials.revoke_broker_tokens(run, run_id)
        dead = harness.credentials.resolve_broker_token(token, box)
        assert await error_code(dead) == "auth.broker_token_invalid"

    async def test_broker_token_issued_only_for_own_run(self, harness: M01Harness) -> None:
        run_id, run = await self._run(harness)
        other_id, other = await self._run(harness)
        token = _sha256(
            (await harness.credentials.issue_broker_token(other, other_id)).get_secret_value()
        )
        box = BrokerBinding(box_address="10.88.0.2")
        steps = {
            "issue": harness.credentials.issue_broker_token(run, other_id),
            "bind": harness.credentials.bind_broker_token(run, other_id, box),
            "revoke": harness.credentials.revoke_broker_tokens(run, other_id),
        }
        for name, step in steps.items():
            assert await error_code(step) == "auth.forbidden", name
        # The other run's token is untouched by the refused bind and revoke.
        await harness.credentials.bind_broker_token(other, other_id, box)
        assert (await harness.credentials.resolve_broker_token(token, box)).run_id == other_id

    async def test_broker_token_refused_for_suspended_or_deleted_tenant(
        self, harness: M01Harness
    ) -> None:
        box = BrokerBinding(box_address="10.88.0.2")
        tokens: dict[str, str] = {}
        for label in ("S", "D"):
            run_id, run = await self._run(harness, label)
            value = await harness.credentials.issue_broker_token(run, run_id)
            await harness.credentials.bind_broker_token(run, run_id, box)
            tokens[label] = _sha256(value.get_secret_value())
            assert (await harness.credentials.resolve_broker_token(tokens[label], box)).run_id
        await harness.set_tenant("S", state="suspended")
        await harness.set_tenant(
            "D", state="deleted", purge_after=harness.now() + timedelta(days=30)
        )
        suspended = harness.credentials.resolve_broker_token(tokens["S"], box)
        assert await error_code(suspended) == "tenant.suspended"
        deleted = harness.credentials.resolve_broker_token(tokens["D"], box)
        assert await error_code(deleted) == "tenant.deleted"

    async def test_broker_grant_carries_run_credential_hash(self, harness: M01Harness) -> None:
        conn = _ref("connection", 1)
        run_id, run = await self._run(
            harness, bound_connection_ids=frozenset({conn.id}), providers=frozenset({"prv_a"})
        )
        value = await harness.credentials.issue_broker_token(run, run_id)
        box = BrokerBinding(box_address="10.88.0.2")
        await harness.credentials.bind_broker_token(run, run_id, box)
        grant = await harness.credentials.resolve_broker_token(
            _sha256(value.get_secret_value()), box
        )
        assert (
            grant.run_credential_hash.get_secret_value() == run.credential_hash.get_secret_value()
        )
        assert (grant.tenant_id, grant.run_id, grant.version_ref) == (
            harness.tenant("A"),
            run_id,
            "wfv_planted",
        )
        assert (grant.bound_connection_ids, grant.providers) == (
            frozenset({conn.id}),
            frozenset({"prv_a"}),
        )
        # The hash travels as a secret: never in the grant's printed form.
        assert run.credential_hash.get_secret_value() not in repr(grant)

    async def test_run_scope_returns_own_run_only(self, harness: M01Harness) -> None:
        run_id, run = await self._run(harness, providers=frozenset({"prv_a"}))
        other_id, _ = await self._run(harness)
        assert (await harness.credentials.run_scope(run, run_id)).providers == frozenset({"prv_a"})
        assert await error_code(harness.credentials.run_scope(run, other_id)) == "auth.forbidden"
        session = await harness.context("A", "session", "admin")
        assert await error_code(harness.credentials.run_scope(session, run_id)) == "auth.forbidden"

    async def test_run_scope_records_bound_providers(self, harness: M01Harness) -> None:
        providers = frozenset({"prv_pinned", "prv_fallback"})
        run_id, run = await self._run(harness, providers=providers)
        scope = await harness.credentials.run_scope(run, run_id)
        assert scope.providers == providers
        assert (scope.version_ref, scope.bound_connection_ids) == ("wfv_planted", frozenset())

    # --- The assistant's and an agent's run scopes (phase 3) --------------------------------------

    async def _assistant_run(
        self,
        harness: M01Harness,
        user: TenantContext,
        allowed: frozenset[str] | None,
        thread_id: str | None = None,
    ) -> tuple[str, TenantContext]:
        """The assistant's run acting for ``user`` (R12), claimed."""
        run_id = new_id("run")
        await harness.record_run_scope(
            user,
            run_id,
            RunScope(
                version_ref="asv_planted",
                started_by=user.actor.id,
                bound_connection_ids=frozenset(),
                providers=frozenset(),
                child_refs=frozenset(),
                thread_id=thread_id,
                on_behalf_of_user_id=user.actor.id,
                allowed_operations=allowed,
            ),
        )
        return run_id, (await harness.claim_run("A", run_id)).ctx

    async def test_assistant_run_limited_to_allowed_operations_with_user_ceiling(
        self, harness: M01Harness
    ) -> None:
        await harness.declare_actions(ACTIONS + AGENT_RUN_ACTIONS)
        await harness.declare_operations(OPERATIONS)
        await harness.member("ana@example.com", "A", "builder")
        await harness.member("bo@example.com", "A", "builder")
        ana = await harness.member_context("ana@example.com", "A")
        bo = await harness.member_context("bo@example.com", "A")
        hers, his = _ref("agent", 1), _ref("agent", 2)
        await harness.register(ana, hers)
        await harness.register(bo, his)
        _, run = await self._assistant_run(harness, ana, frozenset({"updateAgent", "deleteTenant"}))
        # Its audit source is the assistant, acting for Ana.
        assert (run.source, run.actor.id) == ("assistant", ana.actor.id)
        # An allowed operation on what Ana may change.
        assert await harness.can(run, "agent.edit", Target(ref=hers), operation="updateAgent")
        # Ana's permissions are the ceiling: not Bo's agent, not deleting the tenant.
        assert not await harness.can(run, "agent.edit", Target(ref=his), operation="updateAgent")
        assert not await harness.can(run, "tenant.delete", operation="deleteTenant")
        # Matched on the operation, not its action: deleteAgent checks agent.edit too, and is not
        # in the list.
        assert not await harness.can(run, "agent.edit", Target(ref=hers), operation="deleteAgent")
        # An operation names one action: updateAgent does not admit what it does not check.
        assert not await harness.can(run, "tenant.delete", operation="updateAgent")
        # Not an operation outside the list, though Ana herself may do it.
        assert await harness.can(ana, "agent.read", Target(ref=hers), operation="getAgent")
        assert not await harness.can(run, "agent.read", Target(ref=hers), operation="getAgent")
        # Serving no operation (an in-process call), the list admits nothing.
        assert not await harness.can(run, "agent.edit", Target(ref=hers))
        # A run-scoped action its scope allows is still held to the operation list (AND, never
        # OR): its own thread, but not while serving an operation outside the list.
        thread = Target(ref=_ref("thread", 7))
        _, scoped = await self._assistant_run(
            harness, ana, frozenset({"updateAgent"}), thread_id=thread.ref.id
        )
        assert not await harness.can(
            scoped, "thread.read_memory", thread, operation="getThreadMemory"
        )
        assert not await harness.can(scoped, "thread.read_memory", thread)
        _, listed = await self._assistant_run(
            harness, ana, frozenset({"getThreadMemory"}), thread_id=thread.ref.id
        )
        assert await harness.can(listed, "thread.read_memory", thread, operation="getThreadMemory")
        # ... and the operation list never widens the run scope: not another thread.
        other_thread = Target(ref=_ref("thread", 8))
        assert not await harness.can(
            listed, "thread.read_memory", other_thread, operation="getThreadMemory"
        )
        # A run without the list reaches nothing the list would have given it.
        _, bare = await self._assistant_run(harness, ana, None)
        assert not await harness.can(bare, "agent.edit", Target(ref=hers), operation="updateAgent")

    # --- Secondary reads for an on-behalf-of run (R12 option A, amended 2026-11-19) -------------

    async def _publishing_setup(
        self, harness: M01Harness, role: Role = "builder"
    ) -> tuple[TenantContext, TenantContext, Target, Target, Target]:
        """Ana (``role``) owns a workflow, a sub-workflow and an agent; Bo is a second builder.
        Returns Ana, Bo, and the three targets."""
        await harness.declare_actions(ACTIONS + RUN_ACTIONS + PINNED_READ_ACTIONS)
        await harness.declare_operations({**OPERATIONS, **PUBLISH_OPERATIONS})
        await harness.declare_operation_reads(SECONDARY_READS)
        await harness.member("ana@example.com", "A", role)
        await harness.member("bo@example.com", "A", "builder")
        ana = await harness.member_context("ana@example.com", "A")
        bo = await harness.member_context("bo@example.com", "A")
        wf, sub, agent = _ref("workflow", 1), _ref("workflow", 2), _ref("agent", 3)
        for ref in (wf, sub, agent):
            await harness.register(ana, ref)
        return ana, bo, Target(ref=wf), Target(ref=sub), Target(ref=agent)

    @staticmethod
    async def _can_bound(
        harness: M01Harness,
        ctx: TenantContext,
        action: str,
        target: Target | None,
        operation: str | None,
        bound_to: ReadBinding,
        bound: Sequence[Target],
    ) -> bool:
        """``can`` with the binding the owning module resolved for this request in scope
        (``serving_bound_targets``): ``bound`` is what its ``bound_to`` reaches."""
        with serving_bound_targets(bound_to, (t.ref.id for t in bound)):
            return await harness.can(ctx, action, target, operation=operation)

    async def test_assistant_run_admitted_to_the_secondary_reads_its_operation_names(
        self, harness: M01Harness
    ) -> None:
        ana, _, wf, sub, agent = await self._publishing_setup(harness)
        _, run = await self._assistant_run(harness, ana, frozenset({"publishWorkflow"}))
        pins = (sub, agent)  # what Ana's workflow pins at the revision being published

        async def can(ctx: TenantContext, action: str, target: Target) -> bool:
            return await self._can_bound(
                harness, ctx, action, target, "publishWorkflow", "target_pins", pins
            )

        # The operation's own action, on its target, as before.
        assert await harness.can(run, "workflow.publish", wf, operation="publishWorkflow")
        # The pins: neither is in the run's child_refs (it has none), and both are admitted.
        assert await can(run, "workflow.read", sub)
        assert await can(run, "agent.read", agent)
        # Steps 2-4 decide them for Ana: as a viewer she may still read what she owns, so the
        # read follows her role, not the run's.
        await harness.member("cy@example.com", "A", "viewer")
        cy = await harness.member_context("cy@example.com", "A")
        await harness.share(agent.ref, cy.actor.id, ["agent.read"])
        _, cys = await self._assistant_run(harness, cy, frozenset({"publishWorkflow"}))
        assert await can(cys, "agent.read", agent)
        assert not await can(cys, "workflow.read", sub)

    async def test_assistant_run_refused_a_read_its_operation_does_not_name(
        self, harness: M01Harness
    ) -> None:
        # An admin, so that nothing below is refused for want of a role or a share.
        ana, _, _, sub, _ = await self._publishing_setup(harness, role="admin")
        _, run = await self._assistant_run(harness, ana, frozenset({"publishWorkflow"}))
        conn = Target(ref=_ref("connection", 4))
        other_run = Target(ref=_ref("run", 5))
        # Every target below is in the binding, so a refusal is the table's, not the binding's.
        bound = (sub, conn, other_run)

        async def can(action: str, target: Target) -> bool:
            return await self._can_bound(
                harness, run, action, target, "publishWorkflow", "target_pins", bound
            )

        assert await harness.can(ana, "connection.read", conn)
        assert await harness.can(ana, "run.read", other_run)
        assert not await can("connection.read", conn)
        assert not await can("run.read", other_run)
        # The table names reads, not writes: workflow.read on the workflow is admitted, and
        # workflow.edit on the very same workflow is not.
        assert await can("workflow.read", sub)
        assert await harness.can(ana, "workflow.edit", sub)
        assert not await can("workflow.edit", sub)

    async def test_secondary_read_refused_when_the_on_behalf_of_user_may_not_see_the_target(
        self, harness: M01Harness
    ) -> None:
        ana, bo, _, _, _ = await self._publishing_setup(harness)
        his = Target(ref=_ref("agent", 6))
        await harness.register(bo, his.ref)
        _, run = await self._assistant_run(harness, ana, frozenset({"publishWorkflow"}))

        async def can() -> bool:
            return await self._can_bound(
                harness, run, "agent.read", his, "publishWorkflow", "target_pins", (his,)
            )

        # Bo's agent, pinned but not shared with Ana: she cannot read it, so neither can her
        # assistant.
        assert not await harness.can(ana, "agent.read", his)
        assert not await can()
        # Once shared with her, it is admitted: her permissions are the ceiling, nothing else.
        await harness.share(his.ref, ana.actor.id, ["agent.read"])
        assert await can()

    async def test_secondary_read_admitted_only_while_its_operation_is_served(
        self, harness: M01Harness
    ) -> None:
        ana, _, _, _, agent = await self._publishing_setup(harness)
        _, run = await self._assistant_run(
            harness, ana, frozenset({"publishWorkflow", "updateWorkflowDraft"})
        )

        async def can(operation: str | None) -> bool:
            return await self._can_bound(
                harness, run, "agent.read", agent, operation, "target_pins", (agent,)
            )

        assert await can("publishWorkflow")
        # Serving nothing (an in-process call), and serving an operation that names no reads,
        # though it is in the run's allowed_operations.
        assert not await can(None)
        assert not await can("updateWorkflowDraft")

    async def test_secondary_read_on_another_target_is_refused(self, harness: M01Harness) -> None:
        ana, _, wf, sub, agent = await self._publishing_setup(harness)
        mine = Target(ref=_ref("agent", 7))  # Ana's, and W's draft does not pin it
        other_wf = Target(ref=_ref("workflow", 8))  # W2, Ana's too
        for target in (mine, other_wf):
            await harness.register(ana, target.ref)
        _, run = await self._assistant_run(
            harness, ana, frozenset({"publishWorkflow", "createPendingAction"})
        )
        assert await harness.can(ana, "agent.read", mine)
        assert await harness.can(ana, "workflow.read", other_wf)
        # Serving publishWorkflow on W: the agent W pins is admitted, an agent the user can see
        # that W does not pin is not.
        pins = (sub, agent)
        assert await self._can_bound(
            harness, run, "agent.read", agent, "publishWorkflow", "target_pins", pins
        )
        assert not await self._can_bound(
            harness, run, "agent.read", mine, "publishWorkflow", "target_pins", pins
        )
        # With no binding resolved at all, and with one resolved for another binding, nothing.
        assert not await harness.can(run, "agent.read", agent, operation="publishWorkflow")
        assert not await self._can_bound(
            harness, run, "agent.read", agent, "publishWorkflow", "run_workflows", pins
        )
        # Serving createPendingAction for an assistant_change that confirms W: W2 is refused.
        assert await self._can_bound(
            harness, run, "workflow.read", wf, "createPendingAction", "confirmed_target", (wf,)
        )
        assert not await self._can_bound(
            harness,
            run,
            "workflow.read",
            other_wf,
            "createPendingAction",
            "confirmed_target",
            (wf,),
        )

    async def test_create_pending_action_admits_reads_only_for_an_assistant_change_on_its_confirmed_target(  # noqa: E501
        self, harness: M01Harness
    ) -> None:
        # The reads approval_view checks inside the confirmation, under the operation the gateway
        # binds for it (``createPendingAction``, M09 section 3).
        ana, _, wf, sub, agent = await self._publishing_setup(harness)
        _, run = await self._assistant_run(harness, ana, frozenset({"createPendingAction"}))

        async def can(action: str, target: Target, confirmed: Sequence[Target]) -> bool:
            return await self._can_bound(
                harness, run, action, target, "createPendingAction", "confirmed_target", confirmed
            )

        # An assistant_change confirming W: the draft of W is admitted, and nothing else.
        assert await can("workflow.read", wf, (wf,))
        assert not await can("workflow.read", sub, (wf,))
        assert not await can("agent.read", agent, (wf,))
        # One confirming the agent: the kind of the target decides which read is checked.
        assert await can("agent.read", agent, (agent,))
        # A pending action of any other kind confirms nothing, so it admits no read.
        assert not await can("workflow.read", wf, ())
        assert not await can("agent.read", agent, ())
        # And not without serving it, nor from a plain run.
        assert not await self._can_bound(
            harness, run, "workflow.read", wf, None, "confirmed_target", (wf,)
        )
        _, plain = await self._run(harness)
        assert not await self._can_bound(
            harness, plain, "workflow.read", wf, "createPendingAction", "confirmed_target", (wf,)
        )

    async def test_assistant_get_workflow_admitted_only_on_a_workflow_the_run_created_or_was_asked_to_edit(  # noqa: E501
        self, harness: M01Harness
    ) -> None:
        ana, _, wf, sub, _ = await self._publishing_setup(harness)
        created = Target(ref=_ref("workflow", 9))  # the run's createWorkflow made it
        await harness.register(ana, created.ref)
        _, run = await self._assistant_run(harness, ana, frozenset({"getWorkflow"}))
        # The run's workflows: the one it created and the change_workflow target (W).
        theirs = (created, wf)

        async def can(target: Target) -> bool:
            return await self._can_bound(
                harness, run, "workflow.read", target, "getWorkflow", "run_workflows", theirs
            )

        assert await can(created)
        assert await can(wf)
        # Another workflow Ana can see is refused.
        assert await harness.can(ana, "workflow.read", sub)
        assert not await can(sub)
        # Without the binding the own read is refused as before (pinned_child).
        assert not await harness.can(run, "workflow.read", created, operation="getWorkflow")

    async def test_assistant_list_node_kinds_admitted_on_the_catalogue_only(
        self, harness: M01Harness
    ) -> None:
        ana, _, wf, _, agent = await self._publishing_setup(harness)
        _, run = await self._assistant_run(harness, ana, frozenset({"listNodeKinds"}))
        # The catalogue: the check with no target is admitted.
        assert await harness.can(run, "workflow.read", None, operation="listNodeKinds")
        # The binding admits no workflow or agent read, even one in a resolved set.
        assert not await harness.can(run, "workflow.read", wf, operation="listNodeKinds")
        assert not await self._can_bound(
            harness, run, "workflow.read", wf, "listNodeKinds", "catalogue", (wf,)
        )
        assert not await harness.can(run, "agent.read", agent, operation="listNodeKinds")
        assert not await harness.can(run, "agent.read", None, operation="listNodeKinds")
        # And only for an on-behalf-of run: a plain run's scope decides, as before.
        _, plain = await self._run(harness)
        assert not await harness.can(plain, "workflow.read", None, operation="listNodeKinds")

    async def test_assistant_expression_reads_admitted_only_on_a_run_workflow_source(
        self, harness: M01Harness
    ) -> None:
        """glue#367: ``previewExpression`` and ``checkExpression`` naming a run or pinned sample
        read ``workflow.read`` on the source's workflow, admitted only when that workflow is one
        the run created or the conversation's ``change_workflow`` target."""
        ana, _, wf, sub, _ = await self._publishing_setup(harness)
        created = Target(ref=_ref("workflow", 9))  # the run's createWorkflow made it
        await harness.register(ana, created.ref)
        operations = frozenset({"previewExpression", "checkExpression"})
        _, run = await self._assistant_run(harness, ana, operations)
        theirs = (created, wf)

        async def can(target: Target, operation: str) -> bool:
            return await self._can_bound(
                harness, run, "workflow.read", target, operation, "run_workflows", theirs
            )

        for operation in sorted(operations):
            assert await can(created, operation), operation
            assert await can(wf, operation), operation
            # A source of another workflow Ana can see is refused.
            assert await harness.can(ana, "workflow.read", sub)
            assert not await can(sub, operation), operation
            # Without the binding the read is refused as before (pinned_child).
            assert not await harness.can(run, "workflow.read", created, operation=operation)
        # Only while the operation is served: the same binding under nothing served admits nothing.
        assert not await self._can_bound(
            harness, run, "workflow.read", created, None, "run_workflows", theirs
        )

    async def test_assistant_check_expression_against_a_supplied_shape_reads_no_row(
        self, harness: M01Harness
    ) -> None:
        """glue#367: a source-free ``checkExpression`` asks ``workflow.read`` with no target; it
        reads no tenant row and is admitted to the on-behalf-of run, and to nothing else."""
        ana, _, wf, _, _ = await self._publishing_setup(harness)
        _, run = await self._assistant_run(harness, ana, frozenset({"checkExpression"}))
        # Admitted with no binding resolved at all, and with one: there is no target to bind.
        assert await harness.can(run, "workflow.read", None, operation="checkExpression")
        assert await self._can_bound(
            harness, run, "workflow.read", None, "checkExpression", "run_workflows", (wf,)
        )
        # Not without serving it.
        assert not await harness.can(run, "workflow.read", None)
        # A plain run serving it is refused as before: its scope decides.
        _, plain = await self._run(harness)
        assert not await harness.can(plain, "workflow.read", None, operation="checkExpression")
        # target_pins and confirmed_target admit no targetless read.
        _, publishing = await self._assistant_run(
            harness, ana, frozenset({"publishWorkflow", "createPendingAction"})
        )
        pairs: tuple[tuple[str, ReadBinding], ...] = (
            ("publishWorkflow", "target_pins"),
            ("createPendingAction", "confirmed_target"),
        )
        for operation, bound_to in pairs:
            assert not await self._can_bound(
                harness, publishing, "workflow.read", None, operation, bound_to, (wf,)
            ), operation

    async def test_assistant_run_workflows_read_with_missing_target_refused(
        self, harness: M01Harness
    ) -> None:
        """glue#367 round 1: the targetless exception is keyed on a source-free ``checkExpression``
        and on no other operation; ``getWorkflow`` and ``previewExpression`` with no target are
        refused, with or without a resolved binding."""
        ana, _, wf, _, _ = await self._publishing_setup(harness)
        operations = frozenset({"getWorkflow", "previewExpression", "checkExpression"})
        _, run = await self._assistant_run(harness, ana, operations)
        for operation in ("getWorkflow", "previewExpression"):
            assert not await harness.can(run, "workflow.read", None, operation=operation)
            assert not await self._can_bound(
                harness, run, "workflow.read", None, operation, "run_workflows", (wf,)
            ), operation
            # The control: the same operation on a bound target is admitted.
            assert await self._can_bound(
                harness, run, "workflow.read", wf, operation, "run_workflows", (wf,)
            ), operation
        assert await harness.can(run, "workflow.read", None, operation="checkExpression")

    async def test_assistant_expression_read_with_unresolved_source_refused(
        self, harness: M01Harness
    ) -> None:
        """glue#367 round 1: a source the owning module could not resolve (an unknown run or
        sample) leaves no workflow in the binding, so a read naming it is refused, for
        ``previewExpression`` and for a ``checkExpression`` that names a source; it is never
        admitted as the targetless check."""
        ana, _, wf, _, _ = await self._publishing_setup(harness)
        operations = frozenset({"previewExpression", "checkExpression"})
        _, run = await self._assistant_run(harness, ana, operations)
        unknown = Target(ref=_ref("workflow", 77))  # what an unresolved source would name
        for operation in sorted(operations):
            # Nothing resolved: an empty binding.
            assert not await self._can_bound(
                harness, run, "workflow.read", unknown, operation, "run_workflows", ()
            ), operation
            # Something else resolved: the unknown target is still outside it.
            assert not await self._can_bound(
                harness, run, "workflow.read", unknown, operation, "run_workflows", (wf,)
            ), operation
            # The control: the resolved source is admitted.
            assert await self._can_bound(
                harness, run, "workflow.read", wf, operation, "run_workflows", (wf,)
            ), operation

    async def test_plain_run_gets_no_secondary_read(self, harness: M01Harness) -> None:
        ana, _, wf, sub, agent = await self._publishing_setup(harness)
        everything = (wf, sub, agent)

        async def can(ctx: TenantContext, action: str, target: Target) -> bool:
            return await self._can_bound(
                harness, ctx, action, target, "publishWorkflow", "target_pins", everything
            )

        # A plain run (no on_behalf_of_user_id) started by Ana, with the sub-workflow pinned.
        _, plain = await self._run(harness, child_refs=frozenset({sub.ref.id}))
        assert await can(plain, "workflow.read", sub)
        assert not await can(plain, "workflow.read", wf)
        assert not await can(plain, "agent.read", agent)
        # Its run_scopes row decides every read, as before, whatever is served.
        assert await harness.can(plain, "workflow.read", sub)
        assert not await harness.can(plain, "agent.read", agent)
        # An on-behalf-of run whose allowed_operations lacks publishWorkflow gets none of its
        # reads, and one with no list at all gets none either.
        _, other = await self._assistant_run(harness, ana, frozenset({"updateWorkflowDraft"}))
        assert not await can(other, "agent.read", agent)
        assert not await can(other, "workflow.read", sub)
        _, bare = await self._assistant_run(harness, ana, None)
        assert not await can(bare, "agent.read", agent)

    async def test_run_token_reaches_own_thread_and_agent_knowledge_only(
        self, harness: M01Harness
    ) -> None:
        await harness.declare_actions(ACTIONS + AGENT_RUN_ACTIONS)
        thread, other_thread = _ref("thread", 1), _ref("thread", 2)
        agent, other_agent = _ref("agent", 3), _ref("agent", 4)
        kset, other_kset = _ref("knowledge_set", 5), _ref("knowledge_set", 6)
        _, run = await self._run(
            harness,
            version_ref="agv_planted",
            agent_id=agent.id,
            thread_id=thread.id,
            knowledge_set_id=kset.id,
        )
        assert await harness.can(run, "thread.read_memory", Target(ref=thread))
        assert not await harness.can(run, "thread.read_memory", Target(ref=other_thread))
        for own in (agent, kset):
            assert await harness.can(run, "knowledge.search", Target(ref=own)), own.kind
        for other in (other_agent, other_kset, thread):
            assert not await harness.can(run, "knowledge.search", Target(ref=other)), other.kind
        # A run with no thread or agent recorded reaches no thread and no knowledge.
        _, bare = await self._run(harness)
        assert not await harness.can(bare, "thread.read_memory", Target(ref=thread))
        assert not await harness.can(bare, "knowledge.search", Target(ref=agent))

    async def test_undo_context_allows_only_its_one_operation_and_target(
        self, harness: M01Harness
    ) -> None:
        await harness.declare_actions(ACTIONS)
        await harness.declare_operations(OPERATIONS)
        ana_membership = await harness.member("ana@example.com", "A", "builder")
        await harness.member("bo@example.com", "A", "admin")
        ana = await harness.member_context("ana@example.com", "A")
        bo = await harness.member_context("bo@example.com", "A")
        made, other = _ref("agent", 1), _ref("agent", 2)
        await harness.register(ana, made)
        await harness.register(ana, other)
        run_id, _ = await self._assistant_run(harness, ana, frozenset({"updateAgent"}))
        undo = await harness.credentials.on_behalf_of_undo_context(ana, run_id, "deleteAgent", made)
        assert (undo.source, undo.actor.id) == ("assistant", ana.actor.id)
        # Not another target, and not another action, though Ana may do both.
        assert not await harness.can(undo, "agent.edit", Target(ref=other), operation="deleteAgent")
        assert not await harness.can(undo, "agent.read", Target(ref=made), operation="getAgent")
        # Not another operation that checks the same action on the same target.
        assert not await harness.can(undo, "agent.edit", Target(ref=made), operation="updateAgent")
        # Its one operation on its one target, once.
        assert await harness.can(undo, "agent.edit", Target(ref=made), operation="deleteAgent")
        assert not await harness.can(undo, "agent.edit", Target(ref=made), operation="deleteAgent")
        # Refused to any user but the run's on-behalf-of user, an admin included.
        refused = harness.credentials.on_behalf_of_undo_context(bo, run_id, "deleteAgent", made)
        assert await error_code(refused) == "auth.forbidden"
        # Ana's permissions are the ceiling: once she may no longer edit agents, a fresh undo
        # context for its own operation and target is refused too.
        await harness.update_role(bo, ana_membership, "viewer")
        lowered = await harness.credentials.on_behalf_of_undo_context(
            ana, run_id, "deleteAgent", made
        )
        assert not await harness.can(
            lowered, "agent.edit", Target(ref=made), operation="deleteAgent"
        )

    async def test_undo_context_admits_only_its_exact_reversing_body_and_revision(
        self, harness: M01Harness
    ) -> None:
        """oaf-kernel#172 (R32): an undo context bound to the reversing call's body digest
        (``oaf_kernel.undo.body_digest``) and ``If-Match`` admits that exact call only, as M15's
        undo binds it (oaf-kernel#171). A changed value, an extra field, an empty body, another
        revision, no revision, or no served request at all are each refused, and none of those
        refusals uses the context up: the exact call is then admitted, once."""
        await harness.declare_actions(ACTIONS)
        await harness.declare_operations(OPERATIONS)
        await harness.member("ana@example.com", "A", "builder")
        ana = await harness.member_context("ana@example.com", "A")
        made = _ref("agent", 1)
        await harness.register(ana, made)
        run_id, _ = await self._assistant_run(harness, ana, frozenset({"updateAgent"}))
        before = {"name": "Before", "instructions": "as audited"}
        undo = await harness.credentials.on_behalf_of_undo_context(
            ana, run_id, "updateAgent", made, body_digest=body_digest(before), if_match=3
        )
        assert (undo.source, undo.actor.id) == ("assistant", ana.actor.id)

        async def serving(body: Mapping[str, Any], if_match: int | None) -> bool:
            with serving_request(body_digest=body_digest(body), if_match=if_match):
                return await harness.can(
                    undo, "agent.edit", Target(ref=made), operation="updateAgent"
                )

        # The operation and target alone are not enough once the context is bound.
        assert not await harness.can(undo, "agent.edit", Target(ref=made), operation="updateAgent")
        assert not await serving({**before, "name": "Something else"}, 3)
        assert not await serving({**before, "owner": "usr_mallory"}, 3)
        assert not await serving({}, 3)
        assert not await serving(before, 4)
        assert not await serving(before, None)
        # The exact reversing call (key order is not part of the body), once.
        assert await serving(dict(reversed(list(before.items()))), 3)
        assert not await serving(before, 3)

    async def test_undo_context_bound_without_a_revision_admits_only_no_if_match(
        self, harness: M01Harness
    ) -> None:
        """oaf-kernel#172: once an undo context is bound to a body, the revision is part of the
        binding. Bound with ``if_match=None``, or with the revision left out beside a digest, it
        admits only a request that sends no ``If-Match``: any served revision is refused, and that
        refusal does not use it up."""
        await harness.declare_actions(ACTIONS)
        await harness.declare_operations(OPERATIONS)
        await harness.member("ana@example.com", "A", "builder")
        ana = await harness.member_context("ana@example.com", "A")
        made = _ref("agent", 1)
        await harness.register(ana, made)
        run_id, _ = await self._assistant_run(harness, ana, frozenset({"updateAgent"}))
        before = {"name": "Before"}
        digest = body_digest(before)
        explicit = await harness.credentials.on_behalf_of_undo_context(
            ana, run_id, "updateAgent", made, body_digest=digest, if_match=None
        )
        omitted = await harness.credentials.on_behalf_of_undo_context(
            ana, run_id, "updateAgent", made, body_digest=digest
        )
        for undo in (explicit, omitted):

            async def serving(if_match: int | None, undo: TenantContext = undo) -> bool:
                with serving_request(body_digest=digest, if_match=if_match):
                    return await harness.can(
                        undo, "agent.edit", Target(ref=made), operation="updateAgent"
                    )

            assert not await serving(3)
            assert not await serving(1)
            assert await serving(None)
            assert not await serving(None)

    async def test_record_run_scope_admits_a_webhook_firings_job_only(
        self, harness: M01Harness
    ) -> None:
        """A triggered start records its run's scope under the firing's bound ``job``, naming the
        firing's trigger (M01 row, amended 2026-11-17, oaf-api#420). Any other ``job`` is refused;
        the firing records for its own trigger and its own tenant only, and only while live."""
        trigger, other_trigger = _ref("trigger", 1), _ref("trigger", 4)
        firing = await harness.bound_job("A", "webhook_firing", {"trigger_id": trigger.id})

        def scope() -> RunScope:
            return RunScope(
                version_ref="dgv_triggered",
                started_by=firing.actor.id,
                bound_connection_ids=frozenset(),
                providers=frozenset({"prv_triggered"}),
                child_refs=frozenset(),
            )

        def record(ctx: TenantContext, run: str, trigger_id: str | None) -> Awaitable[None]:
            return harness.record_run_scope(ctx, run, scope(), trigger_id=trigger_id)

        run_id = new_id("run")
        await record(firing, run_id, trigger.id)
        claim = await harness.claim_run("A", run_id)
        assert (await harness.credentials.run_scope(claim.ctx, run_id)).providers == frozenset(
            {"prv_triggered"}
        )

        # Another trigger's run, or no trigger named: refused, and nothing written (the same run
        # id is then recorded by its own trigger's firing without ``auth.run_scope_exists``).
        b_run = new_id("run")
        assert await error_code(record(firing, b_run, other_trigger.id)) == "auth.forbidden"
        assert await error_code(record(firing, b_run, None)) == "auth.forbidden"
        firing_b = await harness.bound_job("A", "webhook_firing", {"trigger_id": other_trigger.id})
        await record(firing_b, b_run, other_trigger.id)

        # A trigger is named only under a firing's credential.
        session = await harness.context("A", "session", "admin")
        assert await error_code(record(session, new_id("run"), trigger.id)) == "auth.forbidden"

        plain = await harness.context("A", "job")
        oauth = await harness.bound_job(
            "A",
            "oauth_flow",
            {
                "client_secret_id": _ref("secret", 2).id,
                "connection_secret_id": _ref("secret", 3).id,
            },
        )
        for ctx in (plain, oauth):
            assert await error_code(record(ctx, new_id("run"), trigger.id)) == (
                "auth.credential_kind_not_accepted"
            )

        # Presented for another tenant it is refused, and writes nothing there: that tenant's own
        # firing then records the same run id without ``auth.run_scope_exists``.
        other = await harness.bound_job("B", "webhook_firing", {"trigger_id": other_trigger.id})
        crossed = firing.model_copy(update={"tenant_id": other.tenant_id})
        elsewhere = new_id("run")
        assert await error_code(record(crossed, elsewhere, trigger.id)) is not None
        await record(other, elsewhere, other_trigger.id)

        # Expired (a bound job lives at most 10 minutes): refused, nothing written.
        await harness.advance(timedelta(minutes=11))
        late = new_id("run")
        assert await error_code(record(firing, late, trigger.id)) is not None
        fresh = await harness.bound_job("A", "webhook_firing", {"trigger_id": trigger.id})
        await record(fresh, late, trigger.id)

    async def test_run_credential_minted_with_lease_expiry_and_renewed_with_lease(
        self, harness: M01Harness
    ) -> None:
        run_id = await self._queued_run(harness)
        claim = await harness.claim_run("A", run_id)  # its first and only claim
        assert await harness.credential_expires_at(claim.ctx) == claim.lease_expires_at
        await harness.advance(timedelta(seconds=10))  # one heartbeat later
        renewed = await harness.renew_run_lease(claim)
        assert renewed > claim.lease_expires_at
        assert await harness.credential_expires_at(claim.ctx) == renewed
        await harness.advance(renewed - harness.now() + timedelta(seconds=1))
        assert not await harness.is_live(claim.ctx)  # it lives exactly one claim, as renewed

    async def test_new_claim_revokes_previous_claims_run_credential_and_broker_tokens(
        self, harness: M01Harness
    ) -> None:
        """A run is claimed again only once its lease has lapsed (a lost box, M09 section 2), and
        by then the old credential has expired on its own. So the test reads the **revoked** flag,
        which expiry never sets: what fix I4 adds is that a zombie box of the superseded claim is
        refused by revocation, not left to a clock."""
        run_id = await self._queued_run(harness)
        first = await harness.claim_run("A", run_id)
        token = _sha256(
            (await harness.credentials.issue_broker_token(first.ctx, run_id)).get_secret_value()
        )
        box = BrokerBinding(box_address="10.88.0.2")
        await harness.credentials.bind_broker_token(first.ctx, run_id, box)
        _, other = await self._run(harness)
        first_hash = first.ctx.credential_hash.get_secret_value()
        assert not await harness.credential_revoked(first_hash)

        await harness.advance(first.lease_expires_at - harness.now() + timedelta(seconds=1))
        assert not await harness.credential_revoked(first_hash)  # expired, not yet revoked
        second = await harness.claim_run("A", run_id)

        assert await harness.credential_revoked(first_hash)
        assert await harness.credential_revoked(token)
        assert await error_code(harness.credentials.resolve_broker_token(token, box)) == (
            "auth.broker_token_invalid"
        )
        assert await harness.is_live(second.ctx)
        assert not await harness.credential_revoked(other.credential_hash.get_secret_value())

    async def test_bound_job_credential_reaches_only_its_scope(self, harness: M01Harness) -> None:
        await harness.declare_actions(ACTIONS + JOB_ACTIONS)
        client, connection, elsewhere = _ref("secret", 1), _ref("secret", 2), _ref("secret", 3)
        trigger, other_trigger = _ref("trigger", 4), _ref("trigger", 5)
        oauth = await harness.bound_job(
            "A",
            "oauth_flow",
            {"client_secret_id": client.id, "connection_secret_id": connection.id},
        )
        assert await harness.can(oauth, "secret.use", Target(ref=client))
        assert not await harness.can(oauth, "secret.use", Target(ref=connection))
        assert not await harness.can(oauth, "secret.use", Target(ref=elsewhere))
        assert not await harness.can(oauth, "secret.replace", Target(ref=client))
        assert not await harness.can(oauth, "trigger.fire", Target(ref=trigger))
        assert await harness.can(oauth, "secret.replace", Target(ref=connection))

        firing = await harness.bound_job("A", "webhook_firing", {"trigger_id": trigger.id})
        assert await harness.can(firing, "trigger.fire", Target(ref=trigger))
        assert not await harness.can(firing, "trigger.fire", Target(ref=other_trigger))
        assert not await harness.can(firing, "secret.use", Target(ref=client))
        # An unbound job, by contrast, reaches every job_ok action: the confinement is the binding.
        plain_job = await harness.context("A", "job")
        assert await harness.can(plain_job, "secret.use", Target(ref=elsewhere))

    async def test_bound_job_credential_single_use_and_expires_within_10_minutes(
        self, harness: M01Harness
    ) -> None:
        await harness.declare_actions(ACTIONS + JOB_ACTIONS)
        client, connection = _ref("secret", 1), _ref("secret", 2)
        scope = {"client_secret_id": client.id, "connection_secret_id": connection.id}
        oauth = await harness.bound_job("A", "oauth_flow", scope)
        spent = oauth.credential_hash.get_secret_value()
        assert await harness.credential_expires_at(oauth) <= harness.now() + timedelta(minutes=10)
        # A permission check spends nothing: checking twice leaves the replace still open.
        assert await harness.can(oauth, "secret.replace", Target(ref=connection))
        assert await harness.can(oauth, "secret.replace", Target(ref=connection))
        # A store that fails after the decision rolls back, so the callback may retry.
        assert await error_code(harness.store_token(oauth, connection.id, fails=True)) is not None
        assert not await harness.credential_revoked(spent)
        assert await harness.can(oauth, "secret.use", Target(ref=client))
        # The store that completes spends it: a second replace is refused.
        await harness.store_token(oauth, connection.id)
        assert await harness.credential_revoked(spent)
        assert await error_code(harness.store_token(oauth, connection.id)) == "auth.forbidden"
        assert not await harness.can(oauth, "secret.use", Target(ref=client))
        # Or the callback ends without a store: it goes then.
        unused = await harness.bound_job("A", "oauth_flow", scope)
        await harness.end_oauth_callback(unused)
        assert await harness.credential_revoked(unused.credential_hash.get_secret_value())

        firing = await harness.bound_job(
            "A", "webhook_firing", {"trigger_id": _ref("trigger", 4).id}
        )
        expires = await harness.credential_expires_at(firing)
        assert expires <= harness.now() + timedelta(minutes=10)
        await harness.advance(expires - harness.now() + timedelta(seconds=1))
        assert not await harness.can(firing, "trigger.fire", Target(ref=_ref("trigger", 4)))

    async def test_file_link_credential_reaches_one_file_and_method_only(
        self, harness: M01Harness
    ) -> None:
        await harness.declare_actions(ACTIONS + FILE_ACTIONS)
        await harness.member("ana@example.com", "A", "admin")
        issuer = await harness.member_context("ana@example.com", "A")
        mine, other = _ref("file", 1), _ref("file", 2)
        get = await harness.file_link_credential(issuer, mine.id, "GET")
        put = await harness.file_link_credential(issuer, mine.id, "PUT")
        assert await harness.can(get, "file.read_content", Target(ref=mine))
        assert not await harness.can(get, "file.write_content", Target(ref=mine))
        assert not await harness.can(get, "file.read_content", Target(ref=other))
        assert await harness.can(put, "file.write_content", Target(ref=mine))
        assert not await harness.can(put, "file.read_content", Target(ref=mine))
        assert not await harness.can(put, "file.write_content", Target(ref=other))
        for spec in ACTIONS:  # never the issuing credential's scope
            assert not await harness.can(get, spec.name, Target(ref=mine)), spec.name

    # --- phase 4: approval links (R16) ---------------------------------------------------------

    async def _approval_world(self, harness: M01Harness) -> tuple[TenantContext, str, str]:
        """An owner who issues links, and a builder ``ana`` who may answer (``ANSWER``)."""
        await harness.declare_actions(ACTIONS + (ANSWER,))
        await harness.member("owner@example.com", "A", "owner")
        ana_membership = await harness.member("ana@example.com", "A", "builder")
        owner = await harness.member_context("owner@example.com", "A")
        ana = (await harness.member_context("ana@example.com", "A")).actor.id
        return owner, ana, ana_membership

    async def test_approval_link_answers_only_its_pending_action_for_its_recipient_once(
        self, harness: M01Harness
    ) -> None:
        owner, ana, _ = await self._approval_world(harness)
        mine, other = _ref("pending_action", 1), _ref("pending_action", 2)
        soon = harness.now() + timedelta(hours=1)
        for decision in ("approvePendingAction", "rejectPendingAction"):
            link = await harness.issue_approval_link(owner, mine.id, ana, soon)
            ctx = await harness.resolve_bearer(link)
            assert (ctx.credential, ctx.actor.kind, ctx.actor.id) == ("approval_link", "user", ana)
            # Never another action, never another operation, never an in-process call.
            assert not await harness.can(ctx, ANSWER.name, Target(ref=other), operation=decision)
            for operation in (*sorted(APPROVAL_READ_OPERATIONS), "listPendingActions", None):
                assert not await harness.can(
                    ctx, ANSWER.name, Target(ref=other), operation=operation
                ), operation
            for operation in ("listPendingActions", None):
                assert not await harness.can(
                    ctx, ANSWER.name, Target(ref=mine), operation=operation
                ), operation
            for spec in ACTIONS:  # nothing the recipient's own session could do
                assert not await harness.can(ctx, spec.name, operation=decision), spec.name
            # It may read its own action (oaf-kernel#220), and reading spends nothing: the
            # reads before the answer, however many, leave the answer to come.
            for read in sorted(APPROVAL_READ_OPERATIONS) * 2:
                assert await harness.can(ctx, ANSWER.name, Target(ref=mine), operation=read)
            # Its one answer, once: approve or reject, never both, never twice.
            assert await harness.can(ctx, ANSWER.name, Target(ref=mine), operation=decision)
            for again in sorted(APPROVAL_OPERATIONS):
                assert not await harness.can(ctx, ANSWER.name, Target(ref=mine), operation=again)
            # Once its action is answered, it reads nothing either.
            for read in sorted(APPROVAL_READ_OPERATIONS):
                assert not await harness.can(ctx, ANSWER.name, Target(ref=mine), operation=read)
        # Bound to a recipient of the issuing tenant: a stranger gets no link.
        await harness.member("stranger@example.com", "B", "owner")
        stranger = (await harness.member_context("stranger@example.com", "B")).actor.id
        with pytest.raises(ApiError) as refused:
            await harness.issue_approval_link(owner, mine.id, stranger, soon)
        assert refused.value.code == "auth.forbidden"

    async def test_approval_link_refused_when_recipient_lost_permission(
        self, harness: M01Harness
    ) -> None:
        owner, ana, membership = await self._approval_world(harness)
        action = _ref("pending_action", 1)
        soon = harness.now() + timedelta(hours=1)
        demoted = await harness.resolve_bearer(
            await harness.issue_approval_link(owner, action.id, ana, soon)
        )
        removed = await harness.resolve_bearer(
            await harness.issue_approval_link(owner, action.id, ana, soon)
        )
        # The role is read at answer time, not when the link was sent.
        await harness.update_role(owner, membership, "viewer")
        assert not await harness.can(
            demoted, ANSWER.name, Target(ref=action), operation="approvePendingAction"
        )
        for read in sorted(APPROVAL_READ_OPERATIONS):  # nor read what it may no longer answer
            assert not await harness.can(demoted, ANSWER.name, Target(ref=action), operation=read)
        await harness.update_role(owner, membership, "builder")
        await harness.remove_member(owner, membership)
        assert not await harness.can(
            removed, ANSWER.name, Target(ref=action), operation="rejectPendingAction"
        )

    async def test_approval_link_expiry_capped_at_lifetime(self, harness: M01Harness) -> None:
        owner, ana, _ = await self._approval_world(harness)
        action = _ref("pending_action", 1)
        asked_long = await harness.issue_approval_link(
            owner, action.id, ana, harness.now() + timedelta(hours=48)
        )
        asked_short = await harness.issue_approval_link(
            owner, action.id, ana, harness.now() + timedelta(hours=1)
        )
        await harness.advance(timedelta(hours=1, seconds=1))
        with pytest.raises(ApiError) as short:
            await harness.resolve_bearer(asked_short)
        assert short.value.code == "auth.unauthenticated"
        await harness.resolve_bearer(asked_long)  # still live: 24 h is the cap, not 1 h
        await harness.advance(timedelta(hours=23))  # 24 h and 1 s after it was issued
        with pytest.raises(ApiError) as long:
            await harness.resolve_bearer(asked_long)
        assert long.value.code == "auth.unauthenticated"

    # --- phase 2, real only: the definers -------------------------------------------------------

    async def _mint(
        self,
        harness: M01Harness,
        issuer: TenantContext,
        *,
        tenant: str = "A",
        link_id: str | None = None,
        method: Literal["GET", "PUT"] = "GET",
    ) -> MintedLink:
        return await harness.mint_file_link(
            issuer,
            tenant=tenant,
            link_id=link_id or _uuid(),
            file_id=_uuid(),
            method=method,
            link_expires_at=harness.now() + timedelta(minutes=15),
        )

    async def test_file_link_mint_refuses_issuer_of_another_tenant(
        self, harness: M01Harness
    ) -> None:
        await harness.member("ana@example.com", "A", "admin")
        issuer = await harness.member_context("ana@example.com", "A")
        with pytest.raises(DbRefused) as refused:
            await self._mint(harness, issuer, tenant="B")
        assert not refused.value.privilege  # the definer's own check, not a missing grant
        assert (await self._mint(harness, issuer)).credential_id

    async def test_issuing_credential_id_cannot_be_written_by_application(
        self, harness: M01Harness
    ) -> None:
        for statement in (
            "INSERT INTO m18_files.file_links (issuing_credential_id) VALUES (gen_random_uuid())",
            "UPDATE m18_files.file_links SET issuing_credential_id = gen_random_uuid()",
        ):
            refused = await refusal(harness, "oaf_app", [(statement, {})])
            assert refused is not None and refused.privilege, statement

    async def test_redeem_file_link_refused_when_issuing_credential_dead(
        self, harness: M01Harness
    ) -> None:
        await harness.member("ana@example.com", "A", "admin")
        revoked, expiring = (
            await harness.login("ana@example.com"),
            await harness.login("ana@example.com"),
        )
        revoked_ctx, expiring_ctx = await harness.resolve(revoked), await harness.resolve(expiring)
        assert (await self._mint(harness, revoked_ctx)).credential_id  # live: it mints
        await harness.logout(revoked)
        with pytest.raises(DbRefused):
            await self._mint(harness, revoked_ctx)
        await harness.advance(timedelta(minutes=15, seconds=1))
        with pytest.raises(DbRefused):
            await self._mint(harness, expiring_ctx)

    async def test_mint_file_link_credential_returns_its_credential_id(
        self, harness: M01Harness
    ) -> None:
        await harness.member("ana@example.com", "A", "admin")
        issuer = await harness.member_context("ana@example.com", "A")
        minted = await self._mint(harness, issuer)
        value_hash = _sha256(minted.value.get_secret_value())
        rows = await harness.db(
            "oaf_owner",
            "SELECT credential_id::text FROM oaf.credentials WHERE hash = :hash",
            {"hash": value_hash},
        )
        assert list(rows) == [(minted.credential_id,)]
        assert minted.credential_id != value_hash
        link = await harness.resolve_bearer(minted.value)
        [in_scope] = await harness.db_transaction(
            "oaf_app", [("SELECT oaf.current_credential_id()::text", {})], ctx=link
        )
        assert list(in_scope) == [(minted.credential_id,)]

    async def test_mint_file_link_credential_refuses_second_credential_for_put_link(
        self, harness: M01Harness
    ) -> None:
        await harness.member("ana@example.com", "A", "admin")
        issuer = await harness.member_context("ana@example.com", "A")
        put_link, get_link = _uuid(), _uuid()
        await self._mint(harness, issuer, link_id=put_link, method="PUT")
        with pytest.raises(DbRefused):
            await self._mint(harness, issuer, link_id=put_link, method="PUT")
        # A GET link is redeemed as often as it is used before it expires.
        await self._mint(harness, issuer, link_id=get_link)
        await self._mint(harness, issuer, link_id=get_link)
        # Held by the index, not by a write to M18's row: two concurrent redemptions cannot both
        # pass a check neither has committed yet.
        indexes = await harness.db(
            "oaf_owner",
            "SELECT indexdef FROM pg_indexes WHERE schemaname = 'oaf' "
            "AND tablename = 'credentials' AND indexdef ILIKE '%UNIQUE%bound_source_id%'",
        )
        assert list(indexes), "no unique index on oaf.credentials.bound_source_id"

    async def test_file_link_row_records_issuer_actor_from_m1_row_and_is_kept_until_link_expiry(
        self, harness: M01Harness
    ) -> None:
        await harness.member("ana@example.com", "A", "admin")
        issuer = await harness.member_context("ana@example.com", "A")
        link_expiry = harness.now() + timedelta(minutes=15)
        minted = await harness.mint_file_link(
            issuer,
            tenant="A",
            link_id=_uuid(),
            file_id=_uuid(),
            method="PUT",
            link_expires_at=link_expiry,
        )
        rows = await harness.db(
            "oaf_owner",
            "SELECT issuer_credential_id::text, issuer_kind, issuer_subject_id::text, expires_at "
            "FROM oaf.credentials WHERE hash = :hash",
            {"hash": _sha256(minted.value.get_secret_value())},
        )
        [(issuer_id, kind, subject, expires_at)] = list(rows)
        issuing = await harness.db(
            "oaf_owner",
            "SELECT credential_id::text, kind, subject_id::text FROM oaf.credentials "
            "WHERE hash = :hash",
            {"hash": issuer.credential_hash.get_secret_value()},
        )
        assert [(issuer_id, kind, subject)] == list(issuing)  # copied from M1's own row
        assert kind == "session"
        assert expires_at <= link_expiry  # never after the link
        # The row outlives the issuer's own revocation: the audit actor stays readable.
        await harness.db(
            "oaf_owner",
            "UPDATE oaf.credentials SET revoked = true WHERE hash = :hash",
            {"hash": issuer.credential_hash.get_secret_value()},
        )
        kept = await harness.db(
            "oaf_owner",
            "SELECT count(*) FROM oaf.credentials WHERE hash = :hash",
            {"hash": _sha256(minted.value.get_secret_value())},
        )
        assert list(kept) == [(1,)]

    async def test_current_file_link_returns_link_file_and_method(
        self, harness: M01Harness
    ) -> None:
        await harness.member("ana@example.com", "A", "admin")
        issuer = await harness.member_context("ana@example.com", "A")
        link_id, file_id = _uuid(), _uuid()
        minted = await harness.mint_file_link(
            issuer,
            tenant="A",
            link_id=link_id,
            file_id=file_id,
            method="PUT",
            link_expires_at=harness.now() + timedelta(minutes=15),
        )
        link = await harness.resolve_bearer(minted.value)
        statement = "SELECT link_id::text, file_id::text, method FROM oaf.current_file_link()"
        [rows] = await harness.db_transaction("oaf_app", [(statement, {})], ctx=link)
        assert list(rows) == [(link_id, file_id, "PUT")]
        # Under any other credential it names nothing.
        [none] = await harness.db_transaction(
            "oaf_app",
            [("SELECT count(*) FROM oaf.current_file_link() WHERE link_id IS NOT NULL", {})],
            ctx=issuer,
        )
        assert list(none) == [(0,)]

    async def test_mint_bound_job_refuses_source_row_not_of_this_transaction(
        self, harness: M01Harness
    ) -> None:
        for kind in ("oauth_flow", "webhook_firing"):
            source = await harness.bound_job_source("A", kind)
            call = (
                "SELECT oaf.mint_bound_job_credential(:kind, :row)",
                {"kind": kind, "row": source.source_id},
            )
            ran = await refusal(harness, source.owner_role, [call], setup=source.in_transaction)
            assert ran is None, kind
            # The same row, now committed by that earlier transaction: refused by the check.
            later = await refusal(harness, source.owner_role, [call])
            assert later is not None and not later.privilege, kind

    async def test_mint_bound_job_accepts_reopened_uncommitted_firing_only(
        self, harness: M01Harness
    ) -> None:
        for committed in (False, True):
            source = await harness.reopened_firing("A", run_committed=committed)
            call = (
                "SELECT oaf.mint_bound_job_credential('webhook_firing', :row)",
                {"row": source.source_id},
            )
            ran = await refusal(harness, source.owner_role, [call], setup=source.in_transaction)
            if committed:
                assert ran is not None and not ran.privilege  # a committed firing's row
            else:
                assert ran is None  # reopened, its run never committed

    async def test_mint_bound_job_executable_only_by_its_two_owner_roles(
        self, harness: M01Harness
    ) -> None:
        owners = await harness.db(
            "oaf_owner",
            "SELECT pg_get_userbyid(p.proowner) FROM pg_proc p JOIN pg_namespace n "
            "ON n.oid = p.pronamespace WHERE (n.nspname, p.proname) IN "
            "(('m05_tools', 'consume_oauth_flow'), ('oaf', 'enqueue_webhook_firing'))",
        )
        expected = {str(r[0]) for r in owners}
        assert len(expected) == 2, expected
        grantees = await harness.db(
            "oaf_owner",
            "SELECT DISTINCT grantee FROM information_schema.routine_privileges "
            "WHERE routine_schema = 'oaf' AND routine_name = 'mint_bound_job_credential' "
            "AND privilege_type = 'EXECUTE' AND grantee <> ("
            "SELECT pg_get_userbyid(p.proowner) FROM pg_proc p JOIN pg_namespace n "
            "ON n.oid = p.pronamespace WHERE n.nspname = 'oaf' "
            "AND p.proname = 'mint_bound_job_credential')",
        )
        assert {str(r[0]) for r in grantees} == expected
        for role in ("oaf_app", "oaf_worker", "oaf_auth"):
            refused = await refusal(
                harness,
                role,
                [("SELECT oaf.mint_bound_job_credential('oauth_flow', gen_random_uuid())", {})],
            )
            assert refused is not None and refused.privilege, role

    async def test_revoke_firing_credentials_revokes_every_credential_of_the_firing(
        self, harness: M01Harness
    ) -> None:
        creds = await harness.firing_credentials("A")
        owner = await harness.firing_outcome_owner()
        call = ("SELECT oaf.revoke_firing_credentials(:firing)", {"firing": creds.firing_id})
        assert await refusal(harness, owner, [call]) is None
        hashes = {
            name: ctx.credential_hash.get_secret_value()
            for name, ctx in (
                ("expired", creds.expired),
                ("reopened", creds.reopened),
                ("other_firing", creds.other_firing),
            )
        }
        revoked = {}
        for name, value in hashes.items():
            rows = await harness.db(
                "oaf_owner", "SELECT revoked FROM oaf.credentials WHERE hash = :h", {"h": value}
            )
            [(flag,)] = list(rows)
            revoked[name] = bool(flag)
        assert revoked == {"expired": True, "reopened": True, "other_firing": False}

    async def test_revoke_firing_credentials_waits_for_a_start_holding_the_row_for_share(
        self, harness: M01Harness
    ) -> None:
        creds = await harness.firing_credentials("A")
        waited, revoked = await harness.revocation_waits_for_scoped_transaction(
            creds.firing_id, creds.reopened
        )
        assert waited, "the revocation did not wait for the scoped transaction"
        assert revoked, "the revocation did not land once the scoped transaction committed"

    async def test_revoke_firing_credentials_executable_only_by_firing_outcome_owner(
        self, harness: M01Harness
    ) -> None:
        creds = await harness.firing_credentials("A")
        call = ("SELECT oaf.revoke_firing_credentials(:firing)", {"firing": creds.firing_id})
        for role in ("oaf_app", "oaf_worker", "oaf_auth"):
            refused = await refusal(harness, role, [call])
            assert refused is not None and refused.privilege, role
        assert await harness.is_live(creds.reopened)  # nothing a refused call did stuck
        assert await refusal(harness, await harness.firing_outcome_owner(), [call]) is None

    async def test_guard_pins_module_owned_oaf_definers_by_signature(
        self, harness: M01Harness
    ) -> None:
        for change in (
            "overload_firing_outcome",
            "overload_complete_link_upload",
            "rewrite_firing_outcome_body",
            "rewrite_complete_link_upload_body",
        ):
            assert await harness.guard_failures_after(change), change
