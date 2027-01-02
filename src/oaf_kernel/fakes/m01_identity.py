# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""``FakeIdentity``: M01 Identity & access in memory (contract M01 section 6).

It implements ``Authorizer``, ``Credentials``, ``Directory``, ``SetupHooks`` and the kernel
``ContextResolver`` over dicts, with an injectable clock, plus the phase 1 public operations of
section 3 that the M01 suite drives (no HTTP layer: no cookie, ``Origin`` or header checks).
``authorize`` follows section 2 *How ``authorize`` decides* steps 1-5 and is the reference the real
one is tested against.

The modules M1 depends on that have no fake in this kernel yet are stood in for by plain state the
caller seeds: tenant state, publisher flag, parent link and signup key (M2, M3) through
``set_tenant``; installations, support grants, delegation actions and lifecycle rows (M2) through
``add_installation``, ``add_support_grant``, ``set_delegation_actions`` and
``record_lifecycle``; email delivery (M13) through ``email_configured`` and ``outbox``; audit
(M13) through ``audit``. Methods for later phases raise ``NotImplementedError`` naming the phase.
"""

import base64
import hashlib
import hmac
import secrets
import struct
from collections import Counter
from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import Any, Literal
from urllib.parse import quote

from fastapi import Request
from pydantic import SecretStr

from oaf_kernel.context import Actor, AuditSource, CredentialKind, TenantContext
from oaf_kernel.contracts.m01_identity import (
    APPROVAL_LINK_OPERATIONS,
    APPROVAL_LINK_READ_OPERATIONS,
    CURRENT_BOUND_TARGETS,
    CURRENT_OPERATION,
    CURRENT_REQUEST,
    ROLE_ORDER,
    RUN_WORKFLOWS_TARGETLESS_OPERATIONS,
    UNBOUND,
    ActionSpec,
    ApiKeyScope,
    AuthHealth,
    BrokerBinding,
    BrokerGrant,
    BuyerApiKey,
    FirstAdmin,
    MemberContact,
    OAuthClientTokens,
    OperationReads,
    OperatorRecovery,
    RateLimit,
    Role,
    RunScope,
    Target,
    TargetRef,
    Unbound,
)
from oaf_kernel.contracts.m09_orchestrator import (
    OPERATION_READS as CONFIRMATION_READS,
)
from oaf_kernel.contracts.m13_observability import (
    Email,
    TenantedEmailTemplate,
    UntenantedEmailTemplate,
)
from oaf_kernel.errors import ApiError
from oaf_kernel.fakes.clock import FakeClock
from oaf_kernel.ids import new_id

# Exact values (contract section 1 and 3; ADR 0009).
ACCESS_TOKEN_LIFETIME = timedelta(minutes=15)
REFRESH_IDLE = timedelta(days=7)
#: The approval-link lifetime (section 1 ``installation_auth_settings``, default 24 h).
APPROVAL_LINK_LIFETIME = timedelta(hours=24)
REFRESH_ABSOLUTE = timedelta(days=30)
REFRESH_GRACE = timedelta(seconds=10)
HANDOFF_LIFETIME = timedelta(seconds=60)
INVITATION_LIFETIME = timedelta(days=7)
OPERATOR_STEP_UP_WINDOW = timedelta(minutes=15)
BUYER_FIRST_KEY_LIFETIME = timedelta(days=90)
ONE_YEAR = timedelta(days=365)
TOTP_STEP_SECONDS = 30

# Status of every code this fake raises (section 5; kernel codes; M2's tenant codes).
STATUS: dict[str, int] = {
    "auth.invalid_credentials": 401,
    "auth.email_not_verified": 403,
    "auth.signup_closed": 403,
    "auth.signup_domain_not_allowed": 403,
    "auth.email_taken": 409,
    "auth.weak_password": 400,
    "auth.second_factor_invalid": 401,
    "auth.step_up_required": 401,
    "auth.origin_refused": 403,
    "auth.auth_header_required": 403,
    "auth.two_factor_enrolment_required": 403,
    "auth.restore_not_allowed": 403,
    "auth.refresh_invalid": 401,
    "auth.refresh_reused": 401,
    "auth.handoff_invalid": 400,
    "auth.verifier_mismatch": 400,
    "auth.provider_not_configured": 400,
    "auth.provider_error": 502,
    "auth.membership_not_found": 404,
    "auth.already_member": 409,
    "auth.last_owner": 409,
    "auth.reset_link_not_allowed": 403,
    "auth.role_too_high": 403,
    "auth.invitation_invalid": 404,
    "auth.invitation_expired": 410,
    "auth.invitation_email_mismatch": 403,
    "auth.token_invalid": 400,
    "auth.token_expired": 410,
    "auth.two_factor_already_enrolled": 409,
    "auth.two_factor_required_for_role": 409,
    "auth.team_not_found": 404,
    "auth.team_name_taken": 409,
    "auth.resource_not_found": 404,
    "auth.action_not_shareable": 400,
    "auth.api_key_not_found": 404,
    "auth.expiry_required": 400,
    "auth.operator_required": 403,
    "auth.setup_already_done": 409,
    "auth.user_not_found": 404,
    "auth.credential_kind_not_accepted": 403,
    "auth.run_scope_exists": 409,
    "auth.broker_token_invalid": 401,
    "auth.broker_token_unbound": 403,
    "auth.broker_token_already_bound": 409,
    "auth.run_credential_already_bound": 409,
    "auth.rotation_not_allowed": 403,
    "auth.unauthenticated": 401,
    "auth.forbidden": 403,
    "request.validation": 422,
    "tenant.suspended": 403,
    "tenant.deleted": 410,
    "tenant.invalid_state": 409,
    "tenant.grace_expired": 410,
}

# The first-admin exception (section 2, *Operator two-factor*): the only operations an operator's
# session reaches until its user confirms two-factor enrolment.
ENROLMENT_OPERATIONS = frozenset(
    {
        "getCurrentUser",
        "startTwoFactorEnrollment",
        "confirmTwoFactorEnrollment",
        "logout",
        "getSetupStatus",
    }
)

TenantState = Literal["active", "suspended", "deleted"]
SignUpMode = Literal["invite_only", "open"]


def _err(code: str) -> ApiError:
    return ApiError(code, status=STATUS.get(code, 400))


def _bound_target_allows(entry: OperationReads, target_id: str | None) -> bool:
    """``OperationReads.bound_to``: ``catalogue`` reaches no tenant row, so only a check with no
    target; every other binding only a target in the set the owning module resolved for this
    request, for this binding. No set, or one resolved for another binding, admits nothing: a read
    on another target is refused even when the user can see it.

    The one targetless exception under ``run_workflows`` (glue#367): a source-free
    ``checkExpression`` reads no tenant row, so its read with no target is admitted
    (``RUN_WORKFLOWS_TARGETLESS_OPERATIONS``). ``entry`` is the served operation's own row, so the
    exception is keyed on the operation being served; a missing target under any other operation
    -- ``getWorkflow``, ``previewExpression`` -- is refused."""
    if entry.bound_to == "catalogue":
        return target_id is None
    if target_id is None:
        return (
            entry.bound_to == "run_workflows"
            and entry.operation_id in RUN_WORKFLOWS_TARGETLESS_OPERATIONS
        )
    bound = CURRENT_BOUND_TARGETS.get()
    return (
        target_id is not None
        and bound is not None
        and bound.bound_to == entry.bound_to
        and target_id in bound.target_ids
    )


def confirmed_read_or_forbidden(read: str, target_id: str) -> None:
    """M1's step 1 for a **confirmation read**, where the module serving the read stands in for M1
    (oaf-kernel#228).

    A real M06 or M08 asks M1 for the ``agent.read`` or ``workflow.read`` the confirmation needs,
    and M1 admits it only as a named secondary read of the operation being served
    (``CURRENT_OPERATION``) and only on the targets the owning module resolved for that binding
    (``CURRENT_BOUND_TARGETS``, set by the receiving handler from the call's confirmed target --
    ``serving_confirmed_read``). Every other kernel fake carries its own stand-in for M1's steps
    2-4; this is the one piece of step 1 those two fakes need, and it is here so that all three
    read one rule: the same ``_bound_target_allows`` ``FakeIdentity`` applies, over the kernel's own
    ``OPERATION_READS`` table, which is what says which reads an operation names.

    Raises ``auth.forbidden`` when nothing is served, when the served operation does not name this
    read bound to its confirmed target, or when the read's target is not the one confirmed -- even
    a target the on-behalf-of user can see.
    """
    serving = CURRENT_OPERATION.get()
    row = next((r for r in CONFIRMATION_READS if r.operation_id == serving), None)
    if (
        row is None
        or row.bound_to != "confirmed_target"
        or read not in row.reads
        or not _bound_target_allows(row, target_id)
    ):
        raise _err("auth.forbidden")


#: Why a credential is or is not usable. ``live`` is the only usable state; ``never_issued`` is a
#: harness mistake rather than a platform outcome and the seams raise on it (oaf-kernel#137).
CredentialState = Literal["live", "revoked", "expired", "other_tenant", "never_issued"]


def hash_token(value: str) -> str:
    """sha256 of a bearer value: the credential row's key (never the value itself)."""
    return hashlib.sha256(value.encode()).hexdigest()


def _new_bearer() -> SecretStr:
    return SecretStr(secrets.token_urlsafe(32))  # 256 random bits


def totp_code(seed: bytes, step: int) -> str:
    """RFC 6238 (HMAC-SHA1, 6 digits) for one 30-second step."""
    digest = hmac.new(seed, struct.pack(">Q", step), hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    value = struct.unpack(">I", digest[offset : offset + 4])[0] & 0x7FFFFFFF
    return f"{value % 1_000_000:06d}"


# This fake's email purposes, as M13's template names, split by the path that sends them (M13
# contract section 2, amended 2026-11-02). ``password_reset`` is in both because reset mail is two
# paths: ``requestPasswordReset`` is self-service and forwards no credential, while
# ``createPasswordResetLink`` is admin-triggered under a ``session``.
_UNTENANTED_TEMPLATE: dict[str, UntenantedEmailTemplate] = {
    "verify_email": "verify_email",
    "reset_password": "password_reset",
}
_TENANTED_TEMPLATE: dict[str, TenantedEmailTemplate] = {
    "reset_password": "password_reset",
    "invitation": "invitation",
}


def link_token(link: str) -> SecretStr:
    """The token carried in a copyable link's fragment (``…#token=<value>``)."""
    _, sep, token = link.partition("#token=")
    if not sep:
        raise ValueError("not a link this fake issued")
    return SecretStr(token)


# --- rows -----------------------------------------------------------------------------------


@dataclass
class _Sealed:
    """Stand-in for an M3 installation-key seal: bound to its context (the user id)."""

    nonce: bytes
    ciphertext: bytes
    tag: bytes


@dataclass
class _User:
    id: str
    email: str
    name: str
    language: Literal["en", "es"]
    password: str
    verified: bool
    theme: str = "system"


@dataclass
class _TwoFactor:
    sealed_seed: _Sealed
    enrolled_at: datetime
    last_used_step: int = -1


@dataclass
class _Enrollment:
    id: str
    user_id: str
    sealed_seed: _Sealed


@dataclass
class _Tenant:
    id: str
    state: TenantState = "active"
    is_publisher: bool = False
    parent_id: str | None = None
    purge_after: datetime | None = None
    require_two_factor: bool = False
    key_ready: bool = True


@dataclass
class _Membership:
    id: str
    user_id: str
    tenant_id: str
    role: Role
    removed: bool = False


@dataclass
class _Family:
    id: str
    user_id: str
    created_at: datetime
    auth_time: datetime
    auth_method: str
    second_factor_at: datetime | None
    last_tenant_id: str
    revoked: bool = False
    client_id: str | None = None  # phase 5: set on an MCP OAuth client's chain
    second_factor_satisfied: bool = False
    """Phase 5: the tenant's two-factor **policy** was met, separately from ``second_factor_at``.

    The two facts had been one field and they are not the same question. ``second_factor_at``
    records *when*, and ``require_operator`` reads it as step-up recency, so a client chain must
    not carry it. But ``_check_target_factor`` reads the same field to ask whether the policy was
    met at all -- so leaving it None made a client chain in a two-factor tenant **unable to ever
    refresh**, which is the state such an install spends its whole life in.
    """


@dataclass
class _Refresh:
    hash: str = field(repr=False)  # a bearer value at the database layer
    family_id: str
    issued_at: datetime
    superseded_at: datetime | None = None
    grace_hits: int = 0


@dataclass
class _Credential:
    hash: str = field(repr=False)  # a bearer value at the database layer
    credential_id: str
    tenant_id: str
    kind: CredentialKind | Literal["broker"]
    subject_id: str
    expires_at: datetime
    revoked: bool = False
    family_id: str | None = None
    auth_time: datetime | None = None
    auth_method: str | None = None
    restore: bool = False
    acting_tenant_id: str | None = None
    installation_ids: frozenset[str] = frozenset()
    support_grant_id: str | None = None
    # broker tokens (phase 2): the run credential that issued it, and where it may be presented
    run_credential_hash: str | None = field(default=None, repr=False)
    broker_binding: BrokerBinding | None = None
    # bound ``job`` (fix round 3) and ``file_link`` (R27, T9, T14) credentials
    # ``alert_rule``: M13's delivery job for a rule whose channel is a workflow (glue#372, P4S-40).
    bound_source_kind: Literal["oauth_flow", "webhook_firing", "file_link", "alert_rule"] | None = (
        None
    )
    bound_source_id: str | None = None
    bound_scope: dict[str, str] = field(default_factory=dict)
    file_id: str | None = None
    method: Literal["GET", "PUT"] | None = None
    # ``approval_link`` (R16): the one pending action, and whether its one answer was admitted.
    pending_action_id: str | None = None
    spent: bool = False


@dataclass
class _UndoContext:
    run_id: str
    operation_id: str
    target: TargetRef
    # oaf-kernel#172: the exact reversing call, when the caller bound it (M15 always does).
    body_digest: str | None = None
    if_match: int | None | Unbound = UNBOUND
    used: bool = False

    def matches_served_request(self) -> bool:
        """The request being served (``CURRENT_REQUEST``) sends the bound body and revision. An
        unset ``CURRENT_REQUEST`` never matches a bound context. Once bound, the revision is part
        of the binding: ``None`` (or ``UNBOUND`` beside a digest) matches only no ``If-Match``."""
        if self.body_digest is None and self.if_match is UNBOUND:
            return True  # the unbound form: its operation and target only
        served = CURRENT_REQUEST.get()
        if served is None:
            return False
        if self.body_digest is not None and served.body_digest != self.body_digest:
            return False
        expected = None if self.if_match is UNBOUND else self.if_match
        return served.if_match == expected


@dataclass
class _ApiKey:
    id: str
    tenant_id: str
    name: str
    role: Role
    created_at: datetime
    expires_at: datetime
    created_by: str
    hash: str = field(repr=False)  # a bearer value at the database layer
    revoked_at: datetime | None = None
    self_rotating: bool = False
    rotated_from: str | None = None
    issued_to_publisher: bool = False
    scope: ApiKeyScope | None = None  # phase 5
    rate_limit: RateLimit | None = None  # phase 5


@dataclass
class _Invitation:
    id: str
    tenant_id: str
    email: str
    role: Role
    token_hash: str = field(repr=False)
    invited_by: str
    expires_at: datetime
    accepted_at: datetime | None = None
    revoked_at: datetime | None = None
    team_ids: tuple[str, ...] = ()


@dataclass
class _EmailToken:
    hash: str = field(repr=False)  # a bearer value at the database layer
    user_id: str
    purpose: Literal["verify_email", "reset_password"]
    used: bool = False
    invitation_id: str | None = None


@dataclass
class _Handoff:
    hash: str = field(repr=False)  # a bearer value at the database layer
    user_id: str
    verifier_hash: str
    created_at: datetime
    used: bool = False


@dataclass
class _Attempt:
    id: str
    user_id: str
    method: str
    used: bool = False


@dataclass
class _Team:
    id: str
    tenant_id: str
    name: str
    membership_ids: set[str] = field(default_factory=set)


@dataclass
class _Share:
    id: str
    tenant_id: str
    target: TargetRef
    grantee: str  # team_… or usr_…
    actions: frozenset[str]


@dataclass
class _Installation:
    id: str
    buyer_id: str
    publisher_id: str


@dataclass
class _SupportGrant:
    id: str
    buyer_id: str
    publisher_id: str
    expires_at: datetime
    state: str = "approved"


@dataclass
class _Lifecycle:
    id: str
    target_tenant_id: str
    op: Literal["create", "delete", "restore"]
    by: str
    caller_tenant_id: str | None
    txid: int
    used: bool = False
    owner_user_id: str | None = None


# --- what the fake hands back from public operations ---------------------------------------


@dataclass(frozen=True)
class Tokens:
    """An access token (and, where the operation sets the cookie, a refresh token)."""

    access_token: SecretStr
    expires_at: datetime
    refresh_token: SecretStr | None = None


@dataclass(frozen=True)
class LoginResult:
    tokens: Tokens | None = None
    second_factor_required: bool = False
    attempt_id: str | None = None


@dataclass(frozen=True)
class Workspace:
    membership_id: str
    state: Literal["setting_up", "active"]


@dataclass(frozen=True)
class MembershipView:
    membership_id: str
    tenant_id: str  # for the harness only; the public operation returns no tenant id
    role: Role
    state: str


@dataclass(frozen=True)
class InvitationView:
    invitation_id: str
    role: Role
    expires_at: datetime
    link: str | None  # only when email delivery is not configured


@dataclass(frozen=True)
class ResetLink:
    link: str | None
    sent: bool


@dataclass(frozen=True)
class ApiKeyView:
    api_key_id: str
    name: str
    role: Role
    expires_at: datetime
    revoked: bool
    scope: ApiKeyScope | None = None  # phase 5
    rate_limit: RateLimit | None = None  # phase 5


@dataclass(frozen=True)
class SentEmail:
    to: str
    purpose: str
    link: str


@dataclass(frozen=True)
class AuditRecord:
    """Stand-in for M13's tenant and installation audit streams."""

    scope: Literal["tenant", "installation"]
    tenant_id: str | None
    action: str
    source: AuditSource | None
    actor_id: str | None
    details: dict[str, Any]


@dataclass(frozen=True)
class Decision:
    tenant_id: str
    actor_id: str
    credential: str
    action: str
    target: Target | None
    allowed: bool


class FakeIdentity:
    """M01 in memory. See the module docstring for what is stood in for and what is not."""

    def __init__(
        self,
        clock: Callable[[], datetime] | None = None,
        *,
        email_configured: bool = True,
        email: Email | None = None,
        plain_http: bool = False,
        cross_site_cookie: bool = False,
    ) -> None:
        self._own_clock = FakeClock() if clock is None else None
        self._clock: Callable[[], datetime] = clock or self._own_clock.now  # type: ignore[union-attr]
        self.email_configured = email_configured
        # M13's email (section 6: "uses the M13 fake"); without one, ``email_configured`` stands in.
        self._email = email
        self._plain_http = plain_http
        self._cross_site_cookie = cross_site_cookie
        self._installation_key = secrets.token_bytes(32)
        self.approval_link_lifetime = APPROVAL_LINK_LIFETIME

        self.users: dict[str, _User] = {}
        self.operators: set[str] = set()
        self.two_factor: dict[str, _TwoFactor] = {}
        self._enrollments: dict[str, _Enrollment] = {}
        self.tenants: dict[str, _Tenant] = {}
        self.memberships: dict[str, _Membership] = {}
        self._families: dict[str, _Family] = {}
        self._refresh: dict[str, _Refresh] = {}
        self._credentials: dict[str, _Credential] = {}
        self._api_keys: dict[str, _ApiKey] = {}
        self._invitations: dict[str, _Invitation] = {}
        self._email_tokens: dict[str, _EmailToken] = {}
        self._handoffs: dict[str, _Handoff] = {}
        self._attempts: dict[str, _Attempt] = {}
        self.teams: dict[str, _Team] = {}
        self._resources: dict[tuple[str, str, str], str] = {}
        self._shares: dict[str, _Share] = {}
        self._actions: dict[str, ActionSpec] = {}
        # Public operationId -> the action its route checks (R12): the assistant's run is admitted
        # only while serving an operation in ``allowed_operations`` (``CURRENT_OPERATION``), and
        # only to the action that operation checks.
        self._operations: dict[str, str] = {}
        # The secondary reads each operation names (``OperationReads``, R12 option A, amended
        # 2026-11-19): admitted to an on-behalf-of run only while that operation is served.
        self._operation_reads: dict[str, OperationReads] = {}
        # Contexts from ``on_behalf_of_undo_context`` by request id (R32): good for one call.
        self._undo_contexts: dict[str, _UndoContext] = {}
        self._run_scopes: dict[tuple[str, str], RunScope] = {}
        # M9's ``oaf.pending_action_binding`` as far as M1 reads it (oaf-kernel#231): by (tenant,
        # action), the run that owns it (``None`` for an action with no run) and whether it has
        # been answered. Filled by ``bind_pending_action`` and ``answer_pending_action``.
        self._pending_bindings: dict[tuple[str, str], _PendingBinding] = {}
        self._installations: dict[str, _Installation] = {}
        self._grants: dict[str, _SupportGrant] = {}
        self._delegation_actions: dict[str, frozenset[str]] = {}
        self._credential_actions: dict[str, frozenset[str]] = {}
        self._lifecycles: dict[str, _Lifecycle] = {}
        self._service_identities: dict[str, list[str]] = {}
        self._grace_hits: list[datetime] = []
        self._txid = 1

        self.sign_up_mode: SignUpMode = "invite_only"  # the self-hosted default
        self.sign_up_domains: frozenset[str] = frozenset()
        self.buyer_first_key_lifetime = BUYER_FIRST_KEY_LIFETIME

        self.outbox: list[SentEmail] = []
        self.audit: list[AuditRecord] = []
        self.counters: Counter[str] = Counter()
        self.decisions: list[Decision] = []
        self._fail_next: dict[str, str] = {}
        self._denied: set[str] = set()
        self._allow_all = False

    # --- clock -------------------------------------------------------------------------------

    def now(self) -> datetime:
        return self._clock()

    def advance(self, delta: timedelta) -> None:
        """Move the fake's own clock (only when it was built without an injected one)."""
        if self._own_clock is None:
            raise RuntimeError("this fake uses an injected clock: advance that clock instead")
        self._own_clock.advance(delta)

    # --- seeding (section 6) -------------------------------------------------------------------

    def add_user(
        self,
        email: str,
        name: str,
        language: Literal["en", "es"] = "en",
        operator: bool = False,
        two_factor: bool = False,
        *,
        password: str = "",
        verified: bool = True,
    ) -> str:
        user_id = new_id("usr")
        self.users[user_id] = _User(user_id, email, name, language, password, verified)
        if operator:
            self.operators.add(user_id)
        if two_factor:
            self.two_factor[user_id] = _TwoFactor(
                self._seal(secrets.token_bytes(20), user_id), self.now()
            )
        return user_id

    def add_member(self, user: str, tenant: str, role: Role) -> str:
        self.set_tenant(tenant)
        membership_id = new_id("mbr")
        self.memberships[membership_id] = _Membership(membership_id, user, tenant, role)
        return membership_id

    def add_team(self, tenant: str, name: str, members: Iterable[str]) -> str:
        """``members`` are membership ids."""
        team_id = new_id("team")
        self.teams[team_id] = _Team(team_id, tenant, name, set(members))
        return team_id

    def share(self, target: TargetRef, team_or_user: str, actions: Iterable[str]) -> str:
        tenant = self._resource_tenant(target)
        if tenant is None:
            raise _err("auth.resource_not_found")
        listed = frozenset(actions)
        for name in listed:
            spec = self._actions.get(name)
            if spec is None or not spec.shareable:
                raise _err("auth.action_not_shareable")
        share_id = new_id("shr")
        self._shares[share_id] = _Share(share_id, tenant, target, team_or_user, listed)
        return share_id

    def declare_actions(self, specs: Iterable[ActionSpec]) -> None:
        for spec in specs:
            self._actions[spec.name] = spec

    def declared_actions(self) -> list[ActionSpec]:
        return list(self._actions.values())

    def declare_operations(self, operations: Mapping[str, str]) -> None:
        """Which action each public ``operationId`` checks, as the gateway's route table says."""
        self._operations.update(operations)

    def declare_operation_reads(self, reads: Iterable[OperationReads]) -> None:
        """The secondary reads each operation names, as its module's section 3 lists them."""
        for entry in reads:
            self._operation_reads[entry.operation_id] = entry

    def issue(
        self,
        kind: CredentialKind | Literal["broker"],
        tenant: str,
        subject: str,
        expires_in: timedelta,
    ) -> tuple[SecretStr, TenantContext | None]:
        """A bearer value of ``kind`` and its context (``None`` for a broker token, which no
        platform API accepts)."""
        self.set_tenant(tenant)
        value = _new_bearer()
        row = _Credential(
            hash=hash_token(value.get_secret_value()),
            credential_id=new_id("cred"),
            tenant_id=tenant,
            kind=kind,
            subject_id=subject,
            expires_at=self.now() + expires_in,
        )
        if kind == "session":
            family = self._new_family(subject, tenant, "password", second_factor=False)
            row.family_id, row.auth_time, row.auth_method = (
                family.id,
                family.auth_time,
                family.auth_method,
            )
        self._credentials[row.hash] = row
        if kind == "broker":
            return value, None
        return value, self._context_for(row, mcp=False)

    # --- seams other modules' fakes drive (M09 section 6, review round 1) -----------------------
    #
    # Plain controls, not operations: nothing in a contract calls them. They exist because another
    # fake has to reach the credential row behind a context, and the three operations that touch
    # that row each refuse the kinds involved. ``is_credential_live`` admits only M12's four kinds
    # (M01 section 2), so a ``job`` credential's liveness -- which M09 reads inside the transaction
    # that commits a triggered start, through a definer -- has no operation to ask.

    def revoke_credential(self, ctx: TenantContext) -> None:
        """Revoke the credential behind ``ctx``, whatever its kind.

        M09 section 6 names this seam: its fake revokes a firing's bound ``job`` credential with
        it, and ``FakeOrchestrator`` revokes the previous claim's run credential through it as
        ``oaf.claim_run()`` does.
        """
        self._credential_row(ctx).revoked = True

    def bind_pending_action(
        self, tenant: str, pending_action_id: str, *, run_id: str | None
    ) -> None:
        """What M9's ``oaf.pending_action_binding`` answers for that action (oaf-kernel#231): its
        tenant and the run that owns it, ``None`` for an action no run owns. A ``run`` notifier
        gets a link only for an action bound here to that run."""
        self._pending_bindings[(tenant, pending_action_id)] = _PendingBinding(run_id)

    def answer_pending_action(self, tenant: str, pending_action_id: str) -> None:
        """M9 recorded an answer to that action, through a link or any other credential: from
        now on no link to it is admitted, and none is minted (a link dies once its action is
        answered; oaf-api#495, oaf-kernel#231)."""
        binding = self._pending_bindings.setdefault(
            (tenant, pending_action_id), _PendingBinding(None)
        )
        binding.answered = True

    def set_credential_expiry(self, ctx: TenantContext, expires_at: datetime) -> None:
        """Move that credential's expiry: ``oaf.renew_run_lease`` extends the lease and the
        claim's run credential in one statement (M09 section 2 *Run credentials*)."""
        self._credential_row(ctx).expires_at = expires_at

    def mint_run_credential(
        self, tenant: str, run_id: str, lease_expires_at: datetime
    ) -> tuple[SecretStr, TenantContext]:
        """``oaf.claim_run()``'s call into ``oaf.mint_run_credential(run, lease_expiry)``: a run
        credential that lives exactly one claim, and, in the same step, the previous claim's run
        credential and broker tokens revoked (M09 fixes I3, I4)."""
        for row in self._credentials.values():
            if (
                row.tenant_id == tenant
                and row.subject_id == run_id
                and row.kind in ("run", "broker")
            ):
                row.revoked = True
        value, ctx = self.issue("run", tenant, run_id, lease_expires_at - self.now())
        assert ctx is not None
        return value, ctx

    def mint_bound_job(
        self,
        tenant: str,
        source_kind: Literal["oauth_flow", "webhook_firing", "alert_rule"],
        source_id: str,
        scope: dict[str, str],
        lifetime: timedelta = timedelta(minutes=10),
    ) -> TenantContext:
        """``oaf.mint_bound_job_credential(kind, row)`` once the source module's binding definer
        has answered: a ``job`` bound to that row and scope, for at most 10 minutes. ``scope`` is
        ``{"client_secret_id", "connection_secret_id"}`` for an OAuth flow, ``{"trigger_id"}``
        for a webhook firing and ``{"alert_rule_id", "workflow_id"}`` for an alert rule whose
        channel is a workflow (glue#372, P4S-40)."""
        if source_kind == "alert_rule" and set(scope) != {"alert_rule_id", "workflow_id"}:
            raise ValueError("an alert_rule binding's scope is {alert_rule_id, workflow_id}")
        if lifetime > timedelta(minutes=10):
            raise ValueError("a bound job credential lives at most 10 minutes")
        _, ctx = self.issue("job", tenant, new_id("job"), lifetime)
        assert ctx is not None
        row = self._credential_row(ctx)
        row.bound_source_kind, row.bound_source_id = source_kind, source_id
        row.bound_scope = dict(scope)
        return ctx

    def mint_file_link(
        self,
        issuer: TenantContext,
        link_tenant: str,
        link_id: str,
        file_id: str,
        method: Literal["GET", "PUT"],
        link_expires_at: datetime,
    ) -> TenantContext:
        """``oaf.mint_file_link_credential``: refused unless the issuing credential is live and of
        the link's tenant, and a ``PUT`` link mints once; the credential reaches one file and one
        method, until the link expires at the latest."""
        issuing = self._credentials.get(issuer.credential_hash.get_secret_value())
        if issuing is None or not self._live(issuing) or issuing.tenant_id != link_tenant:
            raise _err("auth.forbidden")
        if method == "PUT" and any(
            r.bound_source_kind == "file_link"
            and r.bound_source_id == link_id
            and r.method == "PUT"
            for r in self._credentials.values()
        ):
            raise _err("auth.forbidden")
        lifetime = min(link_expires_at, self.now() + timedelta(minutes=15)) - self.now()
        _, ctx = self.issue("file_link", link_tenant, issuing.subject_id, lifetime)
        assert ctx is not None
        row = self._credential_row(ctx)
        row.bound_source_kind, row.bound_source_id = "file_link", link_id
        row.file_id, row.method = file_id, method
        return ctx

    def complete_token_store(self, ctx: TenantContext) -> None:
        """An OAuth callback's token store committed under its bound ``oauth_flow`` credential:
        the credential is spent (single use, ``oaf.mint_bound_job_credential``)."""
        row = self._credential_row(ctx)
        if row.bound_source_kind == "oauth_flow":
            row.revoked = True

    def end_oauth_callback(self, ctx: TenantContext) -> None:
        """The callback ended, stored or not: its bound credential goes with it."""
        row = self._credential_row(ctx)
        if row.bound_source_kind == "oauth_flow":
            row.revoked = True

    def current_job_binding(self, ctx: TenantContext) -> tuple[str, dict[str, str]] | None:
        """``oaf.current_job_binding()`` (M01 A162): the live bound ``job`` credential's source
        kind and a copy of its scope, in ``ctx``'s own tenant; ``None`` under a plain job, any
        other kind, or a dead credential."""
        row = self._credentials.get(ctx.credential_hash.get_secret_value())
        if (
            row is None
            or row.kind != "job"
            or not self._live(row)
            or row.tenant_id != ctx.tenant_id
            or row.bound_source_kind is None
        ):
            return None
        return row.bound_source_kind, dict(row.bound_scope)

    def current_file_link(
        self, ctx: TenantContext
    ) -> tuple[str, str, Literal["GET", "PUT"]] | None:
        """``oaf.current_file_link()``: the live ``file_link`` credential's link, file and method
        (``None`` under any other credential, or a dead one)."""
        row = self._credentials.get(ctx.credential_hash.get_secret_value())
        if (
            row is None
            or row.kind != "file_link"
            or not self._live(row)
            or row.tenant_id != ctx.tenant_id
            or row.bound_source_id is None
            or row.file_id is None
            or row.method is None
        ):
            return None
        return row.bound_source_id, row.file_id, row.method

    def credential_revoked(self, credential_hash: str) -> bool:
        """Control: the ``revoked`` flag of that credential row, whatever its expiry."""
        return self._credentials[credential_hash].revoked

    def credential_expires_at(self, ctx: TenantContext) -> datetime:
        """Control: the expiry on the credential row behind ``ctx``."""
        return self._credential_row(ctx).expires_at

    def credential_is_live(self, ctx: TenantContext) -> bool:
        """Whether that credential row is live, for **any** kind (see the note above).

        ``False`` is a fact about the credential: it exists and is revoked, expired, or being read
        against another tenant. **A context with no row at all raises instead**, because nothing
        issued it, so there is nothing to answer about -- and a caller that cannot tell those two
        apart cannot write a scope probe. A probe told "not live" about a credential that was never
        minted learns nothing, and passes against an implementation with no scoping at all.

        The caller that hits this is a module's fake building its own job ``TenantContext``: M9
        re-reads the credential in the transaction that commits a triggered start, and the real
        platform has no row for it either, so it answers ``auth.unauthenticated`` -- which reads as
        an authentication bug in the caller rather than the missing seam it is (oaf-kernel#137, and
        #22, where it cost a build cycle across 29 tests at once).
        """
        state = self.credential_state(ctx)
        if state == "never_issued":
            raise self._no_credential_row(ctx)
        return state == "live"

    def credential_state(self, ctx: TenantContext) -> CredentialState:
        """**Why** that credential is or is not usable, which the boolean above cannot say.

        A probe needs this and not the boolean. Asked "can this credential reach that resource?",
        a test that is told only *not live* cannot tell a credential that is **dead** from one that
        is **out of scope** -- and the two arrive together, because once a handler answers, every
        credential of that firing is revoked. A probe that conflates them reports a refusal for
        either reason, so it passes against an implementation with no scoping at all.

        Revocation and expiry are reported ahead of the tenant, matching the order the boolean
        checked them in: a revoked credential of another tenant reads ``revoked``.
        """
        row = self._credentials.get(ctx.credential_hash.get_secret_value())
        if row is None:
            return "never_issued"
        if row.revoked:
            return "revoked"
        if row.expires_at <= self.now():
            return "expired"
        if row.tenant_id != ctx.tenant_id:
            return "other_tenant"
        return "live"

    @staticmethod
    def _no_credential_row(ctx: TenantContext) -> ValueError:
        """One message for every seam that reaches the row behind a context, so they cannot drift
        apart and leave one of them saying nothing useful."""
        return ValueError(
            f"no credential row behind this {ctx.credential!r} context: nothing issued it. Mint "
            f"it through FakeIdentity.issue({ctx.credential!r}, tenant, subject, lifetime) and "
            f"revoke it through revoke_credential(ctx). Take the identity fake as a constructor "
            f"seam: a context a fake builds for itself is refused wherever the platform re-reads "
            f"the credential, and that is also what makes a test about revocation mean anything."
        )

    def _credential_row(self, ctx: TenantContext) -> _Credential:
        row = self._credentials.get(ctx.credential_hash.get_secret_value())
        if row is None:
            raise self._no_credential_row(ctx)
        return row

    # --- stand-ins for M2, M3, M13, M17 state ---------------------------------------------------

    def set_tenant(
        self,
        tenant: str,
        *,
        state: TenantState | None = None,
        is_publisher: bool | None = None,
        parent_id: str | None = None,
        purge_after: datetime | None = None,
        require_two_factor: bool | None = None,
        key_ready: bool | None = None,
    ) -> None:
        row = self.tenants.setdefault(tenant, _Tenant(tenant))
        if state is not None:
            row.state = state
        if is_publisher is not None:
            row.is_publisher = is_publisher
        if parent_id is not None:
            row.parent_id = parent_id
        if purge_after is not None:
            row.purge_after = purge_after
        if require_two_factor is not None:
            row.require_two_factor = require_two_factor
        if key_ready is not None:
            row.key_ready = key_ready

    def add_installation(
        self, buyer_id: str, publisher_id: str, installation_id: str | None = None
    ) -> str:
        """An ``oaf.installations`` row; M2's fake passes the id its own record carries."""
        installation_id = installation_id or new_id("inst")
        self._installations[installation_id] = _Installation(
            installation_id, buyer_id, publisher_id
        )
        return installation_id

    def add_support_grant(
        self,
        buyer_id: str,
        publisher_id: str,
        expires_at: datetime,
        state: str = "approved",
        grant_id: str | None = None,
    ) -> str:
        """An ``oaf.support_grant_links`` row; M2's fake passes its grant id, and passes it again
        to record a state or expiry change."""
        grant_id = grant_id or new_id("sgr")
        self._grants[grant_id] = _SupportGrant(grant_id, buyer_id, publisher_id, expires_at, state)
        return grant_id

    def set_delegation_actions(self, installation_or_grant_id: str, actions: Iterable[str]) -> None:
        """What ``M02.delegation_actions`` answers for a delegation of that installation/grant."""
        self._delegation_actions[installation_or_grant_id] = frozenset(actions)

    def set_credential_actions(self, token_hash: str, actions: Iterable[str]) -> None:
        """What ``M02.delegation_actions`` answers for one delegation credential; it takes
        precedence over ``set_delegation_actions`` for that credential, so two delegations of one
        installation or grant each keep their own actions."""
        self._credential_actions[token_hash] = frozenset(actions)

    def record_lifecycle(
        self,
        caller: TenantContext | None,
        target_tenant_id: str,
        op: Literal["create", "delete", "restore"],
        by: str,
        *,
        owner_user_id: str | None = None,
    ) -> str:
        """An ``oaf.lifecycle_ops`` row (M2 writes it after its own checks), in the current
        transaction. ``owner_user_id`` only on ``create`` rows by ``signup`` or ``setup``."""
        lifecycle_id = new_id("lcy")
        self._lifecycles[lifecycle_id] = _Lifecycle(
            lifecycle_id,
            target_tenant_id,
            op,
            by,
            caller.tenant_id if caller is not None else None,
            self._txid,
            owner_user_id=owner_user_id,
        )
        return lifecycle_id

    def create_owner_membership(self, lifecycle_id: str) -> str:
        """``oaf.create_owner_membership(uuid)`` (ruling R36): tenant and user come from a
        ``create`` row by ``signup`` or ``setup`` of the current transaction, never from an
        argument; any other row is refused. Returns the membership id."""
        row = self._lifecycles.get(lifecycle_id)
        if (
            row is None
            or row.op != "create"
            or row.by not in ("signup", "setup")
            or row.txid != self._txid
            or row.owner_user_id is None
            or row.used
        ):
            raise _err("auth.forbidden")
        row.used = True
        return self.add_member(row.owner_user_id, row.target_tenant_id, "owner")

    def end_transaction(self) -> None:
        """Rows written so far belong to a committed transaction from now on."""
        self._txid += 1

    def set_installation_settings(
        self,
        *,
        sign_up_mode: SignUpMode | None = None,
        email_domains: Iterable[str] | None = None,
        buyer_first_key_lifetime: timedelta | None = None,
    ) -> None:
        if buyer_first_key_lifetime is not None:
            if buyer_first_key_lifetime > ONE_YEAR or buyer_first_key_lifetime <= timedelta(0):
                raise _err("request.validation")  # at most one year (ruling R39)
            self.buyer_first_key_lifetime = buyer_first_key_lifetime
        if sign_up_mode is not None:
            self.sign_up_mode = sign_up_mode
        if email_domains is not None:
            self.sign_up_domains = frozenset(d.lower() for d in email_domains)

    def issue_handoff_code(self, email: str, verifier_hash: str) -> SecretStr:
        """Stand-in for a provider callback: a one-time handoff code for this user's login."""
        user = self._user_by_email(email)
        if user is None:
            raise _err("auth.user_not_found")
        return self._new_handoff(user.id, verifier_hash)

    def totp_now(self, user_id: str, *, steps_ago: int = 0) -> str:
        """The current code of the user's enrolled (or pending) factor, for tests."""
        factor = self.two_factor.get(user_id)
        sealed = factor.sealed_seed if factor else None
        if sealed is None:
            pending = [e for e in self._enrollments.values() if e.user_id == user_id]
            sealed = pending[-1].sealed_seed if pending else None
        if sealed is None:
            raise ValueError("no factor for this user")
        seed = self._open(sealed, user_id)
        if seed is None:
            raise ValueError("the stored seed does not open for this user")
        return totp_code(seed, self._step() - steps_ago)

    # --- told to raise (section 6) -------------------------------------------------------------

    def fail_next(self, operation: str, code: str) -> None:
        self._fail_next[operation] = code

    def deny(self, action: str) -> None:
        self._denied.add(action)

    def allow_all(self) -> None:
        self._allow_all = True

    def _maybe_fail(self, operation: str) -> None:
        code = self._fail_next.pop(operation, None)
        if code is not None:
            raise _err(code)

    # --- ContextResolver --------------------------------------------------------------------

    async def resolve(self, request: Request) -> TenantContext | None:
        header = request.headers.get("authorization", "")
        scheme, _, value = header.partition(" ")
        if scheme.lower() != "bearer" or not value:
            return None
        return self.resolve_bearer(SecretStr(value), mcp=request.url.path.startswith("/v1/mcp"))

    def resolve_bearer(self, value: SecretStr, *, mcp: bool = False) -> TenantContext:
        row = self._credentials.get(hash_token(value.get_secret_value()))
        if row is None or row.kind == "broker" or not self._live(row):
            raise _err("auth.unauthenticated")
        tenant = self.tenants.get(row.tenant_id, _Tenant(row.tenant_id))
        if tenant.state == "deleted" and not row.restore:
            raise _err("tenant.deleted")
        if tenant.state == "suspended" and not self._is_owner_session(row):
            raise _err("tenant.suspended")
        return self._context_for(row, mcp=mcp)

    def _context_for(self, row: _Credential, *, mcp: bool) -> TenantContext:
        assert row.kind != "broker"
        source: AuditSource
        actor: Actor
        scope = self._run_scopes.get((row.tenant_id, row.subject_id))
        if row.kind == "run" and scope is not None and scope.on_behalf_of_user_id:
            source, actor = "assistant", Actor(kind="user", id=scope.on_behalf_of_user_id)
        elif row.kind == "delegation":
            source, actor = "publisher", Actor(kind="publisher", id=row.subject_id)
        elif row.kind == "job":
            source, actor = "system", Actor(kind="job", id=row.subject_id)
        elif row.kind == "run":
            source, actor = "system", Actor(kind="run", id=row.subject_id)
        elif row.kind == "api_key":
            source, actor = "api_key", Actor(kind="api_key", id=row.subject_id)
        elif row.kind == "file_link":
            source, actor = "file_link", Actor(kind="system", id=row.subject_id)
        else:  # session, approval_link
            source, actor = "ui", Actor(kind="user", id=row.subject_id)
        if mcp:
            source = "mcp"  # the first row of the source table wins
        return TenantContext(
            tenant_id=row.tenant_id,
            actor=actor,
            credential=row.kind,
            credential_hash=SecretStr(row.hash),
            source=source,
            request_id=new_id("req"),
        )

    # --- Authorizer ---------------------------------------------------------------------------

    async def authorize(
        self, ctx: TenantContext, action: str, target: Target | None = None
    ) -> None:
        self._maybe_fail("authorize")
        allowed, code = self._decide(ctx, action, target)
        self.decisions.append(
            Decision(ctx.tenant_id, ctx.actor.id, ctx.credential, action, target, allowed)
        )
        if not allowed:
            raise _err(code)

    async def filter_authorized(
        self, ctx: TenantContext, action: str, targets: Sequence[Target]
    ) -> list[Target]:
        self._maybe_fail("filter_authorized")
        kept: list[Target] = []
        for target in targets:
            allowed, _ = self._decide(ctx, action, target)
            self.decisions.append(
                Decision(ctx.tenant_id, ctx.actor.id, ctx.credential, action, target, allowed)
            )
            if allowed:
                kept.append(target)
        return kept

    async def register_resource(self, ctx: TenantContext, ref: TargetRef) -> None:
        self._maybe_fail("register_resource")
        self._kinds(ctx, {"session", "api_key", "delegation"})
        self._resources.setdefault((ctx.tenant_id, ref.kind, ref.id), ctx.actor.id)

    async def forget_resource(self, ctx: TenantContext, ref: TargetRef) -> None:
        self._maybe_fail("forget_resource")
        self._kinds(ctx, {"session", "api_key", "delegation"})
        self._resources.pop((ctx.tenant_id, ref.kind, ref.id), None)
        for share_id in [
            s.id for s in self._shares.values() if s.tenant_id == ctx.tenant_id and s.target == ref
        ]:
            del self._shares[share_id]

    def _decide(
        self,
        ctx: TenantContext,
        action: str,
        target: Target | None,
        *,
        for_listing: bool = False,
    ) -> tuple[bool, str]:
        """``for_listing`` asks the operations question rather than the authorization one: the
        scope's ``actions`` apply and its ``targets`` do not. Only ``permitted_actions`` sets it.

        Without it the two questions collide on exactly one input. A listing asks with no target,
        and a scope with ``targets`` refuses a **targeted** action presented without one -- so the
        listing would silently become target-filtered, which the contract says it is not.
        """
        if action in self._denied:
            return False, "auth.forbidden"
        spec = self._actions.get(action)
        row = self._credentials.get(ctx.credential_hash.get_secret_value())
        # Phase 5: a key's scope narrows **every** door, so it is asked before the branches below
        # rather than only on the session/api_key path. No reachable bypass is being closed here:
        # ``on_behalf_of_undo_context`` refuses anything but a ``session``, and a session carries no
        # scope, so the undo branch cannot be entered by a scoped key today. It is placed here so
        # that a future kind reaching that branch is narrowed by construction instead of by
        # somebody remembering.
        #
        # It is judged here rather than inside ``_steps_2_to_4`` because the sharing step re-enters
        # that method for each parent read, and a scope names the actions the *caller* may attempt:
        # re-applying it to ``<parent>.read`` would ask a "run workflow X only" scope to contain
        # ``workflow.read``, which it has no reason to.
        #
        # Pinned by ``test_the_scope_is_asked_of_the_caller_not_of_each_parent_read``: moving the
        # check into ``_steps_2_to_4`` fails it by name. It was written down as owed for a while
        # first, because reaching the parent read needs a ``shareable`` action below admin on a
        # target with parents *and* a share that would otherwise permit it, and two attempts at
        # the setup were refused for unrelated reasons -- an unscoped control refused the same
        # way each time, which is what said the test was wrong rather than the placement.
        if (
            spec is not None
            and row is not None
            and not self._scope_allows(row, spec, target, for_listing=for_listing)
        ):
            return False, "auth.forbidden"
        # ``allow_all()`` waives the **role** rules for a fake that does not model access control.
        # It is asked after the scope, not before: a key whose scope names three actions is a
        # narrowing its holder asked for, and a test hook that says "do not model roles" has no
        # business widening it. Read the other way it silently defeated every phase 5 narrowing,
        # and ``permitted_actions`` advertised operations the key could not use.
        if self._allow_all:
            return True, ""
        if ctx.request_id in self._undo_contexts:
            return self._undo_allows(ctx, action, target), "auth.forbidden"
        if spec is None or row is None or not self._live(row) or row.tenant_id != ctx.tenant_id:
            return False, "auth.forbidden"
        if row.kind == "session" and self._enrolment_only(row.subject_id):
            return False, "auth.two_factor_enrolment_required"
        # Step 1: the credential's kind.
        if row.kind == "job" and row.bound_source_kind is not None:
            return self._bound_job_allows(row, spec, target), "auth.forbidden"
        if row.kind == "job":
            return spec.job_ok, "auth.forbidden"
        if row.kind == "delegation":
            if row.hash in self._credential_actions:
                return action in self._credential_actions[row.hash], "auth.forbidden"
            allowed: frozenset[str] = frozenset()
            for key in (*row.installation_ids, row.support_grant_id):
                if key is not None:
                    allowed |= self._delegation_actions.get(key, frozenset())
            return action in allowed, "auth.forbidden"
        if row.kind == "run":
            scope = self._run_scopes.get((row.tenant_id, row.subject_id))
            if scope is not None and scope.on_behalf_of_user_id:
                # The assistant's run (R12): its operation list and its user's ceiling always
                # apply; a run-scoped action must satisfy its run scope as well, never instead.
                admitted = (
                    self._assistant_allows(row, spec, target)
                    and (spec.run_scope == "none" or self._run_allows(row, spec, target))
                ) or self._secondary_read_allows(row, spec, target)
            else:
                admitted = self._run_allows(row, spec, target)
            return admitted, "auth.forbidden"
        if row.kind == "file_link":
            return self._file_link_allows(row, spec, target), "auth.forbidden"
        if row.kind == "approval_link":
            return self._approval_link_allows(row, ctx.tenant_id, spec, target), "auth.forbidden"
        # Steps 2-4 for a session or an API key.
        return self._steps_2_to_4(row, ctx.tenant_id, spec, target), "auth.forbidden"

    def _bound_job_allows(self, row: _Credential, spec: ActionSpec, target: Target | None) -> bool:
        """Only what ``bound_scope`` names, never any other ``job_ok`` action (fix round 3)."""
        if not spec.job_ok or target is None:
            return False
        ref, scope = target.ref, row.bound_scope
        if row.bound_source_kind == "oauth_flow":
            reach = {
                "secret.use": scope.get("client_secret_id"),
                "secret.replace": scope.get("connection_secret_id"),
            }
            # Side-effect free: the credential is spent when the token store completes
            # (``complete_token_store``) or the callback ends (``end_oauth_callback``), never by
            # a decision, so a check first or a failed store leaves it usable.
            return ref.kind == "secret" and reach.get(spec.name) == ref.id
        if row.bound_source_kind == "alert_rule":
            # glue#372, P4S-40: ``workflow.run`` on the rule's one workflow, and ``workflow.read``
            # of it only while serving ``current_published`` or ``get_frozen``; no other
            # workflow, operation or ``job_ok`` action.
            if ref.kind != "workflow" or ref.id != scope.get("workflow_id"):
                return False
            if spec.name == "workflow.run":
                return True
            return spec.name == "workflow.read" and CURRENT_OPERATION.get() in (
                "current_published",
                "get_frozen",
            )
        return ref.kind == "trigger" and ref.id == scope.get("trigger_id")

    @staticmethod
    def _file_link_allows(row: _Credential, spec: ActionSpec, target: Target | None) -> bool:
        """One file and one method (R27): ``file.read_content`` for ``GET``, ``file.write_content``
        for ``PUT``, on the file the row names."""
        wanted = {"GET": "file.read_content", "PUT": "file.write_content"}.get(row.method or "")
        return (
            target is not None
            and spec.name == wanted
            and target.ref.kind == "file"
            and target.ref.id == row.file_id
        )

    def _approval_link_allows(
        self, row: _Credential, tenant_id: str, spec: ActionSpec, target: Target | None
    ) -> bool:
        """Step 1 for an ``approval_link`` (R16): only M9's approve or reject, of the one pending
        action, once; then steps 2-4 for the recipient, re-read now (design 6.13). The answer it
        admits spends it, so a second answer -- approve or reject -- is refused.

        oaf-kernel#220: also M9's ``getPendingAction`` of that same action, under the same
        conditions, read-only -- an admitted read spends nothing, and a spent link reads nothing
        (its action is answered)."""
        operation = CURRENT_OPERATION.get()
        reads = operation in APPROVAL_LINK_READ_OPERATIONS
        binding = self._pending_bindings.get((tenant_id, row.pending_action_id or ""))
        if (
            row.spent
            # A link dies once its action is answered, by anyone (oaf-kernel#231).
            or (binding is not None and binding.answered)
            or not (reads or operation in APPROVAL_LINK_OPERATIONS)
            or target is None
            or target.ref.kind != "pending_action"
            or target.ref.id != row.pending_action_id
            or not self._steps_2_to_4(row, tenant_id, spec, target)
        ):
            return False
        if not reads:
            row.spent = True
        return True

    def _steps_2_to_4(
        self, row: _Credential, tenant_id: str, spec: ActionSpec, target: Target | None
    ) -> bool:
        # Step 2: the role, re-read on every call.
        role = self._role_of(row, tenant_id)
        if role is None or ROLE_ORDER.index(role) < ROLE_ORDER.index(spec.min_role):
            return False
        # Step 3: a suspended tenant admits only reads, and only for owners; so does a restore
        # session in its deleted tenant.
        state = self.tenants.get(tenant_id, _Tenant(tenant_id)).state
        if state != "active" or row.restore:
            if not spec.reads_only or role != "owner":
                return False
        # Step 4: sharing, for shareable actions below admin.
        if (
            not spec.shareable
            or target is None
            or ROLE_ORDER.index(role) >= ROLE_ORDER.index("admin")
        ):
            return True
        if target.parents:
            return target.started_by == row.subject_id or any(
                self._may_read_parent(row, tenant_id, parent) for parent in target.parents
            )
        return self._may_use(row, tenant_id, target.ref, spec.name)
        # Step 5: the operator is not a tenant role; nothing above reads it.

    def _scope_allows(
        self,
        row: _Credential,
        spec: ActionSpec,
        target: Target | None,
        *,
        for_listing: bool = False,
    ) -> bool:
        """Phase 5: ``allowed = role ∩ scope``, never wider (contract section 2, step 2).

        Only an ``api_key`` carries a scope; every other kind is unaffected. ``targets`` constrains
        the actions that take a target and only those, so an action called with no ``Target`` is
        governed by ``actions`` alone — a rule that refused such actions under a non-empty
        ``targets`` made scopes that could never do anything and was withdrawn before it shipped
        (glue#258).
        """
        if row.kind != "api_key":
            return True
        key = self._api_keys.get(row.subject_id)
        scope = key.scope if key is not None else None
        if scope is None:
            return True
        if spec.name not in scope.actions:
            return False
        if scope.targets is None or for_listing:
            return True
        if target is None:
            # A **targeted** action presented without its target is refused, or a caller defeats the
            # restriction by omitting it. One declared workspace-level is governed by ``actions``
            # alone. ``None`` is undeclared and refused: the module has not said, and guessing
            # "workspace-level" is the guess that widens.
            return spec.targeted is False
        # A target that is here is checked, whatever the action declared. ``targeted`` decides only
        # what a *missing* target means: reading it the other way round fails **open**, and since
        # it defaults to ``False`` that would be every action of every module that has not declared
        # one -- the scope's ``targets`` silently ignored on exactly the calls it is written for.
        return target.ref in scope.targets or any(p in scope.targets for p in target.parents)

    def _may_read_parent(self, row: _Credential, tenant_id: str, parent: TargetRef) -> bool:
        """ "May read" a parent: ``authorize`` allows ``<parent kind>.read`` on it, by the same
        rules (contract section 2 step 4, ruled 2026-10-31). ``Target.parents`` is the owning
        module's full, flat ancestor chain: each listed parent is checked on its own, and nothing
        past the list is looked up."""
        spec = self._actions.get(f"{parent.kind}.read")
        return spec is not None and self._steps_2_to_4(row, tenant_id, spec, Target(ref=parent))

    def _may_use(self, row: _Credential, tenant_id: str, ref: TargetRef, action: str) -> bool:
        if self._resources.get((tenant_id, ref.kind, ref.id)) == row.subject_id:
            return True
        grantees = {row.subject_id}
        if row.kind == "session":
            grantees |= {
                t.id
                for t in self.teams.values()
                if t.tenant_id == tenant_id
                and any(
                    self.memberships[m].user_id == row.subject_id
                    and not self.memberships[m].removed
                    for m in t.membership_ids
                )
            }
        return any(
            s.tenant_id == tenant_id and s.target == ref and s.grantee in grantees
            for s in self._shares.values()
            if action in s.actions
        )

    def _run_allows(self, row: _Credential, spec: ActionSpec, target: Target | None) -> bool:
        scope = self._run_scopes.get((row.tenant_id, row.subject_id))
        if scope is None or target is None:
            return False
        ref = target.ref
        match spec.run_scope:
            case "bound_connection":
                return ref.id in scope.bound_connection_ids
            case "pinned_child":
                return ref.id in scope.child_refs
            case "own_run":
                return ref.id == row.subject_id or any(
                    p.kind == "run" and p.id == row.subject_id for p in target.parents
                )
            case "own_thread":
                return scope.thread_id is not None and ref.id == scope.thread_id
            case "own_agent_knowledge":
                return ref.id in {scope.agent_id, scope.knowledge_set_id} - {None}
            case _:
                return False

    def _assistant_allows(self, row: _Credential, spec: ActionSpec, target: Target | None) -> bool:
        """The assistant's run (R12): only while serving one of its ``allowed_operations``, and only
        the action that operation checks; then steps 2-4 for its on-behalf-of user, so that user's
        permissions are the ceiling. Matched on the operationId, never on the action: two
        operations may check one action."""
        scope = self._run_scopes.get((row.tenant_id, row.subject_id))
        if scope is None or not scope.on_behalf_of_user_id or not scope.allowed_operations:
            return False
        serving = CURRENT_OPERATION.get()
        if serving is None or serving not in scope.allowed_operations:
            return False
        if self._operations.get(serving) != spec.name:
            return False
        return self._steps_2_to_4(
            self._as_user(row, scope.on_behalf_of_user_id), row.tenant_id, spec, target
        )

    def _secondary_read_allows(
        self, row: _Credential, spec: ActionSpec, target: Target | None
    ) -> bool:
        """Step 1 for the assistant's run (R12 option A, amended 2026-11-19): while it serves one
        of its ``allowed_operations``, the reads that operation names (``OperationReads``), on the
        operation being served and no other, and only on the targets its ``bound_to`` resolves for
        the request being served (``CURRENT_BOUND_TARGETS``, amended 2026-11-19 round 1); steps 2-4
        for its on-behalf-of user, and the action's ``run_scope`` is not applied. Only a read may be
        named. The same rule admits the M15 workflow tools' own reads (``getWorkflow`` bound to
        ``run_workflows``, ``listNodeKinds`` bound to ``catalogue``)."""
        scope = self._run_scopes.get((row.tenant_id, row.subject_id))
        if scope is None or not scope.on_behalf_of_user_id or not scope.allowed_operations:
            return False
        serving = CURRENT_OPERATION.get()
        if serving is None or serving not in scope.allowed_operations:
            return False
        entry = self._operation_reads.get(serving)
        if entry is None or spec.name not in entry.reads or not spec.name.endswith(".read"):
            return False
        if not _bound_target_allows(entry, None if target is None else target.ref.id):
            return False
        return self._steps_2_to_4(
            self._as_user(row, scope.on_behalf_of_user_id), row.tenant_id, spec, target
        )

    @staticmethod
    def _as_user(row: _Credential, user_id: str) -> _Credential:
        """A stand-in session row for ``user_id``: steps 2-4 read only its subject and kind."""
        return _Credential(
            hash="",
            credential_id="",
            tenant_id=row.tenant_id,
            kind="session",
            subject_id=user_id,
            expires_at=row.expires_at,
        )

    def _undo_allows(self, ctx: TenantContext, action: str, target: Target | None) -> bool:
        """A context from ``on_behalf_of_undo_context`` (R32): its one operation (the operationId
        being served, not merely its action) on its one target, once, within its on-behalf-of
        user's permissions (steps 2-4 for that user)."""
        undo = self._undo_contexts[ctx.request_id]
        spec = self._actions.get(action)
        row = self._credentials.get(ctx.credential_hash.get_secret_value())
        if (
            undo.used
            or spec is None
            or row is None
            or not self._live(row)
            or row.tenant_id != ctx.tenant_id
            or CURRENT_OPERATION.get() != undo.operation_id
            or self._operations.get(undo.operation_id) != action
            or target is None
            or target.ref != undo.target
            or not undo.matches_served_request()
        ):
            return False
        if not self._steps_2_to_4(row, ctx.tenant_id, spec, target):
            return False
        undo.used = True
        return True

    def _role_of(self, row: _Credential, tenant_id: str) -> Role | None:
        if row.kind == "api_key":
            key = self._api_keys.get(row.subject_id)
            return key.role if key is not None and key.revoked_at is None else None
        membership = self._membership(row.subject_id, tenant_id)
        return membership.role if membership is not None else None

    # --- Credentials ----------------------------------------------------------------------------

    async def record_run_scope(
        self, ctx: TenantContext, run_id: str, scope: RunScope, *, trigger_id: str | None = None
    ) -> None:
        self._maybe_fail("record_run_scope")
        row = self._kinds(ctx, {"session", "api_key", "run", "job"})
        if row.kind == "job":
            # Only a webhook firing's bound credential, live, in ctx's own tenant (a triggered
            # start, oaf-api#420), as the real M1 reads it through oaf.current_job_binding().
            # Schedule and watcher firings join when their jobs are bound (oaf-api#421). An alert
            # rule's bound job records its one start (glue#372, P4S-40).
            if (
                row.bound_source_kind not in ("webhook_firing", "alert_rule")
                or not self._live(row)
                or row.tenant_id != ctx.tenant_id
            ):
                raise _err("auth.credential_kind_not_accepted")
            if row.bound_source_kind == "alert_rule":
                # A run of the rule's own workflow only, and no trigger is named. The version is
                # M9's to check against current_published; the fake keeps no M08 to re-read it.
                kind, _, rest = scope.version_ref.partition(":")
                workflow_id = rest.rpartition(":")[0]
                if (
                    trigger_id is not None
                    or kind != "workflow"
                    or workflow_id != row.bound_scope.get("workflow_id")
                ):
                    raise _err("auth.forbidden")
            # Its own trigger's run only: a firing of trigger A cannot record trigger B's run.
            elif trigger_id is None or trigger_id != row.bound_scope.get("trigger_id"):
                raise _err("auth.forbidden")
        elif trigger_id is not None:
            raise _err("auth.forbidden")  # a trigger is named only by a firing's credential
        key = (ctx.tenant_id, run_id)
        if key in self._run_scopes:
            raise _err("auth.run_scope_exists")
        self._run_scopes[key] = scope

    def recorded_scope(self, tenant_id: str, run_id: str) -> RunScope | None:
        """What ``record_run_scope`` stored, for another module's fake to read in process."""
        return self._run_scopes.get((tenant_id, run_id))

    async def run_scope(self, ctx: TenantContext, run_id: str) -> RunScope:
        self._maybe_fail("run_scope")
        row = self._row(ctx)
        if row.kind != "run" or row.subject_id != run_id:
            raise _err("auth.forbidden")
        scope = self._run_scopes.get((ctx.tenant_id, run_id))
        if scope is None:
            raise _err("auth.forbidden")
        return scope

    async def on_behalf_of_undo_context(
        self,
        ctx: TenantContext,
        run_id: str,
        operation_id: str,
        target: TargetRef,
        *,
        body_digest: str | None = None,
        if_match: int | None | Unbound = UNBOUND,
    ) -> TenantContext:
        self._maybe_fail("on_behalf_of_undo_context")
        if ctx.credential != "session":
            raise _err("auth.forbidden")  # section 3: the one error code of this operation
        row = self._row(ctx)
        scope = self._run_scopes.get((ctx.tenant_id, run_id))
        if scope is None or scope.on_behalf_of_user_id != row.subject_id:
            raise _err("auth.forbidden")
        undo = ctx.model_copy(update={"source": "assistant", "request_id": new_id("req")})
        self._undo_contexts[undo.request_id] = _UndoContext(
            run_id, operation_id, target, body_digest=body_digest, if_match=if_match
        )
        return undo

    async def revoke_run_credential(self, ctx: TenantContext) -> None:
        self._maybe_fail("revoke_run_credential")
        self._kinds(ctx, {"run"}).revoked = True

    def _own_run(self, ctx: TenantContext, run_id: str) -> _Credential:
        """The run credential behind ``ctx``, which must be ``run_id``'s own."""
        row = self._kinds(ctx, {"run"})
        if row.subject_id != run_id:
            raise _err("auth.forbidden")
        return row

    async def issue_broker_token(self, ctx: TenantContext, run_id: str) -> SecretStr:
        self._maybe_fail("issue_broker_token")
        run = self._own_run(ctx, run_id)
        value, _ = self.issue("broker", run.tenant_id, run_id, run.expires_at - self.now())
        token = self._credentials[hash_token(value.get_secret_value())]
        token.run_credential_hash = run.hash
        return value

    async def bind_broker_token(
        self, ctx: TenantContext, run_id: str, binding: BrokerBinding
    ) -> None:
        self._maybe_fail("bind_broker_token")
        run = self._own_run(ctx, run_id)
        tokens = [
            t
            for t in self._credentials.values()
            if t.kind == "broker" and t.run_credential_hash == run.hash and self._live(t)
        ]
        unbound = [t for t in tokens if t.broker_binding is None]
        if tokens and not unbound:
            raise _err("auth.broker_token_already_bound")  # a binding is set once
        for token in unbound:
            token.broker_binding = binding.model_copy()

    async def bind_run_credential(self, ctx: TenantContext, run_id: str, runner_id: str) -> None:
        raise NotImplementedError("phase 6")

    async def resolve_broker_token(self, token_hash: str, source: BrokerBinding) -> BrokerGrant:
        """Live, then the tenant's state, then bound, then from the bound source."""
        self._maybe_fail("resolve_broker_token")
        token = self._credentials.get(token_hash)
        if token is None or token.kind != "broker" or not self._live(token):
            raise _err("auth.broker_token_invalid")
        state = self.tenants.get(token.tenant_id, _Tenant(token.tenant_id)).state
        if state in ("suspended", "deleted"):
            raise _err(f"tenant.{state}")
        if token.broker_binding is None:
            raise _err("auth.broker_token_unbound")
        if token.broker_binding != source:
            raise _err("auth.broker_token_unbound")  # bound, but to another box or runner
        scope = self._run_scopes.get((token.tenant_id, token.subject_id))
        if scope is None or token.run_credential_hash is None:
            raise _err("auth.broker_token_invalid")
        return BrokerGrant(
            tenant_id=token.tenant_id,
            run_id=token.subject_id,
            version_ref=scope.version_ref,
            bound_connection_ids=scope.bound_connection_ids,
            providers=scope.providers,
            run_credential_hash=SecretStr(token.run_credential_hash),
            expires_at=token.expires_at,  # the token's own expiry, for the broker's cache cap
        )

    async def revoke_broker_tokens(self, ctx: TenantContext, run_id: str) -> None:
        self._maybe_fail("revoke_broker_tokens")
        run = self._own_run(ctx, run_id)
        for token in self._credentials.values():
            if token.kind == "broker" and token.tenant_id == run.tenant_id:
                if token.subject_id == run_id:
                    token.revoked = True

    async def mint_delegation_credential(
        self,
        ctx: TenantContext,
        token_hash: str,
        installation_id: str | None,
        support_grant_id: str | None,
        expires_at: datetime,
    ) -> None:
        self._maybe_fail("mint_delegation_credential")
        self._kinds(ctx, {"session", "api_key"})
        if (installation_id is None) == (support_grant_id is None):
            raise _err("request.validation")
        if installation_id is not None:
            inst = self._installations.get(installation_id)
            if inst is None or inst.publisher_id != ctx.tenant_id:
                raise _err("auth.forbidden")
            buyer, installations = inst.buyer_id, frozenset({installation_id})
        else:
            grant = self._grants.get(support_grant_id or "")
            if (
                grant is None
                or grant.publisher_id != ctx.tenant_id
                or grant.state != "approved"
                or grant.expires_at <= self.now()
            ):
                raise _err("auth.forbidden")
            buyer, installations = grant.buyer_id, frozenset()
            expires_at = min(expires_at, grant.expires_at)
        self._credentials[token_hash] = _Credential(
            hash=token_hash,
            credential_id=new_id("cred"),
            tenant_id=buyer,
            kind="delegation",
            subject_id=ctx.actor.id,
            expires_at=expires_at,
            acting_tenant_id=ctx.tenant_id,
            installation_ids=installations,
            support_grant_id=support_grant_id,
        )

    async def mint_install_delegation(
        self, ctx: TenantContext, token_hash: str, buyer_id: str, expires_at: datetime
    ) -> str:
        self._maybe_fail("mint_install_delegation")
        self._kinds(ctx, {"session", "api_key"})
        buyer = self.tenants.get(buyer_id)
        if buyer is None or buyer.parent_id != ctx.tenant_id:
            raise _err("auth.forbidden")
        installation_id = self.add_installation(buyer_id, ctx.tenant_id)
        self._credentials[token_hash] = _Credential(
            hash=token_hash,
            credential_id=new_id("cred"),
            tenant_id=buyer_id,
            kind="delegation",
            subject_id=ctx.actor.id,
            expires_at=expires_at,
            acting_tenant_id=ctx.tenant_id,
            installation_ids=frozenset({installation_id}),
        )
        return installation_id

    async def revoke_delegations(
        self,
        ctx: TenantContext,
        *,
        installation_id: str | None = None,
        support_grant_id: str | None = None,
    ) -> None:
        self._maybe_fail("revoke_delegations")
        self._kinds(ctx, {"session", "api_key", "delegation"})
        if (installation_id is None) == (support_grant_id is None):
            raise _err("request.validation")
        if installation_id is not None:
            inst = self._installations.get(installation_id)
            parties = {inst.buyer_id, inst.publisher_id} if inst else set()
        else:
            grant = self._grants.get(support_grant_id or "")
            parties = {grant.buyer_id, grant.publisher_id} if grant else set()
        if ctx.tenant_id not in parties:
            raise _err("auth.forbidden")
        for row in self._credentials.values():
            if row.kind == "delegation" and (
                (installation_id is not None and installation_id in row.installation_ids)
                or (support_grant_id is not None and row.support_grant_id == support_grant_id)
            ):
                row.revoked = True

    async def revoke_tenant_credentials(self, ctx: TenantContext) -> None:
        self._maybe_fail("revoke_tenant_credentials")
        row = self._row(ctx)
        if row.kind != "session" or self._role_of(row, ctx.tenant_id) != "owner":
            raise _err("auth.forbidden")
        for hash_ in [h for h, c in self._credentials.items() if c.tenant_id == ctx.tenant_id]:
            del self._credentials[hash_]

    async def revoke_tenant_credentials_for(self, ctx: TenantContext, lifecycle_id: str) -> None:
        """``oaf.revoke_tenant_credentials_for(uuid)`` (ruling R21), called inside M2's
        ``delete_buyer_tenant``: the target is read from a ``delete`` lifecycle row of the current
        transaction, never from ctx, and a row targeting the caller's own tenant is refused."""
        self._maybe_fail("revoke_tenant_credentials_for")
        self._kinds(ctx, {"session", "api_key"})
        row = self._lifecycles.get(lifecycle_id)
        if (
            row is None
            or row.op != "delete"
            or row.txid != self._txid
            or row.target_tenant_id == ctx.tenant_id
        ):
            raise _err("auth.forbidden")
        target = row.target_tenant_id
        for hash_ in [h for h, c in self._credentials.items() if c.tenant_id == target]:
            del self._credentials[hash_]

    async def is_credential_live(self, ctx: TenantContext) -> bool:
        self._maybe_fail("is_credential_live")
        if ctx.credential not in {"session", "api_key", "run", "delegation"}:
            raise _err("auth.credential_kind_not_accepted")
        row = self._credentials.get(ctx.credential_hash.get_secret_value())
        return row is not None and self._live(row) and row.tenant_id == ctx.tenant_id

    async def mint_buyer_api_key(self, ctx: TenantContext, lifecycle_id: str) -> BuyerApiKey:
        self._maybe_fail("mint_buyer_api_key")
        self._kinds(ctx, {"session", "api_key"})
        row = self._lifecycles.get(lifecycle_id)
        if (
            row is None
            or row.used
            or row.op != "create"
            or row.by != "publisher"
            or row.txid != self._txid
            or row.caller_tenant_id != ctx.tenant_id
            or self.tenants.get(row.target_tenant_id, _Tenant("")).parent_id != ctx.tenant_id
        ):
            raise _err("auth.forbidden")
        row.used = True
        now = self.now()
        lifetime = min(self.buyer_first_key_lifetime, ONE_YEAR)
        key, value = self._new_api_key(
            row.target_tenant_id,
            name="first key",
            role="admin",
            expires_at=now + lifetime,
            created_by=ctx.actor.id,
            self_rotating=True,
            issued_to_publisher=True,
        )
        return BuyerApiKey(api_key_id=key.id, value=value, role="admin", expires_at=key.expires_at)

    async def issue_approval_link(
        self,
        ctx: TenantContext,
        pending_action_id: str,
        recipient_user_id: str,
        expires_at: datetime,
    ) -> SecretStr:
        """Refused to every tenant credential (coordinator ruling on oaf-kernel#199, review round
        1): a caller that got the credential back could mint an admin's link and answer as that
        admin. Only M13's service handle mints one (``for_service("M13")``), inside
        ``notify_pending_action``, and the credential goes straight into the delivery."""
        self._maybe_fail("issue_approval_link")
        raise _err("auth.forbidden")

    def for_service(self, service: str) -> "ApprovalLinkIssuer":
        """The in-process service handle. Only M13 is given one."""
        if service != "M13":
            raise _err("auth.forbidden")
        return ApprovalLinkIssuer(self)

    async def _mint_approval_link(
        self,
        ctx: TenantContext,
        pending_action_id: str,
        recipient_user_id: str,
        expires_at: datetime,
    ) -> SecretStr:
        """``oaf.mint_approval_link``: the tenant is the notifying caller's, the recipient a member
        of it, and the expiry capped at the installation's approval-link lifetime. A ``run``
        notifier must be the run M9's binding names for the action (oaf-kernel#231), and no link
        is minted for an action already answered."""
        self._maybe_fail("issue_approval_link")
        self._check_notifier(ctx, pending_action_id)
        if self._membership(recipient_user_id, ctx.tenant_id) is None:
            raise _err("auth.forbidden")
        now = self.now()
        value = _new_bearer()
        row = _Credential(
            hash=hash_token(value.get_secret_value()),
            credential_id=new_id("cred"),
            tenant_id=ctx.tenant_id,
            kind="approval_link",
            subject_id=recipient_user_id,
            expires_at=min(expires_at, now + self.approval_link_lifetime),
            pending_action_id=pending_action_id,
        )
        self._credentials[row.hash] = row
        return value

    def _check_notifier(self, ctx: TenantContext, pending_action_id: str) -> None:
        """The notifier half of ``oaf.mint_approval_link`` (oaf-kernel#231): a ``run`` must be
        the run M9's binding names for the action, and no action already answered is notified."""
        row = self._kinds(ctx, {"run", "session", "api_key"})
        binding = self._pending_bindings.get((ctx.tenant_id, pending_action_id))
        if row.kind == "run" and (binding is None or binding.run_id != row.subject_id):
            raise _err("auth.forbidden")
        if binding is not None and binding.answered:
            raise _err("auth.forbidden")

    async def permitted_actions(self, ctx: TenantContext) -> frozenset[str]:
        """Phase 5: role ∩ scope, with the kind rules and a suspended tenant applied, and targets
        and shares ignored.

        **Not an authorization decision.** An action in this set may still be refused by
        ``authorize`` on the target or the sharing rules, so the set promises the operation is
        reachable, not that any target for it exists today.
        """
        self._maybe_fail("permitted_actions")
        row = self._credentials.get(ctx.credential_hash.get_secret_value())
        if row is None or not self._live(row) or row.tenant_id != ctx.tenant_id:
            return frozenset()
        out: set[str] = set()
        for name in self._actions:
            # Every step ``authorize`` takes that does not need another module's rows. A target of
            # ``None`` is what makes this a question about operations: the sharing step returns
            # early on it, so shares are ignored without being special-cased here.
            allowed, _ = self._decide(ctx, name, None, for_listing=True)
            if allowed:
                out.add(name)
        return frozenset(out)

    async def refresh_oauth_client_session(
        self, client_id: str, refresh_token: SecretStr
    ) -> OAuthClientTokens:
        """Phase 5: a new access token, rotating the refresh token. No context: the token is the
        authority.

        The order of the refusals is the contract's, and it matters because one of these codes
        revokes a chain. There is no grace window here, unlike ``refresh_session``: that exists for
        a browser racing its own tabs, and an MCP client refreshing twice is the reuse this is
        meant to catch.
        """
        self._maybe_fail("refresh_oauth_client_session")
        now = self.now()
        token = self._refresh.get(hash_token(refresh_token.get_secret_value()))
        family = self._families.get(token.family_id) if token else None
        # The binding first, and nothing is revoked on it: otherwise a client could present a
        # rival's spent token and take that rival's chain down through the reuse rule below.
        # ``client_id is None`` is checked on its own: a first-party family also has None there,
        # so bare equality let a caller passing no client id rotate the browser's own chain.
        if (
            token is None
            or family is None
            or family.client_id is None
            or family.client_id != client_id
        ):
            raise _err("auth.refresh_invalid")
        # Then reuse, which wins over expiry while the chain is within its absolute bound: reading
        # a spent token as a plain expiry would leave a stolen token's chain alive.
        if token.superseded_at is not None and now - family.created_at <= REFRESH_ABSOLUTE:
            self._revoke_family(family)
            raise _err("auth.refresh_reused")
        # A revoked chain, an expiry, or a user who has since lost the workspace: nothing to
        # punish, the session simply cannot be issued.
        if (
            family.revoked
            or now - token.issued_at > REFRESH_IDLE
            or now - family.created_at > REFRESH_ABSOLUTE
            or self._membership(family.user_id, family.last_tenant_id) is None
        ):
            raise _err("auth.refresh_invalid")
        # The tenant's second-factor rule applies on refresh as it does to an ordinary session:
        # a long-lived client chain must not outlive a requirement the tenant turned on.
        self._check_target_factor(family, family.last_tenant_id)
        access, expires_at = self._mint_session(family, family.last_tenant_id)
        token.superseded_at = now
        return OAuthClientTokens(
            access_token=access,
            refresh_token=self._new_refresh(family),
            expires_in=int((expires_at - now).total_seconds()),
        )

    async def revoke_oauth_client_session(self, client_id: str, token: SecretStr) -> None:
        """Phase 5: RFC 7009. Unknown, already-revoked and other clients' tokens all return
        normally — a 404 would say which tokens exist, and whose.

        An **expired** access token still revokes its chain: its row is kept for the chain's life,
        so treating it as unknown would make "a client that revokes its access token cannot refresh
        its way back in" false for any client that logs out more than fifteen minutes after its
        last refresh.
        """
        self._maybe_fail("revoke_oauth_client_session")
        value = token.get_secret_value()
        hashed = hash_token(value)
        refresh = self._refresh.get(hashed)
        credential = self._credentials.get(hashed)
        family_id = refresh.family_id if refresh else (credential.family_id if credential else None)
        family = self._families.get(family_id or "")
        if family is not None and family.client_id is not None and family.client_id == client_id:
            self._revoke_family(family)

    async def issue_oauth_client_session(
        self, ctx: TenantContext, client_id: str
    ) -> OAuthClientTokens:
        """Phase 5: a `session` for ctx's user bound to the OAuth client.

        The chain is an ordinary session family with a ``client_id`` on it, so M1's own revocation
        reaches it: ``logout_everywhere`` kills it with the rest, which is what a user pressing
        that button means.
        """
        self._maybe_fail("issue_oauth_client_session")
        row = self._admit(ctx, "issue_oauth_client_session", {"session"})
        signed_in = self._families.get(row.family_id or "")
        # Only a first-party sign-in authorizes a client: a session already minted *for* a client
        # cannot mint another client's chain, or client A turns its grant into client B's.
        if signed_in is None or signed_in.client_id is not None:
            raise _err("auth.forbidden")
        # The tenant's second-factor rule is the sign-in's, not a fresh one: issuing through OAuth
        # must not launder a session past a requirement the browser had to satisfy.
        self._check_target_factor(signed_in, ctx.tenant_id)
        family = self._new_family(row.subject_id, ctx.tenant_id, "oauth", second_factor=False)
        family.client_id = client_id
        family.auth_time = signed_in.auth_time
        family.auth_method = signed_in.auth_method
        # ``second_factor_at`` is deliberately NOT copied: it records *when*, and
        # ``require_operator`` reads it as step-up recency, so copying it would hand a long-lived
        # client chain a step-up the browser earned for as long as the chain lives. What the chain
        # does inherit is that the tenant's **policy** was met, which is a different question and
        # the one ``_check_target_factor`` asks -- without it a chain in a two-factor tenant could
        # never refresh at all.
        family.second_factor_satisfied = (
            signed_in.second_factor_at is not None or signed_in.second_factor_satisfied
        )
        access, expires_at = self._mint_session(family, ctx.tenant_id)
        return OAuthClientTokens(
            access_token=access,
            refresh_token=self._new_refresh(family),
            expires_in=int((expires_at - self.now()).total_seconds()),
        )

    # --- Directory ----------------------------------------------------------------------------

    async def describe_users(
        self, ctx: TenantContext, user_ids: Sequence[str]
    ) -> list[MemberContact]:
        self._maybe_fail("describe_users")
        self._kinds(ctx, {"session", "api_key", "run", "delegation", "job"})
        wanted = set(user_ids)
        return [
            self._contact(m)
            for m in self.memberships.values()
            if m.tenant_id == ctx.tenant_id and m.user_id in wanted
        ]

    async def list_members_with_role(
        self, ctx: TenantContext, roles: Sequence[Role]
    ) -> list[MemberContact]:
        self._maybe_fail("list_members_with_role")
        self._kinds(ctx, {"session", "api_key", "run", "delegation", "job"})
        return [
            self._contact(m)
            for m in self.memberships.values()
            if m.tenant_id == ctx.tenant_id and not m.removed and m.role in roles
        ]

    async def rate_limit_for(self, ctx: TenantContext) -> RateLimit | None:
        """The key's own per-minute limit, or ``None`` for M12's default (phase 5)."""
        self._maybe_fail("rate_limit_for")
        row = self._admit(ctx, "rate_limit_for", {"api_key"})
        key = self._api_keys.get(row.subject_id)
        return key.rate_limit if key is not None else None

    async def require_operator(
        self, ctx: TenantContext, *, recent_second_factor: bool = True
    ) -> None:
        self._maybe_fail("require_operator")
        row = self._admit(ctx, "require_operator", {"session"})
        if row.subject_id not in self.operators:
            raise _err("auth.operator_required")
        if recent_second_factor:
            family = self._families.get(row.family_id or "")
            at = family.second_factor_at if family is not None else None
            if at is None or self.now() - at > OPERATOR_STEP_UP_WINDOW:
                raise _err("auth.step_up_required")

    async def auth_health(self) -> AuthHealth:
        self._maybe_fail("auth_health")
        since = self.now() - timedelta(hours=24)
        return AuthHealth(
            refresh_grace_hits_24h=sum(1 for at in self._grace_hits if at > since),
            plain_http=self._plain_http,
            cross_site_cookie=self._cross_site_cookie,
        )

    # --- SetupHooks -----------------------------------------------------------------------------

    async def create_first_admin(
        self, email: str, password: SecretStr, name: str, language: str, verifier_hash: str
    ) -> FirstAdmin:
        self._maybe_fail("create_first_admin")
        if self.users:  # once ANY user exists, not only an operator (M17, ruled 2026-10-31)
            raise _err("auth.setup_already_done")
        lang: Literal["en", "es"] = "es" if language == "es" else "en"
        user_id = self.add_user(
            email, name, lang, operator=True, password=password.get_secret_value()
        )
        tenant = new_id("ten")
        membership_id = self.add_member(user_id, tenant, "owner")
        return FirstAdmin(
            user_id=user_id,
            membership_id=membership_id,
            handoff_code=self._new_handoff(user_id, verifier_hash),
        )

    async def reset_operator_access(
        self, email: str, password: SecretStr, verifier_hash: str
    ) -> OperatorRecovery:
        self._maybe_fail("reset_operator_access")
        user = self._user_by_email(email)
        if user is None or user.id not in self.operators:
            raise _err("auth.user_not_found")
        user.password = password.get_secret_value()
        self._revoke_all_sessions(user.id)
        self.two_factor.pop(user.id, None)
        return OperatorRecovery(
            user_id=user.id, handoff_code=self._new_handoff(user.id, verifier_hash)
        )

    async def register_service_identity(self, service: str, token_hash: str) -> None:
        self._maybe_fail("register_service_identity")
        hashes = self._service_identities.setdefault(service, [])
        if token_hash not in hashes:
            hashes.append(token_hash)
        del hashes[:-2]  # two valid hashes during a rotation's overlap

    # --- public operations: authentication (served by oaf-auth) --------------------------------

    async def sign_up(
        self,
        email: str,
        password: SecretStr,
        name: str,
        language: Literal["en", "es"],
        invitation_token: SecretStr | None = None,
    ) -> Literal["sent", "not_configured"]:
        self._maybe_fail("signUp")
        email = email.strip()
        invitation: _Invitation | None = None
        if invitation_token is not None:
            invitation = self._invitation_by_token(invitation_token)
            if invitation.email.lower() != email.lower():
                raise _err("auth.invitation_email_mismatch")
        elif self.sign_up_mode == "invite_only":
            raise _err("auth.signup_closed")
        elif self.sign_up_domains:
            domain = email.rpartition("@")[2].lower()
            if domain not in self.sign_up_domains:
                raise _err("auth.signup_domain_not_allowed")
        if self._user_by_email(email) is not None:
            raise _err("auth.email_taken")
        user_id = self.add_user(
            email, name, language, password=password.get_secret_value(), verified=False
        )
        token = self._new_email_token(
            user_id, "verify_email", invitation.id if invitation else None
        )
        return "sent" if await self._send(email, "verify_email", token) else "not_configured"

    async def confirm_email_verification(self, token: SecretStr) -> Workspace | None:
        self._maybe_fail("confirmEmailVerification")
        row = self._email_tokens.get(hash_token(token.get_secret_value()))
        if row is None or row.used or row.purpose != "verify_email":
            raise _err("auth.token_invalid")
        row.used = True
        user = self.users[row.user_id]
        user.verified = True
        if row.invitation_id is not None:
            invitation = self._invitations[row.invitation_id]
            self._accept(invitation, user.id)
            self._audit("tenant", invitation.tenant_id, "identity.user.signed_up", user.id)
            return None
        tenant = new_id("ten")  # M02.create_personal_tenant
        self.set_tenant(tenant, key_ready=False)  # setting_up until M3's key worker stores the key
        membership_id = self.add_member(user.id, tenant, "owner")
        self._audit("tenant", tenant, "identity.user.signed_up", user.id)
        return Workspace(membership_id=membership_id, state="setting_up")

    def workspace_state(self, membership_id: str) -> Literal["setting_up", "active"]:
        membership = self.memberships[membership_id]
        return "active" if self.tenants[membership.tenant_id].key_ready else "setting_up"

    async def login_with_password(self, email: str, password: SecretStr) -> LoginResult:
        self._maybe_fail("loginWithPassword")
        user = self._user_by_email(email)
        if user is None or not hmac.compare_digest(user.password, password.get_secret_value()):
            self.counters["failed_logins"] += 1
            self._audit(
                "installation",
                None,
                "login_failed",
                None,
                method="password",
                reason="auth.invalid_credentials",
            )
            raise _err("auth.invalid_credentials")
        if not user.verified:
            raise _err("auth.email_not_verified")
        return self._login(user.id, "password")

    async def complete_second_factor(self, attempt_id: str, code: str) -> Tokens:
        self._maybe_fail("completeSecondFactor")
        attempt = self._attempts.get(attempt_id)
        if attempt is None or attempt.used:
            raise _err("auth.token_expired")
        if not self._check_code(attempt.user_id, code):
            raise _err("auth.second_factor_invalid")
        attempt.used = True
        return self._start_family(attempt.user_id, attempt.method, second_factor=True)

    async def complete_login(self, code: SecretStr, verifier: str) -> LoginResult:
        self._maybe_fail("completeLogin")
        handoff = self._handoffs.get(hash_token(code.get_secret_value()))
        if handoff is None or handoff.used or self.now() - handoff.created_at > HANDOFF_LIFETIME:
            raise _err("auth.handoff_invalid")
        if not hmac.compare_digest(hash_token(verifier), handoff.verifier_hash):
            raise _err("auth.verifier_mismatch")
        handoff.used = True
        return self._login(handoff.user_id, "handoff")

    async def refresh_session(
        self, refresh_token: SecretStr, access_token: SecretStr | None = None
    ) -> Tokens:
        """Returns a new access token, and a rotated refresh token except inside the grace.
        Authenticated by the refresh cookie alone: ``access_token`` (an ``Authorization`` header
        sent with the request) is ignored, neither checked nor required (ruled 2026-10-31)."""
        self._maybe_fail("refreshSession")
        now = self.now()
        token = self._refresh.get(hash_token(refresh_token.get_secret_value()))
        family = self._families.get(token.family_id) if token else None
        if token is None or family is None or family.revoked:
            raise _err("auth.refresh_invalid")
        # Phase 5: an MCP client's chain carries a ``client_id`` and is refused here. It lives in
        # the session estate so that M1's revocation reaches it, which is not the same as being
        # usable at the browser's own endpoints. Nothing is revoked: the chain is not at fault.
        if family.client_id is not None:
            raise _err("auth.refresh_invalid")
        if now - token.issued_at > REFRESH_IDLE or now - family.created_at > REFRESH_ABSOLUTE:
            raise _err("auth.refresh_invalid")
        if token.superseded_at is not None:
            if now - token.superseded_at <= REFRESH_GRACE and token.grace_hits == 0:
                token.grace_hits += 1
                self._grace_hits.append(now)
                self.counters["refresh_grace_hits"] += 1
                self._audit(
                    "installation", None, "refresh_grace_hit", family.user_id, family=family.id
                )
                grace_access, grace_expiry = self._mint_session(family, family.last_tenant_id)
                return Tokens(access_token=grace_access, expires_at=grace_expiry)
            self._revoke_family(family)
            raise _err("auth.refresh_reused")
        self._check_target_factor(family, family.last_tenant_id)
        access, expires_at = self._mint_session(family, family.last_tenant_id)
        token.superseded_at = now
        return Tokens(access, expires_at, self._new_refresh(family))

    async def switch_tenant(
        self, access_token: SecretStr, refresh_token: SecretStr, membership_id: str
    ) -> Tokens:
        self._maybe_fail("switchTenant")
        row, family = self._session_and_family(access_token, refresh_token, same_family=True)
        membership = self.memberships.get(membership_id)
        if membership is None or membership.removed or membership.user_id != row.subject_id:
            raise _err("auth.membership_not_found")
        tenant = self.tenants.get(membership.tenant_id, _Tenant(membership.tenant_id))
        if tenant.state == "deleted":
            raise _err("tenant.deleted")
        if tenant.state == "suspended" and membership.role != "owner":
            raise _err("tenant.suspended")
        self._check_target_factor(family, membership.tenant_id)
        access, expires_at = self._mint_session(family, membership.tenant_id)
        family.last_tenant_id = membership.tenant_id
        return Tokens(access, expires_at)

    async def step_up(self, access_token: SecretStr, refresh_token: SecretStr, code: str) -> None:
        self._maybe_fail("stepUp")
        row, family = self._session_and_family(access_token, refresh_token, same_family=True)
        if not self._check_code(row.subject_id, code):
            raise _err("auth.second_factor_invalid")
        family.second_factor_at = self.now()
        family.auth_method = f"{family.auth_method.split('+')[0]}+totp"

    async def logout(self, access_token: SecretStr, refresh_token: SecretStr) -> None:
        self._maybe_fail("logout")
        # From different families, even of different users: refuse nothing, revoke both the
        # presented access token and the cookie's family (ruled 2026-10-31, M01 amendment 5).
        row, family = self._session_and_family(access_token, refresh_token, any_user=True)
        row.revoked = True
        self._revoke_family(family)

    async def logout_everywhere(self, access_token: SecretStr, refresh_token: SecretStr) -> None:
        self._maybe_fail("logoutEverywhere")
        row, _ = self._session_and_family(access_token, refresh_token)
        self._revoke_all_sessions(row.subject_id)

    async def create_restore_session(self, refresh_token: SecretStr, membership_id: str) -> Tokens:
        self._maybe_fail("createRestoreSession")
        family = self._current_family(refresh_token)
        membership = self.memberships.get(membership_id)
        if membership is None or membership.removed or membership.user_id != family.user_id:
            raise _err("auth.membership_not_found")
        if membership.role != "owner":
            raise _err("auth.restore_not_allowed")
        tenant = self.tenants.get(membership.tenant_id, _Tenant(membership.tenant_id))
        if tenant.state != "deleted":
            raise _err("tenant.invalid_state")
        if tenant.purge_after is None or tenant.purge_after <= self.now():
            raise _err("tenant.grace_expired")
        self._check_target_factor(family, membership.tenant_id)
        access, expires_at = self._mint_session(family, membership.tenant_id, restore=True)
        return Tokens(access, expires_at)

    async def request_password_reset(self, email: str) -> None:
        """202 always: the same answer whether or not the account exists."""
        self._maybe_fail("requestPasswordReset")
        user = self._user_by_email(email)
        if user is not None:
            await self._send(
                user.email, "reset_password", self._new_email_token(user.id, "reset_password")
            )

    async def confirm_password_reset(self, token: SecretStr, password: SecretStr) -> None:
        self._maybe_fail("confirmPasswordReset")
        row = self._email_tokens.get(hash_token(token.get_secret_value()))
        if row is None or row.used or row.purpose != "reset_password":
            raise _err("auth.token_invalid")
        row.used = True
        self.users[row.user_id].password = password.get_secret_value()
        self._revoke_all_sessions(row.user_id)

    # --- public operations: the signed-in user (served by oaf-api) ---------------------------

    async def get_current_user(self, ctx: TenantContext) -> dict[str, Any]:
        self._maybe_fail("getCurrentUser")
        row = self._admit(ctx, "getCurrentUser", {"session"})
        user = self.users[row.subject_id]
        membership = self._membership(user.id, ctx.tenant_id)
        return {
            "user_id": user.id,
            "name": user.name,
            "email": user.email,
            "language": user.language,
            "theme": user.theme,
            "role": membership.role if membership else None,
            "membership_id": membership.id if membership else None,
            "is_operator": user.id in self.operators,
            "two_factor_enrolled": user.id in self.two_factor,
        }

    async def list_my_memberships(self, ctx: TenantContext) -> list[MembershipView]:
        self._maybe_fail("listMyMemberships")
        row = self._admit(ctx, "listMyMemberships", {"session"})
        views = []
        for m in self.memberships.values():
            if m.user_id == row.subject_id and not m.removed:
                tenant = self.tenants.get(m.tenant_id, _Tenant(m.tenant_id))
                state = "setting_up" if not tenant.key_ready else tenant.state
                views.append(MembershipView(m.id, m.tenant_id, m.role, state))
        return views

    async def start_two_factor_enrollment(self, ctx: TenantContext) -> tuple[str, str]:
        """Returns ``(otpauth_uri, enrollment_id)``."""
        self._maybe_fail("startTwoFactorEnrollment")
        row = self._admit(ctx, "startTwoFactorEnrollment", {"session"})
        if row.subject_id in self.two_factor:
            raise _err("auth.two_factor_already_enrolled")
        enrollment = _Enrollment(
            new_id("enr"), row.subject_id, self._seal(secrets.token_bytes(20), row.subject_id)
        )
        self._enrollments[enrollment.id] = enrollment
        seed = self._open(enrollment.sealed_seed, row.subject_id)
        assert seed is not None
        label = quote(f"OAF:{self.users[row.subject_id].email}")
        secret = base64.b32encode(seed).decode().rstrip("=")
        uri = f"otpauth://totp/{label}?secret={secret}&issuer=OAF&digits=6&period=30"
        return uri, enrollment.id

    async def confirm_two_factor_enrollment(
        self, ctx: TenantContext, enrollment_id: str, code: str
    ) -> None:
        self._maybe_fail("confirmTwoFactorEnrollment")
        row = self._admit(ctx, "confirmTwoFactorEnrollment", {"session"})
        enrollment = self._enrollments.get(enrollment_id)
        if enrollment is None or enrollment.user_id != row.subject_id:
            raise _err("auth.second_factor_invalid")
        seed = self._open(enrollment.sealed_seed, row.subject_id)
        step = self._matching_step(seed, code, last_used=-1) if seed is not None else None
        if step is None:
            raise _err("auth.second_factor_invalid")
        del self._enrollments[enrollment_id]
        self.two_factor[row.subject_id] = _TwoFactor(enrollment.sealed_seed, self.now(), step)
        family = self._families.get(row.family_id or "")
        if family is not None:  # counts as a recent second factor, exactly as stepUp does
            family.second_factor_at = self.now()
            family.auth_method = f"{family.auth_method.split('+')[0]}+totp"

    async def remove_two_factor(self, ctx: TenantContext, code: str) -> None:
        self._maybe_fail("removeTwoFactor")
        row = self._admit(ctx, "removeTwoFactor", {"session"})
        user_id = row.subject_id
        if user_id in self.operators or any(
            m.user_id == user_id
            and not m.removed
            and m.role == "owner"
            and self.tenants.get(m.tenant_id, _Tenant(m.tenant_id)).is_publisher
            for m in self.memberships.values()
        ):
            raise _err("auth.two_factor_required_for_role")
        if not self._check_code(user_id, code):
            raise _err("auth.second_factor_invalid")
        del self.two_factor[user_id]

    # --- public operations: members, invitations ---------------------------------------------

    async def update_member_role(
        self, ctx: TenantContext, membership_id: str, role: Role
    ) -> MembershipView:
        self._maybe_fail("updateMemberRole")
        caller_role = self._admin_caller(ctx, "updateMemberRole", {"session", "api_key"})
        target = self._tenant_membership(ctx, membership_id)
        if ROLE_ORDER.index(role) > ROLE_ORDER.index(caller_role) or (
            ROLE_ORDER.index(target.role) > ROLE_ORDER.index(caller_role)
        ):
            raise _err("auth.role_too_high")
        if target.role == "owner" and role != "owner" and self._owner_count(ctx.tenant_id) == 1:
            raise _err("auth.last_owner")
        target.role = role
        return MembershipView(target.id, target.tenant_id, target.role, "active")

    async def remove_member(self, ctx: TenantContext, membership_id: str) -> None:
        self._maybe_fail("removeMember")
        caller_role = self._admin_caller(ctx, "removeMember", {"session", "api_key"})
        target = self._tenant_membership(ctx, membership_id)
        if target.role == "owner" and self._owner_count(ctx.tenant_id) == 1:
            raise _err("auth.last_owner")
        if ROLE_ORDER.index(target.role) > ROLE_ORDER.index(caller_role):
            raise _err("auth.role_too_high")
        target.removed = True
        for row in self._credentials.values():
            if row.kind == "session" and row.subject_id == target.user_id:
                if row.tenant_id == ctx.tenant_id:
                    row.revoked = True

    async def create_password_reset_link(self, ctx: TenantContext, membership_id: str) -> ResetLink:
        self._maybe_fail("createPasswordResetLink")
        caller_role = self._admin_caller(ctx, "createPasswordResetLink", {"session"})
        target = self._tenant_membership(ctx, membership_id)
        if ROLE_ORDER.index(target.role) >= ROLE_ORDER.index(caller_role):
            raise _err("auth.role_too_high")  # strictly lower only: an owner may reset an admin
        user = self.users[target.user_id]
        # `users` is global, so a link into an account the caller's tenant does not own alone is
        # refused (ruled 2026-11-03 (run-ahead), review round 1): another tenant's member, the
        # installation operator, or a user with two-factor enrolled.
        elsewhere = any(
            m.user_id == user.id and m.tenant_id != ctx.tenant_id and not m.removed
            for m in self.memberships.values()
        )
        if elsewhere or user.id in self.operators or user.id in self.two_factor:
            raise _err("auth.reset_link_not_allowed")
        token = self._new_email_token(user.id, "reset_password")
        if await self._send(user.email, "reset_password", token, ctx):
            return ResetLink(link=None, sent=True)
        return ResetLink(link=self._link("reset_password", token), sent=False)

    async def create_invitation(
        self, ctx: TenantContext, email: str, role: Role, team_ids: Sequence[str] = ()
    ) -> InvitationView:
        self._maybe_fail("createInvitation")
        caller_role = self._admin_caller(ctx, "createInvitation", {"session", "api_key"})
        if ROLE_ORDER.index(role) > ROLE_ORDER.index(caller_role):
            raise _err("auth.role_too_high")
        existing = self._user_by_email(email)
        if existing is not None and self._membership(existing.id, ctx.tenant_id) is not None:
            raise _err("auth.already_member")
        for team_id in team_ids:
            team = self.teams.get(team_id)
            if team is None or team.tenant_id != ctx.tenant_id:
                raise _err("auth.team_not_found")
        token = _new_bearer()
        invitation = _Invitation(
            id=new_id("inv"),
            tenant_id=ctx.tenant_id,
            email=email.strip(),
            role=role,
            token_hash=hash_token(token.get_secret_value()),
            invited_by=ctx.actor.id,
            expires_at=self.now() + INVITATION_LIFETIME,
            team_ids=tuple(team_ids),
        )
        self._invitations[invitation.id] = invitation
        self._audit("tenant", ctx.tenant_id, "identity.invitation.created", ctx.actor.id)
        sent = await self._send(invitation.email, "invitation", token, ctx)
        return InvitationView(
            invitation_id=invitation.id,
            role=role,
            expires_at=invitation.expires_at,
            link=None if sent else self._link("invitation", token),
        )

    async def accept_invitation(self, ctx: TenantContext, token: SecretStr) -> str:
        self._maybe_fail("acceptInvitation")
        row = self._admit(ctx, "acceptInvitation", {"session"})
        invitation = self._invitation_by_token(token)
        if invitation.email.lower() != self.users[row.subject_id].email.lower():
            raise _err("auth.invitation_email_mismatch")
        return self._accept(invitation, row.subject_id)

    # --- public operations: API keys ----------------------------------------------------------

    async def create_api_key(
        self,
        ctx: TenantContext,
        name: str,
        role: Role,
        expires_at: datetime | None,
        scope: ApiKeyScope | None = None,
        rate_limit: RateLimit | None = None,
    ) -> tuple[ApiKeyView, SecretStr]:
        """The value is returned here only, once."""
        self._maybe_fail("createApiKey")
        caller_role = self._admin_caller(ctx, "createApiKey", {"session"})
        if expires_at is None:
            raise _err("auth.expiry_required")
        # The scope and limit are checked before the role ceiling: the other order answers a
        # malformed request with ``auth.role_too_high``, which tells the caller where their own
        # ceiling is. A malformed request should be refused for being malformed.
        self._check_scope(scope, rate_limit)
        if ROLE_ORDER.index(role) > ROLE_ORDER.index(caller_role):
            raise _err("auth.role_too_high")
        key, value = self._new_api_key(
            ctx.tenant_id,
            name=name,
            role=role,
            expires_at=expires_at,
            created_by=ctx.actor.id,
            scope=scope,
            rate_limit=rate_limit,
        )
        return self._key_view(key), value

    def _check_scope(self, scope: ApiKeyScope | None, rate_limit: RateLimit | None) -> None:
        """Phase 5 refusals at creation (contract section 8, amended 2027-01-01, oaf-kernel#17).

        ``auth.scope_invalid`` is for a name that does not exist: an action no module declares, or
        a target of an unknown kind. **Not** a well-formed id of a real kind that happens to name
        nothing — M1 holds no other module's data and cannot tell a live ``wf_…`` from a deleted
        one without asking every module on every key creation.

        An empty ``actions`` or ``targets`` set admits nothing and is refused, but with
        ``request.validation``: every name in such a scope may be real, and a code whose message
        denies a name's existence is the wrong answer for a scope that named nothing at all. Where
        a scope earns both codes, ``request.validation`` wins — the request is malformed before its
        contents are worth judging.
        """
        if rate_limit is not None and not 1 <= rate_limit.requests_per_minute <= 1200:
            raise _err("request.validation")
        if scope is None:
            return
        if not scope.actions or (scope.targets is not None and not scope.targets):
            raise _err("request.validation")
        if any(a not in self._actions for a in scope.actions):
            raise _err("auth.scope_invalid")
        kinds = {a.split(".", 1)[0] for a in self._actions}
        if any(t.kind not in kinds for t in scope.targets or ()):
            raise _err("auth.scope_invalid")

    async def list_api_keys(self, ctx: TenantContext) -> list[ApiKeyView]:
        self._maybe_fail("listApiKeys")
        self._admin_caller(ctx, "listApiKeys", {"session", "api_key"})
        return [self._key_view(k) for k in self._api_keys.values() if k.tenant_id == ctx.tenant_id]

    async def update_api_key(self, ctx: TenantContext, api_key_id: str, role: Role) -> ApiKeyView:
        self._maybe_fail("updateApiKey")
        caller_role = self._admin_caller(ctx, "updateApiKey", {"session"})
        key = self._api_keys.get(api_key_id)
        if key is None or key.tenant_id != ctx.tenant_id:
            raise _err("auth.api_key_not_found")
        if ROLE_ORDER.index(role) > ROLE_ORDER.index(caller_role):
            raise _err("auth.role_too_high")
        key.role = role
        return self._key_view(key)

    async def revoke_api_key(self, ctx: TenantContext, api_key_id: str) -> None:
        self._maybe_fail("revokeApiKey")
        self._admin_caller(ctx, "revokeApiKey", {"session", "api_key"})
        key = self._api_keys.get(api_key_id)
        if key is None or key.tenant_id != ctx.tenant_id:
            raise _err("auth.api_key_not_found")
        self._revoke_key(key)

    async def rotate_current_api_key(self, ctx: TenantContext) -> tuple[ApiKeyView, SecretStr]:
        self._maybe_fail("rotateCurrentApiKey")
        row = self._admit(ctx, "rotateCurrentApiKey", {"api_key"})
        old = self._api_keys[row.subject_id]
        if not old.self_rotating or old.revoked_at is not None:
            raise _err("auth.rotation_not_allowed")
        now = self.now()
        lifetime = old.expires_at - old.created_at
        key, value = self._new_api_key(
            old.tenant_id,
            name=old.name,
            role=old.role,
            expires_at=min(now + lifetime, now + ONE_YEAR),
            created_by=old.created_by,
            self_rotating=True,
            issued_to_publisher=old.issued_to_publisher,
            # A rotation must not widen the key: without these the new value would carry the role
            # with no scope and no limit, which is the whole role.
            scope=old.scope,
            rate_limit=old.rate_limit,
        )
        key.rotated_from = old.id
        self._revoke_key(old)
        source: AuditSource = "publisher" if old.issued_to_publisher else "api_key"
        self._audit("tenant", old.tenant_id, "identity.api_key.created", old.id, source=source)
        self._audit("tenant", old.tenant_id, "identity.api_key.revoked", old.id, source=source)
        return self._key_view(key), value

    # --- read helpers for tests ------------------------------------------------------------------

    def credential_auth_time(self, ctx: TenantContext) -> datetime | None:
        row = self._credentials.get(ctx.credential_hash.get_secret_value())
        return row.auth_time if row else None

    def stored_two_factor(self, user_id: str) -> bytes:
        """The user's two-factor row as stored (sealed), for a test to inspect."""
        sealed = self.two_factor[user_id].sealed_seed
        return sealed.nonce + sealed.ciphertext + sealed.tag

    def move_two_factor(self, from_user: str, to_user: str) -> None:
        """Copy one user's stored (sealed) seed onto another user's row, as a tampered row would."""
        self.two_factor[to_user] = _TwoFactor(self.two_factor[from_user].sealed_seed, self.now())

    def visible_resources(self, ctx: TenantContext) -> list[TargetRef]:
        """The registry rows a credential reads: its tenant comes from the credential row, never
        from ``ctx.tenant_id`` (the stand-in for a row-level-security read)."""
        row = self._credentials.get(ctx.credential_hash.get_secret_value())
        if row is None or not self._live(row):
            raise _err("auth.unauthenticated")
        return self.resources_of(row.tenant_id)

    def resources_of(self, tenant_id: str) -> list[TargetRef]:
        return [TargetRef(kind=k, id=i) for (t, k, i) in self._resources if t == tenant_id]

    # --- internals ----------------------------------------------------------------------------

    def _step(self) -> int:
        return int(self.now().timestamp()) // TOTP_STEP_SECONDS

    def _seal(self, plain: bytes, context: str) -> _Sealed:
        nonce = secrets.token_bytes(16)
        stream = hashlib.sha256(self._installation_key + nonce + context.encode()).digest()
        ciphertext = bytes(a ^ b for a, b in zip(plain, stream, strict=False))
        tag = hmac.new(
            self._installation_key, nonce + context.encode() + ciphertext, hashlib.sha256
        ).digest()
        return _Sealed(nonce, ciphertext, tag)

    def _open(self, sealed: _Sealed, context: str) -> bytes | None:
        expected = hmac.new(
            self._installation_key,
            sealed.nonce + context.encode() + sealed.ciphertext,
            hashlib.sha256,
        ).digest()
        if not hmac.compare_digest(expected, sealed.tag):
            return None
        stream = hashlib.sha256(self._installation_key + sealed.nonce + context.encode()).digest()
        return bytes(a ^ b for a, b in zip(sealed.ciphertext, stream, strict=False))

    def _matching_step(self, seed: bytes, code: str, *, last_used: int) -> int | None:
        now = self._step()
        for step in (now - 1, now, now + 1):
            if step > last_used and hmac.compare_digest(totp_code(seed, step), code):
                return step
        return None

    def _check_code(self, user_id: str, code: str) -> bool:
        factor = self.two_factor.get(user_id)
        if factor is None:
            return False
        seed = self._open(factor.sealed_seed, user_id)
        if seed is None:
            return False
        step = self._matching_step(seed, code, last_used=factor.last_used_step)
        if step is None:
            return False
        factor.last_used_step = step
        return True

    def _live(self, row: _Credential) -> bool:
        return not row.revoked and row.expires_at > self.now()

    def _row(self, ctx: TenantContext) -> _Credential:
        row = self._credentials.get(ctx.credential_hash.get_secret_value())
        if row is None or not self._live(row) or row.tenant_id != ctx.tenant_id:
            raise _err("auth.unauthenticated")
        return row

    def _kinds(self, ctx: TenantContext, kinds: set[str], operation: str = "") -> _Credential:
        """The kind check, then the live credential row behind ctx, in ctx's own tenant.

        Phase 5's two narrowings live here rather than in ``_admit``, because eleven operations
        call this directly and a gate in ``_admit`` is simply not on their path. An unnamed
        ``operation`` is refused by both, which is the safe direction: a caller that has not said
        which operation it is cannot be in either allowlist.
        """
        if ctx.credential not in kinds:
            raise _err("auth.credential_kind_not_accepted")
        row = self._row(ctx)
        self._phase_5_narrowings(row, operation)
        return row

    def _phase_5_narrowings(self, row: _Credential, operation: str) -> None:
        """A scoped key, and an MCP client's session, each reach less than the kind suggests."""
        if row.kind == "api_key" and operation not in self.SCOPED_KEY_OPERATIONS:
            key = self._api_keys.get(row.subject_id)
            if key is not None and key.scope is not None:
                raise _err("auth.forbidden")
        if row.kind == "session" and operation not in self.CLIENT_SESSION_OPERATIONS:
            family = self._families.get(row.family_id or "")
            if family is not None and family.client_id is not None:
                raise _err("auth.forbidden")

    #: Phase 5: M1's own operations a **scoped** key may still call. Everything else is refused,
    #: because an ``ApiKeyScope`` names declared actions and no M1 operation is one -- so a scope
    #: can never name them, and "allowed = role ∩ scope, never wider" makes that a refusal. The
    #: polarity matters: an operation added later is refused until somebody decides otherwise,
    #: rather than admitted because nobody thought about it.
    SCOPED_KEY_OPERATIONS = frozenset(
        {
            # Asked *about* the key by M12, not an action by it.
            "rate_limit_for",
            # Rotating its own value: about the credential, not an action on the product, and it
            # cannot widen anything because the new key carries the same scope and limit.
            "rotateCurrentApiKey",
        }
    )

    #: Phase 5: what an **MCP client's** session reaches. Its access token is a ``session``
    #: credential, so without this it reached every session operation M1 has: creating API keys,
    #: changing two-factor settings, accepting invitations, operator step-up. A delegated client
    #: grant is not a sign-in, so the default is refusal and this names the exceptions.
    #: Only names an operation actually passes to ``_admit`` or ``_kinds`` reaches either list. An
    #: operation that passes none is refused, which is the safe direction and is how
    #: ``describe_users`` and the other unnamed readers are already refused to both -- so do not
    #: add a name here to document an intent: it would read as coverage and do nothing.
    CLIENT_SESSION_OPERATIONS = frozenset(
        {
            # The signed-in person, which an MCP client needs and which grants nothing.
            "getCurrentUser",
        }
    )
    # ``listMyMemberships`` is deliberately **not** here. It lists every workspace the person
    # belongs to, with no ``ctx.tenant_id`` filter, and a client grant is for one workspace: it
    # would tell an MCP client which other workspaces its user is in. Both lists are pinned by
    # ``test_every_allowlisted_operation_accepts_the_kind_it_is_listed_for``, because twice now a
    # name has been added to one of them that the operation in question does not accept, which
    # reads as coverage and grants nothing.

    def _admit(self, ctx: TenantContext, operation: str, kinds: set[str]) -> _Credential:
        """Kind check, a live row, and the first-admin exception for every other operation."""
        row = self._kinds(ctx, kinds, operation)
        if (
            row.kind == "session"
            and operation not in ENROLMENT_OPERATIONS
            and self._enrolment_only(row.subject_id)
        ):
            raise _err("auth.two_factor_enrolment_required")
        return row

    def _admin_caller(self, ctx: TenantContext, operation: str, kinds: set[str]) -> Role:
        row = self._admit(ctx, operation, kinds)
        role = self._role_of(row, ctx.tenant_id)
        if role is None or ROLE_ORDER.index(role) < ROLE_ORDER.index("admin"):
            raise _err("auth.forbidden")
        if self.tenants.get(ctx.tenant_id, _Tenant(ctx.tenant_id)).state != "active" or row.restore:
            raise _err("auth.forbidden")
        return role

    def _enrolment_only(self, user_id: str) -> bool:
        return user_id in self.operators and user_id not in self.two_factor

    def _is_owner_session(self, row: _Credential) -> bool:
        return row.kind == "session" and self._role_of(row, row.tenant_id) == "owner"

    def _membership(self, user_id: str, tenant_id: str) -> _Membership | None:
        for m in self.memberships.values():
            if m.user_id == user_id and m.tenant_id == tenant_id and not m.removed:
                return m
        return None

    def _tenant_membership(self, ctx: TenantContext, membership_id: str) -> _Membership:
        m = self.memberships.get(membership_id)
        if m is None or m.removed or m.tenant_id != ctx.tenant_id:
            raise _err("auth.membership_not_found")
        return m

    def _owner_count(self, tenant_id: str) -> int:
        return sum(
            1
            for m in self.memberships.values()
            if m.tenant_id == tenant_id and m.role == "owner" and not m.removed
        )

    def _contact(self, m: _Membership) -> MemberContact:
        user = self.users[m.user_id]
        return MemberContact(
            user_id=user.id, name=user.name, email=user.email, language=user.language, role=m.role
        )

    def _user_by_email(self, email: str) -> _User | None:
        wanted = email.strip().lower()
        for user in self.users.values():
            if user.email.lower() == wanted:
                return user
        return None

    def _resource_tenant(self, ref: TargetRef) -> str | None:
        for t, k, i in self._resources:
            if k == ref.kind and i == ref.id:
                return t
        return None

    def _requires_factor(self, user_id: str, tenant_id: str) -> bool:
        tenant = self.tenants.get(tenant_id, _Tenant(tenant_id))
        membership = self._membership(user_id, tenant_id)
        return (
            user_id in self.operators
            or tenant.require_two_factor
            or (tenant.is_publisher and membership is not None and membership.role == "owner")
        )

    def _check_target_factor(self, family: _Family, tenant_id: str) -> None:
        """ADR 0009 point 8: switch and refresh check the target's two-factor requirement against
        the family's method. An operator not yet enrolled is the first-admin exception instead."""
        if family.second_factor_at is not None or family.second_factor_satisfied:
            return
        if not self._requires_factor(family.user_id, tenant_id):
            return
        if self._enrolment_only(family.user_id):
            return
        raise _err("auth.step_up_required")

    def _login(self, user_id: str, method: str) -> LoginResult:
        if user_id in self.two_factor:
            attempt = _Attempt(new_id("att"), user_id, method)
            self._attempts[attempt.id] = attempt
            return LoginResult(second_factor_required=True, attempt_id=attempt.id)
        return LoginResult(tokens=self._start_family(user_id, method, second_factor=False))

    def _start_family(self, user_id: str, method: str, *, second_factor: bool) -> Tokens:
        tenant_id = self._default_tenant(user_id)
        family = self._new_family(user_id, tenant_id, method, second_factor=second_factor)
        access, expires_at = self._mint_session(family, tenant_id)
        self._audit("tenant", tenant_id, "login", user_id, method=family.auth_method)
        return Tokens(access, expires_at, self._new_refresh(family))

    def _default_tenant(self, user_id: str) -> str:
        families = [f for f in self._families.values() if f.user_id == user_id]
        for family in sorted(families, key=lambda f: f.created_at, reverse=True):
            if self._membership(user_id, family.last_tenant_id) is not None:
                return family.last_tenant_id
        for m in self.memberships.values():
            if m.user_id == user_id and not m.removed:
                return m.tenant_id
        raise _err("auth.membership_not_found")

    def _new_family(
        self, user_id: str, tenant_id: str, method: str, *, second_factor: bool
    ) -> _Family:
        now = self.now()
        family = _Family(
            id=new_id("fam"),
            user_id=user_id,
            created_at=now,
            auth_time=now,
            auth_method=f"{method}+totp" if second_factor else method,
            second_factor_at=now if second_factor else None,
            last_tenant_id=tenant_id,
        )
        self._families[family.id] = family
        return family

    def _new_refresh(self, family: _Family) -> SecretStr:
        value = _new_bearer()
        hash_ = hash_token(value.get_secret_value())
        self._refresh[hash_] = _Refresh(hash_, family.id, self.now())
        return value

    def _mint_session(
        self, family: _Family, tenant_id: str, *, restore: bool = False
    ) -> tuple[SecretStr, datetime]:
        """``oaf.mint_session``: refuses a tenant the user is not a member of."""
        if self._membership(family.user_id, tenant_id) is None:
            raise _err("auth.membership_not_found")
        value = _new_bearer()
        row = _Credential(
            hash=hash_token(value.get_secret_value()),
            credential_id=new_id("cred"),
            tenant_id=tenant_id,
            kind="session",
            subject_id=family.user_id,
            expires_at=self.now() + ACCESS_TOKEN_LIFETIME,
            family_id=family.id,
            auth_time=family.auth_time,
            auth_method=family.auth_method,
            restore=restore,
        )
        self._credentials[row.hash] = row
        return value, row.expires_at

    def _current_family(self, refresh_token: SecretStr) -> _Family:
        """The family of a refresh token that is current: not superseded, not revoked, within the
        7-day idle and 30-day absolute limits."""
        now = self.now()
        token = self._refresh.get(hash_token(refresh_token.get_secret_value()))
        family = self._families.get(token.family_id) if token else None
        if (
            token is None
            or family is None
            or family.revoked
            or family.client_id is not None  # phase 5: an MCP client's chain, not a browser's
            or token.superseded_at is not None
            or now - token.issued_at > REFRESH_IDLE
            or now - family.created_at > REFRESH_ABSOLUTE
        ):
            raise _err("auth.refresh_invalid")
        return family

    def _session_and_family(
        self,
        access_token: SecretStr,
        refresh_token: SecretStr,
        *,
        same_family: bool = False,
        any_user: bool = False,
    ) -> tuple[_Credential, _Family]:
        """The presented session row and the cookie's current family. ``same_family``: refuse an
        access token minted by another family (switch and step-up, ruled 2026-10-31).
        ``any_user``: accept a pair whose two halves belong to different users (logout only:
        revoking is never an escalation, M01 amendment 5)."""
        row = self._credentials.get(hash_token(access_token.get_secret_value()))
        if row is None or row.kind != "session" or not self._live(row):
            raise _err("auth.unauthenticated")
        family = self._current_family(refresh_token)
        if (not any_user and family.user_id != row.subject_id) or (
            same_family and row.family_id != family.id
        ):
            raise _err("auth.refresh_invalid")
        return row, family

    def _revoke_family(self, family: _Family) -> None:
        """The family and every session credential it minted (ruled 2026-10-31: session rows
        record their refresh family, and revoking it revokes them in the same transaction)."""
        family.revoked = True
        for row in self._credentials.values():
            if row.kind == "session" and row.family_id == family.id:
                row.revoked = True

    def _revoke_all_sessions(self, user_id: str) -> None:
        for row in self._credentials.values():
            if row.kind == "session" and row.subject_id == user_id:
                row.revoked = True
        for family in self._families.values():
            if family.user_id == user_id:
                family.revoked = True

    def _new_handoff(self, user_id: str, verifier_hash: str) -> SecretStr:
        code = _new_bearer()
        hash_ = hash_token(code.get_secret_value())
        self._handoffs[hash_] = _Handoff(hash_, user_id, verifier_hash, self.now())
        return code

    def _new_email_token(
        self,
        user_id: str,
        purpose: Literal["verify_email", "reset_password"],
        invitation_id: str | None = None,
    ) -> SecretStr:
        token = _new_bearer()
        hash_ = hash_token(token.get_secret_value())
        self._email_tokens[hash_] = _EmailToken(
            hash_, user_id, purpose, invitation_id=invitation_id
        )
        return token

    def _link(self, purpose: str, token: SecretStr) -> str:
        return f"/auth/{purpose}#token={token.get_secret_value()}"

    async def _send(
        self, to: str, purpose: str, token: SecretStr, ctx: TenantContext | None = None
    ) -> bool:
        """One of M13's two senders when delivery is configured; ``False`` (nothing sent) otherwise.

        ``ctx`` chooses the sender, and the choice is not this fake's to make: a path holding a
        credential sends through ``send_email`` under it, and a path holding none — sign-up
        verification and self-service reset — through ``send_untenanted_email``. ADR 0020 point 4
        forwards the credential hash and the tenant as one pair, so a caller with no credential
        reaches a callee with no tenant, which is why the two are separate operations at all. The
        decision is the caller's credential rather than the purpose, because ``password_reset`` is
        sent on both paths.
        """
        link = self._link(purpose, token)
        if self._email is None:
            if not self.email_configured:
                return False
        else:
            if not await self._email.email_delivery_configured():
                return False
            user = self._user_by_email(to)
            language: Literal["en", "es"] = user.language if user is not None else "en"
            if ctx is None:
                untenanted = _UNTENANTED_TEMPLATE.get(purpose)
                if untenanted is None:
                    raise ValueError(f"purpose {purpose!r} is not sent without a credential")
                result = await self._email.send_untenanted_email(
                    untenanted, to, language, {"link": link}
                )
            else:
                tenanted = _TENANTED_TEMPLATE.get(purpose)
                if tenanted is None:
                    raise ValueError(f"purpose {purpose!r} is not sent under a credential")
                result = await self._email.send_email(ctx, tenanted, to, language, {"link": link})
            if result.status != "queued":
                return False
        self.outbox.append(SentEmail(to=to, purpose=purpose, link=link))
        return True

    def _invitation_by_token(self, token: SecretStr) -> _Invitation:
        hash_ = hash_token(token.get_secret_value())
        for invitation in self._invitations.values():
            if invitation.token_hash == hash_:
                if invitation.accepted_at is not None or invitation.revoked_at is not None:
                    raise _err("auth.invitation_invalid")
                if self.now() > invitation.expires_at:
                    raise _err("auth.invitation_expired")
                return invitation
        raise _err("auth.invitation_invalid")

    def _accept(self, invitation: _Invitation, user_id: str) -> str:
        if self.now() > invitation.expires_at:
            raise _err("auth.invitation_expired")
        if self._membership(user_id, invitation.tenant_id) is not None:
            raise _err("auth.already_member")
        invitation.accepted_at = self.now()
        membership_id = self.add_member(user_id, invitation.tenant_id, invitation.role)
        for team_id in invitation.team_ids:
            team = self.teams.get(team_id)
            if team is not None and team.tenant_id == invitation.tenant_id:  # not deleted since
                team.membership_ids.add(membership_id)
        self._audit("tenant", invitation.tenant_id, "identity.invitation.accepted", user_id)
        return membership_id

    def _new_api_key(
        self,
        tenant_id: str,
        *,
        name: str,
        role: Role,
        expires_at: datetime,
        created_by: str,
        self_rotating: bool = False,
        issued_to_publisher: bool = False,
        scope: ApiKeyScope | None = None,
        rate_limit: RateLimit | None = None,
    ) -> tuple[_ApiKey, SecretStr]:
        value = _new_bearer()
        key = _ApiKey(
            id=new_id("key"),
            tenant_id=tenant_id,
            name=name,
            role=role,
            created_at=self.now(),
            expires_at=expires_at,
            created_by=created_by,
            hash=hash_token(value.get_secret_value()),
            self_rotating=self_rotating,
            issued_to_publisher=issued_to_publisher,
            scope=scope,
            rate_limit=rate_limit,
        )
        self._api_keys[key.id] = key
        self._credentials[key.hash] = _Credential(
            hash=key.hash,
            credential_id=new_id("cred"),
            tenant_id=tenant_id,
            kind="api_key",
            subject_id=key.id,
            expires_at=expires_at,
        )
        return key, value

    def _revoke_key(self, key: _ApiKey) -> None:
        key.revoked_at = self.now()
        row = self._credentials.get(key.hash)
        if row is not None:
            row.revoked = True

    def _key_view(self, key: _ApiKey) -> ApiKeyView:
        return ApiKeyView(
            key.id,
            key.name,
            key.role,
            key.expires_at,
            key.revoked_at is not None,
            key.scope,
            key.rate_limit,
        )

    def _audit(
        self,
        scope: Literal["tenant", "installation"],
        tenant_id: str | None,
        action: str,
        actor_id: str | None,
        *,
        source: AuditSource | None = None,
        **details: Any,
    ) -> None:
        self.audit.append(AuditRecord(scope, tenant_id, action, source, actor_id, details))


@dataclass
class _PendingBinding:
    """One action as M9's ``oaf.pending_action_binding`` shows it to M1 (oaf-kernel#231)."""

    run_id: str | None
    answered: bool = False


class ApprovalLinkIssuer:
    """M13's service handle for approval links (``FakeIdentity.for_service("M13")``): the only way
    the fake mints one. ``ctx`` is the context ``notify_pending_action`` was called under; it names
    the tenant and is never handed the credential."""

    def __init__(self, identity: FakeIdentity) -> None:
        self._identity = identity

    async def issue_approval_link(
        self,
        ctx: TenantContext,
        pending_action_id: str,
        recipient_user_id: str,
        expires_at: datetime,
    ) -> SecretStr:
        return await self._identity._mint_approval_link(
            ctx, pending_action_id, recipient_user_id, expires_at
        )

    async def check_notifier(self, ctx: TenantContext, pending_action_id: str) -> None:
        """Whether ``ctx`` may notify that action at all, before any recipient is looked at: the
        run that owns it, and the action not yet answered (``auth.forbidden`` otherwise;
        oaf-kernel#231). M13 calls it first, so an empty recipient list is refused too."""
        self._identity._check_notifier(ctx, pending_action_id)
