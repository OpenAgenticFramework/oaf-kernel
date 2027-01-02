# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""M01 Identity & access: the contract's section 2 types and Protocols, verbatim.

Source: the glue repository's ``docs/architecture/contracts/M01-identity.md``. A change here is a
design change: fix the contract there first. Docstrings and comments keep the contract's
wording, so some lines run past the length limit.
"""

# ruff: noqa: E501

from collections.abc import Iterable, Iterator, Sequence
from contextlib import contextmanager
from contextvars import ContextVar
from datetime import datetime
from enum import Enum
from typing import Literal, Protocol

from pydantic import BaseModel, ConfigDict, Field, SecretStr, field_validator

from oaf_kernel.context import CredentialKind, TenantContext
from oaf_kernel.internal.contract import DEFAULT_MAX_BODY_BYTES, contract, operation

__all__ = [
    "APPROVAL_LINK_OPERATIONS",
    "APPROVAL_LINK_READ_OPERATIONS",
    "ActionSpec",
    "AuthHealth",
    "AuthorizeRequest",
    "Authorized",
    "BindBrokerToken",
    "BrokerToken",
    "BrokerTokenBound",
    "BrokerTokensRevoked",
    "CredentialLive",
    "CredentialLiveQuery",
    "IssueBrokerToken",
    "RecordRunScope",
    "ResolveBrokerToken",
    "RevokeBrokerTokens",
    "RevokeRunCredential",
    "RunCredentialRevoked",
    "RunScopeRecorded",
    "Authorizer",
    "BrokerBinding",
    "BrokerGrant",
    "BuyerApiKey",
    "COOKIE_GUARDED_OPERATIONS",
    "CredentialKind",
    "Credentials",
    "Directory",
    "FirstAdmin",
    "IdentityInternalV1",
    "MemberContact",
    "Members",
    "MembersWithRole",
    "OperationReads",
    "ReadBinding",
    "OperatorRecovery",
    "ROLE_ORDER",
    "RUN_WORKFLOWS_TARGETLESS_OPERATIONS",
    "RateLimit",
    "Role",
    "BoundTargets",
    "CURRENT_BOUND_TARGETS",
    "CURRENT_OPERATION",
    "CURRENT_REQUEST",
    "UNBOUND",
    "Unbound",
    "RunScope",
    "ServedRequest",
    "serving_bound_targets",
    "serving_confirmed_read",
    "serving_operation",
    "serving_request",
    "SetupHooks",
    "Target",
    "TargetRef",
]

Role = Literal["owner", "admin", "builder", "operator", "viewer"]
ROLE_ORDER: tuple[Role, ...] = ("viewer", "operator", "builder", "admin", "owner")  # OQ 7
# CredentialKind (the seven kinds) is the kernel's, re-exported above. Plus "broker" (ruling R1):
# issued here, accepted only by the broker, never a platform-API credential. "file_link" (fix round
# 2, ruling R27): minted only by oaf.mint_file_link_credential when M18 redeems a signed link; reaches
# one file and one method for one request, never the issuing credential's scope.

# Section 3: the nine cookie-guarded endpoints (marked †). Each requires an ``Origin`` equal to a
# recorded UI origin and ``X-OAF-Auth: 1``. M12 reads this list (M12 section 2a point 5).
COOKIE_GUARDED_OPERATIONS: frozenset[str] = frozenset(
    {
        "loginWithPassword",
        "completeSecondFactor",
        "completeLogin",
        "refreshSession",
        "switchTenant",
        "stepUp",
        "logout",
        "logoutEverywhere",
        "createRestoreSession",
    }
)


# Phase 4 (ruling R16): the two public operations an ``approval_link`` credential is accepted by —
# M9's approve and reject of the one pending action the link names. ``authorize`` admits a link only
# while serving one of them, and refuses every other operation and an unset one. Stated here once:
# M1 reads it in the check, M9 sends the operation it is serving (``AuthorizeRequest.operation_id``),
# and the fakes and suites import it rather than spelling the two names again.
APPROVAL_LINK_OPERATIONS: frozenset[str] = frozenset(
    {"approvePendingAction", "rejectPendingAction"}
)

# oaf-kernel#220: the one read an ``approval_link`` is also accepted by -- M9's ``getPendingAction``
# of the same one pending action -- so the approval page can show what the link asks. Under the same
# conditions as an answer: that action only, while the link is unspent (its action not yet answered
# through it; M9 refuses the read once the action is not open, which M1 cannot see), for the
# recipient with steps 2-4 re-read now against the answer action. Read-only: an admitted read never
# spends the link, and it reaches no other operation (never ``listPendingActions``). Kept apart
# from ``APPROVAL_LINK_OPERATIONS``: only those spend the link, and only those M9 sends for an answer.
APPROVAL_LINK_READ_OPERATIONS: frozenset[str] = frozenset({"getPendingAction"})


class TargetRef(BaseModel):
    kind: str  # "agent", "workflow", "connection", "run", "secret", …
    id: str  # the boundary id (<prefix>_<hex>)

    # Frozen so it is hashable: ``ApiKeyScope.targets`` is a ``frozenset[TargetRef]`` (phase 5),
    # which cannot be built otherwise. It is a value object -- nothing in the estate assigns to
    # ``kind`` or ``id`` after construction -- so this takes nothing away.
    model_config = ConfigDict(frozen=True)


class Target(BaseModel):
    ref: TargetRef
    parents: tuple[TargetRef, ...] = ()  # e.g. a run's agent or workflow, a child run's parent run
    started_by: str | None = None  # usr_… or key_… that started a run
    installation_id: str | None = None  # set when the item belongs to an installation (6.2)


class ApiKeyScope(BaseModel):
    """Phase 5: a narrowing applied to an API key's role inside ``authorize``
    (M01 section 2 step 2, amended 2027-01-01, oaf-kernel#17).

    ``allowed = role ∩ scope``, never wider: a ``viewer`` key with ``run.start`` in its scope
    still cannot start a run. Checked after the role and before sharing.
    """

    actions: frozenset[str]
    targets: frozenset[TargetRef] | None = None
    """``None`` means every target the role and the sharing rules already allow.

    A set matches when the target's own ``ref`` is in it **or any of its ``parents`` is**, so a
    scope naming workflow X admits a run *of* workflow X. It constrains the actions that take a
    target, and only those: an action called with no ``Target`` is governed by ``actions`` alone.
    """

    model_config = ConfigDict(frozen=True)


class OAuthClientTokens(BaseModel):
    """Phase 5: what ``issue_oauth_client_session`` and ``refresh_oauth_client_session`` return
    (amended 2027-01-01, oaf-kernel#17; the operation previously returned a bare ``SecretStr``)."""

    access_token: SecretStr  # an ordinary `session`, 15 minutes
    refresh_token: SecretStr  # 7 days idle, 30 days absolute, rotated on every refresh
    expires_in: int
    token_type: Literal["Bearer"] = "Bearer"


class ActionSpec(BaseModel):
    """Declared by the module that owns the action, in its contract in oaf-kernel; M1 evaluates.
    Each module's contract lists its actions in section 3 (ruled 2026-11-01)."""

    name: str  # "<area>.<verb>", e.g. "connection.use", "agent.edit"
    min_role: Role
    shareable: bool = False  # evaluated against creator and shares below admin
    reads_only: bool = False  # allowed in a suspended tenant (6.2)
    run_scope: Literal[
        "none", "bound_connection", "pinned_child", "own_run", "own_thread", "own_agent_knowledge"
    ] = "none"  # last two: ruling R13
    job_ok: bool = False  # admitted for a `job` credential (ADR 0006 A2)
    targeted: bool | None = None
    """Phase 5: whether this action is called with a ``Target``. ``None`` means **undeclared**.

    Three states on purpose, because two of them fail open. A plain ``bool`` defaulting to
    ``False`` says "workspace-level" about every action nobody has looked at yet, and a scope's
    ``targets`` would then not constrain them -- the unsafe direction, chosen by omission. ``None``
    is refused under a scope naming ``targets``, so a module that has not declared it is told
    rather than quietly widened.

    ``ApiKeyScope.targets`` constrains the actions that take a target, and **the action** says
    which those are -- not the presence of a ``target`` argument on one call. Inferring it from the
    call lets a caller defeat the restriction by omitting the target, so a scope with ``targets``
    refuses a targeted action presented without one.

    A scope with no ``targets`` is unaffected either way, which is every scope a module that has
    not reached phase 5 can be given.
    """


#: ``OperationReads.bound_to``: which targets a named secondary read may reach (M01 section 2).
ReadBinding = Literal["target_pins", "confirmed_target", "run_workflows", "catalogue"]


class OperationReads(BaseModel):
    """Ruling R12, option A (amended 2026-11-19, glue#357): the **secondary reads** one operation
    checks on things that are not the call's target -- the agent and sub-workflow versions a publish
    pins, the draft a confirmation renders. Declared by the module that owns the operation, beside its
    ActionSpec, and listed in its contract in section 3 (*Secondary reads for an on-behalf-of run*);
    M1 evaluates (step 1). It admits nothing for any credential but an **on-behalf-of run**, so a
    plain run, a session, an API key, a job and a delegation are decided exactly as before.
    Each declaration is **bound to targets** (`bound_to`, amended 2026-11-19 round 1): a named read is
    admitted on the targets its binding resolves for the request being served and on no other, even one
    the on-behalf-of user can see. The owning module resolves the binding from its own data at the time
    of the read; M1 refuses a read whose target is not in that set (`auth.forbidden`)."""

    operation_id: str  # the public operationId, or the internal operation's name
    reads: frozenset[str]  # read actions only, "<area>.read": {"workflow.read", "agent.read"}
    bound_to: ReadBinding
    # target_pins       the versions the served operation's own target pins at the revision being
    #                   served: its child and reviewer agents, sub-workflows and error workflow. A
    #                   version the target does not pin is another target.
    # confirmed_target  the one target the pending action's `confirms` names, and only when its kind is
    #                   `assistant_change`; any other kind admits no read at all.
    # run_workflows     a workflow this run created (a `createWorkflow` change its conversation recorded,
    #                   M15 `changes`) or the conversation's own `target` (mode `change_workflow`). For
    #                   an expression read (glue#367) the target is the source's workflow: the workflow
    #                   of the run named, or the one a pinned sample belongs to. The one targetless
    #                   exception: a source-free `checkExpression` (only a supplied `scope_shape`, or no
    #                   source) has no target, reads no tenant row and is admitted, as under `catalogue`
    #                   (``RUN_WORKFLOWS_TARGETLESS_OPERATIONS``). For `getWorkflow`, `previewExpression`,
    #                   a `checkExpression` that names a source, or any other read under this binding, a
    #                   missing target, or one the owning module cannot resolve (an unknown run or
    #                   sample), is refused (`auth.forbidden`), never admitted. `target_pins` and
    #                   `confirmed_target` resolve target sets, and a read with no target is outside them.
    # catalogue         the installed node-kind catalogue (M08 `node_kinds`), an installation table with
    #                   no tenant row, and the recipe catalogue (M08 `listRecipes`, shipped with the
    #                   kernel, OpenAgenticFramework#743); it reaches no workflow, agent or other
    #                   tenant data.

    @field_validator("reads")
    @classmethod
    def _reads_only(cls, reads: frozenset[str]) -> frozenset[str]:
        # Step 1: "only a read (``<area>.read``) may be named at all".
        for action in reads:
            area, _, verb = action.partition(".")
            if not area or verb != "read":
                raise ValueError(f"{action!r} is not a read action (<area>.read)")
        return reads


#: ``OperationReads.bound_to = "run_workflows"`` (amended 2026-11-19, glue#367): the served
#: operations whose read with **no target** is admitted. A source-free ``checkExpression`` checks an
#: expression against a ``scope_shape`` the request supplies and reads no tenant row, as ``catalogue``
#: admits ``listNodeKinds``. M1 keys the exception on the operation being served
#: (``CURRENT_OPERATION``) and on nothing else; every other read under the binding needs a target in
#: the resolved set. The owning module never re-asks a source it could not resolve as a targetless
#: check (M08), so an unknown run or sample is refused there, never admitted here.
RUN_WORKFLOWS_TARGETLESS_OPERATIONS: frozenset[str] = frozenset({"checkExpression"})


# Phase 3, additive (R12, R32): the public operationId the request is serving. M12's gateway sets
# it for each request (``serving_operation``); M1's ``authorize`` reads it for the two credentials
# that are confined to operations -- the assistant's run (``allowed_operations``) and a context
# from ``on_behalf_of_undo_context`` -- and refuses them when it is unset. Two operations that
# check one action (``updateAgent`` and ``deleteAgent`` both check ``agent.edit``) are told apart
# here and nowhere else.
# Phase 4 (R16) adds a third: an ``approval_link``, admitted only by ``APPROVAL_LINK_OPERATIONS``
# and, read-only, ``APPROVAL_LINK_READ_OPERATIONS`` (oaf-kernel#220).
# Set in the process that serves the public request, so a caller in another service sends it on the
# internal call instead (``AuthorizeRequest.operation_id``) and the handler sets it from there.
CURRENT_OPERATION: ContextVar[str | None] = ContextVar("oaf_current_operation", default=None)


@contextmanager
def serving_operation(operation_id: str) -> Iterator[None]:
    """The gateway's per-request setting of ``CURRENT_OPERATION``."""
    token = CURRENT_OPERATION.set(operation_id)
    try:
        yield
    finally:
        CURRENT_OPERATION.reset(token)


class Unbound(Enum):
    """The type of ``UNBOUND``: a parameter that was not given, distinct from ``None``."""

    UNBOUND = "unbound"


#: ``on_behalf_of_undo_context``'s ``if_match`` when the caller does not bind a revision. Distinct
#: from ``None``, which binds the context to a request that sends **no** ``If-Match``.
UNBOUND = Unbound.UNBOUND


class ServedRequest(BaseModel):
    """Phase 3, additive (oaf-kernel#172, R32): what the request being served sends, as an undo
    context binds it. ``body_digest`` is ``oaf_kernel.undo.body_digest`` of the request's JSON
    body (of ``{}`` when it sends none); ``if_match`` is its ``If-Match`` revision, ``None`` when it
    sends none. The same two values the M15 undo binds a reversing call by."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    body_digest: str = Field(pattern=r"^[0-9a-f]{64}$")
    if_match: int | None = Field(default=None, ge=1, strict=True)


# Set per request beside ``CURRENT_OPERATION`` (``serving_request``). M1's ``authorize`` reads it
# only for a context from ``on_behalf_of_undo_context`` that was bound to a body or a revision, and
# refuses that context when it is unset: an unbound request never matches a bound context.
CURRENT_REQUEST: ContextVar[ServedRequest | None] = ContextVar("oaf_current_request", default=None)


@contextmanager
def serving_request(*, body_digest: str, if_match: int | None) -> Iterator[None]:
    """The per-request setting of ``CURRENT_REQUEST``, next to ``serving_operation``: the gateway
    for a public request, M15's undo for its in-process reversing call."""
    token = CURRENT_REQUEST.set(ServedRequest(body_digest=body_digest, if_match=if_match))
    try:
        yield
    finally:
        CURRENT_REQUEST.reset(token)


class BoundTargets(BaseModel):
    """What the owning module resolved an ``OperationReads.bound_to`` to, for the request being
    served (M01 step 1, amended 2026-11-19 round 1): the binding and the boundary ids of the targets
    it reaches -- the versions the target pins, the one target an ``assistant_change`` confirms
    (none for any other kind), or the workflows the run created or was asked to edit. ``catalogue``
    needs none: it reaches no tenant row, so M1 admits it only on a check with no target.

    The contract says the owning module resolves the binding and M1 refuses a target outside it; it
    does not say how the set reaches M1. It travels here, beside ``CURRENT_OPERATION``: an owner
    sets it around the reads it checks (``serving_bound_targets``), and a named read with no set, or
    with a set resolved for another binding, is refused."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    bound_to: ReadBinding
    target_ids: frozenset[str]


CURRENT_BOUND_TARGETS: ContextVar[BoundTargets | None] = ContextVar(
    "oaf_current_bound_targets", default=None
)


@contextmanager
def serving_bound_targets(bound_to: ReadBinding, target_ids: Iterable[str]) -> Iterator[None]:
    """The owning module's setting of ``CURRENT_BOUND_TARGETS`` around the secondary reads it
    checks for the operation being served."""
    token = CURRENT_BOUND_TARGETS.set(
        BoundTargets(bound_to=bound_to, target_ids=frozenset(target_ids))
    )
    try:
        yield
    finally:
        CURRENT_BOUND_TARGETS.reset(token)


@contextmanager
def serving_confirmed_read(
    operation_id: str | None, confirmed_target: TargetRef | None
) -> Iterator[None]:
    """What a module **receiving** a confirmation read establishes for it (oaf-kernel#228): the
    served operation and the one target the pending action confirms, as the caller sent them.

    Neither ``CURRENT_OPERATION`` nor ``CURRENT_BOUND_TARGETS`` is a value that crosses a process
    boundary, and the module that renders the draft of an ``assistant_change`` is not the one that
    creates the pending action: M09 runs in ``oaf-orchestrator`` and calls ``M06.approval_view`` or
    ``M08.approval_view`` over the internal listener (M09 section 3). So the caller sends both on
    the request (``operation_id`` and the confirmed target) and the handler enters this before the
    read, so that M1 decides the read with the binding the owning module resolved
    (``confirmed_target``) rather than with nothing at all.

    Both are optional, and for the same reason ``AuthorizeRequest.operation_id`` is (oaf-kernel#212,
    ADR 0021 point 8): a caller on an earlier kernel sends neither. Sending them can only ever
    **narrow** what is admitted -- a caller that sends none leaves M1 with no operation and no
    binding, which refuses an on-behalf-of run's named read, and a caller that names a target the
    confirmation does not confirm is refused on that target.

    **The request decides both, including when it sends neither.** Each is *set* rather than left
    alone, so a handler that serves this read in a context where something else had already set
    one -- M15's in-process tool call, a reused task context -- decides the read with the call's own
    values and never with an ambient operation or an ambient binding it cannot see.
    """
    operation = CURRENT_OPERATION.set(operation_id)
    bound = CURRENT_BOUND_TARGETS.set(
        None
        if confirmed_target is None
        else BoundTargets(bound_to="confirmed_target", target_ids=frozenset({confirmed_target.id}))
    )
    try:
        yield
    finally:
        CURRENT_BOUND_TARGETS.reset(bound)
        CURRENT_OPERATION.reset(operation)


class RunScope(BaseModel):
    version_ref: str  # the published agent or workflow version; for a quick-agent child run
    # (M08's agent.quick node, which has no definition of its own) its parent workflow version,
    # which `pinned_child` admits to M08.get_frozen (P4S-39)
    started_by: str  # actor id
    bound_connection_ids: frozenset[str]
    providers: frozenset[str]  # ruling R22: prv_… ids of the pinned models and the fallback list;
    # M03.credential_for_broker_provider refuses any other provider
    child_refs: frozenset[str]  # pinned child agents and sub-workflows (6.1)
    agent_id: str | None = None  # ruling R13: its own agent's knowledge search
    thread_id: str | None = None  # ruling R13: its own thread's memory
    knowledge_set_id: str | None = None
    on_behalf_of_user_id: str | None = None  # ruling R12: the assistant's run only
    allowed_operations: frozenset[str] | None = None  # R12: the public operationIds its tools wrap


class BrokerBinding(BaseModel):
    box_address: str | None = None  # one machine: the box's source address on its per-run network
    runner_id: str | None = (
        None  # remote runner: the mutual-TLS channel's runner id (ADR 0017 p. 6)
    )


class BrokerGrant(BaseModel):
    tenant_id: str
    run_id: str
    version_ref: str  # the run's published agent or workflow version (trusted; for usage grouping)
    bound_connection_ids: frozenset[str]
    providers: frozenset[str]  # ruling R22: the run's bound providers (routing only; M3 re-checks)
    run_credential_hash: SecretStr  # ruling R2: forwarded by the broker in OAF-On-Behalf-Of
    # The token's own expiry (ruled 2026-11-16, oaf-runner#4, oaf-runner#53): the broker caches a
    # grant until min(insert + 60 s, expires_at) and does not cache a grant without one.
    expires_at: datetime | None = None


class RateLimit(BaseModel):
    requests_per_minute: int
    """1..1200; outside that range ``createApiKey`` raises ``request.validation``
    (phase 5, amended 2027-01-01, oaf-kernel#17)."""

    # Frozen so a stored limit cannot be raised through the object the caller still holds, which
    # would move it past the bound ``createApiKey`` just checked.
    model_config = ConfigDict(frozen=True)


class MemberContact(BaseModel):
    user_id: str
    name: str
    email: str
    language: Literal["en", "es"]
    role: Role


class AuthHealth(BaseModel):
    refresh_grace_hits_24h: int  # ADR 0009 point 2
    plain_http: bool  # ADR 0009 point 11: standing "not on HTTPS" warning
    cross_site_cookie: bool  # ADR 0009 point 3: recommend one site


class FirstAdmin(BaseModel):
    user_id: str
    membership_id: str
    handoff_code: SecretStr  # ADR 0009 point 4: single use, 60 s, bound to the browser's verifier
    # hash; the UI completes with completeLogin, so setup sets no cookie


class OperatorRecovery(BaseModel):
    user_id: str
    handoff_code: SecretStr  # as FirstAdmin: the recovered operator signs in through completeLogin


class Authorizer(Protocol):
    async def authorize(
        self, ctx: TenantContext, action: str, target: Target | None = None
    ) -> None:
        """The one permission check every module uses; raises ApiError('auth.forbidden', status=403)."""

    async def filter_authorized(
        self, ctx: TenantContext, action: str, targets: Sequence[Target]
    ) -> list[Target]:
        """Batch form for list pages: the subset of targets the caller may act on."""

    async def register_resource(self, ctx: TenantContext, ref: TargetRef) -> None:
        """Record a new shareable thing with ctx.actor as its creator (kept to its creator by default)."""

    async def forget_resource(self, ctx: TenantContext, ref: TargetRef) -> None:
        """Drop a deleted thing and its shares."""


class BuyerApiKey(BaseModel):
    api_key_id: str  # key_…
    value: SecretStr  # shown once
    role: Literal["admin"]
    expires_at: datetime


class Credentials(Protocol):
    async def record_run_scope(
        self, ctx: TenantContext, run_id: str, scope: RunScope, *, trigger_id: str | None = None
    ) -> None:
        """M9, before enqueueing a run: what its run token will allow. ``trigger_id``: a triggered
        start's trigger, which must equal the firing credential's bound trigger (oaf-api#420)."""

    async def run_scope(self, ctx: TenantContext, run_id: str) -> RunScope:
        """Fix round 2, ruling R37: the recorded scope of ctx's **own** run (`run_id` must be the run
        credential's subject, else auth.forbidden), incl. `providers` and `bound_connection_ids`. M3
        calls it in `credential_for_broker_provider` (in-process in oaf-api, ADR 0020 rules for
        internal calls), so M3 never reads m01_identity.run_scopes."""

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
        """Fix round 2, rulings R19, R32: M15's undo only (in-process). ctx is the session of the user
        on whose behalf the assistant run `run_id` acts. Returns a context that `authorize` evaluates
        exactly as that run's on-behalf-of scope (step 1, the user's permissions as the ceiling, audit
        source `assistant`), narrowed further to the one `operation_id` on the one `target` M15
        derived; it is good for that one call and keeps ctx's credential hash for the transaction, so
        RLS is unchanged and nothing is widened. Refuses (auth.forbidden) when ctx's user is not the
        run's on-behalf-of user.

        Additive (oaf-kernel#172): `body_digest` (`oaf_kernel.undo.body_digest` of the reversing
        call's body) and `if_match` (its expected revision) narrow it further to that exact call:
        `authorize` then admits it only while serving a request whose `CURRENT_REQUEST` carries the
        same digest and the same `If-Match`, and refuses it when `CURRENT_REQUEST` is unset. Once
        either is given the context is bound, and `if_match` is part of the binding: `None` (or
        leaving it `UNBOUND` beside a `body_digest`) admits only a request that sends no
        `If-Match`, never any revision. A refusal does not use the context up. M15 passes both, as its own undo binds them; the
        unbound form stays for callers written before them and goes at the next major."""

    async def revoke_run_credential(self, ctx: TenantContext) -> None:
        """M9 at run end, called with the run's own credential: revokes it (ADR 0014, runner)."""

    async def issue_broker_token(self, ctx: TenantContext, run_id: str) -> SecretStr:
        """A broker-only token for the run; unusable until bound (ADR 0019 rule 2). `run_id` must be
        ctx's own run (the run credential's subject), else auth.forbidden."""

    async def bind_broker_token(
        self, ctx: TenantContext, run_id: str, binding: BrokerBinding
    ) -> None:
        """Record the box address or runner id once the box exists; binding is set once; `run_id` must
        be ctx's own run, else auth.forbidden."""

    async def bind_run_credential(self, ctx: TenantContext, run_id: str, runner_id: str) -> None:
        """M10 at remote assignment (fix I10): binds the run's own `run` credential to the assigned
        runner id, once; from then on the resolver admits it only on a request forwarded from that
        runner's channel. `run_id` must be ctx's own run, else auth.forbidden."""

    async def resolve_broker_token(self, token_hash: str, source: BrokerBinding) -> BrokerGrant:
        """The broker's lookup: live, bound, source-matching token → its run; refuses otherwise, and
        refuses a token whose tenant is suspended or deleted (tenant.suspended, tenant.deleted; 6.2)."""

    async def revoke_broker_tokens(self, ctx: TenantContext, run_id: str) -> None:
        """At run end; `run_id` must be ctx's own run; emits identity.broker_token.revoked so broker
        caches drop it."""

    async def mint_delegation_credential(
        self,
        ctx: TenantContext,
        token_hash: str,
        installation_id: str | None,
        support_grant_id: str | None,
        expires_at: datetime,
    ) -> None:
        """M2 only: writes the delegation row through oaf.mint_delegation (installation form) or
        oaf.mint_delegation_for_grant (support-grant form); buyer from the database; expiry capped at
        the grant's."""

    async def mint_install_delegation(
        self, ctx: TenantContext, token_hash: str, buyer_id: str, expires_at: datetime
    ) -> str:
        """M2 only (for M14's first install into a buyer): oaf.mint_install_delegation checks the
        parent link in oaf.tenant_links, allocates a new installation id, records the publisher's
        access to it and scopes the delegation to it alone; returns the installation id (fix round
        1)."""

    async def revoke_delegations(
        self,
        ctx: TenantContext,
        *,
        installation_id: str | None = None,
        support_grant_id: str | None = None,
    ) -> None:
        """M2 only, exactly one argument: revokes at once every delegation credential for that
        installation or grant (oaf.revoke_delegations); ctx is the buyer or the publisher of it."""

    async def revoke_tenant_credentials(self, ctx: TenantContext) -> None:
        """M2's self-deletion transaction only: removes **all** the tenant's `oaf.jobs` rows and
        **all** its `oaf.credentials` rows, whatever their state (ADR 0006 A6, Task 8A ruling).
        Called last."""

    async def is_credential_live(self, ctx: TenantContext) -> bool:
        """M12's 5-second re-check of an open stream (ADR 0009 point 6): not revoked, not expired."""

    async def mint_buyer_api_key(self, ctx: TenantContext, lifecycle_id: str) -> BuyerApiKey:
        """M2's createBuyerTenant only, once per buyer (fix round 2, ruling R34): an **admin-role,
        expiring**, `self_rotating` API key of the buyer (expiry = the buyer first-key lifetime),
        minted through oaf.mint_buyer_api_key, which takes the buyer from the `create` lifecycle row
        written by m02_tenancy.create_buyer_tenant **in this transaction** and refuses any other row
        (rulings R16, R21). No later publisher operation mints a buyer key; the key rotates itself
        (rotateCurrentApiKey)."""

    async def issue_approval_link(
        self,
        ctx: TenantContext,
        pending_action_id: str,
        recipient_user_id: str,
        expires_at: datetime,
    ) -> SecretStr:
        """M13 for chat and email approvals: a single-use `approval_link` credential bound to the
        recipient and one pending action, accepted only by M9's approve **and** reject endpoints
        (ruling R16 and the approval-link ruling), and read-only by M9's `getPendingAction` of that
        same action (oaf-kernel#220); `expires_at` is capped at the approval-link lifetime.

        Callable only by M13's service credential, inside `notify_pending_action`; the credential
        goes straight into the delivery and is never returned to an outside caller. `run`,
        `session` and `api_key` callers are refused (`auth.forbidden`): a caller that got the
        credential back could mint an admin's link and answer as that admin. Coordinator ruling
        on oaf-kernel#199, review round 1; the contract text listing those kinds is amended."""

    async def issue_oauth_client_session(
        self, ctx: TenantContext, client_id: str
    ) -> OAuthClientTokens:
        """Phase 5: M12 at the end of MCP OAuth sign-in; a `session` for ctx's user in the
        workspace ctx is in, bound to the OAuth client (design 8.1: "M12, with M1 issuing the
        sessions").

        Returns the refresh token beside the access token (amended 2027-01-01, oaf-kernel#17): a
        15-minute session with no refresh would make an MCP client re-run the whole OAuth flow four
        times an hour."""

    async def refresh_oauth_client_session(
        self, client_id: str, refresh_token: SecretStr
    ) -> OAuthClientTokens:
        """Phase 5: a new access token from a refresh token, rotating the refresh token.

        **No `TenantContext`:** the token is the authority, and a client presenting one has no
        session to build a context from. Served by `oaf-auth` on its internal listener.

        The caller must already have been authenticated as this `client_id` by the gateway. Order
        matters, because one of these codes revokes a chain: the `client_id` binding is checked
        first (`auth.refresh_invalid`, nothing revoked), then reuse wins over expiry
        (`auth.refresh_reused`, which revokes the whole chain) while the chain is within its 30-day
        absolute bound. A token whose chain was already revoked, and which was never itself rotated
        away, is `auth.refresh_invalid`. A refresh by a user who has since lost the workspace is
        `auth.refresh_invalid` and revokes nothing.

        A spent token is remembered for the chain's 30-day bound, not its own 7-day idle window:
        purging it earlier turns a late reuse into `auth.refresh_invalid`, which revokes nothing."""

    async def revoke_oauth_client_session(self, client_id: str, token: SecretStr) -> None:
        """Phase 5: RFC 7009 revocation of an access or refresh token.

        No context, for the reason above. The caller must already have been authenticated as this
        `client_id`; a token issued to a different client is treated as unknown, or a client could
        cut off a rival's chain. Revokes the chain the presented token belongs to, not the one
        value; where a user authorized the same client more than once, each authorization is its
        own chain and only the presented one is revoked. An expired access token still revokes its
        chain. Unknown, already-revoked and other clients' tokens all return normally: RFC 7009
        requires 200, and a 404 would say which tokens exist, and whose."""


class Directory(Protocol):
    async def permitted_actions(self, ctx: TenantContext) -> frozenset[str]:
        """Phase 5: the actions this credential may attempt at all — role ∩ scope, with the kind
        rules **and a suspended tenant** applied, and **targets and shares ignored**
        (amended 2027-01-01, oaf-kernel#17).

        Suspension is applied and targets are not, and the line between them is whose data the
        answer needs. A suspended tenant restricts by **action** (``reads_only`` actions, owners
        only), and M1 holds that state itself, so applying it costs nothing and keeps this set
        honest about operations. Targets and shares would mean re-reading every other module's rows
        on every listing, and M1 holds none of that data.

        For MCP's ``list_tools``, so that M12 keeps no list of who may see what: it asks this and
        shows the tools whose operation is in the answer. M12 asks it on ``call_tool`` too, before
        dispatch, which is what makes an unlisted tool and an unknown one give one code; used that
        way it only ever refuses.

        **It is not an authorization decision and must not be used as one.** An action in this set
        may still be refused by ``authorize`` on the target or the sharing rules. The listing
        therefore promises the operation is reachable, not that any target for it exists or is
        reachable today.
        """

    async def describe_users(
        self, ctx: TenantContext, user_ids: Sequence[str]
    ) -> list[MemberContact]:
        """Names for display (audit, runs); only users who are or were members of ctx's tenant."""

    async def list_members_with_role(
        self, ctx: TenantContext, roles: Sequence[Role]
    ) -> list[MemberContact]:
        """Who to notify (alerts, support-grant requests)."""

    async def rate_limit_for(self, ctx: TenantContext) -> RateLimit | None:
        """The presented API key's own limit (phase 5); None means M12's default."""

    async def require_operator(
        self, ctx: TenantContext, *, recent_second_factor: bool = True
    ) -> None:
        """Operator-only actions: the session's user is the operator, and (when asked) the family's
        second-factor time is within the operator step-up window (default 15 min)."""

    async def auth_health(self) -> AuthHealth:
        """For M13 platform health: refresh-grace hits, 'not on HTTPS', cross-site cookie layout."""


class SetupHooks(Protocol):
    async def create_first_admin(
        self, email: str, password: SecretStr, name: str, language: str, verifier_hash: str
    ) -> FirstAdmin:
        """M17 only, once: user (no verification), operator, owner of the first tenant; no 2FA yet;
        returns a login handoff code bound to the verifier hash (ADR 0009 point 4)."""

    async def reset_operator_access(
        self, email: str, password: SecretStr, verifier_hash: str
    ) -> OperatorRecovery:
        """M17's recoverOperatorAccess, after it consumed a setup token: the operator's new password,
        every session and refresh family revoked, the two-factor enrolment removed (re-enrolment
        forced), and a login handoff code bound to the verifier hash."""

    async def register_service_identity(self, service: str, token_hash: str) -> None:
        """M17 at first boot and on rotation (two valid hashes during the overlap; ADR 0020 p. 3)."""


# ---------------------------------------------------------------- the internal listener (ADR 0020)
#
# Section 2's Protocols above are the in-process interface. The operations below are the same
# operations as the internal listener serves them, ``/internal/m01/v1/…`` (ADR 0020 point 2): no
# ``ctx`` argument, because the callee derives the tenant from the forwarded credential (ADR 0020
# point 4, so no internal operation takes a tenant id as an input — rules 1, design 8.2); and one
# request model and one response model, which is what ``declared_operations`` resolves.
#
# **A gap in the contract text, flagged on oaf-kernel#62 rather than resolved here.** The operation
# table (M01-identity.md) gives this operation's callers as ``oaf-api`` and ``oaf-orchestrator``;
# the 2026-10-29 amendment to the same row added the ``job`` credential kind for the phase 1 plan.
# So the amendment added the credential kind a job holds and never added the process that holds one:
# from phase 1 M13's event consumers run in ``oaf-worker``, and the contracts README states that
# there this member lookup "become[s] [an] internal call[] under the job credential". ``worker`` is
# declared as a caller on that clause, and the glue repository's row needs the same amendment.


class MembersWithRole(BaseModel):
    roles: list[Role]


class Members(BaseModel):
    members: list[MemberContact]


# The thin slice's wire forms (OpenAgenticFramework#246). The slice's components merged with
# explicit stubs because nothing here gave them a wire form: oaf-orchestrator's run start
# (``authorize``, ``record_run_scope``) and run end (``revoke_broker_tokens``,
# ``revoke_run_credential``), oaf-runner's box start and stop (``issue_broker_token``,
# ``bind_broker_token``, ``revoke_broker_tokens``) and its broker (``resolve_broker_token``,
# ``is_credential_live``). Each operation is the section 2 method of the same name with ``ctx``
# dropped and the remaining arguments in one request model; callers, kinds, idempotency and errors
# are the section 2 operation table's row, ``oaf-api`` left out because it calls in process. Where
# a row and the slice disagree, the operation says so.


class AuthorizeRequest(BaseModel):
    action: str
    target: Target | None = None
    # The public operationId the caller is serving, the value ``CURRENT_OPERATION`` holds in
    # process (additive, oaf-kernel#212; a caller on an earlier kernel sends none, ADR 0021
    # point 8). A ``ContextVar`` does not cross a process boundary, so the operation the gateway
    # set in ``oaf-api`` is gone by the time another service calls this operation: the caller
    # sends it here, and M1 serves the check inside ``serving_operation(request.operation_id)``.
    #
    # It decides the two credentials that are confined to operations (R12, R16): without it M1
    # sees no operation and refuses both. That is what oaf-api#495 reports — M9's approve and
    # reject run in ``oaf-orchestrator`` and reach this operation, so every approval link was
    # refused there, however well formed. M9 sends the operation its answer decision serves
    # (``oaf_kernel.contracts.m09_orchestrator.ANSWER_OPERATIONS``).
    #
    # **A gap in the contract text.** The operation's row gives one request model of ``action``
    # and ``target``; the field is declared here and the glue repository's row needs the same
    # amendment. It is never a tenant, a subject or a permission: the forwarded credential still
    # decides everything, and naming an operation can only ever **narrow** what is admitted — a
    # caller that sends the wrong one is refused, and one that sends none is refused for a link.
    operation_id: str | None = None


class Authorized(BaseModel):
    """The in-process method returns ``None``; a refusal is ``auth.forbidden``."""


class RecordRunScope(BaseModel):
    run_id: str
    scope: RunScope
    # A triggered start's trigger (``trg_…``; M01 row, amended 2026-11-17, oaf-api#420): required
    # under a firing's bound ``job`` and equal to its binding's trigger, refused under any other
    # credential. Checked, not stored: M9 passes the trigger of the start it serves.
    trigger_id: str | None = None


class RunScopeRecorded(BaseModel):
    pass


class RevokeRunCredential(BaseModel):
    """No fields: the credential revoked is the forwarded one, the run's own."""


class RunCredentialRevoked(BaseModel):
    pass


class IssueBrokerToken(BaseModel):
    run_id: str


class BrokerToken(BaseModel):
    token: SecretStr  # the broker token's value: shown to the caller once, never logged


class BindBrokerToken(BaseModel):
    run_id: str
    binding: BrokerBinding


class BrokerTokenBound(BaseModel):
    pass


class RevokeBrokerTokens(BaseModel):
    run_id: str


class BrokerTokensRevoked(BaseModel):
    pass


class ResolveBrokerToken(BaseModel):
    # ``str`` in section 2's signature; a ``SecretStr`` here, because a token hash is what the
    # database matches a bearer on and so is kept out of ``repr`` and logs like a credential hash.
    token_hash: SecretStr
    source: BrokerBinding


class CredentialLiveQuery(BaseModel):
    """No fields: the credential asked about is the forwarded one."""


class CredentialLive(BaseModel):
    live: bool


@contract(module="m01", major=1)
class IdentityInternalV1(Protocol):
    """M1's internal listener, ``/internal/m01/v1/…`` (ADR 0020).

    ``callers`` holds the **bare** service identity of ADR 0020 point 3 (ruled 2026-10-31) — the
    compose service name, which is what ``oaf.service_identities.service`` stores. Contract prose
    saying ``oaf-orchestrator`` means service ``orchestrator``.
    """

    @operation(
        callers=frozenset({"orchestrator", "worker"}),
        kinds=frozenset({"session", "api_key", "run", "delegation", "job"}),
        mutating=False,
        errors=(),
        max_body_bytes=DEFAULT_MAX_BODY_BYTES,
        returns_secret=False,
    )
    async def list_members_with_role(self, request: MembersWithRole) -> Members:
        """Who to notify (alerts, support-grant requests), in the derived tenant only.

        The ``job`` kind is the 2026-10-29 amendment for the phase 1 plan: under a job credential
        this returns its own tenant's members only, which is how the event worker finds who to
        mail."""
        ...

    @operation(
        # The table's row also names ``oaf-api`` (in process). ``triggers`` and ``runner`` are on
        # the same row; the slice's caller is ``orchestrator``, at ``startRun``, under the
        # credential that started the run -- a session, an API key or a delegation, since a run
        # credential is refused before the check -- so the row's seven kinds are kept rather than
        # narrowed to the slice's two.
        callers=frozenset({"orchestrator", "triggers", "runner"}),
        kinds=frozenset(
            {"session", "api_key", "run", "delegation", "job", "approval_link", "file_link"}
        ),
        mutating=False,
        errors=("auth.forbidden",),
        max_body_bytes=DEFAULT_MAX_BODY_BYTES,
        returns_secret=False,
    )
    async def authorize(self, request: AuthorizeRequest) -> Authorized:
        """The one permission check, for the forwarded credential in the derived tenant; refuses
        with ``auth.forbidden`` (403).

        ``request.operation_id`` is the public operation the caller is serving: the handler runs
        the check inside ``serving_operation`` so that the credentials confined to operations (the
        assistant's run, an approval link) are judged by the same rule as in process."""
        ...

    @operation(
        callers=frozenset({"orchestrator"}),
        # **A gap in the contract text.** The table's row gives ``session``, ``api_key`` and
        # ``run`` (a child run's start). ``startRun`` admits a ``delegation`` credential, passes
        # it to ``authorize`` (which admits all seven kinds) and records the run's scope under the
        # same credential, so without ``delegation`` here a delegated start passes the check and
        # then fails to queue. Declared here; the glue repository's row needs the same amendment.
        # ``job`` is a triggered start (M01 row, amended 2026-11-17, oaf-api#420): M9 records the
        # scope under the firing's credential. The adapter checks the kind only; M1 admits a
        # ``job`` bound to a webhook firing, in its own tenant, and refuses every other ``job``.
        kinds=frozenset({"session", "api_key", "run", "delegation", "job"}),
        mutating=True,
        errors=("auth.run_scope_exists", "auth.forbidden"),
        max_body_bytes=DEFAULT_MAX_BODY_BYTES,
        returns_secret=False,
    )
    async def record_run_scope(self, request: RecordRunScope) -> RunScopeRecorded:
        """M9, before the run is claimable: what its run credential will allow."""
        ...

    @operation(
        callers=frozenset({"orchestrator"}),
        kinds=frozenset({"run"}),
        mutating=True,
        errors=(),
        max_body_bytes=DEFAULT_MAX_BODY_BYTES,
        returns_secret=False,
        # Idempotent by effect, and the revocation removes the credential that the idempotency
        # row's tenant wall reads, so the row could never be written after the handler runs.
        deduplicated=False,
    )
    async def revoke_run_credential(self, request: RevokeRunCredential) -> RunCredentialRevoked:
        """M9 at run end, last, with the run's own credential, which it revokes."""
        ...

    @operation(
        callers=frozenset({"orchestrator", "runner"}),
        kinds=frozenset({"run"}),
        mutating=True,
        errors=("auth.forbidden",),
        max_body_bytes=DEFAULT_MAX_BODY_BYTES,
        # The response is the token itself (ADR 0020 amendment 7): never deduplicated, so a retry
        # mints again, and neither request nor response is logged.
        returns_secret=True,
    )
    async def issue_broker_token(self, request: IssueBrokerToken) -> BrokerToken:
        """A broker-only token for ``run_id``, which must be the forwarded run credential's own
        run; unusable until bound."""
        ...

    @operation(
        callers=frozenset({"orchestrator", "runner"}),
        kinds=frozenset({"run"}),
        mutating=True,
        errors=("auth.forbidden", "auth.broker_token_already_bound"),
        max_body_bytes=DEFAULT_MAX_BODY_BYTES,
        returns_secret=False,
    )
    async def bind_broker_token(self, request: BindBrokerToken) -> BrokerTokenBound:
        """Record the box address (or runner id) once the box exists; set once."""
        ...

    @operation(
        callers=frozenset({"orchestrator", "runner"}),
        kinds=frozenset({"run"}),
        mutating=True,
        errors=("auth.forbidden",),
        max_body_bytes=DEFAULT_MAX_BODY_BYTES,
        returns_secret=False,
    )
    async def revoke_broker_tokens(self, request: RevokeBrokerTokens) -> BrokerTokensRevoked:
        """At run end: M10's ``stop_box`` and M9's run end, before the run credential is revoked."""
        ...

    @operation(
        callers=frozenset({"runner"}),
        kinds=None,  # the broker holds no tenant before this lookup
        mutating=False,
        errors=(
            "auth.broker_token_invalid",
            "auth.broker_token_unbound",
            "tenant.suspended",
            "tenant.deleted",
        ),
        max_body_bytes=DEFAULT_MAX_BODY_BYTES,
        # ``BrokerGrant.run_credential_hash`` is what the broker forwards in ``OAF-On-Behalf-Of``
        # (ruling R2); without the flag the adapter would send it a mask. Also: never logged.
        returns_secret=True,
    )
    async def resolve_broker_token(self, request: ResolveBrokerToken) -> BrokerGrant:
        """The broker's lookup: a live, bound, source-matching token's run."""
        ...

    @operation(
        # **A gap in the contract text, as on ``list_members_with_role`` above.** The table's row
        # names ``oaf-api`` (M12) and ``oaf-orchestrator``; the thin slice's S2 serves the M01
        # operations to ``oaf-orchestrator`` and ``oaf-runner``, and oaf-runner's broker asks
        # whether the run credential a grant names is still live before it injects a key. So
        # ``runner`` is declared here, and the glue repository's row needs the same amendment.
        callers=frozenset({"orchestrator", "runner"}),
        kinds=frozenset({"session", "api_key", "run", "delegation"}),
        mutating=False,
        errors=(),
        max_body_bytes=DEFAULT_MAX_BODY_BYTES,
        returns_secret=False,
    )
    async def is_credential_live(self, request: CredentialLiveQuery) -> CredentialLive:
        """The forwarded credential is not revoked and not expired."""
        ...
