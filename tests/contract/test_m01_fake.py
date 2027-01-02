# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""Runs ``M01IdentitySuite`` against ``FakeIdentity`` through a driver over the fake."""

import base64
import hashlib
from collections.abc import Mapping, Sequence
from datetime import datetime, timedelta
from typing import Any, Literal
from urllib.parse import parse_qs, urlparse

import pytest
from pydantic import SecretStr

from oaf_kernel.context import Actor, CredentialKind, TenantContext
from oaf_kernel.contracts.m01_identity import (
    ActionSpec,
    ApiKeyScope,
    BrokerBinding,
    BuyerApiKey,
    FirstAdmin,
    MemberContact,
    OperationReads,
    OperatorRecovery,
    Role,
    RunScope,
    Target,
    TargetRef,
    serving_operation,
)
from oaf_kernel.errors import ApiError
from oaf_kernel.fakes.m01_identity import FakeIdentity, Tokens, link_token, totp_code
from oaf_kernel.ids import new_id
from oaf_kernel.testing.m01_identity import (
    ACTIONS,
    PASSWORD,
    ApiKeyInfo,
    AuditItem,
    BoundJobSource,
    FiringCredentials,
    HttpReply,
    Invitation,
    LoginOutcome,
    M01IdentitySuite,
    Membership,
    MintedLink,
    Refreshed,
    ResetLink,
    RunClaim,
    Session,
    Workspace,
    error_code,
)

LEASE = timedelta(seconds=30)  # the plan's lease (M09 section 2), renewed every 10 s


def _sha256(value: str) -> str:
    return hashlib.sha256(value.encode()).hexdigest()


class FakeM01Harness:
    kind: Literal["fake"] = "fake"

    def __init__(self) -> None:
        self.fake = FakeIdentity()
        self.credentials = self.fake
        self._fencing: dict[str, int] = {}
        self._tenants: dict[str, str] = {}
        self._rows = 0
        self._planted: dict[str, list[str]] = {}
        self._enrolled_seeds: dict[str, bytes] = {}  # read from the otpauth URI, as an app would

    # --- ContractHarness ------------------------------------------------------------------

    async def context(
        self, tenant: str, kind: CredentialKind, role: Role | None = None
    ) -> TenantContext:
        tenant_id = self.tenant(tenant)
        if kind == "session":
            email = f"{new_id('usr')}@example.com"
            await self.member(email, tenant, role or "viewer")
            return await self.member_context(email, tenant)
        if kind == "api_key":
            owner = f"{new_id('usr')}@example.com"
            await self.member(owner, tenant, "owner")
            ctx = await self.member_context(owner, tenant)
            _, value = await self.fake.create_api_key(
                ctx, "k", role or "viewer", self.now() + timedelta(days=1)
            )
            return self.fake.resolve_bearer(value)
        prefix = {"run": "run", "job": "job", "delegation": "usr"}.get(kind, "sub")
        _, ctx = self.fake.issue(kind, tenant_id, new_id(prefix), timedelta(minutes=15))
        assert ctx is not None
        return ctx

    async def advance(self, delta: timedelta) -> None:
        self.fake.advance(delta)

    # --- seeding ------------------------------------------------------------------------------

    def tenant(self, label: str) -> str:
        if label not in self._tenants:
            self._tenants[label] = new_id("ten")
            self.fake.set_tenant(self._tenants[label])
        return self._tenants[label]

    def now(self) -> datetime:
        return self.fake.now()

    def _user_id(self, email: str) -> str:
        user = self.fake._user_by_email(email)
        assert user is not None, email
        return user.id

    async def user(
        self,
        email: str,
        *,
        password: str = PASSWORD,
        verified: bool = True,
        operator: bool = False,
        two_factor: bool = False,
    ) -> str:
        return self.fake.add_user(
            email,
            email.partition("@")[0],
            operator=operator,
            two_factor=two_factor,
            password=password,
            verified=verified,
        )

    async def member(self, email: str, tenant: str, role: Role) -> str:
        if self.fake._user_by_email(email) is None:
            await self.user(email)
        return self.fake.add_member(self._user_id(email), self.tenant(tenant), role)

    async def team(self, tenant: str, name: str, emails: Sequence[str]) -> str:
        tenant_id = self.tenant(tenant)
        members = [self.fake._membership(self._user_id(e), tenant_id) for e in emails]
        return self.fake.add_team(tenant_id, name, [m.id for m in members if m is not None])

    async def set_tenant(
        self,
        label: str,
        *,
        state: Literal["active", "suspended", "deleted"] | None = None,
        is_publisher: bool | None = None,
        parent: str | None = None,
        purge_after: datetime | None = None,
        require_two_factor: bool | None = None,
    ) -> None:
        self.fake.set_tenant(
            self.tenant(label),
            state=state,
            is_publisher=is_publisher,
            parent_id=self.tenant(parent) if parent else None,
            purge_after=purge_after,
            require_two_factor=require_two_factor,
        )

    async def set_email_configured(self, configured: bool) -> None:
        self.fake.email_configured = configured

    async def set_sign_up_policy(
        self, mode: Literal["invite_only", "open"], domains: Sequence[str] = ()
    ) -> None:
        self.fake.set_installation_settings(sign_up_mode=mode, email_domains=domains)

    async def set_buyer_first_key_lifetime(self, lifetime: timedelta) -> None:
        self.fake.set_installation_settings(buyer_first_key_lifetime=lifetime)

    async def declare_actions(self, specs: Sequence[ActionSpec]) -> None:
        self.fake.declare_actions(specs)

    def declared_actions(self) -> list[ActionSpec]:
        return self.fake.declared_actions()

    async def declare_operations(self, operations: Mapping[str, str]) -> None:
        self.fake.declare_operations(operations)

    async def declare_operation_reads(self, reads: Sequence[OperationReads]) -> None:
        self.fake.declare_operation_reads(reads)

    # --- sessions -----------------------------------------------------------------------------

    def _session(self, tokens: Tokens) -> Session:
        assert tokens.refresh_token is not None
        return Session(tokens.access_token, tokens.refresh_token)

    async def login(self, email: str, tenant: str | None = None) -> Session:
        outcome = await self.login_with_password(email, PASSWORD)
        session = outcome.session
        if session is None:
            assert outcome.attempt_id is not None
            session = await self.complete_second_factor(outcome.attempt_id, self.totp(email))
        if tenant is not None and (await self.resolve(session)).tenant_id != self.tenant(tenant):
            session = await self.switch(session, tenant)
        return session

    async def login_with_password(self, email: str, password: str) -> LoginOutcome:
        result = await self.fake.login_with_password(email, SecretStr(password))
        if result.tokens is not None:
            return LoginOutcome(self._session(result.tokens), None)
        return LoginOutcome(None, result.attempt_id)

    async def complete_second_factor(self, attempt_id: str, code: str) -> Session:
        return self._session(await self.fake.complete_second_factor(attempt_id, code))

    def totp(self, email: str) -> str:
        seed = self._enrolled_seeds.get(email)
        if seed is None:  # a seeded factor: the fake's own helper
            return self.fake.totp_now(self._user_id(email))
        return totp_code(seed, int(self.now().timestamp()) // 30)

    async def switch(self, session: Session, tenant: str) -> Session:
        user_id = (await self.resolve(session)).actor.id
        tenant_id = self.tenant(tenant)
        own = self.fake._membership(user_id, tenant_id)
        anyone = [m for m in self.fake.memberships.values() if m.tenant_id == tenant_id]
        membership_id = own.id if own else (anyone[0].id if anyone else new_id("mbr"))
        tokens = await self.fake.switch_tenant(
            session.access_token, session.refresh_token, membership_id
        )
        return Session(tokens.access_token, session.refresh_token)

    async def refresh(
        self, session: Session, *, access_token: SecretStr | None = None
    ) -> Refreshed:
        tokens = await self.fake.refresh_session(session.refresh_token, access_token)
        if tokens.refresh_token is None:
            return Refreshed(Session(tokens.access_token, session.refresh_token), rotated=False)
        return Refreshed(Session(tokens.access_token, tokens.refresh_token), rotated=True)

    async def step_up(self, session: Session, code: str) -> None:
        await self.fake.step_up(session.access_token, session.refresh_token, code)

    async def logout(self, session: Session) -> None:
        await self.fake.logout(session.access_token, session.refresh_token)

    async def logout_everywhere(self, session: Session) -> None:
        await self.fake.logout_everywhere(session.access_token, session.refresh_token)

    async def resolve(self, session: Session) -> TenantContext:
        return self.fake.resolve_bearer(session.access_token)

    async def resolve_bearer(self, value: SecretStr, *, mcp: bool = False) -> TenantContext:
        return self.fake.resolve_bearer(value, mcp=mcp)

    async def auth_time(self, session: Session) -> datetime:
        at = self.fake.credential_auth_time(await self.resolve(session))
        assert at is not None
        return at

    async def plant_row(self, tenant: str) -> str:
        self._rows += 1
        row_id = f"agt_{self._rows:032x}"
        owner = f"{new_id('usr')}@example.com"
        await self.member(owner, tenant, "owner")
        ctx = await self.member_context(owner, tenant)
        await self.fake.register_resource(ctx, TargetRef(kind="agent", id=row_id))
        self._planted.setdefault(tenant, []).append(row_id)
        return row_id

    async def read_as(self, session: Session, tenant: str) -> list[str]:
        # What the session reads (its tenant from the credential), narrowed to the rows this
        # driver planted under ``tenant``'s label.
        visible = self.fake.visible_resources(await self.resolve(session))
        return [r.id for r in visible if r.id in self._planted.get(tenant, [])]

    async def handoff(self, email: str, verifier: str) -> SecretStr:
        return self.fake.issue_handoff_code(email, _sha256(verifier))

    async def complete_login(self, code: SecretStr, verifier: str) -> Session:
        result = await self.fake.complete_login(code, verifier)
        assert result.tokens is not None
        return self._session(result.tokens)

    async def restore_session(self, session: Session, tenant: str) -> Session:
        # The cookie names the user (the access token may have expired): read its family.
        token = self.fake._refresh.get(_sha256(session.refresh_token.get_secret_value()))
        user_id = self.fake._families[token.family_id].user_id if token else new_id("usr")
        membership = self.fake._membership(user_id, self.tenant(tenant))
        membership_id = membership.id if membership else new_id("mbr")
        tokens = await self.fake.create_restore_session(session.refresh_token, membership_id)
        return Session(tokens.access_token, session.refresh_token)

    async def stored_totp(self, email: str) -> bytes:
        return self.fake.stored_two_factor(self._user_id(email))

    async def totp_seed(self, email: str) -> bytes:
        user_id = self._user_id(email)
        seed = self.fake._open(self.fake.two_factor[user_id].sealed_seed, user_id)
        assert seed is not None
        return seed

    async def move_totp(self, from_email: str, to_email: str) -> None:
        self.fake.move_two_factor(self._user_id(from_email), self._user_id(to_email))

    # --- accounts -----------------------------------------------------------------------------

    async def sign_up(self, email: str, *, invitation_token: SecretStr | None = None) -> str:
        return await self.fake.sign_up(
            email, SecretStr(PASSWORD), email.partition("@")[0], "en", invitation_token
        )

    def emailed_token(
        self, email: str, purpose: Literal["verify_email", "reset_password"]
    ) -> SecretStr | None:
        sent = [m for m in self.fake.outbox if m.to == email and m.purpose == purpose]
        return link_token(sent[-1].link) if sent else None

    async def confirm_email(self, token: SecretStr) -> Workspace | None:
        workspace = await self.fake.confirm_email_verification(token)
        return Workspace(workspace.membership_id, workspace.state) if workspace else None

    async def workspace_state(self, membership_id: str) -> str:
        return self.fake.workspace_state(membership_id)

    async def create_signup_key(self, membership_id: str) -> None:
        self.fake.set_tenant(self.fake.memberships[membership_id].tenant_id, key_ready=True)

    async def memberships(self, session: Session) -> list[Membership]:
        views = await self.fake.list_my_memberships(await self.resolve(session))
        return [Membership(v.membership_id, v.tenant_id, v.role, v.state) for v in views]

    async def current_user(self, session: Session) -> Mapping[str, Any]:
        return await self.fake.get_current_user(await self.resolve(session))

    async def invite(
        self, email: str, role: Role, *, tenant: str = "A", by: TenantContext | None = None
    ) -> Invitation:
        if by is None:
            inviter = f"inviter-{tenant.lower()}@example.com"
            if self.fake._user_by_email(inviter) is None:
                await self.member(inviter, tenant, "owner")
            by = await self.member_context(inviter, tenant)
        view = await self.fake.create_invitation(by, email, role)
        if view.link is not None:
            token = link_token(view.link)
        else:
            sent = [m for m in self.fake.outbox if m.to == email and m.purpose == "invitation"]
            token = link_token(sent[-1].link)
        return Invitation(view.invitation_id, token, view.link)

    async def accept(self, invitation: Invitation) -> str:
        row = self.fake._invitations[invitation.invitation_id]
        if self.fake._user_by_email(row.email) is None:
            await self.member(row.email, f"home-{row.email}", "owner")
        session = await self.login(row.email)
        return await self.fake.accept_invitation(await self.resolve(session), invitation.token)

    async def request_password_reset(self, email: str) -> None:
        await self.fake.request_password_reset(email)

    async def confirm_password_reset(self, token: SecretStr, password: str) -> None:
        await self.fake.confirm_password_reset(token, SecretStr(password))

    async def reset_link(self, ctx: TenantContext, membership_id: str) -> ResetLink:
        link = await self.fake.create_password_reset_link(ctx, membership_id)
        return ResetLink(link.link, link.sent)

    async def start_two_factor(self, session: Session) -> str:
        ctx = await self.resolve(session)
        uri, enrollment_id = await self.fake.start_two_factor_enrollment(ctx)
        query = parse_qs(urlparse(uri).query)
        secret = query["secret"][0]
        email = self.fake.users[ctx.actor.id].email
        self._enrolled_seeds[email] = base64.b32decode(secret + "=" * (-len(secret) % 8))
        return enrollment_id

    async def confirm_two_factor(self, session: Session, enrollment_id: str, code: str) -> None:
        await self.fake.confirm_two_factor_enrollment(
            await self.resolve(session), enrollment_id, code
        )

    async def remove_two_factor(self, session: Session, code: str) -> None:
        await self.fake.remove_two_factor(await self.resolve(session), code)

    async def update_role(self, ctx: TenantContext, membership_id: str, role: Role) -> None:
        await self.fake.update_member_role(ctx, membership_id, role)

    async def remove_member(self, ctx: TenantContext, membership_id: str) -> None:
        await self.fake.remove_member(ctx, membership_id)

    # --- permission checks --------------------------------------------------------------------

    async def allowed(self, role: Role, action: str) -> bool:
        label = new_id("lbl")
        email = f"{new_id('usr')}@example.com"
        await self.member(email, label, role)
        return await self.can(await self.member_context(email, label), action)

    async def authorize(
        self, ctx: TenantContext, action: str, target: Target | None = None
    ) -> None:
        await self.fake.authorize(ctx, action, target)

    async def can(
        self,
        ctx: TenantContext,
        action: str,
        target: Target | None = None,
        *,
        operation: str | None = None,
    ) -> bool:
        try:
            if operation is None:
                await self.fake.authorize(ctx, action, target)
            else:
                with serving_operation(operation):
                    await self.fake.authorize(ctx, action, target)
        except ApiError as exc:
            assert exc.code == "auth.forbidden", exc.code
            return False
        return True

    async def register(self, ctx: TenantContext, ref: TargetRef) -> None:
        await self.fake.register_resource(ctx, ref)

    async def share(self, ref: TargetRef, grantee: str, actions: Sequence[str]) -> None:
        self.fake.share(ref, grantee, actions)

    async def member_context(self, email: str, tenant: str) -> TenantContext:
        _, ctx = self.fake.issue(
            "session", self.tenant(tenant), self._user_id(email), timedelta(minutes=15)
        )
        assert ctx is not None
        return ctx

    # --- API keys and the operator ------------------------------------------------------------

    @staticmethod
    def _info(view: Any) -> ApiKeyInfo:
        return ApiKeyInfo(view.api_key_id, view.role, view.expires_at, view.revoked)

    async def create_api_key(
        self,
        ctx: TenantContext,
        role: Role,
        expires_at: datetime | None,
        scope: ApiKeyScope | None = None,
    ) -> tuple[ApiKeyInfo, SecretStr]:
        view, value = await self.fake.create_api_key(ctx, "planted key", role, expires_at, scope)
        return self._info(view), value

    async def allows(self, value: SecretStr, action: str, target: Target | None = None) -> bool:
        ctx = self.fake.resolve_bearer(value)
        try:
            await self.fake.authorize(ctx, action, target)
        except ApiError:
            # ApiError only. A bare ``except Exception`` reported a crash inside the thing under
            # test as an ordinary refusal, so a regression showed up as ``assert False`` with no
            # traceback instead of naming itself. (It did not hide this particular failure: the
            # crash refuses every call, so the suite's equality assertion broke anyway.)
            return False
        return True

    async def list_api_keys(self, ctx: TenantContext) -> list[ApiKeyInfo]:
        return [self._info(v) for v in await self.fake.list_api_keys(ctx)]

    async def revoke_api_key(self, ctx: TenantContext, api_key_id: str) -> None:
        await self.fake.revoke_api_key(ctx, api_key_id)

    async def update_api_key(self, ctx: TenantContext, api_key_id: str, role: Role) -> None:
        await self.fake.update_api_key(ctx, api_key_id, role)

    async def rotate_api_key(self, ctx: TenantContext) -> tuple[ApiKeyInfo, SecretStr]:
        view, value = await self.fake.rotate_current_api_key(ctx)
        return self._info(view), value

    async def first_admin(self, email: str, verifier: str) -> FirstAdmin:
        return await self.fake.create_first_admin(
            email, SecretStr(PASSWORD), "Operator", "en", _sha256(verifier)
        )

    async def reset_operator(self, email: str, password: str, verifier: str) -> OperatorRecovery:
        return await self.fake.reset_operator_access(email, SecretStr(password), _sha256(verifier))

    async def require_operator(self, session: Session) -> None:
        await self.fake.require_operator(await self.resolve(session))

    # --- credentials --------------------------------------------------------------------------

    async def bearer(
        self, kind: CredentialKind | Literal["broker"], tenant: str, *, subject: str | None = None
    ) -> SecretStr:
        value, _ = self.fake.issue(
            kind, self.tenant(tenant), subject or new_id("sub"), timedelta(minutes=15)
        )
        return value

    async def record_run_scope(
        self, ctx: TenantContext, run_id: str, scope: RunScope, *, trigger_id: str | None = None
    ) -> None:
        await self.fake.record_run_scope(ctx, run_id, scope, trigger_id=trigger_id)

    async def is_live(self, ctx: TenantContext) -> bool:
        return await self.fake.is_credential_live(ctx)

    async def describe_users(
        self, ctx: TenantContext, user_ids: Sequence[str]
    ) -> list[MemberContact]:
        return await self.fake.describe_users(ctx, user_ids)

    async def members_with_role(
        self, ctx: TenantContext, roles: Sequence[Role]
    ) -> list[MemberContact]:
        return await self.fake.list_members_with_role(ctx, roles)

    async def lifecycle(
        self, ctx: TenantContext, target: str, op: Literal["create", "delete", "restore"] = "create"
    ) -> str:
        return self.fake.record_lifecycle(ctx, self.tenant(target), op, "publisher")

    async def new_transaction(self) -> None:
        self.fake.end_transaction()

    async def mint_buyer_key(self, ctx: TenantContext, lifecycle_id: str) -> BuyerApiKey:
        return await self.fake.mint_buyer_api_key(ctx, lifecycle_id)

    async def audit(self) -> list[AuditItem]:
        return [
            AuditItem(r.scope, r.tenant_id, r.action, r.source, repr(r)) for r in self.fake.audit
        ]

    async def counter(self, name: Literal["failed_logins", "refresh_grace_hits"]) -> int:
        return self.fake.counters[name]

    async def installation(self, buyer: str, publisher: str) -> str:
        return self.fake.add_installation(self.tenant(buyer), self.tenant(publisher))

    async def support_grant(self, buyer: str, publisher: str, expires_at: datetime) -> str:
        return self.fake.add_support_grant(self.tenant(buyer), self.tenant(publisher), expires_at)

    async def delegation_actions(self, installation_or_grant: str, actions: Sequence[str]) -> None:
        self.fake.set_delegation_actions(installation_or_grant, actions)

    async def mint_delegation(
        self,
        ctx: TenantContext,
        *,
        installation_id: str | None = None,
        support_grant_id: str | None = None,
        expires_at: datetime,
    ) -> SecretStr:
        value = SecretStr(new_id("dlg"))
        await self.fake.mint_delegation_credential(
            ctx,
            _sha256(value.get_secret_value()),
            installation_id,
            support_grant_id,
            expires_at,
        )
        return value

    async def mint_install_delegation(
        self, ctx: TenantContext, buyer: str, expires_at: datetime
    ) -> tuple[SecretStr, str]:
        value = SecretStr(new_id("dlg"))
        installation_id = await self.fake.mint_install_delegation(
            ctx, _sha256(value.get_secret_value()), self.tenant(buyer), expires_at
        )
        return value, installation_id

    async def revoke_delegations(
        self,
        ctx: TenantContext,
        *,
        installation_id: str | None = None,
        support_grant_id: str | None = None,
    ) -> None:
        await self.fake.revoke_delegations(
            ctx, installation_id=installation_id, support_grant_id=support_grant_id
        )

    # --- real only: never reached against the fake --------------------------------------------

    # --- credentials for runs (phase 2) -----------------------------------------------------

    async def claim_run(self, tenant: str, run_id: str) -> RunClaim:
        expires = self.fake.now() + LEASE
        _, ctx = self.fake.mint_run_credential(self.tenant(tenant), run_id, expires)
        self._fencing[run_id] = self._fencing.get(run_id, 0) + 1
        return RunClaim(ctx, run_id, self._fencing[run_id], expires)

    async def renew_run_lease(self, claim: RunClaim) -> datetime:
        if self._fencing.get(claim.run_id) != claim.fencing:
            raise ApiError("run_operation.stale_fencing", status=409)
        expires = self.fake.now() + LEASE
        self.fake.set_credential_expiry(claim.ctx, expires)
        return expires

    async def credential_expires_at(self, ctx: TenantContext) -> datetime:
        return self.fake.credential_expires_at(ctx)

    async def store_token(self, ctx: TenantContext, secret_id: str, *, fails: bool = False) -> None:
        await self.fake.authorize(
            ctx, "secret.replace", Target(ref=TargetRef(kind="secret", id=secret_id))
        )
        if fails:  # the write fails after the decision: nothing of the transaction commits
            raise ApiError("platform.unavailable", status=503)
        self.fake.complete_token_store(ctx)

    async def end_oauth_callback(self, ctx: TenantContext) -> None:
        self.fake.end_oauth_callback(ctx)

    async def credential_revoked(self, credential_hash: str) -> bool:
        return self.fake.credential_revoked(credential_hash)

    async def bound_job(
        self,
        tenant: str,
        kind: Literal["oauth_flow", "webhook_firing"],
        scope: Mapping[str, str],
    ) -> TenantContext:
        return self.fake.mint_bound_job(self.tenant(tenant), kind, new_id("src"), dict(scope))

    async def file_link_credential(
        self, issuer: TenantContext, file_id: str, method: Literal["GET", "PUT"]
    ) -> TenantContext:
        expires = self.fake.now() + timedelta(minutes=15)
        return self.fake.mint_file_link(
            issuer, issuer.tenant_id, new_id("lnk"), file_id, method, expires
        )

    async def issue_approval_link(
        self,
        issuer: TenantContext,
        pending_action_id: str,
        recipient_user_id: str,
        expires_at: datetime,
    ) -> SecretStr:
        return await self.fake.for_service("M13").issue_approval_link(
            issuer, pending_action_id, recipient_user_id, expires_at
        )

    async def mint_file_link(
        self,
        issuer: TenantContext,
        *,
        tenant: str,
        link_id: str,
        file_id: str,
        method: Literal["GET", "PUT"],
        link_expires_at: datetime,
    ) -> MintedLink:
        raise NotImplementedError("the fake has no database")

    async def bound_job_source(
        self, tenant: str, kind: Literal["oauth_flow", "webhook_firing"]
    ) -> BoundJobSource:
        raise NotImplementedError("the fake has no database")

    async def reopened_firing(self, tenant: str, *, run_committed: bool) -> BoundJobSource:
        raise NotImplementedError("the fake has no database")

    async def firing_credentials(self, tenant: str) -> FiringCredentials:
        raise NotImplementedError("the fake has no database")

    async def firing_outcome_owner(self) -> str:
        raise NotImplementedError("the fake has no database")

    async def revocation_waits_for_scoped_transaction(
        self, firing_id: str, ctx: TenantContext
    ) -> tuple[bool, bool]:
        raise NotImplementedError("the fake has no database")

    async def guard_failures_after(self, change: str) -> list[str]:
        raise NotImplementedError("the fake has no database")

    async def http(
        self,
        operation_id: str,
        *,
        session: Session | None = None,
        headers: Mapping[str, str] | None = None,
        body: Mapping[str, Any] | None = None,
    ) -> HttpReply:
        raise NotImplementedError("the fake has no HTTP layer")

    async def db(self, role: str, statement: str, params: Mapping[str, Any] | None = None) -> Any:
        raise NotImplementedError("the fake has no database")

    async def db_transaction(
        self,
        role: str,
        statements: Sequence[tuple[str, Mapping[str, Any]]],
        *,
        setup: Sequence[tuple[str, Mapping[str, Any]]] = (),
        ctx: TenantContext | None = None,
    ) -> list[Any]:
        raise NotImplementedError("the fake has no database")

    async def set_api_origin(self, origin: str) -> None:
        raise NotImplementedError("the fake has no HTTP layer")

    def logs(self) -> str:
        raise NotImplementedError("the fake has no process")

    async def statement_count(self) -> int:
        raise NotImplementedError("the fake has no database")


@pytest.fixture
def harness() -> FakeM01Harness:
    return FakeM01Harness()


class TestM01Fake(M01IdentitySuite):
    pass


# Contract M01 section 5, copied as a committed expectation: (code, status, en, es).
# ruff: noqa: E501
SECTION_5: tuple[tuple[str, int, str, str], ...] = (
    (
        "auth.invalid_credentials",
        401,
        "The email or password is wrong.",
        "El correo o la contraseña no son correctos.",
    ),
    (
        "auth.email_not_verified",
        403,
        "Confirm your email address first. We sent you a link.",
        "Primero confirma tu dirección de correo. Te enviamos un enlace.",
    ),
    (
        "auth.signup_closed",
        403,
        "Sign-up on this server is by invitation only.",
        "En este servidor solo te puedes registrar con una invitación.",
    ),
    (
        "auth.signup_domain_not_allowed",
        403,
        "Sign-up is not open to this email domain.",
        "El registro no está abierto para este dominio de correo.",
    ),
    (
        "auth.email_taken",
        409,
        "An account with this email already exists.",
        "Ya existe una cuenta con este correo.",
    ),
    ("auth.weak_password", 400, "Choose a longer password.", "Elige una contraseña más larga."),
    (
        "auth.second_factor_invalid",
        401,
        "That code is not valid. Try the current code from your app.",
        "Ese código no es válido. Prueba con el código actual de tu aplicación.",
    ),
    (
        "auth.step_up_required",
        401,
        "This workspace needs your two-factor code.",
        "Este espacio de trabajo necesita tu código de verificación en dos pasos.",
    ),
    (
        "auth.origin_refused",
        403,
        "This request did not come from an allowed address.",
        "Esta solicitud no vino de una dirección permitida.",
    ),
    (
        "auth.auth_header_required",
        403,
        "This request is missing a required header.",
        "A esta solicitud le falta un encabezado obligatorio.",
    ),
    (
        "auth.two_factor_enrolment_required",
        403,
        "Set up two-factor verification before you continue.",
        "Configura la verificación en dos pasos antes de continuar.",
    ),
    (
        "auth.restore_not_allowed",
        403,
        "Only an owner can restore this workspace.",
        "Solo un propietario puede restaurar este espacio de trabajo.",
    ),
    (
        "auth.refresh_invalid",
        401,
        "Your session has ended. Sign in again.",
        "Tu sesión terminó. Vuelve a iniciar sesión.",
    ),
    (
        "auth.refresh_reused",
        401,
        "For your security, every session of this sign-in was closed. Sign in again.",
        "Por tu seguridad, se cerraron todas las sesiones de este inicio de sesión. Vuelve a iniciar sesión.",
    ),
    (
        "auth.handoff_invalid",
        400,
        "This sign-in link has expired or was already used. Start again.",
        "Este enlace de inicio de sesión expiró o ya se usó. Empieza de nuevo.",
    ),
    (
        "auth.verifier_mismatch",
        400,
        "This sign-in was started in another browser. Start again here.",
        "Este inicio de sesión se empezó en otro navegador. Empieza de nuevo aquí.",
    ),
    (
        "auth.provider_not_configured",
        400,
        "This sign-in option is not set up on this server.",
        "Esta opción de inicio de sesión no está configurada en este servidor.",
    ),
    (
        "auth.provider_error",
        502,
        "The sign-in provider did not answer correctly. Try again.",
        "El proveedor de inicio de sesión no respondió bien. Inténtalo de nuevo.",
    ),
    ("auth.membership_not_found", 404, "Member not found.", "No se encontró el miembro."),
    (
        "auth.already_member",
        409,
        "This person is already a member of the workspace.",
        "Esta persona ya es miembro del espacio de trabajo.",
    ),
    (
        "auth.last_owner",
        409,
        "A workspace needs at least one owner.",
        "Un espacio de trabajo necesita al menos un propietario.",
    ),
    (
        "auth.reset_link_not_allowed",
        403,
        "You cannot create a password reset link for this member.",
        "No puedes crear un enlace para restablecer la contraseña de este miembro.",
    ),
    (
        "auth.role_too_high",
        403,
        "You cannot give a role higher than your own.",
        "No puedes asignar un rol más alto que el tuyo.",
    ),
    (
        "auth.invitation_invalid",
        404,
        "This invitation is not valid.",
        "Esta invitación no es válida.",
    ),
    (
        "auth.invitation_expired",
        410,
        "This invitation has expired. Ask for a new one.",
        "Esta invitación expiró. Pide una nueva.",
    ),
    (
        "auth.invitation_email_mismatch",
        403,
        "This invitation was sent to a different email address.",
        "Esta invitación se envió a otra dirección de correo.",
    ),
    ("auth.token_invalid", 400, "This link is not valid.", "Este enlace no es válido."),
    ("auth.token_expired", 410, "This link has expired.", "Este enlace expiró."),
    (
        "auth.two_factor_already_enrolled",
        409,
        "Two-factor verification is already set up.",
        "La verificación en dos pasos ya está configurada.",
    ),
    (
        "auth.two_factor_required_for_role",
        409,
        "Your role requires two-factor verification, so it cannot be removed.",
        "Tu rol exige la verificación en dos pasos, así que no se puede quitar.",
    ),
    ("auth.team_not_found", 404, "Team not found.", "No se encontró el equipo."),
    (
        "auth.team_name_taken",
        409,
        "A team with this name already exists.",
        "Ya existe un equipo con este nombre.",
    ),
    ("auth.resource_not_found", 404, "Not found.", "No se encontró."),
    (
        "auth.action_not_shareable",
        400,
        "That permission cannot be shared.",
        "Ese permiso no se puede compartir.",
    ),
    ("auth.api_key_not_found", 404, "API key not found.", "No se encontró la clave de API."),
    (
        "auth.expiry_required",
        400,
        "An API key needs an expiry date.",
        "Una clave de API necesita una fecha de vencimiento.",
    ),
    (
        "auth.operator_required",
        403,
        "Only the installation operator can do this.",
        "Solo el operador de la instalación puede hacer esto.",
    ),
    (
        "auth.setup_already_done",
        409,
        "This server is already set up.",
        "Este servidor ya está configurado.",
    ),
    ("auth.user_not_found", 404, "User not found.", "No se encontró el usuario."),
    (
        "auth.credential_kind_not_accepted",
        403,
        "This kind of credential cannot be used here.",
        "Este tipo de credencial no se puede usar aquí.",
    ),
    (
        "auth.run_scope_exists",
        409,
        "This run already has its permissions recorded.",
        "Los permisos de esta ejecución ya están registrados.",
    ),
    (
        "auth.broker_token_invalid",
        401,
        "Broker token not accepted.",
        "El token del intermediario no fue aceptado.",
    ),
    (
        "auth.broker_token_unbound",
        403,
        "Broker token is not bound to this box yet.",
        "El token del intermediario todavía no está vinculado a este contenedor.",
    ),
    (
        "auth.broker_token_already_bound",
        409,
        "Broker token is already bound.",
        "El token del intermediario ya está vinculado.",
    ),
    (
        "auth.run_credential_already_bound",
        409,
        "This run's credential is already bound to a runner.",
        "La credencial de esta ejecución ya está vinculada a un ejecutor.",
    ),
    (
        "auth.rotation_not_allowed",
        403,
        "This API key cannot rotate itself. Ask an admin for a new key.",
        "Esta clave de API no puede rotarse a sí misma. Pide una nueva clave a un administrador.",
    ),
)


def test_every_m01_code_is_catalogued_with_its_contract_text_and_status() -> None:
    from oaf_kernel.errors import load_messages
    from oaf_kernel.fakes.m01_identity import STATUS

    en, es = load_messages("en"), load_messages("es")
    assert len({row[0] for row in SECTION_5}) == len(SECTION_5) == 46
    for code, status, english, spanish in SECTION_5:
        assert (code, en.get(code), es.get(code)) == (code, english, spanish)
        assert (code, STATUS.get(code)) == (code, status)
    raised = {code for code in STATUS if code.startswith("auth.")}
    assert raised == {row[0] for row in SECTION_5} | {"auth.unauthenticated", "auth.forbidden"}


# --- the fake's own guards (fixes from review round 1) ---------------------------------------


async def _signed_in(harness: FakeM01Harness) -> tuple[Session, TenantContext]:
    await harness.member("ana@example.com", "A", "owner")
    session = await harness.login("ana@example.com")
    return session, await harness.resolve(session)


async def test_credential_rows_never_show_their_hash_in_repr(harness: FakeM01Harness) -> None:
    session, ctx = await _signed_in(harness)
    await harness.fake.create_api_key(ctx, "k", "viewer", harness.now() + timedelta(days=1))
    await harness.invite("bo@example.com", "viewer")
    hashes = list(harness.fake._credentials) + list(harness.fake._refresh)
    hashes += [i.token_hash for i in harness.fake._invitations.values()]
    rows = [
        *harness.fake._credentials.values(),
        *harness.fake._refresh.values(),
        *harness.fake._api_keys.values(),
        *harness.fake._invitations.values(),
        *harness.fake._email_tokens.values(),
    ]
    text = repr(rows)
    assert hashes and not any(h in text for h in hashes)
    row = harness.fake._credentials[ctx.credential_hash.get_secret_value()]
    assert row.credential_id in repr(row) and "tenant_id" in repr(row)  # the rest still shows


async def test_directory_refuses_a_context_naming_another_tenant(harness: FakeM01Harness) -> None:
    _, ctx = await _signed_in(harness)
    await harness.member("cy@example.com", "B", "owner")
    assert [c.email for c in await harness.fake.list_members_with_role(ctx, ["owner"])] == [
        "ana@example.com"
    ]
    forged = ctx.model_copy(update={"tenant_id": harness.tenant("B")})
    for step in (
        harness.fake.list_members_with_role(forged, ["owner"]),
        harness.fake.describe_users(forged, [ctx.actor.id]),
    ):
        assert await error_code(step) == "auth.unauthenticated"


async def test_restore_session_refused_on_an_idle_expired_refresh_token(
    harness: FakeM01Harness,
) -> None:
    await harness.member("ana@example.com", "H", "viewer")
    await harness.member("ana@example.com", "D", "owner")
    await harness.set_tenant("D", state="deleted", purge_after=harness.now() + timedelta(days=30))
    stale = await harness.login("ana@example.com", tenant="H")
    await harness.advance(timedelta(days=7, seconds=1))
    assert await error_code(harness.restore_session(stale, "D")) == "auth.refresh_invalid"
    fresh = await harness.login("ana@example.com", tenant="H")
    assert (await harness.resolve(await harness.restore_session(fresh, "D"))).tenant_id


async def test_cookie_steps_refuse_a_superseded_refresh_token(harness: FakeM01Harness) -> None:
    await harness.member("ana@example.com", "A", "builder")
    await harness.member("ana@example.com", "B", "builder")
    old = await harness.login("ana@example.com")
    current = (await harness.refresh(old)).session
    stale = Session(current.access_token, old.refresh_token)  # this access, the old cookie
    assert await error_code(harness.switch(stale, "B")) == "auth.refresh_invalid"
    assert await error_code(harness.logout(stale)) == "auth.refresh_invalid"
    await harness.switch(current, "B")
    await harness.logout(current)


async def test_invitation_team_ids_applied_on_acceptance(harness: FakeM01Harness) -> None:
    await harness.declare_actions(ACTIONS)
    _, owner = await _signed_in(harness)
    team = await harness.team("A", "planted-team", [])
    agent = TargetRef(kind="agent", id="agt_" + "e" * 32)
    await harness.register(owner, agent)
    await harness.share(agent, team, ["agent.read"])
    view = await harness.fake.create_invitation(owner, "bo@example.com", "viewer", [team])
    sent = [m for m in harness.fake.outbox if m.purpose == "invitation"]
    membership = await harness.accept(
        Invitation(view.invitation_id, link_token(sent[-1].link), None)
    )
    assert membership in harness.fake.teams[team].membership_ids
    bo = await harness.member_context("bo@example.com", "A")
    assert await harness.can(bo, "agent.read", Target(ref=agent))
    await harness.member("cy@example.com", "B", "owner")
    other_team = await harness.team("B", "elsewhere", [])
    refused = harness.fake.create_invitation(owner, "dee@example.com", "viewer", [other_team])
    assert await error_code(refused) == "auth.team_not_found"


async def test_fake_session_and_cookie_from_different_families(harness: FakeM01Harness) -> None:
    """The suite's ``REAL_ONLY`` test (it names a cookie), run against the fake's own steps."""
    await M01IdentitySuite().test_session_and_cookie_from_different_families(harness)


async def test_first_admin_refused_once_any_user_exists_not_only_an_operator(
    harness: FakeM01Harness,
) -> None:
    await harness.user("plain@example.com")  # a user, not an operator
    refused = harness.first_admin("op@example.com", "v-1")
    assert await error_code(refused) == "auth.setup_already_done"
    assert harness.fake._user_by_email("op@example.com") is None
    empty = FakeM01Harness()  # and with no user at all it is created
    assert (await empty.first_admin("op@example.com", "v-1")).user_id


# --- the credential seam other modules' fakes drive (oaf-kernel#137) --------------------------


def _invented_job_context(tenant: str) -> TenantContext:
    """A job context built the way a module's fake builds one for itself: never issued by M1, so
    there is no credential row behind it."""
    return TenantContext(
        tenant_id=tenant,
        actor=Actor(kind="job", id=new_id("job")),
        credential="job",
        credential_hash=SecretStr(f"never-issued-{new_id('crd')}"),
        source="system",
        request_id=new_id("req"),
    )


def test_credential_state_separates_dead_from_out_of_scope_from_never_minted() -> None:
    """The control every scope probe needs: a refusal has to say *which* refusal it is.

    All three of these answered a bare ``False``: a credential that was issued and revoked, one
    issued to another tenant, and one nobody ever issued. So a probe asking "can this credential
    reach that resource?" could not tell "the credential is dead" from "it is out of scope", and
    would pass against an implementation with no scoping at all.
    """
    fake = FakeIdentity()
    _, issued = fake.issue("job", "t1", new_id("job"), timedelta(minutes=10))
    assert issued is not None
    assert (fake.credential_is_live(issued), fake.credential_state(issued)) == (True, "live")

    # Dead. The boolean cannot say so -- which is the point: it is the reason that a probe needs.
    fake.revoke_credential(issued)
    assert (fake.credential_is_live(issued), fake.credential_state(issued)) == (False, "revoked")

    # Expired, which is a second way to be dead and reads as itself.
    _, ageing = fake.issue("job", "t1", new_id("job"), timedelta(minutes=10))
    assert ageing is not None
    fake.set_credential_expiry(ageing, fake.now() - timedelta(seconds=1))
    assert (fake.credential_is_live(ageing), fake.credential_state(ageing)) == (False, "expired")

    # Out of scope: a live row, read against another tenant. The boolean matches *dead* exactly,
    # and this is the pair the issue is about -- the two arrive together, because once a handler
    # answers, every credential of that firing is revoked.
    _, elsewhere = fake.issue("job", "t2", new_id("job"), timedelta(minutes=10))
    assert elsewhere is not None
    trespass = elsewhere.model_copy(update={"tenant_id": "t1"})
    assert (fake.credential_is_live(trespass), fake.credential_state(trespass)) == (
        False,
        "other_tenant",
    )
    assert fake.credential_state(elsewhere) == "live"  # and still live where it belongs

    # And the order the docstring claims: revocation is reported ahead of the tenant, so a revoked
    # credential read against another tenant reads ``revoked`` rather than ``other_tenant``.
    fake.revoke_credential(elsewhere)
    assert fake.credential_state(trespass) == "revoked"

    # The four states the boolean collapses are four different answers, so a probe told one of
    # them learns something. Told only ``False``, it would pass against no scoping at all.
    assert len({"live", "revoked", "expired", "other_tenant"}) == 4

    # Invented: there is no row, so there is nothing to answer about. It is a missing seam in the
    # calling fake, and saying so is the whole point of this ticket.
    assert fake.credential_state(_invented_job_context("t1")) == "never_issued"
    with pytest.raises(ValueError, match=r"FakeIdentity\.issue"):
        fake.credential_is_live(_invented_job_context("t1"))


def test_the_invented_credential_message_names_the_seam_and_the_kind() -> None:
    """``auth.unauthenticated`` sent M11 looking at authentication for a build cycle. The message
    has to name what is missing, not what the platform would have answered.

    The call is asserted whole rather than by its parts: ``"job" in message`` passes on any
    mention of the kind anywhere, so it would survive the kind being dropped from the call a
    reader is supposed to copy.
    """
    fake = FakeIdentity()
    with pytest.raises(ValueError) as raised:
        fake.credential_is_live(_invented_job_context("t1"))
    message = str(raised.value)
    assert "FakeIdentity.issue('job', tenant, subject, lifetime)" in message
    assert "revoke_credential(ctx)" in message  # and how to end it, which revocation tests need
    assert "'job' context" in message  # the kind it was offered as, in the opening clause
    assert "auth.unauthenticated" not in message  # never the code it used to be mistaken for


def test_every_seam_that_reads_the_credential_row_gives_the_same_message() -> None:
    """``credential_is_live`` is not the only reader of that row: ``revoke_credential`` and
    ``set_credential_expiry`` reach it too, and all three are driven by other modules' fakes. They
    share one message so a reader who meets the mistake through any of them is told the same
    thing, and so the three cannot drift apart and leave one of them saying nothing useful."""
    fake = FakeIdentity()
    invented = _invented_job_context("t1")
    seams = [
        lambda: fake.credential_is_live(invented),
        lambda: fake.revoke_credential(invented),
        lambda: fake.set_credential_expiry(invented, fake.now() + timedelta(minutes=1)),
    ]
    messages = set()
    for seam in seams:
        with pytest.raises(ValueError) as raised:
            seam()
        messages.add(str(raised.value))
    assert len(messages) == 1, "the seams disagree about what to tell the caller"
    assert "FakeIdentity.issue('job', tenant, subject, lifetime)" in messages.pop()


async def test_the_broker_grant_carries_the_token_s_own_expiry(harness: FakeM01Harness) -> None:
    """Ruled 2026-11-16 (oaf-runner#4, oaf-runner#53): the fake's grant names the broker token's
    own expiry, the cap the broker puts on its cache, and moves with the token's row."""
    run_id, run = await M01IdentitySuite()._run(harness)
    token = await harness.fake.issue_broker_token(run, run_id)
    box = BrokerBinding(box_address="10.88.0.2")
    await harness.fake.bind_broker_token(run, run_id, box)
    token_hash = _sha256(token.get_secret_value())
    row = harness.fake._credentials[token_hash]
    grant = await harness.fake.resolve_broker_token(token_hash, box)
    assert grant.expires_at is not None and grant.expires_at == row.expires_at
    assert harness.now() < grant.expires_at
    row.expires_at = harness.now() + timedelta(seconds=7)  # a token near its end
    assert (await harness.fake.resolve_broker_token(token_hash, box)).expires_at == row.expires_at


async def test_an_alert_rule_job_reaches_only_its_workflow_s_start_and_two_reads() -> None:
    """glue#372, P4S-40: a ``job`` bound to an alert rule is admitted to ``workflow.run`` on the
    one workflow its ``bound_scope`` names, and to ``workflow.read`` of it only while serving
    ``current_published`` or ``get_frozen``; to no other workflow, operation or ``job_ok`` action.
    It records the scope of a run of that workflow only, naming no trigger."""
    from oaf_kernel.contracts.m08_workflows import ACTIONS as WORKFLOW_ACTIONS

    fake = FakeIdentity()
    fake.declare_actions(WORKFLOW_ACTIONS)
    fake.declare_actions((ActionSpec(name="other.job_thing", min_role="viewer", job_ok=True),))
    wf, other = new_id("wf"), new_id("wf")
    rule = new_id("alr")
    job = fake.mint_bound_job("t1", "alert_rule", rule, {"alert_rule_id": rule, "workflow_id": wf})
    assert fake.current_job_binding(job) == (
        "alert_rule",
        {"alert_rule_id": rule, "workflow_id": wf},
    )

    def on(workflow_id: str) -> Target:
        return Target(ref=TargetRef(kind="workflow", id=workflow_id))

    await fake.authorize(job, "workflow.run", on(wf))
    for action, target in (
        ("workflow.run", on(other)),
        ("workflow.edit", on(wf)),
        ("workflow.read", on(wf)),  # serving no operation
        ("other.job_thing", on(wf)),
    ):
        with pytest.raises(ApiError) as refused:
            await fake.authorize(job, action, target)
        assert refused.value.code == "auth.forbidden", action
    for operation in ("current_published", "get_frozen"):
        with serving_operation(operation):
            await fake.authorize(job, "workflow.read", on(wf))
            with pytest.raises(ApiError):
                await fake.authorize(job, "workflow.read", on(other))
    with serving_operation("listWorkflows"), pytest.raises(ApiError):
        await fake.authorize(job, "workflow.read", on(wf))

    def scope(version_ref: str) -> RunScope:
        return RunScope(
            version_ref=version_ref,
            started_by=job.actor.id,
            bound_connection_ids=frozenset(),
            providers=frozenset(),
            child_refs=frozenset(),
        )

    for refused_ref, trigger in (
        (f"workflow:{other}:1", None),
        (f"agent:{wf}:1", None),
        (f"workflow:{wf}:1", "trg_planted"),
    ):
        with pytest.raises(ApiError) as refused:
            await fake.record_run_scope(job, new_id("run"), scope(refused_ref), trigger_id=trigger)
        assert refused.value.code == "auth.forbidden", refused_ref
    await fake.record_run_scope(job, new_id("run"), scope(f"workflow:{wf}:2"))

    # A plain job carries no binding, and its scope is the alert rule's alone: never another kind.
    _, plain = fake.issue("job", "t1", new_id("job"), timedelta(minutes=10))
    assert plain is not None and fake.current_job_binding(plain) is None
    with pytest.raises(ValueError, match="alert_rule"):
        fake.mint_bound_job("t1", "alert_rule", rule, {"workflow_id": wf})
