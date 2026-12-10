# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""Runs ``M13ObservabilitySuite`` against ``FakeObservability``.

M13's calls to M1 (``authorize``, ``require_operator``) go to ``FakeIdentity``, which also issues
every context: roles are memberships, M13's actions are declared ``ActionSpec``s, and the operator
signs in with a second factor, as ``require_operator`` needs.
"""

import inspect
import logging
from collections.abc import Awaitable, Callable, Sequence
from datetime import UTC, datetime, timedelta
from typing import Any, Literal

import pytest
from opentelemetry.sdk._logs.export import InMemoryLogRecordExporter
from opentelemetry.sdk.metrics.export import InMemoryMetricReader
from opentelemetry.sdk.trace.export.in_memory_span_exporter import InMemorySpanExporter
from pydantic import SecretStr

from oaf_kernel.audit import AuditEntry
from oaf_kernel.context import CredentialKind, TenantContext
from oaf_kernel.contracts.m01_identity import (
    MemberContact,
    Role,
    Target,
    TargetRef,
    serving_operation,
)
from oaf_kernel.contracts.m08_workflows import ACTIONS as WORKFLOW_ACTIONS
from oaf_kernel.contracts.m08_workflows import WorkflowVersionRef
from oaf_kernel.contracts.m09_orchestrator import Run, StartRunRequest
from oaf_kernel.contracts.m13_observability import (
    AlertCondition,
    AuditFilter,
    ChatChannelKind,
    EmailTemplate,
    MattermostAdapterIn,
    NotificationChannel,
    TelegramAdapterIn,
)
from oaf_kernel.errors import ApiError
from oaf_kernel.fakes.clock import FakeClock
from oaf_kernel.fakes.m01_identity import FakeIdentity
from oaf_kernel.fakes.m09_orchestrator import FakeOrchestrator
from oaf_kernel.fakes.m13_observability import OPERATIONS, FakeObservability, OutboxMessage
from oaf_kernel.ids import new_id, parse_id
from oaf_kernel.pagination import PageParams
from oaf_kernel.telemetry import build_telemetry
from oaf_kernel.testing.m01_identity import ANSWER
from oaf_kernel.testing.m13_observability import (
    ACTIONS,
    ALERT_SUBJECT_PREFIX,
    EVERY_TEMPLATE,
    LinkScope,
    M13ObservabilitySuite,
)

PASSWORD = "planted-password-0123"


class _PublishedWorkflows:
    """M08's ``current_published`` over what the test published: a workflow never published in
    the caller's tenant does not exist there, and a stopped one is not published."""

    def __init__(self) -> None:
        self.live: dict[tuple[str, str], int] = {}  # (tenant id, workflow id) -> live version
        self.stopped: set[tuple[str, str]] = set()

    async def current_published(self, ctx: TenantContext, workflow_id: str) -> WorkflowVersionRef:
        if (ctx.tenant_id, workflow_id) in self.stopped:
            raise ApiError("workflow.not_published", status=409)
        version = self.live.get((ctx.tenant_id, workflow_id))
        if version is None:
            raise ApiError("workflow.not_found", status=404)
        return WorkflowVersionRef(workflow_id=workflow_id, version=version)


class FakeHarness:
    kind: Literal["fake"] = "fake"

    def __init__(self) -> None:
        # Each fake calls the other, as the contracts say: M13 asks M1 to authorize, and M1's
        # email goes through M13 (M01 section 6). The harness passes M1's calls through.
        self.clock = FakeClock()
        # Phase 4 (glue#372): a workflow-channel alert starts a run through M9's fake, which
        # checks the bound job against M8's live version, as the real M9 does.
        self.workflows = _PublishedWorkflows()
        self.fake = FakeObservability(
            identity=self,
            directory=self,
            clock=self.clock.now,
            workflows=self.workflows,
            runs=self,
            jobs=self,
        )
        self.identity = FakeIdentity(self.clock.now, email=self.fake)
        self.identity.declare_actions((*ACTIONS, ANSWER, *WORKFLOW_ACTIONS))
        self.orchestrator = FakeOrchestrator(self.identity, self.clock, workflows=self.workflows)
        self.audit = self.fake
        self.email = self.fake
        self.health = self.fake
        self._tenants: dict[str, str] = {}

    def _tenant(self, label: str) -> str:
        if label not in self._tenants:
            self._tenants[label] = new_id("ten")
            self.identity.set_tenant(self._tenants[label])
        return self._tenants[label]

    def _session(self, user_id: str, tenant: str) -> TenantContext:
        _, ctx = self.identity.issue("session", self._tenant(tenant), user_id, timedelta(hours=1))
        assert ctx is not None
        return ctx

    async def context(
        self, tenant: str, kind: CredentialKind, role: Role | None = None
    ) -> TenantContext:
        tenant_id = self._tenant(tenant)
        if kind == "session":
            user = self.identity.add_user(f"{new_id('usr')}@example.test", "member")
            self.identity.add_member(user, tenant_id, role or "viewer")
            return self._session(user, tenant)
        if kind == "api_key":
            owner = self.identity.add_user(f"{new_id('usr')}@example.test", "owner")
            self.identity.add_member(owner, tenant_id, "owner")
            _, value = await self.identity.create_api_key(
                self._session(owner, tenant),
                "planted key",
                role or "viewer",
                self.identity.now() + timedelta(days=1),
            )
            return self.identity.resolve_bearer(value)
        prefix = {"run": "run", "job": "job", "delegation": "pub"}.get(kind, "sub")
        _, ctx = self.identity.issue(kind, tenant_id, new_id(prefix), timedelta(minutes=15))
        assert ctx is not None
        return ctx

    async def advance(self, delta: timedelta) -> None:
        self.clock.advance(delta)

    async def authorize(
        self, ctx: TenantContext, action: str, target: Target | None = None
    ) -> None:
        await self.identity.authorize(ctx, action, target)

    async def require_operator(
        self, ctx: TenantContext, *, recent_second_factor: bool = True
    ) -> None:
        await self.identity.require_operator(ctx, recent_second_factor=recent_second_factor)

    async def list_members_with_role(
        self, ctx: TenantContext, roles: Sequence[Role]
    ) -> list[MemberContact]:
        return await self.identity.list_members_with_role(ctx, roles)

    async def issue_approval_link(
        self,
        ctx: TenantContext,
        pending_action_id: str,
        recipient_user_id: str,
        expires_at: datetime,
    ) -> SecretStr:
        return await self.identity.for_service("M13").issue_approval_link(
            ctx, pending_action_id, recipient_user_id, expires_at
        )

    async def check_notifier(self, ctx: TenantContext, pending_action_id: str) -> None:
        await self.identity.for_service("M13").check_notifier(ctx, pending_action_id)

    # --- phase 4: the workflow channel (glue#372, P4S-40) ----------------------------------------

    def mint_bound_job(
        self,
        tenant: str,
        source_kind: Literal["oauth_flow", "webhook_firing", "alert_rule"],
        source_id: str,
        scope: dict[str, str],
    ) -> TenantContext:
        return self.identity.mint_bound_job(tenant, source_kind, source_id, scope)

    async def start_run(self, ctx: TenantContext, req: StartRunRequest) -> Run:
        return await self.orchestrator.start_run(ctx, req)

    async def publish_workflow(self, workflow_id: str, version: int, tenant: str) -> None:
        key = (self._tenant(tenant), workflow_id)
        self.workflows.live[key] = version
        self.workflows.stopped.discard(key)

    async def stop_workflow(self, workflow_id: str, tenant: str) -> None:
        self.workflows.stopped.add((self._tenant(tenant), workflow_id))

    async def workflow_runs(self, tenant: str) -> list[tuple[str, int]]:
        tenant_id = self._tenant(tenant)
        return [
            (row.definition.id, row.definition.version or 0)
            for row in self.orchestrator._rows.values()
            if row.tenant == tenant_id and row.definition.kind == "workflow"
        ]

    # --- phase 4 (R16, P4S-31) --------------------------------------------------------------------

    async def owned_pending_action(self, tenant: str) -> tuple[TenantContext, str]:
        """A run of ``tenant`` and the action M9's binding says it owns."""
        run = await self.context(tenant, "run")
        action = new_id("pact")
        self.identity.bind_pending_action(run.tenant_id, action, run_id=run.actor.id)
        return run, action

    async def notify(
        self, ctx: TenantContext, pending_action_id: str, user_ids: Sequence[str]
    ) -> None:
        await self.fake.notify_pending_action(
            ctx, pending_action_id, list(user_ids), "pending_action.planted", {}
        )

    def link_for(self, pending_action_id: str, user_id: str) -> SecretStr:
        return self.fake.link_for(pending_action_id, user_id)

    async def link_context(self, link: SecretStr) -> TenantContext:
        return self.identity.resolve_bearer(link)

    async def answer_with_link(
        self, link: SecretStr, pending_action_id: str, operation: str = "approvePendingAction"
    ) -> bool:
        """M9's answer: M1 decides whether the link may answer this pending action."""
        try:
            ctx = self.identity.resolve_bearer(link)
            with serving_operation(operation):
                await self.identity.authorize(
                    ctx,
                    ANSWER.name,
                    Target(ref=TargetRef(kind="pending_action", id=pending_action_id)),
                )
        except ApiError:
            return False
        # M9 records the admitted answer: the action is answered for every link to it.
        self.identity.answer_pending_action(ctx.tenant_id, pending_action_id)
        return True

    async def set_role(self, tenant: str, member: TenantContext, role: Role | None) -> None:
        membership = self.identity._membership(member.actor.id, self._tenant(tenant))
        assert membership is not None
        if role is None:
            membership.removed = True
        else:
            membership.role = role

    def stored_rows(self) -> str:
        return self.fake.stored_rows()

    async def configure_mattermost(
        self, ctx: TenantContext, server_url: str, bot_token: str | None
    ) -> dict[str, Any]:
        body = MattermostAdapterIn(
            server_url=server_url, bot_token=None if bot_token is None else SecretStr(bot_token)
        )
        return (await self.fake.configure_mattermost_adapter(ctx, body)).model_dump()

    async def get_mattermost(self, ctx: TenantContext) -> dict[str, Any]:
        return (await self.fake.get_mattermost_adapter(ctx)).model_dump()

    async def configure_telegram(self, ctx: TenantContext, bot_token: str) -> dict[str, Any]:
        body = TelegramAdapterIn(bot_token=SecretStr(bot_token))
        return (await self.fake.configure_telegram_adapter(ctx, body)).model_dump()

    async def get_telegram(self, ctx: TenantContext) -> dict[str, Any]:
        return (await self.fake.get_telegram_adapter(ctx)).model_dump()

    async def reject_chat_token(self, token: str) -> None:
        self.fake.reject_chat_token(token)

    async def add_channel(
        self, ctx: TenantContext, kind: ChatChannelKind, address: str
    ) -> NotificationChannel:
        return await self.fake.add_my_notification_channel(ctx, kind, address)

    async def verify_channel(
        self, ctx: TenantContext, channel_id: str, code: str
    ) -> NotificationChannel:
        return await self.fake.verify_my_notification_channel(ctx, channel_id, code)

    def chat_messages(self, address: str) -> list[str]:
        return [m.text for m in self.fake.chat_messages if m.address == address]

    def emails_to(self, user_id: str) -> list[str]:
        return [m.text for m in self.fake.email_messages if m.user_id == user_id]

    def chat_requests(self) -> list[tuple[str, str]]:
        return [(r.url, r.token) for r in self.fake.chat_requests]

    def m13_log(self) -> str:
        return "\n".join(self.fake.log)

    def chat_secret_ids(self) -> list[str]:
        return self.fake.chat_secret_ids()

    async def invite(self, ctx: TenantContext, email: str) -> str | None:
        return (await self.identity.create_invitation(ctx, email, "viewer")).link

    async def sign_up(self, email: str) -> None:
        # The fake's sign-up mode is the self-hosted default, ``invite_only``; a real runner
        # arranges admission its own way. What the suite is measuring is which sender M1 reaches
        # for, which is the same either way.
        mode = self.identity.sign_up_mode
        self.identity.sign_up_mode = "open"
        try:
            await self.identity.sign_up(email, SecretStr(PASSWORD), "member", "en")
        finally:
            self.identity.sign_up_mode = mode

    async def request_password_reset(self, email: str) -> None:
        await self.identity.request_password_reset(email)

    async def reset_link(self, ctx: TenantContext, email: str) -> str | None:
        user = self.identity.add_user(email, "member")
        membership = self.identity.add_member(user, ctx.tenant_id, "viewer")
        return (await self.identity.create_password_reset_link(ctx, membership)).link

    async def operator_context(self) -> TenantContext:
        email = f"{new_id('usr')}@example.test"
        user = self.identity.add_user(
            email, "operator", operator=True, two_factor=True, password=PASSWORD
        )
        self.identity.add_member(user, self._tenant("a"), "viewer")
        started = await self.identity.login_with_password(email, SecretStr(PASSWORD))
        assert started.attempt_id is not None
        tokens = await self.identity.complete_second_factor(
            started.attempt_id, self.identity.totp_now(user)
        )
        return self.identity.resolve_bearer(tokens.access_token)

    async def audit_secret_change(self, secret_id: str, before: dict[str, Any]) -> None:
        ctx = await self.context("a", "session", "admin")
        entry = AuditEntry(
            tenant_id=ctx.tenant_id,
            actor=ctx.actor,
            source=ctx.source,
            action="secret.updated",
            target_kind="secret",
            target_id=secret_id,
            before=None,
            after=None,
            at=self.identity.now(),
            request_id=ctx.request_id,
        )
        entry.before = dict(before)  # unredacted on purpose: the redaction under test is M13's
        await self.fake.record_audit(ctx, entry)

    def entries(self, tenant: str = "a") -> list[AuditEntry]:
        return self.fake.entries(self._tenant(tenant))

    def installation_entries(self) -> list[AuditEntry]:
        return self.fake.entries(None)

    def template(self, name: EmailTemplate, language: Literal["en", "es"]) -> str | None:
        return self.fake.template(name, language)

    async def configure_email(self, configured: bool) -> None:
        self.fake.configure_email(configured)

    def outbox(self) -> Sequence[OutboxMessage]:
        return list(self.fake.outbox)

    async def set_health(self, **parts: Any) -> None:
        self.fake.set_health(**parts)

    async def export_audit(
        self, ctx: TenantContext, flt: AuditFilter, format: Literal["jsonl", "csv"]
    ) -> str:
        return await self.fake.export_audit(ctx, flt, format)

    # phase 2

    async def member(
        self, tenant: str, role: Role, email: str, language: Literal["en", "es"] = "en"
    ) -> TenantContext:
        user = self.identity.add_user(email, "member", language=language)
        self.identity.add_member(user, self._tenant(tenant), role)
        return self._session(user, tenant)

    async def create_alert_rule(
        self, ctx: TenantContext, condition: str, channel: str, target: Sequence[str]
    ) -> str:
        rule = await self.fake.create_alert_rule(ctx, condition, channel, target)  # type: ignore[arg-type]
        return rule.id

    async def raise_alert(
        self, tenant: str, condition: str, subject_kind: str, subject_id: str
    ) -> None:
        # M13's consumer runs under the event job's ``job`` credential (section 1, C30).
        job = await self.context(tenant, "job")
        cond: AlertCondition = condition  # type: ignore[assignment]
        await self.fake.raise_alert(job, cond, subject_kind, subject_id, {})

    async def list_alerts(self, ctx: TenantContext) -> list[dict[str, Any]]:
        return [
            {
                "id": a.id,
                "rule_id": a.rule_ids[0] if a.rule_ids else None,
                "condition": a.condition,
                "subject_kind": a.subject_kind,
                "subject_id": a.subject_id,
            }
            for a in await self.fake.list_alerts(ctx)
        ]

    async def purge_stalled(self, attempts: int, last_error: str) -> None:
        await self.fake.on_tenant_purge_stalled(attempts, last_error)

    async def telemetry_settings(self) -> dict[str, Any]:
        return await self.fake.telemetry_settings()

    async def update_telemetry(self, ctx: TenantContext, body: dict[str, Any]) -> dict[str, Any]:
        return await self.fake.update_telemetry_settings(ctx, body)

    async def telemetry_from(
        self, ctx: TenantContext, attributes: dict[str, Any]
    ) -> list[dict[str, Any]]:
        """The fake has no instrumentation of its own, so this drives the kernel pipeline every
        service installs (``build_telemetry``) with what a careless instrumentation would set."""
        spans, logs = InMemorySpanExporter(), InMemoryLogRecordExporter()
        providers = build_telemetry(
            "oaf-fake",
            span_exporter=spans,
            metric_reader=InMemoryMetricReader(),
            log_exporter=logs,
            batch=False,
        )
        tracer = providers.tracer_provider.get_tracer("oaf.fake.m13")
        logger = logging.getLogger("oaf.fake.m13.telemetry")
        logger.setLevel(logging.INFO)
        logger.propagate = False
        logger.addHandler(providers.log_handler)
        try:
            with tracer.start_as_current_span("fake.call", attributes=attributes) as span:
                span.add_event("fake.event", attributes=attributes)
                logger.info("served", extra=attributes)
        finally:
            logger.removeHandler(providers.log_handler)
            providers.shutdown()
        exported: list[dict[str, Any]] = []
        for finished in spans.get_finished_spans():
            exported.append(dict(finished.attributes or {}))
            exported.extend(dict(e.attributes or {}) for e in finished.events)
        exported.extend(dict(r.log_record.attributes or {}) for r in logs.get_finished_logs())
        return exported

    # The REAL_ONLY steps have no fake: their tests are skipped here.

    async def db(
        self,
        role: str,
        statement: str,
        params: dict[str, Any] | None = None,
        *,
        ctx: TenantContext | None = None,
    ) -> list[tuple[Any, ...]]:
        raise AssertionError("REAL_ONLY")

    async def file_link(self, tenant: str) -> LinkScope:
        raise AssertionError("REAL_ONLY")

    async def m18_link_owner(self) -> str:
        raise AssertionError("REAL_ONLY")

    async def traced_call(self) -> list[dict[str, Any]]:
        raise AssertionError("REAL_ONLY")

    async def sql_as_application_role(
        self, ctx: TenantContext | None, statement: str
    ) -> str | None:
        raise AssertionError("REAL_ONLY")

    async def record_then_roll_back(self, ctx: TenantContext, entry: AuditEntry) -> None:
        raise AssertionError("REAL_ONLY")

    async def queued_email_rows(self) -> list[dict[str, Any]]:
        raise AssertionError("REAL_ONLY")

    async def deliver_queued_email(self) -> None:
        raise AssertionError("REAL_ONLY")

    async def configure_email_delivery(self, ctx: TenantContext, credential: SecretStr) -> None:
        raise AssertionError("REAL_ONLY")

    async def seed_usage(
        self,
        ctx: TenantContext,
        *,
        version: str,
        label_agent_version: str,
        input_tokens: int,
        kind: Literal["workflow", "agent"] = "workflow",
    ) -> str:
        raise AssertionError("REAL_ONLY")

    async def get_usage(
        self, ctx: TenantContext, group_by: Literal["provider", "agent", "workflow", "day"]
    ) -> list[dict[str, Any]]:
        raise AssertionError("REAL_ONLY")


@pytest.fixture
def harness() -> FakeHarness:
    return FakeHarness()


class TestM13Fake(M13ObservabilitySuite):
    pass


# The fake's own controls (section 6), outside the contract suite.


async def test_the_fake_names_the_sender_and_the_template_it_refused() -> None:
    """The suite asserts the refusal itself, for every runner; this pins what the fake chose.

    A ``ValueError``, as for an unknown alert condition — not an ``ApiError``, because section 5
    names no code for a template on the wrong sender, and in process it is a type error. The
    message names both the sender and the template, because the alternative is a test author
    staring at a bare refusal from a call that looks correct.
    """
    fake = FakeObservability()
    fake.configure_email(True)
    with pytest.raises(ValueError, match="send_untenanted_email does not send 'invitation'"):
        await fake.send_untenanted_email("invitation", "a@x.test", "en", {})  # type: ignore[arg-type]
    assert fake.outbox == []


async def test_outbox_repr_hides_the_link_a_test_can_still_click() -> None:
    fake = FakeObservability()
    fake.configure_email(True)
    link = "https://oaf.example.test/reset#tok-PLANT"
    await fake.send_untenanted_email("password_reset", "ana@example.test", "en", {"link": link})
    [message] = fake.outbox
    assert "tok-PLANT" not in repr(fake.outbox) and "tok-PLANT" not in str(message)
    assert link in message.body and message.params["link"] == link  # still clickable
    assert "ana@example.test" in repr(message)  # repr still says which message it is


async def test_a_queued_message_has_an_id_and_says_when_it_was_given_up_on() -> None:
    fake = FakeObservability()
    fake.configure_email(True)
    ctx = await FakeHarness().context("a", "session", "admin")
    first = await fake.send_email(ctx, "invitation", "a@x.test", "en", {"link": "l"})
    second = await fake.send_email(ctx, "invitation", "b@x.test", "en", {"link": "l"})
    assert first.email_id and second.email_id and first.email_id != second.email_id
    assert [m.id for m in fake.outbox] == [first.email_id, second.email_id]
    assert await fake.undelivered_emails(ctx, [first.email_id, second.email_id]) == {}
    fake.give_up_on(first.email_id, "smtp_auth_refused")
    assert await fake.undelivered_emails(ctx, [first.email_id, second.email_id, "eml_x"]) == {
        first.email_id: "smtp_auth_refused"
    }


async def test_not_configured_carries_no_email_id() -> None:
    fake = FakeObservability()
    ctx = await FakeHarness().context("a", "session", "admin")
    result = await fake.send_email(ctx, "invitation", "a@x.test", "en", {"link": "l"})
    assert (result.status, result.email_id) == ("not_configured", None)


async def _call(fake: FakeObservability, ctx: TenantContext, operation: str) -> object:
    entry = AuditEntry(
        tenant_id=ctx.tenant_id,
        actor=ctx.actor,
        source=ctx.source,
        action="agent.updated",
        target_kind="agent",
        target_id=new_id("agt"),
        before=None,
        after=None,
        at=datetime.now(UTC),
        request_id=ctx.request_id,
    )
    installation_entry = entry.model_copy(update={"scope": "installation", "tenant_id": None})
    calls: dict[str, Callable[[], Awaitable[object]]] = {
        "record_audit": lambda: fake.record_audit(ctx, entry),
        "record_installation_audit": lambda: fake.record_installation_audit(
            None, installation_entry
        ),
        "query_audit": lambda: fake.query_audit(ctx, AuditFilter(), PageParams()),
        "export_audit": lambda: fake.export_audit(ctx, AuditFilter(), "jsonl"),
        "email_delivery_configured": lambda: fake.email_delivery_configured(),
        "send_email": lambda: fake.send_email(ctx, "invitation", "a@x.test", "en", {}),
        "send_untenanted_email": lambda: fake.send_untenanted_email(
            "verify_email", "a@x.test", "en", {}
        ),
        "undelivered_emails": lambda: fake.undelivered_emails(ctx, []),
        "send_test_email": lambda: fake.send_test_email("a@x.test"),
        "raise_alert": lambda: fake.raise_alert(
            ctx, "workflow_failed", "workflow", new_id("wf"), {}
        ),
        # ``run`` only (oaf-kernel#231); this fake has no identity, so the kind is all it checks.
        "notify_pending_action": lambda: fake.notify_pending_action(
            ctx.model_copy(update={"credential": "run"}), "pa", ["usr"], "k", {}
        ),
        "platform_health": lambda: fake.platform_health(ctx),
        "telemetry_settings": lambda: fake.telemetry_settings(),
    }
    assert set(calls) == OPERATIONS
    return await calls[operation]()


@pytest.mark.parametrize("operation", sorted(OPERATIONS))
async def test_fail_next_fails_exactly_the_next_call(operation: str) -> None:
    fake = FakeObservability()
    fake.configure_email(True)
    ctx = await FakeHarness().context("a", "session", "admin")
    fake.fail_next(operation, "alert.rule_not_found")
    with pytest.raises(ApiError) as raised:
        await _call(fake, ctx, operation)
    assert (raised.value.code, raised.value.status) == ("alert.rule_not_found", 404)
    if operation == "notify_pending_action":
        # One call only: the next is not the told code. With no identity wired it fails
        # closed instead (oaf-kernel#231).
        with pytest.raises(ApiError) as closed:
            await _call(fake, ctx, operation)
        assert closed.value.code == "auth.forbidden"
        return
    await _call(fake, ctx, operation)  # one call only


async def test_notify_with_no_identity_fails_closed_and_records_nothing() -> None:
    """Without M1 there is nobody to ask who owns the action, so the fake refuses rather than
    record a notification it could not check (oaf-kernel#231, review round 1)."""
    fake = FakeObservability()
    harness = FakeHarness()
    run = await harness.context("a", "run")
    with pytest.raises(ApiError) as refused:
        await fake.notify_pending_action(run, new_id("pact"), ["usr_ana"], "k", {})
    assert refused.value.code == "auth.forbidden"
    assert fake.sent == [] and fake.email_messages == [] and fake.deliveries == []
    # The control: the same call with M1 wired and the action bound to this run is recorded.
    action = new_id("pact")
    harness.identity.bind_pending_action(run.tenant_id, action, run_id=run.actor.id)
    ana = await harness.member("a", "builder", "ana-closed@example.test")
    await harness.fake.notify_pending_action(run, action, [ana.actor.id], "k", {})
    assert [n.user_id for n in harness.fake.sent] == [ana.actor.id]


async def test_notify_checks_ownership_before_any_recipient() -> None:
    """An empty recipient list mints no link, so ownership is checked first: a foreign or
    missing action is refused even with nobody to send to (oaf-kernel#231, review round 1)."""
    harness = FakeHarness()
    owner, action = await harness.owned_pending_action("a")
    other = await harness.context("a", "run")
    theirs = await harness.context("b", "run")
    for ctx, pending in ((other, action), (theirs, action), (owner, new_id("pact"))):
        with pytest.raises(ApiError) as refused:
            await harness.fake.notify_pending_action(ctx, pending, [], "k", {})
        assert refused.value.code == "auth.forbidden"
    assert harness.fake.sent == []
    # The control: the owner with an empty list is admitted and sends nothing.
    await harness.fake.notify_pending_action(owner, action, [], "k", {})
    assert harness.fake.sent == []


@pytest.mark.parametrize("operation", ["configure_email", "entries", "set_health", "_visible"])
def test_fail_next_refuses_what_it_cannot_fail(operation: str) -> None:
    with pytest.raises(ValueError, match="cannot fail|can fail"):
        FakeObservability().fail_next(operation, "alert.rule_not_found")


def test_fake_has_every_template_in_both_languages() -> None:
    """``EVERY_TEMPLATE`` rather than ``get_args(EmailTemplate)``: the alias is derived from the two
    subsets, so its args are the two ``Literal``s and the names are one level further down."""
    fake = FakeObservability()
    assert len(EVERY_TEMPLATE) == 7
    for name in EVERY_TEMPLATE:
        assert fake.template(name, "en") and fake.template(name, "es"), name


# A control on the suite itself: what the suite plants as an alert's subject.

# The suite tests that raise an alert. Written out, and kept honest by the test below.
ALERT_TESTS = (
    "test_alert_raised_for_each_condition",
    "test_alert_delivered_on_rule_channel",
    "test_alert_delivered_on_workflow_channel",
    "test_connection_needs_attention_alert_sent_once_for_one_failure",
)


class ValidatingHarness(FakeHarness):
    """A runner that takes an alert subject only as a generated id of the condition's kind.

    oaf-api's M13 checks ``raise_alert``'s subject that way, because an id-shaped string is
    otherwise accepted whole -- ``wat_MyPrivateToken``, or tenant text that looks like an id. The
    fake deliberately does not check it (section 6: a fake invents no behaviour the contract does
    not state), so a suite that planted id-shaped text ran green here and was refused with
    ``request.validation`` in the one runner that matters. This is where the kernel feels it.

    ``seen`` is read back by the test: an override that stopped being on the call path -- a
    signature that drifted from ``FakeHarness``, or a suite test that stopped raising -- would
    otherwise leave a green test that checks nothing. CI type-checks ``src`` only, so nothing else
    would catch that.
    """

    def __init__(self) -> None:
        super().__init__()
        self.seen: list[tuple[str, str]] = []

    async def raise_alert(
        self, tenant: str, condition: str, subject_kind: str, subject_id: str
    ) -> None:
        parse_id(subject_id, ALERT_SUBJECT_PREFIX[subject_kind])
        self.seen.append((subject_kind, subject_id))
        await super().raise_alert(tenant, condition, subject_kind, subject_id)


@pytest.mark.parametrize("name", ALERT_TESTS)
async def test_suite_plants_alert_subjects_the_kernel_mints(name: str) -> None:
    """Each alert test, driven against a runner that takes nothing but a minted id."""
    harness = ValidatingHarness()
    await getattr(M13ObservabilitySuite(), name)(harness)
    assert harness.seen, f"{name} raised no alert: the control was never on the call path"


def test_the_control_covers_every_suite_test_that_raises_an_alert() -> None:
    """``ALERT_TESTS`` is written out, so this is what keeps it current.

    Phase 3 and phase 5 each add an alert test on a subject kind ``ALERT_SUBJECT_PREFIX`` has no
    entry for (a connection, a webhook subscription). A hand-written list that quietly fell behind
    would leave the new one unguarded, which is how a planted subject reached oaf-api to begin
    with. A deferred name is not a method until its phase writes it, so it appears here then.
    """
    raising = {
        name
        for name in dir(M13ObservabilitySuite)
        if name.startswith("test_")
        and "raise_alert(" in inspect.getsource(getattr(M13ObservabilitySuite, name))
    }
    assert raising == set(ALERT_TESTS)


# The workflow channel (glue#372, P4S-40): what the fake states beyond section 7's name.


async def test_workflow_channel_alert_on_a_stopped_workflow_settles_not_configured() -> None:
    harness = FakeHarness()
    admin = await harness.context("a", "session", "admin")
    workflow = new_id("wf")
    await harness.publish_workflow(workflow, 1, "a")
    await harness.create_alert_rule(admin, "workflow_failed", "workflow", [workflow])
    await harness.stop_workflow(workflow, "a")

    await harness.raise_alert("a", "workflow_failed", "workflow", new_id("wf"))

    [alert] = harness.fake.alerts
    assert alert.delivery_state == "not_configured"
    assert await harness.workflow_runs("a") == []
    # The control: published again, the next subject starts one run.
    await harness.publish_workflow(workflow, 1, "a")
    await harness.raise_alert("a", "workflow_failed", "workflow", new_id("wf"))
    assert await harness.workflow_runs("a") == [(workflow, 1)]
    assert harness.fake.alerts[-1].delivery_state is None


async def test_workflow_channel_run_starts_under_a_job_bound_to_the_rule() -> None:
    """The run's input is the alert, its key is derived from the alert, and the credential that
    started it is bound to the rule and its workflow."""
    harness = FakeHarness()
    admin = await harness.context("a", "session", "admin")
    workflow = new_id("wf")
    await harness.publish_workflow(workflow, 3, "a")
    rule = await harness.create_alert_rule(admin, "workflow_failed", "workflow", [workflow])
    started: list[tuple[TenantContext, StartRunRequest]] = []
    original = harness.start_run

    async def spy(ctx: TenantContext, req: StartRunRequest) -> Run:
        started.append((ctx, req))
        return await original(ctx, req)

    harness.start_run = spy  # type: ignore[method-assign]
    subject = new_id("wf")
    await harness.raise_alert("a", "workflow_failed", "workflow", subject)

    [(job, req)] = started
    [alert] = harness.fake.alerts
    assert job.credential == "job" and job.tenant_id == harness._tenant("a")
    assert harness.identity.current_job_binding(job) == (
        "alert_rule",
        {"alert_rule_id": rule, "workflow_id": workflow},
    )
    assert (req.definition.kind, req.definition.id, req.definition.version) == (
        "workflow",
        workflow,
        3,
    )
    assert alert.id in req.idempotency_key
    assert req.input["subject_id"] == subject


async def test_workflow_channel_target_is_exactly_one_workflow() -> None:
    harness = FakeHarness()
    admin = await harness.context("a", "session", "admin")
    one, two = new_id("wf"), new_id("wf")
    await harness.publish_workflow(one, 1, "a")
    await harness.publish_workflow(two, 1, "a")
    for target in ([], [one, two], [""]):
        with pytest.raises(ApiError) as invalid:
            await harness.create_alert_rule(admin, "workflow_failed", "workflow", target)
        assert invalid.value.code == "request.validation", target
    await harness.stop_workflow(one, "a")
    with pytest.raises(ApiError) as stopped:
        await harness.create_alert_rule(admin, "workflow_failed", "workflow", [one])
    assert stopped.value.code == "alert.channel_unavailable"


async def test_workflow_channel_unavailable_when_the_fake_is_not_wired() -> None:
    """Without M08, M09 and the minter the fake cannot deliver, so it refuses the rule."""
    identity = FakeIdentity(FakeClock().now)
    fake = FakeObservability(identity=identity)
    tenant = new_id("ten")
    identity.set_tenant(tenant)
    user = identity.add_user("wired@example.test", "member")
    identity.add_member(user, tenant, "admin")
    _, admin = identity.issue("session", tenant, user, timedelta(hours=1))
    assert admin is not None
    with pytest.raises(ApiError) as unavailable:
        await fake.create_alert_rule(admin, "workflow_failed", "workflow", [new_id("wf")])
    assert unavailable.value.code == "alert.channel_unavailable"


async def test_update_alert_rule_checks_the_channel_and_target_after_the_change() -> None:
    harness = FakeHarness()
    admin = await harness.context("a", "session", "admin")
    other_admin = await harness.context("b", "session", "admin")
    live, elsewhere = new_id("wf"), new_id("wf")
    await harness.publish_workflow(live, 1, "a")
    await harness.publish_workflow(elsewhere, 1, "b")
    rule = await harness.create_alert_rule(admin, "workflow_failed", "email", ["admin"])

    # Moving to the workflow channel keeps the email target, which is no workflow of the tenant.
    with pytest.raises(ApiError) as wrong_target:
        await harness.fake.update_alert_rule(admin, rule, channel="workflow")
    assert wrong_target.value.code == "alert.channel_unavailable"
    for target in ([elsewhere], [new_id("wf")]):
        with pytest.raises(ApiError) as unavailable:
            await harness.fake.update_alert_rule(admin, rule, channel="workflow", target=target)
        assert unavailable.value.code == "alert.channel_unavailable"
    with pytest.raises(ApiError) as webhook:
        await harness.fake.update_alert_rule(admin, rule, channel="webhook")
    assert webhook.value.code == "alert.channel_unavailable"
    with pytest.raises(ApiError) as not_found:
        await harness.fake.update_alert_rule(other_admin, rule, enabled=False)
    assert not_found.value.code == "alert.rule_not_found"
    assert harness.fake.rules[rule].channel == "email"

    updated = await harness.fake.update_alert_rule(admin, rule, channel="workflow", target=[live])
    assert (updated.channel, updated.target) == ("workflow", [live])
    await harness.raise_alert("a", "workflow_failed", "workflow", new_id("wf"))
    assert await harness.workflow_runs("a") == [(live, 1)]
