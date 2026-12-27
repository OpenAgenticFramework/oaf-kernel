# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""The M13 contract suite: section 7 of the contract, by its exact names.

``M13ObservabilitySuite`` runs against ``FakeObservability`` here
(``tests/contract/test_m13_fake.py``) and against the real module in ``oaf-api``, in process and
over HTTP. Each runner provides a ``harness`` fixture satisfying ``M13ObservabilityHarness``: the
module's protocols plus the few driver steps a test needs that no protocol offers (seeding, reading
what was stored, and, for the ``REAL_ONLY`` names, the database). Tenants are labels (``"a"``,
``"b"``); the harness maps each to a real tenant.
"""

import csv
import hashlib
import io
import json
import re
from collections.abc import Sequence
from datetime import UTC, datetime, timedelta, timezone
from typing import Any, Literal, Protocol, cast, get_args

import pytest
from pydantic import SecretStr

from oaf_kernel.audit import AuditEntry
from oaf_kernel.context import Actor, CredentialKind, TenantContext
from oaf_kernel.contracts.m13_observability import (
    ACTIONS as ACTIONS,  # re-exported; declared in the contract module (ruled 2026-11-01)
)
from oaf_kernel.contracts.m13_observability import (
    VERIFICATION_CODE_LIFETIME,
    VERIFICATION_CODES_PER_CHANNEL_PER_HOUR,
    VERIFICATION_CODES_PER_USER_PER_HOUR,
    VERIFICATION_MAX_ATTEMPTS,
    AuditFilter,
    AuditLog,
    AuditRecord,
    ChatChannelKind,
    Email,
    EmailTemplate,
    NotificationChannel,
    PlatformHealth,
)
from oaf_kernel.errors import ApiError
from oaf_kernel.ids import new_id
from oaf_kernel.pagination import PageParams
from oaf_kernel.telemetry import ALLOWED_ATTRIBUTES
from oaf_kernel.testing.harness import (
    REAL_ONLY,
    ContractHarness,
    ContractSuite,
    Role,
    defer,
    register_suite,
)

SUITE = "M13ObservabilitySuite"

REAL_ONLY[SUITE] = frozenset(
    {
        "test_tenant_admin_cannot_edit_or_delete_entry",
        "test_installation_audit_unreadable_except_through_operator_definer",
        "test_rolled_back_change_leaves_no_entry",
        "test_queued_email_holds_no_link_token_in_clear",
        "test_email_credential_read_through_installation_secret_and_audited",
        "test_usage_grouped_by_workflow_through_version_ref",
        # phase 3, plan-added beside it: the fake has no usage for the same reason.
        "test_usage_grouped_by_agent_through_version_ref",
    }
)

REAL_ONLY[SUITE] |= frozenset(
    {
        # phase 2: M18's link upload writes its audit entry through M13's own definer (A104), and
        # job credentials reach M13's tables through pinned policies: both are the database's.
        "test_record_link_audit_executable_only_by_m18_link_owner",
        "test_record_link_audit_records_only_the_bound_file",
        "test_record_link_audit_cannot_record_another_actor",
        "test_record_link_audit_takes_tenant_from_scope_and_records_issuing_actor_with_source_file_link",  # noqa: E501
        "test_job_credential_writes_audit_and_alerts_only_through_listed_tables",
        # phase 2: spans across two services joined by ``traceparent`` need two real services.
        "test_trace_spans_services_with_traceparent",
    }
)

defer(
    {
        # phase 5
        "test_webhook_channel_alert_carries_subscription_id": 5,
    },
    __name__,
)


# Every template, once. ``EmailTemplate`` is derived from the two subsets (contract section 2,
# amended 2026-11-02), so ``get_args`` returns the two ``Literal``s rather than the template names:
# Python does not flatten a union of literals, and the names are one level further down.
# ``password_reset`` is in both subsets, so the names are de-duplicated with their order kept.
EVERY_TEMPLATE: tuple[EmailTemplate, ...] = tuple(
    dict.fromkeys(name for subset in get_args(EmailTemplate) for name in get_args(subset))
)
# Templates a later phase writes (contract section 5); every other one is phase 1.
LATER_PHASE_TEMPLATES: dict[str, int] = {"alert": 2, "pending_action": 4}
PHASE_1_TEMPLATES: tuple[EmailTemplate, ...] = tuple(
    t for t in EVERY_TEMPLATE if t not in LATER_PHASE_TEMPLATES
)

# The id prefix an alert subject of each kind is minted with. An alert's subject is a generated id
# of the condition's kind (``oaf_kernel.ids``: the prefix plus 32 lowercase hex digits), so a runner
# that checks its input refuses id-shaped text; anything laxer accepts ``wat_MyPrivateToken``, or
# tenant text that happens to look like an id. A workflow is M8's ``wf_``. A watcher is the M11
# trigger behind it, so ``trg_`` -- which is what ``trigger.watcher.stopped`` carries as
# ``trigger_id``. Here rather than in a runner's own file so every runner reads one table; the kinds
# a later phase alerts on are added with the test that raises them: phase 3's connection (M05's
# ``conn_``, from ``tools.connection.needs_attention`` and ``vault.secret.mint_failed``) and
# provider (M04's ``prv_``; ``provider.spend_limit.passed`` names no provider, so the soft spend
# alert's subject is the provider of the call that crossed the limit -- a ruling, P3-0f).
ALERT_SUBJECT_PREFIX: dict[str, str] = {
    "workflow": "wf",
    "watcher": "trg",
    "connection": "conn",
    "provider": "prv",
}


class QueuedMessage(Protocol):
    """One message as it reached the outbox, rendered.

    ``sender`` is the operation that queued it and ``tenant_id`` the tenant it carried, if any: the
    two senders render identically, so this is the only thing that tells them apart.
    """

    template: str
    to: str
    language: str
    sender: str
    tenant_id: str | None
    body: str


class M13ObservabilityHarness(ContractHarness, Protocol):
    """The driver a runner of ``M13ObservabilitySuite`` provides."""

    audit: AuditLog
    email: Email
    health: PlatformHealth

    async def operator_context(self) -> TenantContext:
        """A ``session`` of the installation operator, in tenant ``"a"``."""
        ...

    async def audit_secret_change(self, secret_id: str, before: dict[str, Any]) -> None:
        """Record "secret X changed" in tenant ``"a"`` the way the vault does, handing M13
        ``before`` exactly as given (no redaction on the way): what is stored is M13's doing."""
        ...

    def entries(self, tenant: str = "a") -> list[AuditEntry]:
        """Every entry stored for the tenant, oldest first, read from storage (not a query)."""
        ...

    def installation_entries(self) -> list[AuditEntry]:
        """Every entry stored in the installation stream, oldest first."""
        ...

    def template(self, name: EmailTemplate, language: Literal["en", "es"]) -> str | None:
        """The template text in that language, or ``None`` if there is none."""
        ...

    async def configure_email(self, configured: bool) -> None:
        """Make email delivery configured or not."""
        ...

    async def invite(self, ctx: TenantContext, email: str) -> str | None:
        """M1's ``createInvitation`` as ``ctx`` (an admin), with M1 sending through this M13: the
        copyable link it returns, or ``None`` when the invitation went by email."""
        ...

    async def sign_up(self, email: str) -> None:
        """M1's ``signUp`` for a new address, with M1 sending its verification mail through this
        M13, arranging admission (sign-up mode, an invitation) however the runner must. No
        credential: the caller has none yet."""
        ...

    async def request_password_reset(self, email: str) -> None:
        """M1's ``requestPasswordReset`` for that address — the self-service path, through
        ``/v1/auth/*``, which forwards no credential."""
        ...

    async def reset_link(self, ctx: TenantContext, email: str) -> str | None:
        """M1's ``createPasswordResetLink`` as ``ctx`` (an admin) for a member of ``ctx``'s tenant
        with that address, arranging the member if the runner needs to: the copyable link, or
        ``None`` when the mail went out. The admin-triggered half of reset mail."""
        ...

    def outbox(self) -> Sequence[QueuedMessage]:
        """Messages queued so far, oldest first."""
        ...

    async def set_health(self, **parts: Any) -> None:
        """Make the modules M13 reads report these ``HealthReport`` parts."""
        ...

    async def export_audit(
        self, ctx: TenantContext, flt: AuditFilter, format: Literal["jsonl", "csv"]
    ) -> str:
        """``exportAuditEntries`` (section 3): the whole file."""
        ...

    # phase 2: alert rules (section 3), M18's stalled purge (section 4), telemetry (section 2)

    async def member(
        self, tenant: str, role: Role, email: str, language: Literal["en", "es"] = "en"
    ) -> TenantContext:
        """A member of ``tenant`` with that role, address and language; a live session of theirs."""
        ...

    async def create_alert_rule(
        self, ctx: TenantContext, condition: str, channel: str, target: Sequence[str]
    ) -> str:
        """``createAlertRule`` as ``ctx``: the new rule's id (``alr_…``)."""
        ...

    async def raise_alert(
        self, tenant: str, condition: str, subject_kind: str, subject_id: str
    ) -> None:
        """What M13 does on consuming that condition's source event in ``tenant`` (section 4): the
        fake calls ``raise_alert``; a real runner writes the event its consumer reads."""
        ...

    async def publish_workflow(self, workflow_id: str, version: int, tenant: str) -> None:
        """Make ``version`` the live published version of workflow ``workflow_id`` in ``tenant``
        (what ``M08.current_published`` answers there), creating the workflow if needed."""
        ...

    async def workflow_runs(self, tenant: str) -> list[tuple[str, int]]:
        """Every workflow run of ``tenant`` M9 holds, oldest first: ``(workflow id, version)``
        each."""
        ...

    async def list_alerts(self, ctx: TenantContext) -> list[dict[str, Any]]:
        """``listAlerts`` as ``ctx``, every page: ``{id, rule_id, condition, subject_kind,
        subject_id}`` each, newest first."""
        ...

    async def purge_stalled(self, attempts: int, last_error: str) -> None:
        """M18 emits ``file.tenant_purge.stalled`` (installation stream); M13 consumes it."""
        ...

    async def telemetry_settings(self) -> dict[str, Any]:
        """``Telemetry.telemetry_settings``, as a service reads it at start."""
        ...

    async def update_telemetry(self, ctx: TenantContext, body: dict[str, Any]) -> dict[str, Any]:
        """``updateTelemetrySettings`` as ``ctx`` with that body, sent as given."""
        ...

    async def telemetry_from(
        self, ctx: TenantContext, attributes: dict[str, Any]
    ) -> list[dict[str, Any]]:
        """Serve one call under ``ctx`` whose instrumentation sets ``attributes`` on its span and
        log record, through the service's own telemetry pipeline; every exported span's, event's
        and log record's attributes, as the exporter received them."""
        ...

    # REAL_ONLY driver steps: the database itself.

    async def db(
        self,
        role: str,
        statement: str,
        params: dict[str, Any] | None = None,
        *,
        ctx: TenantContext | None = None,
    ) -> list[tuple[Any, ...]]:
        """Run one statement as ``role`` (scoped to ``ctx``'s credential when given) and return its
        rows. Raises ``DbRefused`` when the database refuses it."""
        ...

    async def file_link(self, tenant: str) -> "LinkScope":
        """M18 issues a ``PUT`` link for a pending file of ``tenant`` and redeems it: the link's
        ``file_link`` credential, the file, and the actor of the credential that issued the link."""
        ...

    async def m18_link_owner(self) -> str:
        """The role that owns ``oaf.complete_link_upload`` (A102), the one caller A104 admits."""
        ...

    async def traced_call(self) -> list[dict[str, Any]]:
        """One public request that makes an internal call to another service: every exported span,
        each as ``{service, trace_id, span_id, parent_span_id}``."""
        ...

    async def sql_as_application_role(
        self, ctx: TenantContext | None, statement: str
    ) -> str | None:
        """Run ``statement`` as the application role under ``ctx``: the SQLSTATE if refused, else
        None."""
        ...

    async def record_then_roll_back(self, ctx: TenantContext, entry: AuditEntry) -> None:
        """Record ``entry`` in process inside the caller's transaction, then roll it back."""
        ...

    async def queued_email_rows(self) -> list[dict[str, Any]]:
        """The ``outgoing_email`` rows, every column, as stored."""
        ...

    async def deliver_queued_email(self) -> None:
        """Send every queued message (to a test mailbox)."""
        ...

    async def configure_email_delivery(self, ctx: TenantContext, credential: SecretStr) -> None:
        """``configureEmailDelivery`` as the operator, with an SMTP credential."""
        ...

    # --- phase 4: chat and email approvals (R16) and chat adapters (P4S-31) -----------------------

    async def advance(self, delta: timedelta) -> None: ...
    async def owned_pending_action(self, tenant: str) -> tuple[TenantContext, str]:
        """A run of ``tenant`` and an open pending action that run owns (M9 creates it; the fake
        binds it, ``FakeIdentity.bind_pending_action``): the run's context and the action id
        (oaf-kernel#231)."""
        ...

    async def notify(
        self, ctx: TenantContext, pending_action_id: str, user_ids: Sequence[str]
    ) -> None:
        """``notify_pending_action`` with a planted summary, under ``ctx``."""
        ...

    def link_for(self, pending_action_id: str, user_id: str) -> SecretStr:
        """The ``approval_link`` credential sent to that recipient (section 6 ``fake.link_for``;
        the real harness reads it from the delivered message)."""
        ...

    async def link_context(self, link: SecretStr) -> TenantContext:
        """The context M1 resolves the link's credential to."""
        ...

    async def answer_with_link(
        self, link: SecretStr, pending_action_id: str, operation: str = "approvePendingAction"
    ) -> bool:
        """M9's ``approvePendingAction`` (or ``rejectPendingAction``) presenting the link: whether
        M1 admitted it. An admitted answer is recorded by M9, so the action is answered."""
        ...

    async def set_role(self, tenant: str, member: TenantContext, role: Role | None) -> None:
        """The member's role in ``tenant`` changes; ``None`` removes them."""
        ...

    def stored_rows(self) -> str:
        """Every phase 4 row M13 holds, as text."""
        ...

    async def configure_mattermost(
        self, ctx: TenantContext, server_url: str, bot_token: str | None
    ) -> dict[str, Any]: ...
    async def get_mattermost(self, ctx: TenantContext) -> dict[str, Any]: ...
    async def configure_telegram(self, ctx: TenantContext, bot_token: str) -> dict[str, Any]: ...
    async def get_telegram(self, ctx: TenantContext) -> dict[str, Any]: ...
    async def reject_chat_token(self, token: str) -> None:
        """The chat service refuses this token at the configuration check."""
        ...

    async def add_channel(
        self, ctx: TenantContext, kind: ChatChannelKind, address: str
    ) -> NotificationChannel: ...
    async def verify_channel(
        self, ctx: TenantContext, channel_id: str, code: str
    ) -> NotificationChannel: ...
    def chat_messages(self, address: str) -> list[str]:
        """Every message a chat adapter sent to ``address``, oldest first."""
        ...

    def emails_to(self, user_id: str) -> list[str]:
        """Every pending-action email sent to that user, as delivered, oldest first."""
        ...

    def chat_requests(self) -> list[tuple[str, str]]:
        """Every request an adapter made with a token: ``(url, token)``."""
        ...

    def m13_log(self) -> str:
        """Everything M13 logged."""
        ...

    def chat_secret_ids(self) -> list[str]:
        """The M3 secret ids the chat adapters hold."""
        ...

    async def seed_usage(
        self,
        ctx: TenantContext,
        *,
        version: str,
        label_agent_version: str,
        input_tokens: int,
        kind: Literal["workflow", "agent"] = "workflow",
    ) -> str:
        """Have M4 store one usage record in ctx's tenant: its trusted ``version_ref`` is the
        ``kind`` version (a workflow's, or from phase 3 an agent's) the label ``version`` maps to,
        plus the box's untrusted version label. Returns that ``version_ref``."""
        ...

    async def get_usage(
        self, ctx: TenantContext, group_by: Literal["provider", "agent", "workflow", "day"]
    ) -> list[dict[str, Any]]:
        """``getUsage`` (section 3), every page: rows of ``{key, calls, input_tokens, …}``."""
        ...


class DbRefused(Exception):
    """A database statement refused (a missing privilege or a definer's own check)."""


class LinkScope(Protocol):
    """A redeemed ``file_link`` credential and what it names (M01 A98 ``oaf.current_file_link``)."""

    ctx: TenantContext
    file_id: str
    issuer: Actor


LINK_AUDIT = "SELECT m13_observability.record_link_audit(:action)"


def _link_entries(harness: "M13ObservabilityHarness", action: str) -> list[AuditEntry]:
    return [e for e in harness.entries("a") if e.action == action]


def _span_attribute_keys(exported: Sequence[dict[str, Any]]) -> set[str]:
    return {key for attributes in exported for key in attributes}


def _entry(ctx: TenantContext, **overrides: Any) -> AuditEntry:
    """A tenant entry that matches ``ctx`` in every field M13 checks."""
    values: dict[str, Any] = {
        "tenant_id": ctx.tenant_id,
        "actor": ctx.actor,
        "source": ctx.source,
        "action": "agent.updated",
        "target_kind": "agent",
        "target_id": new_id("agt"),
        "before": None,
        "after": None,
        "at": datetime.now(UTC),
        "request_id": ctx.request_id,
    }
    values.update(overrides)
    return AuditEntry(**values)


def _installation_entry(actor: Actor, source: Any, action: str) -> AuditEntry:
    return AuditEntry(
        scope="installation",
        tenant_id=None,
        actor=actor,
        source=source,
        action=action,
        target_kind="installation",
        target_id="installation",
        before=None,
        after=None,
        at=datetime.now(UTC),
        request_id=new_id("req"),
    )


async def _all_records(
    audit: AuditLog, ctx: TenantContext, flt: AuditFilter, limit: int = 2
) -> list[AuditRecord]:
    records: list[AuditRecord] = []
    cursor: str | None = None
    for _ in range(100):
        page = await audit.query_audit(ctx, flt, PageParams(limit=limit, cursor=cursor))
        records.extend(page.items)
        cursor = page.next_cursor
        if cursor is None:
            return records
    raise AssertionError("query_audit never stopped paging")


# --- phase 4 (R16, P4S-31) -----------------------------------------------------------------------

_CODE = re.compile(r"\b(\d{6})\b")


def _code(harness: "M13ObservabilityHarness", address: str) -> str:
    """The newest one-time code sent to ``address``."""
    for text in reversed(harness.chat_messages(address)):
        found = _CODE.search(text)
        if found:
            return found.group(1)
    raise AssertionError(f"no code was sent to {address}")


def _wrong(code: str) -> str:
    return f"{(int(code) + 1) % 1_000_000:06d}"


class _Phase4:
    """The phase 4 names, mixed into ``M13ObservabilitySuite``."""

    async def _two_recipients(
        self, harness: "M13ObservabilityHarness"
    ) -> tuple[TenantContext, TenantContext, TenantContext, str]:
        """The run that owns a pending action, two builders who may answer, and the action id,
        sent to both (oaf-kernel#231: only the owning run notifies)."""
        caller, action = await harness.owned_pending_action("a")
        ana = await harness.member("a", "builder", f"{new_id('usr')}@example.test")
        bo = await harness.member("a", "builder", f"{new_id('usr')}@example.test")
        await harness.notify(caller, action, [ana.actor.id, bo.actor.id])
        return caller, ana, bo, action

    async def _notify_code(
        self, harness: "M13ObservabilityHarness", ctx: TenantContext, action: str, user: str
    ) -> str | None:
        try:
            await harness.notify(ctx, action, [user])
        except ApiError as refused:
            return refused.code
        return None

    async def test_notify_pending_action_admitted_for_the_owning_run(
        self, harness: "M13ObservabilityHarness"
    ) -> None:
        run, action = await harness.owned_pending_action("a")
        ana = await harness.member("a", "builder", f"{new_id('usr')}@example.test")
        assert await self._notify_code(harness, run, action, ana.actor.id) is None
        [email] = harness.emails_to(ana.actor.id)
        link = harness.link_for(action, ana.actor.id)
        assert link.get_secret_value() in email
        assert (await harness.link_context(link)).actor.id == ana.actor.id

    async def test_notify_pending_action_refused_for_a_run_that_does_not_own_the_action(
        self, harness: "M13ObservabilityHarness"
    ) -> None:
        owner, action = await harness.owned_pending_action("a")
        other_run, _ = await harness.owned_pending_action("a")  # owns another action, not this
        stranger_run = await harness.context("a", "run")  # owns nothing
        ana = await harness.member("a", "builder", f"{new_id('usr')}@example.test")
        for run in (other_run, stranger_run):
            assert await self._notify_code(harness, run, action, ana.actor.id) == "auth.forbidden"
        # Nor a person's credential, not even an admin's: only the run that owns the action.
        admin = await harness.member("a", "admin", f"{new_id('usr')}@example.test")
        assert await self._notify_code(harness, admin, action, ana.actor.id) in (
            "auth.forbidden",
            "auth.credential_kind_not_accepted",
        )
        assert harness.emails_to(ana.actor.id) == []
        # The control: the owning run is admitted on the same action and recipient.
        assert await self._notify_code(harness, owner, action, ana.actor.id) is None
        assert len(harness.emails_to(ana.actor.id)) == 1

    async def test_notify_pending_action_refused_for_another_tenants_run(
        self, harness: "M13ObservabilityHarness"
    ) -> None:
        owner, action = await harness.owned_pending_action("a")
        theirs, _ = await harness.owned_pending_action("b")
        ana = await harness.member("a", "builder", f"{new_id('usr')}@example.test")
        assert await self._notify_code(harness, theirs, action, ana.actor.id) == "auth.forbidden"
        assert harness.emails_to(ana.actor.id) == []
        assert await self._notify_code(harness, owner, action, ana.actor.id) is None
        assert len(harness.emails_to(ana.actor.id)) == 1

    async def test_notification_link_single_use(self, harness: "M13ObservabilityHarness") -> None:
        _, ana, _, action = await self._two_recipients(harness)
        link = harness.link_for(action, ana.actor.id)
        assert await harness.answer_with_link(link, action, "approvePendingAction")
        assert not await harness.answer_with_link(link, action, "approvePendingAction")
        assert not await harness.answer_with_link(link, action, "rejectPendingAction")

    async def test_notification_link_bound_to_recipient(
        self, harness: "M13ObservabilityHarness"
    ) -> None:
        caller, ana, bo, action = await self._two_recipients(harness)
        ana_link, bo_link = (
            harness.link_for(action, ana.actor.id),
            harness.link_for(action, bo.actor.id),
        )
        assert ana_link.get_secret_value() != bo_link.get_secret_value()
        # Each link answers as its own recipient, and for its own pending action only.
        assert (await harness.link_context(ana_link)).actor.id == ana.actor.id
        assert (await harness.link_context(bo_link)).actor.id == bo.actor.id
        other_run, other = await harness.owned_pending_action("a")
        await harness.notify(other_run, other, [bo.actor.id])
        assert not await harness.answer_with_link(ana_link, other)
        assert await harness.answer_with_link(ana_link, action)
        # A link dies once its action is answered (oaf-api#495, oaf-kernel#231): Ana answered,
        # so Bo's own link is refused too, for approve and for reject.
        assert not await harness.answer_with_link(bo_link, action, "rejectPendingAction")
        assert not await harness.answer_with_link(bo_link, action, "approvePendingAction")
        # The control: Bo's link to the action nobody has answered still answers it.
        assert await harness.answer_with_link(harness.link_for(other, bo.actor.id), other)

    async def test_notification_link_refused_when_recipient_lost_permission(
        self, harness: "M13ObservabilityHarness"
    ) -> None:
        _, ana, bo, action = await self._two_recipients(harness)
        await harness.set_role("a", ana, "viewer")
        assert not await harness.answer_with_link(harness.link_for(action, ana.actor.id), action)
        await harness.set_role("a", bo, None)
        assert not await harness.answer_with_link(harness.link_for(action, bo.actor.id), action)

    async def test_notification_link_expires(self, harness: "M13ObservabilityHarness") -> None:
        # Two actions, so the late refusal is the expiry's and not "already answered".
        _, ana, bo, action = await self._two_recipients(harness)
        caller, later = await harness.owned_pending_action("a")
        await harness.notify(caller, later, [ana.actor.id])
        await harness.advance(timedelta(hours=23, minutes=59))
        assert await harness.answer_with_link(harness.link_for(action, bo.actor.id), action)
        await harness.advance(timedelta(minutes=1, seconds=1))
        assert not await harness.answer_with_link(harness.link_for(later, ana.actor.id), later)

    async def test_no_link_token_or_hash_stored_by_m13(
        self, harness: "M13ObservabilityHarness"
    ) -> None:
        _, ana, bo, action = await self._two_recipients(harness)
        rows = harness.stored_rows()
        assert action in rows  # the deliveries are there: the check is reading real rows
        for user in (ana, bo):
            value = harness.link_for(action, user.actor.id).get_secret_value()
            assert value not in rows
            assert hashlib.sha256(value.encode()).hexdigest() not in rows

    async def test_approval_link_answer_audited_under_its_credential(
        self, harness: "M13ObservabilityHarness"
    ) -> None:
        _, ana, _, action = await self._two_recipients(harness)
        link_ctx = await harness.link_context(harness.link_for(action, ana.actor.id))
        assert link_ctx.credential == "approval_link"
        entry = _entry(
            link_ctx,
            action="pending_action.approved",
            target_kind="pending_action",
            target_id=action,
        )
        await harness.audit.record_audit(link_ctx, entry)
        [stored] = [e for e in harness.entries("a") if e.action == "pending_action.approved"]
        assert (stored.actor.kind, stored.actor.id, stored.source) == ("user", ana.actor.id, "ui")
        # The link's context, not another one: a session's actor under the link is refused.
        with pytest.raises(ApiError) as mismatch:
            await harness.audit.record_audit(
                link_ctx, _entry(link_ctx, actor=Actor(kind="user", id="usr_x"))
            )
        assert mismatch.value.code == "audit.context_mismatch"

    # --- chat adapters and channel verification ---------------------------------------------------

    async def _mattermost(self, harness: "M13ObservabilityHarness") -> TenantContext:
        admin = await harness.member("a", "admin", f"{new_id('usr')}@example.test")
        await harness.configure_mattermost(admin, "https://chat-a.example", "PLANTED-MM-TOKEN-1")
        return admin

    async def test_channel_kind_unavailable_until_adapter_configured(
        self, harness: "M13ObservabilityHarness"
    ) -> None:
        user = await harness.member("a", "builder", f"{new_id('usr')}@example.test")
        for kind, address in (("mattermost", "ana"), ("telegram", "1001")):
            with pytest.raises(ApiError) as off:
                await harness.add_channel(user, cast(ChatChannelKind, kind), address)
            assert off.value.code == "notify.channel_kind_unavailable"
        assert harness.chat_messages("ana") == [] and harness.chat_messages("1001") == []
        await self._mattermost(harness)
        await harness.configure_telegram(await harness.operator_context(), "PLANTED-TG-TOKEN")
        assert (await harness.add_channel(user, "mattermost", "ana")).verified_at is None
        assert (await harness.add_channel(user, "telegram", "1001")).verified_at is None

    async def test_channel_unverified_receives_nothing(
        self, harness: "M13ObservabilityHarness"
    ) -> None:
        await self._mattermost(harness)
        ana = await harness.member("a", "builder", f"{new_id('usr')}@example.test")
        channel = await harness.add_channel(ana, "mattermost", "ana")
        assert len(harness.chat_messages("ana")) == 1  # its own code, and only that
        code = _code(harness, "ana")
        first_run, first = await harness.owned_pending_action("a")
        await harness.notify(first_run, first, [ana.actor.id])
        assert len(harness.chat_messages("ana")) == 1  # unverified: the approval went elsewhere
        await harness.verify_channel(ana, channel.id, code)
        run, verified_action = await harness.owned_pending_action("a")
        await harness.notify(run, verified_action, [ana.actor.id])
        assert len(harness.chat_messages("ana")) == 2
        # The approval link itself travels: in the chat message and in the email.
        token = harness.link_for(verified_action, ana.actor.id).get_secret_value()
        assert token in harness.chat_messages("ana")[-1]
        assert token in harness.emails_to(ana.actor.id)[-1]

    async def test_channel_verification_code_single_use_and_expires(
        self, harness: "M13ObservabilityHarness"
    ) -> None:
        await self._mattermost(harness)
        ana = await harness.member("a", "builder", f"{new_id('usr')}@example.test")
        # A right code verifies once; the same code again is spent.
        first = await harness.add_channel(ana, "mattermost", "ana")
        code = _code(harness, "ana")
        with pytest.raises(ApiError) as wrong:
            await harness.verify_channel(ana, first.id, _wrong(code))
        assert wrong.value.code == "notify.verification_failed"
        assert (await harness.verify_channel(ana, first.id, code)).verified_at is not None
        with pytest.raises(ApiError) as spent:
            await harness.verify_channel(ana, first.id, code)
        assert spent.value.code == "notify.verification_expired"
        # Ten minutes, then expired, even for the right code.
        late = await harness.add_channel(ana, "mattermost", "ana-late")
        late_code = _code(harness, "ana-late")
        await harness.advance(VERIFICATION_CODE_LIFETIME + timedelta(seconds=1))
        with pytest.raises(ApiError) as expired:
            await harness.verify_channel(ana, late.id, late_code)
        assert expired.value.code == "notify.verification_expired"
        # The fifth wrong attempt ends the code; the right one after it is refused too.
        tries = await harness.add_channel(ana, "mattermost", "ana-tries")
        tries_code = _code(harness, "ana-tries")
        for attempt in range(1, VERIFICATION_MAX_ATTEMPTS + 1):
            with pytest.raises(ApiError) as bad:
                await harness.verify_channel(ana, tries.id, _wrong(tries_code))
            expected = (
                "notify.verification_expired"
                if attempt == VERIFICATION_MAX_ATTEMPTS
                else "notify.verification_failed"
            )
            assert bad.value.code == expected, attempt
        with pytest.raises(ApiError) as after:
            await harness.verify_channel(ana, tries.id, tries_code)
        assert after.value.code == "notify.verification_expired"

    async def test_verification_codes_rate_limited(
        self, harness: "M13ObservabilityHarness"
    ) -> None:
        await self._mattermost(harness)
        ana = await harness.member("a", "builder", f"{new_id('usr')}@example.test")
        for _ in range(VERIFICATION_CODES_PER_CHANNEL_PER_HOUR):
            await harness.add_channel(ana, "mattermost", "ana")
        with pytest.raises(ApiError) as per_channel:
            await harness.add_channel(ana, "mattermost", "ana")
        assert per_channel.value.code == "notify.verification_rate_limited"
        # Per channel is per address: another user cannot ask that address for a fourth code.
        bo = await harness.member("a", "builder", f"{new_id('usr')}@example.test")
        with pytest.raises(ApiError) as other_user:
            await harness.add_channel(bo, "mattermost", "ana")
        assert other_user.value.code == "notify.verification_rate_limited"
        assert len(harness.chat_messages("ana")) == VERIFICATION_CODES_PER_CHANNEL_PER_HOUR
        sent = VERIFICATION_CODES_PER_CHANNEL_PER_HOUR
        n = 0
        while sent < VERIFICATION_CODES_PER_USER_PER_HOUR:
            await harness.add_channel(ana, "mattermost", f"ana-{n}")
            sent, n = sent + 1, n + 1
        with pytest.raises(ApiError) as per_user:
            await harness.add_channel(ana, "mattermost", "ana-one-more")
        assert per_user.value.code == "notify.verification_rate_limited"
        assert harness.chat_messages("ana-one-more") == []
        await harness.advance(timedelta(hours=1, seconds=1))
        await harness.add_channel(ana, "mattermost", "ana-one-more")
        assert len(harness.chat_messages("ana-one-more")) == 1

    async def test_mattermost_url_change_requires_new_token_and_discards_old(
        self, harness: "M13ObservabilityHarness"
    ) -> None:
        admin = await self._mattermost(harness)
        [old_secret] = harness.chat_secret_ids()
        with pytest.raises(ApiError) as no_token:
            await harness.configure_mattermost(admin, "https://chat-b.example", None)
        assert no_token.value.code == "notify.chat_settings_invalid"
        unchanged = await harness.get_mattermost(admin)
        assert unchanged["server_url"] == "https://chat-a.example"
        assert harness.chat_secret_ids() == [old_secret]
        # Same URL, no token: kept as it is.
        await harness.configure_mattermost(admin, "https://chat-a.example", None)
        assert harness.chat_secret_ids() == [old_secret]
        moved = await harness.configure_mattermost(
            admin, "https://chat-b.example", "PLANTED-MM-TOKEN-2"
        )
        assert moved["server_url"] == "https://chat-b.example"
        assert old_secret not in harness.chat_secret_ids()
        assert len(harness.chat_secret_ids()) == 1
        # A token the service refuses is not stored, and nothing changes.
        await harness.reject_chat_token("PLANTED-MM-BAD")
        with pytest.raises(ApiError) as refused:
            await harness.configure_mattermost(admin, "https://chat-c.example", "PLANTED-MM-BAD")
        assert refused.value.code == "notify.chat_settings_invalid"
        assert (await harness.get_mattermost(admin))["server_url"] == "https://chat-b.example"

    async def test_mattermost_token_only_sent_to_its_saved_url(
        self, harness: "M13ObservabilityHarness"
    ) -> None:
        admin = await self._mattermost(harness)
        ana = await harness.member("a", "builder", f"{new_id('usr')}@example.test")
        await harness.add_channel(ana, "mattermost", "ana")
        await harness.configure_mattermost(admin, "https://chat-b.example", "PLANTED-MM-TOKEN-2")
        await harness.add_channel(ana, "mattermost", "ana-b")
        requests = harness.chat_requests()
        assert requests  # the check reads real traffic
        for url, token in requests:
            expected = {
                "PLANTED-MM-TOKEN-1": "https://chat-a.example",
                "PLANTED-MM-TOKEN-2": "https://chat-b.example",
            }[token]
            assert url == expected, (url, token)

    async def test_mattermost_token_never_returned_or_logged(
        self, harness: "M13ObservabilityHarness"
    ) -> None:
        admin = await harness.member("a", "admin", f"{new_id('usr')}@example.test")
        configured = await harness.configure_mattermost(
            admin, "https://chat-a.example", "PLANTED-MM-TOKEN-1"
        )
        read = await harness.get_mattermost(admin)
        ana = await harness.member("a", "builder", f"{new_id('usr')}@example.test")
        await harness.add_channel(ana, "mattermost", "ana")
        for shown in (repr(configured), repr(read), harness.m13_log(), harness.stored_rows()):
            assert "PLANTED-MM-TOKEN-1" not in shown
        assert configured["configured"] is True and set(read) == {
            "server_url",
            "configured",
            "configured_at",
        }
        # Only an admin manages it.
        builder = await harness.member("a", "builder", f"{new_id('usr')}@example.test")
        with pytest.raises(ApiError) as forbidden:
            await harness.get_mattermost(builder)
        assert forbidden.value.code == "auth.forbidden"

    async def test_telegram_adapter_operator_only(self, harness: "M13ObservabilityHarness") -> None:
        owner = await harness.member("a", "owner", f"{new_id('usr')}@example.test")
        with pytest.raises(ApiError) as configure:
            await harness.configure_telegram(owner, "PLANTED-TG-TOKEN")
        assert configure.value.code == "auth.operator_required"
        with pytest.raises(ApiError) as read_back:
            await harness.get_telegram(owner)
        assert read_back.value.code == "auth.operator_required"
        operator = await harness.operator_context()
        configured = await harness.configure_telegram(operator, "PLANTED-TG-TOKEN")
        read = await harness.get_telegram(operator)
        assert configured["configured"] is True
        for shown in (repr(configured), repr(read), harness.m13_log()):
            assert "PLANTED-TG-TOKEN" not in shown


@register_suite
class M13ObservabilitySuite(_Phase4, ContractSuite):
    async def test_audit_entry_has_the_standard_shape(
        self, harness: M13ObservabilityHarness
    ) -> None:
        ctx = await harness.context("a", "session", "admin")
        at = datetime(2026, 10, 31, 9, 30, tzinfo=timezone(timedelta(hours=-3)))
        sent = _entry(ctx, before={"name": "old"}, after={"name": "new"}, at=at)
        await harness.audit.record_audit(ctx, sent)

        page = await harness.audit.query_audit(ctx, AuditFilter(), PageParams())
        [record] = [r for r in page.items if r.entry.target_id == sent.target_id]
        assert record.id.startswith("aud_")
        stored = record.entry
        assert stored.model_dump(exclude={"at"}) == sent.model_dump(exclude={"at"})
        assert stored.at == at and stored.at.utcoffset() == timedelta(0)
        assert harness.entries("a")[-1].model_dump() == stored.model_dump()

    async def test_platform_health_warns_on_signup_key_pending_over_five_minutes(
        self, harness: M13ObservabilityHarness
    ) -> None:
        op = await harness.operator_context()
        await harness.set_health(signup_keys_pending=0)
        quiet = await harness.health.platform_health(op)
        assert quiet.signup_keys_pending == 0 and "health.signup_key_pending" not in quiet.warnings

        await harness.set_health(signup_keys_pending=2)
        report = await harness.health.platform_health(op)
        assert report.signup_keys_pending == 2 and "health.signup_key_pending" in report.warnings

    async def test_secret_change_logged_without_value(
        self, harness: M13ObservabilityHarness
    ) -> None:
        secret_id = new_id("sec")
        await harness.audit_secret_change(secret_id, before={"api_key": "sk-PLANT"})
        e = harness.entries()[-1]
        assert (e.target_kind, e.target_id) == ("secret", secret_id)
        assert "sk-PLANT" not in e.model_dump_json()

    async def test_entry_with_secret_value_refused(self, harness: M13ObservabilityHarness) -> None:
        ctx = await harness.context("a", "session", "admin")
        good = _entry(ctx)
        await harness.audit.record_audit(ctx, good)

        bad = _entry(ctx, action="secret.read", target_kind="secret", target_id=new_id("sec"))
        # Set past the validator, as a careless caller would.
        bad.after = {"value": SecretStr("sk-PLANT")}
        try:
            await harness.audit.record_audit(ctx, bad)
        except Exception as raised:  # a programming error: no M13 code
            if isinstance(raised, ApiError):
                assert (raised.code, raised.status) == ("platform.internal", 500)
        else:
            raise AssertionError("an entry holding a secret value was accepted")

        stored = harness.entries("a")
        assert [e.target_id for e in stored] == [good.target_id]
        assert all("sk-PLANT" not in e.model_dump_json() for e in stored)

    async def test_tenant_admin_cannot_edit_or_delete_entry(
        self, harness: M13ObservabilityHarness
    ) -> None:
        ctx = await harness.context("a", "session", "admin")
        await harness.audit.record_audit(ctx, _entry(ctx))
        table = "m13_observability.audit_entries"
        update = f"UPDATE {table} SET action = 'tampered'"
        assert await harness.sql_as_application_role(ctx, update) == "42501"
        assert await harness.sql_as_application_role(ctx, f"DELETE FROM {table}") == "42501"
        assert [e.action for e in harness.entries("a")] == ["agent.updated"]

    async def test_audit_readable_by_owner_and_admin_only(
        self, harness: M13ObservabilityHarness
    ) -> None:
        writer = await harness.context("a", "session", "admin")
        sent = _entry(writer)
        await harness.audit.record_audit(writer, sent)

        allowed: tuple[tuple[CredentialKind, Role], ...] = (
            ("session", "owner"),
            ("session", "admin"),
            ("api_key", "admin"),
        )
        for kind, role in allowed:
            ctx = await harness.context("a", kind, role)
            page = await harness.audit.query_audit(ctx, AuditFilter(), PageParams())
            assert [r.entry.target_id for r in page.items] == [sent.target_id], (kind, role)

        refused_roles: tuple[Role, ...] = ("builder", "operator", "viewer")
        for role in refused_roles:
            ctx = await harness.context("a", "session", role)
            with pytest.raises(ApiError) as refused:
                await harness.audit.query_audit(ctx, AuditFilter(), PageParams())
            assert refused.value.code == "auth.forbidden", role

    async def test_audit_entry_for_other_tenant_refused(
        self, harness: M13ObservabilityHarness
    ) -> None:
        ca = await harness.context("a", "session", "admin")
        cb = await harness.context("b", "session", "admin")
        in_a, in_b = _entry(ca), _entry(cb)
        await harness.audit.record_audit(ca, in_a)
        await harness.audit.record_audit(cb, in_b)

        with pytest.raises(ApiError) as refused:
            await harness.audit.record_audit(ca, _entry(ca, tenant_id=cb.tenant_id))
        assert refused.value.code == "audit.tenant_mismatch"
        assert [e.target_id for e in harness.entries("a")] == [in_a.target_id]
        assert [e.target_id for e in harness.entries("b")] == [in_b.target_id]

    async def test_installation_entry_to_record_audit_refused_and_nothing_written(
        self, harness: M13ObservabilityHarness
    ) -> None:
        ca = await harness.context("a", "session", "admin")
        op = await harness.operator_context()
        before_a = list(harness.entries("a"))
        before_inst = list(harness.installation_entries())
        wrong = _installation_entry(ca.actor, ca.source, "key.rotated")
        with pytest.raises(ApiError) as refused:
            await harness.audit.record_audit(ca, wrong)
        assert refused.value.code == "audit.scope_mismatch"
        with pytest.raises(ApiError) as refused:
            await harness.audit.record_audit(op, wrong)
        assert refused.value.code == "audit.scope_mismatch"
        assert harness.entries("a") == before_a
        assert harness.installation_entries() == before_inst

    async def test_tenant_entry_to_record_installation_audit_refused_and_nothing_written(
        self, harness: M13ObservabilityHarness
    ) -> None:
        ca = await harness.context("a", "session", "admin")
        op = await harness.operator_context()
        before_a = list(harness.entries("a"))
        before_inst = list(harness.installation_entries())
        wrong = _entry(ca)
        for call_ctx in (None, op, ca):
            with pytest.raises(ApiError) as refused:
                await harness.audit.record_installation_audit(call_ctx, wrong)
            assert refused.value.code == "audit.scope_mismatch"
        assert harness.installation_entries() == before_inst
        assert harness.entries("a") == before_a

    async def test_source_and_actor_must_match_call_context(
        self, harness: M13ObservabilityHarness
    ) -> None:
        # A job (background work) records its own entry: it can label it only as the job.
        job = await harness.context("a", "job")
        good = _entry(job)
        await harness.audit.record_audit(job, good)
        [stored] = harness.entries("a")
        assert (stored.source, stored.actor) == (job.source, job.actor)

        relabelled = "ui" if job.source != "ui" else "api_key"
        for wrong in (
            _entry(job, source=relabelled),
            _entry(job, actor=Actor(kind="user", id=new_id("usr"))),
        ):
            with pytest.raises(ApiError) as refused:
                await harness.audit.record_audit(job, wrong)
            assert refused.value.code == "audit.context_mismatch"
        assert [e.target_id for e in harness.entries("a")] == [good.target_id]

    async def test_installation_audit_unreadable_except_through_operator_definer(
        self, harness: M13ObservabilityHarness
    ) -> None:
        op = await harness.operator_context()
        owner = await harness.context("a", "session", "owner")
        await harness.audit.record_installation_audit(
            op, _installation_entry(op.actor, op.source, "email_delivery.configured")
        )
        table = "m13_observability.installation_audit"
        definer = "SELECT * FROM m13_observability.list_installation_audit(50, NULL)"
        for ctx in (op, owner):
            assert await harness.sql_as_application_role(ctx, f"SELECT * FROM {table}") == "42501"
            for verb in (f"UPDATE {table} SET action = 'x'", f"DELETE FROM {table}"):
                assert await harness.sql_as_application_role(ctx, verb) == "42501"
        assert await harness.sql_as_application_role(owner, definer) is not None
        assert await harness.sql_as_application_role(op, definer) is None

    async def test_queued_email_holds_no_link_token_in_clear(
        self, harness: M13ObservabilityHarness
    ) -> None:
        token = "tok-PLANT-0123456789"
        await harness.configure_email(True)
        # Self-service reset forwards no credential, so it is the untenanted sender's path.
        await harness.email.send_untenanted_email(
            "password_reset", "ana@example.test", "en", {"link": f"https://x.test/r#{token}"}
        )
        [row] = await harness.queued_email_rows()
        assert token not in repr(row) and row["sealed_link"] is not None

        await harness.deliver_queued_email()
        [row] = await harness.queued_email_rows()
        assert row["state"] == "sent" and row["sealed_link"] is None
        assert any(token in m.body for m in harness.outbox())  # the recipient did get the link

    async def test_usage_grouped_by_workflow_through_version_ref(
        self, harness: M13ObservabilityHarness
    ) -> None:
        ctx = await harness.context("a", "session", "admin")
        # The box labels every call with the same version; the broker's version_ref disagrees.
        refs = [
            await harness.seed_usage(
                ctx, version=label, label_agent_version="box-says-v1", input_tokens=tokens
            )
            for label, tokens in (("first", 10), ("first", 5), ("second", 7))
        ]
        first, second = refs[0], refs[2]
        assert refs[1] == first and first != second
        rows = {row["key"]: row for row in await harness.get_usage(ctx, "workflow")}
        assert set(rows) == {first, second}
        assert (rows[first]["calls"], rows[first]["input_tokens"]) == (2, 15)
        assert (rows[second]["calls"], rows[second]["input_tokens"]) == (1, 7)

    async def test_usage_grouped_by_agent_through_version_ref(
        self, harness: M13ObservabilityHarness
    ) -> None:
        ctx = await harness.context("a", "session", "admin")
        # The box labels every call with the same version; the broker's version_ref disagrees.
        refs = [
            await harness.seed_usage(
                ctx,
                version=label,
                label_agent_version="box-says-v1",
                input_tokens=tokens,
                kind="agent",
            )
            for label, tokens in (("first", 10), ("first", 5), ("second", 7))
        ]
        first, second = refs[0], refs[2]
        assert refs[1] == first and first != second
        rows = {row["key"]: row for row in await harness.get_usage(ctx, "agent")}
        assert set(rows) == {first, second}
        assert (rows[first]["calls"], rows[first]["input_tokens"]) == (2, 15)
        assert (rows[second]["calls"], rows[second]["input_tokens"]) == (1, 7)

    async def test_audit_query_never_crosses_tenants(
        self, harness: M13ObservabilityHarness
    ) -> None:
        ca = await harness.context("a", "session", "admin")
        cb = await harness.context("b", "session", "admin")
        mine = [_entry(ca) for _ in range(3)]
        theirs = [_entry(cb) for _ in range(3)]
        for a, b in zip(mine, theirs, strict=True):
            await harness.audit.record_audit(ca, a)
            await harness.audit.record_audit(cb, b)

        seen = await _all_records(harness.audit, ca, AuditFilter(), limit=2)
        assert sorted(r.entry.target_id for r in seen) == sorted(e.target_id for e in mine)
        assert {r.entry.tenant_id for r in seen} == {ca.tenant_id}

        named = AuditFilter(target_id=theirs[0].target_id)
        assert (await harness.audit.query_audit(ca, named, PageParams())).items == []

        first = await harness.audit.query_audit(ca, AuditFilter(), PageParams(limit=1))
        assert first.next_cursor is not None
        with pytest.raises(ApiError) as refused:
            await harness.audit.query_audit(
                cb, AuditFilter(), PageParams(limit=1, cursor=first.next_cursor)
            )
        assert refused.value.code == "request.bad_cursor"

    async def test_installation_audit_accepts_no_credential_from_maintenance(
        self, harness: M13ObservabilityHarness
    ) -> None:
        ca = await harness.context("a", "session", "admin")
        await harness.audit.record_audit(ca, _entry(ca))
        purge = Actor(kind="system", id="m18_purge")
        await harness.audit.record_installation_audit(
            None, _installation_entry(purge, "system", "tenant.purged")
        )
        # Whatever the entry claims, a call with no credential is recorded as the system's.
        await harness.audit.record_installation_audit(
            None, _installation_entry(purge, "ui", "key.rotated")
        )

        stored = {e.action: e for e in harness.installation_entries()}
        assert stored["tenant.purged"].source == "system"
        assert stored["key.rotated"].source == "system"
        assert [e.action for e in harness.entries("a")] == ["agent.updated"]

    async def test_publisher_actions_marked_publisher_in_buyer_log(
        self, harness: M13ObservabilityHarness
    ) -> None:
        publisher = await harness.context("a", "delegation", "admin")
        buyer_admin = await harness.context("a", "session", "admin")
        by_publisher, by_buyer = _entry(publisher), _entry(buyer_admin)
        await harness.audit.record_audit(publisher, by_publisher)
        await harness.audit.record_audit(buyer_admin, by_buyer)

        records = await _all_records(harness.audit, buyer_admin, AuditFilter())
        source = {r.entry.target_id: r.entry.source for r in records}
        assert source == {by_publisher.target_id: "publisher", by_buyer.target_id: "ui"}

    async def test_rolled_back_change_leaves_no_entry(
        self, harness: M13ObservabilityHarness
    ) -> None:
        ctx = await harness.context("a", "session", "admin")
        kept, lost = _entry(ctx), _entry(ctx)
        await harness.audit.record_audit(ctx, kept)
        await harness.record_then_roll_back(ctx, lost)
        assert [e.target_id for e in harness.entries("a")] == [kept.target_id]

    async def test_audit_export_matches_query(self, harness: M13ObservabilityHarness) -> None:
        ca = await harness.context("a", "session", "admin")
        cb = await harness.context("b", "session", "admin")
        for i in range(5):
            await harness.audit.record_audit(ca, _entry(ca, action=f"agent.v{i % 2}"))
        await harness.audit.record_audit(cb, _entry(cb))

        for flt in (AuditFilter(), AuditFilter(action="agent.v1")):
            queried = [r.id for r in await _all_records(harness.audit, ca, flt)]
            assert queried, flt

            jsonl = await harness.export_audit(ca, flt, "jsonl")
            assert [json.loads(line)["id"] for line in jsonl.splitlines()] == queried
            text = await harness.export_audit(ca, flt, "csv")
            assert [row["id"] for row in csv.DictReader(io.StringIO(text))] == queried
            for exported in (jsonl, text):  # the public record carries no tenant id
                assert ca.tenant_id not in exported and cb.tenant_id not in exported

    async def test_invitation_without_email_delivery_returns_link(
        self, harness: M13ObservabilityHarness
    ) -> None:
        admin = await harness.context("a", "session", "admin")

        # Delivery configured: M1 sends the invitation through M13 and returns no link.
        await harness.configure_email(True)
        assert await harness.invite(admin, "ana@example.test") is None
        [mailed] = harness.outbox()
        assert (mailed.to, mailed.template) == ("ana@example.test", "invitation")
        assert "#token=" in mailed.body  # the link travels in the message

        # Not configured: M13 says so, queues nothing, and M1 hands the link to the caller.
        await harness.configure_email(False)
        assert not await harness.email.email_delivery_configured()
        link = await harness.invite(admin, "bea@example.test")
        assert link is not None and "#token=" in link
        assert [m.to for m in harness.outbox()] == ["ana@example.test"]
        direct = await harness.email.send_email(
            admin, "invitation", "bea@example.test", "en", {"link": link}
        )
        assert direct.status == "not_configured"

    async def test_every_email_template_has_en_and_es(
        self, harness: M13ObservabilityHarness
    ) -> None:
        assert set(LATER_PHASE_TEMPLATES) < set(EVERY_TEMPLATE)
        assert len(EVERY_TEMPLATE) == 7 and len(PHASE_1_TEMPLATES) == 5
        for t in PHASE_1_TEMPLATES:
            en, es = harness.template(t, "en"), harness.template(t, "es")
            assert en and es, t
            assert en != es, t  # a copy of the English text is not a Spanish template

    async def test_email_sent_in_recipient_language(self, harness: M13ObservabilityHarness) -> None:
        await harness.configure_email(True)
        params = {"link": "https://oaf.example.test/reset#tok-PLANT"}
        await harness.email.send_untenanted_email("password_reset", "en@example.test", "en", params)
        await harness.email.send_untenanted_email("password_reset", "es@example.test", "es", params)

        by_to = {m.to: m for m in harness.outbox()}
        en, es = by_to["en@example.test"], by_to["es@example.test"]
        assert (en.language, es.language) == ("en", "es")
        assert en.body != es.body
        assert params["link"] in en.body and params["link"] in es.body

    @pytest.mark.parametrize(
        ("sender", "template"),
        [("send_email", "verify_email"), ("send_untenanted_email", "invitation")],
    )
    async def test_each_sender_refuses_a_template_outside_its_own_subset(
        self, harness: M13ObservabilityHarness, sender: str, template: str
    ) -> None:
        """The types forbid this and nothing enforces them at runtime (contract section 6).

        **Outside its own subset**, not *from the other one*: ``password_reset`` is in **both**
        subsets, so it is a violation for neither sender, and a name read the other way would have
        this test pick the overlap and assert a refusal the contract requires not to happen.

        ``UntenantedEmailTemplate`` and ``TenantedEmailTemplate`` are read by a type checker and by
        nothing else, so an implementation that queued ``invitation`` from the untenanted sender
        would let every other test of the split pass while having split nothing. ``verify_email``
        is untenanted-only and ``invitation`` tenanted-only; ``password_reset`` is on both paths and
        is accepted by both, which the test below asserts.

        Two things, and the second is the load-bearing one: the call raises, and **nothing is
        queued**. The exception is deliberately not pinned to a type — section 5 names no code for
        this, so requiring one here would invent contract for a real implementation; over the
        listener the request model answers it with 422 ``request.validation`` before any handler
        runs.
        """
        await harness.configure_email(True)
        admin = await harness.context("a", "session", "admin")
        before = len(harness.outbox())

        refused = False
        try:
            if sender == "send_email":
                await harness.email.send_email(admin, template, "ana@example.test", "en", {})  # type: ignore[arg-type]
            else:
                await harness.email.send_untenanted_email(template, "ana@example.test", "en", {})  # type: ignore[arg-type]
        except Exception:
            refused = True

        assert refused, f"{sender} accepted {template!r}, which is not its to send"
        assert len(harness.outbox()) == before, f"{sender} queued {template!r} before refusing"

    async def test_verification_and_self_service_reset_use_the_untenanted_sender(
        self, harness: M13ObservabilityHarness
    ) -> None:
        """Reset mail is two paths, and what separates them is the credential, not the template
        (contract section 2, amended 2026-11-02).

        Sign-up verification and self-service reset reach M13 through ``/v1/auth/*``, which forwards
        no credential, so they use ``send_untenanted_email`` and carry no tenant. An invitation and
        an admin-triggered reset link are made by somebody holding a ``session`` inside a tenant, so
        they use ``send_email`` and carry that tenant.

        Both halves are asserted. The tenanted one is the half that is easy to get wrong: a caller
        reaching for the untenanted sender under a credential would queue the same message, render
        it the same way and return the same ``SendResult``, and nothing but ``sender`` would differ.

        The whole outbox is asserted in order, rather than looked up by recipient: a path that sent
        twice — once through the wrong sender, then through the right one — would satisfy a lookup
        of the last message per recipient and is a real way to get this wrong. **Which credential**
        the tenanted calls carried is not something the outbox records, so it is not claimed here;
        that the call carries one at all is the adapter's, measured on the listener.
        """
        await harness.configure_email(True)
        admin = await harness.context("a", "session", "admin")

        await harness.sign_up("cris@example.test")
        await harness.request_password_reset("cris@example.test")
        assert await harness.invite(admin, "dani@example.test") is None
        assert await harness.reset_link(admin, "eva@example.test") is None

        assert [(m.to, m.template, m.sender, m.tenant_id) for m in harness.outbox()] == [
            ("cris@example.test", "verify_email", "send_untenanted_email", None),
            ("cris@example.test", "password_reset", "send_untenanted_email", None),
            ("dani@example.test", "invitation", "send_email", admin.tenant_id),
            ("eva@example.test", "password_reset", "send_email", admin.tenant_id),
        ]

    async def test_email_credential_read_through_installation_secret_and_audited(
        self, harness: M13ObservabilityHarness
    ) -> None:
        op = await harness.operator_context()
        await harness.configure_email_delivery(op, SecretStr("smtp-PLANT"))
        await harness.email.send_untenanted_email(
            "verify_email", "ana@example.test", "en", {"link": "https://x.test/v"}
        )
        before = len(harness.installation_entries())
        await harness.deliver_queued_email()

        reads = [e for e in harness.installation_entries()[before:] if e.target_kind == "secret"]
        assert reads, "sending did not audit the read of the delivery credential"
        everything = harness.installation_entries() + harness.entries("a")
        assert all("smtp-PLANT" not in e.model_dump_json() for e in everything)
        assert all("smtp-PLANT" not in repr(row) for row in await harness.queued_email_rows())

    async def test_operator_actions_written_to_installation_stream_only(
        self, harness: M13ObservabilityHarness
    ) -> None:
        op = await harness.operator_context()
        admin = await harness.context("a", "session", "admin")
        tenant_entry = _entry(admin)
        await harness.audit.record_audit(admin, tenant_entry)

        await harness.audit.record_installation_audit(
            op, _installation_entry(op.actor, op.source, "email_delivery.configured")
        )
        assert [e.action for e in harness.installation_entries()] == ["email_delivery.configured"]
        assert [e.target_id for e in harness.entries("a")] == [tenant_entry.target_id]
        visible = await _all_records(harness.audit, admin, AuditFilter())
        assert [r.entry.target_id for r in visible] == [tenant_entry.target_id]

    async def test_platform_health_operator_only_and_free_of_tenant_data(
        self, harness: M13ObservabilityHarness
    ) -> None:
        owner = await harness.context("a", "session", "owner")
        await harness.audit.record_audit(owner, _entry(owner, after={"name": "Acme PLANT"}))

        op = await harness.operator_context()
        report = await harness.health.platform_health(op)
        dumped = report.model_dump_json()
        assert "PLANT" not in dumped and owner.tenant_id not in dumped

        with pytest.raises(ApiError) as refused:
            await harness.health.platform_health(owner)
        assert refused.value.code == "auth.operator_required"

    async def test_health_shows_backup_warning_until_confirmed(
        self, harness: M13ObservabilityHarness
    ) -> None:
        op = await harness.operator_context()
        await harness.set_health(vault={"backup_confirmed": False})
        unconfirmed = await harness.health.platform_health(op)

        await harness.set_health(vault={"backup_confirmed": True})
        confirmed = await harness.health.platform_health(op)

        assert unconfirmed.vault["backup_confirmed"] is False
        assert confirmed.vault["backup_confirmed"] is True
        key = "health.master_key_backup_unconfirmed"
        assert key in unconfirmed.warnings and key not in confirmed.warnings

    # --- phase 2 ----------------------------------------------------------------------------------

    async def test_alert_raised_for_each_condition(self, harness: M13ObservabilityHarness) -> None:
        """Every source of section 4: a failed workflow (M9) and a stopped watcher (M11) from
        phase 2; a connection that needs attention (M5, M3) and a passed soft spend limit (M4) from
        phase 3.

        Each condition raises its own alert on its own subject; one rule for one condition does
        not match the other, so a fake that alerted on every condition alike fails here.

        The subjects are minted rather than written out, because a runner takes a subject only as
        a generated id of the condition's kind: see ``ALERT_SUBJECT_PREFIX``. They are spelled out
        here rather than read from that table so that the two can be checked against each other.
        """
        admin = await harness.context("a", "session", "admin")
        conditions = (
            "workflow_failed",
            "watcher_stopped",
            "connection_needs_attention",
            "soft_spend_limit_passed",
        )
        rules = {
            c: await harness.create_alert_rule(admin, c, "email", ["admin"]) for c in conditions
        }
        workflow, watcher = new_id("wf"), new_id("trg")
        connection, provider = new_id("conn"), new_id("prv")
        await harness.raise_alert("a", "workflow_failed", "workflow", workflow)
        await harness.raise_alert("a", "watcher_stopped", "watcher", watcher)
        await harness.raise_alert("a", "connection_needs_attention", "connection", connection)
        await harness.raise_alert("a", "soft_spend_limit_passed", "provider", provider)

        alerts = await harness.list_alerts(admin)
        raised = {(a["condition"], a["subject_kind"], a["subject_id"]) for a in alerts}
        assert raised == {
            ("workflow_failed", "workflow", workflow),
            ("watcher_stopped", "watcher", watcher),
            ("connection_needs_attention", "connection", connection),
            ("soft_spend_limit_passed", "provider", provider),
        }
        assert {a["condition"]: a["rule_id"] for a in alerts} == rules
        assert all(a["id"].startswith("alt_") for a in alerts)
        # Another tenant's admin sees none of them.
        other = await harness.context("b", "session", "admin")
        assert await harness.list_alerts(other) == []

    async def test_alert_delivered_on_rule_channel(self, harness: M13ObservabilityHarness) -> None:
        """An email rule reaches exactly the members holding its roles, in each one's language,
        with the ``alert`` template on the tenanted sender; a channel not delivered on yet (the
        webhook channel, phase 5) is refused when the rule is made, so no rule exists that would
        silently send nothing.

        The subject is minted here rather than shared with the test above: the 24-hour window is
        keyed by subject, so two tests on one id would suppress each other's delivery on a runner
        that keeps tenant ``"a"`` between tests.
        """
        await harness.configure_email(True)
        admin = await harness.member("a", "admin", "admin@example.test", "es")
        await harness.member("a", "viewer", "viewer@example.test")
        await harness.member("b", "admin", "other@example.test")
        # One thing wrong and one only: a channel not delivered on yet, with a target that is a
        # real role. A target nobody mints would let a runner that reads the target first refuse
        # for that instead, and the assertion below could not tell the two apart. The workflow
        # channel is delivered from phase 4 (glue#372); the webhook channel arrives in phase 5.
        refused = harness.create_alert_rule(admin, "workflow_failed", "webhook", ["admin"])
        with pytest.raises(ApiError) as unavailable:
            await refused
        assert unavailable.value.code == "alert.channel_unavailable"

        await harness.create_alert_rule(admin, "workflow_failed", "email", ["admin"])
        before = len(harness.outbox())
        workflow = new_id("wf")
        await harness.raise_alert("a", "workflow_failed", "workflow", workflow)

        sent = list(harness.outbox())[before:]
        assert [(m.template, m.to, m.language) for m in sent] == [
            ("alert", "admin@example.test", "es")
        ]
        assert sent[0].sender == "send_email" and sent[0].tenant_id == admin.tenant_id
        # Within 24 hours the same subject delivers nothing more.
        await harness.raise_alert("a", "workflow_failed", "workflow", workflow)
        assert len(harness.outbox()) == before + 1

    async def test_alert_delivered_on_workflow_channel(
        self, harness: M13ObservabilityHarness
    ) -> None:
        """glue#372, P4S-40: ``createAlertRule`` accepts ``channel="workflow"`` with a published
        workflow as its target, and a matching ``raise_alert`` starts one run of that workflow's
        current published version in the rule's tenant; a second raise inside the de-duplication
        window starts none.

        A target that is no published workflow of the rule's tenant is refused when the rule is
        made: one that does not exist, and one published only in another tenant."""
        admin = await harness.context("a", "session", "admin")
        workflow, elsewhere = new_id("wf"), new_id("wf")
        await harness.publish_workflow(workflow, 1, "a")
        await harness.publish_workflow(workflow, 2, "a")  # the live version is 2, not 1
        await harness.publish_workflow(elsewhere, 1, "b")
        for target in (new_id("wf"), elsewhere):
            with pytest.raises(ApiError) as unavailable:
                await harness.create_alert_rule(admin, "workflow_failed", "workflow", [target])
            assert unavailable.value.code == "alert.channel_unavailable", target

        await harness.create_alert_rule(admin, "workflow_failed", "workflow", [workflow])
        before_a, before_b = await harness.workflow_runs("a"), await harness.workflow_runs("b")
        subject = new_id("wf")  # its own subject: the window is keyed by it
        await harness.raise_alert("a", "workflow_failed", "workflow", subject)

        assert (await harness.workflow_runs("a"))[len(before_a) :] == [(workflow, 2)]
        assert await harness.workflow_runs("b") == before_b
        # Within the window the same subject starts nothing more.
        await harness.raise_alert("a", "workflow_failed", "workflow", subject)
        assert len(await harness.workflow_runs("a")) == len(before_a) + 1

    async def test_connection_needs_attention_alert_sent_once_for_one_failure(
        self, harness: M13ObservabilityHarness
    ) -> None:
        """One failure can produce both M5's ``tools.connection.needs_attention`` and M3's
        ``vault.secret.mint_failed``; both name the connection, so the de-duplication sends one
        alert (section 4)."""
        await harness.configure_email(True)
        admin = await harness.member("a", "admin", "conn-admin@example.test")
        await harness.create_alert_rule(admin, "connection_needs_attention", "email", ["admin"])
        before = len(harness.outbox())
        connection, other = new_id("conn"), new_id("conn")
        for _ in range(2):  # the two events of the one failure
            await harness.raise_alert("a", "connection_needs_attention", "connection", connection)
        sent = list(harness.outbox())[before:]
        assert [(m.template, m.to) for m in sent] == [("alert", "conn-admin@example.test")]
        alerts = await harness.list_alerts(admin)
        assert [a["subject_id"] for a in alerts] == [connection]
        # Another connection's failure is its own alert.
        await harness.raise_alert("a", "connection_needs_attention", "connection", other)
        assert len(harness.outbox()) == before + 2

    async def test_run_credential_reads_only_its_own_runs_entries_by_request_id(
        self, harness: M13ObservabilityHarness
    ) -> None:
        """M15's undo reads the audited change under the assistant's run credential (R19): only
        entries written under that same run's credential, and only by a request id."""
        run = await harness.context("a", "run")
        other = await harness.context("a", "run")
        admin = await harness.context("a", "session", "admin")
        mine, theirs = _entry(run), _entry(other)
        shared = _entry(admin, request_id=run.request_id)  # a person's entry under the same id
        for ctx, entry in ((run, mine), (other, theirs), (admin, shared)):
            await harness.audit.record_audit(ctx, entry)

        by_mine = AuditFilter(request_id=run.request_id)
        seen = (await harness.audit.query_audit(run, by_mine, PageParams())).items
        assert [r.entry.target_id for r in seen] == [mine.target_id]
        by_theirs = AuditFilter(request_id=other.request_id)
        assert (await harness.audit.query_audit(run, by_theirs, PageParams())).items == []
        # The admin sees both entries of that request id; the run only its own.
        both = (await harness.audit.query_audit(admin, by_mine, PageParams())).items
        assert {r.entry.target_id for r in both} == {mine.target_id, shared.target_id}
        with pytest.raises(ApiError) as unnamed:
            await harness.audit.query_audit(run, AuditFilter(), PageParams())
        assert unnamed.value.code == "audit.request_id_required"

    async def test_stalled_purge_event_raises_platform_health_warning(
        self, harness: M13ObservabilityHarness
    ) -> None:
        op = await harness.operator_context()
        quiet = await harness.health.platform_health(op)
        assert "health.tenant_purge_stalled" not in quiet.warnings
        admin = await harness.context("a", "session", "admin")
        await harness.create_alert_rule(admin, "workflow_failed", "email", ["admin"])

        await harness.purge_stalled(attempts=5, last_error="object store unreachable")

        report = await harness.health.platform_health(op)
        assert "health.tenant_purge_stalled" in report.warnings
        [entry] = [
            e for e in harness.installation_entries() if e.action == "file.tenant_purge.stalled"
        ]
        assert (entry.scope, entry.tenant_id, entry.source) == ("installation", None, "system")
        # Installation scope: no tenant alert rule applies, so no tenant sees an alert for it.
        assert await harness.list_alerts(admin) == []

    async def test_telemetry_settings_hold_no_secret(
        self, harness: M13ObservabilityHarness
    ) -> None:
        """No header secret (section 1, fix round 1): a body carrying one is refused whole, and
        what is stored and served is the endpoint, protocol and switch, plus the allow-list."""
        op = await harness.operator_context()
        good = {"enabled": True, "endpoint": "https://otel.example.test", "protocol": "grpc"}
        served = await harness.update_telemetry(op, good)
        assert {k: served[k] for k in good} == good

        with_secret = {**good, "headers": {"Authorization": "Bearer otel-PLANT"}}
        with pytest.raises(ApiError) as refused:
            await harness.update_telemetry(op, with_secret)
        assert refused.value.code == "telemetry.settings_invalid"

        settings = await harness.telemetry_settings()
        assert set(settings) <= {"enabled", "endpoint", "protocol", "allowed_attributes"}
        assert {k: settings[k] for k in good} == good
        assert "otel-PLANT" not in json.dumps(settings, default=str)

    async def test_telemetry_attributes_within_allow_list(
        self, harness: M13ObservabilityHarness
    ) -> None:
        """Ids, timings and counts only: a tenant name, a prompt and the credential hash set by
        instrumentation never reach the exporter, under any key, while an allowed id does."""
        ctx = await harness.context("a", "run")
        credential_hash = ctx.credential_hash.get_secret_value()
        exported = await harness.telemetry_from(
            ctx,
            {
                "oaf.run_id": "run_planted",
                "oaf.tenant_name": "Acme PLANT",
                "oaf.prompt": "summarise PLANT",
                "oaf.credential_hash": credential_hash,
            },
        )
        assert exported, "the pipeline exported nothing, so nothing was checked"
        assert _span_attribute_keys(exported) <= ALLOWED_ATTRIBUTES
        assert any(a.get("oaf.run_id") == "run_planted" for a in exported)
        dumped = json.dumps(exported, default=str)
        assert "PLANT" not in dumped and credential_hash not in dumped

    async def test_trace_spans_services_with_traceparent(
        self, harness: M13ObservabilityHarness
    ) -> None:
        spans = await harness.traced_call()
        services = {s["service"] for s in spans}
        assert len(services) >= 2, services
        assert len({s["trace_id"] for s in spans}) == 1  # one trace, joined by ``traceparent``
        ids = {s["span_id"] for s in spans}
        roots = [s for s in spans if s["parent_span_id"] is None]
        assert len(roots) == 1
        assert all(s["parent_span_id"] in ids for s in spans if s is not roots[0])

    async def test_record_link_audit_executable_only_by_m18_link_owner(
        self, harness: M13ObservabilityHarness
    ) -> None:
        link = await harness.file_link("a")
        for role in ("oaf_app", "oaf_worker", "oaf_auth", "oaf_files"):
            with pytest.raises(DbRefused):
                await harness.db(role, LINK_AUDIT, {"action": "planted.a"}, ctx=link.ctx)
        assert _link_entries(harness, "planted.a") == []
        owner = await harness.m18_link_owner()
        await harness.db(owner, LINK_AUDIT, {"action": "planted.a"}, ctx=link.ctx)
        assert len(_link_entries(harness, "planted.a")) == 1

    async def test_record_link_audit_records_only_the_bound_file(
        self, harness: M13ObservabilityHarness
    ) -> None:
        mine, other = await harness.file_link("a"), await harness.file_link("a")
        owner = await harness.m18_link_owner()
        await harness.db(owner, LINK_AUDIT, {"action": "planted.f"}, ctx=mine.ctx)
        [entry] = _link_entries(harness, "planted.f")
        assert (entry.target_kind, entry.target_id) == ("file", mine.file_id)
        assert entry.target_id != other.file_id

    async def test_record_link_audit_cannot_record_another_actor(
        self, harness: M13ObservabilityHarness
    ) -> None:
        # One argument, the action: there is no parameter an actor could be passed in.
        signature = await harness.db(
            "oaf_owner",
            "SELECT p.pronargs = 1 AND p.proargtypes[0] = 'text'::regtype "
            "FROM pg_proc p JOIN pg_namespace n "
            "ON n.oid = p.pronamespace "
            "WHERE n.nspname = 'm13_observability' AND p.proname = 'record_link_audit'",
        )
        assert signature == [(True,)]
        link = await harness.file_link("a")
        await harness.db(
            await harness.m18_link_owner(), LINK_AUDIT, {"action": "planted.x"}, ctx=link.ctx
        )
        [entry] = _link_entries(harness, "planted.x")
        assert entry.actor == link.issuer

    async def test_record_link_audit_takes_tenant_from_scope_and_records_issuing_actor_with_source_file_link(  # noqa: E501
        self, harness: M13ObservabilityHarness
    ) -> None:
        link = await harness.file_link("a")
        owner = await harness.m18_link_owner()
        others: list[TenantContext] = [
            await harness.context("a", "session", "admin"),
            await harness.context("a", "api_key", "admin"),
            await harness.context("a", "run"),
            await harness.context("a", "job"),
        ]
        for other in others:
            with pytest.raises(DbRefused):
                await harness.db(owner, LINK_AUDIT, {"action": "planted.t"}, ctx=other)
        assert _link_entries(harness, "planted.t") == []
        await harness.db(owner, LINK_AUDIT, {"action": "planted.t"}, ctx=link.ctx)
        [entry] = _link_entries(harness, "planted.t")
        assert entry.tenant_id == link.ctx.tenant_id
        assert (entry.actor, entry.source) == (link.issuer, "file_link")
        assert [e for e in harness.entries("b") if e.action == "planted.t"] == []

    async def test_job_credential_writes_audit_and_alerts_only_through_listed_tables(
        self, harness: M13ObservabilityHarness
    ) -> None:
        """Section 1 (README C30): ``audit_entries``, ``alerts``, ``alert_rules`` and ``outbox``
        admit a ``job`` credential; M13's other tenant tables refuse it, and so do the
        installation tables, which no tenant credential reaches. The outbox is written and not
        read: a worker reads one only through ``read_outbox`` (R38)."""
        job = await harness.context("a", "job")
        for table in ("audit_entries", "alerts", "alert_rules"):
            await harness.db(
                "oaf_worker", f"SELECT count(*) FROM m13_observability.{table}", ctx=job
            )
        event = (
            "INSERT INTO m13_observability.outbox "
            "(tenant_id, type, actor_kind, actor_id, payload) "
            "VALUES ({tenant}, 'observability.alert.raised', 'job', :actor, '{{}}')"
        )
        actor = {"actor": job.actor.id}
        await harness.db("oaf_worker", event.format(tenant="oaf.current_tenant()"), actor, ctx=job)
        with pytest.raises(DbRefused):  # the wall answers, not the grant alone
            await harness.db("oaf_worker", event.format(tenant="gen_random_uuid()"), actor, ctx=job)
        # A table that is not there refuses too, which would say nothing about its wall. The two
        # notification tables came in phase 4, so they are asked only where they exist.
        for table in ("notification_channels", "notification_deliveries"):
            [(there,)] = await harness.db(
                "oaf_owner", f"SELECT to_regclass('m13_observability.{table}') IS NOT NULL"
            )
            if there:
                with pytest.raises(DbRefused):
                    await harness.db(
                        "oaf_worker", f"SELECT count(*) FROM m13_observability.{table}", ctx=job
                    )
        for table in ("installation_audit", "email_settings", "telemetry_settings"):
            with pytest.raises(DbRefused):
                await harness.db(
                    "oaf_worker", f"SELECT count(*) FROM m13_observability.{table}", ctx=job
                )
