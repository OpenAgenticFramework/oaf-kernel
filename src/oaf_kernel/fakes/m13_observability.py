# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""``FakeObservability``: M13 in memory, as the contract's section 6 describes it.

Audit entries live in a list per tenant (``None`` is the installation stream). There is no update or
delete method. M13's calls to M1 (``authorize``, ``require_operator``) go to the ``identity`` it is
given; without one, both allow everything (for callers that test only their own logic). Given M1's
fake, it declares the contract module's ``ACTIONS`` on it (section 3, ruled 2026-11-01).
"""

import csv
import hashlib
import io
import json
import secrets
import string
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import Any, Literal, Protocol, get_args, overload

from pydantic import BaseModel, ConfigDict, Field, SecretStr, ValidationError

from oaf_kernel.audit import AuditEntry
from oaf_kernel.context import Actor, TenantContext
from oaf_kernel.contracts.m01_identity import MemberContact, Role, Target
from oaf_kernel.contracts.m08_workflows import WorkflowVersionRef
from oaf_kernel.contracts.m09_orchestrator import DefinitionRef, Run, StartRunRequest
from oaf_kernel.contracts.m13_observability import (
    ACTIONS,
    VERIFICATION_CODE_DIGITS,
    VERIFICATION_CODE_LIFETIME,
    VERIFICATION_CODES_PER_CHANNEL_PER_HOUR,
    VERIFICATION_CODES_PER_USER_PER_HOUR,
    VERIFICATION_MAX_ATTEMPTS,
    AlertCondition,
    AuditFilter,
    AuditRecord,
    ChatChannelKind,
    EmailTemplate,
    HealthReport,
    MattermostAdapter,
    MattermostAdapterIn,
    NotificationChannel,
    NotifyPendingActionRequest,
    Recorded,
    SendResult,
    TelegramAdapter,
    TelegramAdapterIn,
    TelemetrySettingsQuery,
    TelemetrySettingsState,
    TenantedEmailTemplate,
    UntenantedEmailTemplate,
)
from oaf_kernel.db import current_tenant_context
from oaf_kernel.errors import ApiError
from oaf_kernel.fakes.m01_identity import FakeIdentity
from oaf_kernel.ids import new_id
from oaf_kernel.pagination import Page, PageParams, decode_cursor, encode_cursor
from oaf_kernel.redaction import redact
from oaf_kernel.telemetry import ALLOWED_ATTRIBUTES, TelemetrySettings
from oaf_kernel.time import isoformat_z, utcnow

__all__ = [
    "EGRESS_INSTALLATION_WIDE",
    "ERROR_STATUS",
    "OPERATIONS",
    "PHASE_2_ALERT_CONDITIONS",
    "TENANT_PURGE_STALLED",
    "WARNING_KEYS",
    "FakeAlert",
    "FakeAlertRule",
    "FakeObservability",
    "M13Directory",
    "M13Identity",
    "M13JobMinter",
    "M13Runs",
    "M13Workflows",
    "ChatMessage",
    "ChatRequest",
    "Delivery",
    "EmailMessage",
    "OutboxMessage",
    "SentNotification",
]

# Section 5: every M13 code and its status.
ERROR_STATUS: dict[str, int] = {
    "audit.tenant_mismatch": 400,
    "audit.request_id_required": 400,
    "audit.context_mismatch": 400,
    "audit.scope_mismatch": 400,
    "audit.bad_range": 400,
    "usage.bad_range": 400,
    "alert.rule_not_found": 404,
    "alert.channel_unavailable": 400,
    "notify.unknown_template": 500,
    "notify.email_settings_invalid": 400,
    "notify.email_delivery_failed": 502,
    "notify.channel_not_found": 404,
    "notify.channel_kind_unavailable": 400,
    # phase 4 (P4S-31)
    "notify.verification_failed": 400,
    "notify.verification_expired": 410,
    "notify.verification_rate_limited": 429,
    "notify.chat_settings_invalid": 400,
    "telemetry.settings_invalid": 400,
}

# Platform-health warning keys (contract section 5, warning-key table).
SIGNUP_KEY_PENDING = "health.signup_key_pending"
MASTER_KEY_BACKUP_UNCONFIRMED = "health.master_key_backup_unconfirmed"
# The warning ``file.tenant_purge.stalled`` adds (section 4, *Consumed*; section 5 row since
# 2026-11-15).
TENANT_PURGE_STALLED = "health.tenant_purge_stalled"
# The standing R30 note (C59): M10 reports an installation-wide egress allowlist entry. Section 5
# row since 2026-11-17 (oaf-kernel#152).
EGRESS_INSTALLATION_WIDE = "health.egress_installation_wide"
# Section 5's warning-key table, every row. Each has en and es text in the kernel catalogue.
WARNING_KEYS = frozenset(
    {
        MASTER_KEY_BACKUP_UNCONFIRMED,
        SIGNUP_KEY_PENDING,
        TENANT_PURGE_STALLED,
        EGRESS_INSTALLATION_WIDE,
    }
)

# Section 8: phase 2 delivers alert rules on the email channel for these two conditions; the other
# two conditions arrive with their sources (phase 3 and later), and the other channels in 4 and 5.
PHASE_2_ALERT_CONDITIONS: tuple[AlertCondition, ...] = ("workflow_failed", "watcher_stopped")
# The channels delivered on: email from phase 2, a workflow from phase 4 (glue#372, P4S-40). The
# webhook channel arrives in phase 5 and is ``alert.channel_unavailable`` until then.
_DELIVERED_CHANNELS = frozenset({"email", "workflow"})
_ROLES = frozenset({"viewer", "operator", "builder", "admin", "owner"})

ALERT_DEDUP_WINDOW = timedelta(hours=24)

# The operations ``fail_next`` can fail: each one checks it first.
OPERATIONS = frozenset(
    {
        "record_audit",
        "record_installation_audit",
        "query_audit",
        "export_audit",
        "email_delivery_configured",
        "send_email",
        "send_untenanted_email",
        "undelivered_emails",
        "send_test_email",
        "raise_alert",
        "notify_pending_action",
        "platform_health",
        "telemetry_settings",
    }
)

_TEMPLATES: dict[str, dict[str, str]] = {
    "verify_email": {
        "en": "Confirm your email address by opening this link: $link",
        "es": "Confirma tu dirección de correo abriendo este enlace: $link",
    },
    "invitation": {
        "en": "You have been invited to a workspace. Accept the invitation here: $link",
        "es": "Te invitaron a un espacio de trabajo. Acepta la invitación aquí: $link",
    },
    "password_reset": {
        "en": "To choose a new password, open this link: $link",
        "es": "Para elegir una contraseña nueva, abre este enlace: $link",
    },
    "support_grant_requested": {
        "en": "Support asked for temporary access to your workspace. Review the request: $link",
        "es": "Soporte pidió acceso temporal a tu espacio de trabajo. Revisa la solicitud: $link",
    },
    "alert": {
        "en": "An alert was raised in your workspace. See the details: $link",
        "es": "Se generó una alerta en tu espacio de trabajo. Mira los detalles: $link",
    },
    "pending_action": {
        "en": "An action is waiting for your answer: $link",
        "es": "Una acción espera tu respuesta: $link",
    },
    "buyer_restored": {
        "en": "A customer's owner undid the deletion of their workspace. See it here: $link",
        "es": "El propietario de un cliente deshizo la eliminación de su espacio de trabajo. "
        "Míralo aquí: $link",
    },
}


class M13Directory(Protocol):
    """M1's member lookup (M01 section 2, ``Directory``): who an email-channel rule reaches."""

    async def list_members_with_role(
        self, ctx: TenantContext, roles: Sequence[Role]
    ) -> list[MemberContact]: ...


class M13Identity(Protocol):
    """The M1 calls M13 makes (M01 section 2, ``Authorizer``, ``Directory`` and, phase 4, the
    approval links of chat and email approvals)."""

    async def authorize(
        self, ctx: TenantContext, action: str, target: Target | None = None
    ) -> None: ...

    async def require_operator(
        self, ctx: TenantContext, *, recent_second_factor: bool = True
    ) -> None: ...

    async def issue_approval_link(
        self,
        ctx: TenantContext,
        pending_action_id: str,
        recipient_user_id: str,
        expires_at: datetime,
    ) -> SecretStr: ...


class M13Workflows(Protocol):
    """M08's ``current_published`` (section 1 *Depends on*): the workflow a workflow-channel rule
    targets, and the version its delivery starts."""

    async def current_published(
        self, ctx: TenantContext, workflow_id: str
    ) -> WorkflowVersionRef: ...


class M13Runs(Protocol):
    """M09's ``start_run``: the delivery of an alert whose channel is a workflow (glue#372)."""

    async def start_run(self, ctx: TenantContext, req: StartRunRequest) -> Run: ...


class M13JobMinter(Protocol):
    """``oaf.mint_bound_job_credential``: the ``job`` bound to an alert rule that a workflow
    delivery runs under (``FakeIdentity.mint_bound_job``)."""

    def mint_bound_job(
        self,
        tenant: str,
        source_kind: Literal["oauth_flow", "webhook_firing", "alert_rule"],
        source_id: str,
        scope: dict[str, str],
    ) -> TenantContext: ...


_UNSET: Any = object()


def _in_subset(template: str, subset: Any, sender: str) -> None:
    """Refuse a template the sender does not send, as an unknown alert condition is refused.

    The parameter types say which templates each sender takes, and Python does not enforce a
    ``Literal`` at runtime — while the listener does, because the request model validates and a
    template from the other subset is 422 ``request.validation`` before any handler runs. A fake
    that queued it anyway would let a dependent's test pass against a call the adapter rejects,
    which is the one case where a green suite means nothing. Not an ``ApiError``: no error code
    covers it, in process it is a type error, and inventing one here would be inventing contract.
    """
    if template not in get_args(subset):
        raise ValueError(f"{sender} does not send {template!r}")


class OutboxMessage(BaseModel):
    """One queued message, rendered in the recipient's language. ``body`` and ``params`` carry the
    link's bearer token (so a test can click it), so neither is in ``repr``.

    ``sender`` and ``tenant_id`` record **which** of M13's two senders queued the message and the
    tenant it carried, if any. Nothing else distinguishes them — the rendering is identical — so
    without these a test cannot tell the tenanted path from the untenanted one, which is the whole
    point of the contract's 2026-11-02 split.
    """

    model_config = ConfigDict(frozen=True)

    template: str
    to: str
    language: str
    sender: Literal["send_email", "send_untenanted_email"]
    # ``SendResult.email_id`` of this message.
    id: str = ""
    tenant_id: str | None
    body: str = Field(repr=False)
    params: dict[str, str] = Field(repr=False)


@dataclass
class FakeAlert:
    id: str
    tenant_id: str
    condition: AlertCondition
    subject_kind: str
    subject_id: str
    details: dict[str, str]
    raised_at: datetime
    repeats: list[datetime] = field(default_factory=list)
    # The rules it matched and was delivered on (section 1, ``alerts.rule_id``), oldest rule first.
    rule_ids: list[str] = field(default_factory=list)
    # Section 1, ``alerts.delivery_state``. The fake sets one value only: ``not_configured`` when
    # a workflow-channel rule's workflow is no longer published (stopped or gone), so nothing was
    # started for it. Otherwise ``None``.
    delivery_state: str | None = None


@dataclass
class FakeAlertRule:
    """One ``alert_rules`` row (section 1): condition, optional filter, channel and its target."""

    id: str
    tenant_id: str
    condition: AlertCondition
    channel: Literal["email", "webhook", "workflow"]
    # The email channel's role list, or the workflow channel's one workflow id, kept as given:
    # the fake compares it to the bound scope and to ``DefinitionRef.id`` as the same text.
    target: list[str]
    filter: str | None = None
    enabled: bool = True


@dataclass(frozen=True)
class SentNotification:
    tenant_id: str
    pending_action_id: str
    user_id: str
    summary_key: str
    summary_params: dict[str, str]


@dataclass(frozen=True)
class ChatMessage:
    """What a chat adapter sent to one address (the fake's network, not an M13 row)."""

    kind: ChatChannelKind
    address: str
    text: str


@dataclass(frozen=True)
class EmailMessage:
    """A pending-action email as it left (the fake's mail server, not an M13 row): the link
    carries the recipient's ``approval_link`` credential in the fragment, never a path or query."""

    tenant_id: str
    user_id: str
    pending_action_id: str
    text: str = field(repr=False)


#: The M13 page a link opens (contract section 3 *Chat and email approvals*).
APPROVAL_PAGE = "https://app.planted.invalid/approve"


@dataclass(frozen=True)
class ChatRequest:
    """One request an adapter made with a token: where it went and which token it carried (the
    fake's network, never M13's log)."""

    url: str
    token: str = field(repr=False)


@dataclass(frozen=True)
class Delivery:
    """One ``notification_deliveries`` row: what was sent for a pending action, never the link."""

    id: str
    tenant_id: str
    pending_action_id: str
    user_id: str
    channel: str
    sent_at: datetime


@dataclass
class _Channel:
    id: str
    tenant_id: str
    user_id: str
    kind: ChatChannelKind
    address: str
    created_at: datetime
    verified_at: datetime | None = None
    code_hash: str | None = None  # hex sha256 of the one-time code, never the code
    code_expires_at: datetime | None = None
    attempts: int = 0

    def view(self) -> NotificationChannel:
        return NotificationChannel(
            id=self.id,
            kind=self.kind,
            address=self.address,
            verified_at=self.verified_at,
            created_at=self.created_at,
        )


@dataclass
class _Mattermost:
    server_url: str
    secret_id: str  # M3's handle, never the token
    configured_by: str
    configured_at: datetime


@dataclass
class _Telegram:
    secret_id: str
    bot_username: str
    configured_at: datetime


def _code_hash(code: str) -> str:
    return hashlib.sha256(code.encode()).hexdigest()


def _holds_secret(value: Any) -> bool:
    if isinstance(value, SecretStr):
        return True
    if isinstance(value, dict):
        return any(_holds_secret(v) for v in value.values())
    if isinstance(value, list | tuple):
        return any(_holds_secret(v) for v in value)
    return False


def _stored(entry: AuditEntry, **update: Any) -> AuditEntry:
    """The copy M13 keeps: redacted again. A ``SecretStr`` left in it is a programming error, not a
    client one: it raises ``ValueError`` (no M13 code; it surfaces as ``platform.internal``)."""
    if _holds_secret(entry.before) or _holds_secret(entry.after):
        raise ValueError("an audit entry must not hold a secret value")
    snapshot = {
        "before": None if entry.before is None else redact(entry.before),
        "after": None if entry.after is None else redact(entry.after),
    }
    return entry.model_copy(update={**snapshot, **update}, deep=True)


def _matches(entry: AuditEntry, flt: AuditFilter) -> bool:
    return (
        (flt.actor_id is None or entry.actor.id == flt.actor_id)
        and (flt.source is None or entry.source == flt.source)
        and (flt.action is None or entry.action == flt.action)
        and (flt.target_kind is None or entry.target_kind == flt.target_kind)
        and (flt.target_id is None or entry.target_id == flt.target_id)
        and (flt.request_id is None or entry.request_id == flt.request_id)
        and (flt.from_ is None or entry.at >= flt.from_)
        and (flt.to is None or entry.at < flt.to)
    )


def _public(record: AuditRecord) -> dict[str, Any]:
    """The public ``AuditRecord``: every entry field except ``tenant_id`` (section 3)."""
    entry = record.entry.model_dump(mode="json", exclude={"tenant_id"})
    entry["at"] = isoformat_z(record.entry.at)
    return {"id": record.id, "actor_name": record.actor_name, **entry}


_CSV_COLUMNS = (
    "id",
    "actor_name",
    "scope",
    "actor_kind",
    "actor_id",
    "source",
    "action",
    "target_kind",
    "target_id",
    "before",
    "after",
    "at",
    "request_id",
)


class FakeObservability:
    """Implements ``AuditLog``, ``Email``, ``EmailOutcomes``, ``Alerts``, ``Notifications``,
    ``PlatformHealth`` and ``Telemetry`` in memory, with the section 6 controls."""

    def __init__(
        self,
        *,
        identity: M13Identity | None = None,
        directory: M13Directory | None = None,
        clock: Callable[[], datetime] = utcnow,
        workflows: M13Workflows | None = None,
        runs: M13Runs | None = None,
        jobs: M13JobMinter | None = None,
    ) -> None:
        self._identity = identity
        # Phase 4 (glue#372, P4S-40): the workflow channel needs M08 (is the target published, at
        # which version), M09 (start the run) and the bound-job minter. Without all three a
        # workflow-channel rule is ``alert.channel_unavailable``: the fake cannot deliver it.
        self._workflows = workflows
        self._runs = runs
        if jobs is None and isinstance(identity, FakeIdentity):
            jobs = identity
        self._jobs = jobs
        # Approval links are minted only through M13's service handle (oaf-kernel#199 round 1).
        self._link_issuer: Any = (
            identity.for_service("M13") if isinstance(identity, FakeIdentity) else identity
        )
        if directory is None and isinstance(identity, FakeIdentity):
            directory = identity
        self._directory = directory
        if isinstance(identity, FakeIdentity):
            identity.declare_actions(ACTIONS)
        self._clock = clock
        self._audit: dict[str | None, list[tuple[str, AuditEntry]]] = {}
        self._email_configured = False
        self._email_failing = False
        self._undelivered: dict[str, str] = {}
        self._fail: dict[str, str] = {}
        self._health: dict[str, Any] = {
            "runners": {},
            "queue_depth": None,
            "queue_oldest_wait_s": None,
            "failing_boxes": None,
            "provider_error_rates": {},
            "vault": {},
            "auth": {},
            "purges_overdue": None,
            "signup_keys_pending": 0,
        }
        self.outbox: list[OutboxMessage] = []
        self.alerts: list[FakeAlert] = []
        self.rules: dict[str, FakeAlertRule] = {}
        self.sent: list[SentNotification] = []
        # Phase 4 (P4S-31). M13's rows: channels, deliveries, the two adapter settings. M3 is
        # stood in for by ``_vault`` (secret id -> token) unless a test gives one; the network by
        # ``chat_messages`` and ``chat_requests``; M13's own log by ``log``.
        self._channels: dict[str, _Channel] = {}
        self._codes_sent: list[tuple[str, str, ChatChannelKind, str, datetime]] = []
        self.deliveries: list[Delivery] = []
        self._mattermost: dict[str, _Mattermost] = {}
        self._telegram: _Telegram | None = None
        self._vault: dict[str, str] = {}
        self._rejected_tokens: set[str] = set()
        self.chat_messages: list[ChatMessage] = []
        self.chat_requests: list[ChatRequest] = []
        self.log: list[str] = []
        # What the mail server received. ``fake.link_for`` reads the credential back from here:
        # M13 itself keeps no token or hash of a link (``notification_deliveries``).
        self.email_messages: list[EmailMessage] = []
        self.approval_link_lifetime = timedelta(hours=24)
        self._purge_stalled = False
        self._telemetry: TelemetrySettings | None = None

    # Controls (section 6)

    def entries(self, tenant: str | None) -> list[AuditEntry]:
        """Stored entries of a tenant, oldest first; ``None`` for the installation stream."""
        return [entry.model_copy(deep=True) for _, entry in self._audit.get(tenant, [])]

    def configure_email(self, configured: bool) -> None:
        self._email_configured = configured

    def template(self, name: str, language: str) -> str | None:
        return _TEMPLATES.get(name, {}).get(language)

    def set_health(self, **parts: Any) -> None:
        unknown = set(parts) - set(self._health)
        if unknown:
            raise ValueError(f"not a HealthReport part: {', '.join(sorted(unknown))}")
        self._health.update(parts)

    def fail_next(self, operation: str, code: str) -> None:
        """The next call of ``operation`` raises ``code`` (any section 5 code)."""
        if code not in ERROR_STATUS:
            raise ValueError(f"{code!r} is not an M13 error code")
        if operation not in OPERATIONS:
            raise ValueError(f"{operation!r} is not an operation fail_next can fail")
        self._fail[operation] = code

    def fail_email_delivery(self) -> None:
        self._email_failing = True

    def give_up_on(self, email_id: str, reason: str = "smtp_connect_failed") -> None:
        """Mark a queued message as failed for good, as M13's last delivery attempt does."""
        self._undelivered[email_id] = reason

    def _raise_if_told(self, operation: str) -> None:
        code = self._fail.pop(operation, None)
        if code is not None:
            raise ApiError(code, status=ERROR_STATUS[code])

    async def _authorize(self, ctx: TenantContext, action: str) -> None:
        if self._identity is not None:
            await self._identity.authorize(ctx, action)

    # AuditLog

    async def record_audit(self, ctx: TenantContext, entry: AuditEntry) -> None:
        self._raise_if_told("record_audit")
        if entry.scope != "tenant":
            raise ApiError("audit.scope_mismatch", status=400)
        if entry.tenant_id != ctx.tenant_id:
            raise ApiError("audit.tenant_mismatch", status=400)
        if entry.source != ctx.source or entry.actor != ctx.actor:
            raise ApiError("audit.context_mismatch", status=400)
        stored = _stored(entry)
        self._audit.setdefault(ctx.tenant_id, []).append((new_id("aud"), stored))

    async def record_installation_audit(self, ctx: TenantContext | None, entry: AuditEntry) -> None:
        self._raise_if_told("record_installation_audit")
        if entry.scope != "installation":
            raise ApiError("audit.scope_mismatch", status=400)
        stored = _stored(entry, source="system") if ctx is None else _stored(entry)
        self._audit.setdefault(None, []).append((new_id("aud"), stored))

    async def _visible(
        self, ctx: TenantContext, flt: AuditFilter, action: str
    ) -> list[AuditRecord]:
        """The caller's matching records, newest first."""
        if flt.from_ is not None and flt.to is not None and flt.from_ >= flt.to:
            raise ApiError("audit.bad_range", status=400)
        if ctx.credential == "run":
            if flt.request_id is None:
                raise ApiError("audit.request_id_required", status=400)
        else:
            await self._authorize(ctx, action)
        rows = self._audit.get(ctx.tenant_id, [])
        return [
            AuditRecord(id=aid, entry=entry.model_copy(deep=True), actor_name=None)
            for aid, entry in reversed(rows)
            if _matches(entry, flt) and (ctx.credential != "run" or entry.actor == ctx.actor)
        ]

    async def query_audit(
        self, ctx: TenantContext, flt: AuditFilter, params: PageParams
    ) -> Page[AuditRecord]:
        self._raise_if_told("query_audit")
        records = await self._visible(ctx, flt, "audit.read")
        start = 0
        if params.cursor is not None:
            after = decode_cursor(params.cursor, ctx).get("after")
            ids = [r.id for r in records]
            if after not in ids:
                raise ApiError("request.bad_cursor", status=400)
            start = ids.index(after) + 1
        items = records[start : start + params.limit]
        more = start + params.limit < len(records)
        cursor = encode_cursor({"after": items[-1].id}, ctx) if more and items else None
        return Page[AuditRecord](items=items, next_cursor=cursor)

    async def export_audit(
        self, ctx: TenantContext, flt: AuditFilter, format: Literal["jsonl", "csv"]
    ) -> str:
        """``exportAuditEntries`` (section 3): every matching record, in query order."""
        self._raise_if_told("export_audit")
        records = [_public(r) for r in await self._visible(ctx, flt, "audit.export")]
        if format == "jsonl":
            return "".join(json.dumps(r, sort_keys=True) + "\n" for r in records)
        out = io.StringIO()
        writer = csv.DictWriter(out, fieldnames=_CSV_COLUMNS)
        writer.writeheader()
        for r in records:
            actor = r.pop("actor")
            writer.writerow(
                {
                    **r,
                    "actor_kind": actor["kind"],
                    "actor_id": actor["id"],
                    "before": json.dumps(r["before"], sort_keys=True),
                    "after": json.dumps(r["after"], sort_keys=True),
                }
            )
        return out.getvalue()

    # Email

    async def email_delivery_configured(self) -> bool:
        self._raise_if_told("email_delivery_configured")
        return self._email_configured

    async def send_email(
        self,
        ctx: TenantContext,
        template: TenantedEmailTemplate,
        to: str,
        language: Literal["en", "es"],
        params: dict[str, str],
    ) -> SendResult:
        self._raise_if_told("send_email")
        _in_subset(template, TenantedEmailTemplate, "send_email")
        return self._queue("send_email", ctx.tenant_id, template, to, language, params)

    async def send_untenanted_email(
        self,
        template: UntenantedEmailTemplate,
        to: str,
        language: Literal["en", "es"],
        params: dict[str, str],
    ) -> SendResult:
        self._raise_if_told("send_untenanted_email")
        _in_subset(template, UntenantedEmailTemplate, "send_untenanted_email")
        return self._queue("send_untenanted_email", None, template, to, language, params)

    def _queue(
        self,
        sender: Literal["send_email", "send_untenanted_email"],
        tenant_id: str | None,
        template: EmailTemplate,
        to: str,
        language: Literal["en", "es"],
        params: dict[str, str],
    ) -> SendResult:
        """What both senders do once each has admitted the template as one of its own.

        It takes either subset — hence ``EmailTemplate`` — because the caller has already been
        checked against the one it may send. The two senders differ in the credential the caller
        forwards, which is the callee's concern and which a fake has none of, so the **rendering**
        is identical and ``sender`` and ``tenant_id`` on the entry are the only things that tell the
        two apart afterwards.
        """
        text = self.template(template, language)
        if text is None:
            raise ApiError("notify.unknown_template", status=500)
        if not self._email_configured:
            return SendResult(status="not_configured")
        body = string.Template(text).safe_substitute(params)
        email_id = new_id("eml")
        self.outbox.append(
            OutboxMessage(
                id=email_id,
                template=template,
                to=to,
                language=language,
                sender=sender,
                tenant_id=tenant_id,
                body=body,
                params=params,
            )
        )
        return SendResult(status="queued", email_id=email_id)

    async def undelivered_emails(self, ctx: TenantContext, email_ids: list[str]) -> dict[str, str]:
        self._raise_if_told("undelivered_emails")
        return {i: self._undelivered[i] for i in email_ids if i in self._undelivered}

    async def send_test_email(self, to: str) -> bool:
        """``testEmailDelivery`` (section 3)."""
        self._raise_if_told("send_test_email")
        if self._email_failing:
            raise ApiError("notify.email_delivery_failed", status=502)
        if not self._email_configured:
            raise ApiError("notify.email_settings_invalid", status=400)
        return True

    # Alerts

    async def raise_alert(
        self,
        ctx: TenantContext,
        condition: AlertCondition,
        subject_kind: str,
        subject_id: str,
        details: dict[str, str],
    ) -> None:
        """Match the tenant's enabled rules and deliver on each one's channel, once per 24 hours
        for one ``(condition, subject_kind, subject_id)``: a repeat inside the window is recorded on
        the alert it repeats and delivers nothing."""
        self._raise_if_told("raise_alert")
        if condition not in get_args(AlertCondition):
            raise ValueError(f"unknown alert condition {condition!r}")
        now = self._clock()
        for alert in reversed(self.alerts):
            same = (alert.tenant_id, alert.condition, alert.subject_kind, alert.subject_id)
            if same == (ctx.tenant_id, condition, subject_kind, subject_id):
                last = alert.repeats[-1] if alert.repeats else alert.raised_at
                if now - last < ALERT_DEDUP_WINDOW:
                    alert.repeats.append(now)
                    return
                break
        rules = [
            r
            for r in self.rules.values()
            if r.tenant_id == ctx.tenant_id
            and r.enabled
            and r.condition == condition
            and (r.filter is None or r.filter == subject_id)
        ]
        alert = FakeAlert(
            id=new_id("alt"),
            tenant_id=ctx.tenant_id,
            condition=condition,
            subject_kind=subject_kind,
            subject_id=subject_id,
            details=dict(details),
            raised_at=now,
            rule_ids=[r.id for r in rules],
        )
        self.alerts.append(alert)
        for rule in rules:
            await self._deliver(ctx, alert, rule)

    async def _deliver(self, ctx: TenantContext, alert: FakeAlert, rule: FakeAlertRule) -> None:
        """The email channel (phase 2): the ``alert`` template to every member holding one of the
        rule's roles, in each one's language. The workflow channel (phase 4): one run of the
        target's live version. The webhook channel is refused when the rule is created."""
        if rule.channel == "workflow":
            await self._deliver_to_workflow(alert, rule)
            return
        if self._directory is None:
            raise RuntimeError("this FakeObservability was built without an M1 directory")
        roles = [r for r in rule.target if r in _ROLES]
        for member in await self._directory.list_members_with_role(ctx, roles):  # type: ignore[arg-type]
            await self.send_email(
                ctx,
                "alert",
                member.email,
                member.language,
                {"link": f"/alerts/{alert.id}", "condition": alert.condition},
            )

    async def _deliver_to_workflow(self, alert: FakeAlert, rule: FakeAlertRule) -> None:
        """M09's ``start_run`` under a ``job`` bound to the rule (scope ``{alert_rule_id,
        workflow_id}``), for the version ``M08.current_published`` answers under that job. The
        idempotency key is derived from the alert and the rule, so a redelivery of one alert to one
        rule starts one run. A workflow no longer published (stopped or gone) settles the alert
        ``not_configured`` and starts nothing."""
        if self._workflows is None or self._runs is None or self._jobs is None:
            raise RuntimeError(
                "a workflow-channel rule needs FakeObservability(workflows=, runs=, jobs=)"
            )
        [workflow_id] = rule.target
        job = self._jobs.mint_bound_job(
            rule.tenant_id,
            "alert_rule",
            rule.id,
            {"alert_rule_id": rule.id, "workflow_id": workflow_id},
        )
        try:
            live = await self._workflows.current_published(job, workflow_id)
            await self._runs.start_run(
                job,
                StartRunRequest(
                    definition=DefinitionRef(kind="workflow", id=workflow_id, version=live.version),
                    input={
                        "condition": alert.condition,
                        "subject_kind": alert.subject_kind,
                        "subject_id": alert.subject_id,
                        "details": dict(alert.details),
                    },
                    idempotency_key=f"alert:{alert.id}:{rule.id}",
                ),
            )
        except ApiError as exc:
            if exc.code not in (
                "workflow.not_found",
                "workflow.not_published",
                "run.definition_not_published",
            ):
                raise
            alert.delivery_state = "not_configured"

    async def _check_channel(self, ctx: TenantContext, channel: str, target: Sequence[str]) -> None:
        """The channel and its target, on create and update: ``alert.channel_unavailable`` for a
        channel not delivered on (webhook until phase 5) and for a workflow target that
        ``M08.current_published`` does not answer in the caller's tenant; ``request.validation``
        for an email target that is not a non-empty list of roles, or a workflow target that is not
        exactly one id."""
        if channel not in _DELIVERED_CHANNELS:
            raise ApiError("alert.channel_unavailable", status=400)
        if channel == "email":
            if not target or any(role not in _ROLES for role in target):
                raise ApiError("request.validation", status=422)
            return
        if len(target) != 1 or not target[0]:
            raise ApiError("request.validation", status=422)
        if self._workflows is None or self._runs is None or self._jobs is None:
            raise ApiError("alert.channel_unavailable", status=400)
        try:
            await self._workflows.current_published(ctx, target[0])
        except ApiError as exc:
            if exc.code in ("workflow.not_found", "workflow.not_published"):
                raise ApiError("alert.channel_unavailable", status=400) from None
            raise

    # Alert rules and alerts (section 3: the email channel, and from phase 4 a workflow)

    async def create_alert_rule(
        self,
        ctx: TenantContext,
        condition: AlertCondition,
        channel: str,
        target: Sequence[str],
        filter: str | None = None,
    ) -> FakeAlertRule:
        """``createAlertRule``: ``request.validation`` for an unknown condition, then the channel
        and target checks of ``_check_channel``."""
        await self._authorize(ctx, "alert_rule.manage")
        if condition not in get_args(AlertCondition):
            raise ApiError("request.validation", status=422)
        await self._check_channel(ctx, channel, target)
        rule = FakeAlertRule(
            id=new_id("alr"),
            tenant_id=ctx.tenant_id,
            condition=condition,
            channel="workflow" if channel == "workflow" else "email",
            target=list(target),
            filter=filter,
        )
        self.rules[rule.id] = rule
        return rule

    async def update_alert_rule(
        self,
        ctx: TenantContext,
        alert_rule_id: str,
        *,
        enabled: bool | None = None,
        channel: str | None = None,
        target: Sequence[str] | None = None,
        filter: str | None = _UNSET,
    ) -> FakeAlertRule:
        """``updateAlertRule``: ``alert.rule_not_found`` for a rule not of the caller's tenant;
        a changed channel or target is checked as on create, against the rule's channel and
        target after the change. An omitted field keeps its value; ``filter=None`` clears it."""
        await self._authorize(ctx, "alert_rule.manage")
        rule = self.rules.get(alert_rule_id)
        if rule is None or rule.tenant_id != ctx.tenant_id:
            raise ApiError("alert.rule_not_found", status=404)
        new_channel = rule.channel if channel is None else channel
        new_target = rule.target if target is None else list(target)
        if channel is not None or target is not None:
            await self._check_channel(ctx, new_channel, new_target)
        rule.channel = "workflow" if new_channel == "workflow" else "email"
        rule.target = list(new_target)
        if enabled is not None:
            rule.enabled = enabled
        if filter is not _UNSET:
            rule.filter = filter
        return rule

    async def list_alerts(self, ctx: TenantContext) -> list[FakeAlert]:
        """``listAlerts``: the caller's tenant's alerts, newest first."""
        await self._authorize(ctx, "alert.read")
        return [a for a in reversed(self.alerts) if a.tenant_id == ctx.tenant_id]

    # Consumed events (section 4)

    async def on_tenant_purge_stalled(self, attempts: int, last_error: str) -> None:
        """M18's ``file.tenant_purge.stalled`` (installation stream): the operator's platform
        health warns, and the fact goes to the installation audit with no credential. No tenant
        alert rule applies and ``raise_alert`` is not called."""
        self._purge_stalled = True
        entry = AuditEntry(
            scope="installation",
            tenant_id=None,
            actor=Actor(kind="system", id="m18_files"),
            source="system",
            action="file.tenant_purge.stalled",
            target_kind="installation",
            target_id="installation",
            before=None,
            after={"attempts": attempts, "last_error": last_error},
            at=self._clock(),
            request_id=new_id("req"),
        )
        await self.record_installation_audit(None, entry)

    # Notifications

    @overload
    async def notify_pending_action(self, request: NotifyPendingActionRequest, /) -> Recorded: ...

    @overload
    async def notify_pending_action(
        self,
        ctx: TenantContext,
        /,
        pending_action_id: str,
        recipient_user_ids: Sequence[str],
        summary_key: str,
        summary_params: dict[str, str],
    ) -> None: ...

    async def notify_pending_action(
        self,
        ctx: TenantContext | NotifyPendingActionRequest,
        /,
        pending_action_id: str | None = None,
        recipient_user_ids: Sequence[str] = (),
        summary_key: str = "",
        summary_params: dict[str, str] | None = None,
    ) -> Recorded | None:
        """Both shapes of the one operation, as ``telemetry_settings``: in process with ``ctx``,
        or as ``ObservabilityInternalV1.notify_pending_action`` with a
        ``NotifyPendingActionRequest`` and the credential the listener bound.

        ``run`` only, and only the run that owns the action (oaf-kernel#231): anything else is
        ``auth.forbidden``. Ownership is checked first, before any recipient is looked at, through
        the identity's ``check_notifier`` (M1, against M9's binding,
        ``FakeIdentity.bind_pending_action``), so an empty recipient list on a foreign or missing
        action is refused as well. A fake built without an identity, or with one that cannot
        check the owner, **fails closed**: it refuses and records nothing. Every recipient's link
        is then minted before anything is sent."""
        if isinstance(ctx, NotifyPendingActionRequest):
            request = ctx
            bound = current_tenant_context.get()
            if bound is None:
                raise RuntimeError("notify_pending_action is called with a bound credential")
            await self._notify(
                bound,
                request.pending_action_id,
                request.recipients,
                request.summary_key,
                request.summary_params,
            )
            return Recorded()
        assert pending_action_id is not None
        await self._notify(
            ctx, pending_action_id, recipient_user_ids, summary_key, dict(summary_params or {})
        )
        return None

    async def _notify(
        self,
        ctx: TenantContext,
        pending_action_id: str,
        recipient_user_ids: Sequence[str],
        summary_key: str,
        summary_params: dict[str, str],
    ) -> None:
        self._raise_if_told("notify_pending_action")
        if ctx.credential != "run":
            raise ApiError("auth.forbidden", status=403)
        check = getattr(self._link_issuer, "check_notifier", None)
        if self._identity is None or check is None:
            # No M1 to ask who owns the action: refuse rather than record (fail closed).
            raise ApiError("auth.forbidden", status=403)
        await check(ctx, pending_action_id)
        links: dict[str, SecretStr] = {}
        for user_id in recipient_user_ids:
            # One credential per recipient (R16), from M1; M13 sends it and keeps nothing.
            links[user_id] = await self._link_issuer.issue_approval_link(
                ctx,
                pending_action_id,
                user_id,
                self._clock() + self.approval_link_lifetime,
            )
        for user_id in recipient_user_ids:
            self.sent.append(
                SentNotification(
                    tenant_id=ctx.tenant_id,
                    pending_action_id=pending_action_id,
                    user_id=user_id,
                    summary_key=summary_key,
                    summary_params=dict(summary_params),
                )
            )
            link = links[user_id]
            text = f"{summary_key} {APPROVAL_PAGE}#{link.get_secret_value()}"
            self.email_messages.append(
                EmailMessage(ctx.tenant_id, user_id, pending_action_id, text)
            )
            self._record_delivery(ctx.tenant_id, pending_action_id, user_id, "email")
            for channel in self._channels.values():
                if (
                    channel.tenant_id == ctx.tenant_id
                    and channel.user_id == user_id
                    and channel.verified_at is not None  # an unverified channel gets nothing
                ):
                    self._chat_send(channel.tenant_id, channel.kind, channel.address, text)
                    self._record_delivery(ctx.tenant_id, pending_action_id, user_id, channel.kind)

    def link_for(self, pending_action_id: str, user_id: str) -> SecretStr:
        """Section 6: the ``approval_link`` credential the M1 fake issued for that recipient, read
        back from the email that carried it (the newest one)."""
        for message in reversed(self.email_messages):
            if (message.pending_action_id, message.user_id) == (pending_action_id, user_id):
                return SecretStr(message.text.rsplit("#", 1)[1])
        raise KeyError((pending_action_id, user_id))

    def _record_delivery(
        self, tenant: str, pending_action_id: str, user_id: str, channel: str
    ) -> None:
        self.deliveries.append(
            Delivery(
                id=new_id("ndl"),
                tenant_id=tenant,
                pending_action_id=pending_action_id,
                user_id=user_id,
                channel=channel,
                sent_at=self._clock(),
            )
        )

    #: Attributes that are not M13's storage: its collaborators, M3's stand-in, what left over
    #: the network or the mail server, M13's log, and the fake's controls.
    _NOT_STORAGE = frozenset(
        {
            "_identity",
            "_directory",
            "_clock",
            "_vault",
            "_rejected_tokens",
            "_fail",
            "chat_messages",
            "chat_requests",
            "email_messages",
            "log",
        }
    )

    def stored_rows(self) -> str:
        """Everything M13 holds, every attribute but ``_NOT_STORAGE``, as text: what
        ``test_no_link_token_or_hash_stored_by_m13`` reads."""
        return "\n".join(
            f"{name}={value!r}"
            for name, value in sorted(vars(self).items())
            if name not in self._NOT_STORAGE
        )

    # --- chat adapters and notification channels (phase 4, P4S-31) -------------------------------

    def reject_chat_token(self, token: str) -> None:
        """The chat service refuses this token at the configuration check."""
        self._rejected_tokens.add(token)

    def _check_token(self, url: str, token: str) -> bool:
        """``GET /api/v4/users/me`` or ``getMe``, once, at the URL the token is saved with."""
        self.chat_requests.append(ChatRequest(url=url, token=token))
        return token not in self._rejected_tokens

    def _chat_send(self, tenant: str, kind: ChatChannelKind, address: str, text: str) -> None:
        if kind == "mattermost":
            settings = self._mattermost.get(tenant)
            assert settings is not None
            # Every use of the token targets only the URL stored in the same row.
            self.chat_requests.append(
                ChatRequest(url=settings.server_url, token=self._vault[settings.secret_id])
            )
        else:
            assert self._telegram is not None
            self.chat_requests.append(
                ChatRequest(url="telegram", token=self._vault[self._telegram.secret_id])
            )
        self.chat_messages.append(ChatMessage(kind=kind, address=address, text=text))
        self.log.append(f"chat delivery kind={kind} tenant={tenant}")

    def _adapter_configured(self, tenant: str, kind: ChatChannelKind) -> bool:
        return tenant in self._mattermost if kind == "mattermost" else self._telegram is not None

    async def list_my_notification_channels(
        self, ctx: TenantContext, params: PageParams
    ) -> Page[NotificationChannel]:
        self._session_only(ctx)
        mine = [
            c.view()
            for c in self._channels.values()
            if c.tenant_id == ctx.tenant_id and c.user_id == ctx.actor.id
        ]
        return Page[NotificationChannel](items=mine[: params.limit], next_cursor=None)

    async def add_my_notification_channel(
        self, ctx: TenantContext, kind: ChatChannelKind, address: str
    ) -> NotificationChannel:
        self._session_only(ctx)
        if not self._adapter_configured(ctx.tenant_id, kind):
            raise ApiError("notify.channel_kind_unavailable", status=400)
        now = self._clock()
        hour_ago = now - timedelta(hours=1)
        recent = [c for c in self._codes_sent if c[4] > hour_ago]
        for_user = [c for c in recent if (c[0], c[1]) == (ctx.tenant_id, ctx.actor.id)]
        # Per channel means per address, whoever asks: two users cannot double one address's
        # codes. A Mattermost address is the tenant's server's username, a Telegram one global.
        for_channel = [
            c
            for c in recent
            if (c[2], c[3]) == (kind, address) and (kind == "telegram" or c[0] == ctx.tenant_id)
        ]
        if (
            len(for_channel) >= VERIFICATION_CODES_PER_CHANNEL_PER_HOUR
            or len(for_user) >= VERIFICATION_CODES_PER_USER_PER_HOUR
        ):
            raise ApiError("notify.verification_rate_limited", status=429)
        # Adding the channel again replaces it: a new code, the old one spent.
        for old in [
            c.id
            for c in self._channels.values()
            if (c.tenant_id, c.user_id, c.kind, c.address)
            == (ctx.tenant_id, ctx.actor.id, kind, address)
        ]:
            del self._channels[old]
        code = "".join(secrets.choice(string.digits) for _ in range(VERIFICATION_CODE_DIGITS))
        channel = _Channel(
            id=new_id("nch"),
            tenant_id=ctx.tenant_id,
            user_id=ctx.actor.id,
            kind=kind,
            address=address,
            created_at=now,
            code_hash=_code_hash(code),
            code_expires_at=now + VERIFICATION_CODE_LIFETIME,
        )
        self._channels[channel.id] = channel
        self._codes_sent.append((ctx.tenant_id, ctx.actor.id, kind, address, now))
        self._chat_send(ctx.tenant_id, kind, address, f"verification code {code}")
        return channel.view()

    async def remove_my_notification_channel(self, ctx: TenantContext, channel_id: str) -> None:
        self._session_only(ctx)
        self._my_channel(ctx, channel_id)
        del self._channels[channel_id]

    async def verify_my_notification_channel(
        self, ctx: TenantContext, channel_id: str, code: str
    ) -> NotificationChannel:
        self._session_only(ctx)
        channel = self._my_channel(ctx, channel_id)
        if (
            channel.code_hash is None
            or channel.code_expires_at is None
            or self._clock() >= channel.code_expires_at
            or channel.attempts >= VERIFICATION_MAX_ATTEMPTS
        ):
            raise ApiError("notify.verification_expired", status=410)
        if not secrets.compare_digest(_code_hash(code), channel.code_hash):
            channel.attempts += 1
            if channel.attempts >= VERIFICATION_MAX_ATTEMPTS:
                channel.code_hash = None
                raise ApiError("notify.verification_expired", status=410)
            raise ApiError("notify.verification_failed", status=400)
        channel.verified_at = self._clock()
        channel.code_hash, channel.code_expires_at = None, None  # single use
        return channel.view()

    def _session_only(self, ctx: TenantContext) -> None:
        if ctx.credential != "session":
            raise ApiError("auth.credential_kind_not_accepted", status=403)

    def _my_channel(self, ctx: TenantContext, channel_id: str) -> _Channel:
        channel = self._channels.get(channel_id)
        if channel is None or (channel.tenant_id, channel.user_id) != (
            ctx.tenant_id,
            ctx.actor.id,
        ):
            raise ApiError("notify.channel_not_found", status=404)
        return channel

    async def get_mattermost_adapter(self, ctx: TenantContext) -> MattermostAdapter:
        await self._authorize(ctx, "notification_settings.manage")
        return self._mattermost_view(ctx.tenant_id)

    def _mattermost_view(self, tenant: str) -> MattermostAdapter:
        row = self._mattermost.get(tenant)
        return MattermostAdapter(
            server_url=None if row is None else row.server_url,
            configured=row is not None,
            configured_at=None if row is None else row.configured_at,
        )

    async def configure_mattermost_adapter(
        self, ctx: TenantContext, body: MattermostAdapterIn
    ) -> MattermostAdapter:
        await self._authorize(ctx, "notification_settings.manage")
        current = self._mattermost.get(ctx.tenant_id)
        token = None if body.bot_token is None else body.bot_token.get_secret_value()
        if token is None:
            # A token may be omitted only when the URL is unchanged: it is bound to its URL.
            if current is None or current.server_url != body.server_url:
                raise ApiError("notify.chat_settings_invalid", status=400)
            return self._mattermost_view(ctx.tenant_id)
        if not self._check_token(body.server_url, token):
            raise ApiError("notify.chat_settings_invalid", status=400)
        if current is not None:
            del self._vault[current.secret_id]  # the old token is discarded in the same change
        secret_id = new_id("sec")
        self._vault[secret_id] = token
        self._mattermost[ctx.tenant_id] = _Mattermost(
            server_url=body.server_url,
            secret_id=secret_id,
            configured_by=ctx.actor.id,
            configured_at=self._clock(),
        )
        self.log.append(f"mattermost adapter configured tenant={ctx.tenant_id}")
        return self._mattermost_view(ctx.tenant_id)

    async def get_telegram_adapter(self, ctx: TenantContext) -> TelegramAdapter:
        if self._identity is not None:
            await self._identity.require_operator(ctx)
        return self._telegram_view()

    def _telegram_view(self) -> TelegramAdapter:
        row = self._telegram
        return TelegramAdapter(
            bot_username=None if row is None else row.bot_username,
            configured=row is not None,
            configured_at=None if row is None else row.configured_at,
        )

    async def configure_telegram_adapter(
        self, ctx: TenantContext, body: TelegramAdapterIn
    ) -> TelegramAdapter:
        if self._identity is not None:
            await self._identity.require_operator(ctx)
        token = body.bot_token.get_secret_value()
        if not self._check_token("telegram", token):
            raise ApiError("notify.chat_settings_invalid", status=400)
        if self._telegram is not None:
            del self._vault[self._telegram.secret_id]
        secret_id = new_id("sec")
        self._vault[secret_id] = token
        self._telegram = _Telegram(
            secret_id=secret_id, bot_username="planted_bot", configured_at=self._clock()
        )
        self.log.append("telegram adapter configured")
        return self._telegram_view()

    def chat_secret_ids(self) -> list[str]:
        """The M3 secret ids the adapters hold (an inspection hook)."""
        return sorted(self._vault)

    # PlatformHealth

    async def platform_health(self, ctx: TenantContext) -> HealthReport:
        self._raise_if_told("platform_health")
        if self._identity is not None:
            await self._identity.require_operator(ctx)
        warnings: list[str] = []
        if self._health["signup_keys_pending"] > 0:
            warnings.append(SIGNUP_KEY_PENDING)
        if self._health["vault"].get("backup_confirmed") is False:
            warnings.append(MASTER_KEY_BACKUP_UNCONFIRMED)
        if self._purge_stalled:
            warnings.append(TENANT_PURGE_STALLED)
        return HealthReport.model_validate({**self._health, "warnings": warnings})

    # Telemetry

    @overload
    async def telemetry_settings(self) -> dict[str, Any]: ...

    @overload
    async def telemetry_settings(
        self, request: TelemetrySettingsQuery
    ) -> TelemetrySettingsState: ...

    async def telemetry_settings(
        self, request: TelemetrySettingsQuery | None = None
    ) -> dict[str, Any] | TelemetrySettingsState:
        """Where to export and how, and the attribute allow-list; there is no secret to return.

        Both shapes of the one operation: called with no argument it is the in-process
        ``Telemetry.telemetry_settings`` and answers the dict; called with a
        ``TelemetrySettingsQuery`` it is ``ObservabilityInternalV1.telemetry_settings`` and answers
        the same values as a ``TelemetrySettingsState``, so the fake can be mounted on the listener
        for that operation. The in-process call is unchanged.
        """
        self._raise_if_told("telemetry_settings")
        stored = self._telemetry
        settings: dict[str, Any] = (
            stored.model_dump()
            if stored is not None
            else {"enabled": False, "endpoint": None, "protocol": None}
        )
        answer = {**settings, "allowed_attributes": sorted(ALLOWED_ATTRIBUTES)}
        if request is None:
            return answer
        return TelemetrySettingsState.model_validate(answer)

    async def update_telemetry_settings(
        self, ctx: TenantContext, body: dict[str, Any]
    ) -> dict[str, Any]:
        """``updateTelemetrySettings`` (operator): exactly ``{enabled, endpoint, protocol}``. Any
        other field, a header secret among them, is ``telemetry.settings_invalid`` and changes
        nothing."""
        if self._identity is not None:
            await self._identity.require_operator(ctx)
        try:
            self._telemetry = TelemetrySettings.model_validate(body)
        except ValidationError:
            raise ApiError("telemetry.settings_invalid", status=400) from None
        return await self.telemetry_settings()
