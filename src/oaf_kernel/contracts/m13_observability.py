# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""M13 Audit, observability & notifications: section 2 of the contract, verbatim.

Source: the glue repository's ``docs/architecture/contracts/M13-observability.md``, section 2.
A change here is a design change: it goes through the glue repository first.
"""

from collections.abc import Sequence
from datetime import datetime, timedelta
from typing import Any, Literal, Protocol, get_args

from pydantic import AwareDatetime, BaseModel, ConfigDict, Field, SecretStr, model_validator

from oaf_kernel.audit import AuditEntry
from oaf_kernel.context import CredentialKind, TenantContext
from oaf_kernel.contracts.m01_identity import ActionSpec
from oaf_kernel.internal.contract import DEFAULT_MAX_BODY_BYTES, contract, operation
from oaf_kernel.pagination import Page, PageParams
from oaf_kernel.telemetry import TelemetrySettings

__all__ = [
    "VERIFICATION_MAX_ATTEMPTS",
    "VERIFICATION_CODE_LIFETIME",
    "VERIFICATION_CODE_DIGITS",
    "VERIFICATION_CODES_PER_USER_PER_HOUR",
    "VERIFICATION_CODES_PER_CHANNEL_PER_HOUR",
    "TelegramAdapterIn",
    "TelegramAdapter",
    "NotificationChannels",
    "NotificationChannel",
    "MattermostAdapterIn",
    "MattermostAdapter",
    "ChatChannelKind",
    "ChatAdapters",
    "ChannelKind",
    "ACTIONS",
    "AlertCondition",
    "Alerts",
    "AuditFilter",
    "AuditLog",
    "AuditRecord",
    "Email",
    "EmailOutcomes",
    "EmailDeliveryQuery",
    "EmailDeliveryState",
    "EmailTemplate",
    "HealthReport",
    "Notifications",
    "NotifyPendingActionRequest",
    "ObservabilityInternalV1",
    "PlatformHealth",
    "RecordAudit",
    "RecordInstallationAudit",
    "Recorded",
    "SendEmail",
    "SendResult",
    "SendUntenantedEmail",
    "Telemetry",
    "TelemetrySettingsQuery",
    "TelemetrySettingsState",
    "TenantedEmailTemplate",
    "UntenantedEmailTemplate",
]


class AuditFilter(BaseModel):
    actor_id: str | None = None
    source: str | None = None
    action: str | None = None
    target_kind: str | None = None
    target_id: str | None = None
    request_id: str | None = None  # one call's entries (M15's undo derivation)
    from_: datetime | None = None
    to: datetime | None = None


class AuditRecord(BaseModel):
    id: str  # aud_…
    entry: AuditEntry
    actor_name: str | None  # from M1, for display


# Split with the operations (2026-11-02): the distinction has to be expressible as a **type**, or
# the Protocol cannot carry it and it survives only in two docstrings.
#
# ``password_reset`` is in **both**: self-service reset through ``/v1/auth/*`` forwards no
# credential, while ``createPasswordResetLink`` (M01) is admin-triggered under a ``session`` inside
# a tenant. ``verify_email`` is untenanted only — sent before any credential exists, invited or not.
UntenantedEmailTemplate = Literal["verify_email", "password_reset"]
TenantedEmailTemplate = Literal[
    "password_reset",
    "invitation",
    "support_grant_requested",
    "alert",
    "pending_action",
    "buyer_restored",
]
# The whole set, derived from the two above rather than restated, so the three cannot drift apart.
# It names every template for reference and is **not** a parameter type: no operation takes it, and
# a sender that did is exactly the defect the 2026-11-02 amendment removed. Deriving it changes how
# the alias reads — ``get_args(EmailTemplate)`` returns the two ``Literal``s rather than the seven
# strings, because Python does not flatten them, so an enumeration needs one more level.
EmailTemplate = UntenantedEmailTemplate | TenantedEmailTemplate


class SendResult(BaseModel):
    status: Literal["queued", "not_configured"]  # not_configured: the caller shows a copyable link
    # The queued message's id (``eml_...``), so the caller can later ask whether it was delivered
    # (``undelivered_emails``). Set only when ``status`` is ``queued``. Added 2026-12-09 with a
    # default, so a result built without it still validates.
    email_id: str | None = None


AlertCondition = Literal[
    "workflow_failed", "watcher_stopped", "connection_needs_attention", "soft_spend_limit_passed"
]


class HealthReport(BaseModel):
    runners: dict[str, Any]  # capacity, busy, offline (M10)
    queue_depth: int | None  # M9
    # M9 queue_health.oldest_wait_s (amended 2026-11-17, oaf-kernel#152). Null when the queue is
    # empty or M9 could not be asked, never zero. The default keeps every report built before the
    # field existed valid, so adding it breaks no caller.
    queue_oldest_wait_s: float | None = None
    failing_boxes: int | None  # M10
    provider_error_rates: dict[str, float]  # M4
    vault: dict[str, Any]  # M3 VaultHealth: backup warning, rotation, retired keys
    auth: dict[str, Any]  # M1 AuthHealth
    purges_overdue: int | None  # M18
    signup_keys_pending: int  # M3, T13: sign-up keys pending over 5 minutes; > 0 is a warning
    warnings: list[str]  # message keys, each translated; includes a standing
    # "reachable from every workspace" note while M10 reports
    # installation-wide egress allowlist entries (R30)


class AuditLog(Protocol):
    async def record_audit(self, ctx: TenantContext, entry: AuditEntry) -> None:
        """Store one entry; refuses an entry whose tenant is not ctx's derived tenant. `source` and
        `actor` must equal ctx's (ruling R5; M01's source table). The kernel `AuditEntry` requires
        both, so the caller builds them from ctx; an entry naming a different source or actor is
        refused with audit.context_mismatch. An entry whose `scope` is `installation` is refused
        with audit.scope_mismatch and nothing is written (ruled 2026-11-02, oaf-api#156)."""

    async def record_installation_audit(self, ctx: TenantContext | None, entry: AuditEntry) -> None:
        """Operator and installation-scope actions (no tenant), readable by the operator only
        (ruling R5). ctx is None for maintenance with no credential (M18's purge, M10's sweeper,
        M3's scheduled rotation); M13 accepts no credential on it and records `source = system`. An
        entry whose `scope` is `tenant` is refused with audit.scope_mismatch and nothing is
        written (ruled 2026-11-02, oaf-api#156)."""

    async def query_audit(
        self, ctx: TenantContext, flt: AuditFilter, params: PageParams
    ) -> Page[AuditRecord]:
        """Owners and admins; newest first. Also a `run` credential (fix round 1, for M15's undo,
        ruling R19): it sees **only** entries written under that same run's credential (actor = its
        run), and must give `request_id`; any other filter widens nothing."""


class Email(Protocol):
    async def email_delivery_configured(self) -> bool:
        """Whether an email can be sent at all (6.1: otherwise callers produce a copyable link).
        Takes no tenant and **no forwarded credential**. It reads the ``email_settings`` singleton,
        which is installation-scoped with no tenant role privilege, so there is no tenant to pair
        with a credential hash and ``none`` is the only declarable value (ADR 0020 points 2 and 4).
        ``record_installation_audit`` already declares ``none`` while every one of its callers holds
        a credential, so the pattern is established. (``telemetry_settings`` also declares ``none``,
        but it is not an example of the same thing: its callers are "every service at start" and
        hold none.) Amended 2026-11-02."""

    async def send_email(
        self,
        ctx: TenantContext,
        template: TenantedEmailTemplate,
        to: str,
        language: Literal["en", "es"],
        params: dict[str, str],
    ) -> SendResult:
        """Render the template in the recipient's language and queue it; never raises for 'not set
        up'. Tenant-scoped: ``ctx`` is required. Amended 2026-11-02 — it was
        ``TenantContext | None``, which is two operations in one signature; the no-tenant case is
        ``send_untenanted_email``."""

    async def send_untenanted_email(
        self,
        template: UntenantedEmailTemplate,
        to: str,
        language: Literal["en", "es"],
        params: dict[str, str],
    ) -> SendResult:
        """Mail sent on a path that forwards **no credential**: email verification, and
        self-service password reset through ``/v1/auth/*``. Takes no tenant and no forwarded
        credential (ADR 0020 point 2). **Not "before any tenant exists"** — an invited sign-up and
        every reset happen against a tenant that already exists; what is absent is the forwarded
        credential, and ADR 0020 point 4 forwards the credential hash and the tenant as one pair, so
        no credential means no tenant reaches the callee. Admin-triggered reset mail
        (``createPasswordResetLink``, M01) carries a ``session`` and uses ``send_email``. Added
        2026-11-02."""


class EmailOutcomes(Protocol):
    """What became of mail already queued. Its own protocol rather than a member of ``Email``, so
    a sender that only sends (``oaf-auth``) does not have to answer it. Added 2026-12-09."""

    async def undelivered_emails(self, ctx: TenantContext, email_ids: list[str]) -> dict[str, str]:
        """Which of ``email_ids`` (from ``SendResult.email_id``) failed for good, each with its
        reason word (``smtp_connect_failed``, ``smtp_auth_refused``...). A message still queued, or
        sent, is not in the answer, and neither is an id M13 does not know. In process only: M1
        reads it to mark an invitation whose mail never left. Never the address or the body.
        Added 2026-12-09."""


class Alerts(Protocol):
    async def raise_alert(
        self,
        ctx: TenantContext,
        condition: AlertCondition,
        subject_kind: str,
        subject_id: str,
        details: dict[str, str],
    ) -> None:
        """Match the tenant's rules and deliver on each rule's channel. De-duplicated: a second
        raise for the same (condition, subject_kind, subject_id) within 24 hours of the last one is
        recorded on that alert and delivers nothing."""


class Notifications(Protocol):
    async def notify_pending_action(
        self,
        ctx: TenantContext,
        pending_action_id: str,
        recipient_user_ids: Sequence[str],
        summary_key: str,
        summary_params: dict[str, str],
    ) -> None:
        """Send a pending action to each recipient's channels; each link carries its own
        `approval_link` credential from M01.issue_approval_link, bound to that recipient (ruling
        R16).

        ``ctx`` is a ``run`` credential only, and only the run that owns the action
        (oaf-kernel#231): any other run, a run of another tenant, or no such action answers
        ``auth.forbidden`` before any link is minted or anything is sent. M13 delivers to a chat
        channel as itself: the bot token through its own M3 door (purpose ``chat_adapter``), sent
        through ``M10.proxy_fetch`` under route kind ``chat_delivery`` with this same run
        credential forwarded. A link dies once its action is answered, by anyone."""


# --- chat adapters and notification channels (phase 4, P4S-31) ---------------------------------

ChannelKind = Literal["email", "mattermost", "telegram"]
ChatChannelKind = Literal["mattermost", "telegram"]

# A channel is verified by a one-time code: six digits, valid ten minutes, at most five attempts,
# stored only as its hash. An unverified channel receives nothing but its own code, at most three
# codes per channel and ten per user in an hour (section 3 *Chat adapters and channel
# verification*).
VERIFICATION_CODE_DIGITS = 6
VERIFICATION_CODE_LIFETIME = timedelta(minutes=10)
VERIFICATION_MAX_ATTEMPTS = 5
VERIFICATION_CODES_PER_CHANNEL_PER_HOUR = 3
VERIFICATION_CODES_PER_USER_PER_HOUR = 10


class NotificationChannel(BaseModel):
    """One ``notification_channels`` row as its owner reads it (``nch_…``); never the code or its
    hash."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    id: str
    kind: ChannelKind
    address: str
    verified_at: AwareDatetime | None
    created_at: AwareDatetime


class MattermostAdapterIn(BaseModel):
    """``configureMattermostAdapter``. ``bot_token`` is write-only; it may be omitted only when
    ``server_url`` is unchanged (a changed URL without a token is
    ``notify.chat_settings_invalid``)."""

    model_config = ConfigDict(frozen=True, extra="forbid", hide_input_in_errors=True)

    server_url: str
    bot_token: SecretStr | None = None


class MattermostAdapter(BaseModel):
    """``getMattermostAdapter``: never the token."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    server_url: str | None
    configured: bool
    configured_at: AwareDatetime | None


class TelegramAdapterIn(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid", hide_input_in_errors=True)

    bot_token: SecretStr


class TelegramAdapter(BaseModel):
    """``getTelegramAdapter``: never the token."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    bot_username: str | None
    configured: bool
    configured_at: AwareDatetime | None


class NotificationChannels(Protocol):
    """``/v1/me/notification-channels``: the caller's own user only (``session``), no action."""

    async def list_my_notification_channels(
        self, ctx: TenantContext, params: PageParams
    ) -> Page[NotificationChannel]: ...

    async def add_my_notification_channel(
        self, ctx: TenantContext, kind: ChatChannelKind, address: str
    ) -> NotificationChannel:
        """Sends a one-time code on the channel. ``notify.channel_kind_unavailable`` while that
        adapter is not configured; ``notify.verification_rate_limited`` over the code limits (and
        nothing is sent)."""
        ...

    async def remove_my_notification_channel(self, ctx: TenantContext, channel_id: str) -> None: ...

    async def verify_my_notification_channel(
        self, ctx: TenantContext, channel_id: str, code: str
    ) -> NotificationChannel:
        """Sets ``verified_at``. A wrong code is ``notify.verification_failed``; the fifth wrong
        one, a late one or a spent one is ``notify.verification_expired``."""
        ...


class ChatAdapters(Protocol):
    """Mattermost per tenant (``notification_settings.manage``, admin), Telegram once per
    installation (operator). None returns a token."""

    async def get_mattermost_adapter(self, ctx: TenantContext) -> MattermostAdapter: ...

    async def configure_mattermost_adapter(
        self, ctx: TenantContext, body: MattermostAdapterIn
    ) -> MattermostAdapter:
        """The token goes to M3 (tenant purpose ``chat_adapter``) and is bound to the URL saved
        with it: a changed URL discards the old token's secret in the same change. The token is
        checked once against the service at that URL; a refusal is
        ``notify.chat_settings_invalid`` and stores nothing."""
        ...

    async def get_telegram_adapter(self, ctx: TenantContext) -> TelegramAdapter: ...

    async def configure_telegram_adapter(
        self, ctx: TenantContext, body: TelegramAdapterIn
    ) -> TelegramAdapter:
        """Operator only; the token goes to M3 (installation purpose ``telegram_bot``)."""
        ...


class PlatformHealth(Protocol):
    async def platform_health(self, ctx: TenantContext) -> HealthReport:
        """Operator only; ids, counts and timings, no tenant data."""


class Telemetry(Protocol):
    async def telemetry_settings(self) -> dict[str, Any]:
        """Where each service exports OpenTelemetry (endpoint, protocol, enabled) and the attribute
        allow-list below; never a secret (there is none to return). ``endpoint`` and ``protocol``
        are null while export is off and nothing is set. Over the internal listener the same answer
        is a ``TelemetrySettingsState`` (amended 2026-11-17, oaf-kernel#152)."""


# Section 3, "Actions" (ruled 2026-11-01): declared here, not in a fake, and checked with
# M01.authorize; operator routes use M01.require_operator and declare none.
# /v1/me/notification-channels acts only on the caller's own user and declares no action.
ACTIONS: tuple[ActionSpec, ...] = (
    # listAuditEntries
    ActionSpec(name="audit.read", min_role="admin", reads_only=True),
    # exportAuditEntries
    ActionSpec(name="audit.export", min_role="admin", reads_only=True),
    # getUsage
    ActionSpec(name="usage.read", min_role="admin", reads_only=True),
    # listAlertRules, listAlerts
    ActionSpec(name="alert.read", min_role="admin", reads_only=True),
    # createAlertRule, updateAlertRule, deleteAlertRule
    ActionSpec(name="alert_rule.manage", min_role="admin"),
    # getMattermostAdapter, configureMattermostAdapter (phase 4, P4S-31)
    ActionSpec(name="notification_settings.manage", min_role="admin"),
)


# ---------------------------------------------------------------- the internal listener (ADR 0020)
#
# Section 2's Protocols above are the in-process interface. The operations below are the same
# operations as the internal listener serves them, ``/internal/m13/v1/…`` (ADR 0020 point 2), and
# they differ in two ways the mechanism imposes: no ``ctx`` argument, because the callee derives the
# tenant from the forwarded credential (ADR 0020 point 4 — nothing the caller sends selects the
# tenant: rules 1, design 8.2); and one request model and one response model per operation, which is
# what ``declared_operations`` resolves and what the server mounts and the client sends.
#
# **``AuditEntry`` carries a ``tenant_id``, and the caller does send it.** It does not select the
# tenant — the forwarded credential does — but it is caller-supplied data, and the entry is written
# under the derived tenant whatever it says. So the obligation is the callee's and the contract
# states it: M13 **refuses** an entry whose tenant is not the derived tenant
# (``audit.tenant_mismatch``), or whose ``source`` and ``actor`` are not the call context's
# (``audit.context_mismatch``, ruling R5). Those two codes are declared on ``record_audit`` below
# for that reason, and a test ties the one to the other: an operation whose request carries an
# ``AuditEntry`` under a credential must **declare** ``audit.tenant_mismatch``. That is a
# declaration requirement and not a proof of refusal — a callee that declares the code and accepts a
# mismatch anyway satisfies it, and the kernel holds no implementation that could refuse anything.
# The behavioural test belongs to the callee's own suite (oaf-api#148). The field is not removable
# here: the contract's own ``AuditEntry`` is what every caller builds, in process and over the
# listener alike, and the mismatch code exists precisely because it travels.
#
# Which caller reaches which operation is the contract's table, less ``oaf-api`` itself: M13's
# platform side runs in the API process, so those calls are in-process and never cross this
# listener. M17's operator commands are their own process on the maintenance credential and reach
# the database directly (ADR 0010 point 7a), so they are not callers here either.
#
# **The email operations are declared below, which issue #62 could not do.** The contract then gave
# their credential kinds as "any, or none for sign-up and reset mail (no tenant yet)", and ADR 0020
# point 4 makes those two different operations: one declaring no kind refuses a forwarded
# credential, and one declaring at least one kind requires it. A single operation cannot serve both
# ``oaf-auth``'s no-credential verification mail and the worker's mail under a job credential.
# Point 4's own remedy was to split them, and the contract's 2026-11-02 amendment does, three ways —
# **in the types, not only in the prose**. That is what makes the split expressible here: each
# sender takes one subset template, and neither takes ``EmailTemplate``, which would be the same
# contradiction one layer down.
#
# The two refusals the split exists for are the adapter's, not this file's, and they are measured
# against these declarations in ``tests/internal/test_m13_email_listener.py``.


class RecordAudit(BaseModel):
    entry: AuditEntry


class RecordInstallationAudit(BaseModel):
    entry: AuditEntry


#: A ``usr_…`` id (M01 section 2 *Ids minted*); never empty (checked on the request model).
UserId = str


class NotifyPendingActionRequest(BaseModel):
    """``notify_pending_action``'s wire request (amended 2026-11-19, oaf-kernel#231).

    The action the forwarded run owns and its recipients, at least one and no repeats. The two
    summary fields are the in-process signature's, which the orchestrator already sends; the
    listener could not carry the message without them."""

    model_config = ConfigDict(extra="forbid")

    pending_action_id: str = Field(min_length=1)
    recipients: list[UserId] = Field(min_length=1)
    summary_key: str = Field(min_length=1)
    summary_params: dict[str, str] = {}

    @model_validator(mode="after")
    def _no_repeated_recipient(self) -> "NotifyPendingActionRequest":
        if not all(self.recipients):
            raise ValueError("a recipient id is empty")
        if len(set(self.recipients)) != len(self.recipients):
            raise ValueError("a recipient is named twice")
        return self


class Recorded(BaseModel):
    """The in-process operations return ``None``; a response model is what the adapter needs."""


class EmailDeliveryQuery(BaseModel):
    """No fields: the operation takes no tenant and no argument. One request model per operation is
    what ``declared_operations`` resolves, so the question needs a model to be asked in."""


class EmailDeliveryState(BaseModel):
    """The in-process Protocol answers with a bare ``bool``; the wire answers with this."""

    configured: bool


class SendEmail(BaseModel):
    template: TenantedEmailTemplate
    to: str
    language: Literal["en", "es"]
    params: dict[str, str]


class SendUntenantedEmail(BaseModel):
    template: UntenantedEmailTemplate
    to: str
    language: Literal["en", "es"]
    params: dict[str, str]


class TelemetrySettingsQuery(BaseModel):
    """No fields: the operation takes no tenant and no argument."""


class TelemetrySettingsState(BaseModel):
    """``Telemetry.telemetry_settings`` as the wire answers it (amended 2026-11-17).

    Exactly the in-process dict's four keys and nothing else: ``extra="forbid"`` means a header
    secret cannot ride along in the answer without failing validation on the caller's side
    (section 1: there is no header secret; README C33). ``endpoint`` and ``protocol`` are null
    while export is off and nothing is set; an enabled answer must name both, as the table's own
    check requires, and the endpoint is held to ``TelemetrySettings``' rule.
    """

    model_config = ConfigDict(extra="forbid", frozen=True)

    enabled: bool
    endpoint: str | None
    protocol: Literal["grpc", "http/protobuf"] | None
    allowed_attributes: list[str]

    @model_validator(mode="after")
    def _enabled_names_where(self) -> "TelemetrySettingsState":
        if self.enabled and (self.endpoint is None or self.protocol is None):
            raise ValueError("an enabled answer names an endpoint and a protocol")
        if self.endpoint is not None:
            # The endpoint rule is ``TelemetrySettings``'; the protocol plays no part in it.
            protocol = self.protocol or "grpc"
            TelemetrySettings(enabled=False, endpoint=self.endpoint, protocol=protocol)
        return self

    def export_settings(self) -> TelemetrySettings | None:
        """What a service hands ``setup_telemetry`` at start: ``None`` while export is off."""
        if not self.enabled or self.endpoint is None or self.protocol is None:
            return None
        return TelemetrySettings(enabled=True, endpoint=self.endpoint, protocol=self.protocol)


# "any", as the contract's table gives ``send_email``'s credential kinds. Derived from the kind
# vocabulary rather than listing today's seven, so "any" cannot quietly stop meaning any when a kind
# is added. The contract test types the seven out instead and fails when the vocabulary grows, which
# is the moment somebody decides whether the new kind was meant to be admitted here.
_ANY_CREDENTIAL_KIND: frozenset[CredentialKind] = frozenset(get_args(CredentialKind))


@contract(module="m13", major=1)
class ObservabilityInternalV1(Protocol):
    """M13's internal listener, ``/internal/m13/v1/…`` (ADR 0020).

    An in-process caller in ``oaf-api`` writes its entry inside its own scoped transaction, so a
    change that rolls back leaves no entry. A caller in another process uses these operations with
    an idempotency key (ADR 0020 point 6), which is why both are declared mutating.

    ``callers`` holds the **bare** service identity of ADR 0020 point 3 (ruled 2026-10-31) — the
    compose service name, which is what ``oaf.service_identities.service`` stores. Contract prose
    saying ``oaf-auth`` means service ``auth``.
    """

    @operation(
        callers=frozenset({"auth", "orchestrator", "runner", "triggers"}),
        kinds=frozenset({"session", "api_key", "run", "delegation", "job", "approval_link"}),
        mutating=True,
        errors=("audit.tenant_mismatch", "audit.context_mismatch", "audit.scope_mismatch"),
        max_body_bytes=DEFAULT_MAX_BODY_BYTES,
        returns_secret=False,
    )
    async def record_audit(self, request: RecordAudit) -> Recorded:
        """Store one entry; refuses an entry whose tenant is not the derived tenant, or whose
        ``source`` and ``actor`` are not the call context's (ruling R5), with
        ``audit.context_mismatch``. An entry whose ``scope`` is ``installation`` is refused with
        ``audit.scope_mismatch`` and nothing is written (ruled 2026-11-02, oaf-api#156).

        ``approval_link`` is admitted because M9 audits an answer given through a chat or email
        link. ``file_link`` is **not**: an upload through a link is audited by M18's
        ``oaf.complete_link_upload`` through M13's own ``record_link_audit`` definer, where the file
        and the tenant come from the link's own credential rather than from an argument (T16)."""
        ...

    @operation(
        callers=frozenset({"auth", "runner", "triggers"}),
        kinds=None,
        mutating=True,
        errors=("audit.scope_mismatch",),
        max_body_bytes=DEFAULT_MAX_BODY_BYTES,
        returns_secret=False,
    )
    async def record_installation_audit(self, request: RecordInstallationAudit) -> Recorded:
        """Operator and installation-scope actions, readable by the operator only (ruling R5).
        Installation scope, so it declares no credential kind: the adapter refuses a call that
        forwards one and runs it on a ``no_tenant_transaction``, and M13 records
        ``source = system``. An entry whose ``scope`` is ``tenant`` is refused with
        ``audit.scope_mismatch`` and nothing is written; it is never recorded here with its tenant
        dropped (ruled 2026-11-02, oaf-api#156)."""
        ...

    @operation(
        callers=frozenset({"auth", "orchestrator"}),
        kinds=None,
        mutating=False,
        errors=(),
        max_body_bytes=DEFAULT_MAX_BODY_BYTES,
        returns_secret=False,
    )
    async def email_delivery_configured(self, request: EmailDeliveryQuery) -> EmailDeliveryState:
        """Whether an email can be sent at all, so a caller with nothing to send through can show a
        copyable link instead (6.1).

        It takes no ``ctx`` and reads the installation's ``email_settings`` singleton, so there is
        nothing to pair with a credential hash: ``none`` is the only declarable value, and the
        adapter refuses a call that forwards a credential and runs this one on a
        ``no_tenant_transaction``. Its callers hold a credential on their own request — as
        ``record_installation_audit``'s do — and do not forward it here."""
        ...

    @operation(
        callers=frozenset({"orchestrator", "worker"}),
        kinds=_ANY_CREDENTIAL_KIND,
        mutating=True,
        errors=("notify.unknown_template",),
        max_body_bytes=DEFAULT_MAX_BODY_BYTES,
        returns_secret=False,
    )
    async def send_email(self, request: SendEmail) -> SendResult:
        """Queue one tenant-scoped message, rendered in the recipient's language.

        The contract gives the kinds as "any", so every kind is admitted. What "any" does **not**
        admit is *no* credential: an operation declaring at least one kind is refused when the kind
        is NULL or not in its list (ADR 0020 point 2), and that refusal is this half of the split.
        No ``ctx`` argument — the callee derives the tenant from the forwarded credential (point 4).

        ``template`` is a ``TenantedEmailTemplate``, so ``verify_email`` cannot be sent here;
        ``password_reset`` can, because admin-triggered reset mail carries a ``session``."""
        ...

    @operation(
        callers=frozenset({"auth"}),
        kinds=None,
        mutating=True,
        errors=("notify.unknown_template",),
        max_body_bytes=DEFAULT_MAX_BODY_BYTES,
        returns_secret=False,
    )
    async def send_untenanted_email(self, request: SendUntenantedEmail) -> SendResult:
        """Queue one message on a path that forwards no credential: email verification, and
        self-service password reset through ``/v1/auth/*``.

        Declaring no kind is the other half of the split, and the adapter refuses a call that
        forwards a credential to it. It is **not** "before any tenant exists" — an invited sign-up
        and every reset happen against a tenant that already exists — but point 4 forwards the hash
        and the tenant as one pair, so no credential means no tenant reaches the callee. M13 queues
        the message against the installation; ``oaf-auth`` is its only caller."""
        ...

    @operation(
        callers=frozenset({"orchestrator", "runner", "triggers"}),
        kinds=None,
        mutating=False,
        errors=(),
        max_body_bytes=DEFAULT_MAX_BODY_BYTES,
        returns_secret=False,
    )
    async def telemetry_settings(self, request: TelemetrySettingsQuery) -> TelemetrySettingsState:
        """Whether and where a service exports OpenTelemetry, read once at its start (amended
        2026-11-17, oaf-kernel#152).

        The contract's callers are "every service at start". ``oaf-api`` and ``oaf-auth`` read the
        row in process; the three named here have no other way to learn it. It reads the
        installation's ``telemetry_settings`` singleton before any request exists, so there is no
        credential to forward: ``none`` is the only declarable value, and the adapter refuses a
        call that forwards one. Not mutating, and it returns no secret — there is none to return."""
        ...

    @operation(
        callers=frozenset({"orchestrator"}),
        kinds=frozenset({"run"}),
        mutating=True,
        errors=("auth.forbidden",),
        max_body_bytes=DEFAULT_MAX_BODY_BYTES,
        returns_secret=False,
    )
    async def notify_pending_action(self, request: NotifyPendingActionRequest) -> Recorded:
        """Send a pending action to its recipients (amended 2026-11-19, oaf-kernel#231).

        ``run`` only: the orchestrator forwards the run that owns the action, and M13 answers
        ``auth.forbidden`` for any other run, a run of another tenant, or no such action, before a
        link is minted or anything is queued. The check is made where M9's binding is read, in
        M1's ``oaf.mint_approval_link`` against the binding's ``run_id``. Mutating, so the caller
        sends an idempotency key and a repeat sends nothing twice. No secret either way: each
        ``approval_link`` goes only into the message to its recipient."""
        ...
