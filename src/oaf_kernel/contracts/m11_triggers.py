# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""M11 Triggers: contract section 2, and the schedule arithmetic every implementation shares.

Source: ``docs/architecture/contracts/M11-triggers.md`` in the glue repository, sections 1, 2, 5 and
6, with the phase 2 amendments of 2026-11-03 (Task 0h), of which P2-G2 adds the ``diagnostic``
target kind: M09's built-in definition, always published, admin-only, whose firings run a fixed
script with the payload as data.

One thing here is arithmetic rather than a type, and it is here for the same reason M18's link
format is: **slot computation**. A schedule's next firing depends on a time zone, on daylight-saving
changes and on what to do about slots missed while the platform was down, and the fake, the
``oaf-triggers`` worker and ``oaf.enqueue_due_schedules`` must agree about all three or a slot fires
twice, or not at all. ``next_slot`` and ``missed_slots`` are that agreement:

* a slot is an **instant**, computed from the schedule's own time zone, so "daily at 09:00" stays at
  local 09:00 across a DST change rather than drifting by an hour;
* the **firing key is the slot**, so a restart that recomputes the same slot starts nothing new;
* ``missed`` says what a recovery does with the slots it slept through: ``run_once`` fires the most
  recent one and only that one — never one firing per missed slot — and ``skip`` fires none.

What is not here: the webhook signature. M11 never holds the plaintext (ruling R24); it passes M3 a
handle and M3 verifies. The fake's webhook path asks its configured verifier the same way.
"""

from datetime import UTC, datetime, time, timedelta
from typing import Any, Literal, NamedTuple, Protocol
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    SecretStr,
    SerializerFunctionWrapHandler,
    model_serializer,
    model_validator,
)

from oaf_kernel.context import TenantContext
from oaf_kernel.contracts.m18_files import FileRef
from oaf_kernel.errors import ApiError
from oaf_kernel.internal.contract import DEFAULT_MAX_BODY_BYTES, contract, operation
from oaf_kernel.pagination import Page, PageParams

__all__ = [
    "UNAVAILABLE_WATCHER_KINDS",
    "InboundEmailRunInput",
    "INBOUND_EMAIL_MAX_BYTES",
    "INBOUND_EMAIL_LOCAL_PART_LENGTH",
    "INBOUND_EMAIL_LOCAL_PART_ALPHABET",
    "ConnectorWatcherKind",
    "ConnectorWatcher",
    "CRON_FIELDS",
    "ERROR_CODES",
    "FIRING_CREDENTIAL_MAX_LIFETIME",
    "MAX_RUNNING_DEFAULT",
    "MAX_RUNNING_RANGE",
    "MAX_STARTS_PER_MINUTE_DEFAULT",
    "MAX_STARTS_PER_MINUTE_RANGE",
    "WATCHER_FAILING_AFTER",
    "WATCHER_MIN_INTERVAL_S",
    "WATCHER_STOPPED_AFTER",
    "WEBHOOK_BODY_MAX_BYTES",
    "WITH_RESULT_TIMEOUT_DEFAULT_S",
    "WITH_RESULT_TIMEOUT_MAX_S",
    "AuthMode",
    "EmailSpec",
    "Firing",
    "FiringOutcome",
    "InboundEmailSettings",
    "InboundEmailSettingsApi",
    "ResponseMode",
    "ScheduleSpec",
    "SetTriggersEnabledForRequest",
    "SET_TRIGGERS_OPERATIONS",
    "SetTriggersEnabledForResponse",
    "Trigger",
    "TriggerCreate",
    "TriggerFilter",
    "TriggerKind",
    "TriggerSample",
    "TriggerSecretIssued",
    "TriggerTarget",
    "TriggerUpdate",
    "Triggers",
    "TriggersInternalV1",
    "SampleWatcherRequest",
    "SAMPLE_FAILURE_REASONS",
    "sample_reason_of",
    "WatcherSource",
    "WatcherSpec",
    "WatcherStatus",
    "WebhookSpec",
    "limits_of",
    "last_slot_at_or_before",
    "missed_slots",
    "next_slot",
    "slot_key",
    "spec_view_of",
    "validate_time_zone",
]

# --- the numbers the contract and its rulings fix ------------------------------------------------

# Phase 2 start rulings: the webhook body cap, the with-result timeout, the per-trigger limits.
WEBHOOK_BODY_MAX_BYTES = 1024 * 1024
WITH_RESULT_TIMEOUT_DEFAULT_S = 30
WITH_RESULT_TIMEOUT_MAX_S = 120
MAX_RUNNING_DEFAULT = 10
MAX_RUNNING_RANGE = (1, 1000)
MAX_STARTS_PER_MINUTE_DEFAULT = 60
MAX_STARTS_PER_MINUTE_RANGE = (1, 6000)
# A watcher polls no faster than this, goes `failing` after three failures in a row and `stopped`
# after ten.
WATCHER_MIN_INTERVAL_S = 60
WATCHER_FAILING_AFTER = 3
WATCHER_STOPPED_AFTER = 10
# A firing's bound job credential expires within ten minutes, and is revoked when the handler
# answers.
FIRING_CREDENTIAL_MAX_LIFETIME = timedelta(minutes=10)

CRON_FIELDS = ("minute", "hour", "day_of_month", "month", "day_of_week")

# Contract section 5. `inbound_email.sender_not_allowed` has no HTTP status: the mail is refused,
# there is no request to answer.
ERROR_CODES: dict[str, int | None] = {
    "trigger.not_found": 404,
    "trigger.target_not_published": 409,
    "trigger.schedule_invalid": 400,
    "trigger.time_zone_invalid": 400,
    "trigger.limit_out_of_range": 400,
    "trigger.kind_not_available": 409,
    "trigger.disabled": 409,
    "trigger.no_secret": 409,
    "webhook.unauthenticated": 401,
    # Ruled on OpenAgenticFramework#280: the contract writes this one `webhook.not_found`, which
    # M12 already owns on main for an outgoing delivery with different text. M11 takes a qualified
    # code instead and the string is unchanged — it stays deliberately vague because section 3
    # answers the same 404 for an unknown token, a disabled trigger and a suspended tenant, so the
    # URL reveals nothing about the tenant. The glue contract is amended to match.
    "webhook.address_not_found": 404,
    "webhook.rate_limited": 429,
    "webhook.too_many_running": 429,
    "webhook.payload_too_large": 413,
    "webhook.unavailable": 503,
    "webhook.delivery_in_progress": 503,
    "watcher.connection_needs_attention": 409,
    "watcher.source_unreachable": 502,
    "inbound_email.domain_invalid": 400,
    "watcher.kind_unavailable": 400,  # phase 4, P4S-30
    # 2026-11-28, OpenAgenticFramework#612 and #614: a trigger's sample, for a workflow's test run
    # and for "Run now" on a published workflow.
    "trigger.sample_failed": 502,
    "trigger.sample_empty": 422,
    "trigger.sample_unavailable": 422,
    "trigger.input_required": 422,
    "inbound_email.sender_not_allowed": None,
}

# Inbound email (phase 4, P4S-29): `<local part>@in.<mail domain>`, the local part 20 lowercase
# base32 characters; a message over 25 MiB is refused at DATA.
INBOUND_EMAIL_LOCAL_PART_LENGTH = 20
INBOUND_EMAIL_LOCAL_PART_ALPHABET = "abcdefghijklmnopqrstuvwxyz234567"
INBOUND_EMAIL_MAX_BYTES = 25 * 1024 * 1024
# The connector watcher kinds whose real poller is not built yet (P4S-30): IMAP is not HTTP and R8
# sends every watcher poll through M10's HTTP egress proxy. Creating one answers
# `watcher.kind_unavailable`.
UNAVAILABLE_WATCHER_KINDS: frozenset[str] = frozenset({"imap.new_message"})

# --- models (section 2) ---------------------------------------------------------------------------

TriggerKind = Literal["webhook", "schedule", "watcher", "email"]
TargetKind = Literal["agent", "workflow", "diagnostic"]
AuthMode = Literal["signature", "header_key"]
ResponseMode = Literal["at_once", "with_result"]
WatcherSource = Literal["rss", "http_poll"]
ConnectorWatcherKind = Literal["gmail.new_message", "imap.new_message", "github.new_issue"]
WatcherStatus = Literal["active", "failing", "stopped"]
MissedPolicy = Literal["run_once", "skip"]
FiringOutcome = Literal["pending", "started", "limited", "refused", "abandoned"]

_MODEL = ConfigDict(frozen=True, extra="forbid")


class TriggerTarget(BaseModel):
    """What a firing starts.

    ``diagnostic`` (P2-G2) is M09's built-in definition: id ``"diagnostic"``, version 1, always
    published, so ``trigger.target_not_published`` never applies to it. Only a tenant **admin** may
    create, update or enable a trigger that names it, whatever the credential kind, and its firings
    run a fixed script with the payload passed as data only.
    """

    model_config = _MODEL

    kind: TargetKind
    id: str
    version: int = Field(ge=1)

    @model_validator(mode="after")
    def _diagnostic_is_the_built_in_one(self) -> "TriggerTarget":
        if self.kind == "diagnostic" and (self.id != "diagnostic" or self.version != 1):
            raise ValueError("the diagnostic target is id 'diagnostic', version 1")
        return self


class WebhookSpec(BaseModel):
    model_config = _MODEL

    auth_mode: AuthMode = "signature"
    response_mode: ResponseMode = "at_once"
    timeout_s: int = Field(
        default=WITH_RESULT_TIMEOUT_DEFAULT_S, ge=1, le=WITH_RESULT_TIMEOUT_MAX_S
    )


class ScheduleSpec(BaseModel):
    """Cron or a plain interval, **always with a time zone**, plus the missed-run policy."""

    model_config = _MODEL

    time_zone: str
    missed: MissedPolicy = "run_once"
    cron: str | None = None
    every_minutes: int | None = Field(default=None, ge=1, le=60 * 24 * 7)
    daily_at: str | None = None  # "HH:MM" in `time_zone`

    @model_validator(mode="after")
    def _exactly_one_shape(self) -> "ScheduleSpec":
        given = [f for f in (self.cron, self.every_minutes, self.daily_at) if f is not None]
        if len(given) != 1:
            raise ValueError("a schedule is exactly one of cron, every_minutes or daily_at")
        return self


class ConnectorWatcher(BaseModel):
    """A watcher over a connection (phase 4, P4S-30). ``params``: Gmail ``{query?}`` (default
    ``in:inbox``), IMAP ``{mailbox = "INBOX"}``, GitHub ``{repository, labels?}``. The item key is
    the message id or the issue number. All three poll on ``interval_s``."""

    model_config = _MODEL

    kind: ConnectorWatcherKind
    params: dict[str, Any] = Field(default_factory=dict)


class WatcherSpec(BaseModel):
    model_config = _MODEL

    source: WatcherSource | ConnectorWatcher
    url: str | None = None
    connection_id: str | None = None
    interval_s: int = Field(default=WATCHER_MIN_INTERVAL_S, ge=WATCHER_MIN_INTERVAL_S)

    @model_validator(mode="after")
    def _one_source_address(self) -> "WatcherSpec":
        if (self.url is None) == (self.connection_id is None):
            raise ValueError("a watcher names either a url or a connection_id")
        if isinstance(self.source, ConnectorWatcher) and self.connection_id is None:
            raise ValueError("a connector watcher names its connection_id")
        return self


class EmailSpec(BaseModel):
    model_config = _MODEL

    sender_allowlist: list[str] | None = None


class InboundEmailRunInput(BaseModel):
    """The run input of an inbound email (phase 4, P4S-29). Every field is untrusted outside text;
    attachments are M18 files carried by reference (M09 ``FileRef``)."""

    model_config = ConfigDict(frozen=True, extra="forbid", populate_by_name=True)

    message_id: str
    from_: str = Field(alias="from")
    to: str
    subject: str
    text: str
    html: str | None = None
    attachments: list[FileRef] = Field(default_factory=list)


class TriggerCreate(BaseModel):
    model_config = _MODEL

    target: TriggerTarget
    webhook: WebhookSpec | None = None
    schedule: ScheduleSpec | None = None
    watcher: WatcherSpec | None = None
    email: EmailSpec | None = None
    max_running: int = Field(
        default=MAX_RUNNING_DEFAULT, ge=MAX_RUNNING_RANGE[0], le=MAX_RUNNING_RANGE[1]
    )
    max_starts_per_minute: int = Field(
        default=MAX_STARTS_PER_MINUTE_DEFAULT,
        ge=MAX_STARTS_PER_MINUTE_RANGE[0],
        le=MAX_STARTS_PER_MINUTE_RANGE[1],
    )

    @model_validator(mode="after")
    def _exactly_one_spec(self) -> "TriggerCreate":
        given = [
            s for s in (self.webhook, self.schedule, self.watcher, self.email) if s is not None
        ]
        if len(given) != 1:
            raise ValueError("a trigger is exactly one of webhook, schedule, watcher or email")
        return self

    @property
    def kind(self) -> TriggerKind:
        if self.webhook is not None:
            return "webhook"
        if self.schedule is not None:
            return "schedule"
        if self.watcher is not None:
            return "watcher"
        return "email"


class TriggerLimitsView(BaseModel):
    model_config = _MODEL

    max_running: int
    max_starts_per_minute: int


class Trigger(BaseModel):
    """One trigger as a caller sees it. **Never a secret**, and never a secret's hash."""

    model_config = _MODEL

    id: str
    kind: TriggerKind
    target: TriggerTarget
    enabled: bool
    limits: TriggerLimitsView
    spec_view: dict[str, Any]  # the spec without anything secret
    url: str | None = None  # webhook
    address: str | None = None  # email
    created_at: datetime


class TriggerSecretIssued(BaseModel):
    """Returned once, at creation or rotation, and never again."""

    model_config = ConfigDict(frozen=True)

    trigger_id: str
    secret: SecretStr = Field(repr=False)


class TriggerUpdate(BaseModel):
    model_config = _MODEL

    max_running: int | None = Field(default=None, ge=MAX_RUNNING_RANGE[0], le=MAX_RUNNING_RANGE[1])
    max_starts_per_minute: int | None = Field(
        default=None, ge=MAX_STARTS_PER_MINUTE_RANGE[0], le=MAX_STARTS_PER_MINUTE_RANGE[1]
    )
    schedule: ScheduleSpec | None = None
    response_mode: ResponseMode | None = None
    interval_s: int | None = Field(default=None, ge=WATCHER_MIN_INTERVAL_S)
    sender_allowlist: list[str] | None = None


class TriggerFilter(BaseModel):
    model_config = _MODEL

    kind: TriggerKind | None = None
    target_kind: TargetKind | None = None
    target_id: str | None = None


class Firing(BaseModel):
    """One row of ``trigger_firings`` as a caller sees it: never the payload, never a credential.

    Read through section 3's ``listTriggerFirings``. Section 2's ``Triggers`` protocol does not
    list a method for it, so none is declared here; a suite reads a trigger's firings through its
    driver, which is where an implementation's own route to them belongs.
    """

    model_config = _MODEL

    id: str
    trigger_id: str
    firing_key: str
    run_id: str  # pre-allocated by the firing definer, before the run exists
    outcome: FiringOutcome
    slot: datetime | None = None  # a schedule firing's slot; the firing key in instant form
    created_at: datetime


#: ``trigger.sample_failed``'s ``details.reason`` (2026-11-28, OpenAgenticFramework#612): M10's
#: ``egress.unreachable`` (a host the allowlist refuses and one that does not answer, alike: M10
#: gives no oracle), ``http_<status>`` for a non-2xx answer, ``source_unreadable`` for a body the
#: parser refuses, and ``timeout``. ``http_<status>`` is a pattern, so the fixed ones are listed
#: here and :func:`sample_reason_of` checks the pattern.
SAMPLE_FAILURE_REASONS: frozenset[str] = frozenset(
    {"egress.unreachable", "source_unreadable", "timeout"}
)


def sample_reason_of(reason: str) -> str:
    """``reason`` when it is one ``trigger.sample_failed`` may carry, else ``ValueError``."""
    if reason in SAMPLE_FAILURE_REASONS:
        return reason
    if reason.startswith("http_") and reason[5:].isdigit() and len(reason) == 8:
        return reason
    raise ValueError(f"not a sample failure reason: {reason!r}")


class TriggerSample(BaseModel):
    """``sample_watcher``'s answer (2026-11-28, OpenAgenticFramework#612): the newest item of a
    watcher's source, exactly the input a poll would give that item's run.

    The newest item is the one with the latest ``published`` when every item carries a parseable
    one, else the first in the document. ``title`` is the item's title when it has one, for the
    reader. Fetching it fires nothing, starts no run and marks nothing seen."""

    model_config = _MODEL

    item: dict[str, Any]
    item_key: str = Field(min_length=1)
    title: str | None = None
    fetched_at: datetime
    source: WatcherSource


class InboundEmailSettings(BaseModel):
    """Installation scope, no tenant: inbound email is off until the mail domain is set."""

    model_config = _MODEL

    mail_domain: str | None = None


# --- schedule arithmetic -----------------------------------------------------------------------


def validate_time_zone(name: str) -> ZoneInfo:
    """The schedule's zone, or ``trigger.time_zone_invalid``. A schedule always has one."""
    try:
        return ZoneInfo(name)
    except (ZoneInfoNotFoundError, ValueError, KeyError) as exc:
        raise ApiError("trigger.time_zone_invalid", status=400) from exc


def _cron_field(expression: str, low: int, high: int) -> frozenset[int]:
    """One cron field: ``*``, ``n``, ``a-b``, ``*/n``, ``a-b/n`` and comma-separated lists."""
    allowed: set[int] = set()
    for part in expression.split(","):
        step = 1
        body = part
        if "/" in part:
            body, _, step_text = part.partition("/")
            if not step_text.isdigit() or int(step_text) < 1:
                raise ApiError("trigger.schedule_invalid", status=400)
            step = int(step_text)
        if body == "*":
            start, end = low, high
        elif "-" in body:
            start_text, _, end_text = body.partition("-")
            if not (start_text.isdigit() and end_text.isdigit()):
                raise ApiError("trigger.schedule_invalid", status=400)
            start, end = int(start_text), int(end_text)
        elif body.isdigit():
            start = end = int(body)
        else:
            raise ApiError("trigger.schedule_invalid", status=400)
        if start < low or end > high or end < start:
            raise ApiError("trigger.schedule_invalid", status=400)
        allowed.update(range(start, end + 1, step))
    if not allowed:
        raise ApiError("trigger.schedule_invalid", status=400)
    return frozenset(allowed)


class _Cron(NamedTuple):
    """A parsed expression, with the two day fields' *restrictedness* kept.

    cron's day rule needs more than the sets: when day-of-month and day-of-week are both
    restricted they are ORed, but when one is ``*`` the other governs alone. Reading that off the
    set sizes does not work — ``*`` and ``1-31`` have the same members and opposite meanings — and
    the version of this that tried made ``0 9 * * 1`` match every day of the week.
    """

    minute: frozenset[int]
    hour: frozenset[int]
    day_of_month: frozenset[int]
    month: frozenset[int]
    day_of_week: frozenset[int]
    dom_restricted: bool
    dow_restricted: bool


def _parse_cron(expression: str) -> _Cron:
    parts = expression.split()
    if len(parts) != len(CRON_FIELDS):
        raise ApiError("trigger.schedule_invalid", status=400)
    bounds = ((0, 59), (0, 23), (1, 31), (1, 12), (0, 6))
    minute, hour, dom, month, dow = (
        _cron_field(part, low, high) for part, (low, high) in zip(parts, bounds, strict=True)
    )
    return _Cron(
        minute=minute,
        hour=hour,
        day_of_month=dom,
        month=month,
        day_of_week=dow,
        dom_restricted=parts[2] != "*",
        dow_restricted=parts[4] != "*",
    )


def _parse_daily_at(value: str) -> time:
    hours, _, minutes = value.partition(":")
    if not (hours.isdigit() and minutes.isdigit()):
        raise ApiError("trigger.schedule_invalid", status=400)
    if not (0 <= int(hours) <= 23 and 0 <= int(minutes) <= 59):
        raise ApiError("trigger.schedule_invalid", status=400)
    return time(int(hours), int(minutes))


def _minutes_match(moment: datetime, fields: _Cron) -> bool:
    # cron's day rule: both day fields restricted means OR; one restricted means that one governs;
    # neither restricted means every day.
    dom_hit = moment.day in fields.day_of_month
    dow_hit = (moment.weekday() + 1) % 7 in fields.day_of_week  # cron counts Sunday as 0
    if fields.dom_restricted and fields.dow_restricted:
        day_ok = dom_hit or dow_hit
    elif fields.dom_restricted:
        day_ok = dom_hit
    elif fields.dow_restricted:
        day_ok = dow_hit
    else:
        day_ok = True
    return (
        moment.minute in fields.minute
        and moment.hour in fields.hour
        and moment.month in fields.month
        and day_ok
    )


def next_slot(spec: ScheduleSpec, after: datetime) -> datetime:
    """The first slot strictly after ``after``, as a UTC instant.

    Computed in the schedule's own time zone, which is what keeps "daily at 09:00" at local 09:00
    across a daylight-saving change: the local wall time is the fixed thing and the UTC instant
    moves, not the other way round.
    """
    zone = validate_time_zone(spec.time_zone)
    after = after.astimezone(UTC)

    if spec.every_minutes is not None:
        # A plain interval is wall-clock independent: it just repeats. Anchored on the epoch so
        # that two workers computing it from different "now"s land on the same instants.
        step = timedelta(minutes=spec.every_minutes)
        epoch = datetime(1970, 1, 1, tzinfo=UTC)
        elapsed = (after - epoch) // step
        return epoch + step * (elapsed + 1)

    if spec.daily_at is not None:
        at = _parse_daily_at(spec.daily_at)
        local = after.astimezone(zone)
        for day_offset in range(0, 400):
            candidate = (local + timedelta(days=day_offset)).replace(
                hour=at.hour, minute=at.minute, second=0, microsecond=0, fold=0
            )
            instant = candidate.astimezone(UTC)
            # A local time that does not exist (what a spring-forward skips) converts to an
            # instant whose local time is not the one asked for; take the next day rather than
            # firing at a time the schedule does not name. Hour and minute both: Lord Howe
            # Island shifts by thirty minutes, so an hour-only check would accept 02:45 for a
            # schedule that said 02:15.
            local_again = instant.astimezone(zone)
            if (local_again.hour, local_again.minute) != (at.hour, at.minute):
                continue
            if instant > after:
                return instant
        raise ApiError("trigger.schedule_invalid", status=400)

    assert spec.cron is not None
    fields = _parse_cron(spec.cron)
    moment = after.replace(second=0, microsecond=0) + timedelta(minutes=1)
    limit = after + timedelta(days=400)
    while moment <= limit:
        if _minutes_match(moment.astimezone(zone), fields):
            return moment
        moment += timedelta(minutes=1)
    raise ApiError("trigger.schedule_invalid", status=400)


def last_slot_at_or_before(spec: ScheduleSpec, moment: datetime) -> datetime | None:
    """The latest slot at or before ``moment``, found without walking every slot between.

    Walking forwards from the last firing is the obvious way and the wrong one: a one-minute
    schedule down for a week is ten thousand steps, and any cap on that loop answers with the
    cap's slot rather than the most recent one — which is the slot ``run_once`` is defined by.
    """
    zone = validate_time_zone(spec.time_zone)
    moment = moment.astimezone(UTC)

    if spec.every_minutes is not None:
        step = timedelta(minutes=spec.every_minutes)
        epoch = datetime(1970, 1, 1, tzinfo=UTC)
        elapsed = (moment - epoch) // step
        candidate = epoch + step * elapsed
        return candidate if candidate <= moment else None

    if spec.daily_at is not None:
        at = _parse_daily_at(spec.daily_at)
        local = moment.astimezone(zone)
        for day_offset in range(0, 400):
            candidate = (local - timedelta(days=day_offset)).replace(
                hour=at.hour, minute=at.minute, second=0, microsecond=0, fold=0
            )
            instant = candidate.astimezone(UTC)
            local_again = instant.astimezone(zone)
            if (local_again.hour, local_again.minute) != (at.hour, at.minute):
                continue  # the day a spring-forward removed this wall time
            if instant <= moment:
                return instant
        return None

    assert spec.cron is not None
    fields = _parse_cron(spec.cron)
    probe = moment.replace(second=0, microsecond=0)
    limit = moment - timedelta(days=400)
    while probe >= limit:
        if _minutes_match(probe.astimezone(zone), fields):
            return probe
        probe -= timedelta(minutes=1)
    return None


def missed_slots(spec: ScheduleSpec, last_fired: datetime | None, now: datetime) -> list[datetime]:
    """The slots a recovery should fire, given the policy (6.9).

    ``run_once`` fires **once**, for the most recent missed slot, never once per slot slept
    through; ``skip`` fires none. The returned slots are also the firing keys, so a second recovery
    that recomputes them starts nothing.
    """
    if last_fired is None:
        return []
    first_missed = next_slot(spec, last_fired)
    if first_missed > now:
        return []  # nothing was missed
    if spec.missed != "run_once":
        return []
    latest = last_slot_at_or_before(spec, now)
    return [latest] if latest is not None else [first_missed]


def slot_key(slot: datetime) -> str:
    """The firing key of a schedule slot: the instant, to the second, in UTC."""
    return slot.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


# --- protocols (section 2) ------------------------------------------------------------------------


class Triggers(Protocol):
    async def create_trigger(
        self, ctx: TenantContext, req: TriggerCreate
    ) -> tuple[Trigger, TriggerSecretIssued | None]:
        """Create a trigger on a published version; a webhook's secret is returned once."""
        # Kinds: session, api_key, delegation (installation items). Callers: oaf-api.
        ...

    async def get_trigger(self, ctx: TenantContext, trigger_id: str) -> Trigger:
        """One trigger, without its secret."""
        ...

    async def list_triggers(
        self, ctx: TenantContext, filters: TriggerFilter, page: PageParams
    ) -> Page[Trigger]:
        """Triggers in the tenant, filterable by target and kind."""
        ...

    async def update_trigger(
        self, ctx: TenantContext, trigger_id: str, update: TriggerUpdate
    ) -> Trigger:
        """Change limits, schedule, interval, response mode or allowlist."""
        ...

    async def delete_trigger(self, ctx: TenantContext, trigger_id: str) -> None:
        """Delete a trigger; its URL or address stops answering at once."""
        ...

    async def set_trigger_enabled(
        self, ctx: TenantContext, trigger_id: str, enabled: bool
    ) -> Trigger:
        """Turn one trigger on or off."""
        ...

    async def rotate_webhook_secret(
        self, ctx: TenantContext, trigger_id: str
    ) -> TriggerSecretIssued:
        """Issue a new signing secret or header key, shown once; the old one stops working."""
        ...

    async def set_triggers_enabled_for(
        self,
        ctx: TenantContext,
        target: TriggerTarget,
        enabled: bool,
        *,
        operation_id: str | None = None,
    ) -> int:
        """Turn a target's triggers off (on stop) or on (on publish); returns how many are on.

        On publish ``target.version`` must be the target's current published version, else
        ``trigger.target_not_published`` and nothing changes. On stop ``target.version`` is the
        version that was stopped; a stop is ignored (nothing changes) once a newer version of
        the target is published, so a late stop cannot turn off a later publish's triggers.

        ``operation_id`` is ``SetTriggersEnabledForRequest``'s. With ``startWorkflowTriggers`` or
        ``stopWorkflowTriggers`` (OpenAgenticFramework#657) ``target.version`` must be the live one
        in **both** directions, read under the workflow's lifecycle lock in the transaction that
        writes, else ``trigger.target_not_published`` and nothing changes: unlike a stop of the
        workflow, one that cannot be proven current is refused, never applied."""
        # Kinds: session, api_key, delegation, run (on-behalf-of: an assistant publish, R20).
        ...

    async def fire_test(
        self, ctx: TenantContext, trigger_id: str, input: dict[str, Any] | None = None
    ) -> str:
        """The profile's "test" button and a published workflow's "Run now": one firing, through
        the same firing job as any other, keyed ``test:<uuid>`` so it is never de-duplicated
        against a real delivery, slot or item key.

        With ``input`` omitted (2026-11-28, OpenAgenticFramework#614): an rss or http_poll
        watcher fires once with ``sample_watcher``'s item, which is **not** recorded as seen; a
        schedule fires with ``{slot}`` for the current minute in its time zone; a webhook, an
        email or a connector watcher answers ``trigger.input_required``. A failed fetch is
        ``trigger.sample_failed`` / ``trigger.sample_empty`` and creates no firing. The firing
        records ``requested_by``: the caller's user, or the API key's owner."""
        # Kinds: session, api_key. Callers: oaf-api.
        ...

    async def sample_watcher(self, ctx: TenantContext, spec: WatcherSpec) -> TriggerSample:
        """One fetch of a watcher's source, exactly as a poll fetches and parses it (the same
        ``OutboundRequest`` through ``M10.proxy_fetch``, route kind ``watcher``, the same parser
        and caps), answering the newest item (2026-11-28, OpenAgenticFramework#612).

        No firing, no run, no ``watcher_seen`` write, no watcher row: ``spec`` is a draft's
        ``trigger.watcher`` node settings or a trigger row's. A connector watcher answers
        ``trigger.sample_unavailable``; a failed fetch ``trigger.sample_failed`` (details
        ``{reason}``); a source with no item that has an identity ``trigger.sample_empty``."""
        # Kinds: session, api_key, run (on-behalf-of, serving startWorkflowTestRun only).
        # Callers: oaf-api (M08's test run), and this module's own fire_test.
        ...


class InboundEmailSettingsApi(Protocol):
    async def get_inbound_email_settings(self) -> InboundEmailSettings:
        """The installation's mail domain, or none."""
        # Kinds: none (installation scope, operator). Callers: oaf-api (M17 operator settings).
        ...

    async def update_inbound_email_settings(
        self, settings: InboundEmailSettings
    ) -> InboundEmailSettings:
        """Set or clear the mail domain."""
        ...


def spec_view_of(create: TriggerCreate) -> dict[str, Any]:
    """The part of a spec a caller may read back: everything except anything secret."""
    spec: BaseModel | None = create.webhook or create.schedule or create.watcher or create.email
    assert spec is not None
    return spec.model_dump(mode="json")


def limits_of(create: TriggerCreate) -> TriggerLimitsView:
    return TriggerLimitsView(
        max_running=create.max_running, max_starts_per_minute=create.max_starts_per_minute
    )


# --- the internal listener (ADR 0020) -------------------------------------------------------------


class SetTriggersEnabledForRequest(BaseModel):
    """``set_triggers_enabled_for`` on the wire: the target and whether this is a publish
    (``enabled``) or a stop. The tenant is the caller's credential's, never a field."""

    model_config = _MODEL

    target: TriggerTarget
    enabled: bool
    #: The public operation the caller is serving (amended 2026-11-28, OpenAgenticFramework#656):
    #: one of ``SET_TRIGGERS_OPERATIONS``, any other value ``auth.forbidden``. ``None`` is decided
    #: as before (a start serves the target's publish, a stop serves none). With M08's
    #: ``startWorkflowTriggers`` or ``stopWorkflowTriggers`` M11 checks ``workflow.publish`` on the
    #: workflow inside ``serving_operation`` of it, and refuses a value whose direction is not
    #: ``enabled``'s (``request.validation``), so the assistant's run is admitted to the change a
    #: person approved on its card and to nothing else. The approval itself is M08's to consume
    #: before this call; the run cannot reach this listener (callers: ``api`` only), so the
    #: operation in the run's recorded list never reaches M11 without passing M08. **M11 is where
    #: the version is decided** (OpenAgenticFramework#657): M08's own check is made before the
    #: approval is used, so a publish can move the live version in between. For the two trigger
    #: operations M11 re-reads the live version, naming the operation, under the workflow's
    #: lifecycle lock and in the transaction that writes; any other version, a workflow no longer
    #: published, or a read it cannot make is ``trigger.target_not_published``, nothing changed.
    #: An agent target with a workflow operation, or the reverse, is ``request.validation``.
    #: Optional and additive within this major (ADR 0021 point 8): **left out of the dump when
    #: absent**, because a listener on an earlier kernel forbids the key, so sending ``null`` would
    #: refuse every publish and stop of a newer caller.
    operation_id: str | None = Field(default=None, min_length=1)

    @model_serializer(mode="wrap")
    def _no_absent_operation(self, handler: SerializerFunctionWrapHandler) -> dict[str, Any]:
        data: dict[str, Any] = handler(self)
        if data.get("operation_id") is None:
            data.pop("operation_id", None)
        return data


#: The ``operation_id`` values ``SetTriggersEnabledForRequest`` accepts.
SET_TRIGGERS_OPERATIONS: frozenset[str] = frozenset(
    {"publishAgent", "publishWorkflow", "startWorkflowTriggers", "stopWorkflowTriggers"}
)


class SetTriggersEnabledForResponse(BaseModel):
    """How many of the target's triggers are on afterwards."""

    model_config = _MODEL

    on: int = Field(ge=0)


class SampleWatcherRequest(BaseModel):
    """``sample_watcher`` on the wire: the watcher's settings. The tenant is the caller's
    credential's, never a field."""

    model_config = _MODEL

    spec: WatcherSpec


@contract(module="m11", major=1)
class TriggersInternalV1(Protocol):
    """M11's internal listener, ``/internal/m11/v1/…`` (ADR 0020), served by ``oaf-triggers``.

    ``set_triggers_enabled_for`` is how M6 (and, in phase 4, M8) reach M11 on publish and stop
    (section 2; oaf-triggers#30). ``api`` calls it **after** its publish, stop or delete commits,
    under the publisher's own credential, never from inside the transaction that holds the agent's
    lifecycle lock (M11 takes the same lock, so a call from inside it would wait on itself).

    Mutating but **not deduplicated**: it is idempotent by its own effect (a repeat finds nothing
    to change), and a stored answer replayed for a later call with the same key would hide a
    publish or stop that happened in between.
    """

    @operation(
        callers=frozenset({"api"}),
        kinds=frozenset({"session", "api_key", "delegation", "run"}),
        mutating=True,
        errors=(
            "trigger.target_not_published",
            "trigger.kind_not_available",
            # oaf-kernel#216: a workflow's publish creates and retargets the triggers of its
            # trigger nodes, so a node's schedule, time zone or settings can be refused here.
            "trigger.schedule_invalid",
            "trigger.time_zone_invalid",
            "request.validation",
            "auth.forbidden",
        ),
        max_body_bytes=DEFAULT_MAX_BODY_BYTES,
        returns_secret=False,
        deduplicated=False,
    )
    async def set_triggers_enabled_for(
        self, request: SetTriggersEnabledForRequest
    ) -> SetTriggersEnabledForResponse:
        """``Triggers.set_triggers_enabled_for`` over the wire, with its rules unchanged."""
        ...

    @operation(
        callers=frozenset({"api"}),
        # ``run`` only on-behalf-of, serving M08's ``startWorkflowTestRun`` for the assistant
        # (2026-11-28, OpenAgenticFramework#612); M10 admits that run on route kind ``watcher``.
        kinds=frozenset({"session", "api_key", "run"}),
        mutating=False,
        errors=(
            "trigger.sample_failed",
            "trigger.sample_empty",
            "trigger.sample_unavailable",
            "request.validation",
            "auth.forbidden",
        ),
        max_body_bytes=DEFAULT_MAX_BODY_BYTES,
        returns_secret=False,
    )
    async def sample_watcher(self, request: SampleWatcherRequest) -> TriggerSample:
        """``Triggers.sample_watcher`` over the wire: the newest item of the source, nothing
        fired, started or marked seen."""
        ...
