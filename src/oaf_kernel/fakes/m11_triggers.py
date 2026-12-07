# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""``FakeTriggers``: contract M11 section 6.

Triggers in memory; a secret is returned once and never again; a fake clock drives schedules and
watchers, honouring the time zone and the missed-run policy exactly as the real worker does, because
both compute slots with ``oaf_kernel.contracts.m11_triggers.next_slot``. ``webhook`` runs the whole
R31 sequence against the configured M9 — resolve, authenticate **before the body is parsed**,
enqueue the firing with a pre-allocated run id and a bound job credential, start the run inside
the request, record the outcome, revoke, and only then answer — and returns the status and body
it would send.

What the fake stands in for rather than calls:

* **M09** is real in the sense that matters: it is whatever orchestrator the harness configures,
  normally ``FakeOrchestrator``, and the webhook path starts runs through its
  ``start_triggered_run``, waits with ``await_trigger_response`` and asks ``run_committed`` when a
  start goes unanswered. The limits are M9's to enforce and this fake does not second-guess them.
* **M01** mints and revokes the firing's bound job credential. Given a ``FakeIdentity`` it uses
  that, so a revoked credential really is dead; without one it keeps equivalent rows of its own.
* **M03** verifies a webhook signature by handle (R24): the fake hands the verifier a secret handle
  and never holds the plaintext itself, which is what ``m11_ever_held_plaintext_secret`` reports.
* **M10** is the only way a watcher reaches the outside: every poll goes through ``proxy_fetch`` and
  the calls are recorded.

Control hooks (section 6): ``advance``/``advance_to``, ``downtime``, ``webhook``, ``feed``,
``fail_next``, ``source_fails``, plus the ones the harder tests need — ``start_never_answers``,
``time_out_responses``, ``restart_worker`` and ``poll_once_dying_before_seen``.
"""

import hashlib
import hmac
import json
import secrets
import uuid
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from typing import Any, Literal, Protocol
from zoneinfo import ZoneInfo

from pydantic import SecretStr, ValidationError

from oaf_kernel.context import Actor, TenantContext
from oaf_kernel.contracts.m06_agents import AgentVersionRef
from oaf_kernel.contracts.m08_workflows import TriggerNodeSpec, WorkflowVersionRef
from oaf_kernel.contracts.m09_orchestrator import (
    FileRef,
    TriggerLimits,
    allowed_response_headers,
)
from oaf_kernel.contracts.m11_triggers import (
    ERROR_CODES,
    FIRING_CREDENTIAL_MAX_LIFETIME,
    INBOUND_EMAIL_LOCAL_PART_ALPHABET,
    INBOUND_EMAIL_LOCAL_PART_LENGTH,
    INBOUND_EMAIL_MAX_BYTES,
    SET_TRIGGERS_OPERATIONS,
    UNAVAILABLE_WATCHER_KINDS,
    WATCHER_FAILING_AFTER,
    WATCHER_STOPPED_AFTER,
    WEBHOOK_BODY_MAX_BYTES,
    ConnectorWatcher,
    Firing,
    FiringOutcome,
    InboundEmailRunInput,
    InboundEmailSettings,
    ScheduleSpec,
    Trigger,
    TriggerCreate,
    TriggerFilter,
    TriggerKind,
    TriggerSample,
    TriggerSecretIssued,
    TriggerTarget,
    TriggerUpdate,
    WatcherSpec,
    WebhookSpec,
    last_slot_at_or_before,
    missed_slots,
    next_slot,
    slot_key,
    spec_view_of,
)
from oaf_kernel.errors import ApiError
from oaf_kernel.fakes.clock import FakeClock
from oaf_kernel.fakes.m09_orchestrator import BoundTrigger
from oaf_kernel.ids import new_id
from oaf_kernel.pagination import Page, PageParams

__all__ = [
    "API_ORIGIN",
    "RETRY_AFTER_S",
    "EmailAttachment",
    "FakeTriggers",
    "MailReply",
    "StoredFile",
    "ModuleEvent",
    "SignatureVault",
    "WebhookReply",
]

API_ORIGIN = "https://api.planted.invalid"


@dataclass(frozen=True)
class EmailAttachment:
    """One attachment of a delivered message (the fake's SMTP side)."""

    name: str
    content_type: str
    data: bytes


@dataclass(frozen=True)
class MailReply:
    """What the SMTP listener answers (P4S-29): 250 accepted, 550 refused (unknown address, sender
    not allowed, inbound email off), 552 over the size cap. ``code`` names the M11 code when the
    contract has one."""

    smtp: int
    code: str | None = None
    run_id: str | None = None


@dataclass(frozen=True)
class StoredFile:
    """An attachment the intake job stored through ``M18.store_file`` (owner kind ``trigger``)."""

    file_id: str
    tenant_id: str
    trigger_id: str
    name: str
    content_type: str
    size: int


RETRY_AFTER_S = 5
# Kernel codes M11 section 5 lists as also returned, with the statuses errors.py gives them.
_KERNEL_STATUS = {"auth.unauthenticated": 401, "auth.forbidden": 403, "request.validation": 422}
_ADMIN_ONLY_TARGET = "diagnostic"  # P2-G2: only a tenant admin may point a trigger at it


def _err(code: str, **details: Any) -> ApiError:
    status = ERROR_CODES.get(code)
    return ApiError(code, status=status if status is not None else 400, details=details)


@dataclass
class ModuleEvent:
    type: str
    payload: dict[str, Any]
    tenant_id: str | None


@dataclass
class WebhookReply:
    """What ``receiveWebhook`` would send: the status, the body and the headers."""

    status: int
    body: dict[str, Any] = field(default_factory=dict)
    headers: dict[str, str] = field(default_factory=dict)
    error_code: str | None = None


class SignatureVault:
    """M3's half of R24: it holds the secret, M11 holds only a handle.

    ``verify_webhook_signature(secret_id, endpoint_id, body, signature)`` is the call M11 makes.
    The secret never leaves this object, which is what lets the suite assert that M11 never held
    the plaintext.
    """

    def __init__(self) -> None:
        self._secrets: dict[str, str] = {}
        self.verifications = 0

    def store(self, secret: str) -> str:
        handle = new_id("sec")
        self._secrets[handle] = secret
        return handle

    def verify_webhook_signature(
        self, secret_id: str, endpoint_id: str, body: bytes, signature: str
    ) -> bool:
        self.verifications += 1
        secret = self._secrets.get(secret_id)
        if secret is None:
            return False
        expected = hmac.new(
            secret.encode(), endpoint_id.encode() + b"." + body, hashlib.sha256
        ).hexdigest()
        return hmac.compare_digest(expected, signature)

    def sign(self, secret: str, endpoint_id: str, body: bytes) -> str:
        """What a well-behaved sender computes. Here so a test can send a real signature."""
        return hmac.new(
            secret.encode(), endpoint_id.encode() + b"." + body, hashlib.sha256
        ).hexdigest()

    def key_hash(self, secret: str) -> str:
        return hashlib.sha256(secret.encode()).hexdigest()


class Orchestrator(Protocol):
    """The part of M9 the webhook, schedule and watcher paths use."""

    async def start_triggered_run(
        self,
        ctx: TenantContext,
        trigger_id: str,
        firing_key: str,
        input: dict[str, Any],
        limits: TriggerLimits,
        run_id: str,
        target: TriggerTarget,
        source_node_id: str | None,
    ) -> Any: ...

    async def await_trigger_response(
        self, ctx: TenantContext, trigger_id: str, run_id: str, timeout_s: float
    ) -> Any: ...

    async def run_committed(self, run_id: str) -> bool: ...


class Credentials(Protocol):
    """M1's half: ``oaf.mint_bound_job_credential`` and the liveness M9 re-checks at commit.

    ``FakeIdentity`` satisfies this. It matters that the credential really comes from M1: M9
    re-reads it in the transaction that commits the run, so a credential this module invented
    would be refused there — which is exactly what the first run of this suite showed.
    """

    def issue(
        self, kind: Any, tenant: str, subject: str, expires_in: timedelta
    ) -> tuple[Any, TenantContext | None]: ...
    def credential_is_live(self, ctx: TenantContext) -> bool: ...
    def revoke_credential(self, ctx: TenantContext) -> None: ...


@dataclass
class _TriggerRow:
    id: str
    tenant_id: str
    kind: TriggerKind
    target: TriggerTarget
    enabled: bool
    disabled_by_suspension: bool
    max_running: int
    max_starts_per_minute: int
    spec_view: dict[str, Any]
    created_at: datetime
    created_by: str
    schedule: ScheduleSpec | None = None
    last_fired_slot: datetime | None = None
    # webhook
    hook_token: str | None = None
    auth_mode: Literal["signature", "header_key"] | None = None
    response_mode: Literal["at_once", "with_result"] | None = None
    timeout_s: int = 30
    secret_handle: str | None = None  # a signing secret: M3's handle, never the value
    key_hash: str | None = None  # a header key: its hash, never the value
    # watcher
    interval_s: int = 60
    status: Literal["active", "failing", "stopped"] = "active"
    failures_in_a_row: int = 0
    address: str | None = None
    # email (phase 4, P4S-29)
    local_part: str | None = None
    sender_allowlist: tuple[str, ...] | None = None
    # A workflow's trigger node (fix I18): a republish keeps this row for an unchanged node id.
    source_node_id: str | None = None


@dataclass
class _FiringRow:
    id: str  # a random uuid: the only key `oaf.firing_outcome` takes
    trigger_id: str
    tenant_id: str
    firing_key: str
    run_id: str  # pre-allocated, before the run exists
    outcome: FiringOutcome
    created_at: datetime
    slot: datetime | None = None
    credentials: list[TenantContext] = field(default_factory=list)
    credential_expires_at: datetime | None = None
    reopened: bool = False
    response: dict[str, Any] | None = None
    # Who pressed "Run now" or the test button (2026-11-28, OpenAgenticFramework#614): set only by
    # ``fire_test``, from the caller's actor, never from the request; null on every other firing.
    requested_by: str | None = None


#: The two operations of ``SET_TRIGGERS_OPERATIONS`` that change a live version's triggers, with the
#: direction each one names (OpenAgenticFramework#656).
_WORKFLOW_TRIGGER_OPERATIONS = {"startWorkflowTriggers": True, "stopWorkflowTriggers": False}


def _check_set_operation(operation_id: str, target: TriggerTarget, enabled: bool) -> None:
    """``SetTriggersEnabledForRequest.operation_id``: an unknown value is refused, and one whose
    direction or target kind is not the call's is ``request.validation``."""
    if operation_id not in SET_TRIGGERS_OPERATIONS:
        raise ApiError("auth.forbidden", status=403)
    kind = "agent" if operation_id == "publishAgent" else "workflow"
    if target.kind != kind or enabled is not _WORKFLOW_TRIGGER_OPERATIONS.get(operation_id, True):
        raise ApiError("request.validation", status=_KERNEL_STATUS["request.validation"])


class WorkflowTriggerNodes(Protocol):
    """M08's ``trigger_nodes``: a published workflow version's trigger nodes (phase 4, fix I18).
    ``FakeWorkflows`` satisfies this."""

    async def trigger_nodes(
        self, ctx: TenantContext, ref: WorkflowVersionRef
    ) -> list[TriggerNodeSpec]: ...

    def live_version(self, tenant_id: str, workflow_id: str) -> int | None:
        """The live version now, ``None`` when none: M11's read under the lifecycle lock, so it
        is synchronous and nothing runs between it and the write (OpenAgenticFramework#657)."""
        ...


class PublishedAgents(Protocol):
    """M06's ``current_published``: the agent's live version, ``agent.not_published`` when it is a
    draft or stopped (phase 3, agent triggers)."""

    async def current_published(self, ctx: TenantContext, agent_id: str) -> AgentVersionRef: ...


class FakeTriggers:
    """M11's fake: ``Triggers``, ``InboundEmailSettingsApi`` and the three worker loops."""

    def __init__(
        self,
        clock: FakeClock | None = None,
        *,
        orchestrator: Orchestrator,
        credentials: Credentials | None = None,
        vault: SignatureVault | None = None,
        is_admin: Callable[[TenantContext], bool] | None = None,
        api_origin: str = API_ORIGIN,
        agents: PublishedAgents | None = None,
        workflows: WorkflowTriggerNodes | None = None,
    ) -> None:
        self.clock = clock or FakeClock()
        # Phase 4: M08, read inside ``set_triggers_enabled_for`` on a workflow's publish. M08 calls
        # this fake from its publish, so the two are built apart and joined by setting this.
        self.workflows = workflows
        # Phase 3: M06, for an agent target's published check. Without it no agent version is
        # published, so an agent trigger is refused: a check that cannot tell must refuse.
        self._agents = agents
        self.orchestrator = orchestrator
        self._credentials = credentials
        self.vault = vault or SignatureVault()
        # P2-G2: only a tenant admin may point a trigger at the diagnostic definition. The role
        # is M1's to know, so without that seam this fake cannot tell, and an authorisation
        # check that cannot tell must refuse. The first version defaulted to "any user is an
        # admin", which grants the thing it was written to withhold.
        self._is_admin = is_admin or (lambda ctx: False)
        self._api_origin = api_origin

        self._triggers: dict[str, _TriggerRow] = {}
        self._by_token: dict[str, str] = {}
        self._firings: dict[str, _FiringRow] = {}
        self._seen: dict[str, list[str]] = {}
        self._feed: dict[str, list[str]] = {}
        # ``feed_url`` (OpenAgenticFramework#612): what a sample fetch of a spec with no trigger row
        # finds at a URL, items or the failure reason ``trigger.sample_failed`` carries.
        self._feed_urls: dict[str, list[str | dict[str, Any]] | str] = {}
        self.sample_calls: list[dict[str, Any]] = []
        self._fail_polls: dict[str, int] = {}
        self._tenants: dict[str, Literal["active", "suspended", "deleted"]] = {}
        self._own_credentials: dict[str, bool] = {}  # credential hash -> live
        # What `oaf.mint_bound_job_credential('webhook_firing', firing_id)` binds: the credential
        # knows its own firing, so a start checks the credential rather than its caller's word.
        self._credential_firing: dict[str, str] = {}
        self._inbound = InboundEmailSettings()
        self._fail_next: dict[str, str] = {}
        self._planted_response: dict[str, Any] | None = None
        self._planted_response_headers: dict[str, str] = {}

        self.outbox: list[ModuleEvent] = []
        self.steps: list[str] = []
        self.start_calls: list[dict[str, Any]] = []
        self.proxy_fetch_calls: list[str] = []
        self.stored_files: list[StoredFile] = []
        self.outside_fetches: int = 0
        self.held_plaintext_secret = False
        self.worker_state: dict[str, Any] = {}
        self.recovery_firings: list[str] = []

        self._schedule_starts: list[tuple[_TriggerRow, _FiringRow]] = []
        self._start_never_answers = False
        self._next_start_commits = True
        self._time_out_responses = False
        self._recovering = False

    # --- control hooks (section 6) -------------------------------------------------------------

    async def advance(self, delta: timedelta) -> None:
        await self.advance_to(self.clock.now() + delta)

    async def advance_to(self, moment: datetime) -> None:
        """Move the clock, running the schedule loop over every slot it passes."""
        ahead = moment.astimezone(UTC) - self.clock.now()
        if ahead < timedelta(0):
            raise ValueError("the clock does not go backwards")
        self.clock.advance(ahead)
        self._run_schedules()
        await self.run_pending_starts()

    async def downtime(self, hours: float) -> None:
        """The platform is down for ``hours`` and then comes back.

        Nothing runs while it is down — that is the point — so the clock jumps and the next loop
        applies the missed-run policy instead of firing every slot it slept through.
        """
        self.clock.advance(timedelta(hours=hours))
        self._recovering = True
        self.recovery_firings = []
        self._run_schedules()
        self._recovering = False
        await self.run_pending_starts()

    def fail_next(self, operation: str, code: str) -> None:
        if code not in ERROR_CODES:
            raise ValueError(f"{code!r} is not an M11 section 5 code")
        self._fail_next[operation] = code

    def plant_firing_job(self, ctx: TenantContext, target: TriggerTarget) -> TenantContext:
        """A ``job`` credential as a firing of a trigger pinning ``target`` holds one, for a
        test of what such a credential may read (oaf-kernel#218).

        The row is planted rather than created through ``create_trigger``, so a test needs
        neither a tenant admin nor a published target to exercise the firing's own reads. The
        trigger row, the firing and the binding are the real ones, so ``bound_trigger`` answers
        from the same tables a fired trigger writes -- including its tenant.
        """
        row = self._new_row(ctx, TriggerCreate(target=target, webhook=WebhookSpec()))
        self._add_row(row)
        firing = self._insert_firing(row, f"planted:{new_id('fkey')}")
        return firing.credentials[0]

    def source_fails(self, trigger_id: str, times: int) -> None:
        """The watcher's source fails its next ``times`` polls."""
        self._fail_polls[trigger_id] = times

    def feed(self, trigger_id: str, items: Sequence[str]) -> None:
        """What the sample watcher sees on its next poll."""
        self._feed[trigger_id] = list(items)

    def feed_url(self, url: str, items: Sequence[str | dict[str, Any]] | str) -> None:
        """What a sample fetch finds at ``url`` (OpenAgenticFramework#612): items (a string is an
        item key, a dict an RSS item ``{guid, link, title, published, summary}``), or a string
        that is the reason ``trigger.sample_failed`` carries (``egress.unreachable``,
        ``http_404``, ``source_unreadable``, ``timeout``)."""
        self._feed_urls[url] = items if isinstance(items, str) else list(items)

    def start_never_answers(self, on: bool = True, *, commits: bool = True) -> None:
        """M9 does not answer the start. ``commits`` says whether it committed anyway."""
        self._start_never_answers = on
        self._next_start_commits = commits

    def time_out_responses(self) -> None:
        self._time_out_responses = True

    def respond_to_next(
        self, body: Mapping[str, Any], headers: Mapping[str, str] | None = None
    ) -> None:
        """The next with-result answer, standing in for M9's. ``headers`` arrives already
        allow-listed, as ``TriggerResponse`` hands it over (oaf-kernel#229)."""
        self._planted_response = dict(body)
        self._planted_response_headers = dict(headers or {})
        self._time_out_responses = False

    def restart_worker(self) -> None:
        """The worker dies and comes back: in-memory state goes, rows stay."""
        self.worker_state.clear()
        self.steps.clear()

    def rewind_schedule_cursor(self, trigger_id: str, *, slots_back: int) -> None:
        """A worker that comes back believing it had got less far than it had.

        The cursor is an optimisation; the firing key is the guarantee. Rewinding it is how a
        test reaches the case the contract names — a restart recomputing a slot it already
        fired — without which "a slot never fires twice" is never actually exercised.
        """
        row = self._triggers[trigger_id]
        assert row.schedule is not None
        cursor = row.last_fired_slot or row.created_at
        for _ in range(slots_back):
            earlier = last_slot_at_or_before(row.schedule, cursor - timedelta(seconds=1))
            if earlier is None:
                break
            cursor = earlier
        row.last_fired_slot = cursor

    def _enter(self, operation: str) -> None:
        code = self._fail_next.pop(operation, None)
        if code is not None:
            raise _err(code)

    # --- tenancy (section 4, consumed events) ----------------------------------------------------

    def set_tenant(self, tenant_id: str, state: Literal["active", "suspended", "deleted"]) -> None:
        self._tenants[tenant_id] = state

    def _tenant_state(self, tenant_id: str) -> str:
        return self._tenants.get(tenant_id, "active")

    def on_tenant_suspended(self, tenant_id: str) -> None:
        """Stop every enabled trigger and remember which ones the suspension turned off."""
        self.set_tenant(tenant_id, "suspended")
        for row in self._triggers.values():
            if row.tenant_id == tenant_id and row.enabled:
                row.enabled = False
                row.disabled_by_suspension = True
                self._emit("trigger.trigger.disabled", row, {"by": "suspension"})

    def on_tenant_reactivated(self, tenant_id: str) -> None:
        """Re-enable exactly those; a trigger a person turned off stays off."""
        self.set_tenant(tenant_id, "active")
        for row in self._triggers.values():
            if row.tenant_id == tenant_id and row.disabled_by_suspension:
                row.enabled = True
                row.disabled_by_suspension = False
                self._emit("trigger.trigger.enabled", row, {"by": "reactivation"})

    def on_tenant_deleted(self, tenant_id: str) -> None:
        """Stop every trigger for good: unlike a suspension, nothing marks them to come back, so
        neither a reactivation nor a restore turns one on again (M02 section 2)."""
        self.set_tenant(tenant_id, "deleted")
        for row in self._triggers.values():
            if row.tenant_id == tenant_id and row.enabled:
                row.enabled = False
                row.disabled_by_suspension = False
                self._emit("trigger.trigger.disabled", row, {"by": "deletion"})

    def on_tenant_restored(self, tenant_id: str) -> None:
        """Clear the flag and re-enable **nothing**: deletion destroyed the secrets (M02)."""
        self.set_tenant(tenant_id, "active")
        for row in self._triggers.values():
            if row.tenant_id == tenant_id:
                row.disabled_by_suspension = False

    # --- helpers ----------------------------------------------------------------------------------

    def _emit(self, type_: str, row: _TriggerRow | None, payload: dict[str, Any]) -> None:
        body = dict(payload)
        if row is not None:
            body.setdefault("trigger_id", row.id)
        self.outbox.append(
            ModuleEvent(type=type_, payload=body, tenant_id=None if row is None else row.tenant_id)
        )

    def _row(self, ctx: TenantContext, trigger_id: str) -> _TriggerRow:
        row = self._triggers.get(trigger_id)
        if row is None or row.tenant_id != ctx.tenant_id:
            raise _err("trigger.not_found")
        return row

    def _view(self, row: _TriggerRow) -> Trigger:
        from oaf_kernel.contracts.m11_triggers import TriggerLimitsView

        return Trigger(
            id=row.id,
            kind=row.kind,
            target=row.target,
            enabled=row.enabled,
            limits=TriggerLimitsView(
                max_running=row.max_running, max_starts_per_minute=row.max_starts_per_minute
            ),
            spec_view=row.spec_view,
            url=None if row.hook_token is None else f"{self._api_origin}/v1/hooks/{row.hook_token}",
            address=self._address(row),
            created_at=row.created_at,
        )

    def _address(self, row: _TriggerRow) -> str | None:
        """``<local part>@in.<mail domain>``; none while inbound email is off (no domain set)."""
        domain = self._inbound.mail_domain
        if row.local_part is None or domain is None:
            return None
        return f"{row.local_part}@in.{domain}"

    def _job_context(self, row: _TriggerRow, firing_id: str) -> TenantContext:
        """``oaf.mint_bound_job_credential``: a job credential bound to one firing.

        The binding is recorded against the credential, not against the caller's arguments, so
        ``_start`` can refuse a credential offered for somebody else's trigger.
        """
        if self._credentials is not None:
            _, ctx = self._credentials.issue(
                "job", row.tenant_id, new_id("job"), FIRING_CREDENTIAL_MAX_LIFETIME
            )
            assert ctx is not None
            self._credential_firing[ctx.credential_hash.get_secret_value()] = firing_id
            return ctx
        ctx = TenantContext(
            tenant_id=row.tenant_id,
            actor=Actor(kind="job", id=new_id("job")),
            credential="job",
            credential_hash=SecretStr(f"planted-job-{new_id('crd')}"),
            source="system",
            request_id=new_id("req"),
        )
        self._own_credentials[ctx.credential_hash.get_secret_value()] = True
        self._credential_firing[ctx.credential_hash.get_secret_value()] = firing_id
        return ctx

    def _revoke(self, ctx: TenantContext) -> None:
        if self._credentials is not None:
            self._credentials.revoke_credential(ctx)
        self._own_credentials[ctx.credential_hash.get_secret_value()] = False

    async def bound_trigger(self, ctx: TenantContext) -> BoundTrigger | None:
        """``oaf.bound_trigger_target()``, as M9 reads it on a triggered start (oaf-kernel#216):
        the trigger this job credential's firing belongs to, the target that row pins now and the
        row's ``source_node_id`` (oaf-orchestrator#104). None for a credential bound to no firing
        of this tenant."""
        firing_id = self._credential_firing.get(ctx.credential_hash.get_secret_value())
        if firing_id is None:
            return None
        row = self._triggers.get(self._firings[firing_id].trigger_id)
        if row is None or row.tenant_id != ctx.tenant_id:
            return None
        firing = self._firings[firing_id]
        # ``requested_by`` only for a live test firing (OpenAgenticFramework#614).
        requested_by = firing.requested_by if firing.firing_key.startswith("test:") else None
        return BoundTrigger(row.id, row.target, row.source_node_id, requested_by)

    async def bound_to_a_firing(self, ctx: TenantContext) -> bool:
        """Whether this credential was minted for a firing, even of a trigger since deleted: the
        binding is the credential's, as M01 holds it (glue#507)."""
        return ctx.credential_hash.get_secret_value() in self._credential_firing

    def credential_is_live(self, ctx: TenantContext) -> bool:
        if self._credentials is not None:
            return self._credentials.credential_is_live(ctx)
        return self._own_credentials.get(ctx.credential_hash.get_secret_value(), False)

    # --- Triggers (section 2) ---------------------------------------------------------------------

    async def create_trigger(
        self, ctx: TenantContext, req: TriggerCreate
    ) -> tuple[Trigger, TriggerSecretIssued | None]:
        self._enter("create_trigger")
        self._admin_only(ctx, req.target)
        await self._require_published(ctx, req.target)
        row = self._new_row(ctx, req)
        issued: TriggerSecretIssued | None = None
        if req.webhook is not None:
            secret = secrets.token_urlsafe(32)
            self._store_secret(row, secret)
            issued = TriggerSecretIssued(trigger_id=row.id, secret=SecretStr(secret))
        self._add_row(row)
        return self._view(row), issued

    def _new_row(
        self, ctx: TenantContext, req: TriggerCreate, *, source_node_id: str | None = None
    ) -> _TriggerRow:
        """A trigger row for ``req``, not yet stored. A webhook gets its address and no secret:
        its creator stores one (``create_trigger``) or its node panel rotates one in."""
        row = _TriggerRow(
            id=new_id("trg"),
            tenant_id=ctx.tenant_id,
            kind=req.kind,
            target=req.target,
            enabled=True,
            disabled_by_suspension=False,
            max_running=req.max_running,
            max_starts_per_minute=req.max_starts_per_minute,
            spec_view=spec_view_of(req),
            created_at=self.clock.now(),
            created_by=ctx.actor.id,
            source_node_id=source_node_id,
        )
        if req.webhook is not None:
            row.hook_token = secrets.token_urlsafe(24)
            row.auth_mode = req.webhook.auth_mode
            row.response_mode = req.webhook.response_mode
            row.timeout_s = req.webhook.timeout_s
        elif req.schedule is not None:
            row.schedule = req.schedule
            next_slot(req.schedule, self.clock.now())  # validates zone and shape at creation
            row.last_fired_slot = self.clock.now()
        elif req.watcher is not None:
            source = req.watcher.source
            if isinstance(source, ConnectorWatcher) and source.kind in UNAVAILABLE_WATCHER_KINDS:
                raise _err("watcher.kind_unavailable")  # P4S-30: no IMAP egress route yet
            row.interval_s = req.watcher.interval_s
        else:
            assert req.email is not None
            row.local_part = "".join(
                secrets.choice(INBOUND_EMAIL_LOCAL_PART_ALPHABET)
                for _ in range(INBOUND_EMAIL_LOCAL_PART_LENGTH)
            )
            allow = req.email.sender_allowlist
            row.sender_allowlist = None if allow is None else tuple(a.lower() for a in allow)
        return row

    def _add_row(self, row: _TriggerRow) -> None:
        if row.hook_token is not None:
            self._by_token[row.hook_token] = row.id
        if row.kind == "watcher":
            self._seen[row.id] = []
        self._triggers[row.id] = row
        self._emit(
            "trigger.trigger.created",
            row,
            {"kind": row.kind, "target": row.target.model_dump(mode="json")},
        )

    def _admin_only(self, ctx: TenantContext, target: TriggerTarget) -> None:
        """A diagnostic-target trigger is admin-only, whatever the credential kind (P2-G2)."""
        if target.kind == _ADMIN_ONLY_TARGET and not self._is_admin(ctx):
            raise ApiError("auth.forbidden", status=403)

    async def _require_published(self, ctx: TenantContext, target: TriggerTarget) -> None:
        """An agent target must be the agent's current published version (6.6, M06's
        ``current_published``). Workflow targets join in phase 4; the diagnostic one is always
        published."""
        if target.kind != "agent":
            return
        if self._agents is None:
            raise _err("trigger.target_not_published")
        try:
            live = await self._agents.current_published(ctx, target.id)
        except ApiError as exc:
            if exc.code == "agent.not_published":
                raise _err("trigger.target_not_published") from None
            raise
        if live.version != target.version:
            raise _err("trigger.target_not_published")

    def _store_secret(self, row: _TriggerRow, secret: str) -> None:
        """A signing secret goes to M3 and comes back as a handle; a header key is hashed here.

        Either way the plaintext is not kept: ``held_plaintext_secret`` stays False, and the suite
        asserts it, because R24's whole point is that M11 cannot leak what it does not hold.
        """
        if row.auth_mode == "signature":
            row.secret_handle = self.vault.store(secret)
            row.key_hash = None
        else:
            row.key_hash = self.vault.key_hash(secret)
            row.secret_handle = None

    async def get_trigger(self, ctx: TenantContext, trigger_id: str) -> Trigger:
        self._enter("get_trigger")
        return self._view(self._row(ctx, trigger_id))

    async def list_triggers(
        self, ctx: TenantContext, filters: TriggerFilter, page: PageParams
    ) -> Page[Trigger]:
        self._enter("list_triggers")
        rows = [
            self._view(row)
            for row in self._triggers.values()
            if row.tenant_id == ctx.tenant_id
            and (filters.kind is None or row.kind == filters.kind)
            and (filters.target_kind is None or row.target.kind == filters.target_kind)
            and (filters.target_id is None or row.target.id == filters.target_id)
        ]
        return Page(items=rows[: page.limit], next_cursor=None)

    async def update_trigger(
        self, ctx: TenantContext, trigger_id: str, update: TriggerUpdate
    ) -> Trigger:
        self._enter("update_trigger")
        row = self._row(ctx, trigger_id)
        self._admin_only(ctx, row.target)
        if update.max_running is not None:
            row.max_running = update.max_running
        if update.max_starts_per_minute is not None:
            row.max_starts_per_minute = update.max_starts_per_minute
        if update.schedule is not None:
            next_slot(update.schedule, self.clock.now())
            row.schedule = update.schedule
            row.spec_view = update.schedule.model_dump(mode="json")
        if update.response_mode is not None:
            row.response_mode = update.response_mode
        if update.interval_s is not None:
            row.interval_s = update.interval_s
        self._emit("trigger.trigger.updated", row, {"kind": row.kind})
        return self._view(row)

    async def delete_trigger(self, ctx: TenantContext, trigger_id: str) -> None:
        self._enter("delete_trigger")
        row = self._row(ctx, trigger_id)
        if row.hook_token is not None:
            self._by_token.pop(row.hook_token, None)  # the URL stops answering at once
        self._triggers.pop(trigger_id, None)
        self._emit("trigger.trigger.deleted", row, {"kind": row.kind})

    async def set_trigger_enabled(
        self, ctx: TenantContext, trigger_id: str, enabled: bool
    ) -> Trigger:
        self._enter("set_trigger_enabled")
        row = self._row(ctx, trigger_id)
        self._admin_only(ctx, row.target)
        if enabled:
            await self._require_published(ctx, row.target)
        row.enabled = enabled
        row.disabled_by_suspension = False  # a person's decision, not a suspension's
        self._emit(
            "trigger.trigger.enabled" if enabled else "trigger.trigger.disabled",
            row,
            {"by": ctx.actor.id},
        )
        return self._view(row)

    async def rotate_webhook_secret(
        self, ctx: TenantContext, trigger_id: str
    ) -> TriggerSecretIssued:
        self._enter("rotate_webhook_secret")
        row = self._row(ctx, trigger_id)
        if row.kind != "webhook":
            raise _err("trigger.no_secret")
        secret = secrets.token_urlsafe(32)
        self._store_secret(row, secret)  # the old one stops working here
        self._emit("trigger.secret.rotated", row, {})
        return TriggerSecretIssued(trigger_id=row.id, secret=SecretStr(secret))

    async def set_triggers_enabled_for(
        self,
        ctx: TenantContext,
        target: TriggerTarget,
        enabled: bool,
        *,
        operation_id: str | None = None,
    ) -> int:
        """On stop, every trigger of the target goes off. On publish, they come back on pointed
        at the new version; for a workflow, M08's ``trigger_nodes`` of that version decides
        (fix I18): a node id that had a trigger keeps it (its id, URL and secret), a new node id
        gets a new trigger, and the trigger of a node the version no longer has stays off.

        With a trigger operation (OpenAgenticFramework#657) the target's version must be the live
        one in both directions, read with nothing awaited between the read and the write (the real
        call reads it under the workflow's lifecycle lock, in the transaction that writes)."""
        self._enter("set_triggers_enabled_for")
        if operation_id is not None:
            _check_set_operation(operation_id, target, enabled)
            self._require_live(ctx, target, operation_id)  # before a version's nodes are read
        nodes: dict[str, TriggerNodeSpec] | None = None
        if enabled and target.kind == "workflow" and self.workflows is not None:
            ref = WorkflowVersionRef(workflow_id=target.id, version=target.version)
            try:
                nodes = {n.node_id: n for n in await self.workflows.trigger_nodes(ctx, ref)}
            except ApiError:
                # A version that stopped being live while its nodes were read is not live: that
                # is the answer, not whatever the read itself refused with.
                self._require_live(ctx, target, operation_id)
                raise
        # A new node's trigger is built, and so validated, before any row changes: a refused
        # node (``trigger.schedule_invalid``, ``trigger.time_zone_invalid``, ``request.validation``)
        # leaves every trigger of the target as it was, as the real call's one transaction does.
        existing = {
            row.source_node_id
            for row in self._triggers.values()
            if row.tenant_id == ctx.tenant_id
            and row.target.id == target.id
            and row.target.kind == target.kind
            and row.source_node_id is not None
        }
        added: list[_TriggerRow] = []
        for node_id, spec in (nodes or {}).items():
            if node_id in existing:
                continue
            try:
                req = TriggerCreate.model_validate({"target": target, spec.kind: spec.spec})
            except ValidationError:
                raise ApiError(
                    "request.validation", status=_KERNEL_STATUS["request.validation"]
                ) from None
            added.append(self._new_row(ctx, req, source_node_id=node_id))
        self._require_live(ctx, target, operation_id)  # decides: nothing is awaited from here on
        on = 0
        for row in self._triggers.values():
            if (
                row.tenant_id != ctx.tenant_id
                or row.target.id != target.id
                or row.target.kind != target.kind
            ):
                continue  # an agent and a workflow may share an id
            if nodes is not None and row.source_node_id is not None:
                if row.source_node_id not in nodes:
                    row.enabled = False  # its node was removed
                    continue
            row.enabled = enabled
            if enabled:
                row.target = target  # retargeted to the new published version
                on += 1
        for new_row in added:
            self._add_row(new_row)
            on += 1
        return on

    def _require_live(
        self, ctx: TenantContext, target: TriggerTarget, operation_id: str | None
    ) -> None:
        """A trigger operation's target must be the workflow's live version now."""
        if operation_id in _WORKFLOW_TRIGGER_OPERATIONS and (
            self.workflows is None
            or self.workflows.live_version(ctx.tenant_id, target.id) != target.version
        ):
            raise _err("trigger.target_not_published")

    def node_triggers(self, tenant: str, workflow_id: str) -> dict[str, Trigger]:
        """Inspection: the triggers of a workflow's trigger nodes, by node id (on or off)."""
        return {
            row.source_node_id: self._view(row)
            for row in self._triggers.values()
            if row.tenant_id == tenant
            and row.target.kind == "workflow"
            and row.target.id == workflow_id
            and row.source_node_id is not None
        }

    async def fire_test(
        self, ctx: TenantContext, trigger_id: str, input: dict[str, Any] | None = None
    ) -> str:
        """The test button and "Run now": one firing through the same firing job as any other
        (m10). With no input (OpenAgenticFramework#614) the trigger's own sample: a feed's newest
        item (not marked seen), a schedule's current slot, else ``trigger.input_required``."""
        self._enter("fire_test")
        row = self._row(ctx, trigger_id)
        if not row.enabled:
            raise _err("trigger.disabled")
        if input is None:
            input = await self._own_sample(ctx, row)
        firing = self._insert_firing(row, f"test:{new_id('tst')}")
        # The caller's own user; an API key's owner is M01's to know, which this fake is not.
        firing.requested_by = ctx.actor.id if ctx.actor.kind == "user" else None
        await self._start(row, firing, input)
        self._finish(firing)
        return firing.run_id

    async def _own_sample(self, ctx: TenantContext, row: _TriggerRow) -> dict[str, Any]:
        """``fire_test``'s input when none is given (M11 amendment 2026-11-28, point 2)."""
        if row.kind == "schedule" and row.schedule is not None:
            zone = ZoneInfo(row.schedule.time_zone)
            minute = self.clock.now().astimezone(zone).replace(second=0, microsecond=0)
            return {"slot": slot_key(minute)}
        if row.kind == "watcher" and row.spec_view.get("url") is not None:
            spec = WatcherSpec.model_validate(row.spec_view)
            if not isinstance(spec.source, ConnectorWatcher):
                return (await self._sample(ctx, spec, row)).item
        raise _err("trigger.input_required")

    async def sample_watcher(self, ctx: TenantContext, spec: WatcherSpec) -> TriggerSample:
        """One fetch of the source, the newest item; nothing fired, started or marked seen."""
        self._enter("sample_watcher")
        if ctx.credential not in {"session", "api_key", "run"}:
            raise ApiError("auth.credential_kind_not_accepted", status=403)
        return await self._sample(ctx, spec, None)

    async def _sample(
        self, ctx: TenantContext, spec: WatcherSpec, row: _TriggerRow | None
    ) -> TriggerSample:
        if isinstance(spec.source, ConnectorWatcher) or spec.url is None:
            raise _err("trigger.sample_unavailable")
        self.proxy_fetch_calls.append(spec.url)  # R8: only through M10.proxy_fetch
        self.sample_calls.append({"tenant_id": ctx.tenant_id, "url": spec.url})
        found: list[str | dict[str, Any]] | str | None = None
        if row is not None and row.id in self._feed:
            found = list(self._feed[row.id])
        if found is None:
            found = self._feed_urls.get(spec.url, [])
        if isinstance(found, str):
            raise _err("trigger.sample_failed", reason=found)
        items = [_sample_item(raw) for raw in found]
        items = [item for item in items if item[0]]
        if not items:
            raise _err("trigger.sample_empty")
        published = [_published(item) for _, item in items]
        dated = [(moment, n) for n, moment in enumerate(published) if moment is not None]
        newest = max(dated)[1] if len(dated) == len(items) else 0
        key, item = items[newest]
        title = item.get("title") if isinstance(item.get("title"), str) else None
        return TriggerSample(
            item=item, item_key=key, title=title, fetched_at=self.clock.now(), source=spec.source
        )

    # --- firings ----------------------------------------------------------------------------------

    def _insert_firing(
        self, row: _TriggerRow, firing_key: str, *, slot: datetime | None = None
    ) -> _FiringRow:
        firing = _FiringRow(
            # Fix round 5: a random uuid, because it is the only key `oaf.firing_outcome` takes.
            id=f"frg_{uuid.uuid4().hex}",
            trigger_id=row.id,
            tenant_id=row.tenant_id,
            firing_key=firing_key,
            run_id=new_id("run"),  # pre-allocated, before the run exists
            outcome="pending",
            created_at=self.clock.now(),
            slot=slot,
        )
        ctx = self._job_context(row, firing.id)
        firing.credentials.append(ctx)
        firing.credential_expires_at = self.clock.now() + FIRING_CREDENTIAL_MAX_LIFETIME
        self._firings[firing.id] = firing
        return firing

    def _firing_by_key(self, row: _TriggerRow, firing_key: str) -> _FiringRow | None:
        for firing in self._firings.values():
            if firing.trigger_id == row.id and firing.firing_key == firing_key:
                return firing
        return None

    def _recent_starts(self, row: _TriggerRow) -> int:
        """What `oaf.enqueue_webhook_firing` counts: this minute's firings that were not limited."""
        since = self.clock.now() - timedelta(minutes=1)
        return sum(
            1
            for f in self._firings.values()
            if f.trigger_id == row.id
            and f.created_at > since
            # What the limit counts is starts: a firing that ran, or one still in flight that
            # may yet. A refusal consumed no start, so it must not consume the allowance either.
            and f.outcome in {"started", "pending"}
        )

    def _reopen(self, row: _TriggerRow, firing: _FiringRow) -> None:
        """Reopen a firing in this transaction: same row, same pre-allocated run id, one new
        bound credential — and the old ones already revoked, so a firing never holds two live.

        Both paths that meet an unfinished firing again need this. The webhook's is the keyed
        retry; the watcher's is the next poll of an item whose start was refused, whose firing
        still exists because the item key is the firing key and whose credential died when the
        handler answered.
        """
        firing.outcome = "pending"
        firing.reopened = True
        ctx = self._job_context(row, firing.id)
        firing.credentials.append(ctx)
        firing.credential_expires_at = self.clock.now() + FIRING_CREDENTIAL_MAX_LIFETIME

    def _credential_live(self, firing: _FiringRow) -> bool:
        if not firing.credentials:
            return False
        if firing.credential_expires_at is not None and (
            firing.credential_expires_at <= self.clock.now()
        ):
            return False
        return self.credential_is_live(firing.credentials[-1])

    async def start_under_firing_credential(self, firing_id: str, trigger_id: str) -> str:
        """Try a start for ``trigger_id`` holding the credential bound to ``firing_id``.

        ``oaf.mint_bound_job_credential('webhook_firing', firing_id)`` binds a credential to one
        firing, and a firing belongs to one trigger, so this is refused unless the two agree.

        It answers **why** rather than yes or no. A bare False would also be the answer for a
        credential that is merely dead, and every credential here is dead once its handler has
        answered — so a test could assert "refused" and learn nothing about scope at all.
        """
        firing = self._firings[firing_id]
        row = self._triggers[trigger_id]
        if not self._credential_live(firing):
            # Every credential here is dead once its handler has answered, so a test asking about
            # scope would only ever be told that. Mint this firing a new one, exactly as a reopen
            # does, and let the authorisation path answer the question that was asked.
            self._reopen(self._triggers[firing.trigger_id], firing)
        try:
            await self._start(row, firing, {})
        except ApiError as exc:
            return "wrong_trigger" if exc.code == "auth.forbidden" else exc.code
        return "ok"

    async def _start(self, row: _TriggerRow, firing: _FiringRow, payload: dict[str, Any]) -> Any:
        """``M09.start_triggered_run`` under the firing's own bound job credential."""
        ctx = firing.credentials[-1]
        bound_to = self._credential_firing.get(ctx.credential_hash.get_secret_value())
        if bound_to is not None and self._firings[bound_to].trigger_id != row.id:
            # The credential names its firing, and that firing names its trigger. A credential
            # offered for another trigger reaches nothing, whoever is holding it.
            raise ApiError("auth.forbidden", status=403)
        self.worker_state[firing.id] = {"tenant": row.tenant_id}
        # What ``oaf.bound_trigger_target()`` answers this credential while it is live, recorded
        # beside the call so a test can compare the definer with what the job sent
        # (oaf-orchestrator#104).
        bound = await self.bound_trigger(ctx)
        try:
            ref = await self.orchestrator.start_triggered_run(
                ctx,
                row.id,
                firing.firing_key,
                payload,
                TriggerLimits(
                    max_running=row.max_running,
                    max_starts_per_minute=row.max_starts_per_minute,
                ),
                firing.run_id,
                row.target,  # the frozen version the row pins (oaf-kernel#216)
                row.source_node_id,  # the row's trigger node (oaf-orchestrator#104)
            )
        finally:
            # ADR 0014: the per-firing object is dropped at the firing's end, so no tenant's state
            # outlives its own firing inside a worker that serves several.
            self.worker_state.pop(firing.id, None)
        self.start_calls.append(
            {
                "tenant_id": ctx.tenant_id,
                "credential_kind": ctx.credential,
                "trigger_id": row.id,
                "firing_key": firing.firing_key,
                "run_id": firing.run_id,
                "input": payload,
                "target": row.target,
                "source_node_id": row.source_node_id,
                "bound_trigger_id": None if bound is None else bound.trigger_id,
                "bound_source_node_id": None if bound is None else bound.source_node_id,
                "bound_requested_by": None if bound is None else bound.requested_by,
            }
        )
        firing.outcome = "started"
        self._emit(
            "trigger.trigger.fired",
            row,
            {"firing_key": firing.firing_key, "run_id": firing.run_id},
        )
        return ref

    def _finish(self, firing: _FiringRow) -> None:
        """The handler has answered: every credential bound to the firing is revoked."""
        for ctx in firing.credentials:
            self._revoke(ctx)

    async def firing_outcome(self, firing_id: str) -> dict[str, Any]:
        """``oaf.firing_outcome``: revoke every credential of the firing, then ask M9.

        Needs no tenant credential, returns only whether the run committed and its id, and records
        ``started`` or ``abandoned`` on the row in the same step.
        """
        firing = self._firings[firing_id]
        self.steps.append("revoke")
        for ctx in firing.credentials:
            self._revoke(ctx)
        self.steps.append("firing_outcome")
        committed = await self.orchestrator.run_committed(firing.run_id)
        firing.outcome = "started" if committed else "abandoned"
        return {"committed": committed, "run_id": firing.run_id}

    # --- the webhook path (R31) -------------------------------------------------------------------

    async def webhook(
        self,
        hook_token: str,
        *,
        raw_body: bytes | None = None,
        body: Mapping[str, Any] | None = None,
        headers: Mapping[str, str] | None = None,
        delivery_key: str | None = None,
    ) -> WebhookReply:
        """The whole sequence, in the order the contract fixes it.

        The body arrives as **bytes** and is parsed here, after the signature has been checked,
        because that ordering is the point of fix I12: a caller whose signature is wrong must be
        refused with 401 whatever its body contains, including a body that is not JSON at all.
        A fake that took a parsed mapping could only report that it had checked in that order.
        ``body`` is a convenience for callers with a mapping already; it is encoded and then
        parsed back like any other.
        """
        self.steps = []
        headers = dict(headers or {})
        if raw_body is None:
            raw_body = json.dumps(dict(body or {}), sort_keys=True, separators=(",", ":")).encode()

        self.steps.append("resolve")
        row = self._resolve(hook_token)
        if row is None:
            return self._refusal("webhook.address_not_found")

        self.steps.append("auth")
        if not self._authenticated(row, raw_body, headers):
            # Before the body is parsed, and before any job exists.
            return self._refusal("webhook.unauthenticated")

        if len(raw_body) > WEBHOOK_BODY_MAX_BYTES:
            return self._refusal("webhook.payload_too_large")

        self.steps.append("parse_body")
        try:
            parsed = json.loads(raw_body or b"{}")
        except json.JSONDecodeError:
            return self._refusal("request.validation")
        payload = parsed if isinstance(parsed, dict) else {"body": parsed}

        self.steps.append("enqueue_firing")
        if delivery_key is not None:
            existing = self._firing_by_key(row, delivery_key)
            if existing is not None:
                answered = await self._retry(row, existing, payload)
                if answered is not None:
                    return answered
        if self._recent_starts(row) >= row.max_starts_per_minute:
            firing = self._insert_firing(row, delivery_key or f"keyless:{new_id('dlv')}")
            firing.outcome = "limited"
            self._finish(firing)
            self._emit(
                "trigger.trigger.limited",
                row,
                {"firing_key": firing.firing_key, "limit": "max_starts_per_minute"},
            )
            return self._refusal("webhook.rate_limited", retry_after=True)
        firing = self._insert_firing(row, delivery_key or f"keyless:{new_id('dlv')}")
        return await self._handle(row, firing, payload)

    async def _handle(
        self, row: _TriggerRow, firing: _FiringRow, payload: dict[str, Any]
    ) -> WebhookReply:
        self.steps.append("start_run")
        if self._start_never_answers:
            # M9 did not answer. Whether it committed is the thing the handler cannot see, which
            # is why it must ask `oaf.firing_outcome` rather than guess.
            if self._next_start_commits:
                await self._start(row, firing, payload)
            answer = await self.firing_outcome(firing.id)
            self.steps.append("answer")
            if answer["committed"]:
                return self._accepted(firing)
            return self._refusal("webhook.unavailable", retry_after=True)
        try:
            await self._start(row, firing, payload)
        except ApiError as exc:
            if exc.code != "run.trigger_limit_reached":
                raise
            firing.outcome = "refused"
            self._finish(firing)
            self._emit(
                "trigger.trigger.limited",
                row,
                {"firing_key": firing.firing_key, "limit": "max_running"},
            )
            # In the same request, never a 202 taken back later.
            return self._refusal("webhook.too_many_running", retry_after=True)

        if row.response_mode == "with_result":
            self.steps.append("with_result")
            ctx = firing.credentials[-1]
            response = (
                None if self._time_out_responses else await self._await_response(ctx, row, firing)
            )
            if response is not None:
                body, headers = response
                self._finish(firing)
                self.steps.append("answer")
                return WebhookReply(status=200, body=dict(body), headers=dict(headers))
        self._finish(firing)
        self.steps.append("answer")
        return self._accepted(firing)

    async def _await_response(
        self, ctx: TenantContext, row: _TriggerRow, firing: _FiringRow
    ) -> tuple[Mapping[str, Any], Mapping[str, str]] | None:
        """The reply M9's answer makes: its body, and the headers it is allowed to send.

        The allow-list is applied here as well as in ``TriggerResponse`` (oaf-kernel#229), with the
        kernel's own ``allowed_response_headers``. Not belt and braces: validation is what a
        ``TriggerResponse`` passes through when it is **built**, and neither
        ``model_copy(update=…)`` nor a mutation of its ``headers`` in place goes back through it.
        This is the hop that writes the header into a response, so this is where it has to hold.
        """
        if self._planted_response is not None:
            answer, planted_headers = self._planted_response, self._planted_response_headers
            self._planted_response, self._planted_response_headers = None, {}
            return answer, allowed_response_headers(planted_headers)
        got = await self.orchestrator.await_trigger_response(
            ctx, row.id, firing.run_id, float(row.timeout_s)
        )
        if got is None:
            return None
        return {"status": got.status, "body": got.body}, allowed_response_headers(got.headers)

    async def _retry(
        self, row: _TriggerRow, firing: _FiringRow, payload: dict[str, Any]
    ) -> WebhookReply | None:
        """A delivery key that already has a row decides by that row's state (fix rounds 4, 5)."""
        if firing.outcome == "started":
            return self._accepted(firing)  # starting nothing
        if firing.outcome == "pending" and self._credential_live(firing):
            # The first request is still in flight: nothing is reopened and nothing is minted.
            return self._refusal("webhook.delivery_in_progress", retry_after=True)
        if firing.outcome in {"limited", "refused"}:
            # A limit already refused this delivery. Reopening it would let a retry walk past the
            # refusal inside the same minute, which is the one thing the limits exist to stop:
            # the contract reopens an `abandoned` row, or a `pending` one whose credential is
            # dead, and nothing else.
            return self._refusal(
                "webhook.rate_limited"
                if firing.outcome == "limited"
                else "webhook.too_many_running",
                retry_after=True,
            )
        # Only an abandoned row, or a pending row whose credential is dead, is reopened.
        answer = await self.firing_outcome(firing.id)
        if answer["committed"]:
            self.steps.append("answer")
            return self._accepted(firing)
        self._reopen(row, firing)
        return await self._handle(row, firing, payload)

    def _resolve(self, hook_token: str) -> _TriggerRow | None:
        """``oaf.resolve_webhook_endpoint``: live means an enabled trigger and an active tenant."""
        trigger_id = self._by_token.get(hook_token)
        if trigger_id is None:
            return None
        row = self._triggers[trigger_id]
        if not row.enabled or self._tenant_state(row.tenant_id) != "active":
            return None  # the same 404 for all three, so the URL reveals nothing
        return row

    def _authenticated(self, row: _TriggerRow, raw: bytes, headers: Mapping[str, str]) -> bool:
        if row.auth_mode == "signature":
            signature = headers.get("X-Signature", "")
            if row.secret_handle is None:
                return False  # made by a workflow's publish: no secret until one is rotated in
            return self.vault.verify_webhook_signature(row.secret_handle, row.id, raw, signature)
        offered = headers.get("X-Api-Key", "")
        return bool(offered) and hmac.compare_digest(
            self.vault.key_hash(offered), row.key_hash or ""
        )

    def _accepted(self, firing: _FiringRow) -> WebhookReply:
        return WebhookReply(
            status=202,
            body={"run_id": firing.run_id, "status_url": f"/v1/runs/{firing.run_id}"},
        )

    def _refusal(self, code: str, *, retry_after: bool = False) -> WebhookReply:
        self.steps.append("answer")
        # The kernel codes section 5 names as "also returned" have no row in M11's own table.
        status = ERROR_CODES.get(code) or _KERNEL_STATUS[code]
        assert status is not None
        return WebhookReply(
            status=status,
            body={},
            headers={"Retry-After": str(RETRY_AFTER_S)} if retry_after else {},
            error_code=code,
        )

    # --- the schedule loop ------------------------------------------------------------------------

    def _run_schedules(self) -> None:
        now = self.clock.now()
        for row in list(self._triggers.values()):
            if row.schedule is None or not row.enabled:
                continue
            if self._tenant_state(row.tenant_id) != "active":
                continue
            if self._recovering:
                self._recover_schedule(row, now)
                continue
            while True:
                after = row.last_fired_slot or row.created_at
                slot = next_slot(row.schedule, after)
                if slot > now:
                    break
                self._fire_slot(row, slot)

    def _recover_schedule(self, row: _TriggerRow, now: datetime) -> None:
        assert row.schedule is not None
        after = row.last_fired_slot or row.created_at
        slots = missed_slots(row.schedule, after, now)
        missed_count = 0
        probe = after
        while True:
            probe = next_slot(row.schedule, probe)
            if probe > now:
                break
            missed_count += 1
        self._emit(
            "trigger.schedule.missed",
            row,
            {"slots_missed": missed_count, "policy": row.schedule.missed, "ran": bool(slots)},
        )
        for slot in slots:
            firing = self._fire_slot(row, slot)
            if firing is not None:
                self.recovery_firings.append(firing.id)
        # Either way the schedule resumes from now, never from the slots it slept through.
        row.last_fired_slot = now

    def _fire_slot(self, row: _TriggerRow, slot: datetime) -> _FiringRow | None:
        key = slot_key(slot)  # the firing key is the slot, so a restart never fires one twice
        if self._firing_by_key(row, key) is not None:
            row.last_fired_slot = slot
            return None
        over_limit = self._recent_starts(row) >= row.max_starts_per_minute
        firing = self._insert_firing(row, key, slot=slot)
        if over_limit:
            firing.outcome = "limited"
            self._emit(
                "trigger.trigger.limited",
                row,
                {"firing_key": key, "limit": "max_starts_per_minute"},
            )
        else:
            self._schedule_starts.append((row, firing))
        row.last_fired_slot = slot
        return firing

    async def run_pending_starts(self) -> None:
        """Start the runs the schedule and watcher loops queued.

        The loops themselves are synchronous in this fake because a clock move is synchronous;
        the starts are awaited here, which is also where a driver puts the ``await``.
        """
        pending, self._schedule_starts = self._schedule_starts, []
        for row, firing in pending:
            try:
                await self._start(row, firing, {"slot": firing.firing_key})
            except ApiError as exc:
                if exc.code != "run.trigger_limit_reached":
                    raise
                # A slot over the limit is recorded as refused, not raised at the clock: the loop
                # keeps running and the firing row says what happened.
                firing.outcome = "refused"
                self._emit(
                    "trigger.trigger.limited",
                    row,
                    {"firing_key": firing.firing_key, "limit": "max_running"},
                )
            self._finish(firing)

    # --- the watcher loop -------------------------------------------------------------------------

    async def poll(self, trigger_id: str, *, die_before_seen: bool = False) -> None:
        """One poll of the sample watcher: through M10, one run per new item."""
        row = self._triggers[trigger_id]
        # A suspended tenant's triggers stop, a disabled trigger does not poll, and a watcher
        # that has been stopped stays stopped until somebody turns it back on.
        if (
            not row.enabled
            or row.status == "stopped"
            or self._tenant_state(row.tenant_id) != "active"
        ):
            return
        if self._fail_polls.get(trigger_id, 0) > 0:
            self._fail_polls[trigger_id] -= 1
            row.failures_in_a_row += 1
            self._note_watcher_failure(row)
            return
        url = str(row.spec_view.get("url") or row.spec_view.get("connection_id"))
        self.proxy_fetch_calls.append(url)  # R8: outside URLs only through M10.proxy_fetch
        # A poll that worked clears the streak. A stopped watcher never reaches here, so there
        # is nothing to guard against: it returned above.
        row.failures_in_a_row = 0
        row.status = "active"
        seen = self._seen.setdefault(row.id, [])
        for item in self._feed.get(trigger_id, []):
            if item in seen:
                continue
            # The item key is the firing key, so an item whose start was already accepted — by a
            # poll that died before recording it as seen — is that same firing, and starts no
            # second run. Without this the next poll pre-allocates a second run id, M9 returns
            # the first run for the same key, and the module believes in a run that never existed.
            existing = self._firing_by_key(row, item)
            if existing is not None and existing.outcome == "started":
                seen.append(item)
                continue
            if existing is None:
                firing = self._insert_firing(row, item)
            else:
                firing = existing
                self._reopen(row, firing)
            try:
                await self._start(row, firing, {"item": item})
            except ApiError as exc:
                if exc.code != "run.trigger_limit_reached":
                    raise
                firing.outcome = "refused"
                self._finish(firing)
                self._emit(
                    "trigger.trigger.limited",
                    row,
                    {"firing_key": item, "limit": "max_running"},
                )
                # The item is left unseen, so the next poll offers it again.
                break
            self._finish(firing)
            if die_before_seen:
                # Crashed between the start and `watcher_seen`. The item key is the firing key,
                # so the next poll's start is the same firing and starts nothing new.
                return
            seen.append(item)

    def _note_watcher_failure(self, row: _TriggerRow) -> None:
        if row.failures_in_a_row >= WATCHER_STOPPED_AFTER:
            row.status = "stopped"
            self._emit("trigger.watcher.stopped", row, {"reason": "source kept failing"})
        elif row.failures_in_a_row >= WATCHER_FAILING_AFTER:
            row.status = "failing"
            self._emit("trigger.watcher.failing", row, {"error": "source unreachable"})

    # --- inbound email (phase 4, P4S-29) ---------------------------------------------------------

    async def deliver_email(
        self,
        local_part: str,
        sender: str,
        *,
        message_id: str,
        subject: str = "",
        text: str = "",
        html: str | None = None,
        attachments: Sequence[EmailAttachment] = (),
        size_bytes: int | None = None,
    ) -> MailReply:
        """One message reaching the SMTP listener for ``<local_part>@in.<mail domain>``.

        Refused at SMTP: everything while inbound email is off, an unknown address (550), a sender
        the address's allowlist does not name (550, ``inbound_email.sender_not_allowed``), a
        message over 25 MiB (552). Otherwise the intake job stores each attachment through M18
        (owner kind ``trigger``) and starts one run per message id."""
        domain = self._inbound.mail_domain
        row = next(
            (
                r
                for r in self._triggers.values()
                if r.local_part is not None and r.local_part == local_part
            ),
            None,
        )
        if domain is None or row is None:
            return MailReply(smtp=550)
        if row.sender_allowlist is not None and sender.lower() not in row.sender_allowlist:
            return MailReply(smtp=550, code="inbound_email.sender_not_allowed")
        # The whole raw message: every part, attachments with their names and types.
        size = (
            size_bytes
            if size_bytes is not None
            else len(subject.encode())
            + len(text.encode())
            + len((html or "").encode())
            + sum(
                len(a.name.encode()) + len(a.content_type.encode()) + len(a.data)
                for a in attachments
            )
        )
        if size > INBOUND_EMAIL_MAX_BYTES:
            return MailReply(smtp=552)
        if not row.enabled or self._tenant_state(row.tenant_id) != "active":
            return MailReply(smtp=550)
        existing = self._firing_by_key(row, message_id)
        if existing is not None:
            return MailReply(smtp=250, run_id=existing.run_id)  # the same message again
        firing = self._insert_firing(row, message_id)
        files = [self._store_attachment(row, a) for a in attachments]
        run_input = InboundEmailRunInput(
            message_id=message_id,
            from_=sender,
            to=f"{local_part}@in.{domain}",
            subject=subject,
            text=text,
            html=html,
            attachments=[
                FileRef(file_id=f.file_id, name=f.name, content_type=f.content_type, size=f.size)
                for f in files
            ],
        )
        await self._start(row, firing, run_input.model_dump(mode="json", by_alias=True))
        self._finish(firing)
        return MailReply(smtp=250, run_id=firing.run_id)

    def _store_attachment(self, row: _TriggerRow, attachment: EmailAttachment) -> StoredFile:
        """``M18.store_file`` under the intake job's credential, owner kind ``trigger``."""
        stored = StoredFile(
            file_id=new_id("file"),
            tenant_id=row.tenant_id,
            trigger_id=row.id,
            name=attachment.name,
            content_type=attachment.content_type,
            size=len(attachment.data),
        )
        self.stored_files.append(stored)
        return stored

    # --- InboundEmailSettingsApi ------------------------------------------------------------------

    async def get_inbound_email_settings(self) -> InboundEmailSettings:
        return self._inbound

    async def update_inbound_email_settings(
        self, settings: InboundEmailSettings
    ) -> InboundEmailSettings:
        domain = settings.mail_domain
        if domain is not None and ("." not in domain or " " in domain):
            raise _err("inbound_email.domain_invalid")
        self._inbound = settings
        return self._inbound

    # --- probes -----------------------------------------------------------------------------------

    def firings_of(self, trigger_id: str) -> list[Firing]:
        rows = [f for f in self._firings.values() if f.trigger_id == trigger_id]
        rows.sort(key=lambda f: (f.created_at, f.id))
        return [
            Firing(
                id=f.id,
                trigger_id=f.trigger_id,
                firing_key=f.firing_key,
                run_id=f.run_id,
                outcome=f.outcome,
                slot=f.slot,
                created_at=f.created_at,
            )
            for f in rows
        ]

    def firing_row(self, firing_id: str) -> _FiringRow:
        return self._firings[firing_id]

    def watcher_status(self, trigger_id: str) -> str:
        return self._triggers[trigger_id].status

    def seen_items(self, trigger_id: str) -> Sequence[str]:
        return list(self._seen.get(trigger_id, []))

    def events(self) -> Sequence[ModuleEvent]:
        return list(self.outbox)

    def api_origin(self) -> str:
        return self._api_origin


def _sample_item(raw: str | dict[str, Any]) -> tuple[str, dict[str, Any]]:
    """An item key and the input a poll would give that item's run: the fake's poll gives a
    string item ``{"item": <key>}``; an RSS item is itself, keyed by ``guid``, else ``link``."""
    if isinstance(raw, str):
        return raw, {"item": raw}
    key = raw.get("guid") or raw.get("link") or ""
    return str(key), dict(raw)


def _published(item: dict[str, Any]) -> datetime | None:
    value = item.get("published")
    if not isinstance(value, str):
        return None
    try:
        moment = datetime.fromisoformat(value)
    except ValueError:
        return None
    return moment if moment.tzinfo is not None else moment.replace(tzinfo=UTC)
