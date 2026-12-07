# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""Runs ``M11TriggersSuite`` against ``FakeTriggers``, plus the registries and the fake's controls.

The harness plays the parts of the platform the fake does not: it holds one session credential per
tenant, issues the firing's bound job credentials through ``FakeIdentity`` (so a revoked one really
is dead), configures ``FakeOrchestrator`` as the M9 the webhook path starts runs against, and signs
webhook calls the way a well-behaved sender would. A workflow's triggers come from M08's real
fake, ``FakeWorkflows``, whose publish calls this fake, which reads its ``trigger_nodes`` back
(fix I18). The real-only steps raise and are never called.

The clock starts in September 2026 because one contract test is about Chile's 2026-09-06 clock
change and a fake clock has to be somewhere; nothing else depends on the date.
"""

import json
from collections.abc import AsyncIterator, Mapping, Sequence
from contextlib import asynccontextmanager
from datetime import UTC, datetime, timedelta
from typing import Any, Literal
from zoneinfo import ZoneInfo

import pytest

from oaf_kernel.context import TenantContext
from oaf_kernel.contracts.m06_agents import AgentVersionRef
from oaf_kernel.contracts.m08_workflows import TriggerNodeSpec, WorkflowVersionRef
from oaf_kernel.contracts.m11_triggers import (
    ConnectorWatcher,
    ConnectorWatcherKind,
    EmailSpec,
    Firing,
    InboundEmailSettings,
    ScheduleSpec,
    SetTriggersEnabledForRequest,
    Trigger,
    TriggerCreate,
    TriggerSample,
    TriggersInternalV1,
    TriggerTarget,
    TriggerUpdate,
    WatcherSpec,
    WebhookSpec,
    next_slot,
)
from oaf_kernel.errors import ApiError, assert_known_code
from oaf_kernel.fakes.clock import FakeClock
from oaf_kernel.fakes.m01_identity import FakeIdentity
from oaf_kernel.fakes.m05_tools import FakeTools
from oaf_kernel.fakes.m08_workflows import FakeWorkflows
from oaf_kernel.fakes.m09_orchestrator import FakeOrchestrator
from oaf_kernel.fakes.m11_triggers import EmailAttachment, FakeTriggers, SignatureVault
from oaf_kernel.internal.contract import declared_operations
from oaf_kernel.testing import m11_triggers
from oaf_kernel.testing.harness import DEFERRED as ALL_DEFERRED
from oaf_kernel.testing.harness import REAL_ONLY as ALL_REAL_ONLY
from oaf_kernel.testing.harness import SUITES, deferred_names_present, unknown_real_only
from oaf_kernel.testing.m08_workflows import graph
from oaf_kernel.testing.m11_triggers import (
    DIAGNOSTIC,
    SECTION_5,
    SUITE,
    TENANT_A,
    TENANT_B,
    Attachment,
    Created,
    Event,
    M11TriggersSuite,
    Mail,
    Reply,
    StoredAttachment,
    section_5_matches_catalogue,
)

# The clock's start. One test is about the 2026-09-06 change in `America/Santiago`, and a schedule
# created months earlier would fire every slot in between; starting here keeps that test about the
# DST change rather than about how long the fake has been running.
CLOCK_START = datetime(2026, 9, 5, 0, 0, tzinfo=UTC)
SESSION_LIFETIME = timedelta(days=1)

# Contract section 7, in the order the contract lists them, plus the three the phase 2 plan adds.
SECTION_7 = (
    "test_trigger_secret_shown_once_and_never_returned",
    "test_unsigned_or_wrong_key_webhook_refused_401",
    "test_unknown_disabled_and_suspended_webhooks_all_answer_404",
    "test_respond_at_once_returns_202_only_after_run_is_queued",
    "test_webhook_never_answers_202_for_a_firing_later_refused",
    "test_unknown_outcome_lookup_runs_after_revocation",
    "test_keyed_retry_after_503_starts_the_run_once",
    "test_keyed_retry_of_committed_firing_answers_202_without_starting",
    "test_firing_outcome_returns_only_status_and_run_id",
    "test_keyed_retry_while_first_request_pending_does_not_mark_running_firing_abandoned",
    "test_reopen_only_abandoned_or_dead_credential_firing",
    "test_reopen_revokes_every_other_firing_credential_first",
    "test_not_committed_after_firing_outcome_is_final_for_revoked_credentials",
    "test_firing_id_is_random_uuid",
    "test_webhook_unknown_outcome_looked_up_and_committed_run_answers_202",
    "test_webhook_503_only_after_revocation_and_lookup_find_no_run",
    "test_firing_job_credential_revoked_when_handler_answers",
    "test_firing_credential_reaches_only_its_trigger",
    "test_webhook_signature_checked_by_handle_through_m03",
    "test_respond_with_result_returns_the_response",
    "test_respond_with_result_timeout_returns_202_and_run_continues",
    "test_webhook_over_per_minute_limit_gets_429",
    "test_webhook_over_running_limit_gets_429",
    "test_same_delivery_key_starts_one_run",
    "test_schedule_fires_at_local_time_across_dst_change",
    "test_schedule_after_downtime_runs_once",
    "test_schedule_after_downtime_skips_when_set",
    "test_schedule_slot_never_fires_twice_after_restart",
    "test_watcher_three_new_items_start_three_runs",
    "test_watcher_restart_never_replays_seen_items",
    "test_watcher_over_limit_leaves_item_for_next_poll",
    "test_failing_watcher_stops_and_raises_alert",
    "test_trigger_on_unpublished_target_refused",
    "test_stopping_target_disables_its_triggers",
    "test_suspended_tenant_triggers_stop",
    "test_start_never_takes_tenant_from_request",
    "test_worker_firing_state_never_crosses_tenants",
    "test_trigger_input_marked_untrusted",
    # oaf-orchestrator#104: the start names the trigger's node, read from the row.
    "test_bound_trigger_target_answers_the_source_node",
    "test_firing_passes_the_bound_source_node_to_the_start",
    "test_webhook_signature_checked_before_any_job_or_body_parse",
    "test_restore_reenables_no_trigger",
    "test_webhook_202_carries_the_preallocated_run_id",
    "test_webhook_per_minute_limit_counted_by_definer_without_credential",
    "test_due_schedules_found_across_tenants_by_definer_only",
    "test_test_button_starts_through_a_firing_job",
    "test_watcher_poll_goes_only_through_proxy_fetch",
    "test_reactivation_reenables_only_triggers_disabled_by_suspension",
    "test_republish_keeps_trigger_of_unchanged_node",
    "test_lifecycle_definer_takes_tenant_from_event_row",
    "test_job_credential_admitted_only_on_listed_tables",
    "test_inbound_email_off_until_domain_set",
    "test_inbound_email_unknown_address_or_sender_refused",
    "test_inbound_email_attachments_become_files",
    # Phase 4 additions (P4S-29, P4S-30).
    "test_inbound_email_over_25_mib_refused",
    "test_inbound_email_local_part_is_20_base32_characters",
    "test_connector_watcher_new_item_starts_one_run",
    "test_imap_watcher_refused_until_egress_route_exists",
    # Added by the phase 2 plan, Review Focus 2 and 3.
    "test_webhook_flood_of_500_calls_starts_at_most_the_limits",
    "test_watcher_killed_between_start_and_seen_starts_item_once",
    "test_webhook_202_body_has_run_id_and_status_url",
    # 2026-11-28, OpenAgenticFramework#612 and #614: a trigger's sample, and who pressed it.
    "test_sample_watcher_answers_the_newest_item_and_marks_nothing_seen",
    "test_sample_watcher_fails_with_the_fetch_reason",
    "test_sample_watcher_refuses_a_connector_watcher",
    "test_fire_test_without_input_fetches_the_feed_once",
    "test_fire_test_without_input_on_a_webhook_is_input_required",
    "test_fire_test_records_who_pressed_it_and_the_binding_answers_it",
    "test_bound_trigger_target_answers_no_requester_for_a_real_firing",
)


class FakeM11Harness:
    kind: Literal["fake"] = "fake"

    def __init__(self) -> None:
        self.clock = FakeClock(CLOCK_START)
        self.identity = FakeIdentity(self.clock.now)
        self.orchestrator = FakeOrchestrator(clock=self.clock, identity=self.identity)
        self.vault = SignatureVault()
        self._published: dict[tuple[str, str], int] = {}  # (tenant, agent id) -> live version
        self.fake = FakeTriggers(
            self.clock,
            orchestrator=self.orchestrator,
            credentials=self.identity,
            vault=self.vault,
            is_admin=self._is_admin,
            agents=self,
        )
        # M08 calls M11 from its publish, and M11 reads M08's trigger nodes back.
        self.workflows = FakeWorkflows(
            tools=FakeTools(clock=self.clock),
            agents=self,  # type: ignore[arg-type]  # no agent node in these workflows
            identity=self.identity,
            orchestrator=self.orchestrator,
            triggers=self.fake,
            clock=self.clock,
        )
        self.fake.workflows = self.workflows
        # M9 reads the firing's bound trigger and its pin from M11, and checks an agent or
        # workflow target against M06 and M08 (oaf-kernel#216).
        self.orchestrator.triggers = self.fake
        self.orchestrator.agents = self
        self.orchestrator.workflows = self.workflows
        self._state_during: list[list[str]] = []
        inner = self.orchestrator.start_triggered_run

        async def watching_start(*args: Any, **kwargs: Any) -> Any:
            self._state_during.append(
                sorted({state["tenant"] for state in self.fake.worker_state.values()})
            )
            return await inner(*args, **kwargs)

        self.orchestrator.start_triggered_run = watching_start  # type: ignore[method-assign]
        self._sessions: dict[str, TenantContext] = {}
        self._members: dict[str, TenantContext] = {}
        self._secrets: dict[str, str] = {}  # trigger id -> the secret the sender keeps
        self._tokens: dict[str, str] = {}  # trigger id -> its hook token
        for tenant in (TENANT_A, TENANT_B):
            self.identity.set_tenant(tenant)
            self.fake.set_tenant(tenant, "active")

    def _is_admin(self, ctx: TenantContext) -> bool:
        """M1's answer, not a guess: the role on this caller's membership of this tenant."""
        return any(
            m.user_id == ctx.actor.id
            and m.tenant_id == ctx.tenant_id
            and not m.removed
            and m.role in {"admin", "owner"}
            for m in self.identity.memberships.values()
        )

    # --- ContractHarness ------------------------------------------------------------------

    async def context(self, tenant: str, kind: Any = "session", role: Any = None) -> TenantContext:
        return self._session(tenant)

    async def advance(self, delta: timedelta) -> None:
        await self.fake.advance(delta)

    def now(self) -> datetime:
        return self.clock.now()

    async def advance_to(self, moment: datetime) -> None:
        await self.fake.advance_to(moment)

    async def downtime(self, hours: float) -> None:
        await self.fake.downtime(hours)

    def member_session(self, tenant: str) -> TenantContext:
        """A signed-in member of the tenant who is not an admin."""
        ctx = self._members.get(tenant)
        if ctx is None:
            self.identity.set_tenant(tenant)
            user = self.identity.add_user(f"member-{tenant}@planted.invalid", "Planted")
            self.identity.add_member(user, tenant, "builder")
            _, ctx = self.identity.issue("session", tenant, user, SESSION_LIFETIME)
            assert ctx is not None
            self._members[tenant] = ctx
        return ctx

    def _session(self, tenant: str) -> TenantContext:
        ctx = self._sessions.get(tenant)
        if ctx is None:
            self.identity.set_tenant(tenant)
            user = self.identity.add_user(f"{tenant}@planted.invalid", "Planted")
            self.identity.add_member(user, tenant, "admin")
            _, ctx = self.identity.issue("session", tenant, user, SESSION_LIFETIME)
            assert ctx is not None
            self._sessions[tenant] = ctx
        return ctx

    # --- trigger administration -----------------------------------------------------------------

    async def create_webhook(
        self,
        *,
        tenant: str = TENANT_A,
        auth_mode: Literal["signature", "header_key"] = "signature",
        response_mode: Literal["at_once", "with_result"] = "at_once",
        timeout_s: int = 30,
        max_running: int = 10,
        max_starts_per_minute: int = 60,
        role: str = "admin",
        target: TriggerTarget = DIAGNOSTIC,
    ) -> Created:
        trigger, issued = await self.fake.create_trigger(
            self._session(tenant),
            TriggerCreate(
                target=target,
                webhook=WebhookSpec(
                    auth_mode=auth_mode, response_mode=response_mode, timeout_s=timeout_s
                ),
                max_running=max_running,
                max_starts_per_minute=max_starts_per_minute,
            ),
        )
        assert issued is not None
        secret = issued.secret.get_secret_value()
        self._secrets[trigger.id] = secret
        assert trigger.url is not None
        self._tokens[trigger.id] = trigger.url.rsplit("/", 1)[1]
        return Created(trigger=trigger, secret=secret)

    async def create_schedule(
        self,
        *,
        tenant: str = TENANT_A,
        daily_at: str | None = None,
        every_minutes: int | None = None,
        cron: str | None = None,
        time_zone: str = "UTC",
        missed: Literal["run_once", "skip"] = "run_once",
    ) -> Trigger:
        trigger, _ = await self.fake.create_trigger(
            self._session(tenant),
            TriggerCreate(
                target=DIAGNOSTIC,
                schedule=ScheduleSpec(
                    daily_at=daily_at,
                    every_minutes=every_minutes,
                    cron=cron,
                    time_zone=time_zone,
                    missed=missed,
                ),
            ),
        )
        return trigger

    async def create_watcher(
        self, *, tenant: str = TENANT_A, interval_s: int = 60, max_running: int = 10
    ) -> Trigger:
        trigger, _ = await self.fake.create_trigger(
            self._session(tenant),
            TriggerCreate(
                target=DIAGNOSTIC,
                watcher=WatcherSpec(
                    source="rss", url="https://planted.invalid/feed.xml", interval_s=interval_s
                ),
                max_running=max_running,
            ),
        )
        return trigger

    async def get(self, trigger_id: str, *, tenant: str = TENANT_A) -> Trigger:
        return await self.fake.get_trigger(self._session(tenant), trigger_id)

    # --- phase 4: inbound email and connector watchers --------------------------------------------

    async def create_email(
        self, *, tenant: str = TENANT_A, sender_allowlist: Sequence[str] | None = None
    ) -> Trigger:
        allow = None if sender_allowlist is None else list(sender_allowlist)
        trigger, _ = await self.fake.create_trigger(
            self._session(tenant),
            TriggerCreate(target=DIAGNOSTIC, email=EmailSpec(sender_allowlist=allow)),
        )
        return trigger

    async def set_mail_domain(self, domain: str | None) -> None:
        await self.fake.update_inbound_email_settings(InboundEmailSettings(mail_domain=domain))

    async def deliver_email(
        self,
        local_part: str,
        sender: str,
        *,
        message_id: str,
        subject: str = "",
        text: str = "",
        html: str | None = None,
        attachments: Sequence[Attachment] = (),
        size_bytes: int | None = None,
    ) -> Mail:
        reply = await self.fake.deliver_email(
            local_part,
            sender,
            message_id=message_id,
            subject=subject,
            text=text,
            html=html,
            attachments=[EmailAttachment(a.name, a.content_type, a.data) for a in attachments],
            size_bytes=size_bytes,
        )
        return Mail(smtp=reply.smtp, code=reply.code, run_id=reply.run_id)

    async def stored_attachments(self, trigger_id: str) -> Sequence[StoredAttachment]:
        return [
            StoredAttachment(f.file_id, f.name, f.content_type, f.size)
            for f in self.fake.stored_files
            if f.trigger_id == trigger_id
        ]

    async def create_connector_watcher(
        self,
        kind: ConnectorWatcherKind,
        params: Mapping[str, Any],
        *,
        tenant: str = TENANT_A,
        connection_id: str = "con_m11_planted",
    ) -> Trigger:
        trigger, _ = await self.fake.create_trigger(
            self._session(tenant),
            TriggerCreate(
                target=DIAGNOSTIC,
                watcher=WatcherSpec(
                    source=ConnectorWatcher(kind=kind, params=dict(params)),
                    connection_id=connection_id,
                ),
            ),
        )
        return trigger

    # M06's ``current_published`` over what the test published (phase 3).

    async def current_published(self, ctx: TenantContext, agent_id: str) -> AgentVersionRef:
        version = self._published.get((ctx.tenant_id, agent_id))
        if version is None:
            raise ApiError("agent.not_published", status=409)
        return AgentVersionRef(agent_id=agent_id, version=version)

    async def publish_agent(self, agent: TriggerTarget, *, tenant: str = TENANT_A) -> None:
        self._published[(tenant, agent.id)] = agent.version

    async def stop_agent(self, agent_id: str, *, tenant: str = TENANT_A) -> None:
        self._published.pop((tenant, agent_id), None)

    async def publish_workflow(
        self, workflow_id: str | None, nodes: Sequence[str], *, tenant: str = TENANT_A
    ) -> TriggerTarget:
        ctx = self._session(tenant)
        g = graph(nodes)
        if workflow_id is None:
            view = await self.workflows.create_workflow(ctx, "planted", graph=g)
        else:
            await self.workflows.stop(ctx, workflow_id)
            await self.workflows.acquire_lock(ctx, workflow_id)
            current = await self.workflows.get_workflow(ctx, workflow_id)
            view = await self.workflows.update_draft(ctx, workflow_id, current.revision, graph=g)
        self.workflows.plant_test_run(ctx.tenant_id, view.id)
        ref = await self.workflows.publish(ctx, view.id, view.revision)
        return TriggerTarget(kind="workflow", id=ref.workflow_id, version=ref.version)

    async def node_triggers(
        self, workflow_id: str, *, tenant: str = TENANT_A
    ) -> Mapping[str, Trigger]:
        found = self.fake.node_triggers(tenant, workflow_id)
        for trigger in found.values():
            if trigger.url is not None:  # the address a sender is given
                self._tokens[trigger.id] = trigger.url.rsplit("/", 1)[1]
        return found

    async def set_enabled(
        self, trigger_id: str, enabled: bool, *, tenant: str = TENANT_A
    ) -> Trigger:
        return await self.fake.set_trigger_enabled(self._session(tenant), trigger_id, enabled)

    async def rotate_secret(self, trigger_id: str, *, tenant: str = TENANT_A) -> str:
        issued = await self.fake.rotate_webhook_secret(self._session(tenant), trigger_id)
        secret = issued.secret.get_secret_value()
        self._secrets[trigger_id] = secret
        return secret

    async def set_triggers_enabled_for(
        self, target: TriggerTarget, enabled: bool, *, tenant: str = TENANT_A
    ) -> int:
        return await self.fake.set_triggers_enabled_for(self._session(tenant), target, enabled)

    async def fire_test(
        self, trigger_id: str, input: dict[str, Any] | None, *, tenant: str = TENANT_A
    ) -> str:
        return await self.fake.fire_test(self._session(tenant), trigger_id, input)

    async def caller_user_id(self, *, tenant: str = TENANT_A) -> str:
        return self._session(tenant).actor.id

    async def sample_watcher(
        self,
        url: str | None,
        *,
        connector: ConnectorWatcherKind | None = None,
        tenant: str = TENANT_A,
    ) -> TriggerSample:
        if connector is not None:
            spec = WatcherSpec(
                source=ConnectorWatcher(kind=connector), connection_id="con_m11_planted"
            )
        else:
            spec = WatcherSpec(source="rss", url=url)
        return await self.fake.sample_watcher(self._session(tenant), spec)

    async def feed_url(self, url: str, items: Sequence[str | Mapping[str, Any]] | str) -> None:
        self.fake.feed_url(url, items if isinstance(items, str) else [_plain(i) for i in items])

    async def firings(
        self, trigger_id: str, *, tenant: str = TENANT_A, during_recovery: bool = False
    ) -> Sequence[Firing]:
        rows = self.fake.firings_of(trigger_id)
        if during_recovery:
            return [f for f in rows if f.id in self.fake.recovery_firings]
        return rows

    # --- the webhook call -------------------------------------------------------------------------

    def hook_token(self, created: Created) -> str:
        return self._tokens[created.trigger.id]

    async def webhook(
        self,
        created: Created,
        *,
        body: Mapping[str, Any] | None = None,
        delivery_key: str | None = None,
        secret: str | None = None,
        signed: bool = True,
        body_bytes: int | None = None,
        commits: bool | None = None,
    ) -> Reply:
        if commits is not None:
            self.fake.start_never_answers(True, commits=commits)
        payload = dict(body or {"planted": True})
        # The sender sends bytes and signs those bytes; the module parses them only after the
        # signature has been checked, so the driver must hand over the same bytes it signed.
        raw = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode()
        if body_bytes is not None:  # a body of a given size, for the 413 path
            raw = b'{"planted":"' + b"x" * body_bytes + b'"}'
        offered = secret if secret is not None else self._secrets[created.trigger.id]
        headers: dict[str, str] = {}
        if signed:
            trigger = created.trigger
            if trigger.spec_view.get("auth_mode") == "header_key":
                headers["X-Api-Key"] = offered
            else:
                headers["X-Signature"] = self.vault.sign(offered, trigger.id, raw)
        reply = await self.fake.webhook(
            self._tokens[created.trigger.id],
            raw_body=raw,
            headers=headers,
            delivery_key=delivery_key,
        )
        return Reply(
            status=reply.status,
            body=reply.body,
            headers=reply.headers,
            error_code=reply.error_code,
        )

    async def webhook_at_unknown_token(self, token: str) -> Reply:
        reply = await self.fake.webhook(token, raw_body=b"{}")
        return Reply(
            status=reply.status,
            body=reply.body,
            headers=reply.headers,
            error_code=reply.error_code,
        )

    # --- what M9 does -----------------------------------------------------------------------------

    async def orchestrator_queued(self, trigger_id: str) -> int:
        """How many runs M9 actually holds for this trigger.

        Counting M11's start attempts instead would count a retry of the same firing twice, which
        is the very thing several of these tests exist to catch.
        """
        committed = set()
        for call in self.fake.start_calls:
            if call["trigger_id"] == trigger_id and await self.orchestrator.run_committed(
                call["run_id"]
            ):
                committed.add(call["run_id"])
        return len(committed)

    async def respond(self, run_id: str, body: Mapping[str, Any]) -> None:
        self.orchestrator.respond(run_id, dict(body))

    async def respond_to_next(self, body: Mapping[str, Any]) -> None:
        self.fake.respond_to_next(body)

    async def time_out_responses(self) -> None:
        self.fake.time_out_responses()
        self.orchestrator.time_out_responses()

    async def start_never_answers(self, on: bool = True) -> None:
        self.fake.start_never_answers(on)

    async def run_committed(self, run_id: str) -> bool:
        return await self.orchestrator.run_committed(run_id)

    async def run_is_untrusted(self, run_id: str) -> bool:
        # M9 sets this itself on every triggered start (M09 section 2; 6.5). It is read from the
        # run, not from the events: the `run.input.marked_untrusted` event is what a *box* reports
        # about its own input, and a triggered start never needs one.
        for tenant in (TENANT_A, TENANT_B):
            try:
                run = await self.orchestrator.get_run(self._session(tenant), run_id)
            except ApiError:
                continue
            return bool(run.untrusted_input_seen)
        return False

    async def start_calls(self) -> Sequence[Mapping[str, Any]]:
        return list(self.fake.start_calls)

    async def finish_runs(self, trigger_id: str) -> None:
        for call in self.fake.start_calls:
            if call["trigger_id"] == trigger_id and await self.orchestrator.run_committed(
                call["run_id"]
            ):
                self.orchestrator.advance(call["run_id"], to="succeeded")

    async def restart_worker(self) -> None:
        self.fake.restart_worker()

    async def restart_worker_with_stale_cursor(self, trigger_id: str, *, slots_back: int) -> None:
        self.fake.restart_worker()
        self.fake.rewind_schedule_cursor(trigger_id, slots_back=slots_back)

    # --- the watcher loop -------------------------------------------------------------------------

    async def feed(self, trigger_id: str, items: Sequence[str]) -> None:
        self.fake.feed(trigger_id, items)

    async def poll(self, trigger_id: str) -> None:
        await self.fake.poll(trigger_id)

    async def poll_and_die_before_recording_seen(self, trigger_id: str) -> None:
        await self.fake.poll(trigger_id, die_before_seen=True)

    async def source_fails(self, trigger_id: str, times: int) -> None:
        self.fake.source_fails(trigger_id, times)

    async def watcher_status(self, trigger_id: str) -> str:
        return self.fake.watcher_status(trigger_id)

    async def seen_items(self, trigger_id: str) -> Sequence[str]:
        return list(self.fake.seen_items(trigger_id))

    async def proxy_fetch_calls(self) -> Sequence[str]:
        return list(self.fake.proxy_fetch_calls)

    async def outside_fetches_not_through_proxy(self) -> int:
        return self.fake.outside_fetches

    # --- tenancy ----------------------------------------------------------------------------------

    async def suspend(self, tenant: str) -> None:
        self.fake.on_tenant_suspended(tenant)

    async def reactivate(self, tenant: str) -> None:
        self.fake.on_tenant_reactivated(tenant)

    async def restore(self, tenant: str) -> None:
        self.fake.on_tenant_restored(tenant)

    # --- probes -----------------------------------------------------------------------------------

    async def events(self) -> Sequence[Event]:
        return [
            Event(type=row.type, payload=row.payload, tenant_id=row.tenant_id)
            for row in self.fake.events()
        ]

    async def steps(self) -> Sequence[str]:
        return list(self.fake.steps)

    async def firing_credential_live(self, firing_id: str) -> bool:
        row = self.fake.firing_row(firing_id)
        return any(self.fake.credential_is_live(c) for c in row.credentials)

    async def start_under_firing_credential(self, firing_id: str, trigger_id: str) -> str:
        try:
            return await self.fake.start_under_firing_credential(firing_id, trigger_id)
        except ApiError as exc:
            return exc.code

    async def worker_state_tenants(self) -> Sequence[str]:
        return [state["tenant"] for state in self.fake.worker_state.values()]

    async def worker_state_during_starts(self) -> Sequence[Sequence[str]]:
        """What the worker held at the moment of each start, not after it.

        Recorded by the wrapper around ``start_triggered_run`` in ``__init__``: the question is
        whether one firing's state can be seen while another's is live, and after both have
        finished every answer is the same.
        """
        return self._state_during

    async def signature_verified_through_m03(self) -> bool:
        return self.vault.verifications > 0

    async def m11_ever_held_plaintext_secret(self) -> bool:
        return self.fake.held_plaintext_secret

    # --- real only --------------------------------------------------------------------------------

    async def db(self, role: str, statement: str, params: Mapping[str, Any] | None = None) -> Any:
        raise NotImplementedError("real only: the fake has no database")

    async def definer(self, name: str, *args: Any) -> Any:
        raise NotImplementedError("real only: the fake has no definers")

    async def firing_row_id(self, firing_id: str) -> str:
        raise NotImplementedError("real only: the row's uuid is a database value")

    async def suspension_event(self, tenant: str) -> str:
        raise NotImplementedError("real only: M2's outbox row is a database row")

    @asynccontextmanager
    async def first_request_in_flight(
        self, created: Created, *, delivery_key: str
    ) -> AsyncIterator[Any]:
        raise NotImplementedError("real only: two requests in flight need a real transaction")
        yield  # pragma: no cover

    async def firing_in_state(self, created: Created, state: str) -> str:
        raise NotImplementedError("real only: these states are transaction states")

    async def firing_credentials(self, firing_id: str) -> Sequence[Mapping[str, Any]]:
        raise NotImplementedError("real only")

    async def reopened(self, firing_id: str) -> bool:
        raise NotImplementedError("real only")

    async def reopen(self, firing_id: str) -> None:
        raise NotImplementedError("real only")

    async def start_under(self, credential: Mapping[str, Any]) -> bool:
        raise NotImplementedError("real only")

    async def release_held_start(self, firing_id: str) -> None:
        raise NotImplementedError("real only")


@pytest.fixture
def harness() -> FakeM11Harness:
    return FakeM11Harness()


class TestM11TriggersFake(M11TriggersSuite):
    """The suite against the fake: the ``REAL_ONLY`` names skip, the rest must pass."""


# --- the registries, and what the suite is --------------------------------------------------------


def test_suite_is_registered() -> None:
    assert SUITES[SUITE] is M11TriggersSuite


def test_real_only_names_exist() -> None:
    assert unknown_real_only(SUITES, ALL_REAL_ONLY) == {}


def test_deferred_names_are_not_written() -> None:
    assert deferred_names_present(SUITES, ALL_DEFERRED) == []


def test_suite_is_section_7() -> None:
    from oaf_kernel.testing.m11_triggers import M11TriggersSuite as suite

    written = {
        name
        for name in dir(suite)
        if name.startswith("test_") and callable(getattr(suite, name, None))
    }
    # Every name is written, phase 4's included (oaf-kernel#33): nothing is deferred.
    assert m11_triggers.__name__ not in ALL_DEFERRED
    assert sorted(set(SECTION_7) - written) == [], "section 7 names the suite does not hold"
    assert sorted(written - set(SECTION_7)) == [], "suite tests that are not section 7 names"


def test_every_section_5_code_has_both_languages() -> None:
    for code, _status, _en, _es in SECTION_5:
        assert_known_code(code)
    assert section_5_matches_catalogue() == []


def test_section_5_statuses_match_the_contract() -> None:
    from oaf_kernel.contracts.m11_triggers import ERROR_CODES

    assert {code: status for code, status, _en, _es in SECTION_5} == ERROR_CODES


# --- the fake's own controls (section 6) ----------------------------------------------------------


async def test_fail_next_raises_the_named_code(harness: FakeM11Harness) -> None:
    harness.fake.fail_next("get_trigger", "trigger.not_found")
    created = await harness.create_webhook()
    with pytest.raises(ApiError) as raised:
        await harness.get(created.trigger.id)
    assert raised.value.code == "trigger.not_found"
    assert (await harness.get(created.trigger.id)).id == created.trigger.id


async def test_fail_next_refuses_a_code_outside_section_5(harness: FakeM11Harness) -> None:
    with pytest.raises(ValueError):
        harness.fake.fail_next("get_trigger", "run.not_found")


async def test_inbound_email_domain_is_validated(harness: FakeM11Harness) -> None:
    assert (await harness.fake.get_inbound_email_settings()).mail_domain is None
    with pytest.raises(ApiError) as raised:
        await harness.fake.update_inbound_email_settings(
            InboundEmailSettings(mail_domain="not a domain")
        )
    assert raised.value.code == "inbound_email.domain_invalid"
    settings = await harness.fake.update_inbound_email_settings(
        InboundEmailSettings(mail_domain="in.planted.invalid")
    )
    assert settings.mail_domain == "in.planted.invalid"


async def test_email_trigger_gets_an_address(harness: FakeM11Harness) -> None:
    """No address while inbound email is off; ``<local part>@in.<mail domain>`` once it is on."""
    trigger, secret = await harness.fake.create_trigger(
        await harness.context(TENANT_A),
        TriggerCreate(target=DIAGNOSTIC, email=EmailSpec()),
    )
    assert secret is None and trigger.address is None
    await harness.fake.update_inbound_email_settings(
        InboundEmailSettings(mail_domain="example.com")
    )
    shown = await harness.fake.get_trigger(await harness.context(TENANT_A), trigger.id)
    assert shown.address is not None and shown.address.endswith("@in.example.com")


async def test_a_with_result_reply_carries_the_headers_m9_answered_with(
    harness: FakeM11Harness,
) -> None:
    """oaf-kernel#229: the respond node's allowed headers reach the webhook's own reply.

    No section 7 name looks at the reply's headers, so without this the handler could drop every
    one of them and ``test_respond_with_result_returns_the_response`` would stay green. The
    allow-list is ``TriggerResponse``'s, applied before M11 sees the answer: M9 here answers with
    a ``Set-Cookie`` as well, and the reply never carries it.
    """
    created = await harness.create_webhook(response_mode="with_result")
    started_run: list[str] = []
    inner = harness.orchestrator.start_triggered_run

    async def start_then_answer(*args: Any, **kwargs: Any) -> Any:
        started = await inner(*args, **kwargs)
        started_run.append(started.run_id)
        harness.orchestrator.respond(
            started.run_id,
            {"ok": True},
            headers={
                "Content-Type": "application/json",
                "Cache-Control": "no-store",
                "Set-Cookie": "session=planted",
            },
        )
        return started

    harness.orchestrator.start_triggered_run = start_then_answer  # type: ignore[method-assign]

    reply = await harness.webhook(created, body={"ask": "planted"})

    assert started_run, "M9 was never asked to start the run"
    assert reply.status == 200
    assert reply.headers == {"content-type": "application/json", "cache-control": "no-store"}
    assert reply.body == {"status": 200, "body": {"ok": True}}


async def test_the_reply_drops_a_header_that_never_went_through_trigger_response(
    harness: FakeM11Harness,
) -> None:
    """The allow-list holds at the hop that writes the header, not only where it was validated.

    ``respond_to_next`` stands in for M9 without building a ``TriggerResponse``, which is also how
    a real answer could arrive unfiltered: pydantic validates what is **built**, and neither
    ``model_copy(update=…)`` nor a mutation of ``headers`` in place goes back through validation.
    So the handler applies the kernel's allow-list again (review round 1 finding).
    """
    created = await harness.create_webhook(response_mode="with_result")
    harness.fake.respond_to_next(
        {"answered": "planted"},
        headers={
            "cache-control": "no-store",
            "Set-Cookie": "session=planted",
            "Content-Type": "text/html\r\nSet-Cookie: session=planted",
        },
    )

    reply = await harness.webhook(created, body={"ask": "planted"})

    assert reply.status == 200 and reply.body == {"answered": "planted"}
    assert reply.headers == {"cache-control": "no-store"}

    # The same thing on the path a real firing takes: M9 answers with a TriggerResponse whose
    # headers were replaced after it was validated, which is the bypass itself rather than a
    # stand-in for it.
    answered = await harness.create_webhook(response_mode="with_result")
    inner = harness.orchestrator.await_trigger_response

    async def answer_with_copied_headers(*args: Any, **kwargs: Any) -> Any:
        got = await inner(*args, **kwargs)
        return got.model_copy(
            update={"headers": {"Cache-Control": "no-store", "Set-Cookie": "session=planted"}}
        )

    started_run: list[str] = []
    start = harness.orchestrator.start_triggered_run

    async def start_then_answer(*args: Any, **kwargs: Any) -> Any:
        started = await start(*args, **kwargs)
        started_run.append(started.run_id)
        harness.orchestrator.respond(started.run_id, {"ok": True})
        return started

    harness.orchestrator.start_triggered_run = start_then_answer  # type: ignore[method-assign]
    harness.orchestrator.await_trigger_response = answer_with_copied_headers  # type: ignore[method-assign]

    smuggled = await harness.webhook(answered, body={"ask": "planted"})

    assert started_run, "M9 was never asked to start the run"
    assert smuggled.status == 200
    assert smuggled.headers == {"cache-control": "no-store"}


def test_daily_schedule_skips_a_local_time_that_does_not_exist() -> None:
    """A spring-forward removes an hour; a schedule set inside it fires at its hour or not at all.

    Chile goes 00:00 -> 01:00 on 2026-09-06, so local 00:30 does not exist that day. Not covered
    by a section 7 name, and a `next_slot` that ignored the gap would fire at 01:30 local while
    the suite's DST test — set at 09:00 — stayed green.
    """
    spec = ScheduleSpec(daily_at="00:30", time_zone="America/Santiago")
    moment = datetime(2026, 9, 5, 12, 0, tzinfo=UTC)
    fired = []
    for _ in range(3):
        moment = next_slot(spec, moment)
        fired.append(moment.astimezone(ZoneInfo("America/Santiago")))
    # Every firing is at the hour the schedule names ...
    assert [(d.hour, d.minute) for d in fired] == [(0, 30), (0, 30), (0, 30)], fired
    # ... and the 6th is skipped entirely rather than drifting to 01:30, which is where a
    # conversion that ignored the gap would land it.
    assert [d.day for d in fired] == [7, 8, 9], fired


# --- cron, which no section 7 name covers -----------------------------------------------------


def _cron_days(expression: str, count: int = 3, start: datetime | None = None) -> list[str]:
    moment = start or datetime(2026, 1, 1, tzinfo=UTC)
    out = []
    for _ in range(count):
        moment = next_slot(ScheduleSpec(cron=expression, time_zone="UTC"), moment)
        out.append(moment.strftime("%Y-%m-%d %H:%M %a"))
    return out


def test_cron_day_of_month_and_day_of_week_follow_the_or_rule() -> None:
    """cron's day rule, which is the field most often got wrong, and silently.

    Both day fields restricted means OR; one restricted means that one governs; neither means
    every day. Reading "is this field restricted?" off the set's size cannot work — ``*`` and
    ``1-31`` hold the same numbers and mean opposite things — and the first version of this did
    exactly that, so ``0 9 * * 1`` matched a Thursday.
    """
    assert _cron_days("0 9 * * 1") == [
        "2026-01-05 09:00 Mon",
        "2026-01-12 09:00 Mon",
        "2026-01-19 09:00 Mon",
    ]
    assert _cron_days("0 9 * * *") == [
        "2026-01-01 09:00 Thu",
        "2026-01-02 09:00 Fri",
        "2026-01-03 09:00 Sat",
    ]
    assert _cron_days("0 9 3 * *") == [
        "2026-01-03 09:00 Sat",
        "2026-02-03 09:00 Tue",
        "2026-03-03 09:00 Tue",
    ]
    # Both restricted: the 3rd **or** a Monday.
    assert _cron_days("0 9 3 * 1") == [
        "2026-01-03 09:00 Sat",
        "2026-01-05 09:00 Mon",
        "2026-01-12 09:00 Mon",
    ]


def test_cron_steps_ranges_and_lists_are_read() -> None:
    assert _cron_days("*/15 * * * *", count=4) == [
        "2026-01-01 00:15 Thu",
        "2026-01-01 00:30 Thu",
        "2026-01-01 00:45 Thu",
        "2026-01-01 01:00 Thu",
    ]
    assert _cron_days("0 9-11 * * *", count=4) == [
        "2026-01-01 09:00 Thu",
        "2026-01-01 10:00 Thu",
        "2026-01-01 11:00 Thu",
        "2026-01-02 09:00 Fri",
    ]
    assert _cron_days("0 6,18 * * *", count=3) == [
        "2026-01-01 06:00 Thu",
        "2026-01-01 18:00 Thu",
        "2026-01-02 06:00 Fri",
    ]


def test_a_cron_expression_that_is_not_one_is_refused() -> None:
    for expression in (
        "",
        "0 9 * *",
        "0 9 * * * *",
        "60 9 * * *",
        "0 25 * * *",
        "x 9 * * *",
        "0 9 * * 7",
        "0 9 32 * *",
        "*/0 * * * *",
        "9-3 0 * * *",
    ):
        with pytest.raises(ApiError) as raised:
            next_slot(
                ScheduleSpec(cron=expression, time_zone="UTC"), datetime(2026, 1, 1, tzinfo=UTC)
            )
        assert raised.value.code == "trigger.schedule_invalid", expression


def test_cron_fires_at_local_time_across_a_dst_change() -> None:
    """The same property the daily schedule has, for the other shape a schedule can take."""
    spec = ScheduleSpec(cron="0 9 * * *", time_zone="America/Santiago")
    moment = datetime(2026, 9, 5, 0, 0, tzinfo=UTC)
    local = []
    for _ in range(4):
        moment = next_slot(spec, moment)
        local.append(moment.astimezone(ZoneInfo("America/Santiago")))
    assert [d.hour for d in local] == [9, 9, 9, 9], local
    assert {d.utcoffset() for d in local} == {timedelta(hours=-4), timedelta(hours=-3)}


# --- the two refusals no section 7 name reaches ---------------------------------------------------


async def test_a_suspended_tenants_watcher_does_not_poll(harness: FakeM11Harness) -> None:
    """Suspension stops every trigger, and the watcher loop is a trigger like any other.

    The section 7 suspension test goes through the webhook and the schedule; the poll loop is
    driven directly by a worker, so nothing else would have caught it running on regardless.
    """
    trigger = await harness.create_watcher(tenant=TENANT_B)
    await harness.feed(trigger.id, ["item-1"])
    await harness.suspend(TENANT_B)
    await harness.poll(trigger.id)
    assert await harness.orchestrator_queued(trigger.id) == 0
    assert list(await harness.proxy_fetch_calls()) == [], "it did not even fetch"
    await harness.reactivate(TENANT_B)
    await harness.poll(trigger.id)
    assert await harness.orchestrator_queued(trigger.id) == 1


async def test_only_an_admin_may_point_a_trigger_at_the_diagnostic_definition(
    harness: FakeM11Harness,
) -> None:
    """P2-G2, on create and on every later path that could reach the same target."""
    member = harness.member_session(TENANT_A)
    with pytest.raises(ApiError) as raised:
        await harness.fake.create_trigger(
            member, TriggerCreate(target=DIAGNOSTIC, webhook=WebhookSpec())
        )
    assert raised.value.code == "auth.forbidden"
    created = await harness.create_webhook()  # an admin's
    with pytest.raises(ApiError):
        await harness.fake.set_trigger_enabled(member, created.trigger.id, False)
    with pytest.raises(ApiError):
        await harness.fake.update_trigger(member, created.trigger.id, TriggerUpdate(max_running=2))
    assert (await harness.get(created.trigger.id)).enabled is True


async def test_a_refused_delivery_key_is_not_retried_into_a_start(
    harness: FakeM11Harness,
) -> None:
    """Only an abandoned firing, or one with a dead credential, is reopened.

    A row the limits already refused is neither, and a reopen skips the limit check that the
    enqueue path does: the per-minute limit is read before a firing is inserted, so a retry that
    reopened a `limited` row would walk straight past it and start inside the same minute.
    """
    created = await harness.create_webhook(max_starts_per_minute=1, max_running=50)
    assert (await harness.webhook(created, delivery_key="planted-a")).status == 202
    limited = await harness.webhook(created, delivery_key="planted-b")
    assert limited.status == 429 and limited.error_code == "webhook.rate_limited"
    again = await harness.webhook(created, delivery_key="planted-b")
    assert again.status == 429, "the same refusal, not a second chance"
    assert again.error_code == "webhook.rate_limited"
    assert await harness.orchestrator_queued(created.trigger.id) == 1
    # The minute passes and the allowance is there again, through the ordinary path.
    await harness.advance(timedelta(minutes=1, seconds=1))
    assert (await harness.webhook(created, delivery_key="planted-c")).status == 202


async def test_a_refusal_does_not_consume_the_per_minute_allowance(
    harness: FakeM11Harness,
) -> None:
    """`max_starts_per_minute` counts starts. A call refused by `max_running` started nothing.

    Counting it would turn one busy trigger into a second, invisible limit: callers would meet
    `webhook.rate_limited` for an allowance that nothing ever used.
    """
    created = await harness.create_webhook(max_running=1, max_starts_per_minute=3)
    assert (await harness.webhook(created)).status == 202
    for _ in range(5):
        assert (await harness.webhook(created)).error_code == "webhook.too_many_running"
    await harness.finish_runs(created.trigger.id)
    # One start has happened this minute, so two of the three remain.
    assert (await harness.webhook(created)).status == 202


def test_a_half_hour_dst_shift_is_a_gap_too() -> None:
    """Lord Howe Island moves its clocks by thirty minutes, not an hour.

    A gap check written as "is the hour still the one we asked for?" accepts 02:45 for a schedule
    that said 02:15 — the same wall-clock hour, the wrong wall-clock time.
    """
    zone = ZoneInfo("Australia/Lord_Howe")
    spec = ScheduleSpec(daily_at="02:15", time_zone="Australia/Lord_Howe")
    moment = datetime(2026, 10, 2, tzinfo=UTC)
    fired = []
    for _ in range(4):
        moment = next_slot(spec, moment)
        fired.append(moment.astimezone(zone))
    assert [(d.hour, d.minute) for d in fired] == [(2, 15)] * 4, fired


async def test_a_body_that_is_not_json_is_still_refused_401_when_unsigned(
    harness: FakeM11Harness,
) -> None:
    """Fix I12, as behaviour rather than as a reported step order.

    The sequence says the signature is checked before the body is parsed. The input that tells
    the two orders apart is a body that cannot be parsed at all: check first and the answer is
    401; parse first and the caller learns that its body was malformed, from a request it was
    never entitled to make.
    """
    created = await harness.create_webhook()
    token = harness.hook_token(created)
    reply = await harness.fake.webhook(token, raw_body=b"{not json at all", headers={})
    assert reply.status == 401 and reply.error_code == "webhook.unauthenticated"
    assert "parse_body" not in harness.fake.steps

    # Signed, the same unparseable body is a validation error — so the 401 above really was the
    # signature talking, and not the parser failing to reach a body it could not read.
    signed = harness.vault.sign(created.secret or "", created.trigger.id, b"{not json at all")
    refused = await harness.fake.webhook(
        token, raw_body=b"{not json at all", headers={"X-Signature": signed}
    )
    assert refused.status == 422 and refused.error_code == "request.validation"
    assert "parse_body" in harness.fake.steps


class _PlantedNodes:
    """M08's ``trigger_nodes``, answering whatever nodes the test planted for the next publish."""

    def __init__(self) -> None:
        self.nodes: list[TriggerNodeSpec] = []

    async def trigger_nodes(
        self, ctx: TenantContext, ref: WorkflowVersionRef
    ) -> list[TriggerNodeSpec]:
        return list(self.nodes)


_GOOD_SCHEDULE = ScheduleSpec(time_zone="Europe/Madrid", cron="0 9 * * 1")


@pytest.mark.parametrize(
    ("bad", "code", "status"),
    [
        (
            TriggerNodeSpec(
                node_id="bad",
                kind="schedule",
                spec=ScheduleSpec(time_zone="UTC", cron="61 * * * *"),
            ),
            "trigger.schedule_invalid",
            400,
        ),
        (
            TriggerNodeSpec(
                node_id="bad",
                kind="schedule",
                spec=ScheduleSpec(time_zone="Mars/Olympus_Mons", every_minutes=5),
            ),
            "trigger.time_zone_invalid",
            400,
        ),
        # A node whose settings are not its kind's: a schedule node carrying a webhook's.
        (
            TriggerNodeSpec(node_id="bad", kind="schedule", spec=WebhookSpec()),
            "request.validation",
            422,
        ),
    ],
)
async def test_publish_refuses_a_trigger_node_it_cannot_build_and_changes_nothing(
    harness: FakeM11Harness, bad: TriggerNodeSpec, code: str, status: int
) -> None:
    """oaf-kernel#216: ``set_triggers_enabled_for`` declares the three codes a workflow's trigger
    node can be refused with, and a refusal leaves every trigger of the workflow as it was."""
    planted = _PlantedNodes()
    harness.fake.workflows = planted  # type: ignore[assignment]
    ctx = harness._session(TENANT_A)
    workflow = "wf_" + "5" * 32
    v1 = TriggerTarget(kind="workflow", id=workflow, version=1)
    planted.nodes = [TriggerNodeSpec(node_id="sched", kind="schedule", spec=_GOOD_SCHEDULE)]
    assert await harness.fake.set_triggers_enabled_for(ctx, v1, True) == 1
    before = harness.fake.node_triggers(TENANT_A, workflow)

    planted.nodes = [planted.nodes[0], bad]
    v2 = TriggerTarget(kind="workflow", id=workflow, version=2)
    with pytest.raises(ApiError) as refused:
        await harness.fake.set_triggers_enabled_for(ctx, v2, True)

    assert (refused.value.code, refused.value.status) == (code, status)
    (op,) = [
        o for o in declared_operations(TriggersInternalV1) if o.name == "set_triggers_enabled_for"
    ]
    assert code in op.spec.errors
    after = harness.fake.node_triggers(TENANT_A, workflow)
    assert after == before  # no new trigger, and the kept one still points at version 1
    assert after["sched"].target == v1 and after["sched"].enabled is True


def _plain(item: str | Mapping[str, Any]) -> str | dict[str, Any]:
    return item if isinstance(item, str) else dict(item)


class _LiveNodes(_PlantedNodes):
    live: int | None = 1

    def live_version(self, tenant_id: str, workflow_id: str) -> int | None:
        return self.live


async def test_a_trigger_operation_changes_only_the_live_version(harness: FakeM11Harness) -> None:
    """OpenAgenticFramework#657: start and stop of a workflow's triggers both need the target to
    be the live version at the write; a stop that is not current is refused, never ignored and
    never applied. A publish and a stop of the workflow keep their own rules."""
    planted = _LiveNodes()
    harness.fake.workflows = planted
    planted.nodes = [TriggerNodeSpec(node_id="sched", kind="schedule", spec=_GOOD_SCHEDULE)]
    ctx = harness._session(TENANT_A)
    wf = "wf_" + "6" * 32
    v1 = TriggerTarget(kind="workflow", id=wf, version=1)
    v2 = TriggerTarget(kind="workflow", id=wf, version=2)
    on = harness.fake.set_triggers_enabled_for
    assert await on(ctx, v1, True) == 1
    assert await on(ctx, v1, False, operation_id="stopWorkflowTriggers") == 0
    assert await on(ctx, v1, True, operation_id="startWorkflowTriggers") == 1
    for live in (2, None):
        planted.live = live
        before = harness.fake.node_triggers(TENANT_A, wf)
        for enabled, operation in (
            (True, "startWorkflowTriggers"),
            (False, "stopWorkflowTriggers"),
        ):
            with pytest.raises(ApiError) as caught:
                await on(ctx, v1, enabled, operation_id=operation)
            assert caught.value.code == "trigger.target_not_published"
        assert harness.fake.node_triggers(TENANT_A, wf) == before

    # A version M08 no longer has: the same refusal, not the node read's own.
    async def gone(ctx: TenantContext, ref: WorkflowVersionRef) -> list[TriggerNodeSpec]:
        raise ApiError("workflow.version_not_found", status=404)

    planted.trigger_nodes = gone  # type: ignore[method-assign]
    with pytest.raises(ApiError) as caught:
        await on(ctx, v1, True, operation_id="startWorkflowTriggers")
    assert caught.value.code == "trigger.target_not_published"
    # Nothing to read the live version from: a check that cannot tell refuses.
    harness.fake.workflows = None
    with pytest.raises(ApiError) as caught:
        await on(ctx, v2, False, operation_id="stopWorkflowTriggers")
    assert caught.value.code == "trigger.target_not_published"


async def test_a_publish_while_a_start_reads_its_nodes_is_refused(harness: FakeM11Harness) -> None:
    """The live version decides at the write, not when the call arrived: v2 published while the
    start at v1 awaits M08's nodes keeps its triggers, and the start changes nothing."""
    planted = _LiveNodes()
    planted.nodes = [TriggerNodeSpec(node_id="sched", kind="schedule", spec=_GOOD_SCHEDULE)]
    harness.fake.workflows = planted
    ctx = harness._session(TENANT_A)
    wf = "wf_" + "8" * 32
    v1 = TriggerTarget(kind="workflow", id=wf, version=1)
    v2 = TriggerTarget(kind="workflow", id=wf, version=2)
    await harness.fake.set_triggers_enabled_for(ctx, v1, True)

    async def publish_meanwhile(ctx: TenantContext, ref: WorkflowVersionRef) -> Any:
        if planted.live == 1:
            planted.live = 2
            await harness.fake.set_triggers_enabled_for(ctx, v2, True)
        return list(planted.nodes)

    planted.trigger_nodes = publish_meanwhile  # type: ignore[method-assign]
    with pytest.raises(ApiError) as caught:
        await harness.fake.set_triggers_enabled_for(
            ctx, v1, True, operation_id="startWorkflowTriggers"
        )
    assert caught.value.code == "trigger.target_not_published"
    (trigger,) = harness.fake.node_triggers(TENANT_A, wf).values()
    assert trigger.enabled and trigger.target == v2


@pytest.mark.parametrize("moved", [True, False])
async def test_a_node_read_that_fails_answers_the_moved_version(
    harness: FakeM11Harness, moved: bool
) -> None:
    """v1 stops being live during the awaited node read and the read then refuses: the answer is
    that v1 is not live. With v1 still live (the control) it is the read's own refusal."""
    planted = _LiveNodes()
    harness.fake.workflows = planted

    async def refused(ctx: TenantContext, ref: WorkflowVersionRef) -> list[TriggerNodeSpec]:
        if moved:
            planted.live = 2
        raise ApiError("workflow.version_not_found", status=404)

    planted.trigger_nodes = refused  # type: ignore[method-assign]
    v1 = TriggerTarget(kind="workflow", id="wf_" + "9" * 32, version=1)
    with pytest.raises(ApiError) as caught:
        await harness.fake.set_triggers_enabled_for(
            harness._session(TENANT_A), v1, True, operation_id="startWorkflowTriggers"
        )
    expected = "trigger.target_not_published" if moved else "workflow.version_not_found"
    assert caught.value.code == expected


@pytest.mark.parametrize(
    ("kind", "enabled", "operation", "code"),
    [
        ("workflow", True, "stopWorkflowTriggers", "request.validation"),
        ("workflow", False, "startWorkflowTriggers", "request.validation"),
        ("workflow", False, "publishWorkflow", "request.validation"),
        ("agent", True, "publishWorkflow", "request.validation"),
        ("workflow", True, "publishAgent", "request.validation"),
        ("workflow", True, "deleteWorkflow", "auth.forbidden"),
    ],
)
async def test_a_set_operation_must_match_the_call(
    harness: FakeM11Harness, kind: Any, enabled: bool, operation: str, code: str
) -> None:
    target = TriggerTarget(kind=kind, id="wf_" + "7" * 32, version=1)
    with pytest.raises(ApiError) as caught:
        await harness.fake.set_triggers_enabled_for(
            harness._session(TENANT_A), target, enabled, operation_id=operation
        )
    assert caught.value.code == code


def test_an_absent_operation_is_left_off_the_wire() -> None:
    """OpenAgenticFramework#657: the listener of an earlier kernel forbids a key it does not know,
    so a publish or stop from a newer caller must not send ``operation_id: null``."""
    target = TriggerTarget(kind="workflow", id="wf_1", version=1)
    bare = SetTriggersEnabledForRequest(target=target, enabled=True)
    assert set(bare.model_dump(mode="json")) == {"target", "enabled"}
    named = SetTriggersEnabledForRequest(
        target=target, enabled=True, operation_id="startWorkflowTriggers"
    )
    dumped = named.model_dump(mode="json")
    assert dumped["operation_id"] == "startWorkflowTriggers"
    assert SetTriggersEnabledForRequest.model_validate(dumped) == named


@pytest.mark.parametrize("enabled", [True, False])
def test_an_earlier_kernels_listener_accepts_a_publish_or_stop_of_this_one(enabled: bool) -> None:
    """OpenAgenticFramework#657: ``oaf-triggers`` may run an earlier kernel than ``oaf-api``. Its
    request model, as that kernel declares it (unknown keys forbidden), must parse what this one
    puts on the wire, through the adapter's own serializer."""
    from pydantic import BaseModel, ConfigDict, ValidationError

    from oaf_kernel.internal.http import _wire

    class Earlier(BaseModel):
        model_config = ConfigDict(frozen=True, extra="forbid")

        target: TriggerTarget
        enabled: bool

    (op,) = [
        o for o in declared_operations(TriggersInternalV1) if o.name == "set_triggers_enabled_for"
    ]
    request = SetTriggersEnabledForRequest(
        target=TriggerTarget(kind="workflow", id="wf_1", version=1), enabled=enabled
    )
    wire = json.loads(json.dumps(_wire(op, request)))
    parsed = Earlier.model_validate(wire)
    assert (parsed.target, parsed.enabled) == (request.target, enabled)
    # Control: the null this kernel would have sent is what that listener refuses.
    with pytest.raises(ValidationError):
        Earlier.model_validate({**wire, "operation_id": None})
