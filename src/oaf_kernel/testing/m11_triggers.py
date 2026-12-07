# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""The M11 contract suite (contract section 7) and the driver every implementation supplies.

``M11TriggersSuite`` holds the section 7 tests by their exact names, plus the three the phase 2 plan
adds for its Review Focus 2 and 3 (the webhook flood, the watcher killed between start and seen, and
what the 202 body carries). ``M11Harness`` is the driver: trigger administration, the webhook call
itself, the schedule and watcher loops, the tenancy lifecycle, and the probes that let a test see what
actually happened — the firings with their outcomes, the module's events, the order of steps the
webhook path took, and what reached M9.

The ``REAL_ONLY`` names are the definer-level ones: what a definer may read without a credential,
which tables a job credential is admitted on, that a firing id is a random uuid in the database, and
the four fix-round-5 reopen tests, whose point is the transaction behaviour of
``oaf.firing_outcome`` and ``oaf.mint_bound_job_credential``. No in-memory fake can answer those, so
they are skipped against one and run against the real module.
"""

# ruff: noqa: E501

import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from typing import Any, Literal, Protocol
from uuid import UUID
from zoneinfo import ZoneInfo

import pytest

from oaf_kernel.contracts.m11_triggers import (
    INBOUND_EMAIL_LOCAL_PART_LENGTH,
    INBOUND_EMAIL_MAX_BYTES,
    MAX_RUNNING_DEFAULT,
    ConnectorWatcherKind,
    Firing,
    ScheduleSpec,
    Trigger,
    TriggerSample,
    TriggerTarget,
    next_slot,
    slot_key,
)
from oaf_kernel.errors import ApiError, load_messages
from oaf_kernel.testing.harness import (
    REAL_ONLY,
    ContractHarness,
    ContractSuite,
    register_suite,
)
from oaf_kernel.testing.m01_identity import DbRefused

TENANT_A = "ten_m11_planted_a"
TENANT_B = "ten_m11_planted_b"
DIAGNOSTIC = TriggerTarget(kind="diagnostic", id="diagnostic", version=1)
# Chile moves its clocks on 2026-09-06, inside this window: a hand-check of that does not survive
# the session that ran it, so the date is a test value.
DST_ZONE = "America/Santiago"
DST_DAY = datetime(2026, 9, 6)


@dataclass(frozen=True)
class Attachment:
    """One attachment of a delivered message (phase 4)."""

    name: str
    content_type: str
    data: bytes


@dataclass(frozen=True)
class Mail:
    """What the SMTP listener answered a message (P4S-29): 250, 550 or 552, the M11 code when the
    contract has one, and the run it started."""

    smtp: int
    code: str | None = None
    run_id: str | None = None


@dataclass(frozen=True)
class StoredAttachment:
    """A file the intake job stored through ``M18.store_file`` for a trigger."""

    file_id: str
    name: str
    content_type: str
    size: int


@dataclass(frozen=True)
class Reply:
    """What a webhook call answered, as any implementation can report it."""

    status: int
    body: Mapping[str, Any] = field(default_factory=dict)
    headers: Mapping[str, str] = field(default_factory=dict)
    error_code: str | None = None


@dataclass(frozen=True)
class Created:
    trigger: Trigger
    secret: str | None  # shown once, at creation


@dataclass(frozen=True)
class Event:
    type: str
    payload: Mapping[str, Any]
    tenant_id: str | None


class M11Harness(ContractHarness, Protocol):
    """The steps ``M11TriggersSuite`` drives."""

    # --- clock and seeding ------------------------------------------------------------------
    def now(self) -> datetime: ...
    async def advance_to(self, moment: datetime) -> None: ...
    async def downtime(self, hours: float) -> None: ...  # the platform is down, then comes back

    # --- trigger administration (section 2) -----------------------------------------------------
    async def create_webhook(
        self,
        *,
        tenant: str = TENANT_A,
        auth_mode: Literal["signature", "header_key"] = "signature",
        response_mode: Literal["at_once", "with_result"] = "at_once",
        timeout_s: int = 30,
        max_running: int = MAX_RUNNING_DEFAULT,
        max_starts_per_minute: int = 60,
        role: str = "admin",
        target: TriggerTarget = DIAGNOSTIC,
    ) -> Created: ...
    async def publish_agent(self, agent: TriggerTarget, *, tenant: str = TENANT_A) -> None:
        """M06 (its fake until the real module): ``agent``'s version becomes the agent's current
        published one."""
        ...

    async def stop_agent(self, agent_id: str, *, tenant: str = TENANT_A) -> None:
        """M06: the agent is stopped, so ``current_published`` answers ``agent.not_published``.
        It does not call M11; a test that wants M6's call makes it itself."""
        ...

    async def publish_workflow(
        self, workflow_id: str | None, nodes: Sequence[str], *, tenant: str = TENANT_A
    ) -> TriggerTarget:
        """M08 (its fake until the real module) publishes a workflow whose graph holds ``nodes``
        (``"<node kind>:<node id>"``, M08's catalogue): a new workflow when ``workflow_id`` is
        ``None``, else that workflow's next version (stopped, edited and published again). M08's
        publish calls ``set_triggers_enabled_for`` itself. The answer is the published version."""
        ...

    async def node_triggers(
        self, workflow_id: str, *, tenant: str = TENANT_A
    ) -> Mapping[str, Trigger]:
        """The triggers of the workflow's trigger nodes, by node id (``source_node_id``), on or
        off."""
        ...

    async def create_schedule(
        self,
        *,
        tenant: str = TENANT_A,
        daily_at: str | None = None,
        every_minutes: int | None = None,
        cron: str | None = None,
        time_zone: str = "UTC",
        missed: Literal["run_once", "skip"] = "run_once",
    ) -> Trigger: ...
    async def create_watcher(
        self,
        *,
        tenant: str = TENANT_A,
        interval_s: int = 60,
        max_running: int = MAX_RUNNING_DEFAULT,
    ) -> Trigger: ...
    async def get(self, trigger_id: str, *, tenant: str = TENANT_A) -> Trigger: ...

    # --- phase 4: inbound email and connector watchers (P4S-29, P4S-30) --------------------------
    async def create_email(
        self, *, tenant: str = TENANT_A, sender_allowlist: Sequence[str] | None = None
    ) -> Trigger: ...
    async def set_mail_domain(self, domain: str | None) -> None:
        """The operator sets (or clears) the installation's mail domain."""
        ...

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
        """One message reaches the SMTP listener for ``<local_part>@in.<mail domain>``;
        ``size_bytes`` overrides the message's size."""
        ...

    async def stored_attachments(self, trigger_id: str) -> Sequence[StoredAttachment]: ...
    async def create_connector_watcher(
        self,
        kind: ConnectorWatcherKind,
        params: Mapping[str, Any],
        *,
        tenant: str = TENANT_A,
        connection_id: str = "con_m11_planted",
    ) -> Trigger: ...

    async def set_enabled(
        self, trigger_id: str, enabled: bool, *, tenant: str = TENANT_A
    ) -> Trigger: ...
    async def rotate_secret(self, trigger_id: str, *, tenant: str = TENANT_A) -> str: ...
    async def set_triggers_enabled_for(
        self, target: TriggerTarget, enabled: bool, *, tenant: str = TENANT_A
    ) -> int: ...
    async def fire_test(
        self, trigger_id: str, input: dict[str, Any] | None, *, tenant: str = TENANT_A
    ) -> str: ...
    async def caller_user_id(self, *, tenant: str = TENANT_A) -> str:
        """The user ``fire_test`` and ``sample_watcher`` are called as (OpenAgenticFramework#614)."""
        ...

    async def sample_watcher(
        self,
        url: str | None,
        *,
        connector: ConnectorWatcherKind | None = None,
        tenant: str = TENANT_A,
    ) -> TriggerSample:
        """``Triggers.sample_watcher`` of an rss watcher spec at ``url``, or of a connector
        watcher of kind ``connector`` (OpenAgenticFramework#612)."""
        ...

    async def feed_url(self, url: str, items: Sequence[str | Mapping[str, Any]] | str) -> None:
        """What a sample fetch finds at ``url``: items, or the failure reason (a refused or silent
        host is ``egress.unreachable``, an HTTP error ``http_<status>``)."""
        ...

    async def firings(
        self, trigger_id: str, *, tenant: str = TENANT_A, during_recovery: bool = False
    ) -> Sequence[Firing]: ...

    # --- the webhook path ------------------------------------------------------------------------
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
    ) -> Reply: ...
    # `commits` only means anything while `start_never_answers` is on: it says whether the start
    # M9 never answered did in fact commit, which is the difference between a 202 after the
    # outcome lookup and a 503.
    def hook_token(self, created: Created) -> str: ...
    async def webhook_at_unknown_token(self, token: str) -> Reply: ...

    # --- what M9 does -----------------------------------------------------------------------------
    async def orchestrator_queued(self, trigger_id: str) -> int: ...
    async def respond(self, run_id: str, body: Mapping[str, Any]) -> None: ...
    async def time_out_responses(self) -> None: ...
    async def start_never_answers(
        self, on: bool = True
    ) -> None: ...  # M9 does not answer the start
    async def run_committed(self, run_id: str) -> bool: ...
    async def run_is_untrusted(self, run_id: str) -> bool: ...
    async def start_calls(
        self,
    ) -> Sequence[Mapping[str, Any]]: ...  # what M11 passed M9, target and source_node_id too,
    # plus ``bound_trigger_id``, ``bound_source_node_id`` and ``bound_requested_by``: what
    # ``oaf.bound_trigger_target()`` answered the firing's credential during the start
    # (oaf-orchestrator#104; OpenAgenticFramework#614)
    async def respond_to_next(self, body: Mapping[str, Any]) -> None: ...  # a with-result answer
    async def finish_runs(self, trigger_id: str) -> None: ...  # the trigger's runs reach an end
    async def restart_worker(self) -> None: ...  # the worker dies and comes back; rows survive
    async def restart_worker_with_stale_cursor(
        self, trigger_id: str, *, slots_back: int
    ) -> None: ...  # ... and comes back believing it had got less far than it had

    # --- the watcher loop -------------------------------------------------------------------------
    async def feed(self, trigger_id: str, items: Sequence[str]) -> None: ...
    async def poll(self, trigger_id: str) -> None: ...
    async def poll_and_die_before_recording_seen(self, trigger_id: str) -> None: ...
    async def source_fails(self, trigger_id: str, times: int) -> None: ...
    async def watcher_status(self, trigger_id: str) -> str: ...
    async def seen_items(self, trigger_id: str) -> Sequence[str]: ...
    async def proxy_fetch_calls(self) -> Sequence[str]: ...
    async def outside_fetches_not_through_proxy(self) -> int: ...

    # --- tenancy lifecycle ------------------------------------------------------------------------
    async def suspend(self, tenant: str) -> None: ...
    async def reactivate(self, tenant: str) -> None: ...
    async def restore(self, tenant: str) -> None: ...

    # --- probes -----------------------------------------------------------------------------------
    async def events(self) -> Sequence[Event]: ...
    async def steps(self) -> Sequence[str]: ...  # the webhook path's steps, in order
    async def firing_credential_live(self, firing_id: str) -> bool: ...
    async def start_under_firing_credential(self, firing_id: str, trigger_id: str) -> str: ...
    async def worker_state_tenants(self) -> Sequence[str]: ...  # tenants the worker still holds
    async def worker_state_during_starts(self) -> Sequence[Sequence[str]]: ...
    async def signature_verified_through_m03(self) -> bool: ...
    async def m11_ever_held_plaintext_secret(self) -> bool: ...

    # --- real only --------------------------------------------------------------------------------
    async def db(
        self, role: str, statement: str, params: Mapping[str, Any] | None = None
    ) -> Any: ...
    async def definer(self, name: str, *args: Any) -> Any: ...  # called with no tenant credential
    async def firing_row_id(self, firing_id: str) -> str: ...
    async def suspension_event(self, tenant: str) -> str: ...  # M2's outbox row id
    def first_request_in_flight(
        self, created: Created, *, delivery_key: str
    ) -> Any: ...  # async context manager: the first request is mid-start inside the block
    async def firing_in_state(self, created: Created, state: str) -> str: ...
    async def firing_credentials(self, firing_id: str) -> Sequence[Mapping[str, Any]]: ...
    async def reopened(self, firing_id: str) -> bool: ...
    async def reopen(self, firing_id: str) -> None: ...
    async def start_under(self, credential: Mapping[str, Any]) -> bool: ...
    async def release_held_start(self, firing_id: str) -> None: ...


SUITE = "M11TriggersSuite"

# The definer-level names: what a definer answers with no credential, which tables admit a job
# credential, the firing id's shape in the database, and the four fix-round-5 reopen tests, whose
# subject is transaction behaviour (`FOR UPDATE`, `FOR SHARE`, revocation ordering).
REAL_ONLY[SUITE] = frozenset(
    {
        "test_unknown_outcome_lookup_runs_after_revocation",
        "test_firing_outcome_returns_only_status_and_run_id",
        "test_firing_id_is_random_uuid",
        "test_webhook_per_minute_limit_counted_by_definer_without_credential",
        "test_due_schedules_found_across_tenants_by_definer_only",
        "test_lifecycle_definer_takes_tenant_from_event_row",
        "test_job_credential_admitted_only_on_listed_tables",
        "test_keyed_retry_while_first_request_pending_does_not_mark_running_firing_abandoned",
        "test_reopen_only_abandoned_or_dead_credential_firing",
        "test_reopen_revokes_every_other_firing_credential_first",
        "test_not_committed_after_firing_outcome_is_final_for_revoked_credentials",
    }
)

# Agent triggers are phase 3 (M6 calls `set_triggers_enabled_for` on stop and publish); workflow
# triggers and inbound email are phase 4. Every name is written (oaf-kernel#33): none is deferred.

# Contract M11 section 5, copied as a committed expectation: (code, status, en, es).
#
# One row differs from the contract on purpose. The contract writes M11's incoming-webhook 404 as
# `webhook.not_found`, which M12 section 5 already owns on main for an outgoing delivery, with
# different text; the catalogue holds one string per code. Ruled on OpenAgenticFramework#280: M11
# takes the qualified `webhook.address_not_found` and M12 keeps the bare name. The string is the
# contract's, unchanged, and deliberately vague: section 3 answers the same 404 for an unknown
# token, a disabled trigger and a suspended tenant, so the URL reveals nothing about the tenant.
SECTION_5: tuple[tuple[str, int | None, str, str], ...] = (
    ("trigger.not_found", 404, "Trigger not found.", "No se encontró el disparador."),
    (
        "trigger.target_not_published",
        409,
        "A trigger can only start a published version.",
        "Un disparador solo puede iniciar una versión publicada.",
    ),
    (
        "trigger.schedule_invalid",
        400,
        "The schedule is not valid.",
        "La programación no es válida.",
    ),
    (
        "trigger.time_zone_invalid",
        400,
        "The time zone is not recognised.",
        "No se reconoce la zona horaria.",
    ),
    (
        "trigger.limit_out_of_range",
        400,
        "The limit must be within the range this installation allows.",
        "El límite debe estar dentro del rango que permite esta instalación.",
    ),
    (
        "trigger.kind_not_available",
        409,
        "This kind of trigger is not available on this installation yet.",
        "Este tipo de disparador aún no está disponible en esta instalación.",
    ),
    ("trigger.disabled", 409, "This trigger is turned off.", "Este disparador está desactivado."),
    (
        "trigger.no_secret",
        409,
        "This trigger has no secret to rotate.",
        "Este disparador no tiene un secreto que rotar.",
    ),
    (
        "webhook.unauthenticated",
        401,
        "The webhook signature or key is missing or wrong.",
        "Falta la firma o la clave del webhook, o es incorrecta.",
    ),
    (
        "webhook.address_not_found",
        404,
        "No webhook answers at this address.",
        "Ningún webhook responde en esta dirección.",
    ),
    (
        "webhook.rate_limited",
        429,
        "Too many calls to this webhook; try again shortly.",
        "Demasiadas llamadas a este webhook; inténtalo de nuevo en un momento.",
    ),
    (
        "webhook.too_many_running",
        429,
        "This webhook already has as many runs going as it allows.",
        "Este webhook ya tiene tantas ejecuciones en curso como permite.",
    ),
    (
        "webhook.payload_too_large",
        413,
        "The webhook body is too large.",
        "El cuerpo del webhook es demasiado grande.",
    ),
    (
        "webhook.unavailable",
        503,
        "The run was not started; send the delivery again shortly, with a delivery key so a retry is never run twice.",
        "No se inició la ejecución; vuelve a enviar la entrega en un momento, con una clave de entrega para que un reintento nunca se ejecute dos veces.",
    ),
    (
        "webhook.delivery_in_progress",
        503,
        "This delivery is still being handled; send it again shortly with the same delivery key.",
        "Esta entrega aún se está procesando; vuelve a enviarla en un momento con la misma clave de entrega.",
    ),
    (
        "watcher.connection_needs_attention",
        409,
        "The watcher's connection needs attention.",
        "La conexión del observador necesita atención.",
    ),
    (
        "watcher.source_unreachable",
        502,
        "The watcher could not reach its source.",
        "El observador no pudo contactar su origen.",
    ),
    (
        "inbound_email.domain_invalid",
        400,
        "The mail domain is not valid.",
        "El dominio de correo no es válido.",
    ),
    (
        "watcher.kind_unavailable",
        400,
        "That kind of watcher is not available on this installation yet.",
        "Ese tipo de observador todavía no está disponible en esta instalación.",
    ),
    # 2026-11-28, OpenAgenticFramework#612 and #614.
    (
        "trigger.sample_failed",
        502,
        "Could not fetch a sample from the trigger.",
        "No se pudo obtener una muestra del disparador.",
    ),
    (
        "trigger.sample_empty",
        422,
        "The trigger's source has no item to use as a sample.",
        "La fuente del disparador no tiene ningún elemento para usar como muestra.",
    ),
    (
        "trigger.sample_unavailable",
        422,
        "This trigger cannot fetch a sample; give one instead.",
        "Este disparador no puede obtener una muestra; proporciona una.",
    ),
    (
        "trigger.input_required",
        422,
        "This trigger needs an input to run now.",
        "Este disparador necesita una entrada para ejecutarse ahora.",
    ),
    (
        "inbound_email.sender_not_allowed",
        None,
        "This address does not accept mail from this sender.",
        "Esta dirección no acepta correo de este remitente.",
    ),
)


@register_suite
class M11TriggersSuite(ContractSuite):
    """Contract M11 section 7, phase 2 and 3 names. ``harness`` is an ``M11Harness``."""

    # --- agent targets (phase 3, 6.6) -------------------------------------------------------------

    async def test_trigger_on_unpublished_target_refused(self, harness: M11Harness) -> None:
        v1 = TriggerTarget(kind="agent", id="agt_" + "1" * 32, version=1)
        v2 = v1.model_copy(update={"version": 2})
        # A draft agent: no published version yet.
        with pytest.raises(ApiError) as draft:
            await harness.create_webhook(target=v1)
        assert draft.value.code == "trigger.target_not_published"
        await harness.publish_agent(v1)
        created = await harness.create_webhook(target=v1)
        # Only the current published version: not one never published.
        with pytest.raises(ApiError) as newer:
            await harness.create_webhook(target=v2)
        assert newer.value.code == "trigger.target_not_published"
        # A stopped agent's trigger cannot be switched back on.
        await harness.set_enabled(created.trigger.id, False)
        await harness.stop_agent(v1.id)
        with pytest.raises(ApiError) as stopped:
            await harness.set_enabled(created.trigger.id, True)
        assert stopped.value.code == "trigger.target_not_published"
        assert not (await harness.get(created.trigger.id)).enabled

    async def test_stopping_target_disables_its_triggers(self, harness: M11Harness) -> None:
        agent = TriggerTarget(kind="agent", id="agt_" + "2" * 32, version=1)
        other = TriggerTarget(kind="agent", id="agt_" + "3" * 32, version=1)
        for target in (agent, other):
            await harness.publish_agent(target)
        mine = [await harness.create_webhook(target=agent) for _ in range(2)]
        kept = await harness.create_webhook(target=other)
        # M6 stops the agent and tells M11.
        await harness.stop_agent(agent.id)
        assert await harness.set_triggers_enabled_for(agent, False) == 0
        for created in mine:
            assert not (await harness.get(created.trigger.id)).enabled
            assert (await harness.webhook(created)).status == 404  # a disabled webhook
        assert (await harness.get(kept.trigger.id)).enabled  # another agent's stays on
        assert (await harness.webhook(kept)).status == 202
        # Republished as version 2: M6 turns them on again, pointed at the new version.
        v2 = agent.model_copy(update={"version": 2})
        await harness.publish_agent(v2)
        assert await harness.set_triggers_enabled_for(v2, True) == 2
        for created in mine:
            again = await harness.get(created.trigger.id)
            assert again.enabled and again.target == v2

    async def test_republish_keeps_trigger_of_unchanged_node(self, harness: M11Harness) -> None:
        """Fix I18: on a workflow's publish M11 reads M08's ``trigger_nodes``. A node id that had
        a trigger keeps it -- its id, URL and secret -- pointed at the new version; a new node
        gets a new trigger; a removed node's trigger stays off."""
        v1 = await harness.publish_workflow(
            None, ["trigger.webhook:hook", "trigger.schedule:nightly"]
        )
        first = await harness.node_triggers(v1.id)
        assert set(first) == {"hook", "nightly"}
        assert all(t.enabled and t.target == v1 for t in first.values())
        hook = first["hook"]
        assert hook.kind == "webhook" and hook.url and first["nightly"].kind == "schedule"
        # A webhook made by publish has no secret until its node panel rotates one in.
        unissued = "planted-never-issued"
        refused = await harness.webhook(Created(trigger=hook, secret=unissued), secret=unissued)
        assert refused.status == 401
        secret = await harness.rotate_secret(hook.id)
        assert (
            await harness.webhook(Created(trigger=hook, secret=secret), secret=secret)
        ).status == (202)
        v2 = await harness.publish_workflow(
            v1.id, ["trigger.webhook:hook", "trigger.webhook:extra"]
        )
        assert v2.id == v1.id and v2.version == v1.version + 1
        second = await harness.node_triggers(v1.id)
        assert set(second) == {"hook", "nightly", "extra"}
        kept = second["hook"]
        assert kept.id == hook.id and kept.url == hook.url
        assert kept.enabled and kept.target == v2
        assert (
            await harness.webhook(Created(trigger=kept, secret=secret), secret=secret)
        ).status == (202)
        removed = second["nightly"]
        assert removed.id == first["nightly"].id and not removed.enabled
        added = second["extra"]
        assert added.id not in {t.id for t in first.values()} and added.url != hook.url
        assert added.enabled and added.target == v2

    # --- secrets and authentication (6.9: no open webhooks) ---------------------------------------

    async def test_trigger_secret_shown_once_and_never_returned(self, harness: M11Harness) -> None:
        created = await harness.create_webhook()
        assert created.secret, "the secret is returned at creation"
        fetched = await harness.get(created.trigger.id)
        body = fetched.model_dump(mode="json")
        assert created.secret not in repr(body)
        assert "secret" not in body and "secret_hash" not in repr(body)
        rotated = await harness.rotate_secret(created.trigger.id)
        assert rotated != created.secret
        # The old secret stops working the moment a new one is issued.
        assert (await harness.webhook(created, secret=created.secret)).status == 401
        assert (await harness.webhook(created, secret=rotated)).status == 202

    async def test_unsigned_or_wrong_key_webhook_refused_401(self, harness: M11Harness) -> None:
        for mode in ("signature", "header_key"):
            created = await harness.create_webhook(auth_mode=mode)
            unsigned = await harness.webhook(created, signed=False)
            assert unsigned.status == 401 and unsigned.error_code == "webhook.unauthenticated"
            wrong = await harness.webhook(created, secret="planted-not-the-secret")
            assert wrong.status == 401 and wrong.error_code == "webhook.unauthenticated"
            assert (await harness.webhook(created)).status == 202

    async def test_unknown_disabled_and_suspended_webhooks_all_answer_404(
        self, harness: M11Harness
    ) -> None:
        unknown = await harness.webhook_at_unknown_token("planted-token-nobody-has")
        disabled_trigger = await harness.create_webhook()
        await harness.set_enabled(disabled_trigger.trigger.id, False)
        disabled = await harness.webhook(disabled_trigger)
        suspended_trigger = await harness.create_webhook(tenant=TENANT_B)
        await harness.suspend(TENANT_B)
        suspended = await harness.webhook(suspended_trigger)
        # The same answer for all three: the URL tells a caller nothing about the tenant.
        assert [r.status for r in (unknown, disabled, suspended)] == [404, 404, 404]
        assert {r.error_code for r in (unknown, disabled, suspended)} == {
            "webhook.address_not_found"
        }
        assert {r.body.get("detail") for r in (unknown, disabled, suspended)} == {None}

    async def test_webhook_signature_checked_before_any_job_or_body_parse(
        self, harness: M11Harness
    ) -> None:
        created = await harness.create_webhook()
        await harness.webhook(created, signed=False)
        steps = list(await harness.steps())
        assert "auth" in steps, steps
        for later in ("parse_body", "enqueue_firing", "start_run"):
            assert later not in steps, f"{later} ran before the signature was checked: {steps}"

    async def test_webhook_signature_checked_by_handle_through_m03(
        self, harness: M11Harness
    ) -> None:
        created = await harness.create_webhook(auth_mode="signature")
        assert (await harness.webhook(created)).status == 202
        assert await harness.signature_verified_through_m03()
        # R24: M11 passes a handle and never holds the plaintext.
        assert not await harness.m11_ever_held_plaintext_secret()

    # --- the R31 sequence: the answer follows the run ---------------------------------------------

    async def test_respond_at_once_returns_202_only_after_run_is_queued(
        self, harness: M11Harness
    ) -> None:
        created = await harness.create_webhook(response_mode="at_once")
        reply = await harness.webhook(created)
        assert reply.status == 202
        run_id = reply.body["run_id"]
        assert await harness.run_committed(run_id), "the run exists when the 202 is sent"
        steps = list(await harness.steps())
        assert steps.index("start_run") < steps.index("answer")

    async def test_webhook_202_carries_the_preallocated_run_id(self, harness: M11Harness) -> None:
        created = await harness.create_webhook()
        reply = await harness.webhook(created)
        firings = await harness.firings(created.trigger.id)
        assert [f.run_id for f in firings] == [reply.body["run_id"]]
        assert firings[0].outcome == "started"

    async def test_webhook_202_body_has_run_id_and_status_url(self, harness: M11Harness) -> None:
        created = await harness.create_webhook()
        reply = await harness.webhook(created)
        assert reply.status == 202
        assert set(reply.body) == {"run_id", "status_url"}
        assert reply.body["status_url"] == f"/v1/runs/{reply.body['run_id']}"

    async def test_webhook_never_answers_202_for_a_firing_later_refused(
        self, harness: M11Harness
    ) -> None:
        created = await harness.create_webhook(max_running=1)
        first = await harness.webhook(created)
        assert first.status == 202
        second = await harness.webhook(created)
        # The refusal is in the same request, as a 429 — never a 202 that is taken back later.
        assert second.status == 429 and second.error_code == "webhook.too_many_running"
        assert "run_id" not in second.body
        outcomes = [f.outcome for f in await harness.firings(created.trigger.id)]
        assert outcomes.count("started") == 1 and "refused" in outcomes

    async def test_webhook_over_running_limit_gets_429(self, harness: M11Harness) -> None:
        created = await harness.create_webhook(max_running=2)
        statuses = [(await harness.webhook(created)).status for _ in range(4)]
        assert statuses == [202, 202, 429, 429]
        assert await harness.orchestrator_queued(created.trigger.id) == 2

    async def test_webhook_over_per_minute_limit_gets_429(self, harness: M11Harness) -> None:
        created = await harness.create_webhook(max_starts_per_minute=3, max_running=100)
        replies = [await harness.webhook(created) for _ in range(5)]
        assert [r.status for r in replies] == [202, 202, 202, 429, 429]
        assert {r.error_code for r in replies[3:]} == {"webhook.rate_limited"}
        assert all(r.headers.get("Retry-After") for r in replies[3:])
        # The minute passes and the count starts again.
        await harness.advance_to(harness.now() + timedelta(minutes=1, seconds=1))
        assert (await harness.webhook(created)).status == 202

    async def test_webhook_flood_of_500_calls_starts_at_most_the_limits(
        self, harness: M11Harness
    ) -> None:
        created = await harness.create_webhook(max_running=5, max_starts_per_minute=20)
        codes = [(await harness.webhook(created, body={"i": i})).status for i in range(500)]
        assert codes.count(202) <= 20
        assert codes.count(429) == 500 - codes.count(202)
        assert await harness.orchestrator_queued(created.trigger.id) <= 5

    async def test_same_delivery_key_starts_one_run(self, harness: M11Harness) -> None:
        created = await harness.create_webhook()
        first = await harness.webhook(created, delivery_key="planted-delivery-1")
        second = await harness.webhook(created, delivery_key="planted-delivery-1")
        assert first.status == 202 and second.status == 202
        assert first.body["run_id"] == second.body["run_id"]
        assert await harness.orchestrator_queued(created.trigger.id) == 1

    async def test_respond_with_result_returns_the_response(self, harness: M11Harness) -> None:
        created = await harness.create_webhook(response_mode="with_result")
        await harness.respond_to_next({"answered": "planted"})
        reply = await harness.webhook(created, body={"ask": "planted"})
        assert reply.status == 200
        assert reply.body == {"answered": "planted"}

    async def test_respond_with_result_timeout_returns_202_and_run_continues(
        self, harness: M11Harness
    ) -> None:
        created = await harness.create_webhook(response_mode="with_result", timeout_s=1)
        await harness.time_out_responses()
        reply = await harness.webhook(created)
        assert reply.status == 202 and "run_id" in reply.body
        # Timing out a request never cancels a run.
        assert await harness.run_committed(reply.body["run_id"])

    # --- when M9 does not answer the start (fix rounds 3 to 5) ------------------------------------

    async def test_webhook_unknown_outcome_looked_up_and_committed_run_answers_202(
        self, harness: M11Harness
    ) -> None:
        created = await harness.create_webhook()
        await harness.start_never_answers()
        reply = await harness.webhook(created, delivery_key="planted-unknown-1", commits=True)
        assert reply.status == 202 and await harness.run_committed(reply.body["run_id"])
        steps = list(await harness.steps())
        assert "firing_outcome" in steps and steps.index("revoke") < steps.index("firing_outcome")

    async def test_webhook_503_only_after_revocation_and_lookup_find_no_run(
        self, harness: M11Harness
    ) -> None:
        created = await harness.create_webhook()
        await harness.start_never_answers()
        reply = await harness.webhook(created, delivery_key="planted-unknown-2", commits=False)
        assert reply.status == 503 and reply.error_code == "webhook.unavailable"
        assert reply.headers.get("Retry-After")
        steps = list(await harness.steps())
        assert steps.index("revoke") < steps.index("firing_outcome") < steps.index("answer")
        assert [f.outcome for f in await harness.firings(created.trigger.id)] == ["abandoned"]

    async def test_keyed_retry_after_503_starts_the_run_once(self, harness: M11Harness) -> None:
        created = await harness.create_webhook()
        await harness.start_never_answers()
        first = await harness.webhook(created, delivery_key="planted-retry-1", commits=False)
        assert first.status == 503
        await harness.start_never_answers(False)
        second = await harness.webhook(created, delivery_key="planted-retry-1")
        assert second.status == 202
        # The abandoned row is reopened: same pre-allocated run id, one run.
        assert await harness.orchestrator_queued(created.trigger.id) == 1
        assert [f.run_id for f in await harness.firings(created.trigger.id)] == [
            second.body["run_id"]
        ]

    async def test_keyed_retry_of_committed_firing_answers_202_without_starting(
        self, harness: M11Harness
    ) -> None:
        created = await harness.create_webhook()
        first = await harness.webhook(created, delivery_key="planted-retry-2")
        before = await harness.orchestrator_queued(created.trigger.id)
        second = await harness.webhook(created, delivery_key="planted-retry-2")
        assert second.status == 202
        assert second.body["run_id"] == first.body["run_id"]
        assert await harness.orchestrator_queued(created.trigger.id) == before
        # A `started` row answers from itself: no outcome lookup, so nothing is revoked and M9 is
        # not asked again. Without this the retry still answers 202, by a longer road.
        assert "firing_outcome" not in await harness.steps()

    async def test_firing_job_credential_revoked_when_handler_answers(
        self, harness: M11Harness
    ) -> None:
        created = await harness.create_webhook()
        reply = await harness.webhook(created)
        assert reply.status == 202
        firing = (await harness.firings(created.trigger.id))[0]
        assert not await harness.firing_credential_live(firing.id)

    async def test_firing_credential_reaches_only_its_trigger(self, harness: M11Harness) -> None:
        mine = await harness.create_webhook()
        other = await harness.create_webhook()
        await harness.webhook(mine)
        firing = (await harness.firings(mine.trigger.id))[0]
        # Tried, not described, and the refusal names its reason: "refused" alone would also be
        # the answer for a credential that is merely dead, which every one of these is once its
        # handler has answered.
        assert (
            await harness.start_under_firing_credential(firing.id, other.trigger.id)
            == "wrong_trigger"
        )
        # The positive control: the same credential does reach its own trigger, so the refusal
        # above is about scope and not about the credential being unusable for any reason.
        assert await harness.start_under_firing_credential(firing.id, mine.trigger.id) == "ok"

    # --- schedules (6.9) --------------------------------------------------------------------------

    async def test_schedule_fires_at_local_time_across_dst_change(
        self, harness: M11Harness
    ) -> None:
        trigger = await harness.create_schedule(daily_at="09:00", time_zone=DST_ZONE)
        await harness.advance_to(datetime(2026, 9, 5, 12, 0, tzinfo=UTC))
        before = len(await harness.firings(trigger.id))
        await harness.advance_to(datetime(2026, 9, 8, 14, 0, tzinfo=UTC))
        window = [f.slot for f in (await harness.firings(trigger.id))[before:] if f.slot]
        local = [slot.astimezone(ZoneInfo(DST_ZONE)) for slot in window]
        # Chile moved its clocks on 2026-09-06, inside this window. Every firing is at local
        # 09:00 ...
        assert [d.hour for d in local] == [9, 9, 9, 9], local
        # ... and the window really did straddle the change, which is the half that a schedule
        # quietly drifting by an hour would also pass: the same wall time, two UTC offsets.
        assert {d.utcoffset() for d in local} == {timedelta(hours=-4), timedelta(hours=-3)}
        assert len({d.astimezone(UTC).hour for d in local}) == 2

    async def test_schedule_after_downtime_runs_once(self, harness: M11Harness) -> None:
        trigger = await harness.create_schedule(
            every_minutes=30, time_zone="UTC", missed="run_once"
        )
        await harness.downtime(hours=3)
        fired = await harness.firings(trigger.id, during_recovery=True)
        assert len(fired) == 1
        # And it is the **most recent** missed slot, not the first one slept through: six slots
        # passed, and firing the oldest would also be "once".
        assert fired[0].slot is not None
        assert harness.now() - fired[0].slot < timedelta(minutes=30)

    async def test_schedule_after_downtime_skips_when_set(self, harness: M11Harness) -> None:
        trigger = await harness.create_schedule(every_minutes=30, time_zone="UTC", missed="skip")
        await harness.downtime(hours=3)
        assert await harness.firings(trigger.id, during_recovery=True) == []
        missed = [e for e in await harness.events() if e.type == "trigger.schedule.missed"]
        assert missed and missed[-1].payload["ran"] is False
        assert missed[-1].payload["policy"] == "skip"

    async def test_schedule_slot_never_fires_twice_after_restart(self, harness: M11Harness) -> None:
        trigger = await harness.create_schedule(every_minutes=30, time_zone="UTC")
        await harness.advance_to(harness.now() + timedelta(hours=1))
        first = [f.firing_key for f in await harness.firings(trigger.id)]
        assert len(first) >= 2, first
        # The worker died before it persisted how far it had got, so it comes back and recomputes
        # slots it has already fired. Without the stale cursor this test proves nothing: the
        # schedule would simply find no slot due and pass against an implementation with no
        # duplicate check at all.
        await harness.restart_worker_with_stale_cursor(trigger.id, slots_back=2)
        await harness.advance_to(harness.now() + timedelta(seconds=1))
        again = [f.firing_key for f in await harness.firings(trigger.id)]
        assert again == first, "a recomputed slot is the same firing key, so it fires nothing new"
        assert len(set(again)) == len(again)

    # --- inbound email (6.9; phase 4, P4S-29) ----------------------------------------------------

    async def test_inbound_email_off_until_domain_set(self, harness: M11Harness) -> None:
        trigger = await harness.create_email()
        assert trigger.address is None  # off: no domain, no address
        await harness.set_mail_domain("example.com")
        address = (await harness.get(trigger.id)).address
        assert address is not None and address.endswith("@in.example.com")
        local_part = address.split("@", 1)[0]
        await harness.set_mail_domain(None)
        off = await harness.deliver_email(local_part, "ana@example.org", message_id="<m1@x>")
        assert (off.smtp, off.run_id) == (550, None)
        assert await harness.orchestrator_queued(trigger.id) == 0
        await harness.set_mail_domain("example.com")
        on = await harness.deliver_email(local_part, "ana@example.org", message_id="<m1@x>")
        assert on.smtp == 250 and on.run_id is not None
        assert await harness.orchestrator_queued(trigger.id) == 1

    async def _local_part(self, harness: M11Harness, trigger: Trigger) -> str:
        address = (await harness.get(trigger.id)).address
        assert address is not None
        return address.split("@", 1)[0]

    async def test_inbound_email_unknown_address_or_sender_refused(
        self, harness: M11Harness
    ) -> None:
        await harness.set_mail_domain("example.com")
        open_to_all = await harness.create_email()
        listed = await harness.create_email(sender_allowlist=["boss@example.org"])
        unknown = await harness.deliver_email(
            "a" * INBOUND_EMAIL_LOCAL_PART_LENGTH, "boss@example.org", message_id="<u@x>"
        )
        assert (unknown.smtp, unknown.run_id) == (550, None)
        stranger = await harness.deliver_email(
            await self._local_part(harness, listed), "intruder@example.org", message_id="<s@x>"
        )
        assert (stranger.smtp, stranger.code, stranger.run_id) == (
            550,
            "inbound_email.sender_not_allowed",
            None,
        )
        assert await harness.orchestrator_queued(listed.id) == 0
        boss = await harness.deliver_email(
            await self._local_part(harness, listed), "Boss@Example.org", message_id="<b@x>"
        )
        assert boss.smtp == 250
        anyone = await harness.deliver_email(
            await self._local_part(harness, open_to_all), "intruder@example.org", message_id="<a@x>"
        )
        assert anyone.smtp == 250
        assert await harness.orchestrator_queued(listed.id) == 1
        assert await harness.orchestrator_queued(open_to_all.id) == 1

    async def test_inbound_email_attachments_become_files(self, harness: M11Harness) -> None:
        await harness.set_mail_domain("example.com")
        trigger = await harness.create_email()
        planted = b"PLANTED-ATTACHMENT-BYTES"
        mail = await harness.deliver_email(
            await self._local_part(harness, trigger),
            "ana@example.org",
            message_id="<att@x>",
            subject="Invoice",
            text="see attached",
            attachments=[
                Attachment("invoice.pdf", "application/pdf", planted),
                Attachment("photo.png", "image/png", b"PNG-PLANTED"),
            ],
        )
        assert mail.smtp == 250
        stored = await harness.stored_attachments(trigger.id)
        assert sorted((f.name, f.content_type, f.size) for f in stored) == [
            ("invoice.pdf", "application/pdf", len(planted)),
            ("photo.png", "image/png", len(b"PNG-PLANTED")),
        ]
        (call,) = [c for c in await harness.start_calls() if c["trigger_id"] == trigger.id]
        run_input = call["input"]
        assert (run_input["message_id"], run_input["from"], run_input["subject"]) == (
            "<att@x>",
            "ana@example.org",
            "Invoice",
        )
        # By reference, never inline (P4S-18): the run sees file ids, not bytes.
        assert sorted(a["$file"] for a in run_input["attachments"]) == sorted(
            f.file_id for f in stored
        )
        assert "PLANTED-ATTACHMENT-BYTES" not in repr(run_input)
        # The message id is the firing key: the same message again starts and stores nothing new.
        again = await harness.deliver_email(
            await self._local_part(harness, trigger),
            "ana@example.org",
            message_id="<att@x>",
            attachments=[Attachment("invoice.pdf", "application/pdf", planted)],
        )
        assert (again.smtp, again.run_id) == (250, mail.run_id)
        assert await harness.orchestrator_queued(trigger.id) == 1
        assert len(await harness.stored_attachments(trigger.id)) == 2

    async def test_inbound_email_over_25_mib_refused(self, harness: M11Harness) -> None:
        await harness.set_mail_domain("example.com")
        trigger = await harness.create_email()
        local_part = await self._local_part(harness, trigger)
        over = await harness.deliver_email(
            local_part,
            "ana@example.org",
            message_id="<big@x>",
            size_bytes=INBOUND_EMAIL_MAX_BYTES + 1,
        )
        assert (over.smtp, over.run_id) == (552, None)
        assert await harness.stored_attachments(trigger.id) == []
        at_cap = await harness.deliver_email(
            local_part, "ana@example.org", message_id="<cap@x>", size_bytes=INBOUND_EMAIL_MAX_BYTES
        )
        assert at_cap.smtp == 250
        assert await harness.orchestrator_queued(trigger.id) == 1
        # The size is the whole raw message: an HTML part and the attachment's name and type count
        # too, so attachments just under the cap plus those parts are over it.
        whole = await harness.deliver_email(
            local_part,
            "ana@example.org",
            message_id="<parts@x>",
            text="t",
            html="<p>" + "h" * 200 + "</p>",
            attachments=[
                Attachment(
                    "a.bin", "application/octet-stream", b"x" * (INBOUND_EMAIL_MAX_BYTES - 100)
                )
            ],
        )
        assert (whole.smtp, whole.run_id) == (552, None)
        assert await harness.orchestrator_queued(trigger.id) == 1

    async def test_inbound_email_local_part_is_20_base32_characters(
        self, harness: M11Harness
    ) -> None:
        await harness.set_mail_domain("example.com")
        parts = [await self._local_part(harness, await harness.create_email()) for _ in range(8)]
        for part in parts:
            assert re.fullmatch(r"[a-z2-7]{20}", part), part
        assert len(set(parts)) == len(parts)

    # --- connector watchers (phase 4, P4S-30) -----------------------------------------------------

    async def test_connector_watcher_new_item_starts_one_run(self, harness: M11Harness) -> None:
        gmail = await harness.create_connector_watcher(
            "gmail.new_message", {"query": "in:inbox"}, connection_id="con_m11_gmail"
        )
        github = await harness.create_connector_watcher(
            "github.new_issue", {"repository": "acme/demo"}, connection_id="con_m11_github"
        )
        for trigger, item in ((gmail, "msg-17"), (github, "42")):
            await harness.feed(trigger.id, [item])
            await harness.poll(trigger.id)
            await harness.poll(trigger.id)  # the same item again: no second run
            assert await harness.orchestrator_queued(trigger.id) == 1
            assert list(await harness.seen_items(trigger.id)) == [item]
        calls = await harness.proxy_fetch_calls()
        assert "con_m11_gmail" in calls and "con_m11_github" in calls  # R8: through M10 only
        assert await harness.outside_fetches_not_through_proxy() == 0

    async def test_imap_watcher_refused_until_egress_route_exists(
        self, harness: M11Harness
    ) -> None:
        with pytest.raises(ApiError) as refused:
            await harness.create_connector_watcher("imap.new_message", {"mailbox": "INBOX"})
        assert (refused.value.code, refused.value.status) == ("watcher.kind_unavailable", 400)

    # --- watchers (6.9) ---------------------------------------------------------------------------

    async def test_watcher_three_new_items_start_three_runs(self, harness: M11Harness) -> None:
        trigger = await harness.create_watcher()
        await harness.feed(trigger.id, ["item-1", "item-2", "item-3"])
        await harness.poll(trigger.id)
        assert await harness.orchestrator_queued(trigger.id) == 3
        assert sorted(await harness.seen_items(trigger.id)) == ["item-1", "item-2", "item-3"]

    async def test_watcher_restart_never_replays_seen_items(self, harness: M11Harness) -> None:
        trigger = await harness.create_watcher()
        await harness.feed(trigger.id, ["item-1", "item-2"])
        await harness.poll(trigger.id)
        await harness.restart_worker()
        await harness.feed(trigger.id, ["item-1", "item-2", "item-3"])
        await harness.poll(trigger.id)
        assert await harness.orchestrator_queued(trigger.id) == 3  # only the new one was added

    async def test_watcher_killed_between_start_and_seen_starts_item_once(
        self, harness: M11Harness
    ) -> None:
        trigger = await harness.create_watcher()
        await harness.feed(trigger.id, ["item-1"])
        await harness.poll_and_die_before_recording_seen(trigger.id)
        assert await harness.seen_items(trigger.id) == []
        # The item key is the firing key, so the next poll's start is the same firing.
        await harness.poll(trigger.id)
        assert await harness.orchestrator_queued(trigger.id) == 1
        assert list(await harness.seen_items(trigger.id)) == ["item-1"]

    async def test_watcher_over_limit_leaves_item_for_next_poll(self, harness: M11Harness) -> None:
        trigger = await harness.create_watcher(max_running=1)
        await harness.feed(trigger.id, ["item-1", "item-2"])
        await harness.poll(trigger.id)
        assert await harness.orchestrator_queued(trigger.id) == 1
        assert list(await harness.seen_items(trigger.id)) == ["item-1"]
        # The item was not recorded as seen, so the next poll offers it again.
        await harness.finish_runs(trigger.id)
        await harness.poll(trigger.id)
        assert sorted(await harness.seen_items(trigger.id)) == ["item-1", "item-2"]

    async def test_failing_watcher_stops_and_raises_alert(self, harness: M11Harness) -> None:
        trigger = await harness.create_watcher()
        # Two failures are not enough: `failing` is three **in a row**.
        await harness.source_fails(trigger.id, times=2)
        for _ in range(2):
            await harness.poll(trigger.id)
        assert await harness.watcher_status(trigger.id) == "active"
        # A poll that works clears the streak, so the next three start from zero. Without this
        # the test would also pass against an implementation whose threshold was five.
        await harness.poll(trigger.id)
        await harness.source_fails(trigger.id, times=3)
        await harness.poll(trigger.id)
        assert await harness.watcher_status(trigger.id) == "active"
        await harness.poll(trigger.id)
        assert await harness.watcher_status(trigger.id) == "active"
        await harness.poll(trigger.id)
        assert await harness.watcher_status(trigger.id) == "failing"
        assert any(e.type == "trigger.watcher.failing" for e in await harness.events())
        await harness.source_fails(trigger.id, times=7)
        for _ in range(7):
            await harness.poll(trigger.id)
        assert await harness.watcher_status(trigger.id) == "stopped"
        stopped = [e for e in await harness.events() if e.type == "trigger.watcher.stopped"]
        assert stopped and "reason" in stopped[-1].payload

    async def test_watcher_poll_goes_only_through_proxy_fetch(self, harness: M11Harness) -> None:
        trigger = await harness.create_watcher()
        await harness.feed(trigger.id, ["item-1"])
        await harness.poll(trigger.id)
        assert list(await harness.proxy_fetch_calls()), "the poll fetched through M10"
        assert await harness.outside_fetches_not_through_proxy() == 0

    # --- tenancy, tenants and the test button -----------------------------------------------------

    async def test_suspended_tenant_triggers_stop(self, harness: M11Harness) -> None:
        created = await harness.create_webhook(tenant=TENANT_B)
        schedule = await harness.create_schedule(tenant=TENANT_B, every_minutes=30)
        await harness.suspend(TENANT_B)
        assert (await harness.webhook(created)).status == 404
        await harness.advance_to(harness.now() + timedelta(hours=1))
        assert await harness.firings(schedule.id, tenant=TENANT_B) == []
        assert (await harness.get(created.trigger.id, tenant=TENANT_B)).enabled is False

    async def test_reactivation_reenables_only_triggers_disabled_by_suspension(
        self, harness: M11Harness
    ) -> None:
        by_suspension = await harness.create_webhook(tenant=TENANT_B)
        by_a_person = await harness.create_webhook(tenant=TENANT_B)
        await harness.set_enabled(by_a_person.trigger.id, False, tenant=TENANT_B)
        await harness.suspend(TENANT_B)
        await harness.reactivate(TENANT_B)
        assert (await harness.get(by_suspension.trigger.id, tenant=TENANT_B)).enabled is True
        # A trigger a person turned off stays off.
        assert (await harness.get(by_a_person.trigger.id, tenant=TENANT_B)).enabled is False

    async def test_restore_reenables_no_trigger(self, harness: M11Harness) -> None:
        created = await harness.create_webhook(tenant=TENANT_B)
        await harness.suspend(TENANT_B)
        await harness.restore(TENANT_B)
        # Restore switches nothing back on: deletion destroyed the secrets the triggers use.
        assert (await harness.get(created.trigger.id, tenant=TENANT_B)).enabled is False

    async def test_test_button_starts_through_a_firing_job(self, harness: M11Harness) -> None:
        created = await harness.create_webhook()
        run_id = await harness.fire_test(created.trigger.id, {"planted": True})
        firings = await harness.firings(created.trigger.id)
        assert [f.run_id for f in firings] == [run_id]
        assert firings[0].outcome == "started"
        calls = await harness.start_calls()
        assert [c["credential_kind"] for c in calls] == ["job"]
        # M9 is told which frozen version to start: the one the trigger row pins (oaf-kernel#216).
        assert calls[0]["target"] == created.trigger.target

    async def test_start_never_takes_tenant_from_request(self, harness: M11Harness) -> None:
        created = await harness.create_webhook(tenant=TENANT_A)
        # The body asks, as loudly as it can, to be run as another tenant.
        await harness.webhook(created, body={"tenant_id": TENANT_B, "tenant": TENANT_B})
        calls = await harness.start_calls()
        assert calls, "the start happened"
        assert [c["tenant_id"] for c in calls] == [TENANT_A]
        # And the body still arrived as data, so the test is about where the tenant came from
        # rather than about the body being dropped.
        assert calls[0]["input"]["tenant_id"] == TENANT_B

    async def test_worker_firing_state_never_crosses_tenants(self, harness: M11Harness) -> None:
        a = await harness.create_webhook(tenant=TENANT_A)
        b = await harness.create_webhook(tenant=TENANT_B)
        await harness.webhook(a)
        await harness.webhook(b)
        calls = await harness.start_calls()
        assert [c["tenant_id"] for c in calls] == [TENANT_A, TENANT_B]
        # Observed **while** each start was in flight, not after both had finished: a worker with
        # one shared tenant field that it tidied up afterwards would pass the after-the-fact
        # check and fail this one.
        during = await harness.worker_state_during_starts()
        assert [sorted(state) for state in during] == [[TENANT_A], [TENANT_B]], during
        # And nothing of either is held once they are done.
        assert list(await harness.worker_state_tenants()) == []

    async def test_trigger_input_marked_untrusted(self, harness: M11Harness) -> None:
        created = await harness.create_webhook()
        reply = await harness.webhook(created, body={"from": "outside"})
        assert await harness.run_is_untrusted(reply.body["run_id"])

    async def test_bound_trigger_target_answers_the_source_node(self, harness: M11Harness) -> None:
        """The definer M9 reads on a triggered start answers the row's ``source_node_id``
        beside its pin, for the calling firing credential's own trigger only, and null for a
        trigger that names no node (oaf-orchestrator#104)."""
        wf = await harness.publish_workflow(
            None, ["trigger.schedule:nightly", "trigger.webhook:hook"]
        )
        nodes = await harness.node_triggers(wf.id)
        hook = nodes["hook"]
        secret = await harness.rotate_secret(hook.id)
        assert (
            await harness.webhook(Created(trigger=hook, secret=secret), secret=secret)
        ).status == 202
        plain = await harness.create_webhook()
        assert (await harness.webhook(plain)).status == 202

        calls = {c["trigger_id"]: c for c in await harness.start_calls()}
        # Each firing's credential reads its own trigger, never the workflow's other node.
        assert calls[hook.id]["bound_trigger_id"] == hook.id
        assert calls[hook.id]["bound_source_node_id"] == "hook"
        assert calls[plain.trigger.id]["bound_trigger_id"] == plain.trigger.id
        assert calls[plain.trigger.id]["bound_source_node_id"] is None

    async def test_firing_passes_the_bound_source_node_to_the_start(
        self, harness: M11Harness
    ) -> None:
        """Every firing sends M9 its row's ``source_node_id`` with the target, so a workflow with
        a schedule node then a webhook node starts the webhook's branch on a webhook firing and
        the schedule's on the schedule's (oaf-orchestrator#104)."""
        wf = await harness.publish_workflow(
            None, ["trigger.schedule:nightly", "trigger.webhook:hook"]
        )
        nodes = await harness.node_triggers(wf.id)
        hook, nightly = nodes["hook"], nodes["nightly"]
        secret = await harness.rotate_secret(hook.id)
        reply = await harness.webhook(Created(trigger=hook, secret=secret), secret=secret)
        assert reply.status == 202
        tested = await harness.fire_test(nightly.id, {"planted": True})
        plain = await harness.create_webhook()
        assert (await harness.webhook(plain)).status == 202

        calls = await harness.start_calls()
        (by_hook,) = [c for c in calls if c["trigger_id"] == hook.id]
        (by_nightly,) = [c for c in calls if c["trigger_id"] == nightly.id]
        (by_plain,) = [c for c in calls if c["trigger_id"] == plain.trigger.id]
        assert (by_hook["source_node_id"], by_hook["target"]) == ("hook", wf)
        assert by_hook["run_id"] == reply.body["run_id"]
        assert (by_nightly["source_node_id"], by_nightly["target"]) == ("nightly", wf)
        assert by_nightly["run_id"] == tested
        # A trigger made by createTrigger names no node, and says so.
        assert by_plain["source_node_id"] is None
        # Each start committed: M9 found the same node in the row as the job sent.
        for call in (by_hook, by_nightly, by_plain):
            assert await harness.run_committed(call["run_id"])

    # --- a trigger's sample (2026-11-28, OpenAgenticFramework#612, #614) ---------------------------

    async def test_sample_watcher_answers_the_newest_item_and_marks_nothing_seen(
        self, harness: M11Harness
    ) -> None:
        url = "https://planted.invalid/news.xml"
        await harness.feed_url(
            url,
            [
                {"guid": "a", "title": "Older", "published": "2026-11-27T08:00:00+00:00"},
                {"guid": "b", "title": "Newest", "published": "2026-11-28T08:00:00+00:00"},
            ],
        )
        sample = await harness.sample_watcher(url)
        assert (sample.item_key, sample.title, sample.source) == ("b", "Newest", "rss")
        assert sample.item["title"] == "Newest"
        # One fetch, through M10, and nothing else: no firing, no run.
        assert url in await harness.proxy_fetch_calls()
        assert await harness.start_calls() == []
        # A watcher row on the same feed has seen nothing because of it.
        watcher = await harness.create_watcher()
        await harness.feed(watcher.id, ["item-1"])
        assert list(await harness.seen_items(watcher.id)) == []
        await harness.fire_test(watcher.id, None)
        assert list(await harness.seen_items(watcher.id)) == []
        # The poller still starts its own run for the item the sample fired.
        await harness.poll(watcher.id)
        assert [c["input"] for c in await harness.start_calls()] == [{"item": "item-1"}] * 2
        assert list(await harness.seen_items(watcher.id)) == ["item-1"]

    async def test_sample_watcher_fails_with_the_fetch_reason(self, harness: M11Harness) -> None:
        refused = "https://refused.planted.invalid/feed.xml"
        missing = "https://planted.invalid/gone.xml"
        empty = "https://planted.invalid/empty.xml"
        await harness.feed_url(refused, "egress.unreachable")  # the allowlist refuses the host
        await harness.feed_url(missing, "http_404")
        await harness.feed_url(empty, [])
        for url, reason in ((refused, "egress.unreachable"), (missing, "http_404")):
            with pytest.raises(ApiError) as failed:
                await harness.sample_watcher(url)
            assert (failed.value.code, failed.value.status) == ("trigger.sample_failed", 502)
            assert failed.value.details == {"reason": reason}
        with pytest.raises(ApiError) as nothing:
            await harness.sample_watcher(empty)
        assert (nothing.value.code, nothing.value.status) == ("trigger.sample_empty", 422)

    async def test_sample_watcher_refuses_a_connector_watcher(self, harness: M11Harness) -> None:
        with pytest.raises(ApiError) as refused:
            await harness.sample_watcher(None, connector="gmail.new_message")
        assert (refused.value.code, refused.value.status) == ("trigger.sample_unavailable", 422)
        # Refused before any fetch: a connection's secret is never used outside a firing job.
        assert list(await harness.proxy_fetch_calls()) == []

    async def test_fire_test_without_input_fetches_the_feed_once(self, harness: M11Harness) -> None:
        watcher = await harness.create_watcher()
        await harness.feed(watcher.id, ["item-1", "item-2"])
        before = len(await harness.proxy_fetch_calls())
        run_id = await harness.fire_test(watcher.id, None)
        assert len(await harness.proxy_fetch_calls()) == before + 1
        (call,) = await harness.start_calls()
        assert call["run_id"] == run_id
        assert call["input"] == {"item": "item-1"}
        # A test key, never the item key: the poller still starts its own run for the item.
        assert call["firing_key"].startswith("test:")
        await harness.poll(watcher.id)
        assert [c["input"] for c in await harness.start_calls()][1:] == [
            {"item": "item-1"},
            {"item": "item-2"},
        ]
        # A schedule fires with the current slot.
        schedule = await harness.create_schedule(daily_at="09:00")
        await harness.fire_test(schedule.id, None)
        slot = (await harness.start_calls())[-1]["input"]["slot"]
        assert re.fullmatch(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:00Z", slot), slot

    async def test_fire_test_without_input_on_a_webhook_is_input_required(
        self, harness: M11Harness
    ) -> None:
        created = await harness.create_webhook()
        with pytest.raises(ApiError) as refused:
            await harness.fire_test(created.trigger.id, None)
        assert (refused.value.code, refused.value.status) == ("trigger.input_required", 422)
        assert await harness.firings(created.trigger.id) == []
        # With the payload given, it fires as before.
        await harness.fire_test(created.trigger.id, {"planted": True})
        assert len(await harness.firings(created.trigger.id)) == 1

    async def test_fire_test_records_who_pressed_it_and_the_binding_answers_it(
        self, harness: M11Harness
    ) -> None:
        created = await harness.create_webhook()
        await harness.fire_test(created.trigger.id, {"planted": True})
        (call,) = await harness.start_calls()
        assert call["bound_requested_by"] == await harness.caller_user_id()

    async def test_bound_trigger_target_answers_no_requester_for_a_real_firing(
        self, harness: M11Harness
    ) -> None:
        created = await harness.create_webhook()
        assert (await harness.webhook(created)).status == 202
        (call,) = await harness.start_calls()
        assert call["bound_trigger_id"] == created.trigger.id
        assert call["bound_requested_by"] is None

    # --- the definer-level names (REAL_ONLY) ------------------------------------------------------

    async def test_unknown_outcome_lookup_runs_after_revocation(self, harness: M11Harness) -> None:
        created = await harness.create_webhook()
        await harness.start_never_answers()
        reply = await harness.webhook(created, delivery_key="planted-definer-1", commits=False)
        assert reply.status == 503
        firing = (await harness.firings(created.trigger.id))[0]
        # `oaf.firing_outcome` answers with no tenant credential at all.
        answer = await harness.definer("oaf.firing_outcome", await harness.firing_row_id(firing.id))
        assert answer["committed"] is False

    async def test_firing_outcome_returns_only_status_and_run_id(self, harness: M11Harness) -> None:
        created = await harness.create_webhook()
        reply = await harness.webhook(created)
        firing = (await harness.firings(created.trigger.id))[0]
        answer = await harness.definer("oaf.firing_outcome", await harness.firing_row_id(firing.id))
        assert set(answer) == {"committed", "run_id"}
        assert answer["run_id"] == reply.body["run_id"]

    async def test_firing_id_is_random_uuid(self, harness: M11Harness) -> None:
        created = await harness.create_webhook()
        ids = []
        for i in range(3):
            await harness.webhook(created, delivery_key=f"planted-id-{i}")
        for firing in await harness.firings(created.trigger.id):
            ids.append(UUID(hex=await harness.firing_row_id(firing.id)))
        assert all(u.version == 4 for u in ids) and len(set(ids)) == len(ids)

    async def test_webhook_per_minute_limit_counted_by_definer_without_credential(
        self, harness: M11Harness
    ) -> None:
        created = await harness.create_webhook(max_starts_per_minute=1)
        assert (await harness.webhook(created)).status == 202
        answer = await harness.definer(
            "oaf.enqueue_webhook_firing", harness.hook_token(created), "planted-key", {}
        )
        assert answer["outcome"] == "limited"

    async def test_due_schedules_found_across_tenants_by_definer_only(
        self, harness: M11Harness
    ) -> None:
        await harness.create_schedule(tenant=TENANT_A, every_minutes=30)
        await harness.create_schedule(tenant=TENANT_B, every_minutes=30)
        await harness.advance_to(harness.now() + timedelta(hours=1))
        due = await harness.definer("oaf.enqueue_due_schedules")
        assert {row["tenant_id"] for row in due} == {TENANT_A, TENANT_B}
        with pytest.raises(DbRefused):
            await harness.db("session", "select * from m11_triggers.schedules", None)

    async def test_lifecycle_definer_takes_tenant_from_event_row(self, harness: M11Harness) -> None:
        created = await harness.create_webhook(tenant=TENANT_B)
        event_id = await harness.suspension_event(TENANT_B)
        await harness.definer("m11_triggers.on_tenant_lifecycle", event_id)
        assert (await harness.get(created.trigger.id, tenant=TENANT_B)).enabled is False

    async def test_job_credential_admitted_only_on_listed_tables(self, harness: M11Harness) -> None:
        for table in (
            "triggers",
            "trigger_firings",
            "watchers",
            "watcher_seen",
            "email_addresses",
            "outbox",
        ):
            await harness.db("job", f"select count(*) from m11_triggers.{table}", None)
        for table in ("webhook_endpoints", "schedules"):
            with pytest.raises(DbRefused):
                await harness.db("job", f"select count(*) from m11_triggers.{table}", None)

    async def test_keyed_retry_while_first_request_pending_does_not_mark_running_firing_abandoned(
        self, harness: M11Harness
    ) -> None:
        created = await harness.create_webhook()
        async with harness.first_request_in_flight(created, delivery_key="planted-flight") as first:
            second = await harness.webhook(created, delivery_key="planted-flight")
            assert second.status == 503
            assert second.error_code == "webhook.delivery_in_progress"
            assert second.headers.get("Retry-After")
        assert (await first()).status == 202
        assert [f.outcome for f in await harness.firings(created.trigger.id)] == ["started"]

    async def test_reopen_only_abandoned_or_dead_credential_firing(
        self, harness: M11Harness
    ) -> None:
        created = await harness.create_webhook()
        abandoned = await harness.firing_in_state(created, "abandoned")
        expired = await harness.firing_in_state(created, "pending_expired_credential")
        live = await harness.firing_in_state(created, "pending_live_credential")
        assert await harness.reopened(abandoned) is True
        assert await harness.reopened(expired) is True
        assert await harness.reopened(live) is False

    async def test_reopen_revokes_every_other_firing_credential_first(
        self, harness: M11Harness
    ) -> None:
        created = await harness.create_webhook()
        firing = await harness.firing_in_state(created, "abandoned")
        before = await harness.firing_credentials(firing)
        await harness.reopen(firing)
        after = await harness.firing_credentials(firing)
        assert sum(1 for c in after if c["live"]) == 1
        assert all(not c["live"] for c in before)
        assert await harness.start_under(before[-1]) is False

    async def test_not_committed_after_firing_outcome_is_final_for_revoked_credentials(
        self, harness: M11Harness
    ) -> None:
        created = await harness.create_webhook()
        firing = await harness.firing_in_state(created, "start_holding_for_share")
        answer = await harness.definer("oaf.firing_outcome", await harness.firing_row_id(firing))
        if answer["committed"]:
            assert await harness.run_committed(answer["run_id"])
        else:
            # Not committed is final: the start that was in flight can never land now.
            await harness.release_held_start(firing)
            assert not await harness.run_committed(answer["run_id"])


def section_5_matches_catalogue() -> list[str]:
    """Codes whose ``en`` or ``es`` message differs from the committed section 5 table."""
    en, es = load_messages("en"), load_messages("es")
    return [
        code
        for code, _status, english, spanish in SECTION_5
        if en.get(code) != english or es.get(code) != spanish
    ]


def schedule_slots(spec: ScheduleSpec, start: datetime, count: int) -> list[str]:
    """The next ``count`` firing keys of a schedule, for a driver that wants them precomputed."""
    keys = []
    moment = start
    for _ in range(count):
        moment = next_slot(spec, moment)
        keys.append(slot_key(moment))
    return keys
