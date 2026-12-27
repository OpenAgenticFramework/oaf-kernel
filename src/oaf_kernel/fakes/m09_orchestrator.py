# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""``FakeOrchestrator``: M09's fake for ``Runs``, ``RunEvents``, ``BoxReports``, ``TriggeredRuns``
and ``RunSettingsApi`` (contract M09 section 6).

In memory, deterministic, with no clock of its own and no box: **runs move only when the test drives
them**. The run credential of each claim is a real ``FakeIdentity`` credential, minted by
``claim`` the way ``oaf.claim_run()`` does and revoked there and at run end, so a superseded box is
refused by the identity fake as well as by the fencing check.

The ledger (``OperationLedger``) and pending actions (``PendingActions``) hold section 2's
``begin_operation`` decision table, the one approval gate, the creator rule and the deadline
outcomes. ``add_tool`` plants what the gate and the reconcile branch read.

Test seams, section 6's plus the oaf-kernel#79 and oaf-kernel#80 names: ``advance``,
``bump_epoch``, ``lose_box``, ``reclaim``, ``current_fencing``, ``respond``,
``time_out_responses``, ``fail_next``, ``calls``, ``renew_lease``, ``credential_of``,
``set_engine_can_resume``, ``add_tool``, ``apply_tenant_event``, ``expire``,
``add_approval_view``, ``outbox``, and the step-row seams ``add_step`` and ``update_step``
(section 6 *Step rows*, glue#356); plus ``claim``, ``claim_all``, ``resume``, ``tick``, ``events``
and ``box_of``, which are what a test needs to drive a run and read what it did.

``start_run`` is idempotent on ``idempotency_key`` and ``start_triggered_run`` on
``(trigger_id, firing_key)``, because section 6 says so: those are the operations' own contracts,
not the adapter-level replay this package's ``__init__`` disclaims (ADR 0020 amendment 7).

Worker rulings (oaf-kernel#79; the contract is silent on each, and none is a security property):

- **A wrong credential kind is ``auth.forbidden`` (403).** Every M09 operation declares
  ``auth.forbidden`` in ``OrchestratorInternalV1`` and none declares
  ``auth.credential_kind_not_accepted``, so the kind check answers the code the declaration
  promises.
- **A run credential reading another run of its own tenant is ``auth.forbidden``,** not
  ``run.not_found``: section 2 admits ``run (own)`` on ``get_run``, so the run exists and the
  caller may not see it. Another tenant's run is ``run.not_found``, which says nothing.
- **``claim`` is the fake's ``oaf.claim_run()``** and ``claim_all`` one round-robin pass of it
  across tenants within each tenant's cap. ``reclaim`` is the same without the status check, for a
  takeover of a claim that is still live.
- **``tick()`` is what the lease-holding workers and ``oaf.enqueue_due_waits()`` do at the clock's
  current time**: a non-terminal run whose run time has passed ends ``timed_out`` naming
  ``max_run_time``. Section 6 says runs move only when the test drives them, so nothing applies a
  limit until a test ticks.
- **A triggered run is a diagnostic run on the fixed script** ``[emit_log, succeed]``, with the
  firing payload under ``trigger_payload`` (section 2 *The diagnostic task*). The fake has no M11,
  so the trigger reference's ``kind`` is the generic ``"trigger"``.
- **Every operation that takes a credential refuses a revoked or expired one with
  ``auth.unauthenticated`` (401) before anything else it checks** (coordinator ruling on
  oaf-kernel#103, from section 6's "never a silent success"): before the kind check, the
  idempotency lookup, the trigger limit and the fencing comparison, because the real orchestrator
  authenticates first. So ``get_triggered_run`` under a dead credential is refused, not ``None``;
  the ``None`` that is final for a revoked firing is what a *live* credential of that firing reads.
- **A claim is current only while the run holds it.** The box-lost path (attempts left) and a wait
  on an engine that can resume drop the claim and revoke its run credential without moving the
  fencing generation, as section 2 says ("a run in ``waiting`` without a box holds no claim and no
  credential"). The old box is then refused by the liveness check, and ``claim_is_current`` answers
  False for a run that holds no live claim. The generation moves only at the next claim.
- **The event size limit counts compact UTF-8 JSON** (``separators=(",", ":")``,
  ``ensure_ascii=False``): section 2 says "65,536 bytes of JSON", and the wire carries UTF-8, so a
  non-ASCII character counts its UTF-8 bytes, not a ``\\uXXXX`` escape.
- **A summary-only run keeps nothing marked *data*** (section 4): the stored run keeps no input and
  no output, a queued input keeps no payload, and ``output``, ``line``, ``answer``, ``data``,
  ``input`` and ``result`` are dropped from every event payload. Section 1 says a summary-only
  run's input payload is null *after handling*; the fake has no handling step, so it keeps none.
- **The ledger key is ``"<run_id>:<step_id>:<item_index>"``** (oaf-kernel#80). Section 2 says M9
  derives it from ``(run, step, item)`` and that the box never chooses it; it does not fix the
  spelling, and nothing outside the ledger parses it. The same ``(run, step, item)`` under a
  different ``args_digest`` or a different tool pin is ``run_operation.intent_mismatch``: the key
  is that triple, so a second set of arguments under it is the box changing its mind about a
  recorded operation.
- **``ToolUseSetting`` carries ``has_reconcile``** (oaf-kernel#80). Section 2 branches on "if the
  pinned tool has a reconcile operation"; in phase 3 that is M05's descriptor, and until then it is
  planted beside the approval inputs by the same ``add_tool`` seam. The three diagnostic
  pseudo-tools are declared by ``oaf-orchestrator``, not here, so a test plants them: only
  ``diag.effect.reconcile`` has one.
- **A tool the test never planted is a test bug**, not a tool with no settings: ``begin_operation``
  raises ``ValueError``. Defaulting to "no approval needed" would make a forgotten ``add_tool``
  look like a passing gate, which is the one thing this fake exists to catch.
- **A reconcile result is *found* when it carries a result** (section 2 *What a reconcile result
  does*, P2-G18). ``OperationOutcome`` has no found flag, so ``state="reconciled"`` with
  ``result is not None`` is found and the entry becomes ``reconciled``; with no result it is not
  found and the entry goes back to ``intended`` under the fencing of that call, which is the
  current one because ``complete_operation`` refuses a stale generation. A not-found reconcile may
  carry ``error`` describing the lookup.
- **An unknown outcome of the asking claim's own call reconciles only for a keyed tool**
  (OpenAgenticFramework#629). ``ToolUseSetting.accepts_idempotency_key`` is the third thing the
  ledger asks of a pinned tool. An entry a box completed ``outcome_unknown`` is decided as one the
  sweeper turned from ``intended``, except that a call of this claim may still be in flight: with
  no key a reconcile's "not found" proves nothing, so a person is asked.
- **A file output's unknown outcome is ``proceed``** (OpenAgenticFramework#655): the two node-kind
  pins (``output.write_file`` and ``output.artifact``, no package) are M9's own, so a test need not
  plant them, and their write is keyed in M18.
- **Every claim marks the run's ``intended`` entries ``outcome_unknown``** (review round 1 on
  oaf-kernel#105), ``reclaim`` included. Section 2 names a crash, a timeout and a lost box; a
  takeover of a live claim is the same fact seen from the ledger — the superseded box may have
  made the call — so a new generation never answers ``proceed`` for an older one's intent. Intent
  recorded under the current claim still answers ``proceed``.
- **A reconcile result is accepted only after a ``reconcile`` decision** (review round 1): the
  entry must be ``outcome_unknown`` and the reconcile asked for under the reporting claim's
  generation. Anything else — a reconcile result on an ``intended`` entry or for a tool with no
  reconcile operation, or a ``succeeded``/``failed``/``outcome_unknown`` report on an
  ``outcome_unknown`` entry — is ``run_operation.already_completed`` (409): of the three codes
  ``complete_operation`` declares it is the one that says "the ledger already holds this
  operation's state, read it again", which sends the box back to ``begin_operation``.
- **An approved ``unknown_outcome`` allows one retry** (review round 1): the ``begin_operation``
  that turns it into ``proceed`` spends it, and a later unknown outcome of the same key gets a new
  action. The spend is the fake's own flag, not ``used_at``, which section 1 keeps for an
  ``assistant_change``.
- **A ``tool_approval`` is bound to the intent it was shown for** (review round 1): the action
  keeps the tool pin and ``args_digest`` of the ``begin_operation`` that created it, and a later
  call under the same key with another tool or other arguments is
  ``run_operation.intent_mismatch``, as it is against a recorded entry.
- **An ``approval_link`` answer is M1's decision, not this fake's** (oaf-kernel#212): R16 lets a
  link answer only the pending action it was minted for, only its recipient, and only once, and
  M9 holds none of that -- so ``answer_pending_action`` asks M1's ``authorize`` for
  ``pending_action.answer`` on that action, and names the operation it is serving
  (``ANSWER_OPERATIONS``), which is what tells M1 an approve or a reject from anything else that
  checks the same action. A refused link is ``auth.forbidden``. M1 is asked **after** the
  not-found, expired, already-answered and self-answer checks and before anything is written,
  because an answer M1 admits **spends** the link, in M1 and outside M9's transaction: asked any
  earlier, a link would be used up by a refusal M9 then raised, and R16 spends a link on the
  answer it admits and never on a refusal. So a second answer for an action already answered is
  that action's own ``pending_action.already_answered``, and the link's single use shows where M1
  owns it. A link may also **read** its own action (oaf-kernel#220): ``get_pending_action`` asks
  M1 the same question under ``PENDING_ACTION_READ_OPERATION``, first, since a read spends nothing,
  and then refuses the link once the action is not open -- an answer someone else gave is M9's
  to see, not M1's. These are the two calls where the fake defers to M1: every other credential is
  checked by kind, as the rest of this fake does.
- **A ``failed`` entry answers ``proceed``** under the current fencing and returns to ``intended``.
  A failure the box reported is a *known* outcome: the call did not take effect, so the step
  executor's retry may send it once more. Only an **unknown** outcome never retries automatically.
  ``succeeded`` and ``reconciled`` answer ``return_result`` and are never repeated.
- **Answering an ``unknown_outcome`` action** (plan gap G29): approve means "send it again", so the
  next ``begin_operation`` answers ``proceed`` with the entry back to ``intended``; reject means
  "do not retry", so it answers ``rejected`` and the engine turns that into a tool error. The
  action's description says so.
- **An answer always resumes the waiting run; only a deadline can fail it.** Section 2 says
  ``answer_pending_action`` "resumes or fails the waiting run", and the only outcome that names a
  failure is the deadline outcome ``fail_run``. So ``approve``, ``reject`` and ``submit`` all put
  the run back in the queue, and ``fake.expire`` is the one path that ends a run.
- **A deadline applies its outcome to the status**: ``reject`` leaves ``rejected``, ``approve``
  leaves ``approved`` (only reachable for a person-created action), ``fail_run`` leaves ``expired``
  and ends the run ``failed`` with reason ``pending_action_timeout``. An action with a deadline but
  no outcome leaves ``expired`` and resumes the run, because a timeout is never a yes. In every
  case ``answered_by_kind`` is ``deadline``, which is what ``consume_approved_action`` refuses.
- **A run that cannot be waited on is ``pending_action.run_not_waitable``** — missing, another
  tenant's, or ended. ``create_pending_action`` declares no ``run.not_found``, and the three cases
  are one answer to the caller: there is no run here to put in ``waiting``. A **run** credential
  naming a run other than its own is ``auth.forbidden``, as everywhere else in this fake.
- **``submit`` leaves the action ``approved``.** ``PendingActionStatus`` has no submitted value and
  a submitted form is an answered action. Forms are phase 4; this is the default until then.
- **The fake plants English subject and description text.** The contract fixes no wording for the
  ``tool_approval`` and ``unknown_outcome`` it creates, and those columns hold data, not a message
  code, so no ``messages/`` entry is involved.
- **A pending action with no run goes to ``self.outbox``** (section 4, ruling R10), as a payload
  dict; one with a run gets its ``run.pending_action.*`` event in that run's stream.
- **``run_settings.retention_out_of_range`` and ``run_settings.cap_out_of_range``** are raised by
  the fake even though ``RunSettings`` already bounds retention: over the wire the range is the
  callee's to answer, and a caller that builds the value by hand must get the code, not a
  validation error.
"""

import copy
import json
from collections.abc import AsyncIterator, Iterable, Mapping
from dataclasses import dataclass, field, replace
from datetime import datetime, timedelta
from typing import Any, Literal, NamedTuple, Protocol, cast

from jsonschema import Draft202012Validator
from jsonschema.exceptions import SchemaError
from referencing import Registry, Resource
from referencing.exceptions import NoSuchResource, Unresolvable

from oaf_kernel.context import Actor, CredentialKind, TenantContext
from oaf_kernel.contracts.m01_identity import (
    CURRENT_OPERATION,
    RunScope,
    Target,
    TargetRef,
    serving_operation,
)
from oaf_kernel.contracts.m05_tools import RouteSpec
from oaf_kernel.contracts.m06_agents import (
    AgentVersionRef,
    HostGrant,
    HostGrantCreate,
    check_host_name,
)
from oaf_kernel.contracts.m08_workflows import WorkflowVersionRef
from oaf_kernel.contracts.m09_orchestrator import (
    ANSWER_ACTION,
    ANSWER_OPERATIONS,
    BOX_REPORTABLE_TYPES,
    BYTES_PER_MB,
    DEFAULT_ITEM_REFERENCE_THRESHOLD_MB,
    DEFAULT_MAX_ATTEMPTS,
    DEFAULT_RETENTION_DAYS,
    DEFAULT_RUN_CAP,
    DEFAULT_RUN_TIME_S,
    ERROR_CODES,
    LEASE_SECONDS,
    MAX_EVENT_PAYLOAD_BYTES,
    MAX_ITEM_REFERENCE_THRESHOLD_MB,
    MAX_RECORDED_HOSTS,
    MAX_RUN_CAP,
    PENDING_ACTION_READ_OPERATION,
    STEP_ITEMS_ON_BEHALF_OF_OPERATION,
    AnsweredByKind,
    ApprovalCall,
    AskHostResponse,
    BoxState,
    ConfirmedCall,
    CreatedByKind,
    DeadlineOutcome,
    DefinitionRef,
    EventBatch,
    Item,
    LedgerDecision,
    LedgerEntry,
    LedgerState,
    OperationIntent,
    OperationOutcome,
    PackagePin,
    PendingAction,
    PendingActionAnswer,
    PendingActionCreate,
    PendingActionFilter,
    PendingActionKind,
    PendingActionStatus,
    ProposedCall,
    QueueHealth,
    Run,
    RunEventIn,
    RunExportRecord,
    RunFilter,
    RunInput,
    RunInputAck,
    RunKind,
    RunPins,
    RunSettings,
    RunStatus,
    RunSummary,
    StartRunRequest,
    Step,
    StepAssignment,
    StepError,
    StepResult,
    ToolPin,
    TriggeredRunRef,
    TriggerLimits,
    TriggerResponse,
    WebAccessMode,
    WebAccessSettings,
    approval_call,
    check_box_event_payload,
    host_access_deadline,
    llm_call_started_names_a_pinned_model,
    port_inline_bytes,
)
from oaf_kernel.contracts.m11_triggers import TriggerTarget
from oaf_kernel.errors import ApiError
from oaf_kernel.fakes.clock import FakeClock
from oaf_kernel.fakes.m01_identity import FakeIdentity
from oaf_kernel.ids import new_id
from oaf_kernel.pagination import Page, PageParams, decode_cursor, encode_cursor
from oaf_kernel.run_events import EventCursor, RunEvent

__all__ = [
    "DIAGNOSTIC_DEFINITION",
    "DIAG_TOOL_IDS",
    "OPERATIONS",
    "TRIGGERED_SCRIPT",
    "FakeOrchestrator",
    "RecordedCall",
    "ToolUseSetting",
    "BoundTrigger",
    "TriggerBindings",
]

TERMINAL: frozenset[RunStatus] = frozenset({"succeeded", "failed", "cancelled", "timed_out"})
GOING: frozenset[RunStatus] = frozenset({"starting", "running"})

# Section 4: payload fields marked *data*, omitted in a summary-only run.
DATA_FIELDS = frozenset({"answer", "data", "input", "line", "output", "result"})

# Section 2 *The diagnostic task*: always published, no tenant writes it.
DIAGNOSTIC_DEFINITION = DefinitionRef(kind="diagnostic", id="diagnostic", version=1)
# "A triggered diagnostic run never takes its script from the firing."
TRIGGERED_SCRIPT: tuple[dict[str, Any], ...] = ({"kind": "emit_log"}, {"kind": "succeed"})
# Section 2 *The diagnostic task*: the three write/act pseudo-tools, declared by
# ``oaf-orchestrator``. Named here only so a test can plant them by the contract's names.
DIAG_TOOL_IDS: tuple[str, ...] = ("diag.effect.keyed", "diag.effect.reconcile", "diag.effect.plain")

# Entry states that are a final answer: the call is never repeated (section 2).
_SETTLED: frozenset[LedgerState] = frozenset({"succeeded", "reconciled"})
# Pending-action statuses that mean the action was answered, however it was answered.
_ANSWERED: frozenset[PendingActionStatus] = frozenset(
    {"approved", "rejected", "expired", "cancelled"}
)

_PERSON: frozenset[CredentialKind] = frozenset({"session", "api_key", "delegation"})
_STARTER: frozenset[CredentialKind] = _PERSON | {"run"}
_BOX: frozenset[CredentialKind] = frozenset({"run"})
_ADMINS = frozenset({"admin", "owner"})
_JOB: frozenset[CredentialKind] = frozenset({"job"})
_SESSION: frozenset[CredentialKind] = frozenset({"session"})
# Section 2: who may answer a pending action. Never ``run`` (ruling R12).
_ANSWERER: frozenset[CredentialKind] = _PERSON | {"approval_link"}
# ``get_pending_action``: a starter, or a link reading its own open action (oaf-kernel#220).
_READER: frozenset[CredentialKind] = _STARTER | {"approval_link"}
# ``consume_approved_action``: approved by a person or a permitted API/MCP caller (R25).
_CONSUMABLE_BY: frozenset[AnsweredByKind] = frozenset({"session", "api_key", "approval_link"})
# A run may create only these three for itself (section 2 *Pending actions*).
_RUN_MAY_CREATE: frozenset[PendingActionKind] = frozenset(
    {"assistant_change", "workflow_approval", "form"}
)
# Created only by ``begin_operation``, never through ``create_pending_action``.
_LEDGER_KINDS: frozenset[PendingActionKind] = frozenset({"tool_approval", "unknown_outcome"})
# Created only by ``ask_host``, never through ``create_pending_action`` (OpenAgenticFramework#55).
_ASKED_KINDS: frozenset[PendingActionKind] = frozenset({"host_access"})
#: A ``host_access`` card's description: the site came from the agent, never from the person.
HOST_ACCESS_DESCRIPTION = (
    "The agent found this address itself while working. You did not ask for it by name."
)

_KIND_OF: Mapping[str, RunKind] = {
    "agent": "agent",
    "assistant": "agent",
    "workflow": "workflow",
    "quick_agent": "workflow",
    "diagnostic": "diagnostic",
    "system": "system",
}

# Every operation ``fail_next`` can fail: the Protocol methods this fake implements.
OPERATIONS = frozenset(
    {
        "start_run",
        "get_run",
        "list_runs",
        "cancel_run",
        "send_input",
        "list_inputs",
        "cancel_runs_of",
        "export_runs_for_tenant",
        "queue_health",
        "get_run_pins",
        "append_events",
        "read_events",
        "report_box_state",
        "claim_is_current",
        "generations_in_use",
        "start_triggered_run",
        "get_triggered_run",
        "await_trigger_response",
        "get_run_settings",
        "update_run_settings",
        "get_web_access",
        "update_web_access",
        "ask_host",
        "report_host_refused",
        "set_default_run_cap",
        "set_tenant_run_cap",
        "begin_operation",
        "complete_operation",
        "get_operation",
        "create_pending_action",
        "get_pending_action",
        "list_pending_actions",
        "answer_pending_action",
        "consume_approved_action",
        "get_step_work",
        "report_step_result",
        "get_step_items",
        "list_run_steps",
    }
)


def _refuse_retrieval(uri: str) -> Resource[Any]:
    """A form schema never makes the platform fetch anything: every remote ``$ref`` is refused."""
    raise NoSuchResource(ref=uri)  # type: ignore[call-arg]


_NO_RETRIEVAL: Registry[Any] = Registry(retrieve=_refuse_retrieval)  # type: ignore[call-arg]


@dataclass
class _Assigned:
    """The box step ``get_step_work`` handed to a claim and that is not reported yet (P4S-18)."""

    fencing: int
    assignment: StepAssignment


def _error(code: str, **details: object) -> ApiError:
    """An M09 section 5 error at its declared status; the kernel codes keep their own."""
    status = (
        ERROR_CODES.get(code)
        or {
            "auth.forbidden": 403,
            "auth.unauthenticated": 401,
            "request.validation": 400,
        }[code]
    )
    return ApiError(code, status=status, details=dict(details))


def _confirms(approved: ConfirmedCall | None, call: ConfirmedCall) -> bool:
    """Whether an approved ``assistant_change`` confirms ``call`` (R26).

    The operation, the target kind and id, and the revision must be the one approved. The request
    digest is compared **only when the approval carries one** (oaf-kernel#204): then ``call`` must
    name the same body, and a call that names none is not it either. An approval with no digest is
    not bound to a body, so whatever ``call`` recomputed is not compared -- the field is additive,
    and a producer written before it names no body at all (ADR 0021 point 8).
    """
    if approved is None:
        return False
    if approved.request_digest is not None and call.request_digest != approved.request_digest:
        return False
    unbound = {"request_digest": None}
    return approved.model_copy(update=unbound) == call.model_copy(update=unbound)


@dataclass(frozen=True)
class ToolUseSetting:
    """What the fake's one approval gate reads for a tool (section 6, review round 1).

    M05's real per-tool settings arrive in phase 3 (oaf-kernel#26); until then a test plants them
    with ``add_tool``. The three diagnostic pseudo-tools are ``approval_off=False`` and
    ``safe_after_untrusted=False``, so each of their ``write_act`` calls passes the gate.

    ``has_reconcile`` is the other thing the ledger asks of a pinned tool: whether it has a
    reconcile operation, which decides whether an ``outcome_unknown`` entry reconciles or waits for
    a person. Of the three pseudo-tools only ``diag.effect.reconcile`` has one.
    """

    effect: Literal["read", "write_act"] = "write_act"
    approval_off: bool = False
    safe_after_untrusted: bool = False
    has_reconcile: bool = False
    #: Whether the pinned tool takes an idempotency key (M05's descriptor). Without one, a
    #: reconcile under the claim that made the call cannot be believed (OpenAgenticFramework#629).
    accepts_idempotency_key: bool = False
    # Phase 3: the pinned descriptor has a connection or hosts, so its results come from outside
    # (section 2 *Untrusted input*, (b) and (c)).
    from_outside: bool = False


@dataclass(frozen=True)
class RecordedCall:
    """One call to M01/M03/M10/M13/M18 the fake would have made, and made not."""

    module: str
    operation: str
    run_id: str | None = None
    details: dict[str, Any] = field(default_factory=dict)


@dataclass
class _Row:
    """One ``runs`` row, plus the claim state ADR 0013 keeps there."""

    id: str
    tenant: str
    kind: RunKind
    definition: DefinitionRef
    started_by: Actor
    status: RunStatus = "queued"
    status_reason: str | None = None
    failed_step: str | None = None
    limit_hit: str | None = None
    parent_run_id: str | None = None
    root_run_id: str = ""
    awaited: bool = False
    trigger: dict[str, str] | None = None
    test: bool = False
    summary_only: bool = False
    long_lived: bool = False
    untrusted_input_seen: bool = False
    input: dict[str, Any] = field(default_factory=dict)
    output: dict[str, Any] | None = None
    started_at: datetime | None = None
    ended_at: datetime | None = None
    retain_until: datetime | None = None
    run_time_s: int = DEFAULT_RUN_TIME_S
    max_attempts: int = DEFAULT_MAX_ATTEMPTS
    attempt: int = 0
    fencing: int = 0
    lease_expires_at: datetime | None = None
    claim_ctx: TenantContext | None = field(default=None, repr=False)
    # Amended 2026-12-10 (OpenAgenticFramework#35): the run's release generation. The fake does
    # not resolve one at start_run yet; a test plants it (``plant_release_generation``).
    release_generation: str | None = None
    # The (provider_id, model_name) pairs the run's frozen definition pins; None until read.
    pinned_models: frozenset[tuple[str, str]] | None = None
    box_id: str | None = None
    produced: dict[str, Any] | None = None  # the last ``run.output.produced``, the run's output
    wait_kind: str | None = None
    waiting_for_child: str | None = None
    # OpenAgenticFramework#55: the workspace's mode, read once at ``start_run``; the run's one
    # ``host_access`` card per host; the hosts recorded refused and denied, first seen first.
    web_access: WebAccessMode = "listed_only"
    host_cards: dict[str, str] = field(default_factory=dict)
    refused_hosts: list[str] = field(default_factory=list)
    denied_hosts: list[str] = field(default_factory=list)


#: The pins M9 declares for a workflow's file output nodes (contract section 9).
_FILE_OUTPUTS = frozenset({"output.write_file", "output.artifact"})
_FILE_OUTPUT_USE = ToolUseSetting(
    effect="write_act",
    approval_off=True,
    safe_after_untrusted=True,
    has_reconcile=False,
)


def _is_file_output(tool: ToolPin) -> bool:
    return tool.package is None and tool.tool_id in _FILE_OUTPUTS


@dataclass
class _Entry:
    """One ``operation_ledger`` row (section 1), plus the intent it was recorded for."""

    key: str
    tenant: str
    run_id: str
    step_id: str
    item_index: int
    tool: ToolPin
    args_digest: str
    state: LedgerState
    fencing: int
    created_at: datetime
    updated_at: datetime
    result: Any = None
    error: dict[str, Any] | None = None
    # The generation whose ``begin_operation`` answered ``reconcile``: the one claim that may
    # report a reconcile result for this entry.
    reconcile_fencing: int | None = None


@dataclass
class _Action:
    """One ``pending_actions`` row (section 1), under the contract's column names."""

    id: str
    tenant: str
    kind: PendingActionKind
    run_id: str | None
    step_id: str | None
    created_by_kind: CreatedByKind
    created_by_subject: str | None
    created_by_run: str | None
    ledger_key: str | None
    confirms: ConfirmedCall | None
    content_hash: str | None
    change_diff: str | None
    subject: str
    description: str
    form_schema: dict[str, Any] | None
    deadline: datetime | None
    deadline_outcome: DeadlineOutcome | None
    status: PendingActionStatus = "open"
    answered_by: Actor | None = None
    answered_by_kind: AnsweredByKind | None = None
    comment: str | None = None
    form_values: dict[str, Any] | None = None
    answered_at: datetime | None = None
    used_at: datetime | None = None
    # A ``tool_approval`` is bound to the intent it was shown for: that tool pin and those args.
    intent_tool: ToolPin | None = None
    intent_args: str | None = None
    # The call itself, for the approver (OpenAgenticFramework#27); None in a summary-only run.
    intent_call: ProposedCall | None = None
    # An approved ``unknown_outcome`` allows one retry; the ``begin_operation`` that turned it
    # into ``proceed`` spends it.
    spent: bool = False
    # A ``host_access`` card's host (OpenAgenticFramework#55).
    host: str | None = None


@dataclass(frozen=True)
class _ApprovalView:
    """What a target module's ``approval_view`` returned at one revision (ruling R26)."""

    content_hash: str
    change_diff: str


def _ledger_key(run_id: str, step_id: str, item_index: int) -> str:
    """M9 derives the key from ``(run, step, item)``; the box never chooses it (section 2)."""
    return f"{run_id}:{step_id}:{item_index}"


class PublishedAgents(Protocol):
    """M06's ``current_published``: the agent's live version, ``agent.not_published`` when it is a
    draft or stopped."""

    async def current_published(self, ctx: TenantContext, agent_id: str) -> AgentVersionRef: ...


class PublishedWorkflows(Protocol):
    """M08's ``current_published``: the workflow's live version, ``workflow.not_found`` when it
    does not exist in the caller's tenant and ``workflow.not_published`` when it is a draft or
    stopped."""

    async def current_published(
        self, ctx: TenantContext, workflow_id: str
    ) -> WorkflowVersionRef: ...


class BoundTrigger(NamedTuple):
    """One answer of M11's ``oaf.bound_trigger_target()``: the trigger the calling credential's
    firing is bound to, the target its row pins (oaf-kernel#216) and the workflow trigger node the
    row belongs to, ``None`` when it names none (oaf-orchestrator#104)."""

    trigger_id: str
    target: TriggerTarget
    source_node_id: str | None = None
    # The person who pressed "Run now" or the test button, only for a live test firing
    # (2026-11-28, OpenAgenticFramework#614); the run's ``started_by`` is then that user.
    requested_by: str | None = None


class TriggerBindings(Protocol):
    """What the real M9 reads through ``oaf.current_job_binding()`` and the bound trigger's row
    (oaf-kernel#216): the trigger a firing's job credential is bound to, the target that trigger
    pins and its source node. None when the credential is bound to no trigger firing."""

    async def bound_trigger(self, ctx: TenantContext) -> BoundTrigger | None: ...

    async def bound_to_a_firing(self, ctx: TenantContext) -> bool:
        """Whether this job credential was minted for a firing at all, whether or not its trigger
        still exists: the real M01 keeps that binding on the credential itself
        (``oaf.current_job_binding()`` names ``webhook_firing``), so deleting the trigger does not
        make the credential plain (glue#507)."""
        ...


class RouteSource(Protocol):
    """M05's ``route_specs``, which M9 asks before it starts a box with bound connections."""

    async def route_specs(
        self, ctx: TenantContext, connection_ids: list[str]
    ) -> list[RouteSpec]: ...


class HostGrants(Protocol):
    """M06's ``add_host_grant``, which M9 calls under the answering person's session when a
    ``host_access`` card is approved for always (OpenAgenticFramework#55)."""

    async def add_host_grant(self, ctx: TenantContext, request: HostGrantCreate) -> HostGrant: ...


class FakeOrchestrator:
    """M09's run engine in memory (contract M09 section 6)."""

    def __init__(
        self,
        identity: FakeIdentity,
        clock: FakeClock,
        *,
        default_cap: int = DEFAULT_RUN_CAP,
        retention_days: int = DEFAULT_RETENTION_DAYS,
        agents: PublishedAgents | None = None,
        workflows: PublishedWorkflows | None = None,
        triggers: TriggerBindings | None = None,
    ) -> None:
        self.identity = identity
        # Section 3's answer action, declared on the identity fake as every module declares its
        # own (ruled 2026-11-01): M1 cannot judge an ``approval_link`` for an action it has never
        # been told about, and the link check below is the one place this fake asks M1 to decide.
        identity.declare_actions((ANSWER_ACTION,))
        # Phase 3: M06, for an agent run's published version. Without it a named version is not
        # checked (as before phase 3), and an omitted one is refused: nothing can resolve it.
        self.agents = agents
        # Phase 4: M08, for a triggered workflow run's published version (oaf-kernel#216). A
        # triggered start fails closed without the owning module: an agent target is refused
        # without M06 and a workflow target without M08, never started unchecked.
        self.workflows = workflows
        # M11's side of a triggered start: the job's bound trigger and the target it pins
        # (oaf-kernel#216). Without it every triggered start is refused: nothing else can say
        # which target the firing may start.
        self.triggers = triggers
        # The assistant's run -> the user it acts for (R12, R20). The real M9 records it in M01's
        # run scope; this fake keeps it to read runs for that user.
        self._on_behalf_of: dict[str, str] = {}
        self.clock = clock
        # Every call to another module M9 would have made, in order (section 6).
        self.calls: list[RecordedCall] = []
        self._rows: dict[str, _Row] = {}
        self._by_key: dict[tuple[str, str], str] = {}
        self._events: dict[str, list[RunEvent]] = {}
        self._inputs: dict[str, list[RunInput]] = {}
        self._epoch = 1
        self._triggered: dict[tuple[str, str, str], str] = {}
        self._responses: dict[str, TriggerResponse] = {}
        self._time_out_responses = False
        self._settings: dict[str, int] = {}
        self._default_retention = retention_days
        self._cap_default = default_cap
        self._cap_overrides: dict[str, int] = {}
        self._resume_blocked: set[str] = set()
        self._engine_can_resume = True
        self._tools: dict[str, tuple[ToolPin, ToolUseSetting]] = {}
        self._fail: dict[str, str] = {}
        self._ledger: dict[tuple[str, str], _Entry] = {}
        self._actions: dict[str, _Action] = {}
        self._views: dict[tuple[str, str, int], _ApprovalView] = {}
        # Section 4: a pending action with no run is written to M9's ``outbox`` (ruling R10).
        self.outbox: list[dict[str, Any]] = []
        # Phase 4 (section 6 *Phase 4 controls*, oaf-kernel#32).
        self._thresholds: dict[str, int] = {}  # tenant -> item_reference_threshold_mb
        self._step_queue: dict[str, list[StepAssignment]] = {}
        self._assigned: dict[str, _Assigned] = {}
        # (run, node) -> the node's own tool-use settings, which the gate reads for a workflow
        # call instead of the tool's (M09 amendment item 1, 2026-11-29): two nodes may use one
        # tool with different settings.
        self._node_use: dict[tuple[str, str], ToolUseSetting] = {}
        # OpenAgenticFramework#671: (run, node) -> the node's ``connection_id``, a run's bound
        # connections (its frozen version's), and M05 for ``route_specs`` at a run's start.
        self._node_connection: dict[tuple[str, str], str] = {}
        self._bound_connections: dict[str, frozenset[str]] = {}
        self.tools: RouteSource | None = None
        # OpenAgenticFramework#55: M06 for **Always for this agent**; without it that answer is
        # refused (``auth.forbidden``) and the card stays open. Tenant -> web access mode.
        self.host_grants: HostGrants | None = None
        self._web_access: dict[str, WebAccessMode] = {}
        self._assigned_by_key: dict[tuple[str, int, str], StepAssignment] = {}
        self._advanced: dict[str, set[str]] = {}  # run -> step ids already reported
        self._step_results: dict[str, list[StepResult]] = {}
        self._pinned_items: dict[tuple[str, str], tuple[list[Item], bool]] = {}
        self._event_waits: dict[str, str] = {}  # run -> the event key it waits on
        # Step rows (section 6 *Step rows*, glue#356; oaf-kernel#223): run -> rows in seq order.
        self._steps: dict[str, list[Step]] = {}

    def __repr__(self) -> str:
        return f"FakeOrchestrator(runs={len(self._rows)}, epoch={self._epoch})"

    # --- controls (section 6) -------------------------------------------------------------------

    def fail_next(self, operation: str, code: str) -> None:
        """The next call of ``operation`` raises ``code`` (a section 5 code, or
        ``auth.forbidden``) at the table's status."""
        if code not in ERROR_CODES and code != "auth.forbidden":
            raise ValueError(f"{code!r} is not an M09 section 5 code")
        if operation not in OPERATIONS:
            raise ValueError(f"{operation!r} is not an operation fail_next can fail")
        self._fail[operation] = code

    def advance(
        self,
        run_id: str,
        *,
        to: RunStatus,
        reason: str | None = None,
        limit: str | None = None,
        output: dict[str, Any] | None = None,
        wait_kind: str = "pending_action",
    ) -> Run:
        """Move a run to ``to``, writing the transition's event. No clock and no box."""
        row = self._own_row(run_id)
        if to in TERMINAL:
            self._end(row, to, reason=reason, limit=limit, output=output)
            return self._view(row)
        if to == "waiting":
            self._wait(row, wait_kind)
        elif to == "running":
            row.status = "running"
            row.box_id = row.box_id or new_id("box")
            self._emit(row, "run.run.started", {"box_id": row.box_id})
        elif to == "starting":
            self._claim_row(row)
        else:  # queued: back in the queue for a fresh claim
            row.status = "queued"
            row.status_reason = reason
        return self._view(row)

    def bump_epoch(self) -> int:
        """The failover epoch moves (ADR 0015 rule 8): a later read with an older cursor resets."""
        self._epoch += 1
        return self._epoch

    def claim(self, run_id: str) -> TenantContext:
        """``oaf.claim_run()`` for one queued run: lease, fencing, a fresh run credential."""
        row = self._own_row(run_id)
        if row.status != "queued":
            raise ValueError(f"{run_id!r} is not claimable (status {row.status!r})")
        if row.tenant in self._resume_blocked:
            raise ValueError(f"{row.tenant!r} cannot resume: its tenant is suspended")
        return self._claim_row(row)

    def claim_all(self) -> list[str]:
        """One round-robin pass of ``oaf.claim_run()`` across tenants, each within its own cap."""
        queued: dict[str, list[_Row]] = {}
        for row in self._rows.values():
            if row.status == "queued" and row.tenant not in self._resume_blocked:
                queued.setdefault(row.tenant, []).append(row)
        going = {tenant: self._going(tenant) for tenant in queued}
        claimed: list[str] = []
        moved = True
        while moved:
            moved = False
            for tenant in sorted(queued):
                if not queued[tenant] or going[tenant] >= self._cap(tenant):
                    continue
                row = queued[tenant].pop(0)
                self._claim_row(row)
                going[tenant] += 1
                claimed.append(row.id)
                moved = True
        return claimed

    def reclaim(self, run_id: str) -> TenantContext:
        """Another worker takes the run over: the generation moves and the previous claim's
        credential is revoked, whatever the run's status."""
        return self._claim_row(self._own_row(run_id))

    def current_fencing(self, run_id: str) -> int:
        """The current claim's generation; 0 before the first claim."""
        return self._own_row(run_id).fencing

    def credential_of(self, run_id: str) -> TenantContext | None:
        """The current claim's run credential, or None when the run holds no claim."""
        return self._own_row(run_id).claim_ctx

    def renew_lease(self, run_id: str, fencing: int) -> datetime:
        """``oaf.renew_run_lease``: extends the lease **and**, in the same step, the expiry of that
        claim's run credential. A stale generation renews nothing."""
        row = self._own_row(run_id)
        self._check_fencing(row, fencing)
        row.lease_expires_at = self.clock.now() + timedelta(seconds=LEASE_SECONDS)
        if row.claim_ctx is not None:
            self.identity.set_credential_expiry(row.claim_ctx, row.lease_expires_at)
        return row.lease_expires_at

    def lose_box(self, run_id: str, reason: str = "box_lost") -> Run:
        """The box died with no report (crash, runner offline): the box-lost path."""
        row = self._own_row(run_id)
        self._box_lost(row, reason)
        return self._view(row)

    def resume(self, run_id: str) -> bool:
        """End a wait and put the run back in the queue. False when its tenant is suspended: a
        waiting run of a suspended tenant stays waiting and cannot resume (section 4)."""
        row = self._own_row(run_id)
        if row.status != "waiting":
            raise ValueError(f"{run_id!r} is not waiting (status {row.status!r})")
        if row.tenant in self._resume_blocked:
            return False
        row.status, row.wait_kind, row.waiting_for_child = "queued", None, None
        return True

    def assign_step(self, run_id: str, assignment: StepAssignment) -> None:
        """Queue a box step for ``get_step_work``: what the interpreter decided for this run.

        The assignment is kept whole, ``routes`` and ``tool`` included: ``get_step_work`` hands
        back what was assigned, and the gate reads the live one to decide a call by its node.
        """
        row = self._own_row(run_id)
        if row.kind != "workflow":
            raise ValueError(f"{run_id!r} is not a workflow run")
        self._step_queue.setdefault(run_id, []).append(assignment)

    def plant_node_use(self, run_id: str, node_id: str, use: ToolUseSetting) -> None:
        """The tool-use settings of one node of one run, which the gate reads for a workflow call
        instead of the tool's own (M09 *Amendments (2026-11-29, OpenAgenticFramework#671)* item 1).

        A seam, not state M9 keeps: in the real module these come from the frozen graph's node, and
        two nodes using one tool may differ on ``approval_off`` and ``safe_after_untrusted``.
        ``effect`` and ``has_reconcile`` stay the tool's -- they are the descriptor's, not a
        node's -- so a node's planted setting is read for the two it owns only.
        """
        self._own_row(run_id)
        self._node_use[(run_id, node_id)] = use

    def plant_node_connection(self, run_id: str, node_id: str, connection_id: str) -> None:
        """The ``connection_id`` the run's frozen graph names on that node (a seam, as
        ``plant_node_use``)."""
        self._own_row(run_id)
        self._node_connection[(run_id, node_id)] = connection_id

    def plant_bound_connections(self, run_id: str, connection_ids: Iterable[str]) -> None:
        """The connections the run's frozen version binds."""
        self._own_row(run_id)
        self._bound_connections[run_id] = frozenset(connection_ids)

    async def launch(self, run_id: str) -> TenantContext | None:
        """A worker's start of one queued run (OpenAgenticFramework#671, M09 amendment item 2):
        claim, record the run's scope, ask M05 for the routes of its bound connections, and only
        then a box. A refusal fails the run with M05's code and its ``details`` before a box
        exists, as one for a deleted connection does; the answer is then ``None``."""
        ctx = self.claim(run_id)
        row = self._own_row(run_id)
        definition = row.definition
        bound = self._bound_connections.get(run_id, frozenset())
        await self.identity.record_run_scope(
            ctx,
            run_id,
            RunScope(
                version_ref=(
                    f"{definition.kind}:{definition.id}:"
                    f"{definition.test_snapshot_id or definition.version}"
                ),
                started_by=row.started_by.id,
                bound_connection_ids=bound,
                providers=frozenset(),
                child_refs=frozenset(),
            ),
        )
        if bound:
            if self.tools is None:
                raise ValueError("a run with bound connections needs M05 (FakeOrchestrator.tools)")
            try:
                await self.tools.route_specs(ctx, sorted(bound))
            except ApiError as refused:
                self._end(row, "failed", reason=refused.code, details=refused.details)
                return None
        self._record("m10", "start_box", run_id)
        await self.report_box_state(ctx, run_id, row.fencing, "started", None)
        return ctx

    def step_results(self, run_id: str) -> list[StepResult]:
        """The ``StepResult``s reported for this run, in the order they were accepted."""
        self._own_row(run_id)
        return list(self._step_results.get(run_id, []))

    def pin_step_items(
        self, run_id: str, node_id: str, items: list[Item], summary_only: bool = False
    ) -> None:
        """What ``get_step_items`` returns for that node of that run; refused with
        ``run.data_not_kept`` when ``summary_only`` (or the run itself kept only its summary)."""
        self._own_row(run_id)
        self._pinned_items[(run_id, node_id)] = (copy.deepcopy(items), summary_only)

    def add_step(self, run_id: str, step: Step) -> Step:
        """Insert a ``Step`` row and assign its ``seq``, one more than the run's highest so far; the
        ``seq`` passed in is ignored. An item row's ``parent_step_id`` must name a node row of the
        same run, else ``ValueError``. Returns the row as stored."""
        self._own_row(run_id)
        if step.run_id != run_id:
            raise ValueError(f"step {step.id!r} names run {step.run_id!r}, not {run_id!r}")
        rows = self._steps.setdefault(run_id, [])
        if any(r.id == step.id for r in rows):
            raise ValueError(f"step {step.id!r} is already a row of {run_id!r}")
        if step.parent_step_id is not None:
            parent = next((r for r in rows if r.id == step.parent_step_id), None)
            if parent is None or parent.item_index is not None:
                raise ValueError(f"parent {step.parent_step_id!r} is not a node row of {run_id!r}")
        stored = Step.model_validate({**step.model_dump(), "seq": len(rows) + 1})
        rows.append(stored)
        return stored

    def update_step(self, run_id: str, step_id: str, **fields: Any) -> Step:
        """Change a row's status, outputs, times or ``node_finished``; never its ``seq``, its id,
        its run or where it sits (``parent_step_id``, ``item_index``, ``node_id``, ``attempt``)."""
        self._own_row(run_id)
        fixed = {"id", "run_id", "seq", "parent_step_id", "item_index", "node_id", "attempt"}
        if fixed & fields.keys():
            raise ValueError(f"a row never changes {sorted(fixed & fields.keys())}")
        rows = self._steps.get(run_id, [])
        for i, row in enumerate(rows):
            if row.id == step_id:
                rows[i] = Step.model_validate({**row.model_dump(), **fields})
                return rows[i]
        raise ValueError(f"{step_id!r} is not a step row of {run_id!r}")

    def wait_event(self, run_id: str, key: str) -> None:
        """Put a workflow run in ``waiting`` on that event key, as a ``logic.wait`` node with
        ``event_key`` does; ``send_input(..., event_key=key)`` resumes it (P4S-19)."""
        row = self._own_row(run_id)
        if row.kind != "workflow":
            raise ValueError(f"{run_id!r} is not a workflow run")
        if row.status in TERMINAL:
            raise ValueError(f"{run_id!r} has ended")
        self._event_waits[run_id] = key
        self._wait(row, "event")

    def tick(self) -> list[str]:
        """Run-time limits at the clock's current time; the runs that ended."""
        ended: list[str] = []
        for row in list(self._rows.values()):
            if row.status in TERMINAL or row.started_at is None:
                continue
            if self.clock.now() - row.started_at >= timedelta(seconds=row.run_time_s):
                self._end(row, "timed_out", limit="max_run_time")
                ended.append(row.id)
        return ended

    def respond(
        self,
        run_id: str,
        body: Any,
        status: int = 200,
        headers: Mapping[str, str] | None = None,
    ) -> None:
        """What ``await_trigger_response`` hands back for this run. ``headers`` is the respond
        node's mapping as written: ``TriggerResponse`` itself keeps the allow-listed names and
        drops the rest, so the fake filters nothing of its own (oaf-kernel#229)."""
        self._responses[run_id] = TriggerResponse(
            status=status, headers=dict(headers or {}), body=body
        )
        self._time_out_responses = False

    def time_out_responses(self) -> None:
        """Every later ``await_trigger_response`` returns None at once."""
        self._time_out_responses = True

    def set_agents(self, agents: Any) -> None:
        """M06 wired after construction (``FakeAgents`` needs this fake first): the published
        version checks read its ``current_published``, and ``definition_for`` its frozen reads."""
        self.agents = agents

    async def definition_for(self, run_id: str) -> Any:
        """What the claimed run executes, read the way M9 reads it at every claim (M06 section 2):
        a test run's frozen **test snapshot** through ``get_test_snapshot``, a published run's
        version through ``get_frozen``, both with the current claim's own run credential. A
        durable resume therefore never sees a later draft. The run's scope is recorded on first
        use (``version_ref`` names the snapshot or the version), as M9 records it at start."""
        from oaf_kernel.contracts.m01_identity import RunScope
        from oaf_kernel.contracts.m06_agents import AgentVersionRef

        row = self._own_row(run_id)
        if self.agents is None:
            raise ValueError("no M06 fake was supplied (set_agents)")
        ctx = row.claim_ctx
        if ctx is None:
            raise ValueError(f"{run_id!r} holds no claim")
        definition = row.definition
        pinned = definition.test_snapshot_id or definition.version
        scope = RunScope(
            version_ref=f"{definition.kind}:{definition.id}:{pinned}",
            started_by=row.started_by.id,
            bound_connection_ids=frozenset(),
            providers=frozenset(),
            child_refs=frozenset(),
            agent_id=definition.id,
        )
        try:
            await self.identity.record_run_scope(ctx, run_id, scope)
        except ApiError as exc:
            if exc.code != "auth.run_scope_exists":
                raise
        reader: Any = self.agents  # the frozen reads are beyond ``PublishedAgents``
        if definition.test_snapshot_id is not None:
            return await reader.get_test_snapshot(ctx, definition.test_snapshot_id)
        assert definition.version is not None
        return await reader.get_frozen(
            ctx, AgentVersionRef(id=definition.id, version=definition.version)
        )

    def pin_models(self, run_id: str, models: Iterable[tuple[str, str]]) -> None:
        """The ``(provider_id, model_name)`` pairs the run's frozen definition pins, as M9 reads
        them at claim (M06 ``pinned_models``). An agent run with an M06 fake wired reads them
        through ``definition_for`` instead; a run with neither pins none."""
        self._own_row(run_id).pinned_models = frozenset(models)

    async def _pinned_models(self, row: _Row) -> frozenset[tuple[str, str]]:
        """Review round 2 of oaf-kernel#178: what ``run.llm_call.started`` may name."""
        if row.pinned_models is None and row.kind == "agent" and self.agents is not None:
            from oaf_kernel.contracts.m06_agents import pinned_models

            row.pinned_models = pinned_models(await self.definition_for(row.id))
        return row.pinned_models or frozenset()

    def set_engine_can_resume(self, can_resume: bool) -> None:
        """``M07.get_engine(...).can_resume``: a run whose engine cannot resume keeps its box and
        its claim while it waits (section 2 *Run credentials*)."""
        self._engine_can_resume = can_resume

    def add_tool(self, descriptor: ToolPin, use: ToolUseSetting) -> None:
        """Plant a pinned tool, its approval inputs for the one gate and whether it has a
        reconcile operation (oaf-kernel#80)."""
        self._tools[descriptor.tool_id] = (descriptor, use)

    def add_approval_view(
        self, target_kind: str, target_id: str, revision: int, content_hash: str, change_diff: str
    ) -> None:
        """Plant what the target module's ``approval_view(ctx, target_id, revision)`` returns
        (ruling R26): the draft's content hash and the platform-rendered diff. M06 and M08 arrive
        in phase 3; ``create_pending_action`` reads this for an ``assistant_change``, and refuses
        the revision it has no view for with ``pending_action.changed_since_approval``."""
        self._views[(target_kind, target_id, revision)] = _ApprovalView(content_hash, change_diff)

    def expire(self, action_id: str) -> PendingAction:
        """``oaf.enqueue_due_waits()``'s deadline job: apply the action's deadline outcome.

        The status becomes the outcome — ``reject`` leaves ``rejected``, ``approve`` ``approved``
        (never reachable for a run-created action, refused at creation, R25), ``fail_run``
        ``expired`` and the run ends ``failed``. No outcome leaves ``expired`` and resumes the run.
        ``answered_by_kind`` is ``deadline`` in every case, so no deadline can feed
        ``consume_approved_action``.
        """
        action = self._actions.get(action_id)
        if action is None:
            raise ValueError(f"{action_id!r} is not a pending action of this fake")
        if action.status != "open":
            raise ValueError(f"{action_id!r} was already answered ({action.status!r})")
        outcome = action.deadline_outcome
        applied: dict[DeadlineOutcome | None, PendingActionStatus] = {
            "reject": "rejected",
            "approve": "approved",
            "fail_run": "expired",
            None: "expired",
        }
        action.status = applied[outcome]
        action.answered_by_kind = "deadline"
        action.answered_by = Actor(kind="system", id="m09")
        action.answered_at = self.clock.now()
        self._settle_action(action, failed=outcome == "fail_run")
        return self._action_view(action)

    def tool_use(self, tool_id: str) -> ToolUseSetting | None:
        """The planted settings of a tool, or None when it was never added."""
        planted = self._tools.get(tool_id)
        return None if planted is None else planted[1]

    def apply_tenant_event(self, event_type: str, tenant_id: str) -> list[str]:
        """``m09_orchestrator.on_tenant_lifecycle``: section 4 *Consumed*, applied as installation
        maintenance with no credential, the tenant taken from the event row. Returns the runs it
        marked.

        The real definer only **marks** runs and the lease-holding workers end them at their next
        heartbeat; the fake has no worker loop, so it marks and ends in one step. What it keeps is
        the order inside run end, and that the mark resolves no parent's wait: a wait is the
        parent's, and this definer never touches another run's.
        """
        marked: list[str] = []
        rows = [r for r in self._rows.values() if r.tenant == tenant_id]
        if event_type == "tenancy.tenant.suspended":
            self._resume_blocked.add(tenant_id)
            for row in rows:
                if row.status in {"queued", "starting", "running"}:
                    self._end(row, "cancelled", reason="tenant_suspended", notify_parent=False)
                    marked.append(row.id)
        elif event_type == "tenancy.tenant.reactivated":
            self._resume_blocked.discard(tenant_id)
        elif event_type == "tenancy.tenant.deleted":
            self._resume_blocked.add(tenant_id)
            for row in rows:
                if row.status not in TERMINAL:
                    self._end(row, "cancelled", reason="tenant_deleted", notify_parent=False)
                    marked.append(row.id)
        elif event_type != "tenancy.tenant.restored":  # restore changes nothing in M9
            raise ValueError(f"{event_type!r} is not a tenancy lifecycle event M9 consumes")
        return marked

    def events(self, run_id: str) -> list[RunEvent]:
        """The run's stored events, in commit order, with no credential."""
        return list(self._events.get(run_id, []))

    def box_of(self, run_id: str) -> str | None:
        """The box the run holds now, or None. ``Run`` carries no box id; the events do."""
        return self._own_row(run_id).box_id

    # --- internals -----------------------------------------------------------------------------

    def _raise_if_told(self, operation: str) -> None:
        code = self._fail.pop(operation, None)
        if code is not None:
            raise _error(code)

    def _require(self, ctx: TenantContext, kinds: frozenset[CredentialKind]) -> None:
        """Authenticate, then authorise: a dead credential is 401 before any other check."""
        if not self.identity.credential_is_live(ctx):
            raise _error("auth.unauthenticated")
        if ctx.credential not in kinds:
            raise _error("auth.forbidden")

    def _own_row(self, run_id: str) -> _Row:
        row = self._rows.get(run_id)
        if row is None:
            raise ValueError(f"{run_id!r} is not a run of this fake")
        return row

    def _visible(self, ctx: TenantContext, run_id: str) -> _Row:
        row = self._rows.get(run_id)
        if row is None or row.tenant != ctx.tenant_id:
            raise _error("run.not_found")
        if not self._may_see(ctx, row):
            raise _error("auth.forbidden")
        return row

    def _calling_run(self, ctx: TenantContext) -> str | None:
        """The run a run credential belongs to. A plain run's actor is the run itself; the
        assistant's run, once M1 holds its on-behalf-of scope, acts as its user (source
        ``assistant``), so the run is the one whose current claim holds that credential."""
        if ctx.credential != "run":
            return None
        if ctx.actor.kind == "run":
            return ctx.actor.id
        held = ctx.credential_hash.get_secret_value()
        return next(
            (
                r.id
                for r in self._rows.values()
                if r.claim_ctx is not None
                and r.claim_ctx.credential_hash.get_secret_value() == held
            ),
            None,
        )

    def _may_see(self, ctx: TenantContext, row: _Row) -> bool:
        """A run credential sees its own run; the assistant's run also every run its user may see
        (R20): one that user started, or any run of the tenant for an admin or owner."""
        if ctx.credential != "run":
            return True
        calling = self._calling_run(ctx)
        if calling == row.id:
            return True
        user = None if calling is None else self._on_behalf_of.get(calling)
        if user is None:
            return False
        if row.started_by.id == user:
            return True
        return any(
            m.user_id == user and m.tenant_id == row.tenant and not m.removed and m.role in _ADMINS
            for m in self.identity.memberships.values()
        )

    @staticmethod
    def _check_fencing(row: _Row, fencing: int) -> None:
        if fencing != row.fencing:
            raise _error("run_operation.stale_fencing", run_id=row.id)

    def _cap(self, tenant: str) -> int:
        return self._cap_overrides.get(tenant, self._cap_default)

    def _going(self, tenant: str) -> int:
        return sum(1 for r in self._rows.values() if r.tenant == tenant and r.status in GOING)

    def _retention(self, tenant: str) -> int:
        return self._settings.get(tenant, self._default_retention)

    def _threshold_mb(self, tenant: str) -> int:
        return self._thresholds.get(tenant, DEFAULT_ITEM_REFERENCE_THRESHOLD_MB)

    def item_reference_threshold_bytes(self, run_id: str) -> int:
        """The run's tenant setting in bytes, the value an assignment carries (section 2)."""
        return self._threshold_mb(self._own_row(run_id).tenant) * BYTES_PER_MB

    def _view(self, row: _Row) -> Run:
        kept = not row.summary_only
        return Run(
            id=row.id,
            kind=row.kind,
            definition=row.definition,
            status=row.status,
            status_reason=row.status_reason,
            failed_step=row.failed_step,
            limit_hit=row.limit_hit,
            parent_run_id=row.parent_run_id,
            root_run_id=row.root_run_id,
            awaited=row.awaited,
            trigger=row.trigger,
            started_by=row.started_by,
            test=row.test,
            summary_only=row.summary_only,
            long_lived=row.long_lived,
            untrusted_input_seen=row.untrusted_input_seen,
            input=row.input if kept else None,
            output=row.output if kept else None,
            data_kept=kept,
            started_at=row.started_at,
            ended_at=row.ended_at,
            refused_hosts=tuple(row.refused_hosts),
            denied_hosts=tuple(row.denied_hosts),
        )

    def _emit(
        self,
        row: _Row,
        type_: str,
        payload: Mapping[str, Any],
        actor: Actor | None = None,
    ) -> RunEvent:
        body = {k: v for k, v in payload.items() if not (row.summary_only and k in DATA_FIELDS)}
        stream = self._events.setdefault(row.id, [])
        event = RunEvent(
            id=new_id("evt"),
            scope="tenant",
            tenant_id=row.tenant,
            type=type_,
            time=self.clock.now(),
            actor=actor or row.started_by,
            payload={"run_id": row.id, **body},
            schema_version=1,
            run_id=row.id,
            seq=len(stream) + 1,
            epoch=self._epoch,
        )
        stream.append(event)
        return event

    def _drop_claim(self, row: _Row) -> None:
        """The run stops holding its claim: that claim's run credential and broker tokens go."""
        if row.claim_ctx is None:
            return
        self.identity.revoke_credential(row.claim_ctx)
        row.claim_ctx = None
        self._record("m01", "revoke_run_credential", row.id, fencing=row.fencing)
        self._record("m01", "revoke_broker_tokens", row.id, fencing=row.fencing)

    def _claim_row(self, row: _Row) -> TenantContext:
        """``oaf.claim_run()``: the previous claim's credentials go in the same step as the mint."""
        self._drop_claim(row)
        # A takeover: the previous holder may have made any call it recorded intent for.
        self._mark_unknown_outcomes(row)
        row.fencing += 1
        row.attempt += 1
        row.lease_expires_at = self.clock.now() + timedelta(seconds=LEASE_SECONDS)
        _, ctx = self.identity.issue("run", row.tenant, row.id, timedelta(seconds=LEASE_SECONDS))
        assert ctx is not None  # only a broker token has no context
        row.claim_ctx = ctx
        if row.started_at is None:
            row.started_at = self.clock.now()
        row.status = "starting"
        self._emit(row, "run.run.starting", {"attempt": row.attempt, "fencing": row.fencing})
        return ctx

    def _wait(self, row: _Row, wait_kind: str, pending_action_id: str | None = None) -> None:
        row.status, row.wait_kind = "waiting", wait_kind
        payload: dict[str, Any] = {"wait_kind": wait_kind}
        if pending_action_id is not None:
            payload["pending_action_id"] = pending_action_id
        self._emit(row, "run.run.waiting", payload)
        # A wait holds no box, no claim and no credential when the engine can resume; otherwise
        # the box and the claim stay. The box is stopped before the credential is revoked.
        if self._engine_can_resume:
            if row.box_id is not None:
                self._record("m10", "stop_box", row.id, box_id=row.box_id)
                row.box_id = None
            self._drop_claim(row)

    def _end(
        self,
        row: _Row,
        status: RunStatus,
        *,
        reason: str | None = None,
        limit: str | None = None,
        output: dict[str, Any] | None = None,
        by: Actor | None = None,
        notify_parent: bool = True,
        details: Mapping[str, Any] | None = None,
    ) -> None:
        row.status = status
        row.status_reason = reason
        row.limit_hit = limit
        row.output = output
        row.ended_at = self.clock.now()
        row.wait_kind = row.waiting_for_child = None
        if status == "succeeded":
            self._emit(row, "run.run.succeeded", {"output": output})
        elif status == "failed":
            self._emit(
                row,
                "run.run.failed",
                {
                    "definition": row.definition.model_dump(mode="json"),
                    "step_id": row.failed_step,
                    "reason": reason,
                    # Only for a refusal that has any (OpenAgenticFramework#671).
                    **({"details": dict(details)} if details else {}),
                },
            )
        elif status == "cancelled":
            actor = by or Actor(kind="system", id="m09")
            self._emit(row, "run.run.cancelled", {"by": actor.model_dump(), "reason": reason})
        else:
            self._emit(row, "run.run.timed_out", {"limit": limit or "max_run_time"})
        self._run_end(row)
        if notify_parent:
            self._resolve_parent(row)

    def _run_end(self, row: _Row) -> None:
        """Section 2 *Run end order*: the box is stopped **before** any credential is revoked."""
        if row.box_id is not None:
            self._record("m10", "stop_box", row.id, box_id=row.box_id)
            row.box_id = None
        self._record("m01", "revoke_broker_tokens", row.id)
        self._record("m03", "revoke_minted_for_run", row.id)
        self._record("m01", "revoke_run_credential", row.id)
        if row.claim_ctx is not None:
            self.identity.revoke_credential(row.claim_ctx)
            row.claim_ctx = None
        row.retain_until = self.clock.now() + timedelta(days=self._retention(row.tenant))

    def _resolve_parent(self, child: _Row) -> None:
        parent = self._rows.get(child.parent_run_id or "")
        if parent is None:
            return
        if parent.status == "waiting" and parent.waiting_for_child == child.id:
            self._emit(
                parent,
                "run.child.resolved",
                {"child_run_id": child.id, "outcome": child.status},
            )
            parent.waiting_for_child = parent.wait_kind = None
            parent.status = "queued"  # the resume is a new claim with a new credential
        elif child.awaited:
            # Design 6.6: it arrived after the parent moved on.
            self._emit(parent, "run.child_result.ignored", {"child_run_id": child.id})

    def _box_lost(self, row: _Row, reason: str) -> None:
        self._emit(row, "run.box.lost", {"box_id": row.box_id, "reason": reason})
        row.box_id = None
        self._mark_unknown_outcomes(row)
        if row.attempt < row.max_attempts:
            row.status, row.status_reason = "queued", reason
            self._drop_claim(row)  # the old box is refused from here on; the next claim re-fences
        else:
            self._end(row, "failed", reason="box_lost")

    def _cancel(self, row: _Row, reason: str | None, by: Actor, *, cascaded: bool = False) -> None:
        self._end(row, "cancelled", reason=reason, by=by, notify_parent=not cascaded)
        for child in [
            r
            for r in self._rows.values()
            if r.parent_run_id == row.id and r.awaited and r.status not in TERMINAL
        ]:
            self._cancel(child, reason, by, cascaded=True)

    def _record(self, module: str, operation: str, run_id: str | None, **details: Any) -> None:
        self.calls.append(RecordedCall(module, operation, run_id, dict(details)))

    def _apply_box_event(self, row: _Row, event: RunEvent) -> None:
        """M9 decides every transition itself; the box only reports (section 4)."""
        if event.type == "run.input.marked_untrusted":
            row.untrusted_input_seen = True
        elif event.type == "run.tool_call.completed":
            # (c): judged from the platform's own record, never from what the box reports.
            if self._completion_from_outside(row, event.payload):
                self._mark_untrusted(row, "tool_result")
        elif event.type == "run.output.produced":
            row.produced = {k: v for k, v in event.payload.items() if k != "run_id"} or None
        elif event.type == "run.engine.finished":
            self._end(row, "succeeded", output=row.produced)
        elif event.type == "run.engine.failed":
            self._end(row, "failed", reason=str(event.payload.get("code", "engine_failed")))
        elif event.type == "run.limit.reached":
            self._end(row, "timed_out", limit=str(event.payload.get("limit", "max_run_time")))

    def _new_row(
        self,
        ctx: TenantContext,
        definition: DefinitionRef,
        payload: dict[str, Any],
        *,
        run_id: str | None = None,
        test: bool = False,
        trigger: dict[str, str] | None = None,
        untrusted: bool = False,
        parent: _Row | None = None,
        awaited: bool = False,
    ) -> _Row:
        limits = payload.get("limits") or {}
        summary_only = payload.get("summary_only") is True
        row = _Row(
            id=run_id or new_id("run"),
            tenant=ctx.tenant_id,
            kind=_KIND_OF[definition.kind],
            definition=definition,
            started_by=ctx.actor,
            parent_run_id=None if parent is None else parent.id,
            awaited=awaited,
            trigger=trigger,
            test=test,
            summary_only=summary_only,
            long_lived=payload.get("long_lived") is True,
            untrusted_input_seen=untrusted,
            input={} if summary_only else dict(payload),
            run_time_s=int(limits.get("run_time_s") or DEFAULT_RUN_TIME_S),
            max_attempts=int(payload.get("max_attempts") or DEFAULT_MAX_ATTEMPTS),
            # Only agent and workflow runs browse (M10: agent, engine_a and workflow boxes).
            web_access=(
                self._web_access.get(ctx.tenant_id, "ask")
                if _KIND_OF[definition.kind] in ("agent", "workflow")
                else "listed_only"
            ),
        )
        row.root_run_id = row.id if parent is None else parent.root_run_id
        self._rows[row.id] = row
        self._emit(
            row,
            "run.run.queued",
            {
                "definition": definition.model_dump(mode="json"),
                "trigger": trigger,
                "parent_run_id": row.parent_run_id,
                "test": test,
            },
        )
        return row

    # --- ledger and pending-action internals ---------------------------------------------------

    def _use_of(self, tool: ToolPin) -> ToolUseSetting:
        """The planted settings of a pinned tool. A tool no test added is a test bug, but for the
        two file-output pins, which M9 declares itself (contract section 9)."""
        planted = self._tools.get(tool.tool_id)
        if planted is None and _is_file_output(tool):
            return _FILE_OUTPUT_USE
        if planted is None:
            raise ValueError(f"{tool.tool_id!r} was never added with add_tool")
        return planted[1]

    def _gate_node(self, row: _Row, intent: OperationIntent) -> str | None:
        """Which node of a workflow run this call belongs to, refusing it when it belongs to none
        (M09 *Amendments (2026-11-29, OpenAgenticFramework#671)* item 1).

        **The gate decides a workflow's call by its node.** The step of the request names the node,
        so the request must name this run's live activation and carry *that node's* pin: a step
        that is not the live activation, a pin that is another node's, and a node with no pin at
        all are each refused, as an unpinned call is refused now (``request.validation`` on
        ``tool``). The two file outputs are decided as today, so they are not looked up.

        **Called only where a ledger entry is created**, never on the replay of one: an entry was
        gated when it was recorded, and a retry after a lost response arrives once the assignment
        has moved on.

        Returns the node id for a workflow call, ``None`` when the node settings do not apply
        (another run kind, or a file output).
        """
        if row.kind != "workflow" or _is_file_output(intent.tool):
            return None
        held = self._assigned.get(row.id)
        if held is None or held.assignment.step_id != intent.step_id:
            raise _error("request.validation", field="tool", reason="step_not_live")
        pinned = held.assignment.tool
        if pinned is None:
            raise _error("request.validation", field="tool", reason="no_tool_pinned")
        if pinned != intent.tool:
            raise _error("request.validation", field="tool", reason="not_this_nodes_pin")
        return held.assignment.node_id

    def _approval_required(self, row: _Row, tool: ToolPin, *, node_id: str | None = None) -> bool:
        """The fake's one approval gate, until M05's ``approval_required`` exists (section 6).

        ``node_id``: a workflow call's node, whose own ``approval_off`` and
        ``safe_after_untrusted`` are read in place of the tool's when one was planted for it, so
        two nodes using one tool can be gated differently.
        """
        use = self._use_of(tool)
        planted = self._node_use.get((row.id, node_id or ""))
        if planted is not None:
            use = replace(
                use,
                approval_off=planted.approval_off,
                safe_after_untrusted=planted.safe_after_untrusted,
            )
        if use.effect != "write_act":
            return False
        return (not use.approval_off) or (row.untrusted_input_seen and not use.safe_after_untrusted)

    def _entries_of(self, row: _Row) -> list[_Entry]:
        return [e for e in self._ledger.values() if e.run_id == row.id]

    def _emit_operation(self, row: _Row, entry: _Entry) -> None:
        """Section 4 ``run.operation.<state>``: ``run_id``, ``step_id``, ``key``, ``tool``."""
        self._emit(
            row,
            f"run.operation.{entry.state}",
            {
                "step_id": entry.step_id,
                "key": entry.key,
                "tool": entry.tool.model_dump(mode="json"),
            },
        )

    def _entry_view(self, entry: _Entry) -> LedgerEntry:
        return LedgerEntry(
            key=entry.key,
            run_id=entry.run_id,
            step_id=entry.step_id,
            item_index=entry.item_index,
            tool=entry.tool,
            state=entry.state,
            fencing=entry.fencing,
            result=entry.result,
            error=entry.error,
            created_at=entry.created_at,
            updated_at=entry.updated_at,
            args_digest=entry.args_digest,
        )

    def _record_intent(self, row: _Row, intent: OperationIntent, key: str) -> _Entry:
        """Record intent before the write/act call (section 2, persist before notify)."""
        now = self.clock.now()
        entry = _Entry(
            key=key,
            tenant=row.tenant,
            run_id=row.id,
            step_id=intent.step_id,
            item_index=intent.item_index,
            tool=intent.tool,
            args_digest=intent.args_digest,
            state="intended",
            fencing=intent.fencing,
            created_at=now,
            updated_at=now,
        )
        self._ledger[(row.tenant, key)] = entry
        self._emit_operation(row, entry)
        return entry

    def _back_to_intended(self, row: _Row, entry: _Entry, fencing: int) -> None:
        """The entry is live again under ``fencing``: nothing is known to have happened."""
        entry.state, entry.fencing = "intended", fencing
        entry.result, entry.error, entry.reconcile_fencing = None, None, None
        entry.updated_at = self.clock.now()
        self._emit_operation(row, entry)

    def _mark_unknown_outcomes(self, row: _Row) -> None:
        """Section 2: an ``intended`` entry left by a lost box or a superseded claim becomes
        ``outcome_unknown``."""
        for entry in self._entries_of(row):
            if entry.state == "intended":
                entry.state = "outcome_unknown"
                entry.updated_at = self.clock.now()
                self._emit_operation(row, entry)

    def _action_for_key(self, tenant: str, key: str, kind: PendingActionKind) -> _Action | None:
        """The ledger-linked action of that key, newest last."""
        found = [
            a
            for a in self._actions.values()
            if a.tenant == tenant and a.ledger_key == key and a.kind == kind
        ]
        return found[-1] if found else None

    def _shown_call(self, action: _Action, ctx: TenantContext) -> ApprovalCall | None:
        """The gated call, for a person's credential only, until the approval is used
        (OpenAgenticFramework#27)."""
        if (
            ctx.credential not in _PERSON
            or action.intent_call is None
            or action.intent_tool is None
            or action.intent_args is None
            or (action.tenant, action.ledger_key) in self._ledger
        ):
            return None
        return approval_call(action.intent_tool, action.intent_call, action.intent_args)

    def _action_view(self, action: _Action, ctx: TenantContext | None = None) -> PendingAction:
        # The tool of a ledger kind: the intent a ``tool_approval`` was shown (its entry may not
        # exist yet here), else the entry ``ledger_key`` names (oaf-orchestrator#76).
        tool = action.intent_tool
        if tool is None and action.ledger_key is not None:
            entry = self._ledger.get((action.tenant, action.ledger_key))
            tool = None if entry is None else entry.tool
        return PendingAction(
            id=action.id,
            kind=action.kind,
            run_id=action.run_id,
            step_id=action.step_id,
            created_by_kind=action.created_by_kind,
            created_by_subject=action.created_by_subject,
            created_by_run=action.created_by_run,
            ledger_key=action.ledger_key,
            confirms=action.confirms,
            content_hash=action.content_hash,
            used_at=action.used_at,
            change_diff=action.change_diff,
            subject=action.subject,
            description=action.description,
            form_schema=action.form_schema,
            deadline=action.deadline,
            deadline_outcome=action.deadline_outcome,
            status=action.status,
            answered_by=action.answered_by,
            answered_by_kind=action.answered_by_kind,
            comment=action.comment,
            form_values=action.form_values,
            answered_at=action.answered_at,
            tool_id=None if tool is None else tool.tool_id,
            proposed_call=None if ctx is None else self._shown_call(action, ctx),
        )

    def _emit_action_event(self, action: _Action, verb: str, by: Actor | None = None) -> None:
        """Section 4 ``run.pending_action.*``. One with no run goes to the outbox (ruling R10)."""
        payload: dict[str, Any] = {"pending_action_id": action.id, "kind": action.kind}
        if by is not None:
            payload["by"] = by.model_dump()
        row = self._rows.get(action.run_id or "")
        if row is None:
            self.outbox.append(
                {
                    "type": f"run.pending_action.{verb}",
                    "tenant_id": action.tenant,
                    "run_id": action.run_id,
                    **payload,
                }
            )
            return
        self._emit(row, f"run.pending_action.{verb}", payload)

    def _new_action(
        self,
        *,
        tenant: str,
        kind: PendingActionKind,
        row: _Row | None,
        step_id: str | None,
        created_by_kind: CreatedByKind,
        created_by_subject: str | None,
        created_by_run: str | None,
        subject: str,
        description: str,
        ledger_key: str | None = None,
        confirms: ConfirmedCall | None = None,
        content_hash: str | None = None,
        change_diff: str | None = None,
        form_schema: dict[str, Any] | None = None,
        deadline: datetime | None = None,
        deadline_outcome: DeadlineOutcome | None = None,
        intent_tool: ToolPin | None = None,
        intent_args: str | None = None,
        intent_call: ProposedCall | None = None,
        host: str | None = None,
        wait: bool = True,
    ) -> _Action:
        """Create the row, write its ``created`` event and put a bound run in ``waiting``
        (unless ``wait`` is false: a ``host_access`` card's box stays up and keeps asking)."""
        action = _Action(
            id=new_id("pact"),
            tenant=tenant,
            kind=kind,
            run_id=None if row is None else row.id,
            step_id=step_id,
            created_by_kind=created_by_kind,
            created_by_subject=created_by_subject,
            created_by_run=created_by_run,
            ledger_key=ledger_key,
            confirms=confirms,
            content_hash=content_hash,
            change_diff=change_diff,
            subject=subject,
            description=description,
            form_schema=form_schema,
            deadline=deadline,
            deadline_outcome=deadline_outcome,
            intent_tool=intent_tool,
            intent_args=intent_args,
            intent_call=intent_call,
            host=host,
        )
        self._actions[action.id] = action
        self._emit_action_event(action, "created")
        if row is not None and wait:
            self._wait(row, "pending_action", action.id)
        return action

    def _completion_from_outside(self, row: _Row, payload: Mapping[str, Any]) -> bool:
        """Whether a reported tool completion may carry outside text, decided without trusting
        the box's ``tool_id`` or ``untrusted``. A call M9 recorded (the event's ``ledger_key``
        names this run's ledger entry) is judged by the tool that entry pins. Any other call -- a
        read tool, which the ledger never sees -- cannot be tied to a tool by the platform, so it
        is judged by the run's pinned tools: if any of them reaches outside, the result may be
        outside text."""
        key = payload.get("ledger_key")
        if isinstance(key, str):
            entry = self._ledger.get((row.tenant, key))
            if entry is not None and entry.run_id == row.id:
                return self._use_of(entry.tool).from_outside
        return any(use.from_outside for _, use in self._tools.values())

    def _mark_untrusted(self, row: _Row, source: str) -> None:
        """The flag only ever rises; the event is written the first time."""
        if not row.untrusted_input_seen:
            row.untrusted_input_seen = True
            self._emit(row, "run.input.marked_untrusted", {"source": source})

    def _settle_action(self, action: _Action, *, failed: bool = False) -> None:
        """Write the answer's event, then resume the waiting run — or fail it on ``fail_run``."""
        self._emit_action_event(action, action.status, action.answered_by)
        row = self._rows.get(action.run_id or "")
        if row is None or row.status in TERMINAL:
            return
        if action.kind == "host_access" and action.host is not None:
            if action.status != "approved":
                _record_host(row.denied_hosts, action.host)
            return  # the run never waited: its box is still up, asking
        if action.kind == "assistant_change" and action.status == "approved" and not failed:
            # R14: the approval reaches the assistant's run as its next input.
            queue = self._inputs.setdefault(row.id, [])
            queue.append(RunInput(seq=len(queue) + 1, payload={"approved_action_id": action.id}))
            self._emit(
                row, "run.input.received", {"seq": queue[-1].seq, "pending_action_id": action.id}
            )
        if failed:
            self._end(row, "failed", reason="pending_action_timeout")
        elif row.status == "waiting" and row.wait_kind == "pending_action":
            row.status, row.wait_kind, row.waiting_for_child = "queued", None, None

    def _decide(self, row: _Row, entry: _Entry, intent: OperationIntent) -> LedgerDecision:
        """``begin_operation``'s answer for an entry that already exists (section 2)."""
        key = entry.key
        if entry.state in _SETTLED:
            return LedgerDecision(
                key=key,
                action="return_result",
                entry=self._entry_view(entry),
                pending_action_id=None,
            )
        if entry.state == "intended":
            # Intent recorded under this claim: every older one was marked at the claim.
            return LedgerDecision(
                key=key, action="proceed", entry=self._entry_view(entry), pending_action_id=None
            )
        if entry.state == "failed":
            self._back_to_intended(row, entry, intent.fencing)
            return LedgerDecision(
                key=key, action="proceed", entry=self._entry_view(entry), pending_action_id=None
            )
        # ``outcome_unknown``: reconcile if the pinned tool can, else wait for a person.
        action = self._action_for_key(row.tenant, key, "unknown_outcome")
        if action is None or action.spent:
            # A spent approval allowed the one retry it was for; a new unknown outcome is new.
            if _is_file_output(entry.tool):
                # OpenAgenticFramework#655: the write carries the entry's key to M18, which stores
                # one file per key, so it is made again and nobody is asked.
                self._back_to_intended(row, entry, intent.fencing)
                return LedgerDecision(
                    key=key,
                    action="proceed",
                    entry=self._entry_view(entry),
                    pending_action_id=None,
                )
            use = self._use_of(entry.tool)
            # "Not found" cannot be believed while the claim that made the call is the one asking
            # and the tool takes no idempotency key: the call may still be in flight, and a second
            # one would be a second effect, so a person is asked (section 2). An earlier claim's
            # box is gone, and a keyed tool applies a second call once.
            in_flight = entry.fencing >= intent.fencing
            if use.has_reconcile and (use.accepts_idempotency_key or not in_flight):
                entry.reconcile_fencing = intent.fencing
                return LedgerDecision(
                    key=key,
                    action="reconcile",
                    entry=self._entry_view(entry),
                    pending_action_id=None,
                )
            action = self._new_action(
                tenant=row.tenant,
                kind="unknown_outcome",
                row=row,
                step_id=entry.step_id,
                created_by_kind="run",
                created_by_subject=None,
                created_by_run=row.id,
                ledger_key=key,
                subject=f"Unknown outcome of {entry.tool.tool_id}",
                description=(
                    "The outcome of this call is unknown. Approve to send it again; "
                    "reject to not retry it."
                ),
            )
        if action.status == "open":
            return LedgerDecision(
                key=key,
                action="await_approval",
                entry=self._entry_view(entry),
                pending_action_id=action.id,
            )
        if action.status == "approved":  # plan gap G29: approve means "send it again"
            action.spent = True
            self._back_to_intended(row, entry, intent.fencing)
            return LedgerDecision(
                key=key,
                action="proceed",
                entry=self._entry_view(entry),
                pending_action_id=action.id,
            )
        return LedgerDecision(
            key=key, action="rejected", entry=self._entry_view(entry), pending_action_id=action.id
        )

    # --- Runs ----------------------------------------------------------------------------------

    async def start_run(self, ctx: TenantContext, req: StartRunRequest) -> Run:
        self._raise_if_told("start_run")
        self._require(ctx, _STARTER | _JOB)
        if ctx.credential == "job":
            # Before the idempotency key is read, so a replayed key never returns a run the
            # binding does not allow (glue#372, P4S-40).
            await self._alert_job_admits(ctx, req)
        key = (ctx.tenant_id, req.idempotency_key)
        if (seen := self._by_key.get(key)) is not None:
            row = self._rows[seen]
            if ctx.credential == "job" and (
                row.definition.kind,
                row.definition.id,
                row.definition.version,
            ) != (req.definition.kind, req.definition.id, req.definition.version):
                # The key is tenant-wide: a key another caller used for another definition, or
                # this rule's workflow at a version no longer live, is not this job's to replay.
                raise _error("auth.forbidden")
            return self._view(row)
        # An omitted agent version is resolved first (Gap 10), so the pin is checked against the
        # version that will run and a run is never stored without one.
        definition = await self._resolved_definition(ctx, req)
        if ctx.credential == "run":
            scope = await self.identity.run_scope(ctx, ctx.actor.id)
            if f"{definition.kind}:{definition.version}" not in scope.child_refs:
                raise _error("run.child_not_pinned")
        definition = await self._published_definition(ctx, req, definition)
        parent: _Row | None = None
        if req.parent is not None:
            parent = self._rows.get(req.parent.run_id)
            if parent is None or parent.tenant != ctx.tenant_id:
                raise _error("run.not_found")
        row = self._new_row(
            ctx,
            definition,
            dict(req.input),
            test=req.test,
            parent=parent,
            awaited=bool(req.parent and req.parent.awaited),
        )
        self._by_key[key] = row.id
        if req.definition.kind == "assistant" and ctx.credential == "session":
            self._on_behalf_of[row.id] = ctx.actor.id  # the starting session's user (R12)
        if req.untrusted_input:
            # S30-3: the starter says its input holds outside text; the flag only ever rises.
            row.untrusted_input_seen = True
            self._emit(row, "run.input.marked_untrusted", {"source": "run_input"})
        if parent is not None:
            self._emit(
                parent, "run.child.started", {"child_run_id": row.id, "awaited": row.awaited}
            )
            if row.awaited:
                parent.waiting_for_child = row.id
                self._wait(parent, "child")
        return self._view(row)

    async def _alert_job_admits(self, ctx: TenantContext, req: StartRunRequest) -> None:
        """``start_run`` under a ``job`` (glue#372, P4S-40): only a job bound to an alert rule,
        starting the rule's own workflow at the version ``M08.current_published`` answers now.

        The workflow comes from the credential's binding (``oaf.current_job_binding()``), never
        from the request. A plain job, a job bound to anything else, another definition kind,
        another workflow, a test run, a parent link and a thread are refused with the same
        ``auth.forbidden`` before anything is looked up, so the refusal says nothing about what
        exists. Another version of the bound workflow is ``auth.forbidden`` too; the bound
        workflow itself not being published is ``run.definition_not_published``, which tells the
        job nothing it was not bound to. Without M08 wired the fake cannot read the live
        version, so it refuses loudly rather than start it unchecked. M1 then decides
        ``workflow.run`` on that workflow under the same credential."""
        binding = self.identity.current_job_binding(ctx)
        definition = req.definition
        if (
            binding is None
            or binding[0] != "alert_rule"
            or definition.kind != "workflow"
            or definition.id != binding[1].get("workflow_id")
            or definition.version is None
            or definition.test_snapshot_id is not None
            or req.test
            or req.parent is not None
            or req.thread_key is not None
            or req.conversation_id is not None
        ):
            raise _error("auth.forbidden")
        if self.workflows is None:
            raise ValueError(
                "start_run refused: an alert rule's job needs FakeOrchestrator(workflows=...) "
                "wired to read its workflow's published version"
            )
        try:
            live = (await self.workflows.current_published(ctx, definition.id)).version
        except ApiError as exc:
            if exc.code in ("workflow.not_found", "workflow.not_published"):
                raise _error("run.definition_not_published") from None
            raise
        if definition.version != live:
            raise _error("auth.forbidden")
        await self.identity.authorize(
            ctx, "workflow.run", Target(ref=TargetRef(kind="workflow", id=definition.id))
        )

    async def _live_version(self, ctx: TenantContext, agent_id: str) -> int:
        """M06's ``current_published``; ``run.definition_not_published`` when there is none, and
        when no M06 is wired, since then no version can be resolved."""
        if self.agents is None:
            raise _error("run.definition_not_published")
        try:
            return (await self.agents.current_published(ctx, agent_id)).version
        except ApiError as exc:
            if exc.code == "agent.not_published":
                raise _error("run.definition_not_published") from None
            raise

    async def _resolved_definition(self, ctx: TenantContext, req: StartRunRequest) -> DefinitionRef:
        """An agent run that omits its version (Gap 10) runs the current published one, resolved
        and stored now; a run is never stored without a version."""
        definition = req.definition
        if definition.kind != "agent" or req.test or definition.version is not None:
            return definition
        version = await self._live_version(ctx, definition.id)
        return definition.model_copy(update={"version": version})

    async def _published_definition(
        self, ctx: TenantContext, req: StartRunRequest, definition: DefinitionRef
    ) -> DefinitionRef:
        """An agent run outside a test runs the agent's current published version; any other
        version is ``run.definition_not_published``. Without an M06 wired, a named version is not
        checked (as before phase 3), for callers that test only their own logic. Workflow versions
        join in phase 4."""
        if definition.kind != "agent" or req.test or self.agents is None:
            return definition
        if definition.version != await self._live_version(ctx, definition.id):
            raise _error("run.definition_not_published")
        return definition

    async def get_run(self, ctx: TenantContext, run_id: str) -> Run:
        self._raise_if_told("get_run")
        # A job reads any run of its own tenant (oaf-kernel#208): ``_visible`` keeps the tenant
        # wall and ``_may_see`` limits only a run credential.
        self._require(ctx, _STARTER | _JOB)
        row = self._rows.get(run_id)
        if (
            ctx.credential == "run"
            and row is not None
            and row.tenant == ctx.tenant_id
            and row.awaited
            and row.parent_run_id == ctx.actor.id
        ):
            # M07 *Depends on*: an awaited child is ``startRun`` then ``getRun`` — "the parent
            # waits and reads the child's outcome". Its own awaited children only; any other run
            # is refused below, as before.
            return self._view(row)
        return self._view(self._visible(ctx, run_id))

    async def list_runs(
        self, ctx: TenantContext, filters: RunFilter, page: PageParams
    ) -> Page[RunSummary]:
        self._raise_if_told("list_runs")
        self._require(ctx, _STARTER)
        rows = [
            r
            for r in self._rows.values()
            if r.tenant == ctx.tenant_id and _matches(r, filters) and self._may_see(ctx, r)
        ]
        start = 0
        if page.cursor is not None:
            after = str(decode_cursor(page.cursor, ctx).get("after", ""))
            start = next((i + 1 for i, r in enumerate(rows) if r.id == after), len(rows))
        window = rows[start : start + page.limit]
        more = rows[start + page.limit :]
        return Page[RunSummary](
            items=[_summary(r) for r in window],
            next_cursor=(encode_cursor({"after": window[-1].id}, ctx) if window and more else None),
        )

    async def list_run_steps(self, ctx: TenantContext, run_id: str, page: PageParams) -> Page[Step]:
        self._raise_if_told("list_run_steps")
        self._require(ctx, _PERSON)
        row = self._visible(ctx, run_id)
        after = 0
        if page.cursor is not None:
            position = decode_cursor(page.cursor, ctx).get("seq")
            if not isinstance(position, int) or isinstance(position, bool) or position < 0:
                raise ApiError("request.bad_cursor", status=400)
            after = position
        rows = [s for s in self._steps.get(run_id, []) if s.seq > after]
        window, more = rows[: page.limit], rows[page.limit :]
        if row.summary_only:  # a summary-only run keeps no item data (section 4)
            window = [s.model_copy(update={"outputs": None}) for s in window]
        return Page[Step](
            items=list(window),
            next_cursor=(encode_cursor({"seq": window[-1].seq}, ctx) if more else None),
        )

    async def cancel_run(self, ctx: TenantContext, run_id: str, reason: str | None) -> Run:
        self._raise_if_told("cancel_run")
        self._require(ctx, _PERSON)
        row = self._visible(ctx, run_id)
        if row.status in TERMINAL:
            raise _error("run.not_cancellable")
        self._cancel(row, reason, ctx.actor)
        return self._view(row)

    async def send_input(
        self,
        ctx: TenantContext,
        run_id: str,
        payload: dict[str, Any],
        event_key: str | None = None,
    ) -> RunInputAck:
        self._raise_if_told("send_input")
        self._require(ctx, _PERSON)
        row = self._visible(ctx, run_id)
        if event_key is not None:
            return self._send_event(row, payload, event_key)
        if not row.long_lived:
            raise _error("run.not_long_lived")
        if row.status in TERMINAL:
            raise _error("run.not_accepting_input")
        queue = self._inputs.setdefault(run_id, [])
        kept: dict[str, Any] = {} if row.summary_only else dict(payload)
        queue.append(RunInput(seq=len(queue) + 1, payload=kept))
        self._emit(row, "run.input.received", {"seq": queue[-1].seq})
        return RunInputAck(seq=queue[-1].seq)

    def _send_event(self, row: _Row, payload: dict[str, Any], event_key: str) -> RunInputAck:
        """P4S-19: input for a workflow run waiting on exactly this event key resumes it; any
        other run, or another key, is ``run.not_long_lived``."""
        if row.status in TERMINAL:
            raise _error("run.not_accepting_input")
        waiting_on = self._event_waits.get(row.id)
        # Only ``wait_event`` records an event wait, and only on a workflow run, so the kind
        # needs no check of its own here.
        if row.status != "waiting" or row.wait_kind != "event" or waiting_on != event_key:
            raise _error("run.not_long_lived")
        queue = self._inputs.setdefault(row.id, [])
        kept: dict[str, Any] = {} if row.summary_only else dict(payload)
        queue.append(RunInput(seq=len(queue) + 1, payload=kept))
        self._emit(row, "run.input.received", {"seq": queue[-1].seq})
        del self._event_waits[row.id]
        if row.tenant not in self._resume_blocked:
            row.status, row.wait_kind = "queued", None  # the resume is a new claim
        return RunInputAck(seq=queue[-1].seq)

    async def list_inputs(
        self, ctx: TenantContext, run_id: str, fencing: int, after_seq: int
    ) -> list[RunInput]:
        self._raise_if_told("list_inputs")
        self._require(ctx, _BOX)
        row = self._visible(ctx, run_id)
        self._check_fencing(row, fencing)
        return [i for i in self._inputs.get(run_id, []) if i.seq > after_seq]

    async def cancel_runs_of(
        self, ctx: TenantContext, kind: Literal["agent", "workflow"], id: str
    ) -> int:
        self._raise_if_told("cancel_runs_of")
        self._require(ctx, frozenset({"session", "api_key"}))
        doomed = [
            r
            for r in self._rows.values()
            if r.tenant == ctx.tenant_id
            and r.definition.id == id
            and _KIND_OF[r.definition.kind] == kind
            and r.status in {"queued", "starting", "running", "waiting"}
        ]
        for row in doomed:
            self._cancel(row, "definition_stopped", ctx.actor)
        return len(doomed)

    def export_runs_for_tenant(self, ctx: TenantContext) -> AsyncIterator[RunExportRecord]:
        self._raise_if_told("export_runs_for_tenant")
        self._require(ctx, _SESSION)
        return self._export(ctx)

    async def _export(self, ctx: TenantContext) -> AsyncIterator[RunExportRecord]:
        for row in list(self._rows.values()):
            if row.tenant == ctx.tenant_id:
                yield RunExportRecord(run=self._view(row))

    async def queue_health(self) -> QueueHealth:
        self._raise_if_told("queue_health")
        queued = [r for r in self._rows.values() if r.status == "queued"]
        waits = [
            (self.clock.now() - (r.started_at or self.clock.now())).total_seconds() for r in queued
        ]
        return QueueHealth(depth=len(queued), oldest_wait_s=max(waits) if waits else None)

    async def get_run_pins(self, ctx: TenantContext, run_id: str) -> RunPins:
        self._raise_if_told("get_run_pins")
        self._require(ctx, frozenset({"run", "session", "api_key"}))
        row = self._visible(ctx, run_id)
        packages = [
            PackagePin(
                package=p.package,
                version=p.package_version or "",
                identity_digest=p.identity_digest,
            )
            for p, _ in self._tools.values()
            if p.package is not None
        ]
        return RunPins(
            definition=row.definition,
            packages=packages,
            image_versions={},
            expression_language_version=None,
        )

    # --- RunEvents -----------------------------------------------------------------------------

    async def append_events(
        self, ctx: TenantContext, run_id: str, fencing: int, events: list[RunEventIn]
    ) -> list[RunEvent]:
        self._raise_if_told("append_events")
        self._require(ctx, _BOX)
        row = self._visible(ctx, run_id)
        self._check_fencing(row, fencing)
        if row.status in TERMINAL:
            raise _error("run.ended")
        for item in events:
            if item.type not in BOX_REPORTABLE_TYPES:
                raise _error("run.event_type_invalid", type=item.type)
            if _json_bytes(item.payload) > MAX_EVENT_PAYLOAD_BYTES:
                raise _error("run.event_too_large")
            problems = check_box_event_payload(item.type, item.payload)
            if problems:
                # A count only: a refused field's name, like its value, may be the very text the
                # closed schema keeps out (review round 2).
                raise _error("request.validation", type=item.type, problems=problems)
            if item.type == "run.llm_call.started" and not llm_call_started_names_a_pinned_model(
                item.payload, await self._pinned_models(row)
            ):
                raise _error("request.validation", type=item.type, problems=1)
        stored: list[RunEvent] = []
        for item in events:
            event = self._emit(row, item.type, item.payload, actor=ctx.actor)
            stored.append(event)
            self._apply_box_event(row, event)
            if row.status in TERMINAL:
                break  # M9 decided the run ended; later events of the batch belong to no run
        return stored

    async def read_events(
        self, ctx: TenantContext, run_id: str, after: EventCursor | None, limit: int
    ) -> EventBatch:
        self._raise_if_told("read_events")
        self._require(ctx, _STARTER)
        self._visible(ctx, run_id)
        stream = self._events.get(run_id, [])
        reset = after is not None and after.epoch != self._epoch
        seq = 0 if (after is None or reset) else after.seq
        return EventBatch(items=[e for e in stream if e.seq > seq][:limit], reset=reset)

    # --- BoxReports ----------------------------------------------------------------------------

    async def report_box_state(
        self,
        ctx: TenantContext,
        run_id: str,
        fencing: int,
        state: BoxState,
        reason: str | None,
    ) -> None:
        self._raise_if_told("report_box_state")
        self._require(ctx, _BOX)
        row = self._visible(ctx, run_id)
        self._check_fencing(row, fencing)
        if state == "started":
            row.status = "running"
            row.box_id = row.box_id or new_id("box")
            self._emit(row, "run.run.started", {"box_id": row.box_id})
        elif state == "lost":
            self._box_lost(row, reason or "box_lost")
        else:  # exited: the engine's own events decide the run's outcome
            row.box_id = None

    async def claim_is_current(self, run_id: str, fencing: int) -> bool:
        self._raise_if_told("claim_is_current")
        row = self._rows.get(run_id)
        return (
            row is not None
            and row.fencing == fencing
            and row.status not in TERMINAL
            and row.claim_ctx is not None
            and self.identity.credential_is_live(row.claim_ctx)
        )

    async def generations_in_use(self) -> list[str]:
        self._raise_if_told("generations_in_use")
        return sorted(
            {
                row.release_generation
                for row in self._rows.values()
                if row.release_generation is not None and row.status not in TERMINAL
            }
        )

    def plant_release_generation(self, run_id: str, generation: str) -> None:
        """Test helper: record ``generation`` on a run, as M9 does at ``start_run``."""
        self._rows[run_id].release_generation = generation

    # --- OperationLedger -----------------------------------------------------------------------

    async def begin_operation(self, ctx: TenantContext, intent: OperationIntent) -> LedgerDecision:
        self._raise_if_told("begin_operation")
        self._require(ctx, _BOX)
        row = self._visible(ctx, intent.run_id)
        if row.status in TERMINAL:
            raise _error("run.ended")
        self._check_fencing(row, intent.fencing)
        key = _ledger_key(row.id, intent.step_id, intent.item_index)
        entry = self._ledger.get((row.tenant, key))
        if entry is not None:
            if (entry.args_digest, entry.tool) != (intent.args_digest, intent.tool):
                raise _error("run_operation.intent_mismatch", key=key)
            # A recorded entry is answered from its state and never re-gated. It passed the node
            # gate when it was recorded, and a box retrying after a lost response is the ordinary
            # case: by then the live assignment has advanced or been released, so re-gating here
            # would refuse the replay exactly when it is needed.
            return self._decide(row, entry, intent)
        # No entry yet, so this is the one approval gate's moment (section 2, design 6.5) -- and
        # the one moment the node gate applies, because this is where an entry is created.
        node_id = self._gate_node(row, intent)
        action = self._action_for_key(row.tenant, key, "tool_approval")
        if action is not None and (action.intent_tool, action.intent_args) != (
            intent.tool,
            intent.args_digest,
        ):
            # The approval was given for another call under this key.
            raise _error("run_operation.intent_mismatch", key=key)
        if action is None:
            if not self._approval_required(row, intent.tool, node_id=node_id):
                return LedgerDecision(
                    key=key,
                    action="proceed",
                    entry=self._entry_view(self._record_intent(row, intent, key)),
                    pending_action_id=None,
                )
            action = self._new_action(
                tenant=row.tenant,
                kind="tool_approval",
                row=row,
                step_id=intent.step_id,
                created_by_kind="run",
                created_by_subject=None,
                created_by_run=row.id,
                ledger_key=key,
                subject=f"Approve {intent.tool.tool_id}",
                description=(
                    f"The run wants to call {intent.tool.tool_id}, which writes or acts. "
                    "Approve to let the call happen; reject to refuse it."
                ),
                intent_tool=intent.tool,
                intent_args=intent.args_digest,
                intent_call=None if row.summary_only else intent.proposed_call,
            )
        if action.status == "open":
            return LedgerDecision(
                key=key, action="await_approval", entry=None, pending_action_id=action.id
            )
        if action.status == "approved":
            return LedgerDecision(
                key=key,
                action="proceed",
                entry=self._entry_view(self._record_intent(row, intent, key)),
                pending_action_id=action.id,
            )
        return LedgerDecision(key=key, action="rejected", entry=None, pending_action_id=action.id)

    async def complete_operation(
        self, ctx: TenantContext, key: str, fencing: int, outcome: OperationOutcome
    ) -> LedgerEntry:
        self._raise_if_told("complete_operation")
        self._require(ctx, _BOX)
        entry = self._ledger.get((ctx.tenant_id, key))
        if entry is None or entry.run_id != ctx.actor.id:
            raise _error("run_operation.not_found", key=key)
        row = self._own_row(entry.run_id)
        self._check_fencing(row, fencing)
        if entry.state in _SETTLED or entry.state == "failed":
            raise _error("run_operation.already_completed", key=key)
        if (outcome.state == "reconciled" or entry.state == "outcome_unknown") and (
            outcome.state != "reconciled"
            or entry.state != "outcome_unknown"
            or entry.reconcile_fencing != fencing
        ):
            # Only a reconcile this claim was told to make settles an unknown outcome; without
            # one, a person decides (section 2).
            raise _error("run_operation.already_completed", key=key)
        if outcome.state == "reconciled" and outcome.result is None:
            # Not found: the effect never happened, so the call happens once, now (P2-G18).
            self._back_to_intended(row, entry, fencing)
            entry.error = outcome.error  # what the reconcile lookup said, kept for the box
            return self._entry_view(entry)
        entry.state = outcome.state
        entry.fencing = fencing
        if self._use_of(entry.tool).from_outside:
            self._mark_untrusted(row, "tool_result")  # (b): its results come from outside
        entry.result = None if row.summary_only else outcome.result
        entry.error = outcome.error
        entry.reconcile_fencing = None
        entry.updated_at = self.clock.now()
        self._emit_operation(row, entry)
        return self._entry_view(entry)

    async def get_operation(self, ctx: TenantContext, key: str) -> LedgerEntry:
        self._raise_if_told("get_operation")
        self._require(ctx, _BOX)
        entry = self._ledger.get((ctx.tenant_id, key))
        if entry is None or entry.run_id != ctx.actor.id:
            raise _error("run_operation.not_found", key=key)
        return self._entry_view(entry)

    async def list_run_operations(
        self,
        ctx: TenantContext,
        run_id: str,
        states: frozenset[LedgerState] | None,
        page: PageParams,
    ) -> Page[LedgerEntry]:
        """Every operation of the caller's own run, summary-only (oaf-kernel#253).

        Scoped exactly as ``get_operation`` is: the caller is the box, whose actor id *is* the run
        id, so a box can enumerate its own run and nothing else.

        Ordered and paged by ``(step_id, item_index)``, because a row's identity is
        ``(run_id, step_id, item_index)`` and ``item_index`` alone is not unique within a run -- two
        steps may each hold item 0, and a cursor on the index alone would skip the second of them.
        The cursor also carries the ``states`` it was issued under, so paging on with a different
        filter is refused rather than silently skipping that filter's earlier matches.
        """
        self._raise_if_told("list_run_operations")
        self._require(ctx, _BOX)
        if run_id != ctx.actor.id:
            raise _error("run.not_found", run_id=run_id)
        asked = sorted(states) if states is not None else None
        after: tuple[str, int] | None = None
        if page.cursor is not None:
            mark = decode_cursor(page.cursor, ctx)
            step, item, under = mark.get("step_id"), mark.get("item_index"), mark.get("states")
            if (
                not isinstance(step, str)
                or not isinstance(item, int)
                or isinstance(item, bool)
                or item < 0
                or under != asked
            ):
                raise ApiError("request.bad_cursor", status=400)
            after = (step, item)
        rows = sorted(
            (
                e
                for (tenant, _key), e in self._ledger.items()
                if tenant == ctx.tenant_id and e.run_id == run_id
            ),
            key=lambda e: (e.step_id, e.item_index),
        )
        if states is not None:
            rows = [e for e in rows if e.state in states]
        if after is not None:
            rows = [e for e in rows if (e.step_id, e.item_index) > after]
        window, more = rows[: page.limit], rows[page.limit :]
        # Summary-only: a result is tool output and an error can carry the tool's own response.
        items = [
            self._entry_view(e).model_copy(update={"result": None, "error": None}) for e in window
        ]
        return Page[LedgerEntry](
            items=items,
            next_cursor=(
                encode_cursor(
                    {
                        "step_id": window[-1].step_id,
                        "item_index": window[-1].item_index,
                        "states": asked,
                    },
                    ctx,
                )
                if more
                else None
            ),
        )

    # --- PendingActions ------------------------------------------------------------------------

    async def create_pending_action(
        self, ctx: TenantContext, req: PendingActionCreate
    ) -> PendingAction:
        self._raise_if_told("create_pending_action")
        self._require(ctx, _STARTER)
        by_run = ctx.credential == "run"
        if req.kind in _LEDGER_KINDS or req.kind in _ASKED_KINDS:
            # Only ``begin_operation`` (or ``ask_host``) creates these, never this call (section 2).
            raise _error("pending_action.kind_not_allowed", kind=req.kind)
        if by_run:
            if req.kind not in _RUN_MAY_CREATE:
                raise _error("pending_action.kind_not_allowed", kind=req.kind)
            if req.run_id != ctx.actor.id:
                raise _error("auth.forbidden")
            if req.deadline_outcome == "approve":
                # "A timeout is never a yes" (ruling R25).
                raise _error("pending_action.deadline_outcome_not_allowed")
        if req.deadline_outcome is not None and req.deadline is None:
            raise _error("pending_action.deadline_invalid")
        if req.deadline is not None and req.deadline <= self.clock.now():
            raise _error("pending_action.deadline_invalid")
        row: _Row | None = None
        if req.run_id is not None:
            row = self._rows.get(req.run_id)
            if row is None or row.tenant != ctx.tenant_id or row.status in TERMINAL:
                raise _error("pending_action.run_not_waitable", run_id=req.run_id)
        view: _ApprovalView | None = None
        if req.kind == "assistant_change":
            assert req.confirms is not None  # the model requires it
            confirms = req.confirms
            view = self._views.get((confirms.target_kind, confirms.target_id, confirms.revision))
            if view is None:
                # The revision is not the current draft, so there is nothing to approve (R26).
                raise _error("pending_action.changed_since_approval")
        action = self._new_action(
            tenant=ctx.tenant_id,
            kind=req.kind,
            row=row,
            step_id=req.step_id,
            created_by_kind="run" if by_run else cast(CreatedByKind, ctx.credential),
            created_by_subject=None if by_run else ctx.actor.id,
            created_by_run=ctx.actor.id if by_run else None,
            confirms=req.confirms,
            content_hash=None if view is None else view.content_hash,
            change_diff=None if view is None else view.change_diff,
            subject=req.subject,
            description=req.description,
            form_schema=req.form_schema,
            deadline=req.deadline,
            deadline_outcome=req.deadline_outcome,
        )
        return self._action_view(action)

    async def get_pending_action(self, ctx: TenantContext, action_id: str) -> PendingAction:
        self._raise_if_told("get_pending_action")
        self._require(ctx, _READER)
        if ctx.credential == "approval_link":
            # oaf-kernel#220: which action a link may read, and whether its recipient still may,
            # is M1's to decide, as for an answer, under ``getPendingAction``; the read spends
            # nothing, so M1 is asked first and an id that is not the link's own is
            # ``auth.forbidden`` whether or not it exists.
            with serving_operation(PENDING_ACTION_READ_OPERATION):
                await self.identity.authorize(
                    ctx,
                    ANSWER_ACTION.name,
                    Target(ref=TargetRef(kind="pending_action", id=action_id)),
                )
        action = self._actions.get(action_id)
        if action is None or action.tenant != ctx.tenant_id:
            raise _error("pending_action.not_found")
        if ctx.credential == "approval_link" and action.status != "open":
            # Only while it is pending: an action answered by someone else leaves the link unspent
            # in M1, which never sees that answer, so the open-only half is M9's.
            raise _error("auth.forbidden")
        if ctx.credential == "run" and action.run_id != ctx.actor.id:
            raise _error("auth.forbidden")
        return self._action_view(action, ctx)

    async def list_pending_actions(
        self, ctx: TenantContext, filters: PendingActionFilter, page: PageParams
    ) -> Page[PendingAction]:
        self._raise_if_told("list_pending_actions")
        self._require(ctx, _PERSON)
        rows = [
            a
            for a in self._actions.values()
            if a.tenant == ctx.tenant_id
            and (filters.status is None or a.status == filters.status)
            and (filters.kind is None or a.kind == filters.kind)
            and (filters.run_id is None or a.run_id == filters.run_id)
        ]
        start = 0
        if page.cursor is not None:
            after = str(decode_cursor(page.cursor, ctx).get("after", ""))
            start = next((i + 1 for i, a in enumerate(rows) if a.id == after), len(rows))
        window = rows[start : start + page.limit]
        more = rows[start + page.limit :]
        return Page[PendingAction](
            items=[self._action_view(a) for a in window],
            next_cursor=(encode_cursor({"after": window[-1].id}, ctx) if window and more else None),
        )

    async def answer_pending_action(
        self, ctx: TenantContext, action_id: str, answer: PendingActionAnswer
    ) -> PendingAction:
        self._raise_if_told("answer_pending_action")
        self._require(ctx, _ANSWERER)  # never ``run``: a run answers nothing (ruling R12)
        action = self._actions.get(action_id)
        if action is None or action.tenant != ctx.tenant_id:
            raise _error("pending_action.not_found")
        if action.status == "expired":
            raise _error("pending_action.expired")
        if action.status in _ANSWERED:
            raise _error("pending_action.already_answered")
        if action.created_by_kind in _PERSON and action.created_by_subject == ctx.actor.id:
            # The creator rule: only a person-created action can be self-answered (R12).
            raise _error("pending_action.self_answer")
        if answer.host_scope is not None and (
            action.kind != "host_access"
            or answer.decision != "approve"
            or (answer.host_scope == "always" and not self._grants_to_an_agent(action))
        ):
            # ``always`` stores a grant on an agent, so a workflow run's card offers once only.
            raise _error("pending_action.host_scope_invalid")
        if answer.host_scope == "always" and ctx.credential != "session":
            # M06 takes the grant under the answering person's session; refused here, before an
            # approval link below is asked about and spent.
            raise _error("auth.forbidden")
        if action.kind == "host_access" and self._overdue(action):
            self.expire(action.id)  # the deadline job, before any answer it would have beaten
            raise _error("pending_action.expired")
        if ctx.credential == "approval_link":
            # R16: which pending action a link may answer, whether its recipient still may, and
            # whether it is unspent is M1's to decide -- M9 holds no link binding. The decision
            # turns on the public operation M9 is serving, so the call carries it
            # (``AuthorizeRequest.operation_id`` over the internal listener; in process, the same
            # value set around the call). A decision with no operation a link is accepted for -- a
            # form ``submit`` -- names none, so M1 is never asked and the credential is refused.
            #
            # Asked last, because an admitted answer **spends** the link in M1 and M1's write is
            # not inside M9's transaction: a link asked about before the checks above would be
            # used up by a refusal M9 went on to raise, and R16 spends a link on the answer it
            # admits, never on a refusal.
            operation = ANSWER_OPERATIONS.get(answer.decision)
            if operation is None:
                raise _error("auth.forbidden")
            with serving_operation(operation):
                await self.identity.authorize(
                    ctx,
                    ANSWER_ACTION.name,
                    Target(ref=TargetRef(kind="pending_action", id=action_id)),
                )
        if answer.decision == "submit" and not _form_values_valid(
            action.form_schema, answer.form_values
        ):
            # Section 9: the values are validated against the node's ``form_schema``.
            raise _error("pending_action.form_invalid")
        if action.kind == "host_access" and answer.host_scope == "always":
            # Before the card changes, so a refusal by M06 (no edit rights on the agent) leaves
            # it open and answers nothing (OpenAgenticFramework#55).
            await self._grant_host(ctx, action)
        action.status = "rejected" if answer.decision == "reject" else "approved"
        action.answered_by = ctx.actor
        action.answered_by_kind = cast(AnsweredByKind, ctx.credential)
        action.comment = answer.comment
        action.form_values = answer.form_values
        action.answered_at = self.clock.now()
        self._settle_action(action)
        return self._action_view(action, ctx)

    async def consume_approved_action(
        self, ctx: TenantContext, action_id: str, call: ConfirmedCall, content_hash: str
    ) -> None:
        self._raise_if_told("consume_approved_action")
        self._require(ctx, _BOX)
        action = self._actions.get(action_id)
        if action is None or action.tenant != ctx.tenant_id:
            raise _error("pending_action.not_found")
        if (
            action.kind != "assistant_change"
            or action.status != "approved"
            or action.answered_by_kind not in _CONSUMABLE_BY
            or action.created_by_run != ctx.actor.id
            or not _confirms(action.confirms, call)
        ):
            raise _error("pending_action.not_approved")
        if action.used_at is not None:
            raise _error("pending_action.already_used")
        if action.content_hash != content_hash:
            raise _error("pending_action.changed_since_approval")
        action.used_at = self.clock.now()

    # --- TriggeredRuns -------------------------------------------------------------------------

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
    ) -> TriggeredRunRef:
        self._raise_if_told("start_triggered_run")
        # Liveness first, inside ``_require``: before the idempotency lookup and the limit check.
        self._require(ctx, _JOB)
        # Then the binding, also before the idempotency lookup, so a firing of another trigger is
        # not handed this trigger's run: the target is the bound trigger's own pin, never the
        # caller's word (oaf-kernel#216).
        bound = await self._require_bound_target(ctx, trigger_id, target, source_node_id)
        key = (ctx.tenant_id, trigger_id, firing_key)
        if (seen := self._triggered.get(key)) is not None:
            return TriggeredRunRef(run_id=seen, created=False)
        running = sum(
            1
            for r in self._rows.values()
            if r.tenant == ctx.tenant_id
            and (r.trigger or {}).get("id") == trigger_id
            and r.status not in TERMINAL
        )
        if running >= limits.max_running:
            raise _error("run.trigger_limit_reached", trigger_id=trigger_id)
        # The frozen version the trigger row pins, refused before anything commits when it is not
        # live (oaf-kernel#216). The diagnostic target is the built-in definition.
        definition = DIAGNOSTIC_DEFINITION
        if target.kind != "diagnostic":
            definition = DefinitionRef(kind=target.kind, id=target.id, version=target.version)
            await self._require_live_target(ctx, target)
        # The commit check: the firing's bound job credential, re-read in the committing
        # transaction (the real one can be revoked between the two). A revoked credential
        # commits nothing at all. The race is a revocation after ``_require`` read the credential
        # live at the top; ``test_a_credential_revoked_during_a_triggered_start_commits_nothing``
        # fails without this read.
        #
        # It also refuses a context a calling fake built for itself -- there is no
        # row to find, so mint through ``FakeIdentity.issue`` (see the package docstring and
        # oaf-kernel#137). ``credential_is_live`` raises and names the seam for that case; the
        # ``False`` below is only ever a credential that exists and is dead or out of tenant.
        if not self.identity.credential_is_live(ctx):
            raise _error("auth.unauthenticated")
        # A triggered diagnostic run never takes its script from the firing: the payload is data
        # under ``trigger_payload``. Any other target takes the payload as its input.
        payload: dict[str, Any] = (
            {"actions": list(TRIGGERED_SCRIPT), "trigger_payload": input}
            if definition == DIAGNOSTIC_DEFINITION
            else dict(input)
        )
        # Who pressed it, from the binding, never from the request (M09 amendment 2026-11-28,
        # OpenAgenticFramework#614): a test firing is started by that person, every other
        # triggered start by the firing's job.
        starter = ctx
        if bound.requested_by is not None:
            starter = ctx.model_copy(update={"actor": Actor(kind="user", id=bound.requested_by)})
        row = self._new_row(
            starter,
            definition,
            payload,
            run_id=run_id,
            trigger=_trigger_reference(trigger_id, firing_key, bound.source_node_id),
            untrusted=True,  # trigger input is outside text (6.5)
        )
        self._triggered[key] = row.id
        return TriggeredRunRef(run_id=row.id, created=True)

    async def _require_bound_target(
        self,
        ctx: TenantContext,
        trigger_id: str,
        target: TriggerTarget,
        source_node_id: str | None,
    ) -> BoundTrigger:
        """The job credential's bound trigger is ``trigger_id``, pins exactly ``target`` and
        belongs to exactly ``source_node_id``, or ``auth.forbidden``: a job for trigger A naming
        B's target (or any other), or another node of the same workflow, starts nothing
        (oaf-kernel#216, oaf-orchestrator#104). Without M11's side wired the fake cannot tell, so
        it refuses rather than trust the request. The binding's answer is returned: what the run
        records is M11's word, never only the request's."""
        if self.triggers is None:
            raise ValueError(
                "start_triggered_run refused: FakeOrchestrator(triggers=...) is not wired, so "
                "the job's bound trigger and its pinned target cannot be read"
            )
        bound = await self.triggers.bound_trigger(ctx)
        if (
            bound is None
            or bound.trigger_id != trigger_id
            or bound.target != target
            or bound.source_node_id != source_node_id
        ):
            raise _error("auth.forbidden")
        return bound

    async def _require_live_target(self, ctx: TenantContext, target: TriggerTarget) -> None:
        """A triggered agent or workflow target is the definition's current published version in
        the job credential's tenant: ``run.definition_not_found`` when the definition does not
        exist there, ``run.definition_not_published`` when it is a draft, stopped or live at
        another version. Without the owning module wired it is refused, never passed unchecked:
        a fake missing M06 or M08 cannot say the version is live."""
        try:
            if target.kind == "agent":
                if self.agents is None:
                    raise ValueError(
                        "start_triggered_run refused: an agent target needs "
                        "FakeOrchestrator(agents=...) wired to check its published version"
                    )
                live = (await self.agents.current_published(ctx, target.id)).version
            else:
                if self.workflows is None:
                    raise ValueError(
                        "start_triggered_run refused: a workflow target needs "
                        "FakeOrchestrator(workflows=...) wired to check its published version"
                    )
                live = (await self.workflows.current_published(ctx, target.id)).version
        except ApiError as exc:
            if exc.code in ("agent.not_found", "workflow.not_found"):
                raise _error("run.definition_not_found") from None
            if exc.code in ("agent.not_published", "workflow.not_published"):
                raise _error("run.definition_not_published") from None
            raise
        if live != target.version:
            raise _error("run.definition_not_published")

    async def get_triggered_run(
        self, ctx: TenantContext, trigger_id: str, firing_key: str
    ) -> TriggeredRunRef | None:
        self._raise_if_told("get_triggered_run")
        self._require(ctx, _JOB)  # a revoked firing credential is refused, never answered None
        seen = self._triggered.get((ctx.tenant_id, trigger_id, firing_key))
        return None if seen is None else TriggeredRunRef(run_id=seen, created=False)

    async def await_trigger_response(
        self, ctx: TenantContext, trigger_id: str, run_id: str, timeout_s: float
    ) -> TriggerResponse | None:
        self._raise_if_told("await_trigger_response")
        self._require(ctx, _JOB)
        if self._time_out_responses:
            return None
        return self._responses.get(run_id)

    async def run_committed(self, run_id: str) -> bool:
        """``m09_orchestrator.run_committed(uuid)``: whether the pre-allocated run exists. A
        boolean and no tenant data; M11's ``oaf.firing_outcome`` is its only caller."""
        return run_id in self._rows

    # --- StepWork (phase 4) ---------------------------------------------------------------------

    async def get_step_work(
        self, ctx: TenantContext, run_id: str, fencing: int, idempotency_key: str
    ) -> StepAssignment | None:
        self._raise_if_told("get_step_work")
        self._require(ctx, _BOX)
        row = self._visible(ctx, run_id)
        if row.status in TERMINAL:
            raise _error("run.ended")
        self._check_fencing(row, fencing)
        replay = self._assigned_by_key.get((run_id, fencing, idempotency_key))
        if replay is not None:
            return replay
        held = self._assigned.get(run_id)
        if held is not None and held.fencing != fencing:
            # A new claim gets the unreported step again, as a new attempt (P4S-18).
            again = held.assignment.model_copy(update={"attempt": held.assignment.attempt + 1})
            held = self._assigned[run_id] = _Assigned(fencing=fencing, assignment=again)
        if held is None:
            queue = self._step_queue.get(run_id, [])
            if not queue:
                return None
            held = self._assigned[run_id] = _Assigned(fencing=fencing, assignment=queue.pop(0))
        self._assigned_by_key[(run_id, fencing, idempotency_key)] = held.assignment
        return held.assignment

    def _names_its_connection(
        self, run_id: str, node_id: str, error: StepError | None
    ) -> StepError | None:
        """M09 amendment item 3 (OpenAgenticFramework#671): the broker's refusal of an unassigned
        secret names the **node's** connection. M9's own graph says which, so a value the box sent
        is replaced, and dropped when the node names none. Every other error is kept as sent."""
        if error is None or error.details.get("tool_code") != "broker.connection_not_assigned":
            return error
        details = {k: v for k, v in error.details.items() if k != "connection_id"}
        connection_id = self._node_connection.get((run_id, node_id))
        if connection_id is not None:
            details["connection_id"] = connection_id
        return error.model_copy(update={"details": details})

    async def report_step_result(
        self, ctx: TenantContext, run_id: str, step_id: str, fencing: int, result: StepResult
    ) -> None:
        self._raise_if_told("report_step_result")
        self._require(ctx, _BOX)
        row = self._visible(ctx, run_id)
        if row.status in TERMINAL:
            raise _error("run.ended")
        self._check_fencing(row, fencing)
        held = self._assigned.get(run_id)
        if held is None or held.fencing != fencing or held.assignment.step_id != step_id:
            # Never assigned, assigned to an earlier claim, or already advanced.
            raise _error("run.step_not_found", step_id=step_id)
        _check_step_result(held.assignment, result)
        node_id = held.assignment.node_id
        item_errors = [
            e
            for item in result.item_errors
            if (e := self._names_its_connection(run_id, node_id, item)) is not None
        ]
        error = self._names_its_connection(run_id, node_id, result.error)
        result = result.model_copy(update={"error": error, "item_errors": item_errors})
        self._step_results.setdefault(run_id, []).append(result)
        self._advanced.setdefault(run_id, set()).add(step_id)
        del self._assigned[run_id]

    async def get_step_items(
        self, ctx: TenantContext, run_id: str, node_id: str, item_index: int | None
    ) -> list[Item]:
        self._raise_if_told("get_step_items")
        if ctx.credential == "run":
            row = await self._assistant_step_items_row(ctx, run_id)
        elif ctx.credential == "job":
            row = await self._test_run_step_items_row(ctx, run_id)
        else:
            self._require(ctx, _PERSON)
            row = self._visible(ctx, run_id)
        pinned = self._pinned_items.get((run_id, node_id))
        if row.summary_only or (pinned is not None and pinned[1]):
            raise _error("run.data_not_kept")
        if pinned is None:
            raise _error("run.step_not_found", node_id=node_id)
        items = pinned[0]
        if item_index is None:
            return copy.deepcopy(items)  # the stored items stay as they were pinned
        if not 0 <= item_index < len(items):
            raise _error("run.step_not_found", node_id=node_id)
        return [copy.deepcopy(items[item_index])]

    async def _test_run_step_items_row(self, ctx: TenantContext, run_id: str) -> _Row:
        """``get_step_items`` for a job credential (amended 2026-11-26, glue#507): M08's
        ``run.run.*`` consumer grading a node-named workflow test at its run's end. Only a plain
        (unbound) event job -- a job bound to an alert rule, a trigger firing or an OAuth flow
        is ``auth.forbidden`` before any run is read -- and only for an **ended**
        workflow test run of a frozen test snapshot, behind the tenant wall: another tenant's run
        answers ``run.not_found`` exactly as an unknown one, and any other run of the tenant is
        ``auth.forbidden``."""
        self._require(ctx, _JOB)
        # Without M11 this fake cannot tell a firing's job (bound on M11's side here) from a plain
        # one, so it says so rather than admit an unknown binding or refuse a plain job silently,
        # as an alert rule's start does without M08.
        firing = getattr(self.triggers, "bound_to_a_firing", None)
        if firing is None:
            raise ValueError(
                "get_step_items refused: a job's read needs FakeOrchestrator(triggers=...) wired "
                "with a TriggerBindings that answers bound_to_a_firing"
            )
        if self.identity.current_job_binding(ctx) is not None or await firing(ctx):
            raise _error("auth.forbidden")
        row = self._rows.get(run_id)
        if row is None or row.tenant != ctx.tenant_id:
            raise _error("run.not_found")
        if (
            row.kind != "workflow"
            or not row.test
            or row.definition.test_snapshot_id is None
            or row.status not in TERMINAL
        ):
            raise _error("auth.forbidden")
        return row

    async def _assistant_step_items_row(self, ctx: TenantContext, run_id: str) -> _Row:
        """``get_step_items`` for a run credential (amended 2026-11-19, glue#367 round 1): the
        assistant's ``run (on-behalf-of)`` only, only while ``previewExpression`` is served, and
        only for a run its user may see whose workflow M1 admits as ``workflow.read`` under the
        same credential -- which applies M15's ``run_workflows`` row. M9 asks M1 itself rather than
        trusting M8's earlier check, and keeps no copy of the binding. A run the user may not see
        answers ``run.not_found`` exactly as an unknown one; everything else is ``auth.forbidden``.
        """
        self._require(ctx, frozenset({"run"}))
        calling = self._calling_run(ctx)
        if (
            calling is None
            or calling not in self._on_behalf_of
            or CURRENT_OPERATION.get() != STEP_ITEMS_ON_BEHALF_OF_OPERATION
        ):
            raise _error("auth.forbidden")
        row = self._rows.get(run_id)
        if row is None or row.tenant != ctx.tenant_id or not self._may_see(ctx, row):
            raise _error("run.not_found")
        if row.kind != "workflow":
            raise _error("auth.forbidden")  # only a workflow run is in a ``run_workflows`` binding
        await self.identity.authorize(
            ctx, "workflow.read", Target(ref=TargetRef(kind="workflow", id=row.definition.id))
        )
        return row

    # --- RunSettingsApi ------------------------------------------------------------------------

    async def get_web_access(self, ctx: TenantContext) -> WebAccessSettings:
        self._raise_if_told("get_web_access")
        self._require(ctx, frozenset({"session", "api_key"}))
        return WebAccessSettings(mode=self._web_access.get(ctx.tenant_id, "ask"))

    async def update_web_access(
        self, ctx: TenantContext, settings: WebAccessSettings
    ) -> WebAccessSettings:
        """Who may reach which sites is a workspace admin's decision, in person: an admin or
        owner session only, never an API key (OpenAgenticFramework#55)."""
        self._raise_if_told("update_web_access")
        self._require(ctx, _SESSION)
        if not self._is_admin(ctx):
            raise _error("auth.forbidden")
        self._web_access[ctx.tenant_id] = settings.mode
        return WebAccessSettings(mode=settings.mode)

    def _is_admin(self, ctx: TenantContext) -> bool:
        return any(
            m.user_id == ctx.actor.id
            and m.tenant_id == ctx.tenant_id
            and not m.removed
            and m.role in _ADMINS
            for m in self.identity.memberships.values()
        )

    def _grants_to_an_agent(self, action: _Action) -> bool:
        row = self._rows.get(action.run_id or "")
        return row is not None and row.definition.kind == "agent"

    def _overdue(self, action: _Action) -> bool:
        return (
            action.status == "open"
            and action.deadline is not None
            and self.clock.now() >= action.deadline
        )

    async def ask_host(
        self, ctx: TenantContext, run_id: str, fencing: int, host: str
    ) -> AskHostResponse:
        self._raise_if_told("ask_host")
        _checked_host(host)
        row = self._host_report_row(ctx, run_id, fencing)
        if row.web_access != "ask":
            return AskHostResponse(answer="denied", action_id=None)
        action_id = row.host_cards.get(host)
        if action_id is None:
            now = self.clock.now()
            run_deadline = (
                None
                if row.started_at is None
                else row.started_at + timedelta(seconds=row.run_time_s)
            )
            action = self._new_action(
                tenant=row.tenant,
                kind="host_access",
                row=row,
                step_id=None,
                created_by_kind="run",
                created_by_subject=None,
                created_by_run=row.id,
                subject=f"{_SUBJECT_KIND[row.kind]} {row.definition.id} wants to open {host}",
                description=HOST_ACCESS_DESCRIPTION,
                deadline=host_access_deadline(now, run_deadline),
                deadline_outcome="reject",
                host=host,
                wait=False,
            )
            row.host_cards[host] = action.id
            action_id = action.id
        action = self._actions[action_id]
        if self._overdue(action):
            # The deadline job, applied when the box asks: at once for a card born at its
            # deadline (a run with under a minute left), so nobody can approve it.
            self.expire(action_id)
        answers: dict[PendingActionStatus, Literal["pending", "allowed", "denied"]] = {
            "open": "pending",
            "approved": "allowed",
        }
        return AskHostResponse(answer=answers.get(action.status, "denied"), action_id=action_id)

    async def report_host_refused(
        self, ctx: TenantContext, run_id: str, fencing: int, host: str
    ) -> None:
        self._raise_if_told("report_host_refused")
        _checked_host(host)
        row = self._host_report_row(ctx, run_id, fencing)
        _record_host(row.refused_hosts, host)

    def _host_report_row(self, ctx: TenantContext, run_id: str, fencing: int) -> _Row:
        """The broker's two calls: the run's own credential, its current fencing, not ended."""
        self._require(ctx, _BOX)
        row = self._visible(ctx, run_id)
        if self._calling_run(ctx) != row.id:
            raise _error("auth.forbidden")
        self._check_fencing(row, fencing)
        if row.status in TERMINAL:
            raise _error("run.ended")
        return row

    async def _grant_host(self, ctx: TenantContext, action: _Action) -> None:
        row = self._rows.get(action.run_id or "")
        if self.host_grants is None or ctx.credential != "session" or row is None:
            raise _error("auth.forbidden")
        assert action.host is not None  # every host_access card has one
        await self.host_grants.add_host_grant(
            ctx,
            HostGrantCreate(agent_id=row.definition.id, host=action.host, from_run_id=row.id),
        )

    async def get_run_settings(self, ctx: TenantContext) -> RunSettings:
        self._raise_if_told("get_run_settings")
        self._require(ctx, frozenset({"session", "api_key"}))
        return RunSettings(
            retention_days=self._retention(ctx.tenant_id),
            item_reference_threshold_mb=self._threshold_mb(ctx.tenant_id),
        )

    async def update_run_settings(self, ctx: TenantContext, settings: RunSettings) -> RunSettings:
        self._raise_if_told("update_run_settings")
        self._require(ctx, frozenset({"session", "api_key"}))
        if not 1 <= settings.retention_days <= 365:
            raise _error("run_settings.retention_out_of_range")
        threshold = settings.item_reference_threshold_mb
        if not 1 <= threshold <= MAX_ITEM_REFERENCE_THRESHOLD_MB:
            # P4S-17: the installation maximum; never ``retention_out_of_range``.
            raise _error("request.validation", field="item_reference_threshold_mb")
        self._settings[ctx.tenant_id] = settings.retention_days
        self._thresholds[ctx.tenant_id] = threshold
        for row in self._rows.values():
            if row.tenant == ctx.tenant_id and row.ended_at is not None:
                row.retain_until = row.ended_at + timedelta(days=settings.retention_days)
                self._record("m18", "set_owner_expiry", row.id, expires_at=row.retain_until)
        return RunSettings(
            retention_days=settings.retention_days, item_reference_threshold_mb=threshold
        )

    async def set_default_run_cap(self, ctx: TenantContext, cap: int) -> None:
        self._raise_if_told("set_default_run_cap")
        self._require(ctx, _SESSION)
        await self.identity.require_operator(ctx, recent_second_factor=False)
        self._cap_default = _checked_cap(cap)

    async def set_tenant_run_cap(
        self, ctx: TenantContext, workspace_id: str, cap: int | None
    ) -> None:
        self._raise_if_told("set_tenant_run_cap")
        self._require(ctx, _SESSION)
        await self.identity.require_operator(ctx, recent_second_factor=False)
        if workspace_id not in self.identity.tenants:
            raise ApiError("tenant.not_found", status=404)
        if cap is None:
            self._cap_overrides.pop(workspace_id, None)
        else:
            self._cap_overrides[workspace_id] = _checked_cap(cap)


def _json_bytes(payload: Mapping[str, Any]) -> int:
    """The size section 2 limits: the payload's compact JSON, in UTF-8 bytes."""
    return len(json.dumps(payload, separators=(",", ":"), ensure_ascii=False).encode())


def _checked_cap(cap: int) -> int:
    if not 1 <= cap <= MAX_RUN_CAP:
        raise _error("run_settings.cap_out_of_range", min=1, max=MAX_RUN_CAP)
    return cap


def _summary(row: _Row) -> RunSummary:
    return RunSummary(
        id=row.id,
        kind=row.kind,
        definition=row.definition,
        status=row.status,
        trigger_id=(row.trigger or {}).get("id"),
        parent_run_id=row.parent_run_id,
        test=row.test,
        started_at=row.started_at,
        ended_at=row.ended_at,
        started_by=row.started_by,
    )


def _matches(row: _Row, filters: RunFilter) -> bool:
    checks: Iterable[bool] = (
        filters.agent_id is None or (row.kind == "agent" and row.definition.id == filters.agent_id),
        filters.workflow_id is None
        or (row.kind == "workflow" and row.definition.id == filters.workflow_id),
        filters.trigger_id is None or (row.trigger or {}).get("id") == filters.trigger_id,
        filters.status is None or row.status == filters.status,
        filters.parent_run_id is None or row.parent_run_id == filters.parent_run_id,
        filters.started_after is None
        or (row.started_at is not None and row.started_at > filters.started_after),
        filters.started_before is None
        or (row.started_at is not None and row.started_at < filters.started_before),
        filters.definition_kind is None or row.definition.kind == filters.definition_kind,
        filters.started_by is None or row.started_by.id == filters.started_by,
    )
    return all(checks)


def _form_values_valid(schema: dict[str, Any] | None, values: dict[str, Any] | None) -> bool:
    """A submit needs a form, values, and values the form's JSON Schema accepts. A schema that is
    itself invalid, or that reaches outside itself, accepts nothing."""
    if schema is None or values is None:
        return False
    try:
        Draft202012Validator.check_schema(schema)
        return bool(Draft202012Validator(schema, registry=_NO_RETRIEVAL).is_valid(values))
    except (SchemaError, Unresolvable):
        return False


def _check_step_result(assignment: StepAssignment, result: StepResult) -> None:
    """Section 2 *Step work* rules the model cannot see alone. A ``limit_hit`` result is
    accepted whatever its ignored fields hold. Otherwise an inline port list over the
    assignment's threshold is refused, and an item error must name an item of this step (inline
    or by reference), in per_item mode only (P4S-25). All are ``request.validation``."""
    if result.status == "limit_hit":
        return  # M9 ignores its outputs and errors and ends the run timed_out
    for port, items in result.outputs.items():
        if isinstance(items, list) and (
            port_inline_bytes(items) > assignment.item_reference_threshold_bytes
        ):
            raise _error("request.validation", port=port, reason="inline_over_threshold")
    if not result.item_errors:
        return
    if assignment.mode != "per_item":
        raise _error("request.validation", reason="item_errors_outside_per_item")
    items = assignment.items
    count = len(items) if isinstance(items, list) else items.count
    if any(e.item_index is None or not 0 <= e.item_index < count for e in result.item_errors):
        raise _error("request.validation", reason="item_index_out_of_range")


def _trigger_reference(
    trigger_id: str, firing_key: str, source_node_id: str | None
) -> dict[str, str]:
    """Section 1's trigger reference: ``node_id`` only when the trigger names a node, so the map
    stays ``dict[str, str]`` (oaf-orchestrator#104)."""
    reference = {"kind": "trigger", "id": trigger_id, "firing_key": firing_key}
    if source_node_id is not None:
        reference["node_id"] = source_node_id
    return reference


def _record_host(hosts: list[str], host: str) -> None:
    """Record ``host`` once, first seen first, at most ``MAX_RECORDED_HOSTS``."""
    if host not in hosts and len(hosts) < MAX_RECORDED_HOSTS:
        hosts.append(host)


_SUBJECT_KIND: Mapping[RunKind, str] = {
    "agent": "Agent",
    "workflow": "Workflow",
    "diagnostic": "Run",
    "system": "Run",
}


def _checked_host(host: str) -> None:
    """The request model's host rule, which a call in process skips: a plain lowercase DNS name,
    never normalised, else ``request.validation`` and no card (M09 point 7)."""
    try:
        check_host_name(host)
    except ValueError:
        raise _error("request.validation", field="host") from None
