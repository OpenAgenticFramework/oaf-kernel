# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""M09 Orchestrator: the section 2 value types, the shared pins and the box-reportable event types.

Source: ``docs/architecture/contracts/M09-orchestrator.md`` in the glue repository, section 2
*Models* with the field lists ruled 2026-11-03 (run-ahead), section 1 ``pending_actions`` and
section 4 *Box-reportable types*; then the section 2 Protocols and the internal-operation
declaration ``OrchestratorInternalV1`` (section 2 *The internal-operation declaration*, ruled
2026-11-03 (run-ahead), oaf-kernel#20 and its review round 1).

``BoxState`` and ``PackagePin`` are defined here and only here: M10 and phase 3 import them.
``ToolPin`` is ``oaf_kernel.definitions``'s (P3-0a, P3S-20), and ``RunEvent`` and ``EventCursor``
are ``oaf_kernel.run_events``'s; both are re-exported under their names, never redefined.
``to_definition_ref`` and ``DefinitionRef.to_version_ref`` convert between a run's
``DefinitionRef`` and the kernel's ``DefinitionVersionRef`` (glue M09 *Phase 3 start amendments*
3). No model carries a tenant id: the tenant is always the caller's credential's.
"""

import hashlib
import json
import re
from collections.abc import AsyncIterator, Iterable, Mapping
from collections.abc import Set as AbstractSet
from dataclasses import dataclass
from datetime import datetime, timedelta
from decimal import Decimal, InvalidOperation
from types import MappingProxyType
from typing import Annotated, Any, Literal, Protocol, Self, cast, get_args

from pydantic import (
    AfterValidator,
    AwareDatetime,
    BaseModel,
    ConfigDict,
    Discriminator,
    Field,
    GetJsonSchemaHandler,
    Tag,
    ValidationError,
    WithJsonSchema,
    field_validator,
    model_validator,
)
from pydantic.json_schema import JsonSchemaValue
from pydantic_core import CoreSchema

from oaf_kernel.context import Actor, TenantContext
from oaf_kernel.contracts.m01_identity import ActionSpec, OperationReads
from oaf_kernel.contracts.m06_agents import ChangedElement, check_host_name
from oaf_kernel.contracts.m08_workflows import NodeKindRef
from oaf_kernel.contracts.m11_triggers import TriggerTarget
from oaf_kernel.contracts.m18_files import FileRef
from oaf_kernel.definitions import DefinitionVersionRef, ToolPin
from oaf_kernel.events import EVENT_TYPE_PATTERN
from oaf_kernel.internal.contract import DEFAULT_MAX_BODY_BYTES, contract, operation
from oaf_kernel.pagination import DEFAULT_LIMIT, MAX_LIMIT, Page, PageParams
from oaf_kernel.redaction import REDACTED
from oaf_kernel.run_events import EventCursor, RunEvent

__all__ = [
    "CHANGE_RISK",
    "CHANGE_RISK_LIMITS",
    "CHANGE_RISK_TOOL_WRITES",
    "CHANGE_RISK_UNCLASSIFIED_TOOLS",
    "CHANGE_RISK_WRITES",
    "ChangeRisk",
    "OperationApproval",
    "classify_call",
    "classify_elements",
    "draft_write",
    "OPERATION_READS",
    "BYTES_PER_MB",
    "CodeSource",
    "DEFAULT_CODE_TIMEOUT_S",
    "DEFAULT_ITEM_REFERENCE_THRESHOLD_MB",
    "FileRef",
    "GetStepItemsRequest",
    "GetStepItemsResponse",
    "GetStepWorkRequest",
    "GetStepWorkResponse",
    "ITEMS_REF_KIND",
    "ItemsRef",
    "ItemsSummary",
    "MAX_ITEM_REFERENCE_THRESHOLD_MB",
    "MAX_STEP_TIMEOUT_S",
    "ReportStepResultRequest",
    "ResolvedSettings",
    "STEP_ERROR_CODES",
    "STEP_EXCEPTION_TYPE_MAX_LENGTH",
    "STEP_EXCEPTION_TYPE_PATTERN",
    "StepError",
    "StepErrorCode",
    "StepMode",
    "StepStatus",
    "port_inline_bytes",
    "is_step_exception_type",
    "step_exception_type",
    "LLM_CALL_STARTED_MODEL_PATTERN",
    "LLM_CALL_STARTED_PROVIDER_PATTERN",
    "LLM_CALL_STARTED_STEP_ID_PATTERN",
    "STRICT_BOX_EVENT_PAYLOADS",
    "LlmCallStartedPayload",
    "check_box_event_payload",
    "llm_call_started_names_a_pinned_model",
    "IDEMPOTENCY_KEY_PATTERN",
    "IDEMPOTENCY_KEY_TTL_S",
    "start_body_digest",
    "ANSWER_ACTION",
    "ANSWER_OPERATIONS",
    "PENDING_ACTION_READ_OPERATION",
    "STEP_ITEMS_ON_BEHALF_OF_OPERATION",
    "AnswerDecision",
    "AnswerPendingActionRequest",
    "AnswerPendingActionResponse",
    "ApprovalCall",
    "AppendEventsRequest",
    "AppendEventsResponse",
    "AwaitTriggerResponseRequest",
    "AwaitTriggerResponseResponse",
    "BOX_REPORTABLE_TYPES",
    "BeginOperationRequest",
    "BeginOperationResponse",
    "BoxReports",
    "BoxState",
    "CancelRunRequest",
    "CancelRunResponse",
    "CancelRunsOfRequest",
    "Cancelled",
    "ClaimCurrent",
    "GenerationsInUseRequest",
    "GenerationsInUseResponse",
    "ClaimIsCurrentRequest",
    "CompleteOperationRequest",
    "CompleteOperationResponse",
    "ConfirmedCall",
    "ConsumeApprovedActionRequest",
    "CreatePendingActionRequest",
    "CreatePendingActionResponse",
    "DEFAULT_MAX_ATTEMPTS",
    "DEFAULT_RETENTION_DAYS",
    "DEFAULT_RUN_CAP",
    "DEFAULT_RUN_TIME_S",
    "DefinitionRef",
    "Done",
    "ERROR_CODES",
    "EventBatch",
    "EventCursor",
    "ExportRunsForTenantRequest",
    "GetOperationRequest",
    "GetOperationResponse",
    "ListRunOperationsRequest",
    "ListRunOperationsResponse",
    "GetPendingActionRequest",
    "GetPendingActionResponse",
    "GetRunPinsRequest",
    "GetRunPinsResponse",
    "GetRunRequest",
    "GetRunResponse",
    "GetRunSettingsRequest",
    "GetRunSettingsResponse",
    "GetTriggeredRunRequest",
    "GetTriggeredRunResponse",
    "Item",
    "LEASE_SECONDS",
    "LedgerDecision",
    "LedgerEntry",
    "ListInputsRequest",
    "ListInputsResponse",
    "ListPendingActionsRequest",
    "ListPendingActionsResponse",
    "ListRunStepsRequest",
    "ListRunStepsResponse",
    "ListRunsRequest",
    "ListRunsResponse",
    "MAX_EVENT_PAYLOAD_BYTES",
    "MAX_RUN_CAP",
    "OperationIntent",
    "OperationLedger",
    "OperationOutcome",
    "OrchestratorInternalV1",
    "PackagePin",
    "ParentLink",
    "PendingAction",
    "PendingActionAnswer",
    "PendingActionCreate",
    "CATALOGUE_TARGET_KIND",
    "CATALOGUE_IMPORT_OPERATION_ID",
    "ConfirmedCatalogueImport",
    "PendingActionFilter",
    "PendingActionKind",
    "WebAccessMode",
    "WebAccessSettings",
    "HostAccessAnswer",
    "HostScope",
    "HostName",
    "MAX_RECORDED_HOSTS",
    "HOST_ACCESS_DEADLINE_S",
    "HOST_ACCESS_DEADLINE_MARGIN_S",
    "host_access_deadline",
    "AskHostRequest",
    "AskHostResponse",
    "ReportHostRefusedRequest",
    "GetWebAccessRequest",
    "GetWebAccessResponse",
    "UpdateWebAccessRequest",
    "UpdateWebAccessResponse",
    "PendingActionStatus",
    "PendingActions",
    "QueueHealth",
    "QueueHealthRequest",
    "QueueHealthResponse",
    "ReadEventsRequest",
    "ReadEventsResponse",
    "ReportBoxStateRequest",
    "Run",
    "RunCommitted",
    "RunDefinitionKindFilter",
    "RunEvent",
    "RunEventIn",
    "RunEvents",
    "RunExportBatch",
    "RunExportRecord",
    "RunFilter",
    "RunInput",
    "RunInputAck",
    "RunKind",
    "RELEASE_GENERATION_PATTERN",
    "RunPins",
    "RunSettings",
    "RunSettingsApi",
    "RunStatus",
    "RunSummary",
    "Runs",
    "SendInputRequest",
    "SendInputResponse",
    "SetDefaultRunCapRequest",
    "SetTenantRunCapRequest",
    "StartRunRequest",
    "StartRunResponse",
    "StartTriggeredRunRequest",
    "StartTriggeredRunResponse",
    "STEP_ROW_ENDED",
    "Step",
    "StepAssignment",
    "StepId",
    "StepResult",
    "StepRoute",
    "StepRowStatus",
    "StepSkipReason",
    "StepWork",
    "TRIGGER_RESPONSE_HEADER_ALLOWLIST",
    "ToolPin",
    "TriggerLimits",
    "TriggerResponse",
    "TriggeredRunRef",
    "TriggeredRuns",
    "UpdateRunSettingsRequest",
    "UpdateRunSettingsResponse",
    "allowed_response_headers",
    "approval_call",
    "canonical_args",
    "to_definition_ref",
]

_MODEL = ConfigDict(frozen=True, extra="forbid", hide_input_in_errors=True)

# ---------------------------------------------------------------- literals

RunStatus = Literal[
    "queued", "starting", "running", "waiting", "succeeded", "failed", "cancelled", "timed_out"
]
RunKind = Literal["agent", "workflow", "diagnostic", "system"]  # section 1 ``runs.kind``
DefinitionKind = Literal["agent", "workflow", "quick_agent", "diagnostic", "assistant", "system"]
BoxState = Literal["started", "exited", "lost"]  # a report to M9, not a box status
PendingActionKind = Literal[
    "tool_approval",
    "workflow_approval",
    "form",
    "assistant_change",
    "unknown_outcome",
    # OpenAgenticFramework#55: may the run open a site it found itself. Made only by ``ask_host``.
    "host_access",
]
PendingActionStatus = Literal["open", "approved", "rejected", "expired", "cancelled"]
DeadlineOutcome = Literal["reject", "approve", "fail_run"]
CreatedByKind = Literal["run", "session", "api_key", "delegation"]
#: ``setting``: an assistant run's ``assistant_change`` answered by the workspace's *act without
#: asking* setting at creation (amended 2026-11-27, OpenAgenticFramework#572).
AnsweredByKind = Literal["session", "api_key", "delegation", "approval_link", "deadline", "setting"]
AnswerDecision = Literal["approve", "reject", "submit"]  # ``PendingActionAnswer.decision``
#: An ``operation_ledger`` row's state.
#:
#: **``intended`` is NOT proof that the call never ran** (oaf-kernel#253). There is no durable
#: dispatch boundary between ``beginOperation`` and ``completeOperation``: a box that is killed
#: after handing the call to its runner and before reporting leaves a row still reading
#: ``intended``, and no transition exists that would have recorded otherwise. An earlier draft of
#: this comment promised the opposite, which would have been a guarantee no implementation could
#: keep.
#:
#: So a resumed box may **not** read any state as "this index holds no effect", and must not skip
#: an index on that basis. What it may safely do is take its next index past every index the ledger
#: holds -- ``listRunOperations`` is for exactly that, and it needs no reasoning about effects.
#:
#: What the states do mean:
#:
#: * ``intended`` -- recorded. The call may or may not have been dispatched.
#: * ``outcome_unknown`` -- dispatched, and the outcome could not be read. The honest state for a
#:   lost result, and the one M9 reconciles or asks a human about. An engine that dispatched and
#:   cannot determine the outcome reports this rather than leaving the row untouched.
#: * ``succeeded`` / ``failed`` -- the outcome is known.
#: * ``reconciled`` -- M9 established what happened after the fact.
#:
#: A durable dispatch boundary would make the skip decidable, and it is not in this contract. If one
#: is ever wanted, it is a new transition, not a reading of these five.
LedgerState = Literal["intended", "succeeded", "failed", "outcome_unknown", "reconciled"]
LedgerAction = Literal[
    "proceed", "return_result", "reconcile", "await_approval", "rejected", "refused_stale"
]

# Section 4: accepted on ``appendRunEvents`` from the run's own credential; anything else is
# ``run.event_type_invalid``. M9 decides every transition itself.
BOX_REPORTABLE_TYPES: frozenset[str] = frozenset(
    {
        "run.engine.started",
        "run.log.appended",
        "run.output.produced",
        "run.engine.finished",
        "run.engine.failed",
        # Amended 2026-11-18 (oaf-kernel#176): sent before every model call. Its payload has no
        # *data* field, so a summary-only run keeps it whole, and a resumed box counts its steps
        # from it.
        "run.llm_call.started",
        "run.llm_call.completed",
        "run.tool_call.started",
        "run.tool_call.completed",
        "run.progress.reported",
        "run.input.marked_untrusted",
        "run.limit.reached",
        "run.input.accepted",
    }
)

#: ``run.llm_call.started``'s payload fields (amended 2026-11-18, oaf-kernel#176 review round 1):
#: identifiers and numbers only, each shaped so free text cannot pass. A box can send this event
#: on every run, summary-only included, so nothing that could hold a prompt or a secret may ride on
#: it: M9 refuses any other field, and any value outside these shapes, with ``request.validation``.
#: **A pattern cannot tell a model id from a secret** (review round 2), so M9 also admits the event
#: only when ``(provider, requested_model)`` is a model the run's frozen definition pins (its model
#: or its fallback list) and ``fallback_of``, when present, is one of those model names
#: (``llm_call_started_names_a_pinned_model``). Only platform-known ids are ever stored.
LLM_CALL_STARTED_PROVIDER_PATTERN = r"^[a-z]{2,8}_[A-Za-z0-9_]{1,64}$"
LLM_CALL_STARTED_MODEL_PATTERN = r"^[A-Za-z0-9][A-Za-z0-9._:/@+-]{0,199}$"
LLM_CALL_STARTED_STEP_ID_PATTERN = r"^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$"


class LlmCallStartedPayload(BaseModel):
    """What a box may put in ``run.llm_call.started`` (M9 adds ``run_id`` itself): the provider
    id, the model asked for, the model it is a fallback of, the step id and the engine's step
    number. Strict, closed, every string pattern-bound."""

    model_config = ConfigDict(frozen=True, extra="forbid", strict=True, hide_input_in_errors=True)

    provider: str = Field(pattern=LLM_CALL_STARTED_PROVIDER_PATTERN)
    requested_model: str = Field(pattern=LLM_CALL_STARTED_MODEL_PATTERN)
    fallback_of: str | None = Field(default=None, pattern=LLM_CALL_STARTED_MODEL_PATTERN)
    step_id: str | None = Field(default=None, pattern=LLM_CALL_STARTED_STEP_ID_PATTERN)
    step: int | None = Field(default=None, ge=1)


#: Box-reportable types whose payload M9 checks against a closed schema before storing it.
STRICT_BOX_EVENT_PAYLOADS: Mapping[str, type[BaseModel]] = MappingProxyType(
    {"run.llm_call.started": LlmCallStartedPayload}
)


def check_box_event_payload(event_type: str, payload: Mapping[str, Any]) -> int:
    """How many problems ``event_type``'s closed schema finds in ``payload``: 0 when it passes or
    the type has no closed schema. A count, never the field names or values (review round 2): an
    unexpected field's **name** can carry text as well as its value can."""
    schema = STRICT_BOX_EVENT_PAYLOADS.get(event_type)
    if schema is None:
        return 0
    try:
        schema.model_validate(dict(payload))
    except ValidationError as invalid:
        return max(1, invalid.error_count())
    return 0


def llm_call_started_names_a_pinned_model(
    payload: Mapping[str, Any], pinned_models: AbstractSet[tuple[str, str]]
) -> bool:
    """Review round 2: ``(provider, requested_model)`` is one of the run's pinned
    ``(provider_id, model_name)`` pairs (the frozen definition's model and fallback list, M06
    ``pinned_models``), and ``fallback_of``, when present, is one of their model names. A run that
    pins no model admits none."""
    pair = (payload.get("provider"), payload.get("requested_model"))
    if pair not in pinned_models:
        return False
    fallback_of = payload.get("fallback_of")
    return fallback_of is None or fallback_of in {name for _, name in pinned_models}


# Section 5 *Errors*: every M09 code with the status of its row, so the implementation, the fake
# and the suite read one table rather than each repeating a number. The kernel codes the section
# also lists (``auth.unauthenticated``, ``auth.forbidden``, ``request.validation``,
# ``request.bad_id``, ``request.bad_cursor``) are not M09's and are not here.
ERROR_CODES: dict[str, int] = {
    "run.not_found": 404,
    "run.not_cancellable": 409,
    "run.definition_not_found": 404,
    "run.definition_not_published": 409,
    "run.child_not_pinned": 403,
    "run.bundle_check_failed": 409,
    "run.trigger_limit_reached": 429,
    "run.not_long_lived": 409,
    "run.not_accepting_input": 409,
    "run.ended": 409,
    "run.event_type_invalid": 400,
    "run.event_too_large": 413,
    "run.event_cursor_invalid": 400,
    "run.step_not_found": 404,
    "run.data_not_kept": 409,
    "run_operation.not_found": 404,
    "run_operation.stale_fencing": 409,
    "run_operation.intent_mismatch": 409,
    "run_operation.already_completed": 409,
    "pending_action.not_found": 404,
    "pending_action.already_answered": 409,
    "pending_action.self_answer": 403,
    "pending_action.expired": 409,
    "pending_action.form_invalid": 422,
    "pending_action.not_approved": 403,
    "pending_action.already_used": 409,
    "pending_action.kind_not_allowed": 403,
    "pending_action.run_not_waitable": 409,
    "pending_action.deadline_invalid": 400,
    "pending_action.deadline_outcome_not_allowed": 403,
    "pending_action.changed_since_approval": 409,
    # OpenAgenticFramework#55: host_scope set on anything but approving a host_access card.
    "pending_action.host_scope_invalid": 422,
    "run_settings.retention_out_of_range": 400,
    "run_settings.cap_out_of_range": 400,
    # Slices 3 and 4 (S30-8): ``startRun``'s replay-safe key and the one-run-per-thread lock.
    "run.idempotency_conflict": 409,
    "thread.busy": 409,
}

#: S30-3: ``startRun``'s optional ``Idempotency-Key`` is 1 to 200 characters of
#: ``[A-Za-z0-9._:-]`` (``request.validation`` otherwise); kept 24 hours per caller and tenant.
IDEMPOTENCY_KEY_PATTERN = re.compile(r"[A-Za-z0-9._:-]{1,200}")
IDEMPOTENCY_KEY_TTL_S = 24 * 3600


def start_body_digest(body: Mapping[str, Any]) -> str:
    """The ``body_digest`` a ``startRun`` replay is compared on (S30-3): the SHA-256, hex, of the
    body's canonical JSON — keys sorted at every level, separators ``,`` and ``:`` with no
    whitespace, non-ASCII kept as UTF-8. The same key with a different digest is
    ``run.idempotency_conflict``.

    **Only M09 computes and compares it**: the digest is written to and read from M09's own
    ``run_idempotency`` table, so one service and this one encoder produce every value it is
    compared with. It is canonical anyway, so a change of encoder elsewhere cannot split a replay
    from its first request. ``ValueError`` for a body holding ``NaN`` or an infinity, which have no
    JSON form (and no ``startRun`` body can carry, since the request parser refuses them)."""
    canonical = json.dumps(
        body, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


# Section 2 *Phase 2 values*: the numbers the engine and the fake both hold to.
MAX_EVENT_PAYLOAD_BYTES = 65536
DEFAULT_RETENTION_DAYS = 30
DEFAULT_RUN_CAP = 10
MAX_RUN_CAP = 1000
DEFAULT_MAX_ATTEMPTS = 3
LEASE_SECONDS = 30
DEFAULT_RUN_TIME_S = 3600

# ---------------------------------------------------------------- step work (phase 4)
#
# Section 2 *Step work* (finished at phase 4 start, P4S-18): what the workflow box's step executor
# is given and what it reports. They replace the phase 2 ``extra="allow"`` placeholders.

# The item-reference threshold (P4S-17): a tenant setting in MiB, default 10, installation
# maximum 100; a port list over it travels as an ``ItemsRef``, never inline.
DEFAULT_ITEM_REFERENCE_THRESHOLD_MB = 10
MAX_ITEM_REFERENCE_THRESHOLD_MB = 100
BYTES_PER_MB = 1_048_576
# Code-node timeout per invocation (P4S-20); every other box step is 300 s per item.
DEFAULT_CODE_TIMEOUT_S = 30
MAX_STEP_TIMEOUT_S = 300

Item = dict[str, Any]  # one JSON object (6.8)

StepMode = Literal["per_item", "all_items"]
StepStatus = Literal["succeeded", "failed", "limit_hit"]
StepErrorCode = Literal[
    "step.timeout",
    "step.process_limit",
    "step.code_error",
    "step.tool_error",
    "step.output_too_large",
    "step.file_unreadable",
]
# Section 2 *Step error keys*: platform text in the kernel catalogue, ``en`` and ``es``.
STEP_ERROR_CODES: tuple[StepErrorCode, ...] = get_args(StepErrorCode)


#: ``ItemsRef``'s tag. ``resolved_settings`` may be a reference or one shared settings dict, and
#: both are JSON objects, so the reference carries a tag rather than being recognised by its key
#: set (oaf-kernel#198, reported by oaf-box#31). The tag defaults, so it is additive: every
#: existing construction and every stored payload without it still validates.
ITEMS_REF_KIND: Literal["items_ref"] = "items_ref"


class ItemsRef(BaseModel):
    """A list of items stored as JSON Lines through M18, owner kind ``run`` (P4S-18)."""

    model_config = _MODEL

    kind: Literal["items_ref"] = ITEMS_REF_KIND
    file_id: str
    count: int = Field(ge=0)
    size_bytes: int = Field(ge=0)


def _resolved_settings_tag(value: Any) -> str | None:
    """Which arm of ``ResolvedSettings`` a value is, by tag and never by key set.

    A JSON object is a reference when, and only when, it carries ``ItemsRef``'s tag; one that
    carries the tag and is not a valid reference is refused rather than read as settings, so the
    failure is loud instead of a dict a consumer has to guess about.

    Anything else iterable is the per-item arm, whether or not a list: the untagged union took a
    tuple, a generator, a ``deque`` and a view and coerced each to a list, and tagging the field
    must not narrow what it accepts, only what it keeps. Which of them is really a list of
    settings stays pydantic's answer, not this function's -- a tag names an arm, it does not
    validate. ``str`` and ``bytes`` are iterable and are neither arm.
    """
    if isinstance(value, ItemsRef):
        return ITEMS_REF_KIND
    if isinstance(value, Mapping):
        return ITEMS_REF_KIND if value.get("kind") == ITEMS_REF_KIND else "shared"
    if isinstance(value, Iterable) and not isinstance(value, str | bytes):
        return "per_item"
    return None


#: The shared-settings arm, as an open JSON object that is not a tagged reference. A tagged
#: discriminator makes pydantic emit ``oneOf``, which demands exactly one matching branch, and a
#: reference matches a bare open object too; saying so here keeps the published schema from
#: rejecting every valid ``ItemsRef`` and sending a consumer back to guessing from key sets.
_SHARED_SETTINGS_SCHEMA = {
    "type": "object",
    "additionalProperties": True,
    "not": {"properties": {"kind": {"const": ITEMS_REF_KIND}}, "required": ["kind"]},
}


@dataclass(frozen=True)
class _TagRequiredInSchema:
    """Publish ``kind`` as required **on one union arm**, though validating without it succeeds.

    The other half of the ``oneOf`` above. The tag defaults, so pydantic leaves it out of
    ``ItemsRef``'s ``required``, and a reference body *without* the tag then satisfies both the
    shared-settings arm and this one -- two matches, which ``oneOf`` refuses. Saying required here
    is what the discriminator already does: it sends an untagged object to the shared arm and
    never here, so this arm is only ever reached with the tag present.

    It constrains the arm and not ``ItemsRef``, because the same model also travels in
    ``StepAssignment.items`` and ``StepResult.outputs``, plain unions where an object is a
    reference whether or not it carries the tag. Requiring it on the model made those two publish
    a schema that rejected a reference written before the tag, which their validators accept --
    the same defect this exists to prevent, one field over.

    ``allOf`` wraps whatever reference the handler produced rather than naming ``#/$defs/ItemsRef``,
    so the arm still points at the one definition under any ``ref_template``, OpenAPI's included.
    """

    def __get_pydantic_json_schema__(
        self, core_schema: CoreSchema, handler: GetJsonSchemaHandler
    ) -> JsonSchemaValue:
        return {"allOf": [handler(core_schema)], "required": ["kind"]}


#: Every expression in a node's settings already evaluated by M9: a list aligned with ``items``
#: when any setting is a per-item expression, one dict otherwise, an ``ItemsRef`` when ``items``
#: is one (P4S-25). Tagged so the third arm survives a JSON round trip as an ``ItemsRef``.
ResolvedSettings = Annotated[
    Annotated[list[dict[str, Any]], Tag("per_item")]
    | Annotated[dict[str, Any], Tag("shared"), WithJsonSchema(_SHARED_SETTINGS_SCHEMA)]
    | Annotated[ItemsRef, Tag(ITEMS_REF_KIND), _TagRequiredInSchema()],
    Discriminator(_resolved_settings_tag),
]


class CodeSource(BaseModel):
    """A ``data.code`` node's source, stored and forwarded by M9 and never run by it (ADR 0004)."""

    model_config = _MODEL

    language: Literal["python3.12"] = "python3.12"
    # ``def run(item: dict) -> dict | list[dict] | None`` in per_item mode,
    # ``def run(items: list[dict]) -> list[dict]`` in all_items mode.
    source: str


class StepRoute(BaseModel):
    """One broker route a step is given: the name the box calls it by, the address it stands for,
    and the connection it belongs to (M09 *Amendments (2026-11-29, OpenAgenticFramework#671)* item
    1).

    M9's own model, not M05's ``RouteSpec`` and not M07's ``BoxRoute``: ``BoxRoute`` imports M9, so
    M9 cannot name it, and a ``RouteSpec`` carries the secret handle and the allowlist, which a
    step is never given. **Names and broker addresses only.**
    """

    model_config = _MODEL

    #: ``<connection_id>.<template>``, as ``M05.route_specs`` names a spec and M10 matches it.
    route: str = Field(min_length=1)
    base_url: str = Field(min_length=1)
    connection_id: str = Field(min_length=1)

    @model_validator(mode="after")
    def _the_route_is_named_for_its_connection(self) -> Self:
        if not self.route.startswith(f"{self.connection_id}."):
            raise ValueError("a route is named <connection_id>.<template>")
        return self


class StepAssignment(BaseModel):
    """One box step: one activation of one node over its items (section 2 *Step work*).

    ``routes`` (M09 *Amendments (2026-11-29, OpenAgenticFramework#671)* item 1) are the box routes
    of **the node's own ``connection_id``** and no other, so a step that names one connection can
    reach no other connection's address.

    **That guarantee is M9's, and this model cannot check it.** The contract gives
    ``StepAssignment`` exactly two new fields, ``tool`` and ``routes``, and no field naming the
    node's connection -- so nothing here knows which connection the node chose. Only M9 holds both
    the frozen node and the route specs, so **M9 is where the routes are bound to the node's own
    connection** (``oaf-orchestrator``'s interpreter, as it builds the assignment). The validator
    below therefore checks only what this model can see: that the routes belong to **one same**
    connection, and that a step with no tool carries none. A route set belonging consistently to
    some *other* connection validates here; see
    ``test_the_model_cannot_see_whose_connection_the_routes_are``, which pins that boundary rather
    than leaving the next reader to assume it is covered.

    **It is left out of a dump when it is empty.** This model forbids an unknown key, so a box on a
    kernel from before the field would refuse every assignment carrying ``"routes": []`` -- data
    steps included, which have nothing to do with connections. Omitted when empty, only a step that
    names a connection carries the key, and such a step fails on an older box today anyway
    (``no_tool_pinned``). Rollout order therefore: this kernel, then oaf-box, then
    oaf-orchestrator.
    """

    model_config = _MODEL

    step_id: str  # stp_…
    node_id: str
    node_kind: NodeKindRef  # M08's
    mode: StepMode
    items: list[Item] | ItemsRef  # by reference when over the threshold
    resolved_settings: ResolvedSettings
    tool: ToolPin | None  # tool.call, output.webhook, output.message
    code: CodeSource | None  # data.code
    attempt: int = Field(ge=1)  # 1 for the first, +1 per retry
    timeout_s: int = Field(ge=1, le=MAX_STEP_TIMEOUT_S)
    item_reference_threshold_bytes: int = Field(ge=1)
    #: ``exclude_if``, so an empty list is left out of **both** dumps, JSON and Python, and the
    #: published serialization schema still describes the field. A whole-model serializer would
    #: drop the key too, but it also replaces that schema with a bare open object.
    routes: list[StepRoute] = Field(default_factory=list, exclude_if=lambda v: not v)

    @model_validator(mode="after")
    def _routes_are_one_connections_and_need_a_tool(self) -> Self:
        """Internal consistency only: the routes belong to one same connection, and a node with no
        tool pin has no connection to route to.

        **It deliberately does not claim the connection is the node's.** This model carries no
        field naming the node's connection, so that is unknowable here; M9 binds it (see the class
        docstring). The message says *one same connection*, not *the node's*, because a guard whose
        message overstates what it verified is worse than no guard -- the next reader stops
        looking.
        """
        if not self.routes:
            return self
        if self.tool is None:
            raise ValueError("only a step with a tool carries routes")
        if len({route.connection_id for route in self.routes}) != 1:
            raise ValueError("every route of a step names one same connection")
        return self


#: ``StepError.details["exception_type"]`` on a ``step.code_error`` (oaf-kernel#52): the exception
#: class name only, bare (``KeyError``) or module-qualified (``json.decoder.JSONDecodeError``).
STEP_EXCEPTION_TYPE_PATTERN = r"^[A-Za-z_][A-Za-z0-9_]*(\.[A-Za-z_][A-Za-z0-9_]*)*$"
#: The longest ``exception_type`` a producer sends or a consumer reads.
STEP_EXCEPTION_TYPE_MAX_LENGTH = 128
_STEP_EXCEPTION_TYPE = re.compile(STEP_EXCEPTION_TYPE_PATTERN)


class StepError(BaseModel):
    """One step failure (section 2 *Step work*).

    ``details["exception_type"]`` (oaf-kernel#52): on a ``step.code_error`` only, the class name
    of the exception the code raised (``KeyError``, or dotted like
    ``json.decoder.JSONDecodeError``), never its message or traceback; at most
    ``STEP_EXCEPTION_TYPE_MAX_LENGTH`` characters matching ``STEP_EXCEPTION_TYPE_PATTERN``.
    Omitted otherwise, and for every other code. Optional: a consumer reads it with
    ``step_exception_type``, which applies the same check.

    Producer rule: code can define an exception class under any name, a secret included, so a
    producer sends the name only for a built-in class (bare) or a class from a short list of
    standard-library modules (module-qualified), verified by class identity, never by name. A
    user-defined or third-party class is reported by its first verified base
    (``ParseError(ValueError)`` is sent as ``ValueError``); when no base verifies, the key is
    omitted. The pattern is only a shape check: a consumer must still validate, and cannot tell a
    verified name from an arbitrary one.
    """

    model_config = _MODEL

    code: StepErrorCode
    message: str  # platform text; never data in a summary-only run
    item_index: int | None  # None for all_items mode
    details: dict[str, Any] = Field(default_factory=dict)


def is_step_exception_type(value: object) -> bool:
    """Whether ``value`` may be sent as ``StepError.details["exception_type"]``: a string of at
    most ``STEP_EXCEPTION_TYPE_MAX_LENGTH`` characters matching ``STEP_EXCEPTION_TYPE_PATTERN``.
    A producer that has nothing passing this omits the key."""
    return (
        isinstance(value, str)
        and len(value) <= STEP_EXCEPTION_TYPE_MAX_LENGTH
        and _STEP_EXCEPTION_TYPE.fullmatch(value) is not None
    )


def step_exception_type(error: StepError) -> str | None:
    """The exception class name a failed code step carries, or None: when the code is not
    ``step.code_error``, or the key is absent or fails ``is_step_exception_type``."""
    if error.code != "step.code_error":
        return None
    value = error.details.get("exception_type")
    return value if is_step_exception_type(value) else None


class StepResult(BaseModel):
    """What the step executor reports for one step. ``outputs`` hold the items that succeeded, in
    input order; in per_item mode each failed item is one ``item_errors`` entry, so an item is in
    exactly one of the two (P4S-25)."""

    model_config = _MODEL

    status: StepStatus
    outputs: dict[str, list[Item] | ItemsRef]  # port name -> items; empty on failure
    error: StepError | None  # set when status is "failed"
    item_errors: list[StepError] = Field(default_factory=list)
    duration_ms: int = Field(ge=0)
    tokens: int | None  # None: the step called no model

    @model_validator(mode="after")
    def _what_a_result_means(self) -> Self:
        """Section 2 *What a result means* (P4S-25): ``succeeded`` carries no error; ``failed``
        is either a whole-step ``error`` with empty outputs or per-item ``item_errors``, each
        naming one item once; ``limit_hit``'s outputs and errors are ignored by M9."""
        if self.status == "succeeded" and (self.error is not None or self.item_errors):
            raise ValueError("a succeeded step carries no error and no item_errors")
        if self.status == "failed":
            if (self.error is None) == (not self.item_errors):
                raise ValueError("a failed step sets exactly one of error and item_errors")
            if self.error is not None and any(self.outputs.values()):
                raise ValueError("a whole-step error leaves the outputs empty")
        if self.status == "limit_hit":
            return self
        indexes = [e.item_index for e in self.item_errors]
        if any(i is None for i in indexes):
            raise ValueError("every item error names its item_index")
        if len(set(indexes)) != len(indexes):
            raise ValueError("an item has at most one entry in item_errors")
        return self


# ---------------------------------------------------------------- step rows (listRunSteps)
#
# Section 2 *Models*, amended 2026-11-19 (glue#356, round 1: ``seq`` and ``parent_step_id``;
# oaf-kernel#223): one row of ``listRunSteps``. The per-row rules the contract states are checked
# here; the cross-row ones (``seq`` assigned at insert and never changed, a parent that is a node
# row of the same run, ``node_finished`` meaning every activation ended) are the implementation's.

StepId = str  # a step row's id
StepRowStatus = Literal[
    "queued", "running", "waiting", "succeeded", "failed", "skipped", "cancelled"
]
StepSkipReason = Literal["no_items", "branch_not_taken", "upstream_skipped", "already_responded"]
#: The statuses of a row that has ended: only these carry ``ended_at``, ``outputs`` or
#: ``node_finished``.
STEP_ROW_ENDED: frozenset[str] = frozenset({"succeeded", "failed", "skipped", "cancelled"})


class ItemsSummary(BaseModel):
    """One port's output on a ``Step`` row: how many items, and the items inline or, over the
    item-reference threshold, by reference (the same rule as ``StepResult.outputs``)."""

    model_config = _MODEL

    count: int = Field(ge=0)
    items: list[Item] | ItemsRef


class Step(BaseModel):
    """One row of ``listRunSteps`` (``Page[Step]``). ``item_index=None`` is the node row (one per
    node per attempt); an integer is that item's row, and names its node row in
    ``parent_step_id``. ``node_id`` is ``None`` for an agent run's engine steps."""

    model_config = _MODEL

    id: StepId
    run_id: str
    seq: int = Field(ge=1)  # per-run position, assigned once at insert, never changed
    node_id: str | None
    parent_step_id: StepId | None
    item_index: int | None = Field(ge=0)
    attempt: int = Field(ge=1)
    status: StepRowStatus
    node_finished: bool
    port: str | None
    outputs: dict[str, ItemsSummary | FileRef] | None  # None when summary-only or not ended
    skip_reason: StepSkipReason | None
    started_at: AwareDatetime | None
    ended_at: AwareDatetime | None

    @model_validator(mode="after")
    def _what_a_row_says(self) -> Self:
        """Section 2's per-row rules for ``Step`` (glue#356)."""
        node_row = self.item_index is None
        if node_row and self.parent_step_id is not None:
            raise ValueError("a node row has no parent_step_id")
        if not node_row and self.parent_step_id is None:
            raise ValueError("an item row names its node row in parent_step_id")
        if self.parent_step_id is not None and self.parent_step_id == self.id:
            raise ValueError("a row is not its own parent")
        ended = self.status in STEP_ROW_ENDED
        if self.node_finished and (not node_row or not ended):
            raise ValueError("node_finished is set only on a node row that has ended")
        if self.skip_reason is not None and self.status != "skipped":
            raise ValueError("skip_reason is set only when status is skipped")
        if self.status == "queued" and self.started_at is not None:
            raise ValueError("a queued row has not started")
        if not ended and self.ended_at is not None:
            raise ValueError("ended_at is set only on a row that has ended")
        if not ended and self.outputs is not None:
            raise ValueError("a row that has not ended has no outputs")
        return self


def port_inline_bytes(items: list[Item]) -> int:
    """The size the threshold is measured on: the list as compact UTF-8 JSON (section 2 *Step
    work* rules)."""
    return len(
        json.dumps(items, separators=(",", ":"), ensure_ascii=False, allow_nan=False).encode()
    )


# ---------------------------------------------------------------- shared pins


class PackagePin(BaseModel):
    model_config = _MODEL

    package: str
    version: str
    identity_digest: str | None


# ---------------------------------------------------------------- runs


class DefinitionRef(BaseModel):
    """What a run runs. A published run names ``version``; a test run names an immutable test
    snapshot of a draft instead (``version=None``, ``test_snapshot_id``, ``test=True``).

    Phase 3, additive (plan Gap 10, P3S-17): ``startRun`` may omit ``version`` for ``kind="agent"``;
    M9 resolves it to ``M06.current_published`` at queue time and stores the resolved version, so a
    stored run always names one."""

    model_config = _MODEL

    kind: DefinitionKind
    id: str
    version: int | None = Field(default=None, ge=1)
    test_snapshot_id: str | None = None
    node_id: str | None = None
    system_task: Literal["knowledge_ingestion"] | None = None

    @model_validator(mode="after")
    def _names_a_version_or_a_snapshot(self) -> Self:
        if self.version is None and self.test_snapshot_id is None and self.kind != "agent":
            raise ValueError("version is required for a published run")
        return self

    def to_version_ref(self) -> DefinitionVersionRef:
        """The pinned version this reference names. Raises ``ValueError`` for a test snapshot, a
        reference with no version, or a kind with no published versions (``quick_agent``,
        ``diagnostic``, ``assistant``, ``system``)."""
        if self.kind not in ("agent", "workflow"):
            raise ValueError(f"a {self.kind!r} definition has no published version to pin")
        if self.version is None or self.test_snapshot_id is not None:
            raise ValueError("only a published version converts to a DefinitionVersionRef")
        return DefinitionVersionRef(kind=self.kind, id=self.id, version=self.version)


def to_definition_ref(ref: DefinitionVersionRef, *, node_id: str | None = None) -> DefinitionRef:
    """The ``DefinitionRef`` a run of the pinned version ``ref`` carries (P3S-20)."""
    return DefinitionRef(kind=ref.kind, id=ref.id, version=ref.version, node_id=node_id)


class ParentLink(BaseModel):
    model_config = _MODEL

    run_id: str
    awaited: bool
    node_id: str | None = None


class StartRunRequest(BaseModel):
    model_config = _MODEL

    definition: DefinitionRef
    #: Amended 2026-11-27 (OpenAgenticFramework#593): an omitted input is ``{}``, which an agent
    #: that declares no ``input_schema`` may be run with.
    input: dict[str, Any] = Field(default_factory=dict)
    test: bool = False
    parent: ParentLink | None = None
    thread_key: str | None = None
    conversation_id: str | None = None
    idempotency_key: str
    #: Slices 3 and 4 (S30-3): the caller says the input holds outside text. M9 inserts the run
    #: with ``untrusted_input_seen = true`` and records ``run.input.marked_untrusted``; a caller can
    #: raise the flag, never lower it. Additive.
    untrusted_input: bool = False

    @model_validator(mode="after")
    def _snapshot_only_for_a_test(self) -> Self:
        if self.definition.test_snapshot_id is not None and not self.test:
            raise ValueError("a test snapshot is run only with test=True")
        return self


# ------------------------------------------------------- web access (OpenAgenticFramework#55)

#: The workspace's web access mode. A workspace with no saved value reads ``ask`` (amended
#: 2026-12-21, OpenAgenticFramework#176): M9 never hears of a workspace being created, so the
#: implementation writes ``listed_only`` for every workspace that existed before the change and
#: a missing value is a new one. ``WebAccessSettings``' own default stays ``listed_only``, so a
#: body that names no mode never widens access.
WebAccessMode = Literal["any_public", "ask", "listed_only", "none"]
#: ``ask_host``'s answer.
HostAccessAnswer = Literal["pending", "allowed", "denied"]
#: Approving a ``host_access`` card: for this run, or a grant on the agent (M06).
HostScope = Literal["once", "always"]
#: ``Run.refused_hosts`` and ``Run.denied_hosts`` keep at most this many hosts each.
MAX_RECORDED_HOSTS = 64
#: A ``host_access`` card's deadline: this long, or the run's remaining time less the margin.
HOST_ACCESS_DEADLINE_S = 600
HOST_ACCESS_DEADLINE_MARGIN_S = 60


def host_access_deadline(now: datetime, run_deadline: datetime | None) -> datetime:
    """A ``host_access`` card's deadline: ``HOST_ACCESS_DEADLINE_S`` from ``now``, or
    ``HOST_ACCESS_DEADLINE_MARGIN_S`` before the run's own deadline, whichever is sooner, and never
    before ``now`` (a run with under a minute left gets a card that resolves as a deny at once)."""
    deadline = now + timedelta(seconds=HOST_ACCESS_DEADLINE_S)
    if run_deadline is not None:
        deadline = min(deadline, run_deadline - timedelta(seconds=HOST_ACCESS_DEADLINE_MARGIN_S))
    return max(deadline, now)


#: A host a box names: a plain lowercase DNS name, M06's ``allowed_hosts`` rule, never normalised.
HostName = Annotated[str, AfterValidator(check_host_name)]


class WebAccessSettings(BaseModel):
    """The workspace's web access setting. Its own setting, not a ``RunSettings`` field, so a
    client that does not know it can never change it."""

    model_config = _MODEL

    mode: WebAccessMode = "listed_only"


class AskHostRequest(BaseModel):
    """``ask_host`` (OpenAgenticFramework#55): may the run reach ``host``."""

    model_config = _MODEL

    run_id: str
    fencing: int = Field(ge=1)
    host: HostName


class AskHostResponse(BaseModel):
    model_config = _MODEL

    answer: HostAccessAnswer
    action_id: str | None  # the run's card for the host; None when no card was made


class ReportHostRefusedRequest(BaseModel):
    """``report_host_refused`` (OpenAgenticFramework#55): the broker refused ``host``."""

    model_config = _MODEL

    run_id: str
    fencing: int = Field(ge=1)
    host: HostName


class Run(BaseModel):
    model_config = _MODEL

    id: str
    kind: RunKind
    definition: DefinitionRef
    status: RunStatus
    status_reason: str | None
    failed_step: str | None
    limit_hit: str | None
    parent_run_id: str | None
    root_run_id: str
    awaited: bool
    # Section 1's trigger reference: ``kind``, ``id`` and ``firing_key``, plus ``node_id`` when the
    # trigger names a workflow trigger node (oaf-orchestrator#104); None when not triggered.
    trigger: dict[str, str] | None
    started_by: Actor
    test: bool
    summary_only: bool
    long_lived: bool
    untrusted_input_seen: bool
    input: dict[str, Any] | None  # None when summary-only
    output: dict[str, Any] | None  # None when summary-only or not ended
    data_kept: bool
    started_at: AwareDatetime | None
    ended_at: AwareDatetime | None
    #: Slices 3 and 4 (S30-2): the M06 thread the run continues, or ``None``. Additive.
    thread_id: str | None = Field(default=None, min_length=1)
    #: OpenAgenticFramework#55, additive: hosts the broker refused, and hosts whose card was denied
    #: or ran out, first seen first, each once, at most ``MAX_RECORDED_HOSTS``.
    #: Left out of a dump when empty, so a reader on an older kernel still reads the run.
    refused_hosts: tuple[str, ...] = Field(
        default=(), max_length=MAX_RECORDED_HOSTS, exclude_if=lambda v: not v
    )
    denied_hosts: tuple[str, ...] = Field(
        default=(), max_length=MAX_RECORDED_HOSTS, exclude_if=lambda v: not v
    )


#: The definition kinds ``RunFilter.definition_kind`` admits: what a person starts.
RunDefinitionKindFilter = Literal["agent", "workflow", "assistant"]


class RunFilter(BaseModel):
    """Section 3 ``listRuns`` query parameters.

    Additive: ``definition_kind`` selects runs whose ``definition.kind`` is that value (so an
    assistant run, whose run ``kind`` is ``agent``, is told apart), and ``started_by`` selects runs
    whose ``started_by.id`` is that actor id. Both default to no filter."""

    model_config = _MODEL

    agent_id: str | None = None
    workflow_id: str | None = None
    trigger_id: str | None = None
    status: RunStatus | None = None
    parent_run_id: str | None = None
    started_after: AwareDatetime | None = None
    started_before: AwareDatetime | None = None
    definition_kind: RunDefinitionKindFilter | None = None
    started_by: str | None = Field(default=None, min_length=1)


class RunSummary(BaseModel):
    """One ``listRuns`` row: the run and the values its filters select on."""

    model_config = _MODEL

    id: str
    kind: RunKind
    definition: DefinitionRef
    status: RunStatus
    trigger_id: str | None
    parent_run_id: str | None
    test: bool
    started_at: AwareDatetime | None
    ended_at: AwareDatetime | None
    #: Additive: who started the run, the same value ``getRun`` returns in ``Run.started_by``, with
    #: the same visibility (a row is listed only when the caller may see the run).
    started_by: Actor


#: A release generation's id (M05 *Amendments (2026-12-09, OpenAgenticFramework#33)*).
RELEASE_GENERATION_PATTERN = r"^sha256:[0-9a-f]{64}$"


class RunPins(BaseModel):
    model_config = _MODEL

    definition: DefinitionRef
    packages: list[PackagePin]
    #: Amended 2026-12-09 (OpenAgenticFramework#33): each key is the box the run starts
    #: (``<engine_id>@<engine version>`` for an engine box, the piece name for the workflow and
    #: diagnostic images), each value that image's digest. Empty for a run that starts no box.
    #: The values are not checked here: runs recorded before the amendment are still read.
    image_versions: dict[str, str]
    expression_language_version: str | None
    #: Amended 2026-12-09 (OpenAgenticFramework#33, ruling U6-8): the release generation the
    #: run's engine image and ``oaf`` package digests both come from. In the real store ``None``
    #: only until the run's generation is written; the kernel's fake does not record one yet. Left
    #: out of a dump when ``None``, so a reader pinned to a kernel from before the field still reads
    #: such pins.
    release_generation: str | None = Field(
        default=None, pattern=RELEASE_GENERATION_PATTERN, exclude_if=lambda value: value is None
    )


class RunInput(BaseModel):
    model_config = _MODEL

    seq: int
    payload: dict[str, Any]


class RunInputAck(BaseModel):
    model_config = _MODEL

    seq: int = Field(ge=1)


class RunSettings(BaseModel):
    model_config = _MODEL

    retention_days: int = Field(ge=1, le=365)
    # Phase 4, additive (P4S-17): out of range is ``request.validation``, never
    # ``run_settings.retention_out_of_range``.
    item_reference_threshold_mb: int = Field(
        default=DEFAULT_ITEM_REFERENCE_THRESHOLD_MB, ge=1, le=MAX_ITEM_REFERENCE_THRESHOLD_MB
    )


class QueueHealth(BaseModel):
    model_config = _MODEL

    depth: int = Field(ge=0)
    oldest_wait_s: float | None = Field(ge=0)


# ---------------------------------------------------------------- events


class RunEventIn(BaseModel):
    model_config = _MODEL

    type: str = Field(pattern=EVENT_TYPE_PATTERN)
    payload: dict[str, Any]
    schema_version: int = Field(default=1, ge=1)


class EventBatch(BaseModel):
    model_config = _MODEL

    items: list[RunEvent]
    reset: bool


# ---------------------------------------------------------------- operation ledger


def canonical_args(args: Mapping[str, Any]) -> str:
    """A call's arguments as canonical JSON: the exact text ``args_digest`` hashes."""
    return json.dumps(
        args, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False
    )


def args_digest(args: Mapping[str, Any]) -> str:
    """SHA-256 of a call's arguments as canonical JSON: the ``args_digest`` of an
    ``OperationIntent``.

    **Here because it is a contract value.** ``args_digest`` is a field of the contract, so what it
    means cannot live only in an implementation -- and the validators below need it to bind a stored
    call to the digest an approval was granted for. ``oaf-box`` carries the same four lines for the
    box's own use; the vector in ``tests/contract/test_m09_types.py`` pins the algorithm, so a drift
    in either copy fails a test rather than silently producing two different digests for one call.
    """
    return hashlib.sha256(canonical_args(args).encode("utf-8")).hexdigest()


class ProposedCall(BaseModel):
    """The call an engine is asking to make, as it would send it (oaf-orchestrator#135).

    **Why a digest was not enough.** `OperationIntent.args_digest` identifies arguments and cannot
    reproduce them, and a run waiting on a `tool_approval` has its box stopped -- so the proposed
    call lived only in that box. The next box asked the model again, got a similar call in different
    words, and the approval that had been granted belonged to a key nobody would ask about again.
    Measured across two models on glue#76: 15 rows / 15 distinct digests on one, 18 / 18 on the
    other, 22 approvals and **1** spent.

    So the engine sends the call, M9 stores it, and M9 serves it back to a resumed box, which runs
    **that** call rather than asking the model for a new one.
    """

    model_config = _MODEL

    schema_version: int = Field(ge=1)
    #: The tool's input as the model produced it. The tool id is not repeated here: the entry and
    #: the intent both carry ``tool``, and a second copy could disagree with them.
    input: dict[str, Any]


class OperationIntent(BaseModel):
    model_config = _MODEL

    run_id: str
    step_id: str
    item_index: int = Field(ge=0)
    tool: ToolPin
    fencing: int = Field(ge=1)
    args_digest: str
    #: The call this intent is for, sent so M9 can store it against the entry and serve it back to
    #: a resumed box (oaf-orchestrator#135). ``None`` from an engine that does not send it yet, and
    #: for any call whose approval is off -- nothing can strand what is never gated.
    proposed_call: ProposedCall | None = None

    @model_validator(mode="after")
    def _the_call_is_the_call_the_digest_names(self) -> "OperationIntent":
        """A sent call must hash to the digest sent with it.

        **Enforced here, not left to either side.** The digest is what an approval is granted
        against, so a call that does not hash to it is a call nobody approved. A round pointed out
        that the two fields were free to disagree, and that an approval for one input could then
        accompany another.
        """
        if self.proposed_call is not None:
            actual = args_digest(self.proposed_call.input)
            if actual != self.args_digest:
                raise ValueError(
                    "proposed_call does not hash to args_digest: an approval is granted against "
                    f"the digest, so this is a call nobody approved (digest={self.args_digest!r}, "
                    f"call hashes to {actual!r})"
                )
        return self


# ---------------------------------------------------------------- changing a published target
#
# Section 2 *Changing a target that has been published* (amended 2026-11-27,
# OpenAgenticFramework#597, owner decision: risk-based). This module owns the **one**
# classification; M06's and M08's ``classify_change`` (the gate) and their write boundary both
# apply it through ``classify_call`` below and keep no copy (the lesson of oaf-api#623, where two
# copies of who may approve drifted). Both classify a draft write: the gate turns a tool's input
# into the write it makes (``draft_write``), so the two describe the same elements.

#: The elements that ask nothing, per assistant tool: an **allowlist**. Everything not named asks,
#: so an element added later asks until a row names it, and a tool with no row (a draft-edit tool
#: added later) has an empty allowlist and asks for everything. ``max_steps``,
#: ``max_run_time_s`` and ``max_spend`` are allowlisted only when not raised
#: (``CHANGE_RISK_LIMITS``).
CHANGE_RISK: Mapping[str, frozenset[str]] = MappingProxyType(
    {
        "agents.update_draft": frozenset(
            {
                "name",
                "specialisation",
                "role",
                "purpose",
                "avatar_file_id",
                "prompt",
                "background_knowledge",
                "guidelines",
                "examples",
                "output_schema",
                "memory",
                "reasoning_strategy",
                "creativity",
                "max_tokens",
                "summary_only",
                "max_steps",
                "max_run_time_s",
                "max_spend",
            }
        ),
        "agents.add_tool": frozenset(),
        "agents.remove_tool": frozenset(),
        "workflows.add_node": frozenset(),
        "workflows.remove_node": frozenset(),
        "workflows.connect_nodes": frozenset(),
        "workflows.disconnect": frozenset(),
        "workflows.set_mapping": frozenset(),
    }
)

#: The limits ``CHANGE_RISK`` allowlists only when the new value is **not above** the current
#: draft's. ``None`` is "no limit of the agent's own", so it is above every number: removing a
#: limit is a raise.
CHANGE_RISK_LIMITS: frozenset[str] = frozenset({"max_steps", "max_run_time_s", "max_spend"})

#: The assistant tools naming a target that the gate does **not** classify: reads, the edit lock,
#: and the request tools, whose card is their own (``assistant_change``). Every other pin of an
#: assistant run whose input names an ``agent_id`` or ``workflow_id`` is classified.
CHANGE_RISK_UNCLASSIFIED_TOOLS: frozenset[str] = frozenset(
    {
        "agents.get",
        "agents.lock",
        "agents.request_test_run",
        "agents.request_publish",
        "workflows.get",
        "workflows.lock",
        "workflows.check_expression",
        "workflows.request_test_run",
        "workflows.request_publish",
        # OpenAgenticFramework#656: the triggers card is its own (M08 ``TRIGGERS_OPERATIONS``).
        "workflows.request_triggers",
    }
)

#: The draft writes a target module classifies at its write boundary, each with the row of
#: ``CHANGE_RISK`` it applies: the widest row of a tool that makes that write. ``None`` is no
#: allowlisted element: every workflow tool's row is empty.
CHANGE_RISK_WRITES: Mapping[str, str | None] = MappingProxyType(
    {"updateAgentDraft": "agents.update_draft", "updateWorkflowDraft": None}
)

#: ``run.operation.*``'s ``approval`` (section 4): why a gated call proceeded or asked.
OperationApproval = Literal[
    "safe_after_untrusted", "act_without_asking", "first_build", "change_risk"
]


def _above(new: Any, old: Any) -> bool:
    """Whether a limit's new value is above its old one; ``None`` is no limit, above every
    number. Both are compared as numbers (a draft read as JSON carries ``max_spend`` as a decimal
    string); a value that is not a number counts as a raise, so it asks."""
    if new is None:
        return old is not None
    if old is None:
        return False
    try:
        return Decimal(str(new)) > Decimal(str(old))
    except (InvalidOperation, ValueError):
        return True


def classify_elements(
    tool: str | None, changes: Mapping[str, tuple[Any, Any]]
) -> list[ChangedElement]:
    """Apply ``CHANGE_RISK`` to one call's changed elements: ``changes`` maps each element to
    ``(before, after)``, already reduced to the elements whose value differs. The answer names
    every element with the value it is changed to, sorted by name, ``risky`` when it is outside
    ``tool``'s allowlist (a tool with no row allowlists nothing) or is a limit being raised.

    The one function M06 and M08 call, at ``classify_change`` and at the write; neither keeps a
    list of its own."""
    allowed = CHANGE_RISK.get(tool, frozenset()) if tool is not None else frozenset()
    out: list[ChangedElement] = []
    for element in sorted(changes):
        before, after = changes[element]
        risky = element not in allowed or (element in CHANGE_RISK_LIMITS and _above(after, before))
        out.append(ChangedElement(element=element, value=after, risky=risky))
    return out


def _same(a: Any, b: Any) -> bool:
    return json.dumps(a, sort_keys=True, default=str) == json.dumps(b, sort_keys=True, default=str)


#: The draft write each classified assistant tool makes: the ``operationId`` its body goes to.
#: Every tool in ``CHANGE_RISK`` has one, and ``draft_write`` computes its body.
CHANGE_RISK_TOOL_WRITES: Mapping[str, str] = MappingProxyType(
    {
        "agents.update_draft": "updateAgentDraft",
        "agents.add_tool": "updateAgentDraft",
        "agents.remove_tool": "updateAgentDraft",
        "workflows.add_node": "updateWorkflowDraft",
        "workflows.remove_node": "updateWorkflowDraft",
        "workflows.connect_nodes": "updateWorkflowDraft",
        "workflows.disconnect": "updateWorkflowDraft",
        "workflows.set_mapping": "updateWorkflowDraft",
    }
)

#: The node fields ``workflows.add_node`` passes through (M08 ``Node``), beside ``id`` and ``kind``.
_NODE_FIELDS = ("settings", "mode", "position", "on_error", "always_run", "retry")
#: The vertical step of a node ``workflows.add_node`` places itself.
_NODE_ROW = 120
_TOOL_FIELDS = ("tool_id", "schema_version", "approval_off", "safe_after_untrusted")


def _copied(value: Any) -> Any:
    return json.loads(json.dumps(value, default=str))


def _draft_tools(current: Mapping[str, Any]) -> list[dict[str, Any]]:
    tools = current.get("tools") or []
    if not isinstance(tools, list) or not all(
        isinstance(t, Mapping) and isinstance(t.get("tool_id"), str) for t in tools
    ):
        raise ValueError("the draft's tools are not a list of tools with ids")
    return [{k: _copied(t[k]) for k in _TOOL_FIELDS if k in t} for t in tools]


def _draft_graph(current: Mapping[str, Any]) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    graph = current.get("graph")
    graph = graph if isinstance(graph, Mapping) else {}
    nodes, edges = graph.get("nodes") or [], graph.get("edges") or []
    if not isinstance(nodes, list) or not all(
        isinstance(n, Mapping) and isinstance(n.get("id"), str) for n in nodes
    ):
        raise ValueError("the draft's nodes have no ids")
    ports = ("from_node", "from_port", "to_node", "to_port")
    if not isinstance(edges, list) or not all(
        isinstance(e, Mapping) and all(isinstance(e.get(k), str) for k in ports) for e in edges
    ):
        raise ValueError("the draft has an incomplete edge")
    return _copied(nodes), _copied(edges)


def _edge_key(edge: Mapping[str, Any]) -> tuple[Any, Any, Any, Any]:
    return (edge.get("from_node"), edge.get("from_port"), edge.get("to_node"), edge.get("to_port"))


def _graph_write(tool: str, current: Mapping[str, Any], args: Mapping[str, Any]) -> Any:
    nodes, edges = _draft_graph(current)
    ids = {n["id"] for n in nodes}
    if tool == "workflows.add_node":
        node: dict[str, Any] = {"id": args["node_id"], "kind": args["kind"]}
        node.update({k: _copied(args[k]) for k in _NODE_FIELDS if k in args})
        node.setdefault("settings", {})
        if node["id"] in ids:
            raise ValueError("the workflow already has a node with that id")
        node.setdefault("position", {"x": 0, "y": _NODE_ROW * len(nodes)})
        return {"nodes": [*nodes, node], "edges": edges}
    if tool == "workflows.remove_node":
        kept = [n for n in nodes if n["id"] != args["node_id"]]
        if len(kept) == len(nodes):
            return None
        linked = [e for e in edges if args["node_id"] not in (e["from_node"], e["to_node"])]
        return {"nodes": kept, "edges": linked}
    if tool == "workflows.connect_nodes":
        edge: dict[str, Any] = {
            "from_node": args["from_node"],
            "from_port": args.get("from_port", "main"),
            "to_node": args["to_node"],
            "to_port": args.get("to_port", "main"),
        }
        if "mapping" in args:
            edge["mapping"] = {"fields": _copied(args["mapping"])}
        if edge["from_node"] not in ids or edge["to_node"] not in ids:
            raise ValueError("both nodes must be in the workflow")
        if any(_edge_key(e) == _edge_key(edge) for e in edges):
            return None
        return {"nodes": nodes, "edges": [*edges, edge]}
    if tool == "workflows.disconnect":
        kept = [
            e
            for e in edges
            if not (
                e["from_node"] == args["from_node"]
                and e["to_node"] == args["to_node"]
                and e["from_port"] == args.get("from_port", e["from_port"])
                and e["to_port"] == args.get("to_port", e["to_port"])
            )
        ]
        return {"nodes": nodes, "edges": kept} if len(kept) != len(edges) else None
    # workflows.set_mapping
    if ("edge" in args) == ("node_id" in args):
        raise ValueError("name an edge or a node, exactly one")
    value = _copied(args["value"])
    if "edge" in args:
        wanted = args["edge"] if isinstance(args["edge"], Mapping) else {}
        if not isinstance(value, dict):
            raise ValueError("an edge's mapping is an object of fields")
        key = (
            wanted.get("from_node"),
            wanted.get("from_port", "main"),
            wanted.get("to_node"),
            wanted.get("to_port", "main"),
        )
        found = [e for e in edges if _edge_key(e) == key]
        if not found:
            raise ValueError("the workflow has no such edge")
        mapping = {"fields": value} if value else None
        if found[0].get("mapping") == mapping:
            return None
        found[0]["mapping"] = mapping
        return {"nodes": nodes, "edges": edges}
    target = [n for n in nodes if n["id"] == args["node_id"]]
    if not target:
        raise ValueError("the workflow has no such node")
    settings = target[0].get("settings")
    settings = dict(settings) if isinstance(settings, Mapping) else {}
    stored = {"fields": value} if isinstance(value, dict) else value
    setting = args.get("setting", "fields")
    if settings.get(setting) == stored:
        return None
    target[0]["settings"] = {**settings, setting: stored}
    return {"nodes": nodes, "edges": edges}


def draft_write(
    tool: str, current: Mapping[str, Any], tool_input: Mapping[str, Any]
) -> dict[str, Any] | None:
    """The body of the draft write (``CHANGE_RISK_TOOL_WRITES[tool]``) the assistant tool ``tool``
    makes for ``tool_input`` against the draft ``current`` (as JSON), or ``None`` when the call
    changes nothing and so writes nothing.

    **This is the contract of what each draft-edit tool sends**, so the gate can classify the write
    the tool will make rather than the tool's input: the write boundary then sees the same
    elements with the same values, and an approval of one is an approval of the other. The box's
    tools send exactly this body. An input the tool refuses raises ``ValueError``; a tool without a
    write raises ``KeyError``."""
    if tool not in CHANGE_RISK_TOOL_WRITES:
        raise KeyError(tool)
    try:
        if tool == "agents.update_draft":
            changes = tool_input.get("changes")
            if not isinstance(changes, Mapping) or not changes:
                raise ValueError("agents.update_draft changes no draft field")
            # The write boundary's rule (``_changed``): a field the draft does not carry is a
            # change whatever its value, null included, so the gate asks for it too.
            moved = {
                k: _copied(v)
                for k, v in changes.items()
                if k not in current or not _same(current.get(k), v)
            }
            return moved or None
        if tool == "agents.add_tool":
            tools = _draft_tools(current)
            wanted: dict[str, Any] = {"tool_id": tool_input["tool_id"]}
            if "schema_version" in tool_input:
                wanted["schema_version"] = tool_input["schema_version"]
            for pinned in tools:
                if pinned["tool_id"] == wanted["tool_id"]:
                    if wanted.get("schema_version", pinned.get("schema_version")) == pinned.get(
                        "schema_version"
                    ):
                        return None
                    pinned["schema_version"] = wanted["schema_version"]
                    return {"tools": tools}
            return {"tools": [*tools, wanted]}
        if tool == "agents.remove_tool":
            tools = _draft_tools(current)
            kept = [t for t in tools if t["tool_id"] != tool_input["tool_id"]]
            return {"tools": kept} if len(kept) != len(tools) else None
        graph = _graph_write(tool, current, tool_input)
        return None if graph is None else {"graph": graph}
    except (KeyError, TypeError) as exc:
        raise ValueError(f"{tool}: the input lacks what the tool needs ({exc})") from None


def _changed(
    current: Mapping[str, Any], write: Mapping[str, Any], target_key: str
) -> dict[str, tuple[Any, Any]]:
    changes: dict[str, tuple[Any, Any]] = {}
    for name, value in write.items():
        if name == target_key:
            continue
        if name == "limits" and isinstance(value, Mapping):
            limits = current.get("limits") or {}
            for limit, new in value.items():
                if limit not in limits or not _same(limits.get(limit), new):
                    changes[limit] = (limits.get(limit), new)
            continue
        # A field the draft does not carry is a change whatever its value, so setting it to null
        # is classified rather than read as "unchanged".
        if name not in current or not _same(current.get(name), value):
            changes[name] = (current.get(name), value)
    return changes


def classify_call(
    operation_id: str, current: Mapping[str, Any], body: Mapping[str, Any], target_key: str
) -> list[ChangedElement]:
    """The changed elements of one proposed call against the target's current draft, classified.
    **The one classification**: the gate and the write boundary both call this, and both
    classify a **draft write**, so they describe the same elements with the same values.

    ``operation_id`` names what is classified and **is the only thing that chooses the row**:

    * at the write boundary, the draft write's ``operationId`` (``CHANGE_RISK_WRITES``), with
      ``body`` the write's body;
    * at the gate, an assistant tool (``CHANGE_RISK_TOOL_WRITES``), with ``body`` the tool's
      input. The tool's input is turned into the write it makes (``draft_write``) and that write
      is classified, with the tool's own row. A call that writes nothing changes nothing.

    Anything else, and a tool input ``draft_write`` refuses, is answered as one risky element
    named after the operation: it asks. Nothing in ``body`` chooses the row, since the body is
    what the model proposed.

    ``current`` is the draft as JSON; ``target_key`` (``agent_id`` / ``workflow_id``) is the
    target, not a change. A ``limits`` object counts as its limits, as ``CHANGE_RISK`` names
    them."""
    if operation_id in CHANGE_RISK_WRITES:
        return classify_elements(
            CHANGE_RISK_WRITES[operation_id], _changed(current, body, target_key)
        )
    if operation_id in CHANGE_RISK_TOOL_WRITES:
        try:
            write = draft_write(operation_id, current, body)
        except ValueError:
            pass
        else:
            if write is None:
                return []
            return classify_elements(operation_id, _changed(current, write, target_key))
    rest = {k: v for k, v in body.items() if k != target_key}
    return [ChangedElement(element=operation_id, value=rest, risky=True)]


class ChangeRisk(BaseModel):
    """The classification the gate stored on a ledger entry (amended 2026-11-27,
    OpenAgenticFramework#597), which the target module's write boundary checks: the draft
    ``revision`` ``classify_change`` answered and **every** element the call changes with the value
    it is changed to, as the card shows them.

    ``waived_by`` is ``"setting"`` when the workspace's *act without asking* setting answered
    instead of a card (the target in ``act_without_asking.targets``). ``approved_by_kind`` is how
    the gate's ``tool_approval`` was approved (``PendingAction.answered_by_kind``), ``None`` while
    it is not approved; the write admits only ``session``, ``api_key`` or ``approval_link`` (a
    person), or a ``waived_by: setting`` entry."""

    model_config = _MODEL

    revision: int = Field(ge=1)
    changes: list[ChangedElement] = Field(min_length=1)
    #: Amended 2026-11-28, OpenAgenticFramework#597: the target the classified call names
    #: (``agt_…`` / ``wf_…``), as the gate read it from ``proposed_call``. The write boundary
    #: compares it with the target it writes, because ``getOperation`` stops serving
    #: ``proposed_call`` once the box is told to proceed, which is before the write: without it an
    #: approval for one target's change would admit the same change to another target at the same
    #: revision. ``None`` only from a gate before this amendment, and the write refuses it.
    target: str | None = Field(default=None, min_length=1)
    waived_by: Literal["setting"] | None = None
    approved_by_kind: AnsweredByKind | None = None

    @model_validator(mode="after")
    def _one_answer(self) -> Self:
        if self.waived_by is not None and self.approved_by_kind is not None:
            raise ValueError("a change waived by the setting raised no card, so none was approved")
        return self

    def authorises(self) -> bool:
        """A person approved it, or the workspace setting waived it."""
        return self.waived_by == "setting" or self.approved_by_kind in {
            "session",
            "api_key",
            "approval_link",
        }


class LedgerEntry(BaseModel):
    """One ``operation_ledger`` row as the caller sees it.

    ``args_digest`` (amended 2026-11-18, oaf-kernel#176) is the ``OperationIntent.args_digest`` the
    entry was recorded for. It is metadata, not *data*, so it is kept for a summary-only run too:
    a resumed box tells *which* call an unsettled item is by its tool pin and this digest, without
    a log line. ``None`` only from an implementation that has not stored it yet; every entry the
    kernel's fake answers carries it.
    """

    model_config = _MODEL

    key: str
    run_id: str
    step_id: str
    item_index: int = Field(ge=0)
    tool: ToolPin
    state: LedgerState
    fencing: int = Field(ge=1)
    result: Any = None  # None when summary-only
    error: dict[str, Any] | None = None
    created_at: AwareDatetime
    updated_at: AwareDatetime
    args_digest: str | None = None
    #: The stored call, served **only by ``getOperation``** and only for an entry that is
    #: ``intended`` and still **gated** -- its ``gate_action_id`` set, that action ``approved``, and
    #: ``used_at`` null, so M9 holds an approval nobody has spent. ``None`` everywhere else:
    #: from ``listRunOperations`` always (the validator on its response refuses it), and for a
    #: summary-only run, where it is **data** and nulled as the run's input and output are.
    #:
    #: **Not for an ``intended`` row whose ``proceeded`` is true.** Such a row is one where a box
    #: *was* authorised and may already have dispatched the effect -- a box can die after the tool
    #: committed and before ``succeeded`` is recorded. That row is M9's to reconcile, never an
    #: engine's to repeat. An unspent approval is the evidence that no box was told to proceed.
    #:
    #: **Receiving this is not authorisation to make the call.** A box that has it re-proposes the
    #: same intent under the same key and M9 decides as it does for a first attempt -- ``proceed``,
    #: which spends the approval under the row lock, or ``await_approval``, or ``rejected``. So two
    #: claims of one run can both read it and only one can be told to proceed; the protection
    #: against a doubled effect is the key and the fencing generation, not this field.
    proposed_call: ProposedCall | None = None
    #: Amended 2026-11-27, OpenAgenticFramework#597: the classification the gate stored for an
    #: assistant run's change of a target that has ever been published, with how it was answered.
    #: ``None`` for every other entry, and from an implementation before #597.
    change_risk: ChangeRisk | None = None

    @model_validator(mode="after")
    def _a_served_call_belongs_to_an_intended_row_and_matches_its_digest(self) -> "LedgerEntry":
        """What the docstring above promises, made impossible to break where it is expressible.

        A round found the type admitting every state the prose rules out -- a succeeded row could
        carry an executable call. ``state`` is a field here, so that one is enforced; whether the
        row is still gated with an approved, unspent action is **not** a field of this type and
        stays M9's to apply.

        The digest binding is enforced for the same reason as on the intent: a served call that
        does not hash to the row's digest is not the call that row records.
        """
        if self.proposed_call is None:
            return self
        if self.state != "intended":
            raise ValueError(
                "only an `intended` entry may carry a proposed_call: a settled row's effect has "
                f"happened and must not be re-run (state={self.state!r})"
            )
        if self.args_digest is not None:
            actual = args_digest(self.proposed_call.input)
            if actual != self.args_digest:
                raise ValueError(
                    "proposed_call does not hash to this entry's args_digest, so it is not the "
                    f"call the row records (digest={self.args_digest!r}, call hashes to {actual!r})"
                )
        return self


class LedgerDecision(BaseModel):
    model_config = _MODEL

    key: str
    action: LedgerAction
    entry: LedgerEntry | None
    pending_action_id: str | None


class OperationOutcome(BaseModel):
    model_config = _MODEL

    state: Literal["succeeded", "failed", "outcome_unknown", "reconciled"]
    result: Any = None
    error: dict[str, Any] | None = None


# ---------------------------------------------------------------- pending actions


class ConfirmedCall(BaseModel):
    """The one call an approved ``assistant_change`` allows, at one draft revision (R26).

    ``request_digest`` (amended 2026-11-18, oaf-kernel#204) binds the approval to **one request
    body** as well. The operation, the target and the revision do not pin a body: a test run of
    the same draft with another input is the same ``ConfirmedCall`` without it, which is how an
    assistant could have one input approved and run another (oaf-box#32).

    **M9 fixes the encoding and the comparison, never the content.** The value is
    ``oaf_kernel.undo.body_digest`` of the digested part of the request — the SHA-256, lowercase
    hex, of canonical JSON, the same encoding M01's ``ServedRequest.body_digest`` and this
    module's ``start_body_digest`` use, so a producer and the module receiving the call compute
    one value with one function rather than two encoders (``body_digest`` differs from
    ``start_body_digest`` only for ``NaN`` and the infinities, which no request body carries).
    **Which fields of the request are digested is named by the operation's own contract**, and it
    is *not* the whole served body: the ``.confirmed`` tool step sends ``approved_action_id``
    (M15's phase 3 tools), which does not exist when the action is created, so a receiving module
    that digested ``CURRENT_REQUEST``'s body could never match. M9 stores what it is given,
    compares it, and computes none itself.

    It is **optional and the binding is opt-in at approval time**, because the field is additive
    within this major (ADR 0021 point 8): an approval that carries a digest admits that body and
    no other, including a confirmed call that names no body at all; an approval that carries none
    is not bound to a body, so the digest a caller recomputes for it is not compared. ``None`` is
    *unbound*, never the digest of an empty body (``body_digest({})`` is a value like any other).
    A producer that wants the binding sends it when it creates the action; M9 cannot tell a
    producer that predates the field from one that declined to bind, so for an operation whose
    body **is** the payload the enforcement that a digest is sent at all rests on that producer
    (oaf-box#32) until this field becomes required, at the next major.
    """

    model_config = _MODEL

    operation_id: str
    target_kind: str
    target_id: str
    revision: int = Field(ge=1)
    request_digest: str | None = Field(default=None, pattern=r"^[0-9a-f]{64}$")


#: The ``assistant_change`` target kind of an assistant's catalogue import, and the one operation
#: it may confirm (amendment 2026-11-27, OpenAgenticFramework#598, item 1). M05 re-exports both.
CATALOGUE_TARGET_KIND = "api_catalogue_entry"
CATALOGUE_IMPORT_OPERATION_ID = "importApiFromCatalogue"


class ConfirmedCatalogueImport(BaseModel):
    """The import request an ``assistant_change`` on ``api_catalogue_entry`` confirms
    (OpenAgenticFramework#598, item 1): ``importApiFromCatalogue``'s body without
    ``approved_action_id``, which does not exist yet.

    M9 cannot render this approval from the target alone, as it does an agent's or workflow's
    draft: the operations, the connection and the agent or workflow the API is for are the
    request's, not the entry's. So the creating call sends them here, M9 hands them to
    ``ToolsInternalV1.catalogue_approval_view`` with the entry's slug and revision from
    ``confirms``, and stores the content hash and diff M5 answers (R26). The fields are never
    trusted beyond that: the confirmed import recomputes the hash from its own body, so a different
    set of operations, connection or target is ``pending_action.changed_since_approval`` at the
    consume."""

    model_config = _MODEL

    operations: tuple[str, ...] = Field(min_length=1, max_length=256)
    connection_id: str | None = Field(default=None, min_length=1)
    for_target_id: str | None = Field(default=None, min_length=1)


class PendingActionCreate(BaseModel):
    model_config = _MODEL

    kind: PendingActionKind
    run_id: str | None = None
    step_id: str | None = None
    subject: str
    description: str
    form_schema: dict[str, Any] | None = None
    deadline: AwareDatetime | None = None
    deadline_outcome: DeadlineOutcome | None = None
    confirms: ConfirmedCall | None = None
    #: Required exactly when ``confirms`` names target kind ``api_catalogue_entry``, and then
    #: ``confirms`` must name ``importApiFromCatalogue`` (OpenAgenticFramework#598, item 1).
    catalogue_import: ConfirmedCatalogueImport | None = None

    @model_validator(mode="after")
    def _assistant_change_confirms_a_call(self) -> Self:
        if self.kind == "assistant_change" and self.confirms is None:
            raise ValueError("confirms is required for assistant_change")
        catalogue = self.confirms is not None and self.confirms.target_kind == CATALOGUE_TARGET_KIND
        if catalogue != (self.catalogue_import is not None):
            raise ValueError(
                "catalogue_import is required for, and only for, an assistant_change "
                "confirming target kind api_catalogue_entry"
            )
        if catalogue and (
            self.kind != "assistant_change"
            or self.confirms is None
            or self.confirms.operation_id != CATALOGUE_IMPORT_OPERATION_ID
        ):
            raise ValueError(
                "an api_catalogue_entry target confirms importApiFromCatalogue on an "
                "assistant_change only"
            )
        return self


class PendingActionAnswer(BaseModel):
    model_config = _MODEL

    decision: AnswerDecision
    comment: str | None = None
    form_values: dict[str, Any] | None = None
    #: OpenAgenticFramework#55: only when approving a ``host_access`` card (none means ``once``);
    #: anywhere else ``pending_action.host_scope_invalid``, which only M9 can tell.
    host_scope: HostScope | None = Field(default=None, exclude_if=lambda v: v is None)


# Section 3's row the answer routes check. ``approvePendingAction`` and ``rejectPendingAction`` both
# check this one action; M1 tells them apart by the operation being served and nowhere else, which
# is why M9 sends it (``ANSWER_OPERATIONS`` below).
#
# **A gap in the kernel's copy of the contract** (oaf-kernel#212): M09's section 3 table is not
# copied here yet, so this is the one row, not an ``ACTIONS`` tuple, and the task that copies the
# table replaces it. ``min_role`` is ``builder``, as M01 section 7 states for the same action. Not
# shareable, not ``reads_only`` (an answer writes), ``run_scope`` ``none`` and not ``job_ok``: a run
# never answers a pending action (R12) and neither does a trigger firing.
ANSWER_ACTION: ActionSpec = ActionSpec(name="pending_action.answer", min_role="builder")

#: The public operation each answer decision serves, which M9 forwards to M1's ``authorize`` as
#: ``AuthorizeRequest.operation_id`` (oaf-kernel#212). Derived from the decision rather than taken
#: from the caller: M9 already acts on the decision, so a forwarded operation would be a second
#: value that could disagree with it. ``submit`` is a form submit and is absent: ruling R16 accepts
#: an ``approval_link`` for approve and reject only, so a link that submits names no operation M1
#: admits and is refused.
ANSWER_OPERATIONS: Mapping[AnswerDecision, str] = MappingProxyType(
    {"approve": "approvePendingAction", "reject": "rejectPendingAction"}
)

#: The public operation ``get_pending_action`` serves, which M9 forwards to M1's ``authorize`` when
#: an ``approval_link`` reads its own pending action (oaf-kernel#220). M1 admits a link for it
#: read-only (``APPROVAL_LINK_READ_OPERATIONS``): the same action and recipient conditions as an
#: answer, and the read never spends the link.
PENDING_ACTION_READ_OPERATION: str = "getPendingAction"

#: The one public operation for which ``get_step_items`` admits the assistant's
#: ``run (on-behalf-of)`` (amended 2026-11-19, glue#367 round 1): M8's ``previewExpression`` by run,
#: served by the assistant's ``workflows.check_expression`` tool. Outside it -- nothing served,
#: ``getRun``, ``checkExpression``, ``getWorkflow`` -- that credential is ``auth.forbidden``, and
#: within it only for a run whose workflow M1 admits as ``workflow.read`` bound to the calling run's
#: ``run_workflows`` (M15 section 3); M9 asks M1 for that itself and keeps no copy of the binding.
STEP_ITEMS_ON_BEHALF_OF_OPERATION: str = "previewExpression"


#: A platform credential as M1 writes one (its kind's prefix, the tenant, 64 hex digits). The box
#: masks the credentials it holds in every event it sends; the stored call is kept exact, because
#: it must hash to the approved digest, so the same values are masked when it is shown.
_PLATFORM_CREDENTIAL = re.compile(r"oaf[a-z]_ten_[0-9a-f]{32}_[0-9a-f]{64}")


class ApprovalCall(BaseModel):
    """The call a ``tool_approval`` gates, as its approver reads it (OpenAgenticFramework#27).

    ``arguments`` is canonical JSON **text**, the text ``args_digest`` is the SHA-256 of, and not
    an object: a reader that parses JSON numbers as doubles would show a long id with its last
    digits changed, and the approver would then approve a call other than the one they read. A
    client that lays the arguments out field by field falls back to this text whenever its own
    serialisation of what it parsed is not this text.

    ``masked`` is true when a platform credential in the arguments was replaced by ``[secret]``.
    Only then may ``arguments`` not hash to ``args_digest``.
    """

    model_config = _MODEL

    tool_id: str
    schema_version: int = Field(ge=1)
    arguments: str
    args_digest: str
    masked: bool = False

    @model_validator(mode="after")
    def _the_call_shown_is_the_call_approved(self) -> Self:
        actual = hashlib.sha256(self.arguments.encode("utf-8")).hexdigest()
        if not self.masked and actual != self.args_digest:
            raise ValueError(
                "the arguments shown do not hash to args_digest, so they are not the call the "
                "approval is for"
            )
        return self


def approval_call(tool: ToolPin, call: ProposedCall, digest: str) -> ApprovalCall | None:
    """``call`` as the approver of ``digest`` reads it, or ``None`` when it is not that call: a
    call that does not hash to the approved digest, or names another schema version than the pin,
    is never shown as the one being approved."""
    if call.schema_version != tool.schema_version or args_digest(call.input) != digest:
        return None
    text = canonical_args(call.input)
    shown = _PLATFORM_CREDENTIAL.sub(REDACTED, text)
    return ApprovalCall(
        tool_id=tool.tool_id,
        schema_version=tool.schema_version,
        arguments=shown,
        args_digest=digest,
        masked=shown != text,
    )


class PendingAction(BaseModel):
    """Every section 1 ``pending_actions`` column, under the same names, but the tenant, plus
    ``tool_id``.

    ``tool_id`` (oaf-orchestrator#76) is not a column: it is the ``tool_id`` of the ledger entry
    ``ledger_key`` names, so a client can build a ``tool_approval``'s or an ``unknown_outcome``'s
    subject in its reader's language; ``subject`` stays the English sentence for clients that do
    not localize. None for every other kind. It defaults to None so a producer on an earlier
    kernel, which does not send it, still validates (an additive field, ADR 0021 point 8).

    ``proposed_call`` (OpenAgenticFramework#27) is the call a ``tool_approval`` gates, read from
    the same ledger entry while its approval is unused. The arguments are the run's *data*, so it
    is served only by ``get_pending_action`` and an answer, and only to a ``session``, ``api_key``
    or ``delegation``, which may read the same arguments in the run's events. It is None for an
    ``approval_link`` (which may not read events), for a ``run``, in a list, for a summary-only
    run (which stores no call), and when the stored call does not hash to the approved digest.
    Left out when None, because this model forbids unknown fields and an older reader would
    refuse it.
    """

    model_config = _MODEL

    id: str
    kind: PendingActionKind
    run_id: str | None
    step_id: str | None
    created_by_kind: CreatedByKind
    created_by_subject: str | None  # None for a run creator
    created_by_run: str | None
    ledger_key: str | None  # tool_approval and unknown_outcome
    confirms: ConfirmedCall | None  # assistant_change
    content_hash: str | None  # the approved revision's hash, from the target's approval_view
    used_at: AwareDatetime | None
    change_diff: str | None  # rendered by the target's module at that revision
    subject: str
    description: str
    form_schema: dict[str, Any] | None
    deadline: AwareDatetime | None
    deadline_outcome: DeadlineOutcome | None
    status: PendingActionStatus
    answered_by: Actor | None
    answered_by_kind: AnsweredByKind | None
    comment: str | None
    form_values: dict[str, Any] | None
    answered_at: AwareDatetime | None
    tool_id: str | None = None  # tool_approval and unknown_outcome: the ledger entry's tool
    proposed_call: ApprovalCall | None = Field(default=None, exclude_if=lambda v: v is None)

    @model_validator(mode="after")
    def _only_a_tool_approval_shows_a_call(self) -> Self:
        if self.proposed_call is not None and self.kind != "tool_approval":
            raise ValueError("only a tool_approval gates a proposed call")
        return self


class PendingActionFilter(BaseModel):
    """Section 3 ``listPendingActions`` query parameters."""

    model_config = _MODEL

    status: PendingActionStatus | None = None
    kind: PendingActionKind | None = None
    run_id: str | None = None


# ---------------------------------------------------------------- triggered starts


class TriggerLimits(BaseModel):
    model_config = _MODEL

    max_running: int = Field(default=10, ge=1, le=1000)
    max_starts_per_minute: int = Field(default=60, ge=1, le=6000)


class TriggeredRunRef(BaseModel):
    model_config = _MODEL

    run_id: str
    created: bool


#: What a webhook reply may carry. The phase 4 respond node writes "status, headers from an
#: allowlist ``Content-Type``, ``Cache-Control``, body from its mapping": these are those two
#: names, held lower-case because an HTTP field name is case-insensitive and M10's
#: ``RESPONSE_HEADER_ALLOWLIST`` is already spelled that way.
TRIGGER_RESPONSE_HEADER_ALLOWLIST: frozenset[str] = frozenset({"content-type", "cache-control"})

#: An HTTP field value: visible ASCII, space and tab (RFC 9110, as M10 reads it for a request
#: header). A value outside it is dropped with its name, because a value carrying CR or LF would
#: write back into the reply the very headers the allow-list exists to drop.
_RESPONSE_FIELD_VALUE = re.compile(r"[\x20-\x7e\t]*")


def _allow_listed(headers: Mapping[Any, Any]) -> dict[Any, Any]:
    """The allow-list rule itself, over a mapping of anything.

    A name outside the allow-list is dropped **whatever its value is**: the name decides, so a
    ``Set-Cookie`` carrying something that is not even a string still costs the reply nothing.
    A value is only ever read for an allow-listed name, and then only to drop one that is not an
    HTTP field value; a value of another type is handed on, so pydantic reports it as the
    programming error it is rather than a header being quietly lost.
    """
    kept: dict[Any, Any] = {}
    for name, value in headers.items():
        if not isinstance(name, str) or name.lower() not in TRIGGER_RESPONSE_HEADER_ALLOWLIST:
            continue
        if isinstance(value, str) and _RESPONSE_FIELD_VALUE.fullmatch(value) is None:
            continue
        kept[name.lower()] = value
    return kept


def allowed_response_headers(headers: Mapping[str, str]) -> dict[str, str]:
    """The headers of a webhook reply a respond node may send, names lower-cased.

    Anything else — ``Set-Cookie``, an ``X-`` header, a value that is not a field value — is
    **dropped, never refused**: the mapping is tenant-authored, and failing a run over a header the
    reply does not need would turn a cosmetic mistake into an outage. ``TriggerResponse`` applies
    this to its own ``headers``, so a validated reply carries nothing outside the allow-list; a
    caller that writes the reply out applies it again at that boundary, because neither
    ``model_copy(update=…)`` nor a mutation of the dict in place goes back through validation.
    """
    return cast("dict[str, str]", _allow_listed(headers))


class TriggerResponse(BaseModel):
    """A triggered run's webhook reply (section 2 *Field lists*).

    ``headers`` is oaf-kernel#229: M9's respond node has headers to pass to M11's webhook handler,
    and the phase 4 plan allows two of them. The field is additive and defaults to none, so a
    reply that names no header is the reply this type has always carried.

    Gap (oaf-kernel#229): the glue repository's M09 section 2 *Field lists* row reads
    ``TriggerResponse(status: int, body: Any)`` and needs ``headers: dict[str, str]`` with the
    allow-list above; section 7 needs the suite name
    ``test_trigger_response_carries_allow_listed_headers_and_drops_the_rest``, carried in the M09
    suite's ``EXTRA_TESTS`` until then.
    """

    model_config = _MODEL

    status: int = Field(ge=100, le=599)
    #: Lower-case names, from ``TRIGGER_RESPONSE_HEADER_ALLOWLIST``; anything else is dropped.
    headers: dict[str, str] = Field(default_factory=dict)
    body: Any

    @field_validator("headers", mode="before")
    @classmethod
    def _only_allow_listed_headers(cls, value: Any) -> Any:
        """Drop, never refuse — including a header outside the allow-list whose value is not a
        string, which must cost the reply nothing. Something that is not a mapping at all is
        handed on, so pydantic reports it as the type error it is."""
        if isinstance(value, Mapping):
            return _allow_listed(value)
        return value


class RunExportRecord(BaseModel):
    """One run in M02's owner export (6.2).

    Worker ruling (oaf-kernel#78): section 2 names this type and states no field list. It carries
    the run and nothing else, the narrowest record the prose supports: a summary-only run's ``Run``
    already holds ``input`` and ``output`` as None, so it exports only its summary. A wider record
    (its events, its ledger) is a contract change in the glue repository first.
    """

    model_config = _MODEL

    run: Run


# ---------------------------------------------------------------- section 2 Protocols
#
# The in-process shape. Every tenant-scoped operation takes the caller's ``TenantContext`` and none
# takes a tenant id (rules 1). The Kinds and Callers comments are section 2's, verbatim; the
# internal declaration below spells the callers as bare service names (``oaf-api`` is ``api``).


class Runs(Protocol):
    async def start_run(self, ctx: TenantContext, req: StartRunRequest) -> Run:
        """Create a run (queued) and make it claimable; the same idempotency key returns the same
        run."""
        # Kinds: session, api_key, run (pinned children only), run (on-behalf-of: a test run
        # through M06/M08, started for the on-behalf-of user), delegation.
        # Callers: oaf-api (M6, M8, M12, M13, M15).
        # job (amended 2026-11-20, glue#372, P4S-40): only a job bound to an alert rule (M01
        # bound_source_kind = "alert_rule"), for M13's delivery of an alert whose channel is a
        # workflow. The binding admits, never the kind: the request's definition must be kind
        # "workflow", its id the workflow the binding's rule targets (read from the credential's
        # bound_scope, never from the request), and its version the one M08.current_published
        # answers now for that workflow; the run is created in the credential's own tenant. Any
        # other workflow, version or definition kind, a test run, a thread, a parent run, a job
        # bound to anything else and a plain job are auth.forbidden, checked before the definition
        # is looked up, and before the idempotency key is claimed; a replayed key returns a run
        # only when it is of that same definition and version, so the tenant-wide key never
        # hands the job a run the binding does not allow. M9 asks M01.authorize for
        # workflow.run on that workflow (M08 section 3), reads the frozen version under the
        # same credential (M08 get_frozen), and records the run's scope under it (M01
        # record_run_scope).
        ...

    async def get_run(self, ctx: TenantContext, run_id: str) -> Run:
        """One run, if the caller may see it (6.1 "who sees a run")."""
        # Kinds: session, api_key, run (own), run (on-behalf-of), delegation, job (a run of the
        # job's own tenant; no visibility check beyond the tenant wall, because a job acts for the
        # module, not a person: M6's run-end job grading a test, oaf-kernel#208).
        # Callers: oaf-api (M6, M8, M18), oaf-api's event worker (M6's and M8's run-end jobs, with
        # the job credential), oaf-orchestrator.
        ...

    async def list_runs(
        self, ctx: TenantContext, filters: RunFilter, page: PageParams
    ) -> Page[RunSummary]:
        """Runs in the tenant, filterable by agent, workflow, trigger, status, parent, time,
        definition kind and starter."""
        ...

    async def cancel_run(self, ctx: TenantContext, run_id: str, reason: str | None) -> Run:
        """Cancel a run and its awaited children; its box is destroyed."""
        ...

    async def list_run_steps(self, ctx: TenantContext, run_id: str, page: PageParams) -> Page[Step]:
        """A run's step rows, for the run view (listRunSteps), in seq ascending; the cursor is the
        last returned row's seq, and a page holds the rows with seq greater than it. A row inserted
        while a client is paging gets a higher seq than every row already inserted, so it comes
        after the cursor and none is skipped or listed twice, live run or not. A row's later status
        change does not move it; a client follows run events, or lists again from no cursor, for
        that. The client groups item rows under their node row by parent_step_id. A summary-only
        run's rows carry outputs=None. Amended 2026-11-19, glue#356 (round 1)."""
        # Kinds: session, api_key, delegation (who may see the run, 6.1). Callers: oaf-api.
        ...

    async def send_input(
        self,
        ctx: TenantContext,
        run_id: str,
        payload: dict[str, Any],
        event_key: str | None = None,
    ) -> RunInputAck:
        """Queue input for a long-lived run; acknowledged with its sequence number (6.6). Phase 4
        (P4S-19): with ``event_key``, input for a workflow run waiting at a ``logic.wait`` node
        whose resolved event key is exactly that key; it resumes the run. A workflow run not
        waiting on that key answers ``run.not_long_lived``, as a run that takes no input does."""
        ...

    async def list_inputs(
        self, ctx: TenantContext, run_id: str, fencing: int, after_seq: int
    ) -> list[RunInput]:
        """Inputs after a sequence number, for the run's own box at the current claim; a stale
        fencing is refused with run_operation.stale_fencing. Kinds: run (own run only). Callers:
        oaf-orchestrator."""
        ...

    async def cancel_runs_of(
        self, ctx: TenantContext, kind: Literal["agent", "workflow"], id: str
    ) -> int:
        """Cancel every queued, running or waiting run of an agent or workflow (any version);
        M6/M8 "stop"."""
        # Kinds: session, api_key. Callers: oaf-api (M6, M8).
        ...

    def export_runs_for_tenant(self, ctx: TenantContext) -> AsyncIterator[RunExportRecord]:
        """M02's owner export (6.2): run history; summary-only runs export only their summary.

        Declared ``def`` returning an ``AsyncIterator`` rather than section 2's ``async def``: an
        async generator is typed that way, so the implementation and the fake can match it."""
        # Kinds: session (owner). Callers: oaf-api (M2).
        ...

    async def queue_health(self) -> QueueHealth:
        """Platform health: queue depth and oldest wait, counts only (aggregate
        oaf.queue_depth())."""
        # Kinds: none (installation scope). Callers: oaf-api (M13).
        ...

    async def get_run_pins(self, ctx: TenantContext, run_id: str) -> RunPins:
        """The versions a run is pinned to; used by M10 (box start) and M18 (installation
        objects)."""
        # Kinds: run (own run), session, api_key. Callers: oaf-runner, oaf-api (M18).
        ...

    async def generations_in_use(self) -> list[str]:
        """Every ``release_generation`` recorded on a run that is not succeeded, failed or
        cancelled, sorted and each once (the contract's ``set[str]``, as a list so it has one
        wire form) (amended 2026-12-10, OpenAgenticFramework#35, ruling U6-12). A queued, running,
        waiting or paused run counts: its next claim reads its generation. For M05's collection,
        which keeps every generation named here."""
        # Kinds: none (installation-wide; the answer is generation digests only, no tenant data).
        # Callers: oaf-api (M05).
        ...


class RunEvents(Protocol):
    async def append_events(
        self, ctx: TenantContext, run_id: str, fencing: int, events: list[RunEventIn]
    ) -> list[RunEvent]:
        """Store events of the caller's own run in one transaction, then hand pointers to the
        coalescer; refuses a stale fencing (run_operation.stale_fencing), so a box of a superseded
        claim cannot end the run."""
        # Kinds: run (own run only). Callers: oaf-orchestrator (the box's public call, routed
        # there by M12, R11).
        ...

    async def read_events(
        self, ctx: TenantContext, run_id: str, after: EventCursor | None, limit: int
    ) -> EventBatch:
        """Events after a cursor, epoch read in the same snapshot; ``reset=True`` on an epoch
        change."""
        ...


class BoxReports(Protocol):
    async def report_box_state(
        self, ctx: TenantContext, run_id: str, fencing: int, state: BoxState, reason: str | None
    ) -> None:
        """The box started, exited, or was lost (crash, runner offline); a stale fencing is
        refused."""
        # Kinds: run. Callers: oaf-runner.
        ...

    async def claim_is_current(self, run_id: str, fencing: int) -> bool:
        """Whether a run's claim at this fencing generation is still current; for M10's box
        sweeper."""
        # Kinds: none (no tenant data returned; a definer keyed on the run row). Callers:
        # oaf-runner.
        ...

    async def ask_host(
        self, ctx: TenantContext, run_id: str, fencing: int, host: str
    ) -> AskHostResponse:
        """May the run reach ``host`` (amended 2026-12-19, OpenAgenticFramework#55). Under ``ask``,
        opens the run's one ``host_access`` card for the host, or answers from it; under any
        other mode ``denied`` with no card. A card born at or past its deadline is denied at once.
        Idempotent per (run, host); a stale fencing is refused."""
        # Kinds: run. Callers: oaf-runner (the broker).
        ...

    async def report_host_refused(
        self, ctx: TenantContext, run_id: str, fencing: int, host: str
    ) -> None:
        """The broker refused ``host`` for the run (amended 2026-12-19, OpenAgenticFramework#55):
        recorded once in ``Run.refused_hosts``, at most ``MAX_RECORDED_HOSTS``."""
        # Kinds: run. Callers: oaf-runner (the broker).
        ...


class OperationLedger(Protocol):
    async def begin_operation(self, ctx: TenantContext, intent: OperationIntent) -> LedgerDecision:
        """Record intent before a write/act call (persist before notify); decide proceed, return,
        reconcile or wait."""
        # Kinds: run (own run). Callers: oaf-orchestrator (box calls, R11). Refuses a stale
        # fencing (ADR 0013 (c)).
        ...

    async def complete_operation(
        self, ctx: TenantContext, key: str, fencing: int, outcome: OperationOutcome
    ) -> LedgerEntry:
        """Record the result, a failure, ``outcome_unknown``, or a reconcile result."""
        ...

    async def get_operation(self, ctx: TenantContext, key: str) -> LedgerEntry:
        """One ledger entry of the caller's own run."""
        ...

    async def list_run_operations(
        self,
        ctx: TenantContext,
        run_id: str,
        states: frozenset[LedgerState] | None,
        page: PageParams,
    ) -> Page[LedgerEntry]:
        """Every operation of one run of the caller's own tenant, summary-only.

        **It must refuse rather than answer emptily.** A resumed box reads "no rows" as "no
        indexes are taken" and proceeds onto one that is -- the very collision this read exists to
        prevent, with the evidence removed. So a read that cannot be completed raises; it never
        reports an empty page in place of an answer it could not get.

        An empty page is still an ordinary answer: a ``states`` filter nothing matches, or a cursor
        already past the last match, both return one honestly. **A run that does not exist is not**
        -- that is ``run.not_found``, because a resuming box reads an empty page as "no indexes are
        taken" and proceeds onto one that is.

        **Exactly-once holds under the caller's own exclusive claim**, and an earlier draft of this
        sentence promised it unconditionally, which is not true of a positional cursor. Paging is on
        ``(step_id, item_index)``, which is not monotonic with insertion time, so a row written at a
        position the traversal has already passed is not returned by the rest of it. That cannot
        happen to the caller this read exists for: only the fencing holder writes a run's operations
        (``beginOperation`` carries the claim's fencing and a stale one is refused), and a resuming
        box reads before it writes. A reader without that claim may miss such a row.
        """
        ...


class PendingActions(Protocol):
    async def create_pending_action(
        self, ctx: TenantContext, req: PendingActionCreate
    ) -> PendingAction:
        """Create a pending action; a run-bound one puts its run in ``waiting``."""
        # Kinds: session, api_key, run, delegation. Callers: oaf-orchestrator (box calls, R11),
        # oaf-api (M8 forms; M15 via the public API). A run may create only
        # ``assistant_change``, ``workflow_approval`` and ``form`` actions for itself (engine A's
        # question is a ``form``).
        ...

    async def get_pending_action(self, ctx: TenantContext, action_id: str) -> PendingAction:
        """One pending action the caller may see."""
        # Kinds: session, api_key, run, delegation, approval_link (oaf-kernel#220: a chat or email
        # link reads its own pending action, so the approval page can show what it asks -- only
        # that action, only while it is open, only for its recipient; M1 decides it under
        # ``getPendingAction`` and the read spends nothing). Never ``listPendingActions``.
        ...

    async def list_pending_actions(
        self, ctx: TenantContext, filters: PendingActionFilter, page: PageParams
    ) -> Page[PendingAction]:
        """Pending actions in the tenant, filterable by status, kind and run."""
        ...

    async def answer_pending_action(
        self, ctx: TenantContext, action_id: str, answer: PendingActionAnswer
    ) -> PendingAction:
        """Approve, reject or submit once; never by its creator; resumes or fails the waiting
        run."""
        # Kinds: session, api_key, delegation, approval_link (M13's chat and email links, ruling
        # R16: only its own pending action, only its recipient). Not run (a run never answers a
        # pending action, so the assistant can never approve its own, ruling R12).
        ...

    async def consume_approved_action(
        self, ctx: TenantContext, action_id: str, call: ConfirmedCall, content_hash: str
    ) -> None:
        """Use up an approved ``assistant_change`` once: refuses unless it is approved **by a
        person or a permitted API/MCP caller** (``answered_by_kind`` in session, api_key,
        approval_link — never ``deadline``, never the creating run; R25), was created by the
        caller's own run, ``confirms`` exactly this call **at this revision** and, when the
        approval named one, **for this request body** (``ConfirmedCall.request_digest``,
        recomputed by the receiving module from the request it is serving), the target's current
        ``content_hash`` (passed by the receiving module) equals the approved one, and is unused
        (pending_action.not_approved, pending_action.changed_since_approval,
        pending_action.already_used; R26). A refusal does not use the approval up."""
        # Kinds: run (the assistant's own run, forwarded by M06/M08). Callers: oaf-api (M6, M8).
        ...


class TriggeredRuns(Protocol):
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
        """Start a run for a trigger with the id M11's firing definer pre-allocated; the tenant is
        the job credential's, which M11's definer took from the trigger's own row; same firing
        key, same run. Sets ``untrusted_input_seen`` (trigger input is outside text, 6.5).

        ``target`` (oaf-kernel#216, required) is the frozen version reference pinned on the
        trigger row. M9 never takes it on trust: it resolves the trigger from the job
        credential's binding (``oaf.current_job_binding()``, the firing's trigger) and refuses
        with ``auth.forbidden`` unless ``trigger_id`` is that trigger and ``target`` equals the
        target that trigger pins, so a firing of trigger A cannot start B's target or any other
        definition of the tenant. M9 then starts exactly that version, with ``input`` as the
        run's input: an ``agent`` or ``workflow`` target must be the current published version
        of a definition in the job credential's tenant, or the start is refused and nothing
        commits (``run.definition_not_found`` when the definition does not exist, or no longer
        does; ``run.definition_not_published`` when it is a draft, stopped, or live at another
        version). The ``diagnostic`` target starts the built-in diagnostic definition with its
        fixed script. A request without a target is ``request.validation``; there is no
        default.

        ``source_node_id`` (oaf-orchestrator#104, required, no default) is the workflow trigger
        node the trigger row belongs to: ``None`` for an agent or diagnostic target and for a
        workflow trigger made by ``createTrigger``. It is checked like ``target``: unless it equals
        the bound row's node (``None`` equals only ``None``) the start is ``auth.forbidden`` and
        nothing commits. The run's trigger reference records the row's node as ``node_id`` (left
        out when ``None``), and a workflow run starts at that node and resolves only the other
        trigger nodes as not run (section 9 *Entry node*)."""
        # Kinds: job (the firing's job, enqueued by M11's definers keyed on the trigger, endpoint,
        # schedule, watcher or address row, ruling R6). Callers: oaf-triggers only.
        # Refuses with ``run.trigger_limit_reached`` when the trigger's running count is at
        # ``limits.max_running``.
        ...

    async def get_triggered_run(
        self, ctx: TenantContext, trigger_id: str, firing_key: str
    ) -> TriggeredRunRef | None:
        """The run a (trigger, firing key) started, or None if none committed — the webhook
        handler's lookup when its start timed out. ``start_triggered_run`` re-checks the firing's
        bound job credential in the transaction that commits the run, so once M11 has revoked that
        credential a None here is final for it (section 2, fix rounds 3 to 5)."""
        # Kinds: job (the firing's bound job credential, or a fresh one for the same firing).
        # Callers: oaf-triggers only.
        ...

    async def await_trigger_response(
        self, ctx: TenantContext, trigger_id: str, run_id: str, timeout_s: float
    ) -> TriggerResponse | None:
        """Wait for a triggered run's webhook response; None on timeout, and the run carries
        on."""
        # Kinds: job (the same firing job, which writes the response to M11's firing row for the
        # waiting webhook handler). Callers: oaf-triggers only.
        ...


class RunSettingsApi(Protocol):
    async def get_run_settings(self, ctx: TenantContext) -> RunSettings:
        """The tenant's retention days and item-reference threshold."""
        ...

    async def update_run_settings(self, ctx: TenantContext, settings: RunSettings) -> RunSettings:
        """Change retention; recomputes ``retain_until`` of ended runs and pushes it to M18."""
        ...

    async def set_default_run_cap(self, ctx: TenantContext, cap: int) -> None:
        """Set the installation default per-tenant cap on runs going at once
        (``setDefaultRunCap``)."""
        # Kinds: session (operator, checked by M01.require_operator); installation scope, audited
        # in the installation stream. Callers: oaf-orchestrator (behind the operator endpoint).
        ...

    async def set_tenant_run_cap(
        self, ctx: TenantContext, workspace_id: str, cap: int | None
    ) -> None:
        """Operator override of one tenant's cap (None = installation default); names the tenant
        as an object, allow-listed (ruling R9)."""
        # Kinds: session (operator, checked by M01.require_operator); installation scope.
        # Callers: oaf-orchestrator (behind ``setWorkspaceRunCap``).
        ...

    async def get_web_access(self, ctx: TenantContext) -> WebAccessSettings:
        """The workspace's web access mode (amended 2026-12-19, OpenAgenticFramework#55);
        ``ask`` when it has none (amended 2026-12-21, OpenAgenticFramework#176)."""
        ...

    async def update_web_access(
        self, ctx: TenantContext, settings: WebAccessSettings
    ) -> WebAccessSettings:
        """Change the workspace's web access mode; read by runs started after it. An admin or
        owner session only."""
        ...


class StepWork(Protocol):
    """Phase 4 (section 2 *Step work*, finished at phase 4 start, P4S-18). ``get_step_work`` and
    ``report_step_result`` refuse a stale ``fencing`` with ``run_operation.stale_fencing``;
    ``get_step_items`` is a read of a past run (a person's, or M08's test-grading job's),
    takes no fencing and is never called by the box."""

    async def get_step_work(
        self, ctx: TenantContext, run_id: str, fencing: int, idempotency_key: str
    ) -> StepAssignment | None:
        """Assign the next box step the interpreter decided, or None (204) when none is ready for
        the box. A repeat at the same fencing -- the same key, or any call before the assigned
        step is reported -- returns the same assignment; a new claim gets the unreported step
        again as a new attempt (*Assignment is idempotent*)."""
        # Kinds: run (own run). Callers: oaf-orchestrator (the workflow box's step executor, R11).
        ...

    async def report_step_result(
        self, ctx: TenantContext, run_id: str, step_id: str, fencing: int, result: StepResult
    ) -> None:
        """Record the result and advance the frontier in the same transaction (P4S-16). A second
        report for a step already advanced is ``run.step_not_found``; a port list over the
        threshold reported inline is ``request.validation``."""
        # Kinds: run (own run). Callers: oaf-orchestrator.
        ...

    async def get_step_items(
        self, ctx: TenantContext, run_id: str, node_id: str, item_index: int | None
    ) -> list[Item]:
        """A node's output items in a past run (all of them, or one), for M08's pinned samples and
        preview by reference; refuses a summary-only run with ``run.data_not_kept``."""
        # Kinds: session, api_key, run (on-behalf-of: only while serving `previewExpression`, and
        # only for a run whose workflow is in the calling run's `run_workflows` binding; glue#367
        # round 1), delegation, job (amended 2026-11-26, glue#507: M08's `run.run.*` consumer
        # grading a node-named workflow test at its run's end. Only a plain job: one bound to any
        # source -- an alert rule, a trigger firing, an OAuth flow -- is
        # auth.forbidden before any run is read, whatever run it names. Then only an ended
        # workflow test run of a frozen test snapshot in the job's own tenant: another tenant's
        # run is run.not_found exactly as an unknown one, and any other run of the tenant, or
        # this one before it ends, is auth.forbidden). Callers: oaf-api (M8), oaf-api's event
        # worker (M8's run-end job, with the job credential). An on-behalf-of run is never
        # admitted for a run merely because its user may see it: outside `previewExpression`, or
        # for a run of an unbound workflow, the call is auth.forbidden. M9 decides the bound half
        # by asking
        # M01.authorize(ctx, "workflow.read",
        #               Target(ref=TargetRef(kind="workflow", id=<the run's workflow>)))
        # under the same credential, which applies M15's `run_workflows` row; it keeps no copy.
        ...


# ---------------------------------------------------------------- the internal declaration
#
# Section 2 *The internal-operation declaration*: one ``<Op>Request`` / ``<Op>Response`` pair per
# operation. A request holds the Protocol's parameters except ``ctx``; a response holds its return
# value (a returned model's fields, a list as ``items``, the two optional results as ``run`` and
# ``response``). Scalars are wrapped, and ``ClaimCurrent``, ``Done``, ``Cancelled`` and
# ``RunExportBatch`` are themselves the response models of their operations. No request carries a
# tenant id except ``SetTenantRunCapRequest.workspace_id`` (ruling R9: the operator names a tenant
# as the object).
#
# Worker rulings (oaf-kernel#78), none of them a security property:
# - ``PageParams`` is not a model, so a list request carries its two fields, ``limit`` and
#   ``cursor``, with the kernel's bounds;
# - ``start_run``'s request is section 2's ``StartRunRequest`` itself, as the contract's own
#   example declares it;
# - the run-cap fields are unbounded integers: the bound is the callee's, which answers
#   ``run_settings.cap_out_of_range`` as declared rather than a generic ``request.validation``.


class Done(BaseModel):
    """Every operation that returns nothing."""

    model_config = _MODEL


class ClaimCurrent(BaseModel):
    model_config = _MODEL

    current: bool


class Cancelled(BaseModel):
    model_config = _MODEL

    count: int = Field(ge=0)


class RunCommitted(BaseModel):
    """The shape of ``m09_orchestrator.run_committed``'s answer: M11's definer-side lookup, not a
    listener operation."""

    model_config = _MODEL

    committed: bool


class RunExportBatch(BaseModel):
    """``export_runs_for_tenant`` over the wire: one cursor page of the export."""

    model_config = _MODEL

    records: list[RunExportRecord]
    next_cursor: str | None


# Runs


class StartRunResponse(Run):
    pass


class GetRunRequest(BaseModel):
    model_config = _MODEL

    run_id: str


class GetRunResponse(Run):
    pass


class ListRunsRequest(BaseModel):
    model_config = _MODEL

    filters: RunFilter
    limit: int = Field(default=DEFAULT_LIMIT, ge=1, le=MAX_LIMIT)
    cursor: str | None = None


class ListRunsResponse(Page[RunSummary]):
    model_config = _MODEL


class ListRunStepsRequest(BaseModel):
    model_config = _MODEL

    run_id: str
    limit: int = Field(default=DEFAULT_LIMIT, ge=1, le=MAX_LIMIT)
    cursor: str | None = None


class ListRunStepsResponse(Page[Step]):
    model_config = _MODEL


class CancelRunRequest(BaseModel):
    model_config = _MODEL

    run_id: str
    reason: str | None = None


class CancelRunResponse(Run):
    pass


class SendInputRequest(BaseModel):
    model_config = _MODEL

    run_id: str
    payload: dict[str, Any]
    event_key: str | None = None  # phase 4, P4S-19


class SendInputResponse(RunInputAck):
    pass


class ListInputsRequest(BaseModel):
    model_config = _MODEL

    run_id: str
    fencing: int = Field(ge=1)
    after_seq: int = Field(ge=0)


class ListInputsResponse(BaseModel):
    model_config = _MODEL

    items: list[RunInput]


class CancelRunsOfRequest(BaseModel):
    model_config = _MODEL

    kind: Literal["agent", "workflow"]
    id: str


class ExportRunsForTenantRequest(BaseModel):
    """The export as a cursor page; no cursor asks for the first page."""

    model_config = _MODEL

    cursor: str | None = None


class QueueHealthRequest(BaseModel):
    """No fields: installation scope, no argument."""

    model_config = _MODEL


class QueueHealthResponse(QueueHealth):
    pass


class GetRunPinsRequest(BaseModel):
    model_config = _MODEL

    run_id: str


class GetRunPinsResponse(RunPins):
    pass


# Events


class AppendEventsRequest(BaseModel):
    model_config = _MODEL

    run_id: str
    fencing: int = Field(ge=1)
    events: list[RunEventIn]


class AppendEventsResponse(BaseModel):
    model_config = _MODEL

    items: list[RunEvent]


class ReadEventsRequest(BaseModel):
    model_config = _MODEL

    run_id: str
    after: EventCursor | None = None
    limit: int = Field(ge=1, le=MAX_LIMIT)


class ReadEventsResponse(EventBatch):
    pass


# Box reports


class ReportBoxStateRequest(BaseModel):
    model_config = _MODEL

    run_id: str
    fencing: int = Field(ge=1)
    state: BoxState
    reason: str | None = None


class ClaimIsCurrentRequest(BaseModel):
    model_config = _MODEL

    run_id: str
    fencing: int = Field(ge=1)


class GenerationsInUseRequest(BaseModel):
    """``generations_in_use`` takes nothing (amended 2026-12-10, OpenAgenticFramework#35)."""

    model_config = _MODEL


class GenerationsInUseResponse(BaseModel):
    """The generations live runs name, sorted, each ``sha256:<64 hex>`` once."""

    model_config = _MODEL

    items: list[str]


# Operation ledger


class BeginOperationRequest(BaseModel):
    model_config = _MODEL

    intent: OperationIntent


class BeginOperationResponse(LedgerDecision):
    pass


class CompleteOperationRequest(BaseModel):
    model_config = _MODEL

    key: str
    fencing: int = Field(ge=1)
    outcome: OperationOutcome


class CompleteOperationResponse(LedgerEntry):
    pass


class GetOperationRequest(BaseModel):
    model_config = _MODEL

    key: str


class GetOperationResponse(LedgerEntry):
    pass


class ListRunOperationsRequest(BaseModel):
    """Every operation of one run, for a box that is resuming it (oaf-kernel#253).

    **Why a resumed box cannot do without this.** An engine rebuilds its item indexes from its
    own write markers, and a marker is written only *after* ``beginOperation`` returned the key.
    A box that died in that window left a row no marker names, so the next box computes its next
    item index from markers alone, lands on an index this ledger already holds, and is refused
    ``run_operation.intent_mismatch``. Nor can it look the row up: ``getOperation`` takes a key,
    and the key is derived from ``(run_id, step_id, item_index)`` by the orchestrator, never by
    the box.

    ``states`` narrows the answer to the rows a caller cares about -- a resuming box wants the
    unsettled ones. A ``cursor`` is bound to the ``states`` it was issued under: paging on with a
    different filter would silently skip that filter's earlier matches, so an implementation
    refuses ``request.bad_cursor`` rather than answering.

    **Ordered by ``(step_id, item_index)``, and the cursor carries both.** A row's identity is
    ``(run_id, step_id, item_index)``, so ``item_index`` alone is not unique within a run -- two
    steps may each hold item 0. A cursor on ``item_index`` alone would skip the second of them
    whenever a page boundary fell between the two.
    """

    model_config = _MODEL

    run_id: str
    states: frozenset[LedgerState] | None = None
    limit: int = Field(default=DEFAULT_LIMIT, ge=1, le=MAX_LIMIT)
    cursor: str | None = None


class ListRunOperationsResponse(Page[LedgerEntry]):
    """The run's rows, **summary-only**: every ``result`` and every ``proposed_call`` is ``None``.

    A ledger result is tool output, which is outside content, and a list is the wrong place to
    hand it back -- a caller wanting one asks ``getOperation`` for that key and handles it as the
    untrusted value it is. ``error`` is withheld for the same reason: a failed call's error can
    carry the tool's own response. ``args_digest`` and ``tool`` are metadata and are carried,
    because they are how a resumed box tells *which* call an unsettled item is (``LedgerEntry``).

    **Enforced here, not left to an implementation.** The validator below rejects a page carrying
    either, so an implementation that forgets is refused by the response model rather than quietly
    handing outside content to a caller that will not expect it.
    """

    model_config = _MODEL

    @model_validator(mode="after")
    def _withholds_outside_content(self) -> "ListRunOperationsResponse":
        for entry in self.items:
            if entry.result is not None or entry.error is not None:
                raise ValueError(
                    "listRunOperations is summary-only: a row carried a result or an error "
                    f"(key={entry.key!r}). Read one with getOperation instead."
                )
            if entry.proposed_call is not None:
                # **The new field is inside this guard, not beside it.** A proposed call is
                # model-generated text about to be executed, so it is outside content by the same
                # reasoning that keeps a result out of a page -- more plainly than a result, not
                # less. This check used to read `result` and `error` only, so the field would have
                # passed it while breaking the principle it exists for.
                raise ValueError(
                    "listRunOperations is summary-only: a row carried a proposed_call "
                    f"(key={entry.key!r}). Read one with getOperation instead."
                )
        return self


# Pending actions


class CreatePendingActionRequest(BaseModel):
    model_config = _MODEL

    req: PendingActionCreate


class CreatePendingActionResponse(PendingAction):
    pass


class GetPendingActionRequest(BaseModel):
    model_config = _MODEL

    action_id: str


class GetPendingActionResponse(PendingAction):
    pass


class ListPendingActionsRequest(BaseModel):
    model_config = _MODEL

    filters: PendingActionFilter
    limit: int = Field(default=DEFAULT_LIMIT, ge=1, le=MAX_LIMIT)
    cursor: str | None = None


class ListPendingActionsResponse(Page[PendingAction]):
    """No row carries a ``proposed_call`` (OpenAgenticFramework#27): a list is the wrong place for
    a run's data, as for ``ListRunOperationsResponse``. Read one with ``getPendingAction``."""

    model_config = _MODEL

    @model_validator(mode="after")
    def _withholds_the_call(self) -> Self:
        for action in self.items:
            if action.proposed_call is not None:
                raise ValueError(
                    f"listPendingActions carried a proposed_call (id={action.id!r}). "
                    "Read one with getPendingAction instead."
                )
        return self


class AnswerPendingActionRequest(BaseModel):
    model_config = _MODEL

    action_id: str
    answer: PendingActionAnswer


class AnswerPendingActionResponse(PendingAction):
    pass


class ConsumeApprovedActionRequest(BaseModel):
    model_config = _MODEL

    action_id: str
    call: ConfirmedCall
    content_hash: str


# Triggered starts


class StartTriggeredRunRequest(BaseModel):
    model_config = _MODEL

    trigger_id: str
    firing_key: str
    input: dict[str, Any]
    limits: TriggerLimits
    run_id: str
    # oaf-kernel#216: what the trigger row pins. Required, with no default: a body without it is
    # 422 ``request.validation`` at the adapter, never a diagnostic run.
    target: TriggerTarget
    # oaf-orchestrator#104: the workflow trigger node the trigger row belongs to, ``None`` for a
    # trigger that names none. Required, with no default, as ``target``: M9 compares it with the
    # bound row and starts a workflow run at the row's node, never at a node the caller names.
    source_node_id: str | None


class StartTriggeredRunResponse(TriggeredRunRef):
    pass


class GetTriggeredRunRequest(BaseModel):
    model_config = _MODEL

    trigger_id: str
    firing_key: str


class GetTriggeredRunResponse(BaseModel):
    model_config = _MODEL

    run: TriggeredRunRef | None


class AwaitTriggerResponseRequest(BaseModel):
    model_config = _MODEL

    trigger_id: str
    run_id: str
    timeout_s: float = Field(gt=0)


class AwaitTriggerResponseResponse(BaseModel):
    model_config = _MODEL

    response: TriggerResponse | None


# Settings


class GetWebAccessRequest(BaseModel):
    """No fields: the tenant is the credential's."""

    model_config = _MODEL


class GetWebAccessResponse(WebAccessSettings):
    pass


class UpdateWebAccessRequest(BaseModel):
    model_config = _MODEL

    settings: WebAccessSettings


class UpdateWebAccessResponse(WebAccessSettings):
    pass


class GetRunSettingsRequest(BaseModel):
    """No fields: the tenant is the credential's."""

    model_config = _MODEL


class GetRunSettingsResponse(RunSettings):
    pass


class UpdateRunSettingsRequest(BaseModel):
    model_config = _MODEL

    settings: RunSettings


class UpdateRunSettingsResponse(RunSettings):
    pass


class SetDefaultRunCapRequest(BaseModel):
    model_config = _MODEL

    cap: int


class SetTenantRunCapRequest(BaseModel):
    """The one request that names a tenant: the operator's object, allow-listed (ruling R9)."""

    model_config = _MODEL

    workspace_id: str
    cap: int | None


class GetStepWorkRequest(BaseModel):
    """The Protocol's ``idempotency_key`` is the request's ``Idempotency-Key`` header (ADR 0020
    amendment 7; section 2: the operation is mutating), never a body field."""

    model_config = _MODEL

    run_id: str
    fencing: int = Field(ge=1)


class GetStepWorkResponse(BaseModel):
    model_config = _MODEL

    assignment: StepAssignment | None  # None: 204, no box step is ready


class ReportStepResultRequest(BaseModel):
    model_config = _MODEL

    run_id: str
    step_id: str
    fencing: int = Field(ge=1)
    result: StepResult


class GetStepItemsRequest(BaseModel):
    model_config = _MODEL

    run_id: str
    node_id: str
    item_index: int | None = Field(ge=0)
    # The public operationId the caller is serving (additive, glue#367; a caller on an earlier
    # kernel sends none, ADR 0021 point 8), as ``AuthorizeRequest.operation_id`` (oaf-kernel#212)
    # and ``ApprovalViewRequest.operation_id`` (oaf-kernel#228) carry it: ``CURRENT_OPERATION`` is
    # set in ``oaf-api`` and does not cross into ``oaf-orchestrator``. It decides only the
    # assistant's ``run (on-behalf-of)``, admitted while it is ``previewExpression``
    # (``STEP_ITEMS_ON_BEHALF_OF_OPERATION``); the handler serves the call inside
    # ``serving_operation`` with it and forwards it to M1 when it re-asks the bound read. It can
    # only narrow: none, or any other value, refuses that credential, and a person's session, API
    # key or delegation is decided as before. **A gap in the contract text**: section 2's row lists
    # the Protocol's parameters only, and the glue repository's row needs the same amendment.
    operation_id: str | None = None


class GetStepItemsResponse(BaseModel):
    model_config = _MODEL

    items: list[Item]


@contract(module="m09", major=1)
class OrchestratorInternalV1(Protocol):
    """M09's internal listener in ``oaf-orchestrator``, ``/internal/m09/v1/…`` (ADR 0020).

    One method per row of section 2's declaration table, in its order; nothing else. ``callers``
    holds the **bare** service identity of ADR 0020 point 3, and only callers a section 2 Protocol
    comment names. ``kinds`` is section 2's per operation; ``kinds=None`` only for
    ``queue_health``, ``claim_is_current`` and ``generations_in_use``, which answer no tenant
    data. The operator
    run-settings operations take ``session`` and the implementation runs ``M01.require_operator``;
    they are never ``kinds=None``, which would drop the session check. The triggered operations
    admit only ``job``, from ``triggers``. ``errors`` is the operation's section 3 row plus
    ``auth.forbidden``.

    ``begin_operation``'s idempotency key (ADR 0020 amendment 7) includes the ledger entry's state
    version, so the box's second call after an approval is answered from the ledger's current
    state rather than replayed. The three step-work operations are phase 4's (P4S-18), declared
    at phase 4 start; ``get_step_work`` is mutating because it records the step as assigned to the
    claim, and its idempotency key is the request's ``Idempotency-Key``.
    """

    # ------------------------------------------------------------ runs

    @operation(
        callers=frozenset({"api"}),
        # ``job``: only a job bound to an alert rule, for its rule's published workflow (amended
        # 2026-11-20, glue#372, P4S-40; ``Runs.start_run``). The listener admits the kind; the
        # implementation admits the binding, and refuses every other job with auth.forbidden.
        kinds=frozenset({"session", "api_key", "run", "delegation", "job"}),
        mutating=True,
        errors=(
            "run.definition_not_found",
            "run.definition_not_published",
            "run.child_not_pinned",
            "run.bundle_check_failed",
            "auth.forbidden",
        ),
        max_body_bytes=DEFAULT_MAX_BODY_BYTES,
        returns_secret=False,
    )
    async def start_run(self, request: StartRunRequest) -> StartRunResponse: ...

    @operation(
        # ``worker``: the event worker runs M6's and M8's run-end jobs under its own service
        # token, and reads the run it grades here with the job's credential
        # (OpenAgenticFramework#76).
        callers=frozenset({"api", "worker"}),
        kinds=frozenset({"session", "api_key", "run", "delegation", "job"}),
        mutating=False,
        errors=("run.not_found", "auth.forbidden"),
        max_body_bytes=DEFAULT_MAX_BODY_BYTES,
        returns_secret=False,
    )
    async def get_run(self, request: GetRunRequest) -> GetRunResponse: ...

    @operation(
        callers=frozenset({"api"}),
        kinds=frozenset({"session", "api_key", "run", "delegation"}),
        mutating=False,
        errors=("request.validation", "request.bad_cursor", "auth.forbidden"),
        max_body_bytes=DEFAULT_MAX_BODY_BYTES,
        returns_secret=False,
    )
    async def list_runs(self, request: ListRunsRequest) -> ListRunsResponse: ...

    @operation(
        callers=frozenset({"api"}),
        kinds=frozenset({"session", "api_key", "delegation"}),
        mutating=True,
        errors=("run.not_found", "run.not_cancellable", "auth.forbidden"),
        max_body_bytes=DEFAULT_MAX_BODY_BYTES,
        returns_secret=False,
    )
    async def cancel_run(self, request: CancelRunRequest) -> CancelRunResponse: ...

    @operation(
        callers=frozenset({"api"}),
        kinds=frozenset({"session", "api_key", "delegation"}),
        mutating=True,
        errors=(
            "run.not_found",
            "run.not_long_lived",
            "run.not_accepting_input",
            "auth.forbidden",
        ),
        max_body_bytes=DEFAULT_MAX_BODY_BYTES,
        returns_secret=False,
    )
    async def send_input(self, request: SendInputRequest) -> SendInputResponse: ...

    @operation(
        callers=frozenset({"orchestrator"}),
        kinds=frozenset({"run"}),
        mutating=False,
        errors=("run.not_found", "run_operation.stale_fencing", "auth.forbidden"),
        max_body_bytes=DEFAULT_MAX_BODY_BYTES,
        returns_secret=False,
    )
    async def list_inputs(self, request: ListInputsRequest) -> ListInputsResponse: ...

    @operation(
        callers=frozenset({"api"}),
        kinds=frozenset({"session", "api_key"}),
        mutating=True,
        errors=("auth.forbidden",),
        max_body_bytes=DEFAULT_MAX_BODY_BYTES,
        returns_secret=False,
    )
    async def cancel_runs_of(self, request: CancelRunsOfRequest) -> Cancelled: ...

    @operation(
        callers=frozenset({"api"}),
        kinds=frozenset({"session"}),  # owner: the implementation authorizes the owner role
        mutating=False,
        errors=("auth.forbidden",),
        max_body_bytes=DEFAULT_MAX_BODY_BYTES,
        returns_secret=False,
    )
    async def export_runs_for_tenant(self, request: ExportRunsForTenantRequest) -> RunExportBatch:
        """Not mutating: a mutating declaration would copy every exported page into
        ``oaf_internal_idempotency`` for 24 hours, beyond run retention and the tenant purge."""
        ...

    @operation(
        callers=frozenset({"api"}),
        kinds=None,  # installation scope: no tenant credential, no tenant data
        mutating=False,
        errors=("auth.forbidden",),
        max_body_bytes=DEFAULT_MAX_BODY_BYTES,
        returns_secret=False,
    )
    async def queue_health(self, request: QueueHealthRequest) -> QueueHealthResponse: ...

    @operation(
        callers=frozenset({"runner", "api"}),
        kinds=frozenset({"run", "session", "api_key"}),
        mutating=False,
        errors=("run.not_found", "auth.forbidden"),
        max_body_bytes=DEFAULT_MAX_BODY_BYTES,
        returns_secret=False,
    )
    async def get_run_pins(self, request: GetRunPinsRequest) -> GetRunPinsResponse: ...

    # ------------------------------------------------------------ events

    @operation(
        callers=frozenset({"orchestrator"}),
        kinds=frozenset({"run"}),
        mutating=True,
        errors=(
            "run.not_found",
            "run.event_type_invalid",
            "run.event_too_large",
            "run.ended",
            "run_operation.stale_fencing",
            "auth.forbidden",
        ),
        max_body_bytes=DEFAULT_MAX_BODY_BYTES,
        returns_secret=False,
    )
    async def append_events(self, request: AppendEventsRequest) -> AppendEventsResponse: ...

    @operation(
        callers=frozenset({"api"}),
        kinds=frozenset({"session", "api_key", "run", "delegation"}),
        mutating=False,
        errors=("run.not_found", "run.event_cursor_invalid", "auth.forbidden"),
        max_body_bytes=DEFAULT_MAX_BODY_BYTES,
        returns_secret=False,
    )
    async def read_events(self, request: ReadEventsRequest) -> ReadEventsResponse: ...

    # ------------------------------------------------------------ box reports

    @operation(
        callers=frozenset({"runner"}),
        kinds=frozenset({"run"}),
        mutating=True,
        errors=("run_operation.stale_fencing", "auth.forbidden"),
        max_body_bytes=DEFAULT_MAX_BODY_BYTES,
        returns_secret=False,
    )
    async def report_box_state(self, request: ReportBoxStateRequest) -> Done: ...

    @operation(
        callers=frozenset({"runner"}),
        kinds=None,  # no tenant credential, no tenant data: a definer keyed on the run row
        mutating=False,
        errors=("auth.forbidden",),
        max_body_bytes=DEFAULT_MAX_BODY_BYTES,
        returns_secret=False,
    )
    async def claim_is_current(self, request: ClaimIsCurrentRequest) -> ClaimCurrent: ...

    @operation(
        callers=frozenset({"runner"}),
        kinds=frozenset({"run"}),
        mutating=True,  # may open the run's card for the host
        # Never deduplicated: every poll for one host has the same logical key, and a stored
        # ``pending`` replayed to a later poll would hide the person's answer. One card per run
        # and host makes the call safe to repeat.
        deduplicated=False,
        errors=("run.not_found", "run.ended", "run_operation.stale_fencing", "auth.forbidden"),
        max_body_bytes=DEFAULT_MAX_BODY_BYTES,
        returns_secret=False,
    )
    async def ask_host(self, request: AskHostRequest) -> AskHostResponse: ...

    @operation(
        callers=frozenset({"runner"}),
        kinds=frozenset({"run"}),
        mutating=True,
        errors=("run.not_found", "run.ended", "run_operation.stale_fencing", "auth.forbidden"),
        max_body_bytes=DEFAULT_MAX_BODY_BYTES,
        returns_secret=False,
    )
    async def report_host_refused(self, request: ReportHostRefusedRequest) -> Done: ...

    @operation(
        callers=frozenset({"api"}),
        kinds=None,  # installation-wide, generation digests only: no tenant credential or data
        mutating=False,
        errors=("auth.forbidden",),
        max_body_bytes=DEFAULT_MAX_BODY_BYTES,
        returns_secret=False,
    )
    async def generations_in_use(
        self, request: GenerationsInUseRequest
    ) -> GenerationsInUseResponse:
        """``Runs.generations_in_use`` (amended 2026-12-10, OpenAgenticFramework#35): what M05's
        ``collect_release_generations`` must keep for runs."""
        ...

    # ------------------------------------------------------------ operation ledger

    @operation(
        callers=frozenset({"orchestrator"}),
        kinds=frozenset({"run"}),
        mutating=True,
        errors=(
            "run_operation.stale_fencing",
            "run_operation.intent_mismatch",
            "run.ended",
            "auth.forbidden",
        ),
        max_body_bytes=DEFAULT_MAX_BODY_BYTES,
        returns_secret=False,
    )
    async def begin_operation(self, request: BeginOperationRequest) -> BeginOperationResponse: ...

    @operation(
        callers=frozenset({"orchestrator"}),
        kinds=frozenset({"run"}),
        mutating=True,
        errors=(
            "run_operation.not_found",
            "run_operation.stale_fencing",
            "run_operation.already_completed",
            "auth.forbidden",
        ),
        max_body_bytes=DEFAULT_MAX_BODY_BYTES,
        returns_secret=False,
    )
    async def complete_operation(
        self, request: CompleteOperationRequest
    ) -> CompleteOperationResponse: ...

    # Amended 2026-11-28, OpenAgenticFramework#597: ``api`` too. M06's and M08's write boundary
    # reads the entry under the assistant's own run credential to check its ``change_risk``
    # (section 2 *Changing a target that has been published*); without it every risky write of an
    # ever-published target is refused even after a person approved it.
    @operation(
        callers=frozenset({"orchestrator", "api"}),
        kinds=frozenset({"run"}),
        mutating=False,
        errors=("run_operation.not_found", "auth.forbidden"),
        max_body_bytes=DEFAULT_MAX_BODY_BYTES,
        returns_secret=False,
    )
    async def get_operation(self, request: GetOperationRequest) -> GetOperationResponse: ...

    @operation(
        callers=frozenset({"orchestrator"}),
        kinds=frozenset({"run"}),
        mutating=False,
        errors=("run.not_found", "auth.forbidden"),
        max_body_bytes=DEFAULT_MAX_BODY_BYTES,
        returns_secret=False,
    )
    async def list_run_operations(
        self, request: ListRunOperationsRequest
    ) -> ListRunOperationsResponse: ...

    # ------------------------------------------------------------ pending actions

    @operation(
        callers=frozenset({"orchestrator", "api"}),
        kinds=frozenset({"session", "api_key", "run", "delegation"}),
        mutating=True,
        errors=(
            "pending_action.run_not_waitable",
            "pending_action.deadline_invalid",
            "pending_action.deadline_outcome_not_allowed",
            "pending_action.kind_not_allowed",
            "pending_action.changed_since_approval",
            "auth.forbidden",
        ),
        max_body_bytes=DEFAULT_MAX_BODY_BYTES,
        returns_secret=False,
    )
    async def create_pending_action(
        self, request: CreatePendingActionRequest
    ) -> CreatePendingActionResponse: ...

    @operation(
        callers=frozenset({"api"}),
        # ``approval_link``: its own open pending action only (oaf-kernel#220).
        kinds=frozenset({"session", "api_key", "run", "delegation", "approval_link"}),
        mutating=False,
        errors=("pending_action.not_found", "auth.forbidden"),
        max_body_bytes=DEFAULT_MAX_BODY_BYTES,
        returns_secret=False,
    )
    async def get_pending_action(
        self, request: GetPendingActionRequest
    ) -> GetPendingActionResponse: ...

    @operation(
        callers=frozenset({"api"}),
        kinds=frozenset({"session", "api_key", "delegation"}),
        mutating=False,
        errors=("request.bad_cursor", "auth.forbidden"),
        max_body_bytes=DEFAULT_MAX_BODY_BYTES,
        returns_secret=False,
    )
    async def list_pending_actions(
        self, request: ListPendingActionsRequest
    ) -> ListPendingActionsResponse: ...

    @operation(
        callers=frozenset({"api"}),
        # Never ``run``: a run never answers a pending action (ruling R12).
        kinds=frozenset({"session", "api_key", "delegation", "approval_link"}),
        mutating=True,
        errors=(
            "pending_action.not_found",
            "pending_action.already_answered",
            "pending_action.self_answer",
            "pending_action.expired",
            "pending_action.form_invalid",
            "auth.forbidden",
        ),
        max_body_bytes=DEFAULT_MAX_BODY_BYTES,
        returns_secret=False,
    )
    async def answer_pending_action(
        self, request: AnswerPendingActionRequest
    ) -> AnswerPendingActionResponse: ...

    @operation(
        callers=frozenset({"api"}),
        kinds=frozenset({"run"}),  # the assistant's own run, forwarded by M06/M08
        mutating=True,
        errors=(
            "pending_action.not_approved",
            "pending_action.changed_since_approval",
            "pending_action.already_used",
            "auth.forbidden",
        ),
        max_body_bytes=DEFAULT_MAX_BODY_BYTES,
        returns_secret=False,
    )
    async def consume_approved_action(self, request: ConsumeApprovedActionRequest) -> Done: ...

    # ------------------------------------------------------------ triggered starts

    @operation(
        callers=frozenset({"triggers"}),
        kinds=frozenset({"job"}),
        mutating=True,
        errors=(
            "run.trigger_limit_reached",
            "run.definition_not_found",
            "run.definition_not_published",
            "request.validation",
            "auth.unauthenticated",
            # Also a job whose bound trigger is not ``trigger_id``, or pins another target.
            "auth.forbidden",
        ),
        max_body_bytes=DEFAULT_MAX_BODY_BYTES,
        returns_secret=False,
    )
    async def start_triggered_run(
        self, request: StartTriggeredRunRequest
    ) -> StartTriggeredRunResponse: ...

    @operation(
        callers=frozenset({"triggers"}),
        kinds=frozenset({"job"}),
        mutating=False,
        errors=("auth.forbidden",),
        max_body_bytes=DEFAULT_MAX_BODY_BYTES,
        returns_secret=False,
    )
    async def get_triggered_run(
        self, request: GetTriggeredRunRequest
    ) -> GetTriggeredRunResponse: ...

    @operation(
        callers=frozenset({"triggers"}),
        kinds=frozenset({"job"}),
        mutating=False,  # it only waits; a replayed None would outlive the answer
        errors=("auth.forbidden",),
        max_body_bytes=DEFAULT_MAX_BODY_BYTES,
        returns_secret=False,
    )
    async def await_trigger_response(
        self, request: AwaitTriggerResponseRequest
    ) -> AwaitTriggerResponseResponse: ...

    # ------------------------------------------------------------ settings

    @operation(
        callers=frozenset({"api"}),
        kinds=frozenset({"session", "api_key"}),
        mutating=False,
        errors=("auth.forbidden",),
        max_body_bytes=DEFAULT_MAX_BODY_BYTES,
        returns_secret=False,
    )
    async def get_run_settings(self, request: GetRunSettingsRequest) -> GetRunSettingsResponse: ...

    @operation(
        callers=frozenset({"api"}),
        kinds=frozenset({"session", "api_key"}),
        mutating=True,
        errors=("run_settings.retention_out_of_range", "auth.forbidden"),
        max_body_bytes=DEFAULT_MAX_BODY_BYTES,
        returns_secret=False,
    )
    async def update_run_settings(
        self, request: UpdateRunSettingsRequest
    ) -> UpdateRunSettingsResponse: ...

    @operation(
        callers=frozenset({"orchestrator"}),
        kinds=frozenset({"session"}),  # operator: the implementation runs M01.require_operator
        mutating=True,
        errors=("run_settings.cap_out_of_range", "auth.forbidden"),
        max_body_bytes=DEFAULT_MAX_BODY_BYTES,
        returns_secret=False,
    )
    async def set_default_run_cap(self, request: SetDefaultRunCapRequest) -> Done: ...

    @operation(
        callers=frozenset({"orchestrator"}),
        kinds=frozenset({"session"}),  # operator: the implementation runs M01.require_operator
        mutating=True,
        errors=("tenant.not_found", "run_settings.cap_out_of_range", "auth.forbidden"),
        max_body_bytes=DEFAULT_MAX_BODY_BYTES,
        returns_secret=False,
    )
    async def set_tenant_run_cap(self, request: SetTenantRunCapRequest) -> Done: ...

    @operation(
        callers=frozenset({"api"}),
        kinds=frozenset({"session", "api_key"}),
        mutating=False,
        errors=("auth.forbidden",),
        max_body_bytes=DEFAULT_MAX_BODY_BYTES,
        returns_secret=False,
    )
    async def get_web_access(self, request: GetWebAccessRequest) -> GetWebAccessResponse: ...

    # Which sites agents may reach is an admin's decision, in person: a session only, never an API
    # key; the implementation refuses a session below admin (OpenAgenticFramework#55).
    @operation(
        callers=frozenset({"api"}),
        kinds=frozenset({"session"}),
        mutating=True,
        errors=("auth.forbidden",),
        max_body_bytes=DEFAULT_MAX_BODY_BYTES,
        returns_secret=False,
    )
    async def update_web_access(
        self, request: UpdateWebAccessRequest
    ) -> UpdateWebAccessResponse: ...

    # ------------------------------------------------------------ step work (phase 4)

    @operation(
        callers=frozenset({"orchestrator"}),
        kinds=frozenset({"run"}),
        mutating=True,
        errors=(
            "run.not_found",
            "run_operation.stale_fencing",
            "run.ended",
            "auth.forbidden",
        ),
        max_body_bytes=DEFAULT_MAX_BODY_BYTES,
        returns_secret=False,
    )
    async def get_step_work(self, request: GetStepWorkRequest) -> GetStepWorkResponse: ...

    @operation(
        callers=frozenset({"orchestrator"}),
        kinds=frozenset({"run"}),
        mutating=True,
        errors=(
            "run.step_not_found",
            "run_operation.stale_fencing",
            "run.ended",
            "request.validation",
            "auth.forbidden",
        ),
        max_body_bytes=DEFAULT_MAX_BODY_BYTES,
        returns_secret=False,
    )
    async def report_step_result(self, request: ReportStepResultRequest) -> Done: ...

    # ``run`` is the assistant's on-behalf-of run only, serving ``previewExpression`` on a bound run
    # (amended 2026-11-19, glue#367); any other run credential is ``auth.forbidden``.
    @operation(
        # ``worker`` and ``job`` (amended 2026-11-26, glue#507): the event worker runs M8's run-end
        # job under its own service token and reads a node-named test's items here with the job's
        # credential; M9 admits only a plain (unbound) job, and only for an ended workflow test run.
        callers=frozenset({"api", "worker"}),
        kinds=frozenset({"session", "api_key", "run", "delegation", "job"}),
        mutating=False,
        errors=(
            "run.not_found",
            "run.step_not_found",
            "run.data_not_kept",
            "auth.forbidden",
        ),
        max_body_bytes=DEFAULT_MAX_BODY_BYTES,
        returns_secret=False,
    )
    async def get_step_items(self, request: GetStepItemsRequest) -> GetStepItemsResponse: ...

    # The run view's step rows (amended 2026-11-19, glue#356; oaf-kernel#223): the last row of
    # section 2's table.
    @operation(
        callers=frozenset({"api"}),
        kinds=frozenset({"session", "api_key", "delegation"}),
        mutating=False,
        errors=("run.not_found", "auth.forbidden"),
        max_body_bytes=DEFAULT_MAX_BODY_BYTES,
        returns_secret=False,
    )
    async def list_run_steps(self, request: ListRunStepsRequest) -> ListRunStepsResponse: ...


# Section 3, *Secondary reads for an on-behalf-of run* (amended 2026-11-19, glue#357): creating an
# ``assistant_change`` pending action reads the draft its ``confirms`` names through
# ``M08.approval_view`` or ``M06.approval_view`` (R26), for an ``assistant_change`` only; the kind
# of the target decides which of the two is checked, and each is admitted on that one target only
# (``confirmed_target``; a pending action of any other kind admits no read). The row is keyed by
# the public operationId, the value the gateway binds as ``CURRENT_OPERATION``
# (``serving_operation``) for the request the assistant's run makes; neither ``approval_view`` nor
# the internal ``create_pending_action`` carries a row of its own (M09 section 3: the served
# operation names them, never the internal callee it reaches).
OPERATION_READS: tuple[OperationReads, ...] = (
    OperationReads(
        operation_id="createPendingAction",
        reads=frozenset({"workflow.read", "agent.read"}),
        bound_to="confirmed_target",
    ),
)
