# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""M09's section 2 Protocols and the internal declaration ``OrchestratorInternalV1``.

Every expected value below is typed from the glue repository's ``M09-orchestrator.md``: section 2
(the Protocols and *The internal-operation declaration*, ruled 2026-11-03 (run-ahead), oaf-kernel#20
and its review round 1), section 3 (each row's errors) and section 5 (the codes). Nothing expected
is imported from the module under test: a table read back from the declaration agrees with whatever
the declaration becomes.

The callers and credential kinds declared here are the internal-call allow-list (ADR 0020 point 2),
so a widened kind or an added caller is a security defect, and the per-operation table fails on it.
"""

import ast
import inspect
import pathlib
import typing
from collections.abc import AsyncIterator
from typing import Any, cast, get_args, get_origin

import pytest
from pydantic import BaseModel

from oaf_kernel.contracts import m09_orchestrator as m09
from oaf_kernel.internal import mount_internal
from oaf_kernel.internal.contract import (
    ContractId,
    contract_id,
    declared_operations,
    operation_path,
)
from oaf_kernel.pagination import Page

ADR_DEFAULT_MAX_BODY_BYTES = 1024 * 1024  # ADR 0020 amendment 8; no M09 row states another cap

# ---------------------------------------------------------------- section 2, typed

# Every method of every section 2 Protocol, by Protocol. StepWork joined the internal declaration
# at phase 4 start (P4S-18, glue#348; oaf-kernel#32).
SECTION_2_METHODS: dict[str, frozenset[str]] = {
    "Runs": frozenset(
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
            "list_run_steps",  # amended 2026-11-19, glue#356 (oaf-kernel#223)
            "generations_in_use",  # amended 2026-12-10, OpenAgenticFramework#35
        }
    ),
    "RunEvents": frozenset({"append_events", "read_events"}),
    "BoxReports": frozenset(
        {
            "report_box_state",
            "claim_is_current",
            "ask_host",  # amended 2026-12-19, OpenAgenticFramework#55
            "report_host_refused",  # amended 2026-12-19, OpenAgenticFramework#55
        }
    ),
    "OperationLedger": frozenset(
        {"begin_operation", "complete_operation", "get_operation", "list_run_operations"}
    ),
    "PendingActions": frozenset(
        {
            "create_pending_action",
            "get_pending_action",
            "list_pending_actions",
            "answer_pending_action",
            "consume_approved_action",
        }
    ),
    "TriggeredRuns": frozenset(
        {"start_triggered_run", "get_triggered_run", "await_trigger_response"}
    ),
    "RunSettingsApi": frozenset(
        {
            "get_run_settings",
            "update_run_settings",
            "set_default_run_cap",
            "set_tenant_run_cap",
            "get_web_access",  # amended 2026-12-19, OpenAgenticFramework#55
            "update_web_access",  # amended 2026-12-19, OpenAgenticFramework#55
        }
    ),
    "StepWork": frozenset({"get_step_work", "report_step_result", "get_step_items"}),
}

S = "session"
K = "api_key"
R = "run"
D = "delegation"
J = "job"
L = "approval_link"

# (callers, kinds, mutating, errors besides auth.forbidden), one row of the declaration table each.
Row = tuple[frozenset[str], frozenset[str] | None, bool, tuple[str, ...]]

TABLE: dict[str, Row] = {
    # Phase 4 (section 2 declaration table, P4S-18): the step executor's two box-facing calls,
    # and the person's read of a past run's items.
    "get_step_work": (
        frozenset({"orchestrator"}),
        frozenset({R}),
        True,
        ("run.not_found", "run_operation.stale_fencing", "run.ended"),
    ),
    "report_step_result": (
        frozenset({"orchestrator"}),
        frozenset({R}),
        True,
        ("run.step_not_found", "run_operation.stale_fencing", "run.ended", "request.validation"),
    ),
    # ``run``: the assistant's on-behalf-of run serving ``previewExpression`` (glue#367).
    # ``worker`` and ``job``: M8's run-end job grades a node-named workflow test (glue#507).
    "get_step_items": (
        frozenset({"api", "worker"}),
        frozenset({S, K, R, D, J}),
        False,
        ("run.not_found", "run.step_not_found", "run.data_not_kept"),
    ),
    # The run view's step rows (amended 2026-11-19, glue#356; oaf-kernel#223).
    "list_run_steps": (frozenset({"api"}), frozenset({S, K, D}), False, ("run.not_found",)),
    # job: only a job bound to an alert rule, which the implementation checks (glue#372, P4S-40).
    "start_run": (
        frozenset({"api"}),
        frozenset({S, K, R, D, J}),
        True,
        (
            "run.definition_not_found",
            "run.definition_not_published",
            "run.child_not_pinned",
            "run.bundle_check_failed",
        ),
    ),
    # ``worker``: the event worker's run-end jobs read the run they grade (OpenAgenticFramework#76).
    "get_run": (
        frozenset({"api", "worker"}),
        frozenset({S, K, R, D, J}),
        False,
        ("run.not_found",),
    ),
    "list_runs": (
        frozenset({"api"}),
        frozenset({S, K, R, D}),
        False,
        ("request.validation", "request.bad_cursor"),
    ),
    "cancel_run": (
        frozenset({"api"}),
        frozenset({S, K, D}),
        True,
        ("run.not_found", "run.not_cancellable"),
    ),
    "send_input": (
        frozenset({"api"}),
        frozenset({S, K, D}),
        True,
        ("run.not_found", "run.not_long_lived", "run.not_accepting_input"),
    ),
    "list_inputs": (
        frozenset({"orchestrator"}),
        frozenset({R}),
        False,
        ("run.not_found", "run_operation.stale_fencing"),
    ),
    "cancel_runs_of": (frozenset({"api"}), frozenset({S, K}), True, ()),
    "export_runs_for_tenant": (frozenset({"api"}), frozenset({S}), False, ()),
    "queue_health": (frozenset({"api"}), None, False, ()),
    "get_run_pins": (
        frozenset({"runner", "api"}),
        frozenset({R, S, K}),
        False,
        ("run.not_found",),
    ),
    "append_events": (
        frozenset({"orchestrator"}),
        frozenset({R}),
        True,
        (
            "run.not_found",
            "run.event_type_invalid",
            "run.event_too_large",
            "run.ended",
            "run_operation.stale_fencing",
        ),
    ),
    "read_events": (
        frozenset({"api"}),
        frozenset({S, K, R, D}),
        False,
        ("run.not_found", "run.event_cursor_invalid"),
    ),
    "report_box_state": (
        frozenset({"runner"}),
        frozenset({R}),
        True,
        ("run_operation.stale_fencing",),
    ),
    "claim_is_current": (frozenset({"runner"}), None, False, ()),
    "ask_host": (
        frozenset({"runner"}),
        frozenset({R}),
        True,
        ("run.not_found", "run.ended", "run_operation.stale_fencing"),
    ),
    "report_host_refused": (
        frozenset({"runner"}),
        frozenset({R}),
        True,
        ("run.not_found", "run.ended", "run_operation.stale_fencing"),
    ),
    "generations_in_use": (frozenset({"api"}), None, False, ()),
    "begin_operation": (
        frozenset({"orchestrator"}),
        frozenset({R}),
        True,
        ("run_operation.stale_fencing", "run_operation.intent_mismatch", "run.ended"),
    ),
    "complete_operation": (
        frozenset({"orchestrator"}),
        frozenset({R}),
        True,
        (
            "run_operation.not_found",
            "run_operation.stale_fencing",
            "run_operation.already_completed",
        ),
    ),
    "get_operation": (
        frozenset({"orchestrator", "api"}),
        frozenset({R}),
        False,
        ("run_operation.not_found",),
    ),
    "list_run_operations": (frozenset({"orchestrator"}), frozenset({R}), False, ("run.not_found",)),
    "create_pending_action": (
        frozenset({"orchestrator", "api"}),
        frozenset({S, K, R, D}),
        True,
        (
            "pending_action.run_not_waitable",
            "pending_action.deadline_invalid",
            "pending_action.deadline_outcome_not_allowed",
            "pending_action.kind_not_allowed",
            "pending_action.changed_since_approval",
        ),
    ),
    "get_pending_action": (
        frozenset({"api"}),
        frozenset({S, K, R, D, L}),  # L: its own open action only (oaf-kernel#220)
        False,
        ("pending_action.not_found",),
    ),
    "list_pending_actions": (
        frozenset({"api"}),
        frozenset({S, K, D}),
        False,
        ("request.bad_cursor",),
    ),
    "answer_pending_action": (
        frozenset({"api"}),
        frozenset({S, K, D, L}),
        True,
        (
            "pending_action.not_found",
            "pending_action.already_answered",
            "pending_action.self_answer",
            "pending_action.expired",
            "pending_action.form_invalid",
        ),
    ),
    "consume_approved_action": (
        frozenset({"api"}),
        frozenset({R}),
        True,
        (
            "pending_action.not_approved",
            "pending_action.changed_since_approval",
            "pending_action.already_used",
        ),
    ),
    "start_triggered_run": (
        frozenset({"triggers"}),
        frozenset({J}),
        True,
        # oaf-kernel#216: a trigger's target that does not exist, or is not live; a request
        # without one; and (``auth.forbidden``) one its bound trigger does not pin.
        (
            "run.trigger_limit_reached",
            "run.definition_not_found",
            "run.definition_not_published",
            "request.validation",
            "auth.unauthenticated",
        ),
    ),
    "get_triggered_run": (frozenset({"triggers"}), frozenset({J}), False, ()),
    "await_trigger_response": (frozenset({"triggers"}), frozenset({J}), False, ()),
    "get_run_settings": (frozenset({"api"}), frozenset({S, K}), False, ()),
    "get_web_access": (frozenset({"api"}), frozenset({S, K}), False, ()),
    "update_web_access": (frozenset({"api"}), frozenset({S}), True, ()),  # admin, in person
    "update_run_settings": (
        frozenset({"api"}),
        frozenset({S, K}),
        True,
        ("run_settings.retention_out_of_range",),
    ),
    "set_default_run_cap": (
        frozenset({"orchestrator"}),
        frozenset({S}),
        True,
        ("run_settings.cap_out_of_range",),
    ),
    "set_tenant_run_cap": (
        frozenset({"orchestrator"}),
        frozenset({S}),
        True,
        ("tenant.not_found", "run_settings.cap_out_of_range"),
    ),
}

SECTION_5_CODES = frozenset(
    {
        "run.not_found",
        "run.not_cancellable",
        "run.definition_not_found",
        "run.definition_not_published",
        "run.child_not_pinned",
        "run.bundle_check_failed",
        "run.trigger_limit_reached",
        "run.not_long_lived",
        "run.not_accepting_input",
        "run.ended",
        "run.event_type_invalid",
        "run.event_too_large",
        "run.event_cursor_invalid",
        "run.step_not_found",
        "run.data_not_kept",
        "run_operation.not_found",
        "run_operation.stale_fencing",
        "run_operation.intent_mismatch",
        "run_operation.already_completed",
        "pending_action.not_found",
        "pending_action.already_answered",
        "pending_action.self_answer",
        "pending_action.expired",
        "pending_action.form_invalid",
        "pending_action.not_approved",
        "pending_action.already_used",
        "pending_action.kind_not_allowed",
        "pending_action.run_not_waitable",
        "pending_action.deadline_invalid",
        "pending_action.deadline_outcome_not_allowed",
        "pending_action.changed_since_approval",
        "run_settings.retention_out_of_range",
        "run_settings.cap_out_of_range",
    }
)
# Section 5: "Kernel codes also returned".
KERNEL_CODES = frozenset(
    {
        "auth.unauthenticated",
        "auth.forbidden",
        "request.validation",
        "request.bad_id",
        "request.bad_cursor",
    }
)
# Named by a section 3 row but owned by another module: ``setWorkspaceRunCap`` answers M02's
# ``tenant.not_found`` for a workspace that does not exist. Exactly this one, on that one row.
OTHER_MODULE_CODES = {"tenant.not_found": "set_tenant_run_cap"}

TRIGGERED = frozenset({"start_triggered_run", "get_triggered_run", "await_trigger_response"})
OPERATOR_SETTINGS = frozenset({"set_default_run_cap", "set_tenant_run_cap"})
NO_KIND = frozenset({"queue_health", "claim_is_current", "generations_in_use"})

# The same names ``tests/internal/test_module_contracts.py`` refuses; that file asserts the two
# lists agree.
TENANT_FIELD_NAMES = frozenset(
    {"tenant_id", "tenant", "workspace_id", "buyer_id", "admitted_tenants"}
)
# R9: the operator names a tenant as the object. The one exemption the contract states.
TENANT_FIELD_EXEMPTIONS = frozenset({("SetTenantRunCapRequest", "workspace_id")})


def _ops() -> dict[str, Any]:
    return {op.name: op for op in declared_operations(m09.OrchestratorInternalV1)}


def _protocol_methods(protocol: type) -> set[str]:
    return {
        name
        for name, member in vars(protocol).items()
        if not name.startswith("_") and inspect.isfunction(member)
    }


# ---------------------------------------------------------------- the issue's named tests


def test_every_section_2_method_is_a_declared_operation() -> None:
    """Both ways: every section 2 method is an operation, and the declaration holds nothing
    section 2 does not name. An added operation fails here."""
    for name, methods in SECTION_2_METHODS.items():
        assert _protocol_methods(getattr(m09, name)) == methods, name

    section_2 = frozenset().union(*SECTION_2_METHODS.values())
    assert set(_ops()) == section_2 == set(TABLE)
    # 29 through phase 3, plus the three step-work operations, plus list_run_steps (glue#356),
    # plus list_run_operations (oaf-kernel#253), plus ask_host, report_host_refused,
    # get_web_access and update_web_access (OpenAgenticFramework#55)
    assert len(_ops()) == 39


@pytest.mark.parametrize("name", sorted(TABLE))
def test_internal_declaration_kinds_callers_and_mutating(name: str) -> None:
    """Section 7's name. One row of the table, every field asserted separately, so a widened kind
    names itself."""
    callers, kinds, mutating, errors = TABLE[name]
    spec = _ops()[name].spec

    assert spec.callers == callers, f"{name}: callers"
    assert spec.kinds == kinds, f"{name}: credential kinds"
    assert spec.mutating is mutating, f"{name}: mutating"
    assert spec.errors == (*errors, "auth.forbidden"), f"{name}: errors, in the contract's order"
    assert spec.returns_secret is False, f"{name}: returns_secret"
    assert spec.max_body_bytes == ADR_DEFAULT_MAX_BODY_BYTES, f"{name}: max_body_bytes"


@pytest.mark.parametrize("name", sorted(TABLE))
def test_every_declared_error_is_in_section_5_or_the_kernel_list(name: str) -> None:
    for code in _ops()[name].spec.errors:
        if code in OTHER_MODULE_CODES:
            assert OTHER_MODULE_CODES[code] == name, f"{name}: {code} is not this row's"
            continue
        assert code in SECTION_5_CODES | KERNEL_CODES, f"{name}: {code}"


def test_triggered_runs_admit_only_job_from_triggers() -> None:
    """The triggered operations admit ``job`` from ``triggers`` and nothing else; and no other
    operation admits ``triggers``, so the firing's job credential reaches only these three. The one
    other operations that admit ``job`` are ``get_run`` and ``get_step_items``, from ``api`` and the
    event ``worker`` (M8's run-end job grades a node-named test, glue#507), and ``start_run``, from
    ``api`` only: M6's and M8's run-end jobs read the run they grade in their
    own tenant (oaf-kernel#208), and the event worker is the process that runs them under its own
    service token (OpenAgenticFramework#76); an alert rule's bound job starts its rule's workflow
    (glue#372). oaf-triggers can call neither."""
    ops = _ops()
    for name in TRIGGERED:
        assert ops[name].spec.callers == {"triggers"}, name
        assert ops[name].spec.kinds == {"job"}, name
    admits_job = set()
    for name, op in ops.items():
        if name in TRIGGERED:
            continue
        assert "triggers" not in op.spec.callers, name
        if op.spec.kinds is not None and "job" in op.spec.kinds:
            admits_job.add(name)
    assert admits_job == {"get_run", "get_step_items", "start_run"}
    assert ops["get_run"].spec.callers == {"api", "worker"}
    assert ops["get_step_items"].spec.callers == {"api", "worker"}
    assert ops["start_run"].spec.callers == {"api"}


def test_queue_health_and_claim_is_current_declare_no_kind() -> None:
    """Exactly these three (``generations_in_use`` from 2026-12-10) are ``kinds=None``: no tenant
    credential and no tenant data."""
    assert {name for name, op in _ops().items() if op.spec.kinds is None} == NO_KIND
    for name in NO_KIND:
        response = _ops()[name].response_model
        assert not {"tenant_id", "workspace_id"} & set(response.model_fields), name


def test_operator_settings_declare_session_kind() -> None:
    """Never ``kinds=None``, which would drop the session check ``require_operator`` relies on."""
    for name in OPERATOR_SETTINGS:
        spec = _ops()[name].spec
        assert spec.kinds == {"session"}, name
        assert spec.callers == {"orchestrator"}, name


def _tenant_fields(model: type[BaseModel], seen: frozenset[type] = frozenset()) -> set[str]:
    """``Model.field`` for every tenant-naming field, nested models included."""
    found: set[str] = set()
    for field, info in model.model_fields.items():
        if field in TENANT_FIELD_NAMES:
            found.add(f"{model.__name__}.{field}")
        for nested in _models_in(info.annotation):
            if nested not in seen:
                found |= _tenant_fields(nested, seen | {model})
    return found


def _models_in(annotation: Any) -> list[type[BaseModel]]:
    if isinstance(annotation, type) and issubclass(annotation, BaseModel):
        return [annotation]
    return [m for arg in get_args(annotation) for m in _models_in(arg)]


def test_internal_declaration_models_carry_no_tenant_id() -> None:
    """Section 7's name. Rules 1: the tenant is the forwarded credential's. Checked through nested
    models too, and the one R9 exemption is asserted to be present, so the exemption cannot hide a
    second field."""
    found = set()
    for op in _ops().values():
        found |= _tenant_fields(op.request_model)
    assert found == {f"{model}.{field}" for model, field in TENANT_FIELD_EXEMPTIONS}


def test_the_tenant_field_walker_sees_a_nested_field() -> None:
    """The control for the test above: a walker that sees nothing passes for free."""

    class Inner(BaseModel):
        tenant_id: str

    class Outer(BaseModel):
        inner: list[Inner] | None

    assert _tenant_fields(Outer) == {"Inner.tenant_id"}


# ---------------------------------------------------------------- the declaration's shape


def test_the_declaration_is_m09_major_1_on_its_paths() -> None:
    assert contract_id(m09.OrchestratorInternalV1) == ContractId("m09", 1)
    for name in _ops():
        assert operation_path("m09", 1, name) == f"/internal/m09/v1/{name}"


def test_the_event_worker_reaches_only_the_two_reads() -> None:
    """The event worker holds a service token of its own (``worker``) and runs every module's event
    jobs under it. On M9 it may read a run and, for M8's test grading, a test run's node items
    (glue#507), and nothing else: another operation admitting it would let any job credential the
    worker binds reach that operation too."""
    admits_worker = {name for name, op in _ops().items() if "worker" in op.spec.callers}
    assert admits_worker == {"get_run", "get_step_items"}


def test_callers_are_bare_service_names() -> None:
    for name, op in _ops().items():
        for caller in op.spec.callers:
            assert caller in {"api", "orchestrator", "runner", "triggers", "worker"}, (
                f"{name}: {caller}"
            )


def test_every_operation_states_every_field_at_its_declaration() -> None:
    """A default and a stated value make the same spec, so this reads the source."""
    source = pathlib.Path(m09.__file__).read_text()
    stated: dict[str, set[str]] = {}
    for node in ast.walk(ast.parse(source)):
        if isinstance(node, ast.ClassDef) and node.name == "OrchestratorInternalV1":
            for member in node.body:
                if isinstance(member, ast.AsyncFunctionDef):
                    for dec in member.decorator_list:
                        if isinstance(dec, ast.Call) and getattr(dec.func, "id", "") == "operation":
                            stated[member.name] = {kw.arg for kw in dec.keywords if kw.arg}
    assert set(stated) == set(TABLE)
    keywords = {"callers", "kinds", "mutating", "errors", "max_body_bytes", "returns_secret"}
    # ``ask_host`` also states that it is never deduplicated (OpenAgenticFramework#55).
    also = {"ask_host": {"deduplicated"}}
    for name, found in stated.items():
        assert found == keywords | also.get(name, set()), name


def _camel(name: str) -> str:
    return "".join(part.capitalize() for part in name.split("_"))


def _protocol_method(name: str) -> Any:
    for protocol in SECTION_2_METHODS:
        member = vars(getattr(m09, protocol)).get(name)
        if member is not None:
            return member
    raise AssertionError(name)


@pytest.mark.parametrize("name", sorted(TABLE))
def test_each_request_holds_the_protocol_parameters_except_ctx(name: str) -> None:
    request = _ops()[name].request_model
    assert request.__name__ == f"{_camel(name)}Request"
    params = [p for p in inspect.signature(_protocol_method(name)).parameters if p != "self"]
    assert "ctx" not in request.model_fields
    if name == "start_run":  # the contract's own example: section 2's StartRunRequest itself
        assert request is m09.StartRunRequest
        return
    if params and params[0] == "ctx":
        params = params[1:]
    if name.startswith("list_") and "page" in params:  # PageParams is not a model
        params = [p for p in params if p != "page"] + ["limit", "cursor"]
    if name == "export_runs_for_tenant":  # a cursor page over the wire
        params = ["cursor"]
    if name == "get_step_work":  # its key is the Idempotency-Key header (section 2, P4S-18)
        assert _ops()[name].spec.mutating is True
        params = [p for p in params if p != "idempotency_key"]
    if name == "get_step_items":  # the served operation crosses the listener (glue#367)
        params = [*params, "operation_id"]
    assert list(request.model_fields) == params


# The scalar and empty returns, wrapped; these are themselves the response models.
WRAPPED = {
    "claim_is_current": "ClaimCurrent",
    "cancel_runs_of": "Cancelled",
    "export_runs_for_tenant": "RunExportBatch",
    "report_box_state": "Done",
    "report_host_refused": "Done",
    "consume_approved_action": "Done",
    "set_default_run_cap": "Done",
    "set_tenant_run_cap": "Done",
    "report_step_result": "Done",
}


@pytest.mark.parametrize("name", sorted(TABLE))
def test_each_response_holds_the_protocol_return_value(name: str) -> None:
    response = _ops()[name].response_model
    returned = typing.get_type_hints(_protocol_method(name))["return"]
    if name in WRAPPED:
        assert response.__name__ == WRAPPED[name]
        if returned is type(None):
            assert response.model_fields == {}
        elif get_origin(returned) is AsyncIterator:
            assert get_args(returned) == (m09.RunExportRecord,)
            assert set(response.model_fields) == {"records", "next_cursor"}
        else:
            (field,) = response.model_fields.values()
            assert field.annotation is returned
        return

    assert response.__name__ == f"{_camel(name)}Response"
    fields = response.model_fields
    if get_origin(returned) is list:
        assert set(fields) == {"items"}
        assert fields["items"].annotation == returned
    elif type(None) in get_args(returned):
        expected = {
            "get_triggered_run": "run",
            "await_trigger_response": "response",
            "get_step_work": "assignment",
        }[name]
        assert list(fields) == [expected]
        assert fields[expected].annotation == returned
    else:
        assert isinstance(returned, type) and issubclass(response, returned)
        assert fields.keys() == returned.model_fields.keys()
        if issubclass(returned, Page):
            assert issubclass(response, Page)


def test_the_set_tenant_run_cap_request_is_the_only_one_naming_a_workspace() -> None:
    assert set(m09.SetTenantRunCapRequest.model_fields) == {"workspace_id", "cap"}


async def _never_resolves(connection: Any, call: Any) -> Any:
    raise AssertionError("no call is made in a mount test")


def test_the_declaration_mounts_on_a_listener() -> None:
    """What oaf-orchestrator's listener does with it; a missing method is a TypeError at mount."""
    from fastapi import FastAPI

    impl = type("Impl", (), {name: (lambda self, request: None) for name in TABLE})()
    app = FastAPI()
    mount_internal(
        app,
        "m09",
        1,
        impl,
        m09.OrchestratorInternalV1,
        engine=cast(Any, None),
        context_resolver=_never_resolves,
        idempotency_schema="m09_test",
    )
    mounted = {route.path for route in app.routes if getattr(route, "path", "").startswith("/int")}
    assert mounted == {f"/internal/m09/v1/{name}" for name in TABLE}

    kept = {n: (lambda self, request: None) for n in TABLE if n != "get_run"}
    partial = type("Partial", (), kept)
    with pytest.raises(TypeError, match="get_run"):
        mount_internal(
            FastAPI(),
            "m09",
            1,
            partial(),
            m09.OrchestratorInternalV1,
            engine=cast(Any, None),
            context_resolver=_never_resolves,
            idempotency_schema="m09_test",
        )


def test_ask_host_is_never_deduplicated() -> None:
    """Every poll for one host carries the same logical key; a stored ``pending`` replayed for a
    later poll would hide the person's answer for ever (OpenAgenticFramework#55, review round 1).
    One card per run and host already makes the call safe to repeat."""
    assert _ops()["ask_host"].spec.deduplicated is False
