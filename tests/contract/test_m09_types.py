# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""M09 value types, the shared pins and ``BOX_REPORTABLE_TYPES``.

Expected values are typed from ``M09-orchestrator.md`` section 2 *Models* (with the field lists
ruled 2026-11-03 (run-ahead)), section 1 ``pending_actions`` and section 4 *Box-reportable types*
in the glue repository, **not** imported from the module under test: a test whose expected set
comes from the constant it checks agrees with whatever that constant becomes.

Each refusal is paired with the nearest accepted input, so a validator that refuses everything (or
nothing) fails here.
"""

from datetime import UTC, datetime, timedelta
from typing import Any, get_args

import pytest
from pydantic import ValidationError

from oaf_kernel.contracts import m09_orchestrator as m09
from oaf_kernel.contracts.m09_orchestrator import (
    BOX_REPORTABLE_TYPES,
    BoxState,
    ConfirmedCall,
    DefinitionRef,
    PendingAction,
    PendingActionAnswer,
    PendingActionCreate,
    RunStatus,
    StartRunRequest,
    TriggerLimits,
)


def test_run_status_is_exactly_the_eight_states() -> None:
    assert get_args(RunStatus) == (
        "queued",
        "starting",
        "running",
        "waiting",
        "succeeded",
        "failed",
        "cancelled",
        "timed_out",
    )


def test_box_reportable_types_are_the_section_4_set() -> None:
    assert isinstance(BOX_REPORTABLE_TYPES, frozenset)
    assert BOX_REPORTABLE_TYPES == {
        "run.engine.started",
        "run.log.appended",
        "run.output.produced",
        "run.engine.finished",
        "run.engine.failed",
        "run.llm_call.started",
        "run.llm_call.completed",
        "run.tool_call.started",
        "run.tool_call.completed",
        "run.progress.reported",
        "run.input.marked_untrusted",
        "run.limit.reached",
        "run.input.accepted",
    }
    # Transitions M9 decides itself are never accepted from a box.
    for decided in ("run.run.succeeded", "run.run.failed", "run.step.started", "run.box.lost"):
        assert decided not in BOX_REPORTABLE_TYPES


def test_run_event_and_cursor_are_the_ones_from_run_events() -> None:
    from oaf_kernel import run_events

    assert m09.RunEvent is run_events.RunEvent
    assert m09.EventCursor is run_events.EventCursor
    assert "RunEvent" in m09.__all__ and "EventCursor" in m09.__all__
    batch = m09.EventBatch(items=[], reset=True)
    assert batch.reset is True and batch.items == []


def test_definition_ref_requires_version_for_published() -> None:
    published = DefinitionRef(kind="agent", id="agt_1", version=3)
    assert published.version == 3 and published.test_snapshot_id is None
    StartRunRequest(definition=published, input={}, idempotency_key="k1")

    # A test run names a snapshot instead of a version, and must say it is a test.
    snapshot = DefinitionRef(kind="agent", id="agt_1", version=None, test_snapshot_id="snp_1")
    StartRunRequest(definition=snapshot, input={}, test=True, idempotency_key="k2")
    with pytest.raises(ValidationError):
        StartRunRequest(definition=snapshot, input={}, test=False, idempotency_key="k3")

    # Neither a version nor a snapshot names nothing -- except an agent, whose version M9 resolves
    # to the current published one at queue time (phase 3, Gap 10).
    with pytest.raises(ValidationError):
        DefinitionRef(kind="workflow", id="wf_1", version=None)
    latest = DefinitionRef(kind="agent", id="agt_1")
    assert latest.version is None
    StartRunRequest(definition=latest, input={}, idempotency_key="k4")


def test_an_omitted_input_is_the_empty_input() -> None:
    """OpenAgenticFramework#593 point 2: ``startRun`` treats an omitted ``input`` as ``{}``."""
    agent = DefinitionRef(kind="agent", id="agt_1")
    assert StartRunRequest(definition=agent, idempotency_key="k").input == {}
    assert (
        StartRunRequest.model_validate(
            {"definition": {"kind": "agent", "id": "agt_1"}, "idempotency_key": "k"}
        ).input
        == {}
    )
    with pytest.raises(ValidationError):
        DefinitionRef(kind="agent", id="agt_1", version=0)

    assert set(get_args(DefinitionRef.model_fields["kind"].annotation)) == {
        "agent",
        "workflow",
        "quick_agent",
        "diagnostic",
        "assistant",
        "system",
    }
    DefinitionRef(kind="diagnostic", id="diagnostic", version=1)
    with pytest.raises(ValidationError):
        DefinitionRef(kind="builder", id="x", version=1)  # type: ignore[arg-type]


def _create(**overrides: Any) -> PendingActionCreate:
    fields: dict[str, Any] = {
        "kind": "assistant_change",
        "run_id": "run_1",
        "step_id": None,
        "subject": "Publish the agent",
        "description": "Add a tool",
        "form_schema": None,
        "deadline": None,
        "deadline_outcome": None,
        "confirms": {
            "operation_id": "updateAgentDraft",
            "target_kind": "agent",
            "target_id": "agt_1",
            "revision": 4,
        },
    }
    fields.update(overrides)
    return PendingActionCreate.model_validate(fields)


def test_assistant_change_requires_confirms() -> None:
    created = _create()
    assert created.confirms == ConfirmedCall(
        operation_id="updateAgentDraft", target_kind="agent", target_id="agt_1", revision=4
    )
    with pytest.raises(ValidationError):
        _create(confirms=None)
    # Another kind does not need it.
    _create(kind="workflow_approval", confirms=None)
    _create(kind="form", confirms=None, form_schema={"type": "object"})
    with pytest.raises(ValidationError):
        _create(kind="question")
    # The decision is one of three.
    for decision in ("approve", "reject", "submit"):
        PendingActionAnswer(decision=decision)  # type: ignore[arg-type]
    with pytest.raises(ValidationError):
        PendingActionAnswer(decision="approved")  # type: ignore[arg-type]


def test_confirmed_call_may_bind_one_request_body() -> None:
    """``request_digest`` (oaf-kernel#204): optional, and when given it is a 64-character
    lowercase-hex SHA-256 — ``oaf_kernel.undo.body_digest`` of the digested part of the request.
    The encoding is the one M01's ``ServedRequest.body_digest`` and this module's
    ``start_body_digest`` already use, so a producer and the receiving module compute one value
    with one function. Which fields are digested is the receiving operation's contract, not this
    field's."""
    from oaf_kernel.contracts.m01_identity import ServedRequest
    from oaf_kernel.undo import body_digest

    fields = {
        "operation_id": "startAgentTestRun",
        "target_kind": "agent",
        "target_id": "agt_1",
        "revision": 4,
    }
    assert ConfirmedCall(**fields).request_digest is None  # type: ignore[arg-type]
    digest = body_digest({"input": {"question": "one"}, "thread_key": "thr-1"})
    assert ConfirmedCall(**fields, request_digest=digest).request_digest == digest  # type: ignore[arg-type]
    # One encoder for all three: M01's served request, M09's replay key and this field.
    assert ServedRequest(body_digest=digest).body_digest == digest
    assert m09.start_body_digest({"input": {"question": "one"}, "thread_key": "thr-1"}) == digest
    for refused in ("sha256:" + digest, "A" * 64, digest[:-1], "", digest + "0"):
        with pytest.raises(ValidationError):
            ConfirmedCall(**fields, request_digest=refused)  # type: ignore[arg-type]
    # Still no field the contract does not name.
    with pytest.raises(ValidationError):
        ConfirmedCall.model_validate({**fields, "request_body": {"input": {}}})


def test_box_state_literals() -> None:
    from oaf_kernel.contracts import m10_runner

    assert set(get_args(BoxState)) == {"started", "exited", "lost"}
    # Defined once, here; M10 imports it and the package pin, never redefines them.
    assert m10_runner.BoxState is BoxState
    assert m10_runner.PackagePin is m09.PackagePin
    m09.PackagePin(package="acme.tools", version="1.2.0", identity_digest=None)
    pin = m09.ToolPin(
        package=None,
        package_version=None,
        tool_id="diag.effect.keyed",
        schema_version=1,
        identity_digest=None,
    )
    assert pin.tool_id == "diag.effect.keyed"
    with pytest.raises(ValidationError):
        m09.ToolPin.model_validate({**pin.model_dump(), "extra": 1})


def test_pending_action_has_every_section_1_column() -> None:
    # Every column, plus ``tool_id`` and ``proposed_call``, which are the ledger entry's
    # (oaf-orchestrator#76, OpenAgenticFramework#27).
    assert set(PendingAction.model_fields) == {
        "id",
        "kind",
        "run_id",
        "step_id",
        "created_by_kind",
        "created_by_subject",
        "created_by_run",
        "ledger_key",
        "confirms",
        "content_hash",
        "used_at",
        "change_diff",
        "subject",
        "description",
        "form_schema",
        "deadline",
        "deadline_outcome",
        "status",
        "answered_by",
        "answered_by_kind",
        "comment",
        "form_values",
        "answered_at",
        "tool_id",
        "proposed_call",
    }
    assert set(get_args(PendingAction.model_fields["kind"].annotation)) == {
        "tool_approval",
        "workflow_approval",
        "form",
        "assistant_change",
        "unknown_outcome",
        "host_access",  # OpenAgenticFramework#55
    }
    assert set(get_args(PendingAction.model_fields["status"].annotation)) == {
        "open",
        "approved",
        "rejected",
        "expired",
        "cancelled",
    }
    action = PendingAction(
        id="pa_1",
        kind="tool_approval",
        run_id="run_1",
        step_id="stp_1",
        created_by_kind="run",
        created_by_subject=None,
        created_by_run="run_1",
        ledger_key="led_1",
        confirms=None,
        content_hash=None,
        used_at=None,
        change_diff=None,
        subject="Send the email",
        description="",
        form_schema=None,
        deadline=datetime(2026, 11, 5, tzinfo=UTC),
        deadline_outcome="reject",
        status="open",
        answered_by=None,
        answered_by_kind=None,
        comment=None,
        form_values=None,
        answered_at=None,
    )
    # oaf-orchestrator#76: additive, so a producer on an earlier kernel that omits it validates.
    assert action.tool_id is None
    assert action.model_copy(update={"tool_id": "tool.planted.act"}).tool_id == "tool.planted.act"
    for bad in (
        {"answered_by_kind": "run"},
        {"created_by_kind": "approval_link"},
        {"deadline_outcome": "ignore"},
        {"tenant_id": "ten_1"},
    ):
        with pytest.raises(ValidationError):
            PendingAction.model_validate({**action.model_dump(), **bad})
    PendingAction.model_validate({**action.model_dump(), "answered_by_kind": "deadline"})


def test_trigger_limits_bounds_and_defaults() -> None:
    limits = TriggerLimits()
    assert (limits.max_running, limits.max_starts_per_minute) == (10, 60)
    TriggerLimits(max_running=1, max_starts_per_minute=1)
    TriggerLimits(max_running=1000, max_starts_per_minute=6000)
    for bad in (
        {"max_running": 0},
        {"max_running": 1001},
        {"max_starts_per_minute": 0},
        {"max_starts_per_minute": 6001},
    ):
        with pytest.raises(ValidationError):
            TriggerLimits.model_validate(bad)


def test_the_response_header_allow_list_is_the_two_names_the_contract_gives() -> None:
    """The respond node's allow-list, typed from the phase 4 plan (``Content-Type``,
    ``Cache-Control``), not imported from the constant it checks."""
    assert isinstance(m09.TRIGGER_RESPONSE_HEADER_ALLOWLIST, frozenset)
    assert m09.TRIGGER_RESPONSE_HEADER_ALLOWLIST == {"content-type", "cache-control"}
    assert m09.allowed_response_headers(
        {"Cache-Control": "no-store", "ETag": "planted", "set-cookie": "s=1"}
    ) == {"cache-control": "no-store"}


def test_trigger_response_keeps_the_allow_listed_headers_and_drops_the_rest() -> None:
    assert m09.TriggerResponse(status=200, body={"ok": True}).headers == {}

    reply = m09.TriggerResponse(
        status=200,
        headers={
            "Content-Type": "text/html; charset=utf-8",
            "cache-control": "no-store",
            "Set-Cookie": "session=planted",
            "X-Planted": "1",
        },
        body="<p>planted</p>",
    )
    # Both allow-listed names survive whatever case they arrived in; the other two are gone.
    assert reply.headers == {
        "content-type": "text/html; charset=utf-8",
        "cache-control": "no-store",
    }

    # Dropped, never rejected: a reply carrying nothing but ``Set-Cookie`` is still a reply.
    dropped = m09.TriggerResponse(status=204, headers={"Set-Cookie": "session=planted"}, body=None)
    assert dropped.headers == {} and dropped.status == 204


def test_a_response_header_value_that_would_split_the_reply_is_dropped() -> None:
    """A smuggled CRLF would write back the very header the allow-list drops, so a value that is
    not a field value (visible ASCII, space and tab) goes with its name."""
    assert (
        m09.TriggerResponse(
            status=200,
            headers={"Content-Type": "text/html\r\nSet-Cookie: session=planted"},
            body="",
        ).headers
        == {}
    )
    assert m09.TriggerResponse(
        status=200, headers={"Content-Type": "text/html"}, body=""
    ).headers == {"content-type": "text/html"}


def test_a_header_outside_the_allow_list_is_dropped_whatever_its_value_is() -> None:
    """Review round 1: the name decides. A ``Set-Cookie`` whose value is not even a string must
    still cost the reply nothing — refusing there would fail a run over a header it does not need,
    which is the one thing "dropped, never rejected" rules out."""
    for junk in (None, 5, {"nested": True}, ["list"]):
        reply = m09.TriggerResponse.model_validate(
            {
                "status": 200,
                "body": {"ok": True},
                "headers": {"Content-Type": "application/json", "Set-Cookie": junk},
            }
        )
        assert reply.headers == {"content-type": "application/json"}, junk
    # A name that is not a string is not in the allow-list either, so it goes the same way.
    assert (
        m09.TriggerResponse.model_validate(
            {"status": 200, "body": None, "headers": {5: "planted"}}
        ).headers
        == {}
    )


def test_trigger_response_is_still_the_strict_model_of_section_2() -> None:
    for bad in (
        {"status": 99, "body": None},
        {"status": 600, "body": None},
        {"status": 200, "body": None, "cookies": {}},
        # An allow-listed name with a value of the wrong type is a programming error, not a
        # tenant's header: it is reported rather than dropped.
        {"status": 200, "body": None, "headers": {"Content-Type": 5}},
        {"status": 200, "body": None, "headers": ["Content-Type"]},
    ):
        with pytest.raises(ValidationError):
            m09.TriggerResponse.model_validate(bad)
    m09.TriggerResponse.model_validate({"status": 200, "body": None, "headers": {}})


# --- slices 3 and 4 (S30-2, S30-3) -----------------------------------------------------------


def test_start_run_request_untrusted_input_is_additive_and_defaults_off() -> None:
    published = DefinitionRef(kind="agent", id="agt_1", version=1)
    plain = StartRunRequest(definition=published, input={}, idempotency_key="k1")
    assert plain.untrusted_input is False
    marked = StartRunRequest(
        definition=published, input={}, idempotency_key="k1", untrusted_input=True
    )
    assert marked.untrusted_input is True


def test_run_thread_id_is_additive_nullable_and_never_empty() -> None:
    assert m09.Run.model_fields["thread_id"].default is None
    assert not m09.Run.model_fields["thread_id"].is_required()
    fields: dict[str, Any] = {
        "id": "run_1",
        "kind": "agent",
        "definition": DefinitionRef(kind="agent", id="agt_1", version=1),
        "status": "queued",
        "status_reason": None,
        "failed_step": None,
        "limit_hit": None,
        "parent_run_id": None,
        "root_run_id": "run_1",
        "awaited": False,
        "trigger": None,
        "started_by": {"kind": "user", "id": "usr_1"},
        "test": False,
        "summary_only": False,
        "long_lived": False,
        "untrusted_input_seen": False,
        "input": {},
        "output": None,
        "data_kept": True,
        "started_at": None,
        "ended_at": None,
    }
    assert m09.Run.model_validate(fields).thread_id is None  # a payload from before the field
    assert m09.Run.model_validate({**fields, "thread_id": "thr_1"}).thread_id == "thr_1"
    with pytest.raises(ValidationError):
        m09.Run.model_validate({**fields, "thread_id": ""})


# --- listRuns: who started a run, and two more filters (additive) ---------------------------


def _summary_fields() -> dict[str, Any]:
    return {
        "id": "run_1",
        "kind": "agent",
        "definition": {"kind": "assistant", "id": "assistant", "version": 1},
        "status": "running",
        "trigger_id": None,
        "parent_run_id": None,
        "test": False,
        "started_at": None,
        "ended_at": None,
        "started_by": {"kind": "api_key", "id": "key_1"},
    }


def test_run_summary_carries_started_by_as_run_does() -> None:
    assert (
        m09.RunSummary.model_fields["started_by"].annotation
        is m09.Run.model_fields["started_by"].annotation
    )
    assert m09.RunSummary.model_fields["started_by"].is_required()
    summary = m09.RunSummary.model_validate(_summary_fields())
    assert summary.started_by.kind == "api_key" and summary.started_by.id == "key_1"
    assert summary.model_dump(mode="json")["started_by"] == {"kind": "api_key", "id": "key_1"}
    with pytest.raises(ValidationError):
        m09.RunSummary.model_validate(
            {k: v for k, v in _summary_fields().items() if k != "started_by"}
        )
    with pytest.raises(ValidationError):
        m09.RunSummary.model_validate(
            {**_summary_fields(), "started_by": {"kind": "robot", "id": "x_1"}}
        )


def test_run_filter_definition_kind_and_started_by_are_additive_and_off_by_default() -> None:
    for name in ("definition_kind", "started_by"):
        assert m09.RunFilter.model_fields[name].default is None
        assert not m09.RunFilter.model_fields[name].is_required()
    assert m09.RunFilter.model_validate({}).definition_kind is None
    assert m09.RunFilter.model_validate({}).started_by is None
    assert set(get_args(m09.RunDefinitionKindFilter)) == {"agent", "workflow", "assistant"}
    for kind in ("agent", "workflow", "assistant"):
        assert m09.RunFilter(definition_kind=kind).definition_kind == kind
    for refused in ("diagnostic", "system", "quick_agent", ""):
        with pytest.raises(ValidationError):
            m09.RunFilter.model_validate({"definition_kind": refused})
    assert m09.RunFilter(started_by="usr_1").started_by == "usr_1"
    with pytest.raises(ValidationError):
        m09.RunFilter(started_by="")


@pytest.mark.parametrize("key", ["a", "x" * 200, "claim-1:implement", "A.b_c:d-e"])
def test_idempotency_key_pattern_admits_the_contracts_keys(key: str) -> None:
    assert m09.IDEMPOTENCY_KEY_PATTERN.fullmatch(key)


@pytest.mark.parametrize("key", ["", "x" * 201, "a b", "a/b", "a\n", "ñ", "a=b"])
def test_idempotency_key_pattern_refuses_anything_else(key: str) -> None:
    assert m09.IDEMPOTENCY_KEY_PATTERN.fullmatch(key) is None


def test_start_body_digest_is_sha256_of_canonical_json() -> None:
    import hashlib

    one = {"input": {"message": "hola", "n": 1}, "definition": {"kind": "agent", "id": "agt_1"}}
    reordered = {
        "definition": {"id": "agt_1", "kind": "agent"},
        "input": {"n": 1, "message": "hola"},
    }
    assert m09.start_body_digest(one) == m09.start_body_digest(reordered)
    canonical = '{"definition":{"id":"agt_1","kind":"agent"},"input":{"message":"hola","n":1}}'
    assert m09.start_body_digest(one) == hashlib.sha256(canonical.encode()).hexdigest()
    assert m09.start_body_digest(one) != m09.start_body_digest({**one, "untrusted_input": True})
    # Non-ASCII is hashed as its UTF-8, not as an escape.
    accented = {"input": {"message": "ñ"}}
    expected = hashlib.sha256('{"input":{"message":"ñ"}}'.encode()).hexdigest()
    assert m09.start_body_digest(accented) == expected
    assert m09.IDEMPOTENCY_KEY_TTL_S == 86400


def test_start_body_digest_is_pinned_for_a_fixed_body() -> None:
    """A fixed body's digest, as a literal: an encoder change (key order, separators, escaping)
    fails here rather than splitting a replay from its first request."""
    body = {
        "untrusted_input": True,
        "input": {"message": "revisa ñ", "factory": {"claim_id": "c1", "stage": "review"}},
        "definition": {"version": 3, "kind": "agent", "id": "agt_1"},
        "thread_key": None,
    }
    assert m09.start_body_digest(body) == (
        "8cc08191e73e07b31e13d39fc6cb0cf3c292f955ee6ce4893ba07bdddbded837"
    )


@pytest.mark.parametrize("value", [float("nan"), float("inf"), float("-inf")])
def test_start_body_digest_refuses_non_finite_floats(value: float) -> None:
    with pytest.raises(ValueError):
        m09.start_body_digest({"input": {"x": value}})


def test_a_ledger_entry_carries_its_args_digest_and_an_old_one_reads_without() -> None:
    """oaf-kernel#176: additive. An entry built without the digest still validates (``None``);
    one built with it keeps it through a JSON round trip."""
    from datetime import UTC, datetime

    from oaf_kernel.contracts.m09_orchestrator import LedgerEntry, ToolPin

    now = datetime(2026, 11, 18, tzinfo=UTC)
    base = {
        "key": "k",
        "run_id": "run_x",
        "step_id": "s",
        "item_index": 0,
        "tool": ToolPin(
            package=None, package_version=None, tool_id="t", schema_version=1, identity_digest=None
        ),
        "state": "intended",
        "fencing": 1,
        "created_at": now,
        "updated_at": now,
    }
    assert LedgerEntry(**base).args_digest is None
    entry = LedgerEntry(**base, args_digest="sha256:planted")
    assert LedgerEntry.model_validate_json(entry.model_dump_json()).args_digest == "sha256:planted"


# --- Step (listRunSteps), section 2 amended 2026-11-19 (glue#356, round 1; oaf-kernel#223) -------

_AT = datetime(2026, 11, 19, 12, 0, tzinfo=UTC)


def _step(**fields: Any) -> dict[str, Any]:
    row: dict[str, Any] = {
        "id": "stp_node",
        "run_id": "run_1",
        "seq": 1,
        "node_id": "fetch",
        "parent_step_id": None,
        "item_index": None,
        "attempt": 1,
        "status": "succeeded",
        "node_finished": True,
        "port": None,
        "outputs": {},
        "skip_reason": None,
        "started_at": _AT,
        "ended_at": _AT,
    }
    return {**row, **fields}


def test_step_row_status_is_exactly_the_seven_states() -> None:
    assert get_args(m09.StepRowStatus) == (
        "queued",
        "running",
        "waiting",
        "succeeded",
        "failed",
        "skipped",
        "cancelled",
    )


def test_step_fields_are_section_2s_in_order() -> None:
    assert list(m09.Step.model_fields) == [
        "id",
        "run_id",
        "seq",
        "node_id",
        "parent_step_id",
        "item_index",
        "attempt",
        "status",
        "node_finished",
        "port",
        "outputs",
        "skip_reason",
        "started_at",
        "ended_at",
    ]
    assert list(m09.ItemsSummary.model_fields) == ["count", "items"]
    assert set(get_args(m09.StepSkipReason)) == {
        "no_items",
        "branch_not_taken",
        "upstream_skipped",
        "already_responded",
    }


def test_step_node_and_item_rows_and_their_parent() -> None:
    assert m09.Step.model_validate(_step()).parent_step_id is None
    item = m09.Step.model_validate(
        _step(id="stp_item", item_index=0, parent_step_id="stp_node", node_finished=False)
    )
    assert item.parent_step_id == "stp_node"
    for bad in (
        _step(parent_step_id="stp_other"),  # a node row names no parent
        _step(id="stp_item", item_index=0, parent_step_id=None, node_finished=False),
        _step(id="stp_item", item_index=0, parent_step_id="stp_item", node_finished=False),
        _step(id="stp_item", item_index=0, parent_step_id="stp_node"),  # node_finished on an item
        _step(id="stp_item", item_index=-1, parent_step_id="stp_node", node_finished=False),
    ):
        with pytest.raises(ValidationError):
            m09.Step.model_validate(bad)


def test_step_numbers_start_at_one() -> None:
    for field in ("seq", "attempt"):
        assert getattr(m09.Step.model_validate(_step(**{field: 1})), field) == 1
        with pytest.raises(ValidationError):
            m09.Step.model_validate(_step(**{field: 0}))


def test_step_times_outputs_and_node_finished_follow_the_status() -> None:
    queued = _step(status="queued", started_at=None, ended_at=None, outputs=None)
    assert m09.Step.model_validate({**queued, "node_finished": False}).status == "queued"
    running = {**queued, "status": "running", "started_at": _AT, "node_finished": False}
    assert m09.Step.model_validate(running).ended_at is None
    for bad in (
        {**queued, "node_finished": False, "started_at": _AT},  # queued has not started
        {**running, "ended_at": _AT},  # not ended
        {**running, "outputs": {}},  # no outputs before the row ends
        {**running, "node_finished": True},  # a node still going is not finished
    ):
        with pytest.raises(ValidationError):
            m09.Step.model_validate(bad)
    # An ended row may carry outputs, or None (summary-only).
    assert m09.Step.model_validate(_step(outputs=None)).outputs is None


def test_step_skip_reason_only_when_skipped() -> None:
    skipped = m09.Step.model_validate(_step(status="skipped", skip_reason="no_items"))
    assert skipped.skip_reason == "no_items"
    with pytest.raises(ValidationError):
        m09.Step.model_validate(_step(skip_reason="no_items"))
    with pytest.raises(ValidationError):
        m09.Step.model_validate(_step(status="skipped", skip_reason="other"))


def test_step_outputs_keep_inline_items_a_reference_and_a_file_over_json() -> None:
    outputs = {
        "main": {"count": 1, "items": [{"n": 1}]},
        "big": {"count": 3, "items": {"file_id": "file_1", "count": 3, "size_bytes": 40}},
        "file": {"$file": "file_2", "name": "r.csv", "content_type": "text/csv", "size": 1},
    }
    row = m09.Step.model_validate(_step(outputs=outputs))
    assert row.outputs is not None
    assert isinstance(row.outputs["main"], m09.ItemsSummary)
    assert isinstance(row.outputs["big"], m09.ItemsSummary)
    assert isinstance(row.outputs["big"].items, m09.ItemsRef)
    assert isinstance(row.outputs["file"], m09.FileRef)
    back = m09.Step.model_validate_json(row.model_dump_json(by_alias=True))
    assert back == row
    with pytest.raises(ValidationError):
        m09.ItemsSummary(count=-1, items=[])


# --- proposed_call (oaf-orchestrator#135): an approval carries the call it gates ----------------


def _ledger_base() -> dict:
    from datetime import UTC, datetime

    from oaf_kernel.contracts.m09_orchestrator import ToolPin

    now = datetime(2026, 11, 23, tzinfo=UTC)
    return {
        "key": "run_x:s:0",
        "run_id": "run_x",
        "step_id": "s",
        "item_index": 0,
        "tool": ToolPin(
            package=None, package_version=None, tool_id="t", schema_version=1, identity_digest=None
        ),
        "state": "intended",
        "fencing": 1,
        "created_at": now,
        "updated_at": now,
    }


def test_the_canonical_digest_is_pinned_by_a_vector() -> None:
    """`oaf-box` carries the same four lines for the box's own use.

    A vector is what stops the two drifting into producing different digests for one call, which
    would strand every approval silently. A comment asking somebody to keep them in step is not a
    mechanism.
    """
    import pytest

    from oaf_kernel.contracts.m09_orchestrator import args_digest

    # Key order must not count, or two spellings of one call would hash differently.
    assert args_digest({"b": 2, "a": 1}) == args_digest({"a": 1, "b": 2})
    # **One vector that pins the whole canonical form.** The first version of this test pinned
    # ``args_digest({"a": 1})``, which fixes ``separators`` and **nothing else**: a single key
    # cannot be out of order, pure ASCII says nothing about ``ensure_ascii=False``, and there is no
    # non-finite value to exercise ``allow_nan=False``. Three of the four options drifted free --
    # and this is the side that **verifies**, so a drift here would refuse every box's call while
    # this test noticed nothing.
    #
    # Two keys out of order, a non-ASCII character and a nested value:
    #   canonical form: {"a":{"b":true,"n":[1,2]},"z":"caf\u00e9"}
    #
    # A literal, computed once and written down: recomputing the expected value with the same
    # library inside the test would assert that sha256 is sha256, not that this algorithm is the
    # one ``oaf-box`` also implements.
    assert args_digest({"z": "caf\u00e9", "a": {"n": [1, 2], "b": True}}) == (
        "271d31d45695c228b76f9006f56b3cd178adcf0d144bb471d6c7aedbfa915f22"
    )
    # And the fourth option: a non-finite value is refused rather than encoded as ``NaN``, which is
    # not JSON and which two implementations would not agree on.
    with pytest.raises(ValueError):
        args_digest({"x": float("nan")})


def test_the_call_travels_on_the_intent_and_the_entry() -> None:
    """One field each way, both optional.

    The engine **sends** the call (M9 is otherwise never told it) and M9 **serves** it back.
    Optional because `extra="forbid"` means an older reader rejects an unknown field rather than
    ignoring it, so both sides must accept before either emits.
    """
    from oaf_kernel.contracts.m09_orchestrator import (
        LedgerEntry,
        OperationIntent,
        ProposedCall,
        ToolPin,
        args_digest,
    )

    pin = ToolPin(
        package=None, package_version=None, tool_id="t", schema_version=1, identity_digest=None
    )
    args = {"path": "A.md"}
    digest = args_digest(args)
    intent = OperationIntent(
        run_id="run_x", step_id="s", item_index=0, tool=pin, fencing=1, args_digest=digest
    )
    assert intent.proposed_call is None, "absent by default, so an older engine is unaffected"
    call = ProposedCall(schema_version=1, input=args)
    sent = OperationIntent(
        run_id="run_x",
        step_id="s",
        item_index=0,
        tool=pin,
        fencing=1,
        args_digest=digest,
        proposed_call=call,
    )
    # Over the wire, not merely in memory: this crosses an HTTP boundary in both directions.
    assert OperationIntent.model_validate_json(sent.model_dump_json()).proposed_call == call

    base = _ledger_base() | {"args_digest": digest}
    assert LedgerEntry(**base).proposed_call is None
    served = LedgerEntry(**base, proposed_call=call)
    assert LedgerEntry.model_validate_json(served.model_dump_json()).proposed_call == call


def test_a_call_that_does_not_hash_to_the_digest_is_refused() -> None:
    """**An approval is granted against the digest**, so a call that hashes to something else is a
    call nobody approved. The two fields were free to disagree until a round said so."""
    import pytest
    from pydantic import ValidationError

    from oaf_kernel.contracts.m09_orchestrator import (
        LedgerEntry,
        OperationIntent,
        ProposedCall,
        ToolPin,
        args_digest,
    )

    pin = ToolPin(
        package=None, package_version=None, tool_id="t", schema_version=1, identity_digest=None
    )
    approved = {"path": "A.md"}
    other = {"path": "B.md"}
    with pytest.raises(ValidationError, match="nobody approved"):
        OperationIntent(
            run_id="run_x",
            step_id="s",
            item_index=0,
            tool=pin,
            fencing=1,
            args_digest=args_digest(approved),
            proposed_call=ProposedCall(schema_version=1, input=other),
        )
    with pytest.raises(ValidationError, match="not the call the row records"):
        LedgerEntry(
            **(_ledger_base() | {"args_digest": args_digest(approved)}),
            proposed_call=ProposedCall(schema_version=1, input=other),
        )


def test_only_an_intended_entry_may_carry_a_call() -> None:
    """A settled row's effect has happened; serving an executable call for it invites a second one.

    A round found the type admitting every state the prose ruled out. `state` is a field here so it
    is enforced; whether the row is still gated with an approved, unspent action is not a field of
    this type and stays M9's to apply -- said rather than implied.
    """
    import pytest
    from pydantic import ValidationError

    from oaf_kernel.contracts.m09_orchestrator import LedgerEntry, ProposedCall, args_digest

    args = {"path": "A.md"}
    call = ProposedCall(schema_version=1, input=args)
    base = _ledger_base() | {"args_digest": args_digest(args)}
    LedgerEntry(**base, proposed_call=call)  # the control: intended is fine
    for state in ("succeeded", "failed", "outcome_unknown", "reconciled"):
        with pytest.raises(ValidationError, match="only an `intended` entry"):
            LedgerEntry(**(base | {"state": state}), proposed_call=call)


def test_an_absent_call_is_still_a_key_on_the_wire() -> None:
    """**Why the rollout order is a rule and not advice.**

    "Optional" protects a reader that already knows the field. It does **not** make the field
    invisible: pydantic serialises the default as `"proposed_call": null`, and `extra="forbid"`
    rejects a key it does not know. So both consumers must accept before either producer emits --
    and this test exists because asserting the Python value is `None` says nothing about the wire.
    """
    import json

    from oaf_kernel.contracts.m09_orchestrator import OperationIntent, ToolPin, args_digest

    pin = ToolPin(
        package=None, package_version=None, tool_id="t", schema_version=1, identity_digest=None
    )
    intent = OperationIntent(
        run_id="run_x",
        step_id="s",
        item_index=0,
        tool=pin,
        fencing=1,
        args_digest=args_digest({"a": 1}),
    )
    on_the_wire = json.loads(intent.model_dump_json())
    assert "proposed_call" in on_the_wire, "if this ever stops being true, the ordering can relax"
    assert on_the_wire["proposed_call"] is None


def test_a_page_of_operations_refuses_a_proposed_call() -> None:
    """**The guard the new field had to go inside, not beside.**

    `listRunOperations` already refuses a page carrying a `result` or an `error`, because a ledger
    result is tool output and so outside content. A proposed call is model-generated text about to
    be executed -- outside content by the same definition and more plainly. The validator read
    `result` and `error` only, so this field would have passed it while breaking the principle it
    exists for.
    """
    import pytest
    from pydantic import ValidationError

    from oaf_kernel.contracts.m09_orchestrator import (
        LedgerEntry,
        ListRunOperationsResponse,
        ProposedCall,
    )

    clean = LedgerEntry(**_ledger_base())
    ListRunOperationsResponse(items=[clean], next_cursor=None)  # the control: a page is fine

    carried = LedgerEntry(
        **_ledger_base(), proposed_call=ProposedCall(schema_version=1, input={"path": "A.md"})
    )
    with pytest.raises(ValidationError, match="proposed_call"):
        ListRunOperationsResponse(items=[carried], next_cursor=None)


# --- OpenAgenticFramework#598, item 1: an assistant's catalogue import -------------------------


def _catalogue_confirms(operation_id: str = "importApiFromCatalogue") -> ConfirmedCall:
    return ConfirmedCall(
        operation_id=operation_id, target_kind="api_catalogue_entry", target_id="github", revision=1
    )


def test_catalogue_import_assistant_change_carries_its_request() -> None:
    created = PendingActionCreate(
        kind="assistant_change",
        subject="Add an API",
        description="",
        confirms=_catalogue_confirms(),
        catalogue_import={"operations": ["repos/list-for-org"], "for_target_id": "agt_x"},
    )
    assert created.catalogue_import is not None
    assert created.catalogue_import.operations == ("repos/list-for-org",)
    assert created.catalogue_import.connection_id is None


@pytest.mark.parametrize(
    ("confirms", "catalogue_import"),
    [
        # A catalogue target without the request M9 must render.
        (_catalogue_confirms(), None),
        # A catalogue target confirming any other operation.
        (_catalogue_confirms("updateApiCatalogueEntrySettings"), {"operations": ["repos/get"]}),
        # The request on a draft's assistant_change, where nothing reads it.
        (
            ConfirmedCall(
                operation_id="publishAgent", target_kind="agent", target_id="agt_x", revision=2
            ),
            {"operations": ["repos/get"]},
        ),
        # No operations.
        (_catalogue_confirms(), {"operations": []}),
    ],
)
def test_catalogue_import_request_is_required_for_and_only_for_its_target_kind(
    confirms: ConfirmedCall, catalogue_import: dict[str, Any] | None
) -> None:
    with pytest.raises(ValidationError):
        PendingActionCreate(
            kind="assistant_change",
            subject="Add an API",
            description="",
            confirms=confirms,
            catalogue_import=catalogue_import,
        )


def test_catalogue_target_kind_is_one_value_in_m05_and_m09() -> None:
    from oaf_kernel.contracts import m05_tools as m05

    assert m09.CATALOGUE_TARGET_KIND == m05.CATALOGUE_TARGET_KIND == "api_catalogue_entry"
    assert m09.CATALOGUE_IMPORT_OPERATION_ID == m05.IMPORT_OPERATION_ID


# ------------------------------------------------------- web access (OpenAgenticFramework#55)

_JUNK_HOSTS = (
    "EXAMPLE.com",
    "example.com.",
    "10.0.0.1",
    "8.8.8.8",
    "a/b",
    "example.com:443",
    "",
    " example.com",
    "localhost",
    "metadata.google.internal",
)


def test_web_access_settings_default_is_listed_only() -> None:
    assert get_args(m09.WebAccessMode) == ("any_public", "ask", "listed_only", "none")
    assert m09.WebAccessSettings().mode == "listed_only"
    assert m09.WebAccessSettings.model_validate({}).mode == "listed_only"
    with pytest.raises(ValidationError):
        m09.WebAccessSettings.model_validate({"mode": "everything"})


def test_run_settings_has_no_web_access_field() -> None:
    # An older client's settings save must not be able to carry, or default, the web mode.
    assert "web_access" not in m09.RunSettings.model_fields
    assert "mode" not in m09.RunSettings.model_fields


def test_host_access_is_a_pending_action_kind() -> None:
    assert "host_access" in get_args(m09.PendingActionKind)
    assert get_args(m09.HostAccessAnswer) == ("pending", "allowed", "denied")
    assert get_args(m09.HostScope) == ("once", "always")


@pytest.mark.parametrize("host", _JUNK_HOSTS)
@pytest.mark.parametrize("model", ["AskHostRequest", "ReportHostRefusedRequest"])
def test_host_requests_refuse_junk_hosts(model: str, host: str) -> None:
    with pytest.raises(ValidationError):
        getattr(m09, model)(run_id="run_1", fencing=1, host=host)


@pytest.mark.parametrize("model", ["AskHostRequest", "ReportHostRefusedRequest"])
def test_host_requests_take_a_plain_host_name(model: str) -> None:
    request = getattr(m09, model)(run_id="run_1", fencing=1, host="news.ycombinator.com")
    assert request.host == "news.ycombinator.com"
    with pytest.raises(ValidationError):
        getattr(m09, model)(run_id="run_1", fencing=0, host="news.ycombinator.com")


def test_ask_host_response_carries_the_answer_and_the_card() -> None:
    assert m09.AskHostResponse(answer="pending", action_id="pa_1").action_id == "pa_1"
    assert m09.AskHostResponse(answer="denied", action_id=None).answer == "denied"
    with pytest.raises(ValidationError):
        m09.AskHostResponse(answer="maybe", action_id=None)


def test_host_scope_defaults_to_none() -> None:
    assert PendingActionAnswer(decision="approve").host_scope is None
    assert PendingActionAnswer(decision="approve", host_scope="always").host_scope == "always"
    with pytest.raises(ValidationError):
        PendingActionAnswer(decision="approve", host_scope="forever")


def _run_fields() -> dict[str, Any]:
    return {
        "id": "run_1",
        "kind": "agent",
        "definition": DefinitionRef(kind="agent", id="agt_1", version=1),
        "status": "running",
        "status_reason": None,
        "failed_step": None,
        "limit_hit": None,
        "parent_run_id": None,
        "root_run_id": "run_1",
        "awaited": False,
        "trigger": None,
        "started_by": {"kind": "user", "id": "usr_1"},
        "test": False,
        "summary_only": False,
        "long_lived": False,
        "untrusted_input_seen": False,
        "input": {},
        "output": None,
        "data_kept": True,
        "started_at": None,
        "ended_at": None,
    }


def test_run_hosts_default_empty_and_capped() -> None:
    run = m09.Run.model_validate(_run_fields())  # a payload from before the fields
    assert (run.refused_hosts, run.denied_hosts) == ((), ())
    assert m09.MAX_RECORDED_HOSTS == 64
    hosts = tuple(f"h{i}.example.com" for i in range(64))
    assert (
        len(m09.Run.model_validate({**_run_fields(), "refused_hosts": hosts}).refused_hosts) == 64
    )
    for field in ("refused_hosts", "denied_hosts"):
        with pytest.raises(ValidationError):
            m09.Run.model_validate({**_run_fields(), field: (*hosts, "h64.example.com")})


_NOW = datetime(2026, 12, 18, 12, 0, tzinfo=UTC)


@pytest.mark.parametrize(
    ("run_deadline", "expected"),
    [
        (None, _NOW + timedelta(seconds=600)),
        (_NOW + timedelta(minutes=30), _NOW + timedelta(seconds=600)),
        (_NOW + timedelta(minutes=5), _NOW + timedelta(minutes=4)),
        (_NOW + timedelta(seconds=30), _NOW),
        (_NOW - timedelta(minutes=1), _NOW),
    ],
)
def test_host_access_deadline(run_deadline: datetime | None, expected: datetime) -> None:
    assert (m09.HOST_ACCESS_DEADLINE_S, m09.HOST_ACCESS_DEADLINE_MARGIN_S) == (600, 60)
    assert m09.host_access_deadline(_NOW, run_deadline) == expected


def test_new_fields_are_left_out_of_a_dump_when_unset() -> None:
    # A reader on kernel 0.8.x forbids unknown fields, so an unset one is never written.
    run = m09.Run.model_validate(_run_fields())
    dumped = run.model_dump(mode="json")
    assert "refused_hosts" not in dumped and "denied_hosts" not in dumped
    full = m09.Run.model_validate({**_run_fields(), "denied_hosts": ("x.com",)})
    assert full.model_dump(mode="json")["denied_hosts"] == ["x.com"]
    assert "host_scope" not in PendingActionAnswer(decision="approve").model_dump(mode="json")


# --- the call a tool_approval gates (OpenAgenticFramework#27) ---------------------------------


def _approval(**over: Any) -> dict[str, Any]:
    base: dict[str, Any] = dict.fromkeys(m09.PendingAction.model_fields)
    del base["proposed_call"]
    return (
        base
        | {
            "id": "pact_1",
            "kind": "tool_approval",
            "created_by_kind": "run",
            "subject": "Approve tool.planted",
            "description": "planted",
            "status": "open",
        }
        | over
    )


def _pin(version: int = 1) -> m09.ToolPin:
    return m09.ToolPin(
        package=None,
        package_version=None,
        tool_id="tool.planted",
        schema_version=version,
        identity_digest=None,
    )


def test_an_action_with_no_call_is_written_as_an_older_reader_reads_it() -> None:
    action = m09.PendingAction.model_validate(_approval())
    assert set(action.model_dump(mode="json")) == set(_approval())
    # The control: a call is written, so its absence above is the field being left out.
    call = m09.approval_call(
        _pin(), m09.ProposedCall(schema_version=1, input={"a": 1}), m09.args_digest({"a": 1})
    )
    with_call = action.model_copy(update={"proposed_call": call})
    assert with_call.model_dump(mode="json")["proposed_call"]["arguments"] == '{"a":1}'
    assert m09.PendingAction.model_validate_json(with_call.model_dump_json()) == with_call


def test_the_call_shown_is_the_text_its_digest_is_of() -> None:
    args = {"id": 1234567890123456789, "a": "caf\u00e9", "n": 1.0}
    digest = m09.args_digest(args)
    call = m09.approval_call(_pin(), m09.ProposedCall(schema_version=1, input=args), digest)
    assert call is not None and not call.masked
    assert call.arguments == '{"a":"caf\u00e9","id":1234567890123456789,"n":1.0}'
    # Other arguments under the approved digest are refused by the type itself.
    with pytest.raises(ValidationError, match="not the call"):
        m09.ApprovalCall(
            tool_id="tool.planted", schema_version=1, arguments='{"id":1}', args_digest=digest
        )


def test_a_call_that_is_not_the_one_approved_is_never_shown() -> None:
    call = m09.ProposedCall(schema_version=1, input={"to": "a"})
    digest = m09.args_digest({"to": "a"})
    assert m09.approval_call(_pin(), call, digest) is not None  # the control
    assert m09.approval_call(_pin(), call, m09.args_digest({"to": "b"})) is None
    assert m09.approval_call(_pin(version=2), call, digest) is None


@pytest.mark.parametrize("prefix", ["oafs", "oafk", "oafr", "oafd", "oafj", "oafa", "oafl"])
def test_a_platform_credential_in_a_call_is_masked(prefix: str) -> None:
    credential = f"{prefix}_ten_{'0' * 32}_{'a' * 64}"
    args = {"headers": [f"Bearer {credential}"], credential: "x", "sha": "a" * 64}
    call = m09.approval_call(
        _pin(), m09.ProposedCall(schema_version=1, input=args), m09.args_digest(args)
    )
    assert call is not None and call.masked
    assert call.arguments == '{"headers":["Bearer [secret]"],"[secret]":"x","sha":"%s"}' % (
        "a" * 64
    )


def test_only_a_tool_approval_and_never_a_list_carries_a_call() -> None:
    call = m09.approval_call(
        _pin(), m09.ProposedCall(schema_version=1, input={}), m09.args_digest({})
    )
    gated = m09.PendingAction.model_validate(_approval(proposed_call=call))
    with pytest.raises(ValidationError, match="only a tool_approval"):
        m09.PendingAction.model_validate(_approval(kind="unknown_outcome", proposed_call=call))
    with pytest.raises(ValidationError, match="listPendingActions"):
        m09.ListPendingActionsResponse(items=[gated], next_cursor=None)
    bare = m09.PendingAction.model_validate(_approval())
    assert m09.ListPendingActionsResponse(items=[bare], next_cursor=None).items == [bare]
