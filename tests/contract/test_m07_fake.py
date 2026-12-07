# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""Runs ``M07EngineSuite`` against ``FakeEngine``, and the fake's own behaviour around it.

The harness plays the **box harness**: it builds the run spec M09 would build from a frozen
definition, and from that spec the two sides the engine is handed — the ``EventSink`` that writes
through ``appendRunEvents`` and the ``InputSource`` that reads through ``listRunInputs``, each
carrying the claim's fencing. A plan step becomes one of the fake's script steps.

Every token, digest and id here is planted. None is a credential and none names an image that
exists.
"""

import json
from collections.abc import Coroutine, Sequence
from datetime import timedelta
from typing import Any, Literal, cast

import pytest
from pydantic import SecretStr

from oaf_kernel.context import Actor, CredentialKind, TenantContext
from oaf_kernel.contracts.m01_identity import RunScope
from oaf_kernel.contracts.m06_agents import (
    AgentConfiguration,
    AgentLimits,
    FrozenAgent,
    ModelChoice,
    ModelSettings,
)
from oaf_kernel.contracts.m07_engines import (
    OPTIONAL_EVENTS,
    BoxRoute,
    EngineDescriptor,
    EngineEvent,
    EngineRunSpec,
    Failed,
    Finished,
    LimitReached,
    MemoryBinding,
    SnapshotRef,
    Usage,
)
from oaf_kernel.contracts.m09_orchestrator import (
    LedgerEntry,
    OperationIntent,
    OperationOutcome,
    PendingAction,
    PendingActionAnswer,
    PendingActionFilter,
    Run,
    StartRunRequest,
    ToolPin,
)
from oaf_kernel.errors import ApiError
from oaf_kernel.fakes.clock import FakeClock
from oaf_kernel.fakes.m01_identity import FakeIdentity
from oaf_kernel.fakes.m07_engines import (
    AskTool,
    Fail,
    FakeBox,
    FakeEngine,
    FakeEventSink,
    FakeInputSource,
    Step,
    args_digest,
    ask_tool,
    call_agent,
    call_model,
    emit,
    fail,
    finish,
    hit_limit,
    log,
    need_input,
    search,
)
from oaf_kernel.fakes.m09_orchestrator import (
    DIAGNOSTIC_DEFINITION,
    FakeOrchestrator,
    ToolUseSetting,
)
from oaf_kernel.ids import new_id
from oaf_kernel.pagination import DEFAULT_LIMIT, PageParams
from oaf_kernel.providers import Message, ProviderProtocol, TextPart
from oaf_kernel.redaction import REDACTED
from oaf_kernel.testing import m07_engines
from oaf_kernel.testing.harness import DEFERRED as ALL_DEFERRED
from oaf_kernel.testing.harness import REAL_ONLY as ALL_REAL_ONLY
from oaf_kernel.testing.harness import SUITES, deferred_names_present
from oaf_kernel.testing.m07_engines import (
    DEFAULT_SETTING,
    DEFERRED,
    ENGINE_SUITE,
    MODEL,
    REAL_ONLY,
    M07EngineSuite,
    PlanCallAgent,
    PlanCallModel,
    PlanCallTool,
    PlanFail,
    PlanFinish,
    PlanHitLimit,
    PlanLog,
    PlanReport,
    PlanSearch,
    PlanStep,
    PlanTakeInput,
    ScriptedEngine,
)

PROVIDER = "prv_0190c0de00007000800000000000000a"
THREAD = "thr_0190c0de00007000800000000000006a"
OTHER_THREAD = "thr_0190c0de00007000800000000000006b"
FALLBACK_MODEL = "fixture-engine-fallback"
#: The child run input key the harness reads to decide how a child ends (``PlanCallAgent``).
CHILD_OUTCOME = "planted_outcome"
SESSION_LIFETIME = timedelta(days=1)
CONNECTION = "con_0190c0de00007000800000000000002c"
# Planted. Long and distinctive so the masking filter has something to find that is not prose.
BROKER_TOKEN = "brk-PLANTED-7a1c0d4e9b55"
RUN_TOKEN = "run-PLANTED-3f28c6e5aa71"
IMAGE = "sha256:" + "f0" * 32

TOOL = ToolPin(
    package="oaf.email",
    package_version="1.2.0",
    tool_id="tool.send_email",
    schema_version=1,
    identity_digest="sha256:" + "a1" * 32,
)

FROZEN = FrozenAgent(
    configuration=AgentConfiguration(
        name="Slice agent",
        prompt="Answer the question in one sentence.",
    ),
    model=ModelSettings(
        model=ModelChoice(provider_id=PROVIDER, model_name=MODEL.model_name),
        provider_ids=frozenset({PROVIDER}),
    ),
    engine_id="fake",
    engine_version="1",
    limits=AgentLimits(max_steps=12, max_run_time_s=600),
)

#: A plausible payload per optional event, so ``PlanReport`` builds a real event rather than an
#: empty one. M09 section 4 owns the payloads; these are its fields.
_OPTIONAL_PAYLOAD: dict[str, dict[str, Any]] = {
    "run.progress.reported": {"message": "half way", "percent": 50},
    "run.llm_call.completed": {
        "provider": PROVIDER,
        "requested_model": MODEL.model_name,
        "latency_ms": 412,
    },
    "run.tool_call.started": {"tool_id": TOOL.tool_id, "schema_version": 1, "input": {}},
    "run.tool_call.completed": {
        "tool_id": TOOL.tool_id,
        "schema_version": 1,
        "input": {},
        "output": {"ok": True},
        "untrusted": False,
    },
}

_ACTOR: dict[CredentialKind, tuple[Any, Any]] = {
    "session": ("user", "ui"),
    "api_key": ("api_key", "api_key"),
    "run": ("run", "system"),
    "delegation": ("publisher", "publisher"),
    "job": ("job", "system"),
    "approval_link": ("user", "ui"),
    "file_link": ("user", "file_link"),
}


def _step_of(plan_step: PlanStep) -> Step:
    """One plan step as the fake's script spells it."""
    match plan_step:
        case PlanLog(line=line):
            return log(line)
        case PlanReport(event_type=event_type):
            return emit(EngineEvent(type=event_type, payload=_OPTIONAL_PAYLOAD.get(event_type, {})))
        case PlanCallTool():
            return ask_tool(
                _pin(plan_step.tool_id),
                {"to": "a@b.test"},
                effect=plan_step.effect,
                error=plan_step.error,
                untrusted=plan_step.untrusted,
                outcome_unknown=plan_step.outcome_unknown,
                unknown_as_result=plan_step.unknown_as_result,
                reconcile_finds=plan_step.reconcile_finds,
            )
        case PlanTakeInput():
            return need_input()
        case PlanCallModel(fails=fails):
            return call_model(fails)
        case PlanSearch(text_only_reason=reason):
            return search(text_only_reason=reason)
        case PlanCallAgent(outcome=outcome):
            return call_agent({CHILD_OUTCOME: outcome})
        case PlanFinish(output=output, tokens=tokens):
            usage = (
                None if tokens is None else Usage(input_tokens=tokens[0], output_tokens=tokens[1])
            )
            return finish(output, usage=usage)
        case PlanFail(code=code, message=message):
            return fail(code, message)
        case PlanHitLimit(limit=limit):
            return hit_limit(limit)


def _sync[T](coroutine: Coroutine[Any, Any, T]) -> T:
    """Drive a fake's coroutine that never suspends to its result, from sync code.

    ``spec`` is synchronous in the harness protocol and a test calls it from inside its own event
    loop, so ``asyncio.run`` is not available. ``FakeOrchestrator.start_run`` from a session awaits
    nothing that suspends; if that ever changes this raises rather than hands back half a run.
    """
    try:
        coroutine.send(None)
    except StopIteration as done:
        return cast(T, done.value)
    coroutine.close()
    raise RuntimeError("the fake suspended, so it cannot be driven synchronously")


def _pin(tool_id: str) -> ToolPin:
    return TOOL.model_copy(update={"tool_id": tool_id})


class FakeEngineHarness:
    """The box harness over a real ``FakeOrchestrator``: every ``spec`` is a run M09 holds and has
    claimed, so the engine's ledger calls and pending actions are M09's own decisions.

    M09 is told the engine keeps its box while it waits (``set_engine_can_resume(False)``) whatever
    the descriptor says: ``FakeEngine`` always waits in its box, and a claim dropped under it would
    refuse its next ledger call.
    """

    kind: Literal["fake"] = "fake"

    def __init__(self) -> None:
        self.clock = FakeClock()
        self.identity = FakeIdentity(self.clock.now)
        self.orchestrator = FakeOrchestrator(self.identity, self.clock)
        self.orchestrator.set_engine_can_resume(False)
        self.tenant = "ten_planted_engines"
        self.identity.set_tenant(self.tenant)
        user = self.identity.add_user("person@planted.invalid", "Planted Person")
        self.identity.add_member(user, self.tenant, "admin")
        _, person = self.identity.issue("session", self.tenant, user, SESSION_LIFETIME)
        assert person is not None
        self.person = person
        self.boxes: dict[str, FakeBox] = {}
        self.children: dict[str, list[str]] = {}
        #: M06's memory, by thread: one mapping for every box, so runs on one thread share it.
        self.memory: dict[str, list[Message]] = {}

    async def context(
        self, tenant: str, kind: CredentialKind, role: str | None = None
    ) -> TenantContext:
        actor_kind, source = _ACTOR[kind]
        return TenantContext(
            tenant_id=tenant,
            actor=Actor(kind=actor_kind, id=f"{actor_kind}-{tenant}"),
            credential=kind,
            credential_hash=SecretStr(f"planted-hash-{tenant}-{kind}"),
            source=source,
            request_id="req_0190c0de00007000800000000000003d",
        )

    async def advance(self, delta: timedelta) -> None:
        return None

    def engine(
        self,
        plan: Sequence[PlanStep],
        *,
        optional_events: frozenset[str] = OPTIONAL_EVENTS,
        can_resume: bool = True,
        supported_settings: frozenset[str] = frozenset({DEFAULT_SETTING}),
        supported_provider_protocols: frozenset[ProviderProtocol] = frozenset({"openai_chat"}),
    ) -> ScriptedEngine:
        descriptor = EngineDescriptor(
            engine_id=FROZEN.engine_id,
            version=FROZEN.engine_version,
            image_digest=IMAGE,
            optional_events=optional_events,
            can_resume=can_resume,
            supported_settings=supported_settings,
            supported_provider_protocols=supported_provider_protocols,
        )
        for step in plan:
            if isinstance(step, PlanCallTool) and step.effect == "write_act":
                self.orchestrator.add_tool(
                    _pin(step.tool_id),
                    ToolUseSetting(
                        approval_off=not step.needs_approval,
                        has_reconcile=step.has_reconcile,
                        accepts_idempotency_key=step.has_reconcile,
                    ),
                )
        return FakeEngine(
            [_step_of(step) for step in plan],
            descriptor=descriptor,
            boxes=lambda spec: self.boxes[spec.run_id],
        )

    def spec(
        self,
        *,
        fencing: int = 1,
        max_steps: int | None = None,
        fallback: bool = False,
        memory: bool = False,
    ) -> EngineRunSpec:
        run_id = self._new_run(fencing)
        definition = FROZEN
        if fallback:
            definition = definition.model_copy(
                update={
                    "model": ModelSettings(
                        model=ModelChoice(provider_id=PROVIDER, model_name=MODEL.model_name),
                        fallback=(ModelChoice(provider_id=PROVIDER, model_name=FALLBACK_MODEL),),
                        provider_ids=frozenset({PROVIDER}),
                    )
                }
            )
        limits = FROZEN.limits
        if max_steps is not None:
            limits = AgentLimits(max_steps=max_steps, max_run_time_s=limits.max_run_time_s)
            definition = definition.model_copy(update={"limits": limits})
        binding = (
            MemoryBinding(kind="agent_thread", thread_id=THREAD) if memory else MemoryBinding()
        )
        return EngineRunSpec(
            definition=definition,
            run_id=run_id,
            step_id=None,
            fencing=fencing,
            task_input={"question": "what is the capital of Chile?"},
            memory_binding=binding,
            routes=(
                BoxRoute(
                    route="r-provider",
                    base_url="http://broker.test/c/r-provider",
                    provider_id=PROVIDER,
                ),
                BoxRoute(
                    route="r-connection",
                    base_url="http://broker.test/c/r-connection",
                    connection_id=CONNECTION,
                ),
            ),
            broker_token=SecretStr(BROKER_TOKEN),
            api_base_url="http://api.test",
            run_token=SecretStr(RUN_TOKEN),
            limits=limits,
        )

    def _new_run(self, fencing: int) -> str:
        """Start a run in M09 and claim it until its generation is ``fencing``. The run's box is
        the engine's M09 client under the last claim's own ``run`` credential."""
        started = _sync(
            self.orchestrator.start_run(
                self.person,
                StartRunRequest(
                    definition=DIAGNOSTIC_DEFINITION,
                    input={"actions": [{"kind": "succeed"}]},
                    idempotency_key=new_id("idm"),
                ),
            )
        )
        ctx = self.orchestrator.claim(started.id)
        while self.orchestrator.current_fencing(started.id) < fencing:
            ctx = self.orchestrator.reclaim(started.id)
        assert self.orchestrator.current_fencing(started.id) == fencing
        # The run may start the planted child agent (``PlanCallAgent``): M9 records the pinned
        # children in the run's scope, and refuses a child start that is not one of them.
        _sync(
            self.identity.record_run_scope(
                self.person,
                started.id,
                RunScope(
                    version_ref="diagnostic:1",
                    started_by=self.person.actor.id,
                    bound_connection_ids=frozenset(),
                    providers=frozenset({PROVIDER}),
                    child_refs=frozenset({"agent:1"}),
                ),
            )
        )
        self.boxes[started.id] = FakeBox(
            self.orchestrator, ctx, on_child_started=self._child_started, memory=self.memory
        )
        return started.id

    async def _child_started(self, child_id: str, req: StartRunRequest) -> None:
        """Play the child's own engine: end it the way the plan said, or leave it running."""
        assert req.parent is not None
        self.children.setdefault(req.parent.run_id, []).append(child_id)
        outcome = req.input.get(CHILD_OUTCOME, "succeeds")
        if outcome == "succeeds":
            # Output unique to this child, so the parent's tool result can be matched to it.
            self.orchestrator.advance(
                child_id, to="succeeded", output={"answer": f"from child {child_id}"}
            )
        elif outcome == "fails":
            self.orchestrator.advance(child_id, to="failed", reason="engine.gave_up")

    async def child_runs(self, spec: EngineRunSpec) -> list[Run]:
        return [
            await self.orchestrator.get_run(self.person, child)
            for child in self.children.get(spec.run_id, [])
        ]

    async def end_child(
        self, spec: EngineRunSpec, child_id: str, status: Literal["succeeded", "failed"]
    ) -> None:
        assert child_id in self.children.get(spec.run_id, [])
        self.orchestrator.advance(child_id, to=status)

    def plant_snapshot(self, spec: EngineRunSpec, marker: str) -> SnapshotRef:
        snapshot = SnapshotRef(snapshot_id=new_id("snap"))
        self.boxes[spec.run_id].snapshots[snapshot.snapshot_id] = {"notes.txt": marker}
        return snapshot

    def plant_memory(self, spec: EngineRunSpec, marker: str) -> None:
        thread = spec.memory_binding.thread_id
        assert thread is not None, "plant_memory needs a spec built with memory=True"
        self.memory[thread] = [Message(role="user", parts=[TextPart(text=marker)])]

    async def pending_actions(self, spec: EngineRunSpec) -> list[PendingAction]:
        page = await self.orchestrator.list_pending_actions(
            self.person, PendingActionFilter(run_id=spec.run_id), PageParams(limit=100)
        )
        return list(page.items)

    async def operations(self, spec: EngineRunSpec) -> list[LedgerEntry]:
        page = await self.orchestrator.list_run_operations(
            self.boxes[spec.run_id].ctx, spec.run_id, None, PageParams(limit=100)
        )
        return list(page.items)

    async def answer(
        self, spec: EngineRunSpec, action_id: str, decision: Literal["approve", "reject"]
    ) -> None:
        await self.orchestrator.answer_pending_action(
            self.person, action_id, PendingActionAnswer(decision=decision)
        )

    def sink_for(self, spec: EngineRunSpec) -> FakeEventSink:
        return FakeEventSink(spec.fencing)

    def inputs_for(
        self, spec: EngineRunSpec, payloads: Sequence[dict[str, Any]] = ()
    ) -> FakeInputSource:
        return FakeInputSource(spec.fencing, payloads)


class TestM07EngineOnFake(M07EngineSuite):
    @pytest.fixture
    def harness(self) -> FakeEngineHarness:
        return FakeEngineHarness()


# --- the fake's own behaviour, outside the suite ------------------------------------------------


@pytest.fixture
def harness() -> FakeEngineHarness:
    return FakeEngineHarness()


async def test_another_item_of_the_same_content_settling_leaves_the_unsettled_one_held(
    harness: FakeEngineHarness,
) -> None:
    """OpenAgenticFramework#629: a script may fix an ``item_index``. A call that settles under
    another item says nothing about the one whose outcome is unknown, so an identical call with no
    item of its own still reaches that entry."""
    pin = _pin("tool.held")
    harness.orchestrator.add_tool(
        pin,
        ToolUseSetting(approval_off=True, has_reconcile=True, accepts_idempotency_key=True),
    )
    lost = ask_tool(
        pin,
        {"to": "x"},
        outcome_unknown=True,
        unknown_as_result=True,
        reconcile_finds="unknown",
    )
    other_item = ask_tool(pin, {"to": "x"}, item_index=7)
    spec = harness.spec()
    engine = FakeEngine(
        [lost, other_item, lost, finish({})], boxes=lambda s: harness.boxes[s.run_id]
    )
    await engine.start(spec, harness.sink_for(spec), harness.inputs_for(spec))
    assert {i.item_index for i in engine.ledger_calls} == {0, 7}
    assert engine.tool_executions == ["tool.held", "tool.held"]  # item 0 once, item 7 once
    assert {e.item_index: e.state for e in await harness.operations(spec)} == {
        0: "outcome_unknown",
        7: "succeeded",
    }


async def test_a_later_box_reads_every_page_of_what_is_unsettled_and_takes_none_of_its_items(
    harness: FakeEngineHarness,
) -> None:
    """More unsettled entries than one page holds, then a later engine: a read and a new write
    take items of their own, and the last unsettled write is asked under the item it has."""
    count = DEFAULT_LIMIT + 3
    pin = _pin("tool.many")
    harness.orchestrator.add_tool(
        pin,
        ToolUseSetting(approval_off=True, has_reconcile=True, accepts_idempotency_key=True),
    )

    def lost(n: int) -> AskTool:
        return ask_tool(
            pin,
            {"n": n},
            outcome_unknown=True,
            unknown_as_result=True,
            reconcile_finds="unknown",
        )

    spec = harness.spec()

    async def run(script: Sequence[Step]) -> FakeEngine:
        engine = FakeEngine(script, boxes=lambda s: harness.boxes[s.run_id])
        await engine.start(spec, harness.sink_for(spec), harness.inputs_for(spec))
        return engine

    await run([*(lost(n) for n in range(count)), finish({})])
    read = ask_tool(_pin("tool.read"), effect="read")
    later = await run([read, ask_tool(pin, {"n": "new"}), lost(count - 1), finish({})])
    assert later.tool_executions == ["tool.read", "tool.many"]
    items = {i.args_digest: i.item_index for i in later.ledger_calls}
    # ``count`` unsettled items, then the read's, then the new write's.
    assert items == {args_digest({"n": "new"}): count + 1, args_digest({"n": count - 1}): count - 1}


async def test_a_replayed_entry_holding_the_unknown_outcome_code_reads_back_with_its_field(
    harness: FakeEngineHarness,
) -> None:
    """OpenAgenticFramework#629: M9 may hand back a settled entry whose error carries the code (a
    reconcile recorded it). The kernel admits the code only with the field, so a replay that
    dropped it would raise out of ``start``."""
    pin = _pin("tool.replayed")
    harness.orchestrator.add_tool(
        pin,
        ToolUseSetting(approval_off=True, has_reconcile=True, accepts_idempotency_key=True),
    )
    spec = harness.spec()
    box = harness.boxes[spec.run_id]
    intent = OperationIntent(
        run_id=spec.run_id,
        step_id=spec.run_id,
        item_index=0,
        tool=pin,
        fencing=spec.fencing,
        args_digest=args_digest({"to": "x"}),
    )
    begun = await box.begin_operation(intent)
    await box.complete_operation(begun.key, spec.fencing, OperationOutcome(state="outcome_unknown"))
    assert (await box.begin_operation(intent)).action == "reconcile"
    await box.complete_operation(
        begun.key,
        spec.fencing,
        OperationOutcome(
            state="reconciled", result={"seen": True}, error={"code": "tool.outcome_unknown"}
        ),
    )
    engine = FakeEngine(
        [ask_tool(pin, {"to": "x"}), finish({})], boxes=lambda s: harness.boxes[s.run_id]
    )
    outcome = await engine.start(spec, harness.sink_for(spec), harness.inputs_for(spec))
    assert isinstance(outcome, Finished)
    [result] = engine.returned_to_agent
    assert result.outcome_unknown is True
    assert result.error is not None and result.error.code == "tool.outcome_unknown"
    assert engine.tool_executions == []


async def test_two_unsettled_items_of_one_content_are_both_held_in_a_later_box(
    harness: FakeEngineHarness,
) -> None:
    """One content unsettled under items 0 and 1 (a script may fix them): a later box gives
    neither to another call, and an identical call reaches one of them, not a third."""
    pin = _pin("tool.pair")
    harness.orchestrator.add_tool(
        pin,
        ToolUseSetting(approval_off=True, has_reconcile=True, accepts_idempotency_key=True),
    )

    def lost(item: int | None) -> AskTool:
        return ask_tool(
            pin,
            {"to": "x"},
            item_index=item,
            outcome_unknown=True,
            unknown_as_result=True,
            reconcile_finds="unknown",
        )

    spec = harness.spec()
    for script in ([lost(0), lost(1), finish({})], [ask_tool(pin, {"to": "new"}), lost(None)]):
        engine = FakeEngine([*script], boxes=lambda s: harness.boxes[s.run_id])
        await engine.start(spec, harness.sink_for(spec), harness.inputs_for(spec))
    items = {i.args_digest: i.item_index for i in engine.ledger_calls}
    assert items == {args_digest({"to": "new"}): 2, args_digest({"to": "x"}): 0}
    assert engine.tool_executions == ["tool.pair"]


def test_the_suite_is_registered_and_its_real_only_name_is_one_of_its_tests() -> None:
    assert SUITES[ENGINE_SUITE] is M07EngineSuite
    assert ALL_REAL_ONLY[ENGINE_SUITE] == REAL_ONLY
    for name in REAL_ONLY:
        assert callable(getattr(M07EngineSuite, name))


def test_no_deferred_name_is_written() -> None:
    assert ALL_DEFERRED[m07_engines.__name__] == DEFERRED
    assert deferred_names_present(SUITES, ALL_DEFERRED) == []
    # Phase 3 wrote the last eighteen: nothing of this suite is deferred any more.
    assert DEFERRED == {}


#: M07 section 7's conformance names, typed out from the contract and never read back from the
#: suite or from ``DEFERRED``. An earlier version of the test below compared *counts*, so a typo in
#: a deferred name passed every assertion — and `_DEFERRED.update` then registered the typo, which
#: let the real contracted name escape the deferred-name audit entirely.
#:
#: Engine A's two on-demand tests are not here: they run against one engine with a test key, not
#: against every engine, so they are not names this suite owes.
SECTION_7: frozenset[str] = frozenset(
    {
        "test_started_is_first_and_one_terminal_event_is_last",
        "test_optional_events_only_when_declared",
        "test_finished_carries_usage_or_unknown",
        "test_failed_carries_code_and_message",
        "test_inputs_handled_one_at_a_time_in_seq_order",
        "test_input_accepted_emitted_before_work",
        "test_stop_ends_run_as_stopped",
        "test_resume_refused_when_engine_cannot_resume",
        "test_resume_continues_from_snapshot_and_memory",
        "test_failed_tool_call_returns_to_agent_and_run_continues",
        "test_write_act_call_goes_through_ledger_with_idempotency_key",
        "test_unknown_outcome_without_reconcile_waits_for_person",
        "test_await_approval_waits_then_proceeds_or_returns_rejection_to_agent",
        "test_engine_never_creates_a_tool_approval_itself",
        "test_untrusted_result_is_reported_as_marked_untrusted",
        "test_events_inputs_and_ledger_calls_carry_the_claim_fencing",
        "test_non_resumable_engine_waits_in_its_own_box",
        "test_no_fallback_unless_definition_allows",
        "test_fallback_is_a_separate_recorded_call",
        "test_max_steps_stops_cleanly_with_limit",
        "test_broker_spend_refusal_ends_with_max_spend",
        "test_memory_stores_tool_calls_and_results",
        "test_text_only_search_is_reported_to_run_view",
        "test_child_agent_is_awaited_child_run",
        "test_no_secret_value_in_events_or_logs",
        "test_validate_settings_refuses_unsupported_setting",
        "test_engine_errors_have_en_and_es",
        # Review round 1 of oaf-kernel#178.
        "test_resumable_engine_sends_llm_call_started_before_every_model_call",
        # OpenAgenticFramework#629.
        "test_an_unknown_outcome_result_is_recorded_outcome_unknown_and_stays_unsettled",
        "test_an_identical_write_after_an_unknown_outcome_reuses_its_step_and_item",
    }
)

#: The nine the slice writes, also typed out, for the same reason.
SLICE_NAMES: frozenset[str] = frozenset(
    {
        "test_started_is_first_and_one_terminal_event_is_last",
        "test_optional_events_only_when_declared",
        "test_finished_carries_usage_or_unknown",
        "test_failed_carries_code_and_message",
        "test_stop_ends_run_as_stopped",
        "test_events_inputs_and_ledger_calls_carry_the_claim_fencing",
        "test_validate_settings_refuses_unsupported_setting",
        "test_engine_errors_have_en_and_es",
        "test_no_secret_value_in_events_or_logs",
    }
)


def _written_names() -> set[str]:
    return {
        name
        for name in dir(M07EngineSuite)
        if name.startswith("test_") and callable(getattr(M07EngineSuite, name))
    }


def test_section_7_is_accounted_for_exactly_once_by_name() -> None:
    """Every section 7 name is either written here or deferred, and the names are compared — not
    the counts."""
    assert len(SECTION_7) == 30
    assert SLICE_NAMES < SECTION_7
    assert _written_names() == SECTION_7
    assert DEFERRED == {}


def test_no_deferred_entry_names_something_section_7_does_not() -> None:
    """A misspelled deferred name is registered globally by ``_DEFERRED.update`` and then defers
    nothing, while the real name is unguarded. This is the assertion that catches it."""
    assert set(DEFERRED) <= SECTION_7
    assert REAL_ONLY <= SLICE_NAMES


async def test_a_script_that_never_finishes_ends_with_gave_up(
    harness: FakeEngineHarness,
) -> None:
    engine = harness.engine([PlanLog("thinking")])
    spec = harness.spec()
    sink = harness.sink_for(spec)
    outcome = await engine.start(spec, sink, harness.inputs_for(spec))
    assert isinstance(outcome, Failed)
    assert outcome.code == "engine.gave_up"
    assert sink.types[-1] == "run.engine.failed"


async def test_fail_with_overrides_the_script(harness: FakeEngineHarness) -> None:
    engine = harness.engine([PlanFinish({"answer": "would have worked"})])
    assert isinstance(engine, FakeEngine)
    engine.fail_with("engine.cli_exited", "the CLI exited 137")
    spec = harness.spec()
    sink = harness.sink_for(spec)
    outcome = await engine.start(spec, sink, harness.inputs_for(spec))
    assert isinstance(outcome, Failed) and outcome.code == "engine.cli_exited"
    assert "run.engine.finished" not in sink.types


def test_fail_with_refuses_a_code_outside_section_5(harness: FakeEngineHarness) -> None:
    engine = harness.engine([PlanFinish({})])
    assert isinstance(engine, FakeEngine)
    with pytest.raises(ValueError, match="not an M07 error code"):
        engine.fail_with("run.not_found")


async def test_resume_is_refused_unless_the_descriptor_can_resume(
    harness: FakeEngineHarness,
) -> None:
    spec = harness.spec()
    snapshot = SnapshotRef(snapshot_id="snap_0190c0de00007000800000000000004e")

    cannot = harness.engine([PlanFinish({})], can_resume=False)
    with pytest.raises(ApiError) as raised:
        await cannot.resume(spec, snapshot, harness.sink_for(spec), harness.inputs_for(spec))
    assert raised.value.code == "engine.cannot_resume"
    assert raised.value.status == 409

    can = harness.engine([PlanFinish({"answer": "carried on"})], can_resume=True)
    outcome = await can.resume(spec, snapshot, harness.sink_for(spec), harness.inputs_for(spec))
    assert isinstance(outcome, Finished)
    assert isinstance(can, FakeEngine) and can.resumed_from == snapshot


async def test_hit_limit_reports_the_limit_and_leaves_the_transition_to_m09(
    harness: FakeEngineHarness,
) -> None:
    engine = harness.engine([PlanHitLimit("max_steps")])
    spec = harness.spec()
    sink = harness.sink_for(spec)
    outcome = await engine.start(spec, sink, harness.inputs_for(spec))
    assert outcome == LimitReached(limit="max_steps")
    assert sink.types[-1] == "run.limit.reached"
    assert sink.events[-1].payload == {"limit": "max_steps"}
    assert not set(sink.types) & {"run.engine.finished", "run.engine.failed"}


async def test_a_sink_that_fails_an_emit_raises_into_the_engine(
    harness: FakeEngineHarness,
) -> None:
    """Section 6: the sink can be told to fail an ``emit``. The engine does not swallow it — a run
    that could not store its own events must not go on reporting as if it had."""
    engine = harness.engine([PlanFinish({})])
    spec = harness.spec()
    sink = harness.sink_for(spec)
    sink.fail_next_emit()
    with pytest.raises(ApiError) as raised:
        await engine.start(spec, sink, harness.inputs_for(spec))
    assert raised.value.code == "run_operation.stale_fencing"
    assert sink.calls == []


async def test_an_exhausted_input_source_answers_none_and_is_still_recorded(
    harness: FakeEngineHarness,
) -> None:
    engine = harness.engine([PlanTakeInput(), PlanTakeInput(), PlanFinish({})])
    spec = harness.spec()
    sink = harness.sink_for(spec)
    inputs = harness.inputs_for(spec, [{"text": "only one"}])
    await engine.start(spec, sink, inputs)
    assert inputs.reads == 2
    assert [call.answered is None for call in inputs.calls] == [False, True]
    # One accepted input, one-shot after that: no second ``run.input.accepted``.
    assert sink.types.count("run.input.accepted") == 1
    assert sink.events[sink.types.index("run.input.accepted")].payload == {"seq": 1}


def test_a_script_step_cannot_carry_a_code_outside_section_5() -> None:
    """The code is refused where the script is built, not where the outcome is constructed.

    Checking it later meant ``fail("run.not_found")`` emitted a ``run.engine.failed`` carrying a
    code M07 does not own and *then* raised a ``ValidationError`` out of ``start`` — which is the
    one thing an engine must never do with an agent-level failure.
    """
    harness = FakeEngineHarness()
    for code in ("run.not_found", "engine.unknown", ""):
        with pytest.raises(ValueError, match="not an M07 error code"):
            fail(code)
        with pytest.raises(ValueError, match="not an M07 error code"):
            Fail(code=code, message="nope")
        # And through the path a suite actually takes: building the engine from a plan.
        with pytest.raises(ValueError, match="not an M07 error code"):
            harness.engine([PlanFail(code, "nope")])
    assert fail("engine.gave_up").code == "engine.gave_up"
    assert harness.engine([PlanFail("engine.gave_up", "ok")]).descriptor.engine_id == "fake"


async def test_every_event_an_engine_emits_goes_through_the_masking_filter(
    harness: FakeEngineHarness,
) -> None:
    """Three paths put a token in the event stream, and masking only log lines closed one.

    The marker assertions are the control: the text around each token comes back, so the test
    measures masking rather than a payload that was dropped.
    """
    spec = harness.spec()
    broker = spec.broker_token.get_secret_value()
    run_token = spec.run_token.get_secret_value()

    scripted = EngineEvent(
        type="run.output.produced",
        payload={"answer": f"the key is {broker}", "file_ids": [f"fil_{run_token}"]},
    )
    engine = harness.engine(
        [PlanLog(f"header {broker} tail"), PlanFinish({"answer": f"and again {run_token}"})]
    )
    assert isinstance(engine, FakeEngine)
    engine.script = (emit(scripted), *engine.script)

    sink = harness.sink_for(spec)
    outcome = await engine.start(spec, sink, harness.inputs_for(spec))
    written = json.dumps(
        [e.model_dump(mode="json") for e in sink.events] + [outcome.model_dump(mode="json")],
        default=str,
    )
    assert broker not in written
    assert run_token not in written
    assert "the key is" in written and "header" in written and "and again" in written

    failing = harness.engine([PlanFail("engine.llm_error", f"401 for {broker} on /c/route")])
    sink = harness.sink_for(spec)
    failed = await failing.start(spec, sink, harness.inputs_for(spec))
    assert isinstance(failed, Failed)
    assert broker not in failed.message
    assert "401 for" in failed.message
    assert broker not in json.dumps([e.model_dump(mode="json") for e in sink.events])


async def test_masking_leaves_a_payload_holding_no_secret_alone(
    harness: FakeEngineHarness,
) -> None:
    """The filter replaces only remembered values, so the structure and the ordinary text of a
    payload come back unchanged. Without this, the test above would also pass for an engine that
    replaced every payload wholesale."""
    spec = harness.spec()
    scripted = EngineEvent(
        type="run.output.produced",
        payload={"answer": "Santiago", "data": {"n": 3, "ok": True}, "file_ids": ["fil_1"]},
    )
    engine = harness.engine([PlanFinish({"answer": "Santiago"})])
    assert isinstance(engine, FakeEngine)
    engine.script = (emit(scripted), *engine.script)
    sink = harness.sink_for(spec)
    await engine.start(spec, sink, harness.inputs_for(spec))
    produced = next(e for e in sink.events if e.type == "run.output.produced")
    assert produced.payload == scripted.payload


async def test_a_set_in_a_payload_is_masked_like_any_other_container(
    harness: FakeEngineHarness,
) -> None:
    """A set cannot be sent as JSON, so it never reaches M09 — but it does reach the sink a
    conformance run reads, and the first masking pass descended only into dicts, lists and
    tuples."""
    spec = harness.spec()
    broker = spec.broker_token.get_secret_value()
    scripted = EngineEvent(
        type="run.output.produced",
        payload={"seen": {f"a{broker}", "ordinary"}, "nested": [{"deep": (broker, "tail")}]},
    )
    engine = harness.engine([PlanFinish({})])
    assert isinstance(engine, FakeEngine)
    engine.script = (emit(scripted), *engine.script)
    sink = harness.sink_for(spec)
    await engine.start(spec, sink, harness.inputs_for(spec))

    produced = next(e for e in sink.events if e.type == "run.output.produced")
    assert broker not in repr(produced.payload)
    assert isinstance(produced.payload["seen"], set)
    assert "ordinary" in produced.payload["seen"]
    assert isinstance(produced.payload["nested"][0]["deep"], tuple)
    assert produced.payload["nested"][0]["deep"][1] == "tail"


async def test_masking_never_collapses_two_payload_keys_into_one(
    harness: FakeEngineHarness,
) -> None:
    """Masking payload **keys** destroyed entries, which is worse than the leak it was for.

    Measured: a payload of three keys — both tokens and a literal ``"[secret]"`` — came back with
    **one**, because both tokens masked to the string that was already there. Payload keys are M09
    section 4's field names rather than text a run chose, so nothing of the agent's is in them.
    """
    spec = harness.spec()
    broker = spec.broker_token.get_secret_value()
    run_token = spec.run_token.get_secret_value()
    payload = {broker: "a", run_token: "b", REDACTED: "c", "answer": f"and {broker}"}
    scripted = EngineEvent(type="run.output.produced", payload=payload)
    engine = harness.engine([PlanFinish({})])
    assert isinstance(engine, FakeEngine)
    engine.script = (emit(scripted), *engine.script)
    sink = harness.sink_for(spec)
    await engine.start(spec, sink, harness.inputs_for(spec))

    produced = next(e for e in sink.events if e.type == "run.output.produced")
    assert len(produced.payload) == len(payload)
    assert set(produced.payload) == set(payload)
    assert produced.payload[REDACTED] == "c"
    # Values are still masked, which is the half that was right.
    assert broker not in produced.payload["answer"]
    assert produced.payload["answer"].startswith("and ")


async def test_an_optional_tool_event_pair_is_dropped_when_undeclared(
    harness: FakeEngineHarness,
) -> None:
    """A ledger call still happens when the engine supplies no tool-call events: the trace is
    optional, the ledger is not."""
    engine = harness.engine([PlanCallTool(), PlanFinish({})], optional_events=frozenset())
    spec = harness.spec()
    sink = harness.sink_for(spec)
    await engine.start(spec, sink, harness.inputs_for(spec))
    assert not set(sink.types) & OPTIONAL_EVENTS
    assert len(engine.ledger_calls) == 1
    assert engine.ledger_calls[0].tool.tool_id == TOOL.tool_id


async def test_an_explicit_args_digest_reaches_the_ledger_and_the_default_is_derived(
    harness: FakeEngineHarness,
) -> None:
    """``AskTool.args_digest`` is kept for callers that name one; ``None`` derives it from the
    input, so a replay of the same input matches its ledger entry."""
    engine = FakeEngine(
        [
            ask_tool(TOOL, {"to": "a@b.test"}, args_digest="sha256:named"),
            ask_tool(TOOL, {"to": "a@b.test"}),
            finish(),
        ]
    )
    spec = harness.spec()
    await engine.start(spec, harness.sink_for(spec), harness.inputs_for(spec))
    named, derived = (intent.args_digest for intent in engine.ledger_calls)
    assert named == "sha256:named"
    assert derived == args_digest({"to": "a@b.test"}) != named


async def test_two_runs_on_one_thread_see_each_others_memory(
    harness: FakeEngineHarness,
) -> None:
    """Memory is keyed by the binding's thread, not by the box: what one run writes, the next run
    on that thread is given, both ways. A run on another thread is the control."""
    first, second = harness.spec(memory=True), harness.spec(memory=True)
    assert first.run_id != second.run_id
    assert first.memory_binding == second.memory_binding

    writer = FakeEngine([finish({"answer": "MARKER-A"})], boxes=lambda s: harness.boxes[s.run_id])
    await writer.start(first, harness.sink_for(first), harness.inputs_for(first))
    reader = FakeEngine(
        [call_model(), finish({"answer": "MARKER-B"})], boxes=lambda s: harness.boxes[s.run_id]
    )
    await reader.start(second, harness.sink_for(second), harness.inputs_for(second))
    assert "MARKER-A" in reader.model_inputs[0]

    back = FakeEngine([call_model(), finish()], boxes=lambda s: harness.boxes[s.run_id])
    await back.start(first, harness.sink_for(first), harness.inputs_for(first))
    assert "MARKER-B" in back.model_inputs[0]

    elsewhere = harness.spec(memory=True)
    other = elsewhere.model_copy(
        update={"memory_binding": MemoryBinding(kind="agent_thread", thread_id=OTHER_THREAD)}
    )
    harness.boxes[other.run_id] = harness.boxes[elsewhere.run_id]
    stranger = FakeEngine([call_model(), finish()], boxes=lambda s: harness.boxes[s.run_id])
    await stranger.start(other, harness.sink_for(other), harness.inputs_for(other))
    assert "MARKER-A" not in stranger.model_inputs[0]
    assert "MARKER-B" not in stranger.model_inputs[0]
