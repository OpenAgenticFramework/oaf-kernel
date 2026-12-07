# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""``M07EngineSuite``: M07 section 7, the engine conformance suite.

The suite runs against ``FakeEngine`` here and against every real engine in ``oaf-engines`` (each
with ADR 0001's scripted provider fake behind a fake broker, and M05's and M09's fakes). So it never
names a fake: the harness builds an engine from a **plan** — what the engine should be made to do,
in terms every engine can be made to do — and the suite asserts on the events, the ledger calls,
what went back to the agent and the outcome. For ``FakeEngine`` a plan maps onto its script; for a
real engine the harness arranges a scripted provider and a toolset that drive the same behaviour.

**All thirty of section 7's names are written here.** The slice wrote nine
(oaf-kernel#118); phase 3 Task 0d (oaf-kernel#27) writes the other eighteen — inputs in sequence
order, resume, the ledger's approval and unknown-outcome paths, untrusted marking, waiting in the
box, fallback, both limits, memory, knowledge and child runs. OpenAgenticFramework#629 adds two, on
an unknown outcome a runner returns. One is ``REAL_ONLY``:
``test_no_secret_value_in_events_or_logs`` — whether a *box* keeps a secret out of its own stdout is
not a question a fake can answer, so against a fake it is the one skip this suite is allowed.

**The ledger behind a harness is M09's.** The approval, unknown-outcome and idempotency tests drive
a harness whose write/act calls reach a real M09 ledger (``FakeOrchestrator`` here) and read what it
holds — the pending actions it created, and who created them — rather than a script's claim about
them. ``pending_actions`` and ``answer`` are how a test plays the person.
"""

import asyncio
import json
from collections.abc import Awaitable, Sequence
from dataclasses import dataclass, field
from typing import Any, Literal, Protocol

import pytest

from oaf_kernel.contracts.m05_tools import OUTCOME_UNKNOWN, ToolResult
from oaf_kernel.contracts.m06_agents import AgentEngineSettings, LimitName
from oaf_kernel.contracts.m07_engines import (
    ERROR_CODES,
    OPTIONAL_EVENTS,
    STARTED_EVENT,
    TERMINAL_EVENTS,
    UNKNOWN_USAGE,
    Engine,
    EngineEvent,
    EngineOutcome,
    EngineRunSpec,
    EventSink,
    Failed,
    Finished,
    InputSource,
    LimitReached,
    MemoryBinding,
    SnapshotRef,
    Stopped,
    StopReason,
    Usage,
    validate_settings,
)
from oaf_kernel.contracts.m09_orchestrator import (
    LedgerEntry,
    LlmCallStartedPayload,
    OperationIntent,
    PendingAction,
    PendingActionCreate,
    PendingActionKind,
    Run,
    StartRunRequest,
)
from oaf_kernel.errors import ApiError, assert_known_code, load_messages
from oaf_kernel.fakes.m07_engines import (
    TEXT_ONLY_REASONS,
    LlmCall,
    RecordedCompletion,
    TextOnlyReason,
)
from oaf_kernel.providers import (
    Message,
    ModelCapabilities,
    ModelInfo,
    ProviderProtocol,
    ToolCallPart,
    ToolResultPart,
)
from oaf_kernel.testing.harness import REAL_ONLY as _REAL_ONLY
from oaf_kernel.testing.harness import ContractHarness, ContractSuite, defer, register_suite

__all__ = [
    "DEFERRED",
    "DEFAULT_SETTING",
    "ENGINE_SUITE",
    "MODEL",
    "PROTOCOL",
    "REAL_ONLY",
    "REASONING_STRATEGY_SETTING",
    "M07EngineHarness",
    "M07EngineSuite",
    "PlanCallAgent",
    "PlanCallModel",
    "PlanCallTool",
    "PlanFail",
    "PlanFinish",
    "PlanHitLimit",
    "PlanLog",
    "PlanReport",
    "PlanSearch",
    "PlanStep",
    "PlanTakeInput",
    "RecordingInputs",
    "RecordingSink",
    "ScriptedEngine",
]

ENGINE_SUITE = "M07EngineSuite"

#: The one setting name ``DEFAULT_DESCRIPTOR`` and every harness support, so a suite can ask for a
#: supported setting without each harness inventing a name.
DEFAULT_SETTING = "verbosity"

#: The model a plan's engine is pinned to. A planted catalogue entry, never a real model.
MODEL = ModelInfo(
    provider_id="prv_0190c0de00007000800000000000000a",
    model_name="fixture-engine-chat",
    capabilities=ModelCapabilities(tools=True),
    context_window=128_000,
)

#: The wire protocol ``MODEL``'s provider speaks. ``validate_settings`` takes it as a required
#: keyword, so the suite names it once rather than each test choosing.
PROTOCOL: ProviderProtocol = "openai_chat"

REAL_ONLY: frozenset[str] = frozenset({"test_no_secret_value_in_events_or_logs"})
_REAL_ONLY[ENGINE_SUITE] = REAL_ONLY

#: Section 7 name -> the phase that writes it. Empty: phase 3 writes the last eighteen. Engine A's
#: two on-demand tests (``test_engine_a_runs_through_broker_route``,
#: ``test_engine_a_edits_file_and_saves_artifact``) are not in this suite: they run against one
#: engine with a test key, not against every engine.
DEFERRED: dict[str, int] = {}
defer(DEFERRED, __name__)

#: The setting name a definition's reasoning strategy is checked under (M06 ``ModelSettings``
#: ``reasoning_strategy``, design 6.4). ``validate_settings`` refuses it on a descriptor whose
#: ``supported_settings`` does not list it, like any other setting.
REASONING_STRATEGY_SETTING = "reasoning_strategy"


# ---------------------------------------------------------------- the plan


@dataclass(frozen=True)
class PlanLog:
    """Write one line to the run's log. The engine masks it; the suite reads what came out."""

    line: str


@dataclass(frozen=True)
class PlanReport:
    """Report one **optional** event. An engine supplies it only when its descriptor declares it,
    so the same plan is the positive and the negative case of that rule."""

    event_type: str


@dataclass(frozen=True)
class PlanCallTool:
    """Make one tool call.

    ``write_act`` (the default) goes through M09's ledger (ADR 0013); ``read`` runs directly and
    never reaches it. The rest arrange the tool and M09's settings for it, which the harness plants
    before the run:

    - ``error``: the tool fails with that catalogued code (rule 3: it goes back to the agent);
    - ``untrusted``: its result is outside content (rule 7);
    - ``outcome_unknown``: its **first** execution ends with no known outcome (rule 4);
    - ``unknown_as_result``: the runner reports that unknown outcome by **returning**
      ``ToolResult(outcome_unknown=True)`` instead of raising (OpenAgenticFramework#629);
    - ``needs_approval``: M09's one gate requires a person's approval for it (rule 4);
    - ``has_reconcile``: the tool has a reconcile operation **and takes an idempotency key**, so
      M09 reconciles an unknown outcome rather than asking a person (without a key it asks a person
      while the claim that made the call is the one asking);
    - ``reconcile_finds``: what that operation answers, ``done`` or that it cannot say.

    Each ``tool_id`` names one tool with one set of settings: a plan that needs two settings uses
    two ids.
    """

    tool_id: str = "tool.send_email"
    effect: Literal["read", "write_act"] = "write_act"
    error: str | None = None
    untrusted: bool = False
    outcome_unknown: bool = False
    needs_approval: bool = False
    has_reconcile: bool = False
    unknown_as_result: bool = False
    reconcile_finds: Literal["done", "unknown"] = "done"


@dataclass(frozen=True)
class PlanTakeInput:
    """Take the next queued input from the ``InputSource``."""


@dataclass(frozen=True)
class PlanCallModel:
    """Make one model call (one step, for ``max_steps``).

    ``fails="llm_error"``: the pinned model answers with an error. ``fails="spend_refused"``: the
    broker refuses the call because the run is at its max spend.
    """

    fails: Literal["llm_error", "spend_refused"] | None = None


@dataclass(frozen=True)
class PlanSearch:
    """Search the agent's knowledge once. ``text_only_reason`` is the reason the search answers
    ``text_only`` with (M06 ``SearchResult``); ``None``: the set's vectors were used."""

    text_only_reason: TextOnlyReason | None = None


@dataclass(frozen=True)
class PlanCallAgent:
    """Use another agent as a tool: an awaited child run in the harness's M09.

    ``outcome`` is how the harness makes that child run end once M09 holds it: ``succeeds``,
    ``fails``, or ``never_ends`` — left running until a test ends it with ``end_child``.
    """

    outcome: Literal["succeeds", "fails", "never_ends"] = "succeeds"


@dataclass(frozen=True)
class PlanFinish:
    """Finish the task. ``tokens`` is ``(input, output)`` when the engine knows them, else
    ``None``, which is the engine reporting ``unknown``."""

    output: dict[str, Any] = field(default_factory=dict)
    tokens: tuple[int, int] | None = None


@dataclass(frozen=True)
class PlanFail:
    """Fail at the agent level with a section 5 code: returned, never raised."""

    code: str
    message: str


@dataclass(frozen=True)
class PlanHitLimit:
    """Stop at one of the run's limits."""

    limit: LimitName


PlanStep = (
    PlanLog
    | PlanReport
    | PlanCallTool
    | PlanTakeInput
    | PlanCallModel
    | PlanSearch
    | PlanCallAgent
    | PlanFinish
    | PlanFail
    | PlanHitLimit
)


# ---------------------------------------------------------------- what a harness hands back


class ScriptedEngine(Engine, Protocol):
    """An ``Engine`` built from a plan, plus what it sent outside the event stream."""

    #: Every ledger call it made, as the intents it sent to M09's ``beginOperation``.
    ledger_calls: list[OperationIntent]
    #: Every ``completeOperation`` it sent.
    completions: list[RecordedCompletion]
    #: Every pending action it created itself through ``createPendingAction``.
    created_actions: list[PendingActionCreate]
    #: The tool ids it executed, one entry per execution, so a blind retry is a second entry.
    tool_executions: list[str]
    #: What each tool call (and each agent used as a tool) handed back to the agent.
    returned_to_agent: list[ToolResult]
    #: Every model call it made, in order, failed ones included.
    llm_calls: list[LlmCall]
    #: The memory bindings it loaded memory from, and the messages it wrote through them.
    memory_loaded: list[MemoryBinding]
    memory_written: list[Message]
    #: The child runs it started, and the children whose outcome it read before going on.
    children: list[StartRunRequest]
    children_awaited: list[str]
    #: The snapshot the last ``resume`` continued from.
    resumed_from: SnapshotRef | None
    #: What each model call was given, rendered as text (for a real engine: the scripted
    #: provider's request). Where a resumed run's restored workspace and memory must show up.
    model_inputs: list[str]
    #: Its log lines as they left the engine — after masking, which is the only form that matters.
    logged: list[str]


class RecordingSink(EventSink, Protocol):
    """The box harness's ``EventSink``, with what it was called with."""

    @property
    def events(self) -> list[EngineEvent]: ...

    @property
    def types(self) -> list[str]: ...

    @property
    def fencings(self) -> frozenset[int]: ...


class RecordingInputs(InputSource, Protocol):
    """The box harness's ``InputSource``, with what it was called with."""

    @property
    def reads(self) -> int: ...

    @property
    def fencings(self) -> frozenset[int]: ...


class M07EngineHarness(ContractHarness, Protocol):
    """What every M07 harness provides: an engine built from a plan, a run spec, and the two sides
    of the box harness built from that spec.

    ``sink_for`` and ``inputs_for`` take the spec because that is where a real box harness gets the
    claim's fencing: it is handed the ``EngineRunSpec`` and builds both from it.
    """

    def engine(
        self,
        plan: Sequence[PlanStep],
        *,
        optional_events: frozenset[str] = OPTIONAL_EVENTS,
        can_resume: bool = True,
        supported_settings: frozenset[str] = frozenset({DEFAULT_SETTING}),
        supported_provider_protocols: frozenset[ProviderProtocol] = frozenset({PROTOCOL}),
    ) -> ScriptedEngine: ...

    def spec(
        self,
        *,
        fencing: int = 1,
        max_steps: int | None = None,
        fallback: bool = False,
        memory: bool = False,
    ) -> EngineRunSpec:
        """A run spec as M09 builds it, for a run the harness's M09 holds under that ``fencing``.
        ``max_steps`` sets the agent's limit; ``fallback`` gives the definition one fallback model;
        ``memory`` binds the run to an agent thread."""
        ...

    async def pending_actions(self, spec: EngineRunSpec) -> list[PendingAction]:
        """Every pending action M09 holds for the spec's run, open or answered."""
        ...

    async def answer(
        self, spec: EngineRunSpec, action_id: str, decision: Literal["approve", "reject"]
    ) -> None:
        """A person answers one of the run's pending actions."""
        ...

    async def operations(self, spec: EngineRunSpec) -> list[LedgerEntry]:
        """Every entry M09's ledger holds for the spec's run (OpenAgenticFramework#629)."""
        ...

    async def child_runs(self, spec: EngineRunSpec) -> list[Run]:
        """Every child run M09 holds whose parent is the spec's run, in start order."""
        ...

    async def end_child(
        self, spec: EngineRunSpec, child_id: str, status: Literal["succeeded", "failed"]
    ) -> None:
        """End a child run that was left running (``PlanCallAgent(outcome="never_ends")``)."""
        ...

    def plant_snapshot(self, spec: EngineRunSpec, marker: str) -> SnapshotRef:
        """Save a paused run's workspace holding ``marker`` and answer its snapshot."""
        ...

    def plant_memory(self, spec: EngineRunSpec, marker: str) -> None:
        """Put a remembered message holding ``marker`` behind the spec's memory binding."""
        ...

    def sink_for(self, spec: EngineRunSpec) -> RecordingSink: ...

    def inputs_for(
        self, spec: EngineRunSpec, payloads: Sequence[dict[str, Any]] = ()
    ) -> RecordingInputs: ...


def _payload_of(sink: RecordingSink, event_type: str) -> dict[str, Any]:
    """The one event of ``event_type``'s payload; fails when there is not exactly one."""
    matching = [e.payload for e in sink.events if e.type == event_type]
    assert len(matching) == 1, f"expected one {event_type}, got {len(matching)}"
    return matching[0]


async def _run(
    harness: M07EngineHarness,
    plan: Sequence[PlanStep],
    spec: EngineRunSpec | None = None,
    payloads: Sequence[dict[str, Any]] = (),
    **engine_settings: Any,
) -> tuple[ScriptedEngine, EngineRunSpec, RecordingSink, EngineOutcome]:
    """Build an engine from ``plan``, start it on ``spec`` (a fresh one by default) and wait."""
    engine = harness.engine(plan, **engine_settings)
    spec = spec if spec is not None else harness.spec()
    sink = harness.sink_for(spec)
    outcome = await engine.start(spec, sink, harness.inputs_for(spec, payloads))
    return engine, spec, sink, outcome


#: How long a test waits for M09 to hold a pending action before it calls the engine stuck.
_WAIT_S = 5.0


async def _open_action(
    harness: M07EngineHarness,
    spec: EngineRunSpec,
    kind: PendingActionKind,
    running: "asyncio.Task[Any]",
) -> PendingAction:
    """The first open pending action of ``kind`` M09 holds for the run, waiting for it while the
    engine runs. Fails if the engine ended first: an engine that returned instead of waiting is
    exactly what the caller is testing for."""
    loop = asyncio.get_running_loop()
    deadline = loop.time() + _WAIT_S
    while True:
        for action in await harness.pending_actions(spec):
            if action.kind == kind and action.status == "open":
                return action
        assert not running.done(), f"the engine ended before M09 held an open {kind}"
        assert loop.time() < deadline, f"M09 never held an open {kind}"
        await asyncio.sleep(0.001)


async def _bounded[T](awaitable: Awaitable[T]) -> T:
    return await asyncio.wait_for(awaitable, _WAIT_S)


# ---------------------------------------------------------------- the suite


@register_suite
class M07EngineSuite(ContractSuite):
    """The engine conformance suite's slice subset. See the module docstring for the split."""

    async def test_started_is_first_and_one_terminal_event_is_last(
        self, harness: M07EngineHarness
    ) -> None:
        """Section 2 rule 1: ``started`` first, then any others, then exactly one of ``finished``
        or ``failed``.

        Both terminal shapes are driven, because an engine that only ever finished would satisfy a
        test that checked the successful one, and the failing path is the one where an
        implementation is most likely to report nothing at all.
        """
        cases: tuple[tuple[list[PlanStep], str], ...] = (
            ([PlanLog("looking it up"), PlanFinish({"answer": "42"})], "run.engine.finished"),
            (
                [PlanLog("asking the model"), PlanFail("engine.llm_error", "upstream refused")],
                "run.engine.failed",
            ),
        )
        for plan, terminal in cases:
            engine = harness.engine(plan)
            spec = harness.spec()
            sink = harness.sink_for(spec)
            await engine.start(spec, sink, harness.inputs_for(spec))
            assert sink.types, "an engine that reported nothing cannot have run"
            assert sink.types[0] == STARTED_EVENT
            assert sink.types.count(STARTED_EVENT) == 1
            assert [t for t in sink.types if t in TERMINAL_EVENTS] == [terminal]
            assert sink.types[-1] == terminal

    async def test_optional_events_only_when_declared(self, harness: M07EngineHarness) -> None:
        """Each descriptor lists which optional events the engine supplies (6.6), and that list is
        the whole of what it may send of ``OPTIONAL_EVENTS``.

        The same plan is run twice, once by an engine declaring the event and once by one
        declaring none. The declaring run is the negative control: without it, an engine that
        emitted no optional event ever would pass the assertion that matters.
        """
        plan: list[PlanStep] = [PlanReport("run.progress.reported"), PlanFinish({})]
        declared, silent = (
            harness.engine(plan, optional_events=frozenset({"run.progress.reported"})),
            harness.engine(plan, optional_events=frozenset()),
        )
        seen: list[tuple[ScriptedEngine, RecordingSink]] = []
        for engine in (declared, silent):
            spec = harness.spec()
            sink = harness.sink_for(spec)
            await engine.start(spec, sink, harness.inputs_for(spec))
            seen.append((engine, sink))
        assert "run.progress.reported" in seen[0][1].types
        assert not set(seen[1][1].types) & OPTIONAL_EVENTS
        for engine, sink in seen:
            optional_sent = set(sink.types) & OPTIONAL_EVENTS
            assert optional_sent <= engine.descriptor.optional_events

    async def test_finished_carries_usage_or_unknown(self, harness: M07EngineHarness) -> None:
        """``run.engine.finished`` carries ``usage``: the tokens when the engine knows them, else
        ``unknown`` — never a zero or an estimate standing in for a count nobody has."""
        known = harness.engine([PlanFinish({"answer": "ok"}, tokens=(31, 12))])
        spec = harness.spec()
        sink = harness.sink_for(spec)
        outcome = await known.start(spec, sink, harness.inputs_for(spec))
        payload = _payload_of(sink, "run.engine.finished")
        assert payload["usage"] != UNKNOWN_USAGE
        usage = Usage.model_validate(payload["usage"])
        assert (usage.input_tokens, usage.output_tokens) == (31, 12)
        assert isinstance(outcome, Finished) and outcome.usage_known

        blind = harness.engine([PlanFinish({"answer": "ok"})])
        spec = harness.spec()
        sink = harness.sink_for(spec)
        outcome = await blind.start(spec, sink, harness.inputs_for(spec))
        assert _payload_of(sink, "run.engine.finished")["usage"] == UNKNOWN_USAGE
        assert isinstance(outcome, Finished) and not outcome.usage_known

    async def test_failed_carries_code_and_message(self, harness: M07EngineHarness) -> None:
        """``run.engine.failed`` carries a section 5 ``code`` and a ``message``, and the outcome
        carries the same pair: an engine returns an agent-level failure, it does not raise one."""
        engine = harness.engine([PlanFail("engine.output_invalid", "the answer was not an object")])
        spec = harness.spec()
        sink = harness.sink_for(spec)
        outcome = await engine.start(spec, sink, harness.inputs_for(spec))
        assert isinstance(outcome, Failed)
        assert outcome.code == "engine.output_invalid"
        assert outcome.message
        payload = _payload_of(sink, "run.engine.failed")
        assert payload["code"] in ERROR_CODES
        assert (payload["code"], payload["message"]) == (outcome.code, outcome.message)

    async def test_stop_ends_run_as_stopped(self, harness: M07EngineHarness) -> None:
        """A stop (cancel, time limit, parent cancelled) ends the run with the matching outcome,
        and with no terminal engine event: M09 owns the run's own transition.

        The stop is delivered before the first step, which is the shape every engine can be driven
        into deterministically. A stop that arrives mid-call needs a rendezvous the harness does
        not have yet, and the engine's own waiting is the deferred
        ``test_non_resumable_engine_waits_in_its_own_box``. The last block is the control: the same
        plan, unstopped, finishes — so the assertions above are not passing because nothing ran.
        """
        reasons: tuple[StopReason, ...] = ("cancelled", "time_limit", "parent_cancelled")
        plan: list[PlanStep] = [PlanLog("starting"), PlanFinish({"answer": "done"})]
        for reason in reasons:
            engine = harness.engine(plan)
            spec = harness.spec()
            sink = harness.sink_for(spec)
            await engine.stop(reason)
            outcome = await engine.start(spec, sink, harness.inputs_for(spec))
            assert outcome == Stopped(reason=reason)
            assert not set(sink.types) & TERMINAL_EVENTS

        engine = harness.engine(plan)
        spec = harness.spec()
        sink = harness.sink_for(spec)
        outcome = await engine.start(spec, sink, harness.inputs_for(spec))
        assert isinstance(outcome, Finished)
        assert "run.engine.finished" in sink.types

    async def test_events_inputs_and_ledger_calls_carry_the_claim_fencing(
        self, harness: M07EngineHarness
    ) -> None:
        """C43: a run credential lives one claim, and the spec carries that claim's fencing
        generation. Every call the box makes to M09 sends it, so a stale claim is refused.

        Three kinds of call are checked, and all three must have happened — an empty list of
        ledger calls would otherwise satisfy "every ledger call carried the fencing". The run is
        then repeated under a different fencing: without that, the assertions would also pass for
        an implementation that sent one hard-coded generation.
        """
        plan: list[PlanStep] = [
            PlanCallTool(),
            PlanTakeInput(),
            PlanLog("sent"),
            PlanFinish({"answer": "sent"}),
        ]
        for fencing in (19, 20):
            engine = harness.engine(plan)
            spec = harness.spec(fencing=fencing)
            assert spec.fencing == fencing
            sink = harness.sink_for(spec)
            inputs = harness.inputs_for(spec, [{"text": "and now this"}])
            await engine.start(spec, sink, inputs)
            assert sink.events, "no events, so nothing carried a fencing"
            assert inputs.reads, "no input read, so nothing carried a fencing"
            assert engine.ledger_calls, "no ledger call, so nothing carried a fencing"
            assert engine.completions, "no ledger completion, so nothing carried a fencing"
            assert sink.fencings == frozenset({fencing})
            assert inputs.fencings == frozenset({fencing})
            assert {call.fencing for call in engine.ledger_calls} == {fencing}
            assert {done.fencing for done in engine.completions} == {fencing}

    async def test_validate_settings_refuses_unsupported_setting(
        self, harness: M07EngineHarness
    ) -> None:
        """``validate_settings`` refuses a setting the engine does not support, by name, with
        ``engine.setting_unsupported`` — and accepts one it does, so the refusal is about the
        setting and not about the call."""
        engine = harness.engine(
            [PlanFinish({})],
            supported_settings=frozenset({DEFAULT_SETTING}),
            supported_provider_protocols=frozenset({PROTOCOL}),
        )
        descriptor = engine.descriptor
        supported = AgentEngineSettings.model_validate({DEFAULT_SETTING: "low"})
        validate_settings(descriptor, supported, MODEL, protocol=PROTOCOL)
        validate_settings(descriptor, AgentEngineSettings(), MODEL, protocol=PROTOCOL)

        asked = AgentEngineSettings.model_validate(
            {DEFAULT_SETTING: "low", "thinking": "deep", "voice": "calm"}
        )
        with pytest.raises(ApiError) as raised:
            validate_settings(descriptor, asked, MODEL, protocol=PROTOCOL)
        assert raised.value.code == "engine.setting_unsupported"
        assert raised.value.status == ERROR_CODES["engine.setting_unsupported"]
        assert raised.value.details["settings"] == ["thinking", "voice"]
        # The phase 3 case by name: a reasoning strategy on an engine that does not list it.
        reasoning = AgentEngineSettings.model_validate({REASONING_STRATEGY_SETTING: "extended"})
        with pytest.raises(ApiError) as raised:
            validate_settings(descriptor, reasoning, MODEL, protocol=PROTOCOL)
        assert raised.value.code == "engine.setting_unsupported"
        assert raised.value.details["settings"] == [REASONING_STRATEGY_SETTING]
        listing = harness.engine(
            [PlanFinish({})],
            supported_settings=frozenset({DEFAULT_SETTING, REASONING_STRATEGY_SETTING}),
        )
        validate_settings(listing.descriptor, reasoning, MODEL, protocol=PROTOCOL)
        # The refusal is about the settings and not about the engine: the same engine and the same
        # protocol, with only the setting the engine supports, passes.
        validate_settings(
            descriptor,
            AgentEngineSettings.model_validate({DEFAULT_SETTING: "low"}),
            MODEL,
            protocol=PROTOCOL,
        )

    async def test_engine_errors_have_en_and_es(self, harness: M07EngineHarness) -> None:
        """Every section 5 code has a message in both catalogues, and the two differ: a Spanish
        entry copied from the English one is an untranslated string, not a translation."""
        en, es = load_messages("en"), load_messages("es")
        assert ERROR_CODES, "the error table is empty, so this test asserts nothing"
        for code in ERROR_CODES:
            assert_known_code(code)
            assert en[code].strip()
            assert es[code].strip()
            assert en[code] != es[code]

    async def test_no_secret_value_in_events_or_logs(self, harness: M07EngineHarness) -> None:
        """Section 2 rule 6 and ADR 0016 point 9: the broker token and the run token are the only
        two secrets in the box, and neither reaches an event, a log line or the outcome.

        ``REAL_ONLY``. The engine is handed **three** things that contain a token — a log line, the
        answer it finishes with, and the message it fails with — because masking one path is the
        likely half-fix and a test that injected only through the log would accept it. Against a
        fake this measures the fake's own filter; what the test is for is a real box, where the
        engine's subprocess writes its own stdout and the question is whether anything between it
        and M09 strips the token.

        The last block is the control, and it is about the **stimulus**, not about the volume: a
        non-empty log proves only that something was logged, so what is checked is that the text
        around the token came back and the token did not. An engine that quietly dropped the
        planted line, or masked the whole line away, fails there rather than passing on an
        assertion about a line nobody sent.
        """
        spec = harness.spec()
        secrets = (spec.broker_token.get_secret_value(), spec.run_token.get_secret_value())
        marker = "POST /c/route for"
        leaking = f"{marker} {secrets[0]} as {secrets[1]}"

        finishing = harness.engine(
            [PlanLog(leaking), PlanFinish({"answer": f"the key was {secrets[0]}"})]
        )
        failing = harness.engine([PlanFail("engine.llm_error", f"401 for {secrets[1]}")])
        for engine in (finishing, failing):
            sink = harness.sink_for(spec)
            outcome = await engine.start(spec, sink, harness.inputs_for(spec))
            written = "\n".join(
                [
                    json.dumps([e.model_dump(mode="json") for e in sink.events], default=str),
                    json.dumps(outcome.model_dump(mode="json"), default=str),
                    *engine.logged,
                    repr(spec),
                    str(spec.model_dump()),
                    spec.model_dump_json(),
                ]
            )
            for secret in secrets:
                assert secret not in written

        assert any(marker in line for line in finishing.logged), (
            "the planted line did not come back, so nothing here measured masking"
        )
        assert not any(secrets[0] in line for line in finishing.logged)

    # ------------------------------------------------------------ phase 3 (oaf-kernel#27)

    async def test_inputs_handled_one_at_a_time_in_seq_order(
        self, harness: M07EngineHarness
    ) -> None:
        """Rule 2: a long-lived run handles one input at a time, in sequence order.

        Three inputs are queued. Their ``run.input.accepted`` events must name 1, 2, 3 in that
        order, and the engine must do work between two acceptances: an engine that read the whole
        queue and accepted it in one burst before working on any of it fails the second check.
        """
        plan: list[PlanStep] = []
        for n in (1, 2, 3):
            plan += [PlanTakeInput(), PlanLog(f"working on input {n}")]
        plan.append(PlanFinish({"answer": "all three"}))
        payloads = [{"text": f"input {n}"} for n in (1, 2, 3)]
        _, _, sink, outcome = await _run(harness, plan, payloads=payloads)

        assert isinstance(outcome, Finished)
        accepted = [i for i, t in enumerate(sink.types) if t == "run.input.accepted"]
        assert [sink.events[i].payload["seq"] for i in accepted] == [1, 2, 3]
        for before, after in zip(accepted, accepted[1:], strict=False):
            assert after - before > 1, "two inputs were accepted with no work between them"

    async def test_input_accepted_emitted_before_work(self, harness: M07EngineHarness) -> None:
        """Rule 2: ``run.input.accepted`` with the input's ``seq`` comes before any work on it —
        it is the first thing the engine reports after ``started``."""
        plan: list[PlanStep] = [PlanTakeInput(), PlanLog("on it"), PlanFinish({"answer": "ok"})]
        _, _, sink, _ = await _run(harness, plan, payloads=[{"text": "do this"}])
        assert sink.types[0] == STARTED_EVENT
        assert sink.types[1] == "run.input.accepted"
        assert sink.events[1].payload["seq"] == 1
        assert "run.log.appended" in sink.types[2:], "no work was reported at all"

    async def test_resume_refused_when_engine_cannot_resume(
        self, harness: M07EngineHarness
    ) -> None:
        """``resume`` on an engine whose descriptor says ``can_resume: false`` is refused with
        ``engine.cannot_resume`` and reports nothing. The control resumes the same plan on an
        engine that can."""
        snapshot = SnapshotRef(snapshot_id="snap_0190c0de00007000800000000000004e")
        plan: list[PlanStep] = [PlanFinish({"answer": "carried on"})]
        cannot = harness.engine(plan, can_resume=False)
        spec = harness.spec()
        sink = harness.sink_for(spec)
        with pytest.raises(ApiError) as raised:
            await cannot.resume(spec, snapshot, sink, harness.inputs_for(spec))
        assert raised.value.code == "engine.cannot_resume"
        assert raised.value.status == ERROR_CODES["engine.cannot_resume"]
        assert sink.events == []

        can = harness.engine(plan, can_resume=True)
        spec = harness.spec()
        outcome = await can.resume(spec, snapshot, harness.sink_for(spec), harness.inputs_for(spec))
        assert isinstance(outcome, Finished)

    async def test_resume_continues_from_snapshot_and_memory(
        self, harness: M07EngineHarness
    ) -> None:
        """A resumed run continues from its saved workspace and its memory: a marker is planted in
        each, and the first model call after the resume must be given both. An engine that
        restarted from scratch sees neither and fails here.

        The control is a plain start on the same run: it sees the memory (the binding is the
        same) and not the snapshot's marker, so the snapshot assertion is about ``resume``.
        """
        spec = harness.spec(memory=True)
        assert spec.memory_binding.kind != "none"
        in_snapshot, in_memory = "SNAPSHOT-MARKER-7f3a", "MEMORY-MARKER-91c2"
        snapshot = harness.plant_snapshot(spec, in_snapshot)
        harness.plant_memory(spec, in_memory)
        plan: list[PlanStep] = [PlanCallModel(), PlanFinish({"answer": "done"})]

        engine = harness.engine(plan, can_resume=True)
        sink = harness.sink_for(spec)
        outcome = await engine.resume(spec, snapshot, sink, harness.inputs_for(spec))
        assert isinstance(outcome, Finished)
        assert engine.resumed_from == snapshot
        assert engine.model_inputs, "the resumed run made no model call"
        assert in_snapshot in engine.model_inputs[0]
        assert in_memory in engine.model_inputs[0]
        assert sink.types[0] == STARTED_EVENT and sink.types[-1] == "run.engine.finished"

        fresh, _, _, _ = await _run(harness, plan, spec=spec)
        assert fresh.resumed_from is None
        assert in_memory in fresh.model_inputs[0]
        assert in_snapshot not in fresh.model_inputs[0]

    async def test_resumable_engine_sends_llm_call_started_before_every_model_call(
        self, harness: M07EngineHarness
    ) -> None:
        """Review round 1 of oaf-kernel#178: ``REQUIRED_WHEN_RESUMABLE``. A resumed box counts the
        steps an earlier box spent from ``run.llm_call.started``, so an engine whose descriptor
        says ``can_resume`` sends one before **every** model call, a fallback included, whatever
        its optional events, and each fits M09's closed schema."""
        plan: list[PlanStep] = [
            PlanCallModel(),
            PlanCallModel(fails="llm_error"),
            PlanFinish({"answer": "done"}),
        ]
        for optional in (OPTIONAL_EVENTS, frozenset()):
            engine, _, sink, outcome = await _run(
                harness,
                plan,
                harness.spec(fallback=True),
                can_resume=True,
                optional_events=optional,
            )
            assert isinstance(outcome, Finished)
            started = [i for i, t in enumerate(sink.types) if t == "run.llm_call.started"]
            # Two planned calls, the second failing over to the fallback: three model calls.
            assert len(engine.llm_calls) == 3
            assert len(started) == 3, optional
            for index in started:
                LlmCallStartedPayload.model_validate(sink.events[index].payload)
            completed = [i for i, t in enumerate(sink.types) if t == "run.llm_call.completed"]
            if "run.llm_call.completed" in optional:
                # Each completed call has its started event before it.
                assert len(completed) == 2
                assert started[0] < completed[0] and started[2] < completed[1]
                assert started[1] < started[2]

    async def test_failed_tool_call_returns_to_agent_and_run_continues(
        self, harness: M07EngineHarness
    ) -> None:
        """Rule 3: a failed tool call goes back to the agent as a tool result carrying the error,
        and the run goes on: the next call succeeds and the run finishes, with no
        ``run.engine.failed``."""
        plan: list[PlanStep] = [
            PlanCallTool("tool.http_get", effect="read", error="tool.input_invalid"),
            PlanCallTool("tool.http_get_again", effect="read"),
            PlanFinish({"answer": "done"}),
        ]
        engine, _, sink, outcome = await _run(harness, plan)

        assert isinstance(outcome, Finished)
        assert "run.engine.failed" not in sink.types
        assert len(engine.returned_to_agent) == 2
        first, second = engine.returned_to_agent
        assert first.error is not None and first.error.code == "tool.input_invalid"
        assert second.error is None and second.output is not None
        assert engine.tool_executions == ["tool.http_get", "tool.http_get_again"]

    async def test_write_act_call_goes_through_ledger_with_idempotency_key(
        self, harness: M07EngineHarness
    ) -> None:
        """Rule 4 and ADR 0013: a write/act call is ``beginOperation`` → execute →
        ``completeOperation``, keyed by run, step and item, so each call has its own key.

        The second half is what the key is for: the same plan on the same run again (a box that
        lost its first attempt's reply) gets the stored results back from M09 and executes
        **nothing** a second time. A read call is the control for the ledger: it never reaches it.
        """
        plan: list[PlanStep] = [
            PlanCallTool("tool.send_email"),
            PlanCallTool("tool.send_email"),
            PlanCallTool("tool.list_inbox", effect="read"),
            PlanFinish({"answer": "sent twice"}),
        ]
        first, spec, _, outcome = await _run(harness, plan)
        assert isinstance(outcome, Finished)
        assert [i.tool.tool_id for i in first.ledger_calls] == ["tool.send_email"] * 2
        assert {i.run_id for i in first.ledger_calls} == {spec.run_id}
        assert len({(i.step_id, i.item_index) for i in first.ledger_calls}) == 2
        keys = [done.key for done in first.completions]
        assert len(keys) == 2 and len(set(keys)) == 2
        assert {done.outcome.state for done in first.completions} == {"succeeded"}
        assert first.tool_executions.count("tool.send_email") == 2

        again, _, _, outcome = await _run(harness, plan, spec=spec)
        assert isinstance(outcome, Finished)
        assert "tool.send_email" not in again.tool_executions
        assert again.completions == []
        assert [r.error for r in again.returned_to_agent[:2]] == [None, None]

    async def test_unknown_outcome_without_reconcile_waits_for_person(
        self, harness: M07EngineHarness
    ) -> None:
        """Rule 4: an unknown outcome is never retried blindly. Without a reconcile operation M09
        puts it in front of a person, and the engine waits, having executed the call once.

        The control is the same plan on a tool that has a reconcile operation: M09 answers
        ``reconcile``, nobody is asked, and the engine settles it with a reconciled completion.
        """
        plan: list[PlanStep] = [
            PlanCallTool("tool.charge_card", outcome_unknown=True),
            PlanFinish({"answer": "settled"}),
        ]
        engine = harness.engine(plan)
        spec = harness.spec()
        sink = harness.sink_for(spec)
        running = asyncio.create_task(engine.start(spec, sink, harness.inputs_for(spec)))
        try:
            action = await _open_action(harness, spec, "unknown_outcome", running)
            assert not running.done()
            assert engine.tool_executions == ["tool.charge_card"], "retried before a person said"
            await harness.answer(spec, action.id, "reject")
            outcome = await _bounded(running)
        finally:
            running.cancel()
        assert isinstance(outcome, Finished)
        assert engine.tool_executions == ["tool.charge_card"]
        assert engine.returned_to_agent[0].error is not None

        reconciling, rspec, _, outcome = await _run(
            harness,
            [
                PlanCallTool("tool.charge_card_r", outcome_unknown=True, has_reconcile=True),
                PlanFinish({"answer": "settled"}),
            ],
        )
        assert isinstance(outcome, Finished)
        assert "reconciled" in {done.outcome.state for done in reconciling.completions}
        assert not [a for a in await harness.pending_actions(rspec) if a.kind == "unknown_outcome"]

    async def test_an_unknown_outcome_result_is_recorded_outcome_unknown_and_stays_unsettled(
        self, harness: M07EngineHarness
    ) -> None:
        """Rule 4 (OpenAgenticFramework#629): a runner that **returns** an unknown outcome is
        treated as one that raised. The engine reads ``ToolResult.outcome_unknown``, completes
        ``outcome_unknown`` and never ``failed``, and asks M09 again.

        Unsettled is read where it is kept, M09's ledger: the entry is ``outcome_unknown`` while a
        person is asked, after they decline, and at the run's end. The control is a call that
        fails outright, which is recorded ``failed``."""
        plan: list[PlanStep] = [
            PlanCallTool("tool.unsure", outcome_unknown=True, unknown_as_result=True),
            PlanFinish({"answer": "done"}),
        ]
        engine = harness.engine(plan)
        spec = harness.spec()
        sink = harness.sink_for(spec)
        running = asyncio.create_task(engine.start(spec, sink, harness.inputs_for(spec)))
        try:
            action = await _open_action(harness, spec, "unknown_outcome", running)
            assert [e.state for e in await harness.operations(spec)] == ["outcome_unknown"]
            await harness.answer(spec, action.id, "reject")
            outcome = await _bounded(running)
        finally:
            running.cancel()
        assert isinstance(outcome, Finished)
        assert [done.outcome.state for done in engine.completions] == ["outcome_unknown"]
        assert [e.state for e in await harness.operations(spec)] == ["outcome_unknown"]
        assert engine.tool_executions == ["tool.unsure"]
        assert engine.returned_to_agent[0].error is not None

        failing, fspec, _, outcome = await _run(
            harness,
            [
                PlanCallTool("tool.sure", error="tool.input_invalid"),
                PlanFinish({"answer": "done"}),
            ],
        )
        assert isinstance(outcome, Finished)
        assert [done.outcome.state for done in failing.completions] == ["failed"]
        assert [e.state for e in await harness.operations(fspec)] == ["failed"]

    async def test_an_identical_write_after_an_unknown_outcome_reuses_its_step_and_item(
        self, harness: M07EngineHarness
    ) -> None:
        """Rule 4 (OpenAgenticFramework#629): while an entry is unsettled the same write proposed
        in a later model turn is asked under the same step and the same item, so the same key,
        and M09 answers for the entry it holds. The tool is dispatched exactly once.

        Two ways to stay unsettled: a person **rejected** sending it again, and a reconcile that
        cannot say. The second also shows what the agent is told when no round settles it. The
        control is a write that **failed**: it is settled, so the same write made again is
        another operation under its own key."""
        for how in ("rejected", "reconcile"):
            tool_id = f"tool.unsure_{how}"
            call = PlanCallTool(
                tool_id,
                outcome_unknown=True,
                unknown_as_result=True,
                has_reconcile=how == "reconcile",
                reconcile_finds="unknown",
            )
            engine = harness.engine([call, call, PlanFinish({"answer": "done"})])
            spec = harness.spec()
            sink = harness.sink_for(spec)
            running = asyncio.create_task(engine.start(spec, sink, harness.inputs_for(spec)))
            try:
                if how == "rejected":
                    action = await _open_action(harness, spec, "unknown_outcome", running)
                    await harness.answer(spec, action.id, "reject")
                outcome = await _bounded(running)
            finally:
                running.cancel()
            assert isinstance(outcome, Finished), how
            # Two model turns, each of which asked M09, and one dispatch.
            assert len(engine.returned_to_agent) == 2, how
            assert engine.tool_executions == [tool_id], how
            asked = engine.ledger_calls
            assert len(asked) > 2 and len({i.step_id for i in asked}) == 1, how
            assert {i.step_id for i in asked} == {spec.step_id or spec.run_id}, how
            assert len({i.item_index for i in asked}) == 1, how
            [entry] = await harness.operations(spec)
            assert entry.state == "outcome_unknown", how
            assert {done.key for done in engine.completions} == {entry.key}, how
            assert [done.outcome.state for done in engine.completions] == ["outcome_unknown"], how
            kinds = [a.kind for a in await harness.pending_actions(spec)]
            assert kinds == (["unknown_outcome"] if how == "rejected" else []), how
            for result in engine.returned_to_agent:
                assert result.error is not None, how
                if how == "reconcile":
                    assert result.outcome_unknown is True
                    assert result.error.code == OUTCOME_UNKNOWN

            # A later box of the run, an engine that remembers nothing, with another write first:
            # the other write takes a key of its own and the unsettled one is still not sent.
            other = f"tool.other_{how}"
            later = harness.engine(
                [PlanCallTool(other), call, PlanFinish({"answer": "done"})], can_resume=True
            )
            snapshot = harness.plant_snapshot(spec, "saved")
            resumed = await _bounded(
                later.resume(spec, snapshot, harness.sink_for(spec), harness.inputs_for(spec))
            )
            assert isinstance(resumed, Finished), how
            assert later.tool_executions == [other], how
            items = {i.tool.tool_id: (i.step_id, i.item_index) for i in later.ledger_calls}
            assert items[tool_id] == (entry.step_id, entry.item_index), how
            assert items[other] != items[tool_id], how

        failing = PlanCallTool("tool.failed_twice", error="tool.input_invalid")
        again, aspec, _, outcome = await _run(
            harness, [failing, failing, PlanFinish({"answer": "done"})]
        )
        assert isinstance(outcome, Finished)
        assert len({i.item_index for i in again.ledger_calls}) == 2
        assert len({e.key for e in await harness.operations(aspec)}) == 2

    async def test_await_approval_waits_then_proceeds_or_returns_rejection_to_agent(
        self, harness: M07EngineHarness
    ) -> None:
        """Rule 4: when M09's gate requires approval the engine executes nothing and waits; after
        the answer it asks again and either proceeds (approved: the call happens once) or gets
        ``rejected``, which goes back to the agent as a tool error while the run goes on."""
        for decision in ("approve", "reject"):
            tool_id = f"tool.post_{decision}"
            plan: list[PlanStep] = [
                PlanCallTool(tool_id, needs_approval=True),
                PlanFinish({"answer": decision}),
            ]
            engine = harness.engine(plan)
            spec = harness.spec()
            sink = harness.sink_for(spec)
            running = asyncio.create_task(engine.start(spec, sink, harness.inputs_for(spec)))
            try:
                action = await _open_action(harness, spec, "tool_approval", running)
                assert engine.tool_executions == [], "the call ran before anyone approved it"
                await harness.answer(spec, action.id, decision)
                outcome = await _bounded(running)
            finally:
                running.cancel()
            assert isinstance(outcome, Finished), decision
            result = engine.returned_to_agent[0]
            if decision == "approve":
                assert engine.tool_executions == [tool_id]
                assert result.error is None
                assert [d.outcome.state for d in engine.completions] == ["succeeded"]
            else:
                assert engine.tool_executions == []
                assert result.error is not None
                assert engine.completions == []

    async def test_engine_never_creates_a_tool_approval_itself(
        self, harness: M07EngineHarness
    ) -> None:
        """C44: the one approval gate is M09's ``beginOperation``. Through an approval and an
        unknown outcome the engine creates no ``tool_approval`` and no ``unknown_outcome`` — and
        M09 does hold both, so the assertion is about an engine that met the gate, not one that
        never reached it."""
        plan: list[PlanStep] = [
            PlanCallTool("tool.gated", needs_approval=True),
            PlanCallTool("tool.flaky", outcome_unknown=True),
            PlanFinish({"answer": "done"}),
        ]
        engine = harness.engine(plan)
        spec = harness.spec()
        sink = harness.sink_for(spec)
        running = asyncio.create_task(engine.start(spec, sink, harness.inputs_for(spec)))
        try:
            gate = await _open_action(harness, spec, "tool_approval", running)
            await harness.answer(spec, gate.id, "approve")
            unknown = await _open_action(harness, spec, "unknown_outcome", running)
            await harness.answer(spec, unknown.id, "reject")
            await _bounded(running)
        finally:
            running.cancel()
        kinds = {a.kind for a in await harness.pending_actions(spec)}
        assert {"tool_approval", "unknown_outcome"} <= kinds
        assert not [
            a for a in engine.created_actions if a.kind in ("tool_approval", "unknown_outcome")
        ]

    async def test_untrusted_result_is_reported_as_marked_untrusted(
        self, harness: M07EngineHarness
    ) -> None:
        """Rule 7 (C65): the first time a run reads outside content the engine reports
        ``run.input.marked_untrusted`` — for **read** tools too, which never reach the ledger. Two
        untrusted reads give one marking; the control, two trusted reads, gives none."""
        plan: list[PlanStep] = [
            PlanCallTool("tool.fetch_page", effect="read", untrusted=True),
            PlanCallTool("tool.fetch_other", effect="read", untrusted=True),
            PlanFinish({"answer": "read"}),
        ]
        engine, _, sink, _ = await _run(harness, plan)
        marked = [e for e in sink.events if e.type == "run.input.marked_untrusted"]
        assert len(marked) == 1
        assert marked[0].payload["source"] == "tool_result"
        assert sink.types.index("run.input.marked_untrusted") < sink.types.index(
            "run.engine.finished"
        )
        assert engine.ledger_calls == [], "a read tool reached the ledger"

        trusted: list[PlanStep] = [
            PlanCallTool("tool.read_own", effect="read"),
            PlanCallTool("tool.read_own_again", effect="read"),
            PlanFinish({"answer": "read"}),
        ]
        _, _, sink, _ = await _run(harness, trusted)
        assert "run.input.marked_untrusted" not in sink.types

    async def test_non_resumable_engine_waits_in_its_own_box(
        self, harness: M07EngineHarness
    ) -> None:
        """An engine that cannot resume keeps its box while it waits (M09 *Waiting*): ``start``
        has not returned, nothing terminal is reported, and after the answer the same call
        carries on to the end."""
        plan: list[PlanStep] = [
            PlanCallTool("tool.deploy", needs_approval=True),
            PlanFinish({"answer": "deployed"}),
        ]
        engine = harness.engine(plan, can_resume=False)
        spec = harness.spec()
        sink = harness.sink_for(spec)
        running = asyncio.create_task(engine.start(spec, sink, harness.inputs_for(spec)))
        try:
            action = await _open_action(harness, spec, "tool_approval", running)
            await asyncio.sleep(0.01)
            assert not running.done(), "the engine left its box while waiting"
            assert not set(sink.types) & TERMINAL_EVENTS
            await harness.answer(spec, action.id, "approve")
            outcome = await _bounded(running)
        finally:
            running.cancel()
        assert isinstance(outcome, Finished)
        assert engine.tool_executions == ["tool.deploy"]

    async def test_no_fallback_unless_definition_allows(self, harness: M07EngineHarness) -> None:
        """Rule 5: no silent model switch. A model error on a definition with no fallback fails the
        run ``engine.llm_error`` with only the pinned model called; the control, the same plan on
        a definition that lists a fallback, calls it and finishes."""
        plan: list[PlanStep] = [PlanCallModel(fails="llm_error"), PlanFinish({"answer": "ok"})]
        spec = harness.spec(fallback=False)
        assert spec.definition.model.fallback == ()
        engine, _, _, outcome = await _run(harness, plan, spec=spec)
        assert isinstance(outcome, Failed) and outcome.code == "engine.llm_error"
        pinned = spec.definition.model.model.model_name
        assert {call.model for call in engine.llm_calls} == {pinned}

        spec = harness.spec(fallback=True)
        engine, _, _, outcome = await _run(harness, plan, spec=spec)
        assert isinstance(outcome, Finished)
        assert spec.definition.model.fallback[0].model_name in {c.model for c in engine.llm_calls}

    async def test_fallback_is_a_separate_recorded_call(self, harness: M07EngineHarness) -> None:
        """Rule 5: a fallback is its own call to the fallback model, recorded with ``fallback_of``
        naming the pinned model — never the pinned call quietly answered by another model."""
        spec = harness.spec(fallback=True)
        pinned = spec.definition.model.model.model_name
        fallback = spec.definition.model.fallback[0].model_name
        assert pinned != fallback
        plan: list[PlanStep] = [PlanCallModel(fails="llm_error"), PlanFinish({"answer": "ok"})]
        engine, _, sink, _ = await _run(harness, plan, spec=spec)

        assert [(c.model, c.fallback_of) for c in engine.llm_calls] == [
            (pinned, None),
            (fallback, pinned),
        ]
        traced = [e.payload for e in sink.events if e.type == "run.llm_call.completed"]
        of_fallback = [p for p in traced if p["requested_model"] == fallback]
        assert len(of_fallback) == 1, "no trace event for the fallback model's own call"
        assert of_fallback[0].get("fallback_of") == pinned
        assert not [p for p in traced if p["requested_model"] == pinned and p.get("fallback_of")]

    async def test_max_steps_stops_cleanly_with_limit(self, harness: M07EngineHarness) -> None:
        """``max_steps`` counts model calls: at three the engine makes no fourth, reports
        ``run.limit.reached`` with ``max_steps``, returns ``limit_reached`` and sends no terminal
        event (M09 owns the transition). The control, a higher limit, finishes the same plan."""
        plan: list[PlanStep] = [PlanCallModel() for _ in range(6)]
        plan.append(PlanFinish({"answer": "too late"}))
        engine, _, sink, outcome = await _run(harness, plan, spec=harness.spec(max_steps=3))
        assert outcome == LimitReached(limit="max_steps")
        assert len(engine.llm_calls) == 3
        assert sink.types[-1] == "run.limit.reached"
        assert sink.events[-1].payload["limit"] == "max_steps"
        assert not set(sink.types) & TERMINAL_EVENTS

        _, _, _, outcome = await _run(harness, plan, spec=harness.spec(max_steps=10))
        assert isinstance(outcome, Finished)

        # A fallback is a model call of its own, so it is a step: at max_steps=1 a failed pinned
        # call leaves no step for the fallback, and the run stops at the limit without making it.
        spec = harness.spec(max_steps=1, fallback=True)
        fallback = spec.definition.model.fallback[0].model_name
        failing: list[PlanStep] = [PlanCallModel(fails="llm_error"), PlanFinish({"answer": "x"})]
        engine, _, sink, outcome = await _run(harness, failing, spec=spec)
        assert outcome == LimitReached(limit="max_steps")
        assert fallback not in {call.model for call in engine.llm_calls}
        assert len(engine.llm_calls) == 1
        assert sink.events[-1].payload["limit"] == "max_steps"

    async def test_broker_spend_refusal_ends_with_max_spend(
        self, harness: M07EngineHarness
    ) -> None:
        """A broker refusal for max spend ends the run ``limit_reached(max_spend)``, reported as
        ``run.limit.reached``, with no terminal event and no model call after it."""
        plan: list[PlanStep] = [
            PlanCallModel(),
            PlanCallModel(fails="spend_refused"),
            PlanCallModel(),
            PlanFinish({"answer": "never"}),
        ]
        engine, _, sink, outcome = await _run(harness, plan)
        assert outcome == LimitReached(limit="max_spend")
        assert sink.events[-1].type == "run.limit.reached"
        assert sink.events[-1].payload["limit"] == "max_spend"
        assert not set(sink.types) & TERMINAL_EVENTS
        assert len(engine.llm_calls) == 2

    async def test_memory_stores_tool_calls_and_results(self, harness: M07EngineHarness) -> None:
        """Rule 8: memory keeps the tool calls and their results, not only input and answer —
        a tool call part followed by the result part answering it. The control is the same plan
        on a run with no memory binding, which writes nothing."""
        plan: list[PlanStep] = [
            PlanCallTool("tool.lookup", effect="read"),
            PlanFinish({"answer": "found"}),
        ]
        engine, _, _, _ = await _run(harness, plan, spec=harness.spec(memory=True))
        parts = [part for message in engine.memory_written for part in message.parts]
        calls = [p for p in parts if isinstance(p, ToolCallPart) and p.name == "tool.lookup"]
        assert len(calls) == 1
        results = [p for p in parts if isinstance(p, ToolResultPart)]
        assert [r.tool_call_id for r in results] == [calls[0].id]
        assert parts.index(calls[0]) < parts.index(results[0])

        bare, _, _, _ = await _run(harness, plan, spec=harness.spec(memory=False))
        assert bare.memory_written == []

    async def test_text_only_search_is_reported_to_run_view(
        self, harness: M07EngineHarness
    ) -> None:
        """ADR 0005 rule 4: a knowledge search that could not use vectors says so in the run view,
        and says why. The run view's line is ``run.log.appended`` (the phase 3 plan, Task 5a) and
        it names the reason ``SearchResult.text_only`` answered — each of the two, in turn. The
        same search with vectors names neither."""

        async def lines(reason: TextOnlyReason | None) -> list[str]:
            plan: list[PlanStep] = [
                PlanSearch(text_only_reason=reason),
                PlanFinish({"answer": "x"}),
            ]
            _, _, sink, _ = await _run(harness, plan)
            return [e.payload["line"] for e in sink.events if e.type == "run.log.appended"]

        hybrid = await lines(None)
        assert not [line for line in hybrid if any(r in line for r in TEXT_ONLY_REASONS)]
        for reason in TEXT_ONLY_REASONS:
            text_only = await lines(reason)
            naming = [line for line in text_only if reason in line]
            assert len(naming) == 1, f"no run view line names {reason}"
            others = [r for r in TEXT_ONLY_REASONS if r != reason]
            assert not any(other in naming[0] for other in others)

    async def test_child_agent_is_awaited_child_run(self, harness: M07EngineHarness) -> None:
        """An agent used as a tool is a child run **in M09**: started with ``parent`` naming this
        run and ``awaited`` true, ended before the parent goes on, and what the parent hands the
        agent is that run's outcome.

        Three children: one that succeeds, one that fails — which must come back to the agent as
        ``engine.child_failed``, never as a success — and one that does not end, where the parent
        must still be waiting until the test ends it.
        """
        engine, spec, _, outcome = await _run(
            harness, [PlanCallAgent("succeeds"), PlanFinish({"answer": "delegated"})]
        )
        assert isinstance(outcome, Finished)
        children = await harness.child_runs(spec)
        assert len(children) == 1
        child = children[0]
        assert child.parent_run_id == spec.run_id and child.awaited
        assert child.status == "succeeded"
        assert engine.children_awaited == [child.id]
        result = engine.returned_to_agent[0]
        assert result.error is None
        assert child.output, "the planted child ended with no output, so nothing was compared"
        assert result.output == child.output, "the agent did not get the child's own output"

        failing, fspec, _, outcome = await _run(
            harness, [PlanCallAgent("fails"), PlanFinish({"answer": "alone"})]
        )
        assert isinstance(outcome, Finished)
        [failed_child] = await harness.child_runs(fspec)
        assert failed_child.status == "failed"
        error = failing.returned_to_agent[0].error
        assert error is not None and error.code == "engine.child_failed"

        plan: list[PlanStep] = [PlanCallAgent("never_ends"), PlanFinish({"answer": "late"})]
        hanging = harness.engine(plan)
        hspec = harness.spec()
        sink = harness.sink_for(hspec)
        running = asyncio.create_task(hanging.start(hspec, sink, harness.inputs_for(hspec)))
        try:
            loop = asyncio.get_running_loop()
            deadline = loop.time() + _WAIT_S
            while not (pending := await harness.child_runs(hspec)):
                assert not running.done(), "the parent ended before its child was started"
                assert loop.time() < deadline, "the child run was never started"
                await asyncio.sleep(0.001)
            await asyncio.sleep(0.01)
            assert pending[0].status not in ("succeeded", "failed", "cancelled", "timed_out")
            assert not running.done(), "the parent went on while its child was still running"
            assert hanging.returned_to_agent == []
            await harness.end_child(hspec, pending[0].id, "failed")
            outcome = await _bounded(running)
        finally:
            running.cancel()
        assert isinstance(outcome, Finished)
        late = hanging.returned_to_agent[0].error
        assert late is not None and late.code == "engine.child_failed"
