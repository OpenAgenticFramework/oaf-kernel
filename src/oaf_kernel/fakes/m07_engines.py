# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""M07's fakes: ``FakeEngine``, ``FakeEventSink``, ``FakeInputSource`` and ``FakeBox`` (contract
section 6).

``FakeEngine`` implements ``Engine`` from a script — ``emit``, ``log``, ``ask_tool``,
``need_input``, ``finish``, ``fail``, ``hit_limit``, and for phase 3 ``call_model``, ``search``
and ``call_agent`` — so the conformance suite drives a predictable engine without a box, a broker
or a model. It uses the real ``EventSink`` and ``InputSource`` protocols, so the same suite runs
against fake M09 endpoints or real ones, and it uses the real kernel ``MaskingFilter`` for its log
lines rather than a mask of its own (section 2 rule 6).

What the fake does **not** invent: it emits only the event types M09 accepts, it supplies an
optional event only when its descriptor declares it, it refuses ``resume`` unless its descriptor
says ``can_resume``, and a script that ends without finishing, failing or hitting a limit ends the
run ``engine.gave_up`` — which is the contract's own answer for an agent that stopped without
finishing the task, not a default chosen here.

**The ledger is M09's, not the fake's.** Given a ``FakeBox``, a write/act ``ask_tool`` goes through
a real ``FakeOrchestrator``'s ``begin_operation`` and ``complete_operation`` and reacts to whatever
it answers (section 2 rule 4): ``proceed``, ``return_result``, ``reconcile``, ``await_approval``
(wait in this box for a person, then ask again) and ``rejected`` (a tool error back to the agent).
So the approval gate and the unknown-outcome path a conformance run sees are M09's own decisions,
not a script's. Without a box the fake records the intent and proceeds, which is the slice
behaviour the slice's own tests still use.
"""

import asyncio
import hashlib
import json
from collections.abc import Awaitable, Callable, Collection, Iterable, Sequence
from dataclasses import dataclass, field
from typing import Any, Literal

from oaf_kernel.context import TenantContext
from oaf_kernel.contracts.m05_tools import OUTCOME_UNKNOWN, ToolError, ToolResult
from oaf_kernel.contracts.m06_agents import LimitName
from oaf_kernel.contracts.m07_engines import (
    ERROR_CODES,
    OPTIONAL_EVENTS,
    STARTED_EVENT,
    UNKNOWN_USAGE,
    Engine,
    EngineDescriptor,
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
)
from oaf_kernel.contracts.m09_orchestrator import (
    DefinitionRef,
    LedgerDecision,
    LedgerEntry,
    OperationIntent,
    OperationOutcome,
    ParentLink,
    PendingAction,
    PendingActionCreate,
    Run,
    RunInput,
    StartRunRequest,
    ToolPin,
)
from oaf_kernel.errors import ApiError
from oaf_kernel.logmask import MaskingFilter
from oaf_kernel.pagination import DEFAULT_LIMIT, PageParams
from oaf_kernel.providers import Message, TextPart, ToolCallPart, ToolResultPart

__all__ = [
    "MAX_LEDGER_ROUNDS",
    "REJECTED_CALL_CODE",
    "TEXT_ONLY_LINE",
    "TEXT_ONLY_REASONS",
    "TextOnlyReason",
    "AskTool",
    "BoxCall",
    "CallAgent",
    "CallModel",
    "EmitStep",
    "Fail",
    "FakeBox",
    "FakeEngine",
    "FakeEventSink",
    "FakeInputSource",
    "Finish",
    "HitLimit",
    "LlmCall",
    "LogLine",
    "NeedInput",
    "RecordedCompletion",
    "RecordedEmit",
    "RecordedRead",
    "Search",
    "Step",
    "args_digest",
    "ask_tool",
    "call_agent",
    "call_model",
    "emit",
    "fail",
    "finish",
    "hit_limit",
    "log",
    "need_input",
    "search",
]

#: The code of the tool error a write/act call gets back when a person rejected it (rule 4: "which
#: it returns to the agent as a tool error"). The contract names no code for it; this is the
#: catalogued code nearest in meaning, and the suite asserts only that the result is an error.
REJECTED_CALL_CODE = "pending_action.not_approved"

#: The most ``beginOperation`` rounds one call may take before the agent is told its outcome is
#: unknown: a reconcile that keeps answering ``unknown`` would otherwise spin.
MAX_LEDGER_ROUNDS = 8

#: The log line a text-only knowledge search adds to the run view (ADR 0005 rule 4; the phase 3
#: plan, Task 5a: "``run.log.appended`` with the plain text-only reason").
TEXT_ONLY_LINE = (
    "Knowledge search used text only ({reason}): vectors were not used for this search."
)

#: ``SearchResult.text_only``'s reasons (M06 ``searchKnowledge``; the phase 3 plan, Task 4). The
#: run view's line names the one the search answered, so it says *why* vectors were not used.
TextOnlyReason = Literal["no_embedding_model", "embedding_model_unavailable"]
TEXT_ONLY_REASONS: tuple[TextOnlyReason, ...] = (
    "no_embedding_model",
    "embedding_model_unavailable",
)


def _step_of(spec: EngineRunSpec) -> str:
    """The step an engine sends: the spec's, or the run id, fixed for the run (M07 rule 4)."""
    return spec.step_id or spec.run_id


def args_digest(tool_input: dict[str, Any]) -> str:
    """The ledger's ``args_digest``: sha256 of the input's canonical JSON."""
    canonical = json.dumps(tool_input, sort_keys=True, separators=(",", ":"), default=str)
    return "sha256:" + hashlib.sha256(canonical.encode("utf-8")).hexdigest()


# ---------------------------------------------------------------- the script


@dataclass(frozen=True)
class EmitStep:
    """``emit(event)``: send one engine event, if this engine may."""

    event: EngineEvent


@dataclass(frozen=True)
class LogLine:
    """``log(line)``: send one ``run.log.appended``, through the masking filter."""

    line: str


@dataclass(frozen=True)
class AskTool:
    """``ask_tool(tool_id, input)``: one tool call.

    A ``write_act`` call goes through M09's ledger (ADR 0013); a ``read`` call does not, and runs
    directly. ``error`` makes the tool fail with that catalogued code, ``untrusted`` makes its
    result outside content, and ``outcome_unknown`` makes its **first** execution end with no
    known outcome, which M09 then reconciles or puts in front of a person. The runner reports it
    by raising (a timeout), or with ``unknown_as_result`` by returning a result whose
    ``outcome_unknown`` is true (OpenAgenticFramework#629). ``reconcile_finds="unknown"``: the
    tool's reconcile operation cannot say whether the effect happened.

    ``item_index`` is the ledger item; ``None`` numbers the engine's tool calls from 0 in order.
    ``args_digest`` is what ``beginOperation`` is sent; ``None`` derives it from ``input``
    (``args_digest()``), which is what makes a replay of the same call match its ledger entry.
    """

    tool: ToolPin
    input: dict[str, Any] = field(default_factory=dict)
    item_index: int | None = None
    args_digest: str | None = None
    effect: Literal["read", "write_act"] = "write_act"
    error: str | None = None
    untrusted: bool = False
    outcome_unknown: bool = False
    unknown_as_result: bool = False
    reconcile_finds: Literal["done", "unknown"] = "done"

    def __post_init__(self) -> None:
        if self.unknown_as_result and not self.outcome_unknown:
            raise ValueError("unknown_as_result says how outcome_unknown is reported")
        if self.error is not None:
            ToolError(code=self.error)  # a code outside the catalogue is a script defect


@dataclass(frozen=True)
class NeedInput:
    """``need_input()``: take the next queued input; a long-lived run accepts it by its ``seq``."""


@dataclass(frozen=True)
class CallModel:
    """``call_model()``: one LLM turn on the pinned model.

    ``fails="llm_error"``: the pinned model answers with an error; the engine falls back only when
    the frozen definition lists a fallback (rule 5), else the run fails ``engine.llm_error``.
    ``fails="spend_refused"``: the broker refuses the call for max spend.
    """

    fails: Literal["llm_error", "spend_refused"] | None = None


@dataclass(frozen=True)
class Search:
    """``search(query)``: one knowledge search. ``text_only_reason`` is the reason the search
    answered with ``text_only`` (``None``: vectors were used)."""

    query: str = "planted query"
    text_only_reason: TextOnlyReason | None = None


@dataclass(frozen=True)
class CallAgent:
    """``call_agent()``: an agent used as a tool, which is an awaited child run (6.6).

    The child is started through the box's M09 (``startRun`` with ``parent`` and ``awaited``) and
    the parent waits until M09 resolves it. ``input`` is the child's run input; how the child ends
    is whatever happens to that run in M09, not something this step decides.
    """

    agent_id: str = "agt_0190c0de00007000800000000000005f"
    version: int = 1
    input: dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class Finish:
    """``finish(output)``: the agent completed the task."""

    output: dict[str, Any] = field(default_factory=dict)
    files: tuple[str, ...] = ()
    usage: Usage | None = None


@dataclass(frozen=True)
class Fail:
    """``fail(code)``: an agent-level failure, returned and never raised.

    The code is checked **here**, when the script is built. An earlier version checked it only
    where ``Failed`` was constructed, which is after the ``run.engine.failed`` event has been
    emitted: ``fail("run.not_found")`` then stored an event carrying a code M07 does not own and
    raised a ``ValidationError`` out of ``start``, which is the one thing an engine must never do
    with an agent-level failure.
    """

    code: str
    message: str = ""

    def __post_init__(self) -> None:
        if self.code not in ERROR_CODES:
            raise ValueError(f"{self.code!r} is not an M07 error code")


@dataclass(frozen=True)
class HitLimit:
    """``hit_limit(limit)``: the run stopped at one of its limits."""

    limit: LimitName


Step = (
    EmitStep
    | LogLine
    | AskTool
    | NeedInput
    | CallModel
    | Search
    | CallAgent
    | Finish
    | Fail
    | HitLimit
)


def emit(event: EngineEvent) -> EmitStep:
    return EmitStep(event)


def log(line: str) -> LogLine:
    return LogLine(line)


def ask_tool(
    tool: ToolPin,
    tool_input: dict[str, Any] | None = None,
    *,
    item_index: int | None = None,
    args_digest: str | None = None,
    effect: Literal["read", "write_act"] = "write_act",
    error: str | None = None,
    untrusted: bool = False,
    outcome_unknown: bool = False,
    unknown_as_result: bool = False,
    reconcile_finds: Literal["done", "unknown"] = "done",
) -> AskTool:
    return AskTool(
        tool=tool,
        input=dict(tool_input or {}),
        item_index=item_index,
        args_digest=args_digest,
        effect=effect,
        error=error,
        untrusted=untrusted,
        outcome_unknown=outcome_unknown,
        unknown_as_result=unknown_as_result,
        reconcile_finds=reconcile_finds,
    )


def need_input() -> NeedInput:
    return NeedInput()


def call_model(fails: Literal["llm_error", "spend_refused"] | None = None) -> CallModel:
    return CallModel(fails=fails)


def search(
    query: str = "planted query", *, text_only_reason: TextOnlyReason | None = None
) -> Search:
    return Search(query=query, text_only_reason=text_only_reason)


def call_agent(child_input: dict[str, Any] | None = None) -> CallAgent:
    return CallAgent(input=dict(child_input or {}))


def finish(
    output: dict[str, Any] | None = None,
    *,
    files: Sequence[str] = (),
    usage: Usage | None = None,
) -> Finish:
    return Finish(output=dict(output or {}), files=tuple(files), usage=usage)


def fail(code: str, message: str = "") -> Fail:
    return Fail(code=code, message=message)


def hit_limit(limit: LimitName) -> HitLimit:
    return HitLimit(limit)


# ---------------------------------------------------------------- the box harness's two sides


@dataclass(frozen=True)
class RecordedEmit:
    """One ``appendRunEvents`` call as the box made it: the event, and the claim it went under."""

    fencing: int
    event: EngineEvent


@dataclass(frozen=True)
class RecordedRead:
    """One ``listRunInputs`` call: the claim it was sent under and what it answered."""

    fencing: int
    answered: RunInput | None


class FakeEventSink:
    """Records events in order, with the fencing each was sent under, and can fail one ``emit``.

    The fencing is the sink's, not the event's: a real sink is built by the box harness from the
    run's ``EngineRunSpec`` and sends the claim's generation with every batch, so a conformance run
    reads it here rather than from a field the engine could forget to set.
    """

    def __init__(self, fencing: int) -> None:
        self.fencing = fencing
        self.calls: list[RecordedEmit] = []
        self._fail_next: tuple[str, int] | None = None

    @property
    def events(self) -> list[EngineEvent]:
        return [call.event for call in self.calls]

    @property
    def types(self) -> list[str]:
        return [call.event.type for call in self.calls]

    @property
    def fencings(self) -> frozenset[int]:
        """Every claim generation an event was sent under: one value, or the claim moved mid-run."""
        return frozenset(call.fencing for call in self.calls)

    def fail_next_emit(self, code: str = "run_operation.stale_fencing", status: int = 409) -> None:
        """Make the next ``emit`` raise, so a suite can check that an engine does not go on to
        report an event it could not store."""
        self._fail_next = (code, status)

    async def emit(self, event: EngineEvent) -> None:
        if self._fail_next is not None:
            code, status = self._fail_next
            self._fail_next = None
            raise ApiError(code, status=status)
        self.calls.append(RecordedEmit(fencing=self.fencing, event=event))


class FakeInputSource:
    """Yields scripted inputs with sequence numbers, then ``None``; records every read.

    Sequence numbers count from 1 in queue order, as M09's ``RunInputAck`` requires.
    """

    def __init__(self, fencing: int, payloads: Iterable[dict[str, Any]] = ()) -> None:
        self.fencing = fencing
        self._queue = [RunInput(seq=i, payload=dict(p)) for i, p in enumerate(payloads, start=1)]
        self.calls: list[RecordedRead] = []

    @property
    def reads(self) -> int:
        return len(self.calls)

    @property
    def fencings(self) -> frozenset[int]:
        return frozenset(call.fencing for call in self.calls)

    async def next(self) -> RunInput | None:
        answered = self._queue.pop(0) if self._queue else None
        self.calls.append(RecordedRead(fencing=self.fencing, answered=answered))
        return answered


# ---------------------------------------------------------------- the box's other M09 calls


_ENDED = frozenset({"succeeded", "failed", "cancelled", "timed_out"})


def _memory_key(binding: MemoryBinding) -> str:
    key = binding.thread_id or binding.conversation_id
    if key is None:
        raise ValueError("a run with no memory binding has no memory to read or write")
    return key


@dataclass(frozen=True)
class BoxCall:
    """One call the box made to M09 other than events and inputs, with the fencing it sent
    (``None`` for a call that carries none, such as ``getPendingAction``)."""

    operation: str
    fencing: int | None


class FakeBox:
    """The engine's M09 client for one run, over a real ``FakeOrchestrator``.

    Holds the run's own ``run`` credential (the claim's) and records every call with the fencing
    it sent. ``wait_for_answer`` is how an engine that keeps its box waits for a person: it polls
    ``getPendingAction`` until the action is no longer open, bounded by ``wait_timeout_s`` so a
    test that never answers fails instead of hanging.
    """

    def __init__(
        self,
        orchestrator: Any,
        ctx: TenantContext,
        *,
        wait_timeout_s: float = 5.0,
        on_child_started: Callable[[str, StartRunRequest], Awaitable[None]] | None = None,
        memory: dict[str, list[Message]] | None = None,
    ):
        self.orchestrator = orchestrator
        self.ctx = ctx
        self.wait_timeout_s = wait_timeout_s
        #: Called with each child run's id once M09 holds it: what a harness uses to make the
        #: child end (or not), the way another engine in another box would.
        self.on_child_started = on_child_started
        self.calls: list[BoxCall] = []
        #: Memory by thread or conversation id — the binding, not the box: pass one mapping to
        #: every box of a harness so two runs on one thread share it, as M06 holds it. Saved
        #: workspaces by snapshot id.
        self.memory: dict[str, list[Message]] = {} if memory is None else memory
        self.snapshots: dict[str, dict[str, str]] = {}

    async def begin_operation(self, intent: OperationIntent) -> LedgerDecision:
        self.calls.append(BoxCall("begin_operation", intent.fencing))
        decision: LedgerDecision = await self.orchestrator.begin_operation(self.ctx, intent)
        return decision

    async def complete_operation(
        self, key: str, fencing: int, outcome: OperationOutcome
    ) -> LedgerEntry:
        self.calls.append(BoxCall("complete_operation", fencing))
        entry: LedgerEntry = await self.orchestrator.complete_operation(
            self.ctx, key, fencing, outcome
        )
        return entry

    async def list_run_operations(
        self,
        cursor: str | None = None,
        *,
        states: Collection[str] | None = None,
        limit: int | None = None,
    ) -> dict[str, Any]:
        """One page of this run's ledger operations, shaped as the box client returns it.

        Added for oaf-engines#42: a resumed engine reads this to take its next item index past
        every index M09 holds, including rows its own write markers do not name. Without it on this
        fake, every engine test that resumes and makes a write/act call fails on a method that is
        not here -- which is how it was found.

        ``next_cursor`` is always present, even as ``None``, because the real client refuses a page
        without it: absence and an explicit null are different claims, and treating the second as
        the first is how a caller stops paging early and reuses a taken index (oaf-box#49).
        """
        # ``None``: a read carries no fencing, as ``BoxCall`` documents.
        self.calls.append(BoxCall("list_run_operations", None))
        page = await self.orchestrator.list_run_operations(
            self.ctx,
            self.ctx.actor.id,
            frozenset(states) if states is not None else None,
            PageParams(limit=limit or DEFAULT_LIMIT, cursor=cursor),
        )
        return {
            "items": [entry.model_dump(mode="json") for entry in page.items],
            "next_cursor": page.next_cursor,
        }

    async def get_operation(self, key: str) -> dict[str, Any]:
        """One ledger row of this run, shaped as the box client returns it."""
        self.calls.append(BoxCall("get_operation", None))
        entry: LedgerEntry = await self.orchestrator.get_operation(self.ctx, key)
        return entry.model_dump(mode="json")

    async def create_pending_action(self, req: PendingActionCreate) -> PendingAction:
        self.calls.append(BoxCall("create_pending_action", None))
        action: PendingAction = await self.orchestrator.create_pending_action(self.ctx, req)
        return action

    async def start_child_run(self, req: StartRunRequest) -> str:
        """``startRun`` with ``parent`` and ``awaited``: the child is a run M09 holds."""
        self.calls.append(BoxCall("start_run", None))
        run = await self.orchestrator.start_run(self.ctx, req)
        if self.on_child_started is not None:
            await self.on_child_started(run.id, req)
        return str(run.id)

    async def await_child(self, child_id: str) -> Run:
        """Wait until the awaited child has ended, and answer the child run as M09 holds it.

        ``getRun`` on the child, which M09 admits for a run's own awaited children (M07 *Depends
        on*: "the parent waits and reads the child's outcome"). Bounded by ``wait_timeout_s``.
        """
        loop = asyncio.get_running_loop()
        deadline = loop.time() + self.wait_timeout_s
        while True:
            self.calls.append(BoxCall("get_run", None))
            child: Run = await self.orchestrator.get_run(self.ctx, child_id)
            if child.status in _ENDED:
                return child
            if loop.time() >= deadline:
                raise TimeoutError("the child run never ended")
            await asyncio.sleep(0.001)

    async def load_memory(self, binding: MemoryBinding) -> list[Message]:
        """The run's remembered messages, through its binding (M06 ``listThreadMessages``)."""
        self.calls.append(BoxCall("load_memory", None))
        return list(self.memory.get(_memory_key(binding), []))

    async def append_memory(self, binding: MemoryBinding, messages: Sequence[Message]) -> None:
        self.calls.append(BoxCall("append_memory", None))
        self.memory.setdefault(_memory_key(binding), []).extend(messages)

    async def restore_snapshot(self, snapshot: SnapshotRef) -> dict[str, str]:
        """The saved workspace of a paused run: path -> text. Unknown snapshot: nothing saved."""
        self.calls.append(BoxCall("restore_snapshot", None))
        return dict(self.snapshots.get(snapshot.snapshot_id, {}))

    async def unsettled(self, step_id: str) -> dict[tuple[str, int, str], list[int]]:
        """The items M9 holds unsettled for this run's step, by content, in order: ``intended``
        and ``outcome_unknown`` alike (section 2 *Engine events*). One content may hold several,
        where a script fixed its items."""
        held: dict[tuple[str, int, str], list[int]] = {}
        cursor: str | None = None
        while True:
            page = await self.orchestrator.list_run_operations(
                self.ctx,
                self.ctx.actor.id,
                frozenset({"intended", "outcome_unknown"}),
                PageParams(limit=DEFAULT_LIMIT, cursor=cursor),
            )
            for e in page.items:
                if e.step_id == step_id and e.args_digest is not None:
                    content = (e.tool.tool_id, e.tool.schema_version, e.args_digest)
                    held.setdefault(content, []).append(e.item_index)
            cursor = page.next_cursor
            if cursor is None:
                return held

    async def wait_for_answer(self, action_id: str) -> PendingAction:
        loop = asyncio.get_running_loop()
        deadline = loop.time() + self.wait_timeout_s
        while True:
            self.calls.append(BoxCall("get_pending_action", None))
            action: PendingAction = await self.orchestrator.get_pending_action(self.ctx, action_id)
            if action.status != "open":
                return action
            if loop.time() >= deadline:
                raise TimeoutError("nobody answered the pending action")
            await asyncio.sleep(0.001)


# ---------------------------------------------------------------- the engine


@dataclass(frozen=True)
class RecordedCompletion:
    """One ``completeOperation`` the engine sent."""

    key: str
    fencing: int
    outcome: OperationOutcome


@dataclass(frozen=True)
class LlmCall:
    """One call to a model, as the engine made it: which model, and whose fallback it was."""

    model: str
    fallback_of: str | None = None
    ok: bool = True


DEFAULT_DESCRIPTOR = EngineDescriptor(
    engine_id="fake",
    version="1",
    # Planted, and the right length and shape for a digest; it names no image that exists.
    image_digest="sha256:" + "f0" * 32,
    optional_events=OPTIONAL_EVENTS,
    can_resume=True,
    supported_settings=frozenset({"verbosity"}),
    supported_provider_protocols=frozenset({"openai_chat", "anthropic_messages"}),
)


class FakeEngine(Engine):
    """``Engine`` from a script (contract section 6).

    ``descriptor`` is configurable: which optional events this engine supplies and whether it can
    resume are the two the contract names, and ``supported_settings`` and
    ``supported_provider_protocols`` make ``validate_settings`` answerable about it.

    ``boxes`` maps a run spec to that run's ``FakeBox``; without it, write/act calls record their
    intent and proceed with no ledger behind them.
    """

    def __init__(
        self,
        script: Sequence[Step] = (),
        *,
        descriptor: EngineDescriptor = DEFAULT_DESCRIPTOR,
        boxes: Any = None,
    ) -> None:
        self.descriptor = descriptor
        self.script: tuple[Step, ...] = tuple(script)
        self._boxes = boxes
        #: Every ledger call this engine made, as the intents it sent to ``beginOperation``.
        self.ledger_calls: list[OperationIntent] = []
        #: Every ``completeOperation`` it sent.
        self.completions: list[RecordedCompletion] = []
        #: Every pending action it created itself through ``createPendingAction``.
        self.created_actions: list[PendingActionCreate] = []
        #: The tool ids it actually executed, in order: one entry per execution, so a blind retry
        #: shows up as a second entry.
        self.tool_executions: list[str] = []
        #: What each tool call handed back to the agent.
        self.returned_to_agent: list[ToolResult] = []
        #: Every model call, in order.
        self.llm_calls: list[LlmCall] = []
        #: The memory bindings it loaded memory from, and the messages it wrote to memory.
        self.memory_loaded: list[MemoryBinding] = []
        self.memory_written: list[Message] = []
        #: The child runs it started (agents used as tools).
        self.children: list[StartRunRequest] = []
        #: Whether each child's outcome was read before the parent went on.
        self.children_awaited: list[str] = []
        #: The knowledge searches it made: ``(query, text_only)``.
        self.searches: list[tuple[str, bool]] = []
        #: What each model call was given, rendered as text: workspace, memory, task.
        self.model_inputs: list[str] = []
        self._context: list[str] = []
        #: The log lines it produced, after masking.
        self.logged: list[str] = []
        #: The snapshot the last ``resume`` continued from, or ``None``.
        self.resumed_from: SnapshotRef | None = None
        self._stop: StopReason | None = None
        self._fail_with: tuple[str, str] | None = None
        self._mask = MaskingFilter()
        self._box: FakeBox | None = None
        self._marked_untrusted = False
        self._tool_counter = 0
        self._model_calls = 0
        self._executed_unknown: set[str] = set()
        #: A write/act call still unsettled, by content (tool id, schema version, digest) -> its
        #: items: an identical call reuses the first, and so M09's key (rule 4,
        #: OpenAgenticFramework#629). No other call takes any of them. A **settled** item of an
        #: earlier box is not held: a script restarts at item 0 and replays in place, which M09
        #: answers from its ledger, and a different call there is ``run_operation.intent_mismatch``
        #: -- refused, never a second effect. ``_adopt_record`` in a real engine does better.
        self._unsettled: dict[tuple[str, int, str], list[int]] = {}

    # --- what a harness arms before a run -------------------------------------------------------

    def fail_with(self, code: str, message: str = "") -> None:
        """End the run with any section 5 code, whatever the script says next."""
        if code not in ERROR_CODES:
            raise ValueError(f"{code!r} is not an M07 error code")
        self._fail_with = (code, message)

    # --- the Engine protocol --------------------------------------------------------------------

    async def start(
        self, spec: EngineRunSpec, sink: EventSink, inputs: InputSource
    ) -> EngineOutcome:
        return await self._run(spec, sink, inputs)

    async def stop(self, reason: StopReason) -> None:
        self._stop = reason

    async def resume(
        self,
        spec: EngineRunSpec,
        snapshot: SnapshotRef,
        sink: EventSink,
        inputs: InputSource,
    ) -> EngineOutcome:
        if not self.descriptor.can_resume:
            raise ApiError("engine.cannot_resume", status=ERROR_CODES["engine.cannot_resume"])
        self.resumed_from = snapshot
        return await self._run(spec, sink, inputs, snapshot)

    # --- the script -----------------------------------------------------------------------------

    async def _run(
        self,
        spec: EngineRunSpec,
        sink: EventSink,
        inputs: InputSource,
        snapshot: SnapshotRef | None = None,
    ) -> EngineOutcome:
        # Before the first event: everything this engine emits passes ``_masked``, and a filter
        # that has not been told the values yet masks nothing.
        for value in (spec.broker_token, spec.run_token):
            self._mask.remember(value.get_secret_value())
        self._box = None if self._boxes is None else self._boxes(spec)
        self._marked_untrusted = False
        self._tool_counter = 0
        # What an earlier box of this run left unsettled is M9's to say, not this engine's memory:
        # an identical write must reach that entry from this box too.
        self._unsettled = {} if self._box is None else await self._box.unsettled(_step_of(spec))
        self._model_calls = 0
        await self._send(
            sink,
            STARTED_EVENT,
            {
                "engine": self.descriptor.engine_id,
                "engine_version": self.descriptor.version,
                "model": spec.definition.model.model.model_name,
            },
        )
        # What every model call of this run is given: the restored workspace, then the remembered
        # conversation, then the task.
        self._context = []
        if snapshot is not None and self._box is not None:
            workspace = await self._box.restore_snapshot(snapshot)
            self._context += [f"{path}: {text}" for path, text in sorted(workspace.items())]
        if spec.memory_binding.kind != "none":
            # Memory is loaded at start (and so on resume): the conversation continues from it.
            self.memory_loaded.append(spec.memory_binding)
            if self._box is not None:
                for message in await self._box.load_memory(spec.memory_binding):
                    self._context += [p.text for p in message.parts if isinstance(p, TextPart)]
        self._context.append(json.dumps(spec.task_input, sort_keys=True, default=str))
        for step in self.script:
            if self._stop is not None:
                return Stopped(reason=self._stop)
            if self._fail_with is not None:
                return await self._fail(sink, *self._fail_with)
            outcome = await self._step(step, spec, sink, inputs)
            if outcome is not None:
                return outcome
        if self._stop is not None:
            return Stopped(reason=self._stop)
        if self._fail_with is not None:
            return await self._fail(sink, *self._fail_with)
        # Section 2 rule 3: the run fails when the agent gives up.
        return await self._fail(sink, "engine.gave_up", "the script ended without an outcome")

    async def _step(
        self, step: Step, spec: EngineRunSpec, sink: EventSink, inputs: InputSource
    ) -> EngineOutcome | None:
        match step:
            case EmitStep(event=event):
                if event.type in OPTIONAL_EVENTS and event.type not in (
                    self.descriptor.optional_events
                ):
                    return None  # this engine does not supply it, so it does not report it
                # Through ``_send``, not straight to the sink: a scripted payload is one of the
                # three ways a token reached the event stream when only log lines were masked.
                await self._send(sink, event.type, event.payload, event.schema_version)
            case LogLine(line=line):
                await self._log(sink, line)
            case AskTool():
                await self._ask_tool(step, spec, sink)
            case NeedInput():
                queued = await inputs.next()
                if queued is not None:
                    await self._send(sink, "run.input.accepted", {"seq": queued.seq})
            case CallModel():
                return await self._call_model(step, spec, sink)
            case Search(query=query, text_only_reason=reason):
                self.searches.append((query, reason is not None))
                if reason is not None:
                    await self._log(sink, TEXT_ONLY_LINE.format(reason=reason))
            case CallAgent():
                await self._call_agent(step, spec)
            case Finish():
                usage: Any = UNKNOWN_USAGE if step.usage is None else step.usage.model_dump()
                if spec.memory_binding.kind != "none":
                    answer = json.dumps(step.output, sort_keys=True, default=str)
                    await self._remember(
                        spec, Message(role="assistant", parts=[TextPart(text=answer)])
                    )
                await self._send(sink, "run.engine.finished", {"usage": usage})
                return Finished(
                    output=self._masked(dict(step.output)),
                    files=step.files,
                    usage_known=step.usage is not None,
                )
            case Fail(code=code, message=message):
                return await self._fail(sink, code, message)
            case HitLimit(limit=limit):
                return await self._limit(sink, limit)
        return None

    async def _remember(self, spec: EngineRunSpec, message: Message) -> None:
        """Write one message to memory through the run's binding (rule 8)."""
        self.memory_written.append(message)
        if self._box is not None:
            await self._box.append_memory(spec.memory_binding, [message])

    async def _limit(self, sink: EventSink, limit: LimitName) -> LimitReached:
        # M09 owns the run's own transition, so no terminal engine event follows.
        await self._send(sink, "run.limit.reached", {"limit": limit})
        return LimitReached(limit=limit)

    async def _call_model(
        self, step: CallModel, spec: EngineRunSpec, sink: EventSink
    ) -> EngineOutcome | None:
        """One LLM turn. ``max_steps`` is counted per model call, before the call is made."""
        max_steps = spec.limits.max_steps
        if max_steps is not None and self._model_calls >= max_steps:
            return await self._limit(sink, "max_steps")
        self._model_calls += 1
        self.model_inputs.append("\n".join(self._context))
        settings = spec.definition.model
        pinned = settings.model
        # Written down before the call it is for, so a box that dies mid-call has still counted it.
        await self._llm_started(sink, pinned.provider_id, pinned.model_name, None)
        if step.fails == "spend_refused":
            # The broker refused the call: nothing was answered, and the run is at its spend limit.
            self.llm_calls.append(LlmCall(pinned.model_name, ok=False))
            return await self._limit(sink, "max_spend")
        if step.fails is None:
            await self._llm_completed(sink, pinned.provider_id, pinned.model_name, None)
            return None
        self.llm_calls.append(LlmCall(pinned.model_name, ok=False))
        if not settings.fallback:
            # Rule 5: no silent model switch. Without a fallback in the definition, the error ends
            # the run.
            return await self._fail(sink, "engine.llm_error", "the pinned model returned an error")
        # The fallback is a model call of its own (rule 5), so it is a step of its own.
        if max_steps is not None and self._model_calls >= max_steps:
            return await self._limit(sink, "max_steps")
        self._model_calls += 1
        fallback = settings.fallback[0]
        await self._llm_started(sink, fallback.provider_id, fallback.model_name, pinned.model_name)
        await self._llm_completed(
            sink, fallback.provider_id, fallback.model_name, pinned.model_name
        )
        return None

    async def _llm_started(
        self, sink: EventSink, provider: str, model: str, fallback_of: str | None
    ) -> None:
        """``run.llm_call.started`` (oaf-kernel#176): always allowed, so sent whatever the
        descriptor declares."""
        payload: dict[str, Any] = {"provider": provider, "requested_model": model}
        if fallback_of is not None:
            payload["fallback_of"] = fallback_of
        await self._send(sink, "run.llm_call.started", payload)

    async def _llm_completed(
        self, sink: EventSink, provider: str, model: str, fallback_of: str | None
    ) -> None:
        self.llm_calls.append(LlmCall(model, fallback_of=fallback_of))
        payload: dict[str, Any] = {"provider": provider, "requested_model": model, "latency_ms": 1}
        if fallback_of is not None:
            payload["fallback_of"] = fallback_of
        await self._send_optional(sink, "run.llm_call.completed", payload)

    async def _call_agent(self, step: CallAgent, spec: EngineRunSpec) -> None:
        """Start the child through M09, wait for M09 to resolve it, and hand its outcome back to
        the agent: ``succeeded`` as a result, anything else as ``engine.child_failed``."""
        if self._box is None:
            raise RuntimeError("an agent used as a tool needs a FakeBox: the child is an M09 run")
        index = len(self.children)
        request = StartRunRequest(
            definition=DefinitionRef(kind="agent", id=step.agent_id, version=step.version),
            input=dict(step.input),
            parent=ParentLink(run_id=spec.run_id, awaited=True),
            idempotency_key=f"{spec.run_id}:child:{index}",
        )
        self.children.append(request)
        child_id = await self._box.start_child_run(request)
        child = await self._box.await_child(child_id)
        # Recorded only once M09 has ended the child: the parent read it before going on.
        self.children_awaited.append(child_id)
        if child.status == "succeeded":
            # The child's own output is the tool result (6.6: the agent sees its own tool work).
            result = ToolResult(output=dict(child.output or {}), untrusted=False)
        else:
            result = ToolResult(error=ToolError(code="engine.child_failed"), untrusted=False)
        self.returned_to_agent.append(result)

    async def _ask_tool(self, step: AskTool, spec: EngineRunSpec, sink: EventSink) -> None:
        digest = step.args_digest or args_digest(step.input)
        content = (step.tool.tool_id, step.tool.schema_version, digest)
        if step.effect == "write_act" and step.item_index is None and content in self._unsettled:
            item_index = self._unsettled[content][0]  # the same write again, still unsettled
            self._tool_counter = max(self._tool_counter, item_index + 1)
        else:
            if step.item_index is None:
                # An unsettled entry's item is its own: another call never takes it.
                held = {item for items in self._unsettled.values() for item in items}
                while self._tool_counter in held:
                    self._tool_counter += 1
            item_index = self._tool_counter if step.item_index is None else step.item_index
            self._tool_counter += 1
        intent = OperationIntent(
            run_id=spec.run_id,
            step_id=_step_of(spec),
            item_index=item_index,
            tool=step.tool,
            fencing=spec.fencing,
            args_digest=digest,
        )
        key = f"{intent.run_id}:{intent.step_id}:{intent.item_index}"
        started = {
            "tool_id": step.tool.tool_id,
            "schema_version": step.tool.schema_version,
            "input": dict(step.input),
        }
        if step.effect == "write_act":
            started["ledger_key"] = key
        await self._send_optional(sink, "run.tool_call.started", started)
        if step.effect == "read":
            result = self._execute(step, key)
        elif self._box is None:
            self.ledger_calls.append(intent)
            result = self._execute(step, key)
        else:
            result, settled = await self._through_ledger(step, intent, self._box)
            items = self._unsettled.pop(content, [])
            if settled:
                items = [item for item in items if item != item_index]
            elif item_index not in items:
                items = sorted([*items, item_index])
            if items:
                self._unsettled[content] = items
        self.returned_to_agent.append(result)
        if result.untrusted and not self._marked_untrusted:
            # Rule 7: the first time this run reads outside content, whatever the tool's effect.
            self._marked_untrusted = True
            await self._send(
                sink,
                "run.input.marked_untrusted",
                {"source": "tool_result", "ref": step.tool.tool_id},
            )
        if spec.memory_binding.kind != "none":
            # Rule 8: memory stores the tool call and its result, not only input and answer.
            call_id = f"call_{item_index}"
            said = json.dumps(
                result.model_dump(mode="json", include={"output", "error"}), sort_keys=True
            )
            await self._remember(
                spec,
                Message(
                    role="assistant",
                    parts=[ToolCallPart(id=call_id, name=step.tool.tool_id, arguments=step.input)],
                ),
            )
            await self._remember(
                spec,
                Message(
                    role="tool",
                    parts=[
                        ToolResultPart(
                            tool_call_id=call_id, content=said, is_error=result.error is not None
                        )
                    ],
                ),
            )
        completed: dict[str, Any] = {**started, "untrusted": result.untrusted}
        if result.error is not None:
            completed["error"] = result.error.model_dump()
        else:
            completed["output"] = result.output
        await self._send_optional(sink, "run.tool_call.completed", completed)

    def _dispatch(self, step: AskTool, key: str) -> ToolResult | None:
        """Run a write/act tool once under ``key``. An ``outcome_unknown`` step's first run of a
        key ends with no known outcome: ``None`` is a runner that raised, else the result it
        returned to say so."""
        if not step.outcome_unknown or key in self._executed_unknown:
            return self._execute(step, key)
        self._executed_unknown.add(key)
        self.tool_executions.append(step.tool.tool_id)
        if not step.unknown_as_result:
            return None
        return ToolResult(
            error=ToolError(code=OUTCOME_UNKNOWN), outcome_unknown=True, untrusted=step.untrusted
        )

    def _execute(self, step: AskTool, key: str) -> ToolResult:
        """Run the planted tool once."""
        self.tool_executions.append(step.tool.tool_id)
        if step.error is not None:
            return ToolResult(error=ToolError(code=step.error), untrusted=step.untrusted)
        return ToolResult(output={"ok": True}, untrusted=step.untrusted)

    async def _through_ledger(
        self, step: AskTool, intent: OperationIntent, box: FakeBox
    ) -> tuple[ToolResult, bool]:
        """Rule 4: ``beginOperation`` before the call, ``completeOperation`` after, and whatever
        M09 answers decides what happens; an unknown outcome is never retried blindly. Answers the
        result and whether the call settled."""
        unknown = ToolResult(
            error=ToolError(code=OUTCOME_UNKNOWN), outcome_unknown=True, untrusted=step.untrusted
        )
        for _ in range(MAX_LEDGER_ROUNDS):
            self.ledger_calls.append(intent)
            decision = await box.begin_operation(intent)
            match decision.action:
                case "proceed":
                    result = self._dispatch(step, decision.key)
                    if result is None or result.outcome_unknown:
                        # The raise and the returned field are one fact: never ``failed``, never
                        # settled. Ask M09 again: it reconciles or puts it to a person.
                        unknown = result or unknown
                        await self._complete(
                            box, decision.key, intent, OperationOutcome(state="outcome_unknown")
                        )
                        continue
                    if result.error is not None:
                        outcome = OperationOutcome(state="failed", error=result.error.model_dump())
                    else:
                        outcome = OperationOutcome(state="succeeded", result=result.output)
                    await self._complete(box, decision.key, intent, outcome)
                    return result, True
                case "return_result":
                    entry = decision.entry
                    if entry is not None and entry.error is not None:
                        error = ToolError.model_validate(entry.error)
                        replayed = ToolResult(
                            error=error,
                            outcome_unknown=error.code == OUTCOME_UNKNOWN,  # one fact (M05)
                            untrusted=step.untrusted,
                        )
                        return replayed, True
                    output = entry.result if entry is not None else None
                    return ToolResult(output=dict(output or {}), untrusted=step.untrusted), True
                case "reconcile":
                    if step.reconcile_finds == "unknown":
                        continue  # nothing is known, so nothing is reported
                    found = {"ok": True, "reconciled": True}
                    await self._complete(
                        box,
                        decision.key,
                        intent,
                        OperationOutcome(state="reconciled", result=found),
                    )
                    return ToolResult(output=found, untrusted=step.untrusted), True
                case "await_approval":
                    # M09 created the pending action; the engine creates none, reports nothing
                    # more and waits in this box, then asks again with the same step and item.
                    assert decision.pending_action_id is not None
                    await box.wait_for_answer(decision.pending_action_id)
                    continue
                case "rejected":
                    # A declined "send it again" leaves the entry ``outcome_unknown``, so the call
                    # is still unsettled; a declined approval never had an effect to know about.
                    entry = decision.entry
                    settled = entry is None or entry.state != "outcome_unknown"
                    declined = ToolError(code=REJECTED_CALL_CODE)
                    return ToolResult(error=declined, untrusted=False), settled
                case _:  # refused_stale: this claim is over, and so is this box's work
                    raise ApiError("run_operation.stale_fencing", status=409)
        # No round settled it: the agent is told the outcome is unknown (rule 3).
        return unknown, False

    async def _complete(
        self, box: FakeBox, key: str, intent: OperationIntent, outcome: OperationOutcome
    ) -> None:
        self.completions.append(RecordedCompletion(key, intent.fencing, outcome))
        await box.complete_operation(key, intent.fencing, outcome)

    async def _log(self, sink: EventSink, line: str) -> None:
        masked = self._mask.mask(line)
        self.logged.append(masked)
        await self._send(sink, "run.log.appended", {"line": masked})

    async def _fail(self, sink: EventSink, code: str, message: str) -> Failed:
        masked = self._mask.mask(message)
        await self._send(sink, "run.engine.failed", {"code": code, "message": masked})
        return Failed(code=code, message=masked)

    async def _send(
        self,
        sink: EventSink,
        event_type: str,
        payload: dict[str, Any],
        schema_version: int = 1,
    ) -> None:
        """The one way out. Every event this engine emits is built and masked here."""
        await sink.emit(
            EngineEvent(
                type=event_type,
                payload=self._masked(payload),
                schema_version=schema_version,
            )
        )

    def _masked(self, value: Any) -> Any:
        """Every string **value** in an event's payload, through the masking filter.

        Section 2 rule 6 names log lines, and masking only those left three reachable paths that
        put a token in the event stream: a scripted ``emit`` whose payload carries one, a failure
        message, and the answer an engine echoes from a tool. The filter replaces only remembered
        values, so a payload that holds no secret comes back unchanged.

        **Values, not keys, and the reason is a measurement.** Masking keys collapsed a payload of
        three — a secret key, a second secret key and a literal ``"[secret]"`` — into **one**: both
        secrets masked to the same string, and that string already existed. Two entries vanished
        silently, which is worse than the leak it was for. Payload keys are M09 section 4's field
        names, not text a run chose, so there is nothing of the agent's in them to mask.

        The containers are ``dict``, ``list``, ``tuple``, ``set`` and ``frozenset``. A set cannot
        be sent as JSON, so it cannot reach M09 — but it can reach a ``FakeEventSink``, and a
        conformance test reading the recorded events would then read an unmasked token.
        """
        if isinstance(value, str):
            return self._mask.mask(value)
        if isinstance(value, dict):
            return {key: self._masked(item) for key, item in value.items()}
        if isinstance(value, list):
            return [self._masked(item) for item in value]
        if isinstance(value, tuple):
            return tuple(self._masked(item) for item in value)
        if isinstance(value, (set, frozenset)):
            return {self._masked(item) for item in value}
        return value

    async def _send_optional(
        self, sink: EventSink, event_type: str, payload: dict[str, Any]
    ) -> None:
        if event_type in self.descriptor.optional_events:
            await self._send(sink, event_type, payload)
