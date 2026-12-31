# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""The M15 suite (P3-0e, oaf-kernel#29; P4-0c, oaf-kernel#33): ``M15AssistantSuite``, every
phase 3 and phase 4 name of section 7.

It holds an implementation to section 2's ``Assistant`` through ``harness.assistant`` and to the
assistant's behaviour rules (section 3) through ``M15Harness``'s steps: the conversation's run
making a forward call (``forward_call``), a person's call (``person_call``), a tool of the
assistant (``tool``), a person's approval, edits and publishes by people. It never names a fake:
the harness hands the suite the implementation and the credentials each case needs.

The phase 4 names build workflows through M08's public operations (``harness.tool`` on the
workflow tools of section 3) after ``harness.enable_workflows()``; none is deferred. Three names
are ``REAL_ONLY``: they assert what
**another** module does with the assistant's run credential -- M09 refusing the run's own approval
through the public API, M06 refusing a publish with no approved action, and the receiving modules
auditing with source ``assistant`` -- so a fake of M15 alone has nothing to answer them with.
"""

import re
from collections.abc import Mapping
from dataclasses import dataclass, field
from datetime import timedelta
from typing import Any, Literal, Protocol

import pytest
from pydantic import ValidationError

from oaf_kernel.context import TenantContext
from oaf_kernel.contracts.m04_providers import ModelRef
from oaf_kernel.contracts.m05_tools import ApiCatalogueEntryDetail, imported_tool_id
from oaf_kernel.contracts.m15_assistant import (
    ACT_WITHOUT_ASKING_LIFETIME,
    ACTIONS,
    ASSISTANT_ALLOWED_OPERATIONS,
    ASSISTANT_PACKAGE,
    ASSISTANT_PACKAGE_TOOLS,
    ASSISTANT_TOOLS,
    BUILD_SETTINGS_ACTION,
    ERROR_CODES,
    M08_OPERATIONS,
    MEMORY_OPERATIONS,
    PHASE_3_MODES,
    PHASE_4_MODES,
    PHASE_4_TOOLS,
    SETTINGS_MANAGE_ACTION,
    SHARED_WORKFLOW_OPERATION,
    WORKFLOW_EDITING_TOOLS,
    WORKFLOW_TOOLS,
    Assistant,
    AssistantSettingsIn,
    ChangeIn,
    ConversationSettingsIn,
    Message,
    Mode,
    ModelCannotUseTools,
    NeedsProvider,
    OnboardingProfileIn,
    OnboardingSuggestion,
    Ready,
    ReversingCall,
)
from oaf_kernel.errors import ApiError, assert_known_code, load_messages
from oaf_kernel.pagination import PageParams
from oaf_kernel.providers.types import TextPart, ToolCallPart, ToolResultPart
from oaf_kernel.testing.harness import (
    REAL_ONLY,
    ContractHarness,
    ContractSuite,
    Role,
    defer,
    register_suite,
)
from oaf_kernel.testing.m05_tools import CATALOGUE_HOST, CATALOGUE_SLUG, catalogue_entry
from oaf_kernel.undo import UNDO_TABLE
from oaf_kernel.workflows.node_kinds import CATALOGUE_V1

__all__ = [
    "DEFERRED",
    "EXTRA_TESTS",
    "REAL_ONLY_NAMES",
    "ApiCall",
    "M15AssistantSuite",
    "M15Harness",
    "Outcome",
    "Reversal",
    "ToolOutcome",
]

#: Section 7 name -> the phase that writes it. ``M15AssistantSuite`` writes every phase 3 and
#: phase 4 name (oaf-kernel#33), and the web API names (amended 2026-11-27,
#: OpenAgenticFramework#598, *Contract shape* point 9) since the kernel lists their tools (point 6
#: of the contract module's docstring): nothing is deferred.
DEFERRED: dict[str, int] = {}
defer(DEFERRED, __name__)

REAL_ONLY_NAMES: frozenset[str] = frozenset(
    {
        "test_assistant_cannot_approve_its_own_pending_action",
        "test_publish_without_approved_action_is_refused_by_m06",
        "test_assistant_changes_are_audited_with_source_assistant",
    }
)
REAL_ONLY["M15AssistantSuite"] = REAL_ONLY_NAMES

#: Tests beyond section 7's names, each holding the real module to a rule the review of the fake
#: found missing (oaf-kernel#171, round 1). Section 7 should absorb them.
EXTRA_TESTS: frozenset[str] = frozenset(
    {
        "test_undo_refuses_a_revision_the_box_claims_after_a_persons_edit",
        "test_undo_refused_when_the_user_lost_the_role_since",
        "test_a_returned_change_is_a_copy_of_the_stored_one",
        # Round 2.
        "test_undo_restores_the_audited_before_values",
        # oaf-kernel#292 follow-up: a created target that can no longer be read.
        "test_build_waiver_keeps_a_deleted_target_in_created_and_never_unpublished",
    }
)

#: Operations that are never in the run's scope and never undo targets (section 3, R12, R20).
NEVER_ALLOWED = frozenset(
    {
        "createConnection",
        "deleteConnection",
        "approvePendingAction",
        "rejectPendingAction",
        "stopAgent",
        "deleteAgent",
    }
)

_KIND_REFUSALS = frozenset({"auth.forbidden", "auth.credential_kind_not_accepted"})


@dataclass(frozen=True)
class Outcome:
    """What one harness step answered: an error code, or what it produced."""

    error_code: str | None = None
    value: Any = None

    @property
    def ok(self) -> bool:
        return self.error_code is None


@dataclass(frozen=True)
class ApiCall:
    """One public call the assistant's run made: its operationId and what it sent."""

    operation_id: str
    body: Mapping[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class ToolOutcome:
    """What one of the assistant's tools did: the public calls it made, in order, and the
    pending action it is waiting on, if any."""

    calls: tuple[ApiCall, ...]
    pending_action_id: str | None = None
    #: What the tool's call answered, as the public API's JSON body (phase 4's workflow tools).
    value: Any = None
    #: The error code the tool's call answered instead, if any.
    error_code: str | None = None


@dataclass(frozen=True)
class Reversal:
    """One reversing call an undo made, and the context it was made under (R32)."""

    call: ReversingCall
    source: str  # the audit source of the context: always ``assistant``
    on_behalf_of_user_id: str
    run_id: str
    admitted: frozenset[tuple[str, str]]  # every (operationId, target) the context admits


class M15Harness(ContractHarness, Protocol):
    """What ``M15AssistantSuite`` needs from an implementation of M15.

    **People.** ``session(user)`` is a ``session`` of the user labelled ``user`` (``usr_ana``),
    the same real user every time, a member of ``tenant`` (or of the ``tenant`` given) with
    ``role``. ``context(tenant, "session", role)`` from ``ContractHarness`` is a **new** user.

    **Status.** The tenant starts ``ready`` on a capable default assistant model; ``plant_status``
    moves it.

    **Agents.** Agent ids are real: ``make_agent`` and ``forward_call("createAgent")`` create
    them through M06, and revisions are M06's draft revisions. The audit entry of every create or
    draft update carries the draft revision after it as ``after["revision"]`` (and the one before
    as ``before["revision"]``): M15 takes the reversal's ``If-Match`` from there.
    """

    assistant: Assistant
    tenant: str

    async def session(
        self, user: str, role: Role = "builder", *, tenant: str | None = None
    ) -> TenantContext: ...

    async def plant_status(
        self, state: Literal["needs_provider", "model_cannot_use_tools", "ready"]
    ) -> None:
        """No provider; a default assistant model without tool calling; or a capable one."""
        ...

    async def run_context(self, conversation_id: str) -> TenantContext:
        """The ``run`` credential of the conversation's own assistant run."""
        ...

    async def end_run(self, conversation_id: str) -> None:
        """The conversation's run ends, and the ``run.run.*`` consumer has closed it."""
        ...

    async def make_agent(self, user: str) -> str:
        """An agent created by ``user`` by hand (not by the assistant), shared with nobody."""
        ...

    async def set_role(self, user: str, role: Role) -> None:
        """``user``'s role in ``tenant`` changes now (an admin demotes or promotes them)."""
        ...

    async def share(self, agent: str, user: str) -> None:
        """A team share of ``agent`` with ``user`` for reading and editing."""
        ...

    async def share_publish(self, agent: str, user: str, allowed: bool) -> None:
        """A team share of ``agent`` with ``user`` for reading, editing **and publishing**
        (``agent.publish``) when ``allowed``; ``allowed = False`` removes that share again
        (OpenAgenticFramework#634)."""
        ...

    async def forward_call(
        self,
        conversation_id: str,
        operation_id: str,
        *,
        target_id: str | None = None,
        fields: Mapping[str, Any] | None = None,
    ) -> ChangeIn:
        """The conversation's run makes ``operation_id`` through the public API (source
        ``assistant``), taking the lock and a person's approval where M06 needs them; the answer
        is the reference its ``assistant.record_change`` tool sends. ``createAgent`` creates a new
        agent; ``updateAgentDraft`` sets ``fields`` on ``target_id``; ``createWorkflow`` (phase 4)
        creates a new workflow through M08; any other operation acts on ``target_id``."""
        ...

    async def person_call(
        self,
        user: str,
        operation_id: str,
        *,
        target_id: str,
        fields: Mapping[str, Any] | None = None,
    ) -> ChangeIn:
        """``user``'s own call by hand (source ``ui``), referenced like a forward call."""
        ...

    async def edit_by_person(self, user: str, agent: str, **fields: Any) -> None:
        """Another edit of ``agent`` by ``user``: its revision moves on."""
        ...

    async def publish_by_person(self, user: str, agent: str) -> None: ...

    async def plant_workflow_test_run(self, wf: str, *, passed: bool = True) -> None:
        """A completed test run of workflow ``wf``'s current draft, as M08's ``run.run.*`` job
        finishes one, so its publish passes step 10b (OpenAgenticFramework#628)."""
        ...

    async def stop_by_person(self, user: str, agent: str) -> None:
        """``user`` stops ``agent``'s live version (OpenAgenticFramework#597)."""
        ...

    async def read_fields(self, agent: str) -> dict[str, Any]:
        """``agent``'s draft fields as ``getAgent`` returns them."""
        ...

    async def revision(self, agent: str) -> int | None:
        """``agent``'s draft revision; ``None`` once it is deleted."""
        ...

    async def reversals(self) -> list[Reversal]:
        """Every reversing call an undo has made, in order."""
        ...

    async def recorded_allowed_operations(self, conversation_id: str) -> frozenset[str]:
        """The ``allowed_operations`` M9 recorded in the conversation run's scope (R12)."""
        ...

    async def tool(self, conversation_id: str, tool: str, **args: Any) -> ToolOutcome:
        """The conversation's run calls one of its tools (section 3)."""
        ...

    async def approve(self, user: str, pending_action_id: str) -> ToolOutcome:
        """``user`` approves the pending action; M9 signals the run and the waiting tool makes
        its confirmed call. The answer is the calls made after the approval."""
        ...

    async def edit_as_assistant(
        self, conversation_id: str, agent: str, *, if_match: int, **fields: Any
    ) -> Outcome:
        """``updateAgentDraft`` by the conversation's run with ``If-Match: if_match``."""
        ...

    async def edit_as_user(self, user: str, agent: str, *, if_match: int, **fields: Any) -> Outcome:
        """``updateAgentDraft`` by ``user`` by hand, with ``If-Match: if_match``."""
        ...

    async def events(self) -> list[tuple[str, dict[str, Any]]]:
        """M15's emitted events, ``(type, payload)``, in order."""
        ...

    # --- the definition M9 reads at a claim (amended 2026-11-20, glue#377) -----------------

    async def change_default_model(self) -> ModelRef:
        """The tenant's default assistant model moves to another capable model, on another
        provider (an admin changes it in M04); the answer is the new model."""
        ...

    async def non_assistant_run(self) -> TenantContext:
        """The ``run`` credential of a live run of ``tenant`` that is not an assistant run (an
        agent run)."""
        ...

    async def install_assistant_package(self, version: str) -> str:
        """The installation stores a signed copy of the platform package ``oaf/assistant`` at
        ``version``, as the release's install step does (amended 2026-11-20,
        oaf-orchestrator#6); the answer is the stored copy's identity digest
        (``sha256:<64 hex>``). The harness starts with none stored."""
        ...

    # --- phase 4: workflows (P4S-34) -------------------------------------------------------

    async def enable_workflows(self) -> None:
        """Phase 4 is on: ``build_workflow`` and ``change_workflow`` start, and the workflow
        tools reach M08. Workflow ids are real M08 ids: ``tool(..., "workflows.create")`` and
        ``forward_call("createWorkflow")`` create them through M08 (``value`` is M08's JSON
        answer), the workflow tools' ``value`` is M08's answer to their call, and a refused call
        answers ``error_code``. ``approve`` of a workflow request makes the confirmed M08 call.
        ``publish_by_person`` and ``revision`` take a workflow id as they take an agent's."""
        ...

    async def read_workflow(self, user: str, workflow_id: str) -> Mapping[str, Any]:
        """``getWorkflow`` by ``user`` by hand, as its JSON body (``graph``, ``revision``,
        ``published_version``, ``created_by``, ``lock_holder``)."""
        ...

    async def workflow_run(
        self, workflow_id: str, node_id: str, items: list[dict[str, Any]]
    ) -> str:
        """A finished run of ``workflow_id`` (by its creator) that kept ``items`` as the output
        of ``node_id``: what ``previewExpression`` reads by reference."""
        ...

    # --- web APIs (amended 2026-11-27, OpenAgenticFramework#598, part B) --------------------
    #
    # ``tool`` reaches the web API tools as the box runs them. ``tools.find`` (``q``) sends
    # ``listTools`` with ``with_general`` and then ``listApiCatalogue`` with the same words, and
    # answers the box's JSON: ``items`` and ``general`` (``ToolList``) and ``catalogue`` (the
    # enabled entries with operations left to add: ``slug``, ``settings_revision``,
    # ``addable_public``, ``addable_with_connection``, ``imports``). ``apis.describe`` (``slug``)
    # answers ``{"entry": ...}``. ``apis.request_add`` (``slug``, ``settings_revision``,
    # ``operations``, and ``connection_id`` / ``for_target_id`` when named) creates its
    # ``assistant_change`` through M9, which answers it at creation when a setting does
    # (``value["status"] == "approved"``) and leaves it waiting otherwise
    # (``"waiting_for_approval"``); ``pending_action_id`` is its id either way. Called again with
    # ``action_id`` it reads the action and, once approved, makes the confirmed import
    # (``value["status"] == "done"``). ``approve`` of such an action makes the confirmed import.

    async def ship_api_entry(self, entry: ApiCatalogueEntryDetail) -> None:
        """The installation ships ``entry`` in the API catalogue, as a release does. The
        installation already carries the general web tools (M05 ``GENERAL_TOOLS``) as built-ins,
        ``web.fetch`` among them."""
        ...

    async def import_api_by_person(
        self, user: str, slug: str, operations: list[str], *, connection_id: str | None = None
    ) -> str:
        """``importApiFromCatalogue`` by ``user`` by hand (a session); the import's id."""
        ...

    async def api_connection(self, user: str, slug: str) -> str:
        """A connection of ``user``'s that the entry's operations may use: of a kind the entry
        accepts, the entry's host among its secret hosts, imported operations allowed."""
        ...

    async def pending_action(self, pending_action_id: str) -> Mapping[str, Any]:
        """The pending action as ``getPendingAction`` answers it, as JSON (``kind``, ``status``,
        ``confirms``, ``change_diff``, ``answered_by_kind``)."""
        ...

    # --- REAL_ONLY ------------------------------------------------------------------------

    async def approve_as_run(self, conversation_id: str, pending_action_id: str) -> Outcome:
        """``approvePendingAction`` through the public API with the run's own credential."""
        ...

    async def pending_action_state(self, pending_action_id: str) -> str: ...

    async def publish_as_run(
        self, conversation_id: str, agent: str, *, approved_action_id: str | None = None
    ) -> Outcome:
        """``publishAgent`` through the public API with the run's own credential."""
        ...

    async def audit(self, agent: str) -> list[tuple[str, str]]:
        """Every audit entry about ``agent``: ``(action, source)``, in order."""
        ...

    async def conversation_settings_audit(self) -> list[tuple[str, Any, Any, str, str]]:
        """Every ``assistant.conversation.settings_updated`` entry of ``tenant``, in order:
        ``(conversation id, before, after, actor id, source)`` (OpenAgenticFramework#591)."""
        ...

    async def settings_audit(self) -> list[tuple[Any, Any, str, str]]:
        """Every ``assistant.settings.updated`` entry of ``tenant``, in order:
        ``(before, after, actor id, source)`` (OpenAgenticFramework#572)."""
        ...

    async def settings_history(self) -> list[tuple[str, Any, Any]]:
        """Every ``assistant.settings.updated`` and ``assistant.settings.lapsed`` entry of
        ``tenant``, in the order they were recorded: ``(action, before, after)``, with each
        ``after`` as stored -- datetimes as ISO 8601 strings (amended 2026-12-02,
        OpenAgenticFramework#572)."""
        ...


async def _code(awaitable: Any) -> str | None:
    try:
        await awaitable
    except ApiError as exc:
        return exc.code
    return None


def _turns() -> list[Message]:
    return [
        Message(role="user", parts=[TextPart(text="build me a lead scorer")]),
        Message(
            role="assistant",
            parts=[
                TextPart(text="Creating it."),
                ToolCallPart(id="call_1", name="agents.create", arguments={"name": "Leads"}),
            ],
        ),
        Message(
            role="tool",
            parts=[ToolResultPart(tool_call_id="call_1", content='{"id": "agt_1"}')],
        ),
    ]


def _wf_node(node_id: str, slug: str) -> dict[str, Any]:
    """A workflow node as M08's JSON body carries it: kind version 1, the kind's default mode."""
    settings = {"source": "def run(item):\n    return item\n"} if slug == "data.code" else {}
    kind = CATALOGUE_V1.get(slug, 1)
    assert kind is not None, slug
    return {
        "id": node_id,
        "kind": {"slug": slug, "version": 1},
        "settings": settings,
        "position": {"x": 0, "y": 0},
        "mode": kind.default_mode,
    }


def _graph_shape(graph: Mapping[str, Any]) -> tuple[list[str], list[tuple[Any, ...]]]:
    """The node ids and the edges (with their mappings) of a graph's JSON body."""
    nodes = sorted(str(n["id"]) for n in graph["nodes"])
    edges = sorted(
        (
            e["from_node"],
            e["from_port"],
            e["to_node"],
            e["to_port"],
            repr((e.get("mapping") or {}).get("fields")),
        )
        for e in graph["edges"]
    )
    return nodes, edges


@register_suite
class M15AssistantSuite(ContractSuite):
    # --- status ----------------------------------------------------------------------------

    async def test_status_needs_provider_without_provider(self, harness: M15Harness) -> None:
        ana = await harness.session("usr_ana")
        assert isinstance(await harness.assistant.status(ana), Ready)
        await harness.plant_status("needs_provider")
        assert isinstance(await harness.assistant.status(ana), NeedsProvider)

    async def test_status_refuses_model_without_tool_calling(self, harness: M15Harness) -> None:
        ana = await harness.session("usr_ana")
        ready = await harness.assistant.status(ana)
        assert isinstance(ready, Ready)
        await harness.plant_status("model_cannot_use_tools")
        status = await harness.assistant.status(ana)
        assert isinstance(status, ModelCannotUseTools)
        assert status.model.model_name  # the place names the model it refuses
        assert status.model != ready.model

    async def test_conversation_refused_unless_ready(self, harness: M15Harness) -> None:
        ana = await harness.session("usr_ana")
        await harness.plant_status("needs_provider")
        refused = harness.assistant.start_conversation(ana, "build_agent", None)
        assert await _code(refused) == "assistant.needs_provider"
        await harness.plant_status("model_cannot_use_tools")
        refused = harness.assistant.start_conversation(ana, "build_agent", None)
        assert await _code(refused) == "assistant.model_cannot_use_tools"
        await harness.plant_status("ready")
        conv = await harness.assistant.start_conversation(ana, "build_agent", None)
        assert conv.state == "open" and conv.run_id and conv.user_id == ana.actor.id
        # A targeted mode needs a target that exists.
        missing = harness.assistant.start_conversation(ana, "explain", "agt_missing")
        assert await _code(missing) == "assistant.target_not_found"

    async def test_workflow_modes_unavailable_before_phase_4(self, harness: M15Harness) -> None:
        ana = await harness.session("usr_ana")
        for mode in sorted(PHASE_4_MODES):
            refused = harness.assistant.start_conversation(ana, mode, None)  # type: ignore[arg-type]
            assert await _code(refused) == "assistant.mode_unavailable", mode
        agent = await harness.make_agent("usr_ana")
        for mode in sorted(PHASE_3_MODES):
            target = agent if mode in {"change_agent", "explain"} else None
            conv = await harness.assistant.start_conversation(ana, mode, target)  # type: ignore[arg-type]
            assert conv.mode == mode

    # --- messages and turns ----------------------------------------------------------------

    async def test_messages_get_increasing_sequence_numbers(self, harness: M15Harness) -> None:
        ana = await harness.session("usr_ana")
        conv = await harness.assistant.start_conversation(ana, "build_agent", None)
        seqs = [(await harness.assistant.send_message(ana, conv.id, f"m{i}")).seq for i in range(4)]
        assert seqs == sorted(set(seqs)) and len(seqs) == 4
        other = await harness.assistant.start_conversation(ana, "build_agent", None)
        assert (await harness.assistant.send_message(ana, other.id, "x")).seq >= 1
        assert (await harness.assistant.send_message(ana, conv.id, "m4")).seq > seqs[-1]
        bo = await harness.session("usr_bo")
        stranger = harness.assistant.send_message(bo, conv.id, "hi")
        assert await _code(stranger) == "assistant.conversation_not_found"
        await harness.end_run(conv.id)
        closed = harness.assistant.send_message(ana, conv.id, "late")
        assert await _code(closed) == "assistant.conversation_closed"

    async def test_turns_round_trip_tool_calls(self, harness: M15Harness) -> None:
        ana = await harness.session("usr_ana")
        conv = await harness.assistant.start_conversation(ana, "build_agent", None)
        run = await harness.run_context(conv.id)
        await harness.assistant.append_turns(run, conv.id, run.actor.id, _turns())
        page = await harness.assistant.list_turns(ana, conv.id, PageParams())
        assert [t.message for t in page.items] == _turns()
        assert [t.seq for t in page.items] == sorted({t.seq for t in page.items})
        assert all(t.run_id == conv.run_id for t in page.items)
        # The run reads its own conversation back the same way, a page at a time.
        first = await harness.assistant.list_turns(run, conv.id, PageParams(limit=2))
        assert len(first.items) == 2 and first.next_cursor
        rest = await harness.assistant.list_turns(
            run, conv.id, PageParams(limit=2, cursor=first.next_cursor)
        )
        assert [t.message for t in first.items + rest.items] == _turns()

    async def test_run_credential_reaches_only_its_own_conversation(
        self, harness: M15Harness
    ) -> None:
        ana = await harness.session("usr_ana")
        mine = await harness.assistant.start_conversation(ana, "build_agent", None)
        theirs = await harness.assistant.start_conversation(ana, "build_agent", None)
        run = await harness.run_context(mine.id)
        await harness.assistant.append_turns(run, mine.id, run.actor.id, _turns()[:1])
        wrong = harness.assistant.append_turns(run, theirs.id, run.actor.id, _turns()[:1])
        assert await _code(wrong) == "assistant.conversation_not_found"
        read = harness.assistant.list_turns(run, theirs.id, PageParams())
        assert await _code(read) == "assistant.conversation_not_found"
        forward = await harness.forward_call(theirs.id, "createAgent")
        record = harness.assistant.record_change(run, theirs.id, forward)
        assert await _code(record) == "assistant.conversation_not_found"
        assert (await harness.assistant.list_turns(ana, theirs.id, PageParams())).items == []
        # The run cannot act as its user on the user's own operations.
        assert await _code(harness.assistant.status(run)) in _KIND_REFUSALS
        undo_by_run = harness.assistant.undo(run, "ach_missing")
        assert await _code(undo_by_run) in _KIND_REFUSALS | {"assistant.change_not_found"}

    # --- onboarding ------------------------------------------------------------------------

    async def _ask_question(self, harness: M15Harness, conversation_id: str) -> Outcome:
        """The onboarding tool's ``onboarding.ask``: ``saveOnboardingProfile{question_asked}``
        with the run's credential."""
        run = await harness.run_context(conversation_id)
        try:
            saved = await harness.assistant.save_profile(
                run, OnboardingProfileIn(question_asked=True)
            )
        except ApiError as exc:
            return Outcome(error_code=exc.code)
        return Outcome(value=saved)

    async def test_onboarding_refuses_sixth_question(self, harness: M15Harness) -> None:
        ana = await harness.session("usr_ana")
        conv = await harness.assistant.start_conversation(ana, "onboarding", None)
        assert ASSISTANT_TOOLS["onboarding.ask"] == "saveOnboardingProfile"
        for asked in range(1, 6):
            outcome = await self._ask_question(harness, conv.id)
            assert outcome.ok and outcome.value.questions_asked == asked
        sixth = await self._ask_question(harness, conv.id)
        assert sixth.error_code == "assistant.onboarding_question_limit"
        assert (await harness.assistant.get_profile(ana)).questions_asked == 5
        # A new conversation does not reset the count: it is the user's.
        again = await harness.assistant.start_conversation(ana, "onboarding", None)
        assert (await self._ask_question(harness, again.id)).error_code == (
            "assistant.onboarding_question_limit"
        )

    async def test_onboarding_skip_is_recorded(self, harness: M15Harness) -> None:
        ana = await harness.session("usr_ana")
        conv = await harness.assistant.start_conversation(ana, "onboarding", None)
        assert (await self._ask_question(harness, conv.id)).ok
        saved = await harness.assistant.save_profile(ana, OnboardingProfileIn(skipped=True))
        assert saved.skipped and saved.completed and saved.questions_asked == 1
        assert (await harness.assistant.get_profile(ana)).skipped
        completed = [p for t, p in await harness.events() if t == "assistant.onboarding.completed"]
        assert completed == [{"user_id": ana.actor.id, "skipped": True, "questions_asked": 1}]

    async def test_profile_belongs_to_the_user(self, harness: M15Harness) -> None:
        ana = await harness.session("usr_ana")
        bo = await harness.session("usr_bo")
        saved = await harness.assistant.save_profile(
            ana, OnboardingProfileIn(user_type="founder", technical_level="non_technical")
        )
        assert saved.user_id == ana.actor.id and saved.technical_level == "non_technical"
        theirs = await harness.assistant.get_profile(bo)
        assert theirs.user_id == bo.actor.id and theirs.technical_level is None
        # The onboarding tool in Ana's run writes Ana's profile, never another user's.
        conv = await harness.assistant.start_conversation(ana, "onboarding", None)
        run = await harness.run_context(conv.id)
        by_run = await harness.assistant.save_profile(run, OnboardingProfileIn(goals="leads"))
        assert by_run.user_id == ana.actor.id and by_run.goals == "leads"
        assert (await harness.assistant.get_profile(bo)).goals is None
        # Kept per (tenant, user): the same person in another tenant starts empty.
        elsewhere = await harness.session("usr_ana", tenant=f"{harness.tenant}-other")
        assert (await harness.assistant.get_profile(elsewhere)).technical_level is None

    async def test_onboarding_suggestion_is_kept_with_the_profile(
        self, harness: M15Harness
    ) -> None:
        """Amended 2026-11-27, OpenAgenticFramework#569: the final ``onboarding.save_profile``
        carries the answers and one suggestion in one call, from the run; the person reads it back
        with their own session. A later save without the field leaves it, ``null`` clears it, and a
        suggestion alone completes nothing."""
        ana = await harness.session("usr_ana")
        assert (await harness.assistant.get_profile(ana)).suggestion is None
        conv = await harness.assistant.start_conversation(ana, "onboarding", None)
        run = await harness.run_context(conv.id)
        # On its own, before any answer: kept, and the wizard is not over.
        alone = OnboardingSuggestion(kind="workflow", title="Sort the inbox", request="Sort it.")
        early = await harness.assistant.save_profile(run, OnboardingProfileIn(suggestion=alone))
        assert early.suggestion == alone and not early.completed
        suggestion = OnboardingSuggestion(
            kind="agent",
            title="A support agent that answers shipping questions in English and Spanish",
            request="Build an agent that answers our customers' order and shipping questions "
            "in English and Spanish.",
        )
        saved = await harness.assistant.save_profile(
            run, OnboardingProfileIn(goals="answer shipping questions", suggestion=suggestion)
        )
        assert saved.completed and saved.suggestion == suggestion
        assert (await harness.assistant.get_profile(ana)).suggestion == suggestion
        # Only Ana's: another person's profile has none.
        bo = await harness.session("usr_bo")
        assert (await harness.assistant.get_profile(bo)).suggestion is None
        # A counted question leaves it, and may not carry one.
        asked = await self._ask_question(harness, conv.id)
        assert asked.ok and asked.value.suggestion == suggestion
        refused = harness.assistant.save_profile(
            run, OnboardingProfileIn(question_asked=True, suggestion=suggestion)
        )
        assert await _code(refused) == "request.validation"
        # ``null`` alone clears it, as Build this does once it has sent the request.
        cleared = await harness.assistant.save_profile(ana, OnboardingProfileIn(suggestion=None))
        assert cleared.suggestion is None and cleared.completed
        assert (await harness.assistant.get_profile(ana)).suggestion is None
        # A repeat onboarding that completes without one does not keep the older suggestion.
        again = await harness.assistant.save_profile(
            ana, OnboardingProfileIn(goals="leads", suggestion=suggestion)
        )
        assert again.suggestion == suggestion
        repeat = await harness.assistant.save_profile(ana, OnboardingProfileIn(user_type="shop"))
        assert repeat.suggestion is None
        # The completion event carries no suggestion.
        completed = [p for t, p in await harness.events() if t == "assistant.onboarding.completed"]
        assert completed and all("suggestion" not in p for p in completed)

    async def test_onboarding_skip_clears_the_suggestion(self, harness: M15Harness) -> None:
        """Amended 2026-11-27, OpenAgenticFramework#569: a person who skipped is shown the generic
        choice only, so a skip clears any suggestion kept before it."""
        ana = await harness.session("usr_ana")
        suggestion = OnboardingSuggestion(kind="agent", title="Lead finder", request="Find leads.")
        saved = await harness.assistant.save_profile(
            ana, OnboardingProfileIn(goals="leads", suggestion=suggestion)
        )
        assert saved.suggestion == suggestion
        skipped = await harness.assistant.save_profile(
            ana, OnboardingProfileIn(skipped=True, suggestion=suggestion)
        )
        assert skipped.skipped and skipped.suggestion is None
        assert (await harness.assistant.get_profile(ana)).suggestion is None
        # A skip wins over a counted question carrying a suggestion: recorded, never refused,
        # and an older suggestion is cleared.
        bo = await harness.session("usr_bo")
        await harness.assistant.save_profile(
            bo, OnboardingProfileIn(goals="leads", suggestion=suggestion)
        )
        both = await harness.assistant.save_profile(
            bo, OnboardingProfileIn(skipped=True, question_asked=True, suggestion=suggestion)
        )
        assert both.skipped and both.suggestion is None
        assert (await harness.assistant.get_profile(bo)).suggestion is None
        # At the five-question limit a skip still lands: it counts no question.
        cy = await harness.session("usr_cy")
        conv = await harness.assistant.start_conversation(cy, "onboarding", None)
        for _ in range(5):
            assert (await self._ask_question(harness, conv.id)).ok
        at_limit = await harness.assistant.save_profile(
            cy, OnboardingProfileIn(skipped=True, question_asked=True, suggestion=suggestion)
        )
        assert at_limit.skipped and at_limit.completed and at_limit.questions_asked == 5
        assert at_limit.suggestion is None

    # --- recording changes (R19) -----------------------------------------------------------

    async def test_change_is_recorded_with_reversing_call_derived_from_audit(
        self, harness: M15Harness
    ) -> None:
        ana = await harness.session("usr_ana")
        conv = await harness.assistant.start_conversation(ana, "build_agent", None)
        run = await harness.run_context(conv.id)
        created = await harness.forward_call(conv.id, "createAgent")
        change = await harness.assistant.record_change(run, conv.id, created)
        assert change.undoable and change.state == "applied"
        assert change.reversing_call == ReversingCall(
            operation_id="deleteAgent",
            target_kind="agent",
            target_id=created.target_id,
            body={},
            if_match=created.revision_after,
        )
        agent = created.target_id
        await harness.forward_call(
            conv.id, "updateAgentDraft", target_id=agent, fields={"prompt": "first"}
        )
        edited = await harness.forward_call(
            conv.id, "updateAgentDraft", target_id=agent, fields={"prompt": "second"}
        )
        change = await harness.assistant.record_change(run, conv.id, edited)
        assert change.undoable and change.reversing_call is not None
        assert change.reversing_call.operation_id == "updateAgentDraft"
        assert change.reversing_call.body == {"prompt": "first"}  # the audited before, only
        assert change.reversing_call.if_match == edited.revision_after
        recorded = [p for t, p in await harness.events() if t == "assistant.change.recorded"]
        assert recorded[-1]["change_id"] == change.id
        assert recorded[-1]["conversation_id"] == conv.id

    async def test_record_change_carries_no_box_supplied_reverse(self, harness: M15Harness) -> None:
        assert set(ChangeIn.model_fields) == {
            "request_id",
            "operation_id",
            "target_kind",
            "target_id",
            "revision_after",
        }
        ana = await harness.session("usr_ana")
        conv = await harness.assistant.start_conversation(ana, "build_agent", None)
        run = await harness.run_context(conv.id)
        agent = (await harness.forward_call(conv.id, "createAgent")).target_id
        edited = await harness.forward_call(
            conv.id, "updateAgentDraft", target_id=agent, fields={"prompt": "by the run"}
        )
        planted = {"operation_id": "deleteAgent", "target_id": agent, "body": {}}
        with pytest.raises(ValidationError):
            ChangeIn.model_validate({**edited.model_dump(), "reversing_call": planted})
        # Whatever the box says, the reversal is the one the audit entry gives.
        change = await harness.assistant.record_change(run, conv.id, edited)
        assert change.reversing_call is not None
        assert change.reversing_call.operation_id == "updateAgentDraft"
        assert "prompt" in change.reversing_call.body

    async def test_record_change_refuses_request_not_made_by_this_run(
        self, harness: M15Harness
    ) -> None:
        ana = await harness.session("usr_ana")
        mine = await harness.assistant.start_conversation(ana, "build_agent", None)
        other = await harness.assistant.start_conversation(ana, "build_agent", None)
        run = await harness.run_context(mine.id)
        by_other_run = await harness.forward_call(other.id, "createAgent")
        refused = harness.assistant.record_change(run, mine.id, by_other_run)
        assert await _code(refused) == "assistant.change_not_recorded"
        agent = await harness.make_agent("usr_ana")
        by_person = await harness.person_call(
            "usr_ana", "updateAgentDraft", target_id=agent, fields={"prompt": "by hand"}
        )
        refused = harness.assistant.record_change(run, mine.id, by_person)
        assert await _code(refused) == "assistant.change_not_recorded"
        invented = by_person.model_copy(update={"request_id": "req_never_made"})
        refused = harness.assistant.record_change(run, mine.id, invented)
        assert await _code(refused) == "assistant.change_not_recorded"
        # A real forward call pointed at another target is not that call.
        own = await harness.forward_call(mine.id, "createAgent")
        moved = own.model_copy(update={"target_id": agent})
        refused = harness.assistant.record_change(run, mine.id, moved)
        assert await _code(refused) == "assistant.change_not_recorded"

    # --- undo (R19, R32) -------------------------------------------------------------------

    async def test_undo_refuses_reverse_outside_reversible_table(self, harness: M15Harness) -> None:
        ana = await harness.session("usr_ana")
        conv = await harness.assistant.start_conversation(ana, "build_agent", None)
        run = await harness.run_context(conv.id)
        agent = (await harness.forward_call(conv.id, "createAgent")).target_id
        for operation in ("acquireAgentLock", "publishAgent"):
            forward = await harness.forward_call(conv.id, operation, target_id=agent)
            change = await harness.assistant.record_change(run, conv.id, forward)
            assert change.reversing_call is None and not change.undoable, operation
            refused = harness.assistant.undo(ana, change.id)
            assert await _code(refused) == "assistant.change_not_undoable", operation
        assert await harness.reversals() == []

    async def test_undo_cannot_answer_a_pending_action(self, harness: M15Harness) -> None:
        ana = await harness.session("usr_ana")
        conv = await harness.assistant.start_conversation(ana, "build_agent", None)
        run = await harness.run_context(conv.id)
        agent = (await harness.forward_call(conv.id, "createAgent")).target_id
        asked = await harness.tool(conv.id, "agents.request_publish", agent_id=agent)
        assert asked.pending_action_id is not None
        forward = await harness.forward_call(
            conv.id, "createPendingAction", target_id=asked.pending_action_id
        )
        change = await harness.assistant.record_change(run, conv.id, forward)
        assert change.reversing_call is None
        assert await _code(harness.assistant.undo(ana, change.id)) == (
            "assistant.change_not_undoable"
        )
        # No row of the table reverses into, or out of, a pending action's answer.
        for rule in UNDO_TABLE.values():
            assert rule.reverse_operation not in {"approvePendingAction", "rejectPendingAction"}
        assert {"approvePendingAction", "rejectPendingAction"}.isdisjoint(UNDO_TABLE)
        assert await harness.reversals() == []

    async def test_undo_never_publishes_connects_or_deletes_outside_its_own_creates(
        self, harness: M15Harness
    ) -> None:
        ana = await harness.session("usr_ana")
        conv = await harness.assistant.start_conversation(ana, "build_agent", None)
        run = await harness.run_context(conv.id)
        by_hand = await harness.make_agent("usr_ana")
        own = (await harness.forward_call(conv.id, "createAgent")).target_id
        changes = []
        for operation, target in (
            ("publishAgent", own),
            ("startAgentTestRun", own),
            ("createPendingAction", own),
        ):
            forward = await harness.forward_call(conv.id, operation, target_id=target)
            changes.append(await harness.assistant.record_change(run, conv.id, forward))
        # The box claiming its edit of a person's agent was a create gets no delete out of it.
        edit = await harness.forward_call(
            conv.id, "updateAgentDraft", target_id=by_hand, fields={"prompt": "assistant's"}
        )
        claimed = edit.model_copy(update={"operation_id": "createAgent"})
        lie = harness.assistant.record_change(run, conv.id, claimed)
        assert await _code(lie) == "assistant.change_not_recorded"
        honest = await harness.assistant.record_change(run, conv.id, edit)
        for change in changes:
            assert change.reversing_call is None
            assert await _code(harness.assistant.undo(ana, change.id)) == (
                "assistant.change_not_undoable"
            )
        undone = await harness.assistant.undo(ana, honest.id)
        assert undone.state == "undone"
        made = [r.call for r in await harness.reversals()]
        assert [(c.operation_id, c.target_id) for c in made] == [("updateAgentDraft", by_hand)]
        assert await harness.revision(by_hand) is not None  # the person's agent is still there
        for call in made:
            assert call.operation_id in {r.reverse_operation for r in UNDO_TABLE.values()}
            assert call.operation_id not in {"publishAgent", "createConnection", "stopAgent"}

    async def test_undo_only_by_the_conversations_user(self, harness: M15Harness) -> None:
        ana = await harness.session("usr_ana")
        conv = await harness.assistant.start_conversation(ana, "build_agent", None)
        run = await harness.run_context(conv.id)
        created = await harness.forward_call(conv.id, "createAgent")
        change = await harness.assistant.record_change(run, conv.id, created)
        bo = await harness.session("usr_bo")
        assert await _code(harness.assistant.undo(bo, change.id)) in {
            "assistant.change_not_found",
            "auth.forbidden",
        }
        admin = await harness.session("usr_admin", "admin")
        # A tenant admin may read the conversation, and still cannot undo its changes.
        assert (await harness.assistant.list_turns(admin, conv.id, PageParams())).items == []
        assert await _code(harness.assistant.undo(admin, change.id)) == "auth.forbidden"
        assert await _code(harness.assistant.undo(run, change.id)) in _KIND_REFUSALS
        assert await harness.reversals() == []
        assert (await harness.assistant.undo(ana, change.id)).state == "undone"

    async def test_undo_makes_reverse_under_on_behalf_of_scope_narrowed_to_one_call(
        self, harness: M15Harness
    ) -> None:
        ana = await harness.session("usr_ana")
        conv = await harness.assistant.start_conversation(ana, "build_agent", None)
        run = await harness.run_context(conv.id)
        agent = (await harness.forward_call(conv.id, "createAgent")).target_id
        edited = await harness.forward_call(
            conv.id, "updateAgentDraft", target_id=agent, fields={"prompt": "new"}
        )
        change = await harness.assistant.record_change(run, conv.id, edited)
        await harness.assistant.undo(ana, change.id)
        (reversal,) = await harness.reversals()
        assert reversal.call == change.reversing_call
        assert reversal.source == "assistant"
        assert reversal.on_behalf_of_user_id == ana.actor.id and reversal.run_id == conv.run_id
        # The context admitted exactly that one operation on that one target: no other.
        assert reversal.admitted == frozenset({("updateAgentDraft", agent)})
        assert await harness.revision(agent) == edited.revision_after + 1

    async def test_undo_of_create_refused_once_target_has_a_published_version(
        self, harness: M15Harness
    ) -> None:
        ana = await harness.session("usr_ana")
        conv = await harness.assistant.start_conversation(ana, "build_agent", None)
        run = await harness.run_context(conv.id)
        created = await harness.forward_call(conv.id, "createAgent")
        change = await harness.assistant.record_change(run, conv.id, created)
        await harness.publish_by_person("usr_ana", created.target_id)
        refused = harness.assistant.undo(ana, change.id)
        assert await _code(refused) == "assistant.change_superseded"
        assert await harness.revision(created.target_id) is not None
        assert await harness.reversals() == []

    async def test_undo_refused_when_target_changed_since(self, harness: M15Harness) -> None:
        ana = await harness.session("usr_ana")
        conv = await harness.assistant.start_conversation(ana, "build_agent", None)
        run = await harness.run_context(conv.id)
        agent = (await harness.forward_call(conv.id, "createAgent")).target_id
        edited = await harness.forward_call(
            conv.id, "updateAgentDraft", target_id=agent, fields={"prompt": "assistant's"}
        )
        change = await harness.assistant.record_change(run, conv.id, edited)
        await harness.edit_by_person("usr_ana", agent, prompt="by hand since")
        refused = harness.assistant.undo(ana, change.id)
        assert await _code(refused) == "assistant.change_superseded"
        assert await harness.reversals() == []

    async def test_undo_twice_is_refused(self, harness: M15Harness) -> None:
        ana = await harness.session("usr_ana")
        conv = await harness.assistant.start_conversation(ana, "build_agent", None)
        run = await harness.run_context(conv.id)
        created = await harness.forward_call(conv.id, "createAgent")
        change = await harness.assistant.record_change(run, conv.id, created)
        undone = await harness.assistant.undo(ana, change.id)
        assert undone.state == "undone" and not undone.undoable
        assert await harness.revision(created.target_id) is None
        assert await _code(harness.assistant.undo(ana, change.id)) == (
            "assistant.change_not_undoable"
        )
        assert len(await harness.reversals()) == 1
        undone_events = [p for t, p in await harness.events() if t == "assistant.change.undone"]
        assert undone_events == [{"change_id": change.id, "target_id": created.target_id}]

    # --- confirmations (rule 5, R14) -------------------------------------------------------

    async def _goes_through_pending_action(
        self, harness: M15Harness, tool: str, operation_id: str
    ) -> None:
        ana = await harness.session("usr_ana")
        conv = await harness.assistant.start_conversation(ana, "build_agent", None)
        agent = (await harness.forward_call(conv.id, "createAgent")).target_id
        asked = await harness.tool(conv.id, tool, agent_id=agent)
        assert [c.operation_id for c in asked.calls] == ["createPendingAction"]
        assert asked.pending_action_id is not None
        confirms = asked.calls[0].body.get("confirms", {})
        assert confirms.get("operation_id") == operation_id
        assert confirms.get("target_id") == agent
        after = await harness.approve("usr_ana", asked.pending_action_id)
        assert [c.operation_id for c in after.calls] == [operation_id]
        assert after.calls[0].body.get("approved_action_id") == asked.pending_action_id

    async def test_publish_goes_through_pending_action(self, harness: M15Harness) -> None:
        await self._goes_through_pending_action(harness, "agents.request_publish", "publishAgent")

    async def test_test_run_goes_through_pending_action(self, harness: M15Harness) -> None:
        await self._goes_through_pending_action(
            harness, "agents.request_test_run", "startAgentTestRun"
        )

    async def test_assistant_cannot_approve_its_own_pending_action(
        self, harness: M15Harness
    ) -> None:
        ana = await harness.session("usr_ana")
        conv = await harness.assistant.start_conversation(ana, "build_agent", None)
        agent = (await harness.forward_call(conv.id, "createAgent")).target_id
        asked = await harness.tool(conv.id, "agents.request_publish", agent_id=agent)
        assert asked.pending_action_id is not None
        own = await harness.approve_as_run(conv.id, asked.pending_action_id)
        assert own.error_code in _KIND_REFUSALS
        assert await harness.pending_action_state(asked.pending_action_id) == "open"

    async def test_publish_without_approved_action_is_refused_by_m06(
        self, harness: M15Harness
    ) -> None:
        ana = await harness.session("usr_ana")
        conv = await harness.assistant.start_conversation(ana, "build_agent", None)
        agent = (await harness.forward_call(conv.id, "createAgent")).target_id
        refused = await harness.publish_as_run(conv.id, agent)
        assert refused.error_code == "agent.confirmation_required"
        invented = await harness.publish_as_run(
            conv.id, agent, approved_action_id="pact_0000000000000000000000000000000f"
        )
        assert invented.error_code in {"agent.confirmation_required", "request.bad_id"}
        assert (await harness.revision(agent)) is not None

    # --- phase 4: workflows (P4S-34) -------------------------------------------------------

    async def _workflow_conversation(self, harness: M15Harness) -> tuple[TenantContext, str]:
        await harness.enable_workflows()
        ana = await harness.session("usr_ana")
        conv = await harness.assistant.start_conversation(ana, "build_workflow", None)
        assert conv.mode == "build_workflow" and conv.state == "open"
        return ana, conv.id

    async def test_build_mode_names_only_the_run_in_scope(self, harness: M15Harness) -> None:
        # OpenAgenticFramework#628: M08 asks it before a create; the run is never an argument.
        await harness.enable_workflows()
        ana = await harness.session("usr_ana")
        workflow = await harness.assistant.start_conversation(ana, "build_workflow", None)
        agent = await harness.assistant.start_conversation(ana, "build_agent", None)
        onboarding = await harness.assistant.start_conversation(ana, "onboarding", None)
        assert await harness.assistant.build_mode(await harness.run_context(workflow.id)) == (
            "build_workflow"
        )
        assert await harness.assistant.build_mode(await harness.run_context(agent.id)) == (
            "build_agent"
        )
        assert await harness.assistant.build_mode(await harness.run_context(onboarding.id)) is None
        assert await harness.assistant.build_mode(ana) is None

    async def _assistant_workflow(
        self, harness: M15Harness, conversation_id: str, nodes: list[dict[str, Any]]
    ) -> tuple[str, int]:
        """A workflow the conversation's run creates with ``nodes``: its id and revision."""
        made = await harness.tool(
            conversation_id,
            "workflows.create",
            name="Leads",
            graph={"nodes": nodes, "edges": []},
        )
        assert made.error_code is None, made.error_code
        assert [c.operation_id for c in made.calls] == ["createWorkflow"]
        return str(made.value["id"]), int(made.value["revision"])

    async def test_builds_workflow_through_public_api(self, harness: M15Harness) -> None:
        """Every workflow tool is one public M08 call with the run's credential: the six editing
        tools each send the whole changed graph with ``If-Match`` to ``updateWorkflowDraft``,
        and what the person reads back by hand is what the assistant wrote."""
        ana, conv = await self._workflow_conversation(harness)
        hook, keep, drop = (
            _wf_node("hook", "trigger.webhook"),
            _wf_node("keep", "data.code"),
            _wf_node("drop", "data.code"),
        )
        wf, revision = await self._assistant_workflow(harness, conv, [hook])
        made = await harness.read_workflow("usr_ana", wf)
        # Built with the user's permissions: the user is its creator and holds its edit lock.
        assert made["created_by"] == ana.actor.id and made["lock_holder"] == ana.actor.id
        edge = {"from_node": "hook", "from_port": "main", "to_node": "keep", "to_port": "main"}
        mapped = {**edge, "mapping": {"fields": {"score": "item.score"}}}
        # The same node with different settings: what ``workflows.update_node`` writes in place.
        kept = {**keep, "settings": {"source": "def run(item):\n    return item or {}\n"}}
        steps: list[tuple[str, dict[str, Any]]] = [
            ("workflows.add_node", {"nodes": [hook, keep, drop], "edges": []}),
            ("workflows.remove_node", {"nodes": [hook, keep], "edges": []}),
            ("workflows.connect_nodes", {"nodes": [hook, keep], "edges": [edge]}),
            ("workflows.set_mapping", {"nodes": [hook, keep], "edges": [mapped]}),
            ("workflows.disconnect", {"nodes": [hook, keep], "edges": []}),
            ("workflows.update_node", {"nodes": [hook, kept], "edges": []}),
        ]
        assert {t for t, _ in steps} == WORKFLOW_EDITING_TOOLS
        for tool, changed in steps:
            # Each turn re-reads the workflow first (``getWorkflow``).
            read = await harness.tool(conv, "workflows.get", workflow_id=wf)
            assert [c.operation_id for c in read.calls] == ["getWorkflow"], tool
            assert read.value["revision"] == revision, tool
            done = await harness.tool(conv, tool, workflow_id=wf, if_match=revision, graph=changed)
            assert done.error_code is None, (tool, done.error_code)
            assert [c.operation_id for c in done.calls] == [SHARED_WORKFLOW_OPERATION], tool
            sent = done.calls[0].body
            assert sent.get("if_match") == revision and sent.get("graph") == changed, tool
            seen = await harness.read_workflow("usr_ana", wf)
            assert seen["revision"] == revision + 1, tool
            assert _graph_shape(seen["graph"]) == _graph_shape(changed), tool
            revision = int(seen["revision"])
        # A stale If-Match loses: the tool re-reads and redoes, never overwrites.
        stale = await harness.tool(
            conv, "workflows.add_node", workflow_id=wf, if_match=revision - 1, graph=steps[0][1]
        )
        assert stale.error_code == "workflow.stale_draft"
        assert (await harness.read_workflow("usr_ana", wf))["revision"] == revision
        kinds = await harness.tool(conv, "node_kinds.list")
        assert [c.operation_id for c in kinds.calls] == ["listNodeKinds"] and kinds.value
        allowed = await harness.recorded_allowed_operations(conv)
        assert {"createWorkflow", "getWorkflow", "updateWorkflowDraft", "listNodeKinds"} <= allowed

    async def test_checks_expressions_through_preview_endpoint(self, harness: M15Harness) -> None:
        """ADR 0003 point 10: the assistant checks an expression with M08's preview, by
        reference to a run's kept items, never sending item data; and with M08's check against a
        shape."""
        _, conv = await self._workflow_conversation(harness)
        wf, _ = await self._assistant_workflow(harness, conv, [_wf_node("hook", "trigger.webhook")])
        run = await harness.workflow_run(wf, "hook", [{"score": 7}, {"score": 2}])
        ask = {"run_id": run, "node_id": "hook", "scope": "item", "item_index": 0}
        preview = await harness.tool(
            conv, "workflows.check_expression", body={"expression": "item.score > 5", **ask}
        )
        assert preview.error_code is None, preview.error_code
        assert [c.operation_id for c in preview.calls] == ["previewExpression"]
        assert preview.value["value"] is True
        sent = preview.calls[0].body.get("body", {})
        assert "item" not in sent and "items" not in sent  # a reference, never the data
        second = await harness.tool(
            conv,
            "workflows.check_expression",
            body={"expression": "item.score > 5", **ask, "item_index": 1},
        )
        assert second.value["value"] is False
        broken = await harness.tool(
            conv, "workflows.check_expression", body={"expression": "item.score >", **ask}
        )
        assert broken.error_code is not None and broken.error_code.startswith("expression.")
        shape = {"item": {"type": "object", "properties": {"score": {"type": "number"}}}}
        checked = await harness.tool(
            conv,
            "workflows.check_expression.check",
            body={"expression": "item.score > 5", "scope_shape": shape},
        )
        assert [c.operation_id for c in checked.calls] == ["checkExpression"]
        assert checked.error_code is None and list(checked.value["problems"]) == []
        wrong = await harness.tool(
            conv,
            "workflows.check_expression.check",
            body={"expression": "item.scor > 5", "scope_shape": shape},
        )
        assert wrong.error_code is None
        assert [p["code"] for p in wrong.value["problems"]] == ["expression.field_missing"]

    async def _workflow_goes_through_pending_action(
        self, harness: M15Harness, tool: str, operation_id: str, **confirmed: Any
    ) -> tuple[str, ToolOutcome]:
        _, conv = await self._workflow_conversation(harness)
        wf, revision = await self._assistant_workflow(
            harness, conv, [_wf_node("hook", "trigger.webhook")]
        )
        # Without an approved action M08 refuses the confirmed call itself.
        bare = await harness.tool(conv, f"{tool}.confirmed", workflow_id=wf, **confirmed)
        assert [c.operation_id for c in bare.calls] == [operation_id]
        assert bare.error_code == "workflow.confirmation_required"
        if operation_id == "publishWorkflow":
            await harness.plant_workflow_test_run(wf)
        asked = await harness.tool(conv, tool, workflow_id=wf)
        assert [c.operation_id for c in asked.calls] == ["createPendingAction"]
        assert asked.pending_action_id is not None
        body = asked.calls[0].body
        assert body.get("kind") == "assistant_change"
        confirms = body.get("confirms", {})
        assert confirms.get("operation_id") == operation_id
        assert (confirms.get("target_kind"), confirms.get("target_id")) == ("workflow", wf)
        assert confirms.get("revision") == revision
        after = await harness.approve("usr_ana", asked.pending_action_id)
        assert [c.operation_id for c in after.calls] == [operation_id]
        assert after.calls[0].body.get("approved_action_id") == asked.pending_action_id
        assert after.error_code is None, after.error_code
        return wf, after

    async def test_workflow_publish_goes_through_pending_action(self, harness: M15Harness) -> None:
        wf, after = await self._workflow_goes_through_pending_action(
            harness, "workflows.request_publish", "publishWorkflow", if_match=1
        )
        assert after.value["version"] == 1
        assert (await harness.read_workflow("usr_ana", wf))["published_version"] == 1

    async def test_workflow_test_run_goes_through_pending_action(self, harness: M15Harness) -> None:
        wf, after = await self._workflow_goes_through_pending_action(
            harness, "workflows.request_test_run", "startWorkflowTestRun", input={}
        )
        assert after.value["run_id"]
        # A test run publishes nothing.
        assert (await harness.read_workflow("usr_ana", wf))["published_version"] is None

    async def test_undo_of_assistant_created_workflow_refused_once_published(
        self, harness: M15Harness
    ) -> None:
        ana, conv = await self._workflow_conversation(harness)
        run = await harness.run_context(conv)
        created = await harness.forward_call(conv, "createWorkflow")
        assert created.target_kind == "workflow"
        change = await harness.assistant.record_change(run, conv, created)
        call = change.reversing_call
        assert change.undoable and call is not None
        assert (call.operation_id, call.target_id) == ("deleteWorkflow", created.target_id)
        await harness.publish_by_person("usr_ana", created.target_id)
        refused = harness.assistant.undo(ana, change.id)
        assert await _code(refused) == "assistant.change_superseded"
        assert await harness.revision(created.target_id) is not None
        assert await harness.reversals() == []
        # The control: an assistant-created workflow with no published version is undone. It is
        # another conversation's: a workflow build creates its own target once (#628).
        _, conv2 = await self._workflow_conversation(harness)
        run2 = await harness.run_context(conv2)
        other = await harness.forward_call(conv2, "createWorkflow")
        undone = await harness.assistant.undo(
            ana, (await harness.assistant.record_change(run2, conv2, other)).id
        )
        assert undone.state == "undone"
        assert await harness.revision(other.target_id) is None
        made = [r.call for r in await harness.reversals()]
        assert [(c.operation_id, c.target_id) for c in made] == [
            ("deleteWorkflow", other.target_id)
        ]

    # --- scope and lock --------------------------------------------------------------------

    async def test_workflow_tools_map_to_allowed_operations(self, harness: M15Harness) -> None:
        """P4S-34: every phase 4 tool is wrapped; every M08 operation belongs to exactly one tool
        or step, except ``updateWorkflowDraft``, which the five editing tools share."""
        assert PHASE_4_TOOLS <= set(WORKFLOW_TOOLS)
        assert all(ASSISTANT_TOOLS[t] == op for t, op in WORKFLOW_TOOLS.items())
        for operation in M08_OPERATIONS:
            tools = {t for t, op in ASSISTANT_TOOLS.items() if op == operation}
            if operation == SHARED_WORKFLOW_OPERATION:
                assert tools == WORKFLOW_EDITING_TOOLS, operation
            else:
                assert len(tools) == 1, (operation, sorted(tools))
        assert M08_OPERATIONS <= ASSISTANT_ALLOWED_OPERATIONS
        wrapped = frozenset(ASSISTANT_TOOLS.values())
        assert ASSISTANT_ALLOWED_OPERATIONS == wrapped | {"recordAssistantChange"} | (
            MEMORY_OPERATIONS
        )
        ana = await harness.session("usr_ana")
        conv = await harness.assistant.start_conversation(ana, "build_agent", None)
        assert M08_OPERATIONS <= await harness.recorded_allowed_operations(conv.id)

    async def test_allowed_operations_equal_the_tool_list(self, harness: M15Harness) -> None:
        wrapped = frozenset(op for op in ASSISTANT_TOOLS.values() if op)
        assert ASSISTANT_ALLOWED_OPERATIONS == wrapped | {"recordAssistantChange"} | (
            MEMORY_OPERATIONS
        )
        assert not ASSISTANT_ALLOWED_OPERATIONS & NEVER_ALLOWED
        ana = await harness.session("usr_ana")
        conv = await harness.assistant.start_conversation(ana, "build_agent", None)
        assert await harness.recorded_allowed_operations(conv.id) == ASSISTANT_ALLOWED_OPERATIONS

    async def test_assistant_and_its_user_share_the_lock_and_race_on_revision(
        self, harness: M15Harness
    ) -> None:
        ana = await harness.session("usr_ana")
        conv = await harness.assistant.start_conversation(ana, "build_agent", None)
        agent = (await harness.forward_call(conv.id, "createAgent")).target_id
        start = await harness.revision(agent)
        assert start is not None
        assert (await harness.edit_as_assistant(conv.id, agent, if_match=start, prompt="a")).ok
        # The user's own hand edit is the same lock holder; the stale one loses the race.
        lost = await harness.edit_as_user("usr_ana", agent, if_match=start, prompt="b")
        assert lost.error_code == "agent.stale_draft"
        now = await harness.revision(agent)
        assert now is not None and now > start
        assert (await harness.edit_as_user("usr_ana", agent, if_match=now, prompt="b")).ok
        # The assistant, holding the old revision, loses in turn and redoes after re-reading.
        stale = await harness.edit_as_assistant(conv.id, agent, if_match=now, prompt="c")
        assert stale.error_code == "agent.stale_draft"
        latest = await harness.revision(agent)
        assert latest is not None
        assert (await harness.edit_as_assistant(conv.id, agent, if_match=latest, prompt="c")).ok
        # Another user, who may edit it, still sees the draft locked.
        await harness.share(agent, "usr_bo")
        other = await harness.edit_as_user("usr_bo", agent, if_match=latest, prompt="d")
        assert other.error_code == "agent.locked"

    async def test_assistant_changes_are_audited_with_source_assistant(
        self, harness: M15Harness
    ) -> None:
        ana = await harness.session("usr_ana")
        conv = await harness.assistant.start_conversation(ana, "build_agent", None)
        agent = (await harness.forward_call(conv.id, "createAgent")).target_id
        await harness.forward_call(
            conv.id, "updateAgentDraft", target_id=agent, fields={"prompt": "by the run"}
        )
        await harness.edit_by_person("usr_ana", agent, prompt="by hand")
        audit = await harness.audit(agent)
        assert ("agents.agent.created", "assistant") in audit
        assert ("agents.agent.updated", "assistant") in audit
        assert ("agents.agent.updated", "ui") in audit

    # --- acting without asking (amended 2026-11-27, OpenAgenticFramework#572) --------------

    async def test_act_without_asking_is_off_by_default(self, harness: M15Harness) -> None:
        ana = await harness.session("usr_ana")
        settings = await harness.assistant.get_settings(ana)
        assert settings.act_without_asking is False
        await harness.install_assistant_package("1.0.0")
        conv = await harness.assistant.start_conversation(ana, "build_agent", None)
        run = await harness.run_context(conv.id)
        got = await harness.assistant.get_assistant_definition(run, conv.run_id)
        assert got.act_without_asking is None

    async def test_act_without_asking_only_an_admin_session_can_change_it(
        self, harness: M15Harness
    ) -> None:
        turn_on = AssistantSettingsIn(act_without_asking=True)
        builder = await harness.session("usr_bea", "builder")
        assert await _code(harness.assistant.update_settings(builder, turn_on)) == "auth.forbidden"
        refused = {"auth.forbidden", "auth.credential_kind_not_accepted"}
        # Each refusal below uses an identity whose ROLE would allow the change -- an admin's own
        # assistant run, and an admin's API key, delegation and job -- so only the credential kind
        # can be what refuses it. A refusal proven with a non-admin proves nothing about the kind.
        admin = await harness.session("usr_ada", "admin")
        conv = await harness.assistant.start_conversation(admin, "build_agent", None)
        run = await harness.run_context(conv.id)
        assert await _code(harness.assistant.update_settings(run, turn_on)) in refused
        for kind in ("api_key", "delegation", "job"):
            ctx = await harness.context(harness.tenant, kind, "admin")
            assert await _code(harness.assistant.update_settings(ctx, turn_on)) in refused, kind
        assert (await harness.assistant.get_settings(admin)).act_without_asking is False
        on = await harness.assistant.update_settings(admin, turn_on)
        assert on.act_without_asking is True and on.changed_by == admin.actor.id

    async def test_act_without_asking_is_not_an_assistant_operation(
        self, harness: M15Harness
    ) -> None:
        assert "updateAssistantSettings" not in ASSISTANT_ALLOWED_OPERATIONS
        assert "getAssistantSettings" not in ASSISTANT_ALLOWED_OPERATIONS
        (spec,) = [a for a in ACTIONS if a.name == SETTINGS_MANAGE_ACTION]
        assert spec.min_role == "admin" and spec.run_scope == "none"
        assert not spec.job_ok and not spec.shareable

    async def test_act_without_asking_change_is_audited(self, harness: M15Harness) -> None:
        admin = await harness.session("usr_ada", "admin")
        await harness.assistant.update_settings(admin, AssistantSettingsIn(act_without_asking=True))
        await harness.assistant.update_settings(admin, AssistantSettingsIn(act_without_asking=True))
        await harness.assistant.update_settings(
            admin, AssistantSettingsIn(act_without_asking=False)
        )
        audit = await harness.settings_audit()
        assert audit == [
            ({"act_without_asking": False}, {"act_without_asking": True}, admin.actor.id, "ui"),
            ({"act_without_asking": True}, {"act_without_asking": False}, admin.actor.id, "ui"),
        ]

    async def test_assistant_definition_reads_act_without_asking_at_every_call(
        self, harness: M15Harness
    ) -> None:
        await harness.install_assistant_package("1.0.0")
        admin = await harness.session("usr_ada", "admin")
        conv = await harness.assistant.start_conversation(admin, "build_agent", None)
        run = await harness.run_context(conv.id)
        assert (
            await harness.assistant.get_assistant_definition(run, conv.run_id)
        ).act_without_asking is None
        await harness.assistant.update_settings(admin, AssistantSettingsIn(act_without_asking=True))
        on = (await harness.assistant.get_assistant_definition(run, conv.run_id)).act_without_asking
        assert on is not None and on.enabled_by == admin.actor.id
        await harness.assistant.update_settings(
            admin, AssistantSettingsIn(act_without_asking=False)
        )
        off = await harness.assistant.get_assistant_definition(run, conv.run_id)
        assert off.act_without_asking is None

    async def test_act_without_asking_lapses_when_the_enabling_admin_loses_the_role(
        self, harness: M15Harness
    ) -> None:
        await harness.install_assistant_package("1.0.0")
        admin = await harness.session("usr_ada", "admin")
        await harness.assistant.update_settings(admin, AssistantSettingsIn(act_without_asking=True))
        ana = await harness.session("usr_ana")
        conv = await harness.assistant.start_conversation(ana, "build_agent", None)
        run = await harness.run_context(conv.id)
        assert (
            await harness.assistant.get_assistant_definition(run, conv.run_id)
        ).act_without_asking
        await harness.set_role("usr_ada", "builder")
        got = await harness.assistant.get_assistant_definition(run, conv.run_id)
        assert got.act_without_asking is None
        # The effective state is off everywhere, the banner's read included.
        ana_view = await harness.assistant.get_settings(ana)
        assert ana_view.act_without_asking is False
        # Another admin turning it on re-records who did it and audits it, though the stored
        # value was already true.
        before = len(await harness.settings_audit())
        other = await harness.session("usr_oto", "admin")
        on = await harness.assistant.update_settings(
            other, AssistantSettingsIn(act_without_asking=True)
        )
        assert on.act_without_asking is True and on.changed_by == other.actor.id
        audit = await harness.settings_audit()
        assert len(audit) == before + 1 and audit[-1][2] == other.actor.id
        again = await harness.assistant.get_assistant_definition(run, conv.run_id)
        assert again.act_without_asking is not None
        assert again.act_without_asking.enabled_by == other.actor.id

    async def test_act_without_asking_off_after_a_lapse_stays_off(
        self, harness: M15Harness
    ) -> None:
        """An explicit off clears the stored value even while it already reads off: the enabler
        regaining the role does not bring it back."""
        await harness.install_assistant_package("1.0.0")
        enabler = await harness.session("usr_ada", "admin")
        await harness.assistant.update_settings(
            enabler, AssistantSettingsIn(act_without_asking=True)
        )
        await harness.set_role("usr_ada", "builder")
        other = await harness.session("usr_oto", "admin")
        before = len(await harness.settings_audit())
        off = await harness.assistant.update_settings(
            other, AssistantSettingsIn(act_without_asking=False)
        )
        assert off.act_without_asking is False and off.changed_by == other.actor.id
        audit = await harness.settings_audit()
        assert len(audit) == before + 1
        assert audit[-1][0] == {"act_without_asking": True}
        assert audit[-1][1] == {"act_without_asking": False}
        await harness.set_role("usr_ada", "admin")
        ana = await harness.session("usr_ana")
        assert (await harness.assistant.get_settings(ana)).act_without_asking is False
        conv = await harness.assistant.start_conversation(ana, "build_agent", None)
        run = await harness.run_context(conv.id)
        got = await harness.assistant.get_assistant_definition(run, conv.run_id)
        assert got.act_without_asking is None

    # --- It switches itself off after 24 hours (amended 2026-12-02, OpenAgenticFramework#572) ---

    async def test_act_without_asking_ends_24_hours_after_it_was_turned_on(
        self, harness: M15Harness
    ) -> None:
        await harness.install_assistant_package("1.0.0")
        admin = await harness.session("usr_ada", "admin")
        on = await harness.assistant.update_settings(
            admin, AssistantSettingsIn(act_without_asking=True)
        )
        assert ACT_WITHOUT_ASKING_LIFETIME == timedelta(hours=24)
        assert on.changed_at is not None
        assert on.ends_at == on.changed_at + timedelta(hours=24)
        ana = await harness.session("usr_ana")
        conv = await harness.assistant.start_conversation(ana, "build_agent", None)
        run = await harness.run_context(conv.id)

        await harness.advance(timedelta(hours=24) - timedelta(seconds=1))
        still = await harness.assistant.get_settings(ana)
        assert (still.act_without_asking, still.ends_at) == (True, on.ends_at)
        waiver = await harness.assistant.get_assistant_definition(run, conv.run_id)
        assert waiver.act_without_asking is not None

        await harness.advance(timedelta(seconds=1))
        # The definition first, before any settings read could record the end: it ends anyway.
        ended = await harness.assistant.get_assistant_definition(run, conv.run_id)
        assert ended.act_without_asking is None
        off = await harness.assistant.get_settings(ana)
        assert (off.act_without_asking, off.ends_at) == (False, None)
        assert off.changed_by == admin.actor.id

    async def test_act_without_asking_end_is_audited_once(self, harness: M15Harness) -> None:
        await harness.install_assistant_package("1.0.0")
        admin = await harness.session("usr_ada", "admin")
        on = await harness.assistant.update_settings(
            admin, AssistantSettingsIn(act_without_asking=True)
        )
        assert on.ends_at is not None and on.changed_at is not None
        ana = await harness.session("usr_ana")
        conv = await harness.assistant.start_conversation(ana, "build_agent", None)
        run = await harness.run_context(conv.id)
        await harness.advance(timedelta(hours=25))

        await harness.assistant.get_assistant_definition(run, conv.run_id)
        assert [a for a, _, _ in await harness.settings_history()] == ["assistant.settings.updated"]
        await harness.assistant.get_settings(ana)
        await harness.assistant.get_settings(admin)
        history = await harness.settings_history()
        assert [a for a, _, _ in history] == [
            "assistant.settings.updated",
            "assistant.settings.lapsed",
        ]
        _, before, after = history[1]
        assert before == {"act_without_asking": True}
        assert after == {
            "act_without_asking": False,
            "enabled_by": admin.actor.id,
            "enabled_at": on.changed_at.isoformat(),
            "ended_at": on.ends_at.isoformat(),
        }

    async def test_act_without_asking_on_again_while_on_does_not_extend_it(
        self, harness: M15Harness
    ) -> None:
        admin = await harness.session("usr_ada", "admin")
        on = await harness.assistant.update_settings(
            admin, AssistantSettingsIn(act_without_asking=True)
        )
        await harness.advance(timedelta(hours=10))
        again = await harness.assistant.update_settings(
            admin, AssistantSettingsIn(act_without_asking=True)
        )
        assert (again.changed_at, again.ends_at) == (on.changed_at, on.ends_at)
        assert len(await harness.settings_history()) == 1
        await harness.advance(timedelta(hours=14))
        ana = await harness.session("usr_ana")
        assert (await harness.assistant.get_settings(ana)).act_without_asking is False

    async def test_act_without_asking_turned_on_after_its_end_starts_a_new_24_hours(
        self, harness: M15Harness
    ) -> None:
        admin = await harness.session("usr_ada", "admin")
        await harness.assistant.update_settings(admin, AssistantSettingsIn(act_without_asking=True))
        await harness.advance(timedelta(hours=30))
        again = await harness.assistant.update_settings(
            admin, AssistantSettingsIn(act_without_asking=True)
        )
        assert again.act_without_asking is True and again.changed_at is not None
        assert again.ends_at == again.changed_at + timedelta(hours=24)
        assert [
            (a, b, x["act_without_asking"]) for a, b, x in await harness.settings_history()
        ] == [
            ("assistant.settings.updated", {"act_without_asking": False}, True),
            ("assistant.settings.lapsed", {"act_without_asking": True}, False),
            ("assistant.settings.updated", {"act_without_asking": False}, True),
        ]

    async def test_act_without_asking_targets_are_the_conversations_own(
        self, harness: M15Harness
    ) -> None:
        await harness.install_assistant_package("1.0.0")
        admin = await harness.session("usr_ada", "admin")
        await harness.assistant.update_settings(admin, AssistantSettingsIn(act_without_asking=True))
        ana = await harness.session("usr_ana")
        other = await harness.make_agent("usr_ana")
        conv = await harness.assistant.start_conversation(ana, "build_agent", None)
        change = await harness.forward_call(conv.id, "createAgent")
        run = await harness.run_context(conv.id)
        await harness.assistant.record_change(run, conv.id, change)
        on = (await harness.assistant.get_assistant_definition(run, conv.run_id)).act_without_asking
        assert on is not None
        assert change.target_id in on.targets and other not in on.targets
        # A workflow created in this conversation is its own too.
        await harness.enable_workflows()
        made = await harness.forward_call(conv.id, "createWorkflow")
        await harness.assistant.record_change(run, conv.id, made)
        on = (await harness.assistant.get_assistant_definition(run, conv.run_id)).act_without_asking
        assert on is not None and made.target_id in on.targets
        # Another conversation's creation is not this one's, nor is this one's that other's.
        second = await harness.assistant.start_conversation(ana, "build_agent", None)
        theirs = await harness.forward_call(second.id, "createAgent")
        second_run = await harness.run_context(second.id)
        await harness.assistant.record_change(second_run, second.id, theirs)
        on = (await harness.assistant.get_assistant_definition(run, conv.run_id)).act_without_asking
        assert on is not None and theirs.target_id not in on.targets
        their_view = await harness.assistant.get_assistant_definition(second_run, second.run_id)
        assert their_view.act_without_asking is not None
        assert theirs.target_id in their_view.act_without_asking.targets
        assert change.target_id not in their_view.act_without_asking.targets
        # Another workspace: its setting is its own (off there), and its conversation's creates
        # never reach this workspace's targets.
        bea = await harness.session("usr_bea", "admin", tenant=f"{harness.tenant}-other")
        foreign = await harness.assistant.start_conversation(bea, "build_agent", None)
        foreign_made = await harness.forward_call(foreign.id, "createAgent")
        foreign_run = await harness.run_context(foreign.id)
        foreign_view = await harness.assistant.get_assistant_definition(foreign_run, foreign.run_id)
        assert foreign_view.act_without_asking is None
        on = (await harness.assistant.get_assistant_definition(run, conv.run_id)).act_without_asking
        assert on is not None and foreign_made.target_id not in on.targets
        # A conversation asked to change an agent has that agent as its own target.
        changing = await harness.assistant.start_conversation(ana, "change_agent", other)
        changing_run = await harness.run_context(changing.id)
        view = await harness.assistant.get_assistant_definition(changing_run, changing.run_id)
        assert view.act_without_asking is not None and other in view.act_without_asking.targets
        assert change.target_id not in view.act_without_asking.targets

    # --- a first build, and building without asking (amended 2026-11-27,
    # OpenAgenticFramework#591) --------------------------------------------------------------

    async def _definition(self, harness: M15Harness, conv: Any) -> Any:
        run = await harness.run_context(conv.id)
        return await harness.assistant.get_assistant_definition(run, conv.run_id)

    async def test_build_waiver_only_in_a_build_conversation(self, harness: M15Harness) -> None:
        await harness.install_assistant_package("1.0.0")
        await harness.enable_workflows()
        ana = await harness.session("usr_ana")
        agent = await harness.make_agent("usr_ana")
        for mode in ("build_agent", "build_workflow"):
            conv = await harness.assistant.start_conversation(ana, mode, None)
            waiver = (await self._definition(harness, conv)).build_waiver
            assert waiver is not None and waiver.owner == ana.actor.id, mode
            assert waiver.created == [] and waiver.without_asking_at is None, mode
        changing = await harness.assistant.start_conversation(ana, "change_agent", agent)
        assert (await self._definition(harness, changing)).build_waiver is None
        explaining = await harness.assistant.start_conversation(ana, "explain", agent)
        assert (await self._definition(harness, explaining)).build_waiver is None
        onboarding = await harness.assistant.start_conversation(ana, "onboarding", None)
        assert (await self._definition(harness, onboarding)).build_waiver is None

    async def test_build_waiver_unpublished_is_the_conversations_own_never_published_creates(
        self, harness: M15Harness
    ) -> None:
        await harness.install_assistant_package("1.0.0")
        ana = await harness.session("usr_ana")
        handed = await harness.make_agent("usr_ana")
        conv = await harness.assistant.start_conversation(ana, "build_agent", handed)
        run = await harness.run_context(conv.id)
        made = await harness.forward_call(conv.id, "createAgent")
        await harness.assistant.record_change(run, conv.id, made)
        second = await harness.forward_call(conv.id, "createAgent")
        await harness.assistant.record_change(run, conv.id, second)
        elsewhere = await harness.assistant.start_conversation(ana, "build_agent", None)
        theirs = await harness.forward_call(elsewhere.id, "createAgent")
        await harness.assistant.record_change(
            await harness.run_context(elsewhere.id), elsewhere.id, theirs
        )
        waiver = (await self._definition(harness, conv)).build_waiver
        assert waiver is not None
        assert set(waiver.created) == {made.target_id, second.target_id}
        assert set(waiver.unpublished) == {made.target_id, second.target_id}
        # A target it was handed at start, and another conversation's create, are never its own.
        assert handed not in waiver.created and theirs.target_id not in waiver.created
        await harness.publish_by_person("usr_ana", made.target_id)
        waiver = (await self._definition(harness, conv)).build_waiver
        assert waiver is not None and made.target_id in waiver.created
        assert waiver.unpublished == [second.target_id]

    async def test_build_waiver_keeps_a_deleted_target_in_created_and_never_unpublished(
        self, harness: M15Harness
    ) -> None:
        """A recorded create whose target was deleted since (its undo) cannot be read: it stays in
        ``created`` and is left out of ``unpublished``, never assumed unpublished."""
        await harness.install_assistant_package("1.0.0")
        ana = await harness.session("usr_ana")
        conv = await harness.assistant.start_conversation(ana, "build_agent", None)
        run = await harness.run_context(conv.id)
        kept = await harness.forward_call(conv.id, "createAgent")
        await harness.assistant.record_change(run, conv.id, kept)
        gone = await harness.forward_call(conv.id, "createAgent")
        change = await harness.assistant.record_change(run, conv.id, gone)
        await harness.assistant.undo(ana, change.id)  # deleteAgent of that target
        assert await harness.revision(gone.target_id) is None
        waiver = (await self._definition(harness, conv)).build_waiver
        assert waiver is not None
        assert set(waiver.created) == {kept.target_id, gone.target_id}
        assert waiver.unpublished == [kept.target_id]  # the control: a readable one is listed

    async def test_change_conversation_opens_on_a_target_in_any_state(
        self, harness: M15Harness
    ) -> None:
        """OpenAgenticFramework#597: ``change_agent`` starts on a draft, a stopped and a published
        agent alike, and no change conversation carries a first build's waiver."""
        await harness.install_assistant_package("1.0.0")
        ana = await harness.session("usr_ana")
        draft = await harness.make_agent("usr_ana")
        published = await harness.make_agent("usr_ana")
        await harness.publish_by_person("usr_ana", published)
        stopped = await harness.make_agent("usr_ana")
        await harness.publish_by_person("usr_ana", stopped)
        await harness.stop_by_person("usr_ana", stopped)
        for agent in (draft, stopped, published):
            conv = await harness.assistant.start_conversation(ana, "change_agent", agent)
            assert conv.target_id == agent and conv.state == "open", agent
            assert (await self._definition(harness, conv)).build_waiver is None, agent

    async def test_undo_of_create_refused_once_ever_published(self, harness: M15Harness) -> None:
        """OpenAgenticFramework#597: published then stopped, the agent has still been published,
        so the undo of its create is refused and nothing is deleted."""
        ana = await harness.session("usr_ana")
        conv = await harness.assistant.start_conversation(ana, "build_agent", None)
        run = await harness.run_context(conv.id)
        created = await harness.forward_call(conv.id, "createAgent")
        change = await harness.assistant.record_change(run, conv.id, created)
        await harness.publish_by_person("usr_ana", created.target_id)
        await harness.stop_by_person("usr_ana", created.target_id)
        refused = harness.assistant.undo(ana, change.id)
        assert await _code(refused) == "assistant.change_superseded"
        assert await harness.revision(created.target_id) is not None
        assert await harness.reversals() == []

    async def test_build_waiver_lapses_when_the_user_loses_builder(
        self, harness: M15Harness
    ) -> None:
        await harness.install_assistant_package("1.0.0")
        ana = await harness.session("usr_ana", "builder")
        conv = await harness.assistant.start_conversation(ana, "build_agent", None)
        assert (await self._definition(harness, conv)).build_waiver is not None
        await harness.set_role("usr_ana", "operator")
        assert (await self._definition(harness, conv)).build_waiver is None

    async def test_build_switch_only_the_conversations_user_in_a_build_mode(
        self, harness: M15Harness
    ) -> None:
        await harness.install_assistant_package("1.0.0")
        turn_on = ConversationSettingsIn(build_without_asking=True)
        ana = await harness.session("usr_ana", "builder")
        conv = await harness.assistant.start_conversation(ana, "build_agent", None)
        refused = {"auth.forbidden", "auth.credential_kind_not_accepted"}
        admin = await harness.session("usr_ada", "admin")
        assert (
            await _code(harness.assistant.update_conversation_settings(admin, conv.id, turn_on))
            == "auth.forbidden"
        )
        bea = await harness.session("usr_bea", "builder")
        assert await _code(
            harness.assistant.update_conversation_settings(bea, conv.id, turn_on)
        ) in {"assistant.conversation_not_found", "auth.forbidden"}
        run = await harness.run_context(conv.id)
        assert (
            await _code(harness.assistant.update_conversation_settings(run, conv.id, turn_on))
            in refused
        )
        for kind in ("api_key", "delegation"):
            ctx = await harness.context(harness.tenant, kind, "admin")
            assert await _code(
                harness.assistant.update_conversation_settings(ctx, conv.id, turn_on)
            ) in refused | {"assistant.conversation_not_found"}, kind
        agent = await harness.make_agent("usr_ana")
        # A change conversation admits it from OpenAgenticFramework#634; explain never does.
        explaining = await harness.assistant.start_conversation(ana, "explain", agent)
        assert (
            await _code(harness.assistant.update_conversation_settings(ana, explaining.id, turn_on))
            == "assistant.build_switch_unavailable"
        )
        on = await harness.assistant.update_conversation_settings(ana, conv.id, turn_on)
        assert on.build_without_asking is True and on.build_without_asking_at is not None
        viewer = await harness.session("usr_vic", "viewer")
        own = await harness.assistant.start_conversation(viewer, "build_agent", None)
        assert (
            await _code(harness.assistant.update_conversation_settings(viewer, own.id, turn_on))
            == "auth.forbidden"
        )

    async def test_build_switch_is_not_an_assistant_operation(self, harness: M15Harness) -> None:
        assert "updateAssistantConversationSettings" not in ASSISTANT_ALLOWED_OPERATIONS
        (spec,) = [a for a in ACTIONS if a.name == BUILD_SETTINGS_ACTION]
        assert spec.min_role == "builder" and spec.run_scope == "none"
        assert not spec.job_ok and not spec.shareable

    async def test_build_switch_change_is_audited(self, harness: M15Harness) -> None:
        await harness.install_assistant_package("1.0.0")
        ana = await harness.session("usr_ana", "builder")
        conv = await harness.assistant.start_conversation(ana, "build_agent", None)
        on, off = (
            ConversationSettingsIn(build_without_asking=True),
            ConversationSettingsIn(build_without_asking=False),
        )
        await harness.assistant.update_conversation_settings(ana, conv.id, on)
        await harness.assistant.update_conversation_settings(ana, conv.id, on)
        await harness.assistant.update_conversation_settings(ana, conv.id, off)
        assert await harness.conversation_settings_audit() == [
            (
                conv.id,
                {"build_without_asking": False},
                {"build_without_asking": True},
                ana.actor.id,
                "ui",
            ),
            (
                conv.id,
                {"build_without_asking": True},
                {"build_without_asking": False},
                ana.actor.id,
                "ui",
            ),
        ]
        # The workspace setting is not touched by it.
        assert (await harness.assistant.get_settings(ana)).act_without_asking is False
        assert await harness.settings_audit() == []

    async def test_build_switch_is_read_at_every_call(self, harness: M15Harness) -> None:
        await harness.install_assistant_package("1.0.0")
        ana = await harness.session("usr_ana", "builder")
        conv = await harness.assistant.start_conversation(ana, "build_agent", None)
        assert (await self._definition(harness, conv)).build_waiver.without_asking_at is None
        await harness.assistant.update_conversation_settings(
            ana, conv.id, ConversationSettingsIn(build_without_asking=True)
        )
        waiver = (await self._definition(harness, conv)).build_waiver
        assert waiver is not None and waiver.without_asking_at is not None
        await harness.assistant.update_conversation_settings(
            ana, conv.id, ConversationSettingsIn(build_without_asking=False)
        )
        assert (await self._definition(harness, conv)).build_waiver.without_asking_at is None

    # --- changing without asking (amended 2026-11-28, OpenAgenticFramework#634) ----------

    async def test_change_switch_carries_a_change_waiver_for_the_conversations_own_target(
        self, harness: M15Harness
    ) -> None:
        await harness.install_assistant_package("1.0.0")
        await harness.enable_workflows()
        ana = await harness.session("usr_ana", "builder")
        on, off = (
            ConversationSettingsIn(build_without_asking=True),
            ConversationSettingsIn(build_without_asking=False),
        )
        agent = await harness.make_agent("usr_ana")
        building = await harness.assistant.start_conversation(ana, "build_workflow", None)
        workflow = (await harness.forward_call(building.id, "createWorkflow")).target_id
        cases: list[tuple[Mode, str, str]] = [
            ("change_agent", agent, "agent"),
            ("change_workflow", workflow, "workflow"),
        ]
        for mode, target, kind in cases:
            conv = await harness.assistant.start_conversation(ana, mode, target)
            assert conv.build_without_asking is False, mode
            definition = await self._definition(harness, conv)
            assert definition.change_waiver is None and definition.build_waiver is None, mode
            turned = await harness.assistant.update_conversation_settings(ana, conv.id, on)
            assert turned.build_without_asking is True, mode
            assert turned.build_without_asking_at is not None, mode
            definition = await self._definition(harness, conv)
            waiver = definition.change_waiver
            assert waiver is not None and definition.build_waiver is None, mode
            assert (waiver.owner, waiver.target_kind, waiver.target_id) == (
                ana.actor.id,
                kind,
                target,
            ), mode
            await harness.assistant.update_conversation_settings(ana, conv.id, off)
            assert (await self._definition(harness, conv)).change_waiver is None, mode
        # A build conversation's switch never carries a change waiver.
        await harness.assistant.update_conversation_settings(ana, building.id, on)
        assert (await self._definition(harness, building)).change_waiver is None

    async def test_change_switch_only_for_a_user_who_may_publish_the_target(
        self, harness: M15Harness
    ) -> None:
        await harness.install_assistant_package("1.0.0")
        turn_on = ConversationSettingsIn(build_without_asking=True)
        ana = await harness.session("usr_ana", "builder")
        bea = await harness.session("usr_bea", "builder")
        agent = await harness.make_agent("usr_ana")
        # A share for reading and editing: bea can change the agent, never publish it.
        await harness.share(agent, "usr_bea")
        hers = await harness.assistant.start_conversation(bea, "change_agent", agent)
        assert (
            await _code(harness.assistant.update_conversation_settings(bea, hers.id, turn_on))
            == "auth.forbidden"
        )
        assert (await self._definition(harness, hers)).change_waiver is None
        assert await harness.conversation_settings_audit() == []
        # Nobody else turns on ana's: another builder, an admin, a run, a key, a delegation.
        conv = await harness.assistant.start_conversation(ana, "change_agent", agent)
        assert await _code(
            harness.assistant.update_conversation_settings(bea, conv.id, turn_on)
        ) in {"assistant.conversation_not_found", "auth.forbidden"}
        admin = await harness.session("usr_ada", "admin")
        assert (
            await _code(harness.assistant.update_conversation_settings(admin, conv.id, turn_on))
            == "auth.forbidden"
        )
        run = await harness.run_context(conv.id)
        assert (
            await _code(harness.assistant.update_conversation_settings(run, conv.id, turn_on))
            in _KIND_REFUSALS
        )
        for kind in ("api_key", "delegation"):
            ctx = await harness.context(harness.tenant, kind, "admin")
            assert await _code(
                harness.assistant.update_conversation_settings(ctx, conv.id, turn_on)
            ) in _KIND_REFUSALS | {"assistant.conversation_not_found"}, kind
        # The control: the agent's creator, who may publish it.
        on = await harness.assistant.update_conversation_settings(ana, conv.id, turn_on)
        assert on.build_without_asking is True

    async def test_change_waiver_lapses_with_the_role_or_the_publish_permission(
        self, harness: M15Harness
    ) -> None:
        await harness.install_assistant_package("1.0.0")
        ana = await harness.session("usr_ana", "builder")
        agent = await harness.make_agent("usr_ana")
        conv = await harness.assistant.start_conversation(ana, "change_agent", agent)
        await harness.assistant.update_conversation_settings(
            ana, conv.id, ConversationSettingsIn(build_without_asking=True)
        )
        assert (await self._definition(harness, conv)).change_waiver is not None
        await harness.set_role("usr_ana", "operator")
        assert (await self._definition(harness, conv)).change_waiver is None
        await harness.set_role("usr_ana", "builder")
        assert (await self._definition(harness, conv)).change_waiver is not None
        # The publish permission: bea may publish ana's agent through a share, turns the switch
        # on, and loses the waiver when that share is removed, while the column stays set.
        bea = await harness.session("usr_bea", "builder")
        await harness.share_publish(agent, "usr_bea", True)
        hers = await harness.assistant.start_conversation(bea, "change_agent", agent)
        on = await harness.assistant.update_conversation_settings(
            bea, hers.id, ConversationSettingsIn(build_without_asking=True)
        )
        assert on.build_without_asking is True
        assert (await self._definition(harness, hers)).change_waiver is not None
        await harness.share_publish(agent, "usr_bea", False)
        assert (await self._definition(harness, hers)).change_waiver is None

    async def test_change_switch_change_is_audited(self, harness: M15Harness) -> None:
        await harness.install_assistant_package("1.0.0")
        ana = await harness.session("usr_ana", "builder")
        agent = await harness.make_agent("usr_ana")
        conv = await harness.assistant.start_conversation(ana, "change_agent", agent)
        on, off = (
            ConversationSettingsIn(build_without_asking=True),
            ConversationSettingsIn(build_without_asking=False),
        )
        await harness.assistant.update_conversation_settings(ana, conv.id, on)
        await harness.assistant.update_conversation_settings(ana, conv.id, on)
        await harness.assistant.update_conversation_settings(ana, conv.id, off)
        assert await harness.conversation_settings_audit() == [
            (
                conv.id,
                {"build_without_asking": False},
                {"build_without_asking": True, "mode": "change_agent", "target_id": agent},
                ana.actor.id,
                "ui",
            ),
            (
                conv.id,
                {"build_without_asking": True},
                {"build_without_asking": False, "mode": "change_agent", "target_id": agent},
                ana.actor.id,
                "ui",
            ),
        ]
        assert (await harness.assistant.get_settings(ana)).act_without_asking is False

    async def test_change_switch_is_off_in_a_new_change_conversation(
        self, harness: M15Harness
    ) -> None:
        await harness.install_assistant_package("1.0.0")
        ana = await harness.session("usr_ana", "builder")
        agent = await harness.make_agent("usr_ana")
        first = await harness.assistant.start_conversation(ana, "change_agent", agent)
        await harness.assistant.update_conversation_settings(
            ana, first.id, ConversationSettingsIn(build_without_asking=True)
        )
        second = await harness.assistant.start_conversation(ana, "change_agent", agent)
        assert second.build_without_asking is False and second.build_without_asking_at is None
        assert (await self._definition(harness, second)).change_waiver is None
        # The control: the first is still on.
        assert (await self._definition(harness, first)).change_waiver is not None

    # --- errors ----------------------------------------------------------------------------

    async def test_assistant_errors_have_en_and_es(self, harness: M15Harness) -> None:
        en, es = load_messages("en"), load_messages("es")
        assert len(ERROR_CODES) == 14
        for code in ERROR_CODES:
            assert_known_code(code)
            assert en[code].strip() and es[code].strip() and en[code] != es[code], code

    # --- the definition M9 reads at a claim (amended 2026-11-20, glue#377) -----------------

    async def test_assistant_definition_admitted_for_its_own_run(self, harness: M15Harness) -> None:
        await harness.install_assistant_package("1.0.0")
        ana = await harness.session("usr_ana")
        started_on = await harness.assistant.status(ana)
        assert isinstance(started_on, Ready)
        conv = await harness.assistant.start_conversation(ana, "build_agent", None)
        run = await harness.run_context(conv.id)
        got = await harness.assistant.get_assistant_definition(run, conv.run_id)
        assert got.prompt.strip()
        # Every tool is section 3's, wrapping the operation section 3 names, and together with
        # the memory and change operations they are exactly the run's recorded scope (R12).
        assert got.platform_tools and all(
            ASSISTANT_TOOLS[tool] == op for tool, op in got.platform_tools.items()
        )
        recorded = await harness.recorded_allowed_operations(conv.id)
        assert set(got.platform_tools.values()) <= recorded
        assert got.memory_binding.kind == "assistant_conversation"
        assert got.memory_binding.conversation_id == conv.id
        assert got.memory_binding.thread_id is None
        assert got.limits.max_steps is not None and got.limits.max_run_time_s is not None
        assert got.provider_ref == started_on.model
        # The operation is M9's, never one the run's box may call (R12, R20).
        assert "getAssistantDefinition" not in recorded
        assert recorded == ASSISTANT_ALLOWED_OPERATIONS
        # R22: a later change of the tenant default moves the next run, not this one.
        moved_to = await harness.change_default_model()
        assert moved_to != started_on.model
        now = await harness.assistant.status(ana)
        assert isinstance(now, Ready) and now.model == moved_to
        again = await harness.assistant.get_assistant_definition(run, conv.run_id)
        assert again.provider_ref == started_on.model
        assert again == got
        nxt = await harness.assistant.start_conversation(ana, "build_agent", None)
        nxt_run = await harness.run_context(nxt.id)
        fresh = await harness.assistant.get_assistant_definition(nxt_run, nxt.run_id)
        assert fresh.provider_ref == moved_to
        assert fresh.memory_binding.conversation_id == nxt.id

    async def test_assistant_definition_refuses_another_run(self, harness: M15Harness) -> None:
        await harness.install_assistant_package("1.0.0")
        ana = await harness.session("usr_ana")
        mine = await harness.assistant.start_conversation(ana, "build_agent", None)
        theirs = await harness.assistant.start_conversation(ana, "build_agent", None)
        run = await harness.run_context(mine.id)
        # Another assistant run's definition, under this run's credential.
        other = harness.assistant.get_assistant_definition(run, theirs.run_id)
        assert await _code(other) == "auth.forbidden"
        # A run id that does not exist answers the same code, so the two cannot be told apart.
        missing = harness.assistant.get_assistant_definition(run, "run_" + "0" * 32)
        assert await _code(missing) == "auth.forbidden"
        # Another kind of run cannot read an assistant run's definition either.
        agent_run = await harness.non_assistant_run()
        foreign = harness.assistant.get_assistant_definition(agent_run, mine.run_id)
        assert await _code(foreign) == "auth.forbidden"
        # Another tenant's assistant run cannot read this one either.
        bea = await harness.session("usr_bea", tenant="t_other")
        far = await harness.assistant.start_conversation(bea, "build_agent", None)
        far_run = await harness.run_context(far.id)
        cross = harness.assistant.get_assistant_definition(far_run, mine.run_id)
        assert await _code(cross) == "auth.forbidden"
        # The user's session is not a run credential at all.
        by_session = harness.assistant.get_assistant_definition(ana, mine.run_id)
        assert await _code(by_session) in _KIND_REFUSALS
        # The run's own read still answers after the refusals.
        own = await harness.assistant.get_assistant_definition(run, mine.run_id)
        assert own.memory_binding.conversation_id == mine.id

    async def test_assistant_definition_refuses_a_non_assistant_run(
        self, harness: M15Harness
    ) -> None:
        agent_run = await harness.non_assistant_run()
        own = harness.assistant.get_assistant_definition(agent_run, agent_run.actor.id)
        assert await _code(own) == "assistant.not_assistant_run"

    # --- the assistant's tool package (amended 2026-11-20, oaf-orchestrator#6) --------------

    async def test_assistant_definition_pins_the_stored_assistant_package(
        self, harness: M15Harness
    ) -> None:
        digest = await harness.install_assistant_package("1.0.0")
        assert re.fullmatch(r"sha256:[0-9a-f]{64}", digest)
        ana = await harness.session("usr_ana")
        conv = await harness.assistant.start_conversation(ana, "build_agent", None)
        run = await harness.run_context(conv.id)
        got = await harness.assistant.get_assistant_definition(run, conv.run_id)
        # One pin per package tool of platform_tools; no step and no record_change has one.
        pinned = [pin.tool_id for pin in got.tool_pins]
        assert sorted(pinned) == sorted(set(got.platform_tools) & ASSISTANT_PACKAGE_TOOLS)
        assert len(pinned) == len(set(pinned))
        assert "agents.list" in pinned and "agents.lock.renew" not in pinned
        assert "assistant.record_change" not in pinned
        for pin in got.tool_pins:
            assert pin.package == ASSISTANT_PACKAGE
            assert pin.package_version == "1.0.0"
            assert pin.identity_digest == digest
            assert pin.schema_version >= 1
        assert got.package_pin == (ASSISTANT_PACKAGE, "1.0.0", digest)

    async def test_assistant_definition_pins_are_fixed_for_the_run(
        self, harness: M15Harness
    ) -> None:
        first = await harness.install_assistant_package("1.0.0")
        ana = await harness.session("usr_ana")
        conv = await harness.assistant.start_conversation(ana, "build_agent", None)
        run = await harness.run_context(conv.id)
        before = await harness.assistant.get_assistant_definition(run, conv.run_id)
        newer = await harness.install_assistant_package("1.1.0")
        assert newer != first
        # The run keeps the copy it was first defined on, across the upgrade.
        after = await harness.assistant.get_assistant_definition(run, conv.run_id)
        assert after.tool_pins == before.tool_pins
        assert after.package_pin == (ASSISTANT_PACKAGE, "1.0.0", first)
        # The next run is pinned to the newer copy.
        nxt = await harness.assistant.start_conversation(ana, "build_agent", None)
        nxt_run = await harness.run_context(nxt.id)
        fresh = await harness.assistant.get_assistant_definition(nxt_run, nxt.run_id)
        assert fresh.package_pin == (ASSISTANT_PACKAGE, "1.1.0", newer)

    async def test_assistant_definition_without_a_stored_assistant_package_is_unavailable(
        self, harness: M15Harness
    ) -> None:
        ana = await harness.session("usr_ana")
        conv = await harness.assistant.start_conversation(ana, "build_agent", None)
        run = await harness.run_context(conv.id)
        missing = harness.assistant.get_assistant_definition(run, conv.run_id)
        assert await _code(missing) == "platform.unavailable"
        # Not a lasting refusal: once a copy is stored, the same run is pinned to it.
        digest = await harness.install_assistant_package("1.0.0")
        got = await harness.assistant.get_assistant_definition(run, conv.run_id)
        assert got.package_pin == (ASSISTANT_PACKAGE, "1.0.0", digest)

    # --- review round 1 (oaf-kernel#171) ---------------------------------------------------

    async def test_undo_refuses_a_revision_the_box_claims_after_a_persons_edit(
        self, harness: M15Harness
    ) -> None:
        """The revision comes from the audit entry of the forward call. A box claiming the
        revision a person's later edit produced cannot get an undo that overwrites the edit."""
        ana = await harness.session("usr_ana")
        conv = await harness.assistant.start_conversation(ana, "build_agent", None)
        run = await harness.run_context(conv.id)
        created = await harness.forward_call(conv.id, "createAgent")
        await harness.edit_by_person("usr_ana", created.target_id, prompt="by hand since")
        now = await harness.revision(created.target_id)
        assert now is not None and now > created.revision_after
        claimed = created.model_copy(update={"revision_after": now})
        lie = harness.assistant.record_change(run, conv.id, claimed)
        assert await _code(lie) == "assistant.change_not_recorded"
        honest = await harness.assistant.record_change(run, conv.id, created)
        assert not honest.undoable
        assert await _code(harness.assistant.undo(ana, honest.id)) == (
            "assistant.change_superseded"
        )
        assert await harness.revision(created.target_id) == now  # the agent and the edit survive
        assert await harness.reversals() == []

    async def test_undo_refused_when_the_user_lost_the_role_since(
        self, harness: M15Harness
    ) -> None:
        """The undo context evaluates the user's **current** permissions (R32): a builder when
        the change was made, a viewer now, cannot undo it."""
        ana = await harness.session("usr_ana", "builder")
        conv = await harness.assistant.start_conversation(ana, "build_agent", None)
        run = await harness.run_context(conv.id)
        agent = (await harness.forward_call(conv.id, "createAgent")).target_id
        edited = await harness.forward_call(
            conv.id, "updateAgentDraft", target_id=agent, fields={"prompt": "assistant's"}
        )
        change = await harness.assistant.record_change(run, conv.id, edited)
        assert change.undoable
        await harness.set_role("usr_ana", "viewer")
        refused = harness.assistant.undo(ana, change.id)
        assert await _code(refused) == "auth.forbidden"
        assert await harness.reversals() == []
        assert await harness.revision(agent) == edited.revision_after
        await harness.set_role("usr_ana", "builder")
        assert (await harness.assistant.undo(ana, change.id)).state == "undone"

    async def test_a_returned_change_is_a_copy_of_the_stored_one(self, harness: M15Harness) -> None:
        """Changing the reversal body of a returned ``Change`` changes nothing undo sends."""
        ana = await harness.session("usr_ana")
        conv = await harness.assistant.start_conversation(ana, "build_agent", None)
        run = await harness.run_context(conv.id)
        agent = (await harness.forward_call(conv.id, "createAgent")).target_id
        await harness.forward_call(
            conv.id, "updateAgentDraft", target_id=agent, fields={"settings": {"temperature": 1}}
        )
        edited = await harness.forward_call(
            conv.id, "updateAgentDraft", target_id=agent, fields={"settings": {"temperature": 2}}
        )
        change = await harness.assistant.record_change(run, conv.id, edited)
        assert change.reversing_call is not None
        expected = {"settings": {"temperature": 1}}
        assert change.reversing_call.body == expected
        change.reversing_call.body["settings"]["temperature"] = 99
        change.reversing_call.body["planted"] = "tampered"
        again = await harness.assistant.record_change(run, conv.id, edited)
        assert again.reversing_call is not None and again.reversing_call.body == expected
        again.reversing_call.body.clear()
        await harness.assistant.undo(ana, change.id)
        (reversal,) = await harness.reversals()
        assert reversal.call.body == expected

    # --- review round 2 (oaf-kernel#171) ---------------------------------------------------

    async def test_undo_restores_the_audited_before_values(self, harness: M15Harness) -> None:
        """An update's undo writes the audited before-values back, and the next edit audits
        those restored values as its own before."""
        ana = await harness.session("usr_ana")
        conv = await harness.assistant.start_conversation(ana, "build_agent", None)
        run = await harness.run_context(conv.id)
        agent = (await harness.forward_call(conv.id, "createAgent")).target_id
        await harness.forward_call(
            conv.id,
            "updateAgentDraft",
            target_id=agent,
            fields={"prompt": "first", "guidelines": "be brief"},
        )
        edited = await harness.forward_call(
            conv.id,
            "updateAgentDraft",
            target_id=agent,
            fields={"prompt": "second", "guidelines": "be thorough"},
        )
        change = await harness.assistant.record_change(run, conv.id, edited)
        before = {"prompt": "first", "guidelines": "be brief"}
        assert change.reversing_call is not None and change.reversing_call.body == before
        await harness.assistant.undo(ana, change.id)
        fields = await harness.read_fields(agent)
        assert {k: fields.get(k) for k in before} == before
        assert await harness.revision(agent) == edited.revision_after + 1
        later = await harness.forward_call(
            conv.id, "updateAgentDraft", target_id=agent, fields={"prompt": "third"}
        )
        again = await harness.assistant.record_change(run, conv.id, later)
        assert again.reversing_call is not None
        assert again.reversing_call.body == {"prompt": "first"}  # the restored value

    # --- web APIs (amended 2026-11-27, OpenAgenticFramework#598, part B) --------------------

    async def _api_conversation(self, harness: M15Harness) -> tuple[Any, str]:
        """A build conversation of ``usr_ana`` with the demo entry shipped, and an agent of hers
        made by hand: not this conversation's create, so no first-build waiver reaches it."""
        await harness.install_assistant_package("1.0.0")
        await harness.ship_api_entry(catalogue_entry())
        ana = await harness.session("usr_ana")
        handed = await harness.make_agent("usr_ana")
        conv = await harness.assistant.start_conversation(ana, "build_agent", None)
        return conv, handed

    async def _created(self, harness: M15Harness, conv: Any) -> str:
        """An agent this conversation's run created and recorded."""
        made = await harness.forward_call(conv.id, "createAgent")
        await harness.assistant.record_change(await harness.run_context(conv.id), conv.id, made)
        return made.target_id

    async def _request_add(
        self, harness: M15Harness, conv: Any, operations: list[str], **named: Any
    ) -> ToolOutcome:
        return await harness.tool(
            conv.id,
            "apis.request_add",
            slug=CATALOGUE_SLUG,
            settings_revision=1,
            operations=operations,
            **named,
        )

    async def _imports(self, harness: M15Harness, conv: Any) -> list[Mapping[str, Any]]:
        described = await harness.tool(conv.id, "apis.describe", slug=CATALOGUE_SLUG)
        assert described.error_code is None, described.error_code
        assert [c.operation_id for c in described.calls] == ["getApiCatalogueEntry"]
        return list(described.value["entry"]["imports"])

    async def test_tools_find_returns_catalogue_entries_and_general_tools_with_its_matches(
        self, harness: M15Harness
    ) -> None:
        conv, _ = await self._api_conversation(harness)
        words = "organization repositories stars"
        found = await harness.tool(conv.id, "tools.find", q=words)
        assert found.error_code is None, found.error_code
        # One tool call searches both lists with the same words.
        assert [c.operation_id for c in found.calls] == ["listTools", "listApiCatalogue"]
        assert found.calls[0].body["with_general"] is True
        assert found.calls[0].body["q"] == found.calls[1].body["q"] == words
        entries = found.value["catalogue"]
        assert [e["slug"] for e in entries] == [CATALOGUE_SLUG]
        assert set(entries[0]["addable_public"]) == {"repos/list-for-org", "repos/get"}
        assert set(entries[0]["addable_with_connection"]) == {
            op.key for op in catalogue_entry().operations
        }
        assert entries[0]["settings_revision"] == 1 and list(entries[0]["imports"]) == []
        # The general web tools come with it, outside the matches.
        assert "web.fetch" in {t["tool_id"] for t in found.value["general"]}
        assert "web.fetch" not in {t["tool_id"] for t in found.value["items"]}
        # Words no entry matches: no entry, and the general tools are still there.
        other = await harness.tool(conv.id, "tools.find", q="weather forecast")
        assert other.value["catalogue"] == []
        seen = {t["tool_id"] for t in [*other.value["general"], *other.value["items"]]}
        assert "web.fetch" in seen

    async def test_request_add_creates_one_assistant_change_with_the_import_diff(
        self, harness: M15Harness
    ) -> None:
        conv, handed = await self._api_conversation(harness)
        asked = await self._request_add(harness, conv, ["repos/list-for-org"], for_target_id=handed)
        assert asked.error_code is None, asked.error_code
        assert [c.operation_id for c in asked.calls] == ["createPendingAction"]
        assert asked.pending_action_id is not None
        assert asked.value["status"] == "waiting_for_approval"
        body = asked.calls[0].body
        assert body["kind"] == "assistant_change"
        assert body["confirms"] == {
            "operation_id": "importApiFromCatalogue",
            "target_kind": "api_catalogue_entry",
            "target_id": CATALOGUE_SLUG,
            "revision": 1,
        }
        assert body["catalogue_import"] == {
            "operations": ["repos/list-for-org"],
            "for_target_id": handed,
        }
        action = await harness.pending_action(asked.pending_action_id)
        assert action["kind"] == "assistant_change" and action["status"] == "open"
        diff = action["change_diff"]
        assert CATALOGUE_HOST in diff and "/orgs/{org}/repos" in diff
        assert "/repos/{owner}/{repo}" not in diff  # only the operation asked for
        assert "public data only" in diff.lower()
        assert await self._imports(harness, conv) == []  # nothing imported before the answer

    async def test_request_add_confirmed_imports_once_and_a_second_use_is_refused(
        self, harness: M15Harness
    ) -> None:
        conv, handed = await self._api_conversation(harness)
        wanted = ["repos/list-for-org"]
        asked = await self._request_add(harness, conv, wanted, for_target_id=handed)
        assert asked.pending_action_id is not None
        done = await harness.approve("usr_ana", asked.pending_action_id)
        assert done.error_code is None, done.error_code
        assert [c.operation_id for c in done.calls] == ["importApiFromCatalogue"]
        assert done.calls[0].body["approved_action_id"] == asked.pending_action_id
        imports = await self._imports(harness, conv)
        assert len(imports) == 1
        assert imports[0]["connection_id"] is None and list(imports[0]["operations"]) == wanted
        # The same request again with the same action (a retry after a lost answer) finishes the
        # same import: no second one.
        again = await self._request_add(
            harness, conv, wanted, for_target_id=handed, action_id=asked.pending_action_id
        )
        assert again.error_code is None and again.value["status"] == "done"
        assert await self._imports(harness, conv) == imports
        # The action used for another request is refused and imports nothing.
        other = await self._request_add(
            harness, conv, ["repos/get"], for_target_id=handed, action_id=asked.pending_action_id
        )
        assert other.error_code == "pending_action.changed_since_approval"
        assert await self._imports(harness, conv) == imports

    async def test_request_add_asks_for_no_connection_when_no_chosen_operation_needs_one(
        self, harness: M15Harness
    ) -> None:
        conv, handed = await self._api_conversation(harness)
        wanted = ["repos/list-for-org", "repos/get"]
        asked = await self._request_add(harness, conv, wanted, for_target_id=handed)
        assert asked.pending_action_id is not None
        # One assistant_change and nothing else: no connection named, no connection set up.
        assert [c.operation_id for c in asked.calls] == ["createPendingAction"]
        assert asked.calls[0].body["kind"] == "assistant_change"
        assert "connection_id" not in asked.calls[0].body["catalogue_import"]
        await harness.approve("usr_ana", asked.pending_action_id)
        imports = await self._imports(harness, conv)
        assert len(imports) == 1 and imports[0]["connection_id"] is None
        assert set(imports[0]["operations"]) == set(wanted)

    async def test_request_add_is_answered_by_act_without_asking(self, harness: M15Harness) -> None:
        conv, handed = await self._api_conversation(harness)
        admin = await harness.session("usr_ada", "admin")
        await harness.assistant.update_settings(admin, AssistantSettingsIn(act_without_asking=True))
        # Whatever its target: adding an API is the workspace's, and the setting is too.
        asked = await self._request_add(harness, conv, ["repos/list-for-org"], for_target_id=handed)
        assert asked.error_code is None, asked.error_code
        assert asked.value["status"] == "approved" and asked.pending_action_id is not None
        action = await harness.pending_action(asked.pending_action_id)
        assert action["status"] == "approved" and action["answered_by_kind"] == "setting"
        done = await self._request_add(
            harness,
            conv,
            ["repos/list-for-org"],
            for_target_id=handed,
            action_id=asked.pending_action_id,
        )
        assert [c.operation_id for c in done.calls] == [
            "getPendingAction",
            "importApiFromCatalogue",
        ]
        assert done.value["status"] == "done"
        assert len(await self._imports(harness, conv)) == 1

    async def test_request_add_public_read_only_import_for_an_unpublished_target_is_answered_by_the_first_build_waiver(  # noqa: E501
        self, harness: M15Harness
    ) -> None:
        conv, _ = await self._api_conversation(harness)
        agent = await self._created(harness, conv)
        asked = await self._request_add(
            harness, conv, ["repos/list-for-org", "repos/get"], for_target_id=agent
        )
        assert asked.error_code is None, asked.error_code
        assert asked.value["status"] == "approved" and asked.pending_action_id is not None
        action = await harness.pending_action(asked.pending_action_id)
        assert action["status"] == "approved" and action["answered_by_kind"] == "setting"
        done = await self._request_add(
            harness,
            conv,
            ["repos/list-for-org", "repos/get"],
            for_target_id=agent,
            action_id=asked.pending_action_id,
        )
        assert done.value["status"] == "done"
        imports = await self._imports(harness, conv)
        assert len(imports) == 1 and imports[0]["connection_id"] is None

    async def test_request_add_with_a_connection_or_for_a_published_target_keeps_its_card(
        self, harness: M15Harness
    ) -> None:
        """The negative control of the first-build waiver: each of these differs from the
        answered request in one thing only."""
        conv, _ = await self._api_conversation(harness)
        agent = await self._created(harness, conv)
        second = await self._created(harness, conv)
        connection = await harness.api_connection("usr_ana", CATALOGUE_SLUG)
        kept = [
            # A connection named, though no operation needs one.
            await self._request_add(
                harness, conv, ["repos/list-for-org"], for_target_id=agent, connection_id=connection
            ),
            # A write operation (through the connection it needs).
            await self._request_add(
                harness, conv, ["issues/create"], for_target_id=second, connection_id=connection
            ),
            # No connection, and an operation that is not a public read (it needs one).
            await self._request_add(harness, conv, ["repos/list-private"], for_target_id=second),
            # No target named.
            await self._request_add(harness, conv, ["repos/list-for-org"]),
        ]
        await harness.publish_by_person("usr_ana", agent)
        # A target this conversation created, published since.
        kept.append(
            await self._request_add(harness, conv, ["repos/list-for-org"], for_target_id=agent)
        )
        for asked in kept:
            assert asked.error_code is None, asked.error_code
            assert asked.value["status"] == "waiting_for_approval"
            assert asked.pending_action_id is not None
            assert (await harness.pending_action(asked.pending_action_id))["status"] == "open"
        assert await self._imports(harness, conv) == []

    async def test_tools_find_offers_the_remaining_operations_of_a_partly_imported_entry(
        self, harness: M15Harness
    ) -> None:
        conv, _ = await self._api_conversation(harness)
        opi = await harness.import_api_by_person("usr_ana", CATALOGUE_SLUG, ["repos/list-for-org"])
        found = await harness.tool(conv.id, "tools.find", q="repositories")
        # The imported operation is a tool, found as one ...
        assert imported_tool_id(opi, "repos/list-for-org") in {
            t["tool_id"] for t in found.value["items"]
        }
        # ... and the entry is still offered for what is left, naming the import it has.
        (entry,) = found.value["catalogue"]
        assert entry["slug"] == CATALOGUE_SLUG
        assert list(entry["addable_public"]) == ["repos/get"]
        assert [i["openapi_import_id"] for i in entry["imports"]] == [opi]
        # Every public operation imported: still offered, with a connection, for the rest.
        await harness.import_api_by_person("usr_ana", CATALOGUE_SLUG, ["repos/get"])
        (entry,) = (await harness.tool(conv.id, "tools.find", q="repositories")).value["catalogue"]
        assert list(entry["addable_public"]) == []
        assert {"repos/list-private", "issues/create"} <= set(entry["addable_with_connection"])

    async def test_assistant_never_calls_create_openapi_import(self, harness: M15Harness) -> None:
        """Rule 5: only catalogue entries, never a description from a URL or a file (M05 B4)."""
        documents = {
            "createOpenApiImport",
            "setOpenApiImportOperations",
            "deleteOpenApiImport",
            "previewOpenApiDocument",
        }
        assert not documents & set(ASSISTANT_TOOLS.values())
        assert not documents & ASSISTANT_ALLOWED_OPERATIONS
        conv, handed = await self._api_conversation(harness)
        assert not documents & await harness.recorded_allowed_operations(conv.id)
        # A whole add, from the search to the import, reaches the catalogue only.
        found = await harness.tool(conv.id, "tools.find", q="repositories")
        asked = await self._request_add(harness, conv, ["repos/list-for-org"], for_target_id=handed)
        assert asked.pending_action_id is not None
        done = await harness.approve("usr_ana", asked.pending_action_id)
        made = [c.operation_id for step in (found, asked, done) for c in step.calls]
        assert "importApiFromCatalogue" in made and not documents & set(made)
