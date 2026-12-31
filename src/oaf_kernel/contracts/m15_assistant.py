# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""M15 Meta assistant: section 2 types, the run's operations and tools, and section 5.

Source: the glue repository's ``docs/architecture/contracts/M15-meta-assistant.md`` -- the
*Depends on* table and its credential-kinds note (R12, R20), section 1 (the ``changes`` undo log),
section 2 (``Assistant`` and its types), section 3 (the public operations, the platform-provided
tools and the behaviour rules) and section 5. A change here is a design change: fix the contract
there first. ``FakeAssistant`` (``oaf_kernel.fakes.m15_assistant``), ``M15AssistantSuite``
(``oaf_kernel.testing.m15_assistant``) and the undo table (``oaf_kernel.undo``) go with it.

Six places where the contract text does not reach, and what this file does instead. Each is a
point for the contract to absorb rather than a liberty taken quietly:

1. **``ASSISTANT_TOOLS`` names a step for every allowed operation.** Section 3's phase 3 tool list
   names eighteen tools, but ``ASSISTANT_ALLOWED_OPERATIONS`` (R12, R20) holds operations no named
   tool wraps on its own: renewing and releasing the lock, reading a version, a tool version, the
   connection kinds, the run list, a pending action, and the two confirmed calls a request tool
   makes after its approval. Each of those is listed under the tool that makes it, as
   ``<tool>.<step>`` (``agents.request_publish.confirmed`` -> ``publishAgent``), so every entry is
   one tool step and the one public operation it wraps. ``SECTION_3_TOOLS`` keeps section 3's
   names exactly, and ``TOOL_STEPS`` the added ones.
2. **``Change`` carries the derived ``reversing_call``.** Section 3 returns a ``Change`` "with
   ``undoable``"; section 1 stores the reversal. The response holds both, so a client can show
   what an undo would do. The box never supplies one: ``ChangeIn`` refuses extra fields.
3. **The onboarding profile's answers are plain text.** Section 1 names ``user_type``,
   ``technical_level`` and ``goals`` and fixes no values, so they are strings; later screens read
   ``technical_level``. A save without ``question_asked`` that sets an answer, or ``skipped``, ends
   the wizard (``completed``); ``assistant.onboarding.completed`` is emitted once, on the first.
4. **``ACTIONS``** follow the plan's Gap 8 ruling (viewer reads; the assistant's own work is capped
   by its user's role, R12): every M15 route is open to a viewer, because what the assistant's run
   then does is evaluated against its user's permissions, and conversation ownership is evaluated
   in M15 itself (owner, or an admin for reading).
5. **The internal declaration lives in this module** (amended 2026-11-20, glue#377). Section 2
   names ``oaf_kernel.contracts.m15_meta_assistant``; this package's M15 module has been
   ``m15_assistant`` since phase 3, so ``AssistantInternalV1`` is declared here, next to the
   ``Assistant`` Protocol it serves. ``AssistantDefinition.limits`` is M06's ``AgentLimits`` (the
   same four limits, steps, run time, spend and the idle pause, that ``EngineRunSpec.limits``
   carries) and ``memory_binding`` is M07's ``MemoryBinding``, so M9 builds the spec from the
   definition without a translation.
6. **The web API tools are listed** (amended 2026-11-27, OpenAgenticFramework#598, *Contract
   shape* point 8; listed 2026-11-28, once oaf-box shipped them in ``oaf/assistant``).
   ``API_TOOLS`` holds ``apis.describe``, ``apis.request_add`` and their steps, and
   ``API_OPERATIONS`` the three operations they add. Each ``API_*`` set is joined to its
   ``ASSISTANT_*`` set (``ASSISTANT_TOOLS``, ``ASSISTANT_ALLOWED_OPERATIONS``,
   ``ASSISTANT_PACKAGE_TOOLS``, ``ASSISTANT_REQUEST_TOOLS`` and ``ASSISTANT_DRAFT_TOOLS``) and is
   kept as its own name, because the box and oaf-api name the web API part by it.
   ``test_allowed_operations_equal_the_tool_list`` holds the joined lists equal.
"""

import re
from datetime import timedelta
from typing import Annotated, Any, Literal, Protocol, Self

from pydantic import AwareDatetime, BaseModel, ConfigDict, Field, model_validator

from oaf_kernel.context import TenantContext
from oaf_kernel.contracts.m01_identity import ActionSpec, OperationReads
from oaf_kernel.contracts.m04_providers import ModelRef
from oaf_kernel.contracts.m05_tools import ToolUseSetting
from oaf_kernel.contracts.m06_agents import AgentLimits
from oaf_kernel.contracts.m07_engines import MemoryBinding
from oaf_kernel.definitions import ToolPin
from oaf_kernel.internal.contract import DEFAULT_MAX_BODY_BYTES, contract, operation
from oaf_kernel.pagination import Page, PageParams
from oaf_kernel.providers.types import Message

__all__ = [
    "BUILD_MODES",
    "BUILD_SETTINGS_ACTION",
    "BuildMode",
    "BuildWaiver",
    "CHANGE_MODES",
    "ChangeWaiver",
    "ConversationSettingsIn",
    "SETTINGS_MANAGE_ACTION",
    "ACT_WITHOUT_ASKING_LIFETIME",
    "ActWithoutAsking",
    "AssistantSettings",
    "AssistantSettingsIn",
    "ASSISTANT_REQUEST_TOOLS",
    "API_OPERATIONS",
    "API_PACKAGE_TOOLS",
    "API_REQUEST_TOOLS",
    "API_TOOL_STEPS",
    "API_TOOLS",
    "WORKFLOW_TOOLS",
    "WORKFLOW_EDITING_TOOLS",
    "SHARED_WORKFLOW_OPERATION",
    "M08_OPERATIONS",
    "ACTIONS",
    "ASSISTANT_ALLOWED_OPERATIONS",
    "ASSISTANT_PACKAGE",
    "ASSISTANT_PACKAGE_TOOLS",
    "OPTIONAL_PACKAGE_TOOLS",
    "ASSISTANT_TOOLS",
    "ERROR_CODES",
    "MAX_ONBOARDING_QUESTIONS",
    "TURN_DRAFT_EDIT_BUDGET",
    "TURN_DRAFT_EDIT_TOOLS",
    "TURN_TEST_RUN_BUDGET",
    "TURN_TEST_RUN_TOOLS",
    "MEMORY_OPERATIONS",
    "MODEL_OPERATIONS",
    "MODEL_PACKAGE_TOOLS",
    "MODEL_TOOLS",
    "OPERATION_READS",
    "PHASE_3_MODES",
    "PHASE_4_MODES",
    "PHASE_4_TOOLS",
    "SECTION_3_TOOLS",
    "TARGETED_MODES",
    "TOOL_STEPS",
    "Accepted",
    "Assistant",
    "AssistantDefinition",
    "AssistantInternalV1",
    "AssistantStatus",
    "Change",
    "ChangeIn",
    "ChangeState",
    "Conversation",
    "ConversationState",
    "GetAssistantDefinitionRequest",
    "GetAssistantDefinitionResponse",
    "Message",
    "Mode",
    "ModelCannotUseTools",
    "NeedsProvider",
    "OnboardingProfile",
    "OnboardingProfileIn",
    "OnboardingSuggestion",
    "SuggestionKind",
    "Ready",
    "ReversingCall",
    "Turn",
]

_MODEL = ConfigDict(frozen=True, extra="forbid", hide_input_in_errors=True)

# Section 5, every row, with its status.
ERROR_CODES: dict[str, int] = {
    "assistant.needs_provider": 409,
    "assistant.model_cannot_use_tools": 409,
    "assistant.mode_unavailable": 400,
    "assistant.target_not_found": 404,
    "assistant.conversation_not_found": 404,
    "assistant.conversation_closed": 409,
    "assistant.change_not_found": 404,
    "assistant.change_superseded": 409,
    "assistant.change_not_recorded": 409,
    "assistant.change_not_undoable": 409,
    "assistant.onboarding_question_limit": 409,
    # Amended 2026-11-20, glue#377: ``get_assistant_definition`` for a run of another kind.
    "assistant.not_assistant_run": 409,
    # Amended 2026-11-27, OpenAgenticFramework#591: the per-build switch outside a build mode.
    "assistant.build_switch_unavailable": 409,
    # Amended 2026-11-28, OpenAgenticFramework#637: a call past the per-turn budget, answered by
    # the engine as the tool's error and never sent.
    "assistant.turn_budget_reached": 409,
}

#: Rule 3: the onboarding wizard never asks more than five questions.
MAX_ONBOARDING_QUESTIONS = 5

#: The per-turn budget (amended 2026-11-28, OpenAgenticFramework#637). A turn is one input of the
#: assistant's long-lived run, the unit ``max_steps`` counts per (M07 rule 2). The minimal engine
#: answers a call past either number with ``assistant.turn_budget_reached`` and does not make it,
#: so a model that keeps changing and re-testing on a failure it cannot see ends its turn and asks.
TURN_DRAFT_EDIT_BUDGET = 8
TURN_TEST_RUN_BUDGET = 3
#: The calls ``TURN_DRAFT_EDIT_BUDGET`` counts: every draft edit of an agent or a workflow graph
#: (which of a turn's edits count is the M15 contract's rule, amendment 2026-11-28, #637).
TURN_DRAFT_EDIT_TOOLS: frozenset[str] = frozenset(
    {
        "agents.update_draft",
        "agents.add_tool",
        "agents.remove_tool",
        "workflows.add_node",
        "workflows.update_node",
        "workflows.remove_node",
        "workflows.connect_nodes",
        "workflows.disconnect",
        "workflows.set_mapping",
    }
)
#: The calls ``TURN_TEST_RUN_BUDGET`` counts, each only **without** ``action_id``: the call that
#: asks for a test run. The call carrying out an approved action is that same test run.
TURN_TEST_RUN_TOOLS: frozenset[str] = frozenset(
    {"agents.request_test_run", "workflows.request_test_run"}
)

# ---------------------------------------------------------------- section 2: status and modes


class NeedsProvider(BaseModel):
    """The tenant has no AI provider yet: the assistant's place shows M04's provider form (7.1)."""

    model_config = _MODEL

    state: Literal["needs_provider"] = "needs_provider"


class ModelCannotUseTools(BaseModel):
    """The tenant's default assistant model lacks tool calling in M04's catalogue (rule 2)."""

    model_config = _MODEL

    state: Literal["model_cannot_use_tools"] = "model_cannot_use_tools"
    model: ModelRef


class Ready(BaseModel):
    model_config = _MODEL

    state: Literal["ready"] = "ready"
    model: ModelRef


AssistantStatus = Annotated[
    NeedsProvider | ModelCannotUseTools | Ready, Field(discriminator="state")
]

#: Section 1 ``conversations.mode``. The phase 4 modes are in the literal so the type does not
#: change in phase 4; until then ``createAssistantConversation`` refuses them with
#: ``assistant.mode_unavailable``.
Mode = Literal[
    "onboarding", "build_agent", "change_agent", "explain", "build_workflow", "change_workflow"
]
PHASE_3_MODES: frozenset[str] = frozenset({"onboarding", "build_agent", "change_agent", "explain"})
PHASE_4_MODES: frozenset[str] = frozenset({"build_workflow", "change_workflow"})
#: Modes that act on a target (an agent, a workflow or a run), which must exist.
TARGETED_MODES: frozenset[str] = frozenset({"change_agent", "explain", "change_workflow"})

ConversationState = Literal["open", "closed"]


class Conversation(BaseModel):
    """Section 1 ``conversations``: one user's conversation and its long-lived assistant run."""

    model_config = _MODEL

    id: str = Field(min_length=1)  # asc_…
    user_id: str = Field(min_length=1)
    mode: Mode
    target_id: str | None = None
    run_id: str = Field(min_length=1)  # for the live log pane
    state: ConversationState
    created_at: AwareDatetime
    #: *Build and publish without asking* (amended 2026-11-27, OpenAgenticFramework#591): on for
    #: this conversation only, never outside ``BUILD_MODES`` and (OpenAgenticFramework#634, where it
    #: is *Change and publish without asking*) ``CHANGE_MODES``; ``build_without_asking_at`` is when
    #: its user turned it on. Wire: a reader on an older kernel refuses these as extra fields, so
    #: readers ship before any server emits them.
    build_without_asking: bool = False
    build_without_asking_at: AwareDatetime | None = None


class Accepted(BaseModel):
    """``sendAssistantMessage``: the message's sequence number, strictly increasing per
    conversation."""

    model_config = _MODEL

    seq: int = Field(ge=1, strict=True)


class Turn(BaseModel):
    """Section 1 ``turns``: one stored message in ADR 0001's neutral format, tool calls and their
    results included."""

    model_config = _MODEL

    id: str = Field(min_length=1)  # atn_…
    conversation_id: str = Field(min_length=1)
    seq: int = Field(ge=1, strict=True)
    run_id: str = Field(min_length=1)
    message: Message
    created_at: AwareDatetime


# ---------------------------------------------------------------- section 2: changes and undo


class ChangeIn(BaseModel):
    """``recordAssistantChange``'s request: a reference to the forward call only (ruling R19).
    **No reversing call**: the box cannot supply one, so an extra field is refused."""

    model_config = _MODEL

    request_id: str = Field(min_length=1)
    operation_id: str = Field(min_length=1)
    target_kind: str = Field(min_length=1)
    target_id: str = Field(min_length=1)
    revision_after: int = Field(ge=1, strict=True)


class ReversingCall(BaseModel):
    """The reversal M15 derives from the audited forward call through the undo table (rule 7,
    R19), made with ``If-Match: if_match`` under the on-behalf-of undo context (R32)."""

    model_config = _MODEL

    operation_id: str = Field(min_length=1)
    target_kind: str = Field(min_length=1)
    target_id: str = Field(min_length=1)
    body: dict[str, Any] = Field(default_factory=dict)
    if_match: int = Field(ge=1, strict=True)  # the change's revision_after


ChangeState = Literal["applied", "undone", "superseded"]


class Change(BaseModel):
    """Section 1 ``changes``: one row of the undo log."""

    model_config = _MODEL

    id: str = Field(min_length=1)  # ach_…
    conversation_id: str = Field(min_length=1)
    request_id: str = Field(min_length=1)
    operation_id: str = Field(min_length=1)
    target_kind: str = Field(min_length=1)
    target_id: str = Field(min_length=1)
    revision_after: int = Field(ge=1, strict=True)
    reversing_call: ReversingCall | None  # null when not undoable
    state: ChangeState
    undoable: bool  # now: a reversal exists, the change is applied and its target unchanged
    created_at: AwareDatetime


# ---------------------------------------------------------------- section 2: onboarding


#: Which builder an onboarding suggestion's request goes to (amended 2026-11-27,
#: OpenAgenticFramework#569).
SuggestionKind = Literal["agent", "workflow"]


class OnboardingSuggestion(BaseModel):
    """Section 3 *The onboarding suggestion* (amended 2026-11-27, OpenAgenticFramework#569): the one
    thing to build first, made from the person's answers by the model and sent with the final
    ``onboarding.save_profile``. Home offers it with **Build this**, which opens the ``kind``'s
    builder and sends ``request`` as the conversation's first message."""

    model_config = _MODEL

    kind: SuggestionKind
    title: str = Field(min_length=1, max_length=120)
    request: str = Field(min_length=1, max_length=2000)

    @model_validator(mode="after")
    def _not_blank(self) -> Self:
        # A title or request of spaces passes the length bound and gives Home nothing to show or
        # send: refused like any other wrong shape (``request.validation``).
        if not self.title.strip() or not self.request.strip():
            raise ValueError("a suggestion's title and request must say something")
        return self


class OnboardingProfile(BaseModel):
    """Section 1 ``onboarding_profiles``, per (tenant, user) (open question 3). ``suggestion`` is
    null until a save carries one (amended 2026-11-27, OpenAgenticFramework#569)."""

    model_config = _MODEL

    user_id: str = Field(min_length=1)
    user_type: str | None = None
    technical_level: str | None = None
    goals: str | None = None
    completed: bool = False
    skipped: bool = False
    questions_asked: int = Field(default=0, ge=0, le=MAX_ONBOARDING_QUESTIONS)
    suggestion: OnboardingSuggestion | None = None


class OnboardingProfileIn(BaseModel):
    """``saveOnboardingProfile``'s request. ``question_asked`` is additive (Gaps 7): the onboarding
    tool's ``onboarding.ask`` sets it, which counts one question and refuses a sixth with
    ``assistant.onboarding_question_limit``, writing nothing.

    ``suggestion`` (amended 2026-11-27, OpenAgenticFramework#569) replaces the kept one when sent,
    and ``null`` clears it; a save without the field leaves it. It is not an answer: on its own it
    does not complete the wizard. A save with ``skipped: true`` clears it."""

    model_config = _MODEL

    user_type: str | None = Field(default=None, max_length=200)
    technical_level: str | None = Field(default=None, max_length=200)
    goals: str | None = Field(default=None, max_length=2000)
    skipped: bool | None = None
    question_asked: bool = False
    suggestion: OnboardingSuggestion | None = None


# ---------------------------------------------------------------- section 2: the interface


#: The two build modes (2026-11-28, OpenAgenticFramework#628), as ``Assistant.build_mode`` answers.
BuildMode = Literal["build_agent", "build_workflow"]


class Assistant(Protocol):
    """Section 2, verbatim. The in-process implementation, the HTTP adapter and ``FakeAssistant``
    share it.

    | Operation | Callers | Credential kinds |
    |---|---|---|
    | ``status``, ``start_conversation``, ``send_message``, ``list_turns``, ``undo``,
      ``get_profile``, ``save_profile`` | ``oaf-api`` (behind the public endpoints) | session |
    | ``append_turns``, ``record_change``, ``save_profile`` (from the onboarding tool) | the
      assistant's box, through the public endpoints | run (the assistant's own run only) |

    ``list_turns`` also admits the conversation's own run (section 3, ``listAssistantTurns``).
    """

    async def status(self, ctx: TenantContext) -> AssistantStatus:
        """needs_provider | model_cannot_use_tools(model) | ready(model) — what the assistant's
        place shows (6.7)."""
        ...

    async def start_conversation(
        self, ctx: TenantContext, mode: Mode, target: str | None
    ) -> Conversation:
        """Open a conversation and its long-lived assistant run; refuses unless status is ready."""
        ...

    async def send_message(self, ctx: TenantContext, conversation_id: str, text: str) -> Accepted:
        """Queue the user's message as the run's next input; returns its sequence number."""
        ...

    async def list_turns(
        self, ctx: TenantContext, conversation_id: str, params: PageParams
    ) -> Page[Turn]:
        """The conversation, tool calls included."""
        ...

    async def append_turns(
        self, ctx: TenantContext, conversation_id: str, run_id: str, turns: list[Message]
    ) -> None:
        """Memory writes from the assistant's own run (memory binding 'assistant_conversation',
        see M07)."""
        ...

    async def record_change(
        self, ctx: TenantContext, conversation_id: str, change: ChangeIn
    ) -> Change:
        """Called by the assistant's tools after each successful change, with the forward call's
        reference only (`request_id`, operationId, target, revision after). M15 reads that call's
        audit entry with `M13.query_audit` under the run's credential, refuses unless it was made
        by this run with source `assistant`, and derives the reversing call itself from the undo
        table (ruling R19)."""
        ...

    async def undo(self, ctx: TenantContext, change_id: str) -> Change:
        """Requested by the conversation's user; makes the derived reversing call under
        M01.on_behalf_of_undo_context — the assistant's on-behalf-of scope narrowed to that one
        operation on that one target (rulings R19, R32) — only for a change the assistant made
        (undo table), while the target's revision is unchanged."""
        ...

    async def get_profile(self, ctx: TenantContext) -> OnboardingProfile: ...

    async def get_settings(self, ctx: TenantContext) -> "AssistantSettings":
        """The workspace's assistant settings (amended 2026-11-27, OpenAgenticFramework#572)."""
        ...

    async def update_settings(
        self, ctx: TenantContext, settings: "AssistantSettingsIn"
    ) -> "AssistantSettings":
        """Admin+, session only (``assistant.settings.manage``); every change of the value is
        audited as ``assistant.settings.updated``, a write of the same value records nothing."""
        ...

    async def update_conversation_settings(
        self, ctx: TenantContext, conversation_id: str, settings: "ConversationSettingsIn"
    ) -> Conversation:
        """*Build and publish without asking* (amended 2026-11-27, OpenAgenticFramework#591): the
        conversation's own user only, session only, builder+ (``assistant.build_settings``), in a
        ``build_agent`` / ``build_workflow`` conversation only
        (``assistant.build_switch_unavailable`` otherwise). Every change is audited as
        ``assistant.conversation.settings_updated``; a write of the value it already has records
        nothing.

        Amended 2026-11-28, OpenAgenticFramework#634: also admitted in a ``change_agent`` /
        ``change_workflow`` conversation, where it is *Change and publish without asking*; turning
        it on there also needs ``agent.publish`` / ``workflow.publish`` on the conversation's
        target (``auth.forbidden`` otherwise), and the audit's ``after`` adds ``mode`` and
        ``target_id``."""
        ...

    async def save_profile(
        self, ctx: TenantContext, profile: OnboardingProfileIn
    ) -> OnboardingProfile:
        """Kept on the user's profile and used to tune later screens (6.7)."""
        ...

    async def build_mode(self, ctx: TenantContext) -> "BuildMode | None":
        """The build mode of the conversation whose run is the credential in scope (2026-11-28,
        OpenAgenticFramework#628): ``"build_agent"`` or ``"build_workflow"``, else ``None`` (any
        other mode, a run that is no conversation's, any other credential), never an error. The run
        is the credential's own, never an argument, and nothing else of the conversation is read.
        Callers: ``oaf-api``'s M08 ``createWorkflow``, in process, alone (M08 point 4: a
        workflow-build conversation creates its own target once)."""
        ...

    async def get_assistant_definition(
        self, ctx: TenantContext, run_id: str
    ) -> "AssistantDefinition":
        """The frozen definition of the assistant run ``run_id`` (amended 2026-11-20, glue#377),
        for M9 at every claim of that run, before ``M10.start_box``, where an agent run's claim
        reads ``M06.get_frozen``. Nothing here is read from a live tenant row: the prompt, the
        tools and the memory binding are shipped with M15's code (section 1), and the provider is
        the ``RunScope.providers`` entry M9 recorded at run start (ruling R22), never a fresh read
        of M04's tenant default -- a conversation's run is long-lived, and a default changed under
        it would otherwise move its provider mid-run.

        Kinds: run -- that assistant run's own credential only. Another run's credential, another
        assistant run's included, is ``auth.forbidden``: the ``run_id`` is checked against the
        forwarded credential's own run before the definition is built. A run that is not an
        assistant run is ``assistant.not_assistant_run``. Callers: oaf-orchestrator (M9) alone.
        It is an internal call M9 makes, never an operation the assistant's box may call: it is on
        no public path and is not in the run's ``allowed_operations``, so
        ``ASSISTANT_ALLOWED_OPERATIONS == ops(ASSISTANT_TOOLS) | {recordAssistantChange,
        appendAssistantTurns, listAssistantTurns}`` (section 3, rulings R12 and R20) is unchanged
        by it."""
        ...


# ---------------------------------------------------------------- the run's operations and tools

#: R12, R20: exactly the public operations the assistant's tools wrap, plus its memory
#: operations and ``recordAssistantChange``. M9 records this set as the assistant run's
#: ``allowed_operations``. It never holds ``deleteAgent`` (reachable only through the undo
#: context, R32), ``createConnection``, ``deleteConnection``, an answer to a pending action,
#: ``stopAgent`` or ``stopWorkflow``. ``startWorkflowTriggers`` / ``stopWorkflowTriggers``
#: (OpenAgenticFramework#656) turn a published workflow's triggers on or off, never the workflow,
#: and only through their card. The
#: run's own ``appendRunEvents`` and ``listRunInputs`` come from the ordinary
#: ``own_run`` scope, not from this list.
ASSISTANT_ALLOWED_OPERATIONS: frozenset[str] = frozenset(
    {
        # M06
        "listAgents",
        "getAgent",
        "createAgent",
        "updateAgentDraft",
        "acquireAgentLock",
        "renewAgentLock",
        "releaseAgentLock",
        "getAgentVersion",
        "startAgentTestRun",
        "publishAgent",
        # M05
        "listTools",
        "getTool",
        "getToolVersion",
        "listConnections",
        "listConnectionKinds",
        # M09
        "createPendingAction",
        "getPendingAction",
        "getRun",
        "listRuns",
        "listRunEvents",
        # M15
        "appendAssistantTurns",
        "listAssistantTurns",
        "recordAssistantChange",
        "saveOnboardingProfile",
        # M08, phase 4 (P4S-34): the workflow tools' operations
        "createWorkflow",
        "getWorkflow",
        "updateWorkflowDraft",
        "acquireWorkflowLock",
        "renewWorkflowLock",
        "releaseWorkflowLock",
        "previewExpression",
        "checkExpression",
        "listNodeKinds",
        "startWorkflowTestRun",
        "publishWorkflow",
        # M08, OpenAgenticFramework#743: recipes.find
        "listRecipes",
        # M08, OpenAgenticFramework#656: workflows.request_triggers.start / .stop
        "startWorkflowTriggers",
        "stopWorkflowTriggers",
        # M05, web APIs (OpenAgenticFramework#598): the catalogue tools' operations
        "listApiCatalogue",
        "getApiCatalogueEntry",
        "importApiFromCatalogue",
        # M04, OpenAgenticFramework#653: providers.list_models and its step
        "listModels",
        "listProviders",
    }
)

#: The memory binding's operations (``assistant_conversation``): the engine calls them, no tool.
MEMORY_OPERATIONS: frozenset[str] = frozenset({"appendAssistantTurns", "listAssistantTurns"})

#: Section 3's phase 3 tool names, exactly.
SECTION_3_TOOLS: frozenset[str] = frozenset(
    {
        "agents.list",
        "agents.get",
        "agents.create",
        "agents.update_draft",
        "agents.add_tool",
        "agents.remove_tool",
        "agents.lock",
        "tools.find",
        "tools.describe",
        "connections.list",
        "connections.request_setup",
        "agents.request_test_run",
        "agents.request_publish",
        "runs.get",
        "runs.events",
        "onboarding.ask",
        "onboarding.save_profile",
        "assistant.record_change",
        # OpenAgenticFramework#653: ``MODEL_PACKAGE_TOOLS``
        "providers.list_models",
    }
)

#: The steps of section 3's tools that make a second public call (point 1 of the module
#: docstring): ``<tool>.<step>``.
TOOL_STEPS: frozenset[str] = frozenset(
    {
        "agents.lock.renew",
        "agents.lock.release",
        "agents.get.version",
        "tools.describe.version",
        "connections.list.kinds",
        "runs.get.list",
        "connections.request_setup.status",
        "agents.request_test_run.status",
        "agents.request_test_run.confirmed",
        "agents.request_publish.status",
        "agents.request_publish.confirmed",
        "providers.list_models.providers",
    }
)

#: Each phase 3 tool (and tool step) -> the one public operation it wraps (rule 1). The request
#: tools create a pending action (rule 5): ``connections.request_setup`` a ``form`` naming the
#: connection kind (Gaps 7), the other two an ``assistant_change`` confirming the operation, the
#: agent and its revision; each ``.status`` step reads its pending action back, and only the
#: ``.confirmed`` step, after the approval, makes the call, with
#: ``approved_action_id``. ``assistant.record_change`` is called by every changing tool, not by
#: the model.
ASSISTANT_TOOLS: dict[str, str] = {
    "agents.list": "listAgents",
    "agents.get": "getAgent",
    "agents.get.version": "getAgentVersion",
    "agents.create": "createAgent",
    "agents.update_draft": "updateAgentDraft",
    "agents.add_tool": "updateAgentDraft",
    "agents.remove_tool": "updateAgentDraft",
    "agents.lock": "acquireAgentLock",
    "agents.lock.renew": "renewAgentLock",
    "agents.lock.release": "releaseAgentLock",
    "tools.find": "listTools",
    "tools.describe": "getTool",
    "tools.describe.version": "getToolVersion",
    "connections.list": "listConnections",
    "connections.list.kinds": "listConnectionKinds",
    "connections.request_setup": "createPendingAction",
    "connections.request_setup.status": "getPendingAction",
    "agents.request_test_run": "createPendingAction",
    "agents.request_test_run.status": "getPendingAction",
    "agents.request_test_run.confirmed": "startAgentTestRun",
    "agents.request_publish": "createPendingAction",
    "agents.request_publish.status": "getPendingAction",
    "agents.request_publish.confirmed": "publishAgent",
    "runs.get": "getRun",
    "runs.get.list": "listRuns",
    "runs.events": "listRunEvents",
    "onboarding.ask": "saveOnboardingProfile",
    "onboarding.save_profile": "saveOnboardingProfile",
    "assistant.record_change": "recordAssistantChange",
}

#: Phase 4 (P4S-34): each workflow tool and tool step -> the one public operation it wraps. The
#: six editing tools each send the whole changed ``graph`` to ``updateWorkflowDraft`` with
#: ``If-Match``; the request tools go through the confirmation gate as the agent ones do.
WORKFLOW_TOOLS: dict[str, str] = {
    "workflows.create": "createWorkflow",
    "workflows.get": "getWorkflow",
    "workflows.add_node": "updateWorkflowDraft",
    "workflows.update_node": "updateWorkflowDraft",
    "workflows.remove_node": "updateWorkflowDraft",
    "workflows.connect_nodes": "updateWorkflowDraft",
    "workflows.disconnect": "updateWorkflowDraft",
    "workflows.set_mapping": "updateWorkflowDraft",
    "workflows.check_expression": "previewExpression",
    "workflows.check_expression.check": "checkExpression",
    "node_kinds.list": "listNodeKinds",
    "workflows.lock": "acquireWorkflowLock",
    "workflows.lock.renew": "renewWorkflowLock",
    "workflows.lock.release": "releaseWorkflowLock",
    "workflows.request_test_run": "createPendingAction",
    "workflows.request_test_run.status": "getPendingAction",
    "workflows.request_test_run.confirmed": "startWorkflowTestRun",
    "workflows.request_publish": "createPendingAction",
    "workflows.request_publish.status": "getPendingAction",
    "workflows.request_publish.confirmed": "publishWorkflow",
    # OpenAgenticFramework#656 (item 4): start or stop a published workflow's triggers, through
    # an ``assistant_change`` card confirming ``startWorkflowTriggers`` or
    # ``stopWorkflowTriggers`` (M08 ``TRIGGERS_OPERATIONS``) at the draft revision **and the
    # published version**: call 1 reads the live version, names it on the card and binds it as
    # ``confirms.request_digest`` = M08 ``triggers_request_digest(version)`` (required). Input:
    # ``workflow_id``, ``enabled`` and, on call 2, ``action_id``; call 2 sends that version and
    # makes the call its card confirms (``.start`` or ``.stop``), refusing a card of the other
    # one; a publish in between is ``workflow.live_version_changed`` and needs a new card.
    "workflows.request_triggers": "createPendingAction",
    "workflows.request_triggers.status": "getPendingAction",
    "workflows.request_triggers.start": "startWorkflowTriggers",
    "workflows.request_triggers.stop": "stopWorkflowTriggers",
    # OpenAgenticFramework#743: search the recipe catalogue (``oaf_kernel.workflows.recipes``)
    # with a task in plain words. A read of installation data, as ``node_kinds.list`` is.
    "recipes.find": "listRecipes",
}
ASSISTANT_TOOLS.update(WORKFLOW_TOOLS)

#: Web APIs (amended 2026-11-27, OpenAgenticFramework#598, part B): each tool and tool step ->
#: the one public operation it wraps. ``tools.find`` keeps its entry in ``ASSISTANT_TOOLS``
#: (``listTools``, now always with ``with_general = true``) and gains the step
#: ``tools.find.catalogue``, which sends ``listApiCatalogue`` with the same words in the same tool
#: call. ``apis.request_add`` follows the two-call protocol of the other request tools: call 1
#: creates an ``assistant_change`` confirming ``importApiFromCatalogue`` on target kind
#: ``api_catalogue_entry`` (M09 ``CATALOGUE_TARGET_KIND``), ``.status`` reads it back, and only
#: ``.confirmed``, after the approval, imports with ``approved_action_id``. Joined to
#: ``ASSISTANT_TOOLS`` below (point 6 of the module docstring).
API_TOOLS: dict[str, str] = {
    "tools.find.catalogue": "listApiCatalogue",
    "apis.describe": "getApiCatalogueEntry",
    "apis.request_add": "createPendingAction",
    "apis.request_add.status": "getPendingAction",
    "apis.request_add.confirmed": "importApiFromCatalogue",
}
ASSISTANT_TOOLS.update(API_TOOLS)

#: The web API tools the ``oaf/assistant`` package's manifest declares (each has a pin, as every
#: tool of ``ASSISTANT_PACKAGE_TOOLS`` does). ``tools.find`` is already one of them.
API_PACKAGE_TOOLS: frozenset[str] = frozenset({"apis.describe", "apis.request_add"})

#: The web API tool steps: part of their tool, with no pin of their own (as ``TOOL_STEPS``).
API_TOOL_STEPS: frozenset[str] = frozenset(
    {"tools.find.catalogue", "apis.request_add.status", "apis.request_add.confirmed"}
)

#: The operations the web API tools add to the run's ``allowed_operations`` (*Contract shape*
#: point 8). ``createPendingAction`` and ``getPendingAction`` are the shared gate of every request
#: tool and are already there.
API_OPERATIONS: frozenset[str] = frozenset(
    {"listApiCatalogue", "getApiCatalogueEntry", "importApiFromCatalogue"}
)

#: ``apis.request_add`` joins ``ASSISTANT_REQUEST_TOOLS`` and ``ASSISTANT_DRAFT_TOOLS`` (part B
#: rule 4): its card is the approval, so it may carry ``approval_off`` and
#: ``safe_after_untrusted`` like the other request tools. Adding an API changes the workspace's
#: tool list, not a draft, so the card stays raised by default; only the workspace's *Act without
#: asking* or a build conversation's first-build waiver (M09) answers it.
API_REQUEST_TOOLS: frozenset[str] = frozenset({"apis.request_add"})

#: The model list (amended 2026-11-28, OpenAgenticFramework#653): the read tool and its one step
#: -> the public operation each wraps. Joined to ``ASSISTANT_TOOLS`` below, and the two names to
#: ``SECTION_3_TOOLS`` and ``TOOL_STEPS``, after ``oaf-box`` shipped the tool: M15 pins every listed
#: tool in the box's package and refuses a package that lacks one.
MODEL_TOOLS: dict[str, str] = {
    "providers.list_models": "listModels",
    "providers.list_models.providers": "listProviders",
}
ASSISTANT_TOOLS.update(MODEL_TOOLS)

#: The model list tools the ``oaf/assistant`` package's manifest declares. A read: it takes no
#: ``tool_settings`` entry, so it is in neither ``ASSISTANT_DRAFT_TOOLS`` nor a request set.
MODEL_PACKAGE_TOOLS: frozenset[str] = frozenset({"providers.list_models"})

#: The model list's operations, which join the run's ``allowed_operations`` with the tools.
MODEL_OPERATIONS: frozenset[str] = frozenset(MODEL_TOOLS.values())

#: P4S-34: the one M08 operation several workflow tools share, and the tools that share it. Every
#: other M08 operation is wrapped by exactly one tool or step. Worker ruling (oaf-kernel#33): the
#: rule is read over M08's operations; the M09 confirmation gate (``createPendingAction``,
#: ``getPendingAction``) is shared by every request tool, as in phase 3, and is not an exception.
SHARED_WORKFLOW_OPERATION = "updateWorkflowDraft"
WORKFLOW_EDITING_TOOLS: frozenset[str] = frozenset(
    {
        "workflows.add_node",
        "workflows.update_node",
        "workflows.remove_node",
        "workflows.connect_nodes",
        "workflows.disconnect",
        "workflows.set_mapping",
    }
)
#: M08's public operations the assistant calls (section 1).
M08_OPERATIONS: frozenset[str] = frozenset(
    {
        "createWorkflow",
        "getWorkflow",
        "updateWorkflowDraft",
        "acquireWorkflowLock",
        "renewWorkflowLock",
        "releaseWorkflowLock",
        "previewExpression",
        "checkExpression",
        "listNodeKinds",
        "startWorkflowTestRun",
        "publishWorkflow",
        "startWorkflowTriggers",
        "stopWorkflowTriggers",
        "listRecipes",
    }
)

#: Section 3's phase 4 tool names (P4S-34, with ``workflows.lock``), wrapped in ``WORKFLOW_TOOLS``.
PHASE_4_TOOLS: frozenset[str] = frozenset(
    {
        "workflows.lock",
        "workflows.create",
        "workflows.get",
        "workflows.add_node",
        "workflows.update_node",
        "workflows.remove_node",
        "workflows.connect_nodes",
        "workflows.disconnect",
        "workflows.set_mapping",
        "workflows.check_expression",
        "node_kinds.list",
        "workflows.request_test_run",
        "workflows.request_publish",
        "workflows.request_triggers",
        "recipes.find",
    }
)

# ---------------------------------------------------------------- section 3: actions

ACTIONS: tuple[ActionSpec, ...] = (
    # getAssistantStatus, getOnboardingProfile, listAssistantConversations,
    # getAssistantConversation, listAssistantTurns, listAssistantChanges: the owner, or an admin
    # for a conversation, evaluated in M15; a run for its own conversation's turns.
    ActionSpec(name="assistant.read", min_role="viewer", reads_only=True, run_scope="own_run"),
    # createAssistantConversation, sendAssistantMessage: what the run then does is capped by the
    # user's role (R12).
    ActionSpec(name="assistant.converse", min_role="viewer"),
    # saveOnboardingProfile: the user, or the onboarding tool in the user's own run.
    ActionSpec(name="assistant.profile", min_role="viewer", run_scope="own_run"),
    # appendAssistantTurns, recordAssistantChange: the conversation's own run only.
    ActionSpec(name="assistant.record", min_role="viewer", run_scope="own_run"),
    # undoAssistantChange: the conversation's user only, evaluated in M15; the reversal itself is
    # evaluated under the undo context (R32).
    ActionSpec(name="assistant.undo", min_role="viewer"),
    # updateAssistantSettings (amended 2026-11-27, OpenAgenticFramework#572): admin+, session only
    # (the route refuses every other kind), and ``run_scope = "none"`` so M1 refuses every run
    # credential at step 1 -- a second fence beside its absence from ASSISTANT_ALLOWED_OPERATIONS.
    ActionSpec(name="assistant.settings.manage", min_role="admin"),
    # updateAssistantConversationSettings (amended 2026-11-27, OpenAgenticFramework#591): the
    # conversation's own user, builder+, session only; ``run_scope = "none"`` refuses every run at
    # M1 step 1, beside its absence from ASSISTANT_ALLOWED_OPERATIONS.
    ActionSpec(name="assistant.build_settings", min_role="builder"),
)

#: The action ``updateAssistantConversationSettings`` asks (section 3 *A first build*).
BUILD_SETTINGS_ACTION = "assistant.build_settings"

#: The modes that are a first build, the only ones with a ``build_waiver`` and a per-build switch.
BUILD_MODES: frozenset[str] = frozenset({"build_agent", "build_workflow"})

#: The modes that change an existing target, where the same switch is *Change and publish without
#: asking* and the definition carries a ``change_waiver`` while it is on (OpenAgenticFramework#634).
CHANGE_MODES: frozenset[str] = frozenset({"change_agent", "change_workflow"})

#: The action ``updateAssistantSettings`` asks (section 3 *Acting without asking*).
SETTINGS_MANAGE_ACTION = "assistant.settings.manage"


class ActWithoutAsking(BaseModel):
    """The workspace's *act without asking* setting while it is on (amended 2026-11-27,
    OpenAgenticFramework#572): who turned it on and when. M9 decides what it waives."""

    model_config = _MODEL

    enabled_by: str = Field(min_length=1)
    enabled_at: AwareDatetime
    #: The agents and workflows this conversation's run created, plus its own target: the only
    #: targets whose publish or test run the setting answers (review round 1 of glue#575).
    targets: list[str] = Field(default_factory=list)


class BuildWaiver(BaseModel):
    """A build conversation's facts for M9 (amended 2026-11-27, OpenAgenticFramework#591): M15
    states them, M9 decides what they waive.

    ``owner`` is the conversation's user, the person the waived answers are stored in the name of.
    ``created`` are the agents and workflows this conversation's run created (its recorded
    ``createAgent`` / ``createWorkflow`` changes) and nothing else -- never a target it was handed.
    ``unpublished`` is the part of ``created`` that has never been published, as the owning module
    answers it; a target whose state could not be read is left out. ``without_asking_at`` is when
    the per-build switch was turned on, ``None`` while it is off."""

    model_config = _MODEL

    owner: str = Field(min_length=1)
    created: list[str] = Field(default_factory=list)
    unpublished: list[str] = Field(default_factory=list)
    without_asking_at: AwareDatetime | None = None

    @model_validator(mode="after")
    def _unpublished_is_within_created(self) -> Self:
        """A never-published target the conversation did not create is not a first-build target,
        so a waiver naming one does not describe a build."""
        stray = set(self.unpublished) - set(self.created)
        if stray:
            raise ValueError(f"unpublished names targets outside created: {sorted(stray)}")
        return self


class ChangeWaiver(BaseModel):
    """A change conversation's switch while it is on (amended 2026-11-28,
    OpenAgenticFramework#634): M15 states it, M9 decides what it waives.

    ``owner`` is the conversation's user, still builder+ and still allowed to publish the target.
    ``target_kind`` / ``target_id`` are the conversation's own target and nothing else (``agent``
    for ``change_agent``, ``workflow`` for ``change_workflow``). ``without_asking_at`` is when the
    switch was turned on; a waiver exists only while it is on, so it is never ``None``."""

    model_config = _MODEL

    owner: str = Field(pattern=r"^usr_.+")
    target_kind: Literal["agent", "workflow"]
    target_id: str = Field(min_length=1)
    without_asking_at: AwareDatetime

    @model_validator(mode="after")
    def _target_id_is_of_its_kind(self) -> Self:
        """An agent operation must never be waived for a workflow id, nor the reverse."""
        prefix = "agt_" if self.target_kind == "agent" else "wf_"
        if not self.target_id.startswith(prefix):
            raise ValueError(f"a {self.target_kind} target is an {prefix}... id")
        return self


class ConversationSettingsIn(BaseModel):
    """``updateAssistantConversationSettings``'s body (OpenAgenticFramework#591)."""

    model_config = _MODEL

    build_without_asking: bool


class AssistantSettings(BaseModel):
    """``getAssistantSettings`` / ``updateAssistantSettings`` (OpenAgenticFramework#572). Off by
    default: a workspace with no row answers ``act_without_asking = false`` and no changer."""

    model_config = _MODEL

    act_without_asking: bool = False
    changed_by: str | None = None
    changed_at: AwareDatetime | None = None
    #: When it switches itself off: the turn-on ``changed_at`` + ``ACT_WITHOUT_ASKING_LIFETIME``.
    #: Set only while it is effectively on (amended 2026-12-02, OpenAgenticFramework#572).
    ends_at: AwareDatetime | None = None


#: How long *Act without asking* stays on once turned on (M15 section 3 *It switches itself off
#: after 24 hours*, owner decision 2026-12-02, OpenAgenticFramework#572).
ACT_WITHOUT_ASKING_LIFETIME = timedelta(hours=24)


class AssistantSettingsIn(BaseModel):
    """``updateAssistantSettings``'s body: the one value an admin sets."""

    model_config = _MODEL

    act_without_asking: bool


# Section 3, *Secondary reads for an on-behalf-of run* (amended 2026-11-19, glue#357, glue#367):
# four of the workflow tools' operations are reads that ``workflow.read``'s
# ``run_scope = "pinned_child"`` refused to the assistant's ``run (on-behalf-of)``, even on the
# workflow it had just created. Each names its own read here, bound to the targets it may reach; M1
# admits exactly these for an on-behalf-of run only, with steps 2-4 for the on-behalf-of user (M01
# step 1). ``listWorkflows`` is not widened.
OPERATION_READS: tuple[OperationReads, ...] = (
    # ``workflows.get``: only a workflow this conversation's run created (a recorded
    # ``createWorkflow`` change) or the conversation's own ``change_workflow`` target.
    OperationReads(
        operation_id="getWorkflow", reads=frozenset({"workflow.read"}), bound_to="run_workflows"
    ),
    # ``node_kinds.list``: the installed catalogue, which reaches no workflow or agent.
    OperationReads(
        operation_id="listNodeKinds", reads=frozenset({"workflow.read"}), bound_to="catalogue"
    ),
    # ``recipes.find`` (OpenAgenticFramework#743): the recipe catalogue, shipped with the kernel
    # like the node kinds; it reaches no workflow, agent or other tenant data.
    OperationReads(
        operation_id="listRecipes", reads=frozenset({"workflow.read"}), bound_to="catalogue"
    ),
    # ``workflows.check_expression`` (glue#367): the source's workflow -- the workflow of the run
    # named by ``run_id``, or the one the pinned sample ``sample_id`` belongs to -- and only one in
    # ``run_workflows``. The run's items are then read through ``M09.get_step_items``, which M9
    # admits for this operation only and re-asks this row's bound ``workflow.read`` itself. A
    # missing or unresolved source is refused, never admitted targetless.
    OperationReads(
        operation_id="previewExpression",
        reads=frozenset({"workflow.read"}),
        bound_to="run_workflows",
    ),
    # ``workflows.check_expression.check`` (glue#367): a named source bound as for
    # ``previewExpression``; with only a ``scope_shape``, or no source, the read has no target and
    # reads no tenant row, which ``run_workflows`` admits for this operation alone
    # (``RUN_WORKFLOWS_TARGETLESS_OPERATIONS``, M01).
    OperationReads(
        operation_id="checkExpression", reads=frozenset({"workflow.read"}), bound_to="run_workflows"
    ),
)


# ------------------------------------------------------- section 2: the definition M9 reads
#
# Amended 2026-11-20, glue#377. ``DefinitionRef(kind="assistant")`` named a platform-shipped
# definition that no module offered, so the claim of an assistant run had nothing to build
# ``EngineRunSpec`` from. ``get_assistant_definition`` answers it, with what a claim needs and
# nothing more. No field is a credential: ``provider_ref`` names a provider and a model, and the
# key is fetched per request by the broker through ``M03.credential_for_broker_provider``.


#: The platform package that carries section 3's tools into the assistant's box (amended
#: 2026-11-20, oaf-orchestrator#6): a platform package like ``oaf/builtin``, publisher ``oaf``.
ASSISTANT_PACKAGE = "oaf/assistant"

#: The section 3 tools the package's manifest declares, so the ones ``tool_pins`` pins. A step
#: (``TOOL_STEPS`` and the workflow tools' steps) is part of its tool and has no pin of its own,
#: and ``assistant.record_change`` is called by every changing tool inside the package, never by
#: the model, so the manifest has no entry for it and it has no pin either.
ASSISTANT_PACKAGE_TOOLS: frozenset[str] = (SECTION_3_TOOLS | PHASE_4_TOOLS | API_PACKAGE_TOOLS) - {
    "assistant.record_change"
}

#: The package tools a stored ``oaf/assistant`` copy may lack (OpenAgenticFramework#743). Every
#: other package tool missing from the newest copy's manifest is ``platform.unavailable`` at the
#: first definition; one of these is left out of the run's pins instead, and the run is served
#: without it. ``recipes.find`` arrived in 0.6.0: an install whose box still carries an earlier copy
#: keeps starting conversations, and M15 serves those runs every recipe as prompt text.
#: ``workflows.update_node`` arrived in 0.21.8 for the same reason: without it here, an install
#: whose box still carries an earlier copy answers ``platform.unavailable`` at the first
#: definition and serves no conversation at all, so the assistant would stop until the box image
#: is upgraded. Left out of that run's pins instead, the assistant keeps working and edits a step
#: the old way, by removing it and adding it back.
OPTIONAL_PACKAGE_TOOLS: frozenset[str] = frozenset({"recipes.find", "workflows.update_node"})

#: The tools that only touch a **draft**, which is not live: editing one changes nothing a customer
#: sees, so these **may** carry ``approval_off`` and ``safe_after_untrusted`` in an assistant
#: definition's ``tool_settings`` (OpenAgenticFramework#456). *May*, not *do*: this type permits
#: the pair and no implementation is obliged to set either. Since 2026-11-27 the contract serves
#: both on every tool of the set (owner decision A, OpenAgenticFramework#571: a draft is never live,
#: and the test-run or publish card is the checkpoint), and the kernel's own M15 fake does too.
#:
#: **Publishing (amended 2026-11-26, OpenAgenticFramework#529).** ``agents.request_publish`` and
#: ``workflows.request_publish`` (``ASSISTANT_REQUEST_TOOLS``) are here (``safe_after_untrusted``
#: too since 2026-11-27, OpenAgenticFramework#548; see ``ASSISTANT_REQUEST_TOOLS``). Publishing is
#: the gate that matters and it keeps its approval -- the approval is the ``assistant_change``
#: pending action the two-call protocol creates, which is the one that shows the person what is
#: published. Call 1 only creates that request; call 2 reads it back and calls ``publishAgent`` /
#: ``publishWorkflow`` with ``approved_action_id``, which M06 and M08 refuse from a run without a
#: person's approval of that action, bound to the draft revision and ``content_hash`` it was
#: approved at and used once (M09 R14, ``consume_approved_action``). A per-call ``tool_approval`` in
#: front of either call is a second and a third prompt for the same decision, measured as three
#: approvals for one publish.
#:
#: **Test runs, the same way (amended 2026-11-26, OpenAgenticFramework#529).**
#: ``agents.request_test_run`` and ``workflows.request_test_run`` follow the same two-call protocol:
#: call 1 creates the "Run a test" ``assistant_change`` card, call 2 calls ``startAgentTestRun`` /
#: ``startWorkflowTestRun`` with ``approved_action_id``, which M06 and M08 refuse from a run without
#: a person's approval of that action at the draft revision and content hash it was approved at
#: (M08 also binds the request, so the test input the person saw). They are in
#: ``ASSISTANT_REQUEST_TOOLS`` with the publish tools, on the same terms.
#:
#: ``safe_after_untrusted`` was refused here until 2026-11-23, on the ground that a draft holds the
#: agent's ``prompt`` and ``guidelines``, so an injected draft edit could put words into an agent.
#: **That ground is real and only half of it is answered**, so both halves are written down here
#: rather than one of them being implied.
#:
#: *Answered, and only this:* **a publication cannot be confirmed against a revision other than the
#: one approved.** A publication approval's ``content_hash`` comes from M06's ``approval_view`` at
#: the revision the person answered for, and the confirm refuses with
#: ``pending_action.changed_since_approval`` when the hash no longer matches. That bounds what a
#: draft edit can achieve *through a publication*; it does not make draft editing safe in general,
#: and nothing here claims it does. A draft is still read by whatever else reads a draft.
#:
#: *Not answered:* an edit made **before** the person answers. What is measured is narrow and worth
#: stating as such: on a kept install a ``tool_approval`` reads ``change_diff NULL`` with a subject
#: of "Approve <tool>", and no module in the platform populates that field. So **the approval record
#: itself carries no rendering of the values.** Whether some surface shows a person the arguments by
#: another route is not something this contract knows or that I have checked -- so the honest claim
#: is that nothing *here* guarantees they are shown, not that they are certainly unseen. That gap is
#: OpenAgenticFramework#457, it is open, and this entry neither closes it nor measures it.
#:
#: **Workflows (amended 2026-11-26, OpenAgenticFramework#508).** The same rule reaches a workflow
#: draft: the six editing tools (``WORKFLOW_EDITING_TOOLS``) each send the changed ``graph`` to
#: ``updateWorkflowDraft`` and nothing else, and ``workflows.lock`` takes the draft's edit lock and
#: writes no content, exactly as ``agents.lock`` does. Not here, and for the reasons the agent
#: tools give: ``workflows.create`` (it makes a new workflow, as ``agents.create`` does, and stays
#: gated with it). ``workflows.request_test_run`` and ``workflows.request_publish`` were listed
#: here too; both are approved on their change card since OpenAgenticFramework#529, above.
#: Listed by name rather than derived from ``WORKFLOW_EDITING_TOOLS``, so a tool added to that
#: set is not exempted by the same edit that adds it.
#:
#: **One way the workflow half reaches further than the agent half, stated rather than implied.**
#: On an agent, ``tools``, ``approval_off`` and ``safe_after_untrusted`` are not the assistant's to
#: set. On a workflow they can be: a ``tool.call`` or ``output.webhook`` node's settings carry
#: ``approval_off`` and ``safe_after_untrusted``, ``workflows.add_node`` and
#: ``workflows.set_mapping`` write node settings, and ``workflows.remove_node`` can remove a
#: ``human.approval`` node. None of that goes
#: live without a person -- publication is bound to the approved revision, as above, and a test run
#: is its own approval -- and with ``safe_after_untrusted`` left off none of it happens unasked
#: after the run has read outside content. What remains is that a person approving a **test run**
#: is shown its input, not the graph it runs.
#:
#: **Onboarding (amended 2026-11-26, oaf-api#600).** ``onboarding.ask`` and
#: ``onboarding.save_profile`` are not draft tools, and they are here for the same reason the
#: draft tools are: neither changes anything anyone else sees. Both send ``saveOnboardingProfile``
#: and nothing else, which writes the on-behalf-of person's own profile (per tenant and user, read
#: by later screens for that person only) and counts a question. The wizard has no approve button,
#: so gated per call they left a new person's first conversation waiting on an approval nobody on
#: that screen could give. The name of this set is kept because two readers import it. Two
#: things this reaches that the sentence above does not say: the save that ends the wizard also
#: emits ``assistant.onboarding.completed``, a tenant event with no answers in it; and every
#: conversation pins every tool, so the exemption holds in a build conversation too, where it
#: still reaches only that person's own profile. ``safe_after_untrusted`` is permitted by the type
#: as for every tool here, and no reader sets it: after outside content these ask again.
ASSISTANT_DRAFT_TOOLS: frozenset[str] = frozenset(
    {
        "agents.update_draft",
        "agents.add_tool",
        "agents.remove_tool",
        "agents.lock",
        "workflows.add_node",
        # Added deliberately, not by riding on WORKFLOW_EDITING_TOOLS (see the note above): it
        # changes one node of a draft graph and nothing anyone else sees, which is the reason the
        # other editing tools are here. Gating it per call would leave the proper tool stricter
        # than the remove-and-add it replaces, which is not gated, so the graph would be no safer
        # and the assistant would rebuild every edge by hand to avoid a card.
        "workflows.update_node",
        "workflows.remove_node",
        "workflows.connect_nodes",
        "workflows.disconnect",
        "workflows.set_mapping",
        "workflows.lock",
        "onboarding.ask",
        "onboarding.save_profile",
        "agents.request_publish",
        "workflows.request_publish",
        "agents.request_test_run",
        "workflows.request_test_run",
        # OpenAgenticFramework#598, part B rule 4: its card is the approval (``API_REQUEST_TOOLS``).
        "apis.request_add",
        # OpenAgenticFramework#656: its card is the approval (``ASSISTANT_REQUEST_TOOLS``).
        "workflows.request_triggers",
    }
)

#: The request tools of ``ASSISTANT_DRAFT_TOOLS`` (OpenAgenticFramework#529): their approval is the
#: ``assistant_change`` card their two-call protocol creates, so they may carry ``approval_off``
#: and, since 2026-11-27 (OpenAgenticFramework#548), ``safe_after_untrusted``: after outside content
#: the card is still the decision -- call 1 only creates it, and call 2 only carries out what the
#: person approved, bound to the revision and content hash (and, for a workflow test run, the
#: request; an agent test run's input is checked by the box against the card). Measured before: a
#: workflow build that read its test run with ``runs.get`` asked per call again for the confirming
#: publish.
ASSISTANT_REQUEST_TOOLS: frozenset[str] = frozenset(
    {
        "agents.request_publish",
        "agents.request_test_run",
        "workflows.request_publish",
        "workflows.request_test_run",
        "apis.request_add",
        # OpenAgenticFramework#656: starting or stopping a published workflow's triggers changes
        # what is live, so it is never a draft edit; its ``assistant_change`` card (the
        # change-risk *triggers* row, #597) is the decision, and call 2 carries out only what was
        # approved, bound to the draft revision.
        "workflows.request_triggers",
    }
)

_IDENTITY_DIGEST = re.compile(r"sha256:[0-9a-f]{64}")


class AssistantDefinition(BaseModel):
    """``AssistantDefinition(prompt, platform_tools, tool_pins, tool_settings, memory_binding,
    limits, provider_ref)`` (``tool_pins`` amended 2026-11-20, oaf-orchestrator#6;
    ``tool_settings`` amended 2026-11-23, OpenAgenticFramework#456)."""

    model_config = _MODEL

    #: The platform-shipped system prompt of the conversation's mode, versioned with the platform.
    prompt: str = Field(min_length=1)
    #: The platform-provided tools and their steps (section 3), each with the public operation it
    #: wraps: entries of ``ASSISTANT_TOOLS``, never a tool outside it.
    platform_tools: dict[str, str]
    #: One pin per tool of ``platform_tools`` in ``ASSISTANT_PACKAGE_TOOLS``, each naming
    #: ``oaf/assistant`` at the version and identity digest of the installation's stored copy (one
    #: copy for all of them) and the tool's schema version in that copy's manifest. Resolved at the
    #: run's first definition and answered unchanged for that run afterwards. M9 records the
    #: ``PackagePin`` built from them as the run's ``RunPins.packages`` before ``M10.start_box``.
    tool_pins: list[ToolPin] = Field(min_length=1)
    #: The approval settings of the tools that have any, keyed by tool id (M05's
    #: ``ToolUseSetting``). **Absent or empty is every tool gated**, which is what it meant before
    #: this field existed. That is true of the value and **not of the wire**: an empty map is still
    #: serialised as ``"tool_settings": {}``, which a reader on an older kernel refuses as an extra
    #: field, so this must reach every reader before any server emits it. M9's one
    #: approval gate reads it when it resolves an assistant run's pins, in place of taking every pin
    #: bare; a tool with no entry keeps approval. Per tool, never a sweep: a blanket bypass for
    #: assistant calls was proposed and rejected once, and the rejection stands.
    tool_settings: dict[str, ToolUseSetting] = Field(default_factory=dict)
    #: ``assistant_conversation``, bound to this conversation's ``turns``.
    memory_binding: MemoryBinding
    #: The frozen run limits: steps, run time, spend and the idle pause of a long-lived run.
    limits: AgentLimits
    #: The ``RunScope.providers`` entry M9 recorded at run start and the model resolved then (R22).
    provider_ref: ModelRef
    #: The workspace's *act without asking* setting while on, else ``None`` (amended 2026-11-27,
    #: OpenAgenticFramework#572). **Read at every call, never frozen with the run**, so turning it
    #: off reaches a running conversation at its next call. It names no tool: M9 keeps its own list
    #: of what it waives. Wire: like ``tool_settings``, readers ship before any server emits it.
    act_without_asking: ActWithoutAsking | None = None
    #: A build conversation's facts (amended 2026-11-27, OpenAgenticFramework#591), else ``None``:
    #: present only in ``BUILD_MODES`` and while the conversation's user is still builder+. Read at
    #: every call, never frozen with the run. Wire: readers ship before any server emits it.
    build_waiver: BuildWaiver | None = None
    #: A change conversation's *Change and publish without asking* while it is on (amended
    #: 2026-11-28, OpenAgenticFramework#634), else ``None``: present only in ``CHANGE_MODES``, while
    #: the conversation's user is still builder+ and may still publish the target. Read at every
    #: call, never frozen with the run. Wire: readers ship before any server emits it.
    change_waiver: ChangeWaiver | None = None

    @model_validator(mode="after")
    def _tools_and_binding_are_the_assistants(self) -> Self:
        for tool, operation_id in self.platform_tools.items():
            if ASSISTANT_TOOLS.get(tool) != operation_id:
                raise ValueError(f"not a platform-provided tool of section 3: {tool!r}")
        if not self.platform_tools:
            raise ValueError("an assistant definition names its platform-provided tools")
        if self.memory_binding.kind != "assistant_conversation":
            raise ValueError("an assistant run's memory binding is assistant_conversation")
        self._pins_are_one_stored_assistant_package()
        self._settings_name_pinned_tools()
        return self

    def _settings_name_pinned_tools(self) -> None:
        """Every key of ``tool_settings`` is a tool this definition actually pins.

        Two refusals, because the prose alone would leave each one to every implementation of
        M15 to get right, and the first review round found the model permitting both of the things
        the prose forbids.

        **Not pinned**: a tool id that was meant to turn approval off somewhere and silently does
        nothing, which reads as applied and is not. A misspelling is the ordinary way to make one.

        **Not a draft tool**: the field exists because a draft is not live. The request tools are
        the exception (OpenAgenticFramework#529): the approval a person is shown the change in is
        the ``assistant_change`` their two-call protocol creates, which M06 and M08 require
        whatever the gate decides, so ``approval_off`` removes only the per-call prompts in front
        of it.

        ``safe_after_untrusted`` is not refused: on the request tools it was until 2026-11-27 and
        is now carried (OpenAgenticFramework#548, the card is the decision after outside content
        too); on the draft tools the type admits it since 2026-11-23 (OpenAgenticFramework#456)
        and no implementation sets it.
        """
        pinned = {pin.tool_id for pin in self.tool_pins}
        for tool_id in self.tool_settings:
            if tool_id not in pinned:
                raise ValueError(
                    f"tool_settings names {tool_id!r}, which this definition does not pin: "
                    "a setting that matches no pinned tool never reaches the gate, so remove it "
                    "or correct it to a draft tool this definition pins"
                )
            if tool_id not in ASSISTANT_DRAFT_TOOLS:
                raise ValueError(
                    f"tool_settings names {tool_id!r}: only the tools of ASSISTANT_DRAFT_TOOLS "
                    "may carry a setting at all, because a draft is not live (nor is a person's "
                    "own onboarding profile, nor a publication or test run, approved on its change "
                    "card). Remove this entry; creating and every other tool keep the "
                    "approval the gate gives them"
                )

    def _pins_are_one_stored_assistant_package(self) -> None:
        copies: set[tuple[str | None, str | None]] = set()
        pinned: list[str] = []
        for pin in self.tool_pins:
            if pin.package != ASSISTANT_PACKAGE:
                raise ValueError(f"an assistant tool pin names {ASSISTANT_PACKAGE}")
            if not pin.package_version:
                raise ValueError("an assistant tool pin names the stored copy's version")
            if pin.identity_digest is None or not _IDENTITY_DIGEST.fullmatch(pin.identity_digest):
                raise ValueError("an assistant tool pin names the stored copy's identity digest")
            copies.add((pin.package_version, pin.identity_digest))
            pinned.append(pin.tool_id)
        if len(copies) != 1:
            raise ValueError("an assistant run's tools are pinned to one stored copy")
        if len(set(pinned)) != len(pinned):
            raise ValueError("an assistant tool is pinned once")
        wanted = set(self.platform_tools) & ASSISTANT_PACKAGE_TOOLS
        if set(pinned) != wanted:
            raise ValueError("tool_pins pins exactly the package tools of platform_tools")

    @property
    def package_pin(self) -> tuple[str, str, str]:
        """``(package, version, identity_digest)`` of the one stored copy the pins name: what M9
        records as the run's ``PackagePin``."""
        pin = self.tool_pins[0]
        assert pin.package and pin.package_version and pin.identity_digest
        return pin.package, pin.package_version, pin.identity_digest


class GetAssistantDefinitionRequest(BaseModel):
    model_config = _MODEL

    run_id: str = Field(min_length=1)


class GetAssistantDefinitionResponse(BaseModel):
    model_config = _MODEL

    definition: AssistantDefinition


@contract(module="m15", major=1)
class AssistantInternalV1(Protocol):
    """M15's internal listener, ``/internal/m15/v1/...`` (ADR 0020; amended 2026-11-20,
    glue#377), served by ``oaf-api``, where M15's platform side runs.

    Caller ``orchestrator`` (the bare service name, ADR 0020 point 3) and no other; kind ``run``;
    not mutating; holds no secret. ``auth.forbidden`` is also what an unknown ``run_id`` answers:
    a run the credential does not own and a run id that does not exist are one code, so the call
    tells a caller nothing about runs it may not see.
    """

    @operation(
        callers=frozenset({"orchestrator"}),
        kinds=frozenset({"run"}),
        mutating=False,
        # platform.unavailable: no stored oaf/assistant copy to pin (oaf-orchestrator#6).
        errors=("assistant.not_assistant_run", "auth.forbidden", "platform.unavailable"),
        max_body_bytes=DEFAULT_MAX_BODY_BYTES,
        returns_secret=False,  # provider_ref names a provider and a model, never a key
    )
    async def get_assistant_definition(
        self, request: GetAssistantDefinitionRequest
    ) -> GetAssistantDefinitionResponse:
        """``Assistant.get_assistant_definition`` for the forwarded run credential: that
        assistant run's own definition only."""
        ...
