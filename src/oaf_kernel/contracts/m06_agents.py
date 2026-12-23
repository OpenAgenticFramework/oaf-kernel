# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""M06 Agents: the contract's section 2 types, the section 3 actions and the section 5 codes.

Source: the glue repository's ``docs/architecture/contracts/M06-agents.md``, section 1 (the
``agents`` and ``agent_versions`` field lists), section 2 (``AgentVersionRef``, ``FrozenAgent``,
``ApprovalView``, ``AgentDefinitions``, ``AgentTemplates``, ``Memory``, ``Knowledge`` and their
caller/credential table), section 3 and section 5. A change here is a design change: fix the
contract there first.

The thin slice (oaf-kernel#118) shipped ``AgentVersionRef``, ``FrozenAgent``, ``get_frozen`` and
``current_published`` and ``AgentsInternalV1``; P3-0c (oaf-kernel#28) completes section 2, switches
``AgentVersionRef`` to the kernel's ``DefinitionVersionRef`` with a compatible alias (P3S-20), adds
the Gaps 8 actions (P3S-3) and every section 5 code. ``FakeAgents``
(``oaf_kernel.fakes.m06_agents``) and ``M06AgentsSuite`` (``oaf_kernel.testing.m06_agents``) go
with them.

**Slices 3 and 4** (oaf-kernel#131; M06 *Threads in slices 3 and 4*, S30-1, S30-8) add the threads
subset: ``Thread``, ``ThreadMessage`` (with its per-thread ``seq``) and ``ConversationTurn``; the
``thread_key`` pattern (``check_thread_key``); ``ThreadsInternal`` with ``open_thread``,
``load_conversation`` and ``append_turns``, called by M9 only, and the same three on
``AgentsInternalV1``. ``FakeThreads`` and ``M06ThreadsSuite`` go with them, and stay: oaf-api's
slice service is held to them until P3-5 restores the full ``Memory``.

Three places where the contract text does not reach, and what this file does instead. Each is a
point for the contract to absorb rather than a liberty taken quietly:

1. **``AgentVersionRef`` is a frozen model, not a ``TypedDict``.** The contract writes
   ``AgentVersionRef = TypedDict  # {"agent_id": str, "version": int}``. Every other kernel
   contract type is a pydantic model, ``declared_operations`` resolves request and response models
   and nothing else, and a ref has to compare and hash by value for a pin set to mean anything.
   P3S-20 makes it the kernel's ``DefinitionVersionRef`` with ``kind="agent"``; the class
   docstring says how the old ``agent_id`` spelling keeps working.
2. **The pinned tools of a frozen definition carry M09's shared ``ToolPin``.** The contract says
   "pinned tools (``M05`` ``PinnedTool``s) with per-tool ``approval_off`` and
   ``safe_after_untrusted``", and the slice defers every M05 type. ``ToolPin`` is the kernel's
   existing shared pin, shaped by the phase 3 plan and already imported by M09 and M10, so
   ``PinnedAgentTool`` pairs it with the two flags M06 stores rather than inventing a second pin.
   When M05's types land, ``PinnedAgentTool.pin`` is the field that changes.
3. **The ``ActionSpec`` rows** follow P3S-3 (Gaps 8, the plan's list for P3-0c). Where that list
   names no role, the row takes the role design 6.1 gives the people who do it: a thread is
   appended and a note saved inside a run an operator may start (``operator``), knowledge is
   written by an ingestion a builder caused (``builder``), and a thread or a note is read by
   anyone who may see the agent (``viewer``).
"""

import ipaddress
import re
from collections.abc import AsyncIterator
from decimal import Decimal
from typing import TYPE_CHECKING, Annotated, Any, Literal, Protocol, Self

from pydantic import (
    AfterValidator,
    AliasChoices,
    AwareDatetime,
    BaseModel,
    ConfigDict,
    Field,
    model_validator,
)

from oaf_kernel.context import Actor, TenantContext
from oaf_kernel.contracts.m01_identity import ActionSpec, OperationReads, TargetRef
from oaf_kernel.definitions import DefinitionVersionRef, ToolPin
from oaf_kernel.errors import ApiError
from oaf_kernel.internal.contract import DEFAULT_MAX_BODY_BYTES, contract, operation
from oaf_kernel.providers.types import Message

__all__ = [
    "ChangeClass",
    "ChangedElement",
    "ClassifyChangeRequest",
    "ClassifyChangeResponse",
    "RollbackAgentRequest",
    "ACTIONS",
    "OPERATION_READS",
    "ERROR_CODES",
    "IDLE_PAUSE_DEFAULT_S",
    "LOAD_CONVERSATION_TURNS",
    "MAX_RUN_TIME_LONG_LIVED_DEFAULT_S",
    "MAX_RUN_TIME_ONE_SHOT_DEFAULT_S",
    "METADATA_HOST_NAMES",
    "RESERVED_HOST_SUFFIXES",
    "THREAD_KEY_PATTERN",
    "AgentConfiguration",
    "AgentDefinitionDoc",
    "AgentDefinitions",
    "AgentEngineSettings",
    "AgentExample",
    "AgentLimits",
    "AgentTemplates",
    "AgentVersionDoc",
    "AgentVersionRef",
    "AgentsInternalV1",
    "AppendTurnsRequest",
    "AppendTurnsResponse",
    "ApprovalView",
    "ApprovalViewRequest",
    "ApprovalViewResponse",
    "ChunkIn",
    "CompatibilityKind",
    "CompatibilityProblem",
    "ConversationTurn",
    "CurrentPublishedRequest",
    "CurrentPublishedResponse",
    "FrozenAgent",
    "GetFrozenRequest",
    "GetFrozenResponse",
    "GetTestSnapshotRequest",
    "GetTestSnapshotResponse",
    "IngestionOutcome",
    "Knowledge",
    "KnowledgeMode",
    "LimitName",
    "LoadConversationRequest",
    "LoadConversationResponse",
    "Memory",
    "MemorySettings",
    "Message",
    "ModelChoice",
    "ModelSettings",
    "NewerAgent",
    "Note",
    "NotesScope",
    "OpenThreadRequest",
    "OpenThreadResponse",
    "PinnedAgentTool",
    "PlatformRelease",
    "Referrer",
    "ReferrerKind",
    "SearchChunk",
    "SearchResult",
    "SourcePagesWithoutText",
    "TextOnlyReason",
    "Thread",
    "ThreadMessage",
    "ThreadsInternal",
    "ToolPin",
    "TurnRole",
    "check_allowed_host",
    "check_host_name",
    "HostGrant",
    "HostGrantCreate",
    "check_thread_key",
    "default_limits",
    "pinned_models",
]

_MODEL = ConfigDict(frozen=True, extra="forbid", hide_input_in_errors=True)

# Section 5, every row, with its status (P3-0c). The slice added the first eight and slices 3 and 4
# the thread rows; P3-0c completes the table.
ERROR_CODES: dict[str, int] = {
    "agent.not_found": 404,
    "agent.version_not_found": 404,
    "agent.host_grant_not_found": 404,  # OpenAgenticFramework#55: no grant for that host
    "agent.specialisation_not_found": 400,
    "agent.not_published": 409,
    "agent.published_read_only": 409,  # answered by no operation since OpenAgenticFramework#597
    "agent.change_needs_approval": 409,  # amended 2026-11-27, OpenAgenticFramework#597
    "agent.locked": 409,
    "agent.lock_not_held": 409,
    "agent.stale_draft": 412,
    "agent.referenced": 409,
    "agent.tests_failed": 409,
    "agent.model_lacks_capability": 400,
    "agent.setting_unsupported": 400,
    "agent.child_not_published": 409,
    "agent.knowledge_not_ready": 409,
    "agent.memory_off": 409,
    "agent.notes_off": 409,
    "agent.run_data_not_kept": 409,
    "agent.allowed_host_invalid": 400,
    "agent.confirmation_required": 403,
    "agent.template_conflict": 409,
    "agent.migration_refused": 409,  # amended 2026-12-10, OpenAgenticFramework#35
    "knowledge.set_not_found": 404,
    "knowledge.source_not_found": 404,
    "knowledge.set_immutable": 409,
    "knowledge.vector_model_mismatch": 400,
    "thread.not_found": 404,
    "thread.key_invalid": 400,
    "note.not_found": 404,
    "agent_test.not_found": 404,
    "agent_test.invalid_assertion": 400,
}

#: Section 1 ``knowledge_sets.mode`` (ADR 0005 rule 2): small knowledge goes in the prompt, large
#: knowledge is searched.
KnowledgeMode = Literal["prompt", "indexed"]

#: Section 1 ``agents``: notes are agent-wide by default, per-thread when the agent says so.
NotesScope = Literal["agent", "thread"]

#: The three limits of section 1 ``agents``, spelled as ``run.limit.reached`` carries them (M07
#: section 2's event table, M09 section 4). ``max_run_time`` is enforced by M09, which owns the
#: timed-out state; the engine reports it if it sees it first.
LimitName = Literal["max_steps", "max_spend", "max_run_time"]


class AgentVersionRef(DefinitionVersionRef):
    """One published version of one agent: the kernel's ``DefinitionVersionRef`` with
    ``kind="agent"`` (P3S-20, C86; point 1 of the module docstring).

    **The switch from** ``agent_id`` **to** ``id`` **keeps a compatible alias**, because
    ``oaf-api`` and ``oaf-orchestrator`` pin the thin slice's shape and talk to each other over
    M06's internal listener, where either side may run the older kernel:

    * **Python**: ``AgentVersionRef(agent_id=…, version=…)`` still constructs, and ``ref.agent_id``
      still reads (a property over ``id``). New code writes ``id`` and reads ``id``.
    * **The wire stays the slice's** ``{"agent_id": …, "version": …}``: ``kind`` is not dumped
      (it can only be ``"agent"``), and ``id`` is dumped as ``agent_id``. A dependent still on the
      older kernel validates with ``extra="forbid"``, so emitting ``id`` or ``kind`` would break it.
      Validation takes either spelling, so a stored or older document reads back unchanged.

    Moving the wire to ``{"kind", "id", "version"}`` is a later, separate change, once every
    dependent pins a kernel that reads both. ``isinstance(ref, DefinitionVersionRef)`` is true, so
    M09's ``to_definition_ref`` takes one directly.
    """

    model_config = ConfigDict(
        frozen=True,
        extra="forbid",
        hide_input_in_errors=True,
        validate_by_alias=True,
        validate_by_name=True,
        serialize_by_alias=True,
    )

    kind: Literal["agent"] = Field(default="agent", exclude=True)
    id: str = Field(
        min_length=1,
        validation_alias=AliasChoices("agent_id", "id"),
        serialization_alias="agent_id",
    )  # agt_…
    # Lax, as the slice's field was: a dependent built the ref from a value it already holds.
    version: int = Field(ge=1)

    if TYPE_CHECKING:
        # What the type checker sees: either spelling of the id. Pydantic's own ``__init__`` runs.
        def __init__(
            self,
            *,
            id: str = ...,
            agent_id: str = ...,
            version: int,
            kind: Literal["agent"] = "agent",
        ) -> None: ...

    @property
    def agent_id(self) -> str:
        """The thin slice's name for ``id``, kept so dependents read it unchanged."""
        return self.id


class AgentConfiguration(BaseModel):
    """Section 1 ``agents``, "configuration": what a person writes about the agent. Every optional
    field is ``None`` when the draft left it empty; ``name`` and ``prompt`` are always set."""

    model_config = _MODEL

    name: str = Field(min_length=1)
    prompt: str
    specialisation: str | None = None
    role: str | None = None
    purpose: str | None = None
    avatar_file_id: str | None = Field(default=None, min_length=1)
    background_knowledge: str | None = None
    guidelines: str | None = None


class AgentExample(BaseModel):
    """One of section 1's "input/output examples": platform text that goes into the prompt."""

    model_config = _MODEL

    input: str
    output: str


class ModelChoice(BaseModel):
    """One model of one provider. The same pair as M04's ``ModelRef``, repeated here rather than
    imported so a frozen definition does not take on M04's request and response models."""

    model_config = _MODEL

    provider_id: str = Field(min_length=1)  # prv_…
    model_name: str = Field(min_length=1)


class ModelSettings(BaseModel):
    """Section 1 "AI & Tools", resolved at publish.

    ``fallback`` is the **resolved** list: ``use_tenant`` is replaced by the tenant's order at
    publish, so a frozen definition never defers to a setting that can change under it (6.4).
    ``provider_ids`` names every provider ``model`` and ``fallback`` between them use; M09 records
    it as ``RunScope.providers`` and M03 refuses a broker request for any other (ruling R22). It is
    checked here rather than derived, so a definition that disagrees with its own models cannot be
    built: the one that travels to the broker is this field.
    """

    model_config = _MODEL

    model: ModelChoice
    # A mode name of the chosen model (6.4), or none. ``min_length=1`` for the same reason as
    # every id below: an empty string is not a mode, and it would reach the provider as one.
    reasoning_strategy: str | None = Field(default=None, min_length=1)
    creativity: float | None = Field(default=None, ge=0.0, le=1.0)
    max_tokens: int | None = Field(default=None, ge=1)
    fallback: tuple[ModelChoice, ...] = ()
    provider_ids: frozenset[str] = frozenset()

    @model_validator(mode="after")
    def _provider_ids_name_the_models(self) -> Self:
        named = {self.model.provider_id} | {m.provider_id for m in self.fallback}
        if self.provider_ids != frozenset(named):
            raise ValueError("provider_ids must be exactly the providers the models name")
        return self


class AgentEngineSettings(BaseModel):
    """What the agent asks of its engine: one field per setting name, values as the engine takes
    them. Open by design — each engine declares the names it supports in its descriptor, and
    ``oaf_kernel.contracts.m07_engines.validate_settings`` refuses any other with
    ``engine.setting_unsupported``. The same shape M09's ``StepAssignment`` uses for an open map.
    """

    model_config = ConfigDict(frozen=True, extra="allow", hide_input_in_errors=True)

    def names(self) -> frozenset[str]:
        """The setting names this agent asks for."""
        return frozenset(self.__pydantic_extra__ or {})


class PinnedAgentTool(BaseModel):
    """One pinned tool of a frozen definition. Point 2 of the module docstring.

    ``approval_off`` turns off the write/act approval gate for this tool of this agent, and
    ``safe_after_untrusted`` lets it still run once the run has read outside content. Both are
    recorded by M13 when they are set (section 2 *Depends on*), and both are read at M09's one
    approval gate, never here.
    """

    model_config = _MODEL

    pin: ToolPin
    approval_off: bool = False
    safe_after_untrusted: bool = False


class MemorySettings(BaseModel):
    """Section 1 ``agents``, "memory settings"."""

    model_config = _MODEL

    conversation: bool = False
    notes: bool = False
    notes_scope: NotesScope = "agent"


#: Section 2 *Run limits on the agent* (P3S-10): how long a long-lived run may sit idle before M09
#: pauses it to a workspace snapshot (M10 *Workspace*), when the agent sets nothing of its own.
IDLE_PAUSE_DEFAULT_S = 600

#: Section 2 *Run limits on the agent* (P3S-10): the run-time defaults of a new agent, one-shot and
#: long-lived.
MAX_RUN_TIME_ONE_SHOT_DEFAULT_S = 15 * 60
MAX_RUN_TIME_LONG_LIVED_DEFAULT_S = 24 * 3600


class AgentLimits(BaseModel):
    """Section 1 ``agents``, "limits". ``None`` is "no limit of the agent's own": the
    installation's and the tenant's own caps still apply, and M09 owns ``max_run_time``.

    ``idle_pause_s`` (amended 2026-11-18, oaf-kernel#175) is not a cap but a period, so it always
    has a value: ``IDLE_PAUSE_DEFAULT_S`` when the agent sets none, which is also what a version
    frozen before the field existed reads back as. M09 reads it only for a long-lived run
    (``FrozenAgent.long_lived``) and passes it to M10 as ``BoxSpec.idle_pause_s``.
    """

    model_config = _MODEL

    max_steps: int | None = Field(default=None, ge=1)
    max_run_time_s: int | None = Field(default=None, ge=1)
    max_spend: Decimal | None = Field(default=None, gt=0)
    #: Review round 2 of oaf-kernel#178: a dependent pinned to a kernel from before
    #: ``idle_pause_s`` forbids extra fields, so the field is written only when it differs from the
    #: default. Reading it back gives the default either way. A field-level ``exclude_if`` rather
    #: than a model serializer, so the JSON schema still lists every field (oaf-kernel#183).
    idle_pause_s: int = Field(
        default=IDLE_PAUSE_DEFAULT_S,
        ge=1,
        strict=True,
        exclude_if=lambda value: value == IDLE_PAUSE_DEFAULT_S,
    )


def pinned_models(frozen: "FrozenAgent") -> frozenset[tuple[str, str]]:
    """The ``(provider_id, model_name)`` pairs a frozen definition pins: its model and its resolved
    fallback list. What M9 admits in ``run.llm_call.started`` (M09 section 4, review round 2 of
    oaf-kernel#178)."""
    settings = frozen.model
    return frozenset(
        (choice.provider_id, choice.model_name) for choice in (settings.model, *settings.fallback)
    )


def default_limits(*, long_lived: bool) -> AgentLimits:
    """Section 2 *Run limits on the agent* (P3S-10): a new agent's limits. 50 steps; 15 minutes
    one-shot or 24 hours long-lived; no spend limit; a 10-minute idle pause."""
    return AgentLimits(
        max_steps=50,
        max_run_time_s=(
            MAX_RUN_TIME_LONG_LIVED_DEFAULT_S if long_lived else MAX_RUN_TIME_ONE_SHOT_DEFAULT_S
        ),
        idle_pause_s=IDLE_PAUSE_DEFAULT_S,
    )


class FrozenAgent(BaseModel):
    """Section 2: everything a run needs, all references pinned; immutable once written.

    The same type is returned by ``get_frozen`` for a published version and by
    ``get_test_snapshot`` for an immutable snapshot of a draft, so it carries **no** version ref of
    its own: a snapshot has no version, and the caller already holds the ref it asked with.

    Every collection may be empty: an agent with no tools, no child agents, no knowledge and no
    examples is a valid published agent, and the thin slice's first agent is exactly that.

    **"Immutable" has a limit this type cannot close, so it is the store's obligation.** ``frozen``
    refuses attribute assignment, and the sequence fields are tuples and ``frozenset``s, so none of
    those can be edited through a value a reader was handed. Three fields are mappings and **can**
    be: ``output_schema`` and ``input_schema`` are ``dict``s, and ``AgentEngineSettings`` holds its
    settings as extras.
    ``definition.output_schema["type"] = "string"`` succeeds, and if an implementation returned the
    row it stores, the next read of that version would differ.

    So an implementation separates the stored row from every value anybody else holds, **in both
    directions**, and the two are not the same obligation:

    * **On a read**, ``get_frozen`` and ``get_test_snapshot`` return a value that does not alias
      the row. ``model_copy(deep=True)`` does that; so does a round trip through ``model_dump()``,
      which copies nested containers — both were measured, because the reverse was asserted here
      first and was wrong.
    * **On a write**, a store that keeps the ``FrozenAgent`` it was handed shares whatever the
      publisher built it from: validating ``{"output_schema": {"properties": nested}}`` does
      **not** copy ``nested``, because it is typed ``Any``. So the publisher keeps a handle on a
      published version. Copy on the way in as well.

    Both are measured in ``tests/contract/test_m06_types.py``. It is the same rule M04's fake
    already keeps for its own rows.
    """

    model_config = _MODEL

    configuration: AgentConfiguration
    examples: tuple[AgentExample, ...] = ()
    model: ModelSettings
    engine_id: str = Field(min_length=1)
    engine_version: str = Field(min_length=1)
    engine_settings: AgentEngineSettings = AgentEngineSettings()
    tools: tuple[PinnedAgentTool, ...] = ()
    child_agents: tuple[AgentVersionRef, ...] = ()
    knowledge_set_id: str | None = Field(default=None, min_length=1)  # kset_…
    knowledge_mode: KnowledgeMode | None = None
    memory: MemorySettings = MemorySettings()
    #: Amended 2026-11-27 (OpenAgenticFramework#593): the input the agent declares, checked by
    #: ``oaf_kernel.agent_input`` at every start of its run. ``None`` for an agent that declares
    #: none, which may then be run with no input. Written only when set, so a dependent pinned to a
    #: kernel from before the field still reads every version without one; a version **with** one
    #: is read only by a dependent on this kernel minor, which is why ``oaf-api`` admits a
    #: non-null value only once every reader is pinned to it (the contract's rollout order).
    input_schema: dict[str, Any] | None = Field(
        default=None, exclude_if=lambda value: value is None
    )
    #: Amended 2026-12-09 (OpenAgenticFramework#34, ruling U6-11): the release generation this
    #: was frozen against, ``sha256:<64 hex>``. Its runs use that generation's engine image and
    #: ``oaf`` digests for as long as it can start. In the real store ``None`` exists only between
    #: the migration that adds the column and the backfill, and ``get_frozen`` answers
    #: ``platform.internal`` for such a row rather than serve it; the kernel's fakes do not record a
    #: generation yet. Left out of a dump when ``None``, so a reader on an older kernel still reads.
    release_generation: str | None = Field(
        default=None, pattern=r"^sha256:[0-9a-f]{64}$", exclude_if=lambda value: value is None
    )
    output_schema: dict[str, Any] | None = None
    limits: AgentLimits = AgentLimits()
    runner_labels: frozenset[str] = frozenset()
    allowed_hosts: tuple[str, ...] = ()
    bound_connection_ids: frozenset[str] = frozenset()
    summary_only: bool = False
    #: Amended 2026-11-18 (oaf-kernel#175; design 6.6): one-shot or long-lived is a per-agent
    #: choice, frozen with the rest. A long-lived run takes queued input (``sendRunInput``) and is
    #: paused by M09 after ``limits.idle_pause_s`` idle. ``False`` for every version frozen before
    #: the field existed. Written only when true, so an older reader that forbids extra fields
    #: still reads every one-shot definition (``exclude_if``, not a model serializer, so the JSON
    #: schema keeps its properties: oaf-kernel#183).
    long_lived: bool = Field(default=False, exclude_if=lambda value: value is False)
    # Set only when the version is template-owned (ADR 0018).
    installation_id: str | None = Field(default=None, min_length=1)

    @model_validator(mode="after")
    def _knowledge_set_and_mode_travel_together(self) -> Self:
        if (self.knowledge_set_id is None) != (self.knowledge_mode is None):
            raise ValueError("a pinned knowledge set names a mode, and a mode names a set")
        return self


# ---------------------------------------------------------------- section 2: the other types


class ApprovalView(BaseModel):
    """Ruling R26: what M09 records when an ``assistant_change`` is created. ``content_hash`` is
    over the whole draft **and its revision**, so any later write changes it; ``diff`` is the
    field-level before and after against the published version, rendered by M06 as platform text,
    never by the caller. It is the ``change_diff`` M09 stores on the pending action."""

    model_config = _MODEL

    content_hash: str = Field(min_length=1)
    diff: str


#: Who can pin an agent version (section 1 ``version_references``).
ReferrerKind = Literal["agent", "workflow", "template"]


class Referrer(BaseModel):
    """One published thing that pins agent versions: ``(referrer_kind, referrer_id,
    referrer_version)``. While it is recorded, the versions it pins are not deleted (rules 10,
    13)."""

    model_config = _MODEL

    kind: ReferrerKind
    id: str = Field(min_length=1)
    version: int = Field(ge=1)


class NewerAgent(BaseModel):
    """ "A newer version of agent X exists" (6.6): reported, never applied."""

    model_config = _MODEL

    current: AgentVersionRef
    newer: AgentVersionRef


class AgentVersionDoc(BaseModel):
    """One version inside an ``AgentDefinitionDoc``."""

    model_config = _MODEL

    version: int = Field(ge=1)
    definition: FrozenAgent


class AgentDefinitionDoc(BaseModel):
    """A secret-free definition document (6.2 owner export, 6.12 bundles and Git export).

    It carries what a ``FrozenAgent`` carries, which names connections by **id** and never holds a
    credential; ``test_export_for_tenant_contains_no_secret`` is the check. ``current_version`` is
    ``None`` for an agent that is a draft (never published, or stopped).
    """

    model_config = _MODEL

    agent_id: str = Field(min_length=1)
    name: str = Field(min_length=1)
    current_version: int | None = Field(default=None, ge=1)
    versions: tuple[AgentVersionDoc, ...] = ()


class PlatformRelease(BaseModel):
    """What M17's pre-upgrade check offers ``check_upgrade_compatibility`` (6.15): the tools, the
    engines and the workflow node kinds the new release provides. A tool is
    ``(tool_id, schema_version)``; an engine is ``(engine_id, version)``."""

    model_config = _MODEL

    version: str = Field(min_length=1)
    tools: frozenset[tuple[str, int]] = frozenset()
    engines: frozenset[tuple[str, str]] = frozenset()
    node_kinds: frozenset[str] = frozenset()
    #: Phase 4, additive (M08 section 2 ``check_upgrade_compatibility``, oaf-kernel#31): the
    #: expression language versions and workflow box image versions the release supports. ``None``
    #: means the release does not say, and M08 reports nothing for that kind rather than every
    #: published version. M08 reads ``node_kinds`` as ``"<slug>@<version>"``.
    expression_language_versions: frozenset[str] | None = None
    workflow_image_versions: frozenset[str] | None = None


CompatibilityKind = Literal["tool", "engine", "node_kind"]


class CompatibilityProblem(BaseModel):
    """One published version that would break on the new release, and what it lacks: ``name`` is
    ``tool_id@schema_version``, ``engine_id@version`` or a node kind."""

    model_config = _MODEL

    agent_id: str = Field(min_length=1)
    version: int = Field(ge=1)
    tenant_id: str = Field(min_length=1)
    kind: CompatibilityKind
    name: str = Field(min_length=1)


#: Why a search did not use vectors (phase 3 plan Tasks 4 and 5a; M07's text-only report).
TextOnlyReason = Literal["no_embedding_model", "embedding_model_unavailable"]


class SearchChunk(BaseModel):
    """One chunk a search returned, with its source's name (``searchKnowledge``)."""

    model_config = _MODEL

    source_id: str = Field(min_length=1)  # ksrc_…
    source_name: str = Field(min_length=1)
    chunk_no: int = Field(ge=0)
    text: str
    tokens: int = Field(ge=0)


class SearchResult(BaseModel):
    """ADR 0005 rules 3-6. ``text_only`` is true when vectors were not used, and ``reason`` says
    why; it is ``None`` exactly when vectors were used."""

    model_config = _MODEL

    chunks: tuple[SearchChunk, ...] = ()
    text_only: bool
    reason: TextOnlyReason | None = None

    @model_validator(mode="after")
    def _reason_iff_text_only(self) -> Self:
        if self.text_only != (self.reason is not None):
            raise ValueError("a text-only search names its reason, and only then")
        return self


class ChunkIn(BaseModel):
    """One chunk an ingestion run writes (ADR 0005 rule 2). ``embedding`` and
    ``embedding_model`` travel together."""

    model_config = _MODEL

    source_id: str = Field(min_length=1)
    chunk_no: int = Field(ge=0)
    text: str
    tokens: int = Field(ge=0)
    embedding: tuple[float, ...] | None = None
    embedding_model: str | None = Field(default=None, min_length=1)

    @model_validator(mode="after")
    def _embedding_names_its_model(self) -> Self:
        if (self.embedding is None) != (self.embedding_model is None):
            raise ValueError("an embedding names its model, and a model names an embedding")
        return self


class SourcePagesWithoutText(BaseModel):
    """The pages of one PDF source that gave no text (oaf-box#32): a scanned, image-only or blank
    page, by its 1-based page number in the file, in order. The set was built from the other
    pages, so without this a reader takes part of a document for all of it."""

    model_config = _MODEL

    source_id: str = Field(min_length=1)
    pages: tuple[int, ...] = Field(min_length=1)

    @model_validator(mode="after")
    def _pages_are_page_numbers(self) -> Self:
        if any(page < 1 for page in self.pages) or list(self.pages) != sorted(set(self.pages)):
            raise ValueError("pages are 1-based page numbers, each once, in order")
        return self


class IngestionOutcome(BaseModel):
    """``complete_set``: token counts, embedding model and dimension, or failure with a reason
    code. ``pages_without_text`` (additive, oaf-box#32) names, per source, the PDF pages the set
    could not read; a source with none is left out, and a failed ingestion names none."""

    model_config = _MODEL

    ok: bool
    token_count: int = Field(default=0, ge=0)
    embedding_model: str | None = Field(default=None, min_length=1)
    embedding_dimension: int | None = Field(default=None, ge=1)
    reason_code: str | None = None
    pages_without_text: tuple[SourcePagesWithoutText, ...] = ()

    @model_validator(mode="after")
    def _failure_names_a_reason(self) -> Self:
        if self.ok == (self.reason_code is not None):
            raise ValueError("a failed ingestion names its reason code, and only a failed one")
        if (self.embedding_model is None) != (self.embedding_dimension is None):
            raise ValueError("an embedding model names its dimension")
        if not self.ok and self.pages_without_text:
            raise ValueError("a failed ingestion names no pages: the set was not built")
        sources = [entry.source_id for entry in self.pages_without_text]
        if len(sources) != len(set(sources)):
            raise ValueError("each source is named once")
        return self


class Note(BaseModel):
    """A fact an agent chose to save (6.6): agent-wide (``thread_id`` ``None``) or per thread."""

    model_config = _MODEL

    id: str = Field(min_length=1)  # note_…
    agent_id: str = Field(min_length=1)
    thread_id: str | None = Field(default=None, min_length=1)
    text: str
    run_id: str = Field(min_length=1)
    created_at: AwareDatetime


# ---------------------------------------------------------------- section 3: allowed hosts


def check_host_name(host: str) -> str:
    """``host`` unchanged if it is a plain lowercase DNS name an agent could list: what
    ``check_allowed_host`` admits, already in its normal form, and not an IP literal
    (OpenAgenticFramework#55: a host sent by a box or stored on a grant is never normalised, so an
    upper-case or trailing-dot spelling is refused rather than quietly read as another host).
    Otherwise ``ValueError``, so a request model reports ``request.validation``."""
    try:
        name = check_allowed_host(host)
    except ApiError:
        raise ValueError("not a plain host name") from None
    try:
        ipaddress.ip_address(name)
    except ValueError:
        if name == host:
            return host
    raise ValueError("not a plain host name")


#: Names under which a host is the installation's own or a local network's, never the internet's
#: (6.10). A name ending in one of these, or equal to it without the dot, is refused.
RESERVED_HOST_SUFFIXES: tuple[str, ...] = (
    ".localhost",
    ".local",
    ".localdomain",
    ".internal",
    ".intranet",
    ".lan",
    ".home.arpa",
    ".svc",
    ".cluster.local",
)
#: Cloud metadata services reachable by name.
METADATA_HOST_NAMES: frozenset[str] = frozenset(
    {"metadata", "metadata.google.internal", "metadata.goog", "instance-data"}
)
_HOST_LABEL = re.compile(r"(?!-)[a-z0-9-]{1,63}(?<!-)")


def check_allowed_host(host: str, platform_names: frozenset[str] = frozenset()) -> str:
    """``host`` lower-cased if it may be an agent's **allowed host** (section 3 *Publish*, 6.10);
    otherwise ``ApiError`` ``agent.allowed_host_invalid`` (400), which does not echo the value.

    A first filter only: the broker checks the resolved address on every connection (M10, R18).
    Refused: an address that is not globally routable (``ipaddress``'s ``is_global``: private,
    loopback, link-local and so the ``169.254.169.254`` metadata address, carrier-grade NAT, unique
    local, unspecified, reserved, documentation) or is multicast; a name that is not a valid host
    name, has a single label (resolved on a local search path), is a metadata name, ends in a
    ``RESERVED_HOST_SUFFIXES`` entry, or is one of ``platform_names`` (the installation's own
    service names) or a sub-name of one. A port, a path, a scheme or a wildcard is refused too: an
    allowed host is a host.
    """
    refused = ApiError(
        "agent.allowed_host_invalid", status=ERROR_CODES["agent.allowed_host_invalid"]
    )
    if not isinstance(host, str) or not host or host != host.strip():
        raise refused
    candidate = host.lower()
    literal = (
        candidate[1:-1] if candidate.startswith("[") and candidate.endswith("]") else candidate
    )
    try:
        address = ipaddress.ip_address(literal)
    except ValueError:
        address = None
    if address is not None:
        if not address.is_global or address.is_multicast:
            raise refused
        return str(address)
    name = candidate[:-1] if candidate.endswith(".") else candidate
    labels = name.split(".")
    if len(name) > 253 or len(labels) < 2 or not all(_HOST_LABEL.fullmatch(x) for x in labels):
        raise refused
    if labels[-1].isdigit():  # an address written in a form ``ip_address`` does not parse
        raise refused
    if name in METADATA_HOST_NAMES or name == "localhost":
        raise refused
    if any(name.endswith(suffix) or name == suffix[1:] for suffix in RESERVED_HOST_SUFFIXES):
        raise refused
    for platform in platform_names:
        platform = platform.lower()
        if name == platform or name.endswith("." + platform):
            raise refused
    return name


# ------------------------------------------------ host grants (OpenAgenticFramework#55)


class HostGrantCreate(BaseModel):
    """``add_host_grant``: the person answered **Always for this agent** on ``from_run_id``'s card
    for ``host``. The grant is not part of the version; M9 reads the grants at run start."""

    model_config = _MODEL

    agent_id: str = Field(min_length=1)
    host: Annotated[str, AfterValidator(check_host_name)]
    from_run_id: str = Field(min_length=1)


class HostGrant(BaseModel):
    """One per (agent, host): the site the agent may reach beyond ``allowed_hosts``, who allowed
    it, when, and from which run."""

    model_config = _MODEL

    agent_id: str = Field(min_length=1)
    host: Annotated[str, AfterValidator(check_host_name)]
    granted_by: Actor
    granted_at: AwareDatetime
    from_run_id: str = Field(min_length=1)


# ---------------------------------------------------------------- section 2: the protocols


class ChangedElement(BaseModel):
    """One element a proposed draft write changes (amended 2026-11-27, OpenAgenticFramework#597):
    its name as M09's ``CHANGE_RISK`` names it, the value it is changed **to**, and whether it is
    outside ``CHANGE_RISK``'s allowlist (``risky``: it can change what the target can do or
    reach). The value is what the approval card shows, and what the write boundary compares."""

    model_config = _MODEL

    element: str = Field(min_length=1)
    value: Any = None
    risky: bool


class ChangeClass(BaseModel):
    """``classify_change``'s answer (amended 2026-11-27, OpenAgenticFramework#597): every element
    the proposed write would change against the current draft at ``revision``, each classified by
    M09's ``CHANGE_RISK``, and whether the target has ever been published.

    ``card`` is derived, never chosen: a person is asked exactly when the target has ever been
    published and at least one changed element is risky. A target never published asks nothing
    here (it is decided as before OpenAgenticFramework#597), whatever its elements."""

    model_config = _MODEL

    elements: list[ChangedElement] = Field(default_factory=list)
    card: bool
    ever_published: bool
    revision: int = Field(ge=1)

    @model_validator(mode="after")
    def _card_is_derived(self) -> Self:
        expected = self.ever_published and any(e.risky for e in self.elements)
        if self.card != expected:
            raise ValueError(
                f"card must be {expected}: a card is asked exactly when the target has ever been "
                "published and a changed element is risky"
            )
        names = [e.element for e in self.elements]
        if len(names) != len(set(names)):
            raise ValueError(f"an element is named twice: {sorted(names)}")
        return self


class RollbackAgentRequest(BaseModel):
    """``rollbackAgent``'s body (amended 2026-11-27, OpenAgenticFramework#597): the retained
    version to make live."""

    model_config = _MODEL

    version: int = Field(ge=1)


class AgentDefinitions(Protocol):
    """Section 2's ``AgentDefinitions``: everything other modules read about agent versions."""

    async def get_frozen(self, ctx: TenantContext, ref: AgentVersionRef) -> FrozenAgent:
        """The frozen definition of agent X version N: everything a run needs, all references
        pinned.

        **The returned value must not alias what the implementation stores.** ``FrozenAgent`` is
        frozen against attribute assignment and holds no mutable sequence, but ``output_schema``
        and the extras of ``AgentEngineSettings`` are mappings, so a caller holding the stored row
        could edit a published version in place. ``model_copy(deep=True)`` separates them, and so
        does a round trip through ``model_dump()``. ``FrozenAgent``'s docstring states the write
        side, which is the other half.

        Callers: ``oaf-orchestrator`` (M09), ``oaf-api`` (M08, M14). Credential kinds: run,
        session, api_key, delegation, job.

        ``job`` (oaf-kernel#218) is a **trigger firing's** credential, which a triggered start
        runs under (ruling R6, oaf-orchestrator#96): M9 starts the frozen version its trigger
        pins, so it must be able to read it with the credential it holds. The admission is the
        **binding**, never the kind: the implementation resolves the firing's trigger from the
        credential (``oaf.current_job_binding()``, as M9 does on ``start_triggered_run``) and
        admits exactly the version that trigger's row pins now — same tenant, same agent, same
        version number. Any other version of that agent, any other agent, a trigger that pins a
        workflow or the diagnostic definition, and a ``job`` bound to no firing at all, are
        ``auth.forbidden``. A firing therefore reads one frozen definition and no more of the
        tenant than that.

        Gap (oaf-kernel#218): the glue repository's M06 section 2 table needs ``job`` on this
        row, with the binding rule above.
        """
        ...

    async def approval_view(self, ctx: TenantContext, agent_id: str, revision: int) -> ApprovalView:
        """Ruling R26: refuses ``agent.stale_draft`` unless ``revision`` is the current draft
        revision. ``revision`` is an integer because M09's ``ConfirmedCall.revision`` is one.
        Callers: M09 inside ``createPendingAction``. Kinds: run (on-behalf-of), session,
        api_key."""
        ...

    async def freeze_draft_for_test(self, ctx: TenantContext, agent_id: str) -> str:
        """Freeze the current draft into an immutable test snapshot (pins resolved now); its id."""
        ...

    async def get_test_snapshot(self, ctx: TenantContext, snapshot_id: str) -> FrozenAgent:
        """The frozen draft a test run executes; the same on every claim and resume of that run.
        Like ``get_frozen``, never an alias of the stored snapshot."""
        ...

    async def current_published(self, ctx: TenantContext, agent_id: str) -> AgentVersionRef:
        """The live version for entry points; raises ``agent.not_published`` when draft or stopped.

        Callers: ``oaf-triggers`` (M11), ``oaf-orchestrator``, ``oaf-api`` (M08). Credential kinds:
        run, session, api_key, delegation, job (a trigger firing is a job, ruling R6).
        """
        ...

    async def add_references(
        self, ctx: TenantContext, referrer: Referrer, refs: list[AgentVersionRef]
    ) -> None:
        """Record that a published workflow/agent/template version pins these agent versions."""
        ...

    async def release_references(self, ctx: TenantContext, referrer: Referrer) -> None:
        """Drop a referrer's pins once it can no longer run (its own version deleted)."""
        ...

    async def classify_change(
        self, ctx: TenantContext, agent_id: str, operation_id: str, body: dict[str, Any]
    ) -> ChangeClass:
        """Amended 2026-11-27, OpenAgenticFramework#597: which elements a proposed draft write
        would change against the current draft, each classified by M09's ``CHANGE_RISK``, and
        whether the agent has ever been published. Writes nothing. Caller: M9's gate, under the
        assistant's own ``run`` credential, for an agent its on-behalf-of user can read
        (``agent.not_found`` otherwise)."""
        ...

    async def newer_versions(
        self, ctx: TenantContext, refs: list[AgentVersionRef]
    ) -> list[NewerAgent]:
        """ "A newer version of agent X exists" for each pinned ref (6.6); applies nothing."""
        ...

    async def count_versions_using_provider(self, ctx: TenantContext, provider_id: str) -> int:
        """M04's ``provider.in_use``: published versions whose model or fallback list names this
        provider."""
        ...

    def export_for_tenant(self, ctx: TenantContext) -> AsyncIterator[AgentDefinitionDoc]:
        """M02's owner export (6.2): every agent and its versions, secret-free."""
        ...

    async def check_upgrade_compatibility(
        self, target: PlatformRelease
    ) -> list[CompatibilityProblem]:
        """M17's pre-upgrade check (6.15): every published version against the new release's
        tools, engines and node kinds; installation maintenance, no tenant credential (R6)."""
        ...

    async def list_host_grants(self, ctx: TenantContext, agent_id: str) -> list[HostGrant]:
        """Amended 2026-12-19, OpenAgenticFramework#55: the agent's host grants, for whoever may
        read the agent."""
        ...

    async def revoke_host_grant(self, ctx: TenantContext, agent_id: str, host: str) -> None:
        """Remove one grant; it stops at the next run. Needs edit rights on the agent;
        ``agent.host_grant_not_found`` when there is none. Audited."""
        ...

    async def add_host_grant(self, ctx: TenantContext, request: HostGrantCreate) -> HostGrant:
        """Store a grant for the answering person's session (edit rights on the agent), from M9's
        ``host_access`` card. Idempotent on (agent, host): a second call returns the first grant.
        Audited."""
        ...


class AgentTemplates(Protocol):
    """For M14; types only until phase 5."""

    async def import_definition(
        self, ctx: TenantContext, doc: AgentDefinitionDoc, installation_id: str
    ) -> str:
        """Create a template-owned agent in an installation; returns agent id."""
        ...

    async def replace_template_owned(
        self, ctx: TenantContext, agent_id: str, doc: AgentDefinitionDoc, expected_digest: str
    ) -> None:
        """Replace a template-owned agent; raises ``agent.template_conflict`` if a buyer edited
        it."""
        ...

    async def template_owned_digest(self, ctx: TenantContext, agent_id: str) -> str | None:
        """Digest of the template-owned parts, or ``None`` once a buyer edit made it the tenant's
        own (ADR 0018)."""
        ...

    async def export_definition(
        self, ctx: TenantContext, ref: AgentVersionRef
    ) -> AgentDefinitionDoc:
        """A secret-free definition document for a bundle or a Git export (6.12)."""
        ...


class Memory(Protocol):
    """Section 2's ``Memory`` (6.6). Thread visibility: the user who owns a UI thread, the API key
    that created an API thread, and tenant admins; a ``run`` credential reaches only its own run's
    thread and its own agent's notes (R13)."""

    async def open_thread(
        self, ctx: TenantContext, agent_id: str, thread_key: str | None
    ) -> str | None:
        """Thread for a run: the caller-named key (API/MCP) or a new UI thread; ``None`` when
        conversation memory is off (6.6)."""
        ...

    async def load_conversation(self, ctx: TenantContext, thread_id: str) -> list[Message]:
        """History in the neutral format, tool calls and results included."""
        ...

    async def append_messages(
        self, ctx: TenantContext, thread_id: str, run_id: str, messages: list[Message]
    ) -> None:
        """Append a run's turns, tool work included (6.6)."""
        ...

    async def list_notes(
        self, ctx: TenantContext, agent_id: str, thread_id: str | None
    ) -> list[Note]:
        """Agent-wide notes, or per-thread when the agent says so."""
        ...

    async def save_note(
        self, ctx: TenantContext, agent_id: str, thread_id: str | None, text: str
    ) -> Note:
        """A fact the agent chose to save; ``agent.notes_off`` when notes are off."""
        ...


class Knowledge(Protocol):
    """Section 2's ``Knowledge`` (ADR 0005)."""

    async def search(
        self,
        ctx: TenantContext,
        knowledge_set_id: str,
        query: str,
        query_vector: list[float] | None,
        top_k: int,
        token_budget: int,
    ) -> SearchResult:
        """Full text always, vector when the set has embeddings, fused by RRF;
        ``SearchResult.text_only`` is true when vectors were not used, with the reason."""
        ...

    async def write_chunks(
        self, ctx: TenantContext, knowledge_set_id: str, chunks: list[ChunkIn]
    ) -> None:
        """Ingestion (a system run) writes chunks; ``knowledge.set_immutable`` once the set is
        finished."""
        ...

    async def complete_set(
        self, ctx: TenantContext, knowledge_set_id: str, outcome: IngestionOutcome
    ) -> None:
        """Ingestion reports token counts, embedding model and dimension, or failure."""
        ...


# ---------------------------------------------------------------- threads (slices 3 and 4, S30-1)

#: S30-1: a client's ``thread_key`` is 1 to 120 characters of ``[A-Za-z0-9._:-]``.
THREAD_KEY_PATTERN = re.compile(r"[A-Za-z0-9._:-]{1,120}")
#: ``load_conversation`` returns the latest 50 turns of the thread, oldest first.
LOAD_CONVERSATION_TURNS = 50

TurnRole = Literal["user", "assistant"]


def check_thread_key(thread_key: str) -> str:
    """``thread_key`` if it matches ``THREAD_KEY_PATTERN``, else ``ApiError``
    ``thread.key_invalid`` (400). ``fullmatch``, so a trailing newline is refused; the refusal
    does not echo the value."""
    if not isinstance(thread_key, str) or THREAD_KEY_PATTERN.fullmatch(thread_key) is None:
        raise ApiError("thread.key_invalid", status=ERROR_CODES["thread.key_invalid"])
    return thread_key


class Thread(BaseModel):
    """One thread: an agent's conversation with one user under one key (S30-1). **A thread
    belongs to its creator**: two users who send the same key get two threads."""

    model_config = _MODEL

    id: str = Field(min_length=1)  # thr_…
    agent_id: str = Field(min_length=1)
    thread_key: str = Field(pattern=r"^[A-Za-z0-9._:-]{1,120}$")
    creator_user_id: str = Field(min_length=1)
    created_at: AwareDatetime


class ThreadMessage(BaseModel):
    """One stored turn (S30-1): text only, ``user`` or ``assistant``. ``seq`` is per thread,
    strictly increasing, assigned at append; history is ordered by ``seq``, never by
    ``created_at``."""

    model_config = _MODEL

    seq: int = Field(ge=1, strict=True)
    role: TurnRole
    text: str
    run_id: str = Field(min_length=1)
    created_at: AwareDatetime


class ConversationTurn(BaseModel):
    """One prior turn as a run sees it (S30-1), and the element of M07's
    ``EngineRunSpec.conversation`` (S30-4)."""

    model_config = _MODEL

    role: TurnRole
    text: str


class ThreadsInternal(Protocol):
    """Slices 3 and 4: the slice's shapes of the ``Memory`` operations (M06 *Threads in slices 3
    and 4*). Caller: M9 only. P3-5 (oaf-api#50) restores the full ``Memory`` protocol.

    **Ownership comes from ``ctx``**, the forwarded credential of the caller M9 acts for, never an
    argument: for ``session`` the user, for ``api_key`` the user who created the key
    (``api_keys.created_by``). That user is the thread's ``creator_user_id`` on ``open_thread`` and
    must be it on the other two. A ``run`` credential is admitted on ``append_turns`` only: the
    thread in its own scope (``RunScope.thread_id``) and ``run_id`` its own run. Anything else is
    ``thread.not_found``, a tenant admin included: no call here reads or writes a thread that is not
    the caller's own.
    """

    async def open_thread(self, ctx: TenantContext, agent_id: str, thread_key: str) -> str:
        """The caller's own thread of this agent with this key, created if it does not exist; its
        id. Raises ``thread.key_invalid`` for a key outside the pattern. Never finds another
        user's thread."""
        ...

    async def load_conversation(self, ctx: TenantContext, thread_id: str) -> list[ConversationTurn]:
        """The latest 50 turns of the caller's own thread, oldest first (by ``seq``). Raises
        ``thread.not_found`` for a thread that is not the caller's, an admin's call included."""
        ...

    async def append_turns(
        self, ctx: TenantContext, thread_id: str, run_id: str, turns: list[ConversationTurn]
    ) -> None:
        """Append one succeeded run's turns, ``[user, assistant]``, idempotent per ``run_id``: a
        second call for the same run adds nothing. Raises ``thread.not_found`` as
        ``load_conversation`` does."""
        ...


# ---------------------------------------------------------------- section 3: actions
#
# P3S-3 (Gaps 8): the same ``ActionSpec`` shape as M05. Viewer reads; builder edits, publishes,
# stops, copies, deletes and tests; operator runs; admin takes over a lock. The four slice rows keep
# their values. Thread and note visibility (owner, creating key, admin) is evaluated in M06 on top
# of these rows; a ``run`` credential reaches only its own thread and its own agent's knowledge
# (R13).
ACTIONS: tuple[ActionSpec, ...] = (
    # listAgents, getAgent, getAgentVersion, and get_frozen / current_published under a run
    # credential for a pinned child.
    ActionSpec(
        name="agent.read",
        min_role="viewer",
        shareable=True,
        reads_only=True,
        run_scope="pinned_child",
    ),
    # createAgent, updateAgentDraft, the lock operations, the knowledge and test editing routes.
    ActionSpec(name="agent.edit", min_role="builder", shareable=True),
    # publishAgent.
    ActionSpec(name="agent.publish", min_role="builder", shareable=True),
    # stopAgent.
    ActionSpec(name="agent.stop", min_role="builder", shareable=True),
    # deleteAgent.
    ActionSpec(name="agent.delete", min_role="builder", shareable=True),
    # copyAgent: a new agent of the caller's, so not a share of the original's.
    ActionSpec(name="agent.copy", min_role="builder"),
    # starting a run of a published version (M09's startRun), and a run starting a pinned child.
    ActionSpec(name="agent.run", min_role="operator", shareable=True, run_scope="pinned_child"),
    # takeOverAgentLock.
    ActionSpec(name="agent.lock_takeover", min_role="admin"),
    # runAgentTests, startAgentTestRun, the test routes' runs.
    ActionSpec(name="agent.test", min_role="builder", shareable=True),
    # listThreads, listThreadMessages: owner, creating key or admin, evaluated in M06.
    ActionSpec(name="thread.read", min_role="viewer", reads_only=True, run_scope="own_thread"),
    # appendThreadMessages: the run's own thread.
    ActionSpec(name="thread.append", min_role="operator", run_scope="own_thread"),
    # listAgentNotes: whoever can see the agent.
    ActionSpec(name="note.read", min_role="viewer", shareable=True, reads_only=True),
    # saveAgentNote: the run of its agent, on its own thread.
    ActionSpec(name="note.save", min_role="operator", run_scope="own_thread"),
    # deleteAgentNote.
    ActionSpec(name="note.delete", min_role="builder", shareable=True),
    # searchKnowledge: a run for its pinned set; a session from the test panel.
    ActionSpec(
        name="knowledge.search",
        min_role="viewer",
        reads_only=True,
        run_scope="own_agent_knowledge",
    ),
    # writeKnowledgeChunks, completeKnowledgeSet: the ingestion run for its own set only.
    ActionSpec(name="knowledge.write", min_role="builder", run_scope="own_agent_knowledge"),
)

# Section 3, *Secondary reads for an on-behalf-of run* (amended 2026-11-19, glue#357): publish and
# an assistant test run read the child agents they pin, and the reviewer agents the tests pin
# (P3S-11), which are not the call's target. M1 admits exactly these to a ``run (on-behalf-of)``
# while the operation is served, with steps 2-4 for the on-behalf-of user (M01 step 1), and only on
# the agents the served target pins (``target_pins``): any other agent is another target.
OPERATION_READS: tuple[OperationReads, ...] = (
    OperationReads(
        operation_id="publishAgent", reads=frozenset({"agent.read"}), bound_to="target_pins"
    ),
    OperationReads(
        operation_id="startAgentTestRun", reads=frozenset({"agent.read"}), bound_to="target_pins"
    ),
)


# ---------------------------------------------------------------- the internal listener (ADR 0020)
#
# Section 2's Protocol above is the in-process interface; the operations below are the same two as
# M06's internal listener serves them, ``/internal/m06/v1/…`` (ADR 0020 point 2). They differ in
# the two ways the mechanism imposes: no ``ctx`` argument, because the callee derives the tenant
# from the forwarded credential (point 4), and one request and one response model each, which is
# what ``declared_operations`` resolves and what the server mounts and the client sends.
#
# ``callers`` holds the bare service identity of ADR 0020 point 3 — the compose service name. M06
# runs in ``oaf-api``, so the section 2 callers that are themselves ``oaf-api`` (M08 and M14 for
# ``get_frozen``, M08 for ``current_published``) call in process and never cross this listener;
# only ``orchestrator`` and ``triggers`` are declared here. That is the same reading M13's
# declaration takes of its own caller table.


class GetFrozenRequest(BaseModel):
    model_config = _MODEL

    ref: AgentVersionRef


class GetFrozenResponse(BaseModel):
    model_config = _MODEL

    frozen: FrozenAgent


class GetTestSnapshotRequest(BaseModel):
    model_config = _MODEL

    snapshot_id: str = Field(min_length=1)


class GetTestSnapshotResponse(BaseModel):
    model_config = _MODEL

    frozen: FrozenAgent


class ApprovalViewRequest(BaseModel):
    """The draft M09 renders for an ``assistant_change`` whose target is an agent (R26), and what
    the request being served admits it (oaf-kernel#228).

    M09 creates the pending action in ``oaf-orchestrator``, so this read crosses the listener, and
    the two values M1 needs to admit it for the assistant's run do not cross with it: the public
    operationId being served (``CURRENT_OPERATION``) and the binding the owning module resolved --
    the one target that pending action's ``confirms`` names (``confirmed_target``,
    ``CURRENT_BOUND_TARGETS``). The caller sends both and the handler enters
    ``serving_confirmed_read`` around the read.

    Both are optional, as ``AuthorizeRequest.operation_id`` is (oaf-kernel#212, ADR 0021 point 8):
    a caller on an earlier kernel sends neither. Sending them can only narrow what is admitted --
    a caller that sends neither leaves M1 with no operation and no binding, which refuses a ``run
    (on-behalf-of)`` and changes nothing for a person's ``session`` or ``api_key``; a caller that
    names a target the confirmation does not confirm is refused on that target.
    """

    model_config = _MODEL

    agent_id: str = Field(min_length=1)
    revision: int = Field(ge=1)
    operation_id: str | None = Field(default=None, min_length=1)
    confirmed_target: TargetRef | None = None


class ApprovalViewResponse(BaseModel):
    model_config = _MODEL

    view: ApprovalView


class CurrentPublishedRequest(BaseModel):
    model_config = _MODEL

    agent_id: str = Field(min_length=1)


class CurrentPublishedResponse(BaseModel):
    model_config = _MODEL

    ref: AgentVersionRef


class ClassifyChangeRequest(BaseModel):
    """``classify_change`` (amended 2026-11-27, OpenAgenticFramework#597): the operation the
    assistant's tool wraps and the input it proposes."""

    model_config = _MODEL

    agent_id: str = Field(min_length=1)
    operation_id: str = Field(min_length=1)
    body: dict[str, Any] = Field(default_factory=dict)


class ClassifyChangeResponse(BaseModel):
    model_config = _MODEL

    change: ChangeClass


class OpenThreadRequest(BaseModel):
    model_config = _MODEL

    agent_id: str = Field(min_length=1)
    #: Not pattern-checked here: a key outside the pattern is ``thread.key_invalid`` (400) from
    #: the callee, as the contract says, not a 422 ``request.validation`` from the listener.
    thread_key: str


class OpenThreadResponse(BaseModel):
    model_config = _MODEL

    thread_id: str = Field(min_length=1)


class LoadConversationRequest(BaseModel):
    model_config = _MODEL

    thread_id: str = Field(min_length=1)


class LoadConversationResponse(BaseModel):
    model_config = _MODEL

    turns: list[ConversationTurn]


class AppendTurnsRequest(BaseModel):
    """One succeeded run's two turns, ``[user, assistant]`` in that order (M06 *The turns of a
    run*; ``seq`` assigns them contiguously, user first)."""

    model_config = _MODEL

    thread_id: str = Field(min_length=1)
    run_id: str = Field(min_length=1)
    turns: list[ConversationTurn]

    @model_validator(mode="after")
    def _the_turns_of_one_run(self) -> Self:
        if [turn.role for turn in self.turns] != ["user", "assistant"]:
            raise ValueError("a run appends exactly its user turn, then its assistant turn")
        return self


class AppendTurnsResponse(BaseModel):
    """``append_turns`` returns ``None`` in process."""

    model_config = _MODEL


@contract(module="m06", major=1)
class AgentsInternalV1(Protocol):
    """M06's internal listener, ``/internal/m06/v1/…`` (ADR 0020): the thin slice's two reads,
    from slices 3 and 4 the three thread operations for M9 (S30-1), from phase 3 the test
    snapshot read for M9 (oaf-kernel#170), and the confirmation read M9 makes while creating an
    ``assistant_change`` (``approval_view``, R26, oaf-kernel#228).

    The reads are not ``mutating`` and are not deduplicated. ``open_thread`` and
    ``append_turns`` are mutating but **not deduplicated** (``deduplicated=False``): each is
    idempotent by its own effect — find or create on the unique ``(tenant, agent, creator,
    thread_key)``, and one append per ``(thread_id, run_id, role)`` — and M9 calls them under its
    thread lock, where a stored answer replayed for a later call (the flush of an earlier run's
    turns at the next start) would be wrong. No operation returns a secret: a frozen definition
    carries bound connection **ids** and never a credential, and a thread holds text only.
    """

    @operation(
        callers=frozenset({"orchestrator"}),
        kinds=frozenset({"run", "session", "api_key", "delegation", "job"}),
        mutating=False,
        errors=("agent.not_found",),
        max_body_bytes=DEFAULT_MAX_BODY_BYTES,
        returns_secret=False,
    )
    async def get_frozen(self, request: GetFrozenRequest) -> GetFrozenResponse:
        """The frozen definition of one agent version. M09 calls it to build an
        ``EngineRunSpec``; under a ``run`` credential it reaches a pinned child only
        (``agent.read``, ``run_scope="pinned_child"``), and under a ``job`` credential the one
        version that credential's trigger firing pins (oaf-kernel#218, section 2's rule)."""
        ...

    @operation(
        callers=frozenset({"orchestrator"}),
        kinds=frozenset({"run", "session", "api_key"}),
        mutating=False,
        errors=("agent.version_not_found",),
        max_body_bytes=DEFAULT_MAX_BODY_BYTES,
        returns_secret=False,
    )
    async def get_test_snapshot(self, request: GetTestSnapshotRequest) -> GetTestSnapshotResponse:
        """The frozen draft a test run executes, the same on every claim and resume of that run;
        M09 fetches it at every claim (oaf-kernel#170). Under a ``run`` credential, that test
        run's own snapshot only. ``agent.version_not_found`` for an unknown snapshot, or one the
        caller may not read: the code of a frozen definition that is not there."""
        ...

    # The draft of an ``assistant_change`` whose target is an agent (R26; oaf-kernel#228). M09
    # creates the pending action in ``oaf-orchestrator`` and section 2 gives it as a caller of this
    # read, so the read crosses this listener and had no row here: the glue repository's section 2
    # row needs ``approval_view`` listed among M06's internal operations too.
    #
    # The one row above that names ``auth.forbidden``: this door refuses with it itself, for a
    # confirmed target that is not an agent, as well as carrying M1's refusal of the read.
    @operation(
        callers=frozenset({"orchestrator"}),
        kinds=frozenset({"run", "session", "api_key"}),
        mutating=False,
        errors=("agent.not_found", "agent.stale_draft", "auth.forbidden"),
        max_body_bytes=DEFAULT_MAX_BODY_BYTES,
        returns_secret=False,
    )
    async def approval_view(self, request: ApprovalViewRequest) -> ApprovalViewResponse:
        """The content hash and the rendered diff of the agent's current draft, inside M09's
        ``createPendingAction`` (R26); ``agent.stale_draft`` unless ``revision`` is the current
        draft revision, and ``agent.not_found`` for an agent the caller may not read.

        A ``run`` credential only on behalf of a user (section 2's kinds). The handler serves the
        read inside ``serving_confirmed_read(request.operation_id, request.confirmed_target)``, so
        that M1 decides this ``agent.read`` as the named secondary read of the operation being
        served, bound to the one target the confirmation confirms. A confirmed target that is not
        an agent is refused here (``auth.forbidden``): the kind of the target decides which of the
        two modules renders the draft (M09 section 3).
        """
        ...

    @operation(
        callers=frozenset({"orchestrator", "triggers"}),
        kinds=frozenset({"run", "session", "api_key", "delegation", "job"}),
        mutating=False,
        errors=("agent.not_found", "agent.not_published"),
        max_body_bytes=DEFAULT_MAX_BODY_BYTES,
        returns_secret=False,
    )
    async def current_published(self, request: CurrentPublishedRequest) -> CurrentPublishedResponse:
        """The live version for entry points; ``agent.not_published`` when the agent is a draft or
        has been stopped. ``job`` is admitted because a trigger firing is a job (ruling R6)."""
        ...

    # Amended 2026-11-27, OpenAgenticFramework#597: M9's gate asks, under the assistant's own run
    # credential, what a proposed draft edit of an agent would change. A read: it writes nothing,
    # so it is neither mutating nor deduplicated.
    @operation(
        callers=frozenset({"orchestrator"}),
        kinds=frozenset({"run"}),
        mutating=False,
        errors=("agent.not_found",),
        max_body_bytes=DEFAULT_MAX_BODY_BYTES,
        returns_secret=False,
    )
    async def classify_change(self, request: ClassifyChangeRequest) -> ClassifyChangeResponse:
        """The proposed write's changed elements against the current draft, each classified by
        M09's ``CHANGE_RISK``, and whether the agent has ever been published (section 2)."""
        ...

    # OpenAgenticFramework#55: M9 stores a grant when a person answers **Always for this agent**
    # on a ``host_access`` card, under that person's session, so M06's edit-rights check decides.
    # Idempotent by its own effect (one grant per agent and host), so never replayed.
    @operation(
        callers=frozenset({"orchestrator"}),
        kinds=frozenset({"session"}),
        mutating=True,
        deduplicated=False,
        errors=("agent.not_found", "auth.forbidden"),
        max_body_bytes=DEFAULT_MAX_BODY_BYTES,
        returns_secret=False,
    )
    async def add_host_grant(self, request: HostGrantCreate) -> HostGrant:
        """Store the grant, or return the one already there for the agent and host."""
        ...

    @operation(
        callers=frozenset({"orchestrator"}),
        kinds=frozenset({"session", "api_key"}),
        mutating=True,
        deduplicated=False,
        errors=("thread.key_invalid",),
        max_body_bytes=DEFAULT_MAX_BODY_BYTES,
        returns_secret=False,
    )
    async def open_thread(self, request: OpenThreadRequest) -> OpenThreadResponse:
        """The starter's own thread of this agent with this key, created if absent (S30-1). M9
        calls it at ``startRun`` with the starter's forwarded credential."""
        ...

    @operation(
        callers=frozenset({"orchestrator"}),
        kinds=frozenset({"session", "api_key"}),
        mutating=False,
        errors=("thread.not_found",),
        max_body_bytes=DEFAULT_MAX_BODY_BYTES,
        returns_secret=False,
    )
    async def load_conversation(self, request: LoadConversationRequest) -> LoadConversationResponse:
        """The latest 50 turns of the caller's own thread, oldest first."""
        ...

    @operation(
        callers=frozenset({"orchestrator"}),
        kinds=frozenset({"session", "api_key", "run"}),
        mutating=True,
        deduplicated=False,
        errors=("thread.not_found",),
        max_body_bytes=DEFAULT_MAX_BODY_BYTES,
        returns_secret=False,
    )
    async def append_turns(self, request: AppendTurnsRequest) -> AppendTurnsResponse:
        """One succeeded run's turns, once per run: by the worker with the run's own credential
        (its own thread and run only), or by the next start's flush with the starter's."""
        ...
