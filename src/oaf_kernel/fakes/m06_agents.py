# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""M06's fakes: ``FakeAgents`` (section 6, P3-0c) and ``FakeThreads`` (the slices 3 and 4 subset).

**``FakeAgents``** implements ``AgentDefinitions``, ``AgentTemplates``, ``Memory`` and ``Knowledge``
in memory, per tenant, and the section 3 operations the suite drives (drafts, the edit lock,
publish, stop, copy, delete, knowledge sources, tests, threads and notes). Section 6, point by
point:

- ``seed_published(ctx, agent_id, frozen)`` creates a published agent at version 1; ``publish``
  increments versions and never mutates an earlier one. Every stored definition is a deep copy of
  what was handed in, and every read returns a deep copy (``FrozenAgent``'s docstring).
- Publish runs the **real** kernel test-format evaluator (``oaf_kernel.testformat.evaluate``)
  against scripted outputs (``script_test_result(test_id, output)``; an unscripted test is
  evaluated against an empty output). It pins tools through the supplied ``FakeTools`` (M05
  ``pin_tools``, ``check_usable``, ``check_bindable_on_runner``), checks the engine with the real
  ``get_engine`` and ``validate_settings`` over the supplied descriptors (M07; ``FakeEngine``'s),
  reads models through the supplied ``FakeProviders`` (M04 ``get_model``, ``get_provider``,
  ``get_defaults``), and checks allowed hosts with the kernel's ``check_allowed_host``.
- The edit lock is the real kernel rule (``oaf_kernel.editlock``'s operations over a compare-and-set
  ``FakeLockStore``) with the injectable ``FakeClock``.
- ``search`` does a plain substring match and returns ``text_only=True`` unless the set was seeded
  with vectors; it honours ``top_k`` and ``token_budget``. With vectors it fuses the two rankings
  by reciprocal rank (k = 60).
- Memory keeps messages in order per thread and enforces the thread visibility rule.
- ``fail_next(operation, code)`` raises any section 5 code or ``auth.forbidden``;
  ``set_template_edited(agent_id)`` makes ``replace_template_owned`` raise
  ``agent.template_conflict``.

**Who the caller is.** ``session`` and ``api_key`` act as their actor; roles come from
``set_role`` (default ``builder``, as ``FakeTools``), and a shareable action below admin needs the
caller to be the agent's creator or to hold a share (``share``). A ``run`` credential's scope is
read through M01's ``run_scope`` on the supplied ``FakeIdentity``: a scope with
``on_behalf_of_user_id`` is the meta assistant (R12, R20), admitted only for operations in its
``allowed_operations`` and evaluated as that user, whose lock it shares; any other run reaches only
its own thread, its own agent's notes and its pinned knowledge set (R13).

**The approved action** (R14, R26). From the assistant, ``publish`` and ``start_test_run`` read the
pending action through M09's ``get_pending_action`` (the assistant's own run may read it), and
consume it with ``consume_approved_action`` at the revision the person approved and the draft's
**current** content hash, so a draft that moved since the approval answers
``pending_action.changed_since_approval`` from M09. Any other refusal by M09 is
``agent.confirmation_required``.

**``FakeThreads``** is unchanged: the slices' three thread operations, which oaf-api's slice service
is held to until P3-5 restores the full ``Memory``.
"""

import asyncio
import copy
import hashlib
import json
import math
from collections.abc import AsyncIterator, Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any, Literal, Protocol

from pydantic import BaseModel, ConfigDict, Field, model_validator

from oaf_kernel.agent_input import input_schema_problem
from oaf_kernel.audit import AuditEntry
from oaf_kernel.context import Actor, CredentialKind, TenantContext
from oaf_kernel.contracts.m01_identity import (
    ROLE_ORDER,
    ActionSpec,
    Role,
    RunScope,
    serving_confirmed_read,
)
from oaf_kernel.contracts.m05_tools import AssignmentTarget, ToolRef
from oaf_kernel.contracts.m06_agents import (
    ACTIONS,
    ERROR_CODES,
    LOAD_CONVERSATION_TURNS,
    AgentConfiguration,
    AgentDefinitionDoc,
    AgentEngineSettings,
    AgentExample,
    AgentLimits,
    AgentVersionDoc,
    AgentVersionRef,
    ApprovalView,
    ApprovalViewRequest,
    ApprovalViewResponse,
    ChangeClass,
    ChunkIn,
    CompatibilityProblem,
    ConversationTurn,
    FrozenAgent,
    HostGrant,
    HostGrantCreate,
    IngestionOutcome,
    KnowledgeMode,
    MemorySettings,
    Message,
    ModelChoice,
    ModelSettings,
    NewerAgent,
    Note,
    PinnedAgentTool,
    PlatformRelease,
    Referrer,
    SearchChunk,
    SearchResult,
    Thread,
    ThreadMessage,
    check_allowed_host,
    check_thread_key,
    default_limits,
)
from oaf_kernel.contracts.m07_engines import EngineDescriptor, get_engine, validate_settings
from oaf_kernel.contracts.m09_orchestrator import (
    ConfirmedCall,
    DefinitionRef,
    StartRunRequest,
    classify_call,
)
from oaf_kernel.db import current_tenant_context
from oaf_kernel.editlock import LockState, NotHeld, Refuse
from oaf_kernel.editlock import acquire as lock_acquire
from oaf_kernel.editlock import is_expired as lock_expired
from oaf_kernel.editlock import renew as lock_renew
from oaf_kernel.editlock import take_over as lock_take_over
from oaf_kernel.errors import ApiError
from oaf_kernel.fakes.clock import FakeClock
from oaf_kernel.fakes.editlock import FakeLockStore
from oaf_kernel.fakes.m01_identity import confirmed_read_or_forbidden
from oaf_kernel.ids import new_id
from oaf_kernel.testformat import RunOutput, TestCase, evaluate, validate_assertion

__all__ = [
    "DEFAULT_LIMITS",
    "FAKE_AGENT_ENGINE",
    "KNOWLEDGE_PROMPT_CAP",
    "KNOWLEDGE_PROMPT_SHARE",
    "AgentDraft",
    "AgentView",
    "FakeAgents",
    "FakeAgentsInternal",
    "FakeThreads",
    "ToolUse",
    "knowledge_prompt_limit",
]

STATUS: dict[str, int] = {
    **ERROR_CODES,
    "auth.forbidden": 403,
    "auth.credential_kind_not_accepted": 403,
    "request.validation": 422,
}

#: ADR 0005 rule 1: knowledge goes in the prompt up to min(20,000 tokens, 25 % of the smallest
#: context window of the pinned and fallback models).
KNOWLEDGE_PROMPT_CAP = 20_000
KNOWLEDGE_PROMPT_SHARE = 0.25
#: P3S-10 (Gaps 4): a new one-shot agent's limits: 50 steps, 15 minutes, no spend limit, and the
#: 10-minute idle pause. A long-lived draft that names no limits gets ``default_limits(long_lived=
#: True)`` instead (24 hours).
DEFAULT_LIMITS = default_limits(long_lived=False)
#: The engine a new agent gets in this fake: one that supports every setting the suite asks for.
#: The suite's "unsupported" cases use M07's ``FakeEngine`` default descriptor, which does not.
FAKE_AGENT_ENGINE = EngineDescriptor(
    engine_id="fake-agents",
    version="1",
    image_digest="sha256:" + "a6" * 32,
    supported_settings=frozenset(
        {"verbosity", "reasoning_strategy", "memory.conversation", "memory.notes"}
    ),
    supported_provider_protocols=frozenset({"openai_chat", "anthropic_messages"}),
)
#: M07 ruling 2 (oaf-kernel#166): the reasoning strategy reaches ``validate_settings`` as this
#: setting name.
REASONING_STRATEGY_SETTING = "reasoning_strategy"
_RRF_K = 60

_OWNER_KINDS: frozenset[CredentialKind] = frozenset({"session", "api_key"})
_APPEND_KINDS: frozenset[CredentialKind] = frozenset({"session", "api_key", "run"})
_ACTIONS: dict[str, ActionSpec] = {a.name: a for a in ACTIONS}
#: The operations a ``run (on-behalf-of)`` credential is ever admitted for (section 3 *Kinds*).
_ASSISTANT_OPERATIONS = frozenset(
    {
        "listAgents",
        "createAgent",
        "getAgent",
        "updateAgentDraft",
        "publishAgent",
        "getAgentVersion",
        "acquireAgentLock",
        "renewAgentLock",
        "releaseAgentLock",
        "startAgentTestRun",
    }
)
_CONFIRMED_OPERATIONS = frozenset({"publishAgent", "startAgentTestRun"})


def _error(code: str, **details: Any) -> ApiError:
    return ApiError(code, status=STATUS.get(code, 400), details=details or None)


def _rank(role: Role) -> int:
    return ROLE_ORDER.index(role)


def knowledge_prompt_limit(context_windows: Iterable[int | None]) -> int:
    """ADR 0005 rule 1: the most knowledge tokens that still go in the prompt. A model with no
    known window does not lower it; with none known, the cap alone."""
    known = [w for w in context_windows if w is not None]
    if not known:
        return KNOWLEDGE_PROMPT_CAP
    return min(KNOWLEDGE_PROMPT_CAP, math.floor(min(known) * KNOWLEDGE_PROMPT_SHARE))


# ---------------------------------------------------------------- the draft


class ToolUse(BaseModel):
    """One tool of a draft: the version it asks for, and the two per-tool flags (section 1)."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    tool_id: str = Field(min_length=1)
    schema_version: int = Field(ge=1)
    approval_off: bool = False
    safe_after_untrusted: bool = False


class AgentDraft(BaseModel):
    """Section 1 ``agents``, the draft: what ``updateAgentDraft`` writes. ``fallback`` is an
    explicit list or ``"use_tenant"``; ``child_agents`` are agent ids, pinned at publish;
    ``connections`` are the connections the agent binds."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    name: str = Field(min_length=1)
    prompt: str = ""
    specialisation: str | None = None
    role: str | None = None
    purpose: str | None = None
    avatar_file_id: str | None = None
    background_knowledge: str | None = None
    guidelines: str | None = None
    examples: tuple[AgentExample, ...] = ()
    model: ModelChoice | None = None
    reasoning_strategy: str | None = None
    creativity: float | None = Field(default=None, ge=0.0, le=1.0)
    max_tokens: int | None = Field(default=None, ge=1)
    fallback: tuple[ModelChoice, ...] | Literal["use_tenant"] = ()
    engine_id: str = FAKE_AGENT_ENGINE.engine_id
    engine_version: str = FAKE_AGENT_ENGINE.version
    engine_settings: dict[str, Any] = Field(default_factory=dict)
    tools: tuple[ToolUse, ...] = ()
    child_agents: tuple[str, ...] = ()
    memory: MemorySettings = MemorySettings()
    input_schema: dict[str, Any] | None = None
    output_schema: dict[str, Any] | None = None
    limits: AgentLimits = DEFAULT_LIMITS
    runner_labels: frozenset[str] = frozenset()
    allowed_hosts: tuple[str, ...] = ()
    connections: frozenset[str] = frozenset()
    summary_only: bool = False
    long_lived: bool = False

    @model_validator(mode="before")
    @classmethod
    def _long_lived_default_limits(cls, data: Any) -> Any:
        """P3S-10: a long-lived agent's run-time default is 24 hours, not 15 minutes. Only when
        the draft names no limits of its own; named limits are kept as they are."""
        if isinstance(data, dict) and data.get("long_lived") is True and "limits" not in data:
            return {**data, "limits": default_limits(long_lived=True)}
        return data


class AgentView(BaseModel):
    """What ``getAgent`` answers in this fake: the draft, its state and revision (the ETag), the
    current version and the lock holder."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    id: str
    state: Literal["draft", "published"]
    revision: int
    current_version: int | None
    lock_holder: str | None
    draft: AgentDraft
    # OpenAgenticFramework#597: never published while null; a stopped agent keeps it.
    first_published_at: datetime | None = None
    last_live_version: int | None = None
    # True while the draft differs from the live version; false with no live version.
    unpublished_changes: bool = False


# ---------------------------------------------------------------- the modules it calls


class _Tools(Protocol):
    async def pin_tools(self, ctx: TenantContext, refs: list[ToolRef]) -> list[Any]: ...
    async def newer_versions(self, ctx: TenantContext, pins: list[Any]) -> list[Any]: ...
    async def check_usable(
        self, ctx: TenantContext, connection_ids: list[str], target: AssignmentTarget | None
    ) -> None: ...
    async def check_bindable_on_runner(
        self, ctx: TenantContext, connection_ids: list[str], remote: bool
    ) -> None: ...


class _Providers(Protocol):
    async def get_model(self, ctx: TenantContext, provider_id: str, model_name: str) -> Any: ...
    async def get_provider(self, ctx: TenantContext, provider_id: str) -> Any: ...
    async def get_defaults(self, ctx: TenantContext) -> Any: ...


class _Identity(Protocol):
    async def run_scope(self, ctx: TenantContext, run_id: str) -> RunScope: ...


# ---------------------------------------------------------------- rows


@dataclass
class _Source:
    id: str
    name: str
    text: str
    tokens: int


@dataclass
class _Set:
    id: str
    tenant: str
    agent_id: str
    fingerprint: tuple[str, ...]
    status: Literal["building", "ready", "failed"] = "building"
    token_count: int = 0
    embedding_model: str | None = None
    embedding_dimension: int | None = None
    chunks: list[ChunkIn] = field(default_factory=list)
    reason_code: str | None = None


@dataclass
class _Agent:
    id: str
    tenant: str
    creator: str
    draft: AgentDraft
    state: Literal["draft", "published"] = "draft"
    revision: int = 1
    current_version: int | None = None
    last_version: int = 0
    versions: dict[int, FrozenAgent] = field(default_factory=dict)
    published_drafts: dict[int, AgentDraft] = field(default_factory=dict)
    # OpenAgenticFramework#597: set by the first publish and never cleared; the version live
    # before a stop (kept by it, moved by every publish and roll back); each version's draft hash.
    first_published_at: datetime | None = None
    last_live_version: int | None = None
    published_hashes: dict[int, str] = field(default_factory=dict)
    sources: dict[str, _Source] = field(default_factory=dict)
    knowledge_set_id: str | None = None
    shares: dict[str, set[str]] = field(default_factory=dict)
    created_by_run: str | None = None
    installation_id: str | None = None
    template_digest: str | None = None


@dataclass
class _MemThread:
    id: str
    tenant: str
    agent_id: str
    key: str | None
    kind: Literal["ui", "api"]
    owner_user: str | None
    owner_key: str | None
    messages: list[tuple[str, Message]] = field(default_factory=list)


@dataclass
class _Caller:
    """Who a context acts as for M06: the subject roles and shares are evaluated for, the lock
    holder, and the assistant's run scope when it is one."""

    subject: str
    holder: str
    scope: RunScope | None = None

    @property
    def assistant(self) -> bool:
        return self.scope is not None and self.scope.on_behalf_of_user_id is not None


def _canonical(value: Any) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), default=str)


class FakeAgents:
    """M06 in memory, per tenant (section 6)."""

    def __init__(
        self,
        *,
        tools: _Tools,
        providers: _Providers,
        engines: Sequence[EngineDescriptor] = (FAKE_AGENT_ENGINE,),
        identity: _Identity | None = None,
        orchestrator: Any = None,
        triggers: Any = None,
        clock: FakeClock | None = None,
        platform_names: frozenset[str] = frozenset({"oaf-api", "oaf-orchestrator", "postgres"}),
    ) -> None:
        self.tools = tools
        self.providers = providers
        self.engines = tuple(engines)
        self.identity = identity
        self.orchestrator = orchestrator
        self.triggers = triggers
        self.clock = clock or FakeClock()
        self.platform_names = platform_names
        self._agents: dict[tuple[str, str], _Agent] = {}
        self._locks = FakeLockStore()
        self._roles: dict[str, Role] = {}
        self._key_creators: dict[str, str] = {}
        self._snapshots: dict[tuple[str, str], tuple[str, FrozenAgent]] = {}
        self._references: dict[tuple[str, Referrer], frozenset[AgentVersionRef]] = {}
        self._sets: dict[tuple[str, str], _Set] = {}
        self._threads: dict[tuple[str, str], _MemThread] = {}
        self._notes: dict[tuple[str, str], Note] = {}
        self._tests: dict[tuple[str, str], tuple[str, TestCase]] = {}
        self._test_outputs: dict[str, RunOutput] = {}
        self._undo: dict[str, tuple[str, str, str]] = {}  # request id -> (run, operation, agent)
        self._assistant_runs: dict[tuple[str, str], str] = {}  # (tenant, run) -> on-behalf-of user
        self._template_edited: set[str] = set()
        # OpenAgenticFramework#55: (tenant, agent) -> host -> its grant, in the order added.
        self._host_grants: dict[tuple[str, str], dict[str, HostGrant]] = {}
        self._fail_next: dict[str, str] = {}
        self._row_locks: dict[tuple[str, str], asyncio.Lock] = {}
        self._move_delays: list[asyncio.Event] = []
        #: Every call another module would see, and what it was for.
        self.calls: list[tuple[str, tuple[str, ...]]] = []
        self.audit: list[AuditEntry] = []
        #: Section 4, in the order written: ``(tenant, type, payload)``.
        self.events: list[tuple[str, str, dict[str, Any]]] = []
        self.test_results: list[dict[str, Any]] = []

    # --- setup -----------------------------------------------------------------------------

    def set_role(self, subject_id: str, role: Role) -> None:
        """A user's or an API key's role in its tenant (M01's membership, as this fake reads it)."""
        self._roles[subject_id] = role

    def set_key_creator(self, api_key_id: str, user_id: str) -> None:
        """``api_keys.created_by``."""
        self._key_creators[api_key_id] = user_id

    def share(self, tenant: str, agent_id: str, subject_id: str, actions: Iterable[str]) -> None:
        """A team share of the agent with ``subject_id``, for the listed shareable actions."""
        row = self._agents[(tenant, agent_id)]
        for name in actions:
            if not _ACTIONS[name].shareable:
                raise ValueError(f"{name} is not shareable")
            row.shares.setdefault(subject_id, set()).add(name)

    def fail_next(self, operation: str, code: str) -> None:
        if code not in STATUS:
            raise ValueError(f"not a code this fake raises: {code!r}")
        self._fail_next[operation] = code

    def set_template_edited(self, agent_id: str) -> None:
        self._template_edited.add(agent_id)

    def script_test_result(self, test_id: str, output: RunOutput | Mapping[str, Any]) -> None:
        """The output the agent's test run produces; publish evaluates the test against it."""
        self._test_outputs[test_id] = (
            output if isinstance(output, RunOutput) else RunOutput(data=dict(output))
        )

    def seed_published(self, ctx: TenantContext, agent_id: str, frozen: FrozenAgent) -> None:
        """A published agent at version 1, created by ``ctx``'s actor."""
        draft = AgentDraft(
            name=frozen.configuration.name,
            prompt=frozen.configuration.prompt,
            model=frozen.model.model,
            engine_id=frozen.engine_id,
            engine_version=frozen.engine_version,
        )
        row = _Agent(id=agent_id, tenant=ctx.tenant_id, creator=ctx.actor.id, draft=draft)
        row.versions[1] = frozen.model_copy(deep=True)
        row.published_drafts[1] = draft
        row.state, row.current_version, row.last_version = "published", 1, 1
        self._agents[(ctx.tenant_id, agent_id)] = row

    # --- reading the store, for tests ------------------------------------------------------

    def ingestion_requests(self, tenant: str) -> list[str]:
        """Knowledge sets still building: one ingestion system run each (ADR 0005 rule 7)."""
        return [s.id for (t, _), s in self._sets.items() if t == tenant and s.status == "building"]

    def ingest(
        self,
        tenant: str,
        knowledge_set_id: str,
        *,
        vectors: Mapping[str, Sequence[float]] | None = None,
        embedding_model: str | None = None,
    ) -> None:
        """What the ingestion system run does, in one step: one chunk per source, then complete.
        ``vectors`` maps a source id to its chunk's embedding."""
        row = self._sets[(tenant, knowledge_set_id)]
        agent = self._agents[(tenant, row.agent_id)]
        dimension = None
        for chunk_no, source_id in enumerate(row.fingerprint):
            source = agent.sources[source_id]
            found = None if vectors is None else vectors.get(source_id)
            vector = None if found is None else tuple(found)
            dimension = len(vector) if vector is not None else dimension
            row.chunks.append(
                ChunkIn(
                    source_id=source_id,
                    chunk_no=chunk_no,
                    text=source.text,
                    tokens=source.tokens,
                    embedding=vector,
                    embedding_model=embedding_model if vector is not None else None,
                )
            )
        row.status = "ready"
        row.token_count = sum(c.tokens for c in row.chunks)
        if vectors is not None:
            row.embedding_model, row.embedding_dimension = embedding_model, dimension
        self._emit(
            tenant,
            "agents.knowledge_set.ready",
            {
                "agent_id": row.agent_id,
                "knowledge_set_id": row.id,
                "mode": self._mode_hint(row),
                "embedded": vectors is not None,
            },
        )

    def frozen_versions(self, tenant: str, agent_id: str) -> dict[int, FrozenAgent]:
        row = self._agents[(tenant, agent_id)]
        return {v: f.model_copy(deep=True) for v, f in row.versions.items()}

    def knowledge_set_status(self, tenant: str, knowledge_set_id: str) -> str:
        return self._sets[(tenant, knowledge_set_id)].status

    # --- helpers ---------------------------------------------------------------------------

    def _enter(self, operation: str, *ids: str) -> None:
        self.calls.append((operation, ids))
        if (code := self._fail_next.pop(operation, None)) is not None:
            raise _error(code)

    def _emit(self, tenant: str, event_type: str, payload: dict[str, Any]) -> None:
        self.events.append((tenant, event_type, payload))

    def _record(
        self,
        ctx: TenantContext,
        caller: _Caller | None,
        action: str,
        target_kind: str,
        target_id: str,
        after: dict[str, Any] | None = None,
    ) -> None:
        actor, source = ctx.actor, ctx.source
        if caller is not None and caller.assistant:
            assert caller.scope is not None and caller.scope.on_behalf_of_user_id is not None
            actor = Actor(kind="user", id=caller.scope.on_behalf_of_user_id)
            source = "assistant"
        self.audit.append(
            AuditEntry(
                tenant_id=ctx.tenant_id,
                actor=actor,
                source=source,
                action=action,
                target_kind=target_kind,
                target_id=target_id,
                before=None,
                after=after,
                at=self.clock.now(),
                request_id=ctx.request_id,
            )
        )

    async def _scope(self, ctx: TenantContext) -> RunScope:
        if self.identity is None:
            raise _error("auth.forbidden")
        try:
            return await self.identity.run_scope(ctx, ctx.actor.id)
        except ApiError:
            raise _error("auth.forbidden") from None

    def _role(self, subject: str) -> Role:
        return self._roles.get(subject, "builder")

    async def _caller(self, ctx: TenantContext, operation_id: str) -> _Caller:
        """The caller for a section 3 operation, or the refusal of its credential kind."""
        if ctx.request_id in self._undo:
            run_id, op, _ = self._undo[ctx.request_id]
            if op != operation_id:
                raise _error("auth.forbidden")
            return _Caller(subject=ctx.actor.id, holder=ctx.actor.id)
        if ctx.credential in _OWNER_KINDS:
            return _Caller(subject=ctx.actor.id, holder=ctx.actor.id)
        if ctx.credential == "run":
            scope = await self._scope(ctx)
            user = scope.on_behalf_of_user_id
            if user is None or operation_id not in _ASSISTANT_OPERATIONS:
                raise _error("auth.credential_kind_not_accepted")
            if scope.allowed_operations is None or operation_id not in scope.allowed_operations:
                raise _error("auth.forbidden")
            self._assistant_runs[(ctx.tenant_id, self._run_of(ctx))] = user
            return _Caller(subject=user, holder=user, scope=scope)
        raise _error("auth.credential_kind_not_accepted")

    def _may(self, caller: _Caller, action: str, row: _Agent | None) -> bool:
        spec = _ACTIONS[action]
        role = self._role(caller.subject)
        if _rank(role) < _rank(spec.min_role):
            return False
        if row is None or not spec.shareable or _rank(role) >= _rank("admin"):
            return True
        creators = {caller.subject, self._key_creators.get(caller.subject)}
        return row.creator in creators or action in row.shares.get(caller.subject, set())

    def _agent(self, ctx: TenantContext, agent_id: str) -> _Agent:
        row = self._agents.get((ctx.tenant_id, agent_id))
        if row is None:
            raise _error("agent.not_found")
        return row

    def _authorized(self, caller: _Caller, action: str, row: _Agent) -> None:
        if not self._may(caller, "agent.read", row):
            raise _error("agent.not_found")  # an agent the caller cannot see does not exist
        if not self._may(caller, action, row):
            raise _error("auth.forbidden")

    def _lock_key(self, row: _Agent) -> str:
        return f"{row.tenant}:{row.id}"

    async def _require_lock(self, row: _Agent, caller: _Caller) -> None:
        state = await self._locks.load(self._lock_key(row))
        now = self.clock.now()
        if state is not None and not lock_expired(state, now):
            if state.holder_user_id == caller.holder:
                return
            raise _error("agent.locked", holder=state.holder_user_id)
        raise _error("agent.lock_not_held")

    def _view(self, row: _Agent, lock: LockState | None) -> AgentView:
        holder = None
        if lock is not None and not lock_expired(lock, self.clock.now()):
            holder = lock.holder_user_id
        return AgentView(
            id=row.id,
            state=row.state,
            revision=row.revision,
            current_version=row.current_version,
            lock_holder=holder,
            draft=row.draft.model_copy(deep=True),  # never the stored draft's own mappings
            first_published_at=row.first_published_at,
            last_live_version=row.last_live_version,
            unpublished_changes=(
                row.current_version is not None
                and row.published_hashes.get(row.current_version) != self._draft_hash(row)
            ),
        )

    @staticmethod
    def _draft_hash(row: _Agent) -> str:
        """The draft's content, without its revision: what ``unpublished_changes`` compares
        (OpenAgenticFramework#597)."""
        body = {"draft": row.draft.model_dump(mode="json"), "sources": sorted(row.sources)}
        return "sha256:" + hashlib.sha256(_canonical(body).encode()).hexdigest()

    def _content_hash(self, row: _Agent) -> str:
        body = {
            "revision": row.revision,
            "draft": row.draft.model_dump(mode="json"),
            "sources": sorted(row.sources),
        }
        return "sha256:" + hashlib.sha256(_canonical(body).encode()).hexdigest()

    def _diff(self, row: _Agent) -> str:
        # The last published version (OpenAgenticFramework#597): the live one, or for a stopped
        # agent the one live when it stopped, which after a roll back is not always the highest.
        before = (
            row.published_drafts[row.last_live_version].model_dump(mode="json")
            if row.last_live_version is not None
            else {}
        )
        after = row.draft.model_dump(mode="json")
        lines = []
        for name in sorted(set(before) | set(after)):
            if before.get(name) != after.get(name):
                lines.append(
                    f"{name}: {_canonical(before.get(name))} -> {_canonical(after.get(name))}"
                )
        return "\n".join(lines)

    def _bump(self, row: _Agent) -> None:
        row.revision += 1

    @staticmethod
    def _snapshot(row: _Agent) -> _Agent:
        """An immutable picture of the draft as it is now: its revision, sources and knowledge
        set and a deep copy of every field. Publish and a test run check, approve and freeze
        **this**, never the live draft, which any await lets another write change."""
        return copy.deepcopy(row)

    async def _still_current(self, row: _Agent, snapshot: _Agent, caller: _Caller) -> None:
        """Right before a store: the live draft is still the snapshot's revision and the caller
        still holds the edit lock. The caller stores with no await after this returns."""
        state = await self._locks.load(self._lock_key(row))  # the last await before the store
        # A published agent publishes its next version (OpenAgenticFramework#597), so the guard
        # against two publishes of one picture is the version counter, not the state.
        if row.revision != snapshot.revision or row.last_version != snapshot.last_version:
            if caller.assistant:
                raise _error("pending_action.changed_since_approval")
            raise _error("agent.stale_draft")
        if state is None or lock_expired(state, self.clock.now()):
            raise _error("agent.lock_not_held")
        if state.holder_user_id != caller.holder:
            raise _error("agent.locked", holder=state.holder_user_id)

    # --- drafts (section 3) ---------------------------------------------------------------

    async def create_agent(
        self,
        ctx: TenantContext,
        name: str,
        *,
        specialisation: str | None = None,
        **fields: Any,
    ) -> AgentView:
        self._enter("create_agent")
        caller = await self._caller(ctx, "createAgent")
        if not self._may(caller, "agent.edit", None):
            raise _error("auth.forbidden")
        if specialisation is not None and specialisation not in _SPECIALISATIONS:
            raise _error("agent.specialisation_not_found")
        if fields.get("model") is None:
            defaults = await self.providers.get_defaults(ctx)
            if defaults.new_agent_model is not None:
                fields["model"] = ModelChoice(
                    provider_id=defaults.new_agent_model.provider_id,
                    model_name=defaults.new_agent_model.model_name,
                )
        seeded = _SPECIALISATIONS.get(specialisation or "", {})
        draft = AgentDraft.model_validate(
            {"name": name, "specialisation": specialisation, **seeded, **fields}
        )
        row = _Agent(id=new_id("agt"), tenant=ctx.tenant_id, creator=caller.subject, draft=draft)
        if caller.assistant:
            row.created_by_run = self._run_of(ctx)
        self._agents[(ctx.tenant_id, row.id)] = row
        decision = await lock_acquire(
            self._locks, self._lock_key(row), caller.holder, self.clock.now()
        )
        assert not isinstance(decision, Refuse)
        self._record(ctx, caller, "agents.agent.created", "agent", row.id, {"name": name})
        self._audit_tool_flags(ctx, caller, row, AgentDraft(name=name), draft)
        self._emit(
            ctx.tenant_id,
            "agents.agent.created",
            {"agent_id": row.id, "name": name, "specialisation": specialisation},
        )
        return self._view(row, decision.state)

    @staticmethod
    def _run_of(ctx: TenantContext) -> str:
        return ctx.actor.id  # a run credential's subject is its run (M01 ``run_scope``)

    async def get_agent(self, ctx: TenantContext, agent_id: str) -> AgentView:
        self._enter("get_agent", agent_id)
        caller = await self._caller(ctx, "getAgent")
        row = self._agent(ctx, agent_id)
        self._authorized(caller, "agent.read", row)
        return self._view(row, await self._locks.load(self._lock_key(row)))

    async def update_draft(
        self, ctx: TenantContext, agent_id: str, if_match: int, **fields: Any
    ) -> AgentView:
        self._enter("update_draft", agent_id)
        caller = await self._caller(ctx, "updateAgentDraft")
        row = self._agent(ctx, agent_id)
        self._authorized(caller, "agent.edit", row)
        await self._require_lock(row, caller)
        if if_match != row.revision:
            raise _error("agent.stale_draft")
        before = row.draft
        try:
            draft = AgentDraft.model_validate({**before.model_dump(), **fields})
        except ValueError:
            raise _error("request.validation") from None
        if input_schema_problem(draft.input_schema) is not None:
            raise _error("request.validation")  # OpenAgenticFramework#593 point 1
        for host in draft.allowed_hosts:
            check_allowed_host(host, self.platform_names)
        if fields.get("tools"):
            await self.tools.pin_tools(
                ctx,
                [ToolRef(tool_id=t.tool_id, schema_version=t.schema_version) for t in draft.tools],
            )  # an unknown version is ``tool.version_not_found`` now, not at publish
        row.draft = draft
        self._bump(row)
        self._record(
            ctx, caller, "agents.agent.updated", "agent", row.id, {"fields": sorted(fields)}
        )
        self._audit_tool_flags(ctx, caller, row, before, draft)
        return self._view(row, await self._locks.load(self._lock_key(row)))

    def _audit_tool_flags(
        self,
        ctx: TenantContext,
        caller: _Caller,
        row: _Agent,
        before: AgentDraft,
        after: AgentDraft,
    ) -> None:
        """``approval_off`` and ``safe_after_untrusted`` are audited when they are turned on."""
        old = {t.tool_id: t for t in before.tools}
        for use in after.tools:
            prior = old.get(use.tool_id)
            for flag in ("approval_off", "safe_after_untrusted"):
                if getattr(use, flag) and not (prior is not None and getattr(prior, flag)):
                    self._record(
                        ctx, caller, f"agents.tool.{flag}", "agent", row.id, {"tool": use.tool_id}
                    )

    # --- the edit lock -------------------------------------------------------------------

    async def acquire_lock(self, ctx: TenantContext, agent_id: str) -> LockState:
        self._enter("acquire_lock", agent_id)
        caller = await self._caller(ctx, "acquireAgentLock")
        row = self._agent(ctx, agent_id)
        self._authorized(caller, "agent.edit", row)
        decision = await lock_acquire(
            self._locks, self._lock_key(row), caller.holder, self.clock.now()
        )
        if isinstance(decision, Refuse):
            raise _error("agent.locked", holder=decision.holder)
        return decision.state

    async def renew_lock(self, ctx: TenantContext, agent_id: str) -> LockState:
        self._enter("renew_lock", agent_id)
        caller = await self._caller(ctx, "renewAgentLock")
        row = self._agent(ctx, agent_id)
        self._authorized(caller, "agent.edit", row)
        decision = await lock_renew(
            self._locks, self._lock_key(row), caller.holder, self.clock.now()
        )
        if isinstance(decision, NotHeld):
            raise _error("agent.lock_not_held")
        return decision.state

    async def take_over_lock(self, ctx: TenantContext, agent_id: str) -> LockState:
        self._enter("take_over_lock", agent_id)
        if ctx.credential != "session":
            raise _error("auth.credential_kind_not_accepted")
        caller = await self._caller(ctx, "takeOverAgentLock")
        row = self._agent(ctx, agent_id)
        if not self._may(caller, "agent.lock_takeover", row):
            raise _error("auth.forbidden")
        before = await self._locks.load(self._lock_key(row))
        decision = await lock_take_over(
            self._locks, self._lock_key(row), caller.holder, self.clock.now()
        )
        self._record(
            ctx,
            caller,
            "agents.lock.taken_over",
            "agent",
            row.id,
            {"from": None if before is None else before.holder_user_id},
        )
        return decision.state

    # --- publish -------------------------------------------------------------------------

    async def _check_approval(
        self,
        ctx: TenantContext,
        caller: _Caller,
        row: _Agent,
        operation_id: str,
        approved_action_id: str | None,
    ) -> None:
        if not caller.assistant:
            return
        if approved_action_id is None or self.orchestrator is None:
            raise _error("agent.confirmation_required")
        try:
            action = await self.orchestrator.get_pending_action(ctx, approved_action_id)
        except ApiError:
            raise _error("agent.confirmation_required") from None
        confirms = action.confirms
        if confirms is None:
            raise _error("agent.confirmation_required")
        # No ``request_digest``: binding an approval to one request body needs M06's contract to
        # name which fields of the operation's request are digested, which is a design change and
        # not this fake's to invent (oaf-kernel#204). So a bound approval -- one whose
        # ``ConfirmedCall`` carries a digest -- is refused here **by construction**, the approved
        # call included. Read that as a gap waiting on the contract, never as the design.
        call = ConfirmedCall(
            operation_id=operation_id,
            target_kind="agent",
            target_id=row.id,
            revision=confirms.revision,
        )
        try:
            await self.orchestrator.consume_approved_action(
                ctx, approved_action_id, call, self._content_hash(row)
            )
        except ApiError as exc:
            if exc.code == "pending_action.changed_since_approval":
                raise
            raise _error("agent.confirmation_required") from None

    def _person_context(self, ctx: TenantContext, caller: _Caller) -> TenantContext:
        """The checks other modules run for a person (M05's ``check_usable``, M04's
        ``get_provider``, M09's ``start_run`` of a test run) run for the assistant's on-behalf-of
        user, whose permissions are the ceiling (R20). The credential hash stays the run's."""
        if not caller.assistant:
            return ctx
        return ctx.model_copy(
            update={"credential": "session", "actor": Actor(kind="user", id=caller.holder)}
        )

    async def _run_tests(self, row: _Agent) -> list[str]:
        failed: list[str] = []
        for (tenant, test_id), (agent_id, case) in self._tests.items():
            if tenant != row.tenant or agent_id != row.id:
                continue
            output = self._test_outputs.get(test_id, RunOutput(data={}))
            outcome = await evaluate(case, output)
            self.test_results.append(
                {"tenant": tenant, "test_id": test_id, "agent_id": row.id, "passed": outcome.passed}
            )
            if not outcome.passed:
                failed.append(test_id)
        return failed

    async def _freeze(
        self, ctx: TenantContext, caller: _Caller, row: _Agent, *, for_publish: bool
    ) -> FrozenAgent:
        """The draft, every reference pinned now; the checks publish and a test snapshot share."""
        draft = row.draft
        if draft.model is None:
            raise _error("agent.setting_unsupported", setting="model")
        if input_schema_problem(draft.input_schema) is not None:
            raise _error("request.validation")  # checked again before freezing (#593 point 1)
        if draft.fallback == "use_tenant":
            order = (await self.providers.get_defaults(ctx)).fallback_order
            fallback = tuple(
                ModelChoice(provider_id=m.provider_id, model_name=m.model_name) for m in order
            )
        else:
            fallback = draft.fallback
        models = [draft.model, *fallback]
        infos = [await self.providers.get_model(ctx, m.provider_id, m.model_name) for m in models]
        for info in infos:
            if draft.tools and not info.capabilities.tools:
                raise _error("agent.model_lacks_capability", capability="tools")
        reasoning = draft.reasoning_strategy
        if reasoning is not None and reasoning not in infos[0].capabilities.reasoning_modes:
            raise _error("agent.model_lacks_capability", capability="reasoning_modes")
        if draft.summary_only and draft.memory.conversation:
            raise _error("agent.setting_unsupported", setting="memory.conversation")
        descriptor = get_engine(self.engines, draft.engine_id, draft.engine_version)
        names: dict[str, Any] = dict(draft.engine_settings)
        if reasoning is not None:
            names[REASONING_STRATEGY_SETTING] = reasoning
        if draft.memory.conversation:
            names["memory.conversation"] = True
        if draft.memory.notes:
            names["memory.notes"] = True
        provider = await self.providers.get_provider(
            self._person_context(ctx, caller), draft.model.provider_id
        )
        try:
            validate_settings(
                descriptor,
                AgentEngineSettings.model_validate(names),
                infos[0],
                protocol=provider.protocol,
            )
        except ApiError as exc:
            if exc.code == "engine.setting_unsupported":
                raise _error("agent.setting_unsupported", **(exc.details or {})) from None
            raise
        hosts = tuple(check_allowed_host(h, self.platform_names) for h in draft.allowed_hosts)
        children: list[AgentVersionRef] = []
        for child_id in draft.child_agents:
            child = self._agents.get((ctx.tenant_id, child_id))
            if child is None or child.current_version is None:
                raise _error("agent.child_not_published", agent_id=child_id)
            children.append(AgentVersionRef(id=child_id, version=child.current_version))
        pins = await self.tools.pin_tools(
            ctx, [ToolRef(tool_id=t.tool_id, schema_version=t.schema_version) for t in draft.tools]
        )
        if draft.connections:
            # A test snapshot's are checked as publish's are (OpenAgenticFramework#671, M06 item 1;
            # ``oaf-api`` already resolved both the same way, only this fake did not).
            m05 = self._person_context(ctx, caller)
            this_agent = AssignmentTarget(target_kind="agent", target_id=row.id)
            await self.tools.check_usable(m05, sorted(draft.connections), this_agent)
            if for_publish and draft.runner_labels:
                await self.tools.check_bindable_on_runner(m05, sorted(draft.connections), True)
        knowledge_set_id: str | None = None
        mode: KnowledgeMode | None = None
        if row.sources:
            knowledge = self._sets.get((row.tenant, row.knowledge_set_id or ""))
            if knowledge is None or knowledge.status != "ready":
                raise _error("agent.knowledge_not_ready")
            limit = knowledge_prompt_limit(i.context_window for i in infos)
            knowledge_set_id = knowledge.id
            mode = "prompt" if knowledge.token_count <= limit else "indexed"
        frozen = FrozenAgent(
            configuration=AgentConfiguration(
                name=draft.name,
                prompt=draft.prompt,
                specialisation=draft.specialisation,
                role=draft.role,
                purpose=draft.purpose,
                avatar_file_id=draft.avatar_file_id,
                background_knowledge=draft.background_knowledge,
                guidelines=draft.guidelines,
            ),
            examples=draft.examples,
            model=ModelSettings(
                model=draft.model,
                reasoning_strategy=reasoning,
                creativity=draft.creativity,
                max_tokens=draft.max_tokens,
                fallback=fallback,
                provider_ids=frozenset(m.provider_id for m in models),
            ),
            engine_id=draft.engine_id,
            engine_version=draft.engine_version,
            engine_settings=AgentEngineSettings.model_validate(
                copy.deepcopy(draft.engine_settings)
            ),
            tools=tuple(
                PinnedAgentTool(
                    pin=pin,
                    approval_off=use.approval_off,
                    safe_after_untrusted=use.safe_after_untrusted,
                )
                for pin, use in zip(pins, draft.tools, strict=True)
            ),
            child_agents=tuple(children),
            knowledge_set_id=knowledge_set_id,
            knowledge_mode=mode,
            memory=draft.memory,
            input_schema=copy.deepcopy(draft.input_schema),
            output_schema=copy.deepcopy(draft.output_schema),
            limits=draft.limits,
            runner_labels=draft.runner_labels,
            allowed_hosts=hosts,
            bound_connection_ids=draft.connections,
            summary_only=draft.summary_only,
            long_lived=draft.long_lived,
            installation_id=row.installation_id,
        )
        return frozen.model_copy(deep=True)

    async def publish(
        self,
        ctx: TenantContext,
        agent_id: str,
        if_match: int,
        *,
        override_failing_tests: str | None = None,
        approved_action_id: str | None = None,
    ) -> AgentVersionRef:
        self._enter("publish", agent_id)
        caller = await self._caller(ctx, "publishAgent")
        row = self._agent(ctx, agent_id)
        self._authorized(caller, "agent.publish", row)
        await self._require_lock(row, caller)
        if if_match != row.revision:
            raise _error("agent.stale_draft")
        # Taken before the approval is checked: the approval is consumed against this picture's
        # hash, and this picture is what is frozen and stored, so nothing written after it can be
        # published under it.
        snapshot = self._snapshot(row)
        await self._check_approval(ctx, caller, snapshot, "publishAgent", approved_action_id)
        failed = await self._run_tests(snapshot)
        if failed and override_failing_tests is None:
            raise _error("agent.tests_failed", tests=failed)
        frozen = await self._freeze(ctx, caller, snapshot, for_publish=True)
        await self._still_current(row, snapshot, caller)
        # No await from here to the end of the store.
        version = row.last_version + 1
        row.versions[version] = frozen.model_copy(deep=True)
        row.published_drafts[version] = snapshot.draft
        if frozen.child_agents:
            # The parent version pins its children: they cannot be deleted while it can run.
            referrer = Referrer(kind="agent", id=row.id, version=version)
            self._references[(ctx.tenant_id, referrer)] = frozenset(frozen.child_agents)
        row.published_hashes[version] = self._draft_hash(snapshot)
        row.last_version = row.current_version = row.last_live_version = version
        row.state = "published"
        if row.first_published_at is None:
            row.first_published_at = self.clock.now()
        overridden = bool(failed)
        if overridden:
            self._record(
                ctx,
                caller,
                "agents.tests.overridden",
                "agent",
                row.id,
                {"reason": override_failing_tests, "failed": failed},
            )
        self._record(
            ctx,
            caller,
            "agents.version.published",
            "agent",
            row.id,
            {"version": version, "tests_overridden": overridden},
        )
        self._emit(
            ctx.tenant_id,
            "agents.version.published",
            {"agent_id": row.id, "version": version, "tests_overridden": overridden},
        )
        await self._follow_triggers(ctx, row)
        return AgentVersionRef(id=row.id, version=version)

    def delay_next_trigger_move(self) -> asyncio.Event:
        """The next entry-point move waits, after its commit and before it re-reads the agent,
        until the answer is set: a delayed move (OpenAgenticFramework#597)."""
        gate = asyncio.Event()
        self._move_delays.append(gate)
        return gate

    async def _follow_triggers(self, ctx: TenantContext, row: _Agent) -> None:
        """Move the agent's entry points to the version current **at this call**, re-read under
        the agent's row lock and held until M11 answers (section 3 *Changing a published agent*
        item 3): so overlapping publishes, roll backs and stops each end by sending the newest
        state, and a delayed move never sends an older version."""
        if self._move_delays:
            await self._move_delays.pop(0).wait()
        lock = self._row_locks.setdefault((row.tenant, row.id), asyncio.Lock())
        async with lock:
            if row.current_version is not None:
                version, enabled = row.current_version, True
            elif row.last_live_version is not None:
                version, enabled = row.last_live_version, False
            else:
                return
            await self._toggle_triggers(ctx, row, version, enabled)

    async def _toggle_triggers(
        self, ctx: TenantContext, row: _Agent, version: int, enabled: bool
    ) -> None:
        if self.triggers is None:
            return
        from oaf_kernel.contracts.m11_triggers import TriggerTarget

        self.calls.append(("m11.set_triggers_enabled_for", (row.id, str(version), str(enabled))))
        await self.triggers.set_triggers_enabled_for(
            ctx, TriggerTarget(kind="agent", id=row.id, version=version), enabled
        )

    async def rollback(self, ctx: TenantContext, agent_id: str, version: int) -> AgentView:
        """``rollbackAgent`` (OpenAgenticFramework#597): another retained version of a published
        agent goes live; the draft is not touched. A roll back to the current version changes
        nothing and records nothing but still re-sends the entry-point move (the repair)."""
        self._enter("rollback", agent_id)
        caller = await self._caller(ctx, "rollbackAgent")  # not a run credential's
        row = self._agent(ctx, agent_id)
        self._authorized(caller, "agent.publish", row)
        if row.state != "published" or row.current_version is None:
            raise _error("agent.not_published")
        frozen = row.versions.get(version)
        if frozen is None:
            raise _error("agent.version_not_found")
        connections = sorted(frozen.bound_connection_ids)
        person = self._person_context(ctx, caller)
        if connections:
            this_agent = AssignmentTarget(target_kind="agent", target_id=row.id)
            await self.tools.check_usable(person, connections, this_agent)
            if frozen.runner_labels:
                await self.tools.check_bindable_on_runner(person, connections, True)
        # Re-read after the checks' awaits: a stop meanwhile leaves nothing to roll back.
        if row.state != "published" or row.current_version is None:
            raise _error("agent.not_published")
        before = row.current_version
        if version != before:
            row.current_version = row.last_live_version = version
            self._record(
                ctx,
                caller,
                "agents.agent.rolled_back",
                "agent",
                row.id,
                {"before": before, "after": version},
            )
            self._emit(
                ctx.tenant_id,
                "agents.version.rolled_back",
                {"agent_id": row.id, "version": version, "from_version": before},
            )
        await self._follow_triggers(ctx, row)
        return self._view(row, await self._locks.load(self._lock_key(row)))

    # --- host grants (OpenAgenticFramework#55) ----------------------------------------------

    async def list_host_grants(self, ctx: TenantContext, agent_id: str) -> list[HostGrant]:
        self._enter("list_host_grants", agent_id)
        caller = await self._caller(ctx, "listAgentHostGrants")
        row = self._agent(ctx, agent_id)
        self._authorized(caller, "agent.read", row)
        return list(self._host_grants.get((ctx.tenant_id, agent_id), {}).values())

    async def revoke_host_grant(self, ctx: TenantContext, agent_id: str, host: str) -> None:
        self._enter("revoke_host_grant", agent_id, host)
        caller = await self._caller(ctx, "revokeAgentHostGrant")
        row = self._agent(ctx, agent_id)
        self._authorized(caller, "agent.edit", row)
        grants = self._host_grants.get((ctx.tenant_id, agent_id), {})
        if grants.pop(host, None) is None:
            raise _error("agent.host_grant_not_found")
        self._record(ctx, caller, "agents.host_grant.revoked", "agent", agent_id, {"host": host})

    async def add_host_grant(self, ctx: TenantContext, request: HostGrantCreate) -> HostGrant:
        """M9's call when a person answers **Always for this agent**: that person's session, so
        the edit-rights check is theirs. One grant per agent and host; a repeat returns it."""
        self._enter("add_host_grant", request.agent_id, request.host)
        if ctx.credential != "session":
            raise _error("auth.forbidden")
        caller = await self._caller(ctx, "addAgentHostGrant")
        row = self._agent(ctx, request.agent_id)
        self._authorized(caller, "agent.edit", row)
        grants = self._host_grants.setdefault((ctx.tenant_id, request.agent_id), {})
        if (existing := grants.get(request.host)) is not None:
            return existing
        grant = HostGrant(
            agent_id=request.agent_id,
            host=request.host,
            granted_by=ctx.actor,
            granted_at=self.clock.now(),
            from_run_id=request.from_run_id,
        )
        grants[request.host] = grant
        self._record(
            ctx,
            caller,
            "agents.host_grant.added",
            "agent",
            request.agent_id,
            {"host": request.host, "from_run_id": request.from_run_id},
        )
        return grant

    async def classify_change(
        self, ctx: TenantContext, agent_id: str, operation_id: str, body: dict[str, Any]
    ) -> ChangeClass:
        """Section 2 (OpenAgenticFramework#597): the elements a proposed draft write changes
        against the current draft, each classified by M09's ``CHANGE_RISK``. Writes nothing."""
        self._enter("classify_change", agent_id)
        if ctx.credential != "run":
            raise _error("auth.credential_kind_not_accepted")
        scope = await self._scope(ctx)
        user = scope.on_behalf_of_user_id
        # Only the assistant's run carries an on-behalf-of user (M01 ``RunScope``, ruling R12).
        if user is None:
            raise _error("auth.credential_kind_not_accepted")
        caller = _Caller(subject=user, holder=user, scope=scope)
        row = self._agent(ctx, agent_id)
        if not self._may(caller, "agent.read", row):
            raise _error("agent.not_found")
        elements = classify_call(operation_id, row.draft.model_dump(mode="json"), body, "agent_id")
        ever = row.first_published_at is not None
        return ChangeClass(
            elements=elements,
            card=ever and any(e.risky for e in elements),
            ever_published=ever,
            revision=row.revision,
        )

    async def stop(self, ctx: TenantContext, agent_id: str, *, cancel_running: bool) -> AgentView:
        self._enter("stop", agent_id)
        caller = await self._caller(ctx, "stopAgent")
        row = self._agent(ctx, agent_id)
        self._authorized(caller, "agent.stop", row)
        if row.state != "published" or row.current_version is None:
            raise _error("agent.not_published")
        version = row.current_version
        row.state, row.current_version = "draft", None  # last_live_version is kept (#597)
        await self._follow_triggers(ctx, row)
        if cancel_running and self.orchestrator is not None:
            await self.orchestrator.cancel_runs_of(ctx, "agent", row.id)
        self._record(
            ctx, caller, "agents.agent.stopped", "agent", row.id, {"cancel_running": cancel_running}
        )
        self._emit(
            ctx.tenant_id,
            "agents.agent.stopped",
            {"agent_id": row.id, "version": version, "cancel_running": cancel_running},
        )
        return self._view(row, await self._locks.load(self._lock_key(row)))

    async def copy_agent(
        self, ctx: TenantContext, agent_id: str, name: str | None = None
    ) -> AgentView:
        self._enter("copy_agent", agent_id)
        caller = await self._caller(ctx, "copyAgent")
        source = self._agent(ctx, agent_id)
        if not self._may(caller, "agent.read", source):
            raise _error("agent.not_found")
        if not self._may(caller, "agent.copy", None):
            raise _error("auth.forbidden")
        draft = source.draft.model_copy(update={"name": name or source.draft.name}, deep=True)
        row = _Agent(id=new_id("agt"), tenant=ctx.tenant_id, creator=caller.subject, draft=draft)
        row.sources = {k: _Source(**vars(v)) for k, v in source.sources.items()}
        known = self._sets.get((ctx.tenant_id, source.knowledge_set_id or ""))
        if known is not None:
            # The copy owns its own set (same chunks, its own id), so the original's lifecycle,
            # its deletion included, never reaches the copy.
            owned = copy.deepcopy(known)
            owned.id, owned.agent_id = new_id("kset"), row.id
            self._sets[(ctx.tenant_id, owned.id)] = owned
            row.knowledge_set_id = owned.id
        self._agents[(ctx.tenant_id, row.id)] = row
        decision = await lock_acquire(
            self._locks, self._lock_key(row), caller.holder, self.clock.now()
        )
        assert not isinstance(decision, Refuse)
        self._record(ctx, caller, "agents.agent.created", "agent", row.id, {"copy_of": agent_id})
        self._emit(
            ctx.tenant_id,
            "agents.agent.created",
            {"agent_id": row.id, "name": draft.name, "specialisation": draft.specialisation},
        )
        return self._view(row, decision.state)

    def _referrers(self, row: _Agent) -> list[Referrer]:
        return sorted(
            (
                referrer
                for (tenant, referrer), refs in self._references.items()
                if tenant == row.tenant and any(r.id == row.id for r in refs)
            ),
            key=lambda r: (r.kind, r.id, r.version),
        )

    async def delete_agent(self, ctx: TenantContext, agent_id: str) -> None:
        self._enter("delete_agent", agent_id)
        caller = await self._caller(ctx, "deleteAgent")
        row = self._agent(ctx, agent_id)
        if ctx.request_id in self._undo:
            run_id, _, target = self._undo.pop(ctx.request_id)
            if target != agent_id or row.created_by_run != run_id:
                raise _error("auth.forbidden")
        else:
            self._authorized(caller, "agent.delete", row)
        referrers = self._referrers(row)
        if referrers:
            raise _error(
                "agent.referenced", referrers=[r.model_dump(mode="json") for r in referrers]
            )
        del self._agents[(ctx.tenant_id, agent_id)]
        for key in [
            k
            for k, kset in self._sets.items()
            if k[0] == ctx.tenant_id and kset.agent_id == agent_id
        ]:
            del self._sets[key]  # its knowledge sets go with it
        for version in row.versions:  # its versions can no longer run, so their pins go
            self._references.pop(
                (ctx.tenant_id, Referrer(kind="agent", id=agent_id, version=version)), None
            )
        self._record(ctx, caller, "agents.agent.deleted", "agent", agent_id)
        self._emit(ctx.tenant_id, "agents.agent.deleted", {"agent_id": agent_id})

    async def undo_context(
        self, ctx: TenantContext, run_id: str, operation_id: str, agent_id: str
    ) -> TenantContext:
        """Stands in for ``M01.on_behalf_of_undo_context`` (rulings R19, R32), which M01's fake
        does not implement yet: ``ctx`` is the session of the user the assistant run ``run_id``
        acts for, and the answer is good for one ``operation_id`` on one agent, once."""
        if ctx.credential != "session":
            raise _error("auth.forbidden")
        if self._assistant_runs.get((ctx.tenant_id, run_id)) != ctx.actor.id:
            raise _error("auth.forbidden")
        narrowed = ctx.model_copy(
            update={"credential": "run", "source": "assistant", "request_id": new_id("req")}
        )
        self._undo[narrowed.request_id] = (run_id, operation_id, agent_id)
        return narrowed

    # --- AgentDefinitions -----------------------------------------------------------------

    async def _reader(self, ctx: TenantContext, row: _Agent, version: int | None) -> None:
        """``get_frozen``'s credential rule: a person who may read the agent, or a run for its
        own definition or a pinned child (``agent.read`` with ``run_scope="pinned_child"``)."""
        if ctx.credential == "run":
            scope = await self._scope(ctx)
            if scope.on_behalf_of_user_id is not None:
                caller = _Caller(scope.on_behalf_of_user_id, scope.on_behalf_of_user_id, scope)
                self._authorized(caller, "agent.read", row)
                return
            own = {f"agent:{row.id}:{version}", row.id}
            if not (own & (set(scope.child_refs) | {scope.version_ref})):
                raise _error("auth.forbidden")
            return
        if ctx.credential == "delegation":
            return
        caller = await self._caller(ctx, "getAgentVersion")
        self._authorized(caller, "agent.read", row)

    async def _pinned_by_firing(self, ctx: TenantContext, ref: AgentVersionRef) -> None:
        """``get_frozen``'s rule for a ``job`` credential (oaf-kernel#218): the firing's own
        trigger pins exactly ``ref``, or ``auth.forbidden``.

        The trigger comes from the credential's binding, never from the caller's word, so a
        firing of a trigger that pins another version, another agent, a workflow or the
        diagnostic definition reads nothing here -- and nor does a job bound to no firing.
        Without M11's side wired the fake cannot tell which version is pinned, so it refuses
        rather than admit the kind: a check that cannot tell must refuse.
        """
        bound = self.triggers
        if bound is None or not hasattr(bound, "bound_trigger"):
            raise ValueError(
                "get_frozen refused: FakeAgents(triggers=...) is not wired with a trigger "
                "binding, so the version this job credential's firing pins cannot be read"
            )
        firing = await bound.bound_trigger(ctx)
        if firing is None:
            raise _error("auth.forbidden")
        target = firing[1]
        if (target.kind, target.id, target.version) != ("agent", ref.id, ref.version):
            raise _error("auth.forbidden")

    async def get_frozen(self, ctx: TenantContext, ref: AgentVersionRef) -> FrozenAgent:
        self._enter("get_frozen", ref.id)
        if ctx.credential == "job":
            # Before the row is looked up, so the refusal is the same whether or not the
            # version a firing may not read exists at all.
            await self._pinned_by_firing(ctx, ref)
        row = self._agent(ctx, ref.id)
        if ctx.credential != "job":
            await self._reader(ctx, row, ref.version)
        frozen = row.versions.get(ref.version)
        if frozen is None:
            raise _error("agent.version_not_found")
        return frozen.model_copy(deep=True)

    async def approval_view(self, ctx: TenantContext, agent_id: str, revision: int) -> ApprovalView:
        self._enter("approval_view", agent_id)
        if ctx.credential == "run":
            # R12 option A (oaf-kernel#228): a run reaches this read only as the named secondary
            # read of the operation it is serving, and only on the target the confirmation binds
            # (``serving_confirmed_read``, set by the receiving listener from the call). A plain
            # run serves no operation and resolves no binding, so it reaches nothing here; the
            # on-behalf-of user's own ceiling still decides below (``_reader``).
            confirmed_read_or_forbidden("agent.read", agent_id)
        row = self._agent(ctx, agent_id)
        await self._reader(ctx, row, None)
        if revision != row.revision:
            raise _error("agent.stale_draft")
        return ApprovalView(content_hash=self._content_hash(row), diff=self._diff(row))

    async def freeze_draft_for_test(self, ctx: TenantContext, agent_id: str) -> str:
        self._enter("freeze_draft_for_test", agent_id)
        caller = await self._caller(ctx, "startAgentTestRun")
        row = self._agent(ctx, agent_id)
        self._authorized(caller, "agent.test", row)
        return await self._freeze_for_test(ctx, caller, self._snapshot(row))

    async def _freeze_for_test(self, ctx: TenantContext, caller: _Caller, snapshot: _Agent) -> str:
        frozen = await self._freeze(ctx, caller, snapshot, for_publish=False)
        snapshot_id = new_id("snap")
        self._snapshots[(ctx.tenant_id, snapshot_id)] = (snapshot.id, frozen.model_copy(deep=True))
        return snapshot_id

    async def get_test_snapshot(self, ctx: TenantContext, snapshot_id: str) -> FrozenAgent:
        self._enter("get_test_snapshot", snapshot_id)
        found = self._snapshots.get((ctx.tenant_id, snapshot_id))
        if found is None:
            raise _error("agent.version_not_found")
        agent_id, frozen = found
        if ctx.credential == "run":
            scope = await self._scope(ctx)
            if snapshot_id not in scope.version_ref:
                raise _error("auth.forbidden")
        elif ctx.credential in _OWNER_KINDS:
            # The same read access as the agent's own; a caller who cannot see the agent learns
            # nothing about the snapshot either.
            caller = await self._caller(ctx, "getAgent")
            row = self._agents.get((ctx.tenant_id, agent_id))
            if row is None or not self._may(caller, "agent.read", row):
                raise _error("agent.version_not_found")
        else:
            raise _error("auth.credential_kind_not_accepted")
        return frozen.model_copy(deep=True)

    async def start_test_run(
        self,
        ctx: TenantContext,
        agent_id: str,
        input: dict[str, Any],
        *,
        approved_action_id: str | None = None,
    ) -> str:
        """``startAgentTestRun``: a test snapshot frozen now, run through M09 as a test run."""
        self._enter("start_test_run", agent_id)
        caller = await self._caller(ctx, "startAgentTestRun")
        row = self._agent(ctx, agent_id)
        self._authorized(caller, "agent.test", row)
        # The approved picture is the one frozen into the test snapshot (as for publish).
        snapshot = self._snapshot(row)
        await self._check_approval(ctx, caller, snapshot, "startAgentTestRun", approved_action_id)
        snapshot_id = await self._freeze_for_test(ctx, caller, snapshot)
        run = await self.orchestrator.start_run(
            self._person_context(ctx, caller),
            StartRunRequest(
                definition=DefinitionRef(
                    kind="agent", id=agent_id, version=None, test_snapshot_id=snapshot_id
                ),
                input=input,
                test=True,
                idempotency_key=new_id("idem"),
            ),
        )
        return str(run.id)

    async def current_published(self, ctx: TenantContext, agent_id: str) -> AgentVersionRef:
        self._enter("current_published", agent_id)
        row = await self._visible_for_entry(ctx, agent_id)
        if row.current_version is None:
            raise _error("agent.not_published")
        return AgentVersionRef(id=row.id, version=row.current_version)

    async def _visible_for_entry(self, ctx: TenantContext, agent_id: str) -> _Agent:
        """``current_published``'s caller rule. A person (or the assistant, as its user) who may
        read the agent; a run for its own agent or a pinned child; a ``job`` (a trigger firing,
        R6) or a delegation, as the section 2 table admits them. Anyone else gets
        ``agent.not_found``, exactly as for an id that does not exist."""
        row = self._agents.get((ctx.tenant_id, agent_id))
        hidden = _error("agent.not_found")
        if row is None:
            raise hidden
        if ctx.credential in ("job", "delegation"):
            return row
        if ctx.credential == "run":
            try:
                scope = await self._scope(ctx)
            except ApiError:
                raise hidden from None
            if scope.on_behalf_of_user_id is not None:
                user = scope.on_behalf_of_user_id
                if not self._may(_Caller(user, user, scope), "agent.read", row):
                    raise hidden
                return row
            pinned = {c.rsplit(":", 1)[0] for c in scope.child_refs} | set(scope.child_refs)
            own = scope.agent_id is not None and scope.agent_id == agent_id
            if not own and agent_id not in pinned and f"agent:{agent_id}" not in pinned:
                raise hidden
            return row
        if ctx.credential in _OWNER_KINDS:
            if not self._may(_Caller(ctx.actor.id, ctx.actor.id), "agent.read", row):
                raise hidden
            return row
        raise hidden

    async def add_references(
        self, ctx: TenantContext, referrer: Referrer, refs: list[AgentVersionRef]
    ) -> None:
        self._enter("add_references", referrer.id)
        for ref in refs:
            row = self._agent(ctx, ref.id)
            if ref.version not in row.versions:
                raise _error("agent.version_not_found")
        key = (ctx.tenant_id, referrer)
        self._references[key] = self._references.get(key, frozenset()) | frozenset(refs)

    async def release_references(self, ctx: TenantContext, referrer: Referrer) -> None:
        self._enter("release_references", referrer.id)
        self._references.pop((ctx.tenant_id, referrer), None)

    async def newer_versions(
        self, ctx: TenantContext, refs: list[AgentVersionRef]
    ) -> list[NewerAgent]:
        self._enter("newer_versions")
        offers: list[NewerAgent] = []
        for ref in refs:
            row = self._agents.get((ctx.tenant_id, ref.id))
            if row is not None and row.current_version is not None:
                if row.current_version > ref.version:
                    newer = AgentVersionRef(id=ref.id, version=row.current_version)
                    offers.append(NewerAgent(current=ref, newer=newer))
        return offers

    async def newer_tool_versions(self, ctx: TenantContext, agent_id: str) -> list[Any]:
        """``getAgentNewerVersions``' tool half: newer versions than the draft's pins, through
        M05; nothing is applied."""
        self._enter("newer_tool_versions", agent_id)
        row = self._agent(ctx, agent_id)
        pins = await self.tools.pin_tools(
            ctx,
            [ToolRef(tool_id=t.tool_id, schema_version=t.schema_version) for t in row.draft.tools],
        )
        return list(await self.tools.newer_versions(ctx, pins))

    async def count_versions_using_provider(self, ctx: TenantContext, provider_id: str) -> int:
        self._enter("count_versions_using_provider", provider_id)
        return sum(
            1
            for (tenant, _), row in self._agents.items()
            if tenant == ctx.tenant_id
            for frozen in row.versions.values()
            if provider_id in frozen.model.provider_ids
        )

    def export_for_tenant(self, ctx: TenantContext) -> AsyncIterator[AgentDefinitionDoc]:
        self._enter("export_for_tenant")
        if ctx.credential != "session" or self._role(ctx.actor.id) != "owner":
            raise _error("auth.forbidden")
        return self._export(ctx.tenant_id)

    async def _export(self, tenant: str) -> AsyncIterator[AgentDefinitionDoc]:
        for (owner, _), row in list(self._agents.items()):
            if owner == tenant:
                yield self._doc(row, sorted(row.versions))

    @staticmethod
    def _doc(row: _Agent, versions: Iterable[int]) -> AgentDefinitionDoc:
        return AgentDefinitionDoc(
            agent_id=row.id,
            name=row.draft.name,
            current_version=row.current_version,
            versions=tuple(
                AgentVersionDoc(version=v, definition=row.versions[v].model_copy(deep=True))
                for v in versions
            ),
        )

    async def check_upgrade_compatibility(
        self, target: PlatformRelease
    ) -> list[CompatibilityProblem]:
        self._enter("check_upgrade_compatibility", target.version)
        problems: list[CompatibilityProblem] = []
        for (tenant, _), row in sorted(self._agents.items()):
            for version, frozen in sorted(row.versions.items()):
                for tool in frozen.tools:
                    pin = (tool.pin.tool_id, tool.pin.schema_version)
                    if pin not in target.tools:
                        problems.append(
                            CompatibilityProblem(
                                agent_id=row.id,
                                version=version,
                                tenant_id=tenant,
                                kind="tool",
                                name=f"{pin[0]}@{pin[1]}",
                            )
                        )
                engine = (frozen.engine_id, frozen.engine_version)
                if engine not in target.engines:
                    problems.append(
                        CompatibilityProblem(
                            agent_id=row.id,
                            version=version,
                            tenant_id=tenant,
                            kind="engine",
                            name=f"{engine[0]}@{engine[1]}",
                        )
                    )
        return problems

    # --- AgentTemplates (types only until phase 5; section 6's conflict control) -----------

    @staticmethod
    def _digest(doc: AgentDefinitionDoc) -> str:
        return (
            "sha256:" + hashlib.sha256(_canonical(doc.model_dump(mode="json")).encode()).hexdigest()
        )

    async def import_definition(
        self, ctx: TenantContext, doc: AgentDefinitionDoc, installation_id: str
    ) -> str:
        self._enter("import_definition", installation_id)
        latest = doc.versions[-1].definition if doc.versions else None
        draft = AgentDraft(
            name=doc.name, prompt="" if latest is None else latest.configuration.prompt
        )
        row = _Agent(id=new_id("agt"), tenant=ctx.tenant_id, creator=ctx.actor.id, draft=draft)
        row.installation_id, row.template_digest = installation_id, self._digest(doc)
        self._agents[(ctx.tenant_id, row.id)] = row
        return row.id

    async def replace_template_owned(
        self, ctx: TenantContext, agent_id: str, doc: AgentDefinitionDoc, expected_digest: str
    ) -> None:
        self._enter("replace_template_owned", agent_id)
        row = self._agent(ctx, agent_id)
        if agent_id in self._template_edited or row.template_digest != expected_digest:
            raise _error("agent.template_conflict")
        row.template_digest = self._digest(doc)

    async def template_owned_digest(self, ctx: TenantContext, agent_id: str) -> str | None:
        self._enter("template_owned_digest", agent_id)
        row = self._agent(ctx, agent_id)
        return None if agent_id in self._template_edited else row.template_digest

    async def export_definition(
        self, ctx: TenantContext, ref: AgentVersionRef
    ) -> AgentDefinitionDoc:
        self._enter("export_definition", ref.id)
        row = self._agent(ctx, ref.id)
        if ref.version not in row.versions:
            raise _error("agent.version_not_found")
        return self._doc(row, [ref.version])

    # --- knowledge sources and sets ------------------------------------------------------

    def _mode_hint(self, row: _Set) -> KnowledgeMode:
        return "prompt" if row.token_count <= KNOWLEDGE_PROMPT_CAP else "indexed"

    def _rebuild_set(self, row: _Agent) -> None:
        """A change of sources builds a new set, unless one for exactly these sources exists."""
        fingerprint = tuple(sorted(row.sources))
        if not fingerprint:
            row.knowledge_set_id = None
            return
        for (tenant, _), known in self._sets.items():
            if (
                tenant == row.tenant
                and known.agent_id == row.id
                and known.fingerprint == fingerprint
            ):
                if known.status != "failed":
                    row.knowledge_set_id = known.id
                    return
        built = _Set(id=new_id("kset"), tenant=row.tenant, agent_id=row.id, fingerprint=fingerprint)
        self._sets[(row.tenant, built.id)] = built
        row.knowledge_set_id = built.id

    async def add_knowledge_source(
        self,
        ctx: TenantContext,
        agent_id: str,
        *,
        text: str | None = None,
        file_id: str | None = None,
        url: str | None = None,
        tokens: int | None = None,
        name: str | None = None,
    ) -> str:
        """``addKnowledgeSource``: one of ``text``, ``file_id`` or ``url``. ``tokens`` is the
        count ingestion will report (planted; a real ingestion counts it)."""
        self._enter("add_knowledge_source", agent_id)
        caller = await self._caller(ctx, "updateAgentDraft")
        row = self._agent(ctx, agent_id)
        self._authorized(caller, "agent.edit", row)
        await self._require_lock(row, caller)
        if sum(x is not None for x in (text, file_id, url)) != 1:
            raise _error("request.validation")
        body = text if text is not None else (file_id or url or "")
        count = tokens if tokens is not None else len(body.split())
        source = _Source(id=new_id("ksrc"), name=name or body[:40], text=body, tokens=count)
        row.sources[source.id] = source
        self._rebuild_set(row)
        self._bump(row)
        self._record(
            ctx, caller, "agents.knowledge_source.added", "agent", row.id, {"source": source.id}
        )
        return source.id

    async def remove_knowledge_source(
        self, ctx: TenantContext, agent_id: str, source_id: str
    ) -> None:
        self._enter("remove_knowledge_source", agent_id)
        caller = await self._caller(ctx, "updateAgentDraft")
        row = self._agent(ctx, agent_id)
        self._authorized(caller, "agent.edit", row)
        await self._require_lock(row, caller)
        if source_id not in row.sources:
            raise _error("knowledge.source_not_found")
        del row.sources[source_id]
        self._rebuild_set(row)
        self._bump(row)
        self._record(
            ctx, caller, "agents.knowledge_source.removed", "agent", row.id, {"source": source_id}
        )

    def knowledge_set_of(self, tenant: str, agent_id: str) -> str | None:
        return self._agents[(tenant, agent_id)].knowledge_set_id

    async def _ingestion_set(self, ctx: TenantContext, knowledge_set_id: str) -> _Set:
        if ctx.credential != "run":
            raise _error("auth.credential_kind_not_accepted")
        known = self._sets.get((ctx.tenant_id, knowledge_set_id))
        if known is None:
            raise _error("knowledge.set_not_found")
        scope = await self._scope(ctx)
        if scope.knowledge_set_id != knowledge_set_id:
            raise _error("auth.forbidden")
        if known.status != "building":
            raise _error("knowledge.set_immutable")
        return known

    async def write_chunks(
        self, ctx: TenantContext, knowledge_set_id: str, chunks: list[ChunkIn]
    ) -> None:
        self._enter("write_chunks", knowledge_set_id)
        known = await self._ingestion_set(ctx, knowledge_set_id)
        known.chunks.extend(c.model_copy(deep=True) for c in chunks)

    async def complete_set(
        self, ctx: TenantContext, knowledge_set_id: str, outcome: IngestionOutcome
    ) -> None:
        self._enter("complete_set", knowledge_set_id)
        known = await self._ingestion_set(ctx, knowledge_set_id)
        if not outcome.ok:
            known.status, known.reason_code = "failed", outcome.reason_code
            self._emit(
                ctx.tenant_id,
                "agents.knowledge_set.failed",
                {
                    "agent_id": known.agent_id,
                    "knowledge_set_id": known.id,
                    "reason_code": outcome.reason_code,
                },
            )
            return
        known.status, known.token_count = "ready", outcome.token_count
        known.embedding_model = outcome.embedding_model
        known.embedding_dimension = outcome.embedding_dimension
        self._emit(
            ctx.tenant_id,
            "agents.knowledge_set.ready",
            {
                "agent_id": known.agent_id,
                "knowledge_set_id": known.id,
                "mode": self._mode_hint(known),
                "embedded": outcome.embedding_model is not None,
            },
        )

    async def search(
        self,
        ctx: TenantContext,
        knowledge_set_id: str,
        query: str,
        query_vector: list[float] | None,
        top_k: int,
        token_budget: int,
    ) -> SearchResult:
        self._enter("search", knowledge_set_id)
        known = self._sets.get((ctx.tenant_id, knowledge_set_id))
        if known is None or known.status != "ready":
            raise _error("knowledge.set_not_found")
        if ctx.credential == "run":
            scope = await self._scope(ctx)
            if scope.knowledge_set_id != knowledge_set_id:
                raise _error("auth.forbidden")
        elif ctx.credential == "session":
            caller = await self._caller(ctx, "getAgent")
            self._authorized(caller, "agent.read", self._agent(ctx, known.agent_id))
        else:
            raise _error("auth.credential_kind_not_accepted")
        embedded = known.embedding_model is not None
        if query_vector is not None and embedded and len(query_vector) != known.embedding_dimension:
            raise _error("knowledge.vector_model_mismatch")
        needle = query.casefold()
        text_rank = [c for c in known.chunks if needle and needle in c.text.casefold()]
        if embedded and query_vector is not None:
            by_vector = sorted(
                (c for c in known.chunks if c.embedding is not None),
                key=lambda c: -_cosine(query_vector, c.embedding or ()),
            )
            scores: dict[int, float] = {}
            for ranking in (text_rank, by_vector):
                for place, chunk in enumerate(ranking):
                    scores[id(chunk)] = scores.get(id(chunk), 0.0) + 1.0 / (_RRF_K + place + 1)
            pool = {id(c): c for c in known.chunks}
            ranked = [pool[i] for i in sorted(scores, key=lambda i: -scores[i])]
            text_only, reason = False, None
        else:
            ranked = text_rank
            text_only = True
            reason = "embedding_model_unavailable" if embedded else "no_embedding_model"
        agent = self._agents.get((ctx.tenant_id, known.agent_id))
        chosen: list[SearchChunk] = []
        spent = 0
        for chunk in ranked:
            if len(chosen) >= top_k or spent + chunk.tokens > token_budget:
                break
            spent += chunk.tokens
            source = None if agent is None else agent.sources.get(chunk.source_id)
            chosen.append(
                SearchChunk(
                    source_id=chunk.source_id,
                    source_name=chunk.source_id
                    if source is None or not source.name
                    else source.name,
                    chunk_no=chunk.chunk_no,
                    text=chunk.text,
                    tokens=chunk.tokens,
                )
            )
        return SearchResult(chunks=tuple(chosen), text_only=text_only, reason=reason)

    # --- tests ---------------------------------------------------------------------------

    async def create_test(self, ctx: TenantContext, agent_id: str, case: TestCase) -> str:
        self._enter("create_test", agent_id)
        caller = await self._caller(ctx, "createAgentTest")
        row = self._agent(ctx, agent_id)
        self._authorized(caller, "agent.edit", row)
        # A test is part of the draft: the same rules as any other draft write.
        await self._require_lock(row, caller)
        for assertion in case.assertions:
            validate_assertion(assertion)
        test_id = new_id("atst")
        self._tests[(ctx.tenant_id, test_id)] = (agent_id, case)
        self._bump(row)
        self._record(ctx, caller, "agents.test.created", "agent", agent_id, {"test": test_id})
        return test_id

    async def create_test_from_run(self, ctx: TenantContext, agent_id: str, run_id: str) -> str:
        """``createAgentTestFromRun``: the run's input, kept data only (``agent.run_data_not_kept``
        for a summary-only run)."""
        self._enter("create_test_from_run", agent_id)
        caller = await self._caller(ctx, "createAgentTestFromRun")
        row = self._agent(ctx, agent_id)
        self._authorized(caller, "agent.edit", row)
        run = await self.orchestrator.get_run(ctx, run_id)
        if run.summary_only or run.input is None:
            raise _error("agent.run_data_not_kept")
        return await self.create_test(ctx, agent_id, TestCase(input=dict(run.input), assertions=[]))

    # --- Memory --------------------------------------------------------------------------

    def _memory_of(self, tenant: str, agent_id: str, version_ref: str | None) -> MemorySettings:
        row = self._agents.get((tenant, agent_id))
        if row is None:
            raise _error("agent.not_found")
        if version_ref:
            for (t, snap), (_, frozen) in self._snapshots.items():
                if t == tenant and snap in version_ref:
                    return frozen.memory
            tail = version_ref.rsplit(":", 1)[-1]
            if tail.isdigit() and int(tail) in row.versions:
                return row.versions[int(tail)].memory
        if row.current_version is not None:
            return row.versions[row.current_version].memory
        return row.draft.memory

    async def create_thread(self, ctx: TenantContext, agent_id: str) -> str:
        """``createThread``: a new UI thread of the session's user."""
        self._enter("create_thread", agent_id)
        if ctx.credential != "session":
            raise _error("auth.credential_kind_not_accepted")
        caller = await self._caller(ctx, "getAgent")
        row = self._agent(ctx, agent_id)
        self._authorized(caller, "agent.read", row)
        if not self._memory_of(ctx.tenant_id, agent_id, None).conversation:
            raise _error("agent.memory_off")
        return self._new_thread(ctx.tenant_id, agent_id, None, "ui", ctx.actor.id, None).id

    def _new_thread(
        self,
        tenant: str,
        agent_id: str,
        key: str | None,
        kind: Literal["ui", "api"],
        owner_user: str | None,
        owner_key: str | None,
    ) -> _MemThread:
        thread = _MemThread(new_id("thr"), tenant, agent_id, key, kind, owner_user, owner_key)
        self._threads[(tenant, thread.id)] = thread
        return thread

    async def open_thread(
        self, ctx: TenantContext, agent_id: str, thread_key: str | None
    ) -> str | None:
        self._enter("open_thread", agent_id)
        if ctx.credential != "run":
            raise _error("auth.credential_kind_not_accepted")
        scope = await self._scope(ctx)
        if scope.agent_id is None or scope.agent_id != agent_id:  # no agent named, no agent
            raise _error("auth.forbidden")
        if not self._memory_of(ctx.tenant_id, agent_id, scope.version_ref).conversation:
            return None
        starter = scope.started_by
        is_key = starter.startswith("key_")
        owner_user = None if is_key else starter
        owner_key = starter if is_key else None
        if thread_key is not None:
            check_thread_key(thread_key)
            for thread in self._threads.values():
                if (
                    thread.tenant == ctx.tenant_id
                    and thread.agent_id == agent_id
                    and thread.key == thread_key
                    and (thread.owner_user, thread.owner_key) == (owner_user, owner_key)
                ):
                    return thread.id
        kind: Literal["ui", "api"] = "api" if is_key or thread_key is not None else "ui"
        return self._new_thread(ctx.tenant_id, agent_id, thread_key, kind, owner_user, owner_key).id

    async def _visible_thread(self, ctx: TenantContext, thread_id: str) -> _MemThread:
        thread = self._threads.get((ctx.tenant_id, thread_id))
        if thread is None:
            raise _error("thread.not_found")
        if ctx.credential == "run":
            scope = await self._scope(ctx)
            if scope.thread_id != thread_id:
                raise _error("thread.not_found")
            return thread
        if ctx.credential == "session":
            if thread.owner_user == ctx.actor.id or self._role(ctx.actor.id) in ("admin", "owner"):
                return thread
        elif ctx.credential == "api_key":
            if thread.owner_key == ctx.actor.id or self._role(ctx.actor.id) in ("admin", "owner"):
                return thread
        else:
            raise _error("auth.credential_kind_not_accepted")
        raise _error("thread.not_found")

    async def load_conversation(self, ctx: TenantContext, thread_id: str) -> list[Message]:
        self._enter("load_conversation", thread_id)
        thread = await self._visible_thread(ctx, thread_id)
        return [m.model_copy(deep=True) for _, m in thread.messages]

    async def append_messages(
        self, ctx: TenantContext, thread_id: str, run_id: str, messages: list[Message]
    ) -> None:
        self._enter("append_messages", thread_id)
        if ctx.credential != "run":
            raise _error("auth.credential_kind_not_accepted")
        thread = await self._visible_thread(ctx, thread_id)
        if run_id != ctx.actor.id:
            raise _error("thread.not_found")
        thread.messages.extend((run_id, m.model_copy(deep=True)) for m in messages)

    async def list_notes(
        self, ctx: TenantContext, agent_id: str, thread_id: str | None
    ) -> list[Note]:
        self._enter("list_notes", agent_id)
        settings = await self._note_reader(ctx, agent_id)
        if ctx.credential == "run" and thread_id is not None:
            # A run reads only its own thread's notes (R13), never another thread named to it.
            if thread_id != (await self._scope(ctx)).thread_id:
                raise _error("thread.not_found")
        notes = [
            n for (t, _), n in self._notes.items() if t == ctx.tenant_id and n.agent_id == agent_id
        ]
        if settings.notes_scope == "thread":
            notes = [n for n in notes if n.thread_id == thread_id]
        return sorted(notes, key=lambda n: (n.created_at, n.id))

    async def _note_reader(self, ctx: TenantContext, agent_id: str) -> MemorySettings:
        if ctx.credential == "run":
            scope = await self._scope(ctx)
            if scope.agent_id != agent_id:
                raise _error("auth.forbidden")
            return self._memory_of(ctx.tenant_id, agent_id, scope.version_ref)
        caller = await self._caller(ctx, "listAgentNotes")
        row = self._agent(ctx, agent_id)
        if not self._may(caller, "note.read", row):
            raise _error("agent.not_found")
        return self._memory_of(ctx.tenant_id, agent_id, None)

    async def save_note(
        self, ctx: TenantContext, agent_id: str, thread_id: str | None, text: str
    ) -> Note:
        self._enter("save_note", agent_id)
        if ctx.credential != "run":
            raise _error("auth.credential_kind_not_accepted")
        scope = await self._scope(ctx)
        if scope.agent_id != agent_id:
            raise _error("auth.forbidden")
        settings = self._memory_of(ctx.tenant_id, agent_id, scope.version_ref)
        if not settings.notes:
            raise _error("agent.notes_off")
        if settings.notes_scope == "thread":
            if thread_id is None or thread_id != scope.thread_id:
                raise _error("thread.not_found")
            stored_thread = thread_id
        else:
            stored_thread = None
        note = Note(
            id=new_id("note"),
            agent_id=agent_id,
            thread_id=stored_thread,
            text=text,
            run_id=ctx.actor.id,
            created_at=self.clock.now(),
        )
        self._notes[(ctx.tenant_id, note.id)] = note
        return note

    async def delete_note(self, ctx: TenantContext, agent_id: str, note_id: str) -> None:
        self._enter("delete_note", agent_id)
        caller = await self._caller(ctx, "deleteAgentNote")
        row = self._agent(ctx, agent_id)
        self._authorized(caller, "note.delete", row)
        note = self._notes.get((ctx.tenant_id, note_id))
        if note is None or note.agent_id != agent_id:
            raise _error("note.not_found")
        del self._notes[(ctx.tenant_id, note_id)]
        self._record(ctx, caller, "agents.note.deleted", "agent", agent_id, {"note": note_id})


def _cosine(a: Sequence[float], b: Sequence[float]) -> float:
    dot = sum(x * y for x, y in zip(a, b, strict=False))
    norm = math.sqrt(sum(x * x for x in a)) * math.sqrt(sum(y * y for y in b))
    return 0.0 if norm == 0 else dot / norm


#: Section 3 ``listAgentSpecialisations`` (6.6): each seeds the prompt and guidelines.
_SPECIALISATIONS: dict[str, dict[str, Any]] = {
    "tooling": {"prompt": "Use the tools you have to complete the task."},
    "reasoning": {"prompt": "Think the problem through before you answer."},
    "conversational": {"prompt": "Talk with the person and help them."},
    "data_extractor": {"prompt": "Extract the requested fields from the input."},
    "coding": {"prompt": "Write and fix code."},
}


# ---------------------------------------------------------------- FakeThreads (slices 3 and 4)


@dataclass
class _Thread:
    thread: Thread
    tenant_id: str
    messages: list[ThreadMessage] = field(default_factory=list)


class FakeThreads:
    """The slices' three thread operations, in memory, per tenant (M06 *Threads in slices 3 and
    4*, S30-1).

    - ``session``: the caller is ``ctx.actor.id``.
    - ``api_key``: the caller is the user who created the key, set with ``set_key_creator``. A key
      whose creator was never set owns nothing, so every call with it is ``thread.not_found``.
    - ``run``: admitted on ``append_turns`` only, for the thread bound to the run with ``bind_run``
      (``RunScope.thread_id``, R13) and only with ``run_id`` equal to the credential's own run.
    - Any other credential kind is ``auth.credential_kind_not_accepted``. An admin's call is
      refused like anyone else's (``thread.not_found``).

    ``seq`` is per thread and strictly increasing; one ``append_turns`` takes the next two, the
    user turn then the assistant turn, and is idempotent per ``run_id``.
    """

    def __init__(self, clock: FakeClock | None = None) -> None:
        self.clock = clock or FakeClock()
        self._threads: dict[tuple[str, str], _Thread] = {}  # (tenant, thread id)
        self._by_key: dict[tuple[str, str, str, str], str] = {}  # (tenant, agent, user, key)
        self._key_creators: dict[tuple[str, str], str] = {}  # (tenant, api key id) -> user id
        self._run_threads: dict[tuple[str, str], str] = {}  # (tenant, run id) -> thread id
        self._fail_next: dict[str, str] = {}
        #: Every operation called, in order, with the thread id it named (``None`` for
        #: ``open_thread``).
        self.calls: list[tuple[str, str | None]] = []

    # --- setup -----------------------------------------------------------------------------

    def set_key_creator(self, tenant_id: str, api_key_id: str, user_id: str) -> None:
        """``api_keys.created_by``: the user an ``api_key`` credential acts as for threads."""
        self._key_creators[(tenant_id, api_key_id)] = user_id

    def bind_run(self, tenant_id: str, run_id: str, thread_id: str) -> None:
        """The run's ``RunScope.thread_id`` (ruling R13), as M9 records it at start."""
        self._run_threads[(tenant_id, run_id)] = thread_id

    def fail_next(self, operation: str, code: str) -> None:
        """The next call of ``operation`` raises ``code``: a code this subset raises, or
        ``auth.forbidden``."""
        if code not in STATUS:
            raise ValueError(f"not a code this fake raises: {code!r}")
        self._fail_next[operation] = code

    # --- reading the store, for tests ------------------------------------------------------

    def thread(self, tenant_id: str, thread_id: str) -> Thread:
        return self._threads[(tenant_id, thread_id)].thread

    def messages(self, tenant_id: str, thread_id: str) -> list[ThreadMessage]:
        """Every stored message of the thread, in ``seq`` order (``listThreadMessages``' order)."""
        return list(self._threads[(tenant_id, thread_id)].messages)

    # --- helpers ---------------------------------------------------------------------------

    def _enter(self, operation: str, thread_id: str | None) -> None:
        self.calls.append((operation, thread_id))
        if (code := self._fail_next.pop(operation, None)) is not None:
            raise _error(code)

    @staticmethod
    def _admit(ctx: TenantContext, kinds: frozenset[CredentialKind]) -> None:
        if ctx.credential not in kinds:
            raise _error("auth.credential_kind_not_accepted")

    def _user(self, ctx: TenantContext) -> str | None:
        """The user a ``session`` or ``api_key`` credential owns threads as, or ``None``."""
        if ctx.credential == "session" and ctx.actor.kind == "user":
            return ctx.actor.id
        if ctx.credential == "api_key" and ctx.actor.kind == "api_key":
            return self._key_creators.get((ctx.tenant_id, ctx.actor.id))
        return None

    def _own(self, ctx: TenantContext, thread_id: str) -> _Thread:
        """The caller's own thread, by a person's credential; ``thread.not_found`` otherwise,
        another tenant's id and another user's thread alike."""
        row = self._threads.get((ctx.tenant_id, thread_id))
        user = self._user(ctx)
        if row is None or user is None or row.thread.creator_user_id != user:
            raise _error("thread.not_found")
        return row

    # --- ThreadsInternal --------------------------------------------------------------------

    async def open_thread(self, ctx: TenantContext, agent_id: str, thread_key: str) -> str:
        self._enter("open_thread", None)
        self._admit(ctx, _OWNER_KINDS)
        check_thread_key(thread_key)
        user = self._user(ctx)
        if user is None:
            raise _error("thread.not_found")
        key = (ctx.tenant_id, agent_id, user, thread_key)
        if (existing := self._by_key.get(key)) is not None:
            return existing
        thread = Thread(
            id=new_id("thr"),
            agent_id=agent_id,
            thread_key=thread_key,
            creator_user_id=user,
            created_at=self.clock.now(),
        )
        self._threads[(ctx.tenant_id, thread.id)] = _Thread(thread=thread, tenant_id=ctx.tenant_id)
        self._by_key[key] = thread.id
        return thread.id

    async def load_conversation(self, ctx: TenantContext, thread_id: str) -> list[ConversationTurn]:
        self._enter("load_conversation", thread_id)
        self._admit(ctx, _OWNER_KINDS)
        row = self._own(ctx, thread_id)
        latest = row.messages[-LOAD_CONVERSATION_TURNS:]
        return [ConversationTurn(role=m.role, text=m.text) for m in latest]

    async def append_turns(
        self,
        ctx: TenantContext,
        thread_id: str,
        run_id: str,
        turns: Iterable[ConversationTurn],
    ) -> None:
        self._enter("append_turns", thread_id)
        self._admit(ctx, _APPEND_KINDS)
        if ctx.credential == "run":
            bound = self._run_threads.get((ctx.tenant_id, ctx.actor.id))
            row = self._threads.get((ctx.tenant_id, thread_id))
            if row is None or bound != thread_id or run_id != ctx.actor.id:
                raise _error("thread.not_found")
        else:
            row = self._own(ctx, thread_id)
        pair = list(turns)
        if [t.role for t in pair] != ["user", "assistant"] or not run_id:
            raise _error("request.validation")
        if any(m.run_id == run_id for m in row.messages):
            return  # idempotent per run: the unique (thread_id, run_id, role) holds the first
        now = self.clock.now()
        seq = row.messages[-1].seq if row.messages else 0
        for turn in pair:
            seq += 1
            row.messages.append(
                ThreadMessage(
                    seq=seq, role=turn.role, text=turn.text, run_id=run_id, created_at=now
                )
            )


class FakeAgentsInternal:
    """``AgentsInternalV1.approval_view`` (oaf-kernel#228) and ``add_host_grant``
    (OpenAgenticFramework#55) over a ``FakeAgents``.

    The receiving half of the confirmation read M09 makes while creating an ``assistant_change``
    whose target is an agent (R26): M09 runs in ``oaf-orchestrator``, so it reaches this read over
    the listener and sends the operation it is serving and the one target the pending action
    confirms. The handler enters ``serving_confirmed_read`` around the read, which is what lets M1
    admit it for the assistant's run at all -- and binds it to that one target, so a request that
    names another target is refused on it.

    The context is the one bound to the call (``bind_credential``, or the internal listener's
    resolver), never an argument, exactly as a handler mounted with ``mount_internal`` sees it.
    """

    def __init__(self, agents: FakeAgents) -> None:
        self.agents = agents

    async def approval_view(self, request: ApprovalViewRequest) -> ApprovalViewResponse:
        ctx = current_tenant_context.get()
        if ctx is None:
            raise RuntimeError("FakeAgentsInternal is called with a bound credential")
        confirmed = request.confirmed_target
        if confirmed is not None and confirmed.kind != "agent":
            # The kind of the confirmed target decides which module renders the draft (M09
            # section 3), so a confirmation of a workflow reaches nothing here.
            raise _error("auth.forbidden")
        with serving_confirmed_read(request.operation_id, confirmed):
            view = await self.agents.approval_view(ctx, request.agent_id, request.revision)
        return ApprovalViewResponse(view=view)

    async def add_host_grant(self, request: HostGrantCreate) -> HostGrant:
        """M9's **Always for this agent** (OpenAgenticFramework#55), under the bound session."""
        ctx = current_tenant_context.get()
        if ctx is None:
            raise RuntimeError("FakeAgentsInternal is called with a bound credential")
        return await self.agents.add_host_grant(ctx, request)
