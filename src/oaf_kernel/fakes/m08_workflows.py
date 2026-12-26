# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""M08's fake: ``FakeWorkflows`` (section 6, phase 4 Task 0a, oaf-kernel#31).

In-memory drafts and immutable versions, per tenant, with the **real** kernel lock rule
(``oaf_kernel.editlock`` over a compare-and-set ``FakeLockStore``), the real ``graph.validate`` and
``CATALOGUE_V1``, and the real test evaluator (``oaf_kernel.testformat.evaluate``). Publish runs
section 3's checks **in their order** against the supplied ``FakeTools`` (M05), ``FakeAgents``
(M06), ``FakeProviders`` and the release's engine descriptors (M04, M07, for quick agents) and
``FakeTriggers`` (M11), and uses the assistant's approved action **last**, after the version is
written, rolling it back when M09 refuses (P4S-27). ``fail_next(operation, code)`` raises any
section 5 code or ``auth.forbidden``; ``set_template_edited(workflow_id)`` makes
``replace_template_owned`` refuse.

**The expression library has no fake** (section 6, ADR 0003 point 8). The fake takes the real
library as ``library``; until phase 4 Task 2 ships it, ``library`` is ``None`` and the fake
refuses to publish or freeze any graph that holds an expression (``workflow.graph_invalid``, cause
``expression.unavailable``) rather than freeze it unchecked, records
``expression_language_version`` (default
``PRE_LIBRARY_LANGUAGE_VERSION``, the version ADR 0003 point 7 names first), and preview and check
raise ``RuntimeError`` rather than answer without the one evaluator. The suite's expression names
are ``NEEDS_LIBRARY`` until then.

**What the fake stands in for and how:**

- Run data (pinned samples, preview) is read through ``orchestrator.get_run`` (M09's fake) and a
  ``step_items`` seam with ``get_step_items(ctx, run_id, node_id) -> list[dict]`` (M09 *Step
  work*, phase 4 Task 0b, oaf-kernel#32). A run that kept no step for the node is
  ``run.step_not_found``.
- A sample larger than ``item_reference_threshold_bytes`` (M09's
  ``run_settings.item_reference_threshold_mb``, default 10 MB, P4S-17) is stored as JSON Lines
  through ``files.store_file`` (M18, owner kind ``workflow``).
- Test results are written **only** by ``consume_run_event``, which admits the ``job`` credential
  alone and is handed what the real job reads from M09 (the run's output and its nodes' items).
- Tests evaluated at publish (and by the upgrade check) are evaluated against scripted outputs
  (``script_test_result``); an unscripted test is evaluated against an empty output. A test on a
  named node (``node_id``) is evaluated against ``{"items": <that node's items>}``.
- A test snapshot runs the same graph checks as publish first, so a refused graph is never frozen;
  then it pins what resolves now and leaves out what does not (an unpublished agent), which a
  test run reaches and fails at in M09.
- A quick agent's engine (P4S-39) is the newest ``minimal`` descriptor in ``engines`` (dotted
  numeric order), pinned by a test snapshot and by publish alike; publish reuses the pin of the
  workflow's latest test snapshot when that snapshot was frozen from the same draft revision, and
  checks the node's settings on the pinned descriptor.
"""

import asyncio
import copy
import hashlib
import itertools
import json
from collections.abc import AsyncIterator, Awaitable, Callable, Iterable, Mapping
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import Any, Literal, Protocol

from pydantic import BaseModel, ConfigDict, ValidationError

from oaf_kernel.audit import AuditEntry
from oaf_kernel.context import Actor, CredentialKind, TenantContext
from oaf_kernel.contracts.m01_identity import (
    ROLE_ORDER,
    ActionSpec,
    Role,
    RunScope,
    serving_confirmed_read,
)
from oaf_kernel.contracts.m05_tools import (
    PLATFORM_PUBLISHER,
    AssignmentTarget,
    ConnectionInfo,
    PinnedTool,
    ToolDescriptor,
    ToolRef,
    connection_fits,
)
from oaf_kernel.contracts.m06_agents import (
    AgentVersionRef,
    ChangeClass,
    PlatformRelease,
    check_allowed_host,
)
from oaf_kernel.contracts.m06_agents import Referrer as AgentReferrer
from oaf_kernel.contracts.m07_engines import EngineDescriptor
from oaf_kernel.contracts.m08_workflows import (
    ACTIONS,
    DEFAULT_BOUNDS,
    ERROR_CODES,
    FOLLOW_OPERATIONS,
    MAX_SAMPLE_ITEMS,
    MAX_SAMPLE_ITEMS_BYTES,
    OVERRIDE_REASON_MAX,
    PREVIEW_PER_TENANT_PER_MINUTE,
    PREVIEW_PER_USER_PER_MINUTE,
    PREVIEW_RESULT_MAX_BYTES,
    START_TRIGGERS_OPERATION,
    STOP_TRIGGERS_OPERATION,
    TRIGGERS_OPERATIONS,
    ApprovalView,
    ApprovalViewRequest,
    ApprovalViewResponse,
    CompatibilityProblem,
    CurrentPublishedRequest,
    CurrentPublishedResponse,
    DiffEntry,
    ExpressionError,
    ExpressionLibrary,
    FrozenWorkflow,
    GraphProblem,
    LastTest,
    NewerNodeKind,
    NewerWorkflow,
    Node,
    QuickAgent,
    Referrer,
    Scope,
    ScopeShape,
    TriggerNodeSpec,
    TriggerNodesRequest,
    TriggerNodesResponse,
    WorkflowDefinitionDoc,
    WorkflowGraph,
    WorkflowSettings,
    WorkflowTriggersState,
    WorkflowVersionRef,
    triggers_card_diff,
    triggers_request_digest,
)
from oaf_kernel.contracts.m08_workflows import (
    RunScope as ExpressionRunScope,
)
from oaf_kernel.contracts.m09_orchestrator import (
    ConfirmedCall,
    DefinitionRef,
    StartRunRequest,
    classify_call,
)
from oaf_kernel.db import current_tenant_context
from oaf_kernel.editlock import LOCK_LEASE, LockState, NotHeld, Refuse
from oaf_kernel.editlock import acquire as lock_acquire
from oaf_kernel.editlock import is_expired as lock_expired
from oaf_kernel.editlock import renew as lock_renew
from oaf_kernel.editlock import take_over as lock_take_over
from oaf_kernel.errors import ApiError
from oaf_kernel.expressions.check import scope_shape_from_items
from oaf_kernel.fakes.clock import FakeClock
from oaf_kernel.fakes.editlock import FakeLockStore
from oaf_kernel.fakes.m01_identity import confirmed_read_or_forbidden
from oaf_kernel.ids import new_id
from oaf_kernel.testformat import ExactFields, RunOutput, TestCase, evaluate
from oaf_kernel.undo import REVISION_KEY
from oaf_kernel.workflows.graph import publish_refusal, validate
from oaf_kernel.workflows.node_kinds import (
    CATALOGUE_V1,
    FIXED_TOOLS,
    NodeKind,
    NodeKindCatalogue,
    expression_settings,
)
from oaf_kernel.workflows.quick_agent_refusal import (
    passes_through,
    quick_agent_engine_not_found,
    quick_agent_refusal,
    quick_agent_shape_refusal,
)
from oaf_kernel.workflows.recipes import DEFAULT_LIMIT as DEFAULT_RECIPE_LIMIT
from oaf_kernel.workflows.recipes import MAX_LIMIT as MAX_RECIPE_LIMIT
from oaf_kernel.workflows.recipes import MAX_QUERY_LENGTH as MAX_RECIPE_QUERY
from oaf_kernel.workflows.recipes import RecipeSearch, search_recipes
from oaf_kernel.workflows.shapes import draft_scope_shapes, tested_digest

__all__ = [
    "PRE_LIBRARY_LANGUAGE_VERSION",
    "WORKFLOW_IMAGE_VERSION",
    "FakeWorkflows",
    "FakeWorkflowsInternal",
    "PinnedSample",
    "WorkflowTestRecord",
    "WorkflowTestResult",
    "WorkflowView",
]

#: ADR 0003 point 7's first language version; phase 4 Task 2's library reports its own.
PRE_LIBRARY_LANGUAGE_VERSION = "cel-1"
#: The one workflow box image (ADR 0004), as the fake records it.
WORKFLOW_IMAGE_VERSION = "oaf-box:1"
#: P4S-17: M09's ``item_reference_threshold_mb`` default.
DEFAULT_ITEM_REFERENCE_THRESHOLD_BYTES = 10 * 1024 * 1024

STATUS: dict[str, int] = {
    **ERROR_CODES,
    "auth.forbidden": 403,
    "auth.credential_kind_not_accepted": 403,
    "request.validation": 422,
    "run.not_found": 404,
    "run.step_not_found": 404,
    "tool.version_not_found": 404,
    "connection.use_forbidden": 403,
    "connection.enters_box_on_remote_runner": 409,
    "pending_action.changed_since_approval": 409,
    "pending_action.not_approved": 409,
    "pending_action.already_used": 409,
}

_ACTIONS: dict[str, ActionSpec] = {a.name: a for a in ACTIONS}
_PERSON_KINDS: frozenset[CredentialKind] = frozenset({"session", "api_key"})
#: Section 3 *Kinds*: the public operations a ``run (on-behalf-of)`` credential is admitted for.
_ASSISTANT_OPERATIONS = frozenset(
    {
        "listNodeKinds",
        "listWorkflows",
        "createWorkflow",
        "getWorkflow",
        "updateWorkflowDraft",
        "publishWorkflow",
        "acquireWorkflowLock",
        "renewWorkflowLock",
        "releaseWorkflowLock",
        "startWorkflowTestRun",
        "checkExpression",
        "previewExpression",
        "startWorkflowTriggers",
        "stopWorkflowTriggers",
    }
)
#: Section 3: the lock operations take session and the assistant's run, not an API key.
_LOCK_OPERATIONS = frozenset({"acquireWorkflowLock", "renewWorkflowLock", "releaseWorkflowLock"})
#: The kinds whose node is pinned a tool: the one its settings name, or the platform's own
#: (``FIXED_TOOLS``: ``output.webhook``, oaf-api#17).
_TOOL_KINDS = frozenset({"tool.call", "output.message", *FIXED_TOOLS})


def _is_platform_pin(pin: PinnedTool) -> bool:
    """A built-in has no package; a packaged one is of the platform's publisher."""
    return pin.package is None or pin.package.split("/", 1)[0] == PLATFORM_PUBLISHER


_TRIGGER_KINDS: dict[str, Literal["webhook", "schedule", "watcher", "email"]] = {
    "trigger.webhook": "webhook",
    "trigger.schedule": "schedule",
    "trigger.watcher": "watcher",
    "trigger.email": "email",
}
_MODEL = ConfigDict(frozen=True, extra="forbid", hide_input_in_errors=True)


def _error(code: str, **details: Any) -> ApiError:
    return ApiError(code, status=STATUS.get(code, 400), details=details or None)


#: The engine every quick agent runs on (P4S-10); its version is pinned per node (P4S-39).
QUICK_AGENT_ENGINE = "minimal"


def _version_key(version: str) -> tuple[int, ...]:
    """A dotted version's order, as a release numbers its engines ("0.10.0" after "0.9.0")."""
    return tuple(int(part) if part.isdigit() else -1 for part in version.split("."))


def _gate_details(gate: tuple[str, str | None]) -> dict[str, Any]:
    reason, run_id = gate
    return {"reason": reason} if run_id is None else {"reason": reason, "run_id": run_id}


def _rank(role: Role) -> int:
    return ROLE_ORDER.index(role)


def _canonical(value: Any) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False, default=str)


# ---------------------------------------------------------------- views the fake hands back


class WorkflowView(BaseModel):
    """Section 3's ``Workflow`` as the fake returns it in process."""

    model_config = _MODEL

    id: str
    name: str
    description: str
    state: Literal["draft", "published"]
    published_version: int | None
    revision: int
    graph: WorkflowGraph
    settings: WorkflowSettings
    lock_holder: str | None
    problems: list[GraphProblem]
    created_by: str
    # OpenAgenticFramework#597.
    first_published_at: datetime | None = None
    last_live_version: int | None = None
    unpublished_changes: bool = False
    # OpenAgenticFramework#628: the current draft's latest completed test.
    last_test: LastTest | None = None


class PinnedSample(BaseModel):
    model_config = _MODEL

    id: str
    workflow_id: str
    node_id: str
    source_run_id: str
    item_count: int
    items: list[dict[str, Any]] | None
    file_id: str | None
    created_by: str
    created_at: datetime


class WorkflowTestRecord(BaseModel):
    """Section 3's ``WorkflowTest``: the kernel's shared test format plus a node."""

    model_config = _MODEL

    id: str
    workflow_id: str
    name: str
    case: TestCase
    node_id: str | None


class WorkflowTestResult(BaseModel):
    model_config = _MODEL

    id: str
    test_id: str
    run_id: str
    test_snapshot_id: str
    passed: bool
    failures: list[str]
    created_at: datetime
    written_by: CredentialKind


# ---------------------------------------------------------------- seams


class _Tools(Protocol):
    async def pin_tools(self, ctx: TenantContext, refs: list[ToolRef]) -> list[PinnedTool]: ...
    async def newer_versions(self, ctx: TenantContext, pins: list[PinnedTool]) -> list[Any]: ...
    async def check_usable(
        self, ctx: TenantContext, connection_ids: list[str], target: AssignmentTarget | None
    ) -> None: ...
    async def check_bindable_on_runner(
        self, ctx: TenantContext, connection_ids: list[str], remote: bool
    ) -> None: ...
    # The fit check of M08 amendment item 3 (2026-11-29, OpenAgenticFramework#671): the pinned
    # descriptor and the connection's kind, read for the person publishing or test-running.
    async def get_connection(self, ctx: TenantContext, connection_id: str) -> ConnectionInfo: ...
    async def describe_tool(self, ctx: TenantContext, ref: ToolRef) -> ToolDescriptor: ...


class _Agents(Protocol):
    async def current_published(self, ctx: TenantContext, agent_id: str) -> AgentVersionRef: ...
    async def add_references(
        self, ctx: TenantContext, referrer: AgentReferrer, refs: list[AgentVersionRef]
    ) -> None: ...
    async def release_references(self, ctx: TenantContext, referrer: AgentReferrer) -> None: ...
    async def newer_versions(
        self, ctx: TenantContext, refs: list[AgentVersionRef]
    ) -> list[Any]: ...


class _StepItems(Protocol):
    async def get_step_items(
        self, ctx: TenantContext, run_id: str, node_id: str
    ) -> list[dict[str, Any]]: ...


# ---------------------------------------------------------------- rows


@dataclass
class _Workflow:
    id: str
    tenant: str
    creator: str
    name: str
    description: str
    graph: WorkflowGraph
    settings: WorkflowSettings
    state: Literal["draft", "published"] = "draft"
    revision: int = 1
    versions: dict[int, FrozenWorkflow] = field(default_factory=dict)
    current_version: int | None = None
    last_version: int = 0
    shares: dict[str, set[str]] = field(default_factory=dict)
    installation_id: str | None = None
    template_digest: str | None = None
    # OpenAgenticFramework#597, as M06's fake.
    first_published_at: datetime | None = None
    last_live_version: int | None = None
    published_hashes: dict[int, str] = field(default_factory=dict)
    # OpenAgenticFramework#628: the run that created it (a ``run`` credential's), and each
    # version's override reason.
    created_by_run: str | None = None
    override_reasons: dict[int, str] = field(default_factory=dict)


@dataclass
class _TestRunRecord:
    """A ``workflow_test_runs`` row (OpenAgenticFramework#628)."""

    tenant: str
    workflow_id: str
    run_id: str
    tested_digest: str
    started_at: datetime
    # ``no_output``: the run succeeded without running an output step (OpenAgenticFramework#649).
    outcome: Literal["running", "passed", "failed", "no_output", "cancelled"] = "running"
    finished_at: datetime | None = None
    finished_seq: int = 0  # the order rows finished in, for rows that share a ``finished_at``


@dataclass
class _Caller:
    subject: str
    holder: str
    scope: RunScope | None = None

    @property
    def assistant(self) -> bool:
        return self.scope is not None and self.scope.on_behalf_of_user_id is not None


@dataclass
class _Snapshot:
    tenant: str
    frozen: FrozenWorkflow
    created_at: datetime
    revision: int = 0  # the draft revision it was frozen from (P4S-39's reuse at publish)
    tested_digest: str = ""  # the digest of the copy it froze (OpenAgenticFramework#628)
    pending_runs: set[str] = field(default_factory=set)


class FakeWorkflows:
    """M08 in memory, per tenant (section 6)."""

    def __init__(
        self,
        *,
        tools: _Tools,
        agents: _Agents,
        providers: Any = None,
        engines: Iterable[EngineDescriptor] = (),
        identity: Any = None,
        orchestrator: Any = None,
        triggers: Any = None,
        files: Any = None,
        assistant: Any = None,
        step_items: _StepItems | None = None,
        clock: FakeClock | None = None,
        catalogue: NodeKindCatalogue = CATALOGUE_V1,
        library: ExpressionLibrary | None = None,
        expression_language_version: str = PRE_LIBRARY_LANGUAGE_VERSION,
        workflow_image_version: str = WORKFLOW_IMAGE_VERSION,
        item_reference_threshold_bytes: int = DEFAULT_ITEM_REFERENCE_THRESHOLD_BYTES,
        platform_names: frozenset[str] = frozenset({"oaf-api", "oaf-orchestrator", "postgres"}),
    ) -> None:
        self.tools = tools
        self.agents = agents
        self.providers = providers
        #: The release's engine descriptors, as ``M07.list_engines()`` reports them; a quick agent
        #: pins the newest ``minimal`` one (P4S-39). ``add_engine`` ships a newer one.
        self.engines: list[EngineDescriptor] = list(engines)
        self.identity = identity
        self.orchestrator = orchestrator
        self.triggers = triggers
        self.files = files
        #: M15, for ``build_mode`` (OpenAgenticFramework#628); without it no run is a build.
        self.assistant = assistant
        self.step_items = step_items
        self.clock = clock or FakeClock()
        self.catalogue = catalogue
        self.library = library
        self.expression_language_version = (
            library.language_version if library is not None else expression_language_version
        )
        self.workflow_image_version = workflow_image_version
        self.item_reference_threshold_bytes = item_reference_threshold_bytes
        self.platform_names = platform_names
        self._rows: dict[tuple[str, str], _Workflow] = {}
        self._locks = FakeLockStore()
        self._roles: dict[str, Role] = {}
        self._key_creators: dict[str, str] = {}
        self._snapshots: dict[str, _Snapshot] = {}
        self._references: dict[tuple[str, Referrer], frozenset[WorkflowVersionRef]] = {}
        self._samples: dict[tuple[str, str], PinnedSample] = {}
        self._sample_inputs: dict[str, dict[str, Any]] = {}
        self._tests: dict[tuple[str, str], WorkflowTestRecord] = {}
        self._scripted: dict[str, tuple[dict[str, Any], dict[str, list[dict[str, Any]]]]] = {}
        self._test_runs: dict[str, tuple[str, str, str]] = {}  # run -> (tenant, test, snapshot)
        self._batches: dict[str, set[str]] = {}  # snapshot -> runs still without a result
        self._previews: list[tuple[str, str, datetime]] = []  # (tenant, user, at)
        self._template_edited: set[str] = set()
        self._fail_next: dict[str, str] = {}
        self._row_locks: dict[tuple[str, str], asyncio.Lock] = {}
        self._move_delays: list[asyncio.Event] = []
        #: Every call another module would see.
        self.calls: list[tuple[str, tuple[str, ...]]] = []
        self.audit: list[AuditEntry] = []
        #: Section 4, in the order written: ``(tenant, type, payload)``.
        self.events: list[tuple[str, str, dict[str, Any]]] = []
        self.results: list[tuple[str, WorkflowTestResult]] = []
        self._test_run_records: dict[str, _TestRunRecord] = {}
        self._interleave: tuple[str, Callable[[], Awaitable[Any]]] | None = None
        self._triggers_interleave: Callable[[], Awaitable[Any]] | None = None
        self._finish_order = itertools.count(1)
        #: What the upgrade check's test runs found, never blocking its return.
        self.upgrade_test_results: list[dict[str, Any]] = []

    # --- setup -------------------------------------------------------------------------------

    def set_role(self, subject_id: str, role: Role) -> None:
        self._roles[subject_id] = role

    def set_key_creator(self, api_key_id: str, user_id: str) -> None:
        self._key_creators[api_key_id] = user_id

    def share(self, tenant: str, workflow_id: str, subject_id: str, actions: Iterable[str]) -> None:
        row = self._rows[(tenant, workflow_id)]
        for name in actions:
            if not _ACTIONS[name].shareable:
                raise ValueError(f"{name} is not shareable")
            row.shares.setdefault(subject_id, set()).add(name)

    def fail_next(self, operation: str, code: str) -> None:
        if code not in STATUS:
            raise ValueError(f"not a code this fake raises: {code!r}")
        self._fail_next[operation] = code

    def set_template_edited(self, workflow_id: str) -> None:
        self._template_edited.add(workflow_id)

    def add_engine(self, descriptor: EngineDescriptor) -> None:
        """A release ships this engine version; published versions and snapshots keep their pins."""
        self.engines.append(descriptor)

    def set_catalogue(self, catalogue: NodeKindCatalogue) -> None:
        """An upgrade that ships new kind versions; published versions keep their pins."""
        self.catalogue = catalogue

    def script_test_result(
        self,
        test_id: str,
        output: Mapping[str, Any] | None = None,
        node_items: Mapping[str, list[dict[str, Any]]] | None = None,
    ) -> None:
        """What the workflow produces for this test's input, for tests evaluated at publish."""
        self._scripted[test_id] = (dict(output or {}), dict(node_items or {}))

    def frozen_versions(self, tenant: str, workflow_id: str) -> dict[int, FrozenWorkflow]:
        row = self._rows[(tenant, workflow_id)]
        return {v: f.model_copy(deep=True) for v, f in row.versions.items()}

    def references(self, tenant: str) -> dict[Referrer, frozenset[WorkflowVersionRef]]:
        return {r: refs for (t, r), refs in self._references.items() if t == tenant}

    def test_results(self, tenant: str, workflow_id: str) -> list[WorkflowTestResult]:
        tests = {t.id for (tn, _), t in self._tests.items() if t.workflow_id == workflow_id}
        return [r for tn, r in self.results if tn == tenant and r.test_id in tests]

    # --- helpers -----------------------------------------------------------------------------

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
        target_id: str,
        after: dict[str, Any] | None = None,
        before: dict[str, Any] | None = None,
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
                target_kind="workflow",
                target_id=target_id,
                before=before,
                after=after,
                at=self.clock.now(),
                request_id=ctx.request_id,
            )
        )

    async def _scope(self, ctx: TenantContext) -> RunScope:
        if self.identity is None:
            raise _error("auth.forbidden")
        try:
            scope: RunScope = await self.identity.run_scope(ctx, ctx.actor.id)
        except ApiError:
            raise _error("auth.forbidden") from None
        return scope

    def _role(self, subject: str) -> Role:
        return self._roles.get(subject, "builder")

    async def _caller(self, ctx: TenantContext, operation_id: str) -> _Caller:
        """The caller of a section 3 operation, or the refusal of its credential kind."""
        if ctx.credential == "session" or (
            ctx.credential == "api_key" and operation_id not in _LOCK_OPERATIONS
        ):
            return _Caller(subject=ctx.actor.id, holder=ctx.actor.id)
        if ctx.credential == "run":
            scope = await self._scope(ctx)
            user = scope.on_behalf_of_user_id
            if user is None or operation_id not in _ASSISTANT_OPERATIONS:
                raise _error("auth.credential_kind_not_accepted")
            if scope.allowed_operations is None or operation_id not in scope.allowed_operations:
                raise _error("auth.forbidden")
            return _Caller(subject=user, holder=user, scope=scope)
        raise _error("auth.credential_kind_not_accepted")

    def _may(self, caller: _Caller, action: str, row: _Workflow | None) -> bool:
        spec = _ACTIONS[action]
        role = self._role(caller.subject)
        if _rank(role) < _rank(spec.min_role):
            return False
        if row is None or not spec.shareable or _rank(role) >= _rank("admin"):
            return True
        creators = {caller.subject, self._key_creators.get(caller.subject)}
        return row.creator in creators or action in row.shares.get(caller.subject, set())

    def _row(self, ctx: TenantContext, workflow_id: str) -> _Workflow:
        row = self._rows.get((ctx.tenant_id, workflow_id))
        if row is None:
            raise _error("workflow.not_found")
        return row

    def _authorized(self, caller: _Caller, action: str, row: _Workflow) -> None:
        if not self._may(caller, "workflow.read", row):
            raise _error("workflow.not_found")  # a workflow the caller cannot see does not exist
        if not self._may(caller, action, row):
            raise _error("auth.forbidden")

    def _lock_key(self, row: _Workflow) -> str:
        return f"{row.tenant}:{row.id}"

    async def _require_lock(self, row: _Workflow, caller: _Caller) -> None:
        state = await self._locks.load(self._lock_key(row))
        if state is not None and not lock_expired(state, self.clock.now()):
            if state.holder_user_id == caller.holder:
                return
            raise _error("workflow.locked", holder=state.holder_user_id)
        raise _error("workflow.lock_not_held")

    def _problems(self, row: _Workflow) -> list[GraphProblem]:
        """The draft's problems, its expressions checked against its scope shapes (a pinned
        sample, else the one feeding node's declared output shape; OpenAgenticFramework#628)."""
        shapes = self._scope_shapes(row) if self.library is not None else None
        return validate(row.graph, self.catalogue, library=self.library, scope_shapes=shapes)

    def _scope_shapes(self, row: _Workflow) -> dict[str, ScopeShape]:
        """What ``check`` reads for each node (``draft_scope_shapes``): the item shape of the pinned
        samples on the nodes that feed it, else the declared output shape of its one feeding node
        (OpenAgenticFramework#628). A node with neither gets no shape, so only parsing runs for
        it. After a mapped edge a node reads the mapping's keys, and the mapping reads the item its
        source emits (``DraftScopeShapes.edges``)."""
        sampled: dict[str, dict[str, Any]] = {}
        for (tenant, _), sample in sorted(self._samples.items(), key=lambda kv: kv[1].created_at):
            if tenant == row.tenant and sample.workflow_id == row.id and sample.items:
                sampled[sample.node_id] = _item_shape(sample.items)
        return draft_scope_shapes(row.graph, row.settings, self.catalogue, sampled)

    def _refuse_invalid_graph(self, row: _Workflow) -> None:
        """Publish steps 3 and 4, also run before a test snapshot is frozen: nothing with a graph
        problem is ever frozen. Without the expression library (phase 4 Task 2) a graph that holds
        any expression is refused rather than frozen unchecked (review round 1)."""
        shapes = self._scope_shapes(row) if self.library is not None else None
        problems = validate(row.graph, self.catalogue, library=self.library, scope_shapes=shapes)
        refusal = publish_refusal(problems)
        if refusal is not None:
            code, found = refusal
            raise _error(code, problems=[p.model_dump(mode="json") for p in found])
        if self.library is None:
            holders = sorted(
                {
                    node.id
                    for node in row.graph.nodes
                    if (kind := self.catalogue.get(node.kind.slug, node.kind.version)) is not None
                    and expression_settings(kind, node)
                }
                | {e.to_node for e in row.graph.edges if e.mapping and e.mapping.fields}
            )
            if holders:
                raise _error(
                    "workflow.graph_invalid", cause="expression.unavailable", nodes=holders
                )

    def _view(self, row: _Workflow, lock: LockState | None) -> WorkflowView:
        holder = None
        if lock is not None and not lock_expired(lock, self.clock.now()):
            holder = lock.holder_user_id
        return WorkflowView(
            id=row.id,
            name=row.name,
            description=row.description,
            state=row.state,
            published_version=row.current_version,
            revision=row.revision,
            graph=row.graph.model_copy(deep=True),
            settings=row.settings.model_copy(deep=True),
            lock_holder=holder,
            problems=self._problems(row),
            created_by=row.creator,
            first_published_at=row.first_published_at,
            last_live_version=row.last_live_version,
            unpublished_changes=(
                row.current_version is not None
                and row.published_hashes.get(row.current_version) != self._content_hash(row)
            ),
            last_test=self._last_test(row),
        )

    def _last_test(self, row: _Workflow) -> LastTest | None:
        """The current draft's latest completed test (M08 point 3.2, OpenAgenticFramework#628).
        A ``no_output`` run is reported as ``failed`` (OpenAgenticFramework#649 point 2.5)."""
        last = self._latest_record(row)
        if last is None:
            return None
        assert last.finished_at is not None
        outcome: Literal["passed", "failed"] = "passed" if last.outcome == "passed" else "failed"
        return LastTest(run_id=last.run_id, outcome=outcome, finished_at=last.finished_at)

    def _latest_record(self, row: _Workflow) -> _TestRunRecord | None:
        """The newest finished ``passed``, ``failed`` or ``no_output`` row of the draft's digest."""
        digest = tested_digest(row.graph, row.settings)
        done = [
            r
            for r in self._test_run_records.values()
            if r.tenant == row.tenant
            and r.workflow_id == row.id
            and r.tested_digest == digest
            and r.outcome in ("passed", "failed", "no_output")
            and r.finished_at is not None
        ]
        if not done:
            return None
        return max(done, key=lambda r: (r.finished_at or r.started_at, r.finished_seq))

    def plant_test_run(
        self, tenant: str, workflow_id: str, *, passed: bool = True, no_output: bool = False
    ) -> str:
        """Seam: a completed test run of the workflow's current draft, as the ``run.run.*`` job
        would have finished it. The run id. ``no_output`` plants a run that succeeded without
        running an output step (OpenAgenticFramework#649)."""
        row = self._rows[(tenant, workflow_id)]
        now = self.clock.now()
        run_id = new_id("run")
        self._test_run_records[run_id] = _TestRunRecord(
            tenant=tenant,
            workflow_id=workflow_id,
            run_id=run_id,
            tested_digest=tested_digest(row.graph, row.settings),
            started_at=now,
            outcome="no_output" if no_output else "passed" if passed else "failed",
            finished_at=now,
            finished_seq=next(self._finish_order),
        )
        return run_id

    def interleave_next_publish(self, at: str, action: Callable[[], Awaitable[Any]]) -> None:
        """Seam (OpenAgenticFramework#628): the next publish runs ``action`` ``before_lock``
        (between its first step-10b check and step 11, so step 11 sees it) or ``under_lock``
        (after step 11 read the deciding test rows ``FOR SHARE``: a test-run finish waits for the
        publish to commit, so the fake runs it after the commit)."""
        if at not in ("before_lock", "under_lock"):
            raise ValueError(at)
        self._interleave = (at, action)

    def interleave_next_triggers(self, action: Callable[[], Awaitable[Any]]) -> None:
        """Seam (OpenAgenticFramework#657): the next start or stop of the triggers runs ``action``
        after M08's own checks and before M11 writes."""
        self._triggers_interleave = action

    def _test_gate(self, row: _Workflow) -> tuple[str, str | None] | None:
        """Publish step 10b: ``None`` when the latest completed test of the draft passed, else the
        reason and the deciding run."""
        last = self._latest_record(row)
        if last is None:
            return "no_passing_test", None
        if last.outcome == "no_output":
            return "last_test_no_output", last.run_id
        if last.outcome != "passed":
            return "last_test_failed", last.run_id
        return None

    def _draft_json(self, row: _Workflow) -> dict[str, Any]:
        return {
            "name": row.name,
            "description": row.description,
            "graph": row.graph.model_dump(mode="json"),
            "settings": row.settings.model_dump(mode="json"),
        }

    def _content_hash(self, row: _Workflow) -> str:
        return hashlib.sha256(_canonical(self._draft_json(row)).encode()).hexdigest()

    def _diff(self, row: _Workflow) -> list[DiffEntry]:
        before: dict[str, Any] = {"nodes": {}, "edges": {}, "settings": {}}
        # The last published version (OpenAgenticFramework#597), not the highest number.
        if row.last_live_version is not None:
            last = row.versions[row.last_live_version]
            before = {
                "nodes": {n.id: n.model_dump(mode="json") for n in last.nodes},
                "edges": {e.key(): e.model_dump(mode="json") for e in last.edges},
                "settings": {"name": last.name, **last.settings.model_dump(mode="json")},
            }
        after = {
            "nodes": {n.id: n.model_dump(mode="json") for n in row.graph.nodes},
            "edges": {e.key(): e.model_dump(mode="json") for e in row.graph.edges},
            "settings": {"name": row.name, **row.settings.model_dump(mode="json")},
        }
        entries: list[DiffEntry] = []
        for target, section in (("node", "nodes"), ("edge", "edges"), ("setting", "settings")):
            b, a = before[section], after[section]
            for key in sorted(set(b) | set(a)):
                if key not in b:
                    change = "added"
                elif key not in a:
                    change = "removed"
                elif b[key] != a[key]:
                    change = "changed"
                else:
                    continue
                entries.append(
                    DiffEntry(
                        target=target,
                        id=key,
                        change=change,
                        before=b.get(key),
                        after=a.get(key),
                    )
                )
        return entries

    def _check_hosts(self, settings: WorkflowSettings) -> None:
        for host in settings.allowed_hosts:
            try:
                check_allowed_host(host, self.platform_names)
            except ApiError:
                raise _error("workflow.allowed_host_invalid") from None

    def _person_context(self, ctx: TenantContext, caller: _Caller) -> TenantContext:
        """Checks other modules run for a person run for the assistant's on-behalf-of user, whose
        permissions are the ceiling (R20)."""
        if not caller.assistant:
            return ctx
        return ctx.model_copy(
            update={"credential": "session", "actor": Actor(kind="user", id=caller.holder)}
        )

    # --- drafts (section 3) --------------------------------------------------------------------

    async def create_workflow(
        self,
        ctx: TenantContext,
        name: str,
        *,
        description: str = "",
        graph: WorkflowGraph | None = None,
        settings: WorkflowSettings | None = None,
    ) -> WorkflowView:
        """``createWorkflow``: graph problems come back in ``problems`` and the save is kept
        (P4S-22); only the allowed-host first filter refuses."""
        self._enter("create_workflow")
        caller = await self._caller(ctx, "createWorkflow")
        if not self._may(caller, "workflow.edit", None):
            raise _error("auth.forbidden")
        settings = settings or WorkflowSettings()
        self._check_hosts(settings)
        created_by_run = ctx.actor.id if ctx.credential == "run" else None
        if created_by_run is not None and await self._builds_a_workflow(ctx):
            # M08 point 4 (OpenAgenticFramework#628): a workflow-build conversation creates its
            # own target once; a deleted one frees it.
            for other in self._rows.values():
                if other.tenant == ctx.tenant_id and other.created_by_run == created_by_run:
                    raise _error("workflow.build_target_exists", workflow_id=other.id)
        row = _Workflow(
            id=new_id("wf"),
            tenant=ctx.tenant_id,
            creator=caller.subject,
            name=name,
            description=description,
            graph=(graph or WorkflowGraph()).model_copy(deep=True),
            settings=settings.model_copy(deep=True),
            created_by_run=created_by_run,
        )
        self._rows[(ctx.tenant_id, row.id)] = row
        decision = await lock_acquire(
            self._locks, self._lock_key(row), caller.holder, self.clock.now()
        )
        assert not isinstance(decision, Refuse)
        self._record(
            ctx,
            caller,
            "workflows.workflow.created",
            row.id,
            {"name": name, REVISION_KEY: row.revision},
        )
        self._emit(
            ctx.tenant_id, "workflows.workflow.created", {"workflow_id": row.id, "name": name}
        )
        return self._view(row, decision.state)

    async def _builds_a_workflow(self, ctx: TenantContext) -> bool:
        if self.assistant is None:
            return False
        mode = await self.assistant.build_mode(ctx)
        return bool(mode == "build_workflow")

    async def get_workflow(self, ctx: TenantContext, workflow_id: str) -> WorkflowView:
        self._enter("get_workflow", workflow_id)
        caller = await self._caller(ctx, "getWorkflow")
        row = self._row(ctx, workflow_id)
        self._authorized(caller, "workflow.read", row)
        return self._view(row, await self._locks.load(self._lock_key(row)))

    async def update_draft(
        self,
        ctx: TenantContext,
        workflow_id: str,
        if_match: int,
        *,
        name: str | None = None,
        description: str | None = None,
        graph: WorkflowGraph | None = None,
        settings: WorkflowSettings | None = None,
    ) -> WorkflowView:
        """``updateWorkflowDraft``: a given field replaces that field whole; graph problems are
        warnings (P4S-22)."""
        self._enter("update_draft", workflow_id)
        caller = await self._caller(ctx, "updateWorkflowDraft")
        row = self._row(ctx, workflow_id)
        self._authorized(caller, "workflow.edit", row)
        await self._require_lock(row, caller)
        if if_match != row.revision:
            raise _error("workflow.stale_draft")
        if settings is not None:
            self._check_hosts(settings)
        # The audit holds the before and after of each field the call gave (M15 section 3,
        # P4S-34) and the revision on each side: M15's undo restores ``before`` with the audited
        # ``after`` revision as ``If-Match`` (``oaf_kernel.undo``).
        before: dict[str, Any] = {REVISION_KEY: row.revision}
        if name is not None:
            before["name"] = row.name
            row.name = name
        if description is not None:
            before["description"] = row.description
            row.description = description
        if graph is not None:
            before["graph"] = row.graph.model_dump(mode="json")
            row.graph = graph.model_copy(deep=True)
        if settings is not None:
            before["settings"] = row.settings.model_dump(mode="json")
            row.settings = settings.model_copy(deep=True)
        row.revision += 1
        after: dict[str, Any] = {REVISION_KEY: row.revision}
        if name is not None:
            after["name"] = row.name
        if description is not None:
            after["description"] = row.description
        if graph is not None:
            after["graph"] = row.graph.model_dump(mode="json")
        if settings is not None:
            after["settings"] = row.settings.model_dump(mode="json")
        self._record(ctx, caller, "workflows.draft.updated", row.id, after, before)
        return self._view(row, await self._locks.load(self._lock_key(row)))

    # --- the edit lock -----------------------------------------------------------------------

    async def acquire_lock(self, ctx: TenantContext, workflow_id: str) -> LockState:
        self._enter("acquire_lock", workflow_id)
        caller = await self._caller(ctx, "acquireWorkflowLock")
        row = self._row(ctx, workflow_id)
        self._authorized(caller, "workflow.edit", row)
        decision = await lock_acquire(
            self._locks, self._lock_key(row), caller.holder, self.clock.now()
        )
        if isinstance(decision, Refuse):
            raise _error("workflow.locked", holder=decision.holder)
        return decision.state

    async def renew_lock(self, ctx: TenantContext, workflow_id: str) -> LockState:
        self._enter("renew_lock", workflow_id)
        caller = await self._caller(ctx, "renewWorkflowLock")
        row = self._row(ctx, workflow_id)
        self._authorized(caller, "workflow.edit", row)
        decision = await lock_renew(
            self._locks, self._lock_key(row), caller.holder, self.clock.now()
        )
        if isinstance(decision, NotHeld):
            raise _error("workflow.lock_not_held")
        return decision.state

    async def release_lock(self, ctx: TenantContext, workflow_id: str) -> None:
        self._enter("release_lock", workflow_id)
        caller = await self._caller(ctx, "releaseWorkflowLock")
        row = self._row(ctx, workflow_id)
        self._authorized(caller, "workflow.edit", row)
        await self._require_lock(row, caller)
        key = self._lock_key(row)
        state = await self._locks.load(key)
        assert state is not None
        # Released: the lease ends now (the kernel rule has no release of its own).
        expired = LockState(
            holder_user_id=state.holder_user_id,
            acquired_at=state.acquired_at,
            renewed_at=self.clock.now() - LOCK_LEASE,
            version=state.version + 1,
        )
        await self._locks.store_if(key, state.version, expired)

    async def take_over_lock(self, ctx: TenantContext, workflow_id: str) -> LockState:
        self._enter("take_over_lock", workflow_id)
        if ctx.credential != "session":
            raise _error("auth.credential_kind_not_accepted")
        caller = await self._caller(ctx, "takeOverWorkflowLock")
        row = self._row(ctx, workflow_id)
        if not self._may(caller, "workflow.lock_takeover", row):
            raise _error("auth.forbidden")
        before = await self._locks.load(self._lock_key(row))
        decision = await lock_take_over(
            self._locks, self._lock_key(row), caller.holder, self.clock.now()
        )
        self._record(
            ctx,
            caller,
            "workflows.lock.taken_over",
            row.id,
            {"from": None if before is None else before.holder_user_id},
        )
        return decision.state

    # --- freezing ----------------------------------------------------------------------------

    async def _freeze(
        self,
        ctx: TenantContext,
        caller: _Caller,
        row: _Workflow,
        *,
        for_publish: bool,
        check_connections: bool | None = None,
        snapshot_id: str | None = None,
        version: int | None = None,
    ) -> FrozenWorkflow:
        """The draft, every reference pinned now. For publish this is steps 5 to 9 of section 3,
        in order; a test snapshot pins what resolves and makes publish's connection checks.

        ``check_connections`` defaults to ``for_publish``. **A test freeze passes it too** (M08
        *Amendments (2026-11-29, OpenAgenticFramework#671)* item 1 and item 3): until then a person
        without ``connection.use`` could test-run a draft naming a connection. It is a separate
        argument rather than ``for_publish or snapshot_id is not None`` because
        ``newer_versions_of`` freezes an unpublished draft to read its pins, and a read checks
        nothing.
        """
        if check_connections is None:
            check_connections = for_publish
        graph = row.graph
        agent_pins: dict[str, AgentVersionRef] = {}
        workflow_pins: dict[str, WorkflowVersionRef] = {}
        tool_pins: dict[str, PinnedTool] = {}
        connections: set[str] = set()
        person = self._person_context(ctx, caller)
        # 5. agents, sub-workflows, the error workflow
        for node in graph.nodes:
            if node.kind.slug == "agent.published":
                agent_id = str(node.settings.get("agent_id", ""))
                try:
                    agent_pins[node.id] = await self.agents.current_published(person, agent_id)
                except ApiError:
                    if for_publish:
                        raise _error("workflow.reference_not_published", node_id=node.id) from None
            elif node.kind.slug == "logic.subworkflow":
                child = self._rows.get((row.tenant, str(node.settings.get("workflow_id", ""))))
                if child is not None and child.current_version is not None:
                    workflow_pins[node.id] = WorkflowVersionRef(
                        workflow_id=child.id, version=child.current_version
                    )
                elif for_publish:
                    raise _error("workflow.reference_not_published", node_id=node.id)
        error_workflow: WorkflowVersionRef | None = None
        if row.settings.error_workflow_id is not None:
            target = self._rows.get((row.tenant, row.settings.error_workflow_id))
            if target is not None and target.current_version is not None:
                error_workflow = WorkflowVersionRef(
                    workflow_id=target.id, version=target.current_version
                )
            elif for_publish:
                raise _error("workflow.reference_not_published", setting="error_workflow_id")
        # 6. quick agents (P4S-24): pin each node's minimal engine, then check on that pin
        # (P4S-39). A test snapshot pins what resolves and checks nothing.
        quick_agent_engines: dict[str, str] = {}
        tested = self._tested_engines(row) if for_publish else {}
        for node in graph.nodes:
            if node.kind.slug != "agent.quick":
                continue
            descriptor = self._quick_engine(tested.get(node.id))
            if descriptor is not None:
                quick_agent_engines[node.id] = descriptor.version
            if for_publish:
                await self._check_quick_agent(person, node, descriptor)
        # 7. tool pins
        for node in graph.nodes:
            if node.kind.slug in _TOOL_KINDS:
                tool = node.settings.get("tool") or {}
                fixed = FIXED_TOOLS.get(node.kind.slug)
                try:
                    ref = fixed or ToolRef(
                        tool_id=str(tool.get("tool_id", "")),
                        schema_version=int(tool.get("schema_version", 0)),
                    )
                    pin = (await self.tools.pin_tools(person, [ref]))[0]
                    if fixed is not None and not _is_platform_pin(pin):
                        raise _error("tool.version_not_found")
                    tool_pins[node.id] = pin
                except (ApiError, ValidationError, TypeError, ValueError):
                    if for_publish:
                        raise _error("tool.version_not_found", node_id=node.id) from None
            if isinstance(node.settings.get("connection_id"), str):
                connections.add(node.settings["connection_id"])
        # 8. connections
        if check_connections and connections:
            this_workflow = AssignmentTarget(target_kind="workflow", target_id=row.id)
            await self.tools.check_usable(person, sorted(connections), this_workflow)
            if row.settings.runner_labels:
                await self.tools.check_bindable_on_runner(person, sorted(connections), True)
        # 8b. the connection fits its tool (M08 amendment item 3, 2026-11-29). Not a
        # `graph.validate` rule: it needs the pinned descriptor and the connection's kind, both
        # M05's. Every node that is pinned a tool.
        if check_connections:
            await self._refuse_connections_that_do_not_fit(person, graph, tool_pins)
        # 9. allowed hosts
        if for_publish:
            self._check_hosts(row.settings)
        frozen = FrozenWorkflow(
            workflow_id=row.id,
            version=version,
            test_snapshot_id=snapshot_id,
            name=row.name,
            nodes=copy.deepcopy(list(graph.nodes)),
            edges=copy.deepcopy(list(graph.edges)),
            settings=row.settings.model_copy(deep=True),
            agent_pins=agent_pins,
            workflow_pins=workflow_pins,
            error_workflow=error_workflow,
            tool_pins=tool_pins,
            quick_agent_engines=quick_agent_engines,
            bound_connections=sorted(connections),
            expression_language_version=self.expression_language_version,
            workflow_image_version=self.workflow_image_version,
            content_hash=self._content_hash(row),
        )
        return frozen.model_copy(deep=True)

    async def _refuse_connections_that_do_not_fit(
        self,
        person: TenantContext,
        graph: WorkflowGraph,
        tool_pins: dict[str, PinnedTool],
    ) -> None:
        """M08 *Amendments (2026-11-29, OpenAgenticFramework#671)* item 3: a tool
        node's connection (``_TOOL_KINDS``) must fit its tool -- ``M05.connection_fits`` over the
        pinned descriptor and the connection's kind. A tool that declares a ``connection_kind``
        with no connection on the node is refused by the same rule, because no connection does not
        fit a tool that names a kind.

        ``workflow.graph_invalid``, ``details.problems`` naming the node.
        """
        problems: list[GraphProblem] = []
        for node in graph.nodes:
            if node.kind.slug not in _TOOL_KINDS:
                continue
            pin = tool_pins.get(node.id)
            if pin is None:  # the pin itself did not resolve; that refusal is step 7's
                continue
            descriptor = await self.tools.describe_tool(
                person, ToolRef(tool_id=pin.tool_id, schema_version=pin.schema_version)
            )
            connection_id = node.settings.get("connection_id")
            kind: str | None = None
            if isinstance(connection_id, str) and connection_id:
                info = await self.tools.get_connection(person, connection_id)
                kind = info.kind
            if not connection_fits(descriptor, kind):
                problems.append(
                    GraphProblem(
                        code="workflow.graph_invalid",
                        reason="connection_does_not_fit",
                        node_id=node.id,
                        edge_index=None,
                        message_key="graph.connection_does_not_fit",
                        params={},
                    )
                )
        if problems:
            raise _error(
                "workflow.graph_invalid", problems=[p.model_dump(mode="json") for p in problems]
            )

    def _tested_engines(self, row: _Workflow) -> dict[str, str]:
        """The engine pins of the workflow's latest test snapshot when it was frozen from the
        draft revision ``row`` is at, else none (P4S-39): publish reuses what was tested."""
        latest: _Snapshot | None = None
        for snap in self._snapshots.values():
            if snap.tenant == row.tenant and snap.frozen.workflow_id == row.id:
                if latest is None or snap.created_at >= latest.created_at:
                    latest = snap
        if latest is None or latest.revision != row.revision:
            return {}
        return dict(latest.frozen.quick_agent_engines)

    def _quick_engine(self, version: str | None) -> EngineDescriptor | None:
        """The ``minimal`` descriptor at ``version``, or at the newest version when ``None``;
        ``None`` when the release ships no such engine."""
        from oaf_kernel.contracts.m07_engines import get_engine

        minimal = [d for d in self.engines if d.engine_id == QUICK_AGENT_ENGINE]
        if version is not None:
            try:
                return get_engine(minimal, QUICK_AGENT_ENGINE, version)
            except ApiError:
                return None
        return max(minimal, key=lambda d: _version_key(d.version), default=None)

    async def _check_quick_agent(
        self, ctx: TenantContext, node: Node, engine: EngineDescriptor | None
    ) -> None:
        """``workflow.quick_agent_invalid`` naming the step, the setting and the rule
        (``quick_agent_refusal``, OpenAgenticFramework#769), as oaf-api answers it."""
        from oaf_kernel.contracts.m06_agents import AgentEngineSettings
        from oaf_kernel.contracts.m07_engines import validate_settings

        sent = node.settings.get("quick_agent")
        try:
            quick = QuickAgent.model_validate(sent)
        except ValidationError as exc:
            raise quick_agent_shape_refusal(node.id, sent, exc) from None
        if self.providers is None:
            raise quick_agent_refusal(node.id, ApiError("model.not_found", status=404), engine)
        if engine is None:
            raise quick_agent_engine_not_found(node.id)
        try:
            model = await self.providers.get_model(
                ctx, quick.model.provider_id, quick.model.model_name
            )
            provider = await self.providers.get_provider(ctx, quick.model.provider_id)
            validate_settings(
                engine,
                AgentEngineSettings.model_validate(quick.settings),
                model,
                protocol=provider.protocol,
            )
        except ApiError as exc:
            if passes_through(exc):
                raise
            raise quick_agent_refusal(node.id, exc, engine) from None

    async def _run_tests(self, tenant: str, workflow_id: str) -> list[str]:
        failed: list[str] = []
        for (tn, test_id), test in self._tests.items():
            if tn != tenant or test.workflow_id != workflow_id:
                continue
            output, items = self._scripted.get(test_id, ({}, {}))
            outcome = await evaluate(test.case, self._output_for(test, output, items))
            if not outcome.passed:
                failed.append(test_id)
        return failed

    @staticmethod
    def _output_for(
        test: WorkflowTestRecord,
        output: Mapping[str, Any],
        items: Mapping[str, list[dict[str, Any]]],
    ) -> RunOutput:
        if test.node_id is None:
            return RunOutput(data=dict(output))
        return RunOutput(data={"items": list(items.get(test.node_id, []))})

    # --- publish (section 3) -----------------------------------------------------------------

    async def publish(
        self,
        ctx: TenantContext,
        workflow_id: str,
        if_match: int,
        *,
        override_failing_tests: str | None = None,
        approved_action_id: str | None = None,
    ) -> WorkflowVersionRef:
        self._enter("publish", workflow_id)
        caller = await self._caller(ctx, "publishWorkflow")
        if override_failing_tests is not None and (
            caller.scope is not None or not 1 <= len(override_failing_tests) <= OVERRIDE_REASON_MAX
        ):
            # Only a caller acting under its own credential overrides (OpenAgenticFramework#628).
            raise _error("request.validation", field="override_failing_tests")
        row = self._row(ctx, workflow_id)
        self._authorized(caller, "workflow.publish", row)
        # 1. a published workflow; the lock; If-Match
        await self._require_lock(row, caller)
        if if_match != row.revision:
            raise _error("workflow.stale_draft")
        # 2. the assistant names an approved action (used in step 11)
        if caller.assistant and approved_action_id is None:
            raise _error("workflow.confirmation_required")
        snapshot = copy.deepcopy(row)  # what is checked is what is frozen and stored
        # 3, 4. the graph rules and every expression, then node kinds
        self._refuse_invalid_graph(snapshot)
        # 5 to 9
        frozen = await self._freeze(
            ctx, caller, snapshot, for_publish=True, version=row.last_version + 1
        )
        # 10a. saved tests
        failed = await self._run_tests(row.tenant, row.id)
        if failed and override_failing_tests is None:
            raise _error("workflow.tests_failed", tests=failed)
        # 10b. the latest completed test of this draft (OpenAgenticFramework#628)
        gate = self._test_gate(snapshot)
        if gate is not None and override_failing_tests is None:
            raise _error("workflow.test_not_passed", **_gate_details(gate))
        interleave, self._interleave = self._interleave, None
        if interleave is not None and interleave[0] == "before_lock":
            await interleave[1]()
        # 11. in one transaction: re-check, write, references, then use the approval last.
        state = await self._locks.load(self._lock_key(row))
        if state is None or lock_expired(state, self.clock.now()):
            raise _error("workflow.lock_not_held")
        if state.holder_user_id != caller.holder:
            raise _error("workflow.locked", holder=state.holder_user_id)
        if row.revision != snapshot.revision or row.last_version != snapshot.last_version:
            raise _error("workflow.stale_draft")
        # 10b again, under the draft's row lock: what decides is what is frozen.
        gate = self._test_gate(row)
        if gate is not None and override_failing_tests is None:
            raise _error("workflow.test_not_passed", **_gate_details(gate))
        version = row.last_version + 1
        referrer = Referrer(kind="workflow", id=row.id, version=version)
        agent_referrer = AgentReferrer(kind="workflow", id=row.id, version=version)
        pinned = [*frozen.workflow_pins.values()]
        if frozen.error_workflow is not None:
            pinned.append(frozen.error_workflow)
        before = (
            row.state,
            row.current_version,
            row.last_version,
            row.last_live_version,
            row.first_published_at,
        )
        row.versions[version] = frozen.model_copy(deep=True)
        row.published_hashes[version] = self._content_hash(snapshot)
        row.last_version = row.current_version = row.last_live_version = version
        row.state = "published"
        if row.first_published_at is None:
            row.first_published_at = self.clock.now()
        if pinned:
            self._references[(row.tenant, referrer)] = frozenset(pinned)
        agent_refs = list(frozen.agent_pins.values())
        try:
            if agent_refs:
                await self.agents.add_references(ctx, agent_referrer, agent_refs)
            if caller.assistant:
                assert approved_action_id is not None
                await self._use_approval(ctx, snapshot, approved_action_id)
        except ApiError:
            # The transaction rolls back: no version, no reference.
            del row.versions[version]
            (
                row.state,
                row.current_version,
                row.last_version,
                row.last_live_version,
                row.first_published_at,
            ) = before
            row.published_hashes.pop(version, None)
            self._references.pop((row.tenant, referrer), None)
            if agent_refs:
                await self.agents.release_references(ctx, agent_referrer)
            raise
        checks = [name for name, hit in (("saved_tests", failed), ("last_test", gate)) if hit]
        overridden = bool(checks)
        if overridden:
            assert override_failing_tests is not None
            row.override_reasons[version] = override_failing_tests
            self._record(
                ctx,
                caller,
                "workflows.tests.overridden",
                row.id,
                {"reason": override_failing_tests, "failed": failed, "checks": checks},
            )
        self._record(
            ctx,
            caller,
            "workflows.version.published",
            row.id,
            {"version": version, "tests_overridden": overridden},
        )
        if interleave is not None and interleave[0] == "under_lock":
            await interleave[1]()  # it waited on the row lock until the commit
        # 12. after the commit: M11, then the event. An M11 refusal leaves the version committed
        # with its triggers off and no event; the response is M11's error (section 3 step 12), and
        # its details name the committed version so the caller can tell it exists.
        try:
            await self._follow_triggers(ctx, row)
        except ApiError as exc:
            raise ApiError(
                exc.code,
                status=exc.status,
                details={
                    **(exc.details or {}),
                    "version": version,
                    "triggers_inactive": True,
                    "triggers_moved": False,
                },
            ) from None
        self._emit(
            ctx.tenant_id,
            "workflows.version.published",
            {"workflow_id": row.id, "version": version, "tests_overridden": overridden},
        )
        return WorkflowVersionRef(workflow_id=row.id, version=version)

    async def _use_approval(
        self, ctx: TenantContext, snapshot: _Workflow, approved_action_id: str
    ) -> None:
        if self.orchestrator is None:
            raise _error("workflow.confirmation_required")
        call = ConfirmedCall(
            operation_id="publishWorkflow",
            target_kind="workflow",
            target_id=snapshot.id,
            revision=snapshot.revision,
        )
        await self._consume(ctx, approved_action_id, call, self._content_hash(snapshot))

    async def _consume(
        self, ctx: TenantContext, action_id: str, call: ConfirmedCall, content_hash: str
    ) -> None:
        """M09's ``consume_approved_action``. An action this run cannot find is one it may not
        use, so it answers ``pending_action.not_approved`` (section 3's codes)."""
        assert self.orchestrator is not None
        try:
            await self.orchestrator.consume_approved_action(ctx, action_id, call, content_hash)
        except ApiError as exc:
            if exc.code == "pending_action.not_found":
                raise _error("pending_action.not_approved") from None
            raise

    async def _require_bound_card(
        self, ctx: TenantContext, action_id: str, call: ConfirmedCall
    ) -> None:
        """A triggers card must carry ``call``'s ``request_digest`` (the published version), read
        with M09's ``get_pending_action`` under the run; else ``pending_action.not_approved``,
        and the card stays unused."""
        assert self.orchestrator is not None
        try:
            action = await self.orchestrator.get_pending_action(ctx, action_id)
        except ApiError as exc:
            if exc.code in {"pending_action.not_found", "auth.forbidden"}:
                raise _error("pending_action.not_approved") from None
            raise
        confirms = action.confirms
        if confirms is None or confirms.request_digest != call.request_digest:
            raise _error("pending_action.not_approved")

    async def _consume_for_test_run(
        self, ctx: TenantContext, row: _Workflow, approved_action_id: str
    ) -> None:
        if self.orchestrator is None:
            raise _error("workflow.confirmation_required")
        # As in M06's fake, no ``request_digest``: which fields of a request are digested is M08's
        # contract to name (oaf-kernel#204), so a bound approval is refused here by construction.
        call = ConfirmedCall(
            operation_id="startWorkflowTestRun",
            target_kind="workflow",
            target_id=row.id,
            revision=row.revision,
        )
        await self._consume(ctx, approved_action_id, call, self._content_hash(row))

    def delay_next_trigger_move(self) -> asyncio.Event:
        """The next trigger-node move waits, after its commit and before it re-reads the
        workflow, until the event is set (OpenAgenticFramework#597)."""
        gate = asyncio.Event()
        self._move_delays.append(gate)
        return gate

    async def _follow_triggers(self, ctx: TenantContext, row: _Workflow) -> None:
        """Step 12 (OpenAgenticFramework#597): move the trigger nodes to the version current
        **at this call**, re-read under the workflow's row lock, held until M11 answers."""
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

    async def rollback(self, ctx: TenantContext, workflow_id: str, version: int) -> WorkflowView:
        """``rollbackWorkflow`` (OpenAgenticFramework#597): another retained version of a
        published workflow goes live, steps 8 and 9 re-run for the caller and not the tests; the
        draft is not touched. To the current version: nothing changes or is recorded, but the
        move is re-sent (the repair after ``triggers_moved: false``)."""
        self._enter("rollback", workflow_id)
        caller = await self._caller(ctx, "rollbackWorkflow")  # not a run credential's
        row = self._row(ctx, workflow_id)
        self._authorized(caller, "workflow.publish", row)
        if row.state != "published" or row.current_version is None:
            raise _error("workflow.not_published")
        frozen = row.versions.get(version)
        if frozen is None:
            raise _error("workflow.version_not_found")
        connections = sorted(frozen.bound_connections)
        if connections:  # steps 8 and 9 for the caller, who now makes this version live
            person = self._person_context(ctx, caller)
            this_workflow = AssignmentTarget(target_kind="workflow", target_id=row.id)
            await self.tools.check_usable(person, connections, this_workflow)
            if frozen.settings.runner_labels:
                await self.tools.check_bindable_on_runner(person, connections, True)
        if row.state != "published" or row.current_version is None:
            raise _error("workflow.not_published")  # stopped during the checks' awaits
        before = row.current_version
        if version != before:
            row.current_version = row.last_live_version = version
            self._record(
                ctx,
                caller,
                "workflows.workflow.rolled_back",
                row.id,
                {"before": before, "after": version},
            )
            self._emit(
                ctx.tenant_id,
                "workflows.version.rolled_back",
                {"workflow_id": row.id, "version": version, "from_version": before},
            )
        try:
            await self._follow_triggers(ctx, row)
        except ApiError as exc:
            raise ApiError(
                exc.code,
                status=exc.status,
                details={**(exc.details or {}), "version": version, "triggers_moved": False},
            ) from None
        return self._view(row, await self._locks.load(self._lock_key(row)))

    async def classify_change(
        self, ctx: TenantContext, workflow_id: str, operation_id: str, body: dict[str, Any]
    ) -> ChangeClass:
        """Section 2 (OpenAgenticFramework#597): a proposed ``updateWorkflowDraft``'s changed
        elements, classified by M09's ``CHANGE_RISK``. Writes nothing."""
        self._enter("classify_change", workflow_id)
        if ctx.credential != "run":
            raise _error("auth.credential_kind_not_accepted")
        scope = await self._scope(ctx)
        user = scope.on_behalf_of_user_id
        # Only the assistant's run carries an on-behalf-of user (M01 ``RunScope``, ruling R12).
        if user is None:
            raise _error("auth.credential_kind_not_accepted")
        caller = _Caller(subject=user, holder=user, scope=scope)
        row = self._row(ctx, workflow_id)
        if not self._may(caller, "workflow.read", row):
            raise _error("workflow.not_found")
        elements = classify_call(operation_id, self._draft_json(row), body, "workflow_id")
        ever = row.first_published_at is not None
        return ChangeClass(
            elements=elements,
            card=ever and any(e.risky for e in elements),
            ever_published=ever,
            revision=row.revision,
        )

    async def _toggle_triggers(
        self,
        ctx: TenantContext,
        row: _Workflow,
        version: int,
        enabled: bool,
        operation: str | None = None,
    ) -> int:
        """M11's ``set_triggers_enabled_for``; how many of the target's triggers are on (0 with
        no M11 bound). ``operation`` is the wire request's ``operation_id``, sent only for the two
        trigger operations and recorded with the call."""
        self.calls.append(
            (
                "m11.set_triggers_enabled_for",
                (row.id, str(version), str(enabled), operation or ""),
            )
        )
        if self.triggers is None:
            return 0
        from oaf_kernel.contracts.m11_triggers import TriggerTarget

        target = TriggerTarget(kind="workflow", id=row.id, version=version)
        if operation is None:
            return int(await self.triggers.set_triggers_enabled_for(ctx, target, enabled))
        return int(
            await self.triggers.set_triggers_enabled_for(
                ctx, target, enabled, operation_id=operation
            )
        )

    def live_version(self, tenant_id: str, workflow_id: str) -> int | None:
        """What M11 reads under the lifecycle lock (OpenAgenticFramework#657): the live version
        now, ``None`` when the workflow is not published or not this tenant's."""
        row = self._rows.get((tenant_id, workflow_id))
        return None if row is None or row.state != "published" else row.current_version

    async def stop(
        self, ctx: TenantContext, workflow_id: str, *, cancel_running: bool = False
    ) -> WorkflowView:
        self._enter("stop", workflow_id)
        caller = await self._caller(ctx, "stopWorkflow")
        row = self._row(ctx, workflow_id)
        self._authorized(caller, "workflow.publish", row)
        if row.state != "published" or row.current_version is None:
            raise _error("workflow.not_published")
        version = row.current_version
        row.state, row.current_version = "draft", None  # last_live_version is kept (#597)
        await self._follow_triggers(ctx, row)
        if cancel_running and self.orchestrator is not None:
            await self.orchestrator.cancel_runs_of(ctx, "workflow", row.id)
        self._record(
            ctx, caller, "workflows.workflow.stopped", row.id, {"cancel_running": cancel_running}
        )
        self._emit(
            ctx.tenant_id,
            "workflows.workflow.stopped",
            {"workflow_id": row.id, "version": version, "cancel_running": cancel_running},
        )
        return self._view(row, await self._locks.load(self._lock_key(row)))

    async def set_triggers(
        self,
        ctx: TenantContext,
        workflow_id: str,
        enabled: bool,
        *,
        version: int,
        approved_action_id: str | None = None,
    ) -> WorkflowTriggersState:
        """``startWorkflowTriggers`` / ``stopWorkflowTriggers`` (OpenAgenticFramework#656): the
        named published version's triggers on or off; the workflow stays published. ``version``
        must be the live one. The assistant names a person's approval of exactly this operation
        at this published version (``request_digest``), used once."""
        self._enter("set_triggers", workflow_id)
        operation = START_TRIGGERS_OPERATION if enabled else STOP_TRIGGERS_OPERATION
        caller = await self._caller(ctx, operation)
        row = self._row(ctx, workflow_id)
        self._authorized(caller, "workflow.publish", row)
        if row.state != "published" or row.current_version is None:
            raise _error("workflow.not_published")
        if version != row.current_version:
            raise _error("workflow.live_version_changed", version=row.current_version)
        if caller.assistant:
            if approved_action_id is None or self.orchestrator is None:
                raise _error("workflow.confirmation_required")
            call = ConfirmedCall(
                operation_id=operation,
                target_kind="workflow",
                target_id=row.id,
                revision=row.revision,
                request_digest=triggers_request_digest(version),
            )
            # M09 compares a digest only when the approval carries one, so the binding to the
            # published version is required here: a card that did not opt in is refused before
            # the consume, never treated as "any version".
            await self._require_bound_card(ctx, approved_action_id, call)
            await self._consume(ctx, approved_action_id, call, self._content_hash(row))
        interleave, self._triggers_interleave = self._triggers_interleave, None
        if interleave is not None:
            await interleave()  # a publish landing between M08's check and M11's write
        try:
            if self.triggers is None and self.live_version(ctx.tenant_id, row.id) != version:
                raise _error("trigger.target_not_published")
            on = await self._toggle_triggers(ctx, row, version, enabled, operation)
        except ApiError as exc:
            if exc.code != "trigger.target_not_published":
                details = {**(exc.details or {}), "version": version}
                raise ApiError(exc.code, status=exc.status, details=details) from None
            # M11 found another version live when it wrote: nothing changed, the approval is used.
            live = self.live_version(ctx.tenant_id, row.id)
            if live is None:
                raise _error("workflow.not_published") from None
            raise _error("workflow.live_version_changed", version=live) from None
        action = "workflows.triggers.started" if enabled else "workflows.triggers.stopped"
        self._record(ctx, caller, action, row.id, {"version": version})
        return WorkflowTriggersState(workflow_id=row.id, version=version, enabled=enabled, on=on)

    async def copy_workflow(
        self, ctx: TenantContext, workflow_id: str, name: str | None = None
    ) -> WorkflowView:
        self._enter("copy_workflow", workflow_id)
        caller = await self._caller(ctx, "copyWorkflow")
        source = self._row(ctx, workflow_id)
        self._authorized(caller, "workflow.read", source)
        if not self._may(caller, "workflow.edit", None):
            raise _error("auth.forbidden")
        if source.state == "published" and source.current_version is not None:
            frozen = source.versions[source.current_version]
            graph = WorkflowGraph(nodes=frozen.nodes, edges=frozen.edges)
            settings = frozen.settings
        else:
            graph, settings = source.graph, source.settings
        row = _Workflow(
            id=new_id("wf"),
            tenant=ctx.tenant_id,
            creator=caller.subject,
            name=name or f"{source.name} (copy)",
            description=source.description,
            graph=graph.model_copy(deep=True),
            settings=settings.model_copy(deep=True),
        )
        self._rows[(ctx.tenant_id, row.id)] = row
        decision = await lock_acquire(
            self._locks, self._lock_key(row), caller.holder, self.clock.now()
        )
        assert not isinstance(decision, Refuse)
        self._record(
            ctx,
            caller,
            "workflows.workflow.created",
            row.id,
            {"copied_from": source.id, REVISION_KEY: row.revision},
        )
        self._emit(
            ctx.tenant_id, "workflows.workflow.created", {"workflow_id": row.id, "name": row.name}
        )
        return self._view(row, decision.state)

    def _referrers(self, row: _Workflow) -> list[Referrer]:
        return [
            referrer
            for (tenant, referrer), refs in self._references.items()
            if tenant == row.tenant
            and referrer.id != row.id
            and any(r.workflow_id == row.id for r in refs)
        ]

    async def delete_workflow(self, ctx: TenantContext, workflow_id: str) -> None:
        self._enter("delete_workflow", workflow_id)
        caller = await self._caller(ctx, "deleteWorkflow")
        row = self._row(ctx, workflow_id)
        self._authorized(caller, "workflow.delete", row)
        referrers = self._referrers(row)
        if referrers:
            raise _error(
                "workflow.referenced", referrers=[r.model_dump(mode="json") for r in referrers]
            )
        for version in row.versions:
            referrer = Referrer(kind="workflow", id=row.id, version=version)
            self._references.pop((row.tenant, referrer), None)
            if row.versions[version].agent_pins:
                await self.agents.release_references(
                    ctx, AgentReferrer(kind="workflow", id=row.id, version=version)
                )
        del self._rows[(row.tenant, row.id)]
        self._record(ctx, caller, "workflows.workflow.deleted", row.id)
        self._emit(ctx.tenant_id, "workflows.workflow.deleted", {"workflow_id": row.id})

    def list_node_kinds(self) -> list[NodeKind]:
        """``listNodeKinds``: the installed catalogue, every version."""
        return list(self.catalogue)

    def list_recipes(self, q: str, limit: int = DEFAULT_RECIPE_LIMIT) -> RecipeSearch:
        """``listRecipes`` (OpenAgenticFramework#743): the kernel's own search over the recipe
        catalogue, against this fake's installed node kinds. ``q`` is 1 to 200 characters and
        ``limit`` 1 to 10, else ``request.validation``."""
        if not 1 <= len(q) <= MAX_RECIPE_QUERY:
            raise _error("request.validation", field="q")
        if not 1 <= limit <= MAX_RECIPE_LIMIT:
            raise _error("request.validation", field="limit")
        return search_recipes(q, limit=limit, catalogue=self.catalogue)

    async def newer_versions_of(self, ctx: TenantContext, workflow_id: str) -> dict[str, list[Any]]:
        """``getWorkflowNewerVersions``: against the published version's pins (the draft's
        resolved now when not published); offered, never applied."""
        self._enter("newer_versions_of", workflow_id)
        caller = await self._caller(ctx, "getWorkflowNewerVersions")
        row = self._row(ctx, workflow_id)
        self._authorized(caller, "workflow.read", row)
        if row.current_version is not None:
            frozen = row.versions[row.current_version]
        else:
            frozen = await self._freeze(
                ctx, caller, copy.deepcopy(row), for_publish=False, snapshot_id="draft"
            )
        kinds: list[NewerNodeKind] = []
        seen: set[str] = set()
        for node in frozen.nodes:
            newest = self.catalogue.newest(node.kind.slug)
            if (
                newest is not None
                and newest.version > node.kind.version
                and node.kind.slug not in seen
            ):
                seen.add(node.kind.slug)
                kinds.append(
                    NewerNodeKind(
                        slug=node.kind.slug,
                        pinned_version=node.kind.version,
                        newest_version=newest.version,
                    )
                )
        workflows = [*frozen.workflow_pins.values()]
        if frozen.error_workflow is not None:
            workflows.append(frozen.error_workflow)
        return {
            "agents": await self.agents.newer_versions(ctx, list(frozen.agent_pins.values())),
            "workflows": await self.newer_versions(ctx, workflows),
            "tools": await self.tools.newer_versions(ctx, list(frozen.tool_pins.values())),
            "node_kinds": kinds,
        }

    # --- the section 2 protocol ----------------------------------------------------------------

    async def _reader(
        self, ctx: TenantContext, row: _Workflow, *, version: int | None, job: bool
    ) -> None:
        """May ``ctx`` read this workflow? A run credential only for the versions its own version
        pins (``pinned_child``, P4S-9); a job (``job_ok``) any in its tenant; a person through
        ``workflow.read``."""
        if ctx.credential == "run":
            scope = await self._scope(ctx)
            if scope.on_behalf_of_user_id is not None:
                if not self._may(_Caller(scope.on_behalf_of_user_id, ""), "workflow.read", row):
                    raise _error("auth.forbidden")
                return
            pinned = version if version is not None else row.current_version
            if f"workflow:{row.id}:{pinned}" not in scope.child_refs:
                raise _error("auth.forbidden")
            return
        if ctx.credential == "job":
            if not job:
                raise _error("auth.credential_kind_not_accepted")
            return
        if ctx.credential not in ("session", "api_key", "delegation"):
            raise _error("auth.credential_kind_not_accepted")
        if not self._may(_Caller(ctx.actor.id, ctx.actor.id), "workflow.read", row):
            raise _error("auth.forbidden")

    async def _pinned_by_firing(self, ctx: TenantContext, ref: WorkflowVersionRef) -> None:
        """``get_frozen``'s rule for a ``job`` credential (oaf-kernel#218): the firing's own
        trigger pins exactly ``ref``, or ``auth.forbidden``.

        The trigger comes from the credential's binding, never from the caller's word, so a
        firing of a trigger that pins another version, another workflow, an agent or the
        diagnostic definition reads nothing here -- and nor does a job bound to no firing.
        Without M11's side wired the fake cannot tell which version is pinned, so it refuses
        rather than admit the kind: a check that cannot tell must refuse.
        """
        bound = self.triggers
        if bound is None or not hasattr(bound, "bound_trigger"):
            raise ValueError(
                "get_frozen refused: FakeWorkflows(triggers=...) is not wired with a trigger "
                "binding, so the version this job credential's firing pins cannot be read"
            )
        firing = await bound.bound_trigger(ctx)
        if firing is None:
            raise _error("auth.forbidden")
        target = firing[1]
        if (target.kind, target.id, target.version) != (
            "workflow",
            ref.workflow_id,
            ref.version,
        ):
            raise _error("auth.forbidden")

    def _alert_binding(self, ctx: TenantContext) -> dict[str, str] | None:
        """The scope of ``ctx``'s alert-rule binding (glue#372, P4S-40), or ``None`` when it is
        not a job bound to an alert rule (``oaf.current_job_binding()``)."""
        reader = getattr(self.identity, "current_job_binding", None)
        binding = reader(ctx) if reader is not None else None
        if binding is None or binding[0] != "alert_rule":
            return None
        return dict(binding[1])

    async def get_frozen(self, ctx: TenantContext, ref: WorkflowVersionRef) -> FrozenWorkflow:
        self._enter("get_frozen", ref.workflow_id)
        alert = self._alert_binding(ctx) if ctx.credential == "job" else None
        if alert is not None:
            # An alert rule's job reads its one workflow at the version live now, and nothing
            # else; decided before the row is read, so the refusal says nothing about it.
            live = self._rows.get((ctx.tenant_id, ref.workflow_id))
            if (
                ref.workflow_id != alert.get("workflow_id")
                or live is None
                or live.current_version != ref.version
            ):
                raise _error("auth.forbidden")
        elif ctx.credential == "job":
            # Before the row is looked up, so the refusal is the same whether or not the
            # version a firing may not read exists at all.
            await self._pinned_by_firing(ctx, ref)
        elif ctx.credential == "run":
            await self._run_reads_version(ctx, ref)
        row = self._rows.get((ctx.tenant_id, ref.workflow_id))
        if row is None or ref.version not in row.versions:
            raise _error("workflow.version_not_found")
        if ctx.credential not in ("job", "run"):
            await self._reader(ctx, row, version=ref.version, job=False)
        return row.versions[ref.version].model_copy(deep=True)

    async def _run_reads_version(self, ctx: TenantContext, ref: WorkflowVersionRef) -> None:
        """``get_frozen``'s rule for a ``run`` credential, decided before the row is read.

        The version the run itself runs (its scope's ``version_ref``) -- for a quick-agent child
        run that is its parent workflow version, whose frozen graph holds its node (P4S-39) --
        and the versions its own version pins (``child_refs``, P4S-9). Anything else answers
        ``workflow.version_not_found`` with the body an unknown version gets, so the refusal says
        nothing about which versions exist. The assistant's run reads as its person does."""
        scope = await self._scope(ctx)
        if scope.on_behalf_of_user_id is not None:
            row = self._rows.get((ctx.tenant_id, ref.workflow_id))
            if row is not None and ref.version in row.versions:
                await self._reader(ctx, row, version=ref.version, job=False)
            return
        named = f"workflow:{ref.workflow_id}:{ref.version}"
        if scope.version_ref != named and named not in scope.child_refs:
            raise _error("workflow.version_not_found")

    async def current_published(self, ctx: TenantContext, workflow_id: str) -> WorkflowVersionRef:
        self._enter("current_published", workflow_id)
        if ctx.credential == "job":
            alert = self._alert_binding(ctx)
            if alert is not None and workflow_id != alert.get("workflow_id"):
                raise _error("auth.forbidden")  # glue#372: its one workflow only
        row = self._row(ctx, workflow_id)
        await self._reader(ctx, row, version=None, job=True)
        if row.current_version is None:
            raise _error("workflow.not_published")
        return WorkflowVersionRef(workflow_id=row.id, version=row.current_version)

    async def trigger_nodes(
        self, ctx: TenantContext, ref: WorkflowVersionRef
    ) -> list[TriggerNodeSpec]:
        self._enter("trigger_nodes", ref.workflow_id)
        row = self._rows.get((ctx.tenant_id, ref.workflow_id))
        if row is None or ref.version not in row.versions:
            raise _error("workflow.version_not_found")
        await self._reader(ctx, row, version=ref.version, job=True)
        from oaf_kernel.contracts.m11_triggers import (
            EmailSpec,
            ScheduleSpec,
            WatcherSpec,
            WebhookSpec,
        )

        models: dict[str, type[BaseModel]] = {
            "webhook": WebhookSpec,
            "schedule": ScheduleSpec,
            "watcher": WatcherSpec,
            "email": EmailSpec,
        }
        out: list[TriggerNodeSpec] = []
        for node in row.versions[ref.version].nodes:
            kind = _TRIGGER_KINDS.get(node.kind.slug)
            if kind is not None:
                spec = models[kind].model_validate(node.settings)
                out.append(TriggerNodeSpec(node_id=node.id, kind=kind, spec=spec))
        return out

    async def approval_view(
        self,
        ctx: TenantContext,
        workflow_id: str,
        revision: int,
        *,
        confirmed_operation_id: str | None = None,
        request_digest: str | None = None,
    ) -> ApprovalView:
        self._enter("approval_view", workflow_id)
        if ctx.credential == "run":
            scope = await self._scope(ctx)
            if scope.on_behalf_of_user_id is None:
                raise _error("auth.credential_kind_not_accepted")
            confirmed_read_or_forbidden("workflow.read", workflow_id)
            subject = scope.on_behalf_of_user_id
        elif ctx.credential in _PERSON_KINDS:
            subject = ctx.actor.id
        else:
            raise _error("auth.credential_kind_not_accepted")
        row = self._row(ctx, workflow_id)
        if not self._may(_Caller(subject, subject), "workflow.read", row):
            raise _error("workflow.not_found")
        if revision != row.revision:
            raise _error("pending_action.changed_since_approval")
        if confirmed_operation_id is not None or request_digest is not None:
            if confirmed_operation_id not in TRIGGERS_OPERATIONS:
                raise _error("request.validation")
            live = self.live_version(ctx.tenant_id, row.id)
            if live is None or request_digest != triggers_request_digest(live):
                raise _error("pending_action.changed_since_approval")
            return ApprovalView(
                content_hash=self._content_hash(row),
                diff=triggers_card_diff(confirmed_operation_id, live),
            )
        return ApprovalView(
            content_hash=self._content_hash(row),
            diff=self._diff(row),
            last_test=self._last_test(row),
        )

    async def freeze_draft_for_test(self, ctx: TenantContext, workflow_id: str) -> str:
        self._enter("freeze_draft_for_test", workflow_id)
        if ctx.credential == "run":
            scope = await self._scope(ctx)
            if scope.on_behalf_of_user_id is None:
                raise _error("auth.credential_kind_not_accepted")
            caller = _Caller(scope.on_behalf_of_user_id, scope.on_behalf_of_user_id, scope)
        elif ctx.credential in _PERSON_KINDS:
            caller = _Caller(ctx.actor.id, ctx.actor.id)
        else:
            raise _error("auth.credential_kind_not_accepted")
        row = self._row(ctx, workflow_id)
        self._authorized(caller, "workflow.edit", row)
        return await self._freeze_for_test(ctx, caller, row)

    async def _freeze_for_test(self, ctx: TenantContext, caller: _Caller, row: _Workflow) -> str:
        snapshot = copy.deepcopy(row)
        self._refuse_invalid_graph(snapshot)  # the same rules as publish: never freeze a refusal
        snapshot_id = new_id("wfs")
        frozen = await self._freeze(
            ctx,
            caller,
            snapshot,
            for_publish=False,
            # A test run's freeze checks its connections as publish does (M08 amendment item 1).
            check_connections=True,
            snapshot_id=snapshot_id,
        )
        self._snapshots[snapshot_id] = _Snapshot(
            # The revision of the copy this freeze read, not the live row's: `_freeze` awaits M05,
            # M06 and M04, and an edit landing in between would label the snapshot with a revision
            # it never froze -- which is the revision publish reuses the pin for (P4S-39).
            tenant=row.tenant,
            frozen=frozen,
            created_at=self.clock.now(),
            revision=snapshot.revision,
            tested_digest=tested_digest(snapshot.graph, snapshot.settings),
        )
        return snapshot_id

    async def get_test_snapshot(self, ctx: TenantContext, snapshot_id: str) -> FrozenWorkflow:
        self._enter("get_test_snapshot", snapshot_id)
        snap = self._snapshots.get(snapshot_id)
        if snap is None or snap.tenant != ctx.tenant_id:
            raise _error("workflow.snapshot_not_found")
        row = self._rows.get((ctx.tenant_id, snap.frozen.workflow_id))
        if ctx.credential == "run":
            scope = await self._scope(ctx)
            if scope.version_ref != f"workflow:{snap.frozen.workflow_id}:{snapshot_id}":
                raise _error("workflow.snapshot_not_found")
        elif ctx.credential in _PERSON_KINDS:
            if row is None or not self._may(_Caller(ctx.actor.id, ""), "workflow.read", row):
                raise _error("workflow.snapshot_not_found")
        else:
            raise _error("auth.credential_kind_not_accepted")
        return snap.frozen.model_copy(deep=True)

    async def add_references(
        self, ctx: TenantContext, referrer: Referrer, refs: list[WorkflowVersionRef]
    ) -> None:
        self._enter("add_references", referrer.id)
        if ctx.credential not in ("session", "api_key", "run"):
            raise _error("auth.credential_kind_not_accepted")
        for ref in refs:
            row = self._rows.get((ctx.tenant_id, ref.workflow_id))
            if row is None or ref.version not in row.versions:
                raise _error("workflow.version_not_found")
        key = (ctx.tenant_id, referrer)
        self._references[key] = self._references.get(key, frozenset()) | frozenset(refs)

    async def release_references(self, ctx: TenantContext, referrer: Referrer) -> None:
        self._enter("release_references", referrer.id)
        if ctx.credential not in ("session", "api_key", "run"):
            raise _error("auth.credential_kind_not_accepted")
        self._references.pop((ctx.tenant_id, referrer), None)

    async def newer_versions(
        self, ctx: TenantContext, refs: list[WorkflowVersionRef]
    ) -> list[NewerWorkflow]:
        self._enter("newer_versions")
        if ctx.credential not in ("session", "api_key", "run"):
            raise _error("auth.credential_kind_not_accepted")
        offers: list[NewerWorkflow] = []
        for ref in refs:
            row = self._rows.get((ctx.tenant_id, ref.workflow_id))
            if row is None or row.current_version is None:
                continue  # an unknown ref is left out
            if row.current_version > ref.version:
                offers.append(
                    NewerWorkflow(
                        workflow_id=ref.workflow_id,
                        pinned_version=ref.version,
                        newest_version=row.current_version,
                    )
                )
        return offers

    def export_for_tenant(self, ctx: TenantContext) -> AsyncIterator[WorkflowDefinitionDoc]:
        self._enter("export_for_tenant")
        if ctx.credential != "session":
            raise _error("auth.credential_kind_not_accepted")
        if self._role(ctx.actor.id) != "owner":
            raise _error("auth.forbidden")  # section 2: session (owner)
        return self._export(ctx.tenant_id)

    async def _export(self, tenant: str) -> AsyncIterator[WorkflowDefinitionDoc]:
        for (tn, _), row in list(self._rows.items()):
            if tn == tenant:
                yield self._doc(row, row.versions)

    @staticmethod
    def _doc(row: _Workflow, versions: Iterable[int]) -> WorkflowDefinitionDoc:
        return WorkflowDefinitionDoc(
            workflow_id=row.id,
            name=row.name,
            description=row.description,
            draft=row.graph.model_copy(deep=True),
            settings=row.settings.model_copy(deep=True),
            versions=[row.versions[v].model_copy(deep=True) for v in sorted(versions)],
        )

    async def check_upgrade_compatibility(
        self, target: PlatformRelease
    ) -> list[CompatibilityProblem]:
        self._enter("check_upgrade_compatibility")
        problems: list[CompatibilityProblem] = []
        for row in list(self._rows.values()):
            for version, frozen in sorted(row.versions.items()):

                def add(kind: Any, ref: str, v: int = version, wf: str = row.id) -> None:
                    problems.append(
                        CompatibilityProblem(workflow_id=wf, version=v, kind=kind, ref=ref)
                    )

                for node in frozen.nodes:
                    if str(node.kind) not in target.node_kinds:
                        add("node_kind_missing", str(node.kind))
                for pin in frozen.tool_pins.values():
                    if (
                        pin.package is None
                        and (pin.tool_id, pin.schema_version) not in target.tools
                    ):
                        add("tool_missing", f"{pin.tool_id}@{pin.schema_version}")
                languages = target.expression_language_versions
                if languages is not None and frozen.expression_language_version not in languages:
                    add("expression_version_missing", frozen.expression_language_version)
                images = target.workflow_image_versions
                if images is not None and frozen.workflow_image_version not in images:
                    add("image_missing", frozen.workflow_image_version)
            if row.current_version is not None:
                failed = await self._run_tests(row.tenant, row.id)
                self.upgrade_test_results.append(
                    {"tenant": row.tenant, "workflow_id": row.id, "failed": failed}
                )
        return problems

    # --- templates (phase 5; types only in phase 4, the fake answers them) ---------------------

    @staticmethod
    def _digest(doc: WorkflowDefinitionDoc) -> str:
        body = {
            "draft": doc.draft.model_dump(mode="json"),
            "settings": doc.settings.model_dump(mode="json"),
        }
        return hashlib.sha256(_canonical(body).encode()).hexdigest()

    async def import_definition(
        self, ctx: TenantContext, doc: WorkflowDefinitionDoc, installation_id: str
    ) -> str:
        self._enter("import_definition")
        row = _Workflow(
            id=new_id("wf"),
            tenant=ctx.tenant_id,
            creator=ctx.actor.id,
            name=doc.name,
            description=doc.description,
            graph=doc.draft.model_copy(deep=True),
            settings=doc.settings.model_copy(deep=True),
            installation_id=installation_id,
            template_digest=self._digest(doc),
        )
        self._rows[(ctx.tenant_id, row.id)] = row
        return row.id

    async def replace_template_owned(
        self,
        ctx: TenantContext,
        workflow_id: str,
        doc: WorkflowDefinitionDoc,
        expected_digest: str,
    ) -> None:
        self._enter("replace_template_owned", workflow_id)
        row = self._row(ctx, workflow_id)
        if workflow_id in self._template_edited or row.template_digest != expected_digest:
            raise _error("workflow.template_conflict")
        row.graph = doc.draft.model_copy(deep=True)
        row.settings = doc.settings.model_copy(deep=True)
        row.template_digest = self._digest(doc)
        row.revision += 1

    async def template_owned_digest(self, ctx: TenantContext, workflow_id: str) -> str | None:
        self._enter("template_owned_digest", workflow_id)
        row = self._row(ctx, workflow_id)
        return None if workflow_id in self._template_edited else row.template_digest

    async def export_definition(
        self, ctx: TenantContext, ref: WorkflowVersionRef
    ) -> WorkflowDefinitionDoc:
        self._enter("export_definition", ref.workflow_id)
        row = self._row(ctx, ref.workflow_id)
        if ref.version not in row.versions:
            raise _error("workflow.version_not_found")
        return self._doc(row, [ref.version])

    # --- tests (section 3) -------------------------------------------------------------------

    async def _test_writer(self, ctx: TenantContext, workflow_id: str) -> tuple[_Caller, _Workflow]:
        caller = await self._caller(ctx, "createWorkflowTest")
        row = self._row(ctx, workflow_id)
        self._authorized(caller, "workflow.edit", row)
        await self._require_lock(row, caller)
        return caller, row

    async def create_test(
        self,
        ctx: TenantContext,
        workflow_id: str,
        name: str,
        case: TestCase,
        node_id: str | None = None,
    ) -> str:
        """``createWorkflowTest``: a draft write, so the lock is needed."""
        self._enter("create_test", workflow_id)
        caller, row = await self._test_writer(ctx, workflow_id)
        test = WorkflowTestRecord(
            id=new_id("wtst"), workflow_id=row.id, name=name, case=case, node_id=node_id
        )
        self._tests[(row.tenant, test.id)] = test
        self._record(ctx, caller, "workflows.test.created", row.id, {"test_id": test.id})
        return test.id

    async def start_test_run(
        self,
        ctx: TenantContext,
        workflow_id: str,
        input: dict[str, Any],
        *,
        approved_action_id: str | None = None,
    ) -> tuple[str, str]:
        """``startWorkflowTestRun``: ``(run_id, test_snapshot_id)``. From the assistant, the
        approved action is used before the snapshot is frozen, against the draft's current
        content hash."""
        self._enter("start_test_run", workflow_id)
        caller = await self._caller(ctx, "startWorkflowTestRun")
        row = self._row(ctx, workflow_id)
        self._authorized(caller, "workflow.edit", row)
        if caller.assistant:
            if approved_action_id is None:
                raise _error("workflow.confirmation_required")
            self._refuse_invalid_graph(row)  # a refused graph does not use the approval up
            await self._consume_for_test_run(ctx, row, approved_action_id)
        snapshot_id = await self._freeze_for_test(ctx, caller, row)
        run_id = await self._start_test(ctx, caller, row, snapshot_id, input)
        self._record(ctx, caller, "workflows.test_run.started", row.id, {"run_id": run_id})
        return run_id, snapshot_id

    async def _start_test(
        self,
        ctx: TenantContext,
        caller: _Caller,
        row: _Workflow,
        snapshot_id: str,
        input: dict[str, Any],
    ) -> str:
        if self.orchestrator is None:
            raise _error("auth.forbidden")
        run = await self.orchestrator.start_run(
            self._person_context(ctx, caller),
            StartRunRequest(
                definition=DefinitionRef(
                    kind="workflow", id=row.id, version=None, test_snapshot_id=snapshot_id
                ),
                input=dict(input),
                test=True,
                idempotency_key=new_id("idem"),
            ),
        )
        self._snapshots[snapshot_id].pending_runs.add(run.id)
        run_id: str = run.id
        self._test_run_records[run_id] = _TestRunRecord(
            tenant=row.tenant,
            workflow_id=row.id,
            run_id=run_id,
            # The snapshot's, never the live draft's: an edit while the run started would
            # otherwise credit a draft the run never executed.
            tested_digest=self._snapshots[snapshot_id].tested_digest,
            started_at=self.clock.now(),
        )
        return run_id

    async def run_tests(self, ctx: TenantContext, workflow_id: str) -> tuple[str, list[str]]:
        """``runWorkflowTests``: one snapshot, one test run per test."""
        self._enter("run_tests", workflow_id)
        caller = await self._caller(ctx, "runWorkflowTests")
        row = self._row(ctx, workflow_id)
        self._authorized(caller, "workflow.edit", row)
        snapshot_id = await self._freeze_for_test(ctx, caller, row)
        run_ids: list[str] = []
        for (tenant, test_id), test in list(self._tests.items()):
            if tenant != row.tenant or test.workflow_id != row.id:
                continue
            run_id = await self._start_test(ctx, caller, row, snapshot_id, test.case.input)
            self._test_runs[run_id] = (tenant, test_id, snapshot_id)
            run_ids.append(run_id)
        self._batches[snapshot_id] = set(run_ids)
        return snapshot_id, run_ids

    async def consume_run_event(
        self,
        ctx: TenantContext,
        event_type: str,
        run_id: str,
        output: Mapping[str, Any] | None,
        node_items: Mapping[str, list[dict[str, Any]]] | None = None,
    ) -> WorkflowTestResult | None:
        """Section 4's consumer: the ``job`` M9's ``enqueue_event_job(event_id, 'm08')`` runs for a
        ``run.run.*`` event of a test run. It is the only writer of ``workflow_test_results``;
        any other credential is refused. ``output`` and ``node_items`` are what the real job
        reads from M9 (the run's output; its nodes' items)."""
        self._enter("consume_run_event", run_id)
        if ctx.credential != "job":
            raise _error("auth.credential_kind_not_accepted")
        if event_type not in (
            "run.run.succeeded",
            "run.run.failed",
            "run.run.cancelled",
            "run.run.timed_out",
        ):
            return None
        # The job's tenant first: nothing of another tenant's run is touched.
        entry = self._test_runs.get(run_id)
        if entry is not None and entry[0] != ctx.tenant_id:
            return None
        for snap in self._snapshots.values():
            if snap.tenant == ctx.tenant_id:
                snap.pending_runs.discard(run_id)
        record = self._test_run_records.get(run_id)
        if record is not None and record.tenant != ctx.tenant_id:
            record = None
        if entry is None:
            if record is not None:
                self._finish_record(record, event_type, passed=None)
            return None
        del self._test_runs[run_id]
        tenant, test_id, snapshot_id = entry
        test = self._tests.get((tenant, test_id))
        if test is None:
            if record is not None:
                self._finish_record(record, event_type, passed=None)
            return None
        if event_type == "run.run.succeeded":
            outcome = await evaluate(
                test.case, self._output_for(test, output or {}, node_items or {})
            )
            passed = outcome.passed
            failures = [str(d.reason_key) for d in outcome.details if not d.passed]
        else:
            passed, failures = False, [str(event_type)]
        if record is not None:
            self._finish_record(record, event_type, passed=passed)
        result = WorkflowTestResult(
            id=new_id("wtr"),
            test_id=test_id,
            run_id=run_id,
            test_snapshot_id=snapshot_id,
            passed=passed,
            failures=failures,
            created_at=self.clock.now(),
            written_by=ctx.credential,
        )
        self.results.append((tenant, result))
        batch = self._batches.get(snapshot_id)
        if batch is not None:
            batch.discard(run_id)
            if not batch:
                del self._batches[snapshot_id]
                done = [
                    r for t, r in self.results if t == tenant and r.test_snapshot_id == snapshot_id
                ]
                self._emit(
                    tenant,
                    "workflows.test_run.completed",
                    {
                        "workflow_id": test.workflow_id,
                        "passed": sum(r.passed for r in done),
                        "failed": sum(not r.passed for r in done),
                    },
                )
        return result

    def _finish_record(
        self, record: _TestRunRecord, event_type: str, *, passed: bool | None
    ) -> None:
        """The ``run.run.*`` job finishes a test-run row: succeeded is ``passed`` (for a saved
        test, only when its result passed), failed and timed out are ``failed``, cancelled is
        ``cancelled`` (OpenAgenticFramework#628). A finished row is never finished again: a
        redelivered event changes nothing."""
        if record.outcome != "running":
            return
        if event_type == "run.run.succeeded":
            record.outcome = "passed" if passed in (None, True) else "failed"
        elif event_type == "run.run.cancelled":
            record.outcome = "cancelled"
        else:
            record.outcome = "failed"
        record.finished_at = self.clock.now()
        record.finished_seq = next(self._finish_order)

    def retention_sweep(self, cutoff: datetime) -> list[str]:
        """M9's retention sweep (P4S-13): a test snapshot no test run still refers to and no test
        result newer than ``cutoff`` refers to is removed. Returns the removed ids."""
        removed: list[str] = []
        for snapshot_id, snap in list(self._snapshots.items()):
            if snap.pending_runs:
                continue
            recent = any(
                r.test_snapshot_id == snapshot_id and r.created_at >= cutoff
                for t, r in self.results
                if t == snap.tenant
            )
            if not recent and snap.created_at < cutoff:
                del self._snapshots[snapshot_id]
                removed.append(snapshot_id)
        return removed

    # --- pinned samples (section 3) ------------------------------------------------------------

    async def _kept_run(self, ctx: TenantContext, row: _Workflow, run_id: str) -> Any:
        if self.orchestrator is None:
            raise _error("run.not_found")
        try:
            run = await self.orchestrator.get_run(ctx, run_id)
        except ApiError:
            raise _error("run.not_found") from None
        if run.definition.kind != "workflow" or run.definition.id != row.id:
            raise _error("run.not_found")
        if run.summary_only:
            raise _error("workflow.run_data_not_kept")
        return run

    async def _items(self, ctx: TenantContext, run_id: str, node_id: str) -> list[dict[str, Any]]:
        if self.step_items is None:
            raise _error("run.step_not_found")
        return await self.step_items.get_step_items(ctx, run_id, node_id)

    async def pin_sample(
        self, ctx: TenantContext, workflow_id: str, run_id: str, node_id: str
    ) -> PinnedSample:
        """``pinSampleData``: a summary-only run gives none (P4S-14); a sample over the item
        reference threshold is stored as JSON Lines through M18, owner kind ``workflow``."""
        self._enter("pin_sample", workflow_id)
        caller = await self._caller(ctx, "pinSampleData")
        row = self._row(ctx, workflow_id)
        self._authorized(caller, "workflow.edit", row)
        run = await self._kept_run(ctx, row, run_id)
        items = await self._items(ctx, run_id, node_id)
        body = "\n".join(_canonical(i) for i in items).encode()
        file_id: str | None = None
        kept: list[dict[str, Any]] | None = copy.deepcopy(items)
        if len(body) > self.item_reference_threshold_bytes:
            from oaf_kernel.contracts.m18_files import OwnerRef

            if self.files is None:
                raise _error("request.validation")

            async def chunks() -> AsyncIterator[bytes]:
                yield body

            meta = await self.files.store_file(
                ctx,
                OwnerRef(kind="workflow", id=row.id),
                f"sample-{node_id}.jsonl",
                "application/x-ndjson",
                chunks(),
            )
            file_id, kept = meta.id, None
        sample = PinnedSample(
            id=new_id("smp"),
            workflow_id=row.id,
            node_id=node_id,
            source_run_id=run_id,
            item_count=len(items),
            items=kept,
            file_id=file_id,
            created_by=caller.subject,
            created_at=self.clock.now(),
        )
        self._samples[(row.tenant, sample.id)] = sample
        self._sample_inputs[sample.id] = dict(run.input or {})
        self._record(ctx, caller, "workflows.sample.pinned", row.id, {"sample_id": sample.id})
        return sample

    async def list_samples(
        self, ctx: TenantContext, workflow_id: str, node_id: str | None = None
    ) -> list[PinnedSample]:
        self._enter("list_samples", workflow_id)
        caller = await self._caller(ctx, "listSampleData")
        row = self._row(ctx, workflow_id)
        self._authorized(caller, "workflow.read", row)
        return [
            s
            for (t, _), s in self._samples.items()
            if t == row.tenant and s.workflow_id == row.id and node_id in (None, s.node_id)
        ]

    async def unpin_sample(self, ctx: TenantContext, workflow_id: str, sample_id: str) -> None:
        self._enter("unpin_sample", workflow_id)
        caller = await self._caller(ctx, "unpinSampleData")
        row = self._row(ctx, workflow_id)
        self._authorized(caller, "workflow.edit", row)
        sample = self._samples.get((row.tenant, sample_id))
        if sample is None or sample.workflow_id != row.id:
            raise _error("sample.not_found")
        del self._samples[(row.tenant, sample_id)]
        self._record(ctx, caller, "workflows.sample.unpinned", row.id, {"sample_id": sample_id})

    async def sample_to_test(
        self, ctx: TenantContext, workflow_id: str, sample_id: str, name: str | None = None
    ) -> WorkflowTestRecord:
        """``createWorkflowTestFromSample``, one call: the source run's input becomes the test
        input and the sample's items exact-fields assertions on that node."""
        self._enter("sample_to_test", workflow_id)
        caller, row = await self._test_writer(ctx, workflow_id)
        sample = self._samples.get((row.tenant, sample_id))
        if sample is None or sample.workflow_id != row.id:
            raise _error("sample.not_found")
        if sample.items is None:
            items = await self._items(ctx, sample.source_run_id, sample.node_id)
        else:
            items = sample.items
        fields: dict[str, Any] = {
            f"items.{i}.{key}": value for i, item in enumerate(items) for key, value in item.items()
        }
        case = TestCase(
            input=self._sample_inputs.get(sample.id, {}),
            assertions=[ExactFields(fields=fields or {"items": list(items)})],
        )
        test = WorkflowTestRecord(
            id=new_id("wtst"),
            workflow_id=row.id,
            name=name or f"from sample {sample.id}",
            case=case,
            node_id=sample.node_id,
        )
        self._tests[(row.tenant, test.id)] = test
        self._record(ctx, caller, "workflows.test.created", row.id, {"test_id": test.id})
        return test

    # --- expressions (section 3) -----------------------------------------------------------------

    def _require_library(self) -> ExpressionLibrary:
        if self.library is None:
            raise RuntimeError(
                "no expression library is wired: M08 section 6 forbids a fake one "
                "(oaf_kernel.expressions, phase 4 Task 2)"
            )
        return self.library

    def _rate_limit(self, ctx: TenantContext, user: str) -> None:
        now = self.clock.now()
        window = now - timedelta(minutes=1)
        self._previews = [p for p in self._previews if p[2] > window]
        by_user = sum(1 for t, u, _ in self._previews if t == ctx.tenant_id and u == user)
        by_tenant = sum(1 for t, _, _ in self._previews if t == ctx.tenant_id)
        if by_user >= PREVIEW_PER_USER_PER_MINUTE or by_tenant >= PREVIEW_PER_TENANT_PER_MINUTE:
            raise _error("expression.preview_rate_limited", retry_after_s=60)
        self._previews.append((ctx.tenant_id, user, now))

    async def preview_expression(
        self, ctx: TenantContext, body: Mapping[str, Any]
    ) -> dict[str, Any]:
        """``previewExpression``: exactly one source by reference, never item data; a run the
        caller may not see answers exactly as an unknown one."""
        self._enter("preview_expression")
        caller = await self._caller(ctx, "previewExpression")
        allowed = {"expression", "scope", "run_id", "node_id", "item_index", "sample_id"}
        scope_kind = body.get("scope", "item")
        by_run = "run_id" in body or "node_id" in body
        by_sample = "sample_id" in body
        if (
            set(body) - allowed
            or not isinstance(body.get("expression"), str)
            or scope_kind not in ("item", "items")
            or by_run == by_sample
            or (by_run and not ("run_id" in body and "node_id" in body))
            or (scope_kind == "item" and not isinstance(body.get("item_index"), int))
        ):
            raise _error("request.validation")
        self._rate_limit(ctx, caller.subject)
        if by_sample:
            sample = self._samples.get((ctx.tenant_id, str(body["sample_id"])))
            if sample is None:
                raise _error("sample.not_found")
            row = self._rows.get((ctx.tenant_id, sample.workflow_id))
            if row is None or not self._may(caller, "workflow.read", row):
                raise _error("sample.not_found")
            run = await self._kept_run(ctx, row, sample.source_run_id)
            items = sample.items or await self._items(ctx, sample.source_run_id, sample.node_id)
        else:
            if self.orchestrator is None:
                raise _error("run.not_found")
            try:
                run = await self.orchestrator.get_run(ctx, str(body["run_id"]))
            except ApiError:
                raise _error("run.not_found") from None
            row = self._rows.get((ctx.tenant_id, run.definition.id))
            if row is None or not self._may(caller, "workflow.read", row):
                raise _error("run.not_found")
            if run.summary_only:
                raise _error("workflow.run_data_not_kept")
            try:
                items = await self._items(ctx, run.id, str(body["node_id"]))
            except ApiError:
                raise _error("run.not_found") from None
        library = self._require_library()
        started = run.started_at or self.clock.now()
        item: dict[str, Any] | None = None
        if scope_kind == "item":
            index = int(body["item_index"])
            if not 0 <= index < len(items):
                raise _error("request.validation")
            item = items[index]
        scope = Scope(
            item=item,
            items=list(items) if scope_kind == "items" else None,
            node={},
            run=ExpressionRunScope(
                id=run.id, workflow_version=run.definition.version, started_at=started
            ),
            vars={},
        )
        try:
            expr = library.parse(body["expression"], DEFAULT_BOUNDS)
            value = library.evaluate(expr, scope, DEFAULT_BOUNDS)
        except ExpressionError as exc:
            raise _error(exc.problem.code, problem=exc.problem.model_dump(mode="json")) from None
        if len(_canonical(value).encode()) > PREVIEW_RESULT_MAX_BYTES:
            raise _error("expression.limit_exceeded", bound="preview_result")
        return {"value": value, "type": type(value).__name__}

    async def check_expression(self, ctx: TenantContext, body: Mapping[str, Any]) -> dict[str, Any]:
        """``checkExpression``: ``scope_shape`` given, a sample's shape, supplied ``sample_items``
        (never evaluated, no tenant row read) or a draft node's scope shape
        (``{workflow_id, node_id}``; OpenAgenticFramework#628)."""
        self._enter("check_expression")
        caller = await self._caller(ctx, "checkExpression")
        allowed = {"expression", "scope_shape", "sample_id", "run_id", "node_id"}
        allowed |= {"sample_items", "workflow_id"}
        if set(body) - allowed or not isinstance(body.get("expression"), str):
            raise _error("request.validation")
        sources = [
            "scope_shape" in body,
            "sample_id" in body,
            "run_id" in body,
            "sample_items" in body,
            "workflow_id" in body,
        ]
        if sum(sources) > 1 or ("node_id" in body) != ("run_id" in body or "workflow_id" in body):
            raise _error("request.validation")
        shape: ScopeShape | None = ScopeShape()
        if "scope_shape" in body:
            shape = ScopeShape.model_validate(body["scope_shape"])
        elif "sample_id" in body:
            sample = self._samples.get((ctx.tenant_id, str(body["sample_id"])))
            row = None if sample is None else self._rows.get((ctx.tenant_id, sample.workflow_id))
            if sample is None or row is None or not self._may(caller, "workflow.read", row):
                raise _error("sample.not_found")
            shape = ScopeShape(item=_item_shape(sample.items or []))
        elif "sample_items" in body:
            shape = ScopeShape(item=_item_shape(_sample_items(body["sample_items"])))
        elif "workflow_id" in body:
            row = self._rows.get((ctx.tenant_id, str(body["workflow_id"])))
            if row is None or not self._may(caller, "workflow.read", row):
                raise _error("workflow.not_found")
            node_id = str(body["node_id"])
            if node_id not in {n.id for n in row.graph.nodes}:
                raise _error("request.validation", field="node_id")
            shape = self._scope_shapes(row).get(node_id)
        library = self._require_library()
        try:
            expr = library.parse(body["expression"], DEFAULT_BOUNDS)
        except ExpressionError as exc:
            return {"problems": [exc.problem], "type": None}
        return {"problems": [] if shape is None else library.check(expr, shape), "type": None}


def _sample_items(value: Any) -> list[dict[str, Any]]:
    if (
        not isinstance(value, list)
        or not 1 <= len(value) <= MAX_SAMPLE_ITEMS
        or not all(isinstance(item, dict) for item in value)
        or len(_canonical(value).encode()) > MAX_SAMPLE_ITEMS_BYTES
    ):
        raise _error("request.validation", field="sample_items")
    return list(value)


def _item_shape(items: list[dict[str, Any]]) -> dict[str, Any]:
    """The library's item shape (a JSON-schema-like object) of a sample: every field any item
    has, with its JSON type(s). ``check`` reads this form and no other."""
    item = scope_shape_from_items(items).item
    assert item is not None
    return item


class FakeWorkflowsInternal:
    """``WorkflowsInternalV1.approval_view`` over a ``FakeWorkflows`` (oaf-kernel#228).

    The receiving half of the confirmation read M09 makes while creating an ``assistant_change``
    (R26): M09 runs in ``oaf-orchestrator``, so it reaches this read over the listener and sends
    the operation it is serving and the one target the pending action confirms. The handler enters
    ``serving_confirmed_read`` around the read, which is what lets M1 admit it for the assistant's
    run at all -- and binds it to that one target, so a request that names another target is
    refused on it.

    The context is the one bound to the call (``bind_credential``, or the internal listener's
    resolver), never an argument, exactly as a handler mounted with ``mount_internal`` sees it.
    """

    def __init__(self, workflows: FakeWorkflows) -> None:
        self.workflows = workflows

    async def approval_view(self, request: ApprovalViewRequest) -> ApprovalViewResponse:
        ctx = current_tenant_context.get()
        if ctx is None:
            raise RuntimeError("FakeWorkflowsInternal is called with a bound credential")
        confirmed = request.confirmed_target
        if confirmed is not None and confirmed.kind != "workflow":
            # The kind of the confirmed target decides which module renders the draft (M09
            # section 3), so a confirmation of an agent reaches nothing here.
            raise _error("auth.forbidden")
        with serving_confirmed_read(request.operation_id, confirmed):
            view = await self.workflows.approval_view(
                ctx,
                request.workflow_id,
                request.revision,
                confirmed_operation_id=request.confirmed_operation_id,
                request_digest=request.request_digest,
            )
        return ApprovalViewResponse(view=view)

    async def current_published(self, request: CurrentPublishedRequest) -> CurrentPublishedResponse:
        """OpenAgenticFramework#562: with ``FOLLOW_OPERATION`` the read is decided as the publish
        it serves (``workflow.publish`` on the workflow); with none, as before, which refuses the
        assistant's run as M1 does (no operation served)."""
        ctx = self._ctx()
        await self._follow_read(
            ctx, request.workflow_id, request.operation_id, "workflow.not_found"
        )
        ref = await self.workflows.current_published(ctx, request.workflow_id)
        return CurrentPublishedResponse(ref=ref)

    async def trigger_nodes(self, request: TriggerNodesRequest) -> TriggerNodesResponse:
        ctx = self._ctx()
        await self._follow_read(
            ctx,
            request.ref.workflow_id,
            request.operation_id,
            "workflow.version_not_found",
            version=request.ref.version,
        )
        return TriggerNodesResponse(nodes=await self.workflows.trigger_nodes(ctx, request.ref))

    @staticmethod
    def _ctx() -> TenantContext:
        ctx = current_tenant_context.get()
        if ctx is None:
            raise RuntimeError("FakeWorkflowsInternal is called with a bound credential")
        return ctx

    async def _follow_read(
        self,
        ctx: TenantContext,
        workflow_id: str,
        operation_id: str | None,
        missing: str,
        *,
        version: int | None = None,
    ) -> None:
        """M08 *Amendments (2026-11-27, OpenAgenticFramework#562)*. With no operation the read
        decides as it always has, except that the assistant's run is refused, as M1 refuses it
        when no operation is served. With one of ``FOLLOW_OPERATIONS`` the check is
        ``workflow.publish`` on the workflow for every caller, live version only; a job or a plain
        run is refused, and the assistant's run needs **that** operation in its recorded list."""
        if operation_id is not None and operation_id not in FOLLOW_OPERATIONS:
            raise _error("auth.forbidden")
        workflows = self.workflows
        if operation_id is None:
            if ctx.credential == "run" and (await workflows._scope(ctx)).on_behalf_of_user_id:
                raise _error(missing)
            return
        row = workflows._rows.get((ctx.tenant_id, workflow_id))
        if (
            row is None
            or row.current_version is None
            or (version is not None and version != row.current_version)
        ):
            raise _error(missing)
        if ctx.credential == "run":
            scope = await workflows._scope(ctx)
            subject = scope.on_behalf_of_user_id
            if subject is None or operation_id not in (scope.allowed_operations or ()):
                raise _error(missing)
        elif ctx.credential in _PERSON_KINDS:
            subject = ctx.actor.id
        else:  # a job or a delegation: ``workflow.publish`` is not ``job_ok``
            raise _error(missing)
        if not workflows._may(_Caller(subject, ""), "workflow.publish", row):
            raise _error(missing)
