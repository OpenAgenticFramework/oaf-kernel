# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""M08 Workflows: the contract's section 2 types and Protocols, section 3 actions, section 5 codes.

Source: the glue repository's ``docs/architecture/contracts/M08-workflows.md`` (full contract,
finished at phase 4 start, glue#81) and ``rulings.md`` *Phase 4 start* (``P4S-<n>``). A change
here is a design change: fix the contract there first.

Phase 4 Task 0a (oaf-kernel#31) ships every section 2 type and Protocol
(``WorkflowDefinitions``; ``WorkflowTemplates`` as types only, phase 5 implements it;
``ExpressionLibrary`` as a Protocol only, phase 4 Task 2 implements it in
``oaf_kernel.expressions``), the section 3 ``ActionSpec`` rows
(P4S-6), every section 5 code and graph reason, and the internal listener ``WorkflowsInternalV1``
for the section 2 operations other services call. The graph rules are
``oaf_kernel.workflows.graph``, the node-kind catalogue ``oaf_kernel.workflows.node_kinds``, the
fake ``oaf_kernel.fakes.m08_workflows`` and the suite ``oaf_kernel.testing.m08_workflows``.

Where the contract text does not reach, and what this file does instead:

1. **``AgentVersionRef`` and ``PinnedTool``** are the kernel's existing types (the contract names
   them, it does not redefine them): M06's ``AgentVersionRef``, and ``PinnedTool`` as the one
   ``oaf_kernel.definitions.ToolPin`` that M05's ``PinnedTool`` also is. ``ModelRef`` is M04's, and
   the trigger specs are M11's. **This module imports nothing that imports
   ``oaf_kernel.contracts.m09_orchestrator``**: M09 imports ``NodeKindRef`` from here, so that
   would be a cycle (M05 and M06's old ``ToolPin`` import were the two such paths).
2. **``PlatformRelease``** is M06's (the contract names it without defining it). M08's check also
   needs the expression language versions and workflow image versions a release supports, so
   M06's model gains two optional fields; ``None`` there means the release does not say, and
   M08's check then reports nothing for that kind rather than every version.
3. **The expression models** (``Value`` … ``ExpressionError``) are defined once, in
   ``oaf_kernel.expressions.models``, and re-exported here, so the library satisfies the
   ``ExpressionLibrary`` Protocol with the same classes. ``Value`` is a PEP 695 alias there, so
   pydantic and the type checker read the same recursion. ``Problem.code`` there also allows
   ``expression.invalid`` (oaf-kernel#34's ruling), which the contract text does not list yet.
4. **``FrozenWorkflow.quick_agent_engines``** (P4S-39, oaf-kernel#230) defaults to an empty map,
   which the contract's model does not show: a version frozen before the pin existed still
   reads, and a dependent that builds a ``FrozenWorkflow`` keeps validating until it fills the
   field. The model refuses an entry for a node that is not ``agent.quick`` and an empty
   version; that every quick node *has* an entry is publish's to guarantee (step 6), and a quick
   node without one is a version no box can start for, which M9 refuses.
"""

import json
import re
from collections.abc import AsyncIterator
from datetime import datetime
from typing import Any, Literal, Protocol, Self

from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    SerializerFunctionWrapHandler,
    field_validator,
    model_serializer,
    model_validator,
)

from oaf_kernel.context import TenantContext
from oaf_kernel.contracts.m01_identity import ActionSpec, OperationReads, TargetRef
from oaf_kernel.contracts.m04_providers import ModelRef
from oaf_kernel.contracts.m06_agents import AgentVersionRef, ChangeClass, PlatformRelease
from oaf_kernel.contracts.m11_triggers import EmailSpec, ScheduleSpec, WatcherSpec, WebhookSpec
from oaf_kernel.definitions import ToolPin as PinnedTool
from oaf_kernel.expressions.models import (
    DEFAULT_BOUNDS,
    Bounds,
    Expression,
    ExpressionError,
    Problem,
    RunScope,
    Scope,
    ScopeShape,
    TextRange,
    Value,
)
from oaf_kernel.internal.contract import DEFAULT_MAX_BODY_BYTES, contract, operation

__all__ = [
    "ClassifyChangeRequest",
    "ClassifyChangeResponse",
    "RollbackWorkflowRequest",
    "WorkflowTriggersRequest",
    "WorkflowTriggersState",
    "START_TRIGGERS_OPERATION",
    "STOP_TRIGGERS_OPERATION",
    "TRIGGERS_OPERATIONS",
    "FOLLOW_OPERATIONS",
    "triggers_card_diff",
    "triggers_request_digest",
    "ACTIONS",
    "OPERATION_READS",
    "DEFAULT_BOUNDS",
    "ERROR_CODES",
    "GRAPH_REASONS",
    "GRAPH_REASON_CODES",
    "MAX_EDGES",
    "MAX_MAPPING_FIELDS",
    "MAX_NODES",
    "MAX_RUN_TIME_MAX_S",
    "MAX_VARS_BYTES",
    "NODE_ID_PATTERN",
    "PREVIEW_PER_TENANT_PER_MINUTE",
    "PREVIEW_PER_USER_PER_MINUTE",
    "PREVIEW_RESULT_MAX_BYTES",
    "ApprovalView",
    "LastTest",
    "MAX_SAMPLE_ITEMS",
    "MAX_SAMPLE_ITEMS_BYTES",
    "OVERRIDE_REASON_MAX",
    "TestNotPassedReason",
    "ApprovalViewRequest",
    "ApprovalViewResponse",
    "Bounds",
    "CompatibilityProblem",
    "CurrentPublishedRequest",
    "FOLLOW_OPERATION",
    "CurrentPublishedResponse",
    "DiffEntry",
    "Edge",
    "Expression",
    "ExpressionError",
    "ExpressionLibrary",
    "FrozenWorkflow",
    "GetFrozenRequest",
    "GetFrozenResponse",
    "GetTestSnapshotRequest",
    "GetTestSnapshotResponse",
    "GraphProblem",
    "GraphReason",
    "Mapping",
    "NewerNodeKind",
    "NewerWorkflow",
    "Node",
    "NodeKindRef",
    "PlatformRelease",
    "Position",
    "Problem",
    "QuickAgent",
    "Referrer",
    "RetryPolicy",
    "RunScope",
    "Scope",
    "ScopeShape",
    "WorkflowTestInputSource",
    "WorkflowTestRunSample",
    "TextRange",
    "digest_body_of_test_run",
    "TriggerNodeSpec",
    "TriggerNodesRequest",
    "TriggerNodesResponse",
    "Value",
    "WorkflowDefinitionDoc",
    "WorkflowDefinitions",
    "WorkflowGraph",
    "WorkflowSettings",
    "WorkflowTemplates",
    "WorkflowVersionRef",
    "WorkflowsInternalV1",
]

_MODEL = ConfigDict(frozen=True, extra="forbid", hide_input_in_errors=True)

# ---------------------------------------------------------------- section 5

#: Section 5, every row, with its status.
ERROR_CODES: dict[str, int] = {
    "workflow.not_found": 404,
    "workflow.version_not_found": 404,
    "workflow.snapshot_not_found": 404,
    "workflow.not_published": 409,
    "workflow.published_read_only": 409,  # answered by no operation since OpenAgenticFramework#597
    "workflow.change_needs_approval": 409,  # amended 2026-11-27, OpenAgenticFramework#597
    "workflow.migration_refused": 409,  # amended 2026-12-10, OpenAgenticFramework#35
    "workflow.locked": 409,
    "workflow.lock_not_held": 409,
    "workflow.stale_draft": 412,
    "workflow.referenced": 409,
    "workflow.tests_failed": 409,
    "workflow.graph_invalid": 400,
    "workflow.duplicate_respond_node": 409,
    "workflow.reference_not_published": 409,
    "workflow.node_kind_not_found": 400,
    "workflow.quick_agent_invalid": 400,
    "workflow.run_data_not_kept": 409,
    "workflow.allowed_host_invalid": 400,
    "workflow.confirmation_required": 403,
    "workflow.live_version_changed": 409,  # amended 2026-11-28, OpenAgenticFramework#656
    "workflow.template_conflict": 409,
    # 2026-11-28, OpenAgenticFramework#612: a test run of a trigger-driven workflow uses a real
    # sample from its trigger, and fails clearly when none can be had.
    "workflow.trigger_sample_failed": 502,
    "workflow.test_input_required": 422,
    # 2026-11-28, OpenAgenticFramework#628: publish needs the current draft's latest completed test
    # to have passed; a workflow-build conversation creates its own target once.
    "workflow.test_not_passed": 409,
    "workflow.build_target_exists": 409,
    "workflow_test.not_found": 404,
    "sample.not_found": 404,
    "expression.syntax": 400,
    "expression.field_missing": 400,
    "expression.limit_exceeded": 400,
    "expression.type_mismatch": 400,
    "expression.preview_rate_limited": 429,
}

#: ``startWorkflowTestRun``'s ``input_source`` (2026-11-28, OpenAgenticFramework#612): ``given``
#: runs the request's ``input`` (an explicit ``{}`` included); ``trigger`` builds the input from the
#: entry node's trigger (the newest feed item, the current schedule slot, the last webhook payload).
#: Absent, it is ``given`` when ``input`` is present and ``trigger`` when it is not.
WorkflowTestInputSource = Literal["given", "trigger"]


class WorkflowTestRunSample(BaseModel):
    """``startWorkflowTestRun``'s answer names the sample it used (2026-11-28,
    OpenAgenticFramework#612): ``{source, node_id, kind, item_key?, title?, fetched_at?}``."""

    model_config = _MODEL

    source: WorkflowTestInputSource
    node_id: str | None = None
    kind: str | None = None
    item_key: str | None = None
    title: str | None = None
    fetched_at: datetime | None = None


def digest_body_of_test_run(
    input: dict[str, Any] | None, input_source: WorkflowTestInputSource
) -> dict[str, Any]:
    """What the assistant's approval of a test run binds (oaf-kernel#204's ``request_digest``;
    2026-11-28, OpenAgenticFramework#612 point 3): ``{"input": <input>}`` for ``given``, unchanged,
    and ``{"input_source": "trigger"}`` for ``trigger``. The two never collide, because a given
    input always has the key ``input``."""
    if input_source == "trigger":
        return {"input_source": "trigger"}
    return {"input": {} if input is None else input}


#: Section 2 *Graph rules*: the thirteen reasons, **in the order checked** (P4S-22;
#: ``agent_task_missing`` amended 2026-11-27, OpenAgenticFramework#534; ``agent_input_missing``
#: 2026-11-28, OpenAgenticFramework#645; ``node_unreachable`` 2026-11-28,
#: OpenAgenticFramework#649).
#:
#: ``connection_does_not_fit`` (2026-11-29, OpenAgenticFramework#671; M08 amendment item 3) is the
#: fourteenth and is **not a ``validate`` reason**: it needs a tool descriptor and a connection's
#: kind, which are M05's, so publish and the test freeze raise it and ``validate`` never returns
#: it. It is last so the order the rest are checked in is untouched.
GraphReason = Literal[
    "duplicate_node_id",
    "unknown_node_kind",
    "settings_invalid",
    "no_entry_trigger",
    "trigger_has_input",
    "port_not_found",
    "cycle_outside_loop",
    "respond_paths_conflict",
    "deadline_outcome_not_allowed",
    "expression_invalid",
    "agent_task_missing",
    "agent_input_missing",
    "node_unreachable",
    "connection_does_not_fit",
]
GRAPH_REASONS: tuple[GraphReason, ...] = (
    "duplicate_node_id",
    "unknown_node_kind",
    "settings_invalid",
    "no_entry_trigger",
    "trigger_has_input",
    "port_not_found",
    "cycle_outside_loop",
    "respond_paths_conflict",
    "deadline_outcome_not_allowed",
    "expression_invalid",
    "agent_task_missing",
    "agent_input_missing",
    "node_unreachable",
    "connection_does_not_fit",
)
#: "Codes are ``workflow.graph_invalid`` unless a reason names another." ``expression_invalid``
#: carries the expression's own code, so it is not in this table.
GRAPH_REASON_CODES: dict[str, str] = {
    **{reason: "workflow.graph_invalid" for reason in GRAPH_REASONS},
    "unknown_node_kind": "workflow.node_kind_not_found",
    "respond_paths_conflict": "workflow.duplicate_respond_node",
}
del GRAPH_REASON_CODES["expression_invalid"]

# ---------------------------------------------------------------- numbers of section 2

#: ``Node.id``: unique in the graph, stable across edits.
NODE_ID_PATTERN = re.compile(r"[a-z][a-z0-9_]{0,63}")
_SLUG_PATTERN = r"^[a-z]+\.[a-z_]+$"
_MAPPING_KEY = re.compile(r"[A-Za-z_][A-Za-z0-9_]{0,63}")
MAX_MAPPING_FIELDS = 200
MAX_NODES = 500
MAX_EDGES = 2_000
#: ``WorkflowSettings.vars``: at most 64 KiB as compact JSON.
MAX_VARS_BYTES = 64 * 1024
#: P4S-23: ``max_run_time_s`` is at most the installation maximum, 7 days.
MAX_RUN_TIME_MAX_S = 7 * 24 * 3600
#: P4S-2 (section 3 *Expressions*): preview limits and its result cap.
PREVIEW_PER_USER_PER_MINUTE = 60
PREVIEW_PER_TENANT_PER_MINUTE = 600
PREVIEW_RESULT_MAX_BYTES = 64 * 1024

# ---------------------------------------------------------------- section 2: models


class WorkflowVersionRef(BaseModel):
    model_config = _MODEL

    workflow_id: str = Field(min_length=1)  # wf_…
    version: int = Field(ge=1)


class Referrer(BaseModel):
    """Who pins a workflow version (``version_references``)."""

    model_config = _MODEL

    kind: Literal["workflow", "agent", "template"]
    id: str = Field(min_length=1)
    version: int | None = Field(default=None, ge=1)  # None for a template installation


class NewerWorkflow(BaseModel):
    model_config = _MODEL

    workflow_id: str
    pinned_version: int = Field(ge=1)
    newest_version: int = Field(ge=1)


class NewerNodeKind(BaseModel):
    model_config = _MODEL

    slug: str
    pinned_version: int = Field(ge=1)
    newest_version: int = Field(ge=1)


class NodeKindRef(BaseModel):
    """A node kind and its version (P4S-1). Every v1 kind is version 1."""

    model_config = _MODEL

    slug: str = Field(pattern=_SLUG_PATTERN)  # "<group>.<name>"
    version: int = Field(ge=1)

    def __str__(self) -> str:
        return f"{self.slug}@{self.version}"


class RetryPolicy(BaseModel):
    """P4S-4: retries are opt-in; exponential from ``delay_s`` capped at ``max_delay_s``."""

    model_config = _MODEL

    count: int = Field(default=0, ge=0, le=10)  # 0 = no retry (6.10: no accidental repeats)
    backoff: Literal["fixed", "exponential"] = "exponential"
    delay_s: int = Field(default=5, ge=1, le=3600)
    max_delay_s: int = Field(default=3600, ge=1, le=3600)

    @model_validator(mode="after")
    def _cap_not_below_first_wait(self) -> Self:
        if self.max_delay_s < self.delay_s:
            raise ValueError("max_delay_s is at least delay_s")
        return self


class Position(BaseModel):
    model_config = _MODEL

    x: float
    y: float


class Node(BaseModel):
    """One node of a graph. ``settings`` are validated against the kind's settings schema by
    ``graph.validate`` (not here: a draft save keeps a node whose settings are not valid yet and
    reports it, P4S-22). ``mode`` has no static default: it is the kind's default mode
    (``oaf_kernel.workflows.node_kinds``), which the caller fills in."""

    model_config = _MODEL

    id: str = Field(pattern=r"^[a-z][a-z0-9_]{0,63}$")
    kind: NodeKindRef
    settings: dict[str, Any]
    position: Position
    retry: RetryPolicy = RetryPolicy()
    on_error: Literal["stop", "continue", "error_edge"] = "stop"
    mode: Literal["per_item", "all_items"]
    always_run: bool = False  # run even with no input items (6.8)


class Mapping(BaseModel):
    """An edge's (or a ``data.set`` / ``data.map`` node's) mapping: each value a whole CEL
    expression, or a holed text when it contains ``{{`` (ADR 0003 points 1, 5)."""

    model_config = _MODEL

    fields: dict[str, str]

    @field_validator("fields")
    @classmethod
    def _keys_and_count(cls, value: dict[str, str]) -> dict[str, str]:
        if len(value) > MAX_MAPPING_FIELDS:
            raise ValueError(f"a mapping has at most {MAX_MAPPING_FIELDS} fields")
        for key in value:
            if not _MAPPING_KEY.fullmatch(key):
                raise ValueError("a mapping key is ^[A-Za-z_][A-Za-z0-9_]{0,63}$")
        return value


class Edge(BaseModel):
    model_config = _MODEL

    from_node: str
    from_port: str
    to_node: str
    to_port: str
    mapping: Mapping | None = None  # None: items pass unchanged

    def key(self) -> str:
        """The diff id of section 2's ``DiffEntry``."""
        return f"{self.from_node}.{self.from_port}->{self.to_node}.{self.to_port}"


class QuickAgent(BaseModel):
    """An ``agent.quick`` node's inline agent; no M06 row, no memory and no thread (P4S-10)."""

    model_config = _MODEL

    prompt: str = Field(min_length=1, max_length=32_768)
    model: ModelRef
    settings: dict[str, Any] = Field(default_factory=dict)  # checked by M07.validate_settings


class WorkflowSettings(BaseModel):
    model_config = _MODEL

    vars: dict[str, Any] = Field(default_factory=dict)  # the `vars` scope
    error_workflow_id: str | None = None  # pinned to its current published version at publish
    runner_labels: list[str] = Field(default_factory=list)
    allowed_hosts: list[str] = Field(default_factory=list)  # first filter at publish (R18)
    summary_only: bool = False
    #: P4S-23: None = the installation's run-time default; at most the installation maximum.
    max_run_time_s: int | None = Field(default=None, ge=1, le=MAX_RUN_TIME_MAX_S)

    @field_validator("vars")
    @classmethod
    def _vars_size(cls, value: dict[str, Any]) -> dict[str, Any]:
        size = len(json.dumps(value, separators=(",", ":"), ensure_ascii=False).encode())
        if size > MAX_VARS_BYTES:
            raise ValueError("vars are at most 64 KiB as compact JSON")
        return value


class WorkflowGraph(BaseModel):
    model_config = _MODEL

    nodes: list[Node] = Field(default_factory=list, max_length=MAX_NODES)
    edges: list[Edge] = Field(default_factory=list, max_length=MAX_EDGES)


class TriggerNodeSpec(BaseModel):
    """One trigger node of a version, as M11 reads it inside ``set_triggers_enabled_for``."""

    model_config = _MODEL

    node_id: str  # stable: a republish keeps the node's trigger, URL and secret
    kind: Literal["webhook", "schedule", "watcher", "email"]
    spec: WebhookSpec | ScheduleSpec | WatcherSpec | EmailSpec


class DiffEntry(BaseModel):
    model_config = _MODEL

    target: Literal["node", "edge", "setting"]
    id: str  # node id, "<from_node>.<from_port>-><to_node>.<to_port>", or setting name
    change: Literal["added", "removed", "changed"]
    before: Any | None = None
    after: Any | None = None


#: Publish step 10b's refusal reasons (2026-11-28, OpenAgenticFramework#628;
#: ``last_test_no_output``, a test that succeeded without running an output step, #649).
TestNotPassedReason = Literal["last_test_failed", "no_passing_test", "last_test_no_output"]

#: At most this many characters in ``override_failing_tests.reason`` (OpenAgenticFramework#628).
OVERRIDE_REASON_MAX = 500

#: ``checkExpression``'s supplied ``sample_items`` (OpenAgenticFramework#628): 1 to 20 JSON
#: objects, at most 64 KiB serialised.
MAX_SAMPLE_ITEMS = 20
MAX_SAMPLE_ITEMS_BYTES = 64 * 1024


class LastTest(BaseModel):
    """The latest completed test of the **current** draft (2026-11-28, OpenAgenticFramework#628):
    the newest test run, by ``finished_at``, whose tested digest (``tested_digest``) equals the
    draft's and whose outcome is ``passed`` or ``failed``. A running or cancelled test is never it,
    and a test of another digest never decides anything. ``Workflow.last_test`` and
    ``ApprovalView.last_test`` carry it, computed the same way as publish step 10b."""

    model_config = _MODEL

    run_id: str
    outcome: Literal["passed", "failed"]
    finished_at: datetime


class ApprovalView(BaseModel):
    """R26, as M06's: the content hash of the whole draft and a node- and edge-level diff against
    the current published version (everything ``added`` when none); and the latest completed test
    of the draft (``last_test``, OpenAgenticFramework#628), so the publish card shows it.

    **Its readers ignore a field they do not know** (OpenAgenticFramework#628): the api and
    oaf-orchestrator may pin different kernels, and a reader that forbade an unknown key would
    refuse the whole answer the day a newer api adds one. An absent ``last_test`` is also left out
    of the dump, for readers on a kernel from before this rule."""

    model_config = ConfigDict(frozen=True, extra="ignore", hide_input_in_errors=True)

    content_hash: str = Field(min_length=1)  # sha256 hex over the canonical JSON of the draft
    diff: list[DiffEntry]
    last_test: LastTest | None = None

    @model_serializer(mode="wrap")
    def _no_absent_last_test(self, handler: SerializerFunctionWrapHandler) -> dict[str, Any]:
        """An absent ``last_test`` is left out of the dump, so a reader on a kernel from before
        it (whose ``ApprovalView`` forbids an unknown key) still parses the answer."""
        data: dict[str, Any] = handler(self)
        if data.get("last_test") is None:
            data.pop("last_test", None)
        return data


class FrozenWorkflow(BaseModel):
    """A published version or a test snapshot; immutable. A test snapshot has ``version=None`` and
    ``test_snapshot_id`` set. Code-node source is stored as written and never run by the platform
    (ADR 0004); quick agents sit inside their nodes' settings.

    As ``FrozenAgent``: ``settings`` are mappings, so an implementation returns a value that does
    not alias what it stores, on reads and on writes (``model_copy(deep=True)``)."""

    model_config = _MODEL

    workflow_id: str
    version: int | None = Field(ge=1)
    test_snapshot_id: str | None
    name: str
    nodes: list[Node]  # every node's kind pinned by version
    edges: list[Edge]
    settings: WorkflowSettings
    agent_pins: dict[str, AgentVersionRef]  # node id -> M06 version (agent.published nodes)
    workflow_pins: dict[str, WorkflowVersionRef]  # node id -> version (logic.subworkflow nodes)
    error_workflow: WorkflowVersionRef | None
    tool_pins: dict[str, PinnedTool]  # node id -> M05 pin (tool.call and tool-backed outputs)
    # node id -> minimal-engine version (P4S-39): a plain version string ("0.3.0"), one entry per
    # agent.quick node, filled at publish and never changed. Defaults to empty so a version frozen
    # before the pin still reads; a quick node with no entry is one no box can start.
    quick_agent_engines: dict[str, str] = Field(default_factory=dict)
    bound_connections: list[str]
    expression_language_version: str = Field(min_length=1)  # ADR 0003 point 7
    workflow_image_version: str = Field(min_length=1)  # the one workflow box image (ADR 0004)
    content_hash: str = Field(min_length=1)
    #: Amended 2026-12-09 (OpenAgenticFramework#34, ruling U6-11): the release generation this
    #: was frozen against, ``sha256:<64 hex>``. Its runs use that generation's engine image and
    #: ``oaf`` digests for as long as it can start. In the real store ``None`` exists only between
    #: the migration that adds the column and the backfill, and ``get_frozen`` answers
    #: ``platform.internal`` for such a row rather than serve it; the kernel's fakes do not record a
    #: generation yet. Left out of a dump when ``None``, so a reader on an older kernel still reads.
    release_generation: str | None = Field(
        default=None, pattern=r"^sha256:[0-9a-f]{64}$", exclude_if=lambda value: value is None
    )

    @model_validator(mode="after")
    def _a_version_or_a_snapshot(self) -> Self:
        if (self.version is None) == (self.test_snapshot_id is None):
            raise ValueError("a frozen workflow is a published version or a test snapshot")
        quick = {n.id for n in self.nodes if n.kind.slug == "agent.quick"}
        for node_id, engine_version in self.quick_agent_engines.items():
            if node_id not in quick:
                raise ValueError(f"quick_agent_engines names {node_id!r}, not an agent.quick node")
            if not engine_version:
                raise ValueError(f"quick_agent_engines pins no version for {node_id!r}")
        return self

    def node(self, node_id: str) -> Node:
        """The node with this id; ``KeyError`` when there is none."""
        for node in self.nodes:
            if node.id == node_id:
                return node
        raise KeyError(node_id)


class WorkflowDefinitionDoc(BaseModel):
    """Export and templates; never a secret, connection ids only."""

    model_config = _MODEL

    format_version: Literal[1] = 1
    workflow_id: str
    name: str
    description: str
    draft: WorkflowGraph
    settings: WorkflowSettings
    versions: list[FrozenWorkflow]


class CompatibilityProblem(BaseModel):
    model_config = _MODEL

    workflow_id: str
    version: int = Field(ge=1)
    kind: Literal[
        "node_kind_missing", "tool_missing", "expression_version_missing", "image_missing"
    ]
    ref: str  # "data.filter@1", a tool pin, a language or image version


class GraphProblem(BaseModel):
    """P4S-22: one problem ``graph.validate`` found; a warning on a draft save, a refusal at
    publish."""

    model_config = _MODEL

    code: str  # workflow.graph_invalid, workflow.duplicate_respond_node,
    # workflow.node_kind_not_found, or an expression.* code
    reason: GraphReason
    node_id: str | None = None
    edge_index: int | None = None
    message_key: str  # "graph.<reason>" or the expression code
    params: dict[str, Any] = Field(default_factory=dict)


# ---------------------------------------------------------------- section 2: expression models
#
# ``Value``, ``TextRange``, ``Expression``, ``ScopeShape``, ``RunScope``, ``Scope``, ``Bounds``,
# ``DEFAULT_BOUNDS``, ``Problem`` and ``ExpressionError`` are defined once, in
# ``oaf_kernel.expressions.models``, and imported above: the library raises and returns the very
# classes this Protocol names.


# ---------------------------------------------------------------- section 2: the protocols
#
# Callers, credential kinds and refusals are section 2's table (glue#81 review round 1). Every
# operation may also answer ``auth.unauthenticated`` and ``auth.forbidden``.


class WorkflowDefinitions(Protocol):
    """Everything other modules read about workflow versions."""

    async def get_frozen(self, ctx: TenantContext, ref: WorkflowVersionRef) -> FrozenWorkflow:
        """A published version, every reference pinned; never an alias of the stored row.

        Callers: ``oaf-orchestrator``, ``oaf-api``. Kinds: run, session, api_key, delegation, job;
        a run credential only for the sub-workflow and error-workflow versions its own version
        pins (M01 ``pinned_child``, P4S-9). Errors: ``workflow.version_not_found``.

        ``job`` (oaf-kernel#218) is a **trigger firing's** credential, which a triggered start
        runs under (ruling R6, oaf-orchestrator#96): M9 starts the frozen version its trigger
        pins, so it must be able to read it with the credential it holds. The admission is the
        **binding**, never the kind: the implementation resolves the firing's trigger from the
        credential (``oaf.current_job_binding()``, as M9 does on ``start_triggered_run``) and
        admits exactly the version that trigger's row pins now — same tenant, same workflow, same
        version number. Any other version of that workflow, any other workflow, a trigger that
        pins an agent or the diagnostic definition, and a ``job`` bound to no firing at all, are
        ``auth.forbidden``.

        An **alert rule's** bound ``job`` (amended 2026-11-20, glue#372, P4S-40) reads the one
        version ``current_published`` answers now for the workflow its ``bound_scope`` names, so
        M9 can start it for M13's delivery of an alert whose channel is a workflow. Any other
        version or workflow is ``auth.forbidden``, decided before the row is looked up.

        The glue repository's M08 section 2 table carries both bindings (glue#372)."""
        ...

    async def freeze_draft_for_test(self, ctx: TenantContext, workflow_id: str) -> str:
        """Freeze the current draft into an immutable test snapshot, pins resolved now; its id.

        Callers: ``oaf-api`` (this module, before ``M09.start_run``). Kinds: session, api_key,
        run (on-behalf-of). Errors: ``workflow.not_found``."""
        ...

    async def approval_view(
        self,
        ctx: TenantContext,
        workflow_id: str,
        revision: int,
        *,
        confirmed_operation_id: str | None = None,
        request_digest: str | None = None,
    ) -> ApprovalView:
        """R26: ``pending_action.changed_since_approval`` unless ``revision`` is the current draft
        revision (an integer, monotonic per workflow, as M09's ``ConfirmedCall.revision``); the
        content hash of the whole draft and the diff against the current published version (all
        ``added`` when none). With ``confirmed_operation_id`` the trigger card's view
        (``ApprovalViewRequest``, OpenAgenticFramework#657).

        Callers: ``oaf-orchestrator``. Kinds: run (on-behalf-of), session, api_key. Errors:
        ``workflow.not_found``, ``pending_action.changed_since_approval``."""
        ...

    async def get_test_snapshot(self, ctx: TenantContext, snapshot_id: str) -> FrozenWorkflow:
        """The snapshot a test run executes; the same on every claim and resume.

        Callers: ``oaf-orchestrator``. Kinds: run (its own test run's snapshot only), session,
        api_key. Errors: ``workflow.snapshot_not_found``."""
        ...

    async def current_published(self, ctx: TenantContext, workflow_id: str) -> WorkflowVersionRef:
        """The live version; ``workflow.not_published`` when draft or stopped.

        Callers: ``oaf-triggers``, ``oaf-orchestrator``. Kinds: run, job, session, api_key,
        delegation. Errors: ``workflow.not_found``, ``workflow.not_published``.

        A ``job`` bound to an alert rule (glue#372, P4S-40) reads only the workflow its
        ``bound_scope`` names; any other workflow is ``auth.forbidden``."""
        ...

    async def add_references(
        self, ctx: TenantContext, referrer: Referrer, refs: list[WorkflowVersionRef]
    ) -> None:
        """Record that a published version pins these workflow versions (sub-workflows, error
        workflow).

        Callers: ``oaf-api`` (this module's publish; M14 in phase 5). Kinds: session, api_key,
        run (on-behalf-of), the publisher's. Errors: ``workflow.version_not_found``."""
        ...

    async def release_references(self, ctx: TenantContext, referrer: Referrer) -> None:
        """Drop a referrer's pins once it can no longer run.

        Callers: ``oaf-api`` (this module; M14 in phase 5). Kinds: session, api_key, run
        (on-behalf-of). Errors: none."""
        ...

    async def classify_change(
        self, ctx: TenantContext, workflow_id: str, operation_id: str, body: dict[str, Any]
    ) -> ChangeClass:
        """Amended 2026-11-27, OpenAgenticFramework#597: as M06's, for a proposed
        ``updateWorkflowDraft``. Writes nothing.

        Callers: ``oaf-orchestrator`` (M9's gate). Kinds: run (the assistant's own run). Errors:
        ``workflow.not_found``."""
        ...

    async def newer_versions(
        self, ctx: TenantContext, refs: list[WorkflowVersionRef]
    ) -> list[NewerWorkflow]:
        """ "A newer version of workflow X exists", for each pinned ref; never applied.

        Callers: ``oaf-api`` (``getWorkflowNewerVersions``). Kinds: session, api_key. Errors:
        none (an unknown ref is left out)."""
        ...

    async def trigger_nodes(
        self, ctx: TenantContext, ref: WorkflowVersionRef
    ) -> list[TriggerNodeSpec]:
        """The version's ``trigger.webhook``, ``trigger.schedule``, ``trigger.watcher`` and
        ``trigger.email`` nodes. ``trigger.manual``, ``trigger.api`` and ``trigger.workflow`` have
        no M11 trigger.

        Callers: ``oaf-triggers`` (inside ``set_triggers_enabled_for``), ``oaf-orchestrator``.
        Kinds: run, job, session, api_key, delegation. Errors: ``workflow.version_not_found``."""
        ...

    def export_for_tenant(self, ctx: TenantContext) -> AsyncIterator[WorkflowDefinitionDoc]:
        """M02's owner export (6.2): drafts and versions, connection ids only, never a secret.

        Callers: ``oaf-api``. Kinds: session (owner). Errors: none."""
        ...

    async def check_upgrade_compatibility(
        self, target: PlatformRelease
    ) -> list[CompatibilityProblem]:
        """M17's pre-upgrade check (6.15): each published version's node-kind versions, tool pins,
        expression language version and workflow image version against the target; then every
        published workflow's tests in the dry-run database (results listed, never blocking the
        return).

        Callers: M17's pre-upgrade command. Kinds: none (maintenance role in the dry-run
        database, R6). Errors: none."""
        ...


class WorkflowTemplates(Protocol):
    """For M14, phase 5 (types only in phase 4).

    Callers: ``oaf-api`` (M14). Kinds: session, api_key (publisher or buyer admin, as M14 states).
    Errors: ``workflow.not_found``, ``workflow.version_not_found``, ``workflow.template_conflict``
    (``replace_template_owned``), ``request.validation`` (``import_definition``)."""

    async def import_definition(
        self, ctx: TenantContext, doc: WorkflowDefinitionDoc, installation_id: str
    ) -> str: ...

    async def replace_template_owned(
        self,
        ctx: TenantContext,
        workflow_id: str,
        doc: WorkflowDefinitionDoc,
        expected_digest: str,
    ) -> None:
        """``workflow.template_conflict`` after a buyer edit."""
        ...

    async def template_owned_digest(self, ctx: TenantContext, workflow_id: str) -> str | None: ...

    async def export_definition(
        self, ctx: TenantContext, ref: WorkflowVersionRef
    ) -> WorkflowDefinitionDoc: ...


class ExpressionLibrary(Protocol):
    """Pure, in ``oaf_kernel.expressions`` (phase 4 Task 2); the only evaluator. The UI and the
    box never evaluate; M09 calls it in the orchestrator process and the API previews through
    it. It is a kernel import, not a call."""

    language_version: str

    def parse(self, text: str, bounds: Bounds = DEFAULT_BOUNDS) -> Expression:
        """Length and nesting checked before the parser; raises ``ExpressionError``."""
        ...

    def check(self, expr: Expression, scope_shape: ScopeShape) -> list[Problem]:
        """Unknown variables, fields missing from the shape, type mismatches; never evaluates."""
        ...

    def evaluate(self, expr: Expression, scope: Scope, bounds: Bounds = DEFAULT_BOUNDS) -> Value:
        """A holed expression evaluates to its rendered text; raises ``ExpressionError``."""
        ...

    def render(self, text_with_holes: str, scope: Scope, bounds: Bounds = DEFAULT_BOUNDS) -> str:
        """ADR 0003 point 5: strings as-is, integral doubles without ``.0``, ``true``/``false``,
        ``null`` as ``""``, lists and maps as compact JSON."""
        ...


# ---------------------------------------------------------------- section 3: actions (P4S-6)

ACTIONS: tuple[ActionSpec, ...] = (
    # listWorkflows, getWorkflow, the version and test reads, listNodeKinds, the expression
    # check and preview; get_frozen, current_published and trigger_nodes.
    ActionSpec(
        name="workflow.read",
        min_role="viewer",
        shareable=True,
        reads_only=True,
        run_scope="pinned_child",
        job_ok=True,
    ),
    # createWorkflow, updateWorkflowDraft, copyWorkflow, the lock operations but takeover,
    # samples and tests writes, runWorkflowTests, startWorkflowTestRun.
    ActionSpec(name="workflow.edit", min_role="builder", shareable=True),
    # publishWorkflow, stopWorkflow, rollbackWorkflow; startWorkflowTriggers,
    # stopWorkflowTriggers (OpenAgenticFramework#656).
    ActionSpec(name="workflow.publish", min_role="builder", shareable=True),
    # deleteWorkflow (the creator, or an admin).
    ActionSpec(name="workflow.delete", min_role="builder", shareable=True),
    # takeOverWorkflowLock.
    ActionSpec(name="workflow.lock_takeover", min_role="admin"),
    # M09.start_run of a published workflow under a job bound to an alert rule, and nothing else
    # (amended 2026-11-20, glue#372, P4S-40). M1 admits that job to it on the one workflow its
    # bound_scope names; admin and not shareable, so a role or a share never reaches it by accident.
    ActionSpec(name="workflow.run", min_role="admin", job_ok=True),
)

# Section 3, *Secondary reads for an on-behalf-of run* (amended 2026-11-19, glue#357): the
# sub-workflows and the error workflow step 5 pins through ``current_published``, and the agents of
# ``agent.published`` nodes through ``M06.current_published``; ``startWorkflowTestRun`` resolves
# the same pins through ``freeze_draft_for_test``. ``approval_view`` needs no row of its own: it is
# reached from ``M09.createPendingAction``, which names ``workflow.read`` there. Each is bound to
# ``target_pins``: a version the workflow being published or tested does not pin is another target.
# The assistant's own ``getWorkflow`` and ``listNodeKinds`` are M15's rows (``m15_assistant``).
OPERATION_READS: tuple[OperationReads, ...] = (
    OperationReads(
        operation_id="publishWorkflow",
        reads=frozenset({"workflow.read", "agent.read"}),
        bound_to="target_pins",
    ),
    OperationReads(
        operation_id="startWorkflowTestRun",
        reads=frozenset({"workflow.read", "agent.read"}),
        bound_to="target_pins",
    ),
)

# ---------------------------------------------------------------- the internal listener (ADR 0020)
#
# The section 2 operations another service calls, as M08's listener serves them,
# ``/internal/m08/v1/…``. M08 runs in ``oaf-api``, so callers that are ``oaf-api`` itself
# (``get_frozen`` for this module and M14, ``freeze_draft_for_test``, the references, the newer
# versions, the export and the templates) call in process and are not declared here; ``callers``
# holds the bare service identity (ADR 0020 point 3). ``check_upgrade_compatibility`` runs in M17's
# command against the dry-run database, with no credential, and is not an internal call either.


class RollbackWorkflowRequest(BaseModel):
    """``rollbackWorkflow``'s body (amended 2026-11-27, OpenAgenticFramework#597)."""

    model_config = _MODEL

    version: int = Field(ge=1)


#: ``startWorkflowTriggers`` and ``stopWorkflowTriggers`` (amended 2026-11-28,
#: OpenAgenticFramework#656, item 4): turn on or off the triggers of a workflow's **current
#: published version**, without publishing or stopping the workflow.
#: ``POST /api/v1/workflows/{workflow_id}/triggers/start`` and ``.../triggers/stop`` with
#: ``WorkflowTriggersRequest``; each answers ``WorkflowTriggersState``. Two operations, not one
#: with a flag, so the direction is part of what a card confirms: an approval names its
#: ``operation_id``, which M09 always compares, so an approved stop can never be used to start.
#:
#: * **Standing:** ``workflow.publish`` on the workflow (the action ``publishWorkflow`` and
#:   ``stopWorkflow`` check). Kinds: ``session``, ``api_key``, and ``run`` (on-behalf-of, the
#:   assistant). ``workflow.not_published`` (409) unless a version is live.
#: * **The version is the request's.** ``version`` names the published version whose triggers the
#:   caller means to change; anything but the current one is ``workflow.live_version_changed``
#:   (409, ``{version: <current>}``) for every caller, so a start or stop decided while v1 was
#:   live never lands on v2.
#: * **The assistant** (``run``) must name ``approved_action_id``, else
#:   ``workflow.confirmation_required``: a person's approval of an ``assistant_change`` whose
#:   ``confirms`` is ``{operation_id: <this operation>, target_kind: "workflow", target_id,
#:   revision, request_digest}``, consumed once (M09 R14) before M11 is called. **The approval is
#:   bound to the published version, not only the draft revision**: the triggers that change are
#:   the live version's, and editing the next version's draft does not move them while a publish
#:   does. ``request_digest`` is ``oaf_kernel.undo.body_digest({"version": <version>})``
#:   (``triggers_request_digest``), the digested part of this request named here (oaf-kernel#204);
#:   M15 **must** send it when it creates the card, and **M08 requires it**: M09 compares a digest
#:   only when the approval carries one, so before the consume M08 reads the action
#:   (``getPendingAction`` under the run) and refuses a card whose ``confirms.request_digest`` is
#:   absent or another version's with ``pending_action.not_approved``, leaving it unused. M08 then
#:   passes the same digest in the consume, so an approval given at v1 is refused for a call at
#:   v2, and the version check above refuses a call naming v1 once v2 is live.
#:   ``revision`` is still the draft revision at approval, as for every ``assistant_change``.
#:   This is the change-risk card's *triggers* row (OpenAgenticFramework#597:
#:   "triggers/schedules/webhooks" ask), and what answers it without a person is what waives every
#:   change-risk card, no more (OpenAgenticFramework#657): the workspace's *Act without asking*
#:   (OpenAgenticFramework#572) on one of its ``targets``, and a change conversation's *Change and
#:   publish without asking* (OpenAgenticFramework#634) on its own target. A build conversation's
#:   switch and a first build (OpenAgenticFramework#591) never do: they waive no change-risk card of
#:   a published target, and only a published workflow has triggers. M09 answers it at creation,
#:   bound and used once exactly as a person's approval is.
#: * **The card is the platform's** (OpenAgenticFramework#657): M09 hands ``confirms.operation_id``
#:   and ``confirms.request_digest`` to ``approval_view``, which renders the version and the
#:   direction instead of the draft's diff (``triggers_card_diff``) and refuses, at creation, a card
#:   whose digest is not the live version's (``ApprovalViewRequest``).
#: * **Effect:** M08 calls M11's ``set_triggers_enabled_for`` with the current version, the
#:   direction, and ``operation_id`` = this operation under the caller's forwarded credential
#:   (``SetTriggersEnabledForRequest.operation_id``), so M11 admits the assistant's run to the stop
#:   as well as the start it was approved for. **M11 re-reads the live version under the workflow's
#:   lifecycle lock before it writes**, so a publish between M08's check and the write is refused
#:   there; M08 answers M11's ``trigger.target_not_published`` as ``workflow.live_version_changed``
#:   (or ``workflow.not_published``) from a fresh read. Any other M11 refusal is the answer, with
#:   ``version`` in its details. The approval is used by then in every case: a new card is needed.
#:   Idempotent by effect: starting started triggers changes nothing.
#: * **Audit:** ``workflows.triggers.started`` / ``workflows.triggers.stopped`` with the version.
START_TRIGGERS_OPERATION = "startWorkflowTriggers"
STOP_TRIGGERS_OPERATION = "stopWorkflowTriggers"
TRIGGERS_OPERATIONS: frozenset[str] = frozenset({START_TRIGGERS_OPERATION, STOP_TRIGGERS_OPERATION})


class WorkflowTriggersRequest(BaseModel):
    """``startWorkflowTriggers`` / ``stopWorkflowTriggers``' body (OpenAgenticFramework#656).

    ``version``: the published version whose triggers change; it must be the current one."""

    model_config = _MODEL

    version: int = Field(ge=1)
    approved_action_id: str | None = Field(default=None, min_length=1)


def triggers_request_digest(version: int) -> str:
    """The ``request_digest`` that binds a start/stop approval to one published version: the
    request's digested part, ``{"version": version}``, as ``oaf_kernel.undo.body_digest``."""
    from oaf_kernel.undo import body_digest

    return body_digest({"version": version})


def triggers_card_diff(operation_id: str, version: int) -> list[DiffEntry]:
    """What ``approval_view`` renders for a start/stop card (OpenAgenticFramework#657): the live
    version whose triggers change and the direction, and nothing of the draft."""
    enabled = operation_id == START_TRIGGERS_OPERATION
    return [
        DiffEntry(
            target="setting",
            id="triggers",
            change="changed",
            after={"version": version, "enabled": enabled},
        )
    ]


class WorkflowTriggersState(BaseModel):
    """The answer of either: the live version and how many of its triggers are on."""

    model_config = _MODEL

    workflow_id: str = Field(min_length=1)
    version: int = Field(ge=1)
    enabled: bool
    on: int = Field(ge=0)


class ClassifyChangeRequest(BaseModel):
    """``classify_change`` (amended 2026-11-27, OpenAgenticFramework#597)."""

    model_config = _MODEL

    workflow_id: str = Field(min_length=1)
    operation_id: str = Field(min_length=1)
    body: dict[str, Any] = Field(default_factory=dict)


class ClassifyChangeResponse(BaseModel):
    model_config = _MODEL

    change: ChangeClass


class GetFrozenRequest(BaseModel):
    model_config = _MODEL

    ref: WorkflowVersionRef


class GetFrozenResponse(BaseModel):
    model_config = _MODEL

    frozen: FrozenWorkflow


class GetTestSnapshotRequest(BaseModel):
    model_config = _MODEL

    snapshot_id: str = Field(min_length=1)


class GetTestSnapshotResponse(BaseModel):
    model_config = _MODEL

    frozen: FrozenWorkflow


class ApprovalViewRequest(BaseModel):
    """The draft M09 renders for an ``assistant_change`` (R26), and what the request being served
    admits it (oaf-kernel#228).

    ``operation_id`` is the public operationId the caller is serving and ``confirmed_target`` the
    one target that pending action's ``confirms`` names -- the two values M1 needs to admit the
    read at all when the caller is the assistant's run: the operation (``CURRENT_OPERATION``) and
    the binding the owning module resolved (``confirmed_target``, ``CURRENT_BOUND_TARGETS``). M09
    creates the pending action in ``oaf-orchestrator`` and reaches this operation over the internal
    listener, where a ``ContextVar`` set in ``oaf-api`` is gone, so it sends both and the handler
    enters ``serving_confirmed_read`` around the read.

    Both are optional and additive within this major (ADR 0021 point 8), like
    ``AuthorizeRequest.operation_id`` (oaf-kernel#212): a caller on an earlier kernel sends
    neither. Neither is a tenant, a subject or a permission, and neither widens anything -- the
    forwarded credential still decides, and a caller that names a target the confirmation does not
    confirm is refused on that target (``auth.forbidden``). A caller that sends neither leaves M1
    with no operation and no binding, so a ``run (on-behalf-of)`` is refused and a person's
    ``session`` or ``api_key`` is decided exactly as before.

    **A gap in the contract text.** Section 2's row gives ``approval_view(workflow_id, revision)``;
    the two fields are declared here and the glue repository's row needs the same amendment.
    """

    model_config = _MODEL

    workflow_id: str = Field(min_length=1)
    revision: int = Field(ge=1)
    operation_id: str | None = Field(default=None, min_length=1)
    confirmed_target: TargetRef | None = None
    #: ``confirms.operation_id`` and ``confirms.request_digest``, sent by M09 only for one of
    #: ``TRIGGERS_OPERATIONS`` (OpenAgenticFramework#657). The view is then the trigger card's
    #: (``triggers_card_diff``), and ``pending_action.changed_since_approval`` unless the workflow
    #: is published and the digest is its live version's. Any other operation is
    #: ``request.validation``. Left out of the dump when absent: a listener on an earlier kernel
    #: forbids the keys.
    confirmed_operation_id: str | None = Field(default=None, min_length=1)
    request_digest: str | None = Field(default=None, min_length=1)

    @model_serializer(mode="wrap")
    def _no_absent_card(self, handler: SerializerFunctionWrapHandler) -> dict[str, Any]:
        data: dict[str, Any] = handler(self)
        for key in ("confirmed_operation_id", "request_digest"):
            if data.get(key) is None:
                data.pop(key, None)
        return data


class ApprovalViewResponse(BaseModel):
    model_config = _MODEL

    view: ApprovalView


#: The one ``operation_id`` ``current_published`` and ``trigger_nodes`` accept
#: (OpenAgenticFramework#562): the publish whose follow M11 is serving.
FOLLOW_OPERATION = "publishWorkflow"

#: The ``operation_id`` values ``current_published`` and ``trigger_nodes`` accept: the publish
#: whose follow M11 is serving, and the two trigger operations (OpenAgenticFramework#656), which M11
#: serves the same way. Each checks ``workflow.publish`` on the workflow, inside
#: ``serving_operation`` of the value sent.
FOLLOW_OPERATIONS: frozenset[str] = frozenset({FOLLOW_OPERATION}) | TRIGGERS_OPERATIONS


class CurrentPublishedRequest(BaseModel):
    """The live version of a workflow, and what the request being served admits it
    (OpenAgenticFramework#562).

    ``operation_id`` is the public operationId the caller is serving. M11 sends
    ``FOLLOW_OPERATION`` from inside ``set_triggers_enabled_for(enabled=True)``, which a workflow's
    ``publishWorkflow`` calls after its commit under the publisher's forwarded credential: for the
    assistant's ``run (on-behalf-of)`` that credential is admitted by M1 only while it serves one of
    its ``allowed_operations`` (R12), and a ``ContextVar`` set in ``oaf-api`` does not cross into
    ``oaf-triggers``. With it, the handler checks ``workflow.publish`` on the workflow named -- the
    action ``publishWorkflow`` checks -- inside ``serving_operation(FOLLOW_OPERATION)``, instead of
    ``workflow.read``: whoever may publish a workflow may read its live version. For a person that
    widens nothing (``editor`` above ``viewer``); for the run, M1 still requires the operation in
    its recorded list and the user's standing now. ``startWorkflowTriggers`` and
    ``stopWorkflowTriggers`` are admitted on the same terms (``FOLLOW_OPERATIONS``). Any other
    value is refused ``auth.forbidden``.

    Optional and additive within this major (ADR 0021 point 8), like
    ``AuthorizeRequest.operation_id`` (oaf-kernel#212): a caller that sends none is decided exactly
    as before.
    """

    model_config = _MODEL

    workflow_id: str = Field(min_length=1)
    operation_id: str | None = Field(default=None, min_length=1)


class CurrentPublishedResponse(BaseModel):
    model_config = _MODEL

    ref: WorkflowVersionRef


class TriggerNodesRequest(BaseModel):
    """A version's M11 trigger nodes. ``operation_id`` as ``CurrentPublishedRequest``'s: only
    ``FOLLOW_OPERATIONS``, each of which checks ``workflow.publish`` on the workflow instead of
    ``workflow.read`` (OpenAgenticFramework#562) and answers only for the live version: under it a
    version other than the workflow's current published one is ``workflow.version_not_found``, and
    a ``job`` credential is refused."""

    model_config = _MODEL

    ref: WorkflowVersionRef
    operation_id: str | None = Field(default=None, min_length=1)


class TriggerNodesResponse(BaseModel):
    model_config = _MODEL

    nodes: list[TriggerNodeSpec]


@contract(module="m08", major=1)
class WorkflowsInternalV1(Protocol):
    """M08's internal listener: the five section 2 reads another service makes. None is mutating
    and none returns a secret: a frozen graph names connections by id and never holds a
    credential. Each row's errors are section 2's table, then ``auth.forbidden``."""

    @operation(
        callers=frozenset({"orchestrator"}),
        kinds=frozenset({"run", "job", "session", "api_key", "delegation"}),
        mutating=False,
        errors=("workflow.version_not_found", "auth.forbidden"),
        max_body_bytes=DEFAULT_MAX_BODY_BYTES,
        returns_secret=False,
    )
    async def get_frozen(self, request: GetFrozenRequest) -> GetFrozenResponse:
        """A published version; under a run credential, a pinned child only (P4S-9), and under a
        ``job`` credential the one version that firing's trigger pins (oaf-kernel#218)."""
        ...

    @operation(
        callers=frozenset({"orchestrator"}),
        kinds=frozenset({"run", "session", "api_key"}),
        mutating=False,
        errors=("workflow.snapshot_not_found", "auth.forbidden"),
        max_body_bytes=DEFAULT_MAX_BODY_BYTES,
        returns_secret=False,
    )
    async def get_test_snapshot(self, request: GetTestSnapshotRequest) -> GetTestSnapshotResponse:
        """The snapshot a test run executes; under a run credential, its own test run's only."""
        ...

    @operation(
        callers=frozenset({"orchestrator"}),
        kinds=frozenset({"run", "session", "api_key"}),
        mutating=False,
        errors=("workflow.not_found", "pending_action.changed_since_approval", "auth.forbidden"),
        max_body_bytes=DEFAULT_MAX_BODY_BYTES,
        returns_secret=False,
    )
    async def approval_view(self, request: ApprovalViewRequest) -> ApprovalViewResponse:
        """R26, inside M09's ``createPendingAction``; a run credential only on behalf of a user.

        The handler serves the read inside ``serving_confirmed_read(request.operation_id,
        request.confirmed_target)`` (oaf-kernel#228), so that M1 decides this ``workflow.read``
        as the named secondary read of the operation being served, bound to the one target the
        confirmation confirms. A confirmed target that is not a workflow is this module's refusal
        (``auth.forbidden``): the kind of the target decides which of the two modules renders the
        draft (M09 section 3).
        """
        ...

    @operation(
        callers=frozenset({"orchestrator", "triggers"}),
        kinds=frozenset({"run", "job", "session", "api_key", "delegation"}),
        mutating=False,
        errors=("workflow.not_found", "workflow.not_published", "auth.forbidden"),
        max_body_bytes=DEFAULT_MAX_BODY_BYTES,
        returns_secret=False,
    )
    async def current_published(self, request: CurrentPublishedRequest) -> CurrentPublishedResponse:
        """The live version; ``job`` because a trigger firing is a job (R6)."""
        ...

    @operation(
        callers=frozenset({"orchestrator", "triggers"}),
        kinds=frozenset({"run", "job", "session", "api_key", "delegation"}),
        mutating=False,
        errors=("workflow.version_not_found", "auth.forbidden"),
        max_body_bytes=DEFAULT_MAX_BODY_BYTES,
        returns_secret=False,
    )
    async def trigger_nodes(self, request: TriggerNodesRequest) -> TriggerNodesResponse:
        """A version's M11 trigger nodes, read inside ``set_triggers_enabled_for``."""
        ...

    # Amended 2026-11-27, OpenAgenticFramework#597: M9's gate, as M06's ``classify_change``.
    @operation(
        callers=frozenset({"orchestrator"}),
        kinds=frozenset({"run"}),
        mutating=False,
        errors=("workflow.not_found",),
        max_body_bytes=DEFAULT_MAX_BODY_BYTES,
        returns_secret=False,
    )
    async def classify_change(self, request: ClassifyChangeRequest) -> ClassifyChangeResponse:
        """A proposed ``updateWorkflowDraft``'s changed elements against the current draft, each
        classified by M09's ``CHANGE_RISK``, and whether the workflow has ever been published."""
        ...
