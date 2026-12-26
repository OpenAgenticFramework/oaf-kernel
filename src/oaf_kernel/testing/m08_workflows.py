# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""The M08 suite: ``M08WorkflowsSuite`` (phase 4 Task 0a, oaf-kernel#31).

Section 7 of the glue repository's ``M08-workflows.md``, every name, run against
``FakeWorkflows`` here and against ``oaf-api``'s real module in phase 4 Tasks 1, 1b, 1c, 7b and 7c.
It never names a fake: the harness hands the suite the implementation, through ``M08Harness``'s
steps (``create``, ``edit``, ``lock``, ``publish``, ``stop``, ``copy``, ``delete``, ``as_user``,
``as_assistant``, ``approve_change``, …) and the section 2 protocol (``harness.workflows``).

Three registries say what does not run against the fake today:

- ``REAL_ONLY`` (skipped ``real_only`` against a fake): the HTTP ETag, the vault, M01's real scope,
  the audit table and the database's table policies.
- ``NEEDS_LIBRARY`` (skipped ``needs_library`` until ``oaf_kernel.expressions`` exists, phase 4
  Task 2, then run against every harness): the seven expression names Task 0a lists, and four more
  that evaluate or check an expression to say what they say: ``test_publish_refuses_expression_
  that_no_longer_checks``, ``test_preview_rate_limited_per_user``, ``test_preview_result_capped``
  and ``test_check_reports_field_missing_against_sample_shape``.
- ``DEFERRED``: ``test_replace_template_owned_conflicts_after_buyer_edit``, phase 5
  (``WorkflowTemplates``).

**Spellings.** A graph is built with ``graph(nodes, edges)``: a node is ``"<slug>:<id>"`` (version
1, the kind's default mode and the settings of ``DEFAULT_SETTINGS``) or a ``Node``; an edge is
``(from, to)`` on the ``main`` ports, or ``(from, from_port, to, to_port)``. A test on a named node
asserts on ``{"items": [...]}``, so its paths start at ``items``.
"""

import asyncio
from collections.abc import Awaitable, Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import Any, Protocol

from oaf_kernel.context import TenantContext
from oaf_kernel.contracts.m01_identity import TargetRef
from oaf_kernel.contracts.m06_agents import AgentEngineSettings, PlatformRelease
from oaf_kernel.contracts.m07_engines import EngineDescriptor, validate_settings
from oaf_kernel.contracts.m08_workflows import (
    ERROR_CODES,
    FOLLOW_OPERATION,
    ApprovalView,
    ApprovalViewRequest,
    CurrentPublishedRequest,
    Edge,
    FrozenWorkflow,
    GraphProblem,
    LastTest,
    Node,
    NodeKindRef,
    Position,
    TriggerNodesRequest,
    WorkflowGraph,
    WorkflowSettings,
    WorkflowsInternalV1,
    WorkflowVersionRef,
)
from oaf_kernel.contracts.m09_orchestrator import DefinitionRef
from oaf_kernel.contracts.m11_triggers import TriggerTarget
from oaf_kernel.db import bind_credential
from oaf_kernel.errors import ApiError, load_messages
from oaf_kernel.providers.types import ModelCapabilities, ModelInfo
from oaf_kernel.testformat import Contains, ExactFields, TestCase
from oaf_kernel.testing.harness import (
    NEEDS_LIBRARY,
    REAL_ONLY,
    ContractHarness,
    ContractSuite,
    Role,
    defer,
    register_suite,
)
from oaf_kernel.workflows.node_kinds import CATALOGUE_V1

__all__ = [
    "CONFIRMATION_READ_NAMES",
    "DEFAULT_SETTINGS",
    "DEFERRED",
    "GRAPH_REASON_TEXTS",
    "NEEDS_LIBRARY_NAMES",
    "REAL_ONLY_NAMES",
    "SECTION_5",
    "V1_SLUGS",
    "M08ConfirmationReadHarness",
    "M08ConfirmationReadSuite",
    "M08Harness",
    "WorkflowState",
    "M08WorkflowsSuite",
    "Outcome",
    "graph",
    "node",
]

DEFERRED: dict[str, int] = {"test_replace_template_owned_conflicts_after_buyer_edit": 5}
defer(DEFERRED, __name__)

REAL_ONLY_NAMES: frozenset[str] = frozenset(
    {
        "test_job_credential_admitted_only_on_listed_tables",
        "test_every_change_is_audited",
        "test_conditional_get_returns_304_when_unchanged",
        "test_export_for_tenant_contains_no_secret",
        "test_assistant_run_credential_admitted_only_for_allowed_operations",
    }
)
REAL_ONLY["M08WorkflowsSuite"] = REAL_ONLY_NAMES

NEEDS_LIBRARY_NAMES: frozenset[str] = frozenset(
    {
        "test_expression_golden_set_passes",
        "test_missing_field_is_error_not_null",
        "test_text_holes_render_every_json_type",
        "test_mixed_int_double_arithmetic",
        "test_expression_bounds_are_node_errors",
        "test_preview_uses_same_library_and_bounds_as_m09",
        "test_publish_records_expression_language_version",
        "test_publish_refuses_expression_that_no_longer_checks",
        "test_preview_rate_limited_per_user",
        "test_preview_result_capped",
        "test_check_reports_field_missing_against_sample_shape",
    }
)
NEEDS_LIBRARY["M08WorkflowsSuite"] = NEEDS_LIBRARY_NAMES

#: P4S-1 (README C92): exactly these thirty slugs, each version 1.
V1_SLUGS: frozenset[str] = frozenset(
    {
        *(
            f"trigger.{n}"
            for n in ("manual", "webhook", "schedule", "watcher", "email", "api", "workflow")
        ),
        "agent.published",
        "agent.quick",
        *(
            f"logic.{n}"
            for n in ("if", "switch", "loop", "merge", "wait", "subworkflow", "stop_error")
        ),
        *(f"data.{n}" for n in ("set", "map", "filter", "sort", "aggregate", "code")),
        "tool.call",
        "human.approval",
        "human.form",
        *(
            f"output.{n}"
            for n in ("respond_webhook", "webhook", "write_file", "artifact", "message")
        ),
    }
)

#: Section 5, typed from the contract: ``code -> (status, en, es)``.
SECTION_5: dict[str, tuple[int, str, str]] = {
    "workflow.not_found": (404, "Workflow not found.", "No se encontró el flujo de trabajo."),
    "workflow.version_not_found": (
        404,
        "That version of the workflow does not exist.",
        "Esa versión del flujo de trabajo no existe.",
    ),
    "workflow.not_published": (
        409,
        "This workflow is not published.",
        "Este flujo de trabajo no está publicado.",
    ),
    "workflow.published_read_only": (
        409,
        "A published workflow cannot be edited. Stop it or make a copy first.",
        "Un flujo de trabajo publicado no se puede editar. Detenlo o haz una copia primero.",
    ),
    "workflow.change_needs_approval": (
        409,
        "This change needs a person's approval first.",
        "Este cambio necesita primero la aprobación de una persona.",
    ),
    "workflow.migration_refused": (
        409,
        "This workflow cannot move to that release: something it uses is missing there.",
        "Este flujo de trabajo no puede pasar a esa versión: falta algo que usa.",
    ),
    "workflow.live_version_changed": (
        409,
        "The live version changed since this was asked for. Look at the new version and ask again.",
        "La versión publicada cambió desde que se pidió esto. "
        "Revisa la nueva versión y vuelve a pedirlo.",
    ),
    "workflow.locked": (
        409,
        "Someone else is editing this workflow.",
        "Otra persona está editando este flujo de trabajo.",
    ),
    "workflow.lock_not_held": (
        409,
        "Open the workflow for editing first.",
        "Primero abre el flujo de trabajo para editarlo.",
    ),
    "workflow.stale_draft": (
        412,
        "The workflow changed since you opened it. Reload it.",
        "El flujo de trabajo cambió desde que lo abriste. Vuelve a cargarlo.",
    ),
    "workflow.referenced": (
        409,
        "This workflow is used by published work and cannot be deleted.",
        "Este flujo de trabajo lo usa trabajo publicado y no se puede eliminar.",
    ),
    "workflow.tests_failed": (
        409,
        "The workflow's tests failed, so it was not published.",
        "Las pruebas del flujo de trabajo fallaron, así que no se publicó.",
    ),
    "workflow.graph_invalid": (
        400,
        "The workflow has a problem that stops it from running.",
        "El flujo de trabajo tiene un problema que impide ejecutarlo.",
    ),
    "workflow.duplicate_respond_node": (
        409,
        'Only one "respond to webhook" node may answer the same path.',
        'Solo un nodo "responder al webhook" puede responder a la misma ruta.',
    ),
    "workflow.reference_not_published": (
        409,
        "An agent or workflow this workflow uses is not published.",
        "Un agente o flujo de trabajo que usa este flujo no está publicado.",
    ),
    "workflow.node_kind_not_found": (
        400,
        "Unknown node kind or version.",
        "Tipo o versión de nodo desconocidos.",
    ),
    "workflow.quick_agent_invalid": (
        400,
        "A quick agent in this workflow uses a model or setting that is not available.",
        "Un agente rápido de este flujo usa un modelo o ajuste que no está disponible.",
    ),
    "workflow.run_data_not_kept": (
        409,
        "That run kept only its summary, so its data cannot be used.",
        "Esa ejecución solo guardó su resumen, así que sus datos no se pueden usar.",
    ),
    "workflow.allowed_host_invalid": (
        400,
        "An allowed host must be a public address or name, not a private or platform one.",
        "Un host permitido debe ser una dirección o nombre público, no uno privado ni de la "
        "plataforma.",
    ),
    "workflow.confirmation_required": (
        403,
        "A person must confirm this before the assistant can do it.",
        "Una persona debe confirmar esto antes de que el asistente pueda hacerlo.",
    ),
    "workflow.template_conflict": (
        409,
        "This workflow was edited in this workspace, so the template update cannot replace it.",
        "Este flujo de trabajo se editó en este espacio de trabajo, así que la actualización de "
        "la plantilla no puede reemplazarlo.",
    ),
    # 2026-11-28, OpenAgenticFramework#612.
    "workflow.trigger_sample_failed": (
        502,
        "Could not fetch a sample from the trigger.",
        "No se pudo obtener una muestra del disparador.",
    ),
    "workflow.test_input_required": (
        422,
        "This test needs an input: give a sample.",
        "Esta prueba necesita una entrada: proporciona una muestra.",
    ),
    # 2026-11-28, OpenAgenticFramework#628.
    "workflow.test_not_passed": (
        409,
        "This workflow's latest test did not pass, so it was not published. Test it, or give a "
        "reason to publish anyway.",
        "La última prueba de este flujo de trabajo no pasó, así que no se publicó. Pruébalo, o da "
        "un motivo para publicarlo de todos modos.",
    ),
    "workflow.build_target_exists": (
        409,
        "This conversation already created a workflow. Keep building that one, or start a new "
        "conversation for another.",
        "Esta conversación ya creó un flujo de trabajo. Sigue construyendo ese, o empieza una "
        "conversación nueva para otro.",
    ),
    "workflow.snapshot_not_found": (
        404,
        "That test snapshot of the workflow does not exist.",
        "Esa instantánea de prueba del flujo de trabajo no existe.",
    ),
    "workflow_test.not_found": (404, "Test not found.", "No se encontró la prueba."),
    "sample.not_found": (404, "Pinned sample not found.", "No se encontró la muestra fijada."),
    "expression.syntax": (
        400,
        "The expression has a mistake at the marked position.",
        "La expresión tiene un error en la posición marcada.",
    ),
    "expression.field_missing": (
        400,
        "A field the expression reads is missing from the item.",
        "Falta en el elemento un campo que la expresión lee.",
    ),
    "expression.limit_exceeded": (
        400,
        "The expression is too large or took too long.",
        "La expresión es demasiado grande o tardó demasiado.",
    ),
    "expression.type_mismatch": (
        400,
        "The expression combines values of types that don't fit together.",
        "La expresión combina valores de tipos que no encajan.",
    ),
    "expression.preview_rate_limited": (
        429,
        "Too many previews. Wait a moment.",
        "Demasiadas vistas previas. Espera un momento.",
    ),
}

#: Section 5 *Graph reasons*: ``key -> (en, es)``.
GRAPH_REASON_TEXTS: dict[str, tuple[str, str]] = {
    "graph.duplicate_node_id": (
        "Two steps have the same name.",
        "Dos pasos tienen el mismo nombre.",
    ),
    "graph.unknown_node_kind": (
        "This step's kind is not installed.",
        "El tipo de este paso no está instalado.",
    ),
    "graph.settings_invalid": (
        "This step's settings are not complete or not valid.",
        "La configuración de este paso no está completa o no es válida.",
    ),
    "graph.no_entry_trigger": (
        "The workflow needs a trigger to start it.",
        "El flujo de trabajo necesita un disparador que lo inicie.",
    ),
    "graph.trigger_has_input": (
        "A trigger cannot receive a connection.",
        "Un disparador no puede recibir una conexión.",
    ),
    "graph.port_not_found": (
        "This connection points to a step or port that does not exist.",
        "Esta conexión apunta a un paso o puerto que no existe.",
    ),
    "graph.cycle_outside_loop": (
        "Steps can only repeat inside a loop.",
        "Los pasos solo pueden repetirse dentro de un bucle.",
    ),
    "graph.respond_paths_conflict": (
        'Two "respond to webhook" steps are on the same path.',
        'Hay dos pasos "responder al webhook" en el mismo camino.',
    ),
    "graph.deadline_outcome_not_allowed": (
        "When the deadline passes, a request can only be rejected or fail the run.",
        "Al vencer el plazo, una solicitud solo puede rechazarse o hacer fallar la ejecución.",
    ),
    "graph.expression_invalid": (
        "An expression in this step has a problem.",
        "Una expresión de este paso tiene un problema.",
    ),
    "graph.agent_task_missing": (
        'An agent step needs its message: map it into "task" on the connection that leads '
        'to it. For an agent with input fields, map one field named "input" to a map of '
        'them instead, for example input = {"title": item.title, "summary": '
        "item.summary}.",
        'Un paso de agente necesita su mensaje: asígnalo a "task" en la conexión que '
        "llega a él. Para un agente con campos de entrada, asigna en su lugar un solo "
        'campo llamado "input" a un mapa con ellos, por ejemplo input = {"title": '
        'item.title, "summary": item.summary}.',
    ),
    "graph.agent_input_missing": (
        "This agent has input fields: on the connection into it, map one field named "
        '"input" to a map of them, for example input = {"title": item.title, "summary": '
        'item.summary}, and no "task".',
        "Este agente tiene campos de entrada: en la conexión que entra a él, asigna un "
        'solo campo llamado "input" a un mapa con ellos, por ejemplo input = {"title": '
        'item.title, "summary": item.summary}, y ningún "task".',
    ),
    "graph.node_unreachable": (
        "This step is not connected to a trigger, so it never runs. Connect it to the step "
        "before it.",
        "Este paso no está conectado a un disparador, así que nunca se ejecuta. Conéctalo al "
        "paso anterior.",
    ),
}

#: Settings that satisfy each kind's schema, for the kinds the suite builds. A test overrides any
#: of them; the ids an agent, sub-workflow or tool node needs are given by the test.
DEFAULT_SETTINGS: dict[str, dict[str, Any]] = {
    "trigger.manual": {},
    "trigger.webhook": {},
    "trigger.schedule": {"time_zone": "UTC", "every_minutes": 5},
    "trigger.api": {},
    "trigger.workflow": {},
    "agent.published": {"agent_id": "agt_unset"},
    "logic.if": {"condition": "item.vip == true"},
    "logic.switch": {"cases": ["item.n > 1"]},
    "logic.loop": {},
    "logic.merge": {"inputs": 2},
    "logic.wait": {"for_s": 60},
    "logic.subworkflow": {"workflow_id": "wf_unset"},
    "logic.stop_error": {"message": "stopped"},
    "data.set": {"fields": {"fields": {"seen": "true"}}},
    "data.map": {"fields": {"fields": {"out": "item.x"}}},
    "data.filter": {"keep": "item.keep"},
    "data.code": {"source": "def run(item):\n    return item\n"},
    "tool.call": {"tool": {"tool_id": "http.request", "schema_version": 1}, "args": {"fields": {}}},
    "human.approval": {"subject": "Approve?", "deadline_s": 3600, "deadline_outcome": "reject"},
    "output.respond_webhook": {"status": 200},
    "output.webhook": {"connection_id": "conn_unset", "path": "/hook"},
}


def node(spec: str | Node, **settings: Any) -> Node:
    """A node from ``"<slug>:<id>"``: version 1, the kind's default mode, ``DEFAULT_SETTINGS``
    overridden by ``settings``."""
    if isinstance(spec, Node):
        return spec
    slug, node_id = spec.split(":", 1)
    kind = CATALOGUE_V1.get(slug, 1)
    mode = kind.default_mode if kind is not None else "per_item"
    return Node(
        id=node_id,
        kind=NodeKindRef(slug=slug, version=1),
        settings={**DEFAULT_SETTINGS.get(slug, {}), **settings},
        position=Position(x=0, y=0),
        mode=mode,
    )


def graph(
    nodes: Iterable[str | Node],
    edges: Iterable[tuple[str, str] | tuple[str, str, str, str] | Edge] = (),
) -> WorkflowGraph:
    built: list[Edge] = []
    for e in edges:
        if isinstance(e, Edge):
            built.append(e)
        elif len(e) == 2:
            built.append(Edge(from_node=e[0], from_port="main", to_node=e[1], to_port="main"))
        else:
            a, ap, b, bp = e
            built.append(Edge(from_node=a, from_port=ap, to_node=b, to_port=bp))
    return WorkflowGraph(nodes=[node(n) for n in nodes], edges=built)


@dataclass(frozen=True)
class Outcome:
    """What one harness step answered: an error code and its details, or what it produced."""

    error_code: str | None = None
    details: Mapping[str, Any] = field(default_factory=dict)
    workflow_id: str | None = None
    version: WorkflowVersionRef | None = None
    problems: Sequence[GraphProblem] = ()
    value: Any = None


@dataclass(frozen=True)
class WorkflowState:
    """What ``getWorkflow`` says about a workflow's versions (OpenAgenticFramework#597)."""

    current_version: int | None
    first_published_at: datetime | None
    unpublished_changes: bool
    # OpenAgenticFramework#628: ``Workflow.last_test``, the current draft's latest completed test.
    last_test: LastTest | None = None


class M08Harness(ContractHarness, Protocol):
    """What ``M08WorkflowsSuite`` needs from an implementation of M08.

    **Acting.** Every step acts as the harness's current caller: a builder of ``tenant`` named
    ``usr_default`` unless ``as_user`` or ``as_assistant`` returned a harness acting as someone
    else. User names are labels the harness maps to real users, the same one every time. Steps
    answer an ``Outcome`` and never raise for a refusal the contract lists.
    """

    workflows: Any  # WorkflowDefinitions
    tenant: str
    #: M09's item-reference threshold for this harness's runs, in bytes (P4S-17).
    item_reference_threshold_bytes: int
    planted_secret: str

    def as_user(self, user: str, role: Role = "builder") -> "M08Harness": ...

    def as_assistant(
        self,
        user: str,
        allowed_operations: Iterable[str] | None = None,
        *,
        build_mode: str | None = None,
    ) -> "M08Harness":
        """The meta assistant acting for ``user`` (R12, R20): one assistant run per user. With
        ``build_mode`` (``"build_agent"`` / ``"build_workflow"``) the run is a conversation's in
        that mode, as M15's ``build_mode`` answers it (OpenAgenticFramework#628); a distinct run
        per mode."""
        ...

    async def caller(self) -> TenantContext: ...

    # --- the world the workflows refer to ----------------------------------------------------

    async def published_agent(self) -> str:
        """A new agent published at version 1 in ``tenant``."""
        ...

    async def publish_agent_version(self, agent_id: str) -> int:
        """A newer published version of ``agent_id``; its number."""
        ...

    async def default_model(self) -> dict[str, str]:
        """A ``ModelRef`` as JSON (``provider_id``, ``model_name``) of a model the tenant has,
        which the minimal engine accepts with no settings."""
        ...

    async def add_minimal_engine(self, version: str, supported_settings: Iterable[str]) -> None:
        """The release ships the ``minimal`` engine at ``version``, newer than any it shipped
        before, supporting exactly ``supported_settings`` and the default model's provider
        protocol (P4S-39: what ``M07.list_engines()`` reports from then on)."""
        ...

    async def minimal_engine(self, version: str) -> EngineDescriptor:
        """The release's ``minimal`` descriptor at ``version`` (``M07.get_engine``)."""
        ...

    async def quick_agent_run(self, ref: DefinitionRef) -> TenantContext:
        """The run credential of a claimed quick-agent child run of ``ref`` (kind
        ``quick_agent``), its scope recorded as M9 records it (P4S-39): ``version_ref`` is the
        parent workflow version ``workflow:<id>:<version>`` (or ``workflow:<id>:<test snapshot
        id>``), and ``child_refs`` are empty -- it does not inherit the parent run's."""
        ...

    async def add_tool(
        self, tool_id: str, schema_version: int, *, connection_kind: str | None = None
    ) -> None:
        """The catalogue gains that tool at that schema version.

        ``connection_kind`` (2026-11-29, OpenAgenticFramework#671): the tool declares it needs a
        connection of that kind, as ``M05.ToolDescriptor.connection_kind`` does. ``None``, the
        default, is a tool that declares none -- which for ``http.get`` and ``http.request`` means
        it takes any HTTP kind or no connection, and for every other tool means it takes none.
        """
        ...

    async def add_connection(
        self,
        *,
        created_by: str | None = None,
        enters_box: bool = False,
        kind: str = "http_bearer",
    ) -> str:
        """A connection holding ``planted_secret``, usable only by its creator (default: the
        caller).

        ``kind`` (2026-11-29, OpenAgenticFramework#671) is its connection kind, because a
        connection now has to fit the tool of the node that names it. The default is
        ``http_bearer``, one of the HTTP kinds a platform ``http.get`` or ``http.request`` takes,
        so a connection planted without a kind fits the tool the default ``tool.call`` settings
        name. ``enters_box`` needs a kind that may enter the box, which no HTTP kind may: an
        installation refuses ``enters_box`` for a kind that can be brokered or minted.
        """
        ...

    async def add_node_kind_version(self, slug: str, version: int) -> None:
        """The installed catalogue gains ``slug`` at ``version`` (an upgrade)."""
        ...

    # --- steps --------------------------------------------------------------------------------

    async def create(
        self,
        g: WorkflowGraph,
        *,
        name: str = "wf",
        settings: WorkflowSettings | None = None,
    ) -> Outcome:
        """``createWorkflow``; ``workflow_id`` and ``problems``. The caller holds the lock."""
        ...

    async def edit(
        self,
        wf: str,
        *,
        g: WorkflowGraph | None = None,
        settings: WorkflowSettings | None = None,
        name: str | None = None,
        if_match: int | None = None,
    ) -> Outcome:
        """``updateWorkflowDraft``; ``if_match`` defaults to the current revision."""
        ...

    async def revision(self, wf: str) -> int:
        """The draft revision: an integer counter (as M09's ``ConfirmedCall.revision``)."""
        ...

    async def lock(self, wf: str) -> Outcome: ...

    async def share(self, wf: str, user: str) -> None:
        """A team share of ``wf`` with ``user`` for read, edit and publish."""
        ...

    async def publish(
        self,
        wf: str,
        *,
        override_reason: str | None = None,
        approved_action_id: str | None = None,
        tested: bool = True,
    ) -> Outcome:
        """``publishWorkflow`` at the current revision; ``version`` on success. With ``tested``
        (the default) the harness first plants a passing completed test of the current draft
        (``plant_test_run``), so a publish that is not about step 10b passes it
        (OpenAgenticFramework#628); the gate's own tests pass ``tested=False``."""
        ...

    async def plant_test_run(self, wf: str, *, passed: bool = True, no_output: bool = False) -> str:
        """A completed test run of ``wf``'s current draft, ``passed`` or failed, as the
        ``run.run.*`` job would have finished it (OpenAgenticFramework#628). The run id.
        ``no_output``: a run that succeeded without running an output step (#649)."""
        ...

    async def stop(self, wf: str, *, cancel_running: bool = False) -> Outcome: ...

    async def copy(self, wf: str) -> Outcome: ...

    async def delete(self, wf: str) -> Outcome: ...

    async def draft(self, wf: str) -> WorkflowGraph: ...

    async def versions(self, wf: str) -> list[int]:
        """Every version number the workflow has."""
        ...

    async def newer_versions(self, wf: str) -> Mapping[str, Sequence[Any]]:
        """``getWorkflowNewerVersions``: ``agents``, ``workflows``, ``tools``, ``node_kinds``."""
        ...

    async def add_test(
        self,
        wf: str,
        case: TestCase,
        *,
        node_id: str | None = None,
        output: Mapping[str, Any] | None = None,
        node_items: Mapping[str, list[dict[str, Any]]] | None = None,
    ) -> str:
        """A workflow test, and what the workflow produces for its input."""
        ...

    async def approve_change(self, wf: str, operation_id: str) -> str:
        """As the acting assistant: an approved ``assistant_change`` for ``operation_id`` on
        ``wf`` at its current revision. The id."""
        ...

    async def approval_used(self, action_id: str) -> bool: ...

    async def start_test_run(
        self, wf: str, input: dict[str, Any], *, approved_action_id: str | None = None
    ) -> Outcome:
        """``startWorkflowTestRun``; ``value`` is ``(run_id, test_snapshot_id)``."""
        ...

    async def run_tests(self, wf: str) -> Outcome:
        """``runWorkflowTests``; ``value`` is ``(test_snapshot_id, run_ids)``."""
        ...

    async def finish_test_run(
        self,
        run_id: str,
        *,
        output: Mapping[str, Any] | None = None,
        node_items: Mapping[str, list[dict[str, Any]]] | None = None,
        writer: str = "job",
        event: str = "run.run.succeeded",
    ) -> Outcome:
        """The run ends ``succeeded`` (or as ``event`` says: ``run.run.failed``,
        ``run.run.cancelled``, ``run.run.timed_out``); that event is consumed by M08 with a
        credential of kind ``writer`` (the platform's own path uses ``job``)."""
        ...

    async def node_kind(self, slug: str, version: int = 1) -> Mapping[str, Any]:
        """That kind's ``listNodeKinds`` entry, as JSON (OpenAgenticFramework#628)."""
        ...

    async def recipes(self, q: str, limit: int | None = None) -> Outcome:
        """``listRecipes`` with ``q`` (and ``limit`` when given), as the ``session`` credential;
        ``value`` is the answer as JSON (OpenAgenticFramework#743)."""
        ...

    async def version_override_reason(self, wf: str, version: int) -> str | None:
        """``WorkflowVersion.override_reason`` of that version (OpenAgenticFramework#628)."""
        ...

    async def publish_interleaved(
        self, wf: str, action: Callable[[], Awaitable[Any]], *, at: str
    ) -> Outcome:
        """``publishWorkflow`` (as ``publish(wf, tested=False)``) with ``action`` run on another
        connection while it is in progress (OpenAgenticFramework#628): ``at="before_lock"``
        between its first step-10b check and step 11's draft row lock, committed before step 11
        reads; ``at="under_lock"`` after step 11 has read the deciding test rows ``FOR SHARE``,
        so an ``action`` that finishes one of them waits for the publish to commit."""
        ...

    async def test_results(self, wf: str) -> list[Any]:
        """``listWorkflowTestResults``: objects with ``test_id``, ``passed``, ``test_snapshot_id``
        and ``written_by`` (the credential kind that wrote the row)."""
        ...

    async def test_run_definition(self, run_id: str) -> FrozenWorkflow:
        """Claim the test run again (a resume) and read its snapshot as M9 does."""
        ...

    async def retention_sweep(self, retention: timedelta) -> None:
        """M9's retention sweep with this run retention period."""
        ...

    async def snapshot_exists(self, snapshot_id: str) -> bool: ...

    async def finished_run(
        self,
        wf: str,
        *,
        summary_only: bool,
        node_items: Mapping[str, list[dict[str, Any]]] | None = None,
        input: Mapping[str, Any] | None = None,
    ) -> str:
        """A finished run of ``wf``'s current published version that kept (or did not keep) its
        data, whose nodes produced ``node_items``."""
        ...

    async def other_tenant_run(self) -> str:
        """A finished workflow run, with kept data, in another tenant."""
        ...

    async def firing_job_context(self, pins: TriggerTarget | None) -> TenantContext:
        """A ``job`` credential of ``tenant`` as a **trigger firing** holds one (ruling R6,
        oaf-kernel#218), bound to a new trigger whose row pins ``pins``. ``pins=None`` is a
        ``job`` credential of the tenant bound to no firing at all. Each call is a new trigger
        and a new firing, so two calls are two bindings."""
        ...

    async def pin_sample(self, wf: str, run_id: str, node_id: str) -> Outcome:
        """``pinSampleData``; ``value`` has ``id``, ``items``, ``file_id``, ``item_count``."""
        ...

    async def sample_to_test(self, wf: str, sample_id: str) -> Outcome:
        """``createWorkflowTestFromSample``; ``value`` has ``case`` and ``node_id``."""
        ...

    async def preview(self, body: Mapping[str, Any]) -> Outcome:
        """``previewExpression``; ``value`` is ``{value, type}``; ``details`` carries the 404
        body."""
        ...

    async def check(self, body: Mapping[str, Any]) -> Outcome:
        """``checkExpression``; ``value`` is ``{problems, type}``."""
        ...

    async def upgrade_check(self, release: PlatformRelease) -> Outcome:
        """M17's ``check_upgrade_compatibility``; ``value`` the problems."""
        ...

    async def rescript_test(self, wf: str, test_id: str, output: Mapping[str, Any]) -> None:
        """Change what the workflow produces for an existing test's input, without touching the
        draft (an upstream fix)."""
        ...

    async def upgrade_test_failures(self, wf: str) -> list[str]:
        """The failing test ids the last upgrade check's test runs found for ``wf``."""
        ...

    # --- changing a published workflow (amended 2026-11-27, OpenAgenticFramework#597) ------

    async def trigger_moves(self, wf: str) -> list[tuple[int, bool]]:
        """Every ``M11.set_triggers_enabled_for`` M08 made for ``wf``, in order, as the
        ``(version, enabled)`` it sent."""
        ...

    def delay_next_trigger_move(self) -> asyncio.Event:
        """The next trigger-node move M08 makes waits after its commit, before it re-reads the
        workflow, until the event is set."""
        ...

    async def rollback(self, wf: str, version: int) -> Outcome:
        """``rollbackWorkflow`` as the acting caller."""
        ...

    async def workflow_state(self, wf: str) -> WorkflowState:
        """What ``getWorkflow`` says about the workflow's versions."""
        ...

    async def trigger_toggles(self, wf: str) -> list[bool]:
        """Every ``M11.set_triggers_enabled_for`` M08 made for ``wf``, in order."""
        ...

    async def audit(self, wf: str) -> list[tuple[str, str]]: ...

    async def events(self, wf: str) -> list[tuple[str, dict[str, Any]]]: ...

    async def library(self) -> Any:
        """The expression library the implementation evaluates with (phase 4 Task 2)."""
        ...

    # --- REAL_ONLY ----------------------------------------------------------------------------

    async def get_with_etag(self, wf: str, etag: str | None) -> tuple[int, str]: ...

    async def export_text(self) -> str:
        """M02's owner export of the tenant, as the bytes it writes."""
        ...

    async def tables_job_credential_may_write(self) -> set[str]: ...

    async def audited_actions(self, wf: str) -> set[str]: ...


def _hook(wf_nodes: Iterable[str | Node] = (), edges: Iterable[Any] = ()) -> WorkflowGraph:
    return graph(["trigger.webhook:hook", *wf_nodes], edges)


def _hook_to_agent(agent: str = "agent") -> Edge:
    """The webhook into an agent node, its message mapped into ``task`` (graph reason
    ``agent_task_missing``, OpenAgenticFramework#534)."""
    return Edge.model_validate(
        {
            "from_node": "hook",
            "from_port": "main",
            "to_node": agent,
            "to_port": "main",
            "mapping": {"fields": {"task": "item.question"}},
        }
    )


async def _created(harness: M08Harness, g: WorkflowGraph, **kw: Any) -> str:
    out = await harness.create(g, **kw)
    assert out.error_code is None and out.workflow_id, out
    return out.workflow_id


def _reasons(problems: Sequence[GraphProblem]) -> list[str]:
    return [p.reason for p in problems]


async def _refusal(awaitable: Any) -> tuple[str, int, Any] | None:
    """The whole refusal a section 2 call answered (code, status, details), or ``None``."""
    try:
        await awaitable
    except ApiError as exc:
        return (exc.code, exc.status, exc.details)
    return None


async def _refused(awaitable: Any) -> str | None:
    """The code a section 2 call refused with, or ``None`` when it returned a value."""
    try:
        await awaitable
    except ApiError as exc:
        return exc.code
    return None


#: Section 1: the only M08 tables whose pinned policy admits the ``job`` credential for writing.
#: Section 1's tables whose pinned policy admits the ``job`` credential for writing;
#: ``workflow_test_runs`` since OpenAgenticFramework#628.
JOB_WRITE_TABLES = frozenset({"workflow_test_results", "workflow_test_runs", "outbox"})


@register_suite
class M08WorkflowsSuite(ContractSuite):
    # --- the lifecycle ---------------------------------------------------------------------

    async def test_publish_creates_new_immutable_version(self, harness: M08Harness) -> None:
        wf = await _created(harness, _hook())
        one = await harness.publish(wf)
        assert one.error_code is None and one.version is not None and one.version.version == 1
        first = await harness.workflows.get_frozen(await harness.caller(), one.version)
        await harness.stop(wf)
        await harness.lock(wf)
        await harness.edit(wf, g=_hook(["data.code:keep"], [("hook", "keep")]))
        two = await harness.publish(wf)
        assert two.error_code is None and two.version is not None and two.version.version == 2
        again = await harness.workflows.get_frozen(await harness.caller(), one.version)
        assert again == first and [n.id for n in again.nodes] == ["hook"]

    async def test_firing_job_reads_only_its_triggers_pinned_version(
        self, harness: M08Harness
    ) -> None:
        """oaf-kernel#218: a triggered start runs under the firing's ``job`` credential (R6), so
        ``get_frozen`` admits a job — for the one version that firing's trigger pins, and for
        nothing else of the tenant. The admission is the binding, not the kind."""
        wf = await _created(harness, _hook())
        assert (await harness.publish(wf)).error_code is None
        await harness.stop(wf)
        await harness.lock(wf)
        edited = await harness.edit(wf, g=_hook(["data.code:keep"], [("hook", "keep")]))
        assert edited.error_code is None
        two = await harness.publish(wf)
        assert two.error_code is None and two.version is not None and two.version.version == 2
        other = await _created(harness, _hook())
        assert (await harness.publish(other)).error_code is None

        job = await harness.firing_job_context(TriggerTarget(kind="workflow", id=wf, version=2))
        frozen = await harness.workflows.get_frozen(job, two.version)
        assert frozen.version == 2 and {n.id for n in frozen.nodes} == {"hook", "keep"}

        # Another version of the same workflow, and another workflow of the same tenant, are
        # refused: the trigger pins one frozen graph and the firing reaches no more than that.
        for ref in (
            WorkflowVersionRef(workflow_id=wf, version=1),
            WorkflowVersionRef(workflow_id=other, version=1),
        ):
            assert await _refused(harness.workflows.get_frozen(job, ref)) == "auth.forbidden"

        # A firing of a trigger that pins something that is not this workflow reaches nothing
        # here, including one that pins an agent or the diagnostic definition.
        for target in (
            TriggerTarget(kind="agent", id=await harness.published_agent(), version=1),
            TriggerTarget(kind="diagnostic", id="diagnostic", version=1),
        ):
            elsewhere = await harness.firing_job_context(target)
            assert (
                await _refused(harness.workflows.get_frozen(elsewhere, two.version))
                == "auth.forbidden"
            )

        # And the control: a job credential bound to no firing at all reads nothing, so what
        # admits the kind is the binding and never the kind by itself.
        unbound = await harness.firing_job_context(None)
        assert (
            await _refused(harness.workflows.get_frozen(unbound, two.version)) == "auth.forbidden"
        )

    # --- changing a published workflow (amended 2026-11-27, OpenAgenticFramework#597) ------

    async def test_draft_write_while_published_leaves_the_live_version_serving(
        self, harness: M08Harness
    ) -> None:
        wf = await _created(harness, _hook(["data.code:keep"], [("hook", "keep")]))
        assert (await harness.publish(wf)).error_code is None
        ctx = await harness.caller()
        one = WorkflowVersionRef(workflow_id=wf, version=1)
        live = await harness.workflows.get_frozen(ctx, one)
        # The draft drops the trigger node and renames: nothing live moves.
        edited = await harness.edit(wf, g=graph(["data.code:keep"]), name="renamed")
        assert edited.error_code is None
        assert await harness.workflows.current_published(ctx, wf) == one
        assert await harness.workflows.get_frozen(ctx, one) == live
        assert [n.id for n in live.nodes if n.id == "hook"] == ["hook"]
        assert await harness.trigger_moves(wf) == [(1, True)]
        assert await harness.versions(wf) == [1]

    async def test_publish_while_published_makes_the_next_version_and_moves_triggers(
        self, harness: M08Harness
    ) -> None:
        wf = await _created(harness, _hook())
        await harness.publish(wf)
        assert (await harness.edit(wf, name="second")).error_code is None
        two = await harness.publish(wf)
        assert two.error_code is None
        assert two.version == WorkflowVersionRef(workflow_id=wf, version=2)
        ctx = await harness.caller()
        assert await harness.workflows.current_published(ctx, wf) == two.version
        assert await harness.trigger_moves(wf) == [(1, True), (2, True)]
        frozen_two = await harness.workflows.get_frozen(ctx, two.version)
        assert [n.id for n in frozen_two.nodes] == ["hook"]  # the trigger node keeps its id
        assert await harness.versions(wf) == [1, 2]

    async def test_rollback_makes_an_earlier_version_live(self, harness: M08Harness) -> None:
        wf = await _created(harness, _hook())
        await harness.publish(wf)
        await harness.edit(wf, name="second")
        await harness.publish(wf)
        await harness.edit(wf, name="work in progress")
        ctx = await harness.caller()
        assert (await harness.rollback(wf, 1)).error_code is None
        one = WorkflowVersionRef(workflow_id=wf, version=1)
        assert await harness.workflows.current_published(ctx, wf) == one
        assert (await harness.trigger_moves(wf))[-1] == (1, True)
        assert (await harness.workflow_state(wf)).current_version == 1
        assert ("workflows.workflow.rolled_back", "ui") in await harness.audit(wf)
        assert (
            "workflows.version.rolled_back",
            {"workflow_id": wf, "version": 1, "from_version": 2},
        ) in await harness.events(wf)
        assert (await harness.rollback(wf, 2)).error_code is None  # and forward again
        assert (await harness.workflow_state(wf)).current_version == 2
        refused = await harness.as_assistant("usr_default").rollback(wf, 1)
        assert refused.error_code in {"auth.credential_kind_not_accepted", "auth.forbidden"}
        assert (await harness.workflow_state(wf)).current_version == 2

    async def test_rollback_refused_on_a_stopped_workflow_or_a_missing_version(
        self, harness: M08Harness
    ) -> None:
        wf = await _created(harness, _hook())
        assert (await harness.rollback(wf, 1)).error_code == "workflow.not_published"
        await harness.publish(wf)
        assert (await harness.rollback(wf, 9)).error_code == "workflow.version_not_found"
        audit = await harness.audit(wf)
        assert (await harness.rollback(wf, 1)).error_code is None  # re-sends the move
        assert await harness.audit(wf) == audit
        assert await harness.trigger_moves(wf) == [(1, True), (1, True)]
        await harness.stop(wf)
        assert (await harness.rollback(wf, 1)).error_code == "workflow.not_published"

    async def test_overlapping_publishes_end_with_triggers_on_the_newest_version(
        self, harness: M08Harness
    ) -> None:
        wf = await _created(harness, _hook())
        await harness.publish(wf)
        await harness.edit(wf, name="second")
        held = harness.delay_next_trigger_move()
        delayed = asyncio.ensure_future(harness.publish(wf))
        for _ in range(50):
            await asyncio.sleep(0)
            if (await harness.workflow_state(wf)).current_version == 2:
                break
        assert (await harness.workflow_state(wf)).current_version == 2
        await harness.edit(wf, name="third")
        three = await harness.publish(wf)
        assert three.version == WorkflowVersionRef(workflow_id=wf, version=3)
        held.set()
        assert (await delayed).error_code is None
        moves = await harness.trigger_moves(wf)
        assert moves[-1] == (3, True) and (2, True) not in moves

    async def test_first_published_at_survives_stop(self, harness: M08Harness) -> None:
        wf = await _created(harness, _hook(), name="one")
        never = await harness.workflow_state(wf)
        assert never.first_published_at is None and not never.unpublished_changes
        await harness.publish(wf)
        first = (await harness.workflow_state(wf)).first_published_at
        assert first is not None and not (await harness.workflow_state(wf)).unpublished_changes
        await harness.edit(wf, name="two")
        assert (await harness.workflow_state(wf)).unpublished_changes
        await harness.edit(wf, name="one")
        assert not (await harness.workflow_state(wf)).unpublished_changes
        await harness.stop(wf)
        stopped = await harness.workflow_state(wf)
        assert stopped.first_published_at == first and not stopped.unpublished_changes
        await harness.lock(wf)
        await harness.publish(wf)
        assert (await harness.workflow_state(wf)).first_published_at == first

    async def test_stop_turns_off_triggers_and_keeps_versions(self, harness: M08Harness) -> None:
        wf = await _created(harness, _hook())
        await harness.publish(wf)
        assert (await harness.stop(wf)).error_code is None
        assert await harness.trigger_toggles(wf) == [True, False]
        assert await harness.versions(wf) == [1]
        ctx = await harness.caller()
        frozen = await harness.workflows.get_frozen(
            ctx, WorkflowVersionRef(workflow_id=wf, version=1)
        )
        assert frozen.version == 1
        try:
            await harness.workflows.current_published(ctx, wf)
        except Exception as exc:  # noqa: BLE001 - the code is what is asserted
            assert getattr(exc, "code", None) == "workflow.not_published"
        else:
            raise AssertionError("a stopped workflow has no current published version")
        assert (await harness.stop(wf)).error_code == "workflow.not_published"

    async def test_copy_leaves_original_untouched(self, harness: M08Harness) -> None:
        wf = await _created(harness, _hook(["data.code:keep"], [("hook", "keep")]))
        await harness.publish(wf)
        before = await harness.workflows.get_frozen(
            await harness.caller(), WorkflowVersionRef(workflow_id=wf, version=1)
        )
        copied = await harness.copy(wf)
        assert copied.error_code is None and copied.workflow_id and copied.workflow_id != wf
        assert (await harness.edit(copied.workflow_id, g=_hook())).error_code is None
        assert [n.id for n in (await harness.draft(copied.workflow_id)).nodes] == ["hook"]
        after = await harness.workflows.get_frozen(
            await harness.caller(), WorkflowVersionRef(workflow_id=wf, version=1)
        )
        assert after == before and await harness.versions(wf) == [1]

    async def test_publish_pins_agents_subworkflows_error_workflow_tools_and_node_kinds(
        self, harness: M08Harness
    ) -> None:
        agent = await harness.published_agent()
        await harness.add_tool("http.request", 1)
        child = await _created(harness, graph(["trigger.workflow:entry"]))
        await harness.publish(child)
        on_error = await _created(harness, graph(["trigger.workflow:entry"]))
        await harness.publish(on_error)
        g = _hook(
            [
                node("agent.published:agent", agent_id=agent),
                node("logic.subworkflow:child", workflow_id=child),
                "tool.call:call",
            ],
            [_hook_to_agent(), ("agent", "child"), ("child", "call")],
        )
        wf = await _created(harness, g, settings=WorkflowSettings(error_workflow_id=on_error))
        v = await harness.publish(wf)
        assert v.error_code is None and v.version is not None, v
        frozen = await harness.workflows.get_frozen(await harness.caller(), v.version)
        assert frozen.agent_pins and all(p.version for p in frozen.agent_pins.values())
        assert frozen.agent_pins["agent"].id == agent and frozen.agent_pins["agent"].version == 1
        assert frozen.workflow_pins["child"] == WorkflowVersionRef(workflow_id=child, version=1)
        assert frozen.error_workflow == WorkflowVersionRef(workflow_id=on_error, version=1)
        assert frozen.tool_pins["call"].tool_id == "http.request"
        assert frozen.tool_pins["call"].schema_version == 1
        assert {n.kind.version for n in frozen.nodes} == {1} and frozen.expression_language_version
        assert frozen.workflow_image_version

    async def test_publish_records_expression_language_version(self, harness: M08Harness) -> None:
        library = await harness.library()
        wf = await _created(harness, _hook(["data.code:keep"], [("hook", "keep")]))
        v = await harness.publish(wf)
        assert v.version is not None
        frozen = await harness.workflows.get_frozen(await harness.caller(), v.version)
        assert frozen.expression_language_version == library.language_version

    # --- graph rules ------------------------------------------------------------------------

    async def test_publish_refuses_duplicate_respond_node_on_same_path(
        self, harness: M08Harness
    ) -> None:
        wf = await _created(
            harness,
            graph(
                ["trigger.webhook:hook", "output.respond_webhook:r1", "output.respond_webhook:r2"],
                [("hook", "r1"), ("r1", "r2")],
            ),
        )
        assert (await harness.publish(wf)).error_code == "workflow.duplicate_respond_node"

    async def test_respond_nodes_on_exclusive_branches_allowed(self, harness: M08Harness) -> None:
        g = graph(
            [
                "trigger.webhook:hook",
                "human.approval:branch",
                "output.respond_webhook:yes",
                "output.respond_webhook:no",
            ],
            [
                ("hook", "branch"),
                ("branch", "approved", "yes", "main"),
                ("branch", "rejected", "no", "main"),
            ],
        )  # two ports of one node that never meet (an approval: no expression to evaluate)
        out = await harness.create(g)
        assert out.error_code is None and list(out.problems) == []
        assert out.workflow_id is not None
        assert (await harness.publish(out.workflow_id)).error_code is None

    async def test_respond_node_reachable_from_another_refused(self, harness: M08Harness) -> None:
        g = graph(
            [
                "trigger.webhook:hook",
                "output.respond_webhook:first",
                "data.filter:middle",
                "output.respond_webhook:second",
            ],
            [("hook", "first"), ("first", "middle"), ("middle", "second")],
        )
        out = await harness.create(g)
        assert out.error_code is None  # a draft save keeps it, with the warning
        conflicts = [p for p in out.problems if p.reason == "respond_paths_conflict"]
        assert [(p.node_id, p.code) for p in conflicts] == [
            ("second", "workflow.duplicate_respond_node")
        ]
        assert out.workflow_id is not None
        assert (await harness.publish(out.workflow_id)).error_code == (
            "workflow.duplicate_respond_node"
        )

    async def test_graph_refuses_cycle_outside_loop_body(self, harness: M08Harness) -> None:
        cycle = _hook(["data.filter:a", "data.filter:b"], [("hook", "a"), ("a", "b"), ("b", "a")])
        out = await harness.create(cycle)
        assert "cycle_outside_loop" in _reasons(out.problems)
        # Through a loop's body and back on loop_back: allowed.
        loop = _hook(
            ["logic.loop:each", "data.filter:inner", "data.filter:after"],
            [
                ("hook", "main", "each", "main"),
                ("each", "body", "inner", "main"),
                ("inner", "main", "each", "loop_back"),
                ("each", "done", "after", "main"),
            ],
        )
        ok = await harness.create(loop)
        assert list(ok.problems) == []
        # Back to loop_back from the done side: not through the body, so refused.
        wrong = _hook(
            ["logic.loop:each", "data.filter:inner"],
            [
                ("hook", "main", "each", "main"),
                ("each", "done", "inner", "main"),
                ("inner", "main", "each", "loop_back"),
            ],
        )
        refused = await harness.create(wrong)
        assert "cycle_outside_loop" in _reasons(refused.problems)
        assert refused.workflow_id is not None
        assert (await harness.publish(refused.workflow_id)).error_code == "workflow.graph_invalid"

    async def test_graph_refuses_approval_deadline_outcome_approve(
        self, harness: M08Harness
    ) -> None:
        bad = _hook([node("human.approval:ask", deadline_outcome="approve")], [("hook", "ask")])
        out = await harness.create(bad)
        assert _reasons(out.problems) == ["deadline_outcome_not_allowed"]
        assert out.problems[0].message_key == "graph.deadline_outcome_not_allowed"
        for allowed in ("reject", "fail_run"):
            ok = _hook([node("human.approval:ask", deadline_outcome=allowed)], [("hook", "ask")])
            assert list((await harness.create(ok)).problems) == []

    async def test_catalogue_has_every_6_8_node_kind(self, harness: M08Harness) -> None:
        # Each kind must be accepted by the implementation as an installed kind at version 1.
        nodes = [node(f"{slug}:n{i}") for i, slug in enumerate(sorted(V1_SLUGS))]
        out = await harness.create(WorkflowGraph(nodes=nodes, edges=[]))
        assert "unknown_node_kind" not in _reasons(out.problems)
        assert {(k.slug, k.version) for k in CATALOGUE_V1} == {(s, 1) for s in V1_SLUGS}
        unknown = await harness.create(
            _hook(
                [
                    node("data.filter:x").model_copy(
                        update={"kind": NodeKindRef(slug="data.filter", version=2)}
                    )
                ]
            )
        )
        assert "unknown_node_kind" in _reasons(unknown.problems)

    async def test_publish_refuses_approval_deadline_outcome_approve(
        self, harness: M08Harness
    ) -> None:
        wf = await _created(
            harness,
            _hook([node("human.approval:ask", deadline_outcome="approve")], [("hook", "ask")]),
        )
        out = await harness.publish(wf)
        assert out.error_code == "workflow.graph_invalid"
        assert await harness.versions(wf) == []

    async def test_publish_refuses_expression_that_no_longer_checks(
        self, harness: M08Harness
    ) -> None:
        wf = await _created(
            harness, _hook([node("data.filter:keep", keep="item.vip ==")], [("hook", "keep")])
        )
        out = await harness.create(_hook([node("data.filter:keep", keep="item.vip ==")]))
        assert any(p.code == "expression.syntax" for p in out.problems)
        assert (await harness.publish(wf)).error_code == "workflow.graph_invalid"

    # --- publish checks -----------------------------------------------------------------------

    async def test_publish_refused_when_publisher_cannot_use_connection(
        self, harness: M08Harness
    ) -> None:
        await harness.add_tool("http.request", 1)
        theirs = await harness.add_connection(created_by="usr_other")
        wf = await _created(
            harness, _hook([node("tool.call:call", connection_id=theirs)], [("hook", "call")])
        )
        assert (await harness.publish(wf)).error_code == "connection.use_forbidden"
        mine = await harness.add_connection()
        await harness.edit(
            wf, g=_hook([node("tool.call:call", connection_id=mine)], [("hook", "call")])
        )
        assert (await harness.publish(wf)).error_code is None

    async def test_publish_refused_for_enters_box_connection_on_runner_labels(
        self, harness: M08Harness
    ) -> None:
        # The tool declares the box-entering kind. It cannot be a platform ``http.*`` tool and an
        # HTTP connection: an installation refuses ``enters_box`` for a kind that can be brokered
        # or minted, and from 2026-11-29 (OpenAgenticFramework#671) a platform ``http.request``
        # takes an HTTP kind or no connection. So the pairing this name is about needs a tool whose
        # own ``connection_kind`` is the one that may enter the box.
        await harness.add_tool("mail.deliver", 1, connection_kind="imap_smtp")
        conn = await harness.add_connection(enters_box=True, kind="imap_smtp")
        g = _hook(
            [
                node(
                    "tool.call:call",
                    tool={"tool_id": "mail.deliver", "schema_version": 1},
                    connection_id=conn,
                )
            ],
            [("hook", "call")],
        )
        labelled = await _created(harness, g, settings=WorkflowSettings(runner_labels=["gpu"]))
        refused = await harness.publish(labelled)
        assert refused.error_code == "connection.enters_box_on_remote_runner"
        local = await _created(harness, g)
        assert (await harness.publish(local)).error_code is None

    async def test_a_test_run_needs_connection_use_as_publish_does(
        self, harness: M08Harness
    ) -> None:
        """M08 *Amendments (2026-11-29, OpenAgenticFramework#671)* item 1: a test run's freeze
        checks its connections as publish does.

        Measured before it: the freeze made no check, so a person without ``connection.use`` could
        test-run a draft that names someone else's connection -- harmless only while no step could
        use one, which is what this slice changes.
        """
        await harness.add_tool("http.request", 1)
        theirs = await harness.add_connection(created_by="usr_other")
        wf = await _created(
            harness, _hook([node("tool.call:call", connection_id=theirs)], [("hook", "call")])
        )
        refused = await harness.start_test_run(wf, {})
        assert refused.error_code == "connection.use_forbidden"
        mine = await harness.add_connection()
        await harness.edit(
            wf, g=_hook([node("tool.call:call", connection_id=mine)], [("hook", "call")])
        )
        assert (await harness.start_test_run(wf, {})).error_code is None

    async def test_publish_and_test_run_refuse_a_connection_that_does_not_fit_the_nodes_tool(
        self, harness: M08Harness
    ) -> None:
        """M08 *Amendments (2026-11-29, OpenAgenticFramework#671)* item 3, at publish **and** at
        the test freeze: the tool's own ``connection_kind``, or an HTTP kind for ``http.get`` and
        ``http.request``; a tool that takes none takes none; and a tool with a ``connection_kind``
        and no connection on the node is refused too.

        Each arm is checked both ways round, because a rule that only refuses is satisfied by a
        check that refuses everything.
        """
        await harness.add_tool("http.request", 1)
        await harness.add_tool("mail.deliver", 1, connection_kind="imap_smtp")
        http_kinded = await harness.add_connection(kind="http_bearer")
        mail_kinded = await harness.add_connection(kind="imap_smtp")

        async def _refusal(g: WorkflowGraph) -> tuple[str | None, list[Any]]:
            wf = await _created(harness, g)
            out = await harness.publish(wf)
            test = await harness.start_test_run(wf, {})
            assert test.error_code == out.error_code, (test.error_code, out.error_code)
            problems = [] if out.details is None else list(out.details.get("problems", []))
            return out.error_code, problems

        def _call(tool: str, **settings: Any) -> WorkflowGraph:
            return _hook(
                [
                    node(
                        "tool.call:call",
                        tool={"tool_id": tool, "schema_version": 1},
                        **settings,
                    )
                ],
                [("hook", "call")],
            )

        # A tool that declares a kind: only that kind, so another kind and no connection at all
        # are both refused.
        for bad in ({"connection_id": http_kinded}, {}):
            code, problems = await _refusal(_call("mail.deliver", **bad))
            assert code == "workflow.graph_invalid", bad
            assert [(p["reason"], p["node_id"], p["message_key"]) for p in problems] == [
                ("connection_does_not_fit", "call", "graph.connection_does_not_fit")
            ], bad
        assert (await _refusal(_call("mail.deliver", connection_id=mail_kinded)))[0] is None

        # A platform path tool: an HTTP kind or no connection, never another kind.
        code, problems = await _refusal(_call("http.request", connection_id=mail_kinded))
        assert code == "workflow.graph_invalid"
        assert [p["node_id"] for p in problems] == ["call"]
        assert (await _refusal(_call("http.request", connection_id=http_kinded)))[0] is None
        assert (await _refusal(_call("http.request")))[0] is None

    async def test_a_webhook_step_is_pinned_the_platforms_request_tool(
        self, harness: M08Harness
    ) -> None:
        """oaf-api#17: ``output.webhook`` names no tool, so publish and the test freeze pin
        ``http.request`` version 2 for it, and bind its connection."""
        await harness.add_tool("http.request", 1)
        await harness.add_tool("http.request", 2)
        conn = await harness.add_connection(kind="http_bearer")
        wf = await _created(
            harness, _hook([node("output.webhook:out", connection_id=conn)], [("hook", "out")])
        )
        assert (await harness.start_test_run(wf, {})).error_code is None
        out = await harness.publish(wf)
        assert out.error_code is None and out.version is not None, out
        frozen = await harness.workflows.get_frozen(await harness.caller(), out.version)
        pin = frozen.tool_pins["out"]
        assert (pin.tool_id, pin.schema_version) == ("http.request", 2)
        assert frozen.bound_connections == [conn]

    async def test_a_webhook_step_needs_an_http_connection_and_a_path_under_it(
        self, harness: M08Harness
    ) -> None:
        """oaf-api#17: the step reaches a site only through its connection. A node saved when the
        kind took a ``url`` loads and is refused at publish and at a test run, naming the setting;
        so is one with no connection, with a full address as its path, or with a connection of
        another kind. The last arm is the control: the same graph with nothing wrong publishes."""
        await harness.add_tool("http.request", 2)
        http_kinded = await harness.add_connection(kind="http_bearer")
        mail_kinded = await harness.add_connection(kind="imap_smtp")
        hook = NodeKindRef(slug="output.webhook", version=1)

        async def _refusal(settings: dict[str, Any]) -> tuple[str | None, list[Any]]:
            out = Node(
                id="out", kind=hook, settings=settings, position=Position(x=0, y=0), mode="per_item"
            )
            wf = await _created(harness, _hook([out], [("hook", "out")]))
            refused = await harness.publish(wf)
            test = await harness.start_test_run(wf, {})
            assert test.error_code == refused.error_code, (test.error_code, refused.error_code)
            problems = [] if refused.details is None else list(refused.details.get("problems", []))
            return refused.error_code, problems

        for bad, said in (
            ({"url": "https://example.com/hook"}, "connection_id"),
            ({"url": "https://example.com/hook", "connection_id": http_kinded}, "url"),
            ({"path": "/hook"}, "connection_id"),
            ({"connection_id": http_kinded, "path": "https://example.com/hook"}, "path"),
        ):
            code, problems = await _refusal(bad)
            assert code == "workflow.graph_invalid", bad
            assert {p["node_id"] for p in problems} == {"out"}, bad
            assert said in str([p["params"] for p in problems]), (bad, problems)
        code, problems = await _refusal({"connection_id": mail_kinded, "path": "/hook"})
        assert code == "workflow.graph_invalid"
        assert [p["reason"] for p in problems] == ["connection_does_not_fit"]
        assert (await _refusal({"connection_id": http_kinded, "path": "/hook"}))[0] is None

    async def test_publish_blocked_by_failing_test(self, harness: M08Harness) -> None:
        wf = await _created(harness, _hook())
        case = TestCase(input={"x": 1}, assertions=[ExactFields(fields={"status": "ok"})])
        await harness.add_test(wf, case, output={"status": "wrong"})
        out = await harness.publish(wf)
        assert out.error_code == "workflow.tests_failed"
        assert await harness.versions(wf) == []

    async def test_publish_override_is_audited(self, harness: M08Harness) -> None:
        wf = await _created(harness, _hook())
        case = TestCase(input={"x": 1}, assertions=[ExactFields(fields={"status": "ok"})])
        await harness.add_test(wf, case, output={"status": "wrong"})
        out = await harness.publish(wf, override_reason="known flaky upstream")
        assert out.error_code is None
        assert ("workflows.tests.overridden", "ui") in await harness.audit(wf)
        published = [p for t, p in await harness.events(wf) if t == "workflows.version.published"]
        assert published and published[-1]["tests_overridden"] is True

    async def test_failed_publish_writes_nothing(self, harness: M08Harness) -> None:
        agent = await harness.published_agent()
        child = await _created(harness, graph(["trigger.workflow:entry"]))
        await harness.publish(child)
        g = _hook(
            [
                node("agent.published:agent", agent_id=agent),
                node("logic.subworkflow:child", workflow_id=child),
                node("human.approval:ask", deadline_outcome="approve"),
            ],
            [_hook_to_agent(), ("agent", "child"), ("child", "ask")],
        )
        wf = await _created(harness, g)
        assistant = harness.as_assistant("usr_default")
        action = await assistant.approve_change(wf, "publishWorkflow")
        refused = await assistant.publish(wf, approved_action_id=action)
        assert refused.error_code == "workflow.graph_invalid"
        assert await harness.versions(wf) == []
        assert await harness.trigger_toggles(wf) == []
        assert not await harness.approval_used(action)
        # No reference: the child can still be deleted once stopped.
        await harness.stop(child)
        assert (await harness.delete(child)).error_code is None

    async def test_assistant_publish_retry_after_refused_check_uses_same_approval(
        self, harness: M08Harness
    ) -> None:
        wf = await _created(harness, _hook())
        case = TestCase(input={}, assertions=[ExactFields(fields={"status": "ok"})])
        test_id = await harness.add_test(wf, case, output={"status": "wrong"})
        assistant = harness.as_assistant("usr_default")
        action = await assistant.approve_change(wf, "publishWorkflow")
        assert (await assistant.publish(wf, approved_action_id=action)).error_code == (
            "workflow.tests_failed"
        )
        assert not await harness.approval_used(action)
        # The fix changes what the workflow produces, not the draft, so the approval still matches.
        await harness.rescript_test(wf, test_id, {"status": "ok"})
        retried = await assistant.publish(wf, approved_action_id=action)
        assert retried.error_code is None, retried
        assert await harness.approval_used(action)

    async def test_delete_refused_while_referenced(self, harness: M08Harness) -> None:
        child = await _created(harness, graph(["trigger.workflow:entry"]))
        await harness.publish(child)
        parent = await _created(
            harness,
            _hook([node("logic.subworkflow:child", workflow_id=child)], [("hook", "child")]),
        )
        assert (await harness.publish(parent)).error_code is None
        refused = await harness.delete(child)
        assert refused.error_code == "workflow.referenced"
        assert refused.details.get("referrers")
        assert (await harness.delete(parent)).error_code is None
        assert (await harness.delete(child)).error_code is None

    async def test_newer_agent_version_is_offered_not_applied(self, harness: M08Harness) -> None:
        agent = await harness.published_agent()
        wf = await _created(
            harness, _hook([node("agent.published:agent", agent_id=agent)], [_hook_to_agent()])
        )
        v = await harness.publish(wf)
        assert v.version is not None
        assert await harness.publish_agent_version(agent) == 2
        offers = await harness.newer_versions(wf)
        assert [(o.current.version, o.newer.version) for o in offers["agents"]] == [(1, 2)]
        frozen = await harness.workflows.get_frozen(await harness.caller(), v.version)
        assert frozen.agent_pins["agent"].version == 1

    async def test_published_workflow_stays_on_old_node_kind_version_after_catalogue_gains_v2(
        self, harness: M08Harness
    ) -> None:
        wf = await _created(harness, _hook(["data.code:keep"], [("hook", "keep")]))
        v = await harness.publish(wf)
        assert v.version is not None
        await harness.add_node_kind_version("data.code", 2)
        frozen = await harness.workflows.get_frozen(await harness.caller(), v.version)
        assert frozen.node("keep").kind == NodeKindRef(slug="data.code", version=1)
        offers = await harness.newer_versions(wf)
        assert [(k.slug, k.pinned_version, k.newest_version) for k in offers["node_kinds"]] == [
            ("data.code", 1, 2)
        ]

    # --- the edit lock ----------------------------------------------------------------------

    async def test_edit_needs_lock_and_matching_revision(self, harness: M08Harness) -> None:
        wf = await _created(harness, _hook())
        await harness.share(wf, "usr_bo")
        assert (await harness.as_user("usr_bo").edit(wf, name="b")).error_code == "workflow.locked"
        stale = await harness.revision(wf)
        assert (await harness.edit(wf, name="first")).error_code is None
        out = await harness.edit(wf, name="second", if_match=stale)
        assert out.error_code == "workflow.stale_draft"
        assert SECTION_5["workflow.stale_draft"][0] == 412 == ERROR_CODES["workflow.stale_draft"]

    async def test_draft_save_with_graph_problem_is_kept_with_warnings(
        self, harness: M08Harness
    ) -> None:
        broken = graph(
            [
                node("data.filter:a"),
                node("data.filter:a"),
                node("data.filter:b").model_copy(
                    update={"kind": NodeKindRef(slug="data.nothing", version=1)}
                ),
            ],
            [("a", "main", "zz", "main")],
        )
        out = await harness.create(broken)
        assert out.error_code is None and out.workflow_id is not None
        reasons = _reasons(out.problems)
        assert reasons[:2] == ["duplicate_node_id", "unknown_node_kind"]
        assert "no_entry_trigger" in reasons and "port_not_found" in reasons
        assert [n.id for n in (await harness.draft(out.workflow_id)).nodes] == ["a", "a", "b"]
        edited = await harness.edit(out.workflow_id, g=broken, name="still broken")
        assert edited.error_code is None and edited.problems

    async def test_assistant_and_its_user_are_one_lock_holder(self, harness: M08Harness) -> None:
        ana = harness.as_user("usr_ana")
        wf = await _created(ana, _hook())
        await ana.share(wf, "usr_bo")
        assert (
            await harness.as_assistant("usr_ana").edit(wf, name="by assistant")
        ).error_code is None
        assert (await ana.edit(wf, name="by ana")).error_code is None
        assert (await harness.as_user("usr_bo").edit(wf, name="q")).error_code == "workflow.locked"
        assert (await harness.as_assistant("usr_bo").edit(wf, name="q")).error_code == (
            "workflow.locked"
        )

    async def test_conditional_get_returns_304_when_unchanged(self, harness: M08Harness) -> None:
        wf = await _created(harness, _hook())
        status, etag = await harness.get_with_etag(wf, None)
        assert status == 200
        assert (await harness.get_with_etag(wf, etag))[0] == 304
        await harness.edit(wf, name="changed")
        assert (await harness.get_with_etag(wf, etag))[0] == 200

    # --- samples and preview ----------------------------------------------------------------

    async def test_pinned_sample_from_summary_only_run_is_refused(
        self, harness: M08Harness
    ) -> None:
        wf = await _created(harness, _hook(["data.code:agent"], [_hook_to_agent()]))
        await harness.publish(wf)
        run = await harness.finished_run(wf, summary_only=True, node_items={"agent": [{"a": 1}]})
        assert (await harness.pin_sample(wf, run, node_id="agent")).error_code == (
            "workflow.run_data_not_kept"
        )
        kept = await harness.finished_run(wf, summary_only=False, node_items={"agent": [{"a": 1}]})
        assert (await harness.pin_sample(wf, kept, node_id="agent")).error_code is None

    async def test_sample_to_test_in_one_call(self, harness: M08Harness) -> None:
        wf = await _created(harness, _hook(["data.code:keep"], [("hook", "keep")]))
        await harness.publish(wf)
        items = [{"email": "a@example.com", "vip": True}]
        run = await harness.finished_run(
            wf, summary_only=False, node_items={"keep": items}, input={"q": "in"}
        )
        sample = await harness.pin_sample(wf, run, node_id="keep")
        assert sample.error_code is None and sample.value.items == items
        await harness.stop(wf)
        await harness.lock(wf)
        made = await harness.sample_to_test(wf, sample.value.id)
        assert made.error_code is None
        assert made.value.node_id == "keep" and made.value.case.input == {"q": "in"}
        assert made.value.case.assertions == [
            ExactFields(fields={"items.0.email": "a@example.com", "items.0.vip": True})
        ]

    async def test_large_sample_stored_as_file(self, harness: M08Harness) -> None:
        wf = await _created(harness, _hook(["data.code:keep"], [("hook", "keep")]))
        await harness.publish(wf)
        big = "x" * (harness.item_reference_threshold_bytes + 1)
        run = await harness.finished_run(wf, summary_only=False, node_items={"keep": [{"b": big}]})
        sample = await harness.pin_sample(wf, run, node_id="keep")
        assert sample.error_code is None
        assert sample.value.items is None and sample.value.file_id and sample.value.item_count == 1
        small = await harness.finished_run(wf, summary_only=False, node_items={"keep": [{"b": 1}]})
        kept = await harness.pin_sample(wf, small, node_id="keep")
        assert kept.value.items == [{"b": 1}] and kept.value.file_id is None

    async def test_preview_takes_reference_not_data(self, harness: M08Harness) -> None:
        wf = await _created(harness, _hook(["data.code:keep"], [("hook", "keep")]))
        await harness.publish(wf)
        run = await harness.finished_run(wf, summary_only=False, node_items={"keep": [{"a": 1}]})
        for body in (
            {"expression": "item.a", "item": {"a": 1}},
            {
                "expression": "item.a",
                "run_id": run,
                "node_id": "keep",
                "item_index": 0,
                "items": [{"a": 1}],
            },
            {"expression": "item.a", "scope": "item", "data": {"a": 1}},
            {
                "expression": "item.a",
                "run_id": run,
                "node_id": "keep",
                "item_index": 0,
                "sample_id": "smp_x",
            },
        ):
            assert (await harness.preview(body)).error_code == "request.validation", body

    async def test_preview_refuses_run_caller_cannot_see(self, harness: M08Harness) -> None:
        theirs = await harness.other_tenant_run()
        unknown = "run_" + "0" * 32
        a = await harness.preview(
            {"expression": "item.a", "run_id": theirs, "node_id": "keep", "item_index": 0}
        )
        b = await harness.preview(
            {"expression": "item.a", "run_id": unknown, "node_id": "keep", "item_index": 0}
        )
        assert a.error_code == b.error_code == "run.not_found"
        assert dict(a.details) == dict(b.details)

    async def test_preview_uses_same_library_and_bounds_as_m09(self, harness: M08Harness) -> None:
        from oaf_kernel.contracts.m08_workflows import DEFAULT_BOUNDS

        library = await harness.library()
        wf = await _created(harness, _hook(["data.code:keep"], [("hook", "keep")]))
        await harness.publish(wf)
        run = await harness.finished_run(wf, summary_only=False, node_items={"keep": [{"a": 2}]})
        out = await harness.preview(
            {"expression": "item.a * 2", "run_id": run, "node_id": "keep", "item_index": 0}
        )
        assert out.error_code is None and out.value["value"] == 4
        too_long = "1+" * DEFAULT_BOUNDS.max_length + "1"
        over = await harness.preview(
            {"expression": too_long, "run_id": run, "node_id": "keep", "item_index": 0}
        )
        assert over.error_code == "expression.limit_exceeded"
        assert library.language_version

    async def test_preview_rate_limited_per_user(self, harness: M08Harness) -> None:
        from oaf_kernel.contracts.m08_workflows import PREVIEW_PER_USER_PER_MINUTE

        wf = await _created(harness, _hook(["data.code:keep"], [("hook", "keep")]))
        await harness.publish(wf)
        run = await harness.finished_run(wf, summary_only=False, node_items={"keep": [{"a": 1}]})
        body = {"expression": "item.a", "run_id": run, "node_id": "keep", "item_index": 0}
        for _ in range(PREVIEW_PER_USER_PER_MINUTE):
            assert (await harness.preview(body)).error_code is None
        assert (await harness.preview(body)).error_code == "expression.preview_rate_limited"
        assert (await harness.as_user("usr_other").preview(body)).error_code != (
            "expression.preview_rate_limited"
        )
        await harness.advance(timedelta(minutes=1, seconds=1))
        assert (await harness.preview(body)).error_code is None

    async def test_preview_result_capped(self, harness: M08Harness) -> None:
        from oaf_kernel.contracts.m08_workflows import PREVIEW_RESULT_MAX_BYTES

        wf = await _created(harness, _hook(["data.code:keep"], [("hook", "keep")]))
        await harness.publish(wf)
        big = "y" * (PREVIEW_RESULT_MAX_BYTES + 1)
        run = await harness.finished_run(wf, summary_only=False, node_items={"keep": [{"s": big}]})
        out = await harness.preview(
            {"expression": "item.s", "run_id": run, "node_id": "keep", "item_index": 0}
        )
        assert out.error_code == "expression.limit_exceeded"

    async def test_check_reports_field_missing_against_sample_shape(
        self, harness: M08Harness
    ) -> None:
        wf = await _created(harness, _hook(["data.code:keep"], [("hook", "keep")]))
        await harness.publish(wf)
        run = await harness.finished_run(
            wf, summary_only=False, node_items={"keep": [{"name": "a"}]}
        )
        sample = await harness.pin_sample(wf, run, node_id="keep")
        out = await harness.check({"expression": "{{ item.email }}", "sample_id": sample.value.id})
        assert out.error_code is None
        problem = out.value["problems"][0]
        assert problem.code == "expression.field_missing"
        assert (problem.position.start, problem.position.end) == (3, 13)

    # --- OpenAgenticFramework#628: output shapes, the check against a sample, the publish gate,
    # one workflow per workflow-build conversation ---------------------------------------------

    # --- OpenAgenticFramework#743: the recipe catalogue ------------------------------------

    async def test_list_recipes_answers_the_kernel_search(self, harness: M08Harness) -> None:
        """``listRecipes`` answers ``search_recipes`` over the installed catalogue, as JSON."""
        from oaf_kernel.workflows.recipes import RECIPES_V1, search_recipes

        out = await harness.recipes("read an RSS feed in a workflow", limit=2)
        assert out.error_code is None
        assert out.value == search_recipes("read an RSS feed in a workflow", limit=2).model_dump(
            mode="json"
        )
        assert out.value["items"][0]["slug"] == "read-a-feed"
        assert [e["slug"] for e in out.value["index"]] == [r.slug for r in RECIPES_V1]
        nothing = await harness.recipes("zzz qqq")
        assert nothing.error_code is None and nothing.value["items"] == []
        assert len(nothing.value["index"]) == len(RECIPES_V1)

    async def test_list_recipes_refuses_an_empty_query_or_a_limit_out_of_range(
        self, harness: M08Harness
    ) -> None:
        for q, limit in (("", None), ("feed", 0), ("feed", 11), ("x" * 201, None)):
            assert (await harness.recipes(q, limit)).error_code == "request.validation"

    async def test_node_kind_declares_the_rss_watcher_output_shape(
        self, harness: M08Harness
    ) -> None:
        kind = await harness.node_kind("trigger.watcher")
        rss = [v for v in kind["output_shape_variants"] if v["when"] == {"source": "rss"}]
        assert len(rss) == 1
        shape = rss[0]["shape"]
        assert sorted(shape["properties"]) == ["item", "watcher"]
        assert sorted(shape["properties"]["item"]["properties"]) == [
            "guid",
            "link",
            "published",
            "summary",
            "title",
        ]
        assert sorted(shape["properties"]["watcher"]["properties"]) == ["item_key", "source"]
        # Any other source: the item is open, the watcher's two fields are not.
        assert "properties" not in kind["output_shape"]["properties"]["item"]
        assert kind["output_shape"]["properties"]["watcher"] == shape["properties"]["watcher"]
        assert (await harness.node_kind("data.code"))["output_shape"] is None

    async def test_draft_problem_for_a_field_the_declared_upstream_shape_lacks_lists_available_fields(  # noqa: E501
        self, harness: M08Harness
    ) -> None:
        feed = node("trigger.watcher:feed", source="rss", url="https://example.com/feed")
        wrong = node("data.map:shape", fields={"fields": {"title": "item.title"}})
        out = await harness.create(graph([feed, wrong], [("feed", "shape")]))
        assert out.error_code is None
        found = [p for p in out.problems if p.reason == "expression_invalid"]
        assert len(found) == 1, out.problems
        assert found[0].code == "expression.field_missing"
        assert found[0].params["field"] == "title"
        assert found[0].params["available"] == ["item", "watcher"]
        right = node("data.map:shape", fields={"fields": {"title": "item.item.title"}})
        fixed = await harness.edit(
            out.workflow_id or "", g=graph([feed, right], [("feed", "shape")])
        )
        assert [p for p in fixed.problems if p.reason == "expression_invalid"] == []

    async def test_check_expression_against_supplied_sample_items_reads_no_tenant_row(
        self, harness: M08Harness
    ) -> None:
        sample = [{"item": {"title": "a"}, "watcher": {"source": "s", "item_key": "k"}}]
        bad = await harness.check({"expression": "item.title", "sample_items": sample})
        assert bad.error_code is None
        problem = bad.value["problems"][0]
        assert problem.code == "expression.field_missing"
        assert problem.params["available"] == ["item", "watcher"]
        good = await harness.check({"expression": "item.item.title", "sample_items": sample})
        assert good.error_code is None and good.value["problems"] == []
        # Nothing of the tenant is read: a sample of another tenant's shape is checked the same,
        # and a workflow id beside the items is a second source, refused.
        both = await harness.check(
            {"expression": "item.a", "sample_items": sample, "workflow_id": "wf_x", "node_id": "n"}
        )
        assert both.error_code == "request.validation"
        wrongs: list[list[Any]] = [[], [1], [{"a": "x" * 70_000}], [{}] * 21]
        for wrong in wrongs:
            refused = await harness.check({"expression": "item.a", "sample_items": wrong})
            assert refused.error_code == "request.validation"

    async def test_check_expression_against_a_draft_node_uses_its_scope_shape(
        self, harness: M08Harness
    ) -> None:
        feed = node("trigger.watcher:feed", source="rss", url="https://example.com/feed")
        wf = await _created(harness, graph([feed, "data.code:keep"], [("feed", "keep")]))
        bad = await harness.check(
            {"expression": "item.title", "workflow_id": wf, "node_id": "keep"}
        )
        assert bad.error_code is None
        assert bad.value["problems"][0].params["available"] == ["item", "watcher"]
        good = await harness.check(
            {"expression": "item.item.link", "workflow_id": wf, "node_id": "keep"}
        )
        assert good.error_code is None and good.value["problems"] == []
        # The trigger itself has no feeding node, so no shape: parse problems only.
        parsed = await harness.check({"expression": "item.x", "workflow_id": wf, "node_id": "feed"})
        assert parsed.error_code is None and parsed.value["problems"] == []
        missing = await harness.check({"expression": "1", "workflow_id": wf, "node_id": "nope"})
        assert missing.error_code == "request.validation"

    async def test_publish_refused_when_the_latest_test_run_failed(
        self, harness: M08Harness
    ) -> None:
        wf = await _created(harness, _hook(["data.code:keep"], [("hook", "keep")]))
        await harness.plant_test_run(wf, passed=True)
        failed = await harness.plant_test_run(wf, passed=False)
        out = await harness.publish(wf, tested=False)
        assert out.error_code == "workflow.test_not_passed"
        assert dict(out.details) == {"reason": "last_test_failed", "run_id": failed}
        state = await harness.workflow_state(wf)
        assert state.current_version is None
        assert state.last_test is not None
        assert (state.last_test.run_id, state.last_test.outcome) == (failed, "failed")

    async def test_publish_refused_when_the_latest_test_produced_no_output(
        self, harness: M08Harness
    ) -> None:
        """OpenAgenticFramework#649: a test run that succeeded without running an output step does
        not unlock publish; ``last_test`` reports it as ``failed``, the refusal names why."""
        wf = await _created(harness, _hook(["data.code:keep"], [("hook", "keep")]))
        await harness.plant_test_run(wf, passed=True)
        empty = await harness.plant_test_run(wf, no_output=True)
        out = await harness.publish(wf, tested=False)
        assert out.error_code == "workflow.test_not_passed"
        assert dict(out.details) == {"reason": "last_test_no_output", "run_id": empty}
        state = await harness.workflow_state(wf)
        assert state.current_version is None
        assert state.last_test is not None
        assert (state.last_test.run_id, state.last_test.outcome) == (empty, "failed")
        await harness.plant_test_run(wf, passed=True)
        assert (await harness.publish(wf, tested=False)).error_code is None

    async def test_test_freeze_and_publish_refuse_an_unreachable_node(
        self, harness: M08Harness
    ) -> None:
        """OpenAgenticFramework#649: a step no edge path from a trigger reaches is
        ``graph.node_unreachable`` naming it: a warning on save, refused at publish."""
        created = await harness.create(
            _hook(["data.code:keep", "data.code:lost"], [("hook", "keep")])
        )
        assert created.error_code is None and created.workflow_id
        wf = created.workflow_id
        assert [(p.reason, p.node_id) for p in created.problems] == [("node_unreachable", "lost")]
        frozen = await harness.start_test_run(wf, {})
        assert frozen.error_code == "workflow.graph_invalid"
        assert [(p["reason"], p["node_id"]) for p in frozen.details["problems"]] == [
            ("node_unreachable", "lost")
        ]
        await harness.plant_test_run(wf, passed=True)
        out = await harness.publish(wf, tested=False)
        assert out.error_code == "workflow.graph_invalid"
        [problem] = out.details["problems"]
        assert (problem["reason"], problem["node_id"], problem["message_key"]) == (
            "node_unreachable",
            "lost",
            "graph.node_unreachable",
        )

    async def test_publish_refused_with_no_passing_test_of_the_current_digest(
        self, harness: M08Harness
    ) -> None:
        wf = await _created(harness, _hook(["data.code:keep"], [("hook", "keep")]))
        never = await harness.publish(wf, tested=False)
        assert never.error_code == "workflow.test_not_passed"
        assert dict(never.details) == {"reason": "no_passing_test"}
        await harness.plant_test_run(wf, passed=True)
        # A graph change makes a new digest: the passing test was of another draft.
        await harness.edit(
            wf, g=_hook(["data.code:keep", "data.code:more"], [("hook", "keep"), ("keep", "more")])
        )
        changed = await harness.publish(wf, tested=False)
        assert changed.error_code == "workflow.test_not_passed"
        assert dict(changed.details) == {"reason": "no_passing_test"}
        assert (await harness.workflow_state(wf)).last_test is None

    async def test_publish_after_a_passing_test_of_the_same_digest_is_not_refused(
        self, harness: M08Harness
    ) -> None:
        wf = await _created(harness, _hook(["data.code:keep"], [("hook", "keep")]))
        await harness.plant_test_run(wf, passed=False)
        passed = await harness.plant_test_run(wf, passed=True)
        # A rename is not in the digest, so it needs no new test.
        await harness.edit(wf, name="renamed")
        state = await harness.workflow_state(wf)
        assert state.last_test is not None and state.last_test.run_id == passed
        out = await harness.publish(wf, tested=False)
        assert out.error_code is None and out.version is not None
        assert ("workflows.tests.overridden", "ui") not in await harness.audit(wf)

    async def test_cancelled_test_runs_do_not_count_as_the_latest(
        self, harness: M08Harness
    ) -> None:
        wf = await _created(harness, _hook(["data.code:keep"], [("hook", "keep")]))
        passed = await harness.plant_test_run(wf, passed=True)
        started = await harness.start_test_run(wf, {})
        assert started.error_code is None
        run_id, _ = started.value
        assert (await harness.finish_test_run(run_id, event="run.run.cancelled")).error_code is None
        state = await harness.workflow_state(wf)
        assert state.last_test is not None and state.last_test.run_id == passed
        assert (await harness.publish(wf, tested=False)).error_code is None

    async def test_a_running_test_is_not_the_latest_completed_test(
        self, harness: M08Harness
    ) -> None:
        wf = await _created(harness, _hook(["data.code:keep"], [("hook", "keep")]))
        started = await harness.start_test_run(wf, {})
        assert started.error_code is None
        assert (await harness.workflow_state(wf)).last_test is None
        refused = await harness.publish(wf, tested=False)
        assert dict(refused.details) == {"reason": "no_passing_test"}
        run_id, _ = started.value
        assert (await harness.finish_test_run(run_id)).error_code is None
        state = await harness.workflow_state(wf)
        assert state.last_test is not None
        assert (state.last_test.run_id, state.last_test.outcome) == (run_id, "passed")
        # A redelivered terminal event changes nothing.
        await harness.finish_test_run(run_id, event="run.run.failed")
        state = await harness.workflow_state(wf)
        assert state.last_test is not None and state.last_test.outcome == "passed"
        assert (await harness.publish(wf, tested=False)).error_code is None

    async def test_publish_override_by_a_person_is_audited_and_recorded_on_the_version(
        self, harness: M08Harness
    ) -> None:
        wf = await _created(harness, _hook(["data.code:keep"], [("hook", "keep")]))
        await harness.plant_test_run(wf, passed=False)
        out = await harness.publish(wf, tested=False, override_reason="the feed is down today")
        assert out.error_code is None and out.version is not None
        actions = [action for action, _ in await harness.audit(wf)]
        assert "workflows.tests.overridden" in actions
        reason = await harness.version_override_reason(wf, out.version.version)
        assert reason == "the feed is down today"
        events = [p for t, p in await harness.events(wf) if t == "workflows.version.published"]
        assert events[-1]["tests_overridden"] is True
        assert "the feed is down today" not in str(events)
        for wrong in ("", "x" * 501):
            again = await harness.publish(wf, tested=False, override_reason=wrong)
            assert again.error_code == "request.validation"

    async def test_publish_override_from_a_run_is_refused(self, harness: M08Harness) -> None:
        wf = await _created(harness, _hook(["data.code:keep"], [("hook", "keep")]))
        await harness.plant_test_run(wf, passed=False)
        assistant = harness.as_assistant("usr_default")
        approved = await assistant.approve_change(wf, "publishWorkflow")
        out = await assistant.publish(
            wf, tested=False, override_reason="publish anyway", approved_action_id=approved
        )
        assert out.error_code == "request.validation"
        assert dict(out.details).get("field") == "override_failing_tests"
        assert (await harness.workflow_state(wf)).current_version is None
        assert not await harness.approval_used(approved)

    async def test_publish_rechecks_the_gate_under_the_draft_row_lock(
        self, harness: M08Harness
    ) -> None:
        wf = await _created(harness, _hook(["data.code:keep"], [("hook", "keep")]))
        await harness.plant_test_run(wf, passed=True)

        async def a_newer_failure() -> None:
            await harness.plant_test_run(wf, passed=False)

        out = await harness.publish_interleaved(wf, a_newer_failure, at="before_lock")
        assert out.error_code == "workflow.test_not_passed"
        assert dict(out.details)["reason"] == "last_test_failed"
        assert (await harness.workflow_state(wf)).current_version is None

    async def test_a_test_of_the_same_digest_finishing_during_publish_waits_for_its_commit(
        self, harness: M08Harness
    ) -> None:
        wf = await _created(harness, _hook(["data.code:keep"], [("hook", "keep")]))
        started = await harness.start_test_run(wf, {})
        assert started.error_code is None
        running, _ = started.value
        await harness.plant_test_run(wf, passed=True)

        async def finish_failed() -> None:
            await harness.finish_test_run(running, event="run.run.failed")

        out = await harness.publish_interleaved(wf, finish_failed, at="under_lock")
        assert out.error_code is None and out.version is not None
        # The finish waited for the commit: it is the latest test now, after the version.
        state = await harness.workflow_state(wf)
        assert state.current_version == out.version.version
        assert state.last_test is not None
        assert (state.last_test.run_id, state.last_test.outcome) == (running, "failed")

    async def test_second_create_in_a_workflow_build_is_build_target_exists_naming_the_first(
        self, harness: M08Harness
    ) -> None:
        builder = harness.as_assistant("usr_default", build_mode="build_workflow")
        first = await builder.create(_hook(), name="digest")
        assert first.error_code is None and first.workflow_id
        second = await builder.create(_hook(), name="digest again")
        assert second.error_code == "workflow.build_target_exists"
        assert dict(second.details) == {"workflow_id": first.workflow_id}

    async def test_second_create_in_a_workflow_build_is_refused_and_helper_agents_are_not(
        self, harness: M08Harness
    ) -> None:
        builder = harness.as_assistant("usr_default", build_mode="build_workflow")
        assert (await builder.create(_hook())).error_code is None
        assert (await builder.create(_hook())).error_code == "workflow.build_target_exists"
        # A conversation whose own target is an agent may create workflows: they are helpers.
        agent_build = harness.as_assistant("usr_default", build_mode="build_agent")
        assert (await agent_build.create(_hook())).error_code is None
        assert (await agent_build.create(_hook())).error_code is None
        # So may a person, any number of times.
        assert (await harness.create(_hook())).error_code is None
        assert (await harness.create(_hook())).error_code is None

    async def test_create_after_the_first_was_deleted_is_admitted(
        self, harness: M08Harness
    ) -> None:
        builder = harness.as_assistant("usr_default", build_mode="build_workflow")
        first = await builder.create(_hook())
        assert first.error_code is None and first.workflow_id
        assert (await harness.delete(first.workflow_id)).error_code is None
        again = await builder.create(_hook())
        assert again.error_code is None and again.workflow_id != first.workflow_id

    async def test_expression_golden_set_passes(self, harness: M08Harness) -> None:
        import importlib

        library = await harness.library()
        # Phase 4 Task 2 ships the golden set with ``failures(library) -> list`` beside it.
        golden = importlib.import_module("oaf_kernel.expressions.golden")
        assert golden.failures(library) == []

    async def test_missing_field_is_error_not_null(self, harness: M08Harness) -> None:
        library = await harness.library()
        from oaf_kernel.contracts.m08_workflows import ExpressionError

        scope = _scope({"name": "a"})
        try:
            library.evaluate(library.parse("item.vip"), scope)
        except ExpressionError as exc:
            assert exc.problem.code == "expression.field_missing"
            assert exc.problem.params == {"field": "vip", "item_index": 0}
        else:
            raise AssertionError("a missing field is an error, never null")

    async def test_text_holes_render_every_json_type(self, harness: M08Harness) -> None:
        library = await harness.library()
        scope = _scope(
            {"s": "x", "i": 2.0, "d": 2.5, "t": True, "n": None, "l": [1.0], "m": {"k": "v"}}
        )
        rendered = library.render(
            "{{item.s}}|{{item.i}}|{{item.d}}|{{item.t}}|{{item.n}}|{{item.l}}|{{item.m}}", scope
        )
        assert rendered == 'x|2|2.5|true||[1]|{"k":"v"}'

    async def test_mixed_int_double_arithmetic(self, harness: M08Harness) -> None:
        library = await harness.library()
        scope = _scope({"a": 1.5})
        assert library.evaluate(library.parse("item.a + 1"), scope) == 2.5
        assert library.evaluate(library.parse("item.a > 1"), scope) is True

    async def test_expression_bounds_are_node_errors(self, harness: M08Harness) -> None:
        library = await harness.library()
        from oaf_kernel.contracts.m08_workflows import DEFAULT_BOUNDS, ExpressionError

        try:
            library.parse(
                "(" * (DEFAULT_BOUNDS.max_depth + 1) + "1" + ")" * (DEFAULT_BOUNDS.max_depth + 1)
            )
        except ExpressionError as exc:
            assert exc.problem.code == "expression.limit_exceeded"
            assert exc.problem.params == {"bound": "max_depth"}
        else:
            raise AssertionError("nesting past the bound is refused before the parser")

    # --- what is stored -----------------------------------------------------------------------

    async def test_code_node_source_is_stored_not_run(self, harness: M08Harness) -> None:
        source = "def run(item):\n    raise SystemExit('would stop the platform')\n"
        wf = await _created(
            harness, _hook([node("data.code:code", source=source)], [("hook", "code")])
        )
        started = await harness.start_test_run(wf, {})
        v = await harness.publish(wf)
        assert v.version is not None
        frozen = await harness.workflows.get_frozen(await harness.caller(), v.version)
        assert frozen.node("code").settings["source"] == source
        snapshot = await harness.test_run_definition(started.value[0])
        assert snapshot.node("code").settings["source"] == source

    async def test_export_for_tenant_contains_no_secret(self, harness: M08Harness) -> None:
        await harness.add_tool("http.request", 1)
        conn = await harness.add_connection()
        wf = await _created(
            harness, _hook([node("tool.call:call", connection_id=conn)], [("hook", "call")])
        )
        await harness.publish(wf)
        text = await harness.export_text()
        assert conn in text and harness.planted_secret not in text

    # --- the upgrade check --------------------------------------------------------------------

    async def test_upgrade_check_reports_missing_node_kind_or_tool(
        self, harness: M08Harness
    ) -> None:
        await harness.add_tool("http.request", 1)
        wf = await _created(harness, _hook(["tool.call:call"], [("hook", "call")]))
        await harness.publish(wf)
        full = PlatformRelease(
            version="next",
            node_kinds=frozenset({"trigger.webhook@1", "tool.call@1"}),
            tools=frozenset({("http.request", 1)}),
        )
        assert [p for p in (await harness.upgrade_check(full)).value if p.workflow_id == wf] == []
        short = PlatformRelease(version="next", node_kinds=frozenset({"trigger.webhook@1"}))
        found = {
            (p.kind, p.ref)
            for p in (await harness.upgrade_check(short)).value
            if p.workflow_id == wf
        }
        assert found == {("node_kind_missing", "tool.call@1"), ("tool_missing", "http.request@1")}

    async def test_upgrade_check_runs_every_workflows_tests_and_lists_failures(
        self, harness: M08Harness
    ) -> None:
        good = await _created(harness, _hook())
        bad = await _created(harness, _hook())
        case = TestCase(input={}, assertions=[ExactFields(fields={"ok": True})])
        await harness.add_test(good, case, output={"ok": True})
        failing = await harness.add_test(bad, case, output={"ok": True})
        await harness.publish(good)
        await harness.publish(bad)
        await harness.rescript_test(bad, failing, {"ok": False})
        out = await harness.upgrade_check(PlatformRelease(version="next"))
        assert out.error_code is None  # the tests never block the return
        assert await harness.upgrade_test_failures(good) == []
        assert await harness.upgrade_test_failures(bad) == [failing]

    # --- triggers -----------------------------------------------------------------------------

    async def test_publish_and_stop_toggle_triggers_through_m11(self, harness: M08Harness) -> None:
        wf = await _created(harness, _hook())
        await harness.publish(wf)
        await harness.stop(wf)
        await harness.lock(wf)
        await harness.publish(wf)
        assert await harness.trigger_toggles(wf) == [True, False, True]

    async def test_trigger_nodes_keep_node_ids_across_republish(self, harness: M08Harness) -> None:
        g = graph(["trigger.webhook:hook", "trigger.schedule:nightly", "trigger.manual:button"])
        wf = await _created(harness, g)
        one = await harness.publish(wf)
        await harness.stop(wf)
        await harness.lock(wf)
        await harness.edit(
            wf,
            g=graph(
                [
                    "trigger.webhook:hook",
                    "trigger.schedule:nightly",
                    "trigger.manual:button",
                    "data.code:new",
                ],
                [("hook", "new")],
            ),
        )
        two = await harness.publish(wf)
        assert one.version is not None and two.version is not None
        ctx = await harness.caller()
        first = await harness.workflows.trigger_nodes(ctx, one.version)
        second = await harness.workflows.trigger_nodes(ctx, two.version)
        assert [(t.node_id, t.kind) for t in first] == [
            ("hook", "webhook"),
            ("nightly", "schedule"),
        ]
        assert [(t.node_id, t.kind) for t in second] == [(t.node_id, t.kind) for t in first]

    # --- tests and test runs ------------------------------------------------------------------

    async def test_test_run_resumes_on_its_snapshot_after_draft_changes(
        self, harness: M08Harness
    ) -> None:
        wf = await _created(harness, _hook(["data.code:as_tested"], [("hook", "as_tested")]))
        started = await harness.start_test_run(wf, {"q": 1})
        assert started.error_code is None
        await harness.edit(wf, g=_hook(["data.code:edited"], [("hook", "edited")]))
        run_id = started.value[0]
        first = await harness.test_run_definition(run_id)
        again = await harness.test_run_definition(run_id)
        assert [n.id for n in first.nodes] == [n.id for n in again.nodes] == ["hook", "as_tested"]
        assert first.version is None and first.test_snapshot_id == started.value[1]

    async def test_test_result_written_by_event_job_only(self, harness: M08Harness) -> None:
        wf = await _created(harness, _hook())
        case = TestCase(input={}, assertions=[ExactFields(fields={"ok": True})])
        await harness.add_test(wf, case)
        ran = await harness.run_tests(wf)
        assert ran.error_code is None
        _, (run_id,) = ran.value
        refused = await harness.finish_test_run(run_id, output={"ok": True}, writer="session")
        assert refused.error_code is not None
        assert await harness.test_results(wf) == []
        assert (await harness.finish_test_run(run_id, output={"ok": True})).error_code is None
        results = await harness.test_results(wf)
        assert [(r.passed, r.written_by) for r in results] == [(True, "job")]
        completed = [p for t, p in await harness.events(wf) if t == "workflows.test_run.completed"]
        assert completed == [{"workflow_id": wf, "passed": 1, "failed": 0}]

    async def test_assertion_on_named_node_output(self, harness: M08Harness) -> None:
        wf = await _created(harness, _hook(["data.code:keep"], [("hook", "keep")]))
        case = TestCase(input={}, assertions=[Contains(path="items.0.email", text="@example.com")])
        await harness.add_test(wf, case, node_id="keep")
        ran = await harness.run_tests(wf)
        _, (run_id,) = ran.value
        await harness.finish_test_run(
            run_id,
            output={"items": [{"email": "nobody"}]},  # the run's output is not what is asserted
            node_items={"keep": [{"email": "a@example.com"}]},
        )
        assert [r.passed for r in await harness.test_results(wf)] == [True]
        ran = await harness.run_tests(wf)
        _, (run_id,) = ran.value
        await harness.finish_test_run(run_id, output={}, node_items={"keep": [{"email": "none"}]})
        assert [r.passed for r in await harness.test_results(wf)] == [True, False]

    async def test_unreferenced_test_snapshot_removed_after_retention(
        self, harness: M08Harness
    ) -> None:
        wf = await _created(harness, _hook())
        await harness.add_test(wf, TestCase(input={}, assertions=[ExactFields(fields={"ok": 1})]))
        old = await harness.run_tests(wf)
        old_snapshot, (old_run,) = old.value
        await harness.finish_test_run(old_run, output={"ok": 1})
        # Started as long ago as the old one, and still running: its snapshot stays.
        pending = await harness.start_test_run(wf, {})
        await harness.advance(timedelta(days=31))
        new = await harness.run_tests(wf)
        new_snapshot, (new_run,) = new.value
        await harness.finish_test_run(new_run, output={"ok": 1})
        await harness.retention_sweep(timedelta(days=30))
        assert not await harness.snapshot_exists(old_snapshot)
        assert await harness.snapshot_exists(new_snapshot)
        assert await harness.snapshot_exists(pending.value[1])

    async def test_quick_agent_run_names_workflow_version_and_node(
        self, harness: M08Harness
    ) -> None:
        quick = {"prompt": "Summarise", "model": await harness.default_model()}
        wf = await _created(
            harness,
            _hook([node("agent.quick:summary", quick_agent=quick)], [_hook_to_agent("summary")]),
        )
        v = await harness.publish(wf)
        assert v.error_code is None and v.version is not None, v
        ref = DefinitionRef(kind="quick_agent", id=wf, version=v.version.version, node_id="summary")
        frozen = await harness.workflows.get_frozen(
            await harness.caller(), WorkflowVersionRef(workflow_id=ref.id, version=ref.version or 0)
        )
        assert frozen.node(ref.node_id or "").settings["quick_agent"]["prompt"] == "Summarise"
        started = await harness.start_test_run(wf, {})
        test_ref = DefinitionRef(
            kind="quick_agent", id=wf, test_snapshot_id=started.value[1], node_id="summary"
        )
        snapshot = await harness.test_run_definition(started.value[0])
        assert snapshot.test_snapshot_id == test_ref.test_snapshot_id

    async def test_quick_agent_run_reads_its_own_version_and_pinned_engine(
        self, harness: M08Harness
    ) -> None:
        """P4S-39: publish pins each quick node's newest ``minimal`` version, and the quick-agent
        run reads its own parent version -- node and pin -- under its own credential."""
        await harness.add_minimal_engine("99.0.0", {"verbosity"})
        model = await harness.default_model()
        quick = {"prompt": "Summarise", "model": model, "settings": {"verbosity": "low"}}
        g = _hook(
            [
                node("agent.quick:summary", quick_agent=quick),
                node("agent.quick:triage", quick_agent={"prompt": "Triage", "model": model}),
                "data.code:keep",
            ],
            [_hook_to_agent("summary"), ("summary", "triage"), ("triage", "keep")],
        )
        wf = await _created(harness, g)
        v = await harness.publish(wf)
        assert v.error_code is None and v.version is not None, v
        ref = DefinitionRef(kind="quick_agent", id=wf, version=v.version.version, node_id="summary")
        run = await harness.quick_agent_run(ref)
        frozen = await harness.workflows.get_frozen(run, v.version)
        assert (frozen.workflow_id, frozen.version) == (wf, v.version.version)
        assert frozen.node("summary").settings["quick_agent"]["prompt"] == "Summarise"
        # One entry per agent.quick node, and only those.
        assert frozen.quick_agent_engines == {"summary": "99.0.0", "triage": "99.0.0"}
        engine = await harness.minimal_engine(frozen.quick_agent_engines["summary"])
        assert (engine.engine_id, engine.version) == ("minimal", "99.0.0")
        info = ModelInfo(
            model_name=model["model_name"],
            provider_id=model["provider_id"],
            capabilities=ModelCapabilities(tools=True, reasoning_modes=[]),
            context_window=1,
        )
        # The settings the version was admitted on are ones its pinned engine supports.
        validate_settings(
            engine, AgentEngineSettings.model_validate(quick["settings"]), info, protocol=None
        )

    async def test_quick_agent_run_refused_other_versions(self, harness: M08Harness) -> None:
        """P4S-39: under the quick-agent run's credential every other version answers exactly what
        an unknown version answers; a test run's quick-agent child reads its own snapshot only."""
        child = await _created(harness, graph(["trigger.workflow:entry"]))
        await harness.publish(child)
        on_error = await _created(harness, graph(["trigger.workflow:entry"]))
        await harness.publish(on_error)
        other = await _created(harness, _hook())
        await harness.publish(other)
        quick = {"prompt": "Summarise", "model": await harness.default_model()}
        g = _hook(
            [
                node("agent.quick:summary", quick_agent=quick),
                node("logic.subworkflow:child", workflow_id=child),
            ],
            [_hook_to_agent("summary"), ("summary", "child")],
        )
        wf = await _created(harness, g, settings=WorkflowSettings(error_workflow_id=on_error))
        one = await harness.publish(wf)
        assert one.error_code is None and one.version is not None, one
        await harness.stop(wf)
        assert (await harness.lock(wf)).error_code is None
        assert (await harness.edit(wf, name="renamed")).error_code is None
        two = await harness.publish(wf)
        assert two.error_code is None and two.version is not None, two
        frozen_one = await harness.workflows.get_frozen(await harness.caller(), one.version)
        assert frozen_one.workflow_pins["child"].workflow_id == child
        assert frozen_one.error_workflow is not None
        run = await harness.quick_agent_run(
            DefinitionRef(kind="quick_agent", id=wf, version=1, node_id="summary")
        )
        assert (await harness.workflows.get_frozen(run, one.version)).version == 1
        unknown = await _refusal(
            harness.workflows.get_frozen(run, WorkflowVersionRef(workflow_id=wf, version=99))
        )
        assert unknown is not None and unknown[0] == "workflow.version_not_found", unknown
        for ref in (
            two.version,  # another version of the same workflow
            WorkflowVersionRef(workflow_id=other, version=1),  # another workflow's version
            frozen_one.workflow_pins["child"],  # the parent version's sub-workflow pin
            frozen_one.error_workflow,  # and its error workflow
        ):
            assert await _refusal(harness.workflows.get_frozen(run, ref)) == unknown, ref
        # A test run's quick-agent child: its own snapshot through get_test_snapshot, no other.
        first = await harness.start_test_run(wf, {})
        second = await harness.start_test_run(wf, {})
        own, foreign = first.value[1], second.value[1]
        test_child = await harness.quick_agent_run(
            DefinitionRef(kind="quick_agent", id=wf, test_snapshot_id=own, node_id="summary")
        )
        snapshot = await harness.workflows.get_test_snapshot(test_child, own)
        assert snapshot.test_snapshot_id == own and set(snapshot.quick_agent_engines) == {"summary"}
        # Never through get_frozen: its version_ref names a snapshot, not a published version.
        assert await _refusal(harness.workflows.get_frozen(test_child, one.version)) == unknown
        for snapshot_id in (foreign, "wfs_" + "0" * 32):
            assert (
                await _refused(harness.workflows.get_test_snapshot(test_child, snapshot_id))
                == "workflow.snapshot_not_found"
            ), snapshot_id
        assert (
            await _refused(harness.workflows.get_test_snapshot(run, own))
            == "workflow.snapshot_not_found"
        )

    async def test_publish_reuses_the_tested_quick_agent_engine(self, harness: M08Harness) -> None:
        """P4S-39: a test snapshot pins minimal N; once N+1 ships, publishing the same draft
        revision pins N and checks on N; after a draft change publish pins and checks on N+1.
        Versions are ordered as numbers (99.10.0 is newer than 99.9.0), and the snapshot reused
        is the latest one of the revision."""
        await harness.add_minimal_engine("99.9.0", {"verbosity"})
        model = await harness.default_model()
        tuned = {"prompt": "Summarise", "model": model, "settings": {"verbosity": "low"}}
        wf = await _created(
            harness,
            _hook([node("agent.quick:summary", quick_agent=tuned)], [_hook_to_agent("summary")]),
        )
        first = await harness.start_test_run(wf, {})
        tested = await harness.test_run_definition(first.value[0])
        assert tested.quick_agent_engines == {"summary": "99.9.0"}
        await harness.add_minimal_engine("99.10.0", {"verbosity"})
        second = await harness.start_test_run(wf, {})
        tested = await harness.test_run_definition(second.value[0])
        assert tested.quick_agent_engines == {"summary": "99.10.0"}
        # N+1 drops the setting: checked on N+1, this draft would be refused.
        await harness.add_minimal_engine("99.11.0", ())
        one = await harness.publish(wf)
        assert one.error_code is None and one.version is not None, one
        frozen = await harness.workflows.get_frozen(await harness.caller(), one.version)
        assert frozen.quick_agent_engines == {"summary": "99.10.0"}
        # A draft change: no snapshot of this revision, so the newest version is pinned.
        plain = {"prompt": "Summarise", "model": model}
        await harness.stop(wf)
        assert (await harness.lock(wf)).error_code is None
        edited = await harness.edit(
            wf,
            g=_hook([node("agent.quick:summary", quick_agent=plain)], [_hook_to_agent("summary")]),
        )
        assert edited.error_code is None, edited
        two = await harness.publish(wf)
        assert two.error_code is None and two.version is not None, two
        frozen = await harness.workflows.get_frozen(await harness.caller(), two.version)
        assert frozen.quick_agent_engines == {"summary": "99.11.0"}
        # And the check runs on that newest pin: the tuned settings are refused on it.
        await harness.stop(wf)
        assert (await harness.lock(wf)).error_code is None
        back = await harness.edit(
            wf,
            g=_hook([node("agent.quick:summary", quick_agent=tuned)], [_hook_to_agent("summary")]),
        )
        assert back.error_code is None, back
        refused = await harness.publish(wf)
        assert refused.error_code == "workflow.quick_agent_invalid", refused
        assert refused.details.get("node_id") == "summary", refused
        # The engine's own code, so the refusal is the pinned descriptor rejecting `verbosity`
        # (99.11.0 supports none) and not a model or a request-shape refusal reaching the same
        # wrapper code. 99.10.0 supports it, so this cause can only come from the newer pin.
        assert refused.details.get("cause") == "engine.setting_unsupported", refused
        # OpenAgenticFramework#769: and it names the setting, the rule, and what the pinned
        # engine takes instead, so whoever reads it knows what to change.
        assert refused.details == {
            "node_id": "summary",
            "cause": "engine.setting_unsupported",
            "setting": "quick_agent.settings.verbosity",
            "reason": "unsupported",
            "unsupported": ["verbosity"],
            "supported": [],
        }, refused

    async def test_publish_refuses_private_or_internal_allowed_host(
        self, harness: M08Harness
    ) -> None:
        for host in (
            "10.0.0.1",
            "127.0.0.1",
            "169.254.169.254",
            "100.64.0.1",
            "oaf-api",
            "db.internal",
        ):
            out = await harness.create(_hook(), settings=WorkflowSettings(allowed_hosts=[host]))
            assert out.error_code == "workflow.allowed_host_invalid", host
        ok = await _created(
            harness, _hook(), settings=WorkflowSettings(allowed_hosts=["api.example.com"])
        )
        assert (await harness.publish(ok)).error_code is None

    # --- the assistant ------------------------------------------------------------------------

    async def test_assistant_run_credential_admitted_only_for_allowed_operations(
        self, harness: M08Harness
    ) -> None:
        wf = await _created(harness.as_user("usr_ana"), _hook())
        narrow = harness.as_assistant(
            "usr_ana", allowed_operations={"getWorkflow", "updateWorkflowDraft"}
        )
        assert (await narrow.edit(wf, name="by the assistant")).error_code is None
        assert (await narrow.publish(wf)).error_code == "auth.forbidden"
        assert (await narrow.delete(wf)).error_code in {
            "auth.forbidden",
            "auth.credential_kind_not_accepted",
        }

    async def test_assistant_publish_without_approved_action_is_refused(
        self, harness: M08Harness
    ) -> None:
        ana = harness.as_user("usr_ana")
        wf = await _created(ana, _hook())
        assistant = harness.as_assistant("usr_ana")
        assert (await assistant.publish(wf)).error_code == "workflow.confirmation_required"
        run = await assistant.start_test_run(wf, {})
        assert run.error_code == "workflow.confirmation_required"
        assert (await ana.publish(wf)).error_code is None

    async def test_publish_refused_when_draft_changed_after_approval(
        self, harness: M08Harness
    ) -> None:
        ana = harness.as_user("usr_ana")
        wf = await _created(ana, _hook())
        assistant = harness.as_assistant("usr_ana")
        act = await assistant.approve_change(wf, "publishWorkflow")
        await ana.edit(wf, name="later")
        refused = await assistant.publish(wf, approved_action_id=act)
        assert refused.error_code in {
            "pending_action.changed_since_approval",
            "pending_action.not_approved",
        }
        assert await harness.versions(wf) == []

    # --- the database ---------------------------------------------------------------------------

    async def test_job_credential_admitted_only_on_listed_tables(self, harness: M08Harness) -> None:
        assert await harness.tables_job_credential_may_write() == JOB_WRITE_TABLES

    async def test_every_change_is_audited(self, harness: M08Harness) -> None:
        wf = await _created(harness, _hook())
        await harness.edit(wf, name="x")
        await harness.publish(wf)
        await harness.stop(wf)
        actions = await harness.audited_actions(wf)
        assert {
            "workflows.workflow.created",
            "workflows.draft.updated",
            "workflows.version.published",
            "workflows.workflow.stopped",
        } <= actions

    async def test_workflow_errors_have_en_and_es(self, harness: M08Harness) -> None:
        en, es = load_messages("en"), load_messages("es")
        assert ERROR_CODES == {code: row[0] for code, row in SECTION_5.items()}
        for code, (_, text_en, text_es) in SECTION_5.items():
            assert (en.get(code), es.get(code)) == (text_en, text_es), code
        for key, (text_en, text_es) in GRAPH_REASON_TEXTS.items():
            assert (en.get(key), es.get(key)) == (text_en, text_es), key


def _scope(item: dict[str, Any]) -> Any:
    from datetime import UTC, datetime

    from oaf_kernel.contracts.m08_workflows import RunScope, Scope

    return Scope(
        item=item,
        node={},
        run=RunScope(id="run_x", workflow_version=1, started_at=datetime(2026, 1, 1, tzinfo=UTC)),
        vars={},
    )


# --- the confirmation read M09 makes over the listener (oaf-kernel#228) -------------------------

#: The suite's names, in order (oaf-kernel#228).
CONFIRMATION_READ_NAMES = (
    "test_confirmation_read_admitted_on_the_target_the_change_confirms",
    "test_confirmation_read_refused_on_a_target_the_change_does_not_confirm",
    "test_confirmation_read_refused_without_the_served_operation_or_its_binding",
    "test_a_person_reads_the_draft_with_no_confirmation",
    "test_a_publish_follow_reads_the_live_version_as_the_publish",
    "test_a_follow_read_refused_without_the_publish_or_on_another_workflow",
)


class M08ConfirmationReadHarness(M08Harness, Protocol):
    """``M08Harness`` plus the internal listener.

    ``internal`` is ``WorkflowsInternalV1`` as ``oaf-orchestrator`` calls it: the fake directly,
    the real module through its internal listener as service ``orchestrator``, reading the
    credential bound with ``bind_credential``."""

    def internal(self) -> WorkflowsInternalV1: ...


async def _confirmation_draft(
    harness: M08ConfirmationReadHarness, user: str, name: str
) -> tuple[str, int]:
    """A workflow of ``user`` with an edited draft, and the draft's revision: what an
    ``assistant_change`` confirms, and what its view renders."""
    acting = harness.as_user(user)
    wf = await _created(acting, _hook(), name=name)
    edited = await acting.edit(wf, g=_hook(["transform.set:set"], [("hook", "set")]))
    assert edited.error_code is None, edited
    return wf, await acting.revision(wf)


def _confirmation_request(
    wf: str,
    revision: int,
    *,
    operation_id: str | None = "createPendingAction",
    confirms: TargetRef | None = None,
) -> ApprovalViewRequest:
    """The call M09 makes while creating the ``assistant_change``: the draft to render, the public
    operation it is serving and the one target that change confirms."""
    return ApprovalViewRequest(
        workflow_id=wf,
        revision=revision,
        operation_id=operation_id,
        confirmed_target=confirms,
    )


async def _confirmation_view(
    harness: M08ConfirmationReadHarness, ctx: TenantContext, request: ApprovalViewRequest
) -> ApprovalView:
    with bind_credential(ctx):
        return (await harness.internal().approval_view(request)).view


async def _confirmation_code(
    harness: M08ConfirmationReadHarness, ctx: TenantContext, request: ApprovalViewRequest
) -> str | None:
    try:
        await _confirmation_view(harness, ctx, request)
    except ApiError as exc:
        return exc.code
    return None


@register_suite
class M08ConfirmationReadSuite(ContractSuite):
    """``WorkflowsInternalV1.approval_view``: the draft M09 renders for an ``assistant_change``
    whose target is a workflow (R26, R12 option A; oaf-kernel#228). ``harness`` is an
    ``M08ConfirmationReadHarness``.

    M09 creates the pending action in another process, so the two values that decide the read for
    the assistant's run travel on the request: the public operation being served and the one target
    the change confirms. Every refusal below is paired with the same call admitted on the confirmed
    target, so a refusal cannot pass because nothing works at all."""

    async def test_confirmation_read_admitted_on_the_target_the_change_confirms(
        self, harness: M08ConfirmationReadHarness
    ) -> None:
        wf, revision = await _confirmation_draft(harness, "usr_ana", "A")
        run = await harness.as_assistant("usr_ana").caller()
        confirms = TargetRef(kind="workflow", id=wf)
        view = await _confirmation_view(
            harness, run, _confirmation_request(wf, revision, confirms=confirms)
        )
        # The draft against the published version -- none here, so every node is ``added`` (R26).
        assert ("node", "set", "added") in {(d.target, d.id, d.change) for d in view.diff}
        assert view.content_hash
        # The binding admits the read; it does not answer it. The operation's own refusal still
        # stands on the very same confirmed target.
        stale = _confirmation_request(wf, revision - 1, confirms=confirms)
        assert await _confirmation_code(harness, run, stale) == (
            "pending_action.changed_since_approval"
        )

    async def test_confirmation_read_refused_on_a_target_the_change_does_not_confirm(
        self, harness: M08ConfirmationReadHarness
    ) -> None:
        wf, revision = await _confirmation_draft(harness, "usr_ana", "A")
        other, other_revision = await _confirmation_draft(harness, "usr_ana", "B")
        run = await harness.as_assistant("usr_ana").caller()
        # B's draft under a change that confirms A: refused, though Ana may read B herself and the
        # run acts on her behalf.
        assert (
            await _confirmation_code(
                harness,
                run,
                _confirmation_request(
                    other, other_revision, confirms=TargetRef(kind="workflow", id=wf)
                ),
            )
            == "auth.forbidden"
        )
        # A confirmation of an agent reaches no workflow here: the kind of the confirmed target
        # decides which module renders the draft.
        assert (
            await _confirmation_code(
                harness,
                run,
                _confirmation_request(
                    wf, revision, confirms=TargetRef(kind="agent", id="agt_" + "0" * 32)
                ),
            )
            == "auth.forbidden"
        )
        # The controls: each draft on its own confirmation.
        for target, at in ((wf, revision), (other, other_revision)):
            admitted = await _confirmation_view(
                harness,
                run,
                _confirmation_request(target, at, confirms=TargetRef(kind="workflow", id=target)),
            )
            assert admitted.content_hash

    async def test_confirmation_read_refused_without_the_served_operation_or_its_binding(
        self, harness: M08ConfirmationReadHarness
    ) -> None:
        wf, revision = await _confirmation_draft(harness, "usr_ana", "A")
        run = await harness.as_assistant("usr_ana").caller()
        confirms = TargetRef(kind="workflow", id=wf)
        # No operation served (an older caller, or one that forgot): M1 sees no operation, so the
        # named read is admitted by nothing.
        assert (
            await _confirmation_code(
                harness,
                run,
                _confirmation_request(wf, revision, operation_id=None, confirms=confirms),
            )
            == "auth.forbidden"
        )
        # The operation, with no binding resolved: a named read reaches no target at all.
        assert (
            await _confirmation_code(
                harness, run, _confirmation_request(wf, revision, confirms=None)
            )
            == "auth.forbidden"
        )
        # An operation that names no confirmation read, though the assistant may serve it.
        assert (
            await _confirmation_code(
                harness,
                run,
                _confirmation_request(
                    wf, revision, operation_id="publishWorkflow", confirms=confirms
                ),
            )
            == "auth.forbidden"
        )
        # The control: the operation M09 serves, bound to the target it confirms.
        assert (
            await _confirmation_view(
                harness, run, _confirmation_request(wf, revision, confirms=confirms)
            )
        ).content_hash

    async def test_a_person_reads_the_draft_with_no_confirmation(
        self, harness: M08ConfirmationReadHarness
    ) -> None:
        """The door narrows the assistant's run and nothing else: the secondary-read rule is for a
        ``run (on-behalf-of)`` only (R12), so a person's own read is decided as before."""
        wf, revision = await _confirmation_draft(harness, "usr_ana", "A")
        ana = await harness.as_user("usr_ana").caller()
        view = await _confirmation_view(
            harness, ana, _confirmation_request(wf, revision, operation_id=None)
        )
        assert view.content_hash
        # And her own read is still her own: a draft she cannot see is not there for her either.
        hers, at = await _confirmation_draft(harness, "usr_bo", "B")
        assert (
            await _confirmation_code(
                harness, ana, _confirmation_request(hers, at, operation_id=None)
            )
            == "workflow.not_found"
        )

    # --- the reads inside a publish's trigger follow (OpenAgenticFramework#562) ---------------

    async def test_a_publish_follow_reads_the_live_version_as_the_publish(
        self, harness: M08ConfirmationReadHarness
    ) -> None:
        """M11 arms a just-published workflow's triggers under the publisher's credential, from
        another process: with ``FOLLOW_OPERATION`` the assistant's run reads the live version and
        its trigger nodes, decided as the publish it serves. A person reads them as before."""
        acting = harness.as_user("usr_ana")
        wf = await _created(acting, _hook(), name="Armed")
        published = await acting.publish(wf)
        assert published.error_code is None, published
        run = await harness.as_assistant("usr_ana").caller()
        with bind_credential(run):
            live = await harness.internal().current_published(
                CurrentPublishedRequest(workflow_id=wf, operation_id=FOLLOW_OPERATION)
            )
            nodes = await harness.internal().trigger_nodes(
                TriggerNodesRequest(ref=live.ref, operation_id=FOLLOW_OPERATION)
            )
        assert live.ref.workflow_id == wf and live.ref.version == (await acting.versions(wf))[-1]
        assert [n.node_id for n in nodes.nodes] == ["hook"]
        ana = await acting.caller()
        with bind_credential(ana):
            hers = await harness.internal().current_published(
                CurrentPublishedRequest(workflow_id=wf)
            )
        assert hers.ref == live.ref

    async def test_a_follow_read_refused_without_the_publish_or_on_another_workflow(
        self, harness: M08ConfirmationReadHarness
    ) -> None:
        acting = harness.as_user("usr_ana")
        wf = await _created(acting, _hook(), name="Armed")
        assert (await acting.publish(wf)).error_code is None
        bo = harness.as_user("usr_bo")
        hers = await _created(bo, _hook(), name="Not Ana's")
        assert (await bo.publish(hers)).error_code is None
        run = await harness.as_assistant("usr_ana").caller()

        async def code(request: CurrentPublishedRequest) -> str | None:
            try:
                with bind_credential(run):
                    await harness.internal().current_published(request)
            except ApiError as exc:
                return exc.code
            return None

        # No operation served: M1 admits the assistant's run nothing (R12), as before.
        assert await code(CurrentPublishedRequest(workflow_id=wf)) == "workflow.not_found"
        # Another operation, even one the assistant may serve, decides nothing here.
        assert (
            await code(CurrentPublishedRequest(workflow_id=wf, operation_id="createPendingAction"))
            == "auth.forbidden"
        )
        # The publish, on a workflow its user may not publish: not there for it.
        assert (
            await code(CurrentPublishedRequest(workflow_id=hers, operation_id=FOLLOW_OPERATION))
            == "workflow.not_found"
        )
        # A run whose user may read the workflow but not publish it: Cy, a viewer Bo shared his
        # workflow with. The publish decides, not the read (the paired control reads it).
        cy = harness.as_user("usr_cy", role="viewer")
        await cy.caller()
        await bo.share(hers, "usr_cy")
        with bind_credential(await cy.caller()):
            seen = await harness.internal().current_published(
                CurrentPublishedRequest(workflow_id=hers)
            )
        assert seen.ref.workflow_id == hers
        cy_run = await harness.as_assistant("usr_cy").caller()
        with bind_credential(cy_run):
            try:
                await harness.internal().current_published(
                    CurrentPublishedRequest(workflow_id=hers, operation_id=FOLLOW_OPERATION)
                )
            except ApiError as exc:
                assert exc.code == "workflow.not_found"
            else:
                raise AssertionError("a user who may not publish was read under the publish")
        # A run that does not hold the publish names it in vain (Di's own workflow, Di's run).
        di = harness.as_user("usr_di")
        mine = await _created(di, _hook(), name="Di's")
        assert (await di.publish(mine)).error_code is None
        narrow = await harness.as_assistant("usr_di", allowed_operations={"getWorkflow"}).caller()
        with bind_credential(narrow):
            try:
                await harness.internal().current_published(
                    CurrentPublishedRequest(workflow_id=mine, operation_id=FOLLOW_OPERATION)
                )
            except ApiError as exc:
                assert exc.code == "workflow.not_found"
            else:
                raise AssertionError("a run without publishWorkflow was read under the publish")
        # The publish names the live version only: an earlier version, which the same user may
        # still read, reads nothing under it.
        assert (await acting.stop(wf)).error_code is None
        assert (await acting.publish(wf)).error_code is None
        earlier, live = (await acting.versions(wf))[-2:]
        with bind_credential(run):
            try:
                await harness.internal().trigger_nodes(
                    TriggerNodesRequest(
                        ref=WorkflowVersionRef(workflow_id=wf, version=earlier),
                        operation_id=FOLLOW_OPERATION,
                    )
                )
            except ApiError as exc:
                assert exc.code == "workflow.version_not_found"
            else:
                raise AssertionError("a version that is not live was read under the publish")
            admitted = await harness.internal().trigger_nodes(
                TriggerNodesRequest(
                    ref=WorkflowVersionRef(workflow_id=wf, version=live),
                    operation_id=FOLLOW_OPERATION,
                )
            )
        assert [n.node_id for n in admitted.nodes] == ["hook"]
        # The control: the same run, the publish, its own user's workflow.
        assert (
            await code(CurrentPublishedRequest(workflow_id=wf, operation_id=FOLLOW_OPERATION))
            is None
        )
