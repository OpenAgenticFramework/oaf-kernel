# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""Runs ``M08WorkflowsSuite`` against ``FakeWorkflows``, and the fake's own behaviour around it.

``FakeWorkflows`` runs here on the other modules' real fakes: M01's ``FakeIdentity`` issues every
credential, M04's ``FakeProviders`` holds the quick agents' model, M05's ``FakeTools`` the tools
and connections, M06's ``FakeAgents`` the agents a workflow pins, M09's ``FakeOrchestrator`` the
runs and the assistant's pending actions, M11's ``FakeTriggers`` the trigger switch and M18's
``FakeFiles`` the large samples. Step items (M09 *Step work*, phase 4 Task 0b) come from a store
in this file until ``FakeOrchestrator`` serves them.

Every id, secret and hash here is planted.
"""

import asyncio
import importlib
import json
import sys
import types
from collections.abc import Awaitable, Callable, Iterable, Mapping
from datetime import timedelta
from types import MappingProxyType
from typing import Any

import pytest
from pydantic import SecretStr

from oaf_kernel import undo
from oaf_kernel.audit import AuditEntry
from oaf_kernel.context import TenantContext
from oaf_kernel.contracts.m01_identity import RunScope, TargetRef
from oaf_kernel.contracts.m04_providers import ProviderCreate
from oaf_kernel.contracts.m05_tools import PinnedTool, ToolDescriptor, ToolRef
from oaf_kernel.contracts.m06_agents import (
    AgentConfiguration,
    FrozenAgent,
    ModelChoice,
    ModelSettings,
    PlatformRelease,
)
from oaf_kernel.contracts.m07_engines import EngineDescriptor, get_engine
from oaf_kernel.contracts.m08_workflows import (
    ApprovalView,
    ApprovalViewRequest,
    CurrentPublishedRequest,
    FrozenWorkflow,
    WorkflowGraph,
    WorkflowSettings,
    WorkflowsInternalV1,
    WorkflowVersionRef,
    triggers_request_digest,
)
from oaf_kernel.contracts.m09_orchestrator import (
    ConfirmedCall,
    DefinitionRef,
    PendingActionAnswer,
    PendingActionCreate,
    StartRunRequest,
)
from oaf_kernel.contracts.m11_triggers import TriggerTarget
from oaf_kernel.contracts.m15_assistant import ChangeIn
from oaf_kernel.db import bind_credential
from oaf_kernel.errors import ApiError
from oaf_kernel.fakes.clock import FakeClock
from oaf_kernel.fakes.m01_identity import FakeIdentity
from oaf_kernel.fakes.m03_vault import FakeVault
from oaf_kernel.fakes.m04_providers import FakeProviders
from oaf_kernel.fakes.m05_tools import FakeTools
from oaf_kernel.fakes.m06_agents import FAKE_AGENT_ENGINE, FakeAgents
from oaf_kernel.fakes.m07_engines import DEFAULT_DESCRIPTOR
from oaf_kernel.fakes.m08_workflows import FakeWorkflows, FakeWorkflowsInternal
from oaf_kernel.fakes.m09_orchestrator import FakeOrchestrator
from oaf_kernel.fakes.m11_triggers import FakeTriggers
from oaf_kernel.fakes.m18_files import FakeFiles
from oaf_kernel.ids import new_id
from oaf_kernel.providers.types import ModelCapabilities, ModelInfo
from oaf_kernel.testformat import TestCase
from oaf_kernel.testing import harness as harness_module
from oaf_kernel.testing.harness import DEFERRED as ALL_DEFERRED
from oaf_kernel.testing.harness import NEEDS_LIBRARY, SUITES, Role, deferred_names_present
from oaf_kernel.testing.harness import REAL_ONLY as ALL_REAL_ONLY
from oaf_kernel.testing.m08_workflows import (
    CONFIRMATION_READ_NAMES,
    DEFERRED,
    NEEDS_LIBRARY_NAMES,
    REAL_ONLY_NAMES,
    M08ConfirmationReadSuite,
    M08WorkflowsSuite,
    Outcome,
    WorkflowState,
    graph,
    node,
)
from oaf_kernel.workflows.node_kinds import CATALOGUE_V1

_LONG = timedelta(days=365)
#: Every operation the assistant may ever take (section 3 *Kinds*).
_ALL_ASSISTANT_OPERATIONS = frozenset(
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


def _real_library() -> Any:
    """The real expression library once phase 4 Task 2 ships it (M08 section 6: the fake uses the
    real library, never a fake one); ``None`` until then."""
    if not harness_module.expression_library_available():
        return None
    return importlib.import_module("oaf_kernel.expressions").CelExpressionLibrary()


class _StepItems:
    """M09's ``get_step_items`` for runs this file planted: ``run.step_not_found`` otherwise."""

    def __init__(self) -> None:
        self.rows: dict[tuple[str, str, str], list[dict[str, Any]]] = {}

    async def get_step_items(
        self, ctx: TenantContext, run_id: str, node_id: str
    ) -> list[dict[str, Any]]:
        items = self.rows.get((ctx.tenant_id, run_id, node_id))
        if items is None:
            raise ApiError("run.step_not_found", status=404)
        return [dict(i) for i in items]


async def _step(awaitable: Any) -> tuple[Any, str | None, Mapping[str, Any]]:
    try:
        return await awaitable, None, {}
    except ApiError as exc:
        return None, exc.code, exc.details or {}


async def _confirmation_view(
    world: "_World", ctx: TenantContext, wf: str, revision: int
) -> ApprovalView:
    """The draft M09 renders for an ``assistant_change`` (R26), read the way M09 reads it: over
    M08's internal listener, naming the operation it serves and the target it confirms
    (oaf-kernel#228)."""
    with bind_credential(ctx):
        answer = await world.workflows_internal.approval_view(
            ApprovalViewRequest(
                workflow_id=wf,
                revision=revision,
                operation_id="createPendingAction",
                confirmed_target=TargetRef(kind="workflow", id=wf),
            )
        )
    return answer.view


#: The release's quick-agent engine (P4S-10): the fake descriptor's capabilities under the
#: ``minimal`` id, at a version the suite's own engines are all newer than.
MINIMAL_ENGINE = DEFAULT_DESCRIPTOR.model_copy(update={"engine_id": "minimal", "version": "0.3.0"})


class _World:
    """Two tenants and every fake M08 calls, shared by every view of one harness."""

    def __init__(self) -> None:
        self.tenant = "t_workflows"
        self.other_tenant = "t_other"
        self.clock = FakeClock()
        self.identity = FakeIdentity(self.clock.now)
        self.orchestrator = FakeOrchestrator(self.identity, self.clock)
        self.orchestrator.set_engine_can_resume(False)
        self.vault = FakeVault(clock=self.clock.now)
        info = ModelInfo(
            model_name="default-model",
            capabilities=ModelCapabilities(tools=True, reasoning_modes=[]),
            context_window=128_000,
        )
        self.models: dict[str, tuple[ModelInfo, ...]] = {"anthropic": (info,), "openai": ()}
        self.providers = FakeProviders(vault=self.vault, models=self.models, clock=self.clock.now)  # type: ignore[arg-type]
        self.tools = FakeTools(clock=self.clock)
        self.triggers = FakeTriggers(self.clock, orchestrator=self.orchestrator)
        self.agents = FakeAgents(
            tools=self.tools,
            providers=self.providers,
            engines=(FAKE_AGENT_ENGINE, DEFAULT_DESCRIPTOR),
            identity=self.identity,
            orchestrator=self.orchestrator,
            triggers=self.triggers,
            clock=self.clock,
        )
        self.files = FakeFiles(self.clock)
        self.items = _StepItems()
        self.workflows = FakeWorkflows(
            tools=self.tools,
            agents=self.agents,
            providers=self.providers,
            engines=(MINIMAL_ENGINE,),
            identity=self.identity,
            orchestrator=self.orchestrator,
            triggers=self.triggers,
            files=self.files,
            assistant=self,
            step_items=self.items,
            clock=self.clock,
            item_reference_threshold_bytes=4096,
            library=_real_library(),
        )
        # M11 re-reads the live version before it writes a trigger operation
        # (OpenAgenticFramework#657).
        self.triggers.workflows = self.workflows
        # M09 runs in ``oaf-orchestrator``, so the draft of an ``assistant_change`` is read over
        # M08's internal listener (oaf-kernel#228), never in process.
        self.workflows_internal = FakeWorkflowsInternal(self.workflows)
        self.users: dict[tuple[str, str], tuple[str, TenantContext]] = {}
        self.assistants: dict[
            tuple[str, frozenset[str], str | None], tuple[str, TenantContext]
        ] = {}
        self.build_modes: dict[str, str] = {}
        self.snapshots: dict[str, str] = {}  # run -> test snapshot
        self.scoped: set[str] = set()
        self.provider_id = ""
        self.ready = False
        self.secret = "planted-connection-secret-9c1d"

    async def setup(self) -> None:
        if self.ready:
            return
        self.ready = True
        await self.vault.create_initial_master_key()
        admin = self.user("usr_admin_setup", "admin")
        await self.vault.create_tenant_key(admin)
        created = await self.providers.create_provider(
            admin,
            ProviderCreate(kind="anthropic", name="prv_default", key=SecretStr("planted-key")),
        )
        self.provider_id = created.id

    def user(
        self, label: str, role: Role | None = None, tenant: str | None = None
    ) -> TenantContext:
        tenant = tenant or self.tenant
        if (tenant, label) not in self.users:
            user_id = new_id("usr")
            _, ctx = self.identity.issue("session", tenant, user_id, _LONG)
            assert ctx is not None
            self.users[(tenant, label)] = (user_id, ctx)
            self.identity.add_member(user_id, tenant, role or "builder")
        user_id, ctx = self.users[(tenant, label)]
        if role is not None:
            self.workflows.set_role(user_id, role)
            self.tools.set_role(user_id, role)
        return ctx

    def user_id(self, label: str) -> str:
        self.user(label)
        return self.users[(self.tenant, label)][0]

    async def build_mode(self, ctx: TenantContext) -> str | None:
        """M15's ``build_mode`` (OpenAgenticFramework#628), as the harness set it per run."""
        if ctx.credential != "run":
            return None
        return self.build_modes.get(ctx.actor.id)

    async def assistant(
        self, label: str, allowed: frozenset[str], build_mode: str | None = None
    ) -> tuple[str, TenantContext]:
        key = (label, allowed, build_mode)
        if key not in self.assistants:
            person = self.user(label)
            user_id = self.user_id(label)
            run = await self.orchestrator.start_run(
                person,
                StartRunRequest(
                    definition=DefinitionRef(kind="assistant", id="assistant", version=1),
                    input={"message": "help me"},
                    idempotency_key=new_id("idem"),
                ),
            )
            ctx = self.orchestrator.claim(run.id)
            scope = RunScope(
                version_ref="assistant:1",
                started_by=user_id,
                bound_connection_ids=frozenset(),
                providers=frozenset(),
                child_refs=frozenset(),
                on_behalf_of_user_id=user_id,
                allowed_operations=allowed,
            )
            await self.identity.record_run_scope(ctx, run.id, scope)
            if build_mode is not None:
                self.build_modes[run.id] = build_mode
            self.assistants[key] = (run.id, ctx)
        return self.assistants[key]


class FakeWorkflowsHarness:
    kind = "fake"

    def __init__(
        self,
        world: _World | None = None,
        *,
        user: str = "usr_default",
        role: Role = "builder",
        assistant: frozenset[str] | None = None,
        build_mode: str | None = None,
    ) -> None:
        self.world = world or _World()
        self._build_mode = build_mode
        self.workflows = self.world.workflows
        self.tenant = self.world.tenant
        self.item_reference_threshold_bytes = self.world.workflows.item_reference_threshold_bytes
        self.planted_secret = self.world.secret
        self._user, self._role, self._assistant = user, role, assistant

    # --- ContractHarness -----------------------------------------------------------------------

    async def context(self, tenant: str, kind: Any, role: Role | None = None) -> TenantContext:
        await self.world.setup()
        return self.world.user(new_id("usr"), role, tenant)

    async def advance(self, delta: timedelta) -> None:
        self.world.clock.advance(delta)

    # --- acting --------------------------------------------------------------------------------

    def as_user(self, user: str, role: Role = "builder") -> "FakeWorkflowsHarness":
        return FakeWorkflowsHarness(self.world, user=user, role=role)

    def as_assistant(
        self,
        user: str,
        allowed_operations: Iterable[str] | None = None,
        *,
        build_mode: str | None = None,
    ) -> "FakeWorkflowsHarness":
        allowed = frozenset(
            _ALL_ASSISTANT_OPERATIONS if allowed_operations is None else allowed_operations
        )
        return FakeWorkflowsHarness(self.world, user=user, assistant=allowed, build_mode=build_mode)

    async def caller(self) -> TenantContext:
        await self.world.setup()
        if self._assistant is not None:
            return (await self.world.assistant(self._user, self._assistant, self._build_mode))[1]
        return self.world.user(self._user, self._role)

    async def _person(self) -> TenantContext:
        await self.world.setup()
        return self.world.user(self._user)

    # --- the world -----------------------------------------------------------------------------

    async def published_agent(self) -> str:
        ctx = await self._person()
        agent_id = new_id("agt")
        frozen = FrozenAgent(
            configuration=AgentConfiguration(name="Helper", prompt="help"),
            model=ModelSettings(
                model=ModelChoice(provider_id=self.world.provider_id, model_name="default-model"),
                provider_ids=frozenset({self.world.provider_id}),
            ),
            engine_id=FAKE_AGENT_ENGINE.engine_id,
            engine_version=FAKE_AGENT_ENGINE.version,
        )
        self.world.agents.seed_published(ctx, agent_id, frozen)
        return agent_id

    async def publish_agent_version(self, agent_id: str) -> int:
        row = self.world.agents._agents[(self.tenant, agent_id)]  # noqa: SLF001 - planting a version
        version = row.last_version + 1
        row.versions[version] = row.versions[row.last_version]
        row.published_drafts[version] = row.published_drafts[row.last_version]
        row.current_version = row.last_version = version
        return version

    async def default_model(self) -> dict[str, str]:
        await self.world.setup()
        return {"provider_id": self.world.provider_id, "model_name": "default-model"}

    async def add_minimal_engine(self, version: str, supported_settings: Iterable[str]) -> None:
        self.workflows.add_engine(
            MINIMAL_ENGINE.model_copy(
                update={"version": version, "supported_settings": frozenset(supported_settings)}
            )
        )

    async def minimal_engine(self, version: str) -> EngineDescriptor:
        return get_engine(self.workflows.engines, "minimal", version)

    async def quick_agent_run(self, ref: DefinitionRef) -> TenantContext:
        """M9's fake starts and claims the child run; its scope is the one P4S-39 says M9
        records: the parent workflow version and no child_refs."""
        orchestrator = self.world.orchestrator
        run = await orchestrator.start_run(
            await self._person(),
            StartRunRequest(
                definition=ref,
                input={},
                idempotency_key=new_id("idem"),
                test=ref.test_snapshot_id is not None,
            ),
        )
        ctx = orchestrator.claim(run.id)
        scope = RunScope(
            version_ref=f"workflow:{ref.id}:{ref.test_snapshot_id or ref.version}",
            started_by=self.world.user_id(self._user),
            bound_connection_ids=frozenset(),
            providers=frozenset(),
            child_refs=frozenset(),
        )
        await self.world.identity.record_run_scope(ctx, run.id, scope)
        return ctx

    async def add_tool(
        self, tool_id: str, schema_version: int, *, connection_kind: str | None = None
    ) -> None:
        self.world.tools.add_tool(
            ToolDescriptor(
                tool_id=tool_id,
                name=tool_id,
                schema_version=schema_version,
                input_schema={"type": "object"},
                output_schema={"type": "object"},
                effect="read",
                connection_kind=connection_kind,
                source="builtin",
            )
        )

    async def add_connection(
        self,
        *,
        created_by: str | None = None,
        enters_box: bool = False,
        kind: str = "http_bearer",
    ) -> str:
        await self.world.setup()
        creator = self.world.user(created_by or self._user)
        info = self.world.tools.add_connection(
            creator, name="planted", kind=kind, secret=self.world.secret
        )
        if enters_box:
            admin = self.world.user("usr_admin_setup", "admin")
            await self.world.tools.update_connection(admin, info.connection_id, enters_box=True)
        return info.connection_id

    async def add_node_kind_version(self, slug: str, version: int) -> None:
        base = CATALOGUE_V1.get(slug, 1)
        assert base is not None
        current = self.workflows.catalogue
        self.workflows.set_catalogue(
            current.with_kinds([base.model_copy(update={"version": version})])
        )

    # --- steps ---------------------------------------------------------------------------------

    async def create(
        self, g: WorkflowGraph, *, name: str = "wf", settings: WorkflowSettings | None = None
    ) -> Outcome:
        view, code, details = await _step(
            self.workflows.create_workflow(await self.caller(), name, graph=g, settings=settings)
        )
        if code is not None:
            return Outcome(error_code=code, details=details)
        return Outcome(workflow_id=view.id, problems=view.problems, value=view)

    async def revision(self, wf: str) -> int:
        view = await self.workflows.get_workflow(await self.caller(), wf)
        revision: int = view.revision
        return revision

    async def edit(
        self,
        wf: str,
        *,
        g: WorkflowGraph | None = None,
        settings: WorkflowSettings | None = None,
        name: str | None = None,
        if_match: int | None = None,
    ) -> Outcome:
        ctx = await self.caller()
        view, code, details = await _step(self.workflows.get_workflow(ctx, wf))
        if code is not None:
            return Outcome(error_code=code, details=details)
        match = view.revision if if_match is None else if_match
        view, code, details = await _step(
            self.workflows.update_draft(ctx, wf, match, name=name, graph=g, settings=settings)
        )
        if code is not None:
            return Outcome(error_code=code, details=details)
        return Outcome(workflow_id=wf, problems=view.problems)

    async def lock(self, wf: str) -> Outcome:
        _, code, details = await _step(self.workflows.acquire_lock(await self.caller(), wf))
        return Outcome(error_code=code, details=details)

    async def share(self, wf: str, user: str) -> None:
        await self.world.setup()
        self.workflows.share(
            self.tenant,
            wf,
            self.world.user_id(user),
            ("workflow.read", "workflow.edit", "workflow.publish"),
        )

    async def publish(
        self,
        wf: str,
        *,
        override_reason: str | None = None,
        approved_action_id: str | None = None,
        tested: bool = True,
    ) -> Outcome:
        ctx = await self.caller()
        view, code, details = await _step(self.workflows.get_workflow(ctx, wf))
        if code is not None:
            return Outcome(error_code=code, details=details)
        if tested:
            await self.plant_test_run(wf)
        ref, code, details = await _step(
            self.workflows.publish(
                ctx,
                wf,
                view.revision,
                override_failing_tests=override_reason,
                approved_action_id=approved_action_id,
            )
        )
        return Outcome(error_code=code, details=details, workflow_id=wf, version=ref)

    async def plant_test_run(self, wf: str, *, passed: bool = True, no_output: bool = False) -> str:
        ctx = await self.caller()
        return self.workflows.plant_test_run(ctx.tenant_id, wf, passed=passed, no_output=no_output)

    async def stop(self, wf: str, *, cancel_running: bool = False) -> Outcome:
        _, code, details = await _step(
            self.workflows.stop(await self.caller(), wf, cancel_running=cancel_running)
        )
        return Outcome(error_code=code, details=details)

    async def copy(self, wf: str) -> Outcome:
        view, code, details = await _step(self.workflows.copy_workflow(await self.caller(), wf))
        return Outcome(error_code=code, details=details, workflow_id=view.id if view else None)

    async def delete(self, wf: str) -> Outcome:
        _, code, details = await _step(self.workflows.delete_workflow(await self.caller(), wf))
        return Outcome(error_code=code, details=details)

    async def draft(self, wf: str) -> WorkflowGraph:
        view = await self.workflows.get_workflow(await self.caller(), wf)
        g: WorkflowGraph = view.graph
        return g

    async def versions(self, wf: str) -> list[int]:
        return sorted(self.workflows.frozen_versions(self.tenant, wf))

    async def newer_versions(self, wf: str) -> Mapping[str, Any]:
        out: Mapping[str, Any] = await self.workflows.newer_versions_of(await self._person(), wf)
        return out

    async def add_test(
        self,
        wf: str,
        case: TestCase,
        *,
        node_id: str | None = None,
        output: Mapping[str, Any] | None = None,
        node_items: Mapping[str, list[dict[str, Any]]] | None = None,
    ) -> str:
        test_id: str = await self.workflows.create_test(
            await self.caller(), wf, "test", case, node_id
        )
        if output is not None or node_items is not None:
            self.workflows.script_test_result(test_id, output, node_items)
        return test_id

    async def rescript_test(self, wf: str, test_id: str, output: Mapping[str, Any]) -> None:
        self.workflows.script_test_result(test_id, output)

    async def approve_change(
        self, wf: str, operation_id: str, request_digest: str | None = None
    ) -> str:
        assert self._assistant is not None, "approve_change acts as an assistant"
        run_id, ctx = await self.world.assistant(self._user, self._assistant)
        revision = (await self.workflows.get_workflow(ctx, wf)).revision
        view = await _confirmation_view(self.world, ctx, wf, revision)
        diff = json.dumps([d.model_dump(mode="json") for d in view.diff])
        orchestrator = self.world.orchestrator
        orchestrator.add_approval_view("workflow", wf, revision, view.content_hash, diff)
        action = await orchestrator.create_pending_action(
            ctx,
            PendingActionCreate(
                kind="assistant_change",
                run_id=run_id,
                subject="Change a workflow",
                description=diff,
                confirms=ConfirmedCall(
                    operation_id=operation_id,
                    target_kind="workflow",
                    target_id=wf,
                    revision=revision,
                    request_digest=request_digest,
                ),
            ),
        )
        await orchestrator.answer_pending_action(
            self.world.user(self._user), action.id, PendingActionAnswer(decision="approve")
        )
        action_id: str = action.id
        return action_id

    async def approval_used(self, action_id: str) -> bool:
        action = self.world.orchestrator._actions[action_id]  # noqa: SLF001 - reading the store
        return action.used_at is not None

    async def start_test_run(
        self, wf: str, input: dict[str, Any], *, approved_action_id: str | None = None
    ) -> Outcome:
        value, code, details = await _step(
            self.workflows.start_test_run(
                await self.caller(), wf, input, approved_action_id=approved_action_id
            )
        )
        if value is not None:
            self.world.snapshots[value[0]] = value[1]
        return Outcome(error_code=code, details=details, value=value)

    async def run_tests(self, wf: str) -> Outcome:
        value, code, details = await _step(self.workflows.run_tests(await self.caller(), wf))
        if value is not None:
            for run_id in value[1]:
                self.world.snapshots[run_id] = value[0]
        return Outcome(error_code=code, details=details, value=value)

    async def finish_test_run(
        self,
        run_id: str,
        *,
        output: Mapping[str, Any] | None = None,
        node_items: Mapping[str, list[dict[str, Any]]] | None = None,
        writer: str = "job",
        event: str = "run.run.succeeded",
    ) -> Outcome:
        if writer == "job":
            _, ctx = self.world.identity.issue("job", self.tenant, new_id("job"), _LONG)
            assert ctx is not None
        else:
            ctx = await self._person()
        _, code, details = await _step(
            self.workflows.consume_run_event(ctx, event, run_id, output, node_items)
        )
        return Outcome(error_code=code, details=details)

    async def node_kind(self, slug: str, version: int = 1) -> Mapping[str, Any]:
        kind = next(
            k for k in self.workflows.list_node_kinds() if (k.slug, k.version) == (slug, version)
        )
        dumped: Mapping[str, Any] = kind.model_dump(mode="json")
        return dumped

    async def recipes(self, q: str, limit: int | None = None) -> Outcome:
        try:
            found = self.workflows.list_recipes(q, *([] if limit is None else [limit]))
        except ApiError as exc:
            return Outcome(error_code=exc.code, details=exc.details or {})
        return Outcome(value=found.model_dump(mode="json"))

    async def version_override_reason(self, wf: str, version: int) -> str | None:
        row = self.workflows._rows[(self.tenant, wf)]  # noqa: SLF001 - the version's record
        return row.override_reasons.get(version)

    async def publish_interleaved(
        self, wf: str, action: Callable[[], Awaitable[Any]], *, at: str
    ) -> Outcome:
        self.workflows.interleave_next_publish(at, action)
        return await self.publish(wf, tested=False)

    async def test_results(self, wf: str) -> list[Any]:
        return list(self.workflows.test_results(self.tenant, wf))

    async def test_run_definition(self, run_id: str) -> FrozenWorkflow:
        orchestrator = self.world.orchestrator
        ctx = orchestrator.reclaim(run_id)
        snapshot_id = self.world.snapshots[run_id]
        if run_id not in self.world.scoped:
            self.world.scoped.add(run_id)
            frozen = self.workflows._snapshots[snapshot_id].frozen  # noqa: SLF001 - its workflow
            scope = RunScope(
                version_ref=f"workflow:{frozen.workflow_id}:{snapshot_id}",
                started_by=self.world.user_id(self._user),
                bound_connection_ids=frozenset(),
                providers=frozenset(),
                child_refs=frozenset(),
            )
            await self.world.identity.record_run_scope(ctx, run_id, scope)
        snapshot: FrozenWorkflow = await self.workflows.get_test_snapshot(ctx, snapshot_id)
        return snapshot

    async def retention_sweep(self, retention: timedelta) -> None:
        self.workflows.retention_sweep(self.world.clock.now() - retention)

    async def snapshot_exists(self, snapshot_id: str) -> bool:
        _, code, _ = await _step(
            self.workflows.get_test_snapshot(await self._person(), snapshot_id)
        )
        return code is None

    async def _run(
        self,
        person: TenantContext,
        wf: str,
        *,
        summary_only: bool,
        node_items: Mapping[str, list[dict[str, Any]]] | None,
        input: Mapping[str, Any] | None,
    ) -> str:
        current = await self.workflows.current_published(person, wf)
        payload = dict(input or {})
        if summary_only:
            payload["summary_only"] = True
        run = await self.world.orchestrator.start_run(
            person,
            StartRunRequest(
                definition=DefinitionRef(kind="workflow", id=wf, version=current.version),
                input=payload,
                idempotency_key=new_id("idem"),
            ),
        )
        for node_id, items in (node_items or {}).items():
            self.world.items.rows[(person.tenant_id, run.id, node_id)] = list(items)
        run_id: str = run.id
        return run_id

    async def finished_run(
        self,
        wf: str,
        *,
        summary_only: bool,
        node_items: Mapping[str, list[dict[str, Any]]] | None = None,
        input: Mapping[str, Any] | None = None,
    ) -> str:
        return await self._run(
            await self._person(), wf, summary_only=summary_only, node_items=node_items, input=input
        )

    async def other_tenant_run(self) -> str:
        await self.world.setup()
        other = self.world.user("usr_elsewhere", "builder", self.world.other_tenant)
        view = await self.workflows.create_workflow(
            other,
            "theirs",
            graph=graph(["trigger.webhook:hook", "data.code:keep"], [("hook", "keep")]),
        )
        self.workflows.plant_test_run(other.tenant_id, view.id)
        await self.workflows.publish(other, view.id, view.revision)
        return await self._run(
            other, view.id, summary_only=False, node_items={"keep": [{"a": 1}]}, input=None
        )

    async def firing_job_context(self, pins: TriggerTarget | None) -> TenantContext:
        """oaf-kernel#218: the job credential of a firing of a trigger pinning ``pins``, minted
        by M11's own fake so the binding M08 reads is the one a fired trigger writes. ``None``:
        a job credential of the tenant that no firing minted, bound to nothing."""
        await self.world.setup()
        if pins is None:
            _, ctx = self.world.identity.issue("job", self.tenant, new_id("job"), _LONG)
            assert ctx is not None
            return ctx
        return self.world.triggers.plant_firing_job(await self._person(), pins)

    async def pin_sample(self, wf: str, run_id: str, node_id: str) -> Outcome:
        value, code, details = await _step(
            self.workflows.pin_sample(await self.caller(), wf, run_id, node_id)
        )
        return Outcome(error_code=code, details=details, value=value)

    async def sample_to_test(self, wf: str, sample_id: str) -> Outcome:
        value, code, details = await _step(
            self.workflows.sample_to_test(await self.caller(), wf, sample_id)
        )
        return Outcome(error_code=code, details=details, value=value)

    async def preview(self, body: Mapping[str, Any]) -> Outcome:
        value, code, details = await _step(
            self.workflows.preview_expression(await self.caller(), body)
        )
        return Outcome(error_code=code, details=details, value=value)

    async def check(self, body: Mapping[str, Any]) -> Outcome:
        value, code, details = await _step(
            self.workflows.check_expression(await self.caller(), body)
        )
        return Outcome(error_code=code, details=details, value=value)

    async def upgrade_check(self, release: PlatformRelease) -> Outcome:
        value, code, details = await _step(self.workflows.check_upgrade_compatibility(release))
        return Outcome(error_code=code, details=details, value=value)

    async def upgrade_test_failures(self, wf: str) -> list[str]:
        found = [r for r in self.workflows.upgrade_test_results if r["workflow_id"] == wf]
        return list(found[-1]["failed"]) if found else []

    async def trigger_moves(self, wf: str) -> list[tuple[int, bool]]:
        return [
            (int(ids[1]), ids[2] == "True")
            for name, ids in self.workflows.calls
            if name == "m11.set_triggers_enabled_for" and ids[0] == wf
        ]

    def delay_next_trigger_move(self) -> asyncio.Event:
        return self.workflows.delay_next_trigger_move()

    async def rollback(self, wf: str, version: int) -> Outcome:
        try:
            await self.workflows.rollback(await self.caller(), wf, version)
        except ApiError as exc:
            return Outcome(error_code=exc.code, details=exc.details or {})
        return Outcome()

    async def workflow_state(self, wf: str) -> WorkflowState:
        view = await self.workflows.get_workflow(await self.caller(), wf)
        return WorkflowState(
            current_version=view.published_version,
            first_published_at=view.first_published_at,
            unpublished_changes=view.unpublished_changes,
            last_test=view.last_test,
        )

    async def trigger_toggles(self, wf: str) -> list[bool]:
        return [
            ids[2] == "True"
            for name, ids in self.workflows.calls
            if name == "m11.set_triggers_enabled_for" and ids[0] == wf
        ]

    async def audit(self, wf: str) -> list[tuple[str, str]]:
        return [(e.action, e.source) for e in self.workflows.audit if e.target_id == wf]

    async def events(self, wf: str) -> list[tuple[str, dict[str, Any]]]:
        return [(t, p) for _, t, p in self.workflows.events if p.get("workflow_id") == wf]

    async def library(self) -> Any:
        return self.workflows.library

    # --- REAL_ONLY: skipped against this fake --------------------------------------------------

    async def get_with_etag(self, wf: str, etag: str | None) -> tuple[int, str]:
        raise NotImplementedError("HTTP only")

    async def export_text(self) -> str:
        raise NotImplementedError("the vault only")

    async def tables_job_credential_may_write(self) -> set[str]:
        raise NotImplementedError("the database only")

    async def audited_actions(self, wf: str) -> set[str]:
        raise NotImplementedError("the audit table only")

    def internal(self) -> WorkflowsInternalV1:
        # M09 reads the draft of an ``assistant_change`` over this listener (oaf-kernel#228).
        return self.world.workflows_internal  # type: ignore[return-value]


class TestM08WorkflowsSuiteOnFake(M08WorkflowsSuite):
    @pytest.fixture
    def harness(self) -> FakeWorkflowsHarness:
        return FakeWorkflowsHarness()


class TestM08ConfirmationReadFake(M08ConfirmationReadSuite):
    """Every name runs on the fake: none is ``REAL_ONLY``."""

    @pytest.fixture
    def harness(self) -> FakeWorkflowsHarness:
        return FakeWorkflowsHarness()


# ================================================================ registries


def test_registries_name_suite_tests() -> None:
    names = {n for n in dir(M08WorkflowsSuite) if n.startswith("test_")}
    assert REAL_ONLY_NAMES <= names and NEEDS_LIBRARY_NAMES <= names
    assert NEEDS_LIBRARY["M08WorkflowsSuite"] == NEEDS_LIBRARY_NAMES
    assert not REAL_ONLY_NAMES & NEEDS_LIBRARY_NAMES
    assert SUITES["M08WorkflowsSuite"] is M08WorkflowsSuite
    assert SUITES["M08ConfirmationReadSuite"] is M08ConfirmationReadSuite
    assert "M08ConfirmationReadSuite" not in ALL_REAL_ONLY
    confirmation = {n for n in dir(M08ConfirmationReadSuite) if n.startswith("test_")}
    assert confirmation == set(CONFIRMATION_READ_NAMES)
    assert ALL_DEFERRED["oaf_kernel.testing.m08_workflows"] == DEFERRED
    assert deferred_names_present(SUITES, ALL_DEFERRED) == []


# ================================================================ the fake's own behaviour


@pytest.fixture
def h() -> FakeWorkflowsHarness:
    return FakeWorkflowsHarness()


async def test_fail_next_raises_the_planted_code(h: FakeWorkflowsHarness) -> None:
    h.workflows.fail_next("create_workflow", "auth.forbidden")
    assert (await h.create(graph(["trigger.manual:go"]))).error_code == "auth.forbidden"
    assert (await h.create(graph(["trigger.manual:go"]))).error_code is None
    with pytest.raises(ValueError, match="not a code"):
        h.workflows.fail_next("create_workflow", "nothing.like_this")


async def test_set_template_edited_refuses_replace(h: FakeWorkflowsHarness) -> None:
    ctx = await h.caller()
    wf = (await h.create(graph(["trigger.manual:go"]))).workflow_id
    assert wf is not None
    v = await h.publish(wf)
    assert v.version is not None
    doc = await h.workflows.export_definition(ctx, v.version)
    imported = await h.workflows.import_definition(ctx, doc, "inst_1")
    digest = await h.workflows.template_owned_digest(ctx, imported)
    assert digest is not None
    await h.workflows.replace_template_owned(ctx, imported, doc, digest)
    h.workflows.set_template_edited(imported)
    assert await h.workflows.template_owned_digest(ctx, imported) is None
    with pytest.raises(ApiError) as caught:
        await h.workflows.replace_template_owned(ctx, imported, doc, digest)
    assert caught.value.code == "workflow.template_conflict"


async def test_get_frozen_returns_a_copy_not_the_stored_row(h: FakeWorkflowsHarness) -> None:
    wf = (
        await h.create(graph(["trigger.manual:go", "data.code:keep"], [("go", "keep")]))
    ).workflow_id
    assert wf is not None
    v = await h.publish(wf)
    assert v.version is not None
    ctx = await h.caller()
    first = await h.workflows.get_frozen(ctx, v.version)
    first.node("keep").settings["source"] = "changed by a reader"
    again = await h.workflows.get_frozen(ctx, v.version)
    assert again.node("keep").settings["source"].startswith("def run")


async def test_a_firing_job_of_another_tenant_reads_nothing_here(
    h: FakeWorkflowsHarness,
) -> None:
    """oaf-kernel#218: the binding admits a firing of **its own** tenant. A trigger of another
    tenant that names this version by id gets the answer an unknown version gets, because the
    row is still looked up under the credential's tenant."""
    wf = (await h.create(graph(["trigger.manual:go"]))).workflow_id
    assert wf is not None
    v = await h.publish(wf)
    assert v.version is not None
    elsewhere = h.world.user("usr_elsewhere", "builder", h.world.other_tenant)
    job = h.world.triggers.plant_firing_job(
        elsewhere, TriggerTarget(kind="workflow", id=wf, version=v.version.version)
    )
    assert job.tenant_id == h.world.other_tenant
    with pytest.raises(ApiError) as caught:
        await h.workflows.get_frozen(job, v.version)
    assert caught.value.code == "workflow.version_not_found"


async def test_an_alert_rule_job_reads_only_its_workflow_s_live_version(
    h: FakeWorkflowsHarness,
) -> None:
    """glue#372, P4S-40: a job bound to an alert rule reads ``current_published`` of the
    workflow its scope names and ``get_frozen`` of the version that answers, and nothing else:
    another workflow, an older version, and the same workflow id bound in another tenant are
    refused or unknown."""
    wf = (await h.create(graph(["trigger.manual:go"]))).workflow_id
    other = (await h.create(graph(["trigger.manual:go"]))).workflow_id
    assert wf is not None and other is not None
    one = await h.publish(wf)
    await h.publish(other)
    await h.stop(wf)
    await h.lock(wf)
    two = await h.publish(wf)
    assert one.version is not None and two.version is not None and two.version.version == 2
    tenant = (await h.caller()).tenant_id
    rule = new_id("alr")
    job = h.world.identity.mint_bound_job(
        tenant, "alert_rule", rule, {"alert_rule_id": rule, "workflow_id": wf}
    )

    assert await h.workflows.current_published(job, wf) == two.version
    assert (await h.workflows.get_frozen(job, two.version)).version == 2
    for ref in (one.version, WorkflowVersionRef(workflow_id=other, version=1)):
        with pytest.raises(ApiError) as refused:
            await h.workflows.get_frozen(job, ref)
        assert refused.value.code == "auth.forbidden"
    with pytest.raises(ApiError) as refused:
        await h.workflows.current_published(job, other)
    assert refused.value.code == "auth.forbidden"

    elsewhere = h.world.identity.mint_bound_job(
        h.world.other_tenant, "alert_rule", rule, {"alert_rule_id": rule, "workflow_id": wf}
    )
    with pytest.raises(ApiError) as hidden:
        await h.workflows.get_frozen(elsewhere, two.version)
    assert hidden.value.code == "auth.forbidden"
    with pytest.raises(ApiError) as hidden:
        await h.workflows.current_published(elsewhere, wf)
    assert hidden.value.code == "workflow.not_found"


async def test_run_credential_reads_only_pinned_children(h: FakeWorkflowsHarness) -> None:
    child = (await h.create(graph(["trigger.workflow:entry"]))).workflow_id
    other = (await h.create(graph(["trigger.workflow:entry"]))).workflow_id
    assert child is not None and other is not None
    await h.publish(child)
    await h.publish(other)
    person = await h.caller()
    run = await h.world.orchestrator.start_run(
        person,
        StartRunRequest(
            definition=DefinitionRef(kind="workflow", id=new_id("wf"), version=1),
            input={},
            idempotency_key=new_id("idem"),
        ),
    )
    ctx = h.world.orchestrator.claim(run.id)
    await h.world.identity.record_run_scope(
        ctx,
        run.id,
        RunScope(
            version_ref="workflow:parent:1",
            started_by=person.actor.id,
            bound_connection_ids=frozenset(),
            providers=frozenset(),
            child_refs=frozenset({f"workflow:{child}:1"}),
        ),
    )
    ref = WorkflowVersionRef(workflow_id=child, version=1)
    assert (await h.workflows.get_frozen(ctx, ref)).workflow_id == child
    with pytest.raises(ApiError) as caught:
        await h.workflows.get_frozen(ctx, WorkflowVersionRef(workflow_id=other, version=1))
    # P4S-39: a run is refused another version exactly as an unknown one (as oaf-api answers).
    assert caught.value.code == "workflow.version_not_found"


async def test_m11_refusal_leaves_the_version_without_an_event(h: FakeWorkflowsHarness) -> None:
    wf = (await h.create(graph(["trigger.manual:go"]))).workflow_id
    assert wf is not None
    h.world.triggers.fail_next("set_triggers_enabled_for", "trigger.target_not_published")
    out = await h.publish(wf)
    assert out.error_code == "trigger.target_not_published"
    assert out.details["version"] == 1 and out.details["triggers_inactive"] is True
    assert await h.versions(wf) == [1]
    assert [t for t, _ in await h.events(wf) if t == "workflows.version.published"] == []


async def test_preview_without_the_library_never_answers(h: FakeWorkflowsHarness) -> None:
    h.workflows.library = None
    wf = (
        await h.create(graph(["trigger.manual:go", "data.code:keep"], [("go", "keep")]))
    ).workflow_id
    assert wf is not None
    await h.publish(wf)
    run = await h.finished_run(wf, summary_only=False, node_items={"keep": [{"a": 1}]})
    with pytest.raises(RuntimeError, match="no expression library"):
        await h.workflows.preview_expression(
            await h.caller(),
            {"expression": "item.a", "run_id": run, "node_id": "keep", "item_index": 0},
        )


async def test_quick_agent_with_an_unknown_model_is_refused(h: FakeWorkflowsHarness) -> None:
    await h.world.setup()
    quick = {"prompt": "p", "model": {"provider_id": h.world.provider_id, "model_name": "nope"}}
    wf = (
        await h.create(
            graph(["trigger.manual:go", node("agent.quick:q", quick_agent=quick)], [("go", "q")])
        )
    ).workflow_id
    assert wf is not None
    out = await h.publish(wf)
    assert out.error_code == "workflow.quick_agent_invalid"
    assert out.details == {
        "node_id": "q",
        "cause": "model.not_found",
        "setting": "quick_agent.model",
        "reason": "not_found",
    }


async def test_a_run_reads_only_its_own_test_snapshot(h: FakeWorkflowsHarness) -> None:
    wf = (await h.create(graph(["trigger.manual:go"]))).workflow_id
    assert wf is not None
    mine = await h.start_test_run(wf, {})
    theirs = await h.start_test_run(wf, {})
    await h.test_run_definition(mine.value[0])  # records the run's scope: its own snapshot
    ctx = h.world.orchestrator.reclaim(mine.value[0])
    with pytest.raises(ApiError) as caught:
        await h.workflows.get_test_snapshot(ctx, theirs.value[1])
    assert caught.value.code == "workflow.snapshot_not_found"


# ================================================================ review round 1


async def test_without_the_library_a_graph_with_an_expression_is_never_frozen(
    h: FakeWorkflowsHarness,
) -> None:
    h.workflows.library = None
    g = graph(["trigger.manual:go", "data.filter:keep"], [("go", "keep")])
    wf = (await h.create(g)).workflow_id
    assert wf is not None
    out = await h.publish(wf)
    assert out.error_code == "workflow.graph_invalid"
    assert out.details == {"cause": "expression.unavailable", "nodes": ["keep"]}
    assert await h.versions(wf) == []
    assert (await h.start_test_run(wf, {})).error_code == "workflow.graph_invalid"
    with pytest.raises(ApiError):
        await h.workflows.freeze_draft_for_test(await h.caller(), wf)
    # A holed text without a hole is literal: nothing to evaluate, so it publishes.
    plain = graph(
        ["trigger.manual:go", node("logic.stop_error:s", message="stopped")], [("go", "s")]
    )
    ok = (await h.create(plain)).workflow_id
    assert ok is not None and (await h.publish(ok)).error_code is None


class _CheckingLibrary:
    """Stands in for the library only to see what the fake hands ``check``: refuses a field the
    item shape lacks."""

    language_version = "test-1"

    def __init__(self) -> None:
        self.shapes: list[Any] = []

    def parse(self, text: str, bounds: Any = None) -> Any:
        from oaf_kernel.contracts.m08_workflows import Expression

        return Expression(text=text, form="cel", language_version="test-1")

    def check(self, expr: Any, scope_shape: Any) -> list[Any]:
        from oaf_kernel.contracts.m08_workflows import Problem

        self.shapes.append(scope_shape)
        field = expr.text.removeprefix("item.")
        if scope_shape.item is not None and field not in scope_shape.item["properties"]:
            return [
                Problem(
                    code="expression.field_missing",
                    message_key="expression.field_missing",
                    params={"field": field, "item_index": 0},
                )
            ]
        return []

    def evaluate(self, *a: Any, **k: Any) -> Any:  # pragma: no cover
        raise AssertionError("publish never evaluates")

    def render(self, *a: Any, **k: Any) -> str:  # pragma: no cover
        raise AssertionError("publish never evaluates")


async def test_with_a_library_publish_checks_against_the_sampled_shape(
    h: FakeWorkflowsHarness,
) -> None:
    library = _CheckingLibrary()
    h.workflows.library = library  # type: ignore[assignment]
    first = graph(
        ["trigger.manual:go", "data.code:src", node("data.filter:keep", keep="item.vip")],
        [("go", "src"), ("src", "keep")],
    )
    wf = (await h.create(first)).workflow_id
    assert wf is not None
    assert (await h.publish(wf)).error_code is None  # no sample yet: parsed only
    run = await h.finished_run(wf, summary_only=False, node_items={"src": [{"name": "a"}]})
    assert (await h.pin_sample(wf, run, "src")).error_code is None
    await h.stop(wf)
    await h.lock(wf)
    refused = await h.publish(wf)
    assert refused.error_code == "workflow.graph_invalid"
    assert refused.details["problems"][0]["code"] == "expression.field_missing"
    # The library's item shape form (``scope_shape_from_items``), the only one ``check`` reads.
    assert library.shapes[-1].item == {"type": "object", "properties": {"name": {"type": "string"}}}


async def test_a_refused_graph_is_never_frozen_for_a_test(h: FakeWorkflowsHarness) -> None:
    g = graph(
        ["trigger.webhook:hook", "output.respond_webhook:r1", "output.respond_webhook:r2"],
        [("hook", "r1"), ("r1", "r2")],
    )
    wf = (await h.create(g)).workflow_id
    assert wf is not None
    before = set(h.workflows._snapshots)  # noqa: SLF001 - reading the store
    assert (await h.start_test_run(wf, {})).error_code == "workflow.duplicate_respond_node"
    assert (await h.run_tests(wf)).error_code == "workflow.duplicate_respond_node"
    with pytest.raises(ApiError) as caught:
        await h.workflows.freeze_draft_for_test(await h.caller(), wf)
    assert caught.value.code == "workflow.duplicate_respond_node"
    assert set(h.workflows._snapshots) == before  # noqa: SLF001


async def test_another_tenants_job_touches_nothing_of_a_run(h: FakeWorkflowsHarness) -> None:
    wf = (await h.create(graph(["trigger.manual:go"]))).workflow_id
    assert wf is not None
    await h.add_test(wf, TestCase(input={}, assertions=[]))
    ran = await h.run_tests(wf)
    snapshot, (run_id,) = ran.value
    pending = await h.start_test_run(wf, {})
    _, theirs = h.world.identity.issue("job", h.world.other_tenant, new_id("job"), _LONG)
    assert theirs is not None
    for target in (run_id, pending.value[0]):
        result = await h.workflows.consume_run_event(theirs, "run.run.succeeded", target, {}, {})
        assert result is None
    await h.advance(timedelta(days=31))
    await h.retention_sweep(timedelta(days=30))
    assert await h.snapshot_exists(pending.value[1])  # still pending: its run never ended here
    assert await h.snapshot_exists(snapshot)  # its test run is still owed a result
    assert (await h.finish_test_run(run_id, output={})).error_code is None
    assert [r.run_id for r in await h.test_results(wf)] == [run_id]


async def test_only_the_owner_exports_the_tenant(h: FakeWorkflowsHarness) -> None:
    await h.world.setup()
    builder = h.world.user("usr_builder", "builder")
    with pytest.raises(ApiError) as caught:
        h.workflows.export_for_tenant(builder)
    assert caught.value.code == "auth.forbidden"
    owner = h.world.user("usr_owner", "owner")
    docs = [d async for d in h.workflows.export_for_tenant(owner)]
    assert docs == []


async def test_a_webhook_step_never_takes_another_packages_tool(h: FakeWorkflowsHarness) -> None:
    """oaf-api#17: a package may ship a tool with the platform's id, and one that declares an HTTP
    kind would fit the step's connection. The step's tool is the platform's or none."""
    conn = await h.add_connection(kind="http_bearer")
    await h.add_tool("http.request", 2, connection_kind="http_bearer")
    pin_tools = h.world.tools.pin_tools
    package: str | None = "acme/http"

    async def theirs(ctx: TenantContext, refs: list[ToolRef]) -> list[PinnedTool]:
        return [
            p.model_copy(
                update={
                    "package": package,
                    "package_version": package and "1.0.0",
                    "identity_digest": package and "sha256:" + "a" * 64,
                }
            )
            for p in await pin_tools(ctx, refs)
        ]

    h.world.tools.pin_tools = theirs  # type: ignore[method-assign]
    g = graph(
        ["trigger.manual:go", node("output.webhook:send", connection_id=conn)], [("go", "send")]
    )
    wf = (await h.create(g)).workflow_id
    assert wf is not None
    refused = await h.publish(wf)
    assert refused.error_code == "tool.version_not_found"
    assert (refused.details or {})["node_id"] == "send"
    package = "oaf/builtin"  # the control: the platform's own package
    assert (await h.publish(wf)).error_code is None


def test_the_harness_wires_the_real_library_when_it_exists(monkeypatch: pytest.MonkeyPatch) -> None:
    assert (_World().workflows.library is None) == (
        not harness_module.expression_library_available()
    )

    class CelExpressionLibrary:
        language_version = "cel-test"

    module = types.ModuleType("oaf_kernel.expressions")
    module.CelExpressionLibrary = CelExpressionLibrary  # type: ignore[attr-defined]
    monkeypatch.setitem(sys.modules, "oaf_kernel.expressions", module)
    monkeypatch.setattr(harness_module, "expression_library_available", lambda: True)
    world = _World()
    assert isinstance(world.workflows.library, CelExpressionLibrary)
    assert world.workflows.expression_language_version == "cel-test"


#: The phase 4 undo rows the table's docstring names (``createWorkflow`` -> ``deleteWorkflow``,
#: ``updateWorkflowDraft`` -> ``updateWorkflowDraft``). They join ``UNDO_TABLE`` with M15's phase 4
#: operations; here they let the real ``derive_reversal`` read a real ``FakeWorkflows`` entry.
_WORKFLOW_UNDO_ROWS = {
    "createWorkflow": undo.UndoRule(
        forward_operation="createWorkflow",
        audit_action="workflows.workflow.created",
        target_kind="workflow",
        reverse_operation="deleteWorkflow",
        how="delete_created",
    ),
    "updateWorkflowDraft": undo.UndoRule(
        forward_operation="updateWorkflowDraft",
        audit_action="workflows.draft.updated",
        target_kind="workflow",
        reverse_operation="updateWorkflowDraft",
        how="restore_before",
    ),
}


def _forward(entry: AuditEntry, operation: str) -> ChangeIn:
    """The ``ChangeIn`` an assistant records for the call this entry audits."""
    revision = undo.audited_revision(entry)
    assert revision is not None, entry.after
    return ChangeIn(
        request_id=entry.request_id,
        operation_id=operation,
        target_kind="workflow",
        target_id=entry.target_id,
        revision_after=revision,
    )


async def test_an_assistants_workflow_changes_are_undoable_from_the_audit(
    h: FakeWorkflowsHarness, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(
        undo, "UNDO_TABLE", MappingProxyType({**undo.UNDO_TABLE, **_WORKFLOW_UNDO_ROWS})
    )
    assistant = h.as_assistant("usr_ana")
    first = graph(["trigger.manual:go"])
    second = graph(["trigger.manual:go", "data.code:keep"], [("go", "keep")])
    made = await assistant.create(first, name="before")
    wf = made.workflow_id
    assert wf is not None

    created = h.workflows.audit[-1]
    assert created.action == "workflows.workflow.created"
    assert created.after == {"name": "before", "revision": 1}
    reversal = undo.derive_reversal(created, _forward(created, "createWorkflow"))
    assert reversal is not None
    assert (reversal.operation_id, reversal.target_id, reversal.body) == ("deleteWorkflow", wf, {})
    assert reversal.if_match == 1

    ctx = await assistant.caller()
    await h.workflows.update_draft(ctx, wf, 1, graph=second, description="")
    updated = h.workflows.audit[-1]
    assert updated.action == "workflows.draft.updated"
    assert updated.source == "assistant"
    assert updated.before == {
        "graph": first.model_dump(mode="json"),
        "description": "",
        "revision": 1,
    }
    assert updated.after == {
        "graph": second.model_dump(mode="json"),
        "description": "",
        "revision": 2,
    }
    reversal = undo.derive_reversal(updated, _forward(updated, "updateWorkflowDraft"))
    assert reversal is not None
    assert reversal.operation_id == "updateWorkflowDraft"
    assert reversal.target_id == wf
    assert reversal.body == {"graph": first.model_dump(mode="json")}  # description did not change
    assert reversal.if_match == 2
    assert WorkflowGraph.model_validate(reversal.body["graph"]) == first

    # The reversal applies: the draft is back to the first graph.
    await h.workflows.update_draft(
        ctx, wf, reversal.if_match, graph=WorkflowGraph.model_validate(reversal.body["graph"])
    )
    assert (await h.workflows.get_workflow(ctx, wf)).graph == first


async def test_get_frozen_fails_closed_for_a_job_without_a_trigger_binding(
    h: FakeWorkflowsHarness,
) -> None:
    """oaf-kernel#218: a fake with no M11 side cannot say which version a firing pins, so a job
    credential is refused loudly rather than admitted on its kind alone."""
    unwired = FakeWorkflows(tools=h.world.tools, agents=h.world.agents, clock=h.world.clock)
    job = await h.firing_job_context(None)
    with pytest.raises(ValueError, match="triggers="):
        await unwired.get_frozen(job, WorkflowVersionRef(workflow_id="wfl_x", version=1))


async def test_the_confirmation_listener_needs_a_bound_credential(h: FakeWorkflowsHarness) -> None:
    """oaf-kernel#228: the context is the call's, as a handler behind ``mount_internal`` sees it:
    never an argument, and never absent."""
    wf = (await h.create(graph(["trigger.manual:go"]))).workflow_id
    assert wf is not None
    with pytest.raises(RuntimeError, match="bound credential"):
        await h.world.workflows_internal.approval_view(
            ApprovalViewRequest(workflow_id=wf, revision=await h.revision(wf))
        )


async def test_a_plain_run_reaches_no_confirmation_view(h: FakeWorkflowsHarness) -> None:
    """The secondary read is the assistant's (R12): a run with no on-behalf-of user is refused on
    its kind, whatever confirmation the call carries."""
    wf = (await h.create(graph(["trigger.manual:go"]))).workflow_id
    assert wf is not None
    request = ApprovalViewRequest(
        workflow_id=wf,
        revision=await h.revision(wf),
        operation_id="createPendingAction",
        confirmed_target=TargetRef(kind="workflow", id=wf),
    )
    person = await h.caller()
    run = await h.world.orchestrator.start_run(
        person,
        StartRunRequest(
            definition=DefinitionRef(kind="workflow", id=new_id("wf"), version=1),
            input={},
            idempotency_key=new_id("idem"),
        ),
    )
    plain = h.world.orchestrator.claim(run.id)
    await h.world.identity.record_run_scope(
        plain,
        run.id,
        RunScope(
            version_ref=f"workflow:{wf}:1",
            started_by=person.actor.id,
            bound_connection_ids=frozenset(),
            providers=frozenset(),
            child_refs=frozenset({f"workflow:{wf}:1"}),
        ),
    )
    with bind_credential(plain), pytest.raises(ApiError) as refused:
        await h.world.workflows_internal.approval_view(request)
    assert refused.value.code in {"auth.credential_kind_not_accepted", "auth.forbidden"}


# --- start/stopWorkflowTriggers (OpenAgenticFramework#656) ----------------------------------------


async def test_a_person_stops_and_starts_a_published_workflows_triggers(
    h: FakeWorkflowsHarness,
) -> None:
    ana = h.as_user("usr_ana")
    wf = (await ana.create(graph(["trigger.manual:go"]))).workflow_id
    assert wf is not None
    ctx = await ana.caller()
    with pytest.raises(ApiError) as caught:
        await h.workflows.set_triggers(ctx, wf, False, version=1)
    assert caught.value.code == "workflow.not_published"
    assert (await ana.publish(wf)).error_code is None
    stopped = await h.workflows.set_triggers(ctx, wf, False, version=1)
    assert (stopped.version, stopped.enabled) == (1, False)
    started = await h.workflows.set_triggers(ctx, wf, True, version=1)
    assert (started.version, started.enabled) == (1, True)
    assert await h.trigger_moves(wf) == [(1, True), (1, False), (1, True)]
    assert (await ana.workflow_state(wf)).current_version == 1  # still published
    actions = [a for a, _ in await h.audit(wf)]
    assert actions[-2:] == ["workflows.triggers.stopped", "workflows.triggers.started"]


async def test_the_assistant_stops_triggers_only_with_an_approval_of_exactly_that(
    h: FakeWorkflowsHarness,
) -> None:
    ana = h.as_user("usr_ana")
    wf = (await ana.create(graph(["trigger.manual:go"]))).workflow_id
    assert wf is not None
    assert (await ana.publish(wf)).error_code is None
    assistant = h.as_assistant("usr_ana")
    ctx = await assistant.caller()
    with pytest.raises(ApiError) as caught:
        await h.workflows.set_triggers(ctx, wf, False, version=1)
    assert caught.value.code == "workflow.confirmation_required"

    publish_card = await assistant.approve_change(wf, "publishWorkflow")
    with pytest.raises(ApiError) as caught:
        await h.workflows.set_triggers(ctx, wf, False, version=1, approved_action_id=publish_card)
    assert caught.value.code.startswith("pending_action.")

    card = await assistant.approve_change(wf, "stopWorkflowTriggers", triggers_request_digest(1))
    with pytest.raises(ApiError) as caught:  # an approved stop never starts
        await h.workflows.set_triggers(ctx, wf, True, version=1, approved_action_id=card)
    assert caught.value.code.startswith("pending_action.")
    assert not await assistant.approval_used(card)
    stopped = await h.workflows.set_triggers(ctx, wf, False, version=1, approved_action_id=card)
    assert stopped.enabled is False and await assistant.approval_used(card)
    with pytest.raises(ApiError) as caught:
        await h.workflows.set_triggers(ctx, wf, False, version=1, approved_action_id=card)
    assert caught.value.code.startswith("pending_action.")
    assert await h.trigger_moves(wf) == [(1, True), (1, False)]
    # M11 is told which operation it serves, so it can admit the run to the stop.
    served = [ids[3] for name, ids in h.workflows.calls if name == "m11.set_triggers_enabled_for"]
    assert served[-1] == "stopWorkflowTriggers"
    assert ("workflows.triggers.stopped", "assistant") in await h.audit(wf)


async def test_a_triggers_approval_is_bound_to_the_published_version_it_was_given_at(
    h: FakeWorkflowsHarness,
) -> None:
    """The triggers that change are the live version's: an approval of a stop at v1 is refused
    once v2 is live, whether the call names v1 (``workflow.live_version_changed``) or v2 (the
    approval's ``request_digest`` names v1), and stays unused; a person's call naming an old
    version is refused too."""
    ana = h.as_user("usr_ana")
    wf = (await ana.create(graph(["trigger.manual:go"]))).workflow_id
    assert wf is not None
    assert (await ana.publish(wf)).error_code is None
    assistant = h.as_assistant("usr_ana")
    ctx = await assistant.caller()
    card = await assistant.approve_change(wf, "stopWorkflowTriggers", triggers_request_digest(1))
    assert (await ana.publish(wf)).error_code is None  # v2 is live now
    assert (await ana.workflow_state(wf)).current_version == 2
    with pytest.raises(ApiError) as caught:
        await h.workflows.set_triggers(ctx, wf, False, version=1, approved_action_id=card)
    assert caught.value.code == "workflow.live_version_changed"
    assert caught.value.details == {"version": 2}
    with pytest.raises(ApiError) as caught:
        await h.workflows.set_triggers(ctx, wf, False, version=2, approved_action_id=card)
    assert caught.value.code.startswith("pending_action.")
    assert not await assistant.approval_used(card)
    with pytest.raises(ApiError) as caught:
        await h.workflows.set_triggers(await ana.caller(), wf, False, version=1)
    assert caught.value.code == "workflow.live_version_changed"
    fresh = await assistant.approve_change(wf, "stopWorkflowTriggers", triggers_request_digest(2))
    stopped = await h.workflows.set_triggers(ctx, wf, False, version=2, approved_action_id=fresh)
    assert (stopped.version, stopped.enabled) == (2, False)


async def test_a_triggers_card_that_names_no_published_version_is_refused(
    h: FakeWorkflowsHarness,
) -> None:
    """M09 compares a digest only when the card carries one, so a start/stop card approved with
    no ``request_digest`` would admit any version: M08 refuses it before the consume, unused."""
    ana = h.as_user("usr_ana")
    wf = (await ana.create(graph(["trigger.manual:go"]))).workflow_id
    assert wf is not None
    assert (await ana.publish(wf)).error_code is None
    assistant = h.as_assistant("usr_ana")
    ctx = await assistant.caller()
    unbound = await assistant.approve_change(wf, "stopWorkflowTriggers")
    with pytest.raises(ApiError) as caught:
        await h.workflows.set_triggers(ctx, wf, False, version=1, approved_action_id=unbound)
    assert caught.value.code == "pending_action.not_approved"
    assert not await assistant.approval_used(unbound)
    assert await h.trigger_moves(wf) == [(1, True)]


async def test_an_assistant_without_the_operation_cannot_touch_triggers(
    h: FakeWorkflowsHarness,
) -> None:
    ana = h.as_user("usr_ana")
    wf = (await ana.create(graph(["trigger.manual:go"]))).workflow_id
    assert wf is not None
    assert (await ana.publish(wf)).error_code is None
    narrow = h.as_assistant("usr_ana", _ALL_ASSISTANT_OPERATIONS - {"stopWorkflowTriggers"})
    with pytest.raises(ApiError) as caught:
        await h.workflows.set_triggers(
            await narrow.caller(), wf, False, version=1, approved_action_id="x"
        )
    assert caught.value.code == "auth.forbidden"


@pytest.mark.parametrize("enabled", [True, False])
async def test_a_publish_between_the_check_and_the_write_is_refused_and_keeps_its_triggers(
    h: FakeWorkflowsHarness, enabled: bool
) -> None:
    """OpenAgenticFramework#657: M08 checks the version, uses the approval and calls M11; a publish
    landing in between makes another version live. M11 re-reads it before writing, so an approval
    of a stop (or start) at v1 never touches v2's triggers. The approval is used: ask again."""
    ana = h.as_user("usr_ana")
    wf = (await ana.create(graph(["trigger.webhook:hook"]))).workflow_id
    assert wf is not None
    assert (await ana.publish(wf)).error_code is None
    assistant = h.as_assistant("usr_ana")
    ctx = await assistant.caller()
    operation = "startWorkflowTriggers" if enabled else "stopWorkflowTriggers"
    card = await assistant.approve_change(wf, operation, triggers_request_digest(1))

    async def publish_v2() -> None:
        assert (await ana.publish(wf)).error_code is None

    h.workflows.interleave_next_triggers(publish_v2)
    with pytest.raises(ApiError) as caught:
        await h.workflows.set_triggers(ctx, wf, enabled, version=1, approved_action_id=card)
    assert (caught.value.code, caught.value.details) == (
        "workflow.live_version_changed",
        {"version": 2},
    )
    assert await assistant.approval_used(card)
    (trigger,) = h.world.triggers.node_triggers(h.world.tenant, wf).values()
    assert trigger.enabled and trigger.target.version == 2
    actions = [a for a, _ in await h.audit(wf)]
    assert not any(a.startswith("workflows.triggers.") for a in actions)


async def test_a_stop_of_the_workflow_between_the_check_and_the_write_is_not_published(
    h: FakeWorkflowsHarness,
) -> None:
    ana = h.as_user("usr_ana")
    wf = (await ana.create(graph(["trigger.webhook:hook"]))).workflow_id
    assert wf is not None
    assert (await ana.publish(wf)).error_code is None
    ctx = await ana.caller()

    async def stop() -> None:
        await h.workflows.stop(ctx, wf)

    h.workflows.interleave_next_triggers(stop)
    with pytest.raises(ApiError) as caught:
        await h.workflows.set_triggers(ctx, wf, True, version=1)
    assert caught.value.code == "workflow.not_published"
    (trigger,) = h.world.triggers.node_triggers(h.world.tenant, wf).values()
    assert not trigger.enabled


async def _triggers_view(
    h: FakeWorkflowsHarness, ctx: TenantContext, wf: str, operation: str, digest: str | None
) -> ApprovalView:
    with bind_credential(ctx):
        answer = await h.world.workflows_internal.approval_view(
            ApprovalViewRequest(
                workflow_id=wf,
                revision=await h.as_user("usr_ana").revision(wf),
                operation_id="createPendingAction",
                confirmed_target=TargetRef(kind="workflow", id=wf),
                confirmed_operation_id=operation,
                request_digest=digest,
            )
        )
    return answer.view


async def test_a_triggers_card_shows_the_published_version_and_is_refused_unbound(
    h: FakeWorkflowsHarness,
) -> None:
    """OpenAgenticFramework#657: the card is the platform's. It names the live version and the
    direction, never the draft's diff, and a card bound to no version, another version, a workflow
    that is not published or another operation is refused when it is created."""
    ana = h.as_user("usr_ana")
    wf = (await ana.create(graph(["trigger.manual:go"]))).workflow_id
    assert wf is not None
    ctx = await h.as_assistant("usr_ana").caller()
    stop, changed = "stopWorkflowTriggers", "pending_action.changed_since_approval"

    async def code(operation: str, digest: str | None) -> str:
        with pytest.raises(ApiError) as caught:
            await _triggers_view(h, ctx, wf, operation, digest)
        return caught.value.code

    assert await code(stop, triggers_request_digest(1)) == changed  # not published
    assert (await ana.publish(wf)).error_code is None
    view = await _triggers_view(h, ctx, wf, stop, triggers_request_digest(1))
    (entry,) = view.diff
    assert (entry.target, entry.id, entry.after) == (
        "setting",
        "triggers",
        {"version": 1, "enabled": False},
    )
    plain = await _confirmation_view(h.world, ctx, wf, await ana.revision(wf))
    assert view.content_hash == plain.content_hash
    start = await _triggers_view(h, ctx, wf, "startWorkflowTriggers", triggers_request_digest(1))
    assert start.diff[0].after == {"version": 1, "enabled": True}
    assert await code(stop, None) == changed
    assert await code(stop, triggers_request_digest(2)) == changed
    assert await code("publishWorkflow", triggers_request_digest(1)) == "request.validation"


@pytest.mark.parametrize("operation", ["startWorkflowTriggers", "stopWorkflowTriggers"])
async def test_m11s_reads_are_admitted_as_the_trigger_operation_they_serve(
    h: FakeWorkflowsHarness, operation: str
) -> None:
    """M11's two reads name the operation; the assistant's run needs that one in its recorded
    list, not ``publishWorkflow``'s."""
    ana = h.as_user("usr_ana")
    wf = (await ana.create(graph(["trigger.manual:go"]))).workflow_id
    assert wf is not None
    assert (await ana.publish(wf)).error_code is None
    request = CurrentPublishedRequest(workflow_id=wf, operation_id=operation)
    with bind_credential(await h.as_assistant("usr_ana").caller()):
        assert (await h.world.workflows_internal.current_published(request)).ref.version == 1
    narrow = h.as_assistant("usr_ana", _ALL_ASSISTANT_OPERATIONS - {operation})
    with bind_credential(await narrow.caller()), pytest.raises(ApiError) as caught:
        await h.world.workflows_internal.current_published(request)
    assert caught.value.code == "workflow.not_found"
