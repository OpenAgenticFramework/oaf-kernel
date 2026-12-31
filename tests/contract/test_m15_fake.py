# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""Runs ``M15AssistantSuite`` against ``FakeAssistant``, and the fake's own behaviour around it.

``FakeAssistant`` is M15 alone (section 6): the audit entries of forward calls are scripted with
``script_audit`` and the targets' revisions are the fake's own. The harness below plays the rest
of the platform the suite's steps need -- the agents the run creates and edits, their lock, the
assistant's request tools and a person's approval -- the smallest way that keeps the fake honest:
every audit entry the fake reads is one the harness wrote for a call it actually made, and every
tool's operation is read from ``ASSISTANT_TOOLS``. The three ``REAL_ONLY`` names need M06, M09 and
M13 for real and are skipped here.

Phase 4 (oaf-kernel#33): after ``enable_workflows`` the workflow tools reach a real
``FakeWorkflows`` through ``FakeAssistant.workflow_tool``, with the real expression library. The
harness stands in for the two seams M08 reads around the assistant's run: M01's ``run_scope``
(read from the conversation: its user on behalf of whom the run acts, and the run's recorded
``allowed_operations``) and M09's confirmation gate and runs (``_Gate``: the pending actions the
request tools create, ``consume_approved_action`` with M09's checks, ``start_run`` and the kept
step items a preview reads).

Every id here is planted.
"""

import hashlib
import itertools
import json
from collections.abc import Mapping
from dataclasses import dataclass, field, replace
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from typing import Any, Literal

import pytest
from pydantic import BaseModel, SecretStr, ValidationError

from oaf_kernel.context import Actor, CredentialKind, TenantContext
from oaf_kernel.contracts.m01_identity import RunScope, TargetRef
from oaf_kernel.contracts.m04_providers import ModelRef
from oaf_kernel.contracts.m05_tools import (
    GENERAL_TOOLS,
    ApiCatalogueEntryDetail,
    CatalogueImportIn,
    ToolDescriptor,
    ToolQuery,
)
from oaf_kernel.contracts.m08_workflows import ApprovalViewRequest, WorkflowGraph
from oaf_kernel.contracts.m09_orchestrator import (
    CATALOGUE_IMPORT_OPERATION_ID,
    CATALOGUE_TARGET_KIND,
    ConfirmedCall,
    StartRunRequest,
)
from oaf_kernel.contracts.m15_assistant import (
    API_OPERATIONS,
    API_PACKAGE_TOOLS,
    API_REQUEST_TOOLS,
    API_TOOL_STEPS,
    API_TOOLS,
    ASSISTANT_ALLOWED_OPERATIONS,
    ASSISTANT_DRAFT_TOOLS,
    ASSISTANT_PACKAGE_TOOLS,
    ASSISTANT_REQUEST_TOOLS,
    ASSISTANT_TOOLS,
    M08_OPERATIONS,
    MEMORY_OPERATIONS,
    MODEL_OPERATIONS,
    MODEL_PACKAGE_TOOLS,
    MODEL_TOOLS,
    PHASE_4_TOOLS,
    SECTION_3_TOOLS,
    TOOL_STEPS,
    TURN_DRAFT_EDIT_BUDGET,
    TURN_DRAFT_EDIT_TOOLS,
    TURN_TEST_RUN_BUDGET,
    TURN_TEST_RUN_TOOLS,
    WORKFLOW_TOOLS,
    AssistantDefinition,
    AssistantInternalV1,
    BuildWaiver,
    ChangeIn,
    ChangeWaiver,
    GetAssistantDefinitionRequest,
    Message,
    ModelCannotUseTools,
    NeedsProvider,
    OnboardingProfileIn,
    Ready,
)
from oaf_kernel.db import bind_credential
from oaf_kernel.errors import ApiError
from oaf_kernel.expressions import CelExpressionLibrary
from oaf_kernel.fakes.m05_tools import FakeTools
from oaf_kernel.fakes.m08_workflows import FakeWorkflows, FakeWorkflowsInternal
from oaf_kernel.fakes.m15_assistant import DEFAULT_MODEL, FakeAssistant, FakeAssistantInternal
from oaf_kernel.ids import new_id
from oaf_kernel.internal.contract import declared_operations
from oaf_kernel.pagination import PageParams
from oaf_kernel.providers.types import TextPart
from oaf_kernel.testing import m15_assistant
from oaf_kernel.testing.harness import DEFERRED as ALL_DEFERRED
from oaf_kernel.testing.harness import REAL_ONLY as ALL_REAL_ONLY
from oaf_kernel.testing.harness import SUITES, Role, deferred_names_present
from oaf_kernel.testing.m15_assistant import (
    DEFERRED,
    EXTRA_TESTS,
    REAL_ONLY_NAMES,
    ApiCall,
    M15AssistantSuite,
    Outcome,
    Reversal,
    ToolOutcome,
)
from oaf_kernel.workflows.recipes import RECIPES_V1

_SEQ = itertools.count(1)
_NO_TOOLS = ModelRef(provider_id="prv_fake", model_name="no-tools-model")


def _ctx(tenant: str, kind: CredentialKind, actor_id: str) -> TenantContext:
    return TenantContext(
        tenant_id=tenant,
        actor=Actor(kind="run" if kind == "run" else "user", id=actor_id),
        credential=kind,
        credential_hash=SecretStr("hash-planted"),
        source="assistant" if kind == "run" else "ui",
        request_id=new_id("req"),
    )


def _refused(code: str, status: int = 403) -> ApiError:
    return ApiError(code, status=status)


class _RunScopes:
    """M01's ``run_scope`` for the conversations' runs: on behalf of the conversation's user,
    limited to the ``allowed_operations`` M9 recorded (R12). Any other credential is refused."""

    def __init__(self, fake: FakeAssistant) -> None:
        self.fake = fake

    async def run_scope(self, ctx: TenantContext, run_id: str) -> RunScope:
        conv = self.fake.conversation_of_run(ctx.tenant_id, run_id)
        if ctx.credential != "run" or ctx.actor.id != run_id or conv is None:
            raise _refused("auth.forbidden")
        return RunScope(
            version_ref="assistant:1",
            started_by=conv.user_id,
            bound_connection_ids=frozenset(),
            providers=frozenset(),
            child_refs=frozenset(),
            on_behalf_of_user_id=conv.user_id,
            allowed_operations=self.fake.allowed_operations(conv.id),
        )


@dataclass
class _Action:
    tenant: str
    created_by_run: str
    conversation_id: str
    tool: str
    confirms: ConfirmedCall
    content_hash: str
    approved: bool = False
    used: bool = False


class _Gate:
    """M09's confirmation gate and runs, as M08 reads them for the assistant: the pending actions
    the request tools create, ``consume_approved_action`` with M09's checks (approved, created by
    this run, the exact call, unused, the approved content), ``start_run`` for a test run, and the
    runs and step items a preview reads by reference."""

    def __init__(self, clock: Any) -> None:
        self.clock = clock
        self.actions: dict[str, _Action] = {}
        self.started: list[StartRunRequest] = []
        self.runs: dict[str, tuple[str, str]] = {}  # run -> (tenant, workflow)
        self.items: dict[tuple[str, str, str], list[dict[str, Any]]] = {}

    async def consume_approved_action(
        self, ctx: TenantContext, action_id: str, call: ConfirmedCall, content_hash: str
    ) -> None:
        action = self.actions.get(action_id)
        if action is None or action.tenant != ctx.tenant_id:
            raise _refused("pending_action.not_found", 404)
        if not action.approved or action.created_by_run != ctx.actor.id or action.confirms != call:
            raise _refused("pending_action.not_approved", 409)
        if action.used:
            raise _refused("pending_action.already_used", 409)
        if action.content_hash != content_hash:
            raise _refused("pending_action.changed_since_approval", 409)
        action.used = True

    async def start_run(self, ctx: TenantContext, req: StartRunRequest) -> Any:
        self.started.append(req)
        return SimpleNamespace(id=new_id("run"))

    async def get_run(self, ctx: TenantContext, run_id: str) -> Any:
        found = self.runs.get(run_id)
        if found is None or found[0] != ctx.tenant_id:
            raise _refused("run.not_found", 404)
        started: datetime = self.clock.now()
        return SimpleNamespace(
            id=run_id,
            definition=SimpleNamespace(kind="workflow", id=found[1], version=1),
            summary_only=False,
            started_at=started,
        )

    async def get_step_items(
        self, ctx: TenantContext, run_id: str, node_id: str
    ) -> list[dict[str, Any]]:
        items = self.items.get((ctx.tenant_id, run_id, node_id))
        if items is None:
            raise _refused("run.step_not_found", 404)
        return [dict(i) for i in items]


class _NoAgents:
    """M06 for workflows with no agent node: nothing is ever asked of it."""

    async def current_published(self, ctx: TenantContext, agent_id: str) -> Any:
        raise _refused("agent.not_published", 409)

    async def add_references(self, ctx: TenantContext, referrer: Any, refs: Any) -> None:
        raise AssertionError("no agent node")

    async def release_references(self, ctx: TenantContext, referrer: Any) -> None:
        raise AssertionError("no agent node")

    async def newer_versions(self, ctx: TenantContext, refs: Any) -> list[Any]:
        return []


def _json(value: Any) -> Any:
    """M08's answer as the public API's JSON body."""
    if isinstance(value, BaseModel):
        return value.model_dump(mode="json")
    if isinstance(value, Mapping):
        return {k: _json(v) for k, v in value.items()}
    if isinstance(value, list | tuple):
        return [_json(v) for v in value]
    return value


def _hook_graph() -> WorkflowGraph:
    return WorkflowGraph.model_validate(
        {
            "nodes": [
                {
                    "id": "hook",
                    "kind": {"slug": "trigger.webhook", "version": 1},
                    "settings": {},
                    "position": {"x": 0, "y": 0},
                    "mode": "all_items",  # the kind's default mode
                }
            ],
            "edges": [],
        }
    )


def _general_tool(tool_id: str) -> ToolDescriptor:
    """A general web tool as ``oaf/builtin`` declares it."""
    return ToolDescriptor(
        tool_id=tool_id,
        name=tool_id,
        description="Reads a web page or a public web API from an allowed host.",
        schema_version=1,
        input_schema={"type": "object"},
        output_schema={"type": "object"},
        effect="read" if tool_id != "http.request" else "write_act",
        source="builtin",
        keywords=("web", "api", "http"),
    )


#: What the box's ``tools.find`` keeps of each catalogue entry (oaf-box ``tools.py``).
_ENTRY_FIELDS = (
    "slug",
    "title",
    "description",
    "server_host",
    "settings_revision",
    "addable_public",
    "addable_with_connection",
    "imports",
)


@dataclass
class _ApiAction:
    """An ``assistant_change`` confirming ``importApiFromCatalogue``, as M9 holds it: the
    approval itself is the fake M05's scripted action of the same id."""

    conversation_id: str
    slug: str
    revision: int
    change_diff: str
    answered_by_kind: str | None = None


@dataclass
class _Agent:
    created_by: str  # the user, or the assistant run's user
    created_by_run: str | None = None
    lock_holder: str | None = None
    shared: set[str] = field(default_factory=set)


class FakeAssistantHarness:
    kind: Literal["fake"] = "fake"
    tenant = "t1"

    def __init__(self) -> None:
        self.fake = FakeAssistant()
        self.assistant = self.fake
        self._users: dict[tuple[str, str], str] = {}
        self._agents: dict[str, _Agent] = {}
        self._pending: dict[str, tuple[str, str, str]] = {}  # id -> (conversation, op, agent)
        self.audit_log: list[tuple[str, str, str]] = []  # (agent, action, source)
        # Phase 4: M08 and the two seams it reads around the assistant's run.
        self.gate = _Gate(self.fake.clock)
        # M05: the tool catalogue and the API catalogue the web API tools reach (#598).
        self.m05 = FakeTools(clock=self.fake.clock)
        for tool_id in GENERAL_TOOLS:
            self.m05.add_tool(_general_tool(tool_id))
        self._api_actions: dict[str, _ApiAction] = {}
        self._api_wanted: dict[str, dict[str, Any]] = {}
        self.workflows = FakeWorkflows(
            tools=self.m05,
            agents=_NoAgents(),
            identity=_RunScopes(self.fake),
            orchestrator=self.gate,
            step_items=self.gate,
            clock=self.fake.clock,
            library=CelExpressionLibrary(),
            assistant=self.fake,
        )
        # M09 creates the pending action in ``oaf-orchestrator``, so the draft of an
        # ``assistant_change`` is read over M08's internal listener (oaf-kernel#228).
        self.workflows_internal = FakeWorkflowsInternal(self.workflows)
        self._workflow_ids: set[str] = set()

    # --- people ----------------------------------------------------------------------------

    async def context(
        self, tenant: str, kind: CredentialKind, role: Role | None = None
    ) -> TenantContext:
        user = new_id("usr")
        self.fake.set_role(tenant, user, role or "builder")
        return _ctx(tenant, kind, user)

    async def advance(self, delta: timedelta) -> None:
        self.fake.clock.advance(delta)

    def _user(self, name: str, tenant: str | None = None) -> str:
        return self._users.setdefault((tenant or self.tenant, name), new_id("usr"))

    async def session(
        self, user: str, role: Role = "builder", *, tenant: str | None = None
    ) -> TenantContext:
        tenant = tenant or self.tenant
        user_id = self._user(user, tenant)
        self.fake.set_role(tenant, user_id, role)
        return _ctx(tenant, "session", user_id)

    async def plant_status(
        self, state: Literal["needs_provider", "model_cannot_use_tools", "ready"]
    ) -> None:
        status = {
            "needs_provider": NeedsProvider(),
            "model_cannot_use_tools": ModelCannotUseTools(model=_NO_TOOLS),
            "ready": Ready(model=DEFAULT_MODEL),
        }[state]
        self.fake.set_status(status)

    async def run_context(self, conversation_id: str) -> TenantContext:
        return _ctx(
            self.fake.conversation_tenant(conversation_id),
            "run",
            self.fake.conversation(conversation_id).run_id,
        )

    async def change_default_model(self) -> ModelRef:
        moved = ModelRef(provider_id=new_id("prv"), model_name="fake-tools-model-2")
        self.fake.set_status(Ready(model=moved))
        return moved

    async def non_assistant_run(self) -> TenantContext:
        run_id = new_id("run")
        self.fake.script_non_assistant_run(run_id)
        return _ctx(self.tenant, "run", run_id)

    async def install_assistant_package(self, version: str) -> str:
        digest = "sha256:" + hashlib.sha256(version.encode()).hexdigest()
        self.fake.install_assistant_package(version, digest)
        return digest

    async def end_run(self, conversation_id: str) -> None:
        self.fake.close(conversation_id)

    # --- agents ----------------------------------------------------------------------------

    def _new_agent(self, user_id: str, run_id: str | None = None) -> str:
        agent = new_id("agt")
        self.fake.add_target(self.tenant, agent)
        self._agents[agent] = _Agent(created_by=user_id, created_by_run=run_id)
        return agent

    async def make_agent(self, user: str) -> str:
        agent = self._new_agent(self._user(user))
        self.audit_log.append((agent, "agents.agent.created", "ui"))
        return agent

    async def set_role(self, user: str, role: Role) -> None:
        self.fake.set_role(self.tenant, self._user(user), role)

    async def share(self, agent: str, user: str) -> None:
        self._agents[agent].shared.add(self._user(user))
        # A share is for reading and editing, never publishing (OpenAgenticFramework#634).
        self.fake.script_may_publish(self._user(user), agent, False)

    async def share_publish(self, agent: str, user: str, allowed: bool) -> None:
        if allowed:
            self._agents[agent].shared.add(self._user(user))
        else:
            self._agents[agent].shared.discard(self._user(user))
        self.fake.script_may_publish(self._user(user), agent, allowed)

    def _apply(self, agent: str, fields: Mapping[str, Any]) -> tuple[dict[str, Any], int]:
        """Apply an edit to the fake's draft; the audited ``before`` and the revision after."""
        return self.fake.edit_target(agent, fields)

    async def read_fields(self, agent: str) -> dict[str, Any]:
        return self.fake.target_fields(agent)

    async def forward_call(
        self,
        conversation_id: str,
        operation_id: str,
        *,
        target_id: str | None = None,
        fields: Mapping[str, Any] | None = None,
    ) -> ChangeIn:
        conv = self.fake.conversation(conversation_id)
        request_id = new_id("req")
        if operation_id == "createWorkflow":
            return await self._create_workflow(conversation_id, request_id)
        before: dict[str, Any] | None = None
        after: dict[str, Any] | None = None
        target_kind = "pending_action" if operation_id == "createPendingAction" else "agent"
        if operation_id == "createAgent":
            target_id = self._new_agent(conv.user_id, conv.run_id)
            after = {"name": f"agent {next(_SEQ)}", "revision": self.fake.revision(target_id)}
            self.audit_log.append((target_id, "agents.agent.created", "assistant"))
        assert target_id is not None
        if operation_id == "updateAgentDraft":
            self._agents[target_id].lock_holder = conv.user_id
            before, revision = self._apply(target_id, fields or {})
            after = {**(fields or {}), "revision": revision}
            self.audit_log.append((target_id, "agents.agent.updated", "assistant"))
        elif operation_id == "publishAgent":
            self.fake.publish_target(target_id)
        self.fake.script_audit(
            request_id,
            conv.run_id,
            operation_id,
            before,
            after,
            tenant=self.tenant,
            target_id=target_id,
            target_kind=target_kind,
        )
        return ChangeIn(
            request_id=request_id,
            operation_id=operation_id,
            target_kind=target_kind,
            target_id=target_id,
            revision_after=self.fake.revision(target_id) or 1,
        )

    async def _create_workflow(self, conversation_id: str, request_id: str) -> ChangeIn:
        """``createWorkflow`` by the run through M08 (``workflows.create``). M08 audits it with
        source ``assistant``; the entry M15 reads is scripted for the call actually made, as for
        an agent, with the revision M08 answered."""
        conv = self.fake.conversation(conversation_id)
        name = f"workflow {next(_SEQ)}"
        made = await self.fake.workflow_tool(
            await self.run_context(conversation_id),
            conversation_id,
            "workflows.create",
            name=name,
            graph=_hook_graph(),
        )
        view = made.answer
        assert any(
            e.action == "workflows.workflow.created" and e.target_id == view.id
            for e in self.workflows.audit
            if e.source == "assistant"
        )
        self._workflow_ids.add(view.id)
        self.fake.add_target(self.tenant, view.id, view.revision)
        self.fake.script_audit(
            request_id,
            conv.run_id,
            "createWorkflow",
            None,
            {"name": name, "revision": view.revision},
            tenant=self.tenant,
            target_id=view.id,
            target_kind="workflow",
        )
        return ChangeIn(
            request_id=request_id,
            operation_id="createWorkflow",
            target_kind="workflow",
            target_id=view.id,
            revision_after=view.revision,
        )

    async def person_call(
        self,
        user: str,
        operation_id: str,
        *,
        target_id: str,
        fields: Mapping[str, Any] | None = None,
    ) -> ChangeIn:
        user_id = self._user(user)
        request_id = new_id("req")
        before, revision = self._apply(target_id, fields or {})
        self.fake.script_audit(
            request_id,
            user_id,
            operation_id,
            before,
            {**(fields or {}), "revision": revision},
            tenant=self.tenant,
            target_id=target_id,
            source="ui",
            actor_kind="user",
        )
        return ChangeIn(
            request_id=request_id,
            operation_id=operation_id,
            target_kind="agent",
            target_id=target_id,
            revision_after=revision,
        )

    async def edit_by_person(self, user: str, agent: str, **fields: Any) -> None:
        self._apply(agent, fields)
        self.audit_log.append((agent, "agents.agent.updated", "ui"))

    async def stop_by_person(self, user: str, agent: str) -> None:
        if agent in self._workflow_ids:
            await self.workflows.stop(await self.session(user), agent)
        # The fake's "published" is "has ever been published" (``script_published``), which a stop
        # keeps (OpenAgenticFramework#597).

    async def plant_workflow_test_run(self, wf: str, *, passed: bool = True) -> None:
        tenant = (await self.session("usr_ana")).tenant_id
        self.workflows.plant_test_run(tenant, wf, passed=passed)

    async def publish_by_person(self, user: str, agent: str) -> None:
        if agent in self._workflow_ids:
            person = await self.session(user)
            view = await self.workflows.get_workflow(person, agent)
            self.workflows.plant_test_run(person.tenant_id, agent)
            await self.workflows.publish(person, agent, view.revision)
        self.fake.publish_target(agent)

    async def revision(self, agent: str) -> int | None:
        return self.fake.revision(agent)

    async def reversals(self) -> list[Reversal]:
        return [
            Reversal(
                call=r.call,
                source=r.source,
                on_behalf_of_user_id=r.on_behalf_of_user_id,
                run_id=r.run_id,
                admitted=r.admitted,
            )
            for r in self.fake.reversals
        ]

    async def recorded_allowed_operations(self, conversation_id: str) -> frozenset[str]:
        return self.fake.allowed_operations(conversation_id)

    # --- tools and approvals ---------------------------------------------------------------

    async def _workflow_call(self, conversation_id: str, tool: str, **args: Any) -> ToolOutcome:
        """One workflow tool's M08 call, made by ``FakeAssistant.workflow_tool``."""
        operation = ASSISTANT_TOOLS[tool]
        sent = dict(args)
        if isinstance(args.get("graph"), Mapping):
            args["graph"] = WorkflowGraph.model_validate(args["graph"])
        call = ApiCall(operation, sent)
        try:
            made = await self.fake.workflow_tool(
                await self.run_context(conversation_id), conversation_id, tool, **args
            )
        except ApiError as exc:
            return ToolOutcome(calls=(call,), error_code=exc.code)
        answer = made.answer
        if operation == "startWorkflowTestRun":
            answer = {"run_id": answer[0], "test_snapshot_id": answer[1]}
        return ToolOutcome(calls=(call,), value=_json(answer))

    async def _request_workflow(self, conversation_id: str, tool: str, wf: str) -> ToolOutcome:
        """``workflows.request_*``: ``createPendingAction`` on M09 for the draft as it is now,
        with M08's approval view (R26)."""
        run = await self.run_context(conversation_id)
        revision = (await self.workflows.get_workflow(run, wf)).revision
        with bind_credential(run):
            view = (
                await self.workflows_internal.approval_view(
                    ApprovalViewRequest(
                        workflow_id=wf,
                        revision=revision,
                        operation_id="createPendingAction",
                        confirmed_target=TargetRef(kind="workflow", id=wf),
                    )
                )
            ).view
        confirms = ConfirmedCall(
            operation_id=ASSISTANT_TOOLS[f"{tool}.confirmed"],
            target_kind="workflow",
            target_id=wf,
            revision=revision,
        )
        pending = new_id("pact")
        self.gate.actions[pending] = _Action(
            tenant=self.tenant,
            created_by_run=run.actor.id,
            conversation_id=conversation_id,
            tool=tool,
            confirms=confirms,
            content_hash=view.content_hash,
        )
        body = {
            "kind": "assistant_change",
            "run_id": run.actor.id,
            "confirms": confirms.model_dump(mode="json"),
        }
        return ToolOutcome(calls=(ApiCall(ASSISTANT_TOOLS[tool], body),), pending_action_id=pending)

    async def tool(self, conversation_id: str, tool: str, **args: Any) -> ToolOutcome:
        if tool == "tools.find" or tool in API_TOOLS:
            return await self._api_tool(conversation_id, tool, args)
        if tool in WORKFLOW_TOOLS:
            if ASSISTANT_TOOLS[tool] in M08_OPERATIONS:
                return await self._workflow_call(conversation_id, tool, **args)
            return await self._request_workflow(conversation_id, tool, args["workflow_id"])
        operation = ASSISTANT_TOOLS[tool]
        confirmed = ASSISTANT_TOOLS.get(f"{tool}.confirmed")
        if confirmed is None:
            return ToolOutcome(calls=(ApiCall(operation, dict(args)),))
        agent = args["agent_id"]
        pending = new_id("pact")
        self._pending[pending] = (conversation_id, confirmed, agent)
        body = {
            "kind": "assistant_change",
            "confirms": {
                "operation_id": confirmed,
                "target_kind": "agent",
                "target_id": agent,
                "revision": self.fake.revision(agent),
            },
        }
        return ToolOutcome(calls=(ApiCall(operation, body),), pending_action_id=pending)

    async def approve(self, user: str, pending_action_id: str) -> ToolOutcome:
        api = self._api_actions.get(pending_action_id)
        if api is not None:
            # M9 records the person's answer; the waiting ``apis.request_add`` makes the import.
            self.m05._actions[pending_action_id].approved = True
            api.answered_by_kind = "person"
            wanted = self._api_wanted[pending_action_id]
            return await self._api_import(api.conversation_id, api.slug, wanted, pending_action_id)
        action = self.gate.actions.get(pending_action_id)
        if action is not None:
            # M9 records the person's answer and signals the run, whose waiting tool makes the
            # confirmed M08 call with the action's id.
            action.approved = True
            wf = action.confirms.target_id
            extra: dict[str, Any] = {"input": {}}
            if action.confirms.operation_id == "publishWorkflow":
                extra = {"if_match": action.confirms.revision}
            return await self._workflow_call(
                action.conversation_id,
                f"{action.tool}.confirmed",
                workflow_id=wf,
                approved_action_id=pending_action_id,
                **extra,
            )
        _, confirmed, agent = self._pending.pop(pending_action_id)
        body = {"agent_id": agent, "approved_action_id": pending_action_id}
        return ToolOutcome(calls=(ApiCall(confirmed, body),))

    # --- web APIs (OpenAgenticFramework#598, part B) ---------------------------------------

    async def ship_api_entry(self, entry: ApiCatalogueEntryDetail) -> None:
        if entry.slug in self.m05._catalogue:
            self.m05.reship_catalogue_entry(entry.slug, entry)
        else:
            self.m05.add_catalogue_entry(entry)

    async def import_api_by_person(
        self, user: str, slug: str, operations: list[str], *, connection_id: str | None = None
    ) -> str:
        person = await self.session(user)
        body = CatalogueImportIn(operations=tuple(operations), connection_id=connection_id)
        return await self.m05.import_entry(person, slug, body)

    async def api_connection(self, user: str, slug: str) -> str:
        person = await self.session(user)
        entry = self.m05._catalogue[slug][0]
        info = self.m05.add_connection(
            person, name="for the api", repository="acme/site", kind=entry.connection_kinds[0]
        )
        await self.m05.update_connection(
            person,
            info.connection_id,
            secret_hosts=[*info.secret_hosts, entry.server_host],
            allows_imported_operations=True,
        )
        return info.connection_id

    async def pending_action(self, pending_action_id: str) -> Mapping[str, Any]:
        api = self._api_actions[pending_action_id]
        scripted = self.m05._actions[pending_action_id]
        return {
            "id": pending_action_id,
            "kind": "assistant_change",
            "status": "approved" if scripted.approved else "open",
            "confirms": {
                "operation_id": CATALOGUE_IMPORT_OPERATION_ID,
                "target_kind": CATALOGUE_TARGET_KIND,
                "target_id": api.slug,
                "revision": api.revision,
            },
            "change_diff": api.change_diff,
            "answered_by_kind": api.answered_by_kind,
        }

    async def _api_tool(self, conversation_id: str, tool: str, args: dict[str, Any]) -> ToolOutcome:
        """The web API tools as the box runs them (oaf-box ``tools.py``, ``apis.py``), against
        the fake M05 and, for the request, M9's stand-in here."""
        run = await self.run_context(conversation_id)
        if tool == "tools.find":
            q = args.get("q")
            tools = await self.m05.find_tools(run, ToolQuery(q=q, with_general=True), PageParams())
            listed = await self.m05.list_entries(run, q, PageParams())
            catalogue = [
                {k: entry[k] for k in _ENTRY_FIELDS}
                for entry in (e.model_dump(mode="json") for e in listed.items)
                if entry["enabled"]
                and (entry["addable_public"] or entry["addable_with_connection"])
            ]
            calls = (
                ApiCall("listTools", {"q": q, "with_general": True}),
                ApiCall("listApiCatalogue", {"q": q}),
            )
            return ToolOutcome(calls=calls, value={**_json(tools), "catalogue": catalogue})
        slug = args["slug"]
        if tool == "apis.describe":
            entry = await self.m05.get_entry(run, slug)
            return ToolOutcome(
                calls=(ApiCall("getApiCatalogueEntry", {"slug": slug}),),
                value={"entry": _json(entry)},
            )
        assert tool == "apis.request_add", tool
        wanted: dict[str, Any] = {"operations": list(dict.fromkeys(args["operations"]))}
        wanted.update({k: args[k] for k in ("connection_id", "for_target_id") if k in args})
        action_id = args.get("action_id")
        if action_id is not None:
            read = ApiCall("getPendingAction", {"action_id": action_id})
            if not self.m05._actions[action_id].approved:
                return ToolOutcome(
                    calls=(read,),
                    pending_action_id=action_id,
                    value={"status": "waiting_for_approval", "action_id": action_id},
                )
            done = await self._api_import(conversation_id, slug, wanted, action_id)
            return replace(done, calls=(read, *done.calls))
        return await self._api_request(
            conversation_id, run, slug, args["settings_revision"], wanted
        )

    async def _api_request(
        self,
        conversation_id: str,
        run: TenantContext,
        slug: str,
        revision: int,
        wanted: dict[str, Any],
    ) -> ToolOutcome:
        """Call 1: M9 creates the ``assistant_change`` with M05's ``approval_view`` and answers it
        at creation when a setting does (oaf-orchestrator#167): the workspace's act without
        asking, whatever the targets; or this build's first-build waiver, for a target in
        ``build_waiver.unpublished``, an eligible import and no connection."""
        body = CatalogueImportIn(**wanted)
        view = await self.m05.approval_view(run, slug, revision, body)
        pending = new_id("pact")
        self.m05.script_import_approval(pending, run, slug, body, approved=False)
        answered: str | None = None
        try:
            definition = await self.fake.get_assistant_definition(run, run.actor.id)
        except ApiError:
            definition = None
        if definition is not None:
            waiver = definition.build_waiver
            if definition.act_without_asking is not None or (
                waiver is not None
                and body.for_target_id in waiver.unpublished
                and view.first_build_eligible
                and body.connection_id is None
            ):
                answered = "setting"
                self.m05._actions[pending].approved = True
        self._api_actions[pending] = _ApiAction(
            conversation_id, slug, revision, view.diff, answered_by_kind=answered
        )
        self._api_wanted[pending] = wanted
        sent = {
            "kind": "assistant_change",
            "run_id": run.actor.id,
            "confirms": {
                "operation_id": CATALOGUE_IMPORT_OPERATION_ID,
                "target_kind": CATALOGUE_TARGET_KIND,
                "target_id": slug,
                "revision": revision,
            },
            "catalogue_import": wanted,
        }
        status = "approved" if answered else "waiting_for_approval"
        return ToolOutcome(
            calls=(ApiCall("createPendingAction", sent),),
            pending_action_id=pending,
            value={"status": status, "action_id": pending},
        )

    async def _api_import(
        self, conversation_id: str, slug: str, wanted: dict[str, Any], action_id: str
    ) -> ToolOutcome:
        """The ``.confirmed`` step: ``importApiFromCatalogue`` with ``approved_action_id``."""
        run = await self.run_context(conversation_id)
        sent = {**wanted, "approved_action_id": action_id}
        call = ApiCall(CATALOGUE_IMPORT_OPERATION_ID, sent)
        try:
            opi = await self.m05.import_entry(run, slug, CatalogueImportIn(**sent))
        except ApiError as exc:
            return ToolOutcome(calls=(call,), error_code=exc.code)
        return ToolOutcome(
            calls=(call,), value={"status": "done", "result": {"openapi_import_id": opi}}
        )

    def _edit(self, user_id: str, agent: str, if_match: int, fields: Mapping[str, Any]) -> Outcome:
        row = self._agents[agent]
        if user_id != row.created_by and user_id not in row.shared:
            return Outcome(error_code="agent.not_found")
        if row.lock_holder not in {None, user_id}:
            return Outcome(error_code="agent.locked")
        if if_match != self.fake.revision(agent):
            return Outcome(error_code="agent.stale_draft")
        row.lock_holder = user_id
        self._apply(agent, fields)
        return Outcome()

    async def edit_as_assistant(
        self, conversation_id: str, agent: str, *, if_match: int, **fields: Any
    ) -> Outcome:
        return self._edit(self.fake.conversation(conversation_id).user_id, agent, if_match, fields)

    async def edit_as_user(self, user: str, agent: str, *, if_match: int, **fields: Any) -> Outcome:
        return self._edit(self._user(user), agent, if_match, fields)

    async def events(self) -> list[tuple[str, dict[str, Any]]]:
        return [(t, p) for _, t, p in self.fake.events]

    # --- phase 4: workflows ----------------------------------------------------------------

    async def enable_workflows(self) -> None:
        self.fake.enable_workflows(self.workflows)

    async def read_workflow(self, user: str, workflow_id: str) -> Mapping[str, Any]:
        view = await self.workflows.get_workflow(await self.session(user), workflow_id)
        answer: dict[str, Any] = view.model_dump(mode="json")
        return answer

    async def workflow_run(
        self, workflow_id: str, node_id: str, items: list[dict[str, Any]]
    ) -> str:
        run_id = new_id("run")
        self.gate.runs[run_id] = (self.tenant, workflow_id)
        self.gate.items[(self.tenant, run_id, node_id)] = [dict(i) for i in items]
        return run_id

    # --- REAL_ONLY: never called against this fake -----------------------------------------

    async def approve_as_run(self, conversation_id: str, pending_action_id: str) -> Outcome:
        raise NotImplementedError("REAL_ONLY")

    async def pending_action_state(self, pending_action_id: str) -> str:
        raise NotImplementedError("REAL_ONLY")

    async def publish_as_run(
        self, conversation_id: str, agent: str, *, approved_action_id: str | None = None
    ) -> Outcome:
        raise NotImplementedError("REAL_ONLY")

    async def audit(self, agent: str) -> list[tuple[str, str]]:
        raise NotImplementedError("REAL_ONLY")

    async def conversation_settings_audit(self) -> list[tuple[str, Any, Any, str, str]]:
        return [
            (e.target_id, e.before, e.after, e.actor.id, e.source)
            for e in self.assistant.conversation_settings_audit
            if e.tenant_id == self.tenant
        ]

    async def settings_audit(self) -> list[tuple[Any, Any, str, str]]:
        return [
            (e.before, e.after, e.actor.id, e.source)
            for e in self.assistant.settings_audit
            if e.tenant_id == self.tenant
        ]

    async def settings_history(self) -> list[tuple[str, Any, Any]]:
        return [
            (e.action, e.before, e.after)
            for e in self.assistant.settings_audit
            if e.tenant_id == self.tenant
        ]


@pytest.fixture
def harness() -> FakeAssistantHarness:
    return FakeAssistantHarness()


class TestM15AssistantSuiteOnFake(M15AssistantSuite):
    pass


# ================================================================ the registry


SECTION_7_PHASE_3: frozenset[str] = frozenset(
    {
        "test_status_needs_provider_without_provider",
        "test_status_refuses_model_without_tool_calling",
        "test_conversation_refused_unless_ready",
        "test_messages_get_increasing_sequence_numbers",
        "test_turns_round_trip_tool_calls",
        "test_run_credential_reaches_only_its_own_conversation",
        "test_onboarding_refuses_sixth_question",
        "test_onboarding_skip_is_recorded",
        "test_profile_belongs_to_the_user",
        "test_onboarding_suggestion_is_kept_with_the_profile",
        "test_onboarding_skip_clears_the_suggestion",
        "test_change_is_recorded_with_reversing_call_derived_from_audit",
        "test_record_change_carries_no_box_supplied_reverse",
        "test_record_change_refuses_request_not_made_by_this_run",
        "test_undo_refuses_reverse_outside_reversible_table",
        "test_undo_cannot_answer_a_pending_action",
        "test_undo_never_publishes_connects_or_deletes_outside_its_own_creates",
        "test_undo_only_by_the_conversations_user",
        "test_undo_makes_reverse_under_on_behalf_of_scope_narrowed_to_one_call",
        "test_undo_of_create_refused_once_target_has_a_published_version",
        "test_undo_refused_when_target_changed_since",
        "test_undo_twice_is_refused",
        "test_publish_goes_through_pending_action",
        "test_test_run_goes_through_pending_action",
        "test_assistant_cannot_approve_its_own_pending_action",
        "test_allowed_operations_equal_the_tool_list",
        "test_publish_without_approved_action_is_refused_by_m06",
        "test_assistant_and_its_user_share_the_lock_and_race_on_revision",
        "test_assistant_changes_are_audited_with_source_assistant",
        "test_workflow_modes_unavailable_before_phase_4",
        "test_assistant_errors_have_en_and_es",
    }
)

#: Section 7's names of the definition M9 reads (amended 2026-11-20, glue#377).
SECTION_7_DEFINITION: frozenset[str] = frozenset(
    {
        "test_assistant_definition_admitted_for_its_own_run",
        "test_assistant_definition_refuses_another_run",
        "test_assistant_definition_refuses_a_non_assistant_run",
        # The assistant's tool package (amended 2026-11-20, oaf-orchestrator#6).
        "test_assistant_definition_pins_the_stored_assistant_package",
        "test_assistant_definition_pins_are_fixed_for_the_run",
        "test_assistant_definition_without_a_stored_assistant_package_is_unavailable",
        # Acting without asking (amended 2026-11-27, OpenAgenticFramework#572).
        "test_act_without_asking_is_off_by_default",
        "test_act_without_asking_only_an_admin_session_can_change_it",
        "test_act_without_asking_is_not_an_assistant_operation",
        "test_act_without_asking_change_is_audited",
        "test_assistant_definition_reads_act_without_asking_at_every_call",
        "test_act_without_asking_lapses_when_the_enabling_admin_loses_the_role",
        "test_act_without_asking_targets_are_the_conversations_own",
        "test_act_without_asking_off_after_a_lapse_stays_off",
        # It switches itself off after 24 hours (amended 2026-12-02, OpenAgenticFramework#572).
        "test_act_without_asking_ends_24_hours_after_it_was_turned_on",
        "test_act_without_asking_end_is_audited_once",
        "test_act_without_asking_on_again_while_on_does_not_extend_it",
        "test_act_without_asking_turned_on_after_its_end_starts_a_new_24_hours",
        # A first build, and building without asking (OpenAgenticFramework#591).
        "test_build_waiver_only_in_a_build_conversation",
        "test_build_waiver_unpublished_is_the_conversations_own_never_published_creates",
        "test_build_waiver_lapses_when_the_user_loses_builder",
        "test_build_switch_only_the_conversations_user_in_a_build_mode",
        "test_build_switch_is_not_an_assistant_operation",
        "test_build_switch_change_is_audited",
        "test_build_switch_is_read_at_every_call",
        # Changing without asking (OpenAgenticFramework#634).
        "test_change_switch_carries_a_change_waiver_for_the_conversations_own_target",
        "test_change_switch_only_for_a_user_who_may_publish_the_target",
        "test_change_waiver_lapses_with_the_role_or_the_publish_permission",
        "test_change_switch_change_is_audited",
        "test_change_switch_is_off_in_a_new_change_conversation",
        # Changing an existing agent or workflow (OpenAgenticFramework#597).
        "test_change_conversation_opens_on_a_target_in_any_state",
        "test_undo_of_create_refused_once_ever_published",
    }
)


#: Section 7's phase 4 names (P4S-34), every one written (oaf-kernel#33).
SECTION_7_PHASE_4: frozenset[str] = frozenset(
    {
        "test_builds_workflow_through_public_api",
        "test_checks_expressions_through_preview_endpoint",
        "test_workflow_publish_goes_through_pending_action",
        "test_workflow_test_run_goes_through_pending_action",
        "test_workflow_tools_map_to_allowed_operations",
        "test_undo_of_assistant_created_workflow_refused_once_published",
    }
)


def test_suite_writes_every_phase_3_and_4_name_of_section_7() -> None:
    written = {n for n in dir(M15AssistantSuite) if n.startswith("test_")}
    assert len(SECTION_7_PHASE_3) == 31 and len(SECTION_7_PHASE_4) == 6
    assert written == (
        SECTION_7_PHASE_3
        | SECTION_7_PHASE_4
        | SECTION_7_DEFINITION
        | SECTION_7_WEB_APIS
        | SECTION_7_FIRST_TEST
        | EXTRA_TESTS
    )
    assert not EXTRA_TESTS & SECTION_7_PHASE_3
    assert SUITES["M15AssistantSuite"] is M15AssistantSuite


#: Section 7's web API names (amended 2026-11-27, OpenAgenticFramework#598, *Contract shape*
#: point 9), copied from the contract text. Written since the kernel lists the tools.
SECTION_7_WEB_APIS: frozenset[str] = frozenset(
    {
        "test_tools_find_returns_catalogue_entries_and_general_tools_with_its_matches",
        "test_request_add_creates_one_assistant_change_with_the_import_diff",
        "test_request_add_confirmed_imports_once_and_a_second_use_is_refused",
        "test_request_add_asks_for_no_connection_when_no_chosen_operation_needs_one",
        "test_request_add_is_answered_by_act_without_asking",
        "test_request_add_public_read_only_import_for_an_unpublished_target_is_answered_by_the_first_build_waiver",  # noqa: E501
        "test_request_add_with_a_connection_or_for_a_published_target_keeps_its_card",
        "test_tools_find_offers_the_remaining_operations_of_a_partly_imported_entry",
        "test_assistant_never_calls_create_openapi_import",
    }
)

#: Section 7's names from *Amendments (2026-11-28, OpenAgenticFramework#628)* that this suite
#: writes. The other five are the box's tool behaviour, written in oaf-box's tool tests.
SECTION_7_FIRST_TEST: frozenset[str] = frozenset({"test_build_mode_names_only_the_run_in_scope"})


def test_nothing_is_deferred_and_three_are_real_only() -> None:
    assert DEFERRED == {} and len(SECTION_7_WEB_APIS) == 9
    assert not ALL_DEFERRED.get(m15_assistant.__name__)
    assert deferred_names_present(SUITES, ALL_DEFERRED) == []
    assert ALL_REAL_ONLY["M15AssistantSuite"] == REAL_ONLY_NAMES
    assert REAL_ONLY_NAMES <= SECTION_7_PHASE_3 and len(REAL_ONLY_NAMES) == 3


# ================================================================ the fake's own behaviour


async def _code(awaitable: Any) -> str | None:
    try:
        await awaitable
    except ApiError as exc:
        return exc.code
    return None


async def test_fail_next_raises_a_section_5_code_once(harness: FakeAssistantHarness) -> None:
    ana = await harness.session("usr_ana")
    harness.fake.fail_next("status", "assistant.needs_provider")
    assert await _code(harness.fake.status(ana)) == "assistant.needs_provider"
    assert isinstance(await harness.fake.status(ana), Ready)
    harness.fake.fail_next("undo", "auth.forbidden")
    assert await _code(harness.fake.undo(ana, "ach_x")) == "auth.forbidden"
    with pytest.raises(ValueError, match="not a code"):
        harness.fake.fail_next("status", "agent.locked")


async def test_enable_workflows_opens_the_phase_4_modes(harness: FakeAssistantHarness) -> None:
    ana = await harness.session("usr_ana")
    assert await _code(harness.fake.start_conversation(ana, "build_workflow", None)) == (
        "assistant.mode_unavailable"
    )
    harness.fake.enable_workflows()
    conv = await harness.fake.start_conversation(ana, "build_workflow", None)
    assert conv.mode == "build_workflow"


async def test_script_reply_appends_turns_and_records_changes(
    harness: FakeAssistantHarness,
) -> None:
    ana = await harness.session("usr_ana")
    conv = await harness.fake.start_conversation(ana, "build_agent", None)
    created = await harness.forward_call(conv.id, "createAgent")
    said = [Message(role="assistant", parts=[TextPart(text="Done.")])]
    (change,) = await harness.fake.script_reply(conv.id, said, [created])
    assert change.undoable and change.target_id == created.target_id
    page = await harness.fake.list_turns(ana, conv.id, PageParams())
    assert [t.message for t in page.items] == said


async def test_recording_one_forward_call_twice_is_one_change(
    harness: FakeAssistantHarness,
) -> None:
    ana = await harness.session("usr_ana")
    conv = await harness.fake.start_conversation(ana, "build_agent", None)
    run = await harness.run_context(conv.id)
    created = await harness.forward_call(conv.id, "createAgent")
    first = await harness.fake.record_change(run, conv.id, created)
    again = await harness.fake.record_change(run, conv.id, created)
    assert first.id == again.id
    other = created.model_copy(update={"revision_after": 7})
    assert await _code(harness.fake.record_change(run, conv.id, other)) == (
        "assistant.change_not_recorded"
    )


async def test_a_redacted_before_value_is_not_undoable(harness: FakeAssistantHarness) -> None:
    """The audit redacts a secret-named field, so its ``before`` cannot be written back."""
    ana = await harness.session("usr_ana")
    conv = await harness.fake.start_conversation(ana, "build_agent", None)
    run = await harness.run_context(conv.id)
    agent = (await harness.forward_call(conv.id, "createAgent")).target_id
    first = {"settings": {"token": "planted-a", "temperature": 1}}
    await harness.forward_call(conv.id, "updateAgentDraft", target_id=agent, fields=first)
    second = {"settings": {"token": "planted-b", "temperature": 2}}
    edited = await harness.forward_call(conv.id, "updateAgentDraft", target_id=agent, fields=second)
    change = await harness.fake.record_change(run, conv.id, edited)
    assert change.reversing_call is None and not change.undoable
    # The control: the same two edits without a secret-named key, on another agent, are undoable.
    other = (await harness.forward_call(conv.id, "createAgent")).target_id
    await harness.forward_call(
        conv.id, "updateAgentDraft", target_id=other, fields={"settings": {"temperature": 1}}
    )
    plain = await harness.forward_call(
        conv.id, "updateAgentDraft", target_id=other, fields={"settings": {"temperature": 2}}
    )
    assert (await harness.fake.record_change(run, conv.id, plain)).undoable


async def test_undo_moves_a_superseded_change_to_superseded(
    harness: FakeAssistantHarness,
) -> None:
    ana = await harness.session("usr_ana")
    conv = await harness.fake.start_conversation(ana, "build_agent", None)
    run = await harness.run_context(conv.id)
    created = await harness.forward_call(conv.id, "createAgent")
    change = await harness.fake.record_change(run, conv.id, created)
    harness.fake.bump_revision(created.target_id)
    assert await _code(harness.fake.undo(ana, change.id)) == "assistant.change_superseded"
    assert await _code(harness.fake.undo(ana, change.id)) == "assistant.change_superseded"
    assert harness.fake.undo_contexts == []  # no context was asked for


async def test_save_profile_with_answers_completes_once(harness: FakeAssistantHarness) -> None:
    ana = await harness.session("usr_ana")
    first = await harness.fake.save_profile(ana, OnboardingProfileIn(goals="leads"))
    second = await harness.fake.save_profile(ana, OnboardingProfileIn(goals="more leads"))
    assert first.completed and second.completed and not second.skipped
    completed = [t for _, t, _ in harness.fake.events if t == "assistant.onboarding.completed"]
    assert completed == ["assistant.onboarding.completed"]


async def test_a_question_alone_does_not_complete_onboarding(
    harness: FakeAssistantHarness,
) -> None:
    ana = await harness.session("usr_ana")
    saved = await harness.fake.save_profile(ana, OnboardingProfileIn(question_asked=True))
    assert saved.questions_asked == 1 and not saved.completed


async def test_the_fakes_run_scope_is_the_allowed_operations(
    harness: FakeAssistantHarness,
) -> None:
    ana = await harness.session("usr_ana")
    conv = await harness.fake.start_conversation(ana, "build_agent", None)
    assert harness.fake.allowed_operations(conv.id) == ASSISTANT_ALLOWED_OPERATIONS
    assert "deleteAgent" not in harness.fake.allowed_operations(conv.id)


async def test_a_run_of_another_tenant_finds_nothing(harness: FakeAssistantHarness) -> None:
    ana = await harness.session("usr_ana")
    conv = await harness.fake.start_conversation(ana, "build_agent", None)
    stranger = _ctx("t2", "run", conv.run_id)
    assert await _code(harness.fake.list_turns(stranger, conv.id, PageParams())) == (
        "assistant.conversation_not_found"
    )


async def test_a_call_by_this_run_with_another_source_is_not_recorded(
    harness: FakeAssistantHarness,
) -> None:
    ana = await harness.session("usr_ana")
    conv = await harness.fake.start_conversation(ana, "build_agent", None)
    run = await harness.run_context(conv.id)
    created = await harness.forward_call(conv.id, "createAgent")
    harness.fake.script_audit(
        "req_other_source",
        conv.run_id,
        "createAgent",
        None,
        {"name": "n"},
        tenant=harness.tenant,
        target_id=created.target_id,
        source="ui",
    )
    relabelled = created.model_copy(update={"request_id": "req_other_source"})
    assert await _code(harness.fake.record_change(run, conv.id, relabelled)) == (
        "assistant.change_not_recorded"
    )


async def test_undo_by_anyone_else_is_refused_before_a_context_is_asked_for(
    harness: FakeAssistantHarness,
) -> None:
    """M15 checks the conversation's user itself; M01's undo context is the second check, not
    the only one."""
    ana = await harness.session("usr_ana")
    conv = await harness.fake.start_conversation(ana, "build_agent", None)
    run = await harness.run_context(conv.id)
    change = await harness.fake.record_change(
        run, conv.id, await harness.forward_call(conv.id, "createAgent")
    )
    bo = await harness.session("usr_bo")
    admin = await harness.session("usr_admin", "admin")
    assert await _code(harness.fake.undo(bo, change.id)) == "assistant.change_not_found"
    assert await _code(harness.fake.undo(admin, change.id)) == "auth.forbidden"
    assert harness.fake.undo_contexts == []


async def test_the_undo_context_admits_its_one_operation_on_its_one_target_once(
    harness: FakeAssistantHarness,
) -> None:
    ana = await harness.session("usr_ana")
    conv = await harness.fake.start_conversation(ana, "build_agent", None)
    run = await harness.run_context(conv.id)
    created = await harness.forward_call(conv.id, "createAgent")
    change = await harness.fake.record_change(run, conv.id, created)
    await harness.fake.undo(ana, change.id)
    (context,) = harness.fake.undo_contexts
    rev = created.revision_after
    assert context.used and not context.admits("deleteAgent", created.target_id, {}, rev)
    fresh = replace(context, used=False)
    assert fresh.admits("deleteAgent", created.target_id, {}, rev)
    assert not fresh.admits("updateAgentDraft", created.target_id, {}, rev)
    assert not fresh.admits("deleteAgent", "agt_0000000000000000000000000000000e", {}, rev)
    assert context.context.source == "assistant"
    assert context.on_behalf_of_user_id == ana.actor.id


async def test_an_update_that_changed_a_redacted_field_is_not_undoable(
    harness: FakeAssistantHarness,
) -> None:
    """The secret changed, but the audit reads the marker on both sides: no partial undo."""
    ana = await harness.session("usr_ana")
    conv = await harness.fake.start_conversation(ana, "build_agent", None)
    run = await harness.run_context(conv.id)
    agent = (await harness.forward_call(conv.id, "createAgent")).target_id
    first = {"prompt": "a", "api_key": "planted-a"}
    await harness.forward_call(conv.id, "updateAgentDraft", target_id=agent, fields=first)
    second = {"prompt": "b", "api_key": "planted-b"}
    edited = await harness.forward_call(conv.id, "updateAgentDraft", target_id=agent, fields=second)
    change = await harness.fake.record_change(run, conv.id, edited)
    assert change.reversing_call is None and not change.undoable


async def test_the_undo_context_admits_only_the_exact_reversing_call(
    harness: FakeAssistantHarness,
) -> None:
    """Bound to the call's body digest and ``If-Match``: a different field value, an extra field
    or another revision under the same context is refused."""
    ana = await harness.session("usr_ana")
    conv = await harness.fake.start_conversation(ana, "build_agent", None)
    run = await harness.run_context(conv.id)
    agent = (await harness.forward_call(conv.id, "createAgent")).target_id
    await harness.forward_call(conv.id, "updateAgentDraft", target_id=agent, fields={"prompt": "a"})
    edited = await harness.forward_call(
        conv.id, "updateAgentDraft", target_id=agent, fields={"prompt": "b"}
    )
    change = await harness.fake.record_change(run, conv.id, edited)
    await harness.fake.undo(ana, change.id)
    context = replace(harness.fake.undo_contexts[-1], used=False)
    rev = edited.revision_after
    assert context.admits("updateAgentDraft", agent, {"prompt": "a"}, rev)
    assert not context.admits("updateAgentDraft", agent, {"prompt": "planted"}, rev)
    assert not context.admits("updateAgentDraft", agent, {"prompt": "a", "name": "x"}, rev)
    assert not context.admits("updateAgentDraft", agent, {}, rev)
    assert not context.admits("updateAgentDraft", agent, {"prompt": "a"}, rev + 1)


async def test_a_workflow_tool_needs_phase_4_and_the_conversations_own_run(
    harness: FakeAssistantHarness,
) -> None:
    ana = await harness.session("usr_ana")
    conv = await harness.fake.start_conversation(ana, "build_agent", None)
    run = await harness.run_context(conv.id)
    assert await _code(harness.fake.workflow_tool(run, conv.id, "node_kinds.list")) == (
        "assistant.mode_unavailable"
    )
    await harness.enable_workflows()
    other = await harness.fake.start_conversation(ana, "build_workflow", None)
    # Another conversation's run, and the person's own session, are refused before M08 is called.
    assert await _code(harness.fake.workflow_tool(run, other.id, "node_kinds.list")) == (
        "assistant.conversation_not_found"
    )
    assert await _code(harness.fake.workflow_tool(ana, other.id, "node_kinds.list")) == (
        "auth.credential_kind_not_accepted"
    )
    assert harness.fake.workflow_calls == [] and harness.workflows.calls == []
    # M09's request tools are not M08 calls; nor is an agent tool a workflow tool.
    own = await harness.run_context(other.id)
    for tool in ("workflows.request_publish", "workflows.request_test_run.status", "agents.get"):
        with pytest.raises(ValueError):
            await harness.fake.workflow_tool(own, other.id, tool, workflow_id="wf_planted")
    listed = await harness.fake.workflow_tool(own, other.id, "node_kinds.list")
    assert listed.operation_id == "listNodeKinds" and listed.answer
    harness.fake.close(other.id)
    assert await _code(harness.fake.workflow_tool(own, other.id, "node_kinds.list")) == (
        "assistant.conversation_closed"
    )


async def test_recipes_find_answers_the_kernels_recipe_search(
    harness: FakeAssistantHarness,
) -> None:
    """OpenAgenticFramework#743: ``recipes.find`` wraps ``listRecipes`` and answers the kernel's
    search, best first, with the index of every recipe."""
    ana = await harness.session("usr_ana")
    await harness.enable_workflows()
    conv = await harness.fake.start_conversation(ana, "build_workflow", None)
    run = await harness.run_context(conv.id)
    found = await harness.fake.workflow_tool(
        run, conv.id, "recipes.find", q="read an RSS feed in a workflow", limit=2
    )
    assert found.operation_id == "listRecipes"
    assert found.body == {"q": "read an RSS feed in a workflow", "limit": 2}
    assert found.answer.items[0].slug == "read-a-feed" and len(found.answer.items) <= 2
    assert [e.slug for e in found.answer.index] == [r.slug for r in RECIPES_V1]
    assert "listRecipes" in ASSISTANT_ALLOWED_OPERATIONS


@pytest.mark.parametrize(
    ("args", "field"),
    [
        ({}, "q"),
        ({"q": None}, "q"),
        ({"q": 7}, "q"),
        ({"q": "feed", "limit": 1.5}, "limit"),
        ({"q": "feed", "limit": "bad"}, "limit"),
        ({"q": "feed", "limit": True}, "limit"),
        ({"q": "", "limit": 2}, "q"),
        ({"q": "feed", "limit": 0}, "limit"),
        ({"q": "feed", "limit": 11}, "limit"),
    ],
)
async def test_recipes_find_validates_its_input_before_use(
    harness: FakeAssistantHarness, args: dict[str, object], field: str
) -> None:
    """OpenAgenticFramework#743: a missing or wrong-typed ``q`` or ``limit`` is
    ``request.validation`` naming the field, never coerced into a search (``str(None)`` would
    search for "None", ``int(1.5)`` answer one recipe)."""
    ana = await harness.session("usr_ana")
    await harness.enable_workflows()
    conv = await harness.fake.start_conversation(ana, "build_workflow", None)
    run = await harness.run_context(conv.id)
    with pytest.raises(ApiError) as refused:
        await harness.fake.workflow_tool(run, conv.id, "recipes.find", **args)
    assert (refused.value.code, (refused.value.details or {}).get("field")) == (
        "request.validation",
        field,
    )
    assert harness.fake.workflow_calls == []


def test_a_stored_copy_may_lack_the_recipe_search_or_the_step_update() -> None:
    """OpenAgenticFramework#743: an install whose box carries an older ``oaf/assistant`` keeps
    starting conversations. ``recipes.find`` arrived in 0.6.0 and ``workflows.update_node`` in
    0.21.8; either may be absent from a stored copy's manifest, and nothing else may be."""
    from oaf_kernel.contracts.m15_assistant import OPTIONAL_PACKAGE_TOOLS

    assert OPTIONAL_PACKAGE_TOOLS == frozenset({"recipes.find", "workflows.update_node"})
    assert OPTIONAL_PACKAGE_TOOLS <= ASSISTANT_PACKAGE_TOOLS


async def test_a_workflow_tool_acts_with_the_users_permissions(
    harness: FakeAssistantHarness,
) -> None:
    """M08 reads the run's on-behalf-of scope: the workflow is the user's, and the user's role is
    the ceiling (a viewer's assistant cannot create one)."""
    await harness.enable_workflows()
    viewer = await harness.session("usr_vi", "viewer")
    harness.workflows.set_role(viewer.actor.id, "viewer")
    conv = await harness.fake.start_conversation(viewer, "build_workflow", None)
    refused = await harness.tool(conv.id, "workflows.create", name="n", graph=None)
    assert refused.error_code == "auth.forbidden"


# ======================================================= the definition M9 reads (glue#377)


def test_the_internal_fake_serves_every_declared_operation() -> None:
    """``FakeAssistantInternal`` has a method for each operation, so ``mount_internal`` takes it."""
    for op in declared_operations(AssistantInternalV1):
        assert callable(getattr(FakeAssistantInternal, op.name, None)), op.name


async def test_the_internal_fake_answers_the_bound_run_only(harness: FakeAssistantHarness) -> None:
    """Over the listener the run is the bound credential's: another run's id is refused."""
    served = FakeAssistantInternal(harness.fake)
    await harness.install_assistant_package("1.0.0")
    ana = await harness.session("usr_ana")
    mine = await harness.fake.start_conversation(ana, "build_agent", None)
    theirs = await harness.fake.start_conversation(ana, "build_agent", None)
    run = await harness.run_context(mine.id)
    with pytest.raises(RuntimeError):  # unbound is a programming error, never an anonymous call
        await served.get_assistant_definition(GetAssistantDefinitionRequest(run_id=mine.run_id))
    with bind_credential(run):
        got = await served.get_assistant_definition(
            GetAssistantDefinitionRequest(run_id=mine.run_id)
        )
        assert got.definition.memory_binding.conversation_id == mine.id
        refused = served.get_assistant_definition(
            GetAssistantDefinitionRequest(run_id=theirs.run_id)
        )
        assert await _code(refused) == "auth.forbidden"


async def test_the_definition_names_the_workflow_tools_from_phase_4(
    harness: FakeAssistantHarness,
) -> None:
    await harness.install_assistant_package("1.0.0")
    ana = await harness.session("usr_ana")
    before = await harness.fake.start_conversation(ana, "build_agent", None)
    run = await harness.run_context(before.id)
    phase_3 = await harness.fake.get_assistant_definition(run, before.run_id)
    assert not set(phase_3.platform_tools) & set(WORKFLOW_TOOLS)
    await harness.enable_workflows()
    # The running conversation keeps the tools it started with; the next run gets phase 4's.
    kept = await harness.fake.get_assistant_definition(run, before.run_id)
    assert kept == phase_3
    after = await harness.fake.start_conversation(ana, "build_workflow", None)
    after_run = await harness.run_context(after.id)
    phase_4 = await harness.fake.get_assistant_definition(after_run, after.run_id)
    assert phase_4.platform_tools == ASSISTANT_TOOLS
    # The phase 4 run pins its workflow tools too; the phase 3 run kept its own pins.
    assert {pin.tool_id for pin in phase_4.tool_pins} >= PHASE_4_TOOLS
    assert not {pin.tool_id for pin in kept.tool_pins} & set(WORKFLOW_TOOLS)


_DIGEST = "sha256:" + "a" * 64


def _pin(tool: str = "agents.get", **update: Any) -> dict[str, Any]:
    pin: dict[str, Any] = {
        "package": "oaf/assistant",
        "package_version": "1.0.0",
        "tool_id": tool,
        "schema_version": 1,
        "identity_digest": _DIGEST,
    }
    pin.update(update)
    return pin


def _definition(**update: Any) -> dict[str, Any]:
    body: dict[str, Any] = {
        "prompt": "p",
        "platform_tools": {"agents.get": "getAgent", "agents.get.version": "getAgentVersion"},
        "tool_pins": [_pin()],
        "memory_binding": {"kind": "assistant_conversation", "conversation_id": "asc_1"},
        "limits": {},
        "provider_ref": {"provider_id": "prv_1", "model_name": "m"},
    }
    body.update(update)
    return body


@pytest.mark.parametrize(
    "update",
    [
        # A tool outside section 3, and a section 3 tool wrapping another operation.
        {"platform_tools": {"connections.create": "createConnection"}},
        {"platform_tools": {"agents.get": "deleteAgent"}},
        {"platform_tools": {}},
        # A binding that is not the conversation's turns.
        {"memory_binding": {"kind": "agent_thread", "thread_id": "thr_1"}},
        {"memory_binding": {"kind": "none"}},
        # A key never travels: the provider reference has no field for one.
        {"provider_ref": {"provider_id": "prv_1", "model_name": "m", "api_key": "sk-planted"}},
        {"prompt": ""},
        # Tool pins (oaf-orchestrator#6): none; another package; a built-in pin with no package;
        # no version or digest; a malformed digest; two copies; a tool pinned twice; a step
        # pinned; a tool of platform_tools left unpinned; a pin for a tool the run does not have.
        {"tool_pins": []},
        {"tool_pins": [_pin(package="acme/echo")]},
        {"tool_pins": [_pin(package=None, package_version=None, identity_digest=None)]},
        {"tool_pins": [_pin(package_version=None)]},
        {"tool_pins": [_pin(identity_digest=None)]},
        {"tool_pins": [_pin(identity_digest="a" * 64)]},
        {
            "platform_tools": {"agents.get": "getAgent", "agents.list": "listAgents"},
            "tool_pins": [_pin(), _pin("agents.list", package_version="1.1.0")],
        },
        {
            "platform_tools": {"agents.get": "getAgent", "agents.list": "listAgents"},
            "tool_pins": [_pin(), _pin("agents.list", identity_digest="sha256:" + "b" * 64)],
        },
        {"tool_pins": [_pin(), _pin()]},
        {"tool_pins": [_pin(), _pin("agents.get.version")]},
        {"platform_tools": {"agents.get": "getAgent", "agents.list": "listAgents"}},
        {"tool_pins": [_pin(), _pin("agents.list")]},
    ],
)
def test_an_assistant_definition_holds_only_section_3_and_its_binding(
    update: dict[str, Any],
) -> None:
    AssistantDefinition.model_validate(_definition())
    with pytest.raises(ValidationError):
        AssistantDefinition.model_validate(_definition(**update))


async def test_a_run_id_the_fake_never_started_is_forbidden_even_to_its_own_credential(
    harness: FakeAssistantHarness,
) -> None:
    """Section 6: a run id the fake never started is ``auth.forbidden``, the code another run's
    credential gets, never ``assistant.not_assistant_run`` unless scripted as another kind."""
    ghost = _ctx(harness.tenant, "run", new_id("run"))
    assert await _code(harness.fake.get_assistant_definition(ghost, ghost.actor.id)) == (
        "auth.forbidden"
    )


# ``tool_settings`` (OpenAgenticFramework#456). A draft is not live, so the tools that only touch
# one carry ``approval_off``. These assert the things that make that safe rather than merely
# smaller: the field defaults to every tool gated, a setting cannot name a tool the definition does
# not pin, publication keeps its approval, and the injection guard stays on.


def test_an_absent_setting_map_is_every_tool_gated() -> None:
    """What the field meant before it existed, which the whole rollout rests on.

    oaf-orchestrator reads it before oaf-api sets it, and must behave exactly as it does today
    while the map is empty.
    """
    assert AssistantDefinition.model_validate(_definition()).tool_settings == {}


def test_a_setting_for_a_tool_the_definition_does_not_pin_is_refused() -> None:
    """A tool id matching no pin never reaches the gate, so it reads as applied and does nothing.

    A misspelling is the ordinary way to produce one, and the spelling below is a plausible slip
    for a real tool.
    """
    with pytest.raises(ValidationError, match="does not pin"):
        AssistantDefinition.model_validate(
            _definition(tool_settings={"agents.update_drafts": {"approval_off": True}})
        )


def test_a_setting_on_a_pinned_tool_is_kept() -> None:
    """The negative control for the test above: the same shape, on a tool that IS pinned, is
    accepted and arrives with both fields as written."""
    definition = AssistantDefinition.model_validate(
        _definition(
            platform_tools={"agents.update_draft": "updateAgentDraft"},
            tool_pins=[_pin("agents.update_draft")],
            tool_settings={"agents.update_draft": {"approval_off": True}},
        )
    )
    assert definition.tool_settings["agents.update_draft"].approval_off is True
    # A setting naming only ``approval_off`` leaves ``safe_after_untrusted`` at its default, off.
    # The contract serves both since 2026-11-27 (#571); this asserts the default, nothing more.
    assert definition.tool_settings["agents.update_draft"].safe_after_untrusted is False


@pytest.mark.parametrize("tool_id", sorted(ASSISTANT_REQUEST_TOOLS))
def test_a_request_tool_may_carry_approval_off(tool_id: str) -> None:
    """OpenAgenticFramework#529: the person approves a publication on its ``assistant_change``
    card, which M06 and M08 require from a run whatever the gate decides, so ``approval_off`` on
    the publish tools removes only the per-call prompts in front of that card (three approvals for
    one publish, measured)."""
    definition = AssistantDefinition.model_validate(
        _definition(
            platform_tools={tool_id: "createPendingAction"},
            tool_pins=[_pin(tool_id)],
            tool_settings={tool_id: {"approval_off": True}},
        )
    )
    setting = definition.tool_settings[tool_id]
    assert (setting.approval_off, setting.safe_after_untrusted) == (True, False)


def test_a_setting_on_an_ordinary_non_draft_tool_is_refused() -> None:
    """The refusal is about the set: a tool outside it carries no setting at all."""
    with pytest.raises(ValidationError, match="only the tools of ASSISTANT_DRAFT_TOOLS"):
        AssistantDefinition.model_validate(
            _definition(tool_settings={"agents.get": {"approval_off": True}})
        )


def test_the_type_admits_safe_after_untrusted_on_a_draft_tool() -> None:
    """Accepted since 2026-11-23 (OpenAgenticFramework#456), and refused before it.

    **Named for what it tests.** This asserts what the *type* admits and nothing else: it starts no
    run, marks no input untrusted and never asks M9 whether a call is gated. The behaviour that
    follows from the pair -- that such a call is not gated again after outside content -- is M9's
    formula and is tested where that formula lives. An earlier name claimed the behaviour.

    M9 asks ``(not approval_off) or (untrusted_input_seen and not safe_after_untrusted)``, so this
    combination is never gated again -- including after the run has read a web page, with the
    agent's prompt and guidelines inside the draft. The type refused it for that reason, and the
    reason has moved rather than gone: what a person approves at **publication** is bound by
    ``content_hash`` to the revision their ``approval_view`` was read at, so an edit made after the
    approval cannot ride it.

    The half that is still open is deliberately not asserted here, because no behaviour of this
    type covers it: a draft edited **before** the person answers is approved unseen, since nothing
    populates ``change_diff`` (OpenAgenticFramework#457). A test cannot hold that; the comment on
    ``ASSISTANT_DRAFT_TOOLS`` says it instead.
    """
    definition = AssistantDefinition.model_validate(
        _definition(
            platform_tools={"agents.update_draft": "updateAgentDraft"},
            tool_pins=[_pin("agents.update_draft")],
            tool_settings={
                "agents.update_draft": {"approval_off": True, "safe_after_untrusted": True}
            },
        )
    )
    setting = definition.tool_settings["agents.update_draft"]
    assert (setting.approval_off, setting.safe_after_untrusted) == (True, True)


@pytest.mark.parametrize("tool_id", sorted(ASSISTANT_REQUEST_TOOLS))
def test_a_request_tool_may_carry_safe_after_untrusted(tool_id: str) -> None:
    """OpenAgenticFramework#548: after outside content the card is still the decision (call 1
    creates it, call 2 carries out only what was approved), so the request tools may carry both.
    Refused before 2026-11-27, which left a workflow build that read its test run with four
    prompts for two decisions."""
    definition = AssistantDefinition.model_validate(
        _definition(
            platform_tools={tool_id: "createPendingAction"},
            tool_pins=[_pin(tool_id)],
            tool_settings={tool_id: {"approval_off": True, "safe_after_untrusted": True}},
        )
    )
    setting = definition.tool_settings[tool_id]
    assert (setting.approval_off, setting.safe_after_untrusted) == (True, True)


def test_an_empty_map_still_travels_on_the_wire() -> None:
    """Why the rollout order is strict, written as a test because the comment was wrong.

    An empty map means "every tool gated" to a reader that knows the field -- but it is still
    serialised, and ``AssistantDefinition`` is ``extra="forbid"``, so a reader on an older kernel
    refuses the payload outright. There is no window in which a new server may answer an old
    reader, not even with no settings at all.
    """
    definition = AssistantDefinition.model_validate(_definition())
    assert definition.tool_settings == {}
    assert "tool_settings" in json.loads(definition.model_dump_json())


def test_the_settings_tools_are_the_draft_tools_and_the_publish_tools() -> None:
    """The list asserted rather than left to the absence of an entry: a list that silently grew
    to include creating or test runs is what this catches. Publishing is on it since
    OpenAgenticFramework#529, for ``approval_off`` only (the type refuses
    ``safe_after_untrusted`` there)."""
    assert ASSISTANT_REQUEST_TOOLS == {
        "agents.request_publish",
        "agents.request_test_run",
        "workflows.request_publish",
        "workflows.request_test_run",
        "apis.request_add",
        "workflows.request_triggers",
    }
    assert ASSISTANT_REQUEST_TOOLS <= ASSISTANT_DRAFT_TOOLS
    for tool_id in ("agents.create", "workflows.create"):
        assert tool_id not in ASSISTANT_DRAFT_TOOLS, tool_id
    assert ASSISTANT_DRAFT_TOOLS == {
        "workflows.update_node",
        "agents.update_draft",
        "agents.add_tool",
        "agents.remove_tool",
        "agents.lock",
        "workflows.add_node",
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
        "apis.request_add",
        "workflows.request_triggers",
    }


def test_the_turn_budget_counts_draft_edits_and_test_run_requests() -> None:
    """OpenAgenticFramework#637: the numbers, and every counted edit is a draft edit wrapping
    ``updateAgentDraft`` or ``updateWorkflowDraft`` (no lock, no request, no create), every
    pinned tool wrapping those two is counted, and the test-run tools are the two request
    tools that start one."""
    assert (TURN_DRAFT_EDIT_BUDGET, TURN_TEST_RUN_BUDGET) == (8, 3)
    edits = {"updateAgentDraft", "updateWorkflowDraft"}
    counted = {t for t in ASSISTANT_DRAFT_TOOLS if ASSISTANT_TOOLS[t] in edits}
    assert counted == TURN_DRAFT_EDIT_TOOLS
    assert TURN_TEST_RUN_TOOLS == {"agents.request_test_run", "workflows.request_test_run"}
    assert TURN_TEST_RUN_TOOLS <= ASSISTANT_REQUEST_TOOLS


#: The operations that only touch a draft (an edit of its content, or its edit lock) or the
#: calling person's own onboarding profile (oaf-api#600), which nobody else reads.
_DRAFT_OPERATIONS = frozenset(
    {
        "updateAgentDraft",
        "acquireAgentLock",
        "updateWorkflowDraft",
        "acquireWorkflowLock",
        "saveOnboardingProfile",
    }
)


def test_the_draft_tools_are_exactly_the_pinned_tools_that_only_touch_a_draft() -> None:
    """Both directions, read from the operation each tool wraps rather than from its name.

    *Every draft tool only touches a draft:* a tool here wrapping any other operation (a create, a
    pending action, a publish) would be exempted without being a draft edit. *Every pinned tool
    that only touches a draft is here:* OpenAgenticFramework#508 was the workflow half of this
    being missing -- the assistant asked a person 46 times to build three workflow drafts, after
    the agent half had stopped asking.
    """
    for tool_id in ASSISTANT_DRAFT_TOOLS - ASSISTANT_REQUEST_TOOLS:
        assert ASSISTANT_TOOLS[tool_id] in _DRAFT_OPERATIONS, tool_id
    only_draft = {
        tool_id
        for tool_id in ASSISTANT_PACKAGE_TOOLS
        if ASSISTANT_TOOLS[tool_id] in _DRAFT_OPERATIONS
    }
    assert only_draft == ASSISTANT_DRAFT_TOOLS - ASSISTANT_REQUEST_TOOLS


@pytest.mark.parametrize(
    ("tool_id", "operation_id"),
    [
        ("workflows.create", "createWorkflow"),
        ("agents.create", "createAgent"),
    ],
)
def test_a_setting_on_a_tool_that_creates_is_refused(tool_id: str, operation_id: str) -> None:
    """A new workflow or agent keeps its per-call approval (the request tools do not since
    OpenAgenticFramework#529: their approval is the change card)."""
    with pytest.raises(ValidationError, match="only the tools of ASSISTANT_DRAFT_TOOLS"):
        AssistantDefinition.model_validate(
            _definition(
                platform_tools={tool_id: operation_id},
                tool_pins=[_pin(tool_id)],
                tool_settings={tool_id: {"approval_off": True}},
            )
        )


def test_a_setting_on_a_workflow_draft_tool_is_kept() -> None:
    """The negative control for the refusal above, on a workflow draft tool."""
    definition = AssistantDefinition.model_validate(
        _definition(
            platform_tools={"workflows.add_node": "updateWorkflowDraft"},
            tool_pins=[_pin("workflows.add_node")],
            tool_settings={"workflows.add_node": {"approval_off": True}},
        )
    )
    setting = definition.tool_settings["workflows.add_node"]
    assert (setting.approval_off, setting.safe_after_untrusted) == (True, False)


async def test_the_fake_turns_approval_off_for_draft_tools_only(
    harness: FakeAssistantHarness,
) -> None:
    """What a consumer testing against the fake sees, and the injection guard inside it.

    M9 asks ``(not approval_off) or (untrusted_input_seen and not safe_after_untrusted)``, so a
    draft tool carrying both would never be gated again -- including after the run has read a web
    page, and a draft holds the agent's ``prompt`` and ``guidelines``. So ``approval_off`` is set
    and ``safe_after_untrusted`` is not.
    """
    await harness.install_assistant_package("1.0.0")
    ana = await harness.session("usr_ana")
    conversation = await harness.fake.start_conversation(ana, "build_agent", None)
    run = await harness.run_context(conversation.id)
    with bind_credential(run):
        definition = await harness.fake.get_assistant_definition(run, conversation.run_id)
    pinned = {pin.tool_id for pin in definition.tool_pins}
    assert set(definition.tool_settings) == ASSISTANT_DRAFT_TOOLS & pinned
    assert definition.tool_settings, "the draft tools are pinned on this conversation"
    for tool_id, setting in definition.tool_settings.items():
        assert setting.approval_off is True, tool_id
        # Every tool of the set carries safe_after_untrusted (#548, #571).
        assert setting.safe_after_untrusted is True, tool_id


async def test_the_fake_turns_approval_off_for_workflow_draft_tools_only(
    harness: FakeAssistantHarness,
) -> None:
    """The same on a workflow conversation (OpenAgenticFramework#508): the seven workflow draft
    tools and ``workflows.request_publish`` (OpenAgenticFramework#529) carry ``approval_off`` and
    not ``safe_after_untrusted``; ``workflows.request_test_run`` too (#529); creating carries
    nothing."""
    await harness.install_assistant_package("1.0.0")
    await harness.enable_workflows()
    ana = await harness.session("usr_ana")
    conversation = await harness.fake.start_conversation(ana, "build_workflow", None)
    run = await harness.run_context(conversation.id)
    with bind_credential(run):
        definition = await harness.fake.get_assistant_definition(run, conversation.run_id)
    workflow_settings = {t for t in definition.tool_settings if t.startswith("workflows.")}
    assert workflow_settings == {
        "workflows.add_node",
        "workflows.update_node",
        "workflows.remove_node",
        "workflows.connect_nodes",
        "workflows.disconnect",
        "workflows.set_mapping",
        "workflows.lock",
        "workflows.request_publish",
        "workflows.request_test_run",
        "workflows.request_triggers",
    }
    for tool_id in workflow_settings:
        setting = definition.tool_settings[tool_id]
        expected = (True, True)
        assert (setting.approval_off, setting.safe_after_untrusted) == expected, tool_id
    pinned = {pin.tool_id for pin in definition.tool_pins}
    for tool_id in ("workflows.create",):
        assert tool_id in pinned, tool_id
        assert tool_id not in definition.tool_settings, tool_id


def test_a_setting_on_an_onboarding_tool_is_kept() -> None:
    """oaf-api#600: the wizard has no approve button, so ``onboarding.ask`` gated per call left a
    new person's first conversation waiting on an approval nobody could give. Asking a question
    and saving the person's own profile change nothing anyone else sees."""
    for tool_id in ("onboarding.ask", "onboarding.save_profile"):
        definition = AssistantDefinition.model_validate(
            _definition(
                platform_tools={tool_id: "saveOnboardingProfile"},
                tool_pins=[_pin(tool_id)],
                tool_settings={tool_id: {"approval_off": True}},
            )
        )
        setting = definition.tool_settings[tool_id]
        assert (setting.approval_off, setting.safe_after_untrusted) == (True, False), tool_id


async def test_the_fake_turns_approval_off_for_the_onboarding_tools(
    harness: FakeAssistantHarness,
) -> None:
    """The same on an onboarding conversation: both onboarding tools carry ``approval_off`` and
    ``safe_after_untrusted`` (#571); creating still carries nothing."""
    await harness.install_assistant_package("1.0.0")
    ana = await harness.session("usr_ana")
    conversation = await harness.fake.start_conversation(ana, "onboarding", None)
    run = await harness.run_context(conversation.id)
    with bind_credential(run):
        definition = await harness.fake.get_assistant_definition(run, conversation.run_id)
    for tool_id in ("onboarding.ask", "onboarding.save_profile"):
        setting = definition.tool_settings[tool_id]
        assert (setting.approval_off, setting.safe_after_untrusted) == (True, True), tool_id
    assert "agents.create" not in definition.tool_settings


def test_onboarding_suggestion_refuses_a_wrong_shape() -> None:
    """Amended 2026-11-27, OpenAgenticFramework#569: a wrong kind, a blank or too long field, or an
    unknown field is ``request.validation`` at the boundary, so the save writes nothing."""
    from pydantic import ValidationError

    from oaf_kernel.contracts.m15_assistant import OnboardingProfileIn, OnboardingSuggestion

    ok = {"kind": "agent", "title": "Lead finder", "request": "Find leads."}
    assert OnboardingSuggestion(**ok).kind == "agent"
    for wrong in (
        {**ok, "kind": "app"},
        {**ok, "title": ""},
        {**ok, "title": "   "},
        {**ok, "request": "\n"},
        {**ok, "title": "x" * 121},
        {**ok, "request": "x" * 2001},
        {**ok, "extra": 1},
    ):
        with pytest.raises(ValidationError):
            OnboardingProfileIn.model_validate({"suggestion": wrong})
    assert OnboardingSuggestion(**{**ok, "title": "x" * 120, "request": "x" * 2000})


def test_a_waiver_naming_an_unpublished_target_outside_created_is_refused() -> None:
    """``BuildWaiver.unpublished`` is a part of ``created`` (OpenAgenticFramework#591): a waiver
    naming a never-published target the conversation did not create describes no build."""
    BuildWaiver(owner="usr_a", created=["agt_1", "agt_2"], unpublished=["agt_1"])  # the control
    with pytest.raises(ValueError, match="outside created"):
        BuildWaiver(owner="usr_a", created=["agt_1"], unpublished=["agt_1", "agt_9"])
    with pytest.raises(ValueError, match="outside created"):
        BuildWaiver(owner="usr_a", unpublished=["agt_9"])


def test_a_change_waiver_names_one_target_of_its_own_kind() -> None:
    """``ChangeWaiver`` (OpenAgenticFramework#634): an agent waiver names an ``agt_`` id and a
    workflow waiver a ``wf_`` id, its owner is a user, and it exists only while the switch is on,
    so an agent operation can never be waived for a workflow id."""
    at = datetime(2026, 11, 28, tzinfo=UTC)
    ChangeWaiver(owner="usr_a", target_kind="agent", target_id="agt_1", without_asking_at=at)
    ChangeWaiver(owner="usr_a", target_kind="workflow", target_id="wf_1", without_asking_at=at)
    for wrong in (
        {"owner": "usr_a", "target_kind": "agent", "target_id": "wf_1", "without_asking_at": at},
        {
            "owner": "usr_a",
            "target_kind": "workflow",
            "target_id": "agt_1",
            "without_asking_at": at,
        },  # noqa: E501
        {"owner": "run_a", "target_kind": "agent", "target_id": "agt_1", "without_asking_at": at},
        {"owner": "usr_a", "target_kind": "agent", "target_id": "agt_1", "without_asking_at": None},
        {"owner": "usr_a", "target_kind": "agent", "target_id": "agt_1"},
    ):
        with pytest.raises(ValidationError):
            ChangeWaiver.model_validate(wrong)


# ================================================== web API tools (OpenAgenticFramework#598)


def test_web_api_tools_wrap_the_operations_the_contract_names() -> None:
    """The table of section 3's *Web APIs* rows, copied from the contract text."""
    assert API_TOOLS == {
        "tools.find.catalogue": "listApiCatalogue",
        "apis.describe": "getApiCatalogueEntry",
        "apis.request_add": "createPendingAction",
        "apis.request_add.status": "getPendingAction",
        "apis.request_add.confirmed": "importApiFromCatalogue",
    }
    assert API_TOOLS["apis.request_add.confirmed"] == CATALOGUE_IMPORT_OPERATION_ID
    assert ASSISTANT_TOOLS["tools.find"] == "listTools"
    assert set(API_TOOLS) == API_PACKAGE_TOOLS | API_TOOL_STEPS
    assert not API_PACKAGE_TOOLS & API_TOOL_STEPS
    for step in API_TOOL_STEPS:
        assert step.rsplit(".", 1)[0] in API_PACKAGE_TOOLS | {"tools.find"}, step


def test_model_tools_wrap_the_operations_the_contract_names() -> None:
    """The table of section 3's *Models* rows (OpenAgenticFramework#653), copied from the contract
    text: a tool, its step and no second operation, none of which changes anything."""
    assert MODEL_TOOLS == {
        "providers.list_models": "listModels",
        "providers.list_models.providers": "listProviders",
    }
    assert MODEL_PACKAGE_TOOLS == {"providers.list_models"}
    assert MODEL_OPERATIONS == {"listModels", "listProviders"}
    assert not MODEL_PACKAGE_TOOLS & ASSISTANT_DRAFT_TOOLS
    assert MODEL_TOOLS.items() <= ASSISTANT_TOOLS.items()
    assert MODEL_PACKAGE_TOOLS <= SECTION_3_TOOLS & ASSISTANT_PACKAGE_TOOLS
    assert set(MODEL_TOOLS) - MODEL_PACKAGE_TOOLS <= TOOL_STEPS
    assert MODEL_OPERATIONS <= ASSISTANT_ALLOWED_OPERATIONS
    # Nothing that writes to a provider, or reads one's key state, came with them.
    m04 = {op for op in ASSISTANT_ALLOWED_OPERATIONS if "rovider" in op or "Model" in op}
    assert m04 == MODEL_OPERATIONS


def test_list_models_is_not_gated_and_carries_no_setting() -> None:
    """Negative control (OpenAgenticFramework#653): a read takes no ``tool_settings`` entry, and the
    type refuses one, pinned or not."""
    pin = {
        "package": "oaf/assistant",
        "package_version": "0.1.0",
        "tool_id": "providers.list_models",
        "schema_version": 1,
        "identity_digest": "sha256:" + "0" * 64,
    }
    served = _definition(tool_pins=[pin], platform_tools=dict(MODEL_TOOLS))
    assert AssistantDefinition.model_validate(served).tool_settings == {}
    for setting in ({"approval_off": True}, {"safe_after_untrusted": True}):
        with pytest.raises(ValidationError, match="only the tools of ASSISTANT_DRAFT_TOOLS"):
            AssistantDefinition.model_validate(
                {**served, "tool_settings": {"providers.list_models": setting}}
            )


def test_web_api_operations_are_what_the_tools_add_beyond_the_shared_gate() -> None:
    """*Contract shape* point 8: the three new operations, and joining the two tables keeps
    ``ASSISTANT_ALLOWED_OPERATIONS == ops(ASSISTANT_TOOLS) | {record, memory}``. Asserted on the
    union now, so the change that joins them cannot break the equality it relies on."""
    assert API_OPERATIONS == {
        "listApiCatalogue",
        "getApiCatalogueEntry",
        "importApiFromCatalogue",
    }
    gate = {"createPendingAction", "getPendingAction"}
    assert set(API_TOOLS.values()) - API_OPERATIONS == gate
    assert gate <= ASSISTANT_ALLOWED_OPERATIONS
    joined = frozenset(ASSISTANT_TOOLS.values()) | frozenset(API_TOOLS.values())
    assert ASSISTANT_ALLOWED_OPERATIONS | API_OPERATIONS == joined | {"recordAssistantChange"} | (
        MEMORY_OPERATIONS
    )
    assert "createOpenApiImport" not in API_OPERATIONS


def test_web_api_tools_are_listed_in_the_assistant_sets() -> None:
    """Point 6 of the contract module's docstring: each ``API_*`` set is joined to its
    ``ASSISTANT_*`` set, now that the box ships the tools."""
    assert ASSISTANT_TOOLS.items() >= API_TOOLS.items()
    assert API_OPERATIONS <= ASSISTANT_ALLOWED_OPERATIONS
    assert API_OPERATIONS == {ASSISTANT_TOOLS[t] for t in API_TOOLS} - {
        "createPendingAction",
        "getPendingAction",
    }
    assert API_PACKAGE_TOOLS <= ASSISTANT_PACKAGE_TOOLS
    assert not API_TOOL_STEPS & ASSISTANT_PACKAGE_TOOLS  # a step has no pin of its own
    assert API_REQUEST_TOOLS <= ASSISTANT_REQUEST_TOOLS <= ASSISTANT_DRAFT_TOOLS
    assert API_REQUEST_TOOLS == {"apis.request_add"} <= API_PACKAGE_TOOLS
    assert "apis.describe" not in ASSISTANT_DRAFT_TOOLS  # a read; no setting
