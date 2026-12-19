# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""Runs ``M06ThreadsSuite`` against ``FakeThreads`` and ``M06AgentsSuite`` against ``FakeAgents``,
and the fakes' own behaviour around them.

``FakeAgents`` runs here on the other modules' real fakes: M01's ``FakeIdentity`` issues every
credential (so M09 sees live ones), M04's ``FakeProviders`` holds the models, M05's ``FakeTools``
the catalogue and connections, M07's descriptors the engines, M09's ``FakeOrchestrator`` the
pending actions and test runs, and M11's ``FakeTriggers`` the trigger switch.

Every id, secret and hash here is planted.
"""

import asyncio
import itertools
from collections.abc import Iterable, Mapping, Sequence
from datetime import timedelta
from typing import Any

import pytest
from pydantic import SecretStr

from oaf_kernel.context import Actor, CredentialKind, TenantContext
from oaf_kernel.contracts.m01_identity import RunScope, TargetRef
from oaf_kernel.contracts.m04_providers import ModelDefaultsUpdate, ModelRef, ProviderCreate
from oaf_kernel.contracts.m05_tools import ToolDescriptor
from oaf_kernel.contracts.m06_agents import (
    ACTIONS,
    AgentsInternalV1,
    AgentVersionRef,
    ApprovalView,
    ApprovalViewRequest,
    ConversationTurn,
    FrozenAgent,
    ModelChoice,
)
from oaf_kernel.contracts.m09_orchestrator import (
    ConfirmedCall,
    DefinitionRef,
    PendingActionAnswer,
    PendingActionCreate,
    StartRunRequest,
)
from oaf_kernel.contracts.m11_triggers import TriggerTarget
from oaf_kernel.db import bind_credential
from oaf_kernel.errors import ApiError
from oaf_kernel.fakes.clock import FakeClock
from oaf_kernel.fakes.m01_identity import FakeIdentity
from oaf_kernel.fakes.m03_vault import FakeVault
from oaf_kernel.fakes.m04_providers import FakeProviders
from oaf_kernel.fakes.m05_tools import FakeTools
from oaf_kernel.fakes.m06_agents import (
    FAKE_AGENT_ENGINE,
    AgentDraft,
    FakeAgents,
    FakeAgentsInternal,
    FakeThreads,
    ToolUse,
    knowledge_prompt_limit,
)
from oaf_kernel.fakes.m07_engines import DEFAULT_DESCRIPTOR
from oaf_kernel.fakes.m09_orchestrator import FakeOrchestrator
from oaf_kernel.fakes.m11_triggers import FakeTriggers
from oaf_kernel.ids import new_id
from oaf_kernel.providers.types import ModelCapabilities, ModelInfo
from oaf_kernel.testformat import TestCase
from oaf_kernel.testing import m06_agents
from oaf_kernel.testing.harness import DEFERRED as ALL_DEFERRED
from oaf_kernel.testing.harness import REAL_ONLY as ALL_REAL_ONLY
from oaf_kernel.testing.harness import SUITES, Role, deferred_names_present
from oaf_kernel.testing.m06_agents import (
    CONFIRMATION_READ_NAMES,
    DEFERRED,
    EXTRA_TESTS,
    REAL_ONLY_NAMES,
    AgentState,
    M06AgentsSuite,
    M06ConfirmationReadSuite,
    M06ThreadsSuite,
    Outcome,
)

_ACTOR_KIND = {"session": "user", "api_key": "api_key", "run": "run", "delegation": "user"}
_SEQ = itertools.count(1)
_LONG = timedelta(days=365)


def _ctx(tenant: str, kind: CredentialKind, actor_id: str | None = None) -> TenantContext:
    return TenantContext(
        tenant_id=tenant,
        actor=Actor(kind=_ACTOR_KIND.get(kind, "job"), id=actor_id or f"act_{next(_SEQ)}"),  # type: ignore[arg-type]
        credential=kind,
        credential_hash=SecretStr("hash-planted"),
        source="ui",
        request_id="req_1",
    )


# ================================================================ FakeThreads (slices 3 and 4)


class FakeThreadsHarness:
    kind = "fake"

    def __init__(self) -> None:
        self.fake = FakeThreads()
        self.threads = self.fake

    async def context(self, tenant: str, kind: CredentialKind, role: Role | None = None):
        return _ctx(tenant, kind)

    async def advance(self, delta: timedelta) -> None:
        self.fake.clock.advance(delta)

    async def agent_id(self, ctx: TenantContext) -> str:
        return new_id("agt")

    async def api_key_context(self, creator: TenantContext) -> TenantContext:
        key = _ctx(creator.tenant_id, "api_key", actor_id=new_id("key"))
        self.fake.set_key_creator(creator.tenant_id, key.actor.id, creator.actor.id)
        return key

    async def member_context(self, user: TenantContext, tenant: str) -> TenantContext:
        return _ctx(tenant, "session", actor_id=user.actor.id)

    async def run_context(self, tenant: str, thread_id: str) -> TenantContext:
        run = _ctx(tenant, "run", actor_id=new_id("run"))
        self.fake.bind_run(tenant, run.actor.id, thread_id)
        return run


class TestM06ThreadsSuiteOnFake(M06ThreadsSuite):
    @pytest.fixture
    def harness(self) -> FakeThreadsHarness:
        return FakeThreadsHarness()


# ================================================================ FakeAgents

#: Every operation the assistant may ever take, the default for ``as_assistant``.
_ALL_ASSISTANT_OPERATIONS = frozenset(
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
_KIND_FOR_LABEL = ("anthropic", "openai")


def _tool(tool_id: str, schema_version: int) -> ToolDescriptor:
    return ToolDescriptor(
        tool_id=tool_id,
        name=tool_id,
        schema_version=schema_version,
        input_schema={"type": "object"},
        output_schema={"type": "object"},
        effect="read",
        source="builtin",
    )


def _model(name: str, window: int | None, tools: bool, modes: Sequence[str]) -> ModelInfo:
    return ModelInfo(
        model_name=name,
        capabilities=ModelCapabilities(tools=tools, reasoning_modes=list(modes)),
        context_window=window,
    )


async def _confirmation_view(
    world: "_World", ctx: TenantContext, agent: str, revision: int
) -> ApprovalView:
    """The draft M09 renders for an ``assistant_change`` (R26), read the way M09 reads it: over
    M06's internal listener, naming the operation it serves and the target it confirms
    (oaf-kernel#228)."""
    with bind_credential(ctx):
        answer = await world.agents_internal.approval_view(
            ApprovalViewRequest(
                agent_id=agent,
                revision=revision,
                operation_id="createPendingAction",
                confirmed_target=TargetRef(kind="agent", id=agent),
            )
        )
    return answer.view


class _World:
    """One tenant and every fake M06 calls, shared by every view of one harness."""

    def __init__(self) -> None:
        self.tenant = "t_agents"
        self.clock = FakeClock()
        self.identity = FakeIdentity(self.clock.now)
        self.orchestrator = FakeOrchestrator(self.identity, self.clock)
        # The engine waits in its box, so an assistant run keeps its claim while it waits for a
        # person to answer its pending action.
        self.orchestrator.set_engine_can_resume(False)
        self.vault = FakeVault(clock=self.clock.now)
        self.models: dict[str, tuple[ModelInfo, ...]] = {k: () for k in _KIND_FOR_LABEL}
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
        self.orchestrator.set_agents(self.agents)
        # M09 runs in ``oaf-orchestrator``, so the draft of an ``assistant_change`` is read over
        # M06's internal listener (oaf-kernel#228), never in process.
        self.agents_internal = FakeAgentsInternal(self.agents)
        self.users: dict[str, tuple[str, TenantContext]] = {}
        self.assistants: dict[tuple[str, frozenset[str]], tuple[str, TenantContext]] = {}
        self.provider_ids: dict[str, str] = {}
        self.ready = False
        self.secret = "planted-connection-secret-7f3a"

    async def setup(self) -> None:
        if self.ready:
            return
        self.ready = True
        await self.vault.create_initial_master_key()
        await self.vault.create_tenant_key(self.user("usr_admin_setup", "admin"))
        await self.add_model("prv_default", "default-model", 128_000, True, ("low", "high"))
        setup = self.user("usr_admin_setup", "admin")
        default = ModelRef(provider_id=self.provider_ids["prv_default"], model_name="default-model")
        await self.providers.set_model_defaults(
            setup, ModelDefaultsUpdate(new_agent_model=default, fallback_order=[])
        )

    def user(self, label: str, role: Role | None = None) -> TenantContext:
        if label not in self.users:
            user_id = new_id("usr")
            _, ctx = self.identity.issue("session", self.tenant, user_id, _LONG)
            assert ctx is not None
            self.users[label] = (user_id, ctx)
            self.identity.add_member(user_id, self.tenant, role or "builder")
        user_id, ctx = self.users[label]
        if role is not None:
            self.agents.set_role(user_id, role)
            self.tools.set_role(user_id, role)
        return ctx

    async def add_model(
        self, label: str, name: str, window: int | None, tools: bool, modes: Sequence[str]
    ) -> None:
        info = _model(name, window, tools, modes)
        setup = self.user("usr_admin_setup", "admin")
        if label in self.provider_ids:
            # A second model of a known provider: the provider's catalogue as its key test found it.
            provider_id = self.provider_ids[label]
            tenant = self.providers._tenants[self.tenant]  # noqa: SLF001 - planting a model
            tenant.models[provider_id].append(info.model_copy(update={"provider_id": provider_id}))
            return
        kind = _KIND_FOR_LABEL[len(self.provider_ids) % len(_KIND_FOR_LABEL)]
        self.models[kind] = (info,)
        created = await self.providers.create_provider(
            setup, ProviderCreate(kind=kind, name=label, key=SecretStr("planted-provider-key"))
        )
        self.provider_ids[label] = created.id

    async def assistant(self, label: str, allowed: frozenset[str]) -> tuple[str, TenantContext]:
        key = (label, allowed)
        if key not in self.assistants:
            person = self.user(label)
            user_id = self.users[label][0]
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
            self.assistants[key] = (run.id, ctx)
        return self.assistants[key]


async def _step(awaitable: Any) -> tuple[Any, str | None, Mapping[str, Any]]:
    try:
        return await awaitable, None, {}
    except ApiError as exc:
        return None, exc.code, exc.details or {}


def _fields(fields: Mapping[str, Any], world: _World) -> dict[str, Any]:
    """The suite's field spellings, as ``AgentDraft`` takes them."""
    out: dict[str, Any] = {}
    for name, value in fields.items():
        if name == "model" and isinstance(value, tuple):
            out[name] = ModelChoice(provider_id=world.provider_ids[value[0]], model_name=value[1])
        elif name == "fallback" and isinstance(value, list):
            out[name] = tuple(
                ModelChoice(provider_id=world.provider_ids[p], model_name=m) for p, m in value
            )
        elif name == "tools":
            out[name] = tuple(ToolUse.model_validate(t) for t in value)
        elif name in ("child_agents", "allowed_hosts"):
            out[name] = tuple(value)
        elif name in ("connections", "runner_labels"):
            out[name] = frozenset(value)
        else:
            out[name] = value
    return out


class FakeAgentsHarness:
    kind = "fake"

    def __init__(
        self,
        world: _World | None = None,
        *,
        user: str = "usr_default",
        role: Role = "builder",
        assistant: frozenset[str] | None = None,
    ) -> None:
        self.world = world or _World()
        self.agents = self.world.agents
        self.tenant = self.world.tenant
        self.limited_engine = (DEFAULT_DESCRIPTOR.engine_id, DEFAULT_DESCRIPTOR.version)
        self.planted_secret = self.world.secret
        self._user, self._role, self._assistant = user, role, assistant

    # --- ContractHarness ---------------------------------------------------------------------

    async def context(self, tenant: str, kind: CredentialKind, role: Role | None = None):
        return _ctx(tenant, kind)

    async def advance(self, delta: timedelta) -> None:
        self.world.clock.advance(delta)

    # --- acting ------------------------------------------------------------------------------

    def as_user(self, user: str, role: Role = "builder") -> "FakeAgentsHarness":
        return FakeAgentsHarness(self.world, user=user, role=role)

    def as_assistant(
        self, user: str, allowed_operations: Iterable[str] | None = None
    ) -> "FakeAgentsHarness":
        allowed = frozenset(
            _ALL_ASSISTANT_OPERATIONS if allowed_operations is None else allowed_operations
        )
        return FakeAgentsHarness(self.world, user=user, assistant=allowed)

    async def caller(self) -> TenantContext:
        await self.world.setup()
        if self._assistant is not None:
            return (await self.world.assistant(self._user, self._assistant))[1]
        return self.world.user(self._user, self._role)

    def _user_id(self, label: str | None = None) -> str:
        self.world.user(label or self._user)
        return self.world.users[label or self._user][0]

    def provider(self, label: str) -> str:
        return self.world.provider_ids[label]

    async def add_model(
        self,
        provider: str,
        model_name: str,
        *,
        context_window: int | None,
        tools: bool = True,
        reasoning_modes: Sequence[str] = (),
    ) -> None:
        await self.world.setup()
        await self.world.add_model(provider, model_name, context_window, tools, reasoning_modes)

    async def add_tool(self, tool_id: str, schema_version: int) -> None:
        self.world.tools.add_tool(_tool(tool_id, schema_version))

    async def add_connection(
        self, *, created_by: str | None = None, enters_box: bool = False
    ) -> str:
        await self.world.setup()
        creator = self.world.user(created_by or self._user)
        info = self.world.tools.add_connection(
            creator, name="planted", kind="imap_smtp", secret=self.world.secret
        )
        if enters_box:
            admin = self.world.user("usr_admin_setup", "admin")
            await self.world.tools.update_connection(admin, info.connection_id, enters_box=True)
        return info.connection_id

    # --- steps -------------------------------------------------------------------------------

    async def create(self, name: str, *, as_user: str | None = None, **fields: Any) -> str:
        actor = self if as_user is None else self.as_user(as_user)
        ctx = await actor.caller()
        view = await self.agents.create_agent(ctx, name, **_fields(fields, self.world))
        return view.id

    async def revision(self, agent: str) -> int:
        ctx = await self.caller()
        return (await self.agents.get_agent(ctx, agent)).revision

    async def edit(self, agent: str, *, if_match: int | None = None, **fields: Any) -> Outcome:
        ctx = await self.caller()
        view, code, details = await _step(self.agents.get_agent(ctx, agent))
        if code is not None:
            return Outcome(error_code=code, details=details)
        match = view.revision if if_match is None else if_match
        _, code, details = await _step(
            self.agents.update_draft(ctx, agent, match, **_fields(fields, self.world))
        )
        return Outcome(error_code=code, details=details, agent_id=agent)

    async def share(self, agent: str, user: str) -> None:
        await self.world.setup()
        self.agents.share(
            self.tenant, agent, self._user_id(user), ("agent.read", "agent.edit", "agent.publish")
        )

    async def read_draft(self, agent: str) -> Any:
        return (await self.agents.get_agent(await self.caller(), agent)).draft

    async def _interrupted(
        self, step: Any, interruption: Any, approved_action_id: str | None
    ) -> Outcome:
        """Run ``step`` with ``interruption`` landing inside it: right after M09 has used up the
        approved action when there is one, else at the freeze's ``pin_tools`` (after every check,
        before anything is stored)."""
        target: Any = self.world.orchestrator if approved_action_id else self.world.tools
        name = "consume_approved_action" if approved_action_id else "pin_tools"
        original = getattr(target, name)
        landed: list[bool] = []

        async def suspended(*args: Any, **kwargs: Any) -> Any:
            setattr(target, name, original)
            answer = await original(*args, **kwargs)
            await interruption()
            landed.append(True)
            return answer

        setattr(target, name, suspended)
        try:
            outcome: Outcome = await step()
        finally:
            setattr(target, name, original)
        assert landed == [True], "the step never reached the point the interruption lands at"
        return outcome

    async def publish_interrupted(
        self, agent: str, interruption: Any, *, approved_action_id: str | None = None
    ) -> Outcome:
        return await self._interrupted(
            lambda: self.publish(agent, approved_action_id=approved_action_id),
            interruption,
            approved_action_id,
        )

    async def start_test_run_interrupted(
        self,
        agent: str,
        input: dict[str, Any],
        interruption: Any,
        *,
        approved_action_id: str | None = None,
    ) -> Outcome:
        return await self._interrupted(
            lambda: self.start_test_run(agent, input, approved_action_id=approved_action_id),
            interruption,
            approved_action_id,
        )

    async def create_test(self, agent: str, case: TestCase) -> Outcome:
        test_id, code, details = await _step(
            self.agents.create_test(await self.caller(), agent, case)
        )
        return Outcome(error_code=code, details=details, value=test_id)

    async def test_snapshot_id(self, run_id: str) -> str:
        run = await self.world.orchestrator.get_run(await self.caller(), run_id)
        assert run.definition.test_snapshot_id is not None
        return run.definition.test_snapshot_id

    async def remove_source(self, agent: str, source_id: str) -> Outcome:
        _, code, details = await _step(
            self.agents.remove_knowledge_source(await self.caller(), agent, source_id)
        )
        return Outcome(error_code=code, details=details)

    async def lock(self, agent: str) -> Outcome:
        _, code, details = await _step(self.agents.acquire_lock(await self.caller(), agent))
        return Outcome(error_code=code, details=details)

    async def takeover(self, agent: str) -> Outcome:
        _, code, details = await _step(self.agents.take_over_lock(await self.caller(), agent))
        return Outcome(error_code=code, details=details)

    async def publish(
        self,
        agent: str,
        *,
        override_reason: str | None = None,
        approved_action_id: str | None = None,
    ) -> Outcome:
        ctx = await self.caller()
        view, code, details = await _step(self.agents.get_agent(ctx, agent))
        if code is not None:
            return Outcome(error_code=code, details=details)
        ref, code, details = await _step(
            self.agents.publish(
                ctx,
                agent,
                view.revision,
                override_failing_tests=override_reason,
                approved_action_id=approved_action_id,
            )
        )
        if code is not None:
            return Outcome(error_code=code, details=details)
        person = self.world.user(self._user)
        frozen = await self.agents.get_frozen(person, ref)
        return Outcome(agent_id=agent, version=ref, frozen=frozen)

    async def stop(self, agent: str, *, cancel_running: bool = False) -> Outcome:
        _, code, details = await _step(
            self.agents.stop(await self.caller(), agent, cancel_running=cancel_running)
        )
        return Outcome(error_code=code, details=details)

    async def copy(self, agent: str, name: str | None = None) -> Outcome:
        view, code, details = await _step(self.agents.copy_agent(await self.caller(), agent, name))
        return Outcome(error_code=code, details=details, agent_id=None if view is None else view.id)

    async def delete(self, agent: str) -> Outcome:
        _, code, details = await _step(self.agents.delete_agent(await self.caller(), agent))
        return Outcome(error_code=code, details=details)

    async def approve_change(self, agent: str, operation_id: str) -> str:
        assert self._assistant is not None, "approve_change acts as an assistant"
        run_id, ctx = await self.world.assistant(self._user, self._assistant)
        revision = (await self.agents.get_agent(ctx, agent)).revision
        view = await _confirmation_view(self.world, ctx, agent, revision)
        orchestrator = self.world.orchestrator
        orchestrator.add_approval_view("agent", agent, revision, view.content_hash, view.diff)
        action = await orchestrator.create_pending_action(
            ctx,
            PendingActionCreate(
                kind="assistant_change",
                run_id=run_id,
                subject="Change an agent",
                description=view.diff or "no change",
                confirms=ConfirmedCall(
                    operation_id=operation_id,
                    target_kind="agent",
                    target_id=agent,
                    revision=revision,
                ),
            ),
        )
        person = self.world.user(self._user)
        await orchestrator.answer_pending_action(
            person, action.id, PendingActionAnswer(decision="approve")
        )
        return action.id

    async def start_test_run(
        self, agent: str, input: dict[str, Any], *, approved_action_id: str | None = None
    ) -> Outcome:
        run_id, code, details = await _step(
            self.agents.start_test_run(
                await self.caller(), agent, input, approved_action_id=approved_action_id
            )
        )
        return Outcome(error_code=code, details=details, value=run_id)

    async def test_run_definition(self, run_id: str) -> FrozenAgent:
        orchestrator = self.world.orchestrator
        orchestrator.reclaim(run_id)
        frozen: FrozenAgent = await orchestrator.definition_for(run_id)
        return frozen

    async def undo_delete(
        self, assistant_user: str, agent: str, *, by: str | None = None
    ) -> Outcome:
        await self.world.setup()
        run_id, _ = await self.world.assistant(assistant_user, _ALL_ASSISTANT_OPERATIONS)
        asker = self.world.user(by or assistant_user)
        narrowed, code, details = await _step(
            self.agents.undo_context(asker, run_id, "deleteAgent", agent)
        )
        if code is None:
            _, code, details = await _step(self.agents.delete_agent(narrowed, agent))
        return Outcome(error_code=code, details=details)

    async def add_text(
        self,
        agent: str,
        *,
        tokens: int,
        text: str | None = None,
        ready: bool = True,
        vectors: Sequence[float] | None = None,
    ) -> str:
        ctx = await self.caller()
        body = text or f"planted knowledge {next(_SEQ)}"
        source = await self.agents.add_knowledge_source(ctx, agent, text=body, tokens=tokens)
        if ready:
            kset = self.agents.knowledge_set_of(self.tenant, agent)
            assert kset is not None
            if self.agents.knowledge_set_status(self.tenant, kset) == "building":
                self.agents.ingest(
                    self.tenant,
                    kset,
                    vectors=None if vectors is None else {source: vectors},
                    embedding_model=None if vectors is None else "fixture-embed",
                )
        return source

    async def knowledge_set(self, agent: str) -> str | None:
        return self.agents.knowledge_set_of(self.tenant, agent)

    async def _run(self, scope: RunScope) -> TenantContext:
        run_id = new_id("run")
        _, ctx = self.world.identity.issue("run", self.tenant, run_id, _LONG)
        assert ctx is not None
        await self.world.identity.record_run_scope(ctx, run_id, scope)
        return ctx

    async def ingestion_context(self, agent: str) -> TenantContext:
        kset = self.agents.knowledge_set_of(self.tenant, agent)
        return await self._run(
            RunScope(
                version_ref="system:knowledge_ingestion",
                started_by=self._user_id(),
                bound_connection_ids=frozenset(),
                providers=frozenset(),
                child_refs=frozenset(),
                agent_id=agent,
                knowledge_set_id=kset,
            )
        )

    async def add_test(self, agent: str, case: TestCase, output: Mapping[str, Any]) -> str:
        test_id = await self.agents.create_test(await self.caller(), agent, case)
        self.agents.script_test_result(test_id, output)
        return test_id

    async def finished_run(self, agent: str, *, summary_only: bool) -> str:
        person = await self.caller()
        current = await self.agents.current_published(person, agent)
        payload: dict[str, Any] = {"message": "hi"}
        if summary_only:
            payload["summary_only"] = True
        run = await self.world.orchestrator.start_run(
            person,
            StartRunRequest(
                definition=DefinitionRef(kind="agent", id=agent, version=current.version),
                input=payload,
                idempotency_key=new_id("idem"),
            ),
        )
        return run.id

    async def test_from_run(self, agent: str, run_id: str) -> Outcome:
        test_id, code, details = await _step(
            self.agents.create_test_from_run(await self.caller(), agent, run_id)
        )
        return Outcome(error_code=code, details=details, value=test_id)

    async def run_context(
        self,
        agent: str,
        *,
        thread_id: str | None = None,
        knowledge_set_id: str | None = None,
        started_by: TenantContext | None = None,
        agentless: bool = False,
    ) -> TenantContext:
        person = await self.caller()
        current = await self.agents.current_published(person, agent)
        starter = started_by or person
        return await self._run(
            RunScope(
                version_ref=f"agent:{agent}:{current.version}",
                started_by=starter.actor.id,
                bound_connection_ids=frozenset(),
                providers=frozenset(),
                child_refs=frozenset(),
                agent_id=None if agentless else agent,
                thread_id=thread_id,
                knowledge_set_id=knowledge_set_id,
            )
        )

    async def api_key_context(self, user: str) -> TenantContext:
        await self.world.setup()
        key_id = new_id("key")
        _, ctx = self.world.identity.issue("api_key", self.tenant, key_id, _LONG)
        assert ctx is not None
        self.agents.set_key_creator(key_id, self._user_id(user))
        return ctx

    async def firing_job_context(self, pins: TriggerTarget | None) -> TenantContext:
        """oaf-kernel#218: the job credential of a firing of a trigger pinning ``pins``, minted
        by M11's own fake so the binding M06 reads is the one a fired trigger writes. ``None``:
        a job credential of the tenant that no firing minted, bound to nothing."""
        await self.world.setup()
        if pins is None:
            _, ctx = self.world.identity.issue("job", self.tenant, new_id("job"), _LONG)
            assert ctx is not None
            return ctx
        return self.world.triggers.plant_firing_job(self.world.user("usr_admin_setup"), pins)

    async def trigger_moves(self, agent: str) -> list[tuple[int, bool]]:
        return [
            (int(ids[1]), ids[2] == "True")
            for name, ids in self.agents.calls
            if name == "m11.set_triggers_enabled_for" and ids[0] == agent
        ]

    def delay_next_trigger_move(self) -> asyncio.Event:
        return self.agents.delay_next_trigger_move()

    async def rollback(self, agent: str, version: int) -> Outcome:
        _, code, details = await _step(self.agents.rollback(await self.caller(), agent, version))
        return Outcome(error_code=code, details=details)

    async def agent_state(self, agent: str) -> AgentState:
        view = await self.agents.get_agent(await self.caller(), agent)
        return AgentState(
            current_version=view.current_version,
            first_published_at=view.first_published_at,
            unpublished_changes=view.unpublished_changes,
        )

    async def trigger_toggles(self, agent: str) -> list[bool]:
        return [
            ids[2] == "True"
            for name, ids in self.agents.calls
            if name == "m11.set_triggers_enabled_for" and ids[0] == agent
        ]

    async def audit(self, agent: str) -> list[tuple[str, str]]:
        return [(e.action, e.source) for e in self.agents.audit if e.target_id == agent]

    async def events(self, agent: str) -> list[tuple[str, dict[str, Any]]]:
        return [(t, p) for _, t, p in self.agents.events if p.get("agent_id") == agent]

    # --- REAL_ONLY: skipped against this fake --------------------------------------------------

    async def get_with_etag(self, agent: str, etag: str | None) -> tuple[int, str]:
        raise NotImplementedError("HTTP only")

    async def url_source_fetches(self, agent: str, url: str) -> list[tuple[str, str]]:
        raise NotImplementedError("the box and the broker only")

    async def tables_written_by_event_job(self, agent: str) -> set[str]:
        raise NotImplementedError("the database only")

    async def tables_job_credential_may_write(self) -> set[str]:
        raise NotImplementedError("the database only")

    def internal(self) -> AgentsInternalV1:
        # M09 reads the draft of an ``assistant_change`` over this listener (oaf-kernel#228).
        return self.world.agents_internal  # type: ignore[return-value]


class TestM06AgentsSuiteOnFake(M06AgentsSuite):
    @pytest.fixture
    def harness(self) -> FakeAgentsHarness:
        return FakeAgentsHarness()


class TestM06ConfirmationReadFake(M06ConfirmationReadSuite):
    """Every name runs on the fake: none is ``REAL_ONLY``."""

    @pytest.fixture
    def harness(self) -> FakeAgentsHarness:
        return FakeAgentsHarness()


def test_the_suites_are_registered_and_defer_no_written_name() -> None:
    assert SUITES["M06ThreadsSuite"] is M06ThreadsSuite
    assert SUITES["M06AgentsSuite"] is M06AgentsSuite
    assert SUITES["M06ConfirmationReadSuite"] is M06ConfirmationReadSuite
    assert "M06ConfirmationReadSuite" not in ALL_REAL_ONLY
    written = {n for n in dir(M06ConfirmationReadSuite) if n.startswith("test_")}
    assert written == set(CONFIRMATION_READ_NAMES)
    assert deferred_names_present(SUITES, ALL_DEFERRED) == []
    assert ALL_DEFERRED[m06_agents.__name__] == DEFERRED
    assert DEFERRED == {
        "test_replace_template_owned_conflicts_after_buyer_edit": 5,
        "test_export_definition_contains_no_secret": 5,
    }
    assert "M06ThreadsSuite" not in ALL_REAL_ONLY
    assert ALL_REAL_ONLY["M06AgentsSuite"] == REAL_ONLY_NAMES
    assert len(REAL_ONLY_NAMES) == 4


#: M06 section 7, typed from the contract. Every name is written or deferred, never forgotten.
SECTION_7 = """
test_publish_creates_new_immutable_version
test_draft_write_while_published_leaves_the_live_version_serving
test_publish_while_published_makes_the_next_version_and_moves_triggers
test_rollback_makes_an_earlier_version_live
test_rollback_refused_on_a_stopped_agent_or_a_missing_version
test_overlapping_publishes_end_with_triggers_on_the_newest_version
test_first_published_at_survives_stop
test_stop_returns_to_draft_and_keeps_versions
test_stop_turns_off_current_published
test_copy_leaves_original_published_untouched
test_publish_pins_tools_child_agents_and_knowledge_set
test_newer_tool_version_does_not_change_published_pin
test_newer_versions_reports_without_applying
test_publish_refused_when_publisher_cannot_use_connection
test_publish_refused_for_enters_box_connection_on_runner_labels
test_publish_blocked_by_failing_test
test_publish_override_of_failing_test_is_audited
test_publish_refused_when_child_agent_not_published
test_knowledge_mode_uses_smallest_window_of_pinned_and_fallback_models
test_delete_refused_while_published_version_referenced
test_delete_refusal_names_referrers
test_edit_needs_lock_and_matching_revision
test_second_editor_gets_locked_error
test_admin_takeover_moves_lock
test_conditional_get_returns_304_when_unchanged
test_get_frozen_never_changes_for_a_version
test_long_lived_marker_and_idle_pause_are_frozen_with_the_version
test_frozen_definition_carries_bound_connections_and_labels
test_engine_setting_not_supported_is_refused
test_conversation_memory_round_trips_tool_calls_and_results
test_opaque_provider_parts_keep_their_tag
test_thread_visible_to_owner_creator_key_and_admins_only
test_api_threads_with_different_keys_never_share_history
test_notes_agent_wide_by_default_and_per_thread_when_set
test_run_credential_reaches_only_its_own_thread
test_run_credential_search_limited_to_its_pinned_knowledge_set
test_assistant_run_credential_admitted_only_for_allowed_operations
test_assistant_and_its_user_are_one_lock_holder_and_another_user_is_locked_out
test_assistant_publish_or_test_run_without_approved_action_is_refused
test_approved_action_is_used_once_and_only_for_its_operation_and_agent
test_publish_refused_when_draft_changed_after_approval
test_approval_view_renders_diff_and_refuses_stale_revision
test_undo_delete_admitted_only_through_undo_context_for_assistant_created_agent
test_test_run_resumes_on_its_snapshot_after_draft_changes
test_publish_refuses_private_loopback_metadata_or_internal_allowed_host
test_url_source_is_fetched_only_through_a_broker_route
test_event_job_writes_only_listed_tables
test_job_credential_admitted_only_on_listed_tables
test_open_thread_returns_none_when_memory_off
test_knowledge_set_is_immutable_once_ready
test_unchanged_knowledge_reuses_set_across_versions
test_search_without_embeddings_is_text_only_and_says_so
test_search_refuses_vector_from_another_model
test_test_from_summary_only_run_is_refused
test_replace_template_owned_conflicts_after_buyer_edit
test_export_definition_contains_no_secret
test_count_versions_using_provider_counts_fallbacks_too
test_export_for_tenant_contains_no_secret
test_upgrade_check_reports_missing_tool_engine_or_node_kind
test_publish_and_stop_toggle_triggers_through_m11
test_every_change_is_audited
test_agent_errors_have_en_and_es
""".split()


def test_every_section_7_name_is_written_or_deferred() -> None:
    # OpenAgenticFramework#597 withdraws ``test_published_agent_is_read_only`` (the draft of a
    # published agent is writable) and adds six names.
    assert len(SECTION_7) == 62 == len(set(SECTION_7))
    written = {n for n in dir(M06AgentsSuite) if n.startswith("test_")}
    assert set(SECTION_7) - written == set(DEFERRED)
    assert written - set(SECTION_7) == EXTRA_TESTS


def test_the_m06_actions_are_the_gaps_8_rows() -> None:
    rows = {(a.name, a.min_role, a.shareable, a.reads_only, a.run_scope) for a in ACTIONS}
    assert rows == {
        ("agent.read", "viewer", True, True, "pinned_child"),
        ("agent.edit", "builder", True, False, "none"),
        ("agent.publish", "builder", True, False, "none"),
        ("agent.stop", "builder", True, False, "none"),
        ("agent.delete", "builder", True, False, "none"),
        ("agent.copy", "builder", False, False, "none"),
        ("agent.run", "operator", True, False, "pinned_child"),
        ("agent.lock_takeover", "admin", False, False, "none"),
        ("agent.test", "builder", True, False, "none"),
        ("thread.read", "viewer", False, True, "own_thread"),
        ("thread.append", "operator", False, False, "own_thread"),
        ("note.read", "viewer", True, True, "none"),
        ("note.save", "operator", False, False, "own_thread"),
        ("note.delete", "builder", True, False, "none"),
        ("knowledge.search", "viewer", False, True, "own_agent_knowledge"),
        ("knowledge.write", "builder", False, False, "own_agent_knowledge"),
    }


# --- the fakes' own behaviour --------------------------------------------------------------


def _pair(n: int) -> list[ConversationTurn]:
    return [
        ConversationTurn(role="user", text=f"q{n}"),
        ConversationTurn(role="assistant", text=f"a{n}"),
    ]


async def _code(awaitable: object) -> str | None:
    try:
        await awaitable  # type: ignore[misc]
    except ApiError as exc:
        return exc.code
    return None


async def test_seq_is_per_thread_contiguous_user_then_assistant() -> None:
    fake = FakeThreads()
    user = _ctx("t1", "session")
    one = await fake.open_thread(user, "agt_1", "a")
    two = await fake.open_thread(user, "agt_1", "b")
    await fake.append_turns(user, one, new_id("run"), _pair(1))
    await fake.append_turns(user, two, new_id("run"), _pair(2))
    run = new_id("run")
    await fake.append_turns(user, one, run, _pair(3))
    stored = fake.messages("t1", one)
    assert [(m.seq, m.role) for m in stored] == [
        (1, "user"),
        (2, "assistant"),
        (3, "user"),
        (4, "assistant"),
    ]
    assert {m.run_id for m in stored[2:]} == {run}
    assert [m.seq for m in fake.messages("t1", two)] == [1, 2]


async def test_history_is_ordered_by_seq_not_by_created_at() -> None:
    """A clock that goes backwards between appends changes nothing about the order."""
    fake = FakeThreads()
    user = _ctx("t1", "session")
    thread = await fake.open_thread(user, "agt_1", "a")
    await fake.append_turns(user, thread, new_id("run"), _pair(1))
    fake.clock.advance(timedelta(hours=-1))
    await fake.append_turns(user, thread, new_id("run"), _pair(2))
    assert await fake.load_conversation(user, thread) == _pair(1) + _pair(2)


async def test_append_refuses_anything_but_one_user_then_one_assistant_turn() -> None:
    fake = FakeThreads()
    user = _ctx("t1", "session")
    thread = await fake.open_thread(user, "agt_1", "a")
    for turns in ([], _pair(1)[:1], list(reversed(_pair(1))), _pair(1) + _pair(2)):
        assert await _code(fake.append_turns(user, thread, new_id("run"), turns)) == (
            "request.validation"
        )
    assert fake.messages("t1", thread) == []


async def test_an_api_key_with_no_known_creator_owns_nothing() -> None:
    fake = FakeThreads()
    key = _ctx("t1", "api_key", actor_id=new_id("key"))
    assert await _code(fake.open_thread(key, "agt_1", "a")) == "thread.not_found"


async def test_other_credential_kinds_are_not_accepted() -> None:
    fake = FakeThreads()
    owner = _ctx("t1", "session")
    thread = await fake.open_thread(owner, "agt_1", "a")
    for kind in ("delegation", "job"):
        ctx = _ctx("t1", kind)  # type: ignore[arg-type]
        assert await _code(fake.open_thread(ctx, "agt_1", "a")) == (
            "auth.credential_kind_not_accepted"
        )
        assert await _code(fake.append_turns(ctx, thread, new_id("run"), _pair(1))) == (
            "auth.credential_kind_not_accepted"
        )


async def test_a_session_whose_actor_is_not_a_user_owns_nothing() -> None:
    fake = FakeThreads()
    odd = TenantContext(
        tenant_id="t1",
        actor=Actor(kind="system", id="act_system"),
        credential="session",
        credential_hash=SecretStr("hash-planted"),
        source="ui",
        request_id="req_1",
    )
    assert await _code(fake.open_thread(odd, "agt_1", "a")) == "thread.not_found"


async def test_fail_next_raises_once() -> None:
    fake = FakeThreads()
    user = _ctx("t1", "session")
    fake.fail_next("open_thread", "auth.forbidden")
    assert await _code(fake.open_thread(user, "agt_1", "a")) == "auth.forbidden"
    assert await fake.open_thread(user, "agt_1", "a")
    with pytest.raises(ValueError):
        fake.fail_next("open_thread", "not.a_code")


def test_knowledge_prompt_limit_is_adr_0005_rule_1() -> None:
    assert knowledge_prompt_limit([200_000, 32_000]) == 8_000
    assert knowledge_prompt_limit([200_000]) == 20_000
    assert knowledge_prompt_limit([None, 40_000]) == 10_000
    assert knowledge_prompt_limit([None]) == 20_000


async def test_fake_agents_fail_next_raises_a_section_5_code_once() -> None:
    harness = FakeAgentsHarness()
    agent = await harness.create("A")
    harness.agents.fail_next("get_agent", "agent.template_conflict")
    assert await _code(harness.agents.get_agent(await harness.caller(), agent)) == (
        "agent.template_conflict"
    )
    assert (await harness.agents.get_agent(await harness.caller(), agent)).id == agent
    with pytest.raises(ValueError):
        harness.agents.fail_next("get_agent", "not.a_code")


async def test_fake_agents_template_edit_makes_replace_conflict() -> None:
    """Section 6's ``set_template_edited`` (the suite's test of it is phase 5)."""
    harness = FakeAgentsHarness()
    ctx = await harness.caller()
    source = await harness.create("Template")
    await harness.publish(source)
    doc = await harness.agents.export_definition(ctx, AgentVersionRef(id=source, version=1))
    imported = await harness.agents.import_definition(ctx, doc, new_id("inst"))
    digest = await harness.agents.template_owned_digest(ctx, imported)
    assert digest is not None
    await harness.agents.replace_template_owned(ctx, imported, doc, digest)
    harness.agents.set_template_edited(imported)
    assert await harness.agents.template_owned_digest(ctx, imported) is None
    assert await _code(harness.agents.replace_template_owned(ctx, imported, doc, digest)) == (
        "agent.template_conflict"
    )


async def test_seed_published_is_version_1_and_publish_never_rewrites_it() -> None:
    harness = FakeAgentsHarness()
    ctx = await harness.caller()
    frozen = FrozenAgent.model_validate(
        {
            "configuration": {"name": "Seeded", "prompt": "seeded"},
            "model": {
                "model": {"provider_id": "prv_seed", "model_name": "m"},
                "provider_ids": ["prv_seed"],
            },
            "engine_id": FAKE_AGENT_ENGINE.engine_id,
            "engine_version": FAKE_AGENT_ENGINE.version,
        }
    )
    harness.agents.seed_published(ctx, "agt_seeded", frozen)
    ref = await harness.agents.current_published(ctx, "agt_seeded")
    assert ref == AgentVersionRef(id="agt_seeded", version=1)
    assert await harness.agents.get_frozen(ctx, ref) == frozen


def test_agent_draft_has_the_section_1_defaults() -> None:
    draft = AgentDraft(name="A")
    assert draft.limits.max_steps == 50 and draft.limits.max_run_time_s == 900
    assert draft.limits.max_spend is None
    assert draft.long_lived is False and draft.limits.idle_pause_s == 600
    # P3S-10: a long-lived draft that names no limits gets 24 hours; named limits are kept.
    long_lived = AgentDraft(name="L", long_lived=True)
    assert (long_lived.limits.max_run_time_s, long_lived.limits.idle_pause_s) == (86400, 600)
    named = AgentDraft(name="N", long_lived=True, limits={"max_run_time_s": 60})
    assert named.limits.max_run_time_s == 60
    assert (draft.engine_id, draft.engine_version) == (
        FAKE_AGENT_ENGINE.engine_id,
        FAKE_AGENT_ENGINE.version,
    )


async def test_a_firing_job_of_another_tenant_reads_nothing_here() -> None:
    """oaf-kernel#218: the binding admits a firing of **its own** tenant. A trigger of another
    tenant that names this version by id gets the answer an unknown agent gets, because the row
    is still looked up under the credential's tenant."""
    harness = FakeAgentsHarness()
    a = await harness.create("Pinned")
    assert (await harness.publish(a)).error_code is None
    ref = AgentVersionRef(id=a, version=1)
    job = harness.world.triggers.plant_firing_job(
        _ctx("t_elsewhere", "session"), TriggerTarget(kind="agent", id=a, version=1)
    )
    assert job.tenant_id == "t_elsewhere"
    assert await _code(harness.agents.get_frozen(job, ref)) == "agent.not_found"


async def test_get_frozen_fails_closed_for_a_job_without_a_trigger_binding() -> None:
    """oaf-kernel#218: a fake with no M11 side cannot say which version a firing pins, so a job
    credential is refused loudly rather than admitted on its kind alone."""
    world = FakeAgentsHarness().world
    unwired = FakeAgents(tools=world.tools, providers=world.providers, clock=world.clock)
    job = _ctx(world.tenant, "job")
    with pytest.raises(ValueError, match="triggers="):
        await unwired.get_frozen(job, AgentVersionRef(id="agt_x", version=1))


async def test_a_plain_run_reaches_no_confirmation_view() -> None:
    """oaf-kernel#228: the secondary read is the assistant's (R12), so a run with no on-behalf-of
    user reaches nothing here even when it holds the agent as its own definition -- and even with a
    well-formed confirmation on the call, which a plain run has no standing to send."""
    harness = FakeAgentsHarness()
    agent = await harness.create("A")
    assert (await harness.publish(agent)).error_code is None
    revision = await harness.revision(agent)
    plain = await harness.run_context(agent)
    request = ApprovalViewRequest(
        agent_id=agent,
        revision=revision,
        operation_id="createPendingAction",
        confirmed_target=TargetRef(kind="agent", id=agent),
    )
    with bind_credential(plain):
        assert await _code(harness.world.agents_internal.approval_view(request)) == (
            "auth.forbidden"
        )
    # The control: the same call under the assistant's run of the agent's owner is admitted.
    assistant = await harness.as_assistant("usr_default").caller()
    with bind_credential(assistant):
        answer = await harness.world.agents_internal.approval_view(request)
    assert answer.view.content_hash


async def test_the_confirmation_listener_needs_a_bound_credential() -> None:
    """The context is the call's, as a handler behind ``mount_internal`` sees it: never an
    argument, and never absent."""
    harness = FakeAgentsHarness()
    agent = await harness.create("A")
    with pytest.raises(RuntimeError, match="bound credential"):
        await harness.world.agents_internal.approval_view(
            ApprovalViewRequest(agent_id=agent, revision=await harness.revision(agent))
        )


async def test_the_fake_refuses_an_input_schema_the_kernel_refuses_and_freezes_a_good_one() -> None:
    """OpenAgenticFramework#593 point 1, through the real kernel check: a schema that is not an
    object, or names a resource outside itself, is ``request.validation`` and nothing is written;
    a good one is frozen with the version."""
    harness = FakeAgentsHarness()
    agent = await harness.create("Feed")
    for bad in ({"type": "string"}, {"type": "object", "$ref": "https://example.test/s"}):
        assert (await harness.edit(agent, input_schema=bad)).error_code == "request.validation"
    schema = {"type": "object", "properties": {"topic": {"type": "string"}}}
    assert (await harness.edit(agent, input_schema=schema)).error_code is None
    published = await harness.publish(agent)
    assert published.error_code is None and published.version is not None
    ctx = await harness.caller()
    frozen = await harness.agents.get_frozen(ctx, published.version)
    assert frozen.input_schema == schema


# --- host grants (OpenAgenticFramework#55) ---------------------------------------------------


async def test_host_grants_are_added_once_listed_and_revoked() -> None:
    from oaf_kernel.contracts.m06_agents import HostGrantCreate

    harness = FakeAgentsHarness()
    agent = await harness.create("Feed")
    ctx = await harness.caller()
    request = HostGrantCreate(agent_id=agent, host="mistral.ai", from_run_id="run_1")
    first = await harness.agents.add_host_grant(ctx, request)
    await harness.advance(timedelta(minutes=1))
    again = await harness.agents.add_host_grant(
        ctx, request.model_copy(update={"from_run_id": "run_2"})
    )
    assert again == first  # one per agent and host: the first stays
    assert (first.host, first.from_run_id, first.granted_by) == ("mistral.ai", "run_1", ctx.actor)
    assert await harness.agents.list_host_grants(ctx, agent) == [first]
    await harness.agents.revoke_host_grant(ctx, agent, "mistral.ai")
    assert await harness.agents.list_host_grants(ctx, agent) == []
    with pytest.raises(ApiError) as missing:
        await harness.agents.revoke_host_grant(ctx, agent, "mistral.ai")
    assert (missing.value.code, missing.value.status) == ("agent.host_grant_not_found", 404)
    actions = [entry.action for entry in harness.agents.audit]
    assert "agents.host_grant.added" in actions and "agents.host_grant.revoked" in actions


async def test_a_session_that_may_not_edit_the_agent_adds_no_grant() -> None:
    from oaf_kernel.contracts.m06_agents import HostGrantCreate

    harness = FakeAgentsHarness()
    agent = await harness.create("Feed")
    other = await harness.as_user("usr_other", "builder").caller()
    with pytest.raises(ApiError) as refused:
        await harness.agents.add_host_grant(
            other, HostGrantCreate(agent_id=agent, host="mistral.ai", from_run_id="run_1")
        )
    assert refused.value.code in {"auth.forbidden", "agent.not_found"}
    with pytest.raises(ApiError):
        await harness.agents.revoke_host_grant(other, agent, "mistral.ai")
    assert await harness.agents.list_host_grants(await harness.caller(), agent) == []


async def test_a_grant_on_an_unknown_agent_is_agent_not_found() -> None:
    from oaf_kernel.contracts.m06_agents import HostGrantCreate

    harness = FakeAgentsHarness()
    ctx = await harness.caller()
    with pytest.raises(ApiError) as missing:
        await harness.agents.add_host_grant(
            ctx, HostGrantCreate(agent_id="agt_missing", host="mistral.ai", from_run_id="run_1")
        )
    assert missing.value.code == "agent.not_found"


async def test_add_host_grant_over_the_internal_listener_uses_the_bound_session() -> None:
    from oaf_kernel.contracts.m06_agents import HostGrantCreate

    harness = FakeAgentsHarness()
    agent = await harness.create("Feed")
    ctx = await harness.caller()
    request = HostGrantCreate(agent_id=agent, host="mistral.ai", from_run_id="run_1")
    with pytest.raises(RuntimeError, match="bound credential"):
        await harness.world.agents_internal.add_host_grant(request)
    with bind_credential(ctx):
        grant = await harness.world.agents_internal.add_host_grant(request)
    assert (grant.host, grant.granted_by) == ("mistral.ai", ctx.actor)
