# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""``FakeAssistant``: contract M15 section 6, in memory.

* ``set_status(status)`` scripts ``needs_provider``, ``model_cannot_use_tools(model)`` or
  ``ready(model)`` (``ready`` on a planted model from the start).
* ``start_conversation`` creates a conversation with a fake run id and records the mode and the
  run's ``allowed_operations`` (``ASSISTANT_ALLOWED_OPERATIONS``, R12); the phase 4 modes raise
  ``assistant.mode_unavailable`` unless ``enable_workflows()`` is called. A targeted mode needs a
  target planted with ``add_target``.
* ``enable_workflows(workflows)`` opens ``build_workflow`` and ``change_workflow``, and
  ``workflow_tool(run, conversation_id, tool, **args)`` makes one workflow tool's call (section 3's
  table) on the given ``FakeWorkflows`` with the conversation's own ``run`` credential, through
  M08's public operations only. The tools whose operation is M09's (``createPendingAction``,
  ``getPendingAction``) are not M08 calls and are refused here: the platform's confirmation gate
  makes them. Each call is recorded in ``workflow_calls``.
* ``send_message`` returns increasing sequence numbers; ``script_reply(conversation_id, turns,
  changes)`` appends turns and records changes as if the run had made them.
* ``undo`` compares a per-target revision kept in the fake (``bump_revision(target_id)``
  simulates another person's edit, ``publish_target(target_id)`` a published version) and raises
  ``assistant.change_superseded`` when it moved. It makes the reversal under a context that models
  ``M01.on_behalf_of_undo_context`` -- the conversation run's on-behalf-of user, source
  ``assistant``, admitting the one derived operation on the one target, once -- and records it
  (``reversals``).
* ``record_change`` derives the reversal from a scripted audit entry (``script_audit(request_id,
  actor_run, operation_id, before, after)``) through the real undo table (``oaf_kernel.undo``); a
  request id with no entry, or one made by another actor or with another source, raises
  ``assistant.change_not_recorded``.
* Onboarding counts questions and raises ``assistant.onboarding_question_limit`` on the sixth.
* ``fail_next(operation, code)`` raises any code in section 5 or ``auth.forbidden``.
* ``get_assistant_definition(ctx, run_id)`` (amended 2026-11-20, glue#377) returns the frozen
  definition of a conversation's assistant run: the shipped prompt of its mode, section 3's tool
  list as it stood when the run started (the workflow tools once ``enable_workflows`` was called
  before it), the ``assistant_conversation``
  binding to that conversation, the limits, and the ``provider_ref`` recorded when
  ``start_conversation`` ran -- a later ``set_status(ready(other_model))`` does not move it (R22).
  Any other run's credential raises ``auth.forbidden``, as does a run id the fake never started; a
  run id scripted with ``script_non_assistant_run(run_id)`` raises ``assistant.not_assistant_run``
  to its own credential.

``FakeAssistantInternal`` serves ``AssistantInternalV1`` over a ``FakeAssistant``, reading the
caller's context from ``current_tenant_context`` as a handler behind the internal listener does.

Credential kinds follow section 2's table: a ``session`` for the user's operations, the
conversation's **own** ``run`` for ``append_turns``, ``record_change``, ``list_turns`` and
``save_profile``. A run of another conversation is told the conversation does not exist. The
owner reads a conversation, and so does a tenant admin (``set_role``); only the owner writes to it
or undoes its changes.
"""

import copy
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any, Literal, Protocol

from pydantic import SecretStr

from oaf_kernel.audit import AuditEntry
from oaf_kernel.context import Actor, AuditSource, TenantContext
from oaf_kernel.contracts.m01_identity import ROLE_ORDER, Role
from oaf_kernel.contracts.m04_providers import ModelRef
from oaf_kernel.contracts.m05_tools import ToolUseSetting
from oaf_kernel.contracts.m06_agents import MAX_RUN_TIME_LONG_LIVED_DEFAULT_S, AgentLimits
from oaf_kernel.contracts.m07_engines import MemoryBinding
from oaf_kernel.contracts.m15_assistant import (
    ACT_WITHOUT_ASKING_LIFETIME,
    ASSISTANT_ALLOWED_OPERATIONS,
    ASSISTANT_DRAFT_TOOLS,
    ASSISTANT_PACKAGE,
    ASSISTANT_PACKAGE_TOOLS,
    ASSISTANT_TOOLS,
    BUILD_MODES,
    CHANGE_MODES,
    ERROR_CODES,
    M08_OPERATIONS,
    MAX_ONBOARDING_QUESTIONS,
    PHASE_4_MODES,
    TARGETED_MODES,
    WORKFLOW_TOOLS,
    Accepted,
    ActWithoutAsking,
    AssistantDefinition,
    AssistantSettings,
    AssistantSettingsIn,
    AssistantStatus,
    BuildMode,
    BuildWaiver,
    Change,
    ChangeIn,
    ChangeState,
    ChangeWaiver,
    Conversation,
    ConversationSettingsIn,
    GetAssistantDefinitionRequest,
    GetAssistantDefinitionResponse,
    Mode,
    OnboardingProfile,
    OnboardingProfileIn,
    Ready,
    ReversingCall,
    Turn,
)
from oaf_kernel.db import current_tenant_context
from oaf_kernel.definitions import ToolPin
from oaf_kernel.errors import ApiError
from oaf_kernel.fakes.clock import FakeClock
from oaf_kernel.ids import new_id
from oaf_kernel.packages.manifest import semver_key
from oaf_kernel.pagination import Page, PageParams, decode_cursor, encode_cursor
from oaf_kernel.providers.types import Message
from oaf_kernel.undo import REVISION_KEY, UNDO_TABLE, audited_revision, body_digest, derive_reversal
from oaf_kernel.workflows.recipes import DEFAULT_LIMIT as DEFAULT_RECIPE_LIMIT

__all__ = [
    "ASSISTANT_LIMITS",
    "ASSISTANT_PROMPTS",
    "DEFAULT_MODEL",
    "FakeAssistant",
    "FakeAssistantInternal",
    "ReversalRecord",
    "UndoContextRecord",
    "WorkflowCall",
    "WorkflowsApi",
]

#: The planted model ``ready`` names from the start.
DEFAULT_MODEL = ModelRef(provider_id="prv_fake", model_name="fake-tools-model")

#: The fake's platform-shipped prompt of each mode (section 1: versioned with the platform).
ASSISTANT_PROMPTS: dict[str, str] = {
    "onboarding": "You help a new user set up their workspace. Ask at most five questions.",
    "build_agent": "You help the user build a new agent through the platform's public API.",
    "change_agent": "You help the user change the agent this conversation is about.",
    "explain": "You explain the run or agent this conversation is about.",
    "build_workflow": "You help the user build a new workflow through the platform's public API.",
    "change_workflow": "You help the user change the workflow this conversation is about.",
}
#: The fake's frozen limits of a long-lived assistant run.
ASSISTANT_LIMITS = AgentLimits(max_steps=200, max_run_time_s=MAX_RUN_TIME_LONG_LIVED_DEFAULT_S)

STATUS: dict[str, int] = {**ERROR_CODES, "auth.forbidden": 403, "platform.unavailable": 503}
_PLANTED_HASH = SecretStr("fake-assistant-run")


def _kind_refused() -> ApiError:
    return ApiError("auth.credential_kind_not_accepted", status=403)


#: The role the receiving module (M06) needs for each reversing call: ``agent.edit`` and
#: ``agent.delete`` are builder actions. The undo context evaluates them for the on-behalf-of
#: user's **current** role (R32: the user's permissions are the ceiling), not the role the user
#: had when the assistant made the change.
_INVERSE_MIN_ROLE: dict[str, Role] = {
    "deleteAgent": "builder",
    "updateAgentDraft": "builder",
    # M08's ``workflow.delete`` and ``workflow.edit`` (phase 4).
    "deleteWorkflow": "builder",
    "updateWorkflowDraft": "builder",
}
#: Reversing calls that delete what the forward call created: refused once it has a published
#: version (M15 rule 7, minor m-2), and the target is gone after them.
_DELETES = frozenset({"deleteAgent", "deleteWorkflow"})


class WorkflowsApi(Protocol):
    """M08's public operations the workflow tools call (``FakeWorkflows`` implements them)."""

    async def create_workflow(
        self,
        ctx: TenantContext,
        name: str,
        *,
        description: str = ...,
        graph: Any = ...,
        settings: Any = ...,
    ) -> Any: ...
    async def get_workflow(self, ctx: TenantContext, workflow_id: str) -> Any: ...
    async def update_draft(
        self, ctx: TenantContext, workflow_id: str, if_match: int, *, graph: Any = ...
    ) -> Any: ...
    async def acquire_lock(self, ctx: TenantContext, workflow_id: str) -> Any: ...
    async def renew_lock(self, ctx: TenantContext, workflow_id: str) -> Any: ...
    async def release_lock(self, ctx: TenantContext, workflow_id: str) -> None: ...
    async def preview_expression(self, ctx: TenantContext, body: Mapping[str, Any]) -> Any: ...
    async def check_expression(self, ctx: TenantContext, body: Mapping[str, Any]) -> Any: ...
    def list_node_kinds(self) -> Any: ...
    def list_recipes(self, q: str, limit: int = ...) -> Any: ...
    async def start_test_run(
        self,
        ctx: TenantContext,
        workflow_id: str,
        input: dict[str, Any],
        *,
        approved_action_id: str | None = ...,
    ) -> Any: ...
    async def publish(
        self,
        ctx: TenantContext,
        workflow_id: str,
        if_match: int,
        *,
        approved_action_id: str | None = ...,
    ) -> Any: ...
    async def set_triggers(
        self,
        ctx: TenantContext,
        workflow_id: str,
        enabled: bool,
        *,
        version: int,
        approved_action_id: str | None = ...,
    ) -> Any: ...


@dataclass(frozen=True)
class WorkflowCall:
    """One public M08 call a workflow tool made: the tool, its operationId, what it sent, and
    what M08 answered."""

    conversation_id: str
    tool: str
    operation_id: str
    body: dict[str, Any]
    answer: Any


def _audit_action(operation_id: str) -> str:
    """The action the receiving module audits for ``operation_id``: the undo table's for its
    rows, a planted one for anything else."""
    rule = UNDO_TABLE.get(operation_id)
    return rule.audit_action if rule is not None else f"op.{operation_id}"


def _error(code: str, **details: Any) -> ApiError:
    return ApiError(code, status=STATUS.get(code, 400), details=details or None)


@dataclass
class UndoContextRecord:
    """What the fake's stand-in for ``M01.on_behalf_of_undo_context`` handed out (R32)."""

    context: TenantContext
    run_id: str
    on_behalf_of_user_id: str
    operation_id: str
    target_id: str
    body_digest: str  # the exact reversing call's body
    if_match: int  # and the revision it is made at
    used: bool = False

    def admits(
        self, operation_id: str, target_id: str, body: Mapping[str, Any], if_match: int
    ) -> bool:
        """Exactly the one reversing call it was asked for -- its operation on its target, with
        its body and at its revision -- once. Any other body or revision is refused."""
        return not self.used and (operation_id, target_id, body_digest(body), if_match) == (
            self.operation_id,
            self.target_id,
            self.body_digest,
            self.if_match,
        )


@dataclass(frozen=True)
class ReversalRecord:
    """One reversing call the fake's undo made, and the context it was made under."""

    call: ReversingCall
    source: AuditSource
    on_behalf_of_user_id: str
    run_id: str
    admitted: frozenset[tuple[str, str]]


@dataclass
class _Conversation:
    tenant: str
    row: Conversation
    allowed_operations: frozenset[str]
    #: The ``RunScope.providers`` entry and model recorded at run start (R22).
    provider_ref: ModelRef
    #: The platform-provided tools frozen with the run at start: a later ``enable_workflows``
    #: reaches the next run's definition, never this one's (review round 1).
    platform_tools: dict[str, str] = field(default_factory=dict)
    #: ``tool_pins``, fixed at the run's first definition (oaf-orchestrator#6): a later
    #: ``install_assistant_package`` moves the next run's pins, never this one's.
    tool_pins: list[ToolPin] | None = None
    seq: int = 0
    turns: list[Turn] = field(default_factory=list)


@dataclass
class _Change:
    tenant: str
    user_id: str
    run_id: str
    row: Change


@dataclass
class _Target:
    tenant: str
    revision: int
    fields: dict[str, Any] = field(default_factory=dict)  # the draft's fields
    published: bool = False
    gone: bool = False


class FakeAssistant:
    def __init__(self, clock: FakeClock | None = None) -> None:
        self.clock = clock or FakeClock()
        self._status: dict[str, AssistantStatus] = {}  # tenant -> scripted status
        self._workflows = False
        self.workflows: WorkflowsApi | None = None
        self.workflow_calls: list[WorkflowCall] = []
        self._conversations: dict[str, _Conversation] = {}
        self._runs: dict[tuple[str, str], str] = {}  # (tenant, run) -> conversation
        self._changes: dict[str, _Change] = {}
        self._by_request: dict[tuple[str, str], str] = {}  # (tenant, request id) -> change
        self._audit: dict[tuple[str, str], AuditEntry] = {}  # (tenant, request id) -> entry
        self._targets: dict[str, _Target] = {}
        self._profiles: dict[tuple[str, str], OnboardingProfile] = {}
        self._roles: dict[tuple[str, str], Role] = {}
        self._fail_next: dict[str, str] = {}
        self._non_assistant_runs: set[str] = set()
        #: The installation's stored copies of ``oaf/assistant``: ``(version, identity_digest)``.
        self._assistant_packages: list[tuple[str, str]] = []
        self.undo_contexts: list[UndoContextRecord] = []
        self.reversals: list[ReversalRecord] = []
        self.events: list[tuple[str, str, dict[str, Any]]] = []  # (tenant, type, payload)
        #: The workspace settings (OpenAgenticFramework#572), per tenant; none is off.
        self._settings: dict[str, AssistantSettings] = {}
        #: The audit entries ``update_settings`` recorded.
        self.settings_audit: list[AuditEntry] = []
        #: The audit entries ``update_conversation_settings`` recorded (OpenAgenticFramework#591).
        self.conversation_settings_audit: list[AuditEntry] = []
        #: Who may not publish which target (OpenAgenticFramework#634): ``(user, target)`` pairs
        #: scripted with ``script_may_publish(..., False)``. Anyone else may.
        self._may_not_publish: set[tuple[str, str]] = set()

    # --- control hooks (section 6) -------------------------------------------------------

    def set_status(self, status: AssistantStatus, tenant: str | None = None) -> None:
        """Script what ``status`` answers, for ``tenant`` or (``None``) every tenant."""
        self._status[tenant or "*"] = status

    def enable_workflows(self, workflows: WorkflowsApi | None = None) -> None:
        """Phase 4: the workflow modes start, and the workflow tools reach ``workflows`` (a
        ``FakeWorkflows``) through M08's public operations."""
        self._workflows = True
        if workflows is not None:
            self.workflows = workflows

    def fail_next(self, operation: str, code: str) -> None:
        if code not in STATUS:
            raise ValueError(f"not a code this fake raises: {code!r}")
        self._fail_next[operation] = code

    def install_assistant_package(self, version: str, identity_digest: str) -> None:
        """The installation stores a copy of the platform package ``oaf/assistant`` (amended
        2026-11-20, oaf-orchestrator#6): a run's first definition pins the newest stored copy."""
        self._assistant_packages.append((version, identity_digest))

    def script_non_assistant_run(self, run_id: str) -> None:
        """``run_id`` is a run of another kind (an agent run): its own credential asking for its
        definition is ``assistant.not_assistant_run``."""
        self._non_assistant_runs.add(run_id)

    def set_act_without_asking(self, on: bool, by: str, tenant: str) -> None:
        """Set the workspace setting as an admin session would (OpenAgenticFramework#572);
        ``get_assistant_definition`` reads it at every call."""
        self._settings[tenant] = AssistantSettings(
            act_without_asking=on, changed_by=by, changed_at=self.clock.now()
        )

    def _ends_at(self, stored: AssistantSettings) -> datetime | None:
        """When a stored *on* switches itself off (amended 2026-12-02, OpenAgenticFramework#572):
        its turn-on ``changed_at`` plus ``ACT_WITHOUT_ASKING_LIFETIME``."""
        if not stored.act_without_asking or stored.changed_at is None:
            return None
        return stored.changed_at + ACT_WITHOUT_ASKING_LIFETIME

    def _effective(self, tenant: str) -> AssistantSettings:
        """The setting as it acts: on only while its changer is still admin+ (it answers in their
        name) **and before its 24 hours end**, so a lapsed setting reads off everywhere, the
        banner and the definition included. Reads only: ``_record_end`` writes."""
        stored = self._settings.get(tenant, AssistantSettings())
        ends_at = self._ends_at(stored)
        on = (
            ends_at is not None
            and self.clock.now() < ends_at
            and self._roles.get((tenant, stored.changed_by or "")) in {"admin", "owner"}
        )
        return AssistantSettings(
            act_without_asking=on,
            changed_by=stored.changed_by,
            changed_at=stored.changed_at,
            ends_at=ends_at if on else None,
        )

    def _record_end(self, ctx: TenantContext) -> None:
        """The first settings read or change after the 24 hours end stores it off and records
        ``assistant.settings.lapsed`` once, under the request's own actor and source (M13 binds
        an entry to its context); ``ended_at`` is the exact end."""
        stored = self._settings.get(ctx.tenant_id, AssistantSettings())
        ends_at = self._ends_at(stored)
        if ends_at is None or self.clock.now() < ends_at:
            return
        self._settings[ctx.tenant_id] = stored.model_copy(update={"act_without_asking": False})
        self.settings_audit.append(
            AuditEntry(
                tenant_id=ctx.tenant_id,
                actor=ctx.actor,
                source=ctx.source,
                action="assistant.settings.lapsed",
                target_kind="workspace",
                target_id=ctx.tenant_id,
                before={"act_without_asking": True},
                after={
                    "act_without_asking": False,
                    "enabled_by": stored.changed_by,
                    "enabled_at": stored.changed_at.isoformat() if stored.changed_at else None,
                    "ended_at": ends_at.isoformat(),
                },
                at=self.clock.now(),
                request_id=ctx.request_id,
            )
        )

    async def get_settings(self, ctx: TenantContext) -> AssistantSettings:
        self._maybe_fail("get_settings")
        self._kinds(ctx, {"session"})
        self._record_end(ctx)
        return self._effective(ctx.tenant_id)

    async def update_settings(
        self, ctx: TenantContext, settings: AssistantSettingsIn
    ) -> AssistantSettings:
        self._maybe_fail("update_settings")
        # Session only, admin+: an API key, a delegation, a job and every run are refused
        # whatever role stands behind them.
        if ctx.credential != "session" or not self._is_admin(ctx):
            raise _error("auth.forbidden")
        # A no-op only when both the stored and the effective value already equal the request. A
        # setting that lapsed with its admin's role is stored on but reads off, so another admin
        # turning it on re-records who did it, and turning it off clears the stored value -- else
        # the enabler regaining the role would silently turn it back on after an explicit off.
        # Both are audited.
        self._record_end(ctx)
        stored = self._settings.get(ctx.tenant_id, AssistantSettings())
        effective = self._effective(ctx.tenant_id)
        wanted = settings.act_without_asking
        if stored.act_without_asking == wanted and effective.act_without_asking == wanted:
            return effective
        before = stored
        after = AssistantSettings(
            act_without_asking=settings.act_without_asking,
            changed_by=ctx.actor.id,
            changed_at=self.clock.now(),
        )
        self._settings[ctx.tenant_id] = after
        after = self._effective(ctx.tenant_id)
        self.settings_audit.append(
            AuditEntry(
                tenant_id=ctx.tenant_id,
                actor=ctx.actor,
                source=ctx.source,
                action="assistant.settings.updated",
                target_kind="workspace",
                target_id=ctx.tenant_id,
                before={"act_without_asking": before.act_without_asking},
                after={"act_without_asking": after.act_without_asking},
                at=self.clock.now(),
                request_id=ctx.request_id,
            )
        )
        return after

    async def update_conversation_settings(
        self, ctx: TenantContext, conversation_id: str, settings: ConversationSettingsIn
    ) -> Conversation:
        self._maybe_fail("update_conversation_settings")
        # Session only: an API key, a delegation, a job and every run are refused whatever role
        # stands behind them, so the assistant can never turn it on.
        if ctx.credential != "session":
            raise _error("auth.forbidden")
        conv = self._owned(ctx, conversation_id)
        if self._roles.get((ctx.tenant_id, ctx.actor.id)) not in {"builder", "admin", "owner"}:
            raise _error("auth.forbidden")
        if conv.row.state != "open":
            raise _error("assistant.conversation_closed")
        changing = conv.row.mode in CHANGE_MODES
        if conv.row.mode not in BUILD_MODES and not changing:
            raise _error("assistant.build_switch_unavailable")
        wanted = settings.build_without_asking
        # *Change and publish without asking* (OpenAgenticFramework#634): turning it on needs the
        # target's publish permission too; turning it off never does.
        if changing and wanted and not self._may_publish(conv.row.user_id, conv.row.target_id):
            raise _error("auth.forbidden")
        if conv.row.build_without_asking == wanted:
            return conv.row
        before = conv.row.build_without_asking
        conv.row = conv.row.model_copy(
            update={
                "build_without_asking": wanted,
                "build_without_asking_at": self.clock.now() if wanted else None,
            }
        )
        self.conversation_settings_audit.append(
            AuditEntry(
                tenant_id=ctx.tenant_id,
                actor=ctx.actor,
                source=ctx.source,
                action="assistant.conversation.settings_updated",
                target_kind="conversation",
                target_id=conv.row.id,
                before={"build_without_asking": before},
                after=(
                    {
                        "build_without_asking": wanted,
                        "mode": conv.row.mode,
                        "target_id": conv.row.target_id,
                    }
                    if changing
                    else {"build_without_asking": wanted}
                ),
                at=self.clock.now(),
                request_id=ctx.request_id,
            )
        )
        return conv.row

    def _may_publish(self, user_id: str, target_id: str | None) -> bool:
        return target_id is not None and (user_id, target_id) not in self._may_not_publish

    def script_may_publish(self, user_id: str, target_id: str, allowed: bool) -> None:
        """Whether ``user_id`` holds ``agent.publish`` / ``workflow.publish`` on ``target_id``
        (section 6, OpenAgenticFramework#634). Unscripted, they do."""
        if allowed:
            self._may_not_publish.discard((user_id, target_id))
        else:
            self._may_not_publish.add((user_id, target_id))

    def _change_waiver(self, tenant: str, conv: Any) -> ChangeWaiver | None:
        """A change conversation's switch while on (OpenAgenticFramework#634), read at every
        call: absent unless the user is still builder+ and may still publish the target, and
        absent for a target that cannot be read."""
        if conv.row.mode not in CHANGE_MODES or conv.row.build_without_asking_at is None:
            return None
        if self._roles.get((tenant, conv.row.user_id)) not in {"builder", "admin", "owner"}:
            return None
        target_id = conv.row.target_id
        target = None if target_id is None else self._targets.get(target_id)
        if target is None or target.gone or target.tenant != tenant:
            return None
        if not self._may_publish(conv.row.user_id, target_id):
            return None
        kind = "agent" if conv.row.mode == "change_agent" else "workflow"
        if not str(target_id).startswith("agt_" if kind == "agent" else "wf_"):
            return None
        return ChangeWaiver(
            owner=conv.row.user_id,
            target_kind=kind,
            target_id=str(target_id),
            without_asking_at=conv.row.build_without_asking_at,
        )

    def _build_waiver(self, tenant: str, conv: Any) -> BuildWaiver | None:
        """The build conversation's facts (OpenAgenticFramework#591), read at every call."""
        if conv.row.mode not in BUILD_MODES:
            return None
        if self._roles.get((tenant, conv.row.user_id)) not in {"builder", "admin", "owner"}:
            return None
        created = sorted(
            {
                c.row.target_id
                for c in self._changes.values()
                if c.tenant == tenant
                and c.row.conversation_id == conv.row.id
                and c.row.operation_id in {"createAgent", "createWorkflow"}
            }
        )
        unpublished = []
        for target_id in created:
            target = self._targets.get(target_id)
            # A target that cannot be read (gone, another tenant's) is left out, never assumed
            # unpublished.
            if target is None or target.gone or target.tenant != tenant or target.published:
                continue
            unpublished.append(target_id)
        return BuildWaiver(
            owner=conv.row.user_id,
            created=created,
            unpublished=unpublished,
            without_asking_at=conv.row.build_without_asking_at,
        )

    def _act_without_asking(self, tenant: str, conv: Any) -> ActWithoutAsking | None:
        # It answers in its changer's name, so it lapses with their role (``_effective``).
        current = self._effective(tenant)
        if not current.act_without_asking:
            return None
        assert current.changed_by is not None and current.changed_at is not None
        targets = {
            c.row.target_id
            for c in self._changes.values()
            if c.tenant == tenant
            and c.row.conversation_id == conv.row.id
            and c.row.operation_id in {"createAgent", "createWorkflow"}
        }
        if conv.row.target_id:
            targets.add(conv.row.target_id)
        return ActWithoutAsking(
            enabled_by=current.changed_by, enabled_at=current.changed_at, targets=sorted(targets)
        )

    def set_role(self, tenant: str, user_id: str, role: Role) -> None:
        self._roles[(tenant, user_id)] = role

    def add_target(self, tenant: str, target_id: str, revision: int = 1) -> None:
        """A target (an agent) that exists in ``tenant`` at ``revision``."""
        self._targets[target_id] = _Target(tenant=tenant, revision=revision)

    def bump_revision(self, target_id: str) -> int:
        """Another person's edit: the target's revision moves on."""
        target = self._targets[target_id]
        target.revision += 1
        return target.revision

    def edit_target(self, target_id: str, fields: Mapping[str, Any]) -> tuple[dict[str, Any], int]:
        """An edit of the target's draft, as M06 makes it: the fields' values before it (with the
        revision it started from, ``before[REVISION_KEY]``) and the revision after it."""
        target = self._targets[target_id]
        before: dict[str, Any] = {k: copy.deepcopy(target.fields.get(k)) for k in fields}
        before[REVISION_KEY] = target.revision
        target.fields.update(copy.deepcopy(dict(fields)))
        target.revision += 1
        return before, target.revision

    def target_fields(self, target_id: str) -> dict[str, Any]:
        """A copy of the target's draft fields."""
        return copy.deepcopy(self._targets[target_id].fields)

    def publish_target(self, target_id: str) -> None:
        """The target now has a published version."""
        self._targets[target_id].published = True

    def script_published(self, target_id: str) -> None:
        """The target has been published (section 6, OpenAgenticFramework#591): it leaves
        ``build_waiver.unpublished`` at the next definition. The fake never unpublishes, so
        "published" here is "has ever been published"."""
        self.publish_target(target_id)

    def revision(self, target_id: str) -> int | None:
        """The target's current revision; ``None`` once it is gone."""
        target = self._targets.get(target_id)
        return None if target is None or target.gone else target.revision

    def script_audit(
        self,
        request_id: str,
        actor_run: str,
        operation_id: str,
        before: Mapping[str, Any] | None,
        after: Mapping[str, Any] | None,
        *,
        tenant: str,
        target_id: str,
        target_kind: str = "agent",
        source: AuditSource = "assistant",
        actor_kind: Literal["run", "user"] = "run",
    ) -> AuditEntry:
        """The audit entry the receiving module wrote for one call (what ``M13.query_audit``
        returns for its ``request_id``). ``actor_run`` is the actor's id: a run's id, or a user's
        with ``actor_kind="user"``."""
        entry = AuditEntry(
            tenant_id=tenant,
            actor=Actor(kind=actor_kind, id=actor_run),
            source=source,
            action=_audit_action(operation_id),
            target_kind=target_kind,
            target_id=target_id,
            before=None if before is None else dict(before),
            after=None if after is None else dict(after),
            at=self.clock.now(),
            request_id=request_id,
        )
        self._audit[(tenant, request_id)] = entry
        return entry

    async def script_reply(
        self,
        conversation_id: str,
        turns: Sequence[Message],
        changes: Iterable[ChangeIn] = (),
    ) -> list[Change]:
        """Turns and changes as if the conversation's run had made them."""
        conv = self._conversations[conversation_id]
        run = self._run_ctx(conv)
        await self.append_turns(run, conversation_id, conv.row.run_id, list(turns))
        return [await self.record_change(run, conversation_id, c) for c in changes]

    def close(self, conversation_id: str) -> None:
        """The conversation's run ended (limit, failure, idle): the ``run.run.*`` consumer."""
        conv = self._conversations[conversation_id]
        conv.row = conv.row.model_copy(update={"state": "closed"})

    def allowed_operations(self, conversation_id: str) -> frozenset[str]:
        """What the conversation's run scope records as ``allowed_operations`` (R12)."""
        return self._conversations[conversation_id].allowed_operations

    def conversation(self, conversation_id: str) -> Conversation:
        return self._conversations[conversation_id].row

    def conversation_tenant(self, conversation_id: str) -> str:
        """The tenant the conversation belongs to."""
        return self._conversations[conversation_id].tenant

    def conversation_of_run(self, tenant: str, run_id: str) -> Conversation | None:
        """The conversation whose assistant run is ``run_id``, if any."""
        conversation_id = self._runs.get((tenant, run_id))
        return None if conversation_id is None else self._conversations[conversation_id].row

    # --- helpers ---------------------------------------------------------------------------

    def _maybe_fail(self, operation: str) -> None:
        code = self._fail_next.pop(operation, None)
        if code is not None:
            raise _error(code)

    def _emit(self, tenant: str, type_: str, payload: dict[str, Any]) -> None:
        self.events.append((tenant, type_, payload))

    @staticmethod
    def _kinds(ctx: TenantContext, kinds: set[str]) -> None:
        if ctx.credential not in kinds:
            raise _kind_refused()

    def _is_admin(self, ctx: TenantContext) -> bool:
        return self._roles.get((ctx.tenant_id, ctx.actor.id)) in {"admin", "owner"}

    def _run_ctx(self, conv: _Conversation) -> TenantContext:
        return TenantContext(
            tenant_id=conv.tenant,
            actor=Actor(kind="run", id=conv.row.run_id),
            credential="run",
            credential_hash=_PLANTED_HASH,
            source="assistant",
            request_id=new_id("req"),
        )

    def _find(self, ctx: TenantContext, conversation_id: str) -> _Conversation:
        conv = self._conversations.get(conversation_id)
        if conv is None or conv.tenant != ctx.tenant_id:
            raise _error("assistant.conversation_not_found")
        return conv

    def _readable(self, ctx: TenantContext, conversation_id: str) -> _Conversation:
        """The owner, a tenant admin, or the conversation's own run."""
        conv = self._find(ctx, conversation_id)
        if ctx.credential == "run":
            if ctx.actor.id != conv.row.run_id:
                raise _error("assistant.conversation_not_found")
        elif conv.row.user_id != ctx.actor.id and not self._is_admin(ctx):
            raise _error("assistant.conversation_not_found")
        return conv

    def _own_run(self, ctx: TenantContext, conversation_id: str) -> _Conversation:
        conv = self._find(ctx, conversation_id)
        if ctx.actor.id != conv.row.run_id:
            raise _error("assistant.conversation_not_found")
        return conv

    def _owned(self, ctx: TenantContext, conversation_id: str) -> _Conversation:
        """The owner only; an admin who may read it is refused, anyone else told it is not
        there."""
        conv = self._find(ctx, conversation_id)
        if conv.row.user_id != ctx.actor.id:
            if self._is_admin(ctx):
                raise _error("auth.forbidden")
            raise _error("assistant.conversation_not_found")
        return conv

    def _status_of(self, tenant: str) -> AssistantStatus:
        return self._status.get(tenant) or self._status.get("*") or Ready(model=DEFAULT_MODEL)

    def _undoable_now(self, change: _Change) -> bool:
        row = change.row
        return (
            row.state == "applied"
            and row.reversing_call is not None
            and not self._superseded(change)
        )

    def _superseded(self, change: _Change) -> bool:
        row = change.row
        target = self._targets.get(row.target_id)
        if target is None or target.gone or target.revision != row.revision_after:
            return True
        call = row.reversing_call
        return call is not None and call.operation_id in _DELETES and target.published

    def _view(self, change: _Change) -> Change:
        """A copy: a caller that changes what it was handed changes nothing the fake keeps."""
        return change.row.model_copy(update={"undoable": self._undoable_now(change)}, deep=True)

    def _set_state(self, change: _Change, state: ChangeState) -> None:
        change.row = change.row.model_copy(update={"state": state})

    # --- Assistant: status and conversations ----------------------------------------------

    async def status(self, ctx: TenantContext) -> AssistantStatus:
        self._maybe_fail("status")
        self._kinds(ctx, {"session"})
        return self._status_of(ctx.tenant_id)

    async def start_conversation(
        self, ctx: TenantContext, mode: Mode, target: str | None
    ) -> Conversation:
        self._maybe_fail("start_conversation")
        self._kinds(ctx, {"session"})
        status = self._status_of(ctx.tenant_id)
        if status.state == "needs_provider":
            raise _error("assistant.needs_provider")
        if status.state == "model_cannot_use_tools":
            raise _error("assistant.model_cannot_use_tools", model=status.model.model_dump())
        if mode in PHASE_4_MODES and not self._workflows:
            raise _error("assistant.mode_unavailable", mode=mode)
        if mode in TARGETED_MODES or target is not None:
            found = None if target is None else self._targets.get(target)
            if found is None or found.gone or found.tenant != ctx.tenant_id:
                raise _error("assistant.target_not_found")
        row = Conversation(
            id=new_id("asc"),
            user_id=ctx.actor.id,
            mode=mode,
            target_id=target,
            run_id=new_id("run"),
            state="open",
            created_at=self.clock.now(),
        )
        self._conversations[row.id] = _Conversation(
            tenant=ctx.tenant_id,
            row=row,
            allowed_operations=ASSISTANT_ALLOWED_OPERATIONS,
            provider_ref=status.model,
            platform_tools={
                tool: op
                for tool, op in ASSISTANT_TOOLS.items()
                if self._workflows or tool not in WORKFLOW_TOOLS
            },
        )
        self._runs[(ctx.tenant_id, row.run_id)] = row.id
        self._emit(
            ctx.tenant_id,
            "assistant.conversation.started",
            {"conversation_id": row.id, "mode": mode, "target_id": target, "run_id": row.run_id},
        )
        return row

    async def send_message(self, ctx: TenantContext, conversation_id: str, text: str) -> Accepted:
        self._maybe_fail("send_message")
        self._kinds(ctx, {"session"})
        conv = self._owned(ctx, conversation_id)
        if conv.row.state != "open":
            raise _error("assistant.conversation_closed")
        conv.seq += 1
        return Accepted(seq=conv.seq)

    async def list_turns(
        self, ctx: TenantContext, conversation_id: str, params: PageParams
    ) -> Page[Turn]:
        self._maybe_fail("list_turns")
        self._kinds(ctx, {"session", "run"})
        conv = self._readable(ctx, conversation_id)
        after = 0
        if params.cursor is not None:
            position = decode_cursor(params.cursor, ctx)
            after = int(position.get("after", 0))
        rest = [t for t in conv.turns if t.seq > after]
        items = rest[: params.limit]
        more = len(rest) > params.limit
        cursor = encode_cursor({"after": items[-1].seq}, ctx) if more and items else None
        return Page[Turn](items=items, next_cursor=cursor)

    async def append_turns(
        self, ctx: TenantContext, conversation_id: str, run_id: str, turns: list[Message]
    ) -> None:
        self._maybe_fail("append_turns")
        self._kinds(ctx, {"run"})
        conv = self._own_run(ctx, conversation_id)
        if run_id != ctx.actor.id:
            raise _error("auth.forbidden")
        for message in turns:
            seq = len(conv.turns) + 1
            conv.turns.append(
                Turn(
                    id=new_id("atn"),
                    conversation_id=conversation_id,
                    seq=seq,
                    run_id=run_id,
                    message=message,
                    created_at=self.clock.now(),
                )
            )

    # --- the workflow tools (phase 4, P4S-34) --------------------------------------------

    async def workflow_tool(
        self, ctx: TenantContext, conversation_id: str, tool: str, **args: Any
    ) -> WorkflowCall:
        """One workflow tool or tool step, as the conversation's run makes it: section 3's
        operation for ``tool``, on M08's public API, with the run's own credential (M08 checks
        its on-behalf-of scope). ``args`` are the operation's: ``name`` (and ``description``,
        ``graph``) for ``createWorkflow``; ``workflow_id`` for the rest; ``if_match`` and the
        whole changed ``graph`` for the five editing tools and ``if_match`` for publish;
        ``input`` for a test run; ``approved_action_id`` for the two confirmed calls; ``body``
        for the two expression checks."""
        self._kinds(ctx, {"run"})
        conv = self._own_run(ctx, conversation_id)
        if conv.row.state != "open":
            raise _error("assistant.conversation_closed")
        if not self._workflows or self.workflows is None:
            raise _error("assistant.mode_unavailable", mode=conv.row.mode)
        if tool not in WORKFLOW_TOOLS:
            raise ValueError(f"not a workflow tool: {tool!r}")
        operation = ASSISTANT_TOOLS[tool]
        if operation not in M08_OPERATIONS:
            raise ValueError(f"{tool!r} calls {operation}, M09's confirmation gate, not M08")
        if operation not in conv.allowed_operations:
            raise _error("auth.forbidden")  # never reached: the scope holds every M08 operation
        body = {k: copy.deepcopy(v) for k, v in args.items()}
        answer = await self._call_workflows(self.workflows, ctx, operation, args)
        call = WorkflowCall(
            conversation_id=conversation_id,
            tool=tool,
            operation_id=operation,
            body=body,
            answer=answer,
        )
        self.workflow_calls.append(call)
        return call

    @staticmethod
    async def _call_workflows(
        workflows: WorkflowsApi, ctx: TenantContext, operation: str, args: Mapping[str, Any]
    ) -> Any:
        """Section 3's operation on M08, nothing else: each tool reaches exactly its own."""
        wf = str(args.get("workflow_id", ""))
        match operation:
            case "createWorkflow":
                return await workflows.create_workflow(
                    ctx,
                    args["name"],
                    description=args.get("description", ""),
                    graph=args.get("graph"),
                )
            case "getWorkflow":
                return await workflows.get_workflow(ctx, wf)
            case "updateWorkflowDraft":
                # Each editing tool sends the whole changed graph with If-Match (P4S-34).
                return await workflows.update_draft(ctx, wf, args["if_match"], graph=args["graph"])
            case "acquireWorkflowLock":
                return await workflows.acquire_lock(ctx, wf)
            case "renewWorkflowLock":
                return await workflows.renew_lock(ctx, wf)
            case "releaseWorkflowLock":
                return await workflows.release_lock(ctx, wf)
            case "previewExpression":
                return await workflows.preview_expression(ctx, args["body"])
            case "checkExpression":
                return await workflows.check_expression(ctx, args["body"])
            case "listNodeKinds":
                return workflows.list_node_kinds()
            case "listRecipes":
                # Validated before use, never coerced: ``str(None)`` would search for "None" and
                # ``int(1.5)`` would answer one recipe (OpenAgenticFramework#743).
                q, limit = args.get("q"), args.get("limit", DEFAULT_RECIPE_LIMIT)
                if not isinstance(q, str):
                    raise _error("request.validation", field="q")
                if not isinstance(limit, int) or isinstance(limit, bool):
                    raise _error("request.validation", field="limit")
                return workflows.list_recipes(q, limit)
            case "startWorkflowTestRun":
                return await workflows.start_test_run(
                    ctx,
                    wf,
                    dict(args.get("input", {})),
                    approved_action_id=args.get("approved_action_id"),
                )
            case "publishWorkflow":
                return await workflows.publish(
                    ctx, wf, args["if_match"], approved_action_id=args.get("approved_action_id")
                )
            case "startWorkflowTriggers" | "stopWorkflowTriggers":
                return await workflows.set_triggers(
                    ctx,
                    wf,
                    operation == "startWorkflowTriggers",
                    version=args["version"],
                    approved_action_id=args.get("approved_action_id"),
                )
        raise ValueError(f"no M08 call for {operation}")  # pragma: no cover - M08_OPERATIONS

    # --- Assistant: the undo log ----------------------------------------------------------

    async def record_change(
        self, ctx: TenantContext, conversation_id: str, change: ChangeIn
    ) -> Change:
        self._maybe_fail("record_change")
        self._kinds(ctx, {"run"})
        conv = self._own_run(ctx, conversation_id)
        existing = self._by_request.get((ctx.tenant_id, change.request_id))
        if existing is not None:
            recorded = self._changes[existing]
            same = (
                recorded.row.conversation_id,
                recorded.row.operation_id,
                recorded.row.target_kind,
                recorded.row.target_id,
                recorded.row.revision_after,
            ) == (
                conversation_id,
                change.operation_id,
                change.target_kind,
                change.target_id,
                change.revision_after,
            )
            if not same:
                raise _error("assistant.change_not_recorded")
            return self._view(recorded)  # one change per forward call
        entry = self._audit.get((ctx.tenant_id, change.request_id))
        if (
            entry is None
            or entry.actor.kind != "run"
            or entry.actor.id != conv.row.run_id
            or entry.source != "assistant"
            or entry.target_id != change.target_id
            or entry.target_kind != change.target_kind
            or entry.action != _audit_action(change.operation_id)
        ):
            raise _error("assistant.change_not_recorded")
        audited = audited_revision(entry)
        if audited is not None and audited != change.revision_after:
            # The revision is the audit's, not the box's.
            raise _error("assistant.change_not_recorded")
        reversal = derive_reversal(entry, change)
        row = Change(
            id=new_id("ach"),
            conversation_id=conversation_id,
            request_id=change.request_id,
            operation_id=change.operation_id,
            target_kind=change.target_kind,
            target_id=change.target_id,
            revision_after=change.revision_after,
            reversing_call=None if reversal is None else reversal.model_copy(deep=True),
            state="applied",
            undoable=reversal is not None,
            created_at=self.clock.now(),
        )
        recorded = _Change(
            tenant=ctx.tenant_id, user_id=conv.row.user_id, run_id=conv.row.run_id, row=row
        )
        self._changes[row.id] = recorded
        self._by_request[(ctx.tenant_id, change.request_id)] = row.id
        self._emit(
            ctx.tenant_id,
            "assistant.change.recorded",
            {
                "change_id": row.id,
                "conversation_id": conversation_id,
                "operation_id": change.operation_id,
                "target_kind": change.target_kind,
                "target_id": change.target_id,
            },
        )
        return self._view(recorded)

    async def _undo_context(
        self, ctx: TenantContext, run_id: str, call: ReversingCall
    ) -> UndoContextRecord:
        """Stands in for ``M01.on_behalf_of_undo_context``: refuses unless ``ctx`` is the
        session of the run's on-behalf-of user. The context is bound to the exact reversing call
        (its body digest and ``If-Match``), not only to its operation and target."""
        conversation_id = self._runs.get((ctx.tenant_id, run_id))
        if ctx.credential != "session" or conversation_id is None:
            raise _error("auth.forbidden")
        if self._conversations[conversation_id].row.user_id != ctx.actor.id:
            raise _error("auth.forbidden")
        record = UndoContextRecord(
            context=ctx.model_copy(update={"source": "assistant", "request_id": new_id("req")}),
            run_id=run_id,
            on_behalf_of_user_id=ctx.actor.id,
            operation_id=call.operation_id,
            target_id=call.target_id,
            body_digest=body_digest(call.body),
            if_match=call.if_match,
        )
        self.undo_contexts.append(record)
        return record

    def _make_reversal(self, undo: UndoContextRecord, call: ReversingCall) -> None:
        """The reversing call, as the receiving module (M06) sees it under the undo context."""
        if not undo.admits(call.operation_id, call.target_id, call.body, call.if_match):
            raise _error("auth.forbidden")
        role = self._roles.get((undo.context.tenant_id, undo.on_behalf_of_user_id))
        needed = _INVERSE_MIN_ROLE.get(call.operation_id)
        if role is None or needed is None or ROLE_ORDER.index(role) < ROLE_ORDER.index(needed):
            raise _error("auth.forbidden")
        target = self._targets.get(call.target_id)
        if target is None or target.gone or target.revision != call.if_match:
            raise _error("assistant.change_superseded")
        undo.used = True
        if call.operation_id in _DELETES:
            target.gone = True
        else:
            target.fields.update(copy.deepcopy(call.body))  # the audited before-values, restored
            target.revision += 1
        self.reversals.append(
            ReversalRecord(
                call=call.model_copy(deep=True),
                source=undo.context.source,
                on_behalf_of_user_id=undo.on_behalf_of_user_id,
                run_id=undo.run_id,
                admitted=frozenset({(undo.operation_id, undo.target_id)}),
            )
        )

    async def undo(self, ctx: TenantContext, change_id: str) -> Change:
        self._maybe_fail("undo")
        self._kinds(ctx, {"session"})
        change = self._changes.get(change_id)
        if change is None or change.tenant != ctx.tenant_id:
            raise _error("assistant.change_not_found")
        if change.user_id != ctx.actor.id:
            if self._is_admin(ctx):
                raise _error("auth.forbidden")
            raise _error("assistant.change_not_found")
        row = change.row
        call = row.reversing_call
        if row.state == "undone" or call is None:
            raise _error("assistant.change_not_undoable")
        if row.state == "superseded" or self._superseded(change):
            self._set_state(change, "superseded")
            raise _error("assistant.change_superseded")
        undo = await self._undo_context(ctx, change.run_id, call)
        self._make_reversal(undo, call)
        self._set_state(change, "undone")
        self._emit(
            ctx.tenant_id,
            "assistant.change.undone",
            {"change_id": row.id, "target_id": row.target_id},
        )
        return self._view(change)

    # --- Assistant: the onboarding profile ------------------------------------------------

    # --- the definition M9 reads at a claim (amended 2026-11-20, glue#377) -------------------

    async def build_mode(self, ctx: TenantContext) -> BuildMode | None:
        if ctx.credential != "run" or ctx.actor.kind != "run":
            return None
        conversation_id = self._runs.get((ctx.tenant_id, ctx.actor.id))
        if conversation_id is None:
            return None
        mode = self._conversations[conversation_id].row.mode
        return mode if mode in ("build_agent", "build_workflow") else None

    async def get_assistant_definition(
        self, ctx: TenantContext, run_id: str
    ) -> AssistantDefinition:
        self._maybe_fail("get_assistant_definition")
        self._kinds(ctx, {"run"})
        # The run id is checked against the credential's own run first, so another run's
        # credential learns nothing about ``run_id``: not its kind, not whether it exists.
        if ctx.actor.kind != "run" or ctx.actor.id != run_id:
            raise _error("auth.forbidden")
        if run_id in self._non_assistant_runs:
            raise _error("assistant.not_assistant_run")
        conversation_id = self._runs.get((ctx.tenant_id, run_id))
        if conversation_id is None:
            raise _error("auth.forbidden")
        conv = self._conversations[conversation_id]
        if conv.tool_pins is None:
            conv.tool_pins = self._pin_assistant_tools(conv.platform_tools)
        pinned = {pin.tool_id for pin in conv.tool_pins}
        return AssistantDefinition(
            prompt=ASSISTANT_PROMPTS[conv.row.mode],
            platform_tools=dict(conv.platform_tools),
            tool_pins=list(conv.tool_pins),
            # Only the draft tools this definition actually pins: a setting for an unpinned tool is
            # refused, and which tools are pinned depends on the conversation's platform_tools.
            tool_settings={
                # Both, on every tool of the set (owner decision 2026-11-27,
                # OpenAgenticFramework#571; the request tools since #548).
                tool_id: ToolUseSetting(approval_off=True, safe_after_untrusted=True)
                for tool_id in sorted(ASSISTANT_DRAFT_TOOLS & pinned)
            },
            memory_binding=MemoryBinding(
                kind="assistant_conversation", conversation_id=conv.row.id
            ),
            limits=ASSISTANT_LIMITS,
            provider_ref=conv.provider_ref,
            act_without_asking=self._act_without_asking(ctx.tenant_id, conv),
            build_waiver=self._build_waiver(ctx.tenant_id, conv),
            change_waiver=self._change_waiver(ctx.tenant_id, conv),
        )

    def _pin_assistant_tools(self, platform_tools: dict[str, str]) -> list[ToolPin]:
        """The run's package tools pinned to the newest stored ``oaf/assistant``; with none
        stored, ``platform.unavailable``: no box starts without its tools."""
        if not self._assistant_packages:
            raise _error("platform.unavailable")
        version, digest = max(self._assistant_packages, key=lambda copy: semver_key(copy[0]))
        return [
            ToolPin(
                package=ASSISTANT_PACKAGE,
                package_version=version,
                tool_id=tool,
                schema_version=1,
                identity_digest=digest,
            )
            for tool in sorted(set(platform_tools) & ASSISTANT_PACKAGE_TOOLS)
        ]

    def _profile_user(self, ctx: TenantContext) -> str:
        if ctx.credential == "run":
            conversation_id = self._runs.get((ctx.tenant_id, ctx.actor.id))
            if conversation_id is None:
                raise _error("auth.forbidden")
            return self._conversations[conversation_id].row.user_id
        return ctx.actor.id

    async def get_profile(self, ctx: TenantContext) -> OnboardingProfile:
        self._maybe_fail("get_profile")
        self._kinds(ctx, {"session"})
        return self._profiles.get(
            (ctx.tenant_id, ctx.actor.id), OnboardingProfile(user_id=ctx.actor.id)
        )

    async def save_profile(
        self, ctx: TenantContext, profile: OnboardingProfileIn
    ) -> OnboardingProfile:
        self._maybe_fail("save_profile")
        self._kinds(ctx, {"session", "run"})
        user_id = self._profile_user(ctx)
        key = (ctx.tenant_id, user_id)
        current = self._profiles.get(key, OnboardingProfile(user_id=user_id))
        update: dict[str, Any] = {
            name: value
            for name in ("user_type", "technical_level", "goals")
            if (value := getattr(profile, name)) is not None
        }
        # A skip wins first (amended 2026-11-27, OpenAgenticFramework#569): it is recorded whatever
        # else the save carries, and its ``question_asked`` counts nothing, so neither the
        # suggestion refusal nor the question limit can refuse it.
        asked = profile.question_asked and profile.skipped is not True
        if asked and "suggestion" in profile.model_fields_set:
            # A question counted is not the end of the wizard.
            raise ApiError("request.validation", status=422)
        if asked:
            if current.questions_asked >= MAX_ONBOARDING_QUESTIONS:
                raise _error("assistant.onboarding_question_limit")
            update["questions_asked"] = current.questions_asked + 1
        if profile.skipped is not None:
            update["skipped"] = profile.skipped
        ends = profile.skipped is True or (not asked and bool(update))
        if ends:
            update["completed"] = True
        # The suggestion is not an answer, so it is decided after ``ends`` (amended 2026-11-27,
        # OpenAgenticFramework#569), in the contract's order: a skip clears it; a counted question
        # leaves it; a completing save sets it, null when absent; a save of it alone sets it.
        sent_suggestion = "suggestion" in profile.model_fields_set
        if profile.skipped is True:
            update["suggestion"] = None
        elif asked:
            pass
        elif ends or sent_suggestion:
            update["suggestion"] = profile.suggestion
        saved = current.model_copy(update=update)
        self._profiles[key] = saved
        if ends and not current.completed:
            self._emit(
                ctx.tenant_id,
                "assistant.onboarding.completed",
                {
                    "user_id": user_id,
                    "skipped": saved.skipped,
                    "questions_asked": saved.questions_asked,
                },
            )
        return saved


class FakeAssistantInternal:
    """``AssistantInternalV1`` over a ``FakeAssistant``: M9's read of an assistant run's definition.

    The context is the one bound to the call (``bind_credential``, or the internal listener's
    resolver), never an argument, exactly as a handler mounted with ``mount_internal`` sees it.
    """

    def __init__(self, assistant: FakeAssistant) -> None:
        self.assistant = assistant

    async def get_assistant_definition(
        self, request: GetAssistantDefinitionRequest
    ) -> GetAssistantDefinitionResponse:
        ctx = current_tenant_context.get()
        if ctx is None:
            raise RuntimeError("FakeAssistantInternal is called with a bound credential")
        definition = await self.assistant.get_assistant_definition(ctx, request.run_id)
        return GetAssistantDefinitionResponse(definition=definition)
