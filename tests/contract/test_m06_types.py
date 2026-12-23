# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""M06's slice subset: ``FrozenAgent`` and its parts, the four actions, and the two declarations.

``test_get_frozen_never_changes_for_a_version`` (M06 section 7) runs against a minimal in-memory
``AgentDefinitions`` written here rather than against ``FakeAgents``, which the slice defers with
the rest of P3-0c. The point of the test is the **immutability of a published version**, and that
is a property of the type and of any store that honours it, so a store of twenty lines measures it
as well as a full fake would — and fails if ``FrozenAgent`` ever stops being frozen.

Every id, digest and hash here is planted.
"""

import json
from datetime import UTC, datetime
from decimal import Decimal
from typing import Any

import pytest
from pydantic import ConfigDict, SecretStr, ValidationError

from oaf_kernel.context import Actor, TenantContext
from oaf_kernel.contracts import m06_agents
from oaf_kernel.contracts.m01_identity import ROLE_ORDER, ActionSpec, Role, TargetRef
from oaf_kernel.contracts.m06_agents import (
    ACTIONS,
    ERROR_CODES,
    IDLE_PAUSE_DEFAULT_S,
    MAX_RUN_TIME_LONG_LIVED_DEFAULT_S,
    MAX_RUN_TIME_ONE_SHOT_DEFAULT_S,
    AgentConfiguration,
    AgentDefinitions,
    AgentEngineSettings,
    AgentExample,
    AgentLimits,
    AgentsInternalV1,
    AgentVersionRef,
    AppendTurnsRequest,
    AppendTurnsResponse,
    ApprovalView,
    ApprovalViewRequest,
    ApprovalViewResponse,
    ClassifyChangeRequest,
    ClassifyChangeResponse,
    ConversationTurn,
    CurrentPublishedRequest,
    CurrentPublishedResponse,
    FrozenAgent,
    GetFrozenRequest,
    GetFrozenResponse,
    GetTestSnapshotRequest,
    GetTestSnapshotResponse,
    LoadConversationRequest,
    LoadConversationResponse,
    MemorySettings,
    ModelChoice,
    ModelSettings,
    OpenThreadRequest,
    OpenThreadResponse,
    PinnedAgentTool,
    Thread,
    ThreadMessage,
    check_thread_key,
    default_limits,
)
from oaf_kernel.contracts.m09_orchestrator import ToolPin
from oaf_kernel.errors import ApiError, assert_known_code
from oaf_kernel.internal.contract import contract_id, declared_operations

AGENT = "agt_0190c0de00007000800000000000000a"
OTHER = "agt_0190c0de00007000800000000000000b"
PROVIDER = "prv_0190c0de00007000800000000000001a"
FALLBACK_PROVIDER = "prv_0190c0de00007000800000000000001b"
CONNECTION = "con_0190c0de00007000800000000000002a"
KNOWLEDGE = "kset_0190c0de00007000800000000000003a"

TOOL = ToolPin(
    package="oaf.email",
    package_version="1.2.0",
    tool_id="tool.send_email",
    schema_version=1,
    identity_digest="sha256:" + "a1" * 32,
)


def frozen(prompt: str = "Answer in one sentence.", *, model: str = "fixture-chat") -> FrozenAgent:
    return FrozenAgent(
        configuration=AgentConfiguration(name="Slice agent", prompt=prompt),
        examples=(AgentExample(input="hola", output="hello"),),
        model=ModelSettings(
            model=ModelChoice(provider_id=PROVIDER, model_name=model),
            fallback=(ModelChoice(provider_id=FALLBACK_PROVIDER, model_name="fixture-other"),),
            provider_ids=frozenset({PROVIDER, FALLBACK_PROVIDER}),
        ),
        engine_id="minimal",
        engine_version="1",
        engine_settings=AgentEngineSettings.model_validate({"verbosity": "low"}),
        tools=(PinnedAgentTool(pin=TOOL, approval_off=False, safe_after_untrusted=False),),
        child_agents=(AgentVersionRef(agent_id=OTHER, version=2),),
        knowledge_set_id=KNOWLEDGE,
        knowledge_mode="indexed",
        memory=MemorySettings(conversation=True, notes=True, notes_scope="thread"),
        limits=AgentLimits(max_steps=12, max_run_time_s=600),
        output_schema={"type": "object", "properties": {"answer": {"type": "string"}}},
        bound_connection_ids=frozenset({CONNECTION}),
        allowed_hosts=("api.example.test",),
        runner_labels=frozenset({"linux", "x86_64"}),
    )


def setting(settings: AgentEngineSettings, name: str) -> object:
    """One engine setting, read out of the extras mapping it is stored in."""
    extras = settings.__pydantic_extra__
    assert extras is not None
    return extras[name]


def ctx(tenant: str = "ten_a") -> TenantContext:
    return TenantContext(
        tenant_id=tenant,
        actor=Actor(kind="user", id="usr_1"),
        credential="session",
        credential_hash=SecretStr(f"planted-hash-{tenant}"),
        source="ui",
        request_id="req_1",
    )


class MinimalAgentDefinitions(AgentDefinitions):
    """The smallest store that honours the contract: versions are written once and never again.

    ``publish`` and ``stop`` are not part of the declared subset; they are here because a version
    can only be shown not to change if something else happens to the agent after it.

    Two things it has to get right, and both were wrong in its first draft:

    * **The next version number comes from the highest ever published, not from the current
      published one.** Deriving it from ``_current`` made publish → stop → publish reuse version 1,
      because ``stop`` returns the agent to a draft and clears that entry while keeping every
      version. The store then overwrote a published definition.
    * **Neither a read nor a write may alias the stored row** (see
      ``AgentDefinitions.get_frozen`` and ``FrozenAgent``). ``FrozenAgent`` refuses attribute
      assignment, but ``output_schema`` is a ``dict``: returning the row lets a reader edit a
      published version in place, and *keeping* what a publisher handed in leaves the publisher
      holding the nested dicts it built, because validation does not copy a value typed ``Any``.
      So it deep-copies in both directions.
    """

    def __init__(self) -> None:
        self._versions: dict[tuple[str, str, int], FrozenAgent] = {}
        self._highest: dict[tuple[str, str], int] = {}
        self._current: dict[tuple[str, str], int] = {}

    def publish(self, tenant: str, agent_id: str, definition: FrozenAgent) -> AgentVersionRef:
        version = self._highest.get((tenant, agent_id), 0) + 1
        key = (tenant, agent_id, version)
        if key in self._versions:  # pragma: no cover - the store would be broken
            raise AssertionError("a published version was written twice")
        # Deep on the way in as well: validation shares a value typed ``Any`` with whatever the
        # publisher built it from, so storing what was handed in leaves that handle live.
        self._versions[key] = definition.model_copy(deep=True)
        self._highest[(tenant, agent_id)] = version
        self._current[(tenant, agent_id)] = version
        return AgentVersionRef(agent_id=agent_id, version=version)

    def stop(self, tenant: str, agent_id: str) -> None:
        """Back to a draft: no current published version, every version kept."""
        self._current.pop((tenant, agent_id), None)

    async def get_frozen(self, ctx: TenantContext, ref: AgentVersionRef) -> FrozenAgent:
        found = self._versions.get((ctx.tenant_id, ref.agent_id, ref.version))
        if found is None:
            raise ApiError("agent.not_found", status=ERROR_CODES["agent.not_found"])
        return found.model_copy(deep=True)

    async def current_published(self, ctx: TenantContext, agent_id: str) -> AgentVersionRef:
        version = self._current.get((ctx.tenant_id, agent_id))
        if version is None:
            raise ApiError("agent.not_published", status=ERROR_CODES["agent.not_published"])
        return AgentVersionRef(agent_id=agent_id, version=version)


# --- the section 7 name --------------------------------------------------------------------------


async def test_get_frozen_never_changes_for_a_version() -> None:
    """A published version is immutable: later publishes, and later reads, see the same thing.

    Four ways a version could change are checked, because only the first is about the store:
    publishing over it, assigning to a field of the value a reader was handed, **writing into one
    of its mappings**, and reading it twice. The third is the one ``frozen=True`` does not stop —
    ``output_schema`` is a ``dict`` — so it is the store's obligation, and an earlier version of
    this test did not reach it: it checked attribute assignment only, and its ``before`` value was
    the stored object itself, so an aliasing store would have compared equal to itself.

    **The nested edit is not decoration**, and what it does and does not catch was measured. A
    store that returned ``model_validate(model_dump())`` passes it, correctly: ``model_dump``
    copies nested containers, so that value shares nothing either. What it catches is a store that
    returns its row — at any depth. ``test_a_publisher_keeps_no_handle_on_a_published_version``
    covers the other direction, which is the one a read-side copy cannot reach.
    """
    store = MinimalAgentDefinitions()
    first = frozen("Answer in one sentence.")
    v1 = store.publish("ten_a", AGENT, first)
    assert v1 == AgentVersionRef(agent_id=AGENT, version=1)

    before = await store.get_frozen(ctx(), v1)
    assert before == first

    v2 = store.publish("ten_a", AGENT, frozen("Answer in three sentences.", model="fixture-new"))
    assert v2.version == 2
    assert (await store.get_frozen(ctx(), v2)).configuration.prompt == "Answer in three sentences."

    after = await store.get_frozen(ctx(), v1)
    assert after == before
    assert after.configuration.prompt == "Answer in one sentence."
    assert after.model.model.model_name == "fixture-chat"

    # A reader cannot write through what it was handed, so a later reader sees the same version.
    with pytest.raises(ValidationError):
        after.configuration.name = "something else"  # type: ignore[misc]
    with pytest.raises(ValidationError):
        after.summary_only = True  # type: ignore[misc]
    assert await store.get_frozen(ctx(), v1) == before

    # The two mapping fields are what ``frozen`` does not protect: editing them succeeds on the
    # value in hand. Both edits are asserted to have taken effect on ``after``, so the re-read
    # below is a measurement of the store handing out a copy and not of the edits failing.
    assert after.output_schema is not None
    after.output_schema["type"] = "string"
    # And one level down, which is the edit a store that merely re-validated would let through:
    # ``model_dump`` and ``model_validate`` build a new outer mapping and **share** the values
    # under it, because they are typed ``Any``. Only a deep copy separates them.
    after.output_schema["properties"]["answer"]["type"] = "integer"
    assert setting(after.engine_settings, "verbosity") == "low"
    after.engine_settings.__pydantic_extra__["verbosity"] = "high"  # type: ignore[index]
    assert after.output_schema["type"] == "string"
    assert setting(after.engine_settings, "verbosity") == "high"

    reread = await store.get_frozen(ctx(), v1)
    assert reread is not after  # two reads never share one object
    assert reread == before
    assert reread.output_schema is not None
    assert reread.output_schema["type"] == "object"
    assert reread.output_schema["properties"]["answer"]["type"] == "string"
    assert setting(reread.engine_settings, "verbosity") == "low"

    # And the store's own row, read directly rather than through ``get_frozen``: the strongest
    # form of the claim, because a re-read could in principle be satisfied by a store that rebuilt
    # a third copy from an already-edited row.
    held = store._versions[("ten_a", AGENT, 1)]
    assert held.output_schema is not None
    assert held.output_schema["type"] == "object", "the stored row was edited through a read"
    assert held.output_schema["properties"]["answer"]["type"] == "string"
    assert setting(held.engine_settings, "verbosity") == "low"

    # Another tenant's read of the same ref finds nothing: no definition crosses a tenant.
    with pytest.raises(ApiError) as raised:
        await store.get_frozen(ctx("ten_b"), v1)
    assert raised.value.code == "agent.not_found"


async def test_current_published_follows_publish_and_stop() -> None:
    store = MinimalAgentDefinitions()
    with pytest.raises(ApiError) as raised:
        await store.current_published(ctx(), AGENT)
    assert (raised.value.code, raised.value.status) == ("agent.not_published", 409)

    store.publish("ten_a", AGENT, frozen())
    store.publish("ten_a", AGENT, frozen("v2"))
    assert await store.current_published(ctx(), AGENT) == AgentVersionRef(agent_id=AGENT, version=2)

    store.stop("ten_a", AGENT)
    with pytest.raises(ApiError):
        await store.current_published(ctx(), AGENT)
    # Stopping returns the agent to a draft and keeps its versions (section 7's own wording).
    assert await store.get_frozen(ctx(), AgentVersionRef(agent_id=AGENT, version=2)) is not None


async def test_a_publisher_keeps_no_handle_on_a_published_version() -> None:
    """The write side of the same rule, and the one a read-side copy cannot reach.

    Validating ``{"output_schema": {"properties": nested}}`` does **not** copy ``nested`` — it is
    typed ``Any`` — so a store that keeps the ``FrozenAgent`` it was handed leaves the publisher
    holding a live handle on a published version. Measured, not assumed: this is construction from
    a caller's own object, which is a different case from a round trip through ``model_dump``.
    """
    store = MinimalAgentDefinitions()
    nested = {"answer": {"type": "string"}}
    definition = FrozenAgent.model_validate(
        {**frozen().model_dump(), "output_schema": {"properties": nested}}
    )
    assert definition.output_schema is not None
    # The handle really is live on the value the publisher built, which is what makes this a test.
    nested["answer"]["type"] = "integer"
    assert definition.output_schema["properties"]["answer"]["type"] == "integer"

    ref = store.publish("ten_a", AGENT, definition)
    nested["answer"]["type"] = "boolean"
    published = await store.get_frozen(ctx(), ref)
    assert published.output_schema is not None
    assert published.output_schema["properties"]["answer"]["type"] == "integer"


async def test_publishing_after_a_stop_never_reuses_a_version_number() -> None:
    """The ordinary continuation of the test above, and the one that found the store's own defect:
    a next version derived from the *current published* version restarts at 1 after a stop, and
    overwrites a published definition that section 7 says is kept."""
    store = MinimalAgentDefinitions()
    first = store.publish("ten_a", AGENT, frozen("v1"))
    store.stop("ten_a", AGENT)
    second = store.publish("ten_a", AGENT, frozen("v2"))

    assert (first.version, second.version) == (1, 2)
    assert (await store.get_frozen(ctx(), first)).configuration.prompt == "v1"
    assert (await store.get_frozen(ctx(), second)).configuration.prompt == "v2"
    assert await store.current_published(ctx(), AGENT) == second


# --- the types -----------------------------------------------------------------------------------


def test_a_version_ref_compares_and_hashes_by_value() -> None:
    a = AgentVersionRef(agent_id=AGENT, version=3)
    assert a == AgentVersionRef(agent_id=AGENT, version=3)
    assert a != AgentVersionRef(agent_id=AGENT, version=4)
    assert len({a, AgentVersionRef(agent_id=AGENT, version=3)}) == 1
    with pytest.raises(ValidationError):
        AgentVersionRef(agent_id=AGENT, version=0)


def test_every_collection_of_a_frozen_agent_may_be_empty() -> None:
    """The thin slice's first agent has no tools, no children, no knowledge and no examples."""
    bare = FrozenAgent(
        configuration=AgentConfiguration(name="Minimal", prompt="Say hello."),
        model=ModelSettings(
            model=ModelChoice(provider_id=PROVIDER, model_name="fixture-chat"),
            provider_ids=frozenset({PROVIDER}),
        ),
        engine_id="minimal",
        engine_version="1",
    )
    assert bare.examples == ()
    assert bare.tools == ()
    assert bare.child_agents == ()
    assert bare.bound_connection_ids == frozenset()
    assert bare.runner_labels == frozenset()
    assert bare.allowed_hosts == ()
    assert bare.knowledge_set_id is None and bare.knowledge_mode is None
    assert bare.engine_settings.names() == frozenset()
    assert bare.limits == AgentLimits()
    assert bare.memory == MemorySettings()
    assert bare.output_schema is None
    assert bare.installation_id is None
    assert bare.summary_only is False
    assert bare.long_lived is False


def test_a_version_frozen_before_long_lived_reads_back_one_shot_with_the_default_pause() -> None:
    """oaf-kernel#175 is additive: a stored definition with neither ``long_lived`` nor
    ``limits.idle_pause_s`` validates, one-shot, with P3S-10's 10-minute pause."""
    stored = {
        "configuration": {"name": "Old", "prompt": "p"},
        "model": {
            "model": {"provider_id": PROVIDER, "model_name": "fixture-chat"},
            "provider_ids": [PROVIDER],
        },
        "engine_id": "minimal",
        "engine_version": "1",
        "limits": {"max_steps": 50, "max_run_time_s": 900},
    }
    old = FrozenAgent.model_validate(stored)
    assert old.long_lived is False
    assert old.limits.idle_pause_s == IDLE_PAUSE_DEFAULT_S == 600
    assert FrozenAgent.model_validate(old.model_dump(mode="json")) == old


def test_a_default_definition_still_validates_under_the_model_from_before_the_fields() -> None:
    """Review round 2 of oaf-kernel#178: a dependent pinned to the older kernel forbids extra
    fields. ``long_lived`` and ``idle_pause_s`` are written only when they differ from the default,
    so a one-shot definition with the default pause dumps to exactly what the old model reads. The
    old model is a copy of the fields as they were, with ``extra="forbid"``."""
    from pydantic import create_model

    old_limits = create_model(
        "OldAgentLimits",
        __config__=ConfigDict(frozen=True, extra="forbid"),
        max_steps=(int | None, None),
        max_run_time_s=(int | None, None),
        max_spend=(Decimal | None, None),
    )
    old_fields: dict[str, Any] = {
        name: (info.annotation, info)
        for name, info in FrozenAgent.model_fields.items()
        if name not in ("long_lived", "limits")
    }
    old_frozen = create_model(
        "OldFrozenAgent",
        __config__=ConfigDict(frozen=True, extra="forbid"),
        limits=(old_limits, old_limits()),
        **old_fields,
    )
    base = FrozenAgent(
        configuration=AgentConfiguration(name="Minimal", prompt="Say hello."),
        model=ModelSettings(
            model=ModelChoice(provider_id=PROVIDER, model_name="fixture-chat"),
            provider_ids=frozenset({PROVIDER}),
        ),
        engine_id="minimal",
        engine_version="1",
        limits=AgentLimits(max_steps=50, max_run_time_s=900),
    )
    for dumped in (base.model_dump(), json.loads(base.model_dump_json())):
        assert "long_lived" not in dumped and "idle_pause_s" not in dumped["limits"]
        old_frozen.model_validate(dumped)  # the older reader accepts it
        assert FrozenAgent.model_validate(dumped) == base
    # A value that differs is written, and the older reader refuses it rather than misread it.
    changed = base.model_copy(
        update={"long_lived": True, "limits": AgentLimits(max_steps=50, idle_pause_s=120)}
    )
    dumped = changed.model_dump(mode="json")
    assert dumped["long_lived"] is True and dumped["limits"]["idle_pause_s"] == 120
    with pytest.raises(ValidationError):
        old_frozen.model_validate(dumped)
    assert FrozenAgent.model_validate(dumped) == changed


def test_idle_pause_is_a_positive_whole_number_of_seconds() -> None:
    assert AgentLimits(idle_pause_s=1).idle_pause_s == 1
    for bad in (0, -5, 1.5, "600"):
        with pytest.raises(ValidationError):
            AgentLimits(idle_pause_s=bad)


def test_default_limits_are_p3s_10s() -> None:
    one_shot = default_limits(long_lived=False)
    long_lived = default_limits(long_lived=True)
    assert (one_shot.max_steps, one_shot.max_run_time_s, one_shot.max_spend) == (50, 900, None)
    assert (long_lived.max_steps, long_lived.max_run_time_s, long_lived.max_spend) == (
        50,
        24 * 3600,
        None,
    )
    assert one_shot.idle_pause_s == long_lived.idle_pause_s == 600
    assert (MAX_RUN_TIME_ONE_SHOT_DEFAULT_S, MAX_RUN_TIME_LONG_LIVED_DEFAULT_S) == (900, 86400)


def test_provider_ids_must_name_the_models_the_definition_pins() -> None:
    """Ruling R22: the broker refuses a provider the run's scope does not carry, and the scope is
    built from this field. A field that disagrees with the models would be unprovable at the
    broker and wrong at exactly one end."""
    with pytest.raises(ValidationError, match="provider_ids"):
        ModelSettings(
            model=ModelChoice(provider_id=PROVIDER, model_name="fixture-chat"),
            fallback=(ModelChoice(provider_id=FALLBACK_PROVIDER, model_name="other"),),
            provider_ids=frozenset({PROVIDER}),  # the fallback's provider is missing
        )
    with pytest.raises(ValidationError, match="provider_ids"):
        ModelSettings(
            model=ModelChoice(provider_id=PROVIDER, model_name="fixture-chat"),
            provider_ids=frozenset({PROVIDER, FALLBACK_PROVIDER}),  # one no model names
        )


def test_a_knowledge_set_and_its_mode_travel_together() -> None:
    """A pinned set with no mode would leave the engine without knowing whether to put the
    knowledge in the prompt or search it; a mode with no set names nothing to read."""
    base = frozen().model_dump()
    assert base["knowledge_set_id"] and base["knowledge_mode"]
    with pytest.raises(ValidationError, match="knowledge set"):
        FrozenAgent.model_validate({**base, "knowledge_mode": None})
    with pytest.raises(ValidationError, match="knowledge set"):
        FrozenAgent.model_validate({**base, "knowledge_set_id": None})
    # Both absent is the ordinary case: an agent with no knowledge at all.
    assert (
        FrozenAgent.model_validate(
            {**base, "knowledge_set_id": None, "knowledge_mode": None}
        ).knowledge_mode
        is None
    )


def test_engine_settings_are_open_and_name_themselves() -> None:
    settings = AgentEngineSettings.model_validate({"verbosity": "low", "thinking": "deep"})
    assert settings.names() == frozenset({"verbosity", "thinking"})
    assert AgentEngineSettings().names() == frozenset()


def test_a_frozen_definition_carries_no_secret_field() -> None:
    """Section 2: a frozen definition names bound connections by id. If it ever carried a value,
    it would travel into a box through M09 and into every export."""
    dumped = frozen().model_dump()
    assert dumped["bound_connection_ids"] == {CONNECTION}
    flat = repr(dumped)
    assert "SecretStr" not in flat
    for field in FrozenAgent.model_fields.values():
        assert "Secret" not in str(field.annotation)


# --- section 3 and the declaration ---------------------------------------------------------------

# (name, min_role, reads_only, shareable, run_scope, job_ok), written out here and never read back
# from the module under test. See m06_agents' docstring point 3 for where each value comes from.
Row = tuple[str, Role, bool, bool, str, bool]
M06_ACTIONS: list[Row] = [
    ("agent.read", "viewer", True, True, "pinned_child", False),
    ("agent.edit", "builder", False, True, "none", False),
    ("agent.publish", "builder", False, True, "none", False),
    # P3-0c (P3S-3, Gaps 8).
    ("agent.stop", "builder", False, True, "none", False),
    ("agent.delete", "builder", False, True, "none", False),
    ("agent.copy", "builder", False, False, "none", False),
    ("agent.run", "operator", False, True, "pinned_child", False),
    ("agent.lock_takeover", "admin", False, False, "none", False),
    ("agent.test", "builder", False, True, "none", False),
    ("thread.read", "viewer", True, False, "own_thread", False),
    ("thread.append", "operator", False, False, "own_thread", False),
    ("note.read", "viewer", True, True, "none", False),
    ("note.save", "operator", False, False, "own_thread", False),
    ("note.delete", "builder", False, True, "none", False),
    ("knowledge.search", "viewer", True, False, "own_agent_knowledge", False),
    ("knowledge.write", "builder", False, False, "own_agent_knowledge", False),
]


def _rows(actions: tuple[ActionSpec, ...]) -> list[Row]:
    return [(a.name, a.min_role, a.reads_only, a.shareable, a.run_scope, a.job_ok) for a in actions]


def test_the_actions_match_the_table() -> None:
    assert _rows(ACTIONS) == M06_ACTIONS


def test_only_reading_is_allowed_in_a_suspended_tenant() -> None:
    """6.2: a suspended tenant admits reads, and nothing else. Editing, publishing and running an
    agent are not reads, so none of them may carry ``reads_only``."""
    by_name = {a.name: a for a in ACTIONS}
    assert by_name["agent.read"].reads_only
    assert not any(by_name[n].reads_only for n in ("agent.edit", "agent.publish", "agent.run"))


def test_running_needs_less_than_editing_and_editing_needs_more_than_reading() -> None:
    """6.1's role table in the order it reads: viewer < operator < builder."""
    by_name = {a.name: ROLE_ORDER.index(a.min_role) for a in ACTIONS}
    assert by_name["agent.read"] < by_name["agent.run"] < by_name["agent.edit"]
    assert by_name["agent.edit"] == by_name["agent.publish"]


def test_the_declaration_is_the_slice_reads_the_thread_operations_and_the_test_snapshot() -> None:
    assert contract_id(AgentsInternalV1).module == "m06"
    assert contract_id(AgentsInternalV1).major == 1
    ops = {op.name: op for op in declared_operations(AgentsInternalV1)}
    assert set(ops) == {
        "get_frozen",
        "get_test_snapshot",
        "current_published",
        "open_thread",
        "load_conversation",
        "append_turns",
        "approval_view",
        "classify_change",  # OpenAgenticFramework#597
        "add_host_grant",  # OpenAgenticFramework#55
    }
    # OpenAgenticFramework#597: M9's gate, under the assistant's own run only; a read.
    classify = ops["classify_change"]
    assert classify.spec.kinds == frozenset({"run"}) and not classify.spec.mutating
    assert (classify.request_model, classify.response_model) == (
        ClassifyChangeRequest,
        ClassifyChangeResponse,
    )
    # S30-1: M9 only; the starter's session or API key, and on append_turns also the run's own.
    expected = {
        "open_thread": (OpenThreadRequest, OpenThreadResponse, {"session", "api_key"}, True),
        "load_conversation": (
            LoadConversationRequest,
            LoadConversationResponse,
            {"session", "api_key"},
            False,
        ),
        "append_turns": (
            AppendTurnsRequest,
            AppendTurnsResponse,
            {"session", "api_key", "run"},
            True,
        ),
    }
    for name, (request, response, kinds, mutating) in expected.items():
        op = ops[name]
        assert (op.request_model, op.response_model) == (request, response), name
        assert op.spec.callers == frozenset({"orchestrator"}), name
        assert op.spec.kinds == frozenset(kinds), name
        assert op.spec.mutating is mutating, name
        assert op.spec.returns_secret is False, name
        # Idempotent by their own effect, called under M9's thread lock: never replayed.
        if mutating:
            assert op.spec.deduplicated is False, name
    assert ops["open_thread"].spec.errors == ("thread.key_invalid",)
    assert ops["load_conversation"].spec.errors == ("thread.not_found",)
    assert ops["append_turns"].spec.errors == ("thread.not_found",)

    get_frozen = ops["get_frozen"]
    assert (get_frozen.request_model, get_frozen.response_model) == (
        GetFrozenRequest,
        GetFrozenResponse,
    )
    assert get_frozen.spec.callers == frozenset({"orchestrator"})
    # oaf-kernel#218: ``job`` is the trigger firing's credential a triggered start runs under,
    # admitted for the one version that firing's trigger pins. Gap: the glue repository's section 2
    # table needs the same addition.
    assert get_frozen.spec.kinds == frozenset({"run", "session", "api_key", "delegation", "job"})
    assert not get_frozen.spec.mutating
    assert not get_frozen.spec.returns_secret
    assert get_frozen.spec.errors == ("agent.not_found",)

    # oaf-kernel#170: M9 fetches a test run's snapshot at every claim (M09 *Depends on*); section
    # 2's kinds, without delegation, and the run kind reaches its own test run's snapshot only.
    snapshot = ops["get_test_snapshot"]
    assert (snapshot.request_model, snapshot.response_model) == (
        GetTestSnapshotRequest,
        GetTestSnapshotResponse,
    )
    assert snapshot.spec.callers == frozenset({"orchestrator"})
    assert snapshot.spec.kinds == frozenset({"run", "session", "api_key"})
    assert not snapshot.spec.mutating
    assert not snapshot.spec.returns_secret
    assert snapshot.spec.errors == ("agent.version_not_found",)
    assert GetTestSnapshotResponse.model_fields["frozen"].annotation is FrozenAgent

    # oaf-kernel#228: the confirmation read M9 makes while creating an ``assistant_change`` whose
    # target is an agent (R26). Section 2 names M09 as its caller and M09 runs in another process,
    # so the read crosses this listener; the glue repository's section 2 row needs it listed.
    confirmation = ops["approval_view"]
    assert (confirmation.request_model, confirmation.response_model) == (
        ApprovalViewRequest,
        ApprovalViewResponse,
    )
    assert confirmation.spec.callers == frozenset({"orchestrator"})
    assert confirmation.spec.kinds == frozenset({"run", "session", "api_key"})
    assert not confirmation.spec.mutating
    assert not confirmation.spec.returns_secret
    assert confirmation.spec.errors == ("agent.not_found", "agent.stale_draft", "auth.forbidden")
    assert ApprovalViewResponse.model_fields["view"].annotation is ApprovalView
    # The two additive fields the caller sends because a ``ContextVar`` does not cross a process
    # boundary: the operation being served and the one target the pending action confirms. Both
    # optional (ADR 0021 point 8), as ``AuthorizeRequest.operation_id`` is (oaf-kernel#212).
    fields = ApprovalViewRequest.model_fields
    assert fields["operation_id"].annotation == str | None
    assert fields["confirmed_target"].annotation == TargetRef | None
    assert not fields["operation_id"].is_required() and not fields["confirmed_target"].is_required()

    current = ops["current_published"]
    assert (current.request_model, current.response_model) == (
        CurrentPublishedRequest,
        CurrentPublishedResponse,
    )
    assert current.spec.callers == frozenset({"orchestrator", "triggers"})
    assert current.spec.kinds == frozenset({"run", "session", "api_key", "delegation", "job"})
    assert "job" in current.spec.kinds  # ruling R6: a trigger firing is a job
    assert current.spec.errors == ("agent.not_found", "agent.not_published")
    assert not current.spec.mutating


def test_no_declared_operation_takes_a_tenant_id() -> None:
    """Rules 1 and design 8.2: nothing a caller sends selects the tenant."""
    for op in declared_operations(AgentsInternalV1):
        for model in (op.request_model, op.response_model):
            assert "tenant_id" not in model.model_fields


def test_every_section_5_code_is_catalogued_with_its_status() -> None:
    assert len(ERROR_CODES) == 32
    for code, status in ERROR_CODES.items():
        assert_known_code(code)
        assert code.startswith(("agent.", "thread.", "knowledge.", "note.", "agent_test."))
        assert status in (400, 403, 404, 409, 412)


def test_the_module_exports_what_it_declares() -> None:
    for name in m06_agents.__all__:
        assert hasattr(m06_agents, name), name


# --- threads (slices 3 and 4, S30-1) ---------------------------------------------------------


@pytest.mark.parametrize(
    "key", ["a", "x" * 120, "A-z_0.9:x", "550e8400-e29b-41d4-a716-446655440000", ".", ":-_."]
)
def test_thread_key_in_pattern_is_accepted(key: str) -> None:
    assert check_thread_key(key) == key


@pytest.mark.parametrize(
    "key", ["", "x" * 121, "a b", "a/b", "a\n", "ñ", "%41", "a?b", "a#b", "a+b", "\u0661"]
)
def test_thread_key_outside_pattern_is_refused_without_echoing_it(key: str) -> None:
    with pytest.raises(ApiError) as refused:
        check_thread_key(key)
    assert (refused.value.code, refused.value.status) == ("thread.key_invalid", 400)
    assert refused.value.details == {}


def test_thread_types_are_the_contracts_fields() -> None:
    from datetime import UTC, datetime

    now = datetime(2026, 11, 12, tzinfo=UTC)
    thread = Thread(
        id="thr_1", agent_id="agt_1", thread_key="k", creator_user_id="usr_1", created_at=now
    )
    assert set(Thread.model_fields) == {
        "id",
        "agent_id",
        "thread_key",
        "creator_user_id",
        "created_at",
    }
    assert set(ThreadMessage.model_fields) == {"seq", "role", "text", "run_id", "created_at"}
    assert set(ConversationTurn.model_fields) == {"role", "text"}
    with pytest.raises(ValidationError):
        Thread.model_validate({**thread.model_dump(), "thread_key": "a b"})
    with pytest.raises(ValidationError):
        ThreadMessage(seq=0, role="user", text="x", run_id="run_1", created_at=now)
    with pytest.raises(ValidationError):
        ConversationTurn(role="system", text="x")  # type: ignore[arg-type]
    with pytest.raises(ValidationError):
        Thread.model_validate({**thread.model_dump(), "created_at": datetime(2026, 11, 12)})


def test_append_turns_request_is_one_user_then_one_assistant_turn() -> None:
    user = ConversationTurn(role="user", text="q")
    assistant = ConversationTurn(role="assistant", text="a")
    AppendTurnsRequest(thread_id="thr_1", run_id="run_1", turns=[user, assistant])
    for turns in ([], [user], [assistant, user], [user, assistant, user], [user, user]):
        with pytest.raises(ValidationError):
            AppendTurnsRequest(thread_id="thr_1", run_id="run_1", turns=turns)


def test_open_thread_request_leaves_the_key_check_to_the_callee() -> None:
    """A bad key is ``thread.key_invalid`` (400) from M06, as the contract says, so the listener
    must not refuse it first with a 422."""
    assert OpenThreadRequest(agent_id="agt_1", thread_key="a b").thread_key == "a b"


@pytest.mark.parametrize("mode", ["validation", "serialization"])
@pytest.mark.parametrize("model", [FrozenAgent, AgentLimits])
def test_the_omit_at_default_models_still_publish_every_field_in_their_json_schema(
    model: type[FrozenAgent] | type[AgentLimits], mode: Any
) -> None:
    """oaf-kernel#183: a model-level serializer that returns ``dict[str, Any]`` made pydantic
    derive an untyped object for the serialization schema, so oaf-api's OpenAPI document lost
    both models' properties. Both modes name every field, and the two omitted-at-default fields
    keep their types."""
    schema = model.model_json_schema(mode=mode)
    assert schema.get("type") == "object"
    assert schema.get("additionalProperties") is False
    assert set(schema["properties"]) == set(model.model_fields)
    if model is FrozenAgent:
        assert schema["properties"]["long_lived"]["type"] == "boolean"
        assert "long_lived" not in schema.get("required", [])
        limits = schema["$defs"]["AgentLimits"]
        assert set(limits["properties"]) == set(AgentLimits.model_fields)
    else:
        assert schema["properties"]["idle_pause_s"]["type"] == "integer"
        assert "idle_pause_s" not in schema.get("required", [])


def test_a_version_without_an_input_schema_is_frozen_without_the_field() -> None:
    """OpenAgenticFramework#593 point 1: ``input_schema`` is written only when set, so a dependent
    pinned to the kernel from before it (``extra="forbid"``) still reads every version without
    one, and refuses a version with one rather than misread it."""
    from pydantic import create_model

    old_frozen = create_model(
        "OldFrozenAgent",
        __config__=ConfigDict(frozen=True, extra="forbid"),
        **{
            name: (info.annotation, info)
            for name, info in FrozenAgent.model_fields.items()
            if name != "input_schema"
        },
    )
    base = FrozenAgent(
        configuration=AgentConfiguration(name="Minimal", prompt="Say hello."),
        model=ModelSettings(
            model=ModelChoice(provider_id=PROVIDER, model_name="fixture-chat"),
            provider_ids=frozenset({PROVIDER}),
        ),
        engine_id="minimal",
        engine_version="1",
    )
    assert base.input_schema is None
    for dumped in (base.model_dump(), json.loads(base.model_dump_json())):
        assert "input_schema" not in dumped
        old_frozen.model_validate(dumped)
        assert FrozenAgent.model_validate(dumped) == base
    schema = {"type": "object", "properties": {"topic": {"type": "string"}}}
    declared = base.model_copy(update={"input_schema": schema})
    dumped = declared.model_dump(mode="json")
    assert dumped["input_schema"] == schema
    with pytest.raises(ValidationError):
        old_frozen.model_validate(dumped)
    assert FrozenAgent.model_validate(dumped) == declared


def test_a_frozen_agent_records_its_release_generation_and_omits_it_while_none() -> None:
    """OpenAgenticFramework#34 point 1: ``release_generation`` is left out while ``None``, so a
    dependent on the kernel from before it still reads such a version; a version that names one
    is refused by that dependent rather than misread, and a malformed id is refused here."""
    from pydantic import create_model

    old_frozen = create_model(
        "OldFrozenAgent",
        __config__=ConfigDict(frozen=True, extra="forbid"),
        **{
            name: (info.annotation, info)
            for name, info in FrozenAgent.model_fields.items()
            if name != "release_generation"
        },
    )
    base = frozen()
    assert base.release_generation is None
    for dumped in (base.model_dump(), json.loads(base.model_dump_json())):
        assert "release_generation" not in dumped
        old_frozen.model_validate(dumped)
    generation = "sha256:" + "ab" * 32
    pinned = base.model_copy(update={"release_generation": generation})
    dumped = pinned.model_dump(mode="json")
    assert dumped["release_generation"] == generation
    assert FrozenAgent.model_validate(dumped) == pinned
    with pytest.raises(ValidationError):
        old_frozen.model_validate(dumped)
    with pytest.raises(ValidationError):
        FrozenAgent.model_validate({**dumped, "release_generation": "sha256:short"})


# ------------------------------------------------ host grants (OpenAgenticFramework#55)

_JUNK_HOSTS = ("EXAMPLE.com", "example.com.", "10.0.0.1", "8.8.8.8", "a/b", "example.com:443", "")


def test_add_host_grant_is_m9s_under_the_answering_session() -> None:
    from oaf_kernel.contracts.m06_agents import HostGrant, HostGrantCreate

    op = {op.name: op for op in declared_operations(AgentsInternalV1)}["add_host_grant"]
    assert (op.request_model, op.response_model) == (HostGrantCreate, HostGrant)
    assert op.spec.callers == frozenset({"orchestrator"})
    assert op.spec.kinds == frozenset({"session"})
    assert op.spec.mutating is True
    assert op.spec.returns_secret is False
    assert op.spec.errors == ("agent.not_found", "auth.forbidden")


def test_agent_definitions_lists_and_revokes_host_grants() -> None:
    assert callable(AgentDefinitions.list_host_grants)
    assert callable(AgentDefinitions.revoke_host_grant)
    assert callable(AgentDefinitions.add_host_grant)


@pytest.mark.parametrize("host", _JUNK_HOSTS)
def test_host_grant_refuses_junk_hosts(host: str) -> None:
    from oaf_kernel.contracts.m06_agents import HostGrant, HostGrantCreate

    with pytest.raises(ValidationError):
        HostGrantCreate(agent_id="agt_1", host=host, from_run_id="run_1")
    with pytest.raises(ValidationError):
        HostGrant(
            agent_id="agt_1",
            host=host,
            granted_by={"kind": "user", "id": "usr_1"},
            granted_at=datetime(2026, 12, 19, tzinfo=UTC),
            from_run_id="run_1",
        )


def test_host_grant_takes_a_plain_host() -> None:
    from oaf_kernel.contracts.m06_agents import HostGrant

    grant = HostGrant(
        agent_id="agt_1",
        host="news.ycombinator.com",
        granted_by={"kind": "user", "id": "usr_1"},
        granted_at=datetime(2026, 12, 19, tzinfo=UTC),
        from_run_id="run_1",
    )
    assert grant.host == "news.ycombinator.com"


def test_an_outcome_names_the_pages_each_source_could_not_read() -> None:
    """oaf-box#32: additive, so an outcome that names none is the old outcome."""
    plain = m06_agents.IngestionOutcome(ok=True, token_count=5)
    assert plain.pages_without_text == ()
    named = m06_agents.IngestionOutcome.model_validate(
        {
            "ok": True,
            "token_count": 5,
            "pages_without_text": [{"source_id": "ksrc_1", "pages": [2, 5]}],
        }
    )
    assert named.pages_without_text[0].pages == (2, 5)


@pytest.mark.parametrize(
    "pages",
    [[], [0], [2, 1], [3, 3], [-1, 2]],
)
def test_pages_are_page_numbers_each_once_in_order(pages: list[int]) -> None:
    with pytest.raises(ValidationError):
        m06_agents.SourcePagesWithoutText(source_id="ksrc_1", pages=tuple(pages))


def test_a_failed_outcome_or_a_repeated_source_names_no_pages() -> None:
    entry = {"source_id": "ksrc_1", "pages": [1]}
    with pytest.raises(ValidationError):
        m06_agents.IngestionOutcome.model_validate(
            {"ok": False, "reason_code": "no_text", "pages_without_text": [entry]}
        )
    with pytest.raises(ValidationError):
        m06_agents.IngestionOutcome.model_validate(
            {"ok": True, "pages_without_text": [entry, entry]}
        )
