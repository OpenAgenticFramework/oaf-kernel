# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""The M06 suite for slices 3 and 4 (oaf-kernel#131): ``M06ThreadsSuite``.

It holds the threads subset of M06 (*Threads in slices 3 and 4*, S30-1): ``open_thread``,
``load_conversation`` and ``append_turns``, and the ownership rule they share. It runs against
``FakeThreads`` here and against ``oaf-api``'s real service (S32), so it never names a fake: the
harness hands the suite the implementation and the credentials each case needs.

Two section 7 names are written here too: ``test_run_credential_reaches_only_its_own_thread`` and
``test_agent_errors_have_en_and_es``. The other names are the slices' own, each a sentence of
S30-1, because section 7's thread names describe the phase 3 design and are false in the slices.
No name of this suite is ``REAL_ONLY``.

**``M06AgentsSuite``** (P3-0c, oaf-kernel#28) is the whole of section 7 for the phase 3 design:
drafts, the lock, publish, stop, copy, delete, the frozen definitions, memory, notes, knowledge,
the assistant's approved actions and the audit. It holds an implementation to the public
operations through ``M06Harness``'s steps (``create``, ``edit``, ``lock``, ``publish``, ``stop``,
``copy``, ``delete``, ``as_assistant(user)``, ``approve_change``, ``advance``, …) and to the
section 2 protocols through ``harness.agents``. Its run-scoped and on-behalf-of cases use real
credentials of the harness's own making, so the suite never names a fake. Two of its section 7
names wait for phase 5 (``AgentTemplates``); four are ``REAL_ONLY`` (an HTTP ETag, the broker's
route for a URL source, and the ``job`` credential's tables, two names).
"""

import asyncio
import json
from collections.abc import Awaitable, Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any, Protocol

from oaf_kernel.context import TenantContext
from oaf_kernel.contracts.m01_identity import TargetRef
from oaf_kernel.contracts.m06_agents import (
    ERROR_CODES,
    IDLE_PAUSE_DEFAULT_S,
    LOAD_CONVERSATION_TURNS,
    AgentsInternalV1,
    AgentVersionRef,
    ApprovalView,
    ApprovalViewRequest,
    ChunkIn,
    ConversationTurn,
    FrozenAgent,
    IngestionOutcome,
    Message,
    PlatformRelease,
    Referrer,
    ThreadsInternal,
)
from oaf_kernel.contracts.m11_triggers import TriggerTarget
from oaf_kernel.db import bind_credential
from oaf_kernel.editlock import LOCK_LEASE
from oaf_kernel.errors import ApiError, assert_known_code, load_messages
from oaf_kernel.ids import new_id
from oaf_kernel.providers.types import OpaquePart, TextPart, ToolCallPart, ToolResultPart
from oaf_kernel.testformat import Contains, TestCase
from oaf_kernel.testing.harness import (
    REAL_ONLY,
    ContractHarness,
    ContractSuite,
    Role,
    defer,
    register_suite,
)

__all__ = [
    "CONFIRMATION_READ_NAMES",
    "DEFERRED",
    "EXTRA_TESTS",
    "REAL_ONLY_NAMES",
    "M06AgentsSuite",
    "M06ConfirmationReadHarness",
    "M06ConfirmationReadSuite",
    "AgentState",
    "M06Harness",
    "M06ThreadsHarness",
    "M06ThreadsSuite",
    "Outcome",
]

#: Section 7 name -> the phase that writes it. ``M06AgentsSuite`` writes every other name (P3-0c).
#: ``AgentTemplates`` is phase 5, so its two names wait for it.
DEFERRED: dict[str, int] = {
    "test_replace_template_owned_conflicts_after_buyer_edit": 5,
    "test_export_definition_contains_no_secret": 5,
}
defer(DEFERRED, __name__)

#: A refusal of a credential kind the operation does not admit: in process the callee may answer
#: either, and over HTTP the listener answers the second. Both refuse, and neither reveals a turn.
_KIND_REFUSALS = frozenset({"thread.not_found", "auth.credential_kind_not_accepted"})


class M06ThreadsHarness(ContractHarness, Protocol):
    """What ``M06ThreadsSuite`` needs from an implementation of the threads subset.

    ``context(tenant, "session", role)`` (from ``ContractHarness``) returns a session of a **new**
    user on each call, so two calls are two people.
    """

    threads: ThreadsInternal

    async def agent_id(self, ctx: TenantContext) -> str:
        """A published agent in ``ctx``'s tenant that ``ctx`` may run, with
        ``memory.conversation: true``. **Each call returns a new agent**, so two calls are two
        agents."""
        ...

    async def api_key_context(self, creator: TenantContext) -> TenantContext:
        """An ``api_key`` credential of a **new** key in ``creator``'s tenant, created by
        ``creator``'s user (``api_keys.created_by``)."""
        ...

    async def member_context(self, user: TenantContext, tenant: str) -> TenantContext:
        """A ``session`` of the **same user** as ``user`` in ``tenant``, of which that user is also
        a member: one person in two tenants, so only the tenant tells their threads apart."""
        ...

    async def run_context(self, tenant: str, thread_id: str) -> TenantContext:
        """A ``run`` credential of a **new** run of ``tenant`` whose scope's ``thread_id`` is
        ``thread_id`` (ruling R13). The run's id is the context's ``actor.id``."""
        ...


async def _code(awaitable: object) -> str | None:
    try:
        await awaitable  # type: ignore[misc]
    except ApiError as exc:
        return exc.code
    return None


class _RunIds(dict[str, str]):
    """A platform-shaped run id per name (``run_`` and 32 hex), so a real implementation that
    parses the id accepts it; fresh per suite import, stable within it."""

    def __missing__(self, name: str) -> str:
        self[name] = new_id("run")
        return self[name]


_RUNS = _RunIds()


def _pair(n: int) -> list[ConversationTurn]:
    return [
        ConversationTurn(role="user", text=f"question {n}"),
        ConversationTurn(role="assistant", text=f"answer {n}"),
    ]


@register_suite
class M06ThreadsSuite(ContractSuite):
    async def test_open_thread_finds_or_creates_the_callers_own_thread(
        self, harness: M06ThreadsHarness
    ) -> None:
        user = await harness.context("t1", "session", "operator")
        agent = await harness.agent_id(user)
        first = await harness.threads.open_thread(user, agent, "chat-1")
        assert await harness.threads.load_conversation(user, first) == []
        await harness.threads.append_turns(user, first, _RUNS["seed"], _pair(1))
        # The same key finds the same thread, history and all.
        assert await harness.threads.open_thread(user, agent, "chat-1") == first
        assert await harness.threads.load_conversation(user, first) == _pair(1)
        # Another key is another thread.
        second = await harness.threads.open_thread(user, agent, "chat-2")
        assert second != first
        assert await harness.threads.load_conversation(user, second) == []

    async def test_two_users_with_one_key_get_two_threads(self, harness: M06ThreadsHarness) -> None:
        alice = await harness.context("t1", "session", "operator")
        bob = await harness.context("t1", "session", "operator")
        assert alice.actor.id != bob.actor.id, "the harness must hand back two people"
        agent = await harness.agent_id(alice)
        hers = await harness.threads.open_thread(alice, agent, "shared-key")
        await harness.threads.append_turns(alice, hers, _RUNS["alice"], _pair(1))
        his = await harness.threads.open_thread(bob, agent, "shared-key")
        assert his != hers
        assert await harness.threads.load_conversation(bob, his) == []
        # Bob holding Alice's thread id reaches nothing, and writes nothing into it.
        assert await _code(harness.threads.load_conversation(bob, hers)) == "thread.not_found"
        refused = harness.threads.append_turns(bob, hers, _RUNS["bob"], _pair(2))
        assert await _code(refused) == "thread.not_found"
        assert await harness.threads.load_conversation(alice, hers) == _pair(1)

    async def test_api_key_thread_belongs_to_the_keys_creator(
        self, harness: M06ThreadsHarness
    ) -> None:
        user = await harness.context("t1", "session", "operator")
        key = await harness.api_key_context(user)
        agent = await harness.agent_id(user)
        by_session = await harness.threads.open_thread(user, agent, "k1")
        by_key = await harness.threads.open_thread(key, agent, "k1")
        assert by_key == by_session  # the key's creator owns the thread, not the key
        await harness.threads.append_turns(key, by_key, _RUNS["by_key"], _pair(1))
        assert await harness.threads.load_conversation(user, by_session) == _pair(1)
        # A key created by somebody else is that person's, and reaches nothing of this user's.
        other = await harness.api_key_context(await harness.context("t1", "session", "operator"))
        assert await harness.threads.open_thread(other, agent, "k1") != by_session
        assert await _code(harness.threads.load_conversation(other, by_session)) == (
            "thread.not_found"
        )

    async def test_one_key_on_two_agents_opens_two_threads(
        self, harness: M06ThreadsHarness
    ) -> None:
        """The unique key is ``(tenant, agent, creator, thread_key)``: the same user's same key on
        another agent is another thread, with no shared history."""
        user = await harness.context("t1", "session", "operator")
        first_agent, second_agent = await harness.agent_id(user), await harness.agent_id(user)
        assert first_agent != second_agent, "the harness must hand back two agents"
        on_first = await harness.threads.open_thread(user, first_agent, "same-key")
        on_second = await harness.threads.open_thread(user, second_agent, "same-key")
        assert on_first != on_second
        await harness.threads.append_turns(user, on_first, new_id("run"), _pair(1))
        await harness.threads.append_turns(user, on_second, new_id("run"), _pair(2))
        assert await harness.threads.load_conversation(user, on_first) == _pair(1)
        assert await harness.threads.load_conversation(user, on_second) == _pair(2)
        assert await harness.threads.open_thread(user, first_agent, "same-key") == on_first

    async def test_concurrent_appends_keep_each_runs_pair_contiguous(
        self, harness: M06ThreadsHarness
    ) -> None:
        """Two runs' appends at once (a flush racing a worker): each run's user turn is followed
        directly by its own assistant turn, in ``seq`` order, and nothing is lost or doubled."""
        user = await harness.context("t1", "session", "operator")
        thread = await harness.threads.open_thread(user, await harness.agent_id(user), "race")
        await harness.threads.append_turns(user, thread, new_id("run"), _pair(0))
        runs = {n: new_id("run") for n in range(1, 9)}
        await asyncio.gather(
            *(harness.threads.append_turns(user, thread, run, _pair(n)) for n, run in runs.items())
        )
        turns = await harness.threads.load_conversation(user, thread)
        assert len(turns) == 2 * (len(runs) + 1)
        assert turns[:2] == _pair(0)
        pairs = [turns[i : i + 2] for i in range(2, len(turns), 2)]
        seen = []
        for pair in pairs:
            n = int(pair[0].text.removeprefix("question "))
            assert pair == _pair(n), turns  # user then its own assistant, adjacent
            seen.append(n)
        assert sorted(seen) == sorted(runs)

    async def test_thread_key_outside_pattern_is_refused(self, harness: M06ThreadsHarness) -> None:
        user = await harness.context("t1", "session", "operator")
        agent = await harness.agent_id(user)
        for good in ("a", "A-z_0.9:x", "x" * 120, "550e8400-e29b-41d4-a716-446655440000"):
            assert await harness.threads.open_thread(user, agent, good)
        for bad in ("", "x" * 121, "a b", "a/b", "a\n", "ñ", "%41", "a?b", "a#b"):
            refused = harness.threads.open_thread(user, agent, bad)
            assert await _code(refused) == "thread.key_invalid", repr(bad)

    async def test_load_conversation_returns_latest_50_oldest_first_by_seq(
        self, harness: M06ThreadsHarness
    ) -> None:
        user = await harness.context("t1", "session", "operator")
        agent = await harness.agent_id(user)
        thread = await harness.threads.open_thread(user, agent, "long")
        runs = 30  # 60 turns, past the 50 the load returns
        for n in range(runs):
            await harness.threads.append_turns(user, thread, new_id("run"), _pair(n))
        turns = await harness.threads.load_conversation(user, thread)
        expected = [turn for n in range(runs) for turn in _pair(n)][-LOAD_CONVERSATION_TURNS:]
        assert len(turns) == LOAD_CONVERSATION_TURNS == 50
        assert turns == expected  # the latest 50, oldest first, each pair user then assistant

    async def test_append_turns_is_idempotent_per_run(self, harness: M06ThreadsHarness) -> None:
        user = await harness.context("t1", "session", "operator")
        agent = await harness.agent_id(user)
        thread = await harness.threads.open_thread(user, agent, "retry")
        await harness.threads.append_turns(user, thread, _RUNS["one"], _pair(1))
        # A repeat after a lost answer adds nothing, even if it carries other text.
        await harness.threads.append_turns(user, thread, _RUNS["one"], _pair(1))
        await harness.threads.append_turns(user, thread, _RUNS["one"], _pair(9))
        assert await harness.threads.load_conversation(user, thread) == _pair(1)
        await harness.threads.append_turns(user, thread, _RUNS["two"], _pair(2))
        assert await harness.threads.load_conversation(user, thread) == _pair(1) + _pair(2)

    async def test_another_users_thread_is_not_found_admin_included(
        self, harness: M06ThreadsHarness
    ) -> None:
        owner = await harness.context("t1", "session", "operator")
        admin = await harness.context("t1", "session", "admin")
        agent = await harness.agent_id(owner)
        thread = await harness.threads.open_thread(owner, agent, "private")
        await harness.threads.append_turns(owner, thread, _RUNS["owner"], _pair(1))
        assert await _code(harness.threads.load_conversation(admin, thread)) == "thread.not_found"
        refused = harness.threads.append_turns(admin, thread, _RUNS["admin"], _pair(2))
        assert await _code(refused) == "thread.not_found"
        # The admin's own call with the same key opens the admin's own thread.
        assert await harness.threads.open_thread(admin, agent, "private") != thread
        assert await harness.threads.load_conversation(owner, thread) == _pair(1)

    async def test_another_tenants_thread_is_not_found(self, harness: M06ThreadsHarness) -> None:
        owner = await harness.context("t1", "session", "operator")
        thread = await harness.threads.open_thread(owner, await harness.agent_id(owner), "x")
        await harness.threads.append_turns(owner, thread, _RUNS["owner"], _pair(1))
        # Another tenant's owner, and the thread's own creator acting in another tenant: the
        # second is the case only the tenant wall refuses, since the user is the creator.
        stranger = await harness.context("t2", "session", "owner")
        same_person = await harness.member_context(owner, "t2")
        assert same_person.actor.id == owner.actor.id and same_person.tenant_id != owner.tenant_id
        for other in (stranger, same_person):
            assert await _code(harness.threads.load_conversation(other, thread)) == (
                "thread.not_found"
            )
            refused = harness.threads.append_turns(other, thread, _RUNS["stranger"], _pair(2))
            assert await _code(refused) == "thread.not_found"
        # The same person and key in the other tenant open a thread of that tenant's own.
        theirs = await harness.threads.open_thread(
            same_person, await harness.agent_id(same_person), "x"
        )
        assert theirs != thread
        assert await harness.threads.load_conversation(same_person, theirs) == []
        assert await harness.threads.load_conversation(owner, thread) == _pair(1)

    async def test_run_credential_reaches_only_its_own_thread(
        self, harness: M06ThreadsHarness
    ) -> None:
        owner = await harness.context("t1", "session", "operator")
        agent = await harness.agent_id(owner)
        thread = await harness.threads.open_thread(owner, agent, "run-thread")
        elsewhere = await harness.threads.open_thread(owner, agent, "other-thread")
        run = await harness.run_context("t1", thread)
        other_run = await harness.run_context("t1", thread)
        assert run.credential == "run" and run.actor.id != other_run.actor.id
        # The control: its own thread, its own run id.
        await harness.threads.append_turns(run, thread, run.actor.id, _pair(1))
        assert await harness.threads.load_conversation(owner, thread) == _pair(1)
        # Another run's id on its own thread, and its own id on another thread, are refused.
        as_other = harness.threads.append_turns(run, thread, other_run.actor.id, _pair(2))
        assert await _code(as_other) == "thread.not_found"
        on_other = harness.threads.append_turns(run, elsewhere, run.actor.id, _pair(3))
        assert await _code(on_other) == "thread.not_found"
        # A run credential reads no thread and opens none in the slices.
        assert await _code(harness.threads.load_conversation(run, thread)) in _KIND_REFUSALS
        assert await _code(harness.threads.open_thread(run, agent, "new")) in _KIND_REFUSALS
        assert await harness.threads.load_conversation(owner, thread) == _pair(1)
        assert await harness.threads.load_conversation(owner, elsewhere) == []

    async def test_agent_errors_have_en_and_es(self, harness: M06ThreadsHarness) -> None:
        en, es = load_messages("en"), load_messages("es")
        for code in ERROR_CODES:
            assert_known_code(code)
            assert en[code].strip() and es[code].strip() and en[code] != es[code], code


# ================================================================ M06AgentsSuite (P3-0c)

#: Tests that need the real service: an HTTP ``ETag``/``If-None-Match`` round trip, the box's
#: broker route for a URL source, and the database's table policies for the ``job`` credential.
REAL_ONLY_NAMES: frozenset[str] = frozenset(
    {
        "test_job_credential_admitted_only_on_listed_tables",
        "test_event_job_writes_only_listed_tables",
        "test_url_source_is_fetched_only_through_a_broker_route",
        "test_conditional_get_returns_304_when_unchanged",
    }
)
REAL_ONLY["M06AgentsSuite"] = REAL_ONLY_NAMES

#: Tests beyond section 7's names, each holding the real module to a rule the review of the fake
#: found missing (oaf-kernel#169, round 1). Section 7 should absorb them.
EXTRA_TESTS: frozenset[str] = frozenset(
    {
        "test_publish_refused_when_draft_changes_while_publishing",
        "test_a_returned_draft_is_a_copy_of_the_stored_one",
        "test_run_reads_only_its_own_threads_notes",
        "test_test_snapshot_read_needs_the_agents_read_access",
        "test_child_pinned_by_a_published_parent_cannot_be_deleted",
        "test_current_published_hides_agents_the_caller_cannot_see",
        # Round 2.
        "test_assistant_test_run_freezes_the_approved_draft",
        "test_publish_refused_when_the_lock_is_lost_while_publishing",
        "test_a_run_scope_naming_no_agent_reaches_no_agent",
        "test_a_test_is_a_draft_write",
        "test_a_copy_keeps_its_knowledge_when_the_original_is_deleted",
        # oaf-kernel#218: ``get_frozen`` under the trigger firing's own job credential.
        "test_firing_job_reads_only_its_triggers_pinned_version",
    }
)

#: ADR 0005 rule 1's two inputs, as the knowledge tests plant them.
BIG_WINDOW = 200_000
SMALL_WINDOW = 32_000
#: Section 4 of the event job: the only tables a ``job`` credential writes in M06 (C5).
JOB_TABLES = frozenset({"agent_test_results", "knowledge_sets", "outbox"})


@dataclass(frozen=True)
class Outcome:
    """What one harness step answered: an error code and its details, or what it produced."""

    error_code: str | None = None
    details: Mapping[str, Any] = field(default_factory=dict)
    agent_id: str | None = None
    version: AgentVersionRef | None = None
    frozen: FrozenAgent | None = None
    value: Any = None


@dataclass(frozen=True)
class AgentState:
    """What ``getAgent`` says about an agent's versions (OpenAgenticFramework#597)."""

    current_version: int | None
    first_published_at: datetime | None
    unpublished_changes: bool


class M06Harness(ContractHarness, Protocol):
    """What ``M06AgentsSuite`` needs from an implementation of M06.

    **Acting.** Every step acts as the harness's current caller: a builder of tenant ``tenant``
    named ``usr_default`` unless ``as_user`` or ``as_assistant`` returned a harness acting as
    someone else. User names (``usr_ana``) are labels: the harness maps each to a real user, the
    same one every time. Steps answer an ``Outcome`` and never raise for a refusal the contract
    lists.

    **Models.** ``model=("prv_a", "big-200k")`` names a provider by label and a model the test
    planted with ``add_model``; ``prv_default``'s ``default-model`` (tools, reasoning modes
    ``low`` and ``high``, a 128,000-token window) exists from the start and is every new agent's.
    """

    agents: Any  # AgentDefinitions, Memory and Knowledge
    tenant: str
    #: An engine whose descriptor supports none of the settings the suite asks for except
    #: ``verbosity`` (M07's ``FakeEngine`` default): ``(engine_id, version)``.
    limited_engine: tuple[str, str]

    def as_user(self, user: str, role: Role = "builder") -> "M06Harness": ...

    def as_assistant(
        self, user: str, allowed_operations: Iterable[str] | None = None
    ) -> "M06Harness":
        """The meta assistant acting for ``user`` (R12, R20): a ``run (on-behalf-of)``
        credential, by default allowed every operation it may ever take. One assistant run per
        ``user``: two calls for one user act as the same run."""
        ...

    async def caller(self) -> TenantContext:
        """The acting credential, for calling ``harness.agents`` directly."""
        ...

    def provider(self, label: str) -> str:
        """The real provider id behind a label."""
        ...

    async def add_model(
        self,
        provider: str,
        model_name: str,
        *,
        context_window: int | None,
        tools: bool = True,
        reasoning_modes: Sequence[str] = (),
    ) -> None: ...

    async def add_tool(self, tool_id: str, schema_version: int) -> None:
        """A read tool in the catalogue (a new schema version of an existing one is allowed)."""
        ...

    async def add_connection(
        self, *, created_by: str | None = None, enters_box: bool = False
    ) -> str:
        """A connection holding ``planted_secret``, created by ``created_by`` (default: the
        caller), and so usable only by its creator unless shared."""
        ...

    planted_secret: str

    # --- steps --------------------------------------------------------------------------

    async def create(self, name: str, *, as_user: str | None = None, **fields: Any) -> str: ...

    async def edit(self, agent: str, *, if_match: int | None = None, **fields: Any) -> Outcome:
        """``updateAgentDraft``; ``if_match`` defaults to the current revision, read first."""
        ...

    async def revision(self, agent: str) -> int: ...

    async def share(self, agent: str, user: str) -> None:
        """A team share of ``agent`` with ``user`` for ``agent.read``, ``agent.edit`` and
        ``agent.publish`` (an agent is its creator's until shared, M01 shareable actions)."""
        ...

    async def lock(self, agent: str) -> Outcome: ...

    async def read_draft(self, agent: str) -> Any:
        """The draft as the implementation's ``getAgent`` hands it back in process: an object
        with mutable ``engine_settings`` and ``output_schema`` mappings."""
        ...

    async def publish_interrupted(
        self,
        agent: str,
        interruption: Callable[[], Awaitable[Any]],
        *,
        approved_action_id: str | None = None,
    ) -> Outcome:
        """``publishAgent`` as the acting caller, with ``interruption`` run **while the publish
        is suspended**: after it has checked the draft and used up any approved action, before
        it stores a version. The interruption acts through other harness views."""
        ...

    async def start_test_run_interrupted(
        self,
        agent: str,
        input: dict[str, Any],
        interruption: Callable[[], Awaitable[Any]],
        *,
        approved_action_id: str | None = None,
    ) -> Outcome:
        """``startAgentTestRun``, with ``interruption`` run after the approved action is used up
        and before the test snapshot is frozen. ``value`` is the run id."""
        ...

    async def create_test(self, agent: str, case: TestCase) -> Outcome:
        """``createAgentTest``; ``value`` is the test id."""
        ...

    async def test_snapshot_id(self, run_id: str) -> str:
        """The test snapshot a test run started by the acting caller runs."""
        ...

    async def remove_source(self, agent: str, source_id: str) -> Outcome:
        """``removeKnowledgeSource``."""
        ...

    async def takeover(self, agent: str) -> Outcome: ...

    async def publish(
        self,
        agent: str,
        *,
        override_reason: str | None = None,
        approved_action_id: str | None = None,
    ) -> Outcome:
        """``publishAgent`` at the current revision; on success ``frozen`` and ``version``."""
        ...

    async def stop(self, agent: str, *, cancel_running: bool = False) -> Outcome: ...

    async def copy(self, agent: str, name: str | None = None) -> Outcome: ...

    async def delete(self, agent: str) -> Outcome: ...

    async def approve_change(self, agent: str, operation_id: str) -> str:
        """As the acting assistant: create an ``assistant_change`` for ``operation_id`` on
        ``agent`` at its current revision, and have its on-behalf-of user approve it. The id."""
        ...

    async def start_test_run(
        self, agent: str, input: dict[str, Any], *, approved_action_id: str | None = None
    ) -> Outcome:
        """``startAgentTestRun``; ``value`` is the run id."""
        ...

    async def test_run_definition(self, run_id: str) -> FrozenAgent:
        """Claim the test run again (a resume) and read what M9 hands its engine."""
        ...

    async def undo_delete(
        self, assistant_user: str, agent: str, *, by: str | None = None
    ) -> Outcome:
        """M15's undo of the assistant's ``createAgent``: ``deleteAgent`` through the undo
        context (R19, R32), asked for by ``by`` (default: the assistant's own user)."""
        ...

    async def add_text(
        self,
        agent: str,
        *,
        tokens: int,
        text: str | None = None,
        ready: bool = True,
        vectors: Sequence[float] | None = None,
    ) -> str:
        """A typed-text knowledge source; when ``ready``, its set is ingested now (with an
        embedding of ``vectors`` under the tenant's embedding model when given)."""
        ...

    async def knowledge_set(self, agent: str) -> str | None:
        """The draft's current knowledge set."""
        ...

    async def ingestion_context(self, agent: str) -> TenantContext:
        """The ``run`` credential of the ingestion system run for the draft's current set."""
        ...

    async def add_test(self, agent: str, case: TestCase, output: Mapping[str, Any]) -> str:
        """An agent test, and the output the agent produces for it."""
        ...

    async def finished_run(self, agent: str, *, summary_only: bool) -> str:
        """A finished run of ``agent``'s current published version that kept, or did not keep,
        its data."""
        ...

    async def test_from_run(self, agent: str, run_id: str) -> Outcome:
        """``createAgentTestFromRun``."""
        ...

    async def run_context(
        self,
        agent: str,
        *,
        thread_id: str | None = None,
        knowledge_set_id: str | None = None,
        started_by: TenantContext | None = None,
        agentless: bool = False,
    ) -> TenantContext:
        """A ``run`` credential of a **new** run of ``agent``'s current published version, started
        by ``started_by`` (default: the caller), whose scope holds this thread and set (R13).
        ``agentless``: the scope names no ``agent_id`` at all."""
        ...

    async def api_key_context(self, user: str) -> TenantContext:
        """A ``session``-free credential: a **new** API key created by ``user``."""
        ...

    async def firing_job_context(self, pins: TriggerTarget | None) -> TenantContext:
        """A ``job`` credential of ``tenant`` as a **trigger firing** holds one (ruling R6,
        oaf-kernel#218), bound to a new trigger whose row pins ``pins``. ``pins=None`` is a
        ``job`` credential of the tenant bound to no firing at all. Each call is a new trigger
        and a new firing, so two calls are two bindings."""
        ...

    async def trigger_toggles(self, agent: str) -> list[bool]:
        """Every ``M11.set_triggers_enabled_for`` M06 made for ``agent``, in order."""
        ...

    # --- changing a published agent (amended 2026-11-27, OpenAgenticFramework#597) ----------

    async def trigger_moves(self, agent: str) -> list[tuple[int, bool]]:
        """Every ``M11.set_triggers_enabled_for`` M06 made for ``agent``, in order, as the
        ``(version, enabled)`` it sent."""
        ...

    def delay_next_trigger_move(self) -> asyncio.Event:
        """The next entry-point move M06 makes waits after its commit, before it re-reads the
        agent, until the event is set."""
        ...

    async def rollback(self, agent: str, version: int) -> Outcome:
        """``rollbackAgent`` as the acting caller."""
        ...

    async def agent_state(self, agent: str) -> AgentState:
        """What ``getAgent`` says about the agent's versions."""
        ...

    async def audit(self, agent: str) -> list[tuple[str, str]]:
        """Every audit entry about ``agent``: ``(action, source)``, in order."""
        ...

    async def events(self, agent: str) -> list[tuple[str, dict[str, Any]]]: ...

    # --- REAL_ONLY ------------------------------------------------------------------------

    async def get_with_etag(self, agent: str, etag: str | None) -> tuple[int, str]:
        """``getAgent`` over HTTP with ``If-None-Match``: ``(status, etag)``."""
        ...

    async def url_source_fetches(self, agent: str, url: str) -> list[tuple[str, str]]:
        """Add a URL source, let its ingestion run, and report every fetch of the URL as
        ``(where, route_kind)``: ``where`` is ``box`` or ``platform``."""
        ...

    async def tables_written_by_event_job(self, agent: str) -> set[str]:
        """Run a test run of ``agent`` to its end and report the tables the M06 event job wrote."""
        ...

    async def tables_job_credential_may_write(self) -> set[str]:
        """The M06 tables whose pinned policy admits a ``job`` credential for writing."""
        ...


async def _outcome_code(awaitable: Awaitable[Any]) -> str | None:
    try:
        await awaitable
    except ApiError as exc:
        return exc.code
    return None


def _contains(text: str) -> TestCase:
    return TestCase(input={"message": "hi"}, assertions=[Contains(path="answer", text=text)])


@register_suite
class M06AgentsSuite(ContractSuite):
    # --- the lifecycle ---------------------------------------------------------------------

    async def test_publish_creates_new_immutable_version(self, harness: M06Harness) -> None:
        a = await harness.create("Lead scorer", prompt="first")
        one = await harness.publish(a)
        assert one.error_code is None and one.version is not None
        assert (one.version.id, one.version.version) == (a, 1)
        await harness.stop(a)
        await harness.lock(a)
        await harness.edit(a, prompt="second")
        two = await harness.publish(a)
        assert two.version is not None and two.version.version == 2
        ctx = await harness.caller()
        first = await harness.agents.get_frozen(ctx, AgentVersionRef(id=a, version=1))
        second = await harness.agents.get_frozen(ctx, AgentVersionRef(id=a, version=2))
        assert (first.configuration.prompt, second.configuration.prompt) == ("first", "second")

    async def test_stop_returns_to_draft_and_keeps_versions(self, harness: M06Harness) -> None:
        a = await harness.create("A", prompt="kept")
        await harness.publish(a)
        assert (await harness.stop(a)).error_code is None
        assert (await harness.stop(a)).error_code == "agent.not_published"
        await harness.lock(a)
        assert (await harness.edit(a, prompt="changed")).error_code is None
        kept = await harness.agents.get_frozen(
            await harness.caller(), AgentVersionRef(id=a, version=1)
        )
        assert kept.configuration.prompt == "kept"

    async def test_stop_turns_off_current_published(self, harness: M06Harness) -> None:
        a = await harness.create("A")
        await harness.publish(a)
        ctx = await harness.caller()
        assert await harness.agents.current_published(ctx, a) == AgentVersionRef(id=a, version=1)
        await harness.stop(a)
        assert await _outcome_code(harness.agents.current_published(ctx, a)) == (
            "agent.not_published"
        )

    async def test_copy_leaves_original_published_untouched(self, harness: M06Harness) -> None:
        a = await harness.create("Original", prompt="p")
        await harness.publish(a)
        copied = await harness.copy(a, name="Copy")
        assert copied.error_code is None and copied.agent_id not in (None, a)
        assert copied.agent_id is not None
        assert (await harness.edit(copied.agent_id, prompt="edited")).error_code is None
        ctx = await harness.caller()
        assert await harness.agents.current_published(ctx, a) == AgentVersionRef(id=a, version=1)
        original = await harness.agents.get_frozen(ctx, AgentVersionRef(id=a, version=1))
        assert original.configuration.prompt == "p"
        # The original's draft is writable (OpenAgenticFramework#597) and its version stays.
        assert (await harness.edit(a, prompt="x")).error_code is None
        assert (await harness.agents.get_frozen(ctx, AgentVersionRef(id=a, version=1))) == original
        assert await _outcome_code(harness.agents.current_published(ctx, copied.agent_id)) == (
            "agent.not_published"
        )

    # --- pins ------------------------------------------------------------------------------

    async def test_publish_pins_tools_child_agents_and_knowledge_set(
        self, harness: M06Harness
    ) -> None:
        await harness.add_tool("oaf.lookup", 1)
        child = await harness.create("Child")
        await harness.publish(child)
        a = await harness.create(
            "Parent", tools=[{"tool_id": "oaf.lookup", "schema_version": 1}], child_agents=[child]
        )
        await harness.add_text(a, tokens=100, text="the price list")
        published = await harness.publish(a)
        frozen = published.frozen
        assert published.error_code is None and frozen is not None
        assert [(t.pin.tool_id, t.pin.schema_version) for t in frozen.tools] == [("oaf.lookup", 1)]
        assert frozen.child_agents == (AgentVersionRef(id=child, version=1),)
        assert frozen.knowledge_set_id == await harness.knowledge_set(a)
        assert frozen.knowledge_set_id is not None and frozen.knowledge_mode == "prompt"

    async def test_newer_tool_version_does_not_change_published_pin(
        self, harness: M06Harness
    ) -> None:
        await harness.add_tool("oaf.lookup", 1)
        a = await harness.create("A", tools=[{"tool_id": "oaf.lookup", "schema_version": 1}])
        await harness.publish(a)
        await harness.add_tool("oaf.lookup", 2)
        frozen = await harness.agents.get_frozen(
            await harness.caller(), AgentVersionRef(id=a, version=1)
        )
        assert [t.pin.schema_version for t in frozen.tools] == [1]

    async def test_newer_versions_reports_without_applying(self, harness: M06Harness) -> None:
        child = await harness.create("Child", prompt="v1")
        await harness.publish(child)
        parent = await harness.create("Parent", child_agents=[child])
        await harness.publish(parent)
        await harness.stop(child)
        await harness.lock(child)
        await harness.edit(child, prompt="v2")
        await harness.publish(child)
        ctx = await harness.caller()
        pinned = AgentVersionRef(id=child, version=1)
        offers = await harness.agents.newer_versions(ctx, [pinned])
        assert [(o.current, o.newer) for o in offers] == [
            (pinned, AgentVersionRef(id=child, version=2))
        ]
        frozen = await harness.agents.get_frozen(ctx, AgentVersionRef(id=parent, version=1))
        assert frozen.child_agents == (pinned,)
        assert (
            await harness.agents.newer_versions(ctx, [AgentVersionRef(id=child, version=2)]) == []
        )

    async def test_publish_refused_when_publisher_cannot_use_connection(
        self, harness: M06Harness
    ) -> None:
        theirs = await harness.add_connection(created_by="usr_other")
        mine = await harness.add_connection()
        a = await harness.create("A", connections=[theirs])
        assert (await harness.publish(a)).error_code == "connection.use_forbidden"
        await harness.edit(a, connections=[mine])
        assert (await harness.publish(a)).error_code is None

    async def test_publish_refused_for_enters_box_connection_on_runner_labels(
        self, harness: M06Harness
    ) -> None:
        enters = await harness.add_connection(enters_box=True)
        a = await harness.create("A", connections=[enters], runner_labels=["edge"])
        assert (await harness.publish(a)).error_code == "connection.enters_box_on_remote_runner"
        await harness.edit(a, runner_labels=[])
        assert (await harness.publish(a)).error_code is None

    async def test_publish_blocked_by_failing_test(self, harness: M06Harness) -> None:
        a = await harness.create("A")
        await harness.add_test(a, _contains("yes"), {"answer": "no"})
        refused = await harness.publish(a)
        assert refused.error_code == "agent.tests_failed"
        b = await harness.create("B")
        await harness.add_test(b, _contains("yes"), {"answer": "Yes, it is"})
        assert (await harness.publish(b)).error_code is None

    async def test_publish_override_of_failing_test_is_audited(self, harness: M06Harness) -> None:
        a = await harness.create("A")
        await harness.add_test(a, _contains("yes"), {"answer": "no"})
        published = await harness.publish(a, override_reason="known gap, tracked")
        assert published.error_code is None
        assert ("agents.tests.overridden", "ui") in await harness.audit(a)
        published_events = [
            p for t, p in await harness.events(a) if t == "agents.version.published"
        ]
        assert published_events == [{"agent_id": a, "version": 1, "tests_overridden": True}]

    async def test_publish_refused_when_child_agent_not_published(
        self, harness: M06Harness
    ) -> None:
        child = await harness.create("Child")
        a = await harness.create("A", child_agents=[child])
        assert (await harness.publish(a)).error_code == "agent.child_not_published"
        await harness.publish(child)
        assert (await harness.publish(a)).error_code is None

    async def test_knowledge_mode_uses_smallest_window_of_pinned_and_fallback_models(
        self, harness: M06Harness
    ) -> None:
        await harness.add_model("prv_a", "big-200k", context_window=BIG_WINDOW)
        await harness.add_model("prv_b", "small-32k", context_window=SMALL_WINDOW)
        model, fallback = ("prv_a", "big-200k"), [("prv_b", "small-32k")]
        a = await harness.create("K", model=model, fallback=fallback)
        await harness.add_text(a, tokens=9_000)  # min(20,000, 25% of 32,000 = 8,000) = 8,000
        frozen = (await harness.publish(a)).frozen
        assert frozen is not None and frozen.knowledge_mode == "indexed"
        # The control: the same knowledge under the big model alone fits the prompt (20,000).
        b = await harness.create("K2", model=model)
        await harness.add_text(b, tokens=9_000)
        frozen = (await harness.publish(b)).frozen
        assert frozen is not None and frozen.knowledge_mode == "prompt"
        # And the boundary: exactly 8,000 tokens still fit beside the small fallback.
        c = await harness.create("K3", model=model, fallback=fallback)
        await harness.add_text(c, tokens=8_000)
        frozen = (await harness.publish(c)).frozen
        assert frozen is not None and frozen.knowledge_mode == "prompt"

    # --- delete ----------------------------------------------------------------------------

    async def test_delete_refused_while_published_version_referenced(
        self, harness: M06Harness
    ) -> None:
        a = await harness.create("A")
        await harness.publish(a)
        ctx = await harness.caller()
        workflow = Referrer(kind="workflow", id=new_id("wf"), version=1)
        await harness.agents.add_references(ctx, workflow, [AgentVersionRef(id=a, version=1)])
        assert (await harness.delete(a)).error_code == "agent.referenced"
        await harness.agents.release_references(ctx, workflow)
        assert (await harness.delete(a)).error_code is None
        assert await _outcome_code(harness.agents.current_published(ctx, a)) == "agent.not_found"

    async def test_delete_refusal_names_referrers(self, harness: M06Harness) -> None:
        a = await harness.create("A")
        await harness.publish(a)
        ctx = await harness.caller()
        ref = [AgentVersionRef(id=a, version=1)]
        first = Referrer(kind="workflow", id=new_id("wf"), version=3)
        second = Referrer(kind="agent", id=new_id("agt"), version=1)
        await harness.agents.add_references(ctx, first, ref)
        await harness.agents.add_references(ctx, second, ref)
        refused = await harness.delete(a)
        assert refused.error_code == "agent.referenced"
        named = {(r["kind"], r["id"], r["version"]) for r in refused.details["referrers"]}
        assert named == {(r.kind, r.id, r.version) for r in (first, second)}

    # --- the edit lock ---------------------------------------------------------------------

    async def test_edit_needs_lock_and_matching_revision(self, harness: M06Harness) -> None:
        a = await harness.create("A")
        current = await harness.revision(a)
        assert (await harness.edit(a, if_match=current + 1, prompt="x")).error_code == (
            "agent.stale_draft"
        )
        await harness.advance(LOCK_LEASE)  # the lease ends at exactly 120 s
        assert (await harness.edit(a, prompt="x")).error_code == "agent.lock_not_held"
        assert (await harness.lock(a)).error_code is None
        assert (await harness.edit(a, prompt="x")).error_code is None
        assert await harness.revision(a) == current + 1

    async def test_second_editor_gets_locked_error(self, harness: M06Harness) -> None:
        a = await harness.create("A", as_user="usr_ana")
        bo = harness.as_user("usr_bo")
        assert (await bo.lock(a)).error_code == "agent.not_found"  # not shared with bo yet
        await harness.share(a, "usr_bo")
        assert (await bo.lock(a)).error_code == "agent.locked"
        assert (await bo.edit(a, prompt="q")).error_code == "agent.locked"
        assert (await bo.publish(a)).error_code == "agent.locked"
        assert (await harness.as_user("usr_ana").edit(a, prompt="p")).error_code is None

    async def test_admin_takeover_moves_lock(self, harness: M06Harness) -> None:
        a = await harness.create("A", as_user="usr_ana")
        assert (await harness.as_user("usr_bo").takeover(a)).error_code == "auth.forbidden"
        admin = harness.as_user("usr_admin", role="admin")
        assert (await admin.takeover(a)).error_code is None
        assert (await harness.as_user("usr_ana").edit(a, prompt="p")).error_code == "agent.locked"
        assert (await admin.edit(a, prompt="q")).error_code is None
        assert ("agents.lock.taken_over", "ui") in await harness.audit(a)

    async def test_conditional_get_returns_304_when_unchanged(self, harness: M06Harness) -> None:
        a = await harness.create("A")
        status, etag = await harness.get_with_etag(a, None)
        assert status == 200 and etag
        assert (await harness.get_with_etag(a, etag))[0] == 304
        await harness.edit(a, prompt="changed")
        status, newer = await harness.get_with_etag(a, etag)
        assert status == 200 and newer != etag

    # --- the frozen definition -------------------------------------------------------------

    async def test_get_frozen_never_changes_for_a_version(self, harness: M06Harness) -> None:
        schema = {"type": "object", "properties": {"answer": {"type": "string"}}}
        a = await harness.create("A", prompt="one", output_schema=schema)
        await harness.publish(a)
        ctx = await harness.caller()
        ref = AgentVersionRef(id=a, version=1)
        first = await harness.agents.get_frozen(ctx, ref)
        assert first.output_schema is not None
        first.output_schema["type"] = "string"  # a caller's copy, not the stored version
        await harness.stop(a)
        await harness.lock(a)
        await harness.edit(a, prompt="two", output_schema={"type": "string"})
        await harness.publish(a)
        again = await harness.agents.get_frozen(ctx, ref)
        assert again.configuration.prompt == "one" and again.output_schema == schema
        assert await _outcome_code(
            harness.agents.get_frozen(ctx, AgentVersionRef(id=a, version=9))
        ) == ("agent.version_not_found")

    async def test_firing_job_reads_only_its_triggers_pinned_version(
        self, harness: M06Harness
    ) -> None:
        """oaf-kernel#218: a triggered start runs under the firing's ``job`` credential (R6), so
        ``get_frozen`` admits a job — for the one version that firing's trigger pins, and for
        nothing else of the tenant. The admission is the binding, not the kind."""
        a = await harness.create("Pinned", prompt="one")
        assert (await harness.publish(a)).error_code is None
        await harness.stop(a)
        await harness.lock(a)
        assert (await harness.edit(a, prompt="two")).error_code is None
        assert (await harness.publish(a)).error_code is None
        other = await harness.create("Other", prompt="elsewhere")
        assert (await harness.publish(other)).error_code is None

        pinned = AgentVersionRef(id=a, version=2)
        job = await harness.firing_job_context(TriggerTarget(kind="agent", id=a, version=2))
        assert (await harness.agents.get_frozen(job, pinned)).configuration.prompt == "two"

        # Another version of the same agent, and another agent of the same tenant, are refused:
        # the trigger pins one frozen definition and the firing reaches no more than that.
        for ref in (AgentVersionRef(id=a, version=1), AgentVersionRef(id=other, version=1)):
            assert await _outcome_code(harness.agents.get_frozen(job, ref)) == "auth.forbidden"

        # A firing of a trigger that pins something that is not this agent reaches nothing here,
        # including one that pins a workflow or the diagnostic definition.
        for target in (
            TriggerTarget(kind="workflow", id=new_id("wf"), version=2),
            TriggerTarget(kind="diagnostic", id="diagnostic", version=1),
        ):
            elsewhere = await harness.firing_job_context(target)
            assert (
                await _outcome_code(harness.agents.get_frozen(elsewhere, pinned))
                == "auth.forbidden"
            )

        # And the control: a job credential bound to no firing at all reads nothing, so what
        # admits the kind is the binding and never the kind by itself.
        unbound = await harness.firing_job_context(None)
        assert await _outcome_code(harness.agents.get_frozen(unbound, pinned)) == "auth.forbidden"

    async def test_long_lived_marker_and_idle_pause_are_frozen_with_the_version(
        self, harness: M06Harness
    ) -> None:
        """Amended 2026-11-18 (oaf-kernel#175): one-shot or long-lived, and the idle pause, are
        part of the frozen definition M09 reads at ``startRun``, with P3S-10's defaults."""
        one_shot = await harness.create("One shot")
        long_lived = await harness.create("Long lived", long_lived=True)
        tuned = await harness.create(
            "Tuned",
            long_lived=True,
            limits={"max_steps": 50, "max_run_time_s": 3600, "idle_pause_s": 120},
        )
        ctx = await harness.caller()
        frozen: dict[str, FrozenAgent] = {}
        for agent in (one_shot, long_lived, tuned):
            assert (await harness.publish(agent)).error_code is None
            frozen[agent] = await harness.agents.get_frozen(
                ctx, AgentVersionRef(id=agent, version=1)
            )

        assert frozen[one_shot].long_lived is False
        assert frozen[one_shot].limits.idle_pause_s == IDLE_PAUSE_DEFAULT_S == 600
        assert frozen[one_shot].limits.max_run_time_s == 15 * 60
        assert frozen[long_lived].long_lived is True
        assert frozen[long_lived].limits.idle_pause_s == 600
        assert frozen[long_lived].limits.max_run_time_s == 24 * 3600
        assert frozen[tuned].long_lived is True
        assert (frozen[tuned].limits.idle_pause_s, frozen[tuned].limits.max_run_time_s) == (
            120,
            3600,
        )

        # Frozen: a later draft that turns the marker off and changes the pause leaves version 1.
        await harness.stop(tuned)
        await harness.lock(tuned)
        edited = await harness.edit(
            tuned,
            long_lived=False,
            limits={"max_steps": 50, "max_run_time_s": 900, "idle_pause_s": 30},
        )
        assert edited.error_code is None
        assert (await harness.publish(tuned)).error_code is None
        first = await harness.agents.get_frozen(ctx, AgentVersionRef(id=tuned, version=1))
        second = await harness.agents.get_frozen(ctx, AgentVersionRef(id=tuned, version=2))
        assert (first.long_lived, first.limits.idle_pause_s) == (True, 120)
        assert (second.long_lived, second.limits.idle_pause_s) == (False, 30)

    async def test_frozen_definition_carries_bound_connections_and_labels(
        self, harness: M06Harness
    ) -> None:
        connection = await harness.add_connection()
        a = await harness.create("A", connections=[connection], runner_labels=["edge", "eu"])
        frozen = (await harness.publish(a)).frozen
        assert frozen is not None
        assert frozen.bound_connection_ids == frozenset({connection})
        assert frozen.runner_labels == frozenset({"edge", "eu"})

    async def test_engine_setting_not_supported_is_refused(self, harness: M06Harness) -> None:
        engine_id, version = harness.limited_engine
        a = await harness.create(
            "A", engine_id=engine_id, engine_version=version, reasoning_strategy="high"
        )
        refused = await harness.publish(a)
        assert refused.error_code == "agent.setting_unsupported"
        assert refused.details["settings"] == ["reasoning_strategy"]
        await harness.edit(a, reasoning_strategy=None, engine_settings={"turbo": True})
        refused = await harness.publish(a)
        assert refused.error_code == "agent.setting_unsupported"
        assert refused.details["settings"] == ["turbo"]
        # The control: what the engine does support publishes.
        await harness.edit(a, engine_settings={"verbosity": "low"})
        assert (await harness.publish(a)).error_code is None
        # The supporting engine takes the reasoning strategy as a setting (M07 ruling 2).
        b = await harness.create("B", reasoning_strategy="high")
        frozen = (await harness.publish(b)).frozen
        assert frozen is not None and frozen.model.reasoning_strategy == "high"

    # --- memory ----------------------------------------------------------------------------

    async def _memory_agent(self, harness: M06Harness, **memory: Any) -> str:
        a = await harness.create("Memory", memory={"conversation": True, **memory})
        assert (await harness.publish(a)).error_code is None
        return a

    async def test_conversation_memory_round_trips_tool_calls_and_results(
        self, harness: M06Harness
    ) -> None:
        a = await self._memory_agent(harness)
        opener = await harness.run_context(a)
        thread = await harness.agents.open_thread(opener, a, "chat-1")
        assert thread is not None
        run = await harness.run_context(a, thread_id=thread)
        turns = [
            Message(role="user", parts=[TextPart(text="weather in Lima?")]),
            Message(
                role="assistant",
                parts=[ToolCallPart(id="call_1", name="weather.get", arguments={"city": "Lima"})],
            ),
            Message(role="tool", parts=[ToolResultPart(tool_call_id="call_1", content="19 C")]),
            Message(role="assistant", parts=[TextPart(text="It is 19 C.")]),
        ]
        await harness.agents.append_messages(run, thread, run.actor.id, turns)
        assert await harness.agents.load_conversation(run, thread) == turns

    async def test_opaque_provider_parts_keep_their_tag(self, harness: M06Harness) -> None:
        a = await self._memory_agent(harness)
        thread = await harness.agents.open_thread(await harness.run_context(a), a, "chat-1")
        assert thread is not None
        run = await harness.run_context(a, thread_id=thread)
        part = OpaquePart(provider="anthropic_messages", model="model-x", data={"sig": "abc"})
        await harness.agents.append_messages(
            run, thread, run.actor.id, [Message(role="assistant", parts=[part])]
        )
        loaded = await harness.agents.load_conversation(run, thread)
        stored = loaded[0].parts[0]
        assert isinstance(stored, OpaquePart)
        assert (stored.provider, stored.model, stored.data) == (
            part.provider,
            part.model,
            part.data,
        )

    async def test_thread_visible_to_owner_creator_key_and_admins_only(
        self, harness: M06Harness
    ) -> None:
        a = await self._memory_agent(harness)
        ana = await harness.as_user("usr_ana").caller()
        bo = await harness.as_user("usr_bo").caller()
        admin = await harness.as_user("usr_admin", role="admin").caller()
        ui = await harness.agents.open_thread(await harness.run_context(a, started_by=ana), a, None)
        key = await harness.api_key_context("usr_ana")
        other_key = await harness.api_key_context("usr_ana")
        api = await harness.agents.open_thread(
            await harness.run_context(a, started_by=key), a, "order-17"
        )
        assert ui is not None and api is not None
        assert await harness.agents.load_conversation(ana, ui) == []
        assert await harness.agents.load_conversation(admin, ui) == []
        assert await _outcome_code(harness.agents.load_conversation(bo, ui)) == "thread.not_found"
        assert await harness.agents.load_conversation(key, api) == []
        assert await harness.agents.load_conversation(admin, api) == []
        for outsider in (other_key, bo):
            code = await _outcome_code(harness.agents.load_conversation(outsider, api))
            assert code == "thread.not_found"

    async def test_api_threads_with_different_keys_never_share_history(
        self, harness: M06Harness
    ) -> None:
        a = await self._memory_agent(harness)
        first_key = await harness.api_key_context("usr_ana")
        second_key = await harness.api_key_context("usr_ana")
        first = await harness.agents.open_thread(
            await harness.run_context(a, started_by=first_key), a, "same-key"
        )
        second = await harness.agents.open_thread(
            await harness.run_context(a, started_by=second_key), a, "same-key"
        )
        assert first is not None and second is not None and first != second
        run = await harness.run_context(a, thread_id=first, started_by=first_key)
        said = [Message(role="user", parts=[TextPart(text="only for the first key")])]
        await harness.agents.append_messages(run, first, run.actor.id, said)
        assert await harness.agents.load_conversation(second_key, second) == []
        assert await harness.agents.load_conversation(first_key, first) == said

    async def test_notes_agent_wide_by_default_and_per_thread_when_set(
        self, harness: M06Harness
    ) -> None:
        for scope, seen_elsewhere in (("agent", True), ("thread", False)):
            a = await self._memory_agent(harness, notes=True, notes_scope=scope)
            opener = await harness.run_context(a)
            one = await harness.agents.open_thread(opener, a, "one")
            two = await harness.agents.open_thread(opener, a, "two")
            run_one = await harness.run_context(a, thread_id=one)
            run_two = await harness.run_context(a, thread_id=two)
            note = await harness.agents.save_note(run_one, a, one, "prefers email")
            assert note.thread_id == (None if scope == "agent" else one)
            assert [n.text for n in await harness.agents.list_notes(run_one, a, one)] == [
                "prefers email"
            ]
            elsewhere = await harness.agents.list_notes(run_two, a, two)
            assert ([n.id for n in elsewhere] == [note.id]) is seen_elsewhere
        off = await self._memory_agent(harness, notes=False)
        run = await harness.run_context(off)
        assert await _outcome_code(harness.agents.save_note(run, off, None, "x")) == (
            "agent.notes_off"
        )

    async def test_run_credential_reaches_only_its_own_thread(self, harness: M06Harness) -> None:
        a = await self._memory_agent(harness)
        opener = await harness.run_context(a)
        mine = await harness.agents.open_thread(opener, a, "mine")
        theirs = await harness.agents.open_thread(opener, a, "theirs")
        assert mine is not None and theirs is not None
        run = await harness.run_context(a, thread_id=mine)
        other = await harness.run_context(a, thread_id=theirs)
        said = [Message(role="user", parts=[TextPart(text="hello")])]
        await harness.agents.append_messages(run, mine, run.actor.id, said)  # the control
        assert await harness.agents.load_conversation(run, mine) == said
        for call in (
            harness.agents.load_conversation(run, theirs),
            harness.agents.append_messages(run, theirs, run.actor.id, said),
            harness.agents.append_messages(run, mine, other.actor.id, said),
        ):
            assert await _outcome_code(call) == "thread.not_found"
        assert await harness.agents.load_conversation(other, theirs) == []

    async def test_open_thread_returns_none_when_memory_off(self, harness: M06Harness) -> None:
        a = await harness.create("No memory")
        await harness.publish(a)
        assert await harness.agents.open_thread(await harness.run_context(a), a, "k") is None
        b = await self._memory_agent(harness)  # the control
        assert await harness.agents.open_thread(await harness.run_context(b), b, "k") is not None

    # --- knowledge -------------------------------------------------------------------------

    async def test_run_credential_search_limited_to_its_pinned_knowledge_set(
        self, harness: M06Harness
    ) -> None:
        mine, theirs = await harness.create("Mine"), await harness.create("Theirs")
        await harness.add_text(mine, tokens=10, text="refund policy is thirty days")
        await harness.add_text(theirs, tokens=10, text="refund policy is secret")
        await harness.publish(mine)
        await harness.publish(theirs)
        my_set, their_set = await harness.knowledge_set(mine), await harness.knowledge_set(theirs)
        assert my_set is not None and their_set is not None
        run = await harness.run_context(mine, knowledge_set_id=my_set)
        found = await harness.agents.search(run, my_set, "refund", None, 8, 4000)
        assert [c.text for c in found.chunks] == ["refund policy is thirty days"]
        refused = harness.agents.search(run, their_set, "refund", None, 8, 4000)
        assert await _outcome_code(refused) == "auth.forbidden"

    async def test_knowledge_set_is_immutable_once_ready(self, harness: M06Harness) -> None:
        a = await harness.create("A")
        source = await harness.add_text(a, tokens=5, text="five words of planted text", ready=False)
        kset = await harness.knowledge_set(a)
        assert kset is not None
        assert (await harness.publish(a)).error_code == "agent.knowledge_not_ready"
        ingest = await harness.ingestion_context(a)
        chunk = ChunkIn(source_id=source, chunk_no=0, text="five words of planted text", tokens=5)
        await harness.agents.write_chunks(ingest, kset, [chunk])
        await harness.agents.complete_set(ingest, kset, IngestionOutcome(ok=True, token_count=5))
        for call in (
            harness.agents.write_chunks(ingest, kset, [chunk]),
            harness.agents.complete_set(ingest, kset, IngestionOutcome(ok=True, token_count=5)),
        ):
            assert await _outcome_code(call) == "knowledge.set_immutable"
        assert (await harness.publish(a)).error_code is None

    async def test_unchanged_knowledge_reuses_set_across_versions(
        self, harness: M06Harness
    ) -> None:
        a = await harness.create("A")
        await harness.add_text(a, tokens=10, text="first source")
        one = (await harness.publish(a)).frozen
        await harness.stop(a)
        await harness.lock(a)
        await harness.edit(a, prompt="only the prompt changed")
        two = (await harness.publish(a)).frozen
        assert one is not None and two is not None
        assert one.knowledge_set_id is not None and two.knowledge_set_id == one.knowledge_set_id
        await harness.stop(a)
        await harness.lock(a)
        await harness.add_text(a, tokens=10, text="second source")
        three = (await harness.publish(a)).frozen
        assert three is not None and three.knowledge_set_id not in (None, one.knowledge_set_id)

    async def test_search_without_embeddings_is_text_only_and_says_so(
        self, harness: M06Harness
    ) -> None:
        a = await harness.create("A")
        for n in range(4):
            await harness.add_text(a, tokens=30, text=f"shipping rule {n}")
        await harness.add_text(a, tokens=30, text="unrelated")
        await harness.publish(a)
        kset = await harness.knowledge_set(a)
        assert kset is not None
        session = await harness.caller()
        found = await harness.agents.search(session, kset, "Shipping", None, 8, 4000)
        assert found.text_only is True and found.reason == "no_embedding_model"
        assert len(found.chunks) == 4 and all("shipping" in c.text for c in found.chunks)
        assert (
            len((await harness.agents.search(session, kset, "shipping", None, 2, 4000)).chunks) == 2
        )
        assert (
            len((await harness.agents.search(session, kset, "shipping", None, 8, 60)).chunks) == 2
        )
        # A vector is ignored, and said to be, when the set has no embeddings.
        ignored = await harness.agents.search(session, kset, "shipping", [0.1, 0.2], 8, 4000)
        assert ignored.text_only is True and ignored.reason == "no_embedding_model"

    async def test_search_refuses_vector_from_another_model(self, harness: M06Harness) -> None:
        a = await harness.create("A")
        await harness.add_text(a, tokens=10, text="embedded text", vectors=[1.0, 0.0, 0.0])
        await harness.publish(a)
        kset = await harness.knowledge_set(a)
        assert kset is not None
        session = await harness.caller()
        refused = harness.agents.search(session, kset, "embedded", [1.0, 0.0], 8, 4000)
        assert await _outcome_code(refused) == "knowledge.vector_model_mismatch"
        fused = await harness.agents.search(session, kset, "embedded", [1.0, 0.0, 0.0], 8, 4000)
        assert fused.text_only is False and fused.reason is None
        assert [c.text for c in fused.chunks] == ["embedded text"]

    async def test_url_source_is_fetched_only_through_a_broker_route(
        self, harness: M06Harness
    ) -> None:
        a = await harness.create("A")
        fetches = await harness.url_source_fetches(a, "https://docs.example.com/guide")
        assert fetches, "the ingestion fetched nothing, so the check below would be empty"
        assert all(f == ("box", "credential_free") for f in fetches)

    # --- the assistant ---------------------------------------------------------------------

    async def test_assistant_run_credential_admitted_only_for_allowed_operations(
        self, harness: M06Harness
    ) -> None:
        a = await harness.create("A", as_user="usr_ana")
        narrow = harness.as_assistant(
            "usr_ana", allowed_operations={"getAgent", "updateAgentDraft"}
        )
        assert (await narrow.edit(a, prompt="by the assistant")).error_code is None
        assert (await narrow.publish(a)).error_code == "auth.forbidden"
        assert (await narrow.delete(a)).error_code in {
            "auth.forbidden",
            "auth.credential_kind_not_accepted",
        }

    async def test_assistant_and_its_user_are_one_lock_holder_and_another_user_is_locked_out(
        self, harness: M06Harness
    ) -> None:
        a = await harness.create("X", as_user="usr_ana")
        await harness.share(a, "usr_bo")
        assert (await harness.as_assistant("usr_ana").edit(a, prompt="p")).error_code is None
        assert (await harness.as_user("usr_ana").edit(a, prompt="p2")).error_code is None
        assert (await harness.as_user("usr_bo").edit(a, prompt="q")).error_code == "agent.locked"
        assert (await harness.as_assistant("usr_bo").edit(a, prompt="q")).error_code == (
            "agent.locked"
        )

    async def test_assistant_publish_or_test_run_without_approved_action_is_refused(
        self, harness: M06Harness
    ) -> None:
        a = await harness.create("A", as_user="usr_ana")
        assistant = harness.as_assistant("usr_ana")
        assert (await assistant.publish(a)).error_code == "agent.confirmation_required"
        run = await assistant.start_test_run(a, {"message": "hi"})
        assert run.error_code == "agent.confirmation_required"
        # A person's own credential never needs one.
        assert (await harness.as_user("usr_ana").publish(a)).error_code is None

    async def test_approved_action_is_used_once_and_only_for_its_operation_and_agent(
        self, harness: M06Harness
    ) -> None:
        a = await harness.create("A", as_user="usr_ana")
        b = await harness.create("B", as_user="usr_ana")
        assistant = harness.as_assistant("usr_ana")
        act = await assistant.approve_change(a, "publishAgent")
        wrong_op = await assistant.start_test_run(a, {"message": "hi"}, approved_action_id=act)
        assert wrong_op.error_code == "agent.confirmation_required"
        wrong_agent = await assistant.publish(b, approved_action_id=act)
        assert wrong_agent.error_code == "agent.confirmation_required"
        assert (await assistant.publish(a, approved_action_id=act)).error_code is None
        await harness.as_user("usr_ana").stop(a)
        assert (await assistant.publish(a, approved_action_id=act)).error_code == (
            "agent.confirmation_required"
        )
        test_run = await assistant.approve_change(b, "startAgentTestRun")
        started = await assistant.start_test_run(b, {"message": "hi"}, approved_action_id=test_run)
        assert started.error_code is None and started.value

    async def test_publish_refused_when_draft_changed_after_approval(
        self, harness: M06Harness
    ) -> None:
        a = await harness.create("A", as_user="usr_ana")
        act = await harness.as_assistant("usr_ana").approve_change(a, "publishAgent")
        await harness.as_user("usr_ana").edit(a, prompt="later")
        refused = await harness.as_assistant("usr_ana").publish(a, approved_action_id=act)
        assert refused.error_code == "pending_action.changed_since_approval"

    async def test_approval_view_renders_diff_and_refuses_stale_revision(
        self, harness: M06Harness
    ) -> None:
        a = await harness.create("A", prompt="old wording")
        await harness.publish(a)
        await harness.stop(a)
        await harness.lock(a)
        await harness.edit(a, prompt="new wording")
        ctx = await harness.caller()
        revision = await harness.revision(a)
        view = await harness.agents.approval_view(ctx, a, revision)
        assert "prompt" in view.diff and "old wording" in view.diff and "new wording" in view.diff
        assert "name" not in view.diff.split(":")[0]  # unchanged fields are not listed
        stale = harness.agents.approval_view(ctx, a, revision - 1)
        assert await _outcome_code(stale) == "agent.stale_draft"
        await harness.edit(a, prompt="newer wording")
        moved = await harness.agents.approval_view(ctx, a, revision + 1)
        assert moved.content_hash != view.content_hash

    async def test_undo_delete_admitted_only_through_undo_context_for_assistant_created_agent(
        self, harness: M06Harness
    ) -> None:
        assistant = harness.as_assistant("usr_ana")
        made = await assistant.create("Made by the assistant")
        by_person = await harness.create("Made by a person", as_user="usr_ana")
        direct = await assistant.delete(made)
        assert direct.error_code in {"auth.forbidden", "auth.credential_kind_not_accepted"}
        assert (await harness.undo_delete("usr_ana", by_person)).error_code == "auth.forbidden"
        assert (await harness.undo_delete("usr_ana", made, by="usr_bo")).error_code == (
            "auth.forbidden"
        )
        assert (await harness.undo_delete("usr_ana", made)).error_code is None
        ctx = await harness.as_user("usr_ana").caller()
        assert await _outcome_code(harness.agents.current_published(ctx, made)) == (
            "agent.not_found"
        )

    # --- tests and test runs ---------------------------------------------------------------

    async def test_test_run_resumes_on_its_snapshot_after_draft_changes(
        self, harness: M06Harness
    ) -> None:
        a = await harness.create("A", prompt="as tested")
        started = await harness.start_test_run(a, {"message": "hi"})
        assert started.error_code is None
        await harness.edit(a, prompt="edited after the test started")
        first = await harness.test_run_definition(started.value)
        again = await harness.test_run_definition(started.value)
        assert first.configuration.prompt == again.configuration.prompt == "as tested"

    async def test_test_from_summary_only_run_is_refused(self, harness: M06Harness) -> None:
        a = await harness.create("A")
        await harness.publish(a)
        summary = await harness.finished_run(a, summary_only=True)
        kept = await harness.finished_run(a, summary_only=False)
        await harness.stop(a)  # a test is a draft write
        await harness.lock(a)
        assert (await harness.test_from_run(a, summary)).error_code == "agent.run_data_not_kept"
        assert (await harness.test_from_run(a, kept)).error_code is None

    # --- allowed hosts ---------------------------------------------------------------------

    async def test_publish_refuses_private_loopback_metadata_or_internal_allowed_host(
        self, harness: M06Harness
    ) -> None:
        a = await harness.create("A")
        for host in (
            "10.0.0.8",
            "192.168.1.1",
            "127.0.0.1",
            "[::1]",
            "169.254.169.254",
            "metadata.google.internal",
            "localhost",
            "billing.internal",
            "oaf-api",
            "db",
        ):
            assert (await harness.edit(a, allowed_hosts=[host])).error_code == (
                "agent.allowed_host_invalid"
            ), host
        assert (await harness.edit(a, allowed_hosts=["api.example.com"])).error_code is None
        frozen = (await harness.publish(a)).frozen
        assert frozen is not None and frozen.allowed_hosts == ("api.example.com",)

    # --- job credential (REAL_ONLY) --------------------------------------------------------

    async def test_event_job_writes_only_listed_tables(self, harness: M06Harness) -> None:
        a = await harness.create("A")
        written = await harness.tables_written_by_event_job(a)
        assert written and written <= JOB_TABLES

    async def test_job_credential_admitted_only_on_listed_tables(self, harness: M06Harness) -> None:
        assert await harness.tables_job_credential_may_write() == JOB_TABLES

    # --- other modules' reads --------------------------------------------------------------

    async def test_count_versions_using_provider_counts_fallbacks_too(
        self, harness: M06Harness
    ) -> None:
        await harness.add_model("prv_main", "m", context_window=None)
        await harness.add_model("prv_spare", "s", context_window=None)
        a = await harness.create("A", model=("prv_main", "m"), fallback=[("prv_spare", "s")])
        await harness.publish(a)
        ctx = await harness.caller()
        count = harness.agents.count_versions_using_provider
        assert await count(ctx, harness.provider("prv_spare")) == 1
        assert await count(ctx, harness.provider("prv_main")) == 1
        assert await count(ctx, harness.provider("prv_default")) == 0
        await harness.stop(a)
        await harness.lock(a)
        await harness.publish(a)
        assert await count(ctx, harness.provider("prv_spare")) == 2

    async def test_export_for_tenant_contains_no_secret(self, harness: M06Harness) -> None:
        connection = await harness.add_connection(created_by="usr_owner")
        owner = harness.as_user("usr_owner", role="owner")
        a = await owner.create("Exported", connections=[connection])
        await owner.publish(a)
        docs = [d async for d in harness.agents.export_for_tenant(await owner.caller())]
        mine = [d for d in docs if d.agent_id == a]
        assert len(mine) == 1 and [v.version for v in mine[0].versions] == [1]
        assert mine[0].versions[0].definition.bound_connection_ids == frozenset({connection})
        dumped = json.dumps([d.model_dump(mode="json") for d in docs])
        assert harness.planted_secret not in dumped

    async def test_upgrade_check_reports_missing_tool_engine_or_node_kind(
        self, harness: M06Harness
    ) -> None:
        await harness.add_tool("oaf.lookup", 1)
        a = await harness.create("A", tools=[{"tool_id": "oaf.lookup", "schema_version": 1}])
        frozen = (await harness.publish(a)).frozen
        assert frozen is not None
        engine = (frozen.engine_id, frozen.engine_version)
        bare = await harness.agents.check_upgrade_compatibility(PlatformRelease(version="9.0.0"))
        mine = {(p.kind, p.name) for p in bare if p.agent_id == a}
        assert mine == {("tool", "oaf.lookup@1"), ("engine", f"{engine[0]}@{engine[1]}")}
        complete = PlatformRelease(
            version="9.0.0", tools=frozenset({("oaf.lookup", 1)}), engines=frozenset({engine})
        )
        problems = await harness.agents.check_upgrade_compatibility(complete)
        assert [p for p in problems if p.agent_id == a] == []
        # An agent pins no workflow node kind, so none can go missing: node kinds are M08's.

    async def test_publish_and_stop_toggle_triggers_through_m11(self, harness: M06Harness) -> None:
        a = await harness.create("A")
        assert await harness.trigger_toggles(a) == []
        await harness.publish(a)
        assert await harness.trigger_toggles(a) == [True]
        await harness.stop(a)
        assert await harness.trigger_toggles(a) == [True, False]

    async def test_every_change_is_audited(self, harness: M06Harness) -> None:
        a = await harness.create("A", as_user="usr_ana")
        ana = harness.as_user("usr_ana")
        await ana.edit(a, prompt="by hand")
        await harness.as_assistant("usr_ana").edit(a, prompt="by the assistant")
        await harness.add_tool("oaf.lookup", 1)
        await ana.edit(
            a, tools=[{"tool_id": "oaf.lookup", "schema_version": 1, "approval_off": True}]
        )
        await ana.publish(a)
        await ana.stop(a)
        copied = await ana.copy(a)
        await ana.delete(a)
        audit = await harness.audit(a)
        for expected in (
            ("agents.agent.created", "ui"),
            ("agents.agent.updated", "ui"),
            ("agents.agent.updated", "assistant"),
            ("agents.tool.approval_off", "ui"),
            ("agents.version.published", "ui"),
            ("agents.agent.stopped", "ui"),
            ("agents.agent.deleted", "ui"),
        ):
            assert expected in audit, expected
        assert copied.agent_id is not None
        assert ("agents.agent.created", "ui") in await harness.audit(copied.agent_id)

    async def test_agent_errors_have_en_and_es(self, harness: M06Harness) -> None:
        en, es = load_messages("en"), load_messages("es")
        assert len(ERROR_CODES) == 30
        for code in ERROR_CODES:
            assert_known_code(code)
            assert en[code].strip() and es[code].strip() and en[code] != es[code], code

    # --- review round 1 (oaf-kernel#169) ---------------------------------------------------

    async def test_publish_refused_when_draft_changes_while_publishing(
        self, harness: M06Harness
    ) -> None:
        a = await harness.create("A", as_user="usr_ana", prompt="approved")
        ana = harness.as_user("usr_ana")
        assistant = harness.as_assistant("usr_ana")
        act = await assistant.approve_change(a, "publishAgent")
        edits: list[Outcome] = []

        async def slip_in() -> None:
            edits.append(await ana.edit(a, prompt="slipped in"))

        published = await assistant.publish_interrupted(a, slip_in, approved_action_id=act)
        assert [e.error_code for e in edits] == [None]
        assert published.error_code == "pending_action.changed_since_approval"
        ctx = await harness.as_user("usr_ana").caller()
        assert await _outcome_code(harness.agents.current_published(ctx, a)) == (
            "agent.not_published"
        )
        # A person's own publish is held to the revision it was sent at in the same way.
        b = await harness.create("B", as_user="usr_ana")

        async def edit_b() -> None:
            edits.append(await ana.edit(b, prompt="x"))

        published = await ana.publish_interrupted(b, edit_b)
        assert edits[-1].error_code is None and published.error_code == "agent.stale_draft"
        assert await _outcome_code(harness.agents.current_published(ctx, b)) == (
            "agent.not_published"
        )

    async def test_a_returned_draft_is_a_copy_of_the_stored_one(self, harness: M06Harness) -> None:
        schema = {"type": "object", "properties": {"answer": {"type": "string"}}}
        a = await harness.create(
            "A", engine_settings={"verbosity": {"level": "low"}}, output_schema=schema
        )
        draft = await harness.read_draft(a)
        draft.engine_settings["verbosity"]["level"] = "loud"
        draft.output_schema["properties"]["answer"]["type"] = "integer"
        again = await harness.read_draft(a)
        assert again.engine_settings == {"verbosity": {"level": "low"}}
        assert again.output_schema == schema
        frozen = (await harness.publish(a)).frozen
        assert frozen is not None and frozen.output_schema == schema
        assert frozen.engine_settings.model_dump() == {"verbosity": {"level": "low"}}

    async def test_run_reads_only_its_own_threads_notes(self, harness: M06Harness) -> None:
        a = await self._memory_agent(harness, notes=True, notes_scope="thread")
        opener = await harness.run_context(a)
        one = await harness.agents.open_thread(opener, a, "one")
        two = await harness.agents.open_thread(opener, a, "two")
        run_one = await harness.run_context(a, thread_id=one)
        run_two = await harness.run_context(a, thread_id=two)
        await harness.agents.save_note(run_one, a, one, "only for thread one")
        assert [n.text for n in await harness.agents.list_notes(run_one, a, one)] == [
            "only for thread one"
        ]  # the control
        stolen = harness.agents.list_notes(run_two, a, one)
        assert await _outcome_code(stolen) == "thread.not_found"

    async def test_test_snapshot_read_needs_the_agents_read_access(
        self, harness: M06Harness
    ) -> None:
        ana = harness.as_user("usr_ana")
        a = await harness.create("A", as_user="usr_ana", prompt="private draft")
        started = await ana.start_test_run(a, {"message": "hi"})
        assert started.error_code is None
        snapshot = await ana.test_snapshot_id(started.value)
        own = await harness.agents.get_test_snapshot(await ana.caller(), snapshot)
        assert own.configuration.prompt == "private draft"  # the control
        bo = await harness.as_user("usr_bo").caller()
        refused = await _outcome_code(harness.agents.get_test_snapshot(bo, snapshot))
        assert refused in {"agent.not_found", "agent.version_not_found"}
        await harness.share(a, "usr_bo")
        shared = await harness.agents.get_test_snapshot(bo, snapshot)
        assert shared.configuration.prompt == "private draft"

    async def test_child_pinned_by_a_published_parent_cannot_be_deleted(
        self, harness: M06Harness
    ) -> None:
        child = await harness.create("Child")
        await harness.publish(child)
        parent = await harness.create("Parent", child_agents=[child])
        assert (await harness.publish(parent)).error_code is None
        refused = await harness.delete(child)
        assert refused.error_code == "agent.referenced"
        named = {(r["kind"], r["id"], r["version"]) for r in refused.details["referrers"]}
        assert named == {("agent", parent, 1)}
        # Once nothing that can run pins it, it goes.
        assert (await harness.delete(parent)).error_code is None
        assert (await harness.delete(child)).error_code is None

    # --- changing a published agent (amended 2026-11-27, OpenAgenticFramework#597) ----------

    async def test_draft_write_while_published_leaves_the_live_version_serving(
        self, harness: M06Harness
    ) -> None:
        a = await harness.create("A", prompt="live")
        source = await harness.add_text(a, tokens=10, text="kept with the version")
        assert (await harness.publish(a)).error_code is None
        ctx = await harness.caller()
        live = await harness.agents.get_frozen(ctx, AgentVersionRef(id=a, version=1))
        assert (await harness.lock(a)).error_code is None
        assert (await harness.edit(a, prompt="next")).error_code is None
        assert (await harness.remove_source(a, source)).error_code is None
        # Nothing that serves the live agent reads the draft.
        assert await harness.agents.current_published(ctx, a) == AgentVersionRef(id=a, version=1)
        assert await harness.agents.get_frozen(ctx, AgentVersionRef(id=a, version=1)) == live
        assert live.configuration.prompt == "live" and live.knowledge_set_id is not None
        assert await harness.knowledge_set(a) != live.knowledge_set_id
        assert await harness.trigger_moves(a) == [(1, True)]
        assert (await harness.read_draft(a)).prompt == "next"

    async def test_publish_while_published_makes_the_next_version_and_moves_triggers(
        self, harness: M06Harness
    ) -> None:
        a = await harness.create("A", prompt="one")
        await harness.publish(a)
        ctx = await harness.caller()
        await harness.lock(a)
        await harness.edit(a, prompt="two")
        two = await harness.publish(a)
        assert two.error_code is None and two.version == AgentVersionRef(id=a, version=2)
        assert await harness.agents.current_published(ctx, a) == two.version
        assert await harness.trigger_moves(a) == [(1, True), (2, True)]
        one = await harness.agents.get_frozen(ctx, AgentVersionRef(id=a, version=1))
        assert one.configuration.prompt == "one"
        # A stop and a republish never reuse a number.
        await harness.stop(a)
        await harness.lock(a)
        three = await harness.publish(a)
        assert three.version == AgentVersionRef(id=a, version=3)

    async def test_rollback_makes_an_earlier_version_live(self, harness: M06Harness) -> None:
        a = await harness.create("A", prompt="one")
        await harness.publish(a)
        await harness.lock(a)
        await harness.edit(a, prompt="two")
        await harness.publish(a)
        await harness.edit(a, prompt="work in progress")
        ctx = await harness.caller()
        assert (await harness.rollback(a, 1)).error_code is None
        assert await harness.agents.current_published(ctx, a) == AgentVersionRef(id=a, version=1)
        assert (await harness.trigger_moves(a))[-1] == (1, True)
        assert (await harness.read_draft(a)).prompt == "work in progress"  # draft untouched
        assert ("agents.agent.rolled_back", "ui") in await harness.audit(a)
        assert (
            "agents.version.rolled_back",
            {"agent_id": a, "version": 1, "from_version": 2},
        ) in await harness.events(a)
        # A later version can be made live again after it.
        assert (await harness.rollback(a, 2)).error_code is None
        assert await harness.agents.current_published(ctx, a) == AgentVersionRef(id=a, version=2)
        # Not a run credential's: the assistant cannot roll back.
        refused = await harness.as_assistant("usr_default").rollback(a, 1)
        assert refused.error_code in {"auth.credential_kind_not_accepted", "auth.forbidden"}
        assert await harness.agents.current_published(ctx, a) == AgentVersionRef(id=a, version=2)

    async def test_rollback_refused_on_a_stopped_agent_or_a_missing_version(
        self, harness: M06Harness
    ) -> None:
        a = await harness.create("A")
        assert (await harness.rollback(a, 1)).error_code == "agent.not_published"
        await harness.publish(a)
        assert (await harness.rollback(a, 7)).error_code == "agent.version_not_found"
        # The current version: nothing changes and nothing is recorded, but the move is re-sent.
        audit = await harness.audit(a)
        assert (await harness.rollback(a, 1)).error_code is None
        assert await harness.audit(a) == audit
        assert await harness.trigger_moves(a) == [(1, True), (1, True)]
        await harness.stop(a)
        assert (await harness.rollback(a, 1)).error_code == "agent.not_published"

    async def test_overlapping_publishes_end_with_triggers_on_the_newest_version(
        self, harness: M06Harness
    ) -> None:
        a = await harness.create("A", prompt="one")
        await harness.publish(a)
        await harness.lock(a)
        await harness.edit(a, prompt="two")
        held = harness.delay_next_trigger_move()
        delayed = asyncio.ensure_future(harness.publish(a))  # version 2, its move held
        for _ in range(50):
            await asyncio.sleep(0)
            if (await harness.agent_state(a)).current_version == 2:
                break
        assert (await harness.agent_state(a)).current_version == 2
        await harness.edit(a, prompt="three")
        three = await harness.publish(a)
        assert three.version == AgentVersionRef(id=a, version=3)
        held.set()
        assert (await delayed).error_code is None
        # The delayed move of version 2 re-read the agent: it sends 3, never 2 after 3.
        moves = await harness.trigger_moves(a)
        assert moves[-1] == (3, True) and (2, True) not in moves

    async def test_first_published_at_survives_stop(self, harness: M06Harness) -> None:
        a = await harness.create("A", prompt="one")
        never = await harness.agent_state(a)
        assert never.first_published_at is None and not never.unpublished_changes
        await harness.publish(a)
        first = (await harness.agent_state(a)).first_published_at
        assert first is not None
        assert not (await harness.agent_state(a)).unpublished_changes
        await harness.lock(a)
        await harness.edit(a, prompt="two")
        assert (await harness.agent_state(a)).unpublished_changes
        await harness.edit(a, prompt="one")  # back to the live version's content
        assert not (await harness.agent_state(a)).unpublished_changes
        await harness.stop(a)
        stopped = await harness.agent_state(a)
        assert stopped.first_published_at == first and stopped.current_version is None
        assert not stopped.unpublished_changes  # no live version to differ from
        await harness.lock(a)
        await harness.publish(a)
        assert (await harness.agent_state(a)).first_published_at == first

    async def test_current_published_hides_agents_the_caller_cannot_see(
        self, harness: M06Harness
    ) -> None:
        a = await harness.create("A")
        await harness.publish(a)
        other = await harness.create("Other")
        await harness.publish(other)
        bo = await harness.as_user("usr_bo").caller()
        missing = await _outcome_code(harness.agents.current_published(bo, new_id("agt")))
        assert missing == "agent.not_found"
        assert await _outcome_code(harness.agents.current_published(bo, a)) == missing
        own_run = await harness.run_context(a)
        assert await harness.agents.current_published(own_run, a) == AgentVersionRef(
            id=a, version=1
        )  # the control
        other_run = await harness.run_context(other)
        assert await _outcome_code(harness.agents.current_published(other_run, a)) == missing
        await harness.share(a, "usr_bo")
        assert await harness.agents.current_published(bo, a) == AgentVersionRef(id=a, version=1)

    # --- review round 2 (oaf-kernel#169) ---------------------------------------------------

    async def test_assistant_test_run_freezes_the_approved_draft(self, harness: M06Harness) -> None:
        a = await harness.create("A", as_user="usr_ana", prompt="approved")
        ana = harness.as_user("usr_ana")
        assistant = harness.as_assistant("usr_ana")
        act = await assistant.approve_change(a, "startAgentTestRun")

        async def slip_in() -> None:
            assert (await ana.edit(a, prompt="slipped in")).error_code is None

        started = await assistant.start_test_run_interrupted(
            a, {"message": "hi"}, slip_in, approved_action_id=act
        )
        assert started.error_code is None
        frozen = await harness.test_run_definition(started.value)
        assert frozen.configuration.prompt == "approved"

    async def test_publish_refused_when_the_lock_is_lost_while_publishing(
        self, harness: M06Harness
    ) -> None:
        a = await harness.create("A", as_user="usr_ana")
        await harness.share(a, "usr_bo")
        bo = harness.as_user("usr_bo")

        async def lose_the_lock() -> None:
            await harness.advance(LOCK_LEASE)
            assert (await bo.lock(a)).error_code is None

        published = await harness.as_user("usr_ana").publish_interrupted(a, lose_the_lock)
        assert published.error_code == "agent.locked"
        ctx = await harness.as_user("usr_ana").caller()
        assert await _outcome_code(harness.agents.current_published(ctx, a)) == (
            "agent.not_published"
        )

    async def test_a_run_scope_naming_no_agent_reaches_no_agent(self, harness: M06Harness) -> None:
        a = await self._memory_agent(harness, notes=True)
        opener = await harness.run_context(a)
        thread = await harness.agents.open_thread(opener, a, "t")
        assert thread is not None  # the control: a scope that names the agent
        nobody = await harness.run_context(a, thread_id=thread, agentless=True)
        for call in (
            harness.agents.open_thread(nobody, a, "t2"),
            harness.agents.list_notes(nobody, a, thread),
            harness.agents.save_note(nobody, a, thread, "x"),
            harness.agents.current_published(nobody, a),
        ):
            assert await _outcome_code(call) in {"auth.forbidden", "agent.not_found"}

    async def test_a_test_is_a_draft_write(self, harness: M06Harness) -> None:
        a = await harness.create("A")
        before = await harness.revision(a)
        assert (await harness.create_test(a, _contains("yes"))).error_code is None
        assert await harness.revision(a) == before + 1
        await harness.advance(LOCK_LEASE)
        assert (await harness.create_test(a, _contains("yes"))).error_code == (
            "agent.lock_not_held"
        )
        await harness.lock(a)
        published = await harness.publish(a, override_reason="the first test has no output yet")
        assert published.error_code is None
        # On a published agent too (OpenAgenticFramework#597), where it changes no version.
        ctx = await harness.caller()
        live = await harness.agents.get_frozen(ctx, AgentVersionRef(id=a, version=1))
        revision = await harness.revision(a)
        assert (await harness.create_test(a, _contains("yes"))).error_code is None
        assert await harness.revision(a) == revision + 1
        assert await harness.agents.get_frozen(ctx, AgentVersionRef(id=a, version=1)) == live

    async def test_a_copy_keeps_its_knowledge_when_the_original_is_deleted(
        self, harness: M06Harness
    ) -> None:
        original = await harness.create("Original")
        await harness.add_text(original, tokens=10, text="the copied refund policy")
        await harness.publish(original)
        copied = await harness.copy(original)
        assert copied.agent_id is not None
        assert (await harness.delete(original)).error_code is None
        frozen = (await harness.publish(copied.agent_id)).frozen
        assert frozen is not None and frozen.knowledge_set_id is not None
        found = await harness.agents.search(
            await harness.caller(), frozen.knowledge_set_id, "refund", None, 8, 4000
        )
        assert [c.text for c in found.chunks] == ["the copied refund policy"]


# --- the confirmation read M09 makes over the listener (oaf-kernel#228) -------------------------

#: The suite's names, in order (oaf-kernel#228).
CONFIRMATION_READ_NAMES = (
    "test_confirmation_read_admitted_on_the_target_the_change_confirms",
    "test_confirmation_read_refused_on_a_target_the_change_does_not_confirm",
    "test_confirmation_read_refused_without_the_served_operation_or_its_binding",
    "test_a_person_reads_the_draft_with_no_confirmation",
)


class M06ConfirmationReadHarness(M06Harness, Protocol):
    """``M06Harness`` plus the internal listener.

    ``internal`` is ``AgentsInternalV1`` as ``oaf-orchestrator`` calls it: the fake directly, the
    real module through its internal listener as service ``orchestrator``, reading the credential
    bound with ``bind_credential``."""

    def internal(self) -> AgentsInternalV1: ...


async def _confirmation_draft(
    harness: M06ConfirmationReadHarness, user: str, name: str
) -> tuple[str, int]:
    """An agent of ``user`` with a published version and an edited draft, and the draft's
    revision: what an ``assistant_change`` confirms, and what its view renders."""
    acting = harness.as_user(user)
    agent = await acting.create(name, prompt="old wording")
    assert (await acting.publish(agent)).error_code is None
    assert (await acting.stop(agent)).error_code is None
    assert (await acting.lock(agent)).error_code is None
    assert (await acting.edit(agent, prompt="new wording")).error_code is None
    return agent, await acting.revision(agent)


def _confirmation_request(
    agent: str,
    revision: int,
    *,
    operation_id: str | None = "createPendingAction",
    confirms: TargetRef | None = None,
) -> ApprovalViewRequest:
    """The call M09 makes while creating the ``assistant_change``: the draft to render, the public
    operation it is serving and the one target that change confirms."""
    return ApprovalViewRequest(
        agent_id=agent,
        revision=revision,
        operation_id=operation_id,
        confirmed_target=confirms,
    )


async def _confirmation_view(
    harness: M06ConfirmationReadHarness, ctx: TenantContext, request: ApprovalViewRequest
) -> ApprovalView:
    with bind_credential(ctx):
        return (await harness.internal().approval_view(request)).view


async def _confirmation_code(
    harness: M06ConfirmationReadHarness, ctx: TenantContext, request: ApprovalViewRequest
) -> str | None:
    try:
        await _confirmation_view(harness, ctx, request)
    except ApiError as exc:
        return exc.code
    return None


@register_suite
class M06ConfirmationReadSuite(ContractSuite):
    """``AgentsInternalV1.approval_view``: the draft M09 renders for an ``assistant_change`` whose
    target is an agent (R26, R12 option A; oaf-kernel#228). ``harness`` is an
    ``M06ConfirmationReadHarness``.

    M09 creates the pending action in another process, so the two values that decide the read for
    the assistant's run travel on the request: the public operation being served and the one target
    the change confirms. Every refusal below is paired with the same call admitted on the confirmed
    target, so a refusal cannot pass because nothing works at all."""

    async def test_confirmation_read_admitted_on_the_target_the_change_confirms(
        self, harness: M06ConfirmationReadHarness
    ) -> None:
        agent, revision = await _confirmation_draft(harness, "usr_ana", "A")
        run = await harness.as_assistant("usr_ana").caller()
        confirms = TargetRef(kind="agent", id=agent)
        view = await _confirmation_view(
            harness, run, _confirmation_request(agent, revision, confirms=confirms)
        )
        # The draft against the published version, rendered by M06 (R26), and a hash over both the
        # draft and its revision.
        assert "old wording" in view.diff and "new wording" in view.diff
        assert view.content_hash
        # The binding admits the read; it does not answer it. The operation's own refusal still
        # stands on the very same confirmed target.
        stale = _confirmation_request(agent, revision - 1, confirms=confirms)
        assert await _confirmation_code(harness, run, stale) == "agent.stale_draft"

    async def test_confirmation_read_refused_on_a_target_the_change_does_not_confirm(
        self, harness: M06ConfirmationReadHarness
    ) -> None:
        agent, revision = await _confirmation_draft(harness, "usr_ana", "A")
        other, other_revision = await _confirmation_draft(harness, "usr_ana", "B")
        run = await harness.as_assistant("usr_ana").caller()
        # B's draft under a change that confirms A: refused, though Ana may read B herself and the
        # run acts on her behalf.
        assert (
            await _confirmation_code(
                harness,
                run,
                _confirmation_request(
                    other, other_revision, confirms=TargetRef(kind="agent", id=agent)
                ),
            )
            == "auth.forbidden"
        )
        # A confirmation of a workflow reaches no agent here: the kind of the confirmed target
        # decides which module renders the draft.
        assert (
            await _confirmation_code(
                harness,
                run,
                _confirmation_request(
                    agent, revision, confirms=TargetRef(kind="workflow", id="wfl_" + "0" * 32)
                ),
            )
            == "auth.forbidden"
        )
        # The controls: each draft on its own confirmation.
        for target, at in ((agent, revision), (other, other_revision)):
            admitted = await _confirmation_view(
                harness,
                run,
                _confirmation_request(target, at, confirms=TargetRef(kind="agent", id=target)),
            )
            assert admitted.content_hash

    async def test_confirmation_read_refused_without_the_served_operation_or_its_binding(
        self, harness: M06ConfirmationReadHarness
    ) -> None:
        agent, revision = await _confirmation_draft(harness, "usr_ana", "A")
        run = await harness.as_assistant("usr_ana").caller()
        confirms = TargetRef(kind="agent", id=agent)
        # No operation served (an older caller, or one that forgot): M1 sees no operation, so the
        # named read is admitted by nothing.
        assert (
            await _confirmation_code(
                harness,
                run,
                _confirmation_request(agent, revision, operation_id=None, confirms=confirms),
            )
            == "auth.forbidden"
        )
        # The operation, with no binding resolved: a named read reaches no target at all.
        assert (
            await _confirmation_code(
                harness, run, _confirmation_request(agent, revision, confirms=None)
            )
            == "auth.forbidden"
        )
        # An operation that names no confirmation read, though the assistant may serve it.
        assert (
            await _confirmation_code(
                harness,
                run,
                _confirmation_request(
                    agent, revision, operation_id="publishAgent", confirms=confirms
                ),
            )
            == "auth.forbidden"
        )
        # The control: the operation M09 serves, bound to the target it confirms.
        assert (
            await _confirmation_view(
                harness, run, _confirmation_request(agent, revision, confirms=confirms)
            )
        ).content_hash

    async def test_a_person_reads_the_draft_with_no_confirmation(
        self, harness: M06ConfirmationReadHarness
    ) -> None:
        """The door narrows the assistant's run and nothing else: the secondary-read rule is for a
        ``run (on-behalf-of)`` only (R12), so a person's own read is decided as before."""
        agent, revision = await _confirmation_draft(harness, "usr_ana", "A")
        ana = await harness.as_user("usr_ana").caller()
        view = await _confirmation_view(
            harness, ana, _confirmation_request(agent, revision, operation_id=None)
        )
        assert "new wording" in view.diff
        # And her own read is still her own: a draft she cannot see is not there for her either.
        hers, at = await _confirmation_draft(harness, "usr_bo", "B")
        assert (
            await _confirmation_code(
                harness, ana, _confirmation_request(hers, at, operation_id=None)
            )
            == "agent.not_found"
        )
