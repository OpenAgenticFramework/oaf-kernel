# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""M07 Engines: the engine interface, the descriptor functions, and the engine event sets.

Source: the glue repository's ``docs/architecture/contracts/M07-engines.md``, section 1 (engine
descriptors), section 2 (the ``Engine``, ``EventSink`` and ``InputSource`` protocols, the
descriptor functions, ``EngineRunSpec``, ``EngineOutcome`` and the engine event table) and section
5. A change here is a design change: fix the contract there first.

M07 owns no table and serves no endpoint, so this module declares no internal contract and no
``ActionSpec``: an engine runs **inside the box** and reaches the platform through M09's public
API. What the kernel owns is the interface every engine implements, the shape of the static
descriptor file, and the two event sets a conformance suite reads.

**The event types are M09's, not this module's.** M09 section 4 is the one place their payloads are
defined and ``BOX_REPORTABLE_TYPES`` is the one list of their names; ``REQUIRED_EVENTS``,
``OPTIONAL_EVENTS`` and ``ALWAYS_ALLOWED_EVENTS`` partition that list to say which an engine must
send, which it may send only when its descriptor declares it, and which it may always send. A test
below ties the partition back to M09's set, so a type added there cannot go unclassified here.

Two places where the slice's wording and the contract's signatures differ, both named in
oaf-kernel#118 and both points for the contract to absorb:

1. **``list_engines`` takes the descriptor file's path, and ``get_engine`` takes the descriptors.**
   The contract writes ``list_engines()`` and ``get_engine(engine_id, version)``, and calls the
   descriptor functions "pure, no I/O". The kernel ships no descriptor file — section 1 puts it in
   ``oaf-engines``, "a static, versioned data file shipped with each release and importable without
   engine code" — so a zero-argument ``list_engines`` here would have nothing to read. The slice
   asks for ``list_engines(path)``: that one function does the reading and validating, and
   ``get_engine`` and ``validate_settings`` stay pure over what it returned.
2. **``validate_settings`` takes the provider protocol as well as the model.** The contract gives
   it ``(descriptor, settings, model)`` and asks it to raise ``engine.provider_unsupported``, but
   ``ModelInfo`` carries a ``provider_id`` and no protocol, so the protocol cannot be derived from
   its arguments. It is a keyword argument here, and a **required** one with no default: the
   provider check is skipped when it is ``None``, and a default would make skipping it the thing
   that happens to a caller who never thought about it. ``protocol=None`` is a caller saying it has
   not resolved the provider; M06 at publish has one and passes it.
"""

import json
import os
import posixpath
import re
from collections.abc import Iterable, Mapping, Sequence
from pathlib import Path, PurePosixPath
from types import MappingProxyType
from typing import Annotated, Any, Literal, Protocol, Self, get_args, get_origin

from pydantic import BaseModel, ConfigDict, Field, SecretStr, model_validator

from oaf_kernel.contracts.m06_agents import (
    AgentEngineSettings,
    AgentLimits,
    ConversationTurn,
    FrozenAgent,
    LimitName,
)
from oaf_kernel.contracts.m09_orchestrator import (
    BOX_REPORTABLE_TYPES,
    OperationIntent,
    RunInput,
    check_box_event_payload,
)
from oaf_kernel.errors import ApiError
from oaf_kernel.providers import ModelInfo, ProviderKind, ProviderProtocol

__all__ = [
    "ENGINE_SPEC_ADDED",
    "ENGINE_SPEC_VERSION",
    "ALWAYS_ALLOWED_EVENTS",
    "BROKER_LIMIT_CODES",
    "REQUIRED_WHEN_RESUMABLE",
    "CONVERSATION_MAX_BYTES",
    "CONVERSATION_MAX_TURNS",
    "ENGINES_DESCRIPTOR_ENV",
    "ERROR_CODES",
    "OPTIONAL_EVENTS",
    "BRANCH_PREFIX",
    "RUN_BRANCH_PREFIX",
    "REQUIRED_EVENTS",
    "RUN_ID_PATTERN",
    "STARTED_EVENT",
    "TERMINAL_EVENTS",
    "UNKNOWN_USAGE",
    "BoxRoute",
    "Checkout",
    "ConversationTurn",
    "Engine",
    "EngineDescriptor",
    "engine_spec_field_paths",
    "spec_for_engine",
    "EngineDescriptorFile",
    "EngineEvent",
    "EngineOutcome",
    "EngineRunSpec",
    "EventSink",
    "Failed",
    "Finished",
    "InputSource",
    "LimitName",
    "LimitReached",
    "MemoryBinding",
    "MemoryBindingKind",
    "OperationIntent",
    "RunInput",
    "SnapshotRef",
    "StopReason",
    "Stopped",
    "Usage",
    "cap_conversation",
    "conversation_bytes",
    "DescriptorSet",
    "get_engine",
    "get_engine_in",
    "list_engines",
    "list_engines_in",
    "run_branch",
    "validate_settings",
]

_MODEL = ConfigDict(frozen=True, extra="forbid", hide_input_in_errors=True)

# Section 5 *Errors*: every M07 code with the status of its row, so the implementation, the fake and
# the suite read one table rather than each repeating a number. These codes appear in
# ``run.engine.failed`` payloads and in ``validate_settings`` refusals.
ERROR_CODES: dict[str, int] = {
    "engine.not_found": 400,
    "engine.setting_unsupported": 400,
    "engine.provider_unsupported": 400,
    "engine.cannot_resume": 409,
    "engine.gave_up": 422,
    # Amended 2026-12-23 (oaf-engines#72): given only a web address, and the page was never read.
    "engine.page_not_read": 422,
    "engine.limit_max_steps": 422,
    "engine.limit_max_spend": 422,
    "engine.llm_error": 502,
    "engine.output_invalid": 422,
    "engine.cli_exited": 502,
    "engine.child_failed": 422,
    # Slice 2 (S10-7): the harness could not clone the repository or check out the run's branch.
    "git.checkout_failed": 502,
    # Phase 6 amendment (G6, C90): engine A's rebase onto the base ref hit a conflict.
    "git.rebase_conflict": 409,
}

#: The broker refusals (M10 section 5) that end a run as a limit rather than a failure (section 2
#: *The minimal engine*, amended 2026-11-18, OpenAgenticFramework#340). A model call the broker
#: refuses with one of these codes ends the run ``limit_reached(<limit>)`` with
#: ``run.limit.reached``: no terminal event, no further model call and **no fallback** (a fallback
#: is a model call too). ``broker.model_not_pinned`` is not a limit: the engine asked for a model
#: the definition does not allow, so the run ends ``failed("broker.model_not_pinned", …)`` and
#: never falls back on it.
BROKER_LIMIT_CODES: Mapping[str, LimitName] = MappingProxyType(
    {
        "broker.max_spend_reached": "max_spend",
        "broker.max_steps_reached": "max_steps",
    }
)

#: The environment variable a service reads the release's descriptor file path from (section 1,
#: amended 2026-11-08, S0-7): the compose generator sets it for ``oaf-orchestrator`` and
#: ``oaf-api``.
ENGINES_DESCRIPTOR_ENV = "OAF_ENGINES_DESCRIPTOR"

#: The first event of every run (section 2 *Engine behaviour* rule 1).
STARTED_EVENT = "run.engine.started"

#: Exactly one of these ends a run the engine finished itself; M09 turns them into its own
#: ``run.run.succeeded`` / ``run.run.failed`` transition. A run that was stopped by M09 has neither.
TERMINAL_EVENTS: frozenset[str] = frozenset({"run.engine.finished", "run.engine.failed"})

#: The four types section 2's table marks *optional*. An engine sends one only when its
#: descriptor declares it: the UI shows what it has and says plainly when an engine cannot show
#: more (6.6).
OPTIONAL_EVENTS: frozenset[str] = frozenset(
    {
        "run.llm_call.completed",
        "run.tool_call.started",
        "run.tool_call.completed",
        "run.progress.reported",
    }
)

#: Box-reportable types an engine may always send, whatever its descriptor declares, and is never
#: required to (amended 2026-11-18, oaf-kernel#176). ``run.llm_call.started`` is sent **before**
#: each model call; its payload has no *data* field, so M09 keeps it whole even for a summary-only
#: run, and a box that resumes the run counts the steps already spent from it rather than from log
#: lines (which a summary-only run does not keep). Not a descriptor's ``optional_events``: the UI
#: reads the trace from ``run.llm_call.completed``, and this one is the engine's own record.
ALWAYS_ALLOWED_EVENTS: frozenset[str] = frozenset({"run.llm_call.started"})

#: Always-allowed types that become **required** of an engine whose descriptor says ``can_resume``
#: (review round 1 of oaf-kernel#178): a resumed box counts the steps already spent from them, so
#: a resumable engine that skipped one would let a resumed run exceed ``max_steps``. A
#: non-resumable engine never resumes, so for it they stay allowed and optional.
REQUIRED_WHEN_RESUMABLE: frozenset[str] = frozenset({"run.llm_call.started"})

#: Every other box-reportable type: required of every engine. Three of them are required *when the
#: thing they report happens* rather than on every run — ``run.input.marked_untrusted`` the first
#: time a run reads outside content (fix round 2, minor m-6), ``run.limit.reached`` when a limit is
#: hit, and ``run.input.accepted`` for a long-lived run's queued input — which is a condition on
#: when they are sent, not a licence to not implement them. Derived from M09's set rather than
#: typed out, so a type added to section 4 lands in exactly one of the two sets.
REQUIRED_EVENTS: frozenset[str] = BOX_REPORTABLE_TYPES - OPTIONAL_EVENTS - ALWAYS_ALLOWED_EVENTS

#: Every type an engine may emit at all.
_ENGINE_EVENT_TYPES: frozenset[str] = REQUIRED_EVENTS | OPTIONAL_EVENTS | ALWAYS_ALLOWED_EVENTS

#: Section 2: "Stop now (cancel, time limit, parent cancelled)".
StopReason = Literal["cancelled", "time_limit", "parent_cancelled"]

#: Resolved in the 2026-10-29 cross-check: M09 builds the binding, ``agent_thread`` from
#: ``M06.open_thread`` or ``assistant_conversation`` from ``StartRunRequest.conversation_id``.
MemoryBindingKind = Literal["agent_thread", "assistant_conversation", "none"]


class EngineEvent(BaseModel):
    """One engine event, on its way to M09's ``appendRunEvents`` as a run event.

    The payload is M09 section 4's and is not re-validated here: this module says which types an
    engine may send, M09 says what each carries. ``type`` is checked, because a type outside the
    box-reportable set is refused by M09 with ``run.event_type_invalid`` and an engine that built
    one has a defect a conformance run should name rather than an HTTP 400 three layers away.
    """

    model_config = _MODEL

    type: str
    payload: dict[str, Any] = Field(default_factory=dict)
    schema_version: int = Field(default=1, ge=1)

    @model_validator(mode="after")
    def _type_is_an_engine_event(self) -> Self:
        if self.type not in _ENGINE_EVENT_TYPES:
            raise ValueError(f"{self.type!r} is not an event an engine may report")
        if check_box_event_payload(self.type, self.payload):
            # M09 refuses these with ``request.validation``. Neither a field name nor a value is
            # repeated: either could be the text the closed schema keeps out.
            raise ValueError(f"{self.type}: the payload does not fit its closed schema")
        return self


#: What ``run.engine.finished`` carries as its ``usage`` when the engine does **not** know its
#: token counts (section 2's event table: "tokens if the engine knows them, else ``unknown``").
UNKNOWN_USAGE = "unknown"


class Usage(BaseModel):
    """The shape of ``run.engine.finished``'s ``usage`` when the engine does know the tokens.

    M09 section 4 owns the payload; this is the kernel's spelling of that one value, so an engine
    and a conformance run agree on it without each writing a dict literal. Trace only: the broker's
    record is the usage of record (ADR 0001 rule 7). Every field is optional because an engine may
    know some counts and not others; an engine that knows none reports ``UNKNOWN_USAGE`` instead
    and returns ``Finished(usage_known=False)``.
    """

    model_config = _MODEL

    input_tokens: int | None = Field(default=None, ge=0)
    output_tokens: int | None = Field(default=None, ge=0)
    cached_tokens: int | None = Field(default=None, ge=0)


class MemoryBinding(BaseModel):
    """Where this run's memory goes (M07 section 2; the 2026-10-29 cross-check)."""

    model_config = _MODEL

    kind: MemoryBindingKind = "none"
    #: ``min_length=1`` on both: an empty string is not an id, and a binding carrying one would
    #: reach M06 or M15 as a lookup for a thread that cannot exist.
    thread_id: str | None = Field(default=None, min_length=1)  # thr_…, for agent_thread
    conversation_id: str | None = Field(default=None, min_length=1)  # assistant_conversation (M15)

    @model_validator(mode="after")
    def _kind_names_its_id_and_no_other(self) -> Self:
        """Each kind names exactly the id it needs, by ``is None`` on each field separately.

        Written out per kind rather than folded into one expression: an earlier version joined the
        two ids with ``or``, which made ``thread_id=""`` on a ``none`` binding collapse to ``None``
        and pass — an id supplied to a binding that must carry none.
        """
        required, forbidden = {
            "agent_thread": (self.thread_id, (("conversation_id", self.conversation_id),)),
            "assistant_conversation": (self.conversation_id, (("thread_id", self.thread_id),)),
            "none": (
                None,
                (("thread_id", self.thread_id), ("conversation_id", self.conversation_id)),
            ),
        }[self.kind]
        if self.kind != "none" and required is None:
            raise ValueError(f"a {self.kind} binding needs its own id")
        for name, value in forbidden:
            if value is not None:
                raise ValueError(f"a {self.kind} binding carries no {name}")
        return self


class BoxRoute(BaseModel):
    """One broker route as the **box** sees it: the base URL the engine calls, and which provider
    or connection it reaches (ADR 0019).

    ``provider_id`` and ``connection_id`` carry ``min_length=1``, as every optional id, path and
    URL in this module and in M06 does. An empty string is not an id, and a validator that asks
    ``is None`` reads one as *present* — so ``provider_id=""`` would satisfy "exactly one target"
    below while naming nothing. The same shape was a real defect in ``MemoryBinding``.

    ``test_no_optional_id_path_or_url_accepts_an_empty_string`` walks the models' fields rather
    than listing them, which covers a field that follows these conventions — a name ending in
    ``_id``, ``_path``, ``_url``, ``_digest``, ``_version`` or ``_name``, typed ``str`` or
    ``str | None``, on a model in its list. It is not an unconditional guarantee about any future
    field: one named ``cache`` or on a model nobody added to that list is not walked, which is why
    a companion test asserts the walk is still selecting a plausible number of fields.

    M10's ``RouteBinding`` is the platform-side shape and deliberately carries no URL — M10 owns
    the route table (ruling R3). This is the box-side pair: the broker's own base URL for
    ``/c/<route>``, which is what engine A's CLI takes as its base URL and what the kernel provider
    adapters take as ``base_url``. It carries **no secret**: the one token for every route is the
    run's broker token on the spec.
    """

    model_config = _MODEL

    route: str = Field(min_length=1)
    base_url: str = Field(min_length=1)
    provider_id: str | None = Field(default=None, min_length=1)
    connection_id: str | None = Field(default=None, min_length=1)
    #: The wire protocol the provider behind this route speaks (the thin slice,
    #: OpenAgenticFramework#246; oaf-engines#10). The one thing an engine cannot work out in the
    #: box: ``FrozenAgent.model`` is a provider id and a model name, and M04's ``getProvider`` does
    #: not admit a run credential. M9 copies it from M04's ``ProviderRoute.protocol``, which it
    #: already reads for each provider route before it starts the box, so it is the same value the
    #: broker's route table is built from. Not a secret: it names a body shape, not a key or a
    #: host. Optional so a spec built before this field still validates; an engine that needs it
    #: and finds ``None`` reports ``engine.provider_unsupported`` rather than guessing.
    protocol: ProviderProtocol | None = None
    #: Which provider is behind the route: M04's ``ProviderRoute.kind``, copied by M9 the same way
    #: as ``protocol``. Providers that share a protocol still differ in what a request may carry
    #: (OpenAI's newer models refuse ``max_tokens``; oaf-engines#74), and this is the one place an
    #: engine can tell them apart. Not a secret. Optional for the same reason as ``protocol``; an
    #: engine that finds ``None`` keeps the protocol's common behaviour.
    provider_kind: ProviderKind | None = None

    @model_validator(mode="after")
    def _one_target(self) -> Self:
        if (self.provider_id is None) == (self.connection_id is None):
            raise ValueError("a route reaches exactly one of provider_id and connection_id")
        if self.protocol is not None and self.provider_id is None:
            raise ValueError("only a provider route carries a protocol")
        if self.provider_kind is not None and self.provider_id is None:
            raise ValueError("only a provider route carries a provider kind")
        return self


#: Every branch a platform checkout works on starts here (S10-4): the run branch is
#: ``oaf/run-<32 hex>`` (S30-4), and nothing a run is given names a branch outside ``oaf/``.
BRANCH_PREFIX = "oaf/"
RUN_BRANCH_PREFIX = "oaf/run-"
#: A platform run id: ``run_`` and the 32 lowercase hex characters of its UUID (rules.md 7;
#: ``oaf_kernel.ids.new_id("run")``). The group is the UUID's hex.
RUN_ID_PATTERN = re.compile(r"run_([0-9a-f]{32})")
# One path component of a branch under ``oaf/``: the characters git accepts in a ref that need no
# quoting anywhere (a pkt-line, a URL query, a shell argument), and nothing else.
_REF_COMPONENT = re.compile(r"[A-Za-z0-9_][A-Za-z0-9._-]*")


def run_branch(run_id: str) -> str:
    """``oaf/run-<the 32 hex characters of run_id>``: the one branch a run's checkout works on and
    the only ref the broker lets that run push (M07 section 2 *The minimal engine in slices 3 and
    4*; M10 *Connection routes in slice 2*; S10-3, S10-4, and S30-4, which replaced slice 2's last
    8 characters: 32 random bits reach even odds of a collision near 77,000 runs).

    **The one derivation.** M09 calls it to name ``Checkout.branch``, the broker calls it on the
    ``run_id`` of the grant its broker token resolved to, to decide which ref a
    ``git-receive-pack`` may update, and the tools take the name from it. Two spellings of this
    rule would let a box push a branch the broker reads as someone else's, or refuse the box its
    own; so there is one.

    Refuses (``ValueError``) anything but a platform run id, ``run_`` and 32 lowercase hex
    characters (``RUN_ID_PATTERN``): a malformed id is a caller's defect to surface, not to
    repair, and an id with ``/``, ``.`` or a space would make a ref that is not the run's own.
    The message names neither the id nor any part of it.
    """
    match = RUN_ID_PATTERN.fullmatch(run_id)
    if match is None:
        raise ValueError("a run id is run_ and 32 lowercase hex characters")
    return RUN_BRANCH_PREFIX + match.group(1)


#: S30-4: ``EngineRunSpec.conversation`` holds at most the latest 50 turns and 64 KiB in total,
#: counted as the sum of the UTF-8 byte lengths of every turn's ``text``.
CONVERSATION_MAX_TURNS = 50
CONVERSATION_MAX_BYTES = 64 * 1024


def conversation_bytes(turns: Iterable[ConversationTurn]) -> int:
    """The size S30-4 caps: the sum of the UTF-8 byte lengths of every turn's ``text``."""
    return sum(len(turn.text.encode("utf-8")) for turn in turns)


def cap_conversation(turns: Iterable[ConversationTurn]) -> tuple[ConversationTurn, ...]:
    """M9's cap (S30-2, S30-4): ``turns`` oldest first, with the oldest dropped first until at most
    ``CONVERSATION_MAX_TURNS`` remain and their ``conversation_bytes`` is at most
    ``CONVERSATION_MAX_BYTES``. The result always builds an ``EngineRunSpec``: one turn larger than
    the byte cap on its own is dropped too, so the result may be empty."""
    kept = list(turns)[-CONVERSATION_MAX_TURNS:]
    total = conversation_bytes(kept)
    start = 0
    while start < len(kept) and total > CONVERSATION_MAX_BYTES:
        total -= len(kept[start].text.encode("utf-8"))
        start += 1
    return tuple(kept[start:])


def _branch_is_under_oaf_prefix(branch: str) -> bool:
    """Whether ``branch`` is a plain ref name under ``oaf/``: components of
    ``_REF_COMPONENT``, no empty component (so no ``//`` and no trailing ``/``), none ending in
    ``.lock`` or ``.``, and no ``..`` anywhere (git refuses those, and ``..`` is how a name would
    climb out of ``refs/heads/oaf/``)."""
    if not branch.startswith(BRANCH_PREFIX) or ".." in branch:
        return False
    for component in branch[len(BRANCH_PREFIX) :].split("/"):
        if not _REF_COMPONENT.fullmatch(component):
            return False
        if component.endswith((".lock", ".")):
            return False
    return True


class Checkout(BaseModel):
    """A git checkout for engine A's git work (6.6), and from slice 2 the minimal engine's
    (S10-4). No credential: the checkout's ``remote`` is the broker's ``github_git`` route, which
    injects the connection's secret on the way out, so nothing secret is in the box.

    ``branch`` (added 2026-11-11, S10-4) is the branch the harness creates and checks out after the
    clone: ``run_branch(run_id)`` when M9 builds it. Additive: ``None`` for every checkout that
    names no branch, as every checkout before slice 2 did. When set it must be under ``oaf/``
    (``BRANCH_PREFIX``), so a spec cannot point a run's work at ``main`` or a tag; the broker's ref
    check is the enforcement, this is the spec refusing to say it.
    """

    model_config = _MODEL

    path: str = Field(min_length=1)
    remote: str | None = Field(default=None, min_length=1)
    ref: str | None = Field(default=None, min_length=1)
    branch: str | None = Field(default=None, min_length=1)

    @model_validator(mode="after")
    def _branch_under_oaf_prefix(self) -> Self:
        # The message names the rule, not the value (see ``EngineRunSpec``'s checkout validator).
        if self.branch is not None and not _branch_is_under_oaf_prefix(self.branch):
            raise ValueError("a checkout's branch is a plain branch name under oaf/")
        return self


class SnapshotRef(BaseModel):
    """What ``resume`` continues from: the saved workspace and memory of a paused long-lived run.
    M09 owns pausing and resuming; the engine only declares ``can_resume`` and reads this."""

    model_config = _MODEL

    snapshot_id: str = Field(min_length=1)
    workspace_digest: str | None = Field(default=None, min_length=1)


class EngineRunSpec(BaseModel):
    """Section 2: what M09 builds from M06's ``FrozenAgent`` — or its test snapshot — and the run.

    ``broker_token`` and ``run_token`` are the only two credentials in the box (section 2 rule 6),
    and a tool that needs anything else asks M03 for a minted token during the run.

    **What ``SecretStr`` covers, measured rather than assumed.** Both tokens stay out of ``repr``,
    ``str``, ``model_dump()`` (where the value is a ``SecretStr``, printing as ``**********``),
    ``model_dump(mode="json")`` and ``model_dump_json()`` (``**********``), and out of the rendered
    text of a ``ValidationError``, which is what ``hide_input_in_errors`` buys.

    **What it does not cover, and the caller's obligation.** A **structured**
    ``ValidationError`` — ``.errors()`` and ``.json()`` — carries the offending input, and for a
    ``missing`` error that input is the whole mapping that was validated. So building a spec with
    ``EngineRunSpec.model_validate({...})`` from a mapping holding **plaintext** tokens, with any
    required field absent, puts both tokens in ``e.errors()``; logging that is a leak that no field
    setting here prevents. Build the spec from ``SecretStr`` values, or report such an error with
    ``e.errors(include_input=False)``. ``tests/contract/test_m07_types.py`` measures both halves,
    so the line above cannot quietly stop being true.
    """

    model_config = _MODEL

    definition: FrozenAgent
    run_id: str = Field(min_length=1)
    step_id: str | None = Field(default=None, min_length=1)
    parent_run_id: str | None = Field(default=None, min_length=1)
    #: The claim's fencing generation, sent with every ``appendRunEvents``, ``listRunInputs`` and
    #: ledger call; M09 refuses a stale claim with ``run_operation.stale_fencing``.
    fencing: int = Field(ge=1)
    task_input: dict[str, Any] = Field(default_factory=dict)
    memory_binding: MemoryBinding = MemoryBinding()
    routes: tuple[BoxRoute, ...] = ()
    broker_token: SecretStr = Field(repr=False)
    api_base_url: str = Field(min_length=1)
    run_token: SecretStr = Field(repr=False)
    limits: AgentLimits = AgentLimits()
    #: M09's own flag: set for a triggered start and for an outside tool result as well as from an
    #: engine's report. The engine reads it; it never decides approval from it (rule 7).
    untrusted_input_seen: bool = False
    workspace_path: str | None = Field(default=None, min_length=1)  # engine A
    checkout: Checkout | None = None  # engine A, for git work
    #: Slices 3 and 4 (S30-4): the prior turns of the run's thread, oldest first, filled by M9
    #: from ``M06.load_conversation`` and capped (``cap_conversation``). Additive and secret-free;
    #: ``()`` for a run with no thread. A value over either cap is refused, so a spec that breaks
    #: them cannot be built.
    conversation: tuple[ConversationTurn, ...] = ()

    @model_validator(mode="after")
    def _conversation_within_its_caps(self) -> Self:
        if len(self.conversation) > CONVERSATION_MAX_TURNS:
            raise ValueError("a conversation holds at most 50 turns")
        if conversation_bytes(self.conversation) > CONVERSATION_MAX_BYTES:
            raise ValueError("a conversation holds at most 64 KiB of text")
        return self

    @model_validator(mode="after")
    def _a_checkout_sits_inside_the_workspace(self) -> Self:
        """A checkout is a directory **inside** the workspace, so it needs one and must be under
        it.

        Containment is checked, not only presence: an earlier version asked whether a workspace had
        been named, which accepted a checkout at ``/elsewhere/repo`` beside a workspace at ``/w``.

        **Both sides are absolute and normalised first**, and both conditions were found the hard
        way. ``PurePosixPath`` does not collapse ``..``, so ``/w/../other`` was lexically "inside"
        ``/w`` and passed the first version of this check — the whole class it exists to refuse.
        Normalising alone then left the relative case: ``../other`` *is* relative to ``.``, so a
        workspace of ``.`` (which is what an unnormalised empty string becomes) contained a path
        above it. A box path is an absolute path inside the container, so requiring that closes it.

        The comparison is lexical and reaches no filesystem: it is a check on what the spec says,
        not on what a box happens to have mounted.

        **The refusal names the fields and not their values.** A validator that interpolates
        caller data into its message echoes whatever is in it, and ``hide_input_in_errors`` does
        not reach an exception message — so a path holding a token appeared in the rendered
        ``ValidationError``. No validator in this module puts a path, a URL or a token field's
        value in its message; the ones that do echo a value echo a rejected member of a closed
        vocabulary (an event type, an error code), which is what makes those refusals actionable.
        """
        if self.checkout is None:
            return self
        if self.workspace_path is None:
            raise ValueError("a checkout is inside a workspace, so it needs a workspace path")
        workspace = PurePosixPath(posixpath.normpath(self.workspace_path))
        checkout = PurePosixPath(posixpath.normpath(self.checkout.path))
        if not workspace.is_absolute():
            raise ValueError("workspace_path is an absolute path inside the box")
        if not checkout.is_absolute():
            raise ValueError("the checkout's path is an absolute path inside the box")
        if not checkout.is_relative_to(workspace):
            raise ValueError("the checkout's path is not inside workspace_path")
        return self


# ---------------------------------------------------------------- the outcome of a run


#: The engine run spec's revision (oaf-orchestrator#52). A published version runs on the engine
#: image of the generation it was frozen against, and that image's kernel refuses a spec field it
#: does not know. So every change to the fields under ``EngineRunSpec`` moves this number, and
#: ``ENGINE_SPEC_ADDED`` names what each revision added. Revision 0 is the spec as every engine
#: before the field ``EngineDescriptor.spec_version`` existed reads it.
ENGINE_SPEC_VERSION = 1

#: What each revision added, as dotted paths below ``EngineRunSpec`` (a list's items have no index:
#: ``routes.provider_kind`` is that field on every route). ``spec_for_engine`` leaves these out for
#: an engine of an older revision.
ENGINE_SPEC_ADDED: Mapping[int, tuple[str, ...]] = MappingProxyType(
    {
        1: ("routes.provider_kind",),
    }
)


def _models_in(annotation: Any) -> Iterable[type[BaseModel]]:
    origin = get_origin(annotation)
    if origin is None:
        if isinstance(annotation, type) and issubclass(annotation, BaseModel):
            yield annotation
        return
    for arg in get_args(annotation):
        yield from _models_in(arg)


def engine_spec_field_paths() -> tuple[str, ...]:
    """Every field under ``EngineRunSpec`` as a dotted path, sorted: the shape a revision pins."""
    out: set[str] = set()

    def walk(model: type[BaseModel], prefix: str, seen: frozenset[type[BaseModel]]) -> None:
        if model in seen:
            return
        for name, field in model.model_fields.items():
            out.add(prefix + name)
            for sub in _models_in(field.annotation):
                walk(sub, f"{prefix}{name}.", seen | {model})

    walk(EngineRunSpec, "", frozenset())
    return tuple(sorted(out))


def _drop(node: Any, path: Sequence[str]) -> Any:
    if isinstance(node, list):
        return [_drop(item, path) for item in node]
    if not isinstance(node, dict) or path[0] not in node:
        return node
    head, rest = path[0], path[1:]
    if not rest:
        return {k: v for k, v in node.items() if k != head}
    return {**node, head: _drop(node[head], rest)}


def spec_for_engine(document: Mapping[str, Any], spec_version: int) -> dict[str, Any]:
    """``document`` (an ``EngineRunSpec`` as JSON) less every field added after ``spec_version``,
    so an engine of that revision reads it. The input is not changed. A revision this kernel does
    not know is refused: there is no telling what such an engine reads."""
    if not 0 <= spec_version <= ENGINE_SPEC_VERSION:
        raise ValueError(f"engine spec revision {spec_version} is not one this kernel knows")
    out: dict[str, Any] = dict(document)
    for revision in range(spec_version + 1, ENGINE_SPEC_VERSION + 1):
        for path in ENGINE_SPEC_ADDED[revision]:
            out = _drop(out, path.split("."))
    return out


class Finished(BaseModel):
    """``finished(output, files, usage_known)``: the agent completed the task."""

    model_config = _MODEL

    outcome: Literal["finished"] = "finished"
    output: dict[str, Any] = Field(default_factory=dict)
    files: tuple[str, ...] = ()  # M18 file ids the run produced
    #: Whether the engine knew its own token counts. The counts themselves travel in the
    #: ``run.engine.finished`` event, not here: M09 owns event payloads, and the broker's record is
    #: the usage of record whatever this says (ADR 0001 rule 7).
    usage_known: bool = False


class Failed(BaseModel):
    """``failed(code, message)``. ``code`` is a section 5 code: an engine returns an agent-level
    failure, it does not raise for one."""

    model_config = _MODEL

    outcome: Literal["failed"] = "failed"
    code: str
    message: str = ""

    @model_validator(mode="after")
    def _code_is_a_section_5_code(self) -> Self:
        if self.code not in ERROR_CODES:
            raise ValueError(f"{self.code!r} is not an M07 error code")
        return self


class Stopped(BaseModel):
    """``stopped(reason)``: M09 stopped the run (cancel, time limit, parent cancelled)."""

    model_config = _MODEL

    outcome: Literal["stopped"] = "stopped"
    reason: StopReason


class LimitReached(BaseModel):
    """``limit_reached(limit)``. ``max_run_time`` is enforced by M09, which owns the timed-out
    state; the engine returns it only when it saw the limit first."""

    model_config = _MODEL

    outcome: Literal["limit_reached"] = "limit_reached"
    limit: LimitName


EngineOutcome = Annotated[
    Finished | Failed | Stopped | LimitReached, Field(discriminator="outcome")
]


# ---------------------------------------------------------------- section 1: the descriptor file


class EngineDescriptor(BaseModel):
    """Section 1: one engine and version, from the static data file ``oaf-engines`` ships.

    ``optional_events`` is what this engine supplies of ``OPTIONAL_EVENTS`` and nothing else: a
    descriptor naming a required type would be claiming credit for what every engine must send, and
    one naming an unknown type would let an engine emit what M09 refuses.
    """

    model_config = _MODEL

    engine_id: str = Field(min_length=1)  # "minimal", "engine_a.<cli>"
    version: str = Field(min_length=1)
    image_digest: str = Field(min_length=1)
    optional_events: frozenset[str] = frozenset()
    can_resume: bool = False
    supported_settings: frozenset[str] = frozenset()
    supported_provider_protocols: frozenset[ProviderProtocol] = frozenset()
    needs_workspace: bool = False
    needs_git_checkout: bool = False
    #: The engine run spec revision this image reads (``ENGINE_SPEC_VERSION``; oaf-orchestrator#52).
    #: 0 for a descriptor recorded before this field, which is what every such image reads: M9
    #: writes the spec through ``spec_for_engine`` with it.
    spec_version: int = Field(default=0, ge=0)

    @model_validator(mode="after")
    def _optional_events_are_optional_types(self) -> Self:
        unknown = sorted(self.optional_events - OPTIONAL_EVENTS)
        if unknown:
            raise ValueError(f"not optional engine event types: {', '.join(unknown)}")
        if self.needs_git_checkout and not self.needs_workspace:
            raise ValueError("a git checkout is inside a workspace, so it needs one")
        return self


class EngineDescriptorFile(BaseModel):
    """The static descriptor file's shape: ``{"engines": [...]}``, importable without engine code.

    No two entries may share an id and version, because ``get_engine`` would then answer whichever
    the file listed first and a release could ship two images under one pin.
    """

    model_config = ConfigDict(extra="forbid", hide_input_in_errors=True)

    engines: tuple[EngineDescriptor, ...] = ()

    @model_validator(mode="after")
    def _each_id_and_version_once(self) -> Self:
        seen = [(d.engine_id, d.version) for d in self.engines]
        if len(set(seen)) != len(seen):
            duplicates = sorted({pair for pair in seen if seen.count(pair) > 1})
            named = ", ".join(f"{i}@{v}" for i, v in duplicates)
            raise ValueError(f"an engine id and version appears more than once: {named}")
        return self


# ---------------------------------------------------------------- section 2: the interfaces


class EventSink(Protocol):
    """Supplied by the box harness; writes through M09 (``appendRunEvents``), sending the claim's
    ``fencing`` with every batch so a stale claim is refused."""

    async def emit(self, event: EngineEvent) -> None:
        """Persist one engine event as a run event; returns only once M09 has stored it."""
        ...


class InputSource(Protocol):
    """Supplied by the box harness; reads through M09 (``listRunInputs``), also with ``fencing``."""

    async def next(self) -> RunInput | None:
        """The next queued input with its sequence number; ``None`` when the run has no more
        (one-shot)."""
        ...


class Engine(Protocol):
    """What every engine implements, inside the box."""

    descriptor: EngineDescriptor

    async def start(
        self, spec: EngineRunSpec, sink: EventSink, inputs: InputSource
    ) -> EngineOutcome:
        """Start a run of this agent definition in this box, stream events to ``sink``, take input
        from ``inputs``, return when finished, failed, or stopped. Never raises for an agent-level
        failure: it returns one."""
        ...

    async def stop(self, reason: StopReason) -> None:
        """Stop now (cancel, time limit, parent cancelled); the run ends with the matching
        outcome."""
        ...

    async def resume(
        self,
        spec: EngineRunSpec,
        snapshot: SnapshotRef,
        sink: EventSink,
        inputs: InputSource,
    ) -> EngineOutcome:
        """Only if ``descriptor.can_resume``: continue a paused long-lived run from its saved
        workspace and memory. Otherwise ``engine.cannot_resume``."""
        ...


def list_engines(path: Path | str | None = None) -> tuple[EngineDescriptor, ...]:
    """Every engine and version in the descriptor file at ``path`` (point 1 of the module
    docstring), in the file's own order.

    With no ``path``, the file named by ``OAF_ENGINES_DESCRIPTOR`` (section 1, S0-7) — which is how
    a service reads the release's ``engines.json``. Unset or empty raises ``RuntimeError``: a
    service with no descriptor file is misconfigured, and answering "no engines" would turn that
    into every agent refusing to publish with ``engine.not_found``.

    Used by M06's profile and M14's ``requires`` check. A file that is not valid JSON or does not
    match ``EngineDescriptorFile`` raises — a malformed descriptor file is a broken release, not a
    request a client made, so it is not one of section 5's codes.
    """
    if path is None:
        configured = os.environ.get(ENGINES_DESCRIPTOR_ENV, "")
        if not configured:
            raise RuntimeError(f"{ENGINES_DESCRIPTOR_ENV} names no engine descriptor file")
        path = configured
    text = Path(path).read_text("utf-8")
    return EngineDescriptorFile.model_validate(json.loads(text)).engines


def get_engine(
    descriptors: Iterable[EngineDescriptor], engine_id: str, version: str
) -> EngineDescriptor:
    """One descriptor; raises ``engine.not_found``.

    Takes the descriptors rather than reading them (point 1): pure, and a caller that holds a
    release's engines does not re-read a file per lookup.
    """
    for descriptor in descriptors:
        if descriptor.engine_id == engine_id and descriptor.version == version:
            return descriptor
    raise ApiError(
        "engine.not_found",
        status=ERROR_CODES["engine.not_found"],
        details={"engine": engine_id, "engine_version": version},
    )


#: One release generation's descriptors, in the order stored (amended 2026-12-09,
#: OpenAgenticFramework#33, ruling U6-8). The caller passes the set rather than a generation id,
#: because M07 reads no database and owns no table.
DescriptorSet = Sequence[EngineDescriptor]


def list_engines_in(descriptors: DescriptorSet) -> list[EngineDescriptor]:
    """Every engine and version of that generation, in its stored order.

    Pure: it reads nothing but ``descriptors``, never ``OAF_ENGINES_DESCRIPTOR``. Anything resolved
    for a run uses this form with the run's own generation, so a run on an older generation gets
    that generation's engines even though the process loaded a newer release's file.
    """
    return list(descriptors)


def get_engine_in(descriptors: DescriptorSet, engine_id: str, version: str) -> EngineDescriptor:
    """One descriptor from that generation; raises ``engine.not_found``.

    The same answer and the same refusal as ``get_engine``, and also pure. Two generations may give
    one engine version two images; the one asked about is the one whose descriptors are passed.
    """
    return get_engine(descriptors, engine_id, version)


def validate_settings(
    descriptor: EngineDescriptor,
    settings: AgentEngineSettings,
    model: ModelInfo,
    *,
    protocol: ProviderProtocol | None,
) -> None:
    """Raise ``engine.setting_unsupported`` / ``engine.provider_unsupported`` if the agent asks for
    what the engine cannot do. Returns ``None`` when the engine can.

    ``protocol`` is the wire protocol ``model``'s provider speaks (point 2 of the module
    docstring). It is required and has no default, but it is nullable: **``protocol=None`` runs no
    provider check at all**, and a definition that names a provider this engine cannot speak passes
    here. That is what a caller who has not resolved the provider gets, and it is why the argument
    carries no default — skipping half of this function should be something a caller chose.
    """
    unsupported = sorted(settings.names() - descriptor.supported_settings)
    if unsupported:
        raise ApiError(
            "engine.setting_unsupported",
            status=ERROR_CODES["engine.setting_unsupported"],
            details={
                "engine": descriptor.engine_id,
                "engine_version": descriptor.version,
                "settings": unsupported,
            },
        )
    if protocol is not None and protocol not in descriptor.supported_provider_protocols:
        raise ApiError(
            "engine.provider_unsupported",
            status=ERROR_CODES["engine.provider_unsupported"],
            details={
                "engine": descriptor.engine_id,
                "engine_version": descriptor.version,
                "protocol": protocol,
                "provider": model.provider_id,
                "model": model.model_name,
            },
        )
