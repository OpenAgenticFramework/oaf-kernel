# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""M07's types and its three descriptor functions, outside the conformance suite.

The event sets are checked against M09's ``BOX_REPORTABLE_TYPES`` rather than against a list typed
out here: a type added to M09 section 4 must land in exactly one of ``REQUIRED_EVENTS`` and
``OPTIONAL_EVENTS``, and a list in this file would simply be updated alongside the one it was meant
to check.

Every digest, token and id is planted.
"""

import json
from pathlib import Path
from types import MappingProxyType, UnionType
from typing import Optional, Union, get_args, get_origin

import pytest
from pydantic import BaseModel, SecretStr, TypeAdapter, ValidationError

from oaf_kernel.contracts import m06_agents, m07_engines, m10_runner
from oaf_kernel.contracts.m06_agents import (
    AgentConfiguration,
    AgentDefinitionDoc,
    AgentExample,
    AgentLimits,
    AgentVersionDoc,
    AgentVersionRef,
    AppendTurnsRequest,
    ApprovalView,
    ApprovalViewRequest,
    ChunkIn,
    CompatibilityProblem,
    ConversationTurn,
    FrozenAgent,
    GetTestSnapshotRequest,
    IngestionOutcome,
    LoadConversationRequest,
    LoadConversationResponse,
    MemorySettings,
    ModelChoice,
    ModelSettings,
    NewerAgent,
    Note,
    OpenThreadRequest,
    OpenThreadResponse,
    PinnedAgentTool,
    PlatformRelease,
    Referrer,
    SearchChunk,
    SearchResult,
    SourcePagesWithoutText,
    Thread,
    ThreadMessage,
)
from oaf_kernel.contracts.m07_engines import (
    ALWAYS_ALLOWED_EVENTS,
    CONVERSATION_MAX_BYTES,
    CONVERSATION_MAX_TURNS,
    ENGINES_DESCRIPTOR_ENV,
    ERROR_CODES,
    OPTIONAL_EVENTS,
    REQUIRED_EVENTS,
    STARTED_EVENT,
    TERMINAL_EVENTS,
    UNKNOWN_USAGE,
    AgentEngineSettings,
    BoxRoute,
    Checkout,
    EngineDescriptor,
    EngineDescriptorFile,
    EngineEvent,
    EngineOutcome,
    EngineRunSpec,
    Failed,
    Finished,
    LimitReached,
    MemoryBinding,
    SnapshotRef,
    Stopped,
    Usage,
    cap_conversation,
    conversation_bytes,
    get_engine,
    list_engines,
    validate_settings,
)
from oaf_kernel.contracts.m09_orchestrator import BOX_REPORTABLE_TYPES
from oaf_kernel.errors import ApiError, assert_known_code
from oaf_kernel.providers import ModelCapabilities, ModelInfo

PROVIDER = "prv_0190c0de00007000800000000000000a"
CONNECTION = "con_0190c0de00007000800000000000001a"
RUN_ID = "run_0190c0de00007000800000000000002a"
BROKER_TOKEN = "brk-PLANTED-7a1c0d4e9b55"
RUN_TOKEN = "run-PLANTED-3f28c6e5aa71"

MODEL = ModelInfo(
    provider_id=PROVIDER,
    model_name="fixture-chat",
    capabilities=ModelCapabilities(tools=True),
)

MINIMAL = EngineDescriptor(
    engine_id="minimal",
    version="1",
    image_digest="sha256:" + "0f" * 32,
    optional_events=OPTIONAL_EVENTS,
    can_resume=True,
    supported_settings=frozenset({"verbosity", "step_budget"}),
    supported_provider_protocols=frozenset({"openai_chat", "anthropic_messages"}),
)
ENGINE_A = EngineDescriptor(
    engine_id="engine_a.cli",
    version="0.4.1",
    image_digest="sha256:" + "a0" * 32,
    can_resume=False,
    supported_settings=frozenset({"verbosity"}),
    supported_provider_protocols=frozenset({"anthropic_messages"}),
    needs_workspace=True,
    needs_git_checkout=True,
)


# --- the two event sets --------------------------------------------------------------------------


#: The four types M07 section 2's table marks *optional*, typed out from the contract. The
#: partition below says the two sets cover M09's list and do not overlap; it does not say *which*
#: types are optional, and swapping one for another keeps both the partition and the counts. This
#: is the assertion that names them.
OPTIONAL_BY_NAME: frozenset[str] = frozenset(
    {
        "run.llm_call.completed",
        "run.tool_call.started",
        "run.tool_call.completed",
        "run.progress.reported",
    }
)


def test_the_three_event_sets_partition_m09s_box_reportable_types() -> None:
    assert REQUIRED_EVENTS | OPTIONAL_EVENTS | ALWAYS_ALLOWED_EVENTS == BOX_REPORTABLE_TYPES
    assert not REQUIRED_EVENTS & OPTIONAL_EVENTS
    assert not REQUIRED_EVENTS & ALWAYS_ALLOWED_EVENTS
    assert not OPTIONAL_EVENTS & ALWAYS_ALLOWED_EVENTS
    assert len(BOX_REPORTABLE_TYPES) == 13
    assert OPTIONAL_EVENTS == OPTIONAL_BY_NAME
    # oaf-kernel#176: typed out, so it cannot be swapped for another type unnoticed.
    assert ALWAYS_ALLOWED_EVENTS == {"run.llm_call.started"}
    assert REQUIRED_EVENTS == BOX_REPORTABLE_TYPES - OPTIONAL_BY_NAME - {"run.llm_call.started"}


def test_llm_call_started_is_an_engine_event_no_descriptor_declares() -> None:
    payload = {"provider": "prv_planted", "requested_model": "planted-model"}
    assert EngineEvent(type="run.llm_call.started", payload=payload).type == "run.llm_call.started"
    # Review round 1: the payload is closed, so an engine cannot build one carrying a prompt.
    for bad in ({**payload, "prompt": "planted"}, {}, {**payload, "requested_model": "a b"}):
        with pytest.raises(ValidationError):
            EngineEvent(type="run.llm_call.started", payload=bad)
    with pytest.raises(ValidationError):
        EngineDescriptor.model_validate(
            {**MINIMAL.model_dump(), "optional_events": ["run.llm_call.started"]}
        )


def test_the_required_set_holds_the_first_and_the_terminal_events() -> None:
    assert STARTED_EVENT in REQUIRED_EVENTS
    assert TERMINAL_EVENTS <= REQUIRED_EVENTS
    assert TERMINAL_EVENTS == {"run.engine.finished", "run.engine.failed"}


@pytest.mark.parametrize(
    "event_type", sorted(REQUIRED_EVENTS | OPTIONAL_EVENTS), ids=lambda t: str(t)
)
def test_an_engine_event_accepts_every_box_reportable_type(event_type: str) -> None:
    assert EngineEvent(type=event_type).type == event_type


@pytest.mark.parametrize(
    "event_type",
    ["run.run.succeeded", "run.engine.startedx", "", "audit.recorded"],
)
def test_an_engine_event_refuses_a_type_an_engine_may_not_report(event_type: str) -> None:
    """``run.run.succeeded`` is M09's own transition, not something a box may claim to have made."""
    with pytest.raises(ValidationError, match="not an event an engine may report"):
        EngineEvent(type=event_type)


# --- the descriptor ------------------------------------------------------------------------------


def test_a_descriptor_may_declare_only_optional_events() -> None:
    assert (
        EngineDescriptor(
            engine_id="e", version="1", image_digest="d", optional_events=frozenset()
        ).optional_events
        == frozenset()
    )
    with pytest.raises(ValidationError, match="not optional engine event types"):
        EngineDescriptor(
            engine_id="e",
            version="1",
            image_digest="d",
            optional_events=frozenset({"run.log.appended"}),
        )
    with pytest.raises(ValidationError, match="not optional engine event types"):
        EngineDescriptor(
            engine_id="e",
            version="1",
            image_digest="d",
            optional_events=frozenset({"run.something.else"}),
        )


def test_a_git_checkout_needs_a_workspace() -> None:
    with pytest.raises(ValidationError, match="needs one"):
        EngineDescriptor(
            engine_id="e",
            version="1",
            image_digest="d",
            needs_git_checkout=True,
            needs_workspace=False,
        )


def test_a_descriptor_file_refuses_the_same_engine_and_version_twice() -> None:
    assert EngineDescriptorFile(engines=(MINIMAL, ENGINE_A)).engines == (MINIMAL, ENGINE_A)
    other_digest = MINIMAL.model_copy(update={"image_digest": "sha256:" + "11" * 32})
    with pytest.raises(ValidationError, match="minimal@1"):
        EngineDescriptorFile(engines=(MINIMAL, other_digest))
    # A second *version* of the same engine is the ordinary case.
    assert (
        len(
            EngineDescriptorFile(
                engines=(MINIMAL, MINIMAL.model_copy(update={"version": "2"}))
            ).engines
        )
        == 2
    )


def test_list_engines_reads_the_release_file_in_its_own_order(tmp_path: Path) -> None:
    path = tmp_path / "engines.json"
    path.write_text(
        json.dumps(
            {"engines": [json.loads(ENGINE_A.model_dump_json()), MINIMAL.model_dump(mode="json")]}
        ),
        "utf-8",
    )
    found = list_engines(path)
    assert [d.engine_id for d in found] == ["engine_a.cli", "minimal"]
    assert found[1] == MINIMAL
    assert list_engines(str(path)) == found


def test_list_engines_refuses_a_file_that_is_not_a_descriptor_file(tmp_path: Path) -> None:
    """A malformed release file is a broken release, not a request: it raises rather than
    answering with an empty list, which would read as "this release ships no engines"."""
    nothing = tmp_path / "empty.json"
    nothing.write_text("{}", "utf-8")
    assert list_engines(nothing) == ()

    unknown_field = tmp_path / "extra.json"
    unknown_field.write_text(json.dumps({"engines": [], "engine": []}), "utf-8")
    with pytest.raises(ValidationError):
        list_engines(unknown_field)

    not_json = tmp_path / "broken.json"
    not_json.write_text("engines:\n  - id: minimal\n", "utf-8")
    with pytest.raises(json.JSONDecodeError):
        list_engines(not_json)

    with pytest.raises(OSError):
        list_engines(tmp_path / "absent.json")


TEST_DESCRIPTORS = Path(__file__).parent.parent / "fixtures" / "engines.test.json"


def test_list_engines_with_no_path_reads_the_file_the_environment_names(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """Section 1, S0-7: a service reads the release's descriptor file from the path in
    ``OAF_ENGINES_DESCRIPTOR``. Two different files are named in turn, so a function that read one
    fixed file would fail the second half."""
    monkeypatch.setenv(ENGINES_DESCRIPTOR_ENV, str(TEST_DESCRIPTORS))
    assert list_engines() == list_engines(TEST_DESCRIPTORS)
    assert [d.engine_id for d in list_engines()][:2] == ["minimal", "minimal"]

    other = tmp_path / "engines.json"
    other.write_text(json.dumps({"engines": [MINIMAL.model_dump(mode="json")]}), "utf-8")
    monkeypatch.setenv(ENGINES_DESCRIPTOR_ENV, str(other))
    assert list_engines() == (MINIMAL,)


def test_list_engines_with_no_path_refuses_when_the_environment_names_no_file(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Unset or empty is a misconfigured service. Answering an empty tuple would make every
    ``get_engine`` an ``engine.not_found`` — a broken release reported as a client's mistake."""
    monkeypatch.delenv(ENGINES_DESCRIPTOR_ENV, raising=False)
    with pytest.raises(RuntimeError, match=ENGINES_DESCRIPTOR_ENV):
        list_engines()
    monkeypatch.setenv(ENGINES_DESCRIPTOR_ENV, "")
    with pytest.raises(RuntimeError, match=ENGINES_DESCRIPTOR_ENV):
        list_engines()


def test_the_test_descriptor_file_drives_the_descriptor_functions() -> None:
    """``tests/fixtures/engines.test.json`` through all three functions: a lookup, a refusal of an
    unknown version, a reasoning strategy refused on the version that does not list it and
    admitted on the one that does, and engine A refusing a provider protocol it does not speak."""
    engines = list_engines(TEST_DESCRIPTORS)
    old = get_engine(engines, "minimal", "0.3.0")
    new = get_engine(engines, "minimal", "0.4.0")
    engine_a = get_engine(engines, "engine_a.test-cli", "0.1.0")
    assert not engine_a.can_resume and engine_a.optional_events == frozenset()
    with pytest.raises(ApiError) as raised:
        get_engine(engines, "minimal", "9.9.9")
    assert raised.value.code == "engine.not_found"

    reasoning = AgentEngineSettings.model_validate({"reasoning_strategy": "extended"})
    with pytest.raises(ApiError) as raised:
        validate_settings(old, reasoning, MODEL, protocol="openai_chat")
    assert raised.value.code == "engine.setting_unsupported"
    assert raised.value.details["settings"] == ["reasoning_strategy"]
    validate_settings(new, reasoning, MODEL, protocol="openai_chat")

    with pytest.raises(ApiError) as raised:
        validate_settings(engine_a, AgentEngineSettings(), MODEL, protocol="openai_chat")
    assert raised.value.code == "engine.provider_unsupported"
    validate_settings(engine_a, AgentEngineSettings(), MODEL, protocol="bedrock_converse")


def test_get_engine_finds_one_and_refuses_an_unknown_id_or_version() -> None:
    engines = (MINIMAL, ENGINE_A)
    assert get_engine(engines, "minimal", "1") is MINIMAL
    assert get_engine(engines, "engine_a.cli", "0.4.1") is ENGINE_A

    for engine_id, version in (("minimal", "2"), ("engine_b", "1"), ("", "")):
        with pytest.raises(ApiError) as raised:
            get_engine(engines, engine_id, version)
        assert raised.value.code == "engine.not_found"
        assert raised.value.status == 400
        assert raised.value.details == {"engine": engine_id, "engine_version": version}

    with pytest.raises(ApiError):
        get_engine((), "minimal", "1")


# --- validate_settings ---------------------------------------------------------------------------


def test_validate_settings_accepts_what_the_engine_supports() -> None:
    validate_settings(MINIMAL, AgentEngineSettings(), MODEL, protocol="openai_chat")
    validate_settings(
        MINIMAL,
        AgentEngineSettings.model_validate({"verbosity": "low", "step_budget": 5}),
        MODEL,
        protocol="anthropic_messages",
    )


def test_validate_settings_names_every_unsupported_setting() -> None:
    with pytest.raises(ApiError) as raised:
        validate_settings(
            ENGINE_A,
            AgentEngineSettings.model_validate({"verbosity": "low", "voice": "calm", "beta": 1}),
            MODEL,
            protocol="anthropic_messages",
        )
    assert raised.value.code == "engine.setting_unsupported"
    assert raised.value.details["settings"] == ["beta", "voice"]
    assert raised.value.details["engine"] == "engine_a.cli"


def test_validate_settings_refuses_a_protocol_the_engine_cannot_speak() -> None:
    with pytest.raises(ApiError) as raised:
        validate_settings(ENGINE_A, AgentEngineSettings(), MODEL, protocol="openai_chat")
    assert raised.value.code == "engine.provider_unsupported"
    assert raised.value.status == 400
    assert raised.value.details["protocol"] == "openai_chat"
    assert raised.value.details["provider"] == PROVIDER
    assert raised.value.details["model"] == "fixture-chat"
    # The one the engine does speak passes, so the refusal is about the protocol.
    validate_settings(ENGINE_A, AgentEngineSettings(), MODEL, protocol="anthropic_messages")


def test_the_protocol_argument_is_required_and_passing_none_runs_no_provider_check() -> None:
    """``protocol`` carries no default, so skipping the provider check is a caller's decision.

    The first block is the whole point of making it required: ``protocol=None`` **does** pass a
    definition the engine cannot serve, and the docstring says so. A default would have made that
    the behaviour a caller gets without choosing it.
    """
    validate_settings(ENGINE_A, AgentEngineSettings(), MODEL, protocol=None)
    with pytest.raises(TypeError, match="protocol"):
        validate_settings(ENGINE_A, AgentEngineSettings(), MODEL)  # type: ignore[call-arg]
    # The settings check still runs when the provider check is skipped.
    with pytest.raises(ApiError) as raised:
        validate_settings(
            ENGINE_A,
            AgentEngineSettings.model_validate({"voice": "calm"}),
            MODEL,
            protocol=None,
        )
    assert raised.value.code == "engine.setting_unsupported"


def test_an_unsupported_setting_is_refused_before_the_protocol_is_looked_at() -> None:
    """Both are wrong here. The settings refusal names what the agent asked for, which is the one
    a person editing the agent can act on."""
    with pytest.raises(ApiError) as raised:
        validate_settings(
            ENGINE_A,
            AgentEngineSettings.model_validate({"voice": "calm"}),
            MODEL,
            protocol="openai_chat",
        )
    assert raised.value.code == "engine.setting_unsupported"


# --- the run spec and the outcomes ---------------------------------------------------------------


FROZEN = FrozenAgent(
    configuration=AgentConfiguration(name="Slice agent", prompt="Answer in one sentence."),
    model=ModelSettings(
        model=ModelChoice(provider_id=PROVIDER, model_name=MODEL.model_name),
        provider_ids=frozenset({PROVIDER}),
    ),
    engine_id="minimal",
    engine_version="1",
)


def spec(**overrides: object) -> EngineRunSpec:
    fields: dict[str, object] = {
        "definition": FROZEN,
        "run_id": RUN_ID,
        "fencing": 4,
        "broker_token": SecretStr(BROKER_TOKEN),
        "api_base_url": "http://api.test",
        "run_token": SecretStr(RUN_TOKEN),
    }
    return EngineRunSpec.model_validate(fields | overrides)


def test_neither_token_reaches_a_repr_or_a_dump() -> None:
    built = spec()
    for text in (repr(built), str(built), str(built.model_dump()), built.model_dump_json()):
        assert BROKER_TOKEN not in text
        assert RUN_TOKEN not in text
    assert built.broker_token.get_secret_value() == BROKER_TOKEN
    assert built.run_token.get_secret_value() == RUN_TOKEN


def test_a_route_reaches_exactly_one_of_a_provider_and_a_connection() -> None:
    assert (
        BoxRoute(route="r", base_url="http://b.test/c/r", provider_id=PROVIDER).connection_id
        is None
    )
    assert (
        BoxRoute(route="r", base_url="http://b.test/c/r", connection_id=CONNECTION).provider_id
        is None
    )
    for extra in ({}, {"provider_id": PROVIDER, "connection_id": CONNECTION}):
        with pytest.raises(ValidationError, match="exactly one"):
            BoxRoute(route="r", base_url="http://b.test/c/r", **extra)  # type: ignore[arg-type]


def test_a_provider_route_carries_its_wire_protocol_and_a_connection_route_none() -> None:
    """oaf-engines#10: the provider's protocol reaches the box on its route, copied by M9 from
    M04's ``ProviderRoute.protocol``. Optional, so a spec built without it still validates."""
    carried = BoxRoute(
        route="r", base_url="http://b.test/c/r", provider_id=PROVIDER, protocol="anthropic_messages"
    )
    assert carried.protocol == "anthropic_messages"
    assert BoxRoute(route="r", base_url="http://b.test/c/r", provider_id=PROVIDER).protocol is None
    with pytest.raises(ValidationError, match="only a provider route carries a protocol"):
        BoxRoute(
            route="r", base_url="http://b.test/c/r", connection_id=CONNECTION, protocol="gemini"
        )
    with pytest.raises(ValidationError):
        BoxRoute(
            route="r",
            base_url="http://b.test/c/r",
            provider_id=PROVIDER,
            protocol="smoke_signals",  # type: ignore[arg-type]
        )
    # It reaches the engine through the spec, as the box reads it.
    built = spec(routes=(carried,))
    assert built.routes[0].protocol == "anthropic_messages"


def test_a_provider_route_carries_its_provider_kind_and_a_connection_route_none() -> None:
    """oaf-engines#74: which provider is behind a route reaches the box, so an engine can tell
    OpenAI from OpenRouter on one protocol. Optional, so a spec built without it still validates."""
    carried = BoxRoute(
        route="r",
        base_url="http://b.test/c/r",
        provider_id=PROVIDER,
        protocol="openai_chat",
        provider_kind="openai",
    )
    assert carried.provider_kind == "openai"
    assert (
        BoxRoute(route="r", base_url="http://b.test/c/r", provider_id=PROVIDER).provider_kind
        is None
    )
    with pytest.raises(ValidationError, match="only a provider route carries a provider kind"):
        BoxRoute(
            route="r",
            base_url="http://b.test/c/r",
            connection_id=CONNECTION,
            provider_kind="openai",
        )
    with pytest.raises(ValidationError):
        BoxRoute(
            route="r",
            base_url="http://b.test/c/r",
            provider_id=PROVIDER,
            provider_kind="carrier_pigeon",  # type: ignore[arg-type]
        )
    built = spec(routes=(carried,))
    assert built.routes[0].provider_kind == "openai"


def test_a_memory_binding_carries_its_own_id_and_no_other() -> None:
    assert MemoryBinding().kind == "none"
    assert MemoryBinding(kind="agent_thread", thread_id="thr_1").thread_id == "thr_1"
    assert MemoryBinding(kind="assistant_conversation", conversation_id="cnv_1").kind == (
        "assistant_conversation"
    )
    with pytest.raises(ValidationError, match="needs its own id"):
        MemoryBinding(kind="agent_thread")
    with pytest.raises(ValidationError, match="needs its own id"):
        MemoryBinding(kind="assistant_conversation")
    with pytest.raises(ValidationError, match="carries no conversation_id"):
        MemoryBinding(kind="agent_thread", thread_id="thr_1", conversation_id="cnv_1")
    with pytest.raises(ValidationError, match="carries no thread_id"):
        MemoryBinding(kind="assistant_conversation", conversation_id="cnv_1", thread_id="thr_1")
    with pytest.raises(ValidationError, match="carries no thread_id"):
        MemoryBinding(kind="none", thread_id="thr_1")
    with pytest.raises(ValidationError, match="carries no conversation_id"):
        MemoryBinding(kind="none", conversation_id="cnv_1")


@pytest.mark.parametrize(
    ("kind", "field"),
    [
        ("none", "thread_id"),
        ("none", "conversation_id"),
        ("agent_thread", "thread_id"),
        ("agent_thread", "conversation_id"),
        ("assistant_conversation", "conversation_id"),
        ("assistant_conversation", "thread_id"),
    ],
)
def test_an_empty_string_is_not_a_memory_binding_id(kind: str, field: str) -> None:
    """An earlier validator joined the two ids with ``or``, so ``thread_id=""`` on a ``none``
    binding collapsed to ``None`` and passed — an id supplied where none may be, and one that
    would reach M06 as a lookup for a thread that cannot exist."""
    with pytest.raises(ValidationError):
        MemoryBinding.model_validate({"kind": kind, field: ""})


def test_a_checkout_sits_inside_a_workspace() -> None:
    """Containment, not merely presence. An earlier validator asked only whether a workspace had
    been named, so a checkout at ``/elsewhere/repo`` beside a workspace at ``/w`` passed a test
    whose name promised otherwise."""
    checkout = Checkout(path="/w/repo", remote="git@example.test:a/b.git", ref="main")
    assert spec(workspace_path="/w", checkout=checkout).checkout == checkout
    assert spec(workspace_path="/w", checkout=Checkout(path="/w")).checkout is not None

    with pytest.raises(ValidationError, match="needs a workspace path"):
        spec(checkout=checkout)
    for path in ("/elsewhere/repo", "/", "/wx/repo", "/w/../other"):
        with pytest.raises(ValidationError, match="not inside workspace_path"):
            spec(workspace_path="/w", checkout=Checkout(path=path))
    # An empty workspace path is refused by ``min_length``, before containment is reached.
    with pytest.raises(ValidationError):
        spec(workspace_path="", checkout=checkout)
    # And a relative pair: ``../other`` **is** relative to ``.``, which is what an unnormalised
    # empty string becomes, so normalising alone left this escape open.
    for workspace, path in ((".", "../other"), ("w", "repo"), ("/w", "repo")):
        with pytest.raises(ValidationError, match="absolute path inside the box"):
            spec(workspace_path=workspace, checkout=Checkout(path=path))


def test_the_containment_refusal_names_the_fields_and_not_their_values() -> None:
    """A validator that interpolates caller data echoes whatever is in it, and
    ``hide_input_in_errors`` does not reach an exception message: a checkout path holding a token
    appeared in the rendered ``ValidationError``."""
    planted = f"/outside/{BROKER_TOKEN}"
    with pytest.raises(ValidationError) as raised:
        spec(workspace_path="/w", checkout=Checkout(path=planted))
    rendered = str(raised.value)
    assert "not inside workspace_path" in rendered
    assert BROKER_TOKEN not in rendered
    assert planted not in rendered


def test_the_fencing_of_a_spec_is_a_claim_generation_from_one() -> None:
    assert spec(fencing=1).fencing == 1
    with pytest.raises(ValidationError):
        spec(fencing=0)


def test_a_failed_outcome_carries_a_section_5_code() -> None:
    assert Failed(code="engine.gave_up", message="stopped").code == "engine.gave_up"
    for code in ("run.not_found", "engine.unknown", ""):
        with pytest.raises(ValidationError, match="not an M07 error code"):
            Failed(code=code)


def test_each_outcome_is_discriminated_by_its_own_tag() -> None:
    """Parsed **through** the union, not by constructing each class.

    Constructing the four classes and reading their default tags passes with the discriminator
    removed, which is what an earlier version of this test did: nothing was ever handed to
    ``EngineOutcome``, so nothing measured that the union could route a payload or refuse one with
    no tag. ``TypeAdapter`` is how M09 will read an outcome off the wire.
    """
    outcomes: TypeAdapter[EngineOutcome] = TypeAdapter(EngineOutcome)

    assert outcomes.validate_python({"outcome": "finished", "usage_known": False}) == Finished()
    assert outcomes.validate_python(
        {"outcome": "failed", "code": "engine.llm_error", "message": "upstream"}
    ) == Failed(code="engine.llm_error", message="upstream")
    assert outcomes.validate_python({"outcome": "stopped", "reason": "cancelled"}) == Stopped(
        reason="cancelled"
    )
    assert outcomes.validate_python(
        {"outcome": "limit_reached", "limit": "max_spend"}
    ) == LimitReached(limit="max_spend")

    # A payload with no tag, an unknown tag, or one member's fields under another's tag is refused.
    for payload in (
        {},
        {"usage_known": True},
        {"outcome": "timed_out"},
        {"outcome": "finished", "reason": "cancelled"},
        {"outcome": "stopped", "code": "engine.llm_error"},
        {"outcome": "limit_reached", "limit": "max_tokens"},
        {"outcome": "failed", "code": "run.not_found"},
    ):
        with pytest.raises(ValidationError):
            outcomes.validate_python(payload)

    # Round-tripping keeps the tag, which is what makes the union readable on the other side.
    for built in (
        Finished(usage_known=False),
        Failed(code="engine.child_failed"),
        Stopped(reason="time_limit"),
        LimitReached(limit="max_run_time"),
    ):
        assert outcomes.validate_json(built.model_dump_json()) == built


def test_neither_token_reaches_a_rendered_error_but_a_structured_one_carries_its_input() -> None:
    """The exact boundary ``SecretStr`` draws, measured, because the spec's docstring claims it.

    ``hide_input_in_errors`` cleans the **rendered** error. A structured ``ValidationError`` —
    ``.errors()`` and ``.json()`` — carries the offending input, and for a ``missing`` error that
    input is the whole mapping that was validated. So validating a mapping that holds plaintext
    tokens, with a required field absent, puts both tokens in ``e.errors()``. Nothing on the model
    prevents that; the caller builds the spec from ``SecretStr`` values or reports the error with
    ``include_input=False``, and this test is what keeps the docstring honest about which it is.
    """
    plaintext = {
        "definition": FROZEN.model_dump(),
        "run_id": RUN_ID,
        "fencing": 1,
        "broker_token": BROKER_TOKEN,
        "run_token": RUN_TOKEN,
        # api_base_url is absent, so the error is ``missing`` and its input is this whole mapping.
    }
    with pytest.raises(ValidationError) as raised:
        EngineRunSpec.model_validate(plaintext)
    error = raised.value
    assert [e["type"] for e in error.errors()] == ["missing"]

    # The rendered error is clean, in both the forms a log line is built from.
    for rendered in (str(error), repr(error)):
        assert BROKER_TOKEN not in rendered
        assert RUN_TOKEN not in rendered

    # The structured error is not, which is the half a caller has to handle.
    assert BROKER_TOKEN in repr(error.errors())
    assert RUN_TOKEN in error.json()
    assert BROKER_TOKEN not in repr(error.errors(include_input=False))
    assert RUN_TOKEN not in repr(error.errors(include_input=False))

    # Wrapping the two values first keeps them out of the structured error as well.
    wrapped = {
        **plaintext,
        "broker_token": SecretStr(BROKER_TOKEN),
        "run_token": SecretStr(RUN_TOKEN),
    }
    with pytest.raises(ValidationError) as raised:
        EngineRunSpec.model_validate(wrapped)
    assert BROKER_TOKEN not in repr(raised.value.errors())
    assert RUN_TOKEN not in raised.value.json()


@pytest.mark.parametrize(
    ("label", "overrides"),
    [
        ("checkout outside the workspace", {"workspace_path": "/w", "checkout": "/outside/"}),
        ("relative workspace", {"workspace_path": "w", "checkout": "/w/"}),
        ("relative checkout", {"workspace_path": "/w", "checkout": ""}),
        ("checkout with no workspace", {"checkout": "/w/"}),
        ("fencing below one", {"fencing": 0}),
        ("empty step id", {"step_id": ""}),
        ("empty api base url", {"api_base_url": ""}),
    ],
)
def test_no_refusal_of_a_run_spec_renders_a_token_or_a_path(
    label: str, overrides: dict[str, object]
) -> None:
    """The general form of the containment finding: a validator that interpolates caller data
    echoes whatever is in it, and ``hide_input_in_errors`` does not reach an exception message.

    Every refusal of this model is driven with a token planted in the checkout path as well as in
    the two token fields, so a message that quotes **either** fails here. The model's own secret
    claim is about the token fields; this is the class of ways a value reaches a rendered error
    without being one of them.
    """
    planted_path = f"/elsewhere/{BROKER_TOKEN}/repo"
    fields: dict[str, object] = {"workspace_path": None, "checkout": None, "step_id": "stp_1"}
    for name, value in overrides.items():
        if name == "checkout":
            prefix = str(value)
            fields["checkout"] = Checkout(path=f"{prefix}{BROKER_TOKEN}" if prefix else "repo")
        else:
            fields[name] = value
    if overrides.get("checkout") == "/outside/":
        fields["checkout"] = Checkout(path=planted_path)

    with pytest.raises(ValidationError) as raised:
        spec(**fields)
    rendered = str(raised.value)
    assert BROKER_TOKEN not in rendered, label
    assert RUN_TOKEN not in rendered, label
    assert planted_path not in rendered, label


def test_a_dump_keeps_both_tokens_wrapped_in_every_mode() -> None:
    built = spec()
    python_dump = built.model_dump()
    assert isinstance(python_dump["broker_token"], SecretStr)
    assert str(python_dump["broker_token"]) == "**********"
    assert BROKER_TOKEN not in repr(python_dump)
    json_dump = built.model_dump(mode="json")
    assert json_dump["broker_token"] == "**********"
    assert json_dump["run_token"] == "**********"
    assert BROKER_TOKEN not in json.dumps(json_dump)
    # The value is still reachable by the holder, which is the point of a SecretStr and not a leak.
    assert python_dump["broker_token"].get_secret_value() == BROKER_TOKEN


def test_unknown_usage_is_the_contracts_own_word() -> None:
    assert UNKNOWN_USAGE == "unknown"


# --- the module ----------------------------------------------------------------------------------


def test_every_error_code_is_catalogued_with_a_plausible_status() -> None:
    assert len(ERROR_CODES) == 14
    for code, status in ERROR_CODES.items():
        assert_known_code(code)
        # ``git.checkout_failed`` is slice 2's (S10-7): the harness's clone, before any turn.
        # ``git.rebase_conflict`` is the phase 6 amendment's (G6, C90): engine A's rebase.
        assert code.startswith("engine.") or code in ("git.checkout_failed", "git.rebase_conflict")
        assert status in (400, 409, 422, 502)


#: Every model the slice adds, in both modules, for the field walk below.
SLICE_MODELS: tuple[type[BaseModel], ...] = (
    m06_agents.ChangeClass,  # OpenAgenticFramework#597
    m06_agents.ChangedElement,
    m06_agents.ClassifyChangeRequest,
    m06_agents.HostGrant,  # OpenAgenticFramework#55
    m06_agents.HostGrantCreate,
    m06_agents.RollbackAgentRequest,
    AgentConfiguration,
    AgentExample,
    AgentLimits,
    AgentVersionRef,
    BoxRoute,
    Checkout,
    EngineDescriptor,
    EngineEvent,
    EngineRunSpec,
    Failed,
    Finished,
    FrozenAgent,
    LimitReached,
    MemoryBinding,
    MemorySettings,
    ModelChoice,
    ModelSettings,
    PinnedAgentTool,
    SnapshotRef,
    Stopped,
    Usage,
    # Slices 3 and 4 (S30-1): the threads subset and its wire shapes.
    Thread,
    ThreadMessage,
    ConversationTurn,
    OpenThreadRequest,
    OpenThreadResponse,
    LoadConversationRequest,
    LoadConversationResponse,
    AppendTurnsRequest,
    # oaf-kernel#170: the test snapshot read's request.
    GetTestSnapshotRequest,
    # oaf-kernel#228: the confirmation read's request, which names ids of its own.
    ApprovalViewRequest,
    # P3-0c: the rest of M06 section 2.
    AgentDefinitionDoc,
    AgentVersionDoc,
    ApprovalView,
    ChunkIn,
    CompatibilityProblem,
    IngestionOutcome,
    NewerAgent,
    Note,
    PlatformRelease,
    Referrer,
    SearchChunk,
    SearchResult,
    SourcePagesWithoutText,
)

#: A field whose name ends in one of these, or is one of these, names a thing rather than holding
#: prose: an id, a path, a URL, a digest or a version. The empty string is not one of those, and a
#: validator asking ``is None`` reads it as present.
_NAMING_SUFFIXES = ("_id", "_path", "_url", "_digest", "_version", "_name")
_NAMING_FIELDS = frozenset(
    {"route", "remote", "ref", "version", "path", "url", "id", "digest", "reasoning_strategy"}
)


def _is_a_string_field(annotation: object) -> bool:
    """``str`` or ``str | None``, **however the annotation is spelled**.

    Comparing ``str(field.annotation)`` against ``"str | None"`` skipped a field written
    ``Optional[str]``, which renders as ``typing.Optional[str]`` — a guard that reads the spelling
    rather than the type passes for the one field somebody writes differently.
    """
    if annotation is str:
        return True
    if get_origin(annotation) in (Union, UnionType):
        return set(get_args(annotation)) == {str, type(None)}
    return False


def _naming_string_fields() -> list[tuple[type[BaseModel], str]]:
    found: list[tuple[type[BaseModel], str]] = []
    for model in SLICE_MODELS:
        for name, field in model.model_fields.items():
            looks_like_a_name = name in _NAMING_FIELDS or name.endswith(_NAMING_SUFFIXES)
            if looks_like_a_name and _is_a_string_field(field.annotation):
                found.append((model, name))
    return found


def test_the_field_walk_finds_something_in_most_of_the_slices_models() -> None:
    """The walk below asserts nothing if it selects no fields, which is how a guard like this goes
    quiet: rename the fields, or narrow the suffix list, and it passes forever.

    **What the walk covers, stated so it is not read as more.** A field following the modules'
    conventions — one of the names above, typed ``str`` or ``str | None``, on a model in
    ``SLICE_MODELS``. A field named ``cache``, or on a model nobody added to that list, is not
    walked. It is a guard against the whole class quietly coming back, not a proof about every
    field anybody will ever add.
    """
    walked = _naming_string_fields()
    assert len(walked) >= 18, walked
    assert len({model for model, _ in walked}) >= 9
    # The two the real defect was in, by name, so a narrowed suffix list fails here.
    assert (MemoryBinding, "thread_id") in walked
    assert (BoxRoute, "provider_id") in walked
    # Every model **these two modules define** is in the list the walk reads, so a model is not
    # missed by being forgotten here. Membership is derived from ``__module__`` rather than from a
    # list of names to skip: a re-export (M09's ``ToolPin``, ``OperationIntent``, ``RunInput``) is
    # not a model this change added, and an exclusion list grows every time one is re-exported.
    for module in (m06_agents, m07_engines):
        declared = {
            member
            for name in module.__all__
            if isinstance(member := getattr(module, name), type)
            and issubclass(member, BaseModel)
            and member.__module__ == module.__name__
        }
        assert declared, module.__name__
        missing = {model.__name__ for model in declared - set(SLICE_MODELS)}
        assert missing <= {
            # Open by design: it holds its settings as extras, so it declares no field to walk.
            "AgentEngineSettings",
            # The internal listener's wire shapes, each wrapping a value type walked above.
            "CurrentPublishedRequest",
            "CurrentPublishedResponse",
            "GetFrozenRequest",
            "GetFrozenResponse",
            "GetTestSnapshotResponse",
            "ApprovalViewResponse",
            "ClassifyChangeResponse",  # wraps ChangeClass (OpenAgenticFramework#597)
            # The release file, whose only field is a tuple of descriptors walked above.
            "EngineDescriptorFile",
            # ``append_turns``' answer, which has no field at all.
            "AppendTurnsResponse",
        }, missing


def test_a_differently_spelled_annotation_is_still_walked() -> None:
    """The negative control for ``_is_a_string_field``: the two spellings of the same type, and two
    things that are not it."""
    assert _is_a_string_field(str)
    assert _is_a_string_field(str | None)
    assert _is_a_string_field(Optional[str])  # noqa: UP045 - the spelling is the point
    assert not _is_a_string_field(int)
    assert not _is_a_string_field(str | int)
    assert not _is_a_string_field(frozenset[str])


@pytest.mark.parametrize(
    ("model", "field"), _naming_string_fields(), ids=lambda v: getattr(v, "__name__", str(v))
)
def test_no_optional_id_path_or_url_accepts_an_empty_string(
    model: type[BaseModel], field: str
) -> None:
    """Walked rather than listed, so a field added later is covered without anybody remembering.

    ``MemoryBinding(kind="none", thread_id="")`` passing was the defect this generalises: an empty
    string reaching a validator that asks ``is None`` is an id that is present and names nothing.
    """
    with pytest.raises(ValidationError) as raised:
        model.model_validate({field: ""})
    reasons = {error["type"] for error in raised.value.errors() if error["loc"] == (field,)}
    assert "string_too_short" in reasons, raised.value.errors()


def test_the_module_exports_what_it_declares() -> None:
    for name in m07_engines.__all__:
        assert hasattr(m07_engines, name), name


# --- slice 2: the run branch and Checkout.branch (S10-4) -----------------------------------


def test_run_branch_is_oaf_run_and_the_full_32_hex_id() -> None:
    """S30-4: the whole UUID of the run id, never the last 8 characters (32 random bits reach
    even odds of a collision near 77,000 runs)."""
    from oaf_kernel.contracts.m07_engines import run_branch
    from oaf_kernel.ids import new_id

    assert run_branch("run_0190c0de00007000800000000000abcd") == (
        "oaf/run-0190c0de00007000800000000000abcd"
    )
    fresh = new_id("run")
    assert run_branch(fresh) == "oaf/run-" + fresh.removeprefix("run_")
    # Two ids that share their last 8 characters get two branches (slice 2 gave them one).
    a = "run_" + "a" * 24 + "00001234"
    b = "run_" + "b" * 24 + "00001234"
    assert a[-8:] == b[-8:] and run_branch(a) != run_branch(b)
    for bad in (
        "",
        "run_1",
        "abcd1234",
        "0190c0de00007000800000000000abcd",  # no prefix
        "run_0190C0DE00007000800000000000ABCD",  # upper case is not a platform id
        "run_0190c0de00007000800000000000abc",  # 31 hex
        "run_0190c0de00007000800000000000abcde",  # 33 hex
        "thr_0190c0de00007000800000000000abcd",
        "run_0190c0de0000700080000000000/abcd",
        "run_0190c0de00007000800000000000abcd\n",
        "x/run_0190c0de00007000800000000000abcd",
    ):
        with pytest.raises(ValueError, match="^a run id is run_ and 32 lowercase hex characters$"):
            run_branch(bad)


def test_the_run_branch_is_a_valid_checkout_branch() -> None:
    from oaf_kernel.contracts.m07_engines import run_branch

    branch = run_branch(RUN_ID)
    assert Checkout(path="/w/repo", branch=branch).branch == branch


# --- slices 3 and 4: the conversation preload (S30-4) ----------------------------------------


def _turns(n: int, text: str = "t") -> tuple[ConversationTurn, ...]:
    return tuple(
        ConversationTurn(role="user" if i % 2 == 0 else "assistant", text=f"{text}{i}")
        for i in range(n)
    )


def test_conversation_defaults_to_empty_and_carries_turns_in_order() -> None:
    assert spec().conversation == ()
    turns = _turns(4)
    assert spec(conversation=turns).conversation == turns
    assert CONVERSATION_MAX_TURNS == 50 and CONVERSATION_MAX_BYTES == 65536


def test_conversation_at_its_caps_is_accepted_and_one_past_either_is_refused() -> None:
    spec(conversation=_turns(50))
    with pytest.raises(ValidationError, match="at most 50 turns"):
        spec(conversation=_turns(51))
    exact = (ConversationTurn(role="user", text="x" * 65536),)
    assert conversation_bytes(exact) == 65536
    spec(conversation=exact)
    with pytest.raises(ValidationError, match="at most 64 KiB"):
        spec(conversation=(ConversationTurn(role="user", text="x" * 65537),))


def test_conversation_bytes_count_utf8_not_characters() -> None:
    """``ñ`` is two bytes: 32,768 of them are 65,536 bytes, one more is past the cap, though
    either is far fewer characters than 65,536."""
    at_cap = (ConversationTurn(role="user", text="ñ" * 32768),)
    assert conversation_bytes(at_cap) == 65536
    spec(conversation=at_cap)
    with pytest.raises(ValidationError, match="at most 64 KiB"):
        spec(conversation=(ConversationTurn(role="user", text="ñ" * 32769),))
    # Summed across turns, not per turn.
    halves = (
        ConversationTurn(role="user", text="x" * 40000),
        ConversationTurn(role="assistant", text="y" * 40000),
    )
    with pytest.raises(ValidationError, match="at most 64 KiB"):
        spec(conversation=halves)


def test_the_conversation_holds_no_secret_and_its_refusal_echoes_no_text() -> None:
    planted = "turn-text-PLANTED-0b9e"
    with pytest.raises(ValidationError) as refused:
        spec(conversation=(ConversationTurn(role="user", text=planted * 5000),))
    assert planted not in str(refused.value)


def test_cap_conversation_drops_the_oldest_first_until_both_caps_hold() -> None:
    turns = _turns(60)
    capped = cap_conversation(turns)
    assert capped == turns[-50:]
    spec(conversation=capped)
    # The byte cap: three 30,000-byte turns keep the latest two.
    big = tuple(ConversationTurn(role="user", text=c * 30000) for c in "abc")
    assert cap_conversation(big) == big[1:]
    # One turn larger than the cap on its own is dropped too, never cut.
    assert cap_conversation((ConversationTurn(role="user", text="x" * 70000),)) == ()
    assert cap_conversation(()) == ()
    # Under both caps nothing changes.
    assert cap_conversation(_turns(3)) == _turns(3)


@pytest.mark.parametrize(
    "branch", ["oaf/run-abcd1234", "oaf/run-ABCD1234", "oaf/feature/x_1", "oaf/a.b-c"]
)
def test_checkout_branch_under_oaf_prefix_is_accepted(branch: str) -> None:
    assert Checkout(path="/w/repo", branch=branch).branch == branch


@pytest.mark.parametrize(
    "branch",
    [
        "main",
        "refs/heads/oaf/run-1",
        "oaf",
        "oaf/",
        "oafx/run-1",
        "oaf//run",
        "oaf/run/",
        "oaf/../main",
        "oaf/run..x",
        "oaf/.hidden",
        "oaf/run.lock",
        "oaf/run.",
        "oaf/run 1",
        "oaf/run~1",
        "oaf/run:1",
        "oaf/run^1",
        "oaf/-x",
        "",
    ],
)
def test_checkout_branch_must_be_under_oaf_prefix(branch: str) -> None:
    with pytest.raises(ValidationError) as refused:
        Checkout(path="/w/repo", branch=branch)
    if branch:  # the empty string is refused by min_length before the rule runs
        assert "a plain branch name under oaf/" in str(refused.value)


def test_checkout_branch_is_additive() -> None:
    assert Checkout(path="/w/repo").branch is None
    assert Checkout(path="/w/repo", remote="http://b/c/x.github_git/acme/demo.git", ref="main")


# --- OpenAgenticFramework#340: broker refusals that end a run as a limit ----------------------


def test_broker_limit_codes_map_the_two_broker_limits_and_nothing_else() -> None:
    # Typed from M07 section 2 and M10 section 5, not read from the module under test.
    assert dict(m07_engines.BROKER_LIMIT_CODES) == {
        "broker.max_spend_reached": "max_spend",
        "broker.max_steps_reached": "max_steps",
    }
    assert all(code in m10_runner.ERROR_CODES for code in m07_engines.BROKER_LIMIT_CODES)
    # An unpinned model is a failure, never a limit an engine could fall back from.
    assert "broker.model_not_pinned" not in m07_engines.BROKER_LIMIT_CODES
    assert "broker.model_not_pinned" in m10_runner.ERROR_CODES
    assert isinstance(m07_engines.BROKER_LIMIT_CODES, MappingProxyType)
