# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""``M04LLMProviderSuite``: the fifteen ``LLMProvider`` tests of M04 section 7.

Run against ``FakeLLMProvider`` here and against each protocol adapter on recorded provider
responses (P1-23). The harness builds a provider from a script (``ScriptItem``s): the fake
answers from it directly, an adapter's harness replays it as that protocol's wire responses.
"""

import json
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from typing import Any, Protocol

import pytest

from oaf_kernel.errors import ApiError
from oaf_kernel.providers import (
    STRUCTURED_TOOL_NAME,
    ChatRequest,
    ChatResponse,
    EmbedRequest,
    EmbedResponse,
    ForceTool,
    LLMProvider,
    Message,
    ModelCapabilities,
    ModelInfo,
    OpaquePart,
    RecordedRequest,
    ScriptedError,
    ScriptItem,
    StopEvent,
    StreamEvent,
    TextDelta,
    TextPart,
    ToolCallArgumentDelta,
    ToolCallEnd,
    ToolCallPart,
    ToolCallStart,
    ToolResultPart,
    ToolSpec,
    TraceNote,
    UsageEvent,
)
from oaf_kernel.testing.harness import REAL_ONLY, ContractHarness, ContractSuite, register_suite

REAL_ONLY["M04LLMProviderSuite"] = frozenset({"test_base_url_override_reaches_broker_route"})

MODEL = "fixture-chat"
OTHER_MODEL = "fixture-chat-other"
NATIVE_MODEL = "fixture-native"
EMBED_MODEL = "fixture-embed"
BROKER_ROUTE = "http://broker.test/c/con_0190c0de00007000800000000000000a"


class ScriptedProvider(LLMProvider, Protocol):
    """An ``LLMProvider`` built from a script, with what it sent."""

    requests: list[RecordedRequest]
    max_retries: int
    provider: str  # the tag it puts on, and accepts in, opaque parts


class M04LLMProviderHarness(ContractHarness, Protocol):
    #: Whether this harness's protocol reports the model that answered. True for every protocol
    #: with a model field in its response (``openai_chat``'s ``model``, ``anthropic_messages``'s
    #: ``model``, ``gemini``'s ``modelVersion``) and for the fake, which answers from a script.
    #: False only for ``bedrock_converse``, whose response names no model.
    echoes_answered_model: bool

    #: Whether this protocol has an embeddings endpoint at all (ADR 0001 rule 5: "embeddings are a
    #: capability, not a promise"). False for ``anthropic_messages``: ``AsyncAnthropic`` exposes no
    #: ``embeddings`` resource, so no catalogue entry can make one appear.
    embeds: bool

    #: Whether a streamed tool call's arguments arrive as the raw JSON fragments the neutral
    #: ``ToolCallArgumentDelta`` carries. True for ``openai_chat`` and ``anthropic_messages``.
    #: False for ``gemini``, whose ``FunctionCall.partial_args`` streams typed values at JSON paths
    #: (``PartialArg``: ``json_path`` plus ``string_value`` / ``number_value`` / …), so an arbitrary
    #: fragment such as ``'{"city":'`` has no spelling on that wire.
    streams_tool_call_arguments_verbatim: bool

    def provider_with_script(
        self,
        script: Sequence[ScriptItem],
        *,
        models: Sequence[ModelInfo] = (),
        base_url: str | None = None,
    ) -> ScriptedProvider: ...


ProviderFactory = Callable[..., ScriptedProvider]

CATALOGUE = (
    ModelInfo(model_name=MODEL, capabilities=ModelCapabilities(tools=True)),
    ModelInfo(model_name=OTHER_MODEL, capabilities=ModelCapabilities(tools=True)),
    ModelInfo(
        model_name=NATIVE_MODEL,
        capabilities=ModelCapabilities(tools=True, structured_output_native=True),
    ),
    ModelInfo(
        model_name=EMBED_MODEL,
        capabilities=ModelCapabilities(embeddings=True),
        embedding_dimensions=4,
    ),
)

SCHEMA = {
    "type": "object",
    "properties": {"city": {"type": "string"}, "days": {"type": "integer"}},
    "required": ["city", "days"],
    "additionalProperties": False,
}


def user(text: str) -> Message:
    return Message(role="user", parts=[TextPart(text=text)])


def request(*messages: Message, model: str = MODEL, tools: Sequence[ToolSpec] = ()) -> ChatRequest:
    return ChatRequest(model=model, messages=list(messages) or [user("hello")], tools=list(tools))


def resp(
    text: str = "hi",
    *,
    answered_model: str = MODEL,
    usage: tuple[int, int, int | None] | None = (11, 7, None),
    parts: Sequence[ToolCallPart | TextPart] | None = None,
) -> ChatResponse:
    tokens: tuple[int | None, int | None, int | None] = usage if usage else (None, None, None)
    return ChatResponse(
        answered_model=answered_model,
        message=Message(role="assistant", parts=list(parts or [TextPart(text=text)])),
        stop_reason="tool_call" if parts and any(p.type == "tool_call" for p in parts) else "end",
        input_tokens=tokens[0],
        output_tokens=tokens[1],
        cached_tokens=tokens[2],
    )


def chats(p: ScriptedProvider) -> list[ChatRequest]:
    return [r.chat for r in p.requests if r.chat is not None]


def echoes(harness: M04LLMProviderHarness, provider: ScriptedProvider | None = None) -> bool:
    """Whether this harness's protocol reports the model that answered.

    Defaults to ``True`` for a harness that does not say. The default is the echoing case because
    three of the four protocols echo and the fake does — and because a harness that *should* have
    said ``False`` fails the assertion below loudly, where the other default would quietly accept a
    model name the protocol never sent.
    """
    return declared(harness, "echoes_answered_model", provider)


@dataclass(frozen=True)
class _Arguments:
    """One tool call's arguments, rebuilt from however many deltas carried them."""

    call_id: str
    value: Any


#: Which protocol each declaration may be turned off for, and nothing else. A declaration is an
#: opt-out from an assertion in a **published** suite, so an unbound one converts an adapter's
#: defect into an asserted expectation: an ``openai_chat`` adapter that lost ``answered_model``
#: could declare ``echoes_answered_model = False`` and pass. Each entry below is a measured
#: property of that wire protocol, not a property of an implementation of it.
PERMITTED_FALSE: dict[str, frozenset[str]] = {
    # Converse returns no model identifier in either its unary or its streaming form.
    "echoes_answered_model": frozenset({"bedrock_converse"}),
    # ``AsyncAnthropic`` exposes no embeddings resource at all (ADR 0001 rule 5).
    "embeds": frozenset({"anthropic_messages"}),
    # ``FunctionCall.partial_args`` streams typed values at JSON paths, not raw JSON fragments.
    "streams_tool_call_arguments_verbatim": frozenset({"gemini"}),
}


def declared(
    harness: M04LLMProviderHarness, name: str, provider: ScriptedProvider | None = None
) -> bool:
    """One capability declaration, refused unless the protocol may turn it off.

    Defaults to ``True``, so a harness that says nothing gets the strict assertion. Turning one off
    requires naming a protocol the exception was measured for.

    **Where a provider is in hand, its own tag is what is checked**, not the harness's attribute.
    That tag is set by the adapter being tested — production code, where a wrong value also breaks
    ``adapter_for`` and the opaque-part replay filter — rather than by a test-only declaration. The
    harness attribute is the fallback for a harness that builds no tagged provider.

    **What this does and does not stop.** It stops an *accidental* opt-out: a declaration that does
    not match the adapter under test fails loudly and by name. It cannot stop an implementer who
    sets both the declaration and the adapter's protocol tag to another protocol's values — at that
    point the lie is in shipped code, not in the suite, and no test run by that harness can tell.
    """
    if bool(getattr(harness, name, True)):
        return True
    permitted = PERMITTED_FALSE[name]
    tag = getattr(provider, "provider", None) if provider is not None else None
    protocol = tag or getattr(harness, "protocol", None)
    if protocol not in permitted:
        source = "the adapter's own protocol tag" if tag else "this harness's protocol"
        raise AssertionError(
            f"{name}=False is a property of {sorted(permitted)}, and {source} is {protocol!r}. "
            f"A declaration cannot opt an adapter out of an assertion that applies to it."
        )
    return False


def embeds(harness: M04LLMProviderHarness, provider: ScriptedProvider | None = None) -> bool:
    """Whether this protocol has an embeddings endpoint (ADR 0001 rule 5)."""
    return declared(harness, "embeds", provider)


def streams_arguments_verbatim(
    harness: M04LLMProviderHarness, provider: ScriptedProvider | None = None
) -> bool:
    """Whether streamed tool-call arguments arrive as raw JSON fragments."""
    return declared(harness, "streams_tool_call_arguments_verbatim", provider)


def _collapse_arguments(events: Sequence[StreamEvent]) -> list[StreamEvent | _Arguments]:
    """``events`` with each call's consecutive argument deltas joined and parsed.

    Used to compare a stream from a protocol that does not chunk arguments the way the script does.
    What has to hold is that the engine can rebuild the same arguments from the same number of
    calls, in the same order relative to every other event — not that the provider split the JSON
    where the script did.

    **Every buffered run is flushed when the stream crosses any other event**, which is what keeps
    this an assertion about order. Buffering until the call's end instead made
    ``delta(A), text("x"), end(A)`` and ``text("x"), delta(A), end(A)`` collapse to the same value,
    so a protocol declaring itself non-verbatim could move argument data across text, usage or
    another call's events and still pass a test whose name promises the order; and a call with no
    end was moved to the end of the stream.

    A ``ToolCallEnd`` is one of those "other events" and flushes **everything**, not only its own
    call. Flushing just its own id left ``delta(A), end(B), end(A)`` and
    ``end(B), delta(A), end(A)`` collapsing identically — the same hole the fix was for, through
    the one event that looked like it deserved a special case.

    **What is deliberately not compared** is which of two concurrent calls sent a fragment first:
    each flush emits its entries ordered by call id. Each call accumulates by id and both calls'
    start and end positions are preserved, so cross-call fragment order carries nothing a consumer
    can read, and asserting it would fail a protocol for a choice no contract makes.
    """
    collapsed: list[StreamEvent | _Arguments] = []
    pending: dict[str, str] = {}

    def flush() -> None:
        # Sorted by call id, not by the order the fragments arrived. That is what keeps *which
        # call* sent a fragment first out of the comparison while keeping *where* the run sat
        # relative to every other event in it — the two findings this helper has to satisfy at
        # once, which pull in opposite directions.
        for call_id in sorted(pending):
            collapsed.append(_Arguments(call_id, json.loads(pending.pop(call_id))))

    for event in events:
        if isinstance(event, ToolCallArgumentDelta):
            pending[event.id] = pending.get(event.id, "") + event.delta
            continue
        flush()
        collapsed.append(event)
    flush()
    return collapsed


def expected_usage(
    harness: M04LLMProviderHarness,
    model: str,
    *,
    input_tokens: int | None,
    output_tokens: int | None,
    cached_tokens: int | None = None,
    provider: ScriptedProvider | None = None,
) -> UsageEvent:
    """The usage event a protocol is expected to emit.

    ``answered_model`` is the model where the protocol reports one, and ``None`` where it does not.
    """
    return UsageEvent(
        answered_model=model if echoes(harness, provider) else None,
        input_tokens=input_tokens,
        output_tokens=output_tokens,
        cached_tokens=cached_tokens,
    )


WEATHER = ToolSpec(
    name="weather",
    parameters={"type": "object", "properties": {"city": {"type": "string"}}},
)


@register_suite
class M04LLMProviderSuite(ContractSuite):
    @pytest.fixture
    def provider_with_script(self, harness: M04LLMProviderHarness) -> ProviderFactory:
        def build(
            script: Sequence[ScriptItem],
            *,
            models: Sequence[ModelInfo] = CATALOGUE,
            base_url: str | None = None,
        ) -> ScriptedProvider:
            return harness.provider_with_script(script, models=models, base_url=base_url)

        return build

    async def test_chat_returns_answered_model_as_reported(
        self, provider_with_script: ProviderFactory, harness: M04LLMProviderHarness
    ) -> None:
        """The model that answered, not the one asked for — and ``None`` rather than a guess.

        The script answers under a *dated* model name while the request names the undated one, so a
        provider that simply echoed the request would fail here. A protocol that reports no model
        must report ``None``: filling in the requested name would make this assertion pass by
        asserting the very substitution ADR 0001 rule 7 calls estimating.
        """
        dated = f"{MODEL}-2026-10-01"
        p = provider_with_script([resp(answered_model=dated, usage=(12, 5, 3))])
        r = await p.chat(request())
        assert r.answered_model == (dated if echoes(harness, p) else None)
        assert r.answered_model != MODEL  # never the requested model standing in for the answer
        assert (r.input_tokens, r.output_tokens, r.cached_tokens) == (12, 5, 3)
        assert [c.model for c in chats(p)] == [MODEL]

    async def test_stream_emits_text_tool_call_usage_and_stop_events_in_order(
        self, provider_with_script: ProviderFactory, harness: M04LLMProviderHarness
    ) -> None:
        """``scripted`` is what the provider is told to send; ``expected`` is what the layer must
        produce from it. They differ in one field for a protocol that reports no model."""
        scripted: list[StreamEvent] = [
            TextDelta(text="Let me "),
            TextDelta(text="check."),
            ToolCallStart(id="call_1", name="weather"),
            ToolCallArgumentDelta(id="call_1", delta='{"city":'),
            ToolCallArgumentDelta(id="call_1", delta='"Lima"}'),
            ToolCallEnd(id="call_1"),
            UsageEvent(answered_model=MODEL, input_tokens=20, output_tokens=9),
            StopEvent(reason="tool_call"),
        ]
        p = provider_with_script([scripted])
        expected: list[StreamEvent] = [
            *scripted[:-2],
            expected_usage(harness, MODEL, input_tokens=20, output_tokens=9, provider=p),
            StopEvent(reason="tool_call"),
        ]
        got = [e async for e in p.stream_chat(request(tools=[WEATHER]))]
        if streams_arguments_verbatim(harness, p):
            assert got == expected
        else:
            # The arguments arrive in this protocol's own granularity; the call, its place in the
            # stream and the arguments it rebuilds to are still the same.
            assert _collapse_arguments(got) == _collapse_arguments(expected)
            assert [e.type for e in got if e.type != "tool_call_argument_delta"] == [
                e.type for e in expected if e.type != "tool_call_argument_delta"
            ]
            return
        assert [e.type for e in got] == [
            "text_delta",
            "text_delta",
            "tool_call_start",
            "tool_call_argument_delta",
            "tool_call_argument_delta",
            "tool_call_end",
            "usage",
            "stop",
        ]

    async def test_stream_requests_usage(self, provider_with_script: ProviderFactory) -> None:
        p = provider_with_script(
            [
                [
                    TextDelta(text="x"),
                    UsageEvent(answered_model=MODEL, input_tokens=1, output_tokens=1),
                    StopEvent(reason="end"),
                ]
            ]
        )
        [e async for e in p.stream_chat(request())]
        streamed = [r for r in p.requests if r.operation == "stream_chat"]
        assert len(streamed) == 1 and streamed[0].stream_usage is True

    async def test_tool_call_round_trips_through_neutral_messages(
        self, provider_with_script: ProviderFactory
    ) -> None:
        call = ToolCallPart(id="call_7", name="weather", arguments={"city": "Lima"})
        p = provider_with_script([resp(parts=[call]), resp("It is sunny in Lima.")])
        first = await p.chat(request(user("weather in Lima?"), tools=[WEATHER]))
        assert first.message.parts == [call]
        # What M6 stores is the neutral format: it survives a JSON round trip unchanged.
        stored = Message.model_validate_json(first.message.model_dump_json())
        assert stored == first.message
        result = Message(
            role="tool", parts=[ToolResultPart(tool_call_id="call_7", content="sunny, 24 C")]
        )
        await p.chat(request(user("weather in Lima?"), stored, result, tools=[WEATHER]))
        sent = chats(p)[1].messages
        assert sent[1].parts == [call]
        assert sent[2].parts == [ToolResultPart(tool_call_id="call_7", content="sunny, 24 C")]

    async def test_opaque_part_is_replayed_to_same_model_only(
        self, provider_with_script: ProviderFactory
    ) -> None:
        p = provider_with_script([resp(), resp()])
        mine = OpaquePart(provider=p.provider, model=MODEL, data={"signature": "sig-1"})
        # Same model name, produced through another protocol: not "that same model".
        theirs = OpaquePart(provider=f"not-{p.provider}", model=MODEL, data={"signature": "x"})
        history = Message(role="assistant", parts=[mine, theirs, TextPart(text="thinking done")])
        await p.chat(request(user("q"), history, user("go on"), model=MODEL))
        other = await p.chat(request(user("q"), history, user("go on"), model=OTHER_MODEL))
        sent_same, sent_other = chats(p)
        assert sent_same.messages[1].parts == [mine, TextPart(text="thinking done")]
        assert sent_other.messages[1].parts == [TextPart(text="thinking done")]
        assert len(other.notes) == 2

    async def test_opaque_part_dropped_with_trace_note_on_other_model(
        self, provider_with_script: ProviderFactory
    ) -> None:
        p = provider_with_script([resp()])
        foreign = OpaquePart(provider=p.provider, model=MODEL, data={"signature": "sig-2"})
        history = Message(role="assistant", parts=[foreign, TextPart(text="earlier answer")])
        r = await p.chat(request(user("q"), history, user("go on"), model=OTHER_MODEL))
        sent = chats(p)[0].messages
        assert [m.parts for m in sent] == [
            [TextPart(text="q")],
            [TextPart(text="earlier answer")],
            [TextPart(text="go on")],
        ]
        assert r.notes == [TraceNote(code="opaque_part_dropped", provider=p.provider, model=MODEL)]
        assert "sig-2" not in r.model_dump_json()  # the note names the tag, never the data

    async def test_structured_output_validated_against_schema(
        self, provider_with_script: ProviderFactory
    ) -> None:
        valid = resp('{"city": "Lima", "days": 3}', answered_model=NATIVE_MODEL)
        p = provider_with_script([valid])
        r = await p.structured(request(model=NATIVE_MODEL), SCHEMA)
        assert r.value == {"city": "Lima", "days": 3} and r.mode == "native"
        assert chats(p)[0].response_schema == SCHEMA
        # A wrong type is not accepted as an answer: it costs the repair turn.
        wrong = resp('{"city": "Lima", "days": "three"}', answered_model=NATIVE_MODEL)
        p = provider_with_script([wrong, valid])
        r = await p.structured(request(model=NATIVE_MODEL), SCHEMA)
        assert r.value == {"city": "Lima", "days": 3} and len(r.responses) == 2

    async def test_structured_output_one_repair_turn_then_error(
        self, provider_with_script: ProviderFactory
    ) -> None:
        invalid = resp('{"city": 4}', answered_model=NATIVE_MODEL)
        p = provider_with_script([invalid, invalid, resp('{"city": "Lima", "days": 1}')])
        req = request(model=NATIVE_MODEL)
        with pytest.raises(ApiError) as e:
            await p.structured(req, SCHEMA)
        assert e.value.code == "llm.structured_output_invalid" and len(p.requests) == 2
        first, repair = chats(p)
        assert len(repair.messages) > len(first.messages)  # the repair turn carries feedback
        assert repair.messages[: len(first.messages)] == first.messages

    async def test_structured_output_forced_tool_call_when_no_native_mode(
        self, provider_with_script: ProviderFactory
    ) -> None:
        answer = ToolCallPart(
            id="call_s", name=STRUCTURED_TOOL_NAME, arguments={"city": "Quito", "days": 2}
        )
        p = provider_with_script([resp(parts=[answer])])
        r = await p.structured(request(model=MODEL), SCHEMA)
        assert r.value == {"city": "Quito", "days": 2} and r.mode == "tool"
        sent = chats(p)[0]
        assert sent.response_schema is None
        assert sent.tool_choice == ForceTool(name=STRUCTURED_TOOL_NAME)
        assert [t.parameters for t in sent.tools if t.name == STRUCTURED_TOOL_NAME] == [SCHEMA]

    async def test_embed_returns_vectors_of_catalogue_dimension(
        self, provider_with_script: ProviderFactory, harness: M04LLMProviderHarness
    ) -> None:
        vectors = [[0.1, 0.2, 0.3, 0.4], [0.5, 0.6, 0.7, 0.8], [0.0, 0.0, 0.0, 1.0]]
        p = provider_with_script(
            [EmbedResponse(answered_model=EMBED_MODEL, vectors=vectors, input_tokens=6)]
        )
        info = next(m for m in await p.list_models() if m.model_name == EMBED_MODEL)
        assert info.capabilities.embeddings and info.embedding_dimensions == 4
        if not embeds(harness, p):
            # A protocol with no embeddings endpoint refuses by capability, whatever the catalogue
            # claims (ADR 0001 rule 5). It must not reach the provider to find out.
            with pytest.raises(ApiError) as refusal:
                await p.embed(EmbedRequest(model=EMBED_MODEL, texts=["a", "b", "c"]))
            assert refusal.value.code == "llm.capability_missing"
            return
        r = await p.embed(EmbedRequest(model=EMBED_MODEL, texts=["a", "b", "c"]))
        assert len(r.vectors) == 3
        assert {len(v) for v in r.vectors} == {info.embedding_dimensions}
        assert r.vectors == vectors

    async def test_embed_on_non_embedding_model_raises_capability_missing(
        self, provider_with_script: ProviderFactory
    ) -> None:
        unused = EmbedResponse(answered_model=MODEL, vectors=[[1.0]], input_tokens=1)
        p = provider_with_script([unused])
        with pytest.raises(ApiError) as e:
            await p.embed(EmbedRequest(model=MODEL, texts=["a"]))
        assert e.value.code == "llm.capability_missing"
        assert [r for r in p.requests if r.operation == "embed"] == []

    async def test_retries_same_model_only_and_is_bounded(
        self, provider_with_script: ProviderFactory
    ) -> None:
        # A transient failure followed by an answer: the same call, retried, succeeds.
        p = provider_with_script([ScriptedError("llm.provider_unavailable"), resp("ok")])
        r = await p.chat(request())
        assert r.message.parts == [TextPart(text="ok")]
        assert [c.model for c in chats(p)] == [MODEL, MODEL]
        # Failing every time: exactly max_retries + 1 attempts, then the error.
        p = provider_with_script([ScriptedError("llm.rate_limited")] * 10 + [resp()])
        with pytest.raises(ApiError) as e:
            await p.chat(request())
        assert e.value.code == "llm.rate_limited" and e.value.status == 429
        assert 1 <= p.max_retries < 10
        assert [c.model for c in chats(p)] == [MODEL] * (p.max_retries + 1)

    @pytest.mark.parametrize(
        ("code", "status"),
        [
            ("llm.provider_timeout", 504),
            ("llm.provider_error", 502),
            ("llm.provider_unavailable", 502),
        ],
    )
    async def test_each_transient_failure_is_retried_and_keeps_its_code(
        self, provider_with_script: ProviderFactory, code: Any, status: int
    ) -> None:
        p = provider_with_script([ScriptedError(code), resp("ok")])
        assert (await p.chat(request())).message.parts == [TextPart(text="ok")]
        p = provider_with_script([ScriptedError(code)] * 10)
        with pytest.raises(ApiError) as e:
            await p.chat(request())
        assert (e.value.code, e.value.status) == (code, status)
        assert len(chats(p)) == p.max_retries + 1

    async def test_never_calls_a_different_model(
        self, provider_with_script: ProviderFactory
    ) -> None:
        p = provider_with_script([ScriptedError("llm.provider_unavailable")] * 20)
        with pytest.raises(ApiError) as e:
            await p.chat(request(model=MODEL))
        assert e.value.code == "llm.provider_unavailable" and e.value.status == 502
        with pytest.raises(ApiError):
            [ev async for ev in p.stream_chat(request(model=MODEL))]
        sent = chats(p)
        assert len(sent) == 2 * (p.max_retries + 1)
        assert {c.model for c in sent} == {MODEL}  # no fallback to another model, ever

    async def test_missing_usage_is_none_not_estimated(
        self, provider_with_script: ProviderFactory, harness: M04LLMProviderHarness
    ) -> None:
        unreported = expected_usage(
            harness, MODEL, input_tokens=None, output_tokens=None, cached_tokens=None
        )
        p = provider_with_script(
            [
                resp("a long answer " * 50, usage=None),
                [TextDelta(text="x"), unreported, StopEvent(reason="end")],
            ]
        )
        r = await p.chat(request())
        assert r.input_tokens is None and r.output_tokens is None and r.cached_tokens is None
        events = [e async for e in p.stream_chat(request())]
        usage = [e for e in events if isinstance(e, UsageEvent)]
        assert usage == [unreported]

    async def test_base_url_override_reaches_broker_route(
        self, provider_with_script: ProviderFactory
    ) -> None:
        p = provider_with_script([resp()], base_url=BROKER_ROUTE)
        await p.chat(request())
        urls = [r.url for r in p.requests]
        assert urls and all(u is not None and u.startswith(BROKER_ROUTE + "/") for u in urls)
