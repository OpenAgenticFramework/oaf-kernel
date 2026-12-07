# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""``oaf_kernel.testformat`` (P3-0a; glue M06 section 3 *Tests*, P3S-11, P3S-20)."""

from typing import Any

import pytest
from pydantic import TypeAdapter, ValidationError

from oaf_kernel.definitions import DefinitionVersionRef
from oaf_kernel.errors import ApiError, assert_known_code, load_messages
from oaf_kernel.testformat import (
    REASON_KEYS,
    Assertion,
    Contains,
    ExactFields,
    MatchesSchema,
    ReviewerJudges,
    RunOutput,
    TestCase,
    Verdict,
    evaluate,
    validate_assertion,
)

REVIEWER = DefinitionVersionRef(kind="agent", id="agt_0190f6a1b2c3d4e5f60718293a4b5c6d", version=2)


def case(*assertions: Any) -> TestCase:
    return TestCase(input={"message": "hi"}, assertions=list(assertions))


async def test_exact_fields_assertion_compares_dot_paths():
    out = RunOutput(data={"lead": {"score": 7, "tags": ["a", "b"]}, "ok": True})
    assert (await evaluate(case(ExactFields(fields={"lead.score": 7})), out)).passed
    assert (await evaluate(case(ExactFields(fields={"lead.tags.1": "b", "ok": True})), out)).passed
    assert (await evaluate(case(ExactFields(fields={"lead.score": 7.0})), out)).passed
    for wrong in ({"lead.score": 8}, {"lead.missing": 7}, {"lead.tags.2": "c"}, {"ok": 1}):
        outcome = await evaluate(case(ExactFields(fields=wrong)), out)
        assert not outcome.passed, wrong
        assert outcome.details[0].reason_key == "testformat.field_mismatch"


async def test_exact_fields_needs_every_field_to_match():
    out = RunOutput(data={"a": 1, "b": 2})
    outcome = await evaluate(case(ExactFields(fields={"a": 1, "b": 3})), out)
    assert not outcome.passed


async def test_contains_is_case_insensitive_by_default():
    out = RunOutput(data={"reply": {"text": "Your Order SHIPPED today"}, "n": 5})
    assert (await evaluate(case(Contains(path="reply.text", text="order shipped")), out)).passed
    strict = Contains(path="reply.text", text="order shipped", case_sensitive=True)
    outcome = await evaluate(case(strict), out)
    assert not outcome.passed
    assert outcome.details[0].reason_key == "testformat.text_missing"
    for path in ("reply.missing", "n", "reply"):  # absent, a number, an object
        missing = await evaluate(case(Contains(path=path, text="5")), out)
        assert missing.details[0].reason_key == "testformat.text_missing"


async def test_matches_schema_reports_schema_mismatch_key():
    schema = {
        "type": "object",
        "required": ["score"],
        "properties": {"score": {"type": "integer", "minimum": 0}},
    }
    assert (await evaluate(case(MatchesSchema(schema=schema)), RunOutput(data={"score": 3}))).passed
    outcome = await evaluate(case(MatchesSchema(schema=schema)), RunOutput(data={"score": -1}))
    assert not outcome.passed
    assert outcome.details[0].reason_key == "testformat.schema_mismatch"


async def test_matches_schema_uses_2020_12_and_resolves_no_outside_reference():
    # prefixItems exists in 2020-12 only: an older draft would ignore it and pass.
    tuple_schema = {"type": "array", "prefixItems": [{"type": "string"}]}
    out = RunOutput(data={"v": [1]})
    nested = {"type": "object", "properties": {"v": tuple_schema}}
    assert not (await evaluate(case(MatchesSchema(schema=nested)), out)).passed
    remote = {"$ref": "https://example.invalid/schema.json"}
    outcome = await evaluate(case(MatchesSchema(schema=remote)), RunOutput(data={}))
    assert outcome.details[0].reason_key == "testformat.schema_mismatch"


async def test_reviewer_assertion_uses_supplied_verdict_and_unavailable_when_none():
    judge = ReviewerJudges(reviewer=REVIEWER, criteria="Polite and on topic")
    out = RunOutput(data={"reply": "hello"})
    seen: list[tuple[ReviewerJudges, RunOutput]] = []

    def reviewer(answer: bool):
        async def verdict(a: ReviewerJudges, o: RunOutput) -> Verdict:
            seen.append((a, o))
            return Verdict(passed=answer, reason="because")

        return verdict

    assert (await evaluate(case(judge), out, reviewer(True))).passed
    assert seen == [(judge, out)]
    failed = await evaluate(case(judge), out, reviewer(False))
    assert not failed.passed
    assert failed.details[0].reason_key == "testformat.reviewer_failed"
    unavailable = await evaluate(case(judge), out)
    assert not unavailable.passed
    assert unavailable.details[0].reason_key == "testformat.reviewer_unavailable"


async def test_a_reviewer_that_raises_is_not_turned_into_a_verdict():
    judge = ReviewerJudges(reviewer=REVIEWER, criteria="anything")

    async def broken(a: ReviewerJudges, o: RunOutput) -> Verdict:
        raise RuntimeError("reviewer run failed")

    with pytest.raises(RuntimeError):
        await evaluate(case(judge), RunOutput(data={}), broken)


async def test_outcome_lists_every_assertion_in_order():
    out = RunOutput(data={"a": 1, "t": "x"})
    outcome = await evaluate(
        case(
            ExactFields(fields={"a": 1}),
            Contains(path="t", text="y"),
            MatchesSchema(schema={"type": "object"}),
        ),
        out,
    )
    assert not outcome.passed
    assert [(d.index, d.passed, d.reason_key) for d in outcome.details] == [
        (0, True, None),
        (1, False, "testformat.text_missing"),
        (2, True, None),
    ]
    assert (await evaluate(case(), out)).passed  # no assertions: nothing failed


def test_test_case_round_trips_through_json_with_its_assertion_types():
    original = case(
        ExactFields(fields={"lead.score": 7}),
        Contains(path="reply", text="ok", case_sensitive=True),
        MatchesSchema(schema={"type": "object"}),
        ReviewerJudges(reviewer=REVIEWER, criteria="polite"),
    )
    dumped = original.model_dump(mode="json")
    assert [a["type"] for a in dumped["assertions"]] == [
        "exact_fields",
        "contains",
        "matches_schema",
        "reviewer_judges",
    ]
    assert dumped["assertions"][2]["schema"] == {"type": "object"}
    assert TestCase.model_validate(dumped) == original
    assert TestCase.model_validate_json(original.model_dump_json()) == original


def test_an_unknown_assertion_type_is_refused():
    with pytest.raises(ValidationError):
        TypeAdapter(Assertion).validate_python({"type": "regex", "pattern": "x"})


def test_invalid_schema_assertion_is_invalid_assertion():
    with pytest.raises(ApiError) as e:
        validate_assertion(MatchesSchema(schema={"type": "not-a-type"}))
    assert e.value.code == "agent_test.invalid_assertion"
    assert e.value.status == 400
    assert_known_code("agent_test.invalid_assertion")


@pytest.mark.parametrize(
    "assertion",
    [
        ReviewerJudges(reviewer=REVIEWER, criteria=""),
        ReviewerJudges(reviewer=REVIEWER, criteria="   \n"),
        ReviewerJudges(
            reviewer=DefinitionVersionRef(kind="workflow", id="wf_1", version=1), criteria="ok"
        ),
        ExactFields(fields={}),
        ExactFields(fields={"": 1}),
        Contains(path="reply", text=""),
    ],
)
def test_vacuous_or_unrunnable_assertions_are_invalid(assertion):
    with pytest.raises(ApiError) as e:
        validate_assertion(assertion)
    assert e.value.code == "agent_test.invalid_assertion"


@pytest.mark.parametrize(
    "assertion",
    [
        ExactFields(fields={"a.b": 1}),
        Contains(path="reply", text="x"),
        MatchesSchema(schema={"type": "object", "required": ["a"]}),
        ReviewerJudges(reviewer=REVIEWER, criteria="polite"),
    ],
)
def test_valid_assertions_pass_the_write_check(assertion):
    assert validate_assertion(assertion) is None


# Typed by hand, never read back from the catalogue.
REASON_TEXTS = {
    "testformat.field_mismatch": (
        "A field does not have the expected value.",
        "Un campo no tiene el valor esperado.",
    ),
    "testformat.text_missing": (
        "The output does not contain the expected text.",
        "La salida no contiene el texto esperado.",
    ),
    "testformat.schema_mismatch": (
        "The output does not match the expected schema.",
        "La salida no coincide con el esquema esperado.",
    ),
    "testformat.reviewer_failed": (
        "The reviewer agent judged that the output does not meet the criteria.",
        "El agente revisor consideró que la salida no cumple los criterios.",
    ),
    "testformat.reviewer_unavailable": (
        "The reviewer agent could not judge this output.",
        "El agente revisor no pudo evaluar esta salida.",
    ),
    # M06 section 5's row, with the contract's exact text.
    "agent_test.invalid_assertion": (
        "This test check is not valid.",
        "Esta comprobación de la prueba no es válida.",
    ),
}


def test_every_reason_key_is_listed_once():
    assert set(REASON_KEYS) == {k for k in REASON_TEXTS if k.startswith("testformat.")}
    assert len(REASON_KEYS) == len(set(REASON_KEYS)) == 5


@pytest.mark.parametrize(("key", "texts"), REASON_TEXTS.items(), ids=list(REASON_TEXTS))
def test_reason_keys_and_the_code_have_exact_en_and_es(key, texts):
    en, es = texts
    assert load_messages("en")[key] == en
    assert load_messages("es")[key] == es
    assert en != es


# ---------------------------------------------------------------- nothing is ever fetched

OUTSIDE_REFS = [
    "http://127.0.0.1:9/schema.json",
    "https://schemas.example.com/lead.json#/$defs/score",
    "file:///etc/passwd",
    "other.json",
]


@pytest.fixture
def no_fetch(monkeypatch):
    """Records every attempt to open a URL or a socket, and lets none of them through."""
    import socket
    import urllib.request

    attempts: list[str] = []

    def refuse_urlopen(url, *args, **kwargs):
        attempts.append(f"urlopen {getattr(url, 'full_url', url)}")
        raise OSError("blocked by the test")

    def refuse_connect(self, address):
        attempts.append(f"connect {address}")
        raise OSError("blocked by the test")

    monkeypatch.setattr(urllib.request, "urlopen", refuse_urlopen)
    monkeypatch.setattr(socket.socket, "connect", refuse_connect)
    return attempts


@pytest.mark.parametrize("ref", OUTSIDE_REFS)
@pytest.mark.parametrize("keyword", ["$ref", "$dynamicRef"])
async def test_a_reference_outside_the_schema_is_invalid_and_never_retrieved(
    no_fetch, ref, keyword
):
    schema = {"type": "object", "properties": {"lead": {keyword: ref}}}
    with pytest.raises(ApiError) as e:
        validate_assertion(MatchesSchema(schema=schema))
    assert e.value.code == "agent_test.invalid_assertion"
    # A row stored before the write check existed still fetches nothing at evaluation.
    outcome = await evaluate(case(MatchesSchema(schema=schema)), RunOutput(data={"lead": 1}))
    assert outcome.details[0].reason_key == "testformat.schema_mismatch"
    assert no_fetch == []


async def test_a_root_reference_outside_the_schema_is_never_retrieved(no_fetch):
    schema = {"$ref": "http://127.0.0.1:9/schema.json"}
    with pytest.raises(ApiError):
        validate_assertion(MatchesSchema(schema=schema))
    outcome = await evaluate(case(MatchesSchema(schema=schema)), RunOutput(data={}))
    assert not outcome.passed
    assert no_fetch == []


def test_a_reference_to_a_missing_part_of_the_schema_is_invalid():
    with pytest.raises(ApiError) as e:
        validate_assertion(MatchesSchema(schema={"$ref": "#/$defs/missing"}))
    assert e.value.code == "agent_test.invalid_assertion"


async def test_references_inside_the_schema_are_accepted_and_used(no_fetch):
    schema = {
        "$id": "https://oaf.invalid/lead",
        "$defs": {
            "score": {"type": "integer", "minimum": 0},
            "name": {"$anchor": "name", "type": "string"},
        },
        "type": "object",
        "properties": {
            "score": {"$ref": "#/$defs/score"},
            "label": {"$ref": "#name"},
            "again": {"$ref": "https://oaf.invalid/lead#/$defs/score"},
            # Data, not a reference: never resolved.
            "kind": {"const": {"$ref": "http://127.0.0.1:9/x"}},
        },
    }
    assert validate_assertion(MatchesSchema(schema=schema)) is None
    good = RunOutput(data={"score": 3, "label": "x", "again": 1})
    assert (await evaluate(case(MatchesSchema(schema=schema)), good)).passed
    bad = RunOutput(data={"score": -1, "label": "x"})
    assert not (await evaluate(case(MatchesSchema(schema=schema)), bad)).passed
    assert no_fetch == []
