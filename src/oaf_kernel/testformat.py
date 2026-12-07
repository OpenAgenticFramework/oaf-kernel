# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""The shared test format: agent tests (M06, now) and workflow tests (M08, phase 4).

Source: glue M06 section 3 *Tests* (design 6.8), ``rulings.md`` *Phase 3 start* P3S-11 and P3S-20
(README C86), and ``rules.md`` Gap 10's "shared test and lock formats" half (audit G30). One
format, so the two modules never diverge: a ``TestCase`` is an input and a list of ``Assertion``s,
and ``evaluate`` checks one run's output against it.

The four assertions:

- ``ExactFields``: each dot path into the output equals its value. JSON equality: ``true`` is not
  ``1``, and ``7`` equals ``7.0``. A missing path is a mismatch. A path segment that is a whole
  number indexes a list.
- ``Contains``: the string at ``path`` contains ``text``, ignoring case unless asked. A missing
  path or a value that is not a string does not contain anything.
- ``MatchesSchema``: the whole output validates against a JSON Schema 2020-12. **Nothing is ever
  fetched**: the validator's registry refuses every retrieval, so a ``$ref`` or ``$dynamicRef``
  that points outside the schema (``http://``, ``https://``, ``file://``, a relative file name) is
  refused at write time as ``agent_test.invalid_assertion``, and if one reaches ``evaluate`` anyway
  it is a mismatch, never a request.
- ``ReviewerJudges``: a reviewer agent, pinned at the version current when the test was written
  (P3S-11), judges the output against ``criteria``. ``evaluate`` does not run agents: the caller
  supplies ``reviewer_verdict``, and without one the assertion fails as
  ``testformat.reviewer_unavailable``. **An unavailable reviewer is a failure, never a pass.**

Each failed assertion names a ``reason_key``, a message key in ``messages/{en,es}.json`` the UI
shows. ``validate_assertion`` is the write-time check: an invalid schema or an empty criterion is
``agent_test.invalid_assertion`` (400), and so are three assertions that could never fail or never
run (no fields to compare, no text to find, a reviewer that is not an agent). M08 maps the code to
its own in phase 4.
"""

from collections.abc import Awaitable, Callable, Mapping, Sequence
from typing import Annotated, Any, Literal

from jsonschema import Draft202012Validator
from jsonschema.exceptions import SchemaError
from pydantic import BaseModel, ConfigDict, Field
from referencing import Registry, Resource
from referencing.exceptions import NoSuchResource, Unresolvable, Unretrievable
from referencing.jsonschema import DRAFT202012

from oaf_kernel.definitions import DefinitionVersionRef
from oaf_kernel.errors import ApiError

__all__ = [
    "REASON_KEYS",
    "Assertion",
    "AssertionResult",
    "Contains",
    "ExactFields",
    "MatchesSchema",
    "ReasonKey",
    "ReviewerJudges",
    "ReviewerVerdict",
    "RunOutput",
    "TestCase",
    "TestOutcome",
    "Verdict",
    "evaluate",
    "validate_assertion",
]

_MODEL = ConfigDict(frozen=True, extra="forbid", hide_input_in_errors=True)

ReasonKey = Literal[
    "testformat.field_mismatch",
    "testformat.text_missing",
    "testformat.schema_mismatch",
    "testformat.reviewer_failed",
    "testformat.reviewer_unavailable",
]
REASON_KEYS: tuple[ReasonKey, ...] = (
    "testformat.field_mismatch",
    "testformat.text_missing",
    "testformat.schema_mismatch",
    "testformat.reviewer_failed",
    "testformat.reviewer_unavailable",
)


class ExactFields(BaseModel):
    model_config = _MODEL

    type: Literal["exact_fields"] = "exact_fields"
    fields: dict[str, Any]


class Contains(BaseModel):
    model_config = _MODEL

    type: Literal["contains"] = "contains"
    path: str = Field(min_length=1)
    text: str
    case_sensitive: bool = False


class MatchesSchema(BaseModel):
    """Spelled ``schema`` on the wire and in the constructor; ``schema_`` in Python, because
    ``BaseModel`` already has an attribute called ``schema``."""

    model_config = ConfigDict(
        frozen=True,
        extra="forbid",
        hide_input_in_errors=True,
        validate_by_alias=True,
        validate_by_name=True,
        serialize_by_alias=True,
    )

    type: Literal["matches_schema"] = "matches_schema"
    schema_: dict[str, Any] = Field(alias="schema")


class ReviewerJudges(BaseModel):
    model_config = _MODEL

    type: Literal["reviewer_judges"] = "reviewer_judges"
    reviewer: DefinitionVersionRef
    criteria: str


Assertion = Annotated[
    ExactFields | Contains | MatchesSchema | ReviewerJudges, Field(discriminator="type")
]


class TestCase(BaseModel):
    __test__ = False  # not a pytest class

    model_config = _MODEL

    input: dict[str, Any]
    assertions: list[Assertion]


class RunOutput(BaseModel):
    """A run's output, as M09's ``Run.output`` holds it."""

    model_config = _MODEL

    data: dict[str, Any]


class Verdict(BaseModel):
    """A reviewer's answer. ``passed`` is the verdict; ``reason`` is the reviewer's own words."""

    model_config = _MODEL

    passed: bool
    reason: str | None = None


ReviewerVerdict = Callable[[ReviewerJudges, RunOutput], Awaitable[Verdict]]


class AssertionResult(BaseModel):
    model_config = _MODEL

    index: int = Field(ge=0)
    passed: bool
    reason_key: ReasonKey | None = None


class TestOutcome(BaseModel):
    __test__ = False  # not a pytest class

    model_config = _MODEL

    passed: bool
    details: list[AssertionResult]


# ---------------------------------------------------------------- schema references


def _refuse_retrieval(uri: str) -> Resource[Any]:
    """Every retrieval is refused: a test's schema never makes the platform fetch anything."""
    raise NoSuchResource(ref=uri)  # type: ignore[call-arg]


#: The registry every test schema is validated with. Without it jsonschema's default registry
#: fetches a remote ``$ref`` with ``urlopen``.
_NO_RETRIEVAL: Registry[Any] = Registry(retrieve=_refuse_retrieval)  # type: ignore[call-arg]

#: Keywords whose values are data, not subschemas: a ``$ref`` key inside them is not a reference.
_DATA_KEYWORDS = frozenset({"const", "enum", "examples", "default"})


def _validator(schema: dict[str, Any]) -> Draft202012Validator:
    return Draft202012Validator(schema, registry=_NO_RETRIEVAL)


def _references_stay_inside(schema: dict[str, Any]) -> bool:
    """Whether every ``$ref`` and ``$dynamicRef`` resolves within the schema itself."""
    root = DRAFT202012.create_resource(schema)

    def walk(node: Any, resolver: Any) -> None:
        if isinstance(node, dict):
            if node is not schema and isinstance(node.get("$id"), str):
                resolver = resolver.in_subresource(DRAFT202012.create_resource(node))
            for keyword in ("$ref", "$dynamicRef"):
                if isinstance(ref := node.get(keyword), str):
                    resolver.lookup(ref)
            for key, value in node.items():
                if key not in _DATA_KEYWORDS:
                    walk(value, resolver)
        elif isinstance(node, list):
            for item in node:
                walk(item, resolver)

    try:
        walk(schema, _NO_RETRIEVAL.resolver_with_root(root))
    except (Unresolvable, Unretrievable, NoSuchResource):
        return False
    return True


# ---------------------------------------------------------------- write-time check


def _invalid() -> ApiError:
    return ApiError("agent_test.invalid_assertion", status=400)


def validate_assertion(assertion: ExactFields | Contains | MatchesSchema | ReviewerJudges) -> None:
    """Raise ``agent_test.invalid_assertion`` for an assertion no output can be checked against."""
    if isinstance(assertion, ExactFields):
        if not assertion.fields or any(not path for path in assertion.fields):
            raise _invalid()
    elif isinstance(assertion, Contains):
        if not assertion.text:
            raise _invalid()
    elif isinstance(assertion, MatchesSchema):
        try:
            Draft202012Validator.check_schema(assertion.schema_)
        except SchemaError:
            raise _invalid() from None
        if not _references_stay_inside(assertion.schema_):
            raise _invalid()
    elif isinstance(assertion, ReviewerJudges):
        if not assertion.criteria.strip() or assertion.reviewer.kind != "agent":
            raise _invalid()


# ---------------------------------------------------------------- evaluation

_MISSING = object()


def _at(data: Any, path: str) -> Any:
    node = data
    for segment in path.split("."):
        if isinstance(node, Mapping):
            node = node.get(segment, _MISSING)
        elif isinstance(node, Sequence) and not isinstance(node, str) and segment.isdigit():
            index = int(segment)
            node = node[index] if index < len(node) else _MISSING
        else:
            return _MISSING
        if node is _MISSING:
            return _MISSING
    return node


def _json_equal(a: Any, b: Any) -> bool:
    if isinstance(a, bool) or isinstance(b, bool):
        return isinstance(a, bool) and isinstance(b, bool) and a == b
    if isinstance(a, int | float) and isinstance(b, int | float):
        return a == b
    if isinstance(a, Mapping) and isinstance(b, Mapping):
        return a.keys() == b.keys() and all(_json_equal(a[k], b[k]) for k in a)
    if isinstance(a, list | tuple) and isinstance(b, list | tuple):
        return len(a) == len(b) and all(_json_equal(x, y) for x, y in zip(a, b, strict=True))
    return type(a) is type(b) and bool(a == b)


def _exact(assertion: ExactFields, output: RunOutput) -> bool:
    for path, expected in assertion.fields.items():
        actual = _at(output.data, path)
        if actual is _MISSING or not _json_equal(actual, expected):
            return False
    return True


def _contains(assertion: Contains, output: RunOutput) -> bool:
    actual = _at(output.data, assertion.path)
    if not isinstance(actual, str):
        return False
    if assertion.case_sensitive:
        return assertion.text in actual
    return assertion.text.casefold() in actual.casefold()


def _matches(assertion: MatchesSchema, output: RunOutput) -> bool:
    try:
        return bool(_validator(assertion.schema_).is_valid(output.data))
    except Exception:  # an unresolvable reference or a schema the write check would refuse
        return False


async def evaluate(
    case: TestCase,
    output: RunOutput,
    reviewer_verdict: ReviewerVerdict | None = None,
) -> TestOutcome:
    """Check ``output`` against every assertion of ``case``; the test passes when all of them do.

    ``reviewer_verdict`` runs a ``ReviewerJudges`` assertion's pinned reviewer; when it is ``None``
    that assertion fails as ``testformat.reviewer_unavailable``. An exception it raises propagates:
    the caller decides how a reviewer that could not answer is recorded.
    """
    details: list[AssertionResult] = []
    for index, assertion in enumerate(case.assertions):
        reason: ReasonKey | None
        if isinstance(assertion, ExactFields):
            reason = None if _exact(assertion, output) else "testformat.field_mismatch"
        elif isinstance(assertion, Contains):
            reason = None if _contains(assertion, output) else "testformat.text_missing"
        elif isinstance(assertion, MatchesSchema):
            reason = None if _matches(assertion, output) else "testformat.schema_mismatch"
        elif reviewer_verdict is None:
            reason = "testformat.reviewer_unavailable"
        else:
            verdict = await reviewer_verdict(assertion, output)
            reason = None if verdict.passed is True else "testformat.reviewer_failed"
        details.append(AssertionResult(index=index, passed=reason is None, reason_key=reason))
    return TestOutcome(passed=all(d.passed for d in details), details=details)
