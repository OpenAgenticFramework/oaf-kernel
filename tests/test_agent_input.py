# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""``oaf_kernel.agent_input``: the input of an agent run (OpenAgenticFramework#593)."""

from __future__ import annotations

from typing import Any

import pytest

from oaf_kernel.agent_input import (
    DIALECT,
    EMPTY_INPUT_TURN,
    MAX_INPUT_ERRORS,
    MAX_INPUT_SCHEMA_BYTES,
    agent_input_errors,
    apply_input_defaults,
    input_schema_problem,
    is_empty_agent_input,
)

FEED: dict[str, Any] = {
    "type": "object",
    "properties": {
        "topic": {"type": "string"},
        "count": {"type": "integer", "minimum": 1},
    },
    "required": ["topic"],
}


def test_no_schema_and_a_plain_object_schema_are_admitted() -> None:
    assert input_schema_problem(None) is None
    assert input_schema_problem(FEED) is None
    assert input_schema_problem({"type": "object", "$schema": DIALECT}) is None


@pytest.mark.parametrize(
    "schema",
    [{"type": "string"}, {"properties": {}}, ["type", "object"], "object", {"type": ["object"]}],
)
def test_a_schema_whose_top_level_is_not_an_object_is_refused(schema: Any) -> None:
    assert input_schema_problem(schema) == "not_an_object_schema"


@pytest.mark.parametrize(
    "node",
    [
        {"$ref": "https://example.test/s.json"},
        {"$ref": "other.json#/a"},
        {"$id": "https://example.test/x"},
        {"$anchor": "a"},
        {"$dynamicAnchor": "a"},
        {"$dynamicRef": "#a"},
        {"$vocabulary": {}},
        {"$ref": 3},
    ],
)
def test_a_reference_outside_the_schema_is_refused_wherever_it_is(node: dict[str, Any]) -> None:
    nested = {"type": "object", "properties": {"a": {"items": node}}}
    assert input_schema_problem(nested) == "non_local_reference"
    assert input_schema_problem({"type": "object", **node}) == "non_local_reference"


def test_a_local_reference_must_resolve_inside_the_schema() -> None:
    good = {
        "type": "object",
        "$defs": {"name/x": {"type": "string"}},
        "properties": {"a": {"$ref": "#/$defs/name~1x"}, "b": {"$ref": "#"}},
    }
    assert input_schema_problem(good) is None
    bad = {"type": "object", "properties": {"a": {"$ref": "#/$defs/missing"}}}
    assert input_schema_problem(bad) == "unresolved_reference"


@pytest.mark.parametrize(
    "schema",
    [
        {"type": "object", "$schema": "http://json-schema.org/draft-07/schema#"},
        {"type": "object", "properties": {"a": {"$schema": DIALECT}}},
    ],
)
def test_another_dialect_or_a_nested_dialect_is_refused(schema: dict[str, Any]) -> None:
    assert input_schema_problem(schema) == "unsupported_dialect"


def test_a_schema_that_does_not_compile_or_is_too_large_is_refused() -> None:
    assert input_schema_problem({"type": "object", "required": "topic"}) == "invalid_schema"
    big = {"type": "object", "description": "x" * MAX_INPUT_SCHEMA_BYTES}
    assert input_schema_problem(big) == "too_large"
    assert input_schema_problem({"type": "object", "default": {1, 2}}) == "not_json"


def test_with_no_schema_any_input_with_a_string_message_or_none_is_admitted() -> None:
    for value in (None, {}, {"message": "hi"}, {"url": "x"}, {"message": ""}):
        assert agent_input_errors(None, value) == []


def test_a_non_string_message_is_refused_even_when_the_schema_admits_it() -> None:
    lax = {"type": "object", "properties": {"message": {"type": "integer"}}}
    errors = agent_input_errors(lax, {"message": 3})
    assert [e.as_detail() for e in errors] == [{"path": "/message", "reason": "must be a string"}]
    assert agent_input_errors(None, {"message": ["a"]})[0].path == "/message"


def test_an_input_is_checked_against_the_schema_with_paths() -> None:
    assert agent_input_errors(FEED, {"topic": "news"}) == []
    assert [e.path for e in agent_input_errors(FEED, {"topic": 1, "count": 0})] == [
        "/count",
        "/topic",
    ]
    missing = agent_input_errors(FEED, None)  # an omitted input is the empty one
    assert len(missing) == 1 and missing[0].path == "" and "topic" in missing[0].reason


def test_an_empty_input_is_admitted_when_the_schema_accepts_it() -> None:
    optional = {"type": "object", "properties": {"topic": {"type": "string"}}}
    assert agent_input_errors(optional, None) == agent_input_errors(optional, {}) == []


def test_at_most_twenty_errors_are_reported() -> None:
    many = {
        "type": "object",
        "properties": {f"f{n:02}": {"type": "string"} for n in range(30)},
    }
    errors = agent_input_errors(many, {"message": 1, **{f"f{n:02}": n for n in range(30)}})
    assert len(errors) == MAX_INPUT_ERRORS == 20
    assert errors[0].path == "/message"


def test_the_empty_input_turn_is_rendered_for_no_input_and_a_blank_message_only() -> None:
    assert EMPTY_INPUT_TURN == "Run your task."
    for empty in (None, {}, {"message": ""}, {"message": "  \n"}, {"message": None}):
        assert is_empty_agent_input(empty), empty
    for full in ({"message": "go"}, {"topic": "x"}, {"message": "", "topic": "x"}):
        assert not is_empty_agent_input(full), full


@pytest.mark.parametrize(
    "schema",
    [
        {"type": "object", "$ref": "#"},
        {"type": "object", "allOf": [{"$ref": "#"}]},
        {
            "type": "object",
            "$defs": {"a": {"$ref": "#/$defs/b"}, "b": {"anyOf": [{"$ref": "#/$defs/a"}]}},
            "properties": {"x": {"$ref": "#/$defs/a"}},
        },
        {"type": "object", "not": {"if": {"$ref": "#"}}},
    ],
)
def test_a_reference_cycle_that_never_reaches_the_input_is_refused(schema: dict[str, Any]) -> None:
    assert input_schema_problem(schema) == "cyclic_reference"


def test_a_recursive_schema_that_descends_into_the_input_is_admitted_and_ends() -> None:
    tree = {
        "type": "object",
        "properties": {"name": {"type": "string"}, "children": {"items": {"$ref": "#"}}},
    }
    assert input_schema_problem(tree) is None
    deep: dict[str, Any] = {"name": "leaf"}
    for _ in range(20):
        deep = {"name": "n", "children": [deep]}
    assert agent_input_errors(tree, deep) == []
    assert agent_input_errors(tree, {"children": [{"name": 3}]})[0].path == "/children/0/name"


def test_names_and_values_that_look_like_keywords_are_data() -> None:
    schema = {
        "type": "object",
        "properties": {"$id": {"type": "string"}, "$schema": {"type": "string"}},
        "required": ["$id"],
        "default": {"$ref": "https://example.test/x"},
    }
    assert input_schema_problem(schema) is None


def test_errors_at_an_index_and_a_property_of_one_depth_sort_without_failing() -> None:
    schema = {
        "type": "object",
        "properties": {
            "v": {"anyOf": [{"type": "array", "items": {"type": "string"}}, {"type": "string"}]},
            "w": {"type": "array", "prefixItems": [{"type": "string"}]},
            "x": {"type": "object", "properties": {"a": {"type": "string"}}},
        },
    }
    errors = agent_input_errors(schema, {"v": [1], "w": [1], "x": {"a": 1}})
    assert [e.path for e in errors] == sorted(e.path for e in errors) and len(errors) == 3


def test_a_reference_must_name_a_schema_position_percent_decoded() -> None:
    encoded = {
        "type": "object",
        "$defs": {"a%b": {"type": "string"}, "c/d": {"type": "string"}},
        "properties": {"x": {"$ref": "#/$defs/a%25b"}, "y": {"$ref": "#/$defs/c~1d"}},
    }
    assert input_schema_problem(encoded) is None
    assert agent_input_errors(encoded, {"x": 1})[0].path == "/x"
    literal = {
        "type": "object",
        "$defs": {"a%2Fb": {"type": "string"}},
        "properties": {"x": {"$ref": "#/$defs/a%2Fb"}},  # decodes to a/b, which is not there
    }
    assert input_schema_problem(literal) == "unresolved_reference"
    into_data = {
        "type": "object",
        "default": {"properties": {"x": {"$ref": "https://example.test/s"}}},
        "properties": {"y": {"$ref": "#/default"}},
    }
    assert input_schema_problem(into_data) == "unresolved_reference"


def test_a_cycle_through_dependent_schemas_is_refused() -> None:
    schema = {"type": "object", "dependentSchemas": {"x": {"$ref": "#"}}}
    assert input_schema_problem(schema) == "cyclic_reference"


def test_a_schema_nested_past_the_depth_bound_is_refused_without_recursing() -> None:
    """Found in review: a schema under 64 KiB can nest thousands of levels, and walking it raised
    ``RecursionError`` out of the check. Measured without recursion, refused as ``too_deep``."""
    from oaf_kernel.agent_input import MAX_INPUT_SCHEMA_DEPTH

    deep: dict[str, Any] = {"type": "string"}
    for _ in range(5000):
        deep = {"items": deep}
    assert input_schema_problem({"type": "object", "properties": {"x": deep}}) == "too_deep"
    shallow: dict[str, Any] = {"type": "string"}
    for _ in range(MAX_INPUT_SCHEMA_DEPTH // 2 - 2):
        shallow = {"type": "object", "properties": {"x": shallow}}
    assert input_schema_problem({"type": "object", "properties": {"x": shallow}}) is None


def test_a_reference_to_a_boolean_subschema_is_admitted() -> None:
    schema = {
        "type": "object",
        "$defs": {"allowed": True, "never": False},
        "properties": {"a": {"$ref": "#/$defs/allowed"}, "b": {"$ref": "#/$defs/never"}},
    }
    assert input_schema_problem(schema) is None
    assert agent_input_errors(schema, {"a": 1}) == []
    assert [e.path for e in agent_input_errors(schema, {"b": 1})] == ["/b"]


def test_a_reference_into_a_keyword_the_dialect_ignores_is_refused() -> None:
    """Found in review: ``additionalItems`` is not a 2020-12 keyword, so ``check_schema`` never
    looked inside it, and a reference into it applied an unchecked subtree at run start."""
    schema = {
        "type": "object",
        "additionalItems": {"type": 123},
        "properties": {"x": {"$ref": "#/additionalItems"}},
    }
    assert input_schema_problem(schema) == "unresolved_reference"


def test_an_input_nested_past_the_bound_is_refused_before_validation() -> None:
    """Found in review: a recursive schema admits any depth and the validator recursed with the
    input. Past ``MAX_INPUT_DEPTH`` the input is refused, without recursing."""
    from oaf_kernel.agent_input import MAX_INPUT_DEPTH

    tree = {
        "type": "object",
        "properties": {"name": {"type": "string"}, "children": {"items": {"$ref": "#"}}},
    }
    deep: dict[str, Any] = {"name": "leaf"}
    for _ in range(5000):
        deep = {"children": [deep]}
    [only] = agent_input_errors(tree, deep)
    assert (only.path, only.reason) == ("", "nested too deeply")
    fits: dict[str, Any] = {"name": "leaf"}
    for _ in range(MAX_INPUT_DEPTH // 2 - 1):
        fits = {"children": [fits]}
    assert agent_input_errors(tree, fits) == []


def test_errors_stop_at_the_reported_bound_without_collecting_the_rest() -> None:
    schema = {"type": "object", "properties": {"xs": {"items": {"type": "string"}}}}
    errors = agent_input_errors(schema, {"xs": list(range(100_000))})
    assert len(errors) == 20 and all(e.path.startswith("/xs/") for e in errors)


def test_a_lone_surrogate_is_not_json() -> None:
    assert input_schema_problem({"type": "object", "description": "\ud800"}) == "not_json"


def test_a_long_acyclic_chain_of_in_place_references_is_refused() -> None:
    """Found in review: a chain of ``$defs`` each referring to the next stays under the size and
    depth bounds, and the validator follows it by recursion. Past ``MAX_IN_PLACE_CHAIN`` it is
    refused; a short one is admitted and validates."""
    from oaf_kernel.agent_input import MAX_IN_PLACE_CHAIN

    def chain(n: int) -> dict[str, Any]:
        defs: dict[str, Any] = {f"d{i}": {"$ref": f"#/$defs/d{i + 1}"} for i in range(n)}
        defs[f"d{n}"] = {"type": "string"}
        return {"type": "object", "$defs": defs, "properties": {"x": {"$ref": "#/$defs/d0"}}}

    assert input_schema_problem(chain(MAX_IN_PLACE_CHAIN * 4)) == "reference_chain_too_long"
    short = chain(5)
    assert input_schema_problem(short) is None
    assert [e.path for e in agent_input_errors(short, {"x": 1})] == ["/x"]


def test_a_schema_whose_references_branch_exponentially_is_refused() -> None:
    defs: dict[str, Any] = {
        f"d{i}": {"allOf": [{"$ref": f"#/$defs/d{i + 1}"}, {"$ref": f"#/$defs/d{i + 1}"}]}
        for i in range(25)
    }
    defs["d25"] = {"type": "string"}
    schema = {"type": "object", "$defs": defs, "properties": {"x": {"$ref": "#/$defs/d0"}}}
    assert input_schema_problem(schema) == "too_complex"


def test_input_depth_times_reference_depth_is_refused_not_raised() -> None:
    defs: dict[str, Any] = {f"d{i}": {"$ref": f"#/$defs/d{i + 1}"} for i in range(25)}
    defs["d25"] = {"type": "object", "properties": {"x": {"$ref": "#/$defs/d0"}}}
    schema = {"type": "object", "$defs": defs, "properties": {"x": {"$ref": "#/$defs/d0"}}}
    assert input_schema_problem(schema) is None
    deep: dict[str, Any] = {}
    for _ in range(30):
        deep = {"x": deep}
    errors = agent_input_errors(schema, deep)
    assert errors == [] or [(e.path, e.reason) for e in errors] == [("", "too complex to check")]


# ---- defaults (M06 *Amendments (2026-11-28, OpenAgenticFramework#601)*) --------------------------

STARS: dict[str, Any] = {
    "type": "object",
    "properties": {
        "org": {"type": "string", "default": "SemClone"},
        "limit": {"type": "integer", "default": 10},
        "filters": {
            "type": "object",
            "properties": {"archived": {"type": "boolean", "default": False}},
            "default": {"topics": ["sca"]},
        },
        "note": {"type": "string"},
    },
    "required": ["org"],
}


def test_a_missing_input_field_takes_its_default_before_the_check() -> None:
    # An empty Run click, a schedule: nothing sent, and the required `org` is filled, so it passes.
    assert agent_input_errors(STARS, {}) != []
    filled = apply_input_defaults(STARS, None)
    assert filled == {"org": "SemClone", "limit": 10, "filters": {"topics": ["sca"]}}
    assert agent_input_errors(STARS, filled) == []


def test_a_present_input_field_is_never_replaced_by_its_default() -> None:
    for value in ("Other", None, "", []):
        assert apply_input_defaults(STARS, {"org": value})["org"] == value
    assert apply_input_defaults(STARS, {"message": "hi"})["message"] == "hi"


def test_a_default_below_the_top_level_is_not_applied() -> None:
    filled = apply_input_defaults(STARS, {"filters": {}})
    assert filled["filters"] == {}


def test_apply_input_defaults_mutates_neither_argument() -> None:
    import copy

    schema = copy.deepcopy(STARS)
    given: dict[str, Any] = {"note": "x"}
    filled = apply_input_defaults(schema, given)
    assert given == {"note": "x"}
    filled["filters"]["topics"].append("changed")
    assert schema == STARS
    assert filled is not given


def test_no_schema_or_no_properties_leaves_the_input_as_sent() -> None:
    assert apply_input_defaults(None, {"a": 1}) == {"a": 1}
    assert apply_input_defaults(None, None) == {}
    assert apply_input_defaults({"type": "object"}, {"a": 1}) == {"a": 1}
