# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""A tool schema with a top-level combinator reaches OpenAI and Gemini flattened
(OpenAgenticFramework#340).

Both protocols refuse ``oneOf``/``anyOf``/``allOf``/``enum``/``const``/``not`` at the top level of
a function's parameters, and the refusal is a 400 on the **model call**, so an agent that pins such
a tool never starts its loop. Three built-in tools carry one. ``AFFECTED`` is copied from
``oaf-box``'s ``src/oaf_box/builtin/oaf-extension.json`` at ``35cd442`` and names all three, so a
reader can see which tools this covers and a fourth is an obvious thing to add; the copy cannot
notice a fourth by itself, which is why
``test_every_recorded_tool_really_carries_a_top_level_combinator`` is here -- a schema pasted in
without one would otherwise sit in the fixture testing nothing.

``http.request`` carried a ``not`` as well as its ``oneOf`` when the issue was measured, and the
copy above predates that, so ``not`` is covered by a planted case rather than relying on the copy.

**What is deliberately not changed:** ``anthropic_messages`` and ``bedrock_converse`` still send
``input_schema`` verbatim. No run has shown either refusing these schemas, and
``test_anthropic_and_bedrock_still_send_the_schema_verbatim`` pins that so the choice is visible
rather than forgotten.
"""

import json
from pathlib import Path
from typing import Any

import pytest

from oaf_kernel.providers import (
    anthropic_messages,
    bedrock_converse,
    gemini,
    openai_chat,
)
from oaf_kernel.providers.structured import STRUCTURED_TOOL_NAME, structured_request
from oaf_kernel.providers.tool_schema import (
    TOP_LEVEL_UNSUPPORTED,
    flatten_tool_schema,
    tool_parameters,
)
from oaf_kernel.providers.types import ChatRequest, JsonSchema, Message, TextPart, ToolSpec

AFFECTED: list[dict[str, Any]] = json.loads(
    (Path(__file__).parent / "builtin_tools_with_a_top_level_combinator.json").read_text()
)

#: The three built-in tool names the issue measured, spelled out so a fourth is visible as missing.
AFFECTED_NAMES = ["http.get", "http.request", "github.find_by_marker"]

URL_OR_PATH: JsonSchema = {
    "type": "object",
    "properties": {"url": {"type": "string"}, "path": {"type": "string"}},
    "required": [],
    "additionalProperties": False,
    "oneOf": [{"required": ["url"]}, {"required": ["path"]}],
}


def _request(*tools: ToolSpec) -> ChatRequest:
    return ChatRequest(
        model="fixture-chat",
        messages=[Message(role="user", parts=[TextPart(text="hi")])],
        tools=list(tools),
    )


def _openai_functions(*tools: ToolSpec) -> dict[str, dict[str, Any]]:
    body = openai_chat.encode_tools(_request(*tools))
    return {t["function"]["name"]: t["function"] for t in body["tools"]}


def _gemini_declarations(*tools: ToolSpec) -> dict[str, dict[str, Any]]:
    config = gemini.encode_config(_request(*tools), [])
    declared = config["tools"][0]["function_declarations"]
    return {d["name"]: d for d in declared}


def _spec(tool: dict[str, Any]) -> ToolSpec:
    return ToolSpec(
        name=tool["name"], description=tool["description"], parameters=tool["input_schema"]
    )


# --- the two protocols that refuse one ---------------------------------------------------------


def test_a_top_level_one_of_does_not_reach_openai() -> None:
    parameters = _openai_functions(ToolSpec(name="http_get", parameters=URL_OR_PATH))["http_get"][
        "parameters"
    ]
    assert [k for k in TOP_LEVEL_UNSUPPORTED if k in parameters] == []


def test_a_top_level_one_of_does_not_reach_gemini() -> None:
    declared = _gemini_declarations(ToolSpec(name="http_get", parameters=URL_OR_PATH))
    parameters = declared["http_get"]["parameters"]
    assert [k for k in TOP_LEVEL_UNSUPPORTED if k in parameters] == []


@pytest.mark.parametrize("tool", AFFECTED, ids=lambda t: t["name"])
def test_no_built_in_tool_sends_a_top_level_combinator(tool: dict[str, Any]) -> None:
    spec = _spec(tool)
    openai_parameters = _openai_functions(spec)[spec.name]["parameters"]
    gemini_parameters = _gemini_declarations(spec)[spec.name]["parameters"]
    for parameters in (openai_parameters, gemini_parameters):
        assert [k for k in TOP_LEVEL_UNSUPPORTED if k in parameters] == []
        assert parameters["type"] == "object"


def test_the_fixture_names_the_three_built_in_tools_that_carry_one() -> None:
    assert [tool["name"] for tool in AFFECTED] == AFFECTED_NAMES


def test_every_recorded_tool_really_carries_a_top_level_combinator() -> None:
    # The control for the fixture: without this, a schema pasted in with no combinator would make
    # the tests above pass while measuring nothing.
    for tool in AFFECTED:
        assert [k for k in TOP_LEVEL_UNSUPPORTED if k in tool["input_schema"]] != [], tool["name"]


# --- what the model is told instead ------------------------------------------------------------


def test_the_url_or_path_rule_still_reaches_the_model_on_openai() -> None:
    function = _openai_functions(
        ToolSpec(name="http_get", description="Fetch a page.", parameters=URL_OR_PATH)
    )["http_get"]
    assert "Fetch a page." in function["description"]
    assert "url" in function["description"] and "path" in function["description"]


def test_the_url_or_path_rule_still_reaches_the_model_on_gemini() -> None:
    declared = _gemini_declarations(
        ToolSpec(name="http_get", description="Fetch a page.", parameters=URL_OR_PATH)
    )["http_get"]
    assert "Fetch a page." in declared["description"]
    assert "url" in declared["description"] and "path" in declared["description"]


def test_a_tool_with_no_description_of_its_own_still_gets_the_rule() -> None:
    function = _openai_functions(ToolSpec(name="http_get", parameters=URL_OR_PATH))["http_get"]
    assert "url" in function["description"] and "path" in function["description"]


@pytest.mark.parametrize("tool", AFFECTED, ids=lambda t: t["name"])
def test_a_built_in_tool_keeps_its_own_description_and_gains_the_rule(
    tool: dict[str, Any],
) -> None:
    function = _openai_functions(_spec(tool))[tool["name"]]
    assert tool["description"] in function["description"]
    assert len(function["description"]) > len(tool["description"])


# --- the keywords, one at a time ---------------------------------------------------------------


def test_one_of_says_exactly_one() -> None:
    _, notes = flatten_tool_schema(URL_OR_PATH)
    assert notes == ["Give the fields of exactly one of these groups: url; path."]


def test_any_of_says_at_least_one_and_keeps_every_branch_field() -> None:
    schema: JsonSchema = {
        "anyOf": [
            {
                "type": "object",
                "properties": {"repository": {"type": "string"}, "title": {"type": "string"}},
                "required": ["repository", "title"],
                "additionalProperties": False,
            },
            {
                "type": "object",
                "properties": {"repository": {"type": "string"}, "number": {"type": "integer"}},
                "required": ["repository", "number"],
                "additionalProperties": False,
            },
        ]
    }
    flat, notes = flatten_tool_schema(schema)
    # A bare ``anyOf`` has no ``type`` and no ``properties`` of its own: strip it and nothing is
    # left for the model to fill in, so the branches' fields are merged up.
    assert flat["type"] == "object"
    assert sorted(flat["properties"]) == ["number", "repository", "title"]
    assert flat["additionalProperties"] is False
    assert notes == [
        "Give the fields of at least one of these groups: repository, title; repository, number."
    ]
    # A field every branch requires is required whichever branch the caller satisfies, so it is
    # said outright. A field only one branch requires is an alternative and must not be.
    assert flat["required"] == ["repository"]


def test_alternatives_that_share_no_required_field_add_none() -> None:
    flat, _ = flatten_tool_schema(URL_OR_PATH)
    assert flat["required"] == []


def test_all_of_is_a_conjunction_so_its_required_fields_stay_required() -> None:
    schema: JsonSchema = {
        "type": "object",
        "properties": {"a": {"type": "string"}},
        "allOf": [{"required": ["a"]}, {"properties": {"b": {"type": "string"}}}],
    }
    flat, notes = flatten_tool_schema(schema)
    assert flat["required"] == ["a"]
    assert sorted(flat["properties"]) == ["a", "b"]
    assert notes == ["Give the fields of all of these groups: a; b."]


def test_a_branch_that_says_more_than_field_names_is_quoted_in_full() -> None:
    # Summarising this branch as "a" would lose ``minProperties`` without saying so. A longer
    # description beats a silent drop.
    _, notes = flatten_tool_schema(
        {"type": "object", "oneOf": [{"required": ["a"], "minProperties": 3}, {"required": ["b"]}]}
    )
    assert notes == [
        "Give the fields of exactly one of these groups: "
        '{"minProperties": 3, "required": ["a"]}; b.'
    ]


def test_a_top_level_not_becomes_a_sentence_naming_the_fields() -> None:
    schema: JsonSchema = {
        "type": "object",
        "properties": {"url": {"type": "string"}, "path": {"type": "string"}},
        "not": {"required": ["url", "path"]},
    }
    flat, notes = flatten_tool_schema(schema)
    assert "not" not in flat
    assert notes == ["Never give these fields together: url, path."]


def test_a_not_that_is_not_a_plain_field_rule_is_quoted_as_the_rule_it_is() -> None:
    flat, notes = flatten_tool_schema({"type": "object", "not": {"minProperties": 3}})
    assert "not" not in flat
    assert notes == ['The input must not match this rule: {"minProperties": 3}.']


def test_a_top_level_enum_and_const_come_out_and_are_spelled_in_words() -> None:
    _, enum_notes = flatten_tool_schema({"enum": [{"a": 1}, {"b": 2}]})
    assert enum_notes == ['The whole input must be one of: {"a": 1}; {"b": 2}.']
    _, const_notes = flatten_tool_schema({"const": {"a": 1}})
    assert const_notes == ['The whole input must be exactly: {"a": 1}.']


def test_two_top_level_keywords_both_come_out_and_both_are_said() -> None:
    schema: JsonSchema = {
        "type": "object",
        "properties": {"url": {"type": "string"}, "path": {"type": "string"}},
        "oneOf": [{"required": ["url"]}, {"required": ["path"]}],
        "not": {"required": ["url", "path"]},
    }
    flat, notes = flatten_tool_schema(schema)
    assert [k for k in TOP_LEVEL_UNSUPPORTED if k in flat] == []
    assert notes == [
        "Give the fields of exactly one of these groups: url; path.",
        "Never give these fields together: url, path.",
    ]


# --- what must not change ----------------------------------------------------------------------


def test_a_schema_with_no_top_level_combinator_is_sent_unchanged() -> None:
    schema: JsonSchema = {
        "type": "object",
        "properties": {"city": {"type": "string"}},
        "required": ["city"],
    }
    flat, notes = flatten_tool_schema(schema)
    assert flat == schema
    assert notes == []
    tool = ToolSpec(name="weather", description="The weather.", parameters=schema)
    assert tool_parameters(tool) == (schema, "The weather.")
    assert _openai_functions(tool)["weather"]["parameters"] == schema


def test_a_combinator_inside_a_property_is_left_alone() -> None:
    schema: JsonSchema = {
        "type": "object",
        "properties": {"when": {"oneOf": [{"type": "string"}, {"type": "integer"}]}},
    }
    flat, notes = flatten_tool_schema(schema)
    assert flat == schema
    assert notes == []


def test_flattening_does_not_modify_the_tool_s_own_schema() -> None:
    before = json.dumps(AFFECTED[0]["input_schema"], sort_keys=True)
    spec = _spec(AFFECTED[0])
    _openai_functions(spec)
    _gemini_declarations(spec)
    flatten_tool_schema(AFFECTED[0]["input_schema"])
    assert json.dumps(AFFECTED[0]["input_schema"], sort_keys=True) == before
    assert json.dumps(spec.parameters, sort_keys=True) == before


def test_a_branch_schema_is_shared_not_copied_but_never_written_through() -> None:
    # ``_merge_branches`` lifts a branch's property schemas by reference; writing the flattened
    # schema's own keys must not reach the branch the caller still holds.
    branch: JsonSchema = {"properties": {"a": {"type": "string"}}, "required": ["a"]}
    flat, _ = flatten_tool_schema({"anyOf": [branch]})
    flat["properties"]["b"] = {"type": "string"}
    assert branch["properties"] == {"a": {"type": "string"}}


def test_anthropic_and_bedrock_still_send_the_schema_verbatim() -> None:
    request = _request(
        ToolSpec(name="http_get", description="Fetch a page.", parameters=URL_OR_PATH)
    )
    anthropic_tool = anthropic_messages.encode_request(request)["tools"][0]
    assert anthropic_tool["input_schema"] == URL_OR_PATH
    assert anthropic_tool["description"] == "Fetch a page."
    converse_tool = bedrock_converse.encode_request(request)["toolConfig"]["tools"][0]["toolSpec"]
    assert converse_tool["inputSchema"]["json"] == URL_OR_PATH
    assert converse_tool["description"] == "Fetch a page."


# --- the structured-output path uses a tool, so it is covered too ------------------------------


def test_a_structured_output_schema_with_a_top_level_any_of_is_flattened_too() -> None:
    # ``structured_request`` in forced-tool mode makes the output schema a tool's parameters, so an
    # answer schema with a top-level ``anyOf`` would hit the same 400 without this.
    schema: JsonSchema = {
        "anyOf": [
            {"type": "object", "properties": {"ok": {"type": "boolean"}}, "required": ["ok"]},
            {"type": "object", "properties": {"error": {"type": "string"}}, "required": ["error"]},
        ]
    }
    request = structured_request(_request(), schema, native=False)
    function = _openai_functions(*request.tools)[STRUCTURED_TOOL_NAME]
    assert [k for k in TOP_LEVEL_UNSUPPORTED if k in function["parameters"]] == []
    assert "ok" in function["description"] and "error" in function["description"]
