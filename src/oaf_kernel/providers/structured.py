# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""Structured output for every ``LLMProvider`` (ADR 0001 rule 4), one implementation.

The provider's native JSON-Schema mode where the catalogue says the model has one, otherwise
a forced single tool call whose input schema is the output schema. The answer is **always**
validated; one repair turn is allowed and a second failure raises
``llm.structured_output_invalid``, never an unvalidated answer.
"""

import json
from collections.abc import Awaitable, Callable
from typing import Any, Literal

from jsonschema import Draft202012Validator
from jsonschema.exceptions import SchemaError

from oaf_kernel.errors import ApiError
from oaf_kernel.providers.types import (
    ChatRequest,
    ChatResponse,
    ForceTool,
    JsonSchema,
    Message,
    StructuredResponse,
    TextPart,
    ToolCallPart,
    ToolResultPart,
    ToolSpec,
)

STRUCTURED_TOOL_NAME = "structured_answer"
_NO_ANSWER = object()


def check_schema(schema: JsonSchema) -> None:
    """``request.validation`` unless ``schema`` is a valid JSON Schema (2020-12).

    **The refusal names where the schema is wrong.** It used to carry
    ``details={"field": "schema"}`` and drop the ``SchemaError``, so an invalid schema produced a
    refusal nobody could act on: ``request.*`` codes are in no contract's ``ERROR_CODES``, an engine
    maps this to ``engine.llm_error``, and the reason line it writes carries the code alone. On a
    live assistant build the whole of it was ``the model call failed: request.validation``, and
    three investigations across three repositories could not say which schema or which keyword.

    Two keys are added:

    * ``at`` -- the failing keyword's path inside the schema, ``/``-joined.
    * ``keyword`` -- the metaschema keyword that failed, from a closed vocabulary.

    **What ``at`` contains, stated plainly because the first version of this docstring got it
    wrong.** It said a path "cannot quote a value", which is true of values and false of keys: a
    path traverses the schema's own object keys, so ``{"properties": {"SECRET": {...}}}`` yields
    ``properties/SECRET``. Those names are **author-chosen**, and naming them is the point -- "a
    fault inside some property" is not actionable, "inside ``SECRET``" is.

    So ``details`` here is attacker-influenced like every other ``details``, and what reaches a log
    is decided by ``oaf_engines.harness.main._as_line`` by provenance, never here. This is not a
    sanitiser and must not be read as one.

    **Values do stay out, and that is deliberate.** ``jsonschema`` renders the offending value into
    its message (``'str' is not valid under any of the given schemas``), and a schema can carry a
    ``default``, a ``const`` or an ``examples`` entry holding anything its author put there. The
    message is therefore not included; for the standard metaschema a path traverses keys and
    indices only, so no ``default``, ``const`` or ``examples`` **value** can reach ``at``.
    ``test_the_refusal_carries_no_value_from_the_schema`` is the control for that, and it plants
    strings in all three places and faults them from several directions.
    """
    try:
        Draft202012Validator.check_schema(schema)
    except SchemaError as exc:
        at = "/".join(str(part) for part in exc.absolute_path)
        details: dict[str, Any] = {"field": "schema", "at": at or "(root)"}
        if isinstance(exc.validator, str) and exc.validator:
            details["keyword"] = exc.validator
        raise ApiError("request.validation", status=400, details=details) from exc


def schema_errors(value: Any, schema: JsonSchema) -> list[str]:
    """Every way ``value`` fails ``schema`` (JSON Schema 2020-12) as short messages; empty if valid.

    An invalid schema raises ``request.validation``: nothing can be checked against it.
    """
    check_schema(schema)
    validator = Draft202012Validator(schema)
    return sorted(
        f"{'/'.join(str(p) for p in error.absolute_path) or '(root)'}: {error.message}"
        for error in validator.iter_errors(value)
    )


def _answer(response: ChatResponse, mode: str) -> Any:
    """The candidate answer in ``response``, or ``_NO_ANSWER``."""
    if mode == "native":
        text = "".join(p.text for p in response.message.parts if isinstance(p, TextPart))
        try:
            return json.loads(text)
        except ValueError:
            return _NO_ANSWER
    for part in response.message.parts:
        if isinstance(part, ToolCallPart) and part.name == STRUCTURED_TOOL_NAME:
            return part.arguments
    return _NO_ANSWER


def _repair_messages(response: ChatResponse, mode: str, problems: list[str]) -> list[Message]:
    feedback = "The answer did not match the required JSON schema: " + "; ".join(problems)
    calls = [p for p in response.message.parts if isinstance(p, ToolCallPart)]
    if mode == "tool" and calls:
        return [
            response.message,
            Message(
                role="tool",
                parts=[
                    ToolResultPart(tool_call_id=c.id, content=feedback, is_error=True)
                    for c in calls
                ],
            ),
        ]
    return [
        response.message,
        Message(role="user", parts=[TextPart(text=feedback + ". Answer again.")]),
    ]


def structured_request(req: ChatRequest, schema: JsonSchema, *, native: bool) -> ChatRequest:
    """The first request of a structured call: the schema natively, or as one forced tool."""
    if native:
        return req.model_copy(update={"response_schema": schema})
    tool = ToolSpec(name=STRUCTURED_TOOL_NAME, description="Give the answer.", parameters=schema)
    return req.model_copy(
        update={
            "tools": [*req.tools, tool],
            "tool_choice": ForceTool(name=STRUCTURED_TOOL_NAME),
            "response_schema": None,
        }
    )


async def run_structured(
    chat: Callable[[ChatRequest], Awaitable[ChatResponse]],
    req: ChatRequest,
    schema: JsonSchema,
    *,
    native: bool,
) -> StructuredResponse:
    """One structured call through ``chat``: at most two calls, the second a repair turn."""
    mode: Literal["native", "tool"] = "native" if native else "tool"
    check_schema(schema)  # refuse an invalid schema before any call
    request = structured_request(req, schema, native=native)
    responses: list[ChatResponse] = []
    for _ in range(2):
        response = await chat(request)
        responses.append(response)
        value = _answer(response, mode)
        problems = ["no answer was given"] if value is _NO_ANSWER else schema_errors(value, schema)
        if not problems:
            return StructuredResponse(value=value, mode=mode, responses=responses)
        request = request.model_copy(
            update={"messages": [*request.messages, *_repair_messages(response, mode, problems)]}
        )
    raise ApiError("llm.structured_output_invalid", status=502)
