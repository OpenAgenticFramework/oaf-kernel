# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""A tool's input schema as a function-calling protocol will accept it (OpenAgenticFramework#340).

A tool's ``input_schema`` comes from its extension manifest and is only ever checked as JSON
Schema, so a top-level ``oneOf`` -- *give exactly one of url and path* -- is a legal thing for a
manifest to say. **Two of the four protocols refuse it.** OpenAI's function-calling API answers
400 with

    Invalid schema for function 'http_get': schema must have type 'object' and not have
    'oneOf'/'anyOf'/'allOf'/'enum'/'const'/'not' at the top level.

and Gemini's function declarations are stricter still. That refusal lands on the **model call**,
before the agent's loop starts, so an agent that pins such a tool cannot run at all on those
providers -- and the failure says nothing about which provider would have worked.

So the adapter that owns a protocol with the restriction normalises what it sends: the top-level
combinator comes out of the schema, and **what it said goes into the description in words**, where
the model still reads it. Nothing is silently dropped.

**This is a hint, not a validator, and the distinction is the whole safety argument.** The real
rule is enforced where the tool runs -- the HTTP tool refuses url-and-path together with
``tool.input_invalid`` whether or not the model was ever shown a ``oneOf`` -- so a merged schema
that would admit a combination neither branch admits costs nothing: the call is still refused, by
the code that has always refused it. What the normalisation buys is that the model is *told*, in
the one place a function-calling protocol lets us tell it.

Three built-in tools carry one today (``http.get``, ``http.request``, ``github.find_by_marker``),
and this runs on every tool from every extension, so a fourth needs no change here.
"""

import json
from typing import Any

from oaf_kernel.providers.types import JsonSchema, ToolSpec

#: The keywords OpenAI names in its refusal, in the order it names them. A protocol that refuses
#: these at the top level gets a schema this module has flattened.
TOP_LEVEL_UNSUPPORTED: tuple[str, ...] = ("oneOf", "anyOf", "allOf", "enum", "const", "not")

#: ``oneOf``/``anyOf``/``allOf`` and the English for what each one asks of the caller.
_QUANTIFIER: dict[str, str] = {
    "oneOf": "exactly one",
    "anyOf": "at least one",
    "allOf": "all",
}

#: Keys a branch can contribute to the flattened schema. Only these: a branch's own nested
#: combinator stays inside the branch and is never lifted, so flattening cannot reintroduce a
#: top-level keyword.
_ADOPTED: tuple[str, ...] = ("type", "additionalProperties")

#: The keys a branch may hold and still be describable as a list of field names.
_PLAIN: frozenset[str] = frozenset({"type", "properties", "required", "additionalProperties"})


def _compact(value: Any) -> str:
    """``value`` as one line of JSON, for a rule no sentence can carry."""
    return json.dumps(value, sort_keys=True, separators=(", ", ": "), ensure_ascii=False)


def _field_group(branch: Any) -> str | None:
    """``branch`` as the field names it asks for, or ``None`` if it says more than that.

    The ``set(branch) <= _PLAIN`` guard is what keeps this honest. A branch is rendered as field
    names only when field names are the whole of it; one that also carries, say, a
    ``minProperties`` would be summarised as its names and have that constraint quietly lost, so it
    falls through to the JSON of the branch instead. A longer description beats a silent drop.
    """
    if not isinstance(branch, dict) or not set(branch) <= _PLAIN:
        return None
    required = branch.get("required")
    if isinstance(required, list) and required and all(isinstance(name, str) for name in required):
        return ", ".join(required)
    properties = branch.get("properties")
    if isinstance(properties, dict) and properties:
        return ", ".join(str(name) for name in properties)
    return None


def _agreed(branches: list[Any], key: str) -> tuple[bool, Any]:
    """``(True, value)`` when every branch that sets ``key`` sets it to the same value."""
    values = [b[key] for b in branches if isinstance(b, dict) and key in b]
    if not values:
        return False, None
    first = values[0]
    return all(v == first for v in values[1:]), first


def _merge_branches(out: JsonSchema, branches: list[Any]) -> None:
    """Add the branches' field names (and an agreed ``type``) to ``out`` so the model sees them."""
    merged: dict[str, Any] = dict(out.get("properties") or {})
    for branch in branches:
        properties = branch.get("properties") if isinstance(branch, dict) else None
        if isinstance(properties, dict):
            for name, sub in properties.items():
                merged.setdefault(name, sub)
    if merged:
        out["properties"] = merged
    for key in _ADOPTED:
        if key not in out:
            agreed, value = _agreed(branches, key)
            if agreed:
                out[key] = value


def _required_names(branch: Any) -> list[str] | None:
    names = branch.get("required") if isinstance(branch, dict) else None
    if not isinstance(names, list):
        return None
    return [n for n in names if isinstance(n, str)]


def _add_required(out: JsonSchema, names: list[str]) -> None:
    """Append ``names`` to ``out``'s ``required``, keeping order and dropping repeats."""
    required: list[str] = list(out.get("required") or [])
    required.extend(n for n in names if n not in required)
    if required:
        out["required"] = required


def _combinator(out: JsonSchema, keyword: str, value: Any) -> str:
    """Fold ``oneOf``/``anyOf``/``allOf`` into ``out``; the sentence that replaces it."""
    if not isinstance(value, list) or not value:
        return f"The input must match this rule: {keyword}: {_compact(value)}."
    _merge_branches(out, value)
    branch_required = [_required_names(b) for b in value]
    if keyword == "allOf":
        # A conjunction: every branch's ``required`` really is required, so say so in the schema as
        # well as in words.
        _add_required(out, [n for names in branch_required if names for n in names])
    elif all(names is not None for names in branch_required):
        # The branches are alternatives, so a branch's own ``required`` must not become the
        # schema's. A field **every** branch requires is a different matter: whichever branch the
        # caller satisfies, that field is there, so it is required outright and the model is better
        # told. ``github.find_by_marker``'s ``repository`` is the real case. An empty intersection
        # -- url-xor-path -- changes nothing.
        shared = [
            n for n in (branch_required[0] or []) if all(n in (o or []) for o in branch_required)
        ]
        _add_required(out, shared)
    groups = [_field_group(b) or _compact(b) for b in value]
    return f"Give the fields of {_QUANTIFIER[keyword]} of these groups: " + "; ".join(groups) + "."


def _restriction(keyword: str, value: Any) -> str:
    """The sentence for ``not``, ``enum`` or ``const``."""
    if keyword == "not":
        names = value.get("required") if isinstance(value, dict) else None
        if (
            isinstance(names, list)
            and len(names) > 1
            and all(isinstance(n, str) for n in names)
            and set(value) == {"required"}
        ):
            return "Never give these fields together: " + ", ".join(names) + "."
        return f"The input must not match this rule: {_compact(value)}."
    if keyword == "enum":
        if isinstance(value, list) and value:
            return "The whole input must be one of: " + "; ".join(_compact(v) for v in value) + "."
        return f"The input must match this rule: enum: {_compact(value)}."
    return f"The whole input must be exactly: {_compact(value)}."


def flatten_tool_schema(schema: JsonSchema) -> tuple[JsonSchema, list[str]]:
    """``schema`` with no top-level keyword from :data:`TOP_LEVEL_UNSUPPORTED`, and the sentences
    that say what came out.

    The input is never modified. A schema with no top-level combinator comes back as it went in,
    with no sentences: a protocol's encoder calls this on every tool and most tools change nothing.
    """
    if not isinstance(schema, dict):  # a manifest is validated elsewhere; take no view here
        return schema, []
    present = [keyword for keyword in TOP_LEVEL_UNSUPPORTED if keyword in schema]
    if not present:
        return dict(schema), []
    out: JsonSchema = {k: v for k, v in schema.items() if k not in TOP_LEVEL_UNSUPPORTED}
    notes: list[str] = []
    for keyword in present:
        value = schema[keyword]
        if keyword in _QUANTIFIER:
            notes.append(_combinator(out, keyword, value))
        else:
            notes.append(_restriction(keyword, value))
    # Both protocols also want an object at the top; a bare ``anyOf`` of object branches has no
    # ``type`` of its own, and ``_merge_branches`` only adopts one the branches agree on.
    out.setdefault("type", "object")
    return out, notes


def tool_parameters(tool: ToolSpec) -> tuple[JsonSchema, str | None]:
    """``(parameters, description)`` for a protocol that refuses a top-level combinator.

    The description is the tool's own, then one paragraph per dropped keyword. A tool with no
    description of its own gets the paragraphs alone, so the constraint reaches the model either
    way.
    """
    parameters, notes = flatten_tool_schema(tool.parameters)
    if not notes:
        return parameters, tool.description
    paragraphs = [tool.description, *notes] if tool.description else notes
    return parameters, "\n\n".join(paragraphs)
