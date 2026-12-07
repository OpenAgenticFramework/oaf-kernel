# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""The input of an agent run (M06 section 2; OpenAgenticFramework#593).

An agent may declare its input with an ``input_schema``. Three callers need the same answers, so
they live here once:

* ``oaf-api``'s ``updateAgentDraft`` and ``publishAgent`` ask :func:`input_schema_problem` whether a
  schema may be stored (M06 *Amendments (2026-11-27, OpenAgenticFramework#593)* point 1);
* ``oaf-orchestrator`` asks :func:`agent_input_errors` at every start of an agent run whether the
  input meets the frozen version's schema (point 3), with section 2's ``message`` rule on top;
* an engine asks :func:`is_empty_agent_input` whether to render :data:`EMPTY_INPUT_TURN` as the user
  turn (point 4);
* ``oaf-orchestrator`` fills the declared defaults into an input with :func:`apply_input_defaults`
  before it checks it (M06 *Amendments (2026-11-28, OpenAgenticFramework#601)*).

**References are local only.** A schema that names another resource (``$id``, anchors, dynamic
references, a ``$ref`` that is not a JSON Pointer fragment) is refused before it is stored, so no
validator here or anywhere else ever resolves anything outside the schema, and validation never
reaches the network. The dialect is always draft 2020-12.
"""

from __future__ import annotations

import copy
import json
from collections.abc import Iterator, Mapping
from dataclasses import dataclass
from itertools import islice
from typing import Any, Final
from urllib.parse import unquote

from jsonschema import Draft202012Validator
from jsonschema.exceptions import SchemaError

#: The only dialect an agent's input schema may name (point 1).
DIALECT: Final = "https://json-schema.org/draft/2020-12/schema"
#: A schema larger than this, as compact JSON, is refused (point 1).
MAX_INPUT_SCHEMA_BYTES: Final = 64 * 1024
#: A schema whose objects and arrays nest deeper than this is refused (``too_deep``), before
#: anything walks it recursively: a 64 KiB schema can nest thousands of levels.
MAX_INPUT_SCHEMA_DEPTH: Final = 32
#: The longest chain of ``$ref`` and in-place applicators a schema may hold (``_in_place_problem``).
MAX_IN_PLACE_CHAIN: Final = 32
#: How many subschemas one value may be checked against once references are expanded in place
#: (``_in_place_problem``): two references to the next definition at each of 30 steps is 2**30.
MAX_IN_PLACE_EXPANSION: Final = 1000
#: An input whose objects and arrays nest deeper than this is refused before validation.
MAX_INPUT_DEPTH: Final = 64
#: At most this many errors are reported for one refused input (point 3).
MAX_INPUT_ERRORS: Final = 20
#: The user turn of an empty input (point 4). Platform text, never part of the input.
EMPTY_INPUT_TURN: Final = "Run your task."

#: Keywords that name or select another resource, refused anywhere in the schema.
_REFUSED_KEYWORDS: Final = frozenset(
    {"$id", "$anchor", "$dynamicAnchor", "$dynamicRef", "$vocabulary"}
)


@dataclass(frozen=True, slots=True)
class InputError:
    """One reason an input does not meet the schema: a JSON Pointer to the value, and why."""

    path: str
    reason: str

    def as_detail(self) -> dict[str, str]:
        return {"path": self.path, "reason": self.reason}


#: Keywords whose value is one subschema, as draft 2020-12's metaschema checks them. Only these
#: count as schema positions: a keyword 2020-12 ignores (``additionalItems``) is not checked by
#: ``check_schema``, so a reference into it could apply a subtree nothing validated.
_ONE_SCHEMA: Final = frozenset(
    {
        "additionalProperties",
        "contains",
        "else",
        "if",
        "items",
        "not",
        "propertyNames",
        "then",
        "unevaluatedItems",
        "unevaluatedProperties",
    }
)
#: Keywords whose value is a list of subschemas.
_SCHEMA_LIST: Final = frozenset({"allOf", "anyOf", "oneOf", "prefixItems", "items"})
#: Keywords whose value maps names to subschemas (the names themselves are not schemas).
_SCHEMA_MAP: Final = frozenset(
    {"$defs", "definitions", "dependentSchemas", "patternProperties", "properties"}
)
#: Keywords that apply a subschema to the **same** instance, so a cycle through them never ends.
_IN_PLACE_ONE: Final = frozenset({"not", "if", "then", "else"})
_IN_PLACE_LIST: Final = frozenset({"allOf", "anyOf", "oneOf"})


def _walk(node: Any, pointer: str) -> Iterator[tuple[str, Any]]:
    """Every subschema with its JSON Pointer, root first: schema objects and boolean schemas
    (``true`` / ``false`` are schemas in 2020-12). Only schema positions are visited: a property
    *named* ``$id`` or an ``enum`` value holding ``$ref`` is data. Called only on a schema whose
    depth ``_depth`` has bounded, so the recursion is bounded too."""
    if isinstance(node, bool):
        yield pointer, node
        return
    if not isinstance(node, Mapping):
        return
    yield pointer, node
    for key, value in node.items():
        here = f"{pointer}/{_escape(str(key))}"
        if key in _SCHEMA_LIST and isinstance(value, list):
            for index, item in enumerate(value):
                yield from _walk(item, f"{here}/{index}")
        elif key in _ONE_SCHEMA:
            yield from _walk(value, here)
        elif key in _SCHEMA_MAP and isinstance(value, Mapping):
            for name, item in value.items():
                yield from _walk(item, f"{here}/{_escape(str(name))}")


def _depth(node: Any, limit: int = 0) -> int:
    """How deeply objects and arrays nest in ``node``, counted without recursion, so a value
    nested past Python's recursion limit is measured rather than raising. Stops counting once past
    ``limit`` (``MAX_INPUT_SCHEMA_DEPTH`` when 0)."""
    bound = limit or MAX_INPUT_SCHEMA_DEPTH
    deepest = 0
    stack: list[tuple[Any, int]] = [(node, 1)]
    while stack:
        value, level = stack.pop()
        if isinstance(value, Mapping):
            children: Any = value.values()
        elif isinstance(value, list):
            children = value
        else:
            continue
        deepest = max(deepest, level)
        if deepest > bound:
            return deepest
        stack.extend((child, level + 1) for child in children)
    return deepest


def _at(schema: Any, pointer: str) -> Any:
    target: Any = schema
    for raw in pointer.split("/")[1:]:
        token = _unescape(raw)
        target = target[int(token)] if isinstance(target, list) else target[token]
    return target


def _in_place_problem(schema: Mapping[str, Any]) -> str | None:
    """``cyclic_reference`` when some chain of ``$ref`` and in-place applicators (``allOf``,
    ``anyOf``, ``oneOf``, ``not``, ``if``/``then``/``else``, ``dependentSchemas``) comes back to
    where it started without descending into the instance, which the validator would follow for
    ever; ``reference_chain_too_long`` when such a chain, acyclic, is longer than
    ``MAX_IN_PLACE_CHAIN``, which the validator follows by recursion too. ``None`` otherwise.

    The input's own depth bounds every chain that does descend (``MAX_INPUT_DEPTH``), so these two
    are what is left for the validator to recurse on."""

    def edges(pointer: str) -> Iterator[str]:
        node = _at(schema, pointer)
        if not isinstance(node, Mapping):
            return
        ref = node.get("$ref")
        if isinstance(ref, str):
            yield _ref_pointer(ref)
        for key in _IN_PLACE_ONE & node.keys():
            yield f"{pointer}/{key}"
        for key in _IN_PLACE_LIST & node.keys():
            if isinstance(node[key], list):
                yield from (f"{pointer}/{key}/{i}" for i in range(len(node[key])))
        dependent = node.get("dependentSchemas")
        if isinstance(dependent, Mapping):
            # Applied to the same object when its key is present, so a cycle through it is one.
            yield from (f"{pointer}/dependentSchemas/{_escape(str(k))}" for k in dependent)

    # The longest in-place chain from each node, and how many subschemas the validator applies to
    # one value from it once every reference is expanded, filled in post-order.
    longest: dict[str, int] = {}
    expanded: dict[str, int] = {}
    for start, _ in _walk(schema, ""):
        if start in longest:
            continue
        path: set[str] = {start}
        stack: list[tuple[str, Iterator[str], int, int]] = [(start, edges(start), 1, 1)]
        while stack:
            pointer, children, best, size = stack[-1]
            child = next(children, None)
            if child is None:
                stack.pop()
                path.discard(pointer)
                longest[pointer] = best
                expanded[pointer] = size
                if best > MAX_IN_PLACE_CHAIN:
                    return "reference_chain_too_long"
                if size > MAX_IN_PLACE_EXPANSION:
                    return "too_complex"
                if stack:
                    parent, rest, parent_best, parent_size = stack[-1]
                    stack[-1] = (parent, rest, max(parent_best, best + 1), parent_size + size)
            elif child in path:
                return "cyclic_reference"
            elif child in longest:
                stack[-1] = (
                    pointer,
                    children,
                    max(best, longest[child] + 1),
                    size + expanded[child],
                )
            else:
                path.add(child)
                stack.append((child, edges(child), 1, 1))
    return None


def _escape(token: str) -> str:
    return token.replace("~", "~0").replace("/", "~1")


def _unescape(token: str) -> str:
    return token.replace("~1", "/").replace("~0", "~")


def _ref_pointer(ref: str) -> str:
    """The JSON Pointer a fragment-only ``$ref`` names, percent-decoded as a URI fragment is, in
    the escaped form ``_walk`` yields (``#`` is the root, ``""``)."""
    return unquote(ref[1:])


def input_schema_problem(schema: Any) -> str | None:
    """Why ``schema`` may not be stored as an agent's ``input_schema``, or ``None`` when it may.

    ``None`` (no schema) is always admitted. The reason is a short machine-readable word that
    ``oaf-api`` puts in ``request.validation``'s details as ``reason``.
    """
    if schema is None:
        return None
    if not isinstance(schema, Mapping) or schema.get("type") != "object":
        return "not_an_object_schema"
    if _depth(schema) > MAX_INPUT_SCHEMA_DEPTH:
        return "too_deep"
    try:
        size = len(json.dumps(schema, separators=(",", ":"), ensure_ascii=False).encode())
    except (TypeError, ValueError):  # UnicodeEncodeError (a lone surrogate) is a ValueError
        return "not_json"
    if size > MAX_INPUT_SCHEMA_BYTES:
        return "too_large"
    walked = list(_walk(schema, ""))
    positions = {pointer for pointer, _ in walked}
    for pointer, node in walked:
        if not isinstance(node, Mapping):
            continue  # a boolean schema names nothing
        if _REFUSED_KEYWORDS & node.keys():
            return "non_local_reference"
        if "$schema" in node and (pointer != "" or node["$schema"] != DIALECT):
            return "unsupported_dialect"
        if "$ref" in node:
            ref = node["$ref"]
            if not isinstance(ref, str) or not (ref == "#" or ref.startswith("#/")):
                return "non_local_reference"
            # The target must be a schema position this walk checked: a reference into
            # ``default`` or ``enum`` data would apply a subtree nothing here looked at.
            if _ref_pointer(ref) not in positions:
                return "unresolved_reference"
    try:
        Draft202012Validator.check_schema(schema)
    except SchemaError:
        return "invalid_schema"
    in_place = _in_place_problem(schema)
    if in_place is not None:
        return in_place
    return None


def _pointer(path: Any) -> str:
    return "".join(f"/{_escape(str(part))}" for part in path)


def agent_input_errors(
    schema: Mapping[str, Any] | None, agent_input: Mapping[str, Any] | None
) -> list[InputError]:
    """Why ``agent_input`` may not start a run of an agent with ``schema``; empty when it may.

    An omitted input is ``{}``. Section 2's rule holds whatever the schema says: ``message``, when
    present, is a string. With no schema every other input is admitted, the empty one included
    (point 2); with one, the input must meet it (point 3). At most :data:`MAX_INPUT_ERRORS`.

    ``schema`` must already have passed :func:`input_schema_problem`; a schema that did not is the
    caller's fault and raises ``SchemaError`` rather than being reported as the input's.
    """
    value: Mapping[str, Any] = {} if agent_input is None else agent_input
    errors: list[InputError] = []
    if "message" in value and not isinstance(value["message"], str):
        errors.append(InputError(path="/message", reason="must be a string"))
    if schema is not None:
        # A recursive schema admits an input of any depth, and the validator recurses with it: an
        # input nested past the bound is refused before validation, never left to RecursionError.
        if _depth(dict(value), MAX_INPUT_DEPTH) > MAX_INPUT_DEPTH:
            errors.append(InputError(path="", reason="nested too deeply"))
            return errors
        validator = Draft202012Validator(schema)
        # Only as many errors as are reported are ever produced: the validator is lazy, so a large
        # invalid array costs at most this many, then they are ordered by where they are.
        try:
            found = list(islice(validator.iter_errors(dict(value)), MAX_INPUT_ERRORS - len(errors)))
        except RecursionError:
            # Depth of input times depth of references can still outrun the interpreter: the
            # input is refused as one the platform cannot check, never left to crash the start.
            errors.append(InputError(path="", reason="too complex to check"))
            return errors
        for error in sorted(found, key=lambda e: _pointer(e.absolute_path)):
            errors.append(InputError(path=_pointer(error.absolute_path), reason=error.message))
    return errors[:MAX_INPUT_ERRORS]


def apply_input_defaults(
    schema: Mapping[str, Any] | None, agent_input: Mapping[str, Any] | None
) -> dict[str, Any]:
    """``agent_input`` with each absent top-level key that the schema gives a ``default`` filled in
    with a copy of it (M06 *Amendments (2026-11-28, OpenAgenticFramework#601)*).

    An omitted input is ``{}``. A present key is never replaced, whatever its value
    (``None``, ``""`` and ``[]`` included). Only ``schema["properties"]`` at the top level is
    read; a default below it is an annotation and is not applied. With no schema the input comes
    back unchanged. Neither argument is mutated: the result is a new dict, and every filled
    default is a deep copy, so a later change to the run's input never reaches the frozen schema.
    """
    filled: dict[str, Any] = {} if agent_input is None else dict(agent_input)
    if schema is None:
        return filled
    properties = schema.get("properties")
    if not isinstance(properties, Mapping):
        return filled
    for key, subschema in properties.items():
        if key in filled or not isinstance(subschema, Mapping) or "default" not in subschema:
            continue
        filled[key] = copy.deepcopy(subschema["default"])
    return filled


def is_empty_agent_input(agent_input: Mapping[str, Any] | None) -> bool:
    """Whether the engine renders :data:`EMPTY_INPUT_TURN` as the user turn (point 4): no key but
    ``message``, and that one absent, empty or only whitespace."""
    value: Mapping[str, Any] = {} if agent_input is None else agent_input
    if value.keys() - {"message"}:
        return False
    message = value.get("message")
    return message is None or (isinstance(message, str) and not message.strip())
