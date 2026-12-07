# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""``check``: problems found against a scope shape, without evaluating (M08 section 2).

A shape is JSON-schema-like: ``{"type": "object", "properties": {...}}``, ``{"type": "array",
"items": ...}``, or a scalar ``{"type": "string" | "number" | "integer" | "boolean" | "null"}``;
``"type"`` may be a list when items disagree. ``scope_shape_from_items`` builds one from sample
items.

Three kinds of problem: a field path missing from the shape (``expression.field_missing``, with the
path's position and ``available``, the fields the shape has at that level,
OpenAgenticFramework#628), a comprehension whose range the shape says is a map
(``expression.invalid``), and
a type mismatch (``expression.type_mismatch``) found by compiling with each known scalar field path
declared at its JSON type, or a field read straight off ``node.<step>``, which is the list of that
step's output items (``reason = "node_output_is_list"``, with ``at``, ``field`` and ``type``).
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any

from oaf_kernel.expressions import engine
from oaf_kernel.expressions.bounds import problem
from oaf_kernel.expressions.lexer import Token, matching, receiver_start, tokenize
from oaf_kernel.expressions.models import ExpressionError, Problem, ScopeShape, TextRange
from oaf_kernel.expressions.numbers import EXACT_INT

_SCALARS = {"string", "number", "integer", "boolean", "null"}


def _type_of(value: Any) -> str:
    if value is None:
        return "null"
    if isinstance(value, bool):
        return "boolean"
    if isinstance(value, int):
        return "integer" if abs(value) > EXACT_INT else "number"
    if isinstance(value, float):
        return "number"
    if isinstance(value, str):
        return "string"
    if isinstance(value, list):
        return "array"
    return "object"


def _merge(a: dict[str, Any] | None, b: dict[str, Any]) -> dict[str, Any]:
    if a is None:
        return b
    ta = a["type"] if isinstance(a["type"], list) else [a["type"]]
    tb = b["type"] if isinstance(b["type"], list) else [b["type"]]
    types = sorted(set(ta) | set(tb))
    out: dict[str, Any] = {"type": types[0] if len(types) == 1 else types}
    if "properties" in a or "properties" in b:
        props = dict(a.get("properties", {}))
        for k, v in b.get("properties", {}).items():
            props[k] = _merge(props.get(k), v)
        out["properties"] = props
    if "items" in a or "items" in b:
        if "items" in a and "items" in b:
            out["items"] = _merge(a["items"], b["items"])
        else:
            out["items"] = a.get("items", b.get("items"))
    return out


def shape_of(value: Any) -> dict[str, Any]:
    t = _type_of(value)
    if t == "object":
        return {"type": "object", "properties": {k: shape_of(v) for k, v in value.items()}}
    if t == "array":
        shape: dict[str, Any] = {"type": "array"}
        merged: dict[str, Any] | None = None
        for v in value:
            merged = _merge(merged, shape_of(v))
        if merged is not None:
            shape["items"] = merged
        return shape
    return {"type": t}


def scope_shape_from_items(items: list[dict[str, Any]]) -> ScopeShape:
    """The shape of a list of sample items: every field any item has, with its JSON type(s)."""
    merged: dict[str, Any] | None = None
    for item in items:
        merged = _merge(merged, shape_of(item))
    return ScopeShape(item=merged or {"type": "object", "properties": {}})


def _types(shape: dict[str, Any]) -> set[str]:
    t = shape.get("type")
    return set(t) if isinstance(t, list) else {t} if isinstance(t, str) else set()


@dataclass
class _Path:
    root: int  # token index of the variable
    end: int  # token index of the last token of the path
    shape: dict[str, Any] | None  # the shape the path resolves to, if known
    missing: str | None = None  # the field the shape lacks
    available: tuple[str, ...] = ()  # the fields the shape has where ``missing`` was looked for
    #: A field read straight off ``node.<step>``, which is a list of items (``node.feed.title``).
    list_field: str | None = None
    list_node: str | None = None  # the step whose output ``list_field`` was read from


def _field_after(tokens: list[Token], j: int) -> tuple[str, int] | None:
    """The field selected right after token ``j``: ``.name`` or ``["name"]`` (not a call)."""
    if j + 2 < len(tokens) and tokens[j + 1].text == "." and tokens[j + 2].kind == "ident":
        if j + 3 < len(tokens) and tokens[j + 3].text == "(":
            return None  # a method call, not a field
        return tokens[j + 2].text, j + 2
    if (
        j + 3 < len(tokens)
        and tokens[j + 1].text == "["
        and tokens[j + 2].kind == "string"
        and tokens[j + 3].text == "]"
    ):
        literal = tokens[j + 2].text
        if literal[:1] in "'\"" and len(literal) >= 2 and "\\" not in literal:
            return literal[1:-1], j + 3
    return None


def _index_after(tokens: list[Token], j: int) -> int | None:
    if (
        j + 3 < len(tokens)
        and tokens[j + 1].text == "["
        and tokens[j + 2].kind == "number"
        and tokens[j + 3].text == "]"
    ):
        return j + 3
    return None


def _walk(tokens: list[Token], i: int, shape: dict[str, Any] | None) -> _Path:
    j = i
    while shape is not None:
        types = _types(shape)
        if types == {"object"}:
            nxt = _field_after(tokens, j)
            if nxt is None:
                break
            name, j2 = nxt
            props = shape.get("properties")
            if props is None:
                return _Path(i, j2, None)
            if name not in props:
                return _Path(i, j2, None, missing=name, available=tuple(sorted(props)))
            shape, j = props[name], j2
        elif types == {"array"}:
            k = _index_after(tokens, j)
            if k is None:
                break
            shape, j = shape.get("items"), k
        else:
            break
    return _Path(i, j, shape)


def _paths(tokens: list[Token], shape: ScopeShape) -> list[_Path]:
    out: list[_Path] = []
    for i, tok in enumerate(tokens):
        if tok.kind != "ident" or _selected(tokens, i):
            continue
        if tok.text == "item" and shape.item is not None:
            out.append(_walk(tokens, i, shape.item))
        elif tok.text == "vars":
            vars_shape = {"type": "object", "properties": shape.vars}
            out.append(_walk(tokens, i, vars_shape))
        elif tok.text == "node":
            nxt = _field_after(tokens, i)
            if nxt is None:
                continue
            name, j = nxt
            if name not in shape.node:
                out.append(_Path(i, j, None, missing=name, available=tuple(sorted(shape.node))))
                continue
            k = _index_after(tokens, j)
            if k is not None:
                out.append(_walk(tokens, k, shape.node[name]))
                continue
            # ``node.<step>`` is the list of that step's output items (M09 builds it so), so a
            # field read before an index fails every run (OpenAgenticFramework#628).
            selected = _field_after(tokens, j)
            if selected is not None:
                out.append(_Path(i, selected[1], None, list_field=selected[0], list_node=name))
    return out


def _selected(tokens: list[Token], i: int) -> bool:
    """True when ``tokens[i]`` is a field name after ``.`` or ``.?``, not a variable."""
    if i > 0 and tokens[i - 1].text == ".":
        return True
    return i > 1 and tokens[i - 1].text == "?" and tokens[i - 2].text == "."


def _inside_has(tokens: list[Token], pairs: dict[int, int], path: _Path) -> bool:
    """``has(<path>)``: a presence test, so the last field may be missing."""
    r = path.root
    return (
        r >= 2
        and tokens[r - 1].text == "("
        and tokens[r - 2].text == "has"
        and pairs.get(r - 1) == path.end + 1
    )


_NUMERIC_COMPARISON = re.compile(
    r"'_(?:<|<=|>|>=|==|!=)_' applied to '\((?:int|uint|double), (?:int|uint|double)\)'"
)


def _numeric_comparison(err: ExpressionError) -> bool:
    """The runtime compares an int with a double; the type checker does not know that."""
    return bool(_NUMERIC_COMPARISON.search(err.problem.params.get("detail", "")))


_CEL_TYPES = {"string": "STRING", "number": "DOUBLE", "integer": "INT", "boolean": "BOOL"}


#: At most this many field names in a ``field_missing`` problem's ``available``
#: (OpenAgenticFramework#628).
MAX_AVAILABLE = 50


def _available(names: tuple[str, ...]) -> dict[str, Any]:
    """``available`` (the fields that exist where the path stopped, sorted, at most 50) and, beyond
    that, ``available_truncated``: the check names what is there, as the run-time error does."""
    out: dict[str, Any] = {"available": list(names[:MAX_AVAILABLE])}
    if len(names) > MAX_AVAILABLE:
        out["available_truncated"] = True
    return out


def _piece_problems(source: str, offset: int, shape: ScopeShape) -> list[Problem]:
    tokens = tokenize(source)
    pairs = matching(tokens)
    problems: list[Problem] = []
    paths = _paths(tokens, shape)
    for p in paths:
        if p.list_field is not None:
            start, end = tokens[p.root].start, tokens[p.end].end
            problems.append(
                problem(
                    "expression.type_mismatch",
                    TextRange(start=offset + start, end=offset + end),
                    reason="node_output_is_list",
                    at=f"node.{p.list_node}",
                    field=p.list_field,
                    type="list",
                )
            )
            continue
        if p.missing is None or _inside_has(tokens, pairs, p):
            continue
        start, end = tokens[p.root].start, tokens[p.end].end
        problems.append(
            problem(
                "expression.field_missing",
                TextRange(start=offset + start, end=offset + end),
                field=p.missing,
                **_available(p.available),
            )
        )
    by_end = {(p.root, p.end): p for p in paths if p.missing is None}
    for dot in engine._macro_calls(tokens):
        first = receiver_start(tokens, pairs, dot)
        recv = by_end.get((first, dot - 1)) if first is not None else None
        if recv is not None and recv.shape is not None and _types(recv.shape) == {"object"}:
            start, end = tokens[recv.root].start, tokens[recv.end].end
            problems.append(
                problem(
                    "expression.invalid",
                    TextRange(start=offset + start, end=offset + end),
                    reason="map_comprehension",
                )
            )
    if problems:
        return problems
    return _type_problems(source, offset, tokens, pairs, paths)


def _type_problems(
    source: str, offset: int, tokens: list[Token], pairs: dict[int, int], paths: list[_Path]
) -> list[Problem]:
    from cel_expr_python import cel

    # Replace each scalar path with a variable declared at its type, then let the type checker
    # find what does not fit. Offsets map back so the position is the one the builder wrote.
    variables: dict[str, Any] = {}
    out: list[str] = []
    segments: list[tuple[int, int]] = []  # (offset in new text, offset in source)
    last = 0
    for p in sorted(paths, key=lambda x: x.root):
        if p.shape is None or _inside_has(tokens, pairs, p):
            continue
        types = _types(p.shape)
        if len(types) != 1 or next(iter(types)) not in _CEL_TYPES:
            continue
        start, end = tokens[p.root].start, tokens[p.end].end
        if start < last:
            continue
        name = f"__oaf_v{len(variables)}"
        variables[name] = getattr(cel.Type, _CEL_TYPES[next(iter(types))])
        segments.append((sum(len(x) for x in out), last))
        out.append(source[last:start])
        segments.append((sum(len(x) for x in out), start))
        out.append(name)
        last = end
    if not variables:
        return []
    segments.append((sum(len(x) for x in out), last))
    out.append(source[last:])
    text = "".join(out)
    try:
        engine.compile_source(text, 0, engine.typed_environment(variables), internal=True)
    except ExpressionError as err:
        if err.problem.code != "expression.type_mismatch":
            return []
        if _numeric_comparison(err):
            return []
        pos = err.problem.position
        if pos is None:
            return [err.problem]
        mapped = pos.start
        for new_at, src_at in segments:
            if new_at <= pos.start:
                mapped = src_at + (pos.start - new_at)
        mapped = min(mapped, len(source))
        return [
            problem(
                "expression.type_mismatch",
                TextRange(start=offset + mapped, end=offset + min(len(source), mapped + 1)),
            )
        ]
    return []
