# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""The CEL implementation underneath: environment, compile, evaluate, and error mapping.

Only this module and ``worker.py`` touch ``cel_expr_python``. Evaluation runs in the worker
processes (``worker.py``); the calling process compiles only, to report syntax problems.

Comprehensions over a map are refused (oaf-kernel#34 condition 4): the implementation iterates a
map in an order that changes between processes, so ``m.map(k, k)`` would give a different list on
a retry. A receiver that is a map literal is refused when the expression is parsed. Every other
receiver of ``all``, ``exists``, ``exists_one``, ``map`` and ``filter`` is wrapped, before
compiling, in a guard that fails the evaluation if the value is a map, so the refusal holds for
item data too. The guard is plain CEL (``cel.bind`` and a map lookup that cannot succeed), so it
costs no conversion of the receiver.
"""

from __future__ import annotations

import re
from collections.abc import Callable, Iterator
from dataclasses import dataclass, field
from functools import lru_cache
from typing import Any

from oaf_kernel.expressions import functions, numbers
from oaf_kernel.expressions.bounds import (
    COST_BOUND,
    MEMORY_BOUND,
    check_built,
    limit_exceeded,
    problem,
)
from oaf_kernel.expressions.lexer import Token, matching, receiver_start, tokenize
from oaf_kernel.expressions.models import Bounds, ExpressionError, TextRange, Value
from oaf_kernel.expressions.render import Part, render_value

VARIABLES = ("item", "items", "node", "run", "vars")
MACROS = frozenset({"all", "exists", "exists_one", "existsOne", "map", "filter"})
RESERVED = "__oaf"
_GUARD_KEY = "__oaf_map_range_"

_POS = re.compile(r"<input>:(\d+):(\d+):")
_UNDECLARED = re.compile(r"undeclared reference to '([^']*)'")
_MISSING_KEY = re.compile(r'Key not found in map : "((?:[^"\\]|\\.)*)"')
_NO_VALUE = re.compile(r'No value with name "([^"]*)"')


def _cel() -> Any:
    from cel_expr_python import cel

    return cel


@lru_cache(maxsize=1)
def environment() -> Any:
    """The one environment of this process: every variable is dynamic, as item data is."""
    from cel_expr_python.ext import ext_bindings, ext_optional

    cel = _cel()
    library = cel.CelExtension(
        "oaf_expressions",
        numbers.mixed_declarations(cel) + functions.declarations(cel),
    )
    return cel.NewEnv(
        variables={n: cel.Type.DYN for n in VARIABLES},
        extensions=[ext_optional.ExtOptional(), ext_bindings.ExtBindings(), library],
    )


def typed_environment(variables: dict[str, Any]) -> Any:
    """An environment for ``check`` with some field paths declared at their JSON types."""
    from cel_expr_python.ext import ext_bindings, ext_optional

    cel = _cel()
    library = cel.CelExtension(
        "oaf_expressions",
        numbers.mixed_declarations(cel) + functions.declarations(cel),
    )
    decl = {n: cel.Type.DYN for n in VARIABLES}
    decl.update(variables)
    return cel.NewEnv(
        variables=decl,
        extensions=[ext_optional.ExtOptional(), ext_bindings.ExtBindings(), library],
    )


def signatures() -> list[str]:
    return numbers.mixed_signatures() + functions.SIGNATURES


# --------------------------------------------------------------------------------------------
# Positions
# --------------------------------------------------------------------------------------------


def offset_of(text: str, line: int, column: int) -> int:
    lines = text.split("\n")
    line = max(1, min(line, len(lines)))
    base = sum(len(x) + 1 for x in lines[: line - 1])
    return min(len(text), base + max(0, column - 1))


def error_offset(text: str, message: str) -> int | None:
    m = _POS.search(message)
    return offset_of(text, int(m.group(1)), int(m.group(2))) if m else None


# --------------------------------------------------------------------------------------------
# The map-receiver guard
# --------------------------------------------------------------------------------------------


@dataclass
class Prepared:
    """A piece of CEL text as compiled: the guarded text and each guard's receiver span."""

    source: str  # the text as written
    offset: int  # where ``source`` starts in the whole expression text
    text: str  # what is compiled
    receivers: list[TextRange] = field(default_factory=list)  # in ``source`` offsets


def _macro_calls(tokens: list[Token]) -> Iterator[int]:
    """Indexes of the '.' in each ``<receiver>.<macro>(`` of the text."""
    for i in range(len(tokens) - 2):
        t = tokens[i]
        if (
            t.text == "."
            and tokens[i + 1].kind == "ident"
            and tokens[i + 1].text in MACROS
            and tokens[i + 2].text == "("
        ):
            yield i


def prepare(source: str, offset: int = 0, internal: bool = False) -> Prepared:
    """Refuse what parse must refuse and add the map-receiver guards."""
    at = -1 if internal else source.find(RESERVED)
    if at >= 0:
        end = at + len(RESERVED)
        raise ExpressionError(
            problem("expression.syntax", TextRange(start=offset + at, end=offset + end)),
            "Names starting with __oaf are reserved.",
        )
    tokens = tokenize(source)
    pairs = matching(tokens)
    inserts: list[tuple[int, int, int, str]] = []  # (position, order, -span, text)
    receivers: list[TextRange] = []
    for dot in _macro_calls(tokens):
        first = receiver_start(tokens, pairs, dot)
        if first is None:
            continue
        start, end = tokens[first].start, tokens[dot].start
        head = tokens[first].text
        whole_group = pairs.get(first) == dot - 1
        if head == "{" and whole_group:
            raise ExpressionError(
                problem(
                    "expression.invalid",
                    TextRange(start=offset + start, end=offset + end),
                    reason="map_comprehension",
                ),
                "all, exists, exists_one, map and filter work on lists, not on maps.",
            )
        if head == "[" and whole_group:
            continue  # a list literal needs no guard
        n = len(receivers)
        receivers.append(TextRange(start=start, end=end))
        var = f"__oaf_r{n}"
        inserts.append((start, 0, -(end - start), f"cel.bind({var}, "))
        inserts.append(
            (
                end,
                1,
                0,
                f', type({var}) == map ? dyn({{"": 0}}["{_GUARD_KEY}{n}"]) : dyn({var}))',
            )
        )
    if not inserts:
        return Prepared(source, offset, source, receivers)
    # Closing text goes before opening text at one position: a guard ending where another begins
    # cannot happen (a receiver never starts at a '.'), but a stable order keeps this obvious.
    inserts.sort(key=lambda x: (x[0], -x[1], x[2]))
    out: list[str] = []
    last = 0
    for pos, _order, _span, text in inserts:
        out.append(source[last:pos])
        out.append(text)
        last = pos
    out.append(source[last:])
    return Prepared(source, offset, "".join(out), receivers)


# --------------------------------------------------------------------------------------------
# Compile
# --------------------------------------------------------------------------------------------


def _compile_error(source: str, offset: int, message: str) -> ExpressionError:
    if "recursion limit" in message:
        return limit_exceeded("max_depth")
    at = error_offset(source, message)
    pos = (
        None if at is None else TextRange(start=offset + at, end=offset + min(len(source), at + 1))
    )
    undeclared = _UNDECLARED.search(message)
    if undeclared:
        name = undeclared.group(1)
        head = name.split(".")[0]
        at_name = re.search(rf"(?<![\w.]){re.escape(head)}\b", source)
        if at_name:  # the implementation marks the last '.', the builder wrote the name
            start = at_name.start()
            pos = TextRange(start=offset + start, end=offset + start + len(name))
        return ExpressionError(
            problem("expression.syntax", pos, name=name),
            f"Unknown name '{undeclared.group(1)}'. Only item, items, node, run and vars exist.",
        )
    if "no matching overload" in message:
        overload = re.search(r"no matching overload for [^\n]*", message)
        return ExpressionError(
            problem(
                "expression.type_mismatch",
                pos,
                detail=overload.group(0)[:200] if overload else "",
            ),
            "The expression combines values of types that don't fit together.",
        )
    return ExpressionError(
        problem("expression.syntax", pos), "The expression has a mistake at the marked position."
    )


def compile_source(
    source: str, offset: int = 0, env: Any = None, internal: bool = False
) -> tuple[Prepared, Any]:
    """Compile one piece of CEL text; raise ExpressionError with the position as written.

    ``internal`` is for ``check``'s own rewritten text, which uses reserved names.
    """
    env = env if env is not None else environment()
    prepared = prepare(source, offset, internal)
    try:
        return prepared, env.compile(prepared.text)
    except Exception as guarded_exc:  # the implementation raises a bare RuntimeError
        message = str(guarded_exc)
    if prepared.text != source:
        try:
            env.compile(source)
        except Exception as exc:  # the mistake is in the text as written
            raise _compile_error(source, offset, str(exc)) from None
    raise _compile_error(prepared.text if prepared.text == source else source, offset, message)


@lru_cache(maxsize=512)
def compiled(source: str, offset: int) -> tuple[Prepared, Any]:
    return compile_source(source, offset)


# --------------------------------------------------------------------------------------------
# Evaluate (inside a worker)
# --------------------------------------------------------------------------------------------


def _eval_error(message: str, prepared: Prepared, item_index: int) -> ExpressionError:
    if "Iteration budget exceeded" in message:
        return limit_exceeded(COST_BOUND)
    if "bad_alloc" in message or "RESOURCE_EXHAUSTED" in message:
        return limit_exceeded(MEMORY_BOUND)  # the worker's memory allowance (worker.py)
    if functions.BOUND_MARK in message:
        bound = message.split(functions.BOUND_MARK, 1)[1].split()[0].strip("]")
        return limit_exceeded(bound)
    key = _MISSING_KEY.search(message)
    if key and key.group(1).startswith(_GUARD_KEY):
        n = int(key.group(1)[len(_GUARD_KEY) :])
        r = prepared.receivers[n]
        return ExpressionError(
            problem(
                "expression.invalid",
                TextRange(start=prepared.offset + r.start, end=prepared.offset + r.end),
                reason="map_comprehension",
            ),
            "all, exists, exists_one, map and filter work on lists, not on maps.",
        )
    if key:
        name = key.group(1)
        return ExpressionError(
            problem("expression.field_missing", None, field=name, item_index=item_index),
            f'field "{name}" not found in item {item_index}',
        )
    unbound = _NO_VALUE.search(message)
    if unbound:
        name = unbound.group(1)
        return ExpressionError(
            problem("expression.field_missing", None, field=name, item_index=item_index),
            f'"{name}" is not available here.',
        )
    if re.search(r"regular expression|\bregex|\bRE2\b", message, re.IGNORECASE):
        return ExpressionError(
            problem("expression.syntax", None, reason="regex_invalid"),
            "The regular expression is not valid (RE2 syntax, no back-references or look-arounds).",
        )
    if "No matching overloads" in message or "no matching overload" in message:
        return ExpressionError(
            problem("expression.type_mismatch", None),
            "The expression combines values of types that don't fit together.",
        )
    detail = message.split("\n", 1)[0][:200]
    return ExpressionError(
        problem("expression.type_mismatch", None, reason="evaluation", detail=detail),
        f"The expression could not be evaluated: {detail}",
    )


def _result(v: Any, prepared: Prepared, item_index: int) -> Value:
    name = v.type().name()
    if name == "ERROR":
        raise _eval_error(str(v.value()), prepared, item_index)
    if name.startswith("optional"):
        inner = v.value()
        has_value = getattr(inner, "has_value", None)
        if callable(has_value) and not has_value():
            return None
        return numbers.from_plain(getattr(inner, "value", lambda: inner)())
    return numbers.from_plain(v.plain_value())


def evaluate_piece(
    source: str, offset: int, activation: Any, bounds: Bounds, item_index: int
) -> Value:
    prepared, program = compiled(source, offset)
    try:
        v = program.eval(activation)
    except Exception as exc:
        raise _eval_error(str(exc), prepared, item_index) from None
    value = _result(v, prepared, item_index)
    check_built(value, bounds)
    return value


def evaluate_parts(parts: list[Part], activation: Any, bounds: Bounds, item_index: int) -> Value:
    """A whole expression (one hole-less part) keeps its type; a holed text renders to text."""
    functions.set_bounds(bounds)
    if len(parts) == 1 and parts[0].kind == "cel":
        p = parts[0]
        return evaluate_piece(p.text, p.start, activation, bounds, item_index)
    out: list[str] = []
    size = 0
    for p in parts:
        piece = (
            p.text
            if p.kind == "text"
            else render_value(evaluate_piece(p.text, p.start, activation, bounds, item_index))
        )
        size += len(piece)
        if size > bounds.max_string_bytes // 4:
            check_built("".join(out) + piece, bounds)
        out.append(piece)
    text = "".join(out)
    check_built(text, bounds)
    return text


def activation_for(data: dict[str, Any]) -> Any:
    return environment().Activation(data=data)


Loader = Callable[[dict[str, Any]], Any]
