# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""The bounds of Gaps G3 (P4S-2) and the problems that report them.

Length and nesting are checked on the text before the implementation's parser sees it. The size of
what an expression builds is checked on its result and inside the library's own functions. Cost and
elapsed time are named apart (oaf-kernel#251): the implementation's fixed iteration budget reports
``max_cost``, every overrun of the wall clock reports ``max_wall_ms``. One error code
(``expression.limit_exceeded``) still covers both, so a runaway expression fails the same way on
every attempt; what differs is the bound it names, because a loaded host and an expensive
expression are not the same finding and only one of them is about the expression.
"""

from __future__ import annotations

from typing import Any

from oaf_kernel.expressions.lexer import nesting_depth
from oaf_kernel.expressions.models import (
    Bounds,
    ExpressionError,
    Problem,
    ProblemCode,
    TextRange,
    Value,
)

# The bound reported for the implementation's fixed iteration budget, and for nothing else: a
# reader told "The expression does too much work." must be able to trust that it is about the work
# the expression asked for (oaf-kernel#251).
COST_BOUND = "max_cost"
# The bound reported for every overrun of the wall clock (worker.py): the worker's own timer, a
# caller that read no answer by the deadline, and an answer read past it. The expression is
# innocent in the last two, so the sentence this carries speaks of elapsed time and never of work.
# Which of the three it was belongs in the log, not in the node error, so a slow box does not
# change the error a tenant sees.
WALL_BOUND = "max_wall_ms"
# The bound reported when an evaluation runs out of its memory allowance (worker.py): an
# intermediate string or list too large to build at all.
MEMORY_BOUND = "max_string_bytes"

_PLAIN = {
    "max_length": "The expression is longer than {limit} characters.",
    "max_depth": "The expression nests deeper than {limit} levels.",
    "max_cost": "The expression does too much work.",
    "max_wall_ms": "The expression took longer than {limit} ms.",
    "max_string_bytes": "The expression built a text larger than {limit} bytes.",
    "max_list_elements": "The expression built a list longer than {limit} elements.",
}


def problem(
    code: ProblemCode,
    position: TextRange | None = None,
    **params: Any,
) -> Problem:
    return Problem(code=code, position=position, message_key=code, params=params)


def limit_exceeded(bound: str, bounds: Bounds | None = None) -> ExpressionError:
    limit = getattr(bounds, bound, "") if bounds is not None else ""
    message = _PLAIN.get(bound, "The expression is too large or took too long.")
    return ExpressionError(
        problem("expression.limit_exceeded", None, bound=bound),
        message.format(limit=limit),
    )


def check_text(text: str, bounds: Bounds) -> None:
    """Length and nesting, before any parser runs (ADR 0003 point 9)."""
    if len(text) > bounds.max_length:
        raise limit_exceeded("max_length", bounds)
    if nesting_depth(text) > bounds.max_depth:
        raise limit_exceeded("max_depth", bounds)


def check_built(value: Value, bounds: Bounds) -> None:
    """Every string and list inside a result, against the built-size bounds."""
    stack: list[Any] = [value]
    while stack:
        v = stack.pop()
        if isinstance(v, str):
            if len(v) > bounds.max_string_bytes // 4 and (
                len(v.encode("utf-8")) > bounds.max_string_bytes
            ):
                raise limit_exceeded("max_string_bytes", bounds)
        elif isinstance(v, list):
            if len(v) > bounds.max_list_elements:
                raise limit_exceeded("max_list_elements", bounds)
            stack.extend(v)
        elif isinstance(v, dict):
            stack.extend(v.keys())
            stack.extend(v.values())
