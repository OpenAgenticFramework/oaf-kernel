# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""Text holes (ADR 0003 points 1 and 5).

A mapping value containing ``{{`` is a text with holes; each hole holds a CEL expression and its
value is turned into text: strings as they are, numbers in plain notation with an integral double
shown without ``.0``, ``true``/``false``, ``null`` as empty text, lists and maps as compact JSON
with sorted keys (map order is not stable across processes, oaf-kernel#34 condition 4).
"""

from __future__ import annotations

import json
import math
from dataclasses import dataclass
from decimal import Decimal
from typing import Any

from oaf_kernel.expressions.bounds import problem
from oaf_kernel.expressions.lexer import is_string_start, skip_string
from oaf_kernel.expressions.models import ExpressionError, TextRange, Value
from oaf_kernel.expressions.numbers import EXACT_INT


@dataclass(frozen=True)
class Part:
    kind: str  # "text" or "hole"
    text: str  # the literal text, or the hole's CEL text (stripped)
    start: int  # offset of ``text`` in the whole value


def is_holed(text: str) -> bool:
    return "{{" in text


def split(text: str) -> list[Part]:
    """The parts of a holed text. An unclosed ``{{`` is a syntax error at its position."""
    parts: list[Part] = []
    i = 0
    while i < len(text):
        start = text.find("{{", i)
        if start < 0:
            parts.append(Part("text", text[i:], i))
            break
        if start > i:
            parts.append(Part("text", text[i:start], i))
        j = _hole_end(text, start + 2)
        if j >= len(text):
            raise ExpressionError(
                problem("expression.syntax", TextRange(start=start, end=len(text))),
                "A {{ is not closed with }}.",
            )
        raw = text[start + 2 : j]
        lead = len(raw) - len(raw.lstrip())
        parts.append(Part("hole", raw.strip(), start + 2 + lead))
        i = j + 2
    return parts


def _hole_end(text: str, j: int) -> int:
    """Index of the ``}}`` closing a hole whose contents start at ``j``: brackets inside the hole
    (``{{ {"a": {"b": 1}} }}``) and string literals do not close it. ``len(text)`` if unclosed."""
    depth = 0
    while j < len(text):
        if is_string_start(text, j):
            j = skip_string(text, j)
            continue
        c = text[j]
        if depth == 0 and text.startswith("}}", j):
            return j
        if c in "([{":
            depth += 1
        elif c in ")]}" and depth > 0:
            depth -= 1
        j += 1
    return len(text)


def format_double(v: float) -> str:
    if math.isnan(v):
        return "NaN"
    if math.isinf(v):
        return "Infinity" if v > 0 else "-Infinity"
    if v.is_integer():
        return str(int(v))
    text = repr(v)
    return format(Decimal(text), "f") if "e" in text or "E" in text else text


def _json_ready(value: Any) -> Any:
    if isinstance(value, float):
        if value.is_integer() and abs(value) <= EXACT_INT:
            return int(value)
        return value
    if isinstance(value, list):
        return [_json_ready(v) for v in value]
    if isinstance(value, dict):
        return {str(k): _json_ready(v) for k, v in value.items()}
    return value


def render_value(value: Value) -> str:
    """One hole's value as text (ADR 0003 point 5)."""
    if isinstance(value, str):
        return value
    if value is None:
        return ""
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, int):
        return str(value)
    if isinstance(value, float):
        return format_double(value)
    return json.dumps(_json_ready(value), separators=(",", ":"), sort_keys=True, ensure_ascii=False)
