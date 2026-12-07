# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""The function library M08 adds to standard CEL (ADR 0003 point 7).

Text: ``lower``, ``upper``, ``trim`` (as ``s.lower()`` or ``lower(s)``), ``s.split(sep)``,
``list.join(sep)``. Dates: ``date_parse(text, format)`` gives a timestamp, ``date_format(ts,
format)`` gives text, both in UTC. Every function is pure. A date format may use only the
directives below, which mean the same in every locale, so a result never depends on the machine.

``default(x, d)`` is not here: no candidate lets Python register a macro (oaf-kernel#34), so the
mapping panel writes the optional form ``x.?field.orValue(d)``.

Adding a function is an ``oaf-kernel`` release; changing or removing one is a new
``LANGUAGE_VERSION`` (``version.py``), which the signatures below are held to.
"""

from __future__ import annotations

import re
from datetime import UTC, datetime
from typing import Any

from oaf_kernel.expressions.models import DEFAULT_BOUNDS, Bounds

# Set by the worker around each evaluation, so a function refuses to build past the bounds.
_bounds: Bounds = DEFAULT_BOUNDS

BOUND_MARK = "oaf-bound:"

DATE_DIRECTIVES = frozenset("YmdHMSfzjy%")
_DIRECTIVE = re.compile(r"%(.)")

SIGNATURES = [
    "lower(string)->string",
    "string.lower()->string",
    "upper(string)->string",
    "string.upper()->string",
    "trim(string)->string",
    "string.trim()->string",
    "string.split(string)->list(string)",
    "list.join(string)->string",
    "list.join()->string",
    "date_parse(string,string)->timestamp",
    "date_format(timestamp,string)->string",
]


def set_bounds(bounds: Bounds) -> None:
    global _bounds
    _bounds = bounds


class BoundExceeded(ValueError):
    def __init__(self, bound: str) -> None:
        super().__init__(f"{BOUND_MARK}{bound}")


def _text(s: str) -> str:
    if len(s) > _bounds.max_string_bytes // 4 and len(s.encode()) > _bounds.max_string_bytes:
        raise BoundExceeded("max_string_bytes")
    return s


def lower(s: str) -> str:
    return _text(s.lower())


def upper(s: str) -> str:
    return _text(s.upper())


def trim(s: str) -> str:
    return s.strip()


def split(s: str, sep: str) -> list[str]:
    if sep == "":
        raise ValueError("split needs a separator that is not empty")
    if s.count(sep) + 1 > _bounds.max_list_elements:
        raise BoundExceeded("max_list_elements")
    return s.split(sep)


def join(items: Any, sep: str = "") -> str:
    parts = list(items)
    if not all(isinstance(p, str) for p in parts):
        raise TypeError("join needs a list of texts")
    size = sum(len(p) for p in parts) + len(sep) * max(0, len(parts) - 1)
    if size > _bounds.max_string_bytes:
        raise BoundExceeded("max_string_bytes")
    return _text(sep.join(parts))


def _check_format(fmt: str) -> None:
    for d in _DIRECTIVE.findall(fmt):
        if d not in DATE_DIRECTIVES:
            raise ValueError(f"date format directive %{d} is not supported")
    if fmt.endswith("%") and not fmt.endswith("%%"):
        raise ValueError("date format ends with a lone %")


def date_parse(text: str, fmt: str) -> datetime:
    _check_format(fmt)
    parsed = datetime.strptime(text, fmt)
    if parsed.tzinfo is None:
        return parsed.replace(tzinfo=UTC)
    return parsed.astimezone(UTC)


def date_format(ts: datetime, fmt: str) -> str:
    _check_format(fmt)
    if ts.tzinfo is None:
        ts = ts.replace(tzinfo=UTC)
    return _text(ts.astimezone(UTC).strftime(fmt))


def declarations(cel: Any) -> list[Any]:
    t = cel.Type
    s = t.STRING
    ov = cel.Overload

    def text_fn(name: str, impl: Any) -> Any:
        return cel.FunctionDecl(
            name,
            [
                ov(f"oaf_{name}_string", s, [s], impl=impl),
                ov(f"oaf_string_{name}", s, [s], is_member=True, impl=impl),
            ],
        )

    dyn_list = t.List(t.DYN)
    return [
        text_fn("lower", lower),
        text_fn("upper", upper),
        text_fn("trim", trim),
        cel.FunctionDecl(
            "split", [ov("oaf_string_split", t.List(s), [s, s], is_member=True, impl=split)]
        ),
        cel.FunctionDecl(
            "join",
            [
                ov("oaf_list_join_string", s, [dyn_list, s], is_member=True, impl=join),
                ov("oaf_list_join", s, [dyn_list], is_member=True, impl=join),
            ],
        ),
        cel.FunctionDecl(
            "date_parse", [ov("oaf_date_parse", t.TIMESTAMP, [s, s], impl=date_parse)]
        ),
        cel.FunctionDecl(
            "date_format", [ov("oaf_date_format", s, [t.TIMESTAMP, s], impl=date_format)]
        ),
    ]
