# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""The golden set (ADR 0003 point 8): ``load()``, ``outcome(lib, case)`` and ``failures(lib)``.

``adr0003.yaml`` is oaf-kernel#34's set, with its harness codes mapped to the M08 contract codes;
``m08.yaml`` holds the cases added with the library. A case passes when
``outcome(lib, case) == case.expected``.
"""

from __future__ import annotations

import json
import math
from dataclasses import dataclass
from datetime import UTC, datetime
from importlib import resources
from typing import Any

import yaml

from oaf_kernel.expressions.models import ExpressionError, RunScope, Scope, Value

FILES = ("adr0003.yaml", "m08.yaml")
CODES = frozenset(
    {
        "expression.syntax",
        "expression.field_missing",
        "expression.limit_exceeded",
        "expression.type_mismatch",
        "expression.invalid",
    }
)


class OneOf:
    """The bounds a case allows, for a case the two of them race for.

    An expression can be over the iteration budget *and* slower than the wall clock; which one
    reports is then a property of the host, not of the expression, and since the two no longer
    answer to one name (oaf-kernel#251) such a case names both. A case only one bound can reach
    names it alone.
    """

    def __init__(self, names: Any) -> None:
        self.names = tuple(names)

    def __eq__(self, other: object) -> bool:
        if isinstance(other, OneOf):
            return self.names == other.names
        return other in self.names

    def __hash__(self) -> int:
        return 0

    def __repr__(self) -> str:
        return " or ".join(self.names)


class Same:
    """A value compared the golden way: an int equals the same float, NaN equals NaN, and a
    boolean equals only a boolean."""

    def __init__(self, value: Any) -> None:
        self.value = value

    def __eq__(self, other: object) -> bool:
        return isinstance(other, Same) and _equal(self.value, other.value)

    def __hash__(self) -> int:
        return 0

    def __repr__(self) -> str:
        return repr(self.value)


def _equal(a: Any, b: Any) -> bool:
    if isinstance(a, bool) or isinstance(b, bool):
        return type(a) is type(b) and a == b
    if isinstance(a, int | float) and isinstance(b, int | float):
        if isinstance(a, float) and isinstance(b, float) and math.isnan(a) and math.isnan(b):
            return True
        return a == b
    if isinstance(a, list) and isinstance(b, list):
        return len(a) == len(b) and all(_equal(x, y) for x, y in zip(a, b, strict=True))
    if isinstance(a, dict) and isinstance(b, dict):
        return a.keys() == b.keys() and all(_equal(a[k], b[k]) for k in a)
    return bool(a == b)


@dataclass(frozen=True)
class GoldenCase:
    name: str
    tag: str
    text: str
    scope: Scope
    item_index: int
    expected: tuple[Any, ...]
    raw: dict[str, Any]


def _expand(spec: Any) -> Any:
    if isinstance(spec, dict) and "$repeat" in spec:
        return spec["$repeat"] * spec["times"]
    if isinstance(spec, dict) and "$range" in spec:
        return list(range(spec["$range"]))
    if isinstance(spec, dict):
        return {k: _expand(v) for k, v in spec.items()}
    if isinstance(spec, list):
        return [_expand(v) for v in spec]
    return spec


def _text(case: dict[str, Any]) -> str:
    text: Any = case.get("expr", case.get("template"))
    if isinstance(text, dict) and "$quoted" in text:
        times = int(text["times"])
        return '"' + str(text["$quoted"]) * times + '"' + str(text.get("suffix", ""))
    if isinstance(text, dict) and "$nest" in text:
        depth = int(text["$nest"])
        nested = "(" * depth + "1" + ")" * depth
        return "{{ " + nested + " }}" if text.get("hole") else nested
    if isinstance(text, dict) and "$chain" in text:
        return " + ".join([str(text["$chain"])] * int(text["terms"]))
    return str(text)


def _scope(case: dict[str, Any]) -> Scope:
    def get(var: str, default: Any) -> Any:
        key = f"{var}_json"
        return _expand(json.loads(case[key])) if key in case else default

    run = get("run", {"id": "run_1"})
    started = run.get("started_at", "2026-11-18T10:00:00Z")
    return Scope(
        item=get("item", {}),
        items=get("items", None),
        node=get("node", {}),
        run=RunScope(
            id=run.get("id", "run_1"),
            workflow_version=run.get("workflow_version", 1),
            started_at=datetime.fromisoformat(started.replace("Z", "+00:00")).astimezone(UTC),
            trigger=run.get("trigger"),
        ),
        vars=get("vars", {}),
    )


def _expected(case: dict[str, Any]) -> tuple[Any, ...]:
    if "expect_error" in case:
        code = case["expect_error"]
        if code == "any":
            return ("error", "any")
        bound = case.get("bound")
        return (
            "error",
            code,
            OneOf(bound) if isinstance(bound, list) else bound,
            case.get("message"),
        )
    want = case["expect"]
    return ("value", want["type"], Same(want["value"]))


def load() -> list[GoldenCase]:
    cases: list[GoldenCase] = []
    for name in FILES:
        doc = yaml.safe_load(resources.files(__name__).joinpath(name).read_text("utf-8"))
        for c in doc["cases"]:
            cases.append(
                GoldenCase(
                    name=c["id"],
                    tag=c["tag"],
                    text=_text(c),
                    scope=_scope(c),
                    item_index=c.get("index", 0),
                    expected=_expected(c),
                    raw=c,
                )
            )
    return cases


def type_name(value: Value) -> str:
    if value is None:
        return "null"
    if isinstance(value, bool):
        return "bool"
    if isinstance(value, int):
        return "int"
    if isinstance(value, float):
        return "double"
    if isinstance(value, str):
        return "string"
    if isinstance(value, list):
        return "list"
    return "map"


def outcome(lib: Any, case: GoldenCase) -> tuple[Any, ...]:
    """What ``lib`` produces for ``case``, in the shape of ``case.expected``."""
    try:
        value = lib.evaluate(lib.parse(case.text), case.scope, item_index=case.item_index)
    except ExpressionError as err:
        p = err.problem
        if case.expected[0] != "error":
            return ("error", p.code, p.params.get("bound"), str(err))
        if case.expected[:2] == ("error", "any"):
            return ("error", "any") if p.code in CODES else ("error", p.code)
        bound = p.params.get("bound") if case.expected[2] is not None else None
        message = str(err) if case.expected[3] is not None else None
        return ("error", p.code, bound, message)
    return ("value", type_name(value), Same(value))


def failures(lib: Any) -> list[str]:
    """The names of the cases ``lib`` gets wrong, with what it produced; ``[]`` when all pass.

    The M08 suite's ``test_expression_golden_set_passes`` calls this, so any implementation of the
    ``ExpressionLibrary`` Protocol is held to the same set as this library.
    """
    out: list[str] = []
    for case in load():
        got = outcome(lib, case)
        if got != case.expected:
            out.append(f"{case.name}: expected {case.expected!r}, got {got!r}")
    return out
