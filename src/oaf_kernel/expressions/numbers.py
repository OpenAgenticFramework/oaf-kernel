# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""The number rules of ADR 0003 point 4.

(a) JSON numbers enter CEL as doubles, except integers outside +-2^53, which enter as ``int`` so
they stay exact. (b) Mixed int/double ``+ - * / %`` return double. The runtime already compares an
int with a double, and registering ``==`` would shadow equality for every other type, so only the
arithmetic is added (oaf-kernel#34 condition 5). ``%`` is also added for (double, double),
truncating like CEL's int ``%``, because JSON numbers enter as doubles.
"""

from __future__ import annotations

import base64
import math
from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from typing import Any

from oaf_kernel.expressions.models import Value

EXACT_INT = 2**53

MIXED_OPS = ("_+_", "_-_", "_*_", "_/_", "_%_")


def to_cel(value: Any) -> Any:
    """A JSON value as the evaluator's input. Anything that is not JSON is refused."""
    if value is None or isinstance(value, bool | str):
        return value
    if isinstance(value, int):
        return value if abs(value) > EXACT_INT else float(value)
    if isinstance(value, float):
        return value
    if isinstance(value, list):
        return [to_cel(v) for v in value]
    if isinstance(value, dict):
        out: dict[str, Any] = {}
        for k, v in value.items():
            if not isinstance(k, str):
                raise TypeError("a JSON object key must be a string")
            out[k] = to_cel(v)
        return out
    raise TypeError(f"not a JSON value: {type(value).__name__}")


def rfc3339(ts: datetime) -> str:
    if ts.tzinfo is None:
        ts = ts.replace(tzinfo=UTC)
    ts = ts.astimezone(UTC)
    frac = f".{ts.microsecond:06d}".rstrip("0") if ts.microsecond else ""
    return ts.strftime("%Y-%m-%dT%H:%M:%S") + frac + "Z"


def duration_text(d: timedelta) -> str:
    seconds = d.total_seconds()
    return (str(int(seconds)) if seconds.is_integer() else repr(seconds)) + "s"


def key_text(k: Any) -> str:
    if isinstance(k, bool):
        return "true" if k else "false"
    return str(k)


def from_plain(v: Any) -> Value:
    """A result from the evaluator as a JSON value. Maps come back with sorted keys."""
    if v is None or isinstance(v, bool | int | float | str):
        return v
    if isinstance(v, list | tuple):
        return [from_plain(x) for x in v]
    if isinstance(v, dict):
        items = [(key_text(k), from_plain(x)) for k, x in v.items()]
        return dict(sorted(items, key=lambda kv: kv[0]))
    if isinstance(v, bytes | bytearray):
        return base64.b64encode(bytes(v)).decode()
    if isinstance(v, datetime):
        return rfc3339(v)
    if isinstance(v, timedelta):
        return duration_text(v)
    name = getattr(v, "name", None)
    if callable(name):  # a CEL type value, such as type(1.0)
        return str(name())
    return str(v)


def cel_mod(a: float, b: float) -> float:
    """``%`` on doubles, truncating like CEL's int ``%`` (the sign of the dividend)."""
    if b == 0:
        raise ZeroDivisionError("modulus by zero")
    return math.fmod(a, b)


def _div(a: float, b: float) -> float:
    if b != 0:
        return a / b
    if a == 0 or math.isnan(a):
        return math.nan
    return math.copysign(math.inf, a) * math.copysign(1.0, b)


_FNS: dict[str, Callable[[float, float], float]] = {
    "_+_": lambda a, b: a + b,
    "_-_": lambda a, b: a - b,
    "_*_": lambda a, b: a * b,
    "_/_": _div,
    "_%_": cel_mod,
}


def mixed_impl(op: str) -> Callable[[Any, Any], float]:
    fn = _FNS[op]
    return lambda a, b: fn(float(a), float(b))


def mixed_signatures() -> list[str]:
    sigs = []
    for op in MIXED_OPS:
        sigs += [f"{op}(double,int)->double", f"{op}(int,double)->double"]
    sigs.append("_%_(double,double)->double")
    return sigs


def mixed_declarations(cel: Any) -> list[Any]:
    t = cel.Type
    decls = []
    for op in MIXED_OPS:
        impl = mixed_impl(op)
        overloads = [
            cel.Overload(f"oaf{op}double_int", t.DOUBLE, [t.DOUBLE, t.INT], impl=impl),
            cel.Overload(f"oaf{op}int_double", t.DOUBLE, [t.INT, t.DOUBLE], impl=impl),
        ]
        if op == "_%_":
            overloads.append(
                cel.Overload("oaf_%_double_double", t.DOUBLE, [t.DOUBLE, t.DOUBLE], impl=impl)
            )
        decls.append(cel.FunctionDecl(op, overloads))
    return decls
