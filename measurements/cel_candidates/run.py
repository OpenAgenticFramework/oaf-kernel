# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""The CEL implementation gate of ADR 0003 (oaf-kernel#34, Phase 4 Task 2a).

Measures each candidate CEL implementation, in the order ADR 0003 lists them, against the gate:
the cel-spec simple conformance tests, the golden set (``golden.yaml``), optional field selection,
registering the mixed int/double overloads, a custom macro for ``default(x, d)``, a cost limit, RE2,
evaluation time on a 10 MB item, the wall clock of 20 adversarial expressions, determinism across
processes, and the licence read from the installed licence file.

    uv run python measurements/cel_candidates/run.py --all

``--all`` runs every candidate in its own throwaway environment
(``uv run --isolated --with <pin>``), so nothing here enters ``uv.lock`` and the candidates never
share an interpreter. ``--candidate NAME`` runs one candidate in the current interpreter (it must
already have that candidate installed).

The M8 wrapper rules the golden set needs (the JSON number entry rule, ``{{ }}`` holes and their
text rendering, the missing-field message, the parse-time and result-size bounds, the killable
worker) are implemented once here, the same for every candidate, so the golden set compares the
implementations underneath and nothing else. Task 2 writes the real library; this file is
measurement only.
"""

from __future__ import annotations

import argparse
import base64
import io
import json
import math
import multiprocessing as mp
import os
import platform
import re
import resource
import statistics
import subprocess
import sys
import tarfile
import time
import urllib.request
from collections.abc import Callable, Iterator
from decimal import Decimal
from importlib import metadata
from pathlib import Path
from typing import Any

HERE = Path(__file__).resolve().parent

# The candidates, in ADR 0003's order, each pinned to the version measured.
CANDIDATES: list[tuple[str, str, str]] = [
    ("cel-python", "cel-python==0.5.0", "celpy"),
    ("common-expression-language", "common-expression-language==0.10.0", "cel"),
    ("cel-expr-python", "cel-expr-python==0.1.4", "cel_expr_python"),
]

# The cel-spec commit whose simple conformance tests are run (google/cel-spec, main on 2026-11-13).
CEL_SPEC_COMMIT = "3dd8162270505540492e4198a35717c173e1506a"
CEL_SPEC_URL = f"https://codeload.github.com/google/cel-spec/tar.gz/{CEL_SPEC_COMMIT}"

# The simple-test files that exercise the core language over plain data. The *_ext files and
# macros2 (two-variable comprehensions) test
# optional extension libraries; proto2, proto3, enums, wrappers and dynamic test protobuf messages,
# which no workflow item is; type_deduction tests the checker's output and unknowns partial
# evaluation, neither of which M8 uses.
CONFORMANCE_FILES = [
    "basic",
    "comparisons",
    "conversions",
    "fields",
    "fp_math",
    "integer_math",
    "lists",
    "logic",
    "macros",
    "namespace",
    "optionals",
    "parse",
    "plumbing",
    "string",
    "timestamps",
]
# PASS when at least this share of the applicable tests passes (ruling recorded in RESULTS.md).
CONFORMANCE_PASS_SHARE = 0.90

# ADR 0003 point 9, values from the Phase 4 Global Constraints (Gaps G3).
MAX_LENGTH = 4096
MAX_DEPTH = 32
COST_LIMIT = 100_000
WALL_CLOCK_S = 0.100
MAX_STRING_BYTES = 1 << 20
MAX_LIST = 10_000
EXACT_INT = 2**53

PERF_ITEM_BYTES = 10 * 1024 * 1024
PERF_MAX_RUNS = 50
PERF_BUDGET_S = 60.0
ADVERSARIAL_CAP_S = 2.0
ADVERSARIAL_RLIMIT_AS = 4 * 1024**3
DETERMINISM_PROCESSES = 5


# --------------------------------------------------------------------------------------------
# Tagged values: one representation every candidate's input and output is converted through.
# A tagged value is (tag, payload): null, bool, int, uint, double, string, bytes, list, map,
# timestamp, duration, type, optional.
# --------------------------------------------------------------------------------------------

Tagged = tuple[str, Any]


def from_json(value: Any) -> Tagged:
    """ADR 0003 point 4(a): JSON numbers enter as doubles, integers outside +-2^53 as int."""
    if value is None:
        return ("null", None)
    if isinstance(value, bool):
        return ("bool", value)
    if isinstance(value, int):
        return ("int", value) if abs(value) > EXACT_INT else ("double", float(value))
    if isinstance(value, float):
        return ("double", value)
    if isinstance(value, str):
        return ("string", value)
    if isinstance(value, list):
        return ("list", [from_json(v) for v in value])
    if isinstance(value, dict):
        return ("map", [(("string", k), from_json(v)) for k, v in value.items()])
    raise TypeError(f"not JSON: {type(value).__name__}")


def to_plain(value: Tagged) -> Any:
    """A tagged value as plain JSON-ish data, for comparing against golden expectations."""
    tag, payload = value
    if tag == "list":
        return [to_plain(v) for v in payload]
    if tag == "map":
        return {str(to_plain(k)): to_plain(v) for k, v in payload}
    if tag == "bytes":
        return base64.b64encode(payload).decode()
    if tag in ("timestamp", "duration", "type"):
        return str(payload)
    return payload


def plain_equal(a: Any, b: Any) -> bool:
    if isinstance(a, bool) or isinstance(b, bool):
        return type(a) is type(b) and a == b
    if isinstance(a, int | float) and isinstance(b, int | float):
        if isinstance(a, float) and isinstance(b, float) and math.isnan(a) and math.isnan(b):
            return True
        return a == b
    if isinstance(a, list) and isinstance(b, list):
        return len(a) == len(b) and all(plain_equal(x, y) for x, y in zip(a, b, strict=True))
    if isinstance(a, dict) and isinstance(b, dict):
        return a.keys() == b.keys() and all(plain_equal(a[k], b[k]) for k in a)
    return bool(a == b)


# --------------------------------------------------------------------------------------------
# Candidate adapters. Each turns tagged values into the candidate's inputs and its results back,
# and reports which gate features its public API offers.
# --------------------------------------------------------------------------------------------


class CelError(Exception):
    """An expression that did not produce a value: kind is 'compile' or 'eval'."""

    def __init__(self, kind: str, message: str) -> None:
        super().__init__(message)
        self.kind = kind
        self.message = message


class Unsupported(Exception):
    """A test input the candidate's Python API cannot express (counted as not applicable)."""


MIXED_OPS = ["_+_", "_-_", "_*_", "_/_", "_%_"]
MIXED_CMP = ["_<_", "_<=_", "_>_", "_>=_", "_==_", "_!=_"]


def cel_mod(a: float, b: float) -> float:
    """``%`` on doubles, truncating like CEL's int ``%`` (sign of the dividend)."""
    if b == 0:
        raise ZeroDivisionError("modulus by zero")
    return math.fmod(a, b)


def mixed_impl(op: str) -> Callable[[Any, Any], Any]:
    fns: dict[str, Callable[[float, float], Any]] = {
        "_+_": lambda a, b: a + b,
        "_-_": lambda a, b: a - b,
        "_*_": lambda a, b: a * b,
        "_/_": lambda a, b: a / b if b != 0 else math.copysign(math.inf, a) if a else math.nan,
        "_%_": cel_mod,
        "_<_": lambda a, b: a < b,
        "_<=_": lambda a, b: a <= b,
        "_>_": lambda a, b: a > b,
        "_>=_": lambda a, b: a >= b,
        "_==_": lambda a, b: a == b,
        "_!=_": lambda a, b: a != b,
    }
    fn = fns[op]
    return lambda a, b: fn(float(a), float(b))


Evaluator = Callable[[str, dict[str, Any]], Any]


class Adapter:
    name = ""
    module = ""
    has_uint = True

    def __init__(self) -> None:
        self.mixed = False
        self.optional_enabled = True

    # Gate features of the public API -----------------------------------------------------
    def register_mixed_overloads(self) -> bool:
        """Register double results for mixed int/double + - * / % and comparisons."""
        return False

    def macro_attempts(self) -> list[tuple[str, Callable[[], Evaluator]]]:
        """Each way this package's API might take ``default(x, d)`` as a macro (or, failing that,
        a function that sees the missing field), as (label, build); build returns an evaluator."""
        return []

    def cost_attempts(self, units: int) -> list[tuple[str, Callable[[], Evaluator]]]:
        """Each way this package's API might take a cost or iteration limit, as (label, build)."""
        return []

    # Evaluation ----------------------------------------------------------------------------
    def compile(self, expr: str, names: list[str], disable_check: bool = False) -> Any:
        raise NotImplementedError

    def evaluate(self, program: Any, activation: dict[str, Tagged]) -> Tagged:
        raise NotImplementedError

    def convert(self, activation: dict[str, Tagged]) -> Any:
        """Activation conversion alone, for the timing split."""
        raise NotImplementedError

    def evaluate_converted(self, program: Any, converted: Any) -> Tagged:
        raise NotImplementedError

    def missing_field(self, message: str) -> str | None:
        """The field name if this error says a map key was missing."""
        return None

    def budget_exceeded(self, message: str) -> bool:
        """True if this error is the implementation's own cost or iteration limit."""
        return False


class CelPython(Adapter):
    name = "cel-python"
    module = "celpy"

    def __init__(self) -> None:
        super().__init__()
        import celpy
        import celpy.celtypes as ct

        self.celpy = celpy
        self.ct = ct
        self.env = celpy.Environment()
        self.functions: dict[str, Any] = {}

    def register_mixed_overloads(self) -> bool:
        # The Environment and Program take named functions only; operators are not dispatched
        # through them, so an overload of _*_ cannot be registered. (Mixed arithmetic happens
        # to work because the runtime falls through to Python's own operators; scored below.)
        return False

    def _celpy_eval(self, env: Any, functions: dict[str, Any] | None = None) -> Evaluator:
        def run(expr: str, data: dict[str, Any]) -> Any:
            act = {k: self.celpy.json_to_cel(v) for k, v in data.items()}
            return env.program(env.compile(expr), functions=functions).evaluate(act)

        return run

    def macro_attempts(self) -> list[tuple[str, Callable[[], Evaluator]]]:
        err = self.celpy.evaluation.CELEvalError

        def fallback(x: Any, d: Any) -> Any:
            return d if isinstance(x, err) else x

        return [
            (
                "Environment(macros=...)",
                lambda: self._celpy_eval(self.celpy.Environment(macros={})),
            ),
            (
                "program(functions={'default': f}) with f taking the error as a value",
                lambda: self._celpy_eval(self.celpy.Environment(), {"default": fallback}),
            ),
        ]

    def cost_attempts(self, units: int) -> list[tuple[str, Callable[[], Evaluator]]]:
        c = self.celpy
        return [
            (
                "Environment(cost_limit=n)",
                lambda: self._celpy_eval(c.Environment(cost_limit=units)),
            ),
            (
                "Environment(max_iterations=n)",
                lambda: self._celpy_eval(c.Environment(max_iterations=units)),
            ),
        ]

    def from_tagged(self, value: Tagged) -> Any:
        ct = self.ct
        tag, p = value
        simple = {
            "null": lambda: None,
            "bool": lambda: ct.BoolType(p),
            "int": lambda: ct.IntType(p),
            "uint": lambda: ct.UintType(p),
            "double": lambda: ct.DoubleType(p),
            "string": lambda: ct.StringType(p),
            "bytes": lambda: ct.BytesType(p),
        }
        if tag in simple:
            return simple[tag]()
        if tag == "list":
            return ct.ListType([self.from_tagged(v) for v in p])
        if tag == "map":
            return ct.MapType({self.from_tagged(k): self.from_tagged(v) for k, v in p})
        raise Unsupported(tag)

    def to_tagged(self, v: Any) -> Tagged:
        ct = self.ct
        if v is None:
            return ("null", None)
        if isinstance(v, ct.BoolType | bool):
            return ("bool", bool(v))
        if isinstance(v, ct.UintType):
            return ("uint", int(v))
        if isinstance(v, int):
            return ("int", int(v))
        if isinstance(v, float):
            return ("double", float(v))
        if isinstance(v, str):
            return ("string", str(v))
        if isinstance(v, bytes):
            return ("bytes", bytes(v))
        if isinstance(v, ct.TimestampType):
            return ("timestamp", v.isoformat())
        if isinstance(v, ct.DurationType):
            return ("duration", v.total_seconds())
        if isinstance(v, list):
            return ("list", [self.to_tagged(x) for x in v])
        if isinstance(v, dict):
            return ("map", [(self.to_tagged(k), self.to_tagged(x)) for k, x in v.items()])
        if isinstance(v, ct.TypeType):
            return ("type", str(v))
        return ("type", type(v).__name__)

    def compile(self, expr: str, names: list[str], disable_check: bool = False) -> Any:
        try:
            return self.env.program(self.env.compile(expr), functions=self.functions)
        except Exception as exc:  # the parser raises several unrelated types
            raise CelError("compile", str(exc)) from None

    def convert(self, activation: dict[str, Tagged]) -> Any:
        return {k: self.from_tagged(v) for k, v in activation.items()}

    def evaluate_converted(self, program: Any, converted: Any) -> Tagged:
        try:
            result = program.evaluate(converted)
        except Exception as exc:
            raise CelError("eval", str(exc)) from None
        if isinstance(result, self.celpy.evaluation.CELEvalError):
            raise CelError("eval", str(result))
        return self.to_tagged(result)

    def evaluate(self, program: Any, activation: dict[str, Tagged]) -> Tagged:
        return self.evaluate_converted(program, self.convert(activation))

    def missing_field(self, message: str) -> str | None:
        m = re.search(r"no such (?:member|key) in mapping: '([^']*)'", message) or re.search(
            r"'no such key', <class 'KeyError'>, \(StringType\('([^']*)'\)", message
        )
        return m.group(1) if m else None


class CommonExpressionLanguage(Adapter):
    name = "common-expression-language"
    module = "cel"
    has_uint = False

    def __init__(self) -> None:
        super().__init__()
        import cel

        self.cel = cel
        self.functions: dict[str, Any] = {}

    def register_mixed_overloads(self) -> bool:
        # Context.add_function registers named functions; registering "_*_" is accepted but the
        # interpreter never dispatches an operator to it (measured: the mixed case still fails).
        ctx = self.cel.Context(variables={"a": 2.5, "b": 2})
        ctx.add_function("_*_", mixed_impl("_*_"))
        try:
            ok = self.cel.evaluate("a * b", ctx) == 5.0
        except Exception:
            ok = False
        if ok:
            self.functions.update({op: mixed_impl(op) for op in MIXED_OPS + MIXED_CMP})
        return ok

    def macro_attempts(self) -> list[tuple[str, Callable[[], Evaluator]]]:
        cel = self.cel

        def via_context(**kw: Any) -> Evaluator:
            cel.Context(**kw)  # applied now, so a refused keyword fails the attempt itself

            def run(expr: str, data: dict[str, Any]) -> Any:
                return cel.evaluate(expr, cel.Context(variables=data, **kw))

            return run

        return [
            ("Context(macros=...)", lambda: via_context(macros={})),
            (
                "Context(functions={'default': f})",
                lambda: via_context(functions={"default": lambda x, d: x}),
            ),
        ]

    def cost_attempts(self, units: int) -> list[tuple[str, Callable[[], Evaluator]]]:
        cel = self.cel

        def compiled(**kw: Any) -> Evaluator:
            cel.compile("1", **kw)  # applied now, so a refused keyword fails the attempt itself

            def run(expr: str, data: dict[str, Any]) -> Any:
                return cel.compile(expr, **kw).execute(data)

            return run

        def ctx(**kw: Any) -> Evaluator:
            cel.Context(**kw)

            def run(expr: str, data: dict[str, Any]) -> Any:
                return cel.evaluate(expr, cel.Context(variables=data, **kw))

            return run

        return [
            ("compile(expr, cost_limit=n)", lambda: compiled(cost_limit=units)),
            ("Context(cost_limit=n)", lambda: ctx(cost_limit=units)),
        ]

    def from_tagged(self, value: Tagged) -> Any:
        tag, p = value
        if tag in ("null", "bool", "int", "double", "string", "bytes"):
            return p
        if tag == "list":
            return [self.from_tagged(v) for v in p]
        if tag == "map":
            return {self.from_tagged(k): self.from_tagged(v) for k, v in p}
        raise Unsupported(tag)

    def to_tagged(self, v: Any) -> Tagged:
        import datetime

        if v is None:
            return ("null", None)
        if isinstance(v, bool):
            return ("bool", v)
        if isinstance(v, int):
            return ("int", v)
        if isinstance(v, float):
            return ("double", v)
        if isinstance(v, str):
            return ("string", v)
        if isinstance(v, bytes | bytearray):
            return ("bytes", bytes(v))
        if isinstance(v, datetime.datetime):
            return ("timestamp", v.isoformat())
        if isinstance(v, datetime.timedelta):
            return ("duration", v.total_seconds())
        if isinstance(v, list | tuple):
            return ("list", [self.to_tagged(x) for x in v])
        if isinstance(v, dict):
            return ("map", [(self.to_tagged(k), self.to_tagged(x)) for k, x in v.items()])
        return ("type", type(v).__name__)

    def compile(self, expr: str, names: list[str], disable_check: bool = False) -> Any:
        try:
            return self.cel.compile(expr)
        except Exception as exc:
            raise CelError("compile", str(exc)) from None

    def convert(self, activation: dict[str, Tagged]) -> Any:
        values = {k: self.from_tagged(v) for k, v in activation.items()}
        return self.cel.Context(variables=values, functions=dict(self.functions))

    def evaluate_converted(self, program: Any, converted: Any) -> Tagged:
        try:
            return self.to_tagged(program.execute(converted))
        except Exception as exc:
            raise CelError("eval", f"{type(exc).__name__}: {exc}") from None

    def evaluate(self, program: Any, activation: dict[str, Tagged]) -> Tagged:
        return self.evaluate_converted(program, self.convert(activation))

    def missing_field(self, message: str) -> str | None:
        m = re.match(r"KeyError: '([^']*)'$", message) or re.search(
            r"No such key: ([^\s]+)", message
        )
        return m.group(1) if m else None


class CelExprPython(Adapter):
    name = "cel-expr-python"
    module = "cel_expr_python"

    def __init__(self) -> None:
        super().__init__()
        from cel_expr_python import cel
        from cel_expr_python.ext import ext_optional

        self.cel = cel
        self.ext_optional = ext_optional
        self.extensions: list[Any] = []
        self.envs: dict[tuple[str, ...], Any] = {}

    def register_mixed_overloads(self) -> bool:
        cel = self.cel
        t = cel.Type
        decls = []
        # The runtime already compares int with double (heterogeneous ==, !=, <, <=, >, >=): it
        # refuses a second registration of the orderings, and a registered == shadows the
        # built-in equality for every other type, so only arithmetic is added.
        for op in MIXED_OPS:
            result = t.BOOL if op in MIXED_CMP else t.DOUBLE
            impl = mixed_impl(op)
            overloads = [
                cel.Overload(f"oaf{op}double_int", result, [t.DOUBLE, t.INT], impl=impl),
                cel.Overload(f"oaf{op}int_double", result, [t.INT, t.DOUBLE], impl=impl),
            ]
            if op == "_%_":
                # CEL defines no % on doubles at all; JSON numbers enter as doubles, so
                # item.a % item.b needs it too (ruling recorded in RESULTS.md).
                overloads.append(
                    cel.Overload("oaf_%_double_double", t.DOUBLE, [t.DOUBLE, t.DOUBLE], impl=impl)
                )
            decls.append(cel.FunctionDecl(op, overloads))
        self.extensions.append(cel.CelExtension("oaf_mixed_numbers", decls))
        self.envs.clear()
        try:
            v = self.compile("a * b", ["a", "b"]).eval(data={"a": 2.5, "b": 2})
            return bool(v.type() == t.DOUBLE and v.plain_value() == 5.0)
        except Exception:
            return False

    # One variable set for every expression: an extension's function implementations are
    # registered once per process, so a second environment carrying the same extension is refused.
    BASE_NAMES = ("a", "b", "item", "items", "node", "run", "vars")

    def env(self, names: list[str]) -> Any:
        key = tuple(sorted(set(self.BASE_NAMES) | set(names)))
        if key not in self.envs:
            exts = ([self.ext_optional.ExtOptional()] if self.optional_enabled else []) + list(
                self.extensions
            )
            self.envs[key] = self.cel.NewEnv(
                variables={n: self.cel.Type.DYN for n in key}, extensions=exts
            )
        return self.envs[key]

    def _env_eval(self, **kw: Any) -> Evaluator:
        env = self.cel.NewEnv(variables={"item": self.cel.Type.DYN}, **kw)

        def run(expr: str, data: dict[str, Any]) -> Any:
            v = env.compile(expr).eval(data=data)
            if v.type().name() == "ERROR":
                raise CelError("eval", str(v.value()))
            return v.plain_value()

        return run

    def macro_attempts(self) -> list[tuple[str, Callable[[], Evaluator]]]:
        cel = self.cel
        return [
            ("NewEnv(macros=[...])", lambda: self._env_eval(macros=[])),
            ("Options(macros=[...])", lambda: self._env_eval(options=cel.Options(macros=[]))),
            (
                "CelExtension with a FunctionDecl 'default' (dyn, dyn) -> dyn",
                lambda: self._env_eval(
                    extensions=[
                        cel.CelExtension(
                            "oaf_default",
                            [
                                cel.FunctionDecl(
                                    "default",
                                    [
                                        cel.Overload(
                                            "oaf_default_dyn",
                                            cel.Type.DYN,
                                            [cel.Type.DYN, cel.Type.DYN],
                                            impl=lambda x, d: x,
                                        )
                                    ],
                                )
                            ],
                        )
                    ]
                ),
            ),
        ]

    def cost_attempts(self, units: int) -> list[tuple[str, Callable[[], Evaluator]]]:
        cel = self.cel
        return [
            (
                "Options(cost_limit=n)",
                lambda: self._env_eval(options=cel.Options(cost_limit=units)),
            ),
            (
                "Options(comprehension_max_iterations=n)",
                lambda: self._env_eval(options=cel.Options(comprehension_max_iterations=units)),
            ),
            ("NewEnv(cost_limit=n)", lambda: self._env_eval(cost_limit=units)),
        ]

    def from_tagged(self, value: Tagged) -> Any:
        tag, p = value
        if tag in ("null", "bool", "int", "double", "string", "bytes"):
            return p
        if tag == "list":
            return [self.from_tagged(v) for v in p]
        if tag == "map":
            return {self.from_tagged(k): self.from_tagged(v) for k, v in p}
        raise Unsupported(tag)

    def plain_tagged(self, v: Any) -> Tagged:
        import datetime

        if v is None:
            return ("null", None)
        if isinstance(v, bool):
            return ("bool", v)
        if isinstance(v, int):
            return ("int", v)
        if isinstance(v, float):
            return ("double", v)
        if isinstance(v, str):
            return ("string", v)
        if isinstance(v, bytes | bytearray):
            return ("bytes", bytes(v))
        if isinstance(v, datetime.datetime):
            return ("timestamp", v.isoformat())
        if isinstance(v, datetime.timedelta):
            return ("duration", v.total_seconds())
        if isinstance(v, list):
            return ("list", [self.plain_tagged(x) for x in v])
        if isinstance(v, dict):
            return ("map", [(self.plain_tagged(k), self.plain_tagged(x)) for k, x in v.items()])
        return ("type", str(v))

    def to_tagged(self, v: Any) -> Tagged:
        name = v.type().name()
        if name == "ERROR":
            raise CelError("eval", str(v.value()))
        if name == "UINT":
            return ("uint", int(v.plain_value()))
        if name == "TYPE":
            return ("type", v.plain_value().name())
        if name.startswith("LIST"):
            return ("list", [self.to_tagged(x) for x in v.value()])
        if name.startswith("optional_type") or name.startswith("OPTIONAL"):
            return ("optional", str(v.plain_value()))
        return self.plain_tagged(v.plain_value())

    def compile(self, expr: str, names: list[str], disable_check: bool = False) -> Any:
        try:
            return self.env(names).compile(expr, disable_check=disable_check)
        except Exception as exc:
            raise CelError("compile", str(exc)) from None

    def convert(self, activation: dict[str, Tagged]) -> Any:
        # An Activation holds the converted values, so it can be reused across evaluations.
        data = {k: self.from_tagged(v) for k, v in activation.items()}
        return self.env(list(activation)).Activation(data=data)

    def evaluate_converted(self, program: Any, converted: Any) -> Tagged:
        try:
            result = program.eval(converted)
        except Exception as exc:
            raise CelError("eval", str(exc)) from None
        return self.to_tagged(result)

    def evaluate(self, program: Any, activation: dict[str, Tagged]) -> Tagged:
        data = {k: self.from_tagged(v) for k, v in activation.items()}
        try:
            result = program.eval(data=data)
        except Exception as exc:
            raise CelError("eval", str(exc)) from None
        return self.to_tagged(result)

    def missing_field(self, message: str) -> str | None:
        m = re.search(r'Key not found in map : "([^"]*)"', message)
        return m.group(1) if m else None

    def budget_exceeded(self, message: str) -> bool:
        # A fixed comprehension iteration budget compiled into the package (measured: 10,000
        # iterations per evaluation, every comprehension counted); not settable from Python.
        return "Iteration budget exceeded" in message


ADAPTERS: dict[str, type[Adapter]] = {
    "cel-python": CelPython,
    "common-expression-language": CommonExpressionLanguage,
    "cel-expr-python": CelExprPython,
}


# --------------------------------------------------------------------------------------------
# The M8 wrapper rules, candidate-independent.
# --------------------------------------------------------------------------------------------


class M8Error(Exception):
    def __init__(self, code: str, message: str = "") -> None:
        super().__init__(code)
        self.code = code
        self.message = message


def _skip_string(text: str, i: int) -> int:
    """Index just past the string literal starting at text[i] (a quote, maybe after r/b)."""
    j = i
    raw = False
    while text[j] in "rRbB":
        raw = raw or text[j] in "rR"
        j += 1
    q = text[j]
    triple = text.startswith(q * 3, j)
    end = q * 3 if triple else q
    j += 3 if triple else 1
    while j < len(text):
        if not raw and text[j] == "\\":
            j += 2
            continue
        if text.startswith(end, j):
            return j + len(end)
        j += 1
    return len(text)


def _is_string_start(text: str, i: int) -> bool:
    if text[i] in "'\"":
        return True
    m = re.match(r"[rRbB]{1,2}['\"]", text[i:])
    return bool(m) and (i == 0 or not (text[i - 1].isalnum() or text[i - 1] == "_"))


def nesting_depth(text: str) -> int:
    depth = best = 0
    i = 0
    while i < len(text):
        if _is_string_start(text, i):
            i = _skip_string(text, i)
            continue
        c = text[i]
        if c in "([{":
            depth += 1
            best = max(best, depth)
        elif c in ")]}":
            depth -= 1
        i += 1
    return best


def split_template(text: str) -> list[tuple[str, str]] | None:
    """[(kind, part)] with kind 'text' or 'hole', or None when the value has no holes."""
    if "{{" not in text:
        return None
    parts: list[tuple[str, str]] = []
    i = 0
    while i < len(text):
        start = text.find("{{", i)
        if start < 0:
            parts.append(("text", text[i:]))
            break
        if start > i:
            parts.append(("text", text[i:start]))
        j = start + 2
        while j < len(text) and not text.startswith("}}", j):
            j = _skip_string(text, j) if _is_string_start(text, j) else j + 1
        if j >= len(text):
            raise M8Error("expression.syntax", "unclosed {{")
        parts.append(("hole", text[start + 2 : j].strip()))
        i = j + 2
    return parts


def format_double(v: float) -> str:
    if math.isnan(v):
        return "NaN"
    if math.isinf(v):
        return "Infinity" if v > 0 else "-Infinity"
    if v.is_integer():
        return str(int(v))
    text = repr(v)
    return format(Decimal(text), "f") if "e" in text or "E" in text else text


def _json_ready(value: Tagged) -> Any:
    tag, p = value
    if tag == "double":
        if p.is_integer() and abs(p) <= EXACT_INT:
            return int(p)
        return p
    if tag == "list":
        return [_json_ready(v) for v in p]
    if tag == "map":
        return {str(to_plain(k)): _json_ready(v) for k, v in p}
    return to_plain(value)


def render(value: Tagged) -> str:
    """ADR 0003 point 5: a hole's value as text."""
    tag, p = value
    if tag == "string":
        return str(p)
    if tag == "null":
        return ""
    if tag == "bool":
        return "true" if p else "false"
    if tag in ("int", "uint"):
        return str(p)
    if tag == "double":
        return format_double(p)
    if tag in ("list", "map"):
        return json.dumps(
            _json_ready(value), separators=(",", ":"), sort_keys=True, ensure_ascii=False
        )
    return str(to_plain(value))


def check_result_size(value: Tagged) -> None:
    tag, p = value
    if tag == "string" and len(p.encode()) > MAX_STRING_BYTES:
        raise M8Error("expression.string_too_large")
    if tag == "list":
        if len(p) > MAX_LIST:
            raise M8Error("expression.list_too_large")
        for v in p:
            check_result_size(v)
    if tag == "map":
        for _, v in p:
            check_result_size(v)


def check_text(text: str) -> None:
    if len(text) > MAX_LENGTH:
        raise M8Error("expression.too_long")
    if nesting_depth(text) > MAX_DEPTH:
        raise M8Error("expression.too_deep")


def m8_evaluate(adapter: Adapter, text: str, activation: dict[str, Tagged], index: int) -> Tagged:
    check_text(text)
    parts = split_template(text)
    names = sorted(activation)

    def one(expr: str) -> Tagged:
        try:
            program = adapter.compile(expr, names)
            return adapter.evaluate(program, activation)
        except CelError as err:
            if err.kind == "eval" and adapter.budget_exceeded(err.message):
                raise M8Error("expression.too_costly", err.message) from None
            field = adapter.missing_field(err.message) if err.kind == "eval" else None
            if field is not None:
                raise M8Error(
                    "expression.field_not_found", f'field "{field}" not found in item {index}'
                ) from None
            if re.search(r"regular expression|regex|re2", err.message, re.IGNORECASE):
                raise M8Error("expression.regex_invalid", err.message) from None
            code = "expression.syntax" if err.kind == "compile" else "expression.evaluation"
            raise M8Error(code, err.message) from None

    if parts is None:
        result = one(text)
        check_result_size(result)
        return result
    out = []
    for kind, part in parts:
        out.append(part if kind == "text" else render(one(part)))
    rendered = "".join(out)
    check_result_size(("string", rendered))
    return ("string", rendered)


# --------------------------------------------------------------------------------------------
# A killable worker: the ADR 0003 fallback, used to run every golden case under the wall clock.
# --------------------------------------------------------------------------------------------


def _worker_main(conn: Any, name: str, mixed: bool) -> None:
    adapter = ADAPTERS[name]()
    if mixed:
        adapter.register_mixed_overloads()
    while True:
        msg = conn.recv()
        if msg is None:
            return
        text, activation, index = msg
        conn.send(("started", None, 0.0))  # the item has arrived; the wall clock starts now
        t0 = time.perf_counter()
        try:
            conn.send(
                ("ok", m8_evaluate(adapter, text, activation, index), time.perf_counter() - t0)
            )
        except M8Error as err:
            conn.send(("err", (err.code, err.message), time.perf_counter() - t0))
        except Exception as exc:  # an adapter bug must not look like a pass
            conn.send(("err", ("harness.crash", repr(exc)), time.perf_counter() - t0))


class KillableWorker:
    def __init__(self, name: str, mixed: bool) -> None:
        self.name = name
        self.mixed = mixed
        self.ctx = mp.get_context("fork")
        self.kills = 0
        self._start()

    def _start(self) -> None:
        self.conn, child = self.ctx.Pipe()
        self.proc = self.ctx.Process(
            target=_worker_main, args=(child, self.name, self.mixed), daemon=True
        )
        self.proc.start()
        # Warm up so the first case does not pay import and environment construction.
        self.conn.send(("1", {}, 0))
        self.conn.recv()
        self.conn.recv()

    def run(self, text: str, activation: dict[str, Tagged], index: int, limit: float) -> tuple:
        self.conn.send((text, activation, index))
        self.conn.recv()  # "started": transferring the item is not evaluation time
        t0 = time.perf_counter()
        if self.conn.poll(limit):
            status, payload, _inner = self.conn.recv()
            return status, payload, time.perf_counter() - t0
        self.proc.kill()
        self.proc.join()
        elapsed = time.perf_counter() - t0
        self.kills += 1
        self._start()
        return "err", ("expression.too_costly", "stopped at the wall-clock limit"), elapsed

    def close(self) -> None:
        try:
            self.conn.send(None)
        except OSError:
            pass
        self.proc.join(1)
        if self.proc.is_alive():
            self.proc.kill()


# --------------------------------------------------------------------------------------------
# The golden set.
# --------------------------------------------------------------------------------------------


def _expand(spec: Any) -> Any:
    """Golden inputs may name generated data: {"$repeat": "a", "times": 4097} and the like."""
    if isinstance(spec, dict) and "$repeat" in spec:
        return spec["$repeat"] * spec["times"]
    if isinstance(spec, dict) and "$range" in spec:
        return list(range(spec["$range"]))
    if isinstance(spec, dict):
        return {k: _expand(v) for k, v in spec.items()}
    if isinstance(spec, list):
        return [_expand(v) for v in spec]
    return spec


def load_golden() -> list[dict[str, Any]]:
    import yaml

    cases: list[dict[str, Any]] = yaml.safe_load((HERE / "golden.yaml").read_text())["cases"]
    return cases


def golden_activation(case: dict[str, Any]) -> dict[str, Tagged]:
    act: dict[str, Tagged] = {}
    for var in ("item", "items", "node", "run", "vars"):
        if f"{var}_json" in case:
            act[var] = from_json(_expand(json.loads(case[f"{var}_json"])))
    if "item" not in act:
        act["item"] = ("map", [])
    return act


def golden_text(case: dict[str, Any]) -> str:
    text = case.get("expr", case.get("template"))
    if isinstance(text, dict) and "$quoted" in text:
        return '"' + text["$quoted"] * text["times"] + '"' + text.get("suffix", "")
    if isinstance(text, dict) and "$nest" in text:
        nested = "(" * text["$nest"] + "1" + ")" * text["$nest"]
        return "{{ " + nested + " }}" if text.get("hole") else nested
    return str(text)


def check_golden(case: dict[str, Any], status: str, payload: Any) -> tuple[bool, str]:
    if "expect_error" in case:
        want = case["expect_error"]
        if status != "err":
            return False, f"expected {want}, got value {to_plain(payload)!r}"
        code, message = payload
        if want == "any" and code != "harness.crash":
            return True, ""
        if code != want:
            return False, f"expected {want}, got {code}: {message[:120]}"
        if "message" in case and message != case["message"]:
            return False, f"expected message {case['message']!r}, got {message!r}"
        return True, ""
    if status != "ok":
        return False, f"error {payload[0]}: {payload[1][:160]}"
    want = case["expect"]
    tag, _ = payload
    if tag != want["type"]:
        return False, f"expected {want['type']}, got {tag} {to_plain(payload)!r}"[:200]
    if not plain_equal(to_plain(payload), want["value"]):
        return False, f"expected {want['value']!r}, got {to_plain(payload)!r}"[:200]
    return True, ""


def run_golden(name: str) -> dict[str, Any]:
    cases = load_golden()
    worker = KillableWorker(name, mixed=True)
    failures: list[str] = []
    passed = 0
    by_tag: dict[str, list[int]] = {}
    outputs: list[str] = []
    try:
        for case in cases:
            status, payload, _ = worker.run(
                golden_text(case), golden_activation(case), case.get("index", 0), WALL_CLOCK_S
            )
            ok, why = check_golden(case, status, payload)
            outputs.append(json.dumps([status, to_plain(payload) if status == "ok" else payload]))
            counts = by_tag.setdefault(case["tag"], [0, 0])
            counts[1] += 1
            if ok:
                passed += 1
                counts[0] += 1
            else:
                failures.append(" ".join(f"{case['id']}: {why}".split()))
    finally:
        worker.close()
    return {
        "passed": passed,
        "total": len(cases),
        "failures": failures,
        "by_tag": by_tag,
        "kills": worker.kills,
        "outputs": outputs,
    }


# --------------------------------------------------------------------------------------------
# cel-spec simple conformance tests: a small text-format protobuf reader, enough for these files.
# --------------------------------------------------------------------------------------------

_TOKEN = re.compile(
    r"""\s+|\#[^\n]*|(?P<str>"(?:[^"\\\n]|\\.)*"|'(?:[^'\\\n]|\\.)*')|(?P<ext>\[\w+(?:[./]\w+)+\])"""
    r"""|(?P<num>[-+]?(?:inf(?:inity)?|nan|0x[0-9a-fA-F]+|(?:\d+\.?\d*|\.\d+)(?:[eE][-+]?\d+)?)[fFuU]?(?!\w))"""
    r"""|(?P<id>[A-Za-z_][\w]*)|(?P<p>[{}\[\]:<>,;])""",
    re.IGNORECASE,
)


def _unescape(body: str) -> bytes:
    out = bytearray()
    i = 0
    simple = {"n": 10, "t": 9, "r": 13, "a": 7, "b": 8, "f": 12, "v": 11}
    while i < len(body):
        c = body[i]
        if c != "\\":
            out += c.encode()
            i += 1
            continue
        n = body[i + 1]
        if n in simple:
            out.append(simple[n])
            i += 2
        elif n in "01234567":
            m = re.match(r"[0-7]{1,3}", body[i + 1 :])
            assert m
            out.append(int(m.group(0), 8) & 0xFF)
            i += 1 + len(m.group(0))
        elif n in "xX":
            m = re.match(r"[0-9a-fA-F]{1,2}", body[i + 2 :])
            assert m
            out.append(int(m.group(0), 16))
            i += 2 + len(m.group(0))
        elif n == "u":
            out += chr(int(body[i + 2 : i + 6], 16)).encode("utf-8", "surrogatepass")
            i += 6
        elif n == "U":
            out += chr(int(body[i + 2 : i + 10], 16)).encode()
            i += 10
        else:
            out += n.encode()
            i += 2
    return bytes(out)


def _tokens(text: str) -> Iterator[tuple[str, Any]]:
    pos = 0
    while pos < len(text):
        m = _TOKEN.match(text, pos)
        if not m:
            raise ValueError(f"textproto: cannot read at {pos}: {text[pos : pos + 30]!r}")
        pos = m.end()
        kind = m.lastgroup
        if kind is None:
            continue
        yield kind, m.group(kind)


class _Parser:
    def __init__(self, text: str) -> None:
        self.toks = list(_tokens(text))
        self.i = 0

    def peek(self) -> tuple[str, Any] | None:
        return self.toks[self.i] if self.i < len(self.toks) else None

    def take(self) -> tuple[str, Any]:
        tok = self.toks[self.i]
        self.i += 1
        return tok

    def message(self, close: str | None) -> list[tuple[str, Any]]:
        fields: list[tuple[str, Any]] = []
        while True:
            tok = self.peek()
            if tok is None or (tok[0] == "p" and tok[1] == close):
                if close:
                    self.take()
                return fields
            if tok[0] == "p" and tok[1] in ",;":
                self.take()
                continue
            _, key = self.take()
            if self.peek() == ("p", ":"):
                self.take()
            fields.extend((key, v) for v in self.value())

    def value(self) -> list[Any]:
        kind, tok = self.take()
        if kind == "p" and tok in "{<":
            return [self.message("}" if tok == "{" else ">")]
        if kind == "p" and tok == "[":
            items: list[Any] = []
            while self.peek() != ("p", "]"):
                if self.peek() == ("p", ","):
                    self.take()
                    continue
                items.extend(self.value())
            self.take()
            return items
        if kind == "str":
            data = _unescape(tok[1:-1])
            while self.peek() and self.peek()[0] == "str":  # type: ignore[index]
                data += _unescape(self.take()[1][1:-1])
            return [data]
        if kind == "num":
            t = tok.lower()
            if "inf" not in t and not t.lstrip("-+").startswith("0x"):
                t = t.rstrip("fu")
            if "inf" in t:
                return [-math.inf if t.startswith("-") else math.inf]
            if "nan" in t:
                return [math.nan]
            if t.startswith(("0x", "-0x")):
                return [int(t, 16)]
            return [float(t) if any(c in t for c in ".e") else int(t)]
        return [tok]  # identifier: enum value or bool


def _get(msg: list[tuple[str, Any]], key: str, default: Any = None) -> Any:
    for k, v in msg:
        if k == key:
            return v
    return default


def _all(msg: list[tuple[str, Any]], key: str) -> list[Any]:
    return [v for k, v in msg if k == key]


def tagged_from_proto(value: list[tuple[str, Any]]) -> Tagged:
    (key, v), *_ = value or [("null_value", "NULL_VALUE")]
    if key == "null_value":
        return ("null", None)
    if key == "bool_value":
        return ("bool", v == "true" or v is True)
    if key == "int64_value":
        return ("int", int(v))
    if key == "uint64_value":
        return ("uint", int(v))
    if key == "double_value":
        return ("double", float(v))
    if key == "string_value":
        return ("string", v.decode("utf-8"))
    if key == "bytes_value":
        return ("bytes", bytes(v))
    if key == "list_value":
        return ("list", [tagged_from_proto(x) for x in _all(v, "values")])
    if key == "map_value":
        return (
            "map",
            [
                (tagged_from_proto(_get(e, "key")), tagged_from_proto(_get(e, "value")))
                for e in _all(v, "entries")
            ],
        )
    raise Unsupported(key)


def _mentions(obj: Any, needles: tuple[str, ...]) -> bool:
    if isinstance(obj, list):
        return any(_mentions(x, needles) for x in obj)
    if isinstance(obj, tuple):
        return obj[0] in needles or _mentions(obj[1], needles)
    if isinstance(obj, bytes):
        return any(n.encode() in obj for n in needles)
    return False


EXCLUDE_KEYS = (
    "object_value",
    "type_value",
    "enum_value",
    "unknown",
    "disable_macros",
    "check_only",
)
EXCLUDE_TEXT = (
    "TestAllTypes",
    "google.protobuf",
    "cel.expr",
    "NestedTestAllTypes",
    "proto2",
    "proto3",
)


def conformance_cases(spec_dir: Path) -> Iterator[tuple[str, dict[str, Any] | None]]:
    """(name, case) for every test in the files; case None when excluded as not applicable."""
    for fname in CONFORMANCE_FILES:
        path = spec_dir / "tests" / "simple" / "testdata" / f"{fname}.textproto"
        doc = _Parser(path.read_text()).message(None)
        for section in _all(doc, "section"):
            for test in _all(section, "test"):
                sname = _get(section, "name", b"").decode()
                name = f"{fname}/{sname}/{_get(test, 'name', b'').decode()}"
                expr = _get(test, "expr", b"").decode()
                if (
                    _get(test, "container") is not None
                    or _mentions(test, EXCLUDE_KEYS)
                    or any(n in expr for n in EXCLUDE_TEXT)
                ):
                    yield name, None
                    continue
                try:
                    bindings = {
                        _get(b, "key").decode(): tagged_from_proto(_get(_get(b, "value"), "value"))
                        for b in _all(test, "bindings")
                    }
                    value = _get(test, "value")
                    expected = tagged_from_proto(value) if value is not None else None
                except Unsupported:
                    yield name, None
                    continue
                is_error = any(_get(test, k) is not None for k in ("eval_error", "any_eval_errors"))
                if expected is None and not is_error:
                    expected = ("bool", True)  # no result field means the expression is true
                declared = [_get(d, "name", b"").decode() for d in _all(test, "type_env")]
                yield (
                    name,
                    {
                        "expr": expr,
                        "names": sorted(set(declared) | set(bindings)),
                        "bindings": bindings,
                        "expected": None if is_error else expected,
                        "disable_check": _get(test, "disable_check") == "true",
                    },
                )


def tagged_equal(want: Tagged, got: Tagged, has_uint: bool) -> bool:
    wt, wp = want
    gt, gp = got
    if wt == "uint" and not has_uint:
        wt = "int"
    if wt != gt:
        return False
    if wt == "double":
        return bool((math.isnan(wp) and math.isnan(gp)) or wp == gp)
    if wt == "list":
        return len(wp) == len(gp) and all(
            tagged_equal(a, b, has_uint) for a, b in zip(wp, gp, strict=True)
        )
    if wt == "map":
        if len(wp) != len(gp):
            return False
        remaining = list(gp)
        for k, v in wp:
            for idx, (gk, gv) in enumerate(remaining):
                if plain_equal(to_plain(k), to_plain(gk)) and tagged_equal(v, gv, has_uint):
                    remaining.pop(idx)
                    break
            else:
                return False
        return True
    return bool(wp == gp)


def run_conformance(adapter: Adapter, spec_dir: Path) -> dict[str, Any]:
    passed = applicable = excluded = 0
    failures: list[str] = []
    for name, case in conformance_cases(spec_dir):
        if case is None:
            excluded += 1
            continue
        try:
            act = {k: v for k, v in case["bindings"].items()}
            program = adapter.compile(case["expr"], case["names"], case["disable_check"])
            got: Tagged | None = adapter.evaluate(program, act)
            error = ""
        except Unsupported:
            excluded += 1
            continue
        except CelError as err:
            got, error = None, err.message
        except Exception as exc:  # a crash in the candidate counts as a failure, not a skip
            got, error = None, f"{type(exc).__name__}: {exc}"
        applicable += 1
        want = case["expected"]
        ok = (
            (got is None)
            if want is None
            else (got is not None and tagged_equal(want, got, adapter.has_uint))
        )
        if ok:
            passed += 1
        else:
            shown = " ".join((error if got is None else repr(to_plain(got))).split())[:80]
            failures.append(
                f"{name}: expected {'an error' if want is None else to_plain(want)!r}, got {shown}"
            )
    return {"passed": passed, "applicable": applicable, "excluded": excluded, "failures": failures}


# --------------------------------------------------------------------------------------------
# Feature probes, timing, adversarial wall clock, determinism, licence.
# --------------------------------------------------------------------------------------------


def probe_optional(adapter: Adapter) -> dict[str, Any]:
    act = {"item": from_json({"a": 1})}
    results = {}
    for expr, want in [
        ('item.?vip.orValue("standard")', ("string", "standard")),
        ("item.?a.orValue(0.0)", ("double", 1.0)),
        ("item.?vip.hasValue()", ("bool", False)),
    ]:
        try:
            got = adapter.evaluate(adapter.compile(expr, ["item"]), act)
            results[expr] = got == want
        except CelError:
            results[expr] = False
    return {"pass": all(results.values()), "cases": results}


def _attempt(label: str, build: Callable[[], Evaluator], check: Callable[[Evaluator], str]) -> str:
    try:
        evaluator = build()
    except Exception as exc:
        return f"{label}: refused ({type(exc).__name__})"
    try:
        return f"{label}: accepted; {check(evaluator)}"
    except Exception as exc:
        return f"{label}: accepted; check failed ({type(exc).__name__}: {str(exc)[:50]})"


def probe_default_macro(adapter: Adapter) -> dict[str, Any]:
    """Try every macro (or function) hook the API offers; pass only if default() then works."""

    def check(ev: Evaluator) -> str:
        got = ev('default(item.vip, "standard")', {"item": {}})
        return "WORKS" if got == "standard" else f"returned {got!r}"

    results = [_attempt(label, build, check) for label, build in adapter.macro_attempts()]
    return {"pass": any(r.endswith("WORKS") for r in results), "attempts": results}


def probe_cost_limit(adapter: Adapter) -> dict[str, Any]:
    """Try every limit hook the API offers; pass only if a limit then stops a 400 x 400 macro."""

    def check(ev: Evaluator) -> str:
        try:
            ev("item.l.map(x, item.l.map(y, x)).size()", {"item": {"l": list(range(400))}})
        except TypeError as exc:  # a refused keyword or overload is not a limit
            return f"not a limit ({str(exc)[:40]})"
        except Exception as exc:
            return f"STOPPED ({str(exc)[:40]})"
        return "not stopped (160,000 iterations ran)"

    results = [_attempt(label, build, check) for label, build in adapter.cost_attempts(COST_LIMIT)]
    return {"pass": any("STOPPED" in r for r in results), "attempts": results}


def probe_mixed(name: str) -> dict[str, Any]:
    adapter = ADAPTERS[name]()
    registered = adapter.register_mixed_overloads()
    act = {"item": from_json({"price": 2.5, "qty": 3, "n": -7, "big": 2**60})}
    checks = {
        "item.price * item.qty": ("double", 7.5),
        "item.qty * 2": ("double", 6.0),
        "item.price / 2": ("double", 1.25),
        "item.n % 3": ("double", -1.0),
        "item.qty > 2": ("bool", True),
        "item.big + 1": ("int", 2**60 + 1),
        "7 / 2": ("int", 3),
    }
    results = {}
    for expr, want in checks.items():
        try:
            results[expr] = adapter.evaluate(adapter.compile(expr, ["item"]), act) == want
        except CelError:
            results[expr] = False
    return {
        "pass": registered and all(results.values()),
        "registered": registered,
        "cases": results,
    }


def _timed_child(name: str, expr: str, act_json: str, conn: Any) -> None:
    try:
        resource.setrlimit(resource.RLIMIT_AS, (ADVERSARIAL_RLIMIT_AS, ADVERSARIAL_RLIMIT_AS))
    except (ValueError, OSError):  # macOS does not enforce RLIMIT_AS; the 2 s kill still holds
        pass
    adapter = ADAPTERS[name]()
    adapter.register_mixed_overloads()
    act = {k: from_json(v) for k, v in json.loads(act_json).items()}
    try:
        program = adapter.compile(expr, sorted(act))
    except CelError as err:  # refused before evaluation: report it, it is a bound too
        conn.send("ready")
        conn.send(("refused at compile: " + err.message[:60], 0.0))
        return
    converted = adapter.convert(act)
    conn.send("ready")
    t0 = time.perf_counter()
    try:
        adapter.evaluate_converted(program, converted)
        status = "value"
    except CelError as err:
        status = "error: " + err.message[:60]
    conn.send((status, time.perf_counter() - t0))


def timed_in_child(name: str, expr: str, act: dict[str, Any], cap: float) -> tuple[str, float]:
    ctx = mp.get_context("fork")
    parent, child = ctx.Pipe()
    proc = ctx.Process(target=_timed_child, args=(name, expr, json.dumps(act), child))
    proc.start()
    ready = parent.poll(120) and parent.recv() == "ready"  # conversion is not timed
    if ready and parent.poll(cap):
        try:
            status, elapsed = parent.recv()
        except EOFError:
            status, elapsed = "crashed", math.nan
    else:
        status, elapsed = ("still running", math.inf) if ready else ("did not start", math.nan)
    proc.join(0.1)
    if proc.is_alive():
        proc.kill()
        proc.join()
    if status == "still running" or (proc.exitcode not in (0, None) and status == "crashed"):
        status = f"{status} (exit {proc.exitcode})"
    return status, elapsed


ADVERSARIAL: list[str] = [
    "item.l.map(x, item.l.map(y, x + y)).size()",
    "item.l.all(x, item.l.all(y, x + y >= 0.0))",
    "item.l.exists(x, item.l.exists(y, x == -1.0))",
    "item.l.filter(x, item.l.exists(y, y == x + 0.5)).size()",
    "item.l.map(a, item.l.filter(b, b > a)).size()",
    "item.l.exists_one(x, item.l.exists(y, y == x * 2.5))",
    "item.m.all(k, item.m.exists(j, j == k))",
    "item.l.map(x, item.l).size()",
    "item.l.map(x, [x, x, x, x]).map(y, y.map(z, z * 2.0)).size()",
    "item.small.map(a, item.small.map(b, item.small.map(c, a + b + c))).size()",
    "item.l.map(x, item.s + item.s).size()",
    "item.l.map(x, item.s.contains(string(x))).size()",
    "item.l.filter(x, item.s.matches(string(x) + '$')).size()",
    "item.s.matches('^(a*)*$')",
    "item.s.matches('(a|aa)+b')",
    "item.s.matches('^(a+)+$')",
    "item.small.map(a, item.small.map(b, item.small.map(c, item.small.map(d, a)))).size()",
    "item.l.map(x, item.l.size() + item.l.map(y, y).size()).size()",
    "size(item.l.map(x, item.l.map(y, string(y))))",
    " + ".join(["item.l.size()"] * 250),
]


def adversarial_item() -> dict[str, Any]:
    return {
        "l": list(range(10_000)),
        "small": list(range(100)),
        "m": {f"k{i}": i for i in range(10_000)},
        "s": "a" * 100_000 + "!",
    }


def run_adversarial(name: str) -> dict[str, Any]:
    item = adversarial_item()
    rows = []
    for expr in ADVERSARIAL:
        assert len(expr) <= MAX_LENGTH and nesting_depth(expr) <= MAX_DEPTH, expr
        status, elapsed = timed_in_child(name, expr, {"item": item}, ADVERSARIAL_CAP_S)
        rows.append({"expr": expr, "status": status, "ms": elapsed * 1000})
    under = sum(1 for r in rows if r["ms"] <= WALL_CLOCK_S * 1000)
    return {"rows": rows, "under_limit": under, "total": len(rows)}


def run_kill_latency(name: str) -> dict[str, Any]:
    """The fallback: how long until a runaway evaluation is killed and an answer is back."""
    worker = KillableWorker(name, mixed=True)
    act = {"item": from_json(adversarial_item())}
    kill_ms = []
    hop_ms = []
    try:
        for _ in range(5):
            _, _, el = worker.run(ADVERSARIAL[0], act, 0, WALL_CLOCK_S)
            kill_ms.append(el * 1000)
        small = {"item": from_json({"a": 1})}
        for _ in range(200):
            _, _, el = worker.run("item.a + 1", small, 0, 5.0)
            hop_ms.append(el * 1000)
    finally:
        worker.close()
    return {
        "kill_ms_max": max(kill_ms),
        "hop_ms_p50": statistics.median(hop_ms),
        "hop_ms_p99": _p99(hop_ms),
    }


def _p99(xs: list[float]) -> float:
    s = sorted(xs)
    return s[min(len(s) - 1, math.ceil(0.99 * len(s)) - 1)]


def perf_item() -> dict[str, Any]:
    rows = []
    size = 0
    i = 0
    while size < PERF_ITEM_BYTES:
        row = {
            "sku": f"SKU-{i:07d}",
            "qty": i % 17,
            "price": (i % 1000) / 7,
            "tags": ["a", "b"],
            "note": "x" * 120,
        }
        rows.append(row)
        size += len(json.dumps(row)) + 2
        i += 1
    return {"id": 31337, "price": 19.99, "qty": 3, "customer": {"name": "Ada"}, "rows": rows}


PERF_EXPRESSIONS = [
    "item.id",
    "item.price * item.qty",
    "Order {{ item.id }} for {{ item.customer.name }}",
    "item.rows.size()",
    'item.rows.exists(r, r.sku == "SKU-9999999")',
]


def run_perf(name: str) -> dict[str, Any]:
    adapter = ADAPTERS[name]()
    adapter.register_mixed_overloads()
    item = perf_item()
    act = {"item": from_json(item)}
    out: dict[str, Any] = {"item_bytes": len(json.dumps(item))}
    for expr in PERF_EXPRESSIONS:
        parts = split_template(expr)
        holes = [p for k, p in parts if k == "hole"] if parts else [expr]
        programs = [adapter.compile(h, ["item"]) for h in holes]
        full: list[float] = []
        reuse: list[float] = []
        error = ""
        deadline = time.perf_counter() + PERF_BUDGET_S
        try:
            converted = adapter.convert(act)
            while len(full) < PERF_MAX_RUNS and time.perf_counter() < deadline:
                t0 = time.perf_counter()
                conv = adapter.convert(act)
                for p in programs:
                    adapter.evaluate_converted(p, conv)
                full.append((time.perf_counter() - t0) * 1000)
                t0 = time.perf_counter()
                for p in programs:
                    adapter.evaluate_converted(p, converted)
                reuse.append((time.perf_counter() - t0) * 1000)
        except CelError as err:
            error = err.message[:100]
        out[expr] = {
            "runs": len(full),
            "error": error,
            "p50_ms": statistics.median(full) if full else math.nan,
            "p99_ms": _p99(full) if full else math.nan,
            "reuse_p50_ms": statistics.median(reuse) if reuse else math.nan,
            "reuse_p99_ms": _p99(reuse) if reuse else math.nan,
        }
    worst = max((v["p99_ms"] for k, v in out.items() if isinstance(v, dict)), default=math.inf)
    errors = [k for k, v in out.items() if isinstance(v, dict) and v["error"]]
    out["pass"] = not errors and worst <= WALL_CLOCK_S * 1000
    return out


DETERMINISM_EXPRESSIONS = [
    "item.m.map(k, k)",
    "item.m.filter(k, item.m[k] > 2.0)",
    "Keys {{ item.m.map(k, k) }}",
    "item.m",
    "{{ item.m }}",
]


def run_determinism_child(name: str) -> list[str]:
    adapter = ADAPTERS[name]()
    item = {"m": {c: float(i) for i, c in enumerate("qwertyuiopasdfghjklzxcvbnm")}}
    act = {"item": from_json(item)}
    out = []
    for expr in DETERMINISM_EXPRESSIONS:
        try:
            out.append(json.dumps(to_plain(m8_evaluate(adapter, expr, act, 0))))
        except M8Error as err:
            out.append(f"error {err.code}")
    return out


def run_determinism(name: str) -> dict[str, Any]:
    runs = []
    for seed in range(DETERMINISM_PROCESSES):
        env = dict(os.environ, PYTHONHASHSEED=str(seed))
        proc = subprocess.run(
            [sys.executable, __file__, "--candidate", name, "--determinism-child"],
            env=env,
            capture_output=True,
            text=True,
            check=True,
            timeout=120,
        )
        runs.append(json.loads(proc.stdout))
    differing = [
        DETERMINISM_EXPRESSIONS[i]
        for i in range(len(DETERMINISM_EXPRESSIONS))
        if len({json.dumps(r[i]) for r in runs}) > 1
    ]
    return {"pass": not differing, "processes": len(runs), "differing": differing}


def read_licence(module_dist: str) -> dict[str, Any]:
    dist = metadata.distribution(module_dist)
    files = [f for f in dist.files or [] if re.search(r"(LICEN[CS]E|COPYING)", f.name, re.I)]
    first_lines = []
    for f in files:
        text = Path(str(dist.locate_file(f))).read_text(errors="replace")
        head = " ".join(line.strip() for line in text.splitlines()[:4] if line.strip())
        first_lines.append(f"{f}: {head[:90]}")
    expression = dist.metadata.get("License-Expression") or dist.metadata.get("License") or ""
    text = " ".join(first_lines)
    gpl = bool(re.search(r"\bA?GPL|GNU (Affero |Lesser )?General Public", text))
    kind = "Apache-2.0" if "Apache License" in text and "Version 2.0" in text else "see file"
    return {"files": first_lines, "metadata": expression, "read_as": kind, "gpl": gpl}


def run_regex(adapter: Adapter) -> dict[str, Any]:
    """RE2 only: a backreference is refused, and a catastrophic backtracking pattern is linear."""
    act = {"item": from_json({"s": "a" * 30 + "!"})}
    try:
        adapter.evaluate(adapter.compile('"aa".matches("(a)\\\\1")', ["item"]), act)
        backref_refused = False
    except CelError:
        backref_refused = True
    t0 = time.perf_counter()
    try:
        adapter.evaluate(adapter.compile('item.s.matches("^(a+)+$")', ["item"]), act)
    except CelError:
        pass
    ms = (time.perf_counter() - t0) * 1000
    linear = ms < WALL_CLOCK_S * 1000
    return {
        "pass": backref_refused and linear,
        "backref_refused": backref_refused,
        "backtrack_ms": ms,
    }


# --------------------------------------------------------------------------------------------
# Orchestration.
# --------------------------------------------------------------------------------------------


def run_candidate(name: str, spec_dir: Path) -> dict[str, Any]:
    dist = next(pin for n, pin, _ in CANDIDATES if n == name).split("==")[0]
    started = time.time()
    plain = ADAPTERS[name]()
    result: dict[str, Any] = {
        "candidate": name,
        "version": metadata.version(dist),
        "python": platform.python_version(),
        "machine": platform.node(),
        "conformance": run_conformance(plain, spec_dir),
        "optional": probe_optional(ADAPTERS[name]()),
        "mixed": probe_mixed(name),
        "default_macro": probe_default_macro(ADAPTERS[name]()),
        "cost_limit": probe_cost_limit(ADAPTERS[name]()),
        "regex": run_regex(ADAPTERS[name]()),
        "golden": run_golden(name),
        "perf": run_perf(name),
        "adversarial": run_adversarial(name),
        "kill": run_kill_latency(name),
        "determinism": run_determinism(name),
        "licence": read_licence(dist),
    }
    result["seconds"] = round(time.time() - started, 1)
    return result


def fetch_cel_spec(cache: Path) -> Path:
    target = cache / f"cel-spec-{CEL_SPEC_COMMIT}"
    if (target / "tests" / "simple" / "testdata").is_dir():
        return target
    cache.mkdir(parents=True, exist_ok=True)
    with urllib.request.urlopen(CEL_SPEC_URL, timeout=60) as resp:  # noqa: S310 - fixed https URL
        data = resp.read()
    with tarfile.open(fileobj=io.BytesIO(data), mode="r:gz") as tar:
        members = [
            m for m in tar.getmembers() if "/tests/simple/testdata/" in m.name and m.isfile()
        ]
        tar.extractall(cache, members=members, filter="data")
    return target


def _mark(ok: bool) -> str:
    return "PASS" if ok else "FAIL"


def report(results: list[dict[str, Any]]) -> str:
    lines = []
    for r in results:
        if "error" in r:
            lines += [f"### {r['candidate']}", "", f"Did not run: {r['error']}", ""]
            continue
        c, g, p, a, d, lic = (
            r["conformance"],
            r["golden"],
            r["perf"],
            r["adversarial"],
            r["determinism"],
            r["licence"],
        )
        conf_ok = c["applicable"] > 0 and c["passed"] / c["applicable"] >= CONFORMANCE_PASS_SHARE
        perf_cells = [
            f"`{k}` {v['p50_ms']:.1f}/{v['p99_ms']:.1f} ms"
            + (f" ({v['error']})" if v["error"] else "")
            for k, v in p.items()
            if isinstance(v, dict)
        ]
        reuse_cells = [
            f"`{k}` {v['reuse_p50_ms']:.2f}/{v['reuse_p99_ms']:.2f} ms"
            for k, v in p.items()
            if isinstance(v, dict)
        ]
        mixed = r["mixed"]
        lines += [
            f"### {r['candidate']} {r['version']}",
            "",
            "| Item | Result | Evidence |",
            "|---|---|---|",
            f"| Conformance | {_mark(conf_ok)} | {c['passed']} / {c['applicable']} applicable "
            f"({c['excluded']} not applicable) |",
            f"| Golden set | {_mark(g['passed'] == g['total'])} | {g['passed']} / {g['total']} |",
            f"| Optional field selection | {_mark(r['optional']['pass'])} | "
            + ", ".join(f"`{k}` {'ok' if v else 'no'}" for k, v in r["optional"]["cases"].items())
            + " |",
            f"| Mixed number overloads registered | {_mark(mixed['pass'])} | registration API: "
            f"{'yes' if mixed['registered'] else 'no'}; "
            + ", ".join(f"`{k}` {'ok' if v else 'no'}" for k, v in mixed["cases"].items())
            + " |",
            f"| Custom macro `default(x, d)` | {_mark(r['default_macro']['pass'])} | "
            + "; ".join(r["default_macro"]["attempts"])
            + " |",
            f"| Cost limit enforced | {_mark(r['cost_limit']['pass'])} | "
            + "; ".join(r["cost_limit"]["attempts"])
            + " |",
            f"| RE2 only | {_mark(r['regex']['pass'])} | backreference refused: "
            f"{'yes' if r['regex']['backref_refused'] else 'no'}; `^(a+)+$` on 30 a's + '!': "
            f"{r['regex']['backtrack_ms']:.2f} ms |",
            f"| Time on a {p['item_bytes'] / 1e6:.1f} MB item, p50/p99 incl. conversion | "
            f"{_mark(p['pass'])} | " + "; ".join(perf_cells) + " |",
            "| Same, item converted once (p50/p99) | — | " + "; ".join(reuse_cells) + " |",
            "| Wall clock bounded by the cost limit alone | "
            f"{_mark(a['under_limit'] == a['total'])} | "
            f"{a['under_limit']} / {a['total']} adversarial expressions under 100 ms |",
            f"| Determinism across {d['processes']} processes | {_mark(d['pass'])} | "
            + (
                "identical"
                if d["pass"]
                else "differs: " + ", ".join(f"`{x}`" for x in d["differing"])
            )
            + " |",
            f"| Licence (licence file) | {'FAIL (GPL)' if lic['gpl'] else lic['read_as']} | "
            + "; ".join(lic["files"])
            + " |",
            "| Killable worker (fallback) | — | runaway answered in at most "
            f"{r['kill']['kill_ms_max']:.0f} ms at a 100 ms limit; hop p50/p99 "
            f"{r['kill']['hop_ms_p50']:.2f}/{r['kill']['hop_ms_p99']:.2f} ms |",
            "",
            f"Measured on `{r['machine']}`, Python {r['python']}, {r['seconds']} s.",
            "",
            "<details><summary>Adversarial expressions (ms; status)</summary>",
            "",
            "| # | ms | status | expression |",
            "|---|---|---|---|",
        ]
        for i, row in enumerate(a["rows"], 1):
            expr = (
                row["expr"]
                if len(row["expr"]) < 90
                else row["expr"][:60] + f"… ({len(row['expr'])} chars)"
            )
            ms = "≥ 2000 (killed)" if math.isinf(row["ms"]) else f"{row['ms']:.1f}"
            lines.append(f"| {i} | {ms} | {row['status']} | `{expr}` |")
        lines += ["", "</details>", ""]
        lines += [
            "<details><summary>Golden failures</summary>",
            "",
            *([f"- {f}" for f in g["failures"]] or ["- none"]),
            "",
            "</details>",
            "",
            "<details><summary>Conformance failures</summary>",
            "",
            *([f"- {f}" for f in c["failures"]] or ["- none"]),
            "",
            "</details>",
            "",
        ]
    return "\n".join(lines)


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument(
        "--all", action="store_true", help="every candidate, each in its own environment"
    )
    ap.add_argument("--candidate", choices=list(ADAPTERS))
    ap.add_argument("--cel-spec", type=Path, help="a cel-spec checkout (default: download the pin)")
    ap.add_argument("--json", type=Path, help="write the raw results here")
    ap.add_argument("--report", type=Path, help="write the markdown tables here")
    ap.add_argument("--determinism-child", action="store_true", help=argparse.SUPPRESS)
    args = ap.parse_args()

    if args.determinism_child:
        print(json.dumps(run_determinism_child(args.candidate)))
        return 0
    spec_dir = args.cel_spec or fetch_cel_spec(Path.home() / ".cache" / "oaf-cel-gate")
    if args.candidate:
        result = run_candidate(args.candidate, spec_dir)
        text = json.dumps(result, default=str)
        if args.json:
            args.json.write_text(text)
        else:
            print(text)
        return 0
    if not args.all:
        ap.error("pass --all or --candidate NAME")
    results = []
    for name, pin, _ in CANDIDATES:
        out = Path(os.environ.get("TMPDIR", "/tmp")) / f"cel-gate-{os.getpid()}-{name}.json"
        cmd = [
            "uv", "run", "--no-project", "--isolated", "--python", "3.12",
            "--with", pin, "--with", "pyyaml==6.0.3",
            "python", str(Path(__file__).resolve()), "--candidate", name,
            "--cel-spec", str(spec_dir), "--json", str(out),
        ]  # fmt: skip
        print(f"== {name}", file=sys.stderr, flush=True)
        proc = subprocess.run(cmd, check=False, timeout=3600)
        if proc.returncode == 0 and out.exists():
            results.append(json.loads(out.read_text()))
            out.unlink()
        else:
            results.append({"candidate": name, "error": f"exit {proc.returncode}"})
    text = report(results)
    print(text)
    if args.report:
        args.report.write_text(text)
    if args.json:
        args.json.write_text(json.dumps(results, default=str, indent=1))
    return 0


if __name__ == "__main__":
    sys.exit(main())
