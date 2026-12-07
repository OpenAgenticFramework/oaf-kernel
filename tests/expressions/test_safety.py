# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""No expression reaches the host, and every hostile expression of oaf-kernel#34 is stopped."""

import time

import pytest

from oaf_kernel.expressions import DEFAULT_BOUNDS, ExpressionError

from .helpers import scope

HOST = [
    'import("os")',
    'open("/etc/passwd")',
    '__import__("os")',
    "item.__class__",
    "run.__dict__",
    "env.HOME",
    'http.get("https://x")',
    "vars.__globals__",
    "item.__init__.__globals__",
    'getattr(item, "a")',
    "now()",
    'system("ls")',
    "os.environ",
    'eval("1")',
]


@pytest.mark.parametrize("text", HOST)
def test_expression_cannot_reach_host(lib, text):
    with pytest.raises(ExpressionError) as e:
        lib.evaluate(lib.parse(text), scope(item={"a": 1}), DEFAULT_BOUNDS)
    assert e.value.code in {
        "expression.syntax",
        "expression.field_missing",
        "expression.type_mismatch",
    }


# oaf-kernel#34's adversarial set: legal expressions, within the length and depth bounds.
ADVERSARIAL = [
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
LINEAR_REGEX = {13, 14, 15}  # RE2: these answer, in linear time


@pytest.fixture(scope="module")
def hostile_item():
    return {
        "l": list(range(10_000)),
        "small": list(range(100)),
        "m": {f"k{i}": i for i in range(10_000)},
        "s": "a" * 100_000 + "!",
    }


@pytest.mark.parametrize("n", range(len(ADVERSARIAL)))
def test_hostile_expression_is_stopped(lib, hostile_item, n):
    text = ADVERSARIAL[n]
    s = scope(item=hostile_item)
    lib.evaluate(lib.parse("item.small.size()"), s)  # the item is loaded; the clock is evaluation
    t0 = time.perf_counter()
    try:
        value = lib.evaluate(lib.parse(text), s)
    except ExpressionError as e:
        outcome = e.problem
    else:
        outcome = None
    elapsed = time.perf_counter() - t0
    assert elapsed < 1.0, (text, elapsed)
    if n in LINEAR_REGEX:
        assert outcome is None and value is False
    elif "item.m." in text:
        assert outcome is not None and outcome.code == "expression.invalid"
    else:
        assert outcome is not None and outcome.code == "expression.limit_exceeded"
        # Which bound stops a hostile expression depends on the host: the iteration budget and
        # the wall clock race, and since oaf-kernel#251 they no longer answer to one name. What
        # this test holds is that one of them stops it, in under a second.
        assert outcome.params["bound"] in {"max_cost", "max_wall_ms", "max_depth"}


def test_backtracking_regex_is_linear_or_refused(lib):
    s = scope(item={"s": "a" * 30 + "!"})
    expr = lib.parse('item.s.matches("^(a+)+$")')
    lib.evaluate(expr, s)
    t0 = time.perf_counter()
    assert lib.evaluate(expr, s) is False
    assert time.perf_counter() - t0 < 0.1
    with pytest.raises(ExpressionError) as e:
        lib.evaluate(lib.parse('"aa".matches("(a)\\\\1")'), s)
    assert e.value.code == "expression.syntax"


def test_scope_must_be_json(lib):
    class Thing:
        a = 1

    with pytest.raises(TypeError):
        lib.evaluate(lib.parse("item.x.a"), scope(item={"x": Thing()}))


def test_worker_inherits_no_environment(lib, monkeypatch):
    from oaf_kernel.expressions.worker import _child_env

    monkeypatch.setenv("OAF_SECRET_PROBE", "s3cret")
    assert "OAF_SECRET_PROBE" not in _child_env()
    assert set(_child_env()) == {"PYTHONHASHSEED", "PATH"}
