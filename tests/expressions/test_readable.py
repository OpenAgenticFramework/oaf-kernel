# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""Simple cases read as written; the language version is pinned; results never vary."""

from importlib.metadata import version

import pytest

from oaf_kernel.expressions import (
    LANGUAGE_VERSION,
    CelExpressionLibrary,
    HoledText,
    WholeExpression,
    engine,
    parse_mapping_value,
)
from oaf_kernel.expressions import version as language
from oaf_kernel.expressions.worker import WorkerPool

from .helpers import scope

READABLE = [
    ("{{ item.customer.name }}", {"customer": {"name": "Ana"}}, "Ana"),
    ("{{ item.first }} {{ item.last }}", {"first": "Ana", "last": "Diaz"}, "Ana Diaz"),
    ("item.amount > 100", {"amount": 150}, True),
    ("item.qty * 2", {"qty": 3}, 6.0),
    ('has(item.vip) ? "VIP" : "standard"', {}, "standard"),
    ("Order {{ item.id }}", {"id": 42}, "Order 42"),
]


@pytest.mark.parametrize(("text", "item", "want"), READABLE)
def test_simple_cases_a_non_programmer_writes(lib, text, item, want):
    got = lib.evaluate(lib.parse(text), scope(item=item))
    assert got == want and type(got) is type(want)


def test_language_version_is_pinned_to_the_implementation():
    assert LANGUAGE_VERSION == "cel-1" == CelExpressionLibrary.language_version
    assert version(language.IMPLEMENTATION) == language.IMPLEMENTATION_VERSION
    # A changed implementation version or function signature without a new LANGUAGE_VERSION.
    assert (
        language.fingerprint(engine.signatures())
        == language.LANGUAGE_FINGERPRINTS[LANGUAGE_VERSION]
    )


def test_parse_records_the_language_version(lib):
    expr = lib.parse("item.a")
    assert expr.language_version == LANGUAGE_VERSION and expr.form == "cel"
    assert lib.parse("x {{ item.a }}").form == "holed"


def test_other_language_version_is_not_evaluated(lib):
    expr = lib.parse("1").model_copy(update={"language_version": "cel-0"})
    with pytest.raises(ValueError):
        lib.evaluate(expr, scope())


def test_parse_mapping_value():
    whole = parse_mapping_value("item.qty * 2")
    assert isinstance(whole, WholeExpression) and whole.expression.form == "cel"
    holed = parse_mapping_value("Hi {{ item.name }}, {{ item.qty }}")
    assert isinstance(holed, HoledText)
    t = holed.expression.text
    assert [t[h.start : h.end] for h in holed.holes] == ["item.name", "item.qty"]


DETERMINISM = [
    ("{{ item.m }}", {"m": {"b": 1, "a": 2, "c": 3}}),
    ("item.m", {"m": {"b": 1, "a": 2, "c": 3}}),
    ("item.l.map(x, x * 2)", {"l": [3, 1, 2]}),
    ("date_format(timestamp(run.started_at), '%Y-%m-%d %H:%M')", {}),
    ("item.s.split(',').join('-')", {"s": "a,b,c"}),
]


def test_same_input_same_output_every_attempt():
    # Fresh worker processes each round: no clock, no randomness, no map order leaks through.
    results = []
    for _ in range(3):
        pool = WorkerPool(size=1)
        try:
            lib = CelExpressionLibrary(pool=pool)
            row = []
            for text, item in DETERMINISM:
                v = lib.evaluate(lib.parse(text), scope(item=item))
                row.append(repr(v) + repr(list(v) if isinstance(v, dict) else None))
            results.append(row)
        finally:
            pool.close()
    assert results[0] == results[1] == results[2]
