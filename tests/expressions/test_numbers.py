# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""ADR 0003 point 4: JSON numbers enter as doubles (big integers as int); mixed overloads."""

import pytest

from oaf_kernel.expressions import ExpressionError
from oaf_kernel.expressions.numbers import to_cel

from .helpers import scope


def _eval(lib, text, item=None):
    return lib.evaluate(lib.parse(text), scope(item=item or {}))


def test_json_numbers_enter_as_doubles_except_big_integers():
    assert to_cel({"a": 3, "b": 2**53, "c": 2**53 + 1, "d": -(2**53) - 1, "e": True}) == {
        "a": 3.0,
        "b": float(2**53),
        "c": 2**53 + 1,
        "d": -(2**53) - 1,
        "e": True,
    }
    assert type(to_cel(3)) is float and type(to_cel(2**53 + 1)) is int and to_cel(True) is True


@pytest.mark.parametrize(
    ("text", "item", "want"),
    [
        ("item.price * item.qty", {"price": 2.5, "qty": 3}, 7.5),
        ("item.qty * 2", {"qty": 3}, 6.0),
        ("2 * item.qty", {"qty": 3}, 6.0),
        ("item.total / 2", {"total": 3}, 1.5),
        ("10 - item.a", {"a": 2.5}, 7.5),
        ("item.a + 1", {"a": 1.5}, 2.5),
        ("item.n % 3", {"n": -7}, -1.0),
        ("item.a % item.b", {"a": 7, "b": 4}, 3.0),
        ("item.amount > 100", {"amount": 150}, True),
        ("item.amount == 100", {"amount": 100}, True),
        ("item.big + 1", {"big": 2**53 + 1}, 2**53 + 2),
        ("7 / 2", {}, 3),
    ],
)
def test_mixed_int_double_arithmetic(lib, text, item, want):
    got = _eval(lib, text, item)
    assert got == want and type(got) is type(want)


def test_division_by_zero_and_overflow_are_item_errors(lib):
    for text in ("item.n % 0", "1 / 0", "9223372036854775807 + 1"):
        with pytest.raises(ExpressionError) as e:
            _eval(lib, text, {"n": 5})
        assert e.value.code == "expression.type_mismatch"
        assert e.value.problem.params["reason"] == "evaluation"
