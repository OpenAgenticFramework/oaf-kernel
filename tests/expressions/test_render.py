# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""ADR 0003 point 5: holes turn every JSON type into text."""

import pytest

from oaf_kernel.expressions import ExpressionError
from oaf_kernel.expressions.render import format_double, render_value, split

from .helpers import scope


@pytest.mark.parametrize(
    ("value", "text"),
    [
        ("a b", "a b"),
        (3.0, "3"),
        (3.5, "3.5"),
        (-0.25, "-0.25"),
        (1e21, "1000000000000000000000"),
        (1e-7, "0.0000001"),
        (2**53 + 1, "9007199254740993"),
        (True, "true"),
        (False, "false"),
        (None, ""),
        ([1.0, "a", None], '[1,"a",null]'),
        ({"b": 1.0, "a": [2.5]}, '{"a":[2.5],"b":1}'),
    ],
)
def test_text_holes_render_every_json_type(value, text):
    assert render_value(value) == text


def test_integral_double_renders_without_point_zero(lib):
    assert lib.render("Order {{ item.id }}", scope(item={"id": 3})) == "Order 3"
    assert lib.render("{{ item.price * item.qty }}", scope(item={"price": 1.25, "qty": 4})) == "5"


def test_holed_value_is_text_and_whole_value_keeps_its_type(lib):
    s = scope(item={"qty": 3, "ok": True})
    assert lib.evaluate(lib.parse("{{ item.qty }}"), s) == "3"
    assert lib.evaluate(lib.parse("item.qty"), s) == 3.0
    assert lib.evaluate(lib.parse("{{ item.ok }}"), s) == "true"


def test_maps_come_back_with_sorted_keys(lib):
    s = scope(item={"m": {"b": 1, "a": 2, "c": {"z": 1, "y": 2}}})
    got = lib.evaluate(lib.parse("item.m"), s)
    assert list(got) == ["a", "b", "c"] and list(got["c"]) == ["y", "z"]
    assert lib.render("{{ item.m }}", s) == '{"a":2,"b":1,"c":{"y":2,"z":1}}'


def test_split_offsets_and_unclosed_hole():
    parts = split("Hi {{ item.a }}!")
    assert [(p.kind, p.text, p.start) for p in parts] == [
        ("text", "Hi ", 0),
        ("hole", "item.a", 6),
        ("text", "!", 15),
    ]
    assert [p.text for p in split('{{ "}}" }}')] == ['"}}"']
    with pytest.raises(ExpressionError) as e:
        split("Order {{ item.id")
    assert e.value.code == "expression.syntax"
    assert e.value.problem.position.start == 6


def test_text_without_holes_renders_as_itself(lib):
    assert lib.render("plain text", scope()) == "plain text"


def test_format_double_specials():
    assert format_double(float("nan")) == "NaN"
    assert format_double(float("-inf")) == "-Infinity"


def test_hole_holding_nested_map_literal(lib):
    assert [p.text for p in split('{{ {"a": {"b": 1}} }}')] == ['{"a": {"b": 1}}']
    assert lib.render('{{ {"a": {"b": 1}} }}', scope()) == '{"a":{"b":1}}'
    assert lib.render('x {{ {"k": [1, {"z": "}}"}]} }} y', scope()) == 'x {"k":[1,{"z":"}}"}]} y'
