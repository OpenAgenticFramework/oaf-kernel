# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""check: problems against a scope shape, with positions, without evaluating."""

from oaf_kernel.expressions import ScopeShape, scope_shape_from_items

SHAPE = scope_shape_from_items(
    [
        {"name": "Ana", "qty": 3, "tags": ["a"], "customer": {"vip": True}, "m": {"a": 1}},
        {"name": "Luis", "qty": 2.5, "tags": [], "customer": {"vip": False}, "m": {}},
    ]
)


def _codes(problems):
    return [(p.code, p.position.start if p.position else None) for p in problems]


def test_check_reports_position_of_syntax_error(lib):
    expr = lib.parse("item.qty")
    problems = lib.check(expr.model_copy(update={"text": "item.qty +"}), SHAPE)
    assert [p.code for p in problems] == ["expression.syntax"]
    assert problems[0].position.start == 10
    problems = lib.check(expr.model_copy(update={"text": "Total {{ item.qty * }}"}), SHAPE)
    assert problems[0].code == "expression.syntax" and problems[0].position.start == 19


def test_check_reports_field_missing_against_sample_shape(lib):
    problems = lib.check(lib.parse("{{ item.email }}"), SHAPE)
    assert len(problems) == 1
    p = problems[0]
    assert p.code == "expression.field_missing" and p.params["field"] == "email"
    assert (p.position.start, p.position.end) == (3, 13)


def test_check_nested_and_index_paths(lib):
    assert lib.check(lib.parse("item.customer.vip"), SHAPE) == []
    assert _codes(lib.check(lib.parse('x {{ item.customer["tier"] }}'), SHAPE)) == [
        ("expression.field_missing", 5)
    ]


def test_presence_tests_are_not_missing_fields(lib):
    assert lib.check(lib.parse('has(item.email) ? item.email : "none"'), SHAPE) != []
    assert lib.check(lib.parse("has(item.email)"), SHAPE) == []
    assert lib.check(lib.parse('item.?email.orValue("none")'), SHAPE) == []


def test_check_reports_type_mismatch(lib):
    problems = lib.check(lib.parse("item.name * 2"), SHAPE)
    assert [p.code for p in problems] == ["expression.type_mismatch"]
    assert problems[0].position.start == 10
    assert lib.check(lib.parse("item.qty * 2 > 5"), SHAPE) == []
    assert lib.check(lib.parse("item.name.upper()"), SHAPE) == []


def test_check_refuses_comprehension_over_a_map_field(lib):
    problems = lib.check(lib.parse("item.m.map(k, k)"), SHAPE)
    assert [(p.code, p.params.get("reason")) for p in problems] == [
        ("expression.invalid", "map_comprehension")
    ]
    assert lib.check(lib.parse("item.tags.map(t, t)"), SHAPE) == []


def test_check_unknown_and_unavailable_variables(lib):
    unknown = lib.parse("item.a").model_copy(update={"text": "secrets.token"})
    assert _codes(lib.check(unknown, SHAPE)) == [("expression.syntax", 0)]
    assert _codes(lib.check(lib.parse("items.size()"), SHAPE)) == [("expression.syntax", 0)]
    all_items = ScopeShape(item=None, items=True)
    assert lib.check(lib.parse("items.size()"), all_items) == []
    assert _codes(lib.check(lib.parse("1 + item.qty"), all_items)) == [("expression.syntax", 4)]


def test_check_node_and_vars(lib):
    shape = ScopeShape(
        item=SHAPE.item,
        node={"fetch": {"type": "object", "properties": {"x": {"type": "number"}}}},
        vars={"threshold": {"type": "number"}},
    )
    assert lib.check(lib.parse("node.fetch[0].x > vars.threshold"), shape) == []
    assert [p.params["field"] for p in lib.check(lib.parse("node.other[0].x"), shape)] == ["other"]
    assert [p.params["field"] for p in lib.check(lib.parse("vars.limit"), shape)] == ["limit"]


def test_scope_shape_from_items():
    shape = scope_shape_from_items([{"a": 1, "b": "x"}, {"a": 2.5, "c": None, "big": 2**60}])
    props = shape.item["properties"]
    assert props["a"] == {"type": "number"}
    assert props["b"] == {"type": "string"} and props["c"] == {"type": "null"}
    assert props["big"] == {"type": "integer"}
    mixed = scope_shape_from_items([{"a": 1}, {"a": "x"}])
    assert mixed.item["properties"]["a"] == {"type": ["number", "string"]}


def test_field_missing_lists_the_fields_where_the_path_stopped(lib):
    # OpenAgenticFramework#628: the check names what is there, as the run-time error does.
    problems = lib.check(lib.parse("item.customer.gold"), SHAPE)
    assert [p.params["field"] for p in problems] == ["gold"]
    assert problems[0].params["available"] == ["vip"]
    top = lib.check(lib.parse("item.email"), SHAPE)
    assert top[0].params["available"] == ["customer", "m", "name", "qty", "tags"]
    assert "available_truncated" not in top[0].params


def test_field_missing_available_is_capped_at_fifty(lib):
    wide = scope_shape_from_items([{f"f{i:03}": i for i in range(60)}])
    problems = lib.check(lib.parse("item.nope"), wide)
    assert len(problems[0].params["available"]) == 50
    assert problems[0].params["available"][0] == "f000"
    assert problems[0].params["available_truncated"] is True


def test_open_object_accepts_any_field(lib):
    open_item = ScopeShape(item={"type": "object", "properties": {"data": {"type": "object"}}})
    assert lib.check(lib.parse("item.data.anything.at.all"), open_item) == []


def test_a_field_read_straight_off_a_node_is_a_list_problem(lib):
    # OpenAgenticFramework#628, live 2 Dec: ``node.feed.item.item.title`` passed every check and
    # failed the run with a bare ``expression.type_mismatch``. ``node.<step>`` is the list of that
    # step's output items, so a field cannot be read from it before an index.
    shape = ScopeShape(
        item={"type": "object", "properties": {"answer": {"type": "string"}}},
        node={
            "feed": {
                "type": "object",
                "properties": {
                    "item": {"type": "object", "properties": {"title": {"type": "string"}}}
                },
            }
        },
    )
    text = "Title: {{ node.feed.item.item.title }} / {{ item.answer }}"
    problems = lib.check(lib.parse(text), shape)
    assert [(p.code, p.params) for p in problems] == [
        (
            "expression.type_mismatch",
            {"reason": "node_output_is_list", "at": "node.feed", "field": "item", "type": "list"},
        )
    ]
    assert (problems[0].position.start, problems[0].position.end) == (10, 24)
    assert text[10:24] == "node.feed.item"
    assert lib.check(lib.parse("Title: {{ node.feed[0].item.title }}"), shape) == []
    # A step that does not exist is still the missing field it was.
    assert [p.params["field"] for p in lib.check(lib.parse("node.gone.x"), shape)] == ["gone"]
    bracketed = lib.check(lib.parse('node["feed"].item.title'), shape)
    assert [p.params["at"] for p in bracketed] == ["node.feed"]
    # A method call on the list is not a field read.
    assert lib.check(lib.parse("node.feed.size() > 0"), shape) == []
