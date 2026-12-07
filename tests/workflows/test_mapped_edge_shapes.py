# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""A step after a mapped edge is checked against what it receives (OpenAgenticFramework#628).

At run time the orchestrator applies an edge's mapping before the step runs: each delivered item
becomes exactly ``{key: <the key's expression over the upstream item>}``, and the step's settings
are evaluated over those mapped items (oaf-orchestrator ``interpreter/mapping.py``
``apply_mapping``, called per delivering edge in ``interpreter.py`` ``_on_inputs_resolved``). So
the draft check reads the mapping's keys for the step, and the upstream item for the mapping's own
expressions. These go through ``draft_scope_shapes`` and ``validate`` together, with the real
expression library, exactly as oaf-api's ``problems`` and the M08 fake call them.
"""

from typing import Any

from oaf_kernel.contracts.m08_workflows import (
    Edge,
    GraphProblem,
    Mapping,
    Node,
    NodeKindRef,
    Position,
    WorkflowGraph,
    WorkflowSettings,
)
from oaf_kernel.expressions import CelExpressionLibrary
from oaf_kernel.workflows.graph import validate
from oaf_kernel.workflows.node_kinds import CATALOGUE_V1
from oaf_kernel.workflows.shapes import draft_scope_shapes

LIBRARY = CelExpressionLibrary()
AGENT_FIELDS = ["answer", "data", "files", "run"]  # an agent step's output item (M09 section 9)


def _node(node_id: str, slug: str, **settings: object) -> Node:
    kind = CATALOGUE_V1.get(slug, 1)
    assert kind is not None
    return Node(
        id=node_id,
        kind=NodeKindRef(slug=slug, version=1),
        settings=dict(settings),
        position=Position(x=0, y=0),
        mode=kind.default_mode,
    )


def _edge(a: str, b: str, fields: dict[str, str] | None = None) -> Edge:
    mapping = None if fields is None else Mapping(fields=fields)
    return Edge(from_node=a, from_port="main", to_node=b, to_port="main", mapping=mapping)


def _graph(content: str, fields: dict[str, str] | None) -> WorkflowGraph:
    """manual trigger -> agent -> write_file, the edge into the file step mapped by ``fields``."""
    return WorkflowGraph(
        nodes=[
            _node("start", "trigger.manual"),
            _node("agent", "agent.published", agent_id="agt_x"),
            _node("file", "output.write_file", name="out.md", content=content),
        ],
        edges=[
            _edge("start", "agent", {"task": "'write it'"}),
            _edge("agent", "file", fields),
        ],
    )


def _expression_problems(
    graph: WorkflowGraph, sampled: dict[str, dict[str, Any]] | None = None
) -> list[GraphProblem]:
    shapes = draft_scope_shapes(graph, WorkflowSettings(), CATALOGUE_V1, sampled or {})
    found = validate(graph, CATALOGUE_V1, library=LIBRARY, scope_shapes=shapes)
    return [p for p in found if p.reason == "expression_invalid"]


def _summary(p: GraphProblem) -> tuple[Any, ...]:
    return (p.node_id, p.edge_index, p.params["setting"], p.params["field"], p.params["available"])


def test_a_mapped_field_referenced_after_a_mapped_edge_is_no_problem() -> None:
    # The step receives {content}, so item.content is right; and the mapping's own item.answer
    # reads the agent's output, which has it.
    assert _expression_problems(_graph("item.content", {"content": "item.answer"})) == []
    # Control: the same graph is checked, so a field the mapping lacks is reported.
    found = _expression_problems(_graph("item.nothing", {"content": "item.answer"}))
    assert [_summary(p) for p in found] == [("file", None, "content", "nothing", ["content"])]


def test_an_unmapped_upstream_field_after_a_mapped_edge_names_the_mapped_keys() -> None:
    # item.answer exists upstream but the mapping dropped it: at run time the step's item is
    # {content, title} and item.answer fails, so the draft says so and lists what it does have.
    found = _expression_problems(
        _graph("item.answer", {"content": "item.answer", "title": "item.data"})
    )
    assert [(p.code, *_summary(p)) for p in found] == [
        ("expression.field_missing", "file", None, "content", "answer", ["content", "title"])
    ]


def test_the_mappings_own_expressions_are_checked_against_the_upstream_item() -> None:
    # The mapping reads the agent's item, not its own keys: item.content does not exist there.
    found = _expression_problems(_graph("item.content", {"content": "item.content"}))
    assert [(p.code, *_summary(p)) for p in found] == [
        ("expression.field_missing", "file", 1, "mapping.content", "content", AGENT_FIELDS)
    ]


def test_an_unmapped_edge_still_checks_the_step_against_the_upstream_item() -> None:
    assert _expression_problems(_graph("item.answer", None)) == []
    found = _expression_problems(_graph("item.content", None))
    assert [(p.code, *_summary(p)) for p in found] == [
        ("expression.field_missing", "file", None, "content", "content", AGENT_FIELDS)
    ]


def test_a_mapped_edge_gives_its_step_a_shape_even_when_the_upstream_has_none() -> None:
    # A webhook's item is whatever its caller posted (no declared shape), but after a mapping the
    # step's item is exactly the mapping's keys whatever was posted.
    graph = WorkflowGraph(
        nodes=[
            _node("hook", "trigger.webhook"),
            _node("file", "output.write_file", name="out.md", content="item.body"),
        ],
        edges=[_edge("hook", "file", {"text": "item.body"})],
    )
    found = _expression_problems(graph)
    assert [(p.code, *_summary(p)) for p in found] == [
        ("expression.field_missing", "file", None, "content", "body", ["text"])
    ]
    shapes = draft_scope_shapes(graph, WorkflowSettings(), CATALOGUE_V1, {})
    assert shapes["file"].item == {"type": "object", "properties": {"text": {}}}
    assert shapes.edges == {}  # the mapping reads an item of unknown shape: only parsed


def test_a_pinned_sample_upstream_is_what_the_mapping_reads() -> None:
    graph = _graph("item.content", {"content": "item.answer"})
    sampled = {"agent": {"type": "object", "properties": {"text": {"type": "string"}}}}
    shapes = draft_scope_shapes(graph, WorkflowSettings(), CATALOGUE_V1, sampled)
    assert shapes["file"].item == {"type": "object", "properties": {"content": {}}}
    assert shapes.edges[1].item == sampled["agent"]
    found = validate(graph, CATALOGUE_V1, library=LIBRARY, scope_shapes=shapes)
    assert [_summary(p) for p in found if p.reason == "expression_invalid"] == [
        ("file", 1, "mapping.content", "answer", ["text"])
    ]


def test_edges_into_one_step_that_disagree_leave_it_unshaped() -> None:
    # Two edges from one switch, one mapped and one not: the step's items come from either, so no
    # single shape is what it receives, and its expressions are only parsed. The switch has a
    # pinned sample, so a check that ignored the mapping would shape the step from it.
    graph = WorkflowGraph(
        nodes=[
            _node("start", "trigger.manual"),
            _node("agent", "agent.published", agent_id="agt_x"),
            _node("pick", "logic.if", condition="true"),
            _node("file", "output.write_file", name="out.md", content="item.nothing"),
        ],
        edges=[
            _edge("start", "agent", {"task": "'x'"}),
            _edge("agent", "pick"),
            Edge(
                from_node="pick",
                from_port="true",
                to_node="file",
                to_port="main",
                mapping=Mapping(fields={"content": "item.answer"}),
            ),
            Edge(from_node="pick", from_port="false", to_node="file", to_port="main"),
        ],
    )
    shapes = draft_scope_shapes(graph, WorkflowSettings(), CATALOGUE_V1, PICK_SAMPLE)
    assert "file" not in shapes
    assert _expression_problems(graph, PICK_SAMPLE) == []


PICK_SAMPLE = {"pick": {"type": "object", "properties": {"answer": {"type": "string"}}}}


def _two_mapped(true_keys: list[str], false_keys: list[str]) -> WorkflowGraph:
    def into_file(port: str, keys: list[str]) -> Edge:
        mapping = Mapping(fields={k: "item.answer" for k in keys})
        return Edge(
            from_node="pick", from_port=port, to_node="file", to_port="main", mapping=mapping
        )

    return WorkflowGraph(
        nodes=[
            _node("start", "trigger.manual"),
            _node("agent", "agent.published", agent_id="agt_x"),
            _node("pick", "logic.if", condition="true"),
            _node("file", "output.write_file", name="out.md", content="item.text"),
        ],
        edges=[
            _edge("start", "agent", {"task": "'x'"}),
            _edge("agent", "pick"),
            into_file("true", true_keys),
            into_file("false", false_keys),
        ],
    )


def test_mapped_edges_into_one_step_agree_only_when_their_keys_do() -> None:
    same = _two_mapped(["content"], ["content"])
    found = _expression_problems(same, PICK_SAMPLE)
    assert [_summary(p) for p in found] == [("file", None, "content", "text", ["content"])]
    # Different keys: an item from either edge may lack a key, so no one shape; only parsed.
    different = _two_mapped(["content"], ["content", "text"])
    shapes = draft_scope_shapes(different, WorkflowSettings(), CATALOGUE_V1, PICK_SAMPLE)
    assert "file" not in shapes
    assert _expression_problems(different, PICK_SAMPLE) == []


def test_a_sorts_key_reads_the_item_although_the_sort_runs_for_all_items() -> None:
    # data.sort and data.aggregate run once for all items but evaluate their settings per item,
    # so ``item`` is in scope for them, mapped edge or not.
    mapped = WorkflowGraph(
        nodes=[_node("hook", "trigger.webhook"), _node("sort", "data.sort", key="item.rank")],
        edges=[_edge("hook", "sort", {"rank": "item.score"})],
    )
    assert _expression_problems(mapped) == []
    wrong = mapped.model_copy(
        update={"nodes": [mapped.nodes[0], _node("sort", "data.sort", key="item.score")]}
    )
    assert [_summary(p) for p in _expression_problems(wrong)] == [
        ("sort", None, "key", "score", ["rank"])
    ]
    feed = _node("feed", "trigger.watcher", source="rss", url="https://x")
    unmapped = WorkflowGraph(
        nodes=[feed, _node("total", "data.aggregate", op="count", group_by="item.item.title")],
        edges=[_edge("feed", "total")],
    )
    assert _expression_problems(unmapped) == []
    shapes = draft_scope_shapes(unmapped, WorkflowSettings(), CATALOGUE_V1, {})
    assert shapes["total"].items is False and shapes["total"].item is not None


def test_the_live_rss_draft_reads_a_field_straight_off_a_node_list() -> None:
    # The 2 Dec live build (revision 11): feed watcher -> agent -> write_file, the file content
    # reading the feed step as if it were one item. It passed the draft check and failed the run
    # with a bare expression.type_mismatch; node.feed is the list of the feed step's items.
    graph = WorkflowGraph(
        nodes=[
            _node("feed", "trigger.watcher", source="rss", url="https://example.test/rss"),
            _node("classify", "agent.published", agent_id="agt_x"),
            _node(
                "save",
                "output.write_file",
                name="news-item.txt",
                content=(
                    "Title: {{ node.feed.item.item.title }}\n"
                    "Link: {{ node.feed.item.item.link }}\nTopic: {{ item.answer }}"
                ),
            ),
        ],
        edges=[
            _edge("feed", "classify", {"task": "item.item.title + ' ' + item.item.summary"}),
            _edge("classify", "save"),
        ],
    )
    found = _expression_problems(graph)
    assert [
        (p.node_id, p.params["setting"], p.code, p.params["expression_reason"]) for p in found
    ] == [
        ("save", "content", "expression.type_mismatch", "node_output_is_list"),
        ("save", "content", "expression.type_mismatch", "node_output_is_list"),
    ]
    assert {(p.params["at"], p.params["field"], p.params["type"]) for p in found} == {
        ("node.feed", "item", "list")
    }


def test_an_expression_problem_with_its_own_reason_is_reported_not_raised() -> None:
    # ``expression.invalid`` with reason ``map_comprehension`` used to raise a TypeError out of
    # validate (two values for ``reason``), so the draft could not be checked at all.
    sampled = {"agent": {"type": "object", "properties": {"data": {"type": "object"}}}}
    found = _expression_problems(_graph("item.data.map(x, x)", None), sampled)
    assert [(p.code, p.params["expression_reason"]) for p in found] == [
        ("expression.invalid", "map_comprehension")
    ]
