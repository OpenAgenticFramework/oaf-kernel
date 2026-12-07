# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""``graph.validate`` (M08 section 2 *Graph rules*; P4S-3, P4S-11, P4S-22), one test per reason."""

from typing import Any

from oaf_kernel.contracts.m08_workflows import (
    GRAPH_REASONS,
    Edge,
    Expression,
    ExpressionError,
    GraphProblem,
    Node,
    NodeKindRef,
    Position,
    Problem,
    ScopeShape,
    TextRange,
    WorkflowGraph,
)
from oaf_kernel.workflows.graph import publish_refusal, validate
from oaf_kernel.workflows.node_kinds import CATALOGUE_V1

SETTINGS: dict[str, dict[str, Any]] = {
    "trigger.webhook": {},
    "trigger.manual": {},
    "data.filter": {"keep": "item.keep"},
    "logic.if": {"condition": "item.x"},
    "logic.loop": {},
    "output.respond_webhook": {},
    "human.approval": {"subject": "s"},
}


def n(spec: str, **settings: Any) -> Node:
    slug, node_id = spec.split(":")
    kind = CATALOGUE_V1.get(slug, 1)
    return Node(
        id=node_id,
        kind=NodeKindRef(slug=slug, version=1),
        settings={**SETTINGS.get(slug, {}), **settings},
        position=Position(x=0, y=0),
        mode=kind.default_mode if kind else "per_item",
    )


def e(a: str, b: str, ap: str = "main", bp: str = "main") -> Edge:
    return Edge(from_node=a, from_port=ap, to_node=b, to_port=bp)


def reasons(nodes: list[Node], edges: list[Edge] | None = None, **kw: Any) -> list[str]:
    return [
        p.reason
        for p in validate(WorkflowGraph(nodes=nodes, edges=edges or []), CATALOGUE_V1, **kw)
    ]


def test_a_valid_graph_has_no_problem() -> None:
    assert reasons([n("trigger.webhook:hook"), n("data.filter:f")], [e("hook", "f")]) == []


def test_duplicate_node_id() -> None:
    assert reasons([n("trigger.webhook:a"), n("data.filter:a")]) == ["duplicate_node_id"]


def test_unknown_node_kind_names_its_own_code() -> None:
    bad = n("data.filter:f").model_copy(update={"kind": NodeKindRef(slug="data.filter", version=9)})
    found = validate(WorkflowGraph(nodes=[n("trigger.webhook:h"), bad], edges=[]), CATALOGUE_V1)
    assert [(p.reason, p.code, p.message_key) for p in found] == [
        ("unknown_node_kind", "workflow.node_kind_not_found", "graph.unknown_node_kind")
    ]


def test_settings_invalid() -> None:
    assert reasons([n("trigger.webhook:h"), n("logic.if:i", condition=None)], [e("h", "i")]) == [
        "settings_invalid"
    ]


def test_no_entry_trigger() -> None:
    assert reasons([n("data.filter:f")]) == ["no_entry_trigger"]


def test_trigger_has_input() -> None:
    assert reasons([n("trigger.webhook:a"), n("trigger.manual:b")], [e("a", "b")]) == [
        "trigger_has_input"
    ]


def test_port_not_found_including_error_without_error_edge() -> None:
    assert reasons([n("trigger.webhook:h"), n("data.filter:f")], [e("h", "f", bp="nope")]) == [
        "port_not_found"
    ]
    assert reasons([n("trigger.webhook:h")], [e("h", "ghost")]) == ["port_not_found"]
    f = n("data.filter:f")
    g = n("data.filter:g")
    assert reasons([n("trigger.webhook:h"), f, g], [e("h", "f"), e("f", "g", ap="error")]) == [
        "port_not_found"
    ]
    f2 = f.model_copy(update={"on_error": "error_edge"})
    assert reasons([n("trigger.webhook:h"), f2, g], [e("h", "f"), e("f", "g", ap="error")]) == []


def test_cycle_outside_loop() -> None:
    nodes = [n("trigger.webhook:h"), n("data.filter:a"), n("data.filter:b")]
    assert reasons(nodes, [e("h", "a"), e("a", "b"), e("b", "a")]) == ["cycle_outside_loop"]
    assert reasons(nodes[:2], [e("h", "a"), e("a", "a")]) == ["cycle_outside_loop"]


def test_loop_body_back_to_loop_back_is_allowed_and_done_side_is_not() -> None:
    nodes = [n("trigger.webhook:h"), n("logic.loop:l"), n("data.filter:x")]
    body = [e("h", "l"), e("l", "x", ap="body"), e("x", "l", bp="loop_back")]
    assert reasons(nodes, body) == []
    done = [e("h", "l"), e("l", "x", ap="done"), e("x", "l", bp="loop_back")]
    assert reasons(nodes, done) == ["cycle_outside_loop"]


def test_respond_reachable_from_another_conflicts_on_exclusive_branches_not() -> None:
    chain = [n("trigger.webhook:h"), n("output.respond_webhook:r1"), n("output.respond_webhook:r2")]
    found = validate(WorkflowGraph(nodes=chain, edges=[e("h", "r1"), e("r1", "r2")]), CATALOGUE_V1)
    assert [(p.reason, p.node_id, p.code) for p in found] == [
        ("respond_paths_conflict", "r2", "workflow.duplicate_respond_node")
    ]
    branches = [
        n("trigger.webhook:h"),
        n("logic.if:i"),
        n("output.respond_webhook:yes"),
        n("output.respond_webhook:no"),
    ]
    edges = [e("h", "i"), e("i", "yes", ap="true"), e("i", "no", ap="false")]
    assert reasons(branches, edges) == []


def test_deadline_outcome_approve_is_its_own_reason() -> None:
    ask = n("human.approval:a", deadline_s=60, deadline_outcome="approve")
    assert reasons([n("trigger.webhook:h"), ask], [e("h", "a")]) == ["deadline_outcome_not_allowed"]
    for allowed in ("reject", "fail_run"):
        ok = n("human.approval:a", deadline_s=60, deadline_outcome=allowed)
        assert reasons([n("trigger.webhook:h"), ok], [e("h", "a")]) == []


class _Library:
    """A stand-in library for the graph rule's wiring only: refuses any text with ``!!``."""

    language_version = "test"

    def parse(self, text: str, bounds: Any = None) -> Expression:
        if "!!" in text:
            raise ExpressionError(
                Problem(
                    code="expression.syntax",
                    position=TextRange(start=0, end=2),
                    message_key="expression.syntax",
                )
            )
        return Expression(text=text, form="cel", language_version="test")

    def check(self, expr: Expression, scope_shape: ScopeShape) -> list[Problem]:
        if "missing" in expr.text:
            return [
                Problem(
                    code="expression.field_missing",
                    message_key="expression.field_missing",
                    params={"field": "missing", "item_index": 0},
                )
            ]
        return []

    def evaluate(self, *a: Any, **k: Any) -> Any:  # pragma: no cover
        raise AssertionError("validate never evaluates")

    def render(self, *a: Any, **k: Any) -> str:  # pragma: no cover
        raise AssertionError("validate never evaluates")


def test_expression_invalid_carries_the_expression_code_and_position() -> None:
    nodes = [n("trigger.webhook:h"), n("data.filter:f", keep="!!bad")]
    mapped = Edge(
        from_node="h",
        from_port="main",
        to_node="f",
        to_port="main",
        mapping={"fields": {"x": "item.missing"}},
    )  # type: ignore[arg-type]
    g = WorkflowGraph(nodes=nodes, edges=[mapped])
    assert validate(g, CATALOGUE_V1) == []  # without the library reason 10 is not checked
    found = validate(g, CATALOGUE_V1, library=_Library(), scope_shapes={"f": ScopeShape()})
    assert [(p.reason, p.code, p.message_key) for p in found] == [
        ("expression_invalid", "expression.syntax", "expression.syntax"),
        ("expression_invalid", "expression.field_missing", "expression.field_missing"),
    ]
    assert found[0].params["position"] == {"start": 0, "end": 2}
    assert found[1].edge_index == 0


def test_problems_come_in_the_contracts_order() -> None:
    nodes = [n("data.filter:a"), n("data.filter:a"), n("data.filter:b", keep=None)]
    found = reasons(nodes, [e("a", "ghost")])
    assert found == ["duplicate_node_id", "settings_invalid", "no_entry_trigger", "port_not_found"]
    assert found == sorted(found, key=GRAPH_REASONS.index)


def test_publish_refusal_codes() -> None:
    assert publish_refusal([]) is None
    respond = validate(
        WorkflowGraph(
            nodes=[
                n("trigger.webhook:h"),
                n("output.respond_webhook:a"),
                n("output.respond_webhook:b"),
            ],
            edges=[e("h", "a"), e("a", "b")],
        ),
        CATALOGUE_V1,
    )
    assert publish_refusal(respond)[0] == "workflow.duplicate_respond_node"  # type: ignore[index]
    unknown = n("data.filter:f").model_copy(update={"kind": NodeKindRef(slug="x.y", version=1)})
    only_kind = validate(
        WorkflowGraph(nodes=[n("trigger.webhook:h"), unknown], edges=[]), CATALOGUE_V1
    )
    assert publish_refusal(only_kind)[0] == "workflow.node_kind_not_found"  # type: ignore[index]
    both = validate(WorkflowGraph(nodes=[unknown], edges=[]), CATALOGUE_V1)
    assert publish_refusal(both)[0] == "workflow.graph_invalid"  # type: ignore[index]


def test_a_cycle_through_two_loops_back_edges_is_refused_and_nesting_is_not() -> None:
    nodes = [
        n("trigger.webhook:h"),
        n("logic.loop:a"),
        n("logic.loop:b"),
        n("data.filter:p"),
        n("data.filter:q"),
    ]
    crossed = [
        e("h", "a"),
        e("a", "p", ap="body"),
        e("p", "b", bp="loop_back"),
        e("b", "q", ap="body"),
        e("q", "a", bp="loop_back"),
    ]
    assert reasons(nodes, crossed) == ["cycle_outside_loop", "cycle_outside_loop"]
    nested = [
        e("h", "a"),
        e("a", "b", ap="body"),
        e("b", "p", ap="body"),
        e("p", "b", bp="loop_back"),
        e("b", "q", ap="done"),
        e("q", "a", bp="loop_back"),
    ]
    assert reasons(nodes, nested) == []


def test_a_loop_back_from_outside_the_body_is_refused() -> None:
    nodes = [n("trigger.webhook:h"), n("logic.loop:l"), n("data.filter:x")]
    assert reasons(nodes, [e("h", "l"), e("h", "x"), e("x", "l", bp="loop_back")]) == [
        "cycle_outside_loop"
    ]


def test_a_holed_setting_without_a_hole_is_literal_text() -> None:
    from oaf_kernel.workflows.node_kinds import expression_settings

    kind = CATALOGUE_V1.get("logic.stop_error", 1)
    assert kind is not None
    assert expression_settings(kind, n("logic.stop_error:s", message="plain")) == []
    assert expression_settings(kind, n("logic.stop_error:s", message="{{ item.a }}")) == [
        ("message", "{{ item.a }}")
    ]


def _mapped(a: str, b: str, **fields: str) -> Edge:
    return Edge(
        from_node=a, from_port="main", to_node=b, to_port="main", mapping={"fields": fields}
    )


def test_an_agent_node_whose_incoming_mapping_has_no_task_is_its_own_reason() -> None:
    """OpenAgenticFramework#534: the assistant mapped a webhook into its agent node as
    ``{question: item.question}``; the child ran with an empty message. A mapping without
    ``task`` is flagged, and so is an unmapped edge from a trigger whose items never carry it
    (schedule, email). An unmapped edge from a webhook, whose caller may post ``task``, or from a
    step that may have built ``task``, is left to the run-time check."""
    agent = n("agent.published:ask", agent_id="agt_" + "a" * 32)
    hook = n("trigger.webhook:h")
    wrong = reasons([hook, agent], [_mapped("h", "ask", question="item.question")])
    assert wrong == ["agent_task_missing"]
    assert reasons([hook, agent], [_mapped("h", "ask", task="item.question")]) == []
    assert reasons([hook, agent], [e("h", "ask")]) == []
    built = n("data.set:s", fields={"fields": {"task": "item.question"}})
    assert reasons([hook, built, agent], [e("h", "s"), e("s", "ask")]) == []
    assert reasons([n("trigger.manual:h"), agent], [e("h", "ask")]) == []
    for fixed in (n("trigger.schedule:h", time_zone="UTC", every_minutes=5), n("trigger.email:h")):
        assert reasons([fixed, agent], [e("h", "ask")]) == ["agent_task_missing"], fixed.kind
    [problem] = validate(
        WorkflowGraph(nodes=[hook, agent], edges=[_mapped("h", "ask", q="item.question")]),
        CATALOGUE_V1,
    )
    assert problem.node_id == "ask" and problem.edge_index == 0
    assert problem.code == "workflow.graph_invalid"
    assert problem.message_key == "graph.agent_task_missing"


def test_an_unmapped_edge_from_code_that_never_names_task_into_an_agent_is_flagged() -> None:
    """A schedule fed a code step that built ``{title, summary, link}`` into an agent with no
    mapping: the graph had no problem and the run failed ``step.agent_message_missing``. Code
    that names ``task`` (or ``input``, for a published agent) is left to the run-time check."""
    built = "def run(items):\n    return [{'title': i.get('title')} for i in items]"
    agent = n("agent.published:ask", agent_id="agt_" + "a" * 32)
    quick = n("agent.quick:ask")
    hook = n("trigger.webhook:h")
    edges = [e("h", "c"), e("c", "ask")]
    assert reasons([hook, n("data.code:c", source=built), agent], edges) == ["agent_task_missing"]
    assert "agent_task_missing" in reasons([hook, n("data.code:c", source=built), quick], edges)
    named = "def run(items):\n    return [{'task': i.get('title')} for i in items]"
    assert reasons([hook, n("data.code:c", source=named), agent], edges) == []
    assert "agent_task_missing" not in reasons([hook, n("data.code:c", source=named), quick], edges)
    structured = "def run(items):\n    return [{'input': {'title': i['title']}} for i in items]"
    assert reasons([hook, n("data.code:c", source=structured), agent], edges) == []
    assert "agent_task_missing" in reasons(
        [hook, n("data.code:c", source=structured), quick], edges
    )
    mapped = [e("h", "c"), _mapped("c", "ask", task="item.title")]
    assert reasons([hook, n("data.code:c", source=built), agent], mapped) == []


def test_a_published_agents_mapped_input_satisfies_rule_11_and_rule_12_needs_it() -> None:
    """OpenAgenticFramework#645: a published agent's mapped ``input`` object is its structured
    input, so rule 11 does not ask for ``task``; a quick agent still needs ``task``. Rule 12 flags
    an edge with no ``input`` into a node the caller marked as naming an agent with input fields,
    and nothing when the node is unmarked or the map is not given."""
    agent = n("agent.published:ask", agent_id="agt_" + "a" * 32)
    quick = n("agent.quick:ask")
    hook = n("trigger.webhook:h")
    structured = _mapped("h", "ask", input='{"title": item.title}')
    assert reasons([hook, agent], [structured]) == []
    assert "agent_task_missing" in reasons([hook, quick], [structured])

    def marked(edges: list[Edge], fields: bool) -> list[GraphProblem]:
        g = WorkflowGraph(nodes=[hook, agent], edges=edges)
        return validate(g, CATALOGUE_V1, agent_input_fields={"ask": fields})

    [problem] = marked([_mapped("h", "ask", task="item.title")], True)
    assert (problem.reason, problem.node_id, problem.edge_index) == (
        "agent_input_missing",
        "ask",
        0,
    )
    assert problem.code == "workflow.graph_invalid"
    assert problem.message_key == "graph.agent_input_missing"
    assert [p.reason for p in marked([e("h", "ask")], True)] == ["agent_input_missing"]
    assert marked([structured], True) == []
    assert marked([_mapped("h", "ask", task="item.title")], False) == []


def test_a_step_no_trigger_reaches_is_unreachable_and_names_the_step() -> None:
    """OpenAgenticFramework#649: hn -> merge -> classify, and separately digest -> save, with no
    edge classify -> digest. Both steps of the detached branch are ``node_unreachable``, each
    named; a trigger and a node of an unknown kind are not; with no trigger it is not checked."""
    nodes = [
        n("trigger.manual:hn"),
        n("data.filter:merge"),
        n("data.filter:classify"),
        n("data.filter:build_digest"),
        n("data.filter:save_digest"),
    ]
    edges = [e("hn", "merge"), e("merge", "classify"), e("build_digest", "save_digest")]
    problems = validate(WorkflowGraph(nodes=nodes, edges=edges), CATALOGUE_V1)
    assert [(p.reason, p.node_id) for p in problems] == [
        ("node_unreachable", "build_digest"),
        ("node_unreachable", "save_digest"),
    ]
    assert all(
        p.code == "workflow.graph_invalid" and p.message_key == "graph.node_unreachable"
        for p in problems
    )
    joined = [*edges, e("classify", "build_digest")]
    assert reasons(nodes, joined) == []
    # A second trigger is not a step anyone must reach.
    assert reasons([*nodes, n("trigger.manual:other")], joined) == []
    assert reasons([n("data.filter:a"), n("data.filter:b")], [e("a", "b")]) == ["no_entry_trigger"]
    assert reasons([n("trigger.manual:t"), n("nope.kind:x")]) == ["unknown_node_kind"]
