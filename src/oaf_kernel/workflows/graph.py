# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""The graph rules (M08 section 2 *Graph rules*; P4S-3, P4S-11, P4S-22).

``validate`` is pure. It runs on every draft save, where its problems are warnings and the save is
kept, and at publish, where any problem refuses. It returns every problem it finds, ordered by
reason in the order the contract checks them, then by node or edge position.

Reason 10 (``expression_invalid``) needs the expression library, which is phase 4 Task 2: pass
``library`` and every expression in a setting or a mapping is parsed (and checked against
``scope_shapes[node_id]`` when one is given). Without ``library`` reason 10 is not checked, and the
caller that publishes must not publish without it (the fake refuses to, M08 section 6). Given
``draft_scope_shapes``' answer, a node's settings are checked against what the node receives and an
edge's mapping against the item its source emits (OpenAgenticFramework#628).
"""

import re
from collections import defaultdict
from collections.abc import Iterable, Mapping

from oaf_kernel.contracts.m08_workflows import (
    GRAPH_REASON_CODES,
    GRAPH_REASONS,
    Edge,
    ExpressionError,
    ExpressionLibrary,
    FrozenWorkflow,
    GraphProblem,
    GraphReason,
    Node,
    Problem,
    ScopeShape,
    WorkflowGraph,
)
from oaf_kernel.workflows.node_kinds import (
    NodeKind,
    NodeKindCatalogue,
    expression_settings,
    ports,
    settings_errors,
)
from oaf_kernel.workflows.shapes import DraftScopeShapes

__all__ = ["publish_refusal", "validate"]

_ORDER = {reason: i for i, reason in enumerate(GRAPH_REASONS)}
_AGENT_SLUGS = frozenset({"agent.published", "agent.quick"})
_NO_TASK_TRIGGERS = frozenset({"trigger.schedule", "trigger.email"})
#: The item fields that give each agent kind its message (``task``) or its structured input.
_MESSAGE_FIELDS = {
    "agent.quick": re.compile(r"\btask\b"),
    "agent.published": re.compile(r"\b(?:task|input)\b"),
}


def _problem(
    reason: GraphReason,
    *,
    node_id: str | None = None,
    edge_index: int | None = None,
    code: str | None = None,
    **params: object,
) -> GraphProblem:
    if reason == "expression_invalid":
        assert code is not None
        key = code
    else:
        code = GRAPH_REASON_CODES[reason]
        key = f"graph.{reason}"
    return GraphProblem(
        code=code,
        reason=reason,
        node_id=node_id,
        edge_index=edge_index,
        message_key=key,
        params=dict(params),
    )


def _reachable(start: Iterable[str], succ: Mapping[str, set[str]]) -> set[str]:
    seen: set[str] = set()
    stack = list(start)
    while stack:
        n = stack.pop()
        if n in seen:
            continue
        seen.add(n)
        stack.extend(succ.get(n, ()))
    return seen


def _cycles(nodes: list[str], succ: Mapping[str, set[str]]) -> list[list[str]]:
    """Strongly connected components with a cycle (Tarjan, iterative), each in node order."""
    index: dict[str, int] = {}
    low: dict[str, int] = {}
    on_stack: set[str] = set()
    stack: list[str] = []
    found: list[list[str]] = []
    counter = 0
    for root in nodes:
        if root in index:
            continue
        work: list[tuple[str, list[str]]] = [(root, sorted(succ.get(root, ())))]
        index[root] = low[root] = counter
        counter += 1
        stack.append(root)
        on_stack.add(root)
        while work:
            node, children = work[-1]
            if children:
                child = children.pop(0)
                if child not in index:
                    index[child] = low[child] = counter
                    counter += 1
                    stack.append(child)
                    on_stack.add(child)
                    work.append((child, sorted(succ.get(child, ()))))
                elif child in on_stack:
                    low[node] = min(low[node], index[child])
                continue
            work.pop()
            if work:
                parent = work[-1][0]
                low[parent] = min(low[parent], low[node])
            if low[node] == index[node]:
                component: list[str] = []
                while True:
                    member = stack.pop()
                    on_stack.discard(member)
                    component.append(member)
                    if member == node:
                        break
                if len(component) > 1 or node in succ.get(node, ()):
                    order = {n: i for i, n in enumerate(nodes)}
                    found.append(sorted(component, key=lambda n: order.get(n, 0)))
    return found


def validate(
    frozen_or_draft: FrozenWorkflow | WorkflowGraph,
    catalogue: NodeKindCatalogue,
    *,
    library: ExpressionLibrary | None = None,
    scope_shapes: Mapping[str, ScopeShape] | None = None,
    agent_input_fields: Mapping[str, bool] | None = None,
) -> list[GraphProblem]:
    """Every problem of the graph, ordered by reason (section 2's order), then by position.

    ``agent_input_fields`` (node id -> whether the agent an ``agent.published`` node names declares
    an ``input_schema``) turns on reason 12; a node absent from it is not checked by that rule."""
    nodes: list[Node] = list(frozen_or_draft.nodes)
    edges: list[Edge] = list(frozen_or_draft.edges)
    problems: list[GraphProblem] = []

    # 1. duplicate_node_id
    seen: set[str] = set()
    for node in nodes:
        if node.id in seen:
            problems.append(_problem("duplicate_node_id", node_id=node.id))
        seen.add(node.id)

    # The first node of each id is the one the other rules read.
    by_id: dict[str, Node] = {}
    for node in nodes:
        by_id.setdefault(node.id, node)
    kinds: dict[str, NodeKind] = {}

    # 2. unknown_node_kind
    for node in by_id.values():
        kind = catalogue.get(node.kind.slug, node.kind.version)
        if kind is None:
            problems.append(_problem("unknown_node_kind", node_id=node.id, kind=str(node.kind)))
        else:
            kinds[node.id] = kind

    # 3. settings_invalid
    for node_id, kind in kinds.items():
        errors = settings_errors(kind, by_id[node_id])
        if errors:
            problems.append(_problem("settings_invalid", node_id=node_id, errors=errors))

    # 4. no_entry_trigger
    triggers = {n for n, k in kinds.items() if k.group == "trigger"}
    if not triggers:
        problems.append(_problem("no_entry_trigger"))

    # 5. trigger_has_input
    for i, edge in enumerate(edges):
        if edge.to_node in triggers:
            problems.append(_problem("trigger_has_input", node_id=edge.to_node, edge_index=i))

    # 6. port_not_found. An edge touching a node of an unknown kind has no ports to check
    # against; that node is already reported.
    node_ports = {n: ports(k, by_id[n]) for n, k in kinds.items()}
    valid_edges: list[tuple[int, Edge]] = []
    for i, edge in enumerate(edges):
        if edge.to_node in triggers:
            continue  # reported once, as trigger_has_input
        ok = True
        for end, port, side in (
            (edge.from_node, edge.from_port, 1),
            (edge.to_node, edge.to_port, 0),
        ):
            if end not in by_id:
                ok = False
            elif end in node_ports and port not in node_ports[end][side]:
                ok = False
        if not ok:
            problems.append(_problem("port_not_found", node_id=edge.from_node, edge_index=i))
        else:
            valid_edges.append((i, edge))

    # 7. cycle_outside_loop. Edges into a loop's ``loop_back`` are the only way back; without
    # them the graph must be acyclic. A ``loop_back`` edge is a cycle outside the loop when its
    # source is reachable from the loop through anything but the ``body`` port.
    loops = {n for n, k in kinds.items() if k.slug == "logic.loop"}
    forward: dict[str, set[str]] = defaultdict(set)
    back_edges: list[tuple[int, Edge]] = []
    for i, edge in valid_edges:
        if edge.to_node in loops and edge.to_port == "loop_back":
            back_edges.append((i, edge))
        else:
            forward[edge.from_node].add(edge.to_node)
    order = list(by_id)
    for component in _cycles(order, forward):
        problems.append(_problem("cycle_outside_loop", node_id=component[0], nodes=component))
    for i, edge in back_edges:
        # Per loop: the edge's source must be inside this loop's own body (reached from its
        # ``body`` port without passing a back edge), and not reached from its other outputs.
        # Checking every loop on its own catches a cycle that runs through two loops' back
        # edges, which an acyclic remainder alone does not.
        loop = edge.to_node
        body_starts = {
            e.to_node for _, e in valid_edges if e.from_node == loop and e.from_port == "body"
        }
        other_starts = {
            e.to_node for _, e in valid_edges if e.from_node == loop and e.from_port != "body"
        }
        inside = _reachable(body_starts, forward)
        if (
            edge.from_node == loop
            or edge.from_node not in inside
            or edge.from_node in _reachable(other_starts, forward)
        ):
            problems.append(
                _problem("cycle_outside_loop", node_id=loop, edge_index=i, nodes=[loop])
            )

    # 8. respond_paths_conflict (P4S-3): one respond node reachable from another.
    responders = [n for n in order if kinds.get(n) and kinds[n].slug == "output.respond_webhook"]
    for first in responders:
        after = _reachable(forward.get(first, ()), forward)
        for second in responders:
            if second != first and second in after:
                problems.append(
                    _problem("respond_paths_conflict", node_id=second, reachable_from=first)
                )

    # 9. deadline_outcome_not_allowed (R25, P4S-11)
    for node_id, kind in kinds.items():
        if kind.group == "human" and by_id[node_id].settings.get("deadline_outcome") == "approve":
            problems.append(_problem("deadline_outcome_not_allowed", node_id=node_id))

    # 10. expression_invalid
    if library is not None:
        shapes = scope_shapes or {}
        texts: list[tuple[str | None, int | None, str, str]] = []
        for node_id, kind in kinds.items():
            texts.extend(
                (node_id, None, path, text)
                for path, text in expression_settings(kind, by_id[node_id])
            )
        for i, edge in valid_edges:
            if edge.mapping is not None:
                texts.extend(
                    (edge.to_node, i, f"mapping.{k}", v) for k, v in edge.mapping.fields.items()
                )
        # A mapping reads the item its edge's source emits, not what the step receives (the
        # mapping's own keys): ``draft_scope_shapes`` gives those per edge. A plain mapping of
        # node shapes has none, and its mappings are checked against the step's shape as before.
        edge_shapes = shapes.edges if isinstance(shapes, DraftScopeShapes) else None
        for owner, edge_index, path, text in texts:
            try:
                expr = library.parse(text)
            except ExpressionError as exc:
                problems.append(_expression_problem(exc.problem, owner, edge_index, path))
                continue
            if edge_shapes is not None and edge_index is not None:
                shape = edge_shapes.get(edge_index)
            else:
                shape = shapes.get(owner or "")
            if shape is not None:
                for found in library.check(expr, shape):
                    problems.append(_expression_problem(found, owner, edge_index, path))

    # 11. agent_task_missing (OpenAgenticFramework#534): an agent node's message is the mapped
    # ``task``. An edge into one whose mapping names other fields, or an unmapped edge straight
    # from a schedule or email trigger (whose items have a fixed shape with no ``task``), gives
    # the child no message, and the step fails ``step.agent_message_missing`` at run time. A
    # webhook's item is the object its caller posted, which may carry ``task`` itself; manual,
    # api and workflow triggers carry the caller's input, and a watcher the watched source's
    # items: an unmapped edge from those is left to the run-time check. A code step's items are
    # what its code returns, so an unmapped edge from one whose code never names ``task`` (or
    # ``input``, for a published agent) is flagged; code that only passes items on maps
    # ``task = item.task``.
    agents = {n for n, k in kinds.items() if k.slug in _AGENT_SLUGS}
    for i, edge in valid_edges:
        if edge.to_node not in agents:
            continue
        source = kinds.get(edge.from_node)
        if edge.mapping is not None:
            fields = edge.mapping.fields
            # OpenAgenticFramework#645: a published agent's mapped ``input`` object is its
            # structured input, and needs no message.
            structured = by_id[edge.to_node].kind.slug == "agent.published" and "input" in fields
            missing = "task" not in fields and not structured
        elif source is not None and source.slug == "data.code":
            code = str(by_id[edge.from_node].settings.get("source", ""))
            fields_named = _MESSAGE_FIELDS[by_id[edge.to_node].kind.slug].search(code)
            missing = fields_named is None
        else:
            missing = source is not None and source.slug in _NO_TASK_TRIGGERS
        if missing:
            problems.append(_problem("agent_task_missing", node_id=edge.to_node, edge_index=i))

    # 12. agent_input_missing (OpenAgenticFramework#645): an agent with input fields refuses a
    # message, so an edge into its node must map ``input``. Only for nodes the caller marked.
    marked = agent_input_fields or {}
    for i, edge in valid_edges:
        kind = kinds.get(edge.to_node)
        if kind is None or kind.slug != "agent.published" or not marked.get(edge.to_node):
            continue
        if edge.mapping is None or "input" not in edge.mapping.fields:
            problems.append(_problem("agent_input_missing", node_id=edge.to_node, edge_index=i))

    # 13. node_unreachable (OpenAgenticFramework#649): a step no edge path from a trigger reaches
    # never runs, so a run "succeeds" without it. Every edge between two existing nodes is a
    # path, whatever its ports, so a step whose only edge rule 6 reports is not reported twice.
    # Not checked without a trigger (rule 4) or for a node of an unknown kind (rule 2).
    if triggers:
        every: dict[str, set[str]] = defaultdict(set)
        for edge in edges:
            if edge.from_node in by_id and edge.to_node in by_id:
                every[edge.from_node].add(edge.to_node)
        reached = _reachable(triggers, every)
        for node_id in order:
            if node_id in kinds and node_id not in triggers and node_id not in reached:
                problems.append(_problem("node_unreachable", node_id=node_id))

    problems.sort(key=lambda p: _ORDER[p.reason])  # stable: position order within a reason
    return problems


def _expression_problem(
    problem: Problem, node_id: str | None, edge_index: int | None, path: str
) -> GraphProblem:
    position = None if problem.position is None else problem.position.model_dump()
    # The expression problem's own ``reason`` (``map_comprehension``, ``node_output_is_list``) is
    # not the graph problem's reason, which is ``expression_invalid``: passed through as
    # ``reason`` it was a TypeError, so the draft could not be validated at all.
    params = dict(problem.params)
    if "reason" in params:
        params["expression_reason"] = params.pop("reason")
    return _problem(
        "expression_invalid",
        node_id=node_id,
        edge_index=edge_index,
        code=problem.code,
        setting=path,
        position=position,
        **params,
    )


def publish_refusal(problems: list[GraphProblem]) -> tuple[str, list[GraphProblem]] | None:
    """The code publish answers for ``problems`` (section 3 steps 3 and 4), or ``None``.

    Step 3 answers the first problem other than an unknown node kind, in check order:
    ``workflow.duplicate_respond_node`` for a respond conflict, ``workflow.graph_invalid`` for any
    other (an expression problem included; its own code is in the details). Only when nothing else
    is wrong does step 4 answer ``workflow.node_kind_not_found``."""
    others = [p for p in problems if p.reason != "unknown_node_kind"]
    if others:
        first = others[0]
        code = (
            "workflow.duplicate_respond_node"
            if first.reason == "respond_paths_conflict"
            else "workflow.graph_invalid"
        )
        return code, problems
    if problems:
        return "workflow.node_kind_not_found", problems
    return None
