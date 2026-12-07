# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""Draft scope shapes and the tested digest (M08, OpenAgenticFramework#628).

``draft_scope_shapes`` is what ``graph.validate`` checks each node's expressions against, in
``createWorkflow`` and ``updateWorkflowDraft`` problems, the test freeze and publish step 3. A node
takes the shape of a pinned sample of a node that feeds it, as before; else, **when exactly one node
feeds it**, that node's declared output shape (``NodeKind.output_shape``, resolved by
``output_shape_for``). A node with neither keeps no shape and is only parsed. So ``item.title``
after an RSS watcher, whose item is ``{item, watcher}``, is a draft problem the moment it is
written, and it names the fields that exist. After an edge that carries a mapping, the node
receives the mapping's keys and nothing else, so that is its shape, and the mapping's own
expressions are checked against the upstream item instead (``DraftScopeShapes.edges``).

``tested_digest`` is the sha256 of the canonical JSON of a draft's ``graph`` and ``settings`` (not
its name or description): publish step 10b compares the draft's against the digest a test run
froze, so a rename after a test needs no new test.
"""

import hashlib
import json
from collections.abc import Mapping
from typing import Any

from oaf_kernel.contracts.m08_workflows import WorkflowGraph, WorkflowSettings
from oaf_kernel.expressions.check import shape_of
from oaf_kernel.expressions.models import ScopeShape
from oaf_kernel.workflows.node_kinds import NodeKindCatalogue, output_shape_for

__all__ = ["DraftScopeShapes", "declared_output_shapes", "draft_scope_shapes", "tested_digest"]

_OPEN: dict[str, Any] = {"type": "object"}
_PER_ITEM_IN_ALL_ITEMS = frozenset({"data.sort", "data.aggregate"})


def tested_digest(graph: WorkflowGraph, settings: WorkflowSettings) -> str:
    """The digest publish step 10b compares: ``graph`` and ``settings`` only, canonical JSON."""
    body = {"graph": graph.model_dump(mode="json"), "settings": settings.model_dump(mode="json")}
    text = json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=False, default=str)
    return hashlib.sha256(text.encode()).hexdigest()


def declared_output_shapes(
    graph: WorkflowGraph, catalogue: NodeKindCatalogue
) -> dict[str, dict[str, Any]]:
    """Node id -> the item shape its kind declares for its settings, for the nodes that have one."""
    out: dict[str, dict[str, Any]] = {}
    for node in graph.nodes:
        kind = catalogue.get(node.kind.slug, node.kind.version)
        if kind is None:
            continue
        shape = output_shape_for(kind, node)
        if shape is not None:
            out[node.id] = shape
    return out


class DraftScopeShapes(dict[str, ScopeShape]):
    """``draft_scope_shapes``'s answer: node id -> the shape that node's own settings read (what it
    receives), plus ``edges``: edge index -> the shape that edge's mapping reads (the item its
    source emits). ``graph.validate`` checks a mapping against ``edges`` when it is given one of
    these; an edge absent from it has a mapping over an item of unknown shape, only parsed."""

    edges: dict[int, ScopeShape]

    def __init__(self) -> None:
        super().__init__()
        self.edges = {}


def draft_scope_shapes(
    graph: WorkflowGraph,
    settings: WorkflowSettings,
    catalogue: NodeKindCatalogue,
    sampled: Mapping[str, dict[str, Any]],
) -> DraftScopeShapes:
    """What ``check`` reads for each node, and for each mapped edge (``DraftScopeShapes``).

    ``sampled`` maps a node id to the item shape of its newest pinned sample. A node fed only by
    unmapped edges takes its upstream item: a sampled feeding node's sample, with ``node`` holding
    every sampled node; otherwise, fed by exactly one node with a declared output shape, that shape,
    with ``node`` holding every node of the graph (its sample, else its declared shape, else an open
    object), so ``node.<id>`` of a node that exists is never reported missing for want of a sample.

    An edge mapping replaces each item before the step runs: the step's item is exactly the
    mapping's keys, each evaluated over the upstream item (oaf-orchestrator
    ``interpreter/mapping.py`` ``apply_mapping``, applied per delivering edge in ``interpreter.py``
    ``_on_inputs_resolved``; the step's settings are then resolved over the mapped items). So a node
    whose every incoming edge carries a mapping with the same keys takes an object of those keys
    (their types unknown), whatever its upstream's shape; and a mapped edge whose source has a
    sample or a declared shape gets that source's item in ``edges``, per item (a mapping is never
    evaluated in all-items scope). A node fed by mapped and unmapped edges, or by mappings with
    different keys, receives items of no one shape and keeps none.
    """
    vars_shape = {k: shape_of(v) for k, v in settings.vars.items()}
    declared = declared_output_shapes(graph, catalogue)
    every_node = {n.id: dict(sampled.get(n.id) or declared.get(n.id) or _OPEN) for n in graph.nodes}
    shapes = DraftScopeShapes()
    for i, edge in enumerate(graph.edges):
        if edge.mapping is None:
            continue
        if edge.from_node in sampled:
            shapes.edges[i] = ScopeShape(
                item=sampled[edge.from_node], node=dict(sampled), vars=vars_shape
            )
        elif edge.from_node in declared:
            shapes.edges[i] = ScopeShape(
                item=declared[edge.from_node], node=every_node, vars=vars_shape
            )
    for node in graph.nodes:
        incoming = [e for e in graph.edges if e.to_node == node.id]
        mapped = [e.mapping for e in incoming if e.mapping is not None]
        # A sort's or an aggregate's settings are evaluated per item although the node runs once
        # for all items (oaf-orchestrator ``interpreter/mapping.py`` ``resolve_settings``,
        # ``_PER_ITEM_IN_ALL_ITEMS``), so they read ``item``, not ``items``.
        all_items = node.mode == "all_items" and node.kind.slug not in _PER_ITEM_IN_ALL_ITEMS
        if mapped:
            keys = {frozenset(m.fields) for m in mapped}
            if len(mapped) != len(incoming) or len(keys) != 1:
                continue
            item: dict[str, Any] = {
                "type": "object",
                "properties": {k: {} for k in sorted(next(iter(keys)))},
            }
            shapes[node.id] = ScopeShape(
                item=None if all_items else item, items=all_items, node=every_node, vars=vars_shape
            )
            continue
        feeding = [e.from_node for e in incoming]
        upstream = next((sampled[f] for f in feeding if f in sampled), None)
        node_map: dict[str, dict[str, Any]] = dict(sampled)
        if upstream is None:
            if len(set(feeding)) != 1 or feeding[0] not in declared:
                continue
            upstream = declared[feeding[0]]
            node_map = every_node
        shapes[node.id] = ScopeShape(
            item=None if all_items else upstream, items=all_items, node=node_map, vars=vars_shape
        )
    return shapes
