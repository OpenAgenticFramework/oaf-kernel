# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""Declared output shapes and draft scope shapes (OpenAgenticFramework#628)."""

import pytest

from oaf_kernel.contracts.m08_workflows import (
    Edge,
    Node,
    NodeKindRef,
    Position,
    WorkflowGraph,
    WorkflowSettings,
)
from oaf_kernel.workflows.node_kinds import CATALOGUE_V1, output_shape_for, settings_errors
from oaf_kernel.workflows.shapes import draft_scope_shapes
from oaf_kernel.workflows.shapes import tested_digest as digest_of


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


def _edge(a: str, b: str) -> Edge:
    return Edge(from_node=a, from_port="main", to_node=b, to_port="main")


def _kind(slug: str):  # type: ignore[no-untyped-def]
    kind = CATALOGUE_V1.get(slug, 1)
    assert kind is not None
    return kind


def test_watcher_shape_depends_on_its_source() -> None:
    kind = _kind("trigger.watcher")
    rss = output_shape_for(kind, _node("w", "trigger.watcher", source="rss", url="https://x"))
    assert rss is not None
    assert set(rss["properties"]["item"]["properties"]) == {
        "guid",
        "title",
        "link",
        "summary",
        "published",
    }
    poll = output_shape_for(
        kind, _node("w", "trigger.watcher", source="http_poll", url="https://x")
    )
    assert poll is not None and "properties" not in poll["properties"]["item"]
    connector = _node("w", "trigger.watcher", source={"kind": "gmail.new_message"})
    assert output_shape_for(kind, connector) == poll
    # A copy: changing the answer does not change the catalogue.
    rss["properties"].clear()
    again = output_shape_for(kind, _node("w", "trigger.watcher", source="rss", url="https://x"))
    assert again is not None and again["properties"]


def test_subworkflow_shape_only_when_not_awaited() -> None:
    kind = _kind("logic.subworkflow")
    assert output_shape_for(kind, _node("s", "logic.subworkflow", workflow_id="wf")) is None
    off = _node("s", "logic.subworkflow", workflow_id="wf", awaited=False)
    assert output_shape_for(kind, off) == {
        "type": "object",
        "properties": {"run": {"type": "string"}},
    }


def test_agent_item_is_answer_data_files_run() -> None:
    shape = output_shape_for(_kind("agent.published"), _node("a", "agent.published", agent_id="x"))
    assert shape is not None and set(shape["properties"]) == {"answer", "data", "files", "run"}


_AGENT_NODES = {
    "agent.published": {"agent_id": "agt_1"},
    "agent.quick": {
        "quick_agent": {
            "prompt": "Classify it.",
            "model": {"provider_id": "prov_1", "model_name": "some-model"},
        }
    },
}


@pytest.mark.parametrize("slug", sorted(_AGENT_NODES))
def test_agent_kinds_declare_source_only_when_kept(slug: str) -> None:
    """``keep_source`` on adds ``source``, the item the step was given (oaf-orchestrator#9). Off or
    absent, the shape is the one every published workflow was checked against."""
    plain = {"answer", "data", "files", "run"}
    for extra, fields in (
        ({}, plain),
        ({"keep_source": False}, plain),
        ({"keep_source": True}, plain | {"source"}),
    ):
        shape = output_shape_for(_kind(slug), _node("a", slug, **_AGENT_NODES[slug], **extra))
        assert shape is not None and set(shape["properties"]) == fields
    assert shape["properties"]["source"] == {"type": "object"}  # open: any field under it


@pytest.mark.parametrize("slug", sorted(_AGENT_NODES))
def test_keep_source_must_be_a_boolean(slug: str) -> None:
    good = _node("a", slug, **_AGENT_NODES[slug], keep_source=True)
    before = settings_errors(_kind(slug), _node("a", slug, **_AGENT_NODES[slug]))
    assert settings_errors(_kind(slug), good) == before == []
    for wrong in ("true", 1, "{{ item.keep }}"):
        node = _node("a", slug, **_AGENT_NODES[slug], keep_source=wrong)
        assert any("keep_source" in e for e in settings_errors(_kind(slug), node))


def test_only_a_node_with_one_declared_feeder_takes_its_shape() -> None:
    feed = _node("feed", "trigger.watcher", source="rss", url="https://x")
    other = _node("hook", "trigger.webhook")
    code = _node("code", "data.code", source="def run(item):\n    return item\n")
    one = WorkflowGraph(nodes=[feed, code], edges=[_edge("feed", "code")])
    shapes = draft_scope_shapes(one, WorkflowSettings(), CATALOGUE_V1, {})
    assert set(shapes) == {"code"}
    assert set(shapes["code"].node) == {"feed", "code"}
    two = WorkflowGraph(
        nodes=[feed, other, code], edges=[_edge("feed", "code"), _edge("hook", "code")]
    )
    assert draft_scope_shapes(two, WorkflowSettings(), CATALOGUE_V1, {}) == {}
    undeclared = WorkflowGraph(nodes=[other, code], edges=[_edge("hook", "code")])
    assert draft_scope_shapes(undeclared, WorkflowSettings(), CATALOGUE_V1, {}) == {}


def test_a_pinned_sample_wins_over_the_declared_shape() -> None:
    feed = _node("feed", "trigger.watcher", source="rss", url="https://x")
    code = _node("code", "data.code", source="def run(item):\n    return item\n")
    g = WorkflowGraph(nodes=[feed, code], edges=[_edge("feed", "code")])
    sampled = {"feed": {"type": "object", "properties": {"x": {"type": "string"}}}}
    shapes = draft_scope_shapes(g, WorkflowSettings(), CATALOGUE_V1, sampled)
    assert shapes["code"].item == sampled["feed"]
    assert shapes["code"].node == sampled


def test_tested_digest_ignores_name_but_not_graph_or_settings() -> None:
    feed = _node("feed", "trigger.watcher", source="rss", url="https://x")
    g = WorkflowGraph(nodes=[feed])
    base = digest_of(g, WorkflowSettings())
    assert digest_of(g, WorkflowSettings()) == base
    assert digest_of(WorkflowGraph(), WorkflowSettings()) != base
    assert digest_of(g, WorkflowSettings(vars={"a": 1})) != base


def test_approval_view_leaves_an_absent_last_test_out_of_its_dump() -> None:
    from datetime import UTC, datetime

    from oaf_kernel.contracts.m08_workflows import ApprovalView, LastTest

    bare = ApprovalView(content_hash="h", diff=[])
    assert "last_test" not in bare.model_dump(mode="json")
    tested = bare.model_copy(
        update={
            "last_test": LastTest(
                run_id="run_1", outcome="passed", finished_at=datetime(2026, 1, 1, tzinfo=UTC)
            )
        }
    )
    dumped = tested.model_dump(mode="json")
    assert dumped["last_test"]["outcome"] == "passed"
    assert ApprovalView.model_validate(dumped) == tested


def test_approval_view_reader_ignores_a_field_it_does_not_know() -> None:
    from oaf_kernel.contracts.m08_workflows import ApprovalView

    read = ApprovalView.model_validate({"content_hash": "h", "diff": [], "added_later": {"x": 1}})
    assert read == ApprovalView(content_hash="h", diff=[])


def test_approval_view_request_leaves_the_absent_card_out_of_its_dump() -> None:
    """OpenAgenticFramework#657: a listener on an earlier kernel forbids keys it does not know, and
    every other card's read must still reach it."""
    from oaf_kernel.contracts.m08_workflows import ApprovalViewRequest

    bare = ApprovalViewRequest(workflow_id="wf_1", revision=1)
    assert set(bare.model_dump(mode="json")) == {
        "workflow_id",
        "revision",
        "operation_id",
        "confirmed_target",
    }
    card = bare.model_copy(
        update={"confirmed_operation_id": "stopWorkflowTriggers", "request_digest": "d"}
    )
    assert ApprovalViewRequest.model_validate(card.model_dump(mode="json")) == card


def test_an_earlier_kernels_listener_accepts_this_ones_approval_view_read() -> None:
    from pydantic import BaseModel, ConfigDict

    from oaf_kernel.contracts.m01_identity import TargetRef
    from oaf_kernel.contracts.m08_workflows import ApprovalViewRequest

    class Earlier(BaseModel):
        model_config = ConfigDict(frozen=True, extra="forbid")

        workflow_id: str
        revision: int
        operation_id: str | None = None
        confirmed_target: TargetRef | None = None

    sent = ApprovalViewRequest(
        workflow_id="wf_1",
        revision=3,
        operation_id="createPendingAction",
        confirmed_target=TargetRef(kind="workflow", id="wf_1"),
    ).model_dump(mode="json")
    assert Earlier.model_validate(sent).model_dump(mode="json") == sent
