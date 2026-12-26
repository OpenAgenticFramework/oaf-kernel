# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""The node-kind catalogue v1 (M08 section 2; P4S-1, README C92)."""

import pytest
from jsonschema import Draft202012Validator

from oaf_kernel.contracts.m05_tools import HTTP_PATH_TOOLS
from oaf_kernel.contracts.m08_workflows import Node, NodeKindRef, Position
from oaf_kernel.contracts.m11_triggers import WatcherSpec, WebhookSpec
from oaf_kernel.workflows.node_kinds import (
    CATALOGUE_V1,
    FIXED_TOOLS,
    NODE_KINDS_V1,
    NodeKindCatalogue,
    expression_settings,
    ports,
    settings_errors,
)

#: The contract's table, typed by hand: slug -> (step, default mode, inputs, outputs).
TABLE: dict[str, tuple[str, str, tuple[str, ...], tuple[str, ...]]] = {
    "trigger.manual": ("platform", "all_items", (), ("main",)),
    "trigger.webhook": ("platform", "all_items", (), ("main",)),
    "trigger.schedule": ("platform", "all_items", (), ("main",)),
    "trigger.watcher": ("platform", "all_items", (), ("main",)),
    "trigger.email": ("platform", "all_items", (), ("main",)),
    "trigger.api": ("platform", "all_items", (), ("main",)),
    "trigger.workflow": ("platform", "all_items", (), ("main",)),
    "agent.published": ("platform", "per_item", ("main",), ("main",)),
    "agent.quick": ("platform", "per_item", ("main",), ("main",)),
    "logic.if": ("platform", "per_item", ("main",), ("true", "false")),
    "logic.switch": ("platform", "per_item", ("main",), ("case_<n>", "default")),
    "logic.loop": ("platform", "all_items", ("main", "loop_back"), ("body", "done")),
    "logic.merge": ("platform", "all_items", ("in_<n>",), ("main",)),
    "logic.wait": ("platform", "all_items", ("main",), ("main",)),
    "logic.subworkflow": ("platform", "all_items", ("main",), ("main",)),
    "logic.stop_error": ("platform", "all_items", ("main",), ()),
    "data.set": ("box", "per_item", ("main",), ("main",)),
    "data.map": ("box", "per_item", ("main",), ("main",)),
    "data.filter": ("box", "per_item", ("main",), ("main",)),
    "data.sort": ("box", "all_items", ("main",), ("main",)),
    "data.aggregate": ("box", "all_items", ("main",), ("main",)),
    "data.code": ("box", "per_item", ("main",), ("main",)),
    "tool.call": ("box", "per_item", ("main",), ("main",)),
    "human.approval": ("platform", "all_items", ("main",), ("approved", "rejected")),
    "human.form": ("platform", "all_items", ("main",), ("submitted", "rejected")),
    "output.respond_webhook": ("platform", "all_items", ("main",), ("main",)),
    "output.webhook": ("box", "per_item", ("main",), ("main",)),
    "output.write_file": ("box", "per_item", ("main",), ("main",)),
    "output.artifact": ("box", "per_item", ("main",), ("main",)),
    "output.message": ("box", "per_item", ("main",), ("main",)),
}
#: Section 2 rule 3 (glue#81 review round 1): the kinds that take either mode.
EITHER = {
    "human.approval",
    "human.form",
    "data.code",
    "tool.call",
    "agent.published",
    "agent.quick",
    "output.webhook",
    "output.write_file",
    "output.artifact",
    "output.message",
}


def _node(slug: str, mode: str | None = None, **settings: object) -> Node:
    kind = CATALOGUE_V1.get(slug, 1)
    assert kind is not None
    return Node(
        id="n",
        kind=NodeKindRef(slug=slug, version=1),
        settings=dict(settings),
        position=Position(x=0, y=0),
        mode=mode or kind.default_mode,  # type: ignore[arg-type]
    )


def test_catalogue_lists_exactly_the_thirty_kinds_each_version_1() -> None:
    assert len(NODE_KINDS_V1) == len(CATALOGUE_V1) == 30
    assert {(k.slug, k.version) for k in CATALOGUE_V1} == {(s, 1) for s in TABLE}


@pytest.mark.parametrize("slug", sorted(TABLE))
def test_each_kind_matches_the_contract_table(slug: str) -> None:
    kind = CATALOGUE_V1.get(slug, 1)
    assert kind is not None
    step, mode, inputs, outputs = TABLE[slug]
    assert (kind.step, kind.default_mode, kind.inputs, kind.outputs) == (
        step,
        mode,
        inputs,
        outputs,
    )
    assert kind.group == slug.split(".")[0]
    expected = {"per_item", "all_items"} if slug in EITHER else {mode}
    assert set(kind.modes) == expected
    Draft202012Validator.check_schema(kind.settings_schema)


def test_a_mode_the_kind_does_not_take_is_a_settings_error() -> None:
    assert settings_errors(
        CATALOGUE_V1.get("logic.if", 1), _node("logic.if", "all_items", condition="x")
    )  # type: ignore[arg-type]
    assert not settings_errors(
        CATALOGUE_V1.get("human.approval", 1),  # type: ignore[arg-type]
        _node("human.approval", "per_item", subject="s"),
    )


def test_settings_errors_cover_schema_and_owning_models() -> None:
    def errors(slug: str, **settings: object) -> list[str]:
        kind = CATALOGUE_V1.get(slug, 1)
        assert kind is not None
        return settings_errors(kind, _node(slug, **settings))

    assert errors("logic.if") and not errors("logic.if", condition="item.x")
    assert errors("logic.wait", for_s=5, event_key="k")  # exactly one of three
    assert not errors("logic.wait", event_key="k")
    assert errors("trigger.schedule", time_zone="UTC")  # ScheduleSpec: exactly one shape
    assert not errors("trigger.schedule", time_zone="UTC", cron="0 * * * *")
    assert errors("human.approval", subject="s", deadline_s=10)  # outcome required with a deadline
    assert not errors("human.approval", subject="s", deadline_s=10, deadline_outcome="approve")
    assert errors("human.approval", subject="s", deadline_s=10, deadline_outcome="maybe")
    assert errors("output.respond_webhook", headers={"X-Other": "1"})
    assert errors("data.code", source="x" * 65_537)
    assert errors("agent.quick", quick_agent={"prompt": "", "model": {}})
    assert not errors(
        "agent.quick", quick_agent={"prompt": "p", "model": {"provider_id": "p", "model_name": "m"}}
    )


def test_settings_errors_never_echo_a_value() -> None:
    kind = CATALOGUE_V1.get("data.filter", 1)
    assert kind is not None
    planted = "planted-value-7e1"
    found = settings_errors(kind, _node("data.filter", keep=1, extra=planted))
    assert found and planted not in " ".join(found)


def test_ports_resolve_switch_merge_and_error() -> None:
    switch = CATALOGUE_V1.get("logic.switch", 1)
    merge = CATALOGUE_V1.get("logic.merge", 1)
    assert switch is not None and merge is not None
    assert ports(switch, _node("logic.switch", cases=["a", "b"]))[1] == {
        "case_1",
        "case_2",
        "default",
    }
    assert ports(merge, _node("logic.merge", inputs=3))[0] == {"in_1", "in_2", "in_3"}
    erroring = _node("data.filter", keep="x").model_copy(update={"on_error": "error_edge"})
    data = CATALOGUE_V1.get("data.filter", 1)
    assert data is not None
    assert ports(data, erroring)[1] == {"main", "error"}
    assert ports(data, _node("data.filter", keep="x"))[1] == {"main"}


def test_expression_settings_find_every_slot() -> None:
    kind = CATALOGUE_V1.get("output.respond_webhook", 1)
    assert kind is not None
    found = expression_settings(
        kind, _node("output.respond_webhook", body={"fields": {"a": "item.a"}})
    )
    assert found == [("body.fields.a", "item.a")]
    switch = CATALOGUE_V1.get("logic.switch", 1)
    assert switch is not None
    assert expression_settings(switch, _node("logic.switch", cases=["x", "y"])) == [
        ("cases.0", "x"),
        ("cases.1", "y"),
    ]


def test_catalogue_refuses_a_kind_listed_twice_and_keeps_old_versions() -> None:
    kind = CATALOGUE_V1.get("data.filter", 1)
    assert kind is not None
    with pytest.raises(ValueError, match="listed twice"):
        NodeKindCatalogue([kind, kind])
    upgraded = CATALOGUE_V1.with_kinds([kind.model_copy(update={"version": 2})])
    assert (
        upgraded.get("data.filter", 1) is not None and upgraded.newest("data.filter").version == 2
    )  # type: ignore[union-attr]
    assert CATALOGUE_V1.get("data.filter", 2) is None


def test_code_source_says_python_and_the_run_signature_per_mode() -> None:
    """glue#514: the catalogue is all the assistant reads about a code node, so ``source`` names
    the language, the entry point for each mode and what it returns (oaf-box's code runner)."""
    kind = CATALOGUE_V1.get("data.code", 1)
    assert kind is not None
    text = kind.settings_schema["properties"]["source"]["description"]
    assert "Python" in text and "not JavaScript" in text
    assert "def run(item):" in text and "def run(items):" in text
    per_item, all_items = text.index("per_item"), text.index("all_items")
    assert per_item < text.index("def run(item):") < all_items < text.index("def run(items):")
    assert "a dict (one output item), a list of dicts (several) or None" in text
    assert "returns a list of dicts" in text
    assert "import oaf" in text and "no network" in text.lower()
    assert "HTTP request" not in text  # there is no such kind; name kinds that exist
    assert "tool.call" in text and CATALOGUE_V1.get("tool.call", 1) is not None
    assert "mode field" in text  # mode is the node's, not a setting
    assert "never item.title" in text
    assert "openpyxl, yaml (PyYAML), dateutil, pydantic and tzdata, nothing else" in text
    assert "not the string inside it" in text and "(no '/') and bytes" in text
    assert "mode" not in kind.settings_schema["properties"]
    assert "Python" in kind.settings_schema["description"]


def test_a_webhook_step_takes_a_connection_and_a_path_never_a_url() -> None:
    """oaf-api#17. The two approval settings are off unless they are set, as on ``tool.call``."""
    kind = CATALOGUE_V1.get("output.webhook", 1)
    assert kind is not None
    good = {"connection_id": "conn_x", "path": "/in/{{item.id}}"}
    assert settings_errors(kind, _node("output.webhook", **good)) == []
    both = {"approval_off": True, "safe_after_untrusted": True}
    assert settings_errors(kind, _node("output.webhook", **good, **both)) == []
    allowed = "connection_id, path, body, approval_off, safe_after_untrusted"
    # What a draft saved before the change holds.
    old = _node("output.webhook", url="https://example.com/hook")
    assert sorted(settings_errors(kind, old)) == [
        "(settings): required property connection_id is missing",
        "(settings): required property path is missing",
        f"url: not allowed (allowed here: {allowed})",
    ]
    for path in ("https://example.com/hook", "hook", "", "{{item.url}}"):
        assert settings_errors(kind, _node("output.webhook", connection_id="conn_x", path=path))
    call = CATALOGUE_V1.get("tool.call", 1)
    assert call is not None
    for name in ("approval_off", "safe_after_untrusted"):
        mine = kind.settings_schema["properties"][name]
        assert mine == call.settings_schema["properties"][name]
        assert mine == {"type": "boolean", "default": False}


def test_the_fixed_tools_are_the_platforms_request_tool() -> None:
    assert {k: (v.tool_id, v.schema_version) for k, v in FIXED_TOOLS.items()} == {
        "output.webhook": ("http.request", 2)
    }
    assert {v.tool_id for v in FIXED_TOOLS.values()} <= HTTP_PATH_TOOLS
    for slug in FIXED_TOOLS:
        kind = CATALOGUE_V1.newest(slug)
        assert kind is not None and "tool" not in kind.settings_schema["properties"]


def test_code_source_example_is_python_the_runner_accepts() -> None:
    """The example in the description compiles and returns what ``run(items)`` must."""
    kind = CATALOGUE_V1.get("data.code", 1)
    assert kind is not None
    text = kind.settings_schema["properties"]["source"]["description"]
    example = text.split("Example for a node with mode all_items: ", 1)[1]
    namespace: dict[str, object] = {}
    exec(compile(example, "<code node>", "exec"), namespace)  # noqa: S102 - our own literal
    value = namespace["run"]([{"a": 1}, {"a": 2}])  # type: ignore[operator]
    assert value == [{"count": 2}]


def test_a_refused_quick_agent_names_each_field_it_got_wrong() -> None:
    """OpenAgenticFramework#733: on the beta tester the assistant sent an inline agent with a
    ``prompt`` and an ``output_schema`` and no ``model``, and was told only ``quick_agent: not a
    valid QuickAgent``. It gave up on the inline agent. The answer names each field instead."""
    kind = CATALOGUE_V1.get("agent.quick", 1)
    assert kind is not None
    sent = {"prompt": "Classify the item.", "output_schema": {"type": "object"}}
    assert settings_errors(kind, _node("agent.quick", quick_agent=sent)) == [
        "quick_agent: required property model is missing",
        "quick_agent/output_schema: not allowed (allowed here: prompt, model, settings)",
    ]


def test_the_quick_agent_schema_states_the_shape_it_accepts() -> None:
    """OpenAgenticFramework#733: ``listNodeKinds`` said only ``quick_agent: {type: object}``, so a
    model could not know what to put in it. It now states QuickAgent's own fields."""
    kind = CATALOGUE_V1.get("agent.quick", 1)
    assert kind is not None
    quick = kind.settings_schema["properties"]["quick_agent"]
    assert quick["required"] == ["prompt", "model"]
    assert quick["additionalProperties"] is False
    assert set(quick["properties"]) == {"prompt", "model", "settings"}
    assert quick["properties"]["model"]["required"] == ["provider_id", "model_name"]
    assert "output_schema" in quick["description"]
    assert "agent.published" in quick["description"]


def test_an_empty_quick_agent_names_each_missing_property_once() -> None:
    """JSON Schema reports one ``required`` error per missing property; each names its own."""
    kind = CATALOGUE_V1.get("agent.quick", 1)
    assert kind is not None
    assert settings_errors(kind, _node("agent.quick", quick_agent={})) == [
        "quick_agent: required property prompt is missing",
        "quick_agent: required property model is missing",
    ]


# ------------------------------------------------- collecting several sources (#741)

#: What ``trigger.watcher`` says about itself (OpenAgenticFramework#741).
WATCHER_TEXT = (
    "Starts one run for each new item of its source (one feed entry, one changed answer), so "
    "a run carries one item and only this trigger's branch runs. Several watchers never meet "
    "in one run. To collect several feeds or sources into one result (one file, one message), "
    "start from trigger.schedule and read every source in that run with an agent step instead."
)
#: What ``output.write_file`` says about itself (OpenAgenticFramework#741).
WRITE_FILE_TEXT = (
    "Saves a new file under this name each time it runs: one per item in mode per_item, so "
    "several files of the same name, and new ones in every run. It never adds to an earlier "
    "file. To write many items as one file, put them together first (a data.code node in mode "
    "all_items) and write once."
)


def test_a_watcher_says_it_starts_one_run_per_item() -> None:
    """OpenAgenticFramework#741: on the beta tester "collect three feeds every hour into one
    JSON file" became three watchers, each run carried one item and rewrote the file, and the
    file held one item. The catalogue now says so where the assistant reads the kind."""
    kind = CATALOGUE_V1.get("trigger.watcher", 1)
    assert kind is not None
    assert kind.settings_schema["description"] == WATCHER_TEXT
    # The model's own schema is unchanged: the text is added beside it.
    assert set(kind.settings_schema["properties"]) == set(
        WatcherSpec.model_json_schema()["properties"]
    )
    assert CATALOGUE_V1.get("trigger.schedule", 1) is not None


def test_write_file_says_each_run_saves_a_new_file() -> None:
    kind = CATALOGUE_V1.get("output.write_file", 1)
    assert kind is not None
    assert kind.settings_schema["description"] == WRITE_FILE_TEXT
    assert kind.settings_schema["required"] == ["name", "content_type", "content"]
    # The artifact output shares the shape, not the text.
    artifact = CATALOGUE_V1.get("output.artifact", 1)
    assert artifact is not None and "description" not in artifact.settings_schema


def test_code_source_says_where_a_feed_is_read() -> None:
    """A code node has no network, and a feed is read by an agent step: said, so that the
    assistant does not reach for a code node to fetch the feeds it must collect (#741)."""
    kind = CATALOGUE_V1.get("data.code", 1)
    assert kind is not None
    text = kind.settings_schema["properties"]["source"]["description"]
    assert (
        "There is no network: to read a feed or a web page, use an agent step whose agent has "
        "the tool (rss.read, web.fetch) and the site among its allowed hosts; to call a web API "
        "through a connection, use a tool.call node."
    ) in text


# ------------------------------------------------- a webhook's body is one item (#768)

#: What ``trigger.webhook`` says about itself (OpenAgenticFramework#768).
WEBHOOK_TEXT = (
    "Starts one run for each call, and that run carries exactly one item: the JSON object the "
    "caller posted, as sent, its fields at the top (item.order_id, item.items). A body that "
    "is not an object (a list, a string) arrives under body (item.body). An array in the body "
    "is never split into separate items: an order posted as "
    '{"order_id": "A-17", "items": [{"qty": 2, "price": 1.5}]} is one item whose items field '
    "is the whole list. To compute over that list (a count, a total), read it in one step: a "
    "data.code node in mode per_item with def run(item): return {'count': "
    "len(item['items']), 'total': sum(r['qty'] * r['price'] for r in item['items'])}. To "
    "handle each element as its own item instead, add a data.code node in mode per_item with "
    "def run(item): return item['items'] (a returned list of objects is several items; a "
    "list of plain values must be made objects first). A test run's "
    "input is the same object a caller posts, not wrapped in items."
)


def test_a_webhook_says_its_body_is_one_item() -> None:
    """OpenAgenticFramework#768: on the assistant bench "receive an order and answer its count
    and total" answered count 0, total 0, because the order's items array had been split into
    separate items. The catalogue now states the shape where the assistant reads the kind, and
    how to total or split an array field."""
    kind = CATALOGUE_V1.get("trigger.webhook", 1)
    assert kind is not None
    assert kind.settings_schema["description"] == WEBHOOK_TEXT
    # The model's own schema is unchanged: the text is added beside it.
    assert set(kind.settings_schema["properties"]) == set(
        WebhookSpec.model_json_schema()["properties"]
    )


def test_the_quick_agent_schema_says_model_settings_are_refused_at_publish() -> None:
    """OpenAgenticFramework#769: ``settings`` said "the minimal engine's settings; leave out for
    its defaults", which reads as the place for a temperature. A test run ignores it and publish
    refuses it, so the schema now says to leave it out and names what is refused."""
    kind = CATALOGUE_V1.get("agent.quick", 1)
    assert kind is not None
    text = kind.settings_schema["properties"]["quick_agent"]["properties"]["settings"][
        "description"
    ]
    assert text.startswith("Leave this out.")
    assert "temperature" in text and "workflow.quick_agent_invalid" in text
