# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""The recipe catalogue v1 and its search (OpenAgenticFramework#743)."""

import pytest

from oaf_kernel.contracts.m08_workflows import Mapping, WorkflowGraph
from oaf_kernel.workflows.node_kinds import CATALOGUE_V1
from oaf_kernel.workflows.recipes import (
    MAX_LIMIT,
    RECIPES_V1,
    Recipe,
    recipe_problems,
    render_recipes,
    reply_field_problems,
    search_recipes,
)

SLUGS = [
    "read-a-feed",
    "collect-several-sources",
    "run-on-a-schedule",
    "agent-step-in-a-workflow",
    "answer-a-webhook",
    "post-from-an-unattended-workflow",
    "call-a-web-api-in-a-workflow",
    "one-file-from-many-items",
    "downloadable-file-from-an-agent",
]


def test_the_catalogue_lists_these_recipes_in_this_order() -> None:
    assert [r.slug for r in RECIPES_V1] == SLUGS


def test_every_recipe_names_only_kinds_that_exist_and_its_example_passes_the_draft_check() -> None:
    assert recipe_problems(RECIPES_V1, CATALOGUE_V1) == []


def test_every_workflow_recipe_has_an_example() -> None:
    assert [r.slug for r in RECIPES_V1 if r.node_kinds and r.example is None] == []


#: A watcher's item has no ``title`` at the top: the entry is under ``item.item``.
WRONG = {"task": "item.title"}


def _broken(**changes: object) -> Recipe:
    return RECIPES_V1[0].model_copy(update={"slug": "broken", **changes})


def test_the_check_reports_a_kind_that_is_not_in_the_catalogue() -> None:
    """Negative control: the check above is not green because it checks nothing."""
    recipe = _broken(node_kinds=(*RECIPES_V1[0].node_kinds, "data.nope"))
    assert "broken: names data.nope, which is not in the catalogue" in recipe_problems([recipe])


def test_the_check_reports_an_example_the_draft_check_refuses() -> None:
    """Negative control: a mapping reading a field the watcher's item does not have."""
    example = RECIPES_V1[0].example
    assert example is not None
    edges = [
        e if e.mapping is None else e.model_copy(update={"mapping": Mapping(fields=WRONG)})
        for e in example.edges
    ]
    recipe = _broken(example=WorkflowGraph(nodes=example.nodes, edges=edges))
    assert recipe_problems([recipe]) == [
        "broken: its example has expression_invalid at summarize (expression.field_missing) "
        "{'setting': 'mapping.task', 'position': {'start': 0, 'end': 10}, 'field': 'title', "
        "'available': ['item', 'watcher']}"
    ]


def test_the_check_reports_an_example_using_a_kind_the_recipe_does_not_name() -> None:
    recipe = _broken(node_kinds=("trigger.watcher",))
    assert recipe_problems([recipe]) == [
        "broken: its example uses ['agent.published', 'trigger.watcher'] but "
        "it names ['trigger.watcher']"
    ]


def test_the_check_reports_a_slug_listed_twice() -> None:
    assert recipe_problems([RECIPES_V1[-1], RECIPES_V1[-1]]) == [
        "downloadable-file-from-an-agent: listed twice"
    ]


@pytest.mark.parametrize(
    ("task", "first"),
    [
        ("read an RSS feed in a workflow", "read-a-feed"),
        ("produce a downloadable CSV", "downloadable-file-from-an-agent"),
        ("collect several sources into one file", "collect-several-sources"),
        ("run something every hour", "run-on-a-schedule"),
        ("leer un feed RSS", "read-a-feed"),
        ("reunir varios feeds en un archivo", "collect-several-sources"),
        ("un CSV descargable", "downloadable-file-from-an-agent"),
        ("ejecutar cada hora", "run-on-a-schedule"),
        ("answer a webhook request", "answer-a-webhook"),
        ("call a web API from a workflow step", "call-a-web-api-in-a-workflow"),
        ("classify each item with an agent step", "agent-step-in-a-workflow"),
        ("add an agent to my workflow", "agent-step-in-a-workflow"),
        ("agent", "agent-step-in-a-workflow"),
    ],
)
def test_a_task_in_plain_words_finds_its_recipe_first(task: str, first: str) -> None:
    assert search_recipes(task).items[0].slug == first


def test_an_answer_quotes_the_catalogue_description_of_each_kind() -> None:
    found = search_recipes("collect several sources into one file").items[0]
    kinds = {k.slug: k.description for k in found.kinds}
    assert list(kinds) == [
        "trigger.schedule",
        "data.code",
        "agent.published",
        "output.write_file",
    ]
    write_file = CATALOGUE_V1.newest("output.write_file")
    assert write_file is not None
    assert kinds["output.write_file"] == write_file.settings_schema["description"]
    assert kinds["output.write_file"].startswith("Saves a new file under this name each time")
    # The schedule kind's description is its model's docstring (``_from_model(ScheduleSpec)``).
    assert kinds["trigger.schedule"] == (
        "Cron or a plain interval, **always with a time zone**, plus the missed-run policy."
    )
    assert kinds["agent.published"] is None  # a kind that states no description


def test_nothing_matched_answers_no_items_and_every_recipe_in_the_index() -> None:
    found = search_recipes("zzz qqq")
    assert found.items == ()
    assert [e.slug for e in found.index] == SLUGS


def test_only_stop_words_match_nothing() -> None:
    assert search_recipes("I want to build a workflow").items == ()


def test_limit_caps_the_answer_and_is_bounded() -> None:
    assert len(search_recipes("file", limit=MAX_LIMIT).items) >= 3  # "file" matches several
    assert len(search_recipes("file", limit=2).items) == 2
    assert len(search_recipes("file", limit=1).items) == 1
    for wrong in (0, MAX_LIMIT + 1):
        with pytest.raises(ValueError):
            search_recipes("file", limit=wrong)


def test_the_answer_is_the_same_for_the_same_words() -> None:
    assert search_recipes("feed file schedule") == search_recipes("schedule file feed")


def test_rendered_recipes_carry_every_recipe_and_its_kinds_descriptions() -> None:
    text = render_recipes()
    for recipe in RECIPES_V1:
        assert f"({recipe.slug})" in text
    assert "the entry is under item.item, with guid, link, title, summary and published" in text
    watcher = CATALOGUE_V1.newest("trigger.watcher")
    assert watcher is not None
    assert f"`trigger.watcher`: {watcher.settings_schema['description']}" in text


#: The assistant bench's request, task ``webhook_order_total`` (OpenAgenticFramework#768).
BENCH_ORDER_TOTAL = (
    'Make a webhook that receives an order as JSON, like {"order_id": "A-17", "items": '
    '[{"name": "pen", "qty": 2, "price": 1.5}]}, and answers right away with JSON {"total": '
    '<the sum of qty times price over the items>, "count": <the number of items>}.'
)


def test_the_bench_order_total_request_finds_the_webhook_recipe_first() -> None:
    """OpenAgenticFramework#768: ``Make a webhook`` read outbound, so the request found the
    API-call recipe first. The webhook recipe it finds says the body is one item and how to
    answer a total computed from an array field."""
    found = search_recipes(BENCH_ORDER_TOTAL).items[0]
    assert found.slug == "answer-a-webhook"
    steps = " ".join(found.steps)
    assert "An array in the body stays one field of that item; it is never split" in steps
    assert "never wrapped in items" in steps
    assert '{"fields": {"count": "items[0].count", "total": "items[0].total"}}' in steps
    assert "that step's returned fields, not answer" in steps
    assert "After an agent step that is items[0].answer" in steps
    # The kind's own description is quoted with the answer.
    kinds = {k.slug: k.description for k in found.kinds}
    assert kinds["trigger.webhook"] is not None
    assert kinds["trigger.webhook"].startswith("Starts one run for each call")


def _webhook_example(**reply_fields: str) -> WorkflowGraph:
    """``answer-a-webhook``'s example, its reply's body fields replaced."""
    recipe = next(r for r in RECIPES_V1 if r.slug == "answer-a-webhook")
    assert recipe.example is not None
    graph = recipe.example.model_dump(mode="json")
    reply = next(n for n in graph["nodes"] if n["kind"]["slug"] == "output.respond_webhook")
    reply["settings"]["body"] = {"fields": reply_fields}
    return WorkflowGraph.model_validate(graph)


def _code_in_the_agents_place(**reply_fields: str) -> WorkflowGraph:
    """The step the recipe describes for a computed answer: a data.code step in the agent's
    place, connected with no mapping, returning count and total."""
    graph = _webhook_example(**reply_fields).model_dump(mode="json")
    agent = next(n for n in graph["nodes"] if n["kind"]["slug"] == "agent.published")
    agent["kind"]["slug"] = "data.code"
    agent["settings"] = {
        "source": (
            "def run(item):\n    return {'count': len(item['items']), "
            "'total': sum(r['qty'] * r['price'] for r in item['items'])}\n"
        )
    }
    for edge in graph["edges"]:
        edge["mapping"] = None
    return WorkflowGraph.model_validate(graph)


def test_every_example_reply_reads_a_field_the_step_before_it_outputs() -> None:
    """OpenAgenticFramework#768: a webhook reply reads ``items[0].<field>`` of the step before
    it. Every recipe example passes; the check is real: a field the agent does not output is
    reported, and the draft check alone does not see it."""
    for recipe in RECIPES_V1:
        if recipe.example is not None:
            assert reply_field_problems(recipe.example, CATALOGUE_V1) == [], recipe.slug
    wrong = _webhook_example(answer="items[0].nope")
    assert reply_field_problems(wrong, CATALOGUE_V1) == [
        "its reply reply reads items[0].nope, which answer (agent.published) does not output "
        "(it outputs ['answer', 'data', 'files', 'run'])"
    ]


def test_a_code_step_reply_reads_its_returned_fields_not_answer() -> None:
    """The recipe's computed-answer step: after a data.code step returning count and total, the
    reply reads those, and reading answer (the agent's field) is reported."""
    right = _code_in_the_agents_place(count="items[0].count", total="items[0].total")
    assert reply_field_problems(right, CATALOGUE_V1) == []
    wrong = _code_in_the_agents_place(answer="items[0].answer")
    assert reply_field_problems(wrong, CATALOGUE_V1) == [
        "its reply reply reads items[0].answer, which answer (data.code) does not output "
        "(it outputs ['count', 'total'])"
    ]
