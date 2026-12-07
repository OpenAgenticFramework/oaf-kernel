# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""A workflow that runs by itself and posts somewhere (OpenAgenticFramework#788).

On the assistant bench (task ``feed_keyword_alert``) the assistant built ``output.webhook`` as the
``read-a-feed`` recipe showed, and its test failed: ``output.webhook`` pins no tool, so every run
of it fails ``no_tool_pinned`` (OpenAgenticFramework#789). It fell back to an agent with
``http.request``, published, and every triggered run then stopped on a ``tool_approval`` nobody
was there to give. Nothing had told it that a write/act call in an unattended run waits, nor what
would stop it waiting.

So: no recipe builds ``output.webhook``, the kind says it cannot run, and one recipe says how to
post from an unattended workflow -- through a connection with a ``tool.call`` step whose approval
settings are both on, which does not wait; or through an agent, which waits unless a person turns
approval off on its tool, which the assistant must say before it asks to publish.
"""

import pytest

from oaf_kernel.workflows.node_kinds import CATALOGUE_V1
from oaf_kernel.workflows.recipes import RECIPES_V1, recipe_problems, search_recipes

SLUG = "post-from-an-unattended-workflow"

#: The bench's request, task ``feed_keyword_alert``, and the assistant's own search for it.
BENCH_FEED_ALERT = (
    "Watch the Hacker News RSS feed (https://news.ycombinator.com/rss). Whenever a new story's "
    "title mentions AI, post a message with the story's title and link to our team webhook at "
    "https://httpbin.org/post. Ignore stories that don't mention AI."
)
ASSISTANT_QUERY = "watch an RSS feed, filter items by title, post to a webhook"


def _recipe(slug: str):  # noqa: ANN202 - a test helper
    return next(r for r in RECIPES_V1 if r.slug == slug)


def _kinds_of_example(slug: str) -> set[str]:
    example = _recipe(slug).example
    assert example is not None
    return {n.kind.slug for n in example.nodes}


def test_no_recipe_builds_or_names_output_webhook() -> None:
    """``output.webhook`` cannot run in this version (OpenAgenticFramework#789)."""
    naming = [r.slug for r in RECIPES_V1 if "output.webhook" in r.node_kinds]
    building = [
        r.slug
        for r in RECIPES_V1
        if r.example is not None and any(n.kind.slug == "output.webhook" for n in r.example.nodes)
    ]
    steps = [r.slug for r in RECIPES_V1 if any("output.webhook to" in s for s in r.steps)]
    assert (naming, building, steps) == ([], [], [])


def test_the_webhook_kind_says_it_cannot_run_and_what_to_use_instead() -> None:
    kind = CATALOGUE_V1.newest("output.webhook")
    assert kind is not None
    said = kind.settings_schema.get("description")
    assert isinstance(said, str)
    assert said.startswith("Cannot run in this version")
    assert "no_tool_pinned" in said
    assert SLUG in said


def test_the_recipe_exists_passes_the_draft_check_and_names_http_request() -> None:
    recipe = _recipe(SLUG)
    # No direction of its own: the two directed web recipes are a pair (test_recipe_direction).
    assert recipe.direction is None
    assert "http.request" in recipe.tools
    assert recipe_problems([recipe]) == []


def test_its_example_posts_through_a_connection_with_both_approval_settings_on() -> None:
    """The version that does not wait: a ``tool.call`` step through an HTTP connection, with
    ``approval_off`` and ``safe_after_untrusted`` both true (a triggered run is untrusted, so
    ``approval_off`` alone still waits)."""
    example = _recipe(SLUG).example
    assert example is not None
    triggers = [n for n in example.nodes if n.kind.slug.startswith("trigger.")]
    assert [t.kind.slug for t in triggers] == ["trigger.watcher"]
    (post,) = [n for n in example.nodes if n.kind.slug == "tool.call"]
    assert post.settings["tool"]["tool_id"] == "http.request"
    assert post.settings["connection_id"].startswith("conn_")
    assert post.settings["approval_off"] is True
    assert post.settings["safe_after_untrusted"] is True
    assert "url" not in post.settings["args"]["fields"]
    assert "path" in post.settings["args"]["fields"]


def test_its_steps_say_an_agent_waits_and_what_the_person_switches() -> None:
    text = " ".join(_recipe(SLUG).steps)
    assert "every run" in text
    assert "approval_off and safe_after_untrusted" in text
    # The person's switches, by the names the agent screen shows (oaf-ui en.json).
    assert "on its AI & Tools tab, under Tools" in text
    assert '"Ask before running"' in text
    assert '"Safe after untrusted input"' in text
    assert "only a person can" in text
    assert "before you ask to publish" in text.lower()
    limits = " ".join(_recipe(SLUG).limits)
    assert "output.webhook cannot run" in limits


@pytest.mark.parametrize("slug", ["read-a-feed", "run-on-a-schedule", "collect-several-sources"])
def test_the_recipes_that_deliver_point_to_it(slug: str) -> None:
    recipe = _recipe(slug)
    assert any(SLUG in s for s in (*recipe.steps, *recipe.limits))


@pytest.mark.parametrize("query", [BENCH_FEED_ALERT, ASSISTANT_QUERY])
def test_the_bench_request_finds_it_beside_the_feed_recipe(query: str) -> None:
    found = [m.slug for m in search_recipes(query).items]
    assert SLUG in found
    assert "read-a-feed" in found
    assert "answer-a-webhook" not in found


@pytest.mark.parametrize(
    "query",
    [
        "notify our team webhook when something new arrives",
        "post the result to a webhook",
        "enviar el resultado a un webhook",
        "send an alert message to our Slack webhook",
        "enviar una alerta a nuestro webhook",
    ],
)
def test_asking_to_post_or_notify_finds_it_first(query: str) -> None:
    assert search_recipes(query).items[0].slug == SLUG


@pytest.mark.parametrize(
    "query",
    [
        "post to a webhook every hour",
        "enviar a un webhook cada hora",
        "avisar a nuestro webhook cuando llegue algo nuevo",
    ],
)
def test_posting_on_a_schedule_or_a_feed_finds_it_in_the_answer(query: str) -> None:
    """The trigger's recipe may come first; the default answer (3) still carries this one."""
    assert SLUG in [m.slug for m in search_recipes(query).items]
