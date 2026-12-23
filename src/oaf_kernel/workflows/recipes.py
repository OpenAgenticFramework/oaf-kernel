# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""The recipe catalogue, version 1: which pieces to combine for a task (OpenAgenticFramework#743).

The node-kind catalogue (``node_kinds``) says what each kind is and what it cannot do. A recipe is
the layer above it: for one task in a person's words, the kinds and tools to combine, the steps
in order, the limits, and a minimal example graph. The assistant searches them with
``recipes.find`` (M15, wrapping M08 ``listRecipes``) before it builds anything unfamiliar, instead
of carrying one prompt rule per case.

**One place of truth.** A limit that belongs to one kind is written on the kind (its settings
schema's ``description``) and quoted into every answer that names the kind (``RecipeMatch.kinds``),
never copied here. A recipe states only what spans kinds: the order, the mapping between them,
and what goes wrong when they are combined differently. ``recipe_problems`` is the check the tests
run: every kind a recipe names is in the catalogue, every example has no problem under
``graph.validate`` with the expression library, and the kinds an example uses are exactly the ones
the recipe names. That a recipe's ``tools`` exist is checked where the tool list is known
(oaf-box's ``oaf/builtin``).

**English only.** The assistant answers in the person's language whatever language its context is
in. ``keywords`` carry Spanish search words, and the direction lexicon below is English and Spanish,
so for the requests in ``tests/workflows/test_recipe_direction.py`` the Spanish and the English
phrasing answer the same recipe first. That is the guarantee: a table of pairs, not every phrasing.

**Direction.** The words of a web request (``api``, ``http``, ``request``, ``endpoint``) belong both
to a call the workflow makes and to a request arriving at it; only the verb governing them says
which (``call an API`` against ``expose an API``). ``query_direction`` reads that from the request;
when it reads one, the recipe stating that ``direction`` always matches, and one stating the
opposite ranks after it (oaf-kernel#349). When it reads none, word scores alone decide, so a
request with no deciding verb (``an http api webhook``) is still ranked by its words.

**Search is lexical and deterministic** (``search_recipes``): no model and no embeddings, so an
answer can be asserted literally. ``RecipeSearch.index`` always lists every recipe, so an empty
``items`` reads as "nothing matched these words", never as "the platform has nothing for this".
"""

import ast
import re
import unicodedata
from collections.abc import Iterable
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field

from oaf_kernel.contracts.m08_workflows import (
    Edge,
    Mapping,
    Node,
    NodeKindRef,
    Position,
    WorkflowGraph,
    WorkflowSettings,
)
from oaf_kernel.expressions import CelExpressionLibrary
from oaf_kernel.workflows.graph import validate
from oaf_kernel.workflows.node_kinds import CATALOGUE_V1, NodeKindCatalogue, output_shape_for
from oaf_kernel.workflows.shapes import draft_scope_shapes

__all__ = [
    "DEFAULT_LIMIT",
    "MAX_LIMIT",
    "MAX_QUERY_LENGTH",
    "RECIPES_V1",
    "Recipe",
    "RecipeIndexEntry",
    "RecipeKind",
    "RecipeMatch",
    "RecipeSearch",
    "query_direction",
    "recipe_problems",
    "reply_field_problems",
    "render_recipes",
    "search_recipes",
]

_MODEL = ConfigDict(frozen=True, extra="forbid", hide_input_in_errors=True)

#: ``listRecipes``'s ``limit``: the default and the most one answer holds.
DEFAULT_LIMIT = 3
MAX_LIMIT = 10
#: ``listRecipes``'s ``q``: at most this many characters.
MAX_QUERY_LENGTH = 200


class Recipe(BaseModel):
    """One recipe. ``node_kinds`` are catalogue slugs in the order of ``steps``; ``tools`` are
    ``oaf/builtin`` tool ids an agent or a step of the recipe needs; ``example`` is a minimal graph
    for a workflow recipe and ``None`` for one about an agent."""

    model_config = _MODEL

    slug: str = Field(pattern=r"^[a-z][a-z0-9-]{1,63}$")
    title: str = Field(min_length=1)
    use_when: str = Field(min_length=1)
    keywords: tuple[str, ...] = ()
    node_kinds: tuple[str, ...] = ()
    tools: tuple[str, ...] = ()
    steps: tuple[str, ...] = Field(min_length=1)
    limits: tuple[str, ...] = ()
    example: WorkflowGraph | None = None
    #: Which way the request goes, for a recipe that has an opposite: ``outbound``, the workflow
    #: calls out; ``inbound``, something calls the workflow. ``None``: direction does not apply.
    direction: Literal["inbound", "outbound"] | None = None


class RecipeKind(BaseModel):
    """A kind a recipe names, with the catalogue's own description of it (``None``: the kind
    states none)."""

    model_config = _MODEL

    slug: str
    description: str | None


class RecipeMatch(BaseModel):
    """One answered recipe: the recipe, and its kinds as the installed catalogue describes them."""

    model_config = _MODEL

    slug: str
    title: str
    use_when: str
    node_kinds: tuple[str, ...]
    kinds: tuple[RecipeKind, ...]
    tools: tuple[str, ...]
    steps: tuple[str, ...]
    limits: tuple[str, ...]
    example: WorkflowGraph | None


class RecipeIndexEntry(BaseModel):
    model_config = _MODEL

    slug: str
    title: str


class RecipeSearch(BaseModel):
    """``listRecipes``'s answer: the matches, best first, and every recipe's slug and title."""

    model_config = _MODEL

    items: tuple[RecipeMatch, ...]
    index: tuple[RecipeIndexEntry, ...]


# ---------------------------------------------------------------- example graph helpers


def _node(node_id: str, slug: str, settings: dict[str, Any], mode: str, x: float) -> Node:
    return Node.model_validate(
        {
            "id": node_id,
            "kind": NodeKindRef(slug=slug, version=1),
            "settings": settings,
            "position": Position(x=x, y=0),
            "mode": mode,
        }
    )


def _edge(source: str, target: str, fields: dict[str, str] | None = None) -> Edge:
    return Edge(
        from_node=source,
        from_port="main",
        to_node=target,
        to_port="main",
        mapping=Mapping(fields=fields) if fields is not None else None,
    )


def _graph(nodes: Iterable[Node], edges: Iterable[Edge]) -> WorkflowGraph:
    return WorkflowGraph(nodes=list(nodes), edges=list(edges))


_HOURLY = {"time_zone": "UTC", "every_minutes": 60}

# ---------------------------------------------------------------- the recipes

#: The recipes, version 1. The first ones are the assistant prompt's per-case rules of
#: 30 Nov - 3 Dec 2026, moved here (oaf-api#681, #692, #707, #714, #715).
RECIPES_V1: tuple[Recipe, ...] = (
    Recipe(
        slug="read-a-feed",
        title="Read a feed (RSS or Atom) and act on each new entry",
        use_when="A workflow should react to new posts of one RSS or Atom feed, news or a blog.",
        keywords=(
            "rss",
            "atom",
            "feed",
            "news",
            "blog",
            "post",
            "entry",
            "watch",
            "leer",
            "noticias",
            "entrada",
            "vigilar",
        ),
        node_kinds=("trigger.watcher", "agent.published"),
        tools=(),
        steps=(
            "Start the workflow with trigger.watcher, source rss and the feed's url.",
            'Its item is {"item": {...the entry...}, "watcher": {"source": "rss"}}: the '
            "entry is under item.item, with guid, link, title, summary and published. So a "
            "mapping reads item.item.title or item.item.summary, never item.title, item.id or "
            "item.description.",
            "Give each entry to the next step, for example an agent step whose mapping is "
            '{"task": "item.item.summary"}, then deliver what the person asked for.',
            "To post each entry (or what an agent made of it) to a webhook, a chat or an API, "
            "see post-from-an-unattended-workflow first: a watcher's runs have nobody to approve a "
            "call, so how the post is made decides whether every run waits.",
            "Test it without an input: the test uses the feed's newest entry as its sample.",
        ),
        limits=(
            "A workflow's tool.call step cannot read a feed; the watcher reads it.",
            "To collect several feeds into one result, see collect-several-sources: watchers "
            "never meet in one run.",
        ),
        example=_graph(
            [
                _node(
                    "feed",
                    "trigger.watcher",
                    {"source": "rss", "url": "https://example.com/feed.xml"},
                    "all_items",
                    0,
                ),
                _node("summarize", "agent.published", {"agent_id": "agt_example"}, "per_item", 200),
            ],
            [_edge("feed", "summarize", {"task": "item.item.summary"})],
        ),
    ),
    Recipe(
        slug="collect-several-sources",
        title="Collect several feeds or sources into one result",
        use_when="Several feeds, pages or sources gathered on a schedule into one file, one "
        "message or one list, for example three news feeds into one JSON file every hour.",
        keywords=(
            "collect",
            "several",
            "sources",
            "feeds",
            "gather",
            "combine",
            "aggregate",
            "merge",
            "together",
            "many",
            "multiple",
            "digest",
            "reunir",
            "varios",
            "fuentes",
            "juntar",
            "combinar",
            "recopilar",
        ),
        node_kinds=("trigger.schedule", "data.code", "agent.published", "output.write_file"),
        tools=("rss.read", "web.fetch"),
        steps=(
            "Start with trigger.schedule, never one trigger.watcher per source.",
            "A data.code step in mode all_items returns one item per source, for example "
            "[{'url': 'https://example.com/feed.xml'}, ...].",
            "An agent.published step reads its one source and does the work asked for each "
            "entry (such as a topic), with an output schema for the fields asked (for example "
            "items, a list of objects with those fields). The agent reads an RSS or Atom feed "
            "with rss.read and a web page with web.fetch, with the sources' hosts in its "
            "allowed_hosts. Publish that agent before the workflow's test.",
            "A data.code step in mode all_items joins every item's data.items into one list.",
            "One final step delivers what the person asked for: output.write_file only when they "
            "asked for a file, output.message to send a message through an email or chat account "
            "they connected; to post it to an address they gave, see "
            "post-from-an-unattended-workflow. It runs once, on the joined list.",
        ),
        limits=(
            "Each run delivers the newest items again: tell the person so.",
            "For any other kind of source, tell the person what this platform can read (feeds, "
            "web pages, and the accounts connections.list shows they can connect) and ask "
            "before you build.",
        ),
        example=_graph(
            [
                _node("hourly", "trigger.schedule", _HOURLY, "all_items", 0),
                _node(
                    "sources",
                    "data.code",
                    {
                        "source": (
                            "def run(items):\n    return [{'url': 'https://example.com/a.xml'}, "
                            "{'url': 'https://example.com/b.xml'}]"
                        )
                    },
                    "all_items",
                    200,
                ),
                _node("read", "agent.published", {"agent_id": "agt_example"}, "per_item", 400),
                _node(
                    "join",
                    "data.code",
                    {
                        "source": (
                            "import json\n\ndef run(items):\n    rows = [r for i in items for r in "
                            "(i.get('data') or {}).get('items', [])]\n    return [{'text': "
                            "json.dumps(rows)}]"
                        )
                    },
                    "all_items",
                    600,
                ),
                _node(
                    "save",
                    "output.write_file",
                    {
                        "name": "news.json",
                        "content_type": "application/json",
                        "content": "item.text",
                    },
                    "per_item",
                    800,
                ),
            ],
            [
                _edge("hourly", "sources"),
                _edge("sources", "read", {"task": "item.url"}),
                _edge("read", "join"),
                _edge("join", "save"),
            ],
        ),
    ),
    Recipe(
        slug="run-on-a-schedule",
        title="Run something on a schedule (every hour, every day, a cron)",
        use_when="A workflow should run by itself at set times: every N minutes, hourly, daily "
        "at a time, or on a cron.",
        keywords=(
            "schedule",
            "every",
            "hour",
            "hourly",
            "daily",
            "day",
            "minutes",
            "cron",
            "weekly",
            "morning",
            "periodic",
            "programar",
            "cada",
            "hora",
            "diario",
            "dia",
            "semanal",
        ),
        node_kinds=("trigger.schedule", "agent.published", "output.write_file"),
        tools=(),
        steps=(
            "Start with trigger.schedule, with a time_zone and exactly one of every_minutes, "
            'daily_at ("HH:MM") or cron.',
            'Its item is {"slot": "..."}, the time of the run, and nothing else: map it into '
            'the next step, for example {"task": "\'Report for \' + item.slot"} into an agent '
            "step.",
            "Test it without an input: the test uses the schedule's current time as its sample.",
            "Nobody is there when a scheduled run posts or sends: to post to a webhook or an API, "
            "see post-from-an-unattended-workflow.",
        ),
        limits=(
            "Never make fields optional or add defaults so that an empty item passes a test: an "
            "empty test proves nothing.",
        ),
        example=_graph(
            [
                _node("hourly", "trigger.schedule", _HOURLY, "all_items", 0),
                _node("report", "agent.published", {"agent_id": "agt_example"}, "per_item", 200),
                _node(
                    "save",
                    "output.write_file",
                    {
                        "name": "report.md",
                        "content_type": "text/markdown",
                        "content": "item.answer",
                    },
                    "per_item",
                    400,
                ),
            ],
            [
                _edge("hourly", "report", {"task": "'Report for ' + item.slot"}),
                _edge("report", "save"),
            ],
        ),
    ),
    Recipe(
        slug="agent-step-in-a-workflow",
        title="Use an agent as a step of a workflow",
        use_when="A workflow step should be done by an agent: classify, summarise, answer, "
        "extract, or decide something about each item.",
        keywords=(
            "agent",
            "step",
            "classify",
            "summarise",
            "summarize",
            "extract",
            "llm",
            "ai",
            "model",
            "task",
            "input",
            "agente",
            "paso",
            "clasificar",
            "resumir",
        ),
        node_kinds=("trigger.webhook", "agent.published", "output.respond_webhook"),
        tools=(),
        steps=(
            "Build and publish the agent first with agents.request_publish, and ask for the "
            "workflow's test only once that publish is done: an agent.published step runs the "
            "agent's published version, and a test asked for before then is refused.",
            "The step (agent.published or agent.quick) takes its message from the field task of "
            "the mapping on its incoming connection, and nothing else: map the text the agent "
            'must answer into task, for example {"task": "item.question"}. When a run has kept '
            "items for the step before, check the task expression against them with the "
            "expression check: it must give the text, not nothing.",
            "An agent with input fields (its input_schema in agents.get has properties) takes no "
            "message. The mapping into it is one field named input whose expression is a CEL map "
            "literal of exactly those fields, read from that schema: "
            '{"input": "{\\"title\\": item.item.title}"}. A mapping key is a plain name, so '
            "input.title is refused. Every required field must be in the map; fields with a "
            "default may be left out. Do not map task, and do not add a separate step that "
            "builds task or the fields: the connection into the agent maps them.",
            "Its output item is {answer, data, files, run}: a later per-item step reads the reply "
            "as item.answer, and an agent with an output schema's fields as item.data.<field>.",
            "When a later step also needs the item each answer is about (its link, title or id), "
            "set keep_source to true on the agent step: each answer then also has source, the "
            "item before the mapping, read as item.source.<field> (straight after a feed watcher, "
            "item.source.item.link). Never make the agent repeat its input for this.",
        ),
        limits=(
            "A mapping that names any other field, or no mapping, gives the agent no message: "
            "step.agent_message_missing.",
            "Never put input fields into task as text: such an agent refuses a message "
            "(request.validation).",
            "agent.quick takes a prompt and a model only; for tools, examples or an output "
            "schema create and publish an agent and use agent.published. Give it no settings: "
            "temperature, max_tokens and other model settings are refused at publish "
            "(workflow.quick_agent_invalid) even though its test run passes.",
        ),
        example=_graph(
            [
                _node("ask", "trigger.webhook", {}, "all_items", 0),
                _node("answer", "agent.published", {"agent_id": "agt_example"}, "per_item", 200),
                _node(
                    "reply",
                    "output.respond_webhook",
                    {"body": {"fields": {"answer": "items[0].answer"}}},
                    "all_items",
                    400,
                ),
            ],
            [_edge("ask", "answer", {"task": "item.question"}), _edge("answer", "reply")],
        ),
    ),
    Recipe(
        slug="answer-a-webhook",
        title="Answer a request sent to a webhook",
        use_when="Another system posts JSON to an address and waits for the workflow's answer.",
        direction="inbound",
        keywords=(
            "webhook",
            "http",
            "post",
            "request",
            "respond",
            "reply",
            "endpoint",
            "api",
            "caller",
            "responder",
            "respuesta",
            "solicitud",
        ),
        node_kinds=("trigger.webhook", "agent.published", "output.respond_webhook"),
        tools=(),
        steps=(
            "Start with trigger.webhook. Its run has one item, the JSON object the caller "
            "posted, its fields at the top (a body that is not an object arrives under body). "
            "An array in the body stays one field of that item; it is never split into items.",
            'Map the caller\'s field into the next step, for example {"task": "item.question"} '
            'for a caller posting {"question": "..."}.',
            "End with output.respond_webhook. It runs once over all its items, so it has items "
            "and no item: its body reads the fields the step before it returned, as "
            "items[0].<field>. After an agent step that is items[0].answer, as in the example.",
            "To answer with values computed from the body instead of an agent's reply (a count "
            "or a total over an array field such as an order's items), put a data.code step in "
            "mode per_item in the agent's place, connected with no mapping, returning one item, "
            "for example def run(item): return {'count': len(item['items']), 'total': "
            "sum(r['qty'] * r['price'] for r in item['items'])}. The reply's body then reads "
            "that step's returned fields, not answer: "
            '{"fields": {"count": "items[0].count", "total": "items[0].total"}}.',
            "Test it with a sample input the person gives you, the same object a caller posts, "
            "never wrapped in items.",
        ),
        limits=(),
        example=_graph(
            [
                _node("ask", "trigger.webhook", {}, "all_items", 0),
                _node("answer", "agent.published", {"agent_id": "agt_example"}, "per_item", 200),
                _node(
                    "reply",
                    "output.respond_webhook",
                    {"body": {"fields": {"answer": "items[0].answer"}}},
                    "all_items",
                    400,
                ),
            ],
            [_edge("ask", "answer", {"task": "item.question"}), _edge("answer", "reply")],
        ),
    ),
    Recipe(
        slug="post-from-an-unattended-workflow",
        title="Post to a webhook or an API from a workflow that runs by itself",
        use_when="A workflow started by a schedule, a feed (watcher), a webhook or an email "
        "should post, notify or send to an address: a team webhook, a chat, an API.",
        keywords=(
            "post",
            "notify",
            "notification",
            "alert",
            "send",
            "webhook",
            "message",
            "slack",
            "discord",
            "teams",
            "unattended",
            "approval",
            "avisar",
            "notificar",
            "alerta",
            "enviar",
            "publicar",
            "mensaje",
            "aprobacion",
        ),
        node_kinds=("trigger.watcher", "tool.call"),
        tools=("http.request",),
        steps=(
            "A workflow that runs by itself (trigger.schedule, trigger.watcher, trigger.webhook "
            "or trigger.email) has nobody there to approve a call while it runs, and every run "
            "it starts has read outside content. So a step that posts (http.request, or any tool "
            "that changes something) stops and waits for a person's approval on every run, unless "
            "approval_off and safe_after_untrusted are both on for that call. approval_off alone "
            "still waits.",
            "If the address takes a key or a token: the person connects it as an HTTP connection "
            "(connections.request_setup). Post with a tool.call step: tool http.request, the "
            "connection's id in connection_id, args with method and a path under the "
            "connection's base URL (never a url), and approval_off and safe_after_untrusted both "
            "true. That step does not wait. Tell the person both are on and why.",
            "If the address takes no key (a plain webhook URL): give http.request to an agent, "
            "put the host in the agent's allowed_hosts, publish it, and use an agent.published "
            "step. That agent's call waits on every run while approval is on for it, and you "
            "cannot turn it off: only a person can. Before you ask to publish the workflow, tell "
            "the person plainly that every run will stop and wait for someone to approve the "
            "post, and ask them to choose: open the agent, and on its AI & Tools tab, under "
            'Tools, turn off "Ask before running" and turn on "Safe after untrusted input" for '
            "http.request, then publish the agent (runs then go through on their own); or "
            "publish anyway and approve each post themselves.",
            "Do the same for any other step that will wait: name the step and the tool, and ask "
            "before publishing, never after.",
        ),
        limits=(
            "output.webhook cannot run in this version: every step of it fails "
            "(step.tool_error, no_tool_pinned). Never build it.",
            "With no connection a tool.call step reaches no site.",
            "A human.approval step waits on purpose; it is not this.",
        ),
        example=_graph(
            [
                _node(
                    "feed",
                    "trigger.watcher",
                    {"source": "rss", "url": "https://example.com/feed.xml"},
                    "all_items",
                    0,
                ),
                _node(
                    "post",
                    "tool.call",
                    {
                        "tool": {"tool_id": "http.request", "schema_version": 2},
                        "connection_id": "conn_example",
                        "args": {
                            "fields": {
                                "method": "'POST'",
                                "path": "'/hooks/team'",
                                "json": "{'title': item.item.title, 'link': item.item.link}",
                            }
                        },
                        "approval_off": True,
                        "safe_after_untrusted": True,
                    },
                    "per_item",
                    200,
                ),
            ],
            [_edge("feed", "post")],
        ),
    ),
    Recipe(
        slug="call-a-web-api-in-a-workflow",
        title="Call a web API or read a web page from a workflow",
        use_when="A workflow step should fetch a page, call a site's API, or reach any web "
        "address.",
        direction="outbound",
        keywords=(
            "api",
            "http",
            "web",
            "page",
            "url",
            "fetch",
            "site",
            "website",
            "call",
            "rest",
            "connection",
            "pagina",
            "sitio",
            "llamar",
            "conexion",
        ),
        node_kinds=("trigger.schedule", "tool.call"),
        tools=("http.get", "http.request", "web.fetch"),
        steps=(
            "A tool.call step reaches a site only through the connection it names "
            "(connection_id in its settings), and only with the requests that connection allows.",
            "Use it with a connection's own tool, or with http.get or http.request and a path "
            "(never a url) under an HTTP connection.",
            "To read a page or call a web API that has no connection, give the tool (web.fetch, "
            "or one found with tools.find) to an agent, add the host to the agent's "
            "allowed_hosts, and use an agent step.",
            "A call that changes something (http.request, a POST or a send) in a workflow that "
            "runs by itself waits for a person's approval on every run unless it is set not to: "
            "see post-from-an-unattended-workflow.",
        ),
        limits=(
            "With no connection a tool.call step cannot reach any site: never build one with "
            "rss.read, web.fetch, a url, or a tool added from the API catalogue.",
            "To read a feed, start the workflow with trigger.watcher (see read-a-feed).",
            "If the person asks for a step that cannot work, say so and offer one of these.",
        ),
        example=_graph(
            [
                _node("hourly", "trigger.schedule", _HOURLY, "all_items", 0),
                _node(
                    "status",
                    "tool.call",
                    {
                        "tool": {"tool_id": "http.get", "schema_version": 1},
                        "connection_id": "con_example",
                        "args": {"fields": {"path": "'/v1/status'"}},
                    },
                    "per_item",
                    200,
                ),
            ],
            [_edge("hourly", "status")],
        ),
    ),
    Recipe(
        slug="one-file-from-many-items",
        title="Write many items as one file in a workflow",
        use_when="A workflow should save its items together as one file: a CSV, a JSON list or "
        "a report built from many rows.",
        keywords=(
            "file",
            "csv",
            "json",
            "report",
            "write",
            "save",
            "export",
            "list",
            "rows",
            "table",
            "archivo",
            "guardar",
            "exportar",
            "informe",
            "tabla",
        ),
        node_kinds=("trigger.manual", "data.code", "output.write_file"),
        tools=(),
        steps=(
            "Put the items together first with a data.code step in mode all_items that returns "
            "one item holding the whole text, for example [{'text': csv_text}].",
            'Then one output.write_file with that text as content ("item.text"), a name such as '
            "report.csv and a content_type such as text/csv.",
        ),
        limits=(
            "Writing per item makes one file per item, and every run makes new files: it never "
            "adds to an earlier file.",
        ),
        example=_graph(
            [
                _node("start", "trigger.manual", {}, "all_items", 0),
                _node(
                    "table",
                    "data.code",
                    {
                        "source": (
                            "def run(items):\n    lines = ['name'] + "
                            "[str(i.get('name', '')) for i in items]\n"
                            "    return [{'text': '\\n'.join(lines)}]"
                        )
                    },
                    "all_items",
                    200,
                ),
                _node(
                    "save",
                    "output.write_file",
                    {"name": "report.csv", "content_type": "text/csv", "content": "item.text"},
                    "per_item",
                    400,
                ),
            ],
            [_edge("start", "table"), _edge("table", "save")],
        ),
    ),
    Recipe(
        slug="downloadable-file-from-an-agent",
        title="Let an agent produce a file the person can download",
        use_when="An agent should hand back a file, such as a CSV, a report or an export, that "
        "the person downloads from the run.",
        keywords=(
            "download",
            "downloadable",
            "csv",
            "file",
            "export",
            "report",
            "attachment",
            "artifact",
            "spreadsheet",
            "descargar",
            "descargable",
            "archivo",
            "exportar",
            "informe",
        ),
        node_kinds=(),
        tools=("files.save_artifact",),
        steps=(
            "Give the agent files.save_artifact.",
            "Tell it in its prompt to pass the file's text as content, with a name such as "
            "table.csv and a content_type such as text/csv.",
        ),
        limits=(
            "It needs no checkout and no files.write: files.write, files.read and files.list "
            "work only on an agent with a GitHub checkout (the git engine setting).",
        ),
        example=None,
    ),
)


# ---------------------------------------------------------------- the check


def recipe_problems(
    recipes: Iterable[Recipe], catalogue: NodeKindCatalogue = CATALOGUE_V1
) -> list[str]:
    """Every problem of these recipes against this catalogue, as plain sentences; ``[]`` when there
    is none. What it checks: unique slugs; every named kind is in the catalogue; every example has
    no problem under ``graph.validate`` with the expression library and the draft's own scope
    shapes (what a draft save reports); and the kinds an example uses are exactly the named ones."""
    library = CelExpressionLibrary()
    problems: list[str] = []
    seen: set[str] = set()
    for recipe in recipes:
        if recipe.slug in seen:
            problems.append(f"{recipe.slug}: listed twice")
        seen.add(recipe.slug)
        for slug in recipe.node_kinds:
            if catalogue.newest(slug) is None:
                problems.append(f"{recipe.slug}: names {slug}, which is not in the catalogue")
        if recipe.example is None:
            continue
        used = {node.kind.slug for node in recipe.example.nodes}
        if used != set(recipe.node_kinds):
            problems.append(
                f"{recipe.slug}: its example uses {sorted(used)} but it names "
                f"{sorted(recipe.node_kinds)}"
            )
        shapes = draft_scope_shapes(recipe.example, WorkflowSettings(), catalogue, {})
        for found in validate(recipe.example, catalogue, library=library, scope_shapes=shapes):
            where = found.node_id or f"edge {found.edge_index}"
            problems.append(
                f"{recipe.slug}: its example has {found.reason} at {where} ({found.code}) "
                f"{found.params}"
            )
        problems += [f"{recipe.slug}: {p}" for p in reply_field_problems(recipe.example, catalogue)]
    return problems


#: ``items[0].answer`` in a reply's body: the field of the step before it that the reply reads.
_ITEMS_FIELD = re.compile(r"\bitems\[\d+\]\.([A-Za-z_][A-Za-z0-9_]*)")


def _returned_fields(source: str) -> frozenset[str] | None:
    """The keys of the dicts ``run`` returns in ``data.code`` source, when every ``return`` in it
    is a dict literal with string keys; ``None`` when the source says less than that."""
    try:
        tree = ast.parse(source)
    except SyntaxError:
        return None
    runs = [n for n in tree.body if isinstance(n, ast.FunctionDef) and n.name == "run"]
    if len(runs) != 1:
        return None
    keys: set[str] = set()
    returns = [n for n in ast.walk(runs[0]) if isinstance(n, ast.Return)]
    if not returns:
        return None
    for ret in returns:
        if not isinstance(ret.value, ast.Dict):
            return None
        for key in ret.value.keys:
            if not (isinstance(key, ast.Constant) and isinstance(key.value, str)):
                return None
            keys.add(key.value)
    return frozenset(keys)


def _output_fields(node: Node, catalogue: NodeKindCatalogue) -> frozenset[str] | None:
    """The fields ``node``'s output item holds, when they are known: its kind's closed output
    shape, or a ``data.code`` step's returned dict literals. ``None``: not known."""
    kind = catalogue.get(node.kind.slug, node.kind.version)
    if kind is None:
        return None
    if kind.slug == "data.code":
        source = node.settings.get("source")
        return _returned_fields(source) if isinstance(source, str) else None
    shape = output_shape_for(kind, node)
    if isinstance(shape, dict) and isinstance(shape.get("properties"), dict):
        return frozenset(shape["properties"])
    return None


def reply_field_problems(graph: WorkflowGraph, catalogue: NodeKindCatalogue) -> list[str]:
    """Every ``items[<n>].<field>`` an ``output.respond_webhook`` body reads that a step feeding
    it does not output (OpenAgenticFramework#768: a reply reading ``items[0].answer`` after a
    code step that returns count and total answers nothing). A step whose output is not known
    is not judged. ``graph.validate`` does not check this: a reply's ``items`` has no shape."""
    by_id = {n.id: n for n in graph.nodes}
    problems: list[str] = []
    for reply in graph.nodes:
        if reply.kind.slug != "output.respond_webhook":
            continue
        body = reply.settings.get("body")
        texts: list[str] = []
        if isinstance(body, str):
            texts = [body]
        elif isinstance(body, dict) and isinstance(body.get("fields"), dict):
            texts = [v for v in body["fields"].values() if isinstance(v, str)]
        read = {m.group(1) for t in texts for m in _ITEMS_FIELD.finditer(t)}
        for edge in graph.edges:
            source = by_id.get(edge.from_node)
            if edge.to_node != reply.id or source is None:
                continue
            fields = _output_fields(source, catalogue)
            if fields is None:
                continue
            for name in sorted(read - fields):
                problems.append(
                    f"its reply {reply.id} reads items[0].{name}, which {source.id} "
                    f"({source.kind.slug}) does not output (it outputs {sorted(fields)})"
                )
    return problems


# ---------------------------------------------------------------- the search

#: Words that say nothing about the task, English and Spanish.
_STOP = frozenset(
    "a an and any as at be by can do for from have i in into is it its me my of on one or "
    "our should so some something that the then this to up we when with without workflow "
    "want need make build create get "
    "al como con de del el en es esta este la las lo los mi para por que se su sus un una "
    "unos unas y o flujo quiero necesito hacer crear".split()
)
#: A word that matches a keyword counts most, then the title or ``use_when``, then a step, a
#: limit or the description of a kind the recipe names.
_KEYWORD, _HEADLINE, _BODY = 3, 2, 1
#: A direction read from the request (``query_direction``) counts as two keywords: it is read from
#: a verb and the noun it governs, the two words the scores above cannot tell apart.
_DIRECTION = 2 * _KEYWORD
#: Two different words match only when the shorter, a prefix of the other, is at least this long.
_PREFIX = 4


def _fold(text: str) -> str:
    decomposed = unicodedata.normalize("NFKD", text.lower())
    return "".join(c for c in decomposed if not unicodedata.combining(c))


def _words(text: str) -> set[str]:
    folded = _fold(text)
    cleaned = "".join(c if c.isalnum() else " " for c in folded)
    return {w for w in cleaned.split() if w not in _STOP}


def _matches(word: str, words: set[str]) -> bool:
    if word in words:
        return True
    for other in words:
        short, long = (word, other) if len(word) <= len(other) else (other, word)
        if len(short) >= _PREFIX and long.startswith(short):
            return True
    return False


# ---------------------------------------------------------------- the direction of a request

Direction = Literal["inbound", "outbound"]


def _forms(text: str) -> frozenset[str]:
    return frozenset(text.split())


#: Word forms, English and Spanish, written out one by one: no prefix match here, so ``call`` is
#: not ``caller`` and ``llamar`` is not ``llamador``. A form missing from these lists reads as no
#: direction, which falls back to word scores.
_REACH_OUT = _forms(
    "call calls calling called fetch fetches fetching fetched query queries querying invoke "
    "invokes invoking invoked download downloads downloading get gets getting retrieve "
    "retrieves retrieving pull pulls pulling hit hits hitting ping pings pinging scrape "
    "scrapes scraping lookup consume consumes consuming connect connects "
    "connecting integrate integrates integrating talk talks talking "
    "llamar llama llaman llamo llame llamando llamado consultar consulta consultan consulte "
    "consultando obtener obtiene obtienen obtenga obteniendo invocar invoca invoque invocando "
    "invocado descargar descarga descargue descargando buscar busca busque buscando extraer "
    "extrae extraiga extrayendo pedir pide piden pida pidiendo consumir consume consuma "
    "consumiendo conectar conecta conecte conectando integrar integra integre integrando"
)
_SEND = _forms(
    "send sends sending sent post posting posted make makes making submit submits submitting "
    "push pushes pushing upload uploads uploading notify notifies notifying "
    "enviar envia envian envie envio enviando enviado mandar manda mandan mande mandando "
    "hacer hace hacen haga haciendo realizar realiza realice realizando subir sube suba "
    "subiendo notificar notifica notifique avisar avisa avise"
)
#: ``make a webhook``, ``hacer un endpoint que responda``: making a thing that is called is
#: building it, so inbound (OpenAgenticFramework#768: the bench's "Make a webhook that receives
#: an order" read outbound and found the API-call recipe first). Only the object alone or with a
#: relative clause of being reached (``_makes_a_callee``); ``make an API call`` is a call made.
_MAKE = _forms("make makes making hacer hace hacen haga haciendo")
#: What may stand between the object and a verb of being reached: ``that receives``, ``to
#: receive``, ``que reciba``, ``para recibir``.
_RELATIVE = _forms("that which who que to para")
_BUILDABLE = _forms("webhook webhooks endpoint endpoints api apis")
#: The form a third party is the subject of (``Stripe sends a webhook``): when the word before
#: it is a name and not the workflow, the third party reaches out, so the direction turns over.
_THIRD_PERSON = _forms(
    "calls fetches queries invokes downloads gets retrieves pulls hits pings consumes connects "
    "sends posts makes submits pushes uploads notifies "
    "llama llaman consulta consultan obtiene obtienen invoca descarga busca pide piden consume "
    "conecta envia envian manda mandan hace hacen realiza sube notifica avisa"
)
#: ``called by another app``: a participle, then ``by``, has a third party for its subject.
_PARTICIPLE = _forms("called invoked sent posted fetched llamado invocado enviado")
_BY = _forms("by por")
#: Getting a webhook or a request is receiving one; getting a page or an API answer is a call.
_ACQUIRE = _forms("get gets getting obtener obtiene obtienen obtenga obteniendo")
_RECEIVABLE = _forms(
    "webhook webhooks request requests solicitud solicitudes peticion peticiones llamada llamadas"
)
#: Also a noun (``an API request``), so a verb only as the request's first word.
_VERB_IF_FIRST = _forms("request pedir")
_BE_REACHED = _forms(
    "receive receives receiving received accept accepts accepting answer answers answering "
    "respond responds responding reply replies replying listen listens listening return "
    "returns returning arrive arrives arriving "
    "recibir recibe reciben reciba recibiendo aceptar acepta aceptan acepte aceptando "
    "responder responde responden responda respondiendo contestar contesta conteste "
    "contestando escuchar escucha escuche escuchando devolver devuelve devuelva devolviendo "
    "llegar llega llegan llegue"
)
_BUILD = _forms(
    "build builds building create creates creating expose exposes exposing publish publishes "
    "publishing crear crea cree creando construir construye construya construyendo exponer "
    "expone exponga exponiendo publicar publica publique publicando"
)
_READ = _forms("read reads reading leer lee lea leyendo")
#: Starting a run: ``start a workflow from an API`` is inbound, decided by ``from`` (``_FROM``).
_START = _forms(
    "start starts starting trigger triggers triggering triggered launch launches run runs "
    "iniciar inicia inicie iniciando disparar dispara dispare disparando arrancar arranca "
    "arranque arrancando ejecutar ejecuta ejecute"
)
_WHEN = _forms("when whenever cuando")
_VERBS = _REACH_OUT | _SEND | _BE_REACHED | _BUILD | _READ | _START
_REMOTE = _forms(
    "api apis endpoint endpoints url urls service services server servers web page pages site "
    "sites website websites rest webhook webhooks servicio servicios servidor servidores pagina "
    "paginas sitio sitios"
)
_REQUEST = _forms(
    "request requests data solicitud solicitudes peticion peticiones datos llamada llamadas"
)
_REPLY = _forms(
    "response responses reply replies status caller callers respuesta respuestas llamador"
)
#: A request has a direction only if it is about a web request at all: at least one of these
#: is in it. ``answer customer questions`` or ``receive a summary every morning`` read none.
#: ``request`` and ``response`` alone are not here: ``answer each support request`` is not one.
_WEB = _REMOTE | _forms(
    "http https json caller callers llamador incoming inbound entrante entrantes"
)
#: What a feed is read for: reading or fetching these is ``read-a-feed``'s, not a web call.
_FEED = _forms("rss atom feed feeds blog blogs news noticias posts entries entradas")
_FROM = _forms("from via desde mediante")
#: ``send data to my workflow``: the workflow is what is reached. Spanish ``a`` is also the
#: English article (``a workflow``), so it counts only before a Spanish determiner (``_ES_DET``).
_TO = _forms("to into al hacia")
_ES_DET = _forms("mi mis su sus un una el la los las este esta nuestro nuestra")
_SELF = _forms("workflow workflows flow flujo flujos step steps paso pasos")
_NOUNS = _REMOTE | _REQUEST | _REPLY | _SELF
#: What a person's ``answer``, ``receive`` or ``return`` must be about to be the inbound recipe:
#: ``answer a webhook``, ``receive a POST``, ``return a JSON response`` -- not ``answer customer
#: questions using an API``, whose API is a tool, not the thing being answered.
_CALL_OBJECT = _forms(
    "webhook webhooks request requests solicitud solicitudes peticion peticiones llamada "
    "llamadas call calls post json http https caller callers llamador incoming inbound "
    "entrante entrantes"
)


def _heads(governed: list[str]) -> list[str]:
    """``governed`` without a noun that only modifies the noun after it: in ``the webhook caller``
    the head is ``caller``, and in ``the API response`` it is ``response``."""
    return [
        t
        for i, t in enumerate(governed)
        if not (t in _NOUNS and i + 1 < len(governed) and governed[i + 1] in _NOUNS)
    ]


#: Words that may stand between a verb and its object: ``notify my workflow``.
_DET = _forms("the my our this your a an el la mi nuestro nuestra este esta tu su un una")


def _makes_a_callee(tokens: list[str], at: int) -> bool:
    """``make a webhook``, ``make an endpoint that answers``: ``make`` whose object is a thing
    that is called (``_BUILDABLE``), and then either nothing more or a clause whose verb is
    reached (``that receives``, ``to receive``, ``para recibir``). Anything else after the
    object reads as the thing making a call, and is left to the other rules: ``make an API
    call``, ``make API GET requests to Stripe``, ``make the webhook post to Slack``, ``make
    webhooks to Discord``.
    Read on the words themselves, not ``_governed``: ``call`` and ``post`` are also verbs."""
    if tokens[at] not in _MAKE:
        return False
    rest = [t for t in tokens[at + 1 :] if t not in _DET][:3]
    if not rest or rest[0] not in _BUILDABLE:
        return False
    if len(rest) == 1:
        return True
    return rest[1] in _RELATIVE and len(rest) > 2 and rest[2] in _BE_REACHED


def _reaches_self(governed: list[str]) -> bool:
    """The workflow is what the verb reaches: its object (``notify my workflow``, ``make my
    workflow callable``) or after a preposition of destination (``to my workflow``, ``a mi
    flujo``)."""
    rest = [t for t in governed[:3] if t not in _DET]
    if rest and rest[0] in _SELF and any(t in _DET for t in governed[:2]):
        return True
    for i, token in enumerate(governed):
        after = governed[i + 1 : i + 3]
        if token in _TO and any(t in _SELF for t in after):
            return True
        if token == "a" and len(after) == 2 and after[0] in _ES_DET and after[1] in _SELF:
            return True
    return False


def _is_verb(tokens: list[str], at: int) -> bool:
    """A lexicon verb, unless a determiner makes it a noun: ``a POST``, ``the call``."""
    token = tokens[at]
    if at > 0 and tokens[at - 1] in _DET:
        return False
    return token in _VERBS or (at == 0 and token in _VERB_IF_FIRST)


def _governed(tokens: list[str], start: int) -> list[str]:
    """The words after ``tokens[start]`` up to the next verb: what that verb governs."""
    out = []
    for at in range(start + 1, len(tokens)):
        if _is_verb(tokens, at):
            break
        out.append(tokens[at])
    return out


#: Subjects that are another system: ``another app sends``, ``el sistema envia``.
_EXTERNAL = _forms(
    "app apps application applications system systems client clients platform platforms "
    "partner partners aplicacion aplicaciones sistema sistemas cliente clientes plataforma "
    "plataformas tercero terceros"
)


def _third_party_subject(tokens: list[str], cased: list[str], at: int) -> bool:
    """``Stripe sends``, ``GitHub posts``, ``another app sends``: the word before the verb names
    another system, either a word for one (``_EXTERNAL``) or a capitalised name. The workflow's
    own parts (``the agent fetches``, ``my script sends``) are lower-case common nouns, so they
    are not taken for one; ``The agent`` capitalised at the start is a stop word then a noun."""
    if tokens[at] not in _THIRD_PERSON or at == 0:
        return False
    before = tokens[at - 1]
    if before in _EXTERNAL:
        return True
    named = cased[at - 1][:1].isupper()
    return named and before not in _STOP and before not in _SELF and before not in _VERBS


def _turned(direction: Direction | None) -> Direction | None:
    return {"inbound": "outbound", "outbound": "inbound", None: None}[direction]


def _subject(tokens: list[str], at: int) -> str | None:
    """The nearest word before ``tokens[at]`` that is not a stop word: ``endpoint`` in ``an HTTP
    endpoint that answers``, ``request`` in ``when a request arrives``."""
    for token in reversed(tokens[:at]):
        if token not in _STOP:
            return token
    return None


def _be_reached(tokens: list[str], at: int, governed: list[str]) -> Direction | None:
    """``answer``, ``receive``, ``return``: inbound only when what is answered is a request
    (``_CALL_OBJECT``), as its object, or as the subject of one with no object (``a request
    arrives``, ``an endpoint that answers``), or when the workflow is what is reached."""
    if any(t in _CALL_OBJECT for t in governed) or _reaches_self(governed):
        return "inbound"
    subject = _subject(tokens, at)
    has_object = any(t not in _STOP for t in governed)
    if not has_object and subject is not None and (subject in _CALL_OBJECT or subject in _REMOTE):
        return "inbound"
    return None


def _started_by(tokens: list[str]) -> Direction | None:
    """``start a workflow from an API request``, ``run the workflow when a webhook arrives``: a
    word that starts a run, then ``from``, ``via`` or ``when`` before something of the web, in
    the same clause. Read before any other verb, so a later ``and send data to an agent`` does
    not decide it."""
    for i, token in enumerate(tokens):
        if token not in _START or not _is_verb(tokens, i):
            continue
        governed = _governed(tokens, i)
        for j, word in enumerate(governed):
            if (word in _FROM or word in _WHEN) and any(
                t in _REMOTE or t in _CALL_OBJECT for t in governed[j + 1 :]
            ):
                return "inbound"
    return None


def _decide(verb: str, governed: list[str]) -> Direction | None:
    if verb in _START or verb in _BE_REACHED:
        return None
    if _reaches_self(governed):
        return "inbound"
    governed = _heads(governed)
    if verb in (_REACH_OUT | _SEND | _READ) and any(t in _FEED for t in governed):
        return None
    if verb in _ACQUIRE and any(t in _RECEIVABLE for t in governed[:3]):
        return "inbound"
    if verb in _REACH_OUT or verb in _VERB_IF_FIRST:
        return "outbound" if any(t in _REMOTE or t in _REQUEST for t in governed) else None
    if verb in _SEND:
        for token in governed:
            if token in _REPLY:
                return "inbound"
            if token in _REMOTE or token in _REQUEST:
                return "outbound"
        return None
    if verb in _BUILD:
        return "inbound" if any(t in _REMOTE for t in governed) else None
    if verb in _READ:
        return "outbound" if any(t in _REPLY or t in _REMOTE for t in governed) else None
    return None


def query_direction(q: str) -> Direction | None:
    """Which way the request in ``q`` goes: ``outbound`` (the workflow calls out), ``inbound``
    (something calls the workflow) or ``None`` (nothing in ``q`` says).

    Only a request that names something of the web (``_WEB``) has a direction. The first verb
    whose governed words decide it wins, so ``call an API to get a response`` is outbound and
    ``build an API that others can call`` is inbound; ``to my workflow`` after a verb is inbound;
    a verb whose subject is a third party (``Stripe sends a webhook``, ``called by an app over
    HTTP``) turns over; reading or fetching a feed, blog or news says nothing. ``answer``,
    ``receive`` and ``return`` are inbound only about a request (``_CALL_OBJECT``). A word that
    starts a run, then ``from``, ``via`` or ``when`` before something of the web, is read before
    any other verb and is inbound (``start a workflow from an API request and send data to an
    agent``); ``data from an API`` alone says nothing."""
    return _read(q)[0]


def _read(q: str) -> tuple[Direction | None, Direction | None]:
    """``(direction, ruled out)``: ``query_direction``'s answer, and ``inbound`` when none was read
    but the request answers, receives or returns something that is not a request (``answer
    customer questions using an API``): the inbound recipe is then not the one meant."""
    unaccented = "".join(
        c
        for c in unicodedata.normalize("NFKD", q[:MAX_QUERY_LENGTH])
        if not unicodedata.combining(c)
    )
    # One word list in two cases, so a word's case is read at the same position as the word.
    cased = "".join(c if c.isalnum() else " " for c in unaccented).split()
    tokens = [word.lower() for word in cased]
    if not any(t in _WEB for t in tokens):
        return None, None
    started = _started_by(tokens)
    if started is not None:
        return started, None
    ruled_out: Direction | None = None
    for i, token in enumerate(tokens):
        if token in _PARTICIPLE and tokens[i + 1 : i + 2] and tokens[i + 1] in _BY:
            return "inbound", None
        if not _is_verb(tokens, i):
            continue
        governed = _governed(tokens, i)
        if token in _BE_REACHED:
            reached = _be_reached(tokens, i, governed)
            if reached is not None:
                return reached, None
            ruled_out = "inbound"
            continue
        if _makes_a_callee(tokens, i):
            return "inbound", None
        decided = _decide(token, governed)
        if decided is not None and not _reaches_self(governed):
            if token in (_REACH_OUT | _SEND) and _third_party_subject(tokens, cased, i):
                decided = _turned(decided)
        if decided is not None:
            return decided, None
    return None, ruled_out


def _description(catalogue: NodeKindCatalogue, slug: str) -> str | None:
    kind = catalogue.newest(slug)
    if kind is None:
        return None
    text = kind.settings_schema.get("description")
    return text if isinstance(text, str) else None


def _score(recipe: Recipe, query: set[str], catalogue: NodeKindCatalogue) -> int:
    fields = (
        (_KEYWORD, _words(" ".join(recipe.keywords))),
        (_HEADLINE, _words(f"{recipe.title} {recipe.use_when}")),
        (
            _BODY,
            _words(
                " ".join(
                    [
                        *recipe.steps,
                        *recipe.limits,
                        *recipe.node_kinds,
                        *recipe.tools,
                        *(_description(catalogue, s) or "" for s in recipe.node_kinds),
                    ]
                )
            ),
        ),
    )
    return sum(
        max((weight for weight, words in fields if _matches(word, words)), default=0)
        for word in query
    )


def _match(recipe: Recipe, catalogue: NodeKindCatalogue) -> RecipeMatch:
    return RecipeMatch(
        slug=recipe.slug,
        title=recipe.title,
        use_when=recipe.use_when,
        node_kinds=recipe.node_kinds,
        kinds=tuple(
            RecipeKind(slug=s, description=_description(catalogue, s)) for s in recipe.node_kinds
        ),
        tools=recipe.tools,
        steps=recipe.steps,
        limits=recipe.limits,
        example=recipe.example,
    )


def search_recipes(
    q: str,
    *,
    limit: int = DEFAULT_LIMIT,
    catalogue: NodeKindCatalogue = CATALOGUE_V1,
    recipes: tuple[Recipe, ...] = RECIPES_V1,
) -> RecipeSearch:
    """The recipes that match ``q``, best first, at most ``limit``, and the index of all of them.

    A recipe scores, for each word of ``q`` (lower-cased, accents folded, stop words dropped), the
    weight of the strongest field holding a matching word: a keyword 3, the title or ``use_when``
    2, a step, a limit, a named kind or tool, or a named kind's catalogue description 1. Only a
    score above 0 is answered.

    When ``query_direction`` reads a direction, a recipe stating it scores two keywords more (so
    it is answered even when no word matched: the direction is itself the match), and a recipe
    stating the opposite ranks after every recipe that does not, however well its words match; it
    is still listed. A recipe for a direction the request rules out (``_read``) ranks the same
    way. With neither, ranking is by score alone. Ties keep the catalogue's order."""
    if not 1 <= limit <= MAX_LIMIT:
        raise ValueError(f"limit is 1 to {MAX_LIMIT}")
    query = _words(q[:MAX_QUERY_LENGTH])
    direction, ruled_out = _read(q)
    ranked = []
    for i, recipe in enumerate(recipes):
        score = _score(recipe, query, catalogue)
        if direction is not None and recipe.direction == direction:
            score += _DIRECTION
        if score <= 0:
            continue
        opposite = recipe.direction is not None and (
            recipe.direction == ruled_out
            or (direction is not None and recipe.direction != direction)
        )
        ranked.append((opposite, -score, i, recipe))
    best = sorted(ranked, key=lambda s: s[:3])[:limit]
    return RecipeSearch(
        items=tuple(_match(r, catalogue) for *_, r in best),
        index=tuple(RecipeIndexEntry(slug=r.slug, title=r.title) for r in recipes),
    )


def render_recipes(
    catalogue: NodeKindCatalogue = CATALOGUE_V1, recipes: tuple[Recipe, ...] = RECIPES_V1
) -> str:
    """Every recipe as prompt text, for a run that cannot search them (its pins carry no
    ``recipes.find``): the same guidance from the same source. Examples are left out."""
    blocks = []
    for recipe in recipes:
        pieces = [*recipe.node_kinds, *recipe.tools]
        lines = [f"- **{recipe.title}** ({recipe.slug}). Use when: {recipe.use_when}"]
        if pieces:
            lines.append(f"  Pieces: {', '.join(f'`{p}`' for p in pieces)}.")
        lines += [f"  {n}. {step}" for n, step in enumerate(recipe.steps, start=1)]
        lines += [f"  Limit: {limit}" for limit in recipe.limits]
        for slug in recipe.node_kinds:
            text = _description(catalogue, slug)
            if text:
                lines.append(f"  `{slug}`: {text}")
        blocks.append("\n".join(lines))
    return "\n".join(blocks) + "\n"
