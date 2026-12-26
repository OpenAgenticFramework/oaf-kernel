# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""The node-kind catalogue, version 1 (M08 section 2; P4S-1, README C92).

Thirty kinds, each ``version=1``: one per design 6.8 row plus inbound email (6.9). Each carries
its fixed ports, its default mode and the modes it accepts, where its step runs (P4S-15), and its
settings JSON schema, whose required content is the contract's table. ``oaf-api`` seeds the
``node_kinds`` installation table from ``CATALOGUE_V1``; ``graph.validate`` reads a
``NodeKindCatalogue``. A rename after release is a new kind version, never an edit here.

Two port families depend on settings: ``logic.switch`` has ``case_1`` … ``case_<n>`` (``n`` its
number of ``cases``) and ``default``; ``logic.merge`` has ``in_1`` … ``in_<n>`` (``n`` its
``inputs``). They are written ``case_<n>`` and ``in_<n>`` in ``inputs``/``outputs`` and resolved by
``ports``. Every node whose ``on_error`` is ``error_edge`` also has an output port ``error``.

The schemas say what JSON Schema can say. What it cannot is checked by ``settings_errors`` with
the owning model: M11's trigger specs (``ScheduleSpec``'s "exactly one shape", ``WatcherSpec``'s
"url or connection") and the quick agent (``QuickAgent``). An approval or form node's
``deadline_outcome`` admits ``approve`` in the schema on purpose, so that ``graph.validate`` reports
it under its own reason (``deadline_outcome_not_allowed``, R25, P4S-11) rather than as a settings
problem.
"""

from collections.abc import Iterable, Iterator
from copy import deepcopy
from typing import Any, Literal

from jsonschema import Draft202012Validator
from pydantic import BaseModel, ConfigDict, Field, ValidationError

from oaf_kernel.contracts.m05_tools import ToolRef
from oaf_kernel.contracts.m08_workflows import MAX_MAPPING_FIELDS, Node, NodeKindRef, QuickAgent
from oaf_kernel.contracts.m11_triggers import EmailSpec, ScheduleSpec, WatcherSpec, WebhookSpec

__all__ = [
    "CATALOGUE_V1",
    "FIXED_TOOLS",
    "NODE_KINDS_V1",
    "DeadlineOutcome",
    "Mode",
    "NodeKind",
    "NodeKindCatalogue",
    "OutputShapeVariant",
    "Step",
    "expression_settings",
    "output_shape_for",
    "ports",
    "settings_errors",
]

_MODEL = ConfigDict(frozen=True, extra="forbid", hide_input_in_errors=True)

Step = Literal["platform", "box"]
Mode = Literal["per_item", "all_items"]
DeadlineOutcome = Literal["reject", "fail_run"]
Group = Literal["trigger", "agent", "logic", "data", "tool", "human", "output"]

#: Where an expression sits in a kind's settings: a whole CEL expression, a holed text, a list of
#: CEL expressions, a ``Mapping``, or (``output.respond_webhook``'s ``body``) a mapping or one CEL
#: expression.
ExpressionSlot = Literal["cel", "holed", "cel_list", "mapping", "mapping_or_cel"]


class OutputShapeVariant(BaseModel):
    """One settings-dependent output shape (2026-11-28, OpenAgenticFramework#628): ``shape`` applies
    when every dotted setting path in ``when`` holds that value in the node's settings."""

    model_config = _MODEL

    when: dict[str, str]
    shape: dict[str, Any]


class NodeKind(BaseModel):
    """One kind at one version: section 3's ``NodeKind`` response model, plus the expression slots
    ``graph.validate`` parses.

    ``output_shape`` and ``output_shape_variants`` (2026-11-28, OpenAgenticFramework#628) say what
    item every output port carries, in ``check``'s shape form: an object with ``properties`` is
    closed, one without is open, and ``None`` means the kind does not know. They change no run, so
    they sit on version 1 (``output_shape_for`` resolves them for a node)."""

    model_config = _MODEL

    slug: str = Field(pattern=r"^[a-z]+\.[a-z_]+$")
    version: int = Field(ge=1)
    group: Group
    step: Step
    default_mode: Mode
    modes: tuple[Mode, ...]
    inputs: tuple[str, ...]
    outputs: tuple[str, ...]
    settings_schema: dict[str, Any]
    label_key: str
    deprecated: bool = False
    expressions: tuple[tuple[str, ExpressionSlot], ...] = ()
    output_shape: dict[str, Any] | None = None
    output_shape_variants: tuple[OutputShapeVariant, ...] = ()

    @property
    def ref(self) -> NodeKindRef:
        return NodeKindRef(slug=self.slug, version=self.version)


class NodeKindCatalogue:
    """The installed kinds, every version. Immutable: ``with_kinds`` returns a new catalogue (an
    upgrade that ships a version 2 adds it; the version 1 stays, P4S-1)."""

    def __init__(self, kinds: Iterable[NodeKind]) -> None:
        self._kinds: dict[tuple[str, int], NodeKind] = {}
        for kind in kinds:
            key = (kind.slug, kind.version)
            if key in self._kinds:
                raise ValueError(f"{kind.slug}@{kind.version} is listed twice")
            self._kinds[key] = kind

    def get(self, slug: str, version: int) -> NodeKind | None:
        return self._kinds.get((slug, version))

    def newest(self, slug: str) -> NodeKind | None:
        versions = [k for (s, _), k in self._kinds.items() if s == slug]
        return max(versions, key=lambda k: k.version, default=None)

    def with_kinds(self, kinds: Iterable[NodeKind]) -> "NodeKindCatalogue":
        return NodeKindCatalogue([*self._kinds.values(), *kinds])

    def __iter__(self) -> Iterator[NodeKind]:
        return iter(sorted(self._kinds.values(), key=lambda k: (k.slug, k.version)))

    def __len__(self) -> int:
        return len(self._kinds)

    def __contains__(self, ref: object) -> bool:
        return isinstance(ref, NodeKindRef) and (ref.slug, ref.version) in self._kinds


# ---------------------------------------------------------------- schema pieces

_CEL: dict[str, Any] = {"type": "string", "minLength": 1, "maxLength": 4096}
_HOLED: dict[str, Any] = {"type": "string", "maxLength": 4096}
_MAPPING: dict[str, Any] = {
    "type": "object",
    "required": ["fields"],
    "additionalProperties": False,
    "properties": {
        "fields": {
            "type": "object",
            "maxProperties": MAX_MAPPING_FIELDS,
            "propertyNames": {"pattern": "^[A-Za-z_][A-Za-z0-9_]{0,63}$"},
            "additionalProperties": _CEL,
        }
    },
}
_ID: dict[str, Any] = {"type": "string", "minLength": 1}
_TOOL: dict[str, Any] = {
    "type": "object",
    "required": ["tool_id", "schema_version"],
    "additionalProperties": False,
    "properties": {
        "package": {"type": ["string", "null"]},
        "tool_id": _ID,
        "schema_version": {"type": "integer", "minimum": 1},
    },
}
_INPUT_SCHEMA: dict[str, Any] = {
    "type": "object",
    "additionalProperties": False,
    "properties": {"input_schema": {"type": "object"}},
}
_FILE_OUT: dict[str, Any] = {
    "type": "object",
    "required": ["name", "content_type", "content"],
    "additionalProperties": False,
    "properties": {"name": _HOLED, "content_type": _ID, "content": _CEL},
}


def _object(
    properties: dict[str, Any], required: Iterable[str] = (), **extra: Any
) -> dict[str, Any]:
    return {
        "type": "object",
        "required": list(required),
        "additionalProperties": False,
        "properties": properties,
        **extra,
    }


def _from_model(model: type[BaseModel]) -> dict[str, Any]:
    schema = model.model_json_schema()
    schema.pop("title", None)
    return schema


def _human(extra: dict[str, Any], required: Iterable[str]) -> dict[str, Any]:
    return _object(
        {
            "subject": {"type": "string", "minLength": 1, "maxLength": 200},
            "description": _HOLED,
            "recipients": {"type": "array", "items": _ID, "uniqueItems": True},
            "deadline_s": {"type": "integer", "minimum": 1},
            "deadline": _CEL,
            # ``approve`` is admitted here so graph.validate names it (R25, P4S-11).
            "deadline_outcome": {"enum": ["reject", "fail_run", "approve"]},
            **extra,
        },
        ["subject", *required],
        dependentRequired={"deadline_s": ["deadline_outcome"], "deadline": ["deadline_outcome"]},
        **{"not": {"required": ["deadline_s", "deadline"]}},
    )


#: What ``data.code``'s ``source`` is, for whoever writes one without having seen OAF (the
#: assistant reads it through ``listNodeKinds``; glue#514). It states oaf-box's code runner as it
#: is (``coderunner/sandbox.py`` ``_run`` and ``_check``, ``coderunner/helper.py`` limits,
#: ``images/workflow/packages.txt``, ``oaf/__init__.py``, ADR 0004): change it
#: when the runner changes.
_CODE_SOURCE = (
    "Python 3.12 source code, not JavaScript. It must define a function named run; the runner "
    "calls it once per invocation and nothing else. Its argument depends on the node's mode "
    "field (set on the node beside settings, not inside them; this kind's default mode is "
    "per_item). Mode per_item: "
    "write `def run(item):` - it is called once per input item, item is a dict (one JSON object), "
    "and it returns a dict (one output item), a list of dicts (several) or None (no output for "
    "this item). Mode all_items: write `def run(items):` - it is called once, items is a list of "
    "dicts, and it returns a list of dicts (return [] for no output). Match the function to the "
    "mode: run(items) on a per_item node receives one dict, not a list. Read fields as "
    "item['title'] or item.get('title'), never item.title. The returned value must be JSON "
    "(dicts, lists, str, int, float, bool, None; no NaN or Infinity) and at most 10 MB; memory "
    "is 512 MB. Importable: the Python standard library, openpyxl, yaml (PyYAML), dateutil, "
    "pydantic and tzdata, nothing else, plus `import oaf` for files: "
    "oaf.read_file(item['attachment']) takes the whole file reference (the dict holding '$file', "
    "not the string inside it) and returns bytes; oaf.write_file('report.csv', text.encode(), "
    "'text/csv') takes a plain file name (no '/') and bytes, and returns a reference to put in an "
    "output item. There is no network: to read a feed or a web page, use an agent step whose "
    "agent has the tool (rss.read, web.fetch) and the site among its allowed hosts; to call a "
    "web API through a connection, use a tool.call node. Each "
    "invocation is a fresh process with nothing kept from the previous one; print() goes to the "
    "node's log. An exception, or a return value of the wrong shape, fails with step.code_error. "
    "Example for a node with mode all_items: "
    "def run(items):\n    return [{'count': len(items)}]"
)

#: ``agent.quick``'s ``quick_agent``: ``QuickAgent``'s own fields, stated so that whoever writes one
#: can (OpenAgenticFramework#733). The catalogue said only ``{"type": "object"}``, and on the beta
#: tester the assistant sent a ``prompt`` and an ``output_schema`` with no ``model``, was refused,
#: and built a separate agent instead. ``settings_errors`` still checks it with ``QuickAgent``.
_QUICK_AGENT: dict[str, Any] = _object(
    {
        "prompt": {
            "type": "string",
            "minLength": 1,
            "maxLength": 32_768,
            "description": "The inline agent's instructions. Its reply text is the step's answer.",
        },
        "model": _object(
            {"provider_id": _ID, "model_name": _ID},
            ["provider_id", "model_name"],
            description="The model it runs on: a provider_id and model_name pair, as "
            "providers.list_models lists them.",
        ),
        "settings": {
            "type": "object",
            "description": "Leave this out. It holds only the minimal engine's own settings "
            "by name (git, memory.conversation), which an inline agent does not need. It takes "
            "no model settings: temperature, max_tokens, top_p and the like are refused when the "
            "workflow is published (workflow.quick_agent_invalid, reason unsupported), though a "
            "test run ignores them.",
        },
    },
    ["prompt", "model"],
    description=(
        "An inline agent for this step: a prompt and a model, and nothing else. It takes no "
        "output_schema, input_schema, examples, guidelines, tools or memory, and its reply is "
        "text, read as the step's answer, so write the prompt to reply with exactly what the "
        "next step needs (for example one word). For a structured reply, tools or examples, "
        "create an agent, publish it, and use an agent.published step instead."
    ),
)

#: What a watcher and a file output say about themselves (OpenAgenticFramework#741). On the beta
#: tester "collect three feeds every hour into one JSON file" became three watchers whose runs
#: each carried one item and rewrote the file, which then held one item.
_WATCHER_TEXT = (
    "Starts one run for each new item of its source (one feed entry, one changed answer), so "
    "a run carries one item and only this trigger's branch runs. Several watchers never meet "
    "in one run. To collect several feeds or sources into one result (one file, one message), "
    "start from trigger.schedule and read every source in that run with an agent step instead."
)
#: ``output.webhook`` (oaf-api#17): its tool is the platform's (``FIXED_TOOLS``), so it sends only
#: through an HTTP connection and only under that connection's base URL. A plain URL stays
#: unsupported on purpose: it would open a way out of the box that no connection limits.
_WEBHOOK_OUT_TEXT = (
    "Sends the body as a JSON POST to a path under the base URL of an HTTP connection "
    "(connection_id, of kind http_api_key or http_bearer), and only where that connection allows "
    "the request. It takes no full URL: the path starts with / and the site is the "
    "connection's. It is a call that changes something, so it waits for a person's approval "
    "unless approval_off is true, and in a run that read outside content (every run a schedule, "
    "a feed, a webhook or an email starts) unless safe_after_untrusted is true as well. The "
    "item gains webhook, the answer: status, headers, body and truncated. An answer such as 404 "
    "or 500 does not fail the step; read item.webhook.status when it matters. For another "
    "method or for headers of its own, use a tool.call step with http.request. See the recipe "
    "post-from-an-unattended-workflow."
)
#: What a webhook trigger's run carries (OpenAgenticFramework#768). On the assistant bench
#: "receive an order and answer its count and total" answered count 0, total 0: the order's
#: ``items`` array had been split into separate items, so no step saw the order. A webhook's body
#: is now always one item (oaf-orchestrator ``input_items``), and the catalogue says so.
_WEBHOOK_TEXT = (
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
_WRITE_FILE_TEXT = (
    "Saves a new file under this name each time it runs: one per item in mode per_item, so "
    "several files of the same name, and new ones in every run. It never adds to an earlier "
    "file. To write many items as one file, put them together first (a data.code node in mode "
    "all_items) and write once."
)

#: Both agent kinds (oaf-orchestrator#9). Off by default: a published workflow keeps its output.
#: Not ``input``: an agent step reads an item's ``input`` object as its own structured input.
_KEEP_SOURCE: dict[str, Any] = {
    "type": "boolean",
    "default": False,
    "description": "Adds source to each answer: the item this step was given, before the mapping "
    "into it. A later step then reads the answer and its item together (item.data.topic with "
    "item.source.link), so the agent need not repeat its input.",
}

_BOTH: tuple[Mode, ...] = ("per_item", "all_items")


def _kind(
    slug: str,
    step: Step,
    default_mode: Mode,
    inputs: tuple[str, ...],
    outputs: tuple[str, ...],
    schema: dict[str, Any],
    *,
    either: bool = False,
    expressions: tuple[tuple[str, ExpressionSlot], ...] = (),
) -> NodeKind:
    group = slug.split(".", 1)[0]
    return NodeKind(
        slug=slug,
        version=1,
        group=group,
        step=step,
        default_mode=default_mode,
        modes=_BOTH if either else (default_mode,),
        inputs=inputs,
        outputs=outputs,
        settings_schema=schema,
        label_key=f"node_kind.{slug}",
        expressions=expressions,
    )


_M = ("main",)
_NONE: tuple[str, ...] = ()

#: The thirty kinds, in the contract's table order. Trigger and logic kinds take only their default
#: mode; the human kinds, ``data.code``, ``tool.call``, the agent kinds and the box output kinds
#: take either (glue#81 review round 1); the other data kinds and ``output.respond_webhook`` only
#: their default.
NODE_KINDS_V1: tuple[NodeKind, ...] = (
    _kind("trigger.manual", "platform", "all_items", _NONE, _M, _INPUT_SCHEMA),
    _kind(
        "trigger.webhook",
        "platform",
        "all_items",
        _NONE,
        _M,
        {**_from_model(WebhookSpec), "description": _WEBHOOK_TEXT},
    ),
    _kind("trigger.schedule", "platform", "all_items", _NONE, _M, _from_model(ScheduleSpec)),
    _kind(
        "trigger.watcher",
        "platform",
        "all_items",
        _NONE,
        _M,
        {**_from_model(WatcherSpec), "description": _WATCHER_TEXT},
    ),
    _kind("trigger.email", "platform", "all_items", _NONE, _M, _from_model(EmailSpec)),
    _kind("trigger.api", "platform", "all_items", _NONE, _M, _INPUT_SCHEMA),
    _kind("trigger.workflow", "platform", "all_items", _NONE, _M, _INPUT_SCHEMA),
    _kind(
        "agent.published",
        "platform",
        "per_item",
        _M,
        _M,
        _object({"agent_id": _ID, "thread_key": _HOLED, "keep_source": _KEEP_SOURCE}, ["agent_id"]),
        either=True,
        expressions=(("thread_key", "holed"),),
    ),
    _kind(
        "agent.quick",
        "platform",
        "per_item",
        _M,
        _M,
        _object({"quick_agent": _QUICK_AGENT, "keep_source": _KEEP_SOURCE}, ["quick_agent"]),
        either=True,
    ),
    _kind(
        "logic.if",
        "platform",
        "per_item",
        _M,
        ("true", "false"),
        _object({"condition": _CEL}, ["condition"]),
        expressions=(("condition", "cel"),),
    ),
    _kind(
        "logic.switch",
        "platform",
        "per_item",
        _M,
        ("case_<n>", "default"),
        _object(
            {"cases": {"type": "array", "items": _CEL, "minItems": 1, "maxItems": 20}}, ["cases"]
        ),
        expressions=(("cases", "cel_list"),),
    ),
    _kind(
        "logic.loop", "platform", "all_items", ("main", "loop_back"), ("body", "done"), _object({})
    ),
    _kind(
        "logic.merge",
        "platform",
        "all_items",
        ("in_<n>",),
        _M,
        _object({"inputs": {"type": "integer", "minimum": 2, "maximum": 10}}, ["inputs"]),
    ),
    _kind(
        "logic.wait",
        "platform",
        "all_items",
        _M,
        _M,
        _object(
            {
                "until": _CEL,
                "for_s": {"type": "integer", "minimum": 1, "maximum": 2_592_000},
                "event_key": {**_HOLED, "minLength": 1},
            },
            oneOf=[{"required": ["until"]}, {"required": ["for_s"]}, {"required": ["event_key"]}],
        ),
        expressions=(("until", "cel"), ("event_key", "holed")),
    ),
    _kind(
        "logic.subworkflow",
        "platform",
        "all_items",
        _M,
        _M,
        _object(
            {"workflow_id": _ID, "awaited": {"type": "boolean", "default": True}}, ["workflow_id"]
        ),
    ),
    _kind(
        "logic.stop_error",
        "platform",
        "all_items",
        _M,
        _NONE,
        _object({"message": _HOLED}, ["message"]),
        expressions=(("message", "holed"),),
    ),
    _kind(
        "data.set",
        "box",
        "per_item",
        _M,
        _M,
        _object({"fields": _MAPPING}, ["fields"]),
        expressions=(("fields", "mapping"),),
    ),
    _kind(
        "data.map",
        "box",
        "per_item",
        _M,
        _M,
        _object({"fields": _MAPPING}, ["fields"]),
        expressions=(("fields", "mapping"),),
    ),
    _kind(
        "data.filter",
        "box",
        "per_item",
        _M,
        _M,
        _object({"keep": _CEL}, ["keep"]),
        expressions=(("keep", "cel"),),
    ),
    _kind(
        "data.sort",
        "box",
        "all_items",
        _M,
        _M,
        _object({"key": _CEL, "order": {"enum": ["asc", "desc"], "default": "asc"}}, ["key"]),
        expressions=(("key", "cel"),),
    ),
    _kind(
        "data.aggregate",
        "box",
        "all_items",
        _M,
        _M,
        _object(
            {
                "op": {"enum": ["count", "sum", "min", "max", "list"]},
                "value": _CEL,
                "group_by": _CEL,
            },
            ["op"],
        ),
        expressions=(("value", "cel"), ("group_by", "cel")),
    ),
    _kind(
        "data.code",
        "box",
        "per_item",
        _M,
        _M,
        _object(
            {
                "source": {
                    "type": "string",
                    "minLength": 1,
                    "maxLength": 65_536,
                    "description": _CODE_SOURCE,
                },
                "timeout_s": {
                    "type": "integer",
                    "minimum": 1,
                    "maximum": 300,
                    "default": 30,
                    "description": (
                        "Wall-clock seconds for one invocation (each item in per_item), "
                        "process start included; past it the step fails with step.timeout."
                    ),
                },
            },
            ["source"],
            description="Runs Python code (not JavaScript). See source.",
        ),
        either=True,
    ),
    _kind(
        "tool.call",
        "box",
        "per_item",
        _M,
        _M,
        _object(
            {
                "tool": _TOOL,
                "connection_id": _ID,
                "args": _MAPPING,
                "approval_off": {"type": "boolean", "default": False},
                "safe_after_untrusted": {"type": "boolean", "default": False},
            },
            ["tool", "args"],
        ),
        either=True,
        expressions=(("args", "mapping"),),
    ),
    _kind(
        "human.approval",
        "platform",
        "all_items",
        _M,
        ("approved", "rejected"),
        _human({}, ()),
        either=True,
        expressions=(("description", "holed"), ("deadline", "cel")),
    ),
    _kind(
        "human.form",
        "platform",
        "all_items",
        _M,
        ("submitted", "rejected"),
        _human({"form_schema": {"type": "object"}}, ("form_schema",)),
        either=True,
        expressions=(("description", "holed"), ("deadline", "cel")),
    ),
    _kind(
        "output.respond_webhook",
        "platform",
        "all_items",
        _M,
        _M,
        _object(
            {
                "status": {"type": "integer", "minimum": 100, "maximum": 599, "default": 200},
                "headers": {
                    "type": "object",
                    "propertyNames": {"enum": ["Content-Type", "Cache-Control"]},
                    "additionalProperties": {"type": "string"},
                },
                "body": {"oneOf": [_MAPPING, _CEL]},
            }
        ),
        expressions=(("body", "mapping_or_cel"),),
    ),
    _kind(
        "output.webhook",
        "box",
        "per_item",
        _M,
        _M,
        _object(
            {
                "connection_id": _ID,
                "path": {**_HOLED, "minLength": 1, "pattern": "^/"},
                "body": _MAPPING,
                "approval_off": {"type": "boolean", "default": False},
                "safe_after_untrusted": {"type": "boolean", "default": False},
            },
            ["connection_id", "path"],
            description=_WEBHOOK_OUT_TEXT,
        ),
        either=True,
        expressions=(("path", "holed"), ("body", "mapping")),
    ),
    _kind(
        "output.write_file",
        "box",
        "per_item",
        _M,
        _M,
        {**_FILE_OUT, "description": _WRITE_FILE_TEXT},
        either=True,
        expressions=(("name", "holed"), ("content", "cel")),
    ),
    _kind(
        "output.artifact",
        "box",
        "per_item",
        _M,
        _M,
        _FILE_OUT,
        either=True,
        expressions=(("name", "holed"), ("content", "cel")),
    ),
    _kind(
        "output.message",
        "box",
        "per_item",
        _M,
        _M,
        _object(
            {
                "tool": _TOOL,
                "connection_id": _ID,
                "to": {**_HOLED, "minLength": 1},
                "subject": _HOLED,
                "body": _HOLED,
            },
            ["tool", "to", "subject", "body"],
        ),
        either=True,
        expressions=(("to", "holed"), ("subject", "holed"), ("body", "holed")),
    ),
)

# ---------------------------------------------------------------- output shapes (#628)

_STR: dict[str, Any] = {"type": "string"}
_STR_OR_NULL: dict[str, Any] = {"type": ["string", "null"]}
_OPEN: dict[str, Any] = {"type": "object"}


def _closed(**properties: dict[str, Any]) -> dict[str, Any]:
    return {"type": "object", "properties": properties}


#: What a watcher adds beside the item it read (oaf-triggers ``watchers/items.py`` ``run_input``).
_WATCHER = _closed(source=_STR, item_key=_STR)
#: An RSS or Atom entry as oaf-triggers ``watchers/rss.py`` keeps it: five fields, text or null.
_RSS_ITEM = _closed(
    guid=_STR_OR_NULL,
    title=_STR_OR_NULL,
    link=_STR_OR_NULL,
    summary=_STR_OR_NULL,
    published=_STR_OR_NULL,
)
#: An agent node's output item, exactly ``{answer, data, files, run}`` by default (oaf-orchestrator
#: ``interpreter/agents.py`` ``agent_item``).
_AGENT_ITEM = _closed(
    answer=_STR_OR_NULL,
    data=_OPEN,
    files={"type": "array", "items": _OPEN},
    run=_STR,
)

#: The same item when the node's ``keep_source`` is on (oaf-orchestrator#9): ``source`` is the item
#: the incoming edge delivered, whatever it holds.
_AGENT_KEEPS_SOURCE = (
    OutputShapeVariant(
        when={"keep_source": "true"},
        shape=_closed(**_AGENT_ITEM["properties"], source=_OPEN),
    ),
)

#: Section 2 of the amendment: slug -> (shape when no variant matches, variants).
_OUTPUT_SHAPES: dict[str, tuple[dict[str, Any] | None, tuple[OutputShapeVariant, ...]]] = {
    "trigger.watcher": (
        _closed(item=_OPEN, watcher=_WATCHER),
        (
            OutputShapeVariant(
                when={"source": "rss"}, shape=_closed(item=_RSS_ITEM, watcher=_WATCHER)
            ),
        ),
    ),
    "trigger.schedule": (_closed(slot=_STR), ()),
    "trigger.email": (
        _closed(
            message_id=_STR,
            **{"from": _STR},
            to=_STR,
            subject=_STR,
            text=_STR,
            html=_STR_OR_NULL,
            attachments={"type": "array", "items": _OPEN},
        ),
        (),
    ),
    "agent.published": (_AGENT_ITEM, _AGENT_KEEPS_SOURCE),
    "agent.quick": (_AGENT_ITEM, _AGENT_KEEPS_SOURCE),
    "logic.subworkflow": (
        None,
        (OutputShapeVariant(when={"awaited": "false"}, shape=_closed(run=_STR)),),
    ),
}


def _with_output(kind: NodeKind) -> NodeKind:
    shape, variants = _OUTPUT_SHAPES.get(kind.slug, (None, ()))
    return kind.model_copy(update={"output_shape": shape, "output_shape_variants": variants})


NODE_KINDS_V1 = tuple(_with_output(k) for k in NODE_KINDS_V1)

CATALOGUE_V1 = NodeKindCatalogue(NODE_KINDS_V1)

#: The kinds whose tool is the platform's choice, not a setting, and the tool version each one is
#: pinned to (oaf-api#17). M08 pins it at publish and at the test freeze as it pins a ``tool``
#: setting, and only from the platform's own package: another package's tool of the same id is
#: never this one.
FIXED_TOOLS: dict[str, ToolRef] = {
    "output.webhook": ToolRef(tool_id="http.request", schema_version=2),
}


def _setting(settings: dict[str, Any], path: str) -> str | None:
    value: Any = settings
    for part in path.split("."):
        if not isinstance(value, dict) or part not in value:
            return None
        value = value[part]
    if isinstance(value, bool):
        return "true" if value else "false"
    return value if isinstance(value, str) else None


def output_shape_for(kind: NodeKind, node: Node) -> dict[str, Any] | None:
    """The item shape ``node`` of ``kind`` outputs: the first variant whose ``when`` matches its
    settings (a dotted path; booleans compare as ``"true"``/``"false"``), else ``output_shape``.
    ``None`` when the kind does not know. A copy, so a caller cannot change the catalogue."""
    for variant in kind.output_shape_variants:
        if all(_setting(node.settings, path) == want for path, want in variant.when.items()):
            return deepcopy(variant.shape)
    return deepcopy(kind.output_shape)


#: Settings a JSON schema cannot fully state, checked with the model that owns them.
_SETTINGS_MODELS: dict[str, type[BaseModel]] = {
    "trigger.webhook": WebhookSpec,
    "trigger.schedule": ScheduleSpec,
    "trigger.watcher": WatcherSpec,
    "trigger.email": EmailSpec,
}

_VALIDATORS: dict[tuple[str, int], Draft202012Validator] = {}


def _validator(kind: NodeKind) -> Draft202012Validator:
    key = (kind.slug, kind.version)
    if key not in _VALIDATORS:
        _VALIDATORS[key] = Draft202012Validator(kind.settings_schema)
    return _VALIDATORS[key]


def settings_errors(kind: NodeKind, node: Node) -> list[str]:
    """Why ``node``'s settings or mode do not fit ``kind``: empty when they do. Messages name the
    failing path, never a settings value."""
    errors: list[str] = []
    if node.mode not in kind.modes:
        errors.append(f"mode {node.mode} is not allowed for {kind.slug}")
    for error in _validator(kind).iter_errors(node.settings):
        # One ``required`` error per missing property can name the same set: each message once.
        errors.extend(m for m in _schema_error(error) if m not in errors)
    if errors:
        return errors
    model = _SETTINGS_MODELS.get(kind.slug)
    if model is not None:
        try:
            model.model_validate(node.settings)
        except ValidationError:
            errors.append(f"(settings): not a valid {model.__name__}")
    if kind.slug == "agent.quick":
        try:
            QuickAgent.model_validate(node.settings.get("quick_agent"))
        except ValidationError as exc:
            for problem in exc.errors():
                where = "/".join(["quick_agent", *(str(p) for p in problem["loc"])])
                errors.append(f"{where}: {problem['type']}")
    return errors


#: At most this many characters of a key that is not allowed, when it is named.
_KEY_SHOWN = 64


def _schema_error(error: Any) -> list[str]:
    """One schema error as messages that say what to change (OpenAgenticFramework#733): a missing
    property by name, and a property that is not allowed by name with the ones that are. A bare
    ``required`` or ``additionalProperties`` left the reader to guess which. Names come from the
    schema, or are keys the caller sent; never a value."""
    path = "/".join(str(p) for p in error.absolute_path)
    instance = error.instance if isinstance(error.instance, dict) else None
    if error.validator == "required" and instance is not None:
        missing = [n for n in error.validator_value if n not in instance]
        if missing:
            return [f"{path or '(settings)'}: required property {n} is missing" for n in missing]
    if error.validator == "additionalProperties" and instance is not None:
        allowed = list(error.schema.get("properties", {}))
        extra = [k for k in instance if k not in allowed]
        if extra:
            known = ", ".join(allowed) or "none"
            return [
                f"{'/'.join(filter(None, [path, str(k)[:_KEY_SHOWN]]))}: not allowed "
                f"(allowed here: {known})"
                for k in extra
            ]
    return [f"{path or '(settings)'}: {error.validator}"]


def ports(kind: NodeKind, node: Node) -> tuple[frozenset[str], frozenset[str]]:
    """``(inputs, outputs)`` of ``node``: the kind's fixed ports, the settings-dependent families
    resolved, and ``error`` when ``on_error`` is ``error_edge``. A family whose setting is missing
    or not an integer list resolves to no port (the settings problem is reported separately)."""

    def resolve(names: tuple[str, ...]) -> set[str]:
        out: set[str] = set()
        for name in names:
            if name == "case_<n>":
                cases = node.settings.get("cases")
                count = len(cases) if isinstance(cases, list) else 0
                out.update(f"case_{i}" for i in range(1, count + 1))
            elif name == "in_<n>":
                inputs = node.settings.get("inputs")
                count = inputs if isinstance(inputs, int) and not isinstance(inputs, bool) else 0
                out.update(f"in_{i}" for i in range(1, min(count, 10) + 1))
            else:
                out.add(name)
        return out

    outputs = resolve(kind.outputs)
    if node.on_error == "error_edge":
        outputs.add("error")
    return frozenset(resolve(kind.inputs)), frozenset(outputs)


def expression_settings(kind: NodeKind, node: Node) -> list[tuple[str, str]]:
    """Every expression text in ``node``'s settings, as ``(setting path, text)``: a CEL setting,
    a holed setting that contains ``{{`` (one without a hole is literal text), and every value of a
    mapping, which is a whole CEL expression or a holed text (ADR 0003 points 1, 5)."""
    found: list[tuple[str, str]] = []
    for name, slot in kind.expressions:
        value = node.settings.get(name)
        if value is None:
            continue
        if slot == "cel" and isinstance(value, str):
            found.append((name, value))
        elif slot == "holed" and isinstance(value, str) and "{{" in value:
            found.append((name, value))  # a text without a hole is literal text
        elif slot == "cel_list" and isinstance(value, list):
            found.extend((f"{name}.{i}", v) for i, v in enumerate(value) if isinstance(v, str))
        elif slot in ("mapping", "mapping_or_cel"):
            if isinstance(value, str) and slot == "mapping_or_cel":
                found.append((name, value))
            elif isinstance(value, dict) and isinstance(value.get("fields"), dict):
                found.extend(
                    (f"{name}.fields.{k}", v)
                    for k, v in value["fields"].items()
                    if isinstance(v, str)
                )
    return found
