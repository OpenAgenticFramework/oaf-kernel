# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""The tenant comes from the credential, never from a parameter or body field."""

import re
from collections.abc import Collection
from typing import Any

# The operations that may name a tenant, from contracts/README.md "Tenant-naming operationId
# allowlist". Each names a tenant as an object the caller administers, never the tenant it acts in.
TENANT_NAMING_OPERATIONS: frozenset[str] = frozenset(
    {
        "createBuyerTenant",
        "getBuyerTenant",
        "suspendBuyerTenant",
        "reactivateBuyerTenant",
        "deleteBuyerTenant",
        "requestSupportGrant",
        "suspendWorkspaceAsOperator",
        "reactivateWorkspaceAsOperator",
        "setWorkspacePublisherStatus",
        "setWorkspaceRunCap",
        "createInstallationRunnerGroup",
        "updateInstallationRunnerGroup",
        "updateEgressAllowlist",
    }
)
_METHODS = {"get", "put", "post", "delete", "options", "head", "patch", "trace"}


def normalise_name(name: str) -> str:
    """Lowercase and drop every non-alphanumeric: ``Parent_Tenant-ID`` -> ``parenttenantid``."""
    return "".join(ch for ch in name.lower() if ch.isalnum())


def is_tenant_name(name: str) -> bool:
    """Whether ``name`` names a tenant: contains ``tenant`` or is ``buyerid`` / ``workspaceid``."""
    normalised = normalise_name(name)
    return "tenant" in normalised or normalised in {"buyerid", "workspaceid"}


_MISSING = object()
_ARRAY_INDEX = re.compile(r"0|[1-9][0-9]*", re.ASCII)  # RFC 6901: no leading zeros, ASCII only
_MAX_INDEX_DIGITS = 9
_BAD_ESCAPE = re.compile(r"~(?![01])")


def _resolve(spec: dict[str, Any], ref: str) -> Any:
    """The node a local ``#/...`` reference points to, or ``_MISSING``. JSON Pointer escapes
    (``~1``, ``~0``) are decoded. The caller has already refused references with ``%``."""
    if not ref.startswith("#/"):
        return _MISSING
    target: Any = spec
    for part in ref[2:].split("/"):
        if _BAD_ESCAPE.search(part):
            return _MISSING  # a "~" must be followed by 0 or 1
        key = part.replace("~1", "/").replace("~0", "~")
        if isinstance(target, dict) and key in target:
            target = target[key]
        elif (
            isinstance(target, list)
            and _ARRAY_INDEX.fullmatch(key)
            and len(key) <= _MAX_INDEX_DIGITS  # no list is that long; never hand int() a huge token
            and int(key) < len(target)
        ):
            target = target[int(key)]
        else:
            return _MISSING
    return target


def _follow(spec: dict[str, Any], ref: str, problems: list[str]) -> Any:
    """The node ``ref`` points to, or ``_MISSING`` with the reason recorded in ``problems``.
    A reference containing ``%`` is refused rather than interpreted (URI percent-decoding and
    JSON Pointer splitting interact: it fails closed)."""
    if "%" in ref:
        problems.append(f"unsupported schema construct $ref with percent-escape {ref}")
        return _MISSING
    target = _resolve(spec, ref)
    if target is _MISSING:
        problems.append(f"unresolved $ref {ref}")
    return target


def _deref(spec: dict[str, Any], node: Any, problems: list[str]) -> Any:
    """Follow ``$ref`` chains (parameters, request bodies). An unresolved, unsupported or cyclic
    reference is recorded in ``problems`` and yields an empty node."""
    seen: set[str] = set()
    while isinstance(node, dict) and isinstance(node.get("$ref"), str):
        ref = node["$ref"]
        if ref in seen:
            problems.append(f"unresolved $ref {ref} (cycle)")
            return {}
        seen.add(ref)
        node = _follow(spec, ref, problems)
        if node is _MISSING:
            return {}
    return node


_PATH_ITEM_REF_SIBLINGS = {"$ref", "summary", "description"}


def _path_item(spec: dict[str, Any], raw: Any, problems: list[str]) -> Any:
    """The Path Item behind ``raw``, following ``$ref``. Keys beside a ``$ref`` (other than the
    ``summary`` and ``description`` annotations) are not merged; they are reported as unsupported.
    """
    seen: set[str] = set()
    node = raw
    while isinstance(node, dict) and isinstance(node.get("$ref"), str):
        extra = sorted(set(node) - _PATH_ITEM_REF_SIBLINGS)
        if extra:
            problems.append(f"unsupported schema construct Path Item $ref with siblings {extra}")
        ref = node["$ref"]
        if ref in seen:
            problems.append(f"unresolved $ref {ref} (cycle)")
            return {}
        seen.add(ref)
        node = _follow(spec, ref, problems)
        if node is _MISSING:
            return {}
    return node


# Schema keywords whose value is one schema (or, for tuple-form ``items``, a list of them).
_ONE = (
    "items",
    "additionalProperties",
    "not",
    "if",
    "then",
    "else",
    "propertyNames",
    "contains",
    "unevaluatedProperties",
    "unevaluatedItems",
    "contentSchema",
)
_LIST = ("allOf", "anyOf", "oneOf", "prefixItems")
# Maps of name -> schema whose keys are not property names: only the values are walked.
_DEFS = ("$defs", "definitions")
# Keywords whose value is data, not a schema: an object key inside it can name a tenant.
_DATA = ("const", "enum", "default", "example", "examples")


def _keys_in_value(value: Any, names: list[str], seen: set[int]) -> None:
    """Tenant names among the object keys of a JSON value, at any depth."""
    if id(value) in seen:
        return
    seen.add(id(value))
    if isinstance(value, dict):
        for key, sub in value.items():
            if is_tenant_name(str(key)):
                names.append(str(key))
            _keys_in_value(sub, names, seen)
    elif isinstance(value, list):
        for sub in value:
            _keys_in_value(sub, names, seen)


# Never interpreted, always reported: dynamic references, and the identifiers that open a new
# resource scope (a ``$ref`` inside one no longer points into this document).
_DYNAMIC = ("$dynamicRef", "$dynamicAnchor", "$recursiveRef", "$id", "$anchor")
_REGEX_META = frozenset(".[](){}*+?|^$\\")


def _check_pattern(pattern: str, where: str, names: list[str], problems: list[str]) -> None:
    """A regex that constrains property names: only a literal, with at most a leading ``^`` and a
    trailing ``$``, is understood and checked as a name; any other pattern (an escape such as
    ``\\x74``, a class, a quantifier, ...) could name a tenant in ways not checked here, so it is
    reported as unsupported."""
    body = pattern.removeprefix("^").removesuffix("$")
    if any(ch in _REGEX_META for ch in body):
        problems.append(f"unsupported schema construct {where} pattern {pattern}")
    elif is_tenant_name(body):
        names.append(pattern)


# Under ``propertyNames`` only these keywords are understood; anything else fails closed.
_NAME_KEYWORDS = {"const", "enum", "pattern", "$ref", "allOf", "anyOf", "oneOf", *_DYNAMIC}
_NAME_HARMLESS = {"type", "minLength", "maxLength", "description", "title", "$comment"}


def _walk_schema(
    spec: dict[str, Any],
    schema: Any,
    seen: set[tuple[str, bool]],
    names: list[str],
    problems: list[str],
    *,
    property_names: bool = False,
) -> None:
    """Collect tenant names into ``names`` and unresolved or unsupported constructs into
    ``problems``, from a schema and everything it contains.

    Walked: ``$ref`` and its sibling keywords (a reference is visited once per context, ordinary
    or property-name); ``properties``, ``patternProperties`` (the key is a regex: see
    ``_check_pattern``), ``dependentSchemas`` and ``dependentRequired`` / ``dependencies``
    (their keys are names); ``required``; ``discriminator.propertyName``; ``items``,
    ``prefixItems``,
    ``additionalProperties``, ``allOf`` / ``anyOf`` / ``oneOf`` / ``not``, ``if`` / ``then`` /
    ``else``, ``contains``, ``contentSchema``, the ``unevaluated*`` keywords, ``$defs`` and
    ``definitions``; and object keys inside ``const``, ``enum``, ``default``, ``example`` and
    ``examples``.

    A schema in the *property-name* context (under ``propertyNames``, carried through ``$ref``,
    ``allOf``, ``anyOf`` and ``oneOf``) constrains names, so its string ``const`` / ``enum`` values
    and its ``pattern`` text are checked as names; any keyword there other than those, the
    applicators and plain annotations is reported as unsupported. ``$dynamicRef``,
    ``$dynamicAnchor``, ``$recursiveRef``, ``$id`` and ``$anchor`` are never interpreted: they are
    always reported. ``xml.name`` is checked as a name.
    """
    if not isinstance(schema, dict):
        return
    problems.extend(f"unsupported schema construct {kw}" for kw in _DYNAMIC if kw in schema)
    ref = schema.get("$ref")
    if isinstance(ref, str) and (ref, property_names) not in seen:
        seen.add((ref, property_names))
        target = _follow(spec, ref, problems)
        if target is not _MISSING:
            _walk_schema(spec, target, seen, names, problems, property_names=property_names)

    def walk(sub: Any, **kw: bool) -> None:
        _walk_schema(spec, sub, seen, names, problems, **kw)

    if property_names:
        for kw in schema:
            if kw not in _NAME_KEYWORDS and kw not in _NAME_HARMLESS:
                problems.append(f"unsupported schema construct {kw} under propertyNames")
        literals = [schema.get("const"), *(schema.get("enum") or [])]
        names.extend(v for v in literals if isinstance(v, str) and is_tenant_name(v))
        if isinstance(schema.get("pattern"), str):
            _check_pattern(schema["pattern"], "propertyNames", names, problems)
        for key in ("allOf", "anyOf", "oneOf"):
            value = schema.get(key)
            for sub in value if isinstance(value, list) else []:
                walk(sub, property_names=True)
        return
    properties = schema.get("properties")
    if isinstance(properties, dict):
        for name, sub in properties.items():
            if is_tenant_name(str(name)):
                names.append(str(name))
            walk(sub)
    pattern_properties = schema.get("patternProperties")
    if isinstance(pattern_properties, dict):
        for pattern, sub in pattern_properties.items():
            _check_pattern(str(pattern), "patternProperties", names, problems)
            walk(sub)
    dependent_schemas = schema.get("dependentSchemas")
    if isinstance(dependent_schemas, dict):
        for name, sub in dependent_schemas.items():
            if is_tenant_name(str(name)):
                names.append(str(name))
            walk(sub)
    for key in _DEFS:
        mapping = schema.get(key)
        if isinstance(mapping, dict):
            for sub in mapping.values():
                walk(sub)
    for key in _ONE:
        value = schema.get(key)
        for sub in value if isinstance(value, list) else [value]:
            walk(sub, property_names=key == "propertyNames")
    for key in _LIST:
        value = schema.get(key)
        for sub in value if isinstance(value, list) else []:
            walk(sub)
    required = schema.get("required")
    if isinstance(required, list):
        names.extend(str(n) for n in required if is_tenant_name(str(n)))
    for key in ("dependentRequired", "dependencies"):
        mapping = schema.get(key)
        if isinstance(mapping, dict):
            for name, sub in mapping.items():
                if is_tenant_name(str(name)):
                    names.append(str(name))
                if isinstance(sub, list):
                    names.extend(str(n) for n in sub if is_tenant_name(str(n)))
                else:
                    walk(sub)
    discriminator = schema.get("discriminator")
    if isinstance(discriminator, dict):
        prop = discriminator.get("propertyName")
        if isinstance(prop, str) and is_tenant_name(prop):
            names.append(prop)
    xml = schema.get("xml")
    if isinstance(xml, dict) and isinstance(xml.get("name"), str) and is_tenant_name(xml["name"]):
        names.append(xml["name"])  # the name the property or attribute has on the wire
    for key in _DATA:
        if key in schema:
            _keys_in_value(schema[key], names, set())


def _walk_parameter(
    spec: dict[str, Any],
    raw: Any,
    seen: set[tuple[str, bool]],
    names: list[str],
    problems: list[str],
) -> None:
    param = _deref(spec, raw, problems)
    if not isinstance(param, dict):
        return
    if is_tenant_name(str(param.get("name", ""))):
        names.append(str(param["name"]))
    _walk_schema(spec, param.get("schema"), seen, names, problems)
    for media in (param.get("content") or {}).values():
        if isinstance(media, dict):
            _walk_schema(spec, media.get("schema"), seen, names, problems)


def check_openapi(spec: dict[str, Any], allow: Collection[str]) -> list[str]:
    """Return ``"<operationId>: <name>"`` for each tenant name an operation outside the allowlist
    takes, and ``"<operationId>: unresolved $ref <ref>"`` for a reference that cannot be followed.

    Only ``allow`` entries that are in ``TENANT_NAMING_OPERATIONS`` are honoured; any other entry
    is ignored, so a caller cannot widen the allowlist. The allowlist permits tenant names only:
    unresolved or unsupported constructs are reported for every operation. Checked: Path Item
    ``$ref`` (unresolved, or with sibling keys, it is reported as ``"<path>: ..."``), path-level
    and operation parameters (the name, ``schema`` and ``content`` schemas), and the schemas of
    every request-body media type (see ``_walk_schema`` for the keywords walked). ``webhooks`` and
    the Path Items of operation ``callbacks`` (through references, with cycle protection) are
    checked the same way. An operation without an ``operationId`` is named ``"<METHOD> <label>"``
    (the path, ``webhook <name>``, or ``<operation> callback <name> <expression>``).
    """
    permitted = TENANT_NAMING_OPERATIONS.intersection(allow)
    violations: list[str] = []
    for path, raw_item in spec.get("paths", {}).items():
        _check_path_item(spec, str(path), raw_item, permitted, violations, frozenset())
    webhooks = spec.get("webhooks")
    if webhooks is not None and not isinstance(webhooks, dict):
        violations.append(f"webhooks: unsupported webhook object {type(webhooks).__name__}")
    for name, raw_item in webhooks.items() if isinstance(webhooks, dict) else []:
        _check_path_item(
            spec, f"webhook {name}", raw_item, permitted, violations, frozenset(), "webhook object"
        )
    return list(dict.fromkeys(violations))


def _check_path_item(
    spec: dict[str, Any],
    label: str,
    raw_item: Any,
    permitted: frozenset[str],
    violations: list[str],
    active: frozenset[int],
    kind: str | None = None,
) -> None:
    """Check every operation of one Path Item, then the Path Items of its ``callbacks``.
    ``active`` holds the operations being checked up the callback chain (cycle protection).
    With ``kind`` (webhooks and callbacks), a Path Item that is not an object is a violation."""
    path_problems: list[str] = []
    item = _path_item(spec, raw_item, path_problems)
    violations.extend(f"{label}: {p}" for p in dict.fromkeys(path_problems))
    if not isinstance(item, dict):
        if kind:
            what = raw_item["$ref"] if isinstance(raw_item, dict) and "$ref" in raw_item else None
            violations.append(f"{label}: unsupported {kind} {what or type(raw_item).__name__}")
        return
    shared = item.get("parameters", [])
    for method, op in item.items():
        if method not in _METHODS or not isinstance(op, dict) or id(op) in active:
            continue
        op_id = op.get("operationId") or f"{method.upper()} {label}"
        names: list[str] = []
        problems: list[str] = []
        seen: set[tuple[str, bool]] = set()
        for raw in [*shared, *op.get("parameters", [])]:
            _walk_parameter(spec, raw, seen, names, problems)
        body = _deref(spec, op.get("requestBody", {}), problems)
        for media in body.get("content", {}).values():
            _walk_schema(spec, media.get("schema", {}), seen, names, problems)
        if op_id in permitted:
            names = []
        callbacks = op.get("callbacks")
        if callbacks is not None and not isinstance(callbacks, dict):
            problems.append("unsupported callback object callbacks")
        for cb_name, raw_cb in callbacks.items() if isinstance(callbacks, dict) else []:
            callback = _deref(spec, raw_cb, problems)
            if not isinstance(callback, dict):
                ref = raw_cb.get("$ref") if isinstance(raw_cb, dict) else None
                problems.append(f"unsupported callback object {ref or cb_name}")
                continue
            for expression, sub in callback.items():
                if str(expression).startswith("x-"):
                    continue  # specification extension, not a Path Item
                where = f"{op_id} callback {cb_name} {expression}"
                _check_path_item(
                    spec, where, sub, permitted, violations, active | {id(op)}, "callback object"
                )
        violations.extend(f"{op_id}: {n}" for n in dict.fromkeys([*names, *problems]))


_PASCAL_CASE = re.compile(r"[A-Z][A-Za-z0-9]*")
_AUTO_SUFFIXES = ("Input", "Output")


def check_schema_names(spec: dict[str, Any]) -> list[str]:
    """Problems with ``components.schemas`` names: PascalCase ASCII, unique ignoring case, and no
    FastAPI auto-naming (``...Input``, ``...Output``, ``Body_...``)."""
    names = [str(n) for n in spec.get("components", {}).get("schemas", {})]
    problems: list[str] = []
    for name in names:
        if name.startswith("Body_") or name.endswith(_AUTO_SUFFIXES):
            problems.append(f"{name}: FastAPI auto-generated schema name")
        elif not _PASCAL_CASE.fullmatch(name):
            problems.append(f"{name}: not PascalCase ASCII")
    by_folded: dict[str, list[str]] = {}
    for name in names:
        by_folded.setdefault(name.lower(), []).append(name)
    problems.extend(
        f"{' / '.join(group)}: names differ only by case"
        for group in by_folded.values()
        if len(group) > 1
    )
    return problems
