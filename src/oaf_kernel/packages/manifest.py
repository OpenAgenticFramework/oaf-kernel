# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""The extension manifest, ``oaf-extension.json``, schema version 1 (ADR 0002 rule 2).

M5 reads all of it **without executing anything**. Within one schema version the schema is
**closed** (ADR 0018 *Manifest versions*, applied to packages): an unknown field anywhere is
refused, so a field this platform does not understand cannot be silently ignored. A refused
manifest is ``package.manifest_invalid``; the message never echoes package content.

Beyond the field types, four cross-field rules (worker rulings, each the reading the contract's
words force): tool names are unique within a package; a publisher's tools are named under its own
namespace, ``<publisher>.`` (``tool_namespace``), so no publisher can name a tool another owns --
except the platform publisher, whose built-ins keep their established names (review round 2);
a ``reconcile_operation`` names another tool
of the same package whose effect is ``read`` (reconcile is "another tool call to the named
operation", ADR 0002 rule 8, and a reconcile that acts would be a second write); and every tool
schema is a valid JSON Schema (Draft 2020-12), checked here so an install cannot register a tool
no call could ever validate against. JSON objects with a repeated key are refused rather than
resolved last-wins.
"""

import json
import re
from pathlib import Path
from typing import Any, Literal, Self

from jsonschema import Draft202012Validator
from jsonschema.exceptions import SchemaError
from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator, model_validator

from oaf_kernel.contracts.m05_tools import (
    MAX_KEYWORDS,
    PLATFORM_PUBLISHER,
    ToolDescriptor,
    ToolEffect,
)
from oaf_kernel.errors import ApiError

__all__ = [
    "MANIFEST_FILE",
    "MANIFEST_MAX_BYTES",
    "ExtensionManifest",
    "ManifestTool",
    "check_platform_version",
    "load_manifest",
    "parse_manifest",
    "semver_key",
    "tool_descriptors",
    "tool_namespace",
]

MANIFEST_FILE = "oaf-extension.json"
MANIFEST_MAX_BYTES = 1 << 20

#: Semantic versioning 2.0.0, without build metadata (a version names one identity forever, ADR
#: 0002 rule 7, so ``1.0.0+a`` and ``1.0.0+b`` must not be two names for one precedence).
SEMVER = re.compile(
    r"^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)"
    r"(?:-((?:0|[1-9]\d*|\d*[A-Za-z-][0-9A-Za-z-]*)(?:\.(?:0|[1-9]\d*|\d*[A-Za-z-][0-9A-Za-z-]*))*))?$"
)
_SLUG = r"[a-z0-9](?:[a-z0-9-]{0,62}[a-z0-9])?"
PACKAGE_NAME = re.compile(rf"^{_SLUG}/{_SLUG}$")
TOOL_NAME = re.compile(r"^[a-z][a-z0-9_]*(?:\.[a-z][a-z0-9_]*)+$")
_LABEL = r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?"
_HOST = re.compile(rf"^(?=.{{1,253}}$){_LABEL}(?:\.{_LABEL})+$")
#: ``ToolDescriptor.keywords``' word rule.
_KEYWORD = re.compile(r"^[a-z0-9][a-z0-9-]{0,31}$")
_MODEL = ConfigDict(frozen=True, extra="forbid", hide_input_in_errors=True)


def semver_key(version: str) -> tuple[Any, ...]:
    """A sort key giving semantic-version precedence (a pre-release sorts before its release)."""
    match = SEMVER.fullmatch(version)
    if match is None:
        raise ValueError("not a semantic version")
    core = tuple(int(match.group(i)) for i in (1, 2, 3))
    pre = match.group(4)
    if pre is None:
        return (core, 1, ())
    ids = tuple((0, int(p), "") if p.isdigit() else (1, 0, p) for p in pre.split("."))
    return (core, 0, ids)


class ManifestTool(BaseModel):
    """One tool of the manifest (ADR 0002 rule 2)."""

    model_config = _MODEL

    name: str = Field(pattern=TOOL_NAME.pattern, max_length=128)
    description: str = Field(max_length=4000)
    schema_version: int = Field(ge=1, strict=True)
    input_schema: dict[str, Any]
    output_schema: dict[str, Any]
    effect: ToolEffect
    connection_kind: str | None = Field(default=None, pattern=r"^[a-z][a-z0-9_]*$")
    accepts_idempotency_key: bool = Field(default=False, strict=True)
    reconcile_operation: str | None = Field(default=None, pattern=TOOL_NAME.pattern)
    hosts: tuple[str, ...] = ()
    #: Search words for the tool (OpenAgenticFramework#598, B7 and A4), carried into its
    #: ``ToolDescriptor.keywords``: the same rule, checked here so a bad word refuses the manifest.
    keywords: tuple[str, ...] = Field(default=(), max_length=MAX_KEYWORDS)

    @field_validator("input_schema", "output_schema")
    @classmethod
    def _a_valid_schema(cls, schema: dict[str, Any]) -> dict[str, Any]:
        try:
            Draft202012Validator.check_schema(schema)
        except SchemaError:
            raise ValueError("not a valid JSON Schema") from None
        return schema

    @field_validator("keywords")
    @classmethod
    def _plain_keywords(cls, keywords: tuple[str, ...]) -> tuple[str, ...]:
        if any(_KEYWORD.fullmatch(k) is None for k in keywords):
            raise ValueError("a keyword is one lowercase word of at most 32 characters")
        return keywords

    @field_validator("hosts")
    @classmethod
    def _plain_hosts(cls, hosts: tuple[str, ...]) -> tuple[str, ...]:
        if any(_HOST.fullmatch(h) is None for h in hosts) or len(set(hosts)) != len(hosts):
            raise ValueError("hosts are distinct lowercase DNS names")
        return hosts


class ExtensionManifest(BaseModel):
    """``oaf-extension.json``, schema version 1, closed."""

    model_config = _MODEL

    name: str = Field(pattern=PACKAGE_NAME.pattern)
    version: str = Field(pattern=SEMVER.pattern)
    manifest_schema_version: int = Field(ge=1, le=1, strict=True)
    min_platform_version: str = Field(pattern=SEMVER.pattern)
    runtime: Literal["python", "mcp-stdio"]
    architectures: tuple[Literal["x86_64", "aarch64"], ...] = Field(min_length=1)
    python: str = Field(pattern=r"^cp3\d{1,2}$")
    abi: str = Field(pattern=r"^(?:manylinux|musllinux)_\d+_\d+_(?:x86_64|aarch64)$")
    tools: tuple[ManifestTool, ...] = Field(min_length=1)

    @property
    def publisher(self) -> str:
        return self.name.split("/", 1)[0]

    @model_validator(mode="after")
    def _tools_cohere(self) -> Self:
        by_name = {tool.name: tool for tool in self.tools}
        if len(by_name) != len(self.tools):
            raise ValueError("tool names are unique within a package")
        if self.publisher != PLATFORM_PUBLISHER:
            prefix = tool_namespace(self.publisher)
            if any(not tool.name.startswith(prefix) for tool in self.tools):
                raise ValueError("a publisher's tools are named in its own namespace")
        if len(set(self.architectures)) != len(self.architectures):
            raise ValueError("architectures are listed once each")
        for tool in self.tools:
            if tool.reconcile_operation is None:
                continue
            target = by_name.get(tool.reconcile_operation)
            if target is None or target is tool or target.effect != "read":
                raise ValueError("a reconcile operation names another read tool of the package")
        return self


def tool_namespace(publisher: str) -> str:
    """The prefix every tool of ``publisher`` is named under: ``<publisher>.``, with ``-`` written
    ``_`` (a tool name has no ``-``). The platform publisher's built-ins (``files.read``,
    ``email.send``) are the one exception: ``oaf`` names tools in any namespace."""
    return publisher.replace("-", "_") + "."


def _invalid() -> ApiError:
    return ApiError("package.manifest_invalid", status=400)


def _no_repeated_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("a repeated key")
        result[key] = value
    return result


def _no_constant(name: str) -> Any:
    raise ValueError("NaN and Infinity are not JSON")


def parse_manifest(raw: bytes) -> ExtensionManifest:
    """The manifest in ``raw`` (UTF-8 JSON), or ``package.manifest_invalid``."""
    if len(raw) > MANIFEST_MAX_BYTES:
        raise _invalid()
    try:
        data = json.loads(
            raw.decode("utf-8"),
            object_pairs_hook=_no_repeated_keys,
            parse_constant=_no_constant,
        )
        return ExtensionManifest.model_validate(data)
    except (UnicodeDecodeError, ValueError, ValidationError):
        raise _invalid() from None


def load_manifest(tree: Path) -> ExtensionManifest:
    """``tree/oaf-extension.json``, parsed and validated; a missing or non-regular file is
    ``package.manifest_invalid`` (the tree has already passed ``identity_digest``, which refuses
    links, so this reads a regular file)."""
    path = tree / MANIFEST_FILE
    try:
        if not path.is_file() or path.is_symlink():
            raise _invalid()
        with path.open("rb") as handle:
            raw = handle.read(MANIFEST_MAX_BYTES + 1)
    except OSError:
        raise _invalid() from None
    return parse_manifest(raw)


def check_platform_version(manifest: ExtensionManifest, platform_version: str) -> None:
    """``package.platform_too_old`` when this platform is older than the manifest needs."""
    if semver_key(platform_version) < semver_key(manifest.min_platform_version):
        raise ApiError("package.platform_too_old", status=409)


def tool_descriptors(manifest: ExtensionManifest, identity: str) -> list[ToolDescriptor]:
    """The ``ToolDescriptor`` of each manifest tool, ``source="extension"``, naming the package,
    its version and identity digest: what install registers, read from the manifest only."""
    return [
        ToolDescriptor(
            tool_id=tool.name,
            name=tool.name,
            description=tool.description,
            schema_version=tool.schema_version,
            input_schema=tool.input_schema,
            output_schema=tool.output_schema,
            effect=tool.effect,
            connection_kind=tool.connection_kind,
            accepts_idempotency_key=tool.accepts_idempotency_key,
            reconcile_operation=tool.reconcile_operation,
            hosts=tool.hosts,
            keywords=tool.keywords,
            source="extension",
            package=manifest.name,
            package_version=manifest.version,
            identity_digest=identity,
        )
        for tool in manifest.tools
    ]
