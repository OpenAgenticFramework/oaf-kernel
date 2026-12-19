# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""M05 Tools & connections: the slice 2 subset.

Source: the glue repository's ``docs/architecture/contracts/M05-tools.md``, section 2 (the
catalogue, connections and in-box tool library protocols, and *Slice 2 subset*, amended 2026-11-11
by S10-1, S10-2 and S10-7) and section 5. A change here is a design change: fix the contract there
first.

**What is here** (oaf-kernel#124, narrowing P3-0b oaf-kernel#26): the types the four built-in tools
and the ``github_token`` connection kind use; ``ToolCatalogue`` declared for ``find_tools``,
``describe_tool`` and ``pin_tools``; ``Connections`` for ``get_connection``, ``check_usable`` and
``route_specs``; ``ToolRunner`` for ``execute``; ``ToolsInternalV1`` for ``get_connection`` and
``route_specs`` (kind ``run``, callers ``oaf-runner`` and ``oaf-orchestrator``), and
``describe_tool`` for M9's approval gate (oaf-engines#30); the shipped
``github_token`` kind and the one expansion of its route templates; and the section 5 codes the
subset raises or returns.

**Slices 3 and 4** (oaf-kernel#131; M05 *Slices 3 and 4 additions*, S30-5, S30-6, S30-8) add the
reviewer's two built-in tools, ``github.get_pull_request_files`` and
``github.post_pull_request_review``, to ``BUILTIN_TOOL_IDS`` and ``UNTRUSTED_RESULT_TOOLS``; their
numbers (``PULL_NUMBER_MAX``, the page and size caps); the posted review body, its verdict line and
the run's marker as functions (``posted_review_body``, ``parse_review_verdict``,
``marker_binds``), so the tool and its tests read one spelling; the ``github_api`` route's four
more exact entries, three of them with the ``{number}`` placeholder (M10
``allowed_path_matches``); and ``github.review_failed``.

**The built-in issue tools** (oaf-kernel#174, for the ``oaf/builtin`` package of oaf-box#3) reach
GitHub's issue paths, which the ``github_api`` route refused: it is pull requests and ``GET /user``
only. So the route gains **exactly five** more exact entries — ``GET`` and ``POST
/repos/{repository}/issues``, ``GET /repos/{repository}/issues/{number}``, and ``GET`` and ``POST
/repos/{repository}/issues/{number}/comments`` — with the listing's query keys ``state``, ``sort``,
``direction``, ``per_page`` and ``page``, the comment listing's ``per_page`` and ``page``, and none
on the rest. ``{repository}`` is still fixed per connection, so an issue under another repository
stays ``broker.path_refused``, and nothing else about an issue (an edit, a close, labels,
reactions, the search API) is reachable.

**Phase 3** (P3-0b, oaf-kernel#26) completes section 2: ``newer_versions`` and
``package_mounts`` on ``ToolCatalogue``; ``check_bindable_on_runner``, ``mint_spec``,
``report_needs_attention`` and ``refresh_access_token`` on ``Connections``; ``prepare_box`` and
``reconcile`` on ``ToolRunner``; ``TrustPolicy`` and ``TrustRoot``; ``ApprovalPolicy`` and
``ToolUseSetting`` (the rule itself is ``oaf_kernel.approval.approval_required``); ``NewerTool``,
``PackageMount``, ``MintSpec`` and ``ReconcileOutcome``; every section 5 code in ``ERROR_CODES``;
and the module's ``ACTIONS`` for M1 (plan Gaps 8, P3S-3). The package format and the one verifier
are ``oaf_kernel.packages``. MCP, OpenAPI and OAuth have no kernel types beyond these: their
operations are ``oaf-api``'s, reached through the suite's harness.

Three places the contract text does not reach, each a worker ruling named in oaf-kernel#124's pull
request rather than taken quietly:

1. **``ToolRef`` is a frozen model, and ``PinnedTool`` is M09's ``ToolPin``.** The contract writes
   both as ``TypedDict``. ``ToolRef`` follows the kernel's convention for contract value types
   (``AgentVersionRef``, S1). ``PinnedTool`` has exactly ``ToolPin``'s five fields, and
   ``FrozenAgent`` already pins tools with ``ToolPin``, so a second type with the same fields would
   be two answers to "what a pin is"; ``PinnedTool`` is that type under the contract's name.
2. **A ``RouteSpec`` names its template and carries the exact allowlist as M10 ``AllowedRequest``
   entries.** S10-1 says ``route_specs`` returns one spec per (connection, template), named
   ``<connection_id>.<template>``, "carrying the allowlist above as exact entries, never a path
   prefix". M10 section 3 defines the entry type the broker matches on, so the spec carries that
   type rather than a second spelling of it, and ``RouteSpec.upstream_route()`` is the one mapping
   from spec to the broker's ``UpstreamRoute``.
3. **``route_specs`` refuses a connection outside the run's scope with ``auth.forbidden``.** S12
   says it "refuses a connection not in the run scope" and names no code. ``auth.forbidden`` is
   what ``M01.authorize`` answers a run credential reaching outside ``bound_connection_ids``.
"""

import hashlib
import json
import re
from collections.abc import Iterable, Sequence
from typing import Any, Literal, Protocol, Self

from pydantic import AwareDatetime, BaseModel, ConfigDict, Field, field_validator, model_validator

from oaf_kernel.context import TenantContext
from oaf_kernel.contracts.m01_identity import ActionSpec, TargetRef
from oaf_kernel.contracts.m07_engines import RUN_ID_PATTERN, EngineDescriptor
from oaf_kernel.contracts.m09_orchestrator import (
    CATALOGUE_IMPORT_OPERATION_ID,
    PackagePin,
    ToolPin,
)
from oaf_kernel.contracts.m09_orchestrator import CATALOGUE_TARGET_KIND as M09_CATALOGUE_TARGET_KIND
from oaf_kernel.contracts.m10_runner import (
    MAIL_READ_ALLOWED,
    MAIL_SEND_ALLOWED,
    MAIL_TEMPLATES,
    AllowedRequest,
    InjectEncoding,
    MailProtocol,
    MailRoute,
    MailTls,
    UpstreamRoute,
    check_query_injection,
)
from oaf_kernel.errors import ApiError, assert_known_code
from oaf_kernel.internal.contract import DEFAULT_MAX_BODY_BYTES, contract, operation
from oaf_kernel.pagination import Page, PageParams

__all__ = [
    "CATALOGUE_TARGET_KIND",
    "IMPORT_OPERATION_ID",
    "SLUG_PATTERN",
    "ApiCatalogue",
    "ApiCatalogueEntry",
    "ApiCatalogueEntryDetail",
    "ApiCatalogueImportRef",
    "ApiCatalogueSettingsIn",
    "CatalogueImportIn",
    "CatalogueImportView",
    "CatalogueOperation",
    "catalogue_import_hash",
    "first_build_eligible",
    "IMPORTED_TOOL_SEGMENT_MAX",
    "imported_tool_id",
    "query_words",
    "search_score",
    "ACTIONS",
    "BUILTIN_TOOL_IDS",
    "HTTP_CONNECTION_KINDS",
    "HTTP_PATH_TOOLS",
    "connection_fits",
    "FINGERPRINT_PATTERN",
    "MINT_MAX_TTL_S",
    "PLATFORM_PUBLISHER",
    "ApprovalPolicy",
    "ApprovedPublisher",
    "MintSpec",
    "NewerTool",
    "MAX_RUN_PACKAGES",
    "MCP_SERVER_ID_PATTERN",
    "OUTCOME_UNKNOWN",
    "McpServerRoute",
    "McpServerRouteRequest",
    "mcp_server_of_tool",
    "CertifiedPackageMount",
    "PackageMount",
    "PackageMounts",
    "PackageMountsRequest",
    "TrustPolicyQuery",
    "ReconcileOutcome",
    "ToolUseSetting",
    "TrustPolicy",
    "TrustRoot",
    "ERROR_CODES",
    "FILES_MAX_PAGES",
    "FILES_PER_PAGE",
    "FILES_RESULT_MAX_BYTES",
    "GITHUB_TOKEN",
    "PATCH_MAX_BYTES",
    "PULL_NUMBER_MAX",
    "REVIEWS_MAX_PAGES",
    "REVIEWS_PER_PAGE",
    "REVIEW_BODY_MAX_CHARS",
    "REVIEW_MARKER_OPENING",
    "REVIEW_VERDICTS",
    "TRUNCATED_REASONS",
    "UNTRUSTED_RESULT_TOOLS",
    "AllowedRequest",
    "AssignmentTarget",
    "AssignmentTargetKind",
    "CONNECTION_ASSIGNED_EVENT",
    "CONNECTION_UNASSIGNED_EVENT",
    "ConnectionAssignment",
    "ConnectionInfo",
    "ConnectionKind",
    "ConnectionStatus",
    "Connections",
    "GetConnection",
    "PinnedTool",
    "MAX_ASSIGN_TO",
    "RESTRICTED_CONNECTION_KINDS",
    "run_target",
    "NeedsAttentionReported",
    "ROUTE_AUTHS",
    "ReportNeedsAttention",
    "RequestTokenRefresh",
    "RouteAuth",
    "RouteSpec",
    "MailEndpoint",
    "IMAP_SMTP_DEFAULT_MAILBOXES",
    "mail_route_specs",
    "RouteSpecs",
    "RouteSpecsRequest",
    "RouteTemplate",
    "ToolCall",
    "ToolCatalogue",
    "ToolDescriptor",
    "DescribeToolsRequest",
    "DescribedTool",
    "DescribedTools",
    "MAX_DESCRIBE_TOOLS",
    "ToolEffect",
    "ToolError",
    "ToolQuery",
    "ToolRef",
    "ToolResult",
    "ToolRunner",
    "ToolSource",
    "ToolSummary",
    "MAX_KEYWORDS",
    "DIGEST_PATTERN",
    "GenerationCollection",
    "KeepReason",
    "KeptGeneration",
    "PlatformPackage",
    "ReleaseGeneration",
    "ReleaseGenerations",
    "GetReleaseGeneration",
    "CurrentReleaseGenerationQuery",
    "HOST_PATTERN",
    "ToolList",
    "ParameterIn",
    "HttpParameter",
    "HttpCall",
    "GENERAL_TOOLS",
    "ReviewVerdict",
    "ToolsInternalV1",
    "CatalogueApprovalViewRequest",
    "TruncatedReason",
    "check_repository",
    "marker_binds",
    "parse_review_verdict",
    "posted_review_body",
    "review_marker",
    "route_auth_for",
    "route_specs_for",
    "TokenRefreshOutcome",
    "TokenRefreshResult",
]

_MODEL = ConfigDict(frozen=True, extra="forbid", hide_input_in_errors=True)

# Section 5, every row, with its status: what the slice 2 subset raises (the catalogue and
# connection operations) or returns (``ToolResult.error`` from the built-in tools, S10-7), the
# slices 3 and 4 code (S30-8), phase 6's three (G1), and the rest of phase 3 (P3-0b): packages,
# MCP, OpenAPI, OAuth and trust.
ERROR_CODES: dict[str, int] = {
    "tool.not_found": 404,
    "tool.version_not_found": 404,
    "tool.no_reconcile": 409,
    "tool.input_invalid": 400,
    "tool.output_invalid": 502,
    # OpenAgenticFramework#629: the runner could not establish whether the effect happened.
    "tool.outcome_unknown": 502,
    "tool.manifest_mismatch": 500,
    "tool.abi_mismatch": 500,
    "tool.path_outside_workspace": 400,
    "tool.file_too_large": 413,
    # OpenAgenticFramework#598, part A: the web tools refuse in the box before anything is sent.
    "tool.address_literal": 400,
    "tool.host_not_allowed": 403,
    "tool.redirect_refused": 502,
    # OpenAgenticFramework#55: the person denied the site, and a page that answered 404/410 or
    # another 4xx.
    "tool.host_denied": 403,
    "tool.page_not_found": 502,
    "tool.page_refused": 502,
    "git.push_failed": 502,
    "git.nothing_to_commit": 409,
    "git.repository_not_permitted": 403,
    "github.forbidden": 403,
    "github.not_found": 404,
    "github.validation_failed": 422,
    "github.rate_limited": 429,
    # Slices 3 and 4 (S30-8): the review tool could not post or match its review safely.
    "github.review_failed": 409,
    "package.not_found": 404,
    "package.signature_invalid": 400,
    "package.untrusted_publisher": 403,
    "package.digest_mismatch": 400,
    "package.manifest_invalid": 400,
    "package.entry_refused": 400,
    "package.version_conflict": 409,
    "package.platform_too_old": 409,
    "mcp_server.not_found": 404,
    "mcp_server.unreachable": 502,
    "mcp_server.url_invalid": 400,
    "mcp_server.invalid_tools": 502,
    "openapi_import.not_found": 404,
    "openapi_import.invalid_document": 400,
    "openapi_import.unknown_operation": 400,
    # OpenAgenticFramework#598, part B: the API catalogue and imports bound to their preview.
    "openapi_import.document_changed": 409,
    "api_catalogue.not_found": 404,
    "api_catalogue.entry_disabled": 409,
    "api_catalogue.connection_required": 400,
    "connection.not_found": 404,
    "connection.kind_not_found": 400,
    "connection.repository_invalid": 400,
    "connection.repository_not_listed": 400,
    "connection.secret_required": 400,
    "connection.not_oauth": 400,
    "connection.oauth_state_invalid": 400,
    "connection.oauth_denied": 400,
    "connection.host_not_allowed": 403,
    "connection.hosts_admin_only": 403,
    "connection.imports_not_allowed": 403,
    "connection.test_failed": 422,
    "connection.use_forbidden": 403,
    # OpenAgenticFramework#671: who may use a restricted connection.
    "connection.not_assigned": 403,
    "connection.assign_forbidden": 403,
    "connection.not_restricted": 409,
    "connection.assign_target_not_found": 404,
    "connection.enters_box_admin_only": 403,
    "connection.kind_cannot_enter_box": 400,
    "connection.enters_box_on_remote_runner": 409,
    "connection.cannot_mint": 409,
    "connection.needs_attention": 409,
    "oauth_app.not_found": 404,
    "oauth_app.provider_unknown": 400,
    "trust.root_not_found": 404,
    "trust.root_already_pinned": 409,
    "trust.publisher_not_found": 404,
    # oaf-kernel#31: current_release_generation when nothing is recorded yet. A state, not an
    # outage, so not platform.unavailable.
    "release.no_current_generation": 404,
}

ToolEffect = Literal["read", "write_act"]
ToolSource = Literal["builtin", "extension", "mcp", "openapi"]
ConnectionStatus = Literal["ok", "needs_attention", "untested"]

#: S10-2: the static built-in catalogue's four tools, and from slices 3 and 4 (S30-5) the
#: reviewer's two: six in all.
BUILTIN_TOOL_IDS: tuple[str, ...] = (
    "files.list",
    "files.read",
    "files.write",
    "git.open_pull_request",
    "github.get_pull_request_files",
    "github.post_pull_request_review",
)
#: S10-2: the tools whose results are **always** ``untrusted``, success or error: repository
#: content is outside content, and ``git.open_pull_request``'s results come from the GitHub routes.
#: S30-5 adds both ``github.*`` tools: a pull request's files, patches and reviews are outside
#: content. ``files.write`` returns only what it wrote and is not among them.
#: OpenAgenticFramework#598, part A3: ``oaf/builtin``'s web tools, ``web.fetch``, ``http.get``,
#: ``http.request`` and ``rss.read``, answer with a site's content. Their descriptors cannot carry
#: ``hosts`` (an agent's hosts are not the manifest's), so only this set marks them, for M9 too.
UNTRUSTED_RESULT_TOOLS: frozenset[str] = frozenset(
    {
        "files.list",
        "files.read",
        "git.open_pull_request",
        "github.get_pull_request_files",
        "github.post_pull_request_review",
        "web.fetch",
        "http.get",
        "http.request",
        "rss.read",
    }
)


# ---------------------------------------------------------------- tools


class ToolRef(BaseModel):
    """``{"tool_id", "schema_version"}``: one schema version of one tool (worker ruling 1)."""

    model_config = _MODEL

    tool_id: str = Field(min_length=1)
    schema_version: int = Field(ge=1, strict=True)


#: The contract's ``PinnedTool`` (worker ruling 1). Built-in pins carry ``package=None``,
#: ``package_version=None`` and ``identity_digest=None`` (S10-2).
PinnedTool = ToolPin


#: An imported operation's parameter: where it goes in the request (OpenAgenticFramework#598, B5).
ParameterIn = Literal["path", "query", "header"]
#: ``HttpCall.path``'s ``{name}`` placeholders.
_PLACEHOLDER = re.compile(r"\{([^{}/]+)\}")
_HOST_LABEL = r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?"
#: A plain lowercase DNS name, never an address literal, port or trailing dot.
#: The last label starts with a letter, so no IPv4 literal (``10.0.0.5``) is a host.
HOST_PATTERN = rf"^(?:{_HOST_LABEL}\.)+[a-z](?:[a-z0-9-]{{0,61}}[a-z0-9])?$"  # at most 253 chars
DIGEST_PATTERN = r"^sha256:[0-9a-f]{64}$"
#: ``ToolDescriptor.keywords``: at most this many words, each lowercase and this long at most.
MAX_KEYWORDS = 16
MAX_KEYWORD_CHARS = 32
_KEYWORD = re.compile(r"^[a-z0-9][a-z0-9-]{0,31}$")


# ---------------------------------------------------------------- release generations
# Amended 2026-12-09 (OpenAgenticFramework#33, ruling U6-8) and 2026-12-10
# (OpenAgenticFramework#35, ruling U6-12).


class PlatformPackage(BaseModel):
    """One platform package copy a release generation lists. A run's ``PackagePin`` for it is
    ``package = "<publisher>/<name>"``, the version and the digest."""

    model_config = _MODEL

    publisher: str = Field(min_length=1)
    name: str = Field(min_length=1)
    version: str = Field(min_length=1)
    identity_digest: str = Field(pattern=DIGEST_PATTERN)


class ReleaseGeneration(BaseModel):
    """One release's engine descriptors and ``oaf`` package digests together, under one id, as
    ``oaf-release-record`` stored them. A stored generation never changes, so an engine version's
    image cannot change under a run or a frozen version that names it.

    The descriptors are a stored copy, not a cache of ``OAF_ENGINES_DESCRIPTOR``: the file holds
    one release's descriptors, and a run on an older generation asks about a release whose file
    this process never had."""

    model_config = _MODEL

    generation: str = Field(pattern=DIGEST_PATTERN)
    engine_descriptors: tuple[EngineDescriptor, ...]
    platform_packages: tuple[PlatformPackage, ...]
    recorded_at: AwareDatetime


#: Why a generation was kept by ``collect_release_generations``.
KeepReason = Literal["current", "agent_version", "workflow_version", "test_snapshot", "run"]


class KeptGeneration(BaseModel):
    model_config = _MODEL

    generation: str = Field(pattern=DIGEST_PATTERN)
    reasons: tuple[KeepReason, ...] = Field(min_length=1)


class GenerationCollection(BaseModel):
    """What ``collect_release_generations`` deleted (or, with ``dry_run``, would delete), what it
    kept and why, and every image digest the collected generations named that no remaining
    generation names. Called only by ``oaf-admin collect-generations``."""

    model_config = _MODEL

    collected: tuple[str, ...]
    kept: tuple[KeptGeneration, ...]
    unreferenced_images: tuple[str, ...]


class ReleaseGenerations(Protocol):
    """The generation reads and the collection, in process (M05 *Amendments (2026-12-09,
    OpenAgenticFramework#33)* point 5, *(2026-12-10, OpenAgenticFramework#35)* point 2). Served by
    ``oaf-api``. Over ``ToolsInternalV1``, ``oaf-orchestrator`` reaches both reads and
    ``oaf-runner`` only ``get_release_generation``."""

    async def get_release_generation(
        self, ctx: TenantContext, generation: str
    ) -> ReleaseGeneration:
        """One stored generation; raises ``platform.internal`` when it is not stored. A caller
        names a generation something recorded, so a missing one is a bug, not a state."""
        ...

    async def current_release_generation(self, ctx: TenantContext) -> ReleaseGeneration:
        """The current generation; raises ``release.no_current_generation`` (404) when none is
        recorded. That is a state, not an outage: before ``oaf-release-record`` has run there is
        nothing current, and M9 starts the run without a generation. ``platform.unavailable`` stays
        what it means everywhere else: no answer, try again (oaf-kernel#31)."""
        ...

    async def collect_release_generations(
        self, ctx: TenantContext, *, dry_run: bool
    ) -> GenerationCollection:
        """Delete every generation nothing resolves against; with ``dry_run``, only say which.
        Called by ``oaf-admin collect-generations`` only."""
        ...


class HttpParameter(BaseModel):
    """One declared parameter of an imported operation (``in`` on the wire)."""

    model_config = ConfigDict(
        frozen=True,
        extra="forbid",
        hide_input_in_errors=True,
        populate_by_name=True,
        serialize_by_alias=True,  # "in" on the wire from every dump, not only by_alias=True
    )

    name: str = Field(min_length=1, max_length=128)
    where: ParameterIn = Field(alias="in")
    required: bool = False


class HttpCall(BaseModel):
    """What an imported tool sends (OpenAgenticFramework#598, part B5): the call spec ``oaf-api``
    stores for an OpenAPI operation, carried on the descriptor so the box can build the request.

    ``path`` is the operation's template; every ``{name}`` in it is a declared ``path`` parameter
    and every ``path`` parameter appears in it once. ``server_host`` is the one host the import
    reaches (its document has one ``https`` server)."""

    model_config = _MODEL

    method: Literal["GET", "HEAD", "POST", "PUT", "PATCH", "DELETE"]
    path: str = Field(min_length=1, max_length=2048, pattern=r"^/")
    server_host: str = Field(max_length=253, pattern=HOST_PATTERN)
    parameters: tuple[HttpParameter, ...] = Field(default=(), max_length=64)
    body: Literal["none", "json"] = "none"

    @model_validator(mode="after")
    def _placeholders_are_the_path_parameters(self) -> Self:
        placeholders = _PLACEHOLDER.findall(self.path)
        declared = [p.name for p in self.parameters if p.where == "path"]
        if len(placeholders) != len(set(placeholders)) or set(placeholders) != set(declared):
            raise ValueError(
                "every path placeholder is one declared path parameter, and only those"
            )
        seen = [(p.where, p.name) for p in self.parameters]
        if len(seen) != len(set(seen)):
            raise ValueError("a parameter is declared once per location")
        return self


def _unset(value: object) -> bool:
    """``exclude_if`` for the additive descriptor fields: written only when set, so a reader on an
    earlier kernel (which forbids extra fields) still reads every descriptor that has none."""
    return value is None or value == ()


class ToolDescriptor(BaseModel):
    """One tool schema version, with the ADR 0002 rule 2 fields (section 3 *Tools*).

    ``source`` is ``builtin`` and the package fields are ``None`` for the slice's four tools
    (S10-2); a package tool names its package, version and identity digest.

    **OpenAgenticFramework#598, part B** adds four optional fields, each written only when set
    (``exclude_if``), so the change is additive on the wire: ``http_call`` and ``document_digest``
    (an imported operation's call and the digest of the document it was parsed from; ``source =
    "openapi"`` only), ``catalogue_entry`` (the catalogue slug an import came from, so M06 tells a
    trusted catalogue tool from a document import at publish) and ``keywords`` (search words, B7).
    **Landing order**: every reader of descriptors bumps to this kernel before any writer emits a
    descriptor carrying one of them.
    """

    model_config = _MODEL

    tool_id: str = Field(min_length=1)
    name: str = Field(min_length=1)
    description: str = ""
    schema_version: int = Field(ge=1, strict=True)
    input_schema: dict[str, Any]
    output_schema: dict[str, Any]
    effect: ToolEffect
    connection_kind: str | None = Field(default=None, min_length=1)
    accepts_idempotency_key: bool = False
    reconcile_operation: str | None = Field(default=None, min_length=1)
    hosts: tuple[str, ...] = ()
    source: ToolSource
    package: str | None = Field(default=None, min_length=1)
    package_version: str | None = Field(default=None, min_length=1)
    identity_digest: str | None = Field(default=None, min_length=1)
    http_call: HttpCall | None = Field(default=None, exclude_if=_unset)
    document_digest: str | None = Field(default=None, pattern=DIGEST_PATTERN, exclude_if=_unset)
    catalogue_entry: str | None = Field(
        default=None, pattern=r"^[a-z0-9][a-z0-9-]{0,62}$", exclude_if=_unset
    )
    keywords: tuple[str, ...] = Field(default=(), max_length=MAX_KEYWORDS, exclude_if=_unset)

    @field_validator("keywords")
    @classmethod
    def _keywords_are_plain_words(cls, value: tuple[str, ...]) -> tuple[str, ...]:
        for word in value:
            if not _KEYWORD.fullmatch(word):
                raise ValueError("a keyword is one lowercase word of at most 32 characters")
        return value

    @model_validator(mode="after")
    def _a_builtin_names_no_package(self) -> Self:
        package = (self.package, self.package_version, self.identity_digest)
        if self.source == "builtin" and any(v is not None for v in package):
            raise ValueError("a built-in tool names no package (S10-2)")
        if self.source == "extension" and any(v is None for v in package):
            raise ValueError("an extension tool names its package, version and identity digest")
        imported = (self.http_call, self.document_digest, self.catalogue_entry)
        if self.source != "openapi" and any(v is not None for v in imported):
            raise ValueError("only an imported OpenAPI tool carries an HTTP call or a document")
        if self.catalogue_entry is not None and self.http_call is None:
            raise ValueError("a catalogue tool carries its HTTP call")
        if self.http_call is not None and self.hosts != (self.http_call.server_host,):
            raise ValueError("an imported tool's hosts are exactly its server host")
        return self

    def ref(self) -> ToolRef:
        return ToolRef(tool_id=self.tool_id, schema_version=self.schema_version)


class ToolQuery(BaseModel):
    """``listTools``' filters (section 3): every field optional, all of them ANDed."""

    model_config = _MODEL

    source: ToolSource | None = None
    effect: ToolEffect | None = None
    connection_kind: str | None = Field(default=None, min_length=1)
    q: str | None = Field(default=None, min_length=1, max_length=200)
    #: OpenAgenticFramework#598, B7: also answer the general web tools (``GENERAL_TOOLS``) in
    #: ``ToolList.general`` when they did not match, so a searching caller always sees the fallback.
    with_general: bool = False


class ToolSummary(BaseModel):
    """One row of ``find_tools``: the latest schema version of a tool."""

    model_config = _MODEL

    tool_id: str = Field(min_length=1)
    name: str = Field(min_length=1)
    description: str = ""
    schema_version: int = Field(ge=1, strict=True)
    effect: ToolEffect
    connection_kind: str | None = Field(default=None, min_length=1)
    source: ToolSource
    #: OpenAgenticFramework#598, B7: one of ``GENERAL_TOOLS`` listed in ``ToolList.general``.
    general: bool = Field(default=False, exclude_if=lambda v: v is False)


#: OpenAgenticFramework#598, B7: the general web tools a search with ``with_general`` lists after
#: its matches. They live in the platform package ``oaf/builtin``.
GENERAL_TOOLS: tuple[str, ...] = ("web.fetch", "http.get", "http.request")

#: The connection kinds that carry an HTTP credential into a brokered route (phase 3 seed
#: ``kinds.json``: ``http_api_key``, ``http_bearer`` and ``http_basic``, each header injection).
#: The two path tools below take any of them, because the path is the caller's and the address is
#: the connection's.
HTTP_CONNECTION_KINDS: frozenset[str] = frozenset({"http_api_key", "http_bearer", "http_basic"})
#: The platform tools that take a ``path`` under a connection's own address, so they fit any
#: connection of an HTTP kind rather than one named kind.
HTTP_PATH_TOOLS: frozenset[str] = frozenset({"http.get", "http.request"})


def _is_platform_tool(tool: ToolDescriptor) -> bool:
    """Whether the descriptor is one the platform publishes. A built-in has no package; a packaged
    tool's publisher is the first segment of its package name (``oaf/builtin`` -> ``oaf``).

    Asked because the leniency below is keyed on a tool **id**, and an imported MCP or OpenAPI
    operation may carry any id it likes: without this, an import named ``http.request`` would
    inherit the platform path tool's rule and admit a credential it was never meant to reach.
    """
    if tool.package is not None:
        return tool.package.split("/", 1)[0] == PLATFORM_PUBLISHER
    return tool.source == "builtin"


def connection_fits(tool: ToolDescriptor, connection_kind: str | None) -> bool:
    """Whether a connection of ``connection_kind`` (``None``: the node names no connection) fits
    ``tool``.

    The rule of M08 *Amendments (2026-11-29, OpenAgenticFramework#671)* item 3, as one function, so
    M08's publish and test freeze and M09's step hand-out all read one spelling of it:

    - the tool declares a ``connection_kind``: only that kind fits, so **no connection does not**;
    - else it is one of the platform's ``HTTP_PATH_TOOLS``: no connection, or an HTTP kind;
    - else the tool takes none, so only no connection fits.
    """
    if tool.connection_kind is not None:
        return connection_kind == tool.connection_kind
    if tool.tool_id in HTTP_PATH_TOOLS and _is_platform_tool(tool):
        return connection_kind is None or connection_kind in HTTP_CONNECTION_KINDS
    return connection_kind is None


class ToolList(Page[ToolSummary]):
    """``listTools``' answer: a page of matches, and on the **first** page of a query with
    ``with_general`` the general web tools that did not match, outside ``items`` so a full page
    of matches cannot push them out (OpenAgenticFramework#598, B7)."""

    general: list[ToolSummary] = Field(default_factory=list)


#: The one code a result of unknown outcome carries (section 5, OpenAgenticFramework#629).
OUTCOME_UNKNOWN = "tool.outcome_unknown"


class ToolCall(BaseModel):
    """What ``ToolRunner.execute`` runs: one pinned tool version and its input.

    ``idempotency_key`` is passed to a tool that accepts one (ADR 0002 rule 8); slice 2's write/act
    call does not reach the ledger (S10-5), so the minimal engine sends none.
    """

    model_config = _MODEL

    tool_id: str = Field(min_length=1)
    schema_version: int = Field(ge=1, strict=True)
    input: dict[str, Any] = Field(default_factory=dict)
    idempotency_key: str | None = Field(default=None, min_length=1)


class ToolError(BaseModel):
    """A failed call, returned to the agent and never raised (section 2; 6.6). ``code`` is a
    catalogued error code; ``message`` is for the agent and must hold no secret value."""

    model_config = _MODEL

    code: str = Field(min_length=1)
    message: str = ""

    @model_validator(mode="after")
    def _code_is_catalogued(self) -> Self:
        assert_known_code(self.code)  # UnknownErrorCode is a ValueError
        return self


class ToolResult(BaseModel):
    """``output | error``, ``untrusted``, ``outcome_unknown`` and timing (section 2).

    Exactly one of ``output`` and ``error``. ``untrusted`` is true for any result that came from
    outside the tenant (6.5), and always for ``UNTRUSTED_RESULT_TOOLS`` (S10-2), error or not.

    ``outcome_unknown`` (OpenAgenticFramework#629): the runner dispatched the call and could not
    establish whether its effect happened. It is the one thing a caller reads to tell an unknown
    outcome from a failure, never the error's message. It is admitted only with an error of code
    ``tool.outcome_unknown``, and that code only with it, so the two are one fact. A read tool's
    runner never sets it: it is a question about an effect, and a ``ToolResult`` does not carry
    the tool's effect class, so that half is a rule on the runner.
    """

    model_config = _MODEL

    output: dict[str, Any] | None = None
    error: ToolError | None = None
    untrusted: bool
    outcome_unknown: bool = Field(default=False, strict=True)
    duration_ms: int = Field(default=0, ge=0, strict=True)

    @model_validator(mode="after")
    def _output_or_error(self) -> Self:
        if (self.output is None) == (self.error is None):
            raise ValueError("a tool result carries exactly one of output and error")
        code = None if self.error is None else self.error.code
        if self.outcome_unknown != (code == OUTCOME_UNKNOWN):
            raise ValueError(
                f"outcome_unknown and the error code {OUTCOME_UNKNOWN} are one fact: "
                "a tool result carries both or neither"
            )
        return self


class ToolCatalogue(Protocol):
    """Section 2, the slice 2 subset (S10-2): a static built-in catalogue in ``oaf-api``."""

    async def find_tools(
        self, ctx: TenantContext, query: ToolQuery, params: PageParams
    ) -> Page[ToolSummary]:
        """Tools visible to the caller: built-in, installation and tenant packages, MCP and OpenAPI
        imports. In slice 2, the four built-in tools."""
        ...

    async def describe_tool(self, ctx: TenantContext, ref: ToolRef) -> ToolDescriptor:
        """The full descriptor of one tool schema version (ADR 0002 rule 2 fields);
        ``tool.not_found`` or ``tool.version_not_found``."""
        ...

    async def pin_tools(self, ctx: TenantContext, refs: list[ToolRef]) -> list[PinnedTool]:
        """Resolve refs to immutable pins at publish (rules.md 10); refuses an unknown tool
        (``tool.not_found``) or version (``tool.version_not_found``)."""
        ...

    async def newer_versions(self, ctx: TenantContext, pins: list[PinnedTool]) -> list["NewerTool"]:
        """For each pin, the newest schema/package version if newer: offered, never applied
        (6.15). A pin with nothing newer is left out."""
        ...

    async def package_mounts(
        self, ctx: TenantContext, pins: list[PinnedTool]
    ) -> list["PackageMount"]:
        """Identity digests and M18 handles of the packages a box must mount for these pins (ADR
        0002 rule 5); one per package version, none for a pin with no package."""
        ...


class ToolRunner(Protocol):
    """The in-box tool library (``oaf-box``): ``execute`` from slice 2, ``prepare_box`` and
    ``reconcile`` from phase 3."""

    async def prepare_box(self, mounts: list["PackageMount"], trust: "TrustRoot") -> None:
        """Box start: recompute each identity digest, verify a signature against the
        runner-supplied trust root, check Python/ABI, install offline into one venv per package,
        check manifest against code (ADR 0002 rules 5-6). Raises ``package.digest_mismatch``,
        ``package.signature_invalid``, ``package.untrusted_publisher``, ``tool.abi_mismatch`` or
        ``tool.manifest_mismatch``."""
        ...

    async def reconcile(self, call: ToolCall) -> "ReconcileOutcome":
        """Run the tool's named reconcile operation: done(result) | not_done | unknown. Raises
        ``tool.no_reconcile`` if the manifest names none (6.10)."""
        ...

    async def execute(self, call: ToolCall) -> ToolResult:
        """Validate input, run the pinned tool through its route base URLs, validate output.
        A failure is returned as ``ToolResult(error=...)``, never raised, so the agent can decide
        (6.6) — a tool that raises inside included. ``call.idempotency_key`` is passed for tools
        that accept one (ADR 0002 rule 8). A call whose outcome it could not establish is returned
        as ``ToolResult(outcome_unknown=True, error=tool.outcome_unknown)``
        (OpenAgenticFramework#629), never as a plain failure."""
        ...


# ---------------------------------------------------------------- the reviewer's tools (S30-5)

#: A pull request ``number`` is an integer from 1 to this, the most the ``{number}`` placeholder
#: matches (ten digits, S30-6); anything else is ``tool.input_invalid``.
PULL_NUMBER_MAX = 9_999_999_999
#: ``github.get_pull_request_files``: ``per_page=100``, page 1 upwards, at most 10 pages.
FILES_PER_PAGE = 100
FILES_MAX_PAGES = 10
#: Each ``patch`` is cut at 64 KiB of UTF-8 on a character boundary; the serialised result stays at
#: or under 512 KiB, entries past it left out.
PATCH_MAX_BYTES = 64 * 1024
FILES_RESULT_MAX_BYTES = 512 * 1024
TruncatedReason = Literal["patch_cut", "result_cut", "page_limit"]
TRUNCATED_REASONS: tuple[TruncatedReason, ...] = ("patch_cut", "result_cut", "page_limit")
#: ``github.post_pull_request_review``'s reconcile reads every page of reviews, ``per_page=100``, at
#: most 10 pages; a full tenth page is ``github.review_failed``.
REVIEWS_PER_PAGE = 100
REVIEWS_MAX_PAGES = 10
ReviewVerdict = Literal["approve", "request_changes", "comment"]
REVIEW_VERDICTS: tuple[ReviewVerdict, ...] = ("approve", "request_changes", "comment")
REVIEW_BODY_MAX_CHARS = 60_000
#: No agent's ``body`` may contain this text anywhere (``tool.input_invalid``), so only the tool
#: writes a marker.
REVIEW_MARKER_OPENING = "<!-- oaf-run:"
_VERDICT_LINE = "Verdict: "


def review_marker(run_id: str) -> str:
    """``<!-- oaf-run:<run_id> -->``, the run's marker, for the run's full ``run_…`` id (S30-5).

    ``ValueError`` for anything but a platform run id (``run_`` and 32 lowercase hex): the marker
    is what binds a review to a run, so a malformed id is a caller's defect, never a marker."""
    if RUN_ID_PATTERN.fullmatch(run_id) is None:
        raise ValueError("a run id is run_ and 32 lowercase hex characters")
    return f"{REVIEW_MARKER_OPENING}{run_id} -->"


def posted_review_body(verdict: str, body: str, run_id: str) -> str:
    """The body the review tool posts (S30-5): exactly ``Verdict: <verdict>``, a blank line,
    ``body``, a blank line, then ``review_marker(run_id)`` as the exact final line.

    ``ValueError`` when the input breaks the tool's input rule: a verdict outside
    ``REVIEW_VERDICTS``, a ``body`` outside 1 to ``REVIEW_BODY_MAX_CHARS`` characters, or a
    ``body`` holding ``REVIEW_MARKER_OPENING`` anywhere. The tool answers those with
    ``tool.input_invalid``. The message never echoes the body."""
    if verdict not in REVIEW_VERDICTS:
        raise ValueError("verdict is approve, request_changes or comment")
    if not 1 <= len(body) <= REVIEW_BODY_MAX_CHARS:
        raise ValueError("a review body is 1 to 60,000 characters")
    if REVIEW_MARKER_OPENING in body:
        raise ValueError("a review body never carries a run marker")
    return f"{_VERDICT_LINE}{verdict}\n\n{body}\n\n{review_marker(run_id)}"


def parse_review_verdict(posted_body: str) -> ReviewVerdict | None:
    """The verdict of a posted review body's **first line**, or ``None`` when that line is not
    exactly ``Verdict: approve``, ``Verdict: request_changes`` or ``Verdict: comment`` with nothing
    else on it (S30-5). Lines are split on the line feed only, so a trailing carriage return or
    space is "something else" and does not parse: the reconcile then fails closed."""
    first = posted_body.split("\n", 1)[0]
    if not first.startswith(_VERDICT_LINE):
        return None
    word = first[len(_VERDICT_LINE) :]
    for verdict in REVIEW_VERDICTS:
        if word == verdict:
            return verdict
    return None


def marker_binds(posted_body: str, run_id: str) -> bool:
    """Whether a review body binds to ``run_id``: its **final line is exactly** the run's marker
    (S30-5). A marker anywhere else in a body, or followed by anything (a newline included),
    does not bind. The reconcile also requires the review's ``user.login`` to be the tool's own;
    that half is the caller's."""
    return posted_body.rsplit("\n", 1)[-1] == review_marker(run_id)


# ---------------------------------------------------------------- connections

# S10-1: owner and name each 1-100 of these; name not "." or "..", no ".git" suffix.
_REPOSITORY_PART = re.compile(r"[A-Za-z0-9_.-]{1,100}")


def check_repository(repository: str) -> str:
    """``repository`` if it is exactly one ``owner/name`` (S10-1), else ``ApiError``
    ``connection.repository_invalid``.

    Owner and name are each 1-100 of ``A-Z a-z 0-9 - _ .``; neither may be ``.`` or ``..`` (the
    contract says it of the name; an owner of ``..`` would climb out of ``/repos/`` in the route
    paths, so it is refused too), and the name has no ``.git`` suffix in any case. The refusal does
    not echo the value.
    """
    owner, sep, name = repository.partition("/")
    valid = (
        sep == "/"
        and _REPOSITORY_PART.fullmatch(owner) is not None
        and _REPOSITORY_PART.fullmatch(name) is not None
        and owner not in (".", "..")
        and name not in (".", "..")
        and not name.lower().endswith(".git")
    )
    if not valid:
        raise ApiError("connection.repository_invalid", status=400)
    return repository


class RouteTemplate(BaseModel):
    """One route template of a connection kind (S10-1). ``allowed`` paths hold ``{repository}``,
    which ``route_specs_for`` replaces with the connection's own repository, so each route's paths
    are fixed per connection. ``{number}`` (S30-6) and ``{id}`` (oaf-kernel#187: one bounded
    segment, M10 ``id_segment_valid``, for the OAuth kinds' message, calendar and event ids) stay
    in the path: the broker matches them per request, one segment each."""

    model_config = _MODEL

    name: str = Field(pattern=r"^[a-z][a-z0-9_]*$")
    base_url: str = Field(min_length=1)
    inject_header: str = Field(min_length=1)
    inject_scheme: str | None = Field(default=None, min_length=1)
    inject_encoding: InjectEncoding = "raw"
    allowed: tuple[AllowedRequest, ...] = Field(min_length=1)


#: What a 401 on a connection route means (amended 2026-11-20, oaf-runner#5): ``oauth`` asks M05 for
#: one refresh, ``api_key`` returns the 401 as an ordinary answer. **Required, with no default** on
#: ``RouteSpec`` and ``UpstreamRoute``: a default of ``api_key`` would silently opt every OAuth
#: connection out of the refresh, and one of ``oauth`` would ask a provider to refresh a pasted key.
RouteAuth = Literal["oauth", "api_key"]
ROUTE_AUTHS: tuple[RouteAuth, ...] = ("oauth", "api_key")


class ConnectionKind(BaseModel):
    """One shipped ``connection_kinds`` row (section 1; S10-1 for ``github_token``)."""

    model_config = _MODEL

    kind: str = Field(pattern=r"^[a-z][a-z0-9_]*$")
    auth_method: Literal["api_key", "oauth", "basic", "ssh_key", "aws_key_pair"]
    #: The M3 secret kind and its fields (write-only, never returned).
    secret_kind: str = Field(min_length=1)
    secret_fields: tuple[str, ...] = Field(min_length=1)
    #: The kind's non-secret settings, by name.
    settings: tuple[str, ...] = ()
    secret_hosts: tuple[str, ...] = Field(min_length=1)
    delivery: Literal["brokered"]
    mintable: bool
    can_enter_box: bool
    route_templates: tuple[RouteTemplate, ...] = Field(min_length=1)


def _git(method: str, path: str, service: str | None = None) -> AllowedRequest:
    fixed = (("service", service),) if service is not None else ()
    return AllowedRequest(method=method, path=path, query_fixed=fixed)


#: S10-1: the one ``github_token`` row, exactly as M05 section 2 *Slice 2 subset* tables it, with
#: the ``github_api`` route's four more entries of *Slices 3 and 4 additions* (S30-6) and its five
#: issue entries (oaf-kernel#174).
GITHUB_TOKEN = ConnectionKind(
    kind="github_token",
    auth_method="api_key",
    secret_kind="key_value",
    secret_fields=("token",),
    settings=("repository",),
    secret_hosts=("api.github.com", "github.com"),
    delivery="brokered",
    mintable=False,
    can_enter_box=False,
    route_templates=(
        RouteTemplate(
            name="github_api",
            base_url="https://api.github.com",
            inject_header="Authorization",
            inject_scheme="Bearer",
            inject_encoding="raw",
            allowed=(
                AllowedRequest(
                    method="GET",
                    path="/repos/{repository}/pulls",
                    query_keys=frozenset({"head", "state"}),
                ),
                AllowedRequest(method="POST", path="/repos/{repository}/pulls"),
                # Slices 3 and 4 (S30-6): exactly four more, three with ``{number}``.
                AllowedRequest(
                    method="GET",
                    path="/repos/{repository}/pulls/{number}/files",
                    query_keys=frozenset({"per_page", "page"}),
                ),
                AllowedRequest(
                    method="GET",
                    path="/repos/{repository}/pulls/{number}/reviews",
                    query_keys=frozenset({"per_page", "page"}),
                ),
                AllowedRequest(method="POST", path="/repos/{repository}/pulls/{number}/reviews"),
                # oaf-kernel#174: exactly five more, the issue paths the built-in issue tools
                # call. The reads of one issue and the two writes take no query key at all.
                AllowedRequest(method="GET", path="/repos/{repository}/issues/{number}"),
                AllowedRequest(
                    method="GET",
                    path="/repos/{repository}/issues",
                    query_keys=frozenset({"state", "sort", "direction", "per_page", "page"}),
                ),
                AllowedRequest(method="POST", path="/repos/{repository}/issues"),
                AllowedRequest(
                    method="GET",
                    path="/repos/{repository}/issues/{number}/comments",
                    query_keys=frozenset({"per_page", "page"}),
                ),
                AllowedRequest(method="POST", path="/repos/{repository}/issues/{number}/comments"),
                AllowedRequest(method="GET", path="/user"),
            ),
        ),
        RouteTemplate(
            name="github_git",
            base_url="https://github.com",
            inject_header="Authorization",
            inject_scheme=None,
            inject_encoding="basic_x_access_token",
            allowed=(
                _git("GET", "/{repository}.git/info/refs", "git-upload-pack"),
                _git("POST", "/{repository}.git/git-upload-pack"),
                _git("GET", "/{repository}.git/info/refs", "git-receive-pack"),
                _git("POST", "/{repository}.git/git-receive-pack"),
            ),
        ),
    ),
)


def route_auth_for(kind: ConnectionKind) -> RouteAuth:
    """A kind's routes' ``auth`` (M05 *Amendments (2026-11-20, oaf-runner#5)* point 3): ``oauth``
    exactly when the route's credential is a stored OAuth access token -- the kind's auth method is
    ``oauth`` and its delivery is ``brokered`` -- and ``api_key`` for every other brokered route
    (``github_token`` among them). A minted route is never ``oauth``: a 401 there is a question
    about re-minting, which this field does not decide."""
    return "oauth" if kind.auth_method == "oauth" and kind.delivery == "brokered" else "api_key"


#: The kinds created restricted from release 2 (M05 *Amendments (2026-11-29,
#: OpenAgenticFramework#671)* items 1 and 9): a connection of one of them is usable only by the
#: agents and workflows it is assigned to. Every other kind, and every connection created before
#: release 2, is unrestricted. Not ``HTTP_CONNECTION_KINDS``: ``http_basic`` is never restricted.
RESTRICTED_CONNECTION_KINDS: frozenset[str] = frozenset({"http_api_key", "http_bearer"})
#: ``createConnection``'s ``assign_to``: "at most 20 targets, each checked as an assignment". The
#: bound is on the entries the request carries, duplicates included, as a list's length bound is.
MAX_ASSIGN_TO = 20
#: Section 4; the payload of both is ``connection_id``, ``target_kind`` and ``target_id``.
CONNECTION_ASSIGNED_EVENT = "tools.connection.assigned"
CONNECTION_UNASSIGNED_EVENT = "tools.connection.unassigned"

AssignmentTargetKind = Literal["agent", "workflow"]


class AssignmentTarget(BaseModel):
    """The agent or workflow an assignment names (OpenAgenticFramework#671): never a version, so
    it covers every version, test run and rollback of it."""

    model_config = _MODEL

    target_kind: AssignmentTargetKind
    target_id: str = Field(min_length=1)


class ConnectionAssignment(BaseModel):
    """``listConnectionAssignments``' row and ``assignConnection``'s answer."""

    model_config = _MODEL

    target_kind: AssignmentTargetKind
    target_id: str = Field(min_length=1)
    assigned_by: str = Field(min_length=1)
    assigned_at: AwareDatetime
    first_used_at: AwareDatetime | None = None


def run_target(version_ref: str) -> AssignmentTarget | None:
    """The agent or workflow a run executes, from its ``RunScope.version_ref``: exactly
    ``agent:<id>:<version or snapshot>`` or ``workflow:<id>:<version or snapshot>``. ``None`` for
    any other shape, which no assignment matches (OpenAgenticFramework#671): the caller refuses.

    The one reading of it, and the only place the definition comes from: never a request field,
    never ``RunScope.agent_id`` and never ``child_refs`` (a child agent is decided by its own run's
    ``version_ref``)."""
    parts = version_ref.split(":")
    if len(parts) != 3 or not all(part and part == part.strip() for part in parts):
        return None
    kind, target_id, _pinned = parts
    if kind == "agent":
        return AssignmentTarget(target_kind="agent", target_id=target_id)
    if kind == "workflow":
        return AssignmentTarget(target_kind="workflow", target_id=target_id)
    return None


class ConnectionInfo(BaseModel):
    """``get_connection``'s answer: connection metadata, **never a secret value** (section 2).

    ``secret_id`` is the M3 handle, which M03 reads through ``get_connection`` to find the secret
    (section 2's callers table); it is a name, not a value. ``repository`` is the ``github_token``
    kind's non-secret setting (S10-1), ``None`` for a kind without one.

    ``assignment_id`` (additive, OpenAgenticFramework#671) is the assignment instance the check
    found, which M03 hands to ``record_first_use``; ``None`` for an unrestricted connection and for
    any credential but a ``run``. **Written only when set** (``exclude_if``): this model forbids
    unknown keys, so an older reader still reads every unrestricted connection byte for byte as
    before, and refuses a restricted one, which is the safe direction. Every reader of
    ``get_connection`` over the listener (``oaf-orchestrator``) is on this kernel before release 2
    can create a restricted one.
    """

    model_config = _MODEL

    connection_id: str = Field(min_length=1)
    name: str = Field(min_length=1)
    kind: str = Field(min_length=1)
    status: ConnectionStatus
    repository: str | None = Field(default=None, min_length=1)
    secret_hosts: tuple[str, ...] = ()
    enters_box: bool = False
    secret_id: str = Field(min_length=1)
    assignment_id: str | None = Field(
        default=None, min_length=1, exclude_if=lambda value: value is None
    )


class MailEndpoint(BaseModel):
    """A mail ``RouteSpec``'s endpoint (M05 *Amendments (2026-11-20, OpenAgenticFramework#382)*;
    M10 section 3 *Mail routes*): what it carries instead of a base URL and an injection rule.

    ``username`` ``None`` means the broker reads the secret's own ``username`` field, and
    ``sender`` ``None`` on ``mail_send`` means that user name (amended 2026-12-02,
    OpenAgenticFramework#668: ``imap_smtp`` keeps its shipped ``username_password`` secret)."""

    model_config = _MODEL

    protocol: MailProtocol
    host: str = Field(min_length=1)
    port: int = Field(ge=1, le=65535)
    tls: MailTls
    username: str | None = Field(default=None, min_length=1)
    sender: str | None = Field(default=None, min_length=1)
    mailboxes: tuple[str, ...] = ()


class RouteSpec(BaseModel):
    """One broker route of one bound connection (section 2 ``route_specs``; S10-1, worker ruling 2).

    Named ``<connection_id>.<template>`` (M10 *Connection route names*): upstream base URL, the
    injection (header, scheme, encoding), the M3 secret **handle** and the field of the secret value
    to inject, the delivery way, and the exact allowlist. **Never a value**: no field here holds a
    secret, and ``test_route_specs_never_carry_a_secret_value`` holds that against the fake.

    **A mail spec** (amended 2026-11-20, OpenAgenticFramework#382), template ``mail_read`` or
    ``mail_send``, carries ``mail`` instead of ``base_url`` and ``inject_header``; ``broker_route``
    answers it as a ``MailRoute``. ``mail`` is written only when set and the two HTTP fields only
    when set, so an HTTP spec reads byte for byte as before to an older reader, and a mail spec is
    refused by one (this model forbids unknown keys), which is the safe direction.
    """

    model_config = _MODEL

    route: str = Field(min_length=1)
    connection_id: str = Field(min_length=1)
    template: str = Field(min_length=1)
    delivery: Literal["brokered", "minted", "injected"]
    base_url: str | None = Field(default=None, min_length=1, exclude_if=lambda v: v is None)
    inject_header: str | None = Field(default=None, min_length=1, exclude_if=lambda v: v is None)
    inject_scheme: str | None = Field(default=None, min_length=1)
    inject_encoding: InjectEncoding = "raw"
    secret_id: str = Field(min_length=1)
    secret_field: str = Field(min_length=1)
    #: What a 401 on this route means (amended 2026-11-20, oaf-runner#5). Required, no default.
    auth: RouteAuth
    allowed: tuple[AllowedRequest, ...] = Field(min_length=1)
    mail: MailEndpoint | None = Field(default=None, exclude_if=lambda v: v is None)

    @model_validator(mode="after")
    def _route_is_connection_dot_template(self) -> Self:
        if self.route != f"{self.connection_id}.{self.template}":
            raise ValueError("a connection route is named <connection_id>.<template>")
        if self.mail is None:
            if self.template in MAIL_TEMPLATES:
                # A mail template is only ever a mail spec: an HTTP-shaped one would resolve to an
                # ``UpstreamRoute`` and skip the mail route's own rules (#668 review round 3).
                raise ValueError("mail_read and mail_send are mail routes, never HTTP routes")
            if self.base_url is None or self.inject_header is None:
                raise ValueError("an HTTP route names its base URL and injection header")
            if self.inject_encoding == "query":
                check_query_injection(self.inject_header, self.inject_scheme, self.allowed)
            return self
        if self.base_url is not None or self.inject_header is not None:
            raise ValueError("a mail route has no base URL and no injection header")
        if self.inject_scheme is not None or self.inject_encoding != "raw":
            raise ValueError("a mail route injects nothing into a header")
        if MAIL_TEMPLATES.get(self.template) != self.mail.protocol:
            raise ValueError("mail_read speaks IMAP and mail_send SMTP")
        if self.delivery != "brokered":
            raise ValueError("a mail route is brokered")
        # Every rule the broker's ``MailRoute`` holds, at the spec (#668 review round 2): a spec
        # M05 can answer is one the broker can resolve, never a defect found per request.
        self.broker_route()
        return self

    def upstream_route(self) -> UpstreamRoute:
        """The broker's ``UpstreamRoute`` for an HTTP spec: exact entries, never path prefixes.
        ``ValueError`` on a mail spec, which only ``broker_route`` answers."""
        if self.mail is not None or self.base_url is None:
            raise ValueError("a mail route is not an HTTP route")
        return UpstreamRoute(
            kind="connection",
            base_url=self.base_url,
            inject_header=self.inject_header,
            inject_scheme=self.inject_scheme,
            secret_field=self.secret_field,
            auth=self.auth,
            inject_encoding=self.inject_encoding,
            allowed=self.allowed,
        )

    def broker_route(self) -> UpstreamRoute | MailRoute:
        """What ``ConnectionRoutes.connection_route`` answers for this spec: a ``MailRoute`` for a
        mail spec, the ``UpstreamRoute`` otherwise."""
        if self.mail is None:
            return self.upstream_route()
        return MailRoute(
            protocol=self.mail.protocol,
            host=self.mail.host,
            port=self.mail.port,
            tls=self.mail.tls,
            username=self.mail.username,
            sender=self.mail.sender,
            secret_field=self.secret_field,
            mailboxes=self.mail.mailboxes,
            allowed=self.allowed,
        )


#: M05's defaults for ``imap_smtp`` until the kind stores ``imap_port``, ``smtp_port`` and
#: ``mailboxes`` (amended 2026-12-02, OpenAgenticFramework#668).
IMAP_SMTP_DEFAULT_MAILBOXES: tuple[str, ...] = ("INBOX", "Sent")


def mail_route_specs(
    connection: ConnectionInfo,
    *,
    imap_host: str,
    smtp_host: str,
    imap_port: int = 993,
    smtp_port: int = 465,
    username: str | None = None,
    sender: str | None = None,
    mailboxes: Sequence[str] = IMAP_SMTP_DEFAULT_MAILBOXES,
    secret_field: str = "password",
) -> tuple[RouteSpec, ...]:
    """The two mail ``RouteSpec``s of an ``imap_smtp`` connection, ``mail_read`` and
    ``mail_send``, in that order: brokered, ``auth`` ``api_key``, the template's fixed allowlist,
    the M3 handle and field, never a value. TLS follows the port: ``587`` is ``starttls`` and every
    other port ``implicit``; the broker refuses any pair outside its three. A host the connection's
    ``secret_hosts`` does not list leaves its route out (R29), so the broker refuses it as an
    unknown route."""
    hosts = set(connection.secret_hosts)
    specs: list[RouteSpec] = []
    for template, host, port, allowed in (
        ("mail_read", imap_host, imap_port, MAIL_READ_ALLOWED),
        ("mail_send", smtp_host, smtp_port, MAIL_SEND_ALLOWED),
    ):
        if host not in hosts:
            continue
        protocol = MAIL_TEMPLATES[template]
        specs.append(
            RouteSpec(
                route=f"{connection.connection_id}.{template}",
                connection_id=connection.connection_id,
                template=template,
                delivery="brokered",
                secret_id=connection.secret_id,
                secret_field=secret_field,
                auth="api_key",
                allowed=allowed,
                mail=MailEndpoint(
                    protocol=protocol,
                    host=host,
                    port=port,
                    tls="starttls" if port == 587 else "implicit",
                    username=username,
                    sender=sender if protocol == "smtp" else None,
                    mailboxes=tuple(mailboxes) if protocol == "imap" else (),
                ),
            )
        )
    return tuple(specs)


def route_specs_for(connection: ConnectionInfo, kind: ConnectionKind) -> tuple[RouteSpec, ...]:
    """The one expansion of a kind's route templates for a connection (S10-1): one ``RouteSpec``
    per template, ``{repository}`` replaced by the connection's own repository (checked with
    ``check_repository`` first, so a bad stored value can never become a path).

    ``ValueError`` when the connection is not of ``kind`` or a template names ``{repository}`` and
    the connection has none: both are the caller's defects, not a client's.
    """
    if connection.kind != kind.kind:
        raise ValueError("the connection is not of this kind")
    specs: list[RouteSpec] = []
    for template in kind.route_templates:
        allowed: list[AllowedRequest] = []
        for entry in template.allowed:
            path = entry.path
            if "{repository}" in path:
                if connection.repository is None:
                    raise ValueError("this kind's routes need the connection's repository")
                path = path.replace("{repository}", check_repository(connection.repository))
            allowed.append(entry.model_copy(update={"path": path}))
        specs.append(
            RouteSpec(
                route=f"{connection.connection_id}.{template.name}",
                connection_id=connection.connection_id,
                template=template.name,
                delivery=kind.delivery,
                base_url=template.base_url,
                inject_header=template.inject_header,
                inject_scheme=template.inject_scheme,
                inject_encoding=template.inject_encoding,
                secret_id=connection.secret_id,
                secret_field=kind.secret_fields[0],
                auth=route_auth_for(kind),
                allowed=tuple(allowed),
            )
        )
    return tuple(specs)


class Connections(Protocol):
    """Section 2, the slice 2 subset (S10-1, S10-6)."""

    async def get_connection(self, ctx: TenantContext, connection_id: str) -> ConnectionInfo:
        """Connection metadata; never a secret value. ``connection.not_found``.

        Under a ``run`` credential, after the run's bound scope (``auth.forbidden``):
        ``connection.not_assigned`` when the connection is restricted and not assigned to the
        agent or workflow the run executes (``run_target`` of the credential's own run,
        OpenAgenticFramework#671). ``details``: ``connection_id``, ``connection_name``,
        ``target_kind`` and ``target_id`` (both ``None`` when the run executes neither). A check
        that cannot be read is ``platform.unavailable``, never an answer."""
        ...

    async def check_usable(
        self, ctx: TenantContext, connection_ids: list[str], target: AssignmentTarget | None
    ) -> None:
        """Publishing binds connections (6.1): raises ``connection.use_forbidden`` unless the
        caller may use every one, and then (OpenAgenticFramework#671) ``connection.not_assigned``
        unless every restricted one is assigned to ``target``. ``target`` has no default, so every
        caller is found when the kernel moves; ``None`` is M14's check of a binding before the
        installed item exists, and checks ``connection.use`` only."""
        ...

    async def record_first_use(
        self, ctx: TenantContext, connection_id: str, assignment_id: str
    ) -> None:
        """M03's last check before it releases a restricted connection's value
        (OpenAgenticFramework#671): confirms that **this** assignment instance still exists for the
        run's own target and, the first time, records its first use with its
        ``connection.first_use`` audit entry, in one transaction. Gone, another connection's or
        another target's: ``connection.not_assigned``, nothing written. A run credential only."""
        ...

    async def route_specs(self, ctx: TenantContext, connection_ids: list[str]) -> list[RouteSpec]:
        """Broker routes per bound connection: one per route template (S10-1). Never a value.
        ``ctx`` is a run credential; a connection outside its scope is ``auth.forbidden``. One that
        is restricted and not assigned to the run's own target refuses the **whole** list
        (``connection.not_assigned``, OpenAgenticFramework#671), after every scope check."""
        ...

    async def mcp_server_route(self, ctx: TenantContext, server_id: str) -> "McpServerRoute":
        """oaf-kernel#192: the broker route of an MCP server the run pins. ``ctx`` is a run
        credential (any other kind ``auth.credential_kind_not_accepted``). The server must be
        ``ctx``'s tenant's, not deleted, and pinned by the run's own version (a tool of it among
        the frozen definition's pins); anything else -- unknown, deleted, another tenant's, or
        not pinned -- is ``mcp_server.not_found``, one answer for all. Then, when its connection is
        restricted and not assigned to the run's own target, ``connection.not_assigned``
        (OpenAgenticFramework#671)."""
        ...

    async def check_bindable_on_runner(
        self, ctx: TenantContext, connection_ids: list[str], remote: bool
    ) -> None:
        """Refuses an 'enters the box' connection when the target is a remote runner
        (``connection.enters_box_on_remote_runner``, ADR 0017 point 12)."""
        ...

    async def mint_spec(self, ctx: TenantContext, connection_id: str) -> "MintSpec":
        """What M03 needs to mint a short-lived token for this connection (6.3 way 2);
        ``connection.cannot_mint`` if the kind cannot mint."""
        ...

    async def report_needs_attention(
        self, ctx: TenantContext, connection_id: str, reason: str
    ) -> None:
        """Mark a connection 'needs attention' (``revoked``, ``refresh_failed``,
        ``test_failed``); emits ``tools.connection.needs_attention`` (6.3, 6.13).

        Idempotent on the status (amended 2026-11-20, oaf-runner#5): a connection already
        ``needs_attention`` is not marked again and emits no second event, so M13 raises one alert
        however many reporters saw the same failure."""
        ...

    async def request_token_refresh(
        self, ctx: TenantContext, connection_id: str
    ) -> "TokenRefreshOutcome":
        """Refresh this connection's OAuth access token now, asked by the broker after a 401 on an
        ``oauth`` route (amended 2026-11-20, oaf-runner#5): ``refreshed``, ``already_asked`` or
        ``failed``. At most one provider call per connection per run, recorded in
        ``last_refresh_run``. ``connection.not_oauth`` for a kind that is not OAuth; one already
        ``needs_attention`` answers ``failed`` (reason key ``needs_attention``) with no provider
        call. Never returns a token."""
        ...

    async def refresh_access_token(self, ctx: TenantContext, connection_id: str) -> None:
        """Refresh an OAuth access token: a job keyed on the connection row, run with a ``job``
        credential (ruling R6); the token request goes through ``M10.proxy_fetch`` (ruling R18);
        the new token is written through ``M03.replace_secret_value``."""
        ...


# ---------------------------------------------------------------- phase 3 (P3-0b)

#: ADR 0018's key encoding for a root fingerprint: ``sha256:`` and the lowercase hex SHA-256 of the
#: root's raw 32-byte Ed25519 public key (``oaf_kernel.packages.verify.root_fingerprint``).
FINGERPRINT_PATTERN = r"^sha256:[0-9a-f]{64}$"
#: The platform publisher, approved by default (ruling R15): the built-in tools ship as
#: ``oaf/builtin`` (phase 3 plan Task 1c), so their publisher is ``oaf``.
PLATFORM_PUBLISHER = "oaf"
#: A minted token lives at most an hour (phase 3 Global Constraints).
MINT_MAX_TTL_S = 3600


class ToolUseSetting(BaseModel):
    """``{"approval_off", "safe_after_untrusted"}``: the per-tool settings of one tool's use,
    stored and pinned by M06 (agent) or M08 (tool node). Both default off: approval stays on."""

    model_config = _MODEL

    approval_off: bool = Field(default=False, strict=True)
    safe_after_untrusted: bool = Field(default=False, strict=True)


class ApprovalPolicy(Protocol):
    """A pure function in ``oaf-kernel`` (``oaf_kernel.approval.approval_required``), evaluated
    only by M09's ``begin_operation``, the one gate."""

    def approval_required(
        self, tool: ToolDescriptor, use: ToolUseSetting, run_read_untrusted: bool
    ) -> bool:
        """6.5: write_act needs approval unless turned off; after untrusted input it needs
        approval anyway unless the tool is marked 'safe after untrusted input'. read tools never
        need it."""
        ...


class NewerTool(BaseModel):
    """One answer of ``newer_versions``: the pin as it stands and the newest version offered
    (6.15). The pin is never changed by the offer."""

    model_config = _MODEL

    current: PinnedTool
    newer: PinnedTool

    @model_validator(mode="after")
    def _same_tool(self) -> Self:
        if self.current.tool_id != self.newer.tool_id:
            raise ValueError("a newer version is of the same tool")
        return self


class PackageMount(BaseModel):
    """What a box mounts for one package version (ADR 0002 rule 5): its identity digest and the
    M18 installation-object handles of its archive and signatures (ADR 0006 rule 8).

    ``certificate_objects`` (additive, oaf-kernel#185; M05 *Amendments (2026-11-18,
    oaf-kernel#167 and oaf-box#24)* item 4): the handles of the publisher key certificates stored
    with the signatures at install, which the runner mounts beside them as ``*.cert``. Empty by
    default, so every mount built before the field still validates; over the listener a mount
    carries at least one (``CertifiedPackageMount``)."""

    model_config = _MODEL

    package: str = Field(min_length=1)
    package_version: str = Field(min_length=1)
    identity_digest: str = Field(pattern=r"^sha256:[0-9a-f]{64}$")
    archive_object: str = Field(min_length=1)
    signature_objects: tuple[str, ...] = Field(min_length=1)
    certificate_objects: tuple[str, ...] = ()


_OBJECT_HANDLE = re.compile(r"sha256:[0-9a-f]{64}")


class CertifiedPackageMount(PackageMount):
    """A ``PackageMount`` with at least one certificate: what ``package_mounts`` answers over the
    listener (oaf-api#466 ruling 8). A box verifies the signer's chain to a pinned root at every
    start, so a mount with no certificate could never start; the client refuses it.

    Every handle is in the form M18's ``get_installation_object_for_run`` takes (oaf-kernel#185
    review): the archive is the package's identity digest, and each signature and certificate is
    ``sha256:`` and the hex of its bytes (oaf-api#466 ruling 6). A handle in any other form could
    never be fetched, so the client refuses it here rather than at the first fetch."""

    certificate_objects: tuple[str, ...] = Field(min_length=1)

    @model_validator(mode="after")
    def _archive_is_the_identity(self) -> Self:
        handles = (self.archive_object, *self.signature_objects, *self.certificate_objects)
        if any(_OBJECT_HANDLE.fullmatch(h) is None for h in handles):
            raise ValueError("an object handle is sha256: and 64 lowercase hex characters")
        if self.archive_object != self.identity_digest:
            raise ValueError("the archive's handle is the package's identity digest")
        return self


class MintSpec(BaseModel):
    """What M03 needs to mint a short-lived token for one connection (6.3 way 2): the connection,
    its kind and the M3 **handle** of the secret it mints from (never a value), and the longest a
    minted token may live, at most an hour."""

    model_config = _MODEL

    connection_id: str = Field(min_length=1)
    kind: str = Field(min_length=1)
    secret_id: str = Field(min_length=1)
    max_ttl_s: int = Field(default=MINT_MAX_TTL_S, ge=1, le=MINT_MAX_TTL_S, strict=True)


class ReconcileOutcome(BaseModel):
    """``done(result) | not_done | unknown`` (section 2): ``result`` is set exactly when
    ``outcome`` is ``done``."""

    model_config = _MODEL

    outcome: Literal["done", "not_done", "unknown"]
    result: ToolResult | None = None

    @model_validator(mode="after")
    def _result_only_when_done(self) -> Self:
        if (self.outcome == "done") != (self.result is not None):
            raise ValueError("a reconcile outcome carries a result exactly when it is done")
        return self


class ApprovedPublisher(BaseModel):
    """A publisher the operator approved, bound to the root whose certificates may vouch for it
    (``approvePublisher`` takes both)."""

    model_config = _MODEL

    publisher: str = Field(pattern=r"^[a-z0-9](?:[a-z0-9-]{0,62}[a-z0-9])?$")
    root_fingerprint: str = Field(pattern=FINGERPRINT_PATTERN)


class TrustRoot(BaseModel):
    """The trust policy the one verifier reads (ADR 0018 *Checks*): pinned root fingerprints,
    approved publishers, and the current revocation list **per pinned root**, keyed by the root it
    was obtained for, each the DSSE envelope's JSON text exactly as the root signed it. It is
    **passed in by the caller** (``get_trust_policy`` on the platform, a read-only mount in a box),
    never read from what is being verified.

    A list is bound to its root by where the caller got it, never by what the list claims: the
    verifier checks that the root under whose key it is filed signed it, and if not -- or if it
    cannot be read at all -- no key of that root is trusted (fail closed). A list may be filed only
    under a pinned root, so none is ever silently set aside."""

    model_config = _MODEL

    pinned_roots: frozenset[str] = Field(min_length=1)
    approved_publishers: frozenset[ApprovedPublisher] = frozenset()
    revocation_lists: dict[str, str] = Field(default_factory=dict)

    @model_validator(mode="after")
    def _fingerprints(self) -> Self:
        if any(re.fullmatch(FINGERPRINT_PATTERN, f) is None for f in self.pinned_roots):
            raise ValueError("a pinned root is sha256: and 64 lowercase hex characters")
        if not set(self.revocation_lists) <= self.pinned_roots:
            raise ValueError("a revocation list is filed under the pinned root it came from")
        return self


class TrustPolicy(Protocol):
    """Ruling R15: owned by M5 from phase 3; M14 consumes it in phase 5."""

    async def get_trust_policy(self) -> TrustRoot:
        """Pinned roots, current revocation lists and approved publishers, for the one kernel
        verifier (extension install, box mounts, and M14's bundle checks). *No credential*:
        installation data, no tenant."""
        ...


#: The M05 actions M1 evaluates (plan Gaps 8, P3S-3, C78), each on its operations as section 3
#: lists them. ``connection.hosts`` is the creator or an admin, which M05 itself checks on top of
#: the builder floor (R29). ``secret.use`` and ``secret.replace`` are the two the bound OAuth job
#: credential is admitted for (R28, fix round 3): M01 step 1 scopes them to the flow's own two
#: secrets, so ``job_ok`` here admits nothing else.
ACTIONS: tuple[ActionSpec, ...] = (
    # listTools, getTool, getToolVersion.
    ActionSpec(name="tool.read", min_role="viewer", reads_only=True, run_scope="none"),
    # listConnections, getConnection: see a connection's settings.
    ActionSpec(name="connection.read", min_role="builder", shareable=True, reads_only=True),
    # Binding a connection at publish (check_usable) and using it in a run.
    ActionSpec(
        name="connection.use",
        min_role="builder",
        shareable=True,
        run_scope="bound_connection",
        job_ok=True,
    ),
    # createConnection, updateConnection, replaceConnectionSecret, deleteConnection,
    # testConnection, startConnectionOAuth.
    ActionSpec(name="connection.manage", min_role="builder", shareable=True),
    # updateConnection's enters_box (6.3 way 3).
    ActionSpec(name="connection.enters_box", min_role="admin"),
    # updateConnection's secret_hosts (R29): the creator or an admin, checked in M05.
    ActionSpec(name="connection.hosts", min_role="builder", shareable=True),
    # createOAuthApp, deleteOAuthApp, listOAuthApps.
    ActionSpec(name="oauth_app.manage", min_role="admin"),
    # registerMcpServer, refreshMcpServer, deleteMcpServer.
    ActionSpec(name="mcp_server.manage", min_role="builder"),
    # OpenAgenticFramework#598, B3: createOpenApiImport, setOpenApiImportOperations,
    # deleteOpenApiImport, previewOpenApiDocument and importApiFromCatalogue. A run reaches it only
    # as the assistant's ``run (on-behalf-of)`` through its allowed operations (R20).
    ActionSpec(name="openapi_import.manage", min_role="builder"),
    # updateApiCatalogueEntrySettings: admin+, session only (the route refuses every other kind).
    ActionSpec(name="api_catalogue.manage", min_role="admin"),
    # A tenant-scope installExtensionPackage: closed in phase 3 (auth.forbidden), declared so it
    # opens later without a schema change (P3S-3).
    ActionSpec(name="extension.install_tenant", min_role="admin"),
    # The bound OAuth job credential's two (R28): read the app's client secret, store the tokens.
    ActionSpec(name="secret.use", min_role="admin", job_ok=True),
    ActionSpec(name="secret.replace", min_role="admin", job_ok=True),
)


# ---------------------------------------------------------------- the internal listener


class GetConnection(BaseModel):
    """``get_connection``'s arguments without ``ctx``."""

    connection_id: str


class RouteSpecsRequest(BaseModel):
    """``route_specs``' arguments without ``ctx``."""

    connection_ids: list[str]


class RouteSpecs(BaseModel):
    """``route_specs``' answer: one spec per (connection, template)."""

    routes: list[RouteSpec]


class ReportNeedsAttention(BaseModel):
    """``report_connection_needs_attention``'s arguments over the listener (amended 2026-11-20,
    oaf-runner#5). ``reason_code`` is ``revoked`` only: the broker is the one caller that can tell
    a refused credential it has just refreshed from one that expired. The run is the forwarded
    credential's, never a field."""

    model_config = _MODEL

    connection_id: str = Field(min_length=1)
    reason_code: Literal["revoked"]


class NeedsAttentionReported(BaseModel):
    """``report_connection_needs_attention`` is answered with nothing; a response model is what
    the adapter needs."""

    model_config = _MODEL


class RequestTokenRefresh(BaseModel):
    """``request_token_refresh``'s arguments over the listener (amended 2026-11-20,
    oaf-runner#5): one connection. The run is the forwarded credential's, never a field."""

    model_config = _MODEL

    connection_id: str = Field(min_length=1)


TokenRefreshResult = Literal["refreshed", "already_asked", "failed"]


class TokenRefreshOutcome(BaseModel):
    """``request_token_refresh``'s answer (amended 2026-11-20, oaf-runner#5): an outcome, and on
    ``failed`` the reason key (``needs_attention`` for a connection already marked,
    ``refresh_failed`` for a refresh the provider refused). **Never a token**: the broker's fresh
    credential still comes from ``M03.credential_for_broker``."""

    model_config = _MODEL

    outcome: TokenRefreshResult
    #: Closed, so no free text can carry a value (review round 1).
    reason_key: Literal["needs_attention", "refresh_failed"] | None = None

    @model_validator(mode="after")
    def _reason_only_on_failure(self) -> Self:
        if (self.outcome == "failed") != (self.reason_key is not None):
            raise ValueError("a failed refresh names its reason key, and only a failed one")
        return self


#: One ``describe_tools`` names at most this many tools; a caller with more asks in parts.
MAX_DESCRIBE_TOOLS = 128


class DescribeToolsRequest(BaseModel):
    """``describe_tools``' arguments: the tool versions to describe, answered in this order.
    A ref may repeat; each is answered as it stands."""

    model_config = _MODEL

    refs: list[ToolRef] = Field(min_length=1, max_length=MAX_DESCRIBE_TOOLS)


class DescribedTool(BaseModel):
    """One ref's answer in ``describe_tools``: the descriptor ``describe_tool`` would have
    answered for it, or the code it would have refused it with. Exactly one of the two."""

    model_config = _MODEL

    descriptor: ToolDescriptor | None = None
    error: str | None = Field(default=None, min_length=1)

    @model_validator(mode="after")
    def _one_answer(self) -> Self:
        if (self.descriptor is None) == (self.error is None):
            raise ValueError("a described tool is a descriptor or an error code, exactly one")
        if self.error is not None:
            assert_known_code(self.error)  # UnknownErrorCode is a ValueError
        return self


class DescribedTools(BaseModel):
    """``describe_tools``' answer: one ``DescribedTool`` per ref asked, in the order asked."""

    model_config = _MODEL

    results: list[DescribedTool]


#: One ``package_mounts`` names at most this many packages: what one run's version may pin.
MAX_RUN_PACKAGES = 64


class PackageMountsRequest(BaseModel):
    """``package_mounts``' arguments over the listener (oaf-kernel#185): the packages a box mounts,
    as M9 pins them (``RunPins.packages``), not the tool pins the in-process form takes. Each must
    carry its identity digest; the run is the forwarded credential's, never a field."""

    model_config = _MODEL

    packages: list[PackagePin] = Field(min_length=1, max_length=MAX_RUN_PACKAGES)

    @field_validator("packages")
    @classmethod
    def _digested(cls, value: list[PackagePin]) -> list[PackagePin]:
        for pin in value:
            digest = pin.identity_digest
            if digest is None or re.fullmatch(r"sha256:[0-9a-f]{64}", digest) is None:
                raise ValueError("a mounted package names its identity digest")
        if len({pin.identity_digest for pin in value}) != len(value):
            raise ValueError("a package is named at most once")
        return value


class PackageMounts(BaseModel):
    """``package_mounts``' answer: one mount per package asked for, each with its certificates."""

    model_config = _MODEL

    mounts: list[CertifiedPackageMount]


class TrustPolicyQuery(BaseModel):
    """``get_trust_policy`` takes nothing: the policy is installation data."""

    model_config = _MODEL


class GetReleaseGeneration(BaseModel):
    """``get_release_generation``'s arguments without ``ctx``."""

    model_config = _MODEL

    generation: str = Field(pattern=DIGEST_PATTERN)


class CurrentReleaseGenerationQuery(BaseModel):
    """``current_release_generation`` takes nothing but the caller's credential."""

    model_config = _MODEL


#: An imported MCP server's id (oaf-api#473): its tools are ``<server id>.<name>``, and its broker
#: route is named by it (``OAF_ROUTE_MCPS_<ID>``, oaf-box#27, oaf-runner#77).
MCP_SERVER_ID_PATTERN = r"mcps_[0-9a-f]{32}"
_MCP_SERVER_ID = re.compile(MCP_SERVER_ID_PATTERN)


def mcp_server_of_tool(tool_id: str) -> str | None:
    """The server id of an imported MCP tool's id (``mcps_<32 hex>.<name>``), or ``None`` for any
    other tool id."""
    server, dot, name = tool_id.partition(".")
    if not dot or not name or _MCP_SERVER_ID.fullmatch(server) is None:
        return None
    return server


class McpServerRouteRequest(BaseModel):
    """``mcp_server_route``'s arguments over the listener (oaf-kernel#192): one server id. The run
    is the forwarded credential's, never a field."""

    model_config = _MODEL

    server_id: str = Field(pattern=f"^{MCP_SERVER_ID_PATTERN}$")


class McpServerRoute(BaseModel):
    """``mcp_server_route``'s answer (oaf-kernel#192): a pinned MCP server's broker route.

    ``base_url`` is the endpoint **exactly as registered** (an ``https`` URL, its own query
    included), which the broker sends ``POST`` to and nothing else. The injection fields are set
    only when the server has a connection **and** the endpoint's host is in that connection's
    ``secret_hosts`` (R29), and they say where the secret goes exactly as the connection kind's own
    test request carries it (oaf-api#473 ruling 6). **Never a value and never a handle**: the
    broker reads the secret from ``M03.credential_for_broker`` with this ``server_id``."""

    model_config = _MODEL

    server_id: str = Field(pattern=f"^{MCP_SERVER_ID_PATTERN}$")
    base_url: str = Field(min_length=1, pattern=r"^https://")
    inject_header: str | None = Field(default=None, min_length=1)
    inject_scheme: str | None = Field(default=None, min_length=1)
    #: Set exactly when something is injected; ``None`` for a route that injects nothing.
    inject_encoding: InjectEncoding | None = None
    secret_field: str | None = Field(default=None, min_length=1)

    @model_validator(mode="after")
    def _injection_whole(self) -> Self:
        injects = self.inject_header is not None
        if injects != (self.secret_field is not None) or injects != (
            self.inject_encoding is not None
        ):
            raise ValueError("an injection names its header, encoding and secret field together")
        if not injects and self.inject_scheme is not None:
            raise ValueError("a route that injects nothing names no scheme")
        if self.inject_encoding == "query":
            # The endpoint is sent to exactly as registered, so nothing is added to its query.
            raise ValueError("an MCP route's secret goes in a header")
        return self


#: A catalogue entry's slug (M05 section 3 *API catalogue*).
SLUG_PATTERN = r"^[a-z0-9][a-z0-9-]{0,62}$"


class CatalogueImportIn(BaseModel):
    """``importApiFromCatalogue``'s body."""

    model_config = _MODEL

    operations: tuple[str, ...] = Field(min_length=1, max_length=256)
    connection_id: str | None = Field(default=None, min_length=1)
    for_target_id: str | None = Field(default=None, min_length=1)
    approved_action_id: str | None = Field(default=None, min_length=1)


class CatalogueImportView(BaseModel):
    """``approval_view`` of an assistant's catalogue import (R26): what M09 stores on the
    ``assistant_change``, and whether the first-build waiver may answer it (M09 item 3)."""

    model_config = _MODEL

    content_hash: str = Field(pattern=r"^[0-9a-f]{64}$")
    diff: str
    first_build_eligible: bool


class CatalogueApprovalViewRequest(BaseModel):
    """``ToolsInternalV1.catalogue_approval_view``'s arguments (OpenAgenticFramework#598, M09
    item 1): the entry and settings revision ``confirms`` names, and the import request the
    pending action carries (``PendingActionCreate.catalogue_import``).

    ``operation_id`` and ``confirmed_target`` are what M1 needs to admit the read for the
    assistant's run, as ``m06_agents.ApprovalViewRequest`` carries them (oaf-kernel#228): the
    public operation being served (``createPendingAction``) and the one target the confirmation
    names (kind ``api_catalogue_entry``, id the slug). Both are **required**: unlike M06's, this
    operation is new, so no caller on an earlier kernel sends neither. ``oaf-api`` serves the read
    inside ``serving_confirmed_read(operation_id, confirmed_target)``; an operation other than
    ``createPendingAction``, or a confirmed target of any other kind or id, is
    ``auth.forbidden``."""

    model_config = _MODEL

    slug: str = Field(pattern=SLUG_PATTERN)
    revision: int = Field(ge=1)
    operations: tuple[str, ...] = Field(min_length=1, max_length=256)
    connection_id: str | None = Field(default=None, min_length=1)
    for_target_id: str | None = Field(default=None, min_length=1)
    operation_id: str = Field(min_length=1)
    confirmed_target: TargetRef

    def body(self) -> CatalogueImportIn:
        """The import request ``approval_view`` hashes and renders."""
        return CatalogueImportIn(
            operations=self.operations,
            connection_id=self.connection_id,
            for_target_id=self.for_target_id,
        )


@contract(module="m05", major=1)
class ToolsInternalV1(Protocol):
    """M05's internal listener, ``/internal/m05/v1/…`` (ADR 0020), for slice 2's two run-side reads.

    Served by ``oaf-api``. Both run under the run's own credential: ``oaf-runner``'s broker
    resolves a connection route through ``route_specs`` (ruling R3), and ``oaf-orchestrator``
    reads the bound connection's repository through ``get_connection`` to build the checkout's
    remote (M09 *Slice 2 additions*). Neither returns a secret: a ``ConnectionInfo`` and a
    ``RouteSpec`` carry the M3 handle, never the value.

    ``package_mounts`` and ``get_trust_policy`` (oaf-kernel#185) are ``oaf-runner``'s box start:
    the package mounts of the run's own pins under its credential, and the trust root with none.
    ``mcp_server_route`` (oaf-kernel#192) is its broker's route to a pinned MCP server.

    ``get_watcher_connection`` (oaf-kernel#224) is ``Connections.get_connection`` for
    ``oaf-triggers``' connector watcher poll, under the poll's ``job`` credential, for the one
    connection its watcher names. It is an operation of its own, not a third caller on
    ``get_connection``, because a declaration admits each caller with every kind it lists: a single
    row would have admitted ``runner`` under ``job`` and ``triggers`` under ``run``.

    ``describe_tool`` (oaf-engines#30) is ``oaf-orchestrator``'s read of a pinned tool's
    descriptor for its one approval gate, under the run's own credential.
    ``describe_tools`` is the same read for a run's whole pin set in one call: the gate describes
    every pin at each ``begin_operation`` and each untrusted marking, and one call per pin left
    most of the gap before every tool call waiting on the listener.

    ``report_connection_needs_attention`` and ``request_token_refresh`` (amended 2026-11-20,
    oaf-runner#5) are ``oaf-runner``'s broker after a 401 on an ``oauth`` connection route, under
    the run's own credential, for a connection that run is bound to.
    """

    @operation(
        callers=frozenset({"runner", "orchestrator"}),
        kinds=frozenset({"run"}),
        mutating=False,
        errors=("connection.not_found", "auth.forbidden", "connection.not_assigned"),
        max_body_bytes=DEFAULT_MAX_BODY_BYTES,
        returns_secret=False,
    )
    async def get_connection(self, request: GetConnection) -> ConnectionInfo:
        """Connection metadata for a connection bound to the run; never a secret value."""
        ...

    @operation(
        callers=frozenset({"runner", "orchestrator"}),
        kinds=frozenset({"run"}),
        mutating=False,
        errors=("connection.not_found", "auth.forbidden", "connection.not_assigned"),
        max_body_bytes=DEFAULT_MAX_BODY_BYTES,
        returns_secret=False,
    )
    async def route_specs(self, request: RouteSpecsRequest) -> RouteSpecs:
        """One route per template of each connection bound to the run; refuses a connection
        outside the run's scope with ``auth.forbidden`` (worker ruling 3)."""
        ...

    @operation(
        callers=frozenset({"runner"}),
        kinds=frozenset({"run"}),
        mutating=False,
        errors=("package.not_found",),
        max_body_bytes=DEFAULT_MAX_BODY_BYTES,
        returns_secret=False,
    )
    async def package_mounts(self, request: PackageMountsRequest) -> PackageMounts:
        """M10's ``start_box`` (oaf-kernel#185; ADR 0002 rule 5): the mount of each package the
        box names, with the M18 handles of its archive, signatures and certificates. Every
        package must equal one of the caller's own run's pins (``M09.get_run_pins`` under the
        forwarded credential), digest included, and be installed; any other -- another run's or
        another tenant's pin, the same name and version under another digest, a package not
        installed -- is ``package.not_found``, one answer for all of them, and nothing is
        answered for the rest."""
        ...

    @operation(
        callers=frozenset({"runner"}),
        kinds=None,  # installation data, no tenant (ruling R15)
        mutating=False,
        errors=(),
        max_body_bytes=DEFAULT_MAX_BODY_BYTES,
        returns_secret=False,
    )
    async def get_trust_policy(self, request: TrustPolicyQuery) -> TrustRoot:
        """``TrustPolicy.get_trust_policy`` for M10's box mounts (oaf-kernel#185; ADR 0002 rule
        5): pinned roots, approved publishers and the current revocation lists, which the runner
        writes read-only into the box as ``trust.json``. **No credential**: a call forwarding one
        is refused by the adapter (ADR 0020 point 4). Never read from a package."""
        ...

    @operation(
        # oaf-kernel#192: the broker only, under the run's own credential (R2).
        callers=frozenset({"runner"}),
        kinds=frozenset({"run"}),
        mutating=False,
        errors=("mcp_server.not_found", "connection.not_assigned"),
        max_body_bytes=DEFAULT_MAX_BODY_BYTES,
        returns_secret=False,  # an endpoint and where a secret goes; never the secret or a handle
    )
    async def mcp_server_route(self, request: McpServerRouteRequest) -> McpServerRoute:
        """``Connections.mcp_server_route`` for M10's broker (oaf-runner#77; ADR 0002 rule 10):
        the registered endpoint of an MCP server the forwarded run's version pins, and where its
        connection's secret is injected when R29 admits it. Unknown, deleted, another tenant's
        and not pinned are one answer, ``mcp_server.not_found``."""
        ...

    @operation(
        callers=frozenset({"triggers"}),
        kinds=frozenset({"job"}),  # a watcher poll's own credential (R6), bound to its watcher
        mutating=False,
        errors=("auth.forbidden", "connection.not_found"),
        max_body_bytes=DEFAULT_MAX_BODY_BYTES,
        returns_secret=False,  # metadata and the M3 handle; never the value
    )
    async def get_watcher_connection(self, request: GetConnection) -> ConnectionInfo:
        """``Connections.get_connection`` for a connector watcher's poll (oaf-kernel#224; P4S-30,
        ruling R6): the metadata of the connection the watcher polls, whose ``secret_id`` the poll
        then hands to ``M03.use_secret``.

        **The binding is the authority.** A poll runs under a ``job`` credential that
        ``oaf-triggers`` mints for that poll, bound (``oaf.mint_bound_job_credential``) to the
        watcher trigger, with the ``connection_id`` its ``WatcherSpec`` names written into the
        bound scope from M11's own row. M5 reads the binding from the credential in scope
        (``oaf.current_job_binding()``), never from the request, and admits exactly that
        connection. Any other connection -- another watcher's, another tenant's, one that does not
        exist -- and a ``job`` bound to anything but a watcher poll (a firing, an OAuth flow, the
        refresh job, or nothing) are ``auth.forbidden``, checked before the row is looked up, so
        the refusal is no oracle for which connections exist. ``connection.not_found`` only when
        the bound connection itself has been deleted since."""
        ...

    @operation(
        callers=frozenset({"orchestrator"}),
        kinds=frozenset({"run"}),
        mutating=False,
        errors=("tool.not_found", "tool.version_not_found"),
        max_body_bytes=DEFAULT_MAX_BODY_BYTES,
        returns_secret=False,
    )
    async def describe_tool(self, request: ToolRef) -> ToolDescriptor:
        """``ToolCatalogue.describe_tool`` for M9's one approval gate (oaf-engines#30), under the
        run's own credential: the descriptor of one schema version of one tool, withdrawn
        versions included, since a published pin still runs.

        Without it M9 could describe no tool, so its gate read every pinned tool as unknown and
        every write/act call waited for a person whatever the agent's ``approval_off`` said. M9
        still checks the answer against the run's own pin (package, version and identity digest)
        before it decides anything, so this read widens nothing a run can call. A descriptor
        carries no secret."""
        ...

    @operation(
        callers=frozenset({"orchestrator"}),
        kinds=frozenset({"run"}),
        mutating=False,
        errors=("tool.not_found", "tool.version_not_found"),
        max_body_bytes=DEFAULT_MAX_BODY_BYTES,
        returns_secret=False,
    )
    async def describe_tools(self, request: DescribeToolsRequest) -> DescribedTools:
        """``describe_tool`` for each ref, in one call, for M9's one approval gate and the
        untrusted marking, under the run's own credential: one ``DescribedTool`` per ref, in the
        order asked.

        **Per ref, exactly what ``describe_tool`` answers.** A ref ``describe_tool`` would refuse
        is answered with that refusal's code in its own entry (``tool.not_found``,
        ``tool.version_not_found``, or whatever else refused it), and the other refs are still
        answered; a refusal is never turned into a descriptor, and one ref's refusal never
        refuses the list. The two codes above are answered per entry, not raised for the list.
        A failure that is not a refusal of one ref fails the whole call, and M9 then reads every
        pin as unknown, as it reads a refused ``describe_tool``. Nothing is cached: each call
        reads the catalogue as it stands, as ``describe_tool`` does."""
        ...

    @operation(
        callers=frozenset({"orchestrator"}),
        kinds=frozenset({"run"}),
        mutating=False,
        errors=(
            "api_catalogue.not_found",
            "pending_action.changed_since_approval",
            "auth.forbidden",
        ),
        max_body_bytes=DEFAULT_MAX_BODY_BYTES,
        returns_secret=False,
    )
    async def catalogue_approval_view(
        self, request: CatalogueApprovalViewRequest
    ) -> CatalogueImportView:
        """``ApiCatalogue.approval_view`` for M9's ``createPendingAction`` of an
        ``assistant_change`` on target kind ``api_catalogue_entry`` (OpenAgenticFramework#598,
        M09 item 1; R26), under the creating run's credential: the content hash the confirmed
        import must recompute, the card's text, and whether the first build's waiver may answer
        it. A stale ``revision`` is ``pending_action.changed_since_approval``, never rendered; a
        confirmed target that is not this entry is ``auth.forbidden``. Not mutating: it reads the
        entry, its workspace setting and the named connection's name, and carries no secret."""
        ...

    @operation(
        callers=frozenset({"runner"}),
        kinds=frozenset({"run"}),
        mutating=True,
        errors=("connection.not_found",),
        max_body_bytes=DEFAULT_MAX_BODY_BYTES,
        returns_secret=False,
    )
    async def report_connection_needs_attention(
        self, request: ReportNeedsAttention
    ) -> NeedsAttentionReported:
        """``Connections.report_needs_attention`` for M10's broker (amended 2026-11-20,
        oaf-runner#5): marks a connection the forwarded run credential's own run is bound to
        (``RunScope``) ``needs_attention`` with reason ``revoked``. Another tenant's connection,
        one the run does not use and an unknown id are all ``connection.not_found``, one answer,
        and nothing is marked. Idempotent on the status: a connection already marked emits no
        second event."""
        ...

    @operation(
        callers=frozenset({"runner"}),
        kinds=frozenset({"run"}),
        mutating=True,
        errors=("connection.not_found", "connection.not_oauth"),
        max_body_bytes=DEFAULT_MAX_BODY_BYTES,
        returns_secret=False,  # an outcome; never a token
    )
    async def request_token_refresh(self, request: RequestTokenRefresh) -> TokenRefreshOutcome:
        """``Connections.request_token_refresh`` for M10's broker (amended 2026-11-20,
        oaf-runner#5), for a connection the run is bound to (the same single
        ``connection.not_found`` as ``report_connection_needs_attention``);
        ``connection.not_oauth`` for a kind that is not OAuth. The provider is asked once per
        connection per run, bounded by ``last_refresh_run``: a later ask of the same run answers
        ``already_asked`` without touching the provider, whichever broker process asks. A
        connection already ``needs_attention`` answers ``failed`` (``needs_attention``) with no
        provider call and no second mark; a refresh the provider refuses marks
        ``refresh_failed``, emits the event and answers ``failed``. Never returns a token."""
        ...

    @operation(
        callers=frozenset({"runner", "orchestrator"}),
        kinds=frozenset({"run"}),
        mutating=False,
        errors=("platform.internal",),
        max_body_bytes=DEFAULT_MAX_BODY_BYTES,
        returns_secret=False,
    )
    async def get_release_generation(self, request: GetReleaseGeneration) -> ReleaseGeneration:
        """``ReleaseGenerations.get_release_generation`` (amended 2026-12-09,
        OpenAgenticFramework#33 and #34): a stored generation by id, which M9 reads for a run's
        recorded generation at a claim after the first and M10 at ``start_box``. Any stored
        generation is answered: it is installation data and holds no secret.
        ``platform.internal`` when it is not stored."""
        ...

    @operation(
        callers=frozenset({"orchestrator"}),
        kinds=frozenset({"run", "session", "api_key", "delegation", "job"}),
        mutating=False,
        errors=("release.no_current_generation",),
        max_body_bytes=DEFAULT_MAX_BODY_BYTES,
        returns_secret=False,
    )
    async def current_release_generation(
        self, request: CurrentReleaseGenerationQuery
    ) -> ReleaseGeneration:
        """``ReleaseGenerations.current_release_generation`` (amended 2026-12-09,
        OpenAgenticFramework#33 and #34), for M9 at a run's first claim and at ``start_run``.
        The kinds are ``start_run``'s: a trigger starts a run as ``job`` and a delegated start
        arrives as ``delegation``. ``release.no_current_generation`` (404) when none is recorded."""
        ...


# ---------------------------------------------------------------- the API catalogue
#
# M05's API catalogue and tool search (contract M05 *Amendments (2026-11-27,
# OpenAgenticFramework#598)*, part B): the types ``oaf-api`` serves, the fake implements and M09
# and M15 read, and the functions every one of them must compute the same way.
#
# **Kept in one place on purpose.** Three values are compared across processes: the search's
# word rule (``query_words``, ``search_score``; M05 B7), the content hash an assistant's import
# approval is bound to (``catalogue_import_hash``; B3, R26) and whether that import may be answered
# by a build conversation's first-build waiver (``first_build_eligible``; M09 item 3). A second
# encoder of any of them is a way for the approval a person saw and the import that runs to differ,
# so each is one function here.
#
# **Settings revisions start at 1.** M09's ``ConfirmedCall.revision`` is at least 1, so a
# workspace with no settings row for an entry answers ``settings_revision = 1``; every change of
# ``enabled`` adds one.

#: ``assistant_change.confirms`` for an assistant's catalogue import (M09 item 1), defined in M09.
CATALOGUE_TARGET_KIND = M09_CATALOGUE_TARGET_KIND
IMPORT_OPERATION_ID = CATALOGUE_IMPORT_OPERATION_ID
#: An operation key as ``oaf-api``'s import names it: ``operationId``, or ``"<METHOD> <path>"``.
_OPERATION_KEY = r"^\S(?:.{0,298}\S)?$"


class CatalogueOperation(BaseModel):
    """One curated operation of a catalogue entry."""

    model_config = _MODEL

    key: str = Field(pattern=_OPERATION_KEY)
    method: Literal["GET", "HEAD", "POST", "PUT", "PATCH", "DELETE"]
    path: str = Field(min_length=1, pattern=r"^/")
    summary: str = ""
    effect: ToolEffect
    needs_connection: bool = False


class ApiCatalogueImportRef(BaseModel):
    """One of the workspace's imports of an entry, as the caller sees it."""

    model_config = _MODEL

    openapi_import_id: str = Field(min_length=1)
    connection_id: str | None = None
    #: The caller may use this import's connection (always true for the public import).
    usable: bool
    operations: tuple[str, ...] = ()


class ApiCatalogueEntry(BaseModel):
    """A row of ``listApiCatalogue``."""

    model_config = _MODEL

    slug: str = Field(pattern=SLUG_PATTERN)
    title: str = Field(min_length=1)
    description: str = ""
    server_host: str = Field(max_length=253, pattern=HOST_PATTERN)
    keywords: tuple[str, ...] = ()
    enabled: bool
    #: What ``apis.request_add`` sends as the confirmed revision (1 with no settings row).
    settings_revision: int = Field(ge=1)
    document_digest: str = Field(pattern=DIGEST_PATTERN)
    imports: tuple[ApiCatalogueImportRef, ...] = ()
    #: Keys with ``needs_connection`` false that are not in the workspace's public import.
    addable_public: tuple[str, ...] = ()
    #: Keys in no import whose connection the caller may use.
    addable_with_connection: tuple[str, ...] = ()


class ApiCatalogueEntryDetail(ApiCatalogueEntry):
    """``getApiCatalogueEntry``: the entry, its operations and the connection kinds it accepts."""

    operations: tuple[CatalogueOperation, ...]
    connection_kinds: tuple[str, ...] = ()

    @model_validator(mode="after")
    def _one_tool_id_per_operation(self) -> Self:
        """Every operation of an entry imports as a tool id of its own (``imported_tool_id``):
        two keys that are one id once written as a segment (``repos/get`` and ``repos-get``, or
        two keys alike in their first 64 characters) are a defect of the entry, refused here, so
        no import can register one operation's descriptor under another's id."""
        seen: dict[str, str] = {}
        for op in self.operations:
            segment = imported_tool_id("", op.key)
            if segment in seen:
                raise ValueError(
                    f"operations {seen[segment]!r} and {op.key!r} import as one tool id"
                )
            seen[segment] = op.key
        return self


class ApiCatalogueSettingsIn(BaseModel):
    model_config = _MODEL

    enabled: bool


def catalogue_import_hash(
    *,
    slug: str,
    document_digest: str,
    operations: Iterable[str],
    connection_id: str | None,
    for_target_id: str | None,
) -> str:
    """The content hash of one catalogue import request (M05 B3): SHA-256, lowercase hex, of the
    canonical JSON of the five values, operations sorted and de-duplicated. The confirmed call
    recomputes it from its own request, so a different target, connection, operation set or
    shipped document is ``pending_action.changed_since_approval``."""
    body = {
        "slug": slug,
        "document_digest": document_digest,
        "operations": sorted(set(operations)),
        "connection_id": connection_id,
        "for_target_id": for_target_id,
    }
    canonical = json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(canonical.encode()).hexdigest()


#: The longest id segment of an imported tool (``imported_tool_id``).
IMPORTED_TOOL_SEGMENT_MAX = 64
_NOT_SEGMENT = re.compile(r"[^a-z0-9_]")


def imported_tool_id(import_id: str, key: str) -> str:
    """The tool id of one imported operation: ``<import id>.<segment>`` (M05 B1, B3;
    oaf-api#66). The segment is ``key`` lower-cased, every character outside ``[a-z0-9_]`` written
    ``_``, prefixed ``t_`` when it does not start with a letter, and cut to 64 characters. So
    ``repos/list-for-org`` imported as ``opi_…`` is ``opi_….repos_list_for_org``: a tool id never
    holds a ``/`` (it is one segment of ``GET /v1/tools/{tool_id}``) and the segment is a valid
    model tool name."""
    segment = _NOT_SEGMENT.sub("_", key.lower())
    if not segment[:1].isalpha():
        segment = "t_" + segment
    return f"{import_id}.{segment[:IMPORTED_TOOL_SEGMENT_MAX]}"


def first_build_eligible(
    entry: ApiCatalogueEntryDetail, operations: Iterable[str], connection_id: str | None
) -> bool:
    """True exactly when the entry is enabled, no connection is named, and every chosen operation
    is a known ``read`` that needs no connection (M05 B3, M09 item 3)."""
    if not entry.enabled or connection_id is not None:
        return False
    by_key = {op.key: op for op in entry.operations}
    chosen = list(operations)
    if not chosen:
        return False
    for key in chosen:
        op = by_key.get(key)
        if op is None or op.effect != "read" or op.needs_connection:
            return False
    return True


_SPLIT = re.compile(r"[^0-9a-z]+")


def _fold(word: str) -> str:
    """A trailing ``s`` dropped from a word of four or more characters."""
    return word[:-1] if len(word) >= 4 and word.endswith("s") else word


def query_words(q: str | None) -> tuple[str, ...]:
    """The search's words (M05 B7): lowercased, split on anything not a letter or digit, words of
    one character dropped, plurals folded; each once, in order."""
    if not q:
        return ()
    seen: dict[str, None] = {}
    for raw in _SPLIT.split(q.lower()):
        if len(raw) > 1:
            seen.setdefault(_fold(raw), None)
    return tuple(seen)


def search_score(words: Sequence[str], texts: Iterable[str], keywords: Iterable[str] = ()) -> int:
    """How many distinct ``words`` are found in ``texts`` (substring of the folded text) or among
    ``keywords`` (folded). A query with no words matches everything with score 0; a query with
    words and a score of 0 does not match."""
    if not words:
        return 0
    haystack = " ".join(_fold(w) for t in texts for w in _SPLIT.split(t.lower()) if w)
    folded_keywords = {_fold(k.lower()) for k in keywords}
    return sum(1 for w in words if w in folded_keywords or w in haystack)


class ApiCatalogue(Protocol):
    """M05 section 3 *API catalogue* (OpenAgenticFramework#598, part B), served by ``oaf-api``."""

    async def list_entries(
        self, ctx: TenantContext, q: str | None, params: PageParams
    ) -> Page[ApiCatalogueEntry]:
        """``listApiCatalogue``. An entry the workspace turned off is listed only to an admin;
        with ``q`` an entry matches by the same word rule as ``find_tools``."""
        ...

    async def get_entry(self, ctx: TenantContext, slug: str) -> ApiCatalogueEntryDetail:
        """``getApiCatalogueEntry``; ``api_catalogue.not_found``."""
        ...

    async def import_entry(self, ctx: TenantContext, slug: str, body: CatalogueImportIn) -> str:
        """``importApiFromCatalogue``: the workspace's one import of this entry for this
        connection (or none), created or extended; its ``opi_…`` id."""
        ...

    async def update_settings(
        self, ctx: TenantContext, slug: str, body: ApiCatalogueSettingsIn
    ) -> ApiCatalogueEntry:
        """``updateApiCatalogueEntrySettings``: admin, session only."""
        ...

    async def approval_view(
        self, ctx: TenantContext, slug: str, revision: int, body: CatalogueImportIn
    ) -> CatalogueImportView:
        """For M09's ``assistant_change`` on target kind ``api_catalogue_entry`` (R26); refuses
        (``pending_action.changed_since_approval``) unless ``revision`` is the entry's current
        settings revision."""
        ...
