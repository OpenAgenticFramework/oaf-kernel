# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""``FakeTools`` and ``FakeToolRunner``: M05 section 6 (slice 2, oaf-kernel#124; phase 3,
oaf-kernel#26).

``FakeTools`` implements ``ToolCatalogue``, ``Connections`` and ``TrustPolicy`` in memory, per
``TenantContext.tenant_id``, plus the platform-side operations ``M05ToolsSuite`` drives:
installing a signed extension package (through the **real** ``safe_extract`` and the one verifier,
so the fake refuses exactly what the kernel refuses), the operator's trust changes, MCP
registration and refresh behind a fake egress proxy that refuses R18's addresses with the same
error as an unreachable one, connections with ``enters_box`` and ``secret_hosts`` rules, the OAuth
start, callback and refresh, and the due-refresh scan. ``FakeToolRunner`` implements
``ToolRunner`` from scripts.

**Seeded with** the slices' six built-in tools (``SLICE_BUILTIN_TOOLS``, S10-2 and S30-5) and
section 6's two (``SECTION_6_TOOLS``: ``http.get`` and ``email.send``). The schemas are the fake's
planted ones; the shipped catalogue in ``oaf-api`` and the tools in ``oaf-box`` own the real ones.

**Assignments** (OpenAgenticFramework#671) fail closed: a restricted connection is refused
(``connection.not_assigned``) until an assignment is planted or made, a run with no planted
``version_ref`` executes no agent or workflow and is refused, and a target nobody planted does not
exist. ``assignments_release`` is M05's rollout (amendment item 9): 1, the default, enforces and
registers no write; 2 creates the two kinds restricted and registers the writes.

Connections hold a ``sec_fake…`` handle, never a value: the value goes to ``FakeSecretStore``,
which stands where M3 stands. ``approval_required`` is the real kernel function. The trust policy
starts as section 6 says: one test root (``oaf_kernel.testing.m05_packages.TEST_ROOT``, which is
also the fake's own root) and the platform publisher.
"""

import hashlib
import ipaddress
import re
import secrets
import tempfile
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any, Literal, Protocol
from urllib.parse import urlsplit

from jsonschema import Draft202012Validator
from pydantic import SecretStr

from oaf_kernel.approval import approval_required
from oaf_kernel.audit import AuditEntry
from oaf_kernel.context import Actor, CredentialKind, TenantContext
from oaf_kernel.contracts.m01_identity import RunScope
from oaf_kernel.contracts.m05_tools import (
    CATALOGUE_TARGET_KIND,
    CONNECTION_ASSIGNED_EVENT,
    CONNECTION_UNASSIGNED_EVENT,
    ERROR_CODES,
    GENERAL_TOOLS,
    GITHUB_TOKEN,
    IMPORT_OPERATION_ID,
    MAX_ASSIGN_TO,
    OUTCOME_UNKNOWN,
    PLATFORM_PUBLISHER,
    PULL_NUMBER_MAX,
    RESTRICTED_CONNECTION_KINDS,
    REVIEW_BODY_MAX_CHARS,
    REVIEW_MARKER_OPENING,
    REVIEW_VERDICTS,
    TRUNCATED_REASONS,
    UNTRUSTED_RESULT_TOOLS,
    AllowedRequest,
    ApiCatalogueEntry,
    ApiCatalogueEntryDetail,
    ApiCatalogueImportRef,
    ApiCatalogueSettingsIn,
    ApprovedPublisher,
    AssignmentTarget,
    CatalogueApprovalViewRequest,
    CatalogueImportIn,
    CatalogueImportView,
    CatalogueOperation,
    CertifiedPackageMount,
    ConnectionAssignment,
    ConnectionInfo,
    ConnectionKind,
    DescribedTool,
    DescribedTools,
    DescribeToolsRequest,
    GetConnection,
    HttpCall,
    HttpParameter,
    McpServerRoute,
    McpServerRouteRequest,
    MintSpec,
    NeedsAttentionReported,
    NewerTool,
    PackageMount,
    PackageMounts,
    PackageMountsRequest,
    PinnedTool,
    ReconcileOutcome,
    ReportNeedsAttention,
    RequestTokenRefresh,
    RouteSpec,
    RouteTemplate,
    TokenRefreshOutcome,
    ToolCall,
    ToolDescriptor,
    ToolError,
    ToolList,
    ToolQuery,
    ToolRef,
    ToolResult,
    ToolSummary,
    TrustPolicyQuery,
    TrustRoot,
    catalogue_import_hash,
    check_repository,
    first_build_eligible,
    imported_tool_id,
    mcp_server_of_tool,
    query_words,
    route_specs_for,
    run_target,
    search_score,
)
from oaf_kernel.contracts.m09_orchestrator import RunPins
from oaf_kernel.db import current_tenant_context
from oaf_kernel.errors import ApiError
from oaf_kernel.fakes.clock import FakeClock
from oaf_kernel.ids import new_id
from oaf_kernel.packages.extract import safe_extract
from oaf_kernel.packages.manifest import (
    ExtensionManifest,
    check_platform_version,
    tool_descriptors,
)
from oaf_kernel.packages.verify import verify_package
from oaf_kernel.pagination import Page, PageParams, decode_cursor, encode_cursor
from oaf_kernel.testing.m05_packages import TEST_ROOT, TestKey, certificate, revocation_list

__all__ = [
    "OAUTH_FLOW_TTL",
    "RAISING_TOOL",
    "REFRESH_WINDOW",
    "SECTION_6_TOOLS",
    "SLICE_BUILTIN_TOOLS",
    "FakeProxyFetch",
    "FakeSecretStore",
    "FakeToolRunner",
    "FakeTools",
    "FakeToolsInternal",
    "GMAIL_ROUTES",
    "RunPinsReader",
]

STATUS: dict[str, int] = {
    **ERROR_CODES,
    "auth.forbidden": 403,
    "auth.credential_kind_not_accepted": 403,
    # M09's codes, which the catalogue import answers for its approval (M05 B3).
    "pending_action.not_approved": 409,
    "pending_action.already_used": 409,
    "pending_action.changed_since_approval": 409,
    "platform.unavailable": 503,
    "request.not_found": 404,
    "request.validation": 400,
}


def _error(code: str, **details: object) -> ApiError:
    return ApiError(code, status=STATUS[code], details=dict(details))


def _envelope_handle(raw: bytes) -> str:
    """A signature's or certificate's M18 handle: ``sha256:`` and the hex of its bytes."""
    return "sha256:" + hashlib.sha256(raw).hexdigest()


def _object(properties: dict[str, Any], required: tuple[str, ...]) -> dict[str, Any]:
    return {
        "type": "object",
        "properties": properties,
        "required": list(required),
        "additionalProperties": False,
    }


_STR = {"type": "string", "minLength": 1}
# S30-5: a pull request number, 1 to ``PULL_NUMBER_MAX``; a boolean is not an integer here either.
_NUMBER = {"type": "integer", "minimum": 1, "maximum": PULL_NUMBER_MAX}
_VERDICT = {"enum": list(REVIEW_VERDICTS)}

SLICE_BUILTIN_TOOLS: tuple[ToolDescriptor, ...] = (
    ToolDescriptor(
        tool_id="files.list",
        name="List files",
        description="Lists paths under the checkout.",
        schema_version=1,
        input_schema=_object({"path": _STR}, ()),
        output_schema=_object({"paths": {"type": "array", "items": _STR}}, ("paths",)),
        effect="read",
        source="builtin",
    ),
    ToolDescriptor(
        tool_id="files.read",
        name="Read a file",
        description="Reads one file under the checkout.",
        schema_version=1,
        input_schema=_object({"path": _STR}, ("path",)),
        output_schema=_object({"content": {"type": "string"}}, ("content",)),
        effect="read",
        source="builtin",
    ),
    ToolDescriptor(
        tool_id="files.write",
        name="Write a file",
        description="Writes one file under the checkout; never under .git/.",
        schema_version=1,
        input_schema=_object({"path": _STR, "content": {"type": "string"}}, ("path", "content")),
        output_schema=_object({"path": _STR, "bytes": {"type": "integer"}}, ("path", "bytes")),
        effect="read",  # workspace only, no outside effect (S10-2)
        source="builtin",
    ),
    ToolDescriptor(
        tool_id="git.open_pull_request",
        name="Open a pull request",
        description="Commits, pushes the run's branch and opens a pull request, in one call.",
        schema_version=1,
        input_schema=_object({"title": _STR, "body": {"type": "string"}}, ("title",)),
        output_schema=_object({"number": {"type": "integer"}, "url": _STR}, ("number", "url")),
        effect="write_act",
        connection_kind="github_token",
        source="builtin",
    ),
    # Slices 3 and 4 (S30-5): the reviewer's two tools, with the contract's inputs and outputs.
    ToolDescriptor(
        tool_id="github.get_pull_request_files",
        name="Read a pull request's files",
        description="Lists the files a pull request changes, with their patches, capped.",
        schema_version=1,
        input_schema=_object({"number": _NUMBER}, ("number",)),
        output_schema=_object(
            {
                "files": {
                    "type": "array",
                    "items": _object(
                        {
                            "filename": _STR,
                            "status": _STR,
                            "additions": {"type": "integer", "minimum": 0},
                            "deletions": {"type": "integer", "minimum": 0},
                            "patch": {"type": ["string", "null"]},
                            "patch_missing": {"type": "boolean"},
                        },
                        ("filename", "status", "additions", "deletions", "patch", "patch_missing"),
                    ),
                },
                "truncated": {"type": "boolean"},
                "truncated_reasons": {
                    "type": "array",
                    "items": {"enum": list(TRUNCATED_REASONS)},
                    "uniqueItems": True,
                },
            },
            ("files", "truncated", "truncated_reasons"),
        ),
        effect="read",
        connection_kind="github_token",
        source="builtin",
    ),
    ToolDescriptor(
        tool_id="github.post_pull_request_review",
        name="Review a pull request",
        description=(
            "Posts one comment review whose first line is the verdict; finds its own review on a "
            "retry instead of posting twice."
        ),
        schema_version=1,
        input_schema=_object(
            {
                "number": _NUMBER,
                "verdict": _VERDICT,
                "body": {
                    "type": "string",
                    "minLength": 1,
                    "maxLength": REVIEW_BODY_MAX_CHARS,
                    # An unanchored pattern: no marker opening anywhere in the body.
                    "not": {"pattern": re.escape(REVIEW_MARKER_OPENING)},
                },
            },
            ("number", "verdict", "body"),
        ),
        output_schema=_object(
            {"review_id": {"type": "integer"}, "verdict": _VERDICT, "html_url": _STR},
            ("review_id", "verdict", "html_url"),
        ),
        effect="write_act",
        connection_kind="github_token",
        source="builtin",
    ),
)

#: The tool ``FakeToolRunner`` seeds to raise inside, for the "a tool that raises" case.
RAISING_TOOL = "fake.raises_inside"
_RAISED_TEXT = "planted failure inside the tool: /w/repo/secret-path"


#: Section 6's two seeded tools: ``http.get`` (``read``, no connection) and ``email.send``
#: (``write_act``, connection kind ``smtp``, accepts an idempotency key, reconcile operation
#: ``email.find_sent``), each at schema version 1.
SECTION_6_TOOLS: tuple[ToolDescriptor, ...] = (
    ToolDescriptor(
        tool_id="http.get",
        name="HTTP GET",
        description="Fetches one URL.",
        schema_version=1,
        input_schema=_object({"url": _STR}, ("url",)),
        output_schema=_object({"status": {"type": "integer"}, "body": {"type": "string"}}, ()),
        effect="read",
        source="builtin",
    ),
    ToolDescriptor(
        tool_id="email.send",
        name="Send an email",
        description="Sends one email.",
        schema_version=1,
        input_schema=_object({"to": _STR, "subject": _STR, "body": {"type": "string"}}, ("to",)),
        output_schema=_object({"message_id": _STR}, ("message_id",)),
        effect="write_act",
        connection_kind="smtp",
        accepts_idempotency_key=True,
        reconcile_operation="email.find_sent",
        source="builtin",
    ),
)

#: The fake's kinds beside ``github_token``, by what the tests need of them: ``http_api_key`` is the
#: other kind that can be restricted (OpenAgenticFramework#671); ``imap_smtp`` may
#: enter the box (P3S-4) and has no route; ``gmail`` is OAuth, brokered and mintable;
#: ``http_bearer`` is one of ``M05.HTTP_CONNECTION_KINDS``, the kinds a platform path tool
#: (``http.get``, ``http.request``) fits, and is brokered, so it **cannot** enter the box.
_EXTRA_KINDS: dict[str, dict[str, Any]] = {
    "http_api_key": {
        "auth": "api_key",
        "can_enter_box": False,
        "mintable": False,
        "hosts": ("api.example.test",),
    },
    "http_bearer": {
        "auth": "api_key",
        "can_enter_box": False,
        "mintable": False,
        "hosts": ("api.example.test",),
    },
    "imap_smtp": {
        "auth": "basic",
        "can_enter_box": True,
        "mintable": False,
        "hosts": ("imap.example.test", "smtp.example.test"),
    },
    "gmail": {
        "auth": "oauth",
        "can_enter_box": False,
        "mintable": True,
        "hosts": ("gmail.googleapis.com", "oauth2.googleapis.com"),
    },
}
#: ``gmail``'s one broker route in the fake (amended 2026-11-20, oaf-runner#5): an OAuth,
#: brokered kind, so its route spec carries ``auth`` ``oauth``. Test data, not a catalogue row: the
#: shipped kinds are ``oaf-api``'s. ``add_connection`` keeps reading ``_EXTRA_KINDS`` for the kind.
GMAIL_ROUTES = ConnectionKind(
    kind="gmail",
    auth_method="oauth",
    secret_kind="oauth_token",
    secret_fields=("access_token",),
    secret_hosts=("gmail.googleapis.com", "oauth2.googleapis.com"),
    delivery="brokered",
    mintable=True,
    can_enter_box=False,
    route_templates=(
        RouteTemplate(
            name="gmail_api",
            base_url="https://gmail.googleapis.com",
            inject_header="Authorization",
            inject_scheme="Bearer",
            allowed=(
                AllowedRequest(
                    method="GET",
                    path="/gmail/v1/users/me/messages",
                    query_keys=frozenset({"q", "maxResults", "pageToken"}),
                ),
                AllowedRequest(method="POST", path="/gmail/v1/users/me/messages/send"),
            ),
        ),
    ),
)


def _http_kind(kind: str, inject_header: str, inject_scheme: str | None) -> ConnectionKind:
    """One HTTP kind's one broker route in the fake. Test data, as ``GMAIL_ROUTES``: in ``oaf-api``
    the base URL and the literal entries are the connection's own settings and ``limits``."""
    return ConnectionKind(
        kind=kind,
        auth_method="api_key",
        secret_kind="api_key",
        secret_fields=("api_key",),
        secret_hosts=("api.example.test",),
        delivery="brokered",
        mintable=False,
        can_enter_box=False,
        route_templates=(
            RouteTemplate(
                name="http",
                base_url="https://api.example.test",
                inject_header=inject_header,
                inject_scheme=inject_scheme,
                allowed=(AllowedRequest(method="GET", path="/v1/items"),),
            ),
        ),
    )


#: The two kinds that can be restricted (OpenAgenticFramework#671), with a route each.
_HTTP_KINDS: dict[str, ConnectionKind] = {
    "http_api_key": _http_kind("http_api_key", "X-API-Key", None),
    "http_bearer": _http_kind("http_bearer", "Authorization", "Bearer"),
}
_ROUTED_EXTRA_KINDS: dict[str, ConnectionKind] = {"gmail": GMAIL_ROUTES, **_HTTP_KINDS}
#: What the provider answers to a refresh the broker asks for (``script_refresh_outcome``).
RefreshScript = Literal["refreshed", "failed"]

#: The fake's OAuth flow lifetime and its bound job credential's (R28: at most 10 minutes).
OAUTH_FLOW_TTL = timedelta(minutes=10)
#: An OAuth access token expiring within this is due for refresh (R6).
REFRESH_WINDOW = timedelta(minutes=10)
_TOKEN_URL = "https://oauth2.googleapis.com/token"
#: An address the fake's proxy refuses as R18 does: these names resolve inside the platform.
_INTERNAL_SUFFIXES = (".internal", ".local", ".localhost")
_UNREACHABLE_MESSAGE = "The MCP server could not be reached."
_ROLE_RANK = {"viewer": 0, "operator": 1, "builder": 2, "admin": 3, "owner": 4}


@dataclass
class _Connection:
    info: ConnectionInfo
    creator: str
    usable: dict[str, bool] = field(default_factory=dict)
    #: Who else holds ``connection.read`` on it (a share), besides its creator and the admins.
    readers: set[str] = field(default_factory=set)
    token_expires_at: datetime | None = None
    #: The run that last asked for an on-use refresh (amended 2026-11-20, oaf-runner#5): how
    #: "one refresh per connection per run" survives a new broker process.
    last_refresh_run: str | None = None
    refresh_script: RefreshScript = "refreshed"


@dataclass
class _Assignment:
    """One ``connection_assignments`` row (OpenAgenticFramework#671): ``id`` is new at every
    insert, so a pair removed and assigned again is two instances."""

    id: str
    assigned_by: str
    assigned_at: datetime
    first_used_run: str | None = None
    first_used_at: datetime | None = None


@dataclass
class _CatalogueImport:
    """The workspace's one import of a catalogue entry for one connection (or none)."""

    import_id: str
    connection_id: str | None
    operations: set[str]
    document_digest: str


@dataclass
class _ScriptedAction:
    """An ``assistant_change`` as M09 holds it, for the catalogue import's approval (the fake
    stands in for ``M09.consume_approved_action`` and ``get_pending_action``)."""

    run_actor: str
    slug: str
    revision: int
    content_hash: str
    approved: bool = True
    used: bool = False


@dataclass
class _Claim:
    """``catalogue_import_claims`` (M05 B3)."""

    content_hash: str
    run_actor: str
    settings_revision: int
    document_digest: str
    state: Literal["claimed", "done"] = "claimed"
    import_id: str | None = None


@dataclass
class _Flow:
    tenant: str
    connection_id: str
    expires_at: datetime
    client_secret_id: str
    consumed: bool = False


@dataclass
class _BoundCredential:
    tenant: str
    client_secret_id: str
    connection_secret_id: str
    expires_at: datetime
    revoked: bool = False


@dataclass
class _McpServer:
    tenant: str
    server_id: str
    url: str
    connection_id: str | None
    read_tools: frozenset[str]
    tools: dict[str, dict[str, Any]] = field(default_factory=dict)  # name -> tools/list entry
    versions: dict[str, int] = field(default_factory=dict)  # name -> current schema version


@dataclass(frozen=True)
class FakeProxyFetch:
    """One request through the fake ``M10.proxy_fetch``."""

    url: str
    method: str
    mode: str
    through_proxy: bool = True
    tenant_credential: bool = False


class FakeSecretStore:
    """Stands in for M3 where ``FakeTools`` stores a secret: handles out, values kept here and
    never on a connection row. ``value`` is for tests, the way M3's own fake reads back."""

    def __init__(self) -> None:
        self._values: dict[str, str] = {}

    def create(self, value: str) -> str:
        secret_id = "sec_fake" + new_id("sec")[4:]
        self._values[secret_id] = value
        return secret_id

    def replace(self, secret_id: str, value: str) -> None:
        if secret_id not in self._values:
            raise KeyError(secret_id)
        self._values[secret_id] = value

    def value(self, secret_id: str) -> str | None:
        return self._values.get(secret_id)


class RecordedScopes(Protocol):
    """M01's recorded run scopes (``FakeIdentity.recorded_scope``)."""

    def recorded_scope(self, tenant_id: str, run_id: str) -> RunScope | None: ...


class FakeTools:
    """``ToolCatalogue``, ``Connections`` and ``TrustPolicy`` in memory, per tenant, with the
    platform-side operations the suite drives (install, MCP registration, OAuth, the trust
    policy's operator changes). ``approval_required`` is the real kernel function."""

    _CONNECTION_READ_KINDS: frozenset[CredentialKind] = frozenset(
        {"session", "api_key", "delegation", "run", "job"}
    )
    _PUBLISH_KINDS: frozenset[CredentialKind] = frozenset({"session", "api_key", "delegation"})
    _CATALOGUE_KINDS: frozenset[CredentialKind] = frozenset({"session", "api_key", "run"})

    #: Section 6: the real kernel function, not faked.
    approval_required = staticmethod(approval_required)

    def __init__(
        self,
        tools: Iterable[ToolDescriptor] = (*SLICE_BUILTIN_TOOLS, *SECTION_6_TOOLS),
        kinds: Iterable[ConnectionKind] = (GITHUB_TOKEN,),
        *,
        clock: FakeClock | None = None,
        platform_version: str = "99.0.0",
        assignments_release: Literal[1, 2] = 1,
        identity: "RecordedScopes | None" = None,
    ) -> None:
        # M01, whose recorded scopes then decide what a run executes and binds; nothing planted on
        # this fake stands in for them. Without it, ``plant_run_version`` and ``bind`` do.
        self._identity = identity
        self.clock = clock or FakeClock()
        self.assignments_release = assignments_release
        # OpenAgenticFramework#671. ``connections.assignment_required``, and the rows of
        # ``connection_assignments``: (tenant, connection, target kind, target id).
        self._assignment_required: set[tuple[str, str]] = set()
        self._assignments: dict[tuple[str, str, str, str], _Assignment] = {}
        # ``M01.run_scope(...).version_ref`` of each (tenant, run). A run not planted has none.
        self._run_versions: dict[tuple[str, str], str] = {}
        # The connections a target's draft or live version names, as M06 and M08 answer it.
        self._named: dict[tuple[str, AssignmentTarget], set[str]] = {}
        # What M06 and M08 answer at the API layer: (tenant, kind, id) -> who may (read, edit) it.
        self._targets: dict[tuple[str, str, str], tuple[set[str], set[str]]] = {}
        self.platform_version = platform_version
        # (tenant or None for installation scope, tool_id, schema_version) -> descriptor
        self._tools: dict[tuple[str | None, str, int], ToolDescriptor] = {}
        for descriptor in tools:
            self.add_tool(descriptor)
        self._kinds = {kind.kind: kind for kind in kinds}
        self._connections: dict[tuple[str, str], _Connection] = {}
        self._run_scope: dict[str, set[str]] = {}
        # oaf-kernel#224: job credential hash -> (tenant, watcher trigger, connection) of the poll
        # it was minted for; what ``oaf.current_job_binding()`` answers for a watcher poll.
        self._watcher_polls: dict[str, tuple[str, str, str]] = {}
        # oaf-kernel#192: the tool ids each run's version pins (M06's frozen definition).
        self._run_tools: dict[tuple[str, str], set[str]] = {}  # (tenant, run) -> tool ids
        self._assistant_ops: dict[str, frozenset[str]] = {}
        self._fail_next: dict[str, str] = {}
        self._roles: dict[str, str] = {}
        self._operators: set[str] = set()
        self.vault = FakeSecretStore()
        # Packages, installation scope: (name, version) -> (package id, identity, mount).
        self._packages: dict[tuple[str, str], tuple[str, str, PackageMount]] = {}
        # The trust policy (section 6 ``set_trust``): the test root and the platform publisher.
        self._own_root: TestKey = TEST_ROOT
        self._roots: set[str] = {TEST_ROOT.fingerprint}
        self._approved: set[ApprovedPublisher] = {
            ApprovedPublisher(publisher=PLATFORM_PUBLISHER, root_fingerprint=TEST_ROOT.fingerprint)
        }
        self._revoked: set[str] = set()
        self._revocation_list: str | None = None
        # MCP
        self._mcp_served: dict[str, list[dict[str, Any]]] = {}
        self._mcp_servers: dict[str, _McpServer] = {}
        # OAuth
        self._oauth_apps: dict[tuple[str, str], str] = {}  # (tenant, app id) -> client secret id
        self._flows: dict[str, _Flow] = {}  # sha256(state) -> flow
        self._bound: dict[str, _BoundCredential] = {}  # bound credential's actor id -> scope
        self._refresh_jobs: set[tuple[str, str]] = set()  # (tenant, connection id) pending
        # Records for assertions.
        self.calls: list[tuple[str, tuple[str, ...]]] = []
        self.fetches: list[FakeProxyFetch] = []
        self.audit: list[AuditEntry] = []
        self.events: list[tuple[str | None, str, dict[str, Any]]] = []
        self.refreshed: list[str] = []
        #: Each provider call ``request_token_refresh`` made, by connection id.
        self.provider_refreshes: list[str] = []
        # The API catalogue (OpenAgenticFramework#598, part B).
        self._catalogue: dict[
            str, tuple[ApiCatalogueEntryDetail, bool]
        ] = {}  # slug -> (entry, default)
        self._catalogue_settings: dict[tuple[str, str], tuple[bool, int]] = {}  # (tenant, slug)
        self._catalogue_imports: dict[tuple[str, str, str | None], _CatalogueImport] = {}
        self._imports_allowed: set[tuple[str, str]] = set()  # (tenant, connection id)
        #: Imported tools whose operation left its catalogue entry: kept for pins, never found.
        self._withdrawn: set[tuple[str, str]] = set()  # (tenant, tool id)
        self._actions: dict[str, _ScriptedAction] = {}
        self._claims: dict[tuple[str, str], _Claim] = {}  # (tenant, action id)
        #: Set to make the next import fail after its approval was used (a lost answer).
        self.fail_after_consume = False

    # --- setup -----------------------------------------------------------------------------

    def add_tool(self, descriptor: ToolDescriptor, *, tenant: str | None = None) -> None:
        """Register a tool schema version (installation scope unless ``tenant``); a newer version
        of a known tool is another call."""
        self._tools[(tenant, descriptor.tool_id, descriptor.schema_version)] = descriptor

    add_schema_version = add_tool

    def set_role(self, actor_id: str, role: str) -> None:
        """The tenant role ``authorize`` would find for ``actor_id`` (default: ``builder``)."""
        self._roles[actor_id] = role

    def add_operator(self, actor_id: str) -> None:
        """Make ``actor_id`` the installation operator (P3S-3: installs and trust changes)."""
        self._operators.add(actor_id)

    def set_trust(
        self,
        roots: Iterable[str],
        approved: Iterable[ApprovedPublisher],
        revoked: Iterable[str] = (),
    ) -> None:
        """Section 6: what ``get_trust_policy`` returns. ``revoked`` key ids are put on a list
        signed by the fake's own root (``TEST_ROOT``)."""
        self._roots = set(roots)
        self._approved = set(approved)
        self._revoked = set(revoked)
        self._revocation_list = (
            revocation_list(self._own_root, self._revoked, self.clock.now())
            if self._revoked
            else None
        )

    @property
    def own_root(self) -> TestKey:
        """The fake installation's root key: the kit's test root."""
        return self._own_root

    def add_connection(
        self,
        ctx: TenantContext,
        *,
        name: str,
        repository: str | None = None,
        kind: str = "github_token",
        status: str = "untested",
        secret: str = "planted-secret-value",
        assign_to: Iterable[AssignmentTarget] = (),
    ) -> ConnectionInfo:
        """``createConnection``: the secret goes to ``vault`` and the row keeps its handle.
        ``connection.kind_not_found`` for an unknown kind, ``connection.repository_invalid`` for
        a ``github_token`` repository that is not one ``owner/name``."""
        submitted = tuple(assign_to)
        if submitted:  # decided on the credential kind alone, before anything is read or stored
            self._writes_registered()
            self._admit(ctx, self._ASSIGN_KINDS)
            if len(submitted) > MAX_ASSIGN_TO:  # entries, before a duplicate is seen to be one
                raise _error("request.validation", field="assign_to")
        targets = tuple(dict.fromkeys(submitted))
        known = self._kinds.get(kind)
        extra = _EXTRA_KINDS.get(kind)
        if known is None and extra is None:
            raise _error("connection.kind_not_found")
        restricted = self._created_restricted(kind)
        if targets and not restricted:
            raise _error("connection.not_restricted")
        for target in targets:
            self._assignable(ctx, target)
        if known is not None:
            if repository is None:
                raise _error("connection.repository_invalid")
            check_repository(repository)
            hosts = known.secret_hosts
        else:
            assert extra is not None
            hosts = extra["hosts"]
            repository = None
        if not secret:
            raise _error("connection.secret_required")
        info = ConnectionInfo.model_validate(
            {
                "connection_id": new_id("conn"),
                "name": name,
                "kind": kind,
                "status": status,
                "repository": repository,
                "secret_hosts": hosts,
                "enters_box": False,
                "secret_id": self.vault.create(secret),
            }
        )
        self._connections[(ctx.tenant_id, info.connection_id)] = _Connection(
            info=info, creator=ctx.actor.id
        )
        if restricted:
            self._assignment_required.add((ctx.tenant_id, info.connection_id))
        self._audit(ctx, "tools.connection.created", "connection", info.connection_id)
        self._emit(
            ctx.tenant_id,
            "tools.connection.created",
            {"connection_id": info.connection_id, "kind": kind, "name": name},
        )
        for target in targets:
            self._assign(ctx, info.connection_id, target)
        return info

    def set_usable(self, connection_id: str, user_or_key: str, usable: bool) -> None:
        """Script ``connection.use`` for one user or API key. The creator may use their own
        connection unless this says otherwise; nobody else may unless it says so."""
        self._row_by_id(connection_id).usable[user_or_key] = usable

    def set_test_outcome(self, connection_id: str, ok: bool, reason: str = "") -> None:
        """Script a connection test (section 6): its status becomes ``ok`` or
        ``needs_attention``."""
        row = self._row_by_id(connection_id)
        row.info = row.info.model_copy(update={"status": "ok" if ok else "needs_attention"})

    def script_refresh_outcome(self, connection_id: str, outcome: RefreshScript) -> None:
        """What the provider answers the next on-use refresh of this connection (section 6,
        amended 2026-11-20, oaf-runner#5): ``refreshed`` (the default) stores a new token,
        ``failed`` marks the connection ``refresh_failed``."""
        if outcome not in ("refreshed", "failed"):
            raise ValueError("a provider answers a refresh with refreshed or failed")
        self._row_by_id(connection_id).refresh_script = outcome

    def set_token_expiry(self, connection_id: str, expires_at: datetime) -> None:
        self._row_by_id(connection_id).token_expires_at = expires_at

    def bind(self, run_id: str, connection_ids: Iterable[str]) -> None:
        """The run's ``RunScope.bound_connection_ids`` (M01 ``record_run_scope``)."""
        self._run_scope.setdefault(run_id, set()).update(connection_ids)

    def bind_watcher_poll(self, ctx: TenantContext, trigger_id: str, connection_id: str) -> None:
        """``oaf.mint_bound_job_credential`` for a connector watcher's poll (oaf-kernel#224): the
        ``job`` credential behind ``ctx`` is bound to watcher ``trigger_id``, whose spec names
        ``connection_id``. M5 reads the binding from the credential in scope, never from a
        request; this records what that read would answer."""
        if ctx.credential != "job":
            raise ValueError("only a job credential is bound to a watcher poll")
        self._watcher_polls[ctx.credential_hash.get_secret_value()] = (
            ctx.tenant_id,
            trigger_id,
            connection_id,
        )

    def watcher_poll_binding(self, ctx: TenantContext) -> tuple[str, str] | None:
        """The (watcher trigger id, connection id) the job credential behind ``ctx`` is bound to,
        if any; None for any other credential, and for a binding of another tenant."""
        if ctx.credential != "job":
            return None
        bound = self._watcher_polls.get(ctx.credential_hash.get_secret_value())
        if bound is None or bound[0] != ctx.tenant_id:
            return None
        return bound[1], bound[2]

    async def get_watcher_connection(
        self, ctx: TenantContext, connection_id: str
    ) -> ConnectionInfo:
        """oaf-kernel#224: ``get_connection`` for a watcher poll's ``job`` credential, for the one
        connection its watcher names. The binding is checked before the row is looked up, so
        every other connection, of this tenant or another, unknown or not, is ``auth.forbidden``
        alike."""
        self._enter("get_watcher_connection", (connection_id,))
        self._admit(ctx, frozenset({"job"}))
        bound = self.watcher_poll_binding(ctx)
        if bound is None or bound[1] != connection_id:
            raise _error("auth.forbidden")
        return self._connection(ctx, connection_id).info

    # --- assignments: setup (OpenAgenticFramework#671) ---------------------------------------

    def let_read_connection(self, connection_id: str, actor_id: str) -> None:
        """Share ``connection.read`` with ``actor_id``. Nobody but the creator and an admin holds
        it unless this says so; only the assignment operations ask it on this fake."""
        self._row_by_id(connection_id).readers.add(actor_id)

    def name_connection(self, tenant_id: str, target: AssignmentTarget, connection_id: str) -> None:
        """The target's draft or live version names the connection (M06's or M08's answer)."""
        self._named.setdefault((tenant_id, target), set()).add(connection_id)

    def restrict(self, connection_id: str) -> None:
        """Plant ``assignment_required = true`` on a connection of one of the two kinds, as release
        2 writes it at creation. Nothing in slice 1 changes a connection from one to the other."""
        for (tenant, cid), row in self._connections.items():
            if cid == connection_id:
                if row.info.kind not in RESTRICTED_CONNECTION_KINDS:
                    raise ValueError("only http_api_key and http_bearer are ever restricted")
                self._assignment_required.add((tenant, cid))
                return
        raise KeyError(connection_id)

    def database_admits_a_restricted_row(self) -> bool:
        """Release 1's ``CHECK (NOT assignment_required)``, which release 2 drops."""
        return self.assignments_release >= 2

    def assignment_writes_registered(self) -> bool:
        return self.assignments_release >= 2

    def plant_run_version(self, tenant_id: str, run_id: str, version_ref: str) -> None:
        """``M01.record_run_scope``: the run's ``version_ref``, as M9 records it at start."""
        self._run_versions[(tenant_id, run_id)] = version_ref

    def plant_assignment(
        self, tenant_id: str, connection_id: str, target: AssignmentTarget, by: str = "usr_planted"
    ) -> str:
        """An assignment row; its instance id. A pair already there keeps its instance."""
        key = (tenant_id, connection_id, target.target_kind, target.target_id)
        row = self._assignments.get(key)
        if row is None:
            row = self._assignments[key] = _Assignment(new_id("asg"), by, self.clock.now())
        return row.id

    def remove_assignment(
        self, tenant_id: str, connection_id: str, target: AssignmentTarget
    ) -> None:
        """The row is gone; a pair that is not assigned stays so."""
        self._assignments.pop(
            (tenant_id, connection_id, target.target_kind, target.target_id), None
        )

    def first_use(
        self, tenant_id: str, connection_id: str, target: AssignmentTarget
    ) -> tuple[str, str | None]:
        """The pair's current instance and the run its first use names, for a test to read."""
        row = self._assignments[(tenant_id, connection_id, target.target_kind, target.target_id)]
        return row.id, row.first_used_run

    def add_target(
        self, tenant_id: str, target: AssignmentTarget, *, editors: Iterable[str] = ()
    ) -> None:
        """The agent or workflow exists in M06 or M08, and ``editors`` may edit (and read) it. One
        never added does not exist, so every assignment to it is refused."""
        readers, may_edit = self._targets.setdefault(
            (tenant_id, target.target_kind, target.target_id), (set(), set())
        )
        readers.update(editors)
        may_edit.update(editors)

    def let_read_target(self, tenant_id: str, target: AssignmentTarget, actor_id: str) -> None:
        """``actor_id`` may read the target and not edit it."""
        self._targets[(tenant_id, target.target_kind, target.target_id)][0].add(actor_id)

    def pin_run_tools(self, tenant_id: str, run_id: str, tool_ids: Iterable[str]) -> None:
        """The tool ids the run's version pins (its frozen definition's ``tools``). Keyed by
        tenant and run: a run id is never a key across tenants."""
        self._run_tools.setdefault((tenant_id, run_id), set()).update(tool_ids)

    def _pinned_servers(self, ctx: TenantContext) -> set[str | None]:
        tools = self._run_tools.get((ctx.tenant_id, ctx.actor.id), set())
        return {mcp_server_of_tool(t) for t in tools}

    def bind_assistant(self, run_id: str, allowed_operations: Iterable[str]) -> None:
        """The meta assistant's run: admitted only for these public operationIds (R12, R20)."""
        self._assistant_ops[run_id] = frozenset(allowed_operations)

    def fail_next(self, operation: str, code: str) -> None:
        """The next call of ``operation`` raises ``code``: a section 5 code, or
        ``auth.forbidden``."""
        if code not in STATUS:
            raise ValueError(f"not an M05 error code: {code!r}")
        self._fail_next[operation] = code

    def serve_mcp(self, url: str, tools: list[dict[str, Any]]) -> None:
        """What the outside MCP server at ``url`` answers to ``tools/list``."""
        self._mcp_served[url] = [dict(t) for t in tools]

    # --- helpers ---------------------------------------------------------------------------

    def _enter(self, operation: str, ids: Iterable[str] = ()) -> None:
        self.calls.append((operation, tuple(ids)))
        if (code := self._fail_next.pop(operation, None)) is not None:
            raise _error(code)

    @staticmethod
    def _admit(ctx: TenantContext, kinds: frozenset[CredentialKind]) -> None:
        if ctx.credential not in kinds:
            raise _error("auth.credential_kind_not_accepted")

    def _assistant(self, ctx: TenantContext, operation_id: str) -> None:
        allowed = self._assistant_ops.get(ctx.actor.id)
        if allowed is not None and operation_id not in allowed:
            raise _error("auth.forbidden")

    def _role_at_least(self, ctx: TenantContext, role: str) -> bool:
        return _ROLE_RANK[self._roles.get(ctx.actor.id, "builder")] >= _ROLE_RANK[role]

    def _operator(self, ctx: TenantContext) -> None:
        if ctx.actor.id not in self._operators:
            raise _error("auth.forbidden")

    def _row_by_id(self, connection_id: str) -> _Connection:
        for (_, cid), row in self._connections.items():
            if cid == connection_id:
                return row
        raise KeyError(connection_id)

    def _connection(self, ctx: TenantContext, connection_id: str) -> _Connection:
        row = self._connections.get((ctx.tenant_id, connection_id))
        if row is None:  # another tenant's id answers the same as an unknown one
            raise _error("connection.not_found")
        return row

    def _in_run_scope(self, ctx: TenantContext, connection_id: str) -> None:
        if connection_id not in self._bound_ids(ctx):
            raise _error("auth.forbidden")

    def _bound_ids(self, ctx: TenantContext) -> Iterable[str]:
        if self._identity is None:
            return self._run_scope.get(ctx.actor.id, set())
        scope = self._identity.recorded_scope(ctx.tenant_id, ctx.actor.id)
        return frozenset() if scope is None else scope.bound_connection_ids

    def _visible(self, tenant: str) -> dict[tuple[str, int], ToolDescriptor]:
        return {
            (tool_id, version): d
            for (scope, tool_id, version), d in self._tools.items()
            if scope is None or scope == tenant
        }

    def _latest(self, tenant: str) -> dict[str, ToolDescriptor]:
        latest: dict[str, ToolDescriptor] = {}
        for (tool_id, version), descriptor in sorted(self._visible(tenant).items()):
            if tool_id not in latest or version > latest[tool_id].schema_version:
                latest[tool_id] = descriptor
        return latest

    def _audit(
        self,
        ctx: TenantContext | None,
        action: str,
        target_kind: str,
        target_id: str,
        *,
        installation: bool = False,
        after: dict[str, Any] | None = None,
    ) -> None:
        actor = ctx.actor if ctx is not None else Actor(kind="system", id="m05")
        self.audit.append(
            AuditEntry(
                scope="installation" if installation else "tenant",
                tenant_id=None if installation or ctx is None else ctx.tenant_id,
                actor=actor,
                source=ctx.source if ctx is not None else "system",
                action=action,
                target_kind=target_kind,
                target_id=target_id,
                before=None,
                after=after,
                at=self.clock.now(),
                request_id=ctx.request_id if ctx is not None else "req_system",
            )
        )

    def _emit(self, tenant: str | None, event_type: str, payload: dict[str, Any]) -> None:
        self.events.append((tenant, event_type, payload))

    def _fetch(self, url: str, *, method: str = "GET", mode: str = "tenant") -> None:
        self.fetches.append(FakeProxyFetch(url=url, method=method, mode=mode))

    # --- ToolCatalogue ---------------------------------------------------------------------

    @staticmethod
    def _summary(d: ToolDescriptor, *, general: bool = False) -> ToolSummary:
        return ToolSummary.model_validate(
            {
                **d.model_dump(
                    include={
                        "tool_id",
                        "name",
                        "description",
                        "schema_version",
                        "effect",
                        "connection_kind",
                        "source",
                    }
                ),
                "general": general,
            }
        )

    async def find_tools(
        self, ctx: TenantContext, query: ToolQuery, params: PageParams
    ) -> ToolList:
        """The word rule of M05 B7 (``query_words``, ``search_score``): any word matches, ordered
        by the words matched, then by tool id; ``with_general`` adds the general web tools that
        did not match, on the first page only."""
        self._enter("find_tools")
        self._admit(ctx, self._CATALOGUE_KINDS)
        self._assistant(ctx, "listTools")
        words = query_words(query.q)
        scored: list[tuple[int, ToolDescriptor]] = []

        def filtered(d: ToolDescriptor) -> bool:
            return (
                (ctx.tenant_id, d.tool_id) not in self._withdrawn
                and (query.source is None or d.source == query.source)
                and (query.effect is None or d.effect == query.effect)
                and (query.connection_kind is None or d.connection_kind == query.connection_kind)
            )

        for d in self._latest(ctx.tenant_id).values():
            if not filtered(d):
                continue
            score = search_score(words, (d.tool_id, d.name, d.description), d.keywords)
            if words and score == 0:
                continue
            scored.append((score, d))
        scored.sort(key=lambda pair: (-pair[0], pair[1].tool_id))
        rows = [d for _, d in scored]
        offset = 0
        if params.cursor is not None:
            offset = int(decode_cursor(params.cursor, ctx).get("o", 0))
        page = rows[offset : offset + params.limit]
        more = offset + params.limit < len(rows)
        general: list[ToolSummary] = []
        if query.with_general and offset == 0:
            matched = {d.tool_id for d in rows}
            latest = self._latest(ctx.tenant_id)
            general = [
                self._summary(latest[t], general=True)
                for t in GENERAL_TOOLS
                if t in latest and t not in matched and filtered(latest[t])
            ]
        cursor = encode_cursor({"o": offset + params.limit}, ctx) if more else None
        return ToolList(items=[self._summary(d) for d in page], next_cursor=cursor, general=general)

    async def describe_tool(self, ctx: TenantContext, ref: ToolRef) -> ToolDescriptor:
        self._enter("describe_tool", (ref.tool_id,))
        self._admit(ctx, self._CATALOGUE_KINDS)
        self._assistant(ctx, "getToolVersion")
        return self._descriptor(ctx.tenant_id, ref)

    def _descriptor(self, tenant: str, ref: ToolRef) -> ToolDescriptor:
        visible = self._visible(tenant)
        descriptor = visible.get((ref.tool_id, ref.schema_version))
        if descriptor is not None:
            return descriptor
        if any(tool_id == ref.tool_id for tool_id, _ in visible):
            raise _error("tool.version_not_found")
        raise _error("tool.not_found")

    @staticmethod
    def _pin(d: ToolDescriptor) -> PinnedTool:
        return PinnedTool(
            tool_id=d.tool_id,
            schema_version=d.schema_version,
            package=d.package,
            package_version=d.package_version,
            identity_digest=d.identity_digest,
        )

    async def pin_tools(self, ctx: TenantContext, refs: list[ToolRef]) -> list[PinnedTool]:
        self._enter("pin_tools", tuple(r.tool_id for r in refs))
        return [self._pin(self._descriptor(ctx.tenant_id, ref)) for ref in refs]

    async def newer_versions(self, ctx: TenantContext, pins: list[PinnedTool]) -> list[NewerTool]:
        self._enter("newer_versions", tuple(p.tool_id for p in pins))
        latest = self._latest(ctx.tenant_id)
        offers: list[NewerTool] = []
        for pin in pins:
            newest = latest.get(pin.tool_id)
            if newest is not None and newest.schema_version > pin.schema_version:
                offers.append(NewerTool(current=pin, newer=self._pin(newest)))
        return offers

    async def package_mounts(
        self, ctx: TenantContext, pins: list[PinnedTool]
    ) -> list[PackageMount]:
        self._enter("package_mounts", tuple(p.tool_id for p in pins))
        self._admit(ctx, frozenset({"run"}))
        mounts: dict[str, PackageMount] = {}
        for pin in pins:
            if pin.package is None or pin.package_version is None:
                continue
            found = self._packages.get((pin.package, pin.package_version))
            if found is None or found[1] != pin.identity_digest:
                raise _error("package.not_found")
            mounts[found[1]] = found[2]
        return list(mounts.values())

    # --- extension packages (installExtensionPackage, ADR 0002 rule 4) ---------------------

    async def install_package(
        self,
        ctx: TenantContext,
        archive: Path,
        signatures: list[bytes],
        certs: list[bytes],
        *,
        scope: str = "installation",
    ) -> str:
        """Install ADR 0002 rule 4's way, **running no package code**: safe extract, the one
        verifier against ``get_trust_policy()``, the platform version, the version-conflict rule,
        then register the manifest's tools. Operator only; ``scope="tenant"`` is
        ``auth.forbidden`` in phase 3 (P3S-3)."""
        self._enter("install_package")
        self._operator(ctx)
        if scope != "installation":
            raise _error("auth.forbidden")
        with tempfile.TemporaryDirectory() as scratch:
            tree = safe_extract(archive, Path(scratch) / "tree")
            verified = verify_package(
                tree, signatures, certs, await self.get_trust_policy(), now=self.clock.now()
            )
        manifest = verified.manifest
        check_platform_version(manifest, self.platform_version)
        existing = self._packages.get((manifest.name, manifest.version))
        if existing is not None:
            if existing[1] != verified.identity:
                raise _error("package.version_conflict")
            return existing[0]
        package_id = new_id("pkg")
        mount = PackageMount(
            package=manifest.name,
            package_version=manifest.version,
            identity_digest=verified.identity,
            # The M18 handles exactly as ``oaf-api`` stores them and M18's
            # ``get_installation_object_for_run`` takes them: the archive by its identity digest,
            # each signature and certificate as an ``extension_signature`` object keyed by
            # ``sha256:`` and the hex of its bytes (oaf-api#466 ruling 6; oaf-box#24 ruling 1).
            archive_object=verified.identity,
            signature_objects=tuple(_envelope_handle(sig) for sig in signatures),
            certificate_objects=tuple(_envelope_handle(cert) for cert in certs),
        )
        self._packages[(manifest.name, manifest.version)] = (package_id, verified.identity, mount)
        for descriptor in self._owned_tools(manifest.publisher, manifest, verified.identity):
            self.add_tool(descriptor)
        self._audit(
            ctx, "tools.package.installed", "extension_package", package_id, installation=True
        )
        self._emit(
            None,
            "tools.package.installed",
            {
                "package_id": package_id,
                "package": manifest.name,
                "version": manifest.version,
                "identity_digest": verified.identity,
                "scope": "installation",
            },
        )
        return package_id

    @staticmethod
    def _same_tool(a: ToolDescriptor, b: ToolDescriptor) -> bool:
        keep = {"package_version", "identity_digest"}
        return a.model_dump(exclude=keep) == b.model_dump(exclude=keep)

    def _owned_tools(
        self, publisher: str, manifest: ExtensionManifest, identity: str
    ) -> list[ToolDescriptor]:
        """The manifest's tools that install may register, checked whole before any is: a tool
        id a built-in holds, or a tool another publisher's package holds, refuses the package
        (``package.manifest_invalid``), and so does a schema version already registered with
        different contents. One registered with the same contents (an unchanged tool in a newer
        package version) is kept as it is, so a pin of it never changes."""
        fresh: list[ToolDescriptor] = []
        for descriptor in tool_descriptors(manifest, identity):
            holders = [
                d
                for (scope, tool_id, _), d in self._tools.items()
                if scope is None and tool_id == descriptor.tool_id
            ]
            for held in holders:
                owner = held.package.split("/", 1)[0] if held.package else None
                if held.source != "extension" or owner != publisher:
                    raise _error("package.manifest_invalid")
            same_version = self._tools.get((None, descriptor.tool_id, descriptor.schema_version))
            if same_version is None:
                fresh.append(descriptor)
            elif not self._same_tool(same_version, descriptor):
                raise _error("package.manifest_invalid")
        return fresh

    # --- the trust policy (R15) ------------------------------------------------------------

    async def get_trust_policy(self) -> TrustRoot:
        self._enter("get_trust_policy")
        return TrustRoot(
            pinned_roots=frozenset(self._roots),
            approved_publishers=frozenset(self._approved),
            revocation_lists=(
                {self._own_root.fingerprint: self._revocation_list} if self._revocation_list else {}
            ),
        )

    async def approve_publisher(
        self, ctx: TenantContext, publisher: str, root_fingerprint: str
    ) -> ApprovedPublisher:
        self._enter("approve_publisher")
        self._operator(ctx)
        if root_fingerprint not in self._roots:
            raise _error("trust.root_not_found")
        approval = ApprovedPublisher(publisher=publisher, root_fingerprint=root_fingerprint)
        self._approved.add(approval)
        self._audit(
            ctx, "tools.trust.publisher_approved", "publisher", publisher, installation=True
        )
        return approval

    async def revoke_key(self, ctx: TenantContext, key_id: str) -> str:
        """``revokePublisherKey``: the new list, signed by the own root."""
        self._enter("revoke_key")
        self._operator(ctx)
        self._revoked.add(key_id)
        self._revocation_list = revocation_list(self._own_root, self._revoked, self.clock.now())
        self._audit(ctx, "tools.trust.key_revoked", "publisher_key", key_id, installation=True)
        return self._revocation_list

    def own_root_certificate(self, publisher: str, key: TestKey, key_id: str) -> bytes:
        return certificate(self._own_root, publisher, key, key_id)

    # --- MCP servers (R18, R29, P3S-5) ------------------------------------------------------

    def _reachable(self, url: str) -> bool:
        """The fake proxy's address check (R18): an IP literal must be public, a name must not be
        platform-internal, and the server must answer."""
        host = (urlsplit(url).hostname or "").lower()
        try:
            address = ipaddress.ip_address(host)
        except ValueError:
            if host.endswith(_INTERNAL_SUFFIXES) or host == "localhost":
                return False
        else:
            if not address.is_global:
                return False
        return url in self._mcp_served

    def _import_tools(self, server: _McpServer, listed: list[dict[str, Any]]) -> None:
        for entry in listed:
            name = entry.get("name")
            schema = entry.get("inputSchema")
            if not isinstance(name, str) or not isinstance(schema, dict):
                raise _error("mcp_server.invalid_tools")
        for entry in listed:
            name = entry["name"]
            if server.tools.get(name) == entry:
                continue
            version = server.versions.get(name, 0) + 1
            server.versions[name] = version
            server.tools[name] = entry
            self.add_tool(
                ToolDescriptor(
                    tool_id=f"{server.server_id}.{name}",
                    name=name,
                    description=str(entry.get("description", "")),
                    schema_version=version,
                    input_schema=entry["inputSchema"],
                    output_schema={"type": "object"},
                    # P3S-5: write_act unless the builder marked it read; annotations ignored.
                    effect="read" if name in server.read_tools else "write_act",
                    hosts=((urlsplit(server.url).hostname or ""),),
                    source="mcp",
                ),
                tenant=server.tenant,
            )

    async def register_mcp_server(
        self,
        ctx: TenantContext,
        url: str,
        *,
        connection_id: str | None = None,
        read_tools: Iterable[str] = (),
    ) -> str:
        """``registerMcpServer``: the ``mcps_…`` id. ``tools/list`` is fetched through the
        fake proxy; a refused address and an unreachable one answer the same error (R18)."""
        self._enter("register_mcp_server")
        if urlsplit(url).scheme != "https":
            raise _error("mcp_server.url_invalid")
        if connection_id is not None:
            row = self._connection(ctx, connection_id)
            if (urlsplit(url).hostname or "") not in row.info.secret_hosts:
                raise _error("connection.host_not_allowed")  # before any fetch (R29)
        if not self._reachable(url):
            raise _error("mcp_server.unreachable")
        self._fetch(url, method="POST")
        server = _McpServer(
            tenant=ctx.tenant_id,
            server_id=new_id("mcps"),
            url=url,
            connection_id=connection_id,
            read_tools=frozenset(read_tools),
        )
        self._import_tools(server, self._mcp_served[url])
        self._mcp_servers[server.server_id] = server
        self._audit(ctx, "tools.mcp_server.registered", "mcp_server", server.server_id)
        self._emit(
            ctx.tenant_id,
            "tools.mcp_server.imported",
            {
                "mcp_server_id": server.server_id,
                "snapshot_id": new_id("snap"),
                "tool_count": len(server.tools),
            },
        )
        return server.server_id

    async def refresh_mcp_server(self, ctx: TenantContext, mcp_server_id: str) -> str:
        """``refreshMcpServer``: a new snapshot's ``snap_…`` id; changed tools get a new schema
        version, pinned versions stay."""
        self._enter("refresh_mcp_server")
        server = self._mcp_servers.get(mcp_server_id)
        if server is None or server.tenant != ctx.tenant_id:
            raise _error("mcp_server.not_found")
        if not self._reachable(server.url):
            raise _error("mcp_server.unreachable")
        self._fetch(server.url, method="POST")
        self._import_tools(server, self._mcp_served[server.url])
        self._audit(ctx, "tools.mcp_server.refreshed", "mcp_server", server.server_id)
        return new_id("snap")

    # --- Connections -----------------------------------------------------------------------

    # --- the API catalogue (OpenAgenticFramework#598, part B) ------------------------------

    def add_catalogue_entry(
        self, entry: ApiCatalogueEntryDetail, *, default_enabled: bool = True
    ) -> None:
        """A shipped catalogue entry (installation scope). Its per-workspace fields
        (``enabled``, ``settings_revision``, imports, addable lists) are computed per caller."""
        self._catalogue[entry.slug] = (entry, default_enabled)

    def reship_catalogue_entry(self, slug: str, entry: ApiCatalogueEntryDetail) -> None:
        """A release that ships the entry again (a new document digest or operation list)."""
        _, default = self._catalogue[slug]
        self._catalogue[slug] = (entry, default)

    def set_catalogue_enabled(self, tenant: str, slug: str, enabled: bool) -> None:
        """What a tenant admin's ``updateApiCatalogueEntrySettings`` stores, without the call."""
        on, revision = self._settings(tenant, slug)
        if on != enabled:
            self._catalogue_settings[(tenant, slug)] = (enabled, revision + 1)

    def script_import_approval(
        self,
        action_id: str,
        run: TenantContext,
        slug: str,
        body: CatalogueImportIn,
        *,
        approved: bool = True,
    ) -> None:
        """An ``assistant_change`` confirming ``importApiFromCatalogue`` for ``body``, created by
        ``run`` at the entry's current settings revision and answered (``approved``) by a person,
        as M09 would hold it after ``approval_view``."""
        entry, _ = self._catalogue[slug]
        _, revision = self._settings(run.tenant_id, slug)
        self._actions[action_id] = _ScriptedAction(
            run_actor=run.actor.id,
            slug=slug,
            revision=revision,
            content_hash=self._import_hash(entry, body),
            approved=approved,
        )

    def _settings(self, tenant: str, slug: str) -> tuple[bool, int]:
        stored = self._catalogue_settings.get((tenant, slug))
        if stored is not None:
            return stored
        return self._catalogue[slug][1], 1

    def _catalogue_entry(self, slug: str) -> ApiCatalogueEntryDetail:
        found = self._catalogue.get(slug)
        if found is None:
            raise _error("api_catalogue.not_found")
        return found[0]

    @staticmethod
    def _import_hash(entry: ApiCatalogueEntryDetail, body: CatalogueImportIn) -> str:
        return catalogue_import_hash(
            slug=entry.slug,
            document_digest=entry.document_digest,
            operations=body.operations,
            connection_id=body.connection_id,
            for_target_id=body.for_target_id,
        )

    def _may_use(self, ctx: TenantContext, connection_id: str) -> bool:
        row = self._connections.get((ctx.tenant_id, connection_id))
        if row is None:
            return False
        return row.usable.get(ctx.actor.id, ctx.actor.id == row.creator)

    def _entry_view(
        self, ctx: TenantContext, entry: ApiCatalogueEntryDetail
    ) -> ApiCatalogueEntryDetail:
        enabled, revision = self._settings(ctx.tenant_id, entry.slug)
        imports = [
            imp
            for (tenant, slug, _), imp in sorted(
                self._catalogue_imports.items(), key=lambda kv: kv[1].import_id
            )
            if tenant == ctx.tenant_id and slug == entry.slug
        ]
        refs = tuple(
            ApiCatalogueImportRef(
                openapi_import_id=imp.import_id,
                connection_id=imp.connection_id,
                usable=imp.connection_id is None or self._may_use(ctx, imp.connection_id),
                operations=tuple(sorted(imp.operations)),
            )
            for imp in imports
        )
        public = next((imp for imp in imports if imp.connection_id is None), None)
        in_public = public.operations if public is not None else set()
        in_usable: set[str] = set()
        for ref in refs:
            if ref.connection_id is not None and ref.usable:
                in_usable |= set(ref.operations)
        keys = [op.key for op in entry.operations]
        return entry.model_copy(
            update={
                "enabled": enabled,
                "settings_revision": revision,
                "imports": refs,
                "addable_public": tuple(
                    op.key
                    for op in entry.operations
                    if not op.needs_connection and op.key not in in_public
                ),
                "addable_with_connection": tuple(k for k in keys if k not in in_usable),
            }
        )

    async def list_entries(
        self, ctx: TenantContext, q: str | None, params: PageParams
    ) -> Page[ApiCatalogueEntry]:
        """``listApiCatalogue``: an entry the workspace turned off is listed to an admin only;
        ``q`` matches by the word rule of ``find_tools``."""
        self._enter("list_api_catalogue")
        self._admit(ctx, self._CATALOGUE_KINDS)
        self._assistant(ctx, "listApiCatalogue")
        words = query_words(q)
        rows: list[ApiCatalogueEntry] = []
        for slug in sorted(self._catalogue):
            view = self._entry_view(ctx, self._catalogue[slug][0])
            if not view.enabled and (
                ctx.credential == "run" or not self._role_at_least(ctx, "admin")
            ):
                continue
            score = search_score(words, (view.slug, view.title, view.description), view.keywords)
            if words and score == 0:
                continue
            rows.append(
                ApiCatalogueEntry.model_validate(
                    view.model_dump(exclude={"operations", "connection_kinds"})
                )
            )
        offset = 0
        if params.cursor is not None:
            offset = int(decode_cursor(params.cursor, ctx).get("o", 0))
        more = offset + params.limit < len(rows)
        cursor = encode_cursor({"o": offset + params.limit}, ctx) if more else None
        return Page[ApiCatalogueEntry](
            items=rows[offset : offset + params.limit], next_cursor=cursor
        )

    async def get_entry(self, ctx: TenantContext, slug: str) -> ApiCatalogueEntryDetail:
        """``getApiCatalogueEntry``; ``api_catalogue.not_found`` (a turned-off entry answers the
        same to anyone but an admin's session or key)."""
        self._enter("get_api_catalogue_entry", (slug,))
        self._admit(ctx, self._CATALOGUE_KINDS)
        self._assistant(ctx, "getApiCatalogueEntry")
        view = self._entry_view(ctx, self._catalogue_entry(slug))
        if not view.enabled and (ctx.credential == "run" or not self._role_at_least(ctx, "admin")):
            raise _error("api_catalogue.not_found")
        return view

    async def update_settings(
        self, ctx: TenantContext, slug: str, body: ApiCatalogueSettingsIn
    ) -> ApiCatalogueEntry:
        """``updateApiCatalogueEntrySettings``: a tenant admin's session only; a write of the
        same value changes nothing and records nothing."""
        self._enter("update_api_catalogue_settings", (slug,))
        self._admit(ctx, frozenset({"session"}))
        if not self._role_at_least(ctx, "admin"):
            raise _error("auth.forbidden")
        self._catalogue_entry(slug)
        enabled, _ = self._settings(ctx.tenant_id, slug)
        if enabled != body.enabled:
            self.set_catalogue_enabled(ctx.tenant_id, slug, body.enabled)
            self._audit(ctx, "tools.api_catalogue.entry_updated", "api_catalogue_entry", slug)
            self._emit(
                ctx.tenant_id,
                "tools.api_catalogue.entry_updated",
                {"slug": slug, "enabled": body.enabled},
            )
        view = self._entry_view(ctx, self._catalogue_entry(slug))
        return ApiCatalogueEntry.model_validate(
            view.model_dump(exclude={"operations", "connection_kinds"})
        )

    async def approval_view(
        self, ctx: TenantContext, slug: str, revision: int, body: CatalogueImportIn
    ) -> CatalogueImportView:
        """For M09's ``assistant_change`` on ``api_catalogue_entry`` (R26), under the creating
        run's credential; refuses unless ``revision`` is the entry's current settings revision."""
        self._enter("api_catalogue_approval_view", (slug,))
        self._admit(ctx, frozenset({"run"}))
        entry = self._catalogue_entry(slug)
        enabled, current = self._settings(ctx.tenant_id, slug)
        if revision != current:
            raise _error("pending_action.changed_since_approval")
        view = entry.model_copy(update={"enabled": enabled})
        lines = [f"Add {entry.title} ({entry.server_host}) as tools:"]
        by_key = {op.key: op for op in entry.operations}
        for key in sorted(set(body.operations)):
            op = by_key.get(key)
            lines.append(f"- {op.method} {op.path}: {op.summary}" if op else f"- {key}")
        lines.append(
            "No connection: public data only."
            if body.connection_id is None
            else f"Connection: {body.connection_id}"
        )
        return CatalogueImportView(
            content_hash=self._import_hash(entry, body),
            diff="\n".join(lines),
            first_build_eligible=first_build_eligible(view, body.operations, body.connection_id),
        )

    def _consume(
        self, ctx: TenantContext, action_id: str, slug: str, revision: int, content_hash: str
    ) -> None:
        """``M09.consume_approved_action`` as the fake holds it."""
        action = self._actions.get(action_id)
        if action is None or not action.approved or action.run_actor != ctx.actor.id:
            raise _error("pending_action.not_approved")
        if action.used:
            raise _error("pending_action.already_used")
        if (action.slug, action.revision, action.content_hash) != (slug, revision, content_hash):
            raise _error("pending_action.changed_since_approval")
        action.used = True

    async def import_entry(self, ctx: TenantContext, slug: str, body: CatalogueImportIn) -> str:
        """``importApiFromCatalogue`` (M05 B3), with the claim protocol for an assistant's
        approved import: a retry with the same action, run and request finishes the import without
        a second approval, and nothing is imported without one."""
        self._enter("import_api_from_catalogue", (slug,))
        self._admit(ctx, frozenset({"session", "api_key", "run"}))
        self._assistant(ctx, IMPORT_OPERATION_ID)
        if ctx.credential != "run" and not self._role_at_least(ctx, "builder"):
            raise _error("auth.forbidden")
        entry = self._catalogue_entry(slug)
        enabled, revision = self._settings(ctx.tenant_id, slug)
        if not enabled:
            raise _error("api_catalogue.entry_disabled")
        self._check_import(ctx, entry, body)
        if ctx.credential != "run":
            return self._do_import(ctx, entry, body)
        if body.approved_action_id is None:
            raise _error("pending_action.not_approved")
        content_hash = self._import_hash(entry, body)
        key = (ctx.tenant_id, body.approved_action_id)
        claim = self._claims.get(key)
        wrote = False
        if claim is not None:
            if claim.content_hash != content_hash:
                raise _error("pending_action.changed_since_approval")
            if claim.run_actor != ctx.actor.id:
                raise _error("pending_action.already_used")
            if (claim.settings_revision, claim.document_digest) != (
                revision,
                entry.document_digest,
            ):
                if claim.state != "done":
                    del self._claims[key]
                raise _error("pending_action.changed_since_approval")
            if claim.state == "done":
                assert claim.import_id is not None
                return claim.import_id
        else:
            claim = _Claim(content_hash, ctx.actor.id, revision, entry.document_digest)
            self._claims[key] = claim
            wrote = True
        try:
            self._consume(ctx, body.approved_action_id, slug, revision, content_hash)
        except ApiError as exc:
            action = self._actions.get(body.approved_action_id)
            used_for_this = (
                exc.code == "pending_action.already_used"
                and action is not None
                and action.run_actor == ctx.actor.id
                and (action.slug, action.revision, action.content_hash)
                == (slug, claim.settings_revision, content_hash)
            )
            if not used_for_this:
                if wrote:
                    del self._claims[key]
                raise
        if self.fail_after_consume:
            self.fail_after_consume = False
            raise _error("platform.unavailable")
        enabled, current = self._settings(ctx.tenant_id, slug)
        if not enabled or current != claim.settings_revision:
            raise _error("pending_action.changed_since_approval")
        import_id = self._do_import(ctx, entry, body)
        claim.state, claim.import_id = "done", import_id
        return import_id

    def _check_import(
        self, ctx: TenantContext, entry: ApiCatalogueEntryDetail, body: CatalogueImportIn
    ) -> None:
        by_key = {op.key: op for op in entry.operations}
        for key in body.operations:
            if key not in by_key:
                raise _error("openapi_import.unknown_operation")
        if body.connection_id is None:
            if any(by_key[k].needs_connection for k in body.operations):
                raise _error("api_catalogue.connection_required")
            return
        row = self._connection(ctx, body.connection_id)
        if not self._may_use(ctx, body.connection_id):
            raise _error("connection.use_forbidden")
        if row.info.kind not in entry.connection_kinds:
            raise _error("api_catalogue.connection_required")
        if entry.server_host not in row.info.secret_hosts:
            raise _error("connection.host_not_allowed")
        if (ctx.tenant_id, body.connection_id) not in self._imports_allowed:
            raise _error("connection.imports_not_allowed")

    def _do_import(
        self, ctx: TenantContext, entry: ApiCatalogueEntryDetail, body: CatalogueImportIn
    ) -> str:
        """One import per (entry, connection): created, or extended to the union. After the
        shipped document changed, an extension must name every held operation the entry still
        ships (a full re-import, approved as a whole), else ``openapi_import.document_changed``;
        a held operation the entry no longer ships leaves the import (its registered versions stay,
        so pins keep them). Every descriptor is built before anything is stored, so a refusal
        leaves the import and the catalogue as they were."""
        key = (ctx.tenant_id, entry.slug, body.connection_id)
        imp = self._catalogue_imports.get(key)
        wanted = set(body.operations)
        by_key = {op.key: op for op in entry.operations}
        held = set() if imp is None else imp.operations & set(by_key)
        if imp is not None and imp.document_digest != entry.document_digest:
            if not held <= wanted:
                raise _error("openapi_import.document_changed")
        operations = held | wanted
        import_id = imp.import_id if imp is not None else new_id("opi")
        kind = None
        if body.connection_id is not None:
            kind = self._connection(ctx, body.connection_id).info.kind
        built = [
            self._imported_descriptor(ctx.tenant_id, import_id, entry, op_key, by_key[op_key], kind)
            for op_key in sorted(operations)
        ]
        if imp is None:
            imp = _CatalogueImport(import_id, body.connection_id, set(), entry.document_digest)
            self._catalogue_imports[key] = imp
        # A key that left the entry withdraws its id unless a key now held is that same id
        # (``repos/get`` replaced by ``repos-get`` across releases keeps ``repos_get`` live).
        kept = {imported_tool_id(import_id, op_key) for op_key in operations}
        for gone in (imp.operations - operations) if imp.operations else ():
            if imported_tool_id(import_id, gone) not in kept:
                self._withdrawn.add((ctx.tenant_id, imported_tool_id(import_id, gone)))
        for tool_id in kept:
            self._withdrawn.discard((ctx.tenant_id, tool_id))
        imp.operations, imp.document_digest = operations, entry.document_digest
        for descriptor in built:
            if descriptor is not None:
                self.add_tool(descriptor, tenant=ctx.tenant_id)
        self._audit(ctx, "tools.openapi_import.imported", "openapi_import", imp.import_id)
        self._emit(
            ctx.tenant_id,
            "tools.openapi_import.imported",
            {
                "openapi_import_id": imp.import_id,
                "snapshot_id": new_id("snap"),
                "tool_count": len(imp.operations),
                "catalogue_entry": entry.slug,
            },
        )
        return imp.import_id

    def _imported_descriptor(
        self,
        tenant: str,
        import_id: str,
        entry: ApiCatalogueEntryDetail,
        op_key: str,
        op: CatalogueOperation,
        kind: str | None,
    ) -> ToolDescriptor | None:
        """The descriptor to register for one operation, or ``None`` when its latest version is
        unchanged (its pins never move)."""
        method, path, summary, effect = op.method, op.path, op.summary, op.effect
        tool_id = imported_tool_id(import_id, op_key)
        names = re.findall(r"\{([^{}/]+)\}", path)
        properties = {n: {"type": "string"} for n in names}
        candidate = ToolDescriptor.model_validate(
            {
                "tool_id": tool_id,
                "name": op_key,
                "description": summary,
                "schema_version": 1,
                "input_schema": {
                    "type": "object",
                    "properties": {
                        "path": {
                            "type": "object",
                            "properties": properties,
                            "required": names,
                            "additionalProperties": False,
                        }
                    },
                    "additionalProperties": False,
                    **({"required": ["path"]} if names else {}),
                },
                "output_schema": {"type": "object"},
                "effect": effect,
                "connection_kind": kind,
                "hosts": (entry.server_host,),
                "source": "openapi",
                "http_call": HttpCall(
                    method=method,
                    path=path,
                    server_host=entry.server_host,
                    parameters=tuple(
                        HttpParameter.model_validate({"name": n, "in": "path", "required": True})
                        for n in names
                    ),
                ),
                "document_digest": entry.document_digest,
                "catalogue_entry": entry.slug,
                "keywords": entry.keywords,
            }
        )
        versions = sorted(
            (v, d)
            for (scope, tid, v), d in self._tools.items()
            if scope == tenant and tid == tool_id
        )
        if versions:
            last_version, last = versions[-1]
            if last.model_copy(update={"schema_version": 1}) == candidate:
                return None  # unchanged: its pins never move
            candidate = candidate.model_copy(update={"schema_version": last_version + 1})
        return candidate

    async def get_connection(self, ctx: TenantContext, connection_id: str) -> ConnectionInfo:
        self._enter("get_connection", (connection_id,))
        self._admit(ctx, self._CONNECTION_READ_KINDS)
        self._assistant(ctx, "getConnection")
        row = self._connection(ctx, connection_id)
        if ctx.credential == "run" and ctx.actor.id not in self._assistant_ops:
            self._in_run_scope(ctx, connection_id)
        return self._checked(ctx, row)

    async def check_usable(
        self, ctx: TenantContext, connection_ids: list[str], target: AssignmentTarget | None
    ) -> None:
        self._enter("check_usable", connection_ids)
        self._admit(ctx, self._PUBLISH_KINDS)
        rows: list[_Connection] = []
        for connection_id in connection_ids:
            row = self._connection(ctx, connection_id)
            rows.append(row)
            default = ctx.actor.id == row.creator
            if not row.usable.get(ctx.actor.id, default):
                raise _error("connection.use_forbidden")
        if target is not None:  # None: M14's binding check, ``connection.use`` only
            for row in rows:
                if self._restricted(ctx, row):
                    self._assignment(ctx, row, target)

    # --- assignments (OpenAgenticFramework#671) ----------------------------------------------

    def _restricted(self, ctx: TenantContext, row: _Connection) -> bool:
        return (ctx.tenant_id, row.info.connection_id) in self._assignment_required

    def _run_target(self, ctx: TenantContext) -> AssignmentTarget | None:
        """What the credential's **own** run executes, from its recorded scope only."""
        if self._identity is not None:
            scope = self._identity.recorded_scope(ctx.tenant_id, ctx.actor.id)
            return None if scope is None else run_target(scope.version_ref)
        return run_target(self._run_versions.get((ctx.tenant_id, ctx.actor.id), ""))

    def _assignment(
        self, ctx: TenantContext, row: _Connection, target: AssignmentTarget | None
    ) -> _Assignment:
        """The committed assignment of this connection to this target, read now; refused without
        one. A read that fails is never an answer."""
        if (code := self._fail_next.pop("assignment_check", None)) is not None:
            raise _error(code)
        connection_id = row.info.connection_id
        found = (
            None
            if target is None
            else self._assignments.get(
                (ctx.tenant_id, connection_id, target.target_kind, target.target_id)
            )
        )
        if found is None:
            raise _error(
                "connection.not_assigned",
                connection_id=connection_id,
                connection_name=row.info.name,
                target_kind=None if target is None else target.target_kind,
                target_id=None if target is None else target.target_id,
            )
        return found

    def _checked(self, ctx: TenantContext, row: _Connection) -> ConnectionInfo:
        """The check of one use: the connection's metadata, with the instance it found. An
        unrestricted connection, and any credential but a run's, is answered exactly as it is
        stored."""
        if ctx.credential != "run" or not self._restricted(ctx, row):
            return row.info
        found = self._assignment(ctx, row, self._run_target(ctx))
        return row.info.model_copy(update={"assignment_id": found.id})

    async def record_first_use(
        self, ctx: TenantContext, connection_id: str, assignment_id: str
    ) -> None:
        self._enter("record_first_use", (connection_id, assignment_id))
        self._admit(ctx, frozenset({"run"}))
        row = self._connections.get((ctx.tenant_id, connection_id))
        if row is None:  # gone, or another tenant's: the same answer
            raise _error("connection.not_assigned", connection_id=connection_id)
        found = self._assignment(ctx, row, self._run_target(ctx))
        if found.id != assignment_id:
            raise _error("connection.not_assigned", connection_id=connection_id)
        if found.first_used_run is None:
            found.first_used_run, found.first_used_at = ctx.actor.id, self.clock.now()
            self._audit(
                ctx,
                "connection.first_use",
                "connection",
                connection_id,
                after={"assignment_id": found.id, "run": ctx.actor.id},
            )

    #: Owner decision 5: a signed-in person, and nothing else.
    _ASSIGN_KINDS: frozenset[CredentialKind] = frozenset({"session"})

    def _writes_registered(self) -> None:
        if not self.assignment_writes_registered():
            raise _error("request.not_found")  # release 1 serves no such operation

    def _created_restricted(self, kind: str) -> bool:
        return self.assignments_release >= 2 and kind in RESTRICTED_CONNECTION_KINDS

    def _assigner(self, ctx: TenantContext, connection_id: str) -> _Connection:
        """Credential kind, connection, who, restricted: in that order, so a refused kind learns
        nothing, a person who may not read the connection learns nothing of it, and one who may
        not assign learns nothing of the target."""
        self._writes_registered()
        self._admit(ctx, self._ASSIGN_KINDS)
        row = self._readable_connection(ctx, connection_id)
        if ctx.actor.id != row.creator and not self._role_at_least(ctx, "admin"):
            raise _error("connection.assign_forbidden")
        if not self._restricted(ctx, row):
            raise _error("connection.not_restricted")
        return row

    def _may_read_connection(self, ctx: TenantContext, row: _Connection) -> bool:
        """``connection.read``: the creator, an admin, or a share."""
        who = ctx.actor.id
        return who == row.creator or who in row.readers or self._role_at_least(ctx, "admin")

    def _readable_connection(self, ctx: TenantContext, connection_id: str) -> _Connection:
        """The connection, or ``connection.not_found``: one answer for an unknown id, another
        tenant's and one the caller may not read."""
        row = self._connection(ctx, connection_id)
        if not self._may_read_connection(ctx, row):
            raise _error("connection.not_found")
        return row

    def _may_read_target(self, ctx: TenantContext, kind: str, target_id: str) -> bool:
        return (
            ctx.actor.id in self._targets.get((ctx.tenant_id, kind, target_id), (set(), set()))[0]
        )

    def _assignable(self, ctx: TenantContext, target: AssignmentTarget) -> None:
        """The API layer's read of the target from M06 or M08 under the caller's credential, then
        whether the caller may edit it."""
        readers, editors = self._targets.get(
            (ctx.tenant_id, target.target_kind, target.target_id), (set(), set())
        )
        if ctx.actor.id not in readers:
            raise _error("connection.assign_target_not_found")
        if ctx.actor.id not in editors:
            raise _error("connection.assign_forbidden")

    def _assign(
        self, ctx: TenantContext, connection_id: str, target: AssignmentTarget
    ) -> ConnectionAssignment:
        key = (ctx.tenant_id, connection_id, target.target_kind, target.target_id)
        if key not in self._assignments:
            self.plant_assignment(ctx.tenant_id, connection_id, target, by=ctx.actor.id)
            self._assignment_changed(
                ctx, "connection.assign", CONNECTION_ASSIGNED_EVENT, connection_id, target
            )
        return self._assignment_view(target, self._assignments[key])

    def _assignment_changed(
        self,
        ctx: TenantContext,
        action: str,
        event: str,
        connection_id: str,
        target: AssignmentTarget,
    ) -> None:
        changed = {"target_kind": target.target_kind, "target_id": target.target_id}
        self._audit(ctx, action, "connection", connection_id, after=changed)
        self._emit(ctx.tenant_id, event, {"connection_id": connection_id, **changed})

    @staticmethod
    def _assignment_view(target: AssignmentTarget, row: _Assignment) -> ConnectionAssignment:
        return ConnectionAssignment(
            target_kind=target.target_kind,
            target_id=target.target_id,
            assigned_by=row.assigned_by,
            assigned_at=row.assigned_at,
            first_used_at=row.first_used_at,
        )

    async def assign_connection(
        self, ctx: TenantContext, connection_id: str, target: AssignmentTarget
    ) -> ConnectionAssignment:
        """``assignConnection`` (release 2), idempotent: one that exists keeps its instance."""
        self._enter("assign_connection", (connection_id,))
        self._assigner(ctx, connection_id)
        self._assignable(ctx, target)
        return self._assign(ctx, connection_id, target)

    async def unassign_connection(
        self, ctx: TenantContext, connection_id: str, target: AssignmentTarget
    ) -> None:
        """``unassignConnection`` (release 2), idempotent; needs nothing on the target."""
        self._enter("unassign_connection", (connection_id,))
        self._assigner(ctx, connection_id)
        key = (ctx.tenant_id, connection_id, target.target_kind, target.target_id)
        if self._assignments.pop(key, None) is not None:
            self._assignment_changed(
                ctx, "connection.unassign", CONNECTION_UNASSIGNED_EVENT, connection_id, target
            )

    async def list_connection_assignments(
        self, ctx: TenantContext, connection_id: str
    ) -> list[ConnectionAssignment]:
        """``listConnectionAssignments``: for who may read the connection (``connection.not_found``
        otherwise, its one error), less the targets they may not read."""
        self._enter("list_connection_assignments", (connection_id,))
        self._admit(ctx, self._ASSIGNMENT_READ_KINDS)
        self._readable_connection(ctx, connection_id)
        views = []
        for (tenant, cid, kind, target_id), row in self._assignments.items():
            if (tenant, cid) == (ctx.tenant_id, connection_id) and self._may_read_target(
                ctx, kind, target_id
            ):
                target = AssignmentTarget.model_validate(
                    {"target_kind": kind, "target_id": target_id}
                )
                views.append(self._assignment_view(target, row))
        return views

    _ASSIGNMENT_READ_KINDS: frozenset[CredentialKind] = frozenset({"session", "api_key"})

    async def list_target_connections(
        self, ctx: TenantContext, target: AssignmentTarget
    ) -> list[tuple[str, bool, bool]]:
        """``listTargetConnections``, each ``(connection id, assigned, restricted)``: the
        connections assigned to the target or named by its draft or live version, less those the
        caller may not read; ``connection.assign_target_not_found`` for a target they may not."""
        self._enter("list_target_connections", (target.target_id,))
        self._admit(ctx, self._ASSIGNMENT_READ_KINDS)
        if not self._may_read_target(ctx, target.target_kind, target.target_id):
            raise _error("connection.assign_target_not_found")
        assigned = {
            cid
            for tenant, cid, kind, target_id in self._assignments
            if (tenant, kind, target_id) == (ctx.tenant_id, target.target_kind, target.target_id)
        }
        answer = []
        for cid in sorted(assigned | self._named.get((ctx.tenant_id, target), set())):
            row = self._connections.get((ctx.tenant_id, cid))
            if row is not None and self._may_read_connection(ctx, row):
                answer.append((cid, cid in assigned, self._restricted(ctx, row)))
        return answer

    # --- Connections, continued --------------------------------------------------------------

    async def route_specs(self, ctx: TenantContext, connection_ids: list[str]) -> list[RouteSpec]:
        self._enter("route_specs", connection_ids)
        self._admit(ctx, frozenset({"run"}))
        specs: list[RouteSpec] = []
        rows: list[_Connection] = []
        for connection_id in connection_ids:
            rows.append(self._connection(ctx, connection_id))
            self._in_run_scope(ctx, connection_id)
        for row in rows:  # every scope check first; one refusal is the whole list's
            self._checked(ctx, row)
        for row in rows:
            kind = self._kinds.get(row.info.kind) or _ROUTED_EXTRA_KINDS.get(row.info.kind)
            if kind is not None:  # an injected-only kind has no broker route
                specs.extend(route_specs_for(row.info, kind))
        return specs

    async def mcp_server_route(self, ctx: TenantContext, server_id: str) -> McpServerRoute:
        """oaf-kernel#192: a pinned MCP server's broker route, for the run's own pins only. The
        injection is the connection kind's first route template's, and only for a host in the
        connection's ``secret_hosts`` (R29)."""
        self._enter("mcp_server_route", (server_id,))
        self._admit(ctx, frozenset({"run"}))
        server = self._mcp_servers.get(server_id)
        pinned = self._pinned_servers(ctx)
        if server is None or server.tenant != ctx.tenant_id or server_id not in pinned:
            raise _error("mcp_server.not_found")
        injection: dict[str, Any] = {}
        row = (
            self._connections.get((server.tenant, server.connection_id))
            if server.connection_id is not None
            else None
        )
        if row is not None:  # before a server is answered (OpenAgenticFramework#671)
            self._checked(ctx, row)
        kind = self._mcp_kind(row.info.kind) if row is not None else None
        host = urlsplit(server.url).hostname or ""
        if row is not None and kind is not None and host in row.info.secret_hosts:
            template = kind.route_templates[0]
            injection = {
                "inject_header": template.inject_header,
                "inject_scheme": template.inject_scheme,
                "inject_encoding": template.inject_encoding,
                "secret_field": kind.secret_fields[0],
            }
        return McpServerRoute(server_id=server_id, base_url=server.url, **injection)

    def mcp_server_secret(self, ctx: TenantContext, server_id: str) -> str | None:
        """The secret id behind ``mcp_secret_connection``."""
        info = self.mcp_secret_connection(ctx, server_id)
        return None if info is None else info.secret_id

    def _mcp_kind(self, kind: str) -> ConnectionKind | None:
        return self._kinds.get(kind) or _HTTP_KINDS.get(kind)

    def mcp_secret_connection(self, ctx: TenantContext, server_id: str) -> ConnectionInfo | None:
        """M03's question about a pinned server (``credential_for_broker_mcp``): its connection
        when the run pins it and R29 admits its host, else ``None``; ``connection.not_assigned``
        when the connection is restricted and not assigned to the run's target."""
        server = self._mcp_servers.get(server_id)
        pinned = self._pinned_servers(ctx)
        if server is None or server.tenant != ctx.tenant_id or server_id not in pinned:
            return None
        if server.connection_id is None:
            return None
        row = self._connections.get((server.tenant, server.connection_id))
        if row is None or (urlsplit(server.url).hostname or "") not in row.info.secret_hosts:
            return None
        return self._checked(ctx, row)

    def _can_enter_box(self, kind: str) -> bool:
        known = self._kinds.get(kind)
        if known is not None:
            return known.can_enter_box
        return bool(_EXTRA_KINDS[kind]["can_enter_box"])

    async def update_connection(
        self,
        ctx: TenantContext,
        connection_id: str,
        *,
        name: str | None = None,
        enters_box: bool | None = None,
        secret_hosts: Iterable[str] | None = None,
        allows_imported_operations: bool | None = None,
    ) -> ConnectionInfo:
        """``updateConnection``: ``enters_box`` needs a tenant admin (6.3 way 3) and a kind that
        may enter the box; ``secret_hosts`` and ``allows_imported_operations``
        (OpenAgenticFramework#598, B3) the creator or an admin (R29)."""
        self._enter("update_connection", (connection_id,))
        self._admit(ctx, frozenset({"session", "api_key"}))
        row = self._connection(ctx, connection_id)
        update: dict[str, Any] = {}
        if enters_box is not None:
            if not self._role_at_least(ctx, "admin"):
                raise _error("connection.enters_box_admin_only")
            if enters_box and not self._can_enter_box(row.info.kind):
                raise _error("connection.kind_cannot_enter_box")
            update["enters_box"] = enters_box
        if secret_hosts is not None:
            if ctx.actor.id != row.creator and not self._role_at_least(ctx, "admin"):
                raise _error("connection.hosts_admin_only")
            update["secret_hosts"] = tuple(secret_hosts)
        changed_imports: list[str] = []
        if allows_imported_operations is not None:
            if ctx.actor.id != row.creator and not self._role_at_least(ctx, "admin"):
                raise _error("connection.hosts_admin_only")
            if allows_imported_operations:
                self._imports_allowed.add((ctx.tenant_id, connection_id))
            else:
                self._imports_allowed.discard((ctx.tenant_id, connection_id))
            changed_imports = ["allows_imported_operations"]
        if name is not None:
            update["name"] = name
        row.info = row.info.model_copy(update=update)
        self._audit(ctx, "tools.connection.updated", "connection", connection_id)
        self._emit(
            ctx.tenant_id,
            "tools.connection.updated",
            {"connection_id": connection_id, "changed": sorted([*update, *changed_imports])},
        )
        return row.info

    async def check_bindable_on_runner(
        self, ctx: TenantContext, connection_ids: list[str], remote: bool
    ) -> None:
        self._enter("check_bindable_on_runner", connection_ids)
        self._admit(ctx, self._PUBLISH_KINDS)
        for connection_id in connection_ids:
            row = self._connection(ctx, connection_id)
            if remote and row.info.enters_box:
                raise _error("connection.enters_box_on_remote_runner")

    async def mint_spec(self, ctx: TenantContext, connection_id: str) -> MintSpec:
        self._enter("mint_spec", (connection_id,))
        self._admit(ctx, frozenset({"run"}))
        row = self._connection(ctx, connection_id)
        self._in_run_scope(ctx, connection_id)
        known = self._kinds.get(row.info.kind)
        mintable = known.mintable if known is not None else _EXTRA_KINDS[row.info.kind]["mintable"]
        if not mintable:
            raise _error("connection.cannot_mint")
        return MintSpec(
            connection_id=connection_id, kind=row.info.kind, secret_id=row.info.secret_id
        )

    async def report_needs_attention(
        self, ctx: TenantContext, connection_id: str, reason: str
    ) -> None:
        self._enter("report_needs_attention", (connection_id,))
        self._admit(ctx, frozenset({"run", "session", "api_key", "job"}))
        self._mark(ctx, self._connection(ctx, connection_id), reason)

    def _mark(self, ctx: TenantContext, row: _Connection, reason: str) -> None:
        """Idempotent on the status (amended 2026-11-20, oaf-runner#5): a connection already
        ``needs_attention`` is not marked again and emits no second event."""
        if row.info.status == "needs_attention":
            return
        connection_id = row.info.connection_id
        row.info = row.info.model_copy(update={"status": "needs_attention"})
        self._audit(ctx, "tools.connection.needs_attention", "connection", connection_id)
        self._emit(
            ctx.tenant_id,
            "tools.connection.needs_attention",
            {"connection_id": connection_id, "reason_code": reason},
        )

    def _run_connection(self, ctx: TenantContext, connection_id: str) -> _Connection:
        """A connection the run credential's own run is bound to; another tenant's, one the run
        does not use and an unknown id are all ``connection.not_found`` (oaf-runner#5)."""
        self._admit(ctx, frozenset({"run"}))
        row = self._connections.get((ctx.tenant_id, connection_id))
        if row is None or connection_id not in self._bound_ids(ctx):
            raise _error("connection.not_found")
        return row

    async def request_token_refresh(
        self, ctx: TenantContext, connection_id: str
    ) -> TokenRefreshOutcome:
        """Section 6 (amended 2026-11-20, oaf-runner#5): a ``run`` credential only, for a
        connection its run uses. One provider call per connection per run, recorded on the row
        (``last_refresh_run``), so a second ask in the run answers ``already_asked`` whoever asks.
        Never answers a token."""
        self._enter("request_token_refresh", (connection_id,))
        row = self._run_connection(ctx, connection_id)
        if _EXTRA_KINDS.get(row.info.kind, {}).get("auth") != "oauth":
            raise _error("connection.not_oauth")
        if row.info.status == "needs_attention":
            return TokenRefreshOutcome(outcome="failed", reason_key="needs_attention")
        if row.last_refresh_run == ctx.actor.id:
            return TokenRefreshOutcome(outcome="already_asked")
        row.last_refresh_run = ctx.actor.id  # recorded before the provider is asked
        self.provider_refreshes.append(connection_id)
        self._fetch(_TOKEN_URL, method="POST")
        if row.refresh_script == "failed":
            self._mark(ctx, row, "refresh_failed")
            return TokenRefreshOutcome(outcome="failed", reason_key="refresh_failed")
        self.vault.replace(
            row.info.secret_id, f"planted-refreshed-access-token-{len(self.provider_refreshes)}"
        )
        row.token_expires_at = self.clock.now() + timedelta(hours=1)
        return TokenRefreshOutcome(outcome="refreshed")

    async def refresh_access_token(self, ctx: TenantContext, connection_id: str) -> None:
        """The refresh job (R6): a ``job`` credential only; the token request goes through the
        fake proxy; the new token is stored in the vault, never on the row."""
        self._enter("refresh_access_token", (connection_id,))
        self._admit(ctx, frozenset({"job"}))
        row = self._connection(ctx, connection_id)
        if _EXTRA_KINDS.get(row.info.kind, {}).get("auth") != "oauth":
            raise _error("connection.not_oauth")
        self._fetch(_TOKEN_URL, method="POST")
        self.vault.replace(row.info.secret_id, "planted-refreshed-access-token")
        row.token_expires_at = self.clock.now() + timedelta(hours=1)
        self._refresh_jobs.discard((ctx.tenant_id, connection_id))
        self.refreshed.append(connection_id)

    async def enqueue_due_oauth_refreshes(self) -> list[str]:
        """``oaf.enqueue_due_oauth_refreshes()``: one job per connection whose access token
        expires within 10 minutes and has none pending; the connection ids newly enqueued."""
        due = self.clock.now() + REFRESH_WINDOW
        enqueued: list[str] = []
        for (tenant, connection_id), row in self._connections.items():
            if row.token_expires_at is None or row.token_expires_at > due:
                continue
            if (tenant, connection_id) in self._refresh_jobs:
                continue
            self._refresh_jobs.add((tenant, connection_id))
            enqueued.append(connection_id)
        return enqueued

    # --- OAuth (P3S-2, R28, fix round 3) ---------------------------------------------------

    async def create_oauth_app(self, ctx: TenantContext, client_secret: str) -> tuple[str, str]:
        """``createOAuthApp`` (tenant admin): the ``oapp_…`` id and its client secret's handle."""
        self._enter("create_oauth_app")
        if not self._role_at_least(ctx, "admin"):
            raise _error("auth.forbidden")
        app_id = new_id("oapp")
        secret_id = self.vault.create(client_secret)
        self._oauth_apps[(ctx.tenant_id, app_id)] = secret_id
        self._audit(ctx, "tools.oauth_app.created", "oauth_app", app_id)
        return app_id, secret_id

    async def oauth_start(
        self, ctx: TenantContext, connection_id: str, app_id: str, *, oauth_app: str = "tenant"
    ) -> str:
        """``startConnectionOAuth``: the ``state`` of the authorize URL. ``platform`` answers
        ``oauth_app.not_found`` in phase 3 (P3S-2)."""
        self._enter("oauth_start", (connection_id,))
        row = self._connection(ctx, connection_id)
        if _EXTRA_KINDS.get(row.info.kind, {}).get("auth") != "oauth":
            raise _error("connection.not_oauth")
        client_secret = self._oauth_apps.get((ctx.tenant_id, app_id))
        if oauth_app != "tenant" or client_secret is None:
            raise _error("oauth_app.not_found")
        state = secrets.token_urlsafe(32)
        self._flows[hashlib.sha256(state.encode()).hexdigest()] = _Flow(
            tenant=ctx.tenant_id,
            connection_id=connection_id,
            expires_at=self.clock.now() + OAUTH_FLOW_TTL,
            client_secret_id=client_secret,
        )
        return state

    async def oauth_consume(self, state: str) -> TenantContext:
        """A39 alone: consume the flow found by the state's hash (single use) and hand back the
        ``job`` credential bound to it, as ``completeConnectionOAuth`` holds it **before** the code
        exchange (oaf-kernel#187). Nothing is exchanged or stored, so the credential is live until
        the flow's own ``expires_at``."""
        self._enter("oauth_consume")
        flow = self._flows.get(hashlib.sha256(state.encode()).hexdigest())
        if flow is None or flow.consumed or self.clock.now() >= flow.expires_at:
            raise _error("connection.oauth_state_invalid")
        flow.consumed = True
        return self._bind(flow)

    def _bind(self, flow: _Flow) -> TenantContext:
        row = self._connections[(flow.tenant, flow.connection_id)]
        actor_id = new_id("job")
        self._bound[actor_id] = _BoundCredential(
            tenant=flow.tenant,
            client_secret_id=flow.client_secret_id,
            connection_secret_id=row.info.secret_id,
            # The flow's own expiry, never a fresh TTL: consuming a flow near its end does not
            # extend what its credential may do (oaf-kernel#187 review round 1).
            expires_at=flow.expires_at,
        )
        return TenantContext(
            tenant_id=flow.tenant,
            actor=Actor(kind="job", id=actor_id),
            credential="job",
            credential_hash=SecretStr("planted-bound-job-credential"),
            source="system",
            request_id=new_id("req"),
        )

    async def oauth_callback(
        self, state: str, code: str | None = None, error: str | None = None
    ) -> TenantContext:
        """``completeConnectionOAuth`` with **no credential**: consumes the flow found by the
        state's hash (single use), exchanges the code through the proxy in ``oauth_exchange``
        mode with no tenant credential, stores the tokens with the bound ``job`` credential, and
        returns that credential (for tests to probe). The store spends it: it is single use, so
        after the callback it reaches nothing (oaf-kernel#187; the real M3 revokes it in the
        store's own transaction)."""
        self._enter("oauth_callback")
        flow = self._flows.get(hashlib.sha256(state.encode()).hexdigest())
        if flow is None or flow.consumed or self.clock.now() >= flow.expires_at:
            raise _error("connection.oauth_state_invalid")
        flow.consumed = True
        if error is not None or code is None:
            raise _error("connection.oauth_denied")
        bound = self._bind(flow)
        row = self._connections[(flow.tenant, flow.connection_id)]
        self.fetches.append(FakeProxyFetch(url=_TOKEN_URL, method="POST", mode="oauth_exchange"))
        await self.secret_access(bound, row.info.secret_id, "replace")  # admitted, then spent
        self.vault.replace(row.info.secret_id, "planted-oauth-token-set")
        self.revoke_bound(bound)
        row.token_expires_at = self.clock.now() + timedelta(hours=1)
        row.info = row.info.model_copy(update={"status": "ok"})
        return bound

    def revoke_bound(self, ctx: TenantContext) -> None:
        self._bound[ctx.actor.id].revoked = True

    async def secret_access(self, ctx: TenantContext, secret_id: str, op: str) -> None:
        """What M1's ``authorize`` admits a bound OAuth credential for (fix round 3):
        ``secret.use`` of the app's client secret, ``secret.replace`` of the connection's
        secret, nothing else; ``auth.forbidden`` otherwise."""
        bound = self._bound.get(ctx.actor.id)
        if bound is None or bound.revoked or self.clock.now() >= bound.expires_at:
            raise _error("auth.forbidden")
        allowed = bound.client_secret_id if op == "use" else bound.connection_secret_id
        if secret_id != allowed or ctx.tenant_id != bound.tenant:
            raise _error("auth.forbidden")


@dataclass(frozen=True)
class _Script:
    output: dict[str, Any] | None = None
    error: str | None = None
    raises: Exception | None = None
    #: Section 6's ``input_match``: the script applies when every key here equals the call's.
    input_match: dict[str, Any] = field(default_factory=dict)

    def matches(self, call_input: Mapping[str, Any]) -> bool:
        return all(call_input.get(k, _MISSING) == v for k, v in self.input_match.items())


_MISSING = object()


class FakeToolRunner:
    """``ToolRunner.execute`` from scripts (section 6), plus one tool that raises inside.

    ``script_result(tool_id, output=…)`` or ``script_result(tool_id, error=code)`` sets what a
    tool returns; ``script_raise(tool_id, exc)`` makes it raise inside. ``RAISING_TOOL`` is seeded
    to raise. Whatever a tool does, ``execute`` returns a ``ToolResult`` and never raises: an
    exception inside a tool becomes ``error.code == "platform.internal"`` with that code's
    message, and its own text — which may name a path or carry a value — is not passed on.

    Input is validated against the descriptor's ``input_schema`` (``tool.input_invalid``) and
    scripted output against ``output_schema`` (``tool.output_invalid``). A result is ``untrusted``
    for ``UNTRUSTED_RESULT_TOOLS`` and for any tool with a connection kind or hosts (section 6).
    Every call is recorded in ``calls`` with its idempotency key.
    """

    def __init__(
        self, tools: Iterable[ToolDescriptor] = (*SLICE_BUILTIN_TOOLS, *SECTION_6_TOOLS)
    ) -> None:
        raising = ToolDescriptor(
            tool_id=RAISING_TOOL,
            name="Raises inside",
            schema_version=1,
            input_schema={"type": "object"},
            output_schema={"type": "object"},
            effect="read",
            source="builtin",
        )
        self._tools: dict[tuple[str, int], ToolDescriptor] = {
            (d.tool_id, d.schema_version): d for d in (*tools, raising)
        }
        self._scripts: dict[str, list[_Script]] = {
            RAISING_TOOL: [_Script(raises=RuntimeError(_RAISED_TEXT))]
        }
        self.calls: list[ToolCall] = []
        #: Per tool, the idempotency key the tool itself received on each call (``None`` when
        #: the tool does not accept one, ADR 0002 rule 8).
        self.delivered_keys: dict[str, list[str | None]] = {}
        #: Section 6: ``prepare_box`` accepts a mount only if its digest is here.
        self.trusted_digests: set[str] = set()
        self._manifest_mismatch: set[str] = set()
        self._abi_mismatch: set[str] = set()
        #: Tool id -> whether the unknown outcome is returned as a result rather than raised.
        self._unknown: dict[str, bool] = {}
        self._reconcile: dict[str, ReconcileOutcome] = {}
        self.prepared: list[PackageMount] = []

    def add_tool(self, descriptor: ToolDescriptor) -> None:
        self._tools[(descriptor.tool_id, descriptor.schema_version)] = descriptor

    def script_manifest_mismatch(self, identity_digest: str) -> None:
        """``prepare_box`` of this package fails ``tool.manifest_mismatch``."""
        self._manifest_mismatch.add(identity_digest)

    def script_abi_mismatch(self, identity_digest: str) -> None:
        """``prepare_box`` of this package fails ``tool.abi_mismatch``."""
        self._abi_mismatch.add(identity_digest)

    def script_outcome_unknown(self, tool_id: str, as_result: bool = False) -> None:
        """Section 6: ``execute`` of ``tool_id`` records the call, then raises ``TimeoutError``,
        so a caller can exercise "outcome unknown". With ``as_result`` it returns
        ``ToolResult(outcome_unknown=True, error=tool.outcome_unknown)`` instead, the other way a
        runner reports one (OpenAgenticFramework#629). A read tool has no unknown outcome, so
        scripting one to be returned is a test defect."""
        if as_result and any(
            d.effect == "read" for (tid, _), d in self._tools.items() if tid == tool_id
        ):
            raise ValueError(f"{tool_id} is a read tool: its runner never sets outcome_unknown")
        self._unknown[tool_id] = as_result

    def script_reconcile(self, tool_id: str, outcome: ReconcileOutcome) -> None:
        self._reconcile[tool_id] = outcome

    async def prepare_box(self, mounts: list[PackageMount], trust: TrustRoot) -> None:
        """Section 6: every mount's digest must be in ``trusted_digests``
        (``package.signature_invalid`` otherwise), checked for all before any is prepared."""
        for mount in mounts:
            if mount.identity_digest not in self.trusted_digests:
                raise _error("package.signature_invalid")
        for mount in mounts:
            if mount.identity_digest in self._abi_mismatch:
                raise _error("tool.abi_mismatch")
            if mount.identity_digest in self._manifest_mismatch:
                raise _error("tool.manifest_mismatch")
        self.prepared.extend(mounts)

    async def reconcile(self, call: ToolCall) -> ReconcileOutcome:
        """``tool.no_reconcile`` when the descriptor names no reconcile operation; else the
        scripted outcome, ``unknown`` by default."""
        descriptor = self._tools.get((call.tool_id, call.schema_version))
        if descriptor is None:
            raise _error("tool.not_found")
        if descriptor.reconcile_operation is None:
            raise _error("tool.no_reconcile")
        return self._reconcile.get(call.tool_id, ReconcileOutcome(outcome="unknown"))

    #: The text the seeded ``RAISING_TOOL`` raises with, for asserting it is not passed on.
    raised_text = _RAISED_TEXT

    def script_result(
        self,
        tool_id: str,
        output: Mapping[str, Any] | None = None,
        *,
        error: str | None = None,
        input_match: Mapping[str, Any] | None = None,
    ) -> None:
        """What ``tool_id`` returns for a call whose input holds every key of ``input_match``
        (section 6's ``script_result(tool_id, input_match, result)``). The newest matching
        script wins; with no ``input_match`` it matches every call."""
        if (output is None) == (error is None):
            raise ValueError("script one of output and error")
        scripted = dict(output) if output is not None else None
        match = dict(input_match or {})
        self._scripts.setdefault(tool_id, []).insert(
            0, _Script(output=scripted, error=error, input_match=match)
        )

    def script_raise(
        self, tool_id: str, exc: Exception, *, input_match: Mapping[str, Any] | None = None
    ) -> None:
        match = dict(input_match or {})
        self._scripts.setdefault(tool_id, []).insert(0, _Script(raises=exc, input_match=match))

    def _untrusted(self, descriptor: ToolDescriptor | None, tool_id: str) -> bool:
        if tool_id in UNTRUSTED_RESULT_TOOLS:
            return True
        return descriptor is not None and (
            descriptor.connection_kind is not None or bool(descriptor.hosts)
        )

    async def execute(self, call: ToolCall) -> ToolResult:
        self.calls.append(call)
        descriptor = self._tools.get((call.tool_id, call.schema_version))
        if descriptor is not None:
            key = call.idempotency_key if descriptor.accepts_idempotency_key else None
            self.delivered_keys.setdefault(call.tool_id, []).append(key)
        untrusted = self._untrusted(descriptor, call.tool_id)
        as_result = self._unknown.get(call.tool_id)
        if as_result is False:
            raise TimeoutError("scripted: the outcome of this call is unknown")
        if as_result:
            if descriptor is not None and descriptor.effect == "read":
                # Scripted before the tool was added, so the check there could not see it.
                raise AssertionError(f"{call.tool_id} is a read tool: it has no unknown outcome")
            return ToolResult(
                error=ToolError(code=OUTCOME_UNKNOWN), outcome_unknown=True, untrusted=untrusted
            )

        def failed(code: str) -> ToolResult:
            return ToolResult(error=ToolError(code=code), untrusted=untrusted)

        if descriptor is None:
            known = any(tool_id == call.tool_id for tool_id, _ in self._tools)
            return failed("tool.version_not_found" if known else "tool.not_found")
        if not Draft202012Validator(descriptor.input_schema).is_valid(call.input):
            return failed("tool.input_invalid")
        script = next(
            (s for s in self._scripts.get(call.tool_id, []) if s.matches(call.input)), None
        )
        if script is None:
            return failed("tool.not_found")
        try:
            if script.raises is not None:
                raise script.raises
        except Exception:
            return failed("platform.internal")
        if script.error is not None:
            return failed(script.error)
        output = script.output or {}
        if not Draft202012Validator(descriptor.output_schema).is_valid(output):
            return failed("tool.output_invalid")
        return ToolResult(output=output, untrusted=untrusted)


class RunPinsReader(Protocol):
    """``M09.get_run_pins`` under the run's own credential: what ``FakeToolsInternal`` checks a
    package against."""

    async def get_run_pins(self, ctx: TenantContext, run_id: str) -> RunPins: ...


class FakeToolsInternal:
    """``ToolsInternalV1``'s box-start reads over a ``FakeTools`` (oaf-kernel#185).

    ``package_mounts`` reads the context bound to the call, as a handler mounted with
    ``mount_internal`` does, admits a ``run`` credential only, and answers only packages that
    equal one of that run's own pins (``run_pins``, M9's ``get_run_pins`` for the credential's
    run), digest included. ``get_trust_policy`` takes no credential and refuses a call that has
    one bound. ``get_watcher_connection`` (oaf-kernel#224) admits a ``job`` credential bound to a
    watcher poll, for its watcher's connection only. ``describe_tool`` (oaf-engines#30) is
    ``FakeTools.describe_tool`` under the bound context, and ``describe_tools`` is it per ref.
    ``report_connection_needs_attention`` and ``request_token_refresh`` (oaf-runner#5) admit a
    ``run`` credential only, for a connection its run is bound to. ``get_connection``,
    ``route_specs``, ``get_release_generation`` and ``current_release_generation`` are not served
    here; a test mounting the whole declaration supplies them itself.
    """

    def __init__(self, tools: FakeTools, run_pins: RunPinsReader) -> None:
        self.tools = tools
        self.run_pins = run_pins

    async def package_mounts(self, request: PackageMountsRequest) -> PackageMounts:
        ctx = current_tenant_context.get()
        if ctx is None:
            raise RuntimeError("FakeToolsInternal.package_mounts is called with a bound credential")
        if ctx.credential != "run" or ctx.actor.kind != "run":
            raise _error("auth.credential_kind_not_accepted")
        pinned = (await self.run_pins.get_run_pins(ctx, ctx.actor.id)).packages
        mounts: list[CertifiedPackageMount] = []
        for package in request.packages:
            if package not in pinned:  # name, version and digest, all three
                raise _error("package.not_found")
            found = self.tools._packages.get((package.package, package.version))
            if found is None or found[1] != package.identity_digest:
                raise _error("package.not_found")
            mount = found[2]
            if not mount.certificate_objects:  # a box could never verify it
                raise _error("package.not_found")
            mounts.append(CertifiedPackageMount.model_validate(mount.model_dump()))
        return PackageMounts(mounts=mounts)

    async def get_trust_policy(self, request: TrustPolicyQuery) -> TrustRoot:
        if current_tenant_context.get() is not None:
            raise _error("auth.credential_kind_not_accepted")
        return await self.tools.get_trust_policy()

    async def get_watcher_connection(self, request: GetConnection) -> ConnectionInfo:
        """oaf-kernel#224, over the bound context: ``FakeTools.get_watcher_connection``."""
        ctx = current_tenant_context.get()
        if ctx is None:
            raise RuntimeError("get_watcher_connection is called with a bound credential")
        return await self.tools.get_watcher_connection(ctx, request.connection_id)

    async def mcp_server_route(self, request: McpServerRouteRequest) -> McpServerRoute:
        """oaf-kernel#192, over the bound context: ``FakeTools.mcp_server_route``."""
        ctx = current_tenant_context.get()
        if ctx is None:
            raise RuntimeError("mcp_server_route is called with a bound credential")
        return await self.tools.mcp_server_route(ctx, request.server_id)

    async def describe_tool(self, request: ToolRef) -> ToolDescriptor:
        """oaf-engines#30, over the bound context: ``FakeTools.describe_tool``."""
        ctx = current_tenant_context.get()
        if ctx is None:
            raise RuntimeError("describe_tool is called with a bound credential")
        return await self.tools.describe_tool(ctx, request)

    async def describe_tools(self, request: DescribeToolsRequest) -> DescribedTools:
        """``describe_tool`` for each ref, in order: a ref it refuses is answered with that code
        in its own entry, and the rest are still answered."""
        ctx = current_tenant_context.get()
        if ctx is None:
            raise RuntimeError("describe_tools is called with a bound credential")
        results: list[DescribedTool] = []
        for ref in request.refs:
            try:
                results.append(DescribedTool(descriptor=await self.tools.describe_tool(ctx, ref)))
            except ApiError as refused:
                results.append(DescribedTool(error=refused.code))
        return DescribedTools(results=results)

    async def catalogue_approval_view(
        self, request: CatalogueApprovalViewRequest
    ) -> CatalogueImportView:
        """OpenAgenticFramework#598 (M09 item 1), over the bound context:
        ``FakeTools.approval_view`` of the request's entry, revision and import. Served for
        ``createPendingAction`` on this entry only: another operation, or a ``confirmed_target``
        other than this entry, is ``auth.forbidden`` before anything is read."""
        ctx = self._bound("catalogue_approval_view")
        target = request.confirmed_target
        if request.operation_id != "createPendingAction" or (target.kind, target.id) != (
            CATALOGUE_TARGET_KIND,
            request.slug,
        ):
            raise ApiError("auth.forbidden", status=403)
        return await self.tools.approval_view(ctx, request.slug, request.revision, request.body())

    def _bound(self, operation: str) -> TenantContext:
        ctx = current_tenant_context.get()
        if ctx is None:
            raise RuntimeError(f"{operation} is called with a bound credential")
        if ctx.credential != "run" or ctx.actor.kind != "run":
            raise _error("auth.credential_kind_not_accepted")
        return ctx

    async def report_connection_needs_attention(
        self, request: ReportNeedsAttention
    ) -> NeedsAttentionReported:
        """oaf-runner#5, over the bound context: a connection the run uses, else
        ``connection.not_found`` with nothing marked; then ``FakeTools``' idempotent mark."""
        ctx = self._bound("report_connection_needs_attention")
        self.tools._enter("report_connection_needs_attention", (request.connection_id,))
        row = self.tools._run_connection(ctx, request.connection_id)
        self.tools._mark(ctx, row, request.reason_code)
        return NeedsAttentionReported()

    async def request_token_refresh(self, request: RequestTokenRefresh) -> TokenRefreshOutcome:
        """oaf-runner#5, over the bound context: ``FakeTools.request_token_refresh``."""
        ctx = self._bound("request_token_refresh")
        return await self.tools.request_token_refresh(ctx, request.connection_id)
