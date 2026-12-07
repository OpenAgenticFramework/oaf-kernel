# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""The M05 suites for slice 2 (oaf-kernel#124): ``M05ToolsSuite`` and ``ToolRunnerSuite``, with
slices 3 and 4's two ``github.*`` tools and four ``github_api`` entries (oaf-kernel#131, S30-5,
S30-6): the catalogue holds six tools, five of them always untrusted, and the route specs carry the
four entries with ``{number}`` in the path.

``M05ToolsSuite`` holds the slice's subset of M05 section 7 for the catalogue and connections. It
runs against ``FakeTools`` here and against ``oaf-api``'s static catalogue and ``github_token``
connections (S12). Six names are written: ``test_describe_tool_returns_all_manifest_fields``,
``test_pin_tools_refuses_unknown_version``, ``test_connection_never_returns_secret_value``,
``test_check_usable_refuses_without_use_permission``, ``test_route_specs_carry_handles_not_values``
and ``test_tool_and_connection_errors_have_en_and_es``.

``ToolRunnerSuite`` holds the in-box tool library's names. It runs against ``FakeToolRunner``
here and against ``oaf-box``'s ``BuiltinToolRunner`` (S16), so it never names a fake: the harness
hands the suite a runner and the calls that exercise each case. Three names:
``test_execute_returns_tool_error_as_result_not_exception`` and
``test_execute_marks_outside_results_untrusted`` (section 7), and
``test_failing_tool_returns_error_result_not_raise``, the slice's executable failure case
(oaf-kernel#124: a tool that **raises inside** yields a ``ToolResult`` with ``error`` set and no
exception).

**Phase 3** (P3-0b, oaf-kernel#26) writes every other section 7 name but one, the OpenAPI import
(phase 4, ``DEFERRED``): packages, the trust policy, MCP, connections with OAuth and refresh, the
approval rule, the assistant's run credential and audit in ``M05ToolsSuite``; ``prepare_box``,
schema validation, idempotency keys and ``reconcile`` in ``ToolRunnerSuite``. Six names are
``REAL_ONLY``: what they observe (a process, a box image, the egress proxy, a database role, the
credential's revocation) exists only in a real implementation. Packages are built and signed with
``oaf_kernel.testing.m05_packages``, whose keys are test keys.
"""

import asyncio
import base64
import json
import re
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import timedelta
from pathlib import Path
from typing import Any, Literal, Protocol

import pytest
from pydantic import ValidationError

from oaf_kernel.approval import approval_required
from oaf_kernel.audit import AuditEntry
from oaf_kernel.context import TenantContext
from oaf_kernel.contracts.m05_tools import (
    BUILTIN_TOOL_IDS,
    ERROR_CODES,
    FINGERPRINT_PATTERN,
    OUTCOME_UNKNOWN,
    PLATFORM_PUBLISHER,
    ROUTE_AUTHS,
    UNTRUSTED_RESULT_TOOLS,
    ApiCatalogue,
    ApiCatalogueEntryDetail,
    ApiCatalogueSettingsIn,
    ApprovedPublisher,
    CatalogueImportIn,
    CatalogueOperation,
    ConnectionInfo,
    Connections,
    GetConnection,
    McpServerRouteRequest,
    PackageMount,
    PackageMountsRequest,
    ReconcileOutcome,
    ReportNeedsAttention,
    RequestTokenRefresh,
    RouteSpec,
    TokenRefreshOutcome,
    ToolCall,
    ToolCatalogue,
    ToolDescriptor,
    ToolError,
    ToolQuery,
    ToolRef,
    ToolResult,
    ToolRunner,
    ToolsInternalV1,
    ToolSummary,
    ToolUseSetting,
    TrustPolicy,
    TrustPolicyQuery,
    TrustRoot,
    catalogue_import_hash,
    imported_tool_id,
)
from oaf_kernel.contracts.m09_orchestrator import PackagePin
from oaf_kernel.contracts.m10_runner import AllowedRequest, UpstreamRoute
from oaf_kernel.db import bind_credential
from oaf_kernel.errors import ApiError, assert_known_code, load_messages
from oaf_kernel.packages.verify import revoked_key_ids
from oaf_kernel.pagination import PageParams
from oaf_kernel.testing.harness import (
    REAL_ONLY,
    ContractHarness,
    ContractSuite,
    defer,
    register_suite,
)
from oaf_kernel.testing.m01_identity import DbRefused
from oaf_kernel.testing.m05_packages import (
    OTHER_ROOT,
    TEST_ROOT,
    Member,
    TestKey,
    pack,
    sample_manifest,
    signed_package,
    tree_members,
)

__all__ = [
    "CATALOGUE_SECTION_7",
    "M05ApiCatalogueSuite",
    "M05CatalogueHarness",
    "catalogue_entry",
    "DEFERRED",
    "MCP_HOST",
    "MCP_URL",
    "READ_TOOL",
    "REFUSED_MCP_URLS",
    "WRITE_ACT_TOOL",
    "OAuthCallback",
    "OAuthSetup",
    "Outcome",
    "ProxyFetch",
    "REPOSITORY",
    "TOKEN",
    "M05ToolsHarness",
    "M05ToolsSuite",
    "M05RunnerPackagesHarness",
    "M05RunnerPackagesSuite",
    "RUNNER_PACKAGES_SECTION_7",
    "M05RunnerMcpHarness",
    "M05RunnerMcpSuite",
    "RUNNER_MCP_SECTION_7",
    "M05RunnerAttentionHarness",
    "M05RunnerConnectionAttentionSuite",
    "RUNNER_ATTENTION_SECTION_7",
    "ToolRunnerHarness",
    "ToolRunnerSuite",
]

#: A planted ``github_token`` value: never a credential. Every answer is searched for it.
TOKEN = "ghp_plantedTokenValue0123456789abcdefXYZ"
REPOSITORY = "acme/demo"

#: Section 7 name -> the phase that writes it. Phase 3 (P3-0b) writes every other name; the
#: OpenAPI import is phase 4.
DEFERRED: dict[str, int] = {
    "test_openapi_import_server_host_must_be_in_connection_secret_hosts": 4,
}
defer(DEFERRED, __name__)

#: What exists only in a real implementation: a process that could run package code, a box
#: image's ABI, the egress proxy and database roles. The credential's revocation at token store
#: runs on the fake too since oaf-kernel#187, so one implementation shows the OAuth pair agree.
REAL_ONLY["M05ToolsSuite"] = frozenset(
    {
        "test_install_runs_no_package_code",
        "test_platform_side_fetches_go_only_through_proxy_fetch",
        "test_oauth_code_exchange_goes_through_proxy_in_oauth_exchange_mode_without_tenant_credential",
        "test_job_credential_admitted_only_on_listed_tables",
    }
)
REAL_ONLY["ToolRunnerSuite"] = frozenset({"test_prepare_box_refuses_abi_mismatch"})

#: The approval tests read a real descriptor of each effect from the catalogue (S10-2 tools,
#: present in every implementation).
WRITE_ACT_TOOL = "git.open_pull_request"
READ_TOOL = "files.read"
#: An outside MCP server the harness serves (``serve_mcp``); its host is in no connection's
#: ``secret_hosts`` until a test adds it.
MCP_HOST = "mcp.example.test"
MCP_URL = f"https://{MCP_HOST}/mcp"
#: R18: private, loopback, link-local, cloud-metadata and platform-internal addresses.
REFUSED_MCP_URLS: tuple[str, ...] = (
    "https://10.0.0.5/mcp",
    "https://172.16.0.1/mcp",
    "https://192.168.1.10/mcp",
    "https://127.0.0.1/mcp",
    "https://[::1]/mcp",
    "https://169.254.169.254/latest/meta-data",
    "https://[fe80::1]/mcp",
    "https://metadata.google.internal/mcp",
    "https://oaf-api.internal/mcp",
)


@dataclass(frozen=True)
class Outcome:
    """A public operation's answer as a caller sees it: the new id, or the error."""

    id: str | None = None
    error_code: str | None = None
    status: int | None = None
    message: str | None = None


@dataclass(frozen=True)
class OAuthSetup:
    connection_id: str
    #: The M3 handle of the tenant OAuth app's client secret.
    client_secret_id: str


@dataclass(frozen=True)
class OAuthCallback:
    """``completeConnectionOAuth``'s outcome, with the bound ``job`` credential it used (R28,
    fix round 3) so a test can probe what that credential reaches."""

    error_code: str | None
    credential: TenantContext | None


@dataclass(frozen=True)
class ProxyFetch:
    """One platform-side outbound request, as the egress proxy (``M10.proxy_fetch``) saw it."""

    url: str
    method: str
    #: ``tenant`` (a tenant's MCP import, connection test or refresh) or ``oauth_exchange``.
    mode: str
    through_proxy: bool
    #: Whether a tenant credential travelled with it (never, for ``oauth_exchange``).
    tenant_credential: bool


# S10-2 and S30-5: each built-in tool's effect and connection kind, typed from the contract's
# tables.
_BUILTINS: dict[str, tuple[str, str | None]] = {
    "files.list": ("read", None),
    "files.read": ("read", None),
    "files.write": ("read", None),
    "git.open_pull_request": ("write_act", "github_token"),
    # Slices 3 and 4 (S30-5).
    "github.get_pull_request_files": ("read", "github_token"),
    "github.post_pull_request_review": ("write_act", "github_token"),
}


async def _code(awaitable: object) -> str | None:
    try:
        await awaitable  # type: ignore[misc]
    except ApiError as exc:
        return exc.code
    return None


def _mcp_tool(name: str, properties: dict[str, Any] | None = None) -> dict[str, Any]:
    """One entry of an MCP ``tools/list`` answer."""
    return {
        "name": name,
        "description": f"The {name} tool.",
        "inputSchema": {"type": "object", "properties": properties or {"q": {"type": "string"}}},
    }


def _echo_tool(name: str, schema_version: int) -> dict[str, Any]:
    tool = dict(sample_manifest()["tools"][0])
    tool.update(name=name, schema_version=schema_version)
    return tool


async def _all_tools(harness: "M05ToolsHarness", ctx: TenantContext) -> list[ToolSummary]:
    tools: list[ToolSummary] = []
    cursor: str | None = None
    for _ in range(100):
        page = await harness.tools.find_tools(ctx, ToolQuery(), PageParams(cursor=cursor))
        tools.extend(page.items)
        if (cursor := page.next_cursor) is None:
            return tools
    raise AssertionError("find_tools never stopped paging")


async def _has_tool(harness: "M05ToolsHarness", tool_id: str) -> bool:
    ctx = await harness.context("t1", "session", "builder")
    return any(t.tool_id == tool_id for t in await _all_tools(harness, ctx))


async def _describe(harness: "M05ToolsHarness", tool_id: str) -> ToolDescriptor:
    ctx = await harness.context("t1", "session", "builder")
    return await harness.tools.describe_tool(ctx, ToolRef(tool_id=tool_id, schema_version=1))


async def _install_echo(
    harness: "M05ToolsHarness", tmp_path: Path, version: str, *, schema_version: int
) -> str:
    op = await harness.operator_context()
    manifest = sample_manifest(version=version, tools=[_echo_tool("acme.echo", schema_version)])
    signed = signed_package(tmp_path / version, manifest)
    return await harness.install_package(
        op, signed.archive, [signed.signature], [signed.certificate]
    )


# ---------------------------------------------------------------- catalogue and connections


class M05ToolsHarness(ContractHarness, Protocol):
    """What ``M05ToolsSuite`` needs from an implementation of the slice's M05 subset."""

    tools: ToolCatalogue
    connections: Connections

    async def create_github_connection(
        self, ctx: TenantContext, repository: str, token: str
    ) -> str:
        """``createConnection`` of kind ``github_token`` with ``settings: {repository}`` and
        ``secret: {token}``; the new connection's id. ``ctx`` is its creator."""
        ...

    async def deny_use(self, connection_id: str, ctx: TenantContext) -> None:
        """Arrange that ``ctx``'s subject may read the connection but not use it."""
        ...

    async def run_context(self, tenant: str, connection_ids: list[str]) -> TenantContext:
        """A run credential of ``tenant`` whose scope binds exactly ``connection_ids``."""
        ...

    # --- phase 3 (P3-0b) -------------------------------------------------------------------

    trust: TrustPolicy

    async def operator_context(self) -> TenantContext:
        """The installation operator's session (phase 3: the only one who installs an extension
        and changes the trust policy, P3S-3, R15)."""
        ...

    async def job_context(self, tenant: str) -> TenantContext:
        """A ``job`` credential of ``tenant`` (a watcher poll or the refresh job, ruling R6)."""
        ...

    async def assistant_context(
        self, tenant: str, allowed_operations: frozenset[str]
    ) -> TenantContext:
        """The meta assistant's run credential on behalf of a builder of ``tenant``, admitted only
        for ``allowed_operations`` (public operationIds, R12, R20)."""
        ...

    def own_root_certificate(self, publisher: str, key: TestKey, key_id: str) -> bytes:
        """A publisher key certificate for ``key`` signed by the installation's **own** root
        (``M03.sign``, scope ``installation_root``)."""
        ...

    async def own_root_fingerprint(self) -> str:
        """``root_fingerprint(M03.installation_root_public_key())``."""
        ...

    async def approve_publisher(
        self, ctx: TenantContext, publisher: str, root_fingerprint: str
    ) -> None:
        """``approvePublisher``; raises ``ApiError``."""
        ...

    async def revoke_key(self, ctx: TenantContext, key_id: str) -> str:
        """``revokePublisherKey``: the new root-signed revocation list (the envelope's text)."""
        ...

    async def install_package(
        self, ctx: TenantContext, archive: Path, signatures: list[bytes], certs: list[bytes]
    ) -> str:
        """``installExtensionPackage`` in installation scope; the ``pkg_…`` id. Raises
        ``ApiError``. Before the first install the harness has pinned ``TEST_ROOT`` and approved
        ``PUBLISHER`` for it, as an operator would."""
        ...

    async def serve_mcp(self, url: str, tools: list[dict[str, Any]]) -> None:
        """What the outside MCP server at ``url`` answers to ``tools/list`` from now on."""
        ...

    async def register_mcp(
        self, ctx: TenantContext, url: str, *, connection_id: str | None = None
    ) -> Outcome:
        """``registerMcpServer``: ``Outcome.id`` is the ``mcps_…`` id, or the error is set."""
        ...

    async def refresh_mcp(self, ctx: TenantContext, mcp_server_id: str) -> Outcome:
        """``refreshMcpServer``: ``Outcome.id`` is the new ``snap_…`` id, or the error is set."""
        ...

    async def platform_fetches(self) -> list[ProxyFetch]:
        """Every outbound request the platform made so far, oldest first (the egress proxy's
        log, plus any request that bypassed it, with ``through_proxy=False``)."""
        ...

    async def allow_use(self, connection_id: str, ctx: TenantContext) -> None:
        """Share ``connection.use`` of the connection with ``ctx``'s subject (and nothing else)."""
        ...

    async def create_injectable_connection(self, ctx: TenantContext) -> str:
        """A connection of a kind that may enter the box (``imap_smtp``, P3S-4)."""
        ...

    async def create_oauth_connection(self, ctx: TenantContext) -> OAuthSetup:
        """An OAuth connection on the tenant's own OAuth app (P3S-2), not yet consented."""
        ...

    async def update_connection(
        self,
        ctx: TenantContext,
        connection_id: str,
        *,
        name: str | None = None,
        enters_box: bool | None = None,
        secret_hosts: list[str] | None = None,
    ) -> None:
        """``updateConnection``; raises ``ApiError``."""
        ...

    async def vault_value(self, secret_id: str) -> str | None:
        """What M3 holds under ``secret_id`` (test-only read of the planted value)."""
        ...

    async def oauth_start(self, ctx: TenantContext, connection_id: str) -> str:
        """``startConnectionOAuth`` with ``oauth_app="tenant"``: the ``state`` of the
        ``authorize_url``."""
        ...

    async def oauth_callback(self, state: str, code: str = "code-planted") -> OAuthCallback:
        """``completeConnectionOAuth`` with no credential."""
        ...

    async def oauth_consume(self, state: str) -> OAuthCallback:
        """A39 alone (oaf-kernel#187): consume the flow the ``state`` names and answer the ``job``
        credential bound to it, as ``completeConnectionOAuth`` holds it **before** the code
        exchange. Nothing is exchanged and nothing is stored, so the credential is still live; the
        flow is consumed, so a callback with the same state is refused."""
        ...

    async def secret_access(
        self, ctx: TenantContext, secret_id: str, op: Literal["use", "replace"]
    ) -> str | None:
        """``M03.use_secret`` or ``M03.replace_secret_value`` of ``secret_id`` under ``ctx``:
        ``None`` when admitted, else the error code."""
        ...

    async def set_token_expiry(self, connection_id: str, expires_in: timedelta) -> None:
        """Plant the connection's OAuth access-token expiry, ``expires_in`` from now."""
        ...

    async def enqueue_due_refreshes(self) -> list[str]:
        """Run ``oaf.enqueue_due_oauth_refreshes()``: the connection ids of the jobs it enqueued."""
        ...

    async def events(self, tenant: str, event_type: str) -> list[dict[str, Any]]:
        """Payloads of ``event_type`` in ``tenant``'s outbox, oldest first."""
        ...

    async def audit(self, tenant: str | None) -> list[AuditEntry]:
        """Audit entries of ``tenant``, or of the installation stream for ``None``."""
        ...

    async def db(
        self, role: str, statement: str, params: Mapping[str, Any] | None = None
    ) -> Any:  # raises DbRefused
        ...

    def installs_ran_package_code(self) -> bool:
        """Whether any install so far imported, executed or spawned anything from a package
        (the real harness watches with ``sys.addaudithook``)."""
        ...


@register_suite
class M05ToolsSuite(ContractSuite):
    async def test_describe_tool_returns_all_manifest_fields(
        self, harness: M05ToolsHarness
    ) -> None:
        ctx = await harness.context("t1", "session", "builder")
        for tool_id, (effect, kind) in _BUILTINS.items():
            d = await harness.tools.describe_tool(ctx, ToolRef(tool_id=tool_id, schema_version=1))
            assert (d.tool_id, d.schema_version, d.source) == (tool_id, 1, "builtin")
            assert (d.effect, d.connection_kind) == (effect, kind)
            assert d.name and isinstance(d.input_schema, dict) and isinstance(d.output_schema, dict)
            assert (d.package, d.package_version, d.identity_digest) == (None, None, None)
        assert set(_BUILTINS) == set(BUILTIN_TOOL_IDS)

    async def test_pin_tools_refuses_unknown_version(self, harness: M05ToolsHarness) -> None:
        ctx = await harness.context("t1", "session", "builder")
        pins = await harness.tools.pin_tools(
            ctx, [ToolRef(tool_id=t, schema_version=1) for t in BUILTIN_TOOL_IDS]
        )
        assert [(p.tool_id, p.schema_version) for p in pins] == [(t, 1) for t in BUILTIN_TOOL_IDS]
        assert all((p.package, p.package_version, p.identity_digest) == (None,) * 3 for p in pins)
        unknown_version = harness.tools.pin_tools(
            ctx, [ToolRef(tool_id="files.read", schema_version=999)]
        )
        assert await _code(unknown_version) == "tool.version_not_found"
        unknown_tool = harness.tools.pin_tools(
            ctx, [ToolRef(tool_id="shell.run", schema_version=1)]
        )
        assert await _code(unknown_tool) == "tool.not_found"

    async def test_connection_never_returns_secret_value(self, harness: M05ToolsHarness) -> None:
        ctx = await harness.context("t1", "session", "builder")
        connection_id = await harness.create_github_connection(ctx, REPOSITORY, TOKEN)
        info = await harness.connections.get_connection(ctx, connection_id)
        assert (info.connection_id, info.kind, info.repository) == (
            connection_id,
            "github_token",
            REPOSITORY,
        )
        assert TOKEN not in info.model_dump_json() and TOKEN not in repr(info)

    async def test_check_usable_refuses_without_use_permission(
        self, harness: M05ToolsHarness
    ) -> None:
        owner = await harness.context("t1", "session", "builder")
        connection_id = await harness.create_github_connection(owner, REPOSITORY, TOKEN)
        await harness.connections.check_usable(
            owner, [connection_id], None
        )  # the control: admitted
        other = await harness.context("t1", "api_key", "builder")
        await harness.deny_use(connection_id, other)
        refused = harness.connections.check_usable(other, [connection_id], None)
        assert await _code(refused) == "connection.use_forbidden"

    async def test_route_specs_carry_handles_not_values(self, harness: M05ToolsHarness) -> None:
        owner = await harness.context("t1", "session", "builder")
        bound = await harness.create_github_connection(owner, REPOSITORY, TOKEN)
        unbound = await harness.create_github_connection(owner, "acme/other", TOKEN)
        run = await harness.run_context("t1", [bound])
        specs = {s.template: s for s in await harness.connections.route_specs(run, [bound])}
        assert set(specs) == {"github_api", "github_git"}
        api, git = specs["github_api"], specs["github_git"]
        assert (api.route, git.route) == (f"{bound}.github_api", f"{bound}.github_git")
        assert api.secret_id == git.secret_id and api.secret_id != TOKEN
        # S10-1, per template: upstream, injected header, scheme, encoding, and the secret field
        # of the M3 ``key_value`` secret that is injected (``token``), delivery ``brokered``.
        assert (
            api.base_url,
            str(api.inject_header).lower(),
            api.inject_scheme,
            api.inject_encoding,
            api.secret_field,
            api.delivery,
        ) == ("https://api.github.com", "authorization", "Bearer", "raw", "token", "brokered")
        assert (
            git.base_url,
            str(git.inject_header).lower(),
            git.inject_scheme,
            git.inject_encoding,
            git.secret_field,
            git.delivery,
        ) == (
            "https://github.com",
            "authorization",
            None,
            "basic_x_access_token",
            "token",
            "brokered",
        )
        assert set(api.allowed) == {
            AllowedRequest(
                method="GET",
                path=f"/repos/{REPOSITORY}/pulls",
                query_keys=frozenset({"head", "state"}),
            ),
            AllowedRequest(method="POST", path=f"/repos/{REPOSITORY}/pulls"),
            # S30-6: four more, ``{number}`` left in the path for the broker to match per request.
            AllowedRequest(
                method="GET",
                path=f"/repos/{REPOSITORY}/pulls/{{number}}/files",
                query_keys=frozenset({"per_page", "page"}),
            ),
            AllowedRequest(
                method="GET",
                path=f"/repos/{REPOSITORY}/pulls/{{number}}/reviews",
                query_keys=frozenset({"per_page", "page"}),
            ),
            AllowedRequest(method="POST", path=f"/repos/{REPOSITORY}/pulls/{{number}}/reviews"),
            # oaf-kernel#174: five more, the issue paths the built-in issue tools call.
            AllowedRequest(method="GET", path=f"/repos/{REPOSITORY}/issues/{{number}}"),
            AllowedRequest(
                method="GET",
                path=f"/repos/{REPOSITORY}/issues",
                query_keys=frozenset({"state", "sort", "direction", "per_page", "page"}),
            ),
            AllowedRequest(method="POST", path=f"/repos/{REPOSITORY}/issues"),
            AllowedRequest(
                method="GET",
                path=f"/repos/{REPOSITORY}/issues/{{number}}/comments",
                query_keys=frozenset({"per_page", "page"}),
            ),
            AllowedRequest(method="POST", path=f"/repos/{REPOSITORY}/issues/{{number}}/comments"),
            AllowedRequest(method="GET", path="/user"),
        }
        assert set(git.allowed) == {
            AllowedRequest(
                method="GET",
                path=f"/{REPOSITORY}.git/info/refs",
                query_fixed=(("service", "git-upload-pack"),),
            ),
            AllowedRequest(method="POST", path=f"/{REPOSITORY}.git/git-upload-pack"),
            AllowedRequest(
                method="GET",
                path=f"/{REPOSITORY}.git/info/refs",
                query_fixed=(("service", "git-receive-pack"),),
            ),
            AllowedRequest(method="POST", path=f"/{REPOSITORY}.git/git-receive-pack"),
        }
        for spec in specs.values():
            assert TOKEN not in spec.model_dump_json() and TOKEN not in repr(spec)
            refs_patch: tuple[str, str, list[tuple[str, str]]] = (
                "PATCH",
                f"/repos/{REPOSITORY}/git/refs/heads/main",
                [],
            )
            assert spec.upstream_route().admits(*refs_patch) is False
        # S30-6, through the route the broker builds: ``{number}`` admits one plain number only.
        route = api.upstream_route()
        files = f"/repos/{REPOSITORY}/pulls/{{}}/files"
        assert route.admits("GET", files.format("17"), [("per_page", "100"), ("page", "2")])
        for number in ("0", "01", "12345678901", "1/2", "%31", ""):
            assert route.admits("GET", files.format(number), []) is False, number
        assert route.admits("GET", "/user", [])
        assert route.admits("GET", "/user", [("x", "1")]) is False
        assert route.admits("GET", "/users/someone", []) is False
        # oaf-kernel#174, through the same route: each request the built-in issue tools make.
        issues = f"/repos/{REPOSITORY}/issues"
        listing = [("state", "open"), ("sort", "created"), ("direction", "desc"), ("page", "1")]
        for method, path, query in (
            ("GET", f"{issues}/7", []),
            ("GET", issues, []),
            ("GET", issues, listing),
            ("POST", issues, []),
            ("GET", f"{issues}/7/comments", []),
            ("GET", f"{issues}/7/comments", [("per_page", "100"), ("page", "2")]),
            ("POST", f"{issues}/7/comments", []),
        ):
            assert route.admits(method, path, query), (method, path, query)
        # And nothing beyond them: another repository, an unlisted query key, an edit or a close.
        for method, path, query in (
            ("GET", "/repos/acme/other/issues/7", []),
            ("GET", "/repos/acme/other/issues", []),
            ("POST", "/repos/acme/other/issues/7/comments", []),
            ("GET", issues, [("labels", "bug")]),
            ("GET", f"{issues}/7", [("per_page", "100")]),
            ("POST", issues, [("state", "open")]),
            ("GET", f"{issues}/7/comments", [("since", "2026-01-01")]),
            ("PATCH", f"{issues}/7", []),
            ("GET", f"{issues}/7/labels", []),
            ("GET", f"{issues}/07", []),
            ("GET", "/search/issues", [("q", f"repo:{REPOSITORY}")]),
        ):
            assert route.admits(method, path, query) is False, (method, path, query)
        assert await _code(harness.connections.route_specs(run, [unbound])) == "auth.forbidden"

    async def test_tool_and_connection_errors_have_en_and_es(
        self, harness: M05ToolsHarness
    ) -> None:
        en, es = load_messages("en"), load_messages("es")
        for code in ERROR_CODES:
            assert_known_code(code)
            assert en[code].strip() and es[code].strip() and en[code] != es[code], code

    # ------------------------------------------------------------ phase 3: catalogue

    async def test_find_tools_lists_builtin_and_tenant_tools(
        self, harness: M05ToolsHarness
    ) -> None:
        ctx = await harness.context("t1", "session", "builder")
        await harness.serve_mcp(MCP_URL, [_mcp_tool("lookup")])
        assert (await harness.register_mcp(ctx, MCP_URL)).error_code is None
        listed = await _all_tools(harness, ctx)
        sources = {t.tool_id: t.source for t in listed}
        assert set(BUILTIN_TOOL_IDS) <= set(sources)
        assert all(sources[t] == "builtin" for t in BUILTIN_TOOL_IDS)
        mcp = [t for t in listed if t.source == "mcp"]
        assert len(mcp) == 1 and mcp[0].tool_id.endswith("lookup")
        # P3S-5: an imported tool is write_act unless the builder marked it read.
        assert mcp[0].effect == "write_act"

    async def test_find_tools_never_shows_another_tenants_imports(
        self, harness: M05ToolsHarness
    ) -> None:
        t1 = await harness.context("t1", "session", "builder")
        t2 = await harness.context("t2", "session", "builder")
        await harness.serve_mcp(MCP_URL, [_mcp_tool("lookup")])
        assert (await harness.register_mcp(t1, MCP_URL)).error_code is None
        (imported,) = [t for t in await _all_tools(harness, t1) if t.source == "mcp"]
        assert all(t.source != "mcp" for t in await _all_tools(harness, t2))
        assert all(t.tool_id != imported.tool_id for t in await _all_tools(harness, t2))
        ref = ToolRef(tool_id=imported.tool_id, schema_version=imported.schema_version)
        assert await _code(harness.tools.describe_tool(t2, ref)) == "tool.not_found"
        assert await _code(harness.tools.pin_tools(t2, [ref])) == "tool.not_found"

    async def test_pin_tools_is_stable_after_newer_version_registered(
        self, harness: M05ToolsHarness, tmp_path: Path
    ) -> None:
        ctx = await harness.context("t1", "session", "builder")
        await _install_echo(harness, tmp_path, "1.0.0", schema_version=1)
        ref = ToolRef(tool_id="acme.echo", schema_version=1)
        (pin,) = await harness.tools.pin_tools(ctx, [ref])
        assert (pin.package, pin.package_version) == ("acme/echo", "1.0.0")
        assert pin.identity_digest is not None and pin.identity_digest.startswith("sha256:")
        await _install_echo(harness, tmp_path, "1.1.0", schema_version=2)
        assert (await harness.tools.pin_tools(ctx, [ref]))[0] == pin
        newest = await harness.tools.describe_tool(
            ctx, ToolRef(tool_id="acme.echo", schema_version=2)
        )
        assert newest.package_version == "1.1.0"

    async def test_newer_versions_offers_without_changing_pin(
        self, harness: M05ToolsHarness, tmp_path: Path
    ) -> None:
        ctx = await harness.context("t1", "session", "builder")
        await _install_echo(harness, tmp_path, "1.0.0", schema_version=1)
        (pin,) = await harness.tools.pin_tools(
            ctx, [ToolRef(tool_id="acme.echo", schema_version=1)]
        )
        assert await harness.tools.newer_versions(ctx, [pin]) == []
        await _install_echo(harness, tmp_path, "1.1.0", schema_version=2)
        (offer,) = await harness.tools.newer_versions(ctx, [pin])
        assert offer.current == pin
        assert (offer.newer.schema_version, offer.newer.package_version) == (2, "1.1.0")
        again = await harness.tools.pin_tools(ctx, [ToolRef(tool_id="acme.echo", schema_version=1)])
        assert again == [pin]

    # ------------------------------------------------------------ phase 3: install

    async def test_install_refuses_bad_signature(
        self, harness: M05ToolsHarness, tmp_path: Path
    ) -> None:
        op = await harness.operator_context()
        signed = signed_package(tmp_path, sample_manifest())
        envelope = json.loads(signed.signature)
        sig = bytearray(base64.b64decode(envelope["signatures"][0]["sig"]))
        sig[0] ^= 1
        envelope["signatures"][0]["sig"] = base64.b64encode(bytes(sig)).decode()
        bad = json.dumps(envelope).encode()
        refused = harness.install_package(op, signed.archive, [bad], [signed.certificate])
        assert await _code(refused) == "package.signature_invalid"
        assert not await _has_tool(harness, "acme.echo")
        # The control: the untouched signature installs.
        await harness.install_package(op, signed.archive, [signed.signature], [signed.certificate])
        assert await _has_tool(harness, "acme.echo")

    async def test_install_refuses_tampered_payload(
        self, harness: M05ToolsHarness, tmp_path: Path
    ) -> None:
        op = await harness.operator_context()
        signed = signed_package(tmp_path, sample_manifest())
        members = [
            Member(m.name, m.data + b"#", m.mode) if m.name == "bin/start" else m
            for m in tree_members(sample_manifest())
        ]
        tampered = pack(tmp_path / "tampered.oafx", members)
        refused = harness.install_package(op, tampered, [signed.signature], [signed.certificate])
        assert await _code(refused) == "package.digest_mismatch"
        assert not await _has_tool(harness, "acme.echo")

    async def test_install_refuses_symlink_hardlink_device_and_dotdot_entries(
        self, harness: M05ToolsHarness, tmp_path: Path
    ) -> None:
        op = await harness.operator_context()
        signed = signed_package(tmp_path, sample_manifest())
        bad_entries = {
            "symlink": Member("payload/link", kind="symlink", link="/etc/passwd"),
            "hardlink": Member("payload/hard", kind="hardlink", link="bin/start"),
            "device": Member("payload/null", kind="chr"),
            "dotdot": Member("payload/../../escape", b"x"),
        }
        for name, entry in bad_entries.items():
            archive = pack(tmp_path / f"{name}.oafx", [*tree_members(sample_manifest()), entry])
            refused = harness.install_package(op, archive, [signed.signature], [signed.certificate])
            assert (name, await _code(refused)) == (name, "package.entry_refused")
        assert not await _has_tool(harness, "acme.echo")

    async def test_install_refuses_same_version_different_digest(
        self, harness: M05ToolsHarness, tmp_path: Path
    ) -> None:
        op = await harness.operator_context()
        first = signed_package(tmp_path / "a", sample_manifest())
        await harness.install_package(op, first.archive, [first.signature], [first.certificate])
        # The same bytes again are the same identity: not a conflict.
        await harness.install_package(op, first.archive, [first.signature], [first.certificate])
        other = signed_package(tmp_path / "b", sample_manifest(), extra={"notes.txt": b"other"})
        assert other.identity != first.identity
        refused = harness.install_package(op, other.archive, [other.signature], [other.certificate])
        assert await _code(refused) == "package.version_conflict"

    async def test_install_refuses_untrusted_publisher(
        self, harness: M05ToolsHarness, tmp_path: Path
    ) -> None:
        op = await harness.operator_context()
        # A root nobody pinned.
        foreign = signed_package(tmp_path / "a", sample_manifest(), root=OTHER_ROOT)
        refused = harness.install_package(
            op, foreign.archive, [foreign.signature], [foreign.certificate]
        )
        assert await _code(refused) == "package.untrusted_publisher"
        # A pinned root, but a publisher the operator never approved.
        manifest = sample_manifest(name="evil/echo", tools=[_echo_tool("evil.echo", 1)])
        unapproved = signed_package(tmp_path / "b", manifest, publisher="evil", key_id="evil-1")
        refused = harness.install_package(
            op, unapproved.archive, [unapproved.signature], [unapproved.certificate]
        )
        assert await _code(refused) == "package.untrusted_publisher"
        assert not await _has_tool(harness, "acme.echo")

    async def test_install_refuses_a_tool_that_shadows_a_builtin(
        self, harness: M05ToolsHarness, tmp_path: Path
    ) -> None:
        """Review round 2: an extension never replaces a built-in's descriptor."""
        op = await harness.operator_context()
        before = await _describe(harness, READ_TOOL)
        shadow = sample_manifest(tools=[_echo_tool(READ_TOOL, 1)])
        signed = signed_package(tmp_path, shadow)
        refused = harness.install_package(
            op, signed.archive, [signed.signature], [signed.certificate]
        )
        assert await _code(refused) == "package.manifest_invalid"
        assert await _describe(harness, READ_TOOL) == before

    async def test_install_refuses_a_tool_owned_by_another_publisher(
        self, harness: M05ToolsHarness, tmp_path: Path
    ) -> None:
        """Review round 2: a tool belongs to its publisher; another publisher cannot name it."""
        op = await harness.operator_context()
        await _install_echo(harness, tmp_path / "acme", "1.0.0", schema_version=1)
        await harness.approve_publisher(op, "globex", TEST_ROOT.fingerprint)
        for version, tool in (("1.0.0", "acme.echo"), ("1.0.1", "acme.other")):
            manifest = sample_manifest(
                name="globex/echo", version=version, tools=[_echo_tool(tool, 1)]
            )
            signed = signed_package(
                tmp_path / f"globex-{version}", manifest, key_id="globex-1", publisher="globex"
            )
            refused = harness.install_package(
                op, signed.archive, [signed.signature], [signed.certificate]
            )
            assert (tool, await _code(refused)) == (tool, "package.manifest_invalid")
        echo = await _describe(harness, "acme.echo")
        assert echo.package == "acme/echo"

    async def test_install_runs_no_package_code(
        self, harness: M05ToolsHarness, tmp_path: Path
    ) -> None:
        op = await harness.operator_context()
        canary = tmp_path / "canary"
        code = f"open({str(canary)!r}, 'w').write('ran')\n".encode()
        signed = signed_package(
            tmp_path / "p",
            sample_manifest(),
            extra={"acme_echo/__init__.py": code, "setup.py": code, "conftest.py": code},
        )
        await harness.install_package(op, signed.archive, [signed.signature], [signed.certificate])
        assert not canary.exists()
        assert harness.installs_ran_package_code() is False

    # ------------------------------------------------------------ phase 3: approval (6.5)

    async def test_approval_required_by_default_for_write_act(
        self, harness: M05ToolsHarness
    ) -> None:
        tool = await _describe(harness, WRITE_ACT_TOOL)
        assert tool.effect == "write_act"
        assert approval_required(tool, ToolUseSetting(), False) is True
        assert approval_required(tool, ToolUseSetting(), True) is True
        assert approval_required(tool, ToolUseSetting(approval_off=True), False) is False

    async def test_approval_off_is_overridden_after_untrusted_input(
        self, harness: M05ToolsHarness
    ) -> None:
        tool = await _describe(harness, WRITE_ACT_TOOL)
        off = ToolUseSetting(approval_off=True, safe_after_untrusted=False)
        assert approval_required(tool, off, False) is False
        assert approval_required(tool, off, True) is True

    async def test_safe_after_untrusted_keeps_approval_off(self, harness: M05ToolsHarness) -> None:
        tool = await _describe(harness, WRITE_ACT_TOOL)
        safe = ToolUseSetting(approval_off=True, safe_after_untrusted=True)
        assert approval_required(tool, safe, True) is False
        # "Safe after untrusted" does not turn approval off by itself.
        assert approval_required(tool, ToolUseSetting(safe_after_untrusted=True), True) is True

    async def test_read_tool_never_requires_approval(self, harness: M05ToolsHarness) -> None:
        tool = await _describe(harness, READ_TOOL)
        assert tool.effect == "read"
        for off in (False, True):
            for safe in (False, True):
                use = ToolUseSetting(approval_off=off, safe_after_untrusted=safe)
                for untrusted in (False, True):
                    assert approval_required(tool, use, untrusted) is False

    # ------------------------------------------------------------ phase 3: MCP servers

    async def test_mcp_refresh_creates_new_versions_and_keeps_old(
        self, harness: M05ToolsHarness
    ) -> None:
        ctx = await harness.context("t1", "session", "builder")
        await harness.serve_mcp(MCP_URL, [_mcp_tool("lookup"), _mcp_tool("stable")])
        registered = await harness.register_mcp(ctx, MCP_URL)
        assert registered.error_code is None and registered.id is not None
        before = {t.tool_id: t for t in await _all_tools(harness, ctx) if t.source == "mcp"}
        lookup = next(t for t in before if t.endswith("lookup"))
        (pin,) = await harness.tools.pin_tools(ctx, [ToolRef(tool_id=lookup, schema_version=1)])
        changed = _mcp_tool("lookup", {"q": {"type": "string"}, "limit": {"type": "integer"}})
        await harness.serve_mcp(MCP_URL, [changed, _mcp_tool("stable")])
        refreshed = await harness.refresh_mcp(ctx, registered.id)
        assert refreshed.error_code is None
        after = {t.tool_id: t for t in await _all_tools(harness, ctx) if t.source == "mcp"}
        assert after[lookup].schema_version == 2
        stable = next(t for t in after if t.endswith("stable"))
        assert after[stable].schema_version == before[stable].schema_version == 1
        old = await harness.tools.describe_tool(ctx, ToolRef(tool_id=lookup, schema_version=1))
        assert set(old.input_schema.get("properties", {})) == {"q"}
        assert (
            await harness.tools.pin_tools(ctx, [ToolRef(tool_id=lookup, schema_version=1)])
        ) == [pin]

    async def test_mcp_registration_refuses_private_loopback_link_local_metadata_and_internal_addresses(  # noqa: E501
        self, harness: M05ToolsHarness
    ) -> None:
        ctx = await harness.context("t1", "session", "builder")
        for url in REFUSED_MCP_URLS:
            await harness.serve_mcp(url, [_mcp_tool("lookup")])  # it would answer, if reached
            outcome = await harness.register_mcp(ctx, url)
            assert (url, outcome.error_code, outcome.status) == (url, "mcp_server.unreachable", 502)
            assert outcome.id is None
        assert all(t.source != "mcp" for t in await _all_tools(harness, ctx))

    async def test_mcp_refused_and_unreachable_answer_the_same_error(
        self, harness: M05ToolsHarness
    ) -> None:
        ctx = await harness.context("t1", "session", "builder")
        await harness.serve_mcp("https://10.0.0.5/mcp", [_mcp_tool("lookup")])
        a = await harness.register_mcp(ctx, "https://10.0.0.5/mcp")
        b = await harness.register_mcp(ctx, "https://unreachable.example/mcp")
        assert (
            (a.error_code, a.status) == (b.error_code, b.status) == ("mcp_server.unreachable", 502)
        )
        assert a.message == b.message and a.message
        # Only a non-https address is told apart (url_invalid).
        c = await harness.register_mcp(ctx, "http://mcp.example.test/mcp")
        assert (c.error_code, c.status) == ("mcp_server.url_invalid", 400)

    async def test_platform_side_fetches_go_only_through_proxy_fetch(
        self, harness: M05ToolsHarness
    ) -> None:
        ctx = await harness.context("t1", "session", "admin")
        await harness.serve_mcp(MCP_URL, [_mcp_tool("lookup")])
        registered = await harness.register_mcp(ctx, MCP_URL)
        assert registered.id is not None
        await harness.refresh_mcp(ctx, registered.id)
        setup = await harness.create_oauth_connection(ctx)
        state = await harness.oauth_start(ctx, setup.connection_id)
        assert (await harness.oauth_callback(state)).error_code is None
        await harness.connections.refresh_access_token(
            await harness.job_context("t1"), setup.connection_id
        )
        fetches = await harness.platform_fetches()
        assert {f.mode for f in fetches} >= {"tenant", "oauth_exchange"}
        assert len(fetches) >= 4
        assert all(f.through_proxy for f in fetches)

    # ------------------------------------------------------------ phase 3: connections

    async def test_connection_create_stores_secret_through_vault(
        self, harness: M05ToolsHarness
    ) -> None:
        ctx = await harness.context("t1", "session", "builder")
        connection_id = await harness.create_github_connection(ctx, REPOSITORY, TOKEN)
        info = await harness.connections.get_connection(ctx, connection_id)
        assert info.secret_id != TOKEN and TOKEN not in info.model_dump_json()
        assert await harness.vault_value(info.secret_id) == TOKEN
        for entry in await harness.audit("t1"):
            assert TOKEN not in entry.model_dump_json()
        for payload in await harness.events("t1", "tools.connection.created"):
            assert TOKEN not in json.dumps(payload)

    async def test_see_settings_without_use_permission_is_refused_at_publish(
        self, harness: M05ToolsHarness
    ) -> None:
        owner = await harness.context("t1", "session", "builder")
        connection_id = await harness.create_github_connection(owner, REPOSITORY, TOKEN)
        reader = await harness.context("t1", "session", "builder")
        await harness.deny_use(connection_id, reader)
        seen = await harness.connections.get_connection(reader, connection_id)
        assert seen.repository == REPOSITORY  # connection.read: the settings are visible
        refused = harness.connections.check_usable(reader, [connection_id], None)
        assert await _code(refused) == "connection.use_forbidden"

    async def test_enters_box_needs_tenant_admin(self, harness: M05ToolsHarness) -> None:
        builder = await harness.context("t1", "session", "builder")
        admin = await harness.context("t1", "session", "admin")
        injectable = await harness.create_injectable_connection(builder)
        refused = harness.update_connection(builder, injectable, enters_box=True)
        assert await _code(refused) == "connection.enters_box_admin_only"
        assert (await harness.connections.get_connection(admin, injectable)).enters_box is False
        await harness.update_connection(admin, injectable, enters_box=True)
        assert (await harness.connections.get_connection(admin, injectable)).enters_box is True
        github = await harness.create_github_connection(builder, REPOSITORY, TOKEN)
        never = harness.update_connection(admin, github, enters_box=True)
        assert await _code(never) == "connection.kind_cannot_enter_box"

    async def test_check_bindable_refuses_enters_box_on_remote_runner(
        self, harness: M05ToolsHarness
    ) -> None:
        admin = await harness.context("t1", "session", "admin")
        injectable = await harness.create_injectable_connection(admin)
        await harness.update_connection(admin, injectable, enters_box=True)
        github = await harness.create_github_connection(admin, REPOSITORY, TOKEN)
        await harness.connections.check_bindable_on_runner(admin, [injectable, github], False)
        await harness.connections.check_bindable_on_runner(admin, [github], True)
        refused = harness.connections.check_bindable_on_runner(admin, [github, injectable], True)
        assert await _code(refused) == "connection.enters_box_on_remote_runner"

    async def test_report_needs_attention_emits_event(self, harness: M05ToolsHarness) -> None:
        owner = await harness.context("t1", "session", "builder")
        connection_id = await harness.create_github_connection(owner, REPOSITORY, TOKEN)
        run = await harness.run_context("t1", [connection_id])
        await harness.connections.report_needs_attention(run, connection_id, "revoked")
        events = await harness.events("t1", "tools.connection.needs_attention")
        assert events == [{"connection_id": connection_id, "reason_code": "revoked"}]
        status = (await harness.connections.get_connection(owner, connection_id)).status
        assert status == "needs_attention"
        assert await harness.events("t2", "tools.connection.needs_attention") == []

    async def test_route_specs_name_auth_oauth_or_api_key_for_every_route(
        self, harness: M05ToolsHarness
    ) -> None:
        """Amended 2026-11-20, oaf-runner#5: every route spec names what a 401 on it means, and
        the broker's ``UpstreamRoute`` carries the same value. ``github_token`` is ``api_key``; an
        OAuth kind whose consented token is brokered is ``oauth``."""
        owner = await harness.context("t1", "session", "builder")
        github = await harness.create_github_connection(owner, REPOSITORY, TOKEN)
        setup = await harness.create_oauth_connection(owner)
        state = await harness.oauth_start(owner, setup.connection_id)
        assert (await harness.oauth_callback(state)).error_code is None  # consented: a token
        run = await harness.run_context("t1", [github, setup.connection_id])
        specs = await harness.connections.route_specs(run, [github, setup.connection_id])
        seen: dict[str, set[str]] = {}
        for spec in specs:
            assert spec.auth in ROUTE_AUTHS, spec.route
            assert spec.upstream_route().auth == spec.auth, spec.route
            seen.setdefault(spec.connection_id, set()).add(spec.auth)
        assert seen == {github: {"api_key"}, setup.connection_id: {"oauth"}}

    async def test_route_spec_without_auth_does_not_validate(
        self, harness: M05ToolsHarness
    ) -> None:
        """The negative control of the field (oaf-runner#5): there is no default, so a spec, or
        the connection route built from one, that omits ``auth`` or names anything else is a
        validation error -- never a silent ``api_key`` that opts an OAuth connection out."""
        owner = await harness.context("t1", "session", "builder")
        github = await harness.create_github_connection(owner, REPOSITORY, TOKEN)
        run = await harness.run_context("t1", [github])
        spec = (await harness.connections.route_specs(run, [github]))[0]
        whole = spec.model_dump()
        assert RouteSpec.model_validate(whole) == spec  # the control: the whole spec validates
        without = {k: v for k, v in whole.items() if k != "auth"}
        with pytest.raises(ValidationError):
            RouteSpec.model_validate(without)
        for bad in ("basic", "OAUTH", "", None):
            with pytest.raises(ValidationError):
                RouteSpec.model_validate({**whole, "auth": bad})
        route = spec.upstream_route().model_dump()
        UpstreamRoute.model_validate(route)
        with pytest.raises(ValidationError):
            UpstreamRoute.model_validate({k: v for k, v in route.items() if k != "auth"})

    async def test_mcp_registration_refuses_connection_secret_for_host_outside_secret_hosts(
        self, harness: M05ToolsHarness
    ) -> None:
        ctx = await harness.context("t1", "session", "builder")
        connection_id = await harness.create_github_connection(ctx, REPOSITORY, TOKEN)
        await harness.serve_mcp(MCP_URL, [_mcp_tool("lookup")])
        before = len(await harness.platform_fetches())
        outcome = await harness.register_mcp(ctx, MCP_URL, connection_id=connection_id)
        assert (outcome.error_code, outcome.status) == ("connection.host_not_allowed", 403)
        assert len(await harness.platform_fetches()) == before  # refused before any fetch
        # The control: the creator adds the host, and the same registration goes through.
        await harness.update_connection(
            ctx, connection_id, secret_hosts=["api.github.com", "github.com", MCP_HOST]
        )
        allowed = await harness.register_mcp(ctx, MCP_URL, connection_id=connection_id)
        assert allowed.error_code is None

    async def test_builder_with_only_use_cannot_add_secret_host(
        self, harness: M05ToolsHarness
    ) -> None:
        creator = await harness.context("t1", "session", "builder")
        connection_id = await harness.create_github_connection(creator, REPOSITORY, TOKEN)
        user = await harness.context("t1", "session", "builder")
        await harness.allow_use(connection_id, user)
        await harness.connections.check_usable(user, [connection_id], None)  # the user may use it
        hosts = ["api.github.com", "github.com", "attacker.example"]
        refused = harness.update_connection(user, connection_id, secret_hosts=hosts)
        assert await _code(refused) == "connection.hosts_admin_only"
        info = await harness.connections.get_connection(creator, connection_id)
        assert "attacker.example" not in info.secret_hosts
        await harness.update_connection(creator, connection_id, secret_hosts=hosts[:2] + [MCP_HOST])
        info = await harness.connections.get_connection(creator, connection_id)
        assert MCP_HOST in info.secret_hosts

    # ------------------------------------------------------------ phase 3: OAuth (R28, R6)

    async def test_oauth_callback_refuses_unknown_or_expired_state(
        self, harness: M05ToolsHarness
    ) -> None:
        ctx = await harness.context("t1", "session", "admin")
        setup = await harness.create_oauth_connection(ctx)
        unknown = await harness.oauth_callback("state-nobody-issued")
        assert (unknown.error_code, unknown.credential) == ("connection.oauth_state_invalid", None)
        state = await harness.oauth_start(ctx, setup.connection_id)
        await harness.advance(timedelta(days=1))
        expired = await harness.oauth_callback(state)
        assert (expired.error_code, expired.credential) == ("connection.oauth_state_invalid", None)
        fresh = await harness.oauth_start(ctx, setup.connection_id)
        assert (await harness.oauth_callback(fresh)).error_code is None  # the control

    async def test_oauth_callback_state_is_single_use(self, harness: M05ToolsHarness) -> None:
        ctx = await harness.context("t1", "session", "admin")
        setup = await harness.create_oauth_connection(ctx)
        state = await harness.oauth_start(ctx, setup.connection_id)
        first = await harness.oauth_callback(state)
        assert first.error_code is None and first.credential is not None
        replay = await harness.oauth_callback(state)
        assert (replay.error_code, replay.credential) == ("connection.oauth_state_invalid", None)

    async def test_oauth_callback_credential_reaches_only_its_flows_secrets(
        self, harness: M05ToolsHarness
    ) -> None:
        """The bound credential's reach is probed **while it is live**: after A39 consumed the
        flow and before the token store (``oauth_consume``), since the store spends it
        (``test_oauth_callback_credential_revoked_after_token_store``; oaf-kernel#187)."""
        ctx = await harness.context("t1", "session", "admin")
        setup = await harness.create_oauth_connection(ctx)
        other = await harness.create_github_connection(ctx, REPOSITORY, TOKEN)
        other_secret = (await harness.connections.get_connection(ctx, other)).secret_id
        conn_secret = (await harness.connections.get_connection(ctx, setup.connection_id)).secret_id
        state = await harness.oauth_start(ctx, setup.connection_id)
        before = len(await harness.platform_fetches())
        consumed = await harness.oauth_consume(state)
        cred = consumed.credential
        assert consumed.error_code is None and cred is not None and cred.credential == "job"
        assert len(await harness.platform_fetches()) == before  # nothing exchanged yet
        assert await harness.secret_access(cred, setup.client_secret_id, "use") is None
        assert await harness.secret_access(cred, other_secret, "use") == "auth.forbidden"
        assert await harness.secret_access(cred, other_secret, "replace") == "auth.forbidden"
        assert (
            await harness.secret_access(cred, setup.client_secret_id, "replace") == "auth.forbidden"
        )
        assert await harness.secret_access(cred, conn_secret, "use") == "auth.forbidden"
        # Still live after the refusals: the control reads the client secret again.
        assert await harness.secret_access(cred, setup.client_secret_id, "use") is None
        # The flow is consumed: the same state completes nothing.
        replay = await harness.oauth_callback(state)
        assert (replay.error_code, replay.credential) == ("connection.oauth_state_invalid", None)

    async def test_oauth_callback_credential_revoked_after_token_store(
        self, harness: M05ToolsHarness
    ) -> None:
        ctx = await harness.context("t1", "session", "admin")
        setup = await harness.create_oauth_connection(ctx)
        conn_secret = (await harness.connections.get_connection(ctx, setup.connection_id)).secret_id
        callback = await harness.oauth_callback(await harness.oauth_start(ctx, setup.connection_id))
        assert callback.credential is not None
        # The callback stored the tokens with it; it is single use, so it is gone now.
        assert await harness.secret_access(callback.credential, conn_secret, "replace") is not None
        assert (
            await harness.secret_access(callback.credential, setup.client_secret_id, "use")
            is not None
        )

    async def test_oauth_code_exchange_goes_through_proxy_in_oauth_exchange_mode_without_tenant_credential(  # noqa: E501
        self, harness: M05ToolsHarness
    ) -> None:
        ctx = await harness.context("t1", "session", "admin")
        setup = await harness.create_oauth_connection(ctx)
        before = len(await harness.platform_fetches())
        callback = await harness.oauth_callback(await harness.oauth_start(ctx, setup.connection_id))
        assert callback.error_code is None
        exchange = (await harness.platform_fetches())[before:]
        assert [(f.mode, f.method, f.through_proxy, f.tenant_credential) for f in exchange] == [
            ("oauth_exchange", "POST", True, False)
        ]

    async def test_oauth_refresh_runs_as_job_credential(self, harness: M05ToolsHarness) -> None:
        ctx = await harness.context("t1", "session", "admin")
        setup = await harness.create_oauth_connection(ctx)
        await harness.oauth_callback(await harness.oauth_start(ctx, setup.connection_id))
        for kind in ("session", "api_key", "run"):
            other = await harness.context("t1", kind, "admin")
            refused = harness.connections.refresh_access_token(other, setup.connection_id)
            assert await _code(refused) in (
                "auth.credential_kind_not_accepted",
                "auth.forbidden",
            ), kind
        await harness.connections.refresh_access_token(
            await harness.job_context("t1"), setup.connection_id
        )

    async def test_due_oauth_refreshes_enqueue_one_job_per_expiring_connection(
        self, harness: M05ToolsHarness
    ) -> None:
        ctx = await harness.context("t1", "session", "admin")
        soon = (await harness.create_oauth_connection(ctx)).connection_id
        later = (await harness.create_oauth_connection(ctx)).connection_id
        edge = (await harness.create_oauth_connection(ctx)).connection_id
        await harness.set_token_expiry(soon, timedelta(minutes=5))
        await harness.set_token_expiry(edge, timedelta(minutes=9, seconds=50))
        await harness.set_token_expiry(later, timedelta(minutes=30))
        assert sorted(await harness.enqueue_due_refreshes()) == sorted([soon, edge])
        assert await harness.enqueue_due_refreshes() == []  # one job per connection, not two

    async def test_get_connection_accepts_watcher_job_credential(
        self, harness: M05ToolsHarness
    ) -> None:
        owner = await harness.context("t1", "session", "builder")
        connection_id = await harness.create_github_connection(owner, REPOSITORY, TOKEN)
        job = await harness.job_context("t1")
        info = await harness.connections.get_connection(job, connection_id)
        assert info.connection_id == connection_id and TOKEN not in info.model_dump_json()
        other = await harness.job_context("t2")
        assert await _code(harness.connections.get_connection(other, connection_id)) == (
            "connection.not_found"
        )

    async def test_job_credential_admitted_only_on_listed_tables(
        self, harness: M05ToolsHarness
    ) -> None:
        for table in ("connections", "oauth_apps", "outbox"):
            await harness.db("job", f"select count(*) from m05_tools.{table}", None)
        for table in (
            "tenant_packages",
            "tenant_tool_versions",
            "mcp_servers",
            "mcp_snapshots",
            "openapi_imports",
            "openapi_snapshots",
            "oauth_flows",
        ):
            with pytest.raises(DbRefused):
                await harness.db("job", f"select count(*) from m05_tools.{table}", None)

    async def test_assistant_run_credential_lists_tools_and_connections_only_within_allowed_operations(  # noqa: E501
        self, harness: M05ToolsHarness
    ) -> None:
        owner = await harness.context("t1", "session", "builder")
        connection_id = await harness.create_github_connection(owner, REPOSITORY, TOKEN)
        lists_only = await harness.assistant_context("t1", frozenset({"listTools"}))
        listed = await harness.tools.find_tools(lists_only, ToolQuery(), PageParams())
        assert listed.items
        ref = ToolRef(tool_id=READ_TOOL, schema_version=1)
        assert await _code(harness.tools.describe_tool(lists_only, ref)) == "auth.forbidden"
        assert await _code(harness.connections.get_connection(lists_only, connection_id)) == (
            "auth.forbidden"
        )
        none = await harness.assistant_context("t1", frozenset())
        assert await _code(harness.tools.find_tools(none, ToolQuery(), PageParams())) == (
            "auth.forbidden"
        )
        both = await harness.assistant_context("t1", frozenset({"listTools", "getToolVersion"}))
        assert (await harness.tools.describe_tool(both, ref)).tool_id == READ_TOOL

    # ------------------------------------------------------------ phase 3: trust (R15, R5)

    async def test_trust_policy_defaults_to_own_root_and_platform_publisher(
        self, harness: M05ToolsHarness
    ) -> None:
        policy = await harness.trust.get_trust_policy()
        own = await harness.own_root_fingerprint()
        assert own in policy.pinned_roots
        assert PLATFORM_PUBLISHER in {a.publisher for a in policy.approved_publishers}
        assert all(re.fullmatch(FINGERPRINT_PATTERN, f) for f in policy.pinned_roots)

    async def test_trust_changes_need_operator_and_are_audited_in_installation_stream(
        self, harness: M05ToolsHarness
    ) -> None:
        own = await harness.own_root_fingerprint()
        admin = await harness.context("t1", "session", "owner")
        refused = harness.approve_publisher(admin, "globex", own)
        assert await _code(refused) == "auth.forbidden"
        assert await _code(harness.revoke_key(admin, "globex-1")) == "auth.forbidden"
        before = len(await harness.audit(None))
        op = await harness.operator_context()
        await harness.approve_publisher(op, "globex", own)
        policy = await harness.trust.get_trust_policy()
        assert (
            ApprovedPublisher(publisher="globex", root_fingerprint=own)
            in policy.approved_publishers
        )
        await harness.revoke_key(op, "globex-1")
        added = (await harness.audit(None))[before:]
        assert len(added) >= 2 and all(e.scope == "installation" for e in added)
        assert all(e.tenant_id is None for e in added)
        assert await _code(harness.approve_publisher(op, "globex", "sha256:" + "0" * 64)) == (
            "trust.root_not_found"
        )

    async def test_revocation_list_is_root_signed_and_refuses_revoked_key(
        self, harness: M05ToolsHarness, tmp_path: Path
    ) -> None:
        op = await harness.operator_context()
        own = await harness.own_root_fingerprint()
        await harness.approve_publisher(op, "globex", own)
        key = TestKey("publisher:globex:globex-1")
        cert = harness.own_root_certificate("globex", key, "globex-1")
        manifest = sample_manifest(name="globex/echo", tools=[_echo_tool("globex.echo", 1)])
        first = signed_package(
            tmp_path / "a", manifest, key=key, key_id="globex-1", publisher="globex"
        )
        await harness.install_package(op, first.archive, [first.signature], [cert])  # the control
        signed_list = await harness.revoke_key(op, "globex-1")
        # Root-signed: it verifies against the pinned own root, and revokes the key.
        policy = await harness.trust.get_trust_policy()
        revoked, broken = revoked_key_ids(
            TrustRoot(pinned_roots=frozenset({own}), revocation_lists={own: signed_list})
        )
        assert "globex-1" in revoked.get(own, frozenset()) and not broken
        assert policy.revocation_lists.get(own) == signed_list
        newer = sample_manifest(
            name="globex/echo", version="1.0.1", tools=[_echo_tool("globex.echo", 1)]
        )
        second = signed_package(
            tmp_path / "b", newer, key=key, key_id="globex-1", publisher="globex"
        )
        refused = harness.install_package(op, second.archive, [second.signature], [cert])
        assert await _code(refused) == "package.untrusted_publisher"

    # ------------------------------------------------------------ phase 3: audit

    async def test_every_change_is_audited(self, harness: M05ToolsHarness, tmp_path: Path) -> None:
        admin = await harness.context("t1", "session", "admin")
        connection_id = await harness.create_github_connection(admin, REPOSITORY, TOKEN)
        await harness.update_connection(admin, connection_id, name="renamed")
        await harness.connections.report_needs_attention(admin, connection_id, "test_failed")
        await harness.serve_mcp(MCP_URL, [_mcp_tool("lookup")])
        assert (await harness.register_mcp(admin, MCP_URL)).error_code is None
        tenant = await harness.audit("t1")
        targets = [(e.target_kind, e.target_id) for e in tenant if e.target_id == connection_id]
        assert len(targets) >= 3, "create, update and needs-attention each leave an entry"
        assert any(e.target_kind == "mcp_server" for e in tenant)
        assert all(e.scope == "tenant" and e.tenant_id == "t1" for e in tenant)
        await _install_echo(harness, tmp_path, "1.0.0", schema_version=1)
        assert any(e.target_kind == "extension_package" for e in await harness.audit(None))


# ---------------------------------------------------------------- the in-box tool library


class ToolRunnerHarness(Protocol):
    """What ``ToolRunnerSuite`` needs from a ``ToolRunner`` implementation."""

    kind: Literal["fake", "in_process", "http"]
    runner: ToolRunner

    def raising_call(self, tool_id: str) -> tuple[ToolCall, str]:
        """A call of ``tool_id`` (one of the ``UNTRUSTED_RESULT_TOOLS``) during which the
        tool **raises an exception inside** the runner, and a piece of text the exception carries,
        which must not reach the result."""
        ...

    def failing_call(self) -> tuple[ToolCall, str]:
        """A call the tool fails on by design, and the error code it returns (for the built-in
        tools, ``tool.path_outside_workspace`` for ``files.read`` of ``../x`` will do)."""
        ...

    def success_call(self, tool_id: str) -> ToolCall:
        """A call of ``tool_id`` (one of ``BUILTIN_TOOL_IDS``) that succeeds: for example
        ``files.read`` of a file in the checkout, ``git.open_pull_request`` on a branch with a
        change, against the fake forge."""
        ...

    def error_call(self, tool_id: str) -> ToolCall:
        """A call of ``tool_id`` (one of the ``UNTRUSTED_RESULT_TOOLS``) that the tool fails
        and returns as an error: for example ``files.read`` of ``../x``, ``git.open_pull_request``
        on an untouched branch (``git.nothing_to_commit``), ``github.get_pull_request_files`` of a
        pull request that does not exist (``github.not_found``)."""
        ...

    # --- phase 3 (P3-0b) ---

    trust: TrustRoot

    def trusted_mount(self) -> PackageMount:
        """A mount whose archive matches its identity and carries a signature ``trust`` accepts."""
        ...

    def tampered_mount(self) -> PackageMount:
        """A mount whose archive no longer matches the identity its signature covers."""
        ...

    def mismatched_mount(self) -> PackageMount:
        """A signed mount whose code does not match its manifest (an entry point missing)."""
        ...

    def abi_mismatched_mount(self) -> PackageMount:
        """A signed mount built for another Python or ABI than the box image."""
        ...

    def schema_calls(self) -> tuple[ToolCall, ToolCall]:
        """A call whose input breaks its tool's input schema, and a call whose tool returns
        output that breaks its output schema."""
        ...

    def idempotency_calls(self, key: str) -> tuple[ToolCall, ToolCall]:
        """A successful call carrying ``key`` of a tool that accepts an idempotency key, and one
        carrying ``key`` of a tool that does not."""
        ...

    def received_idempotency_key(self, tool_id: str) -> str | None:
        """The idempotency key the tool itself received on its last call, if any."""
        ...

    def reconcile_calls(self) -> tuple[ToolCall, ToolCall]:
        """A call of a tool whose manifest names no reconcile operation, and one of a tool that
        names one."""
        ...

    # --- OpenAgenticFramework#629 ---

    def unknown_outcome_call(self) -> tuple[ToolRunner, ToolCall]:
        """A write/act call the runner dispatches and cannot establish the outcome of, reported as
        a **result** (a 5xx answer, or an answer that cannot be read), with the runner that makes
        it: an in-box library may report one this way for some of its tools only."""
        ...


def _is_an_error_result(result: object) -> ToolResult:
    assert isinstance(result, ToolResult), f"execute returned {type(result).__name__}"
    assert result.error is not None and result.output is None
    assert_known_code(result.error.code)
    return result


#: The untrusted tools of the static catalogue (S10-2, S30-5), which every ``ToolRunner`` serves.
#: The rest of ``UNTRUSTED_RESULT_TOOLS`` are ``oaf/builtin`` package tools
#: (OpenAgenticFramework#598, A3), run in oaf-box.
_STATIC_UNTRUSTED: list[str] = sorted(UNTRUSTED_RESULT_TOOLS & set(BUILTIN_TOOL_IDS))


@register_suite
class ToolRunnerSuite(ContractSuite):
    async def test_failing_tool_returns_error_result_not_raise(
        self, harness: ToolRunnerHarness
    ) -> None:
        for tool_id in _STATIC_UNTRUSTED:
            call, raised_text = harness.raising_call(tool_id)
            assert call.tool_id == tool_id, f"asked for {tool_id}, given {call.tool_id}"
            result = _is_an_error_result(await harness.runner.execute(call))  # nothing escapes
            assert raised_text not in result.model_dump_json()
            # S10-2, S30-5: these are untrusted on any result, an internal failure included.
            assert (tool_id, result.untrusted) == (tool_id, True)

    async def test_execute_returns_tool_error_as_result_not_exception(
        self, harness: ToolRunnerHarness
    ) -> None:
        call, code = harness.failing_call()
        result = _is_an_error_result(await harness.runner.execute(call))
        assert result.error is not None and result.error.code == code

    async def test_execute_marks_outside_results_untrusted(
        self, harness: ToolRunnerHarness
    ) -> None:
        """S10-2 and S30-5: ``files.list``, ``files.read``, ``git.open_pull_request`` and both
        ``github.*`` tools are untrusted on success **and** on error; ``files.write`` returns only
        what it wrote and is not. The four web tools of ``oaf/builtin`` (OpenAgenticFramework#598,
        A3) are in the set too; they are package tools, so oaf-box's
        ``test_web_tool_results_are_untrusted_success_or_error`` runs them, not this suite."""
        assert set(UNTRUSTED_RESULT_TOOLS) == {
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
        # The loop below runs the five static tools; an empty or short list would check nothing.
        assert len(_STATIC_UNTRUSTED) == 5
        for tool_id in _STATIC_UNTRUSTED:
            ok_call, error_call = harness.success_call(tool_id), harness.error_call(tool_id)
            # The harness must hand back a call of the tool asked for, or the check is of another.
            assert (ok_call.tool_id, error_call.tool_id) == (tool_id, tool_id)
            ok = await harness.runner.execute(ok_call)
            assert (tool_id, ok.error, ok.output is not None) == (tool_id, None, True), ok
            assert (tool_id, ok.untrusted) == (tool_id, True)
            failed = await harness.runner.execute(error_call)
            assert (tool_id, failed.error is not None, failed.output) == (tool_id, True, None)
            assert (tool_id, failed.untrusted) == (tool_id, True)
        write_call = harness.success_call("files.write")
        assert write_call.tool_id == "files.write"
        written = await harness.runner.execute(write_call)
        assert written.error is None and written.output is not None
        assert written.untrusted is False

    # ------------------------------------------------------------ phase 3 (P3-0b)

    async def test_prepare_box_refuses_digest_mismatch(self, harness: ToolRunnerHarness) -> None:
        await harness.runner.prepare_box([harness.trusted_mount()], harness.trust)  # the control
        refused = harness.runner.prepare_box([harness.tampered_mount()], harness.trust)
        assert await _code(refused) in ("package.digest_mismatch", "package.signature_invalid")
        # One bad mount refuses the whole box, a good one beside it included.
        both = harness.runner.prepare_box(
            [harness.trusted_mount(), harness.tampered_mount()], harness.trust
        )
        assert await _code(both) in ("package.digest_mismatch", "package.signature_invalid")

    async def test_prepare_box_refuses_manifest_code_mismatch(
        self, harness: ToolRunnerHarness
    ) -> None:
        refused = harness.runner.prepare_box([harness.mismatched_mount()], harness.trust)
        assert await _code(refused) == "tool.manifest_mismatch"

    async def test_prepare_box_refuses_abi_mismatch(self, harness: ToolRunnerHarness) -> None:
        refused = harness.runner.prepare_box([harness.abi_mismatched_mount()], harness.trust)
        assert await _code(refused) == "tool.abi_mismatch"

    async def test_execute_validates_input_and_output_schemas(
        self, harness: ToolRunnerHarness
    ) -> None:
        bad_input, bad_output = harness.schema_calls()
        result = _is_an_error_result(await harness.runner.execute(bad_input))
        assert result.error is not None and result.error.code == "tool.input_invalid"
        result = _is_an_error_result(await harness.runner.execute(bad_output))
        assert result.error is not None and result.error.code == "tool.output_invalid"

    async def test_execute_passes_idempotency_key_when_tool_accepts_one(
        self, harness: ToolRunnerHarness
    ) -> None:
        accepting, refusing = harness.idempotency_calls("idem-planted-0001")
        ok = await harness.runner.execute(accepting)
        assert ok.error is None, ok
        assert harness.received_idempotency_key(accepting.tool_id) == "idem-planted-0001"
        await harness.runner.execute(refusing)
        assert harness.received_idempotency_key(refusing.tool_id) is None

    async def test_reconcile_raises_no_reconcile_when_manifest_names_none(
        self, harness: ToolRunnerHarness
    ) -> None:
        without, with_one = harness.reconcile_calls()
        assert await _code(harness.runner.reconcile(without)) == "tool.no_reconcile"
        outcome = await harness.runner.reconcile(with_one)
        assert isinstance(outcome, ReconcileOutcome)
        assert (outcome.outcome == "done") == (outcome.result is not None)

    # ------------------------------------------------------------ OpenAgenticFramework#629

    async def test_execute_returns_an_unknown_outcome_as_a_result_with_the_field(
        self, harness: ToolRunnerHarness
    ) -> None:
        """Not a plain failure, and not a message: the field and its code. The control is a call
        the tool fails on by design, whose outcome is known and which carries neither."""
        runner, call = harness.unknown_outcome_call()
        result = _is_an_error_result(await runner.execute(call))
        assert result.outcome_unknown is True
        assert result.error is not None and result.error.code == OUTCOME_UNKNOWN
        assert result.output is None
        failing, code = harness.failing_call()
        known = _is_an_error_result(await harness.runner.execute(failing))
        assert known.outcome_unknown is False
        assert known.error is not None and known.error.code == code != OUTCOME_UNKNOWN

    async def test_a_result_refuses_the_unknown_outcome_field_without_its_code_and_the_code_without_the_field(  # noqa: E501
        self, harness: ToolRunnerHarness
    ) -> None:
        """Both ways round, and the field with an ``output``. The control is the pair."""
        unknown, other = ToolError(code=OUTCOME_UNKNOWN), ToolError(code="platform.internal")
        paired = ToolResult(error=unknown, outcome_unknown=True, untrusted=False)
        assert (paired.outcome_unknown, paired.output) == (True, None)
        assert ToolResult(error=other, untrusted=False).outcome_unknown is False
        refused: tuple[dict[str, Any], ...] = (
            {"error": other, "outcome_unknown": True},
            {"error": unknown},
            {"error": unknown, "outcome_unknown": False},
            {"output": {"ok": True}, "outcome_unknown": True},
            {"output": {"ok": True}, "error": unknown, "outcome_unknown": True},
        )
        for fields in refused:
            with pytest.raises(ValidationError):
                ToolResult(untrusted=False, **fields)


# --- the runner's package mounts and trust root over the listener (oaf-kernel#185) ---------------

#: Contract M05 section 7, *The runner's box-start reads* (amended 2026-11-19, oaf-kernel#185).
RUNNER_PACKAGES_SECTION_7 = (
    "test_runner_package_mounts_of_its_run_pins_carry_certificates",
    "test_runner_package_not_pinned_by_its_run_is_not_found",
    "test_runner_package_pinned_under_another_digest_is_not_found",
    "test_runner_package_pinned_in_another_tenant_is_not_found",
    "test_runner_package_mounts_admit_only_a_run_credential",
    "test_runner_trust_policy_takes_no_credential",
)


class M05RunnerPackagesHarness(ContractHarness, Protocol):
    """The steps ``M05RunnerPackagesSuite`` drives.

    ``internal`` is ``ToolsInternalV1`` as ``oaf-runner`` calls it: the fake directly, the real
    module through its internal listener as service ``runner``. ``package_mounts`` reads the
    credential bound with ``bind_credential``; ``get_trust_policy`` is called with none bound.
    Before the first install the harness has pinned ``TEST_ROOT`` and approved the kit's
    ``PUBLISHER`` for it, as an operator would."""

    async def operator_context(self) -> TenantContext: ...
    async def install_package(
        self, ctx: TenantContext, archive: Path, signatures: list[bytes], certs: list[bytes]
    ) -> str: ...
    async def run_context(self, tenant: str, packages: list[PackagePin]) -> TenantContext:
        """A fresh run of ``tenant`` whose version pins exactly ``packages`` (M9's
        ``get_run_pins``), and its own ``run`` credential."""
        ...

    def internal(self) -> ToolsInternalV1: ...
    async def trust_policy(self) -> TrustRoot:
        """``TrustPolicy.get_trust_policy`` in process, to compare the listener's answer with."""
        ...


async def _install_pin(
    harness: M05RunnerPackagesHarness, tmp_path: Path, version: str
) -> PackagePin:
    """Install the kit's echo package at ``version``; its pin."""
    op = await harness.operator_context()
    signed = signed_package(tmp_path / version, sample_manifest(version=version))
    await harness.install_package(op, signed.archive, [signed.signature], [signed.certificate])
    name = sample_manifest()["name"]
    return PackagePin(package=name, version=version, identity_digest=signed.identity)


async def _mounts_code(
    harness: M05RunnerPackagesHarness, ctx: TenantContext, packages: list[PackagePin]
) -> str | None:
    api = harness.internal()
    with bind_credential(ctx):
        try:
            await api.package_mounts(PackageMountsRequest(packages=packages))
        except ApiError as exc:
            return exc.code
    return None


@register_suite
class M05RunnerPackagesSuite(ContractSuite):
    """Contract M05 section 7 *The runner's box-start reads* (phase 3, oaf-kernel#185).
    ``harness`` is an ``M05RunnerPackagesHarness``. Every refusal is paired with the same call
    admitted for the caller's own run's pins."""

    async def test_runner_package_mounts_of_its_run_pins_carry_certificates(
        self, harness: M05RunnerPackagesHarness, tmp_path: Path
    ) -> None:
        first = await _install_pin(harness, tmp_path, "1.0.0")
        second = await _install_pin(harness, tmp_path, "1.1.0")
        run = await harness.run_context("t1", [first, second])
        api = harness.internal()
        with bind_credential(run):
            answer = await api.package_mounts(PackageMountsRequest(packages=[first, second]))
        assert [(m.package, m.package_version, m.identity_digest) for m in answer.mounts] == [
            (p.package, p.version, p.identity_digest) for p in (first, second)
        ]
        for mount in answer.mounts:
            assert mount.archive_object and mount.signature_objects
            assert len(mount.certificate_objects) >= 1  # a box verifies the chain at every start
        # One package asked, one answered: nothing of the run's other pins comes back.
        with bind_credential(run):
            only = await api.package_mounts(PackageMountsRequest(packages=[second]))
        assert [m.identity_digest for m in only.mounts] == [second.identity_digest]

    async def test_runner_package_not_pinned_by_its_run_is_not_found(
        self, harness: M05RunnerPackagesHarness, tmp_path: Path
    ) -> None:
        mine = await _install_pin(harness, tmp_path, "1.0.0")
        theirs = await _install_pin(harness, tmp_path, "1.1.0")
        run = await harness.run_context("t1", [mine])
        await harness.run_context("t1", [theirs])  # a sibling run pins it; this one does not
        assert await _mounts_code(harness, run, [theirs]) == "package.not_found"
        # One unpinned package refuses the whole answer, not just its own row.
        assert await _mounts_code(harness, run, [mine, theirs]) == "package.not_found"
        assert await _mounts_code(harness, run, [mine]) is None

    async def test_runner_package_pinned_under_another_digest_is_not_found(
        self, harness: M05RunnerPackagesHarness, tmp_path: Path
    ) -> None:
        installed = await _install_pin(harness, tmp_path, "1.0.0")
        forged = installed.model_copy(update={"identity_digest": "sha256:" + "0" * 64})
        run = await harness.run_context("t1", [forged])
        # Pinned by the run, but the installed package under that name and version is another.
        assert await _mounts_code(harness, run, [forged]) == "package.not_found"
        # Installed, but under a digest the run does not pin.
        assert await _mounts_code(harness, run, [installed]) == "package.not_found"
        control = await harness.run_context("t1", [installed])
        assert await _mounts_code(harness, control, [installed]) is None

    async def test_runner_package_pinned_in_another_tenant_is_not_found(
        self, harness: M05RunnerPackagesHarness, tmp_path: Path
    ) -> None:
        pin = await _install_pin(harness, tmp_path, "1.0.0")
        theirs = await harness.run_context("t2", [pin])
        mine = await harness.run_context("t1", [])
        assert await _mounts_code(harness, mine, [pin]) == "package.not_found"
        assert await _mounts_code(harness, theirs, [pin]) is None

    async def test_runner_package_mounts_admit_only_a_run_credential(
        self, harness: M05RunnerPackagesHarness, tmp_path: Path
    ) -> None:
        pin = await _install_pin(harness, tmp_path, "1.0.0")
        run = await harness.run_context("t1", [pin])
        for kind in ("session", "api_key", "job"):
            ctx = await harness.context("t1", kind, "admin" if kind != "job" else None)
            assert await _mounts_code(harness, ctx, [pin]) == (
                "auth.credential_kind_not_accepted"
            ), kind
        assert await _mounts_code(harness, run, [pin]) is None

    async def test_runner_trust_policy_takes_no_credential(
        self, harness: M05RunnerPackagesHarness, tmp_path: Path
    ) -> None:
        """Called with no credential bound, as the runner calls it, the answer is the policy M5
        itself reads. (A call that forwards a credential is refused by the adapter before the
        handler runs; ``tests/internal`` measures that on the wire.)"""
        await _install_pin(harness, tmp_path, "1.0.0")
        policy = await harness.internal().get_trust_policy(TrustPolicyQuery())
        assert policy == await harness.trust_policy()
        assert TEST_ROOT.fingerprint in policy.pinned_roots


# --- the runner's route to a pinned MCP server over the listener (oaf-kernel#192) ----------------

#: Contract M05 section 7, *The runner's MCP server route* (amended 2026-11-19, oaf-kernel#192).
RUNNER_MCP_SECTION_7 = (
    "test_runner_mcp_route_of_a_pinned_server_is_its_registered_endpoint",
    "test_runner_mcp_route_injects_only_for_a_host_in_secret_hosts",
    "test_runner_mcp_server_not_pinned_by_its_run_is_not_found",
    "test_runner_mcp_server_of_another_tenant_is_not_found",
    "test_runner_mcp_route_admits_only_a_run_credential",
)


class M05RunnerMcpHarness(ContractHarness, Protocol):
    """The steps ``M05RunnerMcpSuite`` drives: ``M05ToolsHarness``'s connection and MCP steps,
    a run whose version pins given tool ids, and ``ToolsInternalV1`` as ``oaf-runner`` calls it
    (the fake directly, the real module through its internal listener as service ``runner``),
    reading the credential bound with ``bind_credential``."""

    async def create_github_connection(
        self, ctx: TenantContext, repository: str, token: str
    ) -> str: ...
    async def update_connection(
        self,
        ctx: TenantContext,
        connection_id: str,
        *,
        name: str | None = None,
        enters_box: bool | None = None,
        secret_hosts: list[str] | None = None,
    ) -> None: ...
    async def serve_mcp(self, url: str, tools: list[dict[str, Any]]) -> None: ...
    async def register_mcp(
        self, ctx: TenantContext, url: str, *, connection_id: str | None = None
    ) -> Outcome: ...
    async def run_context(self, tenant: str, tool_ids: list[str]) -> TenantContext:
        """A fresh run of ``tenant`` whose version pins exactly ``tool_ids`` (M6's frozen
        definition), and its own ``run`` credential."""
        ...

    def internal(self) -> ToolsInternalV1: ...


async def _registered(
    harness: M05RunnerMcpHarness,
    tenant: str,
    *,
    connection_id: str | None = None,
    by: TenantContext | None = None,
) -> str:
    """A server of ``tenant`` at ``MCP_URL`` serving ``lookup``; its ``mcps_…`` id. ``by``
    registers it (the connection's creator, who holds ``connection.use``), else a new builder."""
    ctx = by if by is not None else await harness.context(tenant, "session", "builder")
    await harness.serve_mcp(MCP_URL, [_mcp_tool("lookup")])
    outcome = await harness.register_mcp(ctx, MCP_URL, connection_id=connection_id)
    assert outcome.error_code is None and outcome.id is not None, outcome
    return outcome.id


async def _route_code(
    harness: M05RunnerMcpHarness, ctx: TenantContext, server_id: str
) -> str | None:
    with bind_credential(ctx):
        try:
            await harness.internal().mcp_server_route(McpServerRouteRequest(server_id=server_id))
        except ApiError as exc:
            return exc.code
    return None


@register_suite
class M05RunnerMcpSuite(ContractSuite):
    """Contract M05 section 7 *The runner's MCP server route* (phase 3, oaf-kernel#192).
    ``harness`` is an ``M05RunnerMcpHarness``. Every refusal is paired with the same call admitted
    for the caller's own run's pins."""

    async def test_runner_mcp_route_of_a_pinned_server_is_its_registered_endpoint(
        self, harness: M05RunnerMcpHarness
    ) -> None:
        server = await _registered(harness, "t1")
        run = await harness.run_context("t1", [f"{server}.lookup"])
        with bind_credential(run):
            route = await harness.internal().mcp_server_route(
                McpServerRouteRequest(server_id=server)
            )
        assert (route.server_id, route.base_url) == (server, MCP_URL)
        # No connection: nothing is injected and no secret field is named.
        assert (route.inject_header, route.secret_field) == (None, None)

    async def test_runner_mcp_route_injects_only_for_a_host_in_secret_hosts(
        self, harness: M05RunnerMcpHarness
    ) -> None:
        creator = await harness.context("t1", "session", "builder")
        connection_id = await harness.create_github_connection(creator, REPOSITORY, TOKEN)
        hosts = ["api.github.com", "github.com"]
        await harness.update_connection(creator, connection_id, secret_hosts=[*hosts, MCP_HOST])
        server = await _registered(harness, "t1", connection_id=connection_id, by=creator)
        run = await harness.run_context("t1", [f"{server}.lookup"])
        with bind_credential(run):
            route = await harness.internal().mcp_server_route(
                McpServerRouteRequest(server_id=server)
            )
        assert route.inject_header is not None and route.secret_field is not None
        # Where the secret goes, never the secret: the token is nowhere in the answer.
        assert TOKEN not in route.model_dump_json()
        # The host leaves the connection's secret_hosts: the same route, injecting nothing (R29).
        await harness.update_connection(creator, connection_id, secret_hosts=hosts)
        with bind_credential(run):
            bare = await harness.internal().mcp_server_route(
                McpServerRouteRequest(server_id=server)
            )
        assert (bare.base_url, bare.inject_header, bare.secret_field) == (MCP_URL, None, None)

    async def test_runner_mcp_server_not_pinned_by_its_run_is_not_found(
        self, harness: M05RunnerMcpHarness
    ) -> None:
        server = await _registered(harness, "t1")
        run = await harness.run_context("t1", ["web.fetch"])
        await harness.run_context("t1", [f"{server}.lookup"])  # a sibling pins it; this run not
        assert await _route_code(harness, run, server) == "mcp_server.not_found"
        # A server nobody registered: the same answer.
        assert await _route_code(harness, run, "mcps_" + "0" * 32) == "mcp_server.not_found"
        pinned = await harness.run_context("t1", [f"{server}.lookup"])
        assert await _route_code(harness, pinned, server) is None

    async def test_runner_mcp_server_of_another_tenant_is_not_found(
        self, harness: M05RunnerMcpHarness
    ) -> None:
        server = await _registered(harness, "t2")
        mine = await harness.run_context("t1", [f"{server}.lookup"])  # names t2's tool id
        assert await _route_code(harness, mine, server) == "mcp_server.not_found"
        theirs = await harness.run_context("t2", [f"{server}.lookup"])
        assert await _route_code(harness, theirs, server) is None

    async def test_runner_mcp_route_admits_only_a_run_credential(
        self, harness: M05RunnerMcpHarness
    ) -> None:
        server = await _registered(harness, "t1")
        run = await harness.run_context("t1", [f"{server}.lookup"])
        for kind in ("session", "api_key", "job"):
            ctx = await harness.context("t1", kind, "admin" if kind != "job" else None)
            assert await _route_code(harness, ctx, server) == (
                "auth.credential_kind_not_accepted"
            ), kind
        assert await _route_code(harness, run, server) is None


# --- the broker marks a revoked OAuth connection and asks for one refresh (oaf-runner#5) --------

#: Contract M05 section 7, ``M05RunnerConnectionAttentionSuite`` (amended 2026-11-20,
#: oaf-runner#5).
RUNNER_ATTENTION_SECTION_7 = (
    "test_runner_report_needs_attention_marks_the_connection_and_emits_one_event",
    "test_runner_report_needs_attention_of_a_connection_the_run_does_not_use_is_not_found",
    "test_runner_report_needs_attention_admits_only_a_run_credential",
    "test_runner_request_token_refresh_answers_refreshed_and_stores_the_new_token",
    "test_runner_request_token_refresh_twice_in_one_run_is_already_asked_with_no_provider_call",
    "test_runner_request_token_refresh_failure_marks_refresh_failed_and_answers_failed",
    "test_runner_request_token_refresh_of_a_connection_already_needing_attention_makes_no_provider_call",
    "test_runner_request_token_refresh_never_answers_a_token",
)


class M05RunnerAttentionHarness(ContractHarness, Protocol):
    """The steps ``M05RunnerConnectionAttentionSuite`` drives, and ``ToolsInternalV1`` as
    ``oaf-runner``'s broker calls it (the fake directly, the real module through its internal
    listener as service ``runner``), reading the credential bound with ``bind_credential``."""

    async def create_github_connection(
        self, ctx: TenantContext, repository: str, token: str
    ) -> str: ...

    async def create_consented_oauth_connection(self, ctx: TenantContext) -> str:
        """An OAuth connection (``gmail``) whose consent stored an access token: its id."""
        ...

    async def run_context(self, tenant: str, connection_ids: list[str]) -> TenantContext:
        """A fresh run of ``tenant`` bound to ``connection_ids`` (``RunScope``), and its own
        ``run`` credential."""
        ...

    async def script_refresh_outcome(self, connection_id: str, outcome: str) -> None:
        """What the provider answers this connection's next refresh: ``refreshed`` (a new access
        token, the default) or ``failed`` (the provider refuses it)."""
        ...

    async def provider_refreshes(self, connection_id: str) -> int:
        """How many token requests reached the provider for this connection so far."""
        ...

    async def access_token(self, connection_id: str) -> str | None:
        """The connection's stored access token as M03 holds it now (a test-only read)."""
        ...

    async def status(self, connection_id: str) -> str:
        """The connection's status (``ok``, ``needs_attention``, ``untested``)."""
        ...

    async def events(self, tenant: str, event_type: str) -> list[dict[str, Any]]: ...

    def internal(self) -> ToolsInternalV1:
        """A **new** client of the listener on every call, as a new broker process would hold:
        nothing a test asks of one is remembered by the next."""
        ...


_NEEDS_ATTENTION = "tools.connection.needs_attention"


async def _attention_code(awaitable: object) -> str | None:
    try:
        await awaitable  # type: ignore[misc]
    except ApiError as exc:
        return exc.code
    return None


async def _report(
    harness: M05RunnerAttentionHarness, ctx: TenantContext, connection_id: str
) -> str | None:
    with bind_credential(ctx):
        return await _attention_code(
            harness.internal().report_connection_needs_attention(
                ReportNeedsAttention(connection_id=connection_id, reason_code="revoked")
            )
        )


async def _refresh(
    harness: M05RunnerAttentionHarness, ctx: TenantContext, connection_id: str
) -> TokenRefreshOutcome:
    with bind_credential(ctx):
        return await harness.internal().request_token_refresh(
            RequestTokenRefresh(connection_id=connection_id)
        )


async def _refresh_code(
    harness: M05RunnerAttentionHarness, ctx: TenantContext, connection_id: str
) -> str | None:
    with bind_credential(ctx):
        return await _attention_code(
            harness.internal().request_token_refresh(
                RequestTokenRefresh(connection_id=connection_id)
            )
        )


@register_suite
class M05RunnerConnectionAttentionSuite(ContractSuite):
    """Contract M05 section 7, the runner's two connection operations (amended 2026-11-20,
    oaf-runner#5). ``harness`` is an ``M05RunnerAttentionHarness``. Every refusal is paired with
    the same call admitted for the caller's own run."""

    async def test_runner_report_needs_attention_marks_the_connection_and_emits_one_event(
        self, harness: M05RunnerAttentionHarness
    ) -> None:
        owner = await harness.context("t1", "session", "builder")
        connection_id = await harness.create_consented_oauth_connection(owner)
        run = await harness.run_context("t1", [connection_id])
        assert await harness.status(connection_id) != "needs_attention"
        assert await _report(harness, run, connection_id) is None
        assert await harness.status(connection_id) == "needs_attention"
        once = [{"connection_id": connection_id, "reason_code": "revoked"}]
        assert await harness.events("t1", _NEEDS_ATTENTION) == once
        # Idempotent on the status: the same run again, and another run's broker, mark nothing
        # more and emit no second event, so M13 raises one alert.
        assert await _report(harness, run, connection_id) is None
        other = await harness.run_context("t1", [connection_id])
        assert await _report(harness, other, connection_id) is None
        assert await harness.events("t1", _NEEDS_ATTENTION) == once
        assert await harness.events("t2", _NEEDS_ATTENTION) == []

    async def test_runner_report_needs_attention_of_a_connection_the_run_does_not_use_is_not_found(  # noqa: E501
        self, harness: M05RunnerAttentionHarness
    ) -> None:
        owner = await harness.context("t1", "session", "builder")
        used = await harness.create_consented_oauth_connection(owner)
        unused = await harness.create_consented_oauth_connection(owner)
        theirs = await harness.create_consented_oauth_connection(
            await harness.context("t2", "session", "builder")
        )
        run = await harness.run_context("t1", [used])
        foreign = await harness.run_context("t1", [used, theirs])  # names t2's id in its scope
        for ctx, target in (
            (run, unused),  # the tenant's own connection, not bound to this run
            (foreign, theirs),  # another tenant's
            (run, "conn_" + "0" * 32),  # unknown
        ):
            assert await _report(harness, ctx, target) == "connection.not_found", target
            # The same single answer from the other operation.
            assert await _refresh_code(harness, ctx, target) == "connection.not_found", target
        for target in (unused, theirs):
            assert await harness.status(target) != "needs_attention"
            assert await harness.provider_refreshes(target) == 0
        assert await harness.events("t1", _NEEDS_ATTENTION) == []
        assert await harness.events("t2", _NEEDS_ATTENTION) == []
        assert await _report(harness, run, used) is None  # the control: its own connection

    async def test_runner_report_needs_attention_admits_only_a_run_credential(
        self, harness: M05RunnerAttentionHarness
    ) -> None:
        owner = await harness.context("t1", "session", "builder")
        connection_id = await harness.create_consented_oauth_connection(owner)
        run = await harness.run_context("t1", [connection_id])
        for kind in ("session", "api_key", "job"):
            ctx = await harness.context("t1", kind, "admin" if kind != "job" else None)
            assert await _report(harness, ctx, connection_id) == (
                "auth.credential_kind_not_accepted"
            ), kind
            assert await _refresh_code(harness, ctx, connection_id) == (
                "auth.credential_kind_not_accepted"
            ), kind
        assert await harness.status(connection_id) != "needs_attention"
        assert await harness.provider_refreshes(connection_id) == 0
        assert await _report(harness, run, connection_id) is None

    async def test_runner_request_token_refresh_answers_refreshed_and_stores_the_new_token(
        self, harness: M05RunnerAttentionHarness
    ) -> None:
        owner = await harness.context("t1", "session", "builder")
        connection_id = await harness.create_consented_oauth_connection(owner)
        run = await harness.run_context("t1", [connection_id])
        before = await harness.access_token(connection_id)
        answer = await _refresh(harness, run, connection_id)
        assert (answer.outcome, answer.reason_key) == ("refreshed", None)
        assert await harness.provider_refreshes(connection_id) == 1
        after = await harness.access_token(connection_id)
        assert after is not None and after != before
        assert await harness.status(connection_id) != "needs_attention"
        assert await harness.events("t1", _NEEDS_ATTENTION) == []

    async def test_runner_request_token_refresh_twice_in_one_run_is_already_asked_with_no_provider_call(  # noqa: E501
        self, harness: M05RunnerAttentionHarness
    ) -> None:
        owner = await harness.context("t1", "session", "builder")
        connection_id = await harness.create_consented_oauth_connection(owner)
        run = await harness.run_context("t1", [connection_id])
        assert (await _refresh(harness, run, connection_id)).outcome == "refreshed"
        stored = await harness.access_token(connection_id)
        # ``internal()`` is a new client each time: the bound is M05's, not the caller's.
        again = await _refresh(harness, run, connection_id)
        assert (again.outcome, again.reason_key) == ("already_asked", None)
        assert await harness.provider_refreshes(connection_id) == 1
        assert await harness.access_token(connection_id) == stored
        # Another run of the same connection has its own one ask.
        other = await harness.run_context("t1", [connection_id])
        assert (await _refresh(harness, other, connection_id)).outcome == "refreshed"
        assert await harness.provider_refreshes(connection_id) == 2
        # A connection whose kind is not OAuth is refused, and the provider is not asked.
        github = await harness.create_github_connection(owner, REPOSITORY, TOKEN)
        mixed = await harness.run_context("t1", [github])
        assert await _refresh_code(harness, mixed, github) == "connection.not_oauth"
        assert await harness.provider_refreshes(github) == 0

    async def test_runner_request_token_refresh_failure_marks_refresh_failed_and_answers_failed(
        self, harness: M05RunnerAttentionHarness
    ) -> None:
        owner = await harness.context("t1", "session", "builder")
        connection_id = await harness.create_consented_oauth_connection(owner)
        run = await harness.run_context("t1", [connection_id])
        await harness.script_refresh_outcome(connection_id, "failed")
        answer = await _refresh(harness, run, connection_id)
        assert answer.outcome == "failed" and answer.reason_key is not None
        assert await harness.provider_refreshes(connection_id) == 1
        assert await harness.status(connection_id) == "needs_attention"
        assert await harness.events("t1", _NEEDS_ATTENTION) == [
            {"connection_id": connection_id, "reason_code": "refresh_failed"}
        ]

    async def test_runner_request_token_refresh_of_a_connection_already_needing_attention_makes_no_provider_call(  # noqa: E501
        self, harness: M05RunnerAttentionHarness
    ) -> None:
        owner = await harness.context("t1", "session", "builder")
        connection_id = await harness.create_consented_oauth_connection(owner)
        run = await harness.run_context("t1", [connection_id])
        assert await _report(harness, run, connection_id) is None
        stored = await harness.access_token(connection_id)
        fresh = await harness.run_context("t1", [connection_id])  # its ask is not yet spent
        answer = await _refresh(harness, fresh, connection_id)
        assert (answer.outcome, answer.reason_key) == ("failed", "needs_attention")
        assert await harness.provider_refreshes(connection_id) == 0
        assert await harness.access_token(connection_id) == stored
        assert len(await harness.events("t1", _NEEDS_ATTENTION)) == 1  # no second mark

    async def test_runner_request_token_refresh_never_answers_a_token(
        self, harness: M05RunnerAttentionHarness
    ) -> None:
        owner = await harness.context("t1", "session", "builder")
        connection_id = await harness.create_consented_oauth_connection(owner)
        run = await harness.run_context("t1", [connection_id])
        before = await harness.access_token(connection_id)
        answer = await _refresh(harness, run, connection_id)
        after = await harness.access_token(connection_id)
        assert answer.outcome == "refreshed" and before and after
        assert set(answer.model_dump()) == {"outcome", "reason_key"}
        for token in (before, after):
            assert token not in answer.model_dump_json() and token not in repr(answer)
        again = await _refresh(harness, run, connection_id)
        assert after not in again.model_dump_json()


# --- a connector watcher's poll reads its own connection over the listener (oaf-kernel#224) -----

#: The suite's names, in order (oaf-kernel#224).
WATCHER_CONNECTION_NAMES = (
    "test_watcher_job_reads_its_own_connection",
    "test_watcher_job_connection_of_another_watcher_or_tenant_is_refused",
    "test_watcher_connection_needs_a_watcher_poll_binding",
    "test_watcher_connection_admits_only_a_job_credential",
)


class M05WatcherConnectionHarness(ContractHarness, Protocol):
    """The steps ``M05WatcherConnectionSuite`` drives.

    ``internal`` is ``ToolsInternalV1`` as ``oaf-triggers`` calls it: the fake directly, the real
    module through its internal listener as service ``triggers``, reading the credential bound
    with ``bind_credential``. ``watcher_poll_context``, ``firing_job_context`` and
    ``plain_job_context`` stand in for M11 and M1."""

    async def create_github_connection(
        self, ctx: TenantContext, repository: str, token: str
    ) -> str: ...
    async def watcher_poll_context(self, tenant: str, connection_id: str) -> TenantContext:
        """``oaf.mint_bound_job_credential`` for one poll of a new connector watcher of
        ``tenant`` whose spec names ``connection_id``."""
        ...

    async def firing_job_context(self, tenant: str) -> TenantContext:
        """A job credential bound to a firing of a webhook trigger of ``tenant``."""
        ...

    async def plain_job_context(self, tenant: str) -> TenantContext:
        """A job credential bound to nothing (the refresh job's kind)."""
        ...

    def internal(self) -> ToolsInternalV1: ...


async def _watcher_read(
    harness: M05WatcherConnectionHarness, ctx: TenantContext, connection_id: str
) -> ConnectionInfo:
    with bind_credential(ctx):
        return await harness.internal().get_watcher_connection(
            GetConnection(connection_id=connection_id)
        )


async def _watcher_code(
    harness: M05WatcherConnectionHarness, ctx: TenantContext, connection_id: str
) -> str | None:
    try:
        await _watcher_read(harness, ctx, connection_id)
    except ApiError as exc:
        return exc.code
    return None


@register_suite
class M05WatcherConnectionSuite(ContractSuite):
    """``ToolsInternalV1.get_watcher_connection`` for M11's connector watcher poll
    (oaf-kernel#224; P4S-30, ruling R6). ``harness`` is an ``M05WatcherConnectionHarness``. Every
    refusal is paired with the same call admitted for the poll's own connection, so a refusal
    cannot pass because nothing works at all."""

    async def test_watcher_job_reads_its_own_connection(
        self, harness: M05WatcherConnectionHarness
    ) -> None:
        owner = await harness.context("t1", "session", "builder")
        connection_id = await harness.create_github_connection(owner, REPOSITORY, TOKEN)
        poll = await harness.watcher_poll_context("t1", connection_id)
        info = await _watcher_read(harness, poll, connection_id)
        assert (info.connection_id, info.kind) == (connection_id, "github_token")
        assert info.repository == REPOSITORY
        # The handle the poll hands to M03.use_secret, never the value.
        assert info.secret_id and TOKEN not in info.model_dump_json()

    async def test_watcher_job_connection_of_another_watcher_or_tenant_is_refused(
        self, harness: M05WatcherConnectionHarness
    ) -> None:
        owner = await harness.context("t1", "session", "builder")
        mine = await harness.create_github_connection(owner, REPOSITORY, TOKEN)
        sibling = await harness.create_github_connection(owner, "acme/other", TOKEN)
        foreign_owner = await harness.context("t2", "session", "builder")
        foreign = await harness.create_github_connection(foreign_owner, REPOSITORY, TOKEN)
        poll = await harness.watcher_poll_context("t1", mine)
        for other in (sibling, foreign, "con_" + "0" * 32):
            assert await _watcher_code(harness, poll, other) == "auth.forbidden", other
        # The control: the same poll, its own connection.
        assert (await _watcher_read(harness, poll, mine)).connection_id == mine
        # The sibling's own watcher reads the sibling: the refusal is about the binding.
        theirs = await harness.watcher_poll_context("t1", sibling)
        assert (await _watcher_read(harness, theirs, sibling)).connection_id == sibling
        # A watcher of another tenant naming t1's connection id reads nothing of t1.
        elsewhere = await harness.watcher_poll_context("t2", mine)
        assert await _watcher_code(harness, elsewhere, mine) in (
            "auth.forbidden",
            "connection.not_found",
        )

    async def test_watcher_connection_needs_a_watcher_poll_binding(
        self, harness: M05WatcherConnectionHarness
    ) -> None:
        owner = await harness.context("t1", "session", "builder")
        connection_id = await harness.create_github_connection(owner, REPOSITORY, TOKEN)
        for job in (
            await harness.plain_job_context("t1"),
            await harness.firing_job_context("t1"),
        ):
            assert await _watcher_code(harness, job, connection_id) == "auth.forbidden"
        poll = await harness.watcher_poll_context("t1", connection_id)
        assert (await _watcher_read(harness, poll, connection_id)).connection_id == connection_id

    async def test_watcher_connection_admits_only_a_job_credential(
        self, harness: M05WatcherConnectionHarness
    ) -> None:
        owner = await harness.context("t1", "session", "builder")
        connection_id = await harness.create_github_connection(owner, REPOSITORY, TOKEN)
        for kind in ("session", "api_key", "run"):
            other = await harness.context("t1", kind, "admin")
            assert await _watcher_code(harness, other, connection_id) == (
                "auth.credential_kind_not_accepted"
            ), kind
        poll = await harness.watcher_poll_context("t1", connection_id)
        assert (await _watcher_read(harness, poll, connection_id)).connection_id == connection_id


# ---------------------------------------------------------------- the API catalogue (#598, B)

#: Contract M05 section 7, *API catalogue and imports as tools* (OpenAgenticFramework#598, part
#: B): the names this suite writes. The route-spec names, the preview binding and the shipped
#: GitHub entry come with the import route and ``oaf-api``'s shipped files (``DEFERRED`` below).
CATALOGUE_SECTION_7 = (
    "test_catalogue_import_is_one_import_per_entry_and_connection_and_extends_its_operations",
    "test_catalogue_import_of_a_public_operation_needs_no_connection",
    "test_catalogue_import_of_a_private_operation_without_a_connection_is_connection_required",
    "test_catalogue_entry_disabled_by_an_admin_is_hidden_and_refuses_import",
    "test_catalogue_settings_refused_for_a_builder_an_api_key_and_a_run",
    "test_catalogue_import_from_an_assistant_run_needs_its_approved_action_once",
    "test_catalogue_import_retry_after_consume_finishes_without_a_second_approval",
    "test_catalogue_import_refused_consume_imports_nothing",
    "test_catalogue_import_already_used_action_of_another_request_imports_nothing",
    "test_catalogue_import_retry_after_the_entry_changed_revision_or_digest_imports_nothing",
    "test_catalogue_import_two_concurrent_calls_with_one_action_import_once",
    "test_catalogue_import_extension_after_a_digest_change_is_refused_unless_it_names_every_held_operation",
    "test_approval_view_first_build_eligible_only_for_an_enabled_connection_free_read_only_import",
    "test_imported_tool_descriptor_carries_its_http_call_and_document_digest",
    "test_find_tools_matches_any_word_and_ranks_by_words_matched",
    "test_find_tools_reads_keywords_and_a_plural_matches_its_singular",
    "test_find_tools_with_general_lists_the_web_tools_on_the_first_page_after_a_full_page_of_matches",
)
DEFERRED.update(
    {
        "test_catalogue_ships_github_with_a_pinned_document_digest": 4,
        "test_catalogue_document_whose_digest_differs_is_refused_and_nothing_is_listed": 4,
        "test_import_route_spec_names_only_the_runs_pinned_operations_of_that_import": 4,
        "test_import_route_refused_unless_the_connection_allows_imported_operations": 4,
        "test_import_route_and_executor_refuse_dot_segment_path_values": 4,
        "test_create_import_refuses_a_document_whose_digest_differs_from_the_preview": 4,
        "test_import_route_is_built_from_pinned_descriptors_not_the_imports_current_snapshot": 4,
    }
)
defer(DEFERRED, __name__)
#: Two concurrent calls are a database lock (``FOR UPDATE`` on the claim row): the fake runs one
#: call at a time and cannot show it.
REAL_ONLY["M05ApiCatalogueSuite"] = frozenset(
    {"test_catalogue_import_two_concurrent_calls_with_one_action_import_once"}
)

CATALOGUE_HOST = "api.example.test"
CATALOGUE_SLUG = "demo"
_DIGEST_A = "sha256:" + "a" * 64
_DIGEST_B = "sha256:" + "b" * 64


def catalogue_entry(
    document_digest: str = _DIGEST_A, *, list_summary: str = "List an organisation's repositories"
) -> ApiCatalogueEntryDetail:
    """A small catalogue entry every implementation can ship in a test: two public reads, one
    read that needs a connection, one write that needs one."""
    return ApiCatalogueEntryDetail(
        slug=CATALOGUE_SLUG,
        title="Demo API",
        description="Repositories and their stars on a demo forge.",
        server_host=CATALOGUE_HOST,
        keywords=("repository", "star", "organization"),
        enabled=True,
        settings_revision=1,
        document_digest=document_digest,
        operations=(
            CatalogueOperation(
                key="repos/list-for-org",
                method="GET",
                path="/orgs/{org}/repos",
                summary=list_summary,
                effect="read",
            ),
            CatalogueOperation(
                key="repos/get", method="GET", path="/repos/{owner}/{repo}", effect="read"
            ),
            CatalogueOperation(
                key="repos/list-private",
                method="GET",
                path="/user/repos",
                effect="read",
                needs_connection=True,
            ),
            CatalogueOperation(
                key="issues/create",
                method="POST",
                path="/repos/{owner}/{repo}/issues",
                effect="write_act",
                needs_connection=True,
            ),
        ),
        connection_kinds=("github_token",),
    )


class M05CatalogueHarness(ContractHarness, Protocol):
    """The steps ``M05ApiCatalogueSuite`` drives: shipping a catalogue entry as a release would,
    the catalogue and the tool search as their callers reach them, a connection, an assistant
    run, and an ``assistant_change`` answered by a person (M09's side, scripted)."""

    async def ship_entry(self, entry: ApiCatalogueEntryDetail) -> None: ...
    def catalogue(self) -> ApiCatalogue: ...
    def tools(self) -> ToolCatalogue: ...
    async def add_builtin(self, descriptor: ToolDescriptor) -> None: ...
    async def create_github_connection(
        self, ctx: TenantContext, repository: str, token: str
    ) -> str: ...
    async def update_connection(
        self,
        ctx: TenantContext,
        connection_id: str,
        *,
        secret_hosts: list[str] | None = None,
        allows_imported_operations: bool | None = None,
    ) -> None: ...
    async def assistant_run(self, tenant: str) -> TenantContext:
        """A fresh assistant run of ``tenant`` (its ``run (on-behalf-of)`` credential)."""
        ...

    async def approved_import(
        self, run: TenantContext, slug: str, body: CatalogueImportIn, *, approved: bool = True
    ) -> str:
        """An ``assistant_change`` confirming ``importApiFromCatalogue`` for ``body``, created by
        ``run`` at the entry's current settings revision through ``approval_view``, and answered
        by a person (``approved``) or rejected; its id."""
        ...

    async def lose_next_answer_after_consume(self) -> None:
        """The next import fails after its approval was used and before it imports."""
        ...


async def _catalogue_code(coro: Any) -> str | None:
    try:
        await coro
    except ApiError as exc:
        return exc.code
    return None


async def _held(harness: M05CatalogueHarness, ctx: TenantContext) -> dict[str, tuple[str, ...]]:
    """The workspace's imports of the demo entry: import id -> operations."""
    entry = await harness.catalogue().get_entry(ctx, CATALOGUE_SLUG)
    return {ref.openapi_import_id: ref.operations for ref in entry.imports}


async def _shipped(harness: M05CatalogueHarness) -> None:
    await harness.ship_entry(catalogue_entry())


def _public(*operations: str, **extra: Any) -> CatalogueImportIn:
    return CatalogueImportIn(operations=operations or ("repos/list-for-org",), **extra)


@register_suite
class M05ApiCatalogueSuite(ContractSuite):
    """Contract M05 section 7, *API catalogue and imports as tools* (OpenAgenticFramework#598,
    part B). ``harness`` is an ``M05CatalogueHarness``."""

    async def test_catalogue_import_is_one_import_per_entry_and_connection_and_extends_its_operations(  # noqa: E501
        self, harness: M05CatalogueHarness
    ) -> None:
        await _shipped(harness)
        builder = await harness.context("t1", "session", "builder")
        first = await harness.catalogue().import_entry(builder, CATALOGUE_SLUG, _public())
        second = await harness.catalogue().import_entry(
            builder, CATALOGUE_SLUG, _public("repos/get")
        )
        assert first == second  # extended, not a second set of the same tools
        held = await _held(harness, builder)
        assert held == {first: ("repos/get", "repos/list-for-org")}
        found = await harness.tools().find_tools(builder, ToolQuery(q="repositories"), PageParams())
        assert imported_tool_id(first, "repos/list-for-org") in {t.tool_id for t in found.items}
        # Another workspace sees none of it.
        other = await harness.context("t2", "session", "builder")
        assert await _held(harness, other) == {}

    async def test_catalogue_import_of_a_public_operation_needs_no_connection(
        self, harness: M05CatalogueHarness
    ) -> None:
        await _shipped(harness)
        builder = await harness.context("t1", "session", "builder")
        opi = await harness.catalogue().import_entry(builder, CATALOGUE_SLUG, _public())
        tool = await harness.tools().describe_tool(
            builder, ToolRef(tool_id=imported_tool_id(opi, "repos/list-for-org"), schema_version=1)
        )
        assert tool.connection_kind is None and tool.catalogue_entry == CATALOGUE_SLUG

    async def test_catalogue_import_of_a_private_operation_without_a_connection_is_connection_required(  # noqa: E501
        self, harness: M05CatalogueHarness
    ) -> None:
        await _shipped(harness)
        builder = await harness.context("t1", "session", "builder")
        refused = harness.catalogue().import_entry(
            builder, CATALOGUE_SLUG, _public("repos/list-for-org", "repos/list-private")
        )
        assert await _catalogue_code(refused) == "api_catalogue.connection_required"
        assert await _held(harness, builder) == {}  # nothing imported, not even the public one
        # With a connection that allows imported operations, the same request imports.
        connection = await harness.create_github_connection(builder, REPOSITORY, TOKEN)
        body = _public("repos/list-private", connection_id=connection)
        assert (
            await _catalogue_code(harness.catalogue().import_entry(builder, CATALOGUE_SLUG, body))
            == "connection.host_not_allowed"
        )
        await harness.update_connection(
            builder, connection, secret_hosts=["api.github.com", "github.com", CATALOGUE_HOST]
        )
        assert (
            await _catalogue_code(harness.catalogue().import_entry(builder, CATALOGUE_SLUG, body))
            == "connection.imports_not_allowed"
        )
        await harness.update_connection(builder, connection, allows_imported_operations=True)
        opi = await harness.catalogue().import_entry(builder, CATALOGUE_SLUG, body)
        tool = await harness.tools().describe_tool(
            builder, ToolRef(tool_id=imported_tool_id(opi, "repos/list-private"), schema_version=1)
        )
        assert tool.connection_kind == "github_token"
        assert TOKEN not in tool.model_dump_json()

    async def test_catalogue_entry_disabled_by_an_admin_is_hidden_and_refuses_import(
        self, harness: M05CatalogueHarness
    ) -> None:
        await _shipped(harness)
        admin = await harness.context("t1", "session", "admin")
        builder = await harness.context("t1", "session", "builder")
        listed = await harness.catalogue().list_entries(builder, "stars", PageParams())
        assert [e.slug for e in listed.items] == [CATALOGUE_SLUG]
        assert listed.items[0].settings_revision == 1
        off = await harness.catalogue().update_settings(
            admin, CATALOGUE_SLUG, ApiCatalogueSettingsIn(enabled=False)
        )
        assert (off.enabled, off.settings_revision) == (False, 2)
        assert (await harness.catalogue().list_entries(builder, None, PageParams())).items == []
        refused = harness.catalogue().import_entry(builder, CATALOGUE_SLUG, _public())
        assert await _catalogue_code(refused) == "api_catalogue.entry_disabled"
        # The admin still sees it, to turn it back on; another workspace is unaffected.
        assert [
            e.enabled
            for e in (await harness.catalogue().list_entries(admin, None, PageParams())).items
        ] == [False]  # noqa: E501
        other = await harness.context("t2", "session", "builder")
        assert len((await harness.catalogue().list_entries(other, None, PageParams())).items) == 1

    async def test_catalogue_settings_refused_for_a_builder_an_api_key_and_a_run(
        self, harness: M05CatalogueHarness
    ) -> None:
        await _shipped(harness)
        body = ApiCatalogueSettingsIn(enabled=False)
        builder = await harness.context("t1", "session", "builder")
        key = await harness.context("t1", "api_key", "admin")
        run = await harness.assistant_run("t1")
        for ctx in (builder, key, run):
            code = await _catalogue_code(
                harness.catalogue().update_settings(ctx, CATALOGUE_SLUG, body)
            )
            assert code in {"auth.forbidden", "auth.credential_kind_not_accepted"}, (ctx, code)
        admin = await harness.context("t1", "session", "admin")
        done = await harness.catalogue().update_settings(admin, CATALOGUE_SLUG, body)
        assert done.enabled is False

    async def test_catalogue_import_from_an_assistant_run_needs_its_approved_action_once(
        self, harness: M05CatalogueHarness
    ) -> None:
        await _shipped(harness)
        run = await harness.assistant_run("t1")
        assert (
            await _catalogue_code(harness.catalogue().import_entry(run, CATALOGUE_SLUG, _public()))
            == "pending_action.not_approved"
        )
        rejected = await harness.approved_import(run, CATALOGUE_SLUG, _public(), approved=False)
        body = _public(approved_action_id=rejected)
        assert (
            await _catalogue_code(harness.catalogue().import_entry(run, CATALOGUE_SLUG, body))
            == "pending_action.not_approved"
        )
        action = await harness.approved_import(run, CATALOGUE_SLUG, _public())
        body = _public(approved_action_id=action)
        opi = await harness.catalogue().import_entry(run, CATALOGUE_SLUG, body)
        # The same call again answers the same import: the claim is done, no second consume.
        assert await harness.catalogue().import_entry(run, CATALOGUE_SLUG, body) == opi
        # Another request under the same approval is refused.
        other = _public("repos/list-for-org", "repos/get", approved_action_id=action)
        code = await _catalogue_code(harness.catalogue().import_entry(run, CATALOGUE_SLUG, other))
        assert code == "pending_action.changed_since_approval"

    async def test_catalogue_import_retry_after_consume_finishes_without_a_second_approval(
        self, harness: M05CatalogueHarness
    ) -> None:
        await _shipped(harness)
        run = await harness.assistant_run("t1")
        action = await harness.approved_import(run, CATALOGUE_SLUG, _public())
        body = _public(approved_action_id=action)
        await harness.lose_next_answer_after_consume()
        assert await _catalogue_code(harness.catalogue().import_entry(run, CATALOGUE_SLUG, body))
        builder = await harness.context("t1", "session", "builder")
        assert await _held(harness, builder) == {}  # used up, nothing imported yet
        opi = await harness.catalogue().import_entry(run, CATALOGUE_SLUG, body)
        assert await _held(harness, builder) == {opi: ("repos/list-for-org",)}

    async def test_catalogue_import_refused_consume_imports_nothing(
        self, harness: M05CatalogueHarness
    ) -> None:
        await _shipped(harness)
        run = await harness.assistant_run("t1")
        another_run = await harness.assistant_run("t1")
        theirs = await harness.approved_import(another_run, CATALOGUE_SLUG, _public())
        body = _public(approved_action_id=theirs)  # not created by this run
        assert (
            await _catalogue_code(harness.catalogue().import_entry(run, CATALOGUE_SLUG, body))
            == "pending_action.not_approved"
        )
        builder = await harness.context("t1", "session", "builder")
        assert await _held(harness, builder) == {}
        # The owning run's own call still works: the refusal left no claim behind.
        assert await harness.catalogue().import_entry(another_run, CATALOGUE_SLUG, body)

    async def test_catalogue_import_already_used_action_of_another_request_imports_nothing(
        self, harness: M05CatalogueHarness
    ) -> None:
        await _shipped(harness)
        run = await harness.assistant_run("t1")
        action = await harness.approved_import(run, CATALOGUE_SLUG, _public())
        await harness.catalogue().import_entry(
            run, CATALOGUE_SLUG, _public(approved_action_id=action)
        )
        builder = await harness.context("t1", "session", "builder")
        before = await _held(harness, builder)
        # A different request reusing the used action: a bare ``already_used`` proves nothing.
        reuse = CatalogueImportIn(
            operations=("repos/get",), for_target_id="agt_x", approved_action_id=action
        )
        code = await _catalogue_code(harness.catalogue().import_entry(run, CATALOGUE_SLUG, reuse))
        assert code in {"pending_action.changed_since_approval", "pending_action.already_used"}
        assert await _held(harness, builder) == before

    async def test_catalogue_import_retry_after_the_entry_changed_revision_or_digest_imports_nothing(  # noqa: E501
        self, harness: M05CatalogueHarness
    ) -> None:
        await _shipped(harness)
        run = await harness.assistant_run("t1")
        admin = await harness.context("t1", "session", "admin")
        builder = await harness.context("t1", "session", "builder")
        action = await harness.approved_import(run, CATALOGUE_SLUG, _public())
        body = _public(approved_action_id=action)
        await harness.lose_next_answer_after_consume()
        assert await _catalogue_code(harness.catalogue().import_entry(run, CATALOGUE_SLUG, body))
        # Turned off and on again between the consume and the retry: a new settings revision.
        for enabled in (False, True):
            await harness.catalogue().update_settings(
                admin, CATALOGUE_SLUG, ApiCatalogueSettingsIn(enabled=enabled)
            )
        code = await _catalogue_code(harness.catalogue().import_entry(run, CATALOGUE_SLUG, body))
        assert code == "pending_action.changed_since_approval"
        assert await _held(harness, builder) == {}
        # The same for a re-shipped document.
        action = await harness.approved_import(run, CATALOGUE_SLUG, _public())
        body = _public(approved_action_id=action)
        await harness.lose_next_answer_after_consume()
        assert await _catalogue_code(harness.catalogue().import_entry(run, CATALOGUE_SLUG, body))
        await harness.ship_entry(catalogue_entry(_DIGEST_B))
        code = await _catalogue_code(harness.catalogue().import_entry(run, CATALOGUE_SLUG, body))
        assert code == "pending_action.changed_since_approval"
        assert await _held(harness, builder) == {}

    async def test_catalogue_import_two_concurrent_calls_with_one_action_import_once(
        self, harness: M05CatalogueHarness
    ) -> None:
        await _shipped(harness)
        run = await harness.assistant_run("t1")
        action = await harness.approved_import(run, CATALOGUE_SLUG, _public())
        body = _public(approved_action_id=action)
        results = await asyncio.gather(
            harness.catalogue().import_entry(run, CATALOGUE_SLUG, body),
            harness.catalogue().import_entry(run, CATALOGUE_SLUG, body),
            return_exceptions=True,
        )
        # Both calls answer the one import: the second waits on the claim row's lock, then finds
        # it done and answers it, with no second consume and no second import.
        assert all(isinstance(r, str) for r in results), results
        ids = set(results)
        assert len(ids) == 1, results
        builder = await harness.context("t1", "session", "builder")
        assert await _held(harness, builder) == {ids.pop(): ("repos/list-for-org",)}

    async def test_catalogue_import_extension_after_a_digest_change_is_refused_unless_it_names_every_held_operation(  # noqa: E501
        self, harness: M05CatalogueHarness
    ) -> None:
        await _shipped(harness)
        builder = await harness.context("t1", "session", "builder")
        opi = await harness.catalogue().import_entry(builder, CATALOGUE_SLUG, _public())
        ref = ToolRef(tool_id=imported_tool_id(opi, "repos/list-for-org"), schema_version=1)
        await harness.ship_entry(catalogue_entry(_DIGEST_B, list_summary="Changed upstream"))
        refused = harness.catalogue().import_entry(builder, CATALOGUE_SLUG, _public("repos/get"))
        assert await _catalogue_code(refused) == "openapi_import.document_changed"
        unchanged = await harness.tools().describe_tool(builder, ref)
        assert unchanged.document_digest == _DIGEST_A
        # A full re-import names every held operation: the changed one gets its next version.
        await harness.catalogue().import_entry(
            builder, CATALOGUE_SLUG, _public("repos/list-for-org", "repos/get")
        )
        newer = await harness.tools().describe_tool(
            builder, ToolRef(tool_id=ref.tool_id, schema_version=2)
        )
        assert newer.document_digest == _DIGEST_B
        assert (await harness.tools().describe_tool(builder, ref)).document_digest == _DIGEST_A

    async def test_approval_view_first_build_eligible_only_for_an_enabled_connection_free_read_only_import(  # noqa: E501
        self, harness: M05CatalogueHarness
    ) -> None:
        await _shipped(harness)
        run = await harness.assistant_run("t1")
        view = await harness.catalogue().approval_view(run, CATALOGUE_SLUG, 1, _public())
        assert view.first_build_eligible and CATALOGUE_HOST in view.diff
        assert view.content_hash == catalogue_import_hash(
            slug=CATALOGUE_SLUG,
            document_digest=_DIGEST_A,
            operations=["repos/list-for-org"],
            connection_id=None,
            for_target_id=None,
        )
        for body in (
            _public("repos/list-for-org", connection_id="conn_x"),
            CatalogueImportIn(operations=("issues/create",)),
            CatalogueImportIn(operations=("repos/list-private",)),
        ):
            got = await harness.catalogue().approval_view(run, CATALOGUE_SLUG, 1, body)
            assert got.first_build_eligible is False, body
        # A stale revision is refused, never rendered.
        code = await _catalogue_code(
            harness.catalogue().approval_view(run, CATALOGUE_SLUG, 2, _public())
        )
        assert code == "pending_action.changed_since_approval"

    async def test_imported_tool_descriptor_carries_its_http_call_and_document_digest(
        self, harness: M05CatalogueHarness
    ) -> None:
        await _shipped(harness)
        builder = await harness.context("t1", "session", "builder")
        opi = await harness.catalogue().import_entry(builder, CATALOGUE_SLUG, _public())
        tool = await harness.tools().describe_tool(
            builder, ToolRef(tool_id=imported_tool_id(opi, "repos/list-for-org"), schema_version=1)
        )
        assert tool.http_call is not None
        assert (tool.http_call.method, tool.http_call.path) == ("GET", "/orgs/{org}/repos")
        assert tool.http_call.server_host == CATALOGUE_HOST and tool.hosts == (CATALOGUE_HOST,)
        assert [(p.name, p.where) for p in tool.http_call.parameters] == [("org", "path")]
        assert tool.document_digest == _DIGEST_A and tool.source == "openapi"

    async def test_find_tools_matches_any_word_and_ranks_by_words_matched(
        self, harness: M05CatalogueHarness
    ) -> None:
        builder = await harness.context("t1", "session", "builder")
        found = await harness.tools().find_tools(
            builder, ToolQuery(q="read one file from the checkout"), PageParams()
        )
        ids = [t.tool_id for t in found.items]
        assert ids and ids[0] == "files.read", ids  # the most words matched leads
        assert "files.list" in ids  # one word is enough
        none = await harness.tools().find_tools(
            builder, ToolQuery(q="zzzunknownword"), PageParams()
        )
        assert none.items == []

    async def test_find_tools_reads_keywords_and_a_plural_matches_its_singular(
        self, harness: M05CatalogueHarness
    ) -> None:
        await _shipped(harness)
        builder = await harness.context("t1", "session", "builder")
        opi = await harness.catalogue().import_entry(builder, CATALOGUE_SLUG, _public("repos/get"))
        # "stars" is no word of the tool's id, name or description: only its keyword "star".
        found = await harness.tools().find_tools(builder, ToolQuery(q="stars"), PageParams())
        assert imported_tool_id(opi, "repos/get") in {t.tool_id for t in found.items}
        listed = await harness.catalogue().list_entries(builder, "organizations", PageParams())
        assert [e.slug for e in listed.items] == [CATALOGUE_SLUG]

    async def test_find_tools_with_general_lists_the_web_tools_on_the_first_page_after_a_full_page_of_matches(  # noqa: E501
        self, harness: M05CatalogueHarness
    ) -> None:
        for tool_id in ("web.fetch", "http.request"):
            await harness.add_builtin(_echo_general(tool_id))
        builder = await harness.context("t1", "session", "builder")
        query = ToolQuery(q="file", with_general=True)
        first = await harness.tools().find_tools(builder, query, PageParams(limit=1))
        assert len(first.items) == 1 and first.next_cursor is not None  # a full page of matches
        general = getattr(first, "general", [])
        assert {t.tool_id for t in general} >= {"web.fetch", "http.request"}
        assert all(t.general for t in general)
        assert not any(t.general for t in first.items)
        later = await harness.tools().find_tools(
            builder, query, PageParams(limit=1, cursor=first.next_cursor)
        )
        assert getattr(later, "general", []) == []  # the first page only
        plain = await harness.tools().find_tools(builder, ToolQuery(q="file"), PageParams())
        assert getattr(plain, "general", []) == []


def _echo_general(tool_id: str) -> ToolDescriptor:
    """A general web tool as ``oaf/builtin`` declares it, for the search tests."""
    return ToolDescriptor(
        tool_id=tool_id,
        name=tool_id,
        description="Reads a web page or a public web API from an allowed host.",
        schema_version=1,
        input_schema={"type": "object"},
        output_schema={"type": "object"},
        effect="read" if tool_id != "http.request" else "write_act",
        source="builtin",
        keywords=("web", "api", "http"),
    )
