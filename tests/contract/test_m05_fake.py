# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""Runs ``M05ToolsSuite`` against ``FakeTools`` and ``ToolRunnerSuite`` against ``FakeToolRunner``,
and the fakes' own behaviour around them.

Every token and id here is planted; none is a credential.
"""

import hashlib
import itertools
from datetime import timedelta
from typing import Any

import pytest
from pydantic import SecretStr

from oaf_kernel.approval import approval_required
from oaf_kernel.context import Actor, CredentialKind, TenantContext
from oaf_kernel.contracts.m05_tools import (
    ApprovedPublisher,
    PackageMount,
    ReconcileOutcome,
    ToolCall,
    ToolQuery,
    ToolRef,
    ToolResult,
    ToolRunner,
)
from oaf_kernel.errors import ApiError, load_messages
from oaf_kernel.fakes.m05_tools import RAISING_TOOL, SLICE_BUILTIN_TOOLS, FakeToolRunner, FakeTools
from oaf_kernel.pagination import PageParams
from oaf_kernel.testing import m05_tools
from oaf_kernel.testing.harness import DEFERRED as ALL_DEFERRED
from oaf_kernel.testing.harness import REAL_ONLY as ALL_REAL_ONLY
from oaf_kernel.testing.harness import SUITES, Role, deferred_names_present
from oaf_kernel.testing.m05_packages import (
    PUBLISHER,
    TEST_ROOT,
    TestKey,
    default_trust,
    sample_manifest,
    signed_package,
)
from oaf_kernel.testing.m05_tools import (
    DEFERRED,
    REPOSITORY,
    TOKEN,
    M05ToolsSuite,
    OAuthCallback,
    OAuthSetup,
    Outcome,
    ProxyFetch,
    ToolRunnerSuite,
)

_ACTOR_KIND = {
    "session": "user",
    "api_key": "api_key",
    "delegation": "user",
    "run": "run",
    "job": "job",
}
_SEQ = itertools.count(1)


def _ctx(tenant: str, kind: CredentialKind, actor_id: str | None = None) -> TenantContext:
    return TenantContext(
        tenant_id=tenant,
        actor=Actor(kind=_ACTOR_KIND.get(kind, "user"), id=actor_id or f"act_{next(_SEQ)}"),  # type: ignore[arg-type]
        credential=kind,
        credential_hash=SecretStr("hash-planted"),
        source="ui",
        request_id="req_1",
    )


class FakeToolsHarness:
    kind = "fake"

    def __init__(self) -> None:
        self.fake = FakeTools()
        self.tools = self.fake
        self.connections = self.fake
        self.trust = self.fake
        self._operator: TenantContext | None = None
        self._admin_of: dict[str, TenantContext] = {}
        # As an operator would before the first install: approve the kit's publisher for the
        # test root (which is the fake's own root, already pinned).
        self.fake._approved.add(
            ApprovedPublisher(publisher=PUBLISHER, root_fingerprint=TEST_ROOT.fingerprint)
        )

    async def context(self, tenant: str, kind: CredentialKind, role: Role | None = None):
        ctx = _ctx(tenant, kind)
        self.fake.set_role(ctx.actor.id, role or "builder")
        return ctx

    async def advance(self, delta: timedelta) -> None:
        self.fake.clock.advance(delta)

    async def create_github_connection(self, ctx: TenantContext, repository: str, token: str):
        info = self.fake.add_connection(ctx, name="demo", repository=repository, secret=token)
        return info.connection_id

    async def deny_use(self, connection_id: str, ctx: TenantContext) -> None:
        self.fake.set_usable(connection_id, ctx.actor.id, False)

    async def allow_use(self, connection_id: str, ctx: TenantContext) -> None:
        self.fake.set_usable(connection_id, ctx.actor.id, True)

    async def run_context(self, tenant: str, connection_ids: list[str]) -> TenantContext:
        ctx = _ctx(tenant, "run", actor_id=f"run_{next(_SEQ):032x}")
        self.fake.bind(ctx.actor.id, connection_ids)
        return ctx

    # --- phase 3 ---

    async def operator_context(self) -> TenantContext:
        if self._operator is None:
            self._operator = _ctx("installation", "session", actor_id="usr_operator")
            self.fake.add_operator(self._operator.actor.id)
        return self._operator

    async def job_context(self, tenant: str) -> TenantContext:
        return _ctx(tenant, "job", actor_id=f"job_{next(_SEQ)}")

    async def assistant_context(self, tenant: str, allowed_operations: frozenset[str]):
        ctx = _ctx(tenant, "run", actor_id=f"run_{next(_SEQ):032x}")
        self.fake.bind_assistant(ctx.actor.id, allowed_operations)
        return ctx

    def own_root_certificate(self, publisher: str, key: TestKey, key_id: str) -> bytes:
        return self.fake.own_root_certificate(publisher, key, key_id)

    async def own_root_fingerprint(self) -> str:
        return self.fake.own_root.fingerprint

    async def approve_publisher(self, ctx: TenantContext, publisher: str, fingerprint: str):
        await self.fake.approve_publisher(ctx, publisher, fingerprint)

    async def revoke_key(self, ctx: TenantContext, key_id: str) -> str:
        return await self.fake.revoke_key(ctx, key_id)

    async def install_package(self, ctx, archive, signatures, certs) -> str:
        return await self.fake.install_package(ctx, archive, signatures, certs)

    async def serve_mcp(self, url: str, tools: list[dict[str, Any]]) -> None:
        self.fake.serve_mcp(url, tools)

    @staticmethod
    async def _outcome(awaitable) -> Outcome:
        try:
            new_id = await awaitable
        except ApiError as exc:
            message = load_messages("en")[exc.code]
            return Outcome(error_code=exc.code, status=exc.status, message=message)
        return Outcome(id=new_id)

    async def register_mcp(self, ctx, url, *, connection_id=None) -> Outcome:
        return await self._outcome(
            self.fake.register_mcp_server(ctx, url, connection_id=connection_id)
        )

    async def refresh_mcp(self, ctx, mcp_server_id) -> Outcome:
        return await self._outcome(self.fake.refresh_mcp_server(ctx, mcp_server_id))

    async def platform_fetches(self) -> list[ProxyFetch]:
        return [
            ProxyFetch(f.url, f.method, f.mode, f.through_proxy, f.tenant_credential)
            for f in self.fake.fetches
        ]

    async def create_injectable_connection(self, ctx: TenantContext) -> str:
        return self.fake.add_connection(ctx, name="mail", kind="imap_smtp").connection_id

    async def _tenant_admin(self, tenant: str) -> TenantContext:
        if tenant not in self._admin_of:
            self._admin_of[tenant] = await self.context(tenant, "session", "admin")
        return self._admin_of[tenant]

    async def create_oauth_connection(self, ctx: TenantContext) -> OAuthSetup:
        admin = await self._tenant_admin(ctx.tenant_id)
        app_id, client_secret_id = await self.fake.create_oauth_app(admin, "planted-client-secret")
        self._app_of = getattr(self, "_app_of", {})
        info = self.fake.add_connection(ctx, name="mail", kind="gmail", secret="{}")
        self._app_of[info.connection_id] = app_id
        return OAuthSetup(connection_id=info.connection_id, client_secret_id=client_secret_id)

    async def update_connection(self, ctx, connection_id, **fields) -> None:
        await self.fake.update_connection(ctx, connection_id, **fields)

    async def vault_value(self, secret_id: str) -> str | None:
        return self.fake.vault.value(secret_id)

    async def oauth_start(self, ctx: TenantContext, connection_id: str) -> str:
        return await self.fake.oauth_start(ctx, connection_id, self._app_of[connection_id])

    async def oauth_callback(self, state: str, code: str = "code-planted") -> OAuthCallback:
        try:
            credential = await self.fake.oauth_callback(state, code=code)
        except ApiError as exc:
            return OAuthCallback(error_code=exc.code, credential=None)
        return OAuthCallback(error_code=None, credential=credential)

    async def oauth_consume(self, state: str) -> OAuthCallback:
        try:
            credential = await self.fake.oauth_consume(state)
        except ApiError as exc:
            return OAuthCallback(error_code=exc.code, credential=None)
        return OAuthCallback(error_code=None, credential=credential)

    async def secret_access(self, ctx, secret_id, op) -> str | None:
        try:
            await self.fake.secret_access(ctx, secret_id, op)
        except ApiError as exc:
            return exc.code
        return None

    async def set_token_expiry(self, connection_id: str, expires_in: timedelta) -> None:
        self.fake.set_token_expiry(connection_id, self.fake.clock.now() + expires_in)

    async def enqueue_due_refreshes(self) -> list[str]:
        return await self.fake.enqueue_due_oauth_refreshes()

    async def events(self, tenant: str, event_type: str) -> list[dict[str, Any]]:
        return [p for t, kind, p in self.fake.events if t == tenant and kind == event_type]

    async def audit(self, tenant: str | None):
        if tenant is None:
            return [e for e in self.fake.audit if e.scope == "installation"]
        return [e for e in self.fake.audit if e.scope == "tenant" and e.tenant_id == tenant]

    async def db(self, role: str, statement: str, params=None):
        raise AssertionError("a REAL_ONLY step: the fake has no database")

    def installs_ran_package_code(self) -> bool:
        raise AssertionError("a REAL_ONLY step: the fake has no process to watch")


class FakeToolRunnerHarness:
    kind = "fake"

    # Per tool: a scripted success and (for the untrusted three) a scripted error, chosen by input.
    _OK = {
        "files.list": ({"path": "."}, {"paths": ["README.md"]}),
        "files.read": ({"path": "README.md"}, {"content": "hello from the repository"}),
        "files.write": ({"path": "a.txt", "content": "x"}, {"path": "a.txt", "bytes": 1}),
        "git.open_pull_request": ({"title": "Add"}, {"number": 1, "url": "https://g.test/1"}),
        "github.get_pull_request_files": (
            {"number": 1},
            {"files": [], "truncated": False, "truncated_reasons": []},
        ),
        "github.post_pull_request_review": (
            {"number": 1, "verdict": "approve", "body": "Looks right."},
            {"review_id": 7, "verdict": "approve", "html_url": "https://g.test/1#r7"},
        ),
    }
    _ERR = {
        "files.list": ({"path": "../x"}, "tool.path_outside_workspace"),
        "files.read": ({"path": "../x"}, "tool.path_outside_workspace"),
        "git.open_pull_request": ({"title": "Nothing"}, "git.nothing_to_commit"),
        "github.get_pull_request_files": ({"number": 404}, "github.not_found"),
        "github.post_pull_request_review": (
            {"number": 1, "verdict": "comment", "body": "two of mine"},
            "github.review_failed",
        ),
    }

    def __init__(self) -> None:
        self.fake = FakeToolRunner()
        self.runner = self.fake
        for tool_id, (given, output) in self._OK.items():
            self.fake.script_result(tool_id, output, input_match=given)
        for tool_id, (given, code) in self._ERR.items():
            self.fake.script_result(tool_id, error=code, input_match=given)
        write_err = {"path": "../x", "content": ""}
        self.fake.script_result(
            "files.write", error="tool.path_outside_workspace", input_match=write_err
        )

    _RAISE = {
        "files.list": {"path": "raise"},
        "files.read": {"path": "raise"},
        "git.open_pull_request": {"title": "raise"},
        "github.get_pull_request_files": {"number": 99},
        "github.post_pull_request_review": {"number": 99, "verdict": "comment", "body": "raise"},
    }
    _RAISED = "planted failure inside the tool: /w/repo/secret-path"

    def raising_call(self, tool_id: str) -> tuple[ToolCall, str]:
        given = self._RAISE[tool_id]
        self.fake.script_raise(tool_id, RuntimeError(self._RAISED), input_match=given)
        return ToolCall(tool_id=tool_id, schema_version=1, input=given), self._RAISED

    def unknown_outcome_call(self) -> tuple[ToolRunner, ToolCall]:
        self.fake.script_outcome_unknown("git.open_pull_request", as_result=True)
        return self.fake, self.success_call("git.open_pull_request")

    def failing_call(self) -> tuple[ToolCall, str]:
        call = ToolCall(
            tool_id="files.write", schema_version=1, input={"path": "../x", "content": ""}
        )
        return call, "tool.path_outside_workspace"

    def success_call(self, tool_id: str) -> ToolCall:
        return ToolCall(tool_id=tool_id, schema_version=1, input=self._OK[tool_id][0])

    def error_call(self, tool_id: str) -> ToolCall:
        return ToolCall(tool_id=tool_id, schema_version=1, input=self._ERR[tool_id][0])

    # --- phase 3 ---

    trust = default_trust()

    @staticmethod
    def _mount(tag: str) -> PackageMount:
        digest = "sha256:" + hashlib.sha256(tag.encode()).hexdigest()
        return PackageMount(
            package="acme/echo",
            package_version="1.0.0",
            identity_digest=digest,
            archive_object=f"obj_{tag}",
            signature_objects=(f"obj_{tag}_sig",),
        )

    def trusted_mount(self) -> PackageMount:
        mount = self._mount("trusted")
        self.fake.trusted_digests.add(mount.identity_digest)
        return mount

    def tampered_mount(self) -> PackageMount:
        return self._mount("tampered")  # its digest is not one any signature covers

    def mismatched_mount(self) -> PackageMount:
        mount = self.trusted_mount().model_copy(update={"identity_digest": "sha256:" + "1" * 64})
        self.fake.trusted_digests.add(mount.identity_digest)
        self.fake.script_manifest_mismatch(mount.identity_digest)
        return mount

    def abi_mismatched_mount(self) -> PackageMount:
        mount = self._mount("abi")
        self.fake.trusted_digests.add(mount.identity_digest)
        self.fake.script_abi_mismatch(mount.identity_digest)
        return mount

    def schema_calls(self) -> tuple[ToolCall, ToolCall]:
        self.fake.script_result("http.get", {"status": "not-an-integer"}, input_match={"url": "x"})
        return (
            ToolCall(tool_id="http.get", schema_version=1, input={"no_url": 1}),
            ToolCall(tool_id="http.get", schema_version=1, input={"url": "x"}),
        )

    def idempotency_calls(self, key: str) -> tuple[ToolCall, ToolCall]:
        self.fake.script_result("email.send", {"message_id": "m1"})
        self.fake.script_result("http.get", {"status": 200, "body": ""})
        return (
            ToolCall(
                tool_id="email.send", schema_version=1, input={"to": "a"}, idempotency_key=key
            ),
            ToolCall(tool_id="http.get", schema_version=1, input={"url": "u"}, idempotency_key=key),
        )

    def received_idempotency_key(self, tool_id: str) -> str | None:
        return self.fake.delivered_keys[tool_id][-1]

    def reconcile_calls(self) -> tuple[ToolCall, ToolCall]:
        found = ToolResult(output={"message_id": "m1"}, untrusted=True)
        self.fake.script_reconcile("email.send", ReconcileOutcome(outcome="done", result=found))
        return (
            ToolCall(tool_id="http.get", schema_version=1, input={"url": "u"}),
            ToolCall(tool_id="email.send", schema_version=1, input={"to": "a"}),
        )


class TestM05ToolsOnFake(M05ToolsSuite):
    @pytest.fixture
    def harness(self) -> FakeToolsHarness:
        return FakeToolsHarness()


class TestToolRunnerOnFake(ToolRunnerSuite):
    @pytest.fixture
    def harness(self) -> FakeToolRunnerHarness:
        return FakeToolRunnerHarness()


# --- registration ---------------------------------------------------------------------------


def test_both_suites_are_registered_with_the_issues_real_only_names() -> None:
    assert SUITES["M05ToolsSuite"] is M05ToolsSuite
    assert SUITES["ToolRunnerSuite"] is ToolRunnerSuite
    # oaf-kernel#26's REAL_ONLY list, split by the suite that writes each; the revocation at token
    # store left it in oaf-kernel#187, when the fake began to spend the credential.
    assert ALL_REAL_ONLY["M05ToolsSuite"] == {
        "test_install_runs_no_package_code",
        "test_platform_side_fetches_go_only_through_proxy_fetch",
        "test_oauth_code_exchange_goes_through_proxy_in_oauth_exchange_mode_without_tenant_credential",
        "test_job_credential_admitted_only_on_listed_tables",
    }
    assert ALL_REAL_ONLY["ToolRunnerSuite"] == {"test_prepare_box_refuses_abi_mismatch"}


def test_fake_approval_required_is_the_kernel_function() -> None:
    assert FakeTools.approval_required is approval_required
    assert FakeTools().approval_required is approval_required


def test_no_deferred_name_is_written() -> None:
    assert ALL_DEFERRED[m05_tools.__name__] == DEFERRED
    assert deferred_names_present(SUITES, ALL_DEFERRED) == []
    # Every section 7 name is written but the OpenAPI import's (phase 4) and, since
    # OpenAgenticFramework#598, seven of the catalogue's, which come with oaf-api's import route.
    assert DEFERRED["test_openapi_import_server_host_must_be_in_connection_secret_hosts"] == 4
    assert len(DEFERRED) == 8 and set(DEFERRED.values()) == {4}


# --- the issue's named tests, against the fakes --------------------------------------------


async def test_route_specs_never_carry_a_secret_value() -> None:
    harness = FakeToolsHarness()
    owner = _ctx("t1", "session")
    connection_id = await harness.create_github_connection(owner, REPOSITORY, TOKEN)
    run = await harness.run_context("t1", [connection_id])
    specs = await harness.fake.route_specs(run, [connection_id])
    assert len(specs) == 2
    for spec in specs:
        assert TOKEN not in spec.model_dump_json()
        assert spec.secret_id.startswith("sec_fake")


async def test_failing_tool_returns_error_result_not_raise() -> None:
    runner = FakeToolRunner()
    result = await runner.execute(ToolCall(tool_id=RAISING_TOOL, schema_version=1))
    assert result.error is not None and result.error.code == "platform.internal"
    assert FakeToolRunner.raised_text not in result.model_dump_json()


# --- FakeTools ------------------------------------------------------------------------------


async def test_another_tenants_connection_is_not_found() -> None:
    fake = FakeTools()
    info = fake.add_connection(_ctx("t1", "session"), name="demo", repository=REPOSITORY)
    with pytest.raises(ApiError) as raised:
        await fake.get_connection(_ctx("t2", "session"), info.connection_id)
    assert raised.value.code == "connection.not_found"


async def test_a_run_reads_only_its_bound_connections() -> None:
    fake = FakeTools()
    owner = _ctx("t1", "session")
    bound = fake.add_connection(owner, name="a", repository="acme/a").connection_id
    other = fake.add_connection(owner, name="b", repository="acme/b").connection_id
    run = _ctx("t1", "run", actor_id="run_" + "a" * 32)
    fake.bind(run.actor.id, [bound])
    assert (await fake.get_connection(run, bound)).repository == "acme/a"
    with pytest.raises(ApiError) as raised:
        await fake.get_connection(run, other)
    assert raised.value.code == "auth.forbidden"


async def test_route_specs_need_a_run_credential_and_check_usable_refuses_one() -> None:
    fake = FakeTools()
    owner = _ctx("t1", "session")
    cid = fake.add_connection(owner, name="a", repository="acme/a").connection_id
    with pytest.raises(ApiError) as raised:
        await fake.route_specs(owner, [cid])
    assert raised.value.code == "auth.credential_kind_not_accepted"
    with pytest.raises(ApiError) as raised:
        await fake.check_usable(_ctx("t1", "run"), [cid], None)
    assert raised.value.code == "auth.credential_kind_not_accepted"


def test_add_connection_refuses_an_unknown_kind_and_a_bad_repository() -> None:
    fake = FakeTools()
    owner = _ctx("t1", "session")
    with pytest.raises(ApiError) as raised:
        fake.add_connection(owner, name="a", repository="acme/a", kind="no_such_kind")
    assert raised.value.code == "connection.kind_not_found"
    with pytest.raises(ApiError) as raised:
        fake.add_connection(owner, name="a", repository="acme/a/b")
    assert raised.value.code == "connection.repository_invalid"


async def test_fail_next_raises_once() -> None:
    fake = FakeTools()
    ctx = _ctx("t1", "session")
    fake.fail_next("describe_tool", "tool.not_found")
    ref = ToolRef(tool_id="files.read", schema_version=1)
    with pytest.raises(ApiError):
        await fake.describe_tool(ctx, ref)
    assert (await fake.describe_tool(ctx, ref)).tool_id == "files.read"
    with pytest.raises(ValueError):
        fake.fail_next("describe_tool", "not.a_code")


async def test_find_tools_filters_and_pages() -> None:
    fake = FakeTools()
    ctx = _ctx("t1", "session")
    everything = await fake.find_tools(ctx, ToolQuery(), PageParams())
    assert [t.tool_id for t in everything.items] == sorted(
        [
            "email.send",  # section 6's two seeded tools beside the slices' six
            "http.get",
            "files.list",
            "files.read",
            "files.write",
            "git.open_pull_request",
            "github.get_pull_request_files",
            "github.post_pull_request_review",
        ]
    )
    write_act = await fake.find_tools(ctx, ToolQuery(effect="write_act"), PageParams())
    assert [t.tool_id for t in write_act.items] == [
        "email.send",
        "git.open_pull_request",
        "github.post_pull_request_review",
    ]
    first = await fake.find_tools(ctx, ToolQuery(), PageParams(limit=5))
    assert len(first.items) == 5 and first.next_cursor is not None
    rest = await fake.find_tools(ctx, ToolQuery(), PageParams(limit=5, cursor=first.next_cursor))
    assert [t.tool_id for t in rest.items] == [
        "github.get_pull_request_files",
        "github.post_pull_request_review",
        "http.get",
    ]
    assert rest.next_cursor is None


async def test_a_newer_schema_version_does_not_change_an_existing_pin() -> None:
    fake = FakeTools()
    ctx = _ctx("t1", "session")
    v1 = await fake.describe_tool(ctx, ToolRef(tool_id="files.read", schema_version=1))
    fake.add_schema_version(v1.model_copy(update={"schema_version": 2}))
    (pin,) = await fake.pin_tools(ctx, [ToolRef(tool_id="files.read", schema_version=1)])
    assert pin.schema_version == 1
    listed = await fake.find_tools(ctx, ToolQuery(q="read a file"), PageParams())
    # Any word matches since OpenAgenticFramework#598 (B7): the tool matching both words leads.
    first = listed.items[0]
    assert (first.tool_id, first.schema_version) == ("files.read", 2)


# --- FakeToolRunner -------------------------------------------------------------------------


async def test_runner_validates_input_and_scripted_output_and_never_raises() -> None:
    runner = FakeToolRunner()
    bad_input = await runner.execute(ToolCall(tool_id="files.read", schema_version=1, input={}))
    assert bad_input.error is not None and bad_input.error.code == "tool.input_invalid"
    runner.script_result("files.list", {"wrong": 1})
    bad_output = await runner.execute(ToolCall(tool_id="files.list", schema_version=1))
    assert bad_output.error is not None and bad_output.error.code == "tool.output_invalid"
    unknown = await runner.execute(ToolCall(tool_id="shell.run", schema_version=1))
    assert unknown.error is not None and unknown.error.code == "tool.not_found"
    runner.script_raise("files.list", ValueError("boom"))
    raised = await runner.execute(ToolCall(tool_id="files.list", schema_version=1))
    assert raised.error is not None and raised.error.code == "platform.internal"


async def test_runner_marks_untrusted_by_tool() -> None:
    runner = FakeToolRunner()
    runner.script_result("files.write", {"path": "a.txt", "bytes": 1})
    runner.script_result("git.open_pull_request", error="github.validation_failed")
    write = await runner.execute(
        ToolCall(tool_id="files.write", schema_version=1, input={"path": "a.txt", "content": "x"})
    )
    assert write.untrusted is False
    pr = await runner.execute(
        ToolCall(tool_id="git.open_pull_request", schema_version=1, input={"title": "t"})
    )
    assert pr.untrusted is True and pr.error is not None  # untrusted on error too (S10-2)
    assert [c.tool_id for c in runner.calls] == ["files.write", "git.open_pull_request"]


# --- slices 3 and 4: the two catalogue entries (S30-5) ---------------------------------------


async def test_the_reviewer_tools_are_catalogued_with_the_contracts_inputs() -> None:
    from jsonschema import Draft202012Validator

    fake = FakeTools()
    ctx = _ctx("t1", "session")
    files = await fake.describe_tool(
        ctx, ToolRef(tool_id="github.get_pull_request_files", schema_version=1)
    )
    review = await fake.describe_tool(
        ctx, ToolRef(tool_id="github.post_pull_request_review", schema_version=1)
    )
    assert (files.effect, files.connection_kind) == ("read", "github_token")
    assert (review.effect, review.connection_kind) == ("write_act", "github_token")
    # Outside the ledger in slices 3 and 4 (S10-5): no reconcile operation.
    assert review.reconcile_operation is None and review.accepts_idempotency_key is False
    takes_files = Draft202012Validator(files.input_schema).is_valid
    assert takes_files({"number": 1}) and takes_files({"number": 9_999_999_999})
    for bad in ({"number": 0}, {"number": 10_000_000_000}, {"number": "1"}, {"number": 1.5}, {}):
        assert not takes_files(bad), bad
    assert not takes_files({"number": 1, "page": 2})
    takes_review = Draft202012Validator(review.input_schema).is_valid
    good = {"number": 3, "verdict": "approve", "body": "ok"}
    assert takes_review(good)
    assert takes_review({**good, "body": "x" * 60_000})
    for bad in (
        {**good, "verdict": "approved"},
        {**good, "body": ""},
        {**good, "body": "x" * 60_001},
        {**good, "body": "hi <!-- oaf-run:run_0190c0de00007000800000000000abcd -->"},
        {**good, "body": "<!-- oaf-run:"},
        {**good, "event": "APPROVE"},
        {"number": 3, "verdict": "comment"},
    ):
        assert not takes_review(bad), bad
    shows_files = Draft202012Validator(files.output_schema).is_valid
    assert shows_files(
        {
            "files": [
                {
                    "filename": "a.png",
                    "status": "added",
                    "additions": 0,
                    "deletions": 0,
                    "patch": None,
                    "patch_missing": True,
                }
            ],
            "truncated": True,
            "truncated_reasons": ["page_limit"],
        }
    )
    assert not shows_files({"files": [], "truncated": True, "truncated_reasons": ["other"]})


# --- review round 2: tool ownership at install ----------------------------------------------


async def _operator(fake: FakeTools) -> TenantContext:
    op = _ctx("installation", "session", actor_id="usr_operator")
    fake.add_operator(op.actor.id)
    fake._approved.add(
        ApprovedPublisher(publisher=PUBLISHER, root_fingerprint=TEST_ROOT.fingerprint)
    )
    return op


def _tool_dict(name: str, version: int = 1, description: str = "Echoes its input.") -> dict:
    tool = dict(sample_manifest()["tools"][0])
    tool.update(name=name, schema_version=version, description=description)
    return tool


async def test_a_platform_package_cannot_shadow_a_builtin(tmp_path) -> None:
    fake = FakeTools()
    op = await _operator(fake)
    manifest = sample_manifest(name="oaf/builtin", tools=[_tool_dict("files.read")])
    signed = signed_package(tmp_path, manifest, publisher="oaf", key_id="oaf-1")
    with pytest.raises(ApiError) as raised:
        await fake.install_package(op, signed.archive, [signed.signature], [signed.certificate])
    assert raised.value.code == "package.manifest_invalid"
    ctx = _ctx("t1", "session")
    described = await fake.describe_tool(ctx, ToolRef(tool_id="files.read", schema_version=1))
    assert described.source == "builtin"


async def test_a_platform_package_cannot_take_another_publishers_tool(tmp_path) -> None:
    fake = FakeTools()
    op = await _operator(fake)
    acme = signed_package(tmp_path / "a", sample_manifest())
    await fake.install_package(op, acme.archive, [acme.signature], [acme.certificate])
    manifest = sample_manifest(name="oaf/builtin", tools=[_tool_dict("acme.echo", 2)])
    signed = signed_package(tmp_path / "b", manifest, publisher="oaf", key_id="oaf-1")
    with pytest.raises(ApiError) as raised:
        await fake.install_package(op, signed.archive, [signed.signature], [signed.certificate])
    assert raised.value.code == "package.manifest_invalid"


async def test_a_newer_package_version_keeps_an_unchanged_tool_and_refuses_a_changed_one(
    tmp_path,
) -> None:
    fake = FakeTools()
    op = await _operator(fake)
    first = signed_package(tmp_path / "a", sample_manifest())
    await fake.install_package(op, first.archive, [first.signature], [first.certificate])
    ctx = _ctx("t1", "session")
    ref = ToolRef(tool_id="acme.echo", schema_version=1)
    (pin,) = await fake.pin_tools(ctx, [ref])
    same = sample_manifest(version="1.1.0", tools=[_tool_dict("acme.echo", 1)])
    newer = signed_package(tmp_path / "b", same)
    await fake.install_package(op, newer.archive, [newer.signature], [newer.certificate])
    assert (await fake.pin_tools(ctx, [ref])) == [pin]
    changed = sample_manifest(version="1.2.0", tools=[_tool_dict("acme.echo", 1, "Other.")])
    other = signed_package(tmp_path / "c", changed)
    with pytest.raises(ApiError) as raised:
        await fake.install_package(op, other.archive, [other.signature], [other.certificate])
    assert raised.value.code == "package.manifest_invalid"
    assert (await fake.pin_tools(ctx, [ref])) == [pin]


async def test_oauth_consume_keeps_the_flows_own_expiry() -> None:
    """Review round 1 (oaf-kernel#187): consuming a flow near its end binds a credential that dies
    at the flow's original expiry, not a fresh TTL from the moment of consumption."""
    from datetime import timedelta

    from oaf_kernel.fakes.m05_tools import OAUTH_FLOW_TTL

    harness = FakeToolsHarness()
    ctx = await harness.context("t1", "session", "admin")
    setup = await harness.create_oauth_connection(ctx)
    state = await harness.oauth_start(ctx, setup.connection_id)
    await harness.advance(OAUTH_FLOW_TTL - timedelta(seconds=30))
    consumed = await harness.oauth_consume(state)
    cred = consumed.credential
    assert cred is not None
    assert await harness.secret_access(cred, setup.client_secret_id, "use") is None  # live now
    await harness.advance(timedelta(seconds=30))  # the flow's original expiry
    assert await harness.secret_access(cred, setup.client_secret_id, "use") == "auth.forbidden"


async def test_a_scripted_unknown_outcome_is_raised_or_returned_and_recorded_either_way() -> None:
    """OpenAgenticFramework#629: both ways a runner reports one are scriptable, the raise is still
    the default, and a read tool has no unknown outcome to return."""
    runner = FakeToolRunner()
    call = ToolCall(tool_id="git.open_pull_request", schema_version=1, input={"title": "Add"})
    runner.script_outcome_unknown(call.tool_id)
    with pytest.raises(TimeoutError):
        await runner.execute(call)
    runner.script_outcome_unknown(call.tool_id, as_result=True)
    result = await runner.execute(call)
    assert result.outcome_unknown is True and result.untrusted is True
    assert result.error is not None and result.error.code == "tool.outcome_unknown"
    assert runner.calls == [call, call]
    with pytest.raises(ValueError, match="read tool"):
        runner.script_outcome_unknown("files.read", as_result=True)


async def test_a_read_tool_added_after_its_unknown_outcome_was_scripted_is_refused_too() -> None:
    """The check when scripting sees only the tools the fake holds then."""
    runner = FakeToolRunner()
    runner.script_outcome_unknown("planted.read", as_result=True)
    listed = next(d for d in SLICE_BUILTIN_TOOLS if d.effect == "read")
    runner.add_tool(listed.model_copy(update={"tool_id": "planted.read"}))
    with pytest.raises(AssertionError, match="read tool"):
        await runner.execute(ToolCall(tool_id="planted.read", schema_version=1))
