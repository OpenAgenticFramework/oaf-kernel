# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""The runner's box-start operations as the internal listener serves them (oaf-kernel#185).

``test_module_contracts.py`` checks what each declaration says; this file measures what the adapter
does with it, with the kernel's fake behind ``mount_internal`` and the typed client calling it as
``oaf-runner`` (or, for ``oauth_exchange``, ``oaf-api``) would:

- M03 ``mint_for_run`` and ``revoke_minted``: the token crosses unmasked, the minted id comes back,
  and the revoke reaches exactly that record;
- M05 ``package_mounts`` and ``get_trust_policy``: the certificates survive the wire; the trust
  policy answers with no credential and is refused one;
- M18 ``get_installation_object_for_run``: chunks reassemble to the object;
- M10 ``oauth_exchange``: ``api`` only, and no credential;
- M10 ``proxy_fetch`` with route kind ``oauth``, the token refresh (oaf-kernel#187): ``api`` under
  ``job`` only, the injected header unmasked;
- M04 ``get_prices`` (oaf-kernel#187): ``runner`` under ``run`` only, the tenant's own provider.

Each refusal (another caller, another kind, another run, a forwarded credential) is the adapter's or
the handler's, checked against a positive control on the same mount.
"""

import asyncio
import base64
import contextvars
import hashlib
from collections.abc import AsyncIterator, Awaitable, Callable
from pathlib import Path
from typing import Any

import httpx
import psycopg
import pytest
from fastapi import FastAPI
from helpers import TENANT_ID, TOKEN_HASH_BY_KIND
from pydantic import BaseModel, SecretStr
from sqlalchemy.ext.asyncio import AsyncConnection, AsyncEngine

from oaf_kernel.context import Actor, TenantContext
from oaf_kernel.contracts.m03_vault import (
    BrokerCredential,
    MintForRun,
    RevokeMinted,
    VaultInternalV1,
)
from oaf_kernel.contracts.m04_providers import GetPrices, ProviderCreate, ProvidersInternalV1
from oaf_kernel.contracts.m05_tools import (
    MAX_DESCRIBE_TOOLS,
    ApprovedPublisher,
    DescribedTool,
    DescribeToolsRequest,
    McpServerRouteRequest,
    PackageMountsRequest,
    ReportNeedsAttention,
    RequestTokenRefresh,
    ToolRef,
    ToolsInternalV1,
    TrustPolicyQuery,
)
from oaf_kernel.contracts.m09_orchestrator import DefinitionRef, PackagePin, RunPins
from oaf_kernel.contracts.m10_runner import OAuthExchangeRequest, OutboundRequest, RunnerInternalV1
from oaf_kernel.contracts.m18_files import FilesInternalV1, GetInstallationObjectForRun
from oaf_kernel.db import bind_credential, create_engine
from oaf_kernel.errors import ApiError, install_error_handler
from oaf_kernel.fakes.m03_vault import FakeVault, FakeVaultInternal
from oaf_kernel.fakes.m04_providers import FakeProviders, FakeProvidersInternal
from oaf_kernel.fakes.m05_tools import FakeTools, FakeToolsInternal
from oaf_kernel.fakes.m10_runner import FakeOAuthExchange
from oaf_kernel.fakes.m18_files import FakeFiles, FakeFilesInternal
from oaf_kernel.ids import new_id
from oaf_kernel.internal import ForwardedCall, idempotency_key, internal_client, mount_internal
from oaf_kernel.internal.contract import declared_operations
from oaf_kernel.testing.m03_vault import api_key
from oaf_kernel.testing.m05_packages import PUBLISHER, TEST_ROOT, sample_manifest, signed_package

RUNNER = "svc-token-runner-0001"
ORCH = "svc-token-orchestrator-0001"
API = "svc-token-api-0185"
RUN_A = "run_" + "a" * 32
RUN_B = "run_" + "b" * 32


class Served:
    """Every operation of ``protocol``: the ones ``inner`` serves are delegated and counted, the
    rest are not reached by these tests (``mount_internal`` needs a method for each)."""

    def __init__(self, protocol: type, inner: object) -> None:
        self.calls: list[str] = []
        for op in declared_operations(protocol):
            setattr(self, op.name, self._delegate(op.name, getattr(inner, op.name, None)))

    def _delegate(
        self, name: str, real: Callable[[BaseModel], Awaitable[BaseModel]] | None
    ) -> Callable[[BaseModel], Awaitable[BaseModel]]:
        async def call(request: BaseModel) -> BaseModel:
            self.calls.append(name)
            if real is None:
                raise AssertionError(f"{name} is not served by this test")
            return await real(request)

        return call


class Callee(httpx.AsyncBaseTransport):
    """The listener in a context of its own, as in another process."""

    def __init__(self, app: FastAPI) -> None:
        self.inner = httpx.ASGITransport(app=app, raise_app_exceptions=False)

    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        call = self.inner.handle_async_request(request)
        return await asyncio.create_task(call, context=contextvars.Context())


@pytest.fixture
async def pool(stub_db_url: str) -> AsyncIterator[AsyncEngine]:
    with psycopg.connect(stub_db_url, autocommit=True) as conn:
        conn.execute(
            "INSERT INTO oaf.stub_service_tokens VALUES (%s, %s) ON CONFLICT DO NOTHING",
            (API, "api"),
        )
    engine = create_engine(stub_db_url, pool_size=5, max_overflow=0)
    try:
        yield engine
    finally:
        await engine.dispose()


class Resolver:
    """M1's resolver: a ``run`` credential's actor is the run ``current`` names."""

    def __init__(self) -> None:
        self.current = RUN_A

    async def __call__(self, conn: AsyncConnection, forwarded: ForwardedCall) -> TenantContext:
        actor = (
            Actor(kind="run", id=self.current)
            if forwarded.kind == "run"
            else Actor(kind="user", id="usr_resolved")
        )
        return TenantContext(
            tenant_id=forwarded.tenant_id,
            actor=actor,
            credential=forwarded.kind,
            credential_hash=forwarded.credential_hash,
            source=forwarded.source,
            request_id="req_resolved",
        )


def _ctx(kind: str, actor: Actor) -> TenantContext:
    return TenantContext(
        tenant_id=TENANT_ID,
        actor=actor,
        credential=kind,  # type: ignore[arg-type]
        credential_hash=SecretStr(TOKEN_HASH_BY_KIND[kind]),
        source="system",
        request_id="req_runner_box_start",
    )


RUN_CTX = _ctx("run", Actor(kind="run", id=RUN_A))
SESSION_CTX = _ctx("session", Actor(kind="user", id="usr_planted"))


def _mount(
    protocol: type,
    module: str,
    inner: object,
    pool: AsyncEngine,
    resolver: Resolver,
    schema: str | None = None,
) -> tuple[FastAPI, Served]:
    app = FastAPI()
    install_error_handler(app)
    served = Served(protocol, inner)
    mount_internal(
        app, module, 1, served, protocol, engine=pool, context_resolver=resolver,
        idempotency_schema=schema,
    )  # fmt: skip
    return app, served


def _client(protocol: type, app: FastAPI, token: str) -> Any:
    return internal_client(
        protocol, f"http://{protocol.__name__}", SecretStr(token), transport=Callee(app)
    )


async def _code(call: Awaitable[object]) -> str | None:
    try:
        await call
    except ApiError as exc:
        return exc.code
    return None


# --- M03 ------------------------------------------------------------------------------------------


@pytest.fixture
async def vault() -> FakeVault:
    fake = FakeVault()
    await fake.create_initial_master_key()
    await fake.create_tenant_key(SESSION_CTX)
    return fake


async def _bound(vault: FakeVault, run_id: str) -> str:
    secret = await vault.create_secret(SESSION_CTX, f"conn-{run_id[-4:]}", api_key())
    connection = "con_" + run_id[-32:]
    vault.bind(run_id, connection, secret.id)
    return connection


async def test_mint_and_revoke_cross_the_wire_for_the_runs_own_connection(
    pool: AsyncEngine, idempotency_schema: str, vault: FakeVault
) -> None:
    resolver = Resolver()
    app, _ = _mount(
        VaultInternalV1, "m03", FakeVaultInternal(vault), pool, resolver, idempotency_schema
    )
    connection = await _bound(vault, RUN_A)
    client = _client(VaultInternalV1, app, RUNNER)
    with bind_credential(RUN_CTX):
        first = await client.mint_for_run(MintForRun(connection_id=connection))
        second = await client.mint_for_run(MintForRun(connection_id=connection))
    # The token arrived whole: it is the one M3 sealed, not a mask.
    [row] = [m for m in vault.minted if m.id == first.id]
    assert first.value.get_secret_value() == vault._open_minted(row).decode()
    assert "*" not in first.value.get_secret_value()
    with bind_credential(RUN_CTX), idempotency_key("box_planted:start:1:revoke"):
        await client.revoke_minted(RevokeMinted(minted_ids=[first.id]))
    state = {m.id: m.revoked_at for m in vault.minted}
    assert state[first.id] is not None and state[second.id] is None


async def test_mint_refuses_another_caller_another_kind_and_another_run(
    pool: AsyncEngine, idempotency_schema: str, vault: FakeVault
) -> None:
    resolver = Resolver()
    app, served = _mount(
        VaultInternalV1, "m03", FakeVaultInternal(vault), pool, resolver, idempotency_schema
    )
    mine, theirs = await _bound(vault, RUN_A), await _bound(vault, RUN_B)
    request = MintForRun(connection_id=mine)
    with bind_credential(RUN_CTX):
        assert (
            await _code(_client(VaultInternalV1, app, ORCH).mint_for_run(request))
            == "auth.forbidden"
        )
    with bind_credential(SESSION_CTX):
        assert await _code(_client(VaultInternalV1, app, RUNNER).mint_for_run(request)) == (
            "auth.credential_kind_not_accepted"
        )
    assert served.calls == []  # both refused by the adapter, before the handler
    client = _client(VaultInternalV1, app, RUNNER)
    with bind_credential(RUN_CTX):
        assert await _code(client.mint_for_run(MintForRun(connection_id=theirs))) == (
            "vault.not_bound_to_run"
        )
        assert await _code(client.mint_for_run(request)) is None  # the control
    resolver.current = RUN_B
    with bind_credential(RUN_CTX):
        assert await _code(client.mint_for_run(request)) == "vault.not_bound_to_run"
    assert {m.run_id for m in vault.minted} == {RUN_A}


async def test_credential_for_broker_reads_a_pinned_mcp_servers_secret_over_the_wire(
    pool: AsyncEngine, idempotency_schema: str, vault: FakeVault
) -> None:
    """oaf-kernel#192: ``mcp_server_id`` crosses the wire, the secret arrives whole, and a run that
    does not pin the server is refused by the handler; the connection form is unchanged."""
    resolver = Resolver()
    app, served = _mount(
        VaultInternalV1, "m03", FakeVaultInternal(vault), pool, resolver, idempotency_schema
    )
    secret = await vault.create_secret(SESSION_CTX, "mcp-conn", api_key())
    server = "mcps_" + "a" * 32
    vault.bind_mcp(TENANT_ID, RUN_A, server, secret.id)
    connection = await _bound(vault, RUN_A)
    client = _client(VaultInternalV1, app, RUNNER)
    with bind_credential(RUN_CTX):
        value = await client.credential_for_broker(BrokerCredential(mcp_server_id=server))
        same = await client.credential_for_broker(BrokerCredential(connection_id=connection))
    assert "*" not in value.fields["api_key"].get_secret_value()
    assert value.fields["api_key"].get_secret_value() == same.fields["api_key"].get_secret_value()
    with bind_credential(RUN_CTX):
        refused = _client(VaultInternalV1, app, ORCH).credential_for_broker(
            BrokerCredential(mcp_server_id=server)
        )
        assert await _code(refused) == "auth.forbidden"
    resolver.current = RUN_B
    with bind_credential(RUN_CTX):
        assert await _code(
            client.credential_for_broker(BrokerCredential(mcp_server_id=server))
        ) == ("vault.not_bound_to_run")
    assert served.calls == ["credential_for_broker"] * 3
    with pytest.raises(ValueError):
        BrokerCredential(connection_id=connection, mcp_server_id=server)
    with pytest.raises(ValueError):
        BrokerCredential()


# --- M05 ------------------------------------------------------------------------------------------


class Pins:
    """``M09.get_run_pins``: the packages each run pins."""

    def __init__(self, pins: dict[str, list[PackagePin]]) -> None:
        self.pins = pins

    async def get_run_pins(self, ctx: TenantContext, run_id: str) -> RunPins:
        return RunPins(
            definition=DefinitionRef(kind="agent", id="agt_planted", version=1),
            packages=self.pins.get(run_id, []),
            image_versions={},
            expression_language_version=None,
        )


async def _installed(tools: FakeTools, tmp_path: Path) -> PackagePin:
    tools._approved.add(
        ApprovedPublisher(publisher=PUBLISHER, root_fingerprint=TEST_ROOT.fingerprint)
    )
    operator = _ctx("session", Actor(kind="user", id="usr_operator"))
    tools.add_operator(operator.actor.id)
    signed = signed_package(tmp_path, sample_manifest())
    await tools.install_package(operator, signed.archive, [signed.signature], [signed.certificate])
    return PackagePin(
        package=sample_manifest()["name"], version="1.0.0", identity_digest=signed.identity
    )


async def test_package_mounts_carry_certificates_and_refuse_another_run(
    pool: AsyncEngine, tmp_path: Path, idempotency_schema: str
) -> None:
    tools = FakeTools()
    pin = await _installed(tools, tmp_path)
    resolver = Resolver()
    app, served = _mount(
        ToolsInternalV1,
        "m05",
        FakeToolsInternal(tools, Pins({RUN_A: [pin]})),
        pool,
        resolver,
        idempotency_schema,
    )
    client = _client(ToolsInternalV1, app, RUNNER)
    with bind_credential(RUN_CTX):
        answer = await client.package_mounts(PackageMountsRequest(packages=[pin]))
    [mount] = answer.mounts
    assert mount.identity_digest == pin.identity_digest
    assert len(mount.certificate_objects) == 1
    with bind_credential(RUN_CTX):
        refused = _client(ToolsInternalV1, app, ORCH).package_mounts(
            PackageMountsRequest(packages=[pin])
        )
        assert await _code(refused) == "auth.forbidden"
    resolver.current = RUN_B  # pins nothing
    with bind_credential(RUN_CTX):
        assert await _code(client.package_mounts(PackageMountsRequest(packages=[pin]))) == (
            "package.not_found"
        )
    assert served.calls == ["package_mounts", "package_mounts"]


async def test_trust_policy_answers_with_no_credential_and_refuses_a_forwarded_one(
    pool: AsyncEngine, tmp_path: Path, idempotency_schema: str
) -> None:
    tools = FakeTools()
    app, served = _mount(
        ToolsInternalV1,
        "m05",
        FakeToolsInternal(tools, Pins({})),
        pool,
        Resolver(),
        idempotency_schema,
    )
    policy = await _client(ToolsInternalV1, app, RUNNER).get_trust_policy(TrustPolicyQuery())
    assert policy == await tools.get_trust_policy()
    async with httpx.AsyncClient(transport=Callee(app), base_url="http://m05") as http:
        forwarded = await http.post(
            "/internal/m05/v1/get_trust_policy",
            json={},
            headers={
                "Authorization": f"Service {RUNNER}",
                "OAF-On-Behalf-Of": f"{TOKEN_HASH_BY_KIND['run']};{TENANT_ID}",
                "OAF-Source": "system",
            },
        )
    assert forwarded.status_code == 403
    assert forwarded.json()["error"]["code"] == "auth.credential_kind_not_accepted"
    assert served.calls == ["get_trust_policy"]  # the refused call never reached it


# --- M18 ------------------------------------------------------------------------------------------


async def _one(data: bytes) -> AsyncIterator[bytes]:
    yield data


async def test_package_object_chunks_cross_the_wire_and_refuse_an_unpinned_package(
    pool: AsyncEngine, idempotency_schema: str
) -> None:
    files = FakeFiles()
    identity = "sha256:" + "c" * 64
    archive = b"planted archive bytes over the wire " * 5
    await files.put_installation_object("extension_archive", identity, _one(archive))
    run_a = files.add_run(TENANT_ID)
    run_b = files.add_run(TENANT_ID)
    files.pin_packages(run_a, [identity])
    resolver = Resolver()
    resolver.current = run_a
    # FilesInternalV1 has a mutating operation (store_file, oaf-kernel#213), so the mount needs
    # the callee's idempotency schema even though this test never calls it.
    app, _ = _mount(
        FilesInternalV1, "m18", FakeFilesInternal(files), pool, resolver, idempotency_schema
    )
    client = _client(FilesInternalV1, app, RUNNER)
    data = b""
    with bind_credential(RUN_CTX):
        while True:
            chunk = await client.get_installation_object_for_run(
                GetInstallationObjectForRun(
                    package_digest=identity,
                    kind="extension_archive",
                    identity_digest=identity,
                    offset=len(data),
                    length=50,
                )
            )
            data += chunk.data
            if len(data) >= chunk.size:
                break
    assert data == archive
    assert chunk.content_sha256 == hashlib.sha256(archive).hexdigest()
    resolver.current = run_b
    read = GetInstallationObjectForRun(
        package_digest=identity, kind="extension_archive", identity_digest=identity
    )
    with bind_credential(RUN_CTX):
        assert await _code(client.get_installation_object_for_run(read)) == (
            "installation_object.not_pinned"
        )


# --- M10 ------------------------------------------------------------------------------------------

TOKEN_URL = "https://oauth.example.test/token"


def _exchange() -> OAuthExchangeRequest:
    return OAuthExchangeRequest(
        flow_id="oaf_" + "e" * 32,
        token_url=TOKEN_URL,
        headers={"content-type": "application/x-www-form-urlencoded"},
        injected_headers={"authorization": SecretStr("Basic cGxhbnRlZDpzZWNyZXQ=")},
        body=base64.b64encode(b"grant_type=authorization_code&code=planted"),
    )


async def test_oauth_exchange_only_from_api_with_no_credential(pool: AsyncEngine) -> None:
    fake = FakeOAuthExchange()
    fake.serve(TOKEN_URL, body=b'{"access_token":"planted"}')
    app, served = _mount(RunnerInternalV1, "m10", fake, pool, Resolver())
    answer = await _client(RunnerInternalV1, app, API).oauth_exchange(_exchange())
    assert answer.body == b'{"access_token":"planted"}'
    [sent] = fake.sent
    assert sent.injected == {"authorization": "Basic cGxhbnRlZDpzZWNyZXQ="}  # unmasked
    assert await _code(_client(RunnerInternalV1, app, RUNNER).oauth_exchange(_exchange())) == (
        "auth.forbidden"
    )
    async with httpx.AsyncClient(transport=Callee(app), base_url="http://m10") as http:
        forwarded = await http.post(
            "/internal/m10/v1/oauth_exchange",
            content=_exchange().model_dump_json(),
            headers={
                "Authorization": f"Service {API}",
                "OAF-On-Behalf-Of": f"{TOKEN_HASH_BY_KIND['session']};{TENANT_ID}",
                "OAF-Source": "ui",
                "Content-Type": "application/json",
            },
        )
    assert forwarded.json()["error"]["code"] == "auth.credential_kind_not_accepted"
    assert served.calls == ["oauth_exchange"]
    assert len(fake.sent) == 1


# --- oaf-kernel#187: the token refresh (proxy_fetch route kind oauth) and M04 get_prices ---------

TRIGGERS = "svc-token-triggers-0187"
JOB_CTX = _ctx("job", Actor(kind="job", id="job_planted_refresh"))
REFRESH_FORM = b"grant_type=refresh_token&refresh_token=planted-refresh"


@pytest.fixture
def triggers_token(stub_db_url: str) -> str:
    with psycopg.connect(stub_db_url, autocommit=True) as conn:
        conn.execute(
            "INSERT INTO oaf.stub_service_tokens VALUES (%s, %s) ON CONFLICT DO NOTHING",
            (TRIGGERS, "triggers"),
        )
    return TRIGGERS


def _refresh(route_kind: str = "oauth") -> OutboundRequest:
    return OutboundRequest(
        method="POST",
        url=TOKEN_URL,
        route_kind=route_kind,  # type: ignore[arg-type]
        headers={"content-type": "application/x-www-form-urlencoded"},
        injected_headers={"authorization": SecretStr("Basic cGxhbnRlZDpzZWNyZXQ=")},
        body=base64.b64encode(REFRESH_FORM),
    )


async def test_oauth_refresh_fetch_only_from_api_under_job_and_unmasked(
    pool: AsyncEngine, triggers_token: str
) -> None:
    fake = FakeOAuthExchange()
    fake.serve(TOKEN_URL, body=b'{"access_token":"planted-2"}')
    app, served = _mount(RunnerInternalV1, "m10", fake, pool, Resolver())
    api = _client(RunnerInternalV1, app, API)
    with bind_credential(JOB_CTX):
        answer = await api.proxy_fetch(_refresh())
    assert answer.body == b'{"access_token":"planted-2"}'
    [sent] = fake.sent
    assert sent.injected == {"authorization": "Basic cGxhbnRlZDpzZWNyZXQ="}  # unmasked
    assert (sent.body, sent.tenant) == (REFRESH_FORM, TENANT_ID)
    # Another service the declaration admits (triggers, under job): refused by the handler, from
    # the route kind's owner row.
    with bind_credential(JOB_CTX):
        triggers = _client(RunnerInternalV1, app, triggers_token)
        assert await _code(triggers.proxy_fetch(_refresh())) == "auth.forbidden"
        # ``api`` under ``job`` asking for the watchers' route kind: refused the same way.
        assert await _code(api.proxy_fetch(_refresh("watcher"))) == "auth.forbidden"
    # ``api`` under a kind the declaration admits but the route kind does not: the handler.
    with bind_credential(SESSION_CTX):
        assert await _code(api.proxy_fetch(_refresh())) == "auth.credential_kind_not_accepted"
    # ``run`` is declared since oaf-kernel#231 (chat_delivery) but not ``oauth``'s: the handler.
    with bind_credential(RUN_CTX):
        assert await _code(api.proxy_fetch(_refresh())) == "auth.credential_kind_not_accepted"
    # A kind the declaration does not admit at all: the adapter, before the handler.
    with bind_credential(_ctx("delegation", Actor(kind="user", id="usr_planted"))):
        assert await _code(api.proxy_fetch(_refresh())) == "auth.credential_kind_not_accepted"
    assert served.calls == ["proxy_fetch"] * 5
    assert len(fake.sent) == 1


async def test_get_prices_crosses_the_wire_for_a_run_of_the_providers_tenant(
    pool: AsyncEngine, idempotency_schema: str
) -> None:
    vault = FakeVault()
    await vault.create_initial_master_key()
    await vault.create_tenant_key(SESSION_CTX)
    providers = FakeProviders(vault=vault)
    created = await providers.create_provider(
        SESSION_CTX, ProviderCreate(kind="openai", name="p", key=SecretStr("sk-planted-0187"))
    )
    priced = next(m for m in created.models if m.price_per_output_token is not None)
    app, served = _mount(
        ProvidersInternalV1,
        "m04",
        FakeProvidersInternal(providers),
        pool,
        Resolver(),
        idempotency_schema,
    )
    client = _client(ProvidersInternalV1, app, RUNNER)
    request = GetPrices(provider_id=created.id, model_name=priced.model_name)
    with bind_credential(RUN_CTX):
        answer = await client.get_prices(request)
        unknown = await client.get_prices(
            GetPrices(provider_id=created.id, model_name="no-such-model")
        )
    assert answer.price is not None
    assert answer.price.price_per_output_token == priced.price_per_output_token
    assert unknown.price is None
    with bind_credential(RUN_CTX):
        orchestrator = _client(ProvidersInternalV1, app, ORCH)
        assert await _code(orchestrator.get_prices(request)) == "auth.forbidden"
    with bind_credential(SESSION_CTX):
        assert await _code(client.get_prices(request)) == "auth.credential_kind_not_accepted"
    assert served.calls == ["get_prices"] * 2  # both refusals were the adapter's
    with bind_credential(RUN_CTX):
        # A provider of no provider row in this tenant (another tenant's, or deleted).
        missing = GetPrices(provider_id=new_id("prv"), model_name=priced.model_name)
        assert await _code(client.get_prices(missing)) == "provider.not_found"


async def test_mcp_server_route_crosses_the_wire_for_the_runs_own_pin(
    pool: AsyncEngine, idempotency_schema: str
) -> None:
    """oaf-kernel#192: the runner reads a pinned server's route under the run credential; another
    caller is refused by the adapter, another kind by the adapter, and a run that does not pin
    the server by the handler, with the one ``mcp_server.not_found``."""
    tools = FakeTools()
    builder = _ctx("session", Actor(kind="user", id="usr_builder"))
    tools.set_role(builder.actor.id, "builder")
    url = "https://mcp.example.test/mcp"
    tools.serve_mcp(url, [{"name": "lookup", "inputSchema": {"type": "object"}}])
    server = await tools.register_mcp_server(builder, url)
    tools.pin_run_tools(TENANT_ID, RUN_A, [f"{server}.lookup"])
    resolver = Resolver()
    app, served = _mount(
        ToolsInternalV1,
        "m05",
        FakeToolsInternal(tools, Pins({})),
        pool,
        resolver,
        idempotency_schema,
    )
    client = _client(ToolsInternalV1, app, RUNNER)
    request = McpServerRouteRequest(server_id=server)
    with bind_credential(RUN_CTX):
        route = await client.mcp_server_route(request)
    assert (route.server_id, route.base_url, route.inject_header) == (server, url, None)
    with bind_credential(RUN_CTX):
        orchestrator = _client(ToolsInternalV1, app, ORCH).mcp_server_route(request)
        assert await _code(orchestrator) == "auth.forbidden"
    with bind_credential(SESSION_CTX):
        assert await _code(client.mcp_server_route(request)) == (
            "auth.credential_kind_not_accepted"
        )
    resolver.current = RUN_B  # pins nothing
    with bind_credential(RUN_CTX):
        assert await _code(client.mcp_server_route(request)) == "mcp_server.not_found"
    assert served.calls == ["mcp_server_route", "mcp_server_route"]


async def test_describe_tool_crosses_the_wire_for_the_orchestrator(
    pool: AsyncEngine, idempotency_schema: str
) -> None:
    """oaf-engines#30: M9's approval gate reads a pinned tool's descriptor under the run's own
    credential. The runner is refused by the adapter, another credential kind by the adapter, and
    an unknown tool or schema version is the catalogue's own code, never a guessed descriptor."""
    tools = FakeTools()
    app, served = _mount(
        ToolsInternalV1,
        "m05",
        FakeToolsInternal(tools, Pins({})),
        pool,
        Resolver(),
        idempotency_schema,
    )
    client = _client(ToolsInternalV1, app, ORCH)
    ref = ToolRef(tool_id="git.open_pull_request", schema_version=1)
    with bind_credential(RUN_CTX):
        descriptor = await client.describe_tool(ref)
    assert (descriptor.tool_id, descriptor.schema_version) == (ref.tool_id, 1)
    assert descriptor.effect == "write_act"
    with bind_credential(RUN_CTX):
        assert await _code(_client(ToolsInternalV1, app, RUNNER).describe_tool(ref)) == (
            "auth.forbidden"
        )
    with bind_credential(SESSION_CTX):
        assert await _code(client.describe_tool(ref)) == "auth.credential_kind_not_accepted"
    with bind_credential(RUN_CTX):
        unknown = ToolRef(tool_id="no.such_tool", schema_version=1)
        assert await _code(client.describe_tool(unknown)) == "tool.not_found"
        later = ToolRef(tool_id="git.open_pull_request", schema_version=9)
        assert await _code(client.describe_tool(later)) == "tool.version_not_found"
    assert served.calls == ["describe_tool"] * 3


async def test_describe_tools_answers_each_ref_as_describe_tool_does(
    pool: AsyncEngine, idempotency_schema: str
) -> None:
    """The gate's whole pin set in one call: each entry equals ``describe_tool``'s answer for its
    ref, in the order asked, a refused ref keeps its own code without refusing the others, and the
    adapter admits exactly whom ``describe_tool`` admits."""
    tools = FakeTools()
    app, served = _mount(
        ToolsInternalV1,
        "m05",
        FakeToolsInternal(tools, Pins({})),
        pool,
        Resolver(),
        idempotency_schema,
    )
    client = _client(ToolsInternalV1, app, ORCH)
    known = ToolRef(tool_id="git.open_pull_request", schema_version=1)
    unknown = ToolRef(tool_id="no.such_tool", schema_version=1)
    later = ToolRef(tool_id="git.open_pull_request", schema_version=9)
    read = ToolRef(tool_id="files.read", schema_version=1)
    refs = [read, unknown, known, later, read]
    with bind_credential(RUN_CTX):
        answer = await client.describe_tools(DescribeToolsRequest(refs=refs))
        one_by_one = []
        for ref in refs:
            try:
                one_by_one.append(DescribedTool(descriptor=await client.describe_tool(ref)))
            except ApiError as refused:
                one_by_one.append(DescribedTool(error=refused.code))
    assert answer.results == one_by_one
    assert [r.error for r in answer.results] == [
        None,
        "tool.not_found",
        None,
        "tool.version_not_found",
        None,
    ]
    assert [r.descriptor.tool_id for r in answer.results if r.descriptor] == [
        "files.read",
        "git.open_pull_request",
        "files.read",
    ]
    with bind_credential(RUN_CTX):
        runner = _client(ToolsInternalV1, app, RUNNER).describe_tools(
            DescribeToolsRequest(refs=[known])
        )
        assert await _code(runner) == "auth.forbidden"
    with bind_credential(SESSION_CTX):
        session = client.describe_tools(DescribeToolsRequest(refs=[known]))
        assert await _code(session) == "auth.credential_kind_not_accepted"
    assert served.calls == ["describe_tools"] + ["describe_tool"] * len(refs)


def test_describe_tools_request_and_entries_are_bounded() -> None:
    """An empty or oversized request is refused before it is sent, and an entry carries exactly
    one of a descriptor and a catalogued code."""
    ref = ToolRef(tool_id="files.read", schema_version=1)
    with pytest.raises(ValueError):
        DescribeToolsRequest(refs=[])
    with pytest.raises(ValueError):
        DescribeToolsRequest(refs=[ref] * (MAX_DESCRIBE_TOOLS + 1))
    assert len(DescribeToolsRequest(refs=[ref] * MAX_DESCRIBE_TOOLS).refs) == MAX_DESCRIBE_TOOLS
    with pytest.raises(ValueError):
        DescribedTool()
    with pytest.raises(ValueError):
        DescribedTool(error="not.a_code")
    assert DescribedTool(error="tool.not_found").descriptor is None


async def test_connection_attention_crosses_the_wire_for_the_runners_broker(
    pool: AsyncEngine, idempotency_schema: str
) -> None:
    """oaf-runner#5: the broker's two M05 calls under the run's own credential, each with its
    idempotency key. The answer names an outcome and never a token; the orchestrator is refused by
    the adapter, and a connection the run is not bound to is ``connection.not_found``."""
    tools = FakeTools()
    owner = _ctx("session", Actor(kind="user", id="usr_owner"))
    info = tools.add_connection(owner, name="mail", kind="gmail", status="ok", secret="planted-a")
    tools.bind(RUN_A, [info.connection_id])
    app, served = _mount(
        ToolsInternalV1,
        "m05",
        FakeToolsInternal(tools, Pins({})),
        pool,
        Resolver(),
        idempotency_schema,
    )
    client = _client(ToolsInternalV1, app, RUNNER)
    refresh = RequestTokenRefresh(connection_id=info.connection_id)
    with bind_credential(RUN_CTX), idempotency_key("broker:refresh:1"):
        answer = await client.request_token_refresh(refresh)
    assert (answer.outcome, answer.reason_key) == ("refreshed", None)
    new_token = tools.vault.value(info.secret_id)
    assert new_token is not None and new_token not in answer.model_dump_json()
    report = ReportNeedsAttention(connection_id=info.connection_id, reason_code="revoked")
    with bind_credential(RUN_CTX), idempotency_key("broker:report:1"):
        await client.report_connection_needs_attention(report)
    assert tools._row_by_id(info.connection_id).info.status == "needs_attention"  # noqa: SLF001
    with bind_credential(RUN_CTX), idempotency_key("broker:report:2"):
        assert await _code(_client(ToolsInternalV1, app, ORCH).report_connection_needs_attention(
            report
        )) == "auth.forbidden"  # fmt: skip
    unbound = tools.add_connection(owner, name="other", kind="gmail", status="ok", secret="b")
    with bind_credential(RUN_CTX), idempotency_key("broker:refresh:2"):
        assert await _code(
            client.request_token_refresh(RequestTokenRefresh(connection_id=unbound.connection_id))
        ) == "connection.not_found"  # fmt: skip
    assert served.calls == [
        "request_token_refresh",
        "report_connection_needs_attention",
        "request_token_refresh",
    ]
