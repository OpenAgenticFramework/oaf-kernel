# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""A connector watcher's poll over the internal listener (oaf-kernel#224).

``test_module_contracts.py`` checks what the declarations say; this file measures what the adapter
does with them, with the kernel's fakes behind ``mount_internal`` and the typed client calling as
``oaf-triggers`` would:

- M05 ``get_watcher_connection``: the poll's job credential, bound to its watcher, reads the
  watcher's connection and no other; another caller or kind never reaches the handler;
- M03 ``use_secret``: the same poll reads that connection's secret, which crosses **unmasked**
  (``returns_secret``) and is logged as module M11, reason ``watcher_poll``; another secret is
  refused by the handler, another caller or kind by the adapter.

Each refusal has a positive control on the same mount.
"""

import asyncio
import contextvars
from collections.abc import AsyncIterator, Awaitable, Callable
from typing import Any

import httpx
import psycopg
import pytest
from fastapi import FastAPI
from helpers import TENANT_ID, TOKEN_HASH_BY_KIND
from pydantic import BaseModel, SecretStr
from sqlalchemy.ext.asyncio import AsyncConnection, AsyncEngine

from oaf_kernel.context import Actor, TenantContext
from oaf_kernel.contracts.m03_vault import UseSecret, VaultInternalV1
from oaf_kernel.contracts.m05_tools import GetConnection, ToolsInternalV1
from oaf_kernel.db import bind_credential, create_engine
from oaf_kernel.errors import ApiError, install_error_handler
from oaf_kernel.fakes.m03_vault import FakeVault, FakeVaultInternal
from oaf_kernel.fakes.m05_tools import FakeTools, FakeToolsInternal
from oaf_kernel.internal import ForwardedCall, internal_client, mount_internal
from oaf_kernel.internal.contract import declared_operations
from oaf_kernel.testing.m03_vault import PLANT, api_key

RUNNER = "svc-token-runner-0001"
TRIGGERS = "svc-token-triggers-0224"
WATCHER = "trg_" + "c" * 32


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
            (TRIGGERS, "triggers"),
        )
    engine = create_engine(stub_db_url, pool_size=5, max_overflow=0)
    try:
        yield engine
    finally:
        await engine.dispose()


async def _resolve(conn: AsyncConnection, forwarded: ForwardedCall) -> TenantContext:
    """M1's resolver: a job credential's actor is the job, a run's the run."""
    actor = {
        "job": Actor(kind="job", id="job_resolved"),
        "run": Actor(kind="run", id="run_resolved"),
    }.get(forwarded.kind, Actor(kind="user", id="usr_resolved"))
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
        request_id="req_watcher_poll",
    )


JOB = _ctx("job", Actor(kind="job", id="job_resolved"))
SESSION = _ctx("session", Actor(kind="user", id="usr_planted"))


def _mount(
    protocol: type, module: str, inner: object, pool: AsyncEngine, schema: str | None = None
) -> tuple[FastAPI, Served]:
    app = FastAPI()
    install_error_handler(app)
    served = Served(protocol, inner)
    mount_internal(
        app, module, 1, served, protocol, engine=pool, context_resolver=_resolve,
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


async def test_watcher_poll_reads_its_own_connection_over_the_wire(
    pool: AsyncEngine, idempotency_schema: str
) -> None:
    tools = FakeTools()
    mine = tools.add_connection(SESSION, name="mine", repository="acme/demo", secret="planted-a")
    other = tools.add_connection(SESSION, name="other", repository="acme/x", secret="planted-b")
    tools.bind_watcher_poll(JOB, WATCHER, mine.connection_id)
    app, served = _mount(
        ToolsInternalV1,
        "m05",
        FakeToolsInternal(tools, None),  # type: ignore[arg-type]
        pool,
        idempotency_schema,
    )
    triggers = _client(ToolsInternalV1, app, TRIGGERS)
    own = GetConnection(connection_id=mine.connection_id)

    with bind_credential(JOB):
        assert await _code(_client(ToolsInternalV1, app, RUNNER).get_watcher_connection(own)) == (
            "auth.forbidden"
        )
    with bind_credential(SESSION):
        assert await _code(triggers.get_watcher_connection(own)) == (
            "auth.credential_kind_not_accepted"
        )
    assert served.calls == []  # both refused by the adapter, before the handler
    with bind_credential(JOB):
        refused = triggers.get_watcher_connection(GetConnection(connection_id=other.connection_id))
        assert await _code(refused) == "auth.forbidden"
        info = await triggers.get_watcher_connection(own)  # the control
    assert (info.connection_id, info.secret_id) == (mine.connection_id, mine.secret_id)
    assert served.calls == ["get_watcher_connection", "get_watcher_connection"]


async def test_watcher_poll_uses_its_connections_secret_over_the_wire(
    pool: AsyncEngine, idempotency_schema: str
) -> None:
    vault = FakeVault()
    await vault.create_initial_master_key()
    await vault.create_tenant_key(SESSION)
    mine = await vault.create_secret(SESSION, "conn-mine", api_key())
    other = await vault.create_secret(SESSION, "conn-other", api_key("planted-other"))
    vault.bind_watcher_poll(JOB, WATCHER, "con_" + "c" * 32, mine.id)
    # VaultInternalV1 has mutating operations, so its mount takes the callee's idempotency schema;
    # use_secret itself returns a secret and is never deduplicated.
    app, served = _mount(VaultInternalV1, "m03", FakeVaultInternal(vault), pool, idempotency_schema)
    triggers = _client(VaultInternalV1, app, TRIGGERS)
    own = UseSecret(secret_id=mine.id)

    with bind_credential(JOB):
        assert await _code(_client(VaultInternalV1, app, RUNNER).use_secret(own)) == (
            "auth.forbidden"
        )
    with bind_credential(SESSION):
        assert await _code(triggers.use_secret(own)) == "auth.credential_kind_not_accepted"
    assert served.calls == []  # both refused by the adapter, before the handler
    with bind_credential(JOB):
        assert await _code(triggers.use_secret(UseSecret(secret_id=other.id))) == "auth.forbidden"
        used = await triggers.use_secret(own)  # the control
    # Unmasked across the wire: the poll injects the real value, not a mask.
    assert used.fields["api_key"].get_secret_value() == PLANT
    assert [(r.secret, r.service, r.reason) for r in vault.reads] == [
        (mine.id, "M11", "watcher_poll")
    ]
    assert served.calls == ["use_secret", "use_secret"]
