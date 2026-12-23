# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""M18's ``FilesInternalV1`` as the internal listener serves it (oaf-kernel#181).

``test_module_contracts.py`` checks what the declaration says; this file measures what the adapter
does with it, with ``FakeFilesInternal`` mounted and the typed client calling it as ``oaf-runner``
would. What only the wire shows:

- a link crosses both ways **unmasked** (``returns_secret``), so the runner can redeem it, while the
  same call never needs an idempotency key;
- the listener refuses a caller that is neither ``runner`` nor ``orchestrator``, and a credential
  that is not ``run``, before the handler runs;
- ``orchestrator`` (oaf-kernel#221) is admitted on the same three rows and completes the same
  round trip, which is the one thing the fake cannot show: it never reads a service identity;
- the own-run narrowing survives the wire: another run's file is ``file.not_found``;
- ``store_file`` (oaf-kernel#213): ``triggers`` under a job credential bound to an email firing
  stores a file of that trigger, a retry with the same key answers the same file, a 25 MiB
  attachment fits the body cap, and another caller or kind never reaches the handler.

Each refusal has a positive control on the same mount.
"""

import asyncio
import base64
import contextvars
from collections.abc import AsyncIterator

import httpx
import psycopg
import pytest
from fastapi import FastAPI
from helpers import TENANT_ID, TOKEN_HASH_BY_KIND
from pydantic import SecretStr
from sqlalchemy.ext.asyncio import AsyncConnection, AsyncEngine

from oaf_kernel.context import Actor, TenantContext
from oaf_kernel.contracts.m18_files import (
    INTAKE_FILE_MAX_BYTES,
    CreateRunFile,
    FileMeta,
    FilesInternalV1,
    GetFile,
    GetInstallationObjectForRun,
    GrantRunFiles,
    InstallationObjectChunk,
    IssueDownloadLink,
    Link,
    OwnerRef,
    RunFileCreated,
    RunFilesGranted,
    StoreIntakeFile,
)
from oaf_kernel.db import bind_credential, create_engine
from oaf_kernel.errors import ApiError, install_error_handler
from oaf_kernel.fakes.m18_files import FakeFiles, FakeFilesInternal
from oaf_kernel.internal import ForwardedCall, idempotency_key, internal_client, mount_internal
from oaf_kernel.pagination import PageParams

RUNNER = "svc-token-runner-0001"
ORCH = "svc-token-orchestrator-0001"
TRIGGERS = "svc-token-triggers-0213"
TRIGGER_ID = "trg_" + "e" * 32
SNAPSHOT = b"planted workspace archive bytes for the m18 listener"


class Served:
    """``FakeFilesInternal`` that counts the calls reaching it, so a refusal is the adapter's."""

    def __init__(self, files: FakeFiles) -> None:
        self.inner = FakeFilesInternal(files)
        self.calls: list[str] = []

    async def create_run_file(self, request: CreateRunFile) -> RunFileCreated:
        self.calls.append("create_run_file")
        return await self.inner.create_run_file(request)

    async def get_file(self, request: GetFile) -> FileMeta:
        self.calls.append("get_file")
        return await self.inner.get_file(request)

    async def issue_download_link(self, request: IssueDownloadLink) -> Link:
        self.calls.append("issue_download_link")
        return await self.inner.issue_download_link(request)

    async def get_installation_object_for_run(
        self, request: GetInstallationObjectForRun
    ) -> InstallationObjectChunk:  # oaf-kernel#185; measured in test_runner_box_start_listener
        self.calls.append("get_installation_object_for_run")
        return await self.inner.get_installation_object_for_run(request)

    async def store_file(self, request: StoreIntakeFile) -> FileMeta:
        self.calls.append("store_file")
        return await self.inner.store_file(request)

    async def grant_run_files(self, request: GrantRunFiles) -> RunFilesGranted:
        self.calls.append("grant_run_files")
        return await self.inner.grant_run_files(request)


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


@pytest.fixture
def files() -> FakeFiles:
    return FakeFiles()


@pytest.fixture
def run_id(files: FakeFiles) -> str:
    return files.add_run(TENANT_ID)


@pytest.fixture
def served(files: FakeFiles) -> Served:
    return Served(files)


def _ctx(kind: str, actor: Actor) -> TenantContext:
    return TenantContext(
        tenant_id=TENANT_ID,
        actor=actor,
        credential=kind,  # type: ignore[arg-type]
        credential_hash=SecretStr(TOKEN_HASH_BY_KIND[kind]),
        source="system",
        request_id="req_m18_listener",
    )


@pytest.fixture
def listener(pool: AsyncEngine, idempotency_schema: str, served: Served, run_id: str) -> FastAPI:
    async def resolve(conn: AsyncConnection, forwarded: ForwardedCall) -> TenantContext:
        # M1's resolver: a run credential's actor is its run, a job's the job.
        actor = {
            "run": Actor(kind="run", id=run_id),
            "job": Actor(kind="job", id="job_resolved"),
        }.get(forwarded.kind, Actor(kind="user", id="usr_resolved"))
        return TenantContext(
            tenant_id=forwarded.tenant_id,
            actor=actor,
            credential=forwarded.kind,
            credential_hash=forwarded.credential_hash,
            source=forwarded.source,
            request_id="req_resolved",
        )

    app = FastAPI()
    install_error_handler(app)
    # store_file (oaf-kernel#213) is mutating, so the mount takes the callee's idempotency schema.
    mount_internal(
        app, "m18", 1, served, FilesInternalV1, engine=pool, context_resolver=resolve,
        idempotency_schema=idempotency_schema,
    )  # fmt: skip
    return app


class Callee(httpx.AsyncBaseTransport):
    """The listener in a context of its own, as in another process: nothing the caller bound
    leaks in."""

    def __init__(self, app: FastAPI) -> None:
        self.inner = httpx.ASGITransport(app=app, raise_app_exceptions=False)

    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        call = self.inner.handle_async_request(request)
        return await asyncio.create_task(call, context=contextvars.Context())


def _client(listener: FastAPI, token: str) -> FilesInternalV1:
    return internal_client(
        FilesInternalV1, "http://m18", SecretStr(token), transport=Callee(listener)
    )


async def _code(call: object) -> str | None:
    try:
        await call  # type: ignore[misc]
    except ApiError as exc:
        return exc.code
    return None


async def test_runner_stores_and_reads_back_its_file_over_the_wire(
    listener: FastAPI, files: FakeFiles, run_id: str
) -> None:
    client = _client(listener, RUNNER)
    run = _ctx("run", Actor(kind="run", id=run_id))
    with bind_credential(run):
        created = await client.create_run_file(
            CreateRunFile(name="ws.tar", content_type="application/x-tar", size=len(SNAPSHOT))
        )
    assert created.file.owner == OwnerRef(kind="run", id=run_id)
    # The URL arrived whole: the fake redeems it only with the right secret and signature.
    stored = await files.complete_link_upload(
        await files.redeem_file_link(created.upload), SNAPSHOT
    )
    assert stored.state == "stored"
    with bind_credential(run):
        meta = await client.get_file(GetFile(file_id=created.file.id))
        link = await client.issue_download_link(IssueDownloadLink(file_id=created.file.id))
    assert meta.size == len(SNAPSHOT)
    data, _ = await files.download_through_link(await files.redeem_file_link(link))
    assert data == SNAPSHOT
    assert "*" not in link.url


async def test_listener_refuses_another_caller_and_another_kind(
    listener: FastAPI, files: FakeFiles, served: Served, run_id: str
) -> None:
    run = _ctx("run", Actor(kind="run", id=run_id))
    session = _ctx("session", Actor(kind="user", id="usr_planted"))
    request = CreateRunFile(name="ws.tar", content_type="application/x-tar", size=1)
    # ``triggers`` is declared on ``store_file`` only, never on the run-file rows. It stands in
    # for the undeclared caller here because ``orchestrator`` became a declared one
    # (oaf-kernel#221), which is what a caller check has to be measured against.
    with bind_credential(run):
        assert await _code(_client(listener, TRIGGERS).create_run_file(request)) == (
            "auth.forbidden"
        )
    # A declared caller is still refused the wrong credential kind: widening callers adds no kind.
    for token in (RUNNER, ORCH):
        with bind_credential(session):
            assert await _code(_client(listener, token).create_run_file(request)) == (
                "auth.credential_kind_not_accepted"
            ), token
    assert served.calls == []
    with bind_credential(run):  # the control: the same call as the runner, under the run
        await _client(listener, RUNNER).create_run_file(request)
    assert served.calls == ["create_run_file"]


async def test_orchestrator_stores_and_reads_back_its_item_list_over_the_wire(
    listener: FastAPI, files: FakeFiles, served: Served, run_id: str
) -> None:
    """oaf-kernel#221: the orchestrator is admitted on all three run-file rows, and the round trip
    M09 needs for an ``ItemsRef`` works end to end as the adapter serves it. The service identity
    is the only thing that differs from the runner's test above, and it is the thing only the wire
    can show -- the fake never reads one."""
    items = b'{"id":1,"body":"planted item"}\n{"id":2,"body":"planted item"}\n'
    client = _client(listener, ORCH)
    run = _ctx("run", Actor(kind="run", id=run_id))
    with bind_credential(run):
        created = await client.create_run_file(
            CreateRunFile(
                name="step-outputs.jsonl", content_type="application/x-ndjson", size=len(items)
            )
        )
    assert created.file.owner == OwnerRef(kind="run", id=run_id)
    stored = await files.complete_link_upload(await files.redeem_file_link(created.upload), items)
    assert stored.state == "stored"
    with bind_credential(run):
        meta = await client.get_file(GetFile(file_id=created.file.id))
        link = await client.issue_download_link(IssueDownloadLink(file_id=created.file.id))
    assert meta.size == len(items)
    data, _ = await files.download_through_link(await files.redeem_file_link(link))
    assert data == items
    assert served.calls == ["create_run_file", "get_file", "issue_download_link"]


async def test_another_runs_file_is_not_found_over_the_wire(
    listener: FastAPI, files: FakeFiles, run_id: str
) -> None:
    other = files.add_run(TENANT_ID)
    sibling = await files.store_file(
        files.context(TENANT_ID, "run", actor_id=other),
        OwnerRef(kind="run", id=other),
        "ws.tar",
        "application/x-tar",
        _one(SNAPSHOT),
    )
    mine = await files.store_file(
        files.context(TENANT_ID, "run", actor_id=run_id),
        OwnerRef(kind="run", id=run_id),
        "ws.tar",
        "application/x-tar",
        _one(SNAPSHOT),
    )
    client = _client(listener, RUNNER)
    with bind_credential(_ctx("run", Actor(kind="run", id=run_id))):
        assert (await client.get_file(GetFile(file_id=mine.id))).id == mine.id
        assert await _code(client.get_file(GetFile(file_id=sibling.id))) == "file.not_found"
        assert await _code(client.issue_download_link(IssueDownloadLink(file_id=sibling.id))) == (
            "file.not_found"
        )


async def _one(data: bytes) -> AsyncIterator[bytes]:
    yield data


# --- store_file: the email-intake job's attachment (oaf-kernel#213) ------------------------------


def _bound_job(files: FakeFiles, trigger_kind: str = "email") -> TenantContext:
    """The firing's job credential, bound to ``TRIGGER_ID`` as M1's mint records it."""
    job = _ctx("job", Actor(kind="job", id="job_resolved"))
    files.register_credential(job)
    files.bind_firing(job, TRIGGER_ID, trigger_kind)
    return job


def _attachment(data: bytes = SNAPSHOT, trigger_id: str = TRIGGER_ID) -> StoreIntakeFile:
    return StoreIntakeFile(
        trigger_id=trigger_id,
        name="invoice.pdf",
        content_type="application/pdf",
        data=base64.b64encode(data),
    )


async def test_intake_job_stores_its_triggers_attachment_over_the_wire(
    listener: FastAPI, files: FakeFiles
) -> None:
    job = _bound_job(files)
    client = _client(listener, TRIGGERS)
    with bind_credential(job), idempotency_key("intake:planted:0"):
        first = await client.store_file(_attachment())
    assert first.owner == OwnerRef(kind="trigger", id=TRIGGER_ID)
    assert (first.state, first.size) == ("stored", len(SNAPSHOT))
    session = files.context(TENANT_ID, "session")
    data = b"".join([c async for c in files.open_file(session, first.id)])
    assert data == SNAPSHOT  # the bytes crossed as base64 and were stored whole
    # A retry of the same call answers the same file; a new key stores a new one.
    with bind_credential(job), idempotency_key("intake:planted:0"):
        again = await client.store_file(_attachment())
    with bind_credential(job), idempotency_key("intake:planted:1"):
        second = await client.store_file(_attachment())
    assert again.id == first.id and second.id != first.id
    owner = OwnerRef(kind="trigger", id=TRIGGER_ID)
    page = await files.list_files(session, owner, PageParams(limit=10))
    assert sorted(f.id for f in page.items) == sorted([first.id, second.id])


async def test_intake_store_refuses_another_caller_another_kind_and_another_trigger(
    listener: FastAPI, files: FakeFiles, served: Served
) -> None:
    job = _bound_job(files)
    run = _ctx("run", Actor(kind="run", id="run_planted"))
    with bind_credential(job), idempotency_key("intake:planted:runner"):
        assert await _code(_client(listener, RUNNER).store_file(_attachment())) == (
            "auth.forbidden"
        )
    with bind_credential(run), idempotency_key("intake:planted:run"):
        assert await _code(_client(listener, TRIGGERS).store_file(_attachment())) == (
            "auth.credential_kind_not_accepted"
        )
    assert served.calls == []  # both refused by the adapter, before the handler
    # Another trigger than the binding's: the handler refuses it.
    other = _attachment(trigger_id="trg_" + "f" * 32)
    with bind_credential(job), idempotency_key("intake:planted:other"):
        assert await _code(_client(listener, TRIGGERS).store_file(other)) == "auth.forbidden"
    # The control: the same job, its own trigger.
    with bind_credential(job), idempotency_key("intake:planted:own"):
        stored = await _client(listener, TRIGGERS).store_file(_attachment())
    assert stored.owner.id == TRIGGER_ID
    assert served.calls == ["store_file", "store_file"]


async def test_intake_store_body_cap_admits_25_mib_and_the_handler_refuses_more(
    listener: FastAPI, files: FakeFiles, served: Served
) -> None:
    job = _bound_job(files)
    client = _client(listener, TRIGGERS)
    over = _attachment(b"x" * (INTAKE_FILE_MAX_BYTES + 1))
    with bind_credential(job), idempotency_key("intake:planted:over"):
        assert await _code(client.store_file(over)) == "file.too_large"
    assert served.calls == ["store_file"]  # reached the handler: not the listener's 413
    with bind_credential(job), idempotency_key("intake:planted:largest"):
        stored = await client.store_file(_attachment(b"y" * INTAKE_FILE_MAX_BYTES))
    assert stored.size == INTAKE_FILE_MAX_BYTES
