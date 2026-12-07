# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""Runs ``M05WatcherConnectionSuite`` against ``FakeToolsInternal`` over ``FakeTools``
(oaf-kernel#224).

The harness mints one job credential per poll and records its binding with
``FakeTools.bind_watcher_poll``, as ``oaf.mint_bound_job_credential`` does for M11's poll, so the
fake reads the connection from the credential and never from the request. Every credential has a
hash of its own: the binding is keyed by it.
"""

import itertools
from typing import Any

import pytest
from pydantic import SecretStr

from oaf_kernel.context import Actor, CredentialKind, TenantContext
from oaf_kernel.contracts.m05_tools import GetConnection, ToolsInternalV1
from oaf_kernel.db import bind_credential
from oaf_kernel.errors import ApiError
from oaf_kernel.fakes.m05_tools import FakeTools, FakeToolsInternal
from oaf_kernel.ids import new_id
from oaf_kernel.internal.contract import declared_operations
from oaf_kernel.testing.harness import REAL_ONLY, SUITES
from oaf_kernel.testing.m05_tools import (
    REPOSITORY,
    TOKEN,
    WATCHER_CONNECTION_NAMES,
    M05WatcherConnectionSuite,
)

_SEQ = itertools.count(1)
_ACTOR_KIND = {"api_key": "api_key", "run": "run", "job": "job"}


def _ctx(tenant: str, kind: CredentialKind) -> TenantContext:
    n = next(_SEQ)
    return TenantContext(
        tenant_id=tenant,
        actor=Actor(kind=_ACTOR_KIND.get(kind, "user"), id=f"act_{n}"),  # type: ignore[arg-type]
        credential=kind,
        credential_hash=SecretStr(f"{n:064x}"),
        source="system",
        request_id="req_m05_watcher",
    )


class NoPins:
    async def get_run_pins(self, ctx: TenantContext, run_id: str) -> Any:
        raise AssertionError("a watcher poll reads no package pins")


class FakeWatcherConnectionHarness:
    kind = "fake"

    def __init__(self) -> None:
        self.fake = FakeTools()
        self.served = FakeToolsInternal(self.fake, NoPins())

    async def context(self, tenant: str, kind: CredentialKind, role: str | None = None):
        ctx = _ctx(tenant, kind)
        self.fake.set_role(ctx.actor.id, role or "builder")  # type: ignore[arg-type]
        return ctx

    async def create_github_connection(self, ctx: TenantContext, repository: str, token: str):
        return self.fake.add_connection(
            ctx, name="demo", repository=repository, secret=token
        ).connection_id

    async def watcher_poll_context(self, tenant: str, connection_id: str) -> TenantContext:
        ctx = _ctx(tenant, "job")
        self.fake.bind_watcher_poll(ctx, new_id("trg"), connection_id)
        return ctx

    async def firing_job_context(self, tenant: str) -> TenantContext:
        # A firing's binding is M11's and M1's; M5 sees only that it is no watcher poll.
        return _ctx(tenant, "job")

    async def plain_job_context(self, tenant: str) -> TenantContext:
        return _ctx(tenant, "job")

    def internal(self) -> ToolsInternalV1:
        return self.served  # type: ignore[return-value]  # serves the operations these suites call


@pytest.fixture
def harness() -> FakeWatcherConnectionHarness:
    return FakeWatcherConnectionHarness()


class TestM05WatcherConnectionFake(M05WatcherConnectionSuite):
    """Every name runs on the fake: none is ``REAL_ONLY``."""


def test_the_suite_is_registered_and_holds_exactly_its_names() -> None:
    assert SUITES["M05WatcherConnectionSuite"] is M05WatcherConnectionSuite
    assert "M05WatcherConnectionSuite" not in REAL_ONLY
    written = {n for n in dir(M05WatcherConnectionSuite) if n.startswith("test_")}
    assert written == set(WATCHER_CONNECTION_NAMES)


def test_the_operation_is_triggers_under_job_only() -> None:
    """The declaration pairs the caller with the kind; ``get_connection`` keeps its own."""
    ops = {op.name: op.spec for op in declared_operations(ToolsInternalV1)}
    watcher = ops["get_watcher_connection"]
    assert (watcher.callers, watcher.kinds) == (frozenset({"triggers"}), frozenset({"job"}))
    assert not watcher.returns_secret and not watcher.mutating
    run_read = ops["get_connection"]
    assert "triggers" not in run_read.callers and run_read.kinds == frozenset({"run"})


async def test_a_binding_of_another_tenant_reads_nothing() -> None:
    """A binding recorded for t1 does not follow the same credential hash into t2."""
    h = FakeWatcherConnectionHarness()
    owner = await h.context("t2", "session", "builder")
    theirs = await h.create_github_connection(owner, REPOSITORY, TOKEN)
    mine = _ctx("t1", "job")
    h.fake.bind_watcher_poll(mine, new_id("trg"), theirs)
    moved = mine.model_copy(update={"tenant_id": "t2"})
    with bind_credential(moved), pytest.raises(ApiError) as refused:
        await h.served.get_watcher_connection(GetConnection(connection_id=theirs))
    assert refused.value.code == "auth.forbidden"


async def test_the_in_process_read_of_a_plain_job_is_unchanged() -> None:
    """``Connections.get_connection`` in process still admits a job (the refresh job, R6): the
    binding rule is the listener door's, not a narrowing of the in-process operation."""
    h = FakeWatcherConnectionHarness()
    owner = await h.context("t1", "session", "builder")
    connection_id = await h.create_github_connection(owner, REPOSITORY, TOKEN)
    info = await h.fake.get_connection(_ctx("t1", "job"), connection_id)
    assert info.connection_id == connection_id


def test_only_a_job_credential_is_bound_to_a_watcher_poll() -> None:
    with pytest.raises(ValueError):
        FakeTools().bind_watcher_poll(_ctx("t1", "run"), "trg_1", "con_1")
