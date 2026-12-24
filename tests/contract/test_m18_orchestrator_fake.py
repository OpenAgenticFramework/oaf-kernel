# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""Runs ``M18OrchestratorFilesSuite`` against ``FakeFilesInternal`` over ``FakeFiles``
(oaf-kernel#221).

The harness is the runner's (``test_m18_internal_fake.py``) narrowed to the four steps this suite
drives: the three operations and their narrowing are the same rows, so the fake needs nothing new.
What the fake cannot show is the service identity -- it never looks at one -- so the caller itself
is asserted here against the declaration and in ``tests/internal/test_module_contracts.py``.
"""

from datetime import datetime, timedelta
from typing import Any, Literal

import pytest

from oaf_kernel.context import TenantContext
from oaf_kernel.contracts.m18_files import FileMeta, FilesInternalV1, Link
from oaf_kernel.fakes.clock import FakeClock
from oaf_kernel.fakes.m18_files import FakeFiles, FakeFilesInternal, FakeObjectStore
from oaf_kernel.internal.contract import declared_operations
from oaf_kernel.testing.harness import REAL_ONLY, SUITES
from oaf_kernel.testing.m18_files import (
    ORCHESTRATOR_NAMES,
    ORCHESTRATOR_SUITE,
    Download,
    M18OrchestratorFilesSuite,
    suite_covers_section_7,
)

#: The operations ``oaf-orchestrator`` calls, and the only ones this issue widens.
ORCHESTRATOR_OPERATIONS = ("create_run_file", "get_file", "issue_download_link")


class FakeM18OrchestratorHarness:
    kind: Literal["fake"] = "fake"

    def __init__(self) -> None:
        self.clock = FakeClock()
        self.fake = FakeFiles(self.clock, store=FakeObjectStore(self.clock))
        self.served = FakeFilesInternal(self.fake)
        self._sessions: dict[str, TenantContext] = {}
        self._runs: dict[tuple[str, str], TenantContext] = {}

    async def context(self, tenant: str, kind: Any = "session", role: Any = None) -> TenantContext:
        ctx = self._sessions.get(tenant)
        if ctx is None:
            ctx = self.fake.context(tenant, "session")
            self._sessions[tenant] = ctx
        return ctx

    async def advance(self, delta: timedelta) -> None:
        self.fake.advance(delta)

    def now(self) -> datetime:
        return self.clock.now()

    def internal(self) -> FilesInternalV1:
        return self.served

    async def run(self, tenant: str) -> str:
        return self.fake.add_run(tenant)

    async def run_context(self, tenant: str, run_id: str) -> TenantContext:
        ctx = self._runs.get((tenant, run_id))
        if ctx is None:
            ctx = self.fake.context(tenant, "run", actor_id=run_id)
            self._runs[(tenant, run_id)] = ctx
        return ctx

    async def upload(self, link: Link, data: bytes) -> FileMeta:
        redeemed = await self.fake.redeem_file_link(link)
        return await self.fake.complete_link_upload(redeemed, data)

    async def download(self, link: Link) -> Download:
        redeemed = await self.fake.redeem_file_link(link)
        data, headers = await self.fake.download_through_link(redeemed)
        return Download(data=data, headers=headers)


@pytest.fixture
def harness() -> FakeM18OrchestratorHarness:
    return FakeM18OrchestratorHarness()


class TestM18OrchestratorFilesFake(M18OrchestratorFilesSuite):
    """The suite against the fake: it has no ``REAL_ONLY`` names, so every one must pass."""


def test_orchestrator_suite_is_registered() -> None:
    assert SUITES[ORCHESTRATOR_SUITE] is M18OrchestratorFilesSuite
    assert ORCHESTRATOR_SUITE not in REAL_ONLY


def test_orchestrator_suite_holds_exactly_its_names() -> None:
    missing, extra = suite_covers_section_7(ORCHESTRATOR_NAMES, M18OrchestratorFilesSuite)
    assert missing == [] and extra == [], (missing, extra)


def test_the_orchestrator_is_a_declared_caller_of_the_three_operations() -> None:
    """The fake never reads a service identity, so this is where the caller is checked: the
    listener admits ``orchestrator`` on exactly these three rows, under a ``run`` credential."""
    by_name = {op.name: op for op in declared_operations(FilesInternalV1)}
    for name in ORCHESTRATOR_OPERATIONS:
        spec = by_name[name].spec
        assert spec.callers == frozenset({"runner", "orchestrator"}), name
        assert spec.kinds == frozenset({"run"}), name


def test_the_orchestrator_is_not_admitted_to_any_other_operation() -> None:
    """Widening is exactly three rows: the email-intake ``store_file`` stays ``triggers``/``job``
    (ruling R6), and the package-object read stays the runner's."""
    for op in declared_operations(FilesInternalV1):
        if op.name in ORCHESTRATOR_OPERATIONS or op.name == "grant_run_files":
            continue
        assert "orchestrator" not in op.spec.callers, op.name
    by_name = {op.name: op for op in declared_operations(FilesInternalV1)}
    # The orchestrator's other operation is for whoever starts a run: a person (oaf-box#16) or a
    # parent run (oaf-orchestrator#40), never a job.
    assert by_name["grant_run_files"].spec.callers == frozenset({"orchestrator"})
    assert by_name["grant_run_files"].spec.kinds == frozenset({"session", "api_key", "run"})
    assert by_name["store_file"].spec.callers == frozenset({"triggers"})
    assert by_name["store_file"].spec.kinds == frozenset({"job"})


async def test_a_run_credential_is_still_the_only_kind_admitted() -> None:
    """Adding a caller adds no kind: a session credential is refused on all three."""
    from oaf_kernel.contracts.m18_files import CreateRunFile, GetFile, IssueDownloadLink
    from oaf_kernel.db import bind_credential
    from oaf_kernel.testing.m01_identity import error_code

    harness = FakeM18OrchestratorHarness()
    run = await harness.run("ten_m18_planted_a")
    ctx = await harness.run_context("ten_m18_planted_a", run)
    api = harness.internal()
    reserve = CreateRunFile(
        name="step-outputs.jsonl", content_type="application/x-ndjson", size=len(b"{}\n")
    )
    with bind_credential(ctx):
        created = await api.create_run_file(reserve)
    stored = await harness.upload(created.upload, b"{}\n")

    session = await harness.context("ten_m18_planted_a")
    refused = "auth.credential_kind_not_accepted"
    with bind_credential(session):
        assert await error_code(api.create_run_file(reserve)) == refused
        assert await error_code(api.get_file(GetFile(file_id=stored.id))) == refused
        assert (
            await error_code(api.issue_download_link(IssueDownloadLink(file_id=stored.id)))
            == refused
        )
