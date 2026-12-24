# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""Runs ``M18FilesInternalSuite`` against ``FakeFilesInternal`` over ``FakeFiles`` (oaf-kernel#181).

The harness holds one ``run`` credential per run, so a link's issuer is a credential that can really
be revoked, and plays the runner's ``PUT`` and ``GET`` of a link through the fake's redemption, as
``oaf-runner`` does against M18's content routes.
"""

from collections.abc import AsyncIterator
from datetime import datetime, timedelta
from typing import Any, Literal

import pytest

from oaf_kernel.context import TenantContext
from oaf_kernel.contracts.m18_files import FileMeta, FilesInternalV1, Link, OwnerRef
from oaf_kernel.fakes.clock import FakeClock
from oaf_kernel.fakes.m18_files import FakeFiles, FakeFilesInternal, FakeObjectStore
from oaf_kernel.internal.contract import declared_operations
from oaf_kernel.testing.harness import REAL_ONLY, SUITES
from oaf_kernel.testing.m18_files import (
    INTERNAL_SUITE,
    Download,
    M18FilesInternalSuite,
    suite_covers_section_7,
)

# Contract M18 section 7, *Internal operations* (phase 3; amended 2026-11-18, oaf-kernel#181), in
# the order the contract lists them.
SECTION_7_INTERNAL = (
    "test_runner_stores_and_reads_back_a_file_of_its_own_run",
    "test_runner_file_of_another_tenant_is_not_found",
    "test_runner_file_of_another_run_is_not_found",
    "test_runner_file_owner_comes_from_the_credential",
    "test_runner_file_expires_with_its_run",
    "test_runner_links_die_with_the_run_credential",
    "test_runner_upload_takes_exactly_the_declared_size",
    "test_runner_upload_link_is_redeemed_once",
    "test_runner_files_admit_only_a_run_credential",
    "test_a_person_hands_a_file_of_the_run_input_to_that_run",
    "test_a_grant_of_a_file_the_person_cannot_read_grants_nothing",
    "test_a_run_hands_on_only_a_file_it_may_read",
)


async def _one(data: bytes) -> AsyncIterator[bytes]:
    yield data


class FakeM18InternalHarness:
    kind: Literal["fake"] = "fake"

    def __init__(self) -> None:
        self.clock = FakeClock()
        self.fake = FakeFiles(self.clock, store=FakeObjectStore(self.clock))
        self.served = FakeFilesInternal(self.fake)
        self._sessions: dict[str, TenantContext] = {}
        self._runs: dict[tuple[str, str], TenantContext] = {}

    async def context(self, tenant: str, kind: Any = "session", role: Any = None) -> TenantContext:
        return self._session(tenant)

    async def advance(self, delta: timedelta) -> None:
        self.fake.advance(delta)

    def now(self) -> datetime:
        return self.clock.now()

    def api_origin(self) -> str:
        return self.fake.api_origin()

    def _session(self, tenant: str) -> TenantContext:
        ctx = self._sessions.get(tenant)
        if ctx is None:
            ctx = self.fake.context(tenant, "session")
            self._sessions[tenant] = ctx
        return ctx

    async def run(self, tenant: str) -> str:
        return self.fake.add_run(tenant)

    async def run_context(self, tenant: str, run_id: str) -> TenantContext:
        ctx = self._runs.get((tenant, run_id))
        if ctx is None:
            ctx = self.fake.context(tenant, "run", actor_id=run_id)
            self._runs[(tenant, run_id)] = ctx
        return ctx

    def internal(self, service: str = "runner") -> FilesInternalV1:
        return self.served

    async def store(
        self,
        tenant: str,
        owner: OwnerRef,
        data: bytes,
        *,
        kind: Literal["session", "run"] = "session",
        run_id: str | None = None,
    ) -> FileMeta:
        if kind == "run":
            assert run_id is not None
            ctx = await self.run_context(tenant, run_id)
        else:
            ctx = self._session(tenant)
        return await self.fake.store_file(
            ctx, owner, "planted.bin", "application/octet-stream", _one(data)
        )

    async def upload(self, link: Link, data: bytes) -> FileMeta:
        redeemed = await self.fake.redeem_file_link(link)
        return await self.fake.complete_link_upload(redeemed, data)

    async def download(self, link: Link) -> Download:
        redeemed = await self.fake.redeem_file_link(link)
        data, headers = await self.fake.download_through_link(redeemed)
        return Download(data=data, headers=headers)

    async def set_owner_expiry(
        self, tenant: str, owner: OwnerRef, expires_at: datetime | None
    ) -> int:
        return await self.fake.set_owner_expiry(self._session(tenant), owner, expires_at)

    async def revoke_run_credential(self, tenant: str, run_id: str) -> None:
        self.fake.revoke(await self.run_context(tenant, run_id))


@pytest.fixture
def harness() -> FakeM18InternalHarness:
    return FakeM18InternalHarness()


class TestM18FilesInternalFake(M18FilesInternalSuite):
    """The suite against the fake: it has no ``REAL_ONLY`` names, so every one must pass."""


def test_internal_suite_is_registered() -> None:
    assert SUITES[INTERNAL_SUITE] is M18FilesInternalSuite
    assert INTERNAL_SUITE not in REAL_ONLY


def test_internal_suite_is_section_7() -> None:
    missing, extra = suite_covers_section_7(SECTION_7_INTERNAL, M18FilesInternalSuite)
    assert missing == [], f"section 7 names the suite does not hold: {missing}"
    assert extra == [], f"suite tests that are not section 7 names: {extra}"


def test_the_fake_serves_every_declared_operation() -> None:
    """``FakeFilesInternal`` has a method for each operation, so ``mount_internal`` accepts it."""
    for op in declared_operations(FilesInternalV1):
        assert callable(getattr(FakeFilesInternal, op.name, None)), op.name


async def test_the_fake_refuses_a_call_with_no_bound_credential() -> None:
    """Unbound is a programming error, not an anonymous caller: it never answers."""
    from oaf_kernel.contracts.m18_files import GetFile

    served = FakeFilesInternal(FakeFiles())
    with pytest.raises(RuntimeError):
        await served.get_file(GetFile(file_id="fil_" + "0" * 32))


# --- grant_run_files, the cases the shared suite has no step for (oaf-box#16) ---------------------


async def test_a_grant_of_a_pending_or_deleted_file_grants_nothing() -> None:
    from oaf_kernel.contracts.m18_files import GetFile, GrantRunFiles, OwnerRef
    from oaf_kernel.db import bind_credential
    from oaf_kernel.errors import ApiError

    h = FakeM18InternalHarness()
    tenant = "ten_m18_planted_a"
    session = h.fake.context(tenant, "session")
    owner = OwnerRef(kind="agent", id="agt_m18_planted")
    pending, _ = await h.fake.create_file(session, owner, "a.pdf", "application/pdf", 3)
    gone = await h.fake.store_file(session, owner, "b.pdf", "application/pdf", _one(b"abc"))
    await h.fake.delete_file(session, gone.id)
    kept = await h.fake.store_file(session, owner, "c.pdf", "application/pdf", _one(b"abc"))
    run = await h.run(tenant)
    run_ctx = await h.run_context(tenant, run)
    for files, code in (
        ((pending.id,), "file.not_uploaded"),
        ((kept.id, pending.id), "file.not_uploaded"),
        ((gone.id,), "file.not_found"),
    ):
        with bind_credential(session), pytest.raises(ApiError) as caught:
            await h.served.grant_run_files(GrantRunFiles(run_id=run, file_ids=files))
        assert caught.value.code == code, files
    with bind_credential(run_ctx), pytest.raises(ApiError) as caught:
        await h.served.get_file(GetFile(file_id=kept.id))
    assert caught.value.code == "file.not_found"  # the refused pair handed over nothing


async def test_a_job_or_a_revoked_session_cannot_grant() -> None:
    from oaf_kernel.contracts.m18_files import GrantRunFiles, OwnerRef
    from oaf_kernel.db import bind_credential
    from oaf_kernel.errors import ApiError

    h = FakeM18InternalHarness()
    tenant = "ten_m18_planted_a"
    session = h.fake.context(tenant, "session")
    upload = await h.fake.store_file(
        session,
        OwnerRef(kind="agent", id="agt_m18_planted"),
        "a.pdf",
        "application/pdf",
        _one(b"x"),
    )
    run = await h.run(tenant)
    request = GrantRunFiles(run_id=run, file_ids=(upload.id,))
    job = h.fake.context(tenant, "job")
    with bind_credential(job), pytest.raises(ApiError) as caught:
        await h.served.grant_run_files(request)
    assert caught.value.code == "auth.credential_kind_not_accepted"
    revoked = h.fake.context(tenant, "session")
    h.fake.revoke(revoked)
    with bind_credential(revoked), pytest.raises(ApiError) as caught:
        await h.served.grant_run_files(request)
    assert caught.value.code == "auth.unauthenticated"
    with bind_credential(session):
        assert (await h.served.grant_run_files(request)).file_ids == (upload.id,)
