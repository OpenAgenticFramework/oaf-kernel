# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""Runs ``M18WriteKeySuite`` against ``FakeFiles`` (OpenAgenticFramework#655)."""

import asyncio
from collections.abc import AsyncIterator, Awaitable, Callable
from typing import Any

import pytest

from oaf_kernel.context import TenantContext
from oaf_kernel.contracts.m18_files import FileMeta, Link, OwnerRef
from oaf_kernel.errors import ApiError
from oaf_kernel.testing.harness import REAL_ONLY, SUITES
from oaf_kernel.testing.m18_files import (
    KEYED,
    TENANT_A,
    WRITE_KEY_NAMES,
    WRITE_KEY_SUITE,
    M18WriteKeySuite,
    Redemption,
    suite_covers_section_7,
)

from .test_m18_fake import FakeM18Harness


class FakeWriteKeyHarness(FakeM18Harness):
    async def run_context(self, tenant: str, run_id: str) -> TenantContext:
        return self.fake.context(tenant, "run", actor_id=run_id)

    async def create_as(
        self,
        ctx: TenantContext,
        owner: OwnerRef,
        *,
        write_key: str | None,
        name: str = "digest.json",
        content_type: str = "application/json",
        max_size: int = len(KEYED),
    ) -> tuple[FileMeta, Link]:
        meta, link = await self.fake.create_file(
            ctx, owner, name, content_type, max_size, write_key=write_key
        )
        self._link_files[self.fake.link_id_of(link)] = meta.id
        return meta, link

    async def complete_upload_while(
        self,
        redeemed: Redemption,
        file_id: str,
        data: bytes,
        meanwhile: Callable[[], Awaitable[None]],
    ) -> FileMeta:
        real = self.fake.store.put
        held = False

        async def put(tenant: str, key: str, body: AsyncIterator[bytes]) -> None:
            nonlocal held
            await real(tenant, key, body)
            if not held:
                held = True
                await meanwhile()

        self.fake.store.put = put  # type: ignore[method-assign]
        try:
            meta = await self.fake.complete_link_upload(redeemed.credential, data, file_id=file_id)
        finally:
            self.fake.store.put = real  # type: ignore[method-assign]
        assert held
        return meta


@pytest.fixture
def harness() -> Any:
    return FakeWriteKeyHarness()


class TestM18WriteKeyFake(M18WriteKeySuite):
    """The suite against the fake: it has no ``REAL_ONLY`` names, so every one must pass."""


def test_write_key_suite_is_registered_and_holds_exactly_its_names() -> None:
    assert SUITES[WRITE_KEY_SUITE] is M18WriteKeySuite
    assert WRITE_KEY_SUITE not in REAL_ONLY
    assert suite_covers_section_7(WRITE_KEY_NAMES, M18WriteKeySuite) == ([], [])


async def test_two_uploads_of_one_link_store_one_whole_file(harness: FakeWriteKeyHarness) -> None:
    """One redeemed link used twice at once, the second's bytes landing before the first records:
    each write has its own object, so the file is the first's bytes, stored once."""
    run = await harness.run(TENANT_A)
    ctx = await harness.run_context(TENANT_A, run)
    pending, link = await harness.create_as(ctx, OwnerRef(kind="run", id=run), write_key="k")
    redeemed = await harness.redeem(link)
    landed, go_on = asyncio.Event(), asyncio.Event()
    second: list[asyncio.Task[FileMeta]] = []

    async def hold() -> None:
        landed.set()
        await go_on.wait()

    async def again() -> None:
        other = harness.complete_upload_while(redeemed, pending.id, b"x" * len(KEYED), hold)
        second.append(asyncio.create_task(other))
        await asyncio.wait_for(landed.wait(), 5)

    await harness.complete_upload_while(redeemed, pending.id, KEYED, again)
    go_on.set()
    with pytest.raises(ApiError) as refused:
        await second[0]
    assert refused.value.code == "file.link_invalid"
    assert await harness.read(pending.id, tenant=TENANT_A) == KEYED
    assert len([e for e in await harness.events() if e.type == "file.file.stored"]) == 1
    assert len(harness.fake.store.keys()) == 1
