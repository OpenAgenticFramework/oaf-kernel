# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""Runs ``M18IntakeFilesSuite`` against ``FakeFilesInternal`` over ``FakeFiles`` (oaf-kernel#213).

The harness mints one job credential per firing and records its binding with ``bind_firing``, as
``oaf.mint_bound_job_credential`` does for M11's firing, so the fake reads the trigger from the
credential and never from the request.
"""

from collections.abc import Sequence
from datetime import timedelta
from typing import Any, Literal

import pytest

from oaf_kernel.context import TenantContext
from oaf_kernel.contracts.m11_triggers import INBOUND_EMAIL_MAX_BYTES
from oaf_kernel.contracts.m18_files import (
    INTAKE_FILE_MAX_BYTES,
    FileMeta,
    FilesInternalV1,
    OwnerRef,
    StoreIntakeFile,
)
from oaf_kernel.db import bind_credential
from oaf_kernel.fakes.clock import FakeClock
from oaf_kernel.fakes.m18_files import FakeFiles, FakeFilesInternal, FakeObjectStore
from oaf_kernel.ids import new_id
from oaf_kernel.pagination import PageParams
from oaf_kernel.testing.harness import REAL_ONLY, SUITES
from oaf_kernel.testing.m01_identity import error_code
from oaf_kernel.testing.m18_files import (
    INTAKE_NAMES,
    INTAKE_SUITE,
    Event,
    M18IntakeFilesSuite,
    suite_covers_section_7,
)

TriggerKind = Literal["email", "webhook", "schedule", "watcher"]


class FakeM18IntakeHarness:
    kind: Literal["fake"] = "fake"

    def __init__(self) -> None:
        self.clock = FakeClock()
        self.fake = FakeFiles(self.clock, store=FakeObjectStore(self.clock))
        self.served = FakeFilesInternal(self.fake)
        self._triggers: dict[str, tuple[str, TriggerKind]] = {}  # id -> (tenant, kind)

    async def context(self, tenant: str, kind: Any = "session", role: Any = None) -> TenantContext:
        return self.fake.context(tenant, kind)

    async def advance(self, delta: timedelta) -> None:
        self.fake.advance(delta)

    def internal(self) -> FilesInternalV1:
        return self.served

    async def trigger(self, tenant: str, kind: TriggerKind) -> str:
        trigger_id = new_id("trg")
        self._triggers[trigger_id] = (tenant, kind)
        return trigger_id

    async def firing_context(self, tenant: str, trigger_id: str) -> TenantContext:
        owner_tenant, kind = self._triggers[trigger_id]
        assert owner_tenant == tenant  # M11 mints from the trigger's own row
        ctx = self.fake.context(tenant, "job", actor_id=new_id("job"))
        self.fake.bind_firing(ctx, trigger_id, kind)
        return ctx

    async def plain_job_context(self, tenant: str) -> TenantContext:
        return self.fake.context(tenant, "job", actor_id=new_id("job"))

    async def read(self, tenant: str, file_id: str) -> tuple[FileMeta, bytes]:
        ctx = self.fake.context(tenant, "session")
        meta = await self.fake.get_file(ctx, file_id)
        data = b"".join([chunk async for chunk in self.fake.open_file(ctx, file_id)])
        return meta, data

    async def list_trigger_files(self, tenant: str, trigger_id: str) -> Sequence[FileMeta]:
        ctx = self.fake.context(tenant, "session")
        owner = OwnerRef(kind="trigger", id=trigger_id)
        return (await self.fake.list_files(ctx, owner, PageParams(limit=100))).items

    async def events(self) -> Sequence[Event]:
        return [
            Event(type=e.type, payload=e.payload, tenant_id=e.tenant_id) for e in self.fake.outbox
        ]


@pytest.fixture
def harness() -> FakeM18IntakeHarness:
    return FakeM18IntakeHarness()


class TestM18IntakeFilesFake(M18IntakeFilesSuite):
    """The suite against the fake: it has no ``REAL_ONLY`` names, so every one must pass."""


def test_intake_suite_is_registered() -> None:
    assert SUITES[INTAKE_SUITE] is M18IntakeFilesSuite
    assert INTAKE_SUITE not in REAL_ONLY


def test_intake_suite_holds_exactly_its_names() -> None:
    missing, extra = suite_covers_section_7(INTAKE_NAMES, M18IntakeFilesSuite)
    assert missing == [] and extra == [], (missing, extra)


def test_the_intake_cap_is_m11s_message_cap() -> None:
    """No attachment of an accepted message is larger than the message, so the two are one
    number; written out in M18 because M11's contract imports M18's."""
    assert INTAKE_FILE_MAX_BYTES == INBOUND_EMAIL_MAX_BYTES == 25 * 1024 * 1024


async def test_a_revoked_firing_credential_stores_nothing() -> None:
    """The firing's credential is revoked when the handler answers (M11): after that the job
    stores nothing, even with its binding still recorded."""
    harness = FakeM18IntakeHarness()
    trigger = await harness.trigger("ten_m18_planted_a", "email")
    ctx = await harness.firing_context("ten_m18_planted_a", trigger)
    request = StoreIntakeFile(
        trigger_id=trigger, name="a.txt", content_type="text/plain", data=b"cGxhbnRlZA=="
    )
    with bind_credential(ctx):
        assert (await harness.served.store_file(request)).size == len(b"planted")
    harness.fake.revoke(ctx)
    with bind_credential(ctx):
        assert await error_code(harness.served.store_file(request)) == "auth.unauthenticated"
    assert len(await harness.list_trigger_files("ten_m18_planted_a", trigger)) == 1


async def test_a_storage_outage_is_storage_unavailable() -> None:
    harness = FakeM18IntakeHarness()
    trigger = await harness.trigger("ten_m18_planted_a", "email")
    ctx = await harness.firing_context("ten_m18_planted_a", trigger)
    request = StoreIntakeFile(
        trigger_id=trigger, name="a.txt", content_type="text/plain", data=b"cGxhbnRlZA=="
    )
    harness.fake.storage_down()
    with bind_credential(ctx):
        assert await error_code(harness.served.store_file(request)) == "file.storage_unavailable"
    harness.fake.storage_down(False)
    with bind_credential(ctx):
        assert (await harness.served.store_file(request)).state == "stored"


def test_only_a_job_credential_is_bound_to_a_firing() -> None:
    fake = FakeFiles()
    with pytest.raises(ValueError):
        fake.bind_firing(fake.context("ten_m18_planted_a", "run"), "trg_1", "email")


def test_the_request_names_no_owner() -> None:
    """The owner is the binding's trigger: the field does not exist, and an extra one is refused."""
    from pydantic import ValidationError

    assert "owner" not in StoreIntakeFile.model_fields
    with pytest.raises(ValidationError):
        StoreIntakeFile.model_validate(
            {
                "trigger_id": "trg_1",
                "name": "a.txt",
                "content_type": "text/plain",
                "data": "cGxhbnRlZA==",
                "owner": {"kind": "run", "id": "run_1"},
            }
        )
