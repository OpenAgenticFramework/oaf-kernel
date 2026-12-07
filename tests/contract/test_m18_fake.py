# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""Runs ``M18FilesSuite`` against ``FakeFiles`` and ``FakeObjectStore``, plus the registries.

The harness plays the parts of the platform the fake does not: it holds one credential per tenant
(so a link's issuer is a credential that can really be revoked), stands in for M2's deletion
transaction, and plants the one thing an in-memory store has no filesystem for — the symlink that
``test_local_disk_refuses_dotdot_and_symlinks`` names. The real-only steps raise, and are never
called: the suite skips those tests against a fake.
"""

import inspect
from collections.abc import AsyncIterator, Mapping, Sequence
from datetime import datetime, timedelta
from typing import Any, Literal

import pytest

from oaf_kernel.context import TenantContext
from oaf_kernel.contracts.m18_files import (
    BackupTarget,
    FileMeta,
    Files,
    FilesMaintenance,
    InstallationObjectKind,
    InstallationObjects,
    Link,
    OwnerRef,
    PurgeHealth,
    SweepReport,
    TenantIds,
)
from oaf_kernel.errors import ApiError, assert_known_code
from oaf_kernel.fakes.clock import FakeClock
from oaf_kernel.fakes.m18_files import FakeFiles, FakeObjectStore, LinkRedemption
from oaf_kernel.testing import m18_files
from oaf_kernel.testing.harness import DEFERRED as ALL_DEFERRED
from oaf_kernel.testing.harness import REAL_ONLY as ALL_REAL_ONLY
from oaf_kernel.testing.harness import SUITES, deferred_names_present, unknown_real_only
from oaf_kernel.testing.m18_files import (
    SECTION_5,
    SUITE,
    TENANT_A,
    TENANT_B,
    Download,
    Event,
    M18FilesSuite,
    Redemption,
    section_5_matches_catalogue,
    suite_covers_section_7,
)

# Contract section 7, in the order the contract lists them. The committed expectation of what the
# suite must hold: a name added to or dropped from the contract fails `test_suite_is_section_7`.
SECTION_7 = (
    "test_link_for_another_tenants_file_refused",
    "test_wrong_file_id_not_found_before_storage_call",
    "test_adapter_refuses_when_tenants_disagree",
    "test_adapter_refuses_key_outside_tenant_prefix",
    "test_local_disk_refuses_dotdot_and_symlinks",
    "test_no_operation_takes_object_key_from_caller",
    "test_object_encrypted_with_per_file_key",
    "test_segment_moved_reordered_or_truncated_fails_to_decrypt",
    "test_other_tenants_ciphertext_does_not_decrypt",
    "test_link_expires_at_its_time",
    "test_link_bound_to_file_method_and_tenant",
    "test_upload_link_enforces_max_size",
    "test_download_is_attachment_with_nosniff",
    "test_no_presigned_bucket_url_is_ever_issued",
    "test_run_credential_files_only_for_own_run",
    "test_delete_tombstones_and_bytes_survive_grace",
    "test_sweep_deletes_bytes_and_key_after_grace",
    "test_sweep_keeps_key_or_object_with_row_or_tombstone",
    "test_sweep_removes_orphan_key_and_object",
    "test_retention_deletes_unpinned_files_with_run",
    "test_pinned_file_survives_retention",
    "test_sweep_runs_under_job_credential_only",
    "test_job_credential_refused_by_tables_that_do_not_admit_it",
    "test_installation_object_served_only_to_pinning_run",
    "test_tenant_credential_cannot_write_installation_scope",
    "test_tenant_purge_only_after_grace_and_without_tenant_row",
    "test_tenant_purge_never_touches_installation_prefix",
    "test_failed_purge_records_error_and_alerts_after_grace_plus_one_day",
    "test_tombstoned_tenant_id_refused_at_creation",
    "test_restore_drill_every_file_restores_and_decrypts",
    "test_purge_health_has_no_tenant_data",
    "test_backup_objects_then_restore_objects_round_trip",
    "test_intake_job_credential_may_store_attachment_for_its_trigger",
    "test_owner_kinds_for_templates_exports_and_packages_are_accepted",
    "test_unknown_owner_kind_refused_with_owner_kind_invalid",
    "test_upload_of_wrong_size_refused_with_size_mismatch",
    "test_link_dies_when_issuing_credential_is_revoked",
    "test_link_redemption_grants_one_file_and_method_and_returns_no_tenant",
    "test_link_redemption_needs_the_link_secret_inside_the_definer",
    "test_link_lifetime_capped_at_15_minutes",
    "test_redeem_definer_has_no_grant_outside_m18_files",
    "test_file_link_credential_refused_by_rls_on_every_other_table_and_row",
    "test_file_link_mint_refuses_issuer_of_another_tenant",
    "test_issuing_credential_id_comes_from_the_credential_in_scope",
    "test_upload_link_stores_file_emits_stored_event_and_audits",
    "test_link_lookup_role_has_select_on_file_links_only",
    "test_file_link_admitted_only_for_its_file_row_and_its_outbox_rows",
    "test_put_link_redeemed_once",
    "test_complete_link_upload_accepts_only_the_links_own_credential_across_transactions",
    "test_link_id_is_random_uuid",
    "test_put_file_link_writes_only_its_file_row_and_its_outbox_rows_and_no_audit_directly",
    "test_run_file_visible_only_to_who_may_see_the_run",
    "test_stalled_purge_emits_installation_event",
    "test_job_credential_admitted_only_on_listed_tables",
)


async def _one(data: bytes) -> AsyncIterator[bytes]:
    yield data


class FakeM18Harness:
    kind: Literal["fake"] = "fake"

    def __init__(self) -> None:
        self.clock = FakeClock()
        self.objects = FakeObjectStore(self.clock)
        self.fake = FakeFiles(self.clock, store=self.objects)
        self._sessions: dict[str, TenantContext] = {}
        self._tenant_rows: set[str] = {TENANT_A, TENANT_B}
        self._link_files: dict[str, str] = {}  # link id -> the file it was issued for

    # --- ContractHarness ------------------------------------------------------------------

    async def context(self, tenant: str, kind: Any = "session", role: Any = None) -> TenantContext:
        return self._session(tenant)

    async def advance(self, delta: timedelta) -> None:
        self.fake.advance(delta)

    def now(self) -> datetime:
        return self.clock.now()

    def api_origin(self) -> str:
        return self.fake.api_origin()

    def _session(self, tenant: str) -> TenantContext:
        """One session credential per tenant, so a link's issuer is stable and revocable."""
        ctx = self._sessions.get(tenant)
        if ctx is None:
            ctx = self.fake.context(tenant, "session")
            self._sessions[tenant] = ctx
        return ctx

    # --- seeding ----------------------------------------------------------------------------

    async def run(self, tenant: str, *, started_by: str = "usr_planted") -> str:
        return self.fake.add_run(tenant, started_by=started_by)

    async def pin_packages(self, run_id: str, digests: Sequence[str]) -> None:
        self.fake.pin_packages(run_id, digests)

    # --- files ------------------------------------------------------------------------------

    async def store(
        self,
        tenant: str,
        owner: OwnerRef,
        data: bytes,
        *,
        name: str = "planted.txt",
        content_type: str = "text/plain",
        kind: Literal["session", "api_key", "run", "job"] = "session",
        run_id: str | None = None,
    ) -> FileMeta:
        ctx = (
            self.fake.context(tenant, "run", actor_id=run_id)
            if kind == "run"
            else self.fake.context(tenant, kind)
            if kind != "session"
            else self._session(tenant)
        )
        return await self.fake.store_file(ctx, owner, name, content_type, _one(data))

    async def create(
        self, tenant: str, owner: OwnerRef, *, max_size: int, name: str = "planted.txt"
    ) -> tuple[FileMeta, Link]:
        meta, link = await self.fake.create_file(
            self._session(tenant), owner, name, "text/plain", max_size
        )
        self._link_files[self.fake.link_id_of(link)] = meta.id
        return meta, link

    async def get(self, file_id: str, *, tenant: str) -> FileMeta:
        return await self.fake.get_file(self._session(tenant), file_id)

    async def read(self, file_id: str, *, tenant: str) -> bytes:
        chunks = [
            chunk async for chunk in self.fake.open_file(self._session(tenant), file_id, None)
        ]
        return b"".join(chunks)

    async def pin(self, file_id: str, *, tenant: str) -> FileMeta:
        return await self.fake.pin_file(self._session(tenant), file_id)

    async def unpin(self, file_id: str, *, tenant: str) -> FileMeta:
        return await self.fake.unpin_file(self._session(tenant), file_id)

    async def delete(self, file_id: str, *, tenant: str) -> None:
        await self.fake.delete_file(self._session(tenant), file_id)

    async def set_owner_expiry(
        self, tenant: str, owner: OwnerRef, expires_at: datetime | None
    ) -> int:
        return await self.fake.set_owner_expiry(self._session(tenant), owner, expires_at)

    # --- links ------------------------------------------------------------------------------

    async def issue_download_link(self, file_id: str, *, tenant: str) -> Link:
        link = await self.fake.issue_download_link(self._session(tenant), file_id)
        self._link_files[self.fake.link_id_of(link)] = file_id
        return link

    async def issue_upload_link(self, file_id: str, *, tenant: str) -> Link:
        link = await self.fake.issue_upload_link(self._session(tenant), file_id)
        self._link_files[self.fake.link_id_of(link)] = file_id
        return link

    def link_id(self, link: Link) -> str:
        return self.fake.link_id_of(link)

    def link_secret(self, link: Link) -> str:
        return self.fake.link_secret_of(link)

    async def issuing_credential_id(self, link: Link) -> str:
        return self.fake.issuing_credential_id(link)

    async def credential_id_in_scope(self, tenant: str) -> str:
        return self.fake.credential_id(self._session(tenant))

    async def redeem(self, link: Link, *, secret: str | None = None) -> Redemption:
        try:
            redeemed = await self.fake.redeem_file_link(link, secret=secret)
        except ApiError as exc:
            return Redemption(error_code=exc.code)
        # A redemption gives the caller one file and one method, and no tenant (fix I16, R27).
        return Redemption(
            file_id=redeemed.file_id,
            method=redeemed.method,
            tenant=None,
            credential=redeemed,
        )

    async def redeem_tampered(self, link: Link) -> Redemption:
        """The same link with one character of its signature changed, and the right secret."""
        tampered = link.model_copy(
            update={"url": link.url[:-1] + ("0" if link.url[-1] != "0" else "1")}
        )
        return await self.redeem(tampered)

    async def serve(self, redeemed: Redemption, file_id: str) -> bytes:
        served = await self.fake.download_through_link(redeemed.credential, file_id=file_id)
        return served[0]

    def serve_awaitable(self, redeemed: Redemption, file_id: str) -> Any:
        return self.fake.download_through_link(redeemed.credential, file_id=file_id)

    def complete_upload(self, redeemed: Redemption, file_id: str, data: bytes) -> Any:
        return self.fake.complete_link_upload(redeemed.credential, data, file_id=file_id)

    async def download(self, link: Link) -> Download:
        redeemed = await self.fake.redeem_file_link(link)
        data, headers = await self.fake.download_through_link(redeemed)
        return Download(data=data, headers=headers)

    async def upload(self, link: Link, data: bytes) -> FileMeta:
        redeemed = await self.fake.redeem_file_link(link)
        return await self.fake.complete_link_upload(
            redeemed, data, file_id=self._link_files[self.fake.link_id_of(link)]
        )

    async def upload_in_three_transactions(
        self, link: Link, data: bytes, *, redeem_as: Redemption | None = None
    ) -> FileMeta:
        # Three transactions: redeem, write the bytes, then complete the row. The fake's object
        # store is written inside `complete_link_upload`, which is the row write.
        credential: LinkRedemption = (
            redeem_as.credential
            if redeem_as is not None
            else await self.fake.redeem_file_link(link)
        )
        return await self.fake.complete_link_upload(
            credential, data, file_id=self._link_files[self.fake.link_id_of(link)]
        )

    async def revoke_issuing_credential(self, link: Link) -> None:
        tenant = next(
            tenant
            for tenant, ctx in self._sessions.items()
            if self.fake.credential_id(ctx) == self.fake.issuing_credential_id(link)
        )
        self.fake.revoke(self._sessions[tenant])

    # --- sweep, retention and purge ------------------------------------------------------------

    async def sweep_tenant(self, tenant: str, *, kind: str = "job") -> SweepReport:
        ctx = self.fake.context(tenant, kind)  # type: ignore[arg-type]
        return await self.fake.sweep_tenant(ctx)

    async def purge_grace(self) -> timedelta:
        return await self.fake.purge_grace()

    async def tombstone_tenant(self, tenant: str) -> None:
        """M2's deletion transaction: the tenant row goes, the tombstone stays."""
        self._tenant_rows.discard(tenant)
        self.fake.enqueue_tenant_purge(tenant)

    async def tenant_row_exists(self, tenant: str) -> bool:
        return tenant in self._tenant_rows

    async def purge_deleted_tenants(self) -> int:
        return await self.fake.purge_deleted_tenants()

    async def fail_next_purge(self, error: str) -> None:
        self.fake.fail_next("purge_prefix", "file.storage_unavailable")

    async def purge_health(self) -> PurgeHealth:
        return await self.fake.purge_health()

    async def is_tenant_id_tombstoned(self, tenant: str) -> bool:
        return await self.fake.is_tenant_id_tombstoned(tenant)

    # --- installation scope ----------------------------------------------------------------------

    async def put_installation_object(
        self, kind: InstallationObjectKind, identity_digest: str, data: bytes
    ) -> None:
        await self.fake.put_installation_object(kind, identity_digest, _one(data))

    async def installation_object_for_run(
        self, run_id: str, kind: InstallationObjectKind, identity_digest: str, *, tenant: str
    ) -> bytes:
        ctx = self.fake.context(tenant, "run", actor_id=run_id)
        chunks = [
            chunk
            async for chunk in self.fake.get_installation_object_for_run(ctx, kind, identity_digest)
        ]
        return b"".join(chunks)

    # --- maintenance ------------------------------------------------------------------------------

    async def backup_objects(self, destination: str) -> int:
        return (await self.fake.backup_objects(BackupTarget(uri=destination))).objects

    async def restore_objects(self, source: str) -> int:
        return (await self.fake.restore_objects(BackupTarget(uri=source))).objects

    async def lose_every_object(self) -> None:
        self.objects.drop_everything()

    # --- probes -----------------------------------------------------------------------------------

    async def object_keys(self) -> Sequence[str]:
        return self.objects.keys()

    async def raw_object(self, key: str) -> bytes:
        return self.objects.raw(key)

    async def write_raw_object(self, key: str, data: bytes, *, resolved_tenant: str) -> None:
        # An in-memory store has no filesystem, so the one thing the suite names that a local disk
        # would have is planted here: a key the adapter must refuse to follow (O_NOFOLLOW).
        if key.rsplit("/", 1)[-1].startswith("symlink-"):
            self.objects.plant_symlink(key)
        self.objects.write_raw(resolved_tenant, key, data)

    async def plant_orphan_object(self, tenant: str, *, age: timedelta) -> tuple[str, str]:
        key, file_id = self.objects.plant_orphan(tenant, age=age)
        self.fake.plant_orphan_key(file_id, tenant, age=age)
        return key, file_id

    async def deleted_file_keys(self) -> Sequence[str]:
        return list(self.fake.deleted_file_keys)

    async def events(self) -> Sequence[Event]:
        return [
            Event(type=row.type, payload=row.payload, tenant_id=row.tenant_id)
            for row in self.fake.events()
        ]

    async def audit(self) -> Sequence[Mapping[str, Any]]:
        return list(self.fake.audit)

    def operations(self) -> Mapping[str, Sequence[str]]:
        """The contract's own operations, so the answer is about M18 and not about this fake."""
        found: dict[str, Sequence[str]] = {}
        for protocol in (Files, InstallationObjects, FilesMaintenance, TenantIds):
            for name, member in inspect.getmembers(protocol, callable):
                if name.startswith("_"):
                    continue
                found[f"{protocol.__name__}.{name}"] = list(inspect.signature(member).parameters)
        return found

    # --- real only --------------------------------------------------------------------------------

    async def db(self, role: str, statement: str, params: Mapping[str, Any] | None = None) -> Any:
        raise NotImplementedError("real only: the fake has no database")

    async def grants(self, role: str) -> Sequence[tuple[str, str]]:
        raise NotImplementedError("real only: the fake has no roles")

    async def as_credential(
        self, credential: Any, statement: str, params: Mapping[str, Any] | None = None
    ) -> Any:
        raise NotImplementedError("real only: the fake has no RLS")


@pytest.fixture
def harness() -> FakeM18Harness:
    return FakeM18Harness()


class TestM18FilesFake(M18FilesSuite):
    """The suite against the fake: the ``REAL_ONLY`` names skip, the rest must pass."""


# --- the registries, and what the suite is --------------------------------------------------------


def test_suite_is_registered() -> None:
    assert SUITES[SUITE] is M18FilesSuite


def test_real_only_names_exist() -> None:
    assert unknown_real_only(SUITES, ALL_REAL_ONLY) == {}


def test_deferred_names_are_not_written() -> None:
    assert deferred_names_present(SUITES, ALL_DEFERRED) == []


def test_deferred_names_are_this_contracts_own() -> None:
    """Both entries are M18's own statement. The second was M01's until oaf-kernel#135: a flat
    registry let M18's section 7 reconciliation lean on another contract's declaration."""
    assert ALL_DEFERRED[m18_files.__name__] == {
        "test_intake_job_credential_may_store_attachment_for_its_trigger": 4,
        "test_file_link_mint_refuses_issuer_of_another_tenant": 2,
    }


def test_section_7_reconciliation_ignores_another_contracts_deferral() -> None:
    """The defect this replaced (oaf-kernel#23, #135): the coverage check subtracted the whole
    registry, so a section 7 name M18 neither writes nor defers was excused by whichever other
    contract happened to defer it."""
    name = "test_m18_a_name_only_another_contract_defers"
    assert suite_covers_section_7([*SECTION_7, name])[0] == [name]
    elsewhere = "oaf_kernel.testing.m99_elsewhere"
    ALL_DEFERRED[elsewhere] = {name: 3}
    try:
        missing, _ = suite_covers_section_7([*SECTION_7, name])
        assert missing == [name], "another contract's deferral must not excuse M18's section 7"
    finally:
        del ALL_DEFERRED[elsewhere]


def test_suite_is_section_7() -> None:
    missing, extra = suite_covers_section_7(SECTION_7)
    assert missing == [], f"section 7 names the suite does not hold: {missing}"
    assert extra == [], f"suite tests that are not section 7 names: {extra}"


def test_every_section_5_code_has_both_languages() -> None:
    for code, _status, _en, _es in SECTION_5:
        assert_known_code(code)
    assert section_5_matches_catalogue() == []


def test_section_5_statuses_match_the_contract() -> None:
    from oaf_kernel.contracts.m18_files import ERROR_CODES

    assert {code: status for code, status, _en, _es in SECTION_5} == ERROR_CODES


# --- the fake's own controls (section 6) ----------------------------------------------------------


async def test_fail_next_raises_the_named_code(harness: FakeM18Harness) -> None:
    run = await harness.run(TENANT_A)
    harness.fake.fail_next("store_file", "file.storage_refused")
    with pytest.raises(ApiError) as raised:
        await harness.store(TENANT_A, OwnerRef(kind="run", id=run), b"planted")
    assert raised.value.code == "file.storage_refused"
    # One call only: the next one goes through.
    assert (await harness.store(TENANT_A, OwnerRef(kind="run", id=run), b"planted")).size == 7


async def test_corrupt_makes_the_next_read_fail_integrity(harness: FakeM18Harness) -> None:
    run = await harness.run(TENANT_A)
    stored = await harness.store(TENANT_A, OwnerRef(kind="run", id=run), b"planted bytes")
    harness.fake.corrupt(stored.id)
    with pytest.raises(ApiError) as raised:
        await harness.read(stored.id, tenant=TENANT_A)
    assert raised.value.code == "file.integrity_failed"
    assert await harness.read(stored.id, tenant=TENANT_A) == b"planted bytes"


async def test_storage_down_makes_every_storage_call_unavailable(
    harness: FakeM18Harness,
) -> None:
    run = await harness.run(TENANT_A)
    stored = await harness.store(TENANT_A, OwnerRef(kind="run", id=run), b"planted")
    harness.fake.storage_down()
    with pytest.raises(ApiError) as raised:
        await harness.read(stored.id, tenant=TENANT_A)
    assert raised.value.code == "file.storage_unavailable"
    harness.fake.storage_down(False)
    assert await harness.read(stored.id, tenant=TENANT_A) == b"planted"


async def test_fail_next_refuses_a_code_outside_section_5(harness: FakeM18Harness) -> None:
    with pytest.raises(ValueError):
        harness.fake.fail_next("store_file", "run.not_found")


async def test_wall_refuses_a_call_with_no_database_derived_tenant() -> None:
    """Rule 4 wants two independent tenant sources to agree. One source is not agreement.

    No contract test reaches this: the suite drives the module, which always opens a transaction
    first, so the case only exists for an adapter called without one. It is the shape of mistake
    rule 4 exists to stop, so the fake refuses rather than falling back to the caller's word.
    """
    store = FakeObjectStore(FakeClock())
    with pytest.raises(ApiError) as raised:
        await store.put(TENANT_A, f"tenants/{TENANT_A}/fil_planted", _one(b"planted"))
    assert raised.value.code == "file.storage_refused"
    store.database_tenant = TENANT_A
    await store.put(TENANT_A, f"tenants/{TENANT_A}/fil_planted", _one(b"planted"))
    assert store.keys() == [f"tenants/{TENANT_A}/fil_planted"]


async def test_wall_refuses_a_symlinked_directory_in_the_middle_of_the_path() -> None:
    """O_NOFOLLOW is about the whole path: a symlinked directory leads out just as a file does."""
    store = FakeObjectStore(FakeClock())
    store.database_tenant = TENANT_A
    store.plant_symlink(f"tenants/{TENANT_A}/elsewhere")
    with pytest.raises(ApiError) as raised:
        await store.put(TENANT_A, f"tenants/{TENANT_A}/elsewhere/fil_planted", _one(b"planted"))
    assert raised.value.code == "file.storage_refused"


async def test_a_revoked_issuer_in_the_credential_registry_kills_the_link() -> None:
    """The registry seam, which the suite's own harness does not use.

    `FakeFiles` asks whoever owns credentials whether the issuer is live. With a registry
    (`FakeIdentity` satisfies it), revoking there must kill the link; the fake's own rows are only
    the fallback for a harness that has none.
    """

    class Registry:
        def __init__(self) -> None:
            self.live = True

        def credential_is_live(self, ctx: TenantContext) -> bool:
            return self.live

    registry = Registry()
    clock = FakeClock()
    fake = FakeFiles(clock, credentials=registry)
    ctx = fake.context(TENANT_A, "session")
    run = fake.add_run(TENANT_A)
    stored = await fake.store_file(
        ctx, OwnerRef(kind="run", id=run), "planted.txt", "text/plain", _one(b"planted")
    )
    link = await fake.issue_download_link(ctx, stored.id)
    assert (await fake.redeem_file_link(link)).file_id == stored.id
    registry.live = False
    with pytest.raises(ApiError) as raised:
        await fake.redeem_file_link(link)
    assert raised.value.code == "file.link_invalid"


async def test_one_tenants_sweep_does_not_reconcile_another_tenants_keys(
    harness: FakeM18Harness,
) -> None:
    """Key reconciliation is per tenant, like the rows it reconciles against.

    Found by review of the orphan-key fix: the first version of that loop walked every key in the
    fake, so sweeping any tenant deleted every tenant's old orphan keys.
    """
    _, theirs = await harness.plant_orphan_object(TENANT_B, age=timedelta(days=2))
    _, mine = await harness.plant_orphan_object(TENANT_A, age=timedelta(days=2))
    await harness.sweep_tenant(TENANT_A)
    deleted = await harness.deleted_file_keys()
    assert mine in deleted and theirs not in deleted
    await harness.sweep_tenant(TENANT_B)
    assert theirs in await harness.deleted_file_keys()


async def test_a_redemption_that_only_describes_the_link_is_refused(
    harness: FakeM18Harness,
) -> None:
    """Holding the credential is what admits a step, not knowing what the row says.

    A struct whose link, file, tenant, method and expiry all match the row, but whose credential
    is not the one M1 minted, reaches nothing.
    """
    run = await harness.run(TENANT_A)
    stored = await harness.store(TENANT_A, OwnerRef(kind="run", id=run), b"planted")
    link = await harness.issue_download_link(stored.id, tenant=TENANT_A)
    real = (await harness.redeem(link)).credential
    forged = LinkRedemption(
        credential_id="crd_planted_not_the_minted_one",
        link_id=real.link_id,
        file_id=real.file_id,
        method=real.method,
        tenant_id=real.tenant_id,
        expires_at=real.expires_at,
        max_size=real.max_size,
    )
    with pytest.raises(ApiError) as raised:
        await harness.fake.download_through_link(forged, file_id=stored.id)
    assert raised.value.code == "file.link_invalid"
    served, _headers = await harness.fake.download_through_link(real, file_id=stored.id)
    assert served == b"planted"
