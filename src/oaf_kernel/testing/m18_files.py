# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""The M18 contract suite (contract section 7) and the driver every implementation supplies.

``M18FilesSuite`` holds the section 7 tests by their exact names. ``M18Harness`` is the driver: the
file, link, sweep, purge and installation-object steps those tests call, plus the probes that let a
test look at what was actually written — the object store's keys and raw bytes, the module's outbox,
its audit records and the ``M03.delete_file_key`` calls it made. The fake supplies one over
``FakeFiles`` and ``FakeObjectStore`` (``tests/contract/test_m18_fake.py``); ``oaf-api`` supplies one
over the real module, the local-disk adapter and the S3-compatible adapter (ADR 0006 rule 12).

``M18FilesInternalSuite`` holds the section 7 *Internal operations* names (oaf-kernel#181): what
``oaf-runner`` may do through ``FilesInternalV1`` under a run's credential. ``M18InternalHarness`` is
its driver; the fake supplies one over ``FakeFilesInternal`` (``tests/contract/test_m18_internal_fake.py``),
and ``oaf-api`` one over its internal listener, called as service ``runner``. It is a suite of its
own so that a harness written for ``M18FilesSuite`` needs no new step.

``M18IntakeFilesSuite`` (oaf-kernel#213) holds what ``oaf-triggers``' email-intake job may do through
``FilesInternalV1.store_file`` under the job credential bound to a firing; ``M18IntakeHarness`` is
its driver, supplied by the fake (``tests/contract/test_m18_intake_fake.py``) and by ``oaf-api``
over its internal listener, called as service ``triggers``.

``M18OrchestratorFilesSuite`` (oaf-kernel#221) holds what ``oaf-orchestrator`` may do through the
same three operations ``M18FilesInternalSuite`` covers for the runner: a step output list over the
run's ``item_reference_threshold_mb``, stored as a file of the run and read back by reference.
``M18OrchestratorFilesHarness`` is its driver, supplied by the fake
(``tests/contract/test_m18_orchestrator_fake.py``) and by ``oaf-api`` over its internal listener,
called as service ``orchestrator``. It is a suite of its own because the service identity is what
distinguishes it, and that is the one thing a fake cannot see.

``M18WriteKeySuite`` (OpenAgenticFramework#655) holds the names of one file per ``write_key``, as a
suite of its own so that a harness written for ``M18FilesSuite`` needs no new step.

A refused step raises ``ApiError`` with the contract's code; ``error_code`` turns that into a value
to compare. The ``REAL_ONLY`` tests below are the database-level ones — RLS policies, definer grants
and which credential kind a table admits — which no in-memory fake can answer; they are skipped
against a fake and run against the real module. Every planted value is a test value.
"""

# ruff: noqa: E501

import asyncio
import base64
import hashlib
import inspect
from collections.abc import Awaitable, Callable, Mapping, Sequence
from dataclasses import dataclass
from datetime import datetime, timedelta
from functools import partial
from typing import Any, Literal, Protocol
from uuid import UUID

import pytest
from pydantic import ValidationError

from oaf_kernel.context import CredentialKind, TenantContext
from oaf_kernel.contracts.m18_files import (
    DOWNLOAD_DISPOSITION,
    INTAKE_FILE_MAX_BYTES,
    LINK_MAX_LIFETIME,
    NOSNIFF,
    SEGMENT_BYTES,
    STORE_INTAKE_FILE_MAX_BODY_BYTES,
    WRITE_KEY_MAX,
    CreateRunFile,
    FileMeta,
    FilesInternalV1,
    GetFile,
    GetInstallationObjectForRun,
    GrantRunFiles,
    InstallationObjectChunk,
    InstallationObjectKind,
    IssueDownloadLink,
    Link,
    LinkMethod,
    OwnerRef,
    PurgeHealth,
    StoreIntakeFile,
    SweepReport,
)
from oaf_kernel.db import bind_credential
from oaf_kernel.errors import ApiError, load_messages
from oaf_kernel.testing.harness import (
    DEFERRED,
    REAL_ONLY,
    ContractHarness,
    ContractSuite,
    defer,
    register_suite,
)
from oaf_kernel.testing.m01_identity import DbRefused, error_code

TENANT_A = "ten_m18_planted_a"
TENANT_B = "ten_m18_planted_b"
PLANTED = b"planted file bytes for the m18 suite"
OTHER = b"planted bytes belonging to the other tenant"


@dataclass(frozen=True)
class Redemption:
    """What redeeming a link gave back, as any implementation can report it.

    ``error_code`` is set when the redemption was refused. On success the ``file_link`` credential
    reaches exactly one file and one method, and carries no tenant for the caller to read: ``tenant``
    is what the redeeming caller can see of it, which the contract says is nothing (fix I16, R27).
    """

    error_code: str | None = None
    file_id: str | None = None
    method: LinkMethod | None = None
    tenant: str | None = None
    credential: Any = None


@dataclass(frozen=True)
class Download:
    """A download as served: its bytes and the headers rule 6 requires."""

    data: bytes
    headers: Mapping[str, str]


@dataclass(frozen=True)
class Event:
    type: str
    payload: Mapping[str, Any]
    tenant_id: str | None  # installation-stream rows carry none


class M18Harness(ContractHarness, Protocol):
    """The steps ``M18FilesSuite`` drives.

    Steps marked *real only* serve only ``REAL_ONLY`` tests and are never called against a fake.
    """

    # --- seeding --------------------------------------------------------------------------------
    def now(self) -> datetime: ...
    async def run(self, tenant: str, *, started_by: str = "usr_planted") -> str: ...
    async def pin_packages(
        self, run_id: str, digests: Sequence[str]
    ) -> None: ...  # M09.get_run_pins

    # --- files (section 2) ----------------------------------------------------------------------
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
    ) -> FileMeta: ...
    async def create(
        self, tenant: str, owner: OwnerRef, *, max_size: int, name: str = "planted.txt"
    ) -> tuple[FileMeta, Link]: ...
    async def get(self, file_id: str, *, tenant: str) -> FileMeta: ...
    async def read(self, file_id: str, *, tenant: str) -> bytes: ...
    async def pin(self, file_id: str, *, tenant: str) -> FileMeta: ...
    async def unpin(self, file_id: str, *, tenant: str) -> FileMeta: ...
    async def delete(self, file_id: str, *, tenant: str) -> None: ...
    async def set_owner_expiry(
        self, tenant: str, owner: OwnerRef, expires_at: datetime | None
    ) -> int: ...

    # --- links ----------------------------------------------------------------------------------
    async def issue_download_link(self, file_id: str, *, tenant: str) -> Link: ...
    async def issue_upload_link(self, file_id: str, *, tenant: str) -> Link: ...
    async def redeem(self, link: Link, *, secret: str | None = None) -> Redemption: ...
    async def redeem_tampered(self, link: Link) -> Redemption: ...  # the URL's signature altered
    async def serve(self, redeemed: Redemption, file_id: str) -> bytes: ...
    def serve_awaitable(self, redeemed: Redemption, file_id: str) -> Any: ...
    def complete_upload(self, redeemed: Redemption, file_id: str, data: bytes) -> Any: ...
    async def download(self, link: Link) -> Download: ...
    async def upload(self, link: Link, data: bytes) -> FileMeta: ...
    async def upload_in_three_transactions(
        self, link: Link, data: bytes, *, redeem_as: Redemption | None = None
    ) -> FileMeta: ...
    async def revoke_issuing_credential(self, link: Link) -> None: ...
    def api_origin(self) -> str: ...  # where every link points: M18, never a bucket
    def link_id(self, link: Link) -> str: ...
    def link_secret(self, link: Link) -> str: ...
    async def issuing_credential_id(self, link: Link) -> str: ...
    async def credential_id_in_scope(self, tenant: str) -> str: ...

    # --- sweep, retention and purge ---------------------------------------------------------------
    async def sweep_tenant(self, tenant: str, *, kind: str = "job") -> SweepReport: ...
    async def purge_grace(self) -> timedelta: ...
    async def tombstone_tenant(self, tenant: str) -> None: ...  # M2's deletion transaction
    async def tenant_row_exists(self, tenant: str) -> bool: ...
    async def purge_deleted_tenants(self) -> int: ...
    async def fail_next_purge(self, error: str) -> None: ...
    async def purge_health(self) -> PurgeHealth: ...
    async def is_tenant_id_tombstoned(self, tenant: str) -> bool: ...

    # --- installation scope -----------------------------------------------------------------------
    async def put_installation_object(
        self, kind: InstallationObjectKind, identity_digest: str, data: bytes
    ) -> None: ...
    async def installation_object_for_run(
        self, run_id: str, kind: InstallationObjectKind, identity_digest: str, *, tenant: str
    ) -> bytes: ...

    # --- maintenance ------------------------------------------------------------------------------
    async def backup_objects(self, destination: str) -> int: ...
    async def restore_objects(self, source: str) -> int: ...
    async def lose_every_object(self) -> None: ...  # a fresh install: Postgres restored, bytes not

    # --- probes -----------------------------------------------------------------------------------
    async def object_keys(self) -> Sequence[str]: ...
    async def raw_object(self, key: str) -> bytes: ...
    async def write_raw_object(self, key: str, data: bytes, *, resolved_tenant: str) -> None: ...
    async def plant_orphan_object(self, tenant: str, *, age: timedelta) -> tuple[str, str]: ...
    async def deleted_file_keys(self) -> Sequence[str]: ...
    async def events(self) -> Sequence[Event]: ...
    async def audit(self) -> Sequence[Mapping[str, Any]]: ...
    def operations(self) -> Mapping[str, Sequence[str]]: ...  # operation name -> parameter names

    # --- real only --------------------------------------------------------------------------------
    async def db(
        self, role: str, statement: str, params: Mapping[str, Any] | None = None
    ) -> Any: ...
    async def grants(self, role: str) -> Sequence[tuple[str, str]]: ...  # (table, privilege)
    async def as_credential(
        self, credential: Any, statement: str, params: Mapping[str, Any] | None = None
    ) -> Any: ...


SUITE = "M18FilesSuite"

# Database-level names: RLS policies, definer grants and which credential kind a table admits.
# None of them can be answered by an in-memory fake, so they are skipped there and run against the
# real module (ADR 0006 rule 12; the issue's REAL_ONLY list).
REAL_ONLY[SUITE] = frozenset(
    {
        "test_redeem_definer_has_no_grant_outside_m18_files",
        "test_file_link_credential_refused_by_rls_on_every_other_table_and_row",
        "test_link_lookup_role_has_select_on_file_links_only",
        "test_file_link_admitted_only_for_its_file_row_and_its_outbox_rows",
        "test_put_file_link_writes_only_its_file_row_and_its_outbox_rows_and_no_audit_directly",
        "test_job_credential_refused_by_tables_that_do_not_admit_it",
        "test_job_credential_admitted_only_on_listed_tables",
        "test_tenant_credential_cannot_write_installation_scope",
    }
)

defer(
    {
        # M11's email intake is phase 4, so the job that stores an attachment for its trigger is
        # written then.
        "test_intake_job_credential_may_store_attachment_for_its_trigger": 4,
        # M18 section 7 cites M1's definer test by name and M01 section 7 names it too, so the
        # suite that writes it is M01's, in its phase 2 task (oaf-kernel#23, #135). This suite
        # never writes it; the entry records that, which it previously borrowed from M01's.
        "test_file_link_mint_refuses_issuer_of_another_tenant": 2,
    },
    __name__,
)

# Contract M18 section 5, copied as a committed expectation: (code, status, en, es).
SECTION_5: tuple[tuple[str, int, str, str], ...] = (
    ("file.not_found", 404, "File not found.", "No se encontró el archivo."),
    (
        "file.owner_not_found",
        404,
        "The run, agent or workflow this file belongs to was not found.",
        "No se encontró la ejecución, el agente o el flujo al que pertenece este archivo.",
    ),
    (
        "file.owner_kind_invalid",
        400,
        "Files cannot belong to that kind of object.",
        "Los archivos no pueden pertenecer a ese tipo de objeto.",
    ),
    (
        "file.too_large",
        413,
        "The file is larger than allowed.",
        "El archivo es más grande de lo permitido.",
    ),
    (
        "file.size_mismatch",
        400,
        "The uploaded size does not match the declared size.",
        "El tamaño subido no coincide con el declarado.",
    ),
    (
        "file.link_invalid",
        403,
        "This file link is not valid.",
        "Este enlace de archivo no es válido.",
    ),
    (
        "file.not_uploaded",
        409,
        "This file has not finished uploading.",
        "Este archivo no terminó de subirse.",
    ),
    (
        "file.already_uploaded",
        409,
        "This file has already been uploaded.",
        "Este archivo ya se subió.",
    ),
    (
        "file.range_invalid",
        416,
        "The requested byte range is not valid.",
        "El rango de bytes pedido no es válido.",
    ),
    (
        "file.integrity_failed",
        500,
        "The file could not be read intact.",
        "No se pudo leer el archivo íntegro.",
    ),
    (
        "file.storage_unavailable",
        503,
        "File storage is not available right now.",
        "El almacenamiento de archivos no está disponible en este momento.",
    ),
    (
        "file.storage_refused",
        500,
        "File storage refused the request.",
        "El almacenamiento de archivos rechazó la solicitud.",
    ),
    (
        "installation_object.not_found",
        404,
        "Package archive not found.",
        "No se encontró el archivo del paquete.",
    ),
    (
        "installation_object.not_pinned",
        403,
        "This run does not use that package.",
        "Esta ejecución no usa ese paquete.",
    ),
)


def run_owner(run_id: str) -> OwnerRef:
    return OwnerRef(kind="run", id=run_id)


@register_suite
class M18FilesSuite(ContractSuite):
    """Contract M18 section 7, phase 2 names. ``harness`` is an ``M18Harness``."""

    # --- the metadata row is the gate (ADR 0006 rule 1) -------------------------------------------

    async def test_link_for_another_tenants_file_refused(self, harness: M18Harness) -> None:
        run_b = await harness.run(TENANT_B)
        f = await harness.store(TENANT_B, run_owner(run_b), b"b-secret")
        assert await error_code(harness.issue_download_link(f.id, tenant=TENANT_A)) == (
            "file.not_found"
        )

    async def test_wrong_file_id_not_found_before_storage_call(self, harness: M18Harness) -> None:
        before = list(await harness.object_keys())
        assert (
            await error_code(harness.read("fil_" + "0" * 32, tenant=TENANT_A)) == "file.not_found"
        )
        assert await error_code(harness.get("fil_" + "0" * 32, tenant=TENANT_A)) == "file.not_found"
        assert list(await harness.object_keys()) == before

    async def test_no_operation_takes_object_key_from_caller(self, harness: M18Harness) -> None:
        for operation, parameters in harness.operations().items():
            offending = [p for p in parameters if p in {"key", "object_key", "path", "prefix"}]
            assert not offending, f"{operation} takes {offending} from its caller"

    # --- encryption (ADR 0006 rule 2) -------------------------------------------------------------

    async def test_object_encrypted_with_per_file_key(self, harness: M18Harness) -> None:
        run_a = await harness.run(TENANT_A)
        one = await harness.store(TENANT_A, run_owner(run_a), PLANTED)
        two = await harness.store(TENANT_A, run_owner(run_a), PLANTED)
        keys = await harness.object_keys()
        stored_one = await harness.raw_object(next(k for k in keys if k.endswith(one.id)))
        stored_two = await harness.raw_object(next(k for k in keys if k.endswith(two.id)))
        assert PLANTED not in stored_one  # at rest it is not the plaintext
        # The same bytes under two per-file keys give two different ciphertexts.
        assert stored_one != stored_two
        assert await harness.read(one.id, tenant=TENANT_A) == PLANTED

    async def test_segment_moved_reordered_or_truncated_fails_to_decrypt(
        self, harness: M18Harness
    ) -> None:
        run_a = await harness.run(TENANT_A)
        data = b"".join(bytes([i % 251]) * SEGMENT_BYTES for i in range(3))
        f = await harness.store(TENANT_A, run_owner(run_a), data)
        key = next(k for k in await harness.object_keys() if k.endswith(f.id))
        whole = await harness.raw_object(key)
        sealed = len(whole) // 3  # three equal sealed segments

        async def refuses(mutated: bytes) -> None:
            # The control first: intact, the file reads back. Without it this test would pass
            # against an implementation whose reads fail for any reason at all.
            await harness.write_raw_object(key, whole, resolved_tenant=TENANT_A)
            assert await harness.read(f.id, tenant=TENANT_A) == data
            await harness.write_raw_object(key, mutated, resolved_tenant=TENANT_A)
            assert await error_code(harness.read(f.id, tenant=TENANT_A)) == "file.integrity_failed"

        await refuses(whole[sealed : sealed * 2] + whole[:sealed] + whole[sealed * 2 :])  # moved
        await refuses(
            whole[sealed * 2 :] + whole[sealed : sealed * 2] + whole[:sealed]
        )  # reordered
        await refuses(whole[: sealed * 2])  # truncated

    async def test_other_tenants_ciphertext_does_not_decrypt(self, harness: M18Harness) -> None:
        run_a = await harness.run(TENANT_A)
        run_b = await harness.run(TENANT_B)
        mine = await harness.store(TENANT_A, run_owner(run_a), PLANTED)
        theirs = await harness.store(TENANT_B, run_owner(run_b), OTHER)
        keys = await harness.object_keys()
        my_key = next(k for k in keys if k.endswith(mine.id))
        their_bytes = await harness.raw_object(next(k for k in keys if k.endswith(theirs.id)))
        await harness.write_raw_object(my_key, their_bytes, resolved_tenant=TENANT_A)
        assert await error_code(harness.read(mine.id, tenant=TENANT_A)) == "file.integrity_failed"

    # --- links (ADR 0006 rule 6; R27; T9) ---------------------------------------------------------

    async def test_link_expires_at_its_time(self, harness: M18Harness) -> None:
        run_a = await harness.run(TENANT_A)
        f = await harness.store(TENANT_A, run_owner(run_a), PLANTED)
        link = await harness.issue_download_link(f.id, tenant=TENANT_A)
        await harness.advance(timedelta(minutes=14))
        assert (await harness.redeem(link)).error_code is None
        await harness.advance(timedelta(minutes=1, seconds=1))
        assert (await harness.redeem(link)).error_code == "file.link_invalid"

    async def test_link_lifetime_capped_at_15_minutes(self, harness: M18Harness) -> None:
        run_a = await harness.run(TENANT_A)
        f = await harness.store(TENANT_A, run_owner(run_a), PLANTED)
        link = await harness.issue_download_link(f.id, tenant=TENANT_A)
        assert link.expires_at - harness.now() <= LINK_MAX_LIFETIME

    async def test_link_bound_to_file_method_and_tenant(self, harness: M18Harness) -> None:
        run_a = await harness.run(TENANT_A)
        one = await harness.store(TENANT_A, run_owner(run_a), PLANTED)
        two = await harness.store(TENANT_A, run_owner(run_a), b"second file")
        link = await harness.issue_download_link(one.id, tenant=TENANT_A)
        redeemed = await harness.redeem(link)
        assert redeemed.error_code is None
        assert redeemed.file_id == one.id and redeemed.method == "GET"
        # Bound to the file: the credential this `GET` link gives reaches `one` and nothing else.
        assert await harness.serve(redeemed, one.id) == PLANTED
        assert await error_code(harness.serve_awaitable(redeemed, two.id)) == "file.link_invalid"
        # Bound to the method: a `GET` link cannot be used to write.
        assert (
            await error_code(harness.complete_upload(redeemed, one.id, PLANTED))
            == "file.link_invalid"
        )
        # Bound to the tenant: the row belongs to A, so B cannot issue against it at all.
        assert await error_code(harness.issue_download_link(one.id, tenant=TENANT_B)) == (
            "file.not_found"
        )

    async def test_link_id_is_random_uuid(self, harness: M18Harness) -> None:
        run_a = await harness.run(TENANT_A)
        seen = set()
        for _ in range(5):
            f = await harness.store(TENANT_A, run_owner(run_a), PLANTED)
            link = await harness.issue_download_link(f.id, tenant=TENANT_A)
            raw = harness.link_id(link).partition("_")[2] or harness.link_id(link)
            parsed = UUID(hex=raw)
            assert parsed.version == 4  # random, not time-sortable: unguessable (fix round 5)
            seen.add(parsed)
        assert len(seen) == 5

    async def test_link_redemption_needs_the_link_secret_inside_the_definer(
        self, harness: M18Harness
    ) -> None:
        run_a = await harness.run(TENANT_A)
        f = await harness.store(TENANT_A, run_owner(run_a), PLANTED)
        link = await harness.issue_download_link(f.id, tenant=TENANT_A)
        assert (await harness.redeem(link, secret="")).error_code == "file.link_invalid"
        assert (await harness.redeem(link, secret="planted-wrong-secret")).error_code == (
            "file.link_invalid"
        )
        # Whatever the caller checked first: an altered URL is refused by the row's own signature
        # even when the secret presented with it is the right one.
        assert (await harness.redeem_tampered(link)).error_code == "file.link_invalid"
        assert (await harness.redeem(link)).error_code is None

    async def test_link_redemption_grants_one_file_and_method_and_returns_no_tenant(
        self, harness: M18Harness
    ) -> None:
        run_a = await harness.run(TENANT_A)
        f = await harness.store(TENANT_A, run_owner(run_a), PLANTED)
        other = await harness.store(TENANT_A, run_owner(run_a), b"not this one")
        link = await harness.issue_download_link(f.id, tenant=TENANT_A)
        redeemed = await harness.redeem(link)
        assert redeemed.error_code is None
        assert redeemed.file_id == f.id and redeemed.method == "GET"
        assert redeemed.tenant is None  # the caller learns no tenant from a redemption
        assert redeemed.file_id != other.id

    async def test_link_dies_when_issuing_credential_is_revoked(self, harness: M18Harness) -> None:
        run_a = await harness.run(TENANT_A)
        f = await harness.store(TENANT_A, run_owner(run_a), PLANTED)
        link = await harness.issue_download_link(f.id, tenant=TENANT_A)
        assert (await harness.redeem(link)).error_code is None
        await harness.revoke_issuing_credential(link)
        assert (await harness.redeem(link)).error_code == "file.link_invalid"

    async def test_issuing_credential_id_comes_from_the_credential_in_scope(
        self, harness: M18Harness
    ) -> None:
        run_a = await harness.run(TENANT_A)
        f = await harness.store(TENANT_A, run_owner(run_a), PLANTED)
        link = await harness.issue_download_link(f.id, tenant=TENANT_A)
        assert await harness.issuing_credential_id(link) == (
            await harness.credential_id_in_scope(TENANT_A)
        )

    async def test_download_is_attachment_with_nosniff(self, harness: M18Harness) -> None:
        run_a = await harness.run(TENANT_A)
        f = await harness.store(TENANT_A, run_owner(run_a), PLANTED)
        link = await harness.issue_download_link(f.id, tenant=TENANT_A)
        served = await harness.download(link)
        assert served.data == PLANTED
        assert served.headers["Content-Disposition"].startswith(DOWNLOAD_DISPOSITION)
        assert served.headers["X-Content-Type-Options"] == NOSNIFF

    async def test_no_presigned_bucket_url_is_ever_issued(self, harness: M18Harness) -> None:
        run_a = await harness.run(TENANT_A)
        f = await harness.store(TENANT_A, run_owner(run_a), PLANTED)
        download = await harness.issue_download_link(f.id, tenant=TENANT_A)
        pending, upload = await harness.create(TENANT_A, run_owner(run_a), max_size=len(PLANTED))
        assert pending.state == "pending"
        for link in (download, upload):
            lowered = link.url.lower()
            # Every byte passes through M18 (A1), so a link points at M18 and never at a bucket.
            assert link.url.startswith(harness.api_origin())
            for mark in ("x-amz-", "x-goog-", "googleaccessid", "awsaccesskeyid"):
                assert mark not in lowered
            for host in ("amazonaws.com", "digitaloceanspaces.com", "storage.googleapis.com"):
                assert host not in lowered

    async def test_upload_link_enforces_max_size(self, harness: M18Harness) -> None:
        run_a = await harness.run(TENANT_A)
        _, link = await harness.create(TENANT_A, run_owner(run_a), max_size=len(PLANTED))
        assert await error_code(harness.upload(link, PLANTED + b"over the declared maximum")) == (
            "file.too_large"
        )

    async def test_upload_of_wrong_size_refused_with_size_mismatch(
        self, harness: M18Harness
    ) -> None:
        run_a = await harness.run(TENANT_A)
        _, link = await harness.create(TENANT_A, run_owner(run_a), max_size=len(PLANTED))
        assert await error_code(harness.upload(link, PLANTED[:-1])) == "file.size_mismatch"

    async def test_upload_link_stores_file_emits_stored_event_and_audits(
        self, harness: M18Harness
    ) -> None:
        run_a = await harness.run(TENANT_A)
        pending, link = await harness.create(TENANT_A, run_owner(run_a), max_size=len(PLANTED))
        stored = await harness.upload(link, PLANTED)
        assert stored.state == "stored" and stored.size == len(PLANTED)
        assert await harness.read(pending.id, tenant=TENANT_A) == PLANTED
        events = [e for e in await harness.events() if e.type == "file.file.stored"]
        assert [e.payload["file_id"] for e in events] == [pending.id]
        assert events[0].payload["size"] == len(PLANTED)
        assert "key" not in events[0].payload and "url" not in events[0].payload
        assert any(record.get("file_id") == pending.id for record in await harness.audit())

    async def test_put_link_redeemed_once(self, harness: M18Harness) -> None:
        run_a = await harness.run(TENANT_A)
        _, link = await harness.create(TENANT_A, run_owner(run_a), max_size=len(PLANTED))
        first = await harness.redeem(link)
        assert first.error_code is None and first.method == "PUT"
        assert (await harness.redeem(link)).error_code == "file.link_invalid"

    async def test_complete_link_upload_accepts_only_the_links_own_credential_across_transactions(
        self, harness: M18Harness
    ) -> None:
        run_a = await harness.run(TENANT_A)
        _, mine = await harness.create(TENANT_A, run_owner(run_a), max_size=len(PLANTED))
        _, other = await harness.create(TENANT_A, run_owner(run_a), max_size=len(PLANTED))
        # Redeem, upload and complete in three separate transactions: the live link credential works.
        stored = await harness.upload_in_three_transactions(mine, PLANTED)
        assert stored.state == "stored"
        # Another link's credential cannot complete this one's upload.
        borrowed = await harness.redeem(other)
        _, third = await harness.create(TENANT_A, run_owner(run_a), max_size=len(PLANTED))
        assert (
            await error_code(
                harness.upload_in_three_transactions(third, PLANTED, redeem_as=borrowed)
            )
            == "file.link_invalid"
        )

    # --- owners and permissions -------------------------------------------------------------------

    async def test_run_credential_files_only_for_own_run(self, harness: M18Harness) -> None:
        mine = await harness.run(TENANT_A)
        other = await harness.run(TENANT_A)
        stored = await harness.store(TENANT_A, run_owner(mine), PLANTED, kind="run", run_id=mine)
        assert stored.owner.id == mine
        assert (
            await error_code(
                harness.store(TENANT_A, run_owner(other), PLANTED, kind="run", run_id=mine)
            )
            == "file.owner_not_found"
        )

    async def test_run_file_visible_only_to_who_may_see_the_run(self, harness: M18Harness) -> None:
        run_a = await harness.run(TENANT_A, started_by="usr_planted_starter")
        f = await harness.store(TENANT_A, run_owner(run_a), PLANTED)
        # Another tenant cannot see the run, so the file it owns is not found here either.
        assert await error_code(harness.get(f.id, tenant=TENANT_B)) == "file.not_found"
        assert (await harness.get(f.id, tenant=TENANT_A)).id == f.id

    async def test_owner_kinds_for_templates_exports_and_packages_are_accepted(
        self, harness: M18Harness
    ) -> None:
        for kind in ("template", "tenant_export", "extension_package", "openapi_import"):
            owner = OwnerRef(kind=kind, id=f"{kind}_planted")
            stored = await harness.store(TENANT_A, owner, PLANTED)
            assert stored.owner.kind == kind

    async def test_unknown_owner_kind_refused_with_owner_kind_invalid(
        self, harness: M18Harness
    ) -> None:
        owner = OwnerRef.model_construct(kind="chat_message", id="planted")  # type: ignore[arg-type]
        assert await error_code(harness.store(TENANT_A, owner, PLANTED)) == (
            "file.owner_kind_invalid"
        )

    # --- delete, retention and the sweep (ADR 0006 rules 3, 4, 5, 9) ------------------------------

    async def test_delete_tombstones_and_bytes_survive_grace(self, harness: M18Harness) -> None:
        run_a = await harness.run(TENANT_A)
        f = await harness.store(TENANT_A, run_owner(run_a), PLANTED)
        key = next(k for k in await harness.object_keys() if k.endswith(f.id))
        await harness.delete(f.id, tenant=TENANT_A)
        assert (await harness.get(f.id, tenant=TENANT_A)).state == "tombstoned"
        grace = await harness.purge_grace()
        await harness.advance(grace - timedelta(seconds=1))
        await harness.sweep_tenant(TENANT_A)
        assert key in await harness.object_keys()  # inside the grace the bytes are still there
        assert f.id not in await harness.deleted_file_keys()

    async def test_sweep_deletes_bytes_and_key_after_grace(self, harness: M18Harness) -> None:
        run_a = await harness.run(TENANT_A)
        f = await harness.store(TENANT_A, run_owner(run_a), PLANTED)
        key = next(k for k in await harness.object_keys() if k.endswith(f.id))
        await harness.delete(f.id, tenant=TENANT_A)
        await harness.advance(await harness.purge_grace() + timedelta(seconds=1))
        report = await harness.sweep_tenant(TENANT_A)
        assert key not in await harness.object_keys()
        assert f.id in await harness.deleted_file_keys()
        assert report.objects_deleted >= 1 and report.keys_deleted >= 1
        assert [
            e.payload["file_id"] for e in await harness.events() if e.type == "file.file.purged"
        ] == [f.id]

    async def test_sweep_keeps_key_or_object_with_row_or_tombstone(
        self, harness: M18Harness
    ) -> None:
        run_a = await harness.run(TENANT_A)
        live = await harness.store(TENANT_A, run_owner(run_a), PLANTED)
        tombstoned = await harness.store(TENANT_A, run_owner(run_a), b"to be deleted")
        await harness.delete(tombstoned.id, tenant=TENANT_A)
        keys = await harness.object_keys()
        live_key = next(k for k in keys if k.endswith(live.id))
        tombstoned_key = next(k for k in keys if k.endswith(tombstoned.id))
        await harness.advance(timedelta(days=400))  # far past any grace
        await harness.sweep_tenant(TENANT_A)
        # The live row keeps its object; the tombstone's bytes go, but only because of the tombstone.
        assert live_key in await harness.object_keys()
        assert tombstoned_key not in await harness.object_keys()
        assert live.id not in await harness.deleted_file_keys()

    async def test_sweep_removes_orphan_key_and_object(self, harness: M18Harness) -> None:
        orphan, orphan_file_id = await harness.plant_orphan_object(TENANT_A, age=timedelta(days=2))
        run_a = await harness.run(TENANT_A)
        kept = await harness.store(TENANT_A, run_owner(run_a), PLANTED)
        report = await harness.sweep_tenant(TENANT_A)
        # Both halves: the bytes in storage, and the data key M3 holds for a row that is gone.
        assert orphan not in await harness.object_keys()
        assert orphan_file_id in await harness.deleted_file_keys()
        assert report.orphans_removed >= 2
        assert next(k for k in await harness.object_keys() if k.endswith(kept.id))
        # The file that does have a row keeps both of its halves.
        assert kept.id not in await harness.deleted_file_keys()

    async def test_retention_deletes_unpinned_files_with_run(self, harness: M18Harness) -> None:
        run_a = await harness.run(TENANT_A)
        f = await harness.store(TENANT_A, run_owner(run_a), PLANTED)
        touched = await harness.set_owner_expiry(
            TENANT_A, run_owner(run_a), harness.now() + timedelta(days=30)
        )
        assert touched == 1
        await harness.advance(timedelta(days=30, seconds=1))
        report = await harness.sweep_tenant(TENANT_A)
        assert report.tombstoned >= 1
        assert (await harness.get(f.id, tenant=TENANT_A)).state == "tombstoned"
        reasons = [
            e.payload["reason"] for e in await harness.events() if e.type == "file.file.deleted"
        ]
        assert reasons == ["retention"]

    async def test_pinned_file_survives_retention(self, harness: M18Harness) -> None:
        run_a = await harness.run(TENANT_A)
        f = await harness.store(TENANT_A, run_owner(run_a), PLANTED)
        pinned = await harness.pin(f.id, tenant=TENANT_A)
        assert pinned.pinned is True
        await harness.set_owner_expiry(
            TENANT_A, run_owner(run_a), harness.now() + timedelta(days=30)
        )
        await harness.advance(timedelta(days=30, seconds=1))
        await harness.sweep_tenant(TENANT_A)
        assert (await harness.get(f.id, tenant=TENANT_A)).state == "stored"
        # Unpinned again, it follows the owner's retention: the next sweep tombstones it.
        await harness.unpin(f.id, tenant=TENANT_A)
        await harness.set_owner_expiry(
            TENANT_A, run_owner(run_a), harness.now() - timedelta(days=1)
        )
        await harness.sweep_tenant(TENANT_A)
        assert (await harness.get(f.id, tenant=TENANT_A)).state == "tombstoned"

    async def test_sweep_runs_under_job_credential_only(self, harness: M18Harness) -> None:
        for kind in ("session", "api_key", "run"):
            assert await error_code(harness.sweep_tenant(TENANT_A, kind=kind)) == "auth.forbidden"
        assert isinstance(await harness.sweep_tenant(TENANT_A, kind="job"), SweepReport)

    # --- tenant purge (ADR 0006 rule 10) ----------------------------------------------------------

    async def test_tenant_purge_only_after_grace_and_without_tenant_row(
        self, harness: M18Harness
    ) -> None:
        run_b = await harness.run(TENANT_B)
        await harness.store(TENANT_B, run_owner(run_b), OTHER)
        await harness.tombstone_tenant(TENANT_B)
        assert not await harness.tenant_row_exists(TENANT_B)
        assert await harness.purge_deleted_tenants() == 0  # inside the grace, nothing is claimed
        assert any(k.startswith(f"tenants/{TENANT_B}/") for k in await harness.object_keys())
        await harness.advance(await harness.purge_grace() + timedelta(seconds=1))
        assert await harness.purge_deleted_tenants() == 1
        assert not any(k.startswith(f"tenants/{TENANT_B}/") for k in await harness.object_keys())
        assert [e.type for e in await harness.events() if e.type == "file.tenant.purged"] == [
            "file.tenant.purged"
        ]

    async def test_tenant_purge_never_touches_installation_prefix(
        self, harness: M18Harness
    ) -> None:
        await harness.put_installation_object("extension_archive", "sha256:planted", b"archive")
        run_b = await harness.run(TENANT_B)
        await harness.store(TENANT_B, run_owner(run_b), OTHER)
        await harness.tombstone_tenant(TENANT_B)
        await harness.advance(await harness.purge_grace() + timedelta(seconds=1))
        await harness.purge_deleted_tenants()
        assert any(k.startswith("installation/") for k in await harness.object_keys())

    async def test_failed_purge_records_error_and_alerts_after_grace_plus_one_day(
        self, harness: M18Harness
    ) -> None:
        run_b = await harness.run(TENANT_B)
        await harness.store(TENANT_B, run_owner(run_b), OTHER)
        await harness.tombstone_tenant(TENANT_B)
        await harness.advance(await harness.purge_grace() + timedelta(seconds=1))
        await harness.fail_next_purge("planted storage failure")
        assert await harness.purge_deleted_tenants() == 0
        health = await harness.purge_health()
        assert health.failed_attempts >= 1 and health.stalled == 0
        await harness.advance(timedelta(days=1, seconds=1))
        assert (await harness.purge_health()).stalled >= 1

    async def test_stalled_purge_emits_installation_event(self, harness: M18Harness) -> None:
        run_b = await harness.run(TENANT_B)
        await harness.store(TENANT_B, run_owner(run_b), OTHER)
        await harness.tombstone_tenant(TENANT_B)
        await harness.advance(await harness.purge_grace() + timedelta(seconds=1))
        await harness.fail_next_purge("planted storage failure")
        await harness.purge_deleted_tenants()
        await harness.advance(timedelta(days=1, seconds=1))
        await harness.purge_health()
        stalled = [e for e in await harness.events() if e.type == "file.tenant_purge.stalled"]
        assert stalled, "a stalled purge raises the platform-health alert as an installation event"
        assert stalled[-1].tenant_id is None  # installation stream: it carries no tenant
        assert stalled[-1].payload["attempts"] >= 1

    async def test_purge_health_has_no_tenant_data(self, harness: M18Harness) -> None:
        run_b = await harness.run(TENANT_B)
        await harness.store(TENANT_B, run_owner(run_b), OTHER)
        await harness.tombstone_tenant(TENANT_B)
        health = await harness.purge_health()
        body = health.model_dump(mode="json")
        assert set(body) == {"stalled", "failed_attempts"}
        assert all(isinstance(value, int) for value in body.values())
        assert TENANT_B not in repr(body)

    async def test_tombstoned_tenant_id_refused_at_creation(self, harness: M18Harness) -> None:
        assert await harness.is_tenant_id_tombstoned(TENANT_B) is False
        await harness.tombstone_tenant(TENANT_B)
        assert await harness.is_tenant_id_tombstoned(TENANT_B) is True
        assert await harness.is_tenant_id_tombstoned(TENANT_A) is False

    # --- installation scope (ADR 0006 rule 8) -----------------------------------------------------

    async def test_installation_object_served_only_to_pinning_run(
        self, harness: M18Harness
    ) -> None:
        digest = "sha256:planted-extension"
        await harness.put_installation_object("extension_archive", digest, b"archive bytes")
        pinning = await harness.run(TENANT_A)
        await harness.pin_packages(pinning, [digest])
        plain = await harness.run(TENANT_A)
        served = await harness.installation_object_for_run(
            pinning, "extension_archive", digest, tenant=TENANT_A
        )
        assert served == b"archive bytes"
        assert (
            await error_code(
                harness.installation_object_for_run(
                    plain, "extension_archive", digest, tenant=TENANT_A
                )
            )
            == "installation_object.not_pinned"
        )
        assert (
            await error_code(
                harness.installation_object_for_run(
                    pinning, "extension_archive", "sha256:planted-absent", tenant=TENANT_A
                )
            )
            == "installation_object.not_found"
        )

    # --- maintenance and the restore drill (6.15) -------------------------------------------------

    async def test_backup_objects_then_restore_objects_round_trip(
        self, harness: M18Harness
    ) -> None:
        run_a = await harness.run(TENANT_A)
        f = await harness.store(TENANT_A, run_owner(run_a), PLANTED)
        copied = await harness.backup_objects("planted://backup")
        assert copied >= 1
        before = sorted(await harness.object_keys())
        await harness.lose_every_object()
        assert not await harness.object_keys()
        restored = await harness.restore_objects("planted://backup")
        assert restored == copied
        assert sorted(await harness.object_keys()) == before
        assert await harness.read(f.id, tenant=TENANT_A) == PLANTED

    async def test_restore_drill_every_file_restores_and_decrypts(
        self, harness: M18Harness
    ) -> None:
        run_a = await harness.run(TENANT_A)
        run_b = await harness.run(TENANT_B)
        planted = {
            (await harness.store(TENANT_A, run_owner(run_a), PLANTED)).id: (TENANT_A, PLANTED),
            (await harness.store(TENANT_A, run_owner(run_a), PLANTED * 3)).id: (
                TENANT_A,
                PLANTED * 3,
            ),
            (await harness.store(TENANT_B, run_owner(run_b), OTHER)).id: (TENANT_B, OTHER),
        }
        await harness.backup_objects("planted://drill")
        await harness.lose_every_object()
        await harness.restore_objects("planted://drill")
        for file_id, (tenant, data) in planted.items():
            assert await harness.read(file_id, tenant=tenant) == data

    # --- the adapter's wall (ADR 0006 rule 4) -----------------------------------------------------

    async def test_adapter_refuses_when_tenants_disagree(self, harness: M18Harness) -> None:
        run_a = await harness.run(TENANT_A)
        f = await harness.store(TENANT_A, run_owner(run_a), PLANTED)
        key = next(k for k in await harness.object_keys() if k.endswith(f.id))
        # The key is this tenant's; the adapter's own resolved tenant is not.
        assert (
            await error_code(harness.write_raw_object(key, b"planted", resolved_tenant=TENANT_B))
            == "file.storage_refused"
        )

    async def test_adapter_refuses_key_outside_tenant_prefix(self, harness: M18Harness) -> None:
        for key in (
            f"tenants/{TENANT_B}/fil_planted",
            "installation/extension_archive/sha256:planted",
            "fil_planted",
        ):
            assert (
                await error_code(
                    harness.write_raw_object(key, b"planted", resolved_tenant=TENANT_A)
                )
                == "file.storage_refused"
            )

    async def test_local_disk_refuses_dotdot_and_symlinks(self, harness: M18Harness) -> None:
        for key in (
            f"tenants/{TENANT_A}/../{TENANT_B}/fil_planted",
            f"tenants/{TENANT_A}/..",
            f"tenants/{TENANT_A}/%2e%2e/fil_planted",
            f"tenants/{TENANT_A}/symlink-to-elsewhere",
        ):
            assert (
                await error_code(
                    harness.write_raw_object(key, b"planted", resolved_tenant=TENANT_A)
                )
                == "file.storage_refused"
            ), key

    # --- the database-level names (REAL_ONLY) -----------------------------------------------------

    async def test_job_credential_refused_by_tables_that_do_not_admit_it(
        self, harness: M18Harness
    ) -> None:
        # A job never issues a link, so `file_links` does not admit the job credential (A2, R6).
        with pytest.raises(DbRefused):
            await harness.db("job", "select id from m18_files.file_links", None)

    async def test_job_credential_admitted_only_on_listed_tables(self, harness: M18Harness) -> None:
        for table in ("files", "outbox"):  # the two tables C5 lists for M18's jobs
            await harness.db("job", f"select count(*) from m18_files.{table}", None)
        with pytest.raises(DbRefused):
            await harness.db("job", "select id from m18_files.tenant_tombstones", None)

    async def test_tenant_credential_cannot_write_installation_scope(
        self, harness: M18Harness
    ) -> None:
        # The refusal must be a missing privilege. The insert names only the contract's columns, so
        # a table with more NOT NULL columns would refuse it by a constraint whatever the grants
        # are; the privilege is checked before any constraint, so a login holding INSERT fails
        # here. The update and delete match no row: with the privilege they would succeed.
        for kind in ("session", "api_key", "run", "job"):
            for statement in (
                "insert into m18_files.installation_objects (kind, identity_digest, size) "
                "values ('extension_archive', 'sha256:planted', 1)",
                "update m18_files.installation_objects set size = 2 where false",
                "delete from m18_files.installation_objects where false",
            ):
                with pytest.raises(DbRefused) as refused:
                    await harness.db(kind, statement, None)
                assert refused.value.privilege, (kind, statement, str(refused.value))

    async def test_redeem_definer_has_no_grant_outside_m18_files(self, harness: M18Harness) -> None:
        tables = {table for table, _ in await harness.grants("m18_link_lookup")}
        assert tables == {"m18_files.file_links"}

    async def test_link_lookup_role_has_select_on_file_links_only(
        self, harness: M18Harness
    ) -> None:
        grants = set(await harness.grants("m18_link_lookup"))
        assert grants == {("m18_files.file_links", "SELECT")}

    async def test_file_link_credential_refused_by_rls_on_every_other_table_and_row(
        self, harness: M18Harness
    ) -> None:
        run_a = await harness.run(TENANT_A)
        f = await harness.store(TENANT_A, run_owner(run_a), PLANTED)
        other = await harness.store(TENANT_A, run_owner(run_a), b"not this one")
        link = await harness.issue_download_link(f.id, tenant=TENANT_A)
        redeemed = await harness.redeem(link)
        visible = await harness.as_credential(
            redeemed.credential, "select id from m18_files.files", None
        )
        assert list(visible) == [f.id] and other.id not in list(visible)

    async def test_file_link_admitted_only_for_its_file_row_and_its_outbox_rows(
        self, harness: M18Harness
    ) -> None:
        run_a = await harness.run(TENANT_A)
        f = await harness.store(TENANT_A, run_owner(run_a), PLANTED)
        other = await harness.store(TENANT_A, run_owner(run_a), b"not this one")
        link = await harness.issue_upload_link(f.id, tenant=TENANT_A)
        redeemed = await harness.redeem(link)
        affected = await harness.as_credential(
            redeemed.credential,
            "update m18_files.files set name = 'planted' where id = :id",
            {"id": other.id},
        )
        assert affected == 0

    async def test_put_file_link_writes_only_its_file_row_and_its_outbox_rows_and_no_audit_directly(
        self, harness: M18Harness
    ) -> None:
        run_a = await harness.run(TENANT_A)
        f = await harness.store(TENANT_A, run_owner(run_a), PLANTED)
        link = await harness.issue_upload_link(f.id, tenant=TENANT_A)
        redeemed = await harness.redeem(link)
        with pytest.raises(DbRefused):
            await harness.as_credential(
                redeemed.credential,
                "insert into m13_observability.audit (action) values ('planted')",
                None,
            )


def section_5_matches_catalogue() -> list[str]:
    """Codes whose ``en`` or ``es`` message differs from contract section 5 (empty when right)."""
    en, es = load_messages("en"), load_messages("es")
    wrong = []
    for code, _status, english, spanish in SECTION_5:
        if en.get(code) != english or es.get(code) != spanish:
            wrong.append(code)
    return wrong


def suite_covers_section_7(
    names: Sequence[str], suite: type | None = None
) -> tuple[list[str], list[str]]:
    """``(missing, extra)``: section 7 names the suite does not hold, and the other way round.

    ``suite`` is ``M18FilesSuite`` unless another is named (``M18FilesInternalSuite``)."""
    written = {
        name
        for name, member in inspect.getmembers(suite or M18FilesSuite)
        if name.startswith("test_") and callable(member)
    }
    expected = set(names) - set(DEFERRED.get(__name__, {}))
    return sorted(expected - written), sorted(written - set(names))


# --- the internal operations (oaf-kernel#181) ------------------------------------------------------

INTERNAL_SUITE = "M18FilesInternalSuite"
SNAPSHOT = b"planted workspace archive bytes for the m18 internal suite"


class M18InternalHarness(ContractHarness, Protocol):
    """The steps ``M18FilesInternalSuite`` drives.

    ``internal`` is ``FilesInternalV1`` as ``oaf-runner`` calls it: the fake directly, the real
    module through its internal listener as service ``runner``. Its calls read the credential bound
    with ``bind_credential``, which the suite binds to ``run_context``'s answer. The other steps
    seed and observe in process, under whatever credential the harness holds for them.
    """

    def now(self) -> datetime: ...
    def api_origin(self) -> str: ...  # where every link points: M18's own origin
    async def run(self, tenant: str) -> str: ...
    async def run_context(self, tenant: str, run_id: str) -> TenantContext:
        """The run's own ``run`` credential, the same one each time for one run."""
        ...

    def internal(self, service: str = "runner") -> FilesInternalV1:
        """``FilesInternalV1`` as ``service`` calls it: ``runner`` for a run's own files,
        ``orchestrator`` for ``grant_run_files`` (oaf-box#16)."""
        ...

    async def store(
        self,
        tenant: str,
        owner: OwnerRef,
        data: bytes,
        *,
        kind: Literal["session", "run"] = "session",
        run_id: str | None = None,
    ) -> FileMeta: ...
    async def upload(self, link: Link, data: bytes) -> FileMeta:
        """The runner's ``PUT`` of an upload link (section 3 ``uploadFileContent``)."""
        ...

    async def download(self, link: Link) -> Download:
        """The runner's ``GET`` of a download link (section 3 ``downloadFileContent``)."""
        ...

    async def set_owner_expiry(
        self, tenant: str, owner: OwnerRef, expires_at: datetime | None
    ) -> int: ...
    async def revoke_run_credential(self, tenant: str, run_id: str) -> None:
        """M1's revocation of the run's credential at run end (``run_context``'s credential)."""
        ...


async def _as[T](ctx: TenantContext, call: Callable[[], Awaitable[T]]) -> T:
    """One call under ``ctx``, bound as the internal listener binds a forwarded credential."""
    with bind_credential(ctx):
        return await call()


async def _code_as(ctx: TenantContext, call: Callable[[], Awaitable[Any]]) -> str | None:
    with bind_credential(ctx):
        return await error_code(call())


def _create(size: int, name: str = "workspace-snapshot.tar") -> CreateRunFile:
    return CreateRunFile(name=name, content_type="application/x-tar", size=size)


@register_suite
class M18FilesInternalSuite(ContractSuite):
    """Contract M18 section 7 *Internal operations* (phase 3). ``harness`` is an
    ``M18InternalHarness``. Every refusal is paired with the same call admitted for the caller's
    own run, so a refusal cannot pass because nothing works at all."""

    async def _own_stored_file(
        self, harness: M18InternalHarness, tenant: str, data: bytes = SNAPSHOT
    ) -> tuple[str, TenantContext, FileMeta]:
        run = await harness.run(tenant)
        ctx = await harness.run_context(tenant, run)
        api = harness.internal()
        created = await _as(ctx, lambda: api.create_run_file(_create(len(data))))
        stored = await harness.upload(created.upload, data)
        return run, ctx, stored

    async def test_runner_stores_and_reads_back_a_file_of_its_own_run(
        self, harness: M18InternalHarness
    ) -> None:
        run = await harness.run(TENANT_A)
        ctx = await harness.run_context(TENANT_A, run)
        api = harness.internal()
        created = await _as(ctx, lambda: api.create_run_file(_create(len(SNAPSHOT))))
        assert created.file.owner == run_owner(run)
        assert created.file.state == "pending"
        assert created.file.expires_at is None
        assert created.upload.method == "PUT"
        assert created.upload.url.startswith(harness.api_origin() + "/")
        assert created.upload.expires_at <= harness.now() + LINK_MAX_LIFETIME
        file_id = created.file.id
        # Nothing to read before the upload.
        assert (
            await _code_as(ctx, lambda: api.issue_download_link(IssueDownloadLink(file_id=file_id)))
            == "file.not_uploaded"
        )

        stored = await harness.upload(created.upload, SNAPSHOT)
        assert (stored.id, stored.state, stored.size) == (file_id, "stored", len(SNAPSHOT))

        meta = await _as(ctx, lambda: api.get_file(GetFile(file_id=file_id)))
        assert (meta.id, meta.owner, meta.state, meta.size) == (
            file_id,
            run_owner(run),
            "stored",
            len(SNAPSHOT),
        )
        link = await _as(ctx, lambda: api.issue_download_link(IssueDownloadLink(file_id=file_id)))
        assert link.method == "GET"
        assert link.url.startswith(harness.api_origin() + "/")
        assert link.expires_at <= harness.now() + LINK_MAX_LIFETIME
        assert (await harness.download(link)).data == SNAPSHOT

    async def test_runner_file_of_another_tenant_is_not_found(
        self, harness: M18InternalHarness
    ) -> None:
        run_b = await harness.run(TENANT_B)
        theirs = await harness.store(TENANT_B, run_owner(run_b), OTHER, kind="run", run_id=run_b)
        _, ctx, mine = await self._own_stored_file(harness, TENANT_A)
        api = harness.internal()
        assert (await _as(ctx, lambda: api.get_file(GetFile(file_id=mine.id)))).id == mine.id
        assert (
            await _code_as(ctx, lambda: api.get_file(GetFile(file_id=theirs.id)))
            == "file.not_found"
        )
        assert (
            await _code_as(
                ctx, lambda: api.issue_download_link(IssueDownloadLink(file_id=theirs.id))
            )
            == "file.not_found"
        )
        # Tenant B's own run still reads it: the refusal is about the caller, not the file.
        ctx_b = await harness.run_context(TENANT_B, run_b)
        assert (await _as(ctx_b, lambda: api.get_file(GetFile(file_id=theirs.id)))).id == theirs.id

    async def test_runner_file_of_another_run_is_not_found(
        self, harness: M18InternalHarness
    ) -> None:
        other_run = await harness.run(TENANT_A)
        sibling = await harness.store(
            TENANT_A, run_owner(other_run), OTHER, kind="run", run_id=other_run
        )
        # Not a run's file at all: what a run's version may pin (rule 7) is still not the run's.
        agent_file = await harness.store(
            TENANT_A, OwnerRef(kind="agent", id="agt_m18_planted"), OTHER
        )
        _, ctx, mine = await self._own_stored_file(harness, TENANT_A)
        api = harness.internal()
        assert (await _as(ctx, lambda: api.get_file(GetFile(file_id=mine.id)))).id == mine.id
        assert (
            await _as(ctx, lambda: api.issue_download_link(IssueDownloadLink(file_id=mine.id)))
        ).method == "GET"
        for foreign in (sibling.id, agent_file.id, "fil_" + "0" * 32):
            read = GetFile(file_id=foreign)
            link = IssueDownloadLink(file_id=foreign)
            assert await _code_as(ctx, partial(api.get_file, read)) == "file.not_found", foreign
            assert await _code_as(ctx, partial(api.issue_download_link, link)) == (
                "file.not_found"
            ), foreign

    async def test_runner_file_owner_comes_from_the_credential(
        self, harness: M18InternalHarness
    ) -> None:
        # No request can name an owner: the field does not exist, and an extra one is refused.
        assert "owner" not in CreateRunFile.model_fields
        with pytest.raises(ValidationError):
            CreateRunFile.model_validate(
                {
                    "name": "workspace-snapshot.tar",
                    "content_type": "application/x-tar",
                    "size": 1,
                    "owner": {"kind": "run", "id": "run_m18_planted_other"},
                }
            )
        api = harness.internal()
        first, second = await harness.run(TENANT_A), await harness.run(TENANT_A)
        for run in (first, second):
            ctx = await harness.run_context(TENANT_A, run)
            created = await _as(ctx, lambda: api.create_run_file(_create(1)))
            assert created.file.owner == run_owner(run)

    async def test_runner_file_expires_with_its_run(self, harness: M18InternalHarness) -> None:
        run, ctx, mine = await self._own_stored_file(harness, TENANT_A)
        other_run, _, theirs = await self._own_stored_file(harness, TENANT_A)
        api = harness.internal()
        assert mine.expires_at is None  # no expiry of its own while the run is live
        retain_until = (harness.now() + timedelta(days=7)).replace(microsecond=0)
        assert await harness.set_owner_expiry(TENANT_A, run_owner(run), retain_until) >= 1
        meta = await _as(ctx, lambda: api.get_file(GetFile(file_id=mine.id)))
        assert meta.expires_at == retain_until
        # Another run's retention moves that run's files only.
        later = retain_until + timedelta(days=1)
        await harness.set_owner_expiry(TENANT_A, run_owner(other_run), later)
        assert (
            await _as(ctx, lambda: api.get_file(GetFile(file_id=mine.id)))
        ).expires_at == retain_until

    async def test_runner_links_die_with_the_run_credential(
        self, harness: M18InternalHarness
    ) -> None:
        run, ctx, mine = await self._own_stored_file(harness, TENANT_A)
        api = harness.internal()
        download = await _as(
            ctx, lambda: api.issue_download_link(IssueDownloadLink(file_id=mine.id))
        )
        pending = await _as(ctx, lambda: api.create_run_file(_create(len(SNAPSHOT))))
        await harness.revoke_run_credential(TENANT_A, run)
        assert await error_code(harness.download(download)) == "file.link_invalid"
        assert await error_code(harness.upload(pending.upload, SNAPSHOT)) == "file.link_invalid"

    async def test_runner_upload_takes_exactly_the_declared_size(
        self, harness: M18InternalHarness
    ) -> None:
        run = await harness.run(TENANT_A)
        ctx = await harness.run_context(TENANT_A, run)
        api = harness.internal()
        too_big = await _as(ctx, lambda: api.create_run_file(_create(len(SNAPSHOT))))
        assert await error_code(harness.upload(too_big.upload, SNAPSHOT + b"x")) == "file.too_large"
        too_short = await _as(ctx, lambda: api.create_run_file(_create(len(SNAPSHOT))))
        assert (
            await error_code(harness.upload(too_short.upload, SNAPSHOT[:-1]))
            == "file.size_mismatch"
        )
        exact = await _as(ctx, lambda: api.create_run_file(_create(len(SNAPSHOT))))
        assert (await harness.upload(exact.upload, SNAPSHOT)).size == len(SNAPSHOT)

    async def test_runner_upload_link_is_redeemed_once(self, harness: M18InternalHarness) -> None:
        """A ``PUT`` link is single use (T9: M1 mints one ``file_link`` credential per ``PUT``
        link), through the real content route, whatever the first attempt did. A second ``PUT``
        of an uploaded link is refused at redemption and leaves the stored bytes alone; so is a
        retry after a first attempt that redeemed the link and then failed."""
        run = await harness.run(TENANT_A)
        ctx = await harness.run_context(TENANT_A, run)
        api = harness.internal()
        created = await _as(ctx, lambda: api.create_run_file(_create(len(SNAPSHOT))))
        assert (await harness.upload(created.upload, SNAPSHOT)).state == "stored"
        replaced = SNAPSHOT[::-1]  # same size, so only the redemption can refuse it
        assert await error_code(harness.upload(created.upload, replaced)) == "file.link_invalid"
        file_id = created.file.id
        link = await _as(ctx, lambda: api.issue_download_link(IssueDownloadLink(file_id=file_id)))
        assert (await harness.download(link)).data == SNAPSHOT

        failed = await _as(ctx, lambda: api.create_run_file(_create(len(SNAPSHOT))))
        assert await error_code(harness.upload(failed.upload, SNAPSHOT[:-1])) == (
            "file.size_mismatch"
        )
        assert await error_code(harness.upload(failed.upload, SNAPSHOT)) == "file.link_invalid"
        meta = await _as(ctx, lambda: api.get_file(GetFile(file_id=failed.file.id)))
        assert meta.state == "pending"

    async def test_runner_files_admit_only_a_run_credential(
        self, harness: M18InternalHarness
    ) -> None:
        _, ctx, mine = await self._own_stored_file(harness, TENANT_A)
        api = harness.internal()
        session = await harness.context(TENANT_A, "session", "owner")
        refused = "auth.credential_kind_not_accepted"
        assert await _code_as(session, lambda: api.create_run_file(_create(1))) == refused
        assert await _code_as(session, lambda: api.get_file(GetFile(file_id=mine.id))) == refused
        assert (
            await _code_as(
                session, lambda: api.issue_download_link(IssueDownloadLink(file_id=mine.id))
            )
            == refused
        )
        assert (await _as(ctx, lambda: api.get_file(GetFile(file_id=mine.id)))).id == mine.id

    # --- a person's files handed to one run (oaf-box#16) ----------------------------------------

    async def _person_file(self, harness: M18InternalHarness, tenant: str) -> FileMeta:
        """A stored file a person uploaded for an agent: not any run's."""
        return await harness.store(tenant, OwnerRef(kind="agent", id="agt_m18_planted"), OTHER)

    async def test_a_person_hands_a_file_of_the_run_input_to_that_run(
        self, harness: M18InternalHarness
    ) -> None:
        upload = await self._person_file(harness, TENANT_A)
        run, other = await harness.run(TENANT_A), await harness.run(TENANT_A)
        ctx, other_ctx = (
            await harness.run_context(TENANT_A, run),
            await harness.run_context(TENANT_A, other),
        )
        runner = harness.internal()
        read = GetFile(file_id=upload.id)
        # Before the start hands it over, the run cannot see it.
        assert await _code_as(ctx, partial(runner.get_file, read)) == "file.not_found"
        session = await harness.context(TENANT_A, "session", "owner")
        orchestrator = harness.internal("orchestrator")
        granted = await _as(
            session,
            lambda: orchestrator.grant_run_files(GrantRunFiles(run_id=run, file_ids=(upload.id,))),
        )
        assert (granted.run_id, granted.file_ids) == (run, (upload.id,))
        meta = await _as(ctx, lambda: runner.get_file(read))
        assert (meta.id, meta.owner) == (upload.id, OwnerRef(kind="agent", id="agt_m18_planted"))
        link = await _as(
            ctx, lambda: runner.issue_download_link(IssueDownloadLink(file_id=upload.id))
        )
        assert (await harness.download(link)).data == OTHER
        # Granting again changes nothing, and no other run gained it.
        await _as(
            session,
            lambda: orchestrator.grant_run_files(GrantRunFiles(run_id=run, file_ids=(upload.id,))),
        )
        assert await _code_as(other_ctx, partial(runner.get_file, read)) == "file.not_found"

    async def test_a_grant_of_a_file_the_person_cannot_read_grants_nothing(
        self, harness: M18InternalHarness
    ) -> None:
        mine = await self._person_file(harness, TENANT_A)
        theirs = await self._person_file(harness, TENANT_B)
        run = await harness.run(TENANT_A)
        ctx = await harness.run_context(TENANT_A, run)
        session = await harness.context(TENANT_A, "session", "owner")
        orchestrator, runner = harness.internal("orchestrator"), harness.internal()
        for files in ((theirs.id,), (mine.id, theirs.id), ("fil_" + "0" * 32,)):
            request = GrantRunFiles(run_id=run, file_ids=files)
            code = await _code_as(session, partial(orchestrator.grant_run_files, request))
            assert code == "file.not_found", files
        # All or none: the readable file of the refused pair was not handed over either.
        assert await _code_as(ctx, partial(runner.get_file, GetFile(file_id=mine.id))) == (
            "file.not_found"
        )
        await _as(
            session,
            lambda: orchestrator.grant_run_files(GrantRunFiles(run_id=run, file_ids=(mine.id,))),
        )
        assert (await _as(ctx, lambda: runner.get_file(GetFile(file_id=mine.id)))).id == mine.id

    async def test_a_run_hands_on_only_a_file_it_may_read(
        self, harness: M18InternalHarness
    ) -> None:
        """oaf-orchestrator#40: a parent run hands a child a file of its own or one that was
        handed to it, and nothing else; it cannot hand itself a file either."""
        handed = await self._person_file(harness, TENANT_A)
        hidden = await self._person_file(harness, TENANT_A)
        parent, ctx, own = await self._own_stored_file(harness, TENANT_A)
        child = await harness.run(TENANT_A)
        child_ctx = await harness.run_context(TENANT_A, child)
        orchestrator, runner = harness.internal("orchestrator"), harness.internal()
        session = await harness.context(TENANT_A, "session", "owner")
        await _as(
            session,
            lambda: orchestrator.grant_run_files(
                GrantRunFiles(run_id=parent, file_ids=(handed.id,))
            ),
        )
        for target, files in (
            (parent, (hidden.id,)),
            (child, (hidden.id,)),
            (child, (own.id, hidden.id)),
        ):
            refused = GrantRunFiles(run_id=target, file_ids=files)
            code = await _code_as(ctx, partial(orchestrator.grant_run_files, refused))
            assert code == "file.not_found", (target, files)
        # All or none: the child has not gained the readable file of the refused pair.
        for file in (own, hidden, handed):
            read = partial(runner.get_file, GetFile(file_id=file.id))
            assert await _code_as(child_ctx, read) == "file.not_found"
        assert await _code_as(ctx, partial(runner.get_file, GetFile(file_id=hidden.id))) == (
            "file.not_found"
        )
        both = GrantRunFiles(run_id=child, file_ids=(own.id, handed.id))
        await _as(ctx, lambda: orchestrator.grant_run_files(both))
        for file in (own, handed):
            read_as = GetFile(file_id=file.id)
            assert (await _as(child_ctx, partial(runner.get_file, read_as))).id == file.id


# --- package objects over the listener (oaf-kernel#185) -------------------------------------------

PACKAGE_OBJECTS_SUITE = "M18PackageObjectsSuite"

#: Contract M18 section 7, *Package objects for a run* (amended 2026-11-19, oaf-kernel#185).
PACKAGE_OBJECTS_SECTION_7 = (
    "test_runner_reads_a_pinned_package_archive_in_chunks",
    "test_runner_reads_the_signatures_and_certificates_of_a_pinned_package",
    "test_runner_package_object_not_pinned_by_its_run_is_refused",
    "test_runner_package_object_pinned_in_another_tenant_is_refused",
    "test_runner_object_of_another_package_is_refused",
    "test_runner_package_objects_admit_only_a_run_credential",
    "test_runner_corrupted_package_object_is_integrity_failed",
)


@dataclass(frozen=True)
class StoredPackage:
    """What ``put_package`` stored: the package's identity and its objects' handles."""

    identity: str
    signatures: tuple[str, ...]
    certificates: tuple[str, ...]


class M18PackageObjectsHarness(ContractHarness, Protocol):
    """The steps ``M18PackageObjectsSuite`` drives.

    ``internal`` is ``FilesInternalV1`` as ``oaf-runner`` calls it, reading the credential bound
    with ``bind_credential``. ``put_package`` stores a package's objects as M5's install does: the
    archive under the package's identity digest (``extension_archive``), each signature and
    certificate as an ``extension_signature`` object keyed by ``sha256:`` and the hex of its bytes
    (oaf-api#466 ruling 6), and records them as that package's (M5's ``PackageMount``)."""

    async def put_package(
        self, identity: str, archive: bytes, signatures: list[bytes], certificates: list[bytes]
    ) -> StoredPackage: ...
    async def run(self, tenant: str, pins: list[str]) -> str:
        """A run of ``tenant`` whose version pins the packages of these identity digests."""
        ...

    async def run_context(self, tenant: str, run_id: str) -> TenantContext: ...
    def internal(self) -> FilesInternalV1: ...
    async def corrupt(self, kind: InstallationObjectKind, identity_digest: str) -> None:
        """Change the stored bytes of one installation object (same length, one byte different)
        without touching the content digest recorded when it was written, as a damaged disk or a
        tampered bucket would."""
        ...


def _digest_of(data: bytes) -> str:
    return "sha256:" + hashlib.sha256(data).hexdigest()


def _read(
    package: str,
    kind: InstallationObjectKind,
    identity: str,
    offset: int = 0,
    length: int | None = None,
) -> GetInstallationObjectForRun:
    extra = {} if length is None else {"length": length}
    return GetInstallationObjectForRun(
        package_digest=package, kind=kind, identity_digest=identity, offset=offset, **extra
    )


async def _whole(
    api: FilesInternalV1, ctx: TenantContext, request: GetInstallationObjectForRun, step: int
) -> tuple[bytes, InstallationObjectChunk]:
    """The object read chunk by chunk, ``step`` bytes at a time, as the runner reads it."""
    data = b""
    last: InstallationObjectChunk | None = None
    for _ in range(10_000):
        ask = request.model_copy(update={"offset": len(data), "length": step})
        last = await _as(ctx, partial(api.get_installation_object_for_run, ask))
        assert last.offset == len(data)
        data += last.data
        if len(data) >= last.size or not last.data:
            break
    assert last is not None
    return data, last


@register_suite
class M18PackageObjectsSuite(ContractSuite):
    """Contract M18 section 7 *Package objects for a run* (phase 3, oaf-kernel#185). ``harness``
    is an ``M18PackageObjectsHarness``. Every refusal is paired with the same object read by a run
    that pins its package."""

    ARCHIVE = b"planted package archive bytes, longer than one small chunk " * 3
    SIGNATURE = b'{"payload":"planted-signature-envelope"}'
    CERTIFICATE = b'{"payload":"planted-certificate-envelope"}'

    async def _package(self, harness: M18PackageObjectsHarness, n: int) -> StoredPackage:
        identity = "sha256:" + f"{n:x}" * 64
        return await harness.put_package(
            identity,
            self.ARCHIVE + bytes([n]),
            [self.SIGNATURE + bytes([n])],
            [self.CERTIFICATE + bytes([n])],
        )

    async def test_runner_reads_a_pinned_package_archive_in_chunks(
        self, harness: M18PackageObjectsHarness
    ) -> None:
        package = await self._package(harness, 1)
        run = await harness.run(TENANT_A, [package.identity])
        ctx = await harness.run_context(TENANT_A, run)
        api = harness.internal()
        archive = _read(package.identity, "extension_archive", package.identity)
        data, last = await _whole(api, ctx, archive, step=17)
        expected = self.ARCHIVE + bytes([1])
        assert data == expected
        assert last.size == len(expected)
        assert last.content_sha256 == hashlib.sha256(expected).hexdigest()
        # At or past the end: nothing more, and the same size and digest.
        past = archive.model_copy(update={"offset": len(expected) + 5})
        tail = await _as(ctx, partial(api.get_installation_object_for_run, past))
        assert (tail.data, tail.size, tail.content_sha256) == (b"", last.size, last.content_sha256)
        whole = await _as(ctx, partial(api.get_installation_object_for_run, archive))
        assert whole.data == expected  # the default length reads a small object at once

    async def test_runner_reads_the_signatures_and_certificates_of_a_pinned_package(
        self, harness: M18PackageObjectsHarness
    ) -> None:
        package = await self._package(harness, 2)
        run = await harness.run(TENANT_A, [package.identity])
        ctx = await harness.run_context(TENANT_A, run)
        api = harness.internal()
        for handle, body in (
            (package.signatures[0], self.SIGNATURE + bytes([2])),
            (package.certificates[0], self.CERTIFICATE + bytes([2])),
        ):
            assert handle == _digest_of(body)
            read = _read(package.identity, "extension_signature", handle)
            chunk = await _as(ctx, partial(api.get_installation_object_for_run, read))
            assert chunk.data == body
            assert chunk.content_sha256 == hashlib.sha256(body).hexdigest()

    async def test_runner_package_object_not_pinned_by_its_run_is_refused(
        self, harness: M18PackageObjectsHarness
    ) -> None:
        mine, theirs = await self._package(harness, 3), await self._package(harness, 4)
        run = await harness.run(TENANT_A, [mine.identity])
        await harness.run(TENANT_A, [theirs.identity])  # a sibling pins it; this run does not
        ctx = await harness.run_context(TENANT_A, run)
        api = harness.internal()
        for read in (
            _read(theirs.identity, "extension_archive", theirs.identity),
            _read(theirs.identity, "extension_signature", theirs.signatures[0]),
            _read(theirs.identity, "extension_signature", theirs.certificates[0]),
        ):
            code = await _code_as(ctx, partial(api.get_installation_object_for_run, read))
            assert code == "installation_object.not_pinned", read
        own = _read(mine.identity, "extension_archive", mine.identity)
        assert (await _as(ctx, partial(api.get_installation_object_for_run, own))).data

    async def test_runner_package_object_pinned_in_another_tenant_is_refused(
        self, harness: M18PackageObjectsHarness
    ) -> None:
        package = await self._package(harness, 5)
        theirs = await harness.run(TENANT_B, [package.identity])
        mine = await harness.run(TENANT_A, [])
        api = harness.internal()
        read = _read(package.identity, "extension_archive", package.identity)
        ctx_a = await harness.run_context(TENANT_A, mine)
        code = await _code_as(ctx_a, partial(api.get_installation_object_for_run, read))
        assert code == "installation_object.not_pinned"
        ctx_b = await harness.run_context(TENANT_B, theirs)
        assert (await _as(ctx_b, partial(api.get_installation_object_for_run, read))).data

    async def test_runner_object_of_another_package_is_refused(
        self, harness: M18PackageObjectsHarness
    ) -> None:
        pinned, other = await self._package(harness, 6), await self._package(harness, 7)
        run = await harness.run(TENANT_A, [pinned.identity])
        ctx = await harness.run_context(TENANT_A, run)
        api = harness.internal()
        # The pinned package named, another package's object asked for: never served.
        for read in (
            _read(pinned.identity, "extension_archive", other.identity),
            _read(pinned.identity, "extension_signature", other.signatures[0]),
            _read(pinned.identity, "extension_signature", other.certificates[0]),
            _read(pinned.identity, "extension_signature", pinned.identity),
        ):
            code = await _code_as(ctx, partial(api.get_installation_object_for_run, read))
            assert code == "installation_object.not_pinned", read
        own = _read(pinned.identity, "extension_signature", pinned.signatures[0])
        assert (await _as(ctx, partial(api.get_installation_object_for_run, own))).data

    async def test_runner_package_objects_admit_only_a_run_credential(
        self, harness: M18PackageObjectsHarness
    ) -> None:
        package = await self._package(harness, 8)
        run = await harness.run(TENANT_A, [package.identity])
        ctx = await harness.run_context(TENANT_A, run)
        api = harness.internal()
        read = _read(package.identity, "extension_archive", package.identity)
        session = await harness.context(TENANT_A, "session", "owner")
        code = await _code_as(session, partial(api.get_installation_object_for_run, read))
        assert code == "auth.credential_kind_not_accepted"
        assert (await _as(ctx, partial(api.get_installation_object_for_run, read))).data

    async def test_runner_corrupted_package_object_is_integrity_failed(
        self, harness: M18PackageObjectsHarness
    ) -> None:
        """The answer's digest is the one recorded at write time, and bytes that no longer match
        it are never served, in any chunk."""
        package = await self._package(harness, 9)
        run = await harness.run(TENANT_A, [package.identity])
        ctx = await harness.run_context(TENANT_A, run)
        api = harness.internal()
        archive = _read(package.identity, "extension_archive", package.identity)
        expected = self.ARCHIVE + bytes([9])
        good = await _as(ctx, partial(api.get_installation_object_for_run, archive))
        assert good.content_sha256 == hashlib.sha256(expected).hexdigest()
        await harness.corrupt("extension_archive", package.identity)
        for offset in (0, len(expected) - 1):
            ask = archive.model_copy(update={"offset": offset, "length": 1})
            code = await _code_as(ctx, partial(api.get_installation_object_for_run, ask))
            assert code == "file.integrity_failed", offset
        # The control: the same package's signature, untouched, is still served.
        signature = _read(package.identity, "extension_signature", package.signatures[0])
        assert (await _as(ctx, partial(api.get_installation_object_for_run, signature))).data


# --- the email-intake job's attachments (oaf-kernel#213) ------------------------------------------

INTAKE_SUITE = "M18IntakeFilesSuite"
ATTACHMENT = b"%PDF-1.7 planted inbound email attachment for the m18 intake suite"

#: The suite's names, in order (oaf-kernel#213).
INTAKE_NAMES = (
    "test_intake_job_stores_an_attachment_for_its_own_trigger",
    "test_intake_job_file_for_another_trigger_is_refused",
    "test_intake_job_bound_to_a_trigger_that_is_not_email_is_refused",
    "test_intake_job_store_needs_a_firing_binding",
    "test_intake_file_over_25_mib_is_too_large",
    "test_intake_file_admits_only_a_job_credential",
)


class M18IntakeHarness(ContractHarness, Protocol):
    """The steps ``M18IntakeFilesSuite`` drives.

    ``internal`` is ``FilesInternalV1`` as ``oaf-triggers`` calls it: the fake directly, the real
    module through its internal listener as service ``triggers``. Its calls read the credential
    bound with ``bind_credential`` (the real harness binds a fresh ``idempotency_key`` per call).
    ``trigger``, ``firing_context`` and ``plain_job_context`` stand in for M11 and
    M1: a trigger row of the given kind, a job credential minted for a firing of it, and a job
    credential bound to nothing. ``read`` and ``list_trigger_files`` look in process.
    """

    def internal(self) -> FilesInternalV1: ...
    async def trigger(
        self, tenant: str, kind: Literal["email", "webhook", "schedule", "watcher"]
    ) -> str: ...
    async def firing_context(self, tenant: str, trigger_id: str) -> TenantContext:
        """``oaf.mint_bound_job_credential`` for a new firing of ``trigger_id``."""
        ...

    async def plain_job_context(self, tenant: str) -> TenantContext:
        """A job credential bound to no firing (the sweep's kind)."""
        ...

    async def read(self, tenant: str, file_id: str) -> tuple[FileMeta, bytes]:
        """The file's metadata and decrypted bytes, in process under a session of ``tenant``;
        ``file.not_found`` for a file of another tenant."""
        ...

    async def list_trigger_files(self, tenant: str, trigger_id: str) -> Sequence[FileMeta]: ...
    async def events(self) -> Sequence[Event]: ...


def _attachment(
    trigger_id: str, data: bytes = ATTACHMENT, name: str = "invoice.pdf"
) -> StoreIntakeFile:
    return StoreIntakeFile(
        trigger_id=trigger_id,
        name=name,
        content_type="application/pdf",
        data=base64.b64encode(data),
    )


@register_suite
class M18IntakeFilesSuite(ContractSuite):
    """``FilesInternalV1.store_file`` for M11's email-intake job (oaf-kernel#213, ruling R6).
    ``harness`` is an ``M18IntakeHarness``. Every refusal is paired with the same call admitted for
    the firing's own email trigger, so a refusal cannot pass because nothing works at all."""

    async def test_intake_job_stores_an_attachment_for_its_own_trigger(
        self, harness: M18IntakeHarness
    ) -> None:
        trigger = await harness.trigger(TENANT_A, "email")
        ctx = await harness.firing_context(TENANT_A, trigger)
        api = harness.internal()
        stored = await _as(ctx, lambda: api.store_file(_attachment(trigger)))
        assert stored.owner == OwnerRef(kind="trigger", id=trigger)
        assert (stored.name, stored.content_type) == ("invoice.pdf", "application/pdf")
        assert (stored.state, stored.size) == ("stored", len(ATTACHMENT))
        meta, data = await harness.read(TENANT_A, stored.id)
        assert (meta.id, meta.owner, data) == (stored.id, stored.owner, ATTACHMENT)
        assert [f.id for f in await harness.list_trigger_files(TENANT_A, trigger)] == [stored.id]
        events = [e for e in await harness.events() if e.type == "file.file.stored"]
        assert [e.payload["file_id"] for e in events] == [stored.id]
        # The file is the credential's tenant's: another tenant cannot see it.
        assert await error_code(harness.read(TENANT_B, stored.id)) == "file.not_found"

    async def test_intake_job_file_for_another_trigger_is_refused(
        self, harness: M18IntakeHarness
    ) -> None:
        mine = await harness.trigger(TENANT_A, "email")
        sibling = await harness.trigger(TENANT_A, "email")
        foreign = await harness.trigger(TENANT_B, "email")
        ctx = await harness.firing_context(TENANT_A, mine)
        api = harness.internal()
        for other in (sibling, foreign, "trg_" + "0" * 32):
            code = await _code_as(ctx, partial(api.store_file, _attachment(other)))
            assert code == "auth.forbidden", other
        assert await harness.list_trigger_files(TENANT_A, sibling) == []
        assert await harness.list_trigger_files(TENANT_B, foreign) == []
        # The control: the same job, its own trigger.
        assert (await _as(ctx, lambda: api.store_file(_attachment(mine)))).owner.id == mine
        # The sibling's own firing stores for the sibling: the refusal is about the binding.
        theirs = await harness.firing_context(TENANT_A, sibling)
        assert (await _as(theirs, lambda: api.store_file(_attachment(sibling)))).owner.id == sibling

    async def test_intake_job_bound_to_a_trigger_that_is_not_email_is_refused(
        self, harness: M18IntakeHarness
    ) -> None:
        api = harness.internal()
        for kind in ("webhook", "schedule", "watcher"):
            trigger = await harness.trigger(TENANT_A, kind)
            ctx = await harness.firing_context(TENANT_A, trigger)
            code = await _code_as(ctx, partial(api.store_file, _attachment(trigger)))
            assert code == "auth.forbidden", kind
            assert await harness.list_trigger_files(TENANT_A, trigger) == [], kind
        email = await harness.trigger(TENANT_A, "email")
        ctx = await harness.firing_context(TENANT_A, email)
        assert (await _as(ctx, lambda: api.store_file(_attachment(email)))).state == "stored"

    async def test_intake_job_store_needs_a_firing_binding(self, harness: M18IntakeHarness) -> None:
        trigger = await harness.trigger(TENANT_A, "email")
        plain = await harness.plain_job_context(TENANT_A)
        api = harness.internal()
        assert (
            await _code_as(plain, partial(api.store_file, _attachment(trigger))) == "auth.forbidden"
        )
        assert await harness.list_trigger_files(TENANT_A, trigger) == []
        bound = await harness.firing_context(TENANT_A, trigger)
        assert (await _as(bound, lambda: api.store_file(_attachment(trigger)))).owner.id == trigger

    async def test_intake_file_over_25_mib_is_too_large(self, harness: M18IntakeHarness) -> None:
        assert INTAKE_FILE_MAX_BYTES == 25 * 1024 * 1024
        trigger = await harness.trigger(TENANT_A, "email")
        ctx = await harness.firing_context(TENANT_A, trigger)
        api = harness.internal()
        over = _attachment(trigger, b"x" * (INTAKE_FILE_MAX_BYTES + 1), name="big.bin")
        # It fits the body cap, so the refusal is the handler's and not the listener's 413.
        assert len(over.model_dump_json()) < STORE_INTAKE_FILE_MAX_BODY_BYTES
        assert await _code_as(ctx, partial(api.store_file, over)) == "file.too_large"
        assert await harness.list_trigger_files(TENANT_A, trigger) == []
        largest = _attachment(trigger, b"y" * INTAKE_FILE_MAX_BYTES, name="largest.bin")
        assert len(largest.model_dump_json()) < STORE_INTAKE_FILE_MAX_BODY_BYTES
        stored = await _as(ctx, lambda: api.store_file(largest))
        assert stored.size == INTAKE_FILE_MAX_BYTES

    async def test_intake_file_admits_only_a_job_credential(
        self, harness: M18IntakeHarness
    ) -> None:
        trigger = await harness.trigger(TENANT_A, "email")
        api = harness.internal()
        for kind in ("session", "api_key"):
            other = await harness.context(TENANT_A, kind, "owner")
            code = await _code_as(other, partial(api.store_file, _attachment(trigger)))
            assert code == "auth.credential_kind_not_accepted", kind
        assert await harness.list_trigger_files(TENANT_A, trigger) == []
        ctx = await harness.firing_context(TENANT_A, trigger)
        assert (await _as(ctx, lambda: api.store_file(_attachment(trigger)))).owner.id == trigger


# --- the orchestrator's run-owned item lists (oaf-kernel#221) --------------------------------------

ORCHESTRATOR_SUITE = "M18OrchestratorFilesSuite"
#: A step output list as the orchestrator stores it: JSON Lines, one item per line (M09 P4S-18).
ITEM_LIST = b'{"id":1,"body":"planted item"}\n{"id":2,"body":"planted item"}\n'

#: The suite's names, in order (oaf-kernel#221).
ORCHESTRATOR_NAMES = (
    "test_orchestrator_stores_and_reads_back_a_list_of_its_own_run",
    "test_orchestrator_list_of_another_run_is_not_found",
    "test_orchestrator_list_of_another_tenant_is_not_found",
)


class M18OrchestratorFilesHarness(ContractHarness, Protocol):
    """The steps ``M18OrchestratorFilesSuite`` drives.

    ``internal`` is ``FilesInternalV1`` as ``oaf-orchestrator`` calls it: the fake directly, the
    real module through its internal listener **called as service ``orchestrator``**. That service
    identity is the whole point of this suite, and it is the one thing a fake cannot see -- the
    listener checks it (``service not in op.spec.callers``), the fake does not -- so against a fake
    these names prove the narrowing and ``tests/internal/test_module_contracts.py`` proves the
    caller is declared.

    The steps are ``M18InternalHarness``'s, minus the ones only the runner's names drive. A
    harness written for that suite already answers all five.
    """

    def internal(self) -> FilesInternalV1: ...
    async def run(self, tenant: str) -> str: ...
    async def run_context(self, tenant: str, run_id: str) -> TenantContext:
        """The run's own ``run`` credential, the same one each time for one run."""
        ...

    async def upload(self, link: Link, data: bytes) -> FileMeta:
        """The ``PUT`` of an upload link (section 3 ``uploadFileContent``)."""
        ...

    async def download(self, link: Link) -> Download:
        """The ``GET`` of a download link (section 3 ``downloadFileContent``)."""
        ...


def _list_file(size: int) -> CreateRunFile:
    """A step output list reserved as a file of the caller's own run (M09 P4S-18)."""
    return CreateRunFile(name="step-outputs.jsonl", content_type="application/x-ndjson", size=size)


@register_suite
class M18OrchestratorFilesSuite(ContractSuite):
    """``FilesInternalV1`` for ``oaf-orchestrator`` (oaf-kernel#221): a step output list over the
    run's ``item_reference_threshold_mb``, stored as a file of the run and read back by reference
    (M09 ``ItemsRef``, P4S-18). ``harness`` is an ``M18OrchestratorFilesHarness``.

    The three operations and their narrowing are the runner's, unchanged -- no new row, no new
    cap, bytes through the ``PUT`` and ``GET`` links -- so these names add what the runner's
    cannot: that the **orchestrator** is admitted, for files of its own run only. Every refusal is
    paired with the same call admitted for the caller's own run, so a refusal cannot pass because
    nothing works at all.
    """

    async def _stored_list(
        self, harness: M18OrchestratorFilesHarness, tenant: str, data: bytes = ITEM_LIST
    ) -> tuple[str, TenantContext, FileMeta]:
        run = await harness.run(tenant)
        ctx = await harness.run_context(tenant, run)
        api = harness.internal()
        created = await _as(ctx, lambda: api.create_run_file(_list_file(len(data))))
        stored = await harness.upload(created.upload, data)
        return run, ctx, stored

    async def test_orchestrator_stores_and_reads_back_a_list_of_its_own_run(
        self, harness: M18OrchestratorFilesHarness
    ) -> None:
        """The whole round trip M09 needs for an ``ItemsRef``: reserve a file of the run, send the
        bytes through the upload link, then read the same bytes back through a download link."""
        run = await harness.run(TENANT_A)
        ctx = await harness.run_context(TENANT_A, run)
        api = harness.internal()
        created = await _as(ctx, lambda: api.create_run_file(_list_file(len(ITEM_LIST))))
        assert created.file.owner == run_owner(run)  # the credential's run, not a request field
        assert created.file.state == "pending"
        assert created.upload.method == "PUT"

        stored = await harness.upload(created.upload, ITEM_LIST)
        assert (stored.id, stored.state, stored.size) == (
            created.file.id,
            "stored",
            len(ITEM_LIST),
        )
        # What M09 keeps in the ``ItemsRef`` is the file id and the size; both read back.
        meta = await _as(ctx, lambda: api.get_file(GetFile(file_id=stored.id)))
        assert (meta.id, meta.owner, meta.state, meta.size) == (
            stored.id,
            run_owner(run),
            "stored",
            len(ITEM_LIST),
        )
        link = await _as(ctx, lambda: api.issue_download_link(IssueDownloadLink(file_id=stored.id)))
        assert link.method == "GET"
        assert (await harness.download(link)).data == ITEM_LIST

    async def test_orchestrator_list_of_another_run_is_not_found(
        self, harness: M18OrchestratorFilesHarness
    ) -> None:
        """A run credential reaches its own run's list and no other run's, in the same tenant."""
        _, sibling_ctx, sibling = await self._stored_list(harness, TENANT_A, b'{"id":9}\n')
        _, ctx, mine = await self._stored_list(harness, TENANT_A)
        api = harness.internal()
        assert (await _as(ctx, lambda: api.get_file(GetFile(file_id=mine.id)))).id == mine.id
        for foreign in (sibling.id, "fil_" + "0" * 32):
            read = GetFile(file_id=foreign)
            link = IssueDownloadLink(file_id=foreign)
            assert await _code_as(ctx, partial(api.get_file, read)) == "file.not_found", foreign
            assert await _code_as(ctx, partial(api.issue_download_link, link)) == (
                "file.not_found"
            ), foreign
        # The sibling run reads its own: the refusal is about the caller, not the file.
        assert (
            await _as(sibling_ctx, lambda: api.get_file(GetFile(file_id=sibling.id)))
        ).id == sibling.id

    async def test_orchestrator_list_of_another_tenant_is_not_found(
        self, harness: M18OrchestratorFilesHarness
    ) -> None:
        """Another tenant's list is ``file.not_found``, the same answer as a file that is not
        there at all, so the two cannot be told apart (RLS, ADR 0006 rule 1)."""
        _, theirs_ctx, theirs = await self._stored_list(harness, TENANT_B, b'{"id":7}\n')
        _, ctx, mine = await self._stored_list(harness, TENANT_A)
        api = harness.internal()
        assert (await _as(ctx, lambda: api.get_file(GetFile(file_id=mine.id)))).id == mine.id
        read, link = GetFile(file_id=theirs.id), IssueDownloadLink(file_id=theirs.id)
        assert await _code_as(ctx, partial(api.get_file, read)) == "file.not_found"
        assert await _code_as(ctx, partial(api.issue_download_link, link)) == "file.not_found"
        # Tenant B's own run still reads it.
        assert (
            await _as(theirs_ctx, lambda: api.get_file(GetFile(file_id=theirs.id)))
        ).id == theirs.id


# --- one key, one file (OpenAgenticFramework#655) -------------------------------------------------

WRITE_KEY_SUITE = "M18WriteKeySuite"
WRITE_KEY = "a" * 64
KEYED = b'{"planted":1}'

#: Contract M18 section 7's names of this amendment, in order; the upload under way is the second
#: half of the superseding one.
WRITE_KEY_NAMES = (
    "test_a_write_key_reserves_the_same_file_again",
    "test_a_repeated_reserve_supersedes_the_earlier_link",
    "test_a_repeated_reserve_supersedes_an_upload_under_way",
    "test_a_stored_write_key_is_already_uploaded_with_its_file_id",
    "test_a_write_key_with_another_name_type_or_size_is_refused",
    "test_a_write_key_is_its_owners_and_free_after_a_delete",
    "test_a_write_key_is_for_a_run_credential_only",
)


class M18WriteKeyHarness(ContractHarness, Protocol):
    """The steps ``M18WriteKeySuite`` drives: ``create_file`` under a credential of the test's
    choosing, and ``M18Harness``'s own steps, so a harness of that suite adds one method."""

    async def run(self, tenant: str, *, started_by: str = "usr_planted") -> str: ...
    async def run_context(self, tenant: str, run_id: str) -> TenantContext: ...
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
        """``create_file`` under ``ctx``."""
        ...

    async def redeem(self, link: Link, *, secret: str | None = None) -> Redemption: ...
    def complete_upload(self, redeemed: Redemption, file_id: str, data: bytes) -> Any: ...
    async def complete_upload_while(
        self,
        redeemed: Redemption,
        file_id: str,
        data: bytes,
        meanwhile: Callable[[], Awaitable[None]],
    ) -> FileMeta:
        """``complete_upload``, with ``meanwhile`` run while it is under way: after every check
        made before the bytes, and before the file's row is written."""
        ...

    async def read(self, file_id: str, *, tenant: str) -> bytes: ...
    async def get(self, file_id: str, *, tenant: str) -> FileMeta: ...
    async def delete(self, file_id: str, *, tenant: str) -> None: ...
    async def events(self) -> Sequence[Event]: ...


@register_suite
class M18WriteKeySuite(ContractSuite):
    """Contract M18 *Amendments (2026-11-28, OpenAgenticFramework#655)*. ``harness`` is an
    ``M18WriteKeyHarness``. Every refusal is paired with the same call admitted."""

    async def _reserve(
        self, harness: M18WriteKeyHarness, run: str, **asked: Any
    ) -> tuple[FileMeta, Link]:
        ctx = await harness.run_context(TENANT_A, run)
        asked.setdefault("write_key", WRITE_KEY)
        return await harness.create_as(ctx, OwnerRef(kind="run", id=run), **asked)

    async def _refused(self, step: Awaitable[Any]) -> ApiError:
        with pytest.raises(ApiError) as refused:
            await step
        return refused.value

    async def _store(self, harness: M18WriteKeyHarness, link: Link, file_id: str) -> FileMeta:
        redeemed = await harness.redeem(link)
        stored: FileMeta = await harness.complete_upload(redeemed, file_id, KEYED)
        return stored

    async def test_a_write_key_reserves_the_same_file_again(
        self, harness: M18WriteKeyHarness
    ) -> None:
        run = await harness.run(TENANT_A)
        first, _ = await self._reserve(harness, run)
        again, link = await self._reserve(harness, run)
        assert (again.id, again.state) == (first.id, "pending")
        assert (await self._store(harness, link, again.id)).state == "stored"
        assert await harness.read(first.id, tenant=TENANT_A) == KEYED
        # The control: without a key, and under another key, each reserve is its own file.
        others = [
            (await self._reserve(harness, run, write_key=key))[0].id
            for key in (None, None, "other")
        ]
        assert len({first.id, *others}) == 4
        # Two first reserves at once make one file.
        racing = await harness.run(TENANT_A)
        made = await asyncio.gather(*(self._reserve(harness, racing) for _ in range(4)))
        assert len({meta.id for meta, _ in made}) == 1

    async def test_a_repeated_reserve_supersedes_the_earlier_link(
        self, harness: M18WriteKeyHarness
    ) -> None:
        run = await harness.run(TENANT_A)
        pending, old = await self._reserve(harness, run)
        _, redeemed_link = await self._reserve(harness, run)
        redeemed = await harness.redeem(redeemed_link)  # before the reserve that supersedes it
        _, new = await self._reserve(harness, run)
        # Unused, and redeemed with its upload still to complete: neither stores any more.
        refused = await self._refused(self._store(harness, old, pending.id))
        assert refused.code == "file.already_uploaded"
        refused = await self._refused(harness.complete_upload(redeemed, pending.id, KEYED))
        assert refused.code == "file.already_uploaded"
        assert (await harness.get(pending.id, tenant=TENANT_A)).state == "pending"
        assert (await self._store(harness, new, pending.id)).state == "stored"

    @pytest.mark.parametrize("newer_stores_first", [False, True])
    async def test_a_repeated_reserve_supersedes_an_upload_under_way(
        self, harness: M18WriteKeyHarness, newer_stores_first: bool
    ) -> None:
        """The earlier upload is writing when the key is reserved again, and the newer one may even
        have stored: the earlier stores nothing, and the file is the newer's bytes, stored once."""
        run = await harness.run(TENANT_A)
        pending, link = await self._reserve(harness, run)
        old = await harness.redeem(link)
        newer: list[Link] = []

        async def reserved_again() -> None:
            newer.append((await self._reserve(harness, run))[1])
            if newer_stores_first:
                await self._store(harness, newer[0], pending.id)

        older = b"x" * len(KEYED)
        refused = await self._refused(
            harness.complete_upload_while(old, pending.id, older, reserved_again)
        )
        assert refused.code == "file.link_invalid"
        if not newer_stores_first:
            assert (await harness.get(pending.id, tenant=TENANT_A)).state == "pending"
            await self._store(harness, newer[0], pending.id)
        assert await harness.read(pending.id, tenant=TENANT_A) == KEYED
        stored = [e for e in await harness.events() if e.type == "file.file.stored"]
        assert [e.payload["file_id"] for e in stored] == [pending.id]

    async def test_a_stored_write_key_is_already_uploaded_with_its_file_id(
        self, harness: M18WriteKeyHarness
    ) -> None:
        run = await harness.run(TENANT_A)
        pending, link = await self._reserve(harness, run)
        await self._store(harness, link, pending.id)
        refused = await self._refused(self._reserve(harness, run))
        assert (refused.code, refused.status) == ("file.already_uploaded", 409)
        assert refused.details == {"file_id": pending.id}

    @pytest.mark.parametrize("stored", [False, True])
    @pytest.mark.parametrize(
        "other", [{"name": "other.json"}, {"content_type": "text/plain"}, {"max_size": 1}]
    )
    async def test_a_write_key_with_another_name_type_or_size_is_refused(
        self, harness: M18WriteKeyHarness, other: dict[str, Any], stored: bool
    ) -> None:
        run = await harness.run(TENANT_A)
        pending, link = await self._reserve(harness, run)
        if stored:
            await self._store(harness, link, pending.id)
        before = await harness.get(pending.id, tenant=TENANT_A)
        refused = await self._refused(self._reserve(harness, run, **other))
        assert (refused.code, refused.status) == ("request.validation", 400)
        assert await harness.get(pending.id, tenant=TENANT_A) == before
        if not stored:  # the refusal superseded nothing
            assert (await self._store(harness, link, pending.id)).state == "stored"

    async def test_a_write_key_is_its_owners_and_free_after_a_delete(
        self, harness: M18WriteKeyHarness
    ) -> None:
        run, other = await harness.run(TENANT_A), await harness.run(TENANT_A)
        first, link = await self._reserve(harness, run)
        theirs, _ = await self._reserve(harness, other)
        assert theirs.id != first.id
        await self._store(harness, link, first.id)
        await harness.delete(first.id, tenant=TENANT_A)
        again, _ = await self._reserve(harness, run)
        assert again.state == "pending" and again.id not in (first.id, theirs.id)

    async def test_a_write_key_is_for_a_run_credential_only(
        self, harness: M18WriteKeyHarness
    ) -> None:
        run = await harness.run(TENANT_A)
        owner = OwnerRef(kind="run", id=run)
        kinds: tuple[CredentialKind, ...] = ("session", "api_key", "delegation")
        for kind in kinds:
            other = await harness.context(TENANT_A, kind, "admin")
            refused = await self._refused(harness.create_as(other, owner, write_key=WRITE_KEY))
            assert (refused.code, refused.status) == ("request.validation", 400), kind
            # The control: the same credential reserves without a key.
            assert (await harness.create_as(other, owner, write_key=None))[0].state == "pending"
        for bad in ("", "k" * (WRITE_KEY_MAX + 1)):
            refused = await self._refused(self._reserve(harness, run, write_key=bad))
            assert refused.code == "request.validation"
        # The control: the longest key under the run.
        longest, _ = await self._reserve(harness, run, write_key="k" * WRITE_KEY_MAX)
        assert longest.state == "pending"
