# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""M18 Files & artifacts: contract section 2, the object store and the link format.

Source: ``docs/architecture/contracts/M18-files.md`` in the glue repository, sections 1, 2, 5 and 6,
with the phase 2 amendments of 2026-11-03 (Task 0h: P2-G13 the link-signing key, P2-G14 a pinned
artifact after its run, P2-G15 summary-only artifacts, P2-G27 segments, key cache, quotas and grace,
P2-G28 bandwidth). M18 itself runs in ``oaf-api``; what lives here is what the contract's header
places here — the ``ObjectStore`` interface, the link format and the fake.

Two things in this module are formats rather than types, and both exist so that the fake, the
local-disk adapter and the S3-compatible adapter cannot disagree about them:

* **Segment encryption** (ADR 0006 rule 2). A file is encrypted in ``SEGMENT_BYTES`` segments under
  its own data key from ``M03.create_file_key``. The nonce is the segment number and the associated
  data binds tenant, file, segment number and a final-segment flag, so a segment that is moved,
  reordered, truncated or taken from another tenant's file fails to decrypt rather than
  decoding to the wrong bytes. ``segment_nonce`` and ``segment_aad`` are that binding.
* **Links** (ADR 0006 rule 6, ruling R27, Ruling (2026-10-29) T9). A link is a ``file_links``
  row id, a 256-bit secret and a signature over the row's own fields, carried in the URL and
  nothing else.
  ``sign_link`` and ``link_signature_matches`` are that signature; the secret is compared by its
  sha256 (``link_secret_hash``), and the row, not the URL, is the authority on method and expiry.

``FilesInternalV1`` is the internal declaration (``/internal/m18/v1/...``, oaf-kernel#181): the
three operations ``oaf-runner`` calls under a run's credential to store and read back a paused run's
workspace snapshot (M10 section 2 *Workspace*). The adapter carries JSON bodies only, so the bytes
never cross it: the caller reserves a file of its own run and gets a single-use upload link, and
reads a stored file back through a download link. Both links point at M18's own content routes,
which already stream, encrypt and bound the bytes. ``oaf-orchestrator`` calls the same three
(oaf-kernel#221) for a step output list over the run's ``item_reference_threshold_mb``, which M09
carries by reference as an ``ItemsRef`` (P4S-18) instead of inline. ``store_file``
(oaf-kernel#213) is the fourth: ``oaf-triggers``' email-intake job storing an inbound message's
attachment as a file of its own trigger, under the job credential bound to that firing (ruling R6).

The protocols are the contract's section 2 verbatim. ``ObjectStore.purge_prefix`` takes a tenant id
rather than a resolved tenant because it is reachable only from ``purge_deleted_tenants``, whose id
comes from ``oaf.claim_tenant_purge()`` and never from a caller.
"""

import hashlib
import hmac
import secrets
from collections.abc import AsyncIterator
from datetime import datetime, timedelta
from typing import Literal, Protocol

from pydantic import Base64Bytes, BaseModel, ConfigDict, Field, field_validator, model_validator

from oaf_kernel.context import TenantContext
from oaf_kernel.internal.contract import DEFAULT_MAX_BODY_BYTES, contract, operation
from oaf_kernel.pagination import Page, PageParams

__all__ = [
    "FileRef",
    "DOWNLOAD_DISPOSITION",
    "DOWNLOAD_HEADERS",
    "ERROR_CODES",
    "FILE_ID_PREFIX",
    "KEY_CACHE_SECONDS",
    "LINK_ID_PREFIX",
    "LINK_MAX_LIFETIME",
    "WRITE_KEY_MAX",
    "LINK_SECRET_BYTES",
    "LINK_SIGNING_SECRET_ID",
    "NOSNIFF",
    "PURGE_GRACE",
    "SEGMENT_BYTES",
    "BackupTarget",
    "FileMeta",
    "CreateRunFile",
    "INSTALLATION_CHUNK_MAX_BYTES",
    "GetInstallationObjectForRun",
    "InstallationObjectChunk",
    "FileState",
    "Files",
    "FilesInternalV1",
    "FilesMaintenance",
    "GetFile",
    "GrantRunFiles",
    "MAX_GRANTED_RUN_FILES",
    "RunFilesGranted",
    "INTAKE_FILE_MAX_BYTES",
    "STORE_INTAKE_FILE_MAX_BODY_BYTES",
    "StoreIntakeFile",
    "InstallationObject",
    "InstallationObjectKind",
    "InstallationObjects",
    "IssueDownloadLink",
    "Link",
    "LinkMethod",
    "ObjectBackupReport",
    "ObjectHead",
    "ObjectRestoreReport",
    "ObjectStore",
    "OwnerKind",
    "OwnerRef",
    "PurgeHealth",
    "RunFileCreated",
    "SweepReport",
    "TenantIds",
    "installation_object_key",
    "link_secret_hash",
    "link_signature_matches",
    "new_link_secret",
    "segment_aad",
    "segment_nonce",
    "sign_link",
    "tenant_object_key",
]

# --- the numbers the contract fixes ------------------------------------------------------------

# ADR 0006 rule 6 and fix round 2: a link lasts at most fifteen minutes, whatever is asked for.
#: The longest ``create_file`` ``write_key`` (OpenAgenticFramework#655).
WRITE_KEY_MAX = 200
LINK_MAX_LIFETIME = timedelta(minutes=15)
# P2-G27: 64 KiB segments, fixed per file once written; a 60 s key cache; grace 24 h.
SEGMENT_BYTES = 64 * 1024
KEY_CACHE_SECONDS = 60
PURGE_GRACE = timedelta(hours=24)
# Fix round 2: the link secret is 256 bits, stored only as its sha256 (`file_links.secret_hash`).
LINK_SECRET_BYTES = 32
# P2-G13: the installation secret that signs links, created by `oaf-admin first-boot`.
LINK_SIGNING_SECRET_ID = "m18_link_signing_key"
# ADR 0006 rule 6: every download carries both, and no bucket URL is ever presigned.
DOWNLOAD_DISPOSITION = "attachment"
NOSNIFF = "nosniff"
DOWNLOAD_HEADERS: dict[str, str] = {
    "Content-Disposition": DOWNLOAD_DISPOSITION,
    "X-Content-Type-Options": NOSNIFF,
}

FILE_ID_PREFIX = "fil"
LINK_ID_PREFIX = "lnk"

# Contract section 5. `file.storage_refused` is the adapter's wall refusal (tenants disagree, wrong
# prefix, path escape): logged and alerted as a defect, with only the generic message to the caller.
ERROR_CODES: dict[str, int] = {
    "file.not_found": 404,
    "file.owner_not_found": 404,
    "file.owner_kind_invalid": 400,
    "file.too_large": 413,
    "file.size_mismatch": 400,
    "file.link_invalid": 403,
    "file.not_uploaded": 409,
    "file.already_uploaded": 409,
    "file.range_invalid": 416,
    "file.integrity_failed": 500,
    "file.storage_unavailable": 503,
    "file.storage_refused": 500,
    "installation_object.not_found": 404,
    "installation_object.not_pinned": 403,
}

# --- models (section 2) ------------------------------------------------------------------------

# The nine owner kinds. The last five are M14 bundles (phase 5), M2's owner export (phase 2), M5's
# tenant-private extension archives (phase 3) and OpenAPI documents (phase 4).
OwnerKind = Literal[
    "run",
    "agent",
    "workflow",
    "trigger",
    "installation",
    "template",
    "tenant_export",
    "extension_package",
    "openapi_import",
]
FileState = Literal["pending", "stored", "tombstoned"]
LinkMethod = Literal["GET", "PUT"]
InstallationObjectKind = Literal["extension_archive", "extension_signature", "builtin_package"]


class FileRef(BaseModel):
    """A file inside an item (M09 P4S-18): an M18 file of the run, carried by reference, never
    inline. Serialised with the key ``$file`` (``model_dump(by_alias=True)``). M09's contract
    names it and ``oaf_kernel.contracts.m09_orchestrator`` re-exports it; it lives here, in a
    module that imports no other contract, so M11 can use it without an import cycle through M09
    and M08."""

    model_config = ConfigDict(
        frozen=True, extra="forbid", hide_input_in_errors=True, populate_by_name=True
    )

    file_id: str = Field(alias="$file")  # file_…
    name: str
    content_type: str
    size: int = Field(ge=0)  # bytes


class OwnerRef(BaseModel):
    """What a file belongs to. Names, owners and paths from callers are metadata only (rule 2)."""

    model_config = ConfigDict(frozen=True)

    kind: OwnerKind
    id: str


class FileMeta(BaseModel):
    model_config = ConfigDict(frozen=True)

    id: str
    owner: OwnerRef
    name: str
    content_type: str
    size: int
    state: FileState
    pinned: bool
    expires_at: datetime | None  # from the owner's retention; null is no expiry
    created_at: datetime


class Link(BaseModel):
    """One ``file_links`` row as the caller sees it: never the secret hash, never the issuer."""

    model_config = ConfigDict(frozen=True)

    url: str
    method: LinkMethod
    expires_at: datetime


class InstallationObject(BaseModel):
    """Installation scope: no ``tenant_id``, outside tenant RLS (ADR 0006 rule 8)."""

    model_config = ConfigDict(frozen=True)

    kind: InstallationObjectKind
    identity_digest: str
    size: int


class ObjectHead(BaseModel):
    model_config = ConfigDict(frozen=True)

    key: str
    size: int


class SweepReport(BaseModel):
    """One sweep's counts (ADR 0006 rules 4 and 9). Counts only; never a key, a name or a tenant."""

    model_config = ConfigDict(frozen=True)

    tombstoned: int = 0  # expired unpinned files tombstoned in this sweep
    objects_deleted: int = 0  # bytes deleted past the grace
    keys_deleted: int = 0  # `M03.delete_file_key` calls made past the grace
    orphans_removed: int = 0  # keys or objects with no row and no tombstone


class PurgeHealth(BaseModel):
    """Platform health (M13): counts only, so it carries no tenant data."""

    model_config = ConfigDict(frozen=True)

    stalled: int = 0  # tombstones past `deleted_at` + grace + 1 day
    failed_attempts: int = 0


class BackupTarget(BaseModel):
    """Where M17's ``backup`` and ``restore`` commands put objects, still encrypted (6.15)."""

    model_config = ConfigDict(frozen=True)

    uri: str


class ObjectBackupReport(BaseModel):
    model_config = ConfigDict(frozen=True)

    objects: int = 0
    bytes: int = Field(default=0)


class ObjectRestoreReport(BaseModel):
    model_config = ConfigDict(frozen=True)

    objects: int = 0
    bytes: int = Field(default=0)
    missing: int = 0  # rows restored from Postgres whose object did not come back


# --- object keys (ADR 0006 rule 2: never built from caller input) --------------------------------


def tenant_object_key(tenant_id: str, file_id: str) -> str:
    """``tenants/<tenant_id>/<file_id>``. Both parts come from the row, never from a caller."""
    return f"tenants/{tenant_id}/{file_id}"


def installation_object_key(kind: InstallationObjectKind, object_id: str) -> str:
    """``installation/<kind>/<id>``; the id is the identity digest the operator path verified."""
    return f"installation/{kind}/{object_id}"


# --- segment encryption (ADR 0006 rule 2) --------------------------------------------------------


def segment_nonce(index: int) -> bytes:
    """The AES-GCM nonce for segment ``index``: the segment number, 96 bits, big-endian.

    The nonce is the segment number and nothing else, so two segments of one file can never share
    one, and a segment carried to another offset is decrypted under the wrong nonce.
    """
    if index < 0:
        raise ValueError("segment index must not be negative")
    return index.to_bytes(12, "big")


def segment_aad(tenant_id: str, file_id: str, index: int, *, final: bool) -> bytes:
    """Associated data binding tenant, file, segment number and the final-segment flag.

    Truncation is what the flag is for: without it, dropping the last segments leaves a shorter
    file that still decrypts. With it, the segment that ends the stream says so inside the seal.
    """
    return f"{tenant_id}\x1f{file_id}\x1f{index}\x1f{'final' if final else 'more'}".encode()


# --- the link format (ADR 0006 rule 6; R27; Ruling (2026-10-29) T9) -------------------------------


def new_link_secret() -> str:
    """A fresh 256-bit link secret, URL-safe. Only its sha256 is stored (fix round 2)."""
    return secrets.token_urlsafe(LINK_SECRET_BYTES)


def link_secret_hash(secret: str) -> str:
    """``file_links.secret_hash``: sha256 of the link secret, hex."""
    return hashlib.sha256(secret.encode()).hexdigest()


def sign_link(
    signing_key: bytes,
    *,
    link_id: str,
    file_id: str,
    tenant_id: str,
    method: LinkMethod,
    expires_at: datetime,
    max_size: int | None = None,
) -> str:
    """The signature carried in the URL, over the row's own fields.

    The signature is defence in depth, not the authority: redemption re-reads the ``file_links``
    row and verifies the secret inside ``oaf.redeem_file_link``, so a forged or altered URL is
    ``file.link_invalid`` even where the signature is never checked (R27).
    """
    message = "\x1f".join(
        (
            link_id,
            file_id,
            tenant_id,
            method,
            expires_at.isoformat(),
            "" if max_size is None else str(max_size),
        )
    )
    return hmac.new(signing_key, message.encode(), hashlib.sha256).hexdigest()


def link_signature_matches(
    signing_key: bytes,
    signature: str,
    *,
    link_id: str,
    file_id: str,
    tenant_id: str,
    method: LinkMethod,
    expires_at: datetime,
    max_size: int | None = None,
) -> bool:
    """Constant-time comparison of ``signature`` against ``sign_link`` of the same fields."""
    expected = sign_link(
        signing_key,
        link_id=link_id,
        file_id=file_id,
        tenant_id=tenant_id,
        method=method,
        expires_at=expires_at,
        max_size=max_size,
    )
    return hmac.compare_digest(expected, signature)


# --- protocols (section 2) -----------------------------------------------------------------------


class Files(Protocol):
    async def create_file(
        self,
        ctx: TenantContext,
        owner: OwnerRef,
        name: str,
        content_type: str,
        max_size: int,
        write_key: str | None = None,
    ) -> tuple[FileMeta, Link]:
        """Reserve a file for an owner the caller can see and return its upload link.

        With a ``write_key`` (1 to ``WRITE_KEY_MAX`` characters, a ``run`` credential only;
        OpenAgenticFramework#655) the owner has one live file per key. A repeat of a pending key
        reserves the same file, and its fresh link supersedes every earlier one; a stored key is
        ``file.already_uploaded`` with ``details.file_id``; another name, content type or size
        under the key is ``request.validation``."""
        # Kinds: session, api_key, run (owner must be the caller's own run), delegation.
        ...

    async def store_file(
        self,
        ctx: TenantContext,
        owner: OwnerRef,
        name: str,
        content_type: str,
        data: AsyncIterator[bytes],
    ) -> FileMeta:
        """Store bytes a platform module streams (outputs over 10 MB, snapshots, attachments)."""
        # Kinds: session, api_key, run, job (M11's email-intake job, ruling R6).
        ...

    async def get_file(self, ctx: TenantContext, file_id: str) -> FileMeta:
        """One file's metadata; another tenant's file is "not found"."""
        ...

    async def list_files(
        self, ctx: TenantContext, owner: OwnerRef, page: PageParams
    ) -> Page[FileMeta]:
        """An owner's files, e.g. a run's artifacts."""
        ...

    def open_file(
        self, ctx: TenantContext, file_id: str, byte_range: tuple[int, int] | None
    ) -> AsyncIterator[bytes]:
        """Stream decrypted bytes to a platform module.

        Declared ``def`` returning an ``AsyncIterator`` rather than section 2's ``async def``: an
        async generator is typed that way, so the implementation and the fake can match it. The
        three other streaming declarations in this module are written the same way."""
        ...

    async def issue_download_link(self, ctx: TenantContext, file_id: str) -> Link:
        """A short-lived download link pointing at M18, after the owner permission check."""
        ...

    async def issue_upload_link(self, ctx: TenantContext, file_id: str) -> Link:
        """A fresh upload link for a pending file."""
        ...

    async def pin_file(self, ctx: TenantContext, file_id: str) -> FileMeta:
        """Keep a file past its owner's retention."""
        ...

    async def unpin_file(self, ctx: TenantContext, file_id: str) -> FileMeta:
        """Let a file follow its owner's retention again."""
        ...

    async def delete_file(self, ctx: TenantContext, file_id: str) -> None:
        """Tombstone a file now; bytes and key go after the grace period."""
        ...

    async def delete_owner_files(self, ctx: TenantContext, owner: OwnerRef) -> int:
        """Tombstone every file of an owner being deleted (pinned ones too); returns how many."""
        ...

    async def set_owner_expiry(
        self, ctx: TenantContext, owner: OwnerRef, expires_at: datetime | None
    ) -> int:
        """Set the retention expiry of an owner's unpinned files (M9 at run end)."""
        ...

    async def sweep_tenant(self, ctx: TenantContext) -> SweepReport:
        """One tenant's sweep: tombstone expired files, delete past the grace, reconcile."""
        # Kinds: job only (ADR 0006 rule 9).
        ...


class InstallationObjects(Protocol):
    async def put_installation_object(
        self, kind: InstallationObjectKind, identity_digest: str, data: AsyncIterator[bytes]
    ) -> InstallationObject:
        """Store signed code by identity digest. No tenant credential can write here."""
        ...

    def get_installation_object_for_run(
        self, ctx: TenantContext, kind: InstallationObjectKind, identity_digest: str
    ) -> AsyncIterator[bytes]:
        """Serve an archive to a run only if its pinned packages name that digest."""
        # Kinds: run.
        ...


class FilesMaintenance(Protocol):
    """Installation-scoped; M18's maintenance role, which holds no tenant credential."""

    async def purge_deleted_tenants(self) -> int:
        """Claim each tombstone past its grace, ``purge_prefix`` its bytes, complete the claim."""
        ...

    async def sweep_installation(self) -> SweepReport:
        """Remove unreferenced objects under ``installation/`` only."""
        ...

    async def purge_health(self) -> PurgeHealth:
        """Platform health: stalled tombstones and failed attempts; counts only."""
        ...

    async def purge_grace(self) -> timedelta:
        """The grace before tombstoned bytes and keys are deleted (M17's backup window < this)."""
        ...

    async def backup_objects(self, destination: BackupTarget) -> ObjectBackupReport:
        """Copy every stored object (still encrypted) to the backup destination, after Postgres."""
        ...

    async def restore_objects(self, source: BackupTarget) -> ObjectRestoreReport:
        """Restore objects onto a fresh install and reconcile them against the restored rows."""
        ...


class TenantIds(Protocol):
    async def is_tenant_id_tombstoned(self, tenant_id: str) -> bool:
        """M2 at tenant creation: refuse an id that has a tombstone (ADR 0006 A6).

        The argument is a new id being checked, never where a call acts.
        """
        ...


class ObjectStore(Protocol):
    """The adapter interface; only M18 holds an adapter.

    ``resolved_tenant`` is the adapter's second, independent tenant source — the API-resolved
    tenant, or under a job credential the tenant from the dequeue result. The adapter refuses
    unless it equals the database-derived tenant and the key starts with ``tenants/<that tenant>/``
    (ADR 0006 rule 4); on local disk it also refuses ``..``, symlinks and anything outside the
    tenant's directory.
    """

    async def put(self, resolved_tenant: str, key: str, data: AsyncIterator[bytes]) -> None:
        """Streaming write."""
        ...

    def get(
        self, resolved_tenant: str, key: str, byte_range: tuple[int, int] | None
    ) -> AsyncIterator[bytes]:
        """Streaming read, with ranges."""
        ...

    async def head(self, resolved_tenant: str, key: str) -> ObjectHead:
        """Size and existence."""
        ...

    async def delete(self, resolved_tenant: str, key: str) -> None:
        """Delete one object."""
        ...

    def list(self, resolved_tenant: str, prefix: str) -> AsyncIterator[str]:
        """Keys under a prefix, for the sweeper."""
        ...

    async def purge_prefix(self, tenant_id: str) -> int:
        """Delete-only purge of a deleted tenant; the id comes from ``oaf.claim_tenant_purge()``."""
        ...


# --- the internal declaration (oaf-kernel#181) ---------------------------------------------------
#
# M18 runs in ``oaf-api``, so most callers use the in-process ``Files``. ``oaf-runner`` is a
# separate process: it stores a paused long-lived run's workspace snapshot as a file of the run
# and reads it back at resume (M10 section 2 *Workspace*), under the run's own credential. These
# three operations are what it needs, for kind ``run`` only.
#
# ``oaf-orchestrator`` is the second caller of the same three (oaf-kernel#221). A step whose
# output list for a port exceeds the run's ``item_reference_threshold_mb`` is not carried inline:
# M09 stores it as JSON Lines in a file of the run and passes an ``ItemsRef`` (P4S-18), which
# ``get_step_items`` reads back. That is this same reserve-upload-download round trip over the
# same rows, under the same run credential, so it is a caller and not a new operation: no new
# model, no new cap, and the bytes still never cross the adapter. Nothing about the rows changes
# for the runner, and the orchestrator is admitted nowhere else -- in particular not to
# ``store_file``, whose binding is M11's firing (ruling R6).
#
# **Every operation reaches files of the caller's own run and nothing else.** The run is the
# credential's (``ctx.actor.id`` of a ``run`` credential), never a request field:
#
# * ``create_run_file`` takes no owner. The file it reserves is owned by
#   ``OwnerRef(kind="run", id=<the caller's run>)``, so no request can name another run, another
#   owner kind or another tenant.
# * ``get_file`` and ``issue_download_link`` answer ``file.not_found`` for a file of another tenant
#   (RLS, ADR 0006 rule 1), of another run of the same tenant, and of any owner that is not a run,
#   even one the run's version pins, which the in-process ``Files`` would admit for a run (rule 7).
#   The narrowing is this declaration's, so a caller holding a run's credential reads that run's
#   files only -- the runner its snapshot, the orchestrator its item lists.
#
# **Bytes go through links, not through the adapter.** The internal adapter carries one JSON body
# each way. A workspace archive is bounded only by the installation's largest workspace, and an
# item list only by how much a step returned, so neither is sent as base64 in a body:
# ``create_run_file`` answers a ``PUT`` link (single use, at most
# ``LINK_MAX_LIFETIME``, ``max_size`` the declared ``size``, refused unless the body is exactly that
# size) and ``issue_download_link`` a ``GET`` link. The caller sends both from its own process to
# M18's content routes (section 3 ``uploadFileContent`` and ``downloadFileContent``), never from a
# box and never through the broker. Each link is bound to the run credential that issued it and dies
# with it. This is why neither caller needs a size cap of its own: the link carries the bound.
#
# **Expiry is the run's.** Nothing here sets one: M18 derives a run-owned file's ``expires_at`` from
# the owning run (null while it is live, then its ``retain_until``, which M9 pushes with
# ``set_owner_expiry``), so a snapshot expires with its run (oaf-kernel#178).
#
# **Both link operations are ``returns_secret``** (ADR 0020 amendment 7): a link URL carries its
# 256-bit secret, which M18 itself stores only as a sha256. So the answer is never deduplicated
# (an idempotency row would store the secret), and neither the request nor the answer is logged.
# They are **not mutating**, for ``M10.proxy_fetch``'s reason: an operation that is never
# deduplicated gains nothing from a key. A repeat reserves a second pending file of the run, or
# issues a second link, and either expires with the run or within 15 minutes.


class _Model(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")


class CreateRunFile(_Model):
    """Reserve a file of the caller's own run. No owner field: the run is the credential's."""

    name: str = Field(min_length=1, max_length=255)
    content_type: str = Field(min_length=1, max_length=255)
    # The exact number of bytes the upload will carry: the link's ``max_size``, and the size the
    # upload must match (``file.size_mismatch``).
    size: int = Field(ge=0, strict=True)


class RunFileCreated(_Model):
    """``create_file``'s pair as one model: the pending file and its single-use upload link."""

    file: FileMeta
    upload: Link


class GetFile(_Model):
    file_id: str = Field(min_length=1)


class IssueDownloadLink(_Model):
    file_id: str = Field(min_length=1)


# --- files handed to one run by its start (oaf-box#16) --------------------------------------------
#
# A run reads its own run's files over the listener, and nothing else. A person who starts a run
# with a file in its input (``{"$file": ...}``, a ``FileRef``) gives that run the file: M9 calls
# ``grant_run_files`` under the starter's own credential before the run's row exists, and M18
# admits it only for files that credential may read now, ``stored``. From then on ``get_file`` and
# ``issue_download_link`` answer that run for those files as for its own. Nothing else changes:
# the file keeps its owner and its expiry, only the run named gains it, and the grant goes with it.
#
# **A person's credential grants what the person may read; a run's grants what the run may read**
# (oaf-orchestrator#40). M9 calls it under a ``run`` credential when that run starts a child whose
# input names a file, so a workflow's agent step can read the file its workflow was started with.
# A run cannot widen anything this way: it hands on only a file of its own, one of a child it waits
# for, or one that was handed to it. Never a ``job`` or a trigger's firing, so a webhook body or an
# email that names a ``$file`` of the tenant gives its run nothing, and that run cannot hand the
# file down either: no person checked it. ``orchestrator`` is the only caller, so a box cannot ask.
#
# **The run is named by the request** because it does not exist yet. A grant for an id no run ever
# takes is inert. Whoever grants can only grant what they could read and hand over anyway.

#: The most files one start may hand to its run.
MAX_GRANTED_RUN_FILES = 20


class GrantRunFiles(_Model):
    """The files of a run's input that its starter hands to it."""

    run_id: str = Field(min_length=1, max_length=64)
    file_ids: tuple[str, ...] = Field(min_length=1, max_length=MAX_GRANTED_RUN_FILES)

    @field_validator("file_ids")
    @classmethod
    def _once_each(cls, value: tuple[str, ...]) -> tuple[str, ...]:
        if len(set(value)) != len(value):
            raise ValueError("a file is named once")
        if any(not f for f in value):
            raise ValueError("a file id is not empty")
        return value


class RunFilesGranted(_Model):
    """The files the run may now read, in the order asked."""

    run_id: str
    file_ids: tuple[str, ...]


# --- package objects over the listener (oaf-kernel#185) -------------------------------------------
#
# ``start_box`` mounts each package the box names (ADR 0002 rule 5): its archive, its signatures
# and its publisher certificates, every one an installation object (ADR 0006 rule 8; certificates
# are stored as ``extension_signature`` objects keyed by the sha256 of their bytes, oaf-api#466
# ruling 6).
#
# **The authority is the pinned package, not the object.** M9's pins name a package's identity
# digest, which is the archive's handle but not a signature's or a certificate's. So the request
# names both: ``package_digest``, which must be one of the caller's own run's pins, and the object,
# which must be that package's -- its archive (``identity_digest == package_digest``), or one of its
# ``signature_objects`` or ``certificate_objects`` as M5 recorded them at install (``oaf-api``
# reads that in process; M18 never takes the request's word for it). Anything else is
# ``installation_object.not_pinned``.
#
# **Bytes in bounded chunks.** The adapter carries one JSON body each way, and an installation
# object has no file row for a link to point at. So the runner reads an object in chunks of at most
# ``INSTALLATION_CHUNK_MAX_BYTES``, by offset, until it has ``size`` bytes, and checks the whole
# against ``content_sha256``. The box checks the identity digest and the signatures again (ADR
# 0002).

#: The most bytes one ``get_installation_object_for_run`` answers (base64 in the JSON body).
INSTALLATION_CHUNK_MAX_BYTES = 4 * 1024 * 1024
_SHA256 = r"^sha256:[0-9a-f]{64}$"


class GetInstallationObjectForRun(_Model):
    """One chunk of one object of a package the caller's run pins. No run field: the run is the
    credential's."""

    package_digest: str = Field(pattern=_SHA256)  # the pinned package's identity digest
    kind: InstallationObjectKind
    identity_digest: str = Field(pattern=_SHA256)  # the object's own handle
    offset: int = Field(default=0, ge=0, strict=True)
    length: int = Field(default=INSTALLATION_CHUNK_MAX_BYTES, ge=1, strict=True)

    @model_validator(mode="after")
    def _bounded(self) -> "GetInstallationObjectForRun":
        if self.length > INSTALLATION_CHUNK_MAX_BYTES:
            raise ValueError("a chunk is at most 4 MiB")
        return self


class InstallationObjectChunk(_Model):
    """``data`` is the object's bytes from ``offset``, at most the asked ``length``; empty at or
    past the end. ``size`` and ``content_sha256`` are the whole object's, the same in every chunk,
    so the runner knows when it is done and can check what it assembled."""

    size: int = Field(ge=0)
    offset: int = Field(ge=0)
    content_sha256: str = Field(pattern=r"^[0-9a-f]{64}$")
    data: Base64Bytes


# --- the email-intake job's attachments (oaf-kernel#213) ------------------------------------------
#
# M11's inbound email runs in ``oaf-triggers``: its intake job stores each attachment of an accepted
# message through ``Files.store_file`` under the firing's bound job credential, owner kind
# ``trigger`` (section 2 *Files*: "Kinds: ... job (M11's email-intake job, ruling R6). Callers: ...
# oaf-triggers"; section 7 ``test_intake_job_credential_may_store_attachment_for_its_trigger``).
# This is that call over the listener, for caller ``triggers`` and kind ``job`` only.
#
# **The trigger is the binding's, and the request has to agree with it.** A job credential minted by
# ``oaf.mint_bound_job_credential`` for a firing carries that firing's trigger in its bound scope.
# M18 admits the call only when the credential in scope is bound to a firing of an **email**
# trigger and ``trigger_id`` is that firing's trigger. Anything else is ``auth.forbidden``: a plain
# job (the sweep), a job bound to an OAuth flow or to a webhook, schedule or watcher firing, and a
# job bound to an email firing that names another trigger. The request has no owner field, so it
# cannot name another owner kind; the file is owned by ``OwnerRef(kind="trigger", id=trigger_id)``.
# Another tenant's trigger cannot be named at all: the binding is of the credential's own tenant.
#
# **Bytes in the body, at most ``INTAKE_FILE_MAX_BYTES``.** The intake refuses a message over
# 25 MiB at DATA (M11 ``INBOUND_EMAIL_MAX_BYTES``), so no attachment is larger, and the job holds
# the whole message already. So the attachment travels base64 in the JSON body, and the body cap is
# that, base64 (4/3), plus the JSON around it. Larger than the cap is ``file.too_large`` from the
# handler; a body past ``STORE_INTAKE_FILE_MAX_BODY_BYTES`` never reaches it (413).
#
# **Mutating and deduplicated.** Each call stores a new file. A retry of the same call (the same
# ``Idempotency-Key``) answers the file the first one stored rather than storing a second copy; the
# answer is metadata, never a secret, so it may be kept.

#: The largest attachment the intake job stores: M11's 25 MiB message cap
#: (``INBOUND_EMAIL_MAX_BYTES``).
INTAKE_FILE_MAX_BYTES = 25 * 1024 * 1024
#: The attachment as base64 (34.95 MB) plus the JSON around it, with room: 36 MiB.
STORE_INTAKE_FILE_MAX_BODY_BYTES = 36 * 1024 * 1024


class StoreIntakeFile(_Model):
    """One attachment of an inbound email, stored as a file of the firing's own trigger. No owner
    field: the owner is ``OwnerRef(kind="trigger", id=trigger_id)``, and ``trigger_id`` must be the
    trigger of the firing the job credential is bound to."""

    trigger_id: str = Field(min_length=1)
    name: str = Field(min_length=1, max_length=255)
    content_type: str = Field(min_length=1, max_length=255)
    # Not capped here: past ``INTAKE_FILE_MAX_BYTES`` the handler answers ``file.too_large``.
    data: Base64Bytes


@contract(module="m18", major=1)
class FilesInternalV1(Protocol):
    """M18's internal listener, ``/internal/m18/v1/...`` (ADR 0020), served by ``oaf-api``.

    ``api`` is not a caller: M18 runs in that process, so it calls ``Files`` directly. The first
    three operations reach files of the caller's own run only (see the comment above), for
    ``runner`` -- a paused run's workspace snapshot -- and for ``orchestrator`` -- a step output
    list over the run's threshold, carried as an ``ItemsRef`` (oaf-kernel#221).
    ``get_installation_object_for_run`` (oaf-kernel#185) reaches objects of packages the caller's
    run pins only, and ``store_file`` (oaf-kernel#213) is the email-intake job's, for files of
    its own firing's trigger only. ``grant_run_files`` (oaf-box#16) is M9's, under the
    credential of the person or the run that starts a run, handing the files of the new run's
    input to it."""

    @operation(
        callers=frozenset({"runner", "orchestrator"}),
        kinds=frozenset({"run"}),
        mutating=False,
        errors=("file.owner_not_found", "file.too_large"),
        max_body_bytes=DEFAULT_MAX_BODY_BYTES,
        returns_secret=True,
    )
    async def create_run_file(self, request: CreateRunFile) -> RunFileCreated:
        """``Files.create_file`` for owner ``OwnerRef(kind="run", id=<the caller's run>)``: a
        ``pending`` file with no expiry of its own, and a ``PUT`` link for exactly ``size`` bytes.
        ``file.owner_not_found`` when the caller's run is not found; ``file.too_large`` past the
        installation's file bound."""
        ...

    @operation(
        callers=frozenset({"runner", "orchestrator"}),
        kinds=frozenset({"run"}),
        mutating=False,
        errors=("file.not_found",),
        max_body_bytes=DEFAULT_MAX_BODY_BYTES,
        returns_secret=False,
    )
    async def get_file(self, request: GetFile) -> FileMeta:
        """One file of the caller's own run; ``file.not_found`` for any other file, whichever
        tenant, run or owner it belongs to."""
        ...

    @operation(
        callers=frozenset({"runner", "orchestrator"}),
        kinds=frozenset({"run"}),
        mutating=False,
        errors=("file.not_found", "file.not_uploaded"),
        max_body_bytes=DEFAULT_MAX_BODY_BYTES,
        returns_secret=True,
    )
    async def issue_download_link(self, request: IssueDownloadLink) -> Link:
        """A ``GET`` link to a ``stored`` file of the caller's own run, bound to the run's
        credential; ``file.not_found`` for any other file, ``file.not_uploaded`` for a pending
        one."""
        ...

    @operation(
        callers=frozenset({"runner"}),
        kinds=frozenset({"run"}),
        mutating=False,
        errors=(
            "installation_object.not_found",
            "installation_object.not_pinned",
            "file.integrity_failed",
        ),
        max_body_bytes=DEFAULT_MAX_BODY_BYTES,
        returns_secret=False,
    )
    async def get_installation_object_for_run(
        self, request: GetInstallationObjectForRun
    ) -> InstallationObjectChunk:
        """``InstallationObjects.get_installation_object_for_run`` for M10's ``start_box``
        (oaf-kernel#185): one chunk of an object of a package the caller's own run pins -- its
        archive, a signature or a certificate. ``installation_object.not_pinned`` unless
        ``package_digest`` is one of the run's pins (``M09.get_run_pins`` under the forwarded
        credential) and the object is that package's own; ``installation_object.not_found`` for
        an object that does not exist; ``file.integrity_failed`` when the stored bytes do not
        match the digest recorded at write time."""
        ...

    @operation(
        callers=frozenset({"triggers"}),
        kinds=frozenset({"job"}),
        mutating=True,
        errors=("file.too_large", "file.storage_unavailable", "auth.forbidden"),
        max_body_bytes=STORE_INTAKE_FILE_MAX_BODY_BYTES,
        returns_secret=False,
    )
    async def store_file(self, request: StoreIntakeFile) -> FileMeta:
        """``Files.store_file`` for M11's email-intake job (oaf-kernel#213, ruling R6): one
        attachment, stored as a ``stored`` file of owner ``OwnerRef(kind="trigger",
        id=trigger_id)`` in the credential's tenant, with the ``file.file.stored`` event and the
        audit row ``Files.store_file`` writes. ``auth.forbidden`` unless the job credential is
        bound to a firing of an email trigger and ``trigger_id`` is that firing's trigger;
        ``file.too_large`` past ``INTAKE_FILE_MAX_BYTES``; ``file.storage_unavailable`` when the
        object store is down."""
        ...

    @operation(
        callers=frozenset({"orchestrator"}),
        kinds=frozenset({"session", "api_key", "run"}),
        # Writes, but a repeat changes nothing (a grant is a set), so it needs no deduplication,
        # as ``create_run_file`` does not.
        mutating=False,
        errors=("file.not_found", "file.not_uploaded"),
        max_body_bytes=DEFAULT_MAX_BODY_BYTES,
        returns_secret=False,
    )
    async def grant_run_files(self, request: GrantRunFiles) -> RunFilesGranted:
        """M9's start of a run by a person (oaf-box#16) or of a child by its parent run
        (oaf-orchestrator#40): run ``run_id`` may read these files through
        ``get_file`` and ``issue_download_link`` as its own. All or none: ``file.not_found`` for a
        file the caller may not read (another tenant's, one it cannot see, none at all),
        ``file.not_uploaded`` for a pending one, and then nothing is granted. Granting again is a
        no-op."""
        ...
