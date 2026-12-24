# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""``FakeFiles`` and ``FakeObjectStore``: contract M18 section 6.

Metadata and bytes in memory, partitioned by tenant; a file of another tenant is ``file.not_found``.
Links are real signed tokens with a fake clock, so expiry, method and tenant binding behave as
in the real one, and the link secret is compared by its sha256 exactly as
``file_links.secret_hash`` is.
Encryption is real AES-GCM under a per-file data key, in the segment format of
``oaf_kernel.contracts.m18_files`` — so a segment that is moved, reordered, truncated or taken from
another tenant's file raises ``file.integrity_failed`` here for the same reason it does in the real
module. ``FakeObjectStore`` enforces ADR 0006 rule 4 exactly (tenant agreement, prefix,
``..``, symlinks), so the shared suite can prove its refusals against the fake.

What the fake stands in for rather than calls:

* **M03's file keys.** M3's phase 2 file-key API is not built yet, so the fake mints a data key per
  file and records the ``M03.create_file_key`` and ``M03.delete_file_key`` calls it would make
  (``created_file_keys``, ``deleted_file_keys``). It never hands a key to a caller.
* **M01's credentials.** A link is bound to the credential that issued it. Given a credential
  registry (``FakeIdentity`` satisfies it), the fake asks it whether that credential is still live,
  so revoking it really does kill the link; without one, its own ``revoke`` hook does the same.
* **M09's runs and pins.** ``add_run`` and ``pin_packages`` stand in for ``M09.get_run`` and
  ``M09.get_run_pins``: a run-owned file needs its run, and an installation object is served only to
  a run whose pins name its digest.
* **M13's audit.** Every change appends to ``audit``, as ``M13.record_audit`` would.

``FakeFilesInternal`` serves ``FilesInternalV1`` over a ``FakeFiles`` (oaf-kernel#181), reading the
caller's context from ``current_tenant_context`` as a handler behind the internal listener does. It
admits a ``run`` credential only and reaches files of that run only, except ``store_file``
(oaf-kernel#213), which admits a ``job`` credential bound (``bind_firing``) to a firing of an email
trigger, for files of that trigger only.

Control hooks (section 6): ``advance`` (through the clock), ``fail_next(operation, code)``,
``corrupt(file_id)``, ``storage_down()``, ``plant_link_with_foreign_issuer`` and the object store's
``plant_orphan``, ``plant_symlink`` and ``write_raw``.
"""

import base64
import hashlib
import uuid
from collections.abc import AsyncIterator, Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import Any, Literal, Protocol
from urllib.parse import parse_qs, quote, urlparse

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from pydantic import SecretStr

from oaf_kernel.context import TenantContext
from oaf_kernel.contracts.m18_files import (
    ERROR_CODES,
    INTAKE_FILE_MAX_BYTES,
    LINK_MAX_LIFETIME,
    PURGE_GRACE,
    SEGMENT_BYTES,
    WRITE_KEY_MAX,
    BackupTarget,
    CreateRunFile,
    FileMeta,
    FileState,
    GetFile,
    GetInstallationObjectForRun,
    GrantRunFiles,
    InstallationObject,
    InstallationObjectChunk,
    InstallationObjectKind,
    IssueDownloadLink,
    Link,
    LinkMethod,
    ObjectBackupReport,
    ObjectHead,
    ObjectRestoreReport,
    OwnerKind,
    OwnerRef,
    PurgeHealth,
    RunFileCreated,
    RunFilesGranted,
    StoreIntakeFile,
    SweepReport,
    installation_object_key,
    link_secret_hash,
    link_signature_matches,
    new_link_secret,
    segment_aad,
    segment_nonce,
    sign_link,
    tenant_object_key,
)
from oaf_kernel.db import current_tenant_context
from oaf_kernel.errors import ApiError
from oaf_kernel.fakes.clock import FakeClock
from oaf_kernel.ids import new_id
from oaf_kernel.pagination import Page, PageParams

__all__ = [
    "API_ORIGIN",
    "OWNER_KINDS",
    "SIGNING_KEY",
    "Credentials",
    "FakeFiles",
    "FakeFilesInternal",
    "FakeObjectStore",
    "LinkRedemption",
    "ModuleEvent",
]

API_ORIGIN = "https://api.planted.invalid"
# Stands in for the installation secret `m18_link_signing_key` (P2-G13), read through
# `M03.read_installation_secret`. A planted test value; the real one never leaves M3.
SIGNING_KEY = b"planted-m18-link-signing-key"

OWNER_KINDS: frozenset[str] = frozenset(
    {
        "run",
        "agent",
        "workflow",
        "trigger",
        "installation",
        "template",
        "tenant_export",
        "extension_package",
        "openapi_import",
    }
)
# ADR 0006 rule 9 and ruling R6: the sweep runs under a job credential and nothing else.
SWEEP_KINDS: frozenset[str] = frozenset({"job"})
# Section 2: which credential kinds may store bytes (`job` by R6, for M11's email intake).
STORE_KINDS: frozenset[str] = frozenset({"session", "api_key", "run", "job", "delegation"})


def _err(code: str) -> ApiError:
    return ApiError(code, status=ERROR_CODES.get(code, 400))


def _write_key_refused() -> ApiError:
    return ApiError("request.validation", status=400, details={"field": "write_key"})


def _forbidden() -> ApiError:
    return ApiError("auth.forbidden", status=403)


class Credentials(Protocol):
    """What the fake needs of M1: whether the credential behind a context is still live."""

    def credential_is_live(self, ctx: TenantContext) -> bool: ...


@dataclass
class ModuleEvent:
    """A row of ``m18_files.outbox``. Installation-stream rows carry no tenant (ruling R10, m6)."""

    type: str
    payload: dict[str, Any]
    tenant_id: str | None


@dataclass
class LinkRedemption:
    """What ``oaf.redeem_file_link`` gives back: a one-file, one-method ``file_link`` credential.

    It carries no tenant for the caller to read (fix I16, R27); ``tenant_id`` below is the row's,
    used inside the module to reach the one file, and is never returned to the redeeming caller.
    """

    credential_id: str  # M1's non-secret id for the one-request `file_link` credential it minted
    link_id: str
    file_id: str
    method: LinkMethod
    tenant_id: str
    expires_at: datetime
    max_size: int | None


@dataclass
class _FileRow:
    id: str
    tenant_id: str
    owner: OwnerRef
    name: str
    content_type: str
    size: int
    digest: str
    state: FileState
    pinned: bool
    expires_at: datetime | None
    deleted_at: datetime | None
    created_at: datetime
    max_size: int | None = None
    write_key: str | None = None
    #: A keyed file's newest upload link: the only one that stores (OpenAgenticFramework#655).
    newest_link: str | None = None


@dataclass
class _LinkRow:
    id: str
    file_id: str
    tenant_id: str
    method: LinkMethod
    max_size: int | None
    expires_at: datetime
    issuing_credential_id: str
    issuer_tenant_id: str
    issuing_ctx: TenantContext
    secret_hash: str
    minted: int = 0  # how many `file_link` credentials M1 minted for this row (T9: a PUT gets one)
    minted_credential_id: str | None = None  # the live one, which every later step must present


@dataclass
class _Tombstone:
    tenant_id: str
    deleted_at: datetime
    attempts: int = 0
    last_error: str | None = None
    purged_at: datetime | None = None


@dataclass
class _Run:
    id: str
    tenant_id: str
    started_by: str
    pins: list[str] = field(default_factory=list)


@dataclass
class _Credential:
    id: str
    tenant_id: str
    kind: str
    revoked: bool = False


class FakeObjectStore:
    """The adapter, with ADR 0006 rule 4's wall in front of every call.

    ``database_tenant`` is the second, independent tenant source: what ``oaf.current_tenant()``
    would say in the same transaction. The caller passes ``resolved_tenant`` (the API-resolved
    tenant, or under a job credential the tenant from the dequeue result) and the adapter refuses
    unless the two agree *and* the key is under that tenant's prefix.
    """

    def __init__(self, clock: FakeClock | None = None) -> None:
        self._clock = clock or FakeClock()
        self._objects: dict[str, bytes] = {}
        self._written_at: dict[str, datetime] = {}
        self._symlinks: set[str] = set()
        self.database_tenant: str | None = None
        self.down = False
        self.refusals: list[str] = []  # keys the wall refused, which M18 alerts on as a defect

    # --- the wall ---------------------------------------------------------------------------

    def _refuse(self, key: str) -> ApiError:
        self.refusals.append(key)
        return _err("file.storage_refused")

    def _check(self, resolved_tenant: str, key: str, *, exact: bool = True) -> None:
        """Rule 4 on every call. ``exact`` is False for a prefix, which names no object itself."""
        if self.down:
            raise _err("file.storage_unavailable")
        # The second source must be present and must agree. An absent one is not agreement: a
        # caller that never opened a transaction has no database-derived tenant to compare, and
        # that is exactly the case rule 4 exists to refuse.
        if self.database_tenant != resolved_tenant:
            raise self._refuse(key)
        if not key.startswith(f"tenants/{resolved_tenant}/"):
            raise self._refuse(key)  # outside this tenant's prefix
        rest = key[len(f"tenants/{resolved_tenant}/") :]
        lowered = rest.lower()
        if exact and (not rest or rest.endswith("/")):
            raise self._refuse(key)
        for segment in rest.rstrip("/").split("/"):
            if segment in {".", ".."} or (exact and segment == ""):
                raise self._refuse(key)  # a path escape, plainly written
        if "%2e%2e" in lowered or "%2f" in lowered or "\\" in rest:
            raise self._refuse(key)  # and its encoded forms
        # O_NOFOLLOW on local disk, and not only on the leaf: a symlinked directory in the middle
        # of the path leads out of the tenant's directory just as surely as a symlinked file.
        parts = key.split("/")
        for depth in range(1, len(parts) + 1):
            if "/".join(parts[:depth]) in self._symlinks:
                raise self._refuse(key)

    # --- ObjectStore ------------------------------------------------------------------------

    async def put(self, resolved_tenant: str, key: str, data: AsyncIterator[bytes]) -> None:
        self._check(resolved_tenant, key)
        body = b"".join([chunk async for chunk in data])
        self._objects[key] = body
        self._written_at[key] = self._clock.now()

    async def get(
        self, resolved_tenant: str, key: str, byte_range: tuple[int, int] | None = None
    ) -> AsyncIterator[bytes]:
        self._check(resolved_tenant, key)
        body = self._objects.get(key)
        if body is None:
            raise _err("file.not_found")
        if byte_range is not None:
            start, end = byte_range
            if start < 0 or end < start or start >= len(body):
                raise _err("file.range_invalid")
            body = body[start : end + 1]
        yield body

    async def head(self, resolved_tenant: str, key: str) -> ObjectHead:
        self._check(resolved_tenant, key)
        body = self._objects.get(key)
        if body is None:
            raise _err("file.not_found")
        return ObjectHead(key=key, size=len(body))

    async def delete(self, resolved_tenant: str, key: str) -> None:
        self._check(resolved_tenant, key)
        self._objects.pop(key, None)
        self._written_at.pop(key, None)

    async def list(self, resolved_tenant: str, prefix: str) -> AsyncIterator[str]:
        self._check(resolved_tenant, prefix, exact=False)
        for key in sorted(self._objects):
            if key.startswith(prefix):
                yield key

    async def purge_prefix(self, tenant_id: str) -> int:
        """The one call that takes a tenant id: reachable only from ``purge_deleted_tenants``."""
        if self.down:
            raise _err("file.storage_unavailable")
        prefix = f"tenants/{tenant_id}/"
        doomed = [key for key in self._objects if key.startswith(prefix)]
        for key in doomed:
            self._objects.pop(key, None)
            self._written_at.pop(key, None)
        return len(doomed)

    def promote(self, staged: str, key: str) -> None:
        """One finished write's object becomes the file's."""
        self._objects[key] = self._objects.pop(staged)
        self._written_at[key] = self._written_at.pop(staged)

    def discard(self, staged: str) -> None:
        """A refused write's object."""
        self._objects.pop(staged, None)
        self._written_at.pop(staged, None)

    # --- probes and control hooks -------------------------------------------------------------

    def keys(self) -> Sequence[str]:
        # Annotated ``Sequence`` rather than ``list``: inside this class body ``list`` is the
        # adapter's own ``list`` method, not the builtin.
        return sorted(self._objects)

    def raw(self, key: str) -> bytes:
        body = self._objects.get(key)
        if body is None:
            raise _err("file.not_found")
        return body

    def write_raw(self, resolved_tenant: str, key: str, data: bytes) -> None:
        """A write that still passes the wall: how a test mutates ciphertext or probes rule 4.

        The key's own tenant stands for the database-derived source, which is what it is in the
        real module: the row says which tenant the object belongs to, and ``resolved_tenant`` is
        what the API resolved for the request.
        """
        self.database_tenant = _tenant_of(key)
        try:
            self._check(resolved_tenant, key)
        finally:
            self.database_tenant = None
        self._objects[key] = data
        self._written_at.setdefault(key, self._clock.now())

    def plant_orphan(self, tenant_id: str, *, age: timedelta) -> tuple[str, str]:
        """An object with no row and no tombstone, written ``age`` ago (ADR 0006 rule 4).

        Returns the key and the file id, so the caller can plant the data key that goes with it:
        reconciliation has two halves and a test that plants only the object proves only one.
        """
        file_id = new_id("fil")
        key = tenant_object_key(tenant_id, file_id)
        self._objects[key] = b"planted orphan bytes"
        self._written_at[key] = self._clock.now() - age
        return key, file_id

    async def put_installation(self, key: str, data: bytes) -> None:
        """Installation scope (ADR 0006 rule 8): outside tenant RLS and outside rule 4's tenant
        wall, so it has a door of its own that accepts nothing but an ``installation/`` key.
        ``purge_prefix`` never reaches these, which is what keeps a tenant purge off them."""
        if self.down:
            raise _err("file.storage_unavailable")
        if not key.startswith("installation/") or ".." in key.split("/"):
            raise self._refuse(key)
        self._objects[key] = data
        self._written_at[key] = self._clock.now()

    def plant_symlink(self, key: str) -> None:
        self._symlinks.add(key)

    def written_at(self, key: str) -> datetime:
        return self._written_at[key]

    def snapshot(self) -> dict[str, bytes]:
        return dict(self._objects)

    def restore_snapshot(self, objects: Mapping[str, bytes], *, at: datetime) -> None:
        self._objects = dict(objects)
        self._written_at = {key: at for key in objects}

    def drop_everything(self) -> None:
        self._objects.clear()
        self._written_at.clear()


def _query_of(url: str) -> dict[str, str]:
    """The link URL's query, as the endpoint behind the link parses it."""
    query = urlparse(url).query
    return {name: values[0] for name, values in parse_qs(query).items()}


def _tenant_of(key: str) -> str | None:
    parts = key.split("/")
    return parts[1] if len(parts) > 2 and parts[0] == "tenants" else None


class FakeFiles:
    """M18's fake: ``Files``, ``InstallationObjects``, ``FilesMaintenance`` and ``TenantIds``."""

    def __init__(
        self,
        clock: FakeClock | None = None,
        *,
        store: FakeObjectStore | None = None,
        credentials: Credentials | None = None,
        api_origin: str = API_ORIGIN,
        signing_key: bytes = SIGNING_KEY,
    ) -> None:
        self.clock = clock or FakeClock()
        self.store = store or FakeObjectStore(self.clock)
        self._credentials = credentials
        self._api_origin = api_origin
        self._signing_key = signing_key

        self._files: dict[str, _FileRow] = {}
        self._links: dict[str, _LinkRow] = {}
        self._keys: dict[str, bytes] = {}
        self._key_created: dict[str, datetime] = {}  # M03.list_file_keys, for reconciliation
        self._key_tenant: dict[str, str] = {}  # a file key belongs to one tenant, like its row
        self._runs: dict[str, _Run] = {}
        # Job credential hash -> (trigger id, trigger kind) of the firing it is bound to.
        self._firing_bindings: dict[str, tuple[str, str]] = {}
        self._tombstones: dict[str, _Tombstone] = {}
        self._installation: dict[tuple[str, str], bytes] = {}
        self._installation_sha256: dict[tuple[str, str], str] = {}
        self._own_credentials: dict[str, _Credential] = {}
        self._backups: dict[str, dict[str, bytes]] = {}
        self._corrupt: set[str] = set()
        self._fail_next: dict[str, str] = {}
        self._stalled_seen: set[str] = set()

        self.outbox: list[ModuleEvent] = []
        self.audit: list[dict[str, Any]] = []
        self.created_file_keys: list[str] = []
        self.deleted_file_keys: list[str] = []

    # --- control hooks (section 6) ----------------------------------------------------------

    def advance(self, delta: timedelta) -> None:
        self.clock.advance(delta)

    def fail_next(self, operation: str, code: str) -> None:
        """Make the next call of ``operation`` raise ``code`` (any code of section 5)."""
        if code not in ERROR_CODES:
            raise ValueError(f"{code!r} is not an M18 section 5 code")
        self._fail_next[operation] = code

    def plant_orphan_key(self, file_id: str, tenant_id: str, *, age: timedelta) -> None:
        """A data key M3 holds for a file with no row: the other half of a storage orphan."""
        self._keys[file_id] = AESGCM.generate_key(bit_length=256)
        self._key_created[file_id] = self.clock.now() - age
        self._key_tenant[file_id] = tenant_id

    def corrupt(self, file_id: str) -> None:
        """The next read of this file raises ``file.integrity_failed``."""
        self._corrupt.add(file_id)

    def corrupt_installation_object(
        self, kind: InstallationObjectKind, identity_digest: str
    ) -> None:
        """Change the stored bytes of an installation object behind the recorded digest's back
        (flip the last byte, same length), as a damaged disk or a tampered bucket would."""
        body = self._installation[(kind, identity_digest)]
        self._installation[(kind, identity_digest)] = body[:-1] + bytes([body[-1] ^ 0xFF])

    def storage_down(self, down: bool = True) -> None:
        """Every storage call raises ``file.storage_unavailable``."""
        self.store.down = down

    def _enter(self, operation: str) -> None:
        code = self._fail_next.pop(operation, None)
        if code is not None:
            raise _err(code)

    # --- stand-ins for the modules M18 depends on ---------------------------------------------

    def add_run(self, tenant_id: str, *, started_by: str = "usr_planted") -> str:
        """``M09.get_run``: a run this tenant can see."""
        run_id = new_id("run")
        self._runs[run_id] = _Run(id=run_id, tenant_id=tenant_id, started_by=started_by)
        return run_id

    def pin_packages(self, run_id: str, digests: Iterable[str]) -> None:
        """``M09.get_run_pins``: the identity digests this run's version pins."""
        self._runs[run_id].pins = list(digests)

    def bind_firing(self, ctx: TenantContext, trigger_id: str, trigger_kind: str) -> None:
        """``oaf.mint_bound_job_credential`` for a firing: the job credential behind ``ctx`` is
        bound to a firing of trigger ``trigger_id``, of kind ``trigger_kind`` (M11's
        ``TriggerKind``).

        M18 reads the binding from the credential in scope (M1's ``oaf.current_job_binding()``),
        never from a request; this records what that read would answer.
        """
        if ctx.credential != "job":
            raise ValueError("only a job credential is bound to a firing")
        self._firing_bindings[ctx.credential_hash.get_secret_value()] = (trigger_id, trigger_kind)

    def firing_binding(self, ctx: TenantContext) -> tuple[str, str] | None:
        """The (trigger id, trigger kind) the job credential behind ``ctx`` is bound to, if any."""
        if ctx.credential != "job":
            return None
        return self._firing_bindings.get(ctx.credential_hash.get_secret_value())

    def register_credential(self, ctx: TenantContext, *, credential_id: str | None = None) -> str:
        """Record the credential behind ``ctx`` so a link can be bound to it (ruling R27).

        With a credential registry (``FakeIdentity``) the fake asks that instead; this is the
        stand-in for an implementation that has none.
        """
        key = ctx.credential_hash.get_secret_value()
        row = self._own_credentials.get(key)
        if row is None:
            row = _Credential(
                id=credential_id or new_id("crd"), tenant_id=ctx.tenant_id, kind=ctx.credential
            )
            self._own_credentials[key] = row
        return row.id

    def revoke(self, ctx: TenantContext) -> None:
        """Revoke the credential behind ``ctx``: its links die with it (fix I16)."""
        self._own_credentials[ctx.credential_hash.get_secret_value()].revoked = True

    def credential_id(self, ctx: TenantContext) -> str:
        """``oaf.current_credential_id()``: the non-secret id of the credential in scope."""
        return self.register_credential(ctx)

    def _credential_is_live(self, ctx: TenantContext) -> bool:
        if self._credentials is not None:
            return self._credentials.credential_is_live(ctx)
        row = self._own_credentials.get(ctx.credential_hash.get_secret_value())
        return row is not None and not row.revoked

    def _issuer_is_live(self, row: _LinkRow) -> bool:
        """Whether the credential that issued this link is still live (fix I16).

        The link row keeps the issuing context, so the question goes to whoever owns credentials:
        the registry when the harness gave one (``FakeIdentity``), and the fake's own rows when it
        did not. Asking by id alone was the bug this replaces — an id the fake had never seen read
        as live, so a registry's revocation never reached the link.
        """
        if self._credentials is not None:
            return self._credentials.credential_is_live(row.issuing_ctx)
        own = self._own_credentials.get(row.issuing_ctx.credential_hash.get_secret_value())
        return own is not None and not own.revoked

    # --- encryption (ADR 0006 rule 2) -----------------------------------------------------------

    def _seal(self, tenant_id: str, file_id: str, data: bytes) -> bytes:
        key = AESGCM(self._keys[file_id])
        segments = [data[i : i + SEGMENT_BYTES] for i in range(0, len(data), SEGMENT_BYTES)] or [
            b""
        ]
        sealed = []
        for index, segment in enumerate(segments):
            final = index == len(segments) - 1
            sealed.append(
                key.encrypt(
                    segment_nonce(index),
                    segment,
                    segment_aad(tenant_id, file_id, index, final=final),
                )
            )
        return b"".join(sealed)

    def _open(self, tenant_id: str, file_id: str, body: bytes) -> bytes:
        key = AESGCM(self._keys[file_id])
        width = SEGMENT_BYTES + 16  # AES-GCM appends a 16-byte tag per segment
        chunks = [body[i : i + width] for i in range(0, len(body), width)] or [b""]
        out = []
        for index, chunk in enumerate(chunks):
            final = index == len(chunks) - 1
            try:
                out.append(
                    key.decrypt(
                        segment_nonce(index),
                        chunk,
                        segment_aad(tenant_id, file_id, index, final=final),
                    )
                )
            except (InvalidTag, ValueError) as exc:
                raise _err("file.integrity_failed") from exc
        return b"".join(out)

    # --- rows -------------------------------------------------------------------------------------

    def _row(self, ctx: TenantContext, file_id: str) -> _FileRow:
        """ADR 0006 rule 1: every read, link and delete starts at the row, under RLS."""
        row = self._files.get(file_id)
        if row is None or row.tenant_id != ctx.tenant_id:
            raise _err("file.not_found")
        return row

    def _check_owner(self, ctx: TenantContext, owner: OwnerRef) -> None:
        if owner.kind not in OWNER_KINDS:
            raise _err("file.owner_kind_invalid")
        if owner.kind == "run":
            run = self._runs.get(owner.id)
            if run is None or run.tenant_id != ctx.tenant_id:
                raise _err("file.owner_not_found")
            # A run credential may create files only for its own run (ADR 0006 rule 7).
            if ctx.credential == "run" and ctx.actor.id != owner.id:
                raise _err("file.owner_not_found")

    def _meta(self, row: _FileRow) -> FileMeta:
        return FileMeta(
            id=row.id,
            owner=row.owner,
            name=row.name,
            content_type=row.content_type,
            size=row.size,
            state=row.state,
            pinned=row.pinned,
            expires_at=row.expires_at,
            created_at=row.created_at,
        )

    def _emit(self, type_: str, payload: dict[str, Any], tenant_id: str | None) -> None:
        self.outbox.append(ModuleEvent(type=type_, payload=payload, tenant_id=tenant_id))

    def _record_audit(self, ctx: TenantContext | None, action: str, **fields: Any) -> None:
        self.audit.append(
            {"action": action, "tenant_id": None if ctx is None else ctx.tenant_id, **fields}
        )

    # --- Files ------------------------------------------------------------------------------------

    async def create_file(
        self,
        ctx: TenantContext,
        owner: OwnerRef,
        name: str,
        content_type: str,
        max_size: int,
        write_key: str | None = None,
    ) -> tuple[FileMeta, Link]:
        self._enter("create_file")
        self._check_owner(ctx, owner)
        if write_key is not None:
            if ctx.credential != "run" or not 1 <= len(write_key) <= WRITE_KEY_MAX:
                raise _write_key_refused()
            held = self._keyed(ctx.tenant_id, owner, write_key)
            if held is not None:
                if (held.name, held.content_type, held.max_size) != (name, content_type, max_size):
                    raise _write_key_refused()
                if held.state == "stored":
                    raise ApiError(
                        "file.already_uploaded",
                        status=ERROR_CODES["file.already_uploaded"],
                        details={"file_id": held.id},
                    )
                link = self._issue_link(ctx, held, "PUT", max_size=max_size)
                held.newest_link = self.link_id_of(link)
                return self._meta(held), link
        row = _FileRow(
            id=new_id("fil"),
            tenant_id=ctx.tenant_id,
            owner=owner,
            name=name,
            content_type=content_type,
            size=0,
            digest="",
            state="pending",
            pinned=False,
            expires_at=None,
            deleted_at=None,
            created_at=self.clock.now(),
            max_size=max_size,
            write_key=write_key,
        )
        self._files[row.id] = row
        self._record_audit(ctx, "file.create", file_id=row.id)
        link = self._issue_link(ctx, row, "PUT", max_size=max_size)
        if write_key is not None:
            row.newest_link = self.link_id_of(link)
        return self._meta(row), link

    def _keyed(self, tenant_id: str, owner: OwnerRef, write_key: str) -> _FileRow | None:
        """The owner's live file of this key: a tombstoned one leaves the key free."""
        for row in self._files.values():
            if (
                row.tenant_id == tenant_id
                and row.owner == owner
                and row.write_key == write_key
                and row.state != "tombstoned"
            ):
                return row
        return None

    async def store_file(
        self,
        ctx: TenantContext,
        owner: OwnerRef,
        name: str,
        content_type: str,
        data: AsyncIterator[bytes],
    ) -> FileMeta:
        self._enter("store_file")
        if ctx.credential not in STORE_KINDS:
            raise _forbidden()
        self._check_owner(ctx, owner)
        body = b"".join([chunk async for chunk in data])
        row = _FileRow(
            id=new_id("fil"),
            tenant_id=ctx.tenant_id,
            owner=owner,
            name=name,
            content_type=content_type,
            size=len(body),
            digest=hashlib.sha256(body).hexdigest(),
            state="stored",
            pinned=False,
            expires_at=None,
            deleted_at=None,
            created_at=self.clock.now(),
        )
        # Write order (rule 3): the file key, then the bytes, then the row.
        await self._write_bytes(ctx.tenant_id, row.id, body)
        self._files[row.id] = row
        self._emit(
            "file.file.stored",
            {
                "file_id": row.id,
                "owner": row.owner.model_dump(mode="json"),
                "size": row.size,
                "content_type": row.content_type,
            },
            ctx.tenant_id,
        )
        self._record_audit(ctx, "file.store", file_id=row.id)
        return self._meta(row)

    async def _write_bytes(
        self, tenant_id: str, file_id: str, body: bytes, *, object_key: str | None = None
    ) -> None:
        """Seal and put the bytes, at the file's own object key unless ``object_key`` names where
        one write stages them."""
        key = self._keys.get(file_id)
        if key is None:
            key = AESGCM.generate_key(bit_length=256)
            self._keys[file_id] = key
            self._key_created[file_id] = self.clock.now()
            self._key_tenant[file_id] = tenant_id
            self.created_file_keys.append(file_id)  # M03.create_file_key
        sealed = self._seal(tenant_id, file_id, body)

        async def one() -> AsyncIterator[bytes]:
            yield sealed

        self.store.database_tenant = tenant_id
        try:
            await self.store.put(
                tenant_id, object_key or tenant_object_key(tenant_id, file_id), one()
            )
        finally:
            self.store.database_tenant = None

    async def get_file(self, ctx: TenantContext, file_id: str) -> FileMeta:
        self._enter("get_file")
        return self._meta(self._row(ctx, file_id))

    async def list_files(
        self, ctx: TenantContext, owner: OwnerRef, page: PageParams
    ) -> Page[FileMeta]:
        self._enter("list_files")
        rows = [
            self._meta(row)
            for row in self._files.values()
            if row.tenant_id == ctx.tenant_id and row.owner == owner and row.state != "tombstoned"
        ]
        return Page(items=rows[: page.limit], next_cursor=None)

    async def open_file(
        self, ctx: TenantContext, file_id: str, byte_range: tuple[int, int] | None = None
    ) -> AsyncIterator[bytes]:
        self._enter("open_file")
        row = self._row(ctx, file_id)
        if row.state == "pending":
            raise _err("file.not_uploaded")
        if file_id in self._corrupt:
            self._corrupt.discard(file_id)
            raise _err("file.integrity_failed")
        key = tenant_object_key(row.tenant_id, row.id)
        self.store.database_tenant = row.tenant_id
        try:
            sealed = b"".join([chunk async for chunk in self.store.get(row.tenant_id, key, None)])
        finally:
            self.store.database_tenant = None
        body = self._open(row.tenant_id, row.id, sealed)
        if byte_range is not None:
            start, end = byte_range
            if start < 0 or end < start or start >= len(body):
                raise _err("file.range_invalid")
            body = body[start : end + 1]
        yield body

    async def issue_download_link(self, ctx: TenantContext, file_id: str) -> Link:
        self._enter("issue_download_link")
        row = self._row(ctx, file_id)
        if row.state != "stored":
            raise _err("file.not_uploaded")
        return self._issue_link(ctx, row, "GET")

    async def issue_upload_link(self, ctx: TenantContext, file_id: str) -> Link:
        self._enter("issue_upload_link")
        row = self._row(ctx, file_id)
        if row.state == "stored":
            raise _err("file.already_uploaded")
        return self._issue_link(ctx, row, "PUT", max_size=row.max_size)

    def _issue_link(
        self,
        ctx: TenantContext,
        row: _FileRow,
        method: LinkMethod,
        *,
        max_size: int | None = None,
        issuer_tenant_id: str | None = None,
    ) -> Link:
        # Fix round 5: the link id is a random uuid, never time-sortable, so it is unguessable.
        link_id = f"lnk_{uuid.uuid4().hex}"
        secret = new_link_secret()
        expires_at = self.clock.now() + LINK_MAX_LIFETIME
        link_row = _LinkRow(
            id=link_id,
            file_id=row.id,
            tenant_id=row.tenant_id,
            method=method,
            max_size=max_size,
            expires_at=expires_at,
            issuing_credential_id=self.credential_id(ctx),
            issuer_tenant_id=issuer_tenant_id or ctx.tenant_id,
            issuing_ctx=ctx,
            secret_hash=link_secret_hash(secret),
        )
        self._links[link_id] = link_row
        signature = sign_link(
            self._signing_key,
            link_id=link_id,
            file_id=row.id,
            tenant_id=row.tenant_id,
            method=method,
            expires_at=expires_at,
            max_size=max_size,
        )
        url = (
            f"{self._api_origin}/v1/files/links/{link_id}"
            f"?secret={quote(secret, safe='')}&sig={signature}"
        )
        self._record_audit(ctx, "file.link.issued", file_id=row.id, link_id=link_id, method=method)
        return Link(url=url, method=method, expires_at=expires_at)

    async def pin_file(self, ctx: TenantContext, file_id: str) -> FileMeta:
        self._enter("pin_file")
        row = self._row(ctx, file_id)
        row.pinned = True
        self._emit("file.file.pinned", {"file_id": row.id, "by": ctx.actor.id}, ctx.tenant_id)
        self._record_audit(ctx, "file.pin", file_id=row.id)
        return self._meta(row)

    async def unpin_file(self, ctx: TenantContext, file_id: str) -> FileMeta:
        self._enter("unpin_file")
        row = self._row(ctx, file_id)
        row.pinned = False
        self._emit("file.file.unpinned", {"file_id": row.id, "by": ctx.actor.id}, ctx.tenant_id)
        self._record_audit(ctx, "file.unpin", file_id=row.id)
        return self._meta(row)

    async def delete_file(self, ctx: TenantContext, file_id: str) -> None:
        self._enter("delete_file")
        row = self._row(ctx, file_id)
        self._tombstone(row, "requested")
        self._record_audit(ctx, "file.delete", file_id=row.id)

    def _tombstone(self, row: _FileRow, reason: str) -> None:
        if row.state == "tombstoned":
            return
        row.state = "tombstoned"
        row.deleted_at = self.clock.now()
        self._emit(
            "file.file.deleted",
            {"file_id": row.id, "owner": row.owner.model_dump(mode="json"), "reason": reason},
            row.tenant_id,
        )

    async def delete_owner_files(self, ctx: TenantContext, owner: OwnerRef) -> int:
        self._enter("delete_owner_files")
        rows = [
            row
            for row in self._files.values()
            if row.tenant_id == ctx.tenant_id and row.owner == owner and row.state != "tombstoned"
        ]
        for row in rows:  # pinned ones too: the owner is going
            self._tombstone(row, "owner_deleted")
        self._record_audit(ctx, "file.delete_owner_files", count=len(rows))
        return len(rows)

    async def set_owner_expiry(
        self, ctx: TenantContext, owner: OwnerRef, expires_at: datetime | None
    ) -> int:
        self._enter("set_owner_expiry")
        touched = 0
        for row in self._files.values():
            if (
                row.tenant_id == ctx.tenant_id
                and row.owner == owner
                and not row.pinned
                and row.state != "tombstoned"
            ):
                row.expires_at = expires_at
                touched += 1
        return touched

    async def sweep_tenant(self, ctx: TenantContext) -> SweepReport:
        self._enter("sweep_tenant")
        if ctx.credential not in SWEEP_KINDS:
            raise _forbidden()  # ADR 0006 rule 9: the sweep is a job and nothing else
        now = self.clock.now()
        report = SweepReport()
        tombstoned = objects = keys = orphans = 0

        for row in list(self._files.values()):
            if row.tenant_id != ctx.tenant_id:
                continue
            if (
                row.state != "tombstoned"
                and not row.pinned
                and row.expires_at is not None
                and row.expires_at <= now
            ):
                self._tombstone(row, "retention")
                tombstoned += 1

        for row in list(self._files.values()):
            if row.tenant_id != ctx.tenant_id or row.state != "tombstoned":
                continue
            if row.deleted_at is None or now - row.deleted_at <= PURGE_GRACE:
                continue
            key = tenant_object_key(row.tenant_id, row.id)
            self.store.database_tenant = row.tenant_id
            try:
                await self.store.delete(row.tenant_id, key)
            finally:
                self.store.database_tenant = None
            objects += 1
            if self._keys.pop(row.id, None) is not None:
                self._key_created.pop(row.id, None)
                self._key_tenant.pop(row.id, None)
                self.deleted_file_keys.append(row.id)  # M03.delete_file_key
                keys += 1
            self._emit("file.file.purged", {"file_id": row.id}, row.tenant_id)

        # Rule 4: a key or object older than the grace goes only with no row and no tombstone.
        # Both halves: the object in storage, and the data key M3 holds for it. Reconciling only
        # the objects leaves a key for bytes that no longer exist, and the name of the test that
        # covers this says "key and object".
        prefix = f"tenants/{ctx.tenant_id}/"
        for key_name in self.store.keys():
            if not key_name.startswith(prefix):
                continue
            file_id = key_name[len(prefix) :]
            if file_id in self._files:
                continue
            if now - self.store.written_at(key_name) <= PURGE_GRACE:
                continue
            self.store.database_tenant = ctx.tenant_id
            try:
                await self.store.delete(ctx.tenant_id, key_name)
            finally:
                self.store.database_tenant = None
            orphans += 1

        for file_id, created in list(self._key_created.items()):
            # One tenant's sweep reconciles that tenant's keys. `list_file_keys` runs under the
            # sweep's own credential, so another tenant's rows are not visible to it at all.
            if self._key_tenant.get(file_id) != ctx.tenant_id:
                continue
            if file_id in self._files or now - created <= PURGE_GRACE:
                continue
            if self._keys.pop(file_id, None) is not None:
                self._key_created.pop(file_id, None)
                self._key_tenant.pop(file_id, None)
                self.deleted_file_keys.append(file_id)  # M03.delete_file_key
                orphans += 1

        report = SweepReport(
            tombstoned=tombstoned,
            objects_deleted=objects,
            keys_deleted=keys,
            orphans_removed=orphans,
        )
        self._record_audit(ctx, "file.sweep_tenant", **report.model_dump())
        return report

    # --- links: redemption and the upload path ----------------------------------------------------

    def link_id_of(self, link: Link) -> str:
        return link.url.rsplit("/", 1)[1].split("?", 1)[0]

    def link_secret_of(self, link: Link) -> str:
        """The secret as the URL carries it. The fake keeps no plaintext copy of its own: like the
        real module it holds ``secret_hash`` and nothing else, so the secret can only come from
        the link a caller presents."""
        return _query_of(link.url)["secret"]

    def link_signature_of(self, link: Link) -> str:
        return _query_of(link.url)["sig"]

    def issuing_credential_id(self, link: Link) -> str:
        return self._links[self.link_id_of(link)].issuing_credential_id

    def plant_link_with_foreign_issuer(
        self, ctx: TenantContext, file_id: str, issuer_tenant_id: str
    ) -> Link:
        """A ``file_links`` row whose issuing credential belongs to another tenant.

        It cannot be reached through the public API, which is the point: M1 refuses to mint unless
        the issuing credential's tenant equals the link row's tenant (fix round 3). The M18 suite
        does not use it: M01 section 7 owns the name
        ``test_file_link_mint_refuses_issuer_of_another_tenant`` and writes it in its own phase 2
        task. This is the hook that test needs.
        """
        row = self._row(ctx, file_id)
        return self._issue_link(ctx, row, "GET", issuer_tenant_id=issuer_tenant_id)

    def _admitted_row(self, redemption: LinkRedemption, method: LinkMethod) -> _LinkRow:
        """The ``file_links`` row a redemption admits, or ``file.link_invalid``.

        Every later step reads its authority from the row, never from the redemption handed in:
        in the real module the credential's claims are what RLS checks against the row, so a
        struct whose fields say otherwise must reach nothing. It also re-checks expiry and the
        issuer, because a link dies mid-upload when its credential is revoked.
        """
        row = self._links.get(redemption.link_id)
        if row is None or row.method != method:
            raise _err("file.link_invalid")
        if row.file_id != redemption.file_id or row.tenant_id != redemption.tenant_id:
            raise _err("file.link_invalid")
        if row.minted_credential_id is None or row.minted_credential_id != redemption.credential_id:
            # The row's own record of what M1 minted. Fields that merely match the row prove
            # nothing: a step is admitted by holding the credential, not by describing it.
            raise _err("file.link_invalid")
        if row.expires_at <= self.clock.now():
            raise _err("file.link_invalid")
        if not self._issuer_is_live(row):
            raise _err("file.link_invalid")
        return row

    async def redeem_file_link(self, link: Link, *, secret: str | None = None) -> LinkRedemption:
        """``oaf.redeem_file_link`` and M1's ``oaf.mint_file_link_credential`` together.

        The link id alone proves nothing: the secret is verified against ``secret_hash`` inside the
        definer, and the mint refuses an expired row, a revoked issuer, an issuer of another tenant
        and a second credential for a ``PUT`` link (T9).
        """
        self._enter("redeem_file_link")
        query = _query_of(link.url)
        row = self._links.get(self.link_id_of(link))
        offered = query.get("secret", "") if secret is None else secret
        if row is None:
            raise _err("file.link_invalid")
        # The secret the caller presents, hashed, against the row's `secret_hash`. The fake holds
        # no plaintext copy, so a redemption cannot pass by reading one back out of the module.
        if link_secret_hash(offered) != row.secret_hash:
            raise _err("file.link_invalid")
        # The signature is over the row's own fields, so an altered URL is refused before any of
        # the row's capability is handed out.
        if not link_signature_matches(
            self._signing_key,
            query.get("sig", ""),
            link_id=row.id,
            file_id=row.file_id,
            tenant_id=row.tenant_id,
            method=row.method,
            expires_at=row.expires_at,
            max_size=row.max_size,
        ):
            raise _err("file.link_invalid")
        if row.expires_at <= self.clock.now():
            raise _err("file.link_invalid")
        if row.issuer_tenant_id != row.tenant_id:
            raise _err("file.link_invalid")
        if not self._issuer_is_live(row):
            raise _err("file.link_invalid")
        if row.method == "PUT" and row.minted >= 1:
            raise _err("file.link_invalid")  # a PUT link is redeemed once
        row.minted += 1
        row.minted_credential_id = new_id("crd")
        return LinkRedemption(
            credential_id=row.minted_credential_id,
            link_id=row.id,
            file_id=row.file_id,
            method=row.method,
            tenant_id=row.tenant_id,
            expires_at=row.expires_at,
            max_size=row.max_size,
        )

    async def download_through_link(
        self, redemption: LinkRedemption, *, file_id: str | None = None
    ) -> tuple[bytes, dict[str, str]]:
        """Serve a ``GET`` link's bytes with the headers rule 6 requires.

        ``file_id`` is the file the request asks for. The link's credential admits one row, so
        asking for any other file is ``file.link_invalid`` rather than somebody else's bytes.
        """
        link_row = self._admitted_row(redemption, "GET")
        if file_id is not None and file_id != link_row.file_id:
            raise _err("file.link_invalid")
        row = self._files[link_row.file_id]
        key = tenant_object_key(row.tenant_id, row.id)
        self.store.database_tenant = row.tenant_id
        try:
            sealed = b"".join([chunk async for chunk in self.store.get(row.tenant_id, key, None)])
        finally:
            self.store.database_tenant = None
        body = self._open(row.tenant_id, row.id, sealed)
        headers = {
            "Content-Disposition": f'attachment; filename="{row.name}"',
            "X-Content-Type-Options": "nosniff",
        }
        return body, headers

    async def complete_link_upload(
        self, redemption: LinkRedemption, data: bytes, *, file_id: str | None = None
    ) -> FileMeta:
        """``oaf.complete_link_upload`` (A102): the row write of an upload through a link.

        It admits only the credential minted for this link, so a credential from another link, a
        session credential or an expired one cannot finish this file (fix round 5, NI4-B).
        """
        self._enter("complete_link_upload")
        link_row = self._admitted_row(redemption, "PUT")
        if file_id is not None and file_id != link_row.file_id:
            # The `file_link` credential's policy admits one `files` row: another link's
            # credential, a session credential or an expired one reaches nothing here.
            raise _err("file.link_invalid")
        row = self._files.get(link_row.file_id)
        if row is None or row.tenant_id != link_row.tenant_id:
            raise _err("file.link_invalid")
        if not self._may_store(row, link_row):
            raise _err("file.already_uploaded")
        if link_row.max_size is not None and len(data) > link_row.max_size:
            raise _err("file.too_large")
        if row.max_size is not None and len(data) != row.max_size:
            # The declared size is what `create_file` reserved; a short body is a mismatch.
            raise _err("file.size_mismatch")
        # Each write has its own object, as the real module's salted paths do, and becomes the
        # file's only if the link may still store once the bytes are there: a reserve or another
        # upload may have come while this one was writing. Nothing awaits from here on.
        own = tenant_object_key(row.tenant_id, row.id)
        staged = f"{own}.{uuid.uuid4().hex}"
        await self._write_bytes(row.tenant_id, row.id, data, object_key=staged)
        if not self._may_store(row, link_row):
            self.store.discard(staged)
            raise _err("file.link_invalid")
        self.store.promote(staged, own)
        row.size = len(data)
        row.digest = hashlib.sha256(data).hexdigest()
        row.state = "stored"
        self._emit(
            "file.file.stored",
            {
                "file_id": row.id,
                "owner": row.owner.model_dump(mode="json"),
                "size": row.size,
                "content_type": row.content_type,
            },
            row.tenant_id,
        )
        # Under a `file_link` credential the module writes its file row and its outbox rows, and
        # never the audit table directly (fix round 4, T9): M13 reads the outbox.
        self.audit.append({"action": "file.upload_completed", "file_id": row.id, "via": "outbox"})
        return self._meta(row)

    @staticmethod
    def _may_store(row: _FileRow, link: _LinkRow) -> bool:
        """The file is still to be stored, and a keyed one by this link: a later reservation
        supersedes every earlier link (OpenAgenticFramework#655)."""
        return row.state == "pending" and (row.write_key is None or row.newest_link == link.id)

    # --- InstallationObjects (ADR 0006 rule 8) ----------------------------------------------------

    async def put_installation_object(
        self, kind: InstallationObjectKind, identity_digest: str, data: AsyncIterator[bytes]
    ) -> InstallationObject:
        self._enter("put_installation_object")
        body = b"".join([chunk async for chunk in data])
        self._installation[(kind, identity_digest)] = body
        # The content digest recorded at write time (``installation_objects.content_digest``):
        # every read is checked against it, never against the bytes it is reading.
        self._installation_sha256[(kind, identity_digest)] = hashlib.sha256(body).hexdigest()
        await self.store.put_installation(installation_object_key(kind, identity_digest), body)
        self._record_audit(None, "installation_object.put", kind=kind, digest=identity_digest)
        return InstallationObject(kind=kind, identity_digest=identity_digest, size=len(body))

    async def get_installation_object_for_run(
        self, ctx: TenantContext, kind: InstallationObjectKind, identity_digest: str
    ) -> AsyncIterator[bytes]:
        self._enter("get_installation_object_for_run")
        run = self._runs.get(ctx.actor.id)
        if run is None or run.tenant_id != ctx.tenant_id:
            raise _err("installation_object.not_found")
        body = self._installation.get((kind, identity_digest))
        if body is None:
            raise _err("installation_object.not_found")
        if identity_digest not in run.pins:
            raise _err("installation_object.not_pinned")
        if hashlib.sha256(body).hexdigest() != self._installation_sha256[(kind, identity_digest)]:
            raise _err("file.integrity_failed")
        yield body

    def installation_keys(self) -> list[str]:
        return [installation_object_key(kind, digest) for kind, digest in self._installation]  # type: ignore[arg-type]

    # --- FilesMaintenance and TenantIds (ADR 0006 rule 10, A6) ------------------------------------

    def enqueue_tenant_purge(self, tenant_id: str) -> None:
        """``oaf.enqueue_tenant_purge()``, written in M2's deletion transaction."""
        self._tombstones.setdefault(
            tenant_id, _Tombstone(tenant_id=tenant_id, deleted_at=self.clock.now())
        )

    async def purge_deleted_tenants(self) -> int:
        self._enter("purge_deleted_tenants")
        now = self.clock.now()
        purged = 0
        for tombstone in self._tombstones.values():
            if tombstone.purged_at is not None:
                continue
            if now - tombstone.deleted_at <= PURGE_GRACE:
                continue  # claimed only past the grace
            try:
                self._enter("purge_prefix")
                await self.store.purge_prefix(tombstone.tenant_id)
            except ApiError as exc:
                tombstone.attempts += 1
                tombstone.last_error = exc.code
                continue
            tombstone.purged_at = now
            purged += 1
            self._emit("file.tenant.purged", {"tenant_tombstone_id": tombstone.tenant_id}, None)
        return purged

    async def sweep_installation(self) -> SweepReport:
        self._enter("sweep_installation")
        return SweepReport()

    async def purge_health(self) -> PurgeHealth:
        self._enter("purge_health")
        now = self.clock.now()
        stalled = 0
        failed = 0
        for tombstone in self._tombstones.values():
            failed += tombstone.attempts
            if tombstone.purged_at is not None:
                continue
            if now - tombstone.deleted_at > PURGE_GRACE + timedelta(days=1):
                stalled += 1
                if tombstone.tenant_id not in self._stalled_seen:
                    self._stalled_seen.add(tombstone.tenant_id)
                    # m6: M18's maintenance holds no credential, so it emits the fact on the
                    # installation stream and M13 raises the platform-health alert.
                    self._emit(
                        "file.tenant_purge.stalled",
                        {"attempts": tombstone.attempts, "last_error": tombstone.last_error},
                        None,
                    )
        return PurgeHealth(stalled=stalled, failed_attempts=failed)

    async def purge_grace(self) -> timedelta:
        return PURGE_GRACE

    async def backup_objects(self, destination: BackupTarget) -> ObjectBackupReport:
        self._enter("backup_objects")
        snapshot = self.store.snapshot()
        self._backups[destination.uri] = snapshot
        return ObjectBackupReport(
            objects=len(snapshot), bytes=sum(len(body) for body in snapshot.values())
        )

    async def restore_objects(self, source: BackupTarget) -> ObjectRestoreReport:
        self._enter("restore_objects")
        snapshot = self._backups.get(source.uri, {})
        self.store.restore_snapshot(snapshot, at=self.clock.now())
        rows = [row for row in self._files.values() if row.state == "stored"]
        missing = sum(1 for row in rows if tenant_object_key(row.tenant_id, row.id) not in snapshot)
        return ObjectRestoreReport(
            objects=len(snapshot),
            bytes=sum(len(body) for body in snapshot.values()),
            missing=missing,
        )

    async def is_tenant_id_tombstoned(self, tenant_id: str) -> bool:
        """``oaf.tenant_id_tombstoned(uuid)`` for M2 at tenant creation (ADR 0006 A6)."""
        self._enter("is_tenant_id_tombstoned")
        return tenant_id in self._tombstones

    # --- probes -----------------------------------------------------------------------------------

    def api_origin(self) -> str:
        return self._api_origin

    def events(self) -> Sequence[ModuleEvent]:
        return list(self.outbox)

    def file_row_states(self) -> Mapping[str, FileState]:
        return {row.id: row.state for row in self._files.values()}

    def context(
        self,
        tenant: str,
        kind: Literal["session", "api_key", "run", "job", "delegation"] = "session",
        *,
        actor_id: str | None = None,
    ) -> TenantContext:
        """A context plus its credential row, so links bound to it can be revoked.

        A real implementation gets contexts from M1; this is the stand-in for a harness that has
        no identity fake to hand.
        """
        from oaf_kernel.context import Actor

        actor_kind = "run" if kind == "run" else ("job" if kind == "job" else "user")
        ctx = TenantContext(
            tenant_id=tenant,
            actor=Actor(kind=actor_kind, id=actor_id or new_id("usr")),
            credential=kind,
            credential_hash=SecretStr(f"planted-{kind}-{new_id('crd')}"),
            source="api_key" if kind == "api_key" else "system" if kind == "job" else "ui",
            request_id=new_id("req"),
        )
        self.register_credential(ctx)
        return ctx


class FakeFilesInternal:
    """``FilesInternalV1`` over a ``FakeFiles``: the runner's calls, its own run only, and the
    email-intake job's ``store_file``, its own firing's trigger only (oaf-kernel#213).

    The context is the one bound to the call (``bind_credential``, or the internal listener's
    resolver), never an argument, exactly as a handler mounted with ``mount_internal`` sees it. A
    kind other than ``run`` is refused here as well as by the listener, so the fake cannot be
    driven into answering a session. Every other file is ``file.not_found``, the answer for
    another tenant's file, so the three cases cannot be told apart.
    """

    def __init__(
        self, files: FakeFiles, package_objects: Mapping[str, Iterable[str]] | None = None
    ) -> None:
        self.files = files
        #: (tenant, run id) -> the files its starter handed to that run (``grant_run_files``).
        self._granted: dict[tuple[str, str], set[str]] = {}
        # Package identity digest -> the handles of its signatures and certificates, as M5
        # recorded them at install (``PackageMount``); ``oaf-api`` reads them in process.
        self._package_objects: dict[str, frozenset[str]] = {
            digest: frozenset(objects) for digest, objects in (package_objects or {}).items()
        }

    def add_package_objects(self, package_digest: str, objects: Iterable[str]) -> None:
        """Record a package's signature and certificate handles (M5's install, in effect)."""
        self._package_objects[package_digest] = frozenset(objects)

    @staticmethod
    def _run_ctx() -> tuple[TenantContext, OwnerRef]:
        ctx = current_tenant_context.get()
        if ctx is None:
            raise RuntimeError("FakeFilesInternal is called with a bound credential")
        if ctx.credential != "run" or ctx.actor.kind != "run":
            raise ApiError("auth.credential_kind_not_accepted", status=403)
        return ctx, OwnerRef(kind="run", id=ctx.actor.id)

    async def _own(self, ctx: TenantContext, own: OwnerRef, file_id: str) -> FileMeta:
        meta = await self.files.get_file(ctx, file_id)  # another tenant's: file.not_found
        if meta.owner != own and file_id not in self._granted.get((ctx.tenant_id, own.id), ()):
            raise _err("file.not_found")
        return meta

    async def grant_run_files(self, request: GrantRunFiles) -> RunFilesGranted:
        """A start hands these files to ``run_id``: all or none, each one its starter, a person
        (oaf-box#16) or a parent run (oaf-orchestrator#40), may read."""
        ctx = current_tenant_context.get()
        if ctx is None:
            raise RuntimeError("FakeFilesInternal is called with a bound credential")
        if ctx.credential not in ("session", "api_key", "run"):
            raise ApiError("auth.credential_kind_not_accepted", status=403)
        if not self.files._credential_is_live(ctx):
            raise ApiError("auth.unauthenticated", status=401)
        for file_id in request.file_ids:
            if ctx.credential == "run":
                meta = await self._own(ctx, OwnerRef(kind="run", id=ctx.actor.id), file_id)
            else:
                meta = await self.files.get_file(ctx, file_id)  # not theirs to read: not_found
            if meta.state == "tombstoned":
                raise _err("file.not_found")
            if meta.state != "stored":
                raise _err("file.not_uploaded")
        self._granted.setdefault((ctx.tenant_id, request.run_id), set()).update(request.file_ids)
        return RunFilesGranted(run_id=request.run_id, file_ids=request.file_ids)

    async def create_run_file(self, request: CreateRunFile) -> RunFileCreated:
        ctx, own = self._run_ctx()
        meta, link = await self.files.create_file(
            ctx, own, request.name, request.content_type, request.size
        )
        return RunFileCreated(file=meta, upload=link)

    async def get_file(self, request: GetFile) -> FileMeta:
        ctx, own = self._run_ctx()
        return await self._own(ctx, own, request.file_id)

    async def issue_download_link(self, request: IssueDownloadLink) -> Link:
        ctx, own = self._run_ctx()
        await self._own(ctx, own, request.file_id)
        return await self.files.issue_download_link(ctx, request.file_id)

    async def store_file(self, request: StoreIntakeFile) -> FileMeta:
        """The email-intake job's attachment (oaf-kernel#213), a file of its firing's trigger."""
        ctx = current_tenant_context.get()
        if ctx is None:
            raise RuntimeError("FakeFilesInternal is called with a bound credential")
        if ctx.credential != "job" or ctx.actor.kind != "job":
            raise ApiError("auth.credential_kind_not_accepted", status=403)
        if not self.files._credential_is_live(ctx):
            raise ApiError("auth.unauthenticated", status=401)
        binding = self.files.firing_binding(ctx)
        if binding is None or binding != (request.trigger_id, "email"):
            raise _forbidden()
        if len(request.data) > INTAKE_FILE_MAX_BYTES:
            raise _err("file.too_large")
        data = bytes(request.data)

        async def one() -> AsyncIterator[bytes]:
            yield data

        owner = OwnerRef(kind="trigger", id=request.trigger_id)
        return await self.files.store_file(ctx, owner, request.name, request.content_type, one())

    async def get_installation_object_for_run(
        self, request: GetInstallationObjectForRun
    ) -> InstallationObjectChunk:
        ctx, _ = self._run_ctx()
        run = self.files._runs.get(ctx.actor.id)
        if run is None or run.tenant_id != ctx.tenant_id:
            raise _err("installation_object.not_pinned")
        if request.package_digest not in run.pins:
            raise _err("installation_object.not_pinned")
        if request.kind == "extension_signature":
            owned = request.identity_digest in self._package_objects.get(
                request.package_digest, frozenset()
            )
        else:
            owned = request.identity_digest == request.package_digest
        if not owned:
            raise _err("installation_object.not_pinned")
        key = (request.kind, request.identity_digest)
        body = self.files._installation.get(key)
        if body is None:
            raise _err("installation_object.not_found")
        recorded = self.files._installation_sha256[key]  # written at put, never recomputed
        if hashlib.sha256(body).hexdigest() != recorded:
            raise _err("file.integrity_failed")
        end = request.offset + request.length
        return InstallationObjectChunk(
            size=len(body),
            offset=request.offset,
            content_sha256=recorded,
            data=base64.b64encode(body[request.offset : end]),
        )


def owner_kind_is_known(kind: str) -> bool:
    """Whether ``kind`` is one of the nine ``OwnerRef`` kinds (section 2)."""
    return kind in OWNER_KINDS


def owner_kinds() -> tuple[OwnerKind, ...]:
    return (
        "run",
        "agent",
        "workflow",
        "trigger",
        "installation",
        "template",
        "tenant_export",
        "extension_package",
        "openapi_import",
    )
