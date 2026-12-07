# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""``FakeVault``: M03's fake (contract section 6), in memory, with real AES-GCM.

Every stored value is encrypted under a per-tenant (or installation) data key, and every data key is
wrapped under a fake master key, with the associated data of ADR 0016 point 2 and the contract's
section 1, so a ciphertext moved to another row does not open and a deleted tenant's secrets are
gone with its keys. Nothing here returns a stored value except ``use_secret``, the run methods and
the installation reader, and each of those appends to ``reads``.

Besides the contract's Protocols, the fake carries the rows and definers M3 reads but other modules
write, as test seams: M2's lifecycle rows (``plant_lifecycle_row``) and tenant state
(``set_tenant_state``), the sign-up key job (``enqueue_signup_key_job``,
``dequeue_tenant_key_job``, ``create_signup_tenant_key``, ``run_key_worker``), and direct reads and
writes of its own rows (``ciphertext_of``, ``damage_tenant_key``, …). Each follows the contract text
it names.

**Permissions.** Given an ``identity`` (M1's fake), the vault declares the contract module's
``ACTIONS`` on it and checks each public operation of section 3 with ``authorize`` on the action
section 3 maps it to (``secret.read``, ``secret.create``, ``secret.update``, ``secret.delete``,
``vault.rotate``); a scheduled rotation under a ``job`` credential is admitted by its kind. Without
one, those checks allow everything (for callers that test only their own logic).

Phase 2 adds file keys (``FileKeys``) and ``oaf-triggers``' ``verify_webhook_signature``. Phase 3
stores minted tokens encrypted under the tenant key, so tenant-key rotation re-encrypts them, and
adds the installation root key: ``installation_root_public_key`` and ``sign`` for scope
``installation_root`` only (P3S-1), for the installation operator (``mark_operator``, or M1's fake's
operators). Publisher keys and the ``publisher`` scope stay in phase 5, the runner CA in phase 6.
"""

import asyncio
import base64
import binascii
import hashlib
import hmac
import json
import os
import re
import secrets
import uuid
from collections.abc import Awaitable, Callable, Sequence
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import Any, Literal, Protocol, cast

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt
from pydantic import SecretBytes, SecretStr

from oaf_kernel.audit import AuditEntry
from oaf_kernel.context import Actor, CredentialKind, TenantContext
from oaf_kernel.contracts.m03_vault import (
    ACTIONS,
    MAX_SEALED_WIRE_NUMBER,
    BrokerCredential,
    FileKey,
    FileKeyHandle,
    MasterKeyInfo,
    MintedCredential,
    MintedRevoked,
    MintForRun,
    RevokeMinted,
    RotationProgress,
    RunMintedCredential,
    SecretKind,
    SecretMeta,
    SecretValue,
    UseSecret,
    VaultHealth,
    WrappedTenantKey,
)
from oaf_kernel.contracts.m05_tools import ConnectionInfo
from oaf_kernel.db import current_tenant_context
from oaf_kernel.errors import ApiError
from oaf_kernel.events import Event
from oaf_kernel.fakes.m01_identity import FakeIdentity
from oaf_kernel.ids import new_id
from oaf_kernel.pagination import Page, PageParams, decode_cursor, encode_cursor
from oaf_kernel.time import utcnow

__all__ = ["ALLOWED_MODULES", "STATUS", "FakeVault", "FakeVaultInternal", "SecretRead"]

ALLOWED_MODULES = frozenset({"M4", "M5", "M11", "M12", "M13"})
_PROVIDER_PREFIX = "provider:"
_CHAT_ADAPTER_PREFIX = "chat_adapter:"
#: The hidden tenant purposes and the one module whose door reaches each: no public operation sees,
#: lists, replaces or deletes them (oaf-api#17; P4S-31 adds ``chat_adapter``, held for M13).
_HIDDEN: dict[str, str] = {"provider_key": "M4", "chat_adapter": "M13"}
_RESERVED_PREFIXES = (_PROVIDER_PREFIX, _CHAT_ADAPTER_PREFIX)
KEY_ID = re.compile(r"mk-[0-9a-f]{12}")
BACKUP_FORMAT = "oaf/master-key-backup/v1"
SIGNUP_PENDING_WARNING = timedelta(minutes=5)
JOB_LEASE = timedelta(minutes=5)
MINT_LIFE = timedelta(hours=1)
# Who holds values sealed under an installation-key version (M03 open question 7, ruled 2026-10-31).
SEALED_VALUE_OWNERS: tuple[Literal["m01", "m13"], ...] = ("m01", "m13")

# Section 5 statuses, plus the kernel codes the vault raises as-is.
STATUS: dict[str, int] = {
    "vault.secret_not_found": 404,
    "vault.secret_name_taken": 409,
    "vault.invalid_secret_value": 400,
    "vault.tenant_key_pending": 409,
    "vault.unavailable": 503,
    "vault.service_not_allowed": 403,
    "vault.not_bound_to_run": 403,
    "vault.mint_not_supported": 400,
    "vault.connection_needs_attention": 409,
    "vault.not_injectable": 403,
    "vault.no_injection_on_remote_runner": 403,
    "vault.file_key_not_found": 404,
    "vault.file_key_exists": 409,
    "vault.rotation_in_progress": 409,
    "vault.master_key_exists": 409,
    "vault.key_not_found": 404,
    "vault.backup_invalid": 400,
    "vault.destroy_condition_not_met": 409,
    "vault.signing_key_not_found": 404,
    "vault.provider_not_bound_to_run": 403,
    "vault.tenant_deleted": 409,
    "vault.lifecycle_row_invalid": 409,
    "vault.sealed_value_invalid": 400,
    "auth.forbidden": 403,
    "auth.credential_kind_not_accepted": 403,
    "platform.internal": 500,
}

# The field names the contract states for a kind; other kinds take any non-empty fields.
_KIND_FIELDS: dict[str, frozenset[str]] = {
    "api_key": frozenset({"api_key"}),
    "username_password": frozenset({"username", "password"}),
    "aws_access_key": frozenset({"access_key_id", "secret_access_key"}),
}

_SECRETS_KINDS: frozenset[CredentialKind] = frozenset({"session", "api_key"})
_USE_KINDS: frozenset[CredentialKind] = frozenset({"session", "api_key", "job"})
# Section 3, ``FileKeys.*``. ``file_link`` is not here: ``file_keys``' policy does not admit it.
# It reaches exactly two things, through definers keyed on ``oaf.current_file_link()``:
# ``unwrap_file_key`` of its one file (``m03_vault.file_key_for_link()``, fix round 3) and, for a
# ``PUT`` link, ``create_file_key`` of that file (``create_file_key_for_link()``, fix round 4).
_FILE_KEY_KINDS: frozenset[CredentialKind] = frozenset(
    {"session", "api_key", "run", "delegation", "job"}
)


def _one_field(value: SecretValue) -> None:
    """A webhook signing secret is one opaque value, the HMAC key; any other shape could never
    verify, so it is not stored (oaf-api#429 review)."""
    if len(value.fields) != 1:
        raise ApiError("vault.invalid_secret_value", status=400, details={"field": "value"})


def _error(code: str, **details: object) -> ApiError:
    return ApiError(code, status=STATUS[code], details=dict(details))


class _Unwrap(Exception):
    """A row that will not open (a damaged row, or a key that is gone)."""


def _seal(key: bytes, plaintext: bytes, aad: bytes) -> tuple[bytes, bytes]:
    nonce = os.urandom(12)
    return nonce, AESGCM(key).encrypt(nonce, plaintext, aad)


def _open(key: bytes, nonce: bytes, ciphertext: bytes, aad: bytes) -> bytes:
    try:
        return AESGCM(key).decrypt(nonce, ciphertext, aad)
    except (InvalidTag, ValueError) as exc:
        raise _Unwrap from exc


def _json_aad(data: dict[str, object]) -> bytes:
    return json.dumps(data, sort_keys=True, separators=(",", ":")).encode()


def _tenant_key_aad(tenant: str, version: int) -> bytes:
    return _json_aad({"purpose": "oaf/tenant-key/v1", "tenant_id": tenant, "key_version": version})


def _installation_key_aad(version: int) -> bytes:
    return _json_aad({"purpose": "oaf/installation-key/v1", "key_version": version})


def _nul(*parts: str) -> bytes:
    return "\0".join(parts).encode()


def _scrypt(passphrase: SecretStr, salt: bytes) -> bytes:
    return Scrypt(salt=salt, length=32, n=2**14, r=8, p=1).derive(
        passphrase.get_secret_value().encode()
    )


@dataclass(frozen=True)
class SecretRead:
    """One entry of ``secret_access_log``: who read which secret, for which run, and why."""

    tenant: str | None
    secret: str
    service: str
    run: str | None
    reason: str


@dataclass
class _MasterKey:
    key_id: str
    material: bytes | None = field(repr=False)  # plaintext key bytes: never in a repr
    state: Literal["pending", "active", "retired", "destroyed"]
    activated_at: datetime | None = None
    retired_at: datetime | None = None
    backup_confirmed_at: datetime | None = None
    destroyed_at: datetime | None = None
    rotation_due_at: datetime | None = None

    def info(self) -> MasterKeyInfo:
        return MasterKeyInfo(
            key_id=self.key_id,
            state=self.state,
            backup_confirmed_at=self.backup_confirmed_at,
            retired_at=self.retired_at,
        )


@dataclass
class _WrappedKey:
    master_key_id: str
    nonce: bytes
    wrapped: bytes


@dataclass
class _FileKey:
    """One ``file_keys`` row: the object's data key, wrapped under a tenant-key version."""

    tenant: str
    file_id: str
    key_version: int
    nonce: bytes
    wrapped: bytes
    created_at: datetime


@dataclass
class _Secret:
    id: str
    tenant: str
    name: str
    kind: SecretKind
    description: str | None
    created_by: str
    created_at: datetime
    purpose: Literal["general", "webhook_signing", "provider_key", "chat_adapter"]
    bound_ref: str | None
    key_version: int
    nonce: bytes
    ciphertext: bytes
    last_used_at: datetime | None = None
    last_rotated_at: datetime | None = None

    def meta(self) -> SecretMeta:
        return SecretMeta(
            id=self.id,
            name=self.name,
            kind=self.kind,
            description=self.description,
            created_by=self.created_by,
            created_at=self.created_at,
            last_used_at=self.last_used_at,
            last_rotated_at=self.last_rotated_at,
        )


@dataclass
class _InstallationSecret:
    id: str
    name: str
    purpose: str
    key_version: int
    nonce: bytes
    ciphertext: bytes


@dataclass
class _LifecycleRow:
    id: str
    op: Literal["create", "delete"]
    tenant: str
    by: str
    current_transaction: bool
    created_at: datetime
    key_state: Literal["pending_key", "key_created"] | None


@dataclass
class _Job:
    id: str
    lifecycle_id: str
    state: Literal["queued", "leased", "cancelled"] = "queued"
    leased_until: datetime | None = None


@dataclass
class _Binding:
    secret_id: str
    enters_box: bool
    mintable: bool


@dataclass
class _Minted:
    id: str
    tenant: str
    run_id: str
    secret_id: str
    expires_at: datetime
    key_version: int = 0
    nonce: bytes = field(default=b"", repr=False)
    ciphertext: bytes = field(default=b"", repr=False)  # the token, under the tenant key
    revoked_at: datetime | None = None


@dataclass
class _Ctx:
    """Who to record as the actor of an audit entry or event."""

    actor: Actor
    source: Literal["ui", "api_key", "mcp", "assistant", "publisher", "system", "file_link"]
    request_id: str

    @classmethod
    def of(cls, ctx: TenantContext | None, system: str = "oaf-api") -> "_Ctx":
        if ctx is None:
            return cls(Actor(kind="system", id=system), "system", new_id("req"))
        return cls(ctx.actor, ctx.source, ctx.request_id)


@dataclass
class _Rotation:
    progress: RotationProgress


class FileLinkLookup(Protocol):
    """``oaf.current_file_link()`` for a context: ``(link_id, file_id, method)``, or ``None`` when
    the credential is not a live ``file_link``."""

    def __call__(self, ctx: TenantContext) -> tuple[str, str, Literal["GET", "PUT"]] | None: ...


@dataclass
class _McpServerState:
    """M5's MCP server as M3 checks it per call (oaf-kernel#192)."""

    tenant: str
    secret_id: str
    host_allowed: bool = True
    deleted: bool = False


class RunConnections(Protocol):
    """M05 as M03 asks it in process for a run's use (OpenAgenticFramework#671)."""

    async def get_connection(self, ctx: TenantContext, connection_id: str) -> ConnectionInfo: ...

    def mcp_secret_connection(self, ctx: TenantContext, server_id: str) -> ConnectionInfo | None:
        """The connection of a server the run pins, or ``None`` for anything else."""
        ...

    async def record_first_use(
        self, ctx: TenantContext, connection_id: str, assignment_id: str
    ) -> None: ...


class FakeVault:
    """Implements ``Secrets``, ``SecretUse`` (through ``for_module``), ``RunCredentials``,
    ``TenantKeys``, ``FileKeys``, ``InstallationSecrets`` and ``MasterKeys`` in memory, and
    ``WebhookSigning`` through ``as_service("oaf-triggers")``."""

    def __init__(
        self,
        clock: Callable[[], datetime] = utcnow,
        *,
        rotation_period: timedelta = timedelta(days=365),
        retention: timedelta = timedelta(days=35),
        grace: timedelta = timedelta(hours=1),
        identity: FakeIdentity | None = None,
        file_links: FileLinkLookup | None = None,
        connections: RunConnections | None = None,
    ) -> None:
        self._clock = clock
        # M05 (OpenAgenticFramework#671). Given one, it decides every brokered use and there is no
        # other answer: a connection or server it does not know is refused, whatever ``bind`` or
        # ``bind_mcp`` planted. Without one nothing is ever restricted, as before.
        self._connections = connections
        #: Awaited between the read of a value and M05's second answer, and between that answer
        #: and ``record_first_use``: where a test makes an assignment change under a request.
        self.after_read: Callable[[], Awaitable[None]] | None = None
        self.before_first_use: Callable[[], Awaitable[None]] | None = None
        self._identity = identity
        # M1's ``oaf.current_file_link()``: what a ``file_link`` credential names. Without a
        # lookup every ``file_link`` call is refused, which is the closed answer.
        self._file_links = file_links or (identity.current_file_link if identity else None)
        if identity is not None:
            identity.declare_actions(ACTIONS)
        self.rotation_period = rotation_period  # P
        self.retention = retention  # R
        self.grace = grace  # G
        self.reads: list[SecretRead] = []
        self.audit: list[AuditEntry] = []
        self.events: list[Event] = []
        self.minted: list[_Minted] = []
        self._masters: dict[str, _MasterKey] = {}
        self._active_key_id: str | None = None
        self._key_file_lost = False
        self._volume: dict[str, bytes] = {}  # path on the master-key volume -> bytes
        self._tenant_keys: dict[str, dict[int, _WrappedKey]] = {}
        self._tenant_current: dict[str, int] = {}
        self._secrets: dict[str, _Secret] = {}
        self._file_keys: dict[tuple[str, str], _FileKey] = {}
        self._installation_keys: dict[int, _WrappedKey] = {}
        self._installation_current = 0
        self._installation_secrets: dict[str, _InstallationSecret] = {}
        # OQ 7: each owner's last report per retired version, (owner, key_version) -> (sequence
        # number, count), and the sequence number at which each installation-key version was
        # retired. A report writes rows only for the retired versions below its scan version.
        self._seq = 0
        self._holder_reports: dict[tuple[str, int], tuple[int, int]] = {}
        self._installation_retired: dict[int, int] = {}
        self._lifecycle: dict[str, _LifecycleRow] = {}
        self._deleted_tenants: set[str] = set()
        self._jobs: list[_Job] = []
        self._bindings: dict[tuple[str, str], _Binding] = {}
        # oaf-kernel#224: job credential hash -> (tenant, watcher trigger, connection): the
        # poll's binding. And M5's state as M3 reads it on every call, never a stored answer:
        # connection -> (tenant, its current secret id); a deleted connection is absent.
        self._watcher_polls: dict[str, tuple[str, str, str]] = {}
        self._watcher_connections: dict[str, tuple[str, str]] = {}
        self._provider_bindings: dict[tuple[str, str], str] = {}
        # oaf-kernel#192: M5's state as M3 reads it on every call, never a stored answer: each
        # server's (tenant, secret id, host admitted by secret_hosts, deleted), and each
        # (tenant, run)'s pinned servers.
        self._mcp_servers: dict[str, _McpServerState] = {}
        self._mcp_pins: dict[tuple[str, str], set[str]] = {}
        self._failing_mints: set[str] = set()
        self._fail_next: dict[str, str] = {}
        self._master_rotation: _Rotation | None = None
        self._tenant_rotations: dict[str, _Rotation] = {}
        self._installation_rotation: _Rotation | None = None
        # Phase 3 (P3S-1): the installation root key, made on first use; the private half never
        # leaves the fake.
        self._root: tuple[str, Ed25519PrivateKey] | None = None
        self._operators: set[str] = set()

    # --- clients bound to an identity ---

    def for_module(self, module: str) -> "ModuleClient":
        """A client bound to an in-process module's identity (the real ``vault.for_module``)."""
        return ModuleClient(self, module)

    def as_service(self, service: str) -> "ServiceClient":
        """The vault as another process reaches it over an ADR 0020 internal call (ruling R23)."""
        return ServiceClient(self, service)

    # --- told to fail ---

    def fail_next(self, operation: str, code: str) -> None:
        """The next call of ``operation`` (a method name) raises ``code`` (a section 5 code)."""
        if code not in STATUS:
            raise ValueError(f"not an M03 error code: {code!r}")
        self._fail_next[operation] = code

    def fail_mint(self, connection_id: str) -> None:
        """``mint_for_run`` for this connection raises ``vault.connection_needs_attention``."""
        self._failing_mints.add(connection_id)

    def mark_operator(self, actor_id: str) -> None:
        """``actor_id`` is the installation operator (with an identity, M1's ``operators`` are
        too)."""
        self._operators.add(actor_id)

    def minted_tokens(self, run_id: str) -> list[tuple[int, datetime, datetime | None]]:
        """Each minted token record of the run: ``(key_version, expires_at, revoked_at)``."""
        return [
            (m.key_version, m.expires_at, m.revoked_at) for m in self.minted if m.run_id == run_id
        ]

    def lose_key_file(self) -> None:
        """The active master key's file is gone: the vault fails closed (ADR 0016 point 10)."""
        self._key_file_lost = True

    # --- bookkeeping ---

    def _now(self) -> datetime:
        return self._clock()

    def _enter(self, operation: str, *, needs_key: bool = True) -> None:
        if (code := self._fail_next.pop(operation, None)) is not None:
            raise _error(code)
        if needs_key and (self._key_file_lost or self._active_key_id is None):
            raise _error("vault.unavailable")

    @staticmethod
    def _admit(ctx: TenantContext, kinds: frozenset[CredentialKind]) -> None:
        if ctx.credential not in kinds:
            raise _error("auth.credential_kind_not_accepted")

    async def _authorize(self, ctx: TenantContext, action: str) -> None:
        """Section 3's action for a public operation, on M1's ``authorize`` (session or API key;
        a ``job`` is admitted by its kind)."""
        if self._identity is not None and ctx.credential in _SECRETS_KINDS:
            await self._identity.authorize(ctx, action)

    def _record(
        self,
        who: _Ctx,
        action: str,
        target_kind: str,
        target_id: str,
        tenant: str | None,
        after: dict[str, object] | None = None,
    ) -> None:
        self.audit.append(
            AuditEntry(
                scope="tenant" if tenant is not None else "installation",
                tenant_id=tenant,
                actor=who.actor,
                source=who.source,
                action=action,
                target_kind=target_kind,
                target_id=target_id,
                before=None,
                after=after,
                at=self._now(),
                request_id=who.request_id,
            )
        )

    def _emit(self, who: _Ctx, type_: str, tenant: str | None, payload: dict[str, object]) -> None:
        self.events.append(
            Event(
                id=new_id("evt"),
                scope="tenant" if tenant is not None else "installation",
                tenant_id=tenant,
                type=type_,
                time=self._now(),
                actor=who.actor,
                payload=payload,
            )
        )

    # --- master-key material ---

    def _material(self, key_id: str) -> bytes:
        key = self._masters.get(key_id)
        if key is None or key.material is None:
            raise _Unwrap
        if key_id == self._active_key_id and self._key_file_lost:
            raise _Unwrap
        return key.material

    def _wrap(self, dek: bytes, aad: bytes, master_key_id: str | None = None) -> _WrappedKey:
        key_id = master_key_id or self._active_key_id
        if key_id is None:
            raise _error("vault.unavailable")
        nonce, wrapped = _seal(self._material(key_id), dek, aad)
        return _WrappedKey(key_id, nonce, wrapped)

    def _unwrap(self, row: _WrappedKey, aad: bytes) -> bytes:
        return _open(self._material(row.master_key_id), row.nonce, row.wrapped, aad)

    # --- secrets: value handling ---

    @staticmethod
    def _normalise(value: SecretValue) -> dict[str, str]:
        fields = {k: v.get_secret_value().strip() for k, v in value.fields.items()}
        if not fields or any(not k or not v for k, v in fields.items()):
            raise _error("vault.invalid_secret_value")
        required = _KIND_FIELDS.get(value.kind)
        if required is not None and set(fields) != required:
            raise _error("vault.invalid_secret_value")
        return fields

    def _tenant_dek(self, tenant: str, version: int) -> bytes:
        row = self._tenant_keys.get(tenant, {}).get(version)
        if row is None:
            raise _Unwrap
        return self._unwrap(row, _tenant_key_aad(tenant, version))

    def _encrypt_secret(
        self, tenant: str, secret_id: str, version: int, kind: str, fields: dict[str, str]
    ) -> tuple[bytes, bytes]:
        plaintext = json.dumps({"kind": kind, "fields": fields}).encode()
        aad = _nul("oaf/secret/v1", tenant, secret_id, str(version))
        return _seal(self._tenant_dek(tenant, version), plaintext, aad)

    def _decrypt_secret(self, row: _Secret) -> SecretValue:
        aad = _nul("oaf/secret/v1", row.tenant, row.id, str(row.key_version))
        plaintext = _open(
            self._tenant_dek(row.tenant, row.key_version), row.nonce, row.ciphertext, aad
        )
        data = json.loads(plaintext)
        return SecretValue(
            kind=data["kind"], fields={k: SecretStr(v) for k, v in data["fields"].items()}
        )

    def _read_value(self, row: _Secret) -> SecretValue:
        try:
            return self._decrypt_secret(row)
        except _Unwrap:
            # A stored row that does not open is a data-integrity fault (section 5): 500, and
            # the row id is the only detail. Caller-supplied sealed values are another matter.
            raise _error("platform.internal", row_id=row.id) from None

    def _secret(self, tenant: str, secret_id: str) -> _Secret:
        row = self._secrets.get(secret_id)
        if row is None or row.tenant != tenant:  # no existence oracle across tenants
            raise _error("vault.secret_not_found")
        return row

    def _current_version(self, tenant: str) -> int:
        version = self._tenant_current.get(tenant)
        if version is None:
            raise _error("vault.tenant_key_pending")
        return version

    def _secret_event(self, row: _Secret) -> dict[str, object]:
        return {"secret_id": row.id, "name": row.name, "kind": row.kind}

    # --- Secrets ---

    async def create_secret(
        self,
        ctx: TenantContext,
        name: str,
        value: SecretValue,
        description: str | None = None,
        purpose: Literal["general", "webhook_signing"] = "general",
        bound_ref: str | None = None,
    ) -> SecretMeta:
        return await self._create_secret(
            ctx, name, value, description, purpose, bound_ref, module=None
        )

    async def _create_secret(
        self,
        ctx: TenantContext,
        name: str,
        value: SecretValue,
        description: str | None,
        purpose: str,
        bound_ref: str | None,
        *,
        module: str | None,
        authorize: bool = True,
    ) -> SecretMeta:
        self._enter("create_secret")
        self._admit(ctx, _SECRETS_KINDS)
        if module is not None:
            self._door(module, purpose)
        if authorize:
            # M11's door (``WebhookSecrets``) passes False: oaf-triggers has already asked M1 for
            # ``trigger.edit`` and the target gate, and a builder is not a secrets admin.
            await self._authorize(ctx, "secret.create")
        if module is None and (purpose in _HIDDEN or name.startswith(_RESERVED_PREFIXES)):
            # A public caller cannot make a provider key or a chat adapter token, or claim either
            # name (oaf-api#17, P4S-31).
            raise ApiError("request.validation", status=400, details={"field": "purpose"})
        tenant = ctx.tenant_id
        version = self._current_version(tenant)
        fields = self._normalise(value)
        if any(s.tenant == tenant and s.name == name for s in self._secrets.values()):
            raise _error("vault.secret_name_taken")
        secret_id = new_id("sec")
        nonce, ciphertext = self._encrypt_secret(tenant, secret_id, version, value.kind, fields)
        row = _Secret(
            id=secret_id,
            tenant=tenant,
            name=name,
            kind=value.kind,
            description=description,
            created_by=ctx.actor.id,
            created_at=self._now(),
            purpose=cast(Any, purpose),
            bound_ref=bound_ref,
            key_version=version,
            nonce=nonce,
            ciphertext=ciphertext,
        )
        self._secrets[secret_id] = row
        who = _Ctx.of(ctx)
        meta: dict[str, object] = {"name": name, "kind": value.kind}
        self._record(who, "vault.secret.created", "secret", secret_id, tenant, meta)
        self._emit(who, "vault.secret.created", tenant, self._secret_event(row))
        return row.meta()

    @staticmethod
    def _door(module: str, purpose: str) -> None:
        """A hidden purpose's door: `ProviderKeySecrets` admits only M4, `ChatAdapterSecrets` only
        M13 (P4S-31)."""
        if _HIDDEN.get(purpose) != module:
            raise _error("vault.service_not_allowed")

    def _public_secret(self, tenant: str, secret_id: str) -> _Secret:
        """The row as every public operation sees it: a `provider_key` or `chat_adapter` secret is
        not there (oaf-api#17, P4S-31); only its module reaches it, through `ModuleClient`."""
        row = self._secret(tenant, secret_id)
        if row.purpose in _HIDDEN:
            raise _error("vault.secret_not_found")
        return row

    async def replace_secret_value(
        self, ctx: TenantContext, secret_id: str, value: SecretValue
    ) -> SecretMeta:
        return await self._replace_secret_value(ctx, secret_id, value, module=None)

    async def _replace_secret_value(
        self,
        ctx: TenantContext,
        secret_id: str,
        value: SecretValue,
        *,
        module: str | None,
        door: str = "provider_key",
    ) -> SecretMeta:
        self._enter("replace_secret_value")
        self._admit(ctx, _SECRETS_KINDS)
        if module is not None:
            self._door(module, door)
        await self._authorize(ctx, "secret.update")
        row = (
            self._public_secret(ctx.tenant_id, secret_id)
            if module is None
            else self._module_secret(module, ctx.tenant_id, secret_id, door)
        )
        fields = self._normalise(value)
        if value.kind != row.kind:
            raise _error("vault.invalid_secret_value")
        version = self._current_version(row.tenant)
        row.nonce, row.ciphertext = self._encrypt_secret(
            row.tenant, row.id, version, row.kind, fields
        )
        row.key_version = version
        row.last_rotated_at = self._now()
        self._changed(ctx, row, "value")
        return row.meta()

    def _changed(self, ctx: TenantContext, row: _Secret, what: str) -> None:
        who = _Ctx.of(ctx)
        after: dict[str, object] = {"name": row.name, "kind": row.kind, "what": what}
        self._record(who, "vault.secret.changed", "secret", row.id, row.tenant, after)
        self._emit(
            who, "vault.secret.changed", row.tenant, {**self._secret_event(row), "what": what}
        )

    async def update_secret_meta(
        self,
        ctx: TenantContext,
        secret_id: str,
        *,
        name: str | None = None,
        description: str | None = None,
    ) -> SecretMeta:
        self._enter("update_secret_meta")
        self._admit(ctx, _SECRETS_KINDS)
        await self._authorize(ctx, "secret.update")
        row = self._public_secret(ctx.tenant_id, secret_id)
        if name is not None and name != row.name:
            if any(s.tenant == row.tenant and s.name == name for s in self._secrets.values()):
                raise _error("vault.secret_name_taken")
            row.name = name
        if description is not None:
            row.description = description
        self._changed(ctx, row, "metadata")
        return row.meta()

    def _module_secret(self, module: str, tenant: str, secret_id: str, door: str) -> _Secret:
        """The in-process door: M4 reaches its `provider_key` secrets, M13 its `chat_adapter`
        secret, and neither anything else."""
        self._door(module, door)
        row = self._secret(tenant, secret_id)
        if row.purpose != door:
            raise _error("vault.secret_not_found")
        return row

    async def delete_secret(self, ctx: TenantContext, secret_id: str) -> None:
        await self._delete_secret(ctx, secret_id, module=None)

    async def _delete_secret(
        self,
        ctx: TenantContext,
        secret_id: str,
        *,
        module: str | None,
        door: str = "provider_key",
    ) -> None:
        self._enter("delete_secret")
        self._admit(ctx, _SECRETS_KINDS)
        if module is not None:
            self._door(module, door)
        await self._authorize(ctx, "secret.delete")
        row = (
            self._public_secret(ctx.tenant_id, secret_id)
            if module is None
            else self._module_secret(module, ctx.tenant_id, secret_id, door)
        )
        del self._secrets[secret_id]
        who = _Ctx.of(ctx)
        self._record(who, "vault.secret.deleted", "secret", row.id, row.tenant)
        self._emit(who, "vault.secret.deleted", row.tenant, {"secret_id": row.id})

    async def get_secret_meta(self, ctx: TenantContext, secret_id: str) -> SecretMeta:
        self._enter("get_secret_meta")
        self._admit(ctx, _SECRETS_KINDS)
        await self._authorize(ctx, "secret.read")
        return self._public_secret(ctx.tenant_id, secret_id).meta()

    async def list_secrets(self, ctx: TenantContext, params: PageParams) -> Page[SecretMeta]:
        self._enter("list_secrets")
        self._admit(ctx, _SECRETS_KINDS)
        await self._authorize(ctx, "secret.read")
        after = decode_cursor(params.cursor, ctx)["after"] if params.cursor else ""
        rows = sorted(
            (
                s
                for s in self._secrets.values()
                if s.tenant == ctx.tenant_id and s.id > after and s.purpose not in _HIDDEN
            ),
            key=lambda s: s.id,
        )
        page = rows[: params.limit]
        more = len(rows) > params.limit
        cursor = encode_cursor({"after": page[-1].id}, ctx) if more else None
        return Page[SecretMeta](items=[r.meta() for r in page], next_cursor=cursor)

    # --- SecretUse (through ModuleClient) ---

    async def _use_secret(
        self, module: str, ctx: TenantContext, secret_id: str, reason: str
    ) -> SecretValue:
        self._enter("use_secret")
        self._admit(ctx, _USE_KINDS)
        if module not in ALLOWED_MODULES:
            raise _error("vault.service_not_allowed")
        row = self._secret(ctx.tenant_id, secret_id)
        if row.purpose in _HIDDEN and module != _HIDDEN[row.purpose]:
            # In process only M4 reads a provider key; the broker's route resolution reads it
            # through `credential_for_broker_provider` (ruling R22). Any other module gets the
            # answer an unknown id gets, so the refusal reveals nothing (ruled 2026-11-03,
            # run-ahead, OpenAgenticFramework/OpenAgenticFramework#186).
            raise _error("vault.secret_not_found")
        value = self._read_value(row)
        self._log_read(_Ctx.of(ctx), row, module, None, reason)
        return value

    def _log_read(
        self, who: _Ctx, row: _Secret, service: str, run: str | None, reason: str
    ) -> None:
        row.last_used_at = self._now()
        self.reads.append(SecretRead(row.tenant, row.id, service, run, reason))
        after: dict[str, object] = {"service": service, "reason": reason, "run": run}
        self._record(who, "vault.secret.used", "secret", row.id, row.tenant, after)

    # --- RunCredentials ---

    def bind(
        self,
        run_id: str,
        connection_id: str,
        secret_id: str,
        enters_box: bool = False,
        mintable: bool = True,
    ) -> None:
        """M5's connection, bound to a run (M1's ``connection.use``), naming its secret."""
        self._bindings[(run_id, connection_id)] = _Binding(secret_id, enters_box, mintable)

    def bind_watcher_poll(
        self, ctx: TenantContext, trigger_id: str, connection_id: str, secret_id: str
    ) -> None:
        """oaf-kernel#224: ``oaf.mint_bound_job_credential`` for a connector watcher's poll -- the
        ``job`` credential behind ``ctx`` is bound to watcher ``trigger_id``, whose spec names
        ``connection_id`` -- and M5's current answer for that connection's secret handle,
        ``secret_id`` (``set_watcher_connection_secret`` changes it later)."""
        if ctx.credential != "job":
            raise ValueError("only a job credential is bound to a watcher poll")
        key = ctx.credential_hash.get_secret_value()
        self._watcher_polls[key] = (ctx.tenant_id, trigger_id, connection_id)
        self._watcher_connections[connection_id] = (ctx.tenant_id, secret_id)

    def set_watcher_connection_secret(self, connection_id: str, secret_id: str) -> None:
        """M5's connection now names ``secret_id`` (a rotation): the next ``use_secret`` of a poll
        bound to it admits the new secret and refuses the old one."""
        tenant, _ = self._watcher_connections[connection_id]
        self._watcher_connections[connection_id] = (tenant, secret_id)

    def delete_watcher_connection(self, connection_id: str) -> None:
        """M5's connection is deleted: a poll bound to it reads nothing from now on."""
        del self._watcher_connections[connection_id]

    async def use_secret_for_watcher(self, ctx: TenantContext, secret_id: str) -> SecretValue:
        """oaf-kernel#224: ``use_secret`` for module M11 under a watcher poll's ``job`` credential,
        for the secret the connection its watcher names holds now, and no other. M5's answer is
        read on every call, so a rotated connection's old secret and a deleted connection's
        secret are refused. The binding is checked before the secret is looked up, so every other
        secret, of this tenant or another, unknown or not, is ``auth.forbidden`` alike."""
        self._admit(ctx, frozenset({"job"}))
        bound = self._watcher_polls.get(ctx.credential_hash.get_secret_value())
        if bound is None or bound[0] != ctx.tenant_id:
            raise _error("auth.forbidden")
        current = self._watcher_connections.get(bound[2])
        if current is None or current[0] != ctx.tenant_id or current[1] != secret_id:
            raise _error("auth.forbidden")
        return await self._use_secret("M11", ctx, secret_id, "watcher_poll")

    def bind_mcp(
        self,
        tenant_id: str,
        run_id: str,
        server_id: str,
        secret_id: str,
        *,
        host_allowed: bool = True,
    ) -> None:
        """oaf-kernel#192: the tenant's MCP server, whose connection names ``secret_id`` (and
        admits the server's host unless ``host_allowed`` is false, R29), pinned by the run's
        version. What M3 asks M5 in production, and asks again on every call."""
        self._mcp_servers[server_id] = _McpServerState(tenant_id, secret_id, host_allowed)
        self._mcp_pins.setdefault((tenant_id, run_id), set()).add(server_id)

    def delete_mcp_server(self, server_id: str) -> None:
        """``deleteMcpServer``: the server is withdrawn."""
        self._mcp_servers[server_id].deleted = True

    def set_mcp_host_allowed(self, server_id: str, allowed: bool) -> None:
        """The connection's ``secret_hosts`` gains or loses the server's host (R29)."""
        self._mcp_servers[server_id].host_allowed = allowed

    def bind_provider(self, run_id: str, provider_id: str, secret_id: str) -> None:
        """A provider in the run's ``RunScope.providers`` and the secret M4 names for it."""
        self._provider_bindings[(run_id, provider_id)] = secret_id

    def _binding(self, ctx: TenantContext, connection_id: str) -> _Binding:
        self._admit(ctx, frozenset({"run"}))
        binding = self._bindings.get((ctx.actor.id, connection_id))
        if binding is None:
            raise _error("vault.not_bound_to_run")
        return binding

    async def credential_for_broker(self, ctx: TenantContext, connection_id: str) -> SecretValue:
        self._enter("credential_for_broker")
        binding = self._binding(ctx, connection_id)
        m05 = self._connections
        secret_id = binding.secret_id
        if m05 is not None:
            secret_id = (await self._connection_now(m05, ctx, connection_id)).secret_id
        row = self._secret(ctx.tenant_id, secret_id)
        value = self._read_value(row)
        self._log_read(_Ctx.of(ctx), row, "oaf-runner", ctx.actor.id, "broker")
        if m05 is not None:
            await self._pause(self.after_read)
            self._binding(ctx, connection_id)
            await self._release(ctx, await self._connection_now(m05, ctx, connection_id), row)
        return value

    @staticmethod
    async def _pause(hook: Callable[[], Awaitable[None]] | None) -> None:
        if hook is not None:
            await hook()

    @staticmethod
    async def _connection_now(
        m05: RunConnections, ctx: TenantContext, connection_id: str
    ) -> ConnectionInfo:
        try:
            return await m05.get_connection(ctx, connection_id)
        except ApiError as exc:
            if exc.code == "connection.not_found":
                raise _error("vault.secret_not_found") from None
            raise  # connection.not_assigned passes through unchanged

    async def _release(self, ctx: TenantContext, again: ConnectionInfo, row: _Secret) -> None:
        """The last check before a value leaves (M03 amendment items 2 and 3): the connection
        answered after the read, and for a restricted one ``record_first_use`` on **that** answer's
        instance, the point a removal is ordered against."""
        if again.secret_id != row.id:
            raise _error("vault.not_bound_to_run")
        if again.assignment_id is None:  # unrestricted: the second answer was the last check
            return
        assert self._connections is not None
        await self._pause(self.before_first_use)
        try:
            await self._connections.record_first_use(ctx, again.connection_id, again.assignment_id)
        except Exception as exc:
            if isinstance(exc, ApiError) and exc.code == "connection.not_assigned":
                raise
            raise _error("vault.unavailable") from None

    async def credential_for_broker_mcp(self, ctx: TenantContext, server_id: str) -> SecretValue:
        self._enter("credential_for_broker_mcp")
        self._admit(ctx, frozenset({"run"}))
        if (m05 := self._connections) is not None:
            first = m05.mcp_secret_connection(ctx, server_id)
            if first is None:
                raise _error("vault.not_bound_to_run")
            held = self._secret(ctx.tenant_id, first.secret_id)
            value = self._read_value(held)
            self._log_read(_Ctx.of(ctx), held, "oaf-runner", ctx.actor.id, f"broker:{server_id}")
            await self._pause(self.after_read)
            again = m05.mcp_secret_connection(ctx, server_id)
            if again is None or again.connection_id != first.connection_id:
                raise _error("vault.not_bound_to_run")
            await self._release(ctx, again, held)
            return value
        # The current state on every call: a deleted server, a host the connection no longer
        # admits, or a run that does not pin it is refused, whatever was true before.
        server = self._mcp_servers.get(server_id)
        pinned = self._mcp_pins.get((ctx.tenant_id, ctx.actor.id), set())
        if (
            server is None
            or server.deleted
            or server.tenant != ctx.tenant_id
            or not server.host_allowed
            or server_id not in pinned
        ):
            raise _error("vault.not_bound_to_run")
        row = self._secret(ctx.tenant_id, server.secret_id)
        value = self._read_value(row)
        self._log_read(_Ctx.of(ctx), row, "oaf-runner", ctx.actor.id, f"broker:{server_id}")
        return value

    async def credential_for_broker_provider(
        self, ctx: TenantContext, run_id: str, provider_id: str
    ) -> SecretValue:
        self._enter("credential_for_broker_provider")
        self._admit(ctx, frozenset({"run"}))
        if run_id != ctx.actor.id:
            raise _error("auth.forbidden")
        secret_id = self._provider_bindings.get((run_id, provider_id))
        if secret_id is None:
            raise _error("vault.provider_not_bound_to_run")
        row = self._secret(ctx.tenant_id, secret_id)
        value = self._read_value(row)
        self._log_read(_Ctx.of(ctx), row, "oaf-runner", run_id, f"provider:{provider_id}")
        return value

    async def mint_for_run(self, ctx: TenantContext, connection_id: str) -> MintedCredential:
        self._enter("mint_for_run")
        binding = self._binding(ctx, connection_id)
        if not binding.mintable:
            raise _error("vault.mint_not_supported")
        row = self._secret(ctx.tenant_id, binding.secret_id)
        if connection_id in self._failing_mints:
            payload: dict[str, object] = {
                "secret_id": row.id,
                "connection_id": connection_id,
                "run_id": ctx.actor.id,
                "reason_key": "vault.connection_needs_attention",
            }
            self._emit(_Ctx.of(ctx), "vault.secret.mint_failed", row.tenant, payload)
            raise _error("vault.connection_needs_attention")
        expires_at = self._now() + MINT_LIFE
        token = secrets.token_urlsafe(24)
        minted = _Minted(new_id("mnt"), row.tenant, ctx.actor.id, row.id, expires_at)
        minted.key_version = self._current_version(row.tenant)
        minted.nonce, minted.ciphertext = self._seal_minted(minted, token.encode())
        self.minted.append(minted)
        self._log_read(_Ctx.of(ctx), row, "oaf-runner", ctx.actor.id, "mint")
        return MintedCredential(value=SecretStr(token), expires_at=expires_at, id=minted.id)

    def _minted_aad(self, minted: _Minted, version: int) -> bytes:
        return _nul("oaf/minted-token/v1", minted.tenant, minted.id, str(version))

    def _seal_minted(self, minted: _Minted, token: bytes) -> tuple[bytes, bytes]:
        version = minted.key_version
        return _seal(
            self._tenant_dek(minted.tenant, version), token, self._minted_aad(minted, version)
        )

    def _open_minted(self, minted: _Minted) -> bytes:
        version = minted.key_version
        return _open(
            self._tenant_dek(minted.tenant, version),
            minted.nonce,
            minted.ciphertext,
            self._minted_aad(minted, version),
        )

    async def injection_for_run(
        self, ctx: TenantContext, connection_id: str, *, on_remote_runner: bool
    ) -> SecretValue:
        self._enter("injection_for_run")
        binding = self._binding(ctx, connection_id)
        if on_remote_runner:
            raise _error("vault.no_injection_on_remote_runner")
        if not binding.enters_box:
            raise _error("vault.not_injectable")
        row = self._secret(ctx.tenant_id, binding.secret_id)
        value = self._read_value(row)
        self._log_read(_Ctx.of(ctx), row, "oaf-runner", ctx.actor.id, "injection")
        return value

    async def revoke_minted(self, ctx: TenantContext, minted_ids: Sequence[str]) -> None:
        self._enter("revoke_minted")
        self._admit(ctx, frozenset({"run"}))
        wanted = set(minted_ids)
        found = [m for m in self.minted if m.id in wanted and m.tenant == ctx.tenant_id]
        if len(found) != len(wanted) or any(m.run_id != ctx.actor.id for m in found):
            raise _error("auth.forbidden")  # another run's record, or none: nothing revoked
        for minted in found:
            minted.revoked_at = minted.revoked_at or self._now()

    async def revoke_minted_for_run(self, ctx: TenantContext, run_id: str) -> None:
        self._enter("revoke_minted_for_run")
        self._admit(ctx, frozenset({"run"}))
        if run_id != ctx.actor.id:  # section 6: a run_id other than ctx's run is refused
            raise _error("auth.forbidden")
        for minted in self.minted:
            if minted.run_id == run_id and minted.tenant == ctx.tenant_id:
                minted.revoked_at = minted.revoked_at or self._now()

    # --- Signing: the installation root (phase 3, P3S-1) ---

    def _root_key(self) -> tuple[str, Ed25519PrivateKey]:
        if self._root is None:
            self._root = (new_id("sgk"), Ed25519PrivateKey.generate())
        return self._root

    def _is_operator(self, ctx: TenantContext) -> bool:
        operators = self._operators | (self._identity.operators if self._identity else set())
        return ctx.actor.kind == "user" and ctx.actor.id in operators

    async def installation_root_public_key(self) -> tuple[str, bytes]:
        self._enter("installation_root_public_key")
        key_id, key = self._root_key()
        return key_id, key.public_key().public_bytes_raw()

    async def sign(
        self,
        ctx: TenantContext,
        scope: Literal["publisher", "installation_root"],
        key_id: str,
        digest: bytes,
    ) -> bytes:
        self._enter("sign")
        self._admit(ctx, frozenset({"session", "api_key"}))
        if scope != "installation_root":
            # Publisher keys arrive in phase 5 (P3S-1): until then there is none to sign with.
            raise _error("vault.signing_key_not_found")
        # The root signs certificates and revocation lists: the installation operator only.
        if not self._is_operator(ctx):
            raise _error("auth.forbidden")
        root_id, key = self._root_key()
        if key_id != root_id:
            raise _error("vault.signing_key_not_found")
        signature = key.sign(digest)
        after: dict[str, object] = {"scope": scope, "digest": digest.hex()}
        self._record(_Ctx.of(ctx), "vault.signed", "signing_key", key_id, None, after)
        return signature

    # --- TenantKeys ---

    def _add_tenant_key(self, tenant: str, version: int, wrapped: _WrappedKey) -> None:
        self._tenant_keys.setdefault(tenant, {})[version] = wrapped
        self._tenant_current[tenant] = version

    def wrap_tenant_key_for(
        self, tenant: str, version: int = 1, master_key_id: str | None = None
    ) -> WrappedTenantKey:
        """M3's code in ``oaf-api``: a fresh data key wrapped with the tenant-key AAD."""
        row = self._wrap(os.urandom(32), _tenant_key_aad(tenant, version), master_key_id)
        return WrappedTenantKey(
            master_key_id=row.master_key_id, wrapped_dek=row.nonce + row.wrapped
        )

    async def create_tenant_key(self, ctx: TenantContext) -> None:
        self._enter("create_tenant_key")
        self._admit(ctx, frozenset({"session"}))
        tenant = ctx.tenant_id
        version = max(self._tenant_keys.get(tenant, {}), default=0) + 1
        self._store_wrapped(tenant, version, self.wrap_tenant_key_for(tenant, version))
        self._record(_Ctx.of(ctx), "vault.tenant_key.created", "tenant_key", str(version), tenant)

    def _store_wrapped(self, tenant: str, version: int, key: WrappedTenantKey) -> None:
        blob = key.wrapped_dek
        self._add_tenant_key(tenant, version, _WrappedKey(key.master_key_id, blob[:12], blob[12:]))

    def _destroy_tenant(self, who: _Ctx, tenant: str) -> None:
        for secret_id in [s.id for s in self._secrets.values() if s.tenant == tenant]:
            del self._secrets[secret_id]
        self.minted = [m for m in self.minted if m.tenant != tenant]
        for key in [k for k in self._file_keys if k[0] == tenant]:
            del self._file_keys[key]
        self._tenant_keys.pop(tenant, None)
        self._tenant_current.pop(tenant, None)
        self._record(who, "vault.tenant_keys.destroyed", "tenant", tenant, tenant)

    async def destroy_tenant_keys(self, ctx: TenantContext) -> None:
        self._enter("destroy_tenant_keys")
        self._admit(ctx, frozenset({"session"}))
        self._destroy_tenant(_Ctx.of(ctx), ctx.tenant_id)

    def _lifecycle_row(self, lifecycle_id: str) -> _LifecycleRow:
        row = self._lifecycle.get(lifecycle_id)
        if row is None:
            raise _error("vault.lifecycle_row_invalid")
        return row

    async def create_tenant_key_for(self, ctx: TenantContext | None, lifecycle_id: str) -> None:
        self._enter("create_tenant_key_for")
        if ctx is not None:
            self._admit(ctx, _SECRETS_KINDS)
        row = self._lifecycle_row(lifecycle_id)
        if row.op != "create" or not row.current_transaction or self._tenant_keys.get(row.tenant):
            raise _error("vault.lifecycle_row_invalid")
        self._store_wrapped(row.tenant, 1, self.wrap_tenant_key_for(row.tenant))
        self._record(_Ctx.of(ctx), "vault.tenant_key.created", "tenant_key", "1", row.tenant)

    async def create_tenant_key_for_signup(
        self, lifecycle_id: str
    ) -> Literal["created", "already_created"]:
        return await self._create_signup_key(lifecycle_id, "oaf-api")

    async def _create_signup_key(
        self, lifecycle_id: str, service: str
    ) -> Literal["created", "already_created"]:
        self._enter("create_tenant_key_for_signup")
        row = self._lifecycle_row(lifecycle_id)
        wrapped = self.wrap_tenant_key_for(row.tenant)
        await asyncio.sleep(0)  # wrap, then store: a racing caller can store in between
        return self._store_signup_key(lifecycle_id, wrapped, service)

    def _store_signup_key(
        self, lifecycle_id: str, wrapped: WrappedTenantKey, service: str
    ) -> Literal["created", "already_created"]:
        """Both ways in (the fast path and the key worker): the definer, then the installation
        audit entry the contract asks for."""
        outcome = self.create_signup_tenant_key(lifecycle_id, wrapped)
        self._record(
            _Ctx.of(None, service),
            "vault.signup_key.stored",
            "lifecycle_row",
            lifecycle_id,
            None,
            {"outcome": outcome},
        )
        return outcome

    def create_signup_tenant_key(
        self, lifecycle_id: str, key: WrappedTenantKey
    ) -> Literal["created", "already_created"]:
        """The definer ``m03_vault.create_signup_tenant_key(uuid, bytea, text)`` (T12, T16): the
        tenant comes from the row, never from the caller."""
        row = self._lifecycle_row(lifecycle_id)
        if row.op != "create" or row.by != "signup":
            raise _error("vault.lifecycle_row_invalid")
        if row.key_state == "key_created" or self._tenant_keys.get(row.tenant):
            return "already_created"
        if row.tenant in self._deleted_tenants:
            raise _error("vault.tenant_deleted")
        if key.master_key_id != self._active_key_id:
            raise _error("vault.rotation_in_progress")
        self._store_wrapped(row.tenant, 1, key)
        row.key_state = "key_created"
        return "created"

    async def destroy_tenant_keys_for(self, ctx: TenantContext, lifecycle_id: str) -> None:
        self._enter("destroy_tenant_keys_for")
        self._admit(ctx, _SECRETS_KINDS)
        row = self._lifecycle_row(lifecycle_id)
        if row.op != "delete" or not row.current_transaction or row.tenant == ctx.tenant_id:
            raise _error("vault.lifecycle_row_invalid")
        self._destroy_tenant(_Ctx.of(ctx), row.tenant)

    async def rotate_tenant_key(self, ctx: TenantContext) -> RotationProgress:
        self._enter("rotate_tenant_key")
        self._admit(ctx, _USE_KINDS)
        await self._authorize(ctx, "vault.rotate")
        tenant = ctx.tenant_id
        if tenant in self._tenant_rotations:
            raise _error("vault.rotation_in_progress")
        self._current_version(tenant)  # a tenant without a key has nothing to rotate
        new = max(self._tenant_keys[tenant]) + 1
        self._store_wrapped(tenant, new, self.wrap_tenant_key_for(tenant, new))
        rotation = _Rotation(
            RotationProgress(kind="tenant", rows_left=0, damaged_rows=0, started_at=self._now())
        )
        self._tenant_rotations[tenant] = rotation
        try:
            await self._reencrypt_tenant(tenant, new, rotation)
        finally:
            del self._tenant_rotations[tenant]
        if rotation.progress.rows_left == 0:
            for version in [v for v in self._tenant_keys[tenant] if v != new]:
                del self._tenant_keys[tenant][version]  # nothing references it any more
        who = _Ctx.of(ctx)
        self._record(who, "vault.tenant_key.rotated", "tenant_key", str(new), tenant)
        self._emit(who, "vault.tenant_key.rotated", tenant, {"key_version": new})
        return rotation.progress.model_copy()

    async def _reencrypt_tenant(self, tenant: str, new: int, rotation: _Rotation) -> None:
        damaged: set[str] = set()

        def pending() -> list[str]:
            return [
                s.id
                for s in self._secrets.values()
                if s.tenant == tenant and s.key_version != new and s.id not in damaged
            ]

        while todo := pending():
            for secret_id in todo:
                await asyncio.sleep(0)  # one row per transaction
                row = self._secrets.get(secret_id)
                if row is None or row.key_version == new:
                    continue  # deleted, or rewritten under the new key meanwhile
                try:
                    value = self._decrypt_secret(row)
                except _Unwrap:
                    damaged.add(secret_id)
                    continue
                fields = {k: v.get_secret_value() for k, v in value.fields.items()}
                row.nonce, row.ciphertext = self._encrypt_secret(
                    tenant, row.id, new, row.kind, fields
                )
                row.key_version = new
            rotation.progress.rows_left = len(pending()) + len(damaged)
        # File keys are re-wrapped, never re-generated: the object's bytes stay as they are and
        # still open with the same data key (ADR 0006 rule 5).
        for file_key in [
            k for k in self._file_keys.values() if k.tenant == tenant and k.key_version != new
        ]:
            await asyncio.sleep(0)  # one row per transaction
            try:
                data_key = self._open_file_key(file_key)
            except _Unwrap:
                damaged.add(f"{file_key.tenant}/{file_key.file_id}")
                continue
            file_key.nonce, file_key.wrapped = self._seal_file_key(
                tenant, file_key.file_id, new, data_key
            )
            file_key.key_version = new
        # Minted tokens are stored under the tenant key so they can be revoked at run end; they
        # move to the new key like every other row (section 1, ``minted_tokens``).
        for minted in [m for m in self.minted if m.tenant == tenant and m.key_version != new]:
            await asyncio.sleep(0)  # one row per transaction
            try:
                token = self._open_minted(minted)
            except _Unwrap:
                damaged.add(f"{minted.tenant}/{minted.id}")
                continue
            minted.key_version = new
            minted.nonce, minted.ciphertext = self._seal_minted(minted, token)
        rotation.progress.damaged_rows = len(damaged)
        rotation.progress.rows_left = len(damaged)

    # --- FileKeys (phase 2) ---

    def _seal_file_key(
        self, tenant: str, file_id: str, version: int, data_key: bytes
    ) -> tuple[bytes, bytes]:
        aad = _nul("oaf/file-key/v1", tenant, file_id, str(version))
        return _seal(self._tenant_dek(tenant, version), data_key, aad)

    def _open_file_key(self, row: _FileKey) -> bytes:
        aad = _nul("oaf/file-key/v1", row.tenant, row.file_id, str(row.key_version))
        return _open(self._tenant_dek(row.tenant, row.key_version), row.nonce, row.wrapped, aad)

    def _file_key(self, ctx: TenantContext, file_id: str) -> _FileKey:
        row = self._file_keys.get((ctx.tenant_id, file_id))
        if row is None:  # another tenant's row is invisible, exactly as a missing one
            raise _error("vault.file_key_not_found")
        return row

    def _admit_file_link(self, ctx: TenantContext, file_id: str, methods: frozenset[str]) -> None:
        """A ``file_link`` reaches its one file, and only by the methods given; anything else is
        refused as the definers refuse it: they read the file from the credential, never from the
        caller, so another file is simply not theirs to touch."""
        link = self._file_links(ctx) if self._file_links is not None else None
        if link is None or link[2] not in methods:
            raise _error("auth.credential_kind_not_accepted")
        if link[1] != file_id:
            raise _error("auth.forbidden")

    async def create_file_key(self, ctx: TenantContext, file_id: str) -> FileKey:
        self._enter("create_file_key")
        if ctx.credential == "file_link":
            self._admit_file_link(ctx, file_id, frozenset({"PUT"}))
        else:
            self._admit(ctx, _FILE_KEY_KINDS)
        tenant = ctx.tenant_id
        version = self._current_version(tenant)
        if (tenant, file_id) in self._file_keys:
            raise _error("vault.file_key_exists")
        data_key = os.urandom(32)
        nonce, wrapped = self._seal_file_key(tenant, file_id, version, data_key)
        self._file_keys[(tenant, file_id)] = _FileKey(
            tenant, file_id, version, nonce, wrapped, self._now()
        )
        return FileKey(file_id=file_id, key=SecretBytes(data_key))

    async def unwrap_file_key(self, ctx: TenantContext, file_id: str) -> FileKey:
        self._enter("unwrap_file_key")
        if ctx.credential == "file_link":
            try:
                self._admit_file_link(ctx, file_id, frozenset({"GET", "PUT"}))
            except ApiError as refused:
                if refused.code != "auth.forbidden":
                    raise
                # ``file_key_for_link()`` reads only the row its credential names: any other file
                # is the same answer as a file with no key.
                raise _error("vault.file_key_not_found") from None
        else:
            self._admit(ctx, _FILE_KEY_KINDS)
        row = self._file_key(ctx, file_id)
        try:
            data_key = self._open_file_key(row)
        except _Unwrap:
            raise _error("platform.internal", row_id=file_id) from None
        return FileKey(file_id=file_id, key=SecretBytes(data_key))

    async def delete_file_key(self, ctx: TenantContext, file_id: str) -> None:
        self._enter("delete_file_key")
        self._admit(ctx, _FILE_KEY_KINDS)
        row = self._file_key(ctx, file_id)
        del self._file_keys[(row.tenant, row.file_id)]

    async def list_file_keys(
        self, ctx: TenantContext, created_before: datetime, params: PageParams
    ) -> Page[FileKeyHandle]:
        self._enter("list_file_keys")
        self._admit(ctx, _FILE_KEY_KINDS)
        after = decode_cursor(params.cursor, ctx)["after"] if params.cursor else ""
        rows = sorted(
            (
                k
                for k in self._file_keys.values()
                if k.tenant == ctx.tenant_id and k.created_at < created_before and k.file_id > after
            ),
            key=lambda k: k.file_id,
        )
        page = rows[: params.limit]
        cursor = (
            encode_cursor({"after": page[-1].file_id}, ctx) if len(rows) > params.limit else None
        )
        return Page[FileKeyHandle](
            items=[FileKeyHandle(file_id=k.file_id, created_at=k.created_at) for k in page],
            next_cursor=cursor,
        )

    def file_key_versions(self, tenant: str) -> dict[str, int]:
        """Control: ``file_id -> key_version`` of each of the tenant's file keys."""
        return {k.file_id: k.key_version for k in self._file_keys.values() if k.tenant == tenant}

    # --- WebhookSigning (phase 2, through ``as_service("oaf-triggers")``) ---

    def _verify_webhook(
        self,
        service: str,
        tenant_id: str | None,
        secret_id: str,
        endpoint_id: str,
        message: bytes,
        signature: bytes,
    ) -> bool:
        """``m03_vault.read_webhook_signing_secret(secret_id, endpoint_id)`` and the MAC.

        No credential: the row is found by handle, and nothing is read unless its purpose is
        ``webhook_signing`` and its ``bound_ref`` is that endpoint. The MAC key is the secret's one
        field; only the comparison's yes or no leaves the vault. **Every non-match is ``False``**
        (an unknown, deleted, other-endpoint or other-purpose handle, or a wrong signature), after
        a MAC under a throwaway key, so the answer says nothing about which handles exist.
        """
        try:
            endpoint: str | None = str(uuid.UUID(endpoint_id))  # M11's endpoint ids are UUIDs
        except (ValueError, TypeError, AttributeError):
            endpoint = None
        row = self._secrets.get(secret_id)
        key: str | None = None
        if (
            endpoint is not None
            and row is not None
            and (tenant_id is None or row.tenant == tenant_id)
            and row.purpose == "webhook_signing"
            and row.bound_ref == endpoint
        ):
            fields = self._read_value(row).fields
            self._log_read(_Ctx.of(None, service), row, service, None, "webhook_signature")
            if len(fields) == 1:
                [key] = [v.get_secret_value() for v in fields.values()]
        used = key if key is not None else secrets.token_hex(32)
        expected = hmac.new(used.encode(), message, hashlib.sha256).digest()
        return hmac.compare_digest(expected, signature) and key is not None

    # --- WebhookSecrets (oaf-api#429, through ``as_service("oaf-triggers")``) ---

    async def _create_webhook_secret(
        self,
        ctx: TenantContext,
        endpoint_id: str,
        name: str,
        value: SecretValue,
        description: str | None,
    ) -> SecretMeta:
        try:
            parsed = uuid.UUID(endpoint_id)
        except (ValueError, TypeError, AttributeError):
            parsed = uuid.UUID(int=0)
        if parsed.int == 0:  # malformed, or the nil UUID, which no endpoint row has
            raise ApiError("request.validation", status=400, details={"field": "endpoint_id"})
        bound = str(parsed)
        _one_field(value)
        if name.startswith(_RESERVED_PREFIXES):
            raise ApiError("request.validation", status=400, details={"field": "name"})
        return await self._create_secret(
            ctx, name, value, description, "webhook_signing", bound, module=None, authorize=False
        )

    def _webhook_secret(self, ctx: TenantContext, endpoint_id: str, secret_id: str) -> _Secret:
        """The caller's tenant's ``webhook_signing`` secret bound to that endpoint; anything else,
        another endpoint's secret included, is not there."""
        row = self._secret(ctx.tenant_id, secret_id)
        try:
            endpoint = str(uuid.UUID(endpoint_id))
        except (ValueError, TypeError, AttributeError):
            raise _error("vault.secret_not_found") from None
        if row.purpose != "webhook_signing" or row.bound_ref != endpoint:
            raise _error("vault.secret_not_found")
        return row

    async def _replace_webhook_secret(
        self, ctx: TenantContext, endpoint_id: str, secret_id: str, value: SecretValue
    ) -> SecretMeta:
        self._enter("replace_secret_value")
        self._admit(ctx, _SECRETS_KINDS)
        row = self._webhook_secret(ctx, endpoint_id, secret_id)
        _one_field(value)
        fields = self._normalise(value)
        if value.kind != row.kind:
            raise _error("vault.invalid_secret_value")
        version = self._current_version(row.tenant)
        row.nonce, row.ciphertext = self._encrypt_secret(
            row.tenant, row.id, version, row.kind, fields
        )
        row.key_version = version
        row.last_rotated_at = self._now()
        self._changed(ctx, row, "value")
        return row.meta()

    async def _delete_webhook_secret(
        self, ctx: TenantContext, endpoint_id: str, secret_id: str
    ) -> None:
        self._enter("delete_secret")
        self._admit(ctx, _SECRETS_KINDS)
        row = self._webhook_secret(ctx, endpoint_id, secret_id)
        del self._secrets[row.id]
        who = _Ctx.of(ctx)
        self._record(who, "vault.secret.deleted", "secret", row.id, row.tenant)
        self._emit(who, "vault.secret.deleted", row.tenant, {"secret_id": row.id})

    # --- InstallationSecrets ---

    def _installation_dek(self, version: int) -> bytes:
        row = self._installation_keys.get(version)
        if row is None:
            raise _Unwrap
        return self._unwrap(row, _installation_key_aad(version))

    def _new_installation_key(self) -> int:
        version = max(self._installation_keys, default=0) + 1
        self._installation_keys[version] = self._wrap(
            os.urandom(32), _installation_key_aad(version)
        )
        self._installation_current = version
        return version

    def _encrypt_installation(
        self, row_id: str, version: int, fields: dict[str, str], kind: str
    ) -> tuple[bytes, bytes]:
        aad = _nul("oaf/installation-secret/v1", row_id, str(version))
        plaintext = json.dumps({"kind": kind, "fields": fields}).encode()
        return _seal(self._installation_dek(version), plaintext, aad)

    def _decrypt_installation(self, row: _InstallationSecret) -> SecretValue:
        aad = _nul("oaf/installation-secret/v1", row.id, str(row.key_version))
        data = json.loads(
            _open(self._installation_dek(row.key_version), row.nonce, row.ciphertext, aad)
        )
        return SecretValue(
            kind=data["kind"], fields={k: SecretStr(v) for k, v in data["fields"].items()}
        )

    async def store_installation_secret(
        self, ctx: TenantContext | None, name: str, purpose: str, value: SecretValue
    ) -> str:
        self._enter("store_installation_secret")
        if ctx is not None:
            self._admit(ctx, frozenset({"session"}))
        fields = self._normalise(value)
        row_id = str(uuid.uuid4())
        version = self._installation_current
        nonce, ciphertext = self._encrypt_installation(row_id, version, fields, value.kind)
        self._installation_secrets[row_id] = _InstallationSecret(
            row_id, name, purpose, version, nonce, ciphertext
        )
        after: dict[str, object] = {"name": name, "purpose": purpose}
        self._record(
            _Ctx.of(ctx),
            "vault.installation_secret.stored",
            "installation_secret",
            row_id,
            None,
            after,
        )
        return row_id

    async def read_installation_secret(self, secret_id: str) -> SecretValue:
        return self._read_installation("oaf-api", secret_id, None)

    def _read_installation(
        self, service: str, secret_id: str, only_purpose: str | None
    ) -> SecretValue:
        self._enter("read_installation_secret")
        row = self._installation_secrets.get(secret_id)
        if row is None:
            raise _error("vault.secret_not_found")
        if only_purpose is not None and row.purpose != only_purpose:
            raise _error("vault.service_not_allowed")
        try:
            value = self._decrypt_installation(row)
        except _Unwrap:
            raise _error("platform.internal", row_id=row.id) from None
        self.reads.append(SecretRead(None, row.id, service, None, row.purpose))
        after: dict[str, object] = {"service": service, "purpose": row.purpose}
        self._record(
            _Ctx.of(None, service),
            "vault.installation_secret.read",
            "installation_secret",
            row.id,
            None,
            after,
        )
        return value

    async def seal_installation_value(
        self, purpose: Literal["totp_seed", "email_link"], context: str, value: SecretBytes
    ) -> bytes:
        self._enter("seal_installation_value")
        version = self._installation_current
        aad = _nul("oaf/installation-value/v1", purpose, context, str(version))
        nonce, ciphertext = _seal(self._installation_dek(version), value.get_secret_value(), aad)
        return version.to_bytes(4, "big") + nonce + ciphertext

    async def open_installation_value(
        self, purpose: Literal["totp_seed", "email_link"], context: str, sealed: bytes
    ) -> SecretBytes:
        self._enter("open_installation_value")
        if len(sealed) < 4 + 12 + 16:
            raise _error("vault.sealed_value_invalid")
        version = int.from_bytes(sealed[:4], "big")
        aad = _nul("oaf/installation-value/v1", purpose, context, str(version))
        try:
            plain = _open(self._installation_dek(version), sealed[4:16], sealed[16:], aad)
        except _Unwrap:
            raise _error("vault.sealed_value_invalid") from None
        return SecretBytes(plain)

    async def rotate_installation_key(self, ctx: TenantContext | None) -> RotationProgress:
        self._enter("rotate_installation_key")
        if ctx is not None:
            self._admit(ctx, frozenset({"session"}))
        if self._installation_rotation is not None:
            raise _error("vault.rotation_in_progress")
        new = self._new_installation_key()
        rotation = _Rotation(
            RotationProgress(
                kind="installation", rows_left=0, damaged_rows=0, started_at=self._now()
            )
        )
        self._installation_rotation = rotation
        damaged: set[str] = set()
        try:
            while todo := [
                r.id
                for r in self._installation_secrets.values()
                if r.key_version != new and r.id not in damaged
            ]:
                rotation.progress.rows_left = len(todo) + len(damaged)
                for row_id in todo:
                    await asyncio.sleep(0)
                    row = self._installation_secrets.get(row_id)
                    if row is None or row.key_version == new:
                        continue
                    try:
                        value = self._decrypt_installation(row)
                    except _Unwrap:
                        damaged.add(row_id)
                        continue
                    fields = {k: v.get_secret_value() for k, v in value.fields.items()}
                    row.nonce, row.ciphertext = self._encrypt_installation(
                        row.id, new, fields, value.kind
                    )
                    row.key_version = new
        finally:
            self._installation_rotation = None
        rotation.progress.rows_left = rotation.progress.damaged_rows = len(damaged)
        for version in self._installation_keys:
            if version != new and version not in self._installation_retired:
                self._installation_retired[version] = self._next_seq()  # retired, not destroyed
        who = _Ctx.of(ctx)
        self._record(who, "vault.installation_key.rotated", "installation_key", str(new), None)
        self._emit(who, "vault.installation_key.rotated", None, {"key_version": new})
        return rotation.progress.model_copy()

    def _next_seq(self) -> int:
        self._seq += 1
        return self._seq

    async def installation_scan_version(self) -> int:
        self._enter("installation_scan_version")
        return self._installation_current

    async def report_sealed_values(
        self, owner: Literal["m01", "m13"], counts: dict[int, int], *, scanned_version: int
    ) -> None:
        self._enter("report_sealed_values")
        if (
            not isinstance(owner, str)
            or owner not in SEALED_VALUE_OWNERS
            or not isinstance(counts, dict)
            or type(scanned_version) is not int
            or not 1 <= scanned_version <= min(self._installation_current, MAX_SEALED_WIRE_NUMBER)
            or any(
                type(v) is not int
                or type(c) is not int
                or not 0 <= c <= MAX_SEALED_WIRE_NUMBER  # the wire model's bounds
                or v not in self._installation_keys  # also bounds the version: it must exist
                for v, c in counts.items()
            )
        ):
            raise ApiError("request.validation", status=400, details={"field": "counts"})
        seq = self._next_seq()
        # Only the versions already retired when the scan began; an omitted one means 0. A version
        # at or above the scan version keeps whatever it had: this scan may predate its rotation.
        for version in self._installation_retired:
            if version < scanned_version and version in self._installation_keys:
                self._holder_reports[(owner, version)] = (seq, counts.get(version, 0))

    def _pending_holders(self, key_version: int) -> dict[str, int | None]:
        """Each owner still pending for a retired version: its reported count, or ``None`` when it
        has not reported, from a scan begun after the rotation that retired it."""
        retired_at = self._installation_retired[key_version]
        pending: dict[str, int | None] = {}
        for owner in SEALED_VALUE_OWNERS:
            report = self._holder_reports.get((owner, key_version))
            if report is None or report[0] < retired_at:
                pending[owner] = None
            elif report[1] != 0:
                pending[owner] = report[1]
        return pending

    async def destroy_retired_installation_key(
        self, ctx: TenantContext | None, key_version: int
    ) -> None:
        self._enter("destroy_retired_installation_key")
        if ctx is not None:
            self._admit(ctx, frozenset({"session"}))
        if key_version not in self._installation_keys:
            raise _error("vault.key_not_found")
        if key_version not in self._installation_retired:  # the active version
            raise _error("vault.destroy_condition_not_met", active=True)
        details: dict[str, object] = {}
        secrets_on_it = sum(
            r.key_version == key_version for r in self._installation_secrets.values()
        )
        if secrets_on_it:
            details["installation_secrets"] = secrets_on_it
        if pending := self._pending_holders(key_version):
            details["pending"] = pending
        if details:
            raise _error("vault.destroy_condition_not_met", **details)
        del self._installation_keys[key_version]
        for owner in SEALED_VALUE_OWNERS:  # the holders' rows go with the version (FK cascade)
            self._holder_reports.pop((owner, key_version), None)
        who = _Ctx.of(ctx, "oaf-maintenance")
        self._record(
            who, "vault.installation_key.destroyed", "installation_key", str(key_version), None
        )

    # --- MasterKeys ---

    def _active(self) -> _MasterKey | None:
        return self._masters.get(self._active_key_id) if self._active_key_id else None

    def _new_master(self) -> _MasterKey:
        key = _MasterKey(
            key_id=f"mk-{secrets.token_hex(6)}", material=os.urandom(32), state="pending"
        )
        self._masters[key.key_id] = key  # on the shared key volume before it is active
        return key

    def _activate(self, key: _MasterKey) -> None:
        key.state, key.activated_at = "active", self._now()
        key.rotation_due_at = self._now() + self.rotation_period
        self._active_key_id = key.key_id

    async def create_initial_master_key(self) -> MasterKeyInfo:
        self._enter("create_initial_master_key", needs_key=False)
        if self._masters or self._secrets or self._installation_secrets:
            raise _error("vault.master_key_exists")
        key = self._new_master()
        self._activate(key)
        self._new_installation_key()
        who = _Ctx.of(None, "oaf-setup")
        self._record(who, "vault.master_key.activated", "master_key", key.key_id, None)
        self._emit(who, "vault.master_key.activated", None, {"key_id": key.key_id})
        return key.info()

    def _sealed(self, key_id: str, material: bytes, passphrase: SecretStr) -> bytes:
        salt = os.urandom(16)
        nonce, ciphertext = _seal(_scrypt(passphrase, salt), material, _nul(BACKUP_FORMAT, key_id))
        return json.dumps(
            {
                "format": BACKUP_FORMAT,
                "key_id": key_id,
                "salt": base64.b64encode(salt).decode(),
                "nonce": base64.b64encode(nonce).decode(),
                "ciphertext": base64.b64encode(ciphertext).decode(),
            },
            sort_keys=True,
        ).encode()

    def _unseal(self, sealed: bytes, passphrase: SecretStr) -> tuple[_MasterKey, bytes]:
        """Validate the key id (format, then the table) before any other field of the backup is
        decoded and before the id is used in a lookup or a path."""
        invalid = _error("vault.backup_invalid")
        try:
            data = json.loads(sealed)
            key_id = data["key_id"]
            if data["format"] != BACKUP_FORMAT or not isinstance(key_id, str):
                raise invalid
        except (ValueError, KeyError, TypeError) as exc:
            raise invalid from exc
        if not KEY_ID.fullmatch(key_id):
            raise invalid
        key = self._masters.get(key_id)
        if key is None or key.state == "destroyed":
            raise _error("vault.key_not_found")
        try:
            salt, nonce, ciphertext = (
                base64.b64decode(data[k], validate=True) for k in ("salt", "nonce", "ciphertext")
            )
        except (ValueError, KeyError, TypeError, binascii.Error) as exc:
            raise invalid from exc
        try:
            material = _open(
                _scrypt(passphrase, salt), nonce, ciphertext, _nul(BACKUP_FORMAT, key_id)
            )
        except _Unwrap:
            raise invalid from None
        if key.material is None or not secrets.compare_digest(material, key.material):
            raise invalid
        return key, material

    async def export_sealed_backup(
        self, ctx: TenantContext, key_id: str, passphrase: SecretStr
    ) -> bytes:
        self._enter("export_sealed_backup")
        self._admit(ctx, frozenset({"session"}))
        key = self._masters.get(key_id) if KEY_ID.fullmatch(key_id) else None
        if key is None or key.material is None:
            raise _error("vault.key_not_found")
        self._record(_Ctx.of(ctx), "vault.master_key.exported", "master_key", key_id, None)
        return self._sealed(key_id, key.material, passphrase)

    async def confirm_backup(
        self, ctx: TenantContext, sealed: bytes, passphrase: SecretStr
    ) -> MasterKeyInfo:
        self._enter("confirm_backup")
        self._admit(ctx, frozenset({"session"}))
        key, _ = self._unseal(sealed, passphrase)
        self._volume[f"{key.key_id}.sealed"] = bytes(sealed)
        key.backup_confirmed_at = self._now()
        who = _Ctx.of(ctx)
        self._record(who, "vault.master_key_backup.confirmed", "master_key", key.key_id, None)
        self._emit(who, "vault.master_key_backup.confirmed", None, {"key_id": key.key_id})
        return key.info()

    async def restore_from_backup(self, sealed: bytes, passphrase: SecretStr) -> MasterKeyInfo:
        self._enter("restore_from_backup", needs_key=False)
        key, _ = self._unseal(sealed, passphrase)
        if key.key_id == self._active_key_id:
            self._key_file_lost = False  # the key file is back
        self._record(
            _Ctx.of(None, "oaf-setup"), "vault.master_key.restored", "master_key", key.key_id, None
        )
        return key.info()

    def _rows_on(self, key_id: str) -> int:
        tenant_rows = sum(
            row.master_key_id == key_id
            for versions in self._tenant_keys.values()
            for row in versions.values()
        )
        installation_rows = sum(
            row.master_key_id == key_id for row in self._installation_keys.values()
        )
        return tenant_rows + installation_rows

    async def start_master_rotation(self, ctx: TenantContext | None) -> RotationProgress:
        self._enter("start_master_rotation")
        if ctx is not None:
            self._admit(ctx, frozenset({"session"}))
        if self._master_rotation is not None:
            raise _error("vault.rotation_in_progress")
        old = self._active()
        assert old is not None
        new = self._new_master()
        self._activate(new)
        rotation = _Rotation(
            RotationProgress(
                kind="master",
                rows_left=self._rows_on(old.key_id),
                damaged_rows=0,
                started_at=self._now(),
            )
        )
        self._master_rotation = rotation
        try:
            await self._rewrap(old.key_id, new.key_id, rotation)
        finally:
            self._master_rotation = None
        old.state, old.retired_at = "retired", self._now()
        who = _Ctx.of(ctx, "oaf-maintenance")
        for type_, key_id in (("activated", new.key_id), ("retired", old.key_id)):
            self._record(who, f"vault.master_key.{type_}", "master_key", key_id, None)
            self._emit(who, f"vault.master_key.{type_}", None, {"key_id": key_id})
        return rotation.progress.model_copy()

    async def _rewrap(self, old: str, new: str, rotation: _Rotation) -> None:
        rows: list[tuple[_WrappedKey, bytes]] = [
            (row, _tenant_key_aad(tenant, version))
            for tenant, versions in list(self._tenant_keys.items())
            for version, row in list(versions.items())
            if row.master_key_id == old
        ] + [
            (row, _installation_key_aad(version))
            for version, row in list(self._installation_keys.items())
            if row.master_key_id == old
        ]
        for row, aad in rows:
            await asyncio.sleep(0)  # one row per transaction
            if row.master_key_id != old:
                continue
            try:
                dek = self._unwrap(row, aad)
            except _Unwrap:
                rotation.progress.damaged_rows += 1  # skipped, reported, keeps the old key
                continue
            fresh = self._wrap(dek, aad, new)
            row.master_key_id, row.nonce, row.wrapped = new, fresh.nonce, fresh.wrapped
            rotation.progress.rows_left = self._rows_on(old)
        rotation.progress.rows_left = self._rows_on(old)

    async def run_scheduled_master_rotation(self) -> RotationProgress | None:
        self._enter("run_scheduled_master_rotation")
        active = self._active()
        if self._master_rotation is not None or active is None:
            return None
        if active.rotation_due_at is None or active.rotation_due_at > self._now():
            return None
        return await self.start_master_rotation(None)

    async def rotation_progress(self) -> RotationProgress | None:
        self._enter("rotation_progress")
        rotation = self._master_rotation
        return rotation.progress.model_copy() if rotation is not None else None

    def _failing_parts(self, key: _MasterKey) -> list[str]:
        now, retired = self._now(), key.retired_at
        active = self._active()
        holds = {
            "zero_rows": self._rows_on(key.key_id) == 0,
            "retention_elapsed": retired is not None and now >= retired + self.retention,
            "new_backup_confirmed": active is not None
            and active.key_id != key.key_id
            and active.backup_confirmed_at is not None,
            "grace_elapsed": retired is not None and now >= retired + self.grace,
        }
        return sorted(part for part, ok in holds.items() if not ok)

    async def destroy_retired_master_key(self, ctx: TenantContext, key_id: str) -> MasterKeyInfo:
        self._enter("destroy_retired_master_key")
        self._admit(ctx, frozenset({"session"}))
        key = self._masters.get(key_id) if KEY_ID.fullmatch(key_id) else None
        if key is None or key.state == "destroyed":
            raise _error("vault.key_not_found")
        failing = self._failing_parts(key)
        if key.state != "retired" or failing:
            raise _error("vault.destroy_condition_not_met", failing=failing)
        key.state, key.destroyed_at, key.material = "destroyed", self._now(), None
        self._volume.pop(f"{key_id}.sealed", None)
        who = _Ctx.of(ctx)
        self._record(who, "vault.master_key.destroyed", "master_key", key_id, None)
        self._emit(who, "vault.master_key.destroyed", None, {"key_id": key_id})
        return key.info()

    def _past_retention(self, key: _MasterKey) -> bool:
        return (
            key.state == "retired"
            and key.retired_at is not None
            and self._now() >= key.retired_at + self.retention
        )

    async def sealed_backups_for_backup_command(self) -> list[bytes]:
        self._enter("sealed_backups_for_backup_command")
        return [
            blob
            for path, blob in sorted(self._volume.items())
            if (key := self._masters.get(path.removesuffix(".sealed"))) is not None
            and key.state != "destroyed"
            and not self._past_retention(key)
        ]

    def _pending_signups(self) -> int:
        cutoff = self._now() - SIGNUP_PENDING_WARNING
        count = 0
        for row in self._lifecycle.values():
            if row.by != "signup" or row.key_state != "pending_key" or row.created_at >= cutoff:
                continue
            if row.tenant in self._deleted_tenants:
                continue
            jobs = [j for j in self._jobs if j.lifecycle_id == row.id]
            if jobs and all(j.state == "cancelled" for j in jobs):
                continue
            count += 1
        return count

    async def vault_health(self) -> VaultHealth:
        self._enter("vault_health", needs_key=False)
        active = self._active()
        rotation = self._master_rotation
        return VaultHealth(
            key_file_ok=active is not None and not self._key_file_lost,
            missing_key_id=self._active_key_id if self._key_file_lost else None,
            backup_confirmed=active is not None and active.backup_confirmed_at is not None,
            rotation=rotation.progress.model_copy() if rotation is not None else None,
            retired_backups_to_destroy=sorted(
                k.key_id for k in self._masters.values() if self._past_retention(k)
            ),
            deletion_bound_days=(self.rotation_period + self.retention).days,
            pending_signup_keys_over_5_min=self._pending_signups(),
        )

    # --- M2's rows and the sign-up key job (seams; see the module docstring) ---

    def plant_lifecycle_row(
        self,
        *,
        op: Literal["create", "delete"],
        tenant: str,
        by: str,
        current_transaction: bool = True,
    ) -> str:
        """An ``oaf.lifecycle_ops`` row, as M2 (or M1's sign-up) writes it."""
        row = _LifecycleRow(
            id=str(uuid.uuid4()),
            op=op,
            tenant=tenant,
            by=by,
            current_transaction=current_transaction,
            created_at=self._now(),
            key_state="pending_key" if (op, by) == ("create", "signup") else None,
        )
        self._lifecycle[row.id] = row
        return row.id

    def lifecycle(self, lifecycle_id: str) -> tuple[str, str | None]:
        """(target tenant, key state) of a lifecycle row."""
        row = self._lifecycle[lifecycle_id]
        return row.tenant, row.key_state

    def set_tenant_state(self, tenant: str, state: Literal["live", "deleted"]) -> None:
        """``oaf.tenant_links.state``, as M2 sets it."""
        if state == "deleted":
            self._deleted_tenants.add(tenant)
        else:
            self._deleted_tenants.discard(tenant)

    def enqueue_signup_key_job(self, lifecycle_id: str) -> None:
        """``oaf.enqueue_signup_key_job(uuid)``: a ``create_tenant_key`` job keyed on the row."""
        self._lifecycle_row(lifecycle_id)
        self._jobs.append(_Job(id=str(uuid.uuid4()), lifecycle_id=lifecycle_id))

    def dequeue_tenant_key_job(self) -> tuple[str, str] | None:
        """``m03_vault.dequeue_tenant_key_job()`` (T15, T17): cancels the jobs of deleted tenants,
        deletes jobs whose row is already ``key_created``, leases one job (a lapsed lease is
        retaken) and returns (lifecycle id, tenant read from the row)."""
        now = self._now()
        for job in self._jobs:
            if job.state != "cancelled" and self._lifecycle[job.lifecycle_id].tenant in (
                self._deleted_tenants
            ):
                job.state = "cancelled"
        self._jobs = [
            j
            for j in self._jobs
            if j.state == "cancelled" or self._lifecycle[j.lifecycle_id].key_state != "key_created"
        ]
        for job in self._jobs:
            free = job.state == "queued" or (
                job.state == "leased" and job.leased_until is not None and job.leased_until <= now
            )
            if free:
                job.state, job.leased_until = "leased", now + JOB_LEASE
                return job.lifecycle_id, self._lifecycle[job.lifecycle_id].tenant
        return None

    async def run_key_worker(self) -> int:
        """M3's key worker, once: take jobs until none is free; returns how many it finished.
        ``vault.tenant_deleted`` is terminal (the next dequeue cancels the job); other refusals
        leave the job leased, to be retried when the lease lapses."""
        finished = 0
        while (taken := self.dequeue_tenant_key_job()) is not None:
            lifecycle_id, tenant = taken
            try:
                wrapped = self.wrap_tenant_key_for(tenant)
                self._store_signup_key(lifecycle_id, wrapped, "oaf-api")
            except ApiError:
                continue
            self._jobs = [
                j for j in self._jobs if j.lifecycle_id != lifecycle_id or j.state == "cancelled"
            ]
            finished += 1
        return finished

    def pending_signup_rows(self, tenant: str) -> list[str]:
        """The tenant's sign-up rows still in ``pending_key`` (what M2's restore re-enqueues)."""
        return [
            r.id
            for r in self._lifecycle.values()
            if r.tenant == tenant and r.by == "signup" and r.key_state == "pending_key"
        ]

    def job_states(self, lifecycle_id: str) -> list[str]:
        return [j.state for j in self._jobs if j.lifecycle_id == lifecycle_id]

    # --- direct reads and writes of M3's own rows (seams) ---

    def forget_master_keys(self) -> None:
        """Control hook: the ``master_keys`` rows and key files are gone while every secret row
        stays (a partial restore), so ``create_initial_master_key``'s secrets clause can be seen
        on its own."""
        self._masters.clear()
        self._active_key_id = None

    def active_master_key(self) -> str | None:
        return self._active_key_id

    def tenant_key_versions(self, tenant: str) -> list[int]:
        return sorted(self._tenant_keys.get(tenant, {}))

    def tenant_key_opens(self, tenant: str) -> bool:
        version = self._tenant_current.get(tenant)
        if version is None:
            return False
        try:
            self._tenant_dek(tenant, version)
        except _Unwrap:
            return False
        return True

    def tenant_key_master_ids(self) -> dict[tuple[str, int], str]:
        return {
            (tenant, version): row.master_key_id
            for tenant, versions in self._tenant_keys.items()
            for version, row in versions.items()
        }

    def inspect_secret(self, tenant: str, secret_id: str) -> SecretMeta | None:
        """The secret's metadata whatever its purpose, ``None`` when it does not exist (an
        inspection hook: the public operations do not show a ``provider_key`` secret)."""
        row = self._secrets.get(secret_id)
        return None if row is None or row.tenant != tenant else row.meta()

    def provider_key_secrets(self, tenant: str) -> list[str]:
        """The ids of the tenant's ``provider_key`` secrets (an inspection hook)."""
        return sorted(
            s.id
            for s in self._secrets.values()
            if s.tenant == tenant and s.purpose == "provider_key"
        )

    def installation_key_master_ids(self) -> dict[int, str]:
        return {version: row.master_key_id for version, row in self._installation_keys.items()}

    def installation_secret_versions(self) -> dict[str, int]:
        return {row.id: row.key_version for row in self._installation_secrets.values()}

    def damage_tenant_key(self, tenant: str) -> None:
        row = self._tenant_keys[tenant][self._tenant_current[tenant]]
        row.wrapped = bytes([row.wrapped[0] ^ 1]) + row.wrapped[1:]

    def ciphertext_of(self, tenant: str, secret_id: str) -> tuple[int, bytes, bytes]:
        row = self._secret(tenant, secret_id)
        return row.key_version, row.nonce, row.ciphertext

    def put_ciphertext(self, tenant: str, secret_id: str, blob: tuple[int, bytes, bytes]) -> None:
        row = self._secret(tenant, secret_id)
        row.key_version, row.nonce, row.ciphertext = blob

    def craft_sealed_backup(self, key_id: str, passphrase: SecretStr) -> bytes:
        return self._sealed(key_id, os.urandom(32), passphrase)

    def key_volume_files(self) -> list[str]:
        return sorted(self._volume)


class ModuleClient:
    """``vault.for_module(module)``: ``use_secret`` and the ``ProviderKeySecrets`` door under a
    declared in-process module identity. An audit label, not a security boundary (contract
    section 2, README C32)."""

    def __init__(self, vault: FakeVault, module: str) -> None:
        self._vault = vault
        self.module = module

    async def use_secret(self, ctx: TenantContext, secret_id: str, reason: str) -> SecretValue:
        return await self._vault._use_secret(self.module, ctx, secret_id, reason)

    async def create_provider_key_secret(
        self, ctx: TenantContext, provider_id: str, value: SecretValue
    ) -> SecretMeta:
        """M4 only (``ProviderKeySecrets``; ruled 2026-11-03 (run-ahead), oaf-api#17)."""
        return await self._vault._create_secret(
            ctx,
            f"{_PROVIDER_PREFIX}{provider_id}",
            value,
            None,
            "provider_key",
            provider_id,
            module=self.module,
        )

    async def replace_provider_key_secret(
        self, ctx: TenantContext, secret_id: str, value: SecretValue
    ) -> SecretMeta:
        """M4 only, `provider_key` secrets only."""
        return await self._vault._replace_secret_value(ctx, secret_id, value, module=self.module)

    async def delete_provider_key_secret(self, ctx: TenantContext, secret_id: str) -> None:
        """As `replace_provider_key_secret`."""
        await self._vault._delete_secret(ctx, secret_id, module=self.module)

    async def create_chat_adapter_secret(
        self, ctx: TenantContext, adapter: Literal["mattermost"], value: SecretValue
    ) -> SecretMeta:
        """M13 only (``ChatAdapterSecrets``, P4S-31): the tenant's one token per adapter."""
        return await self._vault._create_secret(
            ctx,
            f"{_CHAT_ADAPTER_PREFIX}{adapter}",
            value,
            None,
            "chat_adapter",
            adapter,
            module=self.module,
        )

    async def replace_chat_adapter_secret(
        self, ctx: TenantContext, secret_id: str, value: SecretValue
    ) -> SecretMeta:
        """M13 only, `chat_adapter` secrets only."""
        return await self._vault._replace_secret_value(
            ctx, secret_id, value, module=self.module, door="chat_adapter"
        )

    async def delete_chat_adapter_secret(self, ctx: TenantContext, secret_id: str) -> None:
        """As `replace_chat_adapter_secret`."""
        await self._vault._delete_secret(ctx, secret_id, module=self.module, door="chat_adapter")


class ServiceClient:
    """The internal listener's answer to another process (ruling R23): ``oaf-auth`` gets
        ``read_installation_secret`` (purpose ``sign_in_provider``), seal and open (``totp_seed``),
        ``installation_scan_version``, ``report_sealed_values`` (owner ``m01``) and
        ``create_tenant_key_for_signup``; every other operation and service is
        ``vault.service_not_allowed``. ``oaf-triggers`` gets ``verify_webhook_signature`` (phase 2,
    ruling R24) and its own signing secrets (``WebhookSecrets``, oaf-api#429), nothing else."""

    def __init__(self, vault: FakeVault, service: str) -> None:
        self._vault = vault
        self.service = service

    def _refuse(self) -> ApiError:
        return _error("vault.service_not_allowed")

    @property
    def _auth(self) -> bool:
        return self.service == "oaf-auth"

    async def verify_webhook_signature(
        self,
        secret_id: str,
        endpoint_id: str,
        algorithm: Literal["hmac-sha256"],
        message: bytes,
        signature: bytes,
        *,
        tenant_id: str | None = None,
    ) -> bool:
        if self.service != "oaf-triggers" or algorithm != "hmac-sha256":
            raise self._refuse()
        return self._vault._verify_webhook(
            self.service, tenant_id, secret_id, endpoint_id, message, signature
        )

    @property
    def _triggers(self) -> bool:
        return self.service == "oaf-triggers"

    async def create_webhook_secret(
        self,
        ctx: TenantContext,
        endpoint_id: str,
        name: str,
        value: SecretValue,
        description: str | None = None,
    ) -> SecretMeta:
        if not self._triggers:
            raise self._refuse()
        return await self._vault._create_webhook_secret(ctx, endpoint_id, name, value, description)

    async def replace_webhook_secret(
        self, ctx: TenantContext, endpoint_id: str, secret_id: str, value: SecretValue
    ) -> SecretMeta:
        if not self._triggers:
            raise self._refuse()
        return await self._vault._replace_webhook_secret(ctx, endpoint_id, secret_id, value)

    async def delete_webhook_secret(
        self, ctx: TenantContext, endpoint_id: str, secret_id: str
    ) -> None:
        if not self._triggers:
            raise self._refuse()
        await self._vault._delete_webhook_secret(ctx, endpoint_id, secret_id)

    async def create_tenant_key(self, ctx: TenantContext) -> None:
        raise self._refuse()

    async def destroy_tenant_keys(self, ctx: TenantContext) -> None:
        raise self._refuse()

    async def create_tenant_key_for(self, ctx: TenantContext | None, lifecycle_id: str) -> None:
        raise self._refuse()

    async def create_tenant_key_for_signup(
        self, lifecycle_id: str
    ) -> Literal["created", "already_created"]:
        if not self._auth:
            raise self._refuse()
        return await self._vault._create_signup_key(lifecycle_id, self.service)

    async def destroy_tenant_keys_for(self, ctx: TenantContext, lifecycle_id: str) -> None:
        raise self._refuse()

    async def rotate_tenant_key(self, ctx: TenantContext) -> RotationProgress:
        raise self._refuse()

    async def store_installation_secret(
        self, ctx: TenantContext | None, name: str, purpose: str, value: SecretValue
    ) -> str:
        raise self._refuse()

    async def read_installation_secret(self, secret_id: str) -> SecretValue:
        if not self._auth:
            raise self._refuse()
        return self._vault._read_installation(self.service, secret_id, "sign_in_provider")

    async def seal_installation_value(
        self, purpose: Literal["totp_seed", "email_link"], context: str, value: SecretBytes
    ) -> bytes:
        if not self._auth or purpose != "totp_seed":
            raise self._refuse()
        return await self._vault.seal_installation_value(purpose, context, value)

    async def open_installation_value(
        self, purpose: Literal["totp_seed", "email_link"], context: str, sealed: bytes
    ) -> SecretBytes:
        if not self._auth or purpose != "totp_seed":
            raise self._refuse()
        return await self._vault.open_installation_value(purpose, context, sealed)

    async def rotate_installation_key(self, ctx: TenantContext | None) -> RotationProgress:
        raise self._refuse()

    async def installation_scan_version(self) -> int:
        if not self._auth:
            raise self._refuse()
        return await self._vault.installation_scan_version()

    async def report_sealed_values(
        self, owner: Literal["m01", "m13"], counts: dict[int, int], *, scanned_version: int
    ) -> None:
        if not self._auth or owner != "m01":  # oaf-auth reports for M1 only
            raise self._refuse()
        await self._vault.report_sealed_values(owner, counts, scanned_version=scanned_version)

    async def destroy_retired_installation_key(
        self, ctx: TenantContext | None, key_version: int
    ) -> None:
        raise self._refuse()


class FakeVaultInternal:
    """``VaultInternalV1``'s runner mint and revoke over a ``FakeVault`` (oaf-kernel#185).

    The context is the one bound to the call (``bind_credential``, or the internal listener's
    resolver), never an argument, exactly as a handler mounted with ``mount_internal`` sees it. A
    kind other than ``run`` is refused here as well as by the listener. Only the operations
    ``oaf-runner`` calls at box start and for its broker are served, and ``use_secret``
    (oaf-kernel#224), which admits a ``job`` credential bound to a watcher poll instead; a test
    mounting the whole declaration supplies the rest itself.
    """

    def __init__(self, vault: FakeVault) -> None:
        self.vault = vault

    @staticmethod
    def _run_ctx() -> TenantContext:
        ctx = current_tenant_context.get()
        if ctx is None:
            raise RuntimeError("FakeVaultInternal is called with a bound credential")
        if ctx.credential != "run" or ctx.actor.kind != "run":
            raise _error("auth.credential_kind_not_accepted")
        return ctx

    async def mint_for_run(self, request: MintForRun) -> RunMintedCredential:
        ctx = self._run_ctx()
        minted = await self.vault.mint_for_run(ctx, request.connection_id)
        if minted.id is None:  # every fake mint records one; the listener never answers without
            raise _error("vault.unavailable")
        return RunMintedCredential(value=minted.value, expires_at=minted.expires_at, id=minted.id)

    async def revoke_minted(self, request: RevokeMinted) -> MintedRevoked:
        await self.vault.revoke_minted(self._run_ctx(), request.minted_ids)
        return MintedRevoked()

    async def credential_for_broker(self, request: BrokerCredential) -> SecretValue:
        """A connection route's secret, or with ``mcp_server_id`` a pinned MCP server's
        connection's (oaf-kernel#192)."""
        ctx = self._run_ctx()
        if request.mcp_server_id is not None:
            return await self.vault.credential_for_broker_mcp(ctx, request.mcp_server_id)
        assert request.connection_id is not None
        return await self.vault.credential_for_broker(ctx, request.connection_id)

    async def use_secret(self, request: UseSecret) -> SecretValue:
        """oaf-kernel#224: a connector watcher's poll, under its own ``job`` credential bound to
        the watcher, reads the secret of the connection the watcher names
        (``FakeVault.use_secret_for_watcher``). Any other kind is refused here as well as by the
        listener."""
        ctx = current_tenant_context.get()
        if ctx is None:
            raise RuntimeError("FakeVaultInternal is called with a bound credential")
        if ctx.credential != "job" or ctx.actor.kind != "job":
            raise _error("auth.credential_kind_not_accepted")
        return await self.vault.use_secret_for_watcher(ctx, request.secret_id)
