# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""M03 Vault: the types and Protocols of the contract's section 2, verbatim.

Source: ``docs/architecture/contracts/M03-vault.md`` in the glue repository. The phase 2+
Protocols (``RunCredentials``, ``WebhookSigning``, ``FileKeys``, ``Signing``) are here as types;
their behaviour arrives with their phase. ``TenantContext``, ``Page`` and ``PageParams`` are the
kernel's own (``oaf_kernel.context``, ``oaf_kernel.pagination``).
"""

import re
import uuid
from collections.abc import Sequence
from datetime import datetime
from typing import Literal, Protocol

from pydantic import (
    Base64Bytes,
    BaseModel,
    ConfigDict,
    Field,
    SecretBytes,
    SecretStr,
    field_validator,
    model_validator,
)

from oaf_kernel.context import TenantContext
from oaf_kernel.contracts.m01_identity import ActionSpec
from oaf_kernel.internal.contract import DEFAULT_MAX_BODY_BYTES, contract, operation
from oaf_kernel.pagination import Page, PageParams

__all__ = [
    "BrokerCredential",
    "ACTIONS",
    "BrokerProviderCredential",
    "CreateWebhookSecret",
    "DeleteWebhookSecret",
    "FileKey",
    "FileKeyHandle",
    "FileKeys",
    "InstallationScanVersion",
    "InstallationScanVersionQuery",
    "InjectionForRun",
    "InstallationSecrets",
    "MAX_SEALED_WIRE_NUMBER",
    "MasterKeyInfo",
    "MasterKeys",
    "MAX_REVOKED_MINTED_IDS",
    "MINTED_ID_PATTERN",
    "MintForRun",
    "MintedCredential",
    "MintedRevoked",
    "RevokeMinted",
    "RunMintedCredential",
    "OpenInstallationValue",
    "OpenedInstallationValue",
    "ReadInstallationSecret",
    "ReportSealedValues",
    "ReplaceWebhookSecret",
    "RevokeMintedForRun",
    "RotationProgress",
    "RunCredentials",
    "SealInstallationValue",
    "SealedInstallationValue",
    "SealedValueCount",
    "SealedValuesReported",
    "SecretKind",
    "SecretMeta",
    "ChatAdapterSecrets",
    "ProviderKeySecrets",
    "ModuleVault",
    "SecretUse",
    "SecretValue",
    "TELEGRAM_BOT_PURPOSE",
    "Secrets",
    "Signing",
    "SignupTenantKey",
    "SignupTenantKeyOutcome",
    "TenantKeys",
    "UseSecret",
    "VaultHealth",
    "VaultInternalV1",
    "VERIFY_WEBHOOK_MAX_BODY_BYTES",
    "VerifyWebhookSignature",
    "WEBHOOK_MESSAGE_MAX_BYTES",
    "WebhookSecretDeleted",
    "WebhookSecrets",
    "WebhookSignatureVerdict",
    "WebhookSigning",
    "WrappedTenantKey",
]

SecretKind = Literal[
    "api_key",
    "username_password",
    "oauth_token_set",
    "ssh_key",
    "certificate",
    "key_value",
    "aws_access_key",
]  # 6.3; the last from ADR 0001 rule 8


class SecretValue(BaseModel):
    """One shape per kind; every field is a SecretStr; values are trimmed of surrounding
    whitespace and trailing newlines before storage (phase 1 Review Focus 3)."""

    kind: SecretKind
    fields: dict[str, SecretStr]  # e.g. {"api_key"}, {"username","password"},
    # {"refresh_token","access_token"}, {"private_key","passphrase"},
    # {"access_key_id","secret_access_key"}, free keys for key_value


class SecretMeta(BaseModel):
    id: str  # sec_…
    name: str
    kind: SecretKind
    description: str | None
    created_by: str
    created_at: datetime
    last_used_at: datetime | None
    last_rotated_at: datetime | None


class MintedCredential(BaseModel):
    value: SecretStr
    expires_at: datetime  # at most one hour from issue (6.3 rule 2)
    # Phase 3, additive: the ``mnt_`` record id, so a caller can revoke exactly what it minted
    # (``revoke_minted``) and nothing else of the run.
    id: str | None = None


class FileKey(BaseModel):
    file_id: str  # fil_… (M18's id)
    key: SecretBytes  # plaintext data key for one object; never stored by the caller


class FileKeyHandle(BaseModel):
    file_id: str
    created_at: datetime  # never key material (ADR 0006 rule 5)


class MasterKeyInfo(BaseModel):
    key_id: str  # mk-…
    state: Literal["pending", "active", "retired", "destroyed"]
    backup_confirmed_at: datetime | None
    retired_at: datetime | None


class RotationProgress(BaseModel):
    kind: Literal["master", "tenant", "installation"]
    rows_left: int  # rows still on the old key; skipped rows are reported, never dropped
    damaged_rows: int
    started_at: datetime


class VaultHealth(BaseModel):
    key_file_ok: bool  # false: the vault failed closed at boot (ADR 0016 point 10)
    missing_key_id: str | None
    backup_confirmed: bool  # false: the standing warning (6.3)
    rotation: RotationProgress | None
    retired_backups_to_destroy: list[str]  # retired keys past R (ADR 0016 point 6a)
    deletion_bound_days: int  # P + R self-hosted, P + R + W hosted, for the deletion screen
    # T13: sign-up rows still `pending_key` after 5 minutes; deleted tenants and cancelled jobs
    # excluded (T16, T17)
    pending_signup_keys_over_5_min: int


class Secrets(Protocol):
    async def create_secret(
        self,
        ctx: TenantContext,
        name: str,
        value: SecretValue,
        description: str | None = None,
        purpose: Literal["general", "webhook_signing"] = "general",
        bound_ref: str | None = None,
    ) -> SecretMeta:
        """Encrypt under the tenant's current key; never returns the value.
        `purpose="webhook_signing"` with `bound_ref` = the webhook endpoint id is how M11 stores a
        signing secret (ruling R24).
        A public caller cannot make a provider key (ruled 2026-11-03 (run-ahead),
        OpenAgenticFramework/oaf-api#17): `purpose="provider_key"` and any name starting
        `provider:` answer `request.validation`. M4 stores its keys through `ProviderKeySecrets`.
        No public operation (list, get, update, replace, delete) sees or touches a `provider_key`
        secret: each answers `vault.secret_not_found`, or leaves it out of a list."""
        ...

    async def replace_secret_value(
        self, ctx: TenantContext, secret_id: str, value: SecretValue
    ) -> SecretMeta:
        """Rotate a secret's value; recorded as 'secret X changed' (6.3)."""
        ...

    async def update_secret_meta(
        self,
        ctx: TenantContext,
        secret_id: str,
        *,
        name: str | None = None,
        description: str | None = None,
    ) -> SecretMeta:
        """Rename or describe; the value is untouched."""
        ...

    async def delete_secret(self, ctx: TenantContext, secret_id: str) -> None:
        """Delete the ciphertext row."""
        ...

    async def get_secret_meta(self, ctx: TenantContext, secret_id: str) -> SecretMeta:
        """Name, kind, creator, last used, last rotated; never the value."""
        ...

    async def list_secrets(self, ctx: TenantContext, params: PageParams) -> Page[SecretMeta]:
        """Metadata only."""
        ...


class SecretUse(Protocol):
    async def use_secret(self, ctx: TenantContext, secret_id: str, reason: str) -> SecretValue:
        """Outside a run, for the named modules only (M4, M5, M11, M12, M13; 6.3 and ruling R4);
        audited with the module identity and reason (e.g. `connection_test`, `oauth_refresh`,
        `mcp_import`, `watcher_poll`, `webhook_delivery`, `key_test`, `email_delivery`,
        `oauth_exchange`); the plaintext lives only in the caller's memory for one operation. The
        module identity is bound when the module's client is built (see below)."""
        ...


class ProviderKeySecrets(Protocol):
    """M4's door to its own `provider_key` secrets (ruled 2026-11-03 (run-ahead),
    OpenAgenticFramework/oaf-api#17), bound to a module identity like `SecretUse`. Admitted only
    for caller module M4: any other module answers `vault.service_not_allowed`. It reaches
    `provider_key` secrets and no others (`vault.secret_not_found` on a `general` one). It is
    audited and evented like the public operations it stands in for. `use_secret` on a
    `provider_key` secret is likewise admitted only for M4 in process, and for the broker's route
    resolution (`credential_for_broker_provider`, ruling R22)."""

    async def create_provider_key_secret(
        self, ctx: TenantContext, provider_id: str, value: SecretValue
    ) -> SecretMeta:
        """Stores `value` as purpose `provider_key`, `bound_ref` = `provider_id`, named
        `provider:<provider_id>`."""
        ...

    async def replace_provider_key_secret(
        self, ctx: TenantContext, secret_id: str, value: SecretValue
    ) -> SecretMeta: ...

    async def delete_provider_key_secret(self, ctx: TenantContext, secret_id: str) -> None: ...


class ChatAdapterSecrets(Protocol):
    """M13's door to the tenant's chat adapter token (P4S-31; M03 *Phase 4 start amendments*):
    purpose `chat_adapter`, `bound_ref` the adapter (`mattermost`), named
    `chat_adapter:<adapter>`, written only by M13's `configureMattermostAdapter`. Admitted only for
    caller module M13 (`vault.service_not_allowed` otherwise); it reaches `chat_adapter` secrets
    and no others. Every public operation of `Secrets` treats the purpose as it treats
    `provider_key` (absent, `vault.secret_not_found`, never listed), and `use_secret` reads it only
    for M13 (`reason="chat_delivery"`).

    Worker ruling (oaf-kernel#33): the amendment names the purpose and its one writer but no door;
    this mirrors `ProviderKeySecrets` as the smallest in-process way for M13 to write it."""

    async def create_chat_adapter_secret(
        self, ctx: TenantContext, adapter: Literal["mattermost"], value: SecretValue
    ) -> SecretMeta: ...

    async def replace_chat_adapter_secret(
        self, ctx: TenantContext, secret_id: str, value: SecretValue
    ) -> SecretMeta: ...

    async def delete_chat_adapter_secret(self, ctx: TenantContext, secret_id: str) -> None: ...


#: Installation purpose for the one Telegram bot token (P4S-31): stored by
#: `store_installation_secret` from the operator's `configureTelegramAdapter`, read by M13 with
#: `read_installation_secret`, as `email_delivery` is.
TELEGRAM_BOT_PURPOSE = "telegram_bot"


class ModuleVault(SecretUse, ProviderKeySecrets, ChatAdapterSecrets, Protocol):
    """What `vault.for_module(module)` returns: the in-process doors a module is bound to."""


class RunCredentials(Protocol):
    async def credential_for_broker(self, ctx: TenantContext, connection_id: str) -> SecretValue:
        """Way 1: the broker (M10) adds it on the way out; ctx is the run's credential; audited per
        run.

        OpenAgenticFramework#671: after the run's scope (``vault.not_bound_to_run``), M05's
        ``connection.not_assigned`` passes through unchanged. **After the value is read** M05 is
        asked again (``get_connection``) and the value is dropped on any refusal. **Last**, for a
        restricted connection, ``M05.record_first_use`` with the ``assignment_id`` of that second
        answer: ``connection.not_assigned`` from it drops the value, any other failure is
        ``vault.unavailable``, and nothing is released either way."""
        ...

    async def credential_for_broker_mcp(self, ctx: TenantContext, server_id: str) -> SecretValue:
        """Way 1 for a pinned MCP server's route (oaf-kernel#192): the secret of the server's
        connection. ``ctx`` is the run's credential. Refused with ``vault.not_bound_to_run``
        unless the server is ``ctx``'s tenant's, not deleted, pinned by the run's own version,
        and has a connection whose ``secret_hosts`` holds the server's host (R29); audited per
        run with reason ``broker`` and the server id. ``connection.not_assigned``, the second
        check and ``record_first_use`` as ``credential_for_broker`` (OpenAgenticFramework#671)."""
        ...

    async def credential_for_broker_provider(
        self, ctx: TenantContext, run_id: str, provider_id: str
    ) -> SecretValue:
        """Ruling R22: an LLM provider's key for the broker. ctx is the run's credential and
        `run_id` must be its own run; reads the run's scope with M01.run_scope (ruling R37) and
        refuses a provider not in RunScope.providers (vault.provider_not_bound_to_run); finds the
        secret through M04.get_provider_secret_handle; audited per run with the provider id. Called
        per request (cache per ADR 0019)."""
        ...

    async def mint_for_run(self, ctx: TenantContext, connection_id: str) -> MintedCredential:
        """Way 2: a short-lived token scoped to the least the run needs, ≤ 1 hour (6.3)."""
        ...

    async def injection_for_run(
        self, ctx: TenantContext, connection_id: str, *, on_remote_runner: bool
    ) -> SecretValue:
        """Way 3: only for a connection marked 'enters the box'; never for a remote runner
        (ADR 0017)."""
        ...

    async def revoke_minted_for_run(self, ctx: TenantContext, run_id: str) -> None:
        """At run end: revoke every token minted for the run where the service allows it."""
        ...

    async def revoke_minted(self, ctx: TenantContext, minted_ids: Sequence[str]) -> None:
        """Phase 3, additive: revoke exactly these minted records of ctx's own run -- M10's
        ``start_box`` undoing the tokens one failed start minted, while the run's live box keeps
        its own. A record of another run is ``auth.forbidden`` and nothing is revoked; one already
        revoked stays so. ``oaf-runner`` calls it through ``VaultInternalV1.revoke_minted``
        (oaf-kernel#185)."""
        ...


class TenantKeys(Protocol):
    async def create_tenant_key(self, ctx: TenantContext) -> None:
        """A tenant acting on itself (M2's restore_current_tenant): a new current version wrapped
        under the active master key. Never for another tenant (ruling R21)."""
        ...

    async def destroy_tenant_keys(self, ctx: TenantContext) -> None:
        """A tenant deleting itself (M2's delete_current_tenant, in-process, joins it): secrets,
        file keys, minted tokens, publisher keys and every key version, in that transaction (ADR
        0016 point 5)."""
        ...

    async def create_tenant_key_for(self, ctx: TenantContext | None, lifecycle_id: str) -> None:
        """Ruling R21: M2 in oaf-api, in a tenant-creation transaction (first admin, a buyer): wraps
        a new data key and stores version 1 through m03_vault.create_tenant_key_for, which reads the
        target tenant from the oaf.lifecycle_ops row (op `create`, this transaction), never from ctx
        or an argument, and refuses a target that already has any key version (minor m6). Sign-up
        (oaf-auth) uses create_tenant_key_for_signup instead (rulings R23, T11)."""
        ...

    async def create_tenant_key_for_signup(
        self, lifecycle_id: str
    ) -> Literal["created", "already_created"]:
        """Rulings R23, T11, T12, T13. Creates a signed-up tenant's first key, keyed on its `create`
        lifecycle row (by `signup`), never on a tenant id. Reached two ways, both under M3's own
        service login `oaf_vault_service` in oaf-api: (1) **durably**, by M3's key worker, which
        consumes the `create_tenant_key` job the sign-up transaction enqueued
        (oaf.enqueue_signup_key_job) and retries with back-off; (2) as a fast path, by an ADR 0020
        internal call from oaf-auth right after the sign-up commits. Either way it generates and
        wraps the key under the active master key with the tenant-key AAD and stores it through
        m03_vault.create_signup_tenant_key, which locks the lifecycle row FOR UPDATE, accepts only a
        row in key state `pending_key`, marks it `key_created` in the same transaction (single use),
        and refuses a tenant whose state is `deleted`. A row already `key_created`, or a tenant that
        already has a key version, returns `already_created` — never an error and never a raw
        unique-key violation — so the job and the fast path racing each other both end cleanly
        (T16). Audited in the installation stream; the internal listener refuses this operation to
        every service identity but oaf-auth."""
        ...

    async def destroy_tenant_keys_for(self, ctx: TenantContext, lifecycle_id: str) -> None:
        """Ruling R21: as destroy_tenant_keys, for the tenant named by the oaf.lifecycle_ops row (op
        `delete`, this transaction); refuses a target equal to the caller's derived tenant, so a
        publisher can never destroy its own keys through a buyer operation. Called inside M2's
        m02_tenancy.delete_buyer_tenant."""
        ...

    async def rotate_tenant_key(self, ctx: TenantContext) -> RotationProgress:
        """New version, then re-encrypt secrets, minted tokens and publisher keys and re-wrap file
        keys, one row per transaction; delete the old version when nothing references it."""
        ...


class WrappedTenantKey(BaseModel):
    master_key_id: str  # mk-…, the active key at wrap time
    wrapped_dek: bytes  # opaque to the caller; AAD binds tenant id and version 1


class WebhookSigning(Protocol):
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
        """Fix round 2 (ruling R24; replaces fix round 1's webhook_signing_secret): ADR 0020
        internal call from oaf-triggers only, with no credential (the webhook has none yet).
        `secret_id` is the M3 handle M11 keeps on its endpoint row and `endpoint_id` that row's id,
        both as oaf.resolve_webhook_endpoint returned them. M3 reads the secret by handle through
        m03_vault.read_webhook_signing_secret(secret_id, endpoint_id), which reads **M3's own tables
        only** and returns nothing unless the secret's purpose is `webhook_signing` and its
        `bound_ref` is that endpoint id. M3 computes and compares the MAC in constant time and
        returns only true/false: **the secret never leaves M3**, so a forged handle yields at most a
        yes/no for another endpoint's secret. Audited with reason `webhook_signature`.

        `tenant_id` (optional, oaf-api#429): when given, a handle of any other tenant answers
        `False`, as every non-match does. oaf-triggers sends none: A79 never answers a tenant
        (pinned so by oaf-api's guard), and the handle-plus-endpoint binding, both unguessable ids,
        with the HMAC, is the check."""
        ...


class WebhookSecrets(Protocol):
    """M11's own signing secrets (oaf-api#429; contract M11 *Depends on*, ruling R24): the
    ``Secrets`` operations ``oaf-triggers`` calls, narrowed to ``purpose="webhook_signing"``.

    ``create_webhook_secret`` stores ``value`` encrypted with ``bound_ref`` = ``endpoint_id`` (M11's
    endpoint row id, a UUID) and returns the ``sec_…`` handle M11 keeps; ``replace_webhook_secret``
    and ``delete_webhook_secret`` take that handle **and the endpoint it is bound to**. Each reaches
    **only** a ``webhook_signing`` secret of the credential's tenant bound to that endpoint: another
    tenant's handle, another endpoint's secret and a secret of any other purpose all answer
    ``vault.secret_not_found``, the same as an id never issued. ``session`` and
    ``api_key`` only, as every ``Secrets`` operation (never ``delegation``, ``job``, ``run`` or
    ``file_link``: ``auth.credential_kind_not_accepted``). No method returns the value: M11
    generates it and shows it once itself.

    **Rotation is new, commit, retire** (oaf-triggers#17): M11 creates a second secret bound to the
    same endpoint, commits its row pointing at it, then deletes the old one. Two secrets may share a
    ``bound_ref``, and each verifies by its own handle until it is deleted."""

    async def create_webhook_secret(
        self,
        ctx: TenantContext,
        endpoint_id: str,
        name: str,
        value: SecretValue,
        description: str | None = None,
    ) -> SecretMeta: ...

    async def replace_webhook_secret(
        self, ctx: TenantContext, endpoint_id: str, secret_id: str, value: SecretValue
    ) -> SecretMeta: ...

    async def delete_webhook_secret(
        self, ctx: TenantContext, endpoint_id: str, secret_id: str
    ) -> None: ...


class FileKeys(Protocol):
    async def create_file_key(self, ctx: TenantContext, file_id: str) -> FileKey:
        """M18, before writing bytes: a new random data key for one object, wrapped and stored."""
        ...

    async def unwrap_file_key(self, ctx: TenantContext, file_id: str) -> FileKey:
        """M18, to read: refuses another tenant's file (the row is invisible under RLS)."""
        ...

    async def delete_file_key(self, ctx: TenantContext, file_id: str) -> None:
        """M18's sweeper, after the grace."""
        ...

    async def list_file_keys(
        self, ctx: TenantContext, created_before: datetime, params: PageParams
    ) -> Page[FileKeyHandle]:
        """M18's reconciliation: ids and creation times only."""
        ...


class InstallationSecrets(Protocol):
    async def store_installation_secret(
        self, ctx: TenantContext | None, name: str, purpose: str, value: SecretValue
    ) -> str:
        """Operator settings (ctx: the operator's session) and the M17 commands (no ctx): encrypt
        under the installation key; written through oaf.write_installation_secret."""
        ...

    async def read_installation_secret(self, secret_id: str) -> SecretValue:
        """In oaf-api only (ruling R23): calls oaf.read_installation_secret, unwraps, audits. M13
        and M18 call it in-process; oaf-auth calls it through an ADR 0020 internal call, answered
        only for a secret of purpose `sign_in_provider`."""
        ...

    async def seal_installation_value(
        self, purpose: Literal["totp_seed", "email_link"], context: str, value: SecretBytes
    ) -> bytes:
        """Fix round 1: seal a small value under the current installation key (AES-GCM, AAD
        `oaf/installation-value/v1 \\0 purpose \\0 context \\0 version`); the blob names its key
        version. For M1's TOTP seeds (context: user id) and M13's queued email link tokens (context:
        email id). In oaf-api only (ruling R23): oaf-auth seals and opens through an ADR 0020
        internal call, answered only for purpose `totp_seed`."""
        ...

    async def open_installation_value(
        self, purpose: Literal["totp_seed", "email_link"], context: str, sealed: bytes
    ) -> SecretBytes:
        """Open a sealed value; a blob moved to another purpose or context does not open."""
        ...

    async def rotate_installation_key(self, ctx: TenantContext | None) -> RotationProgress:
        """Fix round 1: a new installation-key version (vault_state FOR UPDATE), then re-encrypt
        every installation secret one row per transaction; the old version becomes `retired` and is
        destroyed only by destroy_retired_installation_key (OQ 7). Operator, or the master-rotation
        maintenance job."""
        ...

    async def installation_scan_version(self) -> int:
        """OQ 7 (oaf-kernel#142): the active installation-key version, which an owner of sealed
        values reads **before** it starts counting and passes to `report_sealed_values` as
        `scanned_version`. A version number, never a key."""
        ...

    async def report_sealed_values(
        self, owner: Literal["m01", "m13"], counts: dict[int, int], *, scanned_version: int
    ) -> None:
        """OQ 7: an owner of sealed installation values reports how many it still holds per key
        version (`{key_version: count}`; a version it holds none of may be omitted, which means 0).
        Replaces that owner's previous report. M1 calls it after re-sealing TOTP seeds, M13 after
        its link sweep; both from their scheduled job. M3 never reads the owners' tables.

        `scanned_version` (oaf-kernel#142, from oaf-api#359) is what `installation_scan_version`
        answered before the scan began. The report covers only the retired versions **below** it:
        each was already retired when the scan began, so a report from a scan that began before a
        rotation never counts towards destroying the version that rotation retired, however late
        it arrives. `request.validation` for an owner other than `m01`/`m13`, a version that does
        not exist, a negative count, or a scan version below 1 or above the active one."""
        ...

    async def destroy_retired_installation_key(
        self, ctx: TenantContext | None, key_version: int
    ) -> None:
        """OQ 7: destroy a retired installation-key version. Refused with
        vault.destroy_condition_not_met unless (a) no installation secret references it, and (b)
        **both** owners have reported after the rotation that retired it, with a count of 0 for it;
        the details name each owner still pending and its count. The active version is refused the
        same way. Operator, or the maintenance job."""
        ...


class MasterKeys(Protocol):
    async def create_initial_master_key(self) -> MasterKeyInfo:
        """M17 first-run step 3, only on an install with no master key and no secrets; also creates
        installation key version 1 (ADR 0006 rule 7). Never called automatically at boot."""
        ...

    async def export_sealed_backup(
        self, ctx: TenantContext, key_id: str, passphrase: SecretStr
    ) -> bytes:
        """The master key sealed under the operator's passphrase (scrypt, AES-256-GCM)."""
        ...

    async def confirm_backup(
        self, ctx: TenantContext, sealed: bytes, passphrase: SecretStr
    ) -> MasterKeyInfo:
        """Confirmed only when the uploaded backup unseals and matches; key id validated first."""
        ...

    async def restore_from_backup(self, sealed: bytes, passphrase: SecretStr) -> MasterKeyInfo:
        """M17's restore command: import a sealed key; key id validated before any path use."""
        ...

    async def start_master_rotation(self, ctx: TenantContext | None) -> RotationProgress:
        """Create, distribute, activate, then re-wrap tenant and installation keys (point 3). ctx is
        the operator's session, or None for the scheduled rotation below."""
        ...

    async def run_scheduled_master_rotation(self) -> RotationProgress | None:
        """Fix round 1 (ADR 0016 point 6: rotate every P days): installation maintenance under the
        maintenance role (ruling R6), run daily; starts a rotation when the active key's
        rotation_due_at has passed and none is running; the new key's backup is then unconfirmed, so
        platform health warns until the operator confirms it (point 7). Returns None when nothing
        was due."""
        ...

    async def rotation_progress(self) -> RotationProgress | None:
        """Rows left on the old key, damaged rows."""
        ...

    async def destroy_retired_master_key(self, ctx: TenantContext, key_id: str) -> MasterKeyInfo:
        """Only when the full condition of ADR 0016 point 3a holds; otherwise says which part
        fails."""
        ...

    async def sealed_backups_for_backup_command(self) -> list[bytes]:
        """M17's backup command: the sealed backup files on the master-key volume (stored at
        confirmation) of every key still within retention, never one past R."""
        ...

    async def vault_health(self) -> VaultHealth:
        """For M13 platform health and the deletion screen."""
        ...


class Signing(Protocol):
    async def ensure_publisher_key(self, ctx: TenantContext) -> tuple[str, bytes]:
        """M14, at a tenant's first publish: (key_id, public key); the private half never leaves
        M3."""
        ...

    async def sign(
        self,
        ctx: TenantContext,
        scope: Literal["publisher", "installation_root"],
        key_id: str,
        digest: bytes,
    ) -> bytes:
        """ADR 0018 `sign(scope, keyId, digest)`; only for a user allowed to publish; audited."""
        ...

    async def installation_root_public_key(self) -> tuple[str, bytes]:
        """ADR 0018: (key_id, public key) of the installation root, for pinning and the trust
        policy; the private half never leaves M3. Certificates and revocation lists are signed with
        `sign(scope="installation_root", …)`."""
        ...

    async def sign_runner_certificate(self, csr: bytes, runner_id: str) -> bytes:
        """ADR 0017 point 2: a 7-day client certificate `oaf-runner/<runner_id>` from the runner
        CA."""
        ...


# Section 3, "Actions" (ruled 2026-11-01): checked with M01.authorize; operator routes use
# M01.require_operator instead and declare none. mintRunCredential (phase 3) is admitted by its
# run credential's scope, not by an action.
ACTIONS: tuple[ActionSpec, ...] = (
    # listSecrets, getSecret (metadata only)
    ActionSpec(name="secret.read", min_role="admin", reads_only=True),
    # createSecret
    ActionSpec(name="secret.create", min_role="admin"),
    # updateSecret, replaceSecretValue
    ActionSpec(name="secret.update", min_role="admin"),
    # deleteSecret
    ActionSpec(name="secret.delete", min_role="admin"),
    # rotateTenantKey
    ActionSpec(name="vault.rotate", min_role="admin"),
)


# ---------------------------------------------------------------- the internal listener (ADR 0020)
#
# Section 2's Protocols above are the in-process interface: they take a ``TenantContext`` and the
# contract's own types. The operations below are the same operations as the internal listener serves
# them (ADR 0020 point 2), and they differ in three ways the mechanism imposes:
#
# 1. **No ``ctx`` argument.** The callee derives the tenant from the forwarded credential
#    (ADR 0020 point 4), so no internal operation takes a tenant id as an input (rules 1, design
#    8.2). Every ``oaf-auth`` operation here is installation-scope and takes no credential at all.
# 2. **One request model and one response model per operation**, which is what
#    ``declared_operations`` resolves and what the server mounts and the client sends.
# 3. **Secret and byte values are carried as base64 text.** The contract's
#    ``seal_installation_value`` takes ``SecretBytes`` and ``open_installation_value`` returns it;
#    neither can cross this adapter. On a ``returns_secret`` operation the adapter reveals a secret
#    to its raw value before serialising (``internal.http._wire`` -> ``_reveal`` ->
#    ``to_jsonable_python``), so the model's own serializer never runs and raw bytes are encoded as
#    UTF-8. A sealed blob and a TOTP seed are **arbitrary** bytes, so nothing guarantees they are
#    valid UTF-8: a value that is not raises ``UnicodeDecodeError`` on the wire, and one that
#    happens to be valid crosses unharmed. That is the worse failure — it depends on the key, so it
#    passes in a test and raises in production. So the sealed blob is ``Base64Bytes`` and the seed
#    is a ``SecretStr`` holding base64 (``oaf-kernel#63`` tracks the adapter gap;
#    ``tests/internal/test_module_contracts.py`` holds the negative control for the raw form, so
#    this annotation is not "simplified" back later). The in-process Protocols keep ``SecretBytes``.
#
# **The purpose is narrowed here, not left to the callee.** ``oaf-auth`` is the only caller and may
# seal and open ``totp_seed`` only (R23), which a ``Literal`` states exactly — so a call naming any
# other purpose is refused by the adapter's own validation (422) rather than by remembering to check
# it in the callee. ``email_link`` stays on the in-process ``InstallationSecrets`` Protocol above,
# which is how M13 seals a queued email link. Widening this ``Literal`` later is additive.
#
# One restriction the declaration genuinely cannot carry, which the callee enforces (oaf-api#120):
# ``read_installation_secret`` answers ``auth`` only for a secret whose stored purpose is
# ``sign_in_provider``, and that purpose is a property of the stored secret, not an argument.


class SignupTenantKey(BaseModel):
    lifecycle_id: str


class SignupTenantKeyOutcome(BaseModel):
    # T16: a retry of a single-use row answers already_created
    outcome: Literal["created", "already_created"]


class ReadInstallationSecret(BaseModel):
    secret_id: str


class SealInstallationValue(BaseModel):
    # oaf-auth is the only caller and may seal totp_seed only (R23): stated, not left to the callee
    purpose: Literal["totp_seed"]
    context: str  # the user id, for a TOTP seed
    value: SecretStr  # base64 of the raw value; see the note above


class SealedInstallationValue(BaseModel):
    sealed: Base64Bytes  # the blob names its key version; base64 on the wire, bytes in Python


class OpenInstallationValue(BaseModel):
    purpose: Literal["totp_seed"]  # as above (R23)
    context: str
    sealed: Base64Bytes


class OpenedInstallationValue(BaseModel):
    value: SecretStr  # base64 of the opened value; see the note above


# The largest version, count and scan version the wire carries: Postgres ``integer``. Far above any
# real installation-key version or number of sealed values one owner holds.
MAX_SEALED_WIRE_NUMBER = 2**31 - 1


def _strict_whole(value: object) -> object:
    """A version or count on the wire is a JSON integer: never a bool, a float or a string, any of
    which ``int`` would otherwise coerce."""
    if type(value) is not int:
        raise ValueError("a JSON integer")
    return value


def _within(value: int, low: int) -> int:
    if not low <= value <= MAX_SEALED_WIRE_NUMBER:
        raise ValueError(f"from {low} to {MAX_SEALED_WIRE_NUMBER}")
    return value


class SealedValueCount(BaseModel):
    """How many sealed values the owner still holds under one installation-key version."""

    version: int  # 1 .. MAX_SEALED_WIRE_NUMBER
    count: int  # 0 .. MAX_SEALED_WIRE_NUMBER

    _strict = field_validator("version", "count", mode="before")(_strict_whole)

    @field_validator("version")
    @classmethod
    def _version_in_range(cls, value: int) -> int:
        return _within(value, 1)

    @field_validator("count")
    @classmethod
    def _count_in_range(cls, value: int) -> int:
        return _within(value, 0)


class ReportSealedValues(BaseModel):
    """``report_sealed_values`` as ``oaf-auth`` sends it (oaf-kernel#142). **No ``owner``**: the
    listener answers only ``auth``, and ``auth`` reports for M1 only, so the callee fixes the owner
    to ``m01`` and nothing on the wire can name ``m13``.

    **The counts are a list of entries, not a JSON object.** An object's keys are text and would be
    coerced to ``int``, so ``{"1": 5, "01": 0}`` -- or a key repeated, which the JSON parser keeps
    the last of -- would collapse to one version with a count of 0: a false zero that could let a
    version still holding sealed values be destroyed. As a list, every entry is read, and a
    version named twice is refused. A version left out still means 0. The callee checks again,
    and also refuses a version that does not exist; ``as_counts`` gives the in-process
    ``{key_version: count}``."""

    counts: list[SealedValueCount]
    # what installation_scan_version answered before the scan began (oaf-api#359)
    scanned_version: int  # 1 .. MAX_SEALED_WIRE_NUMBER

    _strict = field_validator("scanned_version", mode="before")(_strict_whole)

    @field_validator("scanned_version")
    @classmethod
    def _scan_in_range(cls, value: int) -> int:
        return _within(value, 1)

    @field_validator("counts")
    @classmethod
    def _each_version_once(cls, value: list[SealedValueCount]) -> list[SealedValueCount]:
        versions = [entry.version for entry in value]
        if len(set(versions)) != len(versions):
            raise ValueError("a version is named at most once")
        return value

    def as_counts(self) -> dict[int, int]:
        """The in-process ``counts`` argument: ``{key_version: count}``."""
        return {entry.version: entry.count for entry in self.counts}


class SealedValuesReported(BaseModel):
    pass


class InstallationScanVersionQuery(BaseModel):
    pass


class InstallationScanVersion(BaseModel):
    version: int  # a version number, never a key


class BrokerProviderCredential(BaseModel):
    """``credential_for_broker_provider``'s arguments without ``ctx`` (the thin slice,
    OpenAgenticFramework#246): ``run_id`` must be the forwarded run credential's own run."""

    run_id: str
    provider_id: str


class BrokerCredential(BaseModel):
    """``credential_for_broker``'s arguments without ``ctx`` (slice 2, S10-3; oaf-api#308): the
    forwarded run credential names the run, so the request names only what the secret is for.

    Exactly one of: ``connection_id``, a connection route's connection (route kind
    ``connection``); or ``mcp_server_id`` (oaf-kernel#192), a pinned MCP server's route (route
    kind ``mcp``), whose connection M03 finds itself -- the broker never names it."""

    connection_id: str | None = Field(default=None, min_length=1)
    mcp_server_id: str | None = Field(default=None, pattern=r"^mcps_[0-9a-f]{32}$")

    @model_validator(mode="after")
    def _one_target(self) -> "BrokerCredential":
        if (self.connection_id is None) == (self.mcp_server_id is None):
            raise ValueError("a broker credential names a connection or an MCP server")
        return self


class InjectionForRun(BaseModel):
    """``injection_for_run``'s arguments without ``ctx`` (way 3; oaf-runner#4): the forwarded run
    credential names the run, so the request names the connection and where the box runs.
    ``on_remote_runner`` is required and strict, so a missing or non-boolean flag is refused
    rather than read as ``False`` (ADR 0017: never into a box on a remote runner)."""

    connection_id: str
    on_remote_runner: bool = Field(strict=True)


class RevokeMintedForRun(BaseModel):
    """``revoke_minted_for_run``'s arguments without ``ctx`` (oaf-runner#4): ``run_id`` must be
    the forwarded run credential's own run."""

    run_id: str


class MintedRevoked(BaseModel):
    """``revoke_minted_for_run`` returns ``None``; a response model is what the adapter needs."""


# The runner's mint and revoke over the listener (oaf-kernel#185). ``start_box`` mints, under the
# claim's run credential, the connections a box must hold (6.3 way 2), and revokes exactly what a
# failed start minted (oaf-kernel#168). Both reach the caller's own run only: the run is the
# forwarded credential's, never a request field.

#: A minted record's id: ``mnt_`` and the 32 hex characters of a uuid7 (``oaf_kernel.ids``).
MINTED_ID_PATTERN = r"^mnt_[0-9a-f]{32}$"
#: One ``revoke_minted`` names at most this many records: a box mints one per connection it holds.
MAX_REVOKED_MINTED_IDS = 64


class MintForRun(BaseModel):
    """``mint_for_run``'s arguments without ``ctx`` (oaf-kernel#185): the forwarded run credential
    names the run, so the request names only the connection. No scope field: C88's scoped mint
    is phase 6 (*Phase 6 amendments* item 1)."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    connection_id: str = Field(min_length=1, max_length=64)


class UseSecret(BaseModel):
    """``use_secret``'s arguments without ``ctx`` over the listener (oaf-kernel#224): a connector
    watcher's poll reads the secret of the connection its watcher names. The forwarded ``job``
    credential's watcher binding is the authority, never the request; ``reason`` is the audit
    label, and ``watcher_poll`` is the only one this door has."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    secret_id: str = Field(min_length=1, max_length=64)
    reason: Literal["watcher_poll"] = "watcher_poll"


class RunMintedCredential(MintedCredential):
    """``MintedCredential`` as the listener answers it: ``id`` is required, so the runner can
    revoke exactly what it minted (``revoke_minted``). A token with no record could never be
    revoked by the start that minted it, so the client refuses an answer without one."""

    id: str = Field(pattern=MINTED_ID_PATTERN)


class RevokeMinted(BaseModel):
    """``revoke_minted``'s arguments without ``ctx`` (oaf-kernel#168, #185): the minted records to
    revoke, every one of the forwarded run credential's own run. One of another run or tenant is
    ``auth.forbidden`` and nothing is revoked."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    minted_ids: list[str] = Field(min_length=1, max_length=MAX_REVOKED_MINTED_IDS)

    @field_validator("minted_ids")
    @classmethod
    def _ids(cls, value: list[str]) -> list[str]:
        if any(not isinstance(v, str) or not _MINTED_ID.fullmatch(v) for v in value):
            raise ValueError("a minted id is mnt_ and 32 lowercase hex characters")
        if len(set(value)) != len(value):
            raise ValueError("a minted id is named at most once")
        return value


_MINTED_ID = re.compile(MINTED_ID_PATTERN)


# M11's signing secrets over the listener (oaf-api#429). A webhook body is at most 1 MiB (contract
# M11 section 8); the signed message may carry a short prefix (a timestamp, as several senders sign
# ``<timestamp>.<body>``), so it gets 4 KiB on top. The request carries it as base64, which is 4/3
# of that, plus the JSON around it: 2 MiB covers both with room.
WEBHOOK_MESSAGE_MAX_BYTES = 1024 * 1024 + 4096
VERIFY_WEBHOOK_MAX_BODY_BYTES = 2 * 1024 * 1024


def _canonical_endpoint(value: object) -> str:
    """M11's endpoint ids are UUIDs: anything else is refused, and the text kept is the canonical
    form, so the ``bound_ref`` stored at create and the id ``verify`` matches it against agree.
    The nil UUID is refused too: no endpoint row has it, so a secret bound to it could never be
    verified, and no sentinel can be mistaken for a real binding."""
    if not isinstance(value, str):
        raise ValueError("a UUID string")
    parsed = uuid.UUID(value)
    if parsed.int == 0:
        raise ValueError("the nil UUID names no endpoint")
    return str(parsed)


class CreateWebhookSecret(BaseModel):
    """``create_webhook_secret``'s arguments without ``ctx``. The purpose is not a field: this
    operation stores ``webhook_signing`` and nothing else. ``value`` must hold exactly one field
    (the HMAC key); any other shape is ``vault.invalid_secret_value``, since it could never
    verify. ``endpoint_id`` is a UUID, as M11's
    endpoint rows are, so the ``bound_ref`` stored is its canonical text and ``verify`` matches
    it exactly. ``value`` crosses unmasked (``returns_secret=True`` on the operation)."""

    endpoint_id: str
    name: str
    value: SecretValue
    description: str | None = None

    _endpoint = field_validator("endpoint_id", mode="before")(_canonical_endpoint)


class ReplaceWebhookSecret(BaseModel):
    """The handle and the endpoint it must be bound to: a request about one endpoint cannot
    change another endpoint's secret in the same tenant."""

    endpoint_id: str
    secret_id: str
    value: SecretValue

    _endpoint = field_validator("endpoint_id", mode="before")(_canonical_endpoint)


class DeleteWebhookSecret(BaseModel):
    endpoint_id: str  # as on ``ReplaceWebhookSecret``
    secret_id: str

    _endpoint = field_validator("endpoint_id", mode="before")(_canonical_endpoint)


class WebhookSecretDeleted(BaseModel):
    """``delete_webhook_secret`` returns ``None``; a response model is what the adapter needs."""


class VerifyWebhookSignature(BaseModel):
    """``verify_webhook_signature``'s arguments: the endpoint's tenant, the handle and the endpoint
    id as ``oaf.resolve_webhook_endpoint`` returned them, and the signed bytes and the raw MAC as
    base64 (arbitrary bytes, see note 3 above).

    **Only the message is bounded here.** The tenant, the handle, the endpoint id and the
    signature are not validated beyond their types: a malformed one, an empty signature or one of
    any length answers ``valid: false`` through the same path as a wrong signature, never a 422,
    so the shape of the answer says nothing either (oaf-api#429 review). The operation's body cap
    still bounds them all."""

    # Optional (oaf-api#429): ten_…, the endpoint row's tenant when the caller has it; a handle
    # of any other tenant then answers false. oaf-triggers has none before the check (A79 never
    # answers a tenant), and the handle bound to the endpoint is the check.
    tenant_id: str | None = None
    secret_id: str
    endpoint_id: str
    algorithm: Literal["hmac-sha256"]
    message: Base64Bytes
    signature: Base64Bytes

    @field_validator("message")
    @classmethod
    def _message_bounded(cls, value: bytes) -> bytes:
        if len(value) > WEBHOOK_MESSAGE_MAX_BYTES:
            raise ValueError(f"at most {WEBHOOK_MESSAGE_MAX_BYTES} bytes")
        return value


class WebhookSignatureVerdict(BaseModel):
    valid: bool  # a yes or no: never the secret, never the expected MAC


@contract(module="m03", major=1)
class VaultInternalV1(Protocol):
    """M3's internal listener, ``/internal/m03/v1/…`` (ADR 0020; rulings R4, R23, T11-T13).

    M3's code runs only in ``oaf-api`` (R23) and ``oaf-auth`` holds no database grant on any M3
    function (T11), so these six operations are the whole of ``oaf-auth``'s access to the vault:
    a signed-up tenant's first key, the sign-in provider secret, the sealed TOTP seed, and M1's
    report of the seeds it still holds per installation-key version (OQ 7, oaf-kernel#142).

    Those six are installation-scope and declare **no** credential kind, so the adapter refuses a
    call that forwards one (ADR 0020 point 4) and runs it on a ``no_tenant_transaction``. The
    authority is the service identity and, for the sign-up key, the lifecycle row.

    ``credential_for_broker_provider`` is the broker's (``oaf-runner``) and runs under the run's
    own credential, which the broker forwards from the grant ``M01.resolve_broker_token`` gave it
    (ruling R2). ``credential_for_broker`` (slice 2, S10-3) is the same for a connection bound to
    the run, and ``injection_for_run`` (way 3, oaf-runner#4) the same for a connection marked
    "enters the box". ``revoke_minted_for_run`` is M9's (``oaf-orchestrator``), at run end, under
    the run's own credential. ``mint_for_run`` and ``revoke_minted`` (oaf-kernel#185) are M10's
    ``start_box`` minting the connections a box must hold, and revoking exactly what a failed
    start minted, under the claim's run credential.

    ``oaf-triggers`` (service ``triggers``) has four (oaf-api#429, ruling R24): create, replace and
    delete one of its webhook signing secrets under the caller's forwarded ``session`` or
    ``api_key`` credential (``WebhookSecrets``), and ``verify_webhook_signature`` with no
    credential, before any job exists (``WebhookSigning``).

    ``use_secret`` (oaf-kernel#224) is ``oaf-triggers``' connector watcher poll under a ``job``
    credential bound to that watcher: the secret of the connection the watcher names, and no other.

    ``callers`` holds the **bare** service identity of ADR 0020 point 3 (ruled 2026-10-31) — the
    compose service name, which is what ``oaf.service_identities.service`` stores. Contract prose
    saying ``oaf-auth`` means service ``auth``.
    """

    @operation(
        callers=frozenset({"auth"}),
        kinds=None,
        mutating=True,
        errors=(
            "vault.lifecycle_row_invalid",
            "vault.tenant_deleted",
            "vault.rotation_in_progress",
            "vault.unavailable",
        ),
        max_body_bytes=DEFAULT_MAX_BODY_BYTES,
        returns_secret=False,
    )
    async def create_tenant_key_for_signup(
        self, request: SignupTenantKey
    ) -> SignupTenantKeyOutcome:
        """Rulings R23, T11, T12, T13: a signed-up tenant's first key, keyed on its ``create``
        lifecycle row, which is the authority. Single use per row; ``already_created`` when the
        durable key worker in ``oaf-api`` got there first (T16). The internal listener refuses this
        operation to every service identity but ``auth``."""
        ...

    @operation(
        callers=frozenset({"auth"}),
        kinds=None,
        mutating=False,
        errors=("vault.secret_not_found", "vault.service_not_allowed", "vault.unavailable"),
        max_body_bytes=DEFAULT_MAX_BODY_BYTES,
        returns_secret=True,
    )
    async def read_installation_secret(self, request: ReadInstallationSecret) -> SecretValue:
        """Rulings R4, R23: ``oaf-auth`` reads an installation secret of purpose
        ``sign_in_provider`` only; the callee refuses any other purpose. Returns the value, so it
        is never deduplicated, is sent unmasked, and neither request nor response is ever logged
        (ADR 0020 amendment 7)."""
        ...

    @operation(
        callers=frozenset({"auth"}),
        kinds=None,
        mutating=False,
        errors=("vault.sealed_value_invalid", "vault.service_not_allowed", "vault.unavailable"),
        max_body_bytes=DEFAULT_MAX_BODY_BYTES,
        returns_secret=True,
    )
    async def seal_installation_value(
        self, request: SealInstallationValue
    ) -> SealedInstallationValue:
        """Seal a small value under the current installation key (AES-GCM, AAD
        ``oaf/installation-value/v1 \\0 purpose \\0 context \\0 version``); the blob names its key
        version. For M1's TOTP seeds, context the user id. ``purpose`` is ``Literal["totp_seed"]``
        here rather than the contract's two purposes, because ``oaf-auth`` is the only caller and
        may use that one only (R23); ``email_link`` is M13's, in process.

        ``returns_secret=True`` although the **response** is ciphertext: the flag is what makes the
        adapter send a ``SecretStr`` unmasked, and this operation carries the seed in its
        **request**. Without it the callee would seal a literal ``**********``. It is not mutating,
        so the flag costs no deduplication here."""
        ...

    @operation(
        callers=frozenset({"auth"}),
        kinds=None,
        mutating=False,
        errors=("vault.sealed_value_invalid", "vault.service_not_allowed", "vault.unavailable"),
        max_body_bytes=DEFAULT_MAX_BODY_BYTES,
        returns_secret=True,
    )
    async def open_installation_value(
        self, request: OpenInstallationValue
    ) -> OpenedInstallationValue:
        """Open a sealed value; a blob moved to another purpose or context does not open.
        ``purpose`` is narrowed to ``totp_seed`` as on ``seal_installation_value`` (R23)."""
        ...

    @operation(
        callers=frozenset({"auth"}),
        kinds=None,
        mutating=False,
        errors=("vault.unavailable",),
        max_body_bytes=DEFAULT_MAX_BODY_BYTES,
        returns_secret=False,
    )
    async def installation_scan_version(
        self, request: InstallationScanVersionQuery
    ) -> InstallationScanVersion:
        """OQ 7 (oaf-kernel#142): the active installation-key version, which M1's report job in
        ``oaf-auth`` reads **before** it counts the TOTP seeds it holds per version, and then
        passes to ``report_sealed_values`` as ``scanned_version``. A number, never a key."""
        ...

    @operation(
        callers=frozenset({"auth"}),
        kinds=None,
        mutating=True,
        errors=("request.validation", "vault.unavailable"),
        max_body_bytes=DEFAULT_MAX_BODY_BYTES,
        returns_secret=False,
    )
    async def report_sealed_values(self, request: ReportSealedValues) -> SealedValuesReported:
        """OQ 7 (oaf-kernel#142): M1's report of the TOTP seeds it still holds per installation-key
        version, as ``InstallationSecrets.report_sealed_values("m01", counts,
        scanned_version=...)``. The owner is **always** ``m01``: it is not an argument, so
        ``oaf-auth`` cannot report for M13. It covers only the retired versions below
        ``scanned_version``; ``request.validation`` for a version that does not exist or a scan
        version above the active one. Returns nothing and reads no key."""
        ...

    @operation(
        callers=frozenset({"runner"}),
        kinds=frozenset({"run"}),  # its own run only (R22)
        mutating=False,
        errors=(
            "vault.provider_not_bound_to_run",
            "auth.forbidden",
            "vault.secret_not_found",
            "vault.unavailable",
        ),
        max_body_bytes=DEFAULT_MAX_BODY_BYTES,
        returns_secret=True,
    )
    async def credential_for_broker_provider(
        self, request: BrokerProviderCredential
    ) -> SecretValue:
        """Ruling R22: the provider's key for the broker, refused with
        ``vault.provider_not_bound_to_run`` for a provider outside the run's scope. Returns the
        value, so it is never deduplicated, is sent unmasked, and neither request nor response is
        ever logged (ADR 0020 amendment 7)."""
        ...

    @operation(
        callers=frozenset({"runner"}),
        kinds=frozenset({"run"}),
        mutating=False,
        errors=(
            "vault.not_bound_to_run",
            "auth.forbidden",
            "vault.secret_not_found",
            "vault.unavailable",
            # OpenAgenticFramework#671: M05's refusal, passed through unchanged.
            "connection.not_assigned",
        ),
        max_body_bytes=DEFAULT_MAX_BODY_BYTES,
        returns_secret=True,
    )
    async def credential_for_broker(self, request: BrokerCredential) -> SecretValue:
        """Way 1 (6.3), for slice 2's connection routes (S10-3): the connection's secret for the
        broker, refused with ``vault.not_bound_to_run`` for a connection outside the run's
        ``RunScope.bound_connection_ids``; audited per run with reason ``broker``. With
        ``mcp_server_id`` (oaf-kernel#192, route kind ``mcp``) it is
        ``RunCredentials.credential_for_broker_mcp``: the pinned server's connection's secret,
        refused with the same ``vault.not_bound_to_run``. Returns the value, so it is never
        deduplicated, is sent unmasked, and neither request nor response is ever logged (ADR 0020
        amendment 7)."""
        ...

    @operation(
        callers=frozenset({"runner"}),
        kinds=frozenset({"run"}),
        mutating=False,
        errors=(
            "vault.not_injectable",
            "vault.no_injection_on_remote_runner",
            "vault.not_bound_to_run",
            "vault.secret_not_found",
            "vault.unavailable",
        ),
        max_body_bytes=DEFAULT_MAX_BODY_BYTES,
        returns_secret=True,
    )
    async def injection_for_run(self, request: InjectionForRun) -> SecretValue:
        """Way 3 (6.3; ADR 0017): the connection's secret for M10 to write to the box's tmpfs,
        only for a connection marked "enters the box" (``vault.not_injectable`` otherwise) and
        never for a remote runner (``vault.no_injection_on_remote_runner``, before anything is
        read); a connection outside the run's ``RunScope.bound_connection_ids`` is
        ``vault.not_bound_to_run``. Audited per run with reason ``injection``. Returns the value,
        so it is never deduplicated, is sent unmasked, and neither request nor response is ever
        logged (ADR 0020 amendment 7)."""
        ...

    @operation(
        callers=frozenset({"orchestrator"}),
        kinds=frozenset({"run"}),
        mutating=True,
        errors=("auth.forbidden",),
        max_body_bytes=DEFAULT_MAX_BODY_BYTES,
        returns_secret=False,
    )
    async def revoke_minted_for_run(self, request: RevokeMintedForRun) -> MintedRevoked:
        """At run end (M9, after ``M10.stop_box``): revoke every token minted for the run where
        the service allows it; ``auth.forbidden`` for a ``run_id`` other than the forwarded run
        credential's own. Idempotent: a second call revokes nothing more."""
        ...

    @operation(
        callers=frozenset({"runner"}),
        kinds=frozenset({"run"}),  # its own run only
        # Returns a secret, so it is never deduplicated and a key would buy nothing
        # (``proxy_fetch``'s reason). A repeat mints a second token: at most an hour long, and
        # revoked with the run at run end.
        mutating=False,
        errors=(
            "vault.not_bound_to_run",
            "vault.mint_not_supported",
            "vault.connection_needs_attention",
            "vault.secret_not_found",
            "vault.unavailable",
        ),
        max_body_bytes=DEFAULT_MAX_BODY_BYTES,
        returns_secret=True,
    )
    async def mint_for_run(self, request: MintForRun) -> RunMintedCredential:
        """Way 2 (6.3), for M10's ``start_box`` (oaf-kernel#185): a short-lived token (at most an
        hour) for a connection bound to the caller's own run, with the ``mnt_`` id of its record.
        ``vault.not_bound_to_run`` for a connection outside the run's
        ``RunScope.bound_connection_ids`` (another run's, another tenant's, or none);
        ``vault.mint_not_supported`` for a connection M3 cannot mint for, which in phase 3 is
        every OAuth connection (oaf-api#40); ``vault.connection_needs_attention`` when the source
        refused, with the ``vault.secret.mint_failed`` event. Audited per run with reason
        ``mint``. Returns the value, so it is never deduplicated, is sent unmasked, and neither
        request nor response is ever logged (ADR 0020 amendment 7)."""
        ...

    @operation(
        callers=frozenset({"runner"}),
        kinds=frozenset({"run"}),
        mutating=True,
        errors=("auth.forbidden",),
        max_body_bytes=DEFAULT_MAX_BODY_BYTES,
        returns_secret=False,
    )
    async def revoke_minted(self, request: RevokeMinted) -> MintedRevoked:
        """oaf-kernel#168 over the listener (oaf-kernel#185): revoke exactly these minted records
        of the caller's own run, as M10's ``start_box`` does for the tokens one failed start
        minted, while the run's live box keeps its own. A record of another run or tenant, or one
        that does not exist, is ``auth.forbidden`` and nothing is revoked; one already revoked
        stays so."""
        ...

    @operation(
        callers=frozenset({"triggers"}),
        kinds=frozenset({"session", "api_key"}),
        mutating=True,
        errors=(
            "vault.secret_name_taken",
            "vault.invalid_secret_value",
            "vault.tenant_key_pending",
            "vault.unavailable",
            "request.validation",
        ),
        max_body_bytes=DEFAULT_MAX_BODY_BYTES,
        # The **request** carries the value: without the flag the adapter would store a mask.
        # Never deduplicated as a result; a retried create meets ``vault.secret_name_taken``.
        returns_secret=True,
    )
    async def create_webhook_secret(self, request: CreateWebhookSecret) -> SecretMeta:
        """``WebhookSecrets.create_webhook_secret`` (oaf-api#429, R24), under the caller's
        forwarded ``session`` or ``api_key`` credential, whose tenant the secret is stored in.
        Returns metadata only; the value is never returned or logged."""
        ...

    @operation(
        callers=frozenset({"triggers"}),
        kinds=frozenset({"session", "api_key"}),
        mutating=True,
        errors=(
            "vault.secret_not_found",
            "vault.invalid_secret_value",
            "vault.tenant_key_pending",
            "vault.unavailable",
        ),
        max_body_bytes=DEFAULT_MAX_BODY_BYTES,
        returns_secret=True,  # as create: the request carries the value
    )
    async def replace_webhook_secret(self, request: ReplaceWebhookSecret) -> SecretMeta:
        """``WebhookSecrets.replace_webhook_secret``: a new value for one ``webhook_signing``
        secret of the credential's tenant bound to ``endpoint_id``; any other handle, another
        endpoint's included, is ``vault.secret_not_found``."""
        ...

    @operation(
        callers=frozenset({"triggers"}),
        kinds=frozenset({"session", "api_key"}),
        mutating=True,
        errors=("vault.secret_not_found", "vault.unavailable"),
        max_body_bytes=DEFAULT_MAX_BODY_BYTES,
        returns_secret=False,
    )
    async def delete_webhook_secret(self, request: DeleteWebhookSecret) -> WebhookSecretDeleted:
        """``WebhookSecrets.delete_webhook_secret``: from this call on the handle verifies
        nothing. Any handle but one ``webhook_signing`` secret of the credential's tenant bound to
        ``endpoint_id`` is ``vault.secret_not_found``."""
        ...

    @operation(
        callers=frozenset({"triggers"}),
        kinds=None,  # before any job or credential exists (M11 I12, R24)
        mutating=False,
        # No ``vault.secret_not_found``: with no credential, a different answer for an unknown
        # handle would tell an unauthenticated sender which handles exist (oaf-api#429 review).
        errors=("vault.unavailable",),
        max_body_bytes=VERIFY_WEBHOOK_MAX_BODY_BYTES,
        returns_secret=False,
    )
    async def verify_webhook_signature(
        self, request: VerifyWebhookSignature
    ) -> WebhookSignatureVerdict:
        """``WebhookSigning.verify_webhook_signature`` (R24): no credential; the secret's own
        ``purpose`` and ``bound_ref`` are the authority. ``valid`` is true only when the handle
        names a ``webhook_signing`` secret (of ``tenant_id``, when given) bound to that endpoint
        and the MAC
        matches, compared in
        constant time. **Every other case answers ``valid: false`` alike**: an unknown, deleted,
        other-tenant or other-endpoint handle and a wrong signature, so the answer is no oracle
        for which handles exist, and a missing secret still costs a MAC and a comparison. Each
        check that found its secret is recorded in M3's access log with service ``oaf-triggers``
        and reason ``webhook_signature``."""
        ...

    @operation(
        callers=frozenset({"triggers"}),
        kinds=frozenset({"job"}),  # a watcher poll's own credential (R6), bound to its watcher
        mutating=False,
        errors=("auth.forbidden", "vault.secret_not_found", "vault.unavailable"),
        max_body_bytes=DEFAULT_MAX_BODY_BYTES,
        returns_secret=True,
    )
    async def use_secret(self, request: UseSecret) -> SecretValue:
        """``SecretUse.use_secret`` for module M11 over the listener (oaf-kernel#224; 6.3, rulings
        R4 and R6): a connector watcher's poll reads the secret it injects into its source.

        **The binding is the authority.** A poll runs under a ``job`` credential that
        ``oaf-triggers`` mints for that poll, bound (``oaf.mint_bound_job_credential``) to the
        watcher trigger, with the ``connection_id`` its ``WatcherSpec`` names written into the
        bound scope from M11's own row. M3 reads the binding from the credential in scope
        (``oaf.current_job_binding()``), never from the request, asks M5 for that connection's
        secret handle now, and admits exactly that ``secret_id``. Any other secret -- of another
        connection, of another watcher's connection, of another tenant, or one that does not exist
        -- and a ``job`` bound to anything but a watcher poll (a firing, an OAuth flow, the refresh
        job, or nothing) are ``auth.forbidden``, checked before the secret is looked up, so the
        refusal is no oracle for which secrets exist. ``vault.secret_not_found`` only when the
        bound connection's own secret is gone.

        Audited as ``use_secret`` with module ``M11`` and reason ``watcher_poll``. Returns the
        value, so it is never deduplicated, is sent unmasked, and neither request nor response is
        ever logged (ADR 0020 amendment 7)."""
        ...
