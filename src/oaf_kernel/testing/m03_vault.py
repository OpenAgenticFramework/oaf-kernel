# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""M03 Vault contract suite: the contract's section 7 tests, run against every implementation.

``M03VaultSuite`` holds the phase 1 names. The driver ``M03VaultHarness`` is what each
implementation supplies: the vault's own clients (``vault``, ``for_module``, ``as_service``) and the
steps the tests need around them (M2's lifecycle rows and tenant state, the sign-up key job, and a
few direct reads and writes of M3's own rows, which a real harness does in its database).
``M03VaultRealHarness`` adds the steps only a real implementation has (roles, grants, the key file,
the log scan); those tests are ``REAL_ONLY`` and are skipped against the fake.

Fixed choices this suite pins, where the contract leaves the shape to the implementation:

* a refused ``destroy_retired_master_key`` carries ``details["failing"]``, the sorted names from
  ``DESTROY_CONDITION_PARTS`` that do not hold (ADR 0016 point 3a, self-hosted);
* a credential kind an operation does not admit is ``auth.credential_kind_not_accepted``;
* a stored row that will not decrypt is ``platform.internal`` (500) with ``details`` exactly
  ``{"row_id": <id>}`` (section 5 names the row id as the only detail);
* a refused ``destroy_retired_installation_key`` carries ``details["pending"]``, owner -> count
  still on that version (``None`` while the owner has not reported since the rotation), only for the
  owners still pending;
* a ``create_tenant_key`` job is ``queued``, ``leased`` or ``cancelled`` (a finished job is
  deleted), and a lapsed lease is retaken within an hour;
* the grace G is at most one day and the retention R more than one day (the phase 1 values are
  G = 1 hour, R = 35 days, P = 365 days).
"""

import asyncio
import hashlib
import hmac
import logging
from collections.abc import Awaitable, Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any, Literal, Protocol, cast

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from pydantic import BaseModel, SecretBytes, SecretStr

from oaf_kernel.audit import AuditEntry
from oaf_kernel.context import CredentialKind, TenantContext
from oaf_kernel.contracts.m03_vault import (
    FileKeyHandle,
    FileKeys,
    InstallationSecrets,
    MasterKeys,
    MintForRun,
    ModuleVault,
    RevokeMinted,
    RunCredentials,
    Secrets,
    SecretValue,
    TenantKeys,
    UseSecret,
    VaultInternalV1,
    WebhookSecrets,
    WebhookSigning,
)
from oaf_kernel.db import bind_credential
from oaf_kernel.errors import ApiError
from oaf_kernel.events import Event
from oaf_kernel.ids import new_id
from oaf_kernel.pagination import PageParams
from oaf_kernel.testing.harness import (
    REAL_ONLY,
    ContractHarness,
    ContractSuite,
    defer,
    register_suite,
)

__all__ = [
    "ALLOWED_MODULES",
    "DESTROY_CONDITION_PARTS",
    "M03VaultHarness",
    "M03VaultRealHarness",
    "M03VaultSuite",
    "M03RunnerMintHarness",
    "M03RunnerMintSuite",
    "RUNNER_MINT_SECTION_7",
    "SecretRead",
    "ServiceClient",
    "SignUp",
    "Vault",
]

PROVIDER_ID = "prv_0190c0de000070008000000000000001"
ALLOWED_MODULES = frozenset({"M4", "M5", "M11", "M12", "M13"})
ALL_MODULES = frozenset(f"M{n}" for n in range(1, 19))
DESTROY_CONDITION_PARTS = (
    "zero_rows",
    "retention_elapsed",
    "new_backup_confirmed",
    "grace_elapsed",
)
ALL_KINDS: tuple[CredentialKind, ...] = (
    "session",
    "api_key",
    "run",
    "delegation",
    "job",
    "approval_link",
    "file_link",
)


class Vault(
    Secrets, TenantKeys, InstallationSecrets, MasterKeys, RunCredentials, FileKeys, Protocol
):
    """The vault as ``oaf-api`` holds it in-process (no module identity bound)."""


class RootSigning(Protocol):
    """``Signing``'s phase 3 half (P3S-1): the installation root key, and ``sign`` for scope
    ``installation_root``. Publisher keys join in phase 5, the runner CA in phase 6."""

    async def installation_root_public_key(self) -> tuple[str, bytes]: ...

    async def sign(
        self,
        ctx: TenantContext,
        scope: Literal["publisher", "installation_root"],
        key_id: str,
        digest: bytes,
    ) -> bytes: ...


class ServiceClient(TenantKeys, InstallationSecrets, WebhookSigning, WebhookSecrets, Protocol):
    """The vault as another process reaches it over an internal call (``as_service``)."""


class SecretRead(BaseModel):
    """One entry of ``secret_access_log`` (the fake's ``reads``)."""

    tenant: str | None
    secret: str
    service: str
    run: str | None
    reason: str


@dataclass(frozen=True)
class SignUp:
    """A sign-up that committed: the tenant, its owner, and its ``create`` lifecycle row."""

    tenant_id: str
    lifecycle_id: str


class M03VaultHarness(ContractHarness, Protocol):
    vault: Vault

    def for_module(self, module: str) -> ModuleVault: ...

    def as_service(self, service: str) -> ServiceClient: ...

    async def operator(self) -> TenantContext:
        """The installation operator's session."""
        ...

    async def tenant_with_key(self) -> str:
        """A new live tenant whose first key exists (M2 created it through
        ``create_tenant_key_for``)."""
        ...

    async def sign_up(self) -> SignUp:
        """M1's sign-up committed: a live tenant, its ``create`` row by ``signup`` in key state
        ``pending_key``, and a ``create_tenant_key`` job; no fast-path call is made."""
        ...

    async def lifecycle_row(
        self,
        *,
        op: Literal["create", "delete"],
        target: str,
        by: str,
        current_transaction: bool = True,
    ) -> str:
        """An ``oaf.lifecycle_ops`` row as M2 writes it, with ``key_state`` ``pending_key`` when
        ``by`` is ``signup``; ``target`` is a tenant id, or ``""`` for a new live tenant."""
        ...

    async def lifecycle_key_state(self, lifecycle_id: str) -> str | None: ...

    async def lifecycle_target(self, lifecycle_id: str) -> str:
        """The tenant a lifecycle row names."""
        ...

    async def active_master_key(self) -> str:
        """``vault_state.active_key_id``."""
        ...

    async def forget_master_keys(self) -> None:
        """The ``master_keys`` rows (and key files) are gone while every secret row stays, as after
        a partial restore."""
        ...

    async def delete_tenant(self, tenant: str) -> None:
        """M2's self-deletion within the grace: the tenant's state becomes ``deleted``, its
        lifecycle rows stay. The vault is not called (keys go at the end of the grace)."""
        ...

    async def restore_tenant(self, tenant: str) -> None:
        """M2's ``restore_current_tenant``: the tenant is live again; a ``pending_key`` sign-up row
        gets a fresh ``create_tenant_key`` job (T16)."""
        ...

    async def run_key_worker(self) -> int:
        """M3's key worker, once: dequeue and process jobs until none is left; the count."""
        ...

    async def dequeue_key_job(self) -> tuple[str, str] | None:
        """``m03_vault.dequeue_tenant_key_job()``: (lifecycle id, tenant id read from the row)."""
        ...

    async def store_signup_key(
        self, lifecycle_id: str, *, wrapped_for: str, master_key_id: str | None = None
    ) -> str:
        """``m03_vault.create_signup_tenant_key`` with a fresh data key wrapped (tenant-key AAD) for
        tenant ``wrapped_for`` under ``master_key_id`` (default: the active key); returns
        ``created`` or ``already_created``, or raises the definer's refusal."""
        ...

    async def key_job_states(self, lifecycle_id: str) -> list[str]:
        """The states of the ``create_tenant_key`` jobs for that row (a done job is deleted)."""
        ...

    async def tenant_key_versions(self, tenant: str) -> list[int]: ...

    async def tenant_key_opens(self, tenant: str) -> bool:
        """Whether the tenant's current key version unwraps."""
        ...

    async def tenant_key_master_ids(self) -> dict[tuple[str, int], str]:
        """``(tenant, key_version) -> master_key_id`` for every tenant-key row."""
        ...

    async def installation_key_master_ids(self) -> dict[int, str]: ...

    async def installation_secret_versions(self) -> dict[str, int]: ...

    async def damage_tenant_key(self, tenant: str) -> None:
        """Make the tenant's current wrapped key unwrappable (a damaged row)."""
        ...

    async def ciphertext_of(self, tenant: str, secret_id: str) -> object:
        """The stored row's cipher columns, opaque."""
        ...

    async def put_ciphertext(self, tenant: str, secret_id: str, blob: object) -> None:
        """Overwrite a row's cipher columns, as a database write would."""
        ...

    async def craft_sealed_backup(self, key_id: str, passphrase: SecretStr) -> bytes:
        """A well-formed sealed backup naming ``key_id`` (any string) over random key bytes."""
        ...

    async def key_volume_files(self) -> list[str]:
        """Paths written under the master-key volume, relative to it."""
        ...

    # phase 2: what a run's credential may reach (M01's run scope, M05's connection, M04's
    # provider handle), set up the way those modules would.

    async def bind_to_run(
        self, run: TenantContext, connection_id: str, secret_id: str, *, enters_box: bool = False
    ) -> None:
        """M5's connection is in ``run``'s scope (``RunScope.bound_connection_ids``) and names
        that secret; ``enters_box`` is the tenant admin's "enters the box" mark."""
        ...

    # phase 3: minted tokens and the installation root (P3S-1).

    def root_signing(self) -> RootSigning: ...

    async def clock(self) -> datetime:
        """The vault's current time."""
        ...

    async def break_connection(self, connection_id: str) -> None:
        """The provider refuses to mint for this connection from now on (its grant was revoked), as
        an OAuth refresh failure looks to M3."""
        ...

    async def minted_tokens(self, run_id: str) -> list[tuple[int, datetime, datetime | None]]:
        """The run's ``minted_tokens`` rows: ``(key_version, expires_at, revoked_at)`` each."""
        ...

    async def pin_mcp_server(
        self, run: TenantContext, server_id: str, secret_id: str, *, host_allowed: bool = True
    ) -> None:
        """oaf-kernel#192: ``run``'s version pins a tool of the MCP server ``server_id`` (M6's
        frozen definition), and the server's connection names that secret (M5). With
        ``host_allowed`` false the connection's ``secret_hosts`` leaves out the server's host
        (R29)."""
        ...

    async def withdraw_mcp_server(self, server_id: str) -> None:
        """``deleteMcpServer`` on the server (M5)."""
        ...

    async def remove_mcp_host(self, server_id: str) -> None:
        """The server's connection's ``secret_hosts`` loses the server's host (M5, R29)."""
        ...

    async def pin_provider(self, run: TenantContext, provider_id: str, secret_id: str) -> None:
        """The provider is in ``run``'s ``RunScope.providers``, and M4's handle for it is that
        secret (``M04.get_provider_secret_handle``)."""
        ...

    async def provider_key(self, tenant: str, provider_id: str) -> str:
        """M4 stores a provider key for ``provider_id`` (``create_provider_key_secret``); its id."""
        ...

    async def file_link(
        self, tenant: str, method: Literal["GET", "PUT"]
    ) -> tuple[TenantContext, str]:
        """M18 makes a file in ``tenant`` (stored, with its file key, for ``GET``; ``pending`` and
        keyless for ``PUT``), issues a link of that method and redeems it: the link's ``file_link``
        credential and the file id."""
        ...

    def reads(self) -> Sequence[SecretRead]: ...

    def audit(self) -> Sequence[AuditEntry]: ...

    def events(self) -> Sequence[Event]: ...


class M03VaultRealHarness(M03VaultHarness, Protocol):
    """Steps only a real implementation has; the ``REAL_ONLY`` tests use them."""

    async def role_can_execute(self, role: str, function: str) -> bool: ...

    async def role_can_select(self, role: str, table: str) -> bool: ...

    async def m03_functions(self) -> list[str]:
        """Every function M3 owns or is the semantic owner of, by full signature."""
        ...

    async def role_summary(self, role: str) -> Mapping[str, Any]:
        """``attributes``, ``member_of``, ``members``, ``owns`` and ``privileges`` of a role."""
        ...

    async def plant_job(self, kind: str) -> str: ...

    async def job_row(self, job_id: str) -> Mapping[str, Any]:
        """The job's row as stored (state, lease, kind), to compare before and after."""
        ...

    async def minted_credential_count(self) -> int: ...

    async def kill_auth_after_signup_commit(self) -> SignUp:
        """A sign-up whose ``oaf-auth`` process dies after the commit, before its fast-path call."""
        ...

    async def remove_key_file_and_reboot(self) -> str:
        """Remove the active key file and restart the vault; the removed key id."""
        ...

    async def key_volume_mode(self, path: str) -> int: ...

    async def captured_logs(self) -> str: ...

    async def plant_kms_blob_from_other_key(self, tenant: str) -> None: ...

    async def lifecycle_row_committed_earlier(self, *, op: Literal["create"], target: str) -> str:
        """A ``create`` row written by a transaction that has already committed."""
        ...

    async def rows_as(self, ctx: TenantContext, statement: str) -> list[tuple[Any, ...]]:
        """Run ``statement`` as the application role scoped to ``ctx``'s credential; its rows.
        Raises ``DbRefused`` when the database refuses it."""
        ...


REAL_ONLY["M03VaultSuite"] = frozenset(
    {
        "test_oaf_auth_has_no_grant_on_any_m03_function",
        "test_create_signup_tenant_key_executable_only_by_vault_service_login",
        "test_vault_service_login_has_only_its_two_executes",
        "test_job_owner_statements_touch_only_create_tenant_key_rows",
        "test_key_worker_dequeues_only_create_tenant_key_jobs_and_mints_nothing",
        "test_signup_key_created_by_job_when_oaf_auth_dies_after_commit",
        "test_installation_secret_unreadable_by_tenant_roles",
        "test_missing_key_file_fails_closed_and_never_generates_a_key",
        "test_sealed_backup_stored_at_confirmation_on_key_volume_and_removed_on_destroy",
        "test_log_scan_finds_no_planted_value_including_log_exception",
        "test_kms_blob_with_other_key_id_reported_damaged",
        "test_tenant_key_for_refuses_lifecycle_row_from_other_transaction",
        # phase 2: the table policy that refuses a file_link, and grants, are the database's.
        "test_file_keys_policy_refuses_file_link_credential",
        "test_provider_scope_read_through_m01_run_scope_only",
        "test_webhook_definer_has_no_grant_outside_m03_vault",
        "test_job_credential_reaches_secrets_only_through_listed_tables",
    }
)

defer(
    {
        "test_runner_certificate_has_runner_subject_and_seven_day_life": 6,
    },
    __name__,
)

PLANT = "sk-PLANT-9f2c71d04e"
PASSPHRASE = SecretStr("correct horse battery staple")


def api_key(value: str = PLANT) -> SecretValue:
    return SecretValue(kind="api_key", fields={"api_key": SecretStr(value)})


def plain(value: SecretValue) -> dict[str, str]:
    return {k: v.get_secret_value() for k, v in value.fields.items()}


class DbRefused(Exception):
    """A database statement refused (no privilege, or a policy that fails closed)."""


# Section 1: the tenant tables a ``job`` credential reaches (job-credential ruling, README C30),
# and the installation tables no tenant credential reaches at all.
JOB_TABLES = (
    "tenant_keys",
    "tenant_key_state",
    "secrets",
    "file_keys",
    "minted_tokens",
    "secret_access_log",
    "publisher_keys",
)
INSTALLATION_TABLES = (
    "master_keys",
    "vault_state",
    "installation_keys",
    "installation_key_holders",
    "installation_secrets",
)


# The roles M3's definers run as (section 1, *Database functions*; README A99, A103, A107 on).
M03_ROLES = (
    "oaf_vault_service",
    "oaf_vault_webhook",
    "oaf_vault_link",
    "oaf_vault_installation",
    "oaf_installation_secret_reader",
)
WEBHOOK_PLANT = "whsec-PLANT-4e81c2"
MESSAGE = b'trg_planted_endpoint.{"order": 1}'
FAR_PAST = datetime(2000, 1, 1, tzinfo=UTC)
FAR_FUTURE = datetime(2100, 1, 1, tzinfo=UTC)


def new_file_id() -> str:
    """An M18 file id (``fil_…``); M3 keys a file key on it and reads nothing else of M18's."""
    return new_id("fil")


# M11's endpoint ids are UUIDs (its ``webhook_endpoints.id``), and ``oaf.resolve_webhook_endpoint``
# returns them so; a signing secret's ``bound_ref`` is that id's canonical text (oaf-api#429).
ENDPOINT = "6f1c2a52-8d3e-4b7a-9c10-2e5f4a6b7c8d"
ELSEWHERE = "0a9b8c7d-6e5f-4a3b-8c2d-1e0f9a8b7c6d"


def _mac(key: str, message: bytes) -> bytes:
    return hmac.new(key.encode(), message, hashlib.sha256).digest()


async def _all_file_keys(
    harness: "M03VaultHarness", ctx: TenantContext, created_before: datetime
) -> list[FileKeyHandle]:
    handles: list[FileKeyHandle] = []
    cursor: str | None = None
    for _ in range(100):
        page = await harness.vault.list_file_keys(
            ctx, created_before, PageParams(limit=1, cursor=cursor)
        )
        handles.extend(page.items)
        cursor = page.next_cursor
        if cursor is None:
            return handles
    raise AssertionError("list_file_keys never stopped paging")


async def code_of(call: Awaitable[object]) -> str:
    """The error code ``call`` raises; fails the test when it returns instead."""
    try:
        result = await call
    except ApiError as exc:
        return exc.code
    pytest.fail(f"expected a refusal, got {result!r}")


async def refusal(call: Awaitable[object]) -> ApiError:
    try:
        result = await call
    except ApiError as exc:
        return exc
    pytest.fail(f"expected a refusal, got {result!r}")


def leaks(obj: object, needle: str) -> bool:
    """Whether ``needle`` is anywhere in ``obj``, secret wrappers opened and bytes decoded."""
    if isinstance(obj, SecretStr):
        return needle in obj.get_secret_value()
    if isinstance(obj, SecretBytes):
        return needle.encode() in obj.get_secret_value()
    if isinstance(obj, BaseModel):
        return leaks(dict(obj), needle) or needle in repr(obj) or needle in obj.model_dump_json()
    if isinstance(obj, Mapping):
        return any(leaks(k, needle) or leaks(v, needle) for k, v in obj.items())
    if isinstance(obj, (bytes, bytearray)):
        return needle.encode() in obj
    if isinstance(obj, str):
        return needle in obj
    if isinstance(obj, Iterable):
        return any(leaks(v, needle) for v in obj)
    return needle in repr(obj)


@register_suite
class M03VaultSuite(ContractSuite):
    # --- secrets: write-only, trimmed, audited ---------------------------------------------------

    async def test_no_response_returns_a_secret_value(self, harness: M03VaultHarness) -> None:
        tenant = await harness.tenant_with_key()
        ctx = await harness.context(tenant, "session", "admin")
        op = await harness.operator()
        v = harness.vault
        responses: list[object] = []
        meta = await v.create_secret(ctx, "openai", api_key(), description="prod key")
        responses += [
            meta,
            await v.get_secret_meta(ctx, meta.id),
            await v.list_secrets(ctx, PageParams()),
            await v.update_secret_meta(ctx, meta.id, name="openai-prod"),
            await v.replace_secret_value(ctx, meta.id, api_key(PLANT + "-2")),
            await v.rotate_tenant_key(ctx),
            await v.store_installation_secret(op, "smtp", "email_delivery", api_key()),
            await v.vault_health(),
            await v.rotation_progress(),
        ]
        await v.delete_secret(ctx, meta.id)  # returns nothing
        assert len(responses) == 9
        assert not [r for r in responses if leaks(r, PLANT)]
        # The scanner sees through the secret wrappers: the one reader that may return it, does.
        other = await v.create_secret(ctx, "other", api_key())
        assert leaks(await harness.for_module("M4").use_secret(ctx, other.id, "key_test"), PLANT)

    async def test_secret_stored_trimmed(self, harness: M03VaultHarness) -> None:
        ctx = await harness.context(await harness.tenant_with_key(), "session", "admin")
        m4 = harness.for_module("M4")
        s = await harness.vault.create_secret(ctx, "k", api_key("  sk-PLANT\n"))
        assert plain(await m4.use_secret(ctx, s.id, "key_test")) == {"api_key": "sk-PLANT"}
        two = SecretValue(
            kind="username_password",
            fields={"username": SecretStr("\tana \n"), "password": SecretStr(" p w\r\n\n")},
        )
        s2 = await harness.vault.create_secret(ctx, "login", two)
        assert plain(await m4.use_secret(ctx, s2.id, "key_test")) == {
            "username": "ana",
            "password": "p w",
        }
        await harness.vault.replace_secret_value(ctx, s.id, api_key("\n sk-NEW \n"))
        assert plain(await m4.use_secret(ctx, s.id, "key_test")) == {"api_key": "sk-NEW"}

    async def test_secret_change_audited_without_value(self, harness: M03VaultHarness) -> None:
        tenant = await harness.tenant_with_key()
        ctx = await harness.context(tenant, "session", "admin")
        s = await harness.vault.create_secret(ctx, "openai", api_key())
        before = len(harness.audit())
        await harness.vault.replace_secret_value(ctx, s.id, api_key(PLANT + "-v2"))
        changed = [e for e in harness.audit()[before:] if e.target_id == s.id]
        assert [(e.action, e.target_kind, e.tenant_id) for e in changed] == [
            ("vault.secret.changed", "secret", tenant)
        ]
        assert changed[0].after is not None and changed[0].after.get("what") == "value"
        event = [e for e in harness.events() if e.type == "vault.secret.changed"]
        assert [e.payload for e in event] == [
            {"secret_id": s.id, "name": "openai", "kind": "api_key", "what": "value"}
        ]
        await harness.vault.update_secret_meta(ctx, s.id, description="rotated")
        assert [
            e.payload["what"] for e in harness.events() if e.type == "vault.secret.changed"
        ] == [
            "value",
            "metadata",
        ]
        assert not leaks(list(harness.audit()), PLANT)
        assert not leaks(list(harness.events()), PLANT)

    async def _provider_key(self, harness: M03VaultHarness) -> tuple[TenantContext, str, str]:
        """A tenant with one general secret and one `provider_key` secret bound to a provider id,
        made through the M4 door (ruled 2026-11-03 (run-ahead), OpenAgenticFramework/oaf-api#17):
        (admin, general secret id, provider-key secret id)."""
        ctx = await harness.context(await harness.tenant_with_key(), "session", "admin")
        general = await harness.vault.create_secret(ctx, "general", api_key("sk-PLANT-general"))
        key = await harness.for_module("M4").create_provider_key_secret(
            ctx, PROVIDER_ID, api_key("sk-PLANT-provider")
        )
        return ctx, general.id, key.id

    async def _provider_key_unchanged(
        self, harness: M03VaultHarness, ctx: TenantContext, key_id: str
    ) -> None:
        stored = await harness.for_module("M4").use_secret(ctx, key_id, "key_test")
        assert plain(stored) == {"api_key": "sk-PLANT-provider"}

    async def test_provider_key_secret_hidden_from_list(self, harness: M03VaultHarness) -> None:
        ctx, general, key = await self._provider_key(harness)
        listed = await harness.vault.list_secrets(ctx, PageParams())
        assert [s.id for s in listed.items] == [general]
        assert key not in listed.model_dump_json()
        await self._provider_key_unchanged(harness, ctx, key)

    async def test_provider_key_secret_replace_refused(self, harness: M03VaultHarness) -> None:
        ctx, _, key = await self._provider_key(harness)
        assert (
            await code_of(harness.vault.replace_secret_value(ctx, key, api_key("sk-PLANT-new")))
            == "vault.secret_not_found"
        )
        await self._provider_key_unchanged(harness, ctx, key)

    async def test_provider_key_secret_delete_refused(self, harness: M03VaultHarness) -> None:
        ctx, _, key = await self._provider_key(harness)
        assert await code_of(harness.vault.delete_secret(ctx, key)) == "vault.secret_not_found"
        await self._provider_key_unchanged(harness, ctx, key)

    async def test_provider_key_secret_meta_hidden_from_get_and_update(
        self, harness: M03VaultHarness
    ) -> None:
        ctx, general, key = await self._provider_key(harness)
        v = harness.vault
        assert await code_of(v.get_secret_meta(ctx, key)) == "vault.secret_not_found"
        assert (
            await code_of(v.update_secret_meta(ctx, key, name="renamed"))
            == "vault.secret_not_found"
        )
        assert (await v.get_secret_meta(ctx, general)).name == "general"  # the control: it reads
        await self._provider_key_unchanged(harness, ctx, key)

    async def test_public_create_refuses_provider_key_purpose_and_reserved_name(
        self, harness: M03VaultHarness
    ) -> None:
        ctx = await harness.context(await harness.tenant_with_key(), "session", "admin")
        value = api_key("sk-PLANT-provider")
        for_purpose = harness.vault.create_secret(
            ctx, "mine", value, purpose=cast(Any, "provider_key"), bound_ref=PROVIDER_ID
        )
        assert await code_of(for_purpose) == "request.validation"
        for_name = harness.vault.create_secret(ctx, f"provider:{PROVIDER_ID}", value)
        assert await code_of(for_name) == "request.validation"
        assert (await harness.vault.list_secrets(ctx, PageParams())).items == []
        # The name is still M4's: the door makes the key, and a public caller made nothing first.
        made = await harness.for_module("M4").create_provider_key_secret(ctx, PROVIDER_ID, value)
        assert made.name == f"provider:{PROVIDER_ID}"
        assert (await harness.vault.create_secret(ctx, "ordinary", value)).name == "ordinary"

    async def test_provider_key_door_admits_only_m4_and_only_its_own_secrets(
        self, harness: M03VaultHarness
    ) -> None:
        ctx, general, key = await self._provider_key(harness)
        m4, m5 = harness.for_module("M4"), harness.for_module("M5")
        new = api_key("sk-PLANT-rotated")
        # M4 is allowed on its own secret...
        await m4.replace_provider_key_secret(ctx, key, new)
        assert plain(await m4.use_secret(ctx, key, "key_test")) == {"api_key": "sk-PLANT-rotated"}
        # ...and on no other: a general secret is not there for the door.
        assert await code_of(m4.replace_provider_key_secret(ctx, general, new)) == (
            "vault.secret_not_found"
        )
        assert await code_of(m4.delete_provider_key_secret(ctx, general)) == (
            "vault.secret_not_found"
        )
        # M5 is refused on all three operations, and nothing changed.
        value = api_key("sk-PLANT-m5")
        refused = (
            m5.create_provider_key_secret(ctx, "prv_0190c0de000070008000000000000002", value),
            m5.replace_provider_key_secret(ctx, key, value),
            m5.delete_provider_key_secret(ctx, key),
        )
        for call in refused:
            assert await code_of(call) == "vault.service_not_allowed"
        assert plain(await m4.use_secret(ctx, key, "key_test")) == {"api_key": "sk-PLANT-rotated"}
        await m4.delete_provider_key_secret(ctx, key)
        assert await code_of(m4.use_secret(ctx, key, "key_test")) == "vault.secret_not_found"

    async def test_use_secret_on_a_provider_key_is_admitted_only_for_m4(
        self, harness: M03VaultHarness
    ) -> None:
        ctx, general, key = await self._provider_key(harness)
        await self._provider_key_unchanged(harness, ctx, key)
        unknown = "sec_" + "0" * 32
        for module in ("M5", "M11", "M12", "M13"):
            refused = harness.for_module(module).use_secret(ctx, key, "key_test")
            missing = harness.for_module(module).use_secret(ctx, unknown, "key_test")
            # The same answer as an id that does not exist: no oracle for a hidden key.
            assert await code_of(refused) == "vault.secret_not_found", module
            assert await code_of(missing) == "vault.secret_not_found", module
            # The control: the same module reads a general secret.
            await harness.for_module(module).use_secret(ctx, general, "key_test")

    async def test_every_secret_read_is_audited_with_service_and_reason(
        self, harness: M03VaultHarness
    ) -> None:
        tenant = await harness.tenant_with_key()
        ctx = await harness.context(tenant, "session", "admin")
        s = await harness.vault.create_secret(ctx, "k", api_key())
        reads_before, audit_before = len(harness.reads()), len(harness.audit())
        uses = [("M4", "key_test"), ("M13", "email_delivery"), ("M4", "connection_test")]
        for module, reason in uses:
            await harness.for_module(module).use_secret(ctx, s.id, reason)
        reads = harness.reads()[reads_before:]
        assert [(r.tenant, r.secret, r.service, r.run, r.reason) for r in reads] == [
            (tenant, s.id, module, None, reason) for module, reason in uses
        ]
        used = [e for e in harness.audit()[audit_before:] if e.action == "vault.secret.used"]
        assert [
            (e.target_id, (e.after or {}).get("service"), (e.after or {}).get("reason"))
            for e in used
        ] == [(s.id, module, reason) for module, reason in uses]

    async def test_use_secret_refused_for_unlisted_service(self, harness: M03VaultHarness) -> None:
        ctx = await harness.context(await harness.tenant_with_key(), "session", "admin")
        s = await harness.vault.create_secret(ctx, "k", api_key())
        for module in sorted(ALL_MODULES - ALLOWED_MODULES) + ["", "m4", "oaf-api"]:
            before = len(harness.reads())
            assert (
                await code_of(harness.for_module(module).use_secret(ctx, s.id, "key_test"))
                == "vault.service_not_allowed"
            ), module
            assert len(harness.reads()) == before, module
        for module in sorted(ALLOWED_MODULES):  # the same secret, the listed modules
            assert plain(await harness.for_module(module).use_secret(ctx, s.id, "key_test")) == {
                "api_key": PLANT
            }

    async def test_use_secret_records_module_identity(self, harness: M03VaultHarness) -> None:
        tenant = await harness.tenant_with_key()
        ctx = await harness.context(tenant, "session", "admin")
        s = await harness.vault.create_secret(ctx, "k", api_key())
        for module in ("M13", "M4", "M12"):
            before_reads, before_audit = len(harness.reads()), len(harness.audit())
            await harness.for_module(module).use_secret(ctx, s.id, "key_test")
            assert [r.service for r in harness.reads()[before_reads:]] == [module]
            used = [e for e in harness.audit()[before_audit:] if e.action == "vault.secret.used"]
            assert [(e.after or {}).get("service") for e in used] == [module]

    async def test_delegation_credential_cannot_touch_secrets(
        self, harness: M03VaultHarness
    ) -> None:
        tenant = await harness.tenant_with_key()
        admin = await harness.context(tenant, "session", "admin")
        s = await harness.vault.create_secret(admin, "k", api_key())
        v, m4 = harness.vault, harness.for_module("M4")
        secrets_ops: dict[str, Callable[[TenantContext], Awaitable[object]]] = {
            "create": lambda c: v.create_secret(c, "new", api_key()),
            "replace": lambda c: v.replace_secret_value(c, s.id, api_key("x")),
            "update": lambda c: v.update_secret_meta(c, s.id, name="renamed"),
            "get": lambda c: v.get_secret_meta(c, s.id),
            "list": lambda c: v.list_secrets(c, PageParams()),
            "delete": lambda c: v.delete_secret(c, s.id),
        }
        delegation = await harness.context(tenant, "delegation", "owner")
        for name, call in secrets_ops.items():
            assert await code_of(call(delegation)) == "auth.credential_kind_not_accepted", name
        assert (
            await code_of(m4.use_secret(delegation, s.id, "key_test"))
            == "auth.credential_kind_not_accepted"
        )
        # Only session and api_key reach Secrets.*; use_secret also admits job.
        for kind in ALL_KINDS:
            c = await harness.context(tenant, kind, "admin")
            if kind in ("session", "api_key"):
                assert (await v.get_secret_meta(c, s.id)).id == s.id
            else:
                assert await code_of(v.get_secret_meta(c, s.id)) == (
                    "auth.credential_kind_not_accepted"
                ), kind
            if kind in ("session", "api_key", "job"):
                assert plain(await m4.use_secret(c, s.id, "key_test")) == {"api_key": PLANT}
            else:
                assert await code_of(m4.use_secret(c, s.id, "key_test")) == (
                    "auth.credential_kind_not_accepted"
                ), kind
        assert (await v.get_secret_meta(admin, s.id)).name == "k"  # nothing above changed it

    async def test_tenant_cannot_read_other_tenants_secret(self, harness: M03VaultHarness) -> None:
        a = await harness.context(await harness.tenant_with_key(), "session", "admin")
        b = await harness.context(await harness.tenant_with_key(), "session", "admin")
        s = await harness.vault.create_secret(a, "k", api_key())
        never = (await harness.vault.create_secret(a, "gone", api_key())).id
        await harness.vault.delete_secret(a, never)
        v, m4 = harness.vault, harness.for_module("M4")
        for sid in (s.id, never):  # another tenant's secret answers exactly as a missing one
            assert await code_of(v.get_secret_meta(b, sid)) == "vault.secret_not_found"
            assert await code_of(m4.use_secret(b, sid, "key_test")) == "vault.secret_not_found"
            assert await code_of(v.replace_secret_value(b, sid, api_key("x"))) == (
                "vault.secret_not_found"
            )
            assert await code_of(v.update_secret_meta(b, sid, name="x")) == (
                "vault.secret_not_found"
            )
            assert await code_of(v.delete_secret(b, sid)) == "vault.secret_not_found"
        assert (await v.list_secrets(b, PageParams())).items == []
        assert plain(await m4.use_secret(a, s.id, "key_test")) == {"api_key": PLANT}
        assert (await v.get_secret_meta(a, s.id)).name == "k"

    async def test_ciphertext_moved_to_another_row_does_not_decrypt(
        self, harness: M03VaultHarness
    ) -> None:
        ta, tb = await harness.tenant_with_key(), await harness.tenant_with_key()
        a = await harness.context(ta, "session", "admin")
        b = await harness.context(tb, "session", "admin")
        m4 = harness.for_module("M4")
        a1 = await harness.vault.create_secret(a, "a1", api_key("value-of-a1"))
        a2 = await harness.vault.create_secret(a, "a2", api_key("value-of-a2"))
        b1 = await harness.vault.create_secret(b, "b1", api_key("value-of-b1"))
        moved = await harness.ciphertext_of(ta, a1.id)
        for tenant, ctx, target in ((ta, a, a2.id), (tb, b, b1.id)):  # same tenant, then across
            original = await harness.ciphertext_of(tenant, target)
            await harness.put_ciphertext(tenant, target, moved)
            failure = await refusal(m4.use_secret(ctx, target, "key_test"))
            # A data-integrity fault, not a caller error: 500, naming the row id only (section 5).
            assert (failure.code, failure.status, failure.details) == (
                "platform.internal",
                500,
                {"row_id": target},
            )
            await harness.put_ciphertext(tenant, target, original)  # control: its own row opens
            assert plain(await m4.use_secret(ctx, target, "key_test"))["api_key"].startswith(
                "value-of-"
            )
        assert plain(await m4.use_secret(a, a1.id, "key_test")) == {"api_key": "value-of-a1"}

    # --- master key: rotation, backup, destroy gate, health ---

    async def test_master_rotation_with_concurrent_reads_has_zero_failed_reads(
        self, harness: M03VaultHarness
    ) -> None:
        op = await harness.operator()
        m4 = harness.for_module("M4")
        planted: list[tuple[TenantContext, str, str]] = []
        for i in range(24):
            ctx = await harness.context(await harness.tenant_with_key(), "session", "admin")
            s = await harness.vault.create_secret(ctx, "k", api_key(f"{PLANT}-{i}"))
            planted.append((ctx, s.id, f"{PLANT}-{i}"))
        old = set((await harness.tenant_key_master_ids()).values())
        stats = {"reads": 0, "overlap": 0, "failed": 0}
        done = asyncio.Event()

        async def reader(offset: int) -> None:
            i = offset
            while not done.is_set():
                ctx, sid, value = planted[i % len(planted)]
                during = await harness.vault.rotation_progress() is not None
                try:
                    got = plain(await m4.use_secret(ctx, sid, "key_test"))
                    if got != {"api_key": value}:
                        stats["failed"] += 1
                except ApiError:
                    stats["failed"] += 1
                stats["reads"] += 1
                stats["overlap"] += during
                i += 1
                await asyncio.sleep(0)

        readers = [asyncio.create_task(reader(n)) for n in range(8)]
        try:
            progress = await harness.vault.start_master_rotation(op)
        finally:
            done.set()
            await asyncio.gather(*readers)
        assert stats["overlap"] >= len(planted), f"too little overlap to count: {stats}"
        assert stats["failed"] == 0, stats
        assert (progress.kind, progress.rows_left, progress.damaged_rows) == ("master", 0, 0)
        new = set((await harness.tenant_key_master_ids()).values())
        assert len(new) == 1 and not (new & old)

    async def test_master_rotation_rewraps_installation_keys(
        self, harness: M03VaultHarness
    ) -> None:
        op = await harness.operator()
        sid = await harness.vault.store_installation_secret(op, "smtp", "email_delivery", api_key())
        before = await harness.installation_key_master_ids()
        assert before and len(set(before.values())) == 1
        await harness.vault.start_master_rotation(op)
        after = await harness.installation_key_master_ids()
        assert set(after) == set(before)  # the same versions, re-wrapped
        assert len(set(after.values())) == 1 and set(after.values()) != set(before.values())
        assert plain(await harness.vault.read_installation_secret(sid)) == {"api_key": PLANT}

    async def test_unwrappable_row_is_skipped_reported_and_keeps_old_key(
        self, harness: M03VaultHarness
    ) -> None:
        op = await harness.operator()
        healthy, damaged = await harness.tenant_with_key(), await harness.tenant_with_key()
        old_key = (await harness.tenant_key_master_ids())[(damaged, 1)]
        await harness.damage_tenant_key(damaged)
        progress = await harness.vault.start_master_rotation(op)
        assert (progress.rows_left, progress.damaged_rows) == (1, 1)
        ids = await harness.tenant_key_master_ids()
        assert ids[(damaged, 1)] == old_key  # skipped, never dropped
        assert ids[(healthy, 1)] != old_key
        new_key = ids[(healthy, 1)]
        # Everything else in the destroy condition holds; the damaged row alone keeps the old key.
        sealed = await harness.vault.export_sealed_backup(op, new_key, PASSPHRASE)
        await harness.vault.confirm_backup(op, sealed, PASSPHRASE)
        await harness.advance(timedelta(days=3650))
        refused = await refusal(harness.vault.destroy_retired_master_key(op, old_key))
        assert refused.code == "vault.destroy_condition_not_met"
        assert refused.details["failing"] == ["zero_rows"]

    async def test_destroy_refused_until_full_condition(self, harness: M03VaultHarness) -> None:
        op = await harness.operator()
        await harness.tenant_with_key()
        old_key = await harness.active_master_key()
        await harness.vault.start_master_rotation(op)
        new_key = await harness.active_master_key()
        assert new_key != old_key

        async def failing() -> list[str]:
            refused = await refusal(harness.vault.destroy_retired_master_key(op, old_key))
            assert refused.code == "vault.destroy_condition_not_met"
            parts: list[str] = refused.details["failing"]
            return parts

        # Zero rows alone (the rotation re-wrapped every row) is not enough.
        assert await failing() == ["grace_elapsed", "new_backup_confirmed", "retention_elapsed"]
        await harness.advance(timedelta(days=1))  # past G, not past R
        assert await failing() == ["new_backup_confirmed", "retention_elapsed"]
        sealed = await harness.vault.export_sealed_backup(op, new_key, PASSPHRASE)
        await harness.vault.confirm_backup(op, sealed, PASSPHRASE)
        assert await failing() == ["retention_elapsed"]
        # The active key is never destroyable, whatever has elapsed.
        await harness.advance(timedelta(days=3650))
        assert await code_of(harness.vault.destroy_retired_master_key(op, new_key)) == (
            "vault.destroy_condition_not_met"
        )
        info = await harness.vault.destroy_retired_master_key(op, old_key)
        assert (info.key_id, info.state) == (old_key, "destroyed")
        assert await code_of(harness.vault.destroy_retired_master_key(op, "mk-000000000000")) == (
            "vault.key_not_found"
        )

    async def test_initial_master_key_refused_when_secrets_exist(
        self, harness: M03VaultHarness
    ) -> None:
        ctx = await harness.context(await harness.tenant_with_key(), "session", "admin")
        s = await harness.vault.create_secret(ctx, "k", api_key())
        active = await harness.active_master_key()
        assert await code_of(harness.vault.create_initial_master_key()) == (
            "vault.master_key_exists"
        )
        assert await harness.active_master_key() == active
        assert plain(await harness.for_module("M4").use_secret(ctx, s.id, "key_test")) == {
            "api_key": PLANT
        }
        # The secrets clause on its own: no master key is left, but a secret row is.
        await harness.forget_master_keys()
        assert await code_of(harness.vault.create_initial_master_key()) == (
            "vault.master_key_exists"
        )
        assert (await harness.vault.vault_health()).key_file_ok is False  # nothing was generated

    async def test_backup_confirmed_only_by_unsealing_upload(
        self, harness: M03VaultHarness
    ) -> None:
        op = await harness.operator()
        key_id = await harness.active_master_key()
        sealed = await harness.vault.export_sealed_backup(op, key_id, PASSPHRASE)
        wrong_pass = harness.vault.confirm_backup(op, sealed, SecretStr("wrong passphrase"))
        assert await code_of(wrong_pass) == "vault.backup_invalid"
        tampered = sealed[:-1] + bytes([sealed[-1] ^ 1])
        assert await code_of(harness.vault.confirm_backup(op, tampered, PASSPHRASE)) == (
            "vault.backup_invalid"
        )
        assert await code_of(harness.vault.confirm_backup(op, b"", PASSPHRASE)) == (
            "vault.backup_invalid"
        )
        other = await harness.craft_sealed_backup(key_id, PASSPHRASE)  # right id, other key bytes
        assert await code_of(harness.vault.confirm_backup(op, other, PASSPHRASE)) == (
            "vault.backup_invalid"
        )
        assert (await harness.vault.vault_health()).backup_confirmed is False
        info = await harness.vault.confirm_backup(op, sealed, PASSPHRASE)
        assert info.key_id == key_id and info.backup_confirmed_at is not None
        assert (await harness.vault.vault_health()).backup_confirmed is True

    async def test_crafted_backup_key_id_refused_before_path_use(
        self, harness: M03VaultHarness
    ) -> None:
        op = await harness.operator()
        files = await harness.key_volume_files()
        for bad in (
            "../../etc/passwd",
            "mk-../../x",
            "mk-ABCDEF012345",
            "mk-0123456789ab/..",
            "mk-",
        ):
            crafted = await harness.craft_sealed_backup(bad, PASSPHRASE)
            assert await code_of(harness.vault.confirm_backup(op, crafted, PASSPHRASE)) == (
                "vault.backup_invalid"
            ), bad
            assert await code_of(harness.vault.restore_from_backup(crafted, PASSPHRASE)) == (
                "vault.backup_invalid"
            ), bad
        assert await harness.key_volume_files() == files
        # Control: the genuine backup is accepted and is what lands on the volume.
        key_id = await harness.active_master_key()
        sealed = await harness.vault.export_sealed_backup(op, key_id, PASSPHRASE)
        await harness.vault.confirm_backup(op, sealed, PASSPHRASE)
        assert await harness.key_volume_files() == sorted([*files, f"{key_id}.sealed"])

    async def test_backup_command_never_includes_retired_key_past_retention(
        self, harness: M03VaultHarness
    ) -> None:
        op = await harness.operator()
        old_key = await harness.active_master_key()
        old_sealed = await harness.vault.export_sealed_backup(op, old_key, PASSPHRASE)
        await harness.vault.confirm_backup(op, old_sealed, PASSPHRASE)
        await harness.vault.start_master_rotation(op)
        new_key = await harness.active_master_key()
        new_sealed = await harness.vault.export_sealed_backup(op, new_key, PASSPHRASE)
        await harness.vault.confirm_backup(op, new_sealed, PASSPHRASE)
        within = await harness.vault.sealed_backups_for_backup_command()
        assert sorted(within) == sorted([old_sealed, new_sealed])
        health = await harness.vault.vault_health()
        assert health.retired_backups_to_destroy == []
        await harness.advance(timedelta(days=health.deletion_bound_days))  # P + R: past R
        assert await harness.vault.sealed_backups_for_backup_command() == [new_sealed]
        assert (await harness.vault.vault_health()).retired_backups_to_destroy == [old_key]

    async def test_health_warns_until_backup_confirmed(self, harness: M03VaultHarness) -> None:
        op = await harness.operator()
        health = await harness.vault.vault_health()
        assert (health.key_file_ok, health.missing_key_id, health.backup_confirmed) == (
            True,
            None,
            False,
        )
        key_id = await harness.active_master_key()
        sealed = await harness.vault.export_sealed_backup(op, key_id, PASSPHRASE)
        assert (await harness.vault.vault_health()).backup_confirmed is False  # export is not proof
        await harness.vault.confirm_backup(op, sealed, PASSPHRASE)
        assert (await harness.vault.vault_health()).backup_confirmed is True
        await harness.vault.start_master_rotation(op)  # the new key's backup is unconfirmed
        assert (await harness.vault.vault_health()).backup_confirmed is False
        new_key = await harness.active_master_key()
        new_sealed = await harness.vault.export_sealed_backup(op, new_key, PASSPHRASE)
        await harness.vault.confirm_backup(op, new_sealed, PASSPHRASE)
        assert (await harness.vault.vault_health()).backup_confirmed is True

    async def test_scheduled_master_rotation_starts_when_due(
        self, harness: M03VaultHarness
    ) -> None:
        await harness.tenant_with_key()
        first = await harness.active_master_key()
        assert await harness.vault.run_scheduled_master_rotation() is None
        p_plus_r = (await harness.vault.vault_health()).deletion_bound_days
        await harness.advance(timedelta(days=p_plus_r))  # certainly past P
        progress = await harness.vault.run_scheduled_master_rotation()
        assert progress is not None and (progress.kind, progress.rows_left) == ("master", 0)
        second = await harness.active_master_key()
        assert second != first
        assert set((await harness.tenant_key_master_ids()).values()) == {second}
        assert (await harness.vault.vault_health()).backup_confirmed is False
        assert await harness.vault.run_scheduled_master_rotation() is None  # not due again yet

    # --- tenant keys ---

    async def test_tenant_deletion_destroys_every_key_and_secret_at_once(
        self, harness: M03VaultHarness
    ) -> None:
        gone, kept = await harness.tenant_with_key(), await harness.tenant_with_key()
        owner = await harness.context(gone, "session", "owner")
        other = await harness.context(kept, "session", "owner")
        m4 = harness.for_module("M4")
        doomed = [
            (await harness.vault.create_secret(owner, f"s{i}", api_key())).id for i in range(3)
        ]
        await harness.vault.rotate_tenant_key(owner)  # two versions have existed
        survivor = await harness.vault.create_secret(other, "s", api_key())
        await harness.vault.destroy_tenant_keys(owner)
        assert await harness.tenant_key_versions(gone) == []
        for sid in doomed:
            assert await code_of(m4.use_secret(owner, sid, "key_test")) == "vault.secret_not_found"
        assert (await harness.vault.list_secrets(owner, PageParams())).items == []
        assert await harness.tenant_key_versions(kept) == [1]
        assert plain(await m4.use_secret(other, survivor.id, "key_test")) == {"api_key": PLANT}

    async def test_destroy_tenant_keys_for_refuses_callers_own_tenant(
        self, harness: M03VaultHarness
    ) -> None:
        publisher, buyer = await harness.tenant_with_key(), await harness.tenant_with_key()
        pub = await harness.context(publisher, "session", "owner")
        buy = await harness.context(buyer, "session", "owner")
        mine = await harness.vault.create_secret(pub, "k", api_key())
        theirs = await harness.vault.create_secret(buy, "k", api_key())
        own_row = await harness.lifecycle_row(op="delete", target=publisher, by="publisher")
        assert await code_of(harness.vault.destroy_tenant_keys_for(pub, own_row)) == (
            "vault.lifecycle_row_invalid"
        )
        assert await harness.tenant_key_versions(publisher) == [1]
        m4 = harness.for_module("M4")
        assert plain(await m4.use_secret(pub, mine.id, "key_test")) == {"api_key": PLANT}
        create_row = await harness.lifecycle_row(op="create", target=buyer, by="publisher")
        assert await code_of(harness.vault.destroy_tenant_keys_for(pub, create_row)) == (
            "vault.lifecycle_row_invalid"
        )
        # Control: the buyer's row, from the publisher, destroys the buyer's keys and only those.
        buyer_row = await harness.lifecycle_row(op="delete", target=buyer, by="publisher")
        await harness.vault.destroy_tenant_keys_for(pub, buyer_row)
        assert await harness.tenant_key_versions(buyer) == []
        assert await code_of(m4.use_secret(buy, theirs.id, "key_test")) == "vault.secret_not_found"
        assert await harness.tenant_key_versions(publisher) == [1]

    async def test_create_tenant_key_for_keys_the_new_tenant_not_the_caller(
        self, harness: M03VaultHarness
    ) -> None:
        publisher = await harness.tenant_with_key()
        pub = await harness.context(publisher, "session", "owner")
        buyer = await harness.lifecycle_row(op="create", target="", by="publisher")
        buyer_tenant = await harness.lifecycle_target(buyer)
        assert await harness.tenant_key_versions(buyer_tenant) == []
        await harness.vault.create_tenant_key_for(pub, buyer)
        assert await harness.tenant_key_versions(buyer_tenant) == [1]
        assert await harness.tenant_key_versions(publisher) == [1]
        assert await harness.tenant_key_opens(buyer_tenant)
        ctx = await harness.context(buyer_tenant, "session", "owner")
        s = await harness.vault.create_secret(ctx, "k", api_key())
        assert plain(await harness.for_module("M4").use_secret(ctx, s.id, "k")) == {
            "api_key": PLANT
        }
        first_admin = await harness.lifecycle_row(op="create", target="", by="setup")
        await harness.vault.create_tenant_key_for(None, first_admin)  # no ctx: the first admin
        assert await harness.tenant_key_versions(await harness.lifecycle_target(first_admin)) == [1]

    async def test_create_tenant_key_for_refuses_tenant_that_already_has_a_key(
        self, harness: M03VaultHarness
    ) -> None:
        publisher, existing = await harness.tenant_with_key(), await harness.tenant_with_key()
        pub = await harness.context(publisher, "session", "owner")
        ctx = await harness.context(existing, "session", "owner")
        s = await harness.vault.create_secret(ctx, "k", api_key())
        row = await harness.lifecycle_row(op="create", target=existing, by="publisher")
        assert await code_of(harness.vault.create_tenant_key_for(pub, row)) == (
            "vault.lifecycle_row_invalid"
        )
        assert await harness.tenant_key_versions(existing) == [1]
        assert plain(await harness.for_module("M4").use_secret(ctx, s.id, "k")) == {
            "api_key": PLANT
        }

    async def test_tenant_key_rotation_with_concurrent_same_tenant_writes_loses_nothing(
        self, harness: M03VaultHarness
    ) -> None:
        tenant = await harness.tenant_with_key()
        ctx = await harness.context(tenant, "session", "admin")
        v, m4 = harness.vault, harness.for_module("M4")
        expected: dict[str, str] = {}
        for i in range(12):
            expected[(await v.create_secret(ctx, f"s{i}", api_key(f"old-{i}"))).id] = f"old-{i}"
        rotation = asyncio.create_task(v.rotate_tenant_key(ctx))
        overlapped = 0
        for i, sid in enumerate(list(expected)[:6]):
            await asyncio.sleep(0)
            overlapped += not rotation.done()
            await v.replace_secret_value(ctx, sid, api_key(f"new-{i}"))
            expected[sid] = f"new-{i}"
            created = await v.create_secret(ctx, f"n{i}", api_key(f"created-{i}"))
            expected[created.id] = f"created-{i}"
        progress = await rotation
        assert overlapped >= 3, "the writes did not overlap the rotation"
        assert (progress.kind, progress.rows_left, progress.damaged_rows) == ("tenant", 0, 0)
        assert await harness.tenant_key_versions(tenant) == [2]  # the old version is gone
        for sid, value in expected.items():
            assert plain(await m4.use_secret(ctx, sid, "key_test")) == {"api_key": value}

    # --- installation secrets and sealed values ---

    async def test_installation_secret_read_audited(self, harness: M03VaultHarness) -> None:
        op = await harness.operator()
        sid = await harness.vault.store_installation_secret(op, "smtp", "email_delivery", api_key())
        audit_before, reads_before = len(harness.audit()), len(harness.reads())
        assert plain(await harness.vault.read_installation_secret(sid)) == {"api_key": PLANT}
        read_audit = [e for e in harness.audit()[audit_before:] if e.target_id == sid]
        assert [(e.scope, e.tenant_id, e.action) for e in read_audit] == [
            ("installation", None, "vault.installation_secret.read")
        ]
        assert [(r.tenant, r.secret) for r in harness.reads()[reads_before:]] == [(None, sid)]
        assert not leaks(list(harness.audit()), PLANT)

    async def test_installation_key_rotation_reencrypts_installation_secrets(
        self, harness: M03VaultHarness
    ) -> None:
        op = await harness.operator()
        ids = [
            await harness.vault.store_installation_secret(
                op, f"s{i}", "email_delivery", api_key(f"v{i}")
            )
            for i in range(3)
        ]
        before = await harness.installation_secret_versions()
        assert {before[i] for i in ids} == {1}
        progress = await harness.vault.rotate_installation_key(op)
        assert (progress.kind, progress.rows_left, progress.damaged_rows) == ("installation", 0, 0)
        after = await harness.installation_secret_versions()
        assert {after[i] for i in ids} == {2}
        # Version 1 is retired, not destroyed: destroy_retired_installation_key does that (OQ 7).
        assert set(await harness.installation_key_master_ids()) == {1, 2}
        for i, sid in enumerate(ids):
            assert plain(await harness.vault.read_installation_secret(sid)) == {"api_key": f"v{i}"}

    async def test_installation_key_version_in_use_cannot_be_destroyed(
        self, harness: M03VaultHarness
    ) -> None:
        op = await harness.operator()
        v = harness.vault
        on_v1 = await v.seal_installation_value("totp_seed", "usr_1", SecretBytes(b"seed-PLANT"))
        # An owner reads the scan version before it counts (oaf-kernel#142, oaf-api#359).
        before = await v.installation_scan_version()
        assert before == 1
        await v.report_sealed_values("m13", {}, scanned_version=before)  # before the rotation
        await v.rotate_installation_key(op)
        assert set(await harness.installation_key_master_ids()) == {1, 2}

        async def pending(version: int) -> object:
            refused = await refusal(v.destroy_retired_installation_key(op, version))
            assert refused.code == "vault.destroy_condition_not_met"
            return refused.details.get("pending")

        assert await pending(1) == {"m01": None, "m13": None}  # nobody has reported since
        # A report from a scan begun before the rotation never counts, however late it arrives.
        await v.report_sealed_values("m01", {}, scanned_version=before)
        await v.report_sealed_values("m13", {}, scanned_version=before)
        assert await pending(1) == {"m01": None, "m13": None}
        now = await v.installation_scan_version()
        assert now == 2
        await v.report_sealed_values("m01", {1: 1}, scanned_version=now)
        await v.report_sealed_values("m13", {}, scanned_version=now)  # omitted means 0
        assert await pending(1) == {"m01": 1}
        opened = await v.open_installation_value("totp_seed", "usr_1", on_v1)
        assert opened.get_secret_value() == b"seed-PLANT"  # still opens while it is pending
        # M1 re-seals the seed under the current version, then reports again: its new report
        # replaces the last one, and version 1 is omitted.
        on_v2 = await v.seal_installation_value("totp_seed", "usr_1", opened)
        await v.report_sealed_values("m01", {2: 1}, scanned_version=now)
        await v.destroy_retired_installation_key(op, 1)
        assert set(await harness.installation_key_master_ids()) == {2}
        assert await code_of(v.open_installation_value("totp_seed", "usr_1", on_v1)) == (
            "vault.sealed_value_invalid"
        )
        reopened = await v.open_installation_value("totp_seed", "usr_1", on_v2)
        assert reopened.get_secret_value() == b"seed-PLANT"
        # The active version is refused the same way, whatever the owners report; a version that
        # does not exist is not found.
        assert await code_of(v.destroy_retired_installation_key(op, 2)) == (
            "vault.destroy_condition_not_met"
        )
        assert await code_of(v.destroy_retired_installation_key(op, 1)) == "vault.key_not_found"
        # A report is refused for another owner, a negative count, a version that does not exist
        # (version 1 was just destroyed), and a scan version below 1 or above the active one.
        bad_owner: Any = "m02"
        refused_reports = {
            "other owner": v.report_sealed_values(bad_owner, {}, scanned_version=now),
            "negative count": v.report_sealed_values("m01", {2: -1}, scanned_version=now),
            "unknown version": v.report_sealed_values("m01", {1: 0}, scanned_version=now),
            "scan version 0": v.report_sealed_values("m01", {}, scanned_version=0),
            "scan version ahead": v.report_sealed_values("m01", {}, scanned_version=now + 1),
        }
        for why, call in refused_reports.items():
            assert await code_of(call) == "request.validation", why
        assert set(await harness.installation_key_master_ids()) == {2}

    async def test_sealed_installation_value_does_not_open_in_another_context(
        self, harness: M03VaultHarness
    ) -> None:
        v = harness.vault
        seed = SecretBytes(b"totp-seed-PLANT")
        sealed = await v.seal_installation_value("totp_seed", "usr_1", seed)
        assert b"totp-seed-PLANT" not in sealed
        opened = await v.open_installation_value("totp_seed", "usr_1", sealed)
        assert opened.get_secret_value() == b"totp-seed-PLANT"
        refused = {
            "other context": v.open_installation_value("totp_seed", "usr_2", sealed),
            "other purpose": v.open_installation_value("email_link", "usr_1", sealed),
            "tampered": v.open_installation_value(
                "totp_seed", "usr_1", sealed[:-1] + bytes([sealed[-1] ^ 1])
            ),
            "empty": v.open_installation_value("totp_seed", "usr_1", b""),
        }
        for why, call in refused.items():
            assert await code_of(call) == "vault.sealed_value_invalid", why

    async def test_auth_service_reads_sign_in_secret_only_through_internal_call(
        self, harness: M03VaultHarness
    ) -> None:
        op = await harness.operator()
        sign_in = await harness.vault.store_installation_secret(
            op, "google", "sign_in_provider", api_key("client-secret")
        )
        smtp = await harness.vault.store_installation_secret(
            op, "smtp", "email_delivery", api_key()
        )
        auth = harness.as_service("oaf-auth")
        assert plain(await auth.read_installation_secret(sign_in)) == {"api_key": "client-secret"}
        assert await code_of(auth.read_installation_secret(smtp)) == "vault.service_not_allowed"
        sealed = await auth.seal_installation_value("totp_seed", "usr_1", SecretBytes(b"seed"))
        assert (
            await auth.open_installation_value("totp_seed", "usr_1", sealed)
        ).get_secret_value() == b"seed"
        link = await harness.vault.seal_installation_value("email_link", "eml_1", SecretBytes(b"l"))
        assert (
            await code_of(auth.seal_installation_value("email_link", "eml_1", SecretBytes(b"l")))
            == "vault.service_not_allowed"
        )
        assert await code_of(auth.open_installation_value("email_link", "eml_1", link)) == (
            "vault.service_not_allowed"
        )
        # M1's report goes through oaf-auth, after it reads the scan version the same way, and is
        # recorded for m01 only: M13's own report (in-process) stays exactly as it was.
        await harness.vault.rotate_installation_key(op)
        scan = await auth.installation_scan_version()
        assert scan == await harness.vault.installation_scan_version() == 2
        await harness.vault.report_sealed_values("m13", {1: 4}, scanned_version=scan)

        async def pending() -> object:
            refused = await refusal(harness.vault.destroy_retired_installation_key(op, 1))
            assert refused.code == "vault.destroy_condition_not_met"
            return refused.details.get("pending")

        assert await pending() == {"m01": None, "m13": 4}
        await auth.report_sealed_values("m01", {1: 2}, scanned_version=scan)
        assert await pending() == {"m01": 2, "m13": 4}
        await auth.report_sealed_values("m01", {}, scanned_version=scan)
        assert await pending() == {"m13": 4}
        assert await code_of(auth.report_sealed_values("m13", {}, scanned_version=scan)) == (
            "vault.service_not_allowed"
        )
        assert await pending() == {"m13": 4}  # the refused report changed nothing
        # Nothing else is answered to oaf-auth, and no other service gets these answers.
        assert await code_of(auth.rotate_installation_key(None)) == "vault.service_not_allowed"
        row = await harness.lifecycle_row(op="create", target="", by="setup")
        assert await code_of(auth.create_tenant_key_for(None, row)) == "vault.service_not_allowed"
        triggers = harness.as_service("oaf-triggers")
        assert await code_of(triggers.read_installation_secret(sign_in)) == (
            "vault.service_not_allowed"
        )
        assert (
            await code_of(
                triggers.seal_installation_value("totp_seed", "usr_1", SecretBytes(b"seed"))
            )
            == "vault.service_not_allowed"
        )
        assert await code_of(triggers.installation_scan_version()) == "vault.service_not_allowed"
        assert await code_of(triggers.report_sealed_values("m01", {}, scanned_version=scan)) == (
            "vault.service_not_allowed"
        )

    # --- the sign-up key (T11-T17) ----------------------------------------------------------------

    async def test_secret_write_before_key_returns_tenant_key_pending(
        self, harness: M03VaultHarness
    ) -> None:
        signup = await harness.sign_up()
        ctx = await harness.context(signup.tenant_id, "session", "owner")
        refused = await refusal(harness.vault.create_secret(ctx, "k", api_key()))
        assert (refused.code, refused.status) == ("vault.tenant_key_pending", 409)
        await harness.run_key_worker()
        assert (await harness.vault.create_secret(ctx, "k", api_key())).name == "k"

    async def test_vault_health_counts_pending_signup_keys_over_five_minutes(
        self, harness: M03VaultHarness
    ) -> None:
        async def pending() -> int:
            return (await harness.vault.vault_health()).pending_signup_keys_over_5_min

        await harness.sign_up()
        await harness.advance(timedelta(minutes=4, seconds=59))
        assert await pending() == 0
        await harness.sign_up()  # newer: under five minutes for the whole test
        await harness.advance(timedelta(seconds=2))
        assert await pending() == 1
        await harness.run_key_worker()
        assert await pending() == 0

    async def test_signup_key_created_once_after_commit_and_retry_is_idempotent(
        self, harness: M03VaultHarness
    ) -> None:
        signup = await harness.sign_up()
        auth = harness.as_service("oaf-auth")
        assert await auth.create_tenant_key_for_signup(signup.lifecycle_id) == "created"
        assert await harness.tenant_key_versions(signup.tenant_id) == [1]
        assert await harness.lifecycle_key_state(signup.lifecycle_id) == "key_created"
        ctx = await harness.context(signup.tenant_id, "session", "owner")
        s = await harness.vault.create_secret(ctx, "k", api_key())
        retry = await auth.create_tenant_key_for_signup(signup.lifecycle_id)
        assert retry == "already_created"  # a retry is not an error
        await harness.run_key_worker()  # the durable job finds the work done
        assert await harness.tenant_key_versions(signup.tenant_id) == [1]
        assert await harness.key_job_states(signup.lifecycle_id) == []
        # The key the secret was written under is still the one in use: nothing was re-keyed.
        assert plain(await harness.for_module("M4").use_secret(ctx, s.id, "k")) == {
            "api_key": PLANT
        }
        # The operation is answered to oaf-auth only.
        other = await harness.sign_up()
        for service in ("oaf-triggers", "oaf-runner", "oaf-orchestrator"):
            assert (
                await code_of(
                    harness.as_service(service).create_tenant_key_for_signup(other.lifecycle_id)
                )
                == "vault.service_not_allowed"
            ), service
        assert await harness.tenant_key_versions(other.tenant_id) == []

    async def test_signup_key_stored_only_via_its_pending_lifecycle_row(
        self, harness: M03VaultHarness
    ) -> None:
        auth = harness.as_service("oaf-auth")
        signup = await harness.sign_up()
        # A tenant id is not a lifecycle row.
        assert await code_of(auth.create_tenant_key_for_signup(signup.tenant_id)) == (
            "vault.lifecycle_row_invalid"
        )
        # A key wrapped under a master key that is no longer active is refused; the row waits.
        old_key = await harness.active_master_key()
        await harness.vault.start_master_rotation(await harness.operator())
        assert (
            await code_of(
                harness.store_signup_key(
                    signup.lifecycle_id, wrapped_for=signup.tenant_id, master_key_id=old_key
                )
            )
            == "vault.rotation_in_progress"
        )
        assert await harness.lifecycle_key_state(signup.lifecycle_id) == "pending_key"
        assert await harness.tenant_key_versions(signup.tenant_id) == []
        # Control: wrapped for the row's tenant under the active key, it is stored and opens.
        assert (
            await harness.store_signup_key(signup.lifecycle_id, wrapped_for=signup.tenant_id)
            == "created"
        )
        assert await harness.tenant_key_versions(signup.tenant_id) == [1]
        assert await harness.tenant_key_opens(signup.tenant_id)
        assert await harness.lifecycle_key_state(signup.lifecycle_id) == "key_created"

    async def test_signup_key_refused_for_deleted_tenant_and_non_signup_or_earlier_transaction_rows(
        self, harness: M03VaultHarness
    ) -> None:
        auth = harness.as_service("oaf-auth")
        deleted = await harness.sign_up()
        await harness.delete_tenant(deleted.tenant_id)
        assert await code_of(auth.create_tenant_key_for_signup(deleted.lifecycle_id)) == (
            "vault.tenant_deleted"
        )
        assert await harness.tenant_key_versions(deleted.tenant_id) == []
        for by in ("setup", "publisher"):
            row = await harness.lifecycle_row(
                op="create", target="", by=by, current_transaction=False
            )
            assert await code_of(auth.create_tenant_key_for_signup(row)) == (
                "vault.lifecycle_row_invalid"
            ), by
            assert await harness.tenant_key_versions(await harness.lifecycle_target(row)) == [], by
        live = await harness.sign_up()
        delete_row = await harness.lifecycle_row(op="delete", target=live.tenant_id, by="signup")
        assert await code_of(auth.create_tenant_key_for_signup(delete_row)) == (
            "vault.lifecycle_row_invalid"
        )
        # Control: a live tenant's own sign-up row, from an earlier transaction, is accepted.
        assert await auth.create_tenant_key_for_signup(live.lifecycle_id) == "created"
        assert await harness.tenant_key_versions(live.tenant_id) == [1]

    async def test_signup_key_second_use_and_concurrent_race_return_already_created(
        self, harness: M03VaultHarness
    ) -> None:
        auth = harness.as_service("oaf-auth")
        raced = await harness.sign_up()
        fast, _ = await asyncio.gather(
            auth.create_tenant_key_for_signup(raced.lifecycle_id), harness.run_key_worker()
        )
        assert fast in ("created", "already_created")
        assert await harness.tenant_key_versions(raced.tenant_id) == [1]
        assert await harness.lifecycle_key_state(raced.lifecycle_id) == "key_created"
        assert (
            await harness.store_signup_key(raced.lifecycle_id, wrapped_for=raced.tenant_id)
            == "already_created"
        )
        assert await harness.tenant_key_versions(raced.tenant_id) == [1]
        assert await auth.create_tenant_key_for_signup(raced.lifecycle_id) == "already_created"
        assert await harness.tenant_key_versions(raced.tenant_id) == [1]
        # Two fast-path calls racing each other: exactly one creates, the other is told so.
        twin = await harness.sign_up()
        outcomes = await asyncio.gather(
            auth.create_tenant_key_for_signup(twin.lifecycle_id),
            auth.create_tenant_key_for_signup(twin.lifecycle_id),
        )
        assert sorted(outcomes) == ["already_created", "created"]
        assert await harness.tenant_key_versions(twin.tenant_id) == [1]

    async def test_dequeue_returns_tenant_from_row_and_create_rederives_it(
        self, harness: M03VaultHarness
    ) -> None:
        mine, other = await harness.sign_up(), await harness.sign_up()
        dequeued = {await harness.dequeue_key_job(), await harness.dequeue_key_job()}
        assert dequeued == {
            (mine.lifecycle_id, mine.tenant_id),
            (other.lifecycle_id, other.tenant_id),
        }
        # A key wrapped for the other tenant, handed in with this row, lands under this row's tenant
        # and never opens.
        await harness.store_signup_key(mine.lifecycle_id, wrapped_for=other.tenant_id)
        assert await harness.tenant_key_versions(mine.tenant_id) == [1]
        assert await harness.tenant_key_versions(other.tenant_id) == []
        assert await harness.tenant_key_opens(mine.tenant_id) is False
        # Control: wrapped for the row's own tenant, it opens.
        await harness.store_signup_key(other.lifecycle_id, wrapped_for=other.tenant_id)
        assert await harness.tenant_key_opens(other.tenant_id) is True

    async def test_tenant_deleted_is_terminal_job_cancelled_and_not_counted(
        self, harness: M03VaultHarness
    ) -> None:
        gone, waiting = await harness.sign_up(), await harness.sign_up()
        await harness.delete_tenant(gone.tenant_id)
        await harness.advance(timedelta(minutes=6))
        assert (await harness.vault.vault_health()).pending_signup_keys_over_5_min == 1
        assert await harness.dequeue_key_job() == (waiting.lifecycle_id, waiting.tenant_id)
        assert await harness.dequeue_key_job() is None  # the deleted tenant's job is never leased
        assert await harness.key_job_states(gone.lifecycle_id) == ["cancelled"]
        await harness.advance(timedelta(hours=1))  # the lease lapses; the worker retakes it
        assert await harness.run_key_worker() == 1
        assert await harness.tenant_key_versions(waiting.tenant_id) == [1]
        assert await harness.key_job_states(gone.lifecycle_id) == ["cancelled"]
        assert await harness.tenant_key_versions(gone.tenant_id) == []
        assert await harness.lifecycle_key_state(gone.lifecycle_id) == "pending_key"
        assert (await harness.vault.vault_health()).pending_signup_keys_over_5_min == 0

    async def test_restore_before_key_enqueues_fresh_key_job(
        self, harness: M03VaultHarness
    ) -> None:
        signup = await harness.sign_up()
        await harness.delete_tenant(signup.tenant_id)
        await harness.run_key_worker()
        assert await harness.key_job_states(signup.lifecycle_id) == ["cancelled"]
        await harness.restore_tenant(signup.tenant_id)
        assert sorted(await harness.key_job_states(signup.lifecycle_id)) == [
            "cancelled",
            "queued",
        ]
        assert await harness.run_key_worker() == 1
        assert await harness.tenant_key_versions(signup.tenant_id) == [1]
        assert await harness.lifecycle_key_state(signup.lifecycle_id) == "key_created"
        ctx = await harness.context(signup.tenant_id, "session", "owner")
        assert (await harness.vault.create_secret(ctx, "k", api_key())).name == "k"

    # --- REAL_ONLY: roles, grants, definers, the key file, the log scan ---

    async def test_oaf_auth_has_no_grant_on_any_m03_function(
        self, harness: M03VaultRealHarness
    ) -> None:
        functions = await harness.m03_functions()
        assert "m03_vault.create_tenant_key_for(uuid, bytea, text)" in functions
        assert [f for f in functions if await harness.role_can_execute("oaf_auth", f)] == []

    async def test_create_signup_tenant_key_executable_only_by_vault_service_login(
        self, harness: M03VaultRealHarness
    ) -> None:
        fn = "m03_vault.create_signup_tenant_key(uuid, bytea, text)"
        for role in ("oaf_app", "oaf_auth", "oaf_worker"):
            assert not await harness.role_can_execute(role, fn), role
        assert await harness.role_can_execute("oaf_vault_service", fn)

    async def test_vault_service_login_has_only_its_two_executes(
        self, harness: M03VaultRealHarness
    ) -> None:
        summary = await harness.role_summary("oaf_vault_service")
        assert set(summary["attributes"]) >= {
            "LOGIN",
            "NOSUPERUSER",
            "NOBYPASSRLS",
            "NOCREATEDB",
            "NOCREATEROLE",
        }
        assert (summary["member_of"], summary["members"], summary["owns"]) == ([], [], [])
        assert sorted(summary["privileges"]) == [
            "EXECUTE m03_vault.create_signup_tenant_key(uuid, bytea, text)",
            "EXECUTE m03_vault.dequeue_tenant_key_job()",
        ]
        assert not await harness.role_can_execute("oaf_vault_service", "oaf.dequeue_job()")

    async def test_job_owner_statements_touch_only_create_tenant_key_rows(
        self, harness: M03VaultRealHarness
    ) -> None:
        planted = await harness.plant_job("send_email")
        before = await harness.job_row(planted)
        signup = await harness.sign_up()
        assert await harness.dequeue_key_job() == (signup.lifecycle_id, signup.tenant_id)
        assert await harness.dequeue_key_job() is None
        assert await harness.job_row(planted) == before

    async def test_key_worker_dequeues_only_create_tenant_key_jobs_and_mints_nothing(
        self, harness: M03VaultRealHarness
    ) -> None:
        planted = await harness.plant_job("send_email")
        before, minted = await harness.job_row(planted), await harness.minted_credential_count()
        signup = await harness.sign_up()
        assert await harness.run_key_worker() == 1
        assert await harness.tenant_key_versions(signup.tenant_id) == [1]
        assert await harness.job_row(planted) == before
        assert await harness.minted_credential_count() == minted

    async def test_signup_key_created_by_job_when_oaf_auth_dies_after_commit(
        self, harness: M03VaultRealHarness
    ) -> None:
        signup = await harness.kill_auth_after_signup_commit()
        assert await harness.tenant_key_versions(signup.tenant_id) == []
        assert await harness.run_key_worker() == 1
        assert await harness.tenant_key_versions(signup.tenant_id) == [1]
        assert await harness.lifecycle_key_state(signup.lifecycle_id) == "key_created"

    async def test_installation_secret_unreadable_by_tenant_roles(
        self, harness: M03VaultRealHarness
    ) -> None:
        for role in ("oaf_app", "oaf_auth", "oaf_worker"):
            for table in ("m03_vault.installation_secrets", "m03_vault.installation_keys"):
                assert not await harness.role_can_select(role, table), (role, table)
        for role in ("oaf_app", "oaf_auth"):
            assert not await harness.role_can_execute(role, "oaf.read_installation_secret(uuid)")
            assert not await harness.role_can_execute(role, "oaf.read_installation_key(integer)")

    async def test_missing_key_file_fails_closed_and_never_generates_a_key(
        self, harness: M03VaultRealHarness
    ) -> None:
        ctx = await harness.context(await harness.tenant_with_key(), "session", "admin")
        files = await harness.key_volume_files()
        missing = await harness.remove_key_file_and_reboot()
        assert await code_of(harness.vault.create_secret(ctx, "k", api_key())) == (
            "vault.unavailable"
        )
        health = await harness.vault.vault_health()
        assert (health.key_file_ok, health.missing_key_id) == (False, missing)
        assert await code_of(harness.vault.create_initial_master_key()) == (
            "vault.master_key_exists"
        )
        assert set(await harness.key_volume_files()) <= set(files)

    async def test_sealed_backup_stored_at_confirmation_on_key_volume_and_removed_on_destroy(
        self, harness: M03VaultRealHarness
    ) -> None:
        op = await harness.operator()
        old_key = await harness.active_master_key()
        sealed = await harness.vault.export_sealed_backup(op, old_key, PASSPHRASE)
        assert f"{old_key}.sealed" not in await harness.key_volume_files()
        await harness.vault.confirm_backup(op, sealed, PASSPHRASE)
        assert f"{old_key}.sealed" in await harness.key_volume_files()
        assert await harness.key_volume_mode(f"{old_key}.sealed") == 0o600
        await harness.vault.start_master_rotation(op)
        new_key = await harness.active_master_key()
        new_sealed = await harness.vault.export_sealed_backup(op, new_key, PASSPHRASE)
        await harness.vault.confirm_backup(op, new_sealed, PASSPHRASE)
        await harness.advance(timedelta(days=3650))
        await harness.vault.destroy_retired_master_key(op, old_key)
        assert f"{old_key}.sealed" not in await harness.key_volume_files()

    async def test_log_scan_finds_no_planted_value_including_log_exception(
        self, harness: M03VaultRealHarness
    ) -> None:
        ctx = await harness.context(await harness.tenant_with_key(), "session", "admin")
        s = await harness.vault.create_secret(ctx, "k", api_key())
        await harness.for_module("M4").use_secret(ctx, s.id, "key_test")
        try:
            raise RuntimeError(PLANT)
        except RuntimeError:
            logging.getLogger("oaf").exception("boom")
        logs = await harness.captured_logs()
        assert "boom" in logs and PLANT not in logs

    async def test_kms_blob_with_other_key_id_reported_damaged(
        self, harness: M03VaultRealHarness
    ) -> None:
        tenant = await harness.tenant_with_key()
        await harness.plant_kms_blob_from_other_key(tenant)
        progress = await harness.vault.start_master_rotation(await harness.operator())
        assert progress.damaged_rows == 1

    async def test_tenant_key_for_refuses_lifecycle_row_from_other_transaction(
        self, harness: M03VaultRealHarness
    ) -> None:
        row = await harness.lifecycle_row_committed_earlier(op="create", target="")
        assert await code_of(harness.vault.create_tenant_key_for(None, row)) == (
            "vault.lifecycle_row_invalid"
        )

    # --- phase 2: file keys (ADR 0006 rules 5, 9; A2) -----------------------------------------

    async def test_file_key_create_unwrap_delete_list(self, harness: M03VaultHarness) -> None:
        tenant = await harness.tenant_with_key()
        ctx = await harness.context(tenant, "session", "admin")
        other = await harness.context(await harness.tenant_with_key(), "session", "admin")
        a, b = new_file_id(), new_file_id()
        made = await harness.vault.create_file_key(ctx, a)
        assert made.file_id == a and len(made.key.get_secret_value()) == 32
        assert (await harness.vault.unwrap_file_key(ctx, a)).key == made.key
        assert await code_of(harness.vault.create_file_key(ctx, a)) == "vault.file_key_exists"
        await harness.vault.create_file_key(ctx, b)
        # Another tenant's row is invisible: the same answer as a file that has no key.
        assert await code_of(harness.vault.unwrap_file_key(other, a)) == "vault.file_key_not_found"

        handles = await _all_file_keys(harness, ctx, FAR_FUTURE)
        assert {h.file_id for h in handles} == {a, b}
        # Ids and times only: never key material (ADR 0006 rule 5).
        assert all(set(h.model_dump()) == {"file_id", "created_at"} for h in handles)
        assert await _all_file_keys(harness, ctx, FAR_PAST) == []
        assert await _all_file_keys(harness, other, FAR_FUTURE) == []

        await harness.vault.delete_file_key(ctx, a)
        assert await code_of(harness.vault.unwrap_file_key(ctx, a)) == "vault.file_key_not_found"
        assert [h.file_id for h in await _all_file_keys(harness, ctx, FAR_FUTURE)] == [b]

    async def test_file_keys_admit_job_credential(self, harness: M03VaultHarness) -> None:
        """M18's sweeps run as jobs (A2): a job reaches its own tenant's file keys every way."""
        tenant = await harness.tenant_with_key()
        admin = await harness.context(tenant, "session", "admin")
        job = await harness.context(tenant, "job")
        stored, swept = new_file_id(), new_file_id()
        key = await harness.vault.create_file_key(admin, stored)
        assert (await harness.vault.unwrap_file_key(job, stored)).key == key.key
        await harness.vault.create_file_key(job, swept)
        assert {h.file_id for h in await _all_file_keys(harness, job, FAR_FUTURE)} == {
            stored,
            swept,
        }
        await harness.vault.delete_file_key(job, swept)
        assert await code_of(harness.vault.unwrap_file_key(admin, swept)) == (
            "vault.file_key_not_found"
        )

    async def test_deleted_tenant_file_keys_do_not_unwrap(self, harness: M03VaultHarness) -> None:
        gone, kept = await harness.tenant_with_key(), await harness.tenant_with_key()
        owner = await harness.context(gone, "session", "owner")
        other = await harness.context(kept, "session", "owner")
        doomed, survivor = new_file_id(), new_file_id()
        await harness.vault.create_file_key(owner, doomed)
        key = await harness.vault.create_file_key(other, survivor)
        await harness.vault.destroy_tenant_keys(owner)
        job = await harness.context(gone, "job")  # what M18's sweeper would hold
        assert await code_of(harness.vault.unwrap_file_key(job, doomed)) == (
            "vault.file_key_not_found"
        )
        assert (await harness.vault.unwrap_file_key(other, survivor)).key == key.key

    async def test_tenant_key_rotation_rewraps_file_keys_without_touching_bytes(
        self, harness: M03VaultHarness
    ) -> None:
        """The data key survives the rotation unchanged, so bytes already written under it still
        open, and the old tenant-key version goes: ``file_keys`` references it ``ON DELETE
        RESTRICT``, so it can only go once every file key has been re-wrapped under the new one."""
        tenant = await harness.tenant_with_key()
        admin = await harness.context(tenant, "session", "admin")
        files = [new_file_id() for _ in range(3)]
        before = {f: (await harness.vault.create_file_key(admin, f)).key for f in files}
        assert await harness.tenant_key_versions(tenant) == [1]
        await harness.vault.rotate_tenant_key(admin)
        assert await harness.tenant_key_versions(tenant) == [2]
        after = {f: (await harness.vault.unwrap_file_key(admin, f)).key for f in files}
        assert after == before

    # --- phase 2: the run's credentials (ADR 0019; rulings R22, R37) ---------------------------

    async def test_broker_lookup_only_for_bound_connection(self, harness: M03VaultHarness) -> None:
        tenant = await harness.tenant_with_key()
        admin = await harness.context(tenant, "session", "admin")
        secret = await harness.vault.create_secret(admin, "k", api_key())
        run, other_run = await harness.context(tenant, "run"), await harness.context(tenant, "run")
        await harness.bind_to_run(run, "con_planted_a", secret.id)

        value = await harness.vault.credential_for_broker(run, "con_planted_a")
        assert plain(value) == {"api_key": PLANT}
        assert [(r.secret, r.run) for r in harness.reads()] == [(secret.id, run.actor.id)]
        refused = {
            "unbound connection": harness.vault.credential_for_broker(run, "con_planted_b"),
            "another run's binding": harness.vault.credential_for_broker(
                other_run, "con_planted_a"
            ),
        }
        for why, call in refused.items():
            assert await code_of(call) == "vault.not_bound_to_run", why
        assert await code_of(harness.vault.credential_for_broker(admin, "con_planted_a")) == (
            "auth.credential_kind_not_accepted"
        )
        assert len(harness.reads()) == 1  # a refusal reads nothing

    async def test_broker_reads_mcp_secret_only_for_servers_its_run_pins(
        self, harness: M03VaultHarness
    ) -> None:
        """oaf-kernel#192: route kind ``mcp``. The pinned server's connection's secret, and for
        anything else the one ``vault.not_bound_to_run``: a server the run does not pin, another
        run's pin, and a pinned server whose host the connection does not admit (R29). Checked
        on every call against the current state: a host removed or a server deleted after an
        admitted call is refused on the next."""
        tenant = await harness.tenant_with_key()
        admin = await harness.context(tenant, "session", "admin")
        secret = await harness.vault.create_secret(admin, "mcp", api_key())
        run, other_run = await harness.context(tenant, "run"), await harness.context(tenant, "run")
        pinned, outside, unpinned = ("mcps_" + c * 32 for c in "abc")
        await harness.pin_mcp_server(run, pinned, secret.id)
        await harness.pin_mcp_server(run, outside, secret.id, host_allowed=False)

        value = await harness.vault.credential_for_broker_mcp(run, pinned)
        assert plain(value) == {"api_key": PLANT}
        assert [(r.secret, r.run) for r in harness.reads()] == [(secret.id, run.actor.id)]
        refused = {
            "not pinned": harness.vault.credential_for_broker_mcp(run, unpinned),
            "another run's pin": harness.vault.credential_for_broker_mcp(other_run, pinned),
            "host outside secret_hosts": harness.vault.credential_for_broker_mcp(run, outside),
        }
        for why, call in refused.items():
            assert await code_of(call) == "vault.not_bound_to_run", why
        assert await code_of(harness.vault.credential_for_broker_mcp(admin, pinned)) == (
            "auth.credential_kind_not_accepted"
        )
        assert len(harness.reads()) == 1  # a refusal reads nothing
        # Admitted once, then the state changes: the next call reads it again.
        second = "mcps_" + "d" * 32
        await harness.pin_mcp_server(run, second, secret.id)
        assert plain(await harness.vault.credential_for_broker_mcp(run, second)) == {
            "api_key": PLANT
        }
        await harness.remove_mcp_host(second)
        assert await code_of(harness.vault.credential_for_broker_mcp(run, second)) == (
            "vault.not_bound_to_run"
        )
        assert plain(await harness.vault.credential_for_broker_mcp(run, pinned)) == {
            "api_key": PLANT
        }
        await harness.withdraw_mcp_server(pinned)
        assert await code_of(harness.vault.credential_for_broker_mcp(run, pinned)) == (
            "vault.not_bound_to_run"
        )

    async def test_broker_reads_provider_key_only_for_runs_pinned_to_it(
        self, harness: M03VaultHarness
    ) -> None:
        tenant = await harness.tenant_with_key()
        pinned = await harness.provider_key(tenant, "prv_planted_a")
        await harness.provider_key(tenant, "prv_planted_b")
        run, other_run = await harness.context(tenant, "run"), await harness.context(tenant, "run")
        await harness.pin_provider(run, "prv_planted_a", pinned)

        value = await harness.vault.credential_for_broker_provider(
            run, run.actor.id, "prv_planted_a"
        )
        assert plain(value) == {"api_key": PLANT}
        unpinned = harness.vault.credential_for_broker_provider(run, run.actor.id, "prv_planted_b")
        assert await code_of(unpinned) == "vault.provider_not_bound_to_run"
        not_mine = harness.vault.credential_for_broker_provider(
            run, other_run.actor.id, "prv_planted_a"
        )
        assert await code_of(not_mine) == "auth.forbidden"
        theirs = harness.vault.credential_for_broker_provider(
            other_run, other_run.actor.id, "prv_planted_a"
        )
        assert await code_of(theirs) == "vault.provider_not_bound_to_run"
        assert [r.run for r in harness.reads() if r.secret == pinned] == [run.actor.id]

    async def test_injection_only_for_enters_the_box_connection(
        self, harness: M03VaultHarness
    ) -> None:
        tenant = await harness.tenant_with_key()
        admin = await harness.context(tenant, "session", "admin")
        secret = await harness.vault.create_secret(admin, "k", api_key())
        run = await harness.context(tenant, "run")
        await harness.bind_to_run(run, "con_planted_in", secret.id, enters_box=True)
        await harness.bind_to_run(run, "con_planted_out", secret.id)

        injected = await harness.vault.injection_for_run(
            run, "con_planted_in", on_remote_runner=False
        )
        assert plain(injected) == {"api_key": PLANT}
        kept_out = harness.vault.injection_for_run(run, "con_planted_out", on_remote_runner=False)
        assert await code_of(kept_out) == "vault.not_injectable"
        # The same secret is still reachable the brokered way: the refusal is the mark, not
        # the secret.
        assert plain(await harness.vault.credential_for_broker(run, "con_planted_out")) == {
            "api_key": PLANT
        }

    async def test_injection_refused_for_remote_runner(self, harness: M03VaultHarness) -> None:
        tenant = await harness.tenant_with_key()
        admin = await harness.context(tenant, "session", "admin")
        secret = await harness.vault.create_secret(admin, "k", api_key())
        run = await harness.context(tenant, "run")
        await harness.bind_to_run(run, "con_planted_in", secret.id, enters_box=True)
        remote = harness.vault.injection_for_run(run, "con_planted_in", on_remote_runner=True)
        assert await code_of(remote) == "vault.no_injection_on_remote_runner"
        assert harness.reads() == []

    # --- phase 3: minted tokens (6.3) ------------------------------------------------------------

    async def _minting_run(
        self, harness: M03VaultHarness, tenant: str, connection_id: str = "con_planted_oauth"
    ) -> TenantContext:
        """A run with an OAuth-style connection bound, whose secret M3 can mint from."""
        admin = await harness.context(tenant, "session", "admin")
        secret = await harness.vault.create_secret(admin, f"oauth-{new_id('con')}", api_key())
        run = await harness.context(tenant, "run")
        await harness.bind_to_run(run, connection_id, secret.id)
        return run

    async def test_minted_credential_expires_within_one_hour(
        self, harness: M03VaultHarness
    ) -> None:
        tenant = await harness.tenant_with_key()
        run = await self._minting_run(harness, tenant)
        minted = await harness.vault.mint_for_run(run, "con_planted_oauth")
        now = await harness.clock()
        assert now < minted.expires_at <= now + timedelta(hours=1)
        # The token is a value of its own, never the stored secret, and never printed.
        assert minted.value.get_secret_value() not in (PLANT, "")
        assert minted.value.get_secret_value() not in repr(minted)
        [(_, recorded, revoked)] = await harness.minted_tokens(run.actor.id)
        assert (recorded, revoked) == (minted.expires_at, None)

    async def test_minted_tokens_revoked_at_run_end(self, harness: M03VaultHarness) -> None:
        tenant = await harness.tenant_with_key()
        run = await self._minting_run(harness, tenant)
        other = await self._minting_run(harness, tenant)
        for _ in range(2):
            await harness.vault.mint_for_run(run, "con_planted_oauth")
        await harness.vault.mint_for_run(other, "con_planted_oauth")
        # Only the run itself ends its own tokens.
        theirs = harness.vault.revoke_minted_for_run(run, other.actor.id)
        assert await code_of(theirs) == "auth.forbidden"
        await harness.vault.revoke_minted_for_run(run, run.actor.id)
        mine = await harness.minted_tokens(run.actor.id)
        assert len(mine) == 2 and all(revoked is not None for _, _, revoked in mine)
        assert [revoked for _, _, revoked in await harness.minted_tokens(other.actor.id)] == [None]

    async def test_mint_failure_emits_needs_attention(self, harness: M03VaultHarness) -> None:
        tenant = await harness.tenant_with_key()
        run = await self._minting_run(harness, tenant)
        await harness.break_connection("con_planted_oauth")
        failed = harness.vault.mint_for_run(run, "con_planted_oauth")
        assert await code_of(failed) == "vault.connection_needs_attention"
        [event] = [e for e in harness.events() if e.type == "vault.secret.mint_failed"]
        assert event.tenant_id == tenant
        assert (event.payload["connection_id"], event.payload["run_id"]) == (
            "con_planted_oauth",
            run.actor.id,
        )
        assert event.payload["reason_key"] == "vault.connection_needs_attention"
        assert await harness.minted_tokens(run.actor.id) == []
        assert not leaks(list(harness.events()), PLANT)

    async def test_tenant_key_rotation_reencrypts_minted_tokens_and_publisher_keys(
        self, harness: M03VaultHarness
    ) -> None:
        # The minted half (phase 3); publisher keys join this test in phase 5 (P3S-1).
        tenant = await harness.tenant_with_key()
        admin = await harness.context(tenant, "session", "admin")
        run = await self._minting_run(harness, tenant)
        await harness.vault.mint_for_run(run, "con_planted_oauth")
        await harness.vault.revoke_minted_for_run(run, run.actor.id)
        live = await self._minting_run(harness, tenant)
        await harness.vault.mint_for_run(live, "con_planted_oauth")
        before = await harness.tenant_key_versions(tenant)
        progress = await harness.vault.rotate_tenant_key(admin)
        assert (progress.rows_left, progress.damaged_rows) == (0, 0)
        [new] = await harness.tenant_key_versions(tenant)  # nothing still needs the old key
        assert new > max(before)
        for run_id in (run.actor.id, live.actor.id):
            assert [v for v, _, _ in await harness.minted_tokens(run_id)] == [new], run_id
        # Minting goes on under the new key.
        await harness.vault.mint_for_run(live, "con_planted_oauth")
        assert {v for v, _, _ in await harness.minted_tokens(live.actor.id)} == {new}

    # --- phase 3: the installation root (P3S-1) ---------------------------------------------------

    async def test_root_public_key_returned_and_private_half_never(
        self, harness: M03VaultHarness
    ) -> None:
        signing = harness.root_signing()
        key_id, public = await signing.installation_root_public_key()
        assert key_id and len(public) == 32  # an Ed25519 public key (ADR 0018)
        # Stable: the same root on every call, so it can be pinned.
        assert await signing.installation_root_public_key() == (key_id, public)
        op = await harness.operator()
        signature = await signing.sign(op, "installation_root", key_id, b"\x01" * 32)
        Ed25519PublicKey.from_public_bytes(public).verify(signature, b"\x01" * 32)

    async def test_sign_never_returns_a_key(self, harness: M03VaultHarness) -> None:
        # Scope ``installation_root`` (phase 3); scope ``publisher`` joins in phase 5 (P3S-1).
        signing = harness.root_signing()
        key_id, public = await signing.installation_root_public_key()
        op = await harness.operator()
        digest = hashlib.sha256(b"revocation list v1").digest()
        signature = await signing.sign(op, "installation_root", key_id, digest)
        assert len(signature) == 64  # a bare Ed25519 signature, nothing else
        Ed25519PublicKey.from_public_bytes(public).verify(signature, digest)
        # Only the installation operator signs with the root; a tenant owner may not.
        tenant = await harness.tenant_with_key()
        owner = await harness.context(tenant, "session", "owner")
        refused = signing.sign(owner, "installation_root", key_id, digest)
        assert await code_of(refused) == "auth.forbidden"
        unknown = signing.sign(op, "installation_root", "sgk_planted_unknown", digest)
        assert await code_of(unknown) == "vault.signing_key_not_found"
        # Audited in the installation stream (the refused calls are not).
        [entry] = [e for e in harness.audit() if e.target_id == key_id]
        assert (entry.scope, entry.tenant_id) == ("installation", None)

    # --- phase 2: webhook signatures (ruling R24) and use_secret's callers (R4, R6) -------------

    async def test_verify_webhook_signature_only_for_secret_bound_to_that_endpoint(
        self, harness: M03VaultHarness
    ) -> None:
        tenant = await harness.tenant_with_key()
        admin = await harness.context(tenant, "session", "admin")
        endpoint, elsewhere = ENDPOINT, ELSEWHERE
        bound = await harness.vault.create_secret(
            admin, "hook", api_key(WEBHOOK_PLANT), purpose="webhook_signing", bound_ref=endpoint
        )
        general = await harness.vault.create_secret(admin, "plain", api_key(WEBHOOK_PLANT))
        triggers = harness.as_service("oaf-triggers")
        good, bad = _mac(WEBHOOK_PLANT, MESSAGE), _mac("whsec-other", MESSAGE)

        assert await triggers.verify_webhook_signature(
            bound.id, endpoint, "hmac-sha256", MESSAGE, good, tenant_id=tenant
        )
        assert not await triggers.verify_webhook_signature(
            bound.id, endpoint, "hmac-sha256", MESSAGE, bad, tenant_id=tenant
        )
        # Every non-match is the same ``False`` a wrong signature gets: no answer with no
        # credential says which handles exist (oaf-api#429 review).
        refused = {
            "another endpoint": triggers.verify_webhook_signature(
                bound.id, elsewhere, "hmac-sha256", MESSAGE, good, tenant_id=tenant
            ),
            "another purpose": triggers.verify_webhook_signature(
                general.id, endpoint, "hmac-sha256", MESSAGE, good, tenant_id=tenant
            ),
            "never issued": triggers.verify_webhook_signature(
                new_id("sec"), endpoint, "hmac-sha256", MESSAGE, good, tenant_id=tenant
            ),
            "empty signature": triggers.verify_webhook_signature(
                bound.id, endpoint, "hmac-sha256", MESSAGE, b"", tenant_id=tenant
            ),
            "over-long signature": triggers.verify_webhook_signature(
                bound.id, endpoint, "hmac-sha256", MESSAGE, good + b"\x00" * 40, tenant_id=tenant
            ),
            "not an endpoint id": triggers.verify_webhook_signature(
                bound.id, "trg_not_a_uuid", "hmac-sha256", MESSAGE, good, tenant_id=tenant
            ),
        }
        for why, call in refused.items():
            assert await call is False, why
        for service in ("oaf-auth", "oaf-runner", "oaf-orchestrator"):
            other = harness.as_service(service).verify_webhook_signature(
                bound.id, endpoint, "hmac-sha256", MESSAGE, good, tenant_id=tenant
            )
            assert await code_of(other) == "vault.service_not_allowed", service
        # Four checks found the secret (good, bad, empty, over-long); the others found nothing.
        reads = [(r.secret, r.service, r.reason) for r in harness.reads()]
        assert reads == [(bound.id, "oaf-triggers", "webhook_signature")] * 4

    async def test_verify_webhook_signature_never_returns_the_secret(
        self, harness: M03VaultHarness
    ) -> None:
        tenant = await harness.tenant_with_key()
        admin = await harness.context(tenant, "session", "admin")
        endpoint = ENDPOINT
        bound = await harness.vault.create_secret(
            admin, "hook", api_key(WEBHOOK_PLANT), purpose="webhook_signing", bound_ref=endpoint
        )
        triggers = harness.as_service("oaf-triggers")
        answer = await triggers.verify_webhook_signature(
            bound.id,
            endpoint,
            "hmac-sha256",
            MESSAGE,
            _mac(WEBHOOK_PLANT, MESSAGE),
            tenant_id=tenant,
        )
        assert answer is True  # a yes or no, nothing else
        # The service has no other door to the value either.
        assert await code_of(triggers.read_installation_secret(bound.id)) == (
            "vault.service_not_allowed"
        )
        traces = [
            *map(repr, harness.reads()),
            *map(repr, harness.audit()),
            *map(repr, harness.events()),
        ]
        assert all(WEBHOOK_PLANT not in t for t in traces)

    # --- oaf-api#429: M11's own signing secrets (WebhookSecrets) -----------------------------

    async def test_webhook_secret_rotation_verifies_old_and_new_until_the_old_is_deleted(
        self, harness: M03VaultHarness
    ) -> None:
        """oaf-triggers' rotation is new, commit, retire: two secrets bound to one endpoint, each
        verifying by its own handle, until the old one is deleted; then only the new one does."""
        tenant = await harness.tenant_with_key()
        builder = await harness.context(tenant, "session", "builder")
        triggers = harness.as_service("oaf-triggers")
        old = await triggers.create_webhook_secret(
            builder, ENDPOINT, "webhook-signing-old", api_key("whsec-old-PLANT")
        )
        new = await triggers.create_webhook_secret(
            builder, ENDPOINT, "webhook-signing-new", api_key("whsec-new-PLANT")
        )
        old_mac, new_mac = _mac("whsec-old-PLANT", MESSAGE), _mac("whsec-new-PLANT", MESSAGE)

        async def verify(secret_id: str, mac: bytes) -> bool:
            return await triggers.verify_webhook_signature(
                secret_id, ENDPOINT, "hmac-sha256", MESSAGE, mac, tenant_id=tenant
            )

        assert await verify(old.id, old_mac) and await verify(new.id, new_mac)
        # Each handle answers for its own value only.
        assert not await verify(old.id, new_mac) and not await verify(new.id, old_mac)
        await triggers.delete_webhook_secret(builder, ENDPOINT, old.id)
        assert await verify(old.id, old_mac) is False  # as a wrong signature, never an error
        assert await verify(new.id, new_mac)
        assert await code_of(triggers.delete_webhook_secret(builder, ENDPOINT, old.id)) == (
            "vault.secret_not_found"
        )

    async def test_replaced_webhook_secret_verifies_with_the_new_value_only(
        self, harness: M03VaultHarness
    ) -> None:
        tenant = await harness.tenant_with_key()
        builder = await harness.context(tenant, "session", "builder")
        triggers = harness.as_service("oaf-triggers")
        made = await triggers.create_webhook_secret(
            builder, ENDPOINT, "webhook-signing", api_key("whsec-first-PLANT")
        )
        replaced = await triggers.replace_webhook_secret(
            builder, ENDPOINT, made.id, api_key("whsec-second-PLANT")
        )
        assert replaced.id == made.id and replaced.last_rotated_at is not None
        sig = triggers.verify_webhook_signature
        assert not await sig(
            made.id,
            ENDPOINT,
            "hmac-sha256",
            MESSAGE,
            _mac("whsec-first-PLANT", MESSAGE),
            tenant_id=tenant,
        )
        assert await sig(
            made.id,
            ENDPOINT,
            "hmac-sha256",
            MESSAGE,
            _mac("whsec-second-PLANT", MESSAGE),
            tenant_id=tenant,
        )

    async def test_webhook_secret_ops_reach_only_the_callers_own_webhook_secrets(
        self, harness: M03VaultHarness
    ) -> None:
        """Another tenant's handle and a secret of another purpose answer exactly as an id never
        issued; every credential kind but ``session`` and ``api_key`` is refused by kind; and no
        service but ``oaf-triggers`` reaches these operations. Nothing refused changed anything."""
        mine, theirs = await harness.tenant_with_key(), await harness.tenant_with_key()
        me = await harness.context(mine, "session", "builder")
        them = await harness.context(theirs, "session", "builder")
        admin = await harness.context(mine, "session", "admin")
        triggers = harness.as_service("oaf-triggers")
        their_hook = await triggers.create_webhook_secret(
            them, ENDPOINT, "webhook-signing", api_key("whsec-theirs-PLANT")
        )
        general = await harness.vault.create_secret(admin, "plain", api_key("sk-general"))
        my_hook = await triggers.create_webhook_secret(
            me, ENDPOINT, "webhook-signing", api_key("whsec-mine-PLANT")
        )
        other_endpoint = await triggers.create_webhook_secret(
            me, ELSEWHERE, "webhook-signing-b", api_key("whsec-b-PLANT")
        )
        for why, handle in {
            "another tenant's": their_hook.id,
            "another purpose": general.id,
            "never issued": new_id("sec"),
            # A request about ENDPOINT naming the secret of ELSEWHERE, in the same tenant.
            "another endpoint's": other_endpoint.id,
        }.items():
            replace = triggers.replace_webhook_secret(me, ENDPOINT, handle, api_key("x"))
            assert await code_of(replace) == "vault.secret_not_found", why
            delete = triggers.delete_webhook_secret(me, ENDPOINT, handle)
            assert await code_of(delete) == "vault.secret_not_found", why
        for kind in ALL_KINDS:
            if kind in ("session", "api_key"):
                continue
            c = await harness.context(mine, kind, "admin")
            calls: dict[str, Awaitable[object]] = {
                "create": triggers.create_webhook_secret(c, ELSEWHERE, "w2", api_key("x")),
                "replace": triggers.replace_webhook_secret(c, ENDPOINT, my_hook.id, api_key("x")),
                "delete": triggers.delete_webhook_secret(c, ENDPOINT, my_hook.id),
            }
            for op, call in calls.items():
                assert await code_of(call) == "auth.credential_kind_not_accepted", (kind, op)
        for service in ("oaf-auth", "oaf-runner", "oaf-orchestrator"):
            other = harness.as_service(service)
            assert await code_of(
                other.create_webhook_secret(me, ELSEWHERE, "w3", api_key("x"))
            ) == ("vault.service_not_allowed"), service
            assert await code_of(other.delete_webhook_secret(me, ENDPOINT, my_hook.id)) == (
                "vault.service_not_allowed"
            ), service
        # Not a uuid: no M11 endpoint id looks like this, so nothing is stored for it.
        assert await code_of(
            triggers.create_webhook_secret(me, "trg_not_a_uuid", "w4", api_key("x"))
        ) == ("request.validation")
        sig = triggers.verify_webhook_signature
        mac = _mac("whsec-theirs-PLANT", MESSAGE)
        assert await sig(their_hook.id, ENDPOINT, "hmac-sha256", MESSAGE, mac, tenant_id=theirs)
        mine_mac = _mac("whsec-mine-PLANT", MESSAGE)
        assert await sig(my_hook.id, ENDPOINT, "hmac-sha256", MESSAGE, mine_mac, tenant_id=mine)
        b_mac = _mac("whsec-b-PLANT", MESSAGE)
        assert await sig(
            other_endpoint.id, ELSEWHERE, "hmac-sha256", MESSAGE, b_mac, tenant_id=mine
        )
        # Another tenant's handle is just a ``False`` from the check too, at its own endpoint
        # included when the request names this tenant (the tenant boundary, oaf-api#429 review).
        assert (
            await sig(their_hook.id, ELSEWHERE, "hmac-sha256", MESSAGE, mac, tenant_id=mine)
            is False
        )
        assert (
            await sig(their_hook.id, ENDPOINT, "hmac-sha256", MESSAGE, mac, tenant_id=mine) is False
        )
        # With no tenant (oaf-triggers', whose A79 never answers one) the handle bound to the
        # endpoint is the check: each tenant's secret verifies at its own endpoint, and a handle
        # at another endpoint is still a ``False``.
        assert await sig(their_hook.id, ENDPOINT, "hmac-sha256", MESSAGE, mac)
        assert await sig(my_hook.id, ENDPOINT, "hmac-sha256", MESSAGE, mine_mac)
        assert await sig(their_hook.id, ELSEWHERE, "hmac-sha256", MESSAGE, mac) is False
        assert await sig(my_hook.id, ENDPOINT, "hmac-sha256", MESSAGE, mac) is False
        # A webhook secret is one value: any other shape is refused at create and replace.
        two = SecretValue(kind="key_value", fields={"a": SecretStr("x"), "b": SecretStr("y")})
        assert await code_of(triggers.create_webhook_secret(me, ELSEWHERE, "w5", two)) == (
            "vault.invalid_secret_value"
        )
        assert (
            await code_of(triggers.replace_webhook_secret(me, ENDPOINT, my_hook.id, two))
            == "vault.invalid_secret_value"
        )
        # The nil UUID names no endpoint.
        nil = "00000000-0000-0000-0000-000000000000"
        assert await code_of(triggers.create_webhook_secret(me, nil, "w6", api_key("x"))) == (
            "request.validation"
        )
        assert (await harness.vault.get_secret_meta(admin, general.id)).name == "plain"

    async def test_use_secret_allowed_for_m12_and_job_credentials(
        self, harness: M03VaultHarness
    ) -> None:
        """M12 signs outbound deliveries (R4) and background work runs as a job (R6): both are
        admitted, and each read is labelled with the module and the job that made it."""
        tenant = await harness.tenant_with_key()
        admin = await harness.context(tenant, "session", "admin")
        secret = await harness.vault.create_secret(admin, "k", api_key())
        job = await harness.context(tenant, "job")
        calls = (
            ("M12", admin, "webhook_delivery"),
            ("M12", job, "webhook_delivery"),
            ("M11", job, "watcher_poll"),
            ("M5", job, "oauth_refresh"),
        )
        for module, ctx, reason in calls:
            used = await harness.for_module(module).use_secret(ctx, secret.id, reason)
            assert plain(used) == {"api_key": PLANT}, (module, ctx.credential)
        assert [(r.service, r.reason) for r in harness.reads()] == [
            (module, reason) for module, _, reason in calls
        ]
        run = await harness.context(tenant, "run")
        assert await code_of(harness.for_module("M12").use_secret(run, secret.id, "x")) == (
            "auth.credential_kind_not_accepted"
        )

    # --- phase 2: real only ---------------------------------------------------------------------

    async def test_file_link_credential_unwraps_only_its_file(
        self, harness: M03VaultHarness
    ) -> None:
        tenant = await harness.tenant_with_key()
        mine, mine_file = await harness.file_link(tenant, "GET")
        _, other_file = await harness.file_link(tenant, "GET")
        admin = await harness.context(tenant, "session", "admin")
        expected = (await harness.vault.unwrap_file_key(admin, mine_file)).key
        assert (await harness.vault.unwrap_file_key(mine, mine_file)).key == expected
        assert await code_of(harness.vault.unwrap_file_key(mine, other_file)) == (
            "vault.file_key_not_found"
        )
        # Its one file, by unwrap only: never delete, list or create.
        with pytest.raises(ApiError):
            await harness.vault.delete_file_key(mine, mine_file)
        with pytest.raises(ApiError):
            await harness.vault.list_file_keys(mine, FAR_FUTURE, PageParams())
        with pytest.raises(ApiError):
            await harness.vault.create_file_key(mine, new_file_id())
        assert (await harness.vault.unwrap_file_key(admin, mine_file)).key == expected

    async def test_file_keys_policy_refuses_file_link_credential(
        self, harness: M03VaultRealHarness
    ) -> None:
        tenant = await harness.tenant_with_key()
        link, file_id = await harness.file_link(tenant, "GET")
        # The table's own policy shows the link's credential nothing, not even its own file ...
        assert await harness.rows_as(link, "SELECT file_id FROM m03_vault.file_keys") == []
        # ... while the one definer that serves it still does.
        assert (await harness.vault.unwrap_file_key(link, file_id)).file_id == file_id

    async def test_create_file_key_for_link_only_for_its_pending_file(
        self, harness: M03VaultHarness
    ) -> None:
        tenant = await harness.tenant_with_key()
        admin = await harness.context(tenant, "session", "admin")
        put, pending = await harness.file_link(tenant, "PUT")
        _, other_pending = await harness.file_link(tenant, "PUT")
        get, stored = await harness.file_link(tenant, "GET")

        with pytest.raises(ApiError):
            await harness.vault.create_file_key(put, other_pending)
        assert await code_of(harness.vault.unwrap_file_key(admin, other_pending)) == (
            "vault.file_key_not_found"
        )
        # A GET link creates nothing, even for its own file once that file has no key (so the
        # refusal is the method's, not vault.file_key_exists).
        await harness.vault.delete_file_key(admin, stored)
        with pytest.raises(ApiError):
            await harness.vault.create_file_key(get, stored)
        assert await code_of(harness.vault.unwrap_file_key(admin, stored)) == (
            "vault.file_key_not_found"
        )
        made = await harness.vault.create_file_key(put, pending)
        assert (await harness.vault.unwrap_file_key(admin, pending)).key == made.key
        assert await code_of(harness.vault.create_file_key(put, pending)) == (
            "vault.file_key_exists"
        )

    async def test_provider_scope_read_through_m01_run_scope_only(
        self, harness: M03VaultRealHarness
    ) -> None:
        for role in M03_ROLES:
            assert not await harness.role_can_select(role, "m01_identity.run_scopes"), role

    async def test_webhook_definer_has_no_grant_outside_m03_vault(
        self, harness: M03VaultRealHarness
    ) -> None:
        privileges = list((await harness.role_summary("oaf_vault_webhook"))["privileges"])
        assert privileges, "the role holds nothing at all, so nothing was checked"
        outside = [
            p
            for p in privileges
            if not str(p).startswith("EXECUTE ") and (" m11_triggers." in p or " oaf." in p)
        ]
        assert outside == []
        assert "SELECT m03_vault.secrets" in privileges

    async def test_job_credential_reaches_secrets_only_through_listed_tables(
        self, harness: M03VaultRealHarness
    ) -> None:
        job = await harness.context(await harness.tenant_with_key(), "job")
        for table in JOB_TABLES:
            await harness.rows_as(job, f"SELECT count(*) FROM m03_vault.{table}")
        for table in INSTALLATION_TABLES:
            with pytest.raises(DbRefused):
                await harness.rows_as(job, f"SELECT count(*) FROM m03_vault.{table}")


# --- the runner's mint and revoke over the listener (oaf-kernel#185) ------------------------------

#: Contract M03 section 7, *The runner's mint and revoke* (amended 2026-11-19, oaf-kernel#185).
RUNNER_MINT_SECTION_7 = (
    "test_runner_mints_a_token_for_a_connection_bound_to_its_run",
    "test_runner_mint_for_another_runs_connection_is_not_bound",
    "test_runner_mint_for_another_tenants_connection_is_not_bound",
    "test_runner_mint_of_an_oauth_connection_is_not_supported_in_phase_3",
    "test_runner_revokes_exactly_what_it_minted",
    "test_runner_revoke_of_another_runs_record_is_forbidden_and_revokes_nothing",
    "test_runner_revoke_of_another_tenants_record_is_forbidden_and_revokes_nothing",
    "test_runner_mint_and_revoke_admit_only_a_run_credential",
)


class M03RunnerMintHarness(ContractHarness, Protocol):
    """The steps ``M03RunnerMintSuite`` drives.

    ``internal`` is ``VaultInternalV1`` as ``oaf-runner`` calls it: the fake directly, the real
    module through its internal listener as service ``runner``. Its calls read the credential bound
    with ``bind_credential``, which the suite binds to a ``run_context`` answer. The other steps
    seed and observe in process."""

    def now(self) -> datetime: ...
    async def tenant_with_key(self) -> str: ...
    async def run_context(self, tenant: str) -> TenantContext:
        """A fresh run of ``tenant`` and its own ``run`` credential."""
        ...

    async def bind_connection(self, run: TenantContext, *, oauth: bool = False) -> str:
        """A connection of the run's tenant, with a secret, bound to the run (M1's
        ``RunScope.bound_connection_ids``); its id. ``oauth``: an OAuth connection, which M3 does
        not mint for in phase 3 (oaf-api#40)."""
        ...

    def internal(self) -> VaultInternalV1: ...
    async def minted(self, run_id: str) -> dict[str, datetime | None]:
        """Every minted record of the run: its ``mnt_`` id and when it was revoked, or ``None``."""
        ...


async def _as_run[T](ctx: TenantContext, call: Callable[[], Awaitable[T]]) -> T:
    """One call under ``ctx``, bound as the internal listener binds a forwarded credential."""
    with bind_credential(ctx):
        return await call()


async def _refused_as(ctx: TenantContext, call: Callable[[], Awaitable[object]]) -> str:
    with bind_credential(ctx):
        return await code_of(call())


@register_suite
class M03RunnerMintSuite(ContractSuite):
    """Contract M03 section 7 *The runner's mint and revoke* (phase 3, oaf-kernel#185).
    ``harness`` is an ``M03RunnerMintHarness``. Every refusal is paired with the same call
    admitted for the caller's own run, so a refusal cannot pass because nothing works at all."""

    async def _bound_run(
        self, harness: M03RunnerMintHarness, tenant: str | None = None
    ) -> tuple[TenantContext, str]:
        tenant = tenant or await harness.tenant_with_key()
        run = await harness.run_context(tenant)
        return run, await harness.bind_connection(run)

    async def test_runner_mints_a_token_for_a_connection_bound_to_its_run(
        self, harness: M03RunnerMintHarness
    ) -> None:
        run, connection = await self._bound_run(harness)
        api = harness.internal()
        minted = await _as_run(run, lambda: api.mint_for_run(MintForRun(connection_id=connection)))
        now = harness.now()
        assert now < minted.expires_at <= now + timedelta(hours=1)
        assert minted.value.get_secret_value() not in ("", PLANT)
        assert minted.value.get_secret_value() not in repr(minted)
        assert minted.id is not None and minted.id.startswith("mnt_")
        assert await harness.minted(run.actor.id) == {minted.id: None}

    async def test_runner_mint_for_another_runs_connection_is_not_bound(
        self, harness: M03RunnerMintHarness
    ) -> None:
        run, mine = await self._bound_run(harness, tenant := await harness.tenant_with_key())
        sibling, theirs = await self._bound_run(harness, tenant)
        api = harness.internal()
        refused = await _refused_as(run, lambda: api.mint_for_run(MintForRun(connection_id=theirs)))
        assert refused == "vault.not_bound_to_run"
        assert await harness.minted(run.actor.id) == {}
        assert await harness.minted(sibling.actor.id) == {}
        # The control: the run mints its own, and the sibling its own.
        await _as_run(run, lambda: api.mint_for_run(MintForRun(connection_id=mine)))
        await _as_run(sibling, lambda: api.mint_for_run(MintForRun(connection_id=theirs)))
        assert len(await harness.minted(run.actor.id)) == 1

    async def test_runner_mint_for_another_tenants_connection_is_not_bound(
        self, harness: M03RunnerMintHarness
    ) -> None:
        run, mine = await self._bound_run(harness)
        other, theirs = await self._bound_run(harness)  # a second tenant
        assert run.tenant_id != other.tenant_id
        api = harness.internal()
        refused = await _refused_as(run, lambda: api.mint_for_run(MintForRun(connection_id=theirs)))
        assert refused == "vault.not_bound_to_run"
        assert await harness.minted(other.actor.id) == {}
        await _as_run(run, lambda: api.mint_for_run(MintForRun(connection_id=mine)))
        await _as_run(other, lambda: api.mint_for_run(MintForRun(connection_id=theirs)))

    async def test_runner_mint_of_an_oauth_connection_is_not_supported_in_phase_3(
        self, harness: M03RunnerMintHarness
    ) -> None:
        run, mintable = await self._bound_run(harness)
        oauth = await harness.bind_connection(run, oauth=True)
        api = harness.internal()
        refused = await _refused_as(run, lambda: api.mint_for_run(MintForRun(connection_id=oauth)))
        assert refused == "vault.mint_not_supported"
        assert await harness.minted(run.actor.id) == {}
        await _as_run(run, lambda: api.mint_for_run(MintForRun(connection_id=mintable)))

    async def test_runner_revokes_exactly_what_it_minted(
        self, harness: M03RunnerMintHarness
    ) -> None:
        run, connection = await self._bound_run(harness)
        api = harness.internal()
        request = MintForRun(connection_id=connection)
        failed_start = await _as_run(run, lambda: api.mint_for_run(request))
        live_box = await _as_run(run, lambda: api.mint_for_run(request))
        assert failed_start.id is not None and live_box.id is not None
        revoke = RevokeMinted(minted_ids=[failed_start.id])
        await _as_run(run, lambda: api.revoke_minted(revoke))
        state = await harness.minted(run.actor.id)
        assert state[failed_start.id] is not None
        assert state[live_box.id] is None  # the run's live box keeps its own
        await _as_run(run, lambda: api.revoke_minted(revoke))  # already revoked stays so
        assert (await harness.minted(run.actor.id))[failed_start.id] == state[failed_start.id]

    async def test_runner_revoke_of_another_runs_record_is_forbidden_and_revokes_nothing(
        self, harness: M03RunnerMintHarness
    ) -> None:
        tenant = await harness.tenant_with_key()
        run, mine = await self._bound_run(harness, tenant)
        sibling, theirs = await self._bound_run(harness, tenant)
        api = harness.internal()
        own = await _as_run(run, lambda: api.mint_for_run(MintForRun(connection_id=mine)))
        other = await _as_run(sibling, lambda: api.mint_for_run(MintForRun(connection_id=theirs)))
        assert own.id is not None and other.id is not None
        both = RevokeMinted(minted_ids=[own.id, other.id])
        assert await _refused_as(run, lambda: api.revoke_minted(both)) == "auth.forbidden"
        assert await harness.minted(run.actor.id) == {own.id: None}  # nothing revoked
        assert await harness.minted(sibling.actor.id) == {other.id: None}
        await _as_run(run, lambda: api.revoke_minted(RevokeMinted(minted_ids=[own.id])))
        assert (await harness.minted(run.actor.id))[own.id] is not None

    async def test_runner_revoke_of_another_tenants_record_is_forbidden_and_revokes_nothing(
        self, harness: M03RunnerMintHarness
    ) -> None:
        run, mine = await self._bound_run(harness)
        other_run, theirs = await self._bound_run(harness)  # a second tenant
        api = harness.internal()
        own = await _as_run(run, lambda: api.mint_for_run(MintForRun(connection_id=mine)))
        other = await _as_run(other_run, lambda: api.mint_for_run(MintForRun(connection_id=theirs)))
        assert own.id is not None and other.id is not None
        foreign = RevokeMinted(minted_ids=[other.id])
        assert await _refused_as(run, lambda: api.revoke_minted(foreign)) == "auth.forbidden"
        assert await harness.minted(other_run.actor.id) == {other.id: None}
        await _as_run(other_run, lambda: api.revoke_minted(foreign))  # its own run may
        assert (await harness.minted(other_run.actor.id))[other.id] is not None
        assert await harness.minted(run.actor.id) == {own.id: None}

    async def test_runner_mint_and_revoke_admit_only_a_run_credential(
        self, harness: M03RunnerMintHarness
    ) -> None:
        tenant = await harness.tenant_with_key()
        run, connection = await self._bound_run(harness, tenant)
        api = harness.internal()
        own = await _as_run(run, lambda: api.mint_for_run(MintForRun(connection_id=connection)))
        assert own.id is not None
        minted_id = own.id
        for kind in ("session", "api_key", "job"):
            ctx = await harness.context(tenant, kind, "admin" if kind != "job" else None)
            refused = "auth.credential_kind_not_accepted"
            assert (
                await _refused_as(
                    ctx, lambda: api.mint_for_run(MintForRun(connection_id=connection))
                )
                == refused
            ), kind
            assert (
                await _refused_as(
                    ctx, lambda: api.revoke_minted(RevokeMinted(minted_ids=[minted_id]))
                )
                == refused
            ), kind
        assert await harness.minted(run.actor.id) == {minted_id: None}


# --- a connector watcher's poll uses its connection's secret over the listener (oaf-kernel#224) --

#: The suite's names, in order (oaf-kernel#224).
WATCHER_SECRET_NAMES = (
    "test_watcher_job_uses_its_connections_secret",
    "test_watcher_job_secret_of_another_connection_or_tenant_is_refused",
    "test_watcher_secret_needs_a_watcher_poll_binding",
    "test_watcher_secret_admits_only_a_job_credential",
    "test_watcher_secret_follows_a_rotation_mid_poll",
    "test_watcher_secret_of_a_deleted_connection_is_refused_mid_poll",
)


class M03WatcherSecretHarness(ContractHarness, Protocol):
    """The steps ``M03WatcherSecretSuite`` drives.

    ``internal`` is ``VaultInternalV1`` as ``oaf-triggers`` calls it: the fake directly, the real
    module through its internal listener as service ``triggers``, reading the credential bound
    with ``bind_credential``. ``watcher_poll``, ``firing_job_context`` and ``plain_job_context``
    stand in for M5, M11 and M1; ``reads`` is M3's access log."""

    async def tenant_with_key(self) -> str: ...
    async def connection_secret(self, tenant: str, value: str = PLANT) -> tuple[str, str]:
        """A connection of ``tenant`` whose secret holds ``value``: (connection id, secret id)."""
        ...

    async def rotate_connection_secret(self, tenant: str, connection_id: str, value: str) -> str:
        """M5 points ``connection_id`` at a new secret holding ``value`` and returns its id. The
        old secret is left in place, so refusing it is about the connection, not about absence."""
        ...

    async def delete_connection(self, tenant: str, connection_id: str) -> None:
        """M5 deletes ``connection_id``. Its secret is left in place, as above."""
        ...

    async def watcher_poll_context(self, tenant: str, connection_id: str) -> TenantContext:
        """``oaf.mint_bound_job_credential`` for one poll of a new connector watcher of
        ``tenant`` whose spec names ``connection_id``."""
        ...

    async def firing_job_context(self, tenant: str) -> TenantContext:
        """A job credential bound to a firing of a webhook trigger of ``tenant``."""
        ...

    async def plain_job_context(self, tenant: str) -> TenantContext:
        """A job credential bound to nothing (the refresh job's kind)."""
        ...

    def internal(self) -> VaultInternalV1: ...
    def reads(self) -> Sequence[SecretRead]: ...


async def _watcher_use(
    harness: M03WatcherSecretHarness, ctx: TenantContext, secret_id: str
) -> SecretValue:
    with bind_credential(ctx):
        return await harness.internal().use_secret(UseSecret(secret_id=secret_id))


async def _watcher_refused(
    harness: M03WatcherSecretHarness, ctx: TenantContext, secret_id: str
) -> str:
    with bind_credential(ctx):
        return await code_of(harness.internal().use_secret(UseSecret(secret_id=secret_id)))


@register_suite
class M03WatcherSecretSuite(ContractSuite):
    """``VaultInternalV1.use_secret`` for M11's connector watcher poll (oaf-kernel#224; 6.3,
    rulings R4 and R6). ``harness`` is an ``M03WatcherSecretHarness``. Every refusal is paired
    with the same call admitted for the poll's own connection's secret, so a refusal cannot pass
    because nothing works at all, and every refusal reads nothing."""

    async def test_watcher_job_uses_its_connections_secret(
        self, harness: M03WatcherSecretHarness
    ) -> None:
        tenant = await harness.tenant_with_key()
        connection_id, secret_id = await harness.connection_secret(tenant)
        poll = await harness.watcher_poll_context(tenant, connection_id)
        before = len(harness.reads())
        used = await _watcher_use(harness, poll, secret_id)
        assert plain(used) == {"api_key": PLANT}
        logged = list(harness.reads())[before:]
        assert [(r.tenant, r.secret, r.service, r.reason) for r in logged] == [
            (tenant, secret_id, "M11", "watcher_poll")
        ]

    async def test_watcher_job_secret_of_another_connection_or_tenant_is_refused(
        self, harness: M03WatcherSecretHarness
    ) -> None:
        tenant = await harness.tenant_with_key()
        mine, my_secret = await harness.connection_secret(tenant)
        sibling, sibling_secret = await harness.connection_secret(tenant, "planted-sibling")
        other_tenant = await harness.tenant_with_key()
        _, foreign_secret = await harness.connection_secret(other_tenant, "planted-foreign")
        poll = await harness.watcher_poll_context(tenant, mine)
        before = len(harness.reads())
        for other in (sibling_secret, foreign_secret, "sec_" + "0" * 32):
            assert await _watcher_refused(harness, poll, other) == "auth.forbidden", other
        assert len(harness.reads()) == before  # a refusal reads nothing
        # The control: the same poll, its own connection's secret.
        assert plain(await _watcher_use(harness, poll, my_secret)) == {"api_key": PLANT}
        # The sibling's own watcher reads the sibling's: the refusal is about the binding.
        theirs = await harness.watcher_poll_context(tenant, sibling)
        assert plain(await _watcher_use(harness, theirs, sibling_secret)) == {
            "api_key": "planted-sibling"
        }

    async def test_watcher_secret_needs_a_watcher_poll_binding(
        self, harness: M03WatcherSecretHarness
    ) -> None:
        tenant = await harness.tenant_with_key()
        connection_id, secret_id = await harness.connection_secret(tenant)
        before = len(harness.reads())
        for job in (
            await harness.plain_job_context(tenant),
            await harness.firing_job_context(tenant),
        ):
            assert await _watcher_refused(harness, job, secret_id) == "auth.forbidden"
        assert len(harness.reads()) == before
        poll = await harness.watcher_poll_context(tenant, connection_id)
        assert plain(await _watcher_use(harness, poll, secret_id)) == {"api_key": PLANT}

    async def test_watcher_secret_admits_only_a_job_credential(
        self, harness: M03WatcherSecretHarness
    ) -> None:
        tenant = await harness.tenant_with_key()
        connection_id, secret_id = await harness.connection_secret(tenant)
        for kind in ("session", "api_key", "run"):
            other = await harness.context(tenant, kind, "admin")
            assert await _watcher_refused(harness, other, secret_id) == (
                "auth.credential_kind_not_accepted"
            ), kind
        poll = await harness.watcher_poll_context(tenant, connection_id)
        assert plain(await _watcher_use(harness, poll, secret_id)) == {"api_key": PLANT}

    async def test_watcher_secret_follows_a_rotation_mid_poll(
        self, harness: M03WatcherSecretHarness
    ) -> None:
        """M5's answer is read on every call: once the connection names a new secret, the same
        poll's credential is refused the old one and admitted the new one."""
        tenant = await harness.tenant_with_key()
        connection_id, old_secret = await harness.connection_secret(tenant)
        poll = await harness.watcher_poll_context(tenant, connection_id)
        assert plain(await _watcher_use(harness, poll, old_secret)) == {"api_key": PLANT}
        new_secret = await harness.rotate_connection_secret(
            tenant, connection_id, "planted-rotated"
        )
        assert new_secret != old_secret
        before = len(harness.reads())
        assert await _watcher_refused(harness, poll, old_secret) == "auth.forbidden"
        assert len(harness.reads()) == before  # a refusal reads nothing
        assert plain(await _watcher_use(harness, poll, new_secret)) == {
            "api_key": "planted-rotated"
        }
        logged = list(harness.reads())[before:]
        assert [(r.secret, r.service, r.reason) for r in logged] == [
            (new_secret, "M11", "watcher_poll")
        ]

    async def test_watcher_secret_of_a_deleted_connection_is_refused_mid_poll(
        self, harness: M03WatcherSecretHarness
    ) -> None:
        """A poll whose connection is deleted mid-poll reads nothing more, though the secret
        itself still exists."""
        tenant = await harness.tenant_with_key()
        connection_id, secret_id = await harness.connection_secret(tenant)
        kept, kept_secret = await harness.connection_secret(tenant, "planted-kept")
        poll = await harness.watcher_poll_context(tenant, connection_id)
        assert plain(await _watcher_use(harness, poll, secret_id)) == {"api_key": PLANT}
        await harness.delete_connection(tenant, connection_id)
        before = len(harness.reads())
        assert await _watcher_refused(harness, poll, secret_id) == "auth.forbidden"
        assert len(harness.reads()) == before
        # The control: another connection's poll still reads its own secret.
        theirs = await harness.watcher_poll_context(tenant, kept)
        assert plain(await _watcher_use(harness, theirs, kept_secret)) == {
            "api_key": "planted-kept"
        }
