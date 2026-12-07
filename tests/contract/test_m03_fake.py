# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""Runs ``M03VaultSuite`` against ``FakeVault``, plus the fake's own checks outside the suite."""

import re
import secrets
from collections.abc import Awaitable, Callable, Sequence
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Literal

import pytest
from pydantic import SecretBytes, SecretStr

from oaf_kernel.audit import AuditEntry
from oaf_kernel.context import Actor, CredentialKind, TenantContext
from oaf_kernel.errors import ApiError, load_messages
from oaf_kernel.events import Event
from oaf_kernel.fakes.m03_vault import STATUS, FakeVault, ModuleClient, ServiceClient
from oaf_kernel.ids import new_id
from oaf_kernel.pagination import PageParams
from oaf_kernel.testing import m03_vault
from oaf_kernel.testing.harness import DEFERRED, REAL_ONLY
from oaf_kernel.testing.m03_vault import (
    M03VaultSuite,
    SecretRead,
    SignUp,
    api_key,
    code_of,
    plain,
)

_ACTOR_KIND: dict[str, Literal["user", "api_key", "run", "job"]] = {
    "api_key": "api_key",
    "run": "run",
    "job": "job",
}


class FakeVaultHarness:
    kind: Literal["fake"] = "fake"

    def __init__(self) -> None:
        self.now = datetime(2026, 11, 1, 9, 0, tzinfo=UTC)
        # M1's ``oaf.current_file_link()`` for the links this harness redeems (M18 section 2).
        self._links: dict[str, tuple[str, str, Literal["GET", "PUT"]]] = {}
        self.fake = FakeVault(clock=lambda: self.now, file_links=self._current_file_link)
        self.vault = self.fake

    async def context(
        self, tenant: str, kind: CredentialKind, role: str | None = None
    ) -> TenantContext:
        actor_kind = _ACTOR_KIND.get(kind, "user")
        prefix = {"user": "usr", "api_key": "key", "run": "run", "job": "job"}[actor_kind]
        return TenantContext(
            tenant_id=tenant,
            actor=Actor(kind=actor_kind, id=new_id(prefix)),
            credential=kind,
            credential_hash=SecretStr(secrets.token_hex(16)),
            source="api_key" if kind == "api_key" else "ui",
            request_id=new_id("req"),
        )

    async def advance(self, delta: timedelta) -> None:
        self.now += delta

    def for_module(self, module: str) -> ModuleClient:
        return self.fake.for_module(module)

    def as_service(self, service: str) -> ServiceClient:
        return self.fake.as_service(service)

    async def operator(self) -> TenantContext:
        op = await self.context(new_id("ten"), "session", "owner")
        self.fake.mark_operator(op.actor.id)
        return op

    async def tenant_with_key(self) -> str:
        row = await self.lifecycle_row(op="create", target="", by="setup")
        await self.fake.create_tenant_key_for(None, row)
        return await self.lifecycle_target(row)

    async def sign_up(self) -> SignUp:
        tenant = new_id("ten")
        row = self.fake.plant_lifecycle_row(
            op="create", tenant=tenant, by="signup", current_transaction=False
        )
        self.fake.enqueue_signup_key_job(row)
        return SignUp(tenant_id=tenant, lifecycle_id=row)

    async def lifecycle_row(
        self,
        *,
        op: Literal["create", "delete"],
        target: str,
        by: str,
        current_transaction: bool = True,
    ) -> str:
        return self.fake.plant_lifecycle_row(
            op=op, tenant=target or new_id("ten"), by=by, current_transaction=current_transaction
        )

    async def lifecycle_key_state(self, lifecycle_id: str) -> str | None:
        return self.fake.lifecycle(lifecycle_id)[1]

    async def lifecycle_target(self, lifecycle_id: str) -> str:
        return self.fake.lifecycle(lifecycle_id)[0]

    async def active_master_key(self) -> str:
        key_id = self.fake.active_master_key()
        assert key_id is not None
        return key_id

    async def forget_master_keys(self) -> None:
        self.fake.forget_master_keys()

    async def delete_tenant(self, tenant: str) -> None:
        self.fake.set_tenant_state(tenant, "deleted")

    async def restore_tenant(self, tenant: str) -> None:
        self.fake.set_tenant_state(tenant, "live")
        for row_id in self.fake.pending_signup_rows(tenant):
            self.fake.enqueue_signup_key_job(row_id)

    async def run_key_worker(self) -> int:
        return await self.fake.run_key_worker()

    async def dequeue_key_job(self) -> tuple[str, str] | None:
        return self.fake.dequeue_tenant_key_job()

    async def store_signup_key(
        self, lifecycle_id: str, *, wrapped_for: str, master_key_id: str | None = None
    ) -> str:
        key = self.fake.wrap_tenant_key_for(wrapped_for, 1, master_key_id)
        return self.fake.create_signup_tenant_key(lifecycle_id, key)

    async def key_job_states(self, lifecycle_id: str) -> list[str]:
        return self.fake.job_states(lifecycle_id)

    async def tenant_key_versions(self, tenant: str) -> list[int]:
        return self.fake.tenant_key_versions(tenant)

    async def tenant_key_opens(self, tenant: str) -> bool:
        return self.fake.tenant_key_opens(tenant)

    async def tenant_key_master_ids(self) -> dict[tuple[str, int], str]:
        return self.fake.tenant_key_master_ids()

    async def installation_key_master_ids(self) -> dict[int, str]:
        return self.fake.installation_key_master_ids()

    async def installation_secret_versions(self) -> dict[str, int]:
        return self.fake.installation_secret_versions()

    async def damage_tenant_key(self, tenant: str) -> None:
        self.fake.damage_tenant_key(tenant)

    async def ciphertext_of(self, tenant: str, secret_id: str) -> object:
        return self.fake.ciphertext_of(tenant, secret_id)

    async def put_ciphertext(self, tenant: str, secret_id: str, blob: object) -> None:
        assert isinstance(blob, tuple)
        self.fake.put_ciphertext(tenant, secret_id, blob)

    async def craft_sealed_backup(self, key_id: str, passphrase: SecretStr) -> bytes:
        return self.fake.craft_sealed_backup(key_id, passphrase)

    async def key_volume_files(self) -> list[str]:
        return self.fake.key_volume_files()

    # --- phase 2: the run's scope, set as M1, M5 and M4 would ---------------------------------

    async def bind_to_run(
        self, run: TenantContext, connection_id: str, secret_id: str, *, enters_box: bool = False
    ) -> None:
        self.fake.bind(run.actor.id, connection_id, secret_id, enters_box=enters_box)

    async def pin_mcp_server(
        self, run: TenantContext, server_id: str, secret_id: str, *, host_allowed: bool = True
    ) -> None:
        self.fake.bind_mcp(
            run.tenant_id, run.actor.id, server_id, secret_id, host_allowed=host_allowed
        )

    async def withdraw_mcp_server(self, server_id: str) -> None:
        self.fake.delete_mcp_server(server_id)

    async def remove_mcp_host(self, server_id: str) -> None:
        self.fake.set_mcp_host_allowed(server_id, False)

    async def pin_provider(self, run: TenantContext, provider_id: str, secret_id: str) -> None:
        self.fake.bind_provider(run.actor.id, provider_id, secret_id)

    def root_signing(self) -> FakeVault:
        return self.fake

    async def clock(self) -> datetime:
        return self.now

    async def break_connection(self, connection_id: str) -> None:
        self.fake.fail_mint(connection_id)

    async def minted_tokens(self, run_id: str) -> list[tuple[int, datetime, datetime | None]]:
        return self.fake.minted_tokens(run_id)

    async def provider_key(self, tenant: str, provider_id: str) -> str:
        admin = await self.context(tenant, "session", "admin")
        meta = await self.fake.for_module("M4").create_provider_key_secret(
            admin, provider_id, api_key()
        )
        return meta.id

    def _current_file_link(
        self, ctx: TenantContext
    ) -> tuple[str, str, Literal["GET", "PUT"]] | None:
        return self._links.get(ctx.credential_hash.get_secret_value())

    async def file_link(
        self, tenant: str, method: Literal["GET", "PUT"]
    ) -> tuple[TenantContext, str]:
        file_id = new_id("fil")
        if method == "GET":  # a stored file has its key already, made by M18 when it stored it
            await self.fake.create_file_key(await self.context(tenant, "session", "admin"), file_id)
        link = TenantContext(
            tenant_id=tenant,
            actor=Actor(kind="system", id=new_id("usr")),
            credential="file_link",
            credential_hash=SecretStr(secrets.token_hex(16)),
            source="file_link",
            request_id=new_id("req"),
        )
        self._links[link.credential_hash.get_secret_value()] = (new_id("lnk"), file_id, method)
        return link, file_id

    def reads(self) -> Sequence[SecretRead]:
        return [SecretRead(**vars(r)) for r in self.fake.reads]

    def audit(self) -> Sequence[AuditEntry]:
        return self.fake.audit

    def events(self) -> Sequence[Event]:
        return self.fake.events


@pytest.fixture
async def harness() -> FakeVaultHarness:
    h = FakeVaultHarness()
    await h.fake.create_initial_master_key()  # M17's first run
    return h


class TestM03Fake(M03VaultSuite):
    pass


# --- outside the suite: the registry, the catalogue, and the fake's own seams ---

_CONTRACT_CODES = {
    "vault.secret_not_found": (404, "Secret not found.", "No se encontró el secreto."),
    "vault.secret_name_taken": (
        409,
        "A secret with this name already exists.",
        "Ya existe un secreto con este nombre.",
    ),
    "vault.invalid_secret_value": (
        400,
        "This value does not match the kind of secret.",
        "Este valor no corresponde al tipo de secreto.",
    ),
    "vault.tenant_key_pending": (
        409,
        "This workspace is still being set up. Try again in a moment.",
        "Este espacio de trabajo aún se está preparando. Inténtalo de nuevo en un momento.",
    ),
    "vault.unavailable": (
        503,
        "The vault is locked because its master key is missing. The server operator must "
        "restore it.",
        "La bóveda está bloqueada porque falta su clave maestra. El operador del servidor debe "
        "restaurarla.",
    ),
    "vault.service_not_allowed": (
        403,
        "This service may not use secrets.",
        "Este servicio no puede usar secretos.",
    ),
    "vault.not_bound_to_run": (
        403,
        "This run is not allowed to use that connection.",
        "Esta ejecución no tiene permiso para usar esa conexión.",
    ),
    "vault.mint_not_supported": (
        400,
        "A short-lived token cannot be made for this connection.",
        "No se puede crear un token de corta duración para esta conexión.",
    ),
    "vault.connection_needs_attention": (
        409,
        "This connection needs attention: reconnect it or check its account.",
        "Esta conexión necesita atención: vuelve a conectarla o revisa su cuenta.",
    ),
    "vault.not_injectable": (
        403,
        "This connection is not allowed to enter the box.",
        "Esta conexión no tiene permiso para entrar en el contenedor.",
    ),
    "vault.no_injection_on_remote_runner": (
        403,
        "Secrets are never placed inside a box on a remote runner.",
        "Los secretos nunca se colocan dentro de un contenedor en un ejecutor remoto.",
    ),
    "vault.file_key_not_found": (
        404,
        "File key not found.",
        "No se encontró la clave del archivo.",
    ),
    "vault.file_key_exists": (
        409,
        "This file already has a key.",
        "Este archivo ya tiene una clave.",
    ),
    "vault.rotation_in_progress": (
        409,
        "A key rotation is already running.",
        "Ya hay una rotación de claves en curso.",
    ),
    "vault.master_key_exists": (
        409,
        "A master key already exists on this server.",
        "Ya existe una clave maestra en este servidor.",
    ),
    "vault.key_not_found": (404, "Master key not found.", "No se encontró la clave maestra."),
    "vault.backup_invalid": (
        400,
        "This backup could not be opened with that passphrase, or it is for another key.",
        "No se pudo abrir esta copia de seguridad con esa frase de contraseña, o es de otra clave.",
    ),
    "vault.destroy_condition_not_met": (
        409,
        "This old key cannot be destroyed yet. The details say what is still pending.",
        "Todavía no se puede destruir esta clave antigua. Los detalles indican qué falta.",
    ),
    "vault.signing_key_not_found": (
        404,
        "Signing key not found.",
        "No se encontró la clave de firma.",
    ),
    "vault.provider_not_bound_to_run": (
        403,
        "This run is not allowed to use that AI provider.",
        "Esta ejecución no tiene permiso para usar ese proveedor de IA.",
    ),
    "vault.tenant_deleted": (
        409,
        "This workspace has been deleted.",
        "Este espacio de trabajo fue eliminado.",
    ),
    "vault.lifecycle_row_invalid": (
        409,
        "This workspace change could not be verified. Nothing was changed.",
        "No se pudo verificar este cambio del espacio de trabajo. No se cambió nada.",
    ),
    "vault.sealed_value_invalid": (
        400,
        "This protected value could not be opened.",
        "No se pudo abrir este valor protegido.",
    ),
}


def test_m03_error_codes_carry_the_contract_text_and_status() -> None:
    en, es = load_messages("en"), load_messages("es")
    assert {c for c in en if c.startswith("vault.")} == set(_CONTRACT_CODES)
    for code, (status, en_text, es_text) in _CONTRACT_CODES.items():
        assert (en[code], es[code], STATUS[code]) == (en_text, es_text, status), code


def test_every_code_the_fake_raises_is_catalogued() -> None:
    src = Path(__file__).parents[2] / "src" / "oaf_kernel" / "fakes" / "m03_vault.py"
    raised = set(re.findall(r'_error\(\s*"([a-z_]+\.[a-z_]+)"', src.read_text()))
    assert "vault.tenant_key_pending" in raised and len(raised) >= 15
    en = load_messages("en")
    assert sorted(raised - set(en)) == []
    assert set(STATUS) <= set(en)


def test_m03_registries_partition_section_7() -> None:
    real_only = REAL_ONLY["M03VaultSuite"]
    written = {n for n in dir(M03VaultSuite) if n.startswith("test_")}
    deferred = {n for n in DEFERRED[m03_vault.__name__] if n in _SECTION_7}
    assert written | deferred == _SECTION_7
    assert not written & deferred
    assert real_only <= written
    assert (len(_SECTION_7), len(deferred), len(real_only)) == (85, 1, 16)


# Section 7 of M03, copied from the contract text: the suite and DEFERRED must cover it exactly.
_SECTION_7 = frozenset(
    {
        # oaf-api#429: M11's own signing secrets (WebhookSecrets). Written here ahead of the glue
        # contract's section 7, which gains the three names in the same change's amendment.
        "test_webhook_secret_rotation_verifies_old_and_new_until_the_old_is_deleted",
        "test_replaced_webhook_secret_verifies_with_the_new_value_only",
        "test_webhook_secret_ops_reach_only_the_callers_own_webhook_secrets",
        "test_no_response_returns_a_secret_value",
        "test_secret_stored_trimmed",
        "test_secret_change_audited_without_value",
        "test_provider_key_secret_hidden_from_list",
        "test_provider_key_secret_replace_refused",
        "test_provider_key_secret_delete_refused",
        "test_provider_key_secret_meta_hidden_from_get_and_update",
        "test_public_create_refuses_provider_key_purpose_and_reserved_name",
        "test_provider_key_door_admits_only_m4_and_only_its_own_secrets",
        "test_use_secret_on_a_provider_key_is_admitted_only_for_m4",
        "test_every_secret_read_is_audited_with_service_and_reason",
        "test_use_secret_refused_for_unlisted_service",
        "test_delegation_credential_cannot_touch_secrets",
        "test_tenant_cannot_read_other_tenants_secret",
        "test_ciphertext_moved_to_another_row_does_not_decrypt",
        "test_master_rotation_with_concurrent_reads_has_zero_failed_reads",
        "test_master_rotation_rewraps_installation_keys",
        "test_unwrappable_row_is_skipped_reported_and_keeps_old_key",
        "test_destroy_refused_until_full_condition",
        "test_tenant_key_rotation_rewraps_file_keys_without_touching_bytes",
        "test_tenant_deletion_destroys_every_key_and_secret_at_once",
        "test_deleted_tenant_file_keys_do_not_unwrap",
        "test_missing_key_file_fails_closed_and_never_generates_a_key",
        "test_initial_master_key_refused_when_secrets_exist",
        "test_backup_confirmed_only_by_unsealing_upload",
        "test_crafted_backup_key_id_refused_before_path_use",
        "test_backup_command_never_includes_retired_key_past_retention",
        "test_health_warns_until_backup_confirmed",
        "test_file_key_create_unwrap_delete_list",
        "test_file_keys_admit_job_credential",
        "test_installation_secret_unreadable_by_tenant_roles",
        "test_installation_secret_read_audited",
        "test_broker_lookup_only_for_bound_connection",
        "test_broker_reads_mcp_secret_only_for_servers_its_run_pins",
        "test_broker_reads_provider_key_only_for_runs_pinned_to_it",
        "test_destroy_tenant_keys_for_refuses_callers_own_tenant",
        "test_tenant_key_for_refuses_lifecycle_row_from_other_transaction",
        "test_create_tenant_key_for_keys_the_new_tenant_not_the_caller",
        "test_use_secret_records_module_identity",
        "test_job_credential_reaches_secrets_only_through_listed_tables",
        "test_tenant_key_rotation_with_concurrent_same_tenant_writes_loses_nothing",
        "test_tenant_key_rotation_reencrypts_minted_tokens_and_publisher_keys",
        "test_kms_blob_with_other_key_id_reported_damaged",
        "test_scheduled_master_rotation_starts_when_due",
        "test_installation_key_rotation_reencrypts_installation_secrets",
        "test_sealed_backup_stored_at_confirmation_on_key_volume_and_removed_on_destroy",
        "test_sealed_installation_value_does_not_open_in_another_context",
        "test_minted_credential_expires_within_one_hour",
        "test_minted_tokens_revoked_at_run_end",
        "test_injection_only_for_enters_the_box_connection",
        "test_injection_refused_for_remote_runner",
        "test_mint_failure_emits_needs_attention",
        "test_log_scan_finds_no_planted_value_including_log_exception",
        "test_sign_never_returns_a_key",
        "test_runner_certificate_has_runner_subject_and_seven_day_life",
        "test_use_secret_allowed_for_m12_and_job_credentials",
        "test_oaf_auth_has_no_grant_on_any_m03_function",
        "test_signup_key_created_once_after_commit_and_retry_is_idempotent",
        "test_auth_service_reads_sign_in_secret_only_through_internal_call",
        "test_signup_key_stored_only_via_its_pending_lifecycle_row",
        "test_signup_key_refused_for_deleted_tenant_and_non_signup_or_earlier_transaction_rows",
        "test_signup_key_second_use_and_concurrent_race_return_already_created",
        "test_key_worker_dequeues_only_create_tenant_key_jobs_and_mints_nothing",
        "test_dequeue_returns_tenant_from_row_and_create_rederives_it",
        "test_tenant_deleted_is_terminal_job_cancelled_and_not_counted",
        "test_job_owner_statements_touch_only_create_tenant_key_rows",
        "test_vault_service_login_has_only_its_two_executes",
        "test_restore_before_key_enqueues_fresh_key_job",
        "test_create_signup_tenant_key_executable_only_by_vault_service_login",
        "test_signup_key_created_by_job_when_oaf_auth_dies_after_commit",
        "test_secret_write_before_key_returns_tenant_key_pending",
        "test_vault_health_counts_pending_signup_keys_over_five_minutes",
        "test_verify_webhook_signature_only_for_secret_bound_to_that_endpoint",
        "test_verify_webhook_signature_never_returns_the_secret",
        "test_webhook_definer_has_no_grant_outside_m03_vault",
        "test_provider_scope_read_through_m01_run_scope_only",
        "test_create_tenant_key_for_refuses_tenant_that_already_has_a_key",
        "test_file_link_credential_unwraps_only_its_file",
        "test_file_keys_policy_refuses_file_link_credential",
        "test_create_file_key_for_link_only_for_its_pending_file",
        "test_root_public_key_returned_and_private_half_never",
        "test_installation_key_version_in_use_cannot_be_destroyed",
    }
)


@pytest.fixture
async def fake() -> FakeVault:
    now = [datetime(2026, 11, 1, tzinfo=UTC)]
    vault = FakeVault(clock=lambda: now[0])
    await vault.create_initial_master_key()
    return vault


async def _keyed(vault: FakeVault, h: FakeVaultHarness, kind: CredentialKind) -> TenantContext:
    tenant = new_id("ten")
    await vault.create_tenant_key_for(
        None, vault.plant_lifecycle_row(op="create", tenant=tenant, by="setup")
    )
    return await h.context(tenant, kind)


async def test_fake_fails_closed_after_losing_its_key_file(fake: FakeVault) -> None:
    h = FakeVaultHarness()
    ctx = await _keyed(fake, h, "session")
    s = await fake.create_secret(ctx, "k", api_key())
    active = fake.active_master_key()
    assert active is not None
    op = await h.context(new_id("ten"), "session", "owner")
    passphrase = SecretStr("pass phrase")
    sealed = await fake.export_sealed_backup(op, active, passphrase)
    seal = await fake.seal_installation_value("totp_seed", "usr_1", SecretBytes(b"seed"))
    run = await h.context(ctx.tenant_id, "run")
    fake.lose_key_file()
    # Every operation (contract section 2: "every operation raises vault.unavailable") ...
    calls: dict[str, Callable[[], Awaitable[object]]] = {
        "create_secret": lambda: fake.create_secret(ctx, "k2", api_key()),
        "replace_secret_value": lambda: fake.replace_secret_value(ctx, s.id, api_key("x")),
        "update_secret_meta": lambda: fake.update_secret_meta(ctx, s.id, name="n"),
        "delete_secret": lambda: fake.delete_secret(ctx, s.id),
        "get_secret_meta": lambda: fake.get_secret_meta(ctx, s.id),
        "list_secrets": lambda: fake.list_secrets(ctx, PageParams()),
        "use_secret": lambda: fake.for_module("M4").use_secret(ctx, s.id, "key_test"),
        "credential_for_broker": lambda: fake.credential_for_broker(run, "con_1"),
        "revoke_minted_for_run": lambda: fake.revoke_minted_for_run(run, run.actor.id),
        "create_tenant_key": lambda: fake.create_tenant_key(ctx),
        "destroy_tenant_keys": lambda: fake.destroy_tenant_keys(ctx),
        "rotate_tenant_key": lambda: fake.rotate_tenant_key(ctx),
        "store_installation_secret": lambda: fake.store_installation_secret(
            op, "n", "email_delivery", api_key()
        ),
        "seal_installation_value": lambda: fake.seal_installation_value(
            "totp_seed", "usr_1", SecretBytes(b"x")
        ),
        "open_installation_value": lambda: fake.open_installation_value("totp_seed", "usr_1", seal),
        "rotate_installation_key": lambda: fake.rotate_installation_key(op),
        "installation_scan_version": lambda: fake.installation_scan_version(),
        "report_sealed_values": lambda: fake.report_sealed_values("m01", {}, scanned_version=1),
        "destroy_retired_installation_key": lambda: fake.destroy_retired_installation_key(op, 1),
        "export_sealed_backup": lambda: fake.export_sealed_backup(op, active, passphrase),
        "confirm_backup": lambda: fake.confirm_backup(op, sealed, passphrase),
        "start_master_rotation": lambda: fake.start_master_rotation(op),
        "run_scheduled_master_rotation": lambda: fake.run_scheduled_master_rotation(),
        "rotation_progress": lambda: fake.rotation_progress(),
        "destroy_retired_master_key": lambda: fake.destroy_retired_master_key(op, active),
        "sealed_backups_for_backup_command": lambda: fake.sealed_backups_for_backup_command(),
    }
    for name, call in calls.items():
        assert await code_of(call()) == "vault.unavailable", name
    # ... except the three that must still answer: health names the missing key, the setup
    # step refuses to generate a key, and restoring the backup brings the key file back.
    health = await fake.vault_health()
    assert (health.key_file_ok, health.missing_key_id) == (False, active)
    assert await code_of(fake.create_initial_master_key()) == "vault.master_key_exists"
    assert fake.active_master_key() == active
    assert (await fake.restore_from_backup(sealed, passphrase)).key_id == active
    assert (await fake.get_secret_meta(ctx, s.id)).name == "k"
    assert (await fake.vault_health()).key_file_ok is True


# --- OQ 7 sealed-value reports (oaf-kernel#142): one test per refusal, against the fake ---


async def _rotated(fake: FakeVault) -> TenantContext:
    """Version 1 retired, version 2 active; returns the operator."""
    op = await FakeVaultHarness().context(new_id("ten"), "session", "owner")
    await fake.rotate_installation_key(op)
    assert await fake.installation_scan_version() == 2
    return op


async def _pending(fake: FakeVault, op: TenantContext, version: int) -> object:
    try:
        await fake.destroy_retired_installation_key(op, version)
    except ApiError as refused:
        assert refused.code == "vault.destroy_condition_not_met"
        return (refused.details or {}).get("pending")
    return "destroyed"


async def test_fake_report_from_a_scan_begun_before_the_rotation_never_counts(
    fake: FakeVault,
) -> None:
    before = await fake.installation_scan_version()
    op = await _rotated(fake)
    for owner in ("m01", "m13"):
        await fake.report_sealed_values(owner, {}, scanned_version=before)  # late: covers nothing
    assert await _pending(fake, op, 1) == {"m01": None, "m13": None}
    for owner in ("m01", "m13"):
        await fake.report_sealed_values(owner, {}, scanned_version=2)
    assert await _pending(fake, op, 1) == "destroyed"


async def test_fake_late_report_does_not_undo_a_fresh_one_for_a_newer_version(
    fake: FakeVault,
) -> None:
    """A report covers only versions below its scan version, so a stale one leaves the rows of a
    version retired after its scan began exactly as the fresh report wrote them."""
    op = await _rotated(fake)
    await fake.rotate_installation_key(op)  # 1 and 2 retired, 3 active
    for owner in ("m01", "m13"):
        await fake.report_sealed_values(owner, {2: 1}, scanned_version=3)
    await fake.report_sealed_values("m01", {}, scanned_version=2)  # stale: covers version 1 only
    assert await _pending(fake, op, 2) == {"m01": 1, "m13": 1}


@pytest.mark.parametrize(
    ("why", "owner", "counts", "scanned_version"),
    [
        ("other owner", "m02", {}, 2),
        ("owner not text", None, {}, 2),
        ("negative count", "m01", {1: -1}, 2),
        ("bool count", "m01", {1: True}, 2),
        ("float count", "m01", {1: 0.0}, 2),
        ("count above the wire bound", "m01", {1: 2**31}, 2),
        ("version 0", "m01", {0: 0}, 2),
        ("bool version", "m01", {True: 0}, 2),
        ("version not a number", "m01", {"1": 0}, 2),
        ("version that does not exist", "m01", {7: 0}, 2),
        ("counts not a dict", "m01", [(1, 0)], 2),
        ("scan version 0", "m01", {}, 0),
        ("scan version above the active one", "m01", {}, 3),
        ("bool scan version", "m01", {}, True),
        ("scan version not a number", "m01", {}, "2"),
    ],
)
async def test_fake_report_refuses_a_malformed_report(
    fake: FakeVault, why: str, owner: object, counts: object, scanned_version: object
) -> None:
    op = await _rotated(fake)
    report: Callable[..., Awaitable[None]] = fake.report_sealed_values
    assert await code_of(report(owner, counts, scanned_version=scanned_version)) == (
        "request.validation"
    ), why
    # A refused report writes nothing: nobody has reported for version 1.
    assert await _pending(fake, op, 1) == {"m01": None, "m13": None}


async def test_fake_report_admits_a_count_at_the_wire_bound(fake: FakeVault) -> None:
    """The control for the bound above: 2**31-1 is admitted, as on the wire."""
    op = await _rotated(fake)
    await fake.report_sealed_values("m01", {1: 2**31 - 1}, scanned_version=2)
    assert await _pending(fake, op, 1) == {"m01": 2**31 - 1, "m13": None}


async def test_fake_report_of_a_destroyed_version_is_refused(fake: FakeVault) -> None:
    op = await _rotated(fake)
    for owner in ("m01", "m13"):
        await fake.report_sealed_values(owner, {}, scanned_version=2)
    await fake.destroy_retired_installation_key(op, 1)
    assert await code_of(fake.report_sealed_values("m01", {1: 0}, scanned_version=2)) == (
        "request.validation"
    )


async def test_fake_auth_reports_for_m01_only_and_no_other_service_reports(
    fake: FakeVault,
) -> None:
    op = await _rotated(fake)
    auth = fake.as_service("oaf-auth")
    assert await auth.installation_scan_version() == 2
    assert await code_of(auth.report_sealed_values("m13", {}, scanned_version=2)) == (
        "vault.service_not_allowed"
    )
    for service in ("oaf-triggers", "oaf-runner", "api"):
        other = fake.as_service(service)
        assert await code_of(other.installation_scan_version()) == "vault.service_not_allowed"
        assert await code_of(other.report_sealed_values("m01", {}, scanned_version=2)) == (
            "vault.service_not_allowed"
        )
    assert await _pending(fake, op, 1) == {"m01": None, "m13": None}  # none of those wrote
    await auth.report_sealed_values("m01", {}, scanned_version=2)
    assert await _pending(fake, op, 1) == {"m13": None}


def test_fake_master_key_material_never_in_a_repr() -> None:
    from oaf_kernel.fakes.m03_vault import _MasterKey

    material = bytes(range(32))
    key = _MasterKey(key_id="mk-0123456789ab", material=material, state="active")
    text = repr(key) + repr({key.key_id: key}) + str(key)
    assert material.hex() not in text and repr(material) not in text and "material" not in text
    assert "mk-0123456789ab" in text and "active" in text  # the rest of the row still shows


async def test_fake_master_key_material_not_in_the_vaults_rows(fake: FakeVault) -> None:
    material = next(iter(fake._masters.values())).material
    assert material is not None
    assert repr(material) not in repr(fake._masters)


async def test_fake_revoke_refuses_another_runs_id(fake: FakeVault) -> None:
    h = FakeVaultHarness()
    admin = await _keyed(fake, h, "session")
    s = await fake.create_secret(admin, "github", api_key("gh-token"))
    mine, theirs = await h.context(admin.tenant_id, "run"), await h.context(admin.tenant_id, "run")
    for run in (mine, theirs):
        fake.bind(run.actor.id, "con_1", s.id)
        await fake.mint_for_run(run, "con_1")
    assert await code_of(fake.revoke_minted_for_run(mine, theirs.actor.id)) == "auth.forbidden"
    assert [m.revoked_at is None for m in fake.minted] == [True, True]
    await fake.revoke_minted_for_run(mine, mine.actor.id)  # its own run: revoked, only those
    assert {m.run_id: m.revoked_at is not None for m in fake.minted} == {
        mine.actor.id: True,
        theirs.actor.id: False,
    }


def _signup_audits(fake: FakeVault, lifecycle_id: str) -> list[tuple[str, str | None, object]]:
    return [
        (e.scope, e.tenant_id, (e.after or {}).get("outcome"))
        for e in fake.audit
        if e.action == "vault.signup_key.stored" and e.target_id == lifecycle_id
    ]


async def test_fake_key_worker_audits_the_signup_key(fake: FakeVault) -> None:
    durable = fake.plant_lifecycle_row(
        op="create", tenant=new_id("ten"), by="signup", current_transaction=False
    )
    fake.enqueue_signup_key_job(durable)
    assert await fake.run_key_worker() == 1
    assert _signup_audits(fake, durable) == [("installation", None, "created")]
    # Mirror: the fast path audits too, once per call, and the worker then adds its own entry.
    fast = fake.plant_lifecycle_row(
        op="create", tenant=new_id("ten"), by="signup", current_transaction=False
    )
    fake.enqueue_signup_key_job(fast)
    assert await fake.as_service("oaf-auth").create_tenant_key_for_signup(fast) == "created"
    assert _signup_audits(fake, fast) == [("installation", None, "created")]
    await fake.run_key_worker()  # the row is key_created: the job is dropped, nothing stored
    assert _signup_audits(fake, fast) == [("installation", None, "created")]


async def test_fake_fail_next_raises_once(fake: FakeVault) -> None:
    ctx = await _keyed(fake, FakeVaultHarness(), "session")
    fake.fail_next("create_secret", "vault.unavailable")
    err = await code_of(fake.create_secret(ctx, "k", api_key()))
    assert err == "vault.unavailable"
    assert (await fake.create_secret(ctx, "k", api_key())).name == "k"
    with pytest.raises(ValueError):
        fake.fail_next("create_secret", "not.a_code")


async def test_fake_run_methods_refuse_anything_unbound(fake: FakeVault) -> None:
    h = FakeVaultHarness()
    admin = await _keyed(fake, h, "session")
    s = await fake.create_secret(admin, "github", api_key("gh-token"))
    run = await h.context(admin.tenant_id, "run")
    run_id = run.actor.id
    assert await code_of(fake.credential_for_broker(run, "con_1")) == "vault.not_bound_to_run"
    fake.bind(run_id, "con_1", s.id, enters_box=True)
    assert plain(await fake.credential_for_broker(run, "con_1")) == {"api_key": "gh-token"}
    assert fake.reads[-1].run == run_id
    assert (
        await code_of(fake.injection_for_run(run, "con_1", on_remote_runner=True))
        == "vault.no_injection_on_remote_runner"
    )
    assert plain(await fake.injection_for_run(run, "con_1", on_remote_runner=False)) == {
        "api_key": "gh-token"
    }
    fake.bind(run_id, "con_2", s.id)
    assert (
        await code_of(fake.injection_for_run(run, "con_2", on_remote_runner=False))
        == "vault.not_injectable"
    )
    minted = await fake.mint_for_run(run, "con_2")
    assert minted.expires_at - datetime(2026, 11, 1, tzinfo=UTC) <= timedelta(hours=1)
    fake.fail_mint("con_2")
    assert await code_of(fake.mint_for_run(run, "con_2")) == "vault.connection_needs_attention"
    assert fake.events[-1].type == "vault.secret.mint_failed"
    await fake.revoke_minted_for_run(run, run_id)
    assert all(m.revoked_at is not None for m in fake.minted)
    assert await code_of(fake.credential_for_broker_provider(run, "run_other", "prv_1")) == (
        "auth.forbidden"
    )
    assert await code_of(fake.credential_for_broker_provider(run, run_id, "prv_1")) == (
        "vault.provider_not_bound_to_run"
    )
    fake.bind_provider(run_id, "prv_1", s.id)
    assert plain(await fake.credential_for_broker_provider(run, run_id, "prv_1")) == {
        "api_key": "gh-token"
    }
    assert await code_of(fake.credential_for_broker(admin, "con_1")) == (
        "auth.credential_kind_not_accepted"
    )


async def test_fake_lists_secrets_in_pages(fake: FakeVault) -> None:
    ctx = await _keyed(fake, FakeVaultHarness(), "session")
    names = [f"s{i}" for i in range(5)]
    for name in names:
        await fake.create_secret(ctx, name, api_key())
    first = await fake.list_secrets(ctx, PageParams(limit=3))
    assert first.next_cursor is not None
    rest = await fake.list_secrets(ctx, PageParams(limit=3, cursor=first.next_cursor))
    assert [m.name for m in first.items + rest.items] == names and rest.next_cursor is None
    assert await code_of(fake.create_secret(ctx, "s0", api_key())) == "vault.secret_name_taken"
    with pytest.raises(ApiError):
        await fake.create_secret(ctx, "empty", api_key("  \n"))
