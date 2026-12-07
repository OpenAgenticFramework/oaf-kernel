# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""The M17 contract suite (contract section 7, *Setup API*) and the driver every implementation
supplies.

``M17SetupSuite`` holds the section 7 *Setup API* tests by their exact names. ``M17Harness`` is the
driver: the first-run and operator steps those tests call, plus the M1 steps they need to sign the
operator in. The fake supplies one over ``FakeSetup`` and the M1, M3 and M4 fakes
(``tests/contract/test_m17_fake.py``); ``oaf-api`` supplies one over the real module. A refused step
raises ``ApiError`` with the contract's code; ``error_code`` turns that into a value to compare.

The *Commands* tests of section 7 run end to end on a disposable install and have no fake; they are
not in this suite. Every planted value is a test value, never a real key.
"""

# ruff: noqa: E501

import hashlib
import json
from collections.abc import Awaitable, Callable, Mapping, Sequence
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Any, Literal, Protocol

from pydantic import SecretStr

from oaf_kernel.contracts.m17_setup import PublicOrigins, RunnerCheckReport
from oaf_kernel.errors import load_messages
from oaf_kernel.openapi_rules import is_tenant_name
from oaf_kernel.runner_problems import RunnerProblemCode, runner_problem_key
from oaf_kernel.testing.harness import (
    REAL_ONLY,
    ContractHarness,
    ContractSuite,
    register_suite,
)
from oaf_kernel.testing.m01_identity import (
    PASSWORD,
    DbRefused,
    HttpReply,
    Session,
    error_code,
)

OPERATOR = "op@example.com"
UI_ORIGIN = "https://ui.example.com"
EVIL_ORIGIN = "https://evil.example"
NEW_PASSWORD = "planted-new-password-2"
STATUS_FIELDS = {"open", "steps", "origins", "completed_at"}

StepState = Literal["pending", "done", "skipped"]


@dataclass(frozen=True)
class Status:
    """``SetupStatus`` as served: the parsed fields, and the whole body for "reveals nothing"."""

    open: bool
    steps: Mapping[int, StepState]
    completed_at: datetime | None
    body: Mapping[str, Any]


@dataclass(frozen=True)
class FirstAdminReply:
    handoff_code: SecretStr
    fields: frozenset[str]  # every field of the response body


@dataclass(frozen=True)
class MasterKey:
    key_id: str
    backup_confirmed: bool


class M17Harness(ContractHarness, Protocol):
    """The steps ``M17SetupSuite`` drives. Steps marked *real only* serve only ``REAL_ONLY``
    tests and are never called against the fake."""

    # seeding and the server-side commands
    def now(self) -> datetime: ...
    def first_run_token(self) -> SecretStr: ...  # the link ``first-boot`` printed
    async def setup_link(self) -> SecretStr: ...  # ``setup-link``: a new link, the old one revoked
    async def tenant_admin(self, tenant: str) -> Session: ...  # an admin of a tenant, signed in
    async def user(self, email: str) -> None: ...  # a plain user (not an operator) through M1
    async def record_maintenance(self, kind: str, result: str) -> str: ...  # as the commands do

    # first run (section 3)
    async def setup_status(self) -> Status: ...
    async def create_first_admin(
        self,
        token: SecretStr,
        email: str,
        *,
        verifier: str = "v-1",
        ui_origin: str = UI_ORIGIN,
    ) -> FirstAdminReply: ...  # password PASSWORD, language "en"
    async def recover(
        self, token: SecretStr, email: str, password: str, verifier: str
    ) -> SecretStr: ...  # the handoff code
    async def complete_step(
        self, session: Session, step: int, state: Literal["done", "skipped"] = "done"
    ) -> Status: ...
    async def create_master_key(self, session: Session) -> MasterKey: ...
    async def confirm_master_key_backup(self, session: Session) -> None: ...  # M3's upload
    async def installation_keys(self) -> int: ...  # installation key versions in M3
    async def create_provider(self, session: Session, *, live_test_ok: bool) -> None: ...  # M4
    async def finish(self, session: Session) -> Status: ...

    # step 6, the runner check (phase 2; section 3 ``runRunnerCheck`` -> ``M10.runner_check``)
    async def run_runner_check(self, session: Session) -> RunnerCheckReport: ...
    async def runner_problems(self, *codes: RunnerProblemCode) -> None: ...  # what M10 finds

    # operator settings (section 3)
    async def operator_origins(self, session: Session) -> PublicOrigins: ...
    async def set_origins(
        self, session: Session, api_public_origin: str, ui_origins: Sequence[str]
    ) -> PublicOrigins: ...
    async def installation_version(self, session: Session) -> Mapping[str, Any]: ...
    async def list_maintenance(self, session: Session) -> list[str]: ...  # record ids
    async def get_maintenance(self, session: Session, record_id: str) -> str: ...  # its id

    # what other modules read
    async def public_origins(self) -> PublicOrigins: ...  # Setup.get_public_origins
    async def cors_allows(self, origin: str) -> bool: ...  # through M12's gateway
    def operations(self) -> Mapping[str, Sequence[str]]: ...  # operationId -> its input names

    # M1, to sign the operator in
    async def complete_login(self, code: SecretStr, verifier: str) -> Session: ...
    async def login(self, email: str, password: str = PASSWORD) -> Session: ...
    async def enrol_two_factor(self, session: Session) -> None: ...
    async def current_user(self, session: Session) -> Mapping[str, Any]: ...
    async def memberships(self, session: Session) -> list[tuple[str, str]]: ...  # (tenant, role)
    async def session_tenant(self, session: Session) -> str: ...
    async def require_operator(self, session: Session) -> None: ...

    # real only
    async def http(
        self,
        operation_id: str,
        *,
        setup_token: SecretStr | None = None,
        body: Mapping[str, Any] | None = None,
    ) -> HttpReply: ...  # over HTTP, ``Authorization: Setup <token>`` when given
    async def db(
        self, role: str, statement: str, params: Mapping[str, Any] | None = None
    ) -> Any: ...  # raises DbRefused


SUITE = "M17SetupSuite"

REAL_ONLY[SUITE] = frozenset(
    {
        "test_installation_tables_read_only_through_definers",
        # the fake has no HTTP layer, so it cannot show a cookie it did not set (as M01's
        # test_first_admin_returns_handoff_code_and_sets_no_cookie)
        "test_first_admin_login_ends_through_handoff_code_not_a_cookie_from_setup",
    }
)

# The section 3 operations. ``runRunnerCheck`` is phase 2's step 6 and arrived with it;
# ``getLastUpgradeCheck`` is phase 2's read of the last upgrade check (decision D2, oaf-api#374).
OPERATIONS = frozenset(
    {
        "getSetupStatus",
        "createFirstAdmin",
        "recoverOperatorAccess",
        "completeSetupStep",
        "createMasterKey",
        "finishSetup",
        "getPublicOrigins",
        "setPublicOrigins",
        "getInstallationVersion",
        "listMaintenanceRecords",
        "getMaintenanceRecord",
        "runRunnerCheck",  # phase 2, step 6
        "getLastUpgradeCheck",  # phase 2, decision D2
    }
)

# Contract M17 section 5, copied as a committed expectation: (code, status or None, en, es).
SECTION_5: tuple[tuple[str, int | None, str, str], ...] = (
    (
        "setup.token_invalid",
        401,
        "This setup link is not valid or was already used. Run the setup-link command on the server for a new one.",
        "Este enlace de configuración no es válido o ya se usó. Ejecuta el comando de enlace de configuración en el servidor para obtener uno nuevo.",
    ),
    (
        "setup.already_completed",
        409,
        "Setup is already complete.",
        "La configuración ya está completa.",
    ),
    (
        "setup.step_out_of_order",
        409,
        "Finish the earlier setup steps first.",
        "Primero termina los pasos de configuración anteriores.",
    ),
    (
        "setup.step_not_skippable",
        409,
        "This setup step cannot be skipped.",
        "Este paso de configuración no se puede omitir.",
    ),
    (
        "setup.step_incomplete",
        409,
        "This setup step is not finished yet.",
        "Este paso de configuración aún no está terminado.",
    ),
    (
        "setup.master_key_exists",
        409,
        "A master key already exists on this install.",
        "Ya existe una clave maestra en esta instalación.",
    ),
    (
        "setup.origin_invalid",
        400,
        "This address is not valid. Use a full address such as https://ui.example.com.",
        "Esta dirección no es válida. Usa una dirección completa como https://ui.example.com.",
    ),
    (
        "installation.version_source_unreachable",
        502,
        "Could not check for a new version right now.",
        "No se pudo buscar una nueva versión en este momento.",
    ),
    (
        "maintenance.not_found",
        404,
        "The maintenance record was not found.",
        "No se encontró el registro de mantenimiento.",
    ),
    (
        "maintenance.credential_required",
        None,
        "This command needs the maintenance credential.",
        "Este comando necesita la credencial de mantenimiento.",
    ),
    (
        "backup.window_exceeds_grace",
        None,
        "The backup took longer than the file deletion grace period. Raise the grace or speed up the backup.",
        "La copia de seguridad tardó más que el período de gracia de borrado de archivos. Aumenta el período o acelera la copia.",
    ),
    (
        "upgrade.insufficient_space",
        None,
        "There is not enough free space on the database volume to check this upgrade.",
        "No hay suficiente espacio libre en el volumen de la base de datos para verificar esta actualización.",
    ),
    (
        "upgrade.dry_run_failed",
        None,
        "The upgrade check failed. Nothing was changed. See the report.",
        "La verificación de la actualización falló. No se cambió nada. Revisa el informe.",
    ),
    (
        "upgrade.guard_failed",
        None,
        "The database safety check failed after migrating. See the report.",
        "La verificación de seguridad de la base de datos falló después de migrar. Revisa el informe.",
    ),
    (
        "rollback.no_backup",
        None,
        "There is no pre-upgrade backup to roll back to.",
        "No hay una copia de seguridad previa a la actualización a la cual volver.",
    ),
    (
        "restore.passphrase_wrong",
        None,
        "The backup passphrase is wrong or the backup was altered.",
        "La frase de contraseña de la copia es incorrecta o la copia fue alterada.",
    ),
)


# --- flows the tests share -------------------------------------------------------------------


async def first_admin_session(harness: "M17Harness", *, ui_origin: str = UI_ORIGIN) -> Session:
    """Step 2's first half: the first admin, signed in through the handoff code (no 2FA yet)."""
    reply = await harness.create_first_admin(
        harness.first_run_token(), OPERATOR, verifier="v-op", ui_origin=ui_origin
    )
    return await harness.complete_login(reply.handoff_code, "v-op")


async def operator_session(harness: "M17Harness") -> Session:
    """Through step 2: the first admin, enrolled in two-factor, step 2 completed."""
    op = await first_admin_session(harness)
    await harness.enrol_two_factor(op)
    await harness.complete_step(op, 2)
    return op


async def through_step(harness: "M17Harness", op: Session, last: int, *, first: int = 3) -> None:
    """Complete steps ``first`` to ``last`` (3 to 6) the way the setup screens do; step 6 is a
    passing runner check, which records it."""
    if first <= 3 <= last:
        await harness.create_master_key(op)
        await harness.confirm_master_key_backup(op)
        await harness.complete_step(op, 3)
    if first <= 4 <= last:
        await harness.create_provider(op, live_test_ok=True)
        await harness.complete_step(op, 4)
    if first <= 5 <= last:
        await harness.complete_step(op, 5, "skipped")
    if first <= 6 <= last:
        assert (await harness.run_runner_check(op)).ok


@register_suite
class M17SetupSuite(ContractSuite):
    """Contract M17 section 7 *Setup API*, phase 1 names. ``harness`` is an ``M17Harness``."""

    # --- the setup link ---------------------------------------------------------------------

    async def test_setup_link_works_once(self, harness: M17Harness) -> None:
        token = harness.first_run_token()
        wrong = harness.create_first_admin(SecretStr("planted-not-the-link"), OPERATOR)
        assert await error_code(wrong) == "setup.token_invalid"
        await harness.create_first_admin(token, OPERATOR)  # the refusal did not use it up
        again = harness.create_first_admin(token, "second@example.com")
        assert await error_code(again) == "setup.token_invalid"

    async def test_setup_link_expires_after_24_hours(self, harness: M17Harness) -> None:
        stale = harness.first_run_token()
        await harness.advance(timedelta(hours=24))
        assert (
            await error_code(harness.create_first_admin(stale, OPERATOR)) == "setup.token_invalid"
        )
        fresh = await harness.setup_link()
        await harness.advance(timedelta(hours=24) - timedelta(minutes=1))
        await harness.create_first_admin(fresh, OPERATOR)

    async def test_setup_link_command_prints_new_link_and_revokes_old(
        self, harness: M17Harness
    ) -> None:
        old = harness.first_run_token()
        new = await harness.setup_link()
        assert new.get_secret_value() != old.get_secret_value()
        assert await error_code(harness.create_first_admin(old, OPERATOR)) == "setup.token_invalid"
        await harness.create_first_admin(new, OPERATOR)

    async def test_finish_invalidates_setup_token(self, harness: M17Harness) -> None:
        op = await operator_session(harness)
        await through_step(harness, op, 6)
        unused = await harness.setup_link()  # a first-run link, unused when setup finishes
        status = await harness.finish(op)
        assert not status.open and status.completed_at is not None
        # Without the finish this link would reach M1 and be refused there (auth.setup_already_done).
        refused = harness.create_first_admin(unused, "second@example.com")
        assert await error_code(refused) == "setup.token_invalid"

    # --- operator recovery ------------------------------------------------------------------

    async def test_recover_operator_access_resets_password_and_forces_two_factor_reenrolment(
        self, harness: M17Harness
    ) -> None:
        op = await operator_session(harness)
        await through_step(harness, op, 6)
        await harness.finish(op)
        token = await harness.setup_link()
        code = await harness.recover(token, OPERATOR, NEW_PASSWORD, "v-9")
        assert await error_code(harness.require_operator(op)) == "auth.unauthenticated"
        recovered = await harness.complete_login(code, "v-9")
        assert (await harness.current_user(recovered))["two_factor_enrolled"] is False
        refused = harness.require_operator(recovered)
        assert await error_code(refused) == "auth.two_factor_enrolment_required"
        assert await error_code(harness.login(OPERATOR, PASSWORD)) == "auth.invalid_credentials"
        await harness.login(OPERATOR, NEW_PASSWORD)
        again = harness.recover(token, OPERATOR, "planted-new-password-3", "v-10")
        assert await error_code(again) == "setup.token_invalid"

    async def test_recovery_token_cannot_create_first_admin_and_first_run_token_cannot_recover(
        self, harness: M17Harness
    ) -> None:
        first_run = harness.first_run_token()
        refused = harness.recover(first_run, OPERATOR, NEW_PASSWORD, "v-9")
        assert await error_code(refused) == "setup.token_invalid"
        op = await first_admin_session(harness)  # the first-run link still works for its purpose
        await harness.enrol_two_factor(op)
        await harness.complete_step(op, 2)
        await through_step(harness, op, 6)
        await harness.finish(op)
        recovery = await harness.setup_link()
        not_first_run = harness.create_first_admin(recovery, "second@example.com")
        assert await error_code(not_first_run) == "setup.token_invalid"
        await harness.recover(
            recovery, OPERATOR, NEW_PASSWORD, "v-9"
        )  # and still works for its own

    # --- the first admin --------------------------------------------------------------------

    async def test_first_admin_ui_origin_written_under_setup_token(
        self, harness: M17Harness
    ) -> None:
        assert UI_ORIGIN not in (await harness.public_origins()).ui_origins
        token = harness.first_run_token()
        for bad in (f"{UI_ORIGIN}/setup", "ui.example.com", "*", f"{UI_ORIGIN}/"):
            refused = harness.create_first_admin(token, OPERATOR, ui_origin=bad)
            assert (bad, await error_code(refused)) == (bad, "setup.origin_invalid")
        await harness.create_first_admin(token, OPERATOR, ui_origin=UI_ORIGIN)
        assert (await harness.public_origins()).ui_origins == [UI_ORIGIN]
        replayed = harness.create_first_admin(token, "second@example.com", ui_origin=EVIL_ORIGIN)
        assert await error_code(replayed) == "setup.token_invalid"
        assert (await harness.public_origins()).ui_origins == [UI_ORIGIN]

    async def test_first_admin_needs_no_email_verification(self, harness: M17Harness) -> None:
        op = await first_admin_session(harness)
        assert (await harness.current_user(op))["email"] == OPERATOR
        await harness.login(OPERATOR, PASSWORD)  # no "confirm your email first"

    async def test_first_admin_becomes_operator_and_owner_of_first_tenant(
        self, harness: M17Harness
    ) -> None:
        op = await first_admin_session(harness)
        assert (await harness.current_user(op))["is_operator"] is True
        await harness.enrol_two_factor(op)  # until then the session reaches only enrolment
        await harness.require_operator(op)
        tenant = await harness.session_tenant(op)
        assert await harness.memberships(op) == [(tenant, "owner")]

    async def test_first_admin_refused_once_any_user_exists(self, harness: M17Harness) -> None:
        await harness.user("plain@example.com")  # any user, not an operator
        token = harness.first_run_token()
        refused = harness.create_first_admin(token, OPERATOR)
        assert await error_code(refused) == "auth.setup_already_done"
        assert await error_code(harness.login(OPERATOR, PASSWORD)) == "auth.invalid_credentials"

    async def test_first_admin_login_ends_through_handoff_code_not_a_cookie_from_setup(
        self, harness: M17Harness
    ) -> None:
        body = {
            "email": OPERATOR,
            "password": PASSWORD,
            "name": "Operator",
            "language": "en",
            "verifier_hash": hashlib.sha256(b"v-1").hexdigest(),
            "ui_origin": UI_ORIGIN,
        }
        reply = await harness.http(
            "createFirstAdmin", setup_token=harness.first_run_token(), body=body
        )
        assert (reply.status, reply.set_cookies) == (201, ())
        assert set(reply.body) == {"handoff_code"}  # no session or token in the body either
        code = SecretStr(str(reply.body["handoff_code"]))
        session = await harness.complete_login(code, "v-1")
        assert (await harness.current_user(session))["email"] == OPERATOR
        assert await error_code(harness.complete_login(code, "v-1")) == "auth.handoff_invalid"

    # --- the steps --------------------------------------------------------------------------

    async def test_steps_complete_in_order(self, harness: M17Harness) -> None:
        op = await first_admin_session(harness)
        await harness.enrol_two_factor(op)
        assert await error_code(harness.complete_step(op, 3)) == "setup.step_out_of_order"
        status = await harness.complete_step(op, 2)
        assert (status.steps[1], status.steps[2]) == ("done", "done")
        assert await error_code(harness.complete_step(op, 4)) == "setup.step_out_of_order"
        assert (
            await error_code(harness.complete_step(op, 5, "skipped")) == "setup.step_out_of_order"
        )
        assert await error_code(harness.finish(op)) == "setup.step_incomplete"
        await through_step(harness, op, 3)
        assert (await harness.setup_status()).steps[3] == "done"
        assert (
            await error_code(harness.complete_step(op, 5, "skipped")) == "setup.step_out_of_order"
        )
        await through_step(harness, op, 4, first=4)
        await harness.complete_step(op, 5, "skipped")
        # Phase 2: the finish needs step 6, which only a passing runner check records.
        assert await error_code(harness.finish(op)) == "setup.step_incomplete"
        assert await error_code(harness.complete_step(op, 6)) == "setup.step_incomplete"
        await harness.runner_problems("docker_unreachable")
        assert (await harness.run_runner_check(op)).ok is False
        assert (await harness.setup_status()).steps[6] == "pending"
        assert await error_code(harness.finish(op)) == "setup.step_incomplete"
        await harness.runner_problems()  # M10 now finds nothing
        await through_step(harness, op, 6, first=6)
        assert (await harness.setup_status()).steps[6] == "done"
        status = await harness.finish(op)
        assert [status.steps[n] for n in (1, 2, 3, 4, 5, 6, 7)] == [
            "done",
            "done",
            "done",
            "done",
            "skipped",
            "done",
            "done",
        ]

    async def test_runner_check_reports_exact_missing_piece(self, harness: M17Harness) -> None:
        """Step 6 (phase 2): the report names **which** piece is missing, by code and message key.

        The point of the name is *exact*. A report that only said ``ok=False`` would send an
        operator to read logs, which is the whole problem step 6 exists to avoid. M17 serves the
        key rather than M10's resolved text, so the UI picks the language.
        """
        op = await operator_session(harness)
        # Section 3's only error for this operation: step 6 comes after 1-5.
        assert await error_code(harness.run_runner_check(op)) == "setup.step_out_of_order"
        await through_step(harness, op, 5)

        healthy = await harness.run_runner_check(op)
        assert (healthy.ok, healthy.problems) == (True, [])

        await harness.runner_problems("docker_unreachable")
        report = await harness.run_runner_check(op)

        assert report.ok is False
        assert [p.code for p in report.problems] == ["docker_unreachable"]
        assert [p.message_key for p in report.problems] == ["runner.problem.docker_unreachable"]
        # The key, never the text: a resolved message would pin one language into the API, and
        # M10's own ``RunnerProblem`` carries exactly that resolved text.
        assert all(p.message_key == runner_problem_key(p.code) for p in report.problems)

    async def test_runner_check_names_every_piece_it_found(self, harness: M17Harness) -> None:
        """Two problems are two entries, in the order M10 reports them.

        The negative control for the test above: with one problem planted, asserting "the report
        names the missing piece" passes against an implementation that reports a fixed single
        problem and reads nothing from M10 at all.
        """
        op = await operator_session(harness)
        await through_step(harness, op, 5)
        await harness.runner_problems("broker_unreachable", "box_image_missing")
        report = await harness.run_runner_check(op)

        assert report.ok is False
        assert [p.code for p in report.problems] == ["broker_unreachable", "box_image_missing"]
        assert [p.message_key for p in report.problems] == [
            "runner.problem.broker_unreachable",
            "runner.problem.box_image_missing",
        ]

    async def test_two_factor_required_before_master_key_step(self, harness: M17Harness) -> None:
        op = await first_admin_session(harness)
        refused = harness.create_master_key(op)
        assert await error_code(refused) == "auth.two_factor_enrolment_required"
        assert await harness.installation_keys() == 0
        assert (await harness.setup_status()).steps[2] == "pending"
        await harness.enrol_two_factor(op)
        await harness.complete_step(op, 2)
        await harness.create_master_key(op)

    async def test_master_key_and_first_installation_key_created_together(
        self, harness: M17Harness
    ) -> None:
        op = await operator_session(harness)
        assert await harness.installation_keys() == 0
        key = await harness.create_master_key(op)
        assert key.key_id.startswith("mk-") and len(key.key_id) == len("mk-") + 12
        assert key.backup_confirmed is False
        assert await harness.installation_keys() == 1
        assert await error_code(harness.create_master_key(op)) == "setup.master_key_exists"
        assert await harness.installation_keys() == 1

    async def test_master_key_step_done_only_after_backup_confirmed_by_upload(
        self, harness: M17Harness
    ) -> None:
        op = await operator_session(harness)
        await harness.create_master_key(op)
        assert await error_code(harness.complete_step(op, 3)) == "setup.step_incomplete"
        assert (await harness.setup_status()).steps[3] == "pending"
        await harness.confirm_master_key_backup(op)
        assert (await harness.complete_step(op, 3)).steps[3] == "done"

    async def test_provider_step_done_only_after_live_test_ok(self, harness: M17Harness) -> None:
        op = await operator_session(harness)
        await through_step(harness, op, 3)
        await harness.create_provider(op, live_test_ok=False)
        assert await error_code(harness.complete_step(op, 4)) == "setup.step_incomplete"
        await harness.create_provider(op, live_test_ok=True)
        assert (await harness.complete_step(op, 4)).steps[4] == "done"

    async def test_sign_in_step_is_skippable_and_others_are_not(self, harness: M17Harness) -> None:
        op = await operator_session(harness)
        await through_step(harness, op, 4)
        for step in (2, 3, 4, 6, 7):
            refused = harness.complete_step(op, step, "skipped")
            assert (step, await error_code(refused)) == (step, "setup.step_not_skippable")
        assert (await harness.complete_step(op, 5, "skipped")).steps[5] == "skipped"

    # --- status and origins -----------------------------------------------------------------

    async def test_setup_status_reveals_no_tenant_or_user_data(self, harness: M17Harness) -> None:
        op = await first_admin_session(harness)
        user = await harness.current_user(op)
        planted = [OPERATOR, str(user["user_id"]), await harness.session_tenant(op)]
        if user.get("membership_id"):
            planted.append(str(user["membership_id"]))
        status = await harness.setup_status()
        assert status.open and sorted(status.steps) == [1, 2, 3, 4, 5, 6, 7]
        assert set(status.body) <= STATUS_FIELDS, set(status.body)
        text = json.dumps(status.body, default=str)
        for value in planted:
            assert value not in text, value

    async def test_ui_origin_recorded_and_used_for_cors(self, harness: M17Harness) -> None:
        assert not await harness.cors_allows(UI_ORIGIN)
        await first_admin_session(harness, ui_origin=UI_ORIGIN)
        assert await harness.cors_allows(UI_ORIGIN)
        assert not await harness.cors_allows(EVIL_ORIGIN)

    async def test_cross_site_or_plain_http_layout_warns(self, harness: M17Harness) -> None:
        op = await operator_session(harness)
        for api, uis, expected in (
            ("https://api.example.com", ["https://ui.example.com"], set()),
            ("https://api.example.com", ["https://app.example.org"], {"cross_site"}),
            ("http://api.example.com", ["http://ui.example.com"], {"not_https"}),
            ("http://api.example.com", ["https://ui.example.org"], {"cross_site", "not_https"}),
        ):
            written = await harness.set_origins(op, api, uis)
            assert (api, uis, set(written.warnings)) == (api, uis, expected)
            assert (written.api_public_origin, written.ui_origins) == (api, uis)
            assert set((await harness.public_origins()).warnings) == expected
            assert set((await harness.operator_origins(op)).warnings) == expected

    # --- operator only ----------------------------------------------------------------------

    async def test_operator_settings_refused_to_tenant_admin(self, harness: M17Harness) -> None:
        op = await operator_session(harness)
        record = await harness.record_maintenance("backup", "ok")
        admin = await harness.tenant_admin("A")
        before = await harness.public_origins()
        steps: dict[str, Callable[[Session], Awaitable[Any]]] = {
            "getPublicOrigins": lambda s: harness.operator_origins(s),
            "setPublicOrigins": lambda s: harness.set_origins(
                s, "https://api.example.com", [UI_ORIGIN]
            ),
            "getInstallationVersion": lambda s: harness.installation_version(s),
            "listMaintenanceRecords": lambda s: harness.list_maintenance(s),
            "getMaintenanceRecord": lambda s: harness.get_maintenance(s, record),
        }
        for name, step in steps.items():
            assert (name, await error_code(step(admin))) == (name, "auth.operator_required")
        assert await harness.public_origins() == before  # the refused write wrote nothing
        for name, step in steps.items():
            assert (name, await error_code(step(op))) == (name, None)

    async def test_maintenance_records_listed_only_for_operator(self, harness: M17Harness) -> None:
        op = await operator_session(harness)
        record = await harness.record_maintenance("backup", "ok")
        assert record in await harness.list_maintenance(op)
        assert await harness.get_maintenance(op, record) == record
        missing = harness.get_maintenance(op, "mnt_" + "0" * 32)
        assert await error_code(missing) == "maintenance.not_found"
        admin = await harness.tenant_admin("A")
        assert await error_code(harness.list_maintenance(admin)) == "auth.operator_required"
        assert await error_code(harness.get_maintenance(admin, record)) == "auth.operator_required"

    async def test_no_operation_takes_tenant_id(self, harness: M17Harness) -> None:
        operations = harness.operations()
        assert set(operations) == OPERATIONS
        for operation, names in operations.items():
            assert names is not None
            for name in names:
                assert (operation, name, is_tenant_name(name)) == (operation, name, False)

    # --- database (real only) ---------------------------------------------------------------

    async def test_installation_tables_read_only_through_definers(
        self, harness: M17Harness
    ) -> None:
        for role in ("oaf_app", "oaf_worker", "oaf_auth"):
            for table in ("setup_state", "install_settings", "maintenance_records"):
                try:
                    await harness.db(role, f"SELECT * FROM m17_setup.{table}")
                except DbRefused as refused:
                    assert (role, table, refused.privilege) == (role, table, True)
                else:
                    raise AssertionError(f"{role} read m17_setup.{table} directly")
        for role in ("oaf_app", "oaf_auth"):
            assert await harness.db(role, "SELECT * FROM oaf.read_public_origins()") is not None

    # --- errors -----------------------------------------------------------------------------

    async def test_every_error_code_has_en_and_es(self, harness: M17Harness) -> None:
        en, es = load_messages("en"), load_messages("es")
        assert len({row[0] for row in SECTION_5}) == len(SECTION_5) == 16
        for code, _, english, spanish in SECTION_5:
            assert (code, en.get(code), es.get(code)) == (code, english, spanish)
