# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""Runs ``M17SetupSuite`` against ``FakeSetup`` through a driver over it and the M1 fake."""

import base64
import hashlib
import inspect
from collections.abc import AsyncIterator, Mapping, Sequence
from datetime import datetime, timedelta
from typing import Any, Literal
from urllib.parse import parse_qs, urlparse

import httpx
import pytest
from pydantic import SecretStr

from oaf_kernel.contracts.m04_providers import ProviderCreate
from oaf_kernel.contracts.m17_setup import PublicOrigins, RunnerCheckReport
from oaf_kernel.fakes.clock import FakeClock
from oaf_kernel.fakes.m01_identity import FakeIdentity, Tokens, totp_code
from oaf_kernel.fakes.m03_vault import FakeVault
from oaf_kernel.fakes.m04_providers import FakeProviders
from oaf_kernel.fakes.m10_runner import FakeRunner
from oaf_kernel.fakes.m12_gateway import FakeGateway
from oaf_kernel.fakes.m17_setup import FIRST_RUN_TOKEN, FakeSetup, SetupStatus
from oaf_kernel.ids import new_id
from oaf_kernel.runner_problems import RunnerProblemCode
from oaf_kernel.testing.m01_identity import PASSWORD, HttpReply, Session
from oaf_kernel.testing.m17_setup import FirstAdminReply, M17SetupSuite, MasterKey, Status

# Any image the platform lists; step 6 reads the runner check and never starts a box.
BOX_IMAGE = "ghcr.io/openagenticframework/oaf-box-python:planted"

# operationId -> the FakeSetup method that serves it (section 3).
SERVED_BY = {
    "getSetupStatus": "get_setup_status",
    "createFirstAdmin": "create_first_admin",
    "recoverOperatorAccess": "recover_operator_access",
    "completeSetupStep": "complete_setup_step",
    "createMasterKey": "create_master_key",
    "finishSetup": "finish_setup",
    "getPublicOrigins": "get_operator_origins",
    "setPublicOrigins": "set_public_origins",
    "getInstallationVersion": "get_installation_version",
    "listMaintenanceRecords": "list_maintenance_records",
    "getMaintenanceRecord": "get_maintenance_record",
    "runRunnerCheck": "run_runner_check",
    "getLastUpgradeCheck": "get_last_upgrade_check",
}


def _sha256(value: str) -> str:
    return hashlib.sha256(value.encode()).hexdigest()


def _session(tokens: Tokens) -> Session:
    assert tokens.refresh_token is not None
    return Session(tokens.access_token, tokens.refresh_token)


def _status(status: SetupStatus) -> Status:
    return Status(
        open=status.open,
        steps={s.step: s.state for s in status.steps},
        completed_at=status.completed_at,
        body=status.model_dump(mode="json"),
    )


class FakeM17Harness:
    kind: Literal["fake"] = "fake"

    def __init__(self) -> None:
        self.clock = FakeClock()
        self.identity = FakeIdentity(self.clock.now)
        self.vault = FakeVault(self.clock.now)
        self.providers = FakeProviders(vault=self.vault, clock=self.clock.now)
        # Step 6 reads M10's runner check, so the real M10 fake answers it: a stand-in here would
        # let the conversion to message keys be tested against a shape M10 does not produce.
        self.runner = FakeRunner(images=[BOX_IMAGE], clock=self.clock)
        self.fake = FakeSetup(
            identity=self.identity,
            vault=self.vault,
            providers=self.providers,
            runner_health=self.runner,
            clock=self.clock,
        )
        self.gateway = FakeGateway(clock=self.clock, setup=self.fake)
        self._client = httpx.AsyncClient(
            transport=httpx.ASGITransport(app=self.gateway.app), base_url="http://gateway.test"
        )
        self._seeds: dict[str, bytes] = {}
        self._key_id: str | None = None
        self._tenant_keys: set[str] = set()

    # --- ContractHarness ------------------------------------------------------------------

    async def context(self, tenant: str, kind: Any, role: Any = None) -> Any:
        raise NotImplementedError("M17 operations take no tenant context")

    async def advance(self, delta: timedelta) -> None:
        self.gateway.advance(delta)  # one clock for every fake here

    # --- step 6, the runner check (phase 2) -----------------------------------------------

    async def run_runner_check(self, session: Session) -> RunnerCheckReport:
        return await self.fake.run_runner_check(await self._ctx(session))

    async def runner_problems(self, *codes: RunnerProblemCode) -> None:
        self.runner.runner_check_problems(codes)

    # --- seeding and the commands ---------------------------------------------------------

    def now(self) -> datetime:
        return self.clock.now()

    def first_run_token(self) -> SecretStr:
        return FIRST_RUN_TOKEN

    async def setup_link(self) -> SecretStr:
        return self.fake.setup_link()

    async def tenant_admin(self, tenant: str) -> Session:
        email = f"{new_id('usr')}@example.com"
        user_id = self.identity.add_user(email, "Admin", password=PASSWORD)
        self.identity.add_member(user_id, new_id("ten"), "admin")
        return await self.login(email)

    async def user(self, email: str) -> None:
        self.identity.add_user(email, "Plain", password=PASSWORD)

    async def record_maintenance(self, kind: str, result: str) -> str:
        return self.fake.record_maintenance(kind, result)  # type: ignore[arg-type]

    # --- first run ------------------------------------------------------------------------

    async def setup_status(self) -> Status:
        return _status(await self.fake.get_setup_status())

    async def create_first_admin(
        self,
        token: SecretStr,
        email: str,
        *,
        verifier: str = "v-1",
        ui_origin: str = "https://ui.example.com",
    ) -> FirstAdminReply:
        reply = await self.fake.create_first_admin(
            token, email, SecretStr(PASSWORD), "Operator", "en", _sha256(verifier), ui_origin
        )
        return FirstAdminReply(reply.handoff_code, frozenset(reply.model_dump()))

    async def recover(
        self, token: SecretStr, email: str, password: str, verifier: str
    ) -> SecretStr:
        reply = await self.fake.recover_operator_access(
            token, email, SecretStr(password), _sha256(verifier)
        )
        return reply.handoff_code

    async def complete_step(
        self, session: Session, step: int, state: Literal["done", "skipped"] = "done"
    ) -> Status:
        return _status(await self.fake.complete_setup_step(await self._ctx(session), step, state))

    async def create_master_key(self, session: Session) -> MasterKey:
        status = await self.fake.create_master_key(await self._ctx(session))
        self._key_id = status.key_id
        return MasterKey(status.key_id, status.backup_confirmed)

    async def confirm_master_key_backup(self, session: Session) -> None:
        # What the screen does: download the sealed backup, then upload it with its passphrase.
        assert self._key_id is not None
        ctx, passphrase = await self._ctx(session), SecretStr("planted-backup-passphrase")
        sealed = await self.vault.export_sealed_backup(ctx, self._key_id, passphrase)
        await self.vault.confirm_backup(ctx, sealed, passphrase)

    async def installation_keys(self) -> int:
        return len(self.vault.installation_key_master_ids())

    async def create_provider(self, session: Session, *, live_test_ok: bool) -> None:
        ctx = await self._ctx(session)
        if ctx.tenant_id not in self._tenant_keys:  # seeding: M2 creates the tenant's key
            await self.vault.create_tenant_key(ctx)
            self._tenant_keys.add(ctx.tenant_id)
        name = f"planted-provider-{new_id('prov')}"
        if not live_test_ok:
            self.providers.set_key_test_outcome(ctx, name, "provider.key_rejected")
        body = ProviderCreate(kind="openai", name=name, key=SecretStr("planted-provider-key"))
        await self.providers.create_provider(ctx, body)

    async def finish(self, session: Session) -> Status:
        return _status(await self.fake.finish_setup(await self._ctx(session)))

    # --- operator settings ----------------------------------------------------------------

    async def operator_origins(self, session: Session) -> PublicOrigins:
        return await self.fake.get_operator_origins(await self._ctx(session))

    async def set_origins(
        self, session: Session, api_public_origin: str, ui_origins: Sequence[str]
    ) -> PublicOrigins:
        return await self.fake.set_public_origins(
            await self._ctx(session), api_public_origin, ui_origins
        )

    async def installation_version(self, session: Session) -> Mapping[str, Any]:
        version = await self.fake.get_installation_version(await self._ctx(session))
        return version.model_dump()

    async def list_maintenance(self, session: Session) -> list[str]:
        return [r.id for r in await self.fake.list_maintenance_records(await self._ctx(session))]

    async def get_maintenance(self, session: Session, record_id: str) -> str:
        return (await self.fake.get_maintenance_record(await self._ctx(session), record_id)).id

    # --- what other modules read ----------------------------------------------------------

    async def public_origins(self) -> PublicOrigins:
        return await self.fake.get_public_origins()

    async def cors_allows(self, origin: str) -> bool:
        response = await self._client.request(
            "OPTIONS",
            "/v1/health",
            headers={"Origin": origin, "Access-Control-Request-Method": "GET"},
        )
        return response.headers.get("access-control-allow-origin") == origin

    def operations(self) -> Mapping[str, Sequence[str]]:
        # The inputs of each operation: its parameters, less the operator's own context.
        return {
            operation: [
                name
                for name in inspect.signature(getattr(self.fake, method)).parameters
                if name != "ctx"
            ]
            for operation, method in SERVED_BY.items()
        }

    # --- M1 -------------------------------------------------------------------------------

    async def _ctx(self, session: Session) -> Any:
        return self.identity.resolve_bearer(session.access_token)

    async def complete_login(self, code: SecretStr, verifier: str) -> Session:
        result = await self.identity.complete_login(code, verifier)
        assert result.tokens is not None
        return _session(result.tokens)

    async def login(self, email: str, password: str = PASSWORD) -> Session:
        result = await self.identity.login_with_password(email, SecretStr(password))
        if result.tokens is None:
            assert result.attempt_id is not None
            code = totp_code(self._seeds[email], int(self.now().timestamp()) // 30)
            return _session(await self.identity.complete_second_factor(result.attempt_id, code))
        return _session(result.tokens)

    async def enrol_two_factor(self, session: Session) -> None:
        ctx = await self._ctx(session)
        uri, enrollment_id = await self.identity.start_two_factor_enrollment(ctx)
        secret = parse_qs(urlparse(uri).query)["secret"][0]
        seed = base64.b32decode(secret + "=" * (-len(secret) % 8))
        self._seeds[self.identity.users[ctx.actor.id].email] = seed
        code = totp_code(seed, int(self.now().timestamp()) // 30)
        await self.identity.confirm_two_factor_enrollment(ctx, enrollment_id, code)

    async def current_user(self, session: Session) -> Mapping[str, Any]:
        return await self.identity.get_current_user(await self._ctx(session))

    async def memberships(self, session: Session) -> list[tuple[str, str]]:
        views = await self.identity.list_my_memberships(await self._ctx(session))
        return [(v.tenant_id, v.role) for v in views]

    async def session_tenant(self, session: Session) -> str:
        return str((await self._ctx(session)).tenant_id)

    async def require_operator(self, session: Session) -> None:
        await self.identity.require_operator(await self._ctx(session))

    # --- real only ------------------------------------------------------------------------

    async def http(
        self,
        operation_id: str,
        *,
        setup_token: SecretStr | None = None,
        body: Mapping[str, Any] | None = None,
    ) -> HttpReply:
        raise NotImplementedError("the fake has no HTTP layer")

    async def db(self, role: str, statement: str, params: Mapping[str, Any] | None = None) -> Any:
        raise NotImplementedError("the fake has no database")

    async def aclose(self) -> None:
        await self._client.aclose()


@pytest.fixture
async def harness() -> AsyncIterator[FakeM17Harness]:
    driver = FakeM17Harness()
    yield driver
    await driver.aclose()


class TestM17Fake(M17SetupSuite):
    pass


# --- the fake's own guards ---------------------------------------------------------------------


async def test_fake_defaults_to_the_same_site_local_layout() -> None:
    origins = await FakeSetup().get_public_origins()
    assert origins == PublicOrigins(
        api_public_origin="http://localhost:8000",
        ui_origins=["http://localhost:5173"],
        warnings=[],
    )


async def _warnings_for(api: str, ui: str) -> list[str]:
    fake = FakeSetup(api_public_origin=api, ui_origins=[ui])
    return list((await fake.get_public_origins()).warnings)


async def test_fake_does_not_collapse_two_companies_under_co_uk_into_one_site() -> None:
    # A last-two-labels rule reduces both hosts to ``co.uk`` and admits a cross-site layout.
    assert await _warnings_for("https://api.company-a.co.uk", "https://ui.company-b.co.uk") == [
        "cross_site"
    ]


async def test_fake_does_not_collapse_two_companies_under_com_au_into_one_site() -> None:
    # The same fault under a second multi-label suffix, so the fix is not a ``co.uk`` special case.
    assert await _warnings_for("https://api.company-a.com.au", "https://ui.company-b.com.au") == [
        "cross_site"
    ]


async def test_fake_keeps_one_company_under_co_uk_as_one_site() -> None:
    # The multi-label rule must take the label left of the suffix, not refuse the whole suffix.
    assert await _warnings_for("https://api.company.co.uk", "https://ui.company.co.uk") == []


async def test_fake_keeps_subdomains_of_one_dot_com_domain_as_one_site() -> None:
    # The fix must not invert the rule for the plain one-label suffix the suite relies on.
    assert await _warnings_for("https://a.example.com", "https://b.example.com") == []


async def test_fake_refuses_to_call_a_suffix_it_does_not_know_one_site() -> None:
    # Under an unknown suffix the fake cannot tell where the registrable domain starts, so two
    # different hosts are cross-site; only the identical host is the same site.
    assert await _warnings_for("https://api.company.zz", "https://ui.company.zz") == ["cross_site"]
    assert await _warnings_for("https://app.company.zz", "https://app.company.zz") == []


async def test_fake_install_checks_are_configurable() -> None:
    from oaf_kernel.contracts.m17_setup import InstallCheck

    fake = FakeSetup()
    assert await fake.get_install_checks() == []
    check = InstallCheck(code="not_https", message_key="install_check.not_https")
    fake.set_install_checks([check])
    assert await fake.get_install_checks() == [check]


@pytest.mark.parametrize(
    "code",
    [
        "setup.token_invalid",
        "setup.already_completed",
        "setup.origin_invalid",
    ],
)
async def test_fake_first_admin_raises_each_code_it_can_be_told_to(
    harness: FakeM17Harness, code: Any
) -> None:
    harness.fake.fail_next(code)
    from oaf_kernel.testing.m01_identity import error_code

    assert await error_code(harness.create_first_admin(FIRST_RUN_TOKEN, "op@example.com")) == code
    await harness.create_first_admin(FIRST_RUN_TOKEN, "op@example.com")


async def test_fake_setup_token_never_shows_its_hash_in_repr() -> None:
    fake = FakeSetup()
    token = fake._token
    assert token is not None
    assert token.token_hash not in repr(token) and token.token_hash not in repr(fake.__dict__)
    assert token.purpose in repr(token)


async def test_fake_accepts_the_fixed_recovery_token_once_after_finish(
    harness: FakeM17Harness,
) -> None:
    from oaf_kernel.fakes.m17_setup import RECOVERY_TOKEN
    from oaf_kernel.testing.m01_identity import error_code
    from oaf_kernel.testing.m17_setup import NEW_PASSWORD, OPERATOR, operator_session, through_step

    early = harness.recover(RECOVERY_TOKEN, OPERATOR, NEW_PASSWORD, "v-9")
    op = await operator_session(harness)
    assert await error_code(early) == "setup.token_invalid"  # not before finish_setup
    await through_step(harness, op, 6)
    await harness.finish(op)
    await harness.recover(RECOVERY_TOKEN, OPERATOR, NEW_PASSWORD, "v-9")
    again = harness.recover(RECOVERY_TOKEN, OPERATOR, "planted-new-password-3", "v-10")
    assert await error_code(again) == "setup.token_invalid"


async def test_fake_runner_check_after_the_finish_records_no_step(harness: FakeM17Harness) -> None:
    """After the finish a failing check still answers and leaves step 6 as the finish saw it."""
    from oaf_kernel.testing.m17_setup import operator_session, through_step

    op = await operator_session(harness)
    await through_step(harness, op, 6)
    await harness.finish(op)
    await harness.runner_problems("docker_unreachable")
    assert (await harness.run_runner_check(op)).ok is False
    assert (await harness.setup_status()).steps[6] == "done"


async def test_fake_last_upgrade_check_is_the_newest_and_names_a_failure(
    harness: FakeM17Harness,
) -> None:
    """``getLastUpgradeCheck``: not found before any check, then the newest record; a check that
    did not pass names at least one problem, so ``passed: false`` never comes with none."""
    from oaf_kernel.testing.m01_identity import error_code
    from oaf_kernel.testing.m17_setup import operator_session

    op = await operator_session(harness)
    ctx = await harness._ctx(op)
    assert await error_code(harness.fake.get_last_upgrade_check(ctx)) == "maintenance.not_found"
    harness.fake.record_maintenance("backup", "ok")
    assert await error_code(harness.fake.get_last_upgrade_check(ctx)) == "maintenance.not_found"
    harness.fake.record_maintenance("upgrade_check", "ok", to_version="0.9.0")
    passed = await harness.fake.get_last_upgrade_check(ctx)
    assert (passed.passed, passed.problems, passed.target_version) == (True, [], "0.9.0")
    await harness.advance(timedelta(minutes=1))
    harness.fake.record_maintenance("upgrade_check", "failed")
    failed = await harness.fake.get_last_upgrade_check(ctx)
    assert failed.passed is False
    assert [(p.code, p.message_key) for p in failed.problems] == [
        ("failed", "upgrade_check.failed")
    ]
    admin = await harness.tenant_admin("A")
    refused = harness.fake.get_last_upgrade_check(await harness._ctx(admin))
    assert await error_code(refused) == "auth.operator_required"


async def test_fake_first_admin_login_ends_through_the_handoff_code(
    harness: FakeM17Harness,
) -> None:
    """The fake's part of the REAL_ONLY handoff test: the reply holds only the handoff code,
    which signs the operator in once."""
    from oaf_kernel.testing.m01_identity import error_code

    reply = await harness.create_first_admin(FIRST_RUN_TOKEN, "op@example.com", verifier="v-1")
    assert reply.fields == {"handoff_code"}
    session = await harness.complete_login(reply.handoff_code, "v-1")
    assert (await harness.current_user(session))["email"] == "op@example.com"
    replayed = harness.complete_login(reply.handoff_code, "v-1")
    assert await error_code(replayed) == "auth.handoff_invalid"


def test_fake_statuses_are_section_5s() -> None:
    from oaf_kernel.fakes.m17_setup import STATUS
    from oaf_kernel.testing.m17_setup import SECTION_5

    contract = {code: status for code, status, _, _ in SECTION_5 if status is not None}
    assert {c: s for c, s in STATUS.items() if c in contract} == contract
