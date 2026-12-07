# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""``FakeSetup``: contract M17 section 6.

In-memory singleton state. ``get_public_origins`` returns the configured origins (by default
``http://localhost:8000`` for the API and ``http://localhost:5173`` for the UI, the same-site local
layout of ADR 0009 point 11), so M1 and M12 can be built and tested before M17.
``get_install_checks`` returns a configurable list. The setup flow accepts the fixed test setup
token (``FIRST_RUN_TOKEN``) once, records steps in order, and drives the M1 and M3 fakes it is
given, and M4's (step 3: ``create_initial_master_key`` and ``vault_health``; step 4:
``list_providers``, done once a provider's key test is ok); after ``finish_setup`` it
accepts the fixed recovery token (``RECOVERY_TOKEN``) once and calls the M1 fake's
``reset_operator_access``. ``setup_link`` stands for ``oaf-admin setup-link``: a new link
that replaces any unused one. It can be told to raise any of the section 6 codes (``fail_next``).

The public operations are the section 3 ``operationId``s in snake case; the operator's ones take
the operator's context and check it with ``M01.require_operator(recent_second_factor=True)``. None
takes a tenant id. The response models below are the section 3 shapes as the fake returns them;
``oaf-api`` owns the served ones.

Section 6 control hooks: ``setup_link``, ``set_ui_origins``, ``set_install_checks``,
``record_maintenance`` (the commands write these rows as ``oaf_maint``) and ``fail_next``.
"""

import hashlib
import secrets
from collections.abc import Sequence
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from ipaddress import ip_address
from typing import Any, Literal, Protocol
from urllib.parse import urlsplit

from pydantic import BaseModel, SecretStr

from oaf_kernel.context import TenantContext
from oaf_kernel.contracts.m01_identity import Directory, SetupHooks
from oaf_kernel.contracts.m03_vault import MasterKeys
from oaf_kernel.contracts.m04_providers import Provider
from oaf_kernel.contracts.m10_runner import RunnerCheck
from oaf_kernel.contracts.m17_setup import (
    SETUP_LINK_LIFETIME_HOURS,
    InstallCheck,
    LastUpgradeCheck,
    PublicOrigins,
    RunnerCheckProblem,
    RunnerCheckReport,
    UpgradeCheckProblem,
)
from oaf_kernel.errors import ApiError
from oaf_kernel.fakes.clock import FakeClock
from oaf_kernel.ids import new_id
from oaf_kernel.pagination import Page, PageParams
from oaf_kernel.runner_problems import runner_problem_key

__all__ = [
    "DEFAULT_API_PUBLIC_ORIGIN",
    "DEFAULT_UI_ORIGINS",
    "FIRST_RUN_TOKEN",
    "RECOVERY_TOKEN",
    "STATUS",
    "FakeSetup",
    "HandoffReply",
    "InstallationVersion",
    "MaintenanceRecord",
    "MasterKeyStatus",
    "SetupStatus",
    "StepState",
]

DEFAULT_API_PUBLIC_ORIGIN = "http://localhost:8000"
DEFAULT_UI_ORIGINS: tuple[str, ...] = ("http://localhost:5173",)
FIRST_RUN_TOKEN = SecretStr("planted-setup-token-first-run")
RECOVERY_TOKEN = SecretStr("planted-setup-token-recovery")

# M17 section 5, the codes with an HTTP status.
STATUS: dict[str, int] = {
    "setup.token_invalid": 401,
    "setup.already_completed": 409,
    "setup.step_out_of_order": 409,
    "setup.step_not_skippable": 409,
    "setup.step_incomplete": 409,
    "setup.master_key_exists": 409,
    "setup.origin_invalid": 400,
    "installation.version_source_unreachable": 502,
    "maintenance.not_found": 404,
    "request.validation": 422,
}
InjectableCode = Literal[
    "setup.token_invalid",
    "setup.already_completed",
    "setup.step_out_of_order",
    "setup.step_not_skippable",
    "setup.step_incomplete",
    "setup.master_key_exists",
    "setup.origin_invalid",
    "installation.version_source_unreachable",
]

StepNumber = Literal[1, 2, 3, 4, 5, 6, 7]
STEPS: tuple[StepNumber, ...] = (1, 2, 3, 4, 5, 6, 7)
# Phase 1 delivered steps 1-5 and 7's landing; phase 2 adds step 6, the runner check, and the
# finish requires it (section 3, ruled 2026-10-31; built in oaf-api#384). Step 6 is recorded by
# ``run_runner_check`` only: the latest check decides it until the finish.
REQUIRED_BEFORE_FINISH: tuple[StepNumber, ...] = (1, 2, 3, 4, 5, 6)
SKIPPABLE: frozenset[int] = frozenset({5})
TokenPurpose = Literal["first_run", "recovery"]
MaintenanceKind = Literal[
    "backup", "restore", "upgrade_check", "upgrade", "rollback", "restore_drill"
]
_LOOPBACK_NAMES = frozenset({"localhost"})
MAX_PROVIDER_PAGE = 200


class Identity(SetupHooks, Directory, Protocol):
    """What the fake drives on M1: its setup hooks and ``require_operator``."""


class RunnerHealth(Protocol):
    """What the fake drives on M10 for step 6: ``runRunnerCheck`` -> ``M10.runner_check``."""

    async def runner_check(self) -> RunnerCheck: ...


class ProviderList(Protocol):
    """What the fake reads on M4 for step 4: M4's ``listProviders`` for the operator's tenant."""

    async def list_providers(self, ctx: TenantContext, params: PageParams) -> Page[Provider]: ...


class StepState(BaseModel):
    step: int
    state: Literal["pending", "done", "skipped"]


class SetupStatus(BaseModel):
    open: bool
    steps: list[StepState]
    origins: PublicOrigins
    completed_at: datetime | None = None


class HandoffReply(BaseModel):
    handoff_code: SecretStr  # single use; the UI completes with M1's completeLogin


class MasterKeyStatus(BaseModel):
    key_id: str
    backup_confirmed: bool  # download and confirm are M3's operations


class MaintenanceRecord(BaseModel):
    id: str
    kind: MaintenanceKind
    from_version: str | None
    to_version: str | None
    started_at: datetime
    finished_at: datetime | None
    result: str
    report: dict[str, Any]


class InstallationVersion(BaseModel):
    current: str
    latest: str
    changelog: str


@dataclass
class _SetupToken:
    token_hash: str = field(repr=False)
    purpose: TokenPurpose
    created_at: datetime
    expires_at: datetime


def _sha256(value: str) -> str:
    return hashlib.sha256(value.encode()).hexdigest()


def _err(code: str) -> ApiError:
    return ApiError(code, status=STATUS[code])


def _origin_or_none(value: str) -> str | None:
    """``value`` when it is an exact origin (``scheme://host[:port]``, http or https), else None."""
    try:
        parts = urlsplit(value)
        parts.port  # noqa: B018 - raises on a port that is not a number in range
    except ValueError:
        return None
    if parts.scheme not in {"http", "https"} or not parts.hostname:
        return None
    if parts.username is not None or parts.password is not None or "*" in value:
        return None
    if value != f"{parts.scheme}://{parts.netloc}" or value != value.lower():
        return None  # a path, query, fragment, trailing slash or upper case is not an origin
    return value


def _is_loopback(host: str) -> bool:
    if host in _LOOPBACK_NAMES:
        return True
    try:
        return ip_address(host.strip("[]")).is_loopback
    except ValueError:
        return False


# The public suffixes this fake knows. Hosts the suite and its dependents use sit under these; any
# other suffix is unknown and the fake will not guess where the registrable domain starts.
_ONE_LABEL_SUFFIXES = frozenset({"com", "org", "net", "test", "example"})
_TWO_LABEL_SUFFIXES = frozenset({"co.uk", "org.uk", "com.au", "co.jp", "github.io"})


def _site(host: str) -> str:
    """The host's site for the same-site comparison. ADR 0009 point 3 compares registrable domains
    (public-suffix aware). The fake has no public suffix list; it knows a short, explicit set of
    suffixes (``_ONE_LABEL_SUFFIXES``, ``_TWO_LABEL_SUFFIXES``) and the registrable domain is the
    known suffix plus one label: ``api.company.co.uk`` and ``ui.company.co.uk`` are one site,
    ``api.company-a.co.uk`` and ``ui.company-b.co.uk`` are two. An IP address, a single-label name,
    a host that is itself a known suffix, and any host under a suffix the fake does not know stand
    for themselves, so two different such hosts are cross-site.

    Where it differs from the real check: the real one knows every suffix, so under an unknown
    suffix it can call two hosts one site where the fake says cross-site (the fake errs towards the
    warning, never away from it). And a private suffix nested under a known one (``herokuapp.com``,
    say) is not in the set, so there the fake treats two tenants' hosts as one site; test such a
    layout against the real check."""
    try:
        ip_address(host.strip("[]"))
        return host
    except ValueError:
        pass
    labels = host.split(".")
    for size, known in ((2, _TWO_LABEL_SUFFIXES), (1, _ONE_LABEL_SUFFIXES)):
        if len(labels) > size and ".".join(labels[-size:]) in known:
            return ".".join(labels[-size - 1 :])
    return host


def _warnings(api: str, uis: Sequence[str]) -> list[Literal["cross_site", "not_https"]]:
    warnings: list[Literal["cross_site", "not_https"]] = []
    origins = [urlsplit(o) for o in (api, *uis)]
    if any(o.scheme == "http" and not _is_loopback(o.hostname or "") for o in origins):
        warnings.append("not_https")
    api_site = _site(origins[0].hostname or "")
    if any(_site(o.hostname or "") != api_site for o in origins[1:]):
        warnings.append("cross_site")
    return warnings


class FakeSetup:
    """``Setup`` and the section 3 operations, in memory."""

    def __init__(
        self,
        *,
        identity: Identity | None = None,
        vault: MasterKeys | None = None,
        providers: ProviderList | None = None,
        runner_health: RunnerHealth | None = None,
        clock: FakeClock | None = None,
        api_public_origin: str = DEFAULT_API_PUBLIC_ORIGIN,
        ui_origins: Sequence[str] = DEFAULT_UI_ORIGINS,
        current_version: str = "0.0.0",
    ) -> None:
        self.clock = clock or FakeClock()
        self._identity = identity
        self._vault = vault
        self._providers = providers
        self._runner_health = runner_health
        self.api_public_origin = api_public_origin
        self.ui_origins = list(ui_origins)
        self.steps: dict[int, Literal["pending", "done", "skipped"]] = dict.fromkeys(
            STEPS, "pending"
        )
        self.steps[1] = "done"  # completed by first-boot, which printed the first link
        self.completed_at: datetime | None = None
        self._token: _SetupToken | None = self._new_token(FIRST_RUN_TOKEN, "first_run")
        self._install_checks: list[InstallCheck] = []
        self._records: dict[str, MaintenanceRecord] = {}
        self._failures: list[InjectableCode] = []
        self.current_version = current_version
        self.latest_version = current_version
        self.changelog = ""

    # --- Setup (section 2a) ------------------------------------------------------------------

    async def get_public_origins(self) -> PublicOrigins:
        return PublicOrigins(
            api_public_origin=self.api_public_origin,
            ui_origins=list(self.ui_origins),
            warnings=_warnings(self.api_public_origin, self.ui_origins),
        )

    async def get_install_checks(self) -> list[InstallCheck]:
        return [c.model_copy() for c in self._install_checks]

    # --- section 6 control hooks -------------------------------------------------------------

    def setup_link(self) -> SecretStr:
        """``oaf-admin setup-link``: a new one-time link (24 hours) replacing any unused one;
        first run before ``finish_setup``, recovery after."""
        value = SecretStr(f"planted-setup-token-{secrets.token_hex(16)}")
        purpose: TokenPurpose = "recovery" if self.completed_at is not None else "first_run"
        self._token = self._new_token(value, purpose)
        return value

    def set_ui_origins(
        self, ui_origins: Sequence[str], api_public_origin: str | None = None
    ) -> None:
        self.ui_origins = list(ui_origins)
        if api_public_origin is not None:
            self.api_public_origin = api_public_origin

    def set_install_checks(self, checks: Sequence[InstallCheck]) -> None:
        self._install_checks = [c.model_copy() for c in checks]

    def record_maintenance(
        self,
        kind: MaintenanceKind,
        result: str,
        *,
        from_version: str | None = None,
        to_version: str | None = None,
        report: dict[str, Any] | None = None,
    ) -> str:
        record_id = new_id("mnt")
        now = self.clock.now()
        self._records[record_id] = MaintenanceRecord(
            id=record_id,
            kind=kind,
            from_version=from_version,
            to_version=to_version,
            started_at=now,
            finished_at=now,
            result=result,
            report=dict(report or {}),
        )
        return record_id

    def fail_next(self, code: InjectableCode, calls: int = 1) -> None:
        """Raise ``code`` from the next ``calls`` operations that can raise it."""
        self._failures.extend([code] * calls)

    # --- public operations: first run ---------------------------------------------------------

    async def get_setup_status(self) -> SetupStatus:
        return SetupStatus(
            open=self.completed_at is None,
            steps=[StepState(step=n, state=self.steps[n]) for n in STEPS],
            origins=await self.get_public_origins(),
            completed_at=self.completed_at,
        )

    async def create_first_admin(
        self,
        token: SecretStr,
        email: str,
        password: SecretStr,
        name: str,
        language: str,
        verifier_hash: str,
        ui_origin: str,
    ) -> HandoffReply:
        self._raise_injected(
            "setup.token_invalid", "setup.already_completed", "setup.origin_invalid"
        )
        setup_token = self._valid_token(token, "first_run")
        if self.completed_at is not None:
            raise _err("setup.already_completed")
        origin = _origin_or_none(ui_origin)
        if origin is None:
            raise _err("setup.origin_invalid")
        if language not in {"en", "es"}:
            raise ApiError("request.validation", status=422, details={"field": "language"})
        first = await self._m1().create_first_admin(email, password, name, language, verifier_hash)
        # One transaction in the real module: the token is consumed and the origin written only
        # once M1 has created the admin.
        self._consume(setup_token)
        self.ui_origins = [origin]
        return HandoffReply(handoff_code=first.handoff_code)

    async def recover_operator_access(
        self, token: SecretStr, email: str, password: SecretStr, verifier_hash: str
    ) -> HandoffReply:
        self._raise_injected("setup.token_invalid")
        setup_token = self._valid_token(token, "recovery")
        recovery = await self._m1().reset_operator_access(email, password, verifier_hash)
        self._consume(setup_token)
        return HandoffReply(handoff_code=recovery.handoff_code)

    async def complete_setup_step(
        self, ctx: TenantContext, step: int, state: Literal["done", "skipped"]
    ) -> SetupStatus:
        await self._operator(ctx)
        self._raise_injected(
            "setup.step_out_of_order", "setup.step_not_skippable", "setup.step_incomplete"
        )
        if step not in self.steps or state not in {"done", "skipped"}:
            raise ApiError("request.validation", status=422, details={"field": "step"})
        if state == "skipped" and step not in SKIPPABLE:
            raise _err("setup.step_not_skippable")
        self._require_done_before(step)
        if state == "done":
            await self._check_step_complete(ctx, step)
        self.steps[step] = state
        return await self.get_setup_status()

    async def create_master_key(self, ctx: TenantContext) -> MasterKeyStatus:
        await self._operator(ctx)
        self._raise_injected("setup.master_key_exists", "setup.step_out_of_order")
        self._require_done_before(3)
        try:
            # M3 creates the master key and installation key version 1 together.
            info = await self._m3().create_initial_master_key()
        except ApiError as exc:
            if exc.code == "vault.master_key_exists":
                raise _err("setup.master_key_exists") from None
            raise
        return MasterKeyStatus(
            key_id=info.key_id, backup_confirmed=info.backup_confirmed_at is not None
        )

    async def finish_setup(self, ctx: TenantContext) -> SetupStatus:
        await self._operator(ctx)
        self._raise_injected("setup.step_incomplete")
        if self.completed_at is None:
            if any(self.steps[n] == "pending" for n in REQUIRED_BEFORE_FINISH):
                raise _err("setup.step_incomplete")
            self.completed_at = self.clock.now()
            self.steps[7] = "done"
            self._token = self._new_token(RECOVERY_TOKEN, "recovery")
        return await self.get_setup_status()

    async def run_runner_check(self, ctx: TenantContext) -> RunnerCheckReport:
        """``runRunnerCheck`` (phase 2, step 6): M10's check, as keys rather than resolved text.

        M10 answers ``RunnerProblem``, whose ``message`` is already resolved into one language.
        M17 serves the **key** (``InstallCheck``'s shape), so the UI chooses the language; the code
        is the same either way and is what names the missing piece.

        Before the finish the latest check decides step 6: a pass sets it ``done``, a failure sets
        it back to ``pending`` (section 3, ``oaf.record_runner_check``). After the finish it still
        answers and records nothing. The fake runs one check at a time, so "the later-started check
        wins" is simply the last call.
        """
        await self._operator(ctx)
        self._raise_injected("setup.step_out_of_order")
        self._require_done_before(6)
        check = await self._m10().runner_check()
        problems = [
            RunnerCheckProblem(code=p.code, message_key=runner_problem_key(p.code))
            for p in check.problems
        ]
        if self.completed_at is None:
            self.steps[6] = "pending" if problems else "done"
        return RunnerCheckReport(ok=not problems, problems=problems)

    # --- public operations: operator settings -------------------------------------------------

    async def get_operator_origins(self, ctx: TenantContext) -> PublicOrigins:
        """``getPublicOrigins``: the operator's view of what ``get_public_origins`` returns."""
        await self._operator(ctx)
        return await self.get_public_origins()

    async def set_public_origins(
        self, ctx: TenantContext, api_public_origin: str, ui_origins: Sequence[str]
    ) -> PublicOrigins:
        await self._operator(ctx)
        self._raise_injected("setup.origin_invalid")
        api = _origin_or_none(api_public_origin)
        uis = [_origin_or_none(o) for o in ui_origins]
        if api is None or not uis or any(o is None for o in uis):
            raise _err("setup.origin_invalid")
        self.api_public_origin = api
        self.ui_origins = [o for o in uis if o is not None]
        return await self.get_public_origins()

    async def get_installation_version(self, ctx: TenantContext) -> InstallationVersion:
        await self._operator(ctx)
        self._raise_injected("installation.version_source_unreachable")
        return InstallationVersion(
            current=self.current_version, latest=self.latest_version, changelog=self.changelog
        )

    async def list_maintenance_records(
        self, ctx: TenantContext, kind: MaintenanceKind | None = None, limit: int = 50
    ) -> list[MaintenanceRecord]:
        await self._operator(ctx)
        records = [r for r in self._records.values() if kind is None or r.kind == kind]
        records.sort(key=lambda r: (r.started_at, r.id), reverse=True)
        return [r.model_copy() for r in records[:limit]]

    async def get_maintenance_record(self, ctx: TenantContext, record_id: str) -> MaintenanceRecord:
        await self._operator(ctx)
        record = self._records.get(record_id)
        if record is None:
            raise _err("maintenance.not_found")
        return record.model_copy()

    async def get_last_upgrade_check(self, ctx: TenantContext) -> LastUpgradeCheck:
        """``getLastUpgradeCheck`` (decision D2): the newest ``upgrade_check`` record, read only.

        ``maintenance.not_found`` when no check has ever run, never an empty answer a caller could
        read as a pass. The fake names one problem for a check that did not pass: ``not_finished``
        for an open record, ``interrupted``, else ``failed``; the real module names each finding.
        """
        await self._operator(ctx)
        checks = [r for r in self._records.values() if r.kind == "upgrade_check"]
        if not checks:
            raise _err("maintenance.not_found")
        record = max(checks, key=lambda r: (r.started_at, r.id))
        passed = record.finished_at is not None and record.result == "ok"
        problems: list[UpgradeCheckProblem] = []
        if not passed:
            if record.finished_at is None:
                code = "not_finished"
            elif record.result == "interrupted":
                code = "interrupted"
            else:
                code = "failed"
            problems.append(
                UpgradeCheckProblem(code=code, message_key=f"upgrade_check.{code}", params={})
            )
        raw = record.report.get("durations")
        durations = (
            {k: float(v) for k, v in raw.items() if isinstance(v, int | float)}
            if isinstance(raw, dict)
            else {}
        )
        return LastUpgradeCheck(
            target_version=record.to_version,
            ran_at=record.started_at,
            passed=passed,
            problems=problems,
            durations=durations,
        )

    # --- internals ----------------------------------------------------------------------------

    def _m3(self) -> MasterKeys:
        if self._vault is None:
            raise RuntimeError("this FakeSetup was built without an M3 fake: pass vault=")
        return self._vault

    def _m10(self) -> RunnerHealth:
        if self._runner_health is None:
            raise RuntimeError("this FakeSetup was built without an M10 fake: pass runner_health=")
        return self._runner_health

    def _m1(self) -> Identity:
        if self._identity is None:
            raise RuntimeError("this FakeSetup was built without an M1 fake: pass identity=")
        return self._identity

    async def _operator(self, ctx: TenantContext) -> None:
        await self._m1().require_operator(ctx, recent_second_factor=True)

    def _new_token(self, value: SecretStr, purpose: TokenPurpose) -> _SetupToken:
        now = self.clock.now()
        return _SetupToken(
            token_hash=_sha256(value.get_secret_value()),
            purpose=purpose,
            created_at=now,
            expires_at=now + timedelta(hours=SETUP_LINK_LIFETIME_HOURS),
        )

    def _valid_token(self, value: SecretStr, purpose: TokenPurpose) -> _SetupToken:
        token = self._token
        if (
            token is None
            or not secrets.compare_digest(token.token_hash, _sha256(value.get_secret_value()))
            or token.purpose != purpose
            or self.clock.now() >= token.expires_at
        ):
            raise _err("setup.token_invalid")
        return token

    def _consume(self, token: _SetupToken) -> None:
        if self._token is token:
            self._token = None

    def _require_done_before(self, step: int) -> None:
        if any(self.steps[n] == "pending" for n in REQUIRED_BEFORE_FINISH if n < step):
            raise _err("setup.step_out_of_order")

    async def _a_provider_tested_ok(self, ctx: TenantContext) -> bool:
        if self._providers is None:
            raise RuntimeError("this FakeSetup was built without an M4 fake: pass providers=")
        params = PageParams(limit=MAX_PROVIDER_PAGE)
        while True:
            page = await self._providers.list_providers(ctx, params)
            if any(p.status == "ok" for p in page.items):
                return True
            if page.next_cursor is None:
                return False
            params = PageParams(limit=MAX_PROVIDER_PAGE, cursor=page.next_cursor)

    async def _check_step_complete(self, ctx: TenantContext, step: int) -> None:
        if step == 2:
            return  # ``_operator`` just passed require_operator(recent_second_factor=True)
        if step == 3:  # done once M3 reports the sealed backup confirmed by upload
            if not (await self._m3().vault_health()).backup_confirmed:
                raise _err("setup.step_incomplete")
            return
        if step == 4:  # done once a provider's live key test is ok (createProvider tests at once)
            if not await self._a_provider_tested_ok(ctx):
                raise _err("setup.step_incomplete")
            return
        if step == 6:  # phase 2: done once the latest runner check passed; recorded by it alone
            if self.steps[6] == "pending":
                raise _err("setup.step_incomplete")
            return
        if step == 7:  # completed by finish_setup
            raise _err("setup.step_incomplete")

    def _raise_injected(self, *codes: InjectableCode) -> None:
        for code in codes:
            if code in self._failures:
                self._failures.remove(code)
                raise _err(code)
