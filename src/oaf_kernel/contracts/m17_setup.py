# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""M17 Install & setup: the contract's section 2a types and Protocol, verbatim.

Source: the glue repository's ``docs/architecture/contracts/M17-install-setup.md``. A change here is
a design change: fix the contract there first. Docstrings and comments keep the contract's wording,
so some lines run past the length limit.
"""

# ruff: noqa: E501

from datetime import datetime
from typing import Literal, Protocol

from pydantic import BaseModel, model_validator

from oaf_kernel.runner_problems import RunnerProblemCode

__all__ = [
    "SETUP_LINK_LIFETIME_HOURS",
    "InstallCheck",
    "LastUpgradeCheck",
    "PublicOrigins",
    "RunnerCheckProblem",
    "RunnerCheckReport",
    "Setup",
    "UpgradeCheckProblem",
]

# Section 1 (fix round 1): a setup link expires 24 hours after it is created.
SETUP_LINK_LIFETIME_HOURS = 24


class PublicOrigins(BaseModel):
    api_public_origin: str  # e.g. "https://api.example.com"
    ui_origins: list[str]  # exact origins, never "*"
    warnings: list[Literal["cross_site", "not_https"]]


class InstallCheck(BaseModel):
    code: Literal["setup_unfinished", "not_https", "cross_site", "last_backup_failed"]
    message_key: str  # catalogue key for the UI, e.g. "install_check.not_https"


class RunnerCheckProblem(BaseModel):
    """One entry of ``RunnerCheckReport.problems``, which section 3 gives inline as
    ``{code, message_key}``; named here as ``InstallCheck`` is, so the list has a type.

    M17 serves the **key**, not the text, exactly as ``InstallCheck`` does: step 6 calls
    ``M10.runner_check``, whose ``RunnerProblem`` carries the resolved ``message`` in one language,
    and M17 turns the code back into ``runner.problem.<code>`` for the UI to resolve. Keep them
    distinct -- a key is stable and a text is not.
    """

    code: RunnerProblemCode
    message_key: str  # ``runner.problem.<code>``; build it with ``runner_problem_key``


class RunnerCheckReport(BaseModel):
    """``runRunnerCheck``'s answer (phase 2): ``ok`` is true exactly when ``problems`` is empty.

    The same invariant M10's ``RunnerCheck`` holds, restated here because this is the type the
    public API serves and nothing would otherwise stop the two drifting apart.
    """

    ok: bool
    problems: list[RunnerCheckProblem]

    @model_validator(mode="after")
    def _ok_iff_no_problems(self) -> "RunnerCheckReport":
        if self.ok == bool(self.problems):
            raise ValueError("ok must be true exactly when problems is empty")
        return self


class UpgradeCheckProblem(BaseModel):
    """One entry of ``LastUpgradeCheck.problems`` (section 3, ``getLastUpgradeCheck``): one thing the
    last upgrade check says would break, named for the UI's catalogue.

    ``message_key`` is ``upgrade_check.<code>``; ``params`` are that catalogue entry's interpolations,
    so every value is a string.
    """

    code: str
    message_key: str
    params: dict[str, str]


class LastUpgradeCheck(BaseModel):
    """``getLastUpgradeCheck``'s answer (phase 2, decision D2): the newest ``oaf-admin upgrade-check``
    result, read only. A check that did not pass names at least one problem; the whole report stays
    behind ``getMaintenanceRecord``.
    """

    target_version: str | None = None
    ran_at: datetime
    passed: bool
    problems: list[UpgradeCheckProblem]
    durations: dict[str, float]


class Setup(Protocol):
    async def get_public_origins(self) -> PublicOrigins:
        """The API's public origin and the recorded UI origins; no tenant, no credential."""

    async def get_install_checks(self) -> list[InstallCheck]:
        """Standing warnings for platform health: setup unfinished, not on HTTPS, cross-site layout, last backup result."""
