# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""Runs ``M05RunnerPackagesSuite`` against ``FakeToolsInternal`` over ``FakeTools``
(oaf-kernel#185).

Packages are installed through the fake's real install path (the one kernel verifier, the kit's
test root); a run's pins come from a stand-in for ``M09.get_run_pins`` that answers a run of the
caller's own tenant only, as M9 does under RLS.
"""

import itertools
from pathlib import Path

import pytest
from pydantic import SecretStr

from oaf_kernel.context import Actor, CredentialKind, TenantContext
from oaf_kernel.contracts.m05_tools import ApprovedPublisher, ToolsInternalV1, TrustRoot
from oaf_kernel.contracts.m09_orchestrator import DefinitionRef, PackagePin, RunPins
from oaf_kernel.errors import ApiError
from oaf_kernel.fakes.m05_tools import FakeTools, FakeToolsInternal
from oaf_kernel.testing.harness import REAL_ONLY, SUITES
from oaf_kernel.testing.m05_packages import PUBLISHER, TEST_ROOT
from oaf_kernel.testing.m05_tools import RUNNER_PACKAGES_SECTION_7, M05RunnerPackagesSuite

_SEQ = itertools.count(1)
_ACTOR_KIND = {"api_key": "api_key", "run": "run", "job": "job"}


def _ctx(tenant: str, kind: CredentialKind, actor_id: str | None = None) -> TenantContext:
    return TenantContext(
        tenant_id=tenant,
        actor=Actor(kind=_ACTOR_KIND.get(kind, "user"), id=actor_id or f"act_{next(_SEQ)}"),  # type: ignore[arg-type]
        credential=kind,
        credential_hash=SecretStr("hash-planted"),
        source="ui",
        request_id="req_1",
    )


class RunPinsStandIn:
    """``M09.get_run_pins``: a run of the caller's own tenant, else ``run.not_found``."""

    def __init__(self) -> None:
        self._runs: dict[str, tuple[str, list[PackagePin]]] = {}

    def pin(self, ctx: TenantContext, packages: list[PackagePin]) -> None:
        self._runs[ctx.actor.id] = (ctx.tenant_id, list(packages))

    async def get_run_pins(self, ctx: TenantContext, run_id: str) -> RunPins:
        found = self._runs.get(run_id)
        if found is None or found[0] != ctx.tenant_id:
            raise ApiError("run.not_found", status=404)
        return RunPins(
            definition=DefinitionRef(kind="agent", id="agt_planted", version=1),
            packages=found[1],
            image_versions={},
            expression_language_version=None,
        )


class FakeRunnerPackagesHarness:
    kind = "fake"

    def __init__(self) -> None:
        self.fake = FakeTools()
        self.pins = RunPinsStandIn()
        self.served = FakeToolsInternal(self.fake, self.pins)
        self._operator: TenantContext | None = None
        self.fake._approved.add(
            ApprovedPublisher(publisher=PUBLISHER, root_fingerprint=TEST_ROOT.fingerprint)
        )

    async def context(self, tenant: str, kind: CredentialKind, role: str | None = None):
        return _ctx(tenant, kind)

    async def operator_context(self) -> TenantContext:
        if self._operator is None:
            self._operator = _ctx("installation", "session", actor_id="usr_operator")
            self.fake.add_operator(self._operator.actor.id)
        return self._operator

    async def install_package(self, ctx, archive: Path, signatures, certs) -> str:
        return await self.fake.install_package(ctx, archive, signatures, certs)

    async def run_context(self, tenant: str, packages: list[PackagePin]) -> TenantContext:
        ctx = _ctx(tenant, "run", actor_id=f"run_{next(_SEQ):032x}")
        self.pins.pin(ctx, packages)
        return ctx

    def internal(self) -> ToolsInternalV1:
        return self.served  # type: ignore[return-value]  # serves the runner's two operations

    async def trust_policy(self) -> TrustRoot:
        return await self.fake.get_trust_policy()


@pytest.fixture
def harness() -> FakeRunnerPackagesHarness:
    return FakeRunnerPackagesHarness()


class TestM05RunnerPackagesFake(M05RunnerPackagesSuite):
    """The suite against the fake: it has no ``REAL_ONLY`` names, so every one must pass."""


def test_runner_packages_suite_is_registered_and_is_section_7() -> None:
    assert SUITES["M05RunnerPackagesSuite"] is M05RunnerPackagesSuite
    assert "M05RunnerPackagesSuite" not in REAL_ONLY
    written = {n for n in dir(M05RunnerPackagesSuite) if n.startswith("test_")}
    assert written == set(RUNNER_PACKAGES_SECTION_7)


async def test_the_fake_refuses_package_mounts_with_no_bound_credential() -> None:
    """Unbound is a programming error, not an anonymous caller: it never answers."""
    from oaf_kernel.contracts.m05_tools import PackageMountsRequest

    served = FakeToolsInternal(FakeTools(), RunPinsStandIn())
    pin = PackagePin(package="acme/echo", version="1.0.0", identity_digest="sha256:" + "1" * 64)
    with pytest.raises(RuntimeError):
        await served.package_mounts(PackageMountsRequest(packages=[pin]))
