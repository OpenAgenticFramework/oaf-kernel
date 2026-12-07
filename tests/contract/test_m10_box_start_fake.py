# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""Runs ``RunnerBoxStartSuite`` against the kernel fakes (oaf-kernel#185): ``FakeToolsInternal``
and ``FakeFilesInternal`` sharing one install, as ``oaf-api``'s M5 install stores a package's
objects in its own M18.

The harness's install is the bridge a real implementation has inside one process: M5's install
verifies and records the mount, and the archive and envelopes are stored in M18 under exactly the
handles that mount names, which ``FakeFilesInternal`` then records as the package's objects.
"""

import itertools
from pathlib import Path

import pytest
from pydantic import SecretStr

from oaf_kernel.context import Actor, CredentialKind, TenantContext
from oaf_kernel.contracts.m05_tools import ApprovedPublisher, ToolsInternalV1
from oaf_kernel.contracts.m09_orchestrator import DefinitionRef, PackagePin, RunPins
from oaf_kernel.contracts.m18_files import FilesInternalV1
from oaf_kernel.errors import ApiError
from oaf_kernel.fakes.m05_tools import FakeTools, FakeToolsInternal
from oaf_kernel.fakes.m18_files import FakeFiles, FakeFilesInternal
from oaf_kernel.testing.harness import REAL_ONLY, SUITES
from oaf_kernel.testing.m05_packages import PUBLISHER, TEST_ROOT
from oaf_kernel.testing.m10_box_start import BOX_START_SECTION_7, RunnerBoxStartSuite

_SEQ = itertools.count(1)


async def _one(data: bytes):  # type: ignore[no-untyped-def]
    yield data


class Pins:
    """``M09.get_run_pins`` for M5: a run of the caller's own tenant, else ``run.not_found``."""

    def __init__(self) -> None:
        self.runs: dict[str, tuple[str, list[PackagePin]]] = {}

    async def get_run_pins(self, ctx: TenantContext, run_id: str) -> RunPins:
        found = self.runs.get(run_id)
        if found is None or found[0] != ctx.tenant_id:
            raise ApiError("run.not_found", status=404)
        return RunPins(
            definition=DefinitionRef(kind="agent", id="agt_planted", version=1),
            packages=found[1],
            image_versions={},
            expression_language_version=None,
        )


class FakeBoxStartHarness:
    kind = "fake"

    def __init__(self) -> None:
        self.catalogue = FakeTools()
        self.store = FakeFiles()
        self.pins = Pins()
        self.served_tools = FakeToolsInternal(self.catalogue, self.pins)
        self.served_files = FakeFilesInternal(self.store)
        self._operator: TenantContext | None = None
        self.catalogue._approved.add(
            ApprovedPublisher(publisher=PUBLISHER, root_fingerprint=TEST_ROOT.fingerprint)
        )

    async def context(self, tenant: str, kind: CredentialKind, role: str | None = None):
        return TenantContext(
            tenant_id=tenant,
            actor=Actor(kind="user", id=f"usr_{next(_SEQ)}"),
            credential=kind,
            credential_hash=SecretStr("hash-planted"),
            source="ui",
            request_id="req_1",
        )

    async def operator_context(self) -> TenantContext:
        if self._operator is None:
            self._operator = await self.context("installation", "session")
            self.catalogue.add_operator(self._operator.actor.id)
        return self._operator

    async def install_package(self, ctx, archive: Path, signatures, certs) -> str:
        package_id = await self.catalogue.install_package(ctx, archive, signatures, certs)
        [mount] = [m for pid, _, m in self.catalogue._packages.values() if pid == package_id]
        await self.store.put_installation_object(
            "extension_archive", mount.archive_object, _one(archive.read_bytes())
        )
        handles = (*mount.signature_objects, *mount.certificate_objects)
        for handle, raw in zip(handles, (*signatures, *certs), strict=True):
            await self.store.put_installation_object("extension_signature", handle, _one(raw))
        self.served_files.add_package_objects(mount.identity_digest, handles)
        return package_id

    async def run_context(self, tenant: str, packages: list[PackagePin]) -> TenantContext:
        run_id = self.store.add_run(tenant)
        self.store.pin_packages(run_id, [p.identity_digest for p in packages if p.identity_digest])
        ctx = self.store.context(tenant, "run", actor_id=run_id)
        self.pins.runs[run_id] = (tenant, list(packages))
        return ctx

    def tools(self) -> ToolsInternalV1:
        return self.served_tools  # type: ignore[return-value]  # the runner's two reads

    def files(self) -> FilesInternalV1:
        return self.served_files


@pytest.fixture
def harness() -> FakeBoxStartHarness:
    return FakeBoxStartHarness()


class TestRunnerBoxStartFake(RunnerBoxStartSuite):
    """The suite against the fakes: no ``REAL_ONLY`` names."""


def test_box_start_suite_is_registered() -> None:
    assert SUITES["RunnerBoxStartSuite"] is RunnerBoxStartSuite
    assert "RunnerBoxStartSuite" not in REAL_ONLY
    written = {n for n in dir(RunnerBoxStartSuite) if n.startswith("test_")}
    assert written == set(BOX_START_SECTION_7)
