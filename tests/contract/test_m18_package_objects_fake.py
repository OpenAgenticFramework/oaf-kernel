# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""Runs ``M18PackageObjectsSuite`` against ``FakeFilesInternal`` over ``FakeFiles``
(oaf-kernel#185).

The harness stores a package's objects the way M5's install does (the archive by identity digest,
signatures and certificates as ``extension_signature`` objects keyed by the digest of their bytes)
and records them as the package's, which ``oaf-api`` reads from M5 in process.
"""

import hashlib
from collections.abc import AsyncIterator
from typing import Any, Literal

import pytest

from oaf_kernel.context import TenantContext
from oaf_kernel.contracts.m18_files import (
    FilesInternalV1,
    GetInstallationObjectForRun,
    InstallationObjectKind,
)
from oaf_kernel.fakes.m18_files import FakeFiles, FakeFilesInternal
from oaf_kernel.testing.harness import REAL_ONLY, SUITES
from oaf_kernel.testing.m18_files import (
    PACKAGE_OBJECTS_SECTION_7,
    PACKAGE_OBJECTS_SUITE,
    M18PackageObjectsSuite,
    StoredPackage,
)


async def _one(data: bytes) -> AsyncIterator[bytes]:
    yield data


def _handle(data: bytes) -> str:
    return "sha256:" + hashlib.sha256(data).hexdigest()


class FakePackageObjectsHarness:
    kind: Literal["fake"] = "fake"

    def __init__(self) -> None:
        self.fake = FakeFiles()
        self.served = FakeFilesInternal(self.fake)

    async def context(self, tenant: str, kind: Any = "session", role: Any = None) -> TenantContext:
        return self.fake.context(tenant, kind)

    async def put_package(
        self, identity: str, archive: bytes, signatures: list[bytes], certificates: list[bytes]
    ) -> StoredPackage:
        await self.fake.put_installation_object("extension_archive", identity, _one(archive))
        handles: dict[str, list[str]] = {"sig": [], "cert": []}
        for key, bodies in (("sig", signatures), ("cert", certificates)):
            for body in bodies:
                handle = _handle(body)
                await self.fake.put_installation_object("extension_signature", handle, _one(body))
                handles[key].append(handle)
        self.served.add_package_objects(identity, [*handles["sig"], *handles["cert"]])
        return StoredPackage(identity, tuple(handles["sig"]), tuple(handles["cert"]))

    async def run(self, tenant: str, pins: list[str]) -> str:
        run_id = self.fake.add_run(tenant)
        self.fake.pin_packages(run_id, pins)
        return run_id

    async def run_context(self, tenant: str, run_id: str) -> TenantContext:
        return self.fake.context(tenant, "run", actor_id=run_id)

    def internal(self) -> FilesInternalV1:
        return self.served

    async def corrupt(self, kind: InstallationObjectKind, identity_digest: str) -> None:
        self.fake.corrupt_installation_object(kind, identity_digest)


@pytest.fixture
def harness() -> FakePackageObjectsHarness:
    return FakePackageObjectsHarness()


class TestM18PackageObjectsFake(M18PackageObjectsSuite):
    """The suite against the fake: it has no ``REAL_ONLY`` names, so every one must pass."""


def test_package_objects_suite_is_registered_and_is_section_7() -> None:
    assert SUITES[PACKAGE_OBJECTS_SUITE] is M18PackageObjectsSuite
    assert PACKAGE_OBJECTS_SUITE not in REAL_ONLY
    written = {n for n in dir(M18PackageObjectsSuite) if n.startswith("test_")}
    assert written == set(PACKAGE_OBJECTS_SECTION_7)


def test_a_chunk_is_bounded_at_four_mib() -> None:
    digest = "sha256:" + "a" * 64
    common = {"package_digest": digest, "kind": "extension_archive", "identity_digest": digest}
    GetInstallationObjectForRun(**common, length=4 * 1024 * 1024)
    with pytest.raises(ValueError):
        GetInstallationObjectForRun(**common, length=4 * 1024 * 1024 + 1)
