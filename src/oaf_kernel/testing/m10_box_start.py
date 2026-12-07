# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""The runner's box start across M05 and M18 (oaf-kernel#185): one suite that walks what
``oaf-runner``'s ``start_box`` does with a pinned extension package, end to end.

``M05RunnerPackagesSuite`` and ``M18PackageObjectsSuite`` each hold one module to its operation.
Neither can see whether the two agree: a mount whose handles M18 cannot fetch passes both. This
suite closes that gap. Under the run's own credential it asks M5 for the mounts of the run's
pins, fetches every object each mount names from M18 in chunks, checks each against the digest M18
answers and each envelope against its own handle, and then verifies the archive with the one
kernel verifier against the trust policy M5 answers with no credential -- what the box does at
every start.

It runs against the kernel fakes (``FakeToolsInternal`` and ``FakeFilesInternal`` sharing one
install) and, in ``oaf-api``, against the two listeners as service ``runner``.
"""

import hashlib
import tempfile
from pathlib import Path
from typing import Protocol

from oaf_kernel.context import TenantContext
from oaf_kernel.contracts.m05_tools import (
    PackageMountsRequest,
    ToolsInternalV1,
    TrustPolicyQuery,
    TrustRoot,
)
from oaf_kernel.contracts.m09_orchestrator import PackagePin
from oaf_kernel.contracts.m18_files import (
    FilesInternalV1,
    GetInstallationObjectForRun,
    InstallationObjectKind,
)
from oaf_kernel.db import bind_credential
from oaf_kernel.packages.extract import safe_extract
from oaf_kernel.packages.verify import verify_package
from oaf_kernel.testing.harness import ContractHarness, ContractSuite, register_suite
from oaf_kernel.testing.m05_packages import sample_manifest, signed_package

__all__ = ["BOX_START_SECTION_7", "RunnerBoxStartHarness", "RunnerBoxStartSuite"]

#: The names this suite holds (M10 section 7 *Box start across M05 and M18*, oaf-kernel#185).
BOX_START_SECTION_7 = ("test_box_start_mounts_fetches_and_verifies_each_pinned_package",)

#: A small chunk, so even the kit's small archive is read in several calls, as a large one is.
_STEP = 4096


class RunnerBoxStartHarness(ContractHarness, Protocol):
    """``tools`` and ``files`` are ``ToolsInternalV1`` and ``FilesInternalV1`` as ``oaf-runner``
    calls them, reading the credential bound with ``bind_credential``. ``install_package`` is M5's
    operator install, which stores the package's objects in M18; before the first one the harness
    has pinned ``TEST_ROOT`` and approved the kit's ``PUBLISHER`` for it."""

    async def operator_context(self) -> TenantContext: ...
    async def install_package(
        self, ctx: TenantContext, archive: Path, signatures: list[bytes], certs: list[bytes]
    ) -> str: ...
    async def run_context(self, tenant: str, packages: list[PackagePin]) -> TenantContext:
        """A fresh run of ``tenant`` whose version pins exactly ``packages`` (M9's
        ``get_run_pins``, which M5 and M18 both read), and its own ``run`` credential."""
        ...

    def tools(self) -> ToolsInternalV1: ...
    def files(self) -> FilesInternalV1: ...


async def _fetch(
    files: FilesInternalV1, package: str, kind: InstallationObjectKind, handle: str
) -> bytes:
    """One object, read by offset until its size, checked against the digest M18 answers."""
    data = b""
    for _ in range(100_000):
        chunk = await files.get_installation_object_for_run(
            GetInstallationObjectForRun(
                package_digest=package,
                kind=kind,
                identity_digest=handle,
                offset=len(data),
                length=_STEP,
            )
        )
        data += chunk.data
        if len(data) >= chunk.size or not chunk.data:
            break
    assert len(data) == chunk.size, handle
    assert hashlib.sha256(data).hexdigest() == chunk.content_sha256, handle
    return data


def _handle(raw: bytes) -> str:
    return "sha256:" + hashlib.sha256(raw).hexdigest()


@register_suite
class RunnerBoxStartSuite(ContractSuite):
    """``harness`` is a ``RunnerBoxStartHarness``."""

    async def test_box_start_mounts_fetches_and_verifies_each_pinned_package(
        self, harness: RunnerBoxStartHarness, tmp_path: Path
    ) -> None:
        op = await harness.operator_context()
        name = sample_manifest()["name"]
        pins: list[PackagePin] = []
        for version in ("1.0.0", "1.1.0"):
            signed = signed_package(tmp_path / version, sample_manifest(version=version))
            await harness.install_package(
                op, signed.archive, [signed.signature], [signed.certificate]
            )
            pins.append(PackagePin(package=name, version=version, identity_digest=signed.identity))
        run = await harness.run_context("t1", pins)
        tools, files = harness.tools(), harness.files()
        trust: TrustRoot = await tools.get_trust_policy(TrustPolicyQuery())  # no credential
        with bind_credential(run):
            mounts = (await tools.package_mounts(PackageMountsRequest(packages=pins))).mounts
            assert [m.identity_digest for m in mounts] == [p.identity_digest for p in pins]
            for mount in mounts:
                package = mount.identity_digest
                archive = await _fetch(files, package, "extension_archive", mount.archive_object)
                signatures = [
                    await _fetch(files, package, "extension_signature", h)
                    for h in mount.signature_objects
                ]
                certificates = [
                    await _fetch(files, package, "extension_signature", h)
                    for h in mount.certificate_objects
                ]
                for handle, raw in zip(
                    (*mount.signature_objects, *mount.certificate_objects),
                    (*signatures, *certificates),
                    strict=True,
                ):
                    assert handle == _handle(raw)
                # What the box does at every start: the one verifier, the runner's trust root.
                with tempfile.TemporaryDirectory(dir=tmp_path) as scratch:
                    file = Path(scratch) / "package.oafx"
                    file.write_bytes(archive)
                    tree = safe_extract(file, Path(scratch) / "tree")
                    verified = verify_package(tree, signatures, certificates, trust)
                assert verified.identity == package
                assert (verified.manifest.name, verified.manifest.version) == (
                    mount.package,
                    mount.package_version,
                )
