# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""Runs ``M03RunnerMintSuite`` against ``FakeVaultInternal`` over ``FakeVault`` (oaf-kernel#185).

The harness seeds M5's binding in process (``FakeVault.bind``) and reads M3's minted records back;
the suite calls the runner's two operations under a bound run credential, as the listener would.
"""

import secrets
from datetime import UTC, datetime
from typing import Literal

import pytest
from pydantic import SecretStr

from oaf_kernel.context import Actor, CredentialKind, TenantContext
from oaf_kernel.contracts.m03_vault import MintForRun, VaultInternalV1
from oaf_kernel.fakes.m03_vault import FakeVault, FakeVaultInternal
from oaf_kernel.ids import new_id
from oaf_kernel.internal.contract import declared_operations
from oaf_kernel.testing.harness import REAL_ONLY, SUITES
from oaf_kernel.testing.m03_vault import RUNNER_MINT_SECTION_7, M03RunnerMintSuite, api_key

_ACTOR_KIND: dict[str, Literal["user", "api_key", "run", "job"]] = {
    "api_key": "api_key",
    "run": "run",
    "job": "job",
}
_PREFIX = {"user": "usr", "api_key": "key", "run": "run", "job": "job"}


def _ctx(tenant: str, kind: CredentialKind, actor_id: str | None = None) -> TenantContext:
    actor_kind = _ACTOR_KIND.get(kind, "user")
    return TenantContext(
        tenant_id=tenant,
        actor=Actor(kind=actor_kind, id=actor_id or new_id(_PREFIX[actor_kind])),
        credential=kind,
        credential_hash=SecretStr(secrets.token_hex(16)),
        source="api_key" if kind == "api_key" else "ui",
        request_id=new_id("req"),
    )


class FakeRunnerMintHarness:
    kind: Literal["fake"] = "fake"

    def __init__(self) -> None:
        self.clock = datetime(2026, 11, 19, 9, 0, tzinfo=UTC)
        self.fake = FakeVault(clock=lambda: self.clock)
        self.served = FakeVaultInternal(self.fake)

    async def context(
        self, tenant: str, kind: CredentialKind, role: str | None = None
    ) -> TenantContext:
        return _ctx(tenant, kind)

    def now(self) -> datetime:
        return self.clock

    async def tenant_with_key(self) -> str:
        tenant = new_id("ten")
        await self.fake.create_tenant_key(_ctx(tenant, "session"))
        return tenant

    async def run_context(self, tenant: str) -> TenantContext:
        return _ctx(tenant, "run")

    async def bind_connection(self, run: TenantContext, *, oauth: bool = False) -> str:
        admin = _ctx(run.tenant_id, "session")
        secret = await self.fake.create_secret(admin, f"conn-{new_id('con')}", api_key())
        connection = new_id("con")
        self.fake.bind(run.actor.id, connection, secret.id, mintable=not oauth)
        return connection

    def internal(self) -> VaultInternalV1:
        return self.served  # type: ignore[return-value]  # serves the runner's two operations

    async def minted(self, run_id: str) -> dict[str, datetime | None]:
        return {m.id: m.revoked_at for m in self.fake.minted if m.run_id == run_id}


@pytest.fixture
async def harness() -> FakeRunnerMintHarness:
    h = FakeRunnerMintHarness()
    await h.fake.create_initial_master_key()
    return h


class TestM03RunnerMintFake(M03RunnerMintSuite):
    """The suite against the fake: it has no ``REAL_ONLY`` names, so every one must pass."""


def test_runner_mint_suite_is_registered_and_is_section_7() -> None:
    assert SUITES["M03RunnerMintSuite"] is M03RunnerMintSuite
    assert "M03RunnerMintSuite" not in REAL_ONLY
    written = {n for n in dir(M03RunnerMintSuite) if n.startswith("test_")}
    assert written == set(RUNNER_MINT_SECTION_7)


def test_the_fake_serves_the_runners_two_operations() -> None:
    served = {op.name for op in declared_operations(VaultInternalV1)} & {
        "mint_for_run",
        "revoke_minted",
    }
    assert served == {"mint_for_run", "revoke_minted"}
    for name in served:
        assert callable(getattr(FakeVaultInternal, name, None)), name


async def test_the_fake_refuses_a_call_with_no_bound_credential() -> None:
    """Unbound is a programming error, not an anonymous caller: it never answers."""
    served = FakeVaultInternal(FakeVault())
    with pytest.raises(RuntimeError):
        await served.mint_for_run(MintForRun(connection_id="con_planted"))
