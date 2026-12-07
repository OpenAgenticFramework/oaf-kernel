# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""Runs ``M03WatcherSecretSuite`` against ``FakeVaultInternal`` over ``FakeVault`` (oaf-kernel#224).

The harness mints one job credential per poll and records its binding with
``FakeVault.bind_watcher_poll``, with the connection's secret handle M3 would ask M5 for, so the
fake reads the admitted secret from the credential and never from the request. A rotation or a
deletion changes M5's answer (``set_watcher_connection_secret``, ``delete_watcher_connection``),
which the fake reads on every call.
"""

import secrets
from collections.abc import Sequence
from typing import Literal

import pytest
from pydantic import SecretStr

from oaf_kernel.context import Actor, CredentialKind, TenantContext
from oaf_kernel.contracts.m03_vault import UseSecret, VaultInternalV1
from oaf_kernel.db import bind_credential
from oaf_kernel.errors import ApiError
from oaf_kernel.fakes.m03_vault import FakeVault, FakeVaultInternal
from oaf_kernel.ids import new_id
from oaf_kernel.internal.contract import declared_operations
from oaf_kernel.testing.harness import REAL_ONLY, SUITES
from oaf_kernel.testing.m03_vault import (
    PLANT,
    WATCHER_SECRET_NAMES,
    M03WatcherSecretSuite,
    SecretRead,
    api_key,
)

_ACTOR_KIND: dict[str, Literal["user", "api_key", "run", "job"]] = {
    "api_key": "api_key",
    "run": "run",
    "job": "job",
}
_PREFIX = {"user": "usr", "api_key": "key", "run": "run", "job": "job"}


def _ctx(tenant: str, kind: CredentialKind) -> TenantContext:
    actor_kind = _ACTOR_KIND.get(kind, "user")
    return TenantContext(
        tenant_id=tenant,
        actor=Actor(kind=actor_kind, id=new_id(_PREFIX[actor_kind])),
        credential=kind,
        credential_hash=SecretStr(secrets.token_hex(32)),
        source="system",
        request_id=new_id("req"),
    )


class FakeWatcherSecretHarness:
    kind: Literal["fake"] = "fake"

    def __init__(self) -> None:
        self.fake = FakeVault()
        self.served = FakeVaultInternal(self.fake)
        self._secret_of: dict[str, str] = {}  # connection id -> secret id, M5's answer

    async def context(
        self, tenant: str, kind: CredentialKind, role: str | None = None
    ) -> TenantContext:
        return _ctx(tenant, kind)

    async def tenant_with_key(self) -> str:
        tenant = new_id("ten")
        await self.fake.create_tenant_key(_ctx(tenant, "session"))
        return tenant

    async def connection_secret(self, tenant: str, value: str = PLANT) -> tuple[str, str]:
        connection = new_id("con")
        secret = await self.fake.create_secret(
            _ctx(tenant, "session"), f"conn-{connection}", api_key(value)
        )
        self._secret_of[connection] = secret.id
        return connection, secret.id

    async def rotate_connection_secret(self, tenant: str, connection_id: str, value: str) -> str:
        secret = await self.fake.create_secret(
            _ctx(tenant, "session"), f"conn-{connection_id}-{new_id('rot')}", api_key(value)
        )
        self._secret_of[connection_id] = secret.id
        self.fake.set_watcher_connection_secret(connection_id, secret.id)
        return secret.id

    async def delete_connection(self, tenant: str, connection_id: str) -> None:
        del self._secret_of[connection_id]
        self.fake.delete_watcher_connection(connection_id)

    async def watcher_poll_context(self, tenant: str, connection_id: str) -> TenantContext:
        ctx = _ctx(tenant, "job")
        self.fake.bind_watcher_poll(
            ctx, new_id("trg"), connection_id, self._secret_of[connection_id]
        )
        return ctx

    async def firing_job_context(self, tenant: str) -> TenantContext:
        # A firing's binding is M11's and M1's; M3 sees only that it is no watcher poll.
        return _ctx(tenant, "job")

    async def plain_job_context(self, tenant: str) -> TenantContext:
        return _ctx(tenant, "job")

    def internal(self) -> VaultInternalV1:
        return self.served  # type: ignore[return-value]  # serves the operations these suites call

    def reads(self) -> Sequence[SecretRead]:
        return [
            SecretRead(
                tenant=r.tenant, secret=r.secret, service=r.service, run=r.run, reason=r.reason
            )
            for r in self.fake.reads
        ]


@pytest.fixture
async def harness() -> FakeWatcherSecretHarness:
    h = FakeWatcherSecretHarness()
    await h.fake.create_initial_master_key()
    return h


class TestM03WatcherSecretFake(M03WatcherSecretSuite):
    """Every name runs on the fake: none is ``REAL_ONLY``."""


def test_the_suite_is_registered_and_holds_exactly_its_names() -> None:
    assert SUITES["M03WatcherSecretSuite"] is M03WatcherSecretSuite
    assert "M03WatcherSecretSuite" not in REAL_ONLY
    written = {n for n in dir(M03WatcherSecretSuite) if n.startswith("test_")}
    assert written == set(WATCHER_SECRET_NAMES)


def test_the_operation_is_triggers_under_job_only_and_returns_a_secret() -> None:
    ops = {op.name: op for op in declared_operations(VaultInternalV1)}
    use = ops["use_secret"]
    assert (use.spec.callers, use.spec.kinds) == (frozenset({"triggers"}), frozenset({"job"}))
    assert use.spec.returns_secret and not use.spec.mutating
    assert use.request_model is UseSecret


def test_the_request_names_a_secret_and_the_watcher_reason_only() -> None:
    from pydantic import ValidationError

    assert UseSecret(secret_id="sec_1").reason == "watcher_poll"
    for bad in (
        {"secret_id": "sec_1", "reason": "oauth_refresh"},
        {"secret_id": "sec_1", "connection_id": "con_1"},
        {"secret_id": ""},
    ):
        with pytest.raises(ValidationError):
            UseSecret.model_validate(bad)


async def test_a_binding_of_another_tenant_reads_nothing(
    harness: FakeWatcherSecretHarness,
) -> None:
    """A binding recorded for one tenant does not follow the same credential hash into another,
    even when the secret named is the bound one."""
    tenant = await harness.tenant_with_key()
    connection, secret_id = await harness.connection_secret(tenant)
    poll = await harness.watcher_poll_context(tenant, connection)
    moved = poll.model_copy(update={"tenant_id": await harness.tenant_with_key()})
    with bind_credential(moved), pytest.raises(ApiError) as refused:
        await harness.served.use_secret(UseSecret(secret_id=secret_id))
    assert refused.value.code == "auth.forbidden"
    assert harness.fake.reads == []


async def test_a_deleted_secret_of_the_bound_connection_is_not_found(
    harness: FakeWatcherSecretHarness,
) -> None:
    tenant = await harness.tenant_with_key()
    connection, secret_id = await harness.connection_secret(tenant)
    poll = await harness.watcher_poll_context(tenant, connection)
    await harness.fake.delete_secret(_ctx(tenant, "session"), secret_id)
    with bind_credential(poll), pytest.raises(ApiError) as refused:
        await harness.served.use_secret(UseSecret(secret_id=secret_id))
    assert refused.value.code == "vault.secret_not_found"


def test_only_a_job_credential_is_bound_to_a_watcher_poll() -> None:
    with pytest.raises(ValueError):
        FakeVault().bind_watcher_poll(_ctx("ten_1", "run"), "trg_1", "con_1", "sec_1")
