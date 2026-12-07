# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""M04 suites against the fakes: ``FakeLLMProvider`` and ``FakeProviders``."""

from collections.abc import Sequence
from datetime import timedelta
from typing import Any, Literal

import pytest
from pydantic import SecretStr

from oaf_kernel.audit import AuditEntry
from oaf_kernel.context import Actor, AuditSource, CredentialKind, TenantContext
from oaf_kernel.contracts.m03_vault import SecretMeta
from oaf_kernel.contracts.m04_providers import GetPrices, ModelRef, ProvidersInternalV1, UsageRecord
from oaf_kernel.events import Event
from oaf_kernel.fakes.m03_vault import FakeVault
from oaf_kernel.fakes.m04_providers import FIXTURE_MODELS, FakeProviders, FakeProvidersInternal
from oaf_kernel.ids import new_id
from oaf_kernel.internal.contract import declared_operations
from oaf_kernel.providers import FakeLLMProvider, ModelInfo, ScriptItem
from oaf_kernel.testing.harness import REAL_ONLY, SUITES, Role
from oaf_kernel.testing.m03_vault import SecretRead
from oaf_kernel.testing.m04_llm_provider import M04LLMProviderSuite
from oaf_kernel.testing.m04_providers import (
    MODEL_LIST_SECTION_7,
    RUNNER_PRICES_SECTION_7,
    M04ModelListSuite,
    M04ProvidersSuite,
    M04RunnerPricesSuite,
)

_ACTOR: dict[CredentialKind, tuple[Any, AuditSource]] = {
    "session": ("user", "ui"),
    "api_key": ("api_key", "api_key"),
    "run": ("run", "system"),
    "delegation": ("publisher", "publisher"),
    "job": ("job", "system"),
    "approval_link": ("user", "ui"),
    "file_link": ("user", "file_link"),
}


class _Base:
    kind: Literal["fake"] = "fake"

    async def context(
        self, tenant: str, kind: CredentialKind, role: Role | None = None
    ) -> TenantContext:
        actor_kind, source = _ACTOR[kind]
        return TenantContext(
            tenant_id=tenant,
            actor=Actor(kind=actor_kind, id=f"{actor_kind}-{tenant}"),
            credential=kind,
            credential_hash=SecretStr(f"planted-hash-{tenant}-{kind}"),
            source=source,
            request_id=new_id("req"),
        )


class FakeLLMHarness(_Base):
    #: The fake answers from a script, so whatever the script says the model was is reported.
    echoes_answered_model = True

    async def advance(self, delta: timedelta) -> None:
        return None

    def provider_with_script(
        self,
        script: Sequence[ScriptItem],
        *,
        models: Sequence[ModelInfo] = (),
        base_url: str | None = None,
    ) -> FakeLLMProvider:
        return FakeLLMProvider(script, models=models)


class _PinnedVersions:
    """M06's ``count_versions_using_provider`` over versions the test says are published."""

    def __init__(self) -> None:
        self.pins: list[tuple[str, ModelRef]] = []

    async def count_versions_using_provider(self, ctx: TenantContext, provider_id: str) -> int:
        return sum(t == ctx.tenant_id and m.provider_id == provider_id for t, m in self.pins)


class FakeProvidersHarness(_Base):
    def __init__(self) -> None:
        self.vault = FakeVault(clock=lambda: self.service.now())
        self.agents = _PinnedVersions()
        self.service = FakeProviders(vault=self.vault, agents=self.agents)
        self.fixture_models = FIXTURE_MODELS
        self._keyed: set[str] = set()

    async def context(
        self, tenant: str, kind: CredentialKind, role: Role | None = None
    ) -> TenantContext:
        # Seeding: the installation's master key and each tenant's key exist before any provider
        # does (M17 first run, M2 tenant creation), so M3 can take a provider key at once.
        if not self._keyed:
            await self.vault.create_initial_master_key()
        if tenant not in self._keyed:
            await self.vault.create_tenant_key(await super().context(tenant, "session"))
            self._keyed.add(tenant)
        return await super().context(tenant, kind, role)

    async def advance(self, delta: timedelta) -> None:
        self.service.advance(delta)

    async def set_key_test_outcome(
        self, ctx: TenantContext, provider: str, error_code: str | None
    ) -> None:
        self.service.set_key_test_outcome(ctx, provider, error_code)

    async def broker_forwarded_context(self, tenant: str) -> tuple[TenantContext, TenantContext]:
        # The fake has no broker or internal adapter: the forwarded context is the run's own
        # credential under a new request, which is what M4 must receive (ruling R2).
        run = await self.context(tenant, "run")
        return run, run.model_copy(update={"request_id": new_id("req")})

    async def secret_reads(self, ctx: TenantContext) -> list[SecretRead]:
        return [
            SecretRead(
                tenant=r.tenant, secret=r.secret, service=r.service, run=r.run, reason=r.reason
            )
            for r in self.vault.reads
            if r.tenant == ctx.tenant_id
        ]

    async def secret_meta(self, ctx: TenantContext, handle: str) -> SecretMeta | None:
        return self.vault.inspect_secret(ctx.tenant_id, handle)

    async def audit_entries(self, ctx: TenantContext) -> list[AuditEntry]:
        return [e for e in self.service.audit if e.tenant_id == ctx.tenant_id]

    async def events(self, ctx: TenantContext) -> list[Event]:
        return [e for e in self.service.events if e.tenant_id == ctx.tenant_id]

    async def usage_records(self, ctx: TenantContext) -> list[UsageRecord]:
        return self.service.usage_records(ctx)

    async def set_catalogue(
        self, ctx: TenantContext, provider_id: str, models: Sequence[ModelInfo]
    ) -> None:
        self.service.set_catalogue(ctx, provider_id, models)

    async def allow_egress(self, base_url: str) -> None:
        self.service.allow_egress(base_url)

    async def revoke_egress(self, base_url: str) -> None:
        self.service.revoke_egress(base_url)

    async def resolve_name(self, name: str, *addresses: str) -> None:
        self.service.resolve(name, *addresses)

    async def provider_key_secret_count(self, ctx: TenantContext) -> int:
        return len(self.vault.provider_key_secrets(ctx.tenant_id))

    async def openapi(self) -> dict[str, Any]:
        raise AssertionError("the fake serves no OpenAPI document (REAL_ONLY)")

    async def publish_version_pinning(self, ctx: TenantContext, model: ModelRef) -> None:
        self.agents.pins.append((ctx.tenant_id, model))


class TestM04LLMProviderOnFake(M04LLMProviderSuite):
    @pytest.fixture
    def harness(self) -> FakeLLMHarness:
        return FakeLLMHarness()


class TestM04ProvidersOnFake(M04ProvidersSuite):
    @pytest.fixture
    def harness(self) -> FakeProvidersHarness:
        return FakeProvidersHarness()


class TestM04ModelListOnFake(M04ModelListSuite):
    """The suite against the fake: it has no ``REAL_ONLY`` names, so every one must pass."""

    @pytest.fixture
    def harness(self) -> FakeProvidersHarness:
        return FakeProvidersHarness()


async def test_the_listed_order_is_by_provider_id_not_by_creation(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The suite's negative control creates its providers in id order, since ids are time-ordered;
    here the two orders are made to differ."""
    from oaf_kernel.contracts.m04_providers import ProviderCreate
    from oaf_kernel.fakes import m04_providers as fake
    from oaf_kernel.pagination import PageParams

    later, earlier = sorted((new_id("prv"), new_id("prv")), reverse=True)
    ids = iter([later, earlier])
    monkeypatch.setattr(fake, "new_id", lambda p: next(ids) if p == "prv" else new_id(p))
    harness = FakeProvidersHarness()
    ctx = await harness.context("tenant_a", "session", "admin")
    for name in ("first", "second"):
        created = await harness.service.create_provider(
            ctx, ProviderCreate(kind="openai", name=name, key=SecretStr("sk-planted-order"))
        )
        await harness.set_catalogue(
            ctx, created.id, [ModelInfo(model_name="z"), ModelInfo(model_name="a")]
        )
    page = await harness.service.list_models(ctx, None, PageParams())
    assert [(m.provider_name, m.model_name) for m in page.items] == [
        ("second", "z"),
        ("second", "a"),
        ("first", "z"),
        ("first", "a"),
    ]


def test_model_list_suite_is_registered_and_is_the_amendments_section_7() -> None:
    assert SUITES["M04ModelListSuite"] is M04ModelListSuite
    assert "M04ModelListSuite" not in REAL_ONLY
    written = {n for n in dir(M04ModelListSuite) if n.startswith("test_")}
    assert written == set(MODEL_LIST_SECTION_7)


class FakeRunnerPricesHarness(FakeProvidersHarness):
    """The prices suite's harness: ``FakeProvidersHarness`` and the listener's one operation."""

    def internal(self) -> ProvidersInternalV1:
        return FakeProvidersInternal(self.service)  # type: ignore[return-value]  # get_prices only


class TestM04RunnerPricesOnFake(M04RunnerPricesSuite):
    """The suite against the fake: it has no ``REAL_ONLY`` names, so every one must pass."""

    @pytest.fixture
    def harness(self) -> FakeRunnerPricesHarness:
        return FakeRunnerPricesHarness()


def test_runner_prices_suite_is_registered_and_is_section_7() -> None:
    assert SUITES["M04RunnerPricesSuite"] is M04RunnerPricesSuite
    assert "M04RunnerPricesSuite" not in REAL_ONLY
    written = {n for n in dir(M04RunnerPricesSuite) if n.startswith("test_")}
    assert written == set(RUNNER_PRICES_SECTION_7)


def test_the_fake_serves_get_prices() -> None:
    assert "get_prices" in {op.name for op in declared_operations(ProvidersInternalV1)}
    assert callable(getattr(FakeProvidersInternal, "get_prices", None))


async def test_the_prices_fake_refuses_a_call_with_no_bound_credential() -> None:
    """Unbound is a programming error, not an anonymous caller: it never answers."""
    served = FakeProvidersInternal(FakeProvidersHarness().service)
    with pytest.raises(RuntimeError):
        await served.get_prices(GetPrices(provider_id="prv_planted", model_name="m"))


async def test_fake_providers_hand_out_copies_not_their_rows() -> None:
    """A frozen model still holds lists: what an operation returns or is given must not alias the
    fake's stored rows (a caller appending to a returned list changes nothing)."""
    from decimal import Decimal

    from oaf_kernel.contracts.m04_providers import (
        ModelDefaultsUpdate,
        ModelRef,
        ProviderCreate,
        SpendLimit,
        SpendLimits,
    )
    from oaf_kernel.pagination import PageParams

    harness = FakeProvidersHarness()
    ctx = await harness.context("tenant_a", "session", "admin")
    fake = harness.service
    created = await fake.create_provider(
        ctx, ProviderCreate(kind="openai", name="p", key=SecretStr("sk-planted-copy"))
    )
    ref = ModelRef(provider_id=created.id, model_name=created.models[0].model_name)
    returned = await fake.set_model_defaults(ctx, ModelDefaultsUpdate(fallback_order=[ref]))
    returned.fallback_order.append(ref)
    (await fake.get_defaults(ctx)).fallback_order.append(ref)
    assert (await fake.get_defaults(ctx)).fallback_order == [ref]

    given = SpendLimits(limits=[SpendLimit(period="day", amount=Decimal(1), currency="USD")])
    await fake.set_spend_limits(ctx, given)
    given.limits.append(SpendLimit(period="day", amount=Decimal(2), currency="USD"))
    (await fake.get_spend_limits(ctx)).limits.clear()
    assert len((await fake.get_spend_limits(ctx)).limits) == 1

    name = next(m.model_name for m in created.models if m.capabilities.reasoning_modes)
    before = list((await fake.get_model(ctx, created.id, name)).capabilities.reasoning_modes)
    created.models[0].capabilities.reasoning_modes.append("forged")
    (await fake.get_model(ctx, created.id, name)).capabilities.reasoning_modes.append("forged")
    page = await fake.list_models(ctx, None, PageParams())
    for m in page.items:
        m.capabilities.reasoning_modes.append("forged")
    assert (await fake.get_model(ctx, created.id, name)).capabilities.reasoning_modes == before
    assert all("forged" not in m.capabilities.reasoning_modes for m in FIXTURE_MODELS["openai"])
