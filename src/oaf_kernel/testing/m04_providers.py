# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""``M04ProvidersSuite``: the ``Providers`` and public-API tests of M04 section 7.

Run against ``FakeProviders`` here and against the M4 service in ``oaf-api``, in process and over
HTTP. The harness drives the service (the ``Providers`` Protocol plus the section 3 operations by
their snake-case ``operationId``) and reads what the service hands to its neighbours: key reads
(M3's access log), audit entries (M13), events (the outbox) and usage records.
"""

from collections.abc import Callable, Sequence
from datetime import UTC, datetime, timedelta
from decimal import Decimal
from itertools import count
from typing import Any, Protocol

import pytest
from pydantic import SecretStr, ValidationError

from oaf_kernel.audit import AuditEntry
from oaf_kernel.context import TenantContext
from oaf_kernel.contracts.m03_vault import SecretMeta
from oaf_kernel.contracts.m04_providers import (
    AwsAccessKey,
    GetPrices,
    KeyTestResult,
    ListedModel,
    ModelDefaults,
    ModelDefaultsUpdate,
    ModelPrice,
    ModelRef,
    NoInjection,
    Provider,
    ProviderCreate,
    Providers,
    ProvidersInternalV1,
    ProviderUpdate,
    ProviderWithTest,
    SigV4Injection,
    SpendLimit,
    SpendLimits,
    UsageQuery,
    UsageRecord,
    UsageRecordIn,
)
from oaf_kernel.db import bind_credential
from oaf_kernel.errors import ApiError, load_messages
from oaf_kernel.events import Event
from oaf_kernel.openapi_rules import TENANT_NAMING_OPERATIONS, check_openapi
from oaf_kernel.pagination import Page, PageParams
from oaf_kernel.providers.types import ModelCapabilities, ModelInfo, ProviderKind
from oaf_kernel.testing.harness import (
    REAL_ONLY,
    ContractHarness,
    ContractSuite,
    register_suite,
)
from oaf_kernel.testing.m03_vault import SecretRead

REAL_ONLY["M04ProvidersSuite"] = frozenset(
    {
        "test_provider_error_rates_have_no_tenant_data",
        "test_operations_take_no_tenant_id",
    }
)

# Planted keys: never real, and long enough that a substring match means the key itself.
KEY = "sk-planted-m04-0123456789abcdef0123"
KEY_2 = "sk-planted-m04-fedcba9876543210fedc"
AWS_ID = "AKIAPLANTEDM04EXAMPLE"
AWS_SECRET = "planted/m04/aws/secret/0123456789abcdefABCD"
PLANTED = (KEY, KEY_2, AWS_ID, AWS_SECRET)


def _id(prefix: str, n: int) -> str:
    return f"{prefix}_0190c0de0000700080000000{n:08x}"


RUN_1, RUN_SPEND, RUN_NONE, RUN_B = (_id("run", n) for n in (1, 0x777, 0, 0xB001))
AGENT, AGENT_2, FORGED = (_id("agv", n) for n in (0xA001, 0xA777, 0xF00D))
WORKFLOW = _id("wfv", 0xC001)

# M04 section 5, verbatim.
MESSAGES: dict[str, tuple[str, str]] = {
    "provider.not_found": ("The provider was not found.", "No se encontró el proveedor."),
    "provider.kind_unsupported": (
        "This kind of provider is not supported.",
        "Este tipo de proveedor no es compatible.",
    ),
    "provider.base_url_required": (
        "This provider needs an address.",
        "Este proveedor necesita una dirección.",
    ),
    "provider.key_required": ("This provider needs a key.", "Este proveedor necesita una clave."),
    "provider.key_rejected": (
        "The provider did not accept this key.",
        "El proveedor no aceptó esta clave.",
    ),
    "provider.payment_required": (
        "The provider needs payment on this account before it will answer.",
        "El proveedor necesita pago en esta cuenta antes de responder.",
    ),
    "provider.conflict": (
        "The provider refused the request because it conflicts with another one.",
        "El proveedor rechazó la solicitud porque entra en conflicto con otra.",
    ),
    "provider.unreachable": (
        "The provider could not be reached. Check its address and try again.",
        "No se pudo contactar al proveedor. Revisa su dirección e inténtalo de nuevo.",
    ),
    "provider.in_use": (
        "This provider is still in use and cannot be deleted.",
        "Este proveedor todavía está en uso y no se puede eliminar.",
    ),
    "model.not_found": (
        "The model was not found for this workspace.",
        "No se encontró el modelo en este espacio de trabajo.",
    ),
    "model.capability_missing": (
        "This model does not support what was asked of it.",
        "Este modelo no admite lo que se le pidió.",
    ),
    "usage.run_not_found": (
        "No usage was found for this run.",
        "No se encontró uso para esta ejecución.",
    ),
    "llm.provider_unavailable": (
        "The AI provider did not answer. Try again shortly.",
        "El proveedor de IA no respondió. Inténtalo de nuevo en un momento.",
    ),
    "llm.provider_error": (
        "The AI provider had an error. Try again shortly.",
        "El proveedor de IA tuvo un error. Inténtalo de nuevo en un momento.",
    ),
    "llm.provider_timeout": (
        "The AI provider took too long. Try again shortly.",
        "El proveedor de IA tardó demasiado. Inténtalo de nuevo en un momento.",
    ),
    "llm.rate_limited": (
        "The AI provider is limiting requests. Try again shortly.",
        "El proveedor de IA está limitando las solicitudes. Inténtalo de nuevo en un momento.",
    ),
    "llm.structured_output_invalid": (
        "The AI answer did not match the required format.",
        "La respuesta de la IA no coincidió con el formato requerido.",
    ),
    "llm.capability_missing": (
        "The model cannot do this (for example, it does not create embeddings).",
        "El modelo no puede hacer esto (por ejemplo, no genera embeddings).",
    ),
}


class ProvidersService(Providers, Protocol):
    """The ``Providers`` Protocol plus the section 3 operations."""

    async def list_providers(self, ctx: TenantContext, params: PageParams) -> Page[Provider]: ...
    async def create_provider(
        self, ctx: TenantContext, body: ProviderCreate
    ) -> ProviderWithTest: ...
    async def update_provider(
        self, ctx: TenantContext, provider_id: str, body: ProviderUpdate
    ) -> Provider: ...
    async def replace_provider_key(
        self, ctx: TenantContext, provider_id: str, key: SecretStr | AwsAccessKey
    ) -> ProviderWithTest: ...
    async def test_provider(self, ctx: TenantContext, provider_id: str) -> KeyTestResult: ...
    async def delete_provider(self, ctx: TenantContext, provider_id: str) -> None: ...
    async def list_provider_models(
        self, ctx: TenantContext, provider_id: str, params: PageParams
    ) -> Page[ModelInfo]: ...
    async def refresh_provider_models(
        self, ctx: TenantContext, provider_id: str
    ) -> Page[ModelInfo]: ...
    async def get_model_defaults(self, ctx: TenantContext) -> ModelDefaults: ...
    async def set_model_defaults(
        self, ctx: TenantContext, body: ModelDefaultsUpdate
    ) -> ModelDefaults: ...
    async def get_spend_limits(self, ctx: TenantContext) -> SpendLimits: ...
    async def set_spend_limits(self, ctx: TenantContext, body: SpendLimits) -> SpendLimits: ...


class M04ProvidersHarness(ContractHarness, Protocol):
    service: ProvidersService
    fixture_models: dict[ProviderKind, tuple[ModelInfo, ...]]  # what a passing key test lists

    async def set_key_test_outcome(
        self, ctx: TenantContext, provider: str, error_code: str | None
    ) -> None:
        """Section 6 control: key tests of ``provider`` (a ``prv_…`` id, or the name of one not
        created yet) in ctx's tenant fail with ``error_code``; ``None`` makes them pass."""
        ...

    async def broker_forwarded_context(self, tenant: str) -> tuple[TenantContext, TenantContext]:
        """Ruling R2: ``(run, forwarded)``. ``run`` is a run's own context; ``forwarded`` is the
        context M4 derives when the broker (service ``oaf-runner``) calls it forwarding that run's
        ``BrokerGrant.run_credential_hash`` in ``OAF-On-Behalf-Of`` (ADR 0020 point 4)."""
        ...

    async def secret_reads(self, ctx: TenantContext) -> list[SecretRead]:
        """M3's access log (``secret_access_log``) for ctx's tenant."""
        ...

    async def secret_meta(self, ctx: TenantContext, handle: str) -> SecretMeta | None:
        """M3's metadata for the secret ``handle`` in ctx's tenant, ``None`` when it does not
        exist. An inspection hook: the public ``get_secret_meta`` does not show a ``provider_key``
        secret."""
        ...

    async def audit_entries(self, ctx: TenantContext) -> list[AuditEntry]: ...
    async def events(self, ctx: TenantContext) -> list[Event]: ...
    async def usage_records(self, ctx: TenantContext) -> list[UsageRecord]: ...
    async def allow_egress(self, base_url: str) -> None:
        """The operator's allowlist (M10): this host and port may be a private address."""
        ...

    async def revoke_egress(self, base_url: str) -> None:
        """Take a host and port off the allowlist again."""
        ...

    async def resolve_name(self, name: str, *addresses: str) -> None:
        """The resolver the address check uses: ``name`` answers ``addresses`` (a name that is
        not given here does not resolve)."""
        ...

    async def provider_key_secret_count(self, ctx: TenantContext) -> int:
        """How many ``provider_key`` secrets M3 holds for ctx's tenant."""
        ...

    async def openapi(self) -> dict[str, Any]: ...
    async def publish_version_pinning(self, ctx: TenantContext, model: ModelRef) -> None:
        """M06 (its fake until the real module): a published agent version in ctx's tenant pins
        ``model``, so ``count_versions_using_provider`` counts it for that model's provider."""
        ...


async def _raises(code: str, awaitable: Any) -> ApiError:
    with pytest.raises(ApiError) as e:
        await awaitable
    assert e.value.code == code, e.value.code
    return e.value


def _usage(provider_id: str, call_id: str, **overrides: Any) -> UsageRecordIn:
    fields: dict[str, Any] = {
        "call_id": call_id,
        "run_id": RUN_1,
        "version_ref": AGENT,
        "provider_id": provider_id,
        "requested_model": "fixture-gpt-large",
        "answered_model": "fixture-gpt-large",
        "input_tokens": 1000,
        "output_tokens": 200,
        "cached_tokens": None,
        "latency_ms": 420,
        "status": "ok",
    }
    fields.update(overrides)
    return UsageRecordIn(**fields)


def _names(models: Sequence[ModelInfo]) -> list[str]:
    return sorted(m.model_name for m in models)


# --- putting the clock somewhere known in a month ----------------------------------------------
#
# A spend limit is per UTC day and per UTC month, and the clock a harness injects is its own: the
# fake starts at a pinned instant, a real harness starts at wall-clock ``now`` (oaf-api's is
# ``datetime.now(UTC) + offset``). So what ``advance(timedelta(days=1))`` *means* used to depend on
# the date the suite happened to run: inside a month it starts a new day, and on the last day of a
# month it starts a new day **and** a new month, resetting the month total with it. A test that
# counted month events therefore measured a different thing once a month (#324).
#
# The tests below choose their position in the month instead of inheriting it.


def _month_start(moment: datetime) -> datetime:
    """``moment``'s UTC month, at its first instant."""
    return moment.replace(day=1, hour=0, minute=0, second=0, microsecond=0)


def _next_month_start(moment: datetime) -> datetime:
    """The first instant of the UTC month after ``moment``'s."""
    first = _month_start(moment)
    return (
        first.replace(year=first.year + 1, month=1)
        if first.month == 12
        else first.replace(month=first.month + 1)
    )


def _mid_month_after(moment: datetime) -> datetime:
    """The 10th of the UTC month after ``moment``, at 00:00.

    Always strictly later than ``moment``, so a harness is only ever asked to move its clock
    forward, and far enough from both ends that several days either way stay inside one month.
    """
    return _next_month_start(moment) + timedelta(days=9)


def _month_end_after(moment: datetime) -> datetime:
    """The last day of the UTC month after ``moment``, at 00:00.

    Strictly later than ``moment``, and exactly one day short of a new month whether that month
    runs to 28, 29, 30 or 31 days -- so one day's advance from here always rolls the month over.
    """
    return _next_month_start(_next_month_start(moment)) - timedelta(days=1)


def _utc(moment: datetime) -> datetime:
    """``moment`` as UTC. The periods are UTC, so the month boundary is computed there."""
    return moment.astimezone(UTC) if moment.tzinfo is not None else moment


#: Probe calls need distinct ``call_id``s: it is the idempotency key, so a repeated one would be
#: deduplicated and hand back the first record -- and with it the clock reading from before the
#: advance, which is exactly what the read-back below is there to catch.
_probes = count()


async def _clock(svc: ProvidersService, run: TenantContext, provider: ProviderWithTest) -> datetime:
    """Where the service's clock is, read from the service's own output.

    ``ContractHarness`` offers ``advance(delta)`` and no way to set an absolute instant, so a test
    that must not depend on the real calendar reads the clock and advances by the difference. The
    reading is a usage record against a model with **no price**: ``UsageRecord.at`` is cut from the
    same clock as the spend periods (``test_query_usage_groups_by_provider_model_day`` pins that
    for every implementer -- one day's advance has to produce two day keys), and a call whose
    ``estimated_cost`` is unknown adds nothing to any spend total, so taking a reading can never
    move a limit.
    """
    unpriced = next(m for m in provider.models if m.price_per_input_token is None)
    probe = await svc.record_usage(
        run,
        _usage(
            provider.id,
            f"clock-probe-{next(_probes)}",
            requested_model=unpriced.model_name,
            answered_model=unpriced.model_name,
        ),
    )
    assert probe.estimated_cost is None, "a clock probe must add nothing to a spend total"
    return probe.at


async def _advance_to(
    harness: M04ProvidersHarness,
    svc: ProvidersService,
    run: TenantContext,
    provider: ProviderWithTest,
    target: Callable[[datetime], datetime],
) -> datetime:
    """Advance the service's clock to ``target(now)`` and return the UTC instant it reached.

    The landing is **read back** rather than assumed. Every implementer runs this suite against its
    own clock, and one that did not move where it was asked would otherwise leave the caller
    depending on the real calendar again without failing -- silently, and only on some dates.

    The read-back compares the UTC date and not the instant, because a real harness's clock keeps
    running: oaf-api's is ``datetime.now(UTC) + offset``, so it lands a few milliseconds past the
    target. Aiming at 00:00 leaves most of a day of slack for that drift.
    """
    was = await _clock(svc, run, provider)
    moment = target(_utc(was))
    assert moment > _utc(was), (
        f"the clock is only ever advanced: {_utc(was).isoformat()} -> {moment.isoformat()}"
    )
    await harness.advance(moment - was)
    landed = _utc(await _clock(svc, run, provider))
    assert landed.date() == moment.date(), (
        f"the clock was advanced to {moment.isoformat()} but reads {landed.isoformat()}: "
        "a harness whose clock does not move where it is asked cannot pin a UTC period"
    )
    return landed


@register_suite
class M04ProvidersSuite(ContractSuite):
    @pytest.fixture
    def svc(self, harness: M04ProvidersHarness) -> ProvidersService:
        return harness.service

    @pytest.fixture
    async def admin(self, harness: M04ProvidersHarness) -> TenantContext:
        return await harness.context("tenant_a", "session", "admin")

    @pytest.fixture
    async def run(self, harness: M04ProvidersHarness) -> TenantContext:
        return await harness.context("tenant_a", "run")

    @staticmethod
    async def _openai(
        svc: ProvidersService, ctx: TenantContext, name: str = "main"
    ) -> ProviderWithTest:
        return await svc.create_provider(
            ctx, ProviderCreate(kind="openai", name=name, key=SecretStr(KEY))
        )

    async def test_create_provider_tests_key_at_once_and_lists_models(
        self, harness: M04ProvidersHarness, svc: ProvidersService, admin: TenantContext
    ) -> None:
        created = await svc.create_provider(
            admin, ProviderCreate(kind="openai", name="main", key=SecretStr(KEY))
        )
        fixture = harness.fixture_models["openai"]
        assert created.test.ok and created.test.error_code is None
        assert created.test.models_found == len(fixture) > 0
        assert created.status == "ok" and created.has_key and created.last_tested_at is not None
        assert created.protocol == "openai_chat"
        assert _names(created.models) == _names(fixture)
        listed = await svc.list_provider_models(admin, created.id, PageParams())
        assert _names(listed.items) == _names(fixture)
        assert {m.provider_id for m in listed.items} == {created.id}
        tested = [e for e in await harness.events(admin) if e.type == "provider.key.tested"]
        assert [e.payload["provider_id"] for e in tested] == [created.id]

    async def test_create_provider_with_rejected_key_is_stored_as_failing(
        self, harness: M04ProvidersHarness, svc: ProvidersService, admin: TenantContext
    ) -> None:
        await harness.set_key_test_outcome(admin, "bad", "provider.key_rejected")
        created = await svc.create_provider(
            admin, ProviderCreate(kind="openai", name="bad", key=SecretStr(KEY))
        )
        assert not created.test.ok and created.test.error_code == "provider.key_rejected"
        assert created.status == "failing" and created.last_test_error == "provider.key_rejected"
        stored = await svc.get_provider(admin, created.id)
        assert stored.status == "failing" and stored.has_key
        # The outcome belongs to that provider: another tenant's same-named provider passes, and
        # so does a second same-named provider once the first is told by its id.
        other = await harness.context("tenant_b", "session", "admin")
        theirs = await svc.create_provider(
            other, ProviderCreate(kind="openai", name="bad", key=SecretStr(KEY))
        )
        assert theirs.test.ok and theirs.status == "ok"
        await harness.set_key_test_outcome(admin, "bad", None)
        await harness.set_key_test_outcome(admin, created.id, "provider.key_rejected")
        second = await svc.create_provider(
            admin, ProviderCreate(kind="openai", name="bad", key=SecretStr(KEY))
        )
        assert second.status == "ok"
        assert not (await svc.test_provider(admin, created.id)).ok
        assert (await svc.test_provider(admin, second.id)).ok
        # A pass set for an id wins over a failure set for the name; the name still governs a
        # same-named provider that has no outcome of its own.
        await harness.set_key_test_outcome(admin, "bad", "provider.key_rejected")
        await harness.set_key_test_outcome(admin, second.id, None)
        third = await svc.create_provider(
            admin, ProviderCreate(kind="openai", name="bad", key=SecretStr(KEY))
        )
        assert (await svc.test_provider(admin, second.id)).ok
        assert third.status == "failing"
        assert not (await svc.test_provider(admin, created.id)).ok

    async def test_key_is_never_returned_by_any_operation(
        self,
        harness: M04ProvidersHarness,
        svc: ProvidersService,
        admin: TenantContext,
        run: TenantContext,
    ) -> None:
        body = ProviderCreate(kind="openai", name="main", key=SecretStr(KEY))
        assert KEY not in repr(body)
        out: list[Any] = []
        created = await svc.create_provider(admin, body)
        model = created.models[0].model_name
        out += [created]
        out.append(await svc.get_provider(admin, created.id))
        out.append(await svc.list_providers(admin, PageParams()))
        out.append(await svc.update_provider(admin, created.id, ProviderUpdate(name="renamed")))
        out.append(await svc.replace_provider_key(admin, created.id, SecretStr(KEY_2)))
        out.append(await svc.test_provider(admin, created.id))
        out.append(await svc.list_provider_models(admin, created.id, PageParams()))
        out.append(await svc.refresh_provider_models(admin, created.id))
        out.append(await svc.list_models(admin, None, PageParams()))
        out.append(await svc.get_model(admin, created.id, model))
        out.append(await svc.get_provider_route(run, created.id))
        out.append(await svc.get_prices(run, created.id, model))
        out.append(await svc.record_usage(run, _usage(created.id, "call_key")))
        dumped = " ".join(o.model_dump_json() for o in out if o is not None)
        assert '"has_key":true' in dumped  # the outputs were read, and say a key exists
        for planted in PLANTED:
            assert planted not in dumped
            assert planted not in " ".join(repr(o) for o in out)

    async def test_key_test_uses_secret_only_for_that_operation_and_is_audited(
        self,
        harness: M04ProvidersHarness,
        svc: ProvidersService,
        admin: TenantContext,
        run: TenantContext,
    ) -> None:
        created = await self._openai(svc, admin)
        reads = await harness.secret_reads(admin)
        assert [(r.service, r.reason) for r in reads] == [("M4", "key_test")]
        # Reading the provider, its models, its route and prices never touches the key.
        await svc.get_provider(admin, created.id)
        await svc.list_providers(admin, PageParams())
        await svc.list_provider_models(admin, created.id, PageParams())
        await svc.get_provider_route(run, created.id)
        await svc.get_prices(run, created.id, created.models[0].model_name)
        assert len(await harness.secret_reads(admin)) == 1
        await svc.test_provider(admin, created.id)
        reads = await harness.secret_reads(admin)
        assert [(r.service, r.reason) for r in reads] == [("M4", "key_test")] * 2
        handle = await svc.get_provider_secret_handle(run, created.id)
        assert {r.secret for r in reads} == {handle}

    async def test_platform_side_key_test_records_usage_with_source_platform(
        self, harness: M04ProvidersHarness, svc: ProvidersService, admin: TenantContext
    ) -> None:
        created = await self._openai(svc, admin)
        records = await harness.usage_records(admin)
        assert [(r.source, r.provider_id, r.run_id, r.version_ref) for r in records] == [
            ("platform", created.id, None, None)
        ]
        await svc.test_provider(admin, created.id)
        assert [r.source for r in await harness.usage_records(admin)] == ["platform"] * 2

    async def test_ollama_needs_base_url_and_no_key(
        self,
        harness: M04ProvidersHarness,
        svc: ProvidersService,
        admin: TenantContext,
        run: TenantContext,
    ) -> None:
        await _raises(
            "provider.base_url_required",
            svc.create_provider(admin, ProviderCreate(kind="ollama", name="local")),
        )
        base = "http://ollama.lan:11434/v1"
        await harness.allow_egress(base)
        created = await svc.create_provider(
            admin, ProviderCreate(kind="ollama", name="local", base_url=base)
        )
        assert created.status == "ok" and not created.has_key and created.base_url == base
        assert await svc.get_provider_secret_handle(run, created.id) is None
        # The route says keyless itself, so the broker never infers it from a missing secret.
        assert (await svc.get_provider_route(run, created.id)).injection == NoInjection()
        assert await harness.secret_reads(admin) == []

    async def test_a_route_names_the_provider_kind_behind_it(
        self,
        harness: M04ProvidersHarness,
        svc: ProvidersService,
        admin: TenantContext,
        run: TenantContext,
    ) -> None:
        """oaf-engines#74: two kinds on one protocol are told apart on the route, because their
        requests differ (OpenAI's newer models refuse ``max_tokens``; Ollama takes it)."""
        openai = await self._openai(svc, admin)
        base = "http://ollama.lan:11434/v1"
        await harness.allow_egress(base)
        ollama = await svc.create_provider(
            admin, ProviderCreate(kind="ollama", name="local", base_url=base)
        )
        a = await svc.get_provider_route(run, openai.id)
        b = await svc.get_provider_route(run, ollama.id)
        assert (a.protocol, a.kind) == ("openai_chat", "openai")
        assert (b.protocol, b.kind) == ("openai_chat", "ollama")

    async def test_openai_compatible_needs_base_url(
        self, harness: M04ProvidersHarness, svc: ProvidersService, admin: TenantContext
    ) -> None:
        await _raises(
            "provider.base_url_required",
            svc.create_provider(
                admin, ProviderCreate(kind="openai_compatible", name="vllm", key=SecretStr(KEY))
            ),
        )
        base = "https://llm.example.com/v1"
        await harness.allow_egress(base)
        created = await svc.create_provider(
            admin,
            ProviderCreate(
                kind="openai_compatible", name="vllm", base_url=base, key=SecretStr(KEY)
            ),
        )
        assert created.base_url == base and created.protocol == "openai_chat" and created.has_key

    async def test_bedrock_takes_access_key_pair_and_region(
        self,
        harness: M04ProvidersHarness,
        svc: ProvidersService,
        admin: TenantContext,
        run: TenantContext,
    ) -> None:
        """Phase 2: M10 signs SigV4, so Bedrock is accepted (ruled 2026-11-03 (run-ahead),
        oaf-api#17).

        Section 7 says ``test_bedrock_kind_refused_until_phase_2`` "replaces
        ``test_bedrock_takes_access_key_pair_and_region``, which returns with phase 2", so the two
        are mutually exclusive and the phase 1 stand-in goes with this change: a kind cannot be
        both refused and accepted.

        *Takes* means both halves, and each is asserted against its own refusal: the key must be
        the **pair** and not a string, and the **region** is required and lands in its own column.
        """
        aws = AwsAccessKey(access_key_id=SecretStr(AWS_ID), secret_access_key=SecretStr(AWS_SECRET))

        # The region is required, and still answers the code section 3 lists for a missing address.
        await _raises(
            "provider.base_url_required",
            svc.create_provider(admin, ProviderCreate(kind="bedrock", name="aws", key=aws)),
        )
        # The key is the pair, never a string: ``AwsAccessKey`` is accepted for bedrock alone, and
        # a string is accepted for every other kind, so this is the half a wrong type passes.
        await _raises(
            "request.validation",
            svc.create_provider(
                admin,
                ProviderCreate(kind="bedrock", name="aws", region="eu-west-1", key=SecretStr(KEY)),
            ),
        )

        created = await svc.create_provider(
            admin, ProviderCreate(kind="bedrock", name="aws", region="eu-west-1", key=aws)
        )
        assert (created.kind, created.protocol) == ("bedrock", "bedrock_converse")
        assert created.region == "eu-west-1"  # its own column, not the base URL
        assert created.base_url is None and created.has_key

        # The key reached M3 as an access key pair, and the route carries no handle: the broker
        # gets the key from M03.credential_for_broker_provider, and signs rather than injecting a
        # header (ruling R22).
        assert await harness.provider_key_secret_count(admin) == 1
        route = await svc.get_provider_route(run, created.id)  # the broker's credential kind
        assert route.base_url == "https://bedrock-runtime.eu-west-1.amazonaws.com"
        assert route.injection == SigV4Injection(region="eu-west-1")
        assert not hasattr(route, "secret_handle")

    async def test_replace_key_tests_the_new_key_first(
        self, harness: M04ProvidersHarness, svc: ProvidersService, admin: TenantContext
    ) -> None:
        """The new key is tested before anything is stored (glue M04, review round 1): a rejected
        one answers `provider.key_rejected` (400) and leaves the old key stored and working."""
        created = await self._openai(svc, admin)
        handle = await svc.get_provider_secret_handle(
            await harness.context("tenant_a", "run"), created.id
        )
        assert handle is not None
        before = await harness.secret_meta(admin, handle)
        assert before is not None and before.last_rotated_at is None
        await harness.advance(timedelta(minutes=5))
        await harness.set_key_test_outcome(admin, created.id, "provider.key_rejected")
        rejected = await _raises(
            "provider.key_rejected", svc.replace_provider_key(admin, created.id, SecretStr(KEY_2))
        )
        assert rejected.status == 400
        # Nothing was stored or changed: the old key is still the one behind the handle.
        kept = await harness.secret_meta(admin, handle)
        assert kept is not None and kept.last_rotated_at is None
        row = await svc.get_provider(admin, created.id)
        assert row.status == "ok" and row.last_test_error is None
        assert row.last_tested_at == created.last_tested_at
        # A new address is tested first the same way: a rejected key changes nothing.
        await harness.resolve_name("moved.example.com", "93.184.216.34")
        moved = ProviderUpdate(base_url="https://moved.example.com/v1")
        await _raises("provider.key_rejected", svc.update_provider(admin, created.id, moved))
        assert (await svc.get_provider(admin, created.id)).base_url == created.base_url
        await harness.set_key_test_outcome(admin, created.id, None)
        assert (await svc.test_provider(admin, created.id)).ok  # the old key still works
        await harness.advance(timedelta(minutes=5))
        again = await svc.replace_provider_key(admin, created.id, SecretStr(KEY))
        assert again.test.ok and again.status == "ok"
        # The new key replaced the value behind the same handle (M03.replace_secret_value).
        rotated = await harness.secret_meta(admin, handle)
        assert rotated is not None and rotated.last_rotated_at is not None
        assert created.last_tested_at is not None and again.last_tested_at is not None
        assert again.last_tested_at > created.last_tested_at
        types = [e.type for e in await harness.events(admin)]
        assert types.count("provider.key.replaced") == 1
        assert types.count("provider.key.tested") == 3  # create, the old key's retest, the replace

    async def test_delete_provider_named_in_defaults_is_refused(
        self, svc: ProvidersService, admin: TenantContext
    ) -> None:
        created = await self._openai(svc, admin)
        ref = ModelRef(provider_id=created.id, model_name=created.models[0].model_name)
        await svc.set_model_defaults(admin, ModelDefaultsUpdate(fallback_order=[ref]))
        error = await _raises("provider.in_use", svc.delete_provider(admin, created.id))
        assert error.status == 409
        assert (await svc.get_provider(admin, created.id)).id == created.id
        await svc.set_model_defaults(admin, ModelDefaultsUpdate(fallback_order=[]))
        await svc.delete_provider(admin, created.id)
        await _raises("provider.not_found", svc.get_provider(admin, created.id))

    async def test_delete_provider_refused_while_published_agent_version_pins_its_model(
        self, harness: M04ProvidersHarness, svc: ProvidersService, admin: TenantContext
    ) -> None:
        pinned = await self._openai(svc, admin)
        free = await self._openai(svc, admin, "free")
        model = ModelRef(provider_id=pinned.id, model_name=pinned.models[0].model_name)
        await harness.publish_version_pinning(admin, model)
        error = await _raises("provider.in_use", svc.delete_provider(admin, pinned.id))
        assert error.status == 409
        assert (await svc.get_provider(admin, pinned.id)).id == pinned.id  # nothing deleted
        # Another provider of the same tenant, pinned by nothing, still deletes.
        await svc.delete_provider(admin, free.id)
        await _raises("provider.not_found", svc.get_provider(admin, free.id))

    async def test_embedding_default_must_embed(
        self, svc: ProvidersService, admin: TenantContext
    ) -> None:
        created = await self._openai(svc, admin)
        embeds = [m for m in created.models if m.capabilities.embeddings]
        chats = [m for m in created.models if not m.capabilities.embeddings]
        assert embeds and chats
        chat = ModelRef(provider_id=created.id, model_name=chats[0].model_name)
        refused = svc.set_model_defaults(
            admin, ModelDefaultsUpdate(fallback_order=[], embedding_model=chat)
        )
        await _raises("model.capability_missing", refused)
        assert (await svc.get_defaults(admin)).embedding_model is None  # nothing written
        embed = ModelRef(provider_id=created.id, model_name=embeds[0].model_name)
        await svc.set_model_defaults(
            admin, ModelDefaultsUpdate(fallback_order=[], embedding_model=embed)
        )
        assert (await svc.get_defaults(admin)).embedding_model == embed
        # An update that leaves it out keeps it; only an explicit null clears it.
        await svc.set_model_defaults(admin, ModelDefaultsUpdate(fallback_order=[]))
        assert (await svc.get_defaults(admin)).embedding_model == embed
        # A provider named as the embedding default is in use.
        await _raises("provider.in_use", svc.delete_provider(admin, created.id))
        await svc.set_model_defaults(
            admin, ModelDefaultsUpdate(fallback_order=[], embedding_model=None)
        )
        assert (await svc.get_defaults(admin)).embedding_model is None
        await svc.set_model_defaults(
            admin, ModelDefaultsUpdate(fallback_order=[], embedding_model=embed)
        )
        await _raises("provider.in_use", svc.delete_provider(admin, created.id))

    async def test_delete_provider_deletes_its_secret(
        self,
        harness: M04ProvidersHarness,
        svc: ProvidersService,
        admin: TenantContext,
        run: TenantContext,
    ) -> None:
        created = await self._openai(svc, admin)
        kept = await self._openai(svc, admin, "kept")
        handle = await svc.get_provider_secret_handle(run, created.id)
        kept_handle = await svc.get_provider_secret_handle(run, kept.id)
        assert handle is not None and kept_handle is not None and handle != kept_handle
        assert await harness.secret_meta(admin, handle) is not None
        await svc.delete_provider(admin, created.id)
        assert await harness.secret_meta(admin, handle) is None
        assert await harness.secret_meta(admin, kept_handle) is not None  # only its own secret
        await _raises("provider.not_found", svc.get_provider(admin, created.id))
        assert [e.type for e in await harness.events(admin)][-1] == "provider.provider.deleted"

    async def test_list_models_filters_by_capability(
        self, harness: M04ProvidersHarness, svc: ProvidersService, admin: TenantContext
    ) -> None:
        await self._openai(svc, admin)
        await svc.create_provider(
            admin, ProviderCreate(kind="anthropic", name="anthropic", key=SecretStr(KEY))
        )
        fixture = [*harness.fixture_models["openai"], *harness.fixture_models["anthropic"]]
        everything = await svc.list_models(admin, None, PageParams())
        embedding = await svc.list_models(admin, "embeddings", PageParams())
        assert _names(everything.items) == _names(fixture)
        expected = _names([m for m in fixture if m.capabilities.embeddings])
        assert 0 < len(expected) < len(fixture)
        assert _names(embedding.items) == expected
        reasoning = await svc.list_models(admin, "reasoning_modes", PageParams())
        assert _names(reasoning.items) == _names(
            [m for m in fixture if m.capabilities.reasoning_modes]
        )

    async def test_model_info_offers_only_supported_reasoning_modes(
        self, harness: M04ProvidersHarness, svc: ProvidersService, admin: TenantContext
    ) -> None:
        created = await self._openai(svc, admin)
        fixture = harness.fixture_models["openai"]
        with_modes = [m for m in fixture if m.capabilities.reasoning_modes]
        without = [m for m in fixture if not m.capabilities.reasoning_modes]
        assert with_modes and without
        for m in fixture:
            got = await svc.get_model(admin, created.id, m.model_name)
            assert got.capabilities.reasoning_modes == m.capabilities.reasoning_modes
        assert (
            await svc.get_model(admin, created.id, without[0].model_name)
        ).capabilities.reasoning_modes == []

    async def test_set_defaults_refuses_unknown_model(
        self, harness: M04ProvidersHarness, svc: ProvidersService, admin: TenantContext
    ) -> None:
        created = await self._openai(svc, admin)
        known = ModelRef(provider_id=created.id, model_name=created.models[0].model_name)
        await svc.set_model_defaults(
            admin, ModelDefaultsUpdate(assistant_model=known, fallback_order=[known])
        )
        unknown = ModelRef(provider_id=created.id, model_name="no-such-model")
        await _raises(
            "model.not_found",
            svc.set_model_defaults(
                admin, ModelDefaultsUpdate(new_agent_model=unknown, fallback_order=[])
            ),
        )
        other = await harness.context("tenant_b", "session", "admin")
        theirs = await self._openai(svc, other)
        foreign = ModelRef(provider_id=theirs.id, model_name=theirs.models[0].model_name)
        await _raises(
            "model.not_found",
            svc.set_model_defaults(admin, ModelDefaultsUpdate(fallback_order=[foreign])),
        )
        assert await svc.get_defaults(admin) == ModelDefaults(
            assistant_model=known, fallback_order=[known]
        )

    async def test_record_usage_is_idempotent_on_call_id(
        self, svc: ProvidersService, admin: TenantContext, run: TenantContext
    ) -> None:
        created = await self._openai(svc, admin)
        first = await svc.record_usage(run, _usage(created.id, "c1", input_tokens=10))
        again = await svc.record_usage(run, _usage(created.id, "c1", input_tokens=10))
        assert again.id == first.id
        spend = await svc.get_run_spend(run, first.run_id or "")
        assert spend.calls == 1 and spend.total_cost == first.estimated_cost
        await svc.record_usage(run, _usage(created.id, "c2", input_tokens=10))
        assert (await svc.get_run_spend(run, first.run_id or "")).calls == 2

    async def test_record_usage_keeps_requested_and_answered_model_separately(
        self, svc: ProvidersService, admin: TenantContext, run: TenantContext
    ) -> None:
        created = await self._openai(svc, admin)
        stored = await svc.record_usage(
            run,
            _usage(
                created.id,
                "c1",
                requested_model="fixture-gpt-large",
                answered_model="fixture-gpt-large-2026-10-01",
            ),
        )
        assert stored.requested_model == "fixture-gpt-large"
        assert stored.answered_model == "fixture-gpt-large-2026-10-01"

    async def test_record_usage_labels_are_stored_but_not_used_for_totals_or_limits(
        self, svc: ProvidersService, admin: TenantContext, run: TenantContext
    ) -> None:
        created = await self._openai(svc, admin)
        plain = await svc.record_usage(run, _usage(created.id, "c1"))
        labelled = await svc.record_usage(
            run,
            _usage(
                created.id,
                "c2",
                label_step_id="step_forged",
                label_agent_version=FORGED,
                engine_mismatch=True,
            ),
        )
        assert labelled.label_step_id == "step_forged" and labelled.engine_mismatch
        assert labelled.label_agent_version == FORGED
        assert labelled.estimated_cost == plain.estimated_cost  # labels do not change the cost
        spend = await svc.get_run_spend(run, plain.run_id or "")
        assert plain.estimated_cost is not None
        assert spend.calls == 2 and spend.total_cost == 2 * plain.estimated_cost
        by_version = await svc.query_usage(admin, UsageQuery(group_by=["version"]), PageParams())
        versions = {a.key["version"]: a.calls for a in by_version.items if a.key["version"]}
        assert versions == {plain.version_ref: 2}

    async def test_query_usage_groups_by_agent_and_workflow_through_version_ref(
        self, svc: ProvidersService, admin: TenantContext, run: TenantContext
    ) -> None:
        created = await self._openai(svc, admin)
        agent = AGENT
        workflow = WORKFLOW
        await svc.record_usage(run, _usage(created.id, "c1", version_ref=agent))
        await svc.record_usage(run, _usage(created.id, "c2", version_ref=agent))
        await svc.record_usage(
            run, _usage(created.id, "c3", version_ref=workflow, label_agent_version=agent)
        )
        page = await svc.query_usage(admin, UsageQuery(group_by=["version"]), PageParams())
        calls = {a.key["version"]: a.calls for a in page.items if a.key["version"] is not None}
        assert calls == {agent: 2, workflow: 1}
        tokens = {a.key["version"]: a.input_tokens for a in page.items}
        assert tokens[agent] == 2000 and tokens[workflow] == 1000
        with pytest.raises(ValidationError):
            UsageQuery.model_validate({"group_by": ["label_agent_version"]})

    async def test_record_usage_refused_for_non_run_credential(
        self,
        harness: M04ProvidersHarness,
        svc: ProvidersService,
        admin: TenantContext,
        run: TenantContext,
    ) -> None:
        created = await self._openai(svc, admin)
        landed = await svc.record_usage(run, _usage(created.id, "c1"))
        for kind in ("session", "api_key", "delegation", "job"):
            ctx = await harness.context("tenant_a", kind, "admin")
            error = await _raises(
                "auth.credential_kind_not_accepted",
                svc.record_usage(ctx, _usage(created.id, f"c-{kind}")),
            )
            assert error.status == 403
        assert (await svc.get_run_spend(run, landed.run_id or "")).calls == 1

    async def test_get_run_spend_totals_recorded_calls(
        self,
        harness: M04ProvidersHarness,
        svc: ProvidersService,
        admin: TenantContext,
        run: TenantContext,
    ) -> None:
        created = await self._openai(svc, admin)
        priced = next(m for m in created.models if m.price_per_output_token is not None)
        unpriced = next(m for m in created.models if m.price_per_input_token is None)
        assert priced.price_per_input_token is not None
        assert priced.price_per_output_token is not None
        name = priced.model_name
        run_id = RUN_SPEND
        for i, (inp, outp) in enumerate([(100, 10), (2000, 300), (7, 1)]):
            await svc.record_usage(
                run,
                _usage(
                    created.id,
                    f"c{i}",
                    run_id=run_id,
                    requested_model=name,
                    answered_model=name,
                    input_tokens=inp,
                    output_tokens=outp,
                ),
            )
        await svc.record_usage(
            run,
            _usage(
                created.id,
                "c-unpriced",
                run_id=run_id,
                requested_model=unpriced.model_name,
                answered_model=unpriced.model_name,
            ),
        )
        await svc.record_usage(run, _usage(created.id, "c-other-run"))
        expected = (
            Decimal(2107) * priced.price_per_input_token
            + Decimal(311) * priced.price_per_output_token
        )
        spend = await svc.get_run_spend(run, run_id)
        assert (spend.run_id, spend.calls, spend.unpriced_calls) == (run_id, 4, 1)
        assert spend.total_cost == expected
        await _raises(
            "usage.run_not_found",
            svc.get_run_spend(run, RUN_NONE),
        )

    async def test_estimated_cost_null_when_price_unknown(
        self, svc: ProvidersService, admin: TenantContext, run: TenantContext
    ) -> None:
        created = await self._openai(svc, admin)
        priced = next(m for m in created.models if m.price_per_output_token is not None)
        unpriced = next(m for m in created.models if m.price_per_input_token is None)
        assert priced.price_per_input_token is not None
        assert priced.price_per_output_token is not None
        known = await svc.record_usage(
            run, _usage(created.id, "c1", answered_model=priced.model_name)
        )
        assert known.estimated_cost == (
            1000 * priced.price_per_input_token + 200 * priced.price_per_output_token
        )
        no_price = await svc.record_usage(
            run, _usage(created.id, "c2", answered_model=unpriced.model_name)
        )
        assert no_price.estimated_cost is None
        assert await svc.get_prices(run, created.id, unpriced.model_name) is None
        no_count = await svc.record_usage(
            run, _usage(created.id, "c3", answered_model=priced.model_name, input_tokens=None)
        )
        assert no_count.estimated_cost is None and no_count.input_tokens is None

    async def test_soft_limit_passed_emits_event_once_per_period(
        self,
        harness: M04ProvidersHarness,
        svc: ProvidersService,
        admin: TenantContext,
        run: TenantContext,
    ) -> None:
        created = await self._openai(svc, admin)
        priced = next(m for m in created.models if m.price_per_output_token is not None)
        assert priced.price_per_input_token is not None
        assert priced.price_per_output_token is not None
        call = 1000 * priced.price_per_input_token + 200 * priced.price_per_output_token
        # Mid-month, before a limit exists: from here the advances below start a new UTC day and
        # stay inside one UTC month, so the month total they leave standing is this test's doing
        # and not the run date's. The month rollover is a separate test, which asserts the
        # opposite on purpose.
        pinned = await _advance_to(harness, svc, run, created, _mid_month_after)
        assert pinned.day == 10, pinned.isoformat()
        day, month = (
            SpendLimit(period="day", amount=call * Decimal("1.5"), currency="USD"),
            SpendLimit(period="month", amount=call * Decimal("2.5"), currency="USD"),
        )
        await _raises(
            "request.validation",
            svc.set_spend_limits(admin, SpendLimits(limits=[day, day])),
        )
        with pytest.raises(ValidationError):
            SpendLimit(period="day", amount=Decimal(0), currency="USD")
        await svc.set_spend_limits(admin, SpendLimits(limits=[day, month]))
        assert await svc.get_spend_limits(admin) == SpendLimits(limits=[day, month])

        async def passed() -> list[dict[str, Any]]:
            events = await harness.events(admin)
            return [e.payload for e in events if e.type == "provider.spend_limit.passed"]

        n = 0

        async def record() -> None:
            nonlocal n
            n += 1
            await svc.record_usage(
                run, _usage(created.id, f"c{n}", answered_model=priced.model_name)
            )

        await record()  # 1 call: under both
        assert await passed() == []
        await record()  # 2 calls today: crosses the day limit
        assert [
            (p["period"], Decimal(p["limit"]), Decimal(p["total"]), p["currency"])
            for p in await passed()
        ] == [("day", day.amount, 2 * call, "USD")]
        await record()  # 3 calls this month: crosses the month limit; the day one already passed
        assert [p["period"] for p in await passed()] == ["day", "month"]
        await record()  # past both, again: nothing new in either period
        assert len(await passed()) == 2
        # The 11th: a new UTC day, and -- because of the pin above -- the same UTC month.
        await harness.advance(timedelta(days=1))
        await record()
        assert len(await passed()) == 2
        await record()
        assert [p["period"] for p in await passed()] == ["day", "month", "day"]
        assert Decimal((await passed())[-1]["total"]) == 2 * call
        await record()  # 3 calls today would pass a month limit; this month's already passed
        assert len(await passed()) == 3
        await svc.set_spend_limits(admin, SpendLimits(limits=[]))  # [] removes all
        await harness.advance(timedelta(days=1))  # the 12th; no limit is left to cross anyway
        await record()
        await record()
        assert len(await passed()) == 3

    async def test_soft_limit_month_limit_is_fresh_after_a_month_rollover(
        self,
        harness: M04ProvidersHarness,
        svc: ProvidersService,
        admin: TenantContext,
        run: TenantContext,
    ) -> None:
        """A new UTC month is a new month period: the month limit passes again, on the new month's
        total alone.

        ``once per limit per UTC period`` is what the service promises, so a month that genuinely
        rolls over *should* emit a second ``month`` event -- the behaviour is correct and this test
        is here to hold it. Its sibling above pins the clock mid-month so that one day's advance
        cannot reach this case; before that pin existed the case was reached by accident on the
        last day of a real month, and read as that test failing (#324).
        """
        created = await self._openai(svc, admin)
        priced = next(m for m in created.models if m.price_per_output_token is not None)
        assert priced.price_per_input_token is not None
        assert priced.price_per_output_token is not None
        call = 1000 * priced.price_per_input_token + 200 * priced.price_per_output_token
        last_day = await _advance_to(harness, svc, run, created, _month_end_after)
        assert (last_day + timedelta(days=1)).month != last_day.month, last_day.isoformat()
        month = SpendLimit(period="month", amount=call * Decimal("1.5"), currency="USD")
        await svc.set_spend_limits(admin, SpendLimits(limits=[month]))

        async def passed() -> list[tuple[str, Decimal]]:
            return [
                (e.payload["period"], Decimal(e.payload["total"]))
                for e in await harness.events(admin)
                if e.type == "provider.spend_limit.passed"
            ]

        n = 0

        async def record() -> None:
            nonlocal n
            n += 1
            await svc.record_usage(
                run, _usage(created.id, f"c{n}", answered_model=priced.model_name)
            )

        await record()  # 1 call this month: under the limit
        assert await passed() == []
        await record()  # 2 calls: crosses the month limit
        assert await passed() == [("month", 2 * call)]
        await record()  # still the same month, already passed: nothing new
        assert await passed() == [("month", 2 * call)]
        await harness.advance(timedelta(days=1))  # the 1st: a new UTC month
        await record()  # 1 call in the new month: under the limit again, though 4 in all
        assert await passed() == [("month", 2 * call)]
        await record()
        # Twice, and the second total is the new month's two calls -- not all five. A month period
        # that had not reset would have reported 5 * call here, or nothing at all.
        assert await passed() == [("month", 2 * call), ("month", 2 * call)]

    async def test_key_test_to_private_or_internal_address_refused(
        self, harness: M04ProvidersHarness, svc: ProvidersService, admin: TenantContext
    ) -> None:
        for base in (
            "http://127.0.0.1:11434/v1",
            "http://10.0.0.5/v1",
            "http://192.168.1.10/v1",
            "http://169.254.169.254/latest",
            "http://[::1]:8000/v1",
            "http://oaf-api:8080/internal",
        ):
            refused = await _raises(
                "provider.unreachable",
                svc.create_provider(
                    admin,
                    ProviderCreate(
                        kind="openai_compatible", name=base, base_url=base, key=SecretStr(KEY)
                    ),
                ),
            )
            assert refused.status == 502  # one answer for a refusal and a failure alike (Ruling 4)
        assert (await svc.list_providers(admin, PageParams())).items == []
        # No key was sent, read or stored: a refused create leaves M3 untouched.
        assert await harness.secret_reads(admin) == []
        assert await harness.provider_key_secret_count(admin) == 0
        allowed = "http://192.168.1.20:11434/v1"
        await harness.allow_egress(allowed)
        created = await svc.create_provider(
            admin, ProviderCreate(kind="ollama", name="local", base_url=allowed)
        )
        assert created.status == "ok"

    async def test_allowlist_matches_host_and_port(
        self, harness: M04ProvidersHarness, svc: ProvidersService, admin: TenantContext
    ) -> None:
        await harness.allow_egress("http://192.168.1.20:11434/v1")
        await _raises(
            "provider.unreachable",
            svc.create_provider(
                admin,
                ProviderCreate(
                    kind="ollama", name="other-port", base_url="http://192.168.1.20:22/"
                ),
            ),
        )
        assert (await svc.list_providers(admin, PageParams())).items == []
        ok = await svc.create_provider(
            admin,
            ProviderCreate(kind="ollama", name="same", base_url="http://192.168.1.20:11434/v1"),
        )
        assert ok.status == "ok"

    async def test_update_to_internal_address_refused_and_row_unchanged(
        self, harness: M04ProvidersHarness, svc: ProvidersService, admin: TenantContext
    ) -> None:
        public = "https://llm.example.com/v1"
        await harness.resolve_name("llm.example.com", "93.184.216.34")
        created = await svc.create_provider(
            admin,
            ProviderCreate(
                kind="openai_compatible", name="main", base_url=public, key=SecretStr(KEY)
            ),
        )
        assert created.base_url == public
        reads = len(await harness.secret_reads(admin))
        for base in ("http://169.254.169.254/latest", "http://127.1/v1", "http://[::1]:8000/v1"):
            refused = await _raises(
                "provider.unreachable",
                svc.update_provider(admin, created.id, ProviderUpdate(base_url=base)),
            )
            assert refused.status == 502
            unchanged = await svc.get_provider(admin, created.id)
            assert unchanged.base_url == public and unchanged.updated_at == created.updated_at
        assert len(await harness.secret_reads(admin)) == reads  # nothing was tested or sent
        # The control: an address that passes is taken.
        moved = "https://other.example.com/v1"
        await harness.resolve_name("other.example.com", "93.184.216.35")
        updated = await svc.update_provider(admin, created.id, ProviderUpdate(base_url=moved))
        assert updated.base_url == moved

    async def test_test_provider_and_refresh_refuse_internal_address(
        self, harness: M04ProvidersHarness, svc: ProvidersService, admin: TenantContext
    ) -> None:
        base = "http://192.168.1.20:11434/v1"
        await harness.allow_egress(base)
        created = await svc.create_provider(
            admin,
            ProviderCreate(kind="openai_compatible", name="lan", base_url=base, key=SecretStr(KEY)),
        )
        assert created.status == "ok"
        assert (await svc.test_provider(admin, created.id)).ok  # allowlisted: the control
        await harness.revoke_egress(base)
        reads = len(await harness.secret_reads(admin))
        tested = len([e for e in await harness.events(admin) if e.type == "provider.key.tested"])
        for refused in (
            svc.test_provider(admin, created.id),
            svc.refresh_provider_models(admin, created.id),
            svc.replace_provider_key(admin, created.id, SecretStr(KEY_2)),
        ):
            assert (await _raises("provider.unreachable", refused)).status == 502
        # No key was read, sent or replaced, and the provider row is as it was.
        assert len(await harness.secret_reads(admin)) == reads
        events = await harness.events(admin)
        assert len([e for e in events if e.type == "provider.key.tested"]) == tested
        assert not [e for e in events if e.type == "provider.key.replaced"]
        after = await svc.get_provider(admin, created.id)
        assert after.status == "ok" and after.last_tested_at is not None

    @pytest.mark.parametrize(
        ("host", "answers"),
        [
            ("127.1", ()),
            ("0177.0.0.1", ()),
            ("0x7f.0.0.1", ()),
            ("2130706433", ()),
            ("127.0.0.1.", ()),
            ("localhost.", ()),
            ("[::]", ()),
            ("[::ffff:127.0.0.1]", ()),
            ("[::127.0.0.1]", ()),
            ("[fe80::1]", ()),
            ("[fd00:ec2::254]", ()),
            ("172.16.0.1", ()),
            ("100.64.0.1", ()),
            ("0.0.0.0", ()),
            ("rebind.example.com", ("10.0.0.5",)),
            ("mixed.example.com", ("93.184.216.34", "10.0.0.5")),
        ],
    )
    async def test_key_test_address_spellings_all_refused(
        self,
        harness: M04ProvidersHarness,
        svc: ProvidersService,
        admin: TenantContext,
        host: str,
        answers: tuple[str, ...],
    ) -> None:
        """Every spelling of a refused address is refused on create and on update, a name that
        resolves to a refused address is refused, and a name that does not resolve is
        unreachable."""
        if answers:
            await harness.resolve_name(host, *answers)
        elif not host.startswith("["):
            # A spelling of an address must be read as an address before any name lookup: were it
            # looked up as a name, this resolver would call it public.
            await harness.resolve_name(host, "93.184.216.34")
        base = f"http://{host}/v1"
        body = ProviderCreate(kind="openai_compatible", name="x", base_url=base, key=SecretStr(KEY))
        assert (
            await _raises("provider.unreachable", svc.create_provider(admin, body))
        ).status == 502
        assert (await svc.list_providers(admin, PageParams())).items == []
        # The same address as a change to a provider that exists.
        await harness.resolve_name("fine.example.com", "93.184.216.34")
        created = await svc.create_provider(
            admin,
            ProviderCreate(
                kind="openai_compatible",
                name="fine",
                base_url="https://fine.example.com/v1",
                key=SecretStr(KEY),
            ),
        )
        update = ProviderUpdate(base_url=base)
        await _raises("provider.unreachable", svc.update_provider(admin, created.id, update))
        assert (await svc.get_provider(admin, created.id)).base_url == created.base_url

    async def test_a_name_that_does_not_resolve_is_unreachable_and_creates_nothing(
        self, harness: M04ProvidersHarness, svc: ProvidersService, admin: TenantContext
    ) -> None:
        body = ProviderCreate(
            kind="openai_compatible",
            name="ghost",
            base_url="https://ghost.example.com/v1",
            key=SecretStr(KEY),
        )
        assert (
            await _raises("provider.unreachable", svc.create_provider(admin, body))
        ).status == 502
        assert (await svc.list_providers(admin, PageParams())).items == []
        assert await harness.provider_key_secret_count(admin) == 0
        await harness.resolve_name("ghost.example.com", "93.184.216.34")  # the control: it resolves
        assert (await svc.create_provider(admin, body)).status == "ok"

    async def test_a_refused_and_an_unreachable_key_test_are_one_answer_and_create_nothing(
        self, harness: M04ProvidersHarness, svc: ProvidersService, admin: TenantContext
    ) -> None:
        refused_body = ProviderCreate(
            kind="openai_compatible",
            name="refused",
            base_url="http://10.0.0.5/v1",
            key=SecretStr(KEY),
        )
        await harness.resolve_name("down.example.com", "93.184.216.34")
        down_body = ProviderCreate(
            kind="openai_compatible",
            name="down",
            base_url="https://down.example.com/v1",
            key=SecretStr(KEY),
        )
        await harness.set_key_test_outcome(admin, "down", "provider.unreachable")
        a = await _raises("provider.unreachable", svc.create_provider(admin, refused_body))
        b = await _raises("provider.unreachable", svc.create_provider(admin, down_body))
        assert (a.code, a.status, a.details) == (b.code, b.status, b.details)
        assert a.status == 502
        assert (await svc.list_providers(admin, PageParams())).items == []
        assert await harness.secret_reads(admin) == []
        assert await harness.provider_key_secret_count(admin) == 0
        # Only a rejected key (401/403) makes a `failing` provider, and it is a 201.
        await harness.resolve_name("bad.example.com", "93.184.216.34")
        await harness.set_key_test_outcome(admin, "bad", "provider.key_rejected")
        bad = await svc.create_provider(
            admin,
            ProviderCreate(
                kind="openai_compatible",
                name="bad",
                base_url="https://bad.example.com/v1",
                key=SecretStr(KEY),
            ),
        )
        assert bad.status == "failing" and bad.test.error_code == "provider.key_rejected"
        assert await harness.provider_key_secret_count(admin) == 1
        # A new key that cannot be tested at all is not stored: same answer, nothing rotated.
        run = await harness.context("tenant_a", "run")
        handle = await svc.get_provider_secret_handle(run, bad.id)
        assert handle is not None
        await harness.set_key_test_outcome(admin, bad.id, "provider.unreachable")
        replaced = await _raises(
            "provider.unreachable", svc.replace_provider_key(admin, bad.id, SecretStr(KEY_2))
        )
        assert replaced.status == 502
        meta = await harness.secret_meta(admin, handle)
        assert meta is not None and meta.last_rotated_at is None

    async def test_provider_route_carries_no_secret_handle(
        self, svc: ProvidersService, admin: TenantContext, run: TenantContext
    ) -> None:
        created = await self._openai(svc, admin)
        handle = await svc.get_provider_secret_handle(run, created.id)
        assert handle is not None
        route = await svc.get_provider_route(run, created.id)
        assert route.provider_id == created.id and route.protocol == "openai_chat"
        assert route.base_url.startswith("https://")
        assert set(route.model_dump()) == {
            "provider_id",
            "base_url",
            "protocol",
            "injection",
            "kind",
        }
        assert handle not in route.model_dump_json() and KEY not in route.model_dump_json()

    async def test_provider_secret_handle_only_for_m3(
        self,
        harness: M04ProvidersHarness,
        svc: ProvidersService,
        admin: TenantContext,
        run: TenantContext,
    ) -> None:
        created = await self._openai(svc, admin)
        handle = await svc.get_provider_secret_handle(run, created.id)
        assert handle is not None and handle.startswith("sec_")
        for kind in ("session", "api_key", "delegation", "job"):
            ctx = await harness.context("tenant_a", kind, "admin")
            await _raises(
                "auth.credential_kind_not_accepted", svc.get_provider_secret_handle(ctx, created.id)
            )

    async def test_get_provider_returns_own_tenant_provider_without_key_or_handle(
        self,
        harness: M04ProvidersHarness,
        svc: ProvidersService,
        admin: TenantContext,
        run: TenantContext,
    ) -> None:
        created = await self._openai(svc, admin)
        handle = await svc.get_provider_secret_handle(run, created.id)
        assert handle is not None
        delegated = await harness.context("tenant_a", "delegation", "admin")
        got = await svc.get_provider(delegated, created.id)
        assert (got.id, got.kind, got.name, got.status) == (created.id, "openai", "main", "ok")
        assert got.has_key and got.last_tested_at == created.last_tested_at
        assert handle not in got.model_dump_json() and KEY not in got.model_dump_json()
        other = await harness.context("tenant_b", "session", "admin")
        await _raises("provider.not_found", svc.get_provider(other, created.id))

    async def test_usage_record_keeps_trusted_version_ref_from_broker_grant(
        self, svc: ProvidersService, admin: TenantContext, run: TenantContext
    ) -> None:
        created = await self._openai(svc, admin)
        trusted = AGENT_2
        forged = FORGED
        stored = await svc.record_usage(
            run, _usage(created.id, "c1", version_ref=trusted, label_agent_version=forged)
        )
        assert stored.version_ref == trusted and stored.label_agent_version == forged
        page = await svc.query_usage(admin, UsageQuery(group_by=["version"]), PageParams())
        assert {a.key["version"] for a in page.items if a.key["version"]} == {trusted}

    async def test_query_usage_groups_by_provider_model_day(
        self,
        harness: M04ProvidersHarness,
        svc: ProvidersService,
        admin: TenantContext,
        run: TenantContext,
    ) -> None:
        openai = await self._openai(svc, admin)
        anthropic = await svc.create_provider(
            admin, ProviderCreate(kind="anthropic", name="anthropic", key=SecretStr(KEY))
        )
        o_model, c_model = openai.models[0].model_name, anthropic.models[0].model_name
        await svc.record_usage(run, _usage(openai.id, "c1", answered_model=o_model))
        await svc.record_usage(run, _usage(openai.id, "c2", answered_model=o_model))
        await svc.record_usage(run, _usage(anthropic.id, "c3", answered_model=c_model))
        await harness.advance(timedelta(days=1))
        await svc.record_usage(run, _usage(openai.id, "c4", answered_model=o_model))
        page = await svc.query_usage(
            admin, UsageQuery(group_by=["provider", "model", "day"]), PageParams()
        )
        broker = [a for a in page.items if a.key["model"] is not None]
        assert all(set(a.key) == {"provider", "model", "day"} for a in page.items)
        days = sorted({a.key["day"] or "" for a in broker})
        assert len(days) == 2
        got = sorted((a.key["provider"], a.key["model"], a.key["day"], a.calls) for a in broker)
        assert got == sorted(
            [
                (openai.id, o_model, days[0], 2),
                (anthropic.id, c_model, days[0], 1),
                (openai.id, o_model, days[1], 1),
            ]
        )

    async def test_provider_error_rates_have_no_tenant_data(
        self,
        harness: M04ProvidersHarness,
        svc: ProvidersService,
        admin: TenantContext,
        run: TenantContext,
    ) -> None:
        created = await self._openai(svc, admin)
        await svc.record_usage(run, _usage(created.id, "c1", status="error"))
        await svc.record_usage(run, _usage(created.id, "c2"))
        rates = await svc.provider_error_rates()
        assert "openai" in rates and 0.0 < rates["openai"] < 1.0
        assert set(rates) <= set(harness.fixture_models)
        text = repr(rates)
        assert admin.tenant_id not in text and created.id not in text

    async def test_record_usage_accepts_forwarded_run_hash_from_broker(
        self, harness: M04ProvidersHarness, svc: ProvidersService, admin: TenantContext
    ) -> None:
        created = await self._openai(svc, admin)
        run, forwarded = await harness.broker_forwarded_context("tenant_a")
        # What M4 sees is the run's own credential, resolved from the forwarded hash: not the
        # broker's service identity and not the broker token.
        assert forwarded.credential == "run" and forwarded.tenant_id == run.tenant_id
        assert (
            forwarded.credential_hash.get_secret_value() == run.credential_hash.get_secret_value()
        )
        stored = await svc.record_usage(forwarded, _usage(created.id, "c1"))
        assert stored.source == "broker" and stored.provider_id == created.id
        # The record lands in the run's tenant: the run itself reads it back.
        assert (await svc.get_run_spend(run, stored.run_id or "")).calls == 1

    async def test_tenant_a_cannot_see_tenant_b_providers_models_or_usage(
        self,
        harness: M04ProvidersHarness,
        svc: ProvidersService,
        admin: TenantContext,
        run: TenantContext,
    ) -> None:
        a = await self._openai(svc, admin, "a-provider")
        await svc.record_usage(run, _usage(a.id, "c1"))
        b_admin = await harness.context("tenant_b", "session", "admin")
        b_run = await harness.context("tenant_b", "run")
        b = await svc.create_provider(
            b_admin, ProviderCreate(kind="anthropic", name="b-provider", key=SecretStr(KEY_2))
        )
        await svc.record_usage(b_run, _usage(b.id, "c1", run_id=RUN_B))
        # B sees its own rows, and only those.
        assert [p.id for p in (await svc.list_providers(b_admin, PageParams())).items] == [b.id]
        b_models = (await svc.list_models(b_admin, None, PageParams())).items
        assert b_models and {m.provider_id for m in b_models} == {b.id}
        await _raises("provider.not_found", svc.get_provider(b_admin, a.id))
        await _raises("provider.not_found", svc.list_provider_models(b_admin, a.id, PageParams()))
        await _raises("provider.not_found", svc.get_model(b_admin, a.id, a.models[0].model_name))
        await _raises("provider.not_found", svc.get_provider_route(b_run, a.id))
        await _raises("provider.not_found", svc.record_usage(b_run, _usage(a.id, "c9")))
        await _raises(
            "usage.run_not_found",
            svc.get_run_spend(b_run, RUN_1),
        )
        usage = await svc.query_usage(b_admin, UsageQuery(group_by=["provider"]), PageParams())
        assert {agg.key["provider"] for agg in usage.items} == {b.id}
        assert {r.provider_id for r in await harness.usage_records(b_admin)} == {b.id}
        # And A still sees its own.
        assert [p.id for p in (await svc.list_providers(admin, PageParams())).items] == [a.id]

    async def test_every_change_writes_one_audit_entry_without_secrets(
        self, harness: M04ProvidersHarness, svc: ProvidersService, admin: TenantContext
    ) -> None:
        async def count() -> int:
            return len(await harness.audit_entries(admin))

        assert await count() == 0
        created = await self._openai(svc, admin)
        assert await count() == 1
        ref = ModelRef(provider_id=created.id, model_name=created.models[0].model_name)
        steps: list[Any] = [
            svc.update_provider(admin, created.id, ProviderUpdate(name="renamed")),
            svc.replace_provider_key(admin, created.id, SecretStr(KEY_2)),
            svc.test_provider(admin, created.id),
            svc.refresh_provider_models(admin, created.id),
            svc.set_model_defaults(
                admin, ModelDefaultsUpdate(assistant_model=ref, fallback_order=[])
            ),
            svc.set_model_defaults(admin, ModelDefaultsUpdate(fallback_order=[])),
            svc.set_spend_limits(
                admin,
                SpendLimits(limits=[SpendLimit(period="day", amount=Decimal(5), currency="USD")]),
            ),
            svc.delete_provider(admin, created.id),
        ]
        for n, step in enumerate(steps, start=2):
            await step
            assert await count() == n
        entries = await harness.audit_entries(admin)
        assert all(e.tenant_id == admin.tenant_id and e.actor == admin.actor for e in entries)
        assert entries[0].after is not None and entries[0].after["has_key"] is True
        text = " ".join(e.model_dump_json() for e in entries)
        text += " ".join(e.model_dump_json() for e in await harness.events(admin))
        for planted in PLANTED:
            assert planted not in text

    async def test_operations_take_no_tenant_id(self, harness: M04ProvidersHarness) -> None:
        spec = await harness.openapi()
        m04 = {
            "listProviders",
            "createProvider",
            "getProvider",
            "updateProvider",
            "replaceProviderKey",
            "testProvider",
            "deleteProvider",
            "listProviderModels",
            "refreshProviderModels",
            "listModels",
            "getModelDefaults",
            "setModelDefaults",
            "getSpendLimits",
            "setSpendLimits",
        }
        found = {
            op.get("operationId")
            for item in spec.get("paths", {}).values()
            for op in item.values()
            if isinstance(op, dict)
        }
        assert m04 <= found
        assert not m04 & TENANT_NAMING_OPERATIONS  # M4 adds no allowlist entry
        assert check_openapi(spec, TENANT_NAMING_OPERATIONS) == []

    async def test_every_error_code_has_en_and_es(self) -> None:
        from oaf_kernel.contracts.m04_providers import ERROR_CODES

        en, es = load_messages("en"), load_messages("es")
        assert set(MESSAGES) == set(ERROR_CODES)
        for code, (english, spanish) in MESSAGES.items():
            assert (en.get(code), es.get(code)) == (english, spanish), code


# --- the broker's prices over the listener (oaf-kernel#187) ---------------------------------------

#: Contract M04 section 7, *The broker's prices* (amended 2026-11-19, oaf-kernel#187).
RUNNER_PRICES_SECTION_7 = (
    "test_runner_reads_the_price_of_a_model_of_its_tenants_provider",
    "test_runner_price_of_an_unpriced_or_unlisted_model_is_none",
    "test_runner_price_of_another_tenants_provider_is_not_found",
    "test_runner_prices_admit_only_a_run_credential",
)


class M04RunnerPricesHarness(ContractHarness, Protocol):
    """The steps ``M04RunnerPricesSuite`` drives.

    ``service`` is M4 in process, for seeding providers. ``internal`` is ``ProvidersInternalV1``
    as ``oaf-runner`` calls it: the fake directly, the real module through its internal listener
    as service ``runner``. Its calls read the credential bound with ``bind_credential``, which the
    suite binds to a ``context(tenant, kind)`` answer (a ``run`` credential the listener resolves,
    in production the one the broker resolved from the broker token, R2)."""

    service: ProvidersService

    def internal(self) -> ProvidersInternalV1: ...


async def _priced(svc: ProvidersService, admin: TenantContext) -> tuple[str, ModelInfo, ModelInfo]:
    created = await svc.create_provider(
        admin, ProviderCreate(kind="openai", name="priced", key=SecretStr(KEY))
    )
    priced = next(m for m in created.models if m.price_per_output_token is not None)
    unpriced = next(
        m
        for m in created.models
        if m.price_per_input_token is None
        and m.price_per_output_token is None
        and m.price_per_cached_token is None
    )
    return created.id, priced, unpriced


async def _price_as(
    harness: M04RunnerPricesHarness, ctx: TenantContext, provider_id: str, model: str
) -> ModelPrice | None:
    with bind_credential(ctx):
        answer = await harness.internal().get_prices(
            GetPrices(provider_id=provider_id, model_name=model)
        )
    return answer.price


async def _price_code(
    harness: M04RunnerPricesHarness, ctx: TenantContext, provider_id: str, model: str
) -> str | None:
    try:
        await _price_as(harness, ctx, provider_id, model)
    except ApiError as exc:
        return exc.code
    return None


@register_suite
class M04RunnerPricesSuite(ContractSuite):
    """Contract M04 section 7 *The broker's prices* (phase 3, oaf-kernel#187). ``harness`` is an
    ``M04RunnerPricesHarness``. Every refusal is paired with the same read admitted."""

    async def test_runner_reads_the_price_of_a_model_of_its_tenants_provider(
        self, harness: M04RunnerPricesHarness
    ) -> None:
        admin = await harness.context("ten_m04_prices_a", "session", "admin")
        provider_id, priced, _ = await _priced(harness.service, admin)
        run = await harness.context("ten_m04_prices_a", "run")
        price = await _price_as(harness, run, provider_id, priced.model_name)
        assert price == ModelPrice(
            price_per_input_token=priced.price_per_input_token,
            price_per_output_token=priced.price_per_output_token,
            price_per_cached_token=priced.price_per_cached_token,
        )
        assert price is not None and price.price_per_output_token is not None
        # The listener answers what the in-process operation answers.
        assert price == await harness.service.get_prices(run, provider_id, priced.model_name)

    async def test_runner_price_of_an_unpriced_or_unlisted_model_is_none(
        self, harness: M04RunnerPricesHarness
    ) -> None:
        admin = await harness.context("ten_m04_prices_b", "session", "admin")
        provider_id, priced, unpriced = await _priced(harness.service, admin)
        run = await harness.context("ten_m04_prices_b", "run")
        assert await _price_as(harness, run, provider_id, unpriced.model_name) is None
        assert await _price_as(harness, run, provider_id, "no-such-model-planted") is None
        assert await _price_as(harness, run, provider_id, priced.model_name) is not None

    async def test_runner_price_of_another_tenants_provider_is_not_found(
        self, harness: M04RunnerPricesHarness
    ) -> None:
        theirs_admin = await harness.context("ten_m04_prices_c", "session", "admin")
        theirs, priced, _ = await _priced(harness.service, theirs_admin)
        mine_admin = await harness.context("ten_m04_prices_d", "session", "admin")
        mine, _, _ = await _priced(harness.service, mine_admin)
        run = await harness.context("ten_m04_prices_d", "run")
        model = priced.model_name
        assert await _price_code(harness, run, theirs, model) == "provider.not_found"
        # The controls: the run prices its own tenant's provider, and theirs prices theirs.
        assert await _price_as(harness, run, mine, model) is not None
        their_run = await harness.context("ten_m04_prices_c", "run")
        assert await _price_as(harness, their_run, theirs, model) is not None

    async def test_runner_prices_admit_only_a_run_credential(
        self, harness: M04RunnerPricesHarness
    ) -> None:
        tenant = "ten_m04_prices_e"
        admin = await harness.context(tenant, "session", "admin")
        provider_id, priced, _ = await _priced(harness.service, admin)
        for kind in ("session", "api_key", "delegation", "job"):
            ctx = await harness.context(tenant, kind, "admin")
            code = await _price_code(harness, ctx, provider_id, priced.model_name)
            assert code == "auth.credential_kind_not_accepted", kind
        run = await harness.context(tenant, "run")
        assert await _price_as(harness, run, provider_id, priced.model_name) is not None


# --- the model list (OpenAgenticFramework#653) ----------------------------------------------------

#: Contract M04, *Amendments (2026-11-28, OpenAgenticFramework#653)*, point 4: the names this suite
#: writes. Two are the routes' and are written where the routes are: the additive OpenAPI shape,
#: and the credential kinds of ``listModels`` and ``listProviders`` (``test_route_actions`` for the
#: fake).
MODEL_LIST_SECTION_7 = (
    "test_list_models_filters_by_provider_and_refuses_another_tenants_provider",
    "test_list_models_model_name_is_exact",
    "test_list_models_q_matches_any_word_and_never_ranks",
    "test_list_models_cheaper_than_needs_neither_rate_higher_and_one_lower",
    "test_list_models_cheaper_than_leaves_out_failing_providers_and_embeddings_models",
    "test_list_models_cheaper_than_an_unpriced_or_unlisted_reference_says_so",
    "test_list_models_carries_the_reference_row_with_cheaper_than",
    "test_list_models_price_order_pages_without_repeating_or_dropping_a_row",
    "test_list_models_carries_the_providers_name_and_status",
    "test_list_models_empty_because_names_the_first_reason_that_holds",
    "test_list_models_default_order_is_unchanged_by_this_amendment",
)


class M04ModelListHarness(ContractHarness, Protocol):
    """The steps ``M04ModelListSuite`` drives: M4 in process, and a catalogue seeded as given."""

    service: ProvidersService

    async def set_key_test_outcome(
        self, ctx: TenantContext, provider: str, error_code: str | None
    ) -> None: ...

    async def set_catalogue(
        self, ctx: TenantContext, provider_id: str, models: Sequence[ModelInfo]
    ) -> None:
        """Replace the stored catalogue of one provider of ctx's tenant, in the order given."""
        ...


def _entry(
    name: str, rate_in: str | None = None, rate_out: str | None = None, **caps: Any
) -> ModelInfo:
    return ModelInfo(
        model_name=name,
        capabilities=ModelCapabilities(**caps),
        price_per_input_token=None if rate_in is None else Decimal(rate_in),
        price_per_output_token=None if rate_out is None else Decimal(rate_out),
    )


def _listed_names(models: Sequence[ModelInfo]) -> list[str]:
    return [m.model_name for m in models]


@register_suite
class M04ModelListSuite(ContractSuite):
    """``harness`` is an ``M04ModelListHarness``."""

    @pytest.fixture
    def svc(self, harness: M04ModelListHarness) -> ProvidersService:
        return harness.service

    @pytest.fixture
    async def admin(self, harness: M04ModelListHarness) -> TenantContext:
        return await harness.context("tenant_a", "session", "admin")

    async def _provider(
        self,
        harness: M04ModelListHarness,
        ctx: TenantContext,
        name: str,
        models: Sequence[ModelInfo],
    ) -> str:
        created = await harness.service.create_provider(
            ctx, ProviderCreate(kind="openai", name=name, key=SecretStr(KEY))
        )
        await harness.set_catalogue(ctx, created.id, models)
        return created.id

    async def test_list_models_filters_by_provider_and_refuses_another_tenants_provider(
        self, harness: M04ModelListHarness, svc: ProvidersService, admin: TenantContext
    ) -> None:
        one = await self._provider(harness, admin, "one", [_entry("a"), _entry("b")])
        await self._provider(harness, admin, "two", [_entry("c")])
        page = await svc.list_models(admin, None, PageParams(), provider_id=one)
        assert _listed_names(page.items) == ["a", "b"]
        assert {m.provider_id for m in page.items} == {one}
        other = await harness.context("tenant_b", "session", "admin")
        theirs = await self._provider(harness, other, "theirs", [_entry("d")])
        # The control: the provider's own tenant reads it.
        own = await svc.list_models(other, None, PageParams(), provider_id=theirs)
        assert _listed_names(own.items) == ["d"]
        for refused in (theirs, _id("prv", 0xDEAD), "not-an-id"):
            await _raises(
                "provider.not_found",
                svc.list_models(admin, None, PageParams(), provider_id=refused),
            )
        await svc.delete_provider(admin, one)
        await _raises(
            "provider.not_found", svc.list_models(admin, None, PageParams(), provider_id=one)
        )

    async def test_list_models_model_name_is_exact(
        self, harness: M04ModelListHarness, svc: ProvidersService, admin: TenantContext
    ) -> None:
        await self._provider(
            harness, admin, "one", [_entry("gpt-4o"), _entry("gpt-4o-mini"), _entry("GPT-4o")]
        )
        for name, expected in (("gpt-4o", ["gpt-4o"]), ("gpt", []), ("%", []), ("gpt_4o", [])):
            page = await svc.list_models(admin, None, PageParams(), model_name=name)
            assert _listed_names(page.items) == expected, name

    async def test_list_models_q_matches_any_word_and_never_ranks(
        self, harness: M04ModelListHarness, svc: ProvidersService, admin: TenantContext
    ) -> None:
        await self._provider(
            harness,
            admin,
            "Main account",
            [_entry("alpha-mini", "3", "3"), _entry("beta", "1", "1"), _entry("mini-beta")],
        )
        await self._provider(harness, admin, "Spare", [_entry("gamma")])

        async def names(q: str, **kw: Any) -> list[str]:
            return _listed_names(
                (await svc.list_models(admin, None, PageParams(), q=q, **kw)).items
            )

        # Any word, in the listed order: the row both words match is not moved up.
        assert await names("mini beta") == ["alpha-mini", "beta", "mini-beta"]
        assert await names("mini beta", order="price") == ["beta", "alpha-mini", "mini-beta"]
        assert await names("MINI") == ["alpha-mini", "mini-beta"]
        # A provider's name and its kind are searched too.
        assert await names("spare") == ["gamma"]
        assert len(await names("openai")) == 4
        assert await names("nothing") == []
        # No word of two characters is no filter, as in listTools.
        assert len(await names("a")) == 4
        # It pages over the matches, not over the rows before the filter.
        first = await svc.list_models(admin, None, PageParams(limit=1), q="mini")
        assert _listed_names(first.items) == ["alpha-mini"] and first.next_cursor is not None
        second = await svc.list_models(
            admin, None, PageParams(limit=1, cursor=first.next_cursor), q="mini"
        )
        assert _listed_names(second.items) == ["mini-beta"] and second.next_cursor is None
        assert await names("x" * 200) == []
        await _raises("request.validation", svc.list_models(admin, None, PageParams(), q="x" * 201))

    async def test_list_models_cheaper_than_needs_neither_rate_higher_and_one_lower(
        self, harness: M04ModelListHarness, svc: ProvidersService, admin: TenantContext
    ) -> None:
        provider = await self._provider(
            harness,
            admin,
            "one",
            [
                _entry("reference", "2", "8"),
                _entry("both-lower", "1", "4"),
                _entry("input-lower", "1", "8"),
                _entry("output-lower", "2", "4"),
                _entry("free", "0", "0"),
                _entry("equal", "2", "8"),
                _entry("input-lower-output-higher", "1", "9"),
                _entry("input-higher-output-lower", "3", "1"),
                _entry("no-input", None, "1"),
                _entry("no-output", "1", None),
                _entry("unpriced"),
            ],
        )
        reference = ModelRef(provider_id=provider, model_name="reference")
        page = await svc.list_models(
            admin, None, PageParams(), cheaper_than=reference, order="price"
        )
        assert _listed_names(page.items) == ["free", "both-lower", "input-lower", "output-lower"]
        assert page.empty_because is None
        # The filters narrow it, and the negative control: without it every row is listed.
        page = await svc.list_models(
            admin, None, PageParams(), cheaper_than=reference, model_name="free"
        )
        assert _listed_names(page.items) == ["free"]
        assert len((await svc.list_models(admin, None, PageParams())).items) == 11

    async def test_list_models_cheaper_than_leaves_out_failing_providers_and_embeddings_models(
        self, harness: M04ModelListHarness, svc: ProvidersService, admin: TenantContext
    ) -> None:
        provider = await self._provider(
            harness,
            admin,
            "one",
            [
                _entry("reference", "2", "8"),
                _entry("chat", "1", "1"),
                _entry("embedder", "1", "0", embeddings=True),
            ],
        )
        failing = await self._provider(harness, admin, "two", [_entry("elsewhere", "1", "2")])
        reference = ModelRef(provider_id=provider, model_name="reference")

        async def cheaper() -> list[str]:
            page = await svc.list_models(
                admin, None, PageParams(), cheaper_than=reference, order="price"
            )
            return _listed_names(page.items)

        assert await cheaper() == ["chat", "elsewhere"]  # the control: it passed its key test
        await harness.set_key_test_outcome(admin, failing, "provider.key_rejected")
        await svc.test_provider(admin, failing)
        # A refused test may or may not keep the listing; the rows are what this is about.
        await harness.set_catalogue(admin, failing, [_entry("elsewhere", "1", "2")])
        assert await cheaper() == ["chat"]
        # Only ``cheaper_than`` leaves them out: the plain list still carries both.
        everything = _listed_names((await svc.list_models(admin, None, PageParams())).items)
        assert {"embedder", "elsewhere"} <= set(everything)
        # A failing provider's own model is still a reference.
        page = await svc.list_models(
            admin,
            None,
            PageParams(),
            cheaper_than=ModelRef(provider_id=failing, model_name="elsewhere"),
        )
        assert _listed_names(page.items) == ["chat"]
        assert page.reference is not None and page.reference.provider_status == "failing"

    async def test_list_models_cheaper_than_an_unpriced_or_unlisted_reference_says_so(
        self, harness: M04ModelListHarness, svc: ProvidersService, admin: TenantContext
    ) -> None:
        provider = await self._provider(
            harness,
            admin,
            "one",
            [_entry("unpriced"), _entry("half", "2", None), _entry("cheap", "0", "0")],
        )
        for name in ("unpriced", "half", "missing"):
            page = await svc.list_models(
                admin,
                None,
                PageParams(),
                cheaper_than=ModelRef(provider_id=provider, model_name=name),
            )
            assert page.items == [] and page.next_cursor is None, name
            assert page.empty_because == "reference_price_unknown", name
        # The control: the rows are there without the comparison.
        assert len((await svc.list_models(admin, None, PageParams())).items) == 3

    async def test_list_models_carries_the_reference_row_with_cheaper_than(
        self, harness: M04ModelListHarness, svc: ProvidersService, admin: TenantContext
    ) -> None:
        provider = await self._provider(
            harness,
            admin,
            "Ours",
            [_entry("reference", "2", "8"), _entry("a", "1", "1"), _entry("b", "1", "2")],
        )
        half = await self._provider(harness, admin, "Half", [_entry("half", "2", None)])
        reference = ModelRef(provider_id=provider, model_name="reference")

        def is_reference(row: ListedModel | None) -> bool:
            return (
                row is not None
                and (row.provider_id, row.model_name) == (provider, "reference")
                and (row.provider_name, row.provider_status) == ("Ours", "ok")
                and (row.price_per_input_token, row.price_per_output_token)
                == (Decimal(2), Decimal(8))
            )

        # On every page.
        first = await svc.list_models(
            admin, None, PageParams(limit=1), cheaper_than=reference, order="price"
        )
        assert _listed_names(first.items) == ["a"] and first.next_cursor is not None
        second = await svc.list_models(
            admin,
            None,
            PageParams(limit=1, cursor=first.next_cursor),
            cheaper_than=reference,
            order="price",
        )
        assert _listed_names(second.items) == ["b"] and second.next_cursor is None
        assert is_reference(first.reference) and is_reference(second.reference)
        # Also when a filter leaves it out, with rows and without any.
        filters: list[dict[str, Any]] = [
            {"model_name": "a"},
            {"provider_id": half},
            {"q": "nothing"},
        ]
        for left_out in filters:
            page = await svc.list_models(
                admin, None, PageParams(), cheaper_than=reference, **left_out
            )
            assert is_reference(page.reference), left_out
        page = await svc.list_models(admin, "embeddings", PageParams(), cheaper_than=reference)
        assert page.items == [] and is_reference(page.reference)
        # A half-priced reference is its row, with the reason.
        page = await svc.list_models(
            admin,
            None,
            PageParams(),
            cheaper_than=ModelRef(provider_id=half, model_name="half"),
        )
        assert page.reference is not None and page.reference.model_name == "half"
        assert page.reference.price_per_output_token is None
        assert page.empty_because == "reference_price_unknown"
        # An unlisted one is null, another tenant's included.
        other = await harness.context("tenant_b", "session", "admin")
        theirs = await self._provider(harness, other, "theirs", [_entry("d", "9", "9")])
        for ref in (
            ModelRef(provider_id=provider, model_name="missing"),
            ModelRef(provider_id=theirs, model_name="d"),
            ModelRef(provider_id="not-an-id", model_name="d"),
        ):
            page = await svc.list_models(admin, None, PageParams(), cheaper_than=ref)
            assert (page.reference, page.items) == (None, []), ref
            assert page.empty_because == "reference_price_unknown", ref
        # The control: in its own tenant that reference is read.
        own = await svc.list_models(
            other,
            None,
            PageParams(),
            cheaper_than=ModelRef(provider_id=theirs, model_name="d"),
        )
        assert own.reference is not None and own.reference.model_name == "d"

    async def test_list_models_price_order_pages_without_repeating_or_dropping_a_row(
        self, harness: M04ModelListHarness, svc: ProvidersService, admin: TenantContext
    ) -> None:
        rows = [
            _entry("z", "1", "1"),
            _entry("a", "1", "1"),
            _entry("Z", "1", "1"),
            _entry("free", "0", "0"),
            _entry("no-output", "1", None),
            _entry("no-input", None, "0"),
            _entry("none"),
            _entry("none-a"),
            _entry("dear", "10", "1"),
        ]
        one = await self._provider(harness, admin, "one", rows)
        two = await self._provider(harness, admin, "two", rows)
        first, second = sorted([one, two])
        expected = [
            (p, name)
            for group in (("free",), ("Z", "a", "z"), ("no-output",), ("dear",), ("no-input",))
            for p in (first, second)
            for name in group
        ] + [(p, name) for p in (first, second) for name in ("none", "none-a")]
        for limit in (1, 2, 5, 200):
            seen: list[tuple[str | None, str]] = []
            cursor: str | None = None
            for _ in range(len(expected) + 1):
                page = await svc.list_models(
                    admin, None, PageParams(limit=limit, cursor=cursor), order="price"
                )
                seen += [(m.provider_id, m.model_name) for m in page.items]
                cursor = page.next_cursor
                if cursor is None:
                    break
            assert cursor is None and seen == expected, limit
        # A cursor belongs to the order that gave it.
        listed = await svc.list_models(admin, None, PageParams(limit=1))
        priced = await svc.list_models(admin, None, PageParams(limit=1), order="price")
        assert listed.next_cursor is not None and priced.next_cursor is not None
        await _raises(
            "request.bad_cursor",
            svc.list_models(
                admin, None, PageParams(limit=1, cursor=listed.next_cursor), order="price"
            ),
        )
        await _raises(
            "request.bad_cursor",
            svc.list_models(admin, None, PageParams(limit=1, cursor=priced.next_cursor)),
        )

    async def test_list_models_carries_the_providers_name_and_status(
        self, harness: M04ModelListHarness, svc: ProvidersService, admin: TenantContext
    ) -> None:
        one = await self._provider(harness, admin, "Same name", [_entry("a")])
        two = await self._provider(harness, admin, "Same name", [_entry("a")])
        await harness.set_key_test_outcome(admin, two, "provider.key_rejected")
        await svc.test_provider(admin, two)
        await harness.set_catalogue(admin, two, [_entry("a")])
        await svc.update_provider(admin, one, ProviderUpdate(name="Renamed"))
        page = await svc.list_models(admin, None, PageParams())
        assert {m.provider_id: (m.provider_name, m.provider_status) for m in page.items} == {
            one: ("Renamed", "ok"),
            two: ("Same name", "failing"),
        }
        # Without ``cheaper_than`` the page has neither field's value, an empty page included.
        empty = await svc.list_models(admin, None, PageParams(), model_name="missing")
        for p in (page, empty):
            assert (p.reference, p.empty_because) == (None, None)

    async def test_list_models_empty_because_names_the_first_reason_that_holds(
        self, harness: M04ModelListHarness, svc: ProvidersService, admin: TenantContext
    ) -> None:
        async def why(
            ref: ModelRef, params: PageParams | None = None, **kw: Any
        ) -> tuple[int, str | None]:
            page = await svc.list_models(
                admin, None, params or PageParams(), cheaper_than=ref, **kw
            )
            return len(page.items), page.empty_because

        nothing = ModelRef(provider_id=_id("prv", 0xDEAD), model_name="none")
        # No provider wins over a reference that is then always unlisted too.
        assert await why(nothing) == (0, "no_provider")
        one = await self._provider(harness, admin, "one", [])
        # An unknown reference wins over there being no models at all.
        assert await why(nothing) == (0, "reference_price_unknown")
        two = await self._provider(
            harness, admin, "two", [_entry("reference", "2", "8"), _entry("a", "1", "1")]
        )
        ref = ModelRef(provider_id=two, model_name="reference")
        assert await why(ref) == (1, None)
        # A provider with none, then a filter nothing passes.
        assert await why(ref, provider_id=one) == (0, "no_models")
        assert await why(ref, q="nothing") == (0, "no_match")
        assert await why(ref, provider_id=two, model_name="reference") == (0, "no_match")
        assert await why(ModelRef(provider_id=two, model_name="a")) == (0, "no_match")
        # After a cursor an empty page is the end of the list, unless the first two hold.
        await harness.set_catalogue(
            admin,
            two,
            [_entry("reference", "2", "8"), _entry("a", "1", "1"), _entry("b", "1", "1")],
        )
        page = await svc.list_models(admin, None, PageParams(limit=1), cheaper_than=ref)
        assert page.next_cursor is not None
        later = PageParams(limit=1, cursor=page.next_cursor)
        assert await why(ref, later) == (1, None)
        assert await why(ref, later, model_name="a") == (0, None)
        assert await why(ref, later, provider_id=one) == (0, None)
        assert await why(nothing, later) == (0, "reference_price_unknown")
        for provider in (one, two):
            await svc.delete_provider(admin, provider)
        assert await why(nothing, later) == (0, "no_provider")

    async def test_list_models_default_order_is_unchanged_by_this_amendment(
        self, harness: M04ModelListHarness, svc: ProvidersService, admin: TenantContext
    ) -> None:
        """The negative control: the order each provider listed its models in, not by price."""
        rows = [_entry("dear", "9", "9"), _entry("z"), _entry("cheap", "0", "0"), _entry("a")]
        one = await self._provider(harness, admin, "one", rows)
        two = await self._provider(harness, admin, "two", rows)
        page = await svc.list_models(admin, None, PageParams())
        assert [(m.provider_id, m.model_name) for m in page.items] == [
            (p, m.model_name) for p in sorted([one, two]) for m in rows
        ]
        for provider in (one, two):
            own = await svc.list_provider_models(admin, provider, PageParams())
            assert _listed_names(own.items) == _listed_names(rows)
        # The control: the other order does move them.
        priced = await svc.list_models(admin, None, PageParams(), order="price")
        assert _listed_names(priced.items)[:2] == ["cheap", "cheap"]
