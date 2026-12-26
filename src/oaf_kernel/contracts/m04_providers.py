# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""M04 Providers: the service's types and the ``Providers`` Protocol (contract sections 2b and 3).

The provider interface itself (2a: ``LLMProvider``, ``Message``, ``ChatRequest`` …) lives in
``oaf_kernel.providers`` and is re-exported here.
"""

from datetime import datetime
from decimal import Decimal
from typing import Annotated, Literal, Protocol

from pydantic import BaseModel, ConfigDict, Field, SecretStr

from oaf_kernel.context import TenantContext
from oaf_kernel.contracts.m01_identity import ActionSpec
from oaf_kernel.internal.contract import DEFAULT_MAX_BODY_BYTES, contract, operation
from oaf_kernel.pagination import Page, PageParams
from oaf_kernel.providers.types import (
    PROTOCOL_BY_KIND,
    Capability,
    ChatRequest,
    ChatResponse,
    EmbedRequest,
    EmbedResponse,
    LLMProvider,
    Message,
    ModelCapabilities,
    ModelInfo,
    ProviderKind,
    ProviderProtocol,
    StreamEvent,
    StructuredResponse,
)

__all__ = [
    "ACTIONS",
    "ERROR_CODES",
    "PROTOCOL_BY_KIND",
    "AwsAccessKey",
    "Capability",
    "ChatRequest",
    "ChatResponse",
    "EmbedRequest",
    "EmbedResponse",
    "GetPrices",
    "GetProviderRoute",
    "GetRunSpend",
    "HeaderInjection",
    "NoInjection",
    "KeyTestResult",
    "LLMProvider",
    "ListedModel",
    "MODEL_QUERY_MAX",
    "Message",
    "ModelCapabilities",
    "ModelDefaults",
    "ModelDefaultsUpdate",
    "ModelInfo",
    "ModelList",
    "ModelListEmptyReason",
    "ModelListOrder",
    "ModelPrice",
    "ModelRef",
    "PriceAnswer",
    "Provider",
    "ProviderCreate",
    "ProviderKind",
    "ProviderProtocol",
    "ProviderRoute",
    "ProviderStatus",
    "ProviderUpdate",
    "ProviderWithTest",
    "Providers",
    "ProvidersInternalV1",
    "RunSpend",
    "SigV4Injection",
    "SpendLimit",
    "SpendLimits",
    "StreamEvent",
    "StructuredResponse",
    "UsageAggregate",
    "UsageGroupKey",
    "UsageQuery",
    "UsageRecord",
    "UsageRecordIn",
]

ProviderStatus = Literal["untested", "ok", "failing"]

# Section 2b ``list_models`` (amended 2026-11-28, OpenAgenticFramework#653).
ModelListOrder = Literal["listed", "price"]
ModelListEmptyReason = Literal["no_provider", "reference_price_unknown", "no_models", "no_match"]
MODEL_QUERY_MAX = 200  # characters of ``q``

# Section 5: the codes M4 raises, with their status.
ERROR_CODES: dict[str, int] = {
    "provider.not_found": 404,
    "provider.kind_unsupported": 400,
    "provider.base_url_required": 400,
    "provider.key_required": 400,
    "provider.key_rejected": 400,
    "provider.payment_required": 402,
    "provider.conflict": 409,
    "provider.unreachable": 502,
    "provider.in_use": 409,
    "model.not_found": 404,
    "model.capability_missing": 400,
    "usage.run_not_found": 404,
    "llm.provider_unavailable": 502,
    "llm.provider_error": 502,
    "llm.provider_timeout": 504,
    "llm.rate_limited": 429,
    "llm.structured_output_invalid": 502,
    "llm.capability_missing": 400,
}


class _Model(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")


class KeyTestResult(_Model):
    ok: bool
    error_code: str | None = None  # an error code, never provider text that could echo a key
    models_found: int
    tested_at: datetime


class Provider(_Model):
    """A provider as every operation returns it: never the key, never its handle."""

    id: str  # prv_…
    kind: ProviderKind
    protocol: ProviderProtocol
    name: str
    base_url: str | None
    region: str | None
    has_key: bool
    status: ProviderStatus
    last_tested_at: datetime | None
    last_test_error: str | None
    created_by: str
    created_at: datetime
    updated_at: datetime


class ProviderWithTest(Provider):
    """``createProvider`` (201) and ``replaceProviderKey``: the provider, its key test and the
    models the test found."""

    test: KeyTestResult
    models: list[ModelInfo]


class AwsAccessKey(_Model):
    """A Bedrock key: an access key pair (M3 secret kind ``aws_access_key``)."""

    access_key_id: SecretStr
    secret_access_key: SecretStr


class ProviderCreate(_Model):
    """``createProvider``. ``kind`` is checked by the service (``provider.kind_unsupported``);
    ``key`` is write-only and never echoed."""

    kind: str
    name: str
    base_url: str | None = None
    region: str | None = None
    key: SecretStr | AwsAccessKey | None = Field(default=None, repr=False)


class ProviderUpdate(_Model):
    name: str | None = None
    base_url: str | None = None
    region: str | None = None


class SpendLimit(_Model):
    """A soft spend limit that warns (6.4; OQ 4 ruled 2026-10-31)."""

    period: Literal["day", "month"]  # UTC calendar day / UTC calendar month
    amount: Decimal = Field(gt=0)
    currency: Literal["USD"]  # provider prices are in USD; other currencies are later work


class SpendLimits(_Model):
    """``getSpendLimits`` / ``setSpendLimits``: at most one limit per period; ``[]`` removes all.
    Two limits with the same period are ``request.validation`` (checked by the service)."""

    limits: list[SpendLimit] = Field(default_factory=list)


class ModelRef(_Model):
    provider_id: str
    model_name: str


class ListedModel(ModelInfo):
    """One row of ``list_models``: the catalogue entry, and its provider's name and status
    (amended 2026-11-28, OpenAgenticFramework#653)."""

    provider_name: str | None = None
    provider_status: ProviderStatus | None = None


class ModelList(Page[ListedModel]):
    """``list_models``' answer (amended 2026-11-28, OpenAgenticFramework#653).

    ``reference`` is the ``cheaper_than`` model's own row, on every page and whatever the other
    filters are; ``None`` when it is not in the tenant's catalogue. ``empty_because`` is ``None``
    when ``items`` is non-empty, else the first of its four values that holds: so a tenant with no
    provider answers ``no_provider`` even when the reference is unlisted. After a ``cursor`` only
    the first two are answered. Without ``cheaper_than`` both are ``None``."""

    # The title is written out so that FastAPI names the schema by it, not ``Page_ListedModel_``.
    model_config = ConfigDict(title="ModelList")

    reference: ListedModel | None = None
    empty_because: ModelListEmptyReason | None = None


class ModelDefaults(_Model):
    assistant_model: ModelRef | None = None
    new_agent_model: ModelRef | None = None
    fallback_order: list[ModelRef] = Field(default_factory=list)
    # Phase 3, additive (plan Gap 2, M06 open question 3): the model knowledge sets embed with;
    # it must have the ``embeddings`` capability.
    embedding_model: ModelRef | None = None


class ModelDefaultsUpdate(_Model):
    """``setModelDefaults``: ``assistant_model?``, ``new_agent_model?``, ``fallback_order``,
    ``embedding_model?`` (phase 3, additive). It replaces the first three in one write;
    ``embedding_model`` is replaced only when the body names it (an explicit ``null`` clears it),
    so a phase 2 caller that never sends it keeps the tenant's embedding default."""

    assistant_model: ModelRef | None = None
    new_agent_model: ModelRef | None = None
    fallback_order: list[ModelRef]
    embedding_model: ModelRef | None = None


class ModelPrice(_Model):
    """Price per token where known (ADR 0001 rule 9); each ``None`` when unknown."""

    price_per_input_token: Decimal | None
    price_per_output_token: Decimal | None
    price_per_cached_token: Decimal | None


class HeaderInjection(_Model):
    kind: Literal["header"] = "header"
    header: str
    scheme: str | None  # e.g. ``Bearer``; ``None`` for the bare key


class SigV4Injection(_Model):
    kind: Literal["sign_sigv4"] = "sign_sigv4"
    region: str


class NoInjection(_Model):
    """A keyless provider kind (Ollama): the broker forwards with no key header and reads no
    secret. Stated by the kind, never inferred from a missing secret, so a keyed provider whose
    secret was deleted is still refused."""

    kind: Literal["none"] = "none"


class ProviderRoute(_Model):
    """Ruling R22: what the broker's route table needs. No handle, no key."""

    provider_id: str
    base_url: str
    protocol: ProviderProtocol
    injection: Annotated[
        HeaderInjection | SigV4Injection | NoInjection, Field(discriminator="kind")
    ]
    #: Which provider is behind the route, not only the body shape it speaks. Two providers on one
    #: protocol can still differ in what a request may carry: OpenAI's newer models refuse
    #: ``max_tokens`` where OpenRouter takes it (oaf-engines#74). Optional so a route from an M04
    #: that predates the field still validates; a reader that needs it and finds ``None`` keeps
    #: the protocol's common behaviour.
    kind: ProviderKind | None = None


class UsageRecordIn(_Model):
    """``record_usage`` input: what the broker derives itself (ADR 0001 rule 7), plus untrusted
    labels that nothing is totalled, limited or grouped on."""

    call_id: str  # the broker's per-call id: the idempotency key
    run_id: str
    version_ref: str  # trusted: from M1's BrokerGrant, not from the box
    provider_id: str
    requested_model: str
    answered_model: str | None
    input_tokens: int | None
    output_tokens: int | None
    cached_tokens: int | None
    latency_ms: int
    status: Literal["ok", "error"]
    label_step_id: str | None = None  # untrusted
    label_agent_version: str | None = None  # untrusted
    engine_mismatch: bool = False


class UsageRecord(_Model):
    id: str  # use_…
    source: Literal["broker", "platform"]
    call_id: str | None  # None for a platform-side key test
    run_id: str | None  # None for a platform-side key test
    version_ref: str | None  # None for a platform-side key test
    provider_id: str
    requested_model: str | None  # None for a key test's model listing, which names no model
    answered_model: str | None
    input_tokens: int | None  # unknown is None, never estimated
    output_tokens: int | None
    cached_tokens: int | None
    estimated_cost: Decimal | None  # None when a price or a count it needs is unknown
    latency_ms: int
    status: Literal["ok", "error"]
    label_step_id: str | None
    label_agent_version: str | None
    engine_mismatch: bool
    at: datetime


class RunSpend(_Model):
    """A run's recorded calls and total estimated cost. ``unpriced_calls`` counts the calls whose
    cost is unknown; they add nothing to ``total_cost``."""

    run_id: str
    calls: int
    total_cost: Decimal
    unpriced_calls: int


# Grouping keys for ``query_usage``. ``version`` is the trusted ``version_ref``; the box's
# ``label_agent_version`` is never a grouping key.
UsageGroupKey = Literal["provider", "model", "run", "version", "day"]


class UsageQuery(_Model):
    group_by: list[UsageGroupKey] = Field(min_length=1)
    since: datetime | None = None
    until: datetime | None = None


class UsageAggregate(_Model):
    """One group. ``key`` maps each ``group_by`` key to its value (``model`` is the model that
    answered). Token counts and cost sum the known values; ``unpriced_calls`` counts the calls
    whose cost is unknown."""

    key: dict[str, str | None]
    calls: int
    input_tokens: int
    output_tokens: int
    cached_tokens: int
    estimated_cost: Decimal
    unpriced_calls: int


class Providers(Protocol):
    async def get_model(self, ctx: TenantContext, provider_id: str, model_name: str) -> ModelInfo:
        """One catalogue entry with capabilities and price; `model.not_found` if not in the tenant's catalogue."""  # noqa: E501
        ...

    async def list_models(
        self,
        ctx: TenantContext,
        capability: Capability | None,
        params: PageParams,
        *,
        provider_id: str | None = None,
        model_name: str | None = None,
        q: str | None = None,
        cheaper_than: ModelRef | None = None,
        order: ModelListOrder = "listed",
    ) -> ModelList:
        """The tenant's catalogue, optionally filtered by one capability (e.g. embeddings), and by a
        provider, an exact name, words, or "cheaper than this model" (amended 2026-11-28,
        OpenAgenticFramework#653). Left out, each keeps the pre-amendment rows and order."""
        ...

    async def get_defaults(self, ctx: TenantContext) -> ModelDefaults:
        """The tenant's assistant default, new-agent default and fallback order."""
        ...

    async def get_provider(self, ctx: TenantContext, provider_id: str) -> Provider:
        """One provider of ctx's tenant as `getProvider` returns it (kind, name, status, last key test; never
        the key or its handle); `provider.not_found` for another tenant's or a deleted one. For M14's
        installation bindings that name a provider (fix round 1)."""  # noqa: E501
        ...

    async def get_provider_route(self, ctx: TenantContext, provider_id: str) -> ProviderRoute:
        """Ruling R22: `provider_id`, upstream base URL, protocol and injection kind (header, or `sign (SigV4)` for Bedrock), for the route table; **never a secret handle** (the broker gets the key from M03.credential_for_broker_provider)."""  # noqa: E501
        ...

    async def get_provider_secret_handle(self, ctx: TenantContext, provider_id: str) -> str | None:
        """M3 only, in-process, inside credential_for_broker_provider after M3 checked the run's providers: the provider's `sec_…` handle (None for a keyless Ollama)."""  # noqa: E501
        ...

    async def get_prices(
        self, ctx: TenantContext, provider_id: str, model_name: str
    ) -> ModelPrice | None:
        """Price per token where known, for the broker's running cost; None when unknown."""
        ...

    async def record_usage(self, ctx: TenantContext, record: UsageRecordIn) -> UsageRecord:
        """Store one LLM call's usage; the broker is the only source of record for calls from boxes."""  # noqa: E501
        ...

    async def get_run_spend(self, ctx: TenantContext, run_id: str) -> RunSpend:
        """The run's recorded total cost and calls, so a restarted broker reloads its running total."""  # noqa: E501
        ...

    async def query_usage(
        self, ctx: TenantContext, query: UsageQuery, params: PageParams
    ) -> Page[UsageAggregate]:
        """Tokens and estimated cost grouped by provider, model, run, version (agent or workflow, from the trusted `version_ref`) or day; the box's agent-version label is never a grouping key."""  # noqa: E501
        ...

    async def provider_error_rates(self) -> dict[str, float]:
        """Platform health: error rate per provider kind over the last hour, counts only, no tenant data
        (through the `oaf_fleet` aggregate `oaf.provider_error_rates()`)."""  # noqa: E501
        ...


# Section 3, "Actions" (ruled 2026-11-01): declared here, not in a fake, and checked with
# M01.authorize; operator routes use M01.require_operator and declare none. Actions guard the
# public routes only: the in-service calls of get_model, list_models, get_defaults and get_provider
# by other modules under a run or delegation credential are not role-checked (ruled 2026-11-01).
ACTIONS: tuple[ActionSpec, ...] = (
    # the six routes marked provider.read (no key ever returned): listProviders, getProvider,
    # listProviderModels, listModels, getModelDefaults, getSpendLimits
    ActionSpec(name="provider.read", min_role="viewer", reads_only=True),
    # the eight routes marked provider.manage (6.1: admin): createProvider, updateProvider,
    # replaceProviderKey, testProvider, deleteProvider, refreshProviderModels, setModelDefaults,
    # setSpendLimits
    ActionSpec(name="provider.manage", min_role="admin"),
)


# ---------------------------------------------------------------- the internal listener (ADR 0020)
#
# ``get_provider_route`` as the internal listener serves it, ``/internal/m04/v1/…`` (the thin
# slice, OpenAgenticFramework#246). M4 runs in ``oaf-api``; its two remote callers are the broker
# in ``oaf-runner``, which builds its route table from the answer (ruling R3), and the worker in
# ``oaf-orchestrator``, which asks for the route of each provider a run's frozen model may reach
# before it starts the box, so a version pinned to a removed provider fails at its start. Both call
# under the run's own credential (ruling R2). ``get_prices`` shares the row; it is declared from
# phase 3 (oaf-kernel#187) for its one caller, the broker, which reserves a call's maximum cost
# before forwarding it for a run with ``max_spend`` (oaf-runner#73, oaf-runner#74). The worker
# does not price anything, so it is not a caller of the declaration.
#
# ``get_run_spend`` is declared from phase 3 (oaf-kernel#170), with section 2's callers and kinds:
# the worker in ``oaf-orchestrator`` reads a run's recorded spend for the run view and to cap an
# awaited child's ``max_spend`` at its parent's remaining spend (M09 OQ 9, P3S-18), and the broker
# reloads a run's running total after a restart.
#
# ``record_usage`` is the broker's usage of record (phase 2, P2-G24; oaf-runner#4): one row per LLM
# call from a box, under the run's credential the broker resolved from the broker token (ruling
# R2), keyed on the broker's per-call id so a retried record is stored once.


class GetProviderRoute(_Model):
    provider_id: str


class GetRunSpend(_Model):
    run_id: str = Field(min_length=1)


class GetPrices(_Model):
    """``get_prices``'s arguments over the listener (oaf-kernel#187): a provider of the forwarded
    credential's tenant and one model name of it."""

    provider_id: str = Field(min_length=1)
    model_name: str = Field(min_length=1, max_length=512)


class PriceAnswer(_Model):
    """``get_prices``'s answer over the listener (oaf-kernel#187). ``price`` is ``None`` exactly
    when the in-process ``get_prices`` answers ``None``: the model is not in the provider's
    catalogue, or none of its three prices is known. A known provider is never an error for an
    unknown model; another tenant's or a deleted provider is ``provider.not_found``."""

    price: ModelPrice | None


@contract(module="m04", major=1)
class ProvidersInternalV1(Protocol):
    """M4's internal listener, ``/internal/m04/v1/…`` (ADR 0020).

    ``callers`` holds the **bare** service identity of ADR 0020 point 3 (ruled 2026-10-31), the
    compose service name. ``oaf-api`` is not a caller: M4 is in process there.
    """

    @operation(
        callers=frozenset({"runner", "orchestrator"}),
        kinds=frozenset({"run"}),
        mutating=False,
        errors=("provider.not_found",),
        max_body_bytes=DEFAULT_MAX_BODY_BYTES,
        returns_secret=False,  # a route carries no key and no secret handle (R22)
    )
    async def get_provider_route(self, request: GetProviderRoute) -> ProviderRoute:
        """Ruling R22: the provider id, upstream base URL, wire protocol and injection kind, for
        the route table; never a secret handle."""
        ...

    @operation(
        # oaf-kernel#187: the broker only, under the run's own credential (R2); section 2's table
        # names the worker beside it for the route, not for prices.
        callers=frozenset({"runner"}),
        kinds=frozenset({"run"}),
        mutating=False,
        errors=("provider.not_found",),
        max_body_bytes=DEFAULT_MAX_BODY_BYTES,
        returns_secret=False,  # prices are not secret, and no key or handle is near them
    )
    async def get_prices(self, request: GetPrices) -> PriceAnswer:
        """Section 2 ``get_prices`` for the broker's running cost and max spend: the model's price
        per input, output and cached token where known, ``price=None`` when unknown. The
        provider must be the forwarded credential's tenant's (``provider.not_found`` otherwise)."""
        ...

    @operation(
        callers=frozenset({"runner", "orchestrator"}),
        kinds=frozenset({"run", "session", "api_key", "delegation"}),
        mutating=False,
        errors=("usage.run_not_found",),
        max_body_bytes=DEFAULT_MAX_BODY_BYTES,
        returns_secret=False,
    )
    async def get_run_spend(self, request: GetRunSpend) -> RunSpend:
        """The run's recorded calls and total estimated cost (section 2 ``get_run_spend``);
        ``usage.run_not_found`` when nothing is recorded for it. The broker is the source of
        record (ADR 0001 rule 7); M9 reads it for the run view and an awaited child's cap."""
        ...

    @operation(
        callers=frozenset({"runner"}),
        kinds=frozenset({"run"}),
        # The broker's ``call_id`` is the idempotency key: a retried record is stored once.
        mutating=True,
        # ``auth.forbidden``: the record's ``run_id`` is not the forwarded credential's own run, or
        # a record already stored under that ``call_id`` belongs to another run (oaf-api#395).
        errors=("provider.not_found", "auth.credential_kind_not_accepted", "auth.forbidden"),
        max_body_bytes=DEFAULT_MAX_BODY_BYTES,
        returns_secret=False,
    )
    async def record_usage(self, request: UsageRecordIn) -> UsageRecord:
        """Store one LLM call's usage (ADR 0001 rule 7: what the broker derives itself, plus
        untrusted labels nothing is totalled, limited or grouped on); the broker is the only
        source of record for calls from boxes. ``version_ref`` is the grant's, never the box's."""
        ...
