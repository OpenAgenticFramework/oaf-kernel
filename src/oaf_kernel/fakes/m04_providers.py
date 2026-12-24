# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""``FakeProviders``: the M4 service in memory (M04 section 6).

Rows are keyed by ``(tenant_id, …)`` with the tenant taken from the ``TenantContext``, so two
contexts never see each other's rows. A key "test" succeeds unless the fake is told otherwise for a
provider (``set_key_test_outcome``); models come from ``FIXTURE_MODELS``. Any operation can be told
to raise one of the contract's codes (``fail``). ``record_usage`` is idempotent on ``call_id`` and
totals per run exactly. The fake stores no key: the three ``ProviderKeySecrets`` operations go to
the M3 fake it is given (``FakeVault``) through ``vault.for_module("M4")``, and M3 hands back a
``sec_…`` handle. A key test reads the key
through ``vault.for_module("M4").use_secret`` with reason
``key_test``, which M3 logs in its ``reads``. ``get_provider_route`` returns no handle.

**Permissions.** Given an ``identity`` (M1's fake), the fake declares the contract module's
``ACTIONS`` on it and checks each section 3 route with ``authorize`` on the action it is marked
with (``provider.read`` or ``provider.manage``), for every credential kind the route admits: a
delegation passes only if the action is in ``M02.delegation_actions`` (M01 section 2). Actions guard
the public routes only (ruled 2026-11-01): ``get_provider`` and ``list_models`` are the section 2b
methods other modules call in-service, and are not checked; their routes ``getProvider`` and
``listModels`` are ``public_get_provider`` and ``public_list_models``. Without an identity the
checks allow everything (for callers that test only their own logic).
"""

import ipaddress
from collections.abc import Callable, Iterable, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from decimal import Decimal
from typing import Any, Protocol
from urllib.parse import urlsplit

from pydantic import BaseModel, SecretStr

from oaf_kernel.audit import AuditEntry
from oaf_kernel.context import CredentialKind, TenantContext
from oaf_kernel.contracts.m03_vault import SecretValue
from oaf_kernel.contracts.m04_providers import (
    ACTIONS,
    MODEL_QUERY_MAX,
    AwsAccessKey,
    GetPrices,
    HeaderInjection,
    KeyTestResult,
    ListedModel,
    ModelDefaults,
    ModelDefaultsUpdate,
    ModelList,
    ModelListEmptyReason,
    ModelListOrder,
    ModelPrice,
    ModelRef,
    NoInjection,
    PriceAnswer,
    Provider,
    ProviderCreate,
    ProviderRoute,
    ProviderUpdate,
    ProviderWithTest,
    RunSpend,
    SigV4Injection,
    SpendLimits,
    UsageAggregate,
    UsageQuery,
    UsageRecord,
    UsageRecordIn,
)
from oaf_kernel.contracts.m05_tools import query_words, search_score
from oaf_kernel.db import current_tenant_context
from oaf_kernel.errors import ApiError
from oaf_kernel.events import Event
from oaf_kernel.fakes.m01_identity import FakeIdentity
from oaf_kernel.fakes.m03_vault import FakeVault
from oaf_kernel.ids import new_id, parse_id
from oaf_kernel.pagination import Page, PageParams, decode_cursor, encode_cursor
from oaf_kernel.providers.types import (
    PROTOCOL_BY_KIND,
    Capability,
    ModelCapabilities,
    ModelInfo,
    ProviderKind,
)

# The status of every code the fake can be told to raise (M04 section 5; kernel codes).
STATUS: dict[str, int] = {
    "provider.not_found": 404,
    "provider.kind_unsupported": 400,
    "provider.base_url_required": 400,
    "provider.key_required": 400,
    "provider.key_rejected": 400,
    "provider.unreachable": 502,
    "provider.in_use": 409,
    "model.not_found": 404,
    "model.capability_missing": 400,
    "usage.run_not_found": 404,
    "auth.forbidden": 403,
    "auth.credential_kind_not_accepted": 403,
    "request.validation": 400,
}

# Credential kinds each operation accepts (M04 section 2b table; section 3 for the public API).
_PUBLIC: frozenset[CredentialKind] = frozenset({"session", "api_key"})
KINDS: dict[str, frozenset[CredentialKind] | None] = {
    "get_model": frozenset({"session", "api_key", "run", "delegation"}),
    "list_models": frozenset({"session", "api_key", "run", "delegation"}),
    "get_defaults": frozenset({"session", "api_key", "run", "delegation"}),
    "get_provider": frozenset({"session", "api_key", "delegation"}),
    "get_provider_route": frozenset({"run"}),
    "get_prices": frozenset({"run"}),
    "get_provider_secret_handle": frozenset({"run"}),
    "get_run_spend": frozenset({"run", "session", "api_key", "delegation"}),
    "provider_error_rates": None,
    "record_usage": frozenset({"run"}),
    "query_usage": frozenset({"session", "api_key", "delegation"}),
    # The two routes that admit the assistant's on-behalf-of run (OpenAgenticFramework#653); M1
    # refuses a plain one, since ``provider.read`` has run_scope ``none``.
    "public_list_models": frozenset({"session", "api_key", "delegation", "run"}),
    "public_get_provider": _PUBLIC,
    "list_providers": frozenset({"session", "api_key", "run"}),
    "create_provider": _PUBLIC,
    "update_provider": _PUBLIC,
    "replace_provider_key": _PUBLIC,
    "test_provider": _PUBLIC,
    "delete_provider": _PUBLIC,
    "list_provider_models": frozenset({"session", "api_key", "delegation"}),
    "refresh_provider_models": _PUBLIC,
    "set_model_defaults": _PUBLIC,
    "get_spend_limits": _PUBLIC,
    "set_spend_limits": _PUBLIC,
}

KEY_TEST_REASON = "key_test"
_KEY_TEST_ERRORS = frozenset({"provider.key_rejected", "provider.unreachable"})


type _Address = ipaddress.IPv4Address | ipaddress.IPv6Address


def _inet_aton(host: str) -> ipaddress.IPv4Address | None:
    """``socket.inet_aton``'s reading of ``host``: one to four dot-separated numbers, each decimal,
    octal (leading ``0``) or hex (``0x``), the last filling the rest of the address. So
    ``127.1``, ``0177.0.0.1``, ``0x7f.0.0.1`` and ``2130706433`` are all 127.0.0.1."""
    parts = host.split(".")
    if not 1 <= len(parts) <= 4:
        return None
    numbers: list[int] = []
    for part in parts:
        try:
            if part.lower().startswith("0x"):
                numbers.append(int(part[2:] or "0", 16))
            elif len(part) > 1 and part.startswith("0"):
                numbers.append(int(part, 8))
            else:
                numbers.append(int(part, 10))
        except ValueError:
            return None
    *head, last = numbers
    if any(n > 255 for n in head) or last >= 256 ** (5 - len(numbers)) or last < 0:
        return None
    value = last
    for position, n in enumerate(head):
        value |= n << (8 * (3 - position))
    return ipaddress.IPv4Address(value)


def _literal(host: str) -> _Address | None:
    """``host`` as an address, normalised: an IPv4 in any ``inet_aton`` spelling, an IPv6 with its
    ``::ffff:a.b.c.d`` mapped form and its ``::a.b.c.d`` compatible form unwrapped to the IPv4."""
    if ":" in host:
        try:
            v6 = ipaddress.IPv6Address(host)
        except ValueError:
            return None
        if v6.ipv4_mapped is not None:
            return v6.ipv4_mapped
        if int(v6) >> 32 == 0 and int(v6) > 1:  # ::a.b.c.d (neither :: nor ::1)
            return ipaddress.IPv4Address(int(v6) & 0xFFFFFFFF)
        return v6
    return _inet_aton(host)


def _refused(address: _Address) -> bool:
    """Loopback, unspecified, link-local (169.254/16 incl. 169.254.169.254, fe80::/10), private
    (10/8, 172.16/12, 192.168/16), CGNAT 100.64/10, ULA fc00::/7 (incl. fd00:ec2::254): any
    address that is not global."""
    return not address.is_global


def _split_host(base_url: str) -> tuple[str, int]:
    """The host of ``base_url`` with one trailing dot stripped, and its port (the scheme's
    default when absent)."""
    parts = urlsplit(base_url)
    host = (parts.hostname or "").lower()
    host = host.removesuffix(".")
    port = parts.port or {"http": 80, "https": 443}.get(parts.scheme, 0)
    return host, port


def _allow_key(base_url: str) -> tuple[str, int]:
    """What the allowlist keys on: the normalised host and the port."""
    host, port = _split_host(base_url)
    literal = _literal(host)
    return (host if literal is None else str(literal)), port


def _model(name: str, **caps: Any) -> ModelInfo:
    prices = caps.pop("prices", (None, None, None))
    return ModelInfo(
        model_name=name,
        capabilities=ModelCapabilities(**caps),
        embedding_dimensions=8 if caps.get("embeddings") else None,
        price_per_input_token=prices[0],
        price_per_output_token=prices[1],
        price_per_cached_token=prices[2],
    )


_CHAT = {"tools": True, "images": True, "long_context": True}
_PRICED = (Decimal("0.000003"), Decimal("0.000015"), Decimal("0.0000003"))

# What a successful key test lists, per kind. The ``openai`` kind carries what the suite needs in
# one provider: a priced chat model with reasoning modes and native structured output, an unpriced
# chat model with neither, and a priced embedding model. The other kinds list fewer models.
FIXTURE_MODELS: dict[ProviderKind, tuple[ModelInfo, ...]] = {
    "anthropic": (
        _model("fixture-anthropic-large", reasoning_modes=["low", "high"], prices=_PRICED, **_CHAT),
        _model("fixture-anthropic-small", tools=True),
    ),
    "openai": (
        _model(
            "fixture-gpt-large",
            reasoning_modes=["low", "medium", "high"],
            structured_output_native=True,
            prices=_PRICED,
            **_CHAT,
        ),
        _model("fixture-gpt-small", tools=True),
        _model("fixture-embed", embeddings=True, prices=(Decimal("0.0000001"), None, None)),
    ),
    "openrouter": (_model("fixture-router-chat", tools=True),),
    "bedrock": (
        _model("fixture-bedrock-chat", tools=True, prices=_PRICED),
        _model("fixture-bedrock-embed", embeddings=True),
    ),
    "gemini": (_model("fixture-gemini-chat", structured_output_native=True, **_CHAT),),
    "ollama": (_model("fixture-local-chat"), _model("fixture-local-embed", embeddings=True)),
    "openai_compatible": (_model("fixture-compatible-chat", tools=True),),
}

_DEFAULT_BASE_URL: dict[ProviderKind, str] = {
    "anthropic": "https://api.anthropic.com",
    "openai": "https://api.openai.com/v1",
    "openrouter": "https://openrouter.ai/api/v1",
    "gemini": "https://generativelanguage.googleapis.com",
}


def _injection(
    kind: ProviderKind, region: str | None
) -> HeaderInjection | SigV4Injection | NoInjection:
    if kind == "ollama":
        return NoInjection()
    if kind == "bedrock":
        assert region is not None
        return SigV4Injection(region=region)
    if kind == "anthropic":
        return HeaderInjection(header="x-api-key", scheme=None)
    if kind == "gemini":
        return HeaderInjection(header="x-goog-api-key", scheme=None)
    return HeaderInjection(header="Authorization", scheme="Bearer")


@dataclass
class _ProviderRow:
    provider: Provider
    secret_handle: str | None


@dataclass
class _Tenant:
    providers: dict[str, _ProviderRow] = field(default_factory=dict)
    models: dict[str, list[ModelInfo]] = field(default_factory=dict)  # provider id -> catalogue
    defaults: ModelDefaults = field(default_factory=ModelDefaults)
    usage: dict[str, UsageRecord] = field(default_factory=dict)  # use_… id -> record
    by_call: dict[str, str] = field(default_factory=dict)  # call id -> use_… id
    spend_limits: SpendLimits = field(default_factory=SpendLimits)
    limits_passed: set[tuple[str, str]] = field(default_factory=set)  # (period, UTC period key)


def _priced(model: ListedModel) -> bool:
    return model.price_per_input_token is not None and model.price_per_output_token is not None


def _cheaper(model: ListedModel, reference: ListedModel | None) -> bool:
    """M04 section 2b's ``cheaper_than``: both rates of both known, neither higher and at least one
    lower, on a provider that is not failing, and never an embeddings model."""
    if reference is None or model.provider_status == "failing" or model.capabilities.embeddings:
        return False
    a, b = model.price_per_input_token, model.price_per_output_token
    x, y = reference.price_per_input_token, reference.price_per_output_token
    if a is None or b is None or x is None or y is None:
        return False
    return a <= x and b <= y and (a < x or b < y)


def _price_order(model: ListedModel) -> tuple[bool, Decimal, bool, Decimal, str, str]:
    a, b = model.price_per_input_token, model.price_per_output_token
    return (
        a is None,
        a or Decimal(0),
        b is None,
        b or Decimal(0),
        model.provider_id or "",
        model.model_name,
    )


def _page[T](items: Sequence[T], ctx: TenantContext, params: PageParams, key: str = "o") -> Page[T]:
    start = 0
    if params.cursor is not None:
        offset = decode_cursor(params.cursor, ctx).get(key)
        if not isinstance(offset, int) or isinstance(offset, bool) or offset < 0:
            raise ApiError("request.bad_cursor", status=400)
        start = offset
    end = start + params.limit
    nxt = encode_cursor({key: end}, ctx) if end < len(items) else None
    return Page[T](items=[_copy(i) for i in items[start:end]], next_cursor=nxt)


def _copy[T](item: T) -> T:
    """A deep copy: a frozen model still holds mutable lists, and a caller must not reach the
    fake's stored rows through what an operation returned or was given."""
    return item.model_copy(deep=True) if isinstance(item, BaseModel) else item


def _snapshot(model: BaseModel) -> dict[str, Any]:
    data: dict[str, Any] = model.model_dump(mode="json")
    return data


class ProviderUsage(Protocol):
    """M06's ``count_versions_using_provider``, the one M06 operation M4 reads (phase 3)."""

    async def count_versions_using_provider(self, ctx: TenantContext, provider_id: str) -> int: ...


class FakeProviders:
    """The M4 service in memory: the ``Providers`` Protocol and the section 3 public operations."""

    def __init__(
        self,
        *,
        vault: FakeVault,
        models: dict[ProviderKind, tuple[ModelInfo, ...]] | None = None,
        clock: Callable[[], datetime] | None = None,
        identity: FakeIdentity | None = None,
        agents: ProviderUsage | None = None,
    ) -> None:
        """``vault`` is the M3 fake, with its master key and each tenant's key already created
        (as M2 and M17 do before any provider exists). ``identity`` is M1's fake, for the section 3
        action checks. ``agents`` is M06 (its fake until the real module), for ``provider.in_use``
        on published agent versions; without it no version pins anything."""
        self._identity = identity
        self._agents = agents
        if identity is not None:
            identity.declare_actions(ACTIONS)
        self._fixture = FIXTURE_MODELS if models is None else models
        self._now = datetime(2026, 1, 1, tzinfo=UTC)
        self._clock = clock
        self._tenants: dict[str, _Tenant] = {}
        self._fail: dict[str, str] = {}
        # (tenant, provider id or name) -> error code
        self._key_test_errors: dict[tuple[str, str], str | None] = {}
        self._egress_allowed: set[tuple[str, int]] = set()
        self._dns: dict[str, tuple[str, ...]] = {}
        self.vault = vault
        self._secret_use = vault.for_module("M4")
        self.audit: list[AuditEntry] = []
        self.events: list[Event] = []

    # --- controls ----------------------------------------------------------------------------

    def now(self) -> datetime:
        return self._clock() if self._clock is not None else self._now

    def advance(self, delta: timedelta) -> None:
        self._now += delta

    def fail(self, operation: str, code: str | None) -> None:
        """Make ``operation`` raise ``code`` until called again with ``None``."""
        if code is None:
            self._fail.pop(operation, None)
            return
        if code not in STATUS:
            raise ValueError(f"the fake cannot raise {code!r}")
        self._fail[operation] = code

    def set_key_test_outcome(
        self, ctx: TenantContext, provider: str, error_code: str | None
    ) -> None:
        """Key tests of ``provider`` in ctx's tenant fail with ``error_code``
        (``provider.key_rejected`` or ``provider.unreachable``); ``None`` makes them pass.
        ``provider`` is a ``prv_…`` id, or a name for a provider not created yet. An outcome set
        for an id, a pass included, wins over one set for the provider's name."""
        if error_code is not None and error_code not in _KEY_TEST_ERRORS:
            raise ValueError(f"a key test cannot fail with {error_code!r}")
        self._key_test_errors[(ctx.tenant_id, provider)] = error_code

    def allow_egress(self, base_url: str) -> None:
        """The operator's egress allowlist (M10): this host and port may be a private one."""
        self._egress_allowed.add(_allow_key(base_url))

    def revoke_egress(self, base_url: str) -> None:
        """Take a host and port off the allowlist again."""
        self._egress_allowed.discard(_allow_key(base_url))

    def resolve(self, name: str, *addresses: str) -> None:
        """The resolver the fake uses for a host name: ``name`` answers ``addresses``. A name not
        given here does not resolve."""
        self._dns[name.lower()] = addresses

    def _require_reachable(self, base_url: str | None) -> None:
        """A key test cannot reach a private or internal address that is not allowlisted, on any
        path that sends a key test or uses ``base_url``. M10 answers one ``egress.unreachable``
        for a refusal and a failure alike, so M4 answers one ``provider.unreachable`` (502) and
        creates or changes nothing (ruled 2026-11-03 (run-ahead), oaf-api#17). The host is
        normalised first (see ``_literal``); a name is resolved through ``resolve`` and refused
        when any answer is refused; a name that does not resolve is unreachable."""
        if not base_url:
            return
        if _allow_key(base_url) in self._egress_allowed:
            return
        host, _ = _split_host(base_url)
        literal = _literal(host)
        if literal is not None:
            addresses: list[_Address] = [literal]
        elif host == "localhost" or "." not in host or host.endswith((".local", ".internal")):
            raise ApiError("provider.unreachable", status=502)
        else:
            answers = [_literal(a) for a in self._dns.get(host, ())]
            if not answers or None in answers:
                raise ApiError("provider.unreachable", status=502)
            addresses = [a for a in answers if a is not None]
        if any(_refused(a) for a in addresses):
            raise ApiError("provider.unreachable", status=502)

    def _scripted_error(self, ctx: TenantContext, provider_id: str | None, name: str) -> str | None:
        """The key-test outcome set for the provider's id, else for its name."""
        errors = self._key_test_errors
        by_id = (ctx.tenant_id, provider_id)
        if provider_id is not None and by_id in errors:
            return errors[by_id]
        return errors.get((ctx.tenant_id, name))

    def set_catalogue(
        self, ctx: TenantContext, provider_id: str, models: Sequence[ModelInfo]
    ) -> None:
        """Replace one provider's catalogue, in the order given (a test's seeding hook)."""
        tenant = self._tenants.setdefault(ctx.tenant_id, _Tenant())
        self._row(tenant, provider_id)
        tenant.models[provider_id] = [
            m.model_copy(update={"provider_id": provider_id}, deep=True) for m in models
        ]

    def usage_records(self, ctx: TenantContext) -> list[UsageRecord]:
        """Every usage record of ctx's tenant, in the order stored (an inspection hook)."""
        tenant = self._tenants.get(ctx.tenant_id)
        return [] if tenant is None else [r.model_copy(deep=True) for r in tenant.usage.values()]

    # --- plumbing ----------------------------------------------------------------------------

    def _enter(self, operation: str, ctx: TenantContext | None) -> _Tenant | None:
        kinds = KINDS[operation]
        if ctx is not None and kinds is not None and ctx.credential not in kinds:
            raise ApiError("auth.credential_kind_not_accepted", status=403)
        code = self._fail.get(operation)
        if code is not None:
            raise ApiError(code, status=STATUS[code])
        if ctx is None:
            return None
        return self._tenants.setdefault(ctx.tenant_id, _Tenant())

    async def _authorize(self, ctx: TenantContext, action: str) -> None:
        """Section 3's action for a route, on M1's ``authorize``, for every credential kind."""
        if self._identity is not None:
            await self._identity.authorize(ctx, action)

    def _tenant(self, operation: str, ctx: TenantContext) -> _Tenant:
        tenant = self._enter(operation, ctx)
        assert tenant is not None
        return tenant

    @staticmethod
    def _row(tenant: _Tenant, provider_id: str) -> _ProviderRow:
        parse_id(provider_id, "prv")
        row = tenant.providers.get(provider_id)
        if row is None:
            raise ApiError("provider.not_found", status=404)
        return row

    def _audit(
        self,
        ctx: TenantContext,
        action: str,
        target_id: str,
        before: BaseModel | None,
        after: BaseModel | None,
    ) -> None:
        self.audit.append(
            AuditEntry(
                tenant_id=ctx.tenant_id,
                actor=ctx.actor,
                source=ctx.source,
                action=action,
                target_kind="provider" if target_id.startswith("prv_") else target_id,
                target_id=target_id,
                before=None if before is None else _snapshot(before),
                after=None if after is None else _snapshot(after),
                at=self.now(),
                request_id=ctx.request_id,
            )
        )

    def _emit(self, ctx: TenantContext, type_: str, payload: dict[str, Any]) -> None:
        self.events.append(
            Event(
                id=new_id("evt"),
                tenant_id=ctx.tenant_id,
                type=type_,
                time=self.now(),
                actor=ctx.actor,
                payload=payload,
            )
        )

    async def _key_test(
        self, ctx: TenantContext, tenant: _Tenant, row: _ProviderRow
    ) -> KeyTestResult:
        """Read the key from the key store for this one operation, list the models, record the
        call's usage with ``source = platform``, and store the outcome on the provider."""
        provider = row.provider
        if row.secret_handle is not None:
            # The plaintext lives only in this call (M03 SecretUse); the fake tests nothing with it.
            await self._secret_use.use_secret(ctx, row.secret_handle, KEY_TEST_REASON)
        error = self._scripted_error(ctx, provider.id, provider.name)
        listed = (
            []
            if error
            else [
                m.model_copy(update={"provider_id": provider.id}, deep=True)
                for m in self._fixture[provider.kind]
            ]
        )
        now = self.now()
        if not error:
            tenant.models[provider.id] = listed
        result = KeyTestResult(
            ok=error is None, error_code=error, models_found=len(listed), tested_at=now
        )
        record = UsageRecord(
            id=new_id("use"),
            source="platform",
            call_id=None,
            run_id=None,
            version_ref=None,
            provider_id=provider.id,
            requested_model=None,
            answered_model=None,
            input_tokens=None,
            output_tokens=None,
            cached_tokens=None,
            estimated_cost=None,
            latency_ms=0,
            status="error" if error else "ok",
            label_step_id=None,
            label_agent_version=None,
            engine_mismatch=False,
            at=now,
        )
        tenant.usage[record.id] = record
        row.provider = provider.model_copy(
            update={
                "status": "failing" if error else "ok",
                "last_tested_at": now,
                "last_test_error": error,
                "updated_at": now,
            }
        )
        self._emit(
            ctx,
            "provider.key.tested",
            {
                "provider_id": provider.id,
                "ok": result.ok,
                "error_code": error,
                "models_found": result.models_found,
            },
        )
        return result

    @staticmethod
    def _key_value(kind: ProviderKind, key: SecretStr | AwsAccessKey) -> SecretValue:
        if kind == "bedrock":
            if not isinstance(key, AwsAccessKey):
                raise ApiError("request.validation", status=400, details={"field": "key"})
            fields = {
                "access_key_id": key.access_key_id,
                "secret_access_key": key.secret_access_key,
            }
            return SecretValue(kind="aws_access_key", fields=fields)
        if isinstance(key, AwsAccessKey):
            raise ApiError("request.validation", status=400, details={"field": "key"})
        return SecretValue(kind="api_key", fields={"api_key": key})

    async def _store_key(self, ctx: TenantContext, provider_id: str, value: SecretValue) -> str:
        """M03 ``create_provider_key_secret``: the vault keeps the key and hands back its handle."""
        meta = await self._secret_use.create_provider_key_secret(ctx, provider_id, value)
        return meta.id

    def _catalogue(self, tenant: _Tenant) -> list[ModelInfo]:
        # M04's listed order is ``(provider_id, ordinal)``, which the real service has always
        # answered. Creation order is not it: two ids of one millisecond sort by their random half.
        return [m for p in sorted(tenant.providers) for m in tenant.models.get(p, [])]

    def _find_model(self, tenant: _Tenant, provider_id: str, model_name: str) -> ModelInfo | None:
        return next(
            (m for m in tenant.models.get(provider_id, []) if m.model_name == model_name), None
        )

    # --- Providers (section 2b) --------------------------------------------------------------

    async def get_model(self, ctx: TenantContext, provider_id: str, model_name: str) -> ModelInfo:
        tenant = self._tenant("get_model", ctx)
        self._row(tenant, provider_id)
        found = self._find_model(tenant, provider_id, model_name)
        if found is None:
            raise ApiError("model.not_found", status=404)
        return _copy(found)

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
        tenant = self._tenant("list_models", ctx)
        if q is not None and len(q) > MODEL_QUERY_MAX:
            raise ApiError("request.validation", status=400, details={"field": "q"})
        # A malformed id names nothing this tenant has, so it is not found like any other.
        if provider_id is not None and provider_id not in tenant.providers:
            raise ApiError("provider.not_found", status=404)
        reference = None
        if cheaper_than is not None:
            found = self._find_model(tenant, cheaper_than.provider_id, cheaper_than.model_name)
            reference = None if found is None else self._listed(tenant, found)
        words = query_words(q)
        models = [
            m
            for m in (self._listed(tenant, m) for m in self._catalogue(tenant))
            if (capability is None or m.capabilities.has(capability))
            and (provider_id is None or m.provider_id == provider_id)
            and (model_name is None or m.model_name == model_name)
            and (not words or self._matches(tenant, m, words))
            and (cheaper_than is None or _cheaper(m, reference))
        ]
        if order == "price":
            models.sort(key=_price_order)
        # One offset cursor per order, so a cursor of one is refused by the other.
        key = "o" if order == "listed" else "by_price"
        page = _page(models, ctx, params, key)
        empty: ModelListEmptyReason | None = None
        if cheaper_than is not None and not page.items:
            in_scope = [m for m in self._catalogue(tenant) if provider_id in (None, m.provider_id)]
            if not tenant.providers:
                empty = "no_provider"
            elif reference is None or not _priced(reference):
                empty = "reference_price_unknown"
            elif params.cursor is None:
                empty = "no_match" if in_scope else "no_models"
        return ModelList(
            items=page.items,
            next_cursor=page.next_cursor,
            reference=None if reference is None else _copy(reference),
            empty_because=empty,
        )

    @staticmethod
    def _listed(tenant: _Tenant, model: ModelInfo) -> ListedModel:
        assert model.provider_id is not None
        provider = tenant.providers[model.provider_id].provider
        return ListedModel(
            **dict(model), provider_name=provider.name, provider_status=provider.status
        )

    @staticmethod
    def _matches(tenant: _Tenant, model: ListedModel, words: Sequence[str]) -> bool:
        assert model.provider_id is not None
        provider = tenant.providers[model.provider_id].provider
        return search_score(words, (model.model_name, provider.kind, provider.name)) > 0

    async def get_defaults(self, ctx: TenantContext) -> ModelDefaults:
        return _copy(self._tenant("get_defaults", ctx).defaults)

    async def get_provider(self, ctx: TenantContext, provider_id: str) -> Provider:
        tenant = self._tenant("get_provider", ctx)
        return _copy(self._row(tenant, provider_id).provider)

    async def get_provider_route(self, ctx: TenantContext, provider_id: str) -> ProviderRoute:
        tenant = self._tenant("get_provider_route", ctx)
        provider = self._row(tenant, provider_id).provider
        if provider.kind == "bedrock":
            base_url = f"https://bedrock-runtime.{provider.region}.amazonaws.com"
        else:
            base_url = provider.base_url or _DEFAULT_BASE_URL[provider.kind]
        return ProviderRoute(
            provider_id=provider.id,
            base_url=base_url,
            protocol=provider.protocol,
            injection=_injection(provider.kind, provider.region),
            kind=provider.kind,
        )

    async def get_provider_secret_handle(self, ctx: TenantContext, provider_id: str) -> str | None:
        tenant = self._tenant("get_provider_secret_handle", ctx)
        return self._row(tenant, provider_id).secret_handle

    async def get_prices(
        self, ctx: TenantContext, provider_id: str, model_name: str
    ) -> ModelPrice | None:
        tenant = self._tenant("get_prices", ctx)
        self._row(tenant, provider_id)
        return self._price(tenant, provider_id, model_name)

    def _price(self, tenant: _Tenant, provider_id: str, model_name: str) -> ModelPrice | None:
        info = self._find_model(tenant, provider_id, model_name)
        if info is None:
            return None
        price = ModelPrice(
            price_per_input_token=info.price_per_input_token,
            price_per_output_token=info.price_per_output_token,
            price_per_cached_token=info.price_per_cached_token,
        )
        known = (
            price.price_per_input_token,
            price.price_per_output_token,
            price.price_per_cached_token,
        )
        return None if all(p is None for p in known) else price

    async def record_usage(self, ctx: TenantContext, record: UsageRecordIn) -> UsageRecord:
        tenant = self._tenant("record_usage", ctx)
        self._row(tenant, record.provider_id)
        existing = tenant.by_call.get(record.call_id)
        if existing is not None:
            return tenant.usage[existing]
        model = record.answered_model or record.requested_model
        price = self._price(tenant, record.provider_id, model)
        stored = UsageRecord(
            id=new_id("use"),
            source="broker",
            estimated_cost=_cost(record, price),
            at=self.now(),
            **record.model_dump(),
        )
        tenant.usage[stored.id] = stored
        tenant.by_call[record.call_id] = stored.id
        self._check_spend_limits(ctx, tenant, stored)
        return stored

    def _check_spend_limits(self, ctx: TenantContext, tenant: _Tenant, new: UsageRecord) -> None:
        """Emit ``provider.spend_limit.passed`` once per limit per UTC period, from the record that
        first makes the tenant's estimated spend in that period reach the limit. No alert here."""
        for limit in tenant.spend_limits.limits:
            key = _period_key(limit.period, new.at)
            if (limit.period, key) in tenant.limits_passed:
                continue
            total = sum(
                (
                    r.estimated_cost
                    for r in tenant.usage.values()
                    if r.estimated_cost is not None and _period_key(limit.period, r.at) == key
                ),
                Decimal(0),
            )
            if total >= limit.amount:
                tenant.limits_passed.add((limit.period, key))
                self._emit(
                    ctx,
                    "provider.spend_limit.passed",
                    {
                        "limit": str(limit.amount),
                        "period": limit.period,
                        "total": str(total),
                        "currency": limit.currency,
                    },
                )

    async def get_run_spend(self, ctx: TenantContext, run_id: str) -> RunSpend:
        tenant = self._tenant("get_run_spend", ctx)
        records = [r for r in tenant.usage.values() if r.run_id == run_id]
        if not records:
            raise ApiError("usage.run_not_found", status=404)
        costs = [r.estimated_cost for r in records]
        return RunSpend(
            run_id=run_id,
            calls=len(records),
            total_cost=sum((c for c in costs if c is not None), Decimal(0)),
            unpriced_calls=sum(1 for c in costs if c is None),
        )

    async def query_usage(
        self, ctx: TenantContext, query: UsageQuery, params: PageParams
    ) -> Page[UsageAggregate]:
        tenant = self._tenant("query_usage", ctx)
        groups: dict[tuple[str | None, ...], list[UsageRecord]] = {}
        for r in tenant.usage.values():
            if (query.since is not None and r.at < query.since) or (
                query.until is not None and r.at >= query.until
            ):
                continue
            values = {
                "provider": r.provider_id,
                "model": r.answered_model or r.requested_model,
                "run": r.run_id,
                "version": r.version_ref,
                "day": r.at.astimezone(UTC).date().isoformat(),
            }
            groups.setdefault(tuple(values[k] for k in query.group_by), []).append(r)
        aggregates = [
            _aggregate(dict(zip(query.group_by, key, strict=True)), records)
            for key, records in sorted(groups.items(), key=lambda kv: [v or "" for v in kv[0]])
        ]
        return _page(aggregates, ctx, params)

    async def provider_error_rates(self) -> dict[str, float]:
        self._enter("provider_error_rates", None)
        since = self.now() - timedelta(hours=1)
        counts: dict[str, list[int]] = {}
        for tenant in self._tenants.values():
            kinds = {pid: row.provider.kind for pid, row in tenant.providers.items()}
            for r in tenant.usage.values():
                kind = kinds.get(r.provider_id)
                if kind is None or r.at < since:
                    continue
                pair = counts.setdefault(kind, [0, 0])
                pair[0] += r.status == "error"
                pair[1] += 1
        return {kind: errors / total for kind, (errors, total) in sorted(counts.items())}

    # --- public API (section 3) --------------------------------------------------------------

    async def public_list_models(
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
        """``listModels``: ``list_models`` behind its route's ``provider.read``."""
        self._enter("public_list_models", ctx)
        await self._authorize(ctx, "provider.read")
        return await self.list_models(
            ctx,
            capability,
            params,
            provider_id=provider_id,
            model_name=model_name,
            q=q,
            cheaper_than=cheaper_than,
            order=order,
        )

    async def public_get_provider(self, ctx: TenantContext, provider_id: str) -> Provider:
        """``getProvider``: ``get_provider`` behind its route's ``provider.read``."""
        self._enter("public_get_provider", ctx)
        await self._authorize(ctx, "provider.read")
        return await self.get_provider(ctx, provider_id)

    async def list_providers(self, ctx: TenantContext, params: PageParams) -> Page[Provider]:
        tenant = self._tenant("list_providers", ctx)
        await self._authorize(ctx, "provider.read")
        return _page([row.provider for row in tenant.providers.values()], ctx, params)

    async def create_provider(self, ctx: TenantContext, body: ProviderCreate) -> ProviderWithTest:
        tenant = self._tenant("create_provider", ctx)
        await self._authorize(ctx, "provider.manage")
        if body.kind not in PROTOCOL_BY_KIND:
            raise ApiError("provider.kind_unsupported", status=400)
        kind: ProviderKind = body.kind
        if kind in ("ollama", "openai_compatible") and not body.base_url:
            raise ApiError("provider.base_url_required", status=400)
        if kind == "bedrock" and not body.region:
            raise ApiError("provider.base_url_required", status=400)
        if body.key is None and kind != "ollama":
            raise ApiError("provider.key_required", status=400)
        value = None if body.key is None else self._key_value(kind, body.key)
        self._require_reachable(body.base_url)
        if self._scripted_error(ctx, None, body.name) == "provider.unreachable":
            # Tested before anything is stored: a refusal and a real failure answer alike, and
            # only a rejected key (401/403) makes a `failing` provider.
            raise ApiError("provider.unreachable", status=502)
        now = self.now()
        provider_id = new_id("prv")
        handle = None if value is None else await self._store_key(ctx, provider_id, value)
        provider = Provider(
            id=provider_id,
            kind=kind,
            protocol=PROTOCOL_BY_KIND[kind],
            name=body.name,
            base_url=body.base_url,
            region=body.region if kind == "bedrock" else None,  # its own column, bedrock only
            has_key=handle is not None,
            status="untested",
            last_tested_at=None,
            last_test_error=None,
            created_by=ctx.actor.id,
            created_at=now,
            updated_at=now,
        )
        row = _ProviderRow(provider, handle)
        tenant.providers[provider.id] = row
        test = await self._key_test(ctx, tenant, row)
        self._audit(ctx, "provider.create", provider.id, None, row.provider)
        self._emit(
            ctx,
            "provider.provider.created",
            {
                "provider_id": provider.id,
                "kind": kind,
                "name": provider.name,
                "status": row.provider.status,
            },
        )
        return ProviderWithTest(
            **row.provider.model_dump(),
            test=test,
            models=[_copy(m) for m in tenant.models.get(provider.id, [])],
        )

    async def update_provider(
        self, ctx: TenantContext, provider_id: str, body: ProviderUpdate
    ) -> Provider:
        tenant = self._tenant("update_provider", ctx)
        await self._authorize(ctx, "provider.manage")
        row = self._row(tenant, provider_id)
        before = row.provider
        changes = body.model_dump(exclude_unset=True)
        if before.kind != "bedrock":
            changes.pop("region", None)
        if before.kind in ("ollama", "openai_compatible") and "base_url" in changes:
            if not changes["base_url"]:
                raise ApiError("provider.base_url_required", status=400)
        if before.kind == "bedrock" and "region" in changes and not changes["region"]:
            raise ApiError("provider.base_url_required", status=400)
        if changes.get("base_url"):
            # The new address is tested first; a refusal, an unreachable target or a rejected key
            # changes nothing.
            self._require_reachable(changes["base_url"])
            error = self._scripted_error(ctx, provider_id, before.name)
            if error is not None:
                raise ApiError(error, status=STATUS[error])
        changed = sorted(k for k, v in changes.items() if getattr(before, k) != v)
        row.provider = before.model_copy(update={**changes, "updated_at": self.now()})
        self._audit(ctx, "provider.update", provider_id, before, row.provider)
        self._emit(
            ctx, "provider.provider.updated", {"provider_id": provider_id, "changed": changed}
        )
        return row.provider

    async def replace_provider_key(
        self, ctx: TenantContext, provider_id: str, key: SecretStr | AwsAccessKey
    ) -> ProviderWithTest:
        tenant = self._tenant("replace_provider_key", ctx)
        await self._authorize(ctx, "provider.manage")
        row = self._row(tenant, provider_id)
        before = row.provider
        value = self._key_value(before.kind, key)
        # The new value is tested first and stored only when the address is reachable.
        self._require_reachable(before.base_url)
        error = self._scripted_error(ctx, provider_id, before.name)
        if error is not None:
            # A rejected key answers `provider.key_rejected` (400), an unreachable target
            # `provider.unreachable` (502); the row and the stored key stay as they were.
            raise ApiError(error, status=STATUS[error])
        if row.secret_handle is None:
            row.secret_handle = await self._store_key(ctx, provider_id, value)
            row.provider = before.model_copy(update={"has_key": True})
        else:
            await self._secret_use.replace_provider_key_secret(ctx, row.secret_handle, value)
        test = await self._key_test(ctx, tenant, row)
        self._audit(ctx, "provider.replace_key", provider_id, before, row.provider)
        self._emit(ctx, "provider.key.replaced", {"provider_id": provider_id})
        return ProviderWithTest(
            **row.provider.model_dump(),
            test=test,
            models=[_copy(m) for m in tenant.models.get(provider_id, [])],
        )

    async def test_provider(self, ctx: TenantContext, provider_id: str) -> KeyTestResult:
        tenant = self._tenant("test_provider", ctx)
        await self._authorize(ctx, "provider.manage")
        row = self._row(tenant, provider_id)
        before = row.provider
        self._require_reachable(before.base_url)  # before the key is read
        result = await self._key_test(ctx, tenant, row)
        self._audit(ctx, "provider.test", provider_id, before, row.provider)
        return result

    async def delete_provider(self, ctx: TenantContext, provider_id: str) -> None:
        tenant = self._tenant("delete_provider", ctx)
        await self._authorize(ctx, "provider.manage")
        row = self._row(tenant, provider_id)
        defaults = tenant.defaults
        named = [
            defaults.assistant_model,
            defaults.new_agent_model,
            defaults.embedding_model,
            *defaults.fallback_order,
        ]
        if any(ref is not None and ref.provider_id == provider_id for ref in named):
            raise ApiError("provider.in_use", status=409)
        # Phase 3: a published agent version pinning one of its models (M06).
        if (
            self._agents is not None
            and await self._agents.count_versions_using_provider(ctx, provider_id) > 0
        ):
            raise ApiError("provider.in_use", status=409)
        if row.secret_handle is not None:
            await self._secret_use.delete_provider_key_secret(ctx, row.secret_handle)
        del tenant.providers[provider_id]
        tenant.models.pop(provider_id, None)
        self._audit(ctx, "provider.delete", provider_id, row.provider, None)
        self._emit(ctx, "provider.provider.deleted", {"provider_id": provider_id})

    async def list_provider_models(
        self, ctx: TenantContext, provider_id: str, params: PageParams
    ) -> Page[ModelInfo]:
        tenant = self._tenant("list_provider_models", ctx)
        await self._authorize(ctx, "provider.read")
        self._row(tenant, provider_id)
        return _page(tenant.models.get(provider_id, []), ctx, params)

    async def refresh_provider_models(
        self, ctx: TenantContext, provider_id: str
    ) -> Page[ModelInfo]:
        tenant = self._tenant("refresh_provider_models", ctx)
        await self._authorize(ctx, "provider.manage")
        row = self._row(tenant, provider_id)
        before = row.provider
        self._require_reachable(before.base_url)  # before the key is read
        result = await self._key_test(ctx, tenant, row)
        self._audit(ctx, "provider.refresh_models", provider_id, before, row.provider)
        if result.error_code is not None:
            raise ApiError(result.error_code, status=STATUS[result.error_code])
        return _page(tenant.models.get(provider_id, []), ctx, PageParams())

    async def get_model_defaults(self, ctx: TenantContext) -> ModelDefaults:
        tenant = self._tenant("get_defaults", ctx)
        await self._authorize(ctx, "provider.read")
        return _copy(tenant.defaults)

    async def set_model_defaults(
        self, ctx: TenantContext, body: ModelDefaultsUpdate
    ) -> ModelDefaults:
        tenant = self._tenant("set_model_defaults", ctx)
        await self._authorize(ctx, "provider.manage")
        refs: Iterable[ModelRef | None] = (
            body.assistant_model,
            body.new_agent_model,
            body.embedding_model,
            *body.fallback_order,
        )
        for ref in refs:
            if (
                ref is not None
                and self._find_model(tenant, ref.provider_id, ref.model_name) is None
            ):
                raise ApiError("model.not_found", status=404)
        embedding = body.embedding_model
        if embedding is not None:
            model = self._find_model(tenant, embedding.provider_id, embedding.model_name)
            if model is None or not model.capabilities.embeddings:
                raise ApiError(
                    "model.capability_missing",
                    status=400,
                    details={"field": "embedding_model", "capability": "embeddings"},
                )
        before = tenant.defaults
        values = body.model_dump()
        if "embedding_model" not in body.model_fields_set:
            values["embedding_model"] = before.embedding_model  # left out: kept, not cleared
        tenant.defaults = ModelDefaults(**values)
        self._audit(ctx, "provider.set_defaults", "model_defaults", before, tenant.defaults)
        self._emit(ctx, "provider.defaults.changed", _snapshot(tenant.defaults))
        return _copy(tenant.defaults)

    async def get_spend_limits(self, ctx: TenantContext) -> SpendLimits:
        tenant = self._tenant("get_spend_limits", ctx)
        await self._authorize(ctx, "provider.read")
        return _copy(tenant.spend_limits)

    async def set_spend_limits(self, ctx: TenantContext, body: SpendLimits) -> SpendLimits:
        tenant = self._tenant("set_spend_limits", ctx)
        await self._authorize(ctx, "provider.manage")
        periods = [limit.period for limit in body.limits]
        if len(set(periods)) != len(periods):
            raise ApiError("request.validation", status=400, details={"field": "limits"})
        before = tenant.spend_limits
        tenant.spend_limits = _copy(body)
        self._audit(ctx, "provider.set_spend_limits", "spend_limits", before, body)
        return _copy(tenant.spend_limits)


def _period_key(period: str, at: datetime) -> str:
    """The UTC calendar day (``2026-10-31``) or month (``2026-10``) that ``at`` falls in."""
    day = at.astimezone(UTC).date().isoformat()
    return day if period == "day" else day[:7]


def _cost(record: UsageRecordIn, price: ModelPrice | None) -> Decimal | None:
    """The estimated cost from the price table, or ``None`` when a count or a price it needs is
    unknown: nothing is estimated (ADR 0001 rule 7)."""
    if price is None:
        return None
    terms: list[tuple[int | None, Decimal | None]] = [
        (record.input_tokens, price.price_per_input_token),
        (record.output_tokens, price.price_per_output_token),
    ]
    if record.cached_tokens is not None:
        terms.append((record.cached_tokens, price.price_per_cached_token))
    total = Decimal(0)
    for count, unit in terms:
        if count is None or unit is None:
            return None
        total += count * unit
    return total


def _aggregate(key: dict[str, str | None], records: list[UsageRecord]) -> UsageAggregate:
    costs = [r.estimated_cost for r in records]
    return UsageAggregate(
        key=key,
        calls=len(records),
        input_tokens=sum(r.input_tokens or 0 for r in records),
        output_tokens=sum(r.output_tokens or 0 for r in records),
        cached_tokens=sum(r.cached_tokens or 0 for r in records),
        estimated_cost=sum((c for c in costs if c is not None), Decimal(0)),
        unpriced_calls=sum(1 for c in costs if c is None),
    )


class FakeProvidersInternal:
    """``ProvidersInternalV1.get_prices`` over a ``FakeProviders`` (oaf-kernel#187).

    The context is the one bound to the call (``bind_credential``, or the internal listener's
    resolver), never an argument, exactly as a handler mounted with ``mount_internal`` sees it. A
    kind other than ``run`` is refused here as well as by the listener. Only the operation the
    broker's spend limit needs is served; a test mounting the whole declaration supplies the rest.
    """

    def __init__(self, providers: FakeProviders) -> None:
        self.providers = providers

    async def get_prices(self, request: GetPrices) -> PriceAnswer:
        ctx = current_tenant_context.get()
        if ctx is None:
            raise RuntimeError("FakeProvidersInternal is called with a bound credential")
        if ctx.credential != "run":
            raise ApiError("auth.credential_kind_not_accepted", status=403)
        price = await self.providers.get_prices(ctx, request.provider_id, request.model_name)
        return PriceAnswer(price=price)
