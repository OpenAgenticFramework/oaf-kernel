# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""Runs ``M10OAuthExchangeSuite`` (ruling R28; oaf-kernel#185), ``M10OAuthRefreshFetchSuite``
(the token refresh, ``proxy_fetch`` route kind ``oauth``; oaf-kernel#187) and
``M10ChatDeliveryFetchSuite`` (M13's chat delivery, route kind ``chat_delivery``; oaf-kernel#231)
against ``FakeOAuthExchange``.

The harness binds the calling service the way the internal listener does (``current_service``), so
the fake sees exactly what a handler mounted with ``mount_internal`` sees.
"""

import secrets
from collections.abc import Mapping
from typing import Any, Literal

import pytest
from pydantic import SecretStr

from oaf_kernel.context import Actor, CredentialKind, TenantContext
from oaf_kernel.contracts.m10_runner import (
    OAuthExchangeRequest,
    OutboundRequest,
    OutboundResponse,
    RunnerInternalV1,
)
from oaf_kernel.fakes.m10_runner import FakeOAuthExchange
from oaf_kernel.ids import new_id
from oaf_kernel.internal.identity import current_service
from oaf_kernel.testing.harness import REAL_ONLY, SUITES
from oaf_kernel.testing.m10_runner import (
    CHAT_DELIVERY_SECTION_7,
    OAUTH_EXCHANGE_SECTION_7,
    OAUTH_REFRESH_SECTION_7,
    ExchangeSeen,
    M10ChatDeliveryFetchSuite,
    M10OAuthExchangeSuite,
    M10OAuthRefreshFetchSuite,
)


class _AsService:
    """``oauth_exchange`` called with ``service`` bound, as the listener binds the caller."""

    def __init__(self, fake: FakeOAuthExchange, service: str) -> None:
        self._fake = fake
        self._service = service

    async def oauth_exchange(self, request: OAuthExchangeRequest) -> OutboundResponse:
        token = current_service.set(self._service)
        try:
            return await self._fake.oauth_exchange(request)
        finally:
            current_service.reset(token)

    async def proxy_fetch(self, request: OutboundRequest) -> OutboundResponse:
        token = current_service.set(self._service)
        try:
            return await self._fake.proxy_fetch(request)
        finally:
            current_service.reset(token)


class FakeOAuthExchangeHarness:
    kind: Literal["fake"] = "fake"

    def __init__(self) -> None:
        self.fake = FakeOAuthExchange()

    async def context(self, tenant: str, kind: CredentialKind, role: Any = None) -> TenantContext:
        actor = Actor(kind=kind, id=new_id(kind)) if kind in ("job", "run") else None
        return TenantContext(
            tenant_id=tenant,
            actor=actor or Actor(kind="user", id=new_id("usr")),
            credential=kind,
            credential_hash=SecretStr(secrets.token_hex(16)),
            source="ui",
            request_id=new_id("req"),
        )

    def internal(self, service: str) -> RunnerInternalV1:
        return _AsService(self.fake, service)  # type: ignore[return-value]

    async def serve(
        self,
        url: str,
        *,
        status: int = 200,
        body: bytes = b"",
        headers: Mapping[str, str] | None = None,
        private: bool = False,
    ) -> None:
        self.fake.serve(url, status=status, body=body, headers=headers, private=private)

    async def allow(self, host: str, *, tenant: str | None, route_kind: str) -> None:
        self.fake.allow(host, tenant=tenant, route_kind=route_kind)

    async def fail_audit(self) -> None:
        self.fake.fail_audit()

    async def sent(self) -> list[ExchangeSeen]:
        return [
            ExchangeSeen(
                url=s.url, method=s.method, headers=s.headers, injected=s.injected, body=s.body
            )
            for s in self.fake.sent
        ]

    async def audited(self) -> list[str]:
        return list(self.fake.audited)


@pytest.fixture
def harness() -> FakeOAuthExchangeHarness:
    return FakeOAuthExchangeHarness()


class TestM10OAuthExchangeFake(M10OAuthExchangeSuite):
    """The suite against the fake: it has no ``REAL_ONLY`` names, so every one must pass."""


class TestM10OAuthRefreshFetchFake(M10OAuthRefreshFetchSuite):
    """The refresh suite against the same fake: no ``REAL_ONLY`` names either."""


class TestM10ChatDeliveryFetchFake(M10ChatDeliveryFetchSuite):
    """The chat delivery suite against the same fake: no ``REAL_ONLY`` names either."""


def test_chat_delivery_suite_is_registered_and_is_section_7() -> None:
    assert SUITES["M10ChatDeliveryFetchSuite"] is M10ChatDeliveryFetchSuite
    assert "M10ChatDeliveryFetchSuite" not in REAL_ONLY
    written = {n for n in dir(M10ChatDeliveryFetchSuite) if n.startswith("test_")}
    assert written == set(CHAT_DELIVERY_SECTION_7)


def test_oauth_refresh_suite_is_registered_and_is_section_7() -> None:
    assert SUITES["M10OAuthRefreshFetchSuite"] is M10OAuthRefreshFetchSuite
    assert "M10OAuthRefreshFetchSuite" not in REAL_ONLY
    written = {n for n in dir(M10OAuthRefreshFetchSuite) if n.startswith("test_")}
    assert written == set(OAUTH_REFRESH_SECTION_7)


async def test_the_refresh_fake_refuses_a_call_with_no_bound_credential() -> None:
    """Unbound is a programming error, not an anonymous caller: it never answers."""
    import base64

    request = OutboundRequest(
        method="POST",
        url="https://oauth.example.test/token",
        route_kind="oauth",
        body=base64.b64encode(b"grant_type=refresh_token"),
    )
    token = current_service.set("api")
    try:
        with pytest.raises(RuntimeError):
            await FakeOAuthExchange().proxy_fetch(request)
    finally:
        current_service.reset(token)


def test_oauth_exchange_suite_is_registered_and_is_section_7() -> None:
    assert SUITES["M10OAuthExchangeSuite"] is M10OAuthExchangeSuite
    assert "M10OAuthExchangeSuite" not in REAL_ONLY
    written = {n for n in dir(M10OAuthExchangeSuite) if n.startswith("test_")}
    assert written == set(OAUTH_EXCHANGE_SECTION_7)


def test_oauth_exchange_request_repr_hides_the_body() -> None:
    import base64

    from oaf_kernel.contracts.m10_runner import OAuthExchangeRequest

    secret = b"code=planted-auth-code&code_verifier=planted-verifier"
    request = OAuthExchangeRequest(
        flow_id="oaf_" + "0" * 32,
        token_url="https://oauth2.example.com/token",
        body=base64.b64encode(secret),
    )
    assert request.body == secret
    assert b"planted" not in repr(request).encode()
    assert "planted" not in str(request)
