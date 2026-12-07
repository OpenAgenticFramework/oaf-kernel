# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""Runs ``M12GatewaySuite`` against ``FakeGateway`` through a driver over the fake."""

from collections.abc import AsyncIterator, Mapping, Sequence
from datetime import date, datetime, timedelta
from typing import Any, Literal

import httpx
import pytest
from fastapi import APIRouter

from oaf_kernel.contracts.m12_gateway import CORS_ALLOWED_HEADERS, ApiVersionInfo
from oaf_kernel.fakes.m12_gateway import FakeGateway
from oaf_kernel.ids import new_id
from oaf_kernel.openapi_rules import TENANT_NAMING_OPERATIONS, check_openapi
from oaf_kernel.testing.m12_gateway import (
    Bearer,
    GateResult,
    M12GatewaySuite,
    Reply,
    planted_router,
)


class FakeM12Harness:
    kind: Literal["fake"] = "fake"

    def __init__(self) -> None:
        self.fake = FakeGateway()
        self._tenants: dict[str, str] = {}
        self._client = httpx.AsyncClient(
            transport=httpx.ASGITransport(app=self.fake.app, raise_app_exceptions=False),
            base_url="http://gateway.test",
        )

    # --- ContractHarness ------------------------------------------------------------------

    async def context(self, tenant: str, kind: Any, role: Any = None) -> Any:
        return (await self.credential(tenant, kind)).ctx

    async def advance(self, delta: timedelta) -> None:
        self.fake.advance(delta)

    # --- seeding and control --------------------------------------------------------------

    def tenant(self, label: str) -> str:
        return self._tenants.setdefault(label, new_id("ten"))

    def now(self) -> datetime:
        return self.fake.clock.now()

    async def credential(
        self,
        tenant: str,
        kind: Literal["session", "api_key"],
        *,
        lifetime: timedelta = timedelta(minutes=15),
    ) -> Bearer:
        value, ctx = self.fake.issue(self.tenant(tenant), kind, lifetime=lifetime)
        return Bearer(value, ctx)

    async def revoke(self, bearer: Bearer) -> None:
        self.fake.revoke(bearer.ctx)

    async def record_ui_origins(self, origins: Sequence[str]) -> None:
        self.fake.set_ui_origins(origins)

    async def set_rate_limits(self, *, per_api_key: int, per_tenant: int) -> None:
        self.fake.rate_limiter.set_limits(per_api_key=per_api_key, per_tenant=per_tenant)

    async def set_versions(self, versions: Sequence[ApiVersionInfo]) -> None:
        self.fake.set_versions(versions)

    # --- the gateway ----------------------------------------------------------------------

    async def mount(self, module: str, router: APIRouter, version: str = "v1") -> None:
        self.fake.mount(module, router, version)

    async def request(
        self,
        method: str,
        path: str,
        *,
        bearer: Bearer | None = None,
        headers: Mapping[str, str] | None = None,
        json_body: Any = None,
    ) -> Reply:
        sent = dict(headers or {})
        if bearer is not None:
            sent["Authorization"] = f"Bearer {bearer.value.get_secret_value()}"
        response = await self._client.request(method, path, headers=sent, json=json_body)
        try:
            body: Any = response.json()
        except ValueError:
            body = response.text
        return Reply(
            response.status_code, {k.lower(): v for k, v in response.headers.items()}, body
        )

    def response_headers(self, version: str) -> dict[str, str]:
        return self.fake.versions.response_headers(version)

    async def stream(self, bearer: Bearer, source: AsyncIterator[bytes]) -> AsyncIterator[bytes]:
        return await self.fake.stream_guard.guard(bearer.ctx, source)

    async def openapi_problems(self) -> list[str]:
        return check_openapi(self.fake.app.openapi(), TENANT_NAMING_OPERATIONS)

    # --- real only: never reached against the fake ------------------------------------------

    async def checked_in_openapi(self, version: str) -> dict[str, Any]:
        raise NotImplementedError("the fake has no checked-in document")

    async def generated_openapi(self, version: str) -> dict[str, Any]:
        raise NotImplementedError("the fake has no checked-in document")

    async def oasdiff_gate(
        self, released: Sequence[str], base: dict[str, Any] | None, head: dict[str, Any]
    ) -> GateResult:
        raise NotImplementedError("the fake runs no CI gate")

    async def version_drop_gate(
        self, versions: Sequence[ApiVersionInfo], drop: str, today: date
    ) -> GateResult:
        raise NotImplementedError("the fake runs no CI gate")

    async def replica_request(
        self, replica: int, method: str, path: str, *, bearer: Bearer | None = None
    ) -> Reply:
        raise NotImplementedError("the fake has no database to share")

    def guarded_operations(self) -> frozenset[str]:
        raise NotImplementedError("read in the real gateway's code")

    async def aclose(self) -> None:
        await self._client.aclose()


@pytest.fixture
async def harness() -> AsyncIterator[FakeM12Harness]:
    driver = FakeM12Harness()
    yield driver
    await driver.aclose()


class TestM12Fake(M12GatewaySuite):
    pass


# --- the fake's own guards ---------------------------------------------------------------------


async def test_fake_rate_limiter_answers_rate_limited_when_told(harness: FakeM12Harness) -> None:
    await harness.mount("planted", planted_router())
    key = await harness.credential("A", "api_key")
    assert (await harness.request("GET", "/v1/planted/whoami", bearer=key)).status == 200
    harness.fake.fail_next("api.rate_limited", 2)
    for _ in range(2):
        reply = await harness.request("GET", "/v1/planted/whoami", bearer=key)
        assert reply.code() == "api.rate_limited" and reply.headers["retry-after"]
    assert (await harness.request("GET", "/v1/planted/whoami", bearer=key)).status == 200


@pytest.mark.parametrize(
    ("code", "status"),
    [
        ("api.database_unreachable", 503),
        ("auth.origin_refused", 403),
        ("auth.auth_header_required", 403),
    ],
)
async def test_fake_raises_each_code_it_can_be_told_to(
    harness: FakeM12Harness, code: Any, status: int
) -> None:
    await harness.mount("planted", planted_router())
    key = await harness.credential("A", "api_key")
    harness.fake.fail_next(code)
    reply = await harness.request("GET", "/v1/planted/whoami", bearer=key)
    assert (reply.status, reply.code()) == (status, code)
    assert (await harness.request("GET", "/v1/planted/whoami", bearer=key)).status == 200


async def test_fake_health_answers_database_unreachable_when_told(
    harness: FakeM12Harness,
) -> None:
    harness.fake.fail_next("api.database_unreachable")
    reply = await harness.request("GET", "/v1/health")
    assert (reply.status, reply.code()) == (503, "api.database_unreachable")
    assert (await harness.request("GET", "/v1/health")).status == 200


async def test_fake_cors_reads_the_setup_origins_by_default(harness: FakeM12Harness) -> None:
    await harness.mount("planted", planted_router())
    reply = await harness.request(
        "GET", "/v1/planted/count?n=1", headers={"Origin": "http://localhost:5173"}
    )
    assert reply.headers.get("access-control-allow-origin") == "http://localhost:5173"


async def test_fake_rate_decision_reports_the_tighter_scope(harness: FakeM12Harness) -> None:
    limiter = harness.fake.rate_limiter
    limiter.set_limits(per_api_key=3, per_tenant=10)
    key = await harness.credential("A", "api_key")
    session = await harness.credential("A", "session")
    first = await limiter.check(key.ctx)
    assert (first.scope, first.limit, first.remaining) == ("api_key", 3, 2)
    for _ in range(6):
        await limiter.check(session.ctx)
    # after the next key call: tenant 8 of 10 (2 left), key 2 of 3 (1 left): the key is tighter
    second = await limiter.check(key.ctx)
    assert (second.scope, second.remaining) == ("api_key", 1)
    for _ in range(1):
        await limiter.check(session.ctx)
    session_decision = await limiter.check(session.ctx)
    assert (session_decision.scope, session_decision.limit, session_decision.remaining) == (
        "tenant",
        10,
        0,
    )
    assert first.window_start == harness.now().replace(second=0, microsecond=0)


async def test_fake_credential_rows_never_show_their_hash_in_repr(
    harness: FakeM12Harness,
) -> None:
    key = await harness.credential("A", "api_key")
    stored = harness.fake._credentials[key.ctx.credential_hash.get_secret_value()]
    text = repr(stored) + repr(harness.fake._credentials.values())
    assert key.ctx.credential_hash.get_secret_value() not in text
    assert key.value.get_secret_value() not in text
    assert key.ctx.actor.id in text  # the rest still shows


def test_fake_enforces_m01s_own_guarded_list_not_a_copy() -> None:
    """The fake's side of the REAL_ONLY ``test_guarded_endpoint_list_read_from_m01``."""
    from oaf_kernel.contracts.m01_identity import COOKIE_GUARDED_OPERATIONS

    assert FakeGateway().guarded_operations is COOKIE_GUARDED_OPERATIONS


def test_cors_allowed_headers_are_the_contracts() -> None:
    # M12 section 2a point 4 (ADR 0009 point 5, ruling S0-9, amended 2026-11-26 by oaf-api#605):
    # the request headers of the public API a browser on the UI's origin sends. ``If-None-Match``
    # is the conditional ``getAgent`` / ``getWorkflow`` read; without it the preflight is refused.
    assert set(CORS_ALLOWED_HEADERS) == {
        "Authorization",
        "Content-Type",
        "Idempotency-Key",
        "If-Match",
        "If-None-Match",
        "Last-Event-ID",
        "X-OAF-Auth",
        "traceparent",
    }
