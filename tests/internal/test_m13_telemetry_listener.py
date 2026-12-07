# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""``telemetry_settings`` as M13's internal listener serves it (amended 2026-11-17, oaf-kernel#152).

``test_module_contracts.py`` checks what the declaration says; this file measures what the adapter
does with it. The operation declares no credential kind, so a call that forwards one is refused,
and it names three callers, so any other service is refused. Each refusal has a control on the same
path: a complete call is served.
"""

from collections.abc import AsyncIterator
from typing import Any

import httpx
import pytest
from fastapi import FastAPI
from helpers import KNOWN_HASH, TENANT_ID, TOKEN_HASH_BY_KIND, make_ctx
from sqlalchemy.ext.asyncio import AsyncConnection, AsyncEngine

from oaf_kernel.context import Actor, TenantContext
from oaf_kernel.contracts.m13_observability import (
    EmailDeliveryQuery,
    EmailDeliveryState,
    NotifyPendingActionRequest,
    ObservabilityInternalV1,
    RecordAudit,
    Recorded,
    RecordInstallationAudit,
    SendEmail,
    SendResult,
    SendUntenantedEmail,
    TelemetrySettingsQuery,
    TelemetrySettingsState,
)
from oaf_kernel.db import create_engine
from oaf_kernel.errors import install_error_handler
from oaf_kernel.fakes.m13_observability import FakeObservability
from oaf_kernel.internal import ForwardedCall, mount_internal
from oaf_kernel.telemetry import ALLOWED_ATTRIBUTES, TelemetrySettings

ORCH = "svc-token-orchestrator-0001"
RUNNER = "svc-token-runner-0001"
AUTH = "svc-token-auth-0001"
WORKER = "svc-token-worker-0001"

SETTINGS = "/internal/m13/v1/telemetry_settings"
ANSWER: dict[str, Any] = {
    "enabled": True,
    "endpoint": "http://collector:4317",
    "protocol": "grpc",
    "allowed_attributes": ["oaf.run_id"],
}


class StubObservability:
    """Enough of M13 to mount. Nothing here refuses: every refusal below is the adapter's."""

    def __init__(self) -> None:
        self.calls: list[str] = []

    async def record_audit(self, request: RecordAudit) -> Recorded:
        raise AssertionError("not under test")

    async def record_installation_audit(self, request: RecordInstallationAudit) -> Recorded:
        raise AssertionError("not under test")

    async def email_delivery_configured(self, request: EmailDeliveryQuery) -> EmailDeliveryState:
        raise AssertionError("not under test")

    async def send_email(self, request: SendEmail) -> SendResult:
        raise AssertionError("not under test")

    async def send_untenanted_email(self, request: SendUntenantedEmail) -> SendResult:
        raise AssertionError("not under test")

    async def telemetry_settings(self, request: TelemetrySettingsQuery) -> TelemetrySettingsState:
        self.calls.append("telemetry_settings")
        return TelemetrySettingsState.model_validate(ANSWER)

    async def notify_pending_action(self, request: NotifyPendingActionRequest) -> Recorded:
        raise AssertionError("not under test")


async def _resolve(conn: AsyncConnection, forwarded: ForwardedCall) -> TenantContext:
    return TenantContext(
        tenant_id=forwarded.tenant_id,
        actor=Actor(kind="user", id="usr_resolved"),
        credential=forwarded.kind,
        credential_hash=forwarded.credential_hash,
        source=forwarded.source,
        request_id="req_resolved",
    )


@pytest.fixture
async def pool(stub_db_url: str) -> AsyncIterator[AsyncEngine]:
    engine = create_engine(stub_db_url, pool_size=5, max_overflow=0)
    try:
        yield engine
    finally:
        await engine.dispose()


@pytest.fixture
def impl() -> StubObservability:
    return StubObservability()


@pytest.fixture
def listener(pool: AsyncEngine, impl: StubObservability, idempotency_schema: str) -> FastAPI:
    app = FastAPI()
    install_error_handler(app)
    mount_internal(
        app,
        "m13",
        1,
        impl,
        ObservabilityInternalV1,
        engine=pool,
        context_resolver=_resolve,
        idempotency_schema=idempotency_schema,
    )
    return app


@pytest.fixture
async def http(listener: FastAPI) -> AsyncIterator[httpx.AsyncClient]:
    transport = httpx.ASGITransport(app=listener)
    async with httpx.AsyncClient(transport=transport, base_url="http://m13") as client:
        yield client


def headers(token: str, behalf_kind: str | None = None) -> dict[str, str]:
    sent = {"Authorization": f"Service {token}"}
    if behalf_kind is not None:
        sent["OAF-On-Behalf-Of"] = f"{TOKEN_HASH_BY_KIND[behalf_kind]};{TENANT_ID}"
        sent["OAF-Source"] = "ui"
    return sent


def code_of(response: httpx.Response) -> str:
    return str(response.json()["error"]["code"])


async def test_a_declared_caller_reads_the_settings_with_no_credential(
    http: httpx.AsyncClient, impl: StubObservability
) -> None:
    """The control for both refusals: a start-up read with no credential and no idempotency key
    (not mutating) is served, and the answer is the wire model."""
    for token in (ORCH, RUNNER):
        served = await http.post(SETTINGS, json={}, headers=headers(token))
        assert served.status_code == 200, served.text
        assert served.json() == ANSWER
    assert impl.calls == ["telemetry_settings"] * 2


async def test_telemetry_settings_refuses_a_forwarded_credential(
    http: httpx.AsyncClient, impl: StubObservability
) -> None:
    """ADR 0020 point 2: an operation declared with no credential kind is refused if a credential
    is forwarded to it. A service reads this at start, before any request it could act for."""
    refused = await http.post(SETTINGS, json={}, headers=headers(RUNNER, "job"))
    assert refused.status_code == 403
    assert code_of(refused) == "auth.credential_kind_not_accepted"
    assert impl.calls == []

    served = await http.post(SETTINGS, json={}, headers=headers(RUNNER))
    assert served.status_code == 200, served.text
    assert impl.calls == ["telemetry_settings"]


@pytest.mark.parametrize("token", [AUTH, WORKER])
async def test_telemetry_settings_refuses_a_service_outside_its_callers(
    http: httpx.AsyncClient, impl: StubObservability, token: str
) -> None:
    """``auth`` reads the row in process, and ``worker`` is not named; both are refused here."""
    refused = await http.post(SETTINGS, json={}, headers=headers(token))
    assert refused.status_code == 403
    assert code_of(refused) == "auth.forbidden"
    assert impl.calls == []

    served = await http.post(SETTINGS, json={}, headers=headers(ORCH))
    assert served.status_code == 200, served.text
    assert impl.calls == ["telemetry_settings"]


async def test_the_real_fake_serves_telemetry_settings_on_the_listener(
    pool: AsyncEngine, idempotency_schema: str
) -> None:
    """``FakeObservability`` itself, mounted as M13, answers the operation over the listener.

    A dependent that mounts the kernel's fake as its M13 stand-in calls the handler with a
    ``TelemetrySettingsQuery``; a fake whose method took no argument raised ``TypeError`` there.
    The answer is the fake's own state: unset first, then what an operator stored.
    """
    fake = FakeObservability()
    app = FastAPI()
    install_error_handler(app)
    mount_internal(
        app,
        "m13",
        1,
        fake,
        ObservabilityInternalV1,
        engine=pool,
        context_resolver=_resolve,
        idempotency_schema=idempotency_schema,
    )
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://m13") as client:
        unset = await client.post(SETTINGS, json={}, headers=headers(RUNNER))
        assert unset.status_code == 200, unset.text
        assert unset.json() == {
            "enabled": False,
            "endpoint": None,
            "protocol": None,
            "allowed_attributes": sorted(ALLOWED_ATTRIBUTES),
        }

        operator = make_ctx(KNOWN_HASH)
        await fake.update_telemetry_settings(
            operator,
            {"enabled": True, "endpoint": "http://collector:4317", "protocol": "grpc"},
        )
        stored = await client.post(SETTINGS, json={}, headers=headers(ORCH))
        assert stored.status_code == 200, stored.text
        state = TelemetrySettingsState.model_validate(stored.json())
        assert state.export_settings() == TelemetrySettings(
            enabled=True, endpoint="http://collector:4317", protocol="grpc"
        )

    # The in-process call is unchanged: no argument, a dict.
    assert (await fake.telemetry_settings())["endpoint"] == "http://collector:4317"
