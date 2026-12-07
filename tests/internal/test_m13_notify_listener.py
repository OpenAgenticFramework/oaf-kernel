# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""``notify_pending_action`` as M13's internal listener serves it (oaf-kernel#231).

``test_module_contracts.py`` checks what the declaration says; this file measures what the adapter
does with it. The operation names one caller, ``orchestrator``, and one credential kind, ``run``,
so every other service and every other kind is refused before M13 runs. Each refusal has a control
on the same path: a complete call is served. The last test mounts ``FakeObservability`` itself and
measures the owner check, which is M13's (through M1's mint), not the adapter's.
"""

from collections.abc import AsyncIterator
from datetime import timedelta
from typing import Any

import httpx
import pytest
from fastapi import FastAPI
from helpers import TENANT_ID, TOKEN_HASH_BY_KIND
from pydantic import SecretStr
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
from oaf_kernel.fakes.m01_identity import FakeIdentity
from oaf_kernel.fakes.m13_observability import FakeObservability
from oaf_kernel.ids import new_id
from oaf_kernel.internal import ForwardedCall, mount_internal

ORCH = "svc-token-orchestrator-0001"
RUNNER = "svc-token-runner-0001"
AUTH = "svc-token-auth-0001"
WORKER = "svc-token-worker-0001"

NOTIFY = "/internal/m13/v1/notify_pending_action"
BODY: dict[str, Any] = {
    "pending_action_id": "pact_planted",
    "recipients": ["usr_ana", "usr_bo"],
    "summary_key": "pending_action.notify.tool_approval",
    "summary_params": {"subject": "deploy"},
}
OTHER_KINDS = ("session", "api_key", "delegation", "job", "approval_link", "file_link")


class StubObservability:
    """Enough of M13 to mount. Nothing here refuses: every refusal below is the adapter's."""

    def __init__(self) -> None:
        self.calls: list[NotifyPendingActionRequest] = []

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
        raise AssertionError("not under test")

    async def notify_pending_action(self, request: NotifyPendingActionRequest) -> Recorded:
        self.calls.append(request)
        return Recorded()


async def _resolve(conn: AsyncConnection, forwarded: ForwardedCall) -> TenantContext:
    return TenantContext(
        tenant_id=forwarded.tenant_id,
        actor=Actor(kind="run", id="run_resolved"),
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


def _mount(impl: object, pool: AsyncEngine, schema: str, resolver: Any = _resolve) -> FastAPI:
    app = FastAPI()
    install_error_handler(app)
    mount_internal(
        app,
        "m13",
        1,
        impl,
        ObservabilityInternalV1,
        engine=pool,
        context_resolver=resolver,
        idempotency_schema=schema,
    )
    return app


@pytest.fixture
async def http(
    pool: AsyncEngine, impl: StubObservability, idempotency_schema: str
) -> AsyncIterator[httpx.AsyncClient]:
    transport = httpx.ASGITransport(app=_mount(impl, pool, idempotency_schema))
    async with httpx.AsyncClient(transport=transport, base_url="http://m13") as client:
        yield client


def headers(token: str, kind: str | None = "run") -> dict[str, str]:
    sent = {"Authorization": f"Service {token}", "Idempotency-Key": new_id("idk")}
    if kind is not None:
        sent["OAF-On-Behalf-Of"] = f"{TOKEN_HASH_BY_KIND[kind]};{TENANT_ID}"
        sent["OAF-Source"] = "system"
    return sent


def code_of(response: httpx.Response) -> str:
    return str(response.json()["error"]["code"])


async def test_the_orchestrator_notifies_under_a_run_credential(
    http: httpx.AsyncClient, impl: StubObservability
) -> None:
    """The control for every refusal below: the declared caller, the declared kind, a body that
    validates. The handler gets the wire model and answers the empty ``Recorded``."""
    served = await http.post(NOTIFY, json=BODY, headers=headers(ORCH))
    assert served.status_code == 200, served.text
    assert served.json() == {}
    [request] = impl.calls
    assert request == NotifyPendingActionRequest.model_validate(BODY)


@pytest.mark.parametrize("kind", OTHER_KINDS)
async def test_notify_pending_action_refuses_every_kind_but_run(
    http: httpx.AsyncClient, impl: StubObservability, kind: str
) -> None:
    """``session`` and ``api_key`` were removed (oaf-kernel#231): a person's credential would let a
    member send any action's links. No other kind was ever admitted."""
    refused = await http.post(NOTIFY, json=BODY, headers=headers(ORCH, kind))
    assert refused.status_code == 403, refused.text
    assert code_of(refused) == "auth.credential_kind_not_accepted"
    assert impl.calls == []
    served = await http.post(NOTIFY, json=BODY, headers=headers(ORCH))
    assert served.status_code == 200, served.text
    assert len(impl.calls) == 1


async def test_notify_pending_action_refuses_no_credential(
    http: httpx.AsyncClient, impl: StubObservability
) -> None:
    refused = await http.post(NOTIFY, json=BODY, headers=headers(ORCH, None))
    assert refused.status_code in (401, 403), refused.text
    assert impl.calls == []


@pytest.mark.parametrize("token", [RUNNER, AUTH, WORKER])
async def test_notify_pending_action_refuses_a_service_outside_its_callers(
    http: httpx.AsyncClient, impl: StubObservability, token: str
) -> None:
    refused = await http.post(NOTIFY, json=BODY, headers=headers(token))
    assert refused.status_code == 403, refused.text
    assert code_of(refused) == "auth.forbidden"
    assert impl.calls == []
    served = await http.post(NOTIFY, json=BODY, headers=headers(ORCH))
    assert served.status_code == 200, served.text


@pytest.mark.parametrize(
    "change",
    [
        {"recipients": []},
        {"recipients": ["usr_ana", "usr_ana"]},
        {"recipients": [""]},
        {"pending_action_id": ""},
        {"summary_key": ""},
        {"approval_link": "planted"},  # an extra field
    ],
)
async def test_notify_pending_action_request_is_validated_before_m13_runs(
    http: httpx.AsyncClient, impl: StubObservability, change: dict[str, Any]
) -> None:
    refused = await http.post(NOTIFY, json={**BODY, **change}, headers=headers(ORCH))
    assert refused.status_code in (400, 422), refused.text
    assert code_of(refused) == "request.validation"
    assert impl.calls == []


async def test_the_real_fake_checks_the_owner_on_the_listener(
    pool: AsyncEngine, idempotency_schema: str
) -> None:
    """``FakeObservability`` itself, mounted as M13, under the run credential the listener binds:
    while M9's binding names another run the call is ``auth.forbidden`` and nothing is sent; once
    it names this run the call is served and a link reaches each recipient."""
    identity = FakeIdentity()
    recipients = []
    for email in ("ana@example.test", "bo@example.test"):
        user = identity.add_user(email, "member")
        identity.add_member(user, TENANT_ID, "builder")
        recipients.append(user)
    _, issued = identity.issue("run", TENANT_ID, new_id("run"), timedelta(minutes=15))
    assert issued is not None
    # The listener forwards the planted run hash; key the fake's row by it, so the context the
    # resolver answers is the credential M1's mint reads.
    planted = TOKEN_HASH_BY_KIND["run"]
    row = identity._credentials.pop(issued.credential_hash.get_secret_value())
    row.hash = planted
    identity._credentials[planted] = row
    run = issued.model_copy(update={"credential_hash": SecretStr(planted), "source": "system"})

    async def resolve(conn: AsyncConnection, forwarded: ForwardedCall) -> TenantContext:
        return run

    action = new_id("pact")
    fake = FakeObservability(identity=identity)
    app = _mount(fake, pool, idempotency_schema, resolve)
    body = {**BODY, "pending_action_id": action, "recipients": recipients}
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://m13") as http:
        identity.bind_pending_action(TENANT_ID, action, run_id=new_id("run"))
        refused = await http.post(NOTIFY, json=body, headers=headers(ORCH))
        assert refused.status_code == 403, refused.text
        assert code_of(refused) == "auth.forbidden"
        assert fake.sent == [] and fake.email_messages == []

        identity.bind_pending_action(TENANT_ID, action, run_id=run.actor.id)
        served = await http.post(NOTIFY, json=body, headers=headers(ORCH))
        assert served.status_code == 200, served.text
    assert sorted(s.user_id for s in fake.sent) == sorted(recipients)
    for user in recipients:
        assert fake.link_for(action, user).get_secret_value()
