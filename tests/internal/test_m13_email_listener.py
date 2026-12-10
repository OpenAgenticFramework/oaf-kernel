# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""M13's three email operations as the internal listener serves them (ADR 0020 points 2 and 4).

``test_module_contracts.py`` checks what the declaration *says*; this file measures what the adapter
*does* with it, because two refusals are the whole reason the contract's 2026-11-02 amendment split
one email row into three operations:

- ``send_untenanted_email`` and ``email_delivery_configured`` declare **no** credential kind, so a
  call that forwards a credential is refused;
- ``send_email`` declares at least one, so a call that forwards none — or one the database gives no
  kind for — is refused.

Each is asserted on its own and by the code it is refused with, against a positive control on the
same path. One test covering "a mismatch is refused" cannot tell an enforced pair from a
half-enforced one, and a refusal test without a control passes just as well when every call on that
path is being refused for an unrelated reason: a missing idempotency key, a body the model rejects
or a caller outside the allow-list are all refused too, and all before the credential is looked at.
"""

from collections.abc import AsyncIterator

import httpx
import pytest
from fastapi import FastAPI
from helpers import TENANT_B_HASH, TENANT_B_ID, TENANT_ID, TOKEN_HASH_BY_KIND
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
from oaf_kernel.internal import ForwardedCall, mount_internal

# The declared callers, as service identities. ``oaf-api`` is not one: M13's platform side runs in
# the API process, so those calls never cross this listener.
AUTH = "svc-token-auth-0001"
ORCH = "svc-token-orchestrator-0001"
WORKER = "svc-token-worker-0001"

CONFIGURED = "/internal/m13/v1/email_delivery_configured"
SEND = "/internal/m13/v1/send_email"
SEND_UNTENANTED = "/internal/m13/v1/send_untenanted_email"

# Bodies that validate, so that nothing below is refused for its content. The templates are each
# from one subset only: ``invitation`` is tenanted, ``verify_email`` untenanted.
TENANTED_BODY = {
    "template": "invitation",
    "to": "ana@example.test",
    "language": "en",
    "params": {"link": "https://oaf.example.test/invite#tok-PLANT"},
}
UNTENANTED_BODY = {
    "template": "verify_email",
    "to": "bea@example.test",
    "language": "es",
    "params": {"link": "https://oaf.example.test/verify#tok-PLANT"},
}

# The credential kinds "any" covers, typed out from the platform's own vocabulary rather than read
# back from ``CredentialKind``: a list taken from the type under measurement agrees with whatever
# that type becomes. ``test_every_kind_has_a_planted_credential`` ties it to the fixtures.
EVERY_KIND = ("session", "api_key", "run", "delegation", "job", "approval_link", "file_link")


class StubObservability:
    """Enough of M13 to mount, and nothing more.

    No operation here refuses anything: every refusal measured in this file is the adapter's, so a
    handler that ran at all is a failed test. ``calls`` is what proves it did not.
    """

    def __init__(self) -> None:
        self.calls: list[str] = []

    async def record_audit(self, request: RecordAudit) -> Recorded:
        self.calls.append("record_audit")
        return Recorded()

    async def record_installation_audit(self, request: RecordInstallationAudit) -> Recorded:
        self.calls.append("record_installation_audit")
        return Recorded()

    async def email_delivery_configured(self, request: EmailDeliveryQuery) -> EmailDeliveryState:
        self.calls.append("email_delivery_configured")
        return EmailDeliveryState(configured=True)

    async def send_email(self, request: SendEmail) -> SendResult:
        self.calls.append("send_email")
        return SendResult(status="queued")

    async def send_untenanted_email(self, request: SendUntenantedEmail) -> SendResult:
        self.calls.append("send_untenanted_email")
        return SendResult(status="queued")

    async def telemetry_settings(self, request: TelemetrySettingsQuery) -> TelemetrySettingsState:
        self.calls.append("telemetry_settings")
        return TelemetrySettingsState(
            enabled=False, endpoint=None, protocol=None, allowed_attributes=[]
        )

    async def notify_pending_action(self, request: NotifyPendingActionRequest) -> Recorded:
        raise AssertionError("not under test")


async def _resolve(conn: AsyncConnection, forwarded: ForwardedCall) -> TenantContext:
    """Stands in for M1's resolver: the actor comes from M1, never from the adapter."""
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


def pair(kind: str, tenant: str = TENANT_ID) -> str:
    """One ``OAF-On-Behalf-Of`` pair: a credential hash and the tenant it belongs to."""
    return f"{TOKEN_HASH_BY_KIND[kind]};{tenant}"


def headers(token: str, behalf: str | None = None, key: str | None = None) -> dict[str, str]:
    """A complete call's headers. ``behalf`` forwards a credential; ``key`` is the idempotency key a
    mutating operation needs, which the adapter checks **before** it looks at the credential."""
    sent = {"Authorization": f"Service {token}"}
    if behalf is not None:
        sent["OAF-On-Behalf-Of"] = behalf
        sent["OAF-Source"] = "ui"
    if key is not None:
        sent["Idempotency-Key"] = key
    return sent


def code_of(response: httpx.Response) -> str:
    return str(response.json()["error"]["code"])


def test_every_kind_has_a_planted_credential() -> None:
    """``EVERY_KIND`` above is this file's own list, so it has to be tied to something.

    Without this, a kind added to the platform and to the fixtures but not to that tuple would
    leave ``test_send_email_admits_every_credential_kind`` quietly measuring six of seven, and a
    kind in the tuple with no planted credential would fail there as a ``KeyError`` rather than as
    the missing fixture it is.
    """
    assert set(EVERY_KIND) == set(TOKEN_HASH_BY_KIND)


async def test_the_listener_serves_all_three_email_operations(
    http: httpx.AsyncClient, impl: StubObservability
) -> None:
    """The control for every refusal below: on this mount, a complete call is served.

    If the three operations were not mounted, or this file's bodies and headers were wrong, every
    refusal test would still pass — on a 404, a 400 or a 422 — and would prove nothing about
    credentials.
    """
    configured = await http.post(CONFIGURED, json={}, headers=headers(AUTH))
    queued = await http.post(
        SEND, json=TENANTED_BODY, headers=headers(ORCH, pair("session"), "k-1")
    )
    untenanted = await http.post(
        SEND_UNTENANTED, json=UNTENANTED_BODY, headers=headers(AUTH, key="k-2")
    )

    assert configured.status_code == 200, configured.text
    assert configured.json() == {"configured": True}
    assert queued.status_code == 200, queued.text
    assert untenanted.status_code == 200, untenanted.text
    # The stub queues no row, so it has no id to give: the field is there, null (added 2026-12-09).
    assert queued.json() == untenanted.json() == {"status": "queued", "email_id": None}
    assert impl.calls == ["email_delivery_configured", "send_email", "send_untenanted_email"]


async def test_send_untenanted_email_refuses_a_forwarded_credential(
    http: httpx.AsyncClient, impl: StubObservability
) -> None:
    """ADR 0020 point 2: an operation declared with no credential kind is "refused if a credential
    is forwarded to it".

    This is the half of the split ``send_untenanted_email`` carries. Without it, the sender for
    paths that hold no credential would accept a session as readily as nothing, and the single
    operation the amendment broke apart would be back: one door answering for both.

    The refused call is complete in every other way — its declared caller's token, a body that
    validates, an idempotency key — so the credential is the only thing left to refuse it for. The
    control repeats it without one.
    """
    refused = await http.post(
        SEND_UNTENANTED, json=UNTENANTED_BODY, headers=headers(AUTH, pair("session"), "k-1")
    )
    assert refused.status_code == 403
    assert code_of(refused) == "auth.credential_kind_not_accepted"
    assert impl.calls == []

    served = await http.post(
        SEND_UNTENANTED, json=UNTENANTED_BODY, headers=headers(AUTH, key="k-2")
    )
    assert served.status_code == 200, served.text
    assert impl.calls == ["send_untenanted_email"]


async def test_email_delivery_configured_refuses_a_forwarded_credential(
    http: httpx.AsyncClient, impl: StubObservability
) -> None:
    """The same rule on the other no-kind operation, asserted separately.

    ``email_delivery_configured`` reads an installation singleton and takes no ``ctx`` at all, while
    its callers hold a credential on their own request and must not forward it. Sharing one test
    with ``send_untenanted_email`` would let either one stop refusing without the suite noticing,
    and these two declare ``none`` for different reasons: one has no tenant to pair a hash with, the
    other is reached on paths where no credential exists yet.
    """
    refused = await http.post(CONFIGURED, json={}, headers=headers(ORCH, pair("api_key")))
    assert refused.status_code == 403
    assert code_of(refused) == "auth.credential_kind_not_accepted"
    assert impl.calls == []

    served = await http.post(CONFIGURED, json={}, headers=headers(ORCH))
    assert served.status_code == 200 and served.json() == {"configured": True}
    assert impl.calls == ["email_delivery_configured"]


async def test_send_email_refuses_a_call_that_forwards_no_credential(
    http: httpx.AsyncClient, impl: StubObservability
) -> None:
    """The other half of the split: an operation declaring at least one kind requires one.

    ``send_email`` is tenant-scoped and derives the tenant from the forwarded credential, so a call
    without one has no tenant to queue mail against. The contract gives its kinds as "any", which
    makes "not in the operation's list" unreachable for this operation — every kind is in the list —
    so the two refusals it *can* have are this one and the NULL kind below, and they are what the
    next test asserts separately.
    """
    refused = await http.post(SEND, json=TENANTED_BODY, headers=headers(ORCH, key="k-1"))
    assert refused.status_code == 403
    assert code_of(refused) == "auth.credential_kind_not_accepted"
    assert impl.calls == []

    served = await http.post(
        SEND, json=TENANTED_BODY, headers=headers(ORCH, pair("session"), "k-2")
    )
    assert served.status_code == 200, served.text
    assert impl.calls == ["send_email"]


async def test_send_email_refuses_a_credential_the_database_gives_no_kind_for(
    http: httpx.AsyncClient, impl: StubObservability
) -> None:
    """ADR 0020 point 2 refuses "when the kind is NULL or not in the operation's list, before any
    data query of the operation runs". This is the NULL case, and it is a real one.

    The kind comes from ``oaf.current_credential_kind()``, which answers only when the forwarded
    hash and the transaction's tenant belong together. So a genuine credential of **another**
    tenant, paired with this one, is a credential the database will not name a kind for — exactly
    what an operation declaring "any" must still refuse.

    It is refused one layer earlier than the list check, and so with a different code:
    ``auth.unauthenticated`` (401) from ``scope_transaction``, not
    ``auth.credential_kind_not_accepted`` (403). Both happen before the handler runs, which is what
    the ADR requires; the code is asserted rather than described so that a change in which layer
    refuses shows up here instead of in a dependent.

    The control is the **same hash** paired with its own tenant, and it is the one that makes this
    test mean anything: without it, an implementation that refused this credential always — because
    it is unknown, or revoked, or on a deny list — would satisfy every assertion above, and the
    test would say nothing about the pairing it is named for.
    """
    refused = await http.post(
        SEND, json=TENANTED_BODY, headers=headers(ORCH, f"{TENANT_B_HASH};{TENANT_ID}", "k-1")
    )
    assert refused.status_code == 401
    assert code_of(refused) == "auth.unauthenticated"
    assert impl.calls == []

    served = await http.post(
        SEND, json=TENANTED_BODY, headers=headers(ORCH, f"{TENANT_B_HASH};{TENANT_B_ID}", "k-2")
    )
    assert served.status_code == 200, served.text
    assert impl.calls == ["send_email"]


async def test_send_email_admits_every_credential_kind(
    http: httpx.AsyncClient, impl: StubObservability
) -> None:
    """ "any", measured kind by kind.

    The refusal tests above would read the same against a declaration that admitted only
    ``session``: a narrower list refuses more, not less. This is the direction that pins what the
    contract's "any" means, and ``oaf-worker`` is the caller it matters most for — its mail goes out
    under a ``job`` credential, which is the case the pre-amendment row could not express.
    """
    for number, kind in enumerate(EVERY_KIND):
        sent = await http.post(
            SEND, json=TENANTED_BODY, headers=headers(WORKER, pair(kind), f"k-{number}")
        )
        assert sent.status_code == 200, f"{kind}: {sent.text}"
    assert impl.calls == ["send_email"] * len(EVERY_KIND)


async def test_the_wire_refuses_a_template_outside_the_sender_s_subset(
    http: httpx.AsyncClient, impl: StubObservability
) -> None:
    """The subsets are the rest of the split, and over the wire they are enforced by the models.

    In process, sending ``verify_email`` through the tenanted sender is a type error. Over the
    listener there is no type, only the request model — so this is where ``TenantedEmailTemplate``
    and ``UntenantedEmailTemplate`` stop being documentation: the body is validated before any
    handler runs, and the call is 422 ``request.validation``.

    ``password_reset`` is on **both** paths by design — self-service reset forwards no credential,
    admin-triggered reset carries a session — so the last two calls assert the overlap is admitted
    rather than that each sender takes one template. Which is why the name says *outside the
    sender's subset* rather than *from the other subset*: the other subset contains a template both
    senders must accept.
    """
    on_tenanted = await http.post(
        SEND,
        json={**TENANTED_BODY, "template": "verify_email"},
        headers=headers(ORCH, pair("session"), "k-1"),
    )
    on_untenanted = await http.post(
        SEND_UNTENANTED,
        json={**UNTENANTED_BODY, "template": "invitation"},
        headers=headers(AUTH, key="k-2"),
    )
    for refused in (on_tenanted, on_untenanted):
        assert refused.status_code == 422, refused.text
        assert code_of(refused) == "request.validation"
    assert impl.calls == []

    both = await http.post(
        SEND,
        json={**TENANTED_BODY, "template": "password_reset"},
        headers=headers(ORCH, pair("session"), "k-3"),
    )
    either = await http.post(
        SEND_UNTENANTED,
        json={**UNTENANTED_BODY, "template": "password_reset"},
        headers=headers(AUTH, key="k-4"),
    )
    assert (both.status_code, either.status_code) == (200, 200), (both.text, either.text)
    assert impl.calls == ["send_email", "send_untenanted_email"]
