# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""Runs ``M12OutboundWebhooksSuite`` against ``FakeOutboundWebhooks``."""

from datetime import UTC, datetime, timedelta
from typing import Any, Literal

import pytest
from pydantic import SecretStr

from oaf_kernel.context import Actor, TenantContext
from oaf_kernel.contracts.m12_gateway import RETRY_DELAYS
from oaf_kernel.errors import ApiError
from oaf_kernel.fakes.m12_gateway import FakeOutboundWebhooks
from oaf_kernel.testing.m12_gateway import M12OutboundWebhooksSuite, _run_event


class FakeWebhooksHarness:
    kind: Literal["fake"] = "fake"

    def __init__(self) -> None:
        self.webhooks = FakeOutboundWebhooks(datetime(2027, 1, 1, tzinfo=UTC))

    async def context(self, tenant: str, kind: Any, role: Any = None) -> Any:
        return TenantContext(
            tenant_id=tenant,
            actor=Actor(kind="user", id="usr_1"),
            credential=kind,
            credential_hash=SecretStr("0" * 64),
            source="ui",
            request_id="req_1",
        )

    async def advance(self, delta: timedelta) -> None:
        self.webhooks.advance(delta)


@pytest.fixture
def harness() -> FakeWebhooksHarness:
    return FakeWebhooksHarness()


class TestM12WebhooksFake(M12OutboundWebhooksSuite):
    pass


# --- behaviour the contract states but section 7 does not name -------------------------------
#
# A contract suite holds exactly the names section 7 lists: these two are checked here instead,
# against the fake, because the reconciliation test refuses a suite test the contract never named.


async def test_the_retry_schedule_is_the_contracts_and_ends_failed(
    harness: FakeWebhooksHarness,
) -> None:
    """Nine attempts at the cumulative delays, then ``failed`` and no tenth."""
    harness.webhooks.subscribe("A", "https://down.test/h", ["run.run.succeeded"])
    harness.webhooks.fail_target("https://down.test/h", 99)
    await harness.webhooks.deliver(_run_event("7"))
    harness.webhooks.advance(timedelta(days=2))

    (delivery,) = harness.webhooks.deliveries()
    assert delivery.status == "failed"
    assert delivery.attempt_count == len(RETRY_DELAYS) + 1 == 9

    attempts = harness.webhooks.attempts(delivery.id)
    start = attempts[0].started_at
    expected = [timedelta(0)]
    for delay in RETRY_DELAYS:
        expected.append(expected[-1] + delay)
    assert [a.started_at - start for a in attempts] == expected
    assert [a.outcome for a in attempts] == ["retrying"] * 8 + ["failed"]

    harness.webhooks.advance(timedelta(days=7))
    assert harness.webhooks.delivery(delivery.id).attempt_count == 9, "failed means stop"


async def test_a_resend_is_a_new_row_naming_the_one_it_repeats(
    harness: FakeWebhooksHarness,
) -> None:
    """Same emitter, event id and body; attempts back to 0; the original untouched."""
    harness.webhooks.subscribe("A", "https://a.test/h", ["run.run.succeeded"])
    await harness.webhooks.deliver(_run_event("7"))
    harness.webhooks.advance(timedelta(0))
    (first,) = harness.webhooks.deliveries()
    assert first.status == "delivered"

    ctx = await harness.context("A", "session", "owner")
    again = await harness.webhooks.resend(ctx, first.id)

    assert again.id != first.id
    assert again.resend_of == first.id
    assert (again.emitter, again.event_id) == (first.emitter, first.event_id)
    assert again.attempt_count == 0
    assert harness.webhooks.sent_body(again.id) == harness.webhooks.sent_body(first.id)
    assert harness.webhooks.delivery(first.id).attempt_count == 1, "the original is a log"


# --- the fake's own guards ---------------------------------------------------------------------


def test_the_fake_signs_with_something_verify_payload_accepts(
    harness: FakeWebhooksHarness,
) -> None:
    """The signature is the shipped one, not a second implementation of it.

    If the fake signed with its own arithmetic, every suite above would pass against a wire format
    no subscriber could verify, which is the failure the openssl vector in ``test_webhooks`` exists
    to catch one layer down.
    """
    import asyncio
    import json

    from oaf_kernel.webhooks import verify_payload

    harness.webhooks.subscribe("A", "https://a.test/h", ["run.run.succeeded"])
    from oaf_kernel.events import Event

    asyncio.run(
        harness.webhooks.deliver(
            Event(
                id="7",
                tenant_id="A",
                type="run.run.succeeded",
                time=datetime(2027, 1, 1, tzinfo=UTC),
                actor=Actor(kind="job", id="job_1"),
                payload={"run_id": "run_1"},
            )
        )
    )
    (delivery,) = harness.webhooks.deliveries()
    raw = json.dumps(
        harness.webhooks.sent_body(delivery.id), sort_keys=True, separators=(",", ":")
    ).encode()
    verify_payload(
        FakeOutboundWebhooks.SIGNING_SECRET,
        raw,
        harness.webhooks.signature(delivery.id),
        int(datetime(2027, 1, 1, tzinfo=UTC).timestamp()),
    )


def test_advance_runs_every_attempt_inside_the_window_not_just_the_first(
    harness: FakeWebhooksHarness,
) -> None:
    """One big jump has to run the whole schedule it covers.

    A single-pass ``advance`` would report two attempts after two days and leave the delivery
    ``queued`` forever, and every schedule assertion in the suite would then be testing the fake's
    loop rather than the contract's delays.
    """
    import asyncio

    from oaf_kernel.events import Event

    harness.webhooks.subscribe("A", "https://down.test/h", ["run.run.succeeded"])
    harness.webhooks.fail_target("https://down.test/h", 99)
    asyncio.run(
        harness.webhooks.deliver(
            Event(
                id="7",
                tenant_id="A",
                type="run.run.succeeded",
                time=datetime(2027, 1, 1, tzinfo=UTC),
                actor=Actor(kind="job", id="job_1"),
                payload={"run_id": "run_1"},
            )
        )
    )
    harness.webhooks.advance(timedelta(days=2))
    (delivery,) = harness.webhooks.deliveries()
    assert delivery.attempt_count == len(RETRY_DELAYS) + 1


def test_a_stored_subscription_to_a_since_unlisted_type_delivers_nothing(
    harness: FakeWebhooksHarness,
) -> None:
    """A row naming a type that is no longer subscribable fans out nothing.

    ``subscribe`` refuses an unlisted type, so no subscription reachable through the public path
    can reach this check: the row is planted directly, because the case it models is a row written
    when the set was wider. That is the same forward-compatibility reason the M12 models parse an
    unsubscribable ``event_type`` rather than rejecting it.

    Written this way after the first version passed for the wrong reason. It subscribed to one type
    and delivered another, so the per-subscription ``event_types`` filter dropped the event first
    and deleting the set check entirely left the test green.
    """
    import asyncio

    from oaf_kernel.contracts.m12_gateway import WebhookSubscription
    from oaf_kernel.events import Event

    stale = WebhookSubscription(
        id="whs_stale",
        url="https://a.test/h",
        event_types=["run.run.started"],
        active=True,
        paused_by_suspension=False,
        created_by="A",
        created_at=datetime(2026, 1, 1, tzinfo=UTC),
    )
    harness.webhooks._subs[stale.id] = stale
    harness.webhooks._tenant_of[stale.id] = "A"

    asyncio.run(
        harness.webhooks.deliver(
            Event(
                id="8",
                tenant_id="A",
                type="run.run.started",
                time=datetime(2027, 1, 1, tzinfo=UTC),
                actor=Actor(kind="job", id="job_1"),
                payload={"run_id": "run_1"},
            )
        )
    )
    assert harness.webhooks.deliveries() == []

    # control: the same planted row DOES deliver a type that is still subscribable.
    live = stale.model_copy(update={"id": "whs_live", "event_types": ["run.run.succeeded"]})
    harness.webhooks._subs[live.id] = live
    harness.webhooks._tenant_of[live.id] = "A"
    asyncio.run(harness.webhooks.deliver(_run_event("9")))
    assert [d.subscription_id for d in harness.webhooks.deliveries()] == ["whs_live"]


def test_an_event_reaches_only_its_own_tenants_subscriptions(
    harness: FakeWebhooksHarness,
) -> None:
    """Tenant B's endpoint is not told about tenant A's run.

    M12's section 7 names no cross-tenant webhook test, so this is held here rather than in the
    suite. It matters more for a fake than for an implementation: a contract suite run against a
    reference that fans out across tenants cannot detect an implementation that does the same.

    The control matters as much as the assertion: B must still receive its own event, or a fake
    that delivered nothing at all would pass.
    """
    import asyncio

    a = harness.webhooks.subscribe("A", "https://a.test/h", ["run.run.succeeded"])
    b = harness.webhooks.subscribe("B", "https://b.test/h", ["run.run.succeeded"])

    asyncio.run(harness.webhooks.deliver(_run_event("7", tenant="A")))
    assert [d.subscription_id for d in harness.webhooks.deliveries()] == [a.id]

    asyncio.run(harness.webhooks.deliver(_run_event("8", tenant="B")))
    assert sorted(d.subscription_id for d in harness.webhooks.deliveries()) == sorted([a.id, b.id])


def test_resending_another_tenants_delivery_answers_not_found(
    harness: FakeWebhooksHarness,
) -> None:
    """The same answer as an unknown id, so the two cannot be told apart.

    A 403 here would confirm the id exists, which is how a caller enumerates another tenant's
    deliveries one refusal at a time.
    """
    import asyncio

    harness.webhooks.subscribe("A", "https://a.test/h", ["run.run.succeeded"])
    asyncio.run(harness.webhooks.deliver(_run_event("7", tenant="A")))
    (delivery,) = harness.webhooks.deliveries()

    ctx_b = asyncio.run(harness.context("B", "session", "owner"))
    with pytest.raises(ApiError) as caught:
        asyncio.run(harness.webhooks.resend(ctx_b, delivery.id))
    assert (caught.value.code, caught.value.status) == ("webhook.delivery_not_found", 404)

    ctx_a = asyncio.run(harness.context("A", "session", "owner"))
    with pytest.raises(ApiError) as unknown:
        asyncio.run(harness.webhooks.resend(ctx_a, "whd_does_not_exist"))
    assert unknown.value.code == caught.value.code, "an unknown id must answer the same way"

    # control: the owning tenant can resend it.
    again = asyncio.run(harness.webhooks.resend(ctx_a, delivery.id))
    assert again.resend_of == delivery.id
