# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""Runs ``M12OutboundWebhooksSuite`` against ``FakeOutboundWebhooks``."""

import json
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
    """Nine attempts at the cumulative delays, then ``failed`` and no tenth.

    The expected times are derived from ``RETRY_DELAYS`` rather than retyped, so this test alone
    would stay green if every delay became one second. That is deliberate: what it checks is the
    cumulative arithmetic and the stop, and the concrete values are pinned separately by
    ``TestTheRetrySchedule`` in ``tests/test_m12_phase5_types.py``, which fails when any delay
    moves. Retyping them here would give two places to update and no extra coverage.
    """
    harness.webhooks.subscribe("A", "https://down.test/h", ["run.run.succeeded"])
    harness.webhooks.fail_target("https://down.test/h", 99)
    await harness.webhooks.deliver(_run_event("7"))
    harness.webhooks.advance(timedelta(days=2))

    (delivery,) = harness.webhooks.deliveries()
    assert delivery.status == "failed"
    assert delivery.attempt_count == len(RETRY_DELAYS) + 1 == 9

    attempts = harness.webhooks.attempts(delivery.id)
    # Anchored at the delivery's creation, not at its first attempt. Measuring from attempt one
    # makes the first attempt's own delay unobservable: an implementation that sat on a new
    # delivery for an hour and then ran the rest at the right intervals would pass.
    start = delivery.created_at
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
    # Advanced first, so the signature checked is the one the SEND produced. Read while still
    # queued it is the enqueue signature, and a sending path that signed wrongly would pass.
    harness.webhooks.advance(timedelta(0))
    (delivery,) = harness.webhooks.deliveries()
    assert delivery.status == "delivered"
    raw = json.dumps(
        harness.webhooks.sent_body(delivery.id), sort_keys=True, separators=(",", ":")
    ).encode()
    (attempt,) = harness.webhooks.attempts(delivery.id)
    verify_payload(
        FakeOutboundWebhooks.SIGNING_SECRET,
        raw,
        harness.webhooks.signature(delivery.id),
        int(attempt.started_at.timestamp()),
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
    assert (unknown.value.code, unknown.value.status) == (
        caught.value.code,
        caught.value.status,
    ), "an unknown id must answer the same way, status included"

    # control: the owning tenant can resend it.
    again = asyncio.run(harness.webhooks.resend(ctx_a, delivery.id))
    assert again.resend_of == delivery.id


def test_a_delivery_queued_before_a_410_is_not_sent_after_it(
    harness: FakeWebhooksHarness,
) -> None:
    """Deactivating the subscription stops the deliveries already in the queue.

    A 410 arrives on one delivery while others are waiting. Checking the subscription only in
    ``deliver`` leaves those already queued, and the second one was delivered successfully to an
    endpoint that had just said it was gone.
    """
    import asyncio

    sub = harness.webhooks.subscribe("A", "https://gone.test/h", ["run.run.succeeded"])
    harness.webhooks.fail_target("https://gone.test/h", 1, status=410)
    asyncio.run(harness.webhooks.deliver(_run_event("1")))
    asyncio.run(harness.webhooks.deliver(_run_event("2")))
    harness.webhooks.advance(timedelta(0))

    assert harness.webhooks.subscription(sub.id).active is False
    assert {d.status for d in harness.webhooks.deliveries()} == {"dropped"}
    second = [d for d in harness.webhooks.deliveries() if d.event_id == "2"][0]
    assert [a.outcome for a in harness.webhooks.attempts(second.id)] == ["dropped"]


def test_a_payload_field_cannot_overwrite_the_envelope_or_smuggle_an_object(
    harness: FakeWebhooksHarness,
) -> None:
    """The envelope wins, and a key ending ``_id`` is admitted by type as well as by name.

    Two ways the name-based filter leaked before. A payload ``tenant_id`` overwrote the envelope's,
    so a subscriber was told the wrong tenant, which is worse than being told nothing. And
    ``secret_id={"password": "SECRET"}`` ends in ``_id``, so the whole object went through.
    """
    import asyncio

    from oaf_kernel.events import Event

    harness.webhooks.subscribe("A", "https://a.test/h", ["run.run.succeeded"])
    # Built directly rather than through ``_run_event``: the helper takes the event id as its own
    # argument, so a payload key of that name cannot be passed through it.
    asyncio.run(
        harness.webhooks.deliver(
            Event(
                id="7",
                tenant_id="A",
                type="run.run.succeeded",
                time=datetime(2027, 1, 1, tzinfo=UTC),
                actor=Actor(kind="job", id="job_1"),
                payload={
                    "run_id": "run_1",
                    "tenant_id": "SOMEONE_ELSE",
                    "event_id": "SPOOFED",
                    "secret_id": {"password": "SECRET"},
                    "nested_id": ["SECRET"],
                    "flag_id": True,
                },
            )
        )
    )
    (delivery,) = harness.webhooks.deliveries()
    body = harness.webhooks.sent_body(delivery.id)

    assert body["tenant_id"] == "A"
    assert body["event_id"] == "7"
    assert body["run_id"] == "run_1"
    for smuggled in ("secret_id", "nested_id", "flag_id"):
        assert smuggled not in body, f"{smuggled} reached a subscriber"
    assert "SECRET" not in json.dumps(body)


def test_every_attempt_is_signed_at_the_time_it_is_sent(
    harness: FakeWebhooksHarness,
) -> None:
    """A retry twenty-two hours later carries that hour's timestamp, not the enqueue hour.

    The signature covers ``<t>.<body>`` and a verifier refuses a timestamp more than five minutes
    old, so one minted at enqueue and reused would be refused by every retry after the first five
    minutes: the delivery would look delivered here and be rejected by every real subscriber.
    """
    import asyncio

    from oaf_kernel.webhooks import verify_payload

    harness.webhooks.subscribe("A", "https://down.test/h", ["run.run.succeeded"])
    harness.webhooks.fail_target("https://down.test/h", 99)
    asyncio.run(harness.webhooks.deliver(_run_event("7")))

    harness.webhooks.advance(timedelta(0))
    (delivery,) = harness.webhooks.deliveries()
    first = harness.webhooks.signature(delivery.id)

    # Every attempt, stepping the clock one delay at a time and reading the signature each time.
    # First-and-last alone would pass against an implementation that re-signed only the final
    # attempt and sent seven expired signatures in between.
    raw = json.dumps(
        harness.webhooks.sent_body(delivery.id), sort_keys=True, separators=(",", ":")
    ).encode()
    seen = [first]
    for delay in RETRY_DELAYS:
        harness.webhooks.advance(delay)
        seen.append(harness.webhooks.signature(delivery.id))

    attempts = harness.webhooks.attempts(delivery.id)
    assert len(seen) == len(attempts) == 9
    assert len(set(seen)) == 9, "each attempt must carry its own signature"
    for signature, attempt in zip(seen, attempts, strict=True):
        stamped = int(signature.split(",")[0].removeprefix("t="))
        assert stamped == int(attempt.started_at.timestamp())
        verify_payload(FakeOutboundWebhooks.SIGNING_SECRET, raw, signature, stamped)


def test_a_queued_delivery_is_not_sent_while_the_tenant_is_suspended(
    harness: FakeWebhooksHarness,
) -> None:
    """``paused_by_suspension`` stops a send, not only a new fan-out.

    Its own test because ``active`` and ``paused_by_suspension`` are two fields and one guard:
    removing ``paused_by_suspension`` from both checks left every other test green, so the
    suspension half was carried entirely by the deactivation half's coverage.
    """
    import asyncio

    sub = harness.webhooks.subscribe("A", "https://a.test/h", ["run.run.succeeded"])
    asyncio.run(harness.webhooks.deliver(_run_event("7")))
    (queued,) = harness.webhooks.deliveries()
    assert queued.status == "queued"

    harness.webhooks._subs[sub.id] = harness.webhooks.subscription(sub.id).model_copy(
        update={"paused_by_suspension": True}
    )
    harness.webhooks.advance(timedelta(days=2))

    after = harness.webhooks.delivery(queued.id)
    assert after.status == "dropped"
    assert [a.outcome for a in harness.webhooks.attempts(after.id)] == ["dropped"]

    # The deliver-time half of the same guard: a NEW event must not create a delivery for a
    # suspended subscription at all. Without this, removing the check from deliver leaves every
    # other test green, because the send-time check catches the row afterwards.
    harness.webhooks._subs[sub.id] = harness.webhooks.subscription(sub.id).model_copy(
        update={"paused_by_suspension": True}
    )
    before = len(harness.webhooks.deliveries())
    asyncio.run(harness.webhooks.deliver(_run_event("9")))
    assert len(harness.webhooks.deliveries()) == before, "no delivery for a suspended subscription"

    # control: the same subscription, unsuspended, delivers.
    harness.webhooks._subs[sub.id] = harness.webhooks.subscription(sub.id).model_copy(
        update={"paused_by_suspension": False}
    )
    asyncio.run(harness.webhooks.deliver(_run_event("8")))
    harness.webhooks.advance(timedelta(0))
    assert (
        harness.webhooks.delivery(
            [d for d in harness.webhooks.deliveries() if d.event_id == "8"][0].id
        ).status
        == "delivered"
    )


def test_deliveries_due_together_are_sent_in_the_order_they_were_enqueued(
    harness: FakeWebhooksHarness,
) -> None:
    """Ten or more, so that the tenth's id sorts before the ninth's as a string.

    ``whd_10`` < ``whd_9`` lexicographically, so ordering by the id string sends the tenth
    delivery before the ninth. That changes outcomes rather than just order: the eleventh here
    answers 410, and under string ordering it deactivates the subscription while earlier
    deliveries are still queued, so they are dropped instead of delivered.

    Needed because nothing else in this file enqueues ten deliveries at once, and the numeric sort
    could be reverted with every other test still green.
    """
    import asyncio

    harness.webhooks.subscribe("A", "https://a.test/h", ["run.run.succeeded"])
    for n in range(1, 12):
        asyncio.run(harness.webhooks.deliver(_run_event(str(n))))
    assert len(harness.webhooks.deliveries()) == 11

    # Exactly one 410, so it lands on whichever delivery is sent FIRST. Under a numeric order
    # that is event "1"; under a string order "whd_10" sorts first, so it would be event "10".
    harness.webhooks.fail_target("https://a.test/h", 1, status=410)
    harness.webhooks.advance(timedelta(0))

    got_the_410 = [
        d.event_id
        for d in harness.webhooks.deliveries()
        if any(a.response_code == 410 for a in harness.webhooks.attempts(d.id))
    ]
    assert got_the_410 == ["1"], f"the first send should have met the 410, not {got_the_410}"
