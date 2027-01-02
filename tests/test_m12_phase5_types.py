# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""The M12 section 2b types: the values a change to them would be a design change.

These pin the numbers and the spellings that leave this repository and arrive somewhere else: a
subscriber's endpoint, an SDK, an MCP client. A model's field list is checked by mypy and by the
suites that build one; what mypy cannot tell you is that the *set* is still five, or that the
schedule is still the one that was ruled on, so that is what is written down here.
"""

from datetime import timedelta

import pytest
from pydantic import ValidationError

from oaf_kernel.contracts.m12_gateway import (
    RETRY_DELAYS,
    SUBSCRIBABLE_EVENTS,
    McpResult,
    McpTool,
    WebhookAttempt,
    WebhookDelivery,
    WebhookSubscription,
)


class TestTheSubscribableSet:
    """Section 2b: fixed at five, and an unlisted type is refused at subscribe time."""

    def test_it_is_exactly_the_five_the_contract_names(self) -> None:
        assert SUBSCRIBABLE_EVENTS == {
            "run.run.succeeded",
            "run.run.failed",
            "run.pending_action.created",
            "templates.version.published",
            "observability.alert.raised",
        }

    def test_it_is_five_and_not_a_list_that_grew(self) -> None:
        # The contract's words are "fixed at five event types". Counted separately from the set
        # above so that adding a sixth fails on the count as well as on the membership.
        assert len(SUBSCRIBABLE_EVENTS) == 5

    def test_it_cannot_be_added_to_in_place(self) -> None:
        # A mutable set here would let any importer widen the subscribable set for the whole
        # process, which is the one thing section 2b says is fixed.
        assert isinstance(SUBSCRIBABLE_EVENTS, frozenset)
        with pytest.raises(AttributeError):
            SUBSCRIBABLE_EVENTS.add("run.run.started")  # type: ignore[attr-defined]

    @pytest.mark.parametrize(
        "absent",
        [
            "run.run.started",  # a run event, and deliberately not subscribable
            "tenancy.tenant.suspended",  # section 4 consumes it; nobody may subscribe to it
            "run.run.succeded",  # one letter out: a typo must not be admitted as a near match
        ],
    )
    def test_a_type_outside_the_set_is_outside_it(self, absent: str) -> None:
        assert absent not in SUBSCRIBABLE_EVENTS


class TestTheRetrySchedule:
    """Ruled 2027-01-02. See the comment on RETRY_DELAYS for the records that disagreed."""

    def test_it_is_the_nine_attempt_schedule_that_was_ruled_on(self) -> None:
        assert RETRY_DELAYS == (
            timedelta(seconds=30),
            timedelta(minutes=2),
            timedelta(minutes=10),
            timedelta(minutes=30),
            timedelta(hours=1),
            timedelta(hours=3),
            timedelta(hours=6),
            timedelta(hours=12),
        )

    def test_eight_delays_are_nine_attempts(self) -> None:
        # The first attempt is immediate and has no delay, so the count of attempts is one more
        # than the count of delays. Written down because "nine attempts" and a tuple of eight is
        # exactly the kind of off-by-one a reader fixes in the wrong direction.
        assert len(RETRY_DELAYS) + 1 == 9

    def test_it_is_not_the_six_retry_schedule_the_contract_section_still_says(self) -> None:
        # M12 section 2b reads "1 min, 5 min, 30 min, 2 h, 6 h and 24 h". That is the other
        # record, and it lost. If the amendment lands the other way this test is the one that
        # fails first, and it should: the schedule is not a detail to change quietly.
        six = (
            timedelta(minutes=1),
            timedelta(minutes=5),
            timedelta(minutes=30),
            timedelta(hours=2),
            timedelta(hours=6),
            timedelta(hours=24),
        )
        assert RETRY_DELAYS != six

    def test_the_delays_only_ever_grow(self) -> None:
        # Back-off, not a schedule that happens to be eight numbers.
        assert list(RETRY_DELAYS) == sorted(RETRY_DELAYS)
        assert len(set(RETRY_DELAYS)) == len(RETRY_DELAYS)

    def test_the_last_attempt_is_about_a_day_out(self) -> None:
        total = sum(RETRY_DELAYS, timedelta())
        assert timedelta(hours=22) < total < timedelta(hours=24)


class TestTheDeliveryStatuses:
    @pytest.mark.parametrize("status", ["queued", "sending", "delivered", "failed", "dropped"])
    def test_each_status_the_contract_names_is_accepted(self, status: str) -> None:
        d = WebhookDelivery(
            id="whd_1",
            subscription_id="whs_1",
            event_type="run.run.succeeded",
            emitter="m09_orchestrator",
            event_id="7",
            attempt_count=0,
            status=status,  # type: ignore[arg-type]
            next_attempt_at=None,
            resend_of=None,
            created_at="2027-01-02T00:00:00Z",  # type: ignore[arg-type]
            delivered_at=None,
        )
        assert d.status == status

    def test_a_status_the_contract_does_not_name_is_refused(self) -> None:
        with pytest.raises(ValidationError):
            WebhookDelivery(
                id="whd_1",
                subscription_id="whs_1",
                event_type="run.run.succeeded",
                emitter="m09_orchestrator",
                event_id="7",
                attempt_count=0,
                status="retrying",  # an attempt outcome, not a delivery status
                next_attempt_at=None,
                resend_of=None,
                created_at="2027-01-02T00:00:00Z",  # type: ignore[arg-type]
                delivered_at=None,
            )


class TestTheAttemptOutcomes:
    @pytest.mark.parametrize("outcome", ["delivered", "retrying", "failed", "dropped"])
    def test_each_outcome_the_contract_names_is_accepted(self, outcome: str) -> None:
        a = WebhookAttempt(
            id="wha_1",
            delivery_id="whd_1",
            attempt_no=1,
            started_at="2027-01-02T00:00:00Z",  # type: ignore[arg-type]
            finished_at=None,
            response_code=None,
            error=None,
            outcome=outcome,  # type: ignore[arg-type]
        )
        assert a.outcome == outcome

    def test_a_transport_failure_has_no_response_code(self) -> None:
        # Null for a transport failure is why section 2b point 5 takes the status rather than a
        # boolean: a 410 and a connection reset both arrive as "false" and only one deactivates.
        a = WebhookAttempt(
            id="wha_1",
            delivery_id="whd_1",
            attempt_no=1,
            started_at="2027-01-02T00:00:00Z",  # type: ignore[arg-type]
            finished_at="2027-01-02T00:00:10Z",  # type: ignore[arg-type]
            response_code=None,
            error="connection reset",
            outcome="retrying",
        )
        assert a.response_code is None

    def test_queued_is_not_an_attempt_outcome(self) -> None:
        with pytest.raises(ValidationError):
            WebhookAttempt(
                id="wha_1",
                delivery_id="whd_1",
                attempt_no=1,
                started_at="2027-01-02T00:00:00Z",  # type: ignore[arg-type]
                finished_at=None,
                response_code=None,
                error=None,
                outcome="queued",  # a delivery status, not an attempt outcome
            )


class TestTheTwoVocabulariesDoNotOverlapByAccident:
    def test_a_delivery_status_and_an_attempt_outcome_are_different_sets(self) -> None:
        # They share three words and differ on two each way, which is why a test that only
        # checked one of them would pass while the other was wrong.
        statuses = {"queued", "sending", "delivered", "failed", "dropped"}
        outcomes = {"delivered", "retrying", "failed", "dropped"}
        assert statuses - outcomes == {"queued", "sending"}
        assert outcomes - statuses == {"retrying"}


class TestTheMcpTypes:
    def test_effect_uses_m05s_two_words(self) -> None:
        t = McpTool(
            name="listRuns",
            title="List runs",
            description="",
            input_schema={"type": "object"},
            operation_id="listRuns",
            effect="read",
        )
        assert t.effect == "read"

    def test_a_third_effect_is_refused(self) -> None:
        # One vocabulary covers both MCP sides, so "write" on its own is not one of the words.
        with pytest.raises(ValidationError):
            McpTool(
                name="createRun",
                title="Create a run",
                description="",
                input_schema={"type": "object"},
                operation_id="createRun",
                effect="write",
            )

    def test_a_result_carries_the_response_body_unchanged_or_nothing(self) -> None:
        assert McpResult(content=[], is_error=False, structured=None).structured is None
        body = {"id": "run_1", "status": "succeeded"}
        assert McpResult(content=[], is_error=False, structured=body).structured == body


class TestTheSubscriptionShape:
    def test_a_tenant_cannot_be_trusted_to_clear_its_own_pause(self) -> None:
        # The field exists and carries the suspension separately from `active`, because the
        # contract says the tenant sets one and never the other. That the two are distinct
        # fields is the whole mechanism; a single `active` flag could not express it.
        s = WebhookSubscription(
            id="whs_1",
            url="https://example.test/hook",
            event_types=["run.run.succeeded"],
            active=True,
            paused_by_suspension=True,
            created_by="usr_1",
            created_at="2027-01-02T00:00:00Z",  # type: ignore[arg-type]
        )
        assert (s.active, s.paused_by_suspension) == (True, True)
        assert "paused_by_suspension" in WebhookSubscription.model_fields
        assert "active" in WebhookSubscription.model_fields
