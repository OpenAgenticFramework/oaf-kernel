# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""The M12 section 2b types: the values a change to them would be a design change.

These pin the numbers and the spellings that leave this repository and arrive somewhere else: a
subscriber's endpoint, an SDK, an MCP client. A model's field list is checked by mypy and by the
suites that build one; what mypy cannot tell you is that the *set* is still five, or that the
schedule is still the one that was ruled on, so that is what is written down here.
"""

import json
from datetime import timedelta
from importlib.resources import files
from typing import Literal, get_args, get_origin

import pytest
from pydantic import BaseModel, ValidationError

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
        # record, and it lost.
        #
        # This adds no coverage the exact-schedule test above does not already give: switching to
        # the six would fail that one too, and earlier. It is here to name the losing record, so
        # that whoever sees the exact test fail finds out there was a second schedule and a ruling
        # rather than assuming a typo.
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

    def test_the_last_attempt_is_a_known_distance_out(self) -> None:
        # Exact, not a window. A window wide enough to read as "about a day" is wide enough to
        # swallow a changed delay: with 22 h < total < 24 h, raising the second delay from two
        # minutes to sixty still passed.
        assert sum(RETRY_DELAYS, timedelta()) == timedelta(hours=22, minutes=42, seconds=30)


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


def _literal_values(model: type[BaseModel], field: str) -> set[str]:
    """The strings a ``Literal`` field admits, read off the model rather than retyped.

    A test that retypes them is a test of two of its own literals: it passes whatever the model
    says. This one failed to notice a status added to ``WebhookDelivery`` until it read the
    annotation instead.

    The origin is checked rather than only the argument count, because ``get_args`` answers for
    any subscripted type: ``list[str]`` would have come back as ``{str}``, a set of one class
    object, and every caller below compares against sets of strings, so the mistake would have
    surfaced as a puzzling inequality rather than as this function saying what is wrong.
    """
    annotation = model.model_fields[field].annotation
    if get_origin(annotation) is not Literal:
        raise AssertionError(f"{model.__name__}.{field} is {annotation!r}, not a Literal")
    values = get_args(annotation)
    if not all(isinstance(v, str) for v in values):
        raise AssertionError(f"{model.__name__}.{field} has non-string members: {values!r}")
    return set(values)


class TestTheTwoVocabulariesDoNotOverlapByAccident:
    def test_a_delivery_status_and_an_attempt_outcome_are_different_sets(self) -> None:
        # Three words in common, two that are a delivery's alone and one an attempt's alone, so a
        # test checking only one of the two sets would pass while the other was wrong. Both are
        # read off the models: see _literal_values.
        statuses = _literal_values(WebhookDelivery, "status")
        outcomes = _literal_values(WebhookAttempt, "outcome")
        assert statuses & outcomes == {"delivered", "failed", "dropped"}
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

    def test_write_act_is_the_other_word_and_is_usable(self) -> None:
        # Exercised because the refusal test alone would pass with write_act deleted from the
        # Literal, leaving no write-capable tool constructible.
        t = McpTool(
            name="createRun",
            title="Create a run",
            description="",
            input_schema={"type": "object"},
            operation_id="createRun",
            effect="write_act",
        )
        assert t.effect == "write_act"

    def test_the_effect_vocabulary_is_exactly_two_words(self) -> None:
        assert _literal_values(McpTool, "effect") == {"read", "write_act"}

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
    def test_the_pause_is_a_field_of_its_own_and_not_a_shade_of_active(self) -> None:
        # Named for what it checks. The contract's rule is that a tenant sets `active` and never
        # `paused_by_suspension`, and that rule is enforced where the write happens, not here: this
        # model is mutable like every other in the file, and assigning either field from Python
        # succeeds. What the model does carry is the distinction, which a single `active` flag
        # could not express, and that is what is asserted.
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


class TestWhatTheseModelsDeliberatelyDoNotEnforce:
    """Two constraints the contract states and this file does not check. Written down so the gap
    is a decision somebody can disagree with rather than something nobody noticed.

    Both are enforced where the write happens, with the error codes the contract names, and both
    would be the wrong shape here. ``webhook.url_invalid`` and ``webhook.event_type_unknown`` are
    400s with message keys; a ``ValidationError`` raised inside the model is neither, so the API
    would have to check first anyway to answer with the code the contract promises. And these
    models are read back from stored rows as well as built for new ones: a row written while the
    rule was one thing must still parse once the rule is another, or a subscription becomes
    unreadable rather than invalid.

    If a later change does enforce either of them here, these tests fail, which is the point: the
    reasoning above is what the failure sends somebody to read.
    """

    def test_an_unsubscribable_event_type_is_not_refused_by_the_model(self) -> None:
        s = WebhookSubscription(
            id="whs_1",
            url="https://example.test/hook",
            event_types=["run.run.started"],  # not in SUBSCRIBABLE_EVENTS
            active=True,
            paused_by_suspension=False,
            created_by="usr_1",
            created_at="2027-01-02T00:00:00Z",  # type: ignore[arg-type]
        )
        assert s.event_types == ["run.run.started"]
        assert "run.run.started" not in SUBSCRIBABLE_EVENTS

    def test_a_plain_http_url_is_not_refused_by_the_model(self) -> None:
        s = WebhookSubscription(
            id="whs_1",
            url="http://example.test/hook",  # the contract says https only
            event_types=["run.run.succeeded"],
            active=True,
            paused_by_suspension=False,
            created_by="usr_1",
            created_at="2027-01-02T00:00:00Z",  # type: ignore[arg-type]
        )
        assert s.url.startswith("http://")

    def test_the_two_message_keys_that_do_the_refusing_exist(self) -> None:
        # The gap above is only acceptable because these are real. If a key is missing, the
        # refusal the docstring points at cannot be worded, and the gap becomes a silent pass.
        messages = json.loads(
            (files("oaf_kernel.messages") / "en.json").read_text(encoding="utf-8")
        )
        assert "webhook.url_invalid" in messages
        assert "webhook.event_type_unknown" in messages
