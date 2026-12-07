# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""The M04 provider suite's own helpers: the capability declarations, the stream comparison and
the month arithmetic the spend-limit tests pin their clock with.

These are shipped in ``oaf_kernel.testing`` and run against every implementer's harness, so a hole
in one of them weakens the suite for every repository that uses it rather than for one test here.
"""

import json
from datetime import UTC, datetime, timedelta

import pytest

from oaf_kernel.providers.types import (
    StopEvent,
    StreamEvent,
    TextDelta,
    ToolCallArgumentDelta,
    ToolCallEnd,
    ToolCallStart,
    UsageEvent,
)
from oaf_kernel.testing.m04_llm_provider import (
    PERMITTED_FALSE,
    _collapse_arguments,
    declared,
    echoes,
    embeds,
    streams_arguments_verbatim,
)
from oaf_kernel.testing.m04_providers import (
    _mid_month_after,
    _month_end_after,
    _month_start,
    _next_month_start,
)


class _Harness:
    def __init__(self, protocol: str | None = None, **flags: bool) -> None:
        self.protocol = protocol
        for name, value in flags.items():
            setattr(self, name, value)


# --- a declaration cannot be used to assert less -----------------------------------------------


def test_a_harness_that_declares_nothing_gets_the_strict_assertion() -> None:
    harness = _Harness()
    assert echoes(harness) and embeds(harness) and streams_arguments_verbatim(harness)


@pytest.mark.parametrize(
    "name, protocol", sorted((n, next(iter(p))) for n, p in PERMITTED_FALSE.items())
)
def test_the_protocol_each_declaration_was_measured_for_may_turn_it_off(
    name: str, protocol: str
) -> None:
    assert declared(_Harness(protocol, **{name: False}), name) is False


#: Every (declaration, protocol) pair that must be refused: the four protocols and a harness that
#: names none, minus the one protocol each declaration was measured for. Built by exclusion rather
#: than skipped inside the test, so the suite's skip count keeps meaning something.
_PROTOCOLS = ("openai_chat", "anthropic_messages", "bedrock_converse", "gemini", None)
_REFUSED = sorted(
    (
        (name, protocol)
        for name, permitted in PERMITTED_FALSE.items()
        for protocol in _PROTOCOLS
        if protocol not in permitted
    ),
    # `None` is one of the protocols, so the pairs cannot be ordered directly.
    key=lambda pair: (pair[0], pair[1] or ""),
)


@pytest.mark.parametrize("name, protocol", _REFUSED)
def test_any_other_protocol_declaring_it_false_is_refused(name: str, protocol: str | None) -> None:
    """The hole this closes: an adapter whose own defect made an assertion fail could silence it.

    An ``openai_chat`` adapter that stopped reporting ``answered_model`` could have declared
    ``echoes_answered_model = False`` and passed. The declaration is a property of a wire protocol,
    so it is refused for any protocol the exception was not measured for — including a harness that
    names no protocol at all, which is how a fake would have reached it.
    """
    with pytest.raises(AssertionError) as refusal:
        declared(_Harness(protocol, **{name: False}), name)
    assert name in str(refusal.value)
    assert repr(protocol) in str(refusal.value)


class _Provider:
    """Just enough of a provider for the declaration check: its protocol tag."""

    def __init__(self, tag: str) -> None:
        self.provider = tag


def test_the_adapters_own_tag_is_checked_in_preference_to_the_harnesss() -> None:
    """A harness naming the permitted protocol does not excuse an adapter that is another one.

    The declaration is checked against the tag the **adapter** sets, which is production code — a
    wrong value there also breaks `adapter_for` and the opaque-part replay filter — rather than
    against a test-only attribute beside it.
    """
    harness = _Harness("bedrock_converse", echoes_answered_model=False)
    with pytest.raises(AssertionError) as refusal:
        declared(harness, "echoes_answered_model", _Provider("openai_chat"))  # type: ignore[arg-type]
    assert "the adapter's own protocol tag" in str(refusal.value)
    assert "openai_chat" in str(refusal.value)


def test_the_adapters_own_tag_also_permits_it() -> None:
    harness = _Harness(None, echoes_answered_model=False)
    assert (
        declared(harness, "echoes_answered_model", _Provider("bedrock_converse"))  # type: ignore[arg-type]
        is False
    )


# --- the stream comparison is still about order ------------------------------------------------


def _stream(*events: StreamEvent) -> list[StreamEvent]:
    return list(events)


def test_argument_deltas_keep_their_place_relative_to_other_events() -> None:
    """Two streams that differ only in where the arguments were sent must not compare equal.

    Buffering a run until the call's end made these identical, so a protocol declaring itself
    non-verbatim could move argument data across any other event and still pass a test whose name
    promises the order.
    """
    before = _stream(
        ToolCallStart(id="a", name="weather"),
        ToolCallArgumentDelta(id="a", delta='{"city":"Lima"}'),
        TextDelta(text="x"),
        ToolCallEnd(id="a"),
    )
    after = _stream(
        ToolCallStart(id="a", name="weather"),
        TextDelta(text="x"),
        ToolCallArgumentDelta(id="a", delta='{"city":"Lima"}'),
        ToolCallEnd(id="a"),
    )
    assert _collapse_arguments(before) != _collapse_arguments(after)


def test_a_run_split_into_pieces_compares_equal_to_the_same_run_whole() -> None:
    """What the helper is for: the same arguments, in the same place, chunked differently."""
    pieces = _stream(
        ToolCallStart(id="a", name="weather"),
        ToolCallArgumentDelta(id="a", delta='{"city":'),
        ToolCallArgumentDelta(id="a", delta='"Lima"}'),
        ToolCallEnd(id="a"),
        UsageEvent(answered_model="m", input_tokens=1, output_tokens=1),
        StopEvent(reason="tool_call"),
    )
    whole = _stream(
        ToolCallStart(id="a", name="weather"),
        ToolCallArgumentDelta(id="a", delta=json.dumps({"city": "Lima"})),
        ToolCallEnd(id="a"),
        UsageEvent(answered_model="m", input_tokens=1, output_tokens=1),
        StopEvent(reason="tool_call"),
    )
    assert _collapse_arguments(pieces) == _collapse_arguments(whole)


def test_two_calls_streamed_at_once_compare_equal_whichever_fragment_came_first() -> None:
    """Deliberate, and the one place this comparison is **not** order-sensitive.

    A review round called interleaved calls a hole in the same family as the fix above. Measured, it
    is not: two concurrent calls accumulate independently by id, so which of them sent a fragment
    first changes neither call's arguments nor where either call started and ended — and those
    positions are preserved. Asserting an order here would pin something no consumer can read and
    no protocol promises. Recorded as a choice rather than left as a difference somebody re-finds.
    """

    def pair(first: str, second: str) -> list[StreamEvent]:
        cities = {"a": '{"city":"Lima"}', "b": '{"city":"Quito"}'}
        return _stream(
            ToolCallStart(id="a", name="weather"),
            ToolCallStart(id="b", name="weather"),
            ToolCallArgumentDelta(id=first, delta=cities[first]),
            ToolCallArgumentDelta(id=second, delta=cities[second]),
            ToolCallEnd(id="a"),
            ToolCallEnd(id="b"),
        )

    assert _collapse_arguments(pair("a", "b")) == _collapse_arguments(pair("b", "a"))


def test_a_delta_before_another_calls_end_is_not_the_same_as_after_it() -> None:
    """The case a confirming round found still open: ``ToolCallEnd`` flushed only its own call.

    ``end(B)`` is as much an "other event" as a text delta, so a run that sat before it must not
    compare equal to the same run sitting after it.
    """
    before = _stream(
        ToolCallArgumentDelta(id="a", delta='{"city":"Lima"}'),
        ToolCallEnd(id="b"),
        ToolCallEnd(id="a"),
    )
    after = _stream(
        ToolCallEnd(id="b"),
        ToolCallArgumentDelta(id="a", delta='{"city":"Lima"}'),
        ToolCallEnd(id="a"),
    )
    assert _collapse_arguments(before) != _collapse_arguments(after)


def test_a_calls_own_start_and_end_positions_are_preserved() -> None:
    """What makes the test above safe: moving a call's end does change the comparison."""
    early = _stream(
        ToolCallStart(id="a", name="weather"),
        ToolCallArgumentDelta(id="a", delta='{"city":"Lima"}'),
        ToolCallEnd(id="a"),
        StopEvent(reason="tool_call"),
    )
    late = _stream(
        ToolCallStart(id="a", name="weather"),
        ToolCallArgumentDelta(id="a", delta='{"city":"Lima"}'),
        StopEvent(reason="tool_call"),
        ToolCallEnd(id="a"),
    )
    assert _collapse_arguments(early) != _collapse_arguments(late)


def test_a_call_with_no_end_is_not_moved_to_the_end_of_the_stream() -> None:
    """An unterminated call used to be flushed last, after events that followed its arguments."""
    collapsed = _collapse_arguments(
        _stream(
            ToolCallStart(id="a", name="weather"),
            ToolCallArgumentDelta(id="a", delta='{"city":"Lima"}'),
            StopEvent(reason="other"),
        )
    )
    kinds = [type(e).__name__ for e in collapsed]
    assert kinds.index("_Arguments") < kinds.index("StopEvent")


# --- the spend-limit tests' month arithmetic ----------------------------------------------------
#
# A spend limit is per UTC day and per UTC month, and `ContractHarness` can only `advance(delta)`
# -- it cannot set an absolute instant. So the spend-limit tests read the service's clock and
# advance to a position in the month they choose, rather than inheriting whatever position the run
# date gave them. These two functions are that choice. They are checked here over every date in a
# five-year window, leap year included, because the fault they exist to prevent (#324) appeared on
# one day in thirty: a test that only ever runs against today's date cannot find it.

#: Every day from 2024 through 2028, as the UTC midnight instant: 1827 days, four Februaries of 28
#: or 29 days, and five December-to-January wraps.
_DAYS = [
    datetime(2024, 1, 1, tzinfo=UTC) + timedelta(days=n)
    for n in range((datetime(2029, 1, 1, tzinfo=UTC) - datetime(2024, 1, 1, tzinfo=UTC)).days)
]
#: A handful of times of day, so a helper that happens to work at midnight is not the only thing
#: measured. The targets are 00:00, which is what leaves a real harness's still-running clock a
#: day of slack to drift into.
_TIMES = (0, 7, 23)


def _moments():
    return (d.replace(hour=h) for d in _DAYS for h in _TIMES)


def test_mid_month_lands_on_the_tenth_with_room_on_both_sides() -> None:
    """What the pinned test needs: two days' advance from here never leaves the month.

    It advances a day twice, and the second one lands on the 12th. The 10th is the choice; the
    assertion is that the choice holds for every start date rather than for the day this ran.
    """
    for moment in _moments():
        target = _mid_month_after(moment)
        assert target > moment, moment
        assert (target.day, target.hour, target.minute, target.second) == (10, 0, 0, 0), moment
        for days in (1, 2):
            assert (target + timedelta(days=days)).month == target.month, (moment, days)


def test_month_end_lands_one_day_short_of_a_new_month() -> None:
    """What the rollover test needs: one day's advance from here always starts a new month.

    Whether that month runs to 28, 29, 30 or 31 days, and whether the new month is also a new
    year.
    """
    for moment in _moments():
        target = _month_end_after(moment)
        assert target > moment, moment
        assert (target.hour, target.minute, target.second) == (0, 0, 0), moment
        assert (target + timedelta(days=1)).day == 1, moment
        assert _month_start(target + timedelta(days=1)) == _next_month_start(target), moment


def test_december_rolls_the_year_over() -> None:
    """The arithmetic is month-plus-one, so the wrap is the case a replace() would get wrong."""
    assert _next_month_start(datetime(2026, 12, 31, 23, 59, tzinfo=UTC)) == datetime(
        2027, 1, 1, tzinfo=UTC
    )
    assert _mid_month_after(datetime(2026, 12, 31, tzinfo=UTC)) == datetime(2027, 1, 10, tzinfo=UTC)
    # The month after December is January, so its last day is the 31st -- in the next year.
    assert _month_end_after(datetime(2026, 12, 1, tzinfo=UTC)) == datetime(2027, 1, 31, tzinfo=UTC)
    # A leap February: 29 days, reached by the arithmetic rather than by a table of month lengths.
    assert _month_end_after(datetime(2028, 1, 15, tzinfo=UTC)) == datetime(2028, 2, 29, tzinfo=UTC)
    assert _month_end_after(datetime(2026, 1, 15, tzinfo=UTC)) == datetime(2026, 2, 28, tzinfo=UTC)


@pytest.mark.parametrize(
    "moment, expected",
    [
        (datetime(2026, 11, 30, 3, 0, tzinfo=UTC), datetime(2026, 12, 10, tzinfo=UTC)),
        (datetime(2026, 2, 28, tzinfo=UTC), datetime(2026, 3, 10, tzinfo=UTC)),
        (datetime(2026, 1, 1, tzinfo=UTC), datetime(2026, 2, 10, tzinfo=UTC)),
    ],
)
def test_the_dates_that_produced_the_defect_are_pinned_by_name(
    moment: datetime, expected: datetime
) -> None:
    """30 November 2026 is the date the suite failed on, and the fake's own start is 1 January."""
    assert _mid_month_after(moment) == expected
