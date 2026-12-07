# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""The broker's 401 rule on a connection route (M10 sections 3, 6 and 7, amended 2026-11-20,
oaf-runner#5): ``M10ConnectionAttentionSuite``.

What a 401 from a connection route's upstream means is the route's ``auth``. On ``api_key`` it is an
ordinary answer. On ``oauth`` the broker asks ``M05.request_token_refresh`` once per connection per
run and acts on that one answer: ``refreshed`` retries the one request once with the new credential;
``failed`` answers 409 ``broker.connection_needs_attention`` and reports nothing; ``already_asked``,
a second 401, or any 401 once the run's refresh is spent reports ``revoked`` once and answers 409.
After either 409 every later request on the connection's routes is refused before anything is
forwarded. A request body over 64 KiB is not retried, and its 401 marks nothing.

The contract places these seven names in the Broker suite; they are a suite of their own here, as
the system free routes' names are (oaf-kernel#245), so a harness adds only the steps the rule needs.
It runs against ``FakeBroker`` over ``FakeToolsInternal``
(``tests/contract/test_m10_oauth_401_fake.py``) and, in ``oaf-runner``, against the real broker with
an M05 that answers as ``oaf-api`` does.
"""

from collections.abc import Sequence
from typing import Literal, Protocol

from oaf_kernel.contracts.m10_runner import OAUTH_RETRY_BODY_MAX_BYTES
from oaf_kernel.testing.harness import ContractHarness, ContractSuite, register_suite
from oaf_kernel.testing.m10_runner import Answer, BrokerRun, Forwarded

__all__ = [
    "CONNECTION_ATTENTION_SECTION_7",
    "M10ConnectionAttentionHarness",
    "M10ConnectionAttentionSuite",
    "UPSTREAM_401_BODY",
]

#: The names this suite holds (M10 section 7, amended 2026-11-20, oaf-runner#5).
CONNECTION_ATTENTION_SECTION_7 = (
    "test_oauth_route_401_asks_one_refresh_and_retries_once",
    "test_api_key_route_401_is_an_ordinary_answer",
    "test_oauth_route_401_after_a_refresh_marks_needs_attention_and_refuses_409",
    "test_oauth_route_refresh_failure_refuses_409_and_reports_nothing",
    "test_marked_connection_refuses_every_later_call_in_the_run_before_upstream",
    "test_one_refresh_and_one_report_per_connection_per_run_however_many_401s",
    "test_oversize_body_on_an_oauth_route_is_not_retried_and_marks_nothing",
)

#: What a scripted 401 carries from the upstream: never in a 409 the broker answers.
UPSTREAM_401_BODY = b'{"error":"invalid_token","detail":"upstream-401-planted"}'
_NEEDS_ATTENTION = "broker.connection_needs_attention"
_PATH = "/v1/items"


class M10ConnectionAttentionHarness(ContractHarness, Protocol):
    """``retry_body_max`` is the request body the broker buffers for the one retry (the contract's
    64 KiB for a real broker). ``connection_run`` gives a fresh run whose box is bound to **two**
    routes of **one** connection (``run.routes``), each admitting ``GET`` and ``POST`` on
    ``/v1/items``, with the given ``auth``; the upstream answers 200 unless scripted, and M05
    answers a refresh ``refreshed`` unless scripted. Every count is for that run's connection."""

    retry_body_max: int

    async def connection_run(self, auth: Literal["oauth", "api_key"]) -> BrokerRun: ...

    async def call(
        self, run: BrokerRun, route: str, *, method: str = "GET", body: bytes = b""
    ) -> Answer:
        """A box request on ``/c/<route>/v1/items`` with the run's broker token."""
        ...

    async def script_upstream_status(
        self, run: BrokerRun, route: str, status: int, *, times: int = 1
    ) -> None:
        """The route's next ``times`` upstream answers are ``status``, with ``UPSTREAM_401_BODY``
        and a ``www-authenticate`` header."""
        ...

    async def script_refresh_outcome(
        self, run: BrokerRun, outcome: Literal["refreshed", "failed"]
    ) -> None:
        """What the provider answers M05's refresh for the run's connection."""
        ...

    async def asked_by_an_earlier_box(self, run: BrokerRun) -> None:
        """An earlier box of the same run already asked M05 for the refresh (M05's
        ``last_refresh_run`` names the run), and this broker never saw it."""
        ...

    async def refresh_asks(self, run: BrokerRun) -> int:
        """How many times the broker called ``M05.request_token_refresh`` for the connection."""
        ...

    async def reports(self, run: BrokerRun) -> list[str]:
        """The reason codes of the broker's ``M05.report_connection_needs_attention`` calls."""
        ...

    async def needs_attention_events(self, run: BrokerRun) -> int:
        """How many ``tools.connection.needs_attention`` events M05 emitted for the connection."""
        ...

    async def forwarded(self, run: BrokerRun, route: str) -> list[Forwarded]:
        """Every request the route's upstream received, in order."""
        ...


def _ok(answer: Answer) -> None:
    assert (answer.status, answer.code) == (200, None), (answer.status, answer.code)


def _needs_attention(answer: Answer) -> None:
    assert (answer.status, answer.code) == (409, _NEEDS_ATTENTION), (answer.status, answer.code)
    # No upstream body and no upstream header (section 3).
    assert b"upstream-401-planted" not in answer.body
    assert "www-authenticate" not in answer.header_names


def _injected(forwarded: Forwarded) -> str:
    values = forwarded.header_values("authorization")
    assert len(values) == 1, "one injected credential"
    return values[0]


async def _marked_run(harness: M10ConnectionAttentionHarness) -> BrokerRun:
    run = await harness.connection_run("oauth")
    await harness.script_upstream_status(run, run.routes[0], 401, times=2)
    _needs_attention(await harness.call(run, run.routes[0]))
    return run


@register_suite
class M10ConnectionAttentionSuite(ContractSuite):
    """M10 section 7, the 401 rule on a connection route (oaf-runner#5). ``harness`` is an
    ``M10ConnectionAttentionHarness``."""

    async def test_oauth_route_401_asks_one_refresh_and_retries_once(
        self, harness: M10ConnectionAttentionHarness
    ) -> None:
        run = await harness.connection_run("oauth")
        route = run.routes[0]
        await harness.script_upstream_status(run, route, 401)
        body = b'{"to":"someone@example.test"}'
        _ok(await harness.call(run, route, method="POST", body=body))
        first, retry = await harness.forwarded(run, route)
        # The one request, replayed once, whole, with the credential the refresh stored.
        assert (first.method, first.path, first.body) == (retry.method, retry.path, retry.body)
        assert retry.body == body
        assert _injected(first) != _injected(retry)
        assert await harness.refresh_asks(run) == 1
        assert await harness.reports(run) == []
        assert await harness.needs_attention_events(run) == 0
        # The next call carries the new credential and asks nothing.
        _ok(await harness.call(run, route))
        assert _injected((await harness.forwarded(run, route))[-1]) == _injected(retry)
        assert await harness.refresh_asks(run) == 1

    async def test_api_key_route_401_is_an_ordinary_answer(
        self, harness: M10ConnectionAttentionHarness
    ) -> None:
        """The negative control of the whole rule: the same scripted 401 on the other value of
        ``auth`` changes nothing and marks nothing."""
        run = await harness.connection_run("api_key")
        route = run.routes[0]
        await harness.script_upstream_status(run, route, 401, times=3)
        for _ in range(3):
            answer = await harness.call(run, route)
            assert (answer.status, answer.code) == (401, None)  # the upstream's own answer
            assert b"upstream-401-planted" in answer.body
        assert len(await harness.forwarded(run, route)) == 3  # never retried
        assert await harness.refresh_asks(run) == 0
        assert await harness.reports(run) == []
        assert await harness.needs_attention_events(run) == 0
        _ok(await harness.call(run, route))  # not marked: the next call goes through
        _ok(await harness.call(run, run.routes[1]))

    async def test_oauth_route_401_after_a_refresh_marks_needs_attention_and_refuses_409(
        self, harness: M10ConnectionAttentionHarness
    ) -> None:
        run = await _marked_run(harness)
        assert len(await harness.forwarded(run, run.routes[0])) == 2  # the request and one retry
        assert await harness.refresh_asks(run) == 1
        assert await harness.reports(run) == ["revoked"]
        assert await harness.needs_attention_events(run) == 1

    async def test_oauth_route_refresh_failure_refuses_409_and_reports_nothing(
        self, harness: M10ConnectionAttentionHarness
    ) -> None:
        run = await harness.connection_run("oauth")
        route = run.routes[0]
        await harness.script_refresh_outcome(run, "failed")
        await harness.script_upstream_status(run, route, 401)
        _needs_attention(await harness.call(run, route))
        assert len(await harness.forwarded(run, route)) == 1  # nothing to retry with
        assert await harness.refresh_asks(run) == 1
        # One reporter per reason: M05 marked refresh_failed and emitted the one event.
        assert await harness.reports(run) == []
        assert await harness.needs_attention_events(run) == 1
        later = await harness.call(run, route)
        _needs_attention(later)
        assert later.upstream_called is False
        assert await harness.refresh_asks(run) == 1

    async def test_marked_connection_refuses_every_later_call_in_the_run_before_upstream(
        self, harness: M10ConnectionAttentionHarness
    ) -> None:
        run = await _marked_run(harness)
        seen = {route: len(await harness.forwarded(run, route)) for route in run.routes}
        for route in run.routes:  # either of the connection's routes
            for method, body in (("GET", b""), ("POST", b'{"planted":1}')):
                answer = await harness.call(run, route, method=method, body=body)
                _needs_attention(answer)
                assert (answer.body_read, answer.upstream_called) == (False, False)
        assert {route: len(await harness.forwarded(run, route)) for route in run.routes} == seen
        assert await harness.refresh_asks(run) == 1
        assert await harness.reports(run) == ["revoked"]
        # Its place in the refusal order: after path and method, so a request no route admits is
        # still that refusal.
        refused = await harness.call(run, run.routes[1], method="DELETE")
        assert (refused.status, refused.code) == (403, "broker.path_refused")
        # Another run of the same connection is not marked by this run's mark.
        other = await harness.connection_run("oauth")
        _ok(await harness.call(other, other.routes[0]))

    async def test_one_refresh_and_one_report_per_connection_per_run_however_many_401s(
        self, harness: M10ConnectionAttentionHarness
    ) -> None:
        run = await harness.connection_run("oauth")
        first, second = run.routes
        await harness.script_upstream_status(run, first, 401)
        _ok(await harness.call(run, first))  # refreshed and retried
        # The budget is the connection's, not the route's: a 401 on its other route now is
        # revoked, with no second refresh.
        await harness.script_upstream_status(run, second, 401, times=5)
        _needs_attention(await harness.call(run, second))
        assert len(await harness.forwarded(run, second)) == 1
        for _ in range(5):
            _needs_attention(await harness.call(run, first))
            _needs_attention(await harness.call(run, second))
        assert await harness.refresh_asks(run) == 1
        assert await harness.reports(run) == ["revoked"]
        assert await harness.needs_attention_events(run) == 1
        # M05's durable bound: an earlier box of the run spent the ask, so this broker's first 401
        # is answered already_asked -- revoked, reported once, no retry.
        again = await harness.connection_run("oauth")
        await harness.asked_by_an_earlier_box(again)
        await harness.script_upstream_status(again, again.routes[0], 401, times=3)
        _needs_attention(await harness.call(again, again.routes[0]))
        _needs_attention(await harness.call(again, again.routes[0]))
        assert len(await harness.forwarded(again, again.routes[0])) == 1
        assert await harness.refresh_asks(again) == 1
        assert await harness.reports(again) == ["revoked"]

    async def test_oversize_body_on_an_oauth_route_is_not_retried_and_marks_nothing(
        self, harness: M10ConnectionAttentionHarness
    ) -> None:
        if harness.kind != "fake":
            assert harness.retry_body_max == OAUTH_RETRY_BODY_MAX_BYTES
        cap = harness.retry_body_max
        # One byte over: the 401 is the answer, the refresh is still asked, nothing is marked.
        run = await harness.connection_run("oauth")
        route = run.routes[0]
        await harness.script_upstream_status(run, route, 401)
        answer = await harness.call(run, route, method="POST", body=b"x" * (cap + 1))
        assert (answer.status, answer.code) == (401, None)
        sent: Sequence[Forwarded] = await harness.forwarded(run, route)
        assert len(sent) == 1
        assert await harness.refresh_asks(run) == 1
        assert await harness.reports(run) == []
        assert await harness.needs_attention_events(run) == 0
        _ok(await harness.call(run, route))  # the next call carries the refreshed credential
        assert _injected((await harness.forwarded(run, route))[-1]) != _injected(sent[0])
        # Exactly at the cap: retried.
        at = await harness.connection_run("oauth")
        await harness.script_upstream_status(at, at.routes[0], 401)
        _ok(await harness.call(at, at.routes[0], method="POST", body=b"x" * cap))
        assert len(await harness.forwarded(at, at.routes[0])) == 2
        # Over the cap, a spent budget is decided without a retry: 409 and the revoked report.
        await harness.script_upstream_status(run, route, 401)
        _needs_attention(await harness.call(run, route, method="POST", body=b"x" * (cap + 1)))
        assert await harness.reports(run) == ["revoked"]
