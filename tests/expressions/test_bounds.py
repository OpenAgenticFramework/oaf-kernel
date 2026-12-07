# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""Each bound of Gaps G3 (P4S-2) exceeded once: expression.limit_exceeded, naming the bound."""

import logging
import sys
import time

import pytest

from oaf_kernel.expressions import DEFAULT_BOUNDS, Bounds, ExpressionError, engine

from .helpers import scope


def _refused(lib, text, item=None, bounds=DEFAULT_BOUNDS):
    with pytest.raises(ExpressionError) as e:
        lib.evaluate(lib.parse(text, bounds), scope(item=item or {}), bounds)
    return e.value


def test_default_bounds_are_the_contracts():
    assert DEFAULT_BOUNDS == Bounds(
        max_length=4096,
        max_depth=32,
        max_cost=100_000,
        max_wall_ms=100,
        max_string_bytes=1_048_576,
        max_list_elements=10_000,
    )


@pytest.mark.parametrize(
    ("text", "bound"),
    [('"' + "a" * 4095 + '"', "max_length"), ("(" * 33 + "1" + ")" * 33, "max_depth")],
)
def test_text_bounds_are_checked_before_the_parser(lib, monkeypatch, text, bound):
    def parser_reached(*_a, **_k):
        raise AssertionError("the implementation's parser saw an over-bound text")

    monkeypatch.setattr(engine, "compiled", parser_reached)
    with pytest.raises(ExpressionError) as e:
        lib.parse(text)
    assert e.value.code == "expression.limit_exceeded"
    assert e.value.problem.params == {"bound": bound}


def test_text_at_the_bounds_is_accepted(lib):
    assert lib.evaluate(lib.parse("(" * 32 + "1" + ")" * 32), scope()) == 1
    text = '"' + "a" * 4087 + '".size()'
    assert len(text) == 4096 and lib.evaluate(lib.parse(text), scope()) == 4087


# The clock lifted, so the iteration budget is the only bound that can fire: with the default
# 100 ms the two race and the winner is the host's (oaf-kernel#251).
_BUDGET_ONLY = Bounds(max_wall_ms=20_000)


def test_bounds_exceeded_is_limit_exceeded_with_plain_message(lib):
    cases = [
        ('"' + "a" * 4095 + '"', {}, "max_length", DEFAULT_BOUNDS),
        ("(" * 33 + "1" + ")" * 33, {}, "max_depth", DEFAULT_BOUNDS),
        (
            "item.l.map(x, item.l.map(y, x)).size()",
            {"l": list(range(400))},
            "max_cost",
            _BUDGET_ONLY,
        ),
        ("item.s + item.s", {"s": "a" * 524_289}, "max_string_bytes", DEFAULT_BOUNDS),
        ("item.l + [1.0]", {"l": list(range(10_000))}, "max_list_elements", DEFAULT_BOUNDS),
    ]
    for text, item, bound, bounds in cases:
        err = _refused(lib, text, item, bounds)
        assert err.code == "expression.limit_exceeded", text[:40]
        assert err.problem.params == {"bound": bound}
        message = str(err)
        assert message.endswith(".") and message[0].isupper()
        assert "INTERNAL" not in message and "budget" not in message.lower()


def test_wall_clock_kills_a_slow_evaluation(lib, pool):
    # 4,000 iterations stay inside the iteration budget, but each scans a 1 MB text: seconds of
    # work that only the wall clock stops.
    item = {"l": list(range(4000)), "s": "a" * 1_000_000}
    s = scope(item=item)
    lib.evaluate(lib.parse("item.l.size()"), s)
    kills = pool.kills
    t0 = time.perf_counter()
    with pytest.raises(ExpressionError) as e:
        lib.evaluate(lib.parse('item.l.map(x, item.s.matches("b")).size()'), s)
    elapsed = time.perf_counter() - t0
    assert e.value.code == "expression.limit_exceeded"
    # The clock, not the cost budget: "does too much work" is for max_cost alone (oaf-kernel#251).
    assert e.value.problem.params == {"bound": "max_wall_ms"}
    assert str(e.value) == "The expression took longer than 100 ms."
    assert elapsed < 1.0
    assert pool.kills == kills + 1
    assert lib.evaluate(lib.parse("item.l.size()"), s) == 4000  # a fresh worker took over


def test_the_cost_budget_is_the_only_max_cost(lib):
    # The iteration budget is the one bound that is about the expression doing too much work, and
    # it keeps both the name and the sentence that say so. The clock is lifted here, so the budget
    # is the only bound that can fire: under the default 100 ms this expression reports the budget
    # on an idle box and the clock on a loaded one, which is the whole point of naming them apart.
    err = _refused(
        lib, "item.l.map(x, item.l.map(y, x)).size()", {"l": list(range(400))}, _BUDGET_ONLY
    )
    assert err.problem.params == {"bound": "max_cost"}
    assert str(err) == "The expression does too much work."


def test_smaller_bounds_are_honoured(lib):
    def bound(text, **kw):
        return _refused(lib, text, bounds=Bounds(**kw)).problem.params["bound"]

    assert bound("[1, 2, 3, 4]", max_list_elements=3) == "max_list_elements"
    assert bound('"abcde"', max_string_bytes=4) == "max_string_bytes"
    assert bound("1+1+1+1+1+1", max_length=10) == "max_length"
    assert bound("((([1])))", max_depth=2) == "max_depth"


def test_function_results_are_bounded(lib):
    small = Bounds(max_list_elements=3)
    err = _refused(lib, 'item.s.split(",")', {"s": "a,b,c,d"}, small)
    assert err.problem.params == {"bound": "max_list_elements"}
    err = _refused(lib, "item.s.upper()", {"s": "a" * 600_000 + "ß" * 300_000})
    assert err.problem.params == {"bound": "max_string_bytes"}


def test_plus_chain_past_the_parser_limit_is_refused_before_running(lib):
    with pytest.raises(ExpressionError) as e:
        lib.parse(" + ".join(["item.a"] * 60))
    assert e.value.code == "expression.limit_exceeded"
    assert e.value.problem.params == {"bound": "max_depth"}


def test_max_cost_below_the_fixed_budget_is_refused():
    from pydantic import ValidationError

    with pytest.raises(ValidationError) as e:
        Bounds(max_cost=99_999)
    assert "fixed at 10,000 iterations" in str(e.value)
    assert Bounds(max_cost=100_000).max_cost == 100_000


@pytest.mark.skipif(not sys.platform.startswith("linux"), reason="RLIMIT_AS is enforced on Linux")
def test_oversized_intermediate_is_stopped_by_the_memory_allowance(lib, pool):
    # 3,000 strings of 800 KB, about 2.4 GB, built only as an intermediate: the result is a
    # number, so no result check sees it. The wall clock is lifted so only memory can stop it.
    s = scope(item={"l": list(range(3000)), "s": "a" * 400_000})
    with pytest.raises(ExpressionError) as e:
        lib.evaluate(
            lib.parse("item.l.map(x, item.s + item.s).size()"), s, Bounds(max_wall_ms=20_000)
        )
    assert e.value.code == "expression.limit_exceeded"
    assert e.value.problem.params == {"bound": "max_string_bytes"}
    assert lib.evaluate(lib.parse("item.l.size()"), s) == 3000  # the allowance is lifted again


def test_worker_enforces_the_clock_itself(lib, pool, monkeypatch, caplog):
    # The caller waits 5 s past the deadline, as a descheduled caller would: the worker's own
    # timer still ends the evaluation at max_wall_ms.
    from oaf_kernel.expressions import worker

    monkeypatch.setattr(worker, "PARENT_GRACE_S", 5.0)
    s = scope(item={"l": list(range(4000)), "s": "a" * 1_000_000})
    lib.evaluate(lib.parse("item.l.size()"), s)
    kills = pool.kills
    t0 = time.perf_counter()
    with caplog.at_level(logging.WARNING, logger=worker.__name__):
        with pytest.raises(ExpressionError) as e:
            lib.evaluate(lib.parse('item.l.map(x, item.s.matches("b")).size()'), s)
    assert time.perf_counter() - t0 < 1.0
    assert e.value.problem.params == {"bound": "max_wall_ms"}
    assert pool.kills == kills + 1
    # The log says which of the clock's three paths this was.
    assert any("own timer" in r.getMessage() for r in caplog.records), caplog.text


def test_a_caller_that_never_reads_an_answer_reports_the_clock(lib, pool, monkeypatch, caplog):
    # The first clock path: the worker answered, the caller did not get to its read in time.
    from oaf_kernel.expressions import worker

    s = scope(item={"a": 1})
    lib.evaluate(lib.parse("item.a"), s)  # the scope is loaded
    real_read = worker._Worker.read

    def never_reads_the_answer(self, deadline):
        answer = real_read(self, deadline)
        if answer.get("s") in ("ok", "err"):
            raise worker._Timeout()
        return answer

    monkeypatch.setattr(worker._Worker, "read", never_reads_the_answer)
    kills = pool.kills
    with caplog.at_level(logging.WARNING, logger=worker.__name__):
        with pytest.raises(ExpressionError) as e:
            lib.evaluate(lib.parse("item.a + 1"), s)
    assert e.value.code == "expression.limit_exceeded"
    assert e.value.problem.params == {"bound": "max_wall_ms"}
    assert str(e.value) == "The expression took longer than 100 ms."
    assert pool.kills == kills + 1
    assert any("no answer" in r.getMessage() for r in caplog.records), caplog.text


def test_a_worker_killed_from_outside_names_its_returncode_in_the_log(
    lib, pool, monkeypatch, caplog
):
    # The third clock path's other half: the worker ended without answering and without its own
    # timer firing. The node error is the clock either way; the log says it was a signal.
    from oaf_kernel.expressions import worker

    s = scope(item={"a": 1})
    lib.evaluate(lib.parse("item.a"), s)
    real_read = worker._Worker.read

    def killed_mid_evaluation(self, deadline):
        answer = real_read(self, deadline)
        if answer.get("s") == "loaded":
            return answer
        self.proc.kill()
        raise worker._Died()

    monkeypatch.setattr(worker._Worker, "read", killed_mid_evaluation)
    kills = pool.kills
    with caplog.at_level(logging.WARNING, logger=worker.__name__):
        with pytest.raises(ExpressionError) as e:
            lib.evaluate(lib.parse("item.a + 1"), s)
    assert e.value.problem.params == {"bound": "max_wall_ms"}
    assert pool.kills == kills + 1
    assert any("returncode" in r.getMessage() for r in caplog.records), caplog.text


def test_answer_read_after_the_deadline_is_discarded(lib, monkeypatch, caplog):
    from oaf_kernel.expressions import worker

    s = scope(item={"a": 1})
    lib.evaluate(lib.parse("item.a"), s)
    real_read = worker._Worker.read
    calls = {"n": 0}

    def late_read(self, deadline):
        answer = real_read(self, deadline)
        calls["n"] += 1
        if answer.get("s") in ("ok", "err"):
            # The answer was on time; the caller read it past the deadline and its grace.
            time.sleep(worker.PARENT_GRACE_S + 0.2)
        return answer

    monkeypatch.setattr(worker._Worker, "read", late_read)
    with caplog.at_level(logging.WARNING, logger=worker.__name__):
        with pytest.raises(ExpressionError) as e:
            lib.evaluate(lib.parse("item.a + 1"), s)
    assert e.value.problem.params == {"bound": "max_wall_ms"} and calls["n"] >= 2
    # The one case where a correct answer was thrown away is not silent (oaf-kernel#251).
    discarded = [r.getMessage() for r in caplog.records if "discarded" in r.getMessage()]
    assert discarded and "successful" in discarded[0], caplog.text


def test_the_caller_waits_out_ordinary_descheduling(lib, monkeypatch):
    # Inside the grace the same answer is returned, not discarded: a caller that was merely late
    # to its read must not fail an evaluation the worker completed on time (oaf-kernel#251).
    from oaf_kernel.expressions import worker

    assert worker.PARENT_GRACE_S > 0.0
    s = scope(item={"a": 1})
    lib.evaluate(lib.parse("item.a"), s)
    real_read = worker._Worker.read

    def slightly_late_read(self, deadline):
        answer = real_read(self, deadline)
        if answer.get("s") in ("ok", "err"):
            time.sleep(worker.PARENT_GRACE_S / 2)
        return answer

    monkeypatch.setattr(worker._Worker, "read", slightly_late_read)
    assert lib.evaluate(lib.parse("item.a + 1"), s) == 2.0


def test_plain_text_render_is_bounded(lib):
    with pytest.raises(ExpressionError) as e:
        lib.render("x" * 4097, scope())
    assert e.value.problem.params == {"bound": "max_length"}
    with pytest.raises(ExpressionError) as e:
        lib.render("ññññ", scope(), Bounds(max_string_bytes=6))
    assert e.value.problem.params == {"bound": "max_string_bytes"}
    assert lib.render("plain (text) [ok]", scope()) == "plain (text) [ok]"
