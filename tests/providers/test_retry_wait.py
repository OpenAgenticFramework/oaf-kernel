# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""The wait between two attempts of one retried call (oaf-kernel#262).

ADR 0001 rule 6 bounds the *count* of attempts and says nothing about the time between them, and
there was none: every retry loop in ``_adapter`` resumed with a bare ``continue``, so three attempts
left within milliseconds of each other. Against a 429 that is worse than not retrying, because the
attempts are spent before the limit they are waiting on can clear.

**Nothing here really sleeps.** ``sleep_for`` and ``jitter`` are module functions precisely so a
test can replace them: the waits are read out of a list, so what is asserted is the decision this
layer made, not how long a test took. A test that slept for real would prove the same thing and
spend 6 seconds of the suite doing it.
"""

import sys
from typing import Any

import pytest
from pydantic import SecretStr

from oaf_kernel.errors import ApiError
from oaf_kernel.providers import _adapter, bedrock_converse
from oaf_kernel.providers.registry import adapter_for
from oaf_kernel.providers.types import ChatResponse, Message, TextPart
from providers.conftest import PROTOCOLS, minimal_request
from providers.harness import BEDROCK_CREDENTIAL
from providers.replay import Refusal, ReplayServer

SECRET = SecretStr("sk_a_very_distinctive_secret_value")


def credential(protocol: str) -> SecretStr:
    return BEDROCK_CREDENTIAL if protocol == "bedrock_converse" else SECRET


def answer() -> ChatResponse:
    return ChatResponse(
        answered_model="fixture-chat",
        message=Message(role="assistant", parts=[TextPart(text="hi")]),
        stop_reason="end",
        input_tokens=11,
        output_tokens=7,
    )


@pytest.fixture
def waits(monkeypatch: pytest.MonkeyPatch) -> list[float]:
    """Every wait this layer decided on, in order, with none of them actually taken.

    ``jitter`` is pinned to 1.0 as well: a test that asserted a jittered number would be asserting
    ``random``, and one that asserted a *range* would pass for a backoff that never grows.
    """
    taken: list[float] = []

    async def record(seconds: float) -> None:
        taken.append(seconds)

    # **Patched in every module that holds the name, and the list is derived.**
    # ``from _adapter import sleep_for`` binds a second name in the importing module, and patching
    # only ``_adapter`` leaves that one pointing at the real function. Measured: the Titan per-text
    # retry really did wait, and this fixture saw nothing, so the test read as "the loop does not
    # wait" while the code was right -- the instrument was blind, which is the direction that gets
    # a working fix reverted.
    #
    # Walking ``sys.modules`` rather than naming the modules is the point: a fifth adapter that
    # imports ``sleep_for`` is covered the day it does, and nobody has to remember this.
    # **The originals are captured before the loop starts.** Comparing against
    # ``getattr(_adapter, attribute)`` inside the loop compares against a value the loop itself has
    # already replaced: ``_adapter`` is patched first, so every later module's binding no longer
    # matches and is skipped. Measured -- the Bedrock per-text retry made its two wire calls and
    # waited, and this fixture recorded nothing, which read as "the loop does not wait".
    originals = {name: getattr(_adapter, name) for name in ("sleep_for", "jitter")}
    replacements = {"sleep_for": record, "jitter": lambda: 1.0}
    patched: list[str] = []
    for module in list(sys.modules.values()):
        if not getattr(module, "__name__", "").startswith("oaf_kernel.providers"):
            continue
        for attribute, original in originals.items():
            if getattr(module, attribute, None) is original:
                monkeypatch.setattr(module, attribute, replacements[attribute])
                patched.append(f"{module.__name__}.{attribute}")
    # Both names in ``_adapter``, and every module that imported either of them. Asserted because a
    # fixture that silently patches nothing reports "it never waited" about code that waited.
    assert "oaf_kernel.providers._adapter.sleep_for" in patched, patched
    assert "oaf_kernel.providers.bedrock_converse.sleep_for" in patched, patched
    return taken


# --- what the provider asked for -------------------------------------------------------------


async def test_a_retry_after_is_waited_before_the_next_attempt(
    waits: list[float], replay_factory: list[ReplayServer]
) -> None:
    """A 429 carrying ``Retry-After: 2`` waits two seconds, then succeeds on the second attempt."""
    server = ReplayServer("openai_chat", [Refusal(429, {"retry-after": "2"}), answer()])
    replay_factory.append(server)
    adapter = adapter_for("openai_chat", f"{server.url}/c/con_test", SECRET)
    response = await adapter.chat(minimal_request())
    assert response.answered_model == "fixture-chat"
    assert waits == [2.0], "the provider named 2 seconds and this layer did not wait it"
    assert len(server.paths) == 2


async def test_a_retry_after_past_the_cap_refuses_instead_of_sleeping(
    waits: list[float], replay_factory: list[ReplayServer]
) -> None:
    """``Retry-After: 3600`` raises at once: no sleep, and no second attempt.

    The two halves matter separately. Sleeping a capped 5 s and then attempting anyway would spend
    the wait and the call to be refused again; and waiting the full hour would park a run inside one
    ``chat`` call, in a caller whose own bound is 1200 s and cannot see this one.
    """
    server = ReplayServer("openai_chat", [Refusal(429, {"retry-after": "3600"}), answer()])
    replay_factory.append(server)
    adapter = adapter_for("openai_chat", f"{server.url}/c/con_test", SECRET)
    with pytest.raises(ApiError) as raised:
        await adapter.chat(minimal_request())
    assert raised.value.code == "llm.rate_limited"
    assert raised.value.status == 429
    assert waits == [], "slept for a wait it had already decided was too long"
    assert len(server.paths) == 1, "attempted again after a wait it refused to take"


async def test_the_waits_stop_once_the_budget_is_spent(
    waits: list[float], replay_factory: list[ReplayServer]
) -> None:
    """Two refusals asking 3 s each: the first is waited, the second would pass the 5 s cap.

    So the cap bounds the *total* a single call may add, not each wait on its own -- three
    individually-allowed waits of 3 s would otherwise be 9 seconds inside one call.
    """
    script: list[Any] = [Refusal(429, {"retry-after": "3"})] * 3
    server = ReplayServer("openai_chat", script)
    replay_factory.append(server)
    adapter = adapter_for("openai_chat", f"{server.url}/c/con_test", SECRET)
    with pytest.raises(ApiError) as raised:
        await adapter.chat(minimal_request())
    assert raised.value.code == "llm.rate_limited"
    assert waits == [3.0]
    assert sum(waits) <= _adapter.RETRY_WAIT_CAP_S
    assert len(server.paths) == 2, "a third attempt would have been after an unwaited budget"


# --- and when it asked for nothing -----------------------------------------------------------


async def test_without_a_retry_after_the_backoff_grows(
    waits: list[float], replay_factory: list[ReplayServer]
) -> None:
    """Three 503s with no header: 0.25 s then 0.5 s, and **no wait after the last attempt**.

    Two attempts' worth of waiting for three attempts is the whole of it: a wait after the final
    attempt is time spent before raising, which nothing is waiting for.
    """
    server = ReplayServer("openai_chat", [503, 503, 503])
    replay_factory.append(server)
    adapter = adapter_for("openai_chat", f"{server.url}/c/con_test", SECRET)
    with pytest.raises(ApiError) as raised:
        await adapter.chat(minimal_request())
    assert raised.value.code == "llm.provider_unavailable"
    assert waits == [0.25, 0.5], "the backoff does not grow, or it waited after the last attempt"
    assert len(server.paths) == 3


async def test_jitter_never_brings_a_retry_forward() -> None:
    """``jitter`` spreads retries out; below 1 it would make the backoff shorter than its base.

    Asserted over the real function rather than a patched one, because this is a claim about the
    function a fleet of boxes actually runs.
    """
    seen = {_adapter.jitter() for _ in range(500)}
    assert min(seen) >= 1.0
    assert max(seen) <= 1.0 + _adapter.JITTER_FRACTION
    assert len(seen) > 1, "a constant jitter does not spread anything"


# --- the header itself -------------------------------------------------------------------------


def test_retry_after_reads_both_forms_and_refuses_what_is_not_a_duration() -> None:
    """Delta-seconds and an HTTP date, and ``None`` -- never ``0.0`` -- for anything that is not a
    duration at all.

    The one case that is ``0.0`` rather than ``None`` is an HTTP **date** already past, and the two
    differ for a reason: a past date is a time the provider named and which has arrived, so no wait
    is what it asked for. ``-5`` is not a time anybody named.

    ``0.0`` would say the provider asked for no wait, which is a claim about the provider. ``None``
    says this layer could not tell and the caller should use its own backoff. Only the second is
    true of a header nobody could parse, and the distinction is the same one that stopped an
    unmapped status reading as a request validation (#260).
    """
    from datetime import UTC, datetime, timedelta
    from email.utils import format_datetime

    assert _adapter.retry_after_seconds("2") == 2.0
    # Accepted deliberately: not strictly delta-seconds either, but an unambiguous positive
    # duration, and providers send them. Liberal, not wrong -- unlike a negative.
    assert _adapter.retry_after_seconds(" 2.5 ") == 2.5
    assert _adapter.retry_after_seconds("-5") is None, (
        "a negative delta-seconds is malformed, and 0.0 would assert the provider asked for no "
        "wait -- an immediate retry, which is the one thing a rate limit must not get"
    )
    assert _adapter.retry_after_seconds(None) is None
    assert _adapter.retry_after_seconds("") is None
    assert _adapter.retry_after_seconds("soon") is None
    assert _adapter.retry_after_seconds("inf") is None, "unbounded is not a duration"
    assert _adapter.retry_after_seconds("nan") is None

    future = _adapter.retry_after_seconds(
        format_datetime(datetime.now(UTC) + timedelta(seconds=30))
    )
    assert future is not None and 25.0 <= future <= 31.0
    past = _adapter.retry_after_seconds(format_datetime(datetime.now(UTC) - timedelta(hours=1)))
    assert past == 0.0, "a date already past is no wait, never a negative one"


def test_response_retry_after_never_reads_the_request() -> None:
    """It reads the response's headers and nothing else.

    A vendor exception is a live handle to the request, and the request's headers hold the
    credential. The control is an object whose *request* carries a ``retry-after`` and whose
    response does not: a reader that walked one attribute further would return 99.
    """

    class Headers:
        def __init__(self, **values: str) -> None:
            self._values = values

        def get(self, key: str) -> str | None:
            return self._values.get(key)

    class Response:
        headers = Headers(**{"retry-after": "7"})

    class Trap:
        """Reading this at all is the defect, so reading it fails the test rather than passing it.

        The first version of this test gave the request ordinary headers carrying ``99``, and would
        have passed for an implementation that read ``exc.request.headers["authorization"]`` first
        and then returned the response's 7. A round named that: an absence cannot be asserted by
        putting a different value where the secret is -- the access itself has to be what breaks.
        """

        def __getattr__(self, name: str) -> object:
            raise AssertionError(f"the request was read: .{name}")

    class Exc(Exception):
        response = Response()
        request = Trap()

    assert _adapter.response_retry_after(Exc()) == 7.0

    class NoHeaders(Exception):
        response = object()

    assert _adapter.response_retry_after(NoHeaders()) is None
    assert _adapter.response_retry_after(Exception()) is None


# --- every adapter, and the stream and the batch ----------------------------------------------


@pytest.mark.parametrize("protocol", PROTOCOLS)
async def test_every_adapter_waits_between_attempts(
    protocol: str, waits: list[float], replay_factory: list[ReplayServer]
) -> None:
    """Whatever the protocol, two attempts are not back to back.

    Parametrised over the shared ``PROTOCOLS`` and not a list of four names, so a fifth adapter is
    covered the day it is added. ``transient_for_status``'s ``retry_after`` argument has a default
    and a forgotten default would be silent, which is what this is here to catch.
    """
    server = ReplayServer(protocol, [503, answer()])
    replay_factory.append(server)
    adapter = adapter_for(protocol, f"{server.url}/c/con_test", credential(protocol))
    response = await adapter.chat(minimal_request())
    # Not ``answered_model``: Bedrock's Converse response does not echo the model, so that would
    # fail for a reason this test is not about.
    assert [part.text for part in response.message.parts] == ["hi"], protocol
    assert waits == [0.25], f"{protocol} retried without waiting"


async def test_a_stream_that_produced_nothing_waits_before_retrying(
    waits: list[float], replay_factory: list[ReplayServer]
) -> None:
    """The stream loop waits too, and only while the stream is still repeatable."""
    from oaf_kernel.providers.types import TextDelta

    server = ReplayServer("openai_chat", [503, [TextDelta(text="hi")]])
    replay_factory.append(server)
    adapter = adapter_for("openai_chat", f"{server.url}/c/con_test", SECRET)
    events = [event async for event in adapter.stream_chat(minimal_request())]
    assert events, "the second attempt produced no events"
    assert waits == [0.25]


async def test_an_embedding_batch_waits_before_retrying(
    waits: list[float], replay_factory: list[ReplayServer]
) -> None:
    """And the embed loop, which is the third copy of the same ``continue``."""
    from oaf_kernel.providers.types import (
        EmbedRequest,
        EmbedResponse,
        ModelCapabilities,
        ModelInfo,
    )

    vectors = EmbedResponse(answered_model="e", vectors=[[0.1, 0.2]], input_tokens=2)
    server = ReplayServer("openai_chat", [503, vectors])
    replay_factory.append(server)
    models = (
        ModelInfo(
            model_name="text-embed",
            capabilities=ModelCapabilities(embeddings=True),
            embedding_dimensions=2,
        ),
    )
    adapter = adapter_for("openai_chat", f"{server.url}/c/con_test", SECRET, models=models)
    response = await adapter.embed(EmbedRequest(model="text-embed", texts=["a"]))
    assert len(response.vectors) == 1
    assert waits == [0.25]


@pytest.mark.parametrize("protocol", PROTOCOLS)
async def test_every_adapter_passes_the_providers_retry_after_through(
    protocol: str, waits: list[float], replay_factory: list[ReplayServer]
) -> None:
    """A 429 carrying ``Retry-After: 2`` is waited as 2 s by every adapter, not as the backoff.

    This is the guard named in ``transient_for_status``'s docstring. That function's ``retry_after``
    argument has to keep a default -- it is exported and the package is pinned by tag, so requiring
    it would be a kernel major -- and a default that restores the old behaviour is exactly how a fix
    gets silently opted out of. So the line is held here instead, over the shared ``PROTOCOLS``, and
    a fifth adapter is covered the day it is added rather than when somebody remembers to.

    0.25 is the unheaded backoff, so a failure reading ``[0.25]`` means that adapter reached the
    retry without the provider's number: the wait happens, which is why this cannot be left to
    ``test_every_adapter_waits_between_attempts``.
    """
    server = ReplayServer(protocol, [Refusal(429, {"retry-after": "2"}), answer()])
    replay_factory.append(server)
    adapter = adapter_for(protocol, f"{server.url}/c/con_test", credential(protocol))
    response = await adapter.chat(minimal_request())
    assert [part.text for part in response.message.parts] == ["hi"], protocol
    assert waits == [2.0], f"{protocol} did not honour the provider's Retry-After"


async def test_titans_per_text_retry_waits_too(
    waits: list[float], replay_factory: list[ReplayServer]
) -> None:
    """Bedrock's embed loop is a fourth copy of the retry, and it waits like the other three.

    One ``InvokeModel`` call per text is Titan's API, so the retry that matters for a rate-limited
    batch is this one, inside the adapter -- not ``HttpLLMAdapter.embed`` around it.
    """
    from oaf_kernel.providers.types import (
        EmbedRequest,
        EmbedResponse,
        ModelCapabilities,
        ModelInfo,
    )

    vector = [0.1, 0.2, 0.3, 0.4]
    script: list[Any] = [
        Refusal(429, {"retry-after": "2"}),
        EmbedResponse(answered_model="t", vectors=[vector], input_tokens=2),
    ]
    server = ReplayServer("bedrock_converse", script)
    replay_factory.append(server)
    models = (
        ModelInfo(
            model_name="amazon.titan-embed-text-v2:0",
            capabilities=ModelCapabilities(embeddings=True),
            embedding_dimensions=4,
        ),
    )
    # Constructed directly and with a timeout, as the other Titan test in this directory does:
    # through ``adapter_for`` the SDK's client outlives the test's event loop and its teardown
    # raises ``Event loop is closed`` over a result that was otherwise correct.
    adapter = bedrock_converse.BedrockConverseAdapter(
        f"{server.url}/c/con_test", BEDROCK_CREDENTIAL, models=models, timeout=5.0
    )
    response = await adapter.embed(EmbedRequest(model="amazon.titan-embed-text-v2:0", texts=["a"]))
    assert len(response.vectors) == 1
    assert waits == [2.0], "the per-text retry did not wait, or ignored the Retry-After"


async def test_one_embed_of_many_texts_shares_a_single_budget(
    waits: list[float], replay_factory: list[ReplayServer]
) -> None:
    """The cap is per public call, so a batch cannot spend it once per text.

    This is the review round's own scenario. Titan embeds one text per request, so three texts run
    three per-text retry loops inside ``HttpLLMAdapter.embed``'s own. With a budget local to each
    loop, every loop stayed under 5 s and the single ``embed`` waited 5 s per text -- a cap that
    reads as one and is not one, which is worse than no cap because it is quoted as a guarantee.
    """
    from oaf_kernel.providers.types import (
        EmbedRequest,
        EmbedResponse,
        ModelCapabilities,
        ModelInfo,
    )

    vector = [0.1, 0.2, 0.3, 0.4]
    ok = EmbedResponse(answered_model="t", vectors=[vector], input_tokens=2)
    # Every text is refused once, asking for 5 s -- the whole cap -- and then answered.
    script: list[Any] = []
    for _ in range(3):
        script += [Refusal(429, {"retry-after": "5"}), ok]
    server = ReplayServer("bedrock_converse", script)
    replay_factory.append(server)
    models = (
        ModelInfo(
            model_name="amazon.titan-embed-text-v2:0",
            capabilities=ModelCapabilities(embeddings=True),
            embedding_dimensions=4,
        ),
    )
    adapter = bedrock_converse.BedrockConverseAdapter(
        f"{server.url}/c/con_test", BEDROCK_CREDENTIAL, models=models, timeout=5.0
    )
    with pytest.raises(ApiError) as raised:
        await adapter.embed(
            EmbedRequest(model="amazon.titan-embed-text-v2:0", texts=["a", "b", "c"])
        )
    # The first text spends the whole budget, so the second has nothing left and the call ends
    # there rather than waiting again. One wait, not three.
    assert raised.value.code == "llm.rate_limited"
    assert waits == [5.0], "a batch spent the cap more than once"
    assert sum(waits) <= _adapter.RETRY_WAIT_CAP_S


class Budgets(list[_adapter.RetryBudget]):
    """The budgets a loop was handed, and what was installed at that moment.

    A subclass because a plain ``list`` takes no attribute, and the two halves have to travel
    together: a test that sees only the arguments cannot tell an installed budget from a local one.
    """

    ambient: list[_adapter.RetryBudget | None]


@pytest.fixture
def budgets(monkeypatch: pytest.MonkeyPatch) -> Budgets:
    """Every budget object handed to the wait helper, in order.

    Asserting on the OBJECT and not on a number is the point: the defect a round found was four
    separate budgets that each stayed under the cap, and any assertion about one loop's arithmetic
    passed throughout. Identity is the thing that was wrong.
    """
    seen = Budgets()
    ambient: list[_adapter.RetryBudget | None] = []
    seen.ambient = ambient
    original = _adapter.wait_before_next_attempt

    def spy(exc: Any, attempt: int, budget: _adapter.RetryBudget) -> float | None:
        # Both halves: the budget the loop passed, and what was INSTALLED at that moment. A test
        # that records only the argument passes an implementation with no ``RETRY_BUDGET.set`` at
        # all, because each loop keeps its own local -- a round named exactly that. The ambient one
        # is what the Bedrock per-text loops read, so it is the half that carries the guarantee.
        seen.append(budget)
        ambient.append(_adapter.RETRY_BUDGET.get())
        return original(exc, attempt, budget)

    for module in list(sys.modules.values()):
        if not getattr(module, "__name__", "").startswith("oaf_kernel.providers"):
            continue
        if getattr(module, "wait_before_next_attempt", None) is original:
            monkeypatch.setattr(module, "wait_before_next_attempt", spy)
    return seen


@pytest.mark.parametrize("method", ["chat", "stream_chat", "embed"])
async def test_every_public_call_opens_one_budget(
    method: str,
    waits: list[float],
    budgets: Budgets,
    replay_factory: list[ReplayServer],
) -> None:
    """Each public entry point opens a budget, and its loop is given that one.

    ``_invoke_bounded`` falls back to a budget of its own when none is open -- unreachable today,
    and the type system cannot forbid it. This is what keeps it unreachable: if a public method
    stopped opening one, that fallback would quietly become per-batch again and nothing else would
    say so.
    """
    from oaf_kernel.providers.types import (
        EmbedRequest,
        EmbedResponse,
        ModelCapabilities,
        ModelInfo,
        TextDelta,
    )

    second: dict[str, Any] = {
        "chat": answer(),
        "stream_chat": [TextDelta(text="hi")],
        "embed": EmbedResponse(answered_model="e", vectors=[[0.1, 0.2]], input_tokens=2),
    }
    server = ReplayServer("openai_chat", [503, second[method]])
    replay_factory.append(server)
    models = (
        ModelInfo(
            model_name="text-embed",
            capabilities=ModelCapabilities(embeddings=True),
            embedding_dimensions=2,
        ),
    )
    adapter = adapter_for("openai_chat", f"{server.url}/c/con_test", SECRET, models=models)
    if method == "chat":
        await adapter.chat(minimal_request())
    elif method == "stream_chat":
        assert [event async for event in adapter.stream_chat(minimal_request())]
    else:
        await adapter.embed(EmbedRequest(model="text-embed", texts=["a"]))
    assert waits == [0.25], f"{method} did not retry, so this proves nothing about its budget"
    assert budgets, f"{method} reached a wait with no budget passed"
    installed = budgets.ambient
    # **The installed budget, and the same object the loop was given.** Asserting only that the
    # loop received *a* budget passes an implementation that never installs one, since every loop
    # keeps a local. The Bedrock per-text loops read the installed one, so this is the assertion
    # the name is about.
    assert installed == [budgets[0]], f"{method} did not install its budget: {installed}"
    assert installed[0] is budgets[0]
    # And it is put back when the call ends, rather than left in the caller's context.
    assert _adapter.RETRY_BUDGET.get() is None, "the call left its spent budget installed"


async def test_a_batch_of_texts_is_given_one_budget_object(
    waits: list[float],
    budgets: Budgets,
    replay_factory: list[ReplayServer],
) -> None:
    """Every per-text loop of one ``embed`` is handed the SAME budget, not one each.

    The identity assertion is the regression guard: with a budget per loop the waits were each
    inside the cap and only the object differed.
    """
    from oaf_kernel.providers.types import (
        EmbedRequest,
        EmbedResponse,
        ModelCapabilities,
        ModelInfo,
    )

    vector = [0.1, 0.2, 0.3, 0.4]
    ok = EmbedResponse(answered_model="t", vectors=[vector], input_tokens=2)
    script: list[Any] = []
    for _ in range(3):
        script += [Refusal(429, {"retry-after": "1"}), ok]
    server = ReplayServer("bedrock_converse", script)
    replay_factory.append(server)
    models = (
        ModelInfo(
            model_name="amazon.titan-embed-text-v2:0",
            capabilities=ModelCapabilities(embeddings=True),
            embedding_dimensions=4,
        ),
    )
    adapter = bedrock_converse.BedrockConverseAdapter(
        f"{server.url}/c/con_test", BEDROCK_CREDENTIAL, models=models, timeout=5.0
    )
    response = await adapter.embed(
        EmbedRequest(model="amazon.titan-embed-text-v2:0", texts=["a", "b", "c"])
    )
    assert len(response.vectors) == 3
    assert waits == [1.0, 1.0, 1.0], "each text should have been refused once and waited once"
    assert len(budgets) == 3
    assert len({id(budget) for budget in budgets}) == 1, "each text got a budget of its own"
    assert sum(waits) <= _adapter.RETRY_WAIT_CAP_S


def test_a_transient_error_refuses_a_retry_after_that_is_not_a_duration() -> None:
    """The constructor validates, because adapters outside this repository raise it directly.

    The built-in parse already refuses these, so this is about the exported extension point. A
    negative is the dangerous one: ``wait_before_next_attempt`` *subtracts* the wait from the
    budget, so -5 would hand the call five extra seconds, and ``NaN`` would make the remaining
    budget ``NaN`` and every later comparison false. Walked by a review round rather than reached
    by any adapter here.
    """
    assert _adapter.TransientProviderError("llm.rate_limited", 2.0).retry_after == 2.0
    assert _adapter.TransientProviderError("llm.rate_limited", 0.0).retry_after == 0.0
    assert _adapter.TransientProviderError("llm.rate_limited", -5.0).retry_after is None
    assert _adapter.TransientProviderError("llm.rate_limited", float("nan")).retry_after is None
    assert _adapter.TransientProviderError("llm.rate_limited", float("inf")).retry_after is None
    assert _adapter.TransientProviderError("llm.rate_limited").retry_after is None


def test_a_budget_is_never_left_installed() -> None:
    """``call_budget`` puts back whatever was there, including after a failure.

    A spent budget left in the caller's context is silent in the worst direction: the next retry
    loop to read it waits nothing at all, and nothing says why.
    """
    assert _adapter.RETRY_BUDGET.get() is None
    with _adapter.call_budget() as outer:
        assert _adapter.RETRY_BUDGET.get() is outer
        with _adapter.call_budget() as inner:
            assert _adapter.RETRY_BUDGET.get() is inner
            assert inner is not outer
        assert _adapter.RETRY_BUDGET.get() is outer, "a nested call did not restore its parent's"
    assert _adapter.RETRY_BUDGET.get() is None

    with pytest.raises(RuntimeError):
        with _adapter.call_budget():
            raise RuntimeError("the call failed")
    assert _adapter.RETRY_BUDGET.get() is None, "a failed call left its budget installed"


async def test_a_direct_send_embed_still_gets_one_budget_for_the_batch(
    waits: list[float], replay_factory: list[ReplayServer]
) -> None:
    """``_send_embed`` with no public call around it opens ONE budget, not one per text.

    This is the fallback path, reachable only by calling the private method directly, which nothing
    in the product does. It is tested because the comment beside it makes a claim -- one budget for
    the batch -- and that claim was false in the first version, where the fallback was evaluated
    inside the per-text method. An untested sentence is how that happens twice.
    """
    from oaf_kernel.providers.types import (
        EmbedRequest,
        EmbedResponse,
        ModelCapabilities,
        ModelInfo,
    )

    vector = [0.1, 0.2, 0.3, 0.4]
    ok = EmbedResponse(answered_model="t", vectors=[vector], input_tokens=2)
    script: list[Any] = []
    for _ in range(3):
        script += [Refusal(429, {"retry-after": "4"}), ok]
    server = ReplayServer("bedrock_converse", script)
    replay_factory.append(server)
    models = (
        ModelInfo(
            model_name="amazon.titan-embed-text-v2:0",
            capabilities=ModelCapabilities(embeddings=True),
            embedding_dimensions=4,
        ),
    )
    adapter = bedrock_converse.BedrockConverseAdapter(
        f"{server.url}/c/con_test", BEDROCK_CREDENTIAL, models=models, timeout=5.0
    )
    assert _adapter.RETRY_BUDGET.get() is None, "this test is only about the fallback"
    with pytest.raises(ApiError) as raised:
        await adapter._send_embed(  # noqa: SLF001 - the fallback has no public entry point
            EmbedRequest(model="amazon.titan-embed-text-v2:0", texts=["a", "b", "c"])
        )
    assert raised.value.code == "llm.rate_limited"
    # 4 s is spent by the first text; the second has 1 s left, which cannot cover another 4 s.
    assert waits == [4.0], "the fallback opened a budget per text"
    assert sum(waits) <= _adapter.RETRY_WAIT_CAP_S
