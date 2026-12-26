# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""What the four protocol adapters share (M04 section 2a, ADR 0001 rules 1, 4, 6, 7).

Each adapter speaks one wire protocol through its vendor SDK. Everything that must behave the same
whichever protocol is underneath lives here: the replay filter, the bounded same-model retry, the
one structured-output implementation, and the record of what was sent and where.

**Why the URL is observed and not computed.** ``RecordedRequest.url`` is what the SDK actually sent,
captured from its transport, never a string this module assembles from ``base_url``. A computed URL
would make the broker-route test (M04 section 7,
``test_base_url_override_reaches_broker_route``) assert this module's own arithmetic, which passes
whether or not the SDK honours the override — the one thing that test exists to find out.

**Why recording a URL is not a secret leak.** Measured for all four SDKs on 2026-11-03: each sends
its credential in a header (``authorization``, ``x-goog-api-key``, or SigV4 signed by the broker),
never in the path or query. So a URL carries no credential. An adapter that gains a protocol putting
a key in the query string must redact it before recording; ``forbid_credential_in_url`` holds that
line for every adapter and is asserted in the suite.
"""

import asyncio
import json
import math
import random
import re
from abc import abstractmethod
from collections.abc import AsyncIterator, Awaitable, Iterable, Iterator, Sequence
from contextlib import contextmanager
from contextvars import ContextVar
from datetime import UTC, datetime
from email.utils import parsedate_to_datetime
from typing import Any, ClassVar

from pydantic import SecretStr

from oaf_kernel.errors import ApiError
from oaf_kernel.providers.fake import RecordedRequest
from oaf_kernel.providers.structured import run_structured
from oaf_kernel.providers.types import (
    DEFAULT_MAX_RETRIES,
    ChatRequest,
    ChatResponse,
    EmbedRequest,
    EmbedResponse,
    JsonSchema,
    ModelInfo,
    ProviderProtocol,
    StreamEvent,
    StructuredResponse,
    TraceNote,
    replay_filter,
)

#: ADR 0001 rule 6: the transient failures an adapter retries, same call, same model, and nothing
#: else. The status each one is raised with once the attempts run out.
#:
#: The provider answered in three of them (429, 408 and 5xx). ``llm.provider_unavailable`` is the
#: fourth: no answer from the provider at all.
RETRY_STATUS: dict[str, int] = {
    "llm.rate_limited": 429,
    "llm.provider_timeout": 504,
    "llm.provider_error": 502,
    "llm.provider_unavailable": 502,
}

#: ADR 0001 rule 6 bounds the *count* of attempts. The three below bound the *time* those attempts
#: may add, which the rule does not mention and this layer did not have: every retry loop here
#: resumed with a bare ``continue``, so three attempts left within a few milliseconds of each other.
#: Against a 429 that is worse than not retrying -- the attempts are spent before the limit they are
#: waiting on can clear, and the provider is told three times that we did not read its
#: ``Retry-After`` (oaf-kernel#262).
#:
#: **Why there is a cap, and why exceeding it refuses rather than sleeping less.** The wait happens
#: inside one ``chat`` call and the caller cannot see it, while the caller's own budget is bounded
#: too: an assistant build gets 1200 s per agent and a real one has already spent 1112 s of that. So
#: a provider answering ``Retry-After: 3600`` must not be able to park a run for an hour, nor turn a
#: named failure into its caller's timeout, which is the less legible of the two. Past the cap this
#: layer stops and raises the code it would have raised anyway, and the engine decides.
RETRY_WAIT_CAP_S = 5.0
#: The wait before the next attempt when the provider named no ``Retry-After``: 0.25 s, then 0.5 s.
BACKOFF_BASE_S = 0.25
#: Up to a quarter more, so that many boxes retrying one rate-limited provider do not step together.
#: Never less than the base: jitter spreads retries out, it does not bring one forward.
JITTER_FRACTION = 0.25


async def sleep_for(seconds: float) -> None:
    """Wait between two attempts.

    A module function so a test can replace it. A test that genuinely slept would spend the suite's
    time proving arithmetic, and one that patched ``asyncio.sleep`` would silence every other wait
    in the process as well -- including the ones it is not testing.
    """
    await asyncio.sleep(seconds)


def jitter() -> float:
    """A factor in ``[1, 1 + JITTER_FRACTION]``; replaced in tests, for the reason above."""
    return 1.0 + random.random() * JITTER_FRACTION


def retry_after_seconds(value: str | None) -> float | None:
    """A ``Retry-After`` header value as seconds, or ``None`` when it says nothing usable.

    Both forms of RFC 9110 section 10.2.3 are read: delta-seconds, and an HTTP date. A date is
    measured against the clock now, and one already past gives ``0.0`` rather than a negative wait.

    **Unusable is ``None`` and never ``0.0``.** Zero would say the provider asked for no wait, which
    is a claim about the provider; ``None`` says this layer could not tell, and the caller then uses
    its own backoff. Those are different facts and only the second one is true -- the same reason
    ``failure_for_status`` refuses to let an unmapped status read as a request validation.
    """
    if value is None:
        return None
    text = value.strip()
    if not text:
        return None
    try:
        seconds = float(text)
    except ValueError:
        pass
    else:
        # ``inf`` and ``nan`` parse as floats and are not durations; they fall through to the date
        # form, which refuses them, rather than becoming a wait no cap can bound.
        #
        # **A negative delta-seconds is malformed, and malformed is ``None``.** RFC 9110 10.2.3
        # delta-seconds is digits, so ``-5`` is not a short wait -- clamping it to ``0.0`` would
        # assert the provider asked for no wait and retry at once, which is the one thing a rate
        # limit must not do. A round found this line contradicting the paragraph above it.
        #
        # A fractional value is accepted. It is also not strictly delta-seconds, but it is an
        # unambiguous positive duration and providers do send one, so reading it is liberal rather
        # than wrong.
        if math.isfinite(seconds) and seconds >= 0.0:
            return seconds
    try:
        when = parsedate_to_datetime(text)
    except (TypeError, ValueError):
        return None
    if when is None:  # pragma: no cover - older stdlib returned None rather than raising
        return None
    if when.tzinfo is None:
        when = when.replace(tzinfo=UTC)
    return max(0.0, (when - datetime.now(UTC)).total_seconds())


def response_retry_after(exc: Exception) -> float | None:
    """The ``Retry-After`` of the response behind a vendor exception, if it carries one.

    **Only the response's headers are read.** A vendor exception is a live handle to the request,
    and the request's headers hold the credential (``failure_for_status`` records the measurement).
    This function exists so that four adapters do not each reach into one of those objects for
    themselves: it takes one attribute hop in one place, where it can be reviewed, instead of four.
    """
    response = getattr(exc, "response", None)
    headers = getattr(response, "headers", None)
    if headers is None:
        return None
    try:
        value = headers.get("retry-after")
    except Exception:  # noqa: BLE001 - somebody else's header mapping, not ours
        return None
    return retry_after_seconds(value if isinstance(value, str) else None)


class RetryBudget:
    """What one **public call** has left to spend on waiting.

    **The unit is the call, not the loop**, and that distinction is the whole of this class. A
    budget local to each retry loop reads as a cap and is not one: Bedrock embeds one text per
    request, so ``embed`` of three texts runs three per-text loops inside its own, and four
    independent 5 s budgets would let one ``embed`` wait 20 s with every loop inside the cap. A
    review round found that with ``Retry-After: 5`` twice over, and it defeats the property the cap
    exists for -- that a provider cannot park a caller inside one call.

    Mutable, and reached through a ``ContextVar`` for the same reason ``SENT_URL`` is: the spending
    happens below ``_send_embed``, a protocol method this layer cannot add a parameter to.

    **What the ContextVar does and does not give you.** A task copies the context, so a child task
    inherits a *reference to this same mutable object* -- copying is shallow and does not clone it.
    What makes two concurrent calls independent is that each public entry point installs a fresh
    budget of its own on the way in; a child task that reaches a retry loop *without* going through
    a public method shares its parent's. An earlier version of this paragraph claimed the context
    copy was what separated them, which is not true, and a round said so.
    """

    __slots__ = ("remaining",)

    def __init__(self, seconds: float = RETRY_WAIT_CAP_S) -> None:
        self.remaining = seconds


#: The budget of the public call in flight, opened by ``chat``, ``stream_chat`` and ``embed``.
RETRY_BUDGET: ContextVar[RetryBudget | None] = ContextVar("oaf_provider_retry_budget", default=None)


@contextmanager
def call_budget() -> Iterator[RetryBudget]:
    """Open the public call's wait budget, and put back whatever was there when it ends.

    **The reset is the whole reason this is a context manager rather than a bare ``set``.** A round
    found the first version leaking: ``ContextVar.set`` returns a token nobody kept, so a finished
    call left its *spent* budget installed in the caller's context. Two consequences, and the
    second is the one that bites in ordinary use -- a nested public call replaced its parent's
    budget and the parent's later per-text loops then spent the child's, and any ``_send_embed``
    reached afterwards without a public call around it inherited an exhausted budget and waited
    nothing at all. Both are silent.
    """
    budget = RetryBudget()
    token = RETRY_BUDGET.set(budget)
    try:
        yield budget
    finally:
        RETRY_BUDGET.reset(token)


def wait_before_next_attempt(
    exc: "TransientProviderError", attempt: int, budget: RetryBudget
) -> float | None:
    """Seconds to wait before the next attempt, or ``None`` when the budget cannot cover it.

    ``None`` means stop now rather than sleep a shortened amount: a provider that asked for 3600 s
    has said the next attempt is pointless before then, so a capped 5 s sleep followed by an attempt
    spends the wait *and* the call and gets the same refusal.

    The wait is deducted here, before the caller sleeps, so every caller accounts for it the same
    way. A cancelled or interrupted sleep therefore leaves the budget debited for time that did not
    pass -- accepted, because the call it belongs to is ending, and ``call_budget`` puts the
    caller's own budget back on the way out so nothing inherits the debit.

    **What the cap bounds is the sleep this layer asks for, not the time that passes.**
    ``asyncio.sleep`` is a lower bound -- a loaded event loop can resume a permitted 5 s sleep later
    than that -- so the guarantee is that this layer never *requests* more than the cap per call,
    which is the part of it this layer decides.
    """
    wait = (
        exc.retry_after if exc.retry_after is not None else BACKOFF_BASE_S * (2**attempt) * jitter()
    )
    if wait > budget.remaining:
        return None
    budget.remaining -= wait
    return wait


class UrlSlot:
    """Where one attempt's transport records the URL it sent to."""

    __slots__ = ("url",)

    def __init__(self) -> None:
        self.url: str | None = None


#: The slot for the attempt in flight. A ``ContextVar`` and not an attribute on the adapter, because
#: one adapter instance serves a service's concurrent calls: a single slot on the adapter lets one
#: call record another call's URL, or ``None`` after the other resets it, and the credential check
#: would then run against a URL belonging to a different request. Each asyncio task copies the
#: context at creation, so concurrent calls get their own slot.
#:
#: It holds a **mutable** slot rather than the string itself, and that is load-bearing for Bedrock:
#: botocore is synchronous, so its handler runs inside ``asyncio.to_thread``, which copies the
#: context. A ``set()`` there would rebind the copy and be invisible to the caller, which is exactly
#: how the Bedrock URL came back ``None``. Mutating an object both sides already hold does reach
#: the caller.
SENT_URL: ContextVar[UrlSlot | None] = ContextVar("oaf_provider_sent_url", default=None)


def record_sent_url(url: str | None) -> None:
    """Record where the attempt in flight went, if anything is listening."""
    if (slot := SENT_URL.get()) is not None:
        slot.url = url


class TransientProviderError(Exception):
    """A provider failure worth one more attempt on the same model.

    Adapters translate their SDK's exceptions into this; the retry loop here knows nothing about
    any SDK. ``code`` is the error raised when the attempts run out.
    """

    def __init__(
        self,
        code: str,
        retry_after: float | None = None,
        *,
        provider_status: int | None = None,
    ) -> None:
        super().__init__(code)
        if code not in RETRY_STATUS:
            raise ValueError(f"{code!r} is not a retried code: {sorted(RETRY_STATUS)}")
        self.code = code
        #: What the provider's own ``Retry-After`` asked for, in seconds, or ``None`` when it sent
        #: none. ``None`` is not zero: see ``retry_after_seconds``.
        #:
        #: **Validated here, because this constructor is an exported extension point.** The built-in
        #: parse already refuses a negative or non-finite value, but an adapter outside this
        #: repository raises this exception directly -- and a negative would be *added* to the wait
        #: budget by ``wait_before_next_attempt``, which subtracts it, while ``NaN`` would make the
        #: remaining budget ``NaN`` and every later comparison false. A round walked that
        #: arithmetic. Anything that is not a usable duration is ``None``, which means "use the
        #: backoff" and is the same answer the parse gives.
        if retry_after is not None and not (math.isfinite(retry_after) and retry_after >= 0.0):
            retry_after = None
        self.retry_after = retry_after
        #: The status the provider answered with, or ``None`` when it gave no answer.
        self.provider_status = provider_status

    def as_api_error(self) -> ApiError:
        """The error raised when the attempts run out, with the provider's status when it gave
        one."""
        details = (
            None if self.provider_status is None else {"provider_status": self.provider_status}
        )
        return ApiError(self.code, status=RETRY_STATUS[self.code], details=details)


def transient_for_status(
    status: int | None, retry_after: float | None = None, body: object = None
) -> TransientProviderError | None:
    """The retried failure a status means, or ``None`` when it is not retried.

    ``llm.rate_limited`` for 429, ``llm.provider_timeout`` for 408, ``llm.provider_error`` for 5xx.
    Any other 4xx is the caller's own request and is never retried: retrying it spends the tenant's
    budget on a request that cannot start working.

    ``body`` is the refusal's parsed error body when the SDK gives one. The broker answers 502 or
    504 under its own code when the provider gave **it** no usable answer
    (``broker.upstream_unreachable``), so a 5xx the broker made is ``llm.provider_unavailable`` and
    carries no ``provider_status``: that number is not the provider's.

    ``retry_after`` is what the provider asked for, from ``response_retry_after``. **It has a
    default, and a default a caller can forget is normally how a fix gets silently opted out of.**
    What forgetting it loses is the provider's own number, not the wait: the backoff still applies,
    because ``None`` means "this layer could not tell". An earlier version of this paragraph said
    such a caller "keeps the old no-wait retry", which was false of the code beside it, and a round
    quoted it back.
    Required is the safer signature and is not available: this function is exported from
    ``oaf_kernel.providers`` and pinned by tag, so requiring an argument is a breaking change and a
    kernel major. What holds the line instead is mechanical and not a habit:
    ``test_every_adapter_passes_the_providers_retry_after_through`` runs over the shared
    ``PROTOCOLS`` list, so an adapter that drops the value fails, and a fifth adapter is covered the
    day it is added rather than when somebody remembers this paragraph.
    """
    if status is None:
        return None
    from_broker = broker_refusal(body) is not None
    answered = None if from_broker else status
    if status == 429:
        return TransientProviderError("llm.rate_limited", retry_after, provider_status=answered)
    if status == 408 and not from_broker:
        return TransientProviderError("llm.provider_timeout", retry_after, provider_status=answered)
    if 500 <= status < 600:
        code = "llm.provider_unavailable" if from_broker else "llm.provider_error"
        return TransientProviderError(code, retry_after, provider_status=answered)
    return None


#: A provider's HTTP status to the error this layer raises for it. A failure that is not retried is
#: still translated: the point is that no vendor exception leaves this layer, whatever it says.
#: A provider status this layer can name, and the code it names it with.
#:
#: **An unmapped 4xx used to become ``request.validation``** (the fallback below), which says the
#: REQUEST was invalid. For a 402 that is false and it hid a live blocker: three assistant builds
#: failed on their first model call with ``request.validation status=400`` and one detail key no
#: engine repeated, and the provider was simply out of credit. 429 was mislabelled the same way
#: while ``llm.rate_limited`` already existed in M4's contract and was never reached from here.
_STATUS_CODE: dict[int, str] = {
    400: "request.validation",
    401: "provider.key_rejected",
    402: "provider.payment_required",
    403: "provider.key_rejected",
    404: "provider.not_found",
    408: "llm.provider_timeout",
    409: "provider.conflict",
    413: "request.too_large",
    422: "request.validation",
    429: "llm.rate_limited",
}

#: The status to answer with for a mapped code, where it is not the old blanket 400.
#:
#: The codes not listed keep the status they have always answered with: 404 already answered 400
#: rather than its contract's 404, and correcting that here would change an answer callers see for
#: a reason unrelated to this table.
_CODE_STATUS: dict[str, int] = {
    "provider.payment_required": 402,
    "llm.rate_limited": 429,
    "llm.provider_timeout": 504,
    "provider.conflict": 409,
    "request.too_large": 413,
}


def broker_refusal(body: object) -> str | None:
    """The broker's own refusal code in an error body, or ``None`` when it is not one.

    **Every model call goes through the broker**, and the broker refuses a call itself -- the run's
    ``max_steps`` or ``max_spend``, a model the run does not pin -- with a kernel error body
    (``{"error": {"code": "broker.max_steps_reached", ...}}``, M10 section 5) and a 403. Read by
    status alone, that refusal was ``provider.key_rejected``: one assistant build on
    OpenAgenticFramework#76 died twice at exactly its 201st model call with "the model call failed:
    provider.key_rejected ... provider_status=403", which sent the reader to the key, not to the
    step limit, and the engines' limit handling (M07 ``BROKER_LIMIT_CODES``) could never see it.

    Accepts the body as either SDK hands it over: the whole document, or (``openai``) its ``error``
    object. Only a code M10 declares and that starts with ``broker.`` is returned, so a provider's
    own codes are never mistaken for the broker's.
    """
    from oaf_kernel.contracts.m10_runner import ERROR_CODES as BROKER_CODES

    if not isinstance(body, dict):
        return None
    inner = body.get("error")
    error = inner if isinstance(inner, dict) else body
    code = error.get("code")
    if isinstance(code, str) and code.startswith("broker.") and code in BROKER_CODES:
        return code
    return None


#: How much of a provider's refusal message is kept: enough for one validation message, which is
#: what the run needs to say which field the provider refused.
_PROVIDER_MESSAGE_MAX = 300

#: The largest nested ``metadata.raw`` body parsed for its message; a larger one is not read.
_RAW_MAX = 16_384

#: A credential shorter than this is not removed verbatim: replacing a one-letter "secret" would
#: garble every message and say, by what it garbled, what the secret was. No real key is this short.
_SECRET_MIN = 8

#: Shapes redacted from a provider's message before it is kept. A provider can echo part of a
#: request, and a request can carry a key: a bearer token, a ``sk-``-style key, and any long
#: unbroken run of token characters, which is what an opaque key looks like whoever issued it.
_SECRET_SHAPES = re.compile(
    r"(?i:bearer)\s+\S+"
    r"|\b(?:sk|pk|rk|or|ak|key)[-_][A-Za-z0-9_-]{8,}"
    r"|[A-Za-z0-9+/=_-]{40,}"
)


def _error_message(body: object) -> str | None:
    """The refusal's own message, from either shape an SDK hands over, or ``None``.

    A router in front of the provider (OpenRouter) answers ``"Provider returned error"`` and puts
    the provider's real body, as a JSON string, under ``error.metadata.raw``; that inner message
    is the one that names the field, so it is preferred when it parses.
    """
    if not isinstance(body, dict):
        return None
    inner = body.get("error")
    error = inner if isinstance(inner, dict) else body
    message = error.get("message")
    metadata = error.get("metadata")
    raw = metadata.get("raw") if isinstance(metadata, dict) else None
    # Bounded before it is parsed, and every failure of the parse caught: ``raw`` is text the
    # upstream provider chose, and this runs inside the handler that still holds the vendor
    # exception -- a ``RecursionError`` from a deeply nested ``raw`` escaping here would carry that
    # exception, and its credential, as its context.
    if isinstance(raw, str) and len(raw) <= _RAW_MAX:
        try:
            parsed = json.loads(raw)
        except Exception:  # noqa: BLE001 - provider text; any failure means "no nested message"
            parsed = None
        nested = _error_message(parsed)
        if nested:
            return nested
    return message if isinstance(message, str) and message.strip() else None


def provider_message(body: object, secrets: Sequence[str] = ()) -> str | None:
    """A provider's refusal message, redacted, on one line and bounded; ``None`` if it gave none.

    ``secrets`` are values removed verbatim first (the adapter passes its own credential); the
    shapes in ``_SECRET_SHAPES`` are removed after, for a key this layer was never told about.
    """
    message = _error_message(body)
    if message is None:
        return None
    for secret in secrets:
        if len(secret) >= _SECRET_MIN:
            message = message.replace(secret, "[redacted]")
    message = _SECRET_SHAPES.sub("[redacted]", message)
    message = " ".join(message.split())
    return message[:_PROVIDER_MESSAGE_MAX] or None


def failure_for_status(
    status: int | None, body: object = None, secrets: Sequence[str] = ()
) -> ApiError:
    """The error this layer raises for a provider's refusal.

    ``body`` is the refusal's parsed error body when the SDK gives one. A refusal **the broker**
    made is raised under the broker's own code (``broker_refusal``), with the status M10 gives it,
    so it is not read as the provider's answer.

    Deliberately not the vendor's exception. Measured on ``openai`` 3.42.1: a ``BadRequestError``'s
    ``str()`` and its formatted traceback carry no credential, but ``exc.request.headers`` and
    ``exc.response.request.headers`` **do** — the exception object is a live handle to the key. So a
    caller that reports an error by walking its attributes, which is what an error reporter does,
    reads the credential out of it. Under "no secret is logged, returned or stored outside M3" that
    object cannot be allowed out of this layer, however clean its message is.
    """
    refused = broker_refusal(body)
    if refused is not None:
        from oaf_kernel.contracts.m10_runner import ERROR_CODES as BROKER_CODES

        return ApiError(refused, status=BROKER_CODES[refused], details={"provider_status": status})
    if status is None:
        return ApiError("provider.unreachable", status=502)
    code = _STATUS_CODE.get(status)
    if code is None:
        # The provider answered, so this is never ``provider.unreachable``: that code sends an
        # operator to check egress, and an answered 500 is for the provider's status page.
        code = "llm.provider_error" if status >= 500 else "request.validation"
    answered = _CODE_STATUS.get(code, 400 if status < 500 else 502)
    details: dict[str, object] = {"provider_status": status}
    # The provider's own words, redacted (oaf-engines#93): a 400 said only ``request.validation``
    # and the field OpenAI refused -- a tool call id over 64 characters -- was in the body this
    # function used to drop. Only a 4xx: a 5xx message names the provider's fault, not ours.
    # Not on 401 or 403: a key refusal can quote part of the key (``sk-abc1****wxyz``), and
    # ``provider.key_rejected`` already says everything the run needs to act on.
    if 400 <= status < 500 and status not in (401, 403):
        said = provider_message(body, secrets)
        if said is not None:
            details["provider_message"] = said
    return ApiError(code, status=answered, details=details)


def forbid_credential_in_url(url: str | None, credential: SecretStr) -> str | None:
    """``url`` unless it carries the credential, in which case nothing is recorded.

    A URL is recorded for the broker-route test and read by nobody else. If a protocol ever puts the
    key in the query string, dropping the URL loses a test's evidence; keeping it would write a
    secret into an object a caller can serialise, which the platform forbids outright.
    """
    if url is None:
        return None
    secret = credential.get_secret_value()
    return None if secret and secret in url else url


class HttpLLMAdapter:
    """Base of the four protocol adapters: one wire protocol per subclass.

    ``base_url`` is the provider's endpoint, or the run's broker route ``.../c/<connection>`` when
    the adapter runs inside a box (ADR 0001 rule 8, ADR 0019). ``credential`` is the provider key on
    the platform side and the broker token inside a box; this layer never inspects either.

    ``models`` is the catalogue this adapter answers ``list_models`` from, and the table that
    decides
    native structured output and whether a model embeds. An adapter given no catalogue reports no
    model: it never guesses a capability, because guessing ``embeddings`` turns a refusal that names
    the problem into a provider error that does not.
    """

    protocol: ClassVar[ProviderProtocol]

    def __init__(
        self,
        base_url: str,
        credential: SecretStr,
        *,
        models: Sequence[ModelInfo] = (),
        max_retries: int = DEFAULT_MAX_RETRIES,
    ) -> None:
        if max_retries < 0:
            raise ValueError("max_retries cannot be negative")
        self.base_url = base_url.rstrip("/")
        self._credential = credential
        self.models = list(models)
        self.max_retries = max_retries
        #: The tag this adapter puts on, and accepts in, opaque parts (ADR 0001 rule 2). The
        #: protocol, not the vendor: two providers speaking one protocol replay each other's parts,
        #: which is what "that same model" means once a model name is reached through a gateway.
        self.provider = self.protocol
        self.requests: list[RecordedRequest] = []

    # --- what each protocol implements -------------------------------------------------------

    def _translate(self, exc: Exception) -> Exception:
        """This layer's error for a vendor failure. Overridden by every adapter."""
        return exc

    async def guard[T](self, call: Awaitable[T]) -> T:
        """Await ``call``, turning any vendor failure into this layer's own error.

        **The raise is deliberately outside the ``except`` block.** ``raise … from None`` clears
        ``__cause__`` and suppresses the chain when a traceback is *printed*, but ``__context__``
        still holds the vendor exception — and that object holds the request, and the request holds
        the credential. Measured: raising inside the handler leaves ``__context__`` set; raising
        after it leaves it ``None``. A ``contextlib`` wrapper does not help, because the frame that
        called it is still handling the original exception. So the shape of this function is the
        fix, not decoration.
        """
        failure: Exception | None = None
        try:
            return await call
        except Exception as exc:
            failure = self._translate(exc)
        raise failure from None

    @abstractmethod
    async def _send_chat(self, req: ChatRequest) -> ChatResponse:
        """One non-streaming call on the wire. Raises ``TransientProviderError`` to be retried."""

    @abstractmethod
    def _send_stream(self, req: ChatRequest) -> AsyncIterator[StreamEvent]:
        """One streaming call, always asking the provider to report usage (ADR 0001 rule 7)."""

    @abstractmethod
    async def _send_embed(self, req: EmbedRequest) -> EmbedResponse:
        """One embedding batch on the wire."""

    async def _send_list_models(self) -> list[ModelInfo]:
        """The catalogue. Overridden by a protocol that can ask the provider for it."""
        return list(self.models)

    # --- the catalogue -----------------------------------------------------------------------

    def _model(self, name: str) -> ModelInfo | None:
        return next((m for m in self.models if m.model_name == name), None)

    def _filtered(self, req: ChatRequest) -> tuple[ChatRequest, list[TraceNote]]:
        """``req`` with opaque parts not this provider's and model's removed (ADR 0001 rule 2).

        Also where ``ChatRequest.reasoning`` is held to the model's ``reasoning_modes``
        (oaf-kernel#14). A mode the catalogue entry does not list is refused before any call,
        with ``llm.capability_missing``, the code ``embed`` uses for the same situation. It is
        refused rather than dropped: an agent set to reason at ``high`` that quietly runs without
        reasoning is a change nobody is told about. A model with no catalogue entry is refused
        too, as ``embed`` refuses it, because an adapter never guesses a capability. A request
        that asks for no mode is never refused here, and an empty string is no mode, as the
        Bedrock and OpenAI encoders read it.
        """
        if req.reasoning:
            info = self._model(req.model)
            if info is None or req.reasoning not in info.capabilities.reasoning_modes:
                raise ApiError(
                    "llm.capability_missing",
                    status=400,
                    details={"capability": "reasoning_modes", "reasoning": req.reasoning},
                )
        messages, notes = replay_filter(req.messages, self.provider, req.model)
        return req.model_copy(update={"messages": messages}), notes

    def _record(self, record: RecordedRequest) -> None:
        self.requests.append(record)

    def _url(self) -> str | None:
        slot = SENT_URL.get()
        return forbid_credential_in_url(slot.url if slot is not None else None, self._credential)

    # --- LLMProvider -------------------------------------------------------------------------

    async def chat(self, req: ChatRequest) -> ChatResponse:
        sent, notes = self._filtered(req)
        last: TransientProviderError | None = None
        with call_budget() as budget:
            for attempt in range(self.max_retries + 1):
                SENT_URL.set(UrlSlot())
                try:
                    response = await self._send_chat(sent)
                except TransientProviderError as exc:
                    self._record(RecordedRequest("chat", chat=sent, url=self._url()))
                    last = exc
                    # The last attempt waits for nothing: there is no further call to wait for.
                    if attempt == self.max_retries:
                        break
                    wait = wait_before_next_attempt(exc, attempt, budget)
                    if wait is None:
                        break
                    await sleep_for(wait)
                    continue
                except Exception:
                    self._record(RecordedRequest("chat", chat=sent, url=self._url()))
                    raise
                self._record(RecordedRequest("chat", chat=sent, url=self._url()))
                return (
                    response.model_copy(update={"notes": [*response.notes, *notes]})
                    if notes
                    else response
                )
            assert last is not None
            raise last.as_api_error()

    async def stream_chat(self, req: ChatRequest) -> AsyncIterator[StreamEvent]:
        """A stream, retried only while it has produced nothing.

        Once an event has been handed to the caller the call is no longer repeatable: a second
        attempt would replay the text already consumed. So a failure after the first event is the
        caller's to see, which is why ``started`` guards the retry rather than the attempt count
        alone.
        """
        sent, _ = self._filtered(req)
        last: TransientProviderError | None = None
        with call_budget() as budget:
            for attempt in range(self.max_retries + 1):
                SENT_URL.set(UrlSlot())
                started = False
                try:
                    stream = self._send_stream(sent)
                    async for event in stream:
                        if not started:
                            started = True
                            self._record(
                                RecordedRequest(
                                    "stream_chat", chat=sent, stream_usage=True, url=self._url()
                                )
                            )
                        yield event
                except TransientProviderError as exc:
                    if started:
                        raise exc.as_api_error() from exc
                    self._record(
                        RecordedRequest(
                            "stream_chat", chat=sent, stream_usage=True, url=self._url()
                        )
                    )
                    last = exc
                    # The last attempt waits for nothing: there is no further call to wait for.
                    if attempt == self.max_retries:
                        break
                    wait = wait_before_next_attempt(exc, attempt, budget)
                    if wait is None:
                        break
                    await sleep_for(wait)
                    continue
                except Exception:
                    if not started:
                        self._record(
                            RecordedRequest(
                                "stream_chat", chat=sent, stream_usage=True, url=self._url()
                            )
                        )
                    raise
                if not started:
                    # An empty stream is an answer, not a failure: record the attempt and stop.
                    self._record(
                        RecordedRequest(
                            "stream_chat", chat=sent, stream_usage=True, url=self._url()
                        )
                    )
                return
            assert last is not None
            raise last.as_api_error()

    async def structured(self, req: ChatRequest, schema: JsonSchema) -> StructuredResponse:
        info = self._model(req.model)
        native = info is not None and info.capabilities.structured_output_native
        return await run_structured(self.chat, req, schema, native=native)

    async def embed(self, req: EmbedRequest) -> EmbedResponse:
        """A batch of texts to vectors.

        The capability is checked against the catalogue *before* any attempt, so a model that does
        not embed costs no provider call and gives the caller the reason rather than a 4xx from the
        provider that says something else.
        """
        info = self._model(req.model)
        if info is None or not info.capabilities.embeddings:
            raise ApiError("llm.capability_missing", status=400)
        last: TransientProviderError | None = None
        with call_budget() as budget:
            for attempt in range(self.max_retries + 1):
                SENT_URL.set(UrlSlot())
                # An attempt of `_send_embed` is not always one call on the wire: Bedrock's Titan
                # family embeds one string per request, and records each itself. So the attempt is
                # recorded here only when the adapter recorded nothing, or a batch of three texts
                # would appear in the log as a single request that never happened.
                before = len(self.requests)
                try:
                    response = await self._send_embed(req)
                except TransientProviderError as exc:
                    self._record_embed_attempt(req, before)
                    last = exc
                    # The last attempt waits for nothing: there is no further call to wait for.
                    if attempt == self.max_retries:
                        break
                    wait = wait_before_next_attempt(exc, attempt, budget)
                    if wait is None:
                        break
                    await sleep_for(wait)
                    continue
                except Exception:
                    self._record_embed_attempt(req, before)
                    raise
                self._record_embed_attempt(req, before)
                return response
            assert last is not None
            raise last.as_api_error()

    def _record_embed_attempt(self, req: EmbedRequest, before: int) -> None:
        if len(self.requests) == before:
            self._record(RecordedRequest("embed", embed=req, url=self._url()))

    async def aclose(self) -> None:
        """Release the vendor client's connections.

        Each adapter holds a persistent client, so a service that builds one per provider and drops
        it leaks a connection pool and its file descriptors. Overridden where the SDK offers a
        close; the base does nothing so an adapter without one is still safe to call this on.
        """
        return None

    async def list_models(self) -> list[ModelInfo]:
        SENT_URL.set(UrlSlot())
        models = await self._send_list_models()
        self._record(RecordedRequest("list_models", url=self._url()))
        return models


def missing_extra(extra: str) -> ApiError:
    """The error for an adapter whose vendor SDK is not installed.

    ``provider.kind_unsupported`` and not a crash: the installation genuinely does not offer that
    provider kind, and the operator's fix is to install the extra, which ``details`` names.
    """
    return ApiError("provider.kind_unsupported", status=400, details={"extra": extra})


def httpx_url_hook(adapter: HttpLLMAdapter | None = None) -> Any:
    """A request event hook that records where the attempt in flight went.

    Used by the three SDKs built on an ``httpx``-shaped client. Bedrock's signer is botocore's,
    which has its own event system, so that adapter registers a ``before-send`` handler instead.
    The adapter argument is kept for callers that pass one; the destination is the context variable,
    not the adapter, so concurrent calls through one adapter do not overwrite each other.
    """

    async def hook(request: Any) -> None:
        record_sent_url(str(request.url))

    return hook


def first_text(parts: Iterable[Any]) -> str:
    """The text parts of a message joined, which is what every protocol's plain prompt field is."""
    return "".join(getattr(p, "text", "") for p in parts if getattr(p, "type", None) == "text")
