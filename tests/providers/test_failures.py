# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""The failure, concurrency and reporting paths, each a defect a review round found.

Every test here corresponds to something that was wrong and is now fixed. They are collected in one
file because they share a shape: each needs a provider that misbehaves in a specific way, which the
replay server can be told to do and a real provider cannot.
"""

import asyncio
import json

import pytest
from pydantic import SecretStr

from oaf_kernel.errors import ApiError
from oaf_kernel.providers import _adapter, anthropic_messages, bedrock_converse, gemini, openai_chat
from oaf_kernel.providers._adapter import failure_for_status
from oaf_kernel.providers.fake import ScriptedError
from oaf_kernel.providers.registry import adapter_for
from oaf_kernel.providers.types import (
    ChatResponse,
    EmbedRequest,
    EmbedResponse,
    Message,
    ModelCapabilities,
    ModelInfo,
    TextPart,
)
from providers.conftest import PROTOCOLS, minimal_request
from providers.harness import BEDROCK_CREDENTIAL
from providers.replay import NO_ANSWER, Refusal, ReplayServer

SECRET = "sk_a_very_distinctive_secret_value"


def credential(protocol: str) -> SecretStr:
    return BEDROCK_CREDENTIAL if protocol == "bedrock_converse" else SecretStr(SECRET)


def answer(model: str | None = "fixture-chat") -> ChatResponse:
    return ChatResponse(
        answered_model=model or "",
        message=Message(role="assistant", parts=[TextPart(text="hi")]),
        stop_reason="end",
        input_tokens=11,
        output_tokens=7,
    )


# --- no vendor exception, and no credential, leaves the layer --------------------------------


@pytest.mark.parametrize("protocol", PROTOCOLS)
@pytest.mark.parametrize("status", [400, 401, 403, 404, 422])
async def test_a_refusal_raises_this_layers_error_and_not_the_sdks(
    protocol: str, status: int, replay_factory: list[ReplayServer]
) -> None:
    """A non-retried provider refusal becomes an ``ApiError`` with no vendor exception behind it.

    Measured on ``openai`` 3.42.1: a ``BadRequestError``'s ``str()`` and its formatted traceback
    carry no credential, but ``exc.request.headers`` does — the exception is a live handle to the
    key. So what matters is not only the message but that the object never escapes, and that
    nothing is chained to the error that did.
    """
    server = ReplayServer(protocol, [status])
    replay_factory.append(server)
    adapter = adapter_for(protocol, f"{server.url}/c/con_test", credential(protocol))
    with pytest.raises(ApiError) as raised:
        await adapter.chat(minimal_request())
    error = raised.value
    assert error.__cause__ is None, "the vendor exception is chained to this one"
    assert error.__context__ is None or isinstance(error.__context__, ApiError)
    blob = f"{error!r} {error.code} {error.details} {error.args}"
    assert SECRET not in blob
    assert BEDROCK_CREDENTIAL.get_secret_value() not in blob


def test_every_status_maps_to_a_catalogued_code() -> None:
    """``failure_for_status`` never invents a code, and says ``provider.unreachable`` only when
    there was no answer.

    An answer reported as ``provider.unreachable`` would send an operator looking at the network
    when the provider was reached.
    """
    from oaf_kernel.errors import assert_known_code

    # **Literal pairs, not a lookup in the table under test.** Asserting
    # `error.status == _CODE_STATUS.get(error.code, 400)` reads the code's own data to check a
    # value derived from that same data: adding `_CODE_STATUS["provider.not_found"] = 404` would
    # change the answer callers see AND satisfy the assertion. A round caught that, and it is the
    # whole invariant this test exists for -- that the statuses which are not 402 or 429 are
    # exactly what they have always been.
    expected: dict[int | None, tuple[str, int]] = {
        None: ("provider.unreachable", 502),
        400: ("request.validation", 400),
        401: ("provider.key_rejected", 400),
        402: ("provider.payment_required", 402),
        403: ("provider.key_rejected", 400),
        404: ("provider.not_found", 400),
        408: ("llm.provider_timeout", 504),
        409: ("provider.conflict", 409),
        413: ("request.too_large", 413),
        418: ("request.validation", 400),
        422: ("request.validation", 400),
        429: ("llm.rate_limited", 429),
        500: ("llm.provider_error", 502),
        503: ("llm.provider_error", 502),
        529: ("llm.provider_error", 502),
        599: ("llm.provider_error", 502),
    }
    for status, (code, answered) in expected.items():
        error = failure_for_status(status)
        assert_known_code(error.code)
        assert error.code == code, (status, error.code)
        assert error.status == answered, (status, error.status)
        if status is not None:
            assert error.code != "provider.unreachable", status


@pytest.mark.parametrize(
    ("status", "code"),
    [
        (402, "provider.payment_required"),
        (429, "llm.rate_limited"),
    ],
)
def test_a_provider_refusal_is_not_called_a_request_validation(status: int, code: str) -> None:
    """**This is the blocker that cost a night.**

    An unmapped 4xx fell through to ``request.validation``, which says the REQUEST was invalid. For
    a 402 that is false: the provider read the request, understood it, and wanted paying. Three
    live assistant builds failed on their first model call with
    ``the model call failed: request.validation status=400`` and one detail key no engine repeated,
    and the cause was an out-of-credit provider account.

    429 was mislabelled the same way, while ``llm.rate_limited`` was already in M4's contract and
    was never reached from here.
    """
    error = failure_for_status(status)
    assert error.code == code, error.code
    assert error.status == status, error.status
    assert error.details == {"provider_status": status}, error.details


def test_a_status_that_exists_is_carried_and_one_that_does_not_is_not_invented() -> None:
    """Whatever the code, the number the provider answered with is in ``details``.

    It is the one fact that distinguishes the producers of a shared code, and it is what finally
    named this blocker: ``{"provider_status": 402}``.

    **Including the ``None`` path, which the first version of this test skipped while its name
    said "always".** There is no status when the provider could not be reached at all, so there is
    nothing to carry -- and a test whose name claims every path must exercise the one that
    behaves differently, or the claim is the part that is wrong.
    """
    for status in (400, 402, 404, 408, 409, 413, 418, 422, 429, 500, 503):
        assert failure_for_status(status).details == {"provider_status": status}, status
    # No status reached us, so none is reported -- not a zero, not a guess.
    assert failure_for_status(None).details == {}


def test_an_unmapped_4xx_still_does_not_claim_the_network_failed() -> None:
    """The fallback stays, because a code nobody has mapped must not become
    ``provider.unreachable`` -- that sends an operator to the network for a request the provider
    read and refused. 418 has no mapping and must still not say unreachable."""
    error = failure_for_status(418)
    assert error.code == "request.validation"
    assert error.status == 400
    assert error.details == {"provider_status": 418}


# --- what an adapter raises for each status (oaf-kernel#12) -----------------------------------


@pytest.fixture
def no_wait(monkeypatch: pytest.MonkeyPatch) -> None:
    async def at_once(seconds: float) -> None:
        return None

    monkeypatch.setattr(_adapter, "sleep_for", at_once)


async def _calls(protocol: str, operation: str, server: ReplayServer) -> ApiError:
    adapter = adapter_for(protocol, f"{server.url}/c/con_test", credential(protocol))
    with pytest.raises(ApiError) as raised:
        if operation == "chat":
            await adapter.chat(minimal_request())
        else:
            [event async for event in adapter.stream_chat(minimal_request())]
    return raised.value


@pytest.mark.parametrize("operation", ["chat", "stream_chat"])
@pytest.mark.parametrize("protocol", PROTOCOLS)
@pytest.mark.parametrize(
    ("status", "code", "answered", "attempts"),
    [
        (408, "llm.provider_timeout", 504, 3),
        (409, "provider.conflict", 409, 1),
        (413, "request.too_large", 413, 1),
        (429, "llm.rate_limited", 429, 3),
        (500, "llm.provider_error", 502, 3),
        (529, "llm.provider_error", 502, 3),
    ],
)
async def test_every_adapter_names_the_status_and_keeps_it(
    protocol: str,
    operation: str,
    status: int,
    code: str,
    answered: int,
    attempts: int,
    no_wait: None,
    replay_factory: list[ReplayServer],
) -> None:
    server = ReplayServer(protocol, [status] * 5)
    replay_factory.append(server)
    error = await _calls(protocol, operation, server)
    assert (error.code, error.status) == (code, answered)
    assert error.details["provider_status"] == status
    assert len(server.paths) == attempts


@pytest.mark.parametrize("operation", ["chat", "stream_chat"])
@pytest.mark.parametrize("protocol", ["openai_chat", "anthropic_messages", "gemini"])
async def test_no_answer_is_retried_and_reports_no_status(
    protocol: str, operation: str, no_wait: None, replay_factory: list[ReplayServer]
) -> None:
    server = ReplayServer(protocol, [NO_ANSWER] * 5)
    replay_factory.append(server)
    error = await _calls(protocol, operation, server)
    assert (error.code, error.status) == ("llm.provider_unavailable", 502)
    assert error.details == {}
    assert len(server.paths) == 3


@pytest.mark.parametrize(
    ("kind", "status", "code"),
    [
        ("ModelTimeoutException", 408, "llm.provider_timeout"),
        ("ServiceUnavailableException", 503, "llm.provider_error"),
        ("InternalServerException", 500, "llm.provider_error"),
        ("ModelNotReadyException", 429, "llm.provider_error"),
        ("ThrottlingException", 400, "llm.rate_limited"),
    ],
)
async def test_bedrocks_named_errors_keep_their_status(
    kind: str, status: int, code: str, no_wait: None, replay_factory: list[ReplayServer]
) -> None:
    refusal = Refusal(
        status,
        headers={"x-amzn-errortype": kind},
        body=json.dumps({"__type": kind, "message": "m"}).encode(),
    )
    server = ReplayServer("bedrock_converse", [refusal] * 5)
    replay_factory.append(server)
    error = await _calls("bedrock_converse", "chat", server)
    assert error.code == code
    assert error.details == {"provider_status": status}
    assert len(server.paths) == 3


# --- the URL slot is per call, not per adapter -----------------------------------------------


@pytest.mark.parametrize("protocol", PROTOCOLS)
async def test_concurrent_calls_through_one_adapter_record_their_own_urls(
    protocol: str, replay_factory: list[ReplayServer]
) -> None:
    """One adapter, two overlapping calls, two different routes.

    A service holds one adapter per provider and calls it concurrently, so a single URL slot on the
    adapter let one call record the other's route — or ``None`` after the other reset it. Two
    servers are used so the routes differ and a crossed record is visible rather than coincidental.
    """
    first = ReplayServer(protocol, [answer()])
    second = ReplayServer(protocol, [answer()])
    replay_factory += [first, second]
    adapter_one = adapter_for(protocol, f"{first.url}/c/con_one", credential(protocol))
    adapter_two = adapter_for(protocol, f"{second.url}/c/con_two", credential(protocol))
    await asyncio.gather(adapter_one.chat(minimal_request()), adapter_two.chat(minimal_request()))
    urls_one = [r.url for r in adapter_one.requests]  # type: ignore[attr-defined]
    urls_two = [r.url for r in adapter_two.requests]  # type: ignore[attr-defined]
    assert urls_one and all(u and "con_one" in u for u in urls_one), urls_one
    assert urls_two and all(u and "con_two" in u for u in urls_two), urls_two


# --- the answered model is what the provider said, or nothing --------------------------------


def test_openai_reports_none_when_the_response_names_no_model() -> None:
    from openai.types.chat import ChatCompletion

    payload = ChatCompletion.model_validate(
        {
            "id": "chatcmpl-x",
            "object": "chat.completion",
            "created": 1,
            "model": "",
            "choices": [
                {
                    "index": 0,
                    "message": {"role": "assistant", "content": "hi"},
                    "finish_reason": "stop",
                }
            ],
        }
    )
    assert openai_chat.decode_response(payload).answered_model is None


def test_gemini_reports_none_rather_than_the_requested_model() -> None:
    """The case that was wrong: the requested model was used when ``modelVersion`` was absent."""
    from google.genai import types as genai_types

    payload = genai_types.GenerateContentResponse.model_validate(
        {
            "candidates": [
                {"content": {"parts": [{"text": "hi"}], "role": "model"}, "finishReason": "STOP"}
            ]
        }
    )
    decoded = gemini.decode_response(payload, "gemini-2.5-flash")
    assert decoded.answered_model is None
    assert decoded.answered_model != "gemini-2.5-flash"


def test_bedrock_reports_none_for_chat_and_the_addressed_id_for_embeddings() -> None:
    """The distinction this adapter draws, pinned so it is not read as an inconsistency.

    Converse can be served by a model it never names, so ``answered_model`` is ``None``.
    ``InvokeModel`` addresses exactly one model by id, so the id *is* the answer.
    """
    chat = bedrock_converse.decode_response(
        {
            "output": {"message": {"role": "assistant", "content": [{"text": "hi"}]}},
            "stopReason": "end_turn",
        },
        "anthropic.some-model",
    )
    assert chat.answered_model is None
    assert bedrock_converse.embed_family("amazon.titan-embed-text-v2:0") == "titan"
    assert bedrock_converse.embed_family("cohere.embed-english-v3") == "cohere"
    assert bedrock_converse.embed_family("arn:aws:bedrock:us-east-1:1:provisioned-model/x") is None


# --- a stream cut short still ends ------------------------------------------------------------


def test_an_anthropic_stream_cut_off_before_message_stop_still_ends() -> None:
    """The protocol that had no tail: deltas, then the stream ends with no ``message_stop``.

    A consumer waiting for a stop event would otherwise wait for one that never comes. The reason
    is ``other`` and not ``end``, so a truncated answer does not report as a finished one.
    """
    decoder = anthropic_messages._StreamDecoder()
    tail = decoder.tail()
    assert [e.type for e in tail] == ["usage", "stop"]
    assert tail[-1].reason == "other"  # type: ignore[union-attr]
    assert decoder.tail() == [], "the tail must be emitted once"


# --- the retry bound counts wire calls --------------------------------------------------------


async def test_titan_embeddings_do_not_resend_a_text_that_succeeded(
    replay_factory: list[ReplayServer],
) -> None:
    """A transient failure on the third text must not restart the batch.

    One ``_send_embed`` attempt makes one ``InvokeModel`` call per text, so letting the outer bound
    retry the batch spent (texts x attempts) wire calls under a bound that says `attempts`, and
    resent texts that had already succeeded. The per-text retry keeps the bound per wire call.
    """
    vector = [0.1, 0.2, 0.3, 0.4]
    script = [
        EmbedResponse(answered_model="t", vectors=[vector], input_tokens=2),
        EmbedResponse(answered_model="t", vectors=[vector], input_tokens=2),
        ScriptedError("llm.provider_error"),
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
    adapter = bedrock_converse.BedrockConverseAdapter(
        f"{server.url}/c/con_test", BEDROCK_CREDENTIAL, models=models, timeout=5.0
    )
    response = await adapter.embed(
        EmbedRequest(model="amazon.titan-embed-text-v2:0", texts=["a", "b", "c"])
    )
    assert len(response.vectors) == 3
    # Four wire calls for three texts: the third failed once and was retried on its own. A batch
    # restart would have sent six or more, and the first two texts twice.
    assert len(server.paths) == 4
    # And the log counts wire calls, not batches, with each record naming what was sent. A single
    # aggregate record would say one request happened where four did.
    assert len(adapter.requests) == 4
    assert all(r.operation == "embed" for r in adapter.requests)
    assert all(r.embed is not None and r.embed.texts == ["a", "b", "c"] for r in adapter.requests)


def test_an_openai_stream_that_names_no_model_reports_none() -> None:
    """The streaming twin of the unary case: `""` is not "the provider did not say"."""
    decoder = openai_chat._StreamDecoder()
    tail = decoder.tail()
    usage = next(e for e in tail if e.type == "usage")
    assert usage.answered_model is None  # type: ignore[union-attr]


@pytest.mark.parametrize("protocol", PROTOCOLS)
async def test_every_adapter_can_be_closed(
    protocol: str, replay_factory: list[ReplayServer]
) -> None:
    """A service builds one adapter per provider; dropping one must not leak its pool.

    Bedrock is the case worth the parametrize: its client is botocore's and was the one left on the
    base class's no-op after the other three had a close.
    """
    server = ReplayServer(protocol, [answer()])
    replay_factory.append(server)
    adapter = adapter_for(protocol, f"{server.url}/c/con_test", credential(protocol))
    await adapter.chat(minimal_request())
    await adapter.aclose()  # type: ignore[attr-defined]
    await adapter.aclose()  # type: ignore[attr-defined]  # idempotent: a double close is not an error


# --- the provider's own message (oaf-engines#93) ---------------------------------------------

#: OpenRouter's answer for gpt-6-luna to a tool call id over 64 characters, as measured
#: 2026-11-27, trimmed to the parts this layer reads.
_ROUTED_REFUSAL = {
    "error": {
        "message": "Provider returned error",
        "code": 400,
        "metadata": {
            "raw": json.dumps(
                {
                    "error": {
                        "message": "Invalid 'input[2].call_id': string too long. Expected a "
                        "string with maximum length 64, but got a string with length 82 instead.",
                        "type": "invalid_request_error",
                        "param": "input[2].call_id",
                        "code": "string_above_max_length",
                    }
                }
            ),
            "provider_name": "OpenAI",
        },
    }
}


def test_a_refusal_keeps_the_providers_own_message() -> None:
    error = failure_for_status(400, _ROUTED_REFUSAL)
    assert error.code == "request.validation"
    assert error.details["provider_status"] == 400
    assert error.details["provider_message"].startswith(
        "Invalid 'input[2].call_id': string too long"
    )


def test_the_openai_sdk_shape_is_read_too() -> None:
    """``openai`` may hand over the ``error`` object alone."""
    error = failure_for_status(400, {"message": "Unknown parameter: 'foo'.", "code": None})
    assert error.details["provider_message"] == "Unknown parameter: 'foo'."


def test_a_router_message_is_kept_when_the_raw_body_is_not_json() -> None:
    body = {"error": {"message": "Provider returned error", "metadata": {"raw": "<html>"}}}
    assert failure_for_status(400, body).details["provider_message"] == "Provider returned error"


@pytest.mark.parametrize(
    "leak",
    [
        "the-adapters-own-credential-value",
        "Bearer abc.def-ghi",
        "sk-or-v1-0123456789abcdef",
        "A" * 48,
    ],
)
def test_a_secret_in_the_message_is_redacted(leak: str) -> None:
    body = {"error": {"message": f"bad header {leak} sent"}}
    said = failure_for_status(400, body, ("the-adapters-own-credential-value",))
    message = said.details["provider_message"]
    assert leak not in message and "[redacted]" in message, message


def test_the_message_is_one_bounded_line() -> None:
    body = {"error": {"message": "line one\nline two " + "word " * 200}}
    message = failure_for_status(400, body).details["provider_message"]
    assert "\n" not in message and len(message) <= 300


def test_a_server_error_keeps_no_message() -> None:
    body = {"error": {"message": "upstream overloaded"}}
    assert "provider_message" not in failure_for_status(503, body).details


def test_a_body_with_no_message_adds_nothing() -> None:
    assert failure_for_status(400, {"error": {"code": "x"}}).details == {"provider_status": 400}
    assert failure_for_status(400, "not json").details == {"provider_status": 400}


def test_a_deeply_nested_raw_body_is_not_a_crash() -> None:
    """A ``RecursionError`` escaping here would carry the vendor exception, and its credential."""
    body = {"error": {"message": "outer", "metadata": {"raw": "[" * 100_000 + "]" * 100_000}}}
    assert failure_for_status(400, body).details["provider_message"] == "outer"
    deep = "[" * 5_000 + "]" * 5_000
    assert (
        failure_for_status(400, {"error": {"message": "o", "metadata": {"raw": deep}}}).details[
            "provider_message"
        ]
        == "o"
    )


@pytest.mark.parametrize("status", [401, 403])
def test_a_key_refusal_keeps_no_message(status: int) -> None:
    body = {"error": {"message": "Incorrect API key provided: sk-abc1****wxyz."}}
    assert "provider_message" not in failure_for_status(status, body).details


def test_a_short_credential_is_not_replaced_verbatim() -> None:
    said = failure_for_status(400, {"error": {"message": "tool output too long"}}, ("o",))
    assert said.details["provider_message"] == "tool output too long"


def test_the_openai_adapter_redacts_its_own_credential() -> None:
    """The wiring, through ``_translate`` with the SDK's own exception: drop the credential argument
    at the call site and this fails, because the key is not key-shaped enough for the patterns."""
    import httpx
    import openai

    secret = "plain words key 7"
    adapter = openai_chat.OpenAIChatAdapter("https://broker.invalid/v1", SecretStr(secret))
    request = httpx.Request("POST", "https://broker.invalid/v1/chat/completions")
    body = {"error": {"message": f"bad value {secret} in input[2]"}}
    response = httpx.Response(400, request=request, json=body)
    exc = openai.BadRequestError("Error code: 400", response=response, body=body)
    error = adapter._translate(exc)
    assert isinstance(error, ApiError)
    message = error.details["provider_message"]
    assert secret not in message and "[redacted]" in message, message
