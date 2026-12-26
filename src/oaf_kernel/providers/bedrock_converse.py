# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""``bedrock_converse``: AWS Bedrock Converse, embeddings through ``InvokeModel`` (ADR 0001 rule 3).

This adapter runs in two places and authenticates differently in each (ADR 0001 rule 8, which
amends ADR 0019 rule 1 with a ``sign (SigV4)`` injection kind):

* **Platform side**, testing a tenant's key: the credential is the tenant's static access key pair
  and this adapter signs its own requests with SigV4.
* **Inside a box**, through the broker: the credential is the run's broker token, the adapter sends
  **unsigned** requests to the broker route, and the broker sets the upstream host and signs.

**How one credential carries both.** A vault secret is one value, so the pair is held as
``"<access_key_id>:<secret_access_key>"`` (optionally a third ``:<session_token>`` segment) and
anything without a separator is a broker token. The shape decides the mode, which is why
``signing_mode`` is a function with its own test rather than a flag a caller passes: a caller that
got the flag wrong would send an unsigned request to AWS, which fails in a way that reads as a bad
key rather than as a missing signature.

``boto3`` is synchronous, so every call runs in a worker thread. The client is built once and
reused;
botocore clients are thread-safe for calls, and building one per request costs a credential
resolution each time.
"""

import asyncio
import json
from collections.abc import AsyncIterator, Iterator, Sequence
from functools import cache
from typing import Any, ClassVar, Literal, cast

from pydantic import SecretStr

from oaf_kernel.errors import ApiError
from oaf_kernel.providers._adapter import (
    RETRY_BUDGET,
    SENT_URL,
    HttpLLMAdapter,
    RetryBudget,
    TransientProviderError,
    UrlSlot,
    failure_for_status,
    missing_extra,
    record_sent_url,
    retry_after_seconds,
    sleep_for,
    transient_for_status,
    wait_before_next_attempt,
)
from oaf_kernel.providers.fake import RecordedRequest
from oaf_kernel.providers.types import (
    DEFAULT_MAX_RETRIES,
    ChatRequest,
    ChatResponse,
    EmbedRequest,
    EmbedResponse,
    ForceTool,
    ImagePart,
    Message,
    ModelInfo,
    OpaquePart,
    ProviderProtocol,
    ReasoningDelta,
    StopEvent,
    StopReason,
    StreamEvent,
    TextDelta,
    TextPart,
    ToolCallArgumentDelta,
    ToolCallEnd,
    ToolCallPart,
    ToolCallStart,
    ToolResultPart,
    UsageEvent,
)

DEFAULT_MAX_TOKENS = 4096

#: The name Converse requires beside a JSON schema in ``outputConfig.textFormat``.
STRUCTURED_SCHEMA_NAME = "structured_answer"

_STOP: dict[str, StopReason] = {
    "end_turn": "end",
    "stop_sequence": "end",
    "tool_use": "tool_call",
    "max_tokens": "max_tokens",
    "content_filtered": "content_filter",
    "guardrail_intervened": "content_filter",
}

#: Bedrock's throttling errors, which are 4xx and must still be retried: a 400
#: ``ThrottlingException`` is the same event as a 429 elsewhere, and ``transient_for_status`` alone
#: would let it through as the caller's fault.
_THROTTLE_CODES = frozenset({"ThrottlingException", "TooManyRequestsException"})
#: Bedrock's other transient errors, each one an answer, whatever status it came with.
_TIMEOUT_CODES = frozenset({"ModelTimeoutException"})
_SERVER_ERROR_CODES = frozenset(
    {
        "ServiceUnavailableException",
        "InternalServerException",
        "ModelNotReadyException",
    }
)


def _stop_reason(value: str | None) -> StopReason:
    return _STOP.get(value or "", "other")


def signing_mode(credential: SecretStr) -> Literal["sigv4", "unsigned"]:
    """``sigv4`` for an access key pair, ``unsigned`` for a broker token.

    An empty credential is ``unsigned`` too: botocore would otherwise look for ambient AWS
    credentials in the environment and sign with the *host's* identity, which is a different
    tenant's call made with the installation's own key.
    """
    secret = credential.get_secret_value()
    return "sigv4" if ":" in secret else "unsigned"


def aws_key_pair(credential: SecretStr) -> tuple[str, str, str | None]:
    """``(access_key_id, secret_access_key, session_token)`` from the stored pair."""
    parts = credential.get_secret_value().split(":")
    if len(parts) < 2 or not parts[0] or not parts[1]:
        raise ApiError("provider.key_required", status=400, details={"field": "credential"})
    return parts[0], parts[1], parts[2] if len(parts) > 2 and parts[2] else None


def _blocks(message: Message) -> list[dict[str, Any]]:
    blocks: list[dict[str, Any]] = []
    for part in message.parts:
        if isinstance(part, TextPart):
            blocks.append({"text": part.text})
        elif isinstance(part, ImagePart):
            fmt = part.media_type.rsplit("/", 1)[-1]
            blocks.append({"image": {"format": fmt, "source": {"bytes": part.data}}})
        elif isinstance(part, ToolCallPart):
            blocks.append(
                {"toolUse": {"toolUseId": part.id, "name": part.name, "input": part.arguments}}
            )
        elif isinstance(part, ToolResultPart):
            blocks.append(
                {
                    "toolResult": {
                        "toolUseId": part.tool_call_id,
                        "content": [{"text": part.content}],
                        "status": "error" if part.is_error else "success",
                    }
                }
            )
        elif isinstance(part, OpaquePart):
            if kept := _content_block_fields(part.data):
                blocks.append(kept)
    return blocks


@cache
def content_block_members() -> frozenset[str]:
    """The keys a Converse ``ContentBlock`` declares, read from botocore's own service model.

    Read rather than listed so it cannot drift from the SDK that validates against it: botocore
    refuses an unknown member before the request leaves the process, and a hand-kept list here
    would start rejecting blocks AWS had added. Loaded without a client, so no credentials or
    network are involved.
    """
    from botocore.session import get_session

    model = get_session().get_service_model("bedrock-runtime")
    # botocore's shape objects are typed loosely (every member is a `Shape`), so the walk down to
    # the content block is cast rather than checked: a wrong turn here raises a KeyError on import
    # of the first Bedrock adapter, which is a louder failure than a silent empty set.
    shape = cast(Any, model.operation_model("Converse").input_shape)
    content = shape.members["messages"].member.members["content"].member
    return frozenset(cast("dict[str, Any]", content.members))


def _content_block_fields(data: dict[str, Any]) -> dict[str, Any]:
    """``data`` narrowed to declared content-block keys.

    What must survive a round trip is ``reasoningContent``, the continuation data this protocol
    produces. Anything else was not produced by this protocol — which the opaque part's provider tag
    was supposed to guarantee — and is dropped rather than sent as a request botocore will refuse.
    """
    allowed = content_block_members()
    return {k: v for k, v in data.items() if k in allowed}


def encode_messages(messages: Sequence[Message]) -> tuple[list[dict[str, Any]], list[Any]]:
    """``(messages, system)``: Converse takes system turns separately, like Anthropic's protocol."""
    out: list[dict[str, Any]] = []
    system: list[Any] = []
    for message in messages:
        if message.role == "system":
            system.extend({"text": p.text} for p in message.parts if isinstance(p, TextPart))
            continue
        role = "user" if message.role in ("user", "tool") else "assistant"
        blocks = _blocks(message)
        if not blocks:
            continue
        if out and out[-1]["role"] == role:
            out[-1]["content"].extend(blocks)
            continue
        out.append({"role": role, "content": blocks})
    return out, system


def encode_request(req: ChatRequest) -> dict[str, Any]:
    messages, system = encode_messages(req.messages)
    config: dict[str, Any] = {"maxTokens": req.max_tokens or DEFAULT_MAX_TOKENS}
    if req.temperature is not None:
        config["temperature"] = req.temperature
    body: dict[str, Any] = {
        "modelId": req.model,
        "messages": messages,
        "inferenceConfig": config,
    }
    if system:
        body["system"] = system
    if req.tools:
        body["toolConfig"] = {
            "tools": [
                {
                    "toolSpec": {
                        "name": t.name,
                        **({"description": t.description} if t.description else {}),
                        "inputSchema": {"json": t.parameters},
                    }
                }
                for t in req.tools
            ],
            "toolChoice": _tool_choice(req),
        }
    if (output_config := _output_config(req)) is not None:
        body["outputConfig"] = output_config
    return body


def _output_config(req: ChatRequest) -> dict[str, Any] | None:
    """``outputConfig``: the native JSON-Schema mode, and the reasoning effort if asked for.

    Converse's own shape, read from botocore's service model: ``outputConfig.textFormat`` takes
    ``type`` (whose only value is ``json_schema``) and ``structure.jsonSchema`` (ADR 0001 rule 4's
    native path). ``effort`` is a sibling field, so both are built together.

    ``jsonSchema`` **wraps** the schema rather than being it: its own members are ``schema``,
    ``name`` and ``description``, so passing the schema straight in puts the schema's ``type`` and
    ``properties`` where botocore expects those three and the request is refused before it is sent.
    And ``schema`` is a **string** on this protocol — the serialised document, not a nested object —
    which is the one place in these four adapters where a schema is sent as text.
    """
    config: dict[str, Any] = {}
    if req.response_schema is not None:
        config["textFormat"] = {
            "type": "json_schema",
            "structure": {
                "jsonSchema": {
                    "name": STRUCTURED_SCHEMA_NAME,
                    "schema": json.dumps(req.response_schema),
                }
            },
        }
    if req.reasoning:
        config["effort"] = req.reasoning
    return config or None


def _tool_choice(req: ChatRequest) -> dict[str, Any]:
    if isinstance(req.tool_choice, ForceTool):
        return {"tool": {"name": req.tool_choice.name}}
    if req.tool_choice == "required":
        return {"any": {}}
    # Converse has no "none": a request that forbids tools is sent without a tool config at all,
    # which the caller gets by passing no tools. "auto" is the only remaining honest mapping.
    return {"auto": {}}


def _usage(usage: Any) -> tuple[int | None, int | None, int | None]:
    if not usage:
        return None, None, None
    return (
        usage.get("inputTokens"),
        usage.get("outputTokens"),
        usage.get("cacheReadInputTokens"),
    )


def decode_response(payload: Any, model: str) -> ChatResponse:
    """One Converse response.

    ``answered_model`` is ``None``: Converse returns no model identifier, in either its unary or its
    streaming form. ``model`` — the requested one — is used only to tag an opaque reasoning block,
    which has to name the model it may be replayed to, and that is the requested one by definition.
    Putting it in ``answered_model`` would assert the provider confirmed serving it, which it never
    said.
    """
    message = (payload.get("output") or {}).get("message") or {}
    parts: list[Any] = []
    for block in message.get("content") or []:
        if "text" in block:
            parts.append(TextPart(text=block["text"]))
        elif "toolUse" in block:
            use = block["toolUse"]
            raw = use.get("input")
            parts.append(
                ToolCallPart(
                    id=use.get("toolUseId", ""),
                    name=use.get("name", ""),
                    arguments=raw if isinstance(raw, dict) else {"value": raw},
                )
            )
        elif "reasoningContent" in block:
            parts.append(OpaquePart(provider="bedrock_converse", model=model, data=dict(block)))
    input_tokens, output_tokens, cached = _usage(payload.get("usage"))
    return ChatResponse(
        answered_model=None,
        message=Message(role="assistant", parts=parts),
        stop_reason=_stop_reason(payload.get("stopReason")),
        input_tokens=input_tokens,
        output_tokens=output_tokens,
        cached_tokens=cached,
    )


class _StreamDecoder:
    """Converse stream events to neutral stream events.

    ``answered_model`` on the usage event is ``None`` for the same reason as the unary path's:
    ``messageStart`` carries only ``role`` and ``metadata`` only metrics and usage.

    Usage arrives in a trailing ``metadata`` event, after ``messageStop``. The stop event is held
    back until usage has been seen so a consumer gets usage before stop, which is the order every
    other protocol here produces and the order the suite pins.
    """

    def __init__(self, model: str) -> None:
        del model  # Converse names no model; nothing here reports the requested one
        self._model: str | None = None
        self._calls: dict[int, str] = {}
        self._stop: str | None = None
        self._usage: tuple[int | None, int | None, int | None] = (None, None, None)
        self._told = False

    def event(self, event: dict[str, Any]) -> list[StreamEvent]:
        if start := event.get("contentBlockStart"):
            index = start.get("contentBlockIndex", 0)
            use = (start.get("start") or {}).get("toolUse") or {}
            if use:
                call_id = use.get("toolUseId", "")
                self._calls[index] = call_id
                return [ToolCallStart(id=call_id, name=use.get("name", ""))]
            return []
        if delta_event := event.get("contentBlockDelta"):
            return self._delta(delta_event)
        if stop_block := event.get("contentBlockStop"):
            index = stop_block.get("contentBlockIndex", 0)
            call_id = self._calls.pop(index, None)
            return [ToolCallEnd(id=call_id)] if call_id else []
        if message_stop := event.get("messageStop"):
            self._stop = message_stop.get("stopReason")
            return []
        if metadata := event.get("metadata"):
            self._usage = _usage(metadata.get("usage"))
            return self.tail()
        return []

    def tail(self) -> list[StreamEvent]:
        """The usage and stop events, emitted exactly once.

        Converse reports usage in a ``metadata`` event that follows ``messageStop``, so the pair is
        emitted there. ``tail`` is called again when the stream ends: a stream that carried no
        metadata still yields a stop, because a consumer waiting for one would otherwise wait for
        an event that is never coming. ``_told`` is what keeps the ordinary path to one of each.
        """
        if self._told:
            return []
        self._told = True
        input_tokens, output_tokens, cached = self._usage
        return [
            *(ToolCallEnd(id=i) for i in self._calls.values()),
            UsageEvent(
                answered_model=self._model,
                input_tokens=input_tokens,
                output_tokens=output_tokens,
                cached_tokens=cached,
            ),
            StopEvent(reason=_stop_reason(self._stop)),
        ]

    def _delta(self, event: dict[str, Any]) -> list[StreamEvent]:
        index = event.get("contentBlockIndex", 0)
        delta = event.get("delta") or {}
        if "text" in delta:
            return [TextDelta(text=delta["text"])]
        if "reasoningContent" in delta:
            text = (delta["reasoningContent"] or {}).get("text") or ""
            return [ReasoningDelta(text=text)] if text else []
        if "toolUse" in delta and (call_id := self._calls.get(index)):
            return [
                ToolCallArgumentDelta(id=call_id, delta=(delta["toolUse"] or {}).get("input") or "")
            ]
        return []


#: ``InvokeModel`` embedding bodies, by model-id prefix. Bedrock has no one embedding shape: each
#: family has its own request and response field names, so an unknown family is refused by name
#: rather than sent a body shaped for somebody else's model.
_EMBED_FAMILIES: dict[str, str] = {"amazon.titan-embed": "titan", "cohere.embed": "cohere"}


def embed_family(model: str) -> str | None:
    """The embedding body shape for ``model``, from its id, or ``None`` if the id does not say."""
    return next((f for prefix, f in _EMBED_FAMILIES.items() if model.startswith(prefix)), None)


class BedrockConverseAdapter(HttpLLMAdapter):
    """AWS Bedrock Converse over ``boto3``."""

    protocol: ClassVar[ProviderProtocol] = "bedrock_converse"

    def __init__(
        self,
        base_url: str,
        credential: SecretStr,
        *,
        region: str = "us-east-1",
        models: Sequence[ModelInfo] = (),
        max_retries: int = DEFAULT_MAX_RETRIES,
        timeout: float = 60.0,
        embed_family: str | None = None,
    ) -> None:
        super().__init__(base_url, credential, models=models, max_retries=max_retries)
        self.region = region
        #: Which ``InvokeModel`` embedding body to use when the model id does not announce a family.
        #: Needed because a provisioned-throughput model is addressed by ARN
        #: (``arn:aws:bedrock:…:provisioned-model/…``), which names no family at all, and Bedrock
        #: offers no call that reports one. Left unset, the family comes from the id.
        self.embed_family = embed_family
        self.mode = signing_mode(credential)
        try:
            import boto3
            from botocore import UNSIGNED
            from botocore.config import Config
        except ModuleNotFoundError as exc:  # pragma: no cover - exercised by the extras test
            raise missing_extra("boto3") from exc
        # botocore's own retrying is off for the same reason the other SDKs' is (ADR 0001 rule 6).
        config = Config(
            retries={"max_attempts": 0, "mode": "standard"},
            read_timeout=timeout,
            connect_timeout=timeout,
            **({"signature_version": UNSIGNED} if self.mode == "unsigned" else {}),
        )
        keys: dict[str, Any] = {}
        if self.mode == "sigv4":
            access, secret, session = aws_key_pair(credential)
            keys = {
                "aws_access_key_id": access,
                "aws_secret_access_key": secret,
                "aws_session_token": session,
            }
        self._client = boto3.client(
            "bedrock-runtime",
            region_name=region,
            endpoint_url=self.base_url,
            config=config,
            **keys,
        )
        self._client.meta.events.register("before-send.*", self._before_send)

    async def aclose(self) -> None:
        """Release botocore's connection pool.

        The only adapter whose client is synchronous, so the close runs in a worker thread like
        every other call it makes.
        """
        await asyncio.to_thread(self._client.close)

    def _before_send(self, request: Any, **_: Any) -> None:
        """Record where the attempt went, and carry the broker token when unsigned.

        The broker authenticates the run by its token (ADR 0019); botocore in unsigned mode adds no
        authorization of its own, so it is set here. Nothing reads the recorded URL but the
        broker-route test, and the token is a header, so the URL carries no secret.
        """
        record_sent_url(str(getattr(request, "url", "") or "") or None)
        if self.mode == "unsigned":
            request.headers["authorization"] = f"Bearer {self._credential.get_secret_value()}"

    def _translate(self, exc: Exception) -> Exception:
        """As the other adapters': never the vendor exception, which holds the request."""
        from botocore import exceptions as bex

        if isinstance(exc, ApiError):
            return exc
        if isinstance(exc, bex.ClientError):
            error = exc.response.get("Error") or {}
            code = error.get("Code") or ""
            metadata = cast("dict[str, Any]", exc.response.get("ResponseMetadata") or {})
            # **Read before the branches, and given to every one of them.** This is the adapter
            # whose transient failures do not all come from the status: a 400
            # ``ThrottlingException`` is a rate limit, and its branch returned before the status was
            # ever looked at. Computing the wait inside the status branch alone meant the one error
            # most likely to carry a ``Retry-After`` was the one that ignored it -- measured, as a
            # 0.25 s backoff where the provider had asked for 2 s.
            #
            # ``response_retry_after`` is no use here: ``exc.response`` is a plain dict with no
            # ``headers`` attribute, so it would correctly answer ``None`` for every Bedrock call
            # and this adapter would silently never honour the header. botocore keeps them in the
            # metadata, lower-cased.
            headers = cast("dict[str, Any]", metadata.get("HTTPHeaders") or {})
            value = headers.get("retry-after")
            retry_after = retry_after_seconds(value if isinstance(value, str) else None)
            status = metadata.get("HTTPStatusCode")
            for codes, named in (
                (_THROTTLE_CODES, "llm.rate_limited"),
                (_TIMEOUT_CODES, "llm.provider_timeout"),
                (_SERVER_ERROR_CODES, "llm.provider_error"),
            ):
                if code in codes:
                    return TransientProviderError(named, retry_after, provider_status=status)
            return transient_for_status(status, retry_after) or failure_for_status(status)
        if isinstance(
            exc,
            bex.EndpointConnectionError | bex.ConnectTimeoutError | bex.ReadTimeoutError,
        ):
            return TransientProviderError("llm.provider_unavailable")
        return ApiError("platform.internal", status=500)

    async def _send_chat(self, req: ChatRequest) -> ChatResponse:
        body = encode_request(req)
        payload = await self.guard(asyncio.to_thread(lambda: self._client.converse(**body)))
        return decode_response(payload, req.model)

    async def _send_stream(self, req: ChatRequest) -> AsyncIterator[StreamEvent]:
        body = encode_request(req)
        decoder = _StreamDecoder(req.model)
        response = await self.guard(asyncio.to_thread(lambda: self._client.converse_stream(**body)))
        stream: Iterator[dict[str, Any]] = iter(cast(Any, response.get("stream")) or ())
        # The event stream is a blocking iterator: each step is taken in a worker thread so the
        # event loop is not held for the length of the model's answer.
        while True:
            event = await self.guard(asyncio.to_thread(lambda: next(stream, None)))
            if event is None:
                for decoded in decoder.tail():
                    yield decoded
                return
            for decoded in decoder.event(event):
                yield decoded

    async def _send_embed(self, req: EmbedRequest) -> EmbedResponse:
        """Embeddings through ``InvokeModel`` (ADR 0001 rule 3), one call per text for Titan.

        Titan embeds one string per call; Cohere takes the batch. The per-text loop is Titan's API,
        not a choice: batching would mean sending a field it does not read.
        """
        family = self.embed_family or embed_family(req.model)
        if family not in ("titan", "cohere"):
            raise ApiError(
                "llm.capability_missing", status=400, details={"capability": "embeddings"}
            )
        vectors: list[list[float]] = []
        tokens: int | None = None
        # One budget for this whole batch: ``embed`` opened the call's, and the fallback is for a
        # direct ``_send_embed`` with no public call around it.
        budget = RETRY_BUDGET.get() or RetryBudget()
        if family == "titan":
            # One wire call per text, each retried and recorded on its own. The bound in
            # ``HttpLLMAdapter`` is per attempt of ``_send_embed``, so letting a transient failure
            # on the third text restart the batch would resend the first two and spend
            # (texts x attempts) calls under a bound that says `attempts`. Retrying here keeps the
            # bound per wire call and never resends a text that already succeeded; a final failure
            # is raised as an ApiError so the outer loop does not retry the batch on top.
            for text in req.texts:
                payload = await self._invoke_bounded(req.model, {"inputText": text}, req, budget)
                vectors.append([float(v) for v in payload.get("embedding") or []])
                count = payload.get("inputTextTokenCount")
                tokens = (tokens or 0) + count if count is not None else tokens
        else:
            payload = await self._invoke_bounded(
                req.model,
                {"texts": list(req.texts), "input_type": "search_document"},
                req,
                budget,
            )
            vectors = [[float(v) for v in vector] for vector in payload.get("embeddings") or []]
        # ``answered_model`` is the requested id here, and that is not the substitution the chat
        # path refuses. ``InvokeModel`` addresses exactly one model by id — there is no alias to
        # resolve and nothing else could have served it — whereas Converse's chat path can be
        # served by a model whose name it never states. ``EmbedResponse.answered_model`` is also
        # still non-nullable (oaf-kernel#73's ruling), so there is no way to say "unknown" here.
        return EmbedResponse(answered_model=req.model, vectors=vectors, input_tokens=tokens)

    async def _invoke_bounded(
        self, model: str, body: dict[str, Any], req: EmbedRequest, budget: RetryBudget
    ) -> dict[str, Any]:
        """One ``InvokeModel`` call, retried within this adapter's bound.

        **Every** attempt is recorded, success included, and each record carries ``req`` — a record
        without it names neither the model nor the texts that were sent, which is the whole value
        of the log. Recording here is why ``HttpLLMAdapter.embed`` records nothing for this
        adapter: the wire calls are counted once, here, where they happen.
        """
        last: TransientProviderError | None = None
        # **The budget belongs to the public call, and this loop runs inside one.** Titan embeds one
        # text per request, so a batch of three runs this loop three times inside
        # ``HttpLLMAdapter.embed``'s own: a fresh budget here would have been four independent 5 s
        # allowances, letting one ``embed`` wait 20 s while every loop stayed inside the cap. A
        # review round found it with ``Retry-After: 5`` twice over.
        #
        # The budget is given by the caller, so the fallback for ``_send_embed`` called outside
        # ``embed`` is opened ONCE for the batch, in ``_send_embed``. It used to be
        # ``RETRY_BUDGET.get() or RetryBudget()`` right here -- inside the per-text method -- which
        # made the fallback one budget per text while the comment beside it claimed one per batch.
        # A round quoted that sentence back. ``test_every_public_call_opens_one_budget`` is what
        # keeps the real path off the fallback at all.
        for attempt in range(self.max_retries + 1):
            SENT_URL.set(UrlSlot())
            try:
                payload = await self._invoke(model, body)
            except TransientProviderError as exc:
                self._record(RecordedRequest("embed", embed=req, url=self._url()))
                last = exc
                # **The fourth copy of this loop.** #262 was written against the three in
                # ``_adapter``; this is Titan's per-text retry and carried the same bare
                # ``continue``, so a rate-limited batch would have burned its attempts here at full
                # speed while the other three waited. Found by reading for a fourth instance rather
                # than by a test, which is the only way an absent wait announces itself.
                if attempt == self.max_retries:
                    break
                wait = wait_before_next_attempt(exc, attempt, budget)
                if wait is None:
                    break
                await sleep_for(wait)
                continue
            except Exception:
                self._record(RecordedRequest("embed", embed=req, url=self._url()))
                raise
            self._record(RecordedRequest("embed", embed=req, url=self._url()))
            return payload
        assert last is not None
        raise last.as_api_error()

    async def _invoke(self, model: str, body: dict[str, Any]) -> dict[str, Any]:
        response = await self.guard(
            asyncio.to_thread(
                lambda: self._client.invoke_model(
                    modelId=model, body=json.dumps(body), contentType="application/json"
                )
            )
        )
        # The body is a streaming handle, so reading it is a second trip to the wire and can fail
        # on its own. Guarded for the same reason the call is: an unguarded vendor exception here
        # would leave this layer carrying the request that holds the credential.
        raw = await self.guard(asyncio.to_thread(lambda: response["body"].read()))
        parsed: dict[str, Any] = json.loads(raw)
        return parsed
