# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""The HTTP adapter for internal contracts (ADR 0020).

``mount_internal`` serves a contract ``Protocol`` implementation on the internal listener and
``internal_client`` calls one; both read ``declared_operations`` and nothing else.

Order of every server call, each step refusing before the next one runs:

0. every candidate bearer value in the credential headers is held by the masking filter
   (``MaskingFilter.hold``: no expiry while the call runs, error handling included), before
   anything can refuse the call;
1. ``Authorization: Service <token>``: one header, within the size cap, parsed (401
   ``auth.unauthenticated``);
2. ``OAF-Deadline``: one header, within the cap, parsed (400 ``request.validation``) and checked
   (already past: 504 ``platform.deadline_exceeded``), from the headers alone, before the database
   is touched;
3. the token verified by ``oaf.verify_service_token`` on a ``no_tenant_transaction``, before any
   credential is bound (401 ``auth.unauthenticated``). The lookup runs inside
   ``min(time left, auth_timeout)`` (``AUTH_TIMEOUT``, 2 s, by default); running out answers 503
   ``platform.unavailable``, never a pass;
4. the caller on the operation's allow-list (403 ``auth.forbidden``);
5. the other headers, each once and within the cap (400 ``request.validation``): ``Idempotency-Key``
   (required on a mutating operation), ``traceparent`` (W3C version 00); the deadline is checked
   again, since the lookup took time;
6. from here the absolute deadline bounds everything: the body is read as a stream up to the
   operation's ``max_body_bytes`` (1 MiB by default) and refused past it with 413
   ``request.too_large``, whatever ``Content-Length`` says or whether it is sent; then validated
   (422 ``request.validation``);
7. a no-tenant operation takes no credential (403 ``auth.credential_kind_not_accepted`` if one is
   forwarded) and runs on a ``no_tenant_transaction``. Any other operation takes
   ``OAF-On-Behalf-Of: <sha256 hex>;<tenant>`` and ``OAF-Source`` (400 if missing or invalid), opens
   ``scoped_transaction``, reads ``oaf.current_credential_kind()`` first and refuses a missing or
   disallowed kind (403 ``auth.credential_kind_not_accepted``), then asks the service's
   ``context_resolver`` for the real ``TenantContext`` (actor and all);
8. a mutating operation claims its key in that transaction (``oaf_kernel.internal.idempotency``):
   a committed duplicate is replayed without running the handler, a different request or actor is
   422 ``request.idempotency_mismatch``, and a running duplicate is waited for up to the deadline
   (504 ``platform.deadline_exceeded``);
9. the deadline is checked once more, immediately before the handler, which runs inside that
   transaction. The calling service is ``current_service``; it is never the actor. A mutating
   operation's response is recorded on its row before the transaction commits.
"""

import asyncio
import json
import math
import time
from collections.abc import Awaitable, Callable
from contextlib import ExitStack
from contextvars import ContextVar
from dataclasses import dataclass
from typing import Any, cast

import httpx
from fastapi import FastAPI, Request, Response
from fastapi.responses import JSONResponse
from opentelemetry import trace
from opentelemetry.context import Context
from opentelemetry.trace import SpanKind
from opentelemetry.trace.propagation.tracecontext import TraceContextTextMapPropagator
from pydantic import BaseModel, SecretBytes, SecretStr, ValidationError
from pydantic_core import to_jsonable_python
from sqlalchemy.ext.asyncio import AsyncConnection, AsyncEngine

from oaf_kernel.context import AuditSource, CredentialKind, TenantContext
from oaf_kernel.db import (
    bind_credential,
    current_tenant_context,
    no_tenant_transaction,
    scope_transaction,
)
from oaf_kernel.errors import ApiError
from oaf_kernel.ids import to_uuid
from oaf_kernel.internal import idempotency
from oaf_kernel.internal.contract import (
    Operation,
    contract_id,
    declared_operations,
    operation_path,
)
from oaf_kernel.internal.identity import (
    AUTHORIZATION,
    DEADLINE,
    IDEMPOTENCY_KEY,
    ON_BEHALF_OF,
    SOURCE,
    TRACEPARENT,
    call_deadline,
    call_traceparent,
    check_sizes,
    current_idempotency_key,
    current_service,
    format_deadline,
    parse_deadline,
    parse_idempotency_key,
    parse_on_behalf_of,
    parse_service_token,
    parse_source,
    parse_traceparent,
    remaining,
    secrets_in,
    single,
    verify_service_token,
)
from oaf_kernel.logmask import MaskingFilter

# The connection of the transaction the running handler is inside; set per call.
current_connection: ContextVar[AsyncConnection | None] = ContextVar(
    "oaf_internal_connection", default=None
)

# Attach this filter to the service's log handlers when no filter is passed to ``mount_internal``.
internal_masking_filter = MaskingFilter()

# W3C trace context only (ADR 0020 point 6): ``traceparent``, never baggage.
_W3C = TraceContextTextMapPropagator()


def _tracer() -> trace.Tracer:
    """The global tracer: a no-op until ``oaf_kernel.telemetry.setup_telemetry`` installs one."""
    return trace.get_tracer("oaf_kernel.internal")


def _trace_parent(traceparent: str | None) -> Context | None:
    """The OpenTelemetry context a ``traceparent`` names, or ``None`` for the current one."""
    return _W3C.extract({TRACEPARENT: traceparent}) if traceparent is not None else None


# Seconds the service-token lookup may take when the call's deadline leaves more (ADR 0020
# amendment 8). ``mount_internal(auth_timeout=...)`` sets another.
AUTH_TIMEOUT = 2.0


@dataclass(frozen=True)
class ForwardedCall:
    """What the callee knows about a forwarded credential once the database has vouched for it."""

    credential_hash: SecretStr
    tenant_id: str
    kind: CredentialKind
    service: str  # the authenticated calling service: not the actor
    source: AuditSource  # the audit source the caller forwarded in ``OAF-Source``


# Turns a forwarded credential into the real ``TenantContext``, actor included. It runs inside the
# scoped transaction (on its connection) after the kind check. The service owning the credentials
# supplies it (M1's, in ``oaf-api``); the kernel has no default and never guesses an actor.
ContextResolverFn = Callable[[AsyncConnection, ForwardedCall], Awaitable[TenantContext]]


def _not_accepted() -> ApiError:
    return ApiError("auth.credential_kind_not_accepted", status=403)


def _deadline_exceeded() -> ApiError:
    return ApiError("platform.deadline_exceeded", status=504)


def _too_large() -> ApiError:
    return ApiError("request.too_large", status=413)


def mount_internal(
    app: FastAPI,
    module: str,
    major: int,
    impl: object,
    protocol: type,
    *,
    engine: AsyncEngine,
    context_resolver: ContextResolverFn,
    masking_filter: MaskingFilter | None = None,
    clock: Callable[[], float] = time.time,
    auth_timeout: float = AUTH_TIMEOUT,
    idempotency_schema: str | None = None,
) -> None:
    """Serve ``POST /internal/<module>/v<major>/<op>`` for each operation of ``protocol``.

    ``module`` and ``major`` must equal the protocol's ``@contract`` declaration. ``engine`` comes
    from ``oaf_kernel.db.create_engine``. ``context_resolver`` is required: without one there is
    no honest actor for a forwarded credential. Credential values are held by
    ``masking_filter`` (default: ``internal_masking_filter``) and kept registered for the whole
    call. ``auth_timeout`` bounds the service-token lookup, in seconds.

    ``idempotency_schema`` is the callee's own schema holding the two tables of
    ``oaf_kernel.internal.idempotency``; mounting a contract with a mutating operation without it
    is refused (``ValueError``), so no mutating operation is served without deduplication.
    """
    if not callable(context_resolver):
        raise TypeError("mount_internal needs a context_resolver")
    if not (isinstance(auth_timeout, int | float) and math.isfinite(auth_timeout)) or (
        auth_timeout <= 0
    ):
        raise ValueError("auth_timeout is a positive, finite number of seconds")
    declared = contract_id(protocol)
    if (declared.module, declared.major) != (module, major):
        raise ValueError(
            f"mounting {module} v{major}, but {protocol.__name__} declares "
            f"{declared.module} v{declared.major}"
        )
    masking = masking_filter if masking_filter is not None else internal_masking_filter
    operations = declared_operations(protocol)
    if idempotency_schema is not None:
        idempotency.check_schema(idempotency_schema)  # ValueError for a name that is no schema
    elif any(_deduplicated(op) for op in operations):
        raise ValueError(f"{protocol.__name__} has mutating operations: pass idempotency_schema")
    for op in operations:
        if not callable(getattr(impl, op.name, None)):
            raise TypeError(f"{type(impl).__name__} does not implement {op.name}")
        path = operation_path(module, major, op.name)
        app.add_api_route(
            path,
            _endpoint(
                op,
                path,
                impl,
                engine,
                context_resolver,
                masking,
                clock,
                auth_timeout,
                _Dedup(idempotency_schema, path) if _deduplicated(op) else None,
            ),
            methods=[op.method],
            include_in_schema=False,
        )


def _deduplicated(op: Operation) -> bool:
    """Mutating, not an operation whose response is a secret (never stored), and not declared
    ``deduplicated=False``."""
    return op.spec.mutating and not op.spec.returns_secret and op.spec.deduplicated


def _wire(op: Operation, model: BaseModel) -> Any:
    """``model`` as JSON-ready data: secrets masked, except on a ``returns_secret`` operation."""
    if not op.spec.returns_secret:
        return model.model_dump(mode="json")
    return to_jsonable_python(_reveal(model.model_dump(mode="python")))


def _reveal(value: Any) -> Any:
    if isinstance(value, SecretStr | SecretBytes):
        return value.get_secret_value()
    if isinstance(value, dict):
        return {k: _reveal(v) for k, v in value.items()}
    if isinstance(value, list | tuple | set | frozenset):
        return [_reveal(v) for v in value]
    return value


@dataclass(frozen=True)
class _Dedup:
    """Where a mutating operation records its calls: the callee's schema and the operation."""

    schema: str | None
    operation: str  # the operation's path: unique across every contract the callee mounts


def _endpoint(
    op: Operation,
    path: str,
    impl: object,
    engine: AsyncEngine,
    resolver: ContextResolverFn,
    masking: MaskingFilter,
    clock: Callable[[], float],
    auth_timeout: float,
    dedup: _Dedup | None,
) -> Callable[[Request], Awaitable[Response]]:
    handler = cast(Callable[[BaseModel], Awaitable[BaseModel]], getattr(impl, op.name))

    async def endpoint(request: Request) -> Response:
        headers = request.headers
        with ExitStack() as held:
            for secret in secrets_in(headers):
                # Held for the whole call, so a handler that outlives the filter's ttl, and the
                # error handling after it, still cannot log the value.
                held.enter_context(masking.hold(secret))
            return await _serve(request)

    async def _serve(request: Request) -> Response:
        headers = request.headers
        check_sizes(headers)  # before the token lookup or anything else
        token = parse_service_token(single(headers, AUTHORIZATION, authentication=True))
        # The deadline needs only the headers, so an expired call never reaches the database.
        raw_deadline = single(headers, DEADLINE)
        deadline = parse_deadline(raw_deadline) if raw_deadline is not None else None
        _check_deadline(deadline, clock)
        service = await _verify_bounded(engine, token, deadline, clock, auth_timeout)
        if service not in op.spec.callers:
            raise ApiError("auth.forbidden", status=403)

        raw_key = single(headers, IDEMPOTENCY_KEY)
        key = parse_idempotency_key(raw_key) if raw_key is not None else None
        if op.spec.mutating and key is None:
            raise ApiError("request.validation", status=400, details={"header": IDEMPOTENCY_KEY})
        raw_trace = single(headers, TRACEPARENT)
        traceparent = parse_traceparent(raw_trace) if raw_trace is not None else None
        behalf = single(headers, ON_BEHALF_OF)
        raw_source = single(headers, SOURCE)
        _check_deadline(deadline, clock)

        # The server span is the child of the caller's span and the parent of the handler's work,
        # including any internal call it makes. The handler still sees the caller's header as is.
        with _tracer().start_as_current_span(
            path,
            context=_trace_parent(traceparent),
            kind=SpanKind.SERVER,
            attributes={"oaf.operation_id": op.name},
            record_exception=False,
        ) as span:
            try:
                return await _traced(
                    request, service, deadline, key, traceparent, behalf, raw_source
                )
            except ApiError as error:
                span.set_attribute("oaf.error_code", error.code)
                span.set_attribute("http.response.status_code", error.status)
                raise

    async def _traced(
        request: Request,
        service: str,
        deadline: float | None,
        key: str | None,
        traceparent: str | None,
        behalf: str | None,
        raw_source: str | None,
    ) -> Response:
        tokens = [
            (current_service, current_service.set(service)),
            (call_deadline, call_deadline.set(deadline)),
            (call_traceparent, call_traceparent.set(traceparent)),
            (current_idempotency_key, current_idempotency_key.set(key)),
        ]
        try:
            # The time left is taken here, after everything above, and covers the body too.
            async with asyncio.timeout(_left(deadline, clock)) as scope:
                body = await _read_body(request, op)
                result = await _run(
                    op,
                    handler,
                    body,
                    behalf,
                    raw_source,
                    deadline,
                    clock,
                    engine,
                    resolver,
                    service,
                    dedup,
                    key,
                )
        except TimeoutError:
            if scope.expired():
                raise _deadline_exceeded() from None
            raise
        finally:
            for var, tok in reversed(tokens):
                var.reset(tok)  # type: ignore[attr-defined]
        return JSONResponse(_wire(op, result))

    return endpoint


def _left(deadline: float | None, clock: Callable[[], float]) -> float | None:
    return None if deadline is None else deadline - clock()


def _check_deadline(deadline: float | None, clock: Callable[[], float]) -> None:
    if (left := _left(deadline, clock)) is not None and left <= 0:
        raise _deadline_exceeded()


async def _verify_bounded(
    engine: AsyncEngine,
    token: str,
    deadline: float | None,
    clock: Callable[[], float],
    auth_timeout: float,
) -> str:
    """The service-token lookup, cut at ``min(time left, auth_timeout)``.

    Running out is 503 ``platform.unavailable`` whichever bound was the shorter (ADR 0020
    amendment 8): the caller learns the service could not authenticate it in time, never that it
    did. Any other failure of the lookup propagates unchanged.
    """
    left = _left(deadline, clock)
    bound = auth_timeout if left is None else min(left, auth_timeout)
    try:
        async with asyncio.timeout(bound) as scope:
            return await verify_service_token(engine, token)
    except TimeoutError:
        if scope.expired():
            raise ApiError("platform.unavailable", status=503) from None
        raise


async def _read_capped(request: Request, cap: int) -> bytearray:
    """The body, read as a stream and refused (413) as soon as it would pass ``cap`` bytes.

    A declared ``Content-Length`` over the cap is refused before anything is read; a smaller or
    missing one is not trusted, and the count of bytes actually received decides. A chunk that
    would take the buffer past the cap is never added to it. The buffer itself is returned, not a
    ``bytes`` copy of it, so a body at the cap is held once.
    """
    declared = request.headers.get("content-length")
    if declared is not None and declared.isdigit() and int(declared) > cap:
        raise _too_large()
    body = bytearray()
    async for chunk in request.stream():
        if len(body) + len(chunk) > cap:
            raise _too_large()
        body += chunk
    return body


@dataclass(frozen=True)
class _Body:
    raw: bytearray  # as received, not copied: what a mutating call's request hash is taken from
    model: BaseModel


async def _read_body(request: Request, op: Operation) -> _Body:
    raw = await _read_capped(request, op.spec.max_body_bytes)
    try:
        return _Body(raw, op.request_model.model_validate_json(raw))
    except ValidationError as exc:
        errors = [{"loc": list(e["loc"]), "msg": e["msg"], "type": e["type"]} for e in exc.errors()]
        raise ApiError("request.validation", status=422, details={"errors": errors}) from None


async def _run(
    op: Operation,
    handler: Callable[[BaseModel], Awaitable[BaseModel]],
    body: _Body,
    behalf: str | None,
    raw_source: str | None,
    deadline: float | None,
    clock: Callable[[], float],
    engine: AsyncEngine,
    resolver: ContextResolverFn,
    service: str,
    dedup: _Dedup | None,
    key: str | None,
) -> BaseModel:
    kinds = op.spec.kinds
    if kinds is None:
        if behalf is not None:
            raise _not_accepted()
        async with no_tenant_transaction(engine) as conn:
            conn_token = current_connection.set(conn)
            try:
                return await _handle(
                    conn, op, handler, body, deadline, clock, dedup, service, key, None
                )
            finally:
                current_connection.reset(conn_token)

    if behalf is None:
        raise _not_accepted()
    credential_hash, tenant = parse_on_behalf_of(behalf)
    source = parse_source(raw_source)
    secret = SecretStr(credential_hash)
    # Nothing is bound while the scope is opened and the resolver runs; only the resolver's own
    # context is ever bound, and it stays bound until the transaction has been cleaned up.
    with ExitStack() as bound:
        async with scope_transaction(engine, secret, tenant) as (conn, kind):
            if kind not in kinds:
                raise _not_accepted()
            forwarded = ForwardedCall(secret, tenant, kind, service, source)
            ctx = await resolver(conn, forwarded)
            if (
                ctx.tenant_id != tenant
                or ctx.credential != kind
                or ctx.source != source
                or ctx.credential_hash.get_secret_value() != credential_hash
            ):
                raise RuntimeError("the context resolver returned a context for another credential")
            bound.enter_context(bind_credential(ctx))
            conn_token = current_connection.set(conn)
            try:
                return await _handle(
                    conn, op, handler, body, deadline, clock, dedup, service, key, ctx
                )
            finally:
                current_connection.reset(conn_token)


async def _handle(
    conn: AsyncConnection,
    op: Operation,
    handler: Callable[[BaseModel], Awaitable[BaseModel]],
    body: _Body,
    deadline: float | None,
    clock: Callable[[], float],
    dedup: _Dedup | None,
    service: str,
    key: str | None,
    ctx: TenantContext | None,
) -> BaseModel:
    """The handler on ``conn``; for a mutating operation, deduplicated (``idempotency``)."""
    if dedup is None:
        _check_deadline(deadline, clock)
        return await _call_handler(op, handler, body)
    if dedup.schema is None or key is None:
        raise RuntimeError("a mutating operation reached its handler with no key or schema")
    schema = dedup.schema
    call = idempotency.CallKey(
        service=service,
        operation=dedup.operation,
        key=key,
        request_hash=idempotency.request_hash(body.raw),
        tenant=None if ctx is None else to_uuid(ctx.tenant_id, "ten"),
        actor_id=None if ctx is None else ctx.actor.id,
    )
    # A duplicate still running holds this lock until its transaction ends; it never runs twice.
    await idempotency.lock(conn, call, wait=_left(deadline, clock))
    if (stored := await idempotency.find(conn, schema, call)) is not None:
        return op.response_model.model_validate(stored)
    _check_deadline(deadline, clock)
    result = await _call_handler(op, handler, body)
    await idempotency.insert(conn, schema, call, result.model_dump(mode="json"))
    return result


async def _call_handler(
    op: Operation, handler: Callable[[BaseModel], Awaitable[BaseModel]], body: _Body
) -> BaseModel:
    # A key the caller bound around this call is the caller's, not the handler's (in process, the
    # ASGI app runs in the caller's context).
    unbound = idempotency.unbind_idempotency_key()
    try:
        result = await handler(body.model)
    finally:
        idempotency.restore_idempotency_key(unbound)
    if not isinstance(result, op.response_model):
        raise TypeError(f"{op.name} returned {type(result).__name__}")
    return result


# A connection is not reused after this long idle: well under the 5 s after which uvicorn, every
# callee's server, closes one. At httpx's own default, also 5 s, a call could be sent on a
# connection its callee was closing and end as ``httpx.ReadError`` (oaf-kernel#329). A callee must
# not set a ``timeout_keep_alive`` near or under this. The two counts are httpx's defaults, which a
# ``Limits`` that names only the expiry would drop.
KEEPALIVE_EXPIRY_S = 2.0
CLIENT_LIMITS = httpx.Limits(
    max_connections=100, max_keepalive_connections=20, keepalive_expiry=KEEPALIVE_EXPIRY_S
)


class _Client:
    def __init__(
        self,
        protocol: type,
        base_url: str,
        token: SecretStr,
        transport: httpx.AsyncBaseTransport | None,
    ) -> None:
        declared = contract_id(protocol)
        self._token = token
        self._http = httpx.AsyncClient(
            base_url=base_url, transport=transport, timeout=30.0, limits=CLIENT_LIMITS
        )
        for op in declared_operations(protocol):
            path = operation_path(declared.module, declared.major, op.name)
            setattr(self, op.name, self._bind(op, path))

    async def aclose(self) -> None:
        await self._http.aclose()

    def _bind(self, op: Operation, path: str) -> Callable[[BaseModel], Awaitable[BaseModel]]:
        async def call(request: BaseModel) -> BaseModel:
            if not isinstance(request, op.request_model):
                raise TypeError(f"{op.name} takes a {op.request_model.__name__}")
            key = idempotency.bound_idempotency_key()
            if op.spec.mutating and key is None:
                # A programming error: a minted key would make every retry a new call.
                raise TypeError(f"{op.name} is mutating: bind a key with idempotency_key(...)")
            headers = {AUTHORIZATION: f"Service {self._token.get_secret_value()}"}
            ctx = current_tenant_context.get()
            if op.spec.kinds is not None and ctx is not None:
                # The pair, never the bearer value (ADR 0020 point 4).
                headers[ON_BEHALF_OF] = f"{ctx.credential_hash.get_secret_value()};{ctx.tenant_id}"
                headers[SOURCE] = ctx.source
            deadline = call_deadline.get()
            timeout: Any = httpx.USE_CLIENT_DEFAULT
            if deadline is not None:
                # Before asking how much time is left: a deadline that is not a time has no
                # answer to that, and the server refuses what ``float()`` alone would accept.
                wire_deadline = format_deadline(deadline)
                left = remaining(deadline)
                assert left is not None
                if left <= 0:
                    raise _deadline_exceeded()
                headers[DEADLINE] = wire_deadline
                timeout = left
            if op.spec.mutating and key is not None:
                headers[IDEMPOTENCY_KEY] = key
            with _tracer().start_as_current_span(
                path,
                context=_client_parent(),
                kind=SpanKind.CLIENT,
                attributes={"oaf.operation_id": op.name},
                record_exception=False,
            ) as span:
                carrier: dict[str, str] = {}
                _W3C.inject(carrier)  # the client span, or the caller's own when tracing is off
                if (traceparent := carrier.get(TRACEPARENT, call_traceparent.get())) is not None:
                    headers[TRACEPARENT] = traceparent
                response = await self._http.request(
                    op.method,
                    path,
                    content=json.dumps(_wire(op, request)),
                    headers={**headers, "Content-Type": "application/json"},
                    timeout=timeout,
                )
                span.set_attribute("http.response.status_code", response.status_code)
            if not 200 <= response.status_code < 300:
                raise _error_from(response)
            body = response.content if response.status_code != 204 else (response.content or b"{}")
            return op.response_model.model_validate_json(body)

        return call


def _client_parent() -> Context | None:
    """The parent of a client span: the current span, else the ``traceparent`` this call came in
    with (a handler whose service runs no tracing still continues the caller's trace)."""
    if trace.get_current_span().get_span_context().is_valid:
        return None
    return _trace_parent(call_traceparent.get())


def _error_from(response: httpx.Response) -> ApiError:
    try:
        error = response.json()["error"]
        return ApiError(
            str(error["code"]), status=response.status_code, details=error.get("details")
        )
    except (ValueError, KeyError, TypeError):
        return ApiError("platform.internal", status=response.status_code)


def internal_client[P](
    protocol: type[P],
    base_url: str,
    token: SecretStr,
    *,
    transport: httpx.AsyncBaseTransport | None = None,
) -> P:
    """A client for ``protocol`` built from the same declaration the server mounts.

    Each call sends ``Authorization: Service <token>``; on operations that take a credential, the
    bound credential's hash and tenant as ``OAF-On-Behalf-Of`` and its audit source as
    ``OAF-Source``; the current ``OAF-Deadline`` unchanged; a ``traceparent`` naming this call's
    client span (the current one, unchanged, while no tracer is installed); and, on mutating
    operations, the ``Idempotency-Key`` bound by ``idempotency_key(...)``: a mutating call with no
    key bound raises ``TypeError`` before anything is sent. A deadline that is not a time
    (``inf``, ``-inf`` or ``nan``) raises ``ValueError`` here, by the rule the server applies to
    the header, rather than becoming a peer's 400; one already past raises ``ApiError``
    ``platform.deadline_exceeded``. A status outside 200-299 (a redirect included) raises
    ``ApiError`` with the server's code and status. A transport failure stays the ``httpx`` error it
    is, never an ``ApiError`` (a caller tells "no answer" from "refused" by that), and the client
    never resends: only the caller knows whether its key makes that safe. A connection idle for
    ``KEEPALIVE_EXPIRY_S`` is not reused. ``await client.aclose()`` when done.
    """
    return cast(P, _Client(protocol, base_url, token, transport))
