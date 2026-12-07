# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""One error shape for every service, plus the one-call wiring: ``install_error_handler``."""

import json
import logging
import re
from collections.abc import Callable
from functools import cache
from importlib import resources
from typing import Any

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse, Response
from starlette.exceptions import HTTPException as StarletteHTTPException
from starlette.middleware.base import RequestResponseEndpoint

from oaf_kernel.redaction import redact
from oaf_kernel.setting_reasons import SETTING_UNSUPPORTED_CODE, setting_unsupported_key

try:
    import httpx
except ImportError:  # a dev dependency only: a service without it makes no internal call either
    httpx = None  # type: ignore[assignment]

_log = logging.getLogger(__name__)

DEFAULT_LANGUAGE = "en"
SUPPORTED_LANGUAGES = ("en", "es")
REQUEST_ID_HEADER = "X-Request-ID"
_SAFE_REQUEST_ID = re.compile(r"[A-Za-z0-9._-]{1,64}")


class ApiError(Exception):
    """A client-visible error. ``code`` is ``<area>.<reason>`` and must exist in messages/*.json."""

    def __init__(
        self, code: str, *, status: int = 400, details: dict[str, Any] | None = None
    ) -> None:
        super().__init__(code)
        self.code = code
        self.status = status
        self.details: dict[str, Any] = details or {}


@cache
def _load(language: str) -> dict[str, str]:
    text = resources.files("oaf_kernel").joinpath("messages", f"{language}.json").read_text("utf-8")
    data: dict[str, str] = json.loads(text)
    return data


class UnknownErrorCode(ValueError):
    """A code is missing from the ``en`` or the ``es`` catalogue."""


def assert_known_code(code: str) -> None:
    """Raise ``UnknownErrorCode`` unless ``code`` has a message in both catalogues."""
    missing = [lang for lang in SUPPORTED_LANGUAGES if code not in _load(lang)]
    if missing:
        raise UnknownErrorCode(f"error code {code!r} has no message in: {', '.join(missing)}")


def load_messages(language: str) -> dict[str, str]:
    """Return the code -> message table for ``language`` (``en`` or ``es``)."""
    if language not in SUPPORTED_LANGUAGES:
        raise ValueError(f"unsupported language {language!r}")
    return dict(_load(language))


def preferred_language(accept_language: str | None) -> str:
    """Pick the supported language with the highest q-value; English on no match or a tie."""
    best, best_q = DEFAULT_LANGUAGE, 0.0
    for part in (accept_language or "").split(","):
        tag, *params = part.strip().split(";")
        lang = tag.strip().lower().split("-")[0]
        if lang not in SUPPORTED_LANGUAGES:
            continue
        q = 1.0
        for param in params:
            key, _, val = param.strip().partition("=")
            if key.strip() == "q":
                try:
                    q = float(val)
                except ValueError:
                    q = 0.0
        if q > best_q:
            best, best_q = lang, q
    return best


#: Codes whose message key depends on ``details.reason``, and the resolver for each. A resolver
#: must answer the bare code for a reason it does not know, so an unknown token renders the shared
#: message rather than an empty one.
_KEY_BY_CAUSE: dict[str, Callable[[str | None], str]] = {
    SETTING_UNSUPPORTED_CODE: setting_unsupported_key,
}


def _message_key(code: str, details: dict[str, Any] | None) -> str:
    """The catalogue key for this error: a cause-specific one where the code has them.

    **Why this exists at all.** ``agent.setting_unsupported`` is raised for three causes and only
    one is about the engine, so the shared message names no layer and a cause with something useful
    to say has its own key (``setting_reasons``). That key was added to both catalogues and reached
    nothing: ``error_body`` looked up the bare ``code``, so every such error -- including the one
    the new entry was written for -- still rendered the generic message. The entry was unreachable
    in any normal API response, and its own tests passed, because they called the helper directly.

    ``code`` is deliberately NOT changed, only the key. Consumers match on the code, so varying it
    by cause would be a contract change; varying the message is not.

    The shape is a lookup rather than one ``if`` because ``runner.problem.<token>`` already does the
    same thing one layer up (``m10_runner`` calls ``runner_problem_key`` itself), and a second code
    needing this should extend a table rather than add a branch here.
    """
    resolve = _KEY_BY_CAUSE.get(code)
    return resolve((details or {}).get("reason")) if resolve else code


def error_body(
    code: str,
    *,
    language: str,
    request_id: str,
    details: dict[str, Any] | None = None,
) -> dict[str, Any]:
    key = _message_key(code, details)
    # Both fall back to the bare code: the resolver answers the shared key for a cause it does not
    # know, and a key the catalogue has not caught up with must not render as an empty message.
    message = (
        _load(language).get(key)
        or _load(DEFAULT_LANGUAGE).get(key)
        or _load(language).get(code)
        or _load(DEFAULT_LANGUAGE).get(code)
        or code
    )
    return {
        "error": {
            "code": code,
            "message": message,
            "message_key": f"errors.{key}",
            "details": redact(details) if details else {},
            "request_id": request_id,
        }
    }


def _new_request_id() -> str:
    from oaf_kernel.ids import new_id  # ids imports ApiError from this module

    return new_id("req")


def _incoming_request_id(request: Request) -> str:
    incoming = request.headers.get(REQUEST_ID_HEADER, "")
    return incoming if _SAFE_REQUEST_ID.fullmatch(incoming) else _new_request_id()


def request_id_of(request: Request) -> str:
    """The request's id: set by the middleware, else read from the header, else generated."""
    rid: str | None = getattr(request.state, "request_id", None)
    return rid or _incoming_request_id(request)


def _respond(
    request: Request,
    code: str,
    status: int,
    details: dict[str, Any],
    headers: dict[str, str] | None = None,
) -> JSONResponse:
    rid = request_id_of(request)
    language = preferred_language(request.headers.get("accept-language"))
    body = error_body(code, language=language, request_id=rid, details=details)
    return JSONResponse(
        body, status_code=status, headers={**(headers or {}), REQUEST_ID_HEADER: rid}
    )


_HTTP_CODES = {404: "request.not_found", 405: "request.method_not_allowed"}


def _no_answer() -> tuple[type[Exception], ...]:
    """The ``httpx`` errors that mean the callee gave no answer: the connection failed, was
    closed or reset, or timed out. An internal call keeps that error (the client never turns it
    into an ``ApiError`` and never resends, oaf-kernel#329), and a handler that lets it escape is
    answered 503 ``platform.unavailable``, a "try again", never the 500 of a fault. A request this
    service could not build (``LocalProtocolError``, ``UnsupportedProtocol``) or a proxy failure is
    not that and stays ``platform.internal``."""
    if httpx is None:
        return ()
    return (httpx.NetworkError, httpx.TimeoutException, httpx.RemoteProtocolError)


def _errno(exc: BaseException) -> int | None:
    """The ``errno`` of the ``OSError`` under ``exc``, if any (httpx wraps the socket's)."""
    seen: set[int] = set()
    cause: BaseException | None = exc
    while cause is not None and id(cause) not in seen:
        seen.add(id(cause))
        if isinstance(cause, OSError) and isinstance(cause.errno, int):
            return cause.errno
        cause = cause.__cause__ or cause.__context__
    return None


def install_error_handler(app: FastAPI) -> None:
    """Register the request-id middleware and the ``ApiError`` / validation handlers; an outgoing
    call that got no answer is 503 ``platform.unavailable`` and anything else unhandled is 500
    ``platform.internal``."""

    @app.middleware("http")
    async def request_id_middleware(
        request: Request, call_next: RequestResponseEndpoint
    ) -> Response:
        rid = _incoming_request_id(request)
        request.state.request_id = rid
        response = await call_next(request)
        response.headers[REQUEST_ID_HEADER] = rid
        return response

    @app.exception_handler(ApiError)
    async def handle_api_error(request: Request, exc: Exception) -> JSONResponse:
        assert isinstance(exc, ApiError)
        return _respond(request, exc.code, exc.status, exc.details)

    @app.exception_handler(RequestValidationError)
    async def handle_validation_error(request: Request, exc: Exception) -> JSONResponse:
        assert isinstance(exc, RequestValidationError)
        errors = [{"loc": list(e["loc"]), "msg": e["msg"], "type": e["type"]} for e in exc.errors()]
        return _respond(request, "request.validation", 422, {"errors": errors})

    @app.exception_handler(StarletteHTTPException)
    async def handle_http_exception(request: Request, exc: Exception) -> JSONResponse:
        assert isinstance(exc, StarletteHTTPException)
        code = _HTTP_CODES.get(exc.status_code, "request.http_error")
        return _respond(request, code, exc.status_code, {}, dict(exc.headers or {}))

    async def handle_no_answer(request: Request, exc: Exception) -> JSONResponse:
        # Handled here, the error no longer reaches the server's own log as a 500 does: say which
        # call got no answer. The callee's address and path (never its query or headers), the
        # error's type and errno, and nothing else: an httpx message can carry the callee's own
        # bytes (a malformed status line), so neither it nor a traceback is logged.
        try:
            sent = exc.request  # type: ignore[attr-defined]
            callee = f"{sent.method} {sent.url.scheme}://{sent.url.netloc.decode()}{sent.url.path}"
        except (AttributeError, RuntimeError):  # an httpx error raised with no request
            callee = "unknown"
        _log.warning(
            "no answer from %s (%s, errno %s); answered platform.unavailable to request %s",
            callee,
            type(exc).__name__,
            _errno(exc),
            request_id_of(request),
        )
        return _respond(request, "platform.unavailable", 503, {})

    for kind in _no_answer():
        app.add_exception_handler(kind, handle_no_answer)

    @app.exception_handler(Exception)
    async def handle_unexpected(request: Request, exc: Exception) -> JSONResponse:
        return _respond(request, "platform.internal", 500, {})
