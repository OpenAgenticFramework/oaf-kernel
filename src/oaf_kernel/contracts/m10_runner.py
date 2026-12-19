# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""M10 Runner, phase 1: ``proxy_fetch`` and the egress allowlist types.

Source: ``docs/architecture/contracts/M10-runner.md`` section 2, *``proxy_fetch`` in phase 1: the
request, the response and the limits* (ruled 2026-11-02), in the glue repository. Phase 2 Task 0c
(``oaf-kernel#21``) adds the rest of section 2 to this module. It holds ``EgressFetch``, its
internal declaration, the allowlist entry types and, from section 2 *Models* and *Boxes* with the
field rules ruled 2026-11-03 (run-ahead), the box types and ``Boxes`` (``oaf-kernel#81``), and the
health and backend types: ``RunnerProblem``, ``RunnerCheck``, ``RunnerCapacity``, ``RunnerHealth``,
``NetworkHandle``, ``BackendBox``, ``ResolvedBoxSpec`` and ``RunnerBackend`` (``oaf-kernel#82``).
``RemoteRunners`` and its models are phase 6 and are not declared.

Every request rule the contract marks "refused at validation" is a validator on
``OutboundRequest``, so the internal listener refuses it with 422 ``request.validation`` before the
handler runs, before any lookup or socket. What depends on the resolved address, the installation's
own networks or the time left is the callee's (``oaf-runner``), not this module's: a valid URL that
names a refused address is **not** a validation error, it answers ``egress.unreachable``.
"""

import base64
import ipaddress
import json
import re
from collections.abc import Awaitable, Callable, Iterable, Iterator, Mapping, Sequence
from datetime import datetime
from decimal import Decimal
from types import MappingProxyType
from typing import Annotated, Any, Literal, NamedTuple, Protocol, get_args
from urllib.parse import parse_qsl, quote, urljoin, urlsplit

from pydantic import (
    Base64Bytes,
    BaseModel,
    ConfigDict,
    Field,
    ModelWrapValidatorHandler,
    SecretStr,
    ValidationError,
    ValidationInfo,
    field_serializer,
    field_validator,
    model_validator,
)
from pydantic_core import InitErrorDetails, PydanticCustomError
from pydantic_core.core_schema import ErrorType

from oaf_kernel.context import CredentialKind, TenantContext
from oaf_kernel.contracts.m07_engines import EngineRunSpec, run_branch
from oaf_kernel.contracts.m09_orchestrator import BoxState, PackagePin, WebAccessMode
from oaf_kernel.errors import load_messages
from oaf_kernel.internal.contract import DEFAULT_MAX_BODY_BYTES, contract, operation
from oaf_kernel.redaction import REDACTED
from oaf_kernel.runner_problems import RunnerProblemCode, runner_problem_key

__all__ = [
    "FREE_ROUTE_MAX_REDIRECTS",
    "FREE_ROUTE_MAX_RESPONSE_BYTES",
    "InputBegun",
    "OAUTH_RETRY_BODY_MAX_BYTES",
    "FREE_ROUTE_PREFIX",
    "FREE_WILDCARD_ROUTE",
    "WEB_ACCESS_BOX_KINDS",
    "FREE_ROUTE_REDIRECT_STATUSES",
    "FREE_ROUTE_TIMEOUT_S",
    "credential_free_hosts_admitted",
    "free_route_host",
    "free_route_redirect_target",
    "redact_stream",
    "receive_pack_commands_allowed",
    "injected_secret_forms",
    "QueryPair",
    "check_query_injection",
    "encode_injection",
    "query_with_secret",
    "UpstreamRoute",
    "MAIL_ENDPOINTS",
    "MAIL_IN_FLIGHT_PER_RUN",
    "MAIL_LIST_LIMIT_DEFAULT",
    "MAIL_LIST_LIMIT_MAX",
    "MAIL_MAX_FETCH_BYTES",
    "MAIL_MAX_RECIPIENTS",
    "MAIL_MAX_SEND_BODY_BYTES",
    "MAIL_MAX_SENT_BYTES",
    "MAIL_READ_ALLOWED",
    "MAIL_REQUESTS_PER_MINUTE",
    "MAIL_SEND_ALLOWED",
    "MAIL_SESSION_S",
    "MAIL_TEMPLATES",
    "MailProtocol",
    "MailRoute",
    "MailTls",
    "mail_endpoint_admitted",
    "mail_secret_forms",
    "InjectEncoding",
    "DEFAULT_WORKSPACE_MB",
    "ConnectionRoutes",
    "AllowedRequest",
    "NUMBER_PLACEHOLDER",
    "ID_PLACEHOLDER",
    "ID_SEGMENT_MAX_CHARS",
    "PATH_PLACEHOLDERS",
    "id_segment_valid",
    "allowed_path_matches",
    "CONNECT_TIMEOUT_S",
    "CREDENTIAL_NAME_WORDS",
    "ENGINE_SPEC_SECRET_FIELDS",
    "EGRESS_ALLOWLIST_ENTRY_INVALID",
    "EGRESS_UNREACHABLE",
    "ERROR_CODES",
    "FETCH_TIMEOUT_S",
    "MAX_HEADERS",
    "MAX_HEADER_BYTES",
    "MAX_HEADER_NAME_CHARS",
    "MAX_HEADER_VALUE_BYTES",
    "MAX_REDIRECTS",
    "MAX_REQUEST_BODY_BYTES",
    "MAX_RESPONSE_BODY_BYTES",
    "MAX_RESPONSE_HEADER_BYTES",
    "MAX_URL_CHARS",
    "ONLY_INJECTED_HEADERS",
    "PROXY_FETCH_MAX_BODY_BYTES",
    "PROXY_OWNED_HEADERS",
    "RESPONSE_HEADER_ALLOWLIST",
    "START_BOX_MAX_BODY_BYTES",
    "BackendBox",
    "BeginInputRequest",
    "Box",
    "BoxBackend",
    "BoxKind",
    "BoxSpec",
    "BoxState",
    "BoxStateReporter",
    "BoxStatus",
    "BoxStopped",
    "Boxes",
    "ClaimCheck",
    "ConnectionRef",
    "EgressAllowlist",
    "EgressAllowlistEntry",
    "EgressFetch",
    "FetchMethod",
    "FETCH_ROUTE_OWNERS",
    "FetchRouteKind",
    "NO_REDIRECT_ROUTE_KINDS",
    "HostImage",
    "IMAGE_DIGEST_PATTERN",
    "Limits",
    "MAX_IMAGE_QUERIES",
    "NetworkHandle",
    "OAUTH_EXCHANGE_MAX_BODY_BYTES",
    "OAUTH_EXCHANGE_MAX_REQUEST_BODY_BYTES",
    "OAuthExchangeRequest",
    "OutboundRequest",
    "OutboundResponse",
    "PackagePin",
    "ResolvedBoxSpec",
    "RouteBinding",
    "RouteKind",
    "RunnerBackend",
    "RunnerCapacity",
    "RunnerCheck",
    "RunnerHealth",
    "RunnerInternalV1",
    "RunnerProblem",
    "RunnerProblemCode",
    "RunningImages",
    "RunningImagesQuery",
    "RunningService",
    "SnapshotWorkspaceRequest",
    "StopBoxRequest",
    "WORKSPACE_SNAPSHOT_DIGEST_PATTERN",
    "WorkspaceSnapshot",
]

# ---------------------------------------------------------------- limits (ruled 2026-11-02)

MAX_URL_CHARS = 2_048
MAX_HEADERS = 32  # across headers and injected_headers together
MAX_HEADER_NAME_CHARS = 64
MAX_HEADER_VALUE_BYTES = 8_192
MAX_HEADER_BYTES = 16_384  # names and values of both fields together
MAX_REQUEST_BODY_BYTES = 262_144  # after base64 decoding
MAX_RESPONSE_BODY_BYTES = 4_194_304  # after content decoding; enforced by the callee while reading
MAX_RESPONSE_HEADER_BYTES = 16_384  # the upstream's headers, enforced by the callee while reading
MAX_REDIRECTS = 5
CONNECT_TIMEOUT_S = 5  # per hop, TLS handshake included
FETCH_TIMEOUT_S = 20  # the whole fetch, or the time left on OAF-Deadline if that is less
# The internal call's own body cap: 256 KiB of body as base64, plus headers and JSON.
PROXY_FETCH_MAX_BODY_BYTES = 524_288

# The only error the operation raises; 502, no details, for every refusal and failure (R18).
EGRESS_UNREACHABLE = "egress.unreachable"
EGRESS_ALLOWLIST_ENTRY_INVALID = "egress.allowlist_entry_invalid"

FetchMethod = Literal["GET", "HEAD", "POST", "PUT", "PATCH", "DELETE"]
# Phase 1: M04's key tests and model listings. Phase 2 adds "watcher" (M11's watcher polls, under
# a job; oaf-runner#4). Phase 3 adds "oauth" (M05's OAuth token refresh, from oaf-api under the
# refresh job's bound credential; oaf-kernel#187). Phase 4 adds "chat_delivery" (M13's chat
# delivery of a pending action, from oaf-api under the run that owns the action; oaf-kernel#231).
# Later phases add "mcp" and "webhook_delivery", each admitted only from its owning caller
# (rule 10).
FetchRouteKind = Literal["key_test", "watcher", "oauth", "chat_delivery"]
# Rule 10: each route kind is admitted only from its owning caller and that caller's credential
# kinds, so a caller cannot pick a route kind to reach another module's allowlist entries. The
# operation's ``callers`` and ``kinds`` are the union of these rows; the callee checks the pair.
FETCH_ROUTE_OWNERS: Mapping[str, tuple[str, frozenset[CredentialKind]]] = MappingProxyType(
    {
        "key_test": ("api", frozenset({"session", "api_key"})),  # M04, phase 1
        # M11's watcher polls, phase 2 (R8), under the poll's job. 2026-11-28
        # (OpenAgenticFramework#612, #614): also M11's sample fetch, the same request a poll
        # makes, under the person who asked for it (``session`` / ``api_key``: a workflow's test
        # run, "Run now") or the assistant's ``run`` on-behalf-of (its ``startWorkflowTestRun``).
        "watcher": ("triggers", frozenset({"job", "session", "api_key", "run"})),
        # M05's token refresh, phase 3 (oaf-kernel#187): the refresh worker in oaf-api, under the
        # job credential bound to the refresh job's row (oaf-api#474 ruling 2).
        "oauth": ("api", frozenset({"job"})),
        # M13's chat delivery, phase 4 (oaf-kernel#231): under the run that owns the pending
        # action, which M13 has checked and from which R30 takes the allowlist tenant. "M13 only"
        # is oaf-api's module boundary, as for M04's key_test and M05's oauth: M10 admits by
        # service and credential kind.
        "chat_delivery": ("api", frozenset({"run"})),
    }
)
#: Route kinds whose fetch is one POST and follows **no** redirect, like ``oauth_exchange``
#: (oaf-kernel#187): a token endpoint that answers a 3xx is ``egress.unreachable``, so a refresh
#: token is never sent anywhere but the endpoint the caller named. ``OutboundRequest`` refuses any
#: other method for these at validation; the callee sends them with one hop. ``chat_delivery``
#: (oaf-kernel#231) is the same: neither the bot token nor a message carrying an approval link
#: reaches a server the tenant did not save.
NO_REDIRECT_ROUTE_KINDS: frozenset[str] = frozenset({"oauth", "chat_delivery"})
# Section 1's route kinds, for allowlist entries: the broker's three and proxy_fetch's six.
RouteKind = Literal[
    "provider",
    "connection",
    "credential_free",
    "key_test",
    "watcher",
    "mcp",
    "oauth",
    "webhook_delivery",
    "chat_delivery",
    # Amended 2026-11-20 (OpenAgenticFramework#382): the broker's mail routes. A broker kind only:
    # ``FetchRouteKind`` does not gain it, so no ``proxy_fetch`` caller can open a mail session.
    "mail",
]

# Rule 2: a credential header is accepted only as injected, so it is always dropped cross-origin;
# so is any name holding one of the words below, so a key put in the wrong field is refused.
ONLY_INJECTED_HEADERS = frozenset({"authorization", "cookie", "proxy-authorization"})
CREDENTIAL_NAME_WORDS = ("auth", "key", "token", "secret", "password", "session", "cookie")
# Rule 3: headers the proxy owns, refused in both fields; plus every other ``proxy-*``.
PROXY_OWNED_HEADERS = frozenset(
    {
        "host",
        "content-length",
        "transfer-encoding",
        "connection",
        "keep-alive",
        "upgrade",
        "te",
        "trailer",
        "expect",
        "accept-encoding",  # the proxy sends identity (rule 9)
    }
)
_BODY_METHODS = frozenset({"POST", "PUT", "PATCH"})
# What the response may carry; ``location`` only on a returned 3xx.
RESPONSE_HEADER_ALLOWLIST = frozenset({"content-type", "retry-after", "location"})

_TOKEN = re.compile(r"[!#$%&'*+\-.^_`|~0-9A-Za-z]+")  # RFC 9110 token
_URL_CHARS = re.compile(r"[\x21-\x7e]+")  # printable ASCII, no space, no control character
_FIELD_VALUE = re.compile(r"[\x20-\x7e\t]*")  # visible ASCII, space and tab (rule 4)
_LABEL = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?")


def _refused_header(name: str, *, injected: bool) -> bool:
    lowered = name.lower()
    if lowered in PROXY_OWNED_HEADERS:
        return True
    if lowered.startswith("proxy-") and lowered != "proxy-authorization":
        return True
    if injected:
        return False
    return lowered in ONLY_INJECTED_HEADERS or any(w in lowered for w in CREDENTIAL_NAME_WORDS)


def _check_header(name: str, value: str) -> None:
    if len(name) > MAX_HEADER_NAME_CHARS or not _TOKEN.fullmatch(name):
        raise ValueError("a header name is not a token of at most 64 characters")
    # The messages name the rule, never the value: the value may be a key (rule "Errors").
    if not _FIELD_VALUE.fullmatch(value):
        raise ValueError(f"header {name!r}: the value is not visible ASCII, space and tab")
    if len(value.encode()) > MAX_HEADER_VALUE_BYTES:
        raise ValueError(f"header {name!r}: the value is longer than 8,192 bytes")


#: The error types ``ValidationError.from_exception_data`` can rebuild from their name.
_REBUILDABLE_ERROR_TYPES: frozenset[str] = frozenset(get_args(ErrorType))


def _without_input[M: BaseModel](data: Any, handler: ModelWrapValidatorHandler[M]) -> M:
    """Run the model's validation and, on failure, raise the same errors with **no input**
    (oaf-kernel#187 review). ``hide_input_in_errors`` hides the input from ``str(error)`` only:
    ``errors()`` and ``json()`` still carry each error's ``input``, which for a model validator is
    the whole request, base64 body and injected headers included. Every line keeps its ``type``,
    ``loc`` and message; its ``input`` becomes ``None``."""
    try:
        return handler(data)
    except ValidationError as exc:
        details: list[InitErrorDetails] = []
        for e in exc.errors(include_url=False):
            if e["type"] in _REBUILDABLE_ERROR_TYPES:
                details.append(
                    InitErrorDetails(type=e["type"], loc=e["loc"], input=None, ctx=e.get("ctx", {}))
                )
            else:
                # A type pydantic raises but cannot rebuild by name (``base64_decode``, review
                # round 2): the same type name and message as a custom error, still no input.
                custom = PydanticCustomError(e["type"], "{message}", {"message": e["msg"]})
                details.append(InitErrorDetails(type=custom, loc=e["loc"], input=None))
        raise ValidationError.from_exception_data(exc.title, details, hide_input=True) from None


class OutboundRequest(BaseModel):
    """One platform-side request through the egress proxy (M10 section 2, rules 1-5).

    Credentials are marked **by field**: every header carrying a secret goes in
    ``injected_headers``, which the proxy drops entirely on the first hop to another origin and
    never restores. A secret the service takes only in the query goes in ``injected_query``
    (oaf-kernel#42), which the proxy adds to the first request and to no redirect. ``headers``
    carries only what may reach any origin. There is no ``mode`` field: an ``oauth_exchange`` takes
    no credential, so it is its own operation (ADR 0020 point 2),
    ``RunnerInternalV1.oauth_exchange`` with ``OAuthExchangeRequest`` (oaf-kernel#185).
    """

    # hide_input_in_errors: a refused request's error text (what a caller logs) must not quote the
    # input, which holds the injected secret; the listener's 422 carries loc, msg and type only.
    model_config = ConfigDict(frozen=True, extra="forbid", hide_input_in_errors=True)

    method: FetchMethod
    url: str = Field(min_length=1, max_length=MAX_URL_CHARS)
    route_kind: FetchRouteKind
    headers: dict[str, str] = Field(default_factory=dict)
    injected_headers: dict[str, SecretStr] = Field(default_factory=dict)
    # Written only when set, so a request without one reads as before to an older runner.
    injected_query: dict[str, SecretStr] = Field(default_factory=dict, exclude_if=lambda v: not v)
    # Never in the repr: an ``oauth`` refresh carries the refresh token in its form (#187).
    body: Base64Bytes | None = Field(default=None, repr=False)

    @field_validator("url")
    @classmethod
    def _url(cls, url: str) -> str:
        # ASCII only, no whitespace, control character or backslash: one spelling, so the proxy's
        # parser and the HTTP client's cannot disagree about which host a URL names.
        if not _URL_CHARS.fullmatch(url) or "\\" in url:
            raise ValueError("the URL is not printable ASCII without spaces or backslashes")
        parts = urlsplit(url)
        if parts.scheme not in ("http", "https"):
            raise ValueError("the URL scheme is not http or https")
        if "@" in parts.netloc:
            raise ValueError("the URL carries user information")
        if parts.fragment or url.endswith("#"):
            raise ValueError("the URL carries a fragment")
        if not parts.hostname:
            raise ValueError("the URL has no host")
        try:
            port = parts.port
        except ValueError:
            raise ValueError("the URL port is not a number from 1 to 65535") from None
        if port == 0:
            raise ValueError("the URL port is not a number from 1 to 65535")
        return url

    @model_validator(mode="after")
    def _headers_and_body(self) -> "OutboundRequest":
        seen: set[str] = set()
        total = 0
        fields: list[tuple[str, str, bool]] = [(n, v, False) for n, v in self.headers.items()]
        fields += [(n, v.get_secret_value(), True) for n, v in self.injected_headers.items()]
        if len(fields) > MAX_HEADERS:
            raise ValueError("more than 32 headers")
        for name, value, injected in fields:
            _check_header(name, value)
            lowered = name.lower()
            if lowered in seen:
                raise ValueError(
                    "a header name is repeated (case-insensitively, or in both fields)"
                )
            seen.add(lowered)
            if _refused_header(name, injected=injected):
                raise ValueError("a header is the proxy's own or a credential outside injected")
            total += len(name.encode()) + len(value.encode())
        if total > MAX_HEADER_BYTES:
            raise ValueError("headers are longer than 16,384 bytes together")
        if self.route_kind in NO_REDIRECT_ROUTE_KINDS and self.method != "POST":
            raise ValueError("this route kind sends one POST")
        if self.injected_query:
            self._query_secret()
        if self.body is not None:
            if self.method not in _BODY_METHODS:
                raise ValueError("a body is sent only on POST, PUT and PATCH")
            if len(self.body) > MAX_REQUEST_BODY_BYTES:
                raise ValueError("the body is longer than 262,144 bytes")
        return self

    def _query_secret(self) -> None:
        """``injected_query`` is one named secret of a key test, which the URL does not name too."""
        if self.route_kind != "key_test":
            raise ValueError("only a key test carries a secret in its query")
        if len(self.injected_query) != 1:
            raise ValueError("a request carries one secret in its query")
        ((name, value),) = self.injected_query.items()
        check_query_injection(name, None, ())
        if not value.get_secret_value():
            raise ValueError("the secret in the query is empty")
        named = {k.lower() for k, _ in parse_qsl(urlsplit(self.url).query, keep_blank_values=True)}
        if name.lower() in named:
            raise ValueError("the URL already names the parameter the secret goes in")

    # The last validator of the class on purpose: pydantic runs a later-defined model validator
    # outside the earlier ones, so only from here does it see every other validator's error.
    @model_validator(mode="wrap")
    @classmethod
    def _errors_carry_no_input(cls, data: Any, handler: ModelWrapValidatorHandler[Any]) -> Any:
        return _without_input(data, handler)


class OutboundResponse(BaseModel):
    """What the caller gets back: the upstream's own status (a 401 is an answer, not an error), the
    allow-listed headers, and the body. Never the final URL, the redirect count, the address
    connected to, or timings."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    status: int = Field(ge=100, le=599)
    headers: dict[str, str] = Field(default_factory=dict)  # names lower-case, from the allow-list
    body: Base64Bytes = b""

    @model_validator(mode="after")
    def _allowed(self) -> "OutboundResponse":
        for name in self.headers:
            if name not in RESPONSE_HEADER_ALLOWLIST:
                raise ValueError("a response header outside the allow-list")
        if "location" in self.headers and not 300 <= self.status < 400:
            raise ValueError("location is returned on a 3xx only")
        if len(self.body) > MAX_RESPONSE_BODY_BYTES:
            raise ValueError("the body is longer than 4,194,304 bytes")
        return self


#: The most bytes of form body one OAuth token request carries: a code, a verifier, a client id,
#: perhaps a client secret, and a redirect URI fit many times over.
OAUTH_EXCHANGE_MAX_REQUEST_BODY_BYTES = 64 * 1024
#: The listener's cap on ``oauth_exchange``'s request: the body as base64, plus the URL, headers
#: and JSON around it.
OAUTH_EXCHANGE_MAX_BODY_BYTES = 128 * 1024
_OAUTH_PLAIN_HEADERS = frozenset({"content-type", "accept"})
_OAUTH_INJECTED_HEADERS = frozenset({"authorization"})
_OAUTH_FIELD_VALUE = re.compile(r"[\x20-\x7e]{1,2048}")
_OAUTH_FLOW_ID = re.compile(r"[a-z]{2,6}_[0-9a-f]{32}")


class OAuthExchangeRequest(BaseModel):
    """M05's OAuth code exchange through the egress proxy (ruling R28; oaf-kernel#185): one POST
    to the token endpoint ``oaf-api`` read from the consumed ``oauth_flows`` row. M10 cannot read
    that row (R24), so ``flow_id`` is recorded for audit only; the binding is the caller's.

    * ``method`` is ``POST`` and nothing else; ``token_url`` is an absolute ``https`` URL with no
      user information and no fragment.
    * ``headers`` carries only ``content-type`` and ``accept``; ``injected_headers`` only
      ``authorization``, for ``client_secret_basic``. Every other header is refused.
    * ``body`` is the form (the code, the verifier, the client id, perhaps the client secret), at
      most 64 KiB. It is never logged.

    ``hide_input_in_errors``: a refused request's error text never quotes the body or a header."""

    model_config = ConfigDict(frozen=True, extra="forbid", hide_input_in_errors=True)

    flow_id: str
    method: Literal["POST"] = "POST"
    token_url: str = Field(min_length=1, max_length=MAX_URL_CHARS)
    headers: dict[str, str] = Field(default_factory=dict)
    injected_headers: dict[str, SecretStr] = Field(default_factory=dict)
    # The body carries the authorization code, verifier and possibly the client secret, so it
    # never appears in the model's repr.
    body: Base64Bytes = Field(repr=False)

    @field_validator("flow_id")
    @classmethod
    def _flow(cls, value: str) -> str:
        if _OAUTH_FLOW_ID.fullmatch(value) is None:
            raise ValueError("a flow id is <prefix>_<32 hex>")
        return value

    @field_validator("token_url")
    @classmethod
    def _token_url(cls, value: str) -> str:
        if not _URL_CHARS.fullmatch(value) or "\\" in value:
            raise ValueError("the URL is not printable ASCII without spaces or backslashes")
        parts = urlsplit(value)
        if parts.scheme != "https" or not parts.hostname:
            raise ValueError("a token endpoint is an absolute https URL")
        if "@" in parts.netloc or parts.fragment or value.endswith("#"):
            raise ValueError("a token endpoint carries no user information and no fragment")
        try:
            port = parts.port
        except ValueError:
            raise ValueError("the URL port is not a number from 1 to 65535") from None
        if port == 0:
            raise ValueError("the URL port is not a number from 1 to 65535")
        return value

    @field_validator("headers")
    @classmethod
    def _plain(cls, value: dict[str, str]) -> dict[str, str]:
        if len({name.lower() for name in value}) != len(value):
            raise ValueError("a header name is repeated")
        for name, header in value.items():
            if name.lower() not in _OAUTH_PLAIN_HEADERS:
                raise ValueError("only content-type and accept travel as plain headers")
            if _OAUTH_FIELD_VALUE.fullmatch(header) is None:
                raise ValueError("a header value is visible ASCII")
        return value

    @field_validator("injected_headers")
    @classmethod
    def _injected(cls, value: dict[str, SecretStr]) -> dict[str, SecretStr]:
        if len({name.lower() for name in value}) != len(value):
            raise ValueError("a header name is repeated")
        for name, header in value.items():
            if name.lower() not in _OAUTH_INJECTED_HEADERS:
                raise ValueError("only authorization is injected")
            if _OAUTH_FIELD_VALUE.fullmatch(header.get_secret_value()) is None:
                raise ValueError("an injected header value is visible ASCII")
        return value

    @field_validator("body")
    @classmethod
    def _body(cls, value: bytes) -> bytes:
        if len(value) > OAUTH_EXCHANGE_MAX_REQUEST_BODY_BYTES:
            raise ValueError("a token request body is at most 64 KiB")
        return value

    # The last validator of the class on purpose: pydantic runs a later-defined model validator
    # outside the earlier ones, so only from here does it see every other validator's error.
    @model_validator(mode="wrap")
    @classmethod
    def _errors_carry_no_input(cls, data: Any, handler: ModelWrapValidatorHandler[Any]) -> Any:
        return _without_input(data, handler)


class EgressFetch(Protocol):
    async def proxy_fetch(self, ctx: TenantContext, request: OutboundRequest) -> OutboundResponse:
        """A platform-side request through the egress proxy, with the address check on the first
        hop and every redirect (rulings R8, R18). Refusals and unreachable targets give one
        ``egress.unreachable`` with no details, so the call is no oracle for internal reachability.
        Phase 1: M04's key tests and model listings, under ``session`` or ``api_key``."""
        ...


# ---------------------------------------------------------------- the egress allowlist

# What an entry may admit (rule: "only a private range"); IPv4 networks are checked as IPv4.
_ADMITTABLE = (
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("100.64.0.0/10"),
    ipaddress.ip_network("fc00::/7"),
)
# IPv6 forms that embed an IPv4 address: refused as targets, so an entry is written in one form.
_EMBEDDING = (
    ipaddress.ip_network("::ffff:0:0/96"),
    ipaddress.ip_network("64:ff9b::/96"),
    ipaddress.ip_network("64:ff9b:1::/48"),
    ipaddress.ip_network("2002::/16"),
    ipaddress.ip_network("2001::/32"),
)
# Cloud-metadata addresses, listed because not every one is link-local; no entry may overlap one.
_METADATA = (
    ipaddress.ip_network("169.254.169.254/32"),
    ipaddress.ip_network("100.100.100.200/32"),
    ipaddress.ip_network("fd00:ec2::254/128"),
)
_TENANT_ID = re.compile(r"ten_[0-9a-f]{32}")


def _host_name(target: str) -> bool:
    if len(target) > 253 or not target.isascii() or target != target.lower():
        return False
    labels = target.split(".")
    if not all(_LABEL.fullmatch(label) for label in labels):
        return False
    return not labels[-1].isdigit()  # "10.0.0.300" is no host name


# ---------------------------------------------------------------- a system box's free routes
#
# Amended 2026-11-20 (OpenAgenticFramework#379, ruling P4S-41). Section 2 *A system box's
# credential-free hosts* and section 3 *A system box's free routes*. These caps are the broker's
# own: a box cannot raise them and an installation sets no other value. They hold on routes built
# from ``BoxSpec.credential_free_hosts`` only; an agent, engine or workflow box's free routes (from
# the engine spec's ``allowed_hosts``) keep section 3's rules, and the broker follows no redirect
# for them.

#: The route-name prefix of a credential-free route: ``free.<host>``.
FREE_ROUTE_PREFIX = "free."
#: OpenAgenticFramework#55: the route a box sends an unlisted host through under ``any_public``
#: and ``ask``. Never a host: the broker decides per request, under the same address check.
FREE_WILDCARD_ROUTE = "free.*"
#: ``GET`` only; at most 25 MiB of body as received (any ``content-encoding`` left as it is).
FREE_ROUTE_MAX_RESPONSE_BYTES = 25 * 1024 * 1024
#: Section 3 *A 401 on a connection route* (amended 2026-11-20, oaf-runner#5): on an ``oauth``
#: route the broker buffers a request body of at most this many bytes, which is what makes the one
#: retry after a refresh possible; a larger body is streamed and never retried.
OAUTH_RETRY_BODY_MAX_BYTES = 64 * 1024
#: The whole exchange, first connection to last body byte, every redirect included.
FREE_ROUTE_TIMEOUT_S = 30
#: Redirects the broker follows, each hop re-checked; a sixth is ``broker.redirect_refused``.
FREE_ROUTE_MAX_REDIRECTS = 5
FREE_ROUTE_REDIRECT_STATUSES: frozenset[int] = frozenset({301, 302, 303, 307, 308})


def credential_free_hosts_admitted(kind: str, hosts: Sequence[str]) -> bool:
    """Whether ``start_box`` admits ``BoxSpec.credential_free_hosts`` on a box of ``kind``: empty,
    or on a ``system`` box with every entry a plain lowercase DNS name (no scheme, port, path,
    user information, IP literal or trailing dot) and no host twice. Otherwise
    ``box.start_failed``, before anything is created."""
    if not hosts:
        return True
    if kind != "system" or len(set(hosts)) != len(hosts):
        return False
    return all(isinstance(host, str) and host and _host_name(host) for host in hosts)


def free_route_host(route: str, hosts: Sequence[str]) -> str | None:
    """The host of a system box's free route ``free.<host>`` when that host is in ``hosts``;
    ``None`` otherwise (not such a route, or an unlisted host, which is not bound:
    ``broker.destination_not_bound``)."""
    if not route.startswith(FREE_ROUTE_PREFIX):
        return None
    host = route[len(FREE_ROUTE_PREFIX) :]
    return host if host in hosts else None


def free_route_redirect_target(
    location: str | None, current: str, hosts: Sequence[str]
) -> str | None:
    """The absolute URL a system box's free route follows for a redirect's ``Location``, or
    ``None`` when it is refused (``broker.redirect_refused``, the hop never contacted).

    ``location`` is resolved against ``current``, the URL of the hop that returned it. It must
    parse, be ``https`` on the default port, carry no user information, and name a host in
    ``hosts`` (compared lowercase). The address check on the resolved address is the broker's,
    after this and before the hop is contacted, exactly as for the first hop."""
    if location is None or not location.strip() or location != location.strip():
        return None
    if any(ch in location for ch in "\\\r\n\t\x00") or not location.isascii():
        return None
    try:
        target = urljoin(current, location)
        parts = urlsplit(target)
        port = parts.port
    except ValueError:
        return None
    if parts.scheme != "https" or parts.username is not None or parts.password is not None:
        return None
    if port not in (None, 443):
        return None
    if port is None and ":" in parts.netloc.rpartition("]")[2]:
        return None  # an empty port ("host:") is no default port
    host = (parts.hostname or "").lower()
    if not host or host not in {h.lower() for h in hosts}:
        return None
    path = parts.path or "/"
    return f"https://{host}{path}" + (f"?{parts.query}" if parts.query else "")


def _network_admittable(target: str) -> bool:
    try:
        network = ipaddress.ip_network(target, strict=True)
    except ValueError:
        return False
    if network.version == 6 and any(network.overlaps(e) for e in _EMBEDDING):
        return False
    if any(network.overlaps(m) for m in _METADATA if m.version == network.version):
        return False
    return any(network.subnet_of(a) for a in _ADMITTABLE if a.version == network.version)  # type: ignore[arg-type]


class EgressAllowlistEntry(BaseModel):
    """One operator entry (ruling R30), validated by ``oaf-runner`` on ``updateEgressAllowlist``.

    ``target`` is an exact host name (lower-case A-label form, no wildcard), an IP address, or a
    CIDR range. An IP or range must lie wholly inside a private range (RFC 1918, ``fc00::/7``,
    ``100.64.0.0/10``), must not overlap a cloud-metadata address (not all are link-local:
    ``100.100.100.200``, ``fd00:ec2::254``), and is never written in an IPv6 form that embeds IPv4.
    An entry lifts only the private-address refusal: at fetch time the callee refuses loopback,
    link-local, metadata, unspecified, multicast and platform-internal addresses before it consults
    the allowlist, for every address a host-name entry resolves to as well. The callee also refuses
    an entry overlapping the installation's own networks, which only it knows.
    A model validation failure here is the callee's ``egress.allowlist_entry_invalid``.
    """

    model_config = ConfigDict(frozen=True, extra="forbid")

    target: str = Field(min_length=1, max_length=253)
    port: int = Field(ge=1, le=65535)
    tenants: list[str] | Literal["all"]
    route_kinds: list[RouteKind] = Field(min_length=1)
    reason: str = Field(min_length=1, max_length=200)

    @field_validator("target")
    @classmethod
    def _target(cls, target: str) -> str:
        if _host_name(target):
            return target
        if _network_admittable(target):
            return target
        raise ValueError("the target is not a host name or a private address or range")

    @field_validator("tenants")
    @classmethod
    def _tenants(cls, tenants: list[str] | Literal["all"]) -> list[str] | Literal["all"]:
        if tenants == "all":
            return tenants
        if not tenants:
            raise ValueError("an entry names at least one tenant, or all")
        if len(set(tenants)) != len(tenants) or not all(_TENANT_ID.fullmatch(t) for t in tenants):
            raise ValueError("tenants are distinct ten_ ids")
        return tenants

    @field_validator("route_kinds")
    @classmethod
    def _route_kinds(cls, kinds: list[RouteKind]) -> list[RouteKind]:
        if len(set(kinds)) != len(kinds):
            raise ValueError("a route kind is repeated")
        return kinds


class EgressAllowlist(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    entries: list[EgressAllowlistEntry]


# ---------------------------------------------------------------- boxes (section 2, *Models*)

# Section 5: the codes M10 raises, with their status. ``runner.*`` and ``runner_group.*`` are
# phase 6 and are not catalogued (remote runners are off the factory path, ruled 2026-11-03).
ERROR_CODES: dict[str, int] = {
    "box.not_found": 404,
    "box.start_failed": 503,
    "box.image_not_allowed": 400,
    "box.limit_above_maximum": 400,
    "box.stale_fencing": 409,
    "box.injection_refused_remote": 409,
    "box.package_unavailable": 409,
    # Amended 2026-11-18 (oaf-kernel#175): the workspace could not be saved to M18.
    "box.snapshot_failed": 503,
    "broker.token_invalid": 401,
    "broker.run_ended": 401,
    "broker.destination_not_bound": 403,
    # OpenAgenticFramework#671: M05 or M03 answered ``connection.not_assigned``.
    "broker.connection_not_assigned": 403,
    "broker.source_mismatch": 403,
    "broker.request_form_refused": 403,
    "broker.path_refused": 403,
    "broker.rate_limited": 429,
    "broker.max_spend_reached": 403,
    # Amended 2026-11-18 (oaf-kernel#179, OpenAgenticFramework#340): a model call past the run's
    # ``max_steps``, counted from ``BoxSpec.model_calls_used``; a model call naming a model the
    # run's frozen definition does not pin (or naming none the broker can read).
    "broker.max_steps_reached": 403,
    "broker.model_not_pinned": 403,
    "broker.connection_needs_attention": 409,
    "broker.upstream_refused": 403,
    "broker.upstream_unreachable": 502,
    # Slice 2 (S10-3, S10-7): a git-receive-pack updates a ref other than the run's own branch,
    # deletes one, or carries a command list that cannot be parsed.
    "broker.git_ref_refused": 403,
    # Amended 2026-11-20 (OpenAgenticFramework#379, ruling P4S-41): the caps of a system box's
    # free routes (section 3 *A system box's free routes*).
    "broker.response_too_large": 502,
    "broker.upstream_timeout": 504,
    "broker.redirect_refused": 502,
    # OpenAgenticFramework#55: a site waiting on the person's answer, and a site they denied.
    "broker.host_access_pending": 409,
    "broker.host_denied": 403,
    # Amended 2026-11-20 (OpenAgenticFramework#382): a mail route's value or send body outside
    # its grammar, and a message over the 10 MiB read or send cap.
    "broker.mail_request_invalid": 403,
    "broker.mail_cap_exceeded": 413,
    EGRESS_UNREACHABLE: 502,
    EGRESS_ALLOWLIST_ENTRY_INVALID: 400,
}

BoxKind = Literal["agent", "engine_a", "workflow", "diagnostic", "system"]
#: The box kinds ``BoxSpec.web_access`` may be set on (OpenAgenticFramework#55).
WEB_ACCESS_BOX_KINDS: frozenset[str] = frozenset({"agent", "engine_a", "workflow"})
BoxStatus = Literal["creating", "running", "stopping", "gone"]  # the ``boxes`` table's status
BoxBackend = Literal["docker", "kubernetes", "remote", "fake"]

_MODEL = ConfigDict(frozen=True, extra="forbid", hide_input_in_errors=True)


class Limits(BaseModel):
    """A box's resources: tenant defaults, per-agent overrides (design 6.10). The defaults and the
    installation maximums are the fake's constructor arguments, not constants here.

    ``workspace_mb`` (amended 2026-11-11, S10-3) is the size of the box's ``/w`` workspace tmpfs;
    ``None`` means no ``/w``. Additive: every ``Limits`` built before it has no workspace. M9 sets
    it (default ``DEFAULT_WORKSPACE_MB``) only for a run whose agent sets the ``git`` engine
    setting; it is clamped to the installation maximum like the other four."""

    model_config = _MODEL

    cpu: float = Field(gt=0)
    memory_mb: int = Field(gt=0, strict=True)
    disk_mb: int = Field(gt=0, strict=True)
    run_time_s: int = Field(gt=0, strict=True)
    workspace_mb: int | None = Field(default=None, gt=0, strict=True)


#: S10-3: the workspace M9 asks for when an agent sets ``git`` and its limits name no size.
DEFAULT_WORKSPACE_MB = 512


# ---------------------------------------------------------------- connection routes (slice 2)

#: S10-3: how the broker writes a connection's secret into the injected header. ``query``
#: (oaf-kernel#42) writes no header: ``inject_header`` then names the query parameter the bare
#: secret goes in, for a service that takes its key no other way.
InjectEncoding = Literal["raw", "basic_x_access_token", "query"]
_QUERY_KEY = re.compile(r"[A-Za-z0-9_.-]+")


class QueryPair(NamedTuple):
    """One ``(key, value)`` of ``AllowedRequest.query_fixed``. A ``NamedTuple``, so it is the
    contract's 2-tuple — it compares equal to ``("service", "git-upload-pack")`` and is built from
    one — with named, typed fields the wire walkers can read."""

    key: str
    value: str


#: S30-6: a placeholder an allowlist path may carry that the broker matches **per request**.
#: ``{repository}`` is filled in when the route is built (``route_specs_for``) and is not matched.
NUMBER_PLACEHOLDER = "{number}"
# One raw path segment of 1 to 10 ASCII digits with no leading zero (S30-6). ``fullmatch`` with an
# explicit ASCII class: ``\d`` would admit other scripts' digits, and ``$`` would admit a trailing
# newline.
_NUMBER_SEGMENT = re.compile(r"[1-9][0-9]{0,9}")
#: oaf-kernel#187: the second per-request placeholder, for the OAuth kinds' resource ids (a Gmail
#: message or thread id, a calendar id such as ``primary`` or an address, an event id). It matches
#: exactly one raw path segment of 1 to ``ID_SEGMENT_MAX_CHARS`` ASCII letters, digits, ``-``,
#: ``_``, ``.`` and ``@``, and never ``.``, ``..`` or any segment containing ``..``. No ``/``,
#: no ``%`` (so nothing percent-encoded, and no encoded ``/`` or ``.``), no ``?``, ``#``, ``;``,
#: ``:``, ``+``, space or control character can be in it.
ID_PLACEHOLDER = "{id}"
ID_SEGMENT_MAX_CHARS = 255
# ASCII letters, digits, ``-``, ``_``, ``.`` and ``@``; ``fullmatch``, so no trailing newline.
_ID_SEGMENT = re.compile(r"[A-Za-z0-9_.@-]{1,255}")
#: Every placeholder ``allowed_path_matches`` matches per request.
PATH_PLACEHOLDERS = (NUMBER_PLACEHOLDER, ID_PLACEHOLDER)


def id_segment_valid(value: str) -> bool:
    """Whether ``value`` is one segment the ``{id}`` placeholder admits (oaf-kernel#187).

    The one statement of the rule, so the broker's matcher and a tool that fills an ``{id}`` from
    its input (which refuses anything else with ``tool.input_invalid`` before calling) cannot
    disagree."""
    return _ID_SEGMENT.fullmatch(value) is not None and value != "." and ".." not in value


def allowed_path_matches(allowed_path: str, raw_path: str) -> bool:
    """Whether ``raw_path`` is the path an allowlist entry names (M10 section 3 *Connection routes
    in slice 2*; S10-3, and the ``{number}`` placeholder of S30-6).

    **The one matcher**, shared by the broker and its tests, so the two cannot disagree on what a
    ``{number}`` admits. ``raw_path`` is the request's path **before any percent-decoding**: every
    segment must equal the entry's segment exactly, except that a segment of the entry that is
    exactly ``{number}`` matches one segment of 1 to 10 ASCII digits with no leading zero
    (``[1-9][0-9]{0,9}``). So ``0``, ``01``, an 11-digit number, ``1/2`` (one segment more),
    ``%31`` (a percent-encoded digit), an empty segment and a trailing slash are all refused.
    A segment of the entry that is exactly ``{id}`` (oaf-kernel#187) matches one segment that
    ``id_segment_valid`` admits: 1 to 255 of ``A-Z a-z 0-9 - _ . @``, never ``.``, ``..`` or a
    segment containing ``..``, never ``/`` or ``%``. Since the raw path is split on ``/`` first,
    a placeholder can never match more than one segment.
    No other placeholder is matched: any other text, braces included, compares as itself.
    """
    allowed = allowed_path.split("/")
    raw = raw_path.split("/")
    if len(allowed) != len(raw):
        return False
    for want, got in zip(allowed, raw, strict=True):
        if want == NUMBER_PLACEHOLDER:
            if _NUMBER_SEGMENT.fullmatch(got) is None:
                return False
        elif want == ID_PLACEHOLDER:
            if not id_segment_valid(got):
                return False
        elif want != got:
            return False
    return True


class AllowedRequest(BaseModel):
    """One exact ``(method, path, query)`` entry of a connection route's allowlist (M10 section 3
    *Connection routes in slice 2*, S10-3).

    A request is admitted only when its method and path match one entry exactly, every query key it
    carries is in ``query_keys`` or ``query_fixed``, and every ``query_fixed`` pair is present with
    exactly that value, once. ``admits`` is that rule, so the broker and its tests read one
    implementation of it. ``path`` is the path under ``/c/<route>``, starting with ``/``; it may
    hold ``{number}`` (S30-6) or ``{id}`` (oaf-kernel#187) as whole segments, matched by
    ``allowed_path_matches``; ``{id}`` inside a longer segment is literal text.
    """

    model_config = _MODEL

    method: str = Field(pattern=r"^[A-Z]+$")
    path: str = Field(min_length=1, pattern=r"^/")
    query_keys: frozenset[str] = frozenset()
    query_fixed: tuple[QueryPair, ...] = ()

    @model_validator(mode="after")
    def _keys_are_plain_and_not_listed_twice(self) -> "AllowedRequest":
        fixed = [key for key, _ in self.query_fixed]
        for key in (*self.query_keys, *fixed):
            if not _QUERY_KEY.fullmatch(key):
                raise ValueError("a query key is letters, digits, '_', '.' or '-'")
        if len(set(fixed)) != len(fixed) or self.query_keys & set(fixed):
            raise ValueError("a query key is listed once, as free or as fixed")
        for segment in self.path.split("/"):
            # ``{number}`` inside a longer segment was refused before ``{id}`` existed. ``{id}`` is
            # a placeholder only as a whole segment; inside a longer one (``prefix{id}``) it stays
            # literal text, as it was before oaf-kernel#187, so no existing entry is refused.
            if NUMBER_PLACEHOLDER in segment and segment != NUMBER_PLACEHOLDER:
                raise ValueError("{number} is a whole path segment")
        return self

    def admits(self, method: str, path: str, query: Sequence[tuple[str, str]]) -> bool:
        """Whether this entry admits the request. ``path`` is the raw path, not percent-decoded
        (``allowed_path_matches``). ``query`` is the request's decoded query pairs in
        order, repeats kept (``urllib.parse.parse_qsl(..., keep_blank_values=True)``), so a key
        given twice is seen twice and refused where the rule says "once"."""
        if method != self.method or not allowed_path_matches(self.path, path):
            return False
        fixed = dict(self.query_fixed)
        seen: dict[str, int] = {}
        for key, value in query:
            seen[key] = seen.get(key, 0) + 1
            if key in fixed:
                if value != fixed[key] or seen[key] > 1:
                    return False
            elif key not in self.query_keys:
                return False
        return all(seen.get(key) == 1 for key in fixed)


def check_query_injection(
    name: str | None, scheme: str | None, allowed: Iterable[AllowedRequest]
) -> None:
    """The rules of a ``query`` injection (oaf-kernel#42), as ``ValueError``: the parameter has a
    plain name, the secret is written bare, and no allowlist entry lets the box send that
    parameter itself, in any letter case."""
    if name is None or _QUERY_KEY.fullmatch(name) is None:
        raise ValueError("a query injection names one plain query parameter")
    if scheme is not None:
        raise ValueError("a query injection writes the bare secret, with no scheme")
    for entry in allowed:
        listed = {*entry.query_keys, *(key for key, _ in entry.query_fixed)}
        if name.lower() in {key.lower() for key in listed}:
            raise ValueError("the box may not send the parameter the secret goes in")


class UpstreamRoute(BaseModel):
    """One resolved broker route: where ``/c/<route>/…`` goes and how the secret is set on the way
    (M10 section 3; slice 2 fields amended 2026-11-11, S10-3).

    ``base_url`` is the upstream's scheme, host, optional port and optional path prefix. The secret
    is the vault value's ``secret_field``, written by ``encode_injection`` into ``inject_header``,
    or for ``query`` by ``query_with_secret`` into the query parameter that field names.
    A ``credential_free`` route injects nothing. ``methods`` and ``paths`` are the provider routes'
    limits (``paths`` are prefixes); ``None`` means no limit. **A connection route carries
    ``allowed`` instead**: exact entries that replace path prefixes (``broker.path_refused`` for
    anything else), and ``None`` there means the route admits nothing, never everything (see
    ``admits``).
    """

    model_config = _MODEL

    kind: Literal["provider", "connection", "credential_free"]
    base_url: str = Field(min_length=1)
    inject_header: str | None = Field(default=None, min_length=1)
    inject_scheme: str | None = Field(default=None, min_length=1)
    secret_field: str = Field(default="api_key", min_length=1)
    #: What a 401 on a connection route means (amended 2026-11-20, oaf-runner#5), carried from
    #: ``RouteSpec.auth``. **Required on a connection route, with no default**: one built without it
    #: is a validation error, never a silent ``api_key``. A provider or ``credential_free`` route
    #: has no connection to refresh or mark, so it carries none (worker ruling, oaf-kernel#246).
    auth: Literal["oauth", "api_key"] | None = None
    inject_encoding: InjectEncoding = "raw"
    allowed: tuple[AllowedRequest, ...] | None = None
    methods: frozenset[str] | None = None
    paths: tuple[str, ...] | None = None

    @model_validator(mode="after")
    def _a_connection_route_is_exact(self) -> "UpstreamRoute":
        if self.kind == "connection" and self.paths is not None:
            raise ValueError("a connection route lists exact requests, never path prefixes")
        if (self.kind == "connection") != (self.auth is not None):
            raise ValueError("a connection route names its auth, oauth or api_key; no other does")
        if self.inject_encoding == "basic_x_access_token" and self.inject_scheme is not None:
            raise ValueError("basic_x_access_token writes its own scheme")
        if self.inject_encoding == "query":
            if self.kind != "connection":
                raise ValueError("only a connection route puts its secret in the query")
            check_query_injection(self.inject_header, self.inject_scheme, self.allowed or ())
        return self

    def admits(self, method: str, path: str, query: Sequence[tuple[str, str]]) -> bool:
        """The path-and-method step of the broker's refusal order for this route. A connection
        route admits only an ``allowed`` entry, and one with ``allowed=None`` admits nothing:
        fail closed, so a route built without its allowlist is refused rather than opened. A
        provider or credential-free route keeps its method and path-prefix limits."""
        if self.kind == "connection":
            return any(entry.admits(method, path, query) for entry in self.allowed or ())
        if self.methods is not None and method not in self.methods:
            return False
        return self.paths is None or any(path.startswith(prefix) for prefix in self.paths)


#: Section 3 *Mail routes* (amended 2026-11-20, OpenAgenticFramework#382; ruling P4S-42).
MailProtocol = Literal["imap", "smtp"]
MailTls = Literal["implicit", "starttls"]
#: The two templates every ``imap_smtp`` connection has, ``mail_read`` (IMAP) and ``mail_send``
#: (SMTP), and the protocol each speaks upstream.
MAIL_TEMPLATES: Mapping[str, MailProtocol] = MappingProxyType(
    {"mail_read": "imap", "mail_send": "smtp"}
)
#: The admitted ``(protocol, port, tls)`` triples, exactly three. Any other is 403
#: ``broker.upstream_refused``: a pair the route cannot name is refused, never downgraded.
MAIL_ENDPOINTS: frozenset[tuple[str, int, str]] = frozenset(
    {("imap", 993, "implicit"), ("smtp", 465, "implicit"), ("smtp", 587, "starttls")}
)
#: The caps of section 3 *Mail routes*.
MAIL_MAX_FETCH_BYTES = 10 * 1024 * 1024  # of bytes received, never only the size reported
MAIL_MAX_SENT_BYTES = 10 * 1024 * 1024  # one sent message, after encoding
MAIL_MAX_SEND_BODY_BYTES = 15 * 1024 * 1024  # the send request's JSON body
MAIL_LIST_LIMIT_DEFAULT = 20
MAIL_LIST_LIMIT_MAX = 100
MAIL_MAX_RECIPIENTS = 20
MAIL_SESSION_S = 60.0  # and never beyond the run's remaining ``run_time_s``
MAIL_IN_FLIGHT_PER_RUN = 2
MAIL_REQUESTS_PER_MINUTE = 60
#: The four requests, which are the whole route (section 3 *The four requests*).
MAIL_READ_ALLOWED: tuple[AllowedRequest, ...] = (
    AllowedRequest(
        method="GET",
        path="/mailboxes/{id}/messages",
        # ``unseen`` and ``message_id``: amended 2026-12-02, OpenAgenticFramework#668 round 1.
        query_keys=frozenset({"query", "since", "limit", "unseen", "message_id"}),
    ),
    AllowedRequest(method="GET", path="/mailboxes/{id}/messages/{number}"),
    AllowedRequest(method="POST", path="/mailboxes/{id}/messages/{number}/seen"),
)
MAIL_SEND_ALLOWED: tuple[AllowedRequest, ...] = (AllowedRequest(method="POST", path="/messages"),)
_MAIL_HOST = re.compile(
    r"(?=.{1,253}$)[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+"
)
#: M05's mailbox name set: 1 to 255 of ``A-Z a-z 0-9 - _ . @``, the ``{id}`` placeholder's own.
_MAILBOX = re.compile(r"[A-Za-z0-9_.@-]{1,255}")


def mail_endpoint_admitted(protocol: str, port: int, tls: str) -> bool:
    """Whether ``(protocol, port, tls)`` is one of the three ``MAIL_ENDPOINTS``."""
    return (protocol, port, tls) in MAIL_ENDPOINTS


class MailRoute(BaseModel):
    """One resolved mail route (section 3 *Mail routes*): what ``ConnectionRoutes.connection_route``
    answers for a ``mail_read`` or ``mail_send`` template instead of an ``UpstreamRoute``, because
    a mail endpoint has no base URL, no injection header and no scheme.

    ``port`` and ``tls`` are carried as the connection names them and checked by the broker
    against ``MAIL_ENDPOINTS`` per request (403 ``broker.upstream_refused``), so a pair the route
    cannot name is a refusal, not a route that fails to build. ``username`` ``None`` means the
    broker reads the ``username`` field of the same M03 value it reads ``secret_field`` from
    (amended 2026-12-02, OpenAgenticFramework#668); ``sender`` is set on ``mail_send`` or ``None``
    there for that user name, and always ``None`` on ``mail_read``. ``allowed`` is the template's
    fixed allowlist, and ``None`` there admits nothing.
    """

    model_config = _MODEL

    kind: Literal["mail"] = "mail"
    protocol: MailProtocol
    host: str
    port: int = Field(ge=1, le=65535)
    tls: MailTls
    username: str | None = Field(default=None, min_length=1)
    sender: str | None = Field(default=None, min_length=1)
    secret_field: str = Field(default="password", min_length=1)
    mailboxes: tuple[str, ...] = ()
    allowed: tuple[AllowedRequest, ...] | None = None

    @model_validator(mode="after")
    def _fields(self) -> "MailRoute":
        if _MAIL_HOST.fullmatch(self.host) is None:
            raise ValueError("a mail host is a plain lowercase DNS name")
        if self.protocol == "imap" and self.sender is not None:
            raise ValueError("a mail_read route has no sender")
        if self.protocol == "imap" and not 1 <= len(self.mailboxes) <= 10:
            raise ValueError("a mail_read route lists 1 to 10 mailboxes")
        if any(_MAILBOX.fullmatch(m) is None for m in self.mailboxes):
            raise ValueError("a mailbox name is 1 to 255 of A-Z a-z 0-9 - _ . @")
        fixed = MAIL_READ_ALLOWED if self.protocol == "imap" else MAIL_SEND_ALLOWED
        if self.allowed is not None and self.allowed != fixed:
            # The four requests are the whole route: an entry from anywhere else is refused here.
            raise ValueError("a mail route allows exactly its template's requests")
        return self

    def admits(self, method: str, path: str, query: Sequence[tuple[str, str]]) -> bool:
        """The path-and-method step: one of the route's exact entries, and with none, nothing."""
        return any(entry.admits(method, path, query) for entry in self.allowed or ())

    def mailbox_listed(self, path: str) -> bool:
        """Whether the mailbox a ``mail_read`` path names is in ``mailboxes``, byte for byte after
        the ``{id}`` match (403 ``broker.path_refused`` otherwise). ``path`` is one ``admits``
        already admitted, so its second segment is the mailbox. A path naming no mailbox (the
        send) is listed."""
        segments = path.split("/")
        if len(segments) < 3 or segments[1] != "mailboxes":
            return True
        return segments[2] in self.mailboxes


def mail_secret_forms(username: str, secret: str) -> tuple[str, ...]:
    """Every form of the mailbox password the broker puts on the wire, which the response scan
    covers (section 3 *Mail routes*, *The credential*): exactly two, the raw secret (the IMAP
    ``LOGIN`` literal) and the ``base64`` of ``AUTH PLAIN``'s ``NUL user NUL secret``, longest
    first. The user name alone is not a secret and is not a form."""
    plain = base64.b64encode(f"\0{username}\0{secret}".encode()).decode("ascii")
    return tuple(sorted({secret, plain}, key=len, reverse=True))


def encode_injection(route: UpstreamRoute, secret: str) -> str:
    """The header value the broker sets from ``secret`` (S10-3): ``raw`` is ``"<scheme> <secret>"``
    (or the bare secret with no scheme); ``basic_x_access_token`` is
    ``Basic base64("x-access-token:<secret>")``. The incoming header is stripped first either way;
    that is the broker's step, not this function's. ``query`` has no header value and is refused,
    so its secret can never be written into one (``query_with_secret``)."""
    if route.inject_encoding == "query":
        raise ValueError("a query injection has no header value")
    if route.inject_encoding == "basic_x_access_token":
        encoded = base64.b64encode(f"x-access-token:{secret}".encode()).decode("ascii")
        return f"Basic {encoded}"
    return f"{route.inject_scheme} {secret}" if route.inject_scheme else secret


def query_with_secret(query: str | None, name: str, secret: str) -> str:
    """The query string the broker sends for a ``query`` injection (oaf-kernel#42): the request's
    own, then ``name`` with the secret percent-encoded. ``query`` is one the route's allowlist
    admitted, so it never holds ``name`` already."""
    pair = f"{quote(name, safe='')}={quote(secret, safe='')}"
    return f"{query}&{pair}" if query else pair


def injected_secret_forms(secret: str) -> tuple[str, ...]:
    """Every form of a connection's secret the broker scans responses for (M10 section 3
    *Echoed secrets on connection routes*, S10-3): the raw token, ``base64("x-access-token:" +
    token)``, ``Basic <that base64>``, ``Bearer <token>`` and the percent-encoded token a ``query``
    injection sends (oaf-kernel#42), longest first."""
    encoded = base64.b64encode(f"x-access-token:{secret}".encode()).decode("ascii")
    forms = {
        secret,
        encoded,
        f"Basic {encoded}",
        f"Bearer {secret}",
        quote(secret, safe=""),
    }
    return tuple(sorted(forms, key=len, reverse=True))


def redact_stream(chunks: Iterable[bytes], forms: Iterable[str]) -> Iterator[bytes]:
    """Redact every occurrence of ``forms`` from a streamed body, **across chunk boundaries**
    (S10-3): between chunks it keeps a tail of the longest form's length minus one byte, and
    emits nothing a later chunk could still complete into a match. Each match becomes the
    kernel's ``REDACTED``; at one position the longest form wins."""
    needles = sorted({f.encode() for f in forms if f}, key=len, reverse=True)
    if not needles:
        yield from chunks
        return
    keep = len(needles[0]) - 1
    pending = b""
    for chunk in chunks:
        pending += chunk
        out, pending = _redact_drain(pending, needles, len(pending) - keep)
        if out:
            yield out
    out, _ = _redact_drain(pending, needles, len(pending))
    if out:
        yield out


def _redact_drain(buf: bytes, needles: list[bytes], limit: int) -> tuple[bytes, bytes]:
    """Emit ``buf`` up to ``limit`` with matches redacted; a match starting before ``limit`` is
    complete in ``buf`` (a partial one starts at or after it), so it is replaced whole."""
    out = bytearray()
    i = 0
    marker = REDACTED.encode()
    while i < limit:
        best: tuple[int, bytes] | None = None
        for needle in needles:
            j = buf.find(needle, i)
            if j != -1 and (best is None or j < best[0]):
                best = (j, needle)  # needles run longest first, so a tie keeps the longest
        if best is None or best[0] >= limit:
            out += buf[i:limit]
            i = limit
            break
        out += buf[i : best[0]] + marker
        i = best[0] + len(best[1])
    return bytes(out), buf[i:]


_ZERO_OID = re.compile(r"0{40}|0{64}")
_OID = r"[0-9a-f]{40}|[0-9a-f]{64}"
_COMMAND = re.compile(rf"({_OID}) ({_OID}) (refs/[^\x00\s]+)")
_SHALLOW = re.compile(rf"shallow ({_OID})")


def receive_pack_commands_allowed(body: bytes, run_id: str) -> bool:
    """The broker's push ref check (M10 section 3 *Push limits*, S10-3): whether the pkt-line
    command list at the head of a ``git-receive-pack`` request body updates only
    ``refs/heads/`` + ``run_branch(run_id)`` and deletes nothing.

    Reads up to the first flush packet (``0000``) and nothing after it. ``shallow <oid>`` lines,
    which a client pushing from a shallow clone sends first, are allowed. ``False`` for any other
    ref, any deletion (an all-zero new id), no command at all, or anything that cannot be parsed —
    a truncated list, a bad length, a push certificate — so the caller refuses with
    ``broker.git_ref_refused``. ``run_id`` comes from the broker token's grant, never the request.
    """
    allowed_ref = f"refs/heads/{run_branch(run_id)}"
    position, commands = 0, 0
    while True:
        head = body[position : position + 4]
        if len(head) < 4:
            return False  # truncated before the flush packet
        try:
            length = int(head.decode("ascii"), 16)
        except (UnicodeDecodeError, ValueError):
            return False
        if length == 0:
            return commands > 0
        if length < 5 or position + length > len(body):
            return False
        try:
            line = body[position + 4 : position + length].decode("ascii")
        except UnicodeDecodeError:
            return False
        position += length
        line = line.rstrip("\n").split("\x00", 1)[0]
        if commands == 0 and _SHALLOW.fullmatch(line):
            continue
        match = _COMMAND.fullmatch(line)
        if match is None or _ZERO_OID.fullmatch(match[2]) or match[3] != allowed_ref:
            return False
        commands += 1


class ConnectionRoutes(Protocol):
    """The broker's port onto ``M05.route_specs`` (M10 section 3, S10-3): the route **template** of
    a connection bound to the run. ``RouteBinding.route`` is ``<connection_id>.<route>``."""

    async def connection_route(
        self, ctx: TenantContext, connection_id: str, route: str
    ) -> "UpstreamRoute | MailRoute":
        """The route template ``route`` (``github_api``, ``github_git``) of a connection bound to
        the run; a ``MailRoute`` for an ``imap_smtp`` connection's ``mail_read`` and
        ``mail_send`` (amended 2026-11-20, OpenAgenticFramework#382)."""
        ...


class ConnectionRef(BaseModel):
    model_config = _MODEL

    connection_id: str
    route: str | None


class RouteBinding(BaseModel):
    """One broker route the box is given: ``/c/<route>/…`` bound to a provider or a connection.

    Worker ruling (oaf-kernel#81; the contract names the type without a field list): a binding
    carries the route name and **exactly one** of the provider id (M04's ``get_provider_route``:
    "route and provider id only") or the connection id (M05's ``route_specs``). It carries no
    upstream URL, injection rule or secret handle: M10 owns the route table (ruling R3) and looks
    those up itself, so a caller of ``start_box`` cannot point a route at a host of its choosing.
    """

    model_config = _MODEL

    route: str = Field(min_length=1)
    provider_id: str | None = None
    connection_id: str | None = None

    @model_validator(mode="after")
    def _one_target(self) -> "RouteBinding":
        if (self.provider_id is None) == (self.connection_id is None):
            raise ValueError("a route binds exactly one of provider_id and connection_id")
        return self


# S0-1: the three ``EngineRunSpec`` fields that never travel in ``engine_spec``.
ENGINE_SPEC_SECRET_FIELDS = frozenset({"run_token", "broker_token", "fencing"})
# Stands in for both tokens while ``BoxSpec`` checks ``engine_spec`` against ``EngineRunSpec``; no
# value built with it leaves that check.
_PLACEHOLDER_TOKEN = SecretStr("placeholder")


def _freeze(value: Any) -> Any:
    """A JSON value made read-only all the way down: objects as ``MappingProxyType``, arrays as
    tuples. ``json.dumps`` refuses a ``MappingProxyType``, so the stored form cannot be written
    out except through ``BoxSpec.engine_spec_document``."""
    if isinstance(value, Mapping):
        return MappingProxyType({key: _freeze(item) for key, item in value.items()})
    if isinstance(value, list | tuple):
        return tuple(_freeze(item) for item in value)
    return value


def _thaw(value: Any) -> Any:
    if isinstance(value, Mapping):
        return {key: _thaw(item) for key, item in value.items()}
    if isinstance(value, list | tuple):
        return [_thaw(item) for item in value]
    return value


def _checked_engine_spec(
    engine_spec: Mapping[str, Any], run_id: str, fencing: int
) -> dict[str, Any]:
    """The whole S0-1 check, in one place, returning a fresh plain copy.

    **No secret field**: every ``EngineRunSpec`` field except the run token, the broker token and
    the fencing, which reach the box only through their own channels. **Plain JSON only**:
    ``start_box`` returns a secret, so the adapter reveals every ``SecretStr`` in its request; one
    hidden in this mapping would go out in clear with the run token. **What the box will read**:
    the engine's ``load_spec()`` adds the three fields and validates the whole as
    ``EngineRunSpec``, so the same is done here with the spec's own fencing and placeholder tokens
    that go no further, and the mapping's ``run_id`` must be the spec's.

    The messages name fields and rules, never a value: the mapping holds the run's input.
    """
    plain = _thaw(engine_spec)
    carried = sorted(set(plain) & ENGINE_SPEC_SECRET_FIELDS)
    if carried:
        raise ValueError(f"engine_spec carries {', '.join(carried)}, which S0-1 keeps out")
    try:
        copied: dict[str, Any] = json.loads(json.dumps(plain, allow_nan=False))
    except (TypeError, ValueError):
        raise ValueError("engine_spec holds a value that is not plain JSON") from None
    try:
        read = EngineRunSpec.model_validate(
            {
                **copied,
                "fencing": fencing,
                "run_token": _PLACEHOLDER_TOKEN,
                "broker_token": _PLACEHOLDER_TOKEN,
            }
        )
    except ValidationError as invalid:
        named = ", ".join(
            ".".join(str(part) for part in error["loc"]) or "(root)"
            for error in invalid.errors(include_input=False)
        )
        raise ValueError(f"engine_spec is not an engine run spec; fields: {named}") from None
    if read.run_id != run_id:
        raise ValueError("engine_spec names another run")
    return copied


#: ``WorkspaceSnapshot.digest``: the SHA-256 of the bytes M10 stored, as ``sha256:<64 hex>``.
WORKSPACE_SNAPSHOT_DIGEST_PATTERN = r"^sha256:[0-9a-f]{64}$"


class WorkspaceSnapshot(BaseModel):
    """A paused long-lived run's saved workspace (amended 2026-11-18, oaf-kernel#175; contract
    *Workspace*): the M18 file ``snapshot_workspace`` stored it as, owned by the run (``OwnerRef(
    kind="run", id=<run id>)``), and the digest of what was stored.

    **Its expiry is the run's** (review round 2): M10 sets none. M18 derives a run-owned file's
    ``expires_at`` from the owning run: null while the run is live, then the run's
    ``retain_until``, which M9 pushes with ``set_owner_expiry`` (M09 *Retention*). Never a fixed
    period.

    M9 names ``file_id`` in ``run.run.paused{snapshot_file_id}`` and hands the whole value back as
    ``BoxSpec.workspace_snapshot`` to resume, and gives the engine ``SnapshotRef(snapshot_id=
    file_id, workspace_digest=digest)`` (M07). The archive's format is M10's own: nobody else reads
    the bytes.
    """

    model_config = _MODEL

    file_id: str = Field(min_length=1)
    digest: str = Field(pattern=WORKSPACE_SNAPSHOT_DIGEST_PATTERN)


class BoxSpec(BaseModel):
    """What ``start_box`` is asked to create. ``run_token`` is the run's credential: a secret,
    never in ``repr``, a dump, a log or a validation error."""

    model_config = _MODEL

    run_id: str
    fencing: int = Field(ge=1, strict=True)
    kind: BoxKind
    image: str = Field(min_length=1)
    limits: Limits
    routes: list[RouteBinding] = Field(default_factory=list)
    minted: list[ConnectionRef] = Field(default_factory=list)
    injected: list[ConnectionRef] = Field(default_factory=list)
    packages: list[PackagePin] = Field(default_factory=list)
    runner_labels: list[str] = Field(default_factory=list)
    runner_group_id: str | None = None
    run_token: SecretStr
    max_spend: Decimal | None = Field(default=None, ge=0)
    idle_pause_s: int | None = Field(default=None, ge=1, strict=True)
    #: Amended 2026-11-08 (S0-1): the engine's run spec without its secrets, built by M9 from M6's
    #: ``FrozenAgent`` and the run; M10 writes it to ``/run/oaf/spec.json`` with
    #: ``engine_spec_document()`` and never changes it. ``None`` for a box that runs no engine.
    #: It holds the run's input, so it is not logged and not stored in a ``boxes`` row.
    #: Amended 2026-11-18 (OpenAgenticFramework#340): M10 reads exactly two things from it, for
    #: the broker and nothing else: the run's step limit (the run's ``limits.max_steps``, else the
    #: definition's, else M07's default of 20) and the definition's pinned models (M06
    #: ``pinned_models``). M9 writes both; nothing the box sends sets them.
    #: Read-only all the way down once validated (see ``_freeze``); on the wire it is a JSON object.
    engine_spec: Mapping[str, Any] | None = None
    #: Amended 2026-11-18 (oaf-kernel#175): resume a paused long-lived run. M10 reads the file
    #: from M18 **every time**, under the new claim's run credential, never from a copy of its own
    #: (review round 1): ``get_file`` must answer a ``stored`` file owned by this run that is not
    #: past its ``expires_at``; then ``issue_download_link`` and the bytes, checked against
    #: ``digest``, restored as the workspace before the engine starts. Any failure (another
    #: tenant's or run's file, deleted, expired, a digest mismatch) is ``box.start_failed``, with
    #: nothing left behind. ``None`` for a fresh workspace.
    workspace_snapshot: WorkspaceSnapshot | None = None
    #: Amended 2026-11-18 (oaf-kernel#179): how many model calls the run has already made, which
    #: is M9's count of the run's ``run.llm_call.started`` events at this box's start (every
    #: earlier box and claim included). The broker starts the run's step count from it, so a run
    #: that used every step gets no provider call in a new box. M9 sets it on every box that has
    #: an ``engine_spec`` (``0`` for a run's first box) and does not start the box when it cannot
    #: count. M10 refuses (``box.start_failed``) a box with an ``engine_spec`` and no count.
    #: ``None`` only for a box that runs no engine. Never negative.
    model_calls_used: int | None = Field(default=None, ge=0, strict=True)
    #: Amended 2026-11-20 (OpenAgenticFramework#379, ruling P4S-41): a ``kind="system"`` box's
    #: credential-free hosts, set only by M9 (the knowledge ingestion of a URL source is the first
    #: such run). Each is a plain lowercase DNS name and becomes a route ``free.<host>`` with the
    #: caps of section 3 *A system box's free routes*. ``start_box`` refuses
    #: (``box.start_failed``, before anything is created) a non-empty list on any other kind, a
    #: bad name and a repeated host: ``credential_free_hosts_admitted``. Not a validator, so the
    #: refusal is the contract's ``box.start_failed`` rather than a validation error. Written only
    #: when non-empty, so a reader pinned to a kernel from before the field still reads every spec
    #: of a box that is not a system box (as ``AgentLimits.idle_pause_s``, oaf-kernel#183).
    credential_free_hosts: list[str] = Field(
        default_factory=list, exclude_if=lambda value: not value
    )
    #: Amended 2026-11-26 (oaf-runner#94): a long-lived run's **current input**, as M9 decides it
    #: (the first ``run.input.accepted`` naming an input a person sent, with a greater ``seq``
    #: than the current one). With it, ``model_calls_used`` counts only the run's
    #: ``run.llm_call.started`` events after the event that started this input, and the broker
    #: counts ``max_steps`` for this input. ``None`` for a run with no current input (a one-shot
    #: run, a long-lived run before its first input, every box with no ``engine_spec``), where
    #: ``model_calls_used`` keeps its run-wide meaning. Only M9 sets it; a box moves the broker's
    #: count to a later input only through M9's ``begin_input``. ``start_box`` refuses
    #: (``box.start_failed``) an ``input_seq`` with no ``engine_spec``. Written only when set, so
    #: a reader pinned to an older kernel still reads every spec of a run with no current input.
    input_seq: int | None = Field(default=None, ge=1, strict=True, exclude_if=lambda v: v is None)
    #: Amended 2026-12-19 (OpenAgenticFramework#55): the run's web access mode, read by M9 at
    #: ``start_run``. Only on ``agent``, ``engine_a`` and ``workflow`` boxes. ``None`` means
    #: ``listed_only``, today's behaviour; written only when set, for readers on older kernels.
    web_access: WebAccessMode | None = Field(default=None, exclude_if=lambda v: v is None)

    @field_validator("web_access")
    @classmethod
    def _web_access_only_on_boxes_that_browse(
        cls, web_access: WebAccessMode | None, info: ValidationInfo
    ) -> WebAccessMode | None:
        if web_access is not None and info.data.get("kind") not in WEB_ACCESS_BOX_KINDS:
            raise ValueError("web_access is set only on agent, engine_a and workflow boxes")
        return web_access

    # A field validator, for the reason ``ResolvedBoxSpec`` gives: its input is this field alone,
    # never the whole spec with ``run_token`` in it.
    @field_validator("engine_spec")
    @classmethod
    def _engine_spec_is_the_box_s_spec_file(
        cls, engine_spec: Mapping[str, Any] | None, info: ValidationInfo
    ) -> Mapping[str, Any] | None:
        """``_checked_engine_spec``, stored frozen, so neither the mapping the caller passed nor
        the stored value can change what was checked."""
        if engine_spec is None:
            return None
        run_id, fencing = info.data.get("run_id"), info.data.get("fencing")
        if run_id is None or fencing is None:
            raise ValueError("engine_spec is checked against run_id and fencing, which are invalid")
        frozen: Mapping[str, Any] = _freeze(_checked_engine_spec(engine_spec, run_id, fencing))
        return frozen

    @field_serializer("engine_spec")
    def _engine_spec_is_checked_again_on_the_way_out(
        self, engine_spec: Mapping[str, Any] | None
    ) -> dict[str, Any] | None:
        """The full check again at every dump, in every mode, for a value replaced behind the
        frozen model's back (``object.__setattr__``, ``model_construct``). A refusal raises;
        nothing partial is serialised."""
        if engine_spec is None:
            return None
        return _checked_engine_spec(engine_spec, self.run_id, self.fencing)

    def engine_spec_document(self) -> bytes:
        """``/run/oaf/spec.json``'s content: the one way M10 writes ``engine_spec`` to a box.

        Runs the full check against this spec's ``run_id`` and ``fencing`` on a fresh copy and
        returns the JSON. ``ValueError`` for a box that runs no engine, or a value that fails.
        """
        if self.engine_spec is None:
            raise ValueError("this box runs no engine, so it has no spec file")
        checked = _checked_engine_spec(self.engine_spec, self.run_id, self.fencing)
        return json.dumps(checked, sort_keys=True, separators=(",", ":")).encode()


class Box(BaseModel):
    model_config = _MODEL

    id: str
    run_id: str
    fencing: int = Field(ge=1, strict=True)
    backend: BoxBackend
    runner_id: str | None
    status: BoxStatus
    created_at: datetime


# Local callable aliases until oaf-kernel#20 lands (ruled 2026-11-03 (run-ahead)): the shapes of
# ``M09.report_box_state(ctx, run_id, fencing, state, reason)`` and of the definer
# ``oaf.claim_is_current(run_id, fencing)``, which takes no credential.
BoxStateReporter = Callable[[TenantContext, str, int, BoxState, str | None], Awaitable[None]]
ClaimCheck = Callable[[str, int], Awaitable[bool]]


class Boxes(Protocol):
    async def start_box(self, ctx: TenantContext, spec: BoxSpec) -> Box:
        """Create the per-run network and routes, get the broker token from M01 (issue, then bind
        to the box address once it exists, ruling R1), then the box (two containers for a
        workflow box). Kinds: run. Callers: oaf-orchestrator."""
        ...

    async def stop_box(self, ctx: TenantContext, box_id: str, reason: str) -> None:
        """Drain the broker's in-flight calls of the run (<= 10 s, then cut, writing their usage
        either way), destroy the box and its network, revoke its broker token through M01;
        idempotent. Called by M9 with the claim's run credential **before** M9 revokes it.
        Kinds: run. Callers: oaf-orchestrator."""
        ...

    async def attach_box(self, ctx: TenantContext, run_id: str, fencing: int) -> Box | None:
        """Return the run's live box for a resumed worker at the current fencing generation, or
        None. Kinds: run. Callers: oaf-orchestrator."""
        ...

    async def get_box(self, ctx: TenantContext, box_id: str) -> Box:
        """One box's state."""
        ...

    async def snapshot_workspace(
        self, ctx: TenantContext, box_id: str, fencing: int
    ) -> WorkspaceSnapshot:
        """Save a running box's workspace to M18 as one file owned by the box's run, for M9 to
        pause a long-lived run idle beyond ``idle_pause_s`` (amended 2026-11-18, oaf-kernel#175).

        **Quiesced before capture** (review round 1): M10 first stops every process of the box
        (Docker: ``pause`` the containers) so the workspace takes no more writes, then captures and
        stores it. The box stays quiesced for the rest of its life: its row stays ``running``
        until M9 calls ``stop_box`` once it has recorded the snapshot, ``attach_box`` never returns
        it, and a repeated ``snapshot_workspace`` captures the same bytes (same digest). A write
        the run attempts after the quiesce fails in the box; it is never accepted and then lost.
        **A failed store resumes the box** (review round 2): before answering
        ``box.snapshot_failed``, the call that quiesced the box resumes its processes, so the run is
        not left stuck and M9 may try again; a box an earlier successful snapshot quiesced stays
        quiesced.

        ``box.not_found`` for a box that is not the caller's or is not ``running``;
        ``box.stale_fencing`` when ``fencing`` is not the box's own generation or that claim is no
        longer current; ``box.snapshot_failed`` when the workspace could not be stored. A box with
        no workspace is saved as an empty archive, so every pause has a file.
        Kinds: run. Callers: oaf-orchestrator."""
        ...

    async def begin_input(
        self, ctx: TenantContext, box_id: str, fencing: int, input_seq: int, model_calls_used: int
    ) -> None:
        """A long-lived run's box started its next input (amended 2026-11-26, oaf-runner#94): M9
        calls this once it has recorded that input as the run's current one, after the append
        commits and before it answers it, with ``model_calls_used``, M9's count of that input's
        calls so far (usually 0).

        The broker applies it as a reopen (M10 section 3 *Steps*): a **greater** input than the
        one it holds (none counts as 0) takes ``model_calls_used`` as its count; the **same** input
        keeps the larger of the held count and ``model_calls_used``; a **smaller** one changes
        nothing. So a repeated, late or retried call never gives an input a second budget, never
        discards calls already counted, and never takes a newer input's count away. Answers only
        once the broker holds the result.

        ``box.not_found`` for a box that is not the caller's run's or is not ``running``;
        ``box.stale_fencing`` when ``fencing`` is not the box's own generation or that claim is no
        longer current. Never callable from a box: the internal listener is not routed to a box
        (ADR 0020 point 1) and its caller must be the service ``orchestrator``.
        Kinds: run. Callers: oaf-orchestrator."""
        ...

    async def check_runner_labels(self, ctx: TenantContext, labels: list[str]) -> list[str]:
        """The labels no runner visible to the caller carries (tenant or admitted installation
        runners); empty when every label can be served. For M14's installation bindings and
        M06/M08's profiles. Kinds: session, api_key, delegation. Callers: oaf-api."""
        ...


# ---------------------------------------------------------------- the internal listener (ADR 0020)

# ``start_box``'s body cap. ``engine_spec`` carries the run's input, which ``startRun`` admits up to
# ADR 0020's 1 MiB default, beside the frozen definition and the rest of the spec; twice the
# default leaves room for both without making the cap meaningless.
START_BOX_MAX_BODY_BYTES = 2 * 1024 * 1024


class StopBoxRequest(BaseModel):
    model_config = _MODEL

    box_id: str
    reason: str


class BoxStopped(BaseModel):
    """``Boxes.stop_box`` returns ``None``; a response model is what the adapter needs."""

    model_config = _MODEL


class BeginInputRequest(BaseModel):
    """``Boxes.begin_input``'s arguments, ``ctx`` dropped (oaf-runner#94)."""

    model_config = _MODEL

    box_id: str = Field(min_length=1)
    fencing: int = Field(ge=1, strict=True)
    input_seq: int = Field(ge=1, strict=True)
    model_calls_used: int = Field(ge=0, strict=True)


class InputBegun(BaseModel):
    """``Boxes.begin_input`` returns ``None``; a response model is what the adapter needs."""

    model_config = _MODEL


class SnapshotWorkspaceRequest(BaseModel):
    """``Boxes.snapshot_workspace``'s arguments, ``ctx`` dropped (oaf-kernel#175)."""

    model_config = _MODEL

    box_id: str = Field(min_length=1)
    fencing: int = Field(ge=1, strict=True)


@contract(module="m10", major=1)
class RunnerInternalV1(Protocol):
    """M10's internal listener in ``oaf-runner``, ``/internal/m10/v1/…`` (ADR 0020).

    ``callers`` holds the **bare** service identity of ADR 0020 point 3 (ruled 2026-10-31). Unlike
    M01, M03 and M13, this callee is **not** in ``oaf-api``, so ``api`` is a genuine remote caller
    here (M04's key tests), not an in-process one.

    ``start_box`` and ``stop_box`` are the thin slice's (OpenAgenticFramework#246): ``Boxes``'
    two methods M9's worker calls, with ``ctx`` dropped. ``snapshot_workspace`` is the third
    (oaf-kernel#175: pausing a long-lived run). ``oauth_exchange`` (oaf-kernel#185) is M05's OAuth
    code exchange, from ``api`` with no credential. ``attach_box`` and ``get_box`` follow when a
    caller needs them (resume, the run view).
    """

    @operation(
        # The union of ``FETCH_ROUTE_OWNERS``: ``api`` for ``key_test`` under ``session`` or
        # ``api_key``; ``triggers`` for ``watcher`` under ``job`` (phase 2, oaf-runner#4); ``api``
        # for ``oauth`` under ``job`` (phase 3, oaf-kernel#187); ``api`` for ``chat_delivery``
        # under ``run`` (phase 4, oaf-kernel#231), which adds ``run`` to the kinds.
        callers=frozenset({"api", "triggers"}),
        kinds=frozenset({"session", "api_key", "job", "run"}),
        # Never deduplicated anyway (returns_secret), so an idempotency key would buy nothing; a
        # repeated call repeats the request, which key tests, listings and polls may.
        mutating=False,
        errors=(EGRESS_UNREACHABLE,),
        max_body_bytes=PROXY_FETCH_MAX_BODY_BYTES,
        # The **request** carries injected secrets; without the flag the adapter would send a mask
        # upstream. Also: neither request nor response is ever logged.
        returns_secret=True,
    )
    async def proxy_fetch(self, request: OutboundRequest) -> OutboundResponse:
        """As ``EgressFetch.proxy_fetch``; the tenant comes from the forwarded credential and the
        callee admits each ``route_kind`` only from its ``FETCH_ROUTE_OWNERS`` row: ``key_test``
        from service ``api`` under ``session`` or ``api_key``, ``watcher`` from service
        ``triggers`` under ``job`` (a poll) or ``session``, ``api_key`` or ``run`` (a sample
        fetch, OpenAgenticFramework#612), ``oauth`` (the token refresh) from service ``api`` under
        ``job``, ``chat_delivery`` (M13's chat delivery) from service ``api`` under the ``run``
        that owns the pending action. A route kind in ``NO_REDIRECT_ROUTE_KINDS`` is sent once
        and follows no redirect: a 3xx answers ``egress.unreachable``. Allowlist entries apply
        for the request's route kind and the credential's tenant (R30), so an ``oauth`` refresh
        is admitted to a private endpoint by that tenant's ``oauth`` entry or a ``tenants: all``
        one."""
        ...

    @operation(
        callers=frozenset({"orchestrator"}),
        kinds=frozenset({"run"}),
        mutating=True,
        errors=(
            "box.start_failed",
            "box.image_not_allowed",
            "box.limit_above_maximum",
            "box.stale_fencing",
            "box.injection_refused_remote",
            "box.package_unavailable",
            # M3's injection refusals, answered unchanged for a connection ``injected`` names,
            # before anything exists (oaf-runner#54).
            "vault.not_injectable",
            "vault.not_bound_to_run",
            "vault.no_injection_on_remote_runner",
        ),
        max_body_bytes=START_BOX_MAX_BODY_BYTES,
        # ``BoxSpec.run_token`` is the run credential's value, which the box is given (P2-G4):
        # without the flag the adapter would send the runner a mask. The flag also means the call
        # is never deduplicated (the request is never stored, and it holds the token), so a retry
        # is answered by M10's own rule for a second spec at one generation, not by the adapter.
        returns_secret=True,
    )
    async def start_box(self, request: BoxSpec) -> Box:
        """As ``Boxes.start_box``: the per-run network and routes, the broker token issued and
        bound, then the box. Called by M9's worker with the claim's run credential."""
        ...

    @operation(
        callers=frozenset({"orchestrator"}),
        kinds=frozenset({"run"}),
        mutating=True,
        errors=("box.not_found",),
        max_body_bytes=DEFAULT_MAX_BODY_BYTES,
        returns_secret=False,
        # Idempotent by effect (a stopped box stops again as a no-op), so the runner keeps no
        # idempotency tables for it.
        deduplicated=False,
    )
    async def stop_box(self, request: StopBoxRequest) -> BoxStopped:
        """As ``Boxes.stop_box``: drain, destroy, revoke the broker token; idempotent. Called by M9
        with the claim's run credential **before** M9 revokes it."""
        ...

    @operation(
        callers=frozenset({"orchestrator"}),
        kinds=frozenset({"run"}),
        mutating=True,
        errors=("box.not_found", "box.stale_fencing", "box.snapshot_failed"),
        max_body_bytes=DEFAULT_MAX_BODY_BYTES,
        returns_secret=False,
        # Not deduplicated (oaf-kernel#175): the runner keeps no idempotency tables, and a repeated
        # call only stores a second snapshot of the same box. M9 records the file id of the answer
        # it got; any other is a file of the run and expires with it.
        deduplicated=False,
    )
    async def snapshot_workspace(self, request: SnapshotWorkspaceRequest) -> WorkspaceSnapshot:
        """As ``Boxes.snapshot_workspace``: the workspace saved to M18 as a file of the run. Called
        by M9's worker with the claim's run credential, before ``stop_box``, to pause a long-lived
        run."""
        ...

    @operation(
        callers=frozenset({"orchestrator"}),
        kinds=frozenset({"run"}),
        mutating=True,
        errors=("box.not_found", "box.stale_fencing"),
        max_body_bytes=DEFAULT_MAX_BODY_BYTES,
        returns_secret=False,
        # Not deduplicated (oaf-runner#94): a repeat changes nothing by its own rule (the larger
        # of two counts for one input), so the runner keeps no idempotency tables for it.
        deduplicated=False,
    )
    async def begin_input(self, request: BeginInputRequest) -> InputBegun:
        """As ``Boxes.begin_input``: the broker applies M9's count for the input by the reopen
        rule. Called by M9 with the claim's run credential, before it answers the box's append
        that started the input. A box cannot call it: the internal listener is not routed to a
        box, and the caller must be service ``orchestrator``."""
        ...

    @operation(
        callers=frozenset({"api"}),  # M05's OAuth callback in oaf-api, and no other service
        kinds=None,  # no credential at all (ruling R28; ADR 0020 point 4)
        # Never deduplicated anyway (returns_secret); a code is single use at the provider, so a
        # repeat is refused there, not here.
        mutating=False,
        errors=(EGRESS_UNREACHABLE,),
        max_body_bytes=OAUTH_EXCHANGE_MAX_BODY_BYTES,
        # The request carries the code and perhaps the client secret, the answer the tokens: sent
        # unmasked, never logged.
        returns_secret=True,
    )
    async def oauth_exchange(self, request: OAuthExchangeRequest) -> OutboundResponse:
        """``proxy_fetch`` mode ``oauth_exchange`` as its own operation (ruling R28; M10 section 2
        *mode*; oaf-kernel#185). Service ``api`` only, with **no credential**: a call forwarding
        one is refused by the adapter before the handler runs. Audited with ``flow_id`` before
        anything is sent; an audit that cannot be written sends nothing. One POST to
        ``token_url``, with the address check on the resolved address under route kind ``oauth``
        and **only ``tenants: all`` allowlist entries** (the mode has no tenant, minor m-F). **No
        redirect**: a 3xx answers ``egress.unreachable``, its ``Location`` neither followed nor
        returned. Every refusal and failure is that one code, with no details."""
        ...


# ---------------------------------------------------------------- health (section 2, *Health*)


class RunnerProblem(BaseModel):
    """One thing the runner check found missing: a code and its plain message.

    Worker ruling (oaf-kernel#82; the contract gives the fields and the per-code text): ``message``
    is the catalogue text of ``code`` (``runner.problem.<code>``) in ``en`` or ``es`` and nothing
    else, so a backend cannot put free text (a socket path, an address, an error dump) on the setup
    screen. Build one with ``RunnerProblem.of(code, language)``.
    """

    model_config = _MODEL

    code: RunnerProblemCode
    message: str

    @model_validator(mode="after")
    def _catalogue_text(self) -> "RunnerProblem":
        key = runner_problem_key(self.code)
        if self.message not in (load_messages("en")[key], load_messages("es")[key]):
            raise ValueError("the message is not the catalogue text of the code")
        return self

    @classmethod
    def of(cls, code: RunnerProblemCode, language: str = "en") -> "RunnerProblem":
        """The problem ``code`` with its message in ``language`` (``en`` or ``es``)."""
        return cls(code=code, message=load_messages(language)[runner_problem_key(code)])


class RunnerCheck(BaseModel):
    """The runner check's answer: ``ok`` is true exactly when ``problems`` is empty."""

    model_config = _MODEL

    ok: bool = Field(strict=True)
    problems: list[RunnerProblem]

    @model_validator(mode="after")
    def _ok_iff_no_problems(self) -> "RunnerCheck":
        if self.ok == bool(self.problems):
            raise ValueError("ok is true exactly when there are no problems")
        return self

    @classmethod
    def of(cls, problems: list[RunnerProblem]) -> "RunnerCheck":
        return cls(ok=not problems, problems=problems)


_COUNT = Field(ge=0, strict=True)


class RunnerCapacity(BaseModel):
    """Platform health: counts only, no tenant data (section 2, *Health (no tenant)*)."""

    model_config = _MODEL

    boxes_running: int = _COUNT
    capacity: int = _COUNT  # the measured bound (P2-G16)
    failing_boxes: int = _COUNT
    installation_wide_egress_entries: int = _COUNT  # R30


#: An image digest as the engine names it: the registry's manifest digest or the local image id.
IMAGE_DIGEST_PATTERN = r"^sha256:[0-9a-f]{64}$"
#: The most image digests one ``running_images`` call may ask about. A release pins about a dozen.
MAX_IMAGE_QUERIES = 64

_ImageDigest = Annotated[str, Field(pattern=IMAGE_DIGEST_PATTERN)]


class RunningImagesQuery(BaseModel):
    """The image digests to look for on the host: the box and engine images the release pins."""

    model_config = _MODEL

    images: list[_ImageDigest] = Field(default_factory=list, max_length=MAX_IMAGE_QUERIES)


class RunningService(BaseModel):
    """One running container of the runner's own compose project: its service name and every
    digest its image is known by (repository digests and the image id). Nothing else about the
    container is carried. A service scaled to several containers has one entry per container.
    ``digests`` is empty when the engine names its image by no digest: the container is still
    listed, so the list is never silently incomplete, and a caller must not read it as a match."""

    model_config = _MODEL

    service: str = Field(pattern=r"^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,62}$")
    digests: list[_ImageDigest] = Field(max_length=MAX_IMAGE_QUERIES)


class HostImage(BaseModel):
    """Whether an asked digest names an image the host holds."""

    model_config = _MODEL

    digest: _ImageDigest
    present: bool = Field(strict=True)


class RunningImages(BaseModel):
    """What runs and what is on the host, by digest (platform health, versions)."""

    model_config = _MODEL

    services: list[RunningService]
    images: list[HostImage] = Field(max_length=MAX_IMAGE_QUERIES)


class RunnerHealth(Protocol):
    """No tenant: no operation takes a context or returns tenant data."""

    async def runner_check(self) -> RunnerCheck:
        """Start a test box and report that isolation works, or exactly what is missing (first-run
        step 6). Kinds: none. Callers: oaf-api (M17)."""
        ...

    async def capacity(self) -> RunnerCapacity:
        """Boxes running, capacity and failing boxes, and the number of installation-wide egress
        allowlist entries (R30), as counts with no tenant data (platform health).
        Kinds: none. Callers: oaf-api (M13)."""
        ...

    async def running_images(self, query: RunningImagesQuery) -> RunningImages:
        """For each running container of the runner's own compose project, its service name and
        the digests of its image, and for each digest in ``query`` whether the host holds that
        image (platform health, versions). The project is read from the runner's own container,
        never from a name pattern. Kinds: none. Callers: oaf-api (M13)."""
        ...


# ---------------------------------------------------------------- the backend (section 2)


class NetworkHandle(BaseModel):
    model_config = _MODEL

    network_id: str


class BackendBox(BaseModel):
    """A box as the backend holds it; ``ref`` is the backend's own object reference."""

    model_config = _MODEL

    ref: str
    run_id: str
    fencing: int = Field(ge=1, strict=True)
    address: str | None


_LIMIT_FIELDS = ("cpu", "memory_mb", "disk_mb", "run_time_s")


class ResolvedBoxSpec(BoxSpec):
    """``BoxSpec`` with ``limits`` clamped to the installation maximum: what a backend is given.

    Worker ruling (oaf-kernel#82; the contract says "``BoxSpec`` with ``limits`` clamped to the
    installation maximum" without a field list): the spec carries the ``maximum`` it was clamped
    to, and refuses any limit above it, so a backend can rely on the bound without knowing the
    installation's settings. ``resolve`` is the clamp.
    """

    maximum: Limits

    # A field validator, not a model one: a model validator's error carries the whole input as
    # ``input`` in ``errors()`` and ``json()`` (``hide_input_in_errors`` hides it only in the text),
    # and the whole input holds ``run_token``. This one's input is the maximum alone.
    @field_validator("maximum")
    @classmethod
    def _within_maximum(cls, maximum: Limits, info: ValidationInfo) -> Limits:
        limits = info.data.get("limits")  # absent when the limits were refused already
        if limits is not None:
            for name in _LIMIT_FIELDS:
                if getattr(limits, name) > getattr(maximum, name):
                    raise ValueError(f"limits.{name} is above the installation maximum")
            # S10-3: a workspace is bounded by the maximum's, and a maximum that names none
            # admits none, so an installation that never set one cannot be given an unbounded /w.
            if limits.workspace_mb is not None and (
                maximum.workspace_mb is None or limits.workspace_mb > maximum.workspace_mb
            ):
                raise ValueError("limits.workspace_mb is above the installation maximum")
        return maximum

    @classmethod
    def resolve(cls, spec: BoxSpec, maximum: Limits) -> "ResolvedBoxSpec":
        """``spec`` with each limit lowered to ``maximum`` where it is above it. A workspace is
        lowered to the maximum's; with no maximum workspace the spec's is refused at validation
        rather than kept unbounded (S10-3)."""
        values: dict[str, Any] = {
            n: min(getattr(spec.limits, n), getattr(maximum, n)) for n in _LIMIT_FIELDS
        }
        if spec.limits.workspace_mb is not None:
            values["workspace_mb"] = (
                spec.limits.workspace_mb
                if maximum.workspace_mb is None
                else min(spec.limits.workspace_mb, maximum.workspace_mb)
            )
        clamped = Limits.model_validate(values)
        fields = {name: getattr(spec, name) for name in BoxSpec.model_fields}
        return cls.model_validate({**fields, "limits": clamped, "maximum": maximum})


class RunnerBackend(Protocol):
    """Internal to M10; one suite for every backend (Docker, the fake, later remote and
    Kubernetes)."""

    async def create_network(self, run_id: str) -> NetworkHandle:
        """Per-run network with no host address."""
        ...

    async def create_box(self, spec: ResolvedBoxSpec, network: NetworkHandle) -> BackendBox:
        """Start the container(s)."""
        ...

    async def destroy_box(self, box: BackendBox) -> None:
        """Destroy the container(s) and the network; idempotent."""
        ...

    async def list_boxes(self) -> list[BackendBox]:
        """Every box the backend holds, for the sweeper."""
        ...

    async def probe_isolation(self, box: BackendBox) -> list[RunnerProblem]:
        """Isolation checks from inside a box."""
        ...
