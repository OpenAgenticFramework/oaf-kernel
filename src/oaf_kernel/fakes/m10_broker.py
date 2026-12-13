# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""``FakeBroker``: M10's credential broker in memory (contract section 3 *The broker*, section 6).

No socket and no network: a route's upstream is a callable the test supplies, so the fake can
record what reaches it. ``handle`` takes one box request and answers it the way section 3 says the
broker does:

1. **Refusals, in the section 3 order, each before the body is read or any upstream is called:**
   token (401 ``broker.token_invalid``: missing, forged, unbound or revoked) -> run ended (401
   ``broker.run_ended``) -> source (403 ``broker.source_mismatch``) -> request form (403
   ``broker.request_form_refused``: CONNECT, absolute-form, anything outside ``/c/``, ``..`` and
   percent-encoded traversal, oversize headers, a broker token in the query string) -> destination
   binding (403
   ``broker.destination_not_bound``) -> path and method (403 ``broker.path_refused``) -> the
   upstream address (403 ``broker.upstream_refused``: section 2 *The address check*). Each answer
   carries its section 5 status and ``oaf-broker:`` message in the kernel error shape.
2. **Stripping:** every incoming credential header (``Authorization``, ``x-api-key``,
   ``Proxy-Authorization``, ``Cookie``), the broker token wherever it appears in a header, the
   route's own injection header and every ``OAF-*`` header (section 3: platform-only headers and the
   untrusted ``oaf-`` labels never reach an upstream) are removed case-insensitively, duplicates
   included. Injection then sets the route's header once: it replaces, never appends.
3. **The response:** a redirect is returned and never followed; response headers pass the section 3
   allowlist only; the exact injected secret (and the broker token) is redacted from every header
   value and from the body the box gets back.

**A system box's free routes** (amended 2026-11-20, OpenAgenticFramework#379, ruling P4S-41):
``open_run(credential_free_hosts=...)`` binds ``free.<host>`` for each host of a ``kind="system"``
box's ``BoxSpec.credential_free_hosts``. Those routes need no route-table entry: the upstream is
``https://<host>``, and its answers are scripted per absolute URL with ``script_upstream(url,
ScriptedUpstream(status, headers, body or body_size, delay_s))``; ``resolve(host, *addresses)`` is
what each host resolves to for the address check (an unresolved host is refused). On those routes
alone the broker applies section 3 *A system box's free routes*: ``GET`` only
(``broker.path_refused``); a body over ``free_route_max_bytes`` (a larger declared
``content-length`` first, then the bytes) is ``broker.response_too_large``; the hops' ``delay_s``
summed past ``free_route_timeout_s`` is ``broker.upstream_timeout``; and it follows up to
``free_route_max_redirects`` redirects (``301``, ``302``, ``303``, ``307``, ``308``), each
``Location`` checked with ``free_route_redirect_target`` and the address check before it is
contacted, otherwise ``broker.redirect_refused``. The three caps are constructor arguments that
default to the contract's (25 MiB, 30 s, 5 redirects), so a test need not send 25 MiB or wait 30 s;
the delay is counted, never slept. Every hop contacted is in ``free_route_hops`` (its URL and the
headers sent); a refused hop never is. A refusal's record (``calls``) keeps the code and ``hops``,
never an upstream URL. An unscripted URL is ``broker.upstream_unreachable``. A host not in the list
is not bound: ``broker.destination_not_bound``.

``relay`` is the broker container's **API relay** on ``:8081`` (section 3, Phase 2 amendment 1): it
forwards only ``/v1/…`` to the configured ``gateway`` and adds no credential. It refuses, 403
``broker.request_form_refused`` and before the body is read or the gateway called, the request-form
cases ``/c/`` refuses and a request carrying a broker token in any header, its path or its query,
in any case. It strips ``OAF-On-Behalf-Of``, ``OAF-Service-Token``, the C50 runner-id header and
every other ``OAF-*`` header, duplicates included, and sets ``Host`` to the configured gateway's,
dropping the box's ``Host`` and forwarding headers. So the gateway sees an ordinary public client
with the box's own run token.

**The 401 rule on a connection route** (amended 2026-11-20, oaf-runner#5). Every connection route
carries ``auth`` (``BrokerRoute`` refuses one without it). ``script_upstream_status(route, status,
times)`` makes the route's next ``times`` upstream calls answer ``status``. A 401 on an ``api_key``
route is an ordinary answer. On an ``oauth`` route the broker asks the configured M05
(``connections``: ``request_token_refresh`` and ``report_connection_needs_attention``, the
internal forms, called under the run's own credential) **once per connection per run**, the budget
spent whatever the answer: ``refreshed`` re-reads the credential (the fake keeps no cache) and
retries the one request once, unless its body is over ``OAUTH_RETRY_BODY_MAX_BYTES``, whose 401
is then the answer and marks nothing; ``failed`` answers 409 ``broker.connection_needs_attention``
and reports nothing (M05 marked ``refresh_failed``); ``already_asked``, a second 401 on the retry,
or any 401 once the budget is spent reports ``revoked`` once and answers 409. Both 409 paths record
the connection as marked for the run, and every later request on any of its routes answers 409
right after the path and method check, before anything is forwarded. The 409 carries no upstream
body or header. Worker ruling (oaf-kernel#246): an M05 call that raises, or no ``connections``
configured, is handled as a ``failed`` refresh (409, the connection marked for the run) and a
report that raises still marks it, so a broker that cannot reach M05 fails closed and asks no more.

``broker.upstream_unreachable`` and ``broker.rate_limited`` are reachable only through
``fail_next`` (ruled 2026-11-03 (run-ahead), oaf-kernel#21 and review round 1);
``broker.connection_needs_attention`` is reachable through the 401 rule from phase 3 and still
through ``fail_next``. ``broker.max_spend_reached`` is too, and from phase 3 also by a request: the
broker keeps a per-run running cost and refuses the run's next provider call once it reaches the
run's ``max_spend`` (``open_run``; section 3 *Usage of record*, ADR 0001 rule 7), after the address
check and before ``fail_next``, the secret, the body and the upstream. What an answered call costs
is M04's prices times the answer's tokens; the fake has neither, so ``set_call_cost`` says it per
run.
A connection or ``credential_free`` call costs nothing and is never refused for spend.

``broker.max_steps_reached`` (amended 2026-11-18, oaf-kernel#179) is reachable by a request too:
``open_run`` takes the run's step limit (``max_steps``, which M10 reads from
``BoxSpec.engine_spec``) and ``model_calls_used`` (``BoxSpec.model_calls_used``, M9's count of the
run's ``run.llm_call.started`` events). The run's step count **starts** at ``model_calls_used``, so
a box of a run that already used every step gets no provider call. Each provider call takes one step
at the check, with no await between the check and the count, and a step is not given back if the
call later fails. The check sits beside the spend check: after the address check and before
``fail_next``, the secret, the body and the upstream. Worker rulings: the fake reads no body, so
every call on a provider route is a step (a real broker counts generating calls only, M10 section
3), which is stricter, never looser; ``open_run`` for a run already open (a new box in the same
broker) keeps the run's running cost and the larger of the count it holds and ``model_calls_used``,
because calls a box made without reporting them are in the broker's count and not in M9's.
``broker.model_not_pinned`` needs the model the request names, which the fake does not read, so it
is reachable only through ``fail_next``.

What it records (``calls``) never holds a token or a secret: the injected value is a ``SecretStr``,
a target keeps its path (any token redacted) and only its query's parameter names, never a query
value or a fragment, and header values are not kept at all. So a caller can assert what the broker
would inject while ``repr`` and ``model_dump_json`` of every record stay clean.

Worker rulings (oaf-kernel#84; the contract is silent on each, none is a security property):

- **Broker tokens.** ``FakeIdentity``'s ``issue_broker_token``, ``bind_broker_token``,
  ``resolve_broker_token`` and ``revoke_broker_tokens`` are still phase 2 stubs (oaf-kernel#24), so
  this fake keeps the ``oaf.broker_tokens`` rows itself, by hash, with the same rules: issued only
  for the presenting run credential's own run (``auth.forbidden``), unusable until bound, bound once
  (``auth.broker_token_already_bound``), revoked at run end. ``FakeIdentity`` supplies the rest:
  whether the run credential is live (``is_credential_live``) and the tenant's state.
- **Where the token is read.** From ``Authorization`` (``Bearer <token>`` or the bare value) and
  ``x-api-key``, the headers an SDK's key setting fills (ADR 0019 rule 2); ``token_headers`` widens
  that. Two different values across them answer ``broker.token_invalid``.
- **A suspended or deleted tenant's token** answers ``broker.token_invalid``: M01's lookup refuses
  it, and the broker answers a refused lookup as a refused token (fail closed).
- **Header size** is the sum of names and values, capped at ``max_header_bytes`` (default
  ``MAX_HEADER_BYTES``, 16,384, the ``proxy_fetch`` cap); section 3 caps it without a number.
- **Traversal** is a ``..`` segment of the path after percent-decoding up to three times, with ``/``
  and ``\\`` both treated as separators; a literal ``\\``, ``#``, whitespace or control character in
  the target is refused too. An encoded ``/`` that does not form a ``..`` segment passes.
- **Destination binding.** A route is bound when the run's ``open_run`` named it with the same
  provider or connection id the route table holds (a ``credential_free`` route by name). A vault
  refusal of the route's secret (``vault.not_bound_to_run``, ``vault.provider_not_bound_to_run``)
  answers ``broker.destination_not_bound`` too, still before the body or the upstream.
- **Paths and methods.** A route limits methods (``methods``) and path prefixes under
  ``/c/<route>`` (``paths``) where it defines them; ``None`` means no limit.
- **Redaction** replaces each occurrence with the kernel's ``[secret]`` and recomputes
  ``content-length`` when the body changed. On a provider route only the exact value is scanned
  (section 3). On a connection route (S10-3) every form is: the raw secret, its
  ``x-access-token`` base64, ``Basic`` and ``Bearer`` forms, across chunk boundaries
  (``UpstreamResponse.chunks``; ``redact_stream``).

Slice 2 connection routes (S10-3, oaf-kernel#124): a route with ``allowed`` admits only those exact
``(method, path, query)`` entries (``broker.path_refused`` otherwise), and a connection route with
no ``allowed`` admits nothing (fail closed); ``inject_encoding``
``basic_x_access_token`` injects ``Basic base64("x-access-token:<secret>")``; a ``POST`` to
``…/git-receive-pack`` with any ``Content-Encoding`` is ``broker.request_form_refused`` before the
body is read, and otherwise its pkt-line commands must update only ``refs/heads/`` +
``run_branch(grant.run_id)`` and delete nothing (``broker.git_ref_refused``, after the address
check and before the secret is fetched or anything forwarded; the one refusal that reads a body).

Worker rulings (oaf-kernel#102; the contract is silent on each, none weakens a refusal):

- **The resolved address.** A callable upstream has no address, so ``BrokerRoute.addresses`` holds
  what the route's host resolved to (section 2, step 1: resolved once, refused if **any** address is
  refused). It defaults to empty, and an empty or unparseable address list is refused: an unknown
  address is never treated as allowed.
- **What is refused.** Every address that is not globally routable (``ipaddress``'s ``is_global``,
  which covers RFC 1918, RFC 4193, loopback, link-local, unspecified, carrier-grade NAT and the
  reserved and documentation ranges), multicast, site-local ``fec0::/10`` and ``platform_networks``
  (the installation's own networks, a constructor argument). The three cloud-metadata addresses
  (``169.254.169.254``, ``100.100.100.200``, ``fd00:ec2::254``) are link-local, carrier-grade NAT
  and unique-local, so they need no list of their own; a test pins each. An IPv6 address that
  embeds IPv4 (mapped, compatible ``::/96``, translated ``::ffff:0:0:0/96``, NAT64, 6to4, both
  Teredo addresses) is refused when the embedded one is. On Python 3.12 ``is_global`` already
  refuses the whole of ``::ffff:0:0/96``, ``2002::/16`` and ``2001::/32`` (the tests say so); the
  extraction keeps the rule where a Python version reads those ranges through to the IPv4 address.
- **No allowlist.** This fake models no ``egress_allowlist``, so it never admits a private address:
  it is stricter than the real broker, never looser.
- **Where it sits.** The address check runs after path and method and before ``fail_next`` and the
  vault fetch, so no key is fetched for a refused upstream.
- **The relay's path** is ``/v1/`` and below, case-sensitive: ``/v1``, ``/V1/`` and ``/v10/`` are
  refused like anything outside ``/c/`` on the broker listener, and so is a ``..;…`` segment, which
  some servers resolve as ``..`` once they drop its path parameters. A broker token in the relay's
  path or query string is refused as in ``/c/``'s query. A header carries a broker token when,
  after up to three rounds of percent-decoding, it holds any token this broker issued (any run,
  revoked or not) in any letter case; its name is scanned with its value.
- **The relay's strip** compares a header name trimmed, lower-cased and with ``_`` read as ``-``, so
  ``OAF_On_Behalf_Of`` is stripped too: a server that folds the two would otherwise read it as the
  platform header. The C50 header is named in no contract yet; the ``OAF-*`` rule covers it.
- **The relay's upstream is never derived from the request** (section 3): it sends ``Host`` set to
  the configured ``gateway_host``, drops every ``Host`` the box sent, and drops ``Forwarded``,
  every ``X-Forwarded-*``, ``X-Real-IP``, ``X-Client-IP``, ``True-Client-IP``, ``X-Host``,
  ``X-Original-Host``, ``X-Original-URL`` and ``X-Rewrite-URL``, read as the strip reads names.
- **CR or LF** in any header name or value is refused 403 ``broker.request_form_refused`` on both
  listeners: a header that would split into two never reaches an upstream.
- **The relay's response** comes back as the gateway sent it: the relay adds no secret, so there is
  nothing to redact, and the gateway is the public API a public client sees directly. A redirect is
  returned, never followed. ``relay_calls`` records it as ``calls`` does, with ``route`` ``None``.
"""

import base64
import ipaddress
import json
import re
import secrets
from collections.abc import Awaitable, Callable, Iterable, Sequence
from dataclasses import dataclass, field
from decimal import Decimal
from typing import Literal, Protocol
from urllib.parse import parse_qsl, unquote, urlsplit

from pydantic import BaseModel, ConfigDict, SecretStr

from oaf_kernel.context import TenantContext
from oaf_kernel.contracts.m01_identity import BrokerBinding
from oaf_kernel.contracts.m05_tools import (
    NeedsAttentionReported,
    ReportNeedsAttention,
    RequestTokenRefresh,
    TokenRefreshOutcome,
)
from oaf_kernel.contracts.m10_runner import (
    ERROR_CODES,
    FREE_ROUTE_MAX_REDIRECTS,
    FREE_ROUTE_MAX_RESPONSE_BYTES,
    FREE_ROUTE_PREFIX,
    FREE_ROUTE_REDIRECT_STATUSES,
    FREE_ROUTE_TIMEOUT_S,
    MAX_HEADER_BYTES,
    OAUTH_RETRY_BODY_MAX_BYTES,
    AllowedRequest,
    InjectEncoding,
    RouteBinding,
    check_query_injection,
    free_route_host,
    free_route_redirect_target,
    injected_secret_forms,
    query_with_secret,
    receive_pack_commands_allowed,
    redact_stream,
)
from oaf_kernel.db import bind_credential
from oaf_kernel.errors import ApiError, error_body, preferred_language
from oaf_kernel.fakes.m01_identity import FakeIdentity, hash_token
from oaf_kernel.fakes.m03_vault import FakeVault
from oaf_kernel.ids import new_id
from oaf_kernel.redaction import REDACTED

__all__ = [
    "CREDENTIAL_HEADERS",
    "OPERATIONS",
    "RESPONSE_HEADER_ALLOWLIST",
    "RESPONSE_HEADER_PREFIXES",
    "BrokerCall",
    "BrokerRequest",
    "BrokerResponse",
    "BrokerRoute",
    "ConnectionAttention",
    "FakeBroker",
    "FreeRouteHop",
    "ScriptedUpstream",
    "Upstream",
    "UpstreamRequest",
    "UpstreamResponse",
]

# Section 3 *Stripping*: the incoming credential headers, besides the broker token and the route's
# own injection header. Lower case; every comparison is case-insensitive.
CREDENTIAL_HEADERS = frozenset({"authorization", "x-api-key", "proxy-authorization", "cookie"})
# Section 3: platform-only headers (``OAF-On-Behalf-Of``, ``OAF-Service-Token``, the C50 runner-id
# header, any other ``OAF-*``) and the untrusted ``oaf-`` labels never reach an upstream.
_PLATFORM_PREFIX = "oaf-"

# Section 3 *Stripping*: the response-header allowlist (ruled 2026-11-03, oaf-kernel#21).
RESPONSE_HEADER_ALLOWLIST = frozenset(
    {
        "content-type",
        "content-length",
        "content-encoding",
        "cache-control",
        "etag",
        "last-modified",
        "location",
        "retry-after",
        "x-request-id",
    }
)
RESPONSE_HEADER_PREFIXES = ("x-ratelimit-", "anthropic-ratelimit-")

# The one operation ``fail_next`` can fail.
OPERATIONS = frozenset({"handle"})

_TOKEN_HEADERS = ("authorization", "x-api-key")
# A route name, or a connection route's ``<connection_id>.<template>`` (S10-3): one dot at most, so
# no name is ``.`` or ``..``.
# A system box's free route (OpenAgenticFramework#379) is ``free.<host>`` with a whole DNS name,
# so it may hold more dots; every label is non-empty, so it holds no ``..`` either.
_ROUTE_NAME = r"(?:free\.[a-z0-9-]+(?:\.[a-z0-9-]+)*|[A-Za-z0-9_-]+(?:\.[A-Za-z0-9_-]+)?)"
_ROUTE = re.compile(rf"/c/({_ROUTE_NAME})(/[^?]*)?")
_RECEIVE_PACK = "/git-receive-pack"
_BAD_TARGET_CHARS = re.compile(r"[\x00-\x20\x7f\\#]")
_BEARER = re.compile(r"bearer\s+", re.IGNORECASE)
_CRLF = re.compile(r"[\r\n]")
_DECODE_ROUNDS = 3
# ``secrets.token_urlsafe(32)`` is 43 urlsafe characters: any run this long is treated as a token.
_TOKEN_RUN = 43
_URLSAFE_RUN = re.compile(rf"[A-Za-z0-9_-]{{{_TOKEN_RUN},}}")
# The relay forwards ``/v1/…`` only (section 3 *The API relay*), and its upstream is never derived
# from the request: the box's ``Host`` and every forwarding header are dropped.
_RELAY_PREFIX = "/v1/"
_FORWARDING_PREFIX = "x-forwarded-"
_FORWARDING_HEADERS = frozenset(
    {
        "host",
        "forwarded",
        "x-real-ip",
        "x-client-ip",
        "x-host",
        "x-original-host",
        "x-original-url",
        "x-rewrite-url",
        "true-client-ip",
    }
)

# Section 2 *The address check*: the IPv6 ranges that embed an IPv4 address in their low 32 bits.
_NAT64 = (ipaddress.ip_network("64:ff9b::/96"), ipaddress.ip_network("64:ff9b:1::/48"))
# IPv4-compatible (``::a.b.c.d``, deprecated) and IPv4-translated (``::ffff:0:a.b.c.d``, SIIT).
_LOW32_EMBEDDING = (ipaddress.ip_network("::/96"), ipaddress.ip_network("::ffff:0:0:0/96"))

Header = tuple[str, str]


@dataclass(eq=False)
class BrokerRequest:
    """One request from a box: the method and request-target exactly as on the wire, the headers in
    order with duplicates kept, and the body. ``source`` is where the connection came from (the
    box's address on its per-run network). ``body_reads`` counts reads, so a test can tell that a
    refusal never read the body."""

    method: str
    target: str = field(repr=False)
    source: BrokerBinding
    headers: Sequence[Header] = field(default=(), repr=False)
    body: bytes = field(default=b"", repr=False)
    body_reads: int = field(default=0, init=False)

    def read_body(self) -> bytes:
        self.body_reads += 1
        return self.body


@dataclass(frozen=True, eq=False)
class UpstreamRequest:
    """What the broker sends to a route's upstream: the path under the route (with its query),
    the stripped headers with the injected one, and the body. From the relay, the gateway gets the
    box's whole target and its headers less every ``OAF-*`` one and every forwarding header, with
    ``Host`` set to the configured gateway host."""

    method: str
    path: str
    headers: tuple[Header, ...] = field(repr=False)
    body: bytes = field(repr=False)

    def header_values(self, name: str) -> list[str]:
        return [v for n, v in self.headers if n.lower() == name.lower()]


@dataclass(frozen=True, eq=False)
class UpstreamResponse:
    """An upstream's answer. ``chunks``, when given, is the body as it arrived in pieces, which is
    how a test puts a secret across a chunk boundary; otherwise ``body`` is one piece."""

    status: int
    headers: tuple[Header, ...] = ()
    body: bytes = b""
    chunks: tuple[bytes, ...] = ()

    def pieces(self) -> tuple[bytes, ...]:
        return self.chunks or (self.body,)


@dataclass(frozen=True, eq=False)
class BrokerResponse:
    """What the box gets back: a refusal (``code`` set) or the upstream's answer, filtered and
    redacted."""

    status: int
    headers: tuple[Header, ...] = field(repr=False)
    body: bytes = field(repr=False)
    code: str | None = None

    def header_values(self, name: str) -> list[str]:
        return [v for n, v in self.headers if n.lower() == name.lower()]


@dataclass(frozen=True, eq=False)
class ScriptedUpstream:
    """One scripted answer of a system box's free route, for one absolute URL (section 6).
    ``body_size`` stands for a body of that many bytes when ``body`` is empty; ``delay_s`` is the
    time the hop takes, counted against the time cap and never slept."""

    status: int = 200
    headers: tuple[Header, ...] = ()
    body: bytes = field(default=b"", repr=False)
    body_size: int | None = None
    delay_s: float = 0.0

    def payload(self) -> bytes:
        if self.body or self.body_size is None:
            return self.body
        return b"x" * self.body_size


@dataclass(frozen=True, eq=False)
class FreeRouteHop:
    """One hop a system box's free route contacted: the URL and the headers sent with it."""

    url: str
    method: str
    headers: tuple[Header, ...] = field(repr=False)


async def _no_upstream(request: UpstreamRequest) -> UpstreamResponse:
    raise AssertionError("a system box's free route is answered from its scripted URLs")


Upstream = Callable[[UpstreamRequest], Awaitable[UpstreamResponse]]
RouteKind = Literal["provider", "connection", "credential_free"]


class ConnectionAttention(Protocol):
    """The two M05 operations the 401 rule calls (``ToolsInternalV1``, amended 2026-11-20,
    oaf-runner#5), as the broker calls them: under the run's own bound credential."""

    async def request_token_refresh(self, request: RequestTokenRefresh) -> TokenRefreshOutcome: ...
    async def report_connection_needs_attention(
        self, request: ReportNeedsAttention
    ) -> NeedsAttentionReported: ...


@dataclass(frozen=True)
class BrokerRoute:
    """One row of the route table: ``/c/<route>/…`` to one upstream and one injection rule.

    A provider route names its ``provider_id`` (M04's ``get_provider_route``), a connection route
    its ``connection_id`` (M05's ``route_specs``); a route with neither is ``credential_free`` and
    injects nothing. The secret is the vault value's ``secret_field``, set as ``inject_header``
    with ``inject_format``. ``addresses`` is what the upstream's host resolved to, once: the address
    check refuses the route if it is empty or if any address in it is refused."""

    route: str
    upstream: Upstream = field(repr=False)
    provider_id: str | None = None
    connection_id: str | None = None
    inject_header: str | None = "authorization"
    inject_format: str = "Bearer {}"
    secret_field: str = "api_key"
    methods: frozenset[str] | None = None
    paths: tuple[str, ...] | None = None
    addresses: tuple[str, ...] = ()  # what the upstream host resolved to; empty is refused
    #: Slice 2 (S10-3): a connection route's exact ``(method, path, query)`` entries, which replace
    #: ``methods`` and ``paths``, and how its secret is written into ``inject_header``.
    allowed: tuple[AllowedRequest, ...] | None = None
    inject_encoding: InjectEncoding = "raw"
    #: What a 401 means on a connection route (amended 2026-11-20, oaf-runner#5): required there,
    #: with no default, and carried by no other route.
    auth: Literal["oauth", "api_key"] | None = None

    def __post_init__(self) -> None:
        if not re.fullmatch(_ROUTE_NAME, self.route):
            raise ValueError(f"{self.route!r} is not a route name")
        if (self.connection_id is not None) != (self.auth is not None):
            raise ValueError("a connection route names its auth, oauth or api_key; no other does")
        if self.allowed is not None and (
            self.connection_id is None or self.methods is not None or self.paths is not None
        ):
            raise ValueError("exact entries are a connection route's, in place of methods/paths")
        if self.inject_encoding != "raw" and self.connection_id is None:
            raise ValueError("an encoded injection is a connection route's")
        if self.inject_encoding == "query":
            check_query_injection(self.inject_header, None, self.allowed or ())
        if self.provider_id is not None and self.connection_id is not None:
            raise ValueError("a route names at most one of provider_id and connection_id")
        if self.kind == "credential_free" and self.inject_header is not None:
            raise ValueError("a credential_free route injects nothing: set inject_header=None")
        if self.kind != "credential_free" and not self.inject_header:
            raise ValueError("a provider or connection route names its injection header")
        if self.inject_format.count("{}") != 1:
            raise ValueError("inject_format holds the secret exactly once, as {}")

    @property
    def kind(self) -> RouteKind:
        if self.provider_id is not None:
            return "provider"
        if self.connection_id is not None:
            return "connection"
        return "credential_free"


class BrokerCall(BaseModel):
    """One request the broker answered, as recorded: never a token or a secret value."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    method: str
    target: str  # the box's path (tokens redacted) and its query's parameter names, no values
    route: str | None
    status: int
    code: str | None
    body_read: bool
    upstream_called: bool
    forwarded_headers: tuple[str, ...]  # lower-case names only, in order
    injected_header: str | None
    injected: SecretStr | None  # what the broker would inject; masked in repr and json
    #: A system box's free route (OpenAgenticFramework#379): the redirects followed before the
    #: answer or the refusal. ``None`` on every other route.
    hops: int | None = None


@dataclass
class _Token:
    hash: str = field(repr=False)
    tenant_id: str
    run_id: str
    ctx: TenantContext = field(repr=False)  # the run credential, for M01 and M03
    binding: BrokerBinding | None = None
    revoked: bool = False


@dataclass
class _Run:
    routes: frozenset[tuple[str, str | None, str | None]]  # (route, provider id, connection id)
    max_spend: Decimal | None = None
    spent: Decimal = Decimal(0)  # the running cost of the run's answered provider calls
    call_cost: Decimal = Decimal(0)  # what one answered provider call costs (``set_call_cost``)
    max_steps: int | None = None  # the run's step limit; None: no step limit at the broker
    steps: int = 0  # the run's model calls: M9's count at box start plus what this broker let out
    #: oaf-runner#94: the long-lived run's current input that ``steps`` counts; 0 for none.
    input_seq: int = 0
    #: A system box's ``BoxSpec.credential_free_hosts`` (OpenAgenticFramework#379).
    system_hosts: tuple[str, ...] = ()
    #: The 401 rule (oaf-runner#5): connections whose one refresh this run has spent, and those
    #: it has marked; every later request on a marked connection's routes answers 409.
    refresh_spent: set[str] = field(default_factory=set)
    marked: set[str] = field(default_factory=set)


class _Refused(Exception):
    def __init__(self, code: str) -> None:
        super().__init__(code)
        self.code = code


def _error(code: str) -> ApiError:
    return ApiError(code, status=ERROR_CODES.get(code, 400))


class FakeBroker:
    """The broker's request path in memory (M10 sections 3 and 6)."""

    def __init__(
        self,
        identity: FakeIdentity,
        vault: FakeVault,
        *,
        routes: Iterable[BrokerRoute] = (),
        token_headers: Iterable[str] = _TOKEN_HEADERS,
        max_header_bytes: int = MAX_HEADER_BYTES,
        platform_networks: Iterable[str] = (),
        gateway: Upstream | None = None,
        gateway_host: str | None = None,
        free_route_max_bytes: int = FREE_ROUTE_MAX_RESPONSE_BYTES,
        free_route_timeout_s: float = FREE_ROUTE_TIMEOUT_S,
        free_route_max_redirects: int = FREE_ROUTE_MAX_REDIRECTS,
        connections: ConnectionAttention | None = None,
    ) -> None:
        self.identity = identity
        self.connections = connections  # M05, for the 401 rule on an ``oauth`` route
        self._status_script: dict[
            str, list[tuple[int, tuple[Header, ...] | None, bytes | None]]
        ] = {}
        #: Each M05 call the 401 rule made: ``("refresh", connection id)`` or
        #: ``("report", connection id)``.
        self.attention_calls: list[tuple[str, str]] = []
        self.vault = vault
        self.token_headers = frozenset(h.lower() for h in token_headers)
        self.max_header_bytes = max_header_bytes
        self.platform_networks = tuple(ipaddress.ip_network(n) for n in platform_networks)
        self.gateway = gateway  # the relay's one upstream: the configured public API address
        self.gateway_host = gateway_host  # the Host the relay sends, never the box's
        self.calls: list[BrokerCall] = []
        self.relay_calls: list[BrokerCall] = []
        self._routes: dict[str, BrokerRoute] = {}
        self._tokens: dict[str, _Token] = {}  # hash -> row; the value is never kept
        self._folded: set[str] = set()  # hashes of the lower-cased values, for the relay's scan
        self._runs: dict[tuple[str, str], _Run] = {}  # (tenant, run id) -> bound routes
        self._fail: dict[str, str] = {}
        # A system box's free routes (OpenAgenticFramework#379). A test may lower a cap so it need
        # not send 25 MiB or wait 30 s; nothing may raise one (review round 1).
        if not (
            0 < free_route_max_bytes <= FREE_ROUTE_MAX_RESPONSE_BYTES
            and 0 < free_route_timeout_s <= FREE_ROUTE_TIMEOUT_S
            and 0 <= free_route_max_redirects <= FREE_ROUTE_MAX_REDIRECTS
        ):
            raise ValueError("a free route's caps may be lowered for a test, never raised")
        self.free_route_max_bytes = free_route_max_bytes
        self.free_route_timeout_s = free_route_timeout_s
        self.free_route_max_redirects = free_route_max_redirects
        self.free_route_hops: list[FreeRouteHop] = []
        self._scripted: dict[str, ScriptedUpstream] = {}
        self._dns: dict[str, tuple[str, ...]] = {}
        for route in routes:
            self.add_route(route)

    def __repr__(self) -> str:
        return (
            f"FakeBroker(routes={len(self._routes)}, tokens={len(self._tokens)}, "
            f"calls={len(self.calls)})"
        )

    # --- set-up: the route table, the run's routes, the broker token -----------------------------

    def add_route(self, route: BrokerRoute) -> None:
        self._routes[route.route] = route

    def script_upstream_status(
        self,
        route: str,
        status: int,
        times: int = 1,
        *,
        headers: Sequence[Header] | None = None,
        body: bytes | None = None,
    ) -> None:
        """The route's next ``times`` upstream calls answer ``status`` (section 6, amended
        2026-11-20, oaf-runner#5), with the upstream's own headers and body unless ``headers`` or
        ``body`` replace them; then the upstream answers as itself again. The upstream is still
        called each time, so what it received is recorded."""
        if times < 1 or not 100 <= status <= 599:
            raise ValueError("a scripted status is an HTTP status, scripted at least once")
        scripted = (status, None if headers is None else tuple(headers), body)
        self._status_script.setdefault(route, []).extend([scripted] * times)

    def marked(self, tenant_id: str, run_id: str) -> frozenset[str]:
        """The connections this run has marked at this broker (the 401 rule)."""
        return frozenset(self._runs[(tenant_id, run_id)].marked)

    def script_upstream(self, url: str, answer: ScriptedUpstream) -> None:
        """What ``url`` answers when a system box's free route contacts it."""
        self._scripted[url] = answer

    def resolve(self, host: str, *addresses: str) -> None:
        """What ``host`` resolves to, for the address check of a system box's free route."""
        self._dns[host.lower()] = tuple(addresses)

    def open_run(
        self,
        ctx: TenantContext,
        routes: Iterable[RouteBinding] = (),
        credential_free: Iterable[str] = (),
        *,
        max_spend: Decimal | None = None,
        max_steps: int | None = None,
        model_calls_used: int = 0,
        credential_free_hosts: Iterable[str] = (),
        input_seq: int | None = None,
    ) -> None:
        """What ``start_box`` gives the broker: the run's bound routes (``BoxSpec.routes``), its
        ``credential_free`` routes, ``BoxSpec.max_spend``, the run's step limit (from
        ``BoxSpec.engine_spec``) and ``BoxSpec.model_calls_used``. ``ctx`` is the run's own
        credential."""
        if max_steps is not None and max_steps < 1:
            raise ValueError("max_steps is at least 1")
        if model_calls_used < 0:
            raise ValueError("model_calls_used is never negative")
        if input_seq is not None and (type(input_seq) is not int or input_seq < 1):
            raise ValueError("input_seq is at least 1")
        run_id = self._own_run(ctx)
        bound = {(r.route, r.provider_id, r.connection_id) for r in routes}
        bound |= {(name, None, None) for name in credential_free}
        # A new box of a run this broker already holds keeps what the run used: its running cost,
        # what a call costs, and its steps (the larger of its own count and M9's). Resetting any of
        # them would give the run a fresh budget in each box.
        held = self._runs.get((ctx.tenant_id, run_id))
        steps, seq = _reopened_count(held, model_calls_used, input_seq or 0)
        self._runs[(ctx.tenant_id, run_id)] = _Run(
            frozenset(bound),
            max_spend=max_spend,
            spent=held.spent if held is not None else Decimal(0),
            call_cost=held.call_cost if held is not None else Decimal(0),
            max_steps=max_steps,
            steps=steps,
            input_seq=seq,
            system_hosts=tuple(credential_free_hosts),
            # The 401 rule's budget and marks are the run's, not the box's (oaf-runner#5).
            refresh_spent=set(held.refresh_spent) if held is not None else set(),
            marked=set(held.marked) if held is not None else set(),
        )

    def begin_input(
        self, tenant_id: str, run_id: str, input_seq: int, model_calls_used: int = 0
    ) -> None:
        """M9 says the long-lived run started input ``input_seq``, which has used
        ``model_calls_used`` calls so far (oaf-runner#94, through ``begin_input``). Applied as a
        reopen: a greater input takes the count, the same input keeps the larger, a smaller one
        changes nothing. So no input gets a second budget, no counted call is discarded and no
        newer input loses its own. A run this broker does not hold is a no-op: its next
        ``open_run`` carries M9's count for the input."""
        if type(input_seq) is not int or input_seq < 1:
            raise ValueError("input_seq is at least 1")
        if type(model_calls_used) is not int or model_calls_used < 0:
            raise ValueError("model_calls_used is never negative")
        run = self._runs.get((tenant_id, run_id))
        if run is not None:
            run.steps, run.input_seq = _reopened_count(run, model_calls_used, input_seq)

    def current_input(self, tenant_id: str, run_id: str) -> int:
        """The input the run's step count is for at this broker (0: none)."""
        return self._runs[(tenant_id, run_id)].input_seq

    def set_call_cost(self, tenant_id: str, run_id: str, cost: Decimal) -> None:
        """Each answered provider call of the run costs ``cost`` from now on (standing for M04's
        prices times the answer's tokens)."""
        self._runs[(tenant_id, run_id)].call_cost = cost

    def running_cost(self, tenant_id: str, run_id: str) -> Decimal:
        return self._runs[(tenant_id, run_id)].spent

    def steps_used(self, tenant_id: str, run_id: str) -> int:
        """The run's step count at this broker: ``model_calls_used`` plus the steps it let out."""
        return self._runs[(tenant_id, run_id)].steps

    async def issue_broker_token(self, ctx: TenantContext, run_id: str) -> SecretStr:
        """M01's ``issue_broker_token``: unusable until bound; ``run_id`` must be ctx's own run."""
        if self._own_run(ctx) != run_id:
            raise ApiError("auth.forbidden", status=403)
        value = secrets.token_urlsafe(32)
        row = _Token(hash_token(value), ctx.tenant_id, run_id, ctx)
        self._tokens[row.hash] = row
        self._folded.add(hash_token(value.lower()))
        return SecretStr(value)

    async def bind_broker_token(
        self, ctx: TenantContext, run_id: str, binding: BrokerBinding
    ) -> None:
        """M01's ``bind_broker_token``: the box's source, recorded once the box exists, set once."""
        if self._own_run(ctx) != run_id:
            raise ApiError("auth.forbidden", status=403)
        rows = [
            row
            for row in self._tokens.values()
            if (row.tenant_id, row.run_id) == (ctx.tenant_id, run_id) and not row.revoked
        ]
        unbound = [row for row in rows if row.binding is None]
        if not unbound:
            if rows:
                raise ApiError("auth.broker_token_already_bound", status=409)
            raise ApiError("auth.forbidden", status=403)
        for row in unbound:
            row.binding = binding

    async def revoke_broker_tokens(self, ctx: TenantContext, run_id: str) -> None:
        """M01's ``revoke_broker_tokens``: every token of the run, at run end or a new claim."""
        if self._own_run(ctx) != run_id:
            raise ApiError("auth.forbidden", status=403)
        for row in self._tokens.values():
            if (row.tenant_id, row.run_id) == (ctx.tenant_id, run_id):
                row.revoked = True

    def fail_next(self, operation: str, code: str) -> None:
        """The next ``handle`` that passes every refusal answers ``code`` (section 5 only), still
        before the body is read or the upstream called."""
        if code not in ERROR_CODES:
            raise ValueError(f"{code!r} is not an M10 section 5 code")
        if operation not in OPERATIONS:
            raise ValueError(f"{operation!r} is not an operation fail_next can fail")
        self._fail[operation] = code

    @staticmethod
    def _own_run(ctx: TenantContext) -> str:
        if ctx.credential != "run" or ctx.actor.kind != "run":
            raise ApiError("auth.credential_kind_not_accepted", status=403)
        return ctx.actor.id

    # --- the request path ------------------------------------------------------------------------

    async def handle(self, request: BrokerRequest) -> BrokerResponse:
        language = preferred_language(_first(request.headers, "accept-language"))
        token_value: str | None = None
        route: BrokerRoute | None = None
        try:
            token_value, row = self._token(request)
            if not await self.identity.is_credential_live(row.ctx):
                raise _Refused("broker.run_ended")
            if request.source != row.binding:
                raise _Refused("broker.source_mismatch")
            route_name, rest, query = self._form(request, token_value)
            held = self._runs.get((row.tenant_id, row.run_id))
            host = None if held is None else free_route_host(route_name, held.system_hosts)
            if host is not None and held is not None:
                return await self._system_free(
                    request, held, host, rest, query, token_value, language
                )
            route = self._destination(row, route_name)
            self._path(route, request.method, rest, query)
            marked = self._runs[(row.tenant_id, row.run_id)].marked
            if route.connection_id is not None and route.connection_id in marked:
                raise _Refused("broker.connection_needs_attention")  # oaf-runner#5
            self._receive_pack_form(route, request, rest)
            self._address(route)
            self._receive_pack_refs(route, request, rest, row.run_id)
            run = self._runs[(row.tenant_id, row.run_id)]
            if (
                route.provider_id is not None
                and run.max_spend is not None
                and run.spent >= run.max_spend
            ):
                raise _Refused("broker.max_spend_reached")
            if route.provider_id is not None and run.max_steps is not None:
                if run.steps >= run.max_steps:
                    raise _Refused("broker.max_steps_reached")
                run.steps += 1  # taken here, before any await: two calls cannot share a step
            failed = self._fail.pop("handle", None)
            if failed is not None:
                raise _Refused(failed)
            secret = await self._secret(row, route)
        except _Refused as refused:
            return self._refuse(request, refused.code, language, token_value, route)

        forwarded, injected = self._inject(request, route, token_value, secret)
        body = request.read_body()
        if route.inject_encoding == "query":
            assert secret is not None and route.inject_header is not None
            query = query_with_secret(query, route.inject_header, secret)
        path = rest + (f"?{query}" if query is not None else "")
        answer = await self._upstream(route, request.method, path, forwarded, body)
        if route.provider_id is not None:
            run.spent += run.call_cost  # the running cost (ADR 0001 rule 7)
        if answer.status == 401 and route.connection_id is not None and route.auth == "oauth":
            # The 401 rule (amended 2026-11-20, oaf-runner#5).
            hidden_first = [injected.get_secret_value() if injected else None, secret]
            if secret is not None:
                hidden_first.extend(injected_secret_forms(secret))  # every form of the old one
            outcome = await self._on_oauth_401(row, run, route.connection_id, len(body))
            if outcome == "refuse":
                return self._refuse(
                    request,
                    "broker.connection_needs_attention",
                    language,
                    token_value,
                    route,
                    upstream=True,
                )
            if outcome == "retry" and route.connection_id in run.marked:
                # Another request of the run marked the connection while this one waited on
                # its refresh: nothing more is forwarded (review round 1).
                return self._refuse(
                    request,
                    "broker.connection_needs_attention",
                    language,
                    token_value,
                    route,
                    upstream=True,
                )
            if outcome == "retry":
                try:
                    secret = await self._secret(row, route)  # no cache to drop: read it again
                except _Refused as refused:
                    return self._refuse(
                        request, refused.code, language, token_value, route, upstream=True
                    )
                forwarded, injected = self._inject(request, route, token_value, secret)
                answer = await self._upstream(route, request.method, path, forwarded, body)
                if answer.status == 401:
                    await self._report_revoked(row, run, route.connection_id)
                    return self._refuse(
                        request,
                        "broker.connection_needs_attention",
                        language,
                        token_value,
                        route,
                        upstream=True,
                    )
            # ``answer``: the retry's, or an oversize body's 401 returned as it came.
            secret_forms = [s for s in hidden_first if s]
        else:
            secret_forms = []
        exposed = [injected.get_secret_value() if injected else None, secret, token_value]
        exposed.extend(secret_forms)
        if secret is not None and route.kind == "connection":
            exposed.extend(injected_secret_forms(secret))  # S10-3: every encoded form
        hidden = sorted({s for s in exposed if s}, key=len, reverse=True)
        response = _filter(answer, hidden)
        self._record(
            request,
            token_value,
            route=route.route,
            status=response.status,
            code=None,
            upstream=True,
            forwarded=tuple(name.lower() for name, _ in forwarded),
            injected_header=route.inject_header if injected is not None else None,
            injected=injected,
        )
        return response

    def _inject(
        self, request: BrokerRequest, route: BrokerRoute, token: str | None, secret: str | None
    ) -> tuple[list[Header], SecretStr | None]:
        forwarded = self._strip(request.headers, route, token)
        injected: SecretStr | None = None
        if route.inject_encoding == "query":
            return forwarded, injected  # no header: the secret goes in the query alone
        if secret is not None and route.inject_header is not None:
            value = (
                f"Basic {base64.b64encode(f'x-access-token:{secret}'.encode()).decode()}"
                if route.inject_encoding == "basic_x_access_token"
                else route.inject_format.format(secret)
            )
            forwarded.append((route.inject_header, value))
            injected = SecretStr(value)
        return forwarded, injected

    async def _upstream(
        self, route: BrokerRoute, method: str, path: str, forwarded: list[Header], body: bytes
    ) -> UpstreamResponse:
        answer = await route.upstream(UpstreamRequest(method, path, tuple(forwarded), body))
        script = self._status_script.get(route.route)
        if script:
            status, headers, scripted_body = script.pop(0)
            answer = UpstreamResponse(
                status=status,
                headers=answer.headers if headers is None else headers,
                body=answer.body if scripted_body is None else scripted_body,
                chunks=answer.chunks if scripted_body is None else (),
            )
        return answer

    async def _on_oauth_401(
        self, row: _Token, run: _Run, connection_id: str, body_size: int
    ) -> Literal["retry", "answer", "refuse"]:
        """One 401 on an ``oauth`` route: ``retry`` the request once, return the 401 as the
        ``answer`` (an oversize body after a refresh), or ``refuse`` it 409 (the connection is
        then marked for the run)."""
        if connection_id in run.refresh_spent:
            await self._report_revoked(row, run, connection_id)
            return "refuse"
        run.refresh_spent.add(connection_id)  # spent whatever the answer is
        if self.connections is None:  # no M05 to ask: fail closed, as a refused refresh
            run.marked.add(connection_id)
            return "refuse"
        self.attention_calls.append(("refresh", connection_id))
        try:
            with bind_credential(row.ctx):
                answer = await self.connections.request_token_refresh(
                    RequestTokenRefresh(connection_id=connection_id)
                )
        except Exception:
            run.marked.add(connection_id)  # fail closed, and ask no more
            return "refuse"
        if answer.outcome == "refreshed":
            return "retry" if body_size <= OAUTH_RETRY_BODY_MAX_BYTES else "answer"
        if answer.outcome == "already_asked":
            await self._report_revoked(row, run, connection_id)
            return "refuse"
        run.marked.add(connection_id)  # failed: M05 marked refresh_failed; report nothing
        return "refuse"

    async def _report_revoked(self, row: _Token, run: _Run, connection_id: str) -> None:
        run.marked.add(connection_id)
        if self.connections is None:
            return
        self.attention_calls.append(("report", connection_id))
        try:
            with bind_credential(row.ctx):
                await self.connections.report_connection_needs_attention(
                    ReportNeedsAttention(connection_id=connection_id, reason_code="revoked")
                )
        except Exception:
            pass  # the run's mark stands either way: nothing more is forwarded or asked

    async def _system_free(
        self,
        request: BrokerRequest,
        run: _Run,
        host: str,
        rest: str,
        query: str | None,
        token: str | None,
        language: str,
    ) -> BrokerResponse:
        """A system box's free route (section 3 *A system box's free routes*): ``GET`` only, the
        address check on every hop, at most ``free_route_max_redirects`` redirects followed, the
        size and time caps, and nothing injected. Nothing of an oversize or late body reaches the
        box."""
        route = BrokerRoute(
            route=FREE_ROUTE_PREFIX + host,
            upstream=_no_upstream,
            inject_header=None,
            addresses=self._dns.get(host, ()),
        )
        try:
            if request.method != "GET":
                raise _Refused("broker.path_refused")
            self._address(route)
            failed = self._fail.pop("handle", None)
            if failed is not None:
                raise _Refused(failed)
        except _Refused as refused:
            return self._refuse(request, refused.code, language, token, route, hops=0)
        forwarded = tuple(self._strip(request.headers, route, token))
        url = f"https://{host}{rest}" + (f"?{query}" if query is not None else "")
        elapsed, hops = 0.0, 0
        for _ in range(self.free_route_max_redirects + 1):
            self.free_route_hops.append(FreeRouteHop(url=url, method="GET", headers=forwarded))
            answer = self._scripted.get(url)
            if answer is None:
                return self._refuse(
                    request, "broker.upstream_unreachable", language, token, route, hops=hops
                )
            elapsed += answer.delay_s
            if elapsed > self.free_route_timeout_s:
                return self._refuse(
                    request, "broker.upstream_timeout", language, token, route, hops=hops
                )
            if self._oversize(answer):
                # Every hop's body is counted, a redirect's too (review round 1): a 3xx carrying
                # more than the cap is refused, never followed.
                return self._refuse(
                    request, "broker.response_too_large", language, token, route, hops=hops
                )
            if answer.status not in FREE_ROUTE_REDIRECT_STATUSES:
                return self._free_answer(request, answer, route, token, hops, forwarded)
            if hops >= self.free_route_max_redirects:
                break  # a sixth redirect
            target = free_route_redirect_target(
                _first(answer.headers, "location"), url, run.system_hosts
            )
            if target is None or self._hop_refused(urlsplit(target).hostname or ""):
                break
            hops += 1
            url = target
        return self._refuse(request, "broker.redirect_refused", language, token, route, hops=hops)

    def _hop_refused(self, host: str) -> bool:
        addresses = self._dns.get(host.lower(), ())
        return not addresses or any(_address_refused(a, self.platform_networks) for a in addresses)

    def _oversize(self, answer: ScriptedUpstream) -> bool:
        """A larger declared ``content-length`` first, before the body is read; then the bytes."""
        declared = _first(answer.headers, "content-length")
        if declared is not None and declared.strip().isdigit():
            if int(declared) > self.free_route_max_bytes:
                return True
        return len(answer.payload()) > self.free_route_max_bytes

    def _free_answer(
        self,
        request: BrokerRequest,
        answer: ScriptedUpstream,
        route: BrokerRoute,
        token: str | None,
        hops: int,
        forwarded: tuple[Header, ...],
    ) -> BrokerResponse:
        response = _filter(
            UpstreamResponse(status=answer.status, headers=answer.headers, body=answer.payload()),
            [token] if token else [],
        )
        self._record(
            request,
            token,
            route=route.route,
            status=response.status,
            code=None,
            upstream=True,
            forwarded=tuple(name.lower() for name, _ in forwarded),
            injected_header=None,
            injected=None,
            hops=hops,
        )
        return response

    async def relay(self, request: BrokerRequest) -> BrokerResponse:
        """The API relay on ``:8081``: ``/v1/…`` only, to the configured gateway and never to an
        address the request names, with no credential added and every ``OAF-*`` header stripped.
        The box's own run token passes through untouched."""
        if self.gateway is None or not self.gateway_host:
            raise RuntimeError(
                "FakeBroker has no gateway: pass gateway= and gateway_host= to use the relay"
            )
        language = preferred_language(_first(request.headers, "accept-language"))
        try:
            self._relay_form(request)
        except _Refused as refused:
            return self._refuse(request, refused.code, language, None, None, relay=True)
        forwarded = [("Host", self.gateway_host)]
        forwarded += [(n, v) for n, v in request.headers if not _relay_dropped(n)]
        body = request.read_body()
        answer = await self.gateway(
            UpstreamRequest(request.method, request.target, tuple(forwarded), body)
        )
        self._record(
            request,
            None,
            route=None,
            status=answer.status,
            code=None,
            upstream=True,
            forwarded=tuple(name.lower() for name, _ in forwarded),
            injected_header=None,
            injected=None,
            relay=True,
        )
        return BrokerResponse(status=answer.status, headers=answer.headers, body=answer.body)

    def _token(self, request: BrokerRequest) -> tuple[str, _Token]:
        values: set[str] = set()
        for name, value in request.headers:
            lname = name.lower()
            if lname not in self.token_headers:
                continue
            candidate = _BEARER.sub("", value, count=1) if lname == "authorization" else value
            if candidate.strip():
                values.add(candidate.strip())
        if len(values) != 1:
            raise _Refused("broker.token_invalid")
        (value,) = values
        row = self._tokens.get(hash_token(value))
        if row is None or row.revoked or row.binding is None:
            raise _Refused("broker.token_invalid")
        tenant = self.identity.tenants.get(row.tenant_id)
        if tenant is not None and tenant.state != "active":
            raise _Refused("broker.token_invalid")
        return value, row

    def _origin_form(self, request: BrokerRequest) -> tuple[str, str, str]:
        """The request-form rules both listeners apply; returns the target split at ``?``."""
        method, target = request.method, request.target
        if method.upper() == "CONNECT" or not method.isalpha():
            raise _Refused("broker.request_form_refused")
        size = sum(len(n.encode()) + len(v.encode()) for n, v in request.headers)
        if size > self.max_header_bytes:
            raise _Refused("broker.request_form_refused")
        if any(_CRLF.search(n) or _CRLF.search(v) for n, v in request.headers):
            raise _Refused("broker.request_form_refused")
        # Origin-form only: no absolute-form, authority-form, asterisk-form or scheme-relative.
        if not target.startswith("/") or target.startswith("//"):
            raise _Refused("broker.request_form_refused")
        if _BAD_TARGET_CHARS.search(target):
            raise _Refused("broker.request_form_refused")
        return target.partition("?")

    def _relay_form(self, request: BrokerRequest) -> None:
        path, sep, query = self._origin_form(request)
        if not path.startswith(_RELAY_PREFIX) or _traverses(path, params=True):
            raise _Refused("broker.request_form_refused")
        if self._carries_token(path, None):
            raise _Refused("broker.request_form_refused")
        if sep and self._carries_token(query, None):
            raise _Refused("broker.request_form_refused")
        # A broker token in any header, in any case, is refused (section 3 *The API relay*).
        if any(self._carries_token(f"{n}: {v}", None) for n, v in request.headers):
            raise _Refused("broker.request_form_refused")

    def _form(self, request: BrokerRequest, token: str) -> tuple[str, str, str | None]:
        path, sep, query = self._origin_form(request)
        match = _ROUTE.fullmatch(path)
        if match is None:
            raise _Refused("broker.request_form_refused")
        rest = match.group(2) or "/"
        if _traverses(rest, params=True):
            raise _Refused("broker.request_form_refused")
        # A broker token in the query string is refused, never forwarded (ruled 2026-11-04,
        # oaf-kernel#101 review round 1): the presented token, or any token the broker knows.
        if sep and self._carries_token(query, token):
            raise _Refused("broker.request_form_refused")
        return match.group(1), rest, (query if sep else None)

    def _carries_token(self, query: str, token: str | None) -> bool:
        current = query
        for _ in range(_DECODE_ROUNDS + 1):
            if (token and token.lower() in current.lower()) or self._holds_known_token(current):
                return True
            decoded = unquote(current.replace("+", " "))
            if decoded == current:
                return False
            current = decoded
        return True

    def _holds_known_token(self, text: str) -> bool:
        """Whether any token the broker issued appears anywhere in ``text``: every window of
        ``_TOKEN_RUN`` characters of every long urlsafe run is looked up by hash."""
        for run in _URLSAFE_RUN.findall(text):
            for start in range(len(run) - _TOKEN_RUN + 1):
                if self._is_token(run[start : start + _TOKEN_RUN]):
                    return True
        return False

    def _is_token(self, value: str) -> bool:
        if not value:
            return False
        return hash_token(value) in self._tokens or hash_token(value.lower()) in self._folded

    def _destination(self, row: _Token, name: str) -> BrokerRoute:
        route = self._routes.get(name)
        run = self._runs.get((row.tenant_id, row.run_id))
        if route is None or run is None:
            raise _Refused("broker.destination_not_bound")
        if (route.route, route.provider_id, route.connection_id) not in run.routes:
            raise _Refused("broker.destination_not_bound")
        return route

    @staticmethod
    def _path(route: BrokerRoute, method: str, rest: str, query: str | None) -> None:
        if route.kind == "connection":
            # S10-3: exact entries, never prefixes; a connection route with no allowlist admits
            # nothing (fail closed, as ``UpstreamRoute.admits`` states).
            pairs = parse_qsl(query or "", keep_blank_values=True)
            if not any(entry.admits(method, rest, pairs) for entry in route.allowed or ()):
                raise _Refused("broker.path_refused")
            return
        if route.methods is not None and method not in route.methods:
            raise _Refused("broker.path_refused")
        if route.paths is not None and not any(rest.startswith(p) for p in route.paths):
            raise _Refused("broker.path_refused")

    @staticmethod
    def _is_receive_pack(route: BrokerRoute, request: BrokerRequest, rest: str) -> bool:
        return (
            route.kind == "connection" and request.method == "POST" and rest.endswith(_RECEIVE_PACK)
        )

    def _receive_pack_form(self, route: BrokerRoute, request: BrokerRequest, rest: str) -> None:
        """S10-3: a ``git-receive-pack`` carrying any ``Content-Encoding`` is refused, before the
        body is read: compressed commands cannot be inspected."""
        if self._is_receive_pack(route, request, rest) and any(
            name.lower() == "content-encoding" for name, _ in request.headers
        ):
            raise _Refused("broker.request_form_refused")

    def _receive_pack_refs(
        self, route: BrokerRoute, request: BrokerRequest, rest: str, run_id: str
    ) -> None:
        """S10-3: the one refusal that reads a body. The pkt-line commands may update only the
        grant's run branch and may delete nothing; nothing is forwarded otherwise."""
        if self._is_receive_pack(route, request, rest) and not receive_pack_commands_allowed(
            request.read_body(), run_id
        ):
            raise _Refused("broker.git_ref_refused")

    def _address(self, route: BrokerRoute) -> None:
        if not route.addresses:
            raise _Refused("broker.upstream_refused")
        for text in route.addresses:
            if _address_refused(text, self.platform_networks):
                raise _Refused("broker.upstream_refused")

    async def _secret(self, row: _Token, route: BrokerRoute) -> str | None:
        try:
            if route.provider_id is not None:
                value = await self.vault.credential_for_broker_provider(
                    row.ctx, row.run_id, route.provider_id
                )
            elif route.connection_id is not None:
                value = await self.vault.credential_for_broker(row.ctx, route.connection_id)
            else:
                return None
        except ApiError:
            raise _Refused("broker.destination_not_bound") from None
        field_value = value.fields.get(route.secret_field)
        if field_value is None or not field_value.get_secret_value():
            raise _Refused("broker.destination_not_bound")
        return field_value.get_secret_value()

    def _strip(
        self, headers: Sequence[Header], route: BrokerRoute, token: str | None
    ) -> list[Header]:
        drop = CREDENTIAL_HEADERS | self.token_headers
        if route.inject_header is not None:
            drop = drop | {route.inject_header.lower()}
        kept: list[Header] = []
        for name, value in headers:
            lname = name.lower()
            if lname in drop or lname.startswith(_PLATFORM_PREFIX):
                continue
            if token and token.lower() in value.lower():
                continue
            kept.append((name, value))
        return kept

    def _refuse(
        self,
        request: BrokerRequest,
        code: str,
        language: str,
        token: str | None,
        route: BrokerRoute | None,
        *,
        relay: bool = False,
        hops: int | None = None,
        upstream: bool = False,
    ) -> BrokerResponse:
        status = ERROR_CODES[code]
        body = json.dumps(error_body(code, language=language, request_id=new_id("req"))).encode()
        self._record(
            request,
            token,
            route=route.route if route is not None else None,
            status=status,
            code=code,
            upstream=upstream,
            forwarded=(),
            injected_header=None,
            injected=None,
            relay=relay,
            hops=hops,
        )
        headers = (("content-type", "application/json"), ("content-length", str(len(body))))
        return BrokerResponse(status=status, headers=headers, body=body, code=code)

    def _recorded_target(self, request: BrokerRequest, token: str | None) -> str:
        """What a record keeps of the target: the path and the query's parameter names, never a
        query value or a fragment. Each path segment and name is percent-decoded (as the
        traversal check does), every value the box tried as a token is redacted, and so is every
        run of ``_TOKEN_RUN`` or more urlsafe characters, known token or not: an issued token is
        43 of them, so a token wrapped in anything else is still caught."""
        target = request.target.partition("#")[0]
        path, sep, query = target.partition("?")
        tried = sorted(
            _header_tokens(request.headers, self.token_headers, token), key=len, reverse=True
        )
        recorded = "/".join(_scrub(segment, tried) for segment in path.split("/"))
        if not sep:
            return recorded
        return f"{recorded}?{'&'.join(_scrub(name, tried) for name in _query_names(query))}"

    def _record(
        self,
        request: BrokerRequest,
        token: str | None,
        *,
        route: str | None,
        status: int,
        code: str | None,
        upstream: bool,
        forwarded: tuple[str, ...],
        injected_header: str | None,
        injected: SecretStr | None,
        relay: bool = False,
        hops: int | None = None,
    ) -> None:
        target = self._recorded_target(request, token)
        (self.relay_calls if relay else self.calls).append(
            BrokerCall(
                method=request.method,
                target=target,
                route=route,
                status=status,
                code=code,
                body_read=request.body_reads > 0,
                upstream_called=upstream,
                forwarded_headers=forwarded,
                injected_header=injected_header,
                injected=injected,
                hops=hops,
            )
        )


def _scrub(part: str, tried: list[str]) -> str:
    current = part
    for _ in range(_DECODE_ROUNDS):
        decoded = unquote(current)
        if decoded == current:
            break
        current = decoded
    else:
        if unquote(current) != current:
            return REDACTED  # encoded deeper than the rounds allowed: not guessed at
    for value in tried:
        current = current.replace(value, REDACTED)
    return _URLSAFE_RUN.sub(REDACTED, current)


def _query_names(query: str) -> list[str]:
    return [part.partition("=")[0] for part in re.split(r"[&;]", query) if part]


def _platform_header(name: str) -> bool:
    """An ``OAF-*`` header, read trimmed, in any case and with ``_`` for ``-`` (worker ruling)."""
    return name.strip().lower().replace("_", "-").startswith(_PLATFORM_PREFIX)


def _relay_dropped(name: str) -> bool:
    """What the relay never forwards: every ``OAF-*`` header, the box's ``Host`` and every header
    that names a host, a client or a URL for the gateway to route by (worker ruling)."""
    lname = name.strip().lower().replace("_", "-")
    if lname.startswith((_PLATFORM_PREFIX, _FORWARDING_PREFIX)):
        return True
    return lname in _FORWARDING_HEADERS


def _embedded_ipv4(address: ipaddress.IPv6Address) -> list[ipaddress.IPv4Address]:
    found: list[ipaddress.IPv4Address] = []
    if address.ipv4_mapped is not None:
        found.append(address.ipv4_mapped)
    if address.sixtofour is not None:
        found.append(address.sixtofour)
    if address.teredo is not None:
        found.extend(address.teredo)
    low = ipaddress.IPv4Address(int(address) & 0xFFFFFFFF)
    if any(address in network for network in (*_NAT64, *_LOW32_EMBEDDING)):
        found.append(low)
    return found


def _address_refused(
    text: str, platform: tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, ...]
) -> bool:
    """Section 2 *The address check*, step 1, for one resolved address (no allowlist)."""
    try:
        address = ipaddress.ip_address(text)
    except ValueError:
        return True  # not an address: never guessed at
    checked: list[ipaddress.IPv4Address | ipaddress.IPv6Address] = [address]
    if isinstance(address, ipaddress.IPv6Address):
        if address.is_site_local:
            return True
        checked += _embedded_ipv4(address)
    for one in checked:
        if not one.is_global or one.is_multicast:
            return True
        if any(one in network for network in platform if network.version == one.version):
            return True
    return False


def _first(headers: Sequence[Header], name: str) -> str | None:
    for n, v in headers:
        if n.lower() == name:
            return v
    return None


def _header_tokens(headers: Sequence[Header], names: frozenset[str], token: str | None) -> set[str]:
    """Every value the box put in a token header (the token, or what it tried as one)."""
    found = {token} if token else set()
    for name, value in headers:
        lname = name.lower()
        if lname in names:
            bare = _BEARER.sub("", value, count=1) if lname == "authorization" else value
            if bare.strip():
                found.add(bare.strip())
    return found


def _traverses(path: str, *, params: bool = False) -> bool:
    """A ``..`` segment after percent-decoding; with ``params``, also ``..;…`` (a segment whose
    path parameters some servers drop before resolving it)."""
    current = path
    for _ in range(_DECODE_ROUNDS + 1):
        segments = re.split(r"[/\\]", current)
        if ".." in segments or (params and any(s.startswith("..;") for s in segments)):
            return True
        decoded = unquote(current)
        if decoded == current:
            return False
        current = decoded
    # Still changing after the rounds allowed: an encoding this deep is refused, not guessed at.
    return True


def _allowed(name: str) -> bool:
    lname = name.lower()
    return lname in RESPONSE_HEADER_ALLOWLIST or lname.startswith(RESPONSE_HEADER_PREFIXES)


def _filter(answer: UpstreamResponse, hidden: list[str]) -> BrokerResponse:
    original = b"".join(answer.pieces())
    body = b"".join(redact_stream(answer.pieces(), hidden))  # across chunk boundaries (S10-3)
    headers: list[Header] = []
    for name, value in answer.headers:
        if not _allowed(name):
            continue
        for secret in hidden:
            value = value.replace(secret, REDACTED)
        if name.lower() == "content-length" and body != original:
            value = str(len(body))
        headers.append((name, value))
    return BrokerResponse(status=answer.status, headers=tuple(headers), body=body)


def _reopened_count(held: "_Run | None", model_calls_used: int, input_seq: int) -> tuple[int, int]:
    """The step count and input a reopened run starts from (M10 section 3 *Steps*, oaf-runner#94).

    The same input: the larger of the held count and M9's (calls a box made without reporting them
    are in the broker's count only). A greater input: M9's count for it. A smaller one: the held
    count and input, since the broker already counts a newer input.
    """
    if held is None:
        return model_calls_used, input_seq
    if input_seq > held.input_seq:
        return model_calls_used, input_seq
    if input_seq < held.input_seq:
        return held.steps, held.input_seq
    return max(model_calls_used, held.steps), input_seq
