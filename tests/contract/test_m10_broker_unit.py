# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""``FakeBroker`` unit tests: every section 3 refusal, the strip list, injection and redaction, the
address check (``broker.upstream_refused``) and the API relay on ``:8081``.

Expected codes, statuses, the strip list and the response-header allowlist are typed from
``M10-runner.md`` sections 3, 5 and 6 in the glue repository, not imported from the module under
test. Each refusal is paired with the nearest accepted request, so a broker that refuses everything
fails here too, and every refusal asserts that the body was not read and no upstream was called.
Every token and secret is planted.
"""

import ipaddress
import json
from dataclasses import dataclass, field, replace
from datetime import timedelta
from decimal import Decimal
from typing import Any

import pytest
from pydantic import SecretStr

from oaf_kernel.context import Actor, TenantContext
from oaf_kernel.contracts.m01_identity import BrokerBinding
from oaf_kernel.contracts.m03_vault import SecretValue
from oaf_kernel.contracts.m10_runner import AllowedRequest, RouteBinding
from oaf_kernel.errors import ApiError
from oaf_kernel.fakes.m01_identity import FakeIdentity
from oaf_kernel.fakes.m03_vault import FakeVault
from oaf_kernel.fakes.m10_broker import (
    BrokerRequest,
    BrokerResponse,
    BrokerRoute,
    FakeBroker,
    UpstreamRequest,
    UpstreamResponse,
    _embedded_ipv4,
)
from oaf_kernel.ids import new_id

TENANT = "ten_" + "a" * 32
PROVIDER_SECRET = "sk-PLANTED-provider-5e1d77"  # planted, never a real credential
CONNECTION_SECRET = "ghp-PLANTED-connection-91ac"  # planted
GATEWAY_HOST = "api.oaf.example"  # the relay's configured public API host
RUN_TOKEN = "run-PLANTED-token-0b3c"  # planted: the box's own run token, which the relay forwards
# A globally routable address an upstream host resolved to (section 2 *The address check*).
PUBLIC = ("151.101.1.1",)
BOX = BrokerBinding(box_address="172.30.0.2")
OTHER_BOX = BrokerBinding(box_address="172.30.0.18")

# Section 5, typed from the contract.
STATUS = {
    "broker.token_invalid": 401,
    "broker.run_ended": 401,
    "broker.source_mismatch": 403,
    "broker.request_form_refused": 403,
    "broker.destination_not_bound": 403,
    "broker.path_refused": 403,
    "broker.rate_limited": 429,
    "broker.max_spend_reached": 403,
    "broker.max_steps_reached": 403,
    "broker.model_not_pinned": 403,
    "broker.connection_needs_attention": 409,
    "broker.upstream_unreachable": 502,
    "broker.upstream_refused": 403,
}
# Section 3, typed from the contract.
ALLOWED_RESPONSE_HEADERS = [
    "content-type",
    "content-length",
    "content-encoding",
    "cache-control",
    "etag",
    "last-modified",
    "location",
    "retry-after",
    "x-request-id",
    "x-ratelimit-remaining-requests",
    "anthropic-ratelimit-tokens-remaining",
]


@dataclass
class Sink:
    """A route's upstream: records every request and answers with ``response``."""

    response: UpstreamResponse = field(
        default_factory=lambda: UpstreamResponse(
            200, (("content-type", "application/json"),), b'{"ok":true}'
        )
    )
    requests: list[UpstreamRequest] = field(default_factory=list)

    async def __call__(self, request: UpstreamRequest) -> UpstreamResponse:
        self.requests.append(request)
        return self.response


@dataclass
class Harness:
    identity: FakeIdentity
    vault: FakeVault
    broker: FakeBroker
    sink: Sink
    gh: Sink
    free: Sink
    gateway: Sink
    run: TenantContext
    run_id: str
    token: SecretStr

    def request(
        self,
        target: str = "/c/llm/v1/messages",
        *,
        method: str = "POST",
        headers: list[tuple[str, str]] | None = None,
        source: BrokerBinding = BOX,
        token: str | None = None,
        body: bytes = b'{"model":"m"}',
    ) -> BrokerRequest:
        value = self.token.get_secret_value() if token is None else token
        base = [("x-api-key", value)] if value else []
        return BrokerRequest(
            method=method,
            target=target,
            source=source,
            headers=[*base, *(headers or [])],
            body=body,
        )

    def relay_request(
        self,
        target: str = "/v1/runs/run_1/events",
        *,
        method: str = "POST",
        headers: list[tuple[str, str]] | None = None,
        body: bytes = b'{"events":[]}',
    ) -> BrokerRequest:
        """A box agent's call through the relay, carrying its own run token (never the broker's)."""
        return BrokerRequest(
            method=method,
            target=target,
            source=BOX,
            headers=[("Authorization", f"Bearer {RUN_TOKEN}"), *(headers or [])],
            body=body,
        )


async def _harness(**route_args: Any) -> Harness:
    identity = FakeIdentity()
    vault = FakeVault(clock=identity.now)
    await vault.create_initial_master_key()
    await vault.create_tenant_key_for(
        None, vault.plant_lifecycle_row(op="create", tenant=TENANT, by="setup")
    )
    admin = TenantContext(
        tenant_id=TENANT,
        actor=Actor(kind="user", id=new_id("usr")),
        credential="session",
        credential_hash=SecretStr("hash-admin"),
        source="ui",
        request_id="req_1",
    )
    provider_secret = await vault.create_secret(
        admin, "provider", SecretValue(kind="api_key", fields={"api_key": PROVIDER_SECRET})
    )
    connection_secret = await vault.create_secret(
        admin, "github", SecretValue(kind="api_key", fields={"api_key": CONNECTION_SECRET})
    )
    run_id = new_id("run")
    _, run = identity.issue("run", TENANT, run_id, timedelta(minutes=30))
    assert run is not None
    vault.bind_provider(run_id, "prv_sink", provider_secret.id)
    vault.bind(run_id, "con_gh", connection_secret.id)

    sink, gh, free, gateway = Sink(), Sink(), Sink(), Sink()
    args: dict[str, Any] = {
        "addresses": PUBLIC,
        "methods": frozenset({"GET", "POST"}),
        "paths": ("/v1/",),
        "inject_header": "x-api-key",
        "inject_format": "{}",
    }
    args.update(route_args)
    broker = FakeBroker(
        identity,
        vault,
        routes=[
            BrokerRoute("llm", sink, provider_id="prv_sink", **args),
            BrokerRoute(
                "gh",
                gh,
                connection_id="con_gh",
                auth="api_key",
                addresses=PUBLIC,
                allowed=(
                    AllowedRequest(method="GET", path="/v1/repos"),
                    AllowedRequest(method="POST", path="/v1/repos"),
                ),
            ),
            BrokerRoute("docs", free, inject_header=None, addresses=PUBLIC),
        ],
        gateway=gateway,
        gateway_host=GATEWAY_HOST,
    )
    broker.open_run(
        run,
        [
            RouteBinding(route="llm", provider_id="prv_sink"),
            RouteBinding(route="gh", connection_id="con_gh"),
        ],
        credential_free=["docs"],
    )
    token = await broker.issue_broker_token(run, run_id)
    await broker.bind_broker_token(run, run_id, BOX)
    return Harness(identity, vault, broker, sink, gh, free, gateway, run, run_id, token)


@pytest.fixture
async def h() -> Harness:
    return await _harness()


async def _accepted(h: Harness, request: BrokerRequest) -> BrokerResponse:
    before = len(h.sink.requests) + len(h.gh.requests) + len(h.free.requests)
    response = await h.broker.handle(request)
    assert response.code is None and response.status == 200, response
    assert len(h.sink.requests) + len(h.gh.requests) + len(h.free.requests) == before + 1
    assert request.body_reads == 1
    return response


async def _refused(h: Harness, request: BrokerRequest, code: str) -> BrokerResponse:
    upstream_before = len(h.sink.requests) + len(h.gh.requests) + len(h.free.requests)
    response = await h.broker.handle(request)
    assert (response.code, response.status) == (code, STATUS[code])
    error = json.loads(response.body)["error"]
    assert error["code"] == code
    assert error["message"].startswith("oaf-broker: ")
    assert request.body_reads == 0, "a refusal read the body"
    assert len(h.sink.requests) + len(h.gh.requests) + len(h.free.requests) == upstream_before
    call = h.broker.calls[-1]
    assert (call.code, call.status, call.body_read, call.upstream_called) == (
        code,
        STATUS[code],
        False,
        False,
    )
    return response


# --- 1. token, 401 ----------------------------------------------------------------------------


async def test_broker_refuses_missing_token_with_401(h: Harness) -> None:
    await _refused(h, h.request(token=""), "broker.token_invalid")
    await _accepted(h, h.request())


async def test_broker_refuses_forged_token_with_401(h: Harness) -> None:
    await _refused(h, h.request(token="forged-PLANTED-token"), "broker.token_invalid")
    await _accepted(h, h.request())


async def test_broker_refuses_unbound_token_with_401(h: Harness) -> None:
    # A second claim's token, issued and not yet bound: refused as a forged one is (fail closed).
    fresh = await h.broker.issue_broker_token(h.run, h.run_id)
    await _refused(h, h.request(token=fresh.get_secret_value()), "broker.token_invalid")
    await _refused(
        h, h.request(token=fresh.get_secret_value(), source=OTHER_BOX), "broker.token_invalid"
    )
    await _accepted(h, h.request())


async def test_broker_refuses_revoked_token_with_401(h: Harness) -> None:
    await _accepted(h, h.request())
    await h.broker.revoke_broker_tokens(h.run, h.run_id)
    await _refused(h, h.request(), "broker.token_invalid")


async def test_broker_refuses_two_different_tokens_with_401(h: Harness) -> None:
    both = h.request(headers=[("Authorization", "Bearer forged-PLANTED-token")])
    await _refused(h, both, "broker.token_invalid")
    same = h.request(headers=[("Authorization", f"Bearer {h.token.get_secret_value()}")])
    await _accepted(h, same)


async def test_broker_refuses_suspended_tenant_token_with_401(h: Harness) -> None:
    await _accepted(h, h.request())
    h.identity.set_tenant(TENANT, state="suspended")
    await _refused(h, h.request(), "broker.token_invalid")


# --- 2. run ended, 401 ------------------------------------------------------------------------


async def test_broker_refuses_ended_run_with_401(h: Harness) -> None:
    await _accepted(h, h.request())
    h.identity.advance(timedelta(minutes=31))  # the run credential's lease is gone
    await _refused(h, h.request(), "broker.run_ended")


# --- 3. source, 403 ---------------------------------------------------------------------------


async def test_broker_refuses_other_source_with_403(h: Harness) -> None:
    await _refused(h, h.request(source=OTHER_BOX), "broker.source_mismatch")
    await _refused(
        h,
        h.request(source=BrokerBinding(box_address="172.30.0.2", runner_id="rnr_1")),
        "broker.source_mismatch",
    )
    await _accepted(h, h.request(source=BrokerBinding(box_address="172.30.0.2")))


# --- 4. request form, 403 ---------------------------------------------------------------------


@pytest.mark.parametrize("method", ["CONNECT", "connect", "Connect"])
async def test_broker_refuses_connect_with_403(h: Harness, method: str) -> None:
    await _refused(
        h, h.request("api.example.com:443", method=method), "broker.request_form_refused"
    )
    await _refused(h, h.request(method=method), "broker.request_form_refused")
    await _accepted(h, h.request(method="POST"))


@pytest.mark.parametrize(
    "target",
    [
        "http://api.example.com/c/llm/v1/messages",
        "https://api.example.com/c/llm/v1/messages",
        "HTTP://api.example.com/c/llm/v1/messages",
        "//api.example.com/c/llm/v1/messages",
        "api.example.com:443",
        "*",
    ],
)
async def test_broker_refuses_absolute_form_with_403(h: Harness, target: str) -> None:
    await _refused(h, h.request(target), "broker.request_form_refused")
    await _accepted(h, h.request("/c/llm/v1/messages"))


@pytest.mark.parametrize(
    "target", ["/v1/messages", "/", "/c/", "/c", "/cc/llm/v1/messages", "/C/llm/v1/messages"]
)
async def test_broker_refuses_outside_c_with_403(h: Harness, target: str) -> None:
    await _refused(h, h.request(target), "broker.request_form_refused")
    await _accepted(h, h.request("/c/llm/v1/messages"))


@pytest.mark.parametrize(
    "target",
    ["/c/llm/v1/../../internal", "/c/llm/../gh/v1/x", "/c/llm/v1/..", "/c/llm/v1/..?q=1"],
)
async def test_broker_refuses_dot_dot_with_403(h: Harness, target: str) -> None:
    await _refused(h, h.request(target), "broker.request_form_refused")
    await _accepted(h, h.request("/c/llm/v1/a..b/messages"))


@pytest.mark.parametrize(
    "target",
    [
        "/c/llm/v1/%2e%2e/%2e%2e/internal",
        "/c/llm/v1/%2E%2E/internal",
        "/c/llm/v1/.%2e/internal",
        "/c/llm/v1/%2e%2e%2finternal",
        "/c/llm/v1/%2e%2e%5cinternal",
        "/c/llm/v1/%252e%252e/internal",
        "/c/llm/v1/%25252e%25252e/internal",
        "/c/llm/v1/..\\internal",
        "/c/llm/v1/x#frag",
        "/c/llm/v1/x y",
        "/c/llm/v1/..;/admin",
        "/c/llm/v1/%2e%2e;/admin",
    ],
)
async def test_broker_refuses_percent_encoded_traversal_with_403(h: Harness, target: str) -> None:
    await _refused(h, h.request(target), "broker.request_form_refused")
    # An encoded slash that forms no ``..`` segment is an ordinary path (GitLab project ids).
    await _accepted(h, h.request("/c/llm/v1/projects/group%2Fproject"))


async def test_broker_refuses_oversize_headers_with_403(h: Harness) -> None:
    filler = "x" * (16_384 - 200)
    await _accepted(h, h.request(headers=[("x-filler", filler)]))
    await _refused(
        h, h.request(headers=[("x-filler", filler + "y" * 400)]), "broker.request_form_refused"
    )


# --- 5. destination binding, 403 --------------------------------------------------------------


async def test_broker_refuses_unbound_destination_with_403(h: Harness) -> None:
    await _refused(h, h.request("/c/evil/v1/messages"), "broker.destination_not_bound")
    await _accepted(h, h.request("/c/llm/v1/messages"))


async def test_broker_refuses_route_bound_to_another_target_with_403() -> None:
    h = await _harness()
    # The run names the route with a different provider than the route table holds.
    h.broker.open_run(h.run, [RouteBinding(route="llm", provider_id="prv_other")])
    await _refused(h, h.request(), "broker.destination_not_bound")
    h.broker.open_run(h.run, [RouteBinding(route="llm", provider_id="prv_sink")])
    await _accepted(h, h.request())


async def test_broker_refuses_route_of_another_run_with_403(h: Harness) -> None:
    _, other = h.identity.issue("run", TENANT, new_id("run"), timedelta(minutes=30))
    assert other is not None
    h.broker.open_run(other, [])
    token = await h.broker.issue_broker_token(other, other.actor.id)
    await h.broker.bind_broker_token(other, other.actor.id, OTHER_BOX)
    request = h.request(token=token.get_secret_value(), source=OTHER_BOX)
    await _refused(h, request, "broker.destination_not_bound")
    await _accepted(h, h.request())


async def test_broker_refuses_secret_the_vault_refuses_with_403(h: Harness) -> None:
    # M10 binds the route, but M3 finds no such provider in the run's scope (ruling R22).
    h.broker.add_route(
        BrokerRoute(
            "llm2", h.sink, provider_id="prv_unbound", inject_header="x-api-key", addresses=PUBLIC
        )
    )
    h.broker.open_run(
        h.run,
        [
            RouteBinding(route="llm", provider_id="prv_sink"),
            RouteBinding(route="llm2", provider_id="prv_unbound"),
        ],
    )
    await _refused(h, h.request("/c/llm2/v1/messages"), "broker.destination_not_bound")
    await _accepted(h, h.request("/c/llm/v1/messages"))


# --- 6. path and method, 403 ------------------------------------------------------------------


@pytest.mark.parametrize("method", ["DELETE", "PUT", "get"])
async def test_broker_refuses_method_with_403(h: Harness, method: str) -> None:
    await _refused(h, h.request(method=method), "broker.path_refused")
    await _accepted(h, h.request(method="GET"))


@pytest.mark.parametrize("target", ["/c/llm/admin/keys", "/c/llm", "/c/llm/", "/c/llm/v2/x"])
async def test_broker_refuses_path_with_403(h: Harness, target: str) -> None:
    await _refused(h, h.request(target), "broker.path_refused")
    await _accepted(h, h.request("/c/llm/v1/x"))


# --- 7. the upstream address, 403 (section 2 *The address check*) -----------------------------


async def _readdress(h: Harness, *addresses: str) -> None:
    """Re-resolve the ``llm`` route: the same route, only what its host resolved to changes."""
    h.broker.add_route(replace(h.broker._routes["llm"], addresses=addresses))


@pytest.mark.parametrize(
    "address",
    [
        "10.0.0.5",
        "172.16.3.4",
        "192.168.1.1",
        "127.0.0.1",
        "169.254.169.254",  # cloud metadata, link-local
        "100.100.100.200",  # cloud metadata, carrier-grade NAT
        "fd00:ec2::254",  # cloud metadata, unique-local
        "100.64.0.1",
        "0.0.0.0",
        "224.0.0.1",
        "239.255.255.250",
        "198.51.100.7",  # documentation
        "::1",
        "::",
        "fe80::1",
        "fe80::1%eth0",
        "fc00::1",
        "fec0::1",
        "ff0e::1",
        "postgres",  # a name, not an address
        "",
    ],
)
async def test_broker_refuses_internal_upstream_with_403(h: Harness, address: str) -> None:
    await _readdress(h, address)
    await _refused(h, h.request(), "broker.upstream_refused")
    assert h.broker.calls[-1].route == "llm"
    await _readdress(h, *PUBLIC)
    await _accepted(h, h.request())


async def test_broker_refuses_upstream_when_any_address_is_refused_with_403(h: Harness) -> None:
    await _readdress(h, PUBLIC[0], "10.0.0.5")
    await _refused(h, h.request(), "broker.upstream_refused")
    await _readdress(h, "10.0.0.5", PUBLIC[0])
    await _refused(h, h.request(), "broker.upstream_refused")
    await _readdress(h, PUBLIC[0], "2a04:4e42::1")
    await _accepted(h, h.request())


async def test_broker_refuses_unresolved_upstream_with_403(h: Harness) -> None:
    # An unknown address is never treated as allowed: a route built without one is refused.
    h.broker.add_route(
        BrokerRoute(
            "llm",
            h.sink,
            provider_id="prv_sink",
            inject_header="x-api-key",
            inject_format="{}",
        )
    )
    await _refused(h, h.request(), "broker.upstream_refused")
    await _readdress(h, *PUBLIC)
    await _accepted(h, h.request())


@pytest.mark.parametrize(
    ("refused", "accepted"),
    [
        ("64:ff9b::a00:5", "64:ff9b::9765:101"),  # NAT64: 10.0.0.5, then 151.101.1.1
        ("64:ff9b::7f00:1", "64:ff9b::9765:101"),  # NAT64 of 127.0.0.1
        ("64:ff9b:1::a00:5", "64:ff9b::9765:101"),
        ("::7f00:1", "::9765:101"),  # IPv4-compatible: 127.0.0.1, then 151.101.1.1
        ("::a9fe:a9fe", "::9765:101"),  # IPv4-compatible 169.254.169.254
        ("::ffff:0:a00:5", "::ffff:0:9765:101"),  # IPv4-translated 10.0.0.5, then 151.101.1.1
    ],
)
async def test_broker_refuses_ipv4_embedded_in_ipv6_with_403(
    h: Harness, refused: str, accepted: str
) -> None:
    await _readdress(h, refused)
    await _refused(h, h.request(), "broker.upstream_refused")
    await _readdress(h, accepted)
    await _accepted(h, h.request())


@pytest.mark.parametrize(
    "address",
    [
        "::ffff:10.0.0.5",  # IPv4-mapped
        "::ffff:169.254.169.254",
        "2002:a00:5::1",  # 6to4
        "2001:0:4136:e378:8000:63bf:f5ff:fffa",  # Teredo
    ],
)
async def test_broker_refuses_mapped_6to4_and_teredo_with_403(h: Harness, address: str) -> None:
    # On Python 3.12 ``is_global`` refuses these through the mapped address it reads, or the whole
    # 6to4 and Teredo prefix, before the embedded address is looked at: the refusal here does not
    # prove the extraction, which ``test_embedded_ipv4_extracted_from_every_form`` pins directly.
    await _readdress(h, address)
    await _refused(h, h.request(), "broker.upstream_refused")
    await _readdress(h, "::ffff:151.101.1.1")
    await _accepted(h, h.request())


@pytest.mark.parametrize(
    ("address", "embedded"),
    [
        ("::ffff:10.0.0.5", ["10.0.0.5"]),  # mapped
        ("::7f00:1", ["127.0.0.1"]),  # compatible
        ("::ffff:0:a00:5", ["10.0.0.5"]),  # translated
        ("64:ff9b::a00:5", ["10.0.0.5"]),  # NAT64
        ("64:ff9b:1::a00:5", ["10.0.0.5"]),  # local-use NAT64
        ("2002:a00:5::1", ["10.0.0.5"]),  # 6to4
        # Teredo: the server, then the client (stored inverted).
        ("2001:0:4136:e378:8000:63bf:f5ff:fffa", ["65.54.227.120", "10.0.0.5"]),
        ("2a04:4e42::1", []),
    ],
)
def test_embedded_ipv4_extracted_from_every_form(address: str, embedded: list[str]) -> None:
    found = _embedded_ipv4(ipaddress.IPv6Address(address))
    assert [str(a) for a in found] == embedded


async def test_broker_refuses_platform_network_upstream_with_403(h: Harness) -> None:
    # The installation's own networks, read from its configuration, even where they are public.
    h.broker.platform_networks = (
        ipaddress.ip_network("151.101.0.0/16"),
        ipaddress.ip_network("2a04:4e42::/32"),
    )
    for address in ("151.101.1.1", "2a04:4e42::1", "64:ff9b::9765:101"):
        await _readdress(h, address)
        await _refused(h, h.request(), "broker.upstream_refused")
    await _readdress(h, "199.232.1.1")
    await _accepted(h, h.request())


async def test_upstream_address_checked_after_path_before_fail_next_and_vault(h: Harness) -> None:
    await _readdress(h, "10.0.0.5")
    # Path and method answer first.
    await _refused(h, h.request(method="DELETE"), "broker.path_refused")
    # fail_next applies after every refusal, the address check included, and stays armed.
    h.broker.fail_next("handle", "broker.upstream_unreachable")
    await _refused(h, h.request(), "broker.upstream_refused")
    await _readdress(h, *PUBLIC)
    await _refused(h, h.request(), "broker.upstream_unreachable")
    # A route whose secret the vault would refuse, on a refused address: no key is fetched.
    h.broker.add_route(
        BrokerRoute(
            "llm2",
            h.sink,
            provider_id="prv_unbound",
            inject_header="x-api-key",
            addresses=("10.0.0.5",),
        )
    )
    h.broker.open_run(
        h.run,
        [
            RouteBinding(route="llm", provider_id="prv_sink"),
            RouteBinding(route="llm2", provider_id="prv_unbound"),
        ],
    )
    await _refused(h, h.request("/c/llm2/v1/messages"), "broker.upstream_refused")
    await _accepted(h, h.request())


# --- the order --------------------------------------------------------------------------------


async def test_refusal_order_token_before_source(h: Harness) -> None:
    # A forged token from another source: the token answers, so the source check never confirms one.
    forged = h.request(token="forged-PLANTED-token", source=OTHER_BOX)
    await _refused(h, forged, "broker.token_invalid")
    await _refused(h, h.request(source=OTHER_BOX), "broker.source_mismatch")


async def test_refusals_follow_the_section_3_order() -> None:
    h = await _harness()
    # Every check fails at once; lifting one at a time reveals the next, in the ruled order.
    worst: dict[str, Any] = {
        "token": "forged-PLANTED-token",
        "source": OTHER_BOX,
        "target": "/c/evil/admin",
        "method": "CONNECT",
    }
    order = [
        ("broker.token_invalid", {"token": None}),
        ("broker.source_mismatch", {"source": BOX}),
        ("broker.request_form_refused", {"method": "DELETE"}),
        ("broker.destination_not_bound", {"target": "/c/llm/admin"}),
        ("broker.path_refused", {"method": "POST", "target": "/c/llm/v1/messages"}),
    ]
    for code, lift in order:
        await _refused(h, h.request(**worst), code)
        worst.update(lift)
    await _accepted(h, h.request(**worst))
    # The run ended sits between token and source.
    h.identity.advance(timedelta(minutes=31))
    await _refused(h, h.request(source=OTHER_BOX, method="CONNECT"), "broker.run_ended")


# --- stripping and injection ------------------------------------------------------------------


async def test_duplicate_credential_headers_all_stripped(h: Harness) -> None:
    # The token headers may repeat the token (a second, different value is a refused token);
    # the other credential headers carry anything. Every one of them goes, in any case.
    token = h.token.get_secret_value()
    headers = [
        ("Authorization", f"Bearer {token}"),
        ("AUTHORIZATION", token),
        ("X-Api-Key", token),
        ("x-API-key", token),
        ("Proxy-Authorization", "Basic box-PLANTED-5"),
        ("proxy-authorization", "Basic box-PLANTED-6"),
        ("PROXY-AUTHORIZATION", "Basic box-PLANTED-7"),
        ("Cookie", "session=box-PLANTED-8"),
        ("COOKIE", "other=box-PLANTED-9"),
        ("cookie", "third=box-PLANTED-10"),
        ("x-trace", "kept"),
    ]
    request = BrokerRequest(method="POST", target="/c/gh/v1/repos", source=BOX, headers=headers)
    await _accepted(h, request)
    sent = h.gh.requests[-1]
    assert [(n.lower(), v) for n, v in sent.headers] == [
        ("x-trace", "kept"),
        ("authorization", f"Bearer {CONNECTION_SECRET}"),
    ]
    assert h.broker.calls[-1].forwarded_headers == ("x-trace", "authorization")


async def test_platform_oaf_headers_stripped_case_insensitive(h: Harness) -> None:
    headers = [
        ("OAF-On-Behalf-Of", "hash-PLANTED"),
        ("oaf-service-token", "svc-PLANTED"),
        ("OAF-Runner-Id", "rnr_PLANTED"),
        ("Oaf-Step-Id", "stp_1"),
        ("oaf-agent-version", "v1"),
        ("OAF-Deadline", "2026-11-04T00:00:00Z"),
        ("x-oaf-kept", "kept"),
    ]
    await _accepted(h, h.request(headers=headers))
    names = [n.lower() for n, _ in h.sink.requests[-1].headers]
    assert names == ["x-oaf-kept", "x-api-key"]


async def test_broker_token_stripped_from_any_header(h: Harness) -> None:
    value = h.token.get_secret_value()
    headers = [("X-Goog-Api-Key", value), ("x-custom", f"prefix {value.upper()} suffix")]
    await _accepted(h, h.request(headers=headers))
    sent = h.sink.requests[-1]
    assert all(value.lower() not in v.lower() for _, v in sent.headers)
    assert [n.lower() for n, _ in sent.headers] == ["x-api-key"]


async def test_injection_replaces_the_routes_own_header() -> None:
    h = await _harness(inject_header="X-Custom-Key")
    headers = [("x-custom-key", "box-PLANTED-a"), ("X-CUSTOM-KEY", "box-PLANTED-b")]
    await _accepted(h, h.request(headers=headers))
    assert h.sink.requests[-1].header_values("x-custom-key") == [PROVIDER_SECRET]
    call = h.broker.calls[-1]
    assert call.injected_header == "X-Custom-Key"
    assert call.injected is not None and call.injected.get_secret_value() == PROVIDER_SECRET


async def test_credential_free_route_injects_nothing(h: Harness) -> None:
    await _accepted(h, h.request("/c/docs/page", method="GET"))
    assert [n.lower() for n, _ in h.free.requests[-1].headers] == []
    assert h.broker.calls[-1].injected is None


# --- the response -----------------------------------------------------------------------------


async def test_injected_value_echoed_by_upstream_is_redacted() -> None:
    h = await _harness()
    echo = f'{{"you_sent":"{PROVIDER_SECRET}","again":"x{PROVIDER_SECRET}y"}}'.encode()
    h.sink.response = UpstreamResponse(
        200,
        (
            ("content-type", "application/json"),
            ("content-length", str(len(echo))),
            ("x-request-id", f"req-{PROVIDER_SECRET}"),
            ("location", f"https://api.example.com/?k={PROVIDER_SECRET}"),
        ),
        echo,
    )
    response = await _accepted(h, h.request())
    assert PROVIDER_SECRET.encode() not in response.body
    assert response.body.count(b"[secret]") == 2
    assert all(PROVIDER_SECRET not in v for _, v in response.headers)
    assert response.header_values("content-length") == [str(len(response.body))]


async def test_injected_bearer_value_echoed_is_redacted(h: Harness) -> None:
    h.gh.response = UpstreamResponse(200, (), f"Authorization: Bearer {CONNECTION_SECRET}".encode())
    response = await _accepted(h, h.request("/c/gh/v1/repos"))
    assert CONNECTION_SECRET.encode() not in response.body


async def test_redirect_returned_not_followed(h: Harness) -> None:
    h.sink.response = UpstreamResponse(
        302, (("Location", "http://169.254.169.254/latest/meta-data/"),), b""
    )
    response = await h.broker.handle(h.request())
    assert response.status == 302 and response.code is None
    assert response.header_values("location") == ["http://169.254.169.254/latest/meta-data/"]
    assert len(h.sink.requests) == 1
    # The box that follows the Location through the broker meets the request-form rule.
    follow = h.request("http://169.254.169.254/latest/meta-data/", method="GET")
    await _refused(h, follow, "broker.request_form_refused")
    assert len(h.sink.requests) == 1


async def test_set_cookie_dropped_location_kept(h: Harness) -> None:
    dropped = [
        ("Set-Cookie", "sid=upstream-PLANTED"),
        ("set-cookie", "other=upstream-PLANTED"),
        ("WWW-Authenticate", "Bearer"),
        ("Server", "upstream"),
        ("Access-Control-Allow-Origin", "*"),
        ("Strict-Transport-Security", "max-age=1"),
        ("x-ratelimitless", "1"),
    ]
    kept = [
        (name.upper() if i % 2 else name, "v") for i, name in enumerate(ALLOWED_RESPONSE_HEADERS)
    ]
    h.sink.response = UpstreamResponse(200, tuple(kept + dropped), b"")
    response = await _accepted(h, h.request())
    assert [n.lower() for n, _ in response.headers] == ALLOWED_RESPONSE_HEADERS
    assert response.header_values("location") == ["v"]
    assert response.header_values("set-cookie") == []


# --- secrets never recorded -------------------------------------------------------------------


async def test_planted_token_and_secrets_absent_everywhere() -> None:
    h = await _harness()
    token = h.token.get_secret_value()
    h.sink.response = UpstreamResponse(
        200, (("x-request-id", PROVIDER_SECRET),), f"echo {PROVIDER_SECRET}".encode()
    )
    responses = [
        await h.broker.handle(h.request("/c/llm/v1/messages", headers=[("x-t", token)])),
        await h.broker.handle(h.request("/c/gh/v1/repos")),
        await h.broker.handle(h.request(f"/c/evil/v1/x?key={token}")),
        await h.broker.handle(h.request(source=OTHER_BOX)),
        # The live token only in the query string or the path, with no token header.
        await h.broker.handle(h.request(f"/c/llm/v1/models?key={token}", method="GET", token="")),
        await h.broker.handle(h.request(f"/c/llm/v1/models?a=1&key={token}", token="")),
        await h.broker.handle(h.request(f"/c/llm/v1/{token}/models", token="")),
        await h.broker.handle(h.request(f"/c/llm/v1/models?{token}", token="")),
        # Wrapped in something else, still with no token header (review round 2).
        await h.broker.handle(h.request(f"/c/llm/v1/models#access_token={token}", token="")),
        await h.broker.handle(h.request(f"/c/llm/v1/models?Bearer%20{token}", token="")),
        await h.broker.handle(h.request(f"/c/llm/v1/models?key%3D{token}", token="")),
        await h.broker.handle(h.request(f"/c/llm/v1/models?key%253D{token}x", token="")),
        await h.broker.handle(h.request(f"/c/llm/v1/key={token}", token="")),
        await h.broker.handle(h.request(f"/c/llm/v1/models;k={token}", token="")),
        await h.broker.handle(h.request(f"/c/llm/v1/a%2F{token}%2Fb", token="")),
        await h.broker.handle(
            h.request("/c/llm/v1/?k=forged-PLANTED-xyz", token="forged-PLANTED-xyz")
        ),
    ]
    h.broker.fail_next("handle", "broker.upstream_unreachable")
    responses.append(await h.broker.handle(h.request()))
    planted = [token, PROVIDER_SECRET, CONNECTION_SECRET, "forged-PLANTED-xyz"]
    texts = [repr(h.broker), repr(h.broker.calls), str(h.broker.calls)]
    texts += [call.model_dump_json() for call in h.broker.calls]
    texts += [json.dumps(call.model_dump(mode="json")) for call in h.broker.calls]
    texts += [repr(r) for r in responses]
    texts += [r.body.decode() + repr(r.headers) for r in responses]
    texts += [repr(h.request()), repr(h.sink.requests), repr(h.broker._tokens)]
    for text in texts:
        for value in planted:
            assert value not in text, (value, text)
    # What it would inject is still there for a caller to assert on.
    injected = [c.injected.get_secret_value() for c in h.broker.calls if c.injected]
    assert injected == [PROVIDER_SECRET, f"Bearer {CONNECTION_SECRET}"]
    # And the upstream did get it.
    assert h.sink.requests[0].header_values("x-api-key") == [PROVIDER_SECRET]


async def test_seam_errors_carry_no_token(h: Harness) -> None:
    with pytest.raises(ApiError) as caught:
        await h.broker.bind_broker_token(h.run, h.run_id, OTHER_BOX)
    assert caught.value.code == "auth.broker_token_already_bound"
    assert h.token.get_secret_value() not in repr(caught.value) + str(caught.value.details)


async def test_recorded_target_redacts_long_urlsafe_runs_and_drops_the_fragment(h: Harness) -> None:
    run = "A" * 43
    await _refused(
        h, h.request(f"/c/llm/v1/x{run}y/z?n{run}=1#f", token=""), "broker.token_invalid"
    )
    assert h.broker.calls[-1].target == "/c/llm/v1/[secret]/z?[secret]"
    await _refused(h, h.request("/c/llm/v1/models#frag-planted", token=""), "broker.token_invalid")
    assert h.broker.calls[-1].target == "/c/llm/v1/models"
    await _accepted(h, h.request("/c/llm/v1/" + "B" * 42, method="GET"))
    assert h.broker.calls[-1].target == "/c/llm/v1/" + "B" * 42


async def test_recorded_query_keeps_names_never_values(h: Harness) -> None:
    await _accepted(h, h.request("/c/llm/v1/models?limit=planted-value-1&after=x", method="GET"))
    assert h.broker.calls[-1].target == "/c/llm/v1/models?limit&after"
    assert "planted-value-1" not in h.broker.calls[-1].model_dump_json()
    # Forwarded unchanged: only the record drops the values.
    assert h.sink.requests[-1].path == "/v1/models?limit=planted-value-1&after=x"


# --- a broker token in the query string (ruled 2026-11-04, oaf-kernel#101 review round 1) -----


async def test_broker_refuses_token_in_query_with_403(h: Harness) -> None:
    token = h.token.get_secret_value()
    for target in (
        f"/c/llm/v1/models?key={token}",
        f"/c/llm/v1/models?a=1&key={token}",
        f"/c/llm/v1/models?key={token.upper()}",
        f"/c/llm/v1/models?key=x{token}y",
        f"/c/llm/v1/models?{token}",
        "/c/llm/v1/models?key=" + "".join(f"%{ord(c):02x}" for c in token),
    ):
        await _refused(h, h.request(target, method="GET"), "broker.request_form_refused")
    await _accepted(h, h.request("/c/llm/v1/models?key=not-a-token", method="GET"))


async def test_broker_refuses_another_runs_token_in_query_with_403(h: Harness) -> None:
    _, other = h.identity.issue("run", TENANT, new_id("run"), timedelta(minutes=30))
    assert other is not None
    theirs = (await h.broker.issue_broker_token(other, other.actor.id)).get_secret_value()
    for target in (f"/c/llm/v1/models?k={theirs}", f"/c/llm/v1/models?k=x{theirs}y"):
        await _refused(h, h.request(target, method="GET"), "broker.request_form_refused")
        assert theirs not in h.broker.calls[-1].model_dump_json()
    await _accepted(h, h.request("/c/llm/v1/models?k=ordinary", method="GET"))


async def test_upstream_never_carries_the_broker_token(h: Harness) -> None:
    token = h.token.get_secret_value()
    attempts = [
        h.request(f"/c/llm/v1/models?key={token}", method="GET"),
        h.request(f"/c/llm/v1/models?key={token}", method="GET", token=""),
        h.request(headers=[("X-Goog-Api-Key", token), ("x-other", f"a{token}b")]),
        h.request(headers=[("Authorization", f"Bearer {token}")]),
        h.request("/c/gh/v1/repos", headers=[("Cookie", f"t={token}")]),
        h.request("/c/docs/page", method="GET"),
    ]
    for request in attempts:
        await h.broker.handle(request)
    sent = h.sink.requests + h.gh.requests + h.free.requests
    assert len(sent) == 4
    for request in sent:
        assert token.lower() not in request.path.lower()
        assert all(token.lower() not in v.lower() for _, v in request.headers)
        assert token.encode() not in request.body


# --- the API relay on :8081 (section 3; Phase 2 amendment 1) ----------------------------------


async def _relayed(h: Harness, request: BrokerRequest) -> BrokerResponse:
    before = len(h.gateway.requests)
    response = await h.broker.relay(request)
    assert response.code is None and response.status == 200, response
    assert len(h.gateway.requests) == before + 1
    assert request.body_reads == 1
    assert h.broker.relay_calls[-1].upstream_called
    return response


async def _relay_refused(h: Harness, request: BrokerRequest) -> None:
    code = "broker.request_form_refused"
    before = len(h.gateway.requests)
    upstream_before = len(h.sink.requests) + len(h.gh.requests) + len(h.free.requests)
    response = await h.broker.relay(request)
    assert (response.code, response.status) == (code, STATUS[code])
    error = json.loads(response.body)["error"]
    assert error["code"] == code and error["message"].startswith("oaf-broker: ")
    assert request.body_reads == 0, "a refusal read the body"
    assert len(h.gateway.requests) == before
    assert len(h.sink.requests) + len(h.gh.requests) + len(h.free.requests) == upstream_before
    call = h.broker.relay_calls[-1]
    assert (call.code, call.status, call.body_read, call.upstream_called) == (
        code,
        403,
        False,
        False,
    )


async def test_relay_forwards_v1_with_the_run_token_and_adds_no_credential(h: Harness) -> None:
    await _relayed(h, h.relay_request("/v1/runs/run_1/events?after=3", headers=[("x-t", "1")]))
    sent = h.gateway.requests[-1]
    assert (sent.method, sent.path, sent.body) == (
        "POST",
        "/v1/runs/run_1/events?after=3",
        b'{"events":[]}',
    )
    assert list(sent.headers) == [
        ("Host", GATEWAY_HOST),
        ("Authorization", f"Bearer {RUN_TOKEN}"),
        ("x-t", "1"),
    ]
    # Nothing went through /c/, and no route was touched.
    assert h.broker.calls == [] and h.sink.requests == []
    assert h.broker.relay_calls[-1].injected is None


@pytest.mark.parametrize(
    "target",
    [
        "/c/llm/v1/messages",
        "/",
        "/v1",
        "/v1?x=1",
        "/V1/runs",
        "/v10/runs",
        "/v2/runs",
        "/internal/v1/runs",
        "/runner/v1/forward/x",
    ],
)
async def test_relay_refuses_outside_v1_with_403(h: Harness, target: str) -> None:
    await _relay_refused(h, h.relay_request(target))
    await _relayed(h, h.relay_request("/v1/runs"))


@pytest.mark.parametrize(
    ("method", "target"),
    [
        ("CONNECT", "gateway:443"),
        ("connect", "/v1/runs"),
        ("GET", "http://gateway/v1/runs"),
        ("GET", "//gateway/v1/runs"),
        ("OPTIONS", "*"),
        ("GET", "/v1/../internal"),
        ("GET", "/v1/runs/../../internal"),
        ("GET", "/v1/%2e%2e/internal"),
        ("GET", "/v1/%252e%252e/internal"),
        ("GET", "/v1/..\\internal"),
        ("GET", "/v1/runs#frag"),
        ("GET", "/v1/runs/..;/internal"),
        ("GET", "/v1/..;x=1/internal"),
        ("GET", "/v1/runs/%2e%2e;/internal"),
    ],
)
async def test_relay_refuses_connect_absolute_form_and_traversal_with_403(
    h: Harness, method: str, target: str
) -> None:
    await _relay_refused(h, h.relay_request(target, method=method))
    await _relayed(h, h.relay_request("/v1/runs/a..b", method="GET"))
    await _relayed(h, h.relay_request("/v1/runs/a..;b/x", method="GET"))


async def test_relay_refuses_oversize_headers_with_403(h: Harness) -> None:
    filler = "x" * (16_384 - 200)
    await _relayed(h, h.relay_request(headers=[("x-filler", filler)]))
    await _relay_refused(h, h.relay_request(headers=[("x-filler", filler + "y" * 400)]))


async def test_relay_refuses_broker_token_in_any_header_with_403(h: Harness) -> None:
    token = h.token.get_secret_value()
    _, other = h.identity.issue("run", TENANT, new_id("run"), timedelta(minutes=30))
    assert other is not None
    theirs = (await h.broker.issue_broker_token(other, other.actor.id)).get_secret_value()
    await h.broker.revoke_broker_tokens(other, other.actor.id)
    encoded = "".join(f"%{ord(c):02x}" for c in token)
    for header in (
        ("Authorization", f"Bearer {token}"),
        ("X-Api-Key", token),
        ("x-API-key", token),
        ("X-Goog-Api-Key", token),
        ("x-custom", f"prefix {token} suffix"),
        ("x-custom", token.upper()),
        ("x-custom", token.lower()),
        ("x-custom", encoded),
        ("COOKIE", f"t={token}"),
        ("Proxy-Authorization", f"Basic {token}"),
        (f"x-{token}", "1"),
        ("x-custom", theirs),  # another run's token, revoked
        ("x-custom", f"a{theirs}b"),
    ):
        await _relay_refused(h, h.relay_request(headers=[header]))
        assert token not in h.broker.relay_calls[-1].model_dump_json()
    # The nearest accepted: the same headers with an ordinary 43-character value.
    ordinary = "Q" * 43
    await _relayed(h, h.relay_request(headers=[("x-custom", ordinary), ("COOKIE", "t=1")]))
    assert h.gateway.requests[-1].header_values("x-custom") == [ordinary]


async def test_relay_refuses_broker_token_in_path_with_403(h: Harness) -> None:
    token = h.token.get_secret_value()
    encoded = "".join(f"%{ord(c):02x}" for c in token)
    for target in (
        f"/v1/runs/{token}",
        f"/v1/runs/{token}/events",
        f"/v1/runs/x{token}y",
        f"/v1/runs/{token.upper()}",
        f"/v1/runs/{encoded}",
        f"/v1/runs/{encoded.replace('%', '%25')}",
    ):
        await _relay_refused(h, h.relay_request(target, method="GET"))
        assert token not in h.broker.relay_calls[-1].model_dump_json()
    assert h.gateway.requests == []
    ordinary = "Q" * 43
    await _relayed(h, h.relay_request(f"/v1/runs/{ordinary}", method="GET"))
    assert h.gateway.requests[-1].path == f"/v1/runs/{ordinary}"


async def test_relay_refuses_broker_token_in_query_with_403(h: Harness) -> None:
    token = h.token.get_secret_value()
    for target in (f"/v1/runs?key={token}", f"/v1/runs?a=1&k=x{token.upper()}y"):
        await _relay_refused(h, h.relay_request(target, method="GET"))
        assert token not in h.broker.relay_calls[-1].model_dump_json()
    await _relayed(h, h.relay_request("/v1/runs?key=ordinary", method="GET"))


# Section 3 *The API relay*: the headers only a platform service may set, typed from the contract.
# The C50 runner-id header is named in no contract yet; ``OAF-Runner-Id`` stands for it.
PLATFORM_HEADERS = ["OAF-On-Behalf-Of", "OAF-Service-Token", "OAF-Runner-Id", "OAF-Deadline"]


async def test_relay_strips_platform_headers_mixed_case_and_duplicated(h: Harness) -> None:
    planted: list[tuple[str, str]] = []
    for i, name in enumerate(PLATFORM_HEADERS):
        for j, variant in enumerate(
            (name, name.lower(), name.upper(), name.swapcase(), name.replace("-", "_"))
        ):
            planted.append((variant, f"box-PLANTED-{i}-{j}"))
            planted.append((variant, f"box-PLANTED-{i}-{j}-again"))
    planted += [("Oaf-Source", "box-PLANTED-src"), (" OAF-On-Behalf-Of", "box-PLANTED-ws")]
    kept = [("x-oaf-kept", "kept"), ("X-Trace", "kept-too")]
    await _relayed(h, h.relay_request(headers=[*planted, *kept]))
    sent = h.gateway.requests[-1]
    # What the gateway actually received: the run token and the ordinary headers, nothing else.
    assert list(sent.headers) == [
        ("Host", GATEWAY_HOST),
        ("Authorization", f"Bearer {RUN_TOKEN}"),
        *kept,
    ]
    for name, value in sent.headers:
        assert "box-planted" not in value.lower()
        assert not name.strip().lower().replace("_", "-").startswith("oaf-")
    assert h.broker.relay_calls[-1].forwarded_headers == (
        "host",
        "authorization",
        "x-oaf-kept",
        "x-trace",
    )


async def test_relay_sets_the_gateway_host_and_drops_forwarding_headers(h: Harness) -> None:
    # Section 3: the relay's upstream is never derived from the request (Host, path or any header).
    hostile = [
        ("Host", "10.0.0.5:5432"),
        ("HOST", "postgres"),
        ("X-Forwarded-Host", "internal-listener"),
        ("x-forwarded-for", "10.0.0.1"),
        ("X-FORWARDED-PROTO", "http"),
        ("X-Forwarded-Port", "8080"),
        ("X_Forwarded_Host", "internal-listener"),
        ("Forwarded", "for=10.0.0.1;host=internal-listener;proto=http"),
        ("forwarded", "host=postgres"),
        ("X-Real-IP", "10.0.0.1"),
        ("X-Client-IP", "10.0.0.1"),
        ("True-Client-IP", "10.0.0.1"),
        ("X-Host", "postgres"),
        ("X-Original-Host", "postgres"),
        ("X-Original-URL", "/internal/admin"),
        ("X-Rewrite-URL", "/internal/admin"),
    ]
    await _relayed(h, h.relay_request(headers=[*hostile, ("X-Trace", "kept")]))
    sent = h.gateway.requests[-1]
    assert list(sent.headers) == [
        ("Host", GATEWAY_HOST),
        ("Authorization", f"Bearer {RUN_TOKEN}"),
        ("X-Trace", "kept"),
    ]
    assert sent.header_values("host") == [GATEWAY_HOST]
    # The nearest accepted: ordinary headers that only look alike pass.
    await _relayed(h, h.relay_request(headers=[("X-Forwarded", "1"), ("x-hostname", "box")]))
    assert [n for n, _ in h.gateway.requests[-1].headers] == [
        "Host",
        "Authorization",
        "X-Forwarded",
        "x-hostname",
    ]


@pytest.mark.parametrize(
    "header",
    [
        ("x-a", "v\r\nOAF-On-Behalf-Of: hash-PLANTED"),
        ("x-a", "v\n"),
        ("x-a", "v\r"),
        ("x-a\r\nOAF-Service-Token", "svc-PLANTED"),
    ],
)
async def test_both_listeners_refuse_cr_or_lf_in_a_header_with_403(
    h: Harness, header: tuple[str, str]
) -> None:
    await _refused(h, h.request(headers=[header]), "broker.request_form_refused")
    await _relay_refused(h, h.relay_request(headers=[header]))
    await _accepted(h, h.request(headers=[("x-a", "v")]))
    await _relayed(h, h.relay_request(headers=[("x-a", "v")]))


async def test_box_set_on_behalf_of_never_reaches_the_gateway(h: Harness) -> None:
    # Phase 2 amendment 1: the one header a box would forge to act as someone else.
    await _relayed(h, h.relay_request(headers=[("OAF-On-Behalf-Of", "hash-PLANTED-victim")]))
    sent = h.gateway.requests[-1]
    assert sent.header_values("oaf-on-behalf-of") == []
    assert all("hash-PLANTED-victim" not in v for _, v in sent.headers)
    await _relayed(h, h.relay_request(headers=[("x-on-behalf-of", "ordinary")]))
    assert h.gateway.requests[-1].header_values("x-on-behalf-of") == ["ordinary"]


async def test_relay_returns_redirect_unfollowed(h: Harness) -> None:
    h.gateway.response = UpstreamResponse(302, (("Location", "http://10.0.0.5/internal"),), b"")
    response = await h.broker.relay(h.relay_request("/v1/runs", method="GET"))
    assert response.status == 302 and response.code is None
    assert response.header_values("location") == ["http://10.0.0.5/internal"]
    assert len(h.gateway.requests) == 1
    # The box that follows it meets the same rules.
    await _relay_refused(h, h.relay_request("http://10.0.0.5/internal", method="GET"))
    assert len(h.gateway.requests) == 1


async def test_relay_records_no_token(h: Harness) -> None:
    token = h.token.get_secret_value()
    await _relayed(h, h.relay_request(f"/v1/runs/{RUN_TOKEN}?k=planted-value"))
    await h.broker.relay(h.relay_request(headers=[("x-api-key", token)]))
    texts = [repr(h.broker.relay_calls)] + [c.model_dump_json() for c in h.broker.relay_calls]
    for text in texts:
        for value in (token, RUN_TOKEN, "planted-value"):
            assert value not in text, (value, text)


async def test_relay_needs_a_gateway() -> None:
    broker = FakeBroker(FakeIdentity(), FakeVault())
    request = BrokerRequest(method="GET", target="/v1/runs", source=BOX)
    with pytest.raises(RuntimeError):
        await broker.relay(request)


# --- the M01 stand-in and fail_next -----------------------------------------------------------


async def test_token_issued_bound_and_revoked_only_for_own_run(h: Harness) -> None:
    other = new_id("run")
    for call in (
        h.broker.issue_broker_token(h.run, other),
        h.broker.bind_broker_token(h.run, other, BOX),
        h.broker.revoke_broker_tokens(h.run, other),
    ):
        with pytest.raises(ApiError) as caught:
            await call
        assert caught.value.code == "auth.forbidden"
    session = h.run.model_copy(update={"credential": "session"})
    with pytest.raises(ApiError) as caught:
        await h.broker.issue_broker_token(session, h.run_id)
    assert caught.value.code == "auth.credential_kind_not_accepted"
    await _accepted(h, h.request())


@pytest.mark.parametrize(
    "code",
    [
        "broker.max_spend_reached",
        "broker.connection_needs_attention",
        "broker.upstream_unreachable",
        "broker.rate_limited",
    ],
)
async def test_fail_next_only_codes_reached_once_before_body_or_upstream(
    h: Harness, code: str
) -> None:
    await _accepted(h, h.request())
    assert all(c.code != code for c in h.broker.calls)
    h.broker.fail_next("handle", code)
    await _refused(h, h.request(), code)
    await _accepted(h, h.request())


async def test_fail_next_does_not_jump_a_refusal(h: Harness) -> None:
    h.broker.fail_next("handle", "broker.max_spend_reached")
    await _refused(h, h.request(token=""), "broker.token_invalid")
    await _refused(h, h.request(), "broker.max_spend_reached")


def test_fail_next_refuses_unknown_codes_and_operations() -> None:
    broker = FakeBroker(FakeIdentity(), FakeVault())
    with pytest.raises(ValueError):
        broker.fail_next("handle", "not.a_code")
    with pytest.raises(ValueError):
        broker.fail_next("start_box", "broker.rate_limited")


def test_route_rules() -> None:
    async def up(request: UpstreamRequest) -> UpstreamResponse:
        return UpstreamResponse(200)

    with pytest.raises(ValueError):
        BrokerRoute("a/b", up, provider_id="prv_1")
    with pytest.raises(ValueError):
        BrokerRoute("a", up, provider_id="prv_1", connection_id="con_1")
    with pytest.raises(ValueError):
        BrokerRoute("a", up)  # credential_free with an injection header
    with pytest.raises(ValueError):
        BrokerRoute("a", up, provider_id="prv_1", inject_header=None)
    with pytest.raises(ValueError):
        BrokerRoute("a", up, provider_id="prv_1", inject_format="Bearer")
    assert BrokerRoute("a", up, inject_header=None).kind == "credential_free"


# --- the run's step count across boxes (oaf-kernel#179) ------------------------------------------


def _reopen(
    h: Harness, *, max_steps: int | None, model_calls_used: int = 0, input_seq: int | None = None
) -> None:
    """A new box of the same run in this broker: ``open_run`` again with the box's spec values."""
    h.broker.open_run(
        h.run,
        [
            RouteBinding(route="llm", provider_id="prv_sink"),
            RouteBinding(route="gh", connection_id="con_gh"),
        ],
        credential_free=["docs"],
        max_steps=max_steps,
        model_calls_used=model_calls_used,
        input_seq=input_seq,
    )


async def test_a_run_that_used_every_step_gets_no_provider_call_and_no_key(h: Harness) -> None:
    _reopen(h, max_steps=2, model_calls_used=2)
    await _refused(h, h.request(), "broker.max_steps_reached")
    assert h.sink.requests == []
    assert all(call.injected is None for call in h.broker.calls)
    # Connection and credential-free routes are not model calls.
    await _accepted(h, h.request("/c/gh/v1/repos", method="GET"))
    await _accepted(h, h.request("/c/docs/v1/x", method="GET"))
    assert h.broker.steps_used(TENANT, h.run_id) == 2


async def test_the_step_count_starts_from_model_calls_used(h: Harness) -> None:
    _reopen(h, max_steps=3, model_calls_used=1)
    await _accepted(h, h.request())
    await _accepted(h, h.request())
    await _refused(h, h.request(), "broker.max_steps_reached")
    assert (len(h.sink.requests), h.broker.steps_used(TENANT, h.run_id)) == (2, 3)


async def test_a_new_box_keeps_the_larger_of_the_broker_s_count_and_m9_s(h: Harness) -> None:
    """Calls a box made without reporting them are in the broker's count and not in M9's: a new
    box of the run in the same broker never starts below what the broker already let out."""
    _reopen(h, max_steps=3)
    await _accepted(h, h.request())
    await _accepted(h, h.request())
    _reopen(h, max_steps=3, model_calls_used=0)  # M9 saw none of the two
    await _accepted(h, h.request())
    await _refused(h, h.request(), "broker.max_steps_reached")
    _reopen(h, max_steps=5, model_calls_used=4)  # M9's count is now the larger
    await _accepted(h, h.request())
    await _refused(h, h.request(), "broker.max_steps_reached")


async def test_a_step_is_taken_before_the_call_and_not_given_back(h: Harness) -> None:
    _reopen(h, max_steps=2)
    h.broker.fail_next("handle", "broker.upstream_unreachable")
    await _refused(h, h.request(), "broker.upstream_unreachable")
    await _accepted(h, h.request())
    await _refused(h, h.request(), "broker.max_steps_reached")


async def test_a_run_with_no_step_limit_is_not_counted_against_one(h: Harness) -> None:
    for _ in range(5):
        await _accepted(h, h.request())
    _reopen(h, max_steps=None, model_calls_used=10_000)
    await _accepted(h, h.request())


async def test_the_step_refusal_comes_after_the_earlier_refusals(h: Harness) -> None:
    _reopen(h, max_steps=1, model_calls_used=1)
    await _refused(h, h.request(token=""), "broker.token_invalid")
    await _refused(h, h.request(method="DELETE"), "broker.path_refused")
    await _refused(h, h.request(), "broker.max_steps_reached")


async def test_open_run_refuses_a_negative_count_or_a_zero_limit(h: Harness) -> None:
    with pytest.raises(ValueError, match="never negative"):
        h.broker.open_run(h.run, max_steps=3, model_calls_used=-1)
    with pytest.raises(ValueError, match="at least 1"):
        h.broker.open_run(h.run, max_steps=0)
    await _accepted(h, h.request())  # neither refusal replaced the run's routes


async def test_a_run_at_its_spend_limit_gets_no_fresh_budget_in_a_new_box(h: Harness) -> None:
    """Reopening the run (a new box in the same broker) keeps its running cost and call cost: a
    run that reached ``max_spend`` is still refused, and one under it keeps what it spent."""
    routes = [
        RouteBinding(route="llm", provider_id="prv_sink"),
        RouteBinding(route="gh", connection_id="con_gh"),
    ]
    h.broker.open_run(h.run, routes, credential_free=["docs"], max_spend=Decimal("0.05"))
    h.broker.set_call_cost(TENANT, h.run_id, Decimal("0.03"))
    await _accepted(h, h.request())
    await _accepted(h, h.request())  # 0.06: the limit is reached
    await _refused(h, h.request(), "broker.max_spend_reached")

    h.broker.open_run(h.run, routes, credential_free=["docs"], max_spend=Decimal("0.05"))
    assert h.broker.running_cost(TENANT, h.run_id) == Decimal("0.06")
    for _ in range(2):
        await _refused(h, h.request(), "broker.max_spend_reached")
    assert len(h.sink.requests) == 2
    # Spend is LLM spend: the connection route still answers after the reopen.
    await _accepted(h, h.request("/c/gh/v1/repos", method="GET"))

    # Under the limit, the reopened run keeps its cost per call too: one more call reaches it.
    h.broker.open_run(h.run, routes, credential_free=["docs"], max_spend=Decimal("0.08"))
    await _accepted(h, h.request())  # 0.09
    await _refused(h, h.request(), "broker.max_spend_reached")


# --- oaf-runner#94: a long-lived run's steps are per input ---------------------------------------


async def test_begin_input_restarts_the_count_for_a_greater_input_only(h: Harness) -> None:
    _reopen(h, max_steps=1, input_seq=1)
    await _accepted(h, h.request())
    await _refused(h, h.request(), "broker.max_steps_reached")
    for not_newer in (1, 1):
        h.broker.begin_input(TENANT, h.run_id, not_newer)
        await _refused(h, h.request(), "broker.max_steps_reached")
    h.broker.begin_input(TENANT, h.run_id, 2)
    assert (h.broker.steps_used(TENANT, h.run_id), h.broker.current_input(TENANT, h.run_id)) == (
        0,
        2,
    )
    await _accepted(h, h.request())
    h.broker.begin_input(TENANT, h.run_id, 2)  # a repeat: no second budget
    await _refused(h, h.request(), "broker.max_steps_reached")
    with pytest.raises(ValueError, match="at least 1"):
        h.broker.begin_input(TENANT, h.run_id, 0)


async def test_a_reopen_applies_the_per_input_rule(h: Harness) -> None:
    _reopen(h, max_steps=3, input_seq=2, model_calls_used=1)
    await _accepted(h, h.request())
    _reopen(h, max_steps=3, input_seq=2, model_calls_used=0)  # same input: the larger, 2
    assert h.broker.steps_used(TENANT, h.run_id) == 2
    _reopen(h, max_steps=3, input_seq=1, model_calls_used=0)  # smaller: held count and input
    assert (h.broker.steps_used(TENANT, h.run_id), h.broker.current_input(TENANT, h.run_id)) == (
        2,
        2,
    )
    _reopen(h, max_steps=3, input_seq=5, model_calls_used=1)  # greater: M9's count for it
    assert (h.broker.steps_used(TENANT, h.run_id), h.broker.current_input(TENANT, h.run_id)) == (
        1,
        5,
    )
    _reopen(h, max_steps=3, model_calls_used=0)  # no input named: counts as 0, the smaller
    assert h.broker.current_input(TENANT, h.run_id) == 5
    with pytest.raises(ValueError, match="at least 1"):
        _reopen(h, max_steps=3, input_seq=0)


async def test_begin_input_carries_m9_s_count_and_never_discards_the_broker_s(h: Harness) -> None:
    _reopen(h, max_steps=3, input_seq=1)
    h.broker.begin_input(TENANT, h.run_id, 2, 2)  # a greater input: M9's count for it
    assert h.broker.steps_used(TENANT, h.run_id) == 2
    await _accepted(h, h.request())
    await _refused(h, h.request(), "broker.max_steps_reached")
    h.broker.begin_input(TENANT, h.run_id, 2, 0)  # a retry with a smaller count: the larger stays
    assert h.broker.steps_used(TENANT, h.run_id) == 3
    with pytest.raises(ValueError, match="never negative"):
        h.broker.begin_input(TENANT, h.run_id, 3, -1)
