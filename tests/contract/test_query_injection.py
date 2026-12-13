# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""A connection's secret in the query string (oaf-kernel#42): what the models admit. What the
broker does with one is the M10 suite's
``test_query_injection_adds_the_secret_to_the_query_alone``."""

from typing import Any

import pytest
from pydantic import ValidationError

from oaf_kernel.contracts.m05_tools import McpServerRoute, RouteSpec
from oaf_kernel.contracts.m10_runner import (
    AllowedRequest,
    OutboundRequest,
    UpstreamRoute,
    encode_injection,
    injected_secret_forms,
    query_with_secret,
    redact_stream,
)

SECRET = "planted-query-secret"
SEARCH = AllowedRequest(method="GET", path="/search.json", query_keys=frozenset({"q"}))


def _route(**changes: Any) -> UpstreamRoute:
    fields: dict[str, Any] = {
        "kind": "connection",
        "base_url": "https://search.example",
        "inject_header": "api_key",
        "inject_encoding": "query",
        "auth": "api_key",
        "allowed": (SEARCH,),
    }
    return UpstreamRoute(**(fields | changes))


def _spec(**changes: Any) -> RouteSpec:
    fields: dict[str, Any] = {
        "route": "conn_1.search",
        "connection_id": "conn_1",
        "template": "search",
        "delivery": "brokered",
        "base_url": "https://search.example",
        "inject_header": "api_key",
        "inject_encoding": "query",
        "secret_id": "sec_1",
        "secret_field": "api_key",
        "auth": "api_key",
        "allowed": (SEARCH,),
    }
    return RouteSpec(**(fields | changes))


@pytest.mark.parametrize("build", [_route, _spec])
@pytest.mark.parametrize(
    "changes",
    [
        {"inject_header": "api key"},
        {"inject_header": "api_key&x"},
        {"inject_scheme": "Bearer"},
        {"allowed": (AllowedRequest(method="GET", path="/", query_keys=frozenset({"API_Key"})),)},
        {"allowed": (AllowedRequest(method="GET", path="/", query_fixed=(("api_key", "x"),)),)},
    ],
)
def test_a_query_injection_is_refused_when_it_is_not_one_plain_parameter_of_its_own(
    build: Any, changes: dict[str, Any]
) -> None:
    build()  # the control
    with pytest.raises(ValidationError):
        build(**changes)


def test_only_a_connection_route_puts_its_secret_in_the_query() -> None:
    with pytest.raises(ValidationError):
        _route(kind="provider", auth=None, allowed=None)
    with pytest.raises(ValidationError):
        McpServerRoute(
            server_id="mcp_" + "0" * 32,
            base_url="https://mcp.example/mcp",
            inject_header="api_key",
            inject_encoding="query",
            secret_field="api_key",
        )


def test_a_spec_keeps_the_query_injection_on_its_broker_route() -> None:
    assert _spec().upstream_route() == _route()


def test_a_query_secret_is_never_a_header_value() -> None:
    with pytest.raises(ValueError, match="no header value"):
        encode_injection(_route(), SECRET)


@pytest.mark.parametrize(
    ("query", "sent"),
    [
        (None, "api_key=a%26b%3Dc%2Bd"),
        ("", "api_key=a%26b%3Dc%2Bd"),
        ("q=x%20y", "q=x%20y&api_key=a%26b%3Dc%2Bd"),
    ],
)
def test_the_secret_is_encoded_after_the_requests_own_query(query: str | None, sent: str) -> None:
    assert query_with_secret(query, "api_key", "a&b=c+d") == sent


def test_an_echo_of_the_encoded_secret_is_redacted() -> None:
    secret = "ab+c/d=="
    echoed = f"next=/search?{query_with_secret('q=1', 'api_key', secret)}".encode()
    assert b"ab%2Bc%2Fd%3D%3D" in echoed
    shown = b"".join(redact_stream([echoed], injected_secret_forms(secret)))
    assert b"ab%2Bc" not in shown and shown.startswith(b"next=/search?q=1&api_key=")


def _test_request(**changes: Any) -> OutboundRequest:
    fields: dict[str, Any] = {
        "method": "GET",
        "url": "https://search.example/account.json?x=1",
        "route_kind": "key_test",
        "injected_query": {"api_key": SECRET},
    }
    return OutboundRequest(**(fields | changes))


@pytest.mark.parametrize(
    "changes",
    [
        {"route_kind": "watcher"},
        {"route_kind": "oauth", "method": "POST"},
        {"injected_query": {"api_key": SECRET, "other": SECRET}},
        {"injected_query": {"api key": SECRET}},
        {"injected_query": {"api_key": ""}},
        {"url": "https://search.example/account.json?API_key=1"},
    ],
)
def test_a_key_test_carries_one_secret_in_its_query_and_no_other_request_does(
    changes: dict[str, Any],
) -> None:
    _test_request()  # the control
    with pytest.raises(ValidationError) as refused:
        _test_request(**changes)
    assert SECRET not in str(refused.value)


def test_a_request_without_a_query_secret_is_written_as_before() -> None:
    assert "injected_query" not in _test_request(injected_query={}).model_dump()
    assert SECRET not in repr(_test_request())
