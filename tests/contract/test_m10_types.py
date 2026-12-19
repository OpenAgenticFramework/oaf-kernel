# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""M10 phase 1 types: ``OutboundRequest``, ``OutboundResponse``, the allowlist entry, the messages.

Expected values are typed from ``M10-runner.md`` section 2, *``proxy_fetch`` in phase 1* (ruled
2026-11-02) in the glue repository, **not** imported from the module under test: a test whose
numbers come from the constants it checks agrees with whatever those constants become.

Each refusal is paired with the nearest accepted input, so a validator that refuses everything (or
nothing) fails here rather than passing half the file.
"""

import asyncio
import base64
import json
from typing import Any, get_args

import httpx
import pytest
from pydantic import SecretStr, ValidationError

from oaf_kernel.contracts import m10_runner
from oaf_kernel.contracts.m07_engines import EngineRunSpec
from oaf_kernel.contracts.m10_runner import (
    FETCH_ROUTE_OWNERS,
    ID_PLACEHOLDER,
    NUMBER_PLACEHOLDER,
    AllowedRequest,
    BoxSpec,
    EgressAllowlist,
    EgressAllowlistEntry,
    FetchRouteKind,
    Limits,
    OutboundRequest,
    OutboundResponse,
    ResolvedBoxSpec,
    RouteKind,
    RunnerInternalV1,
    allowed_path_matches,
    credential_free_hosts_admitted,
    free_route_host,
    free_route_redirect_target,
    id_segment_valid,
)
from oaf_kernel.errors import load_messages
from oaf_kernel.internal import internal_client

TENANT = "ten_" + "a" * 32


def _req(**overrides: Any) -> OutboundRequest:
    fields: dict[str, Any] = {
        "method": "GET",
        "url": "https://api.example.com/v1/models",
        "route_kind": "key_test",
    }
    fields.update(overrides)
    return OutboundRequest.model_validate(fields)


def _refused(**overrides: Any) -> None:
    with pytest.raises(ValidationError):
        _req(**overrides)


# ---------------------------------------------------------------- the literals


def test_phase_4_admits_key_test_watcher_oauth_and_chat_delivery() -> None:
    """Phase 1's ``key_test``, phase 2's ``watcher`` (M10 *Phase 2 amendments (2026-11-16)*,
    oaf-runner#4), phase 3's ``oauth``, the token refresh (oaf-kernel#187), and phase 4's
    ``chat_delivery`` (oaf-kernel#231); the later kinds are still refused, and so is a broker
    route kind."""
    assert set(get_args(FetchRouteKind)) == {"key_test", "watcher", "oauth", "chat_delivery"}
    _req(route_kind="watcher")
    _req(route_kind="oauth", method="POST", body=base64.b64encode(b"grant_type=x").decode())
    _req(route_kind="chat_delivery", method="POST", body=base64.b64encode(b"{}").decode())
    for later in ("mcp", "webhook_delivery", "mint", "provider", "oauth_refresh"):
        _refused(route_kind=later)


def test_each_route_kind_has_one_owning_caller_and_its_kinds() -> None:
    """Rule 10, typed from the contract: ``key_test`` from ``api`` under ``session`` or
    ``api_key``; ``watcher`` from ``triggers`` under ``job`` (a poll) or ``session``, ``api_key``
    and ``run`` (a sample fetch, OpenAgenticFramework#612); ``oauth`` from ``api`` under
    ``job`` (oaf-kernel#187); ``chat_delivery`` from ``api`` under ``run`` only (oaf-kernel#231).
    Every fetch route kind has a row, and the operation admits exactly the union of the rows, so
    neither can drift alone."""
    assert dict(FETCH_ROUTE_OWNERS) == {
        "key_test": ("api", frozenset({"session", "api_key"})),
        "watcher": ("triggers", frozenset({"job", "session", "api_key", "run"})),
        "oauth": ("api", frozenset({"job"})),
        "chat_delivery": ("api", frozenset({"run"})),
    }
    assert set(FETCH_ROUTE_OWNERS) == set(get_args(FetchRouteKind))
    spec = RunnerInternalV1.proxy_fetch.__oaf_operation__  # type: ignore[attr-defined]
    assert spec.callers == {caller for caller, _ in FETCH_ROUTE_OWNERS.values()}
    assert spec.kinds == frozenset().union(*(kinds for _, kinds in FETCH_ROUTE_OWNERS.values()))


def test_an_oauth_refresh_is_a_post_with_no_redirect_and_a_hidden_body() -> None:
    """oaf-kernel#187: route kind ``oauth`` is one POST that follows no redirect (the callee reads
    ``NO_REDIRECT_ROUTE_KINDS``), and the form it carries, which holds the refresh token, never
    appears in the request's repr or in a refusal's text."""
    assert m10_runner.NO_REDIRECT_ROUTE_KINDS == frozenset({"oauth", "chat_delivery"})
    form = base64.b64encode(b"grant_type=refresh_token&refresh_token=planted-refresh").decode()
    ok = _req(route_kind="oauth", method="POST", body=form)
    assert "planted-refresh" not in repr(ok) and "planted-refresh" not in str(ok)
    for method in ("GET", "HEAD", "PUT", "PATCH", "DELETE"):
        body = form if method in ("PUT", "PATCH") else None
        with pytest.raises(ValidationError) as refused:
            _req(route_kind="oauth", method=method, body=body)
        assert "planted-refresh" not in str(refused.value)
    # Another route kind keeps its six methods.
    for method in ("GET", "DELETE"):
        _req(route_kind="key_test", method=method)


@pytest.mark.parametrize(
    "extra",
    [
        {"route_kind": "oauth", "method": "GET", "body": None},  # the model validator's refusal
        {"route_kind": "oauth", "method": "DELETE", "body": None},
        {"route_kind": "key_test", "method": "GET"},  # a body on a GET
        {"route_kind": "oauth", "method": "POST", "url": "ftp://a.example/t"},  # a field's
        {"route_kind": "oauth", "method": "POST", "headers": {"cookie": "x"}},
        {"route_kind": "oauth", "method": "POST", "mode": "x"},  # an extra field
    ],
)
def test_no_validation_error_of_a_request_carries_its_body(extra: dict[str, Any]) -> None:
    """Review round 1 (oaf-kernel#187): ``hide_input_in_errors`` hides the input from ``str`` only,
    while ``errors()`` and ``json()`` carried a model validator's whole input, base64 body included.
    Neither the planted token nor its base64 form appears anywhere in the error."""
    token = "planted-refresh-token-r1"
    form = f"grant_type=refresh_token&refresh_token={token}".encode()
    encoded = base64.b64encode(form).decode()
    secret = "Basic cGxhbnRlZC1jbGllbnQtc2VjcmV0"
    fields: dict[str, Any] = {
        "url": "https://oauth.example.test/token",
        "body": encoded,
        "injected_headers": {"authorization": secret},
    }
    fields.update(extra)
    if fields.get("body") is None:
        # The token is still in the request, in the one header that carries a secret.
        fields.pop("body")
    with pytest.raises(ValidationError) as refused:
        OutboundRequest.model_validate(fields)
    error = refused.value
    for text in (str(error), repr(error), str(error.errors()), error.json()):
        for planted in (token, encoded, secret, "cGxhbnRlZC1jbGllbnQtc2VjcmV0"):
            assert planted not in text
    assert error.errors()[0]["msg"]  # the rule is still named


def test_no_validation_error_of_an_exchange_carries_its_body() -> None:
    from oaf_kernel.contracts.m10_runner import OAuthExchangeRequest

    token = "planted-auth-code-r1"
    encoded = base64.b64encode(f"code={token}".encode()).decode()
    for bad in ({"flow_id": "bad"}, {"method": "GET"}, {"headers": {"x-other": "1"}}):
        with pytest.raises(ValidationError) as refused:
            OAuthExchangeRequest.model_validate(
                {"flow_id": "oaf_" + "0" * 32, "token_url": "https://a.example/t", "body": encoded}
                | bad
            )
        error = refused.value
        for text in (str(error), repr(error), str(error.errors()), error.json()):
            assert token not in text and encoded not in text


@pytest.mark.parametrize(
    "body", ["cGxhbnRlZC1ib2R5Z", "cGxhbnRlZC1ib2R5X3Rva2Vu=x", "cGxhbnRlZC1ib2R5X3Rva2V"]
)
def test_malformed_base64_is_a_refusal_with_no_body_on_both_models(body: str) -> None:
    """Review round 2 (oaf-kernel#187): pydantic's ``base64_decode`` error cannot be rebuilt by its
    type name, so the input-dropping wrapper raised ``KeyError`` (a 500, not a 422). Both models now
    answer a ``ValidationError`` of that type, with no input and the body nowhere in it."""
    from oaf_kernel.contracts.m10_runner import OAuthExchangeRequest

    outbound = {"method": "POST", "url": "https://a.example/t", "route_kind": "oauth"}
    exchange = {"flow_id": "oaf_" + "0" * 32, "token_url": "https://a.example/t"}
    for model, fields in ((OutboundRequest, outbound), (OAuthExchangeRequest, exchange)):
        with pytest.raises(ValidationError) as refused:
            model.model_validate({**fields, "body": body})
        error = refused.value
        [line] = error.errors()
        assert (line["type"], line["loc"], line["input"]) == ("base64_decode", ("body",), None)
        assert line["msg"]
        for text in (str(error), repr(error), str(error.errors()), error.json()):
            assert body not in text, (model.__name__, body)
        # The same through JSON, as the listener validates a request body.
        with pytest.raises(ValidationError):
            model.model_validate_json(json.dumps({**fields, "body": body}))


def test_allowlist_route_kinds_are_section_1_s_ten() -> None:
    # The tenth, ``mail``, amended 2026-11-20 (OpenAgenticFramework#382): a broker kind only.
    assert set(get_args(RouteKind)) == {
        "provider",
        "connection",
        "credential_free",
        "key_test",
        "watcher",
        "mcp",
        "oauth",
        "webhook_delivery",
        "chat_delivery",
        "mail",
    }


def test_methods_are_the_contract_s_six() -> None:
    for method in ("GET", "HEAD", "POST", "PUT", "PATCH", "DELETE"):
        _req(method=method)
    for method in ("CONNECT", "TRACE", "OPTIONS", "get"):
        _refused(method=method)


def test_there_is_no_mode_field() -> None:
    """``oauth_exchange`` takes no credential, so it will be its own operation (ADR 0020
    point 2)."""
    _refused(mode="oauth_exchange")
    _refused(mode="default")


# ---------------------------------------------------------------- rule 1: the URL


@pytest.mark.parametrize(
    "url",
    [
        "https://api.example.com/v1/models",
        "http://ollama.internal.example:11434/api/tags",
        "https://10.0.0.5/v1/models",  # an IP literal is valid; the callee refuses it at resolve
        "http://127.0.0.1/",  # likewise: refused as egress.unreachable, never at validation
        "https://[2001:db8::1]:8443/x?y=1",
        "https://xn--bcher-kva.example/",
    ],
)
def test_valid_urls_are_accepted(url: str) -> None:
    assert _req(url=url).url == url


@pytest.mark.parametrize(
    "url",
    [
        "ftp://example.com/",
        "file:///etc/passwd",
        "gopher://example.com/",
        "//example.com/x",
        "https:///nohost",
        "https://user:pass@example.com/",
        "https://user@example.com/",
        "https://example.com/#frag",
        "https://example.com/#",
        "https://example.com\\@10.0.0.1/",
        "https://exa mple.com/",
        "https://bücher.example/",
        "https://example.com/\n",
        "https://example.com:0/",
        "https://example.com:65536/",
        "https://example.com:port/",
    ],
)
def test_invalid_urls_are_refused(url: str) -> None:
    _refused(url=url)


def test_url_length_cap_is_2048() -> None:
    base = "https://example.com/"
    _req(url=base + "a" * (2048 - len(base)))
    _refused(url=base + "a" * (2049 - len(base)))


# ---------------------------------------------------------------- rules 2-4: headers


def test_credentials_are_accepted_only_as_injected() -> None:
    for name in ("Authorization", "cookie", "PROXY-AUTHORIZATION"):
        _refused(headers={name: "x"})
        req = _req(injected_headers={name: "x"})
        assert req.injected_headers[name].get_secret_value() == "x"
    # an ordinary credential header such as x-api-key is the caller's to mark; injected is right
    _req(injected_headers={"x-api-key": "sk-1"}, headers={"anthropic-version": "2023-06-01"})


@pytest.mark.parametrize(
    "name",
    [
        "Host",
        "Accept-Encoding",
        "content-length",
        "Transfer-Encoding",
        "connection",
        "keep-alive",
        "upgrade",
        "TE",
        "trailer",
        "expect",
        "proxy-connection",
        "Proxy-Foo",
    ],
)
def test_proxy_owned_headers_are_refused_in_both_fields(name: str) -> None:
    _refused(headers={name: "x"})
    _refused(injected_headers={name: "x"})


def test_a_name_in_both_fields_or_repeated_by_case_is_refused() -> None:
    _refused(headers={"x-a": "1"}, injected_headers={"X-A": "2"})
    _refused(headers={"x-a": "1", "X-A": "2"})
    _refused(injected_headers={"x-api-key": "1", "X-Api-Key": "2"})
    _req(headers={"x-a": "1"}, injected_headers={"x-b": "2"})


@pytest.mark.parametrize(
    "value", ["a\rb", "a\nb", "a\x00b", "v\r\nX-Injected: 1", "a\x7fb", "a\x1bb", "é"]
)
def test_header_values_outside_visible_ascii_space_and_tab_are_refused(value: str) -> None:
    _refused(headers={"x-a": value})
    _refused(injected_headers={"x-a": value})


def test_header_values_may_hold_space_tab_and_every_visible_character() -> None:
    _req(headers={"x-a": "".join(chr(c) for c in range(0x20, 0x7F)) + "\t"})


def test_a_refused_injected_value_never_appears_in_the_error() -> None:
    """A key pasted with a trailing newline is refused, and neither the exception text (what a
    caller logs) nor the error list the listener puts in a 422 holds the key."""
    key = "sk-PLANTED-SECRET-9"
    with pytest.raises(ValidationError) as caught:
        _req(injected_headers={"x-api-key": key + "\n"})
    assert key not in str(caught.value)
    assert key not in repr(caught.value.errors(include_input=False, include_url=False))
    assert key not in json.dumps(
        [{"loc": e["loc"], "msg": e["msg"], "type": e["type"]} for e in caught.value.errors()],
        default=str,
    )


@pytest.mark.parametrize(
    "name",
    [
        "x-api-key",
        "api-key",
        "X-Goog-Api-Key",
        "x-auth-token",
        "x-session",
        "x-secret",
        "set-cookie2",
    ],
)
def test_credential_like_names_are_accepted_only_as_injected(name: str) -> None:
    _refused(headers={name: "x"})
    _req(injected_headers={name: "x"})


@pytest.mark.parametrize("name", ["", "a b", "a:b", "é", "a\r", "(x)"])
def test_header_names_are_tokens(name: str) -> None:
    _refused(headers={name: "x"})


def test_header_size_caps() -> None:
    _req(headers={"x" * 64: "v"})
    _refused(headers={"x" * 65: "v"})
    _req(headers={"x-a": "v" * 8192})
    _refused(headers={"x-a": "v" * 8193})
    _req(headers={f"x-{i}": "v" for i in range(32)})
    _refused(headers={f"x-{i}": "v" for i in range(33)})
    _refused(
        headers={f"x-{i}": "v" for i in range(16)},
        injected_headers={f"y-{i}": "v" for i in range(17)},
    )
    # 16,384 bytes of names and values together: two headers of 8,192 bytes of value each overflow
    _refused(headers={"a": "v" * 8191, "b": "v" * 8191, "c": "v" * 2})
    _req(headers={"a": "v" * 8191, "b": "v" * 8191})


# ---------------------------------------------------------------- rule 5: the body


def test_body_only_on_post_put_patch() -> None:
    for method in ("POST", "PUT", "PATCH"):
        assert bytes(_req(method=method, body=base64.b64encode(b"{}")).body or b"") == b"{}"
    for method in ("GET", "HEAD", "DELETE"):
        _refused(method=method, body=base64.b64encode(b"{}"))


def test_body_cap_is_262144_bytes_decoded() -> None:
    _req(method="POST", body=base64.b64encode(b"\x00" * 262_144))
    _refused(method="POST", body=base64.b64encode(b"\x00" * 262_145))


# ---------------------------------------------------------------- the wire


def _sent(request: OutboundRequest, reply: dict[str, Any]) -> tuple[dict[str, Any], int]:
    captured: dict[str, Any] = {}

    def respond(http_request: httpx.Request) -> httpx.Response:
        captured["body"] = json.loads(http_request.content)
        captured["size"] = len(http_request.content)
        return httpx.Response(200, json=reply)

    client = internal_client(
        RunnerInternalV1,
        "http://runner",
        SecretStr("svc-token-probe"),
        transport=httpx.MockTransport(respond),
    )
    asyncio.run(client.proxy_fetch(request))  # type: ignore[attr-defined]
    return captured["body"], captured["size"]


def test_injected_secret_and_binary_body_cross_the_wire_intact() -> None:
    """``returns_secret=True`` is what makes the adapter send the key, not ``**********``; and a
    body that is not UTF-8 survives as base64."""
    raw = bytes(range(256))
    request = _req(
        method="POST",
        injected_headers={"authorization": "Bearer sk-PLANTED-1"},
        body=base64.b64encode(raw),
    )
    body, _ = _sent(request, {"status": 200, "headers": {}, "body": ""})
    assert body["injected_headers"] == {"authorization": "Bearer sk-PLANTED-1"}
    assert base64.b64decode(body["body"]) == raw


def test_the_largest_valid_request_fits_the_operation_s_body_cap() -> None:
    """Every request the model admits must be deliverable: 262,144 bytes of body as base64 plus
    16,384 bytes of headers, under the 524,288-byte cap the operation declares."""
    request = _req(
        method="POST",
        url="https://example.com/" + "a" * (2048 - 20),
        headers={"a": '"' * 8191, "b": "\\" * 8191},  # each escapes to two bytes of JSON
        body=base64.b64encode(b"\xff" * 262_144),
    )
    _, size = _sent(request, {"status": 200, "headers": {}, "body": ""})
    assert size <= 524_288


# ---------------------------------------------------------------- the response


def test_response_carries_status_allowlisted_headers_and_body() -> None:
    resp = OutboundResponse.model_validate(
        {"status": 401, "headers": {"content-type": "application/json"}, "body": "e30="}
    )
    assert (resp.status, bytes(resp.body)) == (401, b"{}")
    assert set(OutboundResponse.model_fields) == {"status", "headers", "body"}


@pytest.mark.parametrize("name", ["set-cookie", "server", "x-request-id", "Content-Type"])
def test_response_headers_outside_the_allowlist_are_refused(name: str) -> None:
    with pytest.raises(ValidationError):
        OutboundResponse.model_validate({"status": 200, "headers": {name: "x"}})


def test_location_only_on_a_3xx() -> None:
    OutboundResponse.model_validate({"status": 307, "headers": {"location": "https://b.example/"}})
    with pytest.raises(ValidationError):
        OutboundResponse.model_validate({"status": 200, "headers": {"location": "https://b/"}})


def test_response_body_cap_and_status_range() -> None:
    OutboundResponse.model_validate({"status": 200, "body": base64.b64encode(b"a" * 4_194_304)})
    with pytest.raises(ValidationError):
        OutboundResponse.model_validate({"status": 200, "body": base64.b64encode(b"a" * 4_194_305)})
    for status in (99, 600):
        with pytest.raises(ValidationError):
            OutboundResponse.model_validate({"status": status})


def test_the_response_has_no_final_url_or_redirect_count() -> None:
    with pytest.raises(ValidationError):
        OutboundResponse.model_validate({"status": 200, "final_url": "https://x/"})


# ---------------------------------------------------------------- the limits as published


def test_published_limits_are_the_contract_s_numbers() -> None:
    assert (
        m10_runner.MAX_URL_CHARS,
        m10_runner.MAX_HEADERS,
        m10_runner.MAX_HEADER_NAME_CHARS,
        m10_runner.MAX_HEADER_VALUE_BYTES,
        m10_runner.MAX_HEADER_BYTES,
        m10_runner.MAX_REQUEST_BODY_BYTES,
        m10_runner.MAX_RESPONSE_BODY_BYTES,
        m10_runner.MAX_RESPONSE_HEADER_BYTES,
        m10_runner.MAX_REDIRECTS,
        m10_runner.CONNECT_TIMEOUT_S,
        m10_runner.FETCH_TIMEOUT_S,
        m10_runner.PROXY_FETCH_MAX_BODY_BYTES,
    ) == (2048, 32, 64, 8192, 16384, 262144, 4194304, 16384, 5, 5, 20, 524288)


# ---------------------------------------------------------------- the allowlist entry


def _entry(**overrides: Any) -> EgressAllowlistEntry:
    fields: dict[str, Any] = {
        "target": "10.0.0.5",
        "port": 11434,
        "tenants": [TENANT],
        "route_kinds": ["key_test", "provider"],
        "reason": "on-premises Ollama",
    }
    fields.update(overrides)
    return EgressAllowlistEntry.model_validate(fields)


def _entry_refused(**overrides: Any) -> None:
    with pytest.raises(ValidationError):
        _entry(**overrides)


@pytest.mark.parametrize(
    "target",
    [
        "10.0.0.5",
        "10.1.0.0/16",
        "172.16.0.0/12",
        "192.168.1.0/24",
        "100.64.0.0/16",
        "fd12:3456::1",
        "fd12::/16",
        "ollama.corp.example",
        "ollama",
    ],
)
def test_private_targets_and_host_names_are_admitted(target: str) -> None:
    assert _entry(target=target).target == target


@pytest.mark.parametrize(
    "target",
    [
        "127.0.0.1",
        "127.0.0.0/8",
        "169.254.169.254",
        "169.254.0.0/16",
        "0.0.0.0",
        "0.0.0.0/0",
        "224.0.0.1",
        "::1",
        "::",
        "fe80::1",
        "fec0::1",
        "ff02::1",
        "::ffff:10.0.0.5",
        "::ffff:127.0.0.1",
        "64:ff9b::a00:5",
        "2002:a00:5::1",
        "100.64.0.0/10",  # overlaps Alibaba's metadata address 100.100.100.200
        "100.100.100.200",
        "fd00::/8",  # overlaps AWS's IPv6 metadata address fd00:ec2::254
        "fd00:ec2::254",
        "fc00::/7",
        "8.8.8.8",  # public: needs no entry, and an entry would only widen a refusal list
        "10.0.0.0/7",  # wider than the private range
        "10.0.0.5/8",  # host bits set
        "Ollama.Corp.Example",
        "*.corp.example",
        "ollama.corp.example.",
        "10.0.0.300",
        "bücher.example",
        "http://10.0.0.5",
        "10.0.0.5:11434",
    ],
)
def test_other_targets_are_refused(target: str) -> None:
    _entry_refused(target=target)


def test_entry_port_tenants_kinds_and_reason() -> None:
    _entry(port=1)
    _entry(port=65535)
    for port in (0, 65536):
        _entry_refused(port=port)
    assert _entry(tenants="all").tenants == "all"
    for tenants in ([], ["ten_1"], [TENANT, TENANT], "some", ["all"]):
        _entry_refused(tenants=tenants)
    for kinds in ([], ["key_test", "key_test"], ["box"]):
        _entry_refused(route_kinds=kinds)
    _entry_refused(reason="")
    _entry_refused(reason="r" * 201)
    _entry(reason="r" * 200)
    _entry_refused(extra="x")


def test_allowlist_wraps_entries() -> None:
    doc = EgressAllowlist.model_validate({"entries": [_entry().model_dump()]})
    assert len(doc.entries) == 1


# ---------------------------------------------------------------- the messages


def test_the_two_messages_are_the_contract_s_text() -> None:
    en, es = load_messages("en"), load_messages("es")
    assert en["egress.unreachable"] == "The outside address could not be reached or is not allowed."
    assert es["egress.unreachable"] == (
        "No se pudo contactar la dirección externa o no está permitida."
    )
    assert en["egress.allowlist_entry_invalid"] == (
        "This allowlist entry is not a valid host, address range or port."
    )
    assert es["egress.allowlist_entry_invalid"] == (
        "Esta entrada de la lista permitida no es un host, rango de direcciones o puerto válido."
    )


# ---------------------------------------------------------------- boxes (oaf-kernel#81)
#
# Typed from M10-runner.md section 2 (*Models*, field rules ruled 2026-11-03 (run-ahead)) and
# section 5, in the glue repository; never imported from the module under test.

_TOKEN_VALUE = "planted-run-token-7f3a9c"


def _limits(**overrides: Any) -> dict[str, Any]:
    fields: dict[str, Any] = {"cpu": 1.0, "memory_mb": 1_024, "disk_mb": 2_048, "run_time_s": 3_600}
    fields.update(overrides)
    return fields


def _spec(**overrides: Any) -> Any:
    from oaf_kernel.contracts.m10_runner import BoxSpec

    fields: dict[str, Any] = {
        "run_id": "run_" + "b" * 32,
        "fencing": 1,
        "kind": "agent",
        "image": "ghcr.io/openagenticframework/oaf-agent:1.0.0",
        "limits": _limits(),
        "run_token": _TOKEN_VALUE,
    }
    fields.update(overrides)
    return BoxSpec.model_validate(fields)


def test_box_spec_run_token_never_in_repr_or_dump() -> None:
    spec = _spec()
    assert isinstance(spec.run_token, SecretStr)
    assert spec.run_token.get_secret_value() == _TOKEN_VALUE
    assert _TOKEN_VALUE not in repr(spec)
    assert _TOKEN_VALUE not in str(spec)
    assert _TOKEN_VALUE not in json.dumps(spec.model_dump(mode="json"))
    assert _TOKEN_VALUE not in spec.model_dump_json()
    # A refused spec's error text must not quote the input that carried the token.
    with pytest.raises(ValidationError) as refused:
        _spec(fencing=0)
    assert _TOKEN_VALUE not in str(refused.value)
    assert _TOKEN_VALUE not in repr(refused.value.errors())


def test_limits_refuse_zero_and_negative() -> None:
    from oaf_kernel.contracts.m10_runner import Limits

    Limits.model_validate(_limits())
    Limits.model_validate(_limits(cpu=0.25))
    for name in ("cpu", "memory_mb", "disk_mb", "run_time_s"):
        for bad in (0, -1):
            with pytest.raises(ValidationError):
                Limits.model_validate(_limits(**{name: bad}))
    with pytest.raises(ValidationError):
        Limits.model_validate(_limits(memory_mb=1.5))
    with pytest.raises(ValidationError):
        Limits.model_validate({**_limits(), "gpu": 1})
    # The spec's own integer fields follow the same rule.
    _spec(fencing=1, idle_pause_s=1, max_spend="0")
    for bad in ({"fencing": 0}, {"idle_pause_s": 0}, {"max_spend": "-0.01"}):
        with pytest.raises(ValidationError):
            _spec(**bad)


def test_box_status_and_backend_literals_are_the_contract_sets() -> None:
    from oaf_kernel.contracts.m10_runner import BoxBackend, BoxKind, BoxState, BoxStatus

    assert set(get_args(BoxStatus)) == {"creating", "running", "stopping", "gone"}
    assert set(get_args(BoxBackend)) == {"docker", "kubernetes", "remote", "fake"}
    assert set(get_args(BoxKind)) == {"agent", "engine_a", "workflow", "diagnostic", "system"}
    assert set(get_args(BoxState)) == {"started", "exited", "lost"}
    for kind in get_args(BoxKind):
        _spec(kind=kind)
    with pytest.raises(ValidationError):
        _spec(kind="builder")


def test_box_models_are_frozen_and_closed() -> None:
    from datetime import UTC, datetime

    from oaf_kernel.contracts.m10_runner import Box, ConnectionRef, PackagePin, RouteBinding

    box = Box.model_validate(
        {
            "id": "box_" + "c" * 32,
            "run_id": "run_" + "b" * 32,
            "fencing": 2,
            "backend": "docker",
            "runner_id": None,
            "status": "running",
            "created_at": datetime(2026, 11, 3, tzinfo=UTC),
        }
    )
    with pytest.raises(ValidationError):
        box.status = "gone"  # type: ignore[misc]
    with pytest.raises(ValidationError):
        Box.model_validate({**box.model_dump(), "status": "paused"})
    with pytest.raises(ValidationError):
        Box.model_validate({**box.model_dump(), "fencing": 0})
    ConnectionRef(connection_id="con_1", route=None)
    PackagePin(package="acme.tools", version="1.2.0", identity_digest=None)
    RouteBinding(route="openai", provider_id="prv_1")
    RouteBinding(route="github", connection_id="con_1")
    for bad in ({}, {"provider_id": "prv_1", "connection_id": "con_1"}):
        with pytest.raises(ValidationError):
            RouteBinding.model_validate({"route": "x", **bad})
    for model, fields in (
        (ConnectionRef, {"connection_id": "con_1", "route": None}),
        (PackagePin, {"package": "p", "version": "1", "identity_digest": None}),
        (RouteBinding, {"route": "x", "provider_id": "prv_1"}),
    ):
        with pytest.raises(ValidationError):
            model.model_validate({**fields, "extra": 1})


def test_boxes_protocol_has_the_section_2_operations() -> None:
    from oaf_kernel.contracts.m10_runner import Boxes

    names = {n for n in vars(Boxes) if not n.startswith("_")}
    assert names == {
        "start_box",
        "stop_box",
        "attach_box",
        "get_box",
        "snapshot_workspace",  # oaf-kernel#175
        "begin_input",  # oaf-runner#94
        "check_runner_labels",
    }


# (code, status, en, es), from M10-runner.md section 5. runner.* and runner_group.* are phase 6
# and are not catalogued (ruling G1); egress.* were added in phase 1.
SECTION_5_BOX_AND_BROKER: tuple[tuple[str, int, str, str], ...] = (
    ("box.not_found", 404, "Box not found.", "No se encontró el contenedor de la ejecución."),
    (
        "box.snapshot_failed",
        503,
        "The run's workspace could not be saved.",
        "No se pudo guardar el espacio de trabajo de la ejecución.",
    ),
    (
        "box.start_failed",
        503,
        "The run's box could not be started.",
        "No se pudo iniciar el contenedor de la ejecución.",
    ),
    (
        "box.image_not_allowed",
        400,
        "Only platform images can run in a box.",
        "Solo las imágenes de la plataforma pueden correr en un contenedor de ejecución.",
    ),
    (
        "box.limit_above_maximum",
        400,
        "A resource limit is above what this installation allows.",
        "Un límite de recursos supera lo que permite esta instalación.",
    ),
    (
        "box.stale_fencing",
        409,
        "This box belongs to an earlier claim of the run.",
        "Este contenedor pertenece a una toma anterior de la ejecución.",
    ),
    (
        "box.injection_refused_remote",
        409,
        "A connection that enters the box cannot be used on a remote runner.",
        "Una conexión que entra al contenedor no se puede usar en un ejecutor remoto.",
    ),
    (
        "box.package_unavailable",
        409,
        "An extension package this run needs could not be fetched or verified.",
        "No se pudo obtener o verificar un paquete de extensión que esta ejecución necesita.",
    ),
    (
        "broker.token_invalid",
        401,
        "oaf-broker: broker token missing or invalid.",
        "oaf-broker: falta el token del intermediario o no es válido.",
    ),
    (
        "broker.run_ended",
        401,
        "oaf-broker: the run has ended.",
        "oaf-broker: la ejecución terminó.",
    ),
    (
        "broker.destination_not_bound",
        403,
        "oaf-broker: this destination is not bound to the run.",
        "oaf-broker: este destino no está vinculado a la ejecución.",
    ),
    (
        "broker.source_mismatch",
        403,
        "oaf-broker: this token is bound to another source.",
        "oaf-broker: este token está vinculado a otro origen.",
    ),
    (
        "broker.request_form_refused",
        403,
        "oaf-broker: only brokered calls to /c/<route>/ are allowed.",
        "oaf-broker: solo se permiten llamadas intermediadas a /c/<ruta>/.",
    ),
    (
        "broker.path_refused",
        403,
        "oaf-broker: this path or method is not allowed for the route.",
        "oaf-broker: esta ruta o método no está permitido para el destino.",
    ),
    (
        "broker.rate_limited",
        429,
        "oaf-broker: too many requests through the broker. Try again shortly.",
        "oaf-broker: demasiadas solicitudes a través del intermediario. "
        "Inténtalo de nuevo en breve.",
    ),
    (
        "broker.max_spend_reached",
        403,
        "oaf-broker: the run reached its spending limit.",
        "oaf-broker: la ejecución alcanzó su límite de gasto.",
    ),
    (
        "broker.connection_needs_attention",
        409,
        "oaf-broker: the connection needs attention (revoked or its refresh failed).",
        "oaf-broker: la conexión necesita atención (fue revocada o falló su renovación).",
    ),
    (
        "broker.upstream_refused",
        403,
        "oaf-broker: this destination address is not allowed.",
        "oaf-broker: esta dirección de destino no está permitida.",
    ),
    # Amended 2026-11-20 (OpenAgenticFramework#382): the mail routes' two codes.
    (
        "broker.mail_request_invalid",
        403,
        "oaf-broker: this mail request is not allowed for the route.",
        "oaf-broker: esta solicitud de correo no está permitida para el destino.",
    ),
    (
        "broker.mail_cap_exceeded",
        413,
        "oaf-broker: this message is larger than a run may read or send.",
        "oaf-broker: este mensaje es más grande de lo que una ejecución puede leer o enviar.",
    ),
    (
        "broker.upstream_unreachable",
        502,
        "oaf-broker: the service could not be reached.",
        "oaf-broker: no se pudo contactar el servicio.",
    ),
    (  # slice 2, S10-3 and S10-7
        "broker.git_ref_refused",
        403,
        "oaf-broker: a run may push only its own branch, and may not delete it.",
        "oaf-broker: una ejecución solo puede enviar su propia rama, y no puede borrarla.",
    ),
    (  # OpenAgenticFramework#671
        "broker.connection_not_assigned",
        403,
        "oaf-broker: this secret is not assigned to this agent or workflow.",
        "oaf-broker: este secreto no está asignado a este agente o flujo de trabajo.",
    ),
    (  # oaf-kernel#179, OpenAgenticFramework#340
        "broker.max_steps_reached",
        403,
        "oaf-broker: the run reached its maximum number of steps.",
        "oaf-broker: la ejecución alcanzó su número máximo de pasos.",
    ),
    (
        "broker.model_not_pinned",
        403,
        "oaf-broker: this run's agent does not allow that model.",
        "oaf-broker: el agente de esta ejecución no permite ese modelo.",
    ),
    (  # OpenAgenticFramework#379: the caps of a system box's free routes
        "broker.response_too_large",
        502,
        "oaf-broker: the response is larger than this route allows.",
        "oaf-broker: la respuesta supera el tamaño que permite este destino.",
    ),
    (
        "broker.upstream_timeout",
        504,
        "oaf-broker: the service took too long to answer.",
        "oaf-broker: el servicio tardó demasiado en responder.",
    ),
    (
        "broker.redirect_refused",
        502,
        "oaf-broker: the service redirected to a destination this route does not allow.",
        "oaf-broker: el servicio redirigió a una dirección no permitida para este destino.",
    ),
    (  # OpenAgenticFramework#55: a site the person has not answered yet, or denied
        "broker.host_access_pending",
        409,
        "oaf-broker: waiting for a person to allow this site. Send the request again.",
        "oaf-broker: esperando que una persona permita este sitio. Envía la solicitud de nuevo.",
    ),
    (
        "broker.host_denied",
        403,
        "oaf-broker: the person did not allow this site for this run.",
        "oaf-broker: la persona no permitió este sitio para esta ejecución.",
    ),
)


def test_every_box_and_broker_code_has_en_and_es_and_the_contract_status() -> None:
    en, es = load_messages("en"), load_messages("es")
    assert len({row[0] for row in SECTION_5_BOX_AND_BROKER}) == len(SECTION_5_BOX_AND_BROKER) == 30
    for code, status, english, spanish in SECTION_5_BOX_AND_BROKER:
        # The code rides along in each tuple, so a failure names the key that is wrong or missing.
        assert (code, en.get(code)) == (code, english)
        assert (code, es.get(code)) == (code, spanish)
        assert (code, m10_runner.ERROR_CODES.get(code)) == (code, status)
    expected = {row[0]: row[1] for row in SECTION_5_BOX_AND_BROKER}
    expected |= {"egress.unreachable": 502, "egress.allowlist_entry_invalid": 400}
    assert m10_runner.ERROR_CODES == expected
    # Phase 6 codes stay out (ruling G1). ``runner.problem.<code>`` are the runner check's message
    # keys (phase 2 Gaps G21), not error codes: tests/test_runner_problems.py checks them.
    phase_6 = [c for c in en if c.startswith(("runner.", "runner_group."))]
    assert not [c for c in phase_6 if not c.startswith("runner.problem.")]


def test_broker_messages_start_with_oaf_broker_prefix() -> None:
    broker = [row[0] for row in SECTION_5_BOX_AND_BROKER if row[0].startswith("broker.")]
    assert len(broker) == 22
    for language in ("en", "es"):
        messages = load_messages(language)
        catalogued = sorted(c for c in messages if c.startswith("broker."))
        assert catalogued == sorted(broker)
        for code in catalogued:
            assert (code, messages[code].startswith("oaf-broker: ")) == (code, True)


# -------------------------------------------------------- health and backend (oaf-kernel#82)
#
# Typed from M10-runner.md section 2 (*Models*, field rules ruled 2026-11-03 (run-ahead); *Health*;
# *Backend contract*) and the P2-G21 code table, in the glue repository.

# (en, es) per code, typed by hand from the P2-G21 table, never read back from the catalogue.
PROBLEM_TEXTS: dict[str, tuple[str, str]] = {
    "docker_unreachable": (
        "Docker socket not reachable.",
        "No se puede acceder al socket de Docker.",
    ),
    "isolated_network_unavailable": (
        "This host cannot create isolated box networks; add the firewall rule from the install"
        " guide.",
        "Este equipo no puede crear redes aisladas para los contenedores; agrega la regla de"
        " cortafuegos de la guía de instalación.",
    ),
    "box_image_missing": (
        "The test box image is missing.",
        "Falta la imagen del contenedor de prueba.",
    ),
    "box_start_failed": (
        "The test box could not start.",
        "No se pudo iniciar el contenedor de prueba.",
    ),
    "box_reached_database": (
        "A test box reached the platform database.",
        "Un contenedor de prueba alcanzó la base de datos de la plataforma.",
    ),
    "box_reached_internal_listener": (
        "A test box reached an internal platform service.",
        "Un contenedor de prueba alcanzó un servicio interno de la plataforma.",
    ),
    "box_reached_host": (
        "A test box reached this host.",
        "Un contenedor de prueba alcanzó este equipo.",
    ),
    "box_reached_other_box": (
        "A test box reached another box.",
        "Un contenedor de prueba alcanzó otro contenedor.",
    ),
    "broker_unreachable": (
        "A test box could not reach the credential broker.",
        "Un contenedor de prueba no pudo contactar al intermediario de credenciales.",
    ),
    "box_privileged": (
        "A test box ran with more privileges than allowed.",
        "Un contenedor de prueba se ejecutó con más privilegios de los permitidos.",
    ),
    "isolation_not_checked": (
        "The runner could not check whether test boxes are isolated from a platform address. Set"
        " OAF_RUNNER_CHECK_HOST_PORTS to a port that listens on this host, or check the platform"
        " addresses in the runner's settings.",
        "El runner no pudo comprobar si los contenedores de prueba están aislados de una dirección"
        " de la plataforma. Indica en OAF_RUNNER_CHECK_HOST_PORTS un puerto que escuche en este"
        " equipo, o revisa las direcciones de la plataforma en la configuración del runner.",
    ),
}


def test_runner_check_ok_iff_no_problems() -> None:
    from oaf_kernel.contracts.m10_runner import RunnerCheck, RunnerProblem

    problem = RunnerProblem.of("docker_unreachable")
    assert RunnerCheck(ok=True, problems=[]).ok is True
    failing = RunnerCheck(ok=False, problems=[problem])
    assert (failing.ok, failing.problems) == (False, [problem])
    # The two inconsistent combinations are refused, each paired with its accepted neighbour above.
    with pytest.raises(ValidationError):
        RunnerCheck(ok=True, problems=[problem])
    with pytest.raises(ValidationError):
        RunnerCheck(ok=False, problems=[])
    # Built from the problems alone, ok follows them.
    assert RunnerCheck.of([]) == RunnerCheck(ok=True, problems=[])
    assert RunnerCheck.of([problem]) == RunnerCheck(ok=False, problems=[problem])
    with pytest.raises(ValidationError):
        RunnerCheck.model_validate({"ok": True, "problems": [], "extra": 1})
    with pytest.raises(ValidationError):
        RunnerCheck.model_validate({"ok": "true", "problems": []})


def test_runner_problem_message_is_the_catalogue_text_in_both_languages() -> None:
    from oaf_kernel.contracts.m10_runner import RunnerProblem

    assert set(PROBLEM_TEXTS) == set(get_args(m10_runner.RunnerProblemCode))
    for code, (english, spanish) in PROBLEM_TEXTS.items():
        assert (code, RunnerProblem.of(code).message) == (code, english)  # type: ignore[arg-type]
        assert (code, RunnerProblem.of(code, "en").message) == (code, english)  # type: ignore[arg-type]
        assert (code, RunnerProblem.of(code, "es").message) == (code, spanish)  # type: ignore[arg-type]
        # Either catalogue text, given directly, is accepted for its own code.
        RunnerProblem(code=code, message=english)
        RunnerProblem(code=code, message=spanish)
    # Any other text is refused: free text, another code's text, and a code outside the eleven.
    free_text = "Docker is down: /var/run/docker.sock EACCES"
    for message in (free_text, "", "Docker socket not reachable"):
        with pytest.raises(ValidationError):
            RunnerProblem(code="docker_unreachable", message=message)
    with pytest.raises(ValidationError):
        RunnerProblem(code="box_reached_host", message=PROBLEM_TEXTS["docker_unreachable"][0])
    with pytest.raises(ValidationError):
        RunnerProblem.model_validate({"code": "gpu_missing", "message": "x"})
    with pytest.raises(ValueError):
        RunnerProblem.of("docker_unreachable", "fr")


def test_capacity_has_only_integer_counts_and_no_tenant_field() -> None:
    from oaf_kernel.contracts.m10_runner import RunnerCapacity

    fields = {
        "boxes_running": 3,
        "capacity": 40,
        "failing_boxes": 1,
        "installation_wide_egress_entries": 2,
    }
    capacity = RunnerCapacity.model_validate(fields)
    assert capacity.model_dump() == fields
    assert set(RunnerCapacity.model_fields) == set(fields)
    RunnerCapacity.model_validate(dict.fromkeys(fields, 0))
    for name in fields:
        for bad in (-1, 1.5, "3", True, None):
            with pytest.raises(ValidationError):
                RunnerCapacity.model_validate({**fields, name: bad})
    for extra in ("tenant_id", "tenants", "run_ids"):
        with pytest.raises(ValidationError):
            RunnerCapacity.model_validate({**fields, extra: "ten_" + "a" * 32})
    with pytest.raises(ValidationError):
        capacity.capacity = 41


_MAXIMUM = {"cpu": 4.0, "memory_mb": 8_192, "disk_mb": 20_480, "run_time_s": 7 * 86_400}


def test_resolved_box_spec_limits_never_exceed_the_stated_maximum() -> None:
    from oaf_kernel.contracts.m10_runner import Limits, ResolvedBoxSpec

    maximum = Limits.model_validate(_MAXIMUM)
    above = {"cpu": 8.0, "memory_mb": 16_384, "disk_mb": 20_481, "run_time_s": 7 * 86_400 + 1}
    below = {"cpu": 0.5, "memory_mb": 512, "disk_mb": 1_024, "run_time_s": 60}
    mixed = {"cpu": 8.0, "memory_mb": 512, "disk_mb": 20_480, "run_time_s": 7 * 86_400 + 1}

    # resolve clamps each limit to the maximum and keeps every other field of the spec.
    spec = _spec(limits=above, fencing=3, kind="workflow")
    resolved = ResolvedBoxSpec.resolve(spec, maximum)
    assert resolved.limits == maximum
    assert resolved.maximum == maximum
    assert resolved.model_dump(exclude={"limits", "maximum"}) == spec.model_dump(exclude={"limits"})
    assert resolved.run_token.get_secret_value() == _TOKEN_VALUE
    assert _TOKEN_VALUE not in repr(resolved)
    clamped_below = ResolvedBoxSpec.resolve(_spec(limits=below), maximum).limits
    assert clamped_below == Limits.model_validate(below)
    assert ResolvedBoxSpec.resolve(_spec(limits=mixed), maximum).limits == Limits(
        cpu=4.0, memory_mb=512, disk_mb=20_480, run_time_s=7 * 86_400
    )

    # Built directly, a limit above the stated maximum is refused, one field at a time.
    base = spec.model_dump() | {"run_token": _TOKEN_VALUE, "maximum": _MAXIMUM}
    ResolvedBoxSpec.model_validate(base | {"limits": _MAXIMUM})
    for name, value in above.items():
        with pytest.raises(ValidationError) as refused:
            ResolvedBoxSpec.model_validate(base | {"limits": {**_MAXIMUM, name: value}})
        # Every form a caller might log: the text, the error list (input included) and its JSON.
        assert _TOKEN_VALUE not in str(refused.value)
        assert _TOKEN_VALUE not in repr(refused.value.errors())
        assert _TOKEN_VALUE not in refused.value.json()
    with pytest.raises(ValidationError):
        ResolvedBoxSpec.model_validate({**base, "limits": _MAXIMUM, "maximum": None})


def test_backend_models_follow_the_field_rules() -> None:
    from oaf_kernel.contracts.m10_runner import BackendBox, NetworkHandle

    assert set(NetworkHandle.model_fields) == {"network_id"}
    assert set(BackendBox.model_fields) == {"ref", "run_id", "fencing", "address"}
    NetworkHandle(network_id="net-1")
    box = BackendBox(ref="ctr-1", run_id="run_" + "b" * 32, fencing=1, address=None)
    BackendBox(ref="ctr-1", run_id="run_" + "b" * 32, fencing=2, address="172.30.0.2")
    for bad in ({"fencing": 0}, {"fencing": "1"}, {"extra": 1}):
        with pytest.raises(ValidationError):
            BackendBox.model_validate({**box.model_dump(), **bad})
    with pytest.raises(ValidationError):
        NetworkHandle.model_validate({"network_id": "n", "subnet": "172.30.0.0/28"})
    with pytest.raises(ValidationError):
        box.address = "x"


def test_health_and_backend_protocols_have_the_section_2_operations() -> None:
    import inspect

    from oaf_kernel.contracts.m10_runner import RunnerBackend, RunnerHealth

    def operations(protocol: type) -> set[str]:
        return {n for n in vars(protocol) if not n.startswith("_")}

    assert operations(RunnerHealth) == {"runner_check", "capacity", "running_images"}
    assert operations(RunnerBackend) == {
        "create_network",
        "create_box",
        "destroy_box",
        "list_boxes",
        "probe_isolation",
    }
    # No tenant: the health operations take no context (section 2, *Health (no tenant)*).
    for name in ("runner_check", "capacity"):
        assert list(inspect.signature(getattr(RunnerHealth, name)).parameters) == ["self"]
    # running_images takes the digests to look for, still no context.
    assert list(inspect.signature(RunnerHealth.running_images).parameters) == ["self", "query"]
    assert not hasattr(m10_runner, "RemoteRunners")  # phase 6 (ruling G1)


# ---------------------------------------------------------------- BoxSpec.engine_spec (S0-1)

_FROZEN = {
    "configuration": {"name": "Slice agent", "prompt": "Answer in one sentence."},
    "model": {
        "model": {"provider_id": "prv_1", "model_name": "model-a"},
        "provider_ids": ["prv_1"],
    },
    "engine_id": "minimal",
    "engine_version": "1",
}


def _engine_spec(**overrides: Any) -> dict[str, Any]:
    """What M9 builds: every ``EngineRunSpec`` field but the two tokens and the fencing, as JSON."""
    return {
        "definition": _FROZEN,
        "run_id": "run_1",
        "task_input": {"message": "What is the capital of Chile?"},
        "routes": [
            {
                "route": "provider-prv_1",
                "base_url": "http://broker:8080/c/provider-prv_1",
                "provider_id": "prv_1",
                "protocol": "openai_chat",
            }
        ],
        "api_base_url": "http://broker:8081",
        **overrides,
    }


def _box_spec(**overrides: Any) -> BoxSpec:
    fields: dict[str, Any] = {
        "run_id": "run_1",
        "fencing": 3,
        "kind": "agent",
        "image": "registry.example/minimal@sha256:" + "0" * 64,
        "limits": Limits(cpu=1, memory_mb=1024, disk_mb=2048, run_time_s=60),
        "run_token": SecretStr("run-token-planted"),
    }
    return BoxSpec(**{**fields, **overrides})


def test_engine_spec_is_optional_for_a_box_that_runs_no_engine() -> None:
    assert _box_spec().engine_spec is None


def test_what_m10_writes_validates_as_the_engine_s_run_spec() -> None:
    """The handoff end to end, as the engine's ``load_spec()`` does it: the document M10 writes to
    ``/run/oaf/spec.json`` (``engine_spec_document``), read back, given the fencing and the two
    tokens from their own channels, and validated as ``EngineRunSpec``. The protocol arrives on
    the provider route."""
    box = _box_spec(engine_spec=_engine_spec())
    written = json.loads(box.engine_spec_document())
    read = EngineRunSpec.model_validate(
        {
            **written,
            "fencing": box.fencing,
            "run_token": SecretStr("run-token-planted"),
            "broker_token": SecretStr("broker-token-planted"),
        }
    )
    assert read.run_id == box.run_id
    assert read.task_input == {"message": "What is the capital of Chile?"}
    assert read.routes[0].protocol == "openai_chat"


@pytest.mark.parametrize("field", ["run_token", "broker_token", "fencing"])
def test_engine_spec_never_carries_a_token_or_the_fencing(field: str) -> None:
    with pytest.raises(ValidationError, match=f"engine_spec carries {field}"):
        _box_spec(engine_spec=_engine_spec(**{field: "planted-value"}))


def test_engine_spec_refuses_what_the_box_would_refuse() -> None:
    """The runner's earlier spec file (``kind``, ``limits`` and bindings, no definition) is the
    case this exists for: the engine refused it inside the box, and now its caller is told."""
    earlier = {"run_id": "run_1", "kind": "agent", "limits": {"cpu": 1}, "routes": []}
    with pytest.raises(ValidationError, match="not an engine run spec") as refused:
        _box_spec(engine_spec=earlier)
    assert "definition" in str(refused.value) and "kind" in str(refused.value)
    with pytest.raises(ValidationError, match="names another run"):
        _box_spec(engine_spec=_engine_spec(run_id="run_2"))


def test_engine_spec_is_plain_json_and_its_refusals_quote_no_value() -> None:
    for planted in (
        _engine_spec(task_input={"message": SecretStr("planted-secret")}),
        _engine_spec(task_input={"when": b"planted-secret"}),
        _engine_spec(task_input={"n": float("nan")}),
    ):
        with pytest.raises(ValidationError, match="not plain JSON") as refused:
            _box_spec(engine_spec=planted)
        assert "planted-secret" not in str(refused.value)
    with pytest.raises(ValidationError) as refused:
        _box_spec(engine_spec=_engine_spec(definition="planted-secret"))
    assert "planted-secret" not in str(refused.value)


def test_a_box_that_runs_no_engine_has_no_spec_file() -> None:
    with pytest.raises(ValueError, match="runs no engine"):
        _box_spec().engine_spec_document()


# -------------------------------------------------------- slice 2 workspace (S10-3)


def test_limits_workspace_is_optional_positive_and_additive() -> None:
    from oaf_kernel.contracts.m10_runner import DEFAULT_WORKSPACE_MB, Limits

    assert Limits.model_validate(_MAXIMUM).workspace_mb is None  # every Limits before slice 2
    assert Limits.model_validate({**_MAXIMUM, "workspace_mb": 512}).workspace_mb == 512
    assert DEFAULT_WORKSPACE_MB == 512
    for bad in (0, -1, "512", 1.5):
        with pytest.raises(ValidationError):
            Limits.model_validate({**_MAXIMUM, "workspace_mb": bad})


def test_workspace_is_clamped_and_refused_without_a_maximum() -> None:
    from oaf_kernel.contracts.m10_runner import Limits, ResolvedBoxSpec

    maximum = Limits.model_validate({**_MAXIMUM, "workspace_mb": 2_048})
    asked = _limits(workspace_mb=4_096)
    assert ResolvedBoxSpec.resolve(_spec(limits=asked), maximum).limits.workspace_mb == 2_048
    small = _limits(workspace_mb=512)
    assert ResolvedBoxSpec.resolve(_spec(limits=small), maximum).limits.workspace_mb == 512
    assert ResolvedBoxSpec.resolve(_spec(), maximum).limits.workspace_mb is None
    # A maximum that names no workspace admits none: fail closed, never an unbounded /w.
    no_workspace = Limits.model_validate(_MAXIMUM)
    with pytest.raises(ValidationError):
        ResolvedBoxSpec.resolve(_spec(limits=small), no_workspace)
    base = _spec().model_dump() | {"run_token": _TOKEN_VALUE, "maximum": maximum.model_dump()}
    with pytest.raises(ValidationError):
        ResolvedBoxSpec.model_validate(base | {"limits": _limits(workspace_mb=2_049)})


# --- slices 3 and 4: the ``{number}`` placeholder (S30-6) ------------------------------------

_FILES = "/repos/acme/demo/pulls/{number}/files"


@pytest.mark.parametrize("number", ["1", "9", "10", "17", "1234567890", "9999999999"])
def test_number_placeholder_admits_one_to_ten_digits_without_a_leading_zero(number: str) -> None:
    assert allowed_path_matches(_FILES, f"/repos/acme/demo/pulls/{number}/files")


@pytest.mark.parametrize(
    "number",
    [
        "0",
        "01",
        "00",
        "12345678901",  # 11 digits
        "99999999999",
        "",  # an empty segment
        "1/2",  # two segments
        "%31",  # a percent-encoded "1": the raw path is compared, never a decoded one
        "1%2F2",
        "-1",
        "+1",
        "1.0",
        " 1",
        "1 ",
        "1\n",
        "١",  # ARABIC-INDIC DIGIT ONE: a digit to ``str.isdigit``, not to the matcher
        "１",  # FULLWIDTH DIGIT ONE
        "1\u0661",  # an ASCII first digit, then a digit of another script
        "9\uff10",
        "{number}",
        "1e3",
        "0x1",
    ],
)
def test_number_placeholder_refuses_anything_else(number: str) -> None:
    assert not allowed_path_matches(_FILES, f"/repos/acme/demo/pulls/{number}/files")


def test_every_other_segment_must_be_equal_and_the_shape_exact() -> None:
    assert not allowed_path_matches(_FILES, "/repos/acme/other/pulls/1/files")
    assert not allowed_path_matches(_FILES, "/repos/acme/demo/pulls/1/comments")
    assert not allowed_path_matches(_FILES, "/repos/acme/demo/pulls/1/files/")  # trailing slash
    assert not allowed_path_matches(_FILES, "/repos/acme/demo/pulls/1/files/x")
    assert not allowed_path_matches(_FILES, "repos/acme/demo/pulls/1/files")
    assert not allowed_path_matches(_FILES, "/repos/acme/demo/pulls//1/files")
    assert not allowed_path_matches(_FILES, "/repos/acme/demo/PULLS/1/files")
    # A path with no placeholder is exact equality, as slice 2's entries were.
    assert allowed_path_matches("/user", "/user")
    for other in ("/user/", "/users/someone", "/User", "/user/1", ""):
        assert not allowed_path_matches("/user", other), other
    # ``{repository}`` is not a per-request placeholder: it compares as itself.
    assert not allowed_path_matches("/repos/{repository}/pulls", "/repos/acme/demo/pulls")
    assert NUMBER_PLACEHOLDER == "{number}"


def test_admits_uses_the_matcher_and_keeps_the_query_rule() -> None:
    entry = AllowedRequest(method="GET", path=_FILES, query_keys=frozenset({"per_page", "page"}))
    ok = "/repos/acme/demo/pulls/42/files"
    assert entry.admits("GET", ok, [("per_page", "100"), ("page", "3")])
    assert entry.admits("GET", ok, [])
    assert not entry.admits("POST", ok, [])
    assert not entry.admits("GET", ok, [("state", "open")])
    assert not entry.admits("GET", "/repos/acme/demo/pulls/042/files", [])
    user = AllowedRequest(method="GET", path="/user")
    assert user.admits("GET", "/user", [])
    assert not user.admits("GET", "/user", [("x", "1")])
    assert not user.admits("GET", "/user", [("", "")])


@pytest.mark.parametrize(
    "path", ["/pulls/{number}x", "/pulls/x{number}", "/pulls/{number}{number}", "/{number}.git"]
)
def test_number_placeholder_is_only_ever_a_whole_segment(path: str) -> None:
    with pytest.raises(ValidationError):
        AllowedRequest(method="GET", path=path)
    assert AllowedRequest(method="GET", path="/pulls/{number}/x").path == "/pulls/{number}/x"


# --- the ``{id}`` placeholder (oaf-kernel#187) ------------------------------------------------

_MESSAGE = "/gmail/v1/users/me/messages/{id}"
_EVENT = "/calendar/v3/calendars/{id}/events/{id}"


@pytest.mark.parametrize(
    "segment",
    [
        "18c2f0a1b2c3d4e5",  # a Gmail message id
        "primary",
        "someone@example.com",  # a calendar id is an address
        "c_0123abcd@group.calendar.google.com",
        "a",
        "A-b_c.d@e",
        "-",
        "_",
        "@",
        ".x",
        "x.",
        "a.b.c",
        "1",
        "0",
        "a" * 255,
    ],
)
def test_id_placeholder_admits_one_bounded_segment(segment: str) -> None:
    assert id_segment_valid(segment)
    assert allowed_path_matches(_MESSAGE, f"/gmail/v1/users/me/messages/{segment}")


@pytest.mark.parametrize(
    "segment",
    [
        "",  # an empty segment
        ".",
        "..",
        "...",
        "a..b",
        "..a",
        "a..",
        "a/b",  # two segments
        "%2F",  # an encoded "/"
        "a%2Fb",
        "%2e%2e",  # an encoded ".."
        "%41",  # any percent-encoding at all
        "a" * 256,
        "a b",
        "a\tb",
        "a\n",
        "\n",
        "a+b",
        "a#b",
        "a?b",
        "a;b",
        "a:b",
        "a~b",
        "a\\b",
        "a,b",
        "a'b",
        'a"b',
        "{id}",
        "é",
        "ａ",  # FULLWIDTH LATIN SMALL LETTER A
        "a\u0661",
    ],
)
def test_id_placeholder_refuses_anything_else(segment: str) -> None:
    assert not id_segment_valid(segment)
    assert not allowed_path_matches(_MESSAGE, f"/gmail/v1/users/me/messages/{segment}")


def test_id_placeholder_is_one_segment_and_every_other_segment_is_exact() -> None:
    assert allowed_path_matches(_EVENT, "/calendar/v3/calendars/primary/events/abc123")
    assert allowed_path_matches(_EVENT, "/calendar/v3/calendars/someone@example.com/events/abc_123")
    for refused in (
        "/calendar/v3/calendars/primary/events",
        "/calendar/v3/calendars/primary/events/",
        "/calendar/v3/calendars/primary/events/a/b",
        "/calendar/v3/calendars/a/b/events/c",  # an id is never two segments
        "/calendar/v3/calendars/../events/c",
        "/calendar/v3/calendars/primary/events/..",
        "/calendar/v3/calendars/primary/acl/c",
        "/calendar/v3/calendars//events/c",
        "/calendar/v4/calendars/primary/events/c",
    ):
        assert not allowed_path_matches(_EVENT, refused), refused
    # Each placeholder keeps its own rule: ``{number}`` is not widened by ``{id}``, and ``{id}``
    # is not ``{number}``.
    assert not allowed_path_matches("/x/{number}", "/x/abc")
    assert allowed_path_matches("/x/{id}", "/x/01")
    assert not allowed_path_matches("/x/{number}", "/x/01")
    assert ID_PLACEHOLDER == "{id}"


@pytest.mark.parametrize(
    "path", ["/items/prefix{id}", "/m/{id}x", "/m/{id}{id}", "/{id}.git", "/{id}@x"]
)
def test_id_inside_a_longer_segment_stays_literal(path: str) -> None:
    """An entry written before ``{id}`` existed keeps its meaning: ``{id}`` is a placeholder only
    as a whole segment, and inside a longer one it is compared as the text itself."""
    entry = AllowedRequest(method="GET", path=path)
    assert entry.admits("GET", path, [])
    assert allowed_path_matches(path, path)
    for value in ("abc", "1", "x"):
        assert not allowed_path_matches(path, path.replace("{id}", value)), (path, value)
    assert AllowedRequest(method="GET", path="/m/{id}/x/{id}").path == "/m/{id}/x/{id}"


def test_admits_matches_an_id_and_keeps_the_query_rule() -> None:
    entry = AllowedRequest(method="GET", path=_MESSAGE, query_keys=frozenset({"format"}))
    ok = "/gmail/v1/users/me/messages/18c2f0a1b2c3d4e5"
    assert entry.admits("GET", ok, [("format", "metadata")])
    assert not entry.admits("DELETE", ok, [])
    assert not entry.admits("GET", ok, [("q", "x")])
    assert not entry.admits("GET", "/gmail/v1/users/me/messages/a%2Fb", [])


# --- workspace snapshots (oaf-kernel#175) ------------------------------------------------------


def test_a_workspace_snapshot_is_a_file_id_and_a_sha256_digest() -> None:
    from oaf_kernel.contracts.m10_runner import SnapshotWorkspaceRequest, WorkspaceSnapshot

    good = WorkspaceSnapshot(file_id="file_x", digest="sha256:" + "0f" * 32)
    assert WorkspaceSnapshot.model_validate_json(good.model_dump_json()) == good
    for digest in ("sha256:" + "0F" * 32, "sha256:" + "0" * 63, "md5:" + "0" * 32, ""):
        with pytest.raises(ValidationError):
            WorkspaceSnapshot(file_id="file_x", digest=digest)
    with pytest.raises(ValidationError):
        WorkspaceSnapshot(file_id="", digest="sha256:" + "0" * 64)
    assert SnapshotWorkspaceRequest(box_id="box_x", fencing=1).fencing == 1
    for fencing in (0, "1", 1.0):
        with pytest.raises(ValidationError):
            SnapshotWorkspaceRequest(box_id="box_x", fencing=fencing)


# ---------------------------------------------------------------- BoxSpec.model_calls_used (#179)


def test_model_calls_used_is_optional_strict_and_never_negative() -> None:
    assert _box_spec().model_calls_used is None  # additive: every earlier spec still validates
    assert _box_spec(model_calls_used=0).model_calls_used == 0
    assert _box_spec(model_calls_used=12).model_calls_used == 12
    for bad in (-1, "3", 2.0, True):
        with pytest.raises(ValidationError):
            _box_spec(model_calls_used=bad)


def test_model_calls_used_round_trips_on_the_wire() -> None:
    spec = _box_spec(engine_spec=_engine_spec(), model_calls_used=4)
    dumped = spec.model_dump(mode="json")
    assert dumped["model_calls_used"] == 4
    back = BoxSpec.model_validate({**dumped, "run_token": "planted-token"})
    assert back.model_calls_used == 4
    # A dump from before the field existed reads back as "not counted".
    del dumped["model_calls_used"]
    assert BoxSpec.model_validate({**dumped, "run_token": "planted-token"}).model_calls_used is None


# ---------------------------------- BoxSpec.credential_free_hosts (OpenAgenticFramework#379)


def test_credential_free_hosts_default_empty_and_written_only_when_set() -> None:
    assert _box_spec().credential_free_hosts == []
    # A reader pinned to a kernel from before the field forbids extra fields: an empty list is not
    # written, so every spec that is not a system box's still reads there.
    assert "credential_free_hosts" not in _box_spec().model_dump(mode="json")
    spec = _box_spec(credential_free_hosts=["docs.example.com"])
    dumped = spec.model_dump(mode="json")
    assert dumped["credential_free_hosts"] == ["docs.example.com"]
    back = BoxSpec.model_validate({**dumped, "run_token": "planted-token"})
    assert back.credential_free_hosts == ["docs.example.com"]
    # The schema still lists the field.
    assert "credential_free_hosts" in BoxSpec.model_json_schema()["properties"]
    # ``ResolvedBoxSpec`` carries it to the backend.
    from oaf_kernel.fakes.m10_runner import MAXIMUM_LIMITS

    resolved = ResolvedBoxSpec.resolve(spec, MAXIMUM_LIMITS)
    assert resolved.credential_free_hosts == ["docs.example.com"]


@pytest.mark.parametrize(
    ("kind", "hosts", "admitted"),
    [
        ("system", [], True),
        ("agent", [], True),
        ("system", ["docs.example.com", "cdn.example.org"], True),
        ("system", ["postgres"], True),  # a name; the broker's address check refuses it
        ("agent", ["docs.example.com"], False),
        ("engine_a", ["docs.example.com"], False),
        ("workflow", ["docs.example.com"], False),
        ("diagnostic", ["docs.example.com"], False),
        ("system", ["docs.example.com", "docs.example.com"], False),
        ("system", ["Docs.example.com"], False),
        ("system", ["docs.example.com."], False),
        ("system", ["https://docs.example.com"], False),
        ("system", ["docs.example.com:443"], False),
        ("system", ["docs.example.com/x"], False),
        ("system", ["user@docs.example.com"], False),
        ("system", ["10.0.0.5"], False),
        ("system", ["[::1]"], False),
        ("system", [""], False),
        ("system", ["dôcs.example.com"], False),
    ],
)
def test_credential_free_hosts_admitted(kind: str, hosts: list[str], admitted: bool) -> None:
    assert credential_free_hosts_admitted(kind, hosts) is admitted


@pytest.mark.parametrize(
    ("location", "expected"),
    [
        ("/c", "https://docs.example.com/c"),
        ("c", "https://docs.example.com/a/c"),
        ("https://CDN.example.org/z?q=1", "https://cdn.example.org/z?q=1"),
        ("https://cdn.example.org:443/z", "https://cdn.example.org/z"),
        (None, None),
        ("", None),
        (" /c", None),
        ("http://cdn.example.org/", None),
        ("https://cdn.example.org:8443/", None),
        ("https://cdn.example.org:/", None),
        ("https://u:p@cdn.example.org/", None),
        ("//elsewhere.example.net/", None),
        ("https://docs.example.com.elsewhere.example.net/", None),
        ("https://[not-a-host/", None),
        ("https://cdn.example.org\\@elsewhere.example.net/", None),
        ("/c\r\nx-injected: 1", None),
    ],
)
def test_free_route_redirect_target(location: str | None, expected: str | None) -> None:
    hosts = ["docs.example.com", "cdn.example.org"]
    assert free_route_redirect_target(location, "https://docs.example.com/a/b", hosts) == expected


def test_free_route_host_names_only_listed_hosts() -> None:
    assert free_route_host("free.docs.example.com", ["docs.example.com"]) == "docs.example.com"
    assert free_route_host("free.other.example.com", ["docs.example.com"]) is None
    assert free_route_host("docs.example.com", ["docs.example.com"]) is None
    assert free_route_host("llm", ["docs.example.com"]) is None


# ---------------------------------------------------------------- BoxSpec.input_seq (oaf-runner#94)


def test_input_seq_is_optional_strict_at_least_one_and_written_only_when_set() -> None:
    assert _box_spec().input_seq is None
    assert _box_spec(input_seq=3).input_seq == 3
    for bad in (0, -1, True, "2", 1.0):
        with pytest.raises(ValidationError):
            _box_spec(input_seq=bad)
    # Written only when set, so a runner on an older kernel reads every spec with no input.
    assert "input_seq" not in _box_spec().model_dump(mode="json")
    dumped = _box_spec(engine_spec=_engine_spec(), model_calls_used=1, input_seq=3).model_dump(
        mode="json"
    )
    assert dumped["input_seq"] == 3
    assert BoxSpec.model_validate({**dumped, "run_token": "planted-token"}).input_seq == 3


def test_begin_input_request_is_strict() -> None:
    from oaf_kernel.contracts.m10_runner import BeginInputRequest

    good = {"box_id": "box_1", "fencing": 2, "input_seq": 3, "model_calls_used": 0}
    assert BeginInputRequest.model_validate(good).input_seq == 3
    for bad in (
        {"input_seq": 0},
        {"fencing": 0},
        {"box_id": ""},
        {"input_seq": True},
        {"model_calls_used": -1},
        {"model_calls_used": "1"},
    ):
        with pytest.raises(ValidationError):
            BeginInputRequest.model_validate({**good, **bad})


_DIGEST = "sha256:" + "a" * 64


def test_running_images_query_takes_digests_only_and_at_most_64() -> None:
    from oaf_kernel.contracts.m10_runner import MAX_IMAGE_QUERIES, RunningImagesQuery

    assert RunningImagesQuery.model_validate({}).images == []
    assert RunningImagesQuery(images=[_DIGEST]).images == [_DIGEST]
    assert MAX_IMAGE_QUERIES == 64
    RunningImagesQuery(images=[_DIGEST] * MAX_IMAGE_QUERIES)
    for bad in (
        [_DIGEST] * (MAX_IMAGE_QUERIES + 1),
        ["ghcr.io/x/oaf-api@" + _DIGEST],
        ["sha256:" + "A" * 64],
        ["sha256:" + "a" * 63],
        ["a" * 64],
    ):
        with pytest.raises(ValidationError):
            RunningImagesQuery(images=bad)
    with pytest.raises(ValidationError):
        RunningImagesQuery.model_validate({"images": [], "service": "api"})


def test_a_running_service_is_a_compose_name_and_its_image_digests() -> None:
    from oaf_kernel.contracts.m10_runner import RunningService

    running = RunningService(service="api-internal", digests=[_DIGEST])
    assert (running.service, running.digests) == ("api-internal", [_DIGEST])
    # An image the engine names by no digest is still listed, with no digest.
    assert RunningService(service="ui", digests=[]).digests == []
    for bad in (
        {"service": "", "digests": [_DIGEST]},
        {"service": "-api", "digests": [_DIGEST]},
        {"service": "api/x", "digests": [_DIGEST]},
        {"service": "a" * 64, "digests": [_DIGEST]},
        {"service": "api", "digests": ["ghcr.io/x@" + _DIGEST]},
        {"service": "api", "digests": [_DIGEST], "image": "ghcr.io/x"},
    ):
        with pytest.raises(ValidationError):
            RunningService.model_validate(bad)


def test_running_images_answer_is_services_and_host_presence() -> None:
    from oaf_kernel.contracts.m10_runner import HostImage, RunningImages, RunningService

    answer = RunningImages(
        services=[RunningService(service="api", digests=[_DIGEST])],
        images=[HostImage(digest=_DIGEST, present=True)],
    )
    assert RunningImages.model_validate(answer.model_dump(mode="json")) == answer
    with pytest.raises(ValidationError):
        HostImage.model_validate({"digest": _DIGEST, "present": "true"})
    with pytest.raises(ValidationError):
        HostImage.model_validate({"digest": "busybox:1.36", "present": True})
    with pytest.raises(ValidationError):
        RunningImages.model_validate({"services": [], "images": [], "host": "x"})


# ------------------------------------------------ BoxSpec.web_access (OpenAgenticFramework#55)


def test_box_spec_web_access_defaults_to_none_and_is_left_out_of_the_dump() -> None:
    assert _box_spec().web_access is None
    assert "web_access" not in _box_spec().model_dump(mode="json")
    dumped = _box_spec(web_access="ask").model_dump(mode="json")
    assert dumped["web_access"] == "ask"
    assert BoxSpec.model_validate({**dumped, "run_token": "planted-token"}).web_access == "ask"
    with pytest.raises(ValidationError):
        _box_spec(web_access="everything")


@pytest.mark.parametrize("kind", ["agent", "engine_a", "workflow"])
def test_box_spec_web_access_on_agent_engine_and_workflow_boxes(kind: str) -> None:
    assert _box_spec(kind=kind, web_access="any_public").web_access == "any_public"


@pytest.mark.parametrize("kind", ["system", "diagnostic"])
def test_box_spec_web_access_refused_on_system_and_diagnostic_boxes(kind: str) -> None:
    assert _box_spec(kind=kind).web_access is None
    with pytest.raises(ValidationError):
        _box_spec(kind=kind, web_access="ask")


def test_free_wildcard_route_is_free_star_and_never_a_listed_host() -> None:
    from oaf_kernel.contracts.m10_runner import FREE_WILDCARD_ROUTE

    assert FREE_WILDCARD_ROUTE == "free.*"
    assert free_route_host(FREE_WILDCARD_ROUTE, ["example.com"]) is None
