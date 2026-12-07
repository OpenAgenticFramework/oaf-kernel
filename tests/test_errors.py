# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from oaf_kernel.errors import (
    ApiError,
    UnknownErrorCode,
    assert_known_code,
    install_error_handler,
    load_messages,
)


def test_api_error_shape_and_spanish(client_with_route_raising_not_found):
    r = client_with_route_raising_not_found.get("/x", headers={"Accept-Language": "es"})
    e = r.json()["error"]
    assert r.status_code == 404
    assert e["code"] == "tenant.not_found" and e["message_key"] == "errors.tenant.not_found"
    assert e["message"] == load_messages("es")["tenant.not_found"] and e["request_id"]
    assert set(e) == {"code", "message", "message_key", "details", "request_id"}


def test_english_by_default_and_distinct_from_spanish(client_with_route_raising_not_found):
    e = client_with_route_raising_not_found.get("/x").json()["error"]
    assert e["message"] == load_messages("en")["tenant.not_found"]
    assert load_messages("en")["tenant.not_found"] != load_messages("es")["tenant.not_found"]


def test_accept_language_q_values(client_with_route_raising_not_found):
    c = client_with_route_raising_not_found
    es = c.get("/x", headers={"Accept-Language": "en;q=0.5, es-CL;q=0.9"}).json()["error"]
    en = c.get("/x", headers={"Accept-Language": "fr, en;q=0.8, es;q=0.2"}).json()["error"]
    assert es["message"] == load_messages("es")["tenant.not_found"]
    assert en["message"] == load_messages("en")["tenant.not_found"]


def test_request_id_header_matches_body_and_is_propagated(client_with_route_raising_not_found):
    r = client_with_route_raising_not_found.get("/x")
    assert r.headers["X-Request-ID"] == r.json()["error"]["request_id"]
    r2 = client_with_route_raising_not_found.get("/x", headers={"X-Request-ID": "abc-123"})
    assert r2.json()["error"]["request_id"] == "abc-123"


# Maintained by hand, independently of the catalogues, so deleting a code from both fails here.
REQUIRED_CODES = {
    "auth.forbidden",
    "auth.unauthenticated",
    "platform.database_unreachable",
    "platform.internal",
    "request.bad_cursor",
    "request.bad_id",
    "request.method_not_allowed",
    "request.not_found",
    "request.http_error",
    "request.validation",
    "tenant.not_found",
}


def test_every_error_code_has_en_and_es():
    en, es = load_messages("en"), load_messages("es")
    assert set(en) == set(es)
    assert REQUIRED_CODES <= set(en) and REQUIRED_CODES <= set(es)
    assert all(en[c].strip() and es[c].strip() for c in REQUIRED_CODES)


def test_every_code_the_kernel_raises_is_catalogued():
    import re
    from pathlib import Path

    src = Path(__file__).parent.parent / "src" / "oaf_kernel"
    emitted: set[str] = set()
    for path in src.glob("*.py"):
        text = path.read_text()
        emitted |= set(re.findall(r'ApiError\(\s*"([a-z_]+\.[a-z_]+)"', text))
        emitted |= set(re.findall(r'_respond\(request, "([a-z_]+\.[a-z_]+)"', text))
        # fallback codes passed as the default of a lookup: ``_HTTP_CODES.get(status, "code")``
        emitted |= set(re.findall(r'\.get\([^,()]+(?:\.[a-z_]+)?,\s*"([a-z_]+\.[a-z_]+)"\)', text))
        table = re.search(r"_HTTP_CODES = \{[^}]*\}", text)
        if table:
            emitted |= set(re.findall(r'"([a-z_]+\.[a-z_]+)"', table.group(0)))
    assert {
        "request.bad_cursor",
        "request.bad_id",
        "platform.internal",
        "platform.unavailable",
        "request.not_found",
        "request.http_error",
    } <= emitted
    for code in emitted:
        assert_known_code(code)


def test_seed_codes_present():
    required = {
        "platform.database_unreachable",
        "request.bad_id",
        "request.validation",
        "tenant.not_found",
        "auth.unauthenticated",
        "auth.forbidden",
    }
    assert required <= set(load_messages("en"))


def test_details_and_unknown_code_fall_back():
    app = FastAPI()
    install_error_handler(app)

    @app.get("/y")
    def y() -> None:
        raise ApiError("nope.unknown", status=418, details={"k": 1})

    r = TestClient(app).get("/y")
    e = r.json()["error"]
    assert r.status_code == 418 and e["details"] == {"k": 1}
    assert e["message"] == "nope.unknown"


def test_default_details_is_empty_object(client_with_route_raising_not_found):
    assert client_with_route_raising_not_found.get("/x").json()["error"]["details"] == {}


def test_request_validation_error_uses_same_shape():
    app = FastAPI()
    install_error_handler(app)

    @app.get("/n")
    def n(count: int) -> int:
        return count

    r = TestClient(app).get("/n?count=abc")
    e = r.json()["error"]
    assert r.status_code == 422 and e["code"] == "request.validation" and e["request_id"]
    assert e["details"]["errors"]


def _app() -> TestClient:
    app = FastAPI()
    install_error_handler(app)

    @app.get("/only-get")
    def only_get() -> dict[str, int]:
        return {}

    @app.get("/boom")
    def boom() -> None:
        raise RuntimeError("secret internals")

    @app.get("/leak")
    def leak() -> None:
        raise ApiError("request.validation", details={"token": "abc", "ok": 1})

    return TestClient(app, raise_server_exceptions=False)


def test_unknown_route_uses_error_shape():
    r = _app().get("/nope", headers={"Accept-Language": "es"})
    e = r.json()["error"]
    assert r.status_code == 404 and "detail" not in r.json()
    assert e["code"] == "request.not_found" and e["request_id"]
    assert e["message"] == load_messages("es")["request.not_found"]


def test_wrong_method_uses_error_shape_and_keeps_allow_header():
    r = _app().post("/only-get")
    assert r.status_code == 405 and r.json()["error"]["code"] == "request.method_not_allowed"
    assert "GET" in r.headers["allow"]


def test_unhandled_exception_is_500_with_request_id():
    r = _app().get("/boom", headers={"X-Request-ID": "rid-9"})
    e = r.json()["error"]
    assert r.status_code == 500 and e["code"] == "platform.internal"
    assert e["request_id"] == "rid-9" and r.headers["X-Request-ID"] == "rid-9"
    assert "secret internals" not in r.text


def test_unhandled_exception_without_header_still_has_request_id():
    assert _app().get("/boom").json()["error"]["request_id"]


def test_details_are_redacted():
    e = _app().get("/leak").json()["error"]
    assert e["details"] == {"token": "[secret]", "ok": 1}


def test_assert_known_code_accepts_catalogued_codes():
    for code in load_messages("en"):
        assert_known_code(code)


@pytest.mark.parametrize("code", ["nope.nothing", "", "request.http_418"])
def test_assert_known_code_raises_for_unknown(code):
    with pytest.raises(UnknownErrorCode):
        assert_known_code(code)


@pytest.mark.parametrize("missing", ["en", "es"])
def test_assert_known_code_needs_both_catalogues(monkeypatch, missing):
    from oaf_kernel import errors

    def fake(language: str) -> dict[str, str]:
        return {} if language == missing else {"only.one": "x"}

    monkeypatch.setattr(errors, "_load", fake)
    with pytest.raises(UnknownErrorCode) as e:
        assert_known_code("only.one")
    assert str(e.value) == f"error code 'only.one' has no message in: {missing}"


def test_spanish_messages_are_translated():
    en, es = load_messages("en"), load_messages("es")
    assert all(es[k] != en[k] for k in en)


@pytest.mark.parametrize("status", [400, 401, 403, 409, 418, 429, 500, 503])
def test_any_http_exception_status_yields_a_catalogued_code(status):
    from starlette.exceptions import HTTPException

    app = FastAPI()
    install_error_handler(app)

    @app.get("/x")
    def x() -> None:
        raise HTTPException(status_code=status)

    client = TestClient(app, raise_server_exceptions=False)
    en = load_messages("en")
    es = load_messages("es")
    body = {
        lang: client.get("/x", headers={"Accept-Language": lang}).json()["error"]
        for lang in ("en", "es")
    }
    code = body["en"]["code"]
    assert client.get("/x").status_code == status
    assert_known_code(code)
    assert body["en"]["message"] == en[code] and body["es"]["message"] == es[code]
    assert body["en"]["message"] != code and body["es"]["message"] != body["en"]["message"]
