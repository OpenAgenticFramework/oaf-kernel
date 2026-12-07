# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

import base64
import json

import pytest
from fastapi import Depends, FastAPI
from fastapi.testclient import TestClient

from oaf_kernel.errors import ApiError, install_error_handler
from oaf_kernel.pagination import Page, PageParams, decode_cursor, encode_cursor, page_params


def test_page_limit_capped():
    with pytest.raises(ApiError):
        PageParams(limit=201)


@pytest.mark.parametrize("limit", [0, -1])
def test_page_limit_floor(limit):
    with pytest.raises(ApiError):
        PageParams(limit=limit)


def test_defaults():
    p = PageParams()
    assert p.limit == 50 and p.cursor is None
    assert PageParams(limit=200).limit == 200


def test_cursor_roundtrip_is_urlsafe(ctx_a):
    c = encode_cursor({"after": "run_x", "n": 3}, ctx_a)
    assert all(ch.isalnum() or ch in "-_" for ch in c)
    assert decode_cursor(c, ctx_a) == {"after": "run_x", "n": 3}


def _raw(obj):
    raw = json.dumps(obj).encode()
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


@pytest.mark.parametrize(
    "bad",
    [
        "!!!",
        "bm90anNvbg",
        "",
        _raw([1]),
        _raw({"p": {}}),
        _raw({"t": "ten_a"}),
        _raw({"t": "ten_a", "p": []}),
        _raw({"t": 1, "p": {}}),
        "\u00e9",
    ],
)
def test_bad_cursor_raises(bad, ctx_a):
    with pytest.raises(ApiError) as exc:
        decode_cursor(bad, ctx_a)
    assert exc.value.code == "request.bad_cursor" and exc.value.status == 400


def test_cursor_naming_another_tenant_is_bad_cursor(ctx_a, ctx_b):
    with pytest.raises(ApiError) as e:
        decode_cursor(encode_cursor({"after": "x"}, ctx_b), ctx_a)
    assert e.value.code == "request.bad_cursor" and e.value.status == 400


def test_cursor_embeds_the_callers_tenant(ctx_a):
    c = encode_cursor({"after": "x"}, ctx_a)
    assert "ten_a" in base64.urlsafe_b64decode(c + "=" * (-len(c) % 4)).decode()


def test_page_model():
    p = Page[int](items=[1, 2], next_cursor=None)
    assert p.model_dump() == {"items": [1, 2], "next_cursor": None}


def test_query_dependency():
    app = FastAPI()
    install_error_handler(app)

    @app.get("/l")
    def listing(p: PageParams = Depends(page_params)) -> Page[str]:  # noqa: B008
        return Page[str](items=[str(p.limit)], next_cursor=p.cursor)

    c = TestClient(app)
    assert c.get("/l").json() == {"items": ["50"], "next_cursor": None}
    assert c.get("/l?limit=7&cursor=abc").json() == {"items": ["7"], "next_cursor": "abc"}
    r = c.get("/l?limit=201")
    assert r.status_code == 400 and r.json()["error"]["code"] == "request.validation"


def test_noncanonical_base64_is_rejected(ctx_a):
    good = encode_cursor({"after": "x"}, ctx_a)
    for bad in (
        "!!!!" + good,
        good + "=",
        good + "==",
        good + "\n",
        " " + good,
        good[:-1] + "+",
    ):
        with pytest.raises(ApiError) as e:
            decode_cursor(bad, ctx_a)
        assert e.value.code == "request.bad_cursor"


def test_stray_trailing_bits_are_rejected(ctx_a):
    raw = json.dumps({"p": {"a": 1}, "t": "ten_a"}, separators=(",", ":")).encode()
    canonical = base64.urlsafe_b64encode(raw).rstrip(b"=").decode()
    assert decode_cursor(canonical, ctx_a) == {"a": 1}
    alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
    tweaked = canonical[:-1] + alphabet[(alphabet.index(canonical[-1]) + 1) % 64]
    if len(raw) % 3:  # the last character carries unused bits only when a pad was dropped
        with pytest.raises(ApiError):
            decode_cursor(tweaked, ctx_a)


def test_decoder_recursion_failure_is_bad_cursor(ctx_a, monkeypatch):
    # json.loads raises RecursionError on pathological nesting; whatever the interpreter's limit,
    # the caller must see request.bad_cursor, never an unhandled exception.
    def boom(*args: object, **kwargs: object) -> object:
        raise RecursionError

    monkeypatch.setattr(json, "loads", boom)
    with pytest.raises(ApiError) as e:
        decode_cursor(encode_cursor({"after": "x"}, ctx_a), ctx_a)
    assert e.value.code == "request.bad_cursor"


def test_deeply_nested_cursor_is_bad_cursor(ctx_a):
    for depth in (1400, 10_000):
        nested = ("[" * depth + "]" * depth).encode()
        cursor = base64.urlsafe_b64encode(nested).rstrip(b"=").decode()
        with pytest.raises(ApiError) as e:
            decode_cursor(cursor, ctx_a)
        assert e.value.code == "request.bad_cursor"


def test_oversized_but_otherwise_valid_cursor_is_bad_cursor(ctx_a):
    raw = json.dumps({"t": "ten_a", "p": {"a": "x" * 5000}}, separators=(",", ":")).encode()
    cursor = base64.urlsafe_b64encode(raw).rstrip(b"=").decode()
    assert len(cursor) > 4096
    with pytest.raises(ApiError) as e:
        decode_cursor(cursor, ctx_a)
    assert e.value.code == "request.bad_cursor"


def test_encoding_an_oversized_position_is_refused(ctx_a):
    with pytest.raises(ValueError):
        encode_cursor({"after": "x" * 5000}, ctx_a)
    assert len(encode_cursor({"after": "x" * 2500}, ctx_a)) <= 4096


def _cursor_of(text: str) -> str:
    return base64.urlsafe_b64encode(text.encode()).rstrip(b"=").decode()


@pytest.mark.parametrize(
    "payload",
    [
        '{"p":{},"p":{"after":"x"},"t":"ten_a"}',  # duplicate key
        '{"p":{"after":"x"},"t":"ten_a","t":"ten_b"}',
        '{"p": {"after": "x"}, "t": "ten_a"}',  # whitespace
        '{"t":"ten_a","p":{"after":"x"}}',  # not the canonical key order
        '{"p":{"after":"x"},"t":"ten_a","x":1}',  # extra envelope field
        '{"p":{"after":"x"}}',  # missing tenant
        '{"p":{"n":NaN},"t":"ten_a"}',
        '{"p":{"n":Infinity},"t":"ten_a"}',
        '{"p":{"n":-Infinity},"t":"ten_a"}',
        '{"p":{"after":"\\u0078"},"t":"ten_a"}',  # alternative encoding of "x"
        '{"p":{"n":1e2},"t":"ten_a"}',
        '{"p":[],"t":"ten_a"}',
        '{"p":{"after":"x"},"t":"ten_a"} ',
    ],
)
def test_only_the_canonical_envelope_is_accepted(payload, ctx_a):
    with pytest.raises(ApiError) as e:
        decode_cursor(_cursor_of(payload), ctx_a)
    assert e.value.code == "request.bad_cursor"


def test_the_canonical_envelope_is_accepted(ctx_a):
    assert decode_cursor(_cursor_of('{"p":{"after":"x"},"t":"ten_a"}'), ctx_a) == {"after": "x"}


def test_encoder_refuses_non_finite_numbers(ctx_a):
    with pytest.raises(ValueError):
        encode_cursor({"n": float("nan")}, ctx_a)


@pytest.mark.parametrize(
    "payload",
    [
        '{"p":{"n":1e400},"t":"ten_a"}',
        '{"p":{"n":-1e400},"t":"ten_a"}',
        '{"p":{"n":[1e999]},"t":"ten_a"}',
    ],
)
def test_overflowing_numbers_are_bad_cursor_not_value_error(payload, ctx_a):
    with pytest.raises(ApiError) as e:
        decode_cursor(_cursor_of(payload), ctx_a)
    assert e.value.code == "request.bad_cursor"


def test_finite_numbers_still_round_trip(ctx_a):
    position = {"n": 1.5, "m": 3, "big": 2**70}
    assert decode_cursor(encode_cursor(position, ctx_a), ctx_a) == position
