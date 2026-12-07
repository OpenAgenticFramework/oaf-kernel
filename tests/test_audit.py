# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

import copy

from pydantic import SecretStr

from oaf_kernel.audit import SECRET_KEYS, AuditEntry, redact
from oaf_kernel.context import Actor
from oaf_kernel.time import utcnow


def test_audit_redacts_secrets_at_any_depth():
    out = redact({"name": "gmail", "config": {"token": "abc", "nested": [{"password": "p"}]}})
    assert out == {
        "name": "gmail",
        "config": {"token": "[secret]", "nested": [{"password": "[secret]"}]},
    }


def test_secret_keys_constant():
    assert {"password", "token", "secret", "api_key", "private_key"} <= SECRET_KEYS


def test_redacts_secretstr_values_anywhere():
    out = redact({"a": SecretStr("x"), "b": [SecretStr("y"), ("z", SecretStr("w"))]})
    assert out == {"a": "[secret]", "b": ["[secret]", ("z", "[secret]")]}


def test_redact_handles_tuples_and_lists_of_lists():
    out = redact({"x": ({"token": "t"}, [[{"api_key": "k"}]])})
    assert out == {"x": ({"token": "[secret]"}, [[{"api_key": "[secret]"}]])}


def test_redact_does_not_mutate_input():
    src = {"config": {"token": "abc", "items": [{"secret": "s"}]}, "s": SecretStr("q")}
    snapshot = copy.deepcopy({k: v for k, v in src.items() if k != "s"})
    redact(src)
    assert {k: v for k, v in src.items() if k != "s"} == snapshot
    assert isinstance(src["s"], SecretStr)


def test_non_secret_keys_untouched():
    assert redact({"tokens_used": 3, "name": "n"}) == {"tokens_used": 3, "name": "n"}


def test_audit_entry_fields():
    e = AuditEntry(
        tenant_id="ten_a",
        actor=Actor(kind="user", id="usr_1"),
        source="ui",
        action="connector.update",
        target_kind="connector",
        target_id="con_1",
        before=None,
        after={"a": 1},
        at=utcnow(),
        request_id="req_1",
    )
    assert e.before is None and e.after == {"a": 1}


import pytest  # noqa: E402
from pydantic import ValidationError  # noqa: E402


@pytest.mark.parametrize(
    "key",
    [
        "Password",
        "client_secret",
        "access_token",
        "refresh_token",
        "apiKey",
        "accessToken",
        "X-Api-Key",
        "authorization",
        "Authorization",
        "credential",
        "credentials",
        "apikey",
        "passphrase",
        "privateKey",
        "client-secret",
    ],
)
def test_ordinary_secret_key_spellings_are_redacted(key):
    assert redact({key: "v", "keep": 1}) == {key: "[secret]", "keep": 1}


@pytest.mark.parametrize("key", ["tokens_used", "name", "keyboard", "secretary", "api", "key"])
def test_non_secret_keys_survive(key):
    assert redact({key: "v"}) == {key: "v"}


def _entry(**kw):
    base = dict(
        tenant_id="ten_a",
        actor=Actor(kind="user", id="usr_1"),
        source="ui",
        action="a.b",
        target_kind="k",
        target_id="i",
        before=None,
        after=None,
        at=utcnow(),
        request_id="req_1",
    )
    return AuditEntry(**{**base, **kw})


def test_audit_entry_redacts_before_and_after():
    e = _entry(before={"token": "x"}, after={"cfg": {"client_secret": "y"}, "n": 1})
    assert e.before == {"token": "[secret]"}
    assert e.after == {"cfg": {"client_secret": "[secret]"}, "n": 1}


def test_audit_entry_rejects_naive_and_converts_to_utc():
    from datetime import UTC, datetime, timedelta, timezone

    with pytest.raises(ValidationError):
        _entry(at=datetime(2026, 1, 1))
    e = _entry(at=datetime(2026, 1, 1, 2, tzinfo=timezone(timedelta(hours=2))))
    assert e.at == datetime(2026, 1, 1, 0, tzinfo=UTC) and e.at.utcoffset() == timedelta(0)


def _entry(**over):  # type: ignore[no-untyped-def]
    base = dict(
        tenant_id="ten_a",
        actor=Actor(kind="user", id="usr_1"),
        source="ui",
        action="a.b",
        target_kind="k",
        target_id="k_1",
        before=None,
        after=None,
        at=utcnow(),
        request_id="req_1",
    )
    base.update(over)
    return AuditEntry(**base)


def test_scope_defaults_to_tenant_and_needs_a_tenant():
    assert _entry().scope == "tenant"
    with pytest.raises(ValidationError):
        _entry(tenant_id=None)


def test_installation_entry_has_no_tenant():
    e = _entry(scope="installation", tenant_id=None)
    assert e.tenant_id is None and e.scope == "installation"
    with pytest.raises(ValidationError):
        _entry(scope="installation", tenant_id="ten_a")


def test_unknown_scope_is_rejected():
    with pytest.raises(ValidationError):
        _entry(scope="global")


def test_file_link_is_an_audit_source():
    assert _entry(source="file_link").source == "file_link"


def test_job_actor_in_entry():
    assert _entry(actor=Actor(kind="job", id="job_1")).actor.kind == "job"
