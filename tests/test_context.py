# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

from typing import get_args

import pytest
from fastapi import Depends, FastAPI
from fastapi.testclient import TestClient
from pydantic import SecretStr, ValidationError

from oaf_kernel.context import (
    Actor,
    AuditSource,
    CredentialKind,
    FakeContextResolver,
    TenantContext,
    current_context,
    set_context_resolver,
)
from oaf_kernel.errors import install_error_handler


def make_ctx(request_id: str = "req_1") -> TenantContext:
    return TenantContext(
        tenant_id="ten_a",
        actor=Actor(kind="user", id="usr_1"),
        credential="session",
        credential_hash=SecretStr("deadbeef"),
        source="ui",
        request_id=request_id,
    )


def make_app() -> TestClient:
    app = FastAPI()
    install_error_handler(app)

    @app.get("/me")
    def me(ctx: TenantContext = Depends(current_context)) -> dict[str, str]:  # noqa: B008
        return {"tenant": ctx.tenant_id, "actor": ctx.actor.id}

    return TestClient(app)


def test_context_is_frozen():
    ctx = make_ctx()
    with pytest.raises(ValidationError):
        ctx.tenant_id = "ten_b"  # type: ignore[misc]


def test_actor_and_credential_are_closed_sets():
    with pytest.raises(ValidationError):
        Actor(kind="robot", id="x")  # type: ignore[arg-type]
    with pytest.raises(ValidationError):
        TenantContext(
            tenant_id="t",
            actor=Actor(kind="user", id="u"),
            credential="cookie",
            credential_hash=SecretStr("h"),
            source="ui",
            request_id="r",  # type: ignore[arg-type]
        )


def test_no_resolver_is_unauthenticated():
    r = make_app().get("/me")
    assert r.status_code == 401 and r.json()["error"]["code"] == "auth.unauthenticated"


def test_fake_resolver_supplies_context():
    set_context_resolver(FakeContextResolver(make_ctx()))
    assert make_app().get("/me").json() == {"tenant": "ten_a", "actor": "usr_1"}


def test_fake_resolver_none_is_unauthenticated():
    fake = FakeContextResolver(None)
    set_context_resolver(fake)
    assert make_app().get("/me").status_code == 401
    fake.set(make_ctx())
    assert make_app().get("/me").status_code == 200


def test_resolver_is_async():
    import inspect

    assert inspect.iscoroutinefunction(FakeContextResolver.resolve)
    assert inspect.iscoroutinefunction(current_context)

    class Custom:
        async def resolve(self, request):  # type: ignore[no-untyped-def]
            return make_ctx("req_custom")

    set_context_resolver(Custom())
    assert make_app().get("/me").status_code == 200


def test_credential_kinds_are_the_seven_platform_kinds():
    assert set(get_args(CredentialKind)) == {
        "session",
        "api_key",
        "run",
        "delegation",
        "job",
        "approval_link",
        "file_link",
    }
    assert "run_token" not in get_args(CredentialKind)


@pytest.mark.parametrize("kind", get_args(CredentialKind))
def test_every_credential_kind_builds_a_context(kind):
    ctx = make_ctx().model_copy(update={"credential": kind})
    assert ctx.credential == kind
    TenantContext.model_validate({**_as_input(make_ctx()), "credential": kind})


def _as_input(ctx: TenantContext) -> dict[str, object]:
    return {
        "tenant_id": ctx.tenant_id,
        "actor": ctx.actor,
        "credential": ctx.credential,
        "credential_hash": ctx.credential_hash,
        "source": ctx.source,
        "request_id": ctx.request_id,
    }


def test_run_token_is_no_longer_a_kind():
    with pytest.raises(ValidationError):
        TenantContext.model_validate({**_as_input(make_ctx()), "credential": "run_token"})


def test_actor_kind_gains_job():
    assert Actor(kind="job", id="job_1").kind == "job"


def test_credential_hash_never_in_repr_or_dump(ctx):
    assert ctx.credential_hash.get_secret_value() == "deadbeef"
    assert "deadbeef" not in repr(ctx) and "deadbeef" not in str(ctx)
    # the field itself is left out of repr (SecretStr alone would only mask the value)
    assert "credential_hash" not in repr(ctx) and "credential_hash" not in str(ctx)
    assert "SecretStr" not in repr(ctx)
    assert "deadbeef" not in ctx.model_dump_json()
    assert "deadbeef" not in str(ctx.model_dump())
    assert "credential_hash" not in ctx.model_dump()
    assert "credential_hash" not in ctx.model_dump(mode="json")


def test_credential_hash_is_required():
    data = _as_input(make_ctx())
    del data["credential_hash"]
    with pytest.raises(ValidationError):
        TenantContext.model_validate(data)


def test_source_on_context_is_required_and_typed():
    data = _as_input(make_ctx())
    del data["source"]
    with pytest.raises(ValidationError):
        TenantContext.model_validate(data)
    with pytest.raises(ValidationError):
        TenantContext.model_validate({**_as_input(make_ctx()), "source": "carrier_pigeon"})


def test_audit_sources_are_the_seven_entry_points():
    assert set(get_args(AuditSource)) == {
        "ui",
        "api_key",
        "mcp",
        "assistant",
        "publisher",
        "system",
        "file_link",
    }
