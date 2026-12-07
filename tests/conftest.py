# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

from collections.abc import Iterator

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from pydantic import SecretStr

from oaf_kernel.context import Actor, TenantContext, reset_context_resolver
from oaf_kernel.errors import ApiError, install_error_handler

pytest_plugins = ["pytester", "dbfixtures"]


@pytest.fixture(autouse=True)
def _clean_resolver() -> Iterator[None]:
    yield
    reset_context_resolver()


@pytest.fixture
def client_with_route_raising_not_found() -> TestClient:
    app = FastAPI()
    install_error_handler(app)

    @app.get("/x")
    def x() -> None:
        raise ApiError("tenant.not_found", status=404)

    return TestClient(app)


def build_context(tenant_id: str = "ten_a", credential_hash: str = "deadbeef") -> TenantContext:
    return TenantContext(
        tenant_id=tenant_id,
        actor=Actor(kind="user", id="usr_1"),
        credential="session",
        credential_hash=SecretStr(credential_hash),
        source="ui",
        request_id="req_1",
    )


@pytest.fixture
def ctx() -> TenantContext:
    return build_context()


@pytest.fixture
def ctx_a() -> TenantContext:
    return build_context("ten_a")


@pytest.fixture
def ctx_b() -> TenantContext:
    return build_context("ten_b")
