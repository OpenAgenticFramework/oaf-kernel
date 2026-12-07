# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""Runs ``M05RunnerConnectionAttentionSuite`` against ``FakeToolsInternal`` over ``FakeTools``
(amended 2026-11-20, oaf-runner#5): the broker marks a revoked OAuth connection and asks for one
refresh. ``internal()`` builds a new ``FakeToolsInternal`` on every call, so nothing a test asked of
one client is remembered by the next: the once-per-run bound has to be the connection row's.
"""

import itertools
from typing import Any

import pytest
from pydantic import SecretStr, ValidationError

from oaf_kernel.context import Actor, CredentialKind, TenantContext
from oaf_kernel.contracts.m05_tools import (
    GITHUB_TOKEN,
    ConnectionKind,
    ReportNeedsAttention,
    RequestTokenRefresh,
    TokenRefreshOutcome,
    ToolsInternalV1,
    route_auth_for,
)
from oaf_kernel.db import bind_credential
from oaf_kernel.errors import ApiError
from oaf_kernel.fakes.m05_tools import GMAIL_ROUTES, FakeTools, FakeToolsInternal
from oaf_kernel.testing.harness import REAL_ONLY, SUITES
from oaf_kernel.testing.m05_tools import (
    RUNNER_ATTENTION_SECTION_7,
    M05RunnerConnectionAttentionSuite,
)

_SEQ = itertools.count(1)
_ACTOR_KIND = {"api_key": "api_key", "run": "run", "job": "job"}


def _ctx(tenant: str, kind: CredentialKind, actor_id: str | None = None) -> TenantContext:
    return TenantContext(
        tenant_id=tenant,
        actor=Actor(kind=_ACTOR_KIND.get(kind, "user"), id=actor_id or f"act_{next(_SEQ)}"),  # type: ignore[arg-type]
        credential=kind,
        credential_hash=SecretStr("hash-planted"),
        source="ui",
        request_id="req_1",
    )


class NoPins:
    async def get_run_pins(self, ctx: TenantContext, run_id: str) -> Any:
        raise AssertionError("the attention operations read no package pins")


class FakeRunnerAttentionHarness:
    kind = "fake"

    def __init__(self) -> None:
        self.fake = FakeTools()
        self._secret_of: dict[str, str] = {}

    async def context(self, tenant: str, kind: CredentialKind, role: str | None = None):
        ctx = _ctx(tenant, kind)
        self.fake.set_role(ctx.actor.id, role or "builder")  # type: ignore[arg-type]
        return ctx

    async def create_github_connection(self, ctx: TenantContext, repository: str, token: str):
        info = self.fake.add_connection(ctx, name="demo", repository=repository, secret=token)
        self._secret_of[info.connection_id] = info.secret_id
        return info.connection_id

    async def create_consented_oauth_connection(self, ctx: TenantContext) -> str:
        info = self.fake.add_connection(
            ctx, name="mail", kind="gmail", status="ok", secret=f"planted-access-{next(_SEQ)}"
        )
        self._secret_of[info.connection_id] = info.secret_id
        return info.connection_id

    async def run_context(self, tenant: str, connection_ids: list[str]) -> TenantContext:
        ctx = _ctx(tenant, "run", actor_id=f"run_{next(_SEQ):032x}")
        self.fake.bind(ctx.actor.id, connection_ids)
        return ctx

    async def script_refresh_outcome(self, connection_id: str, outcome: str) -> None:
        self.fake.script_refresh_outcome(connection_id, outcome)  # type: ignore[arg-type]

    async def provider_refreshes(self, connection_id: str) -> int:
        return self.fake.provider_refreshes.count(connection_id)

    async def access_token(self, connection_id: str) -> str | None:
        return self.fake.vault.value(self._secret_of[connection_id])

    async def status(self, connection_id: str) -> str:
        return self.fake._row_by_id(connection_id).info.status  # noqa: SLF001 -- a test read

    async def events(self, tenant: str, event_type: str) -> list[dict[str, Any]]:
        return [p for t, e, p in self.fake.events if t == tenant and e == event_type]

    def internal(self) -> ToolsInternalV1:
        return FakeToolsInternal(self.fake, NoPins())  # type: ignore[return-value]


@pytest.fixture
def harness() -> FakeRunnerAttentionHarness:
    return FakeRunnerAttentionHarness()


class TestM05RunnerAttentionFake(M05RunnerConnectionAttentionSuite):
    """Every name runs on the fake: none is ``REAL_ONLY``."""


def test_the_suite_is_registered_and_its_names_are_section_7s() -> None:
    assert SUITES["M05RunnerConnectionAttentionSuite"] is M05RunnerConnectionAttentionSuite
    assert "M05RunnerConnectionAttentionSuite" not in REAL_ONLY
    written = {n for n in dir(M05RunnerConnectionAttentionSuite) if n.startswith("test_")}
    assert written == set(RUNNER_ATTENTION_SECTION_7)
    assert len(RUNNER_ATTENTION_SECTION_7) == 8


def test_the_answer_and_request_shapes() -> None:
    assert TokenRefreshOutcome(outcome="refreshed").reason_key is None
    TokenRefreshOutcome(outcome="failed", reason_key="needs_attention")
    for bad in (
        {"outcome": "failed"},  # a failure names its reason
        {"outcome": "refreshed", "reason_key": "x"},  # only a failure does
        {"outcome": "already_asked", "reason_key": "x"},
        {"outcome": "retried"},
        {"outcome": "failed", "reason_key": "planted_secret_access_token"},  # closed set
        {"outcome": "refreshed", "access_token": "planted"},  # never a token field
    ):
        with pytest.raises(ValidationError):
            TokenRefreshOutcome.model_validate(bad)
    ReportNeedsAttention(connection_id="conn_1", reason_code="revoked")
    for reason in ("refresh_failed", "test_failed", ""):
        with pytest.raises(ValidationError):
            ReportNeedsAttention(connection_id="conn_1", reason_code=reason)  # type: ignore[arg-type]
    with pytest.raises(ValidationError):
        RequestTokenRefresh(connection_id="conn_1", run_id="run_1")  # type: ignore[call-arg]


def test_route_auth_follows_the_kinds_auth_method_and_delivery() -> None:
    assert route_auth_for(GITHUB_TOKEN) == "api_key"
    assert route_auth_for(GMAIL_ROUTES) == "oauth"
    # An api_key kind stays api_key; the one value comes from the kind, never a default.
    pasted: ConnectionKind = GMAIL_ROUTES.model_copy(update={"auth_method": "api_key"})
    assert route_auth_for(pasted) == "api_key"


async def test_a_refresh_is_recorded_on_the_row_before_the_provider_is_asked() -> None:
    """``last_refresh_run`` is written before the provider call, so a refusal the provider answers
    still spends the run's one ask."""
    h = FakeRunnerAttentionHarness()
    owner = await h.context("t1", "session", "builder")
    connection_id = await h.create_consented_oauth_connection(owner)
    run = await h.run_context("t1", [connection_id])
    await h.script_refresh_outcome(connection_id, "failed")
    with bind_credential(run):
        await h.internal().request_token_refresh(RequestTokenRefresh(connection_id=connection_id))
    assert h.fake._row_by_id(connection_id).last_refresh_run == run.actor.id  # noqa: SLF001
    with pytest.raises(ValueError):
        h.fake.script_refresh_outcome(connection_id, "already_asked")  # type: ignore[arg-type]


async def test_the_in_process_refresh_admits_only_a_run_of_the_connection() -> None:
    h = FakeRunnerAttentionHarness()
    owner = await h.context("t1", "session", "builder")
    connection_id = await h.create_consented_oauth_connection(owner)
    with pytest.raises(ApiError) as refused:
        await h.fake.request_token_refresh(owner, connection_id)
    assert refused.value.code == "auth.credential_kind_not_accepted"
    stranger = await h.run_context("t1", [])
    with pytest.raises(ApiError) as missing:
        await h.fake.request_token_refresh(stranger, connection_id)
    assert missing.value.code == "connection.not_found"
    assert h.fake.provider_refreshes == []
