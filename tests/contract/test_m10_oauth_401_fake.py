# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""Runs ``M10ConnectionAttentionSuite`` against ``FakeBroker`` over ``FakeToolsInternal`` (M10
sections 3, 6 and 7, amended 2026-11-20, oaf-runner#5): the broker's 401 rule on a connection route.

The harness plays both platform halves the rule meets: M05 is ``FakeTools`` served through
``FakeToolsInternal`` (the run-scope check, ``last_refresh_run``, the idempotent mark), and M03 is
``FakeVault``, into which a refreshed token is written as ``M03.replace_secret_value`` would, so the
broker's re-read of the credential sees it. Every token here is planted.
"""

import base64
import itertools
from dataclasses import dataclass, field
from datetime import timedelta
from typing import Literal

import pytest
from pydantic import SecretStr

from oaf_kernel.context import Actor, CredentialKind, TenantContext
from oaf_kernel.contracts.m01_identity import BrokerBinding
from oaf_kernel.contracts.m03_vault import SecretValue
from oaf_kernel.contracts.m05_tools import (
    NeedsAttentionReported,
    ReportNeedsAttention,
    RequestTokenRefresh,
    TokenRefreshOutcome,
)
from oaf_kernel.contracts.m10_runner import OAUTH_RETRY_BODY_MAX_BYTES, AllowedRequest, RouteBinding
from oaf_kernel.fakes.m01_identity import FakeIdentity
from oaf_kernel.fakes.m03_vault import FakeVault
from oaf_kernel.fakes.m05_tools import FakeTools, FakeToolsInternal
from oaf_kernel.fakes.m10_broker import (
    BrokerRequest,
    BrokerRoute,
    FakeBroker,
    UpstreamRequest,
    UpstreamResponse,
)
from oaf_kernel.ids import new_id
from oaf_kernel.testing.harness import REAL_ONLY, SUITES
from oaf_kernel.testing.m10_oauth_401 import (
    CONNECTION_ATTENTION_SECTION_7,
    UPSTREAM_401_BODY,
    M10ConnectionAttentionSuite,
)
from oaf_kernel.testing.m10_runner import Answer, BrokerRun, Forwarded

TENANT = "ten_" + "b" * 32
BOX_ADDRESS = "172.30.0.2"
PUBLIC = ("151.101.1.1",)
_SEQ = itertools.count(1)
_ALLOWED = (
    AllowedRequest(method="GET", path="/v1/items"),
    AllowedRequest(method="POST", path="/v1/items"),
)


@dataclass
class Sink:
    requests: list[UpstreamRequest] = field(default_factory=list)

    async def __call__(self, request: UpstreamRequest) -> UpstreamResponse:
        self.requests.append(request)
        return UpstreamResponse(
            status=200, headers=(("content-type", "application/json"),), body=b'{"ok":true}'
        )


class RecordingM05:
    """``ToolsInternalV1``'s two operations as the broker reaches them, recorded at M05's side
    of the boundary. A refreshed token is written into M03 as the refresh job does."""

    def __init__(self, tools: FakeTools, vault: FakeVault, admin: TenantContext) -> None:
        self.tools = tools
        self.vault = vault
        self.admin = admin
        self.vault_secret: dict[str, str] = {}  # connection id -> FakeVault secret id
        self.calls: list[tuple[str, str]] = []

    def _served(self) -> FakeToolsInternal:
        return FakeToolsInternal(self.tools, None)  # type: ignore[arg-type]

    async def request_token_refresh(self, request: RequestTokenRefresh) -> TokenRefreshOutcome:
        self.calls.append(("refresh", request.connection_id))
        answer = await self._served().request_token_refresh(request)
        if answer.outcome == "refreshed":
            row = self.tools._row_by_id(request.connection_id)  # noqa: SLF001
            value = self.tools.vault.value(row.info.secret_id)
            assert value is not None
            await self.vault.replace_secret_value(
                self.admin,
                self.vault_secret[request.connection_id],
                SecretValue(kind="api_key", fields={"api_key": value}),
            )
        return answer

    async def report_connection_needs_attention(
        self, request: ReportNeedsAttention
    ) -> NeedsAttentionReported:
        self.calls.append((request.reason_code, request.connection_id))
        return await self._served().report_connection_needs_attention(request)


class FakeConnectionAttentionHarness:
    kind: Literal["fake"] = "fake"
    retry_body_max = OAUTH_RETRY_BODY_MAX_BYTES

    def __init__(self) -> None:
        self.identity = FakeIdentity()
        self.vault = FakeVault(clock=self.identity.now)
        self.tools = FakeTools()
        self.m05: RecordingM05 | None = None
        self.broker: FakeBroker | None = None
        self.sinks: dict[str, Sink] = {}
        self._runs: dict[str, tuple[TenantContext, str]] = {}  # run id -> (run ctx, connection)

    async def context(self, tenant: str, kind: CredentialKind, role: str | None = None):
        return TenantContext(
            tenant_id=TENANT,
            actor=Actor(kind="user", id=new_id("usr")),
            credential=kind,
            credential_hash=SecretStr("hash-planted"),
            source="ui",
            request_id=new_id("req"),
        )

    async def _ready(self) -> tuple[FakeBroker, RecordingM05]:
        if self.broker is None or self.m05 is None:
            await self.vault.create_initial_master_key()
            await self.vault.create_tenant_key_for(
                None, self.vault.plant_lifecycle_row(op="create", tenant=TENANT, by="setup")
            )
            self.identity.set_tenant(TENANT)
            admin = await self.context("t", "session")
            self.m05 = RecordingM05(self.tools, self.vault, admin)
            self.broker = FakeBroker(self.identity, self.vault, connections=self.m05)
        return self.broker, self.m05

    async def connection_run(self, auth: Literal["oauth", "api_key"]) -> BrokerRun:
        broker, m05 = await self._ready()
        owner = await self.context("t", "session")
        planted = f"planted-access-{next(_SEQ)}"
        if auth == "oauth":
            info = self.tools.add_connection(
                owner, name="mail", kind="gmail", status="ok", secret=planted
            )
        else:
            info = self.tools.add_connection(
                owner, name="gh", repository="acme/demo", status="ok", secret=planted
            )
        connection_id = info.connection_id
        secret = await self.vault.create_secret(
            m05.admin,
            f"s-{connection_id}",
            SecretValue(kind="api_key", fields={"api_key": planted}),
        )
        m05.vault_secret[connection_id] = secret.id
        run_id = new_id("run")
        _, run = self.identity.issue("run", TENANT, run_id, timedelta(minutes=30))
        assert run is not None
        self.tools.bind(run_id, [connection_id])
        self.vault.bind(run_id, connection_id, secret.id)
        routes = (f"{connection_id}.api", f"{connection_id}.send")
        for name in routes:
            sink = Sink()
            self.sinks[name] = sink
            broker.add_route(
                BrokerRoute(
                    name,
                    sink,
                    connection_id=connection_id,
                    auth=auth,
                    addresses=PUBLIC,
                    allowed=_ALLOWED,
                )
            )
        broker.open_run(
            run, [RouteBinding(route=name, connection_id=connection_id) for name in routes]
        )
        token = await broker.issue_broker_token(run, run_id)
        await broker.bind_broker_token(run, run_id, BrokerBinding(box_address=BOX_ADDRESS))
        self._runs[run_id] = (run, connection_id)
        return BrokerRun(run_id=run_id, token=token.get_secret_value(), routes=routes)

    async def call(
        self, run: BrokerRun, route: str, *, method: str = "GET", body: bytes = b""
    ) -> Answer:
        broker, _ = await self._ready()
        response = await broker.handle(
            BrokerRequest(
                method=method,
                target=f"/c/{route}/v1/items",
                source=BrokerBinding(box_address=BOX_ADDRESS),
                headers=[("x-api-key", run.token)],
                body=body,
            )
        )
        call = broker.calls[-1]
        return Answer(
            status=response.status,
            code=response.code,
            headers=response.headers,
            body=response.body,
            body_read=call.body_read,
            upstream_called=call.upstream_called,
        )

    async def script_upstream_status(
        self, run: BrokerRun, route: str, status: int, *, times: int = 1
    ) -> None:
        broker, _ = await self._ready()
        broker.script_upstream_status(
            route,
            status,
            times,
            headers=(("content-type", "application/json"), ("www-authenticate", "Bearer")),
            body=UPSTREAM_401_BODY,
        )

    async def script_refresh_outcome(
        self, run: BrokerRun, outcome: Literal["refreshed", "failed"]
    ) -> None:
        self.tools.script_refresh_outcome(self._runs[run.run_id][1], outcome)

    async def asked_by_an_earlier_box(self, run: BrokerRun) -> None:
        ctx, connection_id = self._runs[run.run_id]
        await self.tools.request_token_refresh(ctx, connection_id)

    async def refresh_asks(self, run: BrokerRun) -> int:
        _, m05 = await self._ready()
        return m05.calls.count(("refresh", self._runs[run.run_id][1]))

    async def reports(self, run: BrokerRun) -> list[str]:
        _, m05 = await self._ready()
        connection_id = self._runs[run.run_id][1]
        return [reason for reason, cid in m05.calls if cid == connection_id and reason != "refresh"]

    async def needs_attention_events(self, run: BrokerRun) -> int:
        connection_id = self._runs[run.run_id][1]
        return sum(
            1
            for _, event, payload in self.tools.events
            if event == "tools.connection.needs_attention"
            and payload["connection_id"] == connection_id
        )

    async def forwarded(self, run: BrokerRun, route: str) -> list[Forwarded]:
        return [
            Forwarded(method=r.method, path=r.path, headers=r.headers, body=r.body)
            for r in self.sinks[route].requests
        ]


@pytest.fixture
def harness() -> FakeConnectionAttentionHarness:
    return FakeConnectionAttentionHarness()


class TestM10ConnectionAttentionFake(M10ConnectionAttentionSuite):
    """The suite against the fakes: no ``REAL_ONLY`` names."""


def test_connection_attention_suite_is_section_7() -> None:
    assert SUITES["M10ConnectionAttentionSuite"] is M10ConnectionAttentionSuite
    assert "M10ConnectionAttentionSuite" not in REAL_ONLY
    written = {n for n in dir(M10ConnectionAttentionSuite) if n.startswith("test_")}
    assert written == set(CONNECTION_ATTENTION_SECTION_7)
    assert len(CONNECTION_ATTENTION_SECTION_7) == 7
    assert OAUTH_RETRY_BODY_MAX_BYTES == 64 * 1024


def test_a_connection_route_names_its_auth_and_no_other_does() -> None:
    async def up(request: UpstreamRequest) -> UpstreamResponse:
        return UpstreamResponse(status=200)

    with pytest.raises(ValueError, match="auth"):
        BrokerRoute("c.api", up, connection_id="con_1")
    with pytest.raises(ValueError, match="auth"):
        BrokerRoute("llm", up, provider_id="prv_1", auth="api_key")
    with pytest.raises(ValueError, match="auth"):
        BrokerRoute("docs", up, inject_header=None, auth="oauth")
    assert BrokerRoute("c.api", up, connection_id="con_1", auth="oauth").auth == "oauth"


async def test_without_m05_an_oauth_401_fails_closed() -> None:
    """Worker ruling (oaf-kernel#246): with no M05 to ask, an oauth route's 401 is a refused
    refresh: 409, the connection marked for the run, and nothing retried."""
    h = FakeConnectionAttentionHarness()
    await h._ready()  # noqa: SLF001
    assert h.broker is not None
    h.broker.connections = None
    run = await h.connection_run("oauth")
    await h.script_upstream_status(run, run.routes[0], 401)
    first = await h.call(run, run.routes[0])
    assert (first.status, first.code) == (409, "broker.connection_needs_attention")
    later = await h.call(run, run.routes[1])
    assert (later.code, later.upstream_called) == ("broker.connection_needs_attention", False)
    assert len(await h.forwarded(run, run.routes[0])) == 1


async def test_a_refresh_that_raises_fails_closed_and_asks_no_more() -> None:
    h = FakeConnectionAttentionHarness()
    run = await h.connection_run("oauth")
    h.tools.fail_next("request_token_refresh", "connection.not_found")
    await h.script_upstream_status(run, run.routes[0], 401)
    answer = await h.call(run, run.routes[0])
    assert (answer.status, answer.code) == (409, "broker.connection_needs_attention")
    again = await h.call(run, run.routes[0])
    assert (again.code, again.upstream_called) == ("broker.connection_needs_attention", False)
    assert await h.refresh_asks(run) == 1 and await h.reports(run) == []


async def test_the_runs_marks_survive_a_new_box_in_the_same_broker() -> None:
    h = FakeConnectionAttentionHarness()
    run = await h.connection_run("oauth")
    await h.script_upstream_status(run, run.routes[0], 401, times=2)
    await h.call(run, run.routes[0])
    assert h.broker is not None
    ctx, connection_id = h._runs[run.run_id]  # noqa: SLF001
    h.broker.open_run(
        ctx, [RouteBinding(route=name, connection_id=connection_id) for name in run.routes]
    )
    answer = await h.call(run, run.routes[1])
    assert (answer.code, answer.upstream_called) == ("broker.connection_needs_attention", False)
    assert h.broker.marked(TENANT, run.run_id) == {connection_id}


async def test_an_echoed_old_or_new_token_is_redacted_after_a_retry() -> None:
    """The retry's answer is scanned for the credential it was sent with and the one before."""
    h = FakeConnectionAttentionHarness()
    run = await h.connection_run("oauth")
    route = run.routes[0]
    old = h.tools.vault.value(h.tools._row_by_id(h._runs[run.run_id][1]).info.secret_id)  # noqa: SLF001
    assert old is not None
    sink = h.sinks[route]

    async def echo(request: UpstreamRequest) -> UpstreamResponse:
        sink.requests.append(request)
        injected = dict((n.lower(), v) for n, v in request.headers)["authorization"]
        encoded = base64.b64encode(f"x-access-token:{old}".encode()).decode()
        return UpstreamResponse(
            status=200, body=f"{old}|{injected}|{encoded}|Bearer {old}".encode()
        )

    assert h.broker is not None
    h.broker._routes[route] = BrokerRoute(  # noqa: SLF001
        route,
        echo,
        connection_id=h._runs[run.run_id][1],
        auth="oauth",
        addresses=PUBLIC,
        allowed=_ALLOWED,
    )
    await h.script_upstream_status(run, route, 401)
    answer = await h.call(run, route)
    new = h.tools.vault.value(h.tools._row_by_id(h._runs[run.run_id][1]).info.secret_id)  # noqa: SLF001
    assert answer.status == 200 and new and new != old
    assert old.encode() not in answer.body and new.encode() not in answer.body
    assert base64.b64encode(f"x-access-token:{old}".encode()) not in answer.body


async def test_a_mark_made_while_a_refresh_is_awaited_stops_its_retry() -> None:
    """Review round 1: request A awaits its refresh; meanwhile request B on the connection's other
    route meets a 401 with the budget spent and marks it. A's ``refreshed`` must not forward."""
    h = FakeConnectionAttentionHarness()
    run = await h.connection_run("oauth")
    first, second = run.routes
    assert h.m05 is not None
    inner = h.m05.request_token_refresh

    async def racing(request: RequestTokenRefresh) -> TokenRefreshOutcome:
        answer = await inner(request)  # M05 refreshed; the answer is still on its way back
        await h.script_upstream_status(run, second, 401)
        marked = await h.call(run, second)
        assert marked.code == "broker.connection_needs_attention"
        assert answer.outcome == "refreshed"
        return answer

    h.m05.request_token_refresh = racing  # type: ignore[method-assign]
    await h.script_upstream_status(run, first, 401)
    answer = await h.call(run, first)
    assert (answer.status, answer.code) == (409, "broker.connection_needs_attention")
    assert len(await h.forwarded(run, first)) == 1  # no retry after the mark
    assert await h.reports(run) == ["revoked"]
