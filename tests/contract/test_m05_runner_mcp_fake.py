# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""Runs ``M05RunnerMcpSuite`` against ``FakeToolsInternal`` over ``FakeTools`` (oaf-kernel#192).

Servers are registered through the fake's own registration path (the fake proxy, the connection's
``secret_hosts`` check); a run's tool pins are ``FakeTools.pin_run_tools``, M6's frozen definition.
"""

import itertools
from typing import Any

import pytest
from pydantic import SecretStr

from oaf_kernel.context import Actor, CredentialKind, TenantContext
from oaf_kernel.contracts.m05_tools import ToolsInternalV1
from oaf_kernel.errors import ApiError, load_messages
from oaf_kernel.fakes.m05_tools import FakeTools, FakeToolsInternal
from oaf_kernel.testing.harness import REAL_ONLY, SUITES
from oaf_kernel.testing.m05_tools import RUNNER_MCP_SECTION_7, M05RunnerMcpSuite, Outcome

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
        raise AssertionError("the MCP route reads tool pins, not package pins")


class FakeRunnerMcpHarness:
    kind = "fake"

    def __init__(self) -> None:
        self.fake = FakeTools()
        self.served = FakeToolsInternal(self.fake, NoPins())

    async def context(self, tenant: str, kind: CredentialKind, role: str | None = None):
        ctx = _ctx(tenant, kind)
        self.fake.set_role(ctx.actor.id, role or "builder")  # type: ignore[arg-type]
        return ctx

    async def create_github_connection(self, ctx: TenantContext, repository: str, token: str):
        info = self.fake.add_connection(ctx, name="demo", repository=repository, secret=token)
        return info.connection_id

    async def update_connection(self, ctx, connection_id, **fields) -> None:
        await self.fake.update_connection(ctx, connection_id, **fields)

    async def serve_mcp(self, url: str, tools: list[dict[str, Any]]) -> None:
        self.fake.serve_mcp(url, tools)

    async def register_mcp(self, ctx, url, *, connection_id=None) -> Outcome:
        try:
            new_id = await self.fake.register_mcp_server(ctx, url, connection_id=connection_id)
        except ApiError as exc:
            return Outcome(
                error_code=exc.code, status=exc.status, message=load_messages("en")[exc.code]
            )
        return Outcome(id=new_id)

    async def run_context(self, tenant: str, tool_ids: list[str]) -> TenantContext:
        ctx = _ctx(tenant, "run", actor_id=f"run_{next(_SEQ):032x}")
        self.fake.pin_run_tools(ctx.tenant_id, ctx.actor.id, tool_ids)
        return ctx

    def internal(self) -> ToolsInternalV1:
        return self.served  # type: ignore[return-value]  # serves the runner's operations


@pytest.fixture
def harness() -> FakeRunnerMcpHarness:
    return FakeRunnerMcpHarness()


class TestM05RunnerMcpFake(M05RunnerMcpSuite):
    """Every name runs on the fake: none is ``REAL_ONLY``."""


def test_the_suite_is_registered_and_its_names_are_section_7s() -> None:
    assert SUITES["M05RunnerMcpSuite"] is M05RunnerMcpSuite
    assert "M05RunnerMcpSuite" not in REAL_ONLY
    written = {n for n in dir(M05RunnerMcpSuite) if n.startswith("test_")}
    assert written == set(RUNNER_MCP_SECTION_7)


def test_mcp_server_route_types_hold_their_shape() -> None:
    from oaf_kernel.contracts.m03_vault import BrokerCredential
    from oaf_kernel.contracts.m05_tools import (
        MCP_SERVER_ID_PATTERN,
        McpServerRoute,
        McpServerRouteRequest,
        mcp_server_of_tool,
    )

    server = "mcps_" + "a" * 32
    assert mcp_server_of_tool(f"{server}.lookup") == server
    for other in ("web.fetch", server, f"{server}.", "mcps_short.x", "MCPS_" + "A" * 32 + ".x"):
        assert mcp_server_of_tool(other) is None, other
    for bad in ("mcps_short", "conn_" + "a" * 32, server + "0"):
        with pytest.raises(ValueError):
            McpServerRouteRequest(server_id=bad)
    url = "https://mcp.example.test/mcp"
    McpServerRoute(server_id=server, base_url=url)
    bare = McpServerRoute(server_id=server, base_url=url)
    assert bare.inject_encoding is None  # nothing injected, no encoding named
    McpServerRoute(
        server_id=server,
        base_url=url,
        inject_header="Authorization",
        inject_encoding="raw",
        secret_field="t",
    )
    whole = {"inject_header": "Authorization", "inject_encoding": "raw", "secret_field": "t"}
    for bad_route in (
        {"base_url": "http://mcp.example.test/mcp"},  # https only
        {"base_url": url, **whole, "secret_field": None},  # no secret field
        {"base_url": url, **whole, "inject_header": None},  # no header
        {"base_url": url, **whole, "inject_encoding": None},  # an injection with no encoding
        {"base_url": url, "inject_encoding": "raw"},  # an encoding with nothing injected
        {"base_url": url, "inject_scheme": "Bearer"},  # a scheme with nothing injected
    ):
        with pytest.raises(ValueError):
            McpServerRoute(server_id=server, **bad_route)
    # M03 takes the same id, and names exactly one target.
    assert BrokerCredential(mcp_server_id=server).connection_id is None
    with pytest.raises(ValueError):
        BrokerCredential(mcp_server_id="mcps_short")
    for both_or_none in ({"connection_id": "con_1", "mcp_server_id": server}, {}):
        with pytest.raises(ValueError):
            BrokerCredential(**both_or_none)
    assert (
        MCP_SERVER_ID_PATTERN in BrokerCredential.model_fields["mcp_server_id"].metadata[0].pattern
    )


async def test_pins_are_keyed_by_tenant_and_run_never_run_alone() -> None:
    """Fault caught (review of oaf-kernel#195): pins keyed by run id alone. A run of another
    tenant with the same run id must not inherit them."""
    from oaf_kernel.contracts.m05_tools import McpServerRouteRequest
    from oaf_kernel.db import bind_credential

    h = FakeRunnerMcpHarness()
    builder = await h.context("t2", "session", "builder")
    h.fake.serve_mcp("https://mcp.example.test/mcp", [{"name": "lookup", "inputSchema": {}}])
    server = await h.fake.register_mcp_server(builder, "https://mcp.example.test/mcp")
    run_id = "run_" + "9" * 32
    h.fake.pin_run_tools("t1", run_id, [f"{server}.lookup"])  # t1's run names t2's tool id
    theirs = _ctx("t2", "run", actor_id=run_id)  # t2's run, the same id, pins nothing
    with bind_credential(theirs), pytest.raises(ApiError) as refused:
        await h.internal().mcp_server_route(McpServerRouteRequest(server_id=server))
    assert refused.value.code == "mcp_server.not_found"
    h.fake.pin_run_tools("t2", run_id, [f"{server}.lookup"])
    with bind_credential(theirs):
        await h.internal().mcp_server_route(McpServerRouteRequest(server_id=server))
