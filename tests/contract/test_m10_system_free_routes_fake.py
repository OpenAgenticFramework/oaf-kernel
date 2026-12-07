# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""Runs ``M10SystemFreeRoutesSuite`` against ``FakeRunner`` and ``FakeBroker`` (M10 sections 2, 3,
6 and 7, amended 2026-11-20, OpenAgenticFramework#379).

The harness plays the runner's side: it starts the box through ``FakeRunner.start_box`` with the
spec's ``credential_free_hosts``, and only then opens the run on the broker with that same list, so
a host reaches the broker only through a spec the start admitted. The broker is built with small
caps (section 6: constructor arguments), so no test sends 25 MiB or waits 30 s; the last tests here
pin the defaults to the contract's numbers.

Every token here is planted.
"""

from collections.abc import Sequence
from datetime import timedelta
from typing import Literal

import pytest
from pydantic import SecretStr

from oaf_kernel.context import Actor, CredentialKind, TenantContext
from oaf_kernel.contracts.m01_identity import BrokerBinding
from oaf_kernel.contracts.m10_runner import (
    FREE_ROUTE_MAX_REDIRECTS,
    FREE_ROUTE_MAX_RESPONSE_BYTES,
    FREE_ROUTE_TIMEOUT_S,
    BoxSpec,
)
from oaf_kernel.errors import ApiError
from oaf_kernel.fakes.m01_identity import FakeIdentity
from oaf_kernel.fakes.m03_vault import FakeVault
from oaf_kernel.fakes.m10_broker import BrokerRequest, FakeBroker, ScriptedUpstream
from oaf_kernel.fakes.m10_runner import DEFAULT_LIMITS, FakeRunner
from oaf_kernel.ids import new_id
from oaf_kernel.testing.harness import REAL_ONLY, SUITES
from oaf_kernel.testing.m10_runner import Answer, BrokerRun, Header
from oaf_kernel.testing.m10_system_free_routes import (
    SYSTEM_FREE_ROUTES_SECTION_7,
    BoxKindName,
    Hop,
    M10SystemFreeRoutesSuite,
)

IMAGE = "ghcr.io/openagenticframework/oaf-box-minimal@sha256:" + "1" * 64
RUN_TOKEN = "run-token-planted-3e0c1a"
BOX_ADDRESS = "172.30.0.2"
TENANT = "ten_" + "a" * 32


class FakeSystemFreeRoutesHarness:
    kind: Literal["fake"] = "fake"
    max_bytes = 4096
    timeout_s = 3.0
    max_redirects = FREE_ROUTE_MAX_REDIRECTS

    def __init__(self) -> None:
        self.identity = FakeIdentity()
        self.runner = FakeRunner(images=[IMAGE])
        self.broker = FakeBroker(
            self.identity,
            FakeVault(clock=self.identity.now),
            free_route_max_bytes=self.max_bytes,
            free_route_timeout_s=self.timeout_s,
        )

    async def context(
        self, tenant: str, kind: CredentialKind, role: str | None = None
    ) -> TenantContext:
        return TenantContext(
            tenant_id=TENANT,
            actor=Actor(kind="user", id=new_id("usr")),
            credential=kind,
            credential_hash=SecretStr("hash-planted"),
            source="ui",
            request_id=new_id("req"),
        )

    def _spec(self, run_id: str, kind: BoxKindName, hosts: Sequence[str]) -> BoxSpec:
        return BoxSpec(
            run_id=run_id,
            fencing=1,
            kind=kind,
            image=IMAGE,
            limits=DEFAULT_LIMITS,
            run_token=SecretStr(RUN_TOKEN),
            credential_free_hosts=list(hosts),
        )

    def _run(self) -> tuple[str, TenantContext]:
        run_id = new_id("run")
        _, ctx = self.identity.issue("run", TENANT, run_id, timedelta(minutes=30))
        assert ctx is not None
        return run_id, ctx

    async def start_box(self, kind: BoxKindName, hosts: Sequence[str]) -> str | None:
        run_id, ctx = self._run()
        try:
            await self.runner.start_box(ctx, self._spec(run_id, kind, hosts))
        except ApiError as exc:
            return exc.code
        return None

    async def boxes_created(self) -> int:
        return len(await self.runner.list_boxes()) + len(self.runner.started)

    async def system_run(self, hosts: Sequence[str]) -> BrokerRun:
        run_id, ctx = self._run()
        spec = self._spec(run_id, "system", hosts)
        await self.runner.start_box(ctx, spec)
        self.broker.open_run(ctx, credential_free_hosts=spec.credential_free_hosts)
        token = await self.broker.issue_broker_token(ctx, run_id)
        await self.broker.bind_broker_token(ctx, run_id, BrokerBinding(box_address=BOX_ADDRESS))
        return BrokerRun(run_id=run_id, token=token.get_secret_value())

    async def resolve(self, host: str, *addresses: str) -> None:
        self.broker.resolve(host, *addresses)

    async def script(
        self,
        url: str,
        *,
        status: int = 200,
        headers: Sequence[Header] = (),
        body: bytes = b"",
        body_size: int | None = None,
        delay_s: float = 0.0,
    ) -> None:
        self.broker.script_upstream(
            url,
            ScriptedUpstream(
                status=status,
                headers=tuple(headers),
                body=body,
                body_size=body_size,
                delay_s=delay_s,
            ),
        )

    async def get(
        self,
        run: BrokerRun,
        route: str,
        path: str = "/",
        *,
        method: str = "GET",
        headers: Sequence[Header] = (),
    ) -> Answer:
        response = await self.broker.handle(
            BrokerRequest(
                method=method,
                target=f"/c/{route}{path}",
                source=BrokerBinding(box_address=BOX_ADDRESS),
                headers=[("authorization", f"Bearer {run.token}"), *headers],
            )
        )
        call = self.broker.calls[-1]
        return Answer(
            status=response.status,
            code=response.code,
            headers=response.headers,
            body=response.body,
            body_read=call.body_read,
            upstream_called=call.upstream_called,
        )

    async def hops(self) -> list[Hop]:
        return [Hop(h.method, h.url, h.headers) for h in self.broker.free_route_hops]

    async def refusal_records(self) -> list[str]:
        return [c.model_dump_json() for c in self.broker.calls if c.code is not None]


@pytest.fixture
def harness() -> FakeSystemFreeRoutesHarness:
    return FakeSystemFreeRoutesHarness()


class TestM10SystemFreeRoutesFake(M10SystemFreeRoutesSuite):
    """The suite against the fakes: no ``REAL_ONLY`` names."""


def test_system_free_routes_suite_is_section_7() -> None:
    assert SUITES["M10SystemFreeRoutesSuite"] is M10SystemFreeRoutesSuite
    assert "M10SystemFreeRoutesSuite" not in REAL_ONLY
    written = {n for n in dir(M10SystemFreeRoutesSuite) if n.startswith("test_")}
    assert written == set(SYSTEM_FREE_ROUTES_SECTION_7)
    assert len(SYSTEM_FREE_ROUTES_SECTION_7) == 9


def test_the_fake_brokers_caps_default_to_the_contracts() -> None:
    """Section 6: the caps are constructor arguments whose defaults are the contract's."""
    broker = FakeBroker(FakeIdentity(), FakeVault())
    assert broker.free_route_max_bytes == FREE_ROUTE_MAX_RESPONSE_BYTES == 25 * 1024 * 1024
    assert broker.free_route_timeout_s == FREE_ROUTE_TIMEOUT_S == 30
    assert broker.free_route_max_redirects == FREE_ROUTE_MAX_REDIRECTS == 5


@pytest.mark.parametrize(
    "caps",
    [
        {"free_route_max_bytes": FREE_ROUTE_MAX_RESPONSE_BYTES + 1},
        {"free_route_timeout_s": FREE_ROUTE_TIMEOUT_S + 1},
        {"free_route_max_redirects": FREE_ROUTE_MAX_REDIRECTS + 1},
        {"free_route_max_bytes": 0},
    ],
)
def test_the_fake_brokers_caps_may_be_lowered_never_raised(caps: dict[str, float]) -> None:
    with pytest.raises(ValueError):
        FakeBroker(FakeIdentity(), FakeVault(), **caps)  # type: ignore[arg-type]


async def test_a_refusal_before_any_hop_records_zero_hops(
    harness: FakeSystemFreeRoutesHarness,
) -> None:
    await harness.resolve("docs.example.com", "151.101.1.1")
    run = await harness.system_run(["docs.example.com"])
    got = await harness.get(run, "free.docs.example.com", "/", method="POST")
    assert got.code == "broker.path_refused" and harness.broker.calls[-1].hops == 0


async def test_an_agent_boxs_free_route_keeps_the_old_rules(
    harness: FakeSystemFreeRoutesHarness,
) -> None:
    """The caps hold on a system box's routes only: a ``free.<host>`` named in ``open_run``'s
    ``credential_free`` (an agent box's allowed host) is a route-table route, and the broker still
    follows no redirect for it."""
    from oaf_kernel.fakes.m10_broker import BrokerRoute, UpstreamRequest, UpstreamResponse

    seen: list[UpstreamRequest] = []

    async def upstream(request: UpstreamRequest) -> UpstreamResponse:
        seen.append(request)
        return UpstreamResponse(302, (("location", "https://elsewhere.example.net/"),))

    harness.broker.add_route(
        BrokerRoute("free.docs", upstream, inject_header=None, addresses=("151.101.1.1",))
    )
    run_id, ctx = harness._run()
    harness.broker.open_run(ctx, credential_free=["free.docs"])
    token = await harness.broker.issue_broker_token(ctx, run_id)
    await harness.broker.bind_broker_token(ctx, run_id, BrokerBinding(box_address=BOX_ADDRESS))
    got = await harness.get(BrokerRun(run_id, token.get_secret_value()), "free.docs", "/x")
    assert got.status == 302 and len(seen) == 1  # returned to the box, not followed
    assert harness.broker.free_route_hops == []
    # A POST is not refused there by the system box's GET rule.
    post = await harness.get(
        BrokerRun(run_id, token.get_secret_value()), "free.docs", "/x", method="POST"
    )
    assert post.status == 302


async def test_a_system_route_records_the_hop_count_and_no_upstream_url(
    harness: FakeSystemFreeRoutesHarness,
) -> None:
    await harness.resolve("docs.example.com", "151.101.1.1")
    await harness.script(
        "https://docs.example.com/a", status=302, headers=(("location", "/b?secret-ish=1"),)
    )
    await harness.script("https://docs.example.com/b?secret-ish=1", body=b"ok")
    run = await harness.system_run(["docs.example.com"])
    got = await harness.get(run, "free.docs.example.com", "/a")
    assert got.status == 200
    call = harness.broker.calls[-1]
    assert call.hops == 1 and call.route == "free.docs.example.com"
    assert "secret-ish" not in call.model_dump_json()
    assert run.token not in repr(harness.broker.free_route_hops)
