# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""Runs ``M10BackendSuite``, ``M10RunnerSuite`` and ``M10BrokerSuite`` against the fakes.

The harness plays M9's side: it holds each run's current claim (``oaf.claim_is_current``) and
records the box-state reports. The fake is its own ``RunnerBackend``. For the broker suite it also
plays the platform's side of the broker: it builds the route table from each ``RouteSpec``, plants
one secret per route in ``FakeVault``, issues the run credential and the broker token through
``FakeIdentity``, and records what each route's upstream received.

Every token and secret here is planted.
"""

import json
from collections.abc import AsyncIterator, Mapping, Sequence
from dataclasses import dataclass, field, replace
from datetime import datetime, timedelta
from decimal import Decimal
from typing import Any, Literal

import pytest
from pydantic import SecretStr

from oaf_kernel.context import Actor, CredentialKind, TenantContext
from oaf_kernel.contracts.m01_identity import BrokerBinding
from oaf_kernel.contracts.m03_vault import MintedCredential, SecretValue
from oaf_kernel.contracts.m09_orchestrator import DefinitionRef, PackagePin, RunPins
from oaf_kernel.contracts.m10_runner import (
    AllowedRequest,
    Box,
    BoxSpec,
    BoxState,
    ConnectionRef,
    Limits,
    RouteBinding,
    RunnerBackend,
    WorkspaceSnapshot,
)
from oaf_kernel.contracts.m18_files import FileMeta, Link, OwnerRef
from oaf_kernel.errors import ApiError
from oaf_kernel.fakes.clock import FakeClock
from oaf_kernel.fakes.m01_identity import FakeIdentity
from oaf_kernel.fakes.m03_vault import FakeVault
from oaf_kernel.fakes.m10_broker import (
    BrokerRequest,
    BrokerRoute,
    FakeBroker,
    UpstreamRequest,
    UpstreamResponse,
)
from oaf_kernel.fakes.m10_runner import DEFAULT_LIMITS, MAXIMUM_LIMITS, FakeRunner
from oaf_kernel.ids import new_id
from oaf_kernel.testing import m10_runner
from oaf_kernel.testing.harness import DEFERRED as ALL_DEFERRED
from oaf_kernel.testing.harness import REAL_ONLY as ALL_REAL_ONLY
from oaf_kernel.testing.harness import SUITES, deferred_names_present
from oaf_kernel.testing.m10_runner import (
    BROKER_STATUS,
    DEFERRED,
    PLATFORM_NETWORK_CIDR,
    REAL_ONLY,
    Answer,
    BoxSecurity,
    BrokerRun,
    Forwarded,
    Header,
    M10BackendSuite,
    M10BrokerSuite,
    M10RunnerSuite,
    RouteSpec,
    SweptRow,
    Target,
    Usage,
)

IMAGE = "ghcr.io/openagenticframework/oaf-box-minimal@sha256:" + "1" * 64
TOKEN = "run-token-planted-5d81e0"  # planted, never a real credential
LABELS = frozenset({"linux", "x86_64"})

# The broker's side. Every value is planted and none is a real credential.
PROVIDER_SECRET = "sk-PLANTED-provider-5e1d77"
CONNECTION_SECRET = "ghp-PLANTED-connection-91ac"
BOX_ADDRESS = "172.30.0.2"  # the box's address on its per-run network
OTHER_ADDRESS = "172.30.0.18"  # another box's address, for the source check
# The installation's own networks. Taken from the suite so the two agree: the suite needs a
# globally routable one, or its platform-network case would be refused by the general rule instead.
PLATFORM_NETWORKS = (PLATFORM_NETWORK_CIDR,)


@dataclass
class Sink:
    """A route's upstream: records every request and answers with ``response``."""

    response: UpstreamResponse = field(
        default_factory=lambda: UpstreamResponse(
            200, (("content-type", "application/json"),), b'{"ok":true}'
        )
    )
    requests: list[UpstreamRequest] = field(default_factory=list)

    async def __call__(self, request: UpstreamRequest) -> UpstreamResponse:
        self.requests.append(request)
        return self.response


class FakeM10Harness:
    kind: Literal["fake"] = "fake"
    image = IMAGE
    maximum_limits = MAXIMUM_LIMITS
    served_labels = LABELS

    def __init__(self) -> None:
        self._claims: dict[str, int] = {}  # run id -> the current claim's fencing
        self.reports: list[tuple[str, int, BoxState, str | None]] = []
        self._tenants: dict[str, str] = {}
        self.identity = FakeIdentity()
        self.vault: FakeVault
        self._fake_broker: FakeBroker | None = None
        self.sinks: dict[str, Sink] = {}
        self._runs: dict[str, TenantContext] = {}
        self._box_fencing: dict[str, int] = {}  # run id -> its current box's generation
        self._max_steps: dict[str, int | None] = {}
        self._bindings: dict[str, tuple[list[RouteBinding], list[str]]] = {}
        self._keyed: set[str] = set()
        self._route_secrets: dict[str, str] = {}
        self._pins: dict[str, list[PackagePin]] = {}  # run id -> M09's package pins
        # (tenant, file id) -> (metadata, bytes): what M18 holds.
        self._stored: dict[tuple[str, str], tuple[FileMeta, bytes]] = {}
        # (tenant, run id) -> the run's retain_until, as M9 pushes it; absent while the run lives.
        self._retain: dict[tuple[str, str], datetime] = {}
        self._fail_store = False
        self.fake = self._new_runner()

    def _new_runner(self, clock: FakeClock | None = None) -> FakeRunner:
        return FakeRunner(
            images=[IMAGE],
            reporter=self._report,
            claim_check=self._claim_is_current,
            runner_labels=LABELS,
            minter=self,
            run_pins=self,
            files=self,
            clock=clock,
        )

    # M18's ``store_file``, as the runner reaches it for a workspace snapshot: a run credential
    # may store only for its own run (M18 *create_file*: "owner must be the caller's own run").

    async def store_file(
        self,
        ctx: TenantContext,
        owner: OwnerRef,
        name: str,
        content_type: str,
        data: AsyncIterator[bytes],
    ) -> FileMeta:
        assert ctx.credential == "run" and owner == OwnerRef(kind="run", id=ctx.actor.id)
        if self._fail_store:
            self._fail_store = False
            raise ApiError("file.storage_unavailable", status=503)
        body = b"".join([chunk async for chunk in data])
        meta = FileMeta(
            id=new_id("file"),
            owner=owner,
            name=name,
            content_type=content_type,
            size=len(body),
            state="stored",
            pinned=False,
            # M18 derives the expiry from the owning run, never a period of its own.
            expires_at=self._retain.get((ctx.tenant_id, owner.id)),
            created_at=self.fake.clock.now(),
        )
        self._stored[(ctx.tenant_id, meta.id)] = (meta, body)
        return meta

    def _file(self, ctx: TenantContext, file_id: str) -> tuple[FileMeta, bytes]:
        found = self._stored.get((ctx.tenant_id, file_id))
        if found is None:  # another tenant's file is "not found" (M18)
            raise ApiError("file.not_found", status=404)
        return found

    async def get_file(self, ctx: TenantContext, file_id: str) -> FileMeta:
        return self._file(ctx, file_id)[0]

    async def issue_download_link(self, ctx: TenantContext, file_id: str) -> Link:
        self._file(ctx, file_id)
        return Link(
            url=f"https://files.planted/{ctx.tenant_id}/{file_id}",
            method="GET",
            expires_at=self.fake.clock.now() + timedelta(minutes=5),
        )

    async def fetch(self, link: Link) -> bytes:
        tenant, file_id = link.url.rsplit("/", 2)[-2:]
        return self._stored[(tenant, file_id)][1]

    async def restart_runner(self) -> None:
        self.fake = self._new_runner(self.fake.clock)

    async def delete_snapshot_file(self, file_id: str, tenant: str = "A") -> None:
        del self._stored[(self._tenant(tenant), file_id)]

    async def expire_snapshot_file(self, file_id: str, tenant: str = "A") -> None:
        meta, _ = self._stored[(self._tenant(tenant), file_id)]
        at = self.fake.clock.now() + timedelta(days=1)
        await self.set_run_retain_until(meta.owner.id, at, tenant)
        self.fake.advance(timedelta(days=1).total_seconds())

    async def set_run_retain_until(self, run_id: str, at: datetime, tenant: str = "A") -> None:
        key = self._tenant(tenant)
        self._retain[(key, run_id)] = at
        for (t, file_id), (meta, body) in list(self._stored.items()):
            if t == key and meta.owner == OwnerRef(kind="run", id=run_id):
                updated = meta.model_copy(update={"expires_at": at})
                self._stored[(t, file_id)] = (updated, body)

    async def snapshot_meta(self, file_id: str, tenant: str = "A") -> FileMeta:
        return self._stored[(self._tenant(tenant), file_id)][0]

    async def fail_next_snapshot_store(self) -> None:
        self._fail_store = True

    async def write_workspace(self, box: Box, files: Mapping[str, bytes]) -> bool:
        return self.fake.write_workspace(box.id, files)

    async def read_workspace(self, box: Box) -> dict[str, bytes]:
        return self.fake.workspace(box.id)

    async def start_box_from_snapshot(
        self, snapshot: WorkspaceSnapshot, run_id: str, fencing: int, tenant: str = "A"
    ) -> Box:
        spec = self.spec(run_id=run_id, fencing=fencing).model_copy(
            update={"workspace_snapshot": snapshot}
        )
        box = await self.fake.start_box(await self.run_context(run_id, tenant), spec)
        self._claims[box.run_id] = box.fencing
        return box

    async def snapshot_owner(self, file_id: str, tenant: str = "A") -> OwnerRef:
        return self._stored[(self._tenant(tenant), file_id)][0].owner

    # M03's ``mint_for_run`` and M09's ``get_run_pins``, as the runner reaches them.

    async def mint_for_run(self, ctx: TenantContext, connection_id: str) -> MintedCredential:
        await self._broker()
        return await self.vault.mint_for_run(ctx, connection_id)

    async def revoke_minted(self, ctx: TenantContext, minted_ids: Sequence[str]) -> None:
        await self._broker()
        await self.vault.revoke_minted(ctx, minted_ids)

    async def get_run_pins(self, ctx: TenantContext, run_id: str) -> RunPins:
        return RunPins(
            definition=DefinitionRef(kind="agent", id="agt_planted", version=1),
            packages=self._pins.get(run_id, []),
            image_versions={},
            expression_language_version=None,
        )

    async def _claim_is_current(self, run_id: str, fencing: int) -> bool:
        return self._claims.get(run_id) == fencing

    async def _report(
        self, ctx: TenantContext, run_id: str, fencing: int, state: BoxState, reason: str | None
    ) -> None:
        self.reports.append((run_id, fencing, state, reason))

    def _tenant(self, label: str) -> str:
        return self._tenants.setdefault(label, new_id("ten"))

    @property
    def backend(self) -> RunnerBackend:
        return self.fake

    @property
    def boxes(self) -> FakeRunner:
        return self.fake

    @property
    def health(self) -> FakeRunner:
        return self.fake

    # --- ContractHarness ------------------------------------------------------------------

    async def context(self, tenant: str, kind: CredentialKind, role: Any = None) -> TenantContext:
        actor_kind = {"run": "run", "job": "job"}.get(kind, "user")
        return TenantContext(
            tenant_id=self._tenant(tenant),
            actor=Actor(kind=actor_kind, id=new_id(actor_kind if actor_kind != "user" else "usr")),
            credential=kind,
            credential_hash=SecretStr("planted-hash-" + new_id("hash")),
            source="system" if kind == "run" else "ui",
            request_id=new_id("req"),
        )

    async def advance(self, delta: timedelta) -> None:
        self.fake.advance(delta.total_seconds())

    # --- boxes ----------------------------------------------------------------------------

    def spec(
        self, *, run_id: str | None = None, fencing: int = 1, limits: Limits | None = None
    ) -> BoxSpec:
        return BoxSpec(
            run_id=run_id or new_id("run"),
            fencing=fencing,
            kind="agent",
            image=IMAGE,
            limits=limits or DEFAULT_LIMITS,
            run_token=SecretStr(TOKEN),
        )

    async def run_context(self, box: Box | str, tenant: str = "A") -> TenantContext:
        run_id = box.run_id if isinstance(box, Box) else box
        return TenantContext(
            tenant_id=self._tenant(tenant),
            actor=Actor(kind="run", id=run_id),
            credential="run",
            credential_hash=SecretStr("planted-hash-" + run_id),
            source="system",
            request_id=new_id("req"),
        )

    async def start_box(
        self,
        tenant: str = "A",
        *,
        run_id: str | None = None,
        fencing: int = 1,
        limits: Limits | None = None,
    ) -> Box:
        spec = self.spec(run_id=run_id, fencing=fencing, limits=limits)
        box = await self.fake.start_box(await self.run_context(spec.run_id, tenant), spec)
        self._claims[box.run_id] = box.fencing
        return box

    async def supersede_claim(self, box: Box) -> None:
        self._claims[box.run_id] = box.fencing + 1

    async def kill_platform(self) -> None:
        self._claims.clear()  # the dead workers' claims lapse

    async def restart_platform(self) -> None:
        pass  # the fake keeps its rows and backend objects, as a database and Docker would

    async def sweep(self) -> list[SweptRow]:
        return await self.fake.sweep()

    async def suspend_tenant(self, tenant: str) -> None:
        await self.fake.tenant_lifecycle(self._tenant(tenant))

    async def hide_docker(self) -> None:
        self.fake.runner_check_problems(["docker_unreachable"])

    async def applied_limits(self, box: Box) -> Limits:
        key = (box.run_id, box.fencing)
        (spec,) = [s for s in self.fake.started if (s.run_id, s.fencing) == key]
        return spec.limits

    # --- real only: never called against the fake -----------------------------------------

    async def reaches(self, box: Box, target: Target | Box) -> bool:
        raise AssertionError("REAL_ONLY")

    async def box_security(self, box: Box) -> BoxSecurity:
        raise AssertionError("REAL_ONLY")

    async def emit_tenant_lifecycle_event(self, tenant: str) -> str:
        raise AssertionError("REAL_ONLY")

    async def lifecycle_definer(self, event_id: str) -> None:
        raise AssertionError("REAL_ONLY")

    async def box_status(self, box: Box) -> str:
        raise AssertionError("REAL_ONLY")

    # --- the broker -----------------------------------------------------------------------

    broker_source = BOX_ADDRESS
    other_source = OTHER_ADDRESS
    provider_secret = PROVIDER_SECRET
    connection_secret = CONNECTION_SECRET

    async def _broker(self) -> FakeBroker:
        """The fake broker, built on first use with its identity and vault."""
        if self._fake_broker is None:
            self.vault = FakeVault(clock=self.identity.now)
            await self.vault.create_initial_master_key()
            self._fake_broker = FakeBroker(
                self.identity, self.vault, platform_networks=PLATFORM_NETWORKS
            )
        return self._fake_broker

    async def _admin(self, tenant: str) -> TenantContext:
        """An admin session of the tenant, for planting vault secrets; and the tenant's key."""
        tenant_id = self._tenant(tenant)
        if tenant_id not in self._keyed:
            await self.vault.create_tenant_key_for(
                None, self.vault.plant_lifecycle_row(op="create", tenant=tenant_id, by="setup")
            )
            self._keyed.add(tenant_id)
        return await self.context(tenant, "session")

    async def broker_run(
        self,
        tenant: str = "A",
        *,
        routes: Sequence[RouteSpec] = (),
        bound: Sequence[str] | None = None,
        bind: bool = True,
        max_spend: Decimal | None = None,
        max_steps: int | None = None,
        model_calls_used: int = 0,
        input_seq: int | None = None,
    ) -> BrokerRun:
        broker = await self._broker()
        admin = await self._admin(tenant)
        tenant_id = self._tenant(tenant)
        run_id = new_id("run")
        value, run = self.identity.issue("run", tenant_id, run_id, timedelta(minutes=30))
        assert run is not None
        self._runs[run_id] = run

        names = [spec.route for spec in routes] if bound is None else list(bound)
        bindings: list[RouteBinding] = []
        credential_free: list[str] = []
        for spec in routes:
            sink = Sink()
            self.sinks[spec.route] = sink
            target_id: str | None = None
            if spec.kind != "credential_free":
                # One secret per route, so a route carrying another's value fails here.
                base = PROVIDER_SECRET if spec.kind == "provider" else CONNECTION_SECRET
                # One plaintext per route. Sharing one across every provider route would hide a
                # broker that injected another provider route's secret.
                plain = base if spec.route in ("llm", "gh") else f"{base}-{spec.route}"
                self._route_secrets[spec.route] = plain
                secret = await self.vault.create_secret(
                    admin,
                    f"{spec.route}-{run_id}",  # unique per run: a name is taken once per tenant
                    SecretValue(kind="api_key", fields={"api_key": plain}),
                )
                # The target id belongs to the **route**, not to the run: M10 owns one route
                # table (ruling R3), so two runs over the same route name meet the same provider or
                # connection id. What is per run is the vault binding below, which is what scopes a
                # secret to a run. An id minted per run would leave the table pointing at whichever
                # run was built last, and every earlier run refused destination_not_bound.
                prefix = "prv" if spec.kind == "provider" else "con"
                target_id = f"{prefix}_{spec.route}"
                if spec.kind == "provider":
                    self.vault.bind_provider(run_id, target_id, secret.id)
                else:
                    self.vault.bind(run_id, target_id, secret.id)
            broker.add_route(
                BrokerRoute(
                    spec.route,
                    sink,
                    provider_id=target_id if spec.kind == "provider" else None,
                    connection_id=target_id if spec.kind == "connection" else None,
                    inject_header=spec.inject_header,
                    inject_format=spec.inject_format,
                    methods=spec.methods,
                    paths=spec.paths,
                    addresses=spec.addresses,
                    allowed=spec.allowed,
                    inject_encoding=spec.inject_encoding,
                    auth=spec.auth,
                )
            )
            # ``spec.port`` is not carried: ``BrokerRoute`` has no port, because this fake models
            # no egress allowlist and the port only matters to an allowlist entry. The tests that
            # vary the port are REAL_ONLY for that reason.
            if spec.route in names:
                if spec.kind == "credential_free":
                    credential_free.append(spec.route)
                else:
                    bindings.append(
                        RouteBinding(
                            route=spec.route,
                            provider_id=target_id if spec.kind == "provider" else None,
                            connection_id=target_id if spec.kind == "connection" else None,
                        )
                    )
        # The fake reads no model from the body, so the pinned-model half of ``max_steps``'s
        # docstring holds trivially here: every provider call is a step.
        broker.open_run(
            run,
            bindings,
            credential_free=credential_free,
            max_spend=max_spend,
            max_steps=max_steps,
            model_calls_used=model_calls_used,
            input_seq=input_seq,
        )
        self._bindings[run_id] = (bindings, credential_free)
        self._box_fencing[run_id] = 1
        self._max_steps[run_id] = max_steps

        token = await broker.issue_broker_token(run, run_id)
        if bind:
            await broker.bind_broker_token(run, run_id, BrokerBinding(box_address=BOX_ADDRESS))
        return BrokerRun(
            run_id=run_id,
            token=token.get_secret_value(),
            routes=tuple(spec.route for spec in routes),
            credential_hash=run.credential_hash.get_secret_value(),
            # The grant's trusted version_ref. The fake broker records no usage (section 6), so
            # nothing here reads it; it is planted so a real harness compares against one value.
            version_ref=f"ver_planted_{run_id}",
        )

    async def reopen_broker_run(
        self, run: BrokerRun, *, model_calls_used: int, input_seq: int | None
    ) -> BrokerRun:
        broker = await self._broker()
        ctx = self._runs[run.run_id]
        bindings, credential_free = self._bindings[run.run_id]
        broker.open_run(
            ctx,
            bindings,
            credential_free=credential_free,
            max_steps=self._max_steps[run.run_id],
            model_calls_used=model_calls_used,
            input_seq=input_seq,
        )
        self._box_fencing[run.run_id] += 1
        return run

    async def begin_input(
        self,
        run: BrokerRun,
        input_seq: int,
        *,
        model_calls_used: int = 0,
        fencing: int | None = None,
    ) -> None:
        # The fake broker has no runner in front of it here: the box's generation check that
        # ``FakeRunner.begin_input`` makes is made in its place (that half is the fake runner's
        # unit test).
        if fencing is not None and fencing != self._box_fencing[run.run_id]:
            raise ApiError("box.stale_fencing", status=409)
        ctx = self._runs[run.run_id]
        broker = await self._broker()
        broker.begin_input(ctx.tenant_id, run.run_id, input_seq, model_calls_used)

    async def box_claims_new_input(self, run: BrokerRun, input_seq: int) -> None:
        # The fake broker has no API relay; what the box can send it is requests on its routes.
        body = json.dumps({"type": "run.input.accepted", "payload": {"seq": input_seq}}).encode()
        await self.broker_call(run, "/c/llm/v1/messages", body=body)
        await self.broker_call(run, f"/c/gh/internal/m10/v1/boxes/{run.run_id}/input", body=body)

    async def set_call_cost(self, run: BrokerRun, cost: Decimal) -> None:
        ctx = self._runs[run.run_id]
        (await self._broker()).set_call_cost(ctx.tenant_id, run.run_id, cost)

    async def start_box_minting(
        self,
        connection_ids: Sequence[str],
        tenant: str = "A",
        *,
        unbound: Sequence[str] = (),
        run_id: str | None = None,
        fencing: int = 1,
    ) -> Box:
        await self._broker()
        admin = await self._admin(tenant)
        refs = [ConnectionRef(connection_id=c, route=None) for c in connection_ids]
        spec = self.spec(run_id=run_id, fencing=fencing).model_copy(update={"minted": refs})
        for connection_id in connection_ids:
            if connection_id in unbound:
                continue
            secret = await self.vault.create_secret(
                admin,
                f"oauth-{spec.run_id}-{connection_id}",
                SecretValue(kind="api_key", fields={"api_key": CONNECTION_SECRET}),
            )
            self.vault.bind(spec.run_id, connection_id, secret.id)
        box = await self.fake.start_box(await self.run_context(spec.run_id, tenant), spec)
        self._claims[box.run_id] = box.fencing
        return box

    async def fail_next_backend(self, operation: Literal["create_network", "create_box"]) -> None:
        self.fake.fail_backend(operation)

    async def minted_for(self, box: Box) -> dict[str, datetime]:
        return self.fake.minted_for(box.id)

    async def minted_revoked(self, run_id: str) -> list[bool]:
        return [revoked is not None for _, _, revoked in self.vault.minted_tokens(run_id)]

    async def start_box_with_packages(
        self, packages: Sequence[PackagePin], pins: Sequence[PackagePin], tenant: str = "A"
    ) -> Box:
        spec = self.spec().model_copy(update={"packages": list(packages)})
        self._pins[spec.run_id] = list(pins)
        box = await self.fake.start_box(await self.run_context(spec.run_id, tenant), spec)
        self._claims[box.run_id] = box.fencing
        return box

    async def broker_call(
        self,
        run: BrokerRun,
        target: str = "/c/llm/v1/messages",
        *,
        method: str = "POST",
        headers: Sequence[Header] = (),
        body: bytes = b'{"model":"planted"}',
        token: str | None = None,
        source: str | None = None,
    ) -> Answer:
        broker = await self._broker()
        value = run.token if token is None else token
        request = BrokerRequest(
            method=method,
            target=target,
            source=BrokerBinding(box_address=source or BOX_ADDRESS),
            headers=[*([("x-api-key", value)] if value else []), *headers],
            body=body,
        )
        response = await broker.handle(request)
        call = broker.calls[-1]
        return Answer(
            status=response.status,
            code=response.code,
            headers=response.headers,
            body=response.body,
            body_read=call.body_read,
            upstream_called=call.upstream_called,
        )

    async def forwarded(self, route: str) -> list[Forwarded]:
        sink = self.sinks.get(route)
        if sink is None:
            return []
        return [
            Forwarded(method=r.method, path=r.path, headers=r.headers, body=r.body)
            for r in sink.requests
        ]

    async def upstream_answers(
        self,
        route: str,
        *,
        status: int = 200,
        headers: Sequence[Header] = (),
        body: bytes = b"",
        chunks: Sequence[bytes] = (),
    ) -> None:
        self.sinks[route].response = UpstreamResponse(status, tuple(headers), body, tuple(chunks))

    async def bind_broker_token(self, run: BrokerRun) -> None:
        broker = await self._broker()
        ctx = self._runs[run.run_id]
        await broker.bind_broker_token(ctx, run.run_id, BrokerBinding(box_address=BOX_ADDRESS))

    async def end_run(self, run: BrokerRun) -> None:
        broker = await self._broker()
        await broker.revoke_broker_tokens(self._runs[run.run_id], run.run_id)

    async def kill_run_credential(self, run: BrokerRun) -> None:
        # The run credential dies and the broker token is left alone, so the run-ended case is not
        # masked by the token check that precedes it.
        self.identity.revoke_credential(self._runs[run.run_id])

    async def unbind_route_secret(self, run: BrokerRun, route: str) -> None:
        # M10 still binds the route; M3 finds no such provider in **this run's** scope (R22).
        #
        # The route is re-pointed at a target the vault holds a real binding for, under a different
        # run. An id bound to nothing at all would be refused by a vault that leaked providers
        # across runs too, so that version of this step would pass for the wrong reason.
        broker = await self._broker()
        existing = broker._routes[route]  # noqa: SLF001 -- the harness owns the route table
        unbound = new_id("prv" if existing.kind == "provider" else "con")
        elsewhere = new_id("run")
        other_secret = await self.vault.create_secret(
            await self._admin("A"),
            f"{route}-elsewhere-{elsewhere}",
            SecretValue(kind="api_key", fields={"api_key": PROVIDER_SECRET}),
        )
        if existing.kind == "provider":
            self.vault.bind_provider(elsewhere, unbound, other_secret.id)
        else:
            self.vault.bind(elsewhere, unbound, other_secret.id)
        broker.add_route(
            replace(
                existing,
                provider_id=unbound if existing.kind == "provider" else None,
                connection_id=unbound if existing.kind == "connection" else None,
            )
        )
        bindings, credential_free = self._bindings[run.run_id]
        bindings = [
            RouteBinding(
                route=b.route,
                provider_id=unbound if b.route == route and b.provider_id else b.provider_id,
                connection_id=unbound if b.route == route and b.connection_id else b.connection_id,
            )
            for b in bindings
        ]
        broker.open_run(self._runs[run.run_id], bindings, credential_free=credential_free)
        self._bindings[run.run_id] = (bindings, credential_free)

    async def broker_records(self) -> list[str]:
        broker = await self._broker()
        return [repr(c) + c.model_dump_json() for c in broker.calls]

    async def rebind_route_addresses(self, route: str, addresses: Sequence[str]) -> None:
        # What the host resolves to on its next resolution. ``FakeBroker`` reads ``route.addresses``
        # on every call and caches no resolution, so replacing the frozen route is enough to
        # express a differing next answer -- which is what makes the second-answer case assertable
        # against a fake at all.
        broker = await self._broker()
        existing = broker._routes[route]  # noqa: SLF001 -- the harness owns the route table
        broker.add_route(replace(existing, addresses=tuple(addresses)))

    async def route_secret(self, route: str) -> str:
        return self._route_secrets[route]

    async def upstreams_contacted(self) -> list[str]:
        # A route's upstream is a callable, so this fake can reach no other host: the list is the
        # addresses of the routes it actually called. True by construction here, and the only
        # observation that can catch a real broker following a redirect.
        broker = await self._broker()
        contacted: list[str] = []
        for route, sink in self.sinks.items():
            if sink.requests:
                contacted.extend(broker._routes[route].addresses)  # noqa: SLF001 -- the harness owns the table
        return contacted

    async def stored_credential_material(self) -> list[str]:
        # Every broker-token row the fake persists. It keeps hashes and never the value, which is
        # the proposition under test -- so this returns something, and the value is in none of it.
        broker = await self._broker()
        rows = [repr(row) for row in broker._tokens.values()]  # noqa: SLF001 -- what "stored" means here
        return [*rows, *sorted(broker._folded)]  # noqa: SLF001

    # --- real only: never called against the fake -----------------------------------------

    async def set_egress_allowlist(
        self, tenant: str, entries: Sequence[tuple[str, int, str]]
    ) -> None:
        raise AssertionError("REAL_ONLY")

    async def stream_chunks(
        self, run: BrokerRun, target: str, chunks: Sequence[bytes], *, gap: float
    ) -> list[float]:
        raise AssertionError("REAL_ONLY")

    async def added_latency_ms(self, run: BrokerRun, target: str, *, cached: bool) -> float:
        raise AssertionError("REAL_ONLY")

    async def usage_records(self) -> list[Usage]:
        raise AssertionError("REAL_ONLY")

    async def delete_route_secret(self, route: str) -> None:
        raise AssertionError("REAL_ONLY")

    async def drain_stop_box(self, run: BrokerRun) -> int:
        raise AssertionError("REAL_ONLY")

    async def start_box_injecting(
        self, connection_id: str, tenant: str = "A", *, enters_the_box: bool
    ) -> Box:
        raise AssertionError("REAL_ONLY")

    async def read_box_file(self, box: Box, path: str) -> bytes | None:
        raise AssertionError("REAL_ONLY")

    async def broker_log(self) -> str:
        raise AssertionError("REAL_ONLY")


@pytest.fixture
def harness() -> FakeM10Harness:
    return FakeM10Harness()


class TestM10BackendFake(M10BackendSuite):
    pass


class TestM10RunnerFake(M10RunnerSuite):
    pass


class TestM10BrokerFake(M10BrokerSuite):
    pass


# --- the registries, outside the contract suites ---------------------------------------------


def test_real_only_is_the_union_of_the_three_suites_entries() -> None:
    entries = [
        ALL_REAL_ONLY[name] for name in ("M10BackendSuite", "M10RunnerSuite", "M10BrokerSuite")
    ]
    union: frozenset[str] = frozenset()
    for entry in entries:
        assert not union & entry, "a name is real-only in two suites at once"
        union |= entry
    assert union == REAL_ONLY


def test_deferred_names_are_registered_and_not_written() -> None:
    assert ALL_DEFERRED[m10_runner.__name__] == DEFERRED
    assert set(DEFERRED.values()) == {4, 6}  # phase 3 moved in by P3-0f
    assert deferred_names_present(SUITES, {m10_runner.__name__: DEFERRED}) == []


# The phase 2 names of contract M10 section 7's backend list, and the health, teardown and labels
# lists, typed from the contract text (not read from the suites).
BACKEND_NAMES = {
    "test_box_cannot_reach_platform_database",
    "test_box_cannot_reach_internal_listener",
    "test_box_cannot_reach_another_tenants_box",
    "test_box_cannot_reach_host",
    "test_box_has_no_route_except_broker",
    "test_box_runs_unprivileged_without_net_raw",
    "test_box_has_no_host_mounts_or_privileged_mode",
    "test_box_destroyed_when_run_ends",
    "test_sweeper_removes_box_with_stale_claim",
    "test_no_orphan_box_after_platform_restart",
    "test_limits_applied_and_capped_at_installation_maximum",
}
RUNNER_NAMES = {
    "test_runner_check_reports_docker_unreachable",
    "test_capacity_has_no_tenant_data",
    "test_sweeper_claims_rows_without_tenant_data",
    "test_suspended_tenant_boxes_destroyed_by_sweeper",
    "test_lifecycle_definer_takes_tenant_from_event_row",
    "test_check_runner_labels_reports_unserved_labels",
    # Phase 3: minted credentials in boxes, and the plan-added package-pin check.
    "test_minted_credential_expires_within_one_hour",
    "test_package_mount_refused_when_digest_not_in_run_pins",
    # Phase 3 (oaf-kernel#175): the workspace snapshot a long-lived run is paused to.
    "test_workspace_snapshot_is_a_file_of_the_run_restored_in_a_fresh_box",
    "test_workspace_snapshot_refused_for_another_tenant_a_stopped_box_or_a_stale_claim",
    "test_workspace_snapshot_of_another_run_or_digest_is_not_restored",
    # Review round 1 of oaf-kernel#178.
    "test_workspace_snapshot_quiesces_the_box_so_no_later_write_is_lost",
    "test_workspace_restore_reads_m18_every_time",
    # Review round 2 of oaf-kernel#178.
    "test_failed_snapshot_store_resumes_the_box",
    "test_workspace_snapshot_expires_with_its_run",
}


# Section 7's *Broker suite*, plus the *Rulings* and *Credential order* names the backend module's
# docstring assigns to this suite. Typed from the contract text, not read from the suite. Phase 3
# adds ``test_max_spend_refuses_next_call``; ``test_broker_refuses_internal_upstream_addresses``
# is the first-answer half of the split address-check name (worker ruling, oaf-kernel#86).
BROKER_NAMES = {
    "test_max_spend_refuses_next_call",
    "test_max_steps_counts_from_the_model_calls_the_run_already_used",  # oaf-kernel#179
    # oaf-runner#94: a long-lived run's steps are per input.
    "test_max_steps_restarts_per_input_only_through_begin_input",
    "test_box_cannot_reset_its_own_step_count",
    "test_a_reopen_mid_input_keeps_that_inputs_count",
    "test_brokered_call_reaches_service_with_secret_absent_from_box",
    "test_unbound_destination_refused_403",
    "test_missing_or_forged_token_refused_401",
    "test_token_refused_after_run_end",
    "test_token_refused_from_other_source",
    "test_token_refused_until_binding_recorded",
    "test_connect_and_absolute_form_refused_by_broker_403",
    "test_path_traversal_refused",
    "test_credential_headers_stripped_case_insensitive_with_duplicates",
    "test_response_headers_filtered_by_allowlist",
    "test_injected_value_echo_redacted",
    "test_streaming_passes_without_buffering",
    "test_usage_recorded_with_model_that_answered",
    "test_unauthenticated_request_refused_before_body",
    "test_added_latency_within_budget_cache_hit_and_miss",
    "test_broker_refuses_internal_upstream_addresses",
    "test_broker_refuses_internal_upstream_after_dns_and_redirect",
    "test_broker_never_follows_redirects",
    "test_operator_allowlist_admits_only_the_listed_target",
    "test_allowlist_entry_for_tenant_a_refuses_tenant_b",
    "test_allowlist_entry_for_one_route_kind_refuses_another",
    "test_ipv4_embedded_in_ipv6_checked_as_ipv4",
    "test_provider_key_fetched_per_request_and_refused_outside_run_scope",
    "test_dead_run_hash_refused_with_run_ended",
    "test_stop_box_drains_in_flight_calls_and_records_usage",
    "test_broker_cache_dropped_on_secret_deleted",
    "test_usage_recorded_with_trusted_version_ref_from_grant",
    # Rulings R1-R3 and the credential order (the backend module's docstring assigns them here).
    "test_broker_token_issued_by_m1_and_not_stored_by_m10",
    "test_usage_recorded_with_forwarded_run_hash",
    "test_route_table_built_from_m4_and_m5_routes",
    "test_injection_requires_enters_the_box_marking",
    "test_injected_secret_absent_from_every_log",
    # Slice 2 (S10-3; oaf-kernel#124): connection routes, typed from the S14 ticket's test list
    # (oaf-runner#39) so the real broker runs them through this suite.
    "test_git_route_refuses_other_service_and_extra_query",
    "test_api_route_refuses_git_refs_patch_on_own_repository",
    "test_basic_encoding_on_git_route_bearer_on_api_route",
    "test_receive_pack_admits_only_the_runs_own_branch",
    "test_receive_pack_refuses_deletion",
    "test_receive_pack_refuses_ref_outside_prefix",
    "test_receive_pack_refuses_another_runs_branch",
    "test_receive_pack_with_content_encoding_refused",
    "test_query_injection_adds_the_secret_to_the_query_alone",
    "test_connection_route_redacts_every_secret_form_across_chunks",
    # Review round 2.
    "test_git_route_refuses_method_swapped_between_endpoints",
    "test_connection_route_without_an_allowlist_refuses_everything",
    # Slices 3 and 4 (S30-6; oaf-kernel#131): the ``{number}`` placeholder.
    "test_api_route_number_placeholder_admits_one_plain_number_only",
    # oaf-kernel#187: the ``{id}`` placeholder for the OAuth kinds' routes.
    "test_connection_route_id_placeholder_admits_one_bounded_segment_only",
}


def test_suites_write_exactly_the_phase_2_names() -> None:
    def written(suite: type) -> set[str]:
        return {n for n in dir(suite) if n.startswith("test_")}

    assert written(M10BackendSuite) == BACKEND_NAMES
    assert written(M10RunnerSuite) == RUNNER_NAMES
    assert written(M10BrokerSuite) == BROKER_NAMES


def test_every_broker_real_only_name_is_written_and_known() -> None:
    """A ``REAL_ONLY`` entry naming no test silently skips nothing, and a skip is the one thing a
    fake run cannot tell from a pass."""
    assert ALL_REAL_ONLY["M10BrokerSuite"] <= BROKER_NAMES


# --- the fake broker's own names (contract section 7, ruled 2026-11-03 run-ahead) -------------
#
# Worker ruling (oaf-kernel#86): section 7 lists these seven under *Broker suite*, but each asserts
# a guarantee of **the fake** -- and the last is about ``fail_next``, which a real broker has no
# concept of. ``testing/harness.py`` has only ``REAL_ONLY``, so a name inside ``M10BrokerSuite``
# runs against every implementation, including Docker in ``oaf-runner``. They keep their contract
# names and live here instead.

BROKER_ROUTES: tuple[RouteSpec, ...] = (
    RouteSpec("llm", "provider", methods=frozenset({"GET", "POST"}), paths=("/v1/",)),
    RouteSpec(
        "gh",
        "connection",
        auth="api_key",
        allowed=(
            AllowedRequest(method="GET", path="/v1/repos"),
            AllowedRequest(method="POST", path="/v1/repos"),
        ),
    ),
    RouteSpec("docs", "credential_free", inject_header=None),
)
# Section 5, typed from the contract.
FAIL_NEXT_ONLY = {
    "broker.max_spend_reached": 403,
    # oaf-kernel#179: the fake reads no model from the body, so only ``fail_next`` reaches it.
    "broker.model_not_pinned": 403,
    "broker.upstream_unreachable": 502,
    "broker.rate_limited": 429,
}


async def test_fake_broker_refuses_each_case_with_its_status_and_code_before_body_or_upstream(
    harness: FakeM10Harness,
) -> None:
    """Every section 3 refusal: its own status and code, before the body is read or any upstream is
    contacted. This is the name that covers each refusal exactly once, ``broker.path_refused``
    among them, which no other section 7 name reaches."""
    run = await harness.broker_run(routes=BROKER_ROUTES, bound=["llm", "docs"])
    unreachable = RouteSpec("internal", "provider", addresses=("10.0.0.5",))
    internal = await harness.broker_run(routes=(*BROKER_ROUTES, unreachable))

    async def refused(answer: Answer, code: str) -> None:
        assert (answer.code, answer.status) == (code, BROKER_STATUS[code]), answer
        error = json.loads(answer.body)["error"]
        assert (error["code"], error["message"].startswith("oaf-broker: ")) == (code, True)
        assert (answer.body_read, answer.upstream_called) == (False, False)

    # The accepted request first: every "refused" below is then a refusal and not a broken route.
    assert (await harness.broker_call(run)).code is None

    await refused(await harness.broker_call(run, token=""), "broker.token_invalid")
    await refused(
        await harness.broker_call(run, source=harness.other_source), "broker.source_mismatch"
    )
    await refused(await harness.broker_call(run, "/c/llm/../etc"), "broker.request_form_refused")
    await refused(
        await harness.broker_call(run, "/c/gh/v1/repos", method="GET"),
        "broker.destination_not_bound",
    )
    # Path and method: the route limits both, and nothing else in section 7 asserts this code.
    await refused(await harness.broker_call(run, method="DELETE"), "broker.path_refused")
    await refused(await harness.broker_call(run, "/c/llm/v2/messages"), "broker.path_refused")
    await refused(
        await harness.broker_call(internal, "/c/internal/v1/x", method="GET"),
        "broker.upstream_refused",
    )

    dead = await harness.broker_run(routes=BROKER_ROUTES)
    await harness.kill_run_credential(dead)
    await refused(await harness.broker_call(dead), "broker.run_ended")


async def test_fake_broker_refuses_in_the_section_3_order(harness: FakeM10Harness) -> None:
    """The refusal order: token -> run ended -> source -> request form -> destination -> path."""
    run = await harness.broker_run(routes=BROKER_ROUTES, bound=["llm"])

    # Each request breaks every rule from its own step onwards, so the code names which step ran
    # first. A broker checking them in any other order answers one of the later codes.
    assert (
        await harness.broker_call(
            run, "/c/gh/../v2/x", method="DELETE", token="", source=harness.other_source
        )
    ).code == "broker.token_invalid"
    assert (
        await harness.broker_call(
            run, "/c/gh/../v2/x", method="DELETE", source=harness.other_source
        )
    ).code == "broker.source_mismatch"
    assert (
        await harness.broker_call(run, "/c/gh/../v2/x", method="DELETE")
    ).code == "broker.request_form_refused"
    assert (
        await harness.broker_call(run, "/c/gh/v2/x", method="DELETE")
    ).code == "broker.destination_not_bound"
    assert (
        await harness.broker_call(run, "/c/llm/v2/x", method="DELETE")
    ).code == "broker.path_refused"

    dead = await harness.broker_run(routes=BROKER_ROUTES, bound=["llm"])
    await harness.kill_run_credential(dead)
    # Run ended beats source, form, destination and path, and loses to the token check.
    assert (
        await harness.broker_call(
            dead, "/c/gh/../v2/x", method="DELETE", source=harness.other_source
        )
    ).code == "broker.run_ended"
    assert (await harness.broker_call(dead, token="")).code == "broker.token_invalid"


async def test_fake_broker_redacts_echoed_secret(harness: FakeM10Harness) -> None:
    run = await harness.broker_run(routes=BROKER_ROUTES)
    secret = harness.provider_secret
    await harness.upstream_answers(
        "llm",
        headers=(("content-type", "text/plain"), ("x-request-id", f"id-{secret}")),
        body=b"before " + secret.encode() + b" after",
    )

    answer = await harness.broker_call(run)

    assert answer.code is None
    assert secret.encode() not in answer.body
    assert b"before " in answer.body and b" after" in answer.body
    assert all(secret not in value for _, value in answer.headers)
    # Only the exact value is scanned (section 3), and content-length follows the body it describes.
    assert answer.header_values("content-length") in ([], [str(len(answer.body))])


async def test_fake_broker_refuses_token_with_no_recorded_binding(
    harness: FakeM10Harness,
) -> None:
    run = await harness.broker_run(routes=BROKER_ROUTES, bind=False)

    answer = await harness.broker_call(run)

    # Fail closed, and with the forged token's answer: a fresh token must be indistinguishable from
    # a forged one, so the source check never confirms that a token exists.
    assert (answer.code, answer.status) == ("broker.token_invalid", 401)
    assert (answer.body_read, answer.upstream_called) == (False, False)

    await harness.bind_broker_token(run)
    assert (await harness.broker_call(run)).code is None


async def test_fake_broker_strips_credential_headers_before_injecting(
    harness: FakeM10Harness,
) -> None:
    run = await harness.broker_run(routes=BROKER_ROUTES)
    planted = "box-planted-9f3a"

    answer = await harness.broker_call(
        run,
        headers=[
            # The token itself, duplicated: section 3 strips it wherever it appears. The same value
            # in both, because two *different* values across the token headers is a forged-token
            # case, answered 401 before any stripping happens.
            ("Authorization", f"Bearer {run.token}"),
            ("authorization", f"Bearer {run.token}"),
            # The credential headers that are not token headers, each in a case the box chose.
            ("Proxy-Authorization", f"Basic {planted}"),
            ("COOKIE", f"session={planted}"),
            ("OAF-On-Behalf-Of", "planted-service"),
            ("oaf-step-id", "planted-step"),
        ],
    )

    assert answer.code is None
    (sent,) = await harness.forwarded("llm")
    names = [n.lower() for n, _ in sent.headers]
    assert "authorization" not in names
    assert "proxy-authorization" not in names
    assert "cookie" not in names
    # Every ``OAF-*`` header goes too: platform-only headers and untrusted labels never forward.
    assert not [n for n in names if n.startswith("oaf-")]
    assert all(planted not in value for _, value in sent.headers)
    assert all(run.token not in value for _, value in sent.headers)
    # Injection replaces the route's own header rather than appending to the box's.
    assert sent.header_values("x-api-key") == [harness.provider_secret]


async def test_fake_broker_returns_redirects_unfollowed(harness: FakeM10Harness) -> None:
    run = await harness.broker_run(routes=BROKER_ROUTES)
    elsewhere = "https://elsewhere.planted.test/v1/x"
    await harness.upstream_answers(
        "llm", status=307, headers=(("location", elsewhere), ("set-cookie", "a=planted"))
    )

    answer = await harness.broker_call(run)

    assert (answer.status, answer.code) == (307, None)
    assert answer.header_values("location") == [elsewhere]
    assert "set-cookie" not in answer.header_names  # the allowlist still applies to a redirect
    assert len(await harness.forwarded("llm")) == 1


async def test_fake_broker_unreachable_and_max_spend_only_via_fail_next(
    harness: FakeM10Harness,
) -> None:
    """Section 6: these are reachable only through ``fail_next`` (renamed 2026-11-20,
    oaf-runner#5: ``broker.connection_needs_attention`` is reached through the 401 rule); from
    phase 3
    max spend is reachable by a run's ``max_spend`` too (``test_max_spend_refuses_next_call``), and
    a run without one, as here, still never meets it."""
    run = await harness.broker_run(routes=BROKER_ROUTES)
    broker = await harness._broker()  # noqa: SLF001 -- the fake's own seam, under test here

    # Without ``fail_next`` the same request is answered, so none of them is reachable by a request.
    assert (await harness.broker_call(run)).code is None

    for code, status in FAIL_NEXT_ONLY.items():
        broker.fail_next("handle", code)
        answer = await harness.broker_call(run)
        assert (answer.code, answer.status) == (code, status)
        # Still before the body or the upstream, and once only: the next call is answered.
        assert (answer.body_read, answer.upstream_called) == (False, False)
        assert (await harness.broker_call(run)).code is None

    with pytest.raises(ValueError, match="not an M10 section 5 code"):
        broker.fail_next("handle", "broker.not_a_code")
    with pytest.raises(ValueError, match="not an operation"):
        broker.fail_next("not_an_operation", "broker.rate_limited")
