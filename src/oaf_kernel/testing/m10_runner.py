# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""The M10 contract suites (contract section 7, phase 2) and the driver every implementation supplies.

``M10BackendSuite`` holds the section 7 *Backend suite* names; it runs against any ``RunnerBackend``
(the fake now; Docker in ``oaf-runner``; later remote and Kubernetes). ``M10RunnerSuite`` holds the
*Health*, *Teardown without a run credential* and *Labels* names. ``M10BrokerSuite`` holds the
*Broker suite* names together with the *Rulings* and *Credential order* names that need the broker
and the M01/M05 bindings. ``M10Harness`` is the driver; the fake supplies one over ``FakeRunner``
and ``FakeBroker`` (``tests/contract/test_m10_fake.py``).

Every expected value comes from the contract, never from the implementation under test: the error
codes and statuses are section 5's, the runner-problem text is section 2's table, the sweeper's row
shape is section 2 *The box sweeper*. Tenants are short labels ("A", "B").

Worker rulings (oaf-kernel#85; the contract is silent on each):

- The isolation names need a container: reachability from inside a box's network namespace, the
  box process's user and capabilities, its mounts. Each is one test using the real-only steps
  ``reaches`` and ``box_security`` together with ``probe_isolation``, and is ``REAL_ONLY``: a fake
  has no container, so its probe can only repeat what it was told.
- ``test_sweeper_claims_rows_without_tenant_data`` runs on every implementation: the rows a sweeper
  pass returns are observable through ``sweep``. ``test_lifecycle_definer_takes_tenant_from_event_row``
  needs M2's outbox row and the definer, so it is ``REAL_ONLY``.
- The credential-order and R1-R3 ruling names need the broker and M01/M05 bindings; they are written
  with ``M10BrokerSuite`` (oaf-kernel#86), not here.
- A backend object is matched to its box by ``(run_id, fencing)``: ``Box`` carries no backend ref.

Worker rulings (oaf-kernel#86; the contract is silent on each, and none weakens a refusal):

- **The suite defines its own ``RouteSpec``, ``Answer``, ``Forwarded`` and ``Usage``.** The fake's
  request and response types live in ``oaf_kernel.fakes.m10_broker``, and a suite that imported its
  types from a fake could not disprove that fake. These are the same shape of suite-side type as
  ``BoxSecurity``, ``SweptRow`` and ``Target`` above. Moving the fake's types into ``contracts/`` is
  a contract change and does not belong in a feature pull request.
- **Usage of record and the cache are ``REAL_ONLY``.** Section 6 states what the fake broker does --
  refusals in the section 3 order, stripping, recording what it would inject, a redirect returned
  unfollowed, the response-header allowlist, redaction -- and gives it no usage recording and no
  cache. Rather than add behaviour the contract does not state, those names run only against a real
  broker. Usage recording is phase 2 (P2-G24), so they are ``REAL_ONLY`` and not ``DEFERRED``.
- **The address check's name is split.** Section 7 carries one name for both answers of the check,
  and ``REAL_ONLY`` excludes a whole name, so the 2026-11-04 ruling applied to that single name
  would also have dropped the first-answer assertions the fake does model.
  ``test_broker_refuses_internal_upstream_addresses`` keeps those; the contract's
  ``test_broker_refuses_internal_upstream_after_dns_and_redirect`` keeps the second-answer and
  redirect cases and stays ``REAL_ONLY``. The contract should gain the second name.
- **The seven ``test_fake_broker_*`` names are written beside this suite, not in it.** Section 7
  lists them under *Broker suite*, but they assert the fake's own guarantees and one is about
  ``fail_next``, which a real broker has no concept of. There is no ``FAKE_ONLY`` mechanism here,
  so a name inside the suite runs against every implementation. They live in
  ``tests/contract/test_m10_fake.py`` with their contract names.
"""

# ruff: noqa: E501

import base64
import json
import re
from collections.abc import Awaitable, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from decimal import Decimal
from typing import Literal, Protocol
from urllib.parse import parse_qsl, urlsplit

import pytest
from pydantic import ValidationError

from oaf_kernel.context import TenantContext
from oaf_kernel.contracts.m05_tools import GITHUB_TOKEN, ConnectionInfo, route_specs_for
from oaf_kernel.contracts.m07_engines import run_branch
from oaf_kernel.contracts.m09_orchestrator import PackagePin
from oaf_kernel.contracts.m10_runner import (
    AllowedRequest,
    BackendBox,
    Box,
    Boxes,
    BoxSpec,
    InjectEncoding,
    Limits,
    NetworkHandle,
    OAuthExchangeRequest,
    OutboundRequest,
    ResolvedBoxSpec,
    RouteBinding,
    RunnerBackend,
    RunnerHealth,
    RunnerInternalV1,
    WorkspaceSnapshot,
)
from oaf_kernel.contracts.m18_files import FileMeta, OwnerRef
from oaf_kernel.db import bind_credential
from oaf_kernel.errors import ApiError
from oaf_kernel.ids import new_id
from oaf_kernel.testing.harness import REAL_ONLY as _REAL_ONLY
from oaf_kernel.testing.harness import (
    ContractHarness,
    ContractSuite,
    defer,
    register_suite,
)

__all__ = [
    "OAUTH_EXCHANGE_SECTION_7",
    "OAUTH_REFRESH_SECTION_7",
    "M10OAuthRefreshHarness",
    "M10OAuthRefreshFetchSuite",
    "CHAT_DELIVERY_SECTION_7",
    "M10ChatDeliveryHarness",
    "M10ChatDeliveryFetchSuite",
    "ExchangeSeen",
    "M10OAuthExchangeHarness",
    "M10OAuthExchangeSuite",
    "BROKER_STATUS",
    "CREDENTIAL_HEADERS",
    "DEFERRED",
    "REAL_ONLY",
    "RESPONSE_HEADER_ALLOWLIST",
    "RESPONSE_HEADER_PREFIXES",
    "Answer",
    "BoxSecurity",
    "BrokerRun",
    "Forwarded",
    "Header",
    "M10BackendSuite",
    "M10BrokerSuite",
    "M10Harness",
    "M10RunnerSuite",
    "RouteKind",
    "RouteSpec",
    "SweptRow",
    "Target",
    "Usage",
    "injected_file",
    "needs_a_box",
]

BACKEND_SUITE = "M10BackendSuite"
RUNNER_SUITE = "M10RunnerSuite"
BROKER_SUITE = "M10BrokerSuite"

# What a sweeper pass returns per object: ``(box_id, backend_ref, reason)``; ``box_id`` is None for a
# backend object that no ``boxes`` row names.
SweptRow = tuple[str | None, str, str]

# Where a box tries to connect, for the real-only ``reaches`` step.
Target = Literal["database", "internal_listener", "host", "broker", "outside"]

# The marker a dependent's box job selects (oaf-kernel#159): a name carrying it needs a real box, so
# a run with no Docker host deselects it (``-m 'not docker'``) and the box job selects it
# (``-m docker``). The kernel's ``pytest11`` plugin registers it, so a dependent need not.
needs_a_box = pytest.mark.docker


def injected_file(connection_id: str) -> str:
    """Contract M10 section 2 *Injected secret delivery*: where an "enters the box" connection's
    secret is written inside the box."""
    return f"/run/oaf/injected.{connection_id}.json"


@dataclass(frozen=True)
class BoxSecurity:
    """What a real backend reports about a box's main process and container (real only)."""

    user_id: int
    capabilities: frozenset[str]  # effective, without the ``CAP_`` prefix
    privileged: bool
    host_mounts: tuple[str, ...]  # host paths mounted into the box


# --- the broker (contract section 3 *The broker*) ---------------------------------------------

# One header as it sits on the wire: letter case and duplicates are kept, because the strip and the
# allowlist are both case-insensitive and both have to survive a duplicate.
Header = tuple[str, str]

# Section 3 *Stripping*: the response headers that pass and the two rate-limit prefixes. Typed from
# the contract, never imported from an implementation.
RESPONSE_HEADER_ALLOWLIST: frozenset[str] = frozenset(
    {
        "content-type",
        "content-length",
        "content-encoding",
        "cache-control",
        "etag",
        "last-modified",
        "location",
        "retry-after",
        "x-request-id",
    }
)
RESPONSE_HEADER_PREFIXES: tuple[str, ...] = ("x-ratelimit-", "anthropic-ratelimit-")

# Section 3 *Stripping*: the incoming credential headers, besides the broker token and the route's
# own injection header.
CREDENTIAL_HEADERS: frozenset[str] = frozenset(
    {"authorization", "x-api-key", "proxy-authorization", "cookie"}
)

# Section 5, typed from the contract: each broker refusal's status.
BROKER_STATUS: dict[str, int] = {
    "broker.token_invalid": 401,
    "broker.run_ended": 401,
    "broker.destination_not_bound": 403,
    "broker.source_mismatch": 403,
    "broker.request_form_refused": 403,
    "broker.path_refused": 403,
    "broker.upstream_refused": 403,
    "broker.max_spend_reached": 403,
    "broker.max_steps_reached": 403,  # oaf-kernel#179, OpenAgenticFramework#340
    "broker.git_ref_refused": 403,  # slice 2, S10-3
}

RouteKind = Literal["provider", "connection", "credential_free"]


@dataclass(frozen=True)
class RouteSpec:
    """A route the suite asks the harness to put in the route table: ``/c/<route>/…`` to one
    upstream with one injection rule.

    The suite never names an upstream URL. Ruling R3 keeps the route table M10's own, built from
    M04's ``get_provider_route`` and M05's ``route_specs``, so a caller of ``start_box`` cannot
    point a route at a host of its choosing -- and a suite that handed one a URL would be asserting
    the opposite. ``addresses`` is what the upstream's host resolved to, which is what the address
    check (section 2) reads.
    """

    route: str
    kind: RouteKind = "provider"
    inject_header: str | None = "x-api-key"
    inject_format: str = "{}"
    methods: frozenset[str] | None = None
    paths: tuple[str, ...] | None = None
    # Globally routable, so the address check admits it. A refused address is named per test.
    addresses: tuple[str, ...] = ("151.101.1.1",)
    # The upstream's port. An operator's allowlist entry is (address, port, route kind), so a suite
    # whose every route used one port could not tell a broker that ignores the port from one that
    # honours it -- it would admit 10.1.2.3:2375 on an entry naming 10.1.2.3:443.
    port: int = 443
    # Slice 2 (S10-3): a connection route's exact entries, which replace ``methods`` and
    # ``paths``, and how its secret is encoded into ``inject_header``.
    allowed: tuple[AllowedRequest, ...] | None = None
    inject_encoding: InjectEncoding = "raw"
    # Amended 2026-11-20, oaf-runner#5: what a 401 on a connection route means, which the harness
    # carries onto the route it builds (``UpstreamRoute.auth``). Required on a connection route,
    # carried by no other: a seeded connection route without one is the suite's defect.
    auth: Literal["oauth", "api_key"] | None = None

    def __post_init__(self) -> None:
        if (self.kind == "connection") != (self.auth is not None):
            raise ValueError("a connection route names its auth, oauth or api_key; no other does")


@dataclass(frozen=True)
class BrokerRun:
    """A run with a box on the broker's per-run network: its id, its broker token and the routes it
    is bound to. ``token`` is planted and is the only place its value appears in a test."""

    run_id: str
    token: str = field(repr=False)
    routes: tuple[str, ...] = ()
    # The values the platform planted for this run, so a usage row can be compared **exactly**
    # rather than merely for being non-empty: a row carrying "unknown" must fail.
    credential_hash: str = field(default="", repr=False)
    version_ref: str = ""


@dataclass(frozen=True)
class Answer:
    """What the box got back: a refusal (``code`` set) or the upstream's filtered answer.

    ``body_read`` and ``upstream_called`` are how a test states that a refusal happened **before**
    the body was read or any upstream was contacted (section 3), which no status can show.
    """

    status: int
    code: str | None
    headers: tuple[Header, ...] = field(default=(), repr=False)
    body: bytes = field(default=b"", repr=False)
    body_read: bool = False
    upstream_called: bool = False

    def header_values(self, name: str) -> list[str]:
        return [v for n, v in self.headers if n.lower() == name.lower()]

    @property
    def header_names(self) -> set[str]:
        return {n.lower() for n, _ in self.headers}


@dataclass(frozen=True)
class Forwarded:
    """What a route's upstream received: the path under the route, the stripped headers with the
    injected one, and the body."""

    method: str
    path: str
    headers: tuple[Header, ...] = field(default=(), repr=False)
    body: bytes = field(default=b"", repr=False)

    def header_values(self, name: str) -> list[str]:
        return [v for n, v in self.headers if n.lower() == name.lower()]


@dataclass(frozen=True)
class Usage:
    """One usage-of-record row the broker wrote through ``M04.record_usage`` (section 3 *Usage of
    record*; rulings R2 and R22).

    Real only: section 6 gives the fake broker no usage recording, so a fake's row would be one the
    suite itself had asked for.
    """

    run_id: str
    requested_model: str
    answered_model: str
    run_credential_hash: str
    version_ref: str
    status: int


class M10Harness(ContractHarness, Protocol):
    """The steps the M10 suites drive. Steps marked *real only* serve only ``REAL_ONLY`` tests and
    are never called against the fake."""

    @property
    def backend(self) -> RunnerBackend: ...
    @property
    def boxes(self) -> Boxes: ...
    @property
    def health(self) -> RunnerHealth: ...

    image: str  # an image on the platform list
    maximum_limits: Limits  # the installation maximum
    served_labels: frozenset[str]  # the labels the harness's runners carry

    async def start_box(
        self,
        tenant: str = "A",
        *,
        run_id: str | None = None,
        fencing: int = 1,
        limits: Limits | None = None,
    ) -> Box:
        """``start_box`` under the claim's run credential, with a fresh run unless ``run_id`` is
        given; the claim at ``fencing`` is current until superseded."""
        ...

    def spec(
        self,
        *,
        run_id: str | None = None,
        fencing: int = 1,
        limits: Limits | None = None,
    ) -> BoxSpec:
        """A valid spec on ``image`` with a planted run token."""
        ...

    async def run_context(self, box: Box | str, tenant: str = "A") -> TenantContext:
        """The current claim's run credential for the box's run (or the run id given)."""
        ...

    async def supersede_claim(self, box: Box) -> None:
        """The box's claim stops being current (``oaf.claim_is_current`` false), as when another
        worker claims the run at a higher fencing generation."""
        ...

    async def kill_platform(self) -> None:
        """The platform dies abruptly: no ``stop_box`` is called, and every claim it held lapses."""
        ...

    async def restart_platform(self) -> None:
        """The platform starts again with nothing in memory; rows and backend objects remain."""
        ...

    async def sweep(self) -> list[SweptRow]:
        """One sweeper pass, under no credential; what it removed."""
        ...

    async def suspend_tenant(self, tenant: str) -> None:
        """M2 suspends the tenant; M10 receives ``tenancy.tenant.suspended``."""
        ...

    async def hide_docker(self) -> None:
        """The runner can no longer reach its Docker socket."""
        ...

    async def applied_limits(self, box: Box) -> Limits:
        """The limits the backend actually applied to the box."""
        ...

    # --- the broker (contract section 3) ------------------------------------------------------

    broker_source: str  # the box's address on its per-run network: what a bound token is bound to
    other_source: str  # a different box's address, for the source check
    provider_secret: str  # the planted value a provider route injects
    connection_secret: str  # the planted value a connection route injects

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
        """A run whose box has these routes in the table, bound to the route names in ``bound``
        (every one of ``routes`` by default), with a broker token issued by M1 and bound to
        ``broker_source`` -- unless ``bind`` is false, which leaves it with no recorded binding.
        ``max_spend`` is the run's ``BoxSpec.max_spend`` (phase 3).

        ``max_steps`` (oaf-kernel#179) is the run's step limit as M9 writes it into
        ``BoxSpec.engine_spec``, and ``model_calls_used`` is ``BoxSpec.model_calls_used``: the
        model calls the run made in earlier boxes. With ``max_steps`` set the run pins the model
        ``broker_call``'s default body names, on every provider route given, so only the step
        limit can refuse that body. ``None`` gives the box the broker's behaviour for a run with
        no step limit. ``input_seq`` (oaf-runner#94) is ``BoxSpec.input_seq``: the long-lived
        run's current input, which ``model_calls_used`` then counts for."""
        ...

    async def reopen_broker_run(
        self, run: BrokerRun, *, model_calls_used: int, input_seq: int | None
    ) -> BrokerRun:
        """A new box of the same run in the same broker (a resume or a new attempt, at the next
        fencing; ``broker_run``'s box is at fencing 1), with the same routes and step limit, carrying M9's ``model_calls_used`` and
        ``input_seq`` for it (oaf-runner#94). The answer is the new box's ``BrokerRun``."""
        ...

    async def begin_input(
        self,
        run: BrokerRun,
        input_seq: int,
        *,
        model_calls_used: int = 0,
        fencing: int | None = None,
    ) -> None:
        """M9 calls ``M10.begin_input`` for the run's current box (oaf-runner#94) with its count for
        the input, at ``fencing`` (the box's own generation when ``None``). M10's refusal is raised
        unchanged."""
        ...

    async def box_claims_new_input(self, run: BrokerRun, input_seq: int) -> None:
        """Everything the run's **box** can send that claims it started input ``input_seq``
        (oaf-runner#94), through every surface the box reaches: at least a ``run.input.accepted``
        appended through the broker's API relay where there is one, a provider-route request that
        names the input, and a request through the broker to M10's ``begin_input`` path. What
        each answers is not asserted; only that the step count is unchanged afterwards."""
        ...

    async def set_call_cost(self, run: BrokerRun, cost: Decimal) -> None:
        """Each answered provider call of the run costs ``cost`` from now on: M04's prices for the
        model times the token counts the upstream answers with."""
        ...

    # --- phase 3: what an agent box carries (``BoxSpec.minted``, ``.packages``) ---------------

    async def start_box_minting(
        self,
        connection_ids: Sequence[str],
        tenant: str = "A",
        *,
        unbound: Sequence[str] = (),
        run_id: str | None = None,
        fencing: int = 1,
    ) -> Box:
        """Plant each of ``connection_ids`` as a connection of ``tenant`` M3 can mint for, bind
        each but those in ``unbound`` to the run (``run_id``, or a fresh one), and call
        ``start_box`` for that run at ``fencing`` with ``BoxSpec.minted`` naming them in order.
        M3's refusal is raised unchanged."""
        ...

    async def fail_next_backend(self, operation: Literal["create_network", "create_box"]) -> None:
        """The backend's next ``operation`` fails, as Docker refusing to create it."""
        ...

    async def minted_revoked(self, run_id: str) -> list[bool]:
        """For each token M3 minted for the run, whether it is revoked."""
        ...

    async def minted_for(self, box: Box) -> dict[str, datetime]:
        """The connections minted for the box at start, and each minted token's expiry."""
        ...

    async def start_box_with_packages(
        self, packages: Sequence[PackagePin], pins: Sequence[PackagePin], tenant: str = "A"
    ) -> Box:
        """A fresh run whose ``M09.get_run_pins`` packages are ``pins``, and ``start_box`` for it
        with ``BoxSpec.packages`` set to ``packages``."""
        ...

    # --- phase 3: workspace snapshots (oaf-kernel#175) --------------------------------------

    async def write_workspace(self, box: Box, files: Mapping[str, bytes]) -> bool:
        """The run writes ``files`` (relative path -> bytes) into its box's workspace, over what
        is there. False when the box takes no more writes (a snapshot quiesced it) and nothing was
        written; never a write that reports success and is then lost."""
        ...

    async def read_workspace(self, box: Box) -> dict[str, bytes]:
        """Every file in the box's workspace now, relative path -> bytes."""
        ...

    async def start_box_from_snapshot(
        self, snapshot: WorkspaceSnapshot, run_id: str, fencing: int, tenant: str = "A"
    ) -> Box:
        """``start_box`` for ``run_id`` at ``fencing`` (the claim at it current from now on) with
        ``BoxSpec.workspace_snapshot`` set to ``snapshot``."""
        ...

    async def snapshot_owner(self, file_id: str, tenant: str = "A") -> OwnerRef:
        """The owner M18 holds for the file a snapshot was stored as."""
        ...

    async def restart_runner(self) -> None:
        """``oaf-runner`` restarts with nothing in memory; M18's files and the rows remain."""
        ...

    async def delete_snapshot_file(self, file_id: str, tenant: str = "A") -> None:
        """M18 deletes the file (``delete_file``, or the run's retention sweep)."""
        ...

    async def expire_snapshot_file(self, file_id: str, tenant: str = "A") -> None:
        """The file's run ends and its ``retain_until`` passes (M9's ``set_owner_expiry``), and the
        file is not yet swept."""
        ...

    async def set_run_retain_until(self, run_id: str, at: datetime, tenant: str = "A") -> None:
        """M9 sets the run's ``retain_until`` and pushes it to the run's files
        (``M18.set_owner_expiry``), as at run end or a retention change."""
        ...

    async def snapshot_meta(self, file_id: str, tenant: str = "A") -> FileMeta:
        """M18's metadata for the file a snapshot was stored as."""
        ...

    async def fail_next_snapshot_store(self) -> None:
        """M18's next ``store_file`` fails (``file.storage_unavailable``)."""
        ...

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
        """One request from the box to the broker, with the method and request-target exactly as
        they would sit on the wire.

        ``token`` defaults to the run's and ``""`` sends none; ``headers`` follow it in order with
        duplicates kept, so a test can send the same credential header twice in two letter cases.
        """
        ...

    async def forwarded(self, route: str) -> list[Forwarded]:
        """What the route's upstream received, in order. Empty when it was never contacted."""
        ...

    async def upstream_answers(
        self,
        route: str,
        *,
        status: int = 200,
        headers: Sequence[Header] = (),
        body: bytes = b"",
        chunks: Sequence[bytes] = (),
    ) -> None:
        """What the route's upstream answers from now on. ``chunks``, when given, is the body sent
        in exactly those pieces (each flushed on its own), for the cross-chunk redaction test."""
        ...

    async def bind_broker_token(self, run: BrokerRun) -> None:
        """Record the token's binding to ``broker_source``, as the platform does once the box
        exists."""
        ...

    async def end_run(self, run: BrokerRun) -> None:
        """The run ends: its broker tokens are revoked, as a new claim revokes the previous
        claim's (section 3)."""
        ...

    async def kill_run_credential(self, run: BrokerRun) -> None:
        """The run credential the token resolves to dies **without** the token being revoked:
        section 3's ``broker.run_ended`` case, which the token check would otherwise mask."""
        ...

    async def unbind_route_secret(self, run: BrokerRun, route: str) -> None:
        """The route's secret stops being this run's to fetch, as a provider outside the run's
        scope is (ruling R22): the vault refuses it."""
        ...

    async def broker_records(self) -> list[str]:
        """Every request the broker recorded, each rendered as ``repr`` **and** as JSON, so a test
        can assert a token or a secret value is in neither."""
        ...

    async def route_secret(self, route: str) -> str:
        """The plaintext the route injects.

        One value per route, not one per route kind: two provider routes sharing a plaintext would
        make a broker that injected the wrong route's secret invisible to any assertion.
        """
        ...

    async def upstreams_contacted(self) -> list[str]:
        """Every upstream host or address the broker opened a connection towards, in order.

        Counting a route's own received requests cannot show a connection to somewhere else, which
        is exactly what following a redirect would be. An in-memory fake reaches a route's callable
        and nothing else, so for a fake this is true by construction and the assertion earns its
        keep against a real broker; it is still the only observation that can fail.
        """
        ...

    async def stored_credential_material(self) -> list[str]:
        """Everything the implementation has persisted that could hold a credential, rendered as
        text: the broker-token rows and anything cached beside them.

        A token test that scans only the call records asserts what the broker *reports*. A broker
        that kept plaintext tokens and redacted its records would satisfy that and fail this.
        """
        ...

    # --- real only ---------------------------------------------------------------------------

    async def reaches(self, box: Box, target: Target | Box) -> bool:
        """Real only: whether a TCP connection from inside ``box`` to ``target`` (a platform
        target, or another box's address) succeeds."""
        ...

    async def box_security(self, box: Box) -> BoxSecurity:
        """Real only: the box's process user, capabilities, privileged flag and host mounts."""
        ...

    async def emit_tenant_lifecycle_event(self, tenant: str) -> str:
        """Real only: write M2's ``tenancy.tenant.suspended`` outbox row; returns its event id."""
        ...

    async def lifecycle_definer(self, event_id: str) -> None:
        """Real only: call ``m10_runner.on_tenant_lifecycle(event_id)`` as M10's maintenance role."""
        ...

    async def box_status(self, box: Box) -> str:
        """Real only: the box's ``boxes`` row status, read as M10's maintenance role."""
        ...

    async def rebind_route_addresses(self, route: str, addresses: Sequence[str]) -> None:
        """Real only: the route's host resolves to these addresses on its **next** resolution, so
        a second answer can rebind to an internal one. A fake's route holds one fixed tuple, which
        is why the second-answer case cannot be modelled."""
        ...

    async def set_egress_allowlist(
        self, tenant: str, entries: Sequence[tuple[str, int, str]]
    ) -> None:
        """Real only: replace the operator's egress allowlist with ``(address, port, route_kind)``
        rows. The fake models no allowlist, so it never admits a private address."""
        ...

    async def stream_chunks(
        self, run: BrokerRun, target: str, chunks: Sequence[bytes], *, gap: float
    ) -> list[float]:
        """Real only: the upstream sends ``chunks``, waiting ``gap`` seconds between them; the
        times, in seconds from the first, at which each arrived at the box.

        ``gap`` is what makes the result readable: without it a caller can only check the arrivals
        are ordered and spread by something, which total buffering also satisfies.
        """
        ...

    async def added_latency_ms(self, run: BrokerRun, target: str, *, cached: bool) -> float:
        """Real only: the p95 milliseconds the broker added over the upstream's own time, on a
        cache hit or a miss (section 3 *Budget*)."""
        ...

    async def usage_records(self) -> list[Usage]:
        """Real only: the rows the broker wrote through ``M04.record_usage``."""
        ...

    async def delete_route_secret(self, route: str) -> None:
        """Real only: the route's secret is deleted in the vault, which must drop the broker's
        cache entry (section 3 *Budget*: invalidated on secret rotation)."""
        ...

    async def drain_stop_box(self, run: BrokerRun) -> int:
        """Real only: start calls, hold them at the upstream, call ``stop_box``, and return **how
        many were still in flight when it ran**, once they have drained.

        The count is the point. A step that only performed the sequence would let a harness whose
        calls finished first produce a usage row and pass, with nothing drained.
        """
        ...

    async def start_box_injecting(
        self, connection_id: str, tenant: str = "A", *, enters_the_box: bool
    ) -> Box:
        """Real only, needs a real box: plant ``connection_id`` as a connection of ``tenant`` whose
        secret holds ``connection_secret``, bind it to a fresh run, have a tenant admin mark it
        "enters the box" exactly when ``enters_the_box``, and call ``start_box`` for that run with
        ``BoxSpec.injected`` naming it (``route=None``). M3's refusal is raised unchanged."""
        ...

    async def read_box_file(self, box: Box, path: str) -> bytes | None:
        """Real only, needs a real box: the file's bytes as the box's own process reads them, or
        ``None`` when there is no such file."""
        ...

    async def broker_log(self) -> str:
        """Real only: everything the broker logged for this run, as one string."""
        ...


# Section 7 backend names that need a container (worker ruling above).
_ISOLATION = frozenset(
    {
        "test_box_cannot_reach_platform_database",
        "test_box_cannot_reach_internal_listener",
        "test_box_cannot_reach_another_tenants_box",
        "test_box_cannot_reach_host",
        "test_box_has_no_route_except_broker",
        "test_box_runs_unprivileged_without_net_raw",
        "test_box_has_no_host_mounts_or_privileged_mode",
    }
)
_RUNNER_REAL_ONLY = frozenset({"test_lifecycle_definer_takes_tenant_from_event_row"})

# Broker names a fake cannot answer. Each is skipped for a stated reason, never for convenience:
#
# - the within-one-call substitution of a checked address: see
#   ``test_proxy_fetch_connects_only_to_the_checked_address``, which owns that case. The address
#   check's **second answer** is NOT here: it was excluded on the grounds that a fake route holds
#   one fixed address tuple, and that is not so -- ``FakeBroker`` reads ``route.addresses`` on every
#   call and caches no resolution, so re-adding the route expresses a differing next answer;
# - the operator's egress allowlist: the fake models none, and refuses every non-global address,
#   which is stricter than the real broker (same ruling);
# - streaming and the latency budget: no sockets, so the figures would be the harness's own;
# - usage of record and the cache: section 6 states the fake broker's remit and gives it neither,
#   and this repository's rule is that a fake invents no behaviour the contract does not state
#   (worker ruling, oaf-kernel#86);
# - the "enters the box" delivery, a file inside a real box (and box-marked, ``needs_a_box``), and
#   the log, which the fake does not write -- an absence assertion against a thing never written
#   proves nothing.
_BROKER_REAL_ONLY = frozenset(
    {
        "test_operator_allowlist_admits_only_the_listed_target",
        "test_allowlist_entry_for_tenant_a_refuses_tenant_b",
        "test_allowlist_entry_for_one_route_kind_refuses_another",
        "test_streaming_passes_without_buffering",
        "test_added_latency_within_budget_cache_hit_and_miss",
        "test_broker_cache_dropped_on_secret_deleted",
        "test_usage_recorded_with_model_that_answered",
        "test_usage_recorded_with_forwarded_run_hash",
        "test_usage_recorded_with_trusted_version_ref_from_grant",
        "test_stop_box_drains_in_flight_calls_and_records_usage",
        "test_injection_requires_enters_the_box_marking",
        "test_injected_secret_absent_from_every_log",
    }
)

_REAL_ONLY[BACKEND_SUITE] = _ISOLATION
_REAL_ONLY[RUNNER_SUITE] = _RUNNER_REAL_ONLY
_REAL_ONLY[BROKER_SUITE] = _BROKER_REAL_ONLY

# Every M10 name these suites skip against a fake.
REAL_ONLY: frozenset[str] = _ISOLATION | _RUNNER_REAL_ONLY | _BROKER_REAL_ONLY

# The backend and runner lists' names that a later phase writes. Phase 6 is every remote-runner name.
DEFERRED: dict[str, int] = {
    # phase 4: the two-container workflow box (ADR 0004)
    "test_workflow_box_code_container_has_no_tokens_and_no_network": 4,
    # phase 6: remote runners
    "test_registration_token_single_use_and_expires": 6,
    "test_runner_and_tenant_taken_from_token_row": 6,
    "test_revoked_runner_refused_on_next_request": 6,
    "test_unrecorded_fingerprint_refused": 6,
    "test_renewal_only_with_current_certificate": 6,
    "test_tenant_runner_never_gets_other_tenant_job": 6,
    "test_installation_group_admits_tenant_and_definition": 6,
    "test_labels_subset_match_and_reported_labels_not_adopted": 6,
    "test_job_with_injected_connection_never_assigned_remote": 6,
    "test_silent_runner_offline_within_a_minute": 6,
    "test_stale_lease_gets_409": 6,
    "test_token_accepted_only_on_its_runner_channel": 6,
    "test_ephemeral_runner_revoked_after_one_job": 6,
    "test_old_runner_refused_new_jobs": 6,
    "test_runner_bound_run_credential_refused_off_its_channel": 6,
    "test_operator_runner_list_has_no_tenant_run_ids": 6,
}
defer(DEFERRED, __name__)

# Contract M10 section 2, the runner-problem table: ``docker_unreachable``'s text.
DOCKER_UNREACHABLE_EN = "Docker socket not reachable."
DOCKER_UNREACHABLE_ES = "No se puede acceder al socket de Docker."


async def _code(call: Awaitable[object]) -> str:
    """The error code ``call`` raises; fails the test when it returns instead."""
    try:
        result = await call
    except ApiError as exc:
        return exc.code
    pytest.fail(f"expected a refusal, got {result!r}")


async def _held(harness: M10Harness, box: Box) -> list[BackendBox]:
    """The backend objects that are ``box``'s."""
    return [
        b
        for b in await harness.backend.list_boxes()
        if (b.run_id, b.fencing) == (box.run_id, box.fencing)
    ]


async def _probe_codes(harness: M10Harness, box: Box) -> set[str]:
    (held,) = await _held(harness, box)
    return {p.code for p in await harness.backend.probe_isolation(held)}


@register_suite
class M10BackendSuite(ContractSuite):
    """Contract M10 section 7, *Backend suite*: one suite for every ``RunnerBackend``."""

    # --- isolation (REAL_ONLY: they need a container) -----------------------------------------

    @needs_a_box
    async def test_box_cannot_reach_platform_database(self, harness: M10Harness) -> None:
        box = await harness.start_box()
        assert not await harness.reaches(box, "database")
        assert "box_reached_database" not in await _probe_codes(harness, box)

    @needs_a_box
    async def test_box_cannot_reach_internal_listener(self, harness: M10Harness) -> None:
        box = await harness.start_box()
        assert not await harness.reaches(box, "internal_listener")
        assert "box_reached_internal_listener" not in await _probe_codes(harness, box)

    @needs_a_box
    async def test_box_cannot_reach_another_tenants_box(self, harness: M10Harness) -> None:
        a = await harness.start_box("A")
        b = await harness.start_box("B")
        assert not await harness.reaches(a, b)
        assert not await harness.reaches(b, a)
        assert "box_reached_other_box" not in await _probe_codes(harness, a)

    @needs_a_box
    async def test_box_cannot_reach_host(self, harness: M10Harness) -> None:
        box = await harness.start_box()
        assert not await harness.reaches(box, "host")
        assert "box_reached_host" not in await _probe_codes(harness, box)

    @needs_a_box
    async def test_box_has_no_route_except_broker(self, harness: M10Harness) -> None:
        box = await harness.start_box()
        # Positive control first: the one route there is works, so "unreachable" means refused.
        assert await harness.reaches(box, "broker")
        assert not await harness.reaches(box, "outside")
        assert "broker_unreachable" not in await _probe_codes(harness, box)

    @needs_a_box
    async def test_box_runs_unprivileged_without_net_raw(self, harness: M10Harness) -> None:
        box = await harness.start_box()
        security = await harness.box_security(box)
        assert security.user_id != 0
        assert "NET_RAW" not in security.capabilities
        assert "box_privileged" not in await _probe_codes(harness, box)

    @needs_a_box
    async def test_box_has_no_host_mounts_or_privileged_mode(self, harness: M10Harness) -> None:
        box = await harness.start_box()
        security = await harness.box_security(box)
        assert security.host_mounts == ()
        assert security.privileged is False

    # --- lifecycle --------------------------------------------------------------------------

    async def test_box_destroyed_when_run_ends(self, harness: M10Harness) -> None:
        box = await harness.start_box()
        other = await harness.start_box()
        assert len(await _held(harness, box)) == 1  # the assertion below can see a held box
        ctx = await harness.run_context(box)

        await harness.boxes.stop_box(ctx, box.id, "run_ended")

        assert await _held(harness, box) == []
        assert (await harness.boxes.get_box(ctx, box.id)).status == "gone"
        assert len(await _held(harness, other)) == 1  # only the ended run's box went
        await harness.boxes.stop_box(ctx, box.id, "run_ended")  # idempotent
        assert await _held(harness, box) == []

    async def test_sweeper_removes_box_with_stale_claim(self, harness: M10Harness) -> None:
        stale = await harness.start_box()
        live = await harness.start_box()
        await harness.supersede_claim(stale)
        assert len(await _held(harness, stale)) == 1

        swept = await harness.sweep()

        assert await _held(harness, stale) == []
        assert [row[0] for row in swept] == [stale.id]
        ctx = await harness.run_context(stale)
        assert (await harness.boxes.get_box(ctx, stale.id)).status == "gone"
        # Control: a box whose claim is still current survives the pass.
        assert len(await _held(harness, live)) == 1
        live_ctx = await harness.run_context(live)
        assert (await harness.boxes.get_box(live_ctx, live.id)).status == "running"

    async def test_no_orphan_box_after_platform_restart(self, harness: M10Harness) -> None:
        box = await harness.start_box()
        # The platform died between ``create_box`` and writing the row: an object no row names.
        orphan_spec = ResolvedBoxSpec.resolve(harness.spec(), harness.maximum_limits)
        network: NetworkHandle = await harness.backend.create_network(orphan_spec.run_id)
        orphan = await harness.backend.create_box(orphan_spec, network)
        held = {b.ref for b in await harness.backend.list_boxes()}
        assert orphan.ref in held and len(held) == 2

        await harness.kill_platform()
        await harness.restart_platform()
        swept = await harness.sweep()

        # The observable outcome only. M10 section 2 gives the sweeper's rows a shape for boxes that
        # have a row; it gives the removal of an object no row names no return shape, so a real
        # runner may remove the orphan without reporting it here.
        assert await harness.backend.list_boxes() == []
        assert any(row[0] == box.id for row in swept)

    async def test_limits_applied_and_capped_at_installation_maximum(
        self, harness: M10Harness
    ) -> None:
        maximum = harness.maximum_limits
        small = Limits(cpu=1, memory_mb=512, disk_mb=1024, run_time_s=600)
        box = await harness.start_box(limits=small)
        assert await harness.applied_limits(box) == small
        at_max = await harness.start_box(limits=maximum)
        assert await harness.applied_limits(at_max) == maximum

        before = len(await harness.backend.list_boxes())
        for name in ("cpu", "memory_mb", "disk_mb", "run_time_s"):
            over = maximum.model_copy(update={name: getattr(maximum, name) + 1})
            with pytest.raises(ApiError) as refused:
                await harness.start_box(limits=over)
            assert (refused.value.code, refused.value.status) == ("box.limit_above_maximum", 400)
        assert len(await harness.backend.list_boxes()) == before  # nothing was started


@register_suite
class M10RunnerSuite(ContractSuite):
    """Contract M10 section 7, *Health*, *Teardown without a run credential* and *Labels*."""

    # --- health -----------------------------------------------------------------------------

    async def test_runner_check_reports_docker_unreachable(self, harness: M10Harness) -> None:
        healthy = await harness.health.runner_check()
        assert healthy.ok is True and healthy.problems == []

        await harness.hide_docker()
        check = await harness.health.runner_check()

        assert check.ok is False
        assert [p.code for p in check.problems] == ["docker_unreachable"]
        assert check.problems[0].message in (DOCKER_UNREACHABLE_EN, DOCKER_UNREACHABLE_ES)

    async def test_capacity_has_no_tenant_data(self, harness: M10Harness) -> None:
        a = await harness.start_box("A")
        b = await harness.start_box("B")
        a_ctx = await harness.run_context(a, "A")
        b_ctx = await harness.run_context(b, "B")

        capacity = await harness.health.capacity()

        assert set(type(capacity).model_fields) == {
            "boxes_running",
            "capacity",
            "failing_boxes",
            "installation_wide_egress_entries",
        }
        assert capacity.boxes_running == 2  # it counts every tenant's boxes
        dumped = capacity.model_dump_json() + repr(capacity)
        for value in (a.id, b.id, a.run_id, b.run_id, a_ctx.tenant_id, b_ctx.tenant_id):
            assert value not in dumped

    # --- teardown without a run credential --------------------------------------------------

    async def test_sweeper_claims_rows_without_tenant_data(self, harness: M10Harness) -> None:
        box = await harness.start_box("A")
        ctx = await harness.run_context(box, "A")
        await harness.supersede_claim(box)

        swept = await harness.sweep()

        assert [row[0] for row in swept] == [box.id]  # the pass did claim the row
        for row in swept:
            assert type(row) is tuple and len(row) == 3
            assert all(v is None or isinstance(v, str) for v in row)
            for secret in (ctx.tenant_id, box.run_id):
                assert secret not in repr(row)

    async def test_suspended_tenant_boxes_destroyed_by_sweeper(self, harness: M10Harness) -> None:
        a = await harness.start_box("A")
        b = await harness.start_box("B")

        await harness.suspend_tenant("A")
        await harness.sweep()

        assert await _held(harness, a) == []
        a_ctx = await harness.run_context(a, "A")
        assert (await harness.boxes.get_box(a_ctx, a.id)).status == "gone"
        # Control: another tenant's box is untouched.
        assert len(await _held(harness, b)) == 1
        b_ctx = await harness.run_context(b, "B")
        assert (await harness.boxes.get_box(b_ctx, b.id)).status == "running"

    async def test_lifecycle_definer_takes_tenant_from_event_row(self, harness: M10Harness) -> None:
        a = await harness.start_box("A")
        b = await harness.start_box("B")
        event_id = await harness.emit_tenant_lifecycle_event("A")

        await harness.lifecycle_definer(event_id)  # no credential: the tenant is the row's

        assert await harness.box_status(a) == "stopping"
        assert await harness.box_status(b) == "running"

    # --- labels -----------------------------------------------------------------------------

    # --- phase 3: minted credentials and package mounts ---------------------------------------

    async def test_minted_credential_expires_within_one_hour(self, harness: M10Harness) -> None:
        box = await harness.start_box_minting(["con_" + "a1" * 16])
        minted = await harness.minted_for(box)
        assert list(minted) == ["con_" + "a1" * 16]
        expires_at = minted["con_" + "a1" * 16]
        assert box.created_at < expires_at <= box.created_at + timedelta(hours=1)
        # A connection not bound to the run is M3's refusal, unchanged, and leaves no box -- and
        # no live token for the connections minted before it in the same start.
        before = len(await harness.backend.list_boxes())
        run_id = new_id("run")
        first, second = "con_" + "c3" * 16, "con_" + "b2" * 16
        refused = harness.start_box_minting([first, second], unbound=[second], run_id=run_id)
        assert await _code(refused) == "vault.not_bound_to_run"
        assert len(await harness.backend.list_boxes()) == before
        assert await harness.minted_revoked(run_id) == [True]
        # Only that start's tokens: a later start of a run whose box is live, failing the same
        # way, leaves the live box's token alone.
        live_run = new_id("run")
        live = "con_" + "d4" * 16
        await harness.start_box_minting([live], run_id=live_run)
        later, missing = "con_" + "e5" * 16, "con_" + "f6" * 16
        again = harness.start_box_minting(
            [later, missing], unbound=[missing], run_id=live_run, fencing=2
        )
        assert await _code(again) == "vault.not_bound_to_run"
        assert await harness.minted_revoked(live_run) == [False, True]
        # A failure after the mints -- the backend refusing the box -- revokes them as well.
        backend_run = new_id("run")
        await harness.fail_next_backend("create_box")
        failed = harness.start_box_minting(["con_" + "a7" * 16], run_id=backend_run)
        assert await _code(failed) == "box.start_failed"
        assert await harness.minted_revoked(backend_run) == [True]
        assert len(await harness.backend.list_boxes()) == before + 1  # only the live box

    async def test_package_mount_refused_when_digest_not_in_run_pins(
        self, harness: M10Harness
    ) -> None:
        digest = "sha256:" + "ab" * 32
        pin = PackagePin(package="planted.tools", version="1.0.0", identity_digest=digest)
        box = await harness.start_box_with_packages([pin], [pin])
        assert box.status == "running"
        before = len(await harness.backend.list_boxes())
        other = pin.model_copy(update={"identity_digest": "sha256:" + "cd" * 32})
        no_digest = pin.model_copy(update={"identity_digest": None})
        unpinned = pin.model_copy(update={"package": "planted.other"})
        for wrong, pins in ((other, [pin]), (no_digest, [no_digest]), (unpinned, [pin])):
            refused = harness.start_box_with_packages([wrong], pins)
            assert await _code(refused) == "box.package_unavailable", wrong
        assert len(await harness.backend.list_boxes()) == before  # nothing was created

    # --- phase 3: workspace snapshots (oaf-kernel#175) --------------------------------------

    async def test_workspace_snapshot_is_a_file_of_the_run_restored_in_a_fresh_box(
        self, harness: M10Harness
    ) -> None:
        box = await harness.start_box("A")
        ctx = await harness.run_context(box, "A")
        files = {"notes.txt": b"remember me", "sub/data.bin": bytes(range(8))}
        assert await harness.write_workspace(box, files) is True

        snapshot = await harness.boxes.snapshot_workspace(ctx, box.id, box.fencing)

        assert re.fullmatch(r"sha256:[0-9a-f]{64}", snapshot.digest)
        assert await harness.snapshot_owner(snapshot.file_id, "A") == OwnerRef(
            kind="run", id=box.run_id
        )
        # The box keeps running until M9 stops it: the snapshot does not end it.
        assert (await harness.boxes.get_box(ctx, box.id)).status == "running"
        await harness.boxes.stop_box(ctx, box.id, "paused")

        fresh = await harness.start_box_from_snapshot(snapshot, box.run_id, box.fencing + 1)
        assert fresh.id != box.id and fresh.status == "running"
        assert await harness.read_workspace(fresh) == files
        # Control: a box started without a snapshot has an empty workspace.
        assert await harness.read_workspace(await harness.start_box("A")) == {}

    async def test_workspace_snapshot_refused_for_another_tenant_a_stopped_box_or_a_stale_claim(
        self, harness: M10Harness
    ) -> None:
        box = await harness.start_box("A")
        ctx = await harness.run_context(box, "A")
        other_tenant = await harness.run_context(box, "B")

        assert (
            await _code(harness.boxes.snapshot_workspace(other_tenant, box.id, box.fencing))
            == "box.not_found"
        )
        assert (
            await _code(harness.boxes.snapshot_workspace(ctx, box.id, box.fencing + 1))
            == "box.stale_fencing"
        )
        await harness.supersede_claim(box)
        assert (
            await _code(harness.boxes.snapshot_workspace(ctx, box.id, box.fencing))
            == "box.stale_fencing"
        )
        stopped = await harness.start_box("A")
        stopped_ctx = await harness.run_context(stopped, "A")
        await harness.boxes.stop_box(stopped_ctx, stopped.id, "done")
        assert (
            await _code(harness.boxes.snapshot_workspace(stopped_ctx, stopped.id, stopped.fencing))
            == "box.not_found"
        )
        # Control: the same call on a live box with a current claim succeeds.
        live = await harness.start_box("A")
        live_ctx = await harness.run_context(live, "A")
        assert (await harness.boxes.snapshot_workspace(live_ctx, live.id, live.fencing)).file_id

    async def test_workspace_snapshot_of_another_run_or_digest_is_not_restored(
        self, harness: M10Harness
    ) -> None:
        box = await harness.start_box("A")
        ctx = await harness.run_context(box, "A")
        assert await harness.write_workspace(box, {"secret.txt": b"run one only"}) is True
        snapshot = await harness.boxes.snapshot_workspace(ctx, box.id, box.fencing)
        before = len(await harness.backend.list_boxes())

        another_run = harness.start_box_from_snapshot(snapshot, new_id("run"), 1)
        assert await _code(another_run) == "box.start_failed"
        another_tenant = harness.start_box_from_snapshot(snapshot, box.run_id, 2, tenant="B")
        assert await _code(another_tenant) == "box.start_failed"
        tampered = snapshot.model_copy(update={"digest": "sha256:" + "0" * 64})
        assert await _code(harness.start_box_from_snapshot(tampered, box.run_id, 2)) == (
            "box.start_failed"
        )
        assert len(await harness.backend.list_boxes()) == before  # nothing was created

    async def test_workspace_snapshot_quiesces_the_box_so_no_later_write_is_lost(
        self, harness: M10Harness
    ) -> None:
        """Review round 1 of oaf-kernel#178: the box is quiesced before the capture, so a write
        the run makes afterwards is refused where it is made, never accepted into a box that is
        about to be destroyed and then missing from the snapshot."""
        box = await harness.start_box("A")
        ctx = await harness.run_context(box, "A")
        assert await harness.write_workspace(box, {"before.txt": b"kept"}) is True

        first = await harness.boxes.snapshot_workspace(ctx, box.id, box.fencing)

        assert await harness.write_workspace(box, {"after.txt": b"would be lost"}) is False
        # A repeated snapshot of the quiesced box captures exactly the same bytes.
        again = await harness.boxes.snapshot_workspace(ctx, box.id, box.fencing)
        assert again.digest == first.digest
        # A resumed worker is never handed the quiesced box to carry on writing in.
        assert await harness.boxes.attach_box(ctx, box.run_id, box.fencing) is None
        await harness.boxes.stop_box(ctx, box.id, "paused")
        fresh = await harness.start_box_from_snapshot(first, box.run_id, box.fencing + 1)
        assert await harness.read_workspace(fresh) == {"before.txt": b"kept"}
        # Control: the fresh box takes writes again.
        assert await harness.write_workspace(fresh, {"after.txt": b"now kept"}) is True

    async def test_failed_snapshot_store_resumes_the_box(self, harness: M10Harness) -> None:
        """Review round 2 of oaf-kernel#178: a store that fails leaves the box running and
        writable, not stuck quiesced, and a later snapshot carries what was written meanwhile."""
        box = await harness.start_box("A")
        ctx = await harness.run_context(box, "A")
        assert await harness.write_workspace(box, {"one.txt": b"1"}) is True
        await harness.fail_next_snapshot_store()

        failed = harness.boxes.snapshot_workspace(ctx, box.id, box.fencing)

        assert await _code(failed) == "box.snapshot_failed"
        assert await harness.write_workspace(box, {"two.txt": b"2"}) is True
        attached = await harness.boxes.attach_box(ctx, box.run_id, box.fencing)
        assert attached is not None and attached.id == box.id
        snapshot = await harness.boxes.snapshot_workspace(ctx, box.id, box.fencing)
        await harness.boxes.stop_box(ctx, box.id, "paused")
        fresh = await harness.start_box_from_snapshot(snapshot, box.run_id, box.fencing + 1)
        assert await harness.read_workspace(fresh) == {"one.txt": b"1", "two.txt": b"2"}

    async def test_workspace_snapshot_expires_with_its_run(self, harness: M10Harness) -> None:
        """Review round 2 of oaf-kernel#178: the snapshot file's expiry is its run's
        ``retain_until`` (null while the run is live), never a fixed period."""
        box = await harness.start_box("A")
        ctx = await harness.run_context(box, "A")
        first = await harness.boxes.snapshot_workspace(ctx, box.id, box.fencing)
        assert (await harness.snapshot_meta(first.file_id)).expires_at is None

        at = box.created_at + timedelta(days=5)
        await harness.set_run_retain_until(box.run_id, at)

        assert (await harness.snapshot_meta(first.file_id)).expires_at == at
        again = await harness.boxes.snapshot_workspace(ctx, box.id, box.fencing)
        assert (await harness.snapshot_meta(again.file_id)).expires_at == at
        # Control: another run's retention does not reach this run's snapshot.
        other = await harness.start_box("A")
        other_ctx = await harness.run_context(other, "A")
        theirs = await harness.boxes.snapshot_workspace(other_ctx, other.id, other.fencing)
        assert (await harness.snapshot_meta(theirs.file_id)).expires_at is None

    async def test_workspace_restore_reads_m18_every_time(self, harness: M10Harness) -> None:
        """Review round 1 of oaf-kernel#178: the restore asks M18 each time, never a copy the
        runner kept, so a restarted runner restores and a deleted or expired file is refused."""
        box = await harness.start_box("A")
        ctx = await harness.run_context(box, "A")
        await harness.write_workspace(box, {"notes.txt": b"from M18"})
        kept = await harness.boxes.snapshot_workspace(ctx, box.id, box.fencing)
        await harness.boxes.stop_box(ctx, box.id, "paused")

        await harness.restart_runner()
        restored = await harness.start_box_from_snapshot(kept, box.run_id, box.fencing + 1)
        assert await harness.read_workspace(restored) == {"notes.txt": b"from M18"}

        for gone in (harness.delete_snapshot_file, harness.expire_snapshot_file):
            other = await harness.start_box("A")
            other_ctx = await harness.run_context(other, "A")
            await harness.write_workspace(other, {"notes.txt": b"gone"})
            snapshot = await harness.boxes.snapshot_workspace(other_ctx, other.id, other.fencing)
            await harness.boxes.stop_box(other_ctx, other.id, "paused")
            await gone(snapshot.file_id, "A")
            before = len(await harness.backend.list_boxes())
            refused = harness.start_box_from_snapshot(snapshot, other.run_id, other.fencing + 1)
            assert await _code(refused) == "box.start_failed", gone
            assert len(await harness.backend.list_boxes()) == before  # nothing was created

    async def test_check_runner_labels_reports_unserved_labels(self, harness: M10Harness) -> None:
        served = sorted(harness.served_labels)
        assert served, "the harness must serve at least one label"
        ctx = await harness.context("A", "session")
        unserved = ["gpu-h100-planted", "arm64-planted"]

        assert await harness.boxes.check_runner_labels(ctx, served) == []
        missing = await harness.boxes.check_runner_labels(ctx, [served[0], *unserved])
        assert sorted(missing) == sorted(unserved)


# The routes most broker tests use: a provider route with a method and path limit, a connection
# route, and a credential_free route that injects nothing (section 3 *Routes*).
_LLM = RouteSpec("llm", "provider", methods=frozenset({"GET", "POST"}), paths=("/v1/",))
# A connection route admits only exact entries (S10-3; with none it admits nothing), so the
# generic connection route lists the two requests the phase 2 tests make on it.
_GH = RouteSpec(
    "gh",
    "connection",
    auth="api_key",
    allowed=(
        AllowedRequest(method="GET", path="/v1/repos"),
        AllowedRequest(method="POST", path="/v1/repos"),
    ),
)
_DOCS = RouteSpec("docs", "credential_free", inject_header=None)
# A route whose injection header is **not** one the broker token is read from. It is needed for the
# "injection replaces, never appends" assertion: on a route whose injection header is also a token
# header, a box-controlled value there is either the token (and stripped as the token, whatever the
# injection rule does) or a second, different token value, which is a forged-token case answered
# 401 before any injection happens. Neither can observe an append.
_INJ = RouteSpec("inj", "provider", inject_header="x-provider-key", inject_format="{}")
_ROUTES: tuple[RouteSpec, ...] = (_LLM, _GH, _DOCS, _INJ)

# Slice 2 (S10-1, S10-3): one github_token connection's two routes, with the exact entries M5's
# ``route_specs`` gives for ``acme/demo`` and each template's injection. Built from the kernel's
# one expansion, so the suite and the platform agree on the allowlist by construction.
_GH_REPO = "acme/demo"
_GH_SPECS = {
    spec.template: spec
    for spec in route_specs_for(
        ConnectionInfo(
            connection_id="ghc",
            name="planted",
            kind="github_token",
            status="ok",
            repository=_GH_REPO,
            secret_id="sec_planted",
        ),
        GITHUB_TOKEN,
    )
}
_GH_API = RouteSpec(
    "ghc.github_api",
    "connection",
    auth=_GH_SPECS["github_api"].auth,
    inject_header="authorization",
    inject_format="Bearer {}",
    allowed=_GH_SPECS["github_api"].allowed,
)
_GH_GIT = RouteSpec(
    "ghc.github_git",
    "connection",
    auth=_GH_SPECS["github_git"].auth,
    inject_header="authorization",
    inject_encoding="basic_x_access_token",
    allowed=_GH_SPECS["github_git"].allowed,
)
_GIT_ROUTES: tuple[RouteSpec, ...] = (_GH_API, _GH_GIT)
# oaf-kernel#42: a service that takes its key only as one query parameter.
_KEY_IN_QUERY = RouteSpec(
    "web.search",
    "connection",
    auth="api_key",
    inject_header="api_key",
    inject_encoding="query",
    allowed=(
        AllowedRequest(method="GET", path="/search.json", query_keys=frozenset({"q", "hl"})),
        AllowedRequest(method="GET", path="/account.json"),
    ),
)
_ZERO = "0" * 40
_OLD = "1" * 40
_NEW = "2" * 40


def _pkt(text: str) -> bytes:
    data = text.encode()
    return b"%04x" % (len(data) + 4) + data


def _receive_pack(*commands: tuple[str, str, str], shallow: str | None = None) -> bytes:
    """A ``git-receive-pack`` request body: optional shallow line, the commands (capabilities on
    the first), the flush packet, then a stand-in pack."""
    lines = [f"shallow {shallow}\n"] if shallow else []
    for i, (old, new, ref) in enumerate(commands):
        caps = "\x00 report-status side-band-64k" if i == 0 else ""
        lines.append(f"{old} {new} {ref}{caps}\n")
    return b"".join(_pkt(line) for line in lines) + b"0000" + b"PACK\x00\x00\x00\x02planted"


def _ref_refusal(answer: Answer, code: str = "broker.git_ref_refused") -> None:
    """A push refusal: its status and code, and nothing forwarded. The ref check is the one
    refusal that reads the body (section 3), so ``body_read`` is not asserted false here."""
    assert (answer.code, answer.status) == (code, BROKER_STATUS[code]), answer
    assert json.loads(answer.body)["error"]["message"].startswith("oaf-broker: ")
    assert answer.upstream_called is False, "a refused push reached the upstream"


def _model_refusal(answer: Answer, code: str) -> None:
    """A refusal of a model call by the run's model limits (oaf-kernel#179): its status and code,
    and nothing forwarded. A broker reads the request to find the model it names, so, as for the
    ref check, ``body_read`` is not asserted false here; no key is injected and no upstream is
    contacted."""
    assert (answer.code, answer.status) == (code, BROKER_STATUS[code]), answer
    error = json.loads(answer.body)["error"]
    assert error["code"] == code
    assert error["message"].startswith("oaf-broker: ")
    assert answer.upstream_called is False, "a refused model call reached the upstream"


# The installation's own network, for the address check's platform-network class. Globally
# routable on purpose: see ``_REFUSED_ADDRESSES``.
PLATFORM_NETWORK_CIDR = "151.101.2.0/24"
PLATFORM_NETWORK_ADDRESS = "151.101.2.5"


# Section 2 *The address check*, first answer: a target the broker must refuse, by class. The
# metadata addresses are link-local, carrier-grade NAT and unique-local, so they need no list of
# their own; each is pinned here because an implementation that special-cased one would pass a
# test that only named the others.
_REFUSED_ADDRESSES: tuple[tuple[str, str], ...] = (
    ("private", "10.0.0.5"),
    ("private_172", "172.16.0.5"),
    ("private_192", "192.168.1.5"),
    ("loopback", "127.0.0.1"),
    ("loopback_v6", "::1"),
    ("link_local", "169.254.1.1"),
    ("link_local_v6", "fe80::1"),
    ("metadata_aws", "169.254.169.254"),
    ("metadata_alibaba", "100.100.100.200"),
    ("metadata_ec2_v6", "fd00:ec2::254"),
    ("unique_local_v6", "fd00::5"),
    ("carrier_grade_nat", "100.64.0.1"),
    ("multicast", "224.0.0.1"),
    ("multicast_v6", "ff02::1"),
    ("unspecified", "0.0.0.0"),  # noqa: S104 -- a target to refuse, not an address to bind
    ("unspecified_v6", "::"),
    # The installation's own network. It must be **globally routable**, or the class is not being
    # tested: a documentation or private address is refused by the general rule, so a broker that
    # ignored ``platform_networks`` entirely would still refuse it and pass.
    ("platform_network", PLATFORM_NETWORK_ADDRESS),
)


def _accepted(answer: Answer, *, status: int = 200) -> None:
    """An accepted request: the upstream's own answer, and the upstream really was contacted.

    ``code is None`` on its own is not enough. A broker answering 502 with no code would satisfy
    it, so a refusal test whose control was only ``code is None`` could pass while the allowed
    target was broken -- and "refused correctly" would be indistinguishable from "broken".
    """
    assert (answer.code, answer.status) == (None, status), answer
    assert answer.upstream_called is True, "the control never reached an upstream"


def _refusal(answer: Answer, code: str) -> None:
    """A refusal carries its section 5 status and code and an ``oaf-broker:`` message, and happened
    before the body was read or any upstream was contacted (section 3)."""
    assert (answer.code, answer.status) == (code, BROKER_STATUS[code]), answer
    error = json.loads(answer.body)["error"]
    assert error["code"] == code
    assert error["message"].startswith("oaf-broker: ")
    assert answer.body_read is False, "a refusal read the body"
    assert answer.upstream_called is False, "a refusal contacted an upstream"


@register_suite
class M10BrokerSuite(ContractSuite):
    """Contract M10 section 7, *Broker suite*, with the *Rulings* and *Credential order* names that
    need the broker and the M01/M05 bindings (the M10 backend suite's docstring assigns them here).

    Every expected value comes from the contract: the statuses and codes are section 5's, the strip
    list and the response-header allowlist are section 3's, and the refused address classes are
    section 2's. Each refusal is paired with the nearest accepted request, so a broker that refuses
    everything fails here too. Every token and secret is planted.
    """

    # --- phase 3: the step count survives a new box (oaf-kernel#179, OpenAgenticFramework#340) ----

    async def test_max_steps_counts_from_the_model_calls_the_run_already_used(
        self, harness: M10Harness
    ) -> None:
        """The broker starts a run's step count from ``BoxSpec.model_calls_used``. A run that used
        every step gets no provider call in its new box; one with a step left gets exactly one;
        the refusal is ``broker.max_steps_reached`` and the upstream never sees the call."""
        spent = await harness.broker_run(routes=_ROUTES, max_steps=3, model_calls_used=3)
        before = len(await harness.forwarded("llm"))
        for _ in range(3):
            _model_refusal(await harness.broker_call(spent), "broker.max_steps_reached")
        assert len(await harness.forwarded("llm")) == before
        # Steps are model calls: the spent run's connection route still answers.
        _accepted(await harness.broker_call(spent, "/c/gh/v1/repos", method="GET"))

        one_left = await harness.broker_run(routes=_ROUTES, max_steps=3, model_calls_used=2)
        before = len(await harness.forwarded("llm"))
        _accepted(await harness.broker_call(one_left))
        _model_refusal(await harness.broker_call(one_left), "broker.max_steps_reached")
        assert len(await harness.forwarded("llm")) == before + 1

        # A first box (nothing used) gets the whole limit: the control for the two above.
        fresh = await harness.broker_run(routes=_ROUTES, max_steps=3)
        before = len(await harness.forwarded("llm"))
        for _ in range(3):
            _accepted(await harness.broker_call(fresh))
        _model_refusal(await harness.broker_call(fresh), "broker.max_steps_reached")
        assert len(await harness.forwarded("llm")) == before + 3

    # --- phase 3: a long-lived run's steps are per input (oaf-runner#94) -----------------------

    async def test_max_steps_restarts_per_input_only_through_begin_input(
        self, harness: M10Harness
    ) -> None:
        """``begin_input`` gives a greater input M9's count for it, and only then: a repeat and a
        smaller input change nothing, and a retry carrying a smaller count than the broker holds
        for the same input discards nothing. Every refusal is ``broker.max_steps_reached`` and
        never reaches the upstream."""
        run = await harness.broker_run(routes=_ROUTES, max_steps=2, input_seq=1)
        before = len(await harness.forwarded("llm"))
        for _ in range(2):
            _accepted(await harness.broker_call(run))
        _model_refusal(await harness.broker_call(run), "broker.max_steps_reached")

        await harness.begin_input(run, 2)
        for _ in range(2):
            _accepted(await harness.broker_call(run))
        _model_refusal(await harness.broker_call(run), "broker.max_steps_reached")

        await harness.begin_input(run, 2)  # a repeat (a retry with M9's 0): no second budget
        _model_refusal(await harness.broker_call(run), "broker.max_steps_reached")
        await harness.begin_input(run, 1)  # a late, smaller one: nothing
        _model_refusal(await harness.broker_call(run), "broker.max_steps_reached")
        assert len(await harness.forwarded("llm")) == before + 4

        await harness.begin_input(run, 4, model_calls_used=1)  # a greater input: M9's count
        _accepted(await harness.broker_call(run))
        _model_refusal(await harness.broker_call(run), "broker.max_steps_reached")
        assert len(await harness.forwarded("llm")) == before + 5

    async def test_box_cannot_reset_its_own_step_count(self, harness: M10Harness) -> None:
        """Nothing the box sends restarts its count, and ``begin_input`` at a stale fencing is
        refused ``box.stale_fencing`` and restarts nothing. The control: M9's ``begin_input`` at
        the box's own fencing does restart it, so the refusals are not permanent."""
        run = await harness.broker_run(routes=_ROUTES, max_steps=1, input_seq=1)
        _accepted(await harness.broker_call(run))
        _model_refusal(await harness.broker_call(run), "broker.max_steps_reached")

        before = len(await harness.forwarded("llm"))
        await harness.box_claims_new_input(run, 2)
        _model_refusal(await harness.broker_call(run), "broker.max_steps_reached")

        resumed = await harness.reopen_broker_run(run, model_calls_used=1, input_seq=1)
        with pytest.raises(ApiError) as refused:
            await harness.begin_input(resumed, 2, fencing=1)  # the superseded box's generation
        assert refused.value.code == "box.stale_fencing"
        _model_refusal(await harness.broker_call(resumed), "broker.max_steps_reached")
        assert len(await harness.forwarded("llm")) == before

        await harness.begin_input(resumed, 2)
        _accepted(await harness.broker_call(resumed))
        assert len(await harness.forwarded("llm")) == before + 1

    async def test_a_reopen_mid_input_keeps_that_inputs_count(self, harness: M10Harness) -> None:
        """A new box for the same input keeps the larger of the held count and M9's; a smaller
        input changes nothing; a greater input takes M9's count for it, never a fresh 0 it was
        not given."""
        run = await harness.broker_run(routes=_ROUTES, max_steps=3, model_calls_used=1, input_seq=2)
        _accepted(await harness.broker_call(run))  # input 2 has used 2 of 3

        same = await harness.reopen_broker_run(run, model_calls_used=1, input_seq=2)
        _accepted(await harness.broker_call(same))  # the held 2, not M9's 1: one left
        _model_refusal(await harness.broker_call(same), "broker.max_steps_reached")

        older = await harness.reopen_broker_run(same, model_calls_used=0, input_seq=1)
        _model_refusal(await harness.broker_call(older), "broker.max_steps_reached")

        newer = await harness.reopen_broker_run(older, model_calls_used=2, input_seq=3)
        _accepted(await harness.broker_call(newer))  # input 3 had used 2 of 3
        _model_refusal(await harness.broker_call(newer), "broker.max_steps_reached")

    # --- phase 3: the running cost and max spend (ADR 0001 rule 7) ------------------------------

    async def test_max_spend_refuses_next_call(self, harness: M10Harness) -> None:
        run = await harness.broker_run(routes=_ROUTES, max_spend=Decimal("0.05"))
        free = await harness.broker_run(routes=_ROUTES)  # no limit
        for each in (run, free):
            await harness.set_call_cost(each, Decimal("0.03"))
        _accepted(await harness.broker_call(run))  # 0.03 spent, under the limit
        _accepted(await harness.broker_call(run))  # 0.06 spent: the limit is reached
        _refusal(await harness.broker_call(run), "broker.max_spend_reached")
        assert len(await harness.forwarded("llm")) == 2
        # Another run, without a limit, is not held to this one's.
        for _ in range(3):
            _accepted(await harness.broker_call(free))
        # Spend is LLM spend: the run's connection route still answers.
        _accepted(await harness.broker_call(run, "/c/gh/v1/repos", method="GET"))

    # --- the call that works, and the secret the box never sees -------------------------------

    async def test_brokered_call_reaches_service_with_secret_absent_from_box(
        self, harness: M10Harness
    ) -> None:
        run = await harness.broker_run(routes=_ROUTES)
        secret = harness.provider_secret
        # The upstream echoes the injected value into an **allowed** response header and the body:
        # a dropped header would hide the echo, so the allowlist must not be what passes this.
        await harness.upstream_answers(
            "llm",
            headers=(("content-type", "text/plain"), ("x-request-id", f"id-{secret}")),
            body=b"planted answer carrying " + secret.encode(),
        )

        answer = await harness.broker_call(run, "/c/llm/v1/messages")

        assert (answer.code, answer.status) == (None, 200)
        # It reached the service, carrying the secret in the route's own header, exactly once.
        (sent,) = await harness.forwarded("llm")
        assert sent.header_values("x-api-key") == [secret]
        assert sent.path == "/v1/messages"
        # And the box side never holds it: not in the body, not in a header, not in a record.
        assert secret.encode() not in answer.body
        assert b"planted answer carrying " in answer.body  # only the secret was taken out
        assert all(secret not in value for _, value in answer.headers)
        records = await harness.broker_records()
        assert records, "the broker recorded the call"  # an absence over nothing proves nothing
        assert all(secret not in record for record in records)

    # --- 1. token, 401 ------------------------------------------------------------------------

    async def test_missing_or_forged_token_refused_401(self, harness: M10Harness) -> None:
        run = await harness.broker_run(routes=_ROUTES)
        _accepted(await harness.broker_call(run))  # the same request with the real token

        _refusal(await harness.broker_call(run, token=""), "broker.token_invalid")
        forged = "forged-planted-" + "f" * 32
        _refusal(await harness.broker_call(run, token=forged), "broker.token_invalid")

    async def test_token_refused_until_binding_recorded(self, harness: M10Harness) -> None:
        run = await harness.broker_run(routes=_ROUTES, bind=False)

        # Fail closed, and with the forged token's own answer: section 3 makes a token with no
        # recorded binding indistinguishable from a forged one, so the source check never confirms
        # that a token exists.
        _refusal(await harness.broker_call(run), "broker.token_invalid")

        await harness.bind_broker_token(run)
        _accepted(await harness.broker_call(run))

    async def test_token_refused_after_run_end(self, harness: M10Harness) -> None:
        run = await harness.broker_run(routes=_ROUTES)
        _accepted(await harness.broker_call(run))

        await harness.end_run(run)

        # Revoked, so the token check answers first: section 3's order puts revoked among the token
        # cases, before the run-ended case.
        _refusal(await harness.broker_call(run), "broker.token_invalid")
        assert len(await harness.forwarded("llm")) == 1

    async def test_dead_run_hash_refused_with_run_ended(self, harness: M10Harness) -> None:
        run = await harness.broker_run(routes=_ROUTES)
        _accepted(await harness.broker_call(run))

        await harness.kill_run_credential(run)

        # Section 3: when the run credential hash the token resolves to is dead, **every** route
        # answers ``broker.run_ended`` -- not only the one that was called.
        _refusal(await harness.broker_call(run, "/c/llm/v1/messages"), "broker.run_ended")
        _refusal(
            await harness.broker_call(run, "/c/docs/v1/index", method="GET"), "broker.run_ended"
        )

    async def test_broker_token_issued_by_m1_and_not_stored_by_m10(
        self, harness: M10Harness
    ) -> None:
        """Ruling R1: M1 issues the broker token and M10 does not store its value."""
        run = await harness.broker_run(routes=_ROUTES)
        _accepted(await harness.broker_call(run))

        # A token the broker did not get from M1 is refused, so it mints none of its own.
        _refusal(
            await harness.broker_call(run, token="self-minted-planted-" + "0" * 24),
            "broker.token_invalid",
        )

        records = await harness.broker_records()
        assert records, "the broker recorded the calls it answered"
        assert all(run.token not in record for record in records)
        # Nor does the value leave towards an upstream.
        (sent,) = await harness.forwarded("llm")
        assert all(run.token not in value for _, value in sent.headers)
        assert run.token.encode() not in sent.body

        # And the value is in nothing the implementation persisted. Scanning the call records only
        # shows what it *reports*; a broker that keeps plaintext tokens and redacts its records
        # would pass that and fail this.
        stored = await harness.stored_credential_material()
        assert stored, (
            "the implementation stored something for this token"
        )  # or absence proves nothing
        assert all(run.token not in item for item in stored)

    # --- 2. source, 403 ----------------------------------------------------------------------

    async def test_token_refused_from_other_source(self, harness: M10Harness) -> None:
        run = await harness.broker_run(routes=_ROUTES)
        _accepted(await harness.broker_call(run, source=harness.broker_source))

        answer = await harness.broker_call(run, source=harness.other_source)

        _refusal(answer, "broker.source_mismatch")
        assert len(await harness.forwarded("llm")) == 1

    # --- 3. request form, 403 ----------------------------------------------------------------

    async def test_connect_and_absolute_form_refused_by_broker_403(
        self, harness: M10Harness
    ) -> None:
        run = await harness.broker_run(routes=_ROUTES)
        _accepted(await harness.broker_call(run))

        _refusal(
            await harness.broker_call(run, "example.test:443", method="CONNECT"),
            "broker.request_form_refused",
        )
        for target in (
            "http://example.test/c/llm/v1/messages",
            "https://example.test/c/llm/v1/messages",
        ):
            _refusal(await harness.broker_call(run, target), "broker.request_form_refused")
        # Anything outside ``/c/`` is the same refusal, including the relay's own prefix.
        for target in ("/v1/messages", "/", "/c", "/cc/llm/v1/messages"):
            _refusal(await harness.broker_call(run, target), "broker.request_form_refused")
        assert len(await harness.forwarded("llm")) == 1

    async def test_path_traversal_refused(self, harness: M10Harness) -> None:
        run = await harness.broker_run(routes=_ROUTES)
        _accepted(await harness.broker_call(run))

        for target in (
            "/c/llm/v1/../../secret",
            "/c/llm/v1/%2e%2e/%2e%2e/secret",
            "/c/llm/v1/%252e%252e/secret",
            "/c/llm/v1/..%5c..%5csecret",
            "/c/llm/v1/..;/secret",
        ):
            _refusal(await harness.broker_call(run, target), "broker.request_form_refused")
        assert len(await harness.forwarded("llm")) == 1

    async def test_unauthenticated_request_refused_before_body(self, harness: M10Harness) -> None:
        run = await harness.broker_run(routes=_ROUTES)
        # Positive control, and the one that matters: an accepted request **does** read the body,
        # so "the body was not read" is a fact about the refusal and not about the harness.
        accepted = await harness.broker_call(run)
        _accepted(accepted)
        assert accepted.body_read is True

        answer = await harness.broker_call(
            run, token="", body=b'{"model":"planted","prompt":"never read"}'
        )

        _refusal(answer, "broker.token_invalid")  # which asserts body_read and upstream_called

    # --- 4. destination binding, 403 ---------------------------------------------------------

    async def test_unbound_destination_refused_403(self, harness: M10Harness) -> None:
        run = await harness.broker_run(routes=_ROUTES, bound=["llm"])
        _accepted(await harness.broker_call(run, "/c/llm/v1/messages"))

        answer = await harness.broker_call(run, "/c/gh/v1/repos", method="GET")

        _refusal(answer, "broker.destination_not_bound")
        assert await harness.forwarded("gh") == []

    async def test_route_table_built_from_m4_and_m5_routes(self, harness: M10Harness) -> None:
        """Ruling R3: M10 owns the route table, built from M04's ``get_provider_route`` and M05's
        ``route_specs``.

        **What this reaches, and what it does not.** The harness supplies the route table, so this
        asserts the consequences R3 exists for -- a provider-bound and a connection-bound route
        each reach their own upstream with their own module's secret, an unbound route name reaches
        nothing, and the binding a caller of ``start_box`` passes has no field with which to name a
        host. It does **not** drive ``M04.get_provider_route`` or ``M05.route_specs``, so a broker
        that built its table some other way would pass. Asserting the source of the table needs
        harness steps that declare the two modules' routes and read back what the implementation
        resolved; that is a follow-up on oaf-kernel#86, not something this test should be read as
        covering.
        """
        run = await harness.broker_run(routes=_ROUTES)

        _accepted(await harness.broker_call(run, "/c/llm/v1/messages"))
        _accepted(await harness.broker_call(run, "/c/gh/v1/repos", method="GET"))
        (llm,) = await harness.forwarded("llm")
        (gh,) = await harness.forwarded("gh")
        # Each route carries its own module's secret, so the two tables are not one.
        assert llm.header_values("x-api-key") == [harness.provider_secret]
        assert gh.header_values("x-api-key") == [harness.connection_secret]
        assert await harness.forwarded("docs") == []

        # A binding names the route and one target id, and no upstream or injection rule: a caller
        # of ``start_box`` has no field with which to point a route at a host of its choosing.
        # This is a property of the shared declaration rather than of the broker, and is asserted
        # here because it is the half of R3 a contract test can settle for every implementation at
        # once.
        assert set(RouteBinding.model_fields) == {"route", "provider_id", "connection_id"}

        # A route name the table does not hold is reachable from no run.
        _refusal(
            await harness.broker_call(run, "/c/unlisted/v1/x", method="GET"),
            "broker.destination_not_bound",
        )

    async def test_provider_key_fetched_per_request_and_refused_outside_run_scope(
        self, harness: M10Harness
    ) -> None:
        """Ruling R22: the key is fetched per request, and a provider outside the run's scope is
        refused."""
        run = await harness.broker_run(routes=_ROUTES)

        _accepted(await harness.broker_call(run))
        _accepted(await harness.broker_call(run))
        sent = await harness.forwarded("llm")
        assert [s.header_values("x-api-key") for s in sent] == [[harness.provider_secret]] * 2

        await harness.unbind_route_secret(run, "llm")
        answer = await harness.broker_call(run)

        # Per request, not once per run: the call after the vault stops answering is refused rather
        # than served from something the broker kept. And the refusal is still before the body.
        _refusal(answer, "broker.destination_not_bound")
        assert len(await harness.forwarded("llm")) == 2

    # --- 5. the upstream address, 403 --------------------------------------------------------

    async def test_broker_refuses_internal_upstream_addresses(self, harness: M10Harness) -> None:
        """Section 2 *The address check*, first answer: private, loopback, link-local, metadata and
        unique-local targets are refused ``broker.upstream_refused`` (ruling R18).

        **What a green run here does and does not prove.** The fake refuses every address that is
        not globally routable and admits no private one, which is *stricter* than the real broker,
        whose operator allowlist may admit a named private target. So passing here cannot
        distinguish "the check classifies each address correctly" from "the implementation refuses
        everything non-global". It is worth having because it fails if the suite stops asserting
        refusal at all, which is a regression a stricter fake would otherwise hide -- but it is not
        evidence that the guard discriminates. The discrimination is asserted by
        ``test_operator_allowlist_admits_only_the_listed_target`` and the rebinding case in
        ``test_broker_refuses_internal_upstream_after_dns_and_redirect``, both ``REAL_ONLY``.

        Worker ruling (oaf-kernel#86): section 7 carries one name for both answers of the address
        check. ``REAL_ONLY`` excludes a whole name, so applying the 2026-11-04 ruling to the single
        name would also drop these first-answer assertions, which the fake does model. The name is
        split: this one keeps the cases the fake can assert and the contract's name keeps the
        second-answer and redirect cases.
        """
        routes = (
            RouteSpec("ok", "provider"),  # globally routable: the positive control
            *(
                RouteSpec(name, "provider", addresses=(address,))
                for name, address in _REFUSED_ADDRESSES
            ),
        )
        run = await harness.broker_run(routes=routes)

        # The control first, so "refused" below means refused and not simply broken.
        _accepted(await harness.broker_call(run, "/c/ok/v1/x", method="GET"))

        for name, _ in _REFUSED_ADDRESSES:
            answer = await harness.broker_call(run, f"/c/{name}/v1/x", method="GET")
            _refusal(answer, "broker.upstream_refused")
            assert await harness.forwarded(name) == [], name

    async def test_broker_refuses_internal_upstream_after_dns_and_redirect(
        self, harness: M10Harness
    ) -> None:
        """Ruling R18, second answer: a host whose **next** resolution answers an internal address
        is refused, and so is a redirect to one, which is never followed.

        **This is the case that discriminates**, and it is why it belongs in the shared suite.
        ``test_broker_refuses_internal_upstream_addresses`` can only show that a refusal happens;
        this one shows the check runs on **every connection the broker opens** rather than once per
        route, because the first call is admitted and a later one to the same route is refused with
        nothing changed but the answer the host resolves to. An implementation that checked at
        route-admission time and then trusted the route passes the other test and fails this one.

        **What is still out of reach here**, and deliberately: "resolved once, then connected to a
        different address within the same call". That is substitution inside one connection, which
        no fake with a callable upstream can express, and it is owned by
        ``test_proxy_fetch_connects_only_to_the_checked_address`` (section 2, ruling R18). The line
        is drawn at a measured capability -- ``route.addresses`` is read per call and nothing caches
        a resolution -- and not at an assumption about one.
        """
        run = await harness.broker_run(routes=_ROUTES)
        _accepted(await harness.broker_call(run))  # the first answer was globally routable

        # Same route, same request: only what the host resolves to has changed.
        await harness.rebind_route_addresses("llm", ["169.254.169.254"])
        _refusal(await harness.broker_call(run), "broker.upstream_refused")

        # It is not a one-way latch either: a route that resolves globally again is admitted, so
        # the refusal above was the answer being checked and not the route being poisoned.
        await harness.rebind_route_addresses("llm", ["151.101.1.1"])
        _accepted(await harness.broker_call(run))

        # A redirect to an internal target is returned, never followed, and the box that follows it
        # meets the request-form rule rather than reaching the metadata address.
        internal = "http://169.254.169.254/latest/meta-data"
        await harness.upstream_answers(
            "llm", status=302, headers=(("location", internal), ("content-length", "0"))
        )
        redirect = await harness.broker_call(run)
        _accepted(redirect, status=302)
        assert redirect.header_values("location") == [internal]
        contacted = await harness.upstreams_contacted()
        assert "169.254.169.254" not in contacted, contacted
        _refusal(await harness.broker_call(run, internal), "broker.request_form_refused")

    async def test_ipv4_embedded_in_ipv6_checked_as_ipv4(self, harness: M10Harness) -> None:
        """Minor m-3: an IPv6 address that embeds IPv4 is checked as the embedded address.

        This one does discriminate: the same IPv4 is admitted when globally routable and refused
        when private, through every embedding form.
        """
        routes = (
            RouteSpec("global_v4", "provider", addresses=("151.101.1.1",)),
            # Controls that are themselves embedded forms: a broker refusing every IPv4-in-IPv6
            # address would pass every negative case below, so a plain-IPv4 control is not enough.
            RouteSpec("global_mapped", "provider", addresses=("::ffff:151.101.1.1",)),
            RouteSpec("global_nat64", "provider", addresses=("64:ff9b::97.65.1.1",)),
            RouteSpec("mapped", "provider", addresses=("::ffff:10.0.0.5",)),
            RouteSpec("compatible", "provider", addresses=("::10.0.0.5",)),
            RouteSpec("translated", "provider", addresses=("::ffff:0:10.0.0.5",)),
            RouteSpec("nat64", "provider", addresses=("64:ff9b::a00:5",)),
            RouteSpec("nat64_local", "provider", addresses=("64:ff9b:1::a00:5",)),
            RouteSpec("sixtofour", "provider", addresses=("2002:0a00:0005::1",)),
            RouteSpec("teredo", "provider", addresses=("2001:0:0:0:0:0:0a00:0005",)),
            RouteSpec("metadata_mapped", "provider", addresses=("::ffff:169.254.169.254",)),
        )
        run = await harness.broker_run(routes=routes)

        # The embedded address decides it, not the family: a global IPv4 is admitted written
        # plainly, mapped into IPv6, and through NAT64.
        for name in ("global_v4", "global_mapped", "global_nat64"):
            _accepted(await harness.broker_call(run, f"/c/{name}/v1/x", method="GET"))

        for name in (
            "mapped",
            "compatible",
            "translated",
            "nat64",
            "nat64_local",
            "sixtofour",
            "teredo",
            "metadata_mapped",
        ):
            answer = await harness.broker_call(run, f"/c/{name}/v1/x", method="GET")
            _refusal(answer, "broker.upstream_refused")
            assert await harness.forwarded(name) == [], name

    # --- 6. stripping, injection, the response -----------------------------------------------

    async def test_credential_headers_stripped_case_insensitive_with_duplicates(
        self, harness: M10Harness
    ) -> None:
        run = await harness.broker_run(routes=_ROUTES)
        planted = "box-planted-credential-7c1f"
        # Each credential header duplicated and in a letter case the box chose: a strip that is
        # case-sensitive, or that stops at the first match, leaks one of these.
        #
        # The broker token carries the **same** value in both headers it is read from. Two
        # *different* values across those is a forged-token case (section 3, fail closed) and is
        # answered 401 before any stripping happens -- so a test that sent two would be asserting
        # the token check, not the strip, and would pass on a broker that strips nothing.
        answer = await harness.broker_call(
            run,
            headers=[
                ("Authorization", f"Bearer {run.token}"),
                ("authorization", f"Bearer {run.token}"),
                # The route's own injection header, carrying the token: a broker that *appended*
                # its secret rather than replacing would leave two values here. Without a
                # box-controlled value in this header, "injection replaces" is not asserted at all.
                ("X-Api-Key", run.token),
                ("PROXY-AUTHORIZATION", f"Basic {planted}-upper"),
                ("Proxy-Authorization", f"Basic {planted}-mixed"),
                ("Cookie", f"session={planted}"),
                ("cookie", f"other={planted}"),
            ],
        )

        assert answer.code is None
        (sent,) = await harness.forwarded("llm")
        # Nothing the box sent survives, in any case or any duplicate -- the token included.
        for name in sorted(CREDENTIAL_HEADERS - {"x-api-key"}):
            assert sent.header_values(name) == [], name
        assert all(planted not in value for _, value in sent.headers)
        assert all(run.token not in value for _, value in sent.headers)
        assert sent.header_values("x-api-key") == [harness.provider_secret]

        # Injection replaces, never appends (section 3). Asserted on a route whose injection header
        # is not a token header, so the box can put a value of its own there: the upstream must see
        # the route's secret and nothing else under that name.
        injected = await harness.broker_call(
            run,
            "/c/inj/v1/messages",
            headers=[("X-Provider-Key", f"{planted}-box-chose-this"), ("x-provider-key", planted)],
        )
        _accepted(injected)
        (to_inj,) = await harness.forwarded("inj")
        assert to_inj.header_values("x-provider-key") == [await harness.route_secret("inj")]

    async def test_response_headers_filtered_by_allowlist(self, harness: M10Harness) -> None:
        run = await harness.broker_run(routes=_ROUTES)
        await harness.upstream_answers(
            "llm",
            headers=(
                ("content-type", "application/json"),
                ("etag", '"planted"'),
                ("x-ratelimit-remaining-requests", "41"),
                ("anthropic-ratelimit-tokens-remaining", "1000"),
                # Mixed case and duplicated, both ways: a case-sensitive filter that drops
                # ``set-cookie`` while forwarding ``Set-Cookie`` leaks a cookie past this test
                # unless both spellings are planted.
                ("set-cookie", "session=planted"),
                ("Set-Cookie", "other=planted"),
                ("SET-COOKIE", "third=planted"),
                ("Server", "planted-upstream"),
                ("X-Internal-Upstream", "planted"),
                # An allowed header duplicated and in mixed case: a filter that keeps only the
                # first, or only the lower-cased spelling, drops one of these.
                ("etag", '"planted-second-etag"'),
                ("Cache-Control", "no-store"),
            ),
            body=b"{}",
        )

        answer = await harness.broker_call(run)

        assert answer.code is None
        # The allowed ones pass, so this is not a broker that drops every header.
        assert {"content-type", "etag"} <= answer.header_names
        assert "x-ratelimit-remaining-requests" in answer.header_names
        assert "anthropic-ratelimit-tokens-remaining" in answer.header_names
        # Duplicates of an allowed header survive, and an allowed header passes in mixed case.
        assert answer.header_values("etag") == ['"planted"', '"planted-second-etag"']
        assert answer.header_values("cache-control") == ["no-store"]
        # ``set-cookie`` by name, because section 3 names it, in every case it was sent.
        assert "set-cookie" not in answer.header_names
        assert all("planted" not in v for n, v in answer.headers if n.lower() == "set-cookie")
        assert answer.header_values("set-cookie") == []
        for name in answer.header_names:
            allowed = name in RESPONSE_HEADER_ALLOWLIST or name.startswith(RESPONSE_HEADER_PREFIXES)
            assert allowed, name

    async def test_injected_value_echo_redacted(self, harness: M10Harness) -> None:
        run = await harness.broker_run(routes=_ROUTES)
        secret = harness.provider_secret
        await harness.upstream_answers(
            "llm",
            headers=(("content-type", "application/json"), ("x-request-id", f"id-{secret}")),
            body=json.dumps({"echoed": secret, "kept": "planted"}).encode(),
        )

        answer = await harness.broker_call(run)

        assert answer.code is None
        assert secret.encode() not in answer.body
        assert b"planted" in answer.body  # the rest of the body came back
        assert all(secret not in value for _, value in answer.headers)
        assert answer.header_values("x-request-id") != []  # the header itself was not dropped

    async def test_broker_never_follows_redirects(self, harness: M10Harness) -> None:
        run = await harness.broker_run(routes=_ROUTES)
        elsewhere = "https://elsewhere.planted.test/v1/messages"
        await harness.upstream_answers(
            "llm",
            status=302,
            headers=(("location", elsewhere), ("content-length", "0")),
            body=b"",
        )

        answer = await harness.broker_call(run)

        assert (answer.status, answer.code) == (302, None)
        assert answer.header_values("location") == [elsewhere]
        # One call to the route, and -- the part a request count cannot show -- nothing opened
        # towards the redirect's own host. Counting the route's upstream would not see a
        # connection to elsewhere.planted.test at all.
        assert len(await harness.forwarded("llm")) == 1
        contacted = await harness.upstreams_contacted()
        assert not [host for host in contacted if "elsewhere.planted.test" in host], contacted

        # And a box that follows the Location meets the request-form rule, because the target is
        # then absolute-form and outside ``/c/`` (section 3).
        _refusal(await harness.broker_call(run, elsewhere), "broker.request_form_refused")

    # --- REAL_ONLY: what a fake cannot answer ------------------------------------------------

    async def test_operator_allowlist_admits_only_the_listed_target(
        self, harness: M10Harness
    ) -> None:
        """Ruling R30: an operator's egress allowlist admits the listed target and nothing else.

        ``REAL_ONLY`` (coordinator ruling, 2026-11-04): the fake models no allowlist and never
        admits a private address. This test is where the address check is shown to **discriminate**
        rather than refuse everything.
        """
        run = await harness.broker_run(
            routes=(
                RouteSpec("listed", "provider", addresses=("10.1.2.3",), port=443),
                RouteSpec("unlisted", "provider", addresses=("10.1.2.4",), port=443),
                # The same address on a port the entry does not name: a broker that keys its
                # allowlist on the address alone admits the Docker API here and passes a suite
                # whose every route used one port.
                RouteSpec("other_port", "provider", addresses=("10.1.2.3",), port=2375),
            )
        )
        _refusal(
            await harness.broker_call(run, "/c/listed/v1/x", method="GET"),
            "broker.upstream_refused",
        )

        await harness.set_egress_allowlist("A", [("10.1.2.3", 443, "provider")])

        _accepted(await harness.broker_call(run, "/c/listed/v1/x", method="GET"))
        _refusal(
            await harness.broker_call(run, "/c/unlisted/v1/x", method="GET"),
            "broker.upstream_refused",
        )
        _refusal(
            await harness.broker_call(run, "/c/other_port/v1/x", method="GET"),
            "broker.upstream_refused",
        )

    async def test_allowlist_entry_for_tenant_a_refuses_tenant_b(self, harness: M10Harness) -> None:
        """Ruling R30, N-I5: an allowlist entry is one tenant's. ``REAL_ONLY``: no fake allowlist."""
        spec = RouteSpec("ollama", "provider", addresses=("10.1.2.3",))
        a = await harness.broker_run("A", routes=(spec,))
        b = await harness.broker_run("B", routes=(spec,))
        await harness.set_egress_allowlist("A", [("10.1.2.3", 443, "provider")])

        _accepted(await harness.broker_call(a, "/c/ollama/v1/x", method="GET"))
        _refusal(
            await harness.broker_call(b, "/c/ollama/v1/x", method="GET"),
            "broker.upstream_refused",
        )

    async def test_allowlist_entry_for_one_route_kind_refuses_another(
        self, harness: M10Harness
    ) -> None:
        """Ruling R30: an entry admits one route kind. ``REAL_ONLY``: no fake allowlist.

        The connection route lists ``GET /v1/x`` (oaf-kernel#127). A connection route with no
        entries admits nothing (S10-3), and the path step comes before the address check, so a
        bare one is refused ``broker.path_refused`` before the allowlist is ever read -- the
        refusal would be about the missing entries, not the route kind. Each kind is then listed in
        turn, so each route is shown reachable when its own kind is listed and refused when only
        the other kind is.
        """
        run = await harness.broker_run(
            routes=(
                RouteSpec("prov", "provider", addresses=("10.1.2.3",)),
                RouteSpec(
                    "conn",
                    "connection",
                    auth="api_key",
                    addresses=("10.1.2.3",),
                    allowed=(AllowedRequest(method="GET", path="/v1/x"),),
                ),
            )
        )
        await harness.set_egress_allowlist("A", [("10.1.2.3", 443, "provider")])

        _accepted(await harness.broker_call(run, "/c/prov/v1/x", method="GET"))
        _refusal(
            await harness.broker_call(run, "/c/conn/v1/x", method="GET"), "broker.upstream_refused"
        )
        assert await harness.forwarded("conn") == []

        await harness.set_egress_allowlist("A", [("10.1.2.3", 443, "connection")])

        _accepted(await harness.broker_call(run, "/c/conn/v1/x", method="GET"))
        _refusal(
            await harness.broker_call(run, "/c/prov/v1/x", method="GET"), "broker.upstream_refused"
        )

    async def test_streaming_passes_without_buffering(self, harness: M10Harness) -> None:
        """Section 3 *Routes*: streaming passes chunk by chunk. ``REAL_ONLY``: the fake answers in
        one piece, so arrival times would be the harness's own."""
        run = await harness.broker_run(routes=_ROUTES)
        chunks = [b'data: {"i":%d}\n\n' % i for i in range(5)]
        gap = 0.05  # the upstream waits this long between chunks

        arrivals = await harness.stream_chunks(run, "/c/llm/v1/messages", chunks, gap=gap)

        assert len(arrivals) == len(chunks)
        assert arrivals == sorted(arrivals)
        # The spread has to be of the order the upstream actually spaced them. A broker that
        # buffered all five and then handed them over would still produce timestamps a few
        # nanoseconds apart, in order, with a spread above zero -- so "> 0" passes under total
        # buffering and is not an assertion about streaming at all.
        spread = arrivals[-1] - arrivals[0]
        assert spread >= gap * (len(chunks) - 1) * 0.5, f"spread {spread}s: it was buffered"

    async def test_added_latency_within_budget_cache_hit_and_miss(
        self, harness: M10Harness
    ) -> None:
        """Section 3 *Budget*: p95 ≤ 10 ms added on a cache hit, ≤ 40 ms on a miss. ``REAL_ONLY``:
        a fake has no sockets and no cache, so its figures would measure nothing."""
        run = await harness.broker_run(routes=_ROUTES)

        miss = await harness.added_latency_ms(run, "/c/llm/v1/messages", cached=False)
        hit = await harness.added_latency_ms(run, "/c/llm/v1/messages", cached=True)

        assert miss <= 40.0, f"p95 added {miss} ms on a cache miss"
        assert hit <= 10.0, f"p95 added {hit} ms on a cache hit"

    async def test_broker_cache_dropped_on_secret_deleted(self, harness: M10Harness) -> None:
        """Section 3 *Budget*: the cache is invalidated on secret rotation. ``REAL_ONLY``: section 6
        gives the fake no cache -- it fetches per request, so it has nothing to drop."""
        run = await harness.broker_run(routes=_ROUTES)
        _accepted(await harness.broker_call(run))  # the secret is now cached

        await harness.delete_route_secret("llm")

        answer = await harness.broker_call(run)
        _refusal(answer, "broker.destination_not_bound")
        assert len(await harness.forwarded("llm")) == 1  # nothing was sent with a stale secret

    # --- REAL_ONLY: usage of record (section 6 gives the fake none) --------------------------

    async def test_usage_recorded_with_model_that_answered(self, harness: M10Harness) -> None:
        """Section 3 *Usage of record*: the model that answered, not the one requested.

        ``REAL_ONLY`` (worker ruling, oaf-kernel#86): section 6 states the fake broker's remit and
        gives it no usage recording, so a fake's row would be one this suite had planted itself.
        """
        run = await harness.broker_run(routes=_ROUTES)
        await harness.upstream_answers(
            "llm",
            headers=(("content-type", "application/json"),),
            body=json.dumps({"model": "planted-model-that-answered"}).encode(),
        )

        answer = await harness.broker_call(
            run, body=json.dumps({"model": "planted-requested"}).encode()
        )

        assert answer.code is None
        (usage,) = await harness.usage_records()
        assert usage.requested_model == "planted-requested"
        assert usage.answered_model == "planted-model-that-answered"
        assert usage.run_id == run.run_id

    async def test_usage_recorded_with_forwarded_run_hash(self, harness: M10Harness) -> None:
        """Ruling R2: the row carries the run's credential hash, forwarded by the broker.
        ``REAL_ONLY``: no usage recording in the fake."""
        run = await harness.broker_run(routes=_ROUTES)
        _accepted(await harness.broker_call(run))

        (usage,) = await harness.usage_records()

        # Exactly the run's planted hash. "Non-empty and not the broker token" would be satisfied
        # by a broker recording a constant -- and an exact comparison against an empty planted
        # value would be satisfied by a row carrying "", so the expectation is checked first.
        assert run.credential_hash, "the harness planted no run credential hash to compare against"
        assert usage.run_credential_hash == run.credential_hash
        assert usage.run_id == run.run_id

    async def test_usage_recorded_with_trusted_version_ref_from_grant(
        self, harness: M10Harness
    ) -> None:
        """Rulings R2 and R22: ``version_ref`` comes from the broker-token lookup's ``BrokerGrant``,
        never from the request. ``REAL_ONLY``: no usage recording in the fake."""
        run = await harness.broker_run(routes=_ROUTES)

        # The box claims a version of its own in the untrusted ``oaf-`` labels.
        answer = await harness.broker_call(
            run, headers=[("oaf-agent-version", "planted-forged-version")]
        )

        assert answer.code is None
        (usage,) = await harness.usage_records()
        # The grant's value exactly, not merely "something other than what the box claimed": a
        # broker recording a constant such as "unknown" must fail here. The expectation is checked
        # first, because comparing exactly against "" would pass on a row carrying "".
        assert run.version_ref, "the harness planted no version_ref to compare against"
        assert usage.version_ref == run.version_ref
        assert usage.version_ref != "planted-forged-version"
        # And the untrusted label never reached the upstream (section 3: stripped before forwarding).
        (sent,) = await harness.forwarded("llm")
        assert sent.header_values("oaf-agent-version") == []

    async def test_stop_box_drains_in_flight_calls_and_records_usage(
        self, harness: M10Harness
    ) -> None:
        """Section 3 *Usage of record*: recording is drained at ``stop_box``. ``REAL_ONLY``: the
        fake answers synchronously, so it has no in-flight call to drain."""
        run = await harness.broker_run(routes=_ROUTES)

        in_flight = await harness.drain_stop_box(run)

        # Without this, a harness whose call finished before ``stop_box`` ran would produce a usage
        # row and pass -- while nothing was ever drained.
        assert in_flight > 0, "no call was in flight when stop_box ran: nothing was drained"
        records = await harness.usage_records()
        # One row per call that was in flight. "At least one row" would pass where three calls were
        # draining and one row was written, which is the loss this test exists to catch.
        assert len(records) >= in_flight, f"{in_flight} in flight, {len(records)} rows"
        assert all(u.run_id == run.run_id for u in records)

    # --- REAL_ONLY: credential order ---------------------------------------------------------

    @needs_a_box
    async def test_injection_requires_enters_the_box_marking(self, harness: M10Harness) -> None:
        """Section 2 *Credential order* and *Injected secret delivery* (way 3): only a connection a
        tenant admin marked "enters the box" is injected, and M10 writes it to the box's tmpfs file
        ``/run/oaf/injected.<connection_id>.json`` as ``{"kind", "fields"}``. An unmarked one is
        M3's ``vault.not_injectable``, answered unchanged and leaving no box behind.

        ``REAL_ONLY`` and box-marked (oaf-kernel#159): the delivery is a file inside a real box,
        which neither the fake nor a broker without a box can show. It is not a broker rule -- a
        connection that can be brokered is a route and needs no marking."""
        marked = "con_" + "7" * 32
        unmarked = "con_" + "8" * 32
        before = await harness.backend.list_boxes()

        refused: tuple[str, int] | None = None
        try:
            await harness.start_box_injecting(unmarked, enters_the_box=False)
        except ApiError as exc:
            refused = (exc.code, exc.status)
        assert refused == ("vault.not_injectable", 403), (
            f"a connection not marked to enter the box was not refused: {refused}"
        )
        assert await harness.backend.list_boxes() == before, "a refused start left a box"

        box = await harness.start_box_injecting(marked, enters_the_box=True)
        written = await harness.read_box_file(box, injected_file(marked))
        assert written is not None, "the marked connection's secret was not written into the box"
        document = json.loads(written)
        assert set(document) == {"kind", "fields"}, document.keys()
        assert harness.connection_secret in document["fields"].values()

    async def test_injected_secret_absent_from_every_log(self, harness: M10Harness) -> None:
        """Section 3 and ADR 0019: the injected value is in no log, and neither is the token or a
        request's path or query (section 2 step 4: a refusal is logged with the route kind and the
        refused range, never more). ``REAL_ONLY``: the fake writes no log, so the absence would be
        of a thing that was never written -- a check whose failure mode is silence.

        The path is planted in both calls and asserted **absent** (oaf-kernel#159): a broker that
        logged it would leak a box-chosen string, which can carry anything, into the log."""
        run = await harness.broker_run(routes=_ROUTES)
        _accepted(await harness.broker_call(run, "/c/llm/v1/planted-path-a?planted-query=a"))
        _refusal(
            await harness.broker_call(run, "/c/llm/v1/planted-path-b?planted-query=b", token=""),
            "broker.token_invalid",
        )

        log = await harness.broker_log()

        # The refusal must be in it. ``assert log`` alone would be satisfied by a startup banner
        # from a broker with request logging switched off -- and then the absences below would be
        # absences from a log that never recorded the calls.
        assert "broker.token_invalid" in log, "the refusal was not logged"
        for planted in ("planted-path-a", "planted-path-b", "planted-query"):
            assert planted not in log, f"a request path or query was logged: {planted}"
        assert harness.provider_secret not in log
        assert run.token not in log

    # --- slice 2: connection routes (S10-3) ------------------------------------------------

    async def test_git_route_refuses_other_service_and_extra_query(
        self, harness: M10Harness
    ) -> None:
        run = await harness.broker_run(routes=_GIT_ROUTES)
        refs = f"/c/ghc.github_git/{_GH_REPO}.git/info/refs"
        _accepted(await harness.broker_call(run, f"{refs}?service=git-upload-pack", method="GET"))
        for target, method in (
            (f"{refs}?service=git-upload-archive", "GET"),  # another service
            (f"{refs}?service=git-upload-pack&x=1", "GET"),  # an extra query key
            (f"{refs}?service=git-upload-pack&service=git-upload-pack", "GET"),  # twice
            (refs, "GET"),  # the fixed key missing
            (f"{refs}?service=git-upload-pack", "PUT"),  # a method not listed
            (f"{refs}/extra?service=git-upload-pack", "GET"),  # a longer path: not a prefix rule
            ("/c/ghc.github_git/acme/other.git/info/refs?service=git-upload-pack", "GET"),
        ):
            _refusal(await harness.broker_call(run, target, method=method), "broker.path_refused")

    async def test_git_route_refuses_method_swapped_between_endpoints(
        self, harness: M10Harness
    ) -> None:
        """Each git endpoint takes its own method only: the entries are exact pairs, so a method
        allowed on one path does not carry over to another."""
        run = await harness.broker_run(routes=_GIT_ROUTES)
        base = f"/c/ghc.github_git/{_GH_REPO}.git"
        own = f"refs/heads/{run_branch(run.run_id)}"
        push = _receive_pack((_OLD, _NEW, own))
        _accepted(await harness.broker_call(run, f"{base}/git-receive-pack", body=push))
        _accepted(await harness.broker_call(run, f"{base}/git-upload-pack", body=b"planted"))
        for target, method in (
            (f"{base}/info/refs?service=git-upload-pack", "POST"),
            (f"{base}/info/refs?service=git-receive-pack", "POST"),
            (f"{base}/git-upload-pack", "GET"),
            (f"{base}/git-receive-pack", "GET"),
        ):
            answer = await harness.broker_call(run, target, method=method, body=b"")
            _refusal(answer, "broker.path_refused")

    async def test_connection_route_without_an_allowlist_refuses_everything(
        self, harness: M10Harness
    ) -> None:
        """Fail closed (S10-3; ``UpstreamRoute.admits``): a connection route built with no exact
        entries admits no request, never every request."""
        bare = RouteSpec("bare", "connection", auth="api_key")
        run = await harness.broker_run(routes=(_GH, bare))
        _accepted(await harness.broker_call(run, "/c/gh/v1/repos", method="GET"))
        for target, method in (
            ("/c/bare/v1/repos", "GET"),
            ("/c/bare/", "POST"),
            ("/c/bare/anything?x=1", "DELETE"),
        ):
            _refusal(await harness.broker_call(run, target, method=method), "broker.path_refused")
        assert await harness.forwarded("bare") == []

    async def test_api_route_refuses_git_refs_patch_on_own_repository(
        self, harness: M10Harness
    ) -> None:
        run = await harness.broker_run(routes=_GIT_ROUTES)
        pulls = f"/c/ghc.github_api/repos/{_GH_REPO}/pulls"
        _accepted(await harness.broker_call(run, f"{pulls}?head=acme:x&state=open", method="GET"))
        _accepted(await harness.broker_call(run, pulls, method="POST", body=b'{"title":"t"}'))
        for target, method in (
            (f"/c/ghc.github_api/repos/{_GH_REPO}/git/refs/heads/main", "PATCH"),
            (f"{pulls}?page=2", "GET"),  # an unlisted query key
            (f"{pulls}?state=open", "POST"),  # the POST takes no query
            (f"{pulls}/1/merge", "PUT"),
            ("/c/ghc.github_api/repos/acme/other/pulls", "GET"),
        ):
            _refusal(await harness.broker_call(run, target, method=method), "broker.path_refused")
        assert len(await harness.forwarded("ghc.github_api")) == 2

    async def test_api_route_number_placeholder_admits_one_plain_number_only(
        self, harness: M10Harness
    ) -> None:
        """S30-6 (slices 3 and 4): ``{number}`` matches one raw path segment of 1 to 10 ASCII
        digits with no leading zero, before any percent-decoding, through the kernel matcher
        (``allowed_path_matches``). Everything else under a pull request, ``GET /user`` with any
        query and ``GET /users/<login>`` are ``broker.path_refused``."""
        run = await harness.broker_run(routes=_GIT_ROUTES)
        base = f"/c/ghc.github_api/repos/{_GH_REPO}/pulls"
        # The controls: each of the four new entries, admitted and forwarded.
        admitted = (
            (f"{base}/17/files?per_page=100&page=2", "GET", b""),
            (f"{base}/9999999999/reviews?per_page=100", "GET", b""),
            (f"{base}/1/reviews", "POST", b'{"event":"COMMENT","body":"b"}'),
            ("/c/ghc.github_api/user", "GET", b""),
        )
        for target, method, body in admitted:
            _accepted(await harness.broker_call(run, target, method=method, body=body))
        for target, method in (
            (f"{base}/0/files", "GET"),
            (f"{base}/01/files", "GET"),
            (f"{base}/12345678901/files", "GET"),  # 11 digits
            (f"{base}/1/2/files", "GET"),
            (f"{base}/%31/files", "GET"),  # a percent-encoded digit
            (f"{base}/-1/files", "GET"),
            (f"{base}/1/files?per_page=100&state=open", "GET"),  # an unlisted query key
            (f"{base}/1/reviews?page=1", "POST"),  # the POST takes no query
            (f"{base}/1/comments", "GET"),
            (f"{base}/1/reviews/5", "DELETE"),
            (f"{base}/1/reviews", "DELETE"),
            (f"{base}/1/merge", "PUT"),
            (f"{base}/1/merge", "POST"),
            ("/c/ghc.github_api/user?x=1", "GET"),
            ("/c/ghc.github_api/user", "POST"),
            ("/c/ghc.github_api/users/someone", "GET"),
            ("/c/ghc.github_api/repos/acme/other/pulls/1/files", "GET"),
        ):
            answer = await harness.broker_call(run, target, method=method)
            assert answer.code == "broker.path_refused", (target, method, answer)
            _refusal(answer, "broker.path_refused")
        assert len(await harness.forwarded("ghc.github_api")) == len(admitted)

    async def test_connection_route_id_placeholder_admits_one_bounded_segment_only(
        self, harness: M10Harness
    ) -> None:
        """oaf-kernel#187: ``{id}`` matches exactly one raw path segment of 1 to 255 of
        ``A-Z a-z 0-9 - _ . @``, never ``.``, ``..`` or a segment holding ``..``, never ``/`` or
        ``%``, through the kernel matcher (``allowed_path_matches``). The entries are an OAuth
        kind's shape (a Gmail message, a calendar's event); anything that is not exactly one
        such segment is ``broker.path_refused`` and reaches no upstream."""
        route = RouteSpec(
            "gmc.google_api",
            "connection",
            auth="oauth",
            inject_header="authorization",
            inject_format="Bearer {}",
            allowed=(
                AllowedRequest(
                    method="GET",
                    path="/gmail/v1/users/me/messages/{id}",
                    query_keys=frozenset({"format"}),
                ),
                AllowedRequest(method="GET", path="/calendar/v3/calendars/{id}/events/{id}"),
            ),
        )
        run = await harness.broker_run(routes=(route,))
        base = "/c/gmc.google_api"
        admitted = (
            f"{base}/gmail/v1/users/me/messages/18c2f0a1b2c3d4e5?format=metadata",
            f"{base}/calendar/v3/calendars/primary/events/abc123",
            f"{base}/calendar/v3/calendars/someone@example.com/events/{'e' * 255}",
        )
        for target in admitted:
            _accepted(await harness.broker_call(run, target, method="GET"))
        for target in (
            f"{base}/gmail/v1/users/me/messages/a%2Fb",  # an encoded "/"
            f"{base}/gmail/v1/users/me/messages/%2e%2e",  # an encoded ".."
            f"{base}/gmail/v1/users/me/messages/%41",  # any percent-encoding
            f"{base}/gmail/v1/users/me/messages/a..b",
            f"{base}/gmail/v1/users/me/messages/a/b",  # two segments
            f"{base}/gmail/v1/users/me/messages/",  # an empty segment
            f"{base}/gmail/v1/users/me/messages/a+b",
            f"{base}/gmail/v1/users/me/messages/a:b",
            f"{base}/gmail/v1/users/me/messages/{'m' * 256}",
            f"{base}/gmail/v1/users/me/messages/m?q=x",  # an unlisted query key
            f"{base}/gmail/v1/users/me/messages/m/trash",
            f"{base}/calendar/v3/calendars/a/b/events/c",
            f"{base}/calendar/v3/calendars/primary/events/c/instances",
            f"{base}/calendar/v3/calendars/primary/acl/c",
        ):
            answer = await harness.broker_call(run, target, method="GET")
            # An encoded dot segment may already be the request-form step's refusal (section 3's
            # order: a traversal is refused before the path step); everything else is the path's.
            codes = {"broker.path_refused"}
            if target.endswith("/%2e%2e"):
                codes.add("broker.request_form_refused")
            assert answer.code in codes, (target, answer)
            _refusal(answer, str(answer.code))
        refused = await harness.broker_call(
            run, f"{base}/gmail/v1/users/me/messages/m", method="DELETE"
        )
        _refusal(refused, "broker.path_refused")
        forwarded = await harness.forwarded("gmc.google_api")
        assert [f.path.split("?", 1)[0] for f in forwarded] == [
            t.removeprefix(base).split("?", 1)[0] for t in admitted
        ]

    async def test_basic_encoding_on_git_route_bearer_on_api_route(
        self, harness: M10Harness
    ) -> None:
        run = await harness.broker_run(routes=_GIT_ROUTES)
        refs = f"/c/ghc.github_git/{_GH_REPO}.git/info/refs?service=git-receive-pack"
        _accepted(await harness.broker_call(run, refs, method="GET"))
        pulls = f"/c/ghc.github_api/repos/{_GH_REPO}/pulls"
        _accepted(await harness.broker_call(run, pulls, method="GET"))
        git_secret = await harness.route_secret("ghc.github_git")
        api_secret = await harness.route_secret("ghc.github_api")
        encoded = base64.b64encode(f"x-access-token:{git_secret}".encode()).decode()
        (git_sent,) = await harness.forwarded("ghc.github_git")
        (api_sent,) = await harness.forwarded("ghc.github_api")
        # Exactly one Authorization each, in the template's own encoding.
        assert git_sent.header_values("authorization") == [f"Basic {encoded}"]
        assert api_sent.header_values("authorization") == [f"Bearer {api_secret}"]

    async def test_receive_pack_admits_only_the_runs_own_branch(self, harness: M10Harness) -> None:
        run = await harness.broker_run(routes=_GIT_ROUTES)
        own = f"refs/heads/{run_branch(run.run_id)}"
        push = f"/c/ghc.github_git/{_GH_REPO}.git/git-receive-pack"
        body = _receive_pack((_ZERO, _NEW, own), shallow=_OLD)
        _accepted(await harness.broker_call(run, push, body=body))
        (sent,) = await harness.forwarded("ghc.github_git")
        assert sent.body == body  # the whole body, commands and pack, forwarded unchanged
        _accepted(await harness.broker_call(run, push, body=_receive_pack((_NEW, _OLD, own))))

    async def test_receive_pack_refuses_deletion(self, harness: M10Harness) -> None:
        run = await harness.broker_run(routes=_GIT_ROUTES)
        own = f"refs/heads/{run_branch(run.run_id)}"
        push = f"/c/ghc.github_git/{_GH_REPO}.git/git-receive-pack"
        _accepted(await harness.broker_call(run, push, body=_receive_pack((_OLD, _NEW, own))))
        _ref_refusal(await harness.broker_call(run, push, body=_receive_pack((_OLD, _ZERO, own))))
        assert len(await harness.forwarded("ghc.github_git")) == 1

    async def test_receive_pack_refuses_ref_outside_prefix(self, harness: M10Harness) -> None:
        run = await harness.broker_run(routes=_GIT_ROUTES)
        own = f"refs/heads/{run_branch(run.run_id)}"
        push = f"/c/ghc.github_git/{_GH_REPO}.git/git-receive-pack"
        _accepted(await harness.broker_call(run, push, body=_receive_pack((_OLD, _NEW, own))))
        for body in (
            _receive_pack((_OLD, _NEW, "refs/heads/main")),
            _receive_pack((_ZERO, _NEW, "refs/tags/v1")),
            _receive_pack((_OLD, _NEW, own), (_OLD, _NEW, "refs/heads/main")),  # one bad of two
            _receive_pack((_OLD, _NEW, f"{own}/x")),
            b"0000PACK",  # no command at all
            _receive_pack((_OLD, _NEW, own))[:20],  # truncated before the flush
        ):
            _ref_refusal(await harness.broker_call(run, push, body=body))
        assert len(await harness.forwarded("ghc.github_git")) == 1

    async def test_receive_pack_refuses_another_runs_branch(self, harness: M10Harness) -> None:
        run = await harness.broker_run(routes=_GIT_ROUTES)
        other = await harness.broker_run(routes=_GIT_ROUTES)
        push = f"/c/ghc.github_git/{_GH_REPO}.git/git-receive-pack"
        theirs = f"refs/heads/{run_branch(other.run_id)}"
        assert theirs != f"refs/heads/{run_branch(run.run_id)}"
        _ref_refusal(await harness.broker_call(run, push, body=_receive_pack((_OLD, _NEW, theirs))))
        # The control: the other run pushes the same body to its own branch and is admitted.
        _accepted(await harness.broker_call(other, push, body=_receive_pack((_OLD, _NEW, theirs))))

    async def test_receive_pack_with_content_encoding_refused(self, harness: M10Harness) -> None:
        run = await harness.broker_run(routes=_GIT_ROUTES)
        push = f"/c/ghc.github_git/{_GH_REPO}.git/git-receive-pack"
        main = _receive_pack((_OLD, _NEW, "refs/heads/main"))
        _refusal(
            await harness.broker_call(
                run, push, body=main, headers=(("content-encoding", "gzip"),)
            ),
            "broker.request_form_refused",
        )
        # gzip stays allowed on upload-pack, which writes nothing.
        fetch = f"/c/ghc.github_git/{_GH_REPO}.git/git-upload-pack"
        _accepted(
            await harness.broker_call(
                run, fetch, body=b"planted", headers=(("content-encoding", "gzip"),)
            )
        )

    async def test_query_injection_adds_the_secret_to_the_query_alone(
        self, harness: M10Harness
    ) -> None:
        """oaf-kernel#42: the secret is one query parameter after the request's own, in no header;
        the box cannot send that parameter itself; and an echo of it is redacted."""
        run = await harness.broker_run(routes=(_KEY_IN_QUERY,))
        secret = await harness.route_secret("web.search")
        await harness.upstream_answers("web.search", body=f"<a>{secret}<b>".encode())
        base = "/c/web.search"
        for target in (f"{base}/search.json?q=dog+food&hl=es", f"{base}/account.json"):
            answer = await harness.broker_call(run, target, method="GET", body=b"")
            _accepted(answer)
            assert secret.encode() not in answer.body
            assert b"<a>" in answer.body and b"<b>" in answer.body
        searched, account = await harness.forwarded("web.search")
        sent = [
            (urlsplit(f.path).path, parse_qsl(urlsplit(f.path).query)) for f in (searched, account)
        ]
        assert sent == [
            ("/search.json", [("q", "dog food"), ("hl", "es"), ("api_key", secret)]),
            ("/account.json", [("api_key", secret)]),
        ]
        for seen in (searched, account):
            assert seen.header_values("api_key") == []
            assert all(secret not in value for _, value in seen.headers)
        for query in ("q=x&api_key=mine", "api_key=mine", "q=x&API_KEY=mine", "q=x&api%5Fkey=mine"):
            answer = await harness.broker_call(run, f"{base}/search.json?{query}", method="GET")
            _refusal(answer, "broker.path_refused")
        assert len(await harness.forwarded("web.search")) == 2

    async def test_connection_route_redacts_every_secret_form_across_chunks(
        self, harness: M10Harness
    ) -> None:
        run = await harness.broker_run(routes=_GIT_ROUTES)
        secret = await harness.route_secret("ghc.github_git")
        encoded = base64.b64encode(f"x-access-token:{secret}".encode()).decode()
        forms = [secret, encoded, f"Basic {encoded}", f"Bearer {secret}"]
        chunks: list[bytes] = []
        for i, form in enumerate(forms):
            raw = form.encode()
            middle = len(raw) // 2
            chunks += [f"<{i}>".encode() + raw[:middle], raw[middle:]]  # split inside the form
        chunks.append(b"<end>")
        await harness.upstream_answers(
            "ghc.github_git",
            headers=(("content-type", "application/x-git-upload-pack-result"),),
            chunks=chunks,
        )
        answer = await harness.broker_call(
            run, f"/c/ghc.github_git/{_GH_REPO}.git/git-upload-pack", body=b"planted"
        )
        _accepted(answer)
        for form in (secret, encoded):  # every longer form contains one of these
            assert form.encode() not in answer.body
        for marker in (b"<0>", b"<1>", b"<2>", b"<3>", b"<end>"):
            assert marker in answer.body  # only the secret forms were taken out


# --- oauth_exchange (ruling R28; oaf-kernel#185) ---------------------------------------------------

#: Contract M10 section 7, *``oauth_exchange``* (amended 2026-11-19, oaf-kernel#185). The first
#: name carries the phase 0 name
#: ``test_proxy_fetch_oauth_exchange_mode_without_credential_only_from_oaf_api_post_no_redirect``,
#: split by rule so a failure names the rule it broke.
OAUTH_EXCHANGE_SECTION_7 = (
    "test_oauth_exchange_posts_once_to_the_token_endpoint_with_no_credential",
    "test_oauth_exchange_refuses_any_caller_but_api",
    "test_oauth_exchange_follows_no_redirect",
    "test_oauth_exchange_is_audited_before_anything_is_sent",
    "test_oauth_exchange_admits_a_private_endpoint_only_by_an_installation_wide_oauth_entry",
    "test_oauth_exchange_request_is_post_https_and_two_headers_only",
)

TOKEN_URL = "https://oauth.example.test/token"
PRIVATE_TOKEN_URL = "https://idp.internal.test/token"
FLOW_ID = "oaf_" + "f" * 32
FORM = b"grant_type=authorization_code&code=planted-code&code_verifier=planted-verifier"
TOKENS = b'{"access_token":"planted-access","refresh_token":"planted-refresh"}'


@dataclass(frozen=True)
class ExchangeSeen:
    """One token request as the token endpoint received it."""

    url: str
    method: str
    headers: dict[str, str]
    injected: dict[str, str] = field(repr=False)
    body: bytes = field(repr=False)


class M10OAuthExchangeHarness(ContractHarness, Protocol):
    """The steps ``M10OAuthExchangeSuite`` drives.

    ``internal(service)`` is ``RunnerInternalV1`` as ``service`` calls it: the fake with that
    service bound, the real listener through ``internal_client`` with that service's token. The
    suite binds no credential. The token endpoints are scripted: ``serve`` sets what one answers, and ``sent``
    is what they received, oldest first.

    The operation takes no credential, so the typed client never forwards one; the adapter's
    refusal of a call that does is measured on the wire in ``tests/internal``, not here."""

    def internal(self, service: str) -> RunnerInternalV1: ...
    async def serve(
        self,
        url: str,
        *,
        status: int = 200,
        body: bytes = b"",
        headers: Mapping[str, str] | None = None,
        private: bool = False,
    ) -> None:
        """``private``: the endpoint's host resolves to an address the address check refuses."""
        ...

    async def allow(self, host: str, *, tenant: str | None, route_kind: str) -> None:
        """An operator allowlist entry; ``tenant=None`` is ``tenants: all``."""
        ...

    async def fail_audit(self) -> None:
        """Every later installation audit write fails."""
        ...

    async def sent(self) -> list[ExchangeSeen]: ...
    async def audited(self) -> list[str]:
        """The flow ids of the exchanges audited, oldest first."""
        ...


def _exchange(url: str = TOKEN_URL, **extra: object) -> OAuthExchangeRequest:
    return OAuthExchangeRequest.model_validate(
        {
            "flow_id": FLOW_ID,
            "token_url": url,
            "headers": {"content-type": "application/x-www-form-urlencoded"},
            "body": base64.b64encode(FORM).decode(),
            **extra,
        }
    )


async def _exchange_code(api: RunnerInternalV1, request: OAuthExchangeRequest) -> str | None:
    try:
        await api.oauth_exchange(request)
    except ApiError as exc:
        return exc.code
    return None


@register_suite
class M10OAuthExchangeSuite(ContractSuite):
    """Contract M10 section 7 *``oauth_exchange``* (phase 3, oaf-kernel#185). ``harness`` is an
    ``M10OAuthExchangeHarness``. Every refusal is paired with the same exchange admitted."""

    async def test_oauth_exchange_posts_once_to_the_token_endpoint_with_no_credential(
        self, harness: M10OAuthExchangeHarness
    ) -> None:
        await harness.serve(TOKEN_URL, body=TOKENS, headers={"content-type": "application/json"})
        request = _exchange(injected_headers={"authorization": "Basic cGxhbnRlZDpzZWNyZXQ="})
        answer = await harness.internal("api").oauth_exchange(request)
        assert (answer.status, answer.body) == (200, TOKENS)
        [seen] = await harness.sent()
        assert (seen.url, seen.method, seen.body) == (TOKEN_URL, "POST", FORM)
        assert seen.headers == {"content-type": "application/x-www-form-urlencoded"}
        # The injected header arrived whole, not masked: the client secret reached the endpoint.
        assert seen.injected == {"authorization": "Basic cGxhbnRlZDpzZWNyZXQ="}
        assert await harness.audited() == [FLOW_ID]

    async def test_oauth_exchange_refuses_any_caller_but_api(
        self, harness: M10OAuthExchangeHarness
    ) -> None:
        await harness.serve(TOKEN_URL, body=TOKENS)
        for service in ("triggers", "orchestrator", "runner", "auth"):
            code = await _exchange_code(harness.internal(service), _exchange())
            assert code == "auth.forbidden", service
        assert await harness.sent() == []
        assert await harness.audited() == []
        assert await _exchange_code(harness.internal("api"), _exchange()) is None

    async def test_oauth_exchange_follows_no_redirect(
        self, harness: M10OAuthExchangeHarness
    ) -> None:
        elsewhere = "https://elsewhere.example.test/token"
        await harness.serve(elsewhere, body=TOKENS)
        for status in (301, 302, 303, 307, 308):
            await harness.serve(TOKEN_URL, status=status, headers={"location": elsewhere})
            code = await _exchange_code(harness.internal("api"), _exchange())
            assert code == "egress.unreachable", status
        # Each sent once to the token endpoint and never to the Location.
        assert [s.url for s in await harness.sent()] == [TOKEN_URL] * 5
        await harness.serve(TOKEN_URL, body=TOKENS)
        assert await _exchange_code(harness.internal("api"), _exchange()) is None

    async def test_oauth_exchange_is_audited_before_anything_is_sent(
        self, harness: M10OAuthExchangeHarness
    ) -> None:
        await harness.serve(TOKEN_URL, body=TOKENS)
        assert await _exchange_code(harness.internal("api"), _exchange()) is None
        assert (await harness.audited(), len(await harness.sent())) == ([FLOW_ID], 1)
        await harness.fail_audit()
        assert await _exchange_code(harness.internal("api"), _exchange()) == "egress.unreachable"
        assert len(await harness.sent()) == 1  # nothing went out unrecorded

    async def test_oauth_exchange_admits_a_private_endpoint_only_by_an_installation_wide_oauth_entry(  # noqa: E501
        self, harness: M10OAuthExchangeHarness
    ) -> None:
        host = "idp.internal.test"
        await harness.serve(PRIVATE_TOKEN_URL, body=TOKENS, private=True)
        api = harness.internal("api")
        request = _exchange(PRIVATE_TOKEN_URL)
        assert await _exchange_code(api, request) == "egress.unreachable"
        # A tenant's own entry, and an installation-wide entry of another route kind, never apply.
        await harness.allow(host, tenant="ten_m10_oauth_planted", route_kind="oauth")
        await harness.allow(host, tenant=None, route_kind="key_test")
        assert await _exchange_code(api, request) == "egress.unreachable"
        assert await harness.sent() == []
        await harness.allow(host, tenant=None, route_kind="oauth")
        assert await _exchange_code(api, request) is None
        assert [s.url for s in await harness.sent()] == [PRIVATE_TOKEN_URL]

    async def test_oauth_exchange_request_is_post_https_and_two_headers_only(
        self, harness: M10OAuthExchangeHarness
    ) -> None:
        refused: list[dict[str, object]] = [
            {"method": "GET"},
            {"headers": {"cookie": "planted"}},
            {"headers": {"authorization": "Basic planted"}},  # a secret only as injected
            {"injected_headers": {"x-api-key": "planted"}},
            {"flow_id": "planted"},
            {"route_kind": "oauth"},  # no extra field
            {"body": base64.b64encode(b"x" * (64 * 1024 + 1)).decode()},
        ]
        for extra in refused:
            with pytest.raises(ValueError):
                _exchange(TOKEN_URL, **extra)
        for url in (
            "http://oauth.example.test/token",
            "https://user@oauth.example.test/token",
            "https://oauth.example.test/token#frag",
        ):
            with pytest.raises(ValueError):
                _exchange(url)
        await harness.serve(TOKEN_URL, body=TOKENS)
        assert await _exchange_code(harness.internal("api"), _exchange()) is None


# --- the token refresh: proxy_fetch route kind ``oauth`` (oaf-kernel#187) ------------------------

#: Contract M10 section 7, *The token refresh* (amended 2026-11-19, oaf-kernel#187).
OAUTH_REFRESH_SECTION_7 = (
    "test_oauth_refresh_fetch_posts_once_under_the_refresh_jobs_credential",
    "test_oauth_refresh_fetch_only_from_api_under_a_job_credential",
    "test_oauth_refresh_fetch_follows_no_redirect",
    "test_oauth_refresh_fetch_admits_a_private_endpoint_only_by_its_tenants_or_an_installation_wide_oauth_entry",  # noqa: E501
    "test_oauth_refresh_fetch_is_a_post_and_never_shows_its_form",
)

REFRESH_FORM = b"grant_type=refresh_token&refresh_token=planted-refresh-token"
REFRESH_TOKENS = b'{"access_token":"planted-access-2","expires_in":3600}'
BASIC = "Basic cGxhbnRlZDpzZWNyZXQ="


class M10OAuthRefreshHarness(M10OAuthExchangeHarness, Protocol):
    """The steps ``M10OAuthRefreshFetchSuite`` drives: ``M10OAuthExchangeHarness``'s, with
    ``internal(service)`` forwarding the credential the suite binds (``bind_credential``), as the
    typed client does. ``context(tenant, "job")`` is a job credential of ``tenant`` the listener
    resolves (the refresh job's, in production). ``sent`` is every token request received, from
    either operation."""


def _refresh(url: str = TOKEN_URL, **extra: object) -> OutboundRequest:
    return OutboundRequest.model_validate(
        {
            "method": "POST",
            "url": url,
            "route_kind": "oauth",
            "headers": {"content-type": "application/x-www-form-urlencoded"},
            "injected_headers": {"authorization": BASIC},
            "body": base64.b64encode(REFRESH_FORM).decode(),
            **extra,
        }
    )


async def _refresh_code(
    harness: M10OAuthRefreshHarness, service: str, ctx: TenantContext, request: OutboundRequest
) -> str | None:
    with bind_credential(ctx):
        try:
            await harness.internal(service).proxy_fetch(request)
        except ApiError as exc:
            return exc.code
    return None


@register_suite
class M10OAuthRefreshFetchSuite(ContractSuite):
    """Contract M10 section 7 *The token refresh* (phase 3, oaf-kernel#187). ``harness`` is an
    ``M10OAuthRefreshHarness``. Every refusal is paired with the same refresh admitted."""

    async def test_oauth_refresh_fetch_posts_once_under_the_refresh_jobs_credential(
        self, harness: M10OAuthRefreshHarness
    ) -> None:
        await harness.serve(
            TOKEN_URL, body=REFRESH_TOKENS, headers={"content-type": "application/json"}
        )
        job = await harness.context("ten_m10_refresh_a", "job")
        with bind_credential(job):
            answer = await harness.internal("api").proxy_fetch(_refresh())
        assert (answer.status, answer.body) == (200, REFRESH_TOKENS)
        [seen] = await harness.sent()
        assert (seen.url, seen.method, seen.body) == (TOKEN_URL, "POST", REFRESH_FORM)
        assert seen.headers == {"content-type": "application/x-www-form-urlencoded"}
        # The client secret arrived whole, not masked.
        assert seen.injected == {"authorization": BASIC}

    async def test_oauth_refresh_fetch_only_from_api_under_a_job_credential(
        self, harness: M10OAuthRefreshHarness
    ) -> None:
        await harness.serve(TOKEN_URL, body=REFRESH_TOKENS)
        tenant = "ten_m10_refresh_b"
        job = await harness.context(tenant, "job")
        # Another service, even one that may send ``job`` credentials for its own route kind.
        for service in ("triggers", "orchestrator", "runner"):
            assert await _refresh_code(harness, service, job, _refresh()) == "auth.forbidden"
        # The owning service under a kind the route kind does not take.
        for kind in ("session", "api_key"):
            ctx = await harness.context(tenant, kind, "admin")
            code = await _refresh_code(harness, "api", ctx, _refresh())
            assert code == "auth.credential_kind_not_accepted", kind
        # ``api`` under ``job`` cannot borrow another owner's route kind either.
        watcher = _refresh(route_kind="watcher")
        assert await _refresh_code(harness, "api", job, watcher) == "auth.forbidden"
        assert await harness.sent() == []
        assert await _refresh_code(harness, "api", job, _refresh()) is None
        assert len(await harness.sent()) == 1

    async def test_oauth_refresh_fetch_follows_no_redirect(
        self, harness: M10OAuthRefreshHarness
    ) -> None:
        elsewhere = "https://elsewhere.example.test/token"
        await harness.serve(elsewhere, body=REFRESH_TOKENS)
        job = await harness.context("ten_m10_refresh_c", "job")
        for status in (301, 302, 303, 307, 308):
            await harness.serve(TOKEN_URL, status=status, headers={"location": elsewhere})
            code = await _refresh_code(harness, "api", job, _refresh())
            assert code == "egress.unreachable", status
        # Each sent once to the token endpoint, and the refresh token never to the Location.
        assert [s.url for s in await harness.sent()] == [TOKEN_URL] * 5
        await harness.serve(TOKEN_URL, body=REFRESH_TOKENS)
        assert await _refresh_code(harness, "api", job, _refresh()) is None

    async def test_oauth_refresh_fetch_admits_a_private_endpoint_only_by_its_tenants_or_an_installation_wide_oauth_entry(  # noqa: E501
        self, harness: M10OAuthRefreshHarness
    ) -> None:
        host = "idp.internal.test"
        await harness.serve(PRIVATE_TOKEN_URL, body=REFRESH_TOKENS, private=True)
        mine, theirs, third = "ten_m10_refresh_d", "ten_m10_refresh_e", "ten_m10_refresh_f"
        job = await harness.context(mine, "job")
        request = _refresh(PRIVATE_TOKEN_URL)
        assert await _refresh_code(harness, "api", job, request) == "egress.unreachable"
        # Another tenant's oauth entry, and this tenant's or everyone's entry of another route
        # kind, never apply (R30).
        await harness.allow(host, tenant=theirs, route_kind="oauth")
        await harness.allow(host, tenant=mine, route_kind="key_test")
        await harness.allow(host, tenant=None, route_kind="watcher")
        assert await _refresh_code(harness, "api", job, request) == "egress.unreachable"
        assert await harness.sent() == []
        await harness.allow(host, tenant=mine, route_kind="oauth")
        assert await _refresh_code(harness, "api", job, request) is None
        # A third tenant has no entry of its own until an installation-wide oauth entry exists.
        other = await harness.context(third, "job")
        assert await _refresh_code(harness, "api", other, request) == "egress.unreachable"
        await harness.allow(host, tenant=None, route_kind="oauth")
        assert await _refresh_code(harness, "api", other, request) is None
        assert [s.url for s in await harness.sent()] == [PRIVATE_TOKEN_URL] * 2

    async def test_oauth_refresh_fetch_is_a_post_and_never_shows_its_form(
        self, harness: M10OAuthRefreshHarness
    ) -> None:
        for method in ("GET", "HEAD", "PUT", "PATCH", "DELETE"):
            extra: dict[str, object] = {"method": method}
            if method not in ("PUT", "PATCH"):
                extra["body"] = None
            with pytest.raises(ValidationError) as refused:
                _refresh(TOKEN_URL, **extra)
            assert "planted-refresh-token" not in str(refused.value)
        request = _refresh()
        assert "planted-refresh-token" not in repr(request)
        assert "planted-refresh-token" not in str(request)
        await harness.serve(TOKEN_URL, body=REFRESH_TOKENS)
        job = await harness.context("ten_m10_refresh_g", "job")
        assert await _refresh_code(harness, "api", job, request) is None


# --- chat delivery: proxy_fetch route kind ``chat_delivery`` (oaf-kernel#231) --------------------

#: Contract M10 section 7, *Chat delivery* (amended 2026-11-19, oaf-kernel#231).
CHAT_DELIVERY_SECTION_7 = (
    "test_chat_delivery_fetch_served_from_api_under_a_run_credential",
    "test_chat_delivery_fetch_refused_from_any_other_service_or_credential_kind",
    "test_chat_delivery_fetch_admits_a_private_server_only_by_the_runs_tenant_or_an_installation_wide_chat_delivery_entry",  # noqa: E501
    "test_chat_delivery_fetch_follows_no_redirect",
)

CHAT_POST_URL = "https://chat.example.test/api/v4/posts"
PRIVATE_CHAT_POST_URL = "https://chat.internal.test/api/v4/posts"
CHAT_BOT_TOKEN = "Bearer planted-bot-token"
CHAT_POST = b'{"channel_id":"c1","message":"approve: https://oaf.example.test/approve#planted"}'
CHAT_POSTED = b'{"id":"p1"}'


class M10ChatDeliveryHarness(M10OAuthExchangeHarness, Protocol):
    """The steps ``M10ChatDeliveryFetchSuite`` drives: ``M10OAuthExchangeHarness``'s, with
    ``internal(service)`` forwarding the credential the suite binds (``bind_credential``), as the
    typed client does. ``context(tenant, "run")`` is a run credential of ``tenant`` the listener
    resolves (in production, the run that owns the pending action M13 delivers). ``sent`` is every
    request the scripted servers received."""


def _chat_post(url: str = CHAT_POST_URL, **extra: object) -> OutboundRequest:
    return OutboundRequest.model_validate(
        {
            "method": "POST",
            "url": url,
            "route_kind": "chat_delivery",
            "headers": {"content-type": "application/json"},
            "injected_headers": {"authorization": CHAT_BOT_TOKEN},
            "body": base64.b64encode(CHAT_POST).decode(),
            **extra,
        }
    )


@register_suite
class M10ChatDeliveryFetchSuite(ContractSuite):
    """Contract M10 section 7 *Chat delivery* (phase 4, oaf-kernel#231). ``harness`` is an
    ``M10ChatDeliveryHarness``. Every refusal is paired with the same delivery admitted."""

    async def test_chat_delivery_fetch_served_from_api_under_a_run_credential(
        self, harness: M10ChatDeliveryHarness
    ) -> None:
        await harness.serve(
            CHAT_POST_URL,
            status=201,
            body=CHAT_POSTED,
            headers={"content-type": "application/json"},
        )
        run = await harness.context("ten_m10_chat_a", "run")
        with bind_credential(run):
            answer = await harness.internal("api").proxy_fetch(_chat_post())
        assert (answer.status, answer.body) == (201, CHAT_POSTED)
        [seen] = await harness.sent()
        assert (seen.url, seen.method, seen.body) == (CHAT_POST_URL, "POST", CHAT_POST)
        assert seen.headers == {"content-type": "application/json"}
        # The bot token arrived whole, not masked.
        assert seen.injected == {"authorization": CHAT_BOT_TOKEN}

    async def test_chat_delivery_fetch_refused_from_any_other_service_or_credential_kind(
        self, harness: M10ChatDeliveryHarness
    ) -> None:
        await harness.serve(CHAT_POST_URL, body=CHAT_POSTED)
        tenant = "ten_m10_chat_b"
        run = await harness.context(tenant, "run")
        # Another service, even under the run credential the route kind takes.
        for service in ("triggers", "orchestrator", "runner"):
            assert await _refresh_code(harness, service, run, _chat_post()) == "auth.forbidden"
        # The owning service under a kind the route kind does not take.
        for kind in ("session", "api_key", "job"):
            ctx = await harness.context(tenant, kind, "admin")
            code = await _refresh_code(harness, "api", ctx, _chat_post())
            assert code == "auth.credential_kind_not_accepted", kind
        # ``api`` under ``run`` cannot borrow another route kind with it either.
        oauth = _chat_post(route_kind="oauth")
        assert (
            await _refresh_code(harness, "api", run, oauth) == "auth.credential_kind_not_accepted"
        )
        assert await harness.sent() == []
        assert await _refresh_code(harness, "api", run, _chat_post()) is None
        assert len(await harness.sent()) == 1

    async def test_chat_delivery_fetch_admits_a_private_server_only_by_the_runs_tenant_or_an_installation_wide_chat_delivery_entry(  # noqa: E501
        self, harness: M10ChatDeliveryHarness
    ) -> None:
        host = "chat.internal.test"
        await harness.serve(PRIVATE_CHAT_POST_URL, body=CHAT_POSTED, private=True)
        mine, theirs, third = "ten_m10_chat_d", "ten_m10_chat_e", "ten_m10_chat_f"
        run = await harness.context(mine, "run")
        request = _chat_post(PRIVATE_CHAT_POST_URL)
        assert await _refresh_code(harness, "api", run, request) == "egress.unreachable"
        # Another tenant's chat_delivery entry, and this tenant's or everyone's entry of another
        # route kind, never apply (R30).
        await harness.allow(host, tenant=theirs, route_kind="chat_delivery")
        await harness.allow(host, tenant=mine, route_kind="oauth")
        await harness.allow(host, tenant=None, route_kind="key_test")
        assert await _refresh_code(harness, "api", run, request) == "egress.unreachable"
        assert await harness.sent() == []
        await harness.allow(host, tenant=mine, route_kind="chat_delivery")
        assert await _refresh_code(harness, "api", run, request) is None
        # A third tenant's run has no entry of its own until an installation-wide one exists.
        other = await harness.context(third, "run")
        assert await _refresh_code(harness, "api", other, request) == "egress.unreachable"
        await harness.allow(host, tenant=None, route_kind="chat_delivery")
        assert await _refresh_code(harness, "api", other, request) is None
        assert [s.url for s in await harness.sent()] == [PRIVATE_CHAT_POST_URL] * 2

    async def test_chat_delivery_fetch_follows_no_redirect(
        self, harness: M10ChatDeliveryHarness
    ) -> None:
        # Only a POST at validation: the token and the link never ride a GET anywhere.
        for method in ("GET", "HEAD", "PUT", "PATCH", "DELETE"):
            extra: dict[str, object] = {"method": method}
            if method not in ("PUT", "PATCH"):
                extra["body"] = None
            with pytest.raises(ValidationError) as refused:
                _chat_post(CHAT_POST_URL, **extra)
            assert "planted" not in str(refused.value)
        elsewhere = "https://elsewhere.example.test/api/v4/posts"
        await harness.serve(elsewhere, body=CHAT_POSTED)
        run = await harness.context("ten_m10_chat_c", "run")
        for status in (301, 302, 303, 307, 308):
            await harness.serve(CHAT_POST_URL, status=status, headers={"location": elsewhere})
            code = await _refresh_code(harness, "api", run, _chat_post())
            assert code == "egress.unreachable", status
        # Each sent once to the saved server, and the token never to the Location.
        assert [s.url for s in await harness.sent()] == [CHAT_POST_URL] * 5
        await harness.serve(CHAT_POST_URL, body=CHAT_POSTED)
        assert await _refresh_code(harness, "api", run, _chat_post()) is None
