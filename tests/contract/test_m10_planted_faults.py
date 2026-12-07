# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""Three ``M10BrokerSuite`` names, each run against a small planted implementation that keeps its
rule and against one that breaks it (oaf-kernel#159).

The names are ``REAL_ONLY``, so the fake never runs them and nothing in this repository would show
that they can fail. Each stand-in here models only what its one test drives: a passing run shows
the test is shaped the way a correct implementation behaves, and the planted fault shows the test
still catches the rule being broken. These stand-ins are not fakes of M10 and claim nothing about
any other name.
"""

import json
from collections.abc import Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Literal
from urllib.parse import parse_qsl, urlsplit

import pytest

from oaf_kernel.contracts.m10_runner import BackendBox, Box, UpstreamRoute
from oaf_kernel.errors import ApiError
from oaf_kernel.testing.m10_runner import (
    BROKER_STATUS,
    Answer,
    BrokerRun,
    Forwarded,
    Header,
    M10BrokerSuite,
    RouteSpec,
    injected_file,
)

SECRET = "planted-connection-secret-9b1f"
TOKEN = "planted-broker-token-71c2"


def _refused(code: str) -> Answer:
    body = json.dumps({"error": {"code": code, "message": f"oaf-broker: {code}"}}).encode()
    return Answer(status=BROKER_STATUS[code], code=code, body=body)


# --- the allowlist: an entry admits one route kind --------------------------------------------


@dataclass
class AllowlistBroker:
    """Routes, an operator allowlist and the section 3 order: path and method, then the address."""

    kind: Literal["in_process"] = "in_process"
    ignore_route_kind: bool = False  # the planted fault
    provider_secret: str = "planted-provider-secret"
    routes: dict[str, RouteSpec] = field(default_factory=dict)
    entries: list[tuple[str, int, str]] = field(default_factory=list)
    sent: dict[str, list[Forwarded]] = field(default_factory=dict)

    async def broker_run(
        self, tenant: str = "A", *, routes: Sequence[RouteSpec] = (), **_: object
    ) -> BrokerRun:
        self.routes = {r.route: r for r in routes}
        return BrokerRun(run_id="run_planted", token=TOKEN, routes=tuple(self.routes))

    async def set_egress_allowlist(
        self, tenant: str, entries: Sequence[tuple[str, int, str]]
    ) -> None:
        self.entries = list(entries)

    async def broker_call(self, run: BrokerRun, target: str, *, method: str = "POST") -> Answer:
        _, _, name, rest = target.split("/", 3)
        spec = self.routes[name]
        parts = urlsplit("/" + rest)
        route = UpstreamRoute(
            kind=spec.kind,
            base_url="https://upstream.invalid",
            inject_header=spec.inject_header,
            auth=spec.auth,
            allowed=spec.allowed,
            methods=spec.methods,
            paths=spec.paths,
        )
        if not route.admits(method, parts.path, parse_qsl(parts.query, keep_blank_values=True)):
            return _refused("broker.path_refused")
        address = spec.addresses[0]
        if not any(
            (a, p) == (address, spec.port) and (self.ignore_route_kind or k == spec.kind)
            for a, p, k in self.entries
        ):
            return _refused("broker.upstream_refused")
        self.sent.setdefault(name, []).append(Forwarded(method=method, path=parts.path))
        return Answer(status=200, code=None, body_read=True, upstream_called=True)

    async def forwarded(self, route: str) -> list[Forwarded]:
        return self.sent.get(route, [])


async def test_allowlist_route_kind_test_passes_on_a_broker_that_keys_on_the_kind() -> None:
    await M10BrokerSuite().test_allowlist_entry_for_one_route_kind_refuses_another(
        AllowlistBroker()  # type: ignore[arg-type]
    )


async def test_allowlist_route_kind_test_fails_on_a_broker_that_ignores_the_kind() -> None:
    with pytest.raises(AssertionError, match="broker.upstream_refused"):
        await M10BrokerSuite().test_allowlist_entry_for_one_route_kind_refuses_another(
            AllowlistBroker(ignore_route_kind=True)  # type: ignore[arg-type]
        )


# --- the log: no path, no secret, no token ----------------------------------------------------


@dataclass
class LoggingBroker:
    """Logs one line per call, as section 2 step 4 has a refusal logged: kind and code only."""

    kind: Literal["in_process"] = "in_process"
    log_the_target: bool = False  # the planted fault
    provider_secret: str = "planted-provider-secret"
    lines: list[str] = field(default_factory=list)

    async def broker_run(self, tenant: str = "A", **_: object) -> BrokerRun:
        return BrokerRun(run_id="run_planted", token=TOKEN, routes=("llm",))

    async def broker_call(
        self,
        run: BrokerRun,
        target: str = "/c/llm/v1/messages",
        *,
        method: str = "POST",
        headers: Sequence[Header] = (),
        token: str | None = None,
    ) -> Answer:
        where = f" target={target}" if self.log_the_target else ""
        if token == "":
            self.lines.append(f"broker refused: code=broker.token_invalid route_kind=-{where}")
            return _refused("broker.token_invalid")
        self.lines.append(f"broker call: route_kind=provider status=200{where}")
        return Answer(status=200, code=None, body_read=True, upstream_called=True)

    async def broker_log(self) -> str:
        return "\n".join(self.lines)


async def test_log_test_passes_on_a_broker_that_logs_no_path() -> None:
    await M10BrokerSuite().test_injected_secret_absent_from_every_log(
        LoggingBroker()  # type: ignore[arg-type]
    )


async def test_log_test_fails_on_a_broker_that_logs_the_path() -> None:
    with pytest.raises(AssertionError, match="path"):
        await M10BrokerSuite().test_injected_secret_absent_from_every_log(
            LoggingBroker(log_the_target=True)  # type: ignore[arg-type]
        )


# --- way 3: only a connection marked "enters the box" is written into the box -----------------


@dataclass
class Backend:
    objects: list[BackendBox] = field(default_factory=list)

    async def list_boxes(self) -> list[BackendBox]:
        return list(self.objects)


@dataclass
class InjectingRunner:
    """``start_box`` with ``BoxSpec.injected``: asks M3, which refuses an unmarked connection, and
    writes the answer to the box's tmpfs file."""

    kind: Literal["in_process"] = "in_process"
    skip_the_marking: bool = False  # the planted fault: the secret is written without M3's say
    connection_secret: str = SECRET
    backend: Backend = field(default_factory=Backend)
    files: dict[tuple[str, str], bytes] = field(default_factory=dict)

    async def start_box_injecting(
        self, connection_id: str, tenant: str = "A", *, enters_the_box: bool
    ) -> Box:
        if not enters_the_box and not self.skip_the_marking:
            raise ApiError("vault.not_injectable", status=403)
        run_id = f"run_{len(self.backend.objects)}"
        box = Box(
            id=f"box_{run_id}",
            run_id=run_id,
            fencing=1,
            backend="docker",
            runner_id="rnr_planted",
            status="running",
            created_at=datetime.now(UTC),
        )
        self.backend.objects.append(
            BackendBox(ref=f"ref_{run_id}", run_id=run_id, fencing=1, address=None)
        )
        document = {"kind": "key_value", "fields": {"token": self.connection_secret}}
        self.files[(box.id, injected_file(connection_id))] = json.dumps(document).encode()
        return box

    async def read_box_file(self, box: Box, path: str) -> bytes | None:
        return self.files.get((box.id, path))


async def test_marking_test_passes_on_a_runner_that_injects_only_marked_connections() -> None:
    await M10BrokerSuite().test_injection_requires_enters_the_box_marking(
        InjectingRunner()  # type: ignore[arg-type]
    )


async def test_marking_test_fails_on_a_runner_that_injects_unmarked_connections() -> None:
    with pytest.raises(AssertionError, match="not marked"):
        await M10BrokerSuite().test_injection_requires_enters_the_box_marking(
            InjectingRunner(skip_the_marking=True)  # type: ignore[arg-type]
        )


# --- the box marker ---------------------------------------------------------------------------


def test_the_tests_that_need_a_real_box_carry_the_docker_marker() -> None:
    from oaf_kernel.testing.m10_runner import M10BackendSuite

    def marks(suite: type, name: str) -> set[str]:
        return {m.name for m in getattr(getattr(suite, name), "pytestmark", [])}

    assert "docker" in marks(M10BrokerSuite, "test_injection_requires_enters_the_box_marking")
    for name in (
        "test_box_cannot_reach_platform_database",
        "test_box_cannot_reach_internal_listener",
        "test_box_cannot_reach_another_tenants_box",
        "test_box_cannot_reach_host",
        "test_box_has_no_route_except_broker",
        "test_box_runs_unprivileged_without_net_raw",
        "test_box_has_no_host_mounts_or_privileged_mode",
    ):
        assert "docker" in marks(M10BackendSuite, name), name
    # A broker-only name runs on the in-process broker, so it must not be deselected with the box
    # job's names.
    assert "docker" not in marks(M10BrokerSuite, "test_injected_secret_absent_from_every_log")
