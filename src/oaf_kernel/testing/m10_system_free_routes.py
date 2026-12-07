# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""A system box's credential-free hosts and the caps on their routes (M10 sections 2, 3 and 7,
amended 2026-11-20, OpenAgenticFramework#379, ruling P4S-41): ``M10SystemFreeRoutesSuite``.

A system run has no agent definition, so M9 names the hosts a ``kind="system"`` box may fetch from
in ``BoxSpec.credential_free_hosts``; each becomes a route ``free.<host>`` to ``https://<host>``
that injects nothing. Those routes alone are ``GET`` only, cap the body at 25 MiB and the whole
exchange at 30 s, and follow at most 5 redirects, each hop ``https`` on the default port, its host
in the list and through the address check.

It runs against ``FakeRunner`` and ``FakeBroker`` (``tests/contract/test_m10_system_free_routes_fake.py``)
and, in ``oaf-runner``, against the real start and broker. The suite names no upstream it did not
script and never reads an implementation's types: ``Answer`` and ``BrokerRun`` are the suite-side
types of ``oaf_kernel.testing.m10_runner``.

**The caps are the harness's to report** (``max_bytes``, ``timeout_s``, ``max_redirects``), because
the fake takes them as constructor arguments so that a test need not send 25 MiB or wait 30 s
(section 6). A real broker's harness reports the contract's values; the fake's test asserts that
its defaults are the contract's. Every case is sized from the reported caps, one byte or one step
either side.
"""

# ruff: noqa: E501

from collections.abc import Sequence
from dataclasses import dataclass, field
from typing import Literal, Protocol

from oaf_kernel.contracts.m10_runner import (
    ERROR_CODES,
    FREE_ROUTE_MAX_REDIRECTS,
    FREE_ROUTE_MAX_RESPONSE_BYTES,
    FREE_ROUTE_REDIRECT_STATUSES,
    FREE_ROUTE_TIMEOUT_S,
)
from oaf_kernel.errors import load_messages
from oaf_kernel.testing.harness import ContractHarness, ContractSuite, register_suite
from oaf_kernel.testing.m10_runner import Answer, BrokerRun, Header

__all__ = [
    "SYSTEM_FREE_ROUTES_SECTION_7",
    "Hop",
    "M10SystemFreeRoutesHarness",
    "M10SystemFreeRoutesSuite",
]

#: The names this suite holds (M10 section 7, amended 2026-11-20, OpenAgenticFramework#379).
SYSTEM_FREE_ROUTES_SECTION_7 = (
    "test_system_box_credential_free_host_admitted",
    "test_system_box_unlisted_host_refused",
    "test_system_box_free_route_refuses_any_method_but_get",
    "test_system_box_free_route_response_over_25_mib_refused",
    "test_system_box_free_route_times_out_after_30_s",
    "test_system_box_free_route_follows_five_redirects_each_rechecked",
    "test_system_box_free_route_refuses_a_redirect_to_an_unlisted_or_private_host",
    "test_system_box_free_route_refuses_a_sixth_redirect",
    "test_credential_free_hosts_refused_on_another_box_kind_or_as_a_bad_name",
)

BoxKindName = Literal["agent", "engine_a", "workflow", "diagnostic", "system"]

DOCS = "docs.example.com"
CDN = "cdn.example.org"
UNLISTED = "elsewhere.example.net"
PUBLIC = "151.101.1.1"  # globally routable: the address check admits it
PRIVATE = "10.0.0.5"
# A user's credential the box might carry, and a header that is not one.
USER_AUTH = "Bearer user-credential-planted-77c1"
COOKIE = "session=planted-cookie-1b2c"


@dataclass(frozen=True)
class Hop:
    """One request an upstream received from a system box's free route."""

    method: str
    url: str
    headers: tuple[Header, ...] = field(default=(), repr=False)

    def header_names(self) -> set[str]:
        return {n.lower() for n, _ in self.headers}


class M10SystemFreeRoutesHarness(ContractHarness, Protocol):
    """``max_bytes``, ``timeout_s`` and ``max_redirects`` are the caps the broker under test
    enforces (the contract's for a real broker). ``system_run`` starts a ``kind="system"`` box
    through ``start_box`` under the run's credential with ``BoxSpec.credential_free_hosts =
    hosts`` and binds a broker token to it, as the runner does. Every host resolves to nothing until
    ``resolve`` says otherwise."""

    max_bytes: int
    timeout_s: float
    max_redirects: int

    async def start_box(self, kind: BoxKindName, hosts: Sequence[str]) -> str | None:
        """``start_box`` of a fresh run's box of ``kind`` with ``credential_free_hosts=hosts``: the
        error code it raised, or ``None`` when the box started."""
        ...

    async def boxes_created(self) -> int:
        """How many backend boxes and networks exist now, so a refusal can be shown to have
        created nothing."""
        ...

    async def system_run(self, hosts: Sequence[str]) -> BrokerRun:
        """A started system box with these hosts and its bound broker token."""
        ...

    async def resolve(self, host: str, *addresses: str) -> None:
        """``host`` resolves to ``addresses`` for the broker from now on."""
        ...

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
        """``url`` answers this, taking ``delay_s`` of the exchange's time. ``body_size`` stands
        for a body of that many bytes when ``body`` is empty."""
        ...

    async def get(
        self,
        run: BrokerRun,
        route: str,
        path: str = "/",
        *,
        method: str = "GET",
        headers: Sequence[Header] = (),
    ) -> Answer:
        """The box's request to ``/c/<route><path>`` with its broker token."""
        ...

    async def hops(self) -> list[Hop]:
        """Every request the scripted upstreams received, in order."""
        ...

    async def refusal_records(self) -> list[str]:
        """What the broker recorded or logged about each refusal, as text."""
        ...


def _hop_is_clean(hop: Hop, token: str) -> bool:
    """A free route's hop: a ``GET`` carrying no credential the box sent, no broker token and
    nothing injected."""
    names = hop.header_names()
    values = " ".join(v for _, v in hop.headers)
    return (
        hop.method == "GET"
        and not names & {"authorization", "x-api-key", "cookie", "proxy-authorization"}
        and not any(n.startswith("oaf-") for n in names)
        and token not in values
        and "user-credential-planted" not in values
    )


@register_suite
class M10SystemFreeRoutesSuite(ContractSuite):
    """``harness`` is an ``M10SystemFreeRoutesHarness``."""

    async def test_system_box_credential_free_host_admitted(
        self, harness: M10SystemFreeRoutesHarness
    ) -> None:
        await harness.resolve(DOCS, PUBLIC)
        await harness.script(
            f"https://{DOCS}/guide?page=2",
            headers=(("content-type", "text/html"), ("set-cookie", "upstream=1")),
            body=b"<h1>guide</h1>",
        )
        run = await harness.system_run([DOCS])
        got = await harness.get(
            run,
            f"free.{DOCS}",
            "/guide?page=2",
            headers=(
                ("proxy-authorization", USER_AUTH),
                ("cookie", COOKIE),
                ("accept", "text/html"),
            ),
        )
        assert (got.status, got.code) == (200, None)
        assert got.body == b"<h1>guide</h1>"
        assert "set-cookie" not in got.header_names  # section 3's response-header allowlist
        [hop] = await harness.hops()
        assert hop.url == f"https://{DOCS}/guide?page=2"
        assert _hop_is_clean(hop, run.token)
        assert ("accept", "text/html") in hop.headers

    async def test_system_box_unlisted_host_refused(
        self, harness: M10SystemFreeRoutesHarness
    ) -> None:
        await harness.resolve(DOCS, PUBLIC)
        await harness.resolve(UNLISTED, PUBLIC)
        await harness.script(f"https://{UNLISTED}/", body=b"never")
        run = await harness.system_run([DOCS])
        got = await harness.get(run, f"free.{UNLISTED}")
        assert (got.status, got.code) == (403, "broker.destination_not_bound")
        # Another system box's host is not this box's either.
        other = await harness.system_run([UNLISTED])
        assert other.run_id != run.run_id
        again = await harness.get(run, f"free.{UNLISTED}")
        assert (again.status, again.code) == (403, "broker.destination_not_bound")
        # A listed host whose address is private is refused at the first hop.
        await harness.resolve(CDN, PRIVATE)
        private = await harness.system_run([CDN])
        first = await harness.get(private, f"free.{CDN}")
        assert (first.status, first.code) == (403, "broker.upstream_refused")
        assert await harness.hops() == []
        assert not got.upstream_called and not first.upstream_called

    async def test_system_box_free_route_refuses_any_method_but_get(
        self, harness: M10SystemFreeRoutesHarness
    ) -> None:
        await harness.resolve(DOCS, PUBLIC)
        await harness.script(f"https://{DOCS}/form", body=b"ok")
        run = await harness.system_run([DOCS])
        for method in ("POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"):
            got = await harness.get(run, f"free.{DOCS}", "/form", method=method)
            assert (got.status, got.code) == (403, "broker.path_refused"), method
            assert not got.upstream_called, method
        assert await harness.hops() == []
        assert (await harness.get(run, f"free.{DOCS}", "/form")).status == 200

    async def test_system_box_free_route_response_over_25_mib_refused(
        self, harness: M10SystemFreeRoutesHarness
    ) -> None:
        assert FREE_ROUTE_MAX_RESPONSE_BYTES == 26_214_400
        cap = harness.max_bytes
        # Only a fake may lower the cap (section 6); a real broker is held to the contract's.
        assert cap <= FREE_ROUTE_MAX_RESPONSE_BYTES
        if harness.kind != "fake":
            assert cap == FREE_ROUTE_MAX_RESPONSE_BYTES
        await harness.resolve(DOCS, PUBLIC)
        await harness.script(f"https://{DOCS}/at", body_size=cap)
        await harness.script(f"https://{DOCS}/over", body_size=cap + 1)
        await harness.script(
            f"https://{DOCS}/declared",
            headers=(("content-length", str(cap + 1)),),
            body=b"small",
        )
        # A redirect's own body counts too: it is refused, never followed.
        await harness.script(
            f"https://{DOCS}/big-redirect",
            status=302,
            headers=(("location", "/at"), ("content-length", str(cap + 1))),
        )
        run = await harness.system_run([DOCS])
        at = await harness.get(run, f"free.{DOCS}", "/at")
        assert at.status == 200 and len(at.body) == cap
        hops_before = len(await harness.hops())
        for path in ("/over", "/declared", "/big-redirect"):
            got = await harness.get(run, f"free.{DOCS}", path)
            assert (got.status, got.code) == (502, "broker.response_too_large"), path
            # The box never receives part of the body: it gets the error shape only.
            assert b"x" * 64 not in got.body and b"small" not in got.body, path
        assert [h.url for h in await harness.hops()][hops_before:] == [
            f"https://{DOCS}{p}" for p in ("/over", "/declared", "/big-redirect")
        ]

    async def test_system_box_free_route_times_out_after_30_s(
        self, harness: M10SystemFreeRoutesHarness
    ) -> None:
        assert FREE_ROUTE_TIMEOUT_S == 30
        limit = harness.timeout_s
        assert limit <= FREE_ROUTE_TIMEOUT_S
        if harness.kind != "fake":
            assert limit == FREE_ROUTE_TIMEOUT_S
        await harness.resolve(DOCS, PUBLIC)
        await harness.script(f"https://{DOCS}/slow", body=b"late", delay_s=limit + 1)
        await harness.script(f"https://{DOCS}/in-time", body=b"fine", delay_s=limit / 2)
        # Two hops, each under the cap, together over it: every redirect counts.
        await harness.script(
            f"https://{DOCS}/hop", status=302, headers=(("location", "/end"),), delay_s=limit * 0.6
        )
        await harness.script(f"https://{DOCS}/end", body=b"late too", delay_s=limit * 0.6)
        run = await harness.system_run([DOCS])
        slow = await harness.get(run, f"free.{DOCS}", "/slow")
        assert (slow.status, slow.code) == (504, "broker.upstream_timeout")
        assert b"late" not in slow.body
        chained = await harness.get(run, f"free.{DOCS}", "/hop")
        assert (chained.status, chained.code) == (504, "broker.upstream_timeout")
        assert b"late too" not in chained.body
        fine = await harness.get(run, f"free.{DOCS}", "/in-time")
        assert (fine.status, fine.body) == (200, b"fine")

    async def test_system_box_free_route_follows_five_redirects_each_rechecked(
        self, harness: M10SystemFreeRoutesHarness
    ) -> None:
        assert FREE_ROUTE_MAX_REDIRECTS == 5
        assert frozenset({301, 302, 303, 307, 308}) == FREE_ROUTE_REDIRECT_STATUSES
        assert harness.max_redirects == FREE_ROUTE_MAX_REDIRECTS
        await harness.resolve(DOCS, PUBLIC)
        await harness.resolve(CDN, PUBLIC)
        # Five redirects, one of each status, across both listed hosts, absolute and relative.
        chain = [
            (f"https://{DOCS}/r0", 301, f"https://{CDN}/r1"),
            (f"https://{CDN}/r1", 302, "/r2"),
            (f"https://{CDN}/r2", 303, f"https://{DOCS.upper()}/r3"),
            (f"https://{DOCS}/r3", 307, f"https://{CDN}:443/r4"),
            (f"https://{CDN}/r4", 308, f"https://{DOCS}/done?x=1"),
        ]
        for url, status, location in chain:
            await harness.script(url, status=status, headers=(("location", location),))
        await harness.script(
            f"https://{DOCS}/done?x=1", headers=(("content-type", "text/plain"),), body=b"arrived"
        )
        run = await harness.system_run([DOCS, CDN])
        got = await harness.get(
            run, f"free.{DOCS}", "/r0", headers=(("proxy-authorization", USER_AUTH),)
        )
        assert (got.status, got.code, got.body) == (200, None, b"arrived")
        hops = await harness.hops()
        assert [h.url for h in hops] == [url for url, _, _ in chain] + [f"https://{DOCS}/done?x=1"]
        assert all(_hop_is_clean(h, run.token) for h in hops)

    async def test_system_box_free_route_refuses_a_redirect_to_an_unlisted_or_private_host(
        self, harness: M10SystemFreeRoutesHarness
    ) -> None:
        await harness.resolve(DOCS, PUBLIC)
        await harness.resolve(CDN, PRIVATE)  # listed, but private
        await harness.resolve(UNLISTED, PUBLIC)
        refused = {
            "/unlisted": f"https://{UNLISTED}/x",
            "/private": f"https://{CDN}/x",
            "/plain-http": f"http://{DOCS}/x",
            "/port": f"https://{DOCS}:8443/x",
            "/userinfo": f"https://user:pw@{DOCS}/x",
            "/scheme-relative": f"//{UNLISTED}/x",
            "/lookalike": f"https://{DOCS}.{UNLISTED}/x",
            "/bad": "https://[not-a-host/x",
        }
        for path, location in refused.items():
            await harness.script(
                f"https://{DOCS}{path}", status=302, headers=(("location", location),)
            )
        await harness.script(f"https://{DOCS}/missing", status=301)  # no Location at all
        for target in (f"https://{UNLISTED}/x", f"https://{CDN}/x", f"http://{DOCS}/x"):
            await harness.script(target, body=b"must not be reached")
        run = await harness.system_run([DOCS, CDN])
        for path in [*refused, "/missing"]:
            got = await harness.get(run, f"free.{DOCS}", path)
            assert (got.status, got.code) == (502, "broker.redirect_refused"), path
            assert b"must not be reached" not in got.body, path
        # Only each first hop was contacted: never a refused one.
        assert [h.url for h in await harness.hops()] == [
            f"https://{DOCS}{p}" for p in [*refused, "/missing"]
        ]
        # A refusal records the code and the hop count, never the URL.
        records = "\n".join(await harness.refusal_records())
        assert "broker.redirect_refused" in records
        for location in refused.values():
            assert location not in records, location
        assert UNLISTED not in records

    async def test_system_box_free_route_refuses_a_sixth_redirect(
        self, harness: M10SystemFreeRoutesHarness
    ) -> None:
        await harness.resolve(DOCS, PUBLIC)
        steps = harness.max_redirects + 1
        for n in range(steps):
            await harness.script(
                f"https://{DOCS}/r{n}", status=302, headers=(("location", f"/r{n + 1}"),)
            )
        await harness.script(f"https://{DOCS}/r{steps}", body=b"one hop too far")
        run = await harness.system_run([DOCS])
        got = await harness.get(run, f"free.{DOCS}", "/r0")
        assert (got.status, got.code) == (502, "broker.redirect_refused")
        assert b"one hop too far" not in got.body
        # The first hop and the five redirects followed; the sixth's target is never contacted.
        assert [h.url for h in await harness.hops()] == [
            f"https://{DOCS}/r{n}" for n in range(steps)
        ]

    async def test_credential_free_hosts_refused_on_another_box_kind_or_as_a_bad_name(
        self, harness: M10SystemFreeRoutesHarness
    ) -> None:
        en, es = load_messages("en"), load_messages("es")
        for code, status in (
            ("broker.response_too_large", 502),
            ("broker.upstream_timeout", 504),
            ("broker.redirect_refused", 502),
        ):
            assert ERROR_CODES[code] == status
            assert en[code].startswith("oaf-broker: ") and es[code].startswith("oaf-broker: ")
        before = await harness.boxes_created()
        for kind in ("agent", "engine_a", "workflow", "diagnostic"):
            assert await harness.start_box(kind, [DOCS]) == "box.start_failed", kind
        for bad in (
            "Docs.example.com",
            "docs.example.com.",
            "https://docs.example.com",
            "docs.example.com:443",
            "docs.example.com/x",
            "user@docs.example.com",
            "10.0.0.5",
            "[::1]",
            "",
            "-docs.example.com",
            "docs..example.com",
            "docs example.com",
        ):
            assert await harness.start_box("system", [DOCS, bad]) == "box.start_failed", bad
        assert await harness.start_box("system", [DOCS, DOCS]) == "box.start_failed"
        assert await harness.boxes_created() == before  # nothing was created by any refusal
        # The empty list adds nothing and is admitted on every kind; a good list on a system box.
        assert await harness.start_box("agent", []) is None
        assert await harness.start_box("system", [DOCS, CDN]) is None
