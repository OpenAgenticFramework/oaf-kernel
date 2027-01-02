# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""The M12 contract suite (contract section 7, phase 1) and the driver every implementation supplies.

``M12GatewaySuite`` holds the section 7 tests by their exact names. ``M12Harness`` is the driver:
it puts a gateway in front of a test application, lets the suite mount planted routers on it, and
sends requests through it. The fake supplies one over ``FakeGateway``
(``tests/contract/test_m12_fake.py``); ``oaf-api`` supplies one over the real gateway.

Every expected value here comes from the contract, never from the implementation under test: the
error texts are section 5's, the limits are section 1's numbers, the guarded operations are M01's
list. Tenants are named by short labels ("A", "B"); ``harness.tenant(label)`` is the id behind one.
"""

# ruff: noqa: E501

import asyncio
import json
from collections.abc import AsyncIterator, Mapping, Sequence
from dataclasses import dataclass
from datetime import UTC, date, datetime, timedelta
from typing import Annotated, Any, Literal, Protocol

import pytest
from fastapi import APIRouter, Depends
from pydantic import SecretStr

from oaf_kernel.context import Actor, TenantContext, current_context
from oaf_kernel.contracts.m01_identity import COOKIE_GUARDED_OPERATIONS
from oaf_kernel.contracts.m12_gateway import (
    RETRY_DELAYS,
    ApiVersionInfo,
    WebhookAttempt,
    WebhookDelivery,
    WebhookSubscription,
)
from oaf_kernel.errors import ApiError, load_messages
from oaf_kernel.events import Event
from oaf_kernel.openapi_rules import TENANT_NAMING_OPERATIONS
from oaf_kernel.testing.harness import (
    REAL_ONLY,
    ContractHarness,
    ContractSuite,
    defer,
    register_suite,
)

UI_ORIGIN = "https://ui.example.com"
OTHER_UI_ORIGIN = "https://console.example.com"
EVIL_ORIGIN = "https://evil.example"
ERROR_KEYS = {"code", "message", "message_key", "details", "request_id"}


@dataclass(frozen=True)
class Bearer:
    """A credential the gateway resolves: its bearer value and the context it resolves to."""

    value: SecretStr
    ctx: TenantContext


@dataclass(frozen=True)
class Reply:
    status: int
    headers: Mapping[str, str]  # lower-cased names
    body: Any  # parsed JSON, or the text when the body is not JSON

    def error(self) -> Mapping[str, Any]:
        assert isinstance(self.body, dict) and isinstance(self.body.get("error"), dict), self
        return self.body["error"]  # type: ignore[no-any-return]

    def code(self) -> str | None:
        if isinstance(self.body, dict) and isinstance(self.body.get("error"), dict):
            return str(self.body["error"].get("code"))
        return None


@dataclass(frozen=True)
class GateResult:
    """The outcome of a CI gate step (the ``oasdiff`` gate, the version-drop check)."""

    passed: bool
    reason: str


class M12Harness(ContractHarness, Protocol):
    """The steps ``M12GatewaySuite`` drives. Steps marked *real only* serve only ``REAL_ONLY``
    tests and are never called against the fake."""

    # seeding and control
    def tenant(self, label: str) -> str: ...
    def now(self) -> datetime: ...
    async def credential(
        self,
        tenant: str,
        kind: Literal["session", "api_key"],
        *,
        lifetime: timedelta = timedelta(minutes=15),
    ) -> Bearer: ...
    async def revoke(self, bearer: Bearer) -> None: ...
    async def record_ui_origins(self, origins: Sequence[str]) -> None: ...
    async def set_rate_limits(self, *, per_api_key: int, per_tenant: int) -> None: ...
    async def set_versions(self, versions: Sequence[ApiVersionInfo]) -> None: ...

    # the gateway
    async def mount(self, module: str, router: APIRouter, version: str = "v1") -> None: ...
    async def request(
        self,
        method: str,
        path: str,
        *,
        bearer: Bearer | None = None,
        headers: Mapping[str, str] | None = None,
        json_body: Any = None,
    ) -> Reply: ...
    def response_headers(self, version: str) -> dict[str, str]: ...
    async def stream(
        self, bearer: Bearer, source: AsyncIterator[bytes]
    ) -> AsyncIterator[bytes]: ...
    async def openapi_problems(self) -> list[str]: ...  # the CI step: check_openapi on the document

    # real only
    async def checked_in_openapi(self, version: str) -> dict[str, Any]: ...
    async def generated_openapi(self, version: str) -> dict[str, Any]: ...
    async def oasdiff_gate(
        self, released: Sequence[str], base: dict[str, Any] | None, head: dict[str, Any]
    ) -> GateResult: ...  # ``base`` None: the released document cannot be fetched
    async def version_drop_gate(
        self, versions: Sequence[ApiVersionInfo], drop: str, today: date
    ) -> GateResult: ...
    async def replica_request(
        self, replica: int, method: str, path: str, *, bearer: Bearer | None = None
    ) -> Reply: ...  # the same request through gateway instance ``replica`` (0 or 1), one database
    def guarded_operations(self) -> frozenset[str]: ...  # the set the gateway enforces


SUITE = "M12GatewaySuite"

REAL_ONLY[SUITE] = frozenset(
    {
        "test_openapi_document_matches_code",
        "test_oasdiff_fails_on_breaking_change_in_released_version",
        "test_oasdiff_fails_closed_when_base_cannot_be_fetched",
        "test_dropping_a_version_fails_before_successor_is_12_months_old",
        "test_first_release_bootstrap_skips_only_on_empty_release_list",
        "test_rate_limit_counts_shared_across_replicas",
        "test_guarded_endpoint_list_read_from_m01",
    }
)

defer(
    {
        # phase 2
        "test_stream_resume_by_last_event_id_passes_through": 2,
        # phase 5 (draft)
        "test_webhook_delivery_is_signed_and_sdk_verifies_it": 5,
        "test_webhook_retries_with_backoff_and_logs_each_attempt": 5,
        "test_webhook_resend_creates_new_attempt": 5,
        "test_webhook_signing_secret_shown_once": 5,
        "test_webhooks_pause_while_tenant_suspended": 5,
        "test_webhooks_stop_when_tenant_deleted": 5,
        "test_webhook_url_to_private_or_internal_address_refused": 5,
        "test_webhook_delivery_goes_through_egress_proxy": 5,
        "test_mcp_tool_obeys_same_permissions_as_rest": 5,
        "test_mcp_lists_only_tools_the_role_allows": 5,
        "test_mcp_api_key_and_oauth_both_authenticate": 5,
        "test_mcp_oauth_client_acts_as_user_in_chosen_workspace": 5,
        "test_mcp_actions_audited_with_source_mcp": 5,
        "test_narrow_key_scope_never_widens_role": 5,
        "test_per_key_rate_limit_setting_enforced": 5,
        "test_sdk_streams_run_events_and_resumes": 5,
        "test_sdk_errors_are_typed_from_error_shape": 5,
        # phase 6
        "test_forward_channel_runner_id_set_only_for_verified_oaf_runner": 6,
    },
    __name__,
)

# Contract M12 section 5, copied as a committed expectation: (code, status, en, es).
SECTION_5: tuple[tuple[str, int, str, str], ...] = (
    (
        "api.rate_limited",
        429,
        "Too many requests. Wait a moment and try again.",
        "Demasiadas solicitudes. Espera un momento e inténtalo de nuevo.",
    ),
    (
        "api.database_unreachable",
        503,
        "The service cannot reach its database right now. Try again shortly.",
        "El servicio no puede conectarse a su base de datos en este momento. Inténtalo de nuevo en un momento.",
    ),
    ("webhook.not_found", 404, "The webhook was not found.", "No se encontró el webhook."),
    (
        "webhook.url_invalid",
        400,
        "The webhook address is not valid.",
        "La dirección del webhook no es válida.",
    ),
    (
        "webhook.delivery_not_found",
        404,
        "The webhook delivery was not found.",
        "No se encontró el envío del webhook.",
    ),
    (
        "webhook.event_type_unknown",
        400,
        "This event type does not exist.",
        "Este tipo de evento no existe.",
    ),
    ("mcp.tool_not_found", 404, "This tool does not exist.", "Esta herramienta no existe."),
    (
        "mcp.oauth_invalid_request",
        400,
        "The sign-in request is not valid.",
        "La solicitud de inicio de sesión no es válida.",
    ),
    (
        "mcp.oauth_access_denied",
        403,
        "Sign-in was not allowed.",
        "No se permitió el inicio de sesión.",
    ),
)


# M01 section 5, the two codes M12's auth-origin check raises (2a point 5).
M01_CODES_RAISED_HERE: tuple[tuple[str, int, str, str], ...] = (
    (
        "auth.origin_refused",
        403,
        "This request did not come from an allowed address.",
        "Esta solicitud no vino de una dirección permitida.",
    ),
    (
        "auth.auth_header_required",
        403,
        "This request is missing a required header.",
        "A esta solicitud le falta un encabezado obligatorio.",
    ),
)


# --- planted routers -------------------------------------------------------------------------


def planted_router() -> APIRouter:
    """A module's router as the suite plants it: one route per behaviour under test."""
    router = APIRouter()

    @router.get("/planted/whoami", operation_id="plantedWhoAmI")
    async def whoami(ctx: Annotated[TenantContext, Depends(current_context)]) -> dict[str, str]:
        return {"tenant_id": ctx.tenant_id, "actor_id": ctx.actor.id}

    @router.get("/planted/unavailable", operation_id="plantedUnavailable")
    async def unavailable() -> None:
        raise ApiError("api.database_unreachable", status=503)

    @router.get("/planted/count", operation_id="plantedCount")
    async def count(n: int) -> dict[str, int]:
        return {"n": n}

    @router.get("/planted/crash", operation_id="plantedCrash")
    async def crash() -> None:
        raise RuntimeError("planted failure")

    return router


def guarded_router() -> APIRouter:
    """One route per M01 cookie-guarded operation, under ``/auth`` as M1 serves them."""
    router = APIRouter()
    for operation in sorted(COOKIE_GUARDED_OPERATIONS):

        async def reached(op: str = operation) -> dict[str, str]:
            return {"reached": op}

        router.add_api_route(
            f"/auth/planted/{operation}", reached, methods=["POST"], operation_id=operation
        )
    return router


async def _queue_source(queue: "asyncio.Queue[bytes | None]") -> AsyncIterator[bytes]:
    while (chunk := await queue.get()) is not None:
        yield chunk


async def _next(stream: AsyncIterator[bytes]) -> bytes | None:
    """The stream's next chunk, or None once it has closed. Bounded: a stream that neither yields
    nor closes within 2 s fails the test instead of hanging it."""
    try:
        return await asyncio.wait_for(anext(stream), timeout=2)
    except StopAsyncIteration:
        return None


def _retry_after(reply: Reply) -> int:
    value = reply.headers.get("retry-after")
    assert value is not None and value.isdigit(), reply.headers
    return int(value)


async def _assert_rate_limited(reply: Reply, scope: str) -> None:
    assert (reply.status, reply.code()) == (429, "api.rate_limited"), reply
    details = reply.error()["details"]
    assert details["scope"] == scope, details
    seconds = _retry_after(reply)
    assert 1 <= seconds <= 60 and details["retry_after_seconds"] == seconds, (seconds, details)


@register_suite
class M12GatewaySuite(ContractSuite):
    """Contract M12 section 7, phase 1 names. ``harness`` is an ``M12Harness``."""

    # --- one error shape (2a point 1) ----------------------------------------------------------

    async def test_every_error_renders_one_shape_with_request_id(self, harness: M12Harness) -> None:
        await harness.mount("planted", planted_router())
        cases = [
            ("GET", "/v1/planted/unavailable", 503, "api.database_unreachable"),
            ("GET", "/v1/planted/count?n=not-a-number", 422, "request.validation"),
            ("GET", "/v1/planted/no-such-route", 404, "request.not_found"),
            ("POST", "/v1/planted/count?n=1", 405, "request.method_not_allowed"),
            ("GET", "/v1/planted/crash", 500, "platform.internal"),
            ("GET", "/v1/planted/whoami", 401, "auth.unauthenticated"),
        ]
        for method, path, status, code in cases:
            reply = await harness.request(method, path)
            error = reply.error()
            assert (path, reply.status, error["code"]) == (path, status, code)
            assert set(error) == ERROR_KEYS, (path, set(error))
            assert error["message"] == load_messages("en")[code], path
            assert error["request_id"] and reply.headers["x-request-id"] == error["request_id"]
            echoed = await harness.request(method, path, headers={"X-Request-ID": "planted-req-7"})
            assert echoed.error()["request_id"] == "planted-req-7" == echoed.headers["x-request-id"]
        ok = await harness.request("GET", "/v1/planted/count?n=3")
        assert ok.status == 200 and ok.headers["x-request-id"]

    async def test_error_message_follows_accept_language(self, harness: M12Harness) -> None:
        await harness.mount("planted", planted_router())
        english = "The service cannot reach its database right now. Try again shortly."
        spanish = "El servicio no puede conectarse a su base de datos en este momento. Inténtalo de nuevo en un momento."
        for language, expected in (
            ("es", spanish),
            ("es-CL,es;q=0.9", spanish),
            ("en-US", english),
            ("fr", english),
            ("fr;q=1, es;q=0.5", spanish),
        ):
            reply = await harness.request(
                "GET", "/v1/planted/unavailable", headers={"Accept-Language": language}
            )
            assert (language, reply.error()["message"]) == (language, expected)
        assert (await harness.request("GET", "/v1/planted/unavailable")).error()[
            "message"
        ] == english

    # --- tenant context (2a point 2) ----------------------------------------------------------

    async def test_context_is_request_scoped_under_concurrent_tenants(
        self, harness: M12Harness
    ) -> None:
        callers = [
            await harness.credential(label, kind)
            for label in ("A", "B", "C")
            for kind in ("session", "api_key")
        ] * 2
        # Every request resolves its context only after all of them have arrived, so a context
        # kept anywhere but in the request would be read by the wrong caller.
        barrier = asyncio.Barrier(len(callers))

        async def all_arrived() -> None:
            await asyncio.wait_for(barrier.wait(), timeout=5)

        router = APIRouter()

        @router.get("/planted/late-whoami", operation_id="plantedLateWhoAmI")
        async def late_whoami(
            _: Annotated[None, Depends(all_arrived)],
            ctx: Annotated[TenantContext, Depends(current_context)],
        ) -> dict[str, str]:
            await asyncio.sleep(0)
            return {"tenant_id": ctx.tenant_id, "actor_id": ctx.actor.id}

        await harness.mount("planted", router)
        replies = await asyncio.gather(
            *(harness.request("GET", "/v1/planted/late-whoami", bearer=c) for c in callers)
        )
        for caller, reply in zip(callers, replies, strict=True):
            assert reply.status == 200, reply
            assert reply.body == {
                "tenant_id": caller.ctx.tenant_id,
                "actor_id": caller.ctx.actor.id,
            }
        assert {r.body["tenant_id"] for r in replies} == {harness.tenant(t) for t in "ABC"}

    # --- no tenant id in (2a point 3) ---------------------------------------------------------

    async def test_no_operation_names_a_tenant_unless_allowlisted(
        self, harness: M12Harness
    ) -> None:
        await harness.mount("planted", planted_router())
        assert await harness.openapi_problems() == []
        allowed = sorted(TENANT_NAMING_OPERATIONS)[0]
        router = APIRouter()

        @router.get("/planted/tenants/{tenant_id}", operation_id="plantedReadTenant")
        async def read_tenant(tenant_id: str) -> dict[str, str]:
            return {}

        @router.get("/planted/administered/{tenant_id}", operation_id=allowed)
        async def administered(tenant_id: str) -> dict[str, str]:
            return {}

        await harness.mount("tenant-naming", router)
        problems = await harness.openapi_problems()
        assert any("plantedReadTenant" in p for p in problems), problems
        assert not any(allowed in p for p in problems), problems

    async def test_buyer_id_and_workspace_id_treated_as_tenant_names(
        self, harness: M12Harness
    ) -> None:
        await harness.mount("planted", planted_router())
        assert await harness.openapi_problems() == []
        router = APIRouter()

        @router.get("/planted/buyers/{buyer_id}", operation_id="plantedReadBuyer")
        async def read_buyer(buyer_id: str) -> dict[str, str]:
            return {}

        @router.get("/planted/workspaces", operation_id="plantedListWorkspace")
        async def list_workspace(workspace_id: str) -> dict[str, str]:
            return {}

        await harness.mount("tenant-naming", router)
        problems = await harness.openapi_problems()
        for operation in ("plantedReadBuyer", "plantedListWorkspace"):
            assert any(operation in p for p in problems), (operation, problems)

    # --- drift and the oasdiff gate (real only) ----------------------------------------------

    async def test_openapi_document_matches_code(self, harness: M12Harness) -> None:
        checked_in = await harness.checked_in_openapi("v1")
        assert checked_in.get("paths"), "the checked-in document has operations"
        assert await harness.generated_openapi("v1") == checked_in

    async def test_oasdiff_fails_on_breaking_change_in_released_version(
        self, harness: M12Harness
    ) -> None:
        base = _released_document()
        additive = _released_document()
        additive["components"]["schemas"]["Item"]["properties"]["note"] = {"type": "string"}
        assert (await harness.oasdiff_gate(["v1"], base, additive)).passed
        for name, head in _breaking_variants().items():
            result = await harness.oasdiff_gate(["v1"], base, head)
            assert (name, result.passed) == (name, False), result.reason

    async def test_oasdiff_fails_closed_when_base_cannot_be_fetched(
        self, harness: M12Harness
    ) -> None:
        result = await harness.oasdiff_gate(["v1"], None, _released_document())
        assert not result.passed and result.reason

    async def test_dropping_a_version_fails_before_successor_is_12_months_old(
        self, harness: M12Harness
    ) -> None:
        versions = [
            ApiVersionInfo(
                version="v1", released_on=date(2027, 1, 1), successor_released_on=date(2028, 3, 1)
            ),
            ApiVersionInfo(version="v2", released_on=date(2028, 3, 1), successor_released_on=None),
        ]
        assert not (await harness.version_drop_gate(versions, "v1", date(2029, 2, 28))).passed
        assert (await harness.version_drop_gate(versions, "v1", date(2029, 3, 1))).passed
        assert not (await harness.version_drop_gate(versions, "v2", date(2040, 1, 1))).passed

    async def test_first_release_bootstrap_skips_only_on_empty_release_list(
        self, harness: M12Harness
    ) -> None:
        head = _released_document()
        assert (await harness.oasdiff_gate([], None, head)).passed
        assert not (await harness.oasdiff_gate(["v1"], None, head)).passed

    # --- version policy (2a point 8) ----------------------------------------------------------

    async def test_deprecated_version_sends_deprecation_headers_on_every_response(
        self, harness: M12Harness
    ) -> None:
        v1 = ApiVersionInfo(version="v1", released_on=date(2026, 1, 1), successor_released_on=None)
        await harness.set_versions([v1])
        await harness.mount("planted", planted_router(), "v1")
        assert harness.response_headers("v1") == {}
        quiet = await harness.request("GET", "/v1/planted/count?n=1")
        await harness.set_versions(
            [
                v1.model_copy(update={"successor_released_on": date(2026, 6, 1)}),
                ApiVersionInfo(
                    version="v2", released_on=date(2026, 6, 1), successor_released_on=None
                ),
            ]
        )
        await harness.mount("planted", planted_router(), "v2")
        # Ruled (M12 OQ 3): exactly RFC 9745's Deprecation, "@" and the unix seconds of the
        # successor's release, and RFC 8594's Sunset, the IMF-fixdate twelve months after it.
        deprecation = {"Deprecation": "@1780272000", "Sunset": "Tue, 01 Jun 2027 00:00:00 GMT"}
        assert harness.response_headers("v1") == deprecation
        assert harness.response_headers("v2") == {}
        assert not {name.lower() for name in deprecation} & set(quiet.headers)
        bearer = await harness.credential("A", "session")
        for path, bearer_or_none in (
            ("/planted/count?n=1", None),
            ("/planted/whoami", bearer),
            ("/planted/whoami", None),
            ("/planted/unavailable", None),
            ("/planted/count?n=x", None),
            ("/planted/no-such-route", None),
        ):
            old = await harness.request("GET", f"/v1{path}", bearer=bearer_or_none)
            for name, value in deprecation.items():
                assert (path, old.headers.get(name.lower())) == (path, value), old.status
            new = await harness.request("GET", f"/v2{path}", bearer=bearer_or_none)
            assert (path, new.status) == (path, old.status)
            # nothing else: the two versions' responses differ by exactly those two headers
            only_old = set(old.headers) - set(new.headers)
            assert (path, only_old) == (path, {"deprecation", "sunset"})
            assert not {name.lower() for name in deprecation} & set(new.headers), (
                path,
                new.headers,
            )

    # --- CORS and the auth-origin check (2a points 4, 5) --------------------------------------

    async def test_cors_allows_only_recorded_ui_origins(self, harness: M12Harness) -> None:
        await harness.record_ui_origins([UI_ORIGIN, OTHER_UI_ORIGIN])
        await harness.mount("planted", planted_router())
        for origin in (UI_ORIGIN, OTHER_UI_ORIGIN):
            reply = await _preflight(harness, "/v1/planted/whoami", origin)
            assert reply.headers.get("access-control-allow-origin") == origin, reply.headers
            allowed = {
                h.strip().lower()
                for h in reply.headers.get("access-control-allow-headers", "").split(",")
            }
            assert allowed >= {h.lower() for h in _CORS_HEADERS}, allowed
            simple = await harness.request(
                "GET", "/v1/planted/count?n=1", headers={"Origin": origin}
            )
            assert simple.headers.get("access-control-allow-origin") == origin
            exposed = {
                h.strip().lower()
                for h in simple.headers.get("access-control-expose-headers", "").split(",")
            }
            # A UI on another origin reads ETag to send it back as If-Match on its next write.
            assert exposed == {h.lower() for h in _CORS_EXPOSED}, exposed
        for origin in (EVIL_ORIGIN, "https://ui.example.com.evil.example", "null", "*"):
            reply = await _preflight(harness, "/v1/planted/whoami", origin)
            assert "access-control-allow-origin" not in reply.headers, (origin, reply.headers)
            simple = await harness.request(
                "GET", "/v1/planted/count?n=1", headers={"Origin": origin}
            )
            assert "access-control-allow-origin" not in simple.headers, (origin, simple.headers)
            assert "access-control-expose-headers" not in simple.headers, (origin, simple.headers)

    async def test_credentials_allowed_only_on_auth_paths(self, harness: M12Harness) -> None:
        await harness.record_ui_origins([UI_ORIGIN])
        await harness.mount("planted", planted_router())
        await harness.mount("identity", guarded_router())
        auth_path = "/v1/auth/planted/loginWithPassword"
        reply = await _preflight(harness, auth_path, UI_ORIGIN, method="POST")
        assert reply.headers.get("access-control-allow-credentials") == "true", reply.headers
        call = await harness.request("POST", auth_path, headers=_guard_headers(UI_ORIGIN, "1"))
        assert call.status == 200 and call.headers.get("access-control-allow-credentials") == "true"
        for path in ("/v1/planted/whoami", "/v1/planted/count?n=1"):
            reply = await _preflight(harness, path, UI_ORIGIN)
            assert reply.headers.get("access-control-allow-origin") == UI_ORIGIN
            assert "access-control-allow-credentials" not in reply.headers, (path, reply.headers)
            call = await harness.request("GET", path, headers={"Origin": UI_ORIGIN})
            assert "access-control-allow-credentials" not in call.headers, (path, call.headers)

    async def test_auth_cookie_endpoint_refuses_wrong_origin(self, harness: M12Harness) -> None:
        await harness.record_ui_origins([UI_ORIGIN])
        await harness.mount("identity", guarded_router())
        assert len(COOKIE_GUARDED_OPERATIONS) == 9
        for operation in sorted(COOKIE_GUARDED_OPERATIONS):
            path = f"/v1/auth/planted/{operation}"
            passed = await harness.request("POST", path, headers=_guard_headers(UI_ORIGIN, "1"))
            assert (operation, passed.status, passed.body) == (
                operation,
                200,
                {"reached": operation},
            )
            for origin in (
                EVIL_ORIGIN,
                "https://ui.example.com:8443",
                "http://ui.example.com",
                None,
            ):
                reply = await harness.request("POST", path, headers=_guard_headers(origin, "1"))
                assert (operation, origin, reply.status, reply.code()) == (
                    operation,
                    origin,
                    403,
                    "auth.origin_refused",
                )

    async def test_auth_cookie_endpoint_refuses_missing_x_oaf_auth(
        self, harness: M12Harness
    ) -> None:
        await harness.record_ui_origins([UI_ORIGIN])
        await harness.mount("identity", guarded_router())
        assert len(COOKIE_GUARDED_OPERATIONS) == 9
        for operation in sorted(COOKIE_GUARDED_OPERATIONS):
            path = f"/v1/auth/planted/{operation}"
            passed = await harness.request("POST", path, headers=_guard_headers(UI_ORIGIN, "1"))
            assert (operation, passed.status, passed.body) == (
                operation,
                200,
                {"reached": operation},
            )
            for value in (None, "", "0", "true"):
                reply = await harness.request(
                    "POST", path, headers=_guard_headers(UI_ORIGIN, value)
                )
                assert (operation, value, reply.status, reply.code()) == (
                    operation,
                    value,
                    403,
                    "auth.auth_header_required",
                )

    async def test_guarded_endpoint_list_read_from_m01(self, harness: M12Harness) -> None:
        assert harness.guarded_operations() is COOKIE_GUARDED_OPERATIONS

    # --- rate limits (2a point 6) -------------------------------------------------------------

    async def test_rate_limit_per_api_key_returns_429_with_retry_after(
        self, harness: M12Harness
    ) -> None:
        await harness.set_rate_limits(per_api_key=3, per_tenant=50)
        await harness.mount("planted", planted_router())
        key, sibling = (
            await harness.credential("A", "api_key"),
            await harness.credential("A", "api_key"),
        )
        elsewhere = await harness.credential("B", "api_key")
        for _ in range(3):
            assert (await _whoami(harness, key)).status == 200
        await _assert_rate_limited(await _whoami(harness, key), "api_key")
        assert (await _whoami(harness, sibling)).status == 200  # the key's limit, not the tenant's
        assert (await _whoami(harness, elsewhere)).status == 200
        await harness.advance(timedelta(seconds=60))
        assert (await _whoami(harness, key)).status == 200  # a new one-minute window

    async def test_rate_limit_per_tenant_returns_429_with_retry_after(
        self, harness: M12Harness
    ) -> None:
        await harness.set_rate_limits(per_api_key=50, per_tenant=4)
        await harness.mount("planted", planted_router())
        session, key = (
            await harness.credential("A", "session"),
            await harness.credential("A", "api_key"),
        )
        later_key, later_session = (
            await harness.credential("A", "api_key"),
            await harness.credential("A", "session"),
        )
        elsewhere = await harness.credential("B", "session")
        for caller in (session, key, session, key):
            assert (await _whoami(harness, caller)).status == 200
        await _assert_rate_limited(await _whoami(harness, later_key), "tenant")
        await _assert_rate_limited(await _whoami(harness, later_session), "tenant")
        assert (await _whoami(harness, elsewhere)).status == 200
        await harness.advance(timedelta(seconds=60))
        assert (await _whoami(harness, later_session)).status == 200

    async def test_rate_limit_counts_shared_across_replicas(self, harness: M12Harness) -> None:
        await harness.set_rate_limits(per_api_key=4, per_tenant=50)
        key = await harness.credential("A", "api_key")
        for replica in (0, 1, 0, 1):
            reply = await harness.replica_request(replica, "GET", "/v1/planted/whoami", bearer=key)
            assert reply.status == 200, (replica, reply)
        for replica in (0, 1):
            reply = await harness.replica_request(replica, "GET", "/v1/planted/whoami", bearer=key)
            await _assert_rate_limited(reply, "api_key")

    async def test_rate_limit_defaults_300_per_key_and_1200_per_tenant(
        self, harness: M12Harness
    ) -> None:
        await harness.mount("planted", planted_router())
        key = await harness.credential("A", "api_key")
        for n in range(300):
            assert (n, (await _whoami(harness, key)).status) == (n, 200)
        await _assert_rate_limited(await _whoami(harness, key), "api_key")
        # Sessions count toward the tenant limit only: one session reaches 1,200, not 300.
        session = await harness.credential("B", "session")
        for n in range(1200):
            assert (n, (await _whoami(harness, session)).status) == (n, 200)
        await _assert_rate_limited(await _whoami(harness, session), "tenant")

    # --- streams (2a point 7) -----------------------------------------------------------------

    async def test_stream_closes_at_token_expiry(self, harness: M12Harness) -> None:
        short = await harness.credential("A", "session", lifetime=timedelta(minutes=15))
        long = await harness.credential("A", "session", lifetime=timedelta(hours=1))
        queues: list[asyncio.Queue[bytes | None]] = [asyncio.Queue(), asyncio.Queue()]
        guarded = [
            await harness.stream(bearer, _queue_source(q))
            for bearer, q in zip((short, long), queues, strict=True)
        ]
        for q in queues:
            q.put_nowait(b"one")
        assert [await _next(s) for s in guarded] == [b"one", b"one"]
        await harness.advance(timedelta(minutes=15) - timedelta(seconds=1))
        for q in queues:
            q.put_nowait(b"two")
        assert [await _next(s) for s in guarded] == [b"two", b"two"]
        await harness.advance(timedelta(seconds=1))
        assert await _next(guarded[0]) is None  # closed with nothing more sent
        queues[1].put_nowait(b"three")
        assert await _next(guarded[1]) == b"three"

    async def test_stream_closes_within_5s_of_revocation(self, harness: M12Harness) -> None:
        revoked = await harness.credential("A", "session", lifetime=timedelta(hours=1))
        kept = await harness.credential("A", "session", lifetime=timedelta(hours=1))
        queues: list[asyncio.Queue[bytes | None]] = [asyncio.Queue(), asyncio.Queue()]
        guarded = [
            await harness.stream(bearer, _queue_source(q))
            for bearer, q in zip((revoked, kept), queues, strict=True)
        ]
        for q in queues:
            q.put_nowait(b"one")
        assert [await _next(s) for s in guarded] == [b"one", b"one"]
        await harness.revoke(revoked)
        await harness.advance(timedelta(seconds=5))
        assert await _next(guarded[0]) is None
        queues[1].put_nowait(b"two")
        assert await _next(guarded[1]) == b"two"

    # --- M12's own operations ----------------------------------------------------------------

    async def test_health_needs_no_credential_and_returns_no_tenant_data(
        self, harness: M12Harness
    ) -> None:
        await harness.mount("planted", planted_router())
        assert (await harness.request("GET", "/v1/planted/whoami")).code() == "auth.unauthenticated"
        bearer = await harness.credential("A", "api_key")
        for with_bearer in (None, bearer):
            reply = await harness.request("GET", "/v1/health", bearer=with_bearer)
            assert reply.status == 200, reply
            assert set(reply.body) == {"status", "version"} and reply.body["status"] == "ok"
            text = json.dumps(reply.body)
            for value in (bearer.ctx.tenant_id, bearer.ctx.actor.id, harness.tenant("A")):
                assert value not in text

    async def test_every_error_code_has_en_and_es(self, harness: M12Harness) -> None:
        """Each code as the gateway serves it: its status, and the contract's text in each
        language (the catalogue the gateway renders from is checked through what it renders)."""
        expected = [*SECTION_5, *M01_CODES_RAISED_HERE]
        assert len({row[0] for row in expected}) == len(expected) == 11
        router = APIRouter()
        for n, (code, status, _, _) in enumerate(expected):

            async def raising(code: str = code, status: int = status) -> None:
                raise ApiError(code, status=status)

            router.add_api_route(f"/planted/raise/{n}", raising, methods=["GET"])
        await harness.mount("planted", router)
        for n, (code, status, english, spanish) in enumerate(expected):
            for language, text in (("en", english), ("es", spanish)):
                reply = await harness.request(
                    "GET", f"/v1/planted/raise/{n}", headers={"Accept-Language": language}
                )
                assert (code, language, reply.status, reply.code(), reply.error()["message"]) == (
                    code,
                    language,
                    status,
                    code,
                    text,
                )


# Written out rather than imported, so a change to the kernel's constant cannot move both sides.
_CORS_HEADERS = (
    "Authorization",
    "Content-Type",
    "Idempotency-Key",
    "If-Match",
    "Last-Event-ID",
    "X-OAF-Auth",
    "traceparent",
)
_CORS_EXPOSED = ("Deprecation", "ETag", "Retry-After", "Sunset", "X-Request-ID")


def _guard_headers(origin: str | None, x_oaf_auth: str | None) -> dict[str, str]:
    headers: dict[str, str] = {}
    if origin is not None:
        headers["Origin"] = origin
    if x_oaf_auth is not None:
        headers["X-OAF-Auth"] = x_oaf_auth
    return headers


async def _preflight(harness: M12Harness, path: str, origin: str, method: str = "GET") -> Reply:
    return await harness.request(
        "OPTIONS",
        path,
        headers={
            "Origin": origin,
            "Access-Control-Request-Method": method,
            "Access-Control-Request-Headers": ", ".join(h.lower() for h in _CORS_HEADERS),
        },
    )


async def _whoami(harness: M12Harness, bearer: Bearer) -> Reply:
    return await harness.request("GET", "/v1/planted/whoami", bearer=bearer)


def _released_document() -> dict[str, Any]:
    """A planted released document: one operation reading and one writing an ``Item``."""
    return {
        "openapi": "3.1.0",
        "info": {"title": "planted", "version": "1.0.0"},
        "paths": {
            "/v1/items/{item_id}": {
                "get": {
                    "operationId": "plantedGetItem",
                    "parameters": [
                        {
                            "name": "item_id",
                            "in": "path",
                            "required": True,
                            "schema": {"type": "string"},
                        }
                    ],
                    "responses": {
                        "200": {
                            "description": "ok",
                            "content": {
                                "application/json": {
                                    "schema": {"$ref": "#/components/schemas/Item"}
                                }
                            },
                        }
                    },
                }
            },
            "/v1/items": {
                "post": {
                    "operationId": "plantedCreateItem",
                    "requestBody": {
                        "required": True,
                        "content": {
                            "application/json": {"schema": {"$ref": "#/components/schemas/ItemIn"}}
                        },
                    },
                    "responses": {
                        "201": {
                            "description": "created",
                            "content": {
                                "application/json": {
                                    "schema": {"$ref": "#/components/schemas/Item"}
                                }
                            },
                        }
                    },
                }
            },
        },
        "components": {
            "schemas": {
                "Item": {
                    "type": "object",
                    "required": ["id", "name", "size"],
                    "properties": {
                        "id": {"type": "string"},
                        "name": {"type": "string"},
                        "size": {"type": "number"},
                    },
                },
                "ItemIn": {
                    "type": "object",
                    "required": ["name"],
                    "properties": {"name": {"type": "string"}, "size": {"type": "number"}},
                },
            }
        },
    }


def _breaking_variants() -> dict[str, dict[str, Any]]:
    """ADR 0011's three planted breaking changes: a removed field, a new required field, a narrowed type."""
    removed = _released_document()
    item = removed["components"]["schemas"]["Item"]
    del item["properties"]["size"]
    item["required"] = ["id", "name"]
    required = _released_document()
    required["components"]["schemas"]["ItemIn"]["required"] = ["name", "size"]
    narrowed = _released_document()
    narrowed["components"]["schemas"]["ItemIn"]["properties"]["size"] = {"type": "integer"}
    return {"removed_field": removed, "new_required_field": required, "narrowed_type": narrowed}


class WebhookTestTarget(Protocol):
    """What a suite needs of an ``OutboundWebhooks`` to test it, fake or real.

    Deliberately small. ``fail_target`` and ``advance`` are the only two affordances that are not
    reads: a suite has to be able to say "this endpoint refuses" and "time passed" without owning a
    transport or a clock, and everything else it needs it can look up in the log the contract
    already promises.
    """

    async def deliver(self, event: Event) -> None: ...

    async def resend(self, ctx: TenantContext, delivery_id: str) -> WebhookDelivery: ...

    def subscribe(
        self, tenant_id: str, url: str, event_types: Sequence[str]
    ) -> WebhookSubscription: ...

    def fail_target(self, url: str, times: int, *, status: int | None = 500) -> None: ...

    def subscriptions(self) -> list[WebhookSubscription]: ...

    def signature(self, delivery_id: str) -> str: ...

    def advance(self, delta: timedelta) -> None: ...

    def delivery(self, delivery_id: str) -> WebhookDelivery: ...

    def deliveries(self) -> list[WebhookDelivery]: ...

    def attempts(self, delivery_id: str) -> list[WebhookAttempt]: ...

    def subscription(self, subscription_id: str) -> WebhookSubscription: ...

    def sent_body(self, delivery_id: str) -> dict[str, Any]: ...


class M12WebhooksHarness(ContractHarness, Protocol):
    webhooks: WebhookTestTarget


def _run_event(event_id: str, tenant: str = "A", **payload: Any) -> Event:
    return Event(
        id=event_id,
        tenant_id=tenant,
        type="run.run.succeeded",
        time=datetime(2027, 1, 1, tzinfo=UTC),
        actor=Actor(kind="job", id="job_1"),
        payload={"run_id": "run_1", **payload},
    )


@register_suite
class M12OutboundWebhooksSuite(ContractSuite):
    """Section 2b, outbound webhooks: what a subscriber is told and how often."""

    async def test_subscribing_to_an_unlisted_event_type_is_refused_at_subscribe_time(
        self, harness: M12WebhooksHarness
    ) -> None:
        """Refused when subscribing, not ignored when delivering.

        The distinction is the whole reason the contract names it: a subscription that never fires
        looks exactly like a platform that never delivers, and only one of those is the tenant's
        mistake to fix.
        """
        with pytest.raises(ApiError) as caught:
            harness.webhooks.subscribe("A", "https://a.test/h", ["run.run.started"])
        assert caught.value.code == "webhook.event_type_unknown"
        assert caught.value.status == 400
        assert harness.webhooks.deliveries() == []

        ok = harness.webhooks.subscribe("A", "https://a.test/h", ["run.run.succeeded"])
        assert ok.event_types == ["run.run.succeeded"]

        # Read the store, rather than infer from a delivery that did not happen. Delivering the
        # refused type proves nothing: an implementation that stores the row AND filters unlisted
        # types at delivery passes that check while having persisted exactly what it refused.
        assert [sub.id for sub in harness.webhooks.subscriptions()] == [ok.id]

    async def test_one_event_produces_one_delivery_per_subscription_however_often_the_consumer_runs(
        self, harness: M12WebhooksHarness
    ) -> None:
        """Two subscriptions, one event, two deliveries; and the loop run again adds none.

        The real table is unique on ``(subscription_id, emitter, event_id, resend_of)`` with
        ``NULLS NOT DISTINCT`` precisely so that a consumer loop which reads the same event twice
        cannot double-deliver. A suite that only ran the loop once would pass without that.
        """
        a = harness.webhooks.subscribe("A", "https://a.test/h", ["run.run.succeeded"])
        b = harness.webhooks.subscribe("A", "https://b.test/h", ["run.run.succeeded"])
        event = _run_event("7")

        await harness.webhooks.deliver(event)
        first = {d.subscription_id for d in harness.webhooks.deliveries()}
        assert first == {a.id, b.id}

        await harness.webhooks.deliver(event)
        await harness.webhooks.deliver(event)
        assert len(harness.webhooks.deliveries()) == 2

        # A different event must still fan out to both. Without this, an implementation that
        # delivered one event per subscription ever and suppressed the rest would pass.
        await harness.webhooks.deliver(_run_event("8"))
        assert len(harness.webhooks.deliveries()) == 4
        assert sorted(d.subscription_id for d in harness.webhooks.deliveries()) == sorted(
            [a.id, a.id, b.id, b.id]
        )

    async def test_webhook_body_carries_no_event_data_fields(
        self, harness: M12WebhooksHarness
    ) -> None:
        """The body names the run; it does not carry the run's output.

        A subscriber is outside the platform and the run's data is the tenant's, so the body is the
        curated payload and the subscriber fetches what its own credential allows. The planted
        field here is one a reader that returned payload bodies would leak.
        """
        sub = harness.webhooks.subscribe("A", "https://a.test/h", ["run.run.succeeded"])
        await harness.webhooks.deliver(
            _run_event("7", output="SECRET", log_line="also secret", tool_arguments={"k": "v"})
        )
        # Read after the send, not while queued: an implementation that stores a curated body and
        # transmits the original event would satisfy a check made before anything was sent.
        harness.webhooks.advance(timedelta(0))
        (delivery,) = [d for d in harness.webhooks.deliveries() if d.subscription_id == sub.id]
        assert delivery.status == "delivered"
        body = harness.webhooks.sent_body(delivery.id)

        # The whole key set, not an enumeration of forbidden names: a field leaked under a name
        # nobody thought to forbid is exactly what a deny-list cannot see.
        assert set(body) == {"type", "event_id", "occurred_at", "tenant_id", "run_id"}
        assert body["type"] == "run.run.succeeded"
        assert body["event_id"] == "7"
        assert body["tenant_id"] == "A"
        assert body["run_id"] == "run_1"
        assert body["occurred_at"] == "2027-01-01T00:00:00+00:00"
        assert "SECRET" not in json.dumps(body)

    async def test_webhook_410_drops_and_deactivates_without_retrying(
        self, harness: M12WebhooksHarness
    ) -> None:
        """410 is the target saying the endpoint is gone: stop, and stop the subscription too.

        Checked against a 500 on an identical subscription in the same run, because a suite that
        only asserted the 410 case would pass against an implementation that gave up on everything.
        """
        gone = harness.webhooks.subscribe("A", "https://gone.test/h", ["run.run.succeeded"])
        busy = harness.webhooks.subscribe("A", "https://busy.test/h", ["run.run.succeeded"])
        harness.webhooks.fail_target("https://gone.test/h", 99, status=410)
        harness.webhooks.fail_target("https://busy.test/h", 99, status=500)

        await harness.webhooks.deliver(_run_event("7"))
        harness.webhooks.advance(timedelta(0))

        (dropped,) = [d for d in harness.webhooks.deliveries() if d.subscription_id == gone.id]
        assert dropped.status == "dropped"
        assert dropped.attempt_count == 1, "410 must not be retried"
        assert [(a.response_code, a.outcome) for a in harness.webhooks.attempts(dropped.id)] == [
            (410, "dropped")
        ], "the recorded code must be the 410 it was told, not a generic one"
        assert dropped.next_attempt_at is None, "a dropped delivery must not be scheduled again"
        assert harness.webhooks.subscription(gone.id).active is False

        # The 500 control says the implementation retries SOMETHING, so that "dropped after one
        # attempt" is a decision about 410 rather than about every failure. Its attempt count and
        # scheduled retry are both asserted: a delivery left queued with no attempt and no next
        # time would otherwise satisfy a bare status check.
        (retrying,) = [d for d in harness.webhooks.deliveries() if d.subscription_id == busy.id]
        assert retrying.status == "queued"
        assert retrying.attempt_count == 1
        assert [a.outcome for a in harness.webhooks.attempts(retrying.id)] == ["retrying"]
        assert retrying.next_attempt_at is not None
        assert harness.webhooks.subscription(busy.id).active is True

        # The 410 stays dropped past every delay in the schedule, not just past this instant.
        # The 500 must meanwhile go on attempting: a scheduled retry that never runs would satisfy
        # every assertion above, and an implementation that never retries anything would pass.
        harness.webhooks.advance(timedelta(days=2))
        assert harness.webhooks.delivery(dropped.id).attempt_count == 1
        assert harness.webhooks.delivery(dropped.id).status == "dropped"
        assert harness.webhooks.delivery(retrying.id).attempt_count > 1, "a retry must happen"
        # And the first gap is the contract's first delay, so "it retries" cannot be satisfied by
        # an implementation that retries immediately or on a schedule of its own choosing. The
        # whole schedule is checked against the fake; section 7 names no test for it here.
        busy_attempts = harness.webhooks.attempts(retrying.id)
        assert busy_attempts[1].started_at - busy_attempts[0].started_at == RETRY_DELAYS[0]
