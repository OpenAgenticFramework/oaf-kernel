# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""OpenTelemetry (M13 section 2, the OpenTelemetry rule; ADR 0020 point 6).

Spans, metrics and logs carry ids, timings and counts only, under the kernel's attribute keys. Each
test builds the same pipeline ``setup_telemetry`` installs (``build_telemetry``), with in-memory
exporters in place of OTLP ones.
"""

import logging
import time
from collections.abc import AsyncIterator, Iterator
from typing import Any, Protocol

import httpx
import pytest
from fastapi import FastAPI
from opentelemetry import trace
from opentelemetry.sdk.logs.export import InMemoryLogRecordExporter
from opentelemetry.sdk.metrics.export import InMemoryMetricReader
from opentelemetry.sdk.trace import ReadableSpan
from opentelemetry.sdk.trace.export.in_memory_span_exporter import InMemorySpanExporter
from opentelemetry.trace import Link, StatusCode, Tracer
from pydantic import BaseModel, SecretStr, ValidationError
from sqlalchemy.ext.asyncio import AsyncConnection, AsyncEngine

from oaf_kernel.db import create_engine
from oaf_kernel.errors import install_error_handler
from oaf_kernel.internal import (
    ForwardedCall,
    call_traceparent,
    contract,
    internal_client,
    mount_internal,
    operation,
)
from oaf_kernel.logmask import MaskingFilter
from oaf_kernel.telemetry import (
    ALLOWED_ATTRIBUTES,
    DROPPED_ATTRIBUTES_METRIC,
    METRIC_NAMES,
    TelemetryProviders,
    TelemetrySettings,
    build_telemetry,
    setup_telemetry,
)

PLANTED_HASH = "5" * 64  # a credential hash, planted: sha256 hex shape, no real credential


class Pipeline:
    def __init__(self, masking: MaskingFilter) -> None:
        self.spans = InMemorySpanExporter()
        self.metrics = InMemoryMetricReader()
        self.logs = InMemoryLogRecordExporter()
        self.masking = masking
        self.providers: TelemetryProviders = build_telemetry(
            "oaf-test",
            span_exporter=self.spans,
            metric_reader=self.metrics,
            log_exporter=self.logs,
            service_version="0.0.0-test",
            masking=masking,
            batch=False,
        )
        self.tracer: Tracer = self.providers.tracer_provider.get_tracer("test")

    @property
    def finished(self) -> tuple[ReadableSpan, ...]:
        return self.spans.get_finished_spans()

    def metric_points(self) -> dict[str, list[Any]]:
        data = self.metrics.get_metrics_data()
        out: dict[str, list[Any]] = {}
        if data is None:
            return out
        for rm in data.resource_metrics:
            for sm in rm.scope_metrics:
                for m in sm.metrics:
                    out.setdefault(m.name, []).extend(m.data.data_points)
        return out

    def dropped_count(self) -> int:
        return sum(p.value for p in self.metric_points().get(DROPPED_ATTRIBUTES_METRIC, []))

    def shutdown(self) -> None:
        self.providers.shutdown()


@pytest.fixture
def masking() -> MaskingFilter:
    return MaskingFilter()


@pytest.fixture
def pipeline(masking: MaskingFilter) -> Iterator[Pipeline]:
    p = Pipeline(masking)
    try:
        yield p
    finally:
        p.shutdown()


@pytest.fixture
def span_exporter(pipeline: Pipeline) -> Pipeline:
    return pipeline


@pytest.fixture
def tracer(pipeline: Pipeline) -> Tracer:
    return pipeline.tracer


def test_allowed_attributes_are_the_seventeen_of_the_contract():
    assert ALLOWED_ATTRIBUTES == frozenset(
        {
            "service.name",
            "service.version",
            "oaf.request_id",
            "oaf.run_id",
            "oaf.box_id",
            "oaf.trigger_id",
            "oaf.operation_id",
            "oaf.module",
            "oaf.status",
            "oaf.error_code",
            "oaf.duration_ms",
            "oaf.count",
            "oaf.queue",
            "http.request.method",
            "http.route",
            "http.response.status_code",
            "db.system",
        }
    )


def test_metric_names_are_the_list_of_m13_section_8():
    assert METRIC_NAMES == frozenset(
        {
            "oaf.http.server.duration",
            "oaf.internal.call.duration",
            "oaf.telemetry.dropped_attributes",
            "oaf.audit.write_failed",
            "oaf.runs.started",
            "oaf.runs.ended",
            "oaf.runs.queue_depth",
            "oaf.runs.queue_oldest_wait",
            "oaf.runs.claim.duration",
            "oaf.run_events.latency",
            "oaf.run_events.notify_batches",
            "oaf.sse.subscribers",
            "oaf.ledger.outcome_unknown",
            "oaf.pending_actions.open",
            "oaf.boxes.running",
            "oaf.boxes.start.duration",
            "oaf.boxes.lost",
            "oaf.boxes.swept",
            "oaf.broker.added_latency",
            "oaf.broker.refusals",
            "oaf.proxy_fetch.requests",
            "oaf.triggers.firings",
            "oaf.webhooks.received",
            "oaf.watchers.polls",
            "oaf.files.bytes",
            "oaf.files.transfer.duration",
            "oaf.alerts.raised",
            "oaf.email.sent",
        }
    )
    assert DROPPED_ATTRIBUTES_METRIC == "oaf.telemetry.dropped_attributes"


def test_telemetry_attributes_within_allow_list(span_exporter: Pipeline, tracer: Tracer):
    with tracer.start_as_current_span("x") as s:
        s.set_attribute("oaf.run_id", "run_1")
        s.set_attribute("input", "planted-tenant-text")
    attrs = span_exporter.finished[0].attributes
    assert attrs is not None
    assert "input" not in attrs and set(attrs) <= ALLOWED_ATTRIBUTES
    assert attrs["oaf.run_id"] == "run_1"
    assert "planted-tenant-text" not in repr(span_exporter.finished[0].to_json())


def test_a_dropped_attribute_is_counted(span_exporter: Pipeline, tracer: Tracer):
    with tracer.start_as_current_span("x", attributes={"prompt": "p", "oaf.count": 3}) as s:
        s.set_attribute("output", "o")
        s.add_event("e", {"item": "i", "oaf.status": "ok"})
    span = span_exporter.finished[0]
    assert dict(span.attributes or {}) == {"oaf.count": 3}
    assert [dict(e.attributes or {}) for e in span.events] == [{"oaf.status": "ok"}]
    assert span_exporter.dropped_count() == 3
    points = span_exporter.metric_points()[DROPPED_ATTRIBUTES_METRIC]
    assert all(set(p.attributes) <= {"oaf.module"} for p in points)


def test_attributes_set_at_start_and_on_links_are_filtered_too(
    span_exporter: Pipeline, tracer: Tracer
):
    with tracer.start_as_current_span("parent") as parent:
        ctx = parent.get_span_context()

    with tracer.start_as_current_span("child", links=[Link(ctx, {"name": "n", "oaf.count": 1})]):
        pass
    child = next(s for s in span_exporter.finished if s.name == "child")
    assert [dict(link.attributes or {}) for link in child.links] == [{"oaf.count": 1}]


def test_an_exception_reaches_a_span_as_its_status_only(span_exporter: Pipeline, tracer: Tracer):
    with pytest.raises(ValueError):
        with tracer.start_as_current_span("x"):
            raise ValueError("planted-tenant-text")
    span = span_exporter.finished[0]
    assert span.status.status_code is StatusCode.ERROR
    assert "planted-tenant-text" not in span.to_json()


def test_resource_carries_only_allowed_keys(span_exporter: Pipeline, tracer: Tracer):
    with tracer.start_as_current_span("x"):
        pass
    resource = dict(span_exporter.finished[0].resource.attributes)
    assert resource == {"service.name": "oaf-test", "service.version": "0.0.0-test"}


def test_credential_hash_never_reaches_a_span(
    span_exporter: Pipeline, tracer: Tracer, masking: MaskingFilter
):
    with masking.hold(PLANTED_HASH):
        with tracer.start_as_current_span(f"lookup {PLANTED_HASH}") as s:
            s.set_attribute("credential_hash", PLANTED_HASH)  # not an allowed key: dropped
            s.set_attribute("oaf.request_id", f"req-{PLANTED_HASH}")  # allowed key: masked
            s.set_attribute("oaf.status", [PLANTED_HASH, "ok"])
            s.add_event(f"e {PLANTED_HASH}", {"oaf.error_code": PLANTED_HASH})
            s.set_status(StatusCode.ERROR, f"bad {PLANTED_HASH}")
    span = span_exporter.finished[0]
    assert PLANTED_HASH not in span.to_json()
    assert set(span.attributes or {}) <= ALLOWED_ATTRIBUTES


def test_log_records_are_masked_and_carry_only_allowed_attributes(
    pipeline: Pipeline, masking: MaskingFilter
):
    logger = logging.getLogger("oaf.test.telemetry")
    logger.setLevel(logging.INFO)
    logger.propagate = False
    logger.addHandler(pipeline.providers.log_handler)
    try:
        with masking.hold(PLANTED_HASH):
            logger.info(
                "credential %s refused", PLANTED_HASH, extra={"oaf.run_id": "run_1", "input": "i"}
            )
    finally:
        logger.removeHandler(pipeline.providers.log_handler)
    (record,) = pipeline.logs.get_finished_logs()
    assert PLANTED_HASH not in str(record.log_record.body)
    attrs = dict(record.log_record.attributes or {})
    assert set(attrs) <= ALLOWED_ATTRIBUTES and attrs.get("oaf.run_id") == "run_1"
    assert dict(record.resource.attributes) == {
        "service.name": "oaf-test",
        "service.version": "0.0.0-test",
    }


def test_metric_attributes_outside_the_allow_list_are_dropped(pipeline: Pipeline):
    meter = pipeline.providers.meter_provider.get_meter("test")
    counter = meter.create_counter("oaf.runs.started")
    histogram = meter.create_histogram("oaf.runs.claim.duration")
    # Inside a sampled span, where an exemplar would keep the keys the view filtered out.
    with pipeline.tracer.start_as_current_span("x"):
        counter.add(1, {"oaf.status": "agent", "tenant_name": "planted-tenant-text"})
        histogram.record(5, {"tenant_name": "planted-tenant-text"})
    points = pipeline.metric_points()
    (point,) = points["oaf.runs.started"]
    assert dict(point.attributes) == {"oaf.status": "agent"}
    for p in points["oaf.runs.started"] + points["oaf.runs.claim.duration"]:
        assert "planted-tenant-text" not in repr(p)
        assert not getattr(p, "exemplars", None)


def test_a_plain_log_line_counts_no_dropped_attribute(pipeline: Pipeline):
    logger = logging.getLogger("oaf.test.telemetry.plain")
    logger.addHandler(pipeline.providers.log_handler)
    try:
        logger.warning("plain")
        try:
            raise ValueError("planted-tenant-text")
        except ValueError:
            logger.exception("failed")
    finally:
        logger.removeHandler(pipeline.providers.log_handler)
    records = pipeline.logs.get_finished_logs()
    assert len(records) == 2
    for r in records:
        assert set(r.log_record.attributes or {}) <= ALLOWED_ATTRIBUTES
    assert pipeline.dropped_count() == 0


def test_a_log_record_keeps_its_time_level_logger_and_span(pipeline: Pipeline):
    logger = logging.getLogger("oaf.test.telemetry.fields")
    logger.setLevel(logging.DEBUG)
    logger.propagate = False
    logger.addHandler(pipeline.providers.log_handler)
    levels = {5: 0, 10: 5, 12: 7, 19: 8, 20: 9, 30: 13, 40: 17, 45: 20, 50: 21, 60: 24}
    try:
        with pipeline.tracer.start_as_current_span("x") as span:
            logger.warning("%d of %d", 1, 2)
        logger.critical("stop")
        for level in levels:
            logger.setLevel(1)
            logger.log(level, "level")
    finally:
        logger.removeHandler(pipeline.providers.log_handler)
    first, second, *rest = pipeline.logs.get_finished_logs()
    assert first.log_record.body == "1 of 2"
    assert first.log_record.severity_text == "WARN"
    assert second.log_record.severity_text == "FATAL"
    assert abs(first.log_record.timestamp - time.time_ns()) < 60 * 10**9
    assert first.log_record.span_id == span.get_span_context().span_id
    assert first.log_record.trace_id == span.get_span_context().trace_id
    assert first.instrumentation_scope.name == "oaf.test.telemetry.fields"
    assert [r.log_record.severity_number.value for r in rest] == list(levels.values())


def test_every_emitted_metric_is_listed(pipeline: Pipeline, masking: MaskingFilter):
    # Drive everything the kernel emits on its own, then read back every metric name.
    with pipeline.tracer.start_as_current_span("x") as s:
        s.set_attribute("not.allowed", 1)
    logger = logging.getLogger("oaf.test.telemetry.metrics")
    logger.addHandler(pipeline.providers.log_handler)
    try:
        logger.warning("w", extra={"not_allowed": 1})
    finally:
        logger.removeHandler(pipeline.providers.log_handler)
    emitted = set(pipeline.metric_points())
    assert DROPPED_ATTRIBUTES_METRIC in emitted
    assert emitted <= METRIC_NAMES


def test_telemetry_settings_hold_endpoint_protocol_and_enabled_only():
    s = TelemetrySettings(enabled=True, endpoint="http://collector:4317", protocol="grpc")
    assert set(TelemetrySettings.model_fields) == {"enabled", "endpoint", "protocol"}
    assert s.protocol == "grpc"
    assert TelemetrySettings(enabled=False, endpoint="http://c:4318", protocol="http/protobuf")
    with pytest.raises(ValidationError):
        TelemetrySettings(enabled=True, endpoint="http://c:4317", protocol="thrift")  # type: ignore[arg-type]
    with pytest.raises(ValidationError):
        TelemetrySettings(enabled=True, endpoint="collector:4317", protocol="grpc")
    with pytest.raises(ValidationError):
        TelemetrySettings.model_validate(
            {"enabled": True, "endpoint": "http://c:4317", "protocol": "grpc", "headers": "x"}
        )


@pytest.mark.parametrize(
    "settings",
    [None, TelemetrySettings(enabled=False, endpoint="http://c:4317", protocol="grpc")],
)
def test_setup_telemetry_is_off_without_enabled_settings(
    settings: TelemetrySettings | None, monkeypatch: pytest.MonkeyPatch
):
    from oaf_kernel import telemetry

    calls: list[Any] = []
    monkeypatch.setattr(telemetry, "_install", lambda *a, **k: calls.append((a, k)))
    assert setup_telemetry("oaf-test", settings) is None
    assert calls == []


@pytest.mark.parametrize(
    ("protocol", "endpoint", "paths"),
    [
        ("grpc", "http://collector:4317", None),
        (
            "http/protobuf",
            "http://collector:4318/",
            ("/v1/traces", "/v1/metrics", "/v1/logs"),
        ),
    ],
)
def test_otlp_exporters_follow_the_protocol(
    protocol: str, endpoint: str, paths: tuple[str, str, str] | None
):
    from oaf_kernel import telemetry

    settings = TelemetrySettings(enabled=True, endpoint=endpoint, protocol=protocol)  # type: ignore[arg-type]
    exporters = telemetry._otlp_exporters(settings)
    try:
        expected = "grpc" if protocol == "grpc" else "http"
        assert len(exporters) == 3
        assert all(f"otlp.proto.{expected}" in type(e).__module__ for e in exporters)
        if paths is not None:
            got = tuple(e._endpoint for e in exporters)
            assert got == tuple("http://collector:4318" + p for p in paths)
    finally:
        for e in exporters:
            e.shutdown()


# --- traceparent on the kernel internal client and server (ADR 0020 point 6) -------------------
# Needs the stub database: the server checks the service token with ``oaf.verify_service_token``.
ORCH = "svc-token-orchestrator-0001"


class Ping(BaseModel):
    text: str


@contract(module="m98", major=1)
class Traced(Protocol):
    @operation(callers=frozenset({"orchestrator"}), kinds=None, mutating=False, errors=())
    async def ping(self, request: Ping) -> Ping: ...


class TracedImpl:
    """Records what the handler sees, then calls one more service with the kernel client."""

    def __init__(self, downstream: Any) -> None:
        self.downstream = downstream
        self.incoming: str | None = None
        self.handler_span: trace.SpanContext | None = None

    async def ping(self, request: Ping) -> Ping:
        self.incoming = call_traceparent.get()
        self.handler_span = trace.get_current_span().get_span_context()
        await self.downstream.ping(request)
        return request


async def _no_resolver(conn: AsyncConnection, forwarded: ForwardedCall) -> Any:
    raise AssertionError("a no-tenant operation resolves no credential")


@pytest.fixture
async def traced_engine(stub_db_url: str) -> AsyncIterator[AsyncEngine]:
    eng = create_engine(stub_db_url, pool_size=2, max_overflow=0)
    try:
        yield eng
    finally:
        await eng.dispose()


@pytest.fixture
def downstream_sent() -> list[httpx.Request]:
    return []


@pytest.fixture
def internal_app(
    traced_engine: AsyncEngine,
    pipeline: Pipeline,
    downstream_sent: list[httpx.Request],
    monkeypatch: pytest.MonkeyPatch,
) -> tuple[FastAPI, TracedImpl]:
    from oaf_kernel.internal import http as internal_http

    monkeypatch.setattr(
        internal_http, "_tracer", lambda: pipeline.providers.tracer_provider.get_tracer("t")
    )

    def respond(request: httpx.Request) -> httpx.Response:
        downstream_sent.append(request)
        return httpx.Response(200, json={"text": "down"})

    downstream = internal_client(
        Traced, "http://downstream", SecretStr(ORCH), transport=httpx.MockTransport(respond)
    )
    impl = TracedImpl(downstream)
    app = FastAPI()
    install_error_handler(app)
    mount_internal(
        app,
        "m98",
        1,
        impl,
        Traced,
        engine=traced_engine,
        context_resolver=_no_resolver,
        idempotency_schema="m98_unused",
    )
    return app, impl


def _tp(ctx: trace.SpanContext) -> str:
    return f"00-{ctx.trace_id:032x}-{ctx.span_id:016x}-{int(ctx.trace_flags):02x}"


async def test_traceparent_propagated_by_internal_client_and_server(
    internal_app: tuple[FastAPI, TracedImpl],
    pipeline: Pipeline,
    downstream_sent: list[httpx.Request],
):
    app, impl = internal_app
    sent: list[httpx.Request] = []

    async def capture(request: httpx.Request) -> None:
        sent.append(request)

    transport = httpx.ASGITransport(app=app)
    client = internal_client(Traced, "http://internal", SecretStr(ORCH), transport=transport)
    client._http.event_hooks["request"].append(capture)  # type: ignore[attr-defined]
    tracer = pipeline.tracer
    with tracer.start_as_current_span("caller") as caller:
        assert (await client.ping(Ping(text="hi"))).text == "hi"
    trace_id = caller.get_span_context().trace_id

    by_kind: dict[str, list[ReadableSpan]] = {}
    for s in pipeline.finished:
        by_kind.setdefault(s.kind.name, []).append(s)
    (server_span,) = by_kind["SERVER"]
    client_spans = by_kind["CLIENT"]
    assert len(client_spans) == 2
    assert {s.context.trace_id for s in pipeline.finished} == {trace_id}

    # Client to server: the header names the client span, and the server span is its child.
    caller_id = caller.get_span_context().span_id
    (outer_client,) = [s for s in client_spans if s.parent and s.parent.span_id == caller_id]
    (request,) = sent
    assert request.headers["traceparent"] == _tp(outer_client.context)
    assert server_span.parent is not None
    assert server_span.parent.span_id == outer_client.context.span_id
    assert impl.incoming == request.headers["traceparent"]  # what the handler sees, unchanged

    # Server to the next service: the handler runs in the server span and its call is a child.
    assert impl.handler_span is not None
    assert impl.handler_span.span_id == server_span.context.span_id
    (inner_client,) = [s for s in client_spans if s is not outer_client]
    assert inner_client.parent is not None
    assert inner_client.parent.span_id == server_span.context.span_id
    (down,) = downstream_sent
    assert down.headers["traceparent"] == _tp(inner_client.context)
    for s in (outer_client, inner_client, server_span):
        assert set(s.attributes or {}) <= ALLOWED_ATTRIBUTES
        assert (s.attributes or {}).get("oaf.operation_id") == "ping"
