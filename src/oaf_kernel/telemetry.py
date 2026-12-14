# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""OpenTelemetry for every service (M13 section 2, the OpenTelemetry rule; design 6.13, 9).

Spans, metrics and logs carry ids, timings and counts only: never tenant data, a credential, a
credential hash or a secret. So every attribute key comes from ``ALLOWED_ATTRIBUTES``:

- spans pass through ``AllowListSpanProcessor`` before any exporter. It **drops** every other key
  (on the span, its events and its links), masks the values it keeps and the span and event names
  with the ``MaskingFilter``, keeps only a status code (an exception's description is free text),
  and counts each dropped key a service set in ``oaf.telemetry.dropped_attributes`` (the SDK's own
  ``code.*`` and ``exception.*`` keys are dropped uncounted);
- log records pass through ``AllowListLogProcessor`` (the same rule; the body is masked), and the
  handler that turns ``logging`` records into them carries the ``MaskingFilter`` too;
- metrics keep only allowed attribute keys (a view over every instrument; no exemplars, which would
  carry the filtered keys; those drops are not counted), and every metric name is
  in ``METRIC_NAMES``, the list of M13 section 8 (*Metric names*). A name outside it is a contract
  change there first.

``setup_telemetry`` sends all three over OTLP to the endpoint in M13's ``telemetry_settings``, with
no header secret: a backend that needs one sits behind a Collector the operator runs. (The OTLP
exporters also read ``OTEL_EXPORTER_OTLP_*`` from the environment; a deployment sets none.) It does
nothing when the settings are absent or disabled. ``build_telemetry`` is the same pipeline with the
exporters passed in; tests use it with in-memory exporters.

OpenTelemetry keeps one global provider of each kind per process, set once: call
``setup_telemetry`` once, at start.
"""

import logging
import threading
import time
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import Any, Literal

from opentelemetry import metrics, trace
from opentelemetry.context import Context, get_current
from opentelemetry.logs import LogRecord, SeverityNumber, set_logger_provider
from opentelemetry.metrics import Counter
from opentelemetry.sdk.logs import (
    LoggerProvider,
    LogRecordProcessor,
    ReadWriteLogRecord,
)
from opentelemetry.sdk.logs.export import (
    BatchLogRecordProcessor,
    LogRecordExporter,
    SimpleLogRecordProcessor,
)
from opentelemetry.sdk.metrics import AlwaysOffExemplarFilter, MeterProvider
from opentelemetry.sdk.metrics.export import (
    MetricExporter,
    MetricReader,
    PeriodicExportingMetricReader,
)
from opentelemetry.sdk.metrics.view import View
from opentelemetry.sdk.resources import Resource
from opentelemetry.sdk.trace import Event, ReadableSpan, SpanProcessor, TracerProvider
from opentelemetry.sdk.trace import Span as SdkSpan
from opentelemetry.sdk.trace.export import BatchSpanProcessor, SimpleSpanProcessor, SpanExporter
from opentelemetry.trace import Link, Status
from pydantic import BaseModel, ConfigDict, field_validator

from oaf_kernel.internal.http import internal_masking_filter
from oaf_kernel.logmask import MaskingFilter

__all__ = [
    "ALLOWED_ATTRIBUTES",
    "DROPPED_ATTRIBUTES_METRIC",
    "METRIC_NAMES",
    "AllowListLogProcessor",
    "AllowListSpanProcessor",
    "TelemetryProviders",
    "TelemetrySettings",
    "build_telemetry",
    "setup_telemetry",
]

ALLOWED_ATTRIBUTES: frozenset[str] = frozenset(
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

DROPPED_ATTRIBUTES_METRIC = "oaf.telemetry.dropped_attributes"

# M13 section 8, *Metric names* (amended 2026-11-03, P2-AG47), in the contract's order.
METRIC_NAMES: frozenset[str] = frozenset(
    {
        "oaf.http.server.duration",
        "oaf.internal.call.duration",
        DROPPED_ATTRIBUTES_METRIC,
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


class TelemetrySettings(BaseModel):
    """M13's ``telemetry_settings``: where to export, how, and whether to. No header secret."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    enabled: bool
    endpoint: str
    protocol: Literal["grpc", "http/protobuf"]

    @field_validator("endpoint")
    @classmethod
    def _http_url(cls, value: str) -> str:
        if not value.startswith(("http://", "https://")) or len(value) > 2048:
            raise ValueError("endpoint is an http:// or https:// URL")
        return value


def _mask_value(value: Any, masking: MaskingFilter) -> Any:
    if isinstance(value, str):
        return masking.mask(value)
    if isinstance(value, Sequence) and not isinstance(value, bytes | bytearray):
        return tuple(masking.mask(v) if isinstance(v, str) else v for v in value)
    return value


# Keys the SDK itself adds (the log handler's code location, an exception's type, message and
# stack): dropped like any other, but not counted, so the counter measures keys a service set.
_SDK_KEY_PREFIXES = ("code.", "exception.")


def _keep(
    attributes: Mapping[str, Any] | None, masking: MaskingFilter
) -> tuple[dict[str, Any], int]:
    """The allowed keys of ``attributes`` with their values masked, and how many of the other keys
    a service set (the SDK's own are dropped uncounted)."""
    kept: dict[str, Any] = {}
    dropped = 0
    for key, value in (attributes or {}).items():
        if key in ALLOWED_ATTRIBUTES:
            kept[key] = _mask_value(value, masking)
        elif not key.startswith(_SDK_KEY_PREFIXES):
            dropped += 1
    return kept, dropped


class _DropCounter:
    def __init__(self, counter: Counter, module: str) -> None:
        self._counter = counter
        self._attributes = {"oaf.module": module}

    def add(self, dropped: int) -> None:
        if dropped:
            self._counter.add(dropped, self._attributes)


class AllowListSpanProcessor(SpanProcessor):
    """Hands ``next`` a copy of each ended span holding only allowed attribute keys."""

    def __init__(self, next: SpanProcessor, *, masking: MaskingFilter, dropped: _DropCounter):
        self._next = next
        self._masking = masking
        self._dropped = dropped

    def on_start(self, span: SdkSpan, parent_context: Context | None = None) -> None:
        self._next.on_start(span, parent_context=parent_context)

    def on_end(self, span: ReadableSpan) -> None:
        mask = self._masking.mask
        attributes, dropped = _keep(span.attributes, self._masking)
        events = []
        for event in span.events:
            kept, n = _keep(event.attributes, self._masking)
            dropped += n
            events.append(Event(mask(event.name), kept, timestamp=event.timestamp))
        links = []
        for link in span.links:
            kept, n = _keep(link.attributes, self._masking)
            dropped += n
            links.append(Link(link.context, kept))
        resource, _ = _keep(span.resource.attributes, self._masking)
        self._dropped.add(dropped)
        self._next.on_end(
            ReadableSpan(
                name=mask(span.name),
                context=span.context,
                parent=span.parent,
                resource=Resource(resource),
                attributes=attributes,
                events=events,
                links=links,
                kind=span.kind,
                status=Status(span.status.status_code),  # a description is free text: never kept
                start_time=span.start_time,
                end_time=span.end_time,
                instrumentation_scope=span.instrumentation_scope,
            )
        )

    def shutdown(self) -> None:
        self._next.shutdown()

    def force_flush(self, timeout_millis: int = 30000) -> bool:
        return self._next.force_flush(timeout_millis)


class AllowListLogProcessor(LogRecordProcessor):
    """Drops disallowed attribute keys from each log record and masks the rest, then hands it on."""

    def __init__(self, next: LogRecordProcessor, *, masking: MaskingFilter, dropped: _DropCounter):
        self._next = next
        self._masking = masking
        self._dropped = dropped

    def on_emit(self, log_record: ReadWriteLogRecord) -> None:
        record = log_record.log_record
        kept, dropped = _keep(record.attributes, self._masking)
        record.attributes = kept
        if isinstance(record.body, str):
            record.body = self._masking.mask(record.body)
        elif record.body is not None:
            record.body = self._masking.mask(str(record.body))
        self._dropped.add(dropped)
        self._next.on_emit(log_record)

    def shutdown(self, timeout_millis: float = 30000, **_kwargs: Any) -> None:
        self._next.shutdown(timeout_millis=timeout_millis)

    def force_flush(self, timeout_millis: int = 30000) -> bool:
        return self._next.force_flush(timeout_millis)


# What every ``logging`` record carries: anything else on one came from the caller's ``extra``.
_RECORD_FIELDS = frozenset(vars(logging.makeLogRecord({}))) | {"message", "asctime", "taskName"}

# OTel's names for the two levels it spells differently from ``logging``.
_SEVERITY_TEXT = {"WARNING": "WARN", "CRITICAL": "FATAL"}


def _severity(levelno: int) -> SeverityNumber:
    """The OTel severity of a ``logging`` level: each ten levels are one band of four."""
    if levelno < logging.DEBUG:
        return SeverityNumber.UNSPECIFIED
    if levelno >= logging.CRITICAL + 4:
        return SeverityNumber.FATAL4
    band, step = divmod(levelno - logging.DEBUG, 10)
    return SeverityNumber(5 + band * 4 + min(step, 3))


class _LogHandler(logging.Handler):
    """Sends each ``logging`` record to ``provider`` as an OpenTelemetry log record.

    Ours because the SDK removed its own (``LoggingHandler``) in 1.46. An exception's type, message
    and stack and the code location are not sent: ``AllowListLogProcessor`` would drop them.
    """

    def __init__(self, provider: LoggerProvider) -> None:
        super().__init__()
        self._provider = provider

    def emit(self, record: logging.LogRecord) -> None:
        self._provider.get_logger(record.name).emit(
            LogRecord(
                timestamp=int(record.created * 1e9),
                observed_timestamp=time.time_ns(),
                context=get_current(),
                severity_text=_SEVERITY_TEXT.get(record.levelname, record.levelname),
                severity_number=_severity(record.levelno),
                body=self.format(record) if self.formatter else record.getMessage(),
                attributes={k: v for k, v in vars(record).items() if k not in _RECORD_FIELDS},
            )
        )

    def flush(self) -> None:
        # In a thread: ``logging`` may hold a lock that the exporter needs to log with.
        threading.Thread(target=self._provider.force_flush).start()


@dataclass(frozen=True)
class TelemetryProviders:
    tracer_provider: TracerProvider
    meter_provider: MeterProvider
    logger_provider: LoggerProvider
    log_handler: logging.Handler  # attach to the loggers to export; carries the MaskingFilter

    def shutdown(self, timeout_millis: float = 30_000) -> None:
        self.tracer_provider.shutdown()
        self.logger_provider.shutdown()
        self.meter_provider.shutdown(timeout_millis=timeout_millis)


def build_telemetry(
    service_name: str,
    *,
    span_exporter: SpanExporter,
    metric_reader: MetricReader,
    log_exporter: LogRecordExporter,
    service_version: str | None = None,
    masking: MaskingFilter | None = None,
    batch: bool = True,
) -> TelemetryProviders:
    """The three providers, every exporter behind the allow-list. Installs nothing globally.

    ``masking`` defaults to ``internal_masking_filter``, which holds every credential value an
    internal call carries while it runs. ``batch=False`` exports each span and record as it ends.
    """
    masking = masking if masking is not None else internal_masking_filter
    identity = {"service.name": service_name}
    if service_version is not None:
        identity["service.version"] = service_version
    # Built directly, not with ``Resource.create``: no SDK, host or process keys are added.
    resource = Resource(identity)
    meter_provider = MeterProvider(
        resource=resource,
        metric_readers=[metric_reader],
        views=[View(instrument_name="*", attribute_keys=set(ALLOWED_ATTRIBUTES))],
        # An exemplar carries the keys a view filtered out of its point: none are recorded.
        exemplar_filter=AlwaysOffExemplarFilter(),
    )
    counter = meter_provider.get_meter("oaf_kernel.telemetry").create_counter(
        DROPPED_ATTRIBUTES_METRIC,
        unit="1",
        description="Attribute keys dropped because they are not on the kernel allow-list.",
    )
    dropped = _DropCounter(counter, service_name)

    tracer_provider = TracerProvider(resource=resource)
    span_next = BatchSpanProcessor(span_exporter) if batch else SimpleSpanProcessor(span_exporter)
    tracer_provider.add_span_processor(
        AllowListSpanProcessor(span_next, masking=masking, dropped=dropped)
    )

    logger_provider = LoggerProvider(resource=resource)
    log_next = (
        BatchLogRecordProcessor(log_exporter) if batch else SimpleLogRecordProcessor(log_exporter)
    )
    logger_provider.add_log_record_processor(
        AllowListLogProcessor(log_next, masking=masking, dropped=dropped)
    )
    handler = _LogHandler(logger_provider)
    handler.addFilter(masking)
    return TelemetryProviders(tracer_provider, meter_provider, logger_provider, handler)


def _signal_endpoint(settings: TelemetrySettings, path: str) -> str:
    return settings.endpoint.rstrip("/") + path


def _otlp_exporters(
    settings: TelemetrySettings,
) -> tuple[SpanExporter, MetricExporter, LogRecordExporter]:
    """OTLP exporters for traces, metrics and logs, in that order, with no headers."""
    if settings.protocol == "grpc":
        from opentelemetry.exporter.otlp.proto.grpc.log_exporter import OTLPLogExporter
        from opentelemetry.exporter.otlp.proto.grpc.metric_exporter import OTLPMetricExporter
        from opentelemetry.exporter.otlp.proto.grpc.trace_exporter import OTLPSpanExporter

        return (
            OTLPSpanExporter(endpoint=settings.endpoint),
            OTLPMetricExporter(endpoint=settings.endpoint),
            OTLPLogExporter(endpoint=settings.endpoint),
        )
    from opentelemetry.exporter.otlp.proto.http.log_exporter import (
        OTLPLogExporter as HttpLogExporter,
    )
    from opentelemetry.exporter.otlp.proto.http.metric_exporter import (
        OTLPMetricExporter as HttpMetricExporter,
    )
    from opentelemetry.exporter.otlp.proto.http.trace_exporter import (
        OTLPSpanExporter as HttpSpanExporter,
    )

    return (
        HttpSpanExporter(endpoint=_signal_endpoint(settings, "/v1/traces")),
        HttpMetricExporter(endpoint=_signal_endpoint(settings, "/v1/metrics")),
        HttpLogExporter(endpoint=_signal_endpoint(settings, "/v1/logs")),
    )


def _install(providers: TelemetryProviders) -> None:
    trace.set_tracer_provider(providers.tracer_provider)
    metrics.set_meter_provider(providers.meter_provider)
    set_logger_provider(providers.logger_provider)
    logging.getLogger().addHandler(providers.log_handler)


def setup_telemetry(
    service_name: str,
    settings: TelemetrySettings | None,
    *,
    service_version: str | None = None,
    masking: MaskingFilter | None = None,
) -> None:
    """Export this service's spans, metrics and logs over OTLP; off when ``settings`` is ``None``
    or not enabled. Installs the global providers and a root-logger handler, once per process."""
    if settings is None or not settings.enabled:
        return
    spans, metric_exporter, logs = _otlp_exporters(settings)
    _install(
        build_telemetry(
            service_name,
            span_exporter=spans,
            metric_reader=PeriodicExportingMetricReader(metric_exporter),
            log_exporter=logs,
            service_version=service_version,
            masking=masking,
        )
    )
