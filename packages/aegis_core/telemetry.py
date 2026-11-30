"""OpenTelemetry instrumentation with `O(1)` Bounded Ring Buffer & OTLP JSON Export."""

from __future__ import annotations

from collections import deque
from collections.abc import Iterator, Sequence
from contextlib import contextmanager
from typing import Any

import httpx
from opentelemetry import trace
from opentelemetry.sdk.resources import Resource
from opentelemetry.sdk.trace import ReadableSpan, TracerProvider
from opentelemetry.sdk.trace.export import SimpleSpanProcessor, SpanExporter, SpanExportResult


class InMemoryTelemetryCollector(SpanExporter):
    """Bounded `O(1)` ring-buffer OpenTelemetry SpanExporter with optional OTLP HTTP export.

    Replaces an unbounded Python `list` (`SEV-2` memory leak under sustained traffic) with a
    fixed-capacity `collections.deque(maxlen=max_spans)` and provides an OTLP JSON formatter.
    """

    def __init__(
        self,
        *,
        max_spans: int = 4_096,
        otlp_http_endpoint: str | None = None,
        http_transport: httpx.BaseTransport | None = None,
    ) -> None:
        if max_spans < 16:
            raise ValueError("max_spans must be >= 16")
        self._max_spans = max_spans
        self._spans: deque[ReadableSpan] = deque(maxlen=max_spans)
        self._dropped_evictions = 0
        self._otlp_endpoint = otlp_http_endpoint
        self._http_transport = http_transport

    @property
    def max_spans(self) -> int:
        return self._max_spans

    @property
    def evicted_span_count(self) -> int:
        return self._dropped_evictions

    def export(self, spans: Sequence[ReadableSpan]) -> SpanExportResult:
        for sp in spans:
            if len(self._spans) == self._max_spans:
                self._dropped_evictions += 1
            self._spans.append(sp)
        if self._otlp_endpoint and spans:
            payload = self.format_otlp_json(spans)
            try:
                with httpx.Client(timeout=2.0, transport=self._http_transport) as client:
                    client.post(self._otlp_endpoint, json=payload)
            except httpx.HTTPError:
                # Telemetry export follows PA/EL (never fail-stop user data-plane requests)
                return SpanExportResult.FAILURE
        return SpanExportResult.SUCCESS

    @staticmethod
    def format_otlp_json(spans: Sequence[ReadableSpan]) -> dict[str, Any]:
        """Serialize spans into standard OTLP/HTTP JSON `resourceSpans` structure."""
        serialized: list[dict[str, Any]] = []
        for sp in spans:
            ctx = sp.get_span_context()
            attrs = [
                {"key": k, "value": {"stringValue": str(v)}}
                for k, v in (sp.attributes or {}).items()
            ]
            serialized.append(
                {
                    "traceId": f"{ctx.trace_id:032x}" if ctx is not None else "0" * 32,
                    "spanId": f"{ctx.span_id:016x}" if ctx is not None else "0" * 16,
                    "parentSpanId": f"{sp.parent.span_id:016x}" if sp.parent is not None else "",
                    "name": sp.name,
                    "startTimeUnixNano": str(sp.start_time or 0),
                    "endTimeUnixNano": str(sp.end_time or 0),
                    "attributes": attrs,
                }
            )
        return {"resourceSpans": [{"scopeSpans": [{"spans": serialized}]}]}

    def shutdown(self) -> None:
        return None

    def get_finished_spans(self) -> list[ReadableSpan]:
        return list(self._spans)

    def clear(self) -> None:
        self._spans.clear()


class AegisTelemetry:
    """Structured OpenTelemetry wrapper emitting `aegis.*` and `gen_ai.*` spans."""

    def __init__(
        self,
        service_name: str = "aegis-enterprise-ai",
        *,
        max_spans: int = 4_096,
        otlp_http_endpoint: str | None = None,
        http_transport: httpx.BaseTransport | None = None,
    ) -> None:
        self.collector = InMemoryTelemetryCollector(
            max_spans=max_spans,
            otlp_http_endpoint=otlp_http_endpoint,
            http_transport=http_transport,
        )
        resource = Resource.create({"service.name": service_name})
        self._provider = TracerProvider(resource=resource)
        self._provider.add_span_processor(SimpleSpanProcessor(self.collector))
        self._tracer = self._provider.get_tracer(service_name)

    def finished_spans(self) -> list[ReadableSpan]:
        """Encapsulated span snapshot accessor (preserves Law of Demeter for callers)."""
        return self.collector.get_finished_spans()

    def clear_spans(self) -> None:
        """Clear recorded spans through the facade without reaching into `collector`."""
        self.collector.clear()

    def export_otlp_snapshot(self) -> dict[str, Any]:
        """Export buffered spans as OTLP/HTTP JSON payload."""
        return self.collector.format_otlp_json(self.collector.get_finished_spans())

    @contextmanager
    def span(
        self,
        name: str,
        attributes: dict[str, str | int | float | bool] | None = None,
    ) -> Iterator[trace.Span]:
        with self._tracer.start_as_current_span(name) as current_span:
            if attributes:
                for key, val in attributes.items():
                    current_span.set_attribute(key, val)
            yield current_span
