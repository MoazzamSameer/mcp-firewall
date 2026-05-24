from __future__ import annotations

import logging
import sys
import time
from typing import Callable

from fastapi import FastAPI, Request, Response
from prometheus_client import CONTENT_TYPE_LATEST, Counter, Histogram, generate_latest
from starlette.middleware.base import BaseHTTPMiddleware

from .config import Settings

REQUEST_COUNT = Counter(
    "mcp_firewall_http_requests_total",
    "Total HTTP requests received by the gateway.",
    ["method", "path", "status"],
)
REQUEST_LATENCY = Histogram(
    "mcp_firewall_http_request_duration_seconds",
    "HTTP request latency in seconds.",
    ["method", "path"],
    buckets=(0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2, 5),
)
FIREWALL_DECISIONS = Counter(
    "mcp_firewall_decisions_total",
    "Firewall decisions grouped by action and tool.",
    ["decision", "tool_name"],
)
FIREWALL_RISK = Histogram(
    "mcp_firewall_risk_score",
    "Firewall risk score distribution.",
    ["tool_name"],
    buckets=(0, 10, 25, 45, 65, 80, 90, 100),
)
RATE_LIMIT_EVENTS = Counter(
    "mcp_firewall_rate_limit_events_total",
    "Rate limiting events grouped by outcome.",
    ["outcome"],
)


class MetricsMiddleware(BaseHTTPMiddleware):
    async def dispatch(self, request: Request, call_next: Callable) -> Response:
        started = time.perf_counter()
        status_code = "500"
        path = request.url.path
        try:
            response = await call_next(request)
            status_code = str(response.status_code)
            return response
        finally:
            elapsed = time.perf_counter() - started
            REQUEST_COUNT.labels(request.method, path, status_code).inc()
            REQUEST_LATENCY.labels(request.method, path).observe(elapsed)


def configure_observability(app: FastAPI, settings: Settings) -> None:
    configure_logging()
    if settings.metrics_enabled:
        app.add_middleware(MetricsMiddleware)

        @app.get("/metrics", include_in_schema=False)
        def metrics() -> Response:
            return Response(generate_latest(), media_type=CONTENT_TYPE_LATEST)

    configure_tracing(app, settings)


def configure_logging() -> None:
    logging.basicConfig(
        level=logging.INFO,
        stream=sys.stdout,
        format='{"level":"%(levelname)s","logger":"%(name)s","message":"%(message)s"}',
    )


def configure_tracing(app: FastAPI, settings: Settings) -> None:
    if not settings.otel_exporter_otlp_endpoint:
        return
    from opentelemetry import trace
    from opentelemetry.exporter.otlp.proto.grpc.trace_exporter import OTLPSpanExporter
    from opentelemetry.instrumentation.fastapi import FastAPIInstrumentor
    from opentelemetry.sdk.resources import Resource
    from opentelemetry.sdk.trace import TracerProvider
    from opentelemetry.sdk.trace.export import BatchSpanProcessor

    provider = TracerProvider(resource=Resource.create({
        "service.name": settings.service_name,
        "deployment.environment": settings.environment,
    }))
    provider.add_span_processor(BatchSpanProcessor(OTLPSpanExporter(endpoint=settings.otel_exporter_otlp_endpoint)))
    trace.set_tracer_provider(provider)
    FastAPIInstrumentor.instrument_app(app, tracer_provider=provider)


def record_firewall_decision(tool_name: str, decision: str, risk_score: int) -> None:
    FIREWALL_DECISIONS.labels(decision, tool_name).inc()
    FIREWALL_RISK.labels(tool_name).observe(risk_score)


def record_rate_limit_event(outcome: str) -> None:
    RATE_LIMIT_EVENTS.labels(outcome).inc()
