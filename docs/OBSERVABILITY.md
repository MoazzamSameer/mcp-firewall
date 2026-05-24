# Observability Setup

## Application Signals

The FastAPI service exposes:

- `/health` for liveness and readiness checks.
- `/metrics` for Prometheus scraping.
- Structured JSON logs to stdout.
- Optional OpenTelemetry traces through OTLP.

## Prometheus Metrics

Custom metrics include:

- `mcp_firewall_http_requests_total`
- `mcp_firewall_http_request_duration_seconds`
- `mcp_firewall_decisions_total`
- `mcp_firewall_risk_score`
- `mcp_firewall_rate_limit_events_total`

## Alert Rules

Prometheus loads alert rules from `observability/prometheus/rules/*.yml`.

The included rules cover deny spikes, review queue spikes, high risk scores, target availability, high latency, 5xx responses, rate-limit blocking spikes, and missing decision traffic.

## Docker Observability Stack

The Compose stack includes:

- Prometheus on port `9090`
- Grafana on port `3000`
- A pre-provisioned `MCP Firewall Overview` dashboard

Start everything:

```bash
docker compose up --build
```

Grafana local credentials:

```text
admin / admin
```

Change these before any shared deployment.

## OpenTelemetry

Set an OTLP collector endpoint to enable tracing:

```bash
export MCP_FIREWALL_OTEL_EXPORTER_OTLP_ENDPOINT='http://otel-collector:4317'
```

When unset, tracing is disabled and metrics/logs continue to work.

## Kubernetes

The API deployment includes Prometheus scrape annotations for `/metrics`. If you use Prometheus Operator, convert these into a `ServiceMonitor` in your cluster overlay.

## Production Notes

- Export structured logs to a SIEM.
- Use Prometheus remote write or managed metrics for retention.
- Add alert rules for deny spikes, p95 latency, Redis failures, and 5xx rates.
- Keep trace sampling low for high-volume inline gateway workloads.
- Redact prompts and tool outputs before exporting logs or traces.
