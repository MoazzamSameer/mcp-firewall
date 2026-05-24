# Alert Rules

Prometheus alert rules live in:

```text
observability/prometheus/rules/mcp-firewall-alerts.yml
```

## Included Alerts

- `MCPFirewallDenySpike`: deny decisions are spiking.
- `MCPFirewallReviewQueueSpike`: review-required decisions are elevated.
- `MCPFirewallHighRiskScores`: p95 risk score is above 80.
- `MCPFirewallTargetDown`: Prometheus cannot scrape the API.
- `MCPFirewallHighLatency`: endpoint p95 latency is above 500ms.
- `MCPFirewallServerErrors`: sustained 5xx responses.
- `MCPFirewallRateLimiterBlockingSpike`: rate limiter blocks are elevated.
- `MCPFirewallNoDecisions`: no decision traffic for 30 minutes.

## Docker

The Compose Prometheus service mounts both the Prometheus config and alert rules:

```bash
docker compose up --build prometheus
```

## Production Routing

Add Alertmanager or a managed alerting backend to route alerts to:

- Slack
- Microsoft Teams
- PagerDuty
- SIEM webhook
- Email

## Tuning Notes

- Lower deny thresholds for low-volume tenants.
- Raise latency thresholds if downstream MCP tools are intentionally slow.
- Keep `MCPFirewallNoDecisions` at `info` severity until traffic patterns are stable.
- Page on `critical` security and availability alerts only after tenant-specific baselines are known.
