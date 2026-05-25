# Docker Setup

## Services

The local Docker stack includes:

- `api`: FastAPI MCP Firewall gateway.
- `postgres`: PostgreSQL 16 with required extensions.
- `redis`: Redis 7 for distributed rate limiting.
- `prometheus`: metrics scraper.
- `grafana`: dashboard and visualization layer.

## Start The Stack

```bash
docker compose up --build
```

The API listens on port `8080`.
Prometheus listens on port `9090`.
Grafana listens on port `3000`.

## Health Check

```bash
curl -s http://127.0.0.1:8080/health
```

Expected shape:

```json
{
  "status": "ok",
  "service": "mcp-firewall",
  "environment": "local",
  "rate_limiter": "redis"
}
```

## Evaluate A Tool Call

The Compose stack bootstraps a local development admin API key into Postgres:

```bash
export MCPF_API_KEY="your-local-api-key"
curl -s http://127.0.0.1:8080/v1/evaluate \
  -H 'content-type: application/json' \
  -H "$(printf 'x-api-key: %s' "$MCPF_API_KEY")" \
  -d '{"agent_id":"agent-dev","session_id":"s1","tool_name":"http.get","arguments":{"url":"https://example.com"}}'
```

Remove `MCP_FIREWALL_BOOTSTRAP_API_KEY` before production deployment and seed admin credentials through a secure internal job or migration.

## Production Hardening

- Replace local secrets in `docker-compose.yml`.
- Do not expose Postgres or Redis publicly.
- Use managed Postgres and Redis in production.
- Run the API behind a WAF or ingress controller.
- Use KMS-backed secrets for `JWT_SECRET` and `API_KEY_PEPPER`.
- Add a durable admin bootstrap flow before exposing `/v1/api-keys`.
- Export logs to SIEM or object storage.
