# Backend Foundation

## Implemented Components

- FastAPI gateway with `/health`, `/v1/evaluate`, `/v1/proxy`, and scoped `/v1/api-keys`.
- Tenant-aware request context.
- API key authentication with secure hashing and constant-time verification.
- JWT validation path for future dashboard and service-to-service auth.
- Sliding-window rate limiter for tenant/principal protection.
- Redis-backed fixed-window rate limiter for horizontally scaled gateway pods.
- Structured JSONL audit sink with tenant, principal, agent, session, tool, decision, risk, and findings.
- SQL persistence for API keys, audit events, policy decisions, and schema migration records.
- Typed Pydantic request and response schemas.
- Runtime settings via environment variables.

## Local Development Credential

The development server includes a default API key:

```text
mcpf_dev_local
```

Use it with:

```bash
export MCPF_API_KEY="your-local-api-key"
curl -s http://127.0.0.1:8080/v1/evaluate \
  -H 'content-type: application/json' \
  -H "$(printf 'x-api-key: %s' "$MCPF_API_KEY")" \
  -d '{"agent_id":"agent-dev","session_id":"s1","tool_name":"http.get","arguments":{"url":"https://example.com"}}'
```

## Environment Variables

All settings use the `MCP_FIREWALL_` prefix.

- `MCP_FIREWALL_ENVIRONMENT`
- `MCP_FIREWALL_AUDIT_LOG_PATH`
- `MCP_FIREWALL_JWT_SECRET`
- `MCP_FIREWALL_JWT_ISSUER`
- `MCP_FIREWALL_JWT_AUDIENCE`
- `MCP_FIREWALL_API_KEY_PEPPER`
- `MCP_FIREWALL_BOOTSTRAP_API_KEY`
- `MCP_FIREWALL_BOOTSTRAP_TENANT_ID`
- `MCP_FIREWALL_BOOTSTRAP_PRINCIPAL_ID`
- `MCP_FIREWALL_DEFAULT_RATE_LIMIT_PER_MINUTE`
- `MCP_FIREWALL_REDIS_URL`
- `MCP_FIREWALL_RATE_LIMIT_FAIL_OPEN`
- `MCP_FIREWALL_ALLOWED_PROXY_HOSTS`
- `MCP_FIREWALL_CORS_ALLOWED_ORIGINS`
- `MCP_FIREWALL_OAUTH_CLIENT_ID`
- `MCP_FIREWALL_OAUTH_CLIENT_SECRET`
- `MCP_FIREWALL_OAUTH_AUTHORIZATION_URL`
- `MCP_FIREWALL_OAUTH_TOKEN_URL`
- `MCP_FIREWALL_OAUTH_USERINFO_URL`
- `MCP_FIREWALL_OAUTH_REDIRECT_URI`
- `MCP_FIREWALL_OAUTH_DEV_MODE`
- `MCP_FIREWALL_DATABASE_URL`

## Database Persistence

Set `MCP_FIREWALL_DATABASE_URL` to enable SQL-backed persistence:

```bash
export MCP_FIREWALL_DATABASE_URL='postgresql+psycopg://mcp:mcp@localhost:5432/mcp_firewall'
```

When configured, the gateway initializes persistence tables at startup and stores API keys, audit events, policy decisions, and migration metadata.

When unset, the gateway keeps using the local JSONL audit sink and in-memory development credentials.

## Redis Rate Limiting

Set `MCP_FIREWALL_REDIS_URL` to enforce rate limits across all gateway replicas:

```bash
export MCP_FIREWALL_REDIS_URL='redis://localhost:6379/0'
```

The gateway uses Redis atomic counters with short TTLs for per-tenant/principal fixed-window limits. If Redis is unavailable, the default behavior is fail-closed with `503` so runaway agents cannot bypass limits. Set `MCP_FIREWALL_RATE_LIMIT_FAIL_OPEN=true` only for low-risk development environments.

## Production Notes

- Use `DatabaseCredentialStore` with PostgreSQL for durable API key verification.
- Use Redis rate limiting in production; keep the in-process limiter only for local development.
- Stream database-backed audit events to object storage or SIEM.
- Rotate `JWT_SECRET` and `API_KEY_PEPPER` through a KMS-backed secrets vault.
- `/v1/api-keys` requires `gateway:admin`; back it with durable RBAC before exposing it outside local development.
