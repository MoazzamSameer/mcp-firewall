# MCP Firewall

A small zero-trust gateway for screening Model Context Protocol tool calls before they reach external or internal tools.

This repository is evolving into a production-grade AI Agent Security Gateway platform for MCP servers, AI agents, APIs, and tool-calling infrastructure.

It is designed to detect, prevent, monitor, and audit:

- Prompt injection
- Tool abuse
- Excessive permissions
- Jailbreak attempts
- Sensitive data exfiltration
- Unauthorized API access
- Suspicious execution chains
- Credential leakage
- Malicious MCP servers
- Privilege escalation attempts

## What It Does

- Evaluates every tool call against an allowlist policy.
- Assigns a risk score from finding weights.
- Returns `allow`, `review`, or `deny`.
- Writes JSONL audit records to `audit/mcp-firewall.jsonl`.
- Can run as a CLI or as a FastAPI gateway.
- Includes an optional `/v1/proxy` endpoint that forwards only approved tool calls.

## Architecture Docs

- `docs/ARCHITECTURE.md`: complete platform architecture, service boundaries, event flow, API contracts, websocket design, threat model, and scaling strategy.
- `database/schema.sql`: multi-tenant PostgreSQL schema for tenants, agents, MCP servers, tools, policies, decisions, audit events, incidents, replay frames, alerts, and secrets.
- `docs/POLICY_MODEL.md`: declarative allow, deny, review, conditional, and simulation policy model.
- `docs/BACKEND_FOUNDATION.md`: authentication, tenant context, rate limiting, audit sink, and runtime settings.
- `docs/DOCKER.md`: container image, local Compose stack, and production hardening notes.
- `docs/KUBERNETES.md`: Kubernetes manifests, deployment flow, ingress, autoscaling, and network policy notes.
- `docs/OBSERVABILITY.md`: Prometheus, Grafana, structured logging, metrics, and OpenTelemetry setup.
- `docs/ALERTING.md`: Prometheus alert rules and routing guidance.
- `docs/CI.md`: GitHub Actions pipeline and local CI commands.
- `docs/OAUTH2.md`: OAuth2 authorization-code integration and dashboard SSO flow.
- `docs/DEPLOYMENT.md`: end-to-end local, Docker, Kubernetes, secrets, observability, and rollback guide.
- `docs/ROADMAP.md`: step-by-step production build plan.
- `frontend/`: static cybersecurity SaaS dashboard prototype.
- `dashboard/`: Next.js 15 TypeScript dashboard port.

## Quick Start

```bash
python3 -m venv .venv
. .venv/bin/activate
pip install -r requirements.txt
python -m uvicorn mcp_firewall.server:app --reload --port 8080
```

Then evaluate a call:

```bash
export MCPF_API_KEY="your-local-api-key"
curl -s http://127.0.0.1:8080/v1/evaluate \
  -H 'content-type: application/json' \
  -H "$(printf 'x-api-key: %s' "$MCPF_API_KEY")" \
  -d '{
    "agent_id": "agent-1",
    "session_id": "session-1",
    "tool_name": "http.get",
    "arguments": {"url": "https://example.com/status"}
  }'
```

## CLI Example

```bash
python -m mcp_firewall.cli \
  --tool-name http.get \
  --arguments '{"url":"http://169.254.169.254/latest/meta-data"}'
```

## Policy Model

The default policy lives in `mcp_firewall/policy.py` and includes:

- Tool allowlist and denylist
- Per-tool max risk
- Required scopes
- Read-only mutation detection
- Blocked metadata hosts
- Secret detection
- Prompt-injection detection
- Suspicious shell-chain detection

## Run Tests

```bash
python -m pytest
```

If `pytest` is not installed:

```bash
python -m pip install pytest
```

## Database Persistence

Set `MCP_FIREWALL_DATABASE_URL` to use SQL persistence for API keys, audit events, and policy decisions.

```bash
export MCP_FIREWALL_DATABASE_URL='postgresql+psycopg://mcp:mcp@localhost:5432/mcp_firewall'
```

## Docker

```bash
docker compose up --build
```

The local stack starts the API, Postgres, and Redis.

## Kubernetes

```bash
kubectl apply -k k8s
```

Replace example secrets and the local image before production deployment.

## Dashboard UI

```bash
python3 -m http.server 4173 -d frontend
```

Open the local server to preview the dashboard prototype.

## Next.js Dashboard

```bash
cd dashboard
npm install
npm run dev
```

The Next.js dashboard runs on port `3001`.
It reads gateway health and can send live tool-call evaluations through the API console.
It also includes JWT login through the backend `/v1/auth/login` endpoint plus SSO/SAML UI scaffolding.
