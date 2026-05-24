# Deployment Guide

This guide covers deployment paths for MCP Firewall from local development to production Kubernetes.

## Deployment Targets

- Local Python API for fast backend iteration.
- Docker Compose for full-stack local validation with Postgres, Redis, Prometheus, and Grafana.
- Kubernetes for production-style deployments.
- GitHub Actions for repeatable CI validation and image builds.

## Prerequisites

- Python 3.12 for backend runtime.
- Node 22 for the Next.js dashboard.
- Docker and Docker Compose for container validation.
- Kubernetes 1.29+ for cluster deployment.
- A container registry for production images.
- Managed Postgres and Redis for production.
- A secret manager or sealed-secrets workflow for production credentials.

## Environment Variables

Core backend:

```bash
MCP_FIREWALL_ENVIRONMENT=production
MCP_FIREWALL_DATABASE_URL=postgresql+psycopg://...
MCP_FIREWALL_REDIS_URL=redis://...
MCP_FIREWALL_JWT_SECRET=...
MCP_FIREWALL_API_KEY_PEPPER=...
MCP_FIREWALL_DEFAULT_RATE_LIMIT_PER_MINUTE=120
MCP_FIREWALL_RATE_LIMIT_FAIL_OPEN=false
```

OAuth2:

```bash
MCP_FIREWALL_OAUTH_DEV_MODE=false
MCP_FIREWALL_OAUTH_CLIENT_ID=...
MCP_FIREWALL_OAUTH_CLIENT_SECRET=...
MCP_FIREWALL_OAUTH_AUTHORIZATION_URL=https://idp.example.com/oauth2/authorize
MCP_FIREWALL_OAUTH_TOKEN_URL=https://idp.example.com/oauth2/token
MCP_FIREWALL_OAUTH_USERINFO_URL=https://idp.example.com/oauth2/userinfo
MCP_FIREWALL_OAUTH_REDIRECT_URI=https://gateway.example.com/v1/auth/oauth/callback
MCP_FIREWALL_CORS_ALLOWED_ORIGINS='["https://dashboard.example.com"]'
```

Dashboard:

```bash
NEXT_PUBLIC_MCP_FIREWALL_API_URL=https://gateway.example.com
NEXT_PUBLIC_MCP_FIREWALL_API_KEY=
```

## Local Backend

```bash
python3 -m venv .venv
. .venv/bin/activate
pip install -r requirements.txt
uvicorn mcp_firewall.server:app --host 127.0.0.1 --port 8080 --reload
```

Validate:

```bash
curl -s http://127.0.0.1:8080/health
```

## Local Dashboard

```bash
cd dashboard
npm install
npm run dev
```

The dashboard defaults to `http://127.0.0.1:8080` for API calls.

## Docker Compose Deployment

```bash
docker compose up --build
```

Services:

- API: port `8080`
- Postgres: port `5432`
- Redis: port `6379`
- Prometheus: port `9090`
- Grafana: port `3000`

Use Compose for local end-to-end checks only. Do not use the bundled default passwords in shared or production environments.

## Production Image Build

```bash
docker build -t registry.example.com/mcp-firewall-api:2026.05.25 .
docker push registry.example.com/mcp-firewall-api:2026.05.25
```

Recommended image controls:

- Build from CI only.
- Sign images with your registry or Sigstore workflow.
- Scan images for vulnerabilities.
- Use immutable version tags.
- Avoid deploying `latest`.

## Kubernetes Deployment

1. Replace `k8s/secret.example.yaml` with a real secret source.
2. Replace `mcp-firewall-api:local` with your registry image.
3. Point `MCP_FIREWALL_DATABASE_URL` and `MCP_FIREWALL_REDIS_URL` at managed services.
4. Set a real hostname in `k8s/ingress.yaml`.
5. Apply the manifests.

```bash
kubectl apply -k k8s
```

Check rollout:

```bash
kubectl -n mcp-firewall rollout status deployment/mcp-firewall-api
kubectl -n mcp-firewall get pods
```

Smoke test:

```bash
kubectl -n mcp-firewall port-forward service/mcp-firewall-api 8080:8080
curl -s http://127.0.0.1:8080/health
```

## Database Migration Strategy

The current service initializes foundation persistence tables at startup. For production, move schema changes into a dedicated migration job before rolling API pods.

Recommended rollout order:

1. Run migration job.
2. Verify schema version.
3. Deploy API pods.
4. Run smoke tests.
5. Enable traffic.

## Secrets Strategy

Do not commit real secrets. Use one of:

- External Secrets Operator.
- Sealed Secrets.
- Cloud KMS mounted through workload identity.
- Managed platform secret injection.

Rotate these before production launch:

- `MCP_FIREWALL_JWT_SECRET`
- `MCP_FIREWALL_API_KEY_PEPPER`
- `MCP_FIREWALL_OAUTH_CLIENT_SECRET`
- Postgres credentials
- Redis credentials, if enabled

## Observability Rollout

Required signals:

- `/health` for readiness and liveness.
- `/metrics` for Prometheus.
- Structured JSON logs to stdout.
- Optional OTLP traces through `MCP_FIREWALL_OTEL_EXPORTER_OTLP_ENDPOINT`.

Deploy or configure:

- Prometheus scrape for `/metrics`.
- Grafana dashboard from `observability/grafana/dashboards`.
- Alert rules from `observability/prometheus/rules`.
- Log export to SIEM.

## Production Hardening

- Disable `MCP_FIREWALL_OAUTH_DEV_MODE`.
- Remove `MCP_FIREWALL_BOOTSTRAP_API_KEY`.
- Enforce HTTPS on all ingress paths.
- Use managed Postgres and Redis with private networking.
- Confirm network policies are enforced by the cluster CNI.
- Set resource requests and limits from load tests.
- Use HPA with latency, CPU, and saturation metrics.
- Enable WAF or API gateway protections in front of public ingress.
- Configure tenant-specific CORS origins.
- Route critical alerts to on-call.

## Rollback

Rollback API deployment:

```bash
kubectl -n mcp-firewall rollout undo deployment/mcp-firewall-api
```

Rollback to a known image:

```bash
kubectl -n mcp-firewall set image deployment/mcp-firewall-api api=registry.example.com/mcp-firewall-api:previous
```

Rollback checklist:

- Confirm `/health` returns `ok`.
- Confirm `/metrics` is scraped.
- Run a safe `/v1/evaluate` request.
- Check deny/review rates for unexpected spikes.
- Confirm audit persistence is writing.

## Release Checklist

- CI is green.
- Docker image is built, scanned, and signed.
- Secrets are provisioned outside Git.
- OAuth2 redirect URI matches the deployed hostname.
- Managed Postgres and Redis are reachable from the cluster.
- Kubernetes manifests apply cleanly.
- `/health`, `/metrics`, and `/v1/auth/oauth/authorize` work.
- Dashboard can log in and evaluate a safe tool call.
- Alerts are loaded and routed.
- Rollback image is known.
