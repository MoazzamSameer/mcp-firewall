# Build Roadmap

## Step 1: Architecture and Database Design

Completed:

- Production architecture document.
- Multi-service event flow.
- API contracts.
- Threat model.
- Multi-tenant Postgres schema.
- Declarative policy model.

## Step 2: Backend Foundation

Completed:

- Add tenant-aware request context.
- Add JWT and API key authentication.
- Add structured JSONL audit persistence.
- Add in-process rate limiting abstraction.
- Add typed API schemas.

Next backend milestones:

- Replace in-memory policy with database-backed policy loading.
- Replace JSONL audit with PostgreSQL persistence and event streaming.
- Add Redis-backed distributed rate limiting.
- Add OpenTelemetry traces and Prometheus metrics.

## Step 3: Detection Pipeline

Next detection milestones:

- Expand prompt-injection heuristics.
- Add encoding-obfuscation detection.
- Add local embedding interface.
- Add vector similarity provider abstraction.
- Add optional OpenAI classifier adapter with strict timeout.
- Add anomaly scoring worker.

## Step 4: Frontend SaaS Console

Next frontend milestones:

- Next.js dashboard shell.
- Threat overview cards.
- Incident triage table.
- Execution graph visualization.
- Policy builder.
- Audit log explorer.
- Tenant and API key settings.

## Step 5: Production Runtime

Next runtime milestones:

- Docker Compose for local stack.
- Kubernetes manifests.
- NATS or Kafka event bus.
- Grafana dashboard templates.
- Deployment guide.
- Security hardening checklist.
