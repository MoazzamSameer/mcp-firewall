# AI Agent Security Gateway Architecture

## Product Positioning

MCP Firewall is a zero-trust security gateway for AI agents, MCP servers, APIs, and tool-calling systems. It sits between autonomous agents and all external or internal capabilities, enforcing identity, authorization, policy, behavioral risk, auditability, and response filtering before any tool call executes.

The design goal is a production SaaS platform in the category of "CrowdStrike for AI agents" and "Cloudflare for MCP": low-latency inline protection, broad observability, high-confidence threat detection, and enterprise-grade compliance.

## Core Security Principles

- Deny by default for unknown agents, tools, tenants, and scopes.
- Every request is tenant-scoped, identity-bound, and policy-evaluated.
- Tool permissions are least-privilege and context-aware.
- Sensitive data is encrypted at rest and redacted before downstream logging.
- Runtime decisions are explainable and replayable.
- Detection combines deterministic rules, behavioral baselines, semantic similarity, and optional LLM classification.
- Gateway enforcement remains available even if optional AI classifiers or vector stores are degraded.
- All policy, secret, audit, and replay data is isolated by tenant.

## High-Level Architecture

```mermaid
flowchart LR
  Agent[AI Agent / App] --> Edge[API Gateway Layer]
  Edge --> Auth[Identity + API Key Service]
  Edge --> Policy[Policy Engine]
  Policy --> Detection[Threat Detection Engine]
  Detection --> Risk[Risk Scoring Service]
  Risk --> Decision{Allow / Review / Deny}
  Decision -->|Allow| Proxy[MCP/API Proxy]
  Decision -->|Review| Queue[Human Review / Simulation]
  Decision -->|Deny| Block[Block + Response Filter]
  Proxy --> Tool[MCP Server / Tool / API]
  Tool --> OutputFilter[Output Filter]
  OutputFilter --> Agent
  Edge --> Events[NATS/Kafka Event Bus]
  Events --> Audit[Audit + Forensics]
  Events --> Monitor[Behavioral Monitoring]
  Events --> SIEM[SIEM/Webhooks/Slack/Teams]
  Monitor --> Detection
```

## Service Architecture

### 1. Edge Gateway

Responsibilities:

- Terminates inbound API requests from agents, SDKs, and MCP clients.
- Validates tenant, organization, API key, JWT, OAuth2 token, and request signature.
- Normalizes tool calls into an internal `ToolInvocation` contract.
- Applies coarse rate limits and IP reputation checks.
- Emits structured OpenTelemetry spans and security events.

Recommended implementation:

- FastAPI for the reference implementation.
- Envoy or NGINX ingress for production edge.
- Redis-backed distributed rate limiting.
- mTLS support for enterprise agent runners.

### 2. Identity and Tenant Service

Responsibilities:

- Organizations, tenants, environments, users, teams, service accounts.
- JWT auth, RBAC, API keys, OAuth2 connections.
- SSO/SAML and SCIM integration boundaries.
- Tenant-aware request context generation.

### 3. Policy Engine

Responsibilities:

- Declarative allow, deny, and conditional policies.
- Agent-to-tool permissions.
- Parameter validation and constraints.
- Time, IP, environment, session, and risk-based conditions.
- Policy simulation mode.
- Policy versioning and staged rollout.

Policy decisions must be deterministic, fast, and auditable. AI classifiers can raise or lower risk, but final enforcement should always be explainable through policy evidence.

### 4. Threat Detection Engine

Responsibilities:

- Prompt-injection heuristics.
- Jailbreak pattern detection.
- Encoding and obfuscation detection.
- Secret and credential leakage detection.
- Suspicious execution-chain detection.
- Semantic similarity matching against known attack corpora.
- Optional LLM classification with strict timeout and fallback.

### 5. Behavioral Monitoring

Responsibilities:

- Builds per-agent and per-tool behavioral baselines.
- Detects anomalous rate, sequence, scope, and data-access patterns.
- Tracks agent drift and privilege creep.
- Produces anomaly scores used by the risk service.

### 6. Risk Scoring Service

Responsibilities:

- Combines policy findings, behavioral anomalies, threat intel, secret detection, IP reputation, tenant sensitivity, and tool criticality.
- Returns a bounded score from 0 to 100.
- Maps score to `allow`, `review`, or `deny`.
- Provides explainable contributing factors.

### 7. MCP/API Proxy

Responsibilities:

- Forwards approved MCP requests to downstream servers.
- Enforces execution sandbox rules.
- Applies response filtering before returning results.
- Tracks latency, retries, and downstream failures.
- Detects malicious MCP server behavior through output inspection.

### 8. Audit and Forensics

Responsibilities:

- Stores prompts, outputs, decisions, policy evaluations, blocked actions, traces, redactions, and replay snapshots.
- Supports export and compliance reports.
- Enables incident investigation with complete execution timelines.
- Uses immutable append-only event storage for high-integrity records.

### 9. Realtime UI and Session Replay

Responsibilities:

- Websocket streams for live incidents and threat events.
- Execution graph visualization.
- Session replay timeline.
- Policy simulation and "what would have happened" analysis.

## Event Flow

```mermaid
sequenceDiagram
  participant A as Agent
  participant G as Gateway
  participant I as Identity
  participant P as Policy Engine
  participant D as Detection Engine
  participant R as Risk Scorer
  participant T as Tool/MCP Server
  participant E as Event Bus
  participant U as Dashboard

  A->>G: Tool invocation
  G->>I: Authenticate tenant + principal
  I-->>G: Request context
  G->>P: Evaluate policy
  P->>D: Analyze prompt, tool, args, chain
  D->>R: Findings + anomaly signals
  R-->>P: Risk score + action
  P-->>G: Decision evidence
  G->>E: Emit security event
  E-->>U: Realtime update
  alt Allow
    G->>T: Forward invocation
    T-->>G: Tool output
    G->>D: Filter output
    G-->>A: Sanitized response
  else Review
    G-->>A: Review required
  else Deny
    G-->>A: Blocked response
  end
```

## Database Architecture

Primary store:

- PostgreSQL for tenant, policy, identity, audit metadata, incidents, and configuration.

Supporting stores:

- Redis for rate limits, short-lived session state, replay cursors, and hot counters.
- Kafka or NATS for event streaming.
- Object storage for large replay artifacts, raw payload archives, and exports.
- Vector database for semantic attack signatures and prompt/output embeddings.

## Multi-Tenant Isolation

Tenant isolation is enforced at every layer:

- Every table includes `tenant_id` unless it is a global reference table.
- Row-level security should be enabled in production.
- API keys and JWTs bind every request to exactly one tenant.
- Per-tenant encryption keys protect secrets and sensitive payload fields.
- Event bus topics are partitioned by tenant or include tenant-bound authorization.
- Billing and usage are derived from immutable metering events.

## API Contracts

### Evaluate Tool Call

`POST /v1/evaluate`

Request:

```json
{
  "agent_id": "agent-prod-7",
  "session_id": "sess_01H",
  "tool_name": "crm.read",
  "arguments": {"account_id": "acct_123"},
  "scopes": ["crm:read"],
  "user_confirmed": false
}
```

Response:

```json
{
  "decision": "allow",
  "allowed": true,
  "risk_score": 12,
  "request_hash": "sha256...",
  "checked_at": "2026-05-24T10:45:00Z",
  "findings": []
}
```

### Proxy Tool Call

`POST /v1/proxy`

Adds `upstream_url` to the evaluate request. The gateway forwards only if the decision is `allow`.

### Websocket Threat Stream

`GET /v1/ws/threats?tenant_id=...`

Server events:

```json
{
  "type": "threat.detected",
  "incident_id": "inc_123",
  "severity": "high",
  "agent_id": "agent-prod-7",
  "tool_name": "shell.execute",
  "risk_score": 91
}
```

## Frontend Information Architecture

Pages:

- Dashboard: active threats, blocked actions, risky agents, anomalies, usage analytics.
- Incidents: triage queue with severity, timeline, evidence, and assignments.
- Execution Graph: node graph of agents, tools, APIs, escalations, and blocked events.
- Policy Builder: declarative policy authoring, simulation, versioning, and rollout.
- Tenant Management: organizations, environments, users, teams, billing, API keys.
- Audit Logs: searchable immutable logs with export.
- Alerts: Slack, Teams, webhook, SIEM routing.
- Settings: SSO/SAML, SCIM, secrets vault, retention, data residency.

UI style:

- Dark cybersecurity SaaS.
- Glassmorphism panels with restrained neon accents.
- Realtime charts and animated execution graphs.
- Risk heatmaps and severity-coded timelines.

## Threat Model

### Assets

- Tenant secrets and API keys.
- Agent prompts, hidden instructions, and tool outputs.
- Internal APIs and MCP tools.
- Audit logs and replay artifacts.
- Policy definitions and enforcement state.

### Trust Boundaries

- Agent to gateway.
- Gateway to downstream MCP servers.
- Gateway to classifier providers.
- Gateway to event bus.
- SaaS control plane to tenant data plane.
- Dashboard user to tenant resources.

### Primary Threats

- Prompt injection causing unauthorized tool use.
- Tool output containing malicious instructions.
- Agent privilege escalation through chained tools.
- Credential leakage through prompts, outputs, logs, or exports.
- Malicious MCP server returning poisoned data.
- Compromised API key replay.
- Tenant data crossover.
- Denial-of-wallet from runaway autonomous agents.

### Controls

- Request authentication and signed tool invocations.
- Tenant-scoped RBAC and row-level security.
- Deny-by-default policy engine.
- Secret redaction before logging.
- Behavioral rate limits and anomaly detection.
- Output filtering and downstream response scanning.
- Immutable audit trails.
- Incident replay and SIEM export.

## Deployment Topology

```mermaid
flowchart TB
  Ingress[Ingress / WAF] --> Gateway[Gateway Pods]
  Gateway --> Redis[(Redis)]
  Gateway --> Postgres[(PostgreSQL)]
  Gateway --> Bus[NATS/Kafka]
  Gateway --> Detection[Detection Pods]
  Detection --> Vector[(Vector DB)]
  Bus --> Workers[Audit + Anomaly Workers]
  Workers --> ObjectStore[(Object Storage)]
  UI[Next.js Dashboard] --> Gateway
  Prom[Prometheus] --> Gateway
  Grafana[Grafana] --> Prom
```

## Scaling Strategy

- Keep gateway stateless and horizontally scalable.
- Use Redis for distributed rate limits and hot session state.
- Partition event streams by tenant and event type.
- Store full payload archives asynchronously after inline redaction.
- Run AI classifiers out of band or with strict latency budgets.
- Use vector search as a signal, not a hard dependency for enforcement.
- Separate control plane workloads from data plane enforcement.
- Prefer regional deployment for enterprise latency and data residency.

