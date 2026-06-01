# MCP Firewall — Documentation

A zero-trust security gateway that screens Model Context Protocol (MCP) tool calls —
evaluating each against policy, scoring risk, and returning **allow / review / deny** with a
full audit trail — before the call reaches any tool.

> **Two layers of docs.** Some documents describe the **current implementation** (what the
> code does today); others describe the **target platform vision** (where the project is
> headed). Each entry below is tagged so you know which you're reading. When in doubt, the
> 🟢 *as-built* docs are authoritative for the running code.

## Start here

| You are… | Read |
|---|---|
| **Evaluating / integrating** the gateway | [API_REFERENCE](API_REFERENCE.md) → [IMPLEMENTATION](IMPLEMENTATION.md) |
| **Developing** on the codebase | [DEVELOPER_GUIDE](DEVELOPER_GUIDE.md) → [IMPLEMENTATION](IMPLEMENTATION.md) |
| **Deploying / operating** it | [DEPLOYMENT](../docs/DEPLOYMENT.md) → [DOCKER](../docs/DOCKER.md) / [KUBERNETES](../docs/KUBERNETES.md) → [OBSERVABILITY](../docs/OBSERVABILITY.md) |
| **Understanding the long-term design** | [ARCHITECTURE](../docs/ARCHITECTURE.md) → [POLICY_MODEL](../docs/POLICY_MODEL.md) → [ROADMAP](../docs/ROADMAP.md) |

## All documents

### 🟢 As-built (current implementation)
| Doc | What it covers |
|---|---|
| [IMPLEMENTATION.md](IMPLEMENTATION.md) | Function-by-function reference: components, request lifecycle, the real policy engine, persistence, rate limiting, auth, observability |
| [API_REFERENCE.md](API_REFERENCE.md) | All 7 endpoints + `/metrics`, auth, scopes, errors, real request/response examples |
| [DEVELOPER_GUIDE.md](DEVELOPER_GUIDE.md) | Setup, tests, CLI, module map, how to add tools/detectors/endpoints |
| [BACKEND_FOUNDATION.md](../docs/BACKEND_FOUNDATION.md) | Implemented backend components, env vars, persistence & rate-limit modes |

### ⚙️ Operations
| Doc | What it covers |
|---|---|
| [DEPLOYMENT.md](../docs/DEPLOYMENT.md) | End-to-end local → Docker → Kubernetes, secrets, rollback |
| [DOCKER.md](../docs/DOCKER.md) | Image, local Compose stack, hardening notes |
| [KUBERNETES.md](../docs/KUBERNETES.md) | Kustomize manifests, ingress, autoscaling, network policy |
| [OBSERVABILITY.md](../docs/OBSERVABILITY.md) | Prometheus, Grafana, metrics, OpenTelemetry |
| [ALERTING.md](../docs/ALERTING.md) | Prometheus alert rules and routing |
| [OAUTH2.md](../docs/OAUTH2.md) | OAuth2 authorization-code integration and dashboard SSO |
| [CI.md](../docs/CI.md) | GitHub Actions pipeline and local CI commands |

### 🔭 Target vision (not yet fully implemented)
| Doc | What it covers | Reality check |
|---|---|---|
| [ARCHITECTURE.md](../docs/ARCHITECTURE.md) | The full "CrowdStrike for AI agents" platform: 9 services, event bus, vector DB, behavioral monitoring, websocket threat streams | Today: a single FastAPI process, 7 endpoints — see [IMPLEMENTATION](IMPLEMENTATION.md) |
| [POLICY_MODEL.md](../docs/POLICY_MODEL.md) | Declarative **YAML** policies with priorities, conditions, simulation/shadow modes | Today: a hardcoded `FirewallPolicy.production_default()` — see [IMPLEMENTATION §4](IMPLEMENTATION.md#4-the-policy-engine-policypy) |
| [ROADMAP.md](../docs/ROADMAP.md) | Step-by-step plan from the current build toward the vision | — |
| `../database/schema.sql` | Target 22-table multi-tenant schema | Runtime uses 4 tables (`api_keys`, `audit_events`, `policy_decisions`, `schema_migrations`) |

## 60-second mental model

```mermaid
flowchart LR
  A[AI agent / app] -->|"POST /v1/evaluate"| G[MCP Firewall]
  G --> Auth[auth: API key / JWT]
  G --> RL[rate limit per tenant:principal]
  G --> P[policy engine: rules + detectors]
  P --> S[risk score 0-100]
  S --> D{allow / review / deny}
  G --> Audit[(audit: JSONL or Postgres)]
  G --> M[/metrics → Prometheus → Grafana/]
  D -->|allow, via /v1/proxy| T[downstream MCP tool]
```

- **allow** → safe to execute (CLI exits 0; `/v1/proxy` forwards it)
- **review** → human approval recommended (non-allowed)
- **deny** → blocked (critical finding or risk ≥ 80)

See the [project README](../README.md) for the quick-start commands.
