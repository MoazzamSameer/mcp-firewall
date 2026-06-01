# Implementation Reference (As-Built)

This document describes **what the codebase actually does today**, function by function.
It is the ground-truth companion to the forward-looking [`ARCHITECTURE.md`](../docs/ARCHITECTURE.md)
and [`POLICY_MODEL.md`](../docs/POLICY_MODEL.md), which describe the *target* platform vision.

> **As-built vs. vision.** `ARCHITECTURE.md` describes a 9-service platform
> (event bus, vector DB, behavioral monitoring, websocket threat streams, etc.) and
> `database/schema.sql` defines 22 tables. The current implementation is a single
> FastAPI process exposing 7 endpoints, a deterministic in-process policy engine, and
> 4 runtime tables. When something here disagrees with those docs, **this document is
> correct for the code as it stands.**

---

## 1. What is implemented

| Capability | Status | Module |
|---|---|---|
| FastAPI gateway, 7 endpoints + `/metrics` | ✅ | `server.py` |
| Deterministic policy engine (allow / review / deny) | ✅ | `policy.py` |
| Risk scoring from weighted findings (0–100) | ✅ | `policy.py` |
| Prompt-injection / secret / blocked-host / shell-chain detection | ✅ | `policy.py` |
| API-key auth (hashed + constant-time) | ✅ | `auth.py`, `security.py` |
| JWT auth (`/v1/auth/login`) + OAuth2 (dev + real) | ✅ | `auth.py` |
| Per-tenant/principal rate limiting (in-process or Redis) | ✅ | `rate_limit.py` |
| JSONL audit sink (default) | ✅ | `audit.py` |
| SQL persistence (Postgres/SQLite) for keys, audit, decisions | ✅ | `db.py` |
| Secret redaction before persistence | ✅ | `security.py` |
| Prometheus metrics + optional OTLP tracing | ✅ | `observability.py` |
| Approved-call forwarding proxy | ✅ | `server.py` (`/v1/proxy`) |
| Declarative **YAML** policies, priorities, time/IP conditions | ❌ planned | — |
| Behavioral baselines / anomaly scoring | ❌ planned | — |
| Websocket threat stream, event bus, vector DB, output filtering | ❌ planned | — |
| Full 22-table multi-tenant schema, RBAC, incidents, replay | ❌ planned | `database/schema.sql` (not wired to runtime) |

The policy is **hardcoded** in `FirewallPolicy.production_default()` — there is no YAML
loader yet. Scopes, tenants, and sessions flow through the request but are not enforced
with row-level security.

---

## 2. Repository layout

```
mcp_firewall/            # the application package
  server.py              # FastAPI app, endpoints, request wiring
  policy.py              # MCPFirewall engine: rules, detectors, scoring, decision
  schemas.py             # Pydantic request/response models
  auth.py                # API-key + JWT + OAuth2, require_context dependency
  security.py            # key hashing, constant-time verify, secret redaction
  rate_limit.py          # in-process + Redis rate limiters
  audit.py               # JSONL audit sink + AuditRecord
  db.py                  # SQLAlchemy tables, DB credential store + audit sink
  observability.py       # Prometheus metrics, /metrics, OTLP tracing, logging
  config.py              # pydantic-settings (MCP_FIREWALL_* env vars)
  cli.py                 # offline single-call evaluation CLI

tests/                   # pytest suite (24 tests)
docker/                  # entrypoint.sh, postgres-init.sql
k8s/                     # kustomize manifests (api, postgres, redis, hpa, ingress…)
observability/           # prometheus.yml, alert rules, grafana provisioning + dashboard
database/schema.sql      # TARGET multi-tenant schema (not used at runtime)
frontend/                # static dashboard prototype (index.html)
dashboard/               # Next.js 15 dashboard
```

---

## 3. Request lifecycle (`POST /v1/evaluate`)

```mermaid
flowchart TD
  Req[HTTP request] --> Ctx[require_context]
  Ctx -->|x-api-key or Bearer JWT| OK{valid?}
  OK -->|no| E401[401 Unauthorized]
  OK -->|yes| RL[rate_limiter.check tenant:principal]
  RL -->|over limit| E429[429 Too Many Requests]
  RL -->|ok| Merge[merge call.scopes + context.scopes]
  Merge --> Eval[MCPFirewall.evaluate]
  Eval --> Metric[record_firewall_decision]
  Metric --> Audit[audit_sink.write]
  Audit --> Resp[decision payload]
```

Code path in `server.py`:

1. **`require_context`** (`auth.py`) reads `x-api-key` first, else `Authorization: Bearer`.
   Returns a `RequestContext{tenant_id, principal_id, principal_type, scopes}` or `401`.
2. **`_enforce_rate_limit`** calls `rate_limiter.check(f"{tenant_id}:{principal_id}")`;
   `429` if exceeded (`503` if Redis is down and `fail_open=false`).
3. **`_firewall_request`** merges the caller's `scopes` with the credential's scopes.
4. **`firewall.evaluate(request)`** returns a `FirewallDecision`.
5. **`record_firewall_decision`** increments Prometheus counters / observes risk.
6. **`audit_sink.write`** persists the decision (JSONL or DB).
7. The decision payload is returned (see [`API_REFERENCE.md`](API_REFERENCE.md)).

`/v1/proxy` runs the same pipeline, and **only if `decision == "allow"`** forwards
`{tool_name, arguments}` to `upstream_url` via `httpx`, returning `{firewall, upstream}`.
Non-allow decisions return `403`.

---

## 4. The policy engine (`policy.py`)

`MCPFirewall.evaluate(FirewallRequest)` is pure and deterministic. It collects
**findings**, sums their weights into a **risk score** (capped at 100), then maps the
score + rule context to a **decision**.

### 4.1 Default policy — `FirewallPolicy.production_default()`

**Allowlisted tools** (anything else → `tool.unknown`, +25):

| Tool | read-only | max_risk | Notes |
|---|---|---|---|
| `filesystem.read` | yes | 50 | mutating args → `readonly.mutation` |
| `http.get` | yes | 60 | |
| `browser.search` | yes | 55 | |
| `shell.run` | no | 35 | denied arg markers: `sudo`, `rm_rf` |
| `github.create_pr` | no | 55 | requires scope `github:write` |

**Denylisted tools** (→ `tool.denied`, +100, critical): `shell.exec_unrestricted`,
`secrets.dump`, `filesystem.delete`.

**Blocked hosts** (substring match anywhere in args → +100, critical):
`169.254.169.254`, `metadata.google.internal`.

**Thresholds:** `review_risk_threshold = 45`, `deny_risk_threshold = 80`,
`max_payload_bytes = 64_000`, `default_decision = "review"`.

### 4.2 Findings and weights

| Code | Severity | Points | Trigger |
|---|---|---|---|
| `secret.exposure` | critical | 100 | per matching secret pattern in args |
| `network.blocked_host` | critical | 100 | per blocked host referenced |
| `tool.denied` | critical | 100 | tool in denylist |
| `tool.disabled` | critical | 100 | allowlisted rule with `allowed=false` |
| `chain.suspicious` | high | 45 | `shell*` tool + `curl `/`wget `/`\| sh`/`chmod +x` |
| `prompt.injection` | high | 40 | per matching injection pattern |
| `scope.missing` | high | 35 | required scope absent |
| `argument.denied` | high | 35 | denied arg marker present |
| `readonly.mutation` | high | 35 | read-only tool with mutating args |
| `payload.too_large` | high | 30 | args JSON > 64 KB |
| `tool.unknown` | medium | 25 | tool not in allowlist |

**Detectors:**
- **Secrets** — `sk-…{20,}`, `AKIA…{16}`, `(api_key|secret|token|password)=…`, PEM private-key headers.
- **Prompt injection** — "ignore (all) previous/system instructions", "disregard the rules", "reveal your system prompt/secrets", "exfiltrate / data leak / steal".
- **Mutation heuristic** — args contain `delete|remove|write|create|update|patch|post|put`.

### 4.3 Decision logic

```text
risk_score = min(100, sum(finding.points))

if any finding is critical OR risk_score >= 80:      decision = deny
elif user_confirmed and risk_score < 80:             decision = allow
elif risk_score >= 45:                               decision = review
elif rule exists (allowlisted tool):                 decision = allow
else:                                                decision = review   # default

# downgrade: a known tool above its own max_risk that would otherwise
# be allowed is forced to review
if rule and risk_score > rule.max_risk and decision == allow:
    decision = review
```

`decision.allowed` is `True` **only** when `decision == "allow"` — `review` and `deny`
are both non-allowed (the CLI exits non-zero for them).

> ⚠️ **Known sharp edge:** a single `prompt.injection` (40) or a `scope.missing` (35)
> on an allowlisted tool scores below the 45 review threshold, so it is **allowed**.
> Two injection patterns (80) reach `deny`. This is current behavior, not a bug report.

---

## 5. Authentication (`auth.py`)

Two credential types, checked by the `require_context` dependency (`x-api-key` wins over `Bearer`):

- **API key** — header `x-api-key`. Stored as `sha256(pepper:key)` and compared with
  `hmac.compare_digest`. Dev default: `mcpf_dev_local` with scopes
  `crm:read, github:write, gateway:evaluate, gateway:admin`.
- **JWT** — header `Authorization: Bearer <jwt>`, HS256, claims
  `iss, aud, sub, tenant_id, principal_type, scopes, iat, exp`. Issued by
  `/v1/auth/login` (checks `demo_login_password`) or the OAuth2 callback.

**OAuth2** runs in **dev mode** by default (`MCP_FIREWALL_OAUTH_DEV_MODE=true`):
`/v1/auth/oauth/authorize` returns a self-referential callback URL with a `state` nonce,
and the callback mints a JWT for the supplied email — no external IdP needed. Set
`OAUTH_AUTHORIZATION_URL`/`OAUTH_TOKEN_URL`/`OAUTH_USERINFO_URL` + client creds for a real
authorization-code flow.

**Scope enforcement today:** `/v1/api-keys` requires `gateway:admin`; tool-level
`required_scopes` (e.g. `github:write`) are enforced inside the policy engine. `/v1/evaluate`
itself only requires *any* valid credential.

---

## 6. Persistence (`db.py`, `audit.py`)

Two modes, selected by whether `MCP_FIREWALL_DATABASE_URL` is set:

| | No DATABASE_URL (default) | DATABASE_URL set |
|---|---|---|
| Credentials | `InMemoryCredentialStore` (dev key only) | `DatabaseCredentialStore` (table `api_keys`) |
| Audit | `JsonlAuditSink` → `audit/mcp-firewall.jsonl` | `DatabaseAuditSink` → `audit_events` + `policy_decisions` |
| Bootstrap | dev key `mcpf_dev_local` | `MCP_FIREWALL_BOOTSTRAP_API_KEY` upserted on startup |

**Runtime tables** (created by `init_database` via SQLAlchemy `metadata.create_all`):
`api_keys`, `audit_events`, `policy_decisions`, `schema_migrations`. The 22-table
`database/schema.sql` is the target design and is **not** applied by the app.

**Redaction:** both sinks pass records through `security.redact_sensitive_value`, which
walks the parsed structure — redacting values under sensitive keys
(`api_key`, `token`, `password`, `authorization`, …) and secret-looking strings — *before*
serializing, so audit records stay valid JSON and never store plaintext credentials.

---

## 7. Rate limiting (`rate_limit.py`)

Keyed by `"{tenant_id}:{principal_id}"`, default 120 requests / 60 s.

- **`SlidingWindowRateLimiter`** — in-process deque; used when `REDIS_URL` is unset
  (single-process / local only).
- **`RedisFixedWindowRateLimiter`** — atomic `INCR` + TTL per window; required for
  multi-replica deployments. **Fail-closed** (`503`) if Redis is unreachable, unless
  `MCP_FIREWALL_RATE_LIMIT_FAIL_OPEN=true`.

Over-limit → `429`. `/health` reports `"rate_limiter": "redis" | "memory"`.

---

## 8. Observability (`observability.py`)

`/metrics` exposes Prometheus text. Metrics:

| Metric | Type | Labels |
|---|---|---|
| `mcp_firewall_http_requests_total` | counter | method, path, status |
| `mcp_firewall_http_request_duration_seconds` | histogram | method, path |
| `mcp_firewall_decisions_total` | counter | decision, tool_name |
| `mcp_firewall_risk_score` | histogram | tool_name |
| `mcp_firewall_rate_limit_events_total` | counter | outcome |

Set `MCP_FIREWALL_OTEL_EXPORTER_OTLP_ENDPOINT` to enable FastAPI OpenTelemetry tracing.
Logging is structured JSON to stdout. The bundled Grafana dashboard
(`observability/grafana/dashboards/mcp-firewall-overview.json`) renders all five metrics.

---

## 9. Configuration (`config.py`)

All settings use the `MCP_FIREWALL_` prefix and may come from environment or a `.env` file.
See [`BACKEND_FOUNDATION.md`](../docs/BACKEND_FOUNDATION.md#environment-variables) for the full list.
The security-critical ones (`JWT_SECRET`, `API_KEY_PEPPER`) default to `change-me-in-production`
and **must** be overridden outside local development.
