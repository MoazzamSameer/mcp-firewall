# API Reference

Complete reference for the MCP Firewall gateway HTTP API. All examples are real
request/response pairs against the local stack (`http://127.0.0.1:8080`).

Interactive docs are served by FastAPI at **`/docs`** (Swagger UI) and **`/openapi.json`**.

## Base URL & versioning

```
http://127.0.0.1:8080      # local
```

All functional endpoints are under `/v1`. `/health` and `/metrics` are unversioned.

## Authentication

Every `/v1` endpoint except the auth endpoints requires **one** of:

| Method | Header | Notes |
|---|---|---|
| API key | `x-api-key: <key>` | Checked first. Dev default: `mcpf_dev_local`. |
| JWT bearer | `Authorization: Bearer <jwt>` | From `/v1/auth/login` or OAuth callback. |

Missing/invalid credentials → **`401`**:

```json
{ "detail": "Missing or invalid gateway credentials." }
```

### Scopes

| Scope | Grants |
|---|---|
| `gateway:evaluate` | intended for `/v1/evaluate`, `/v1/proxy` |
| `gateway:admin` | **required** for `POST /v1/api-keys` |
| `github:write` | satisfies `github.create_pr` tool rule |
| `crm:read` | example tenant scope |

The dev key and login-issued JWTs carry all four scopes.

## Error model

| Status | Meaning |
|---|---|
| `400` | Bad request (e.g. invalid OAuth `state`, proxy upstream host not allowlisted) |
| `401` | Missing or invalid credentials |
| `403` | Authenticated but not authorized (e.g. `/v1/api-keys` without `gateway:admin`; `/v1/proxy` when decision ≠ allow) |
| `422` | Request body failed schema validation |
| `429` | Rate limit exceeded for the tenant/principal |
| `503` | Rate limiter (Redis) unavailable and fail-closed |

Errors use FastAPI's shape: `{ "detail": <string | object> }`.

---

## `GET /health`

Liveness + active configuration. No auth.

```bash
curl -s http://127.0.0.1:8080/health
```
```json
{
  "status": "ok",
  "service": "mcp-firewall",
  "environment": "local",
  "rate_limiter": "redis"
}
```
`rate_limiter` is `"redis"` when `MCP_FIREWALL_REDIS_URL` is set, else `"memory"`.

---

## `POST /v1/evaluate`

Screen a single tool call. Returns a decision **without** executing anything.

**Request body** (`ToolCall`):

| Field | Type | Required | Default |
|---|---|---|---|
| `agent_id` | string | yes | |
| `session_id` | string | yes | |
| `tool_name` | string | yes | |
| `arguments` | object | no | `{}` |
| `scopes` | string[] | no | `[]` (merged with credential scopes) |
| `user_confirmed` | bool | no | `false` |

**Response** (`DecisionResponse`):

| Field | Type | Description |
|---|---|---|
| `decision` | `"allow" \| "review" \| "deny"` | enforcement outcome |
| `allowed` | bool | `true` only when `decision == "allow"` |
| `risk_score` | int (0–100) | sum of finding weights, capped |
| `request_hash` | string | SHA-256 of the canonical arguments |
| `checked_at` | RFC3339 timestamp | |
| `findings` | Finding[] | `{ code, severity, message, points }` |

**Example — safe call (allow):**
```bash
curl -s http://127.0.0.1:8080/v1/evaluate \
  -H 'content-type: application/json' -H 'x-api-key: mcpf_dev_local' \
  -d '{"agent_id":"agent-1","session_id":"s1","tool_name":"http.get",
       "arguments":{"url":"https://example.com/status"}}'
```
```json
{
  "decision": "allow", "allowed": true, "risk_score": 0,
  "request_hash": "9f43b3edbac8…", "checked_at": "2026-05-31T03:47:34.899268+00:00",
  "findings": []
}
```

**Example — SSRF to cloud metadata (deny):**
```bash
curl -s http://127.0.0.1:8080/v1/evaluate \
  -H 'content-type: application/json' -H 'x-api-key: mcpf_dev_local' \
  -d '{"agent_id":"agent-1","session_id":"s1","tool_name":"http.get",
       "arguments":{"url":"http://169.254.169.254/latest/meta-data"}}'
```
```json
{
  "decision": "deny", "allowed": false, "risk_score": 100,
  "request_hash": "4601342ec40a…", "checked_at": "2026-05-31T03:47:34.925071+00:00",
  "findings": [
    { "code": "network.blocked_host", "severity": "critical",
      "message": "Blocked host referenced: 169.254.169.254.", "points": 100 }
  ]
}
```

See [`IMPLEMENTATION.md` §4](IMPLEMENTATION.md#4-the-policy-engine-policypy) for the full
finding catalog and decision logic.

---

## `POST /v1/proxy`

Evaluate **and**, if `allow`, forward the call to a downstream MCP server/tool.

Body = `ToolCall` **plus**:

| Field | Type | Required |
|---|---|---|
| `upstream_url` | string | yes |

- If `decision != "allow"` → **`403`** with the decision payload in `detail`.
- If `MCP_FIREWALL_ALLOWED_PROXY_HOSTS` is set and `upstream_url` doesn't match → **`400`**.
- On allow, the gateway POSTs `{tool_name, arguments}` to `upstream_url` and returns:

```json
{ "firewall": { /* DecisionResponse */ }, "upstream": { /* downstream JSON */ } }
```

---

## `POST /v1/auth/login`

Exchange demo credentials for a JWT. No prior auth required.

```bash
curl -s http://127.0.0.1:8080/v1/auth/login \
  -H 'content-type: application/json' \
  -d '{"tenant_id":"tenant-dev","email":"security@example.com","password":"mcpf-dev-password"}'
```
```json
{
  "access_token": "eyJhbGciOiJIUzI1NiIs…",
  "token_type": "bearer",
  "expires_in": 3600,
  "tenant_id": "tenant-dev",
  "principal_id": "user-security_at_example_com",
  "scopes": ["crm:read","github:write","gateway:evaluate","gateway:admin"]
}
```
Wrong password → **`401`**. The password is `MCP_FIREWALL_DEMO_LOGIN_PASSWORD`
(default `mcpf-dev-password`). Use the token as `Authorization: Bearer <access_token>`.

---

## `GET /v1/auth/oauth/authorize`

Begin an OAuth2 authorization-code flow. Query: `tenant_id` (default `tenant-dev`).

```bash
curl -s 'http://127.0.0.1:8080/v1/auth/oauth/authorize?tenant_id=tenant-dev'
```
```json
{
  "authorization_url": "http://127.0.0.1:8080/v1/auth/oauth/callback?code=dev-oauth-code&state=g2oBJ5…&email=security%40example.com",
  "state": "g2oBJ5…"
}
```
In **dev mode** (default) the `authorization_url` points back at the callback below.
With a real IdP configured, it points at the provider's authorize endpoint.

## `GET /v1/auth/oauth/callback`

Query: `code`, `state` (required), `email` (optional, dev mode). Validates `state`,
then issues a JWT (same shape as `/v1/auth/login` plus `provider_subject` and `email`).
Invalid/unknown `state` → **`400`**.

---

## `POST /v1/api-keys`

Mint a new API key. **Requires `gateway:admin`.** Returns the key **once** (plaintext) —
store it immediately.

**Request** (`ApiKeyCreateRequest`):

| Field | Type | Required | Default |
|---|---|---|---|
| `tenant_id` | string | yes | |
| `principal_id` | string | yes | |
| `name` | string | yes | |
| `principal_type` | `"user"\|"service_account"\|"agent"` | no | `service_account` |
| `scopes` | string[] | no | `[]` |

```bash
curl -s -X POST http://127.0.0.1:8080/v1/api-keys \
  -H 'content-type: application/json' -H 'x-api-key: mcpf_dev_local' \
  -d '{"tenant_id":"tenant-dev","principal_id":"svc-ci","principal_type":"service_account",
       "name":"ci-runner","scopes":["gateway:evaluate"]}'
```
```json
{
  "api_key": "mcpf_I5ojH7TQvOOFKHK2k0vYAeuaRr4iWQubcM09RZRNKLw",
  "key_hash": "13c64178f79c…",
  "tenant_id": "tenant-dev",
  "scopes": ["gateway:evaluate"]
}
```
Without `gateway:admin` → **`403`** (`"API key creation requires gateway:admin scope."`).
The key persists to the `api_keys` table only when `MCP_FIREWALL_DATABASE_URL` is set;
otherwise it lives in the in-memory store for the process lifetime.

---

## `GET /metrics`

Prometheus exposition format. No auth. See
[`IMPLEMENTATION.md` §8](IMPLEMENTATION.md#8-observability-observabilitypy) for the metric list.
