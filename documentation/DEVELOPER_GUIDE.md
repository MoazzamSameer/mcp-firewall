# Developer Guide

How to set up, run, test, and extend MCP Firewall. For *what the code does*, see
[`IMPLEMENTATION.md`](IMPLEMENTATION.md); for the HTTP contract, see
[`API_REFERENCE.md`](API_REFERENCE.md); for production, see [`DEPLOYMENT.md`](../docs/DEPLOYMENT.md).

## Prerequisites

- **Python 3.9+** (CI/image uses 3.12; the package targets `>=3.9`).
- **Docker + Docker Compose** — only for the full stack (Postgres, Redis, Prometheus, Grafana).
- Postgres/Redis are **optional** locally; without them the gateway uses an in-memory
  credential store, a JSONL audit log, and an in-process rate limiter.

## Local setup (no Docker)

```bash
python3 -m venv .venv
. .venv/bin/activate
pip install -r requirements.txt

# run the gateway with autoreload
python -m uvicorn mcp_firewall.server:app --reload --port 8080
```

Smoke test it (the dev API key is `mcpf_dev_local`):

```bash
curl -s http://127.0.0.1:8080/health
curl -s http://127.0.0.1:8080/v1/evaluate \
  -H 'content-type: application/json' -H 'x-api-key: mcpf_dev_local' \
  -d '{"agent_id":"a","session_id":"s","tool_name":"http.get","arguments":{"url":"https://example.com"}}'
```

In this mode, audit records are written to `audit/mcp-firewall.jsonl` (gitignored).

## Offline CLI

Evaluate a single call without running the server — handy for trying policy changes:

```bash
python -m mcp_firewall.cli --tool-name http.get \
  --arguments '{"url":"http://169.254.169.254/latest/meta-data"}'
```
Exit code is `0` for `allow`, non-zero for `review`/`deny`. Flags: `--agent-id`,
`--session-id`, `--scope` (repeatable), `--user-confirmed`, `--audit-log`.

## Running tests

```bash
python -m pytest          # 24 tests
python -m pytest -v       # verbose
python -m pytest tests/test_policy.py::test_denies_metadata_host
```

Config lives in `pyproject.toml` (`pythonpath=["."]`, `testpaths=["tests"]`). DB tests use
SQLite in-memory, so no database is required to run the suite.

> **Tip:** if your shell's working directory isn't the repo root, call the venv by absolute
> path: `/path/to/mcp-firewall/.venv/bin/python -m pytest /path/to/mcp-firewall`.

## Full stack (Docker)

```bash
docker compose up --build -d
```
Brings up **api** (`:8080`), **postgres** (`:5432`), **redis** (`:6379`),
**prometheus** (`:9090`), **grafana** (`:3000`, `admin`/`admin`). In this mode the API uses
SQL persistence and Redis rate limiting (`/health` reports `"rate_limiter":"redis"`).

```bash
docker compose ps                 # status
docker compose logs -f api        # follow API logs
docker compose down               # stop (add -v to wipe Postgres/Redis volumes)
```

Just the core (no Prometheus/Grafana): `docker compose up --build -d api`.

## Module map

| Module | Responsibility |
|---|---|
| `server.py` | FastAPI app, endpoint handlers, request wiring, sink/limiter selection |
| `policy.py` | `MCPFirewall` engine: rules, detectors, scoring, decision |
| `schemas.py` | Pydantic models (`ToolCall`, `RequestContext`, responses, auth) |
| `auth.py` | API-key + JWT + OAuth2; `require_context` dependency |
| `security.py` | key hashing, constant-time verify, `redact_sensitive_value` |
| `rate_limit.py` | `SlidingWindowRateLimiter`, `RedisFixedWindowRateLimiter` |
| `audit.py` | `JsonlAuditSink`, `AuditRecord` |
| `db.py` | SQLAlchemy tables, `DatabaseCredentialStore`, `DatabaseAuditSink` |
| `observability.py` | Prometheus metrics, `/metrics`, OTLP tracing, JSON logging |
| `config.py` | `Settings` (pydantic-settings, `MCP_FIREWALL_*`) |
| `cli.py` | offline single-call evaluation |

See [`IMPLEMENTATION.md` §3](IMPLEMENTATION.md#3-request-lifecycle-post-v1evaluate) for how a
request flows through these.

## How to extend

### Add an allowlisted tool
Edit `FirewallPolicy.production_default()` in `policy.py`:
```python
ToolRule("db.query", read_only=True, max_risk=50, required_scopes=["db:read"]),
```
`read_only=True` makes mutating-looking arguments raise `readonly.mutation`;
`denied_argument_keys=[...]` blocks specific arg markers.

### Add a detector / finding
1. Write a `_detect_*` helper returning `List[Finding]`:
   ```python
   def _detect_pii(payload: str) -> List[Finding]:
       return [Finding("pii.exposure", "high", "Possible PII in arguments.", 35)] \
              if SSN_RE.search(payload) else []
   ```
2. Call it inside `MCPFirewall.evaluate` and `findings.extend(...)`.
3. Points feed the risk score; `critical` severity forces a `deny` regardless of score.

### Tune thresholds
Change `review_risk_threshold`, `deny_risk_threshold`, `max_payload_bytes`, or
`blocked_hosts` on `FirewallPolicy`. Add a regression test in `tests/test_policy.py`.

### Add an endpoint
Add a handler in `server.py` with `context: RequestContext = Depends(require_context)`,
define request/response models in `schemas.py`, and gate sensitive actions on a scope
(e.g. `if "gateway:admin" not in context.scopes: raise HTTPException(403, …)`).

## Conventions & gotchas

- **Secrets** — `MCP_FIREWALL_JWT_SECRET` and `MCP_FIREWALL_API_KEY_PEPPER` default to
  `change-me-in-production`; always override them outside local dev.
- **Never commit** `audit/*.jsonl` (gitignored) or real secrets.
- **Redaction happens on structured data** — if you add fields to an audit record, redact the
  parsed value *before* `json.dumps`, never the serialized string (that corrupts the JSON).
- **DB credential upsert** runs the recovery `UPDATE` in a fresh transaction — Postgres aborts a
  transaction after a failed `INSERT`, so don't fold them back together.
- **Branch + PR** for changes; keep `pytest` green. CI: see [`CI.md`](../docs/CI.md).
