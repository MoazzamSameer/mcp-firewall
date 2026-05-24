# Declarative Policy Model

Policies are evaluated in priority order and produce one of three effects: `allow`, `review`, or `deny`.

## Policy Shape

```yaml
name: production-agent-guardrails
version: 1
simulation_mode: false
rules:
  - priority: 10
    effect: deny
    subject:
      agent_category: coding
    tool:
      name: shell.execute
    reason: Coding agents cannot execute shell commands in production.

  - priority: 20
    effect: allow
    subject:
      agent: finance-agent
    tool:
      name: finance.read
    conditions:
      time_window:
        timezone: UTC
        start: "08:00"
        end: "18:00"
      max_requests_per_minute: 10
    parameters:
      allowed_keys:
        - account_id
        - period

  - priority: 30
    effect: review
    tool:
      category: filesystem
    parameters:
      path:
        must_start_with: "/sandbox/"
```

## Evaluation Inputs

- Tenant identity
- Agent identity
- Session identity
- Tool name and category
- MCP server trust level
- Request parameters
- Prompt and output snippets
- Current execution chain
- User confirmation state
- IP reputation
- Behavioral baseline score

## Decision Contract

```json
{
  "decision": "review",
  "risk_score": 68,
  "matched_rules": ["production-agent-guardrails:30"],
  "findings": [
    {
      "code": "filesystem.path_escape",
      "severity": "high",
      "message": "Filesystem access is outside the configured sandbox."
    }
  ],
  "recommended_action": "Require human approval or block in production."
}
```

## Enforcement Modes

- Enforce: block or allow inline.
- Review: pause and request human approval.
- Simulation: log what would happen without blocking.
- Shadow: compare new policy version against production decisions.

