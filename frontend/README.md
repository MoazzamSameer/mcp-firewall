# MCP Firewall Dashboard UI

Static cybersecurity SaaS dashboard prototype for the AI Agent Security Gateway.

## Open Locally

```bash
python3 -m http.server 4173 -d frontend
```

Then open `http://127.0.0.1:4173`.

## Sections

- Command dashboard
- Threat metrics
- Execution graph replay
- Prompt injection radar
- Incident queue
- Policy builder
- Audit timeline

This is intentionally static because Node/npm is unavailable in this environment. It can be ported into a Next.js 15 app later using the same structure and visual system.
