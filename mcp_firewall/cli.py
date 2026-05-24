from __future__ import annotations

import argparse
import json
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import List, Optional

from .audit import JsonlAuditSink
from .policy import FirewallRequest, MCPFirewall


@dataclass(frozen=True)
class LocalRequestContext:
    tenant_id: str
    principal_id: str
    principal_type: str
    scopes: List[str]
    source_ip: Optional[str] = None


def main() -> int:
    parser = argparse.ArgumentParser(description="Evaluate one MCP tool call through the firewall.")
    parser.add_argument("--agent-id", default="local-agent")
    parser.add_argument("--session-id", default="local-session")
    parser.add_argument("--tool-name", required=True)
    parser.add_argument("--arguments", default="{}", help="JSON object containing tool arguments.")
    parser.add_argument("--scope", action="append", default=[])
    parser.add_argument("--user-confirmed", action="store_true")
    parser.add_argument("--audit-log", default="audit/mcp-firewall.jsonl")
    args = parser.parse_args()

    try:
        arguments = json.loads(args.arguments)
    except json.JSONDecodeError as exc:
        print(f"Invalid JSON arguments: {exc}", file=sys.stderr)
        return 2

    request = FirewallRequest(
        agent_id=args.agent_id,
        session_id=args.session_id,
        tool_name=args.tool_name,
        arguments=arguments,
        scopes=args.scope,
        user_confirmed=args.user_confirmed,
    )
    decision = MCPFirewall().evaluate(request)
    JsonlAuditSink(Path(args.audit_log)).write(
        LocalRequestContext(
            tenant_id="tenant-local",
            principal_id=args.agent_id,
            principal_type="agent",
            scopes=args.scope,
        ),
        request,
        decision,
    )
    print(json.dumps({
        "decision": decision.decision,
        "allowed": decision.allowed,
        "risk_score": decision.risk_score,
        "findings": [finding.__dict__ for finding in decision.findings],
    }, indent=2))
    return 0 if decision.allowed else 1


if __name__ == "__main__":
    raise SystemExit(main())
