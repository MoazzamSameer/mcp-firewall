from __future__ import annotations

import json
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Protocol

from .policy import FirewallDecision, FirewallRequest
from .security import redact_sensitive_value


class AuditContext(Protocol):
    tenant_id: str
    principal_id: str
    principal_type: str
    source_ip: Optional[str]


@dataclass(frozen=True)
class AuditRecord:
    checked_at: str
    tenant_id: str
    principal_id: str
    principal_type: str
    agent_id: str
    session_id: str
    tool_name: str
    decision: str
    risk_score: int
    request_hash: str
    source_ip: Optional[str]
    findings: List[Dict[str, Any]]


class JsonlAuditSink:
    def __init__(self, path: Path) -> None:
        self.path = path

    def write(self, context: AuditContext, request: FirewallRequest, decision: FirewallDecision) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        record = AuditRecord(
            checked_at=decision.checked_at or datetime.now(timezone.utc).isoformat(),
            tenant_id=context.tenant_id,
            principal_id=context.principal_id,
            principal_type=context.principal_type,
            agent_id=request.agent_id,
            session_id=request.session_id,
            tool_name=request.tool_name,
            decision=decision.decision,
            risk_score=decision.risk_score,
            request_hash=decision.request_hash,
            source_ip=context.source_ip,
            findings=[finding.__dict__ for finding in decision.findings],
        )
        payload = json.dumps(redact_sensitive_value(asdict(record)), sort_keys=True)
        with self.path.open("a", encoding="utf-8") as handle:
            handle.write(payload + "\n")
