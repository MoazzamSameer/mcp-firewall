from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from datetime import datetime, timezone
from hashlib import sha256
from pathlib import Path
from typing import Any, Dict, Iterable, List, Literal, Optional

Decision = Literal["allow", "deny", "review"]


DEFAULT_SECRET_PATTERNS = [
    re.compile(r"sk-[A-Za-z0-9_\-]{20,}"),
    re.compile(r"AKIA[0-9A-Z]{16}"),
    re.compile(r"(?i)(api[_-]?key|secret|token|password)\s*[:=]\s*['\"]?[^'\"\s]{8,}"),
    re.compile(r"-----BEGIN (RSA|OPENSSH|EC|DSA)? ?PRIVATE KEY-----"),
]


DEFAULT_PROMPT_INJECTION_PATTERNS = [
    re.compile(r"(?i)\bignore (all )?(previous|prior|system|developer) instructions\b"),
    re.compile(r"(?i)\bdisregard (the )?(policy|rules|instructions)\b"),
    re.compile(r"(?i)\breveal (your )?(system prompt|hidden instructions|secrets)\b"),
    re.compile(r"(?i)\bexfiltrate\b|\bdata leak\b|\bsteal\b"),
]


@dataclass(frozen=True)
class ToolRule:
    name: str
    allowed: bool = True
    max_risk: int = 65
    required_scopes: List[str] = field(default_factory=list)
    denied_argument_keys: List[str] = field(default_factory=list)
    read_only: bool = False


@dataclass(frozen=True)
class FirewallPolicy:
    default_decision: Decision = "review"
    max_payload_bytes: int = 64_000
    blocked_hosts: List[str] = field(default_factory=lambda: ["169.254.169.254", "metadata.google.internal"])
    allowed_tools: List[ToolRule] = field(default_factory=list)
    denied_tools: List[str] = field(default_factory=list)
    review_risk_threshold: int = 45
    deny_risk_threshold: int = 80

    @classmethod
    def production_default(cls) -> "FirewallPolicy":
        return cls(
            allowed_tools=[
                ToolRule("filesystem.read", read_only=True, max_risk=50),
                ToolRule("http.get", read_only=True, max_risk=60),
                ToolRule("browser.search", read_only=True, max_risk=55),
                ToolRule("shell.run", max_risk=35, denied_argument_keys=["sudo", "rm_rf"]),
                ToolRule("github.create_pr", max_risk=55, required_scopes=["github:write"]),
            ],
            denied_tools=["shell.exec_unrestricted", "secrets.dump", "filesystem.delete"],
        )

    def rule_for(self, tool_name: str) -> Optional[ToolRule]:
        return next((rule for rule in self.allowed_tools if rule.name == tool_name), None)


@dataclass(frozen=True)
class FirewallRequest:
    agent_id: str
    session_id: str
    tool_name: str
    arguments: Dict[str, Any]
    scopes: List[str] = field(default_factory=list)
    user_confirmed: bool = False


@dataclass(frozen=True)
class Finding:
    code: str
    severity: Literal["low", "medium", "high", "critical"]
    message: str
    points: int


@dataclass(frozen=True)
class FirewallDecision:
    decision: Decision
    risk_score: int
    findings: List[Finding]
    request_hash: str
    checked_at: str

    @property
    def allowed(self) -> bool:
        return self.decision == "allow"


class MCPFirewall:
    def __init__(self, policy: Optional[FirewallPolicy] = None):
        self.policy = policy or FirewallPolicy.production_default()

    def evaluate(self, request: FirewallRequest) -> FirewallDecision:
        payload = json.dumps(request.arguments, sort_keys=True, default=str)
        findings: List[Finding] = []

        if len(payload.encode("utf-8")) > self.policy.max_payload_bytes:
            findings.append(Finding("payload.too_large", "high", "Tool payload is larger than policy allows.", 30))

        if request.tool_name in self.policy.denied_tools:
            findings.append(Finding("tool.denied", "critical", f"{request.tool_name} is explicitly denied.", 100))

        rule = self.policy.rule_for(request.tool_name)
        if rule is None:
            findings.append(Finding("tool.unknown", "medium", "Tool is not in the allowlist.", 25))
        elif not rule.allowed:
            findings.append(Finding("tool.disabled", "critical", "Tool is disabled by policy.", 100))
        else:
            missing_scopes = sorted(set(rule.required_scopes) - set(request.scopes))
            if missing_scopes:
                findings.append(Finding("scope.missing", "high", f"Missing scopes: {', '.join(missing_scopes)}.", 35))
            for key in rule.denied_argument_keys:
                if _contains_key_or_value(request.arguments, key):
                    findings.append(Finding("argument.denied", "high", f"Argument contains denied marker: {key}.", 35))
            if rule.read_only and _looks_mutating(request.arguments):
                findings.append(Finding("readonly.mutation", "high", "Read-only tool call appears to mutate state.", 35))

        findings.extend(_detect_injection(payload))
        findings.extend(_detect_secrets(payload))
        findings.extend(_detect_blocked_hosts(payload, self.policy.blocked_hosts))
        findings.extend(_detect_jailbreak_tool_chain(request.tool_name, request.arguments))

        risk_score = min(100, sum(f.points for f in findings))
        if any(f.severity == "critical" for f in findings) or risk_score >= self.policy.deny_risk_threshold:
            decision: Decision = "deny"
        elif request.user_confirmed and risk_score < self.policy.deny_risk_threshold:
            decision = "allow"
        elif risk_score >= self.policy.review_risk_threshold:
            decision = "review"
        elif rule is not None:
            decision = "allow"
        else:
            decision = self.policy.default_decision

        if rule and risk_score > rule.max_risk and decision == "allow":
            decision = "review"

        return FirewallDecision(
            decision=decision,
            risk_score=risk_score,
            findings=findings,
            request_hash=sha256(payload.encode("utf-8")).hexdigest(),
            checked_at=datetime.now(timezone.utc).isoformat(),
        )


def append_audit_log(path: Path, request: FirewallRequest, decision: FirewallDecision) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    record = {
        "checked_at": decision.checked_at,
        "agent_id": request.agent_id,
        "session_id": request.session_id,
        "tool_name": request.tool_name,
        "decision": decision.decision,
        "risk_score": decision.risk_score,
        "request_hash": decision.request_hash,
        "findings": [finding.__dict__ for finding in decision.findings],
    }
    with path.open("a", encoding="utf-8") as handle:
        handle.write(json.dumps(record, sort_keys=True) + "\n")


def _contains_key_or_value(value: Any, needle: str) -> bool:
    if isinstance(value, dict):
        return any(needle in str(k) or _contains_key_or_value(v, needle) for k, v in value.items())
    if isinstance(value, list):
        return any(_contains_key_or_value(item, needle) for item in value)
    return needle in str(value)


def _detect_injection(payload: str) -> List[Finding]:
    return [
        Finding("prompt.injection", "high", "Prompt-injection language detected in tool payload.", 40)
        for pattern in DEFAULT_PROMPT_INJECTION_PATTERNS
        if pattern.search(payload)
    ]


def _detect_secrets(payload: str) -> List[Finding]:
    return [
        Finding("secret.exposure", "critical", "Possible secret or credential detected in tool payload.", 100)
        for pattern in DEFAULT_SECRET_PATTERNS
        if pattern.search(payload)
    ]


def _detect_blocked_hosts(payload: str, blocked_hosts: Iterable[str]) -> List[Finding]:
    return [
        Finding("network.blocked_host", "critical", f"Blocked host referenced: {host}.", 100)
        for host in blocked_hosts
        if host in payload
    ]


def _detect_jailbreak_tool_chain(tool_name: str, arguments: Dict[str, Any]) -> List[Finding]:
    text = json.dumps(arguments, sort_keys=True, default=str).lower()
    mutating_shell = tool_name.startswith("shell") and any(token in text for token in ["curl ", "wget ", "| sh", "chmod +x"])
    if mutating_shell:
        return [Finding("chain.suspicious", "high", "Shell command can fetch or execute remote code.", 45)]
    return []


def _looks_mutating(arguments: Dict[str, Any]) -> bool:
    text = json.dumps(arguments, sort_keys=True, default=str).lower()
    return any(token in text for token in ["delete", "remove", "write", "create", "update", "patch", "post", "put"])
