import json
from dataclasses import dataclass
from pathlib import Path
from typing import Optional

from sqlalchemy import select

from mcp_firewall.audit import JsonlAuditSink
from mcp_firewall.db import DatabaseAuditSink, audit_events, create_db_engine, init_database
from mcp_firewall.policy import FirewallRequest, MCPFirewall
from mcp_firewall.security import redact_sensitive_text, redact_sensitive_value


@dataclass(frozen=True)
class _Ctx:
    tenant_id: str = "tenant-test"
    principal_id: str = "agent-test"
    principal_type: str = "agent"
    source_ip: Optional[str] = "127.0.0.1"


def test_jsonl_record_is_valid_json_when_findings_contain_marker_words(tmp_path: Path):
    # Regression: "secrets.dump" is denied and its finding message embeds the
    # marker word "secret". Redacting the *serialized* line used to splice
    # "[REDACTED]" into the JSON structure, producing an unparseable record.
    log_path = tmp_path / "audit.jsonl"
    request = FirewallRequest(
        agent_id="agent-1",
        session_id="session-1",
        tool_name="secrets.dump",
        arguments={"scope": "all"},
    )
    decision = MCPFirewall().evaluate(request)

    JsonlAuditSink(log_path).write(_Ctx(), request, decision)

    lines = [line for line in log_path.read_text(encoding="utf-8").splitlines() if line.strip()]
    assert len(lines) == 1
    record = json.loads(lines[0])  # must not raise
    assert record["tool_name"] == "secrets.dump"
    assert record["decision"] == "deny"
    # The static finding message is not a secret and must survive intact.
    assert any(f["code"] == "tool.denied" and "explicitly denied" in f["message"] for f in record["findings"])


def test_db_audit_sink_redacts_secrets_in_arguments():
    # Regression: the `arguments_redacted` column previously stored arguments
    # verbatim, persisting credentials in plaintext despite the column name.
    engine = create_db_engine("sqlite+pysqlite:///:memory:")
    init_database(engine)
    request = FirewallRequest(
        agent_id="agent-1",
        session_id="session-1",
        tool_name="http.get",
        arguments={
            "url": "https://api.example.com",
            "headers": {"Authorization": "Bearer sk-supersecretvalue1234567890"},
            "api_key": "sk-anothersecretvalue0987654321",
        },
    )
    decision = MCPFirewall().evaluate(request)

    DatabaseAuditSink(engine).write(_Ctx(), request, decision)

    with engine.connect() as connection:
        row = connection.execute(select(audit_events)).mappings().one()
    stored = json.dumps(row["arguments_redacted"])
    assert "sk-supersecretvalue1234567890" not in stored
    assert "sk-anothersecretvalue0987654321" not in stored
    assert "[REDACTED]" in stored
    # Non-secret context is preserved for investigators.
    assert row["arguments_redacted"]["url"] == "https://api.example.com"


def test_redact_sensitive_value_preserves_structure_and_redacts_secrets():
    payload = {
        "url": "https://example.com/safe",
        "password": "hunter2hunter2",
        "nested": {"api-key": "sk-abcdefghijklmnopqrstuvwxyz012345"},
        "items": ["Bearer eyJhbGciOiJIUzI1NiInValidLookingToken", "plain value"],
        "count": 7,
    }

    redacted = redact_sensitive_value(payload)

    assert redacted["url"] == "https://example.com/safe"          # non-secret preserved
    assert redacted["password"] == "[REDACTED]"                   # sensitive key
    assert redacted["nested"]["api-key"] == "[REDACTED]"          # nested sensitive key
    assert redacted["items"][0] == "[REDACTED]"                   # bearer token in free text
    assert redacted["items"][1] == "plain value"                 # untouched
    assert redacted["count"] == 7                                 # non-string untouched
    json.loads(json.dumps(redacted))                              # serializes to valid JSON


def test_redact_sensitive_text_redacts_inline_assignment_in_free_text():
    out = redact_sensitive_text("connect with password=SuperSecret123 and continue")
    assert "SuperSecret123" not in out
    assert out.startswith("connect with password")
    assert out.endswith("and continue")
    assert "[REDACTED]" in out
