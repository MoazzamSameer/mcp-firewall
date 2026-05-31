from dataclasses import dataclass
from typing import Optional

from sqlalchemy import select

from mcp_firewall.auth import ApiKeyRecord
from mcp_firewall.db import (
    DatabaseAuditSink,
    DatabaseCredentialStore,
    api_keys,
    audit_events,
    create_db_engine,
    init_database,
    policy_decisions,
)
from mcp_firewall.policy import FirewallRequest, MCPFirewall
from mcp_firewall.security import generate_api_key, hash_api_key


@dataclass(frozen=True)
class AuditTestContext:
    tenant_id: str = "tenant-db"
    principal_id: str = "agent-db"
    principal_type: str = "agent"
    source_ip: Optional[str] = "127.0.0.1"


def test_database_credential_store_persists_and_verifies_key():
    engine = create_db_engine("sqlite+pysqlite:///:memory:")
    init_database(engine)
    api_key = generate_api_key()
    key_hash = hash_api_key(api_key, "pepper")
    store = DatabaseCredentialStore(engine, "pepper")

    store.add(ApiKeyRecord(
        key_hash=key_hash,
        tenant_id="tenant-db",
        principal_id="agent-db",
        principal_type="agent",
        scopes=["gateway:evaluate"],
    ))

    record = store.verify(api_key)

    assert record is not None
    assert record.tenant_id == "tenant-db"
    with engine.connect() as connection:
        rows = connection.execute(select(api_keys)).all()
    assert len(rows) == 1


def test_database_credential_store_upserts_existing_key():
    # Regression: re-adding an existing key (e.g. the bootstrap key when the
    # service restarts against a populated DB) must update in place without
    # raising and without creating a duplicate row.
    engine = create_db_engine("sqlite+pysqlite:///:memory:")
    init_database(engine)
    store = DatabaseCredentialStore(engine, "pepper")
    api_key = generate_api_key()
    key_hash = hash_api_key(api_key, "pepper")

    store.add(ApiKeyRecord(
        key_hash=key_hash,
        tenant_id="tenant-db",
        principal_id="agent-db",
        principal_type="agent",
        scopes=["gateway:evaluate"],
    ))
    store.add(ApiKeyRecord(
        key_hash=key_hash,
        tenant_id="tenant-db",
        principal_id="agent-db",
        principal_type="agent",
        scopes=["gateway:evaluate", "gateway:admin"],
    ))

    with engine.connect() as connection:
        rows = connection.execute(select(api_keys)).all()
    assert len(rows) == 1
    record = store.verify(api_key)
    assert record is not None
    assert "gateway:admin" in record.scopes


def test_database_audit_sink_persists_decision_and_audit_event():
    engine = create_db_engine("sqlite+pysqlite:///:memory:")
    init_database(engine)
    request = FirewallRequest(
        agent_id="agent-db",
        session_id="session-db",
        tool_name="http.get",
        arguments={"url": "https://example.com"},
    )
    decision = MCPFirewall().evaluate(request)

    DatabaseAuditSink(engine).write(AuditTestContext(), request, decision)

    with engine.connect() as connection:
        audit_rows = connection.execute(select(audit_events)).all()
        decision_rows = connection.execute(select(policy_decisions)).all()
    assert len(audit_rows) == 1
    assert len(decision_rows) == 1
