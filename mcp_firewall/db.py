from __future__ import annotations

import json
from datetime import datetime, timezone
from typing import Optional

from sqlalchemy import (
    JSON,
    Boolean,
    Column,
    DateTime,
    Integer,
    MetaData,
    String,
    Table,
    Text,
    create_engine,
    insert,
    select,
    update,
)
from sqlalchemy.engine import Engine
from sqlalchemy.exc import IntegrityError

from .auth import ApiKeyRecord, CredentialStore
from .audit import AuditContext
from .policy import FirewallDecision, FirewallRequest
from .security import redact_sensitive_value, verify_api_key

metadata = MetaData()

api_keys = Table(
    "api_keys",
    metadata,
    Column("key_hash", String(128), primary_key=True),
    Column("tenant_id", String(128), nullable=False, index=True),
    Column("principal_id", String(128), nullable=False),
    Column("principal_type", String(32), nullable=False),
    Column("name", String(255), nullable=False, default="API key"),
    Column("scopes", JSON, nullable=False, default=list),
    Column("revoked", Boolean, nullable=False, default=False),
    Column("created_at", DateTime(timezone=True), nullable=False),
    Column("last_used_at", DateTime(timezone=True)),
)

audit_events = Table(
    "audit_events",
    metadata,
    Column("id", Integer, primary_key=True, autoincrement=True),
    Column("checked_at", DateTime(timezone=True), nullable=False),
    Column("tenant_id", String(128), nullable=False, index=True),
    Column("principal_id", String(128), nullable=False),
    Column("principal_type", String(32), nullable=False),
    Column("agent_id", String(128), nullable=False),
    Column("session_id", String(128), nullable=False, index=True),
    Column("tool_name", String(255), nullable=False, index=True),
    Column("decision", String(16), nullable=False),
    Column("risk_score", Integer, nullable=False),
    Column("request_hash", String(128), nullable=False, index=True),
    Column("source_ip", String(64)),
    Column("findings", JSON, nullable=False, default=list),
    Column("arguments_redacted", JSON, nullable=False, default=dict),
)

policy_decisions = Table(
    "policy_decisions",
    metadata,
    Column("id", Integer, primary_key=True, autoincrement=True),
    Column("checked_at", DateTime(timezone=True), nullable=False),
    Column("tenant_id", String(128), nullable=False, index=True),
    Column("agent_id", String(128), nullable=False),
    Column("session_id", String(128), nullable=False, index=True),
    Column("tool_name", String(255), nullable=False),
    Column("action", String(16), nullable=False),
    Column("risk_score", Integer, nullable=False),
    Column("request_hash", String(128), nullable=False),
    Column("findings", JSON, nullable=False, default=list),
)

schema_migrations = Table(
    "schema_migrations",
    metadata,
    Column("version", String(64), primary_key=True),
    Column("applied_at", DateTime(timezone=True), nullable=False),
    Column("description", Text, nullable=False),
)


def create_db_engine(database_url: str) -> Engine:
    connect_args = {"check_same_thread": False} if database_url.startswith("sqlite") else {}
    return create_engine(database_url, future=True, pool_pre_ping=True, connect_args=connect_args)


def init_database(engine: Engine) -> None:
    metadata.create_all(engine)
    with engine.begin() as connection:
        exists = connection.execute(
            select(schema_migrations.c.version).where(schema_migrations.c.version == "0001_foundation")
        ).first()
        if not exists:
            connection.execute(insert(schema_migrations).values(
                version="0001_foundation",
                applied_at=datetime.now(timezone.utc),
                description="Create API key, audit event, and policy decision persistence tables.",
            ))


class DatabaseCredentialStore(CredentialStore):
    def __init__(self, engine: Engine, api_key_pepper: str) -> None:
        self.engine = engine
        self.api_key_pepper = api_key_pepper

    def add(self, record: ApiKeyRecord) -> None:
        try:
            with self.engine.begin() as connection:
                connection.execute(insert(api_keys).values(
                    key_hash=record.key_hash,
                    tenant_id=record.tenant_id,
                    principal_id=record.principal_id,
                    principal_type=record.principal_type,
                    name="API key",
                    scopes=record.scopes,
                    revoked=record.revoked,
                    created_at=datetime.now(timezone.utc),
                ))
        except IntegrityError:
            # The key already exists. A failed INSERT aborts its own transaction
            # on Postgres, so the recovery UPDATE must run in a fresh transaction.
            with self.engine.begin() as connection:
                connection.execute(
                    update(api_keys)
                    .where(api_keys.c.key_hash == record.key_hash)
                    .values(
                        tenant_id=record.tenant_id,
                        principal_id=record.principal_id,
                        principal_type=record.principal_type,
                        scopes=record.scopes,
                        revoked=record.revoked,
                    )
                )

    def verify(self, api_key: str) -> Optional[ApiKeyRecord]:
        with self.engine.begin() as connection:
            rows = connection.execute(select(api_keys).where(api_keys.c.revoked.is_(False))).mappings()
            for row in rows:
                if verify_api_key(api_key, row["key_hash"], self.api_key_pepper):
                    connection.execute(
                        update(api_keys)
                        .where(api_keys.c.key_hash == row["key_hash"])
                        .values(last_used_at=datetime.now(timezone.utc))
                    )
                    return ApiKeyRecord(
                        key_hash=row["key_hash"],
                        tenant_id=row["tenant_id"],
                        principal_id=row["principal_id"],
                        principal_type=row["principal_type"],
                        scopes=list(row["scopes"] or []),
                        revoked=bool(row["revoked"]),
                    )
        return None


class DatabaseAuditSink:
    def __init__(self, engine: Engine) -> None:
        self.engine = engine

    def write(self, context: AuditContext, request: FirewallRequest, decision: FirewallDecision) -> None:
        checked_at = _parse_datetime(decision.checked_at)
        findings = [finding.__dict__ for finding in decision.findings]
        arguments_redacted = redact_sensitive_value(_json_safe(request.arguments))
        with self.engine.begin() as connection:
            connection.execute(insert(audit_events).values(
                checked_at=checked_at,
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
                findings=findings,
                arguments_redacted=arguments_redacted,
            ))
            connection.execute(insert(policy_decisions).values(
                checked_at=checked_at,
                tenant_id=context.tenant_id,
                agent_id=request.agent_id,
                session_id=request.session_id,
                tool_name=request.tool_name,
                action=decision.decision,
                risk_score=decision.risk_score,
                request_hash=decision.request_hash,
                findings=findings,
            ))


def _parse_datetime(value: str) -> datetime:
    return datetime.fromisoformat(value.replace("Z", "+00:00"))


def _json_safe(value):
    return json.loads(json.dumps(value, sort_keys=True, default=str))
