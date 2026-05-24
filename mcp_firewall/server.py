from __future__ import annotations

from typing import Any, Dict, Optional

import httpx
from fastapi import Depends, FastAPI, HTTPException, status
from fastapi.middleware.cors import CORSMiddleware

from .audit import JsonlAuditSink
from .auth import ApiKeyRecord, build_oauth_authorization_url, complete_oauth_callback, get_credential_store, issue_access_token, require_context, set_credential_store
from .config import get_settings
from .db import DatabaseAuditSink, DatabaseCredentialStore, create_db_engine, init_database
from .observability import configure_observability, record_firewall_decision, record_rate_limit_event
from .policy import FirewallRequest, MCPFirewall
from .rate_limit import build_rate_limiter
from .schemas import ApiKeyCreateRequest, ApiKeyCreateResponse, LoginRequest, LoginResponse, OAuthAuthorizeResponse, OAuthCallbackResponse, ProxyRequest, RequestContext, ToolCall
from .security import generate_api_key, hash_api_key

app = FastAPI(
    title="MCP Firewall",
    version="0.1.0",
    description="Zero-trust gateway for screening MCP tool calls before execution.",
)

settings = get_settings()
app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.cors_allowed_origins,
    allow_credentials=False,
    allow_methods=["GET", "POST", "OPTIONS"],
    allow_headers=["authorization", "content-type", "x-api-key"],
)
configure_observability(app, settings)
firewall = MCPFirewall()
if settings.database_url:
    db_engine = create_db_engine(settings.database_url)
    init_database(db_engine)
    database_credentials = DatabaseCredentialStore(db_engine, settings.api_key_pepper)
    if settings.bootstrap_api_key:
        database_credentials.add(ApiKeyRecord(
            key_hash=hash_api_key(settings.bootstrap_api_key, settings.api_key_pepper),
            tenant_id=settings.bootstrap_tenant_id,
            principal_id=settings.bootstrap_principal_id,
            principal_type="agent",
            scopes=["crm:read", "github:write", "gateway:evaluate", "gateway:admin"],
        ))
    set_credential_store(database_credentials)
    audit_sink = DatabaseAuditSink(db_engine)
else:
    db_engine = None
    audit_sink = JsonlAuditSink(settings.audit_log_path)
rate_limiter = build_rate_limiter(
    limit=settings.default_rate_limit_per_minute,
    redis_url=settings.redis_url,
    fail_open=settings.rate_limit_fail_open,
)


@app.get("/health")
def health() -> Dict[str, str]:
    return {
        "status": "ok",
        "service": settings.service_name,
        "environment": settings.environment,
        "rate_limiter": "redis" if settings.redis_url else "memory",
    }


@app.post("/v1/auth/login")
def login(payload: LoginRequest) -> LoginResponse:
    return issue_access_token(payload)


@app.get("/v1/auth/oauth/authorize")
def oauth_authorize(tenant_id: str = "tenant-dev") -> OAuthAuthorizeResponse:
    return build_oauth_authorization_url(tenant_id)


@app.get("/v1/auth/oauth/callback")
async def oauth_callback(code: str, state: str, email: Optional[str] = None) -> OAuthCallbackResponse:
    return await complete_oauth_callback(code=code, state=state, email=email)


@app.post("/v1/evaluate")
def evaluate(call: ToolCall, context: RequestContext = Depends(require_context)) -> Dict[str, Any]:
    _enforce_rate_limit(context)
    request = _firewall_request(call, context)
    decision = firewall.evaluate(request)
    record_firewall_decision(request.tool_name, decision.decision, decision.risk_score)
    audit_sink.write(context, request, decision)
    return _decision_payload(decision)


@app.post("/v1/proxy")
async def proxy(call: ProxyRequest, context: RequestContext = Depends(require_context)) -> Dict[str, Any]:
    _enforce_rate_limit(context)
    _validate_upstream(call.upstream_url)
    request = _firewall_request(call, context)
    decision = firewall.evaluate(request)
    record_firewall_decision(request.tool_name, decision.decision, decision.risk_score)
    audit_sink.write(context, request, decision)
    if not decision.allowed:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail=_decision_payload(decision))

    async with httpx.AsyncClient(timeout=30) as client:
        response = await client.post(
            call.upstream_url,
            json={"tool_name": call.tool_name, "arguments": call.arguments},
        )
        response.raise_for_status()
        return {"firewall": _decision_payload(decision), "upstream": response.json()}


@app.post("/v1/api-keys", status_code=status.HTTP_201_CREATED)
def create_api_key(
    payload: ApiKeyCreateRequest,
    context: RequestContext = Depends(require_context),
) -> ApiKeyCreateResponse:
    if "gateway:admin" not in context.scopes:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="API key creation requires gateway:admin scope.",
        )
    api_key = generate_api_key()
    key_hash = hash_api_key(api_key, settings.api_key_pepper)
    get_credential_store().add(ApiKeyRecord(
        key_hash=key_hash,
        tenant_id=payload.tenant_id,
        principal_id=payload.principal_id,
        principal_type=payload.principal_type,
        scopes=payload.scopes,
    ))
    return ApiKeyCreateResponse(
        api_key=api_key,
        key_hash=key_hash,
        tenant_id=payload.tenant_id,
        scopes=payload.scopes,
    )


def _firewall_request(call: ToolCall, context: RequestContext) -> FirewallRequest:
    scopes = sorted(set(call.scopes) | set(context.scopes))
    return FirewallRequest(
        agent_id=call.agent_id,
        session_id=call.session_id,
        tool_name=call.tool_name,
        arguments=call.arguments,
        scopes=scopes,
        user_confirmed=call.user_confirmed,
    )


def _enforce_rate_limit(context: RequestContext) -> None:
    try:
        rate_limiter.check(f"{context.tenant_id}:{context.principal_id}")
    except HTTPException:
        record_rate_limit_event("blocked")
        raise
    record_rate_limit_event("allowed")


def _validate_upstream(upstream_url: str) -> None:
    if not settings.allowed_proxy_hosts:
        return
    if not any(upstream_url.startswith(host) for host in settings.allowed_proxy_hosts):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Proxy upstream host is not allowed by gateway configuration.",
        )


def _decision_payload(decision) -> Dict[str, Any]:
    return {
        "decision": decision.decision,
        "allowed": decision.allowed,
        "risk_score": decision.risk_score,
        "request_hash": decision.request_hash,
        "checked_at": decision.checked_at,
        "findings": [finding.__dict__ for finding in decision.findings],
    }
