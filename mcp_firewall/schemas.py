from __future__ import annotations

from datetime import datetime
from typing import Any, Dict, List, Literal, Optional

from pydantic import BaseModel, Field


class RequestContext(BaseModel):
    tenant_id: str
    principal_id: str
    principal_type: Literal["user", "service_account", "agent"]
    scopes: List[str] = Field(default_factory=list)
    organization_id: Optional[str] = None
    environment: str = "production"
    source_ip: Optional[str] = None


class ToolCall(BaseModel):
    agent_id: str = Field(..., examples=["agent-prod-7"])
    session_id: str = Field(..., examples=["session-2026-05-24"])
    tool_name: str = Field(..., examples=["http.get"])
    arguments: Dict[str, Any] = Field(default_factory=dict)
    scopes: List[str] = Field(default_factory=list)
    user_confirmed: bool = False


class ProxyRequest(ToolCall):
    upstream_url: str = Field(..., description="MCP server endpoint that receives the approved tool call.")


class FindingResponse(BaseModel):
    code: str
    severity: str
    message: str
    points: int


class DecisionResponse(BaseModel):
    decision: Literal["allow", "deny", "review"]
    allowed: bool
    risk_score: int
    request_hash: str
    checked_at: datetime
    findings: List[FindingResponse]


class ApiKeyCreateRequest(BaseModel):
    tenant_id: str
    principal_id: str
    principal_type: Literal["user", "service_account", "agent"] = "service_account"
    name: str
    scopes: List[str] = Field(default_factory=list)


class ApiKeyCreateResponse(BaseModel):
    api_key: str
    key_hash: str
    tenant_id: str
    scopes: List[str]


class LoginRequest(BaseModel):
    tenant_id: str = Field(..., examples=["tenant-dev"])
    email: str = Field(..., examples=["security@example.com"])
    password: str = Field(..., min_length=1)


class LoginResponse(BaseModel):
    access_token: str
    token_type: str = "bearer"
    expires_in: int
    tenant_id: str
    principal_id: str
    scopes: List[str]


class OAuthAuthorizeResponse(BaseModel):
    authorization_url: str
    state: str


class OAuthCallbackResponse(LoginResponse):
    provider_subject: str
    email: str
