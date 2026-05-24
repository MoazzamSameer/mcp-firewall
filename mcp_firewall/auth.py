from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
import secrets
from typing import Dict, List, Optional, Protocol
from urllib.parse import urlencode

import httpx
import jwt
from fastapi import Header, HTTPException, Request, status

from .config import get_settings
from .schemas import LoginRequest, LoginResponse, OAuthAuthorizeResponse, OAuthCallbackResponse, RequestContext
from .security import hash_api_key, verify_api_key


@dataclass(frozen=True)
class ApiKeyRecord:
    key_hash: str
    tenant_id: str
    principal_id: str
    principal_type: str
    scopes: List[str] = field(default_factory=list)
    revoked: bool = False


class CredentialStore(Protocol):
    def add(self, record: ApiKeyRecord) -> None:
        ...

    def verify(self, api_key: str) -> Optional[ApiKeyRecord]:
        ...


class InMemoryCredentialStore:
    """Development credential store; replace with PostgreSQL repository in production."""

    def __init__(self) -> None:
        settings = get_settings()
        dev_key = "mcpf_dev_local"
        self._records: Dict[str, ApiKeyRecord] = {
            hash_api_key(dev_key, settings.api_key_pepper): ApiKeyRecord(
                key_hash=hash_api_key(dev_key, settings.api_key_pepper),
                tenant_id="tenant-dev",
                principal_id="agent-dev",
                principal_type="agent",
                scopes=["crm:read", "github:write", "gateway:evaluate", "gateway:admin"],
            )
        }

    def add(self, record: ApiKeyRecord) -> None:
        self._records[record.key_hash] = record

    def verify(self, api_key: str) -> Optional[ApiKeyRecord]:
        settings = get_settings()
        key_hash = hash_api_key(api_key, settings.api_key_pepper)
        record = self._records.get(key_hash)
        if record and not record.revoked and verify_api_key(api_key, record.key_hash, settings.api_key_pepper):
            return record
        return None


credential_store: CredentialStore = InMemoryCredentialStore()
oauth_state_store: Dict[str, str] = {}


def set_credential_store(store: CredentialStore) -> None:
    global credential_store
    credential_store = store


def get_credential_store() -> CredentialStore:
    return credential_store


def issue_access_token(login: LoginRequest) -> LoginResponse:
    settings = get_settings()
    if login.password != settings.demo_login_password:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid tenant, email, or password.",
        )
    now = datetime.now(timezone.utc)
    expires_at = now + timedelta(minutes=settings.access_token_minutes)
    scopes = ["crm:read", "github:write", "gateway:evaluate", "gateway:admin"]
    principal_id = _principal_from_email(login.email)
    token = jwt.encode(
        {
            "iss": settings.jwt_issuer,
            "aud": settings.jwt_audience,
            "sub": principal_id,
            "tenant_id": login.tenant_id,
            "principal_type": "user",
            "scopes": scopes,
            "iat": int(now.timestamp()),
            "exp": int(expires_at.timestamp()),
        },
        settings.jwt_secret,
        algorithm="HS256",
    )
    return LoginResponse(
        access_token=token,
        expires_in=settings.access_token_minutes * 60,
        tenant_id=login.tenant_id,
        principal_id=principal_id,
        scopes=scopes,
    )


def build_oauth_authorization_url(tenant_id: str) -> OAuthAuthorizeResponse:
    settings = get_settings()
    state = secrets.token_urlsafe(24)
    oauth_state_store[state] = tenant_id
    if settings.oauth_authorization_url and settings.oauth_client_id:
        query = urlencode({
            "client_id": settings.oauth_client_id,
            "redirect_uri": settings.oauth_redirect_uri,
            "response_type": "code",
            "scope": " ".join(settings.oauth_scopes),
            "state": state,
        })
        authorization_url = f"{settings.oauth_authorization_url}?{query}"
    else:
        query = urlencode({
            "code": "dev-oauth-code",
            "state": state,
            "email": "security@example.com",
        })
        authorization_url = f"{settings.oauth_redirect_uri}?{query}"
    return OAuthAuthorizeResponse(authorization_url=authorization_url, state=state)


async def complete_oauth_callback(code: str, state: str, email: Optional[str] = None) -> OAuthCallbackResponse:
    settings = get_settings()
    tenant_id = oauth_state_store.pop(state, None)
    if not tenant_id:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Invalid OAuth state.")
    if settings.oauth_dev_mode or not settings.oauth_token_url:
        resolved_email = email or "security@example.com"
        provider_subject = f"dev-oauth:{resolved_email}"
    else:
        token_payload = await _exchange_oauth_code(code)
        userinfo = await _fetch_oauth_userinfo(token_payload["access_token"])
        resolved_email = userinfo.get("email")
        provider_subject = userinfo.get("sub") or userinfo.get("id") or resolved_email
        if not resolved_email or not provider_subject:
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="OAuth provider did not return user identity.")
    token = _issue_token_for_identity(tenant_id, resolved_email, "user")
    return OAuthCallbackResponse(
        **token.model_dump(),
        provider_subject=provider_subject,
        email=resolved_email,
    )


async def require_context(
    request: Request,
    authorization: Optional[str] = Header(default=None),
    x_api_key: Optional[str] = Header(default=None),
) -> RequestContext:
    context = _context_from_api_key(x_api_key) if x_api_key else _context_from_jwt(authorization)
    if not context:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Missing or invalid gateway credentials.",
        )
    context.source_ip = request.client.host if request.client else None
    return context


def _context_from_api_key(api_key: Optional[str]) -> Optional[RequestContext]:
    if not api_key:
        return None
    record = credential_store.verify(api_key)
    if not record:
        return None
    return RequestContext(
        tenant_id=record.tenant_id,
        principal_id=record.principal_id,
        principal_type=record.principal_type,  # type: ignore[arg-type]
        scopes=record.scopes,
    )


def _context_from_jwt(authorization: Optional[str]) -> Optional[RequestContext]:
    if not authorization or not authorization.lower().startswith("bearer "):
        return None
    token = authorization.split(" ", 1)[1]
    settings = get_settings()
    try:
        claims = jwt.decode(
            token,
            settings.jwt_secret,
            algorithms=["HS256"],
            issuer=settings.jwt_issuer,
            audience=settings.jwt_audience,
        )
    except jwt.PyJWTError:
        return None
    return RequestContext(
        tenant_id=claims["tenant_id"],
        principal_id=claims["sub"],
        principal_type=claims.get("principal_type", "user"),
        scopes=claims.get("scopes", []),
        organization_id=claims.get("organization_id"),
        environment=claims.get("environment", "production"),
    )


def _principal_from_email(email: str) -> str:
    normalized = email.strip().lower().replace("@", "_at_").replace(".", "_")
    return f"user-{normalized}"


def _issue_token_for_identity(tenant_id: str, email: str, principal_type: str) -> LoginResponse:
    settings = get_settings()
    now = datetime.now(timezone.utc)
    expires_at = now + timedelta(minutes=settings.access_token_minutes)
    scopes = ["crm:read", "github:write", "gateway:evaluate", "gateway:admin"]
    principal_id = _principal_from_email(email)
    token = jwt.encode(
        {
            "iss": settings.jwt_issuer,
            "aud": settings.jwt_audience,
            "sub": principal_id,
            "tenant_id": tenant_id,
            "principal_type": principal_type,
            "scopes": scopes,
            "iat": int(now.timestamp()),
            "exp": int(expires_at.timestamp()),
        },
        settings.jwt_secret,
        algorithm="HS256",
    )
    return LoginResponse(
        access_token=token,
        expires_in=settings.access_token_minutes * 60,
        tenant_id=tenant_id,
        principal_id=principal_id,
        scopes=scopes,
    )


async def _exchange_oauth_code(code: str) -> Dict[str, str]:
    settings = get_settings()
    async with httpx.AsyncClient(timeout=10) as client:
        response = await client.post(
            settings.oauth_token_url,
            data={
                "grant_type": "authorization_code",
                "code": code,
                "redirect_uri": settings.oauth_redirect_uri,
                "client_id": settings.oauth_client_id,
                "client_secret": settings.oauth_client_secret,
            },
            headers={"accept": "application/json"},
        )
        response.raise_for_status()
        payload = response.json()
    if "access_token" not in payload:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="OAuth token response did not include access token.")
    return payload


async def _fetch_oauth_userinfo(access_token: str) -> Dict[str, str]:
    settings = get_settings()
    if not settings.oauth_userinfo_url:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="OAuth userinfo endpoint is not configured.")
    async with httpx.AsyncClient(timeout=10) as client:
        response = await client.get(
            settings.oauth_userinfo_url,
            headers={"authorization": f"Bearer {access_token}", "accept": "application/json"},
        )
        response.raise_for_status()
        return response.json()
