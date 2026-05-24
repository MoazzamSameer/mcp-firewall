from __future__ import annotations

from functools import lru_cache
from pathlib import Path
from typing import List

from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    """Runtime settings for the gateway service."""

    model_config = SettingsConfigDict(env_prefix="MCP_FIREWALL_", env_file=".env", extra="ignore")

    service_name: str = "mcp-firewall"
    environment: str = "development"
    database_url: str = ""
    redis_url: str = ""
    audit_log_path: Path = Path("audit/mcp-firewall.jsonl")
    jwt_issuer: str = "mcp-firewall"
    jwt_audience: str = "mcp-firewall-api"
    jwt_secret: str = "change-me-in-production"
    api_key_pepper: str = "change-me-in-production"
    bootstrap_api_key: str = ""
    bootstrap_tenant_id: str = "tenant-dev"
    bootstrap_principal_id: str = "agent-dev"
    demo_login_password: str = "mcpf-dev-password"
    access_token_minutes: int = 60
    oauth_client_id: str = ""
    oauth_client_secret: str = ""
    oauth_authorization_url: str = ""
    oauth_token_url: str = ""
    oauth_userinfo_url: str = ""
    oauth_redirect_uri: str = "http://127.0.0.1:8080/v1/auth/oauth/callback"
    oauth_scopes: List[str] = Field(default_factory=lambda: ["openid", "email", "profile"])
    oauth_dev_mode: bool = True
    default_rate_limit_per_minute: int = 120
    rate_limit_fail_open: bool = False
    trusted_proxy_headers: bool = False
    allowed_proxy_hosts: List[str] = Field(default_factory=list)
    cors_allowed_origins: List[str] = Field(default_factory=lambda: ["http://127.0.0.1:3001", "http://localhost:3001", "http://127.0.0.1:3002", "http://localhost:3002"])
    otel_exporter_otlp_endpoint: str = ""
    metrics_enabled: bool = True


@lru_cache
def get_settings() -> Settings:
    return Settings()
