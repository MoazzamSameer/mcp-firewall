from __future__ import annotations

import hmac
import secrets
from hashlib import sha256


def generate_api_key(prefix: str = "mcpf") -> str:
    return f"{prefix}_{secrets.token_urlsafe(32)}"


def hash_api_key(api_key: str, pepper: str) -> str:
    return sha256(f"{pepper}:{api_key}".encode("utf-8")).hexdigest()


def verify_api_key(api_key: str, expected_hash: str, pepper: str) -> bool:
    return hmac.compare_digest(hash_api_key(api_key, pepper), expected_hash)


def redact_sensitive_text(value: str) -> str:
    redacted = value
    for marker in ("api_key", "apikey", "token", "secret", "password", "authorization"):
        redacted = _redact_marker(redacted, marker)
    return redacted


def _redact_marker(value: str, marker: str) -> str:
    lowered = value.lower()
    index = lowered.find(marker)
    if index == -1:
        return value
    end = min(len(value), index + len(marker) + 48)
    return value[: index + len(marker)] + "=[REDACTED]" + value[end:]
