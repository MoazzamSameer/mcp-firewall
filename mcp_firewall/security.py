from __future__ import annotations

import hmac
import re
import secrets
from hashlib import sha256
from typing import Any

REDACTED = "[REDACTED]"

# Keys whose values are always treated as sensitive and fully redacted.
SENSITIVE_KEY_MARKERS = (
    "api_key",
    "apikey",
    "api-key",
    "secret",
    "token",
    "password",
    "passwd",
    "authorization",
    "credential",
    "private_key",
)

# Patterns matching secret-looking *values* inside free text. Each match is
# replaced wholesale, so applying these to a string never disturbs the
# surrounding characters (including JSON punctuation).
_SECRET_VALUE_PATTERNS = (
    re.compile(r"sk-[A-Za-z0-9_\-]{20,}"),
    re.compile(r"AKIA[0-9A-Z]{16}"),
    re.compile(r"-----BEGIN [^-]*PRIVATE KEY-----[\s\S]*?-----END [^-]*-----"),
    re.compile(r"(?i)\b(?:bearer|basic)\s+[A-Za-z0-9._\-/+=]{8,}"),
)

# Inline "marker=value" / "marker: value" assignments inside free text. Only the
# value is redacted; the marker and separator are preserved so the string stays
# readable and structurally intact.
_SECRET_ASSIGNMENT = re.compile(
    r"(?i)\b(api[_-]?key|secret|token|password|authorization)(\s*[:=]\s*)(['\"]?)([^'\"\s,;]{6,})"
)


def generate_api_key(prefix: str = "mcpf") -> str:
    return f"{prefix}_{secrets.token_urlsafe(32)}"


def hash_api_key(api_key: str, pepper: str) -> str:
    return sha256(f"{pepper}:{api_key}".encode("utf-8")).hexdigest()


def verify_api_key(api_key: str, expected_hash: str, pepper: str) -> bool:
    return hmac.compare_digest(hash_api_key(api_key, pepper), expected_hash)


def redact_sensitive_text(value: str) -> str:
    """Redact secret-looking substrings within a single string value.

    Only recognized secret tokens are replaced, so this is safe to apply to any
    free-text field without corrupting the surrounding content.
    """
    redacted = _SECRET_ASSIGNMENT.sub(
        lambda m: f"{m.group(1)}{m.group(2)}{m.group(3)}{REDACTED}", value
    )
    for pattern in _SECRET_VALUE_PATTERNS:
        redacted = pattern.sub(REDACTED, redacted)
    return redacted


def redact_sensitive_value(value: Any) -> Any:
    """Recursively redact secrets from a structured value, preserving its shape.

    Dict values whose key looks sensitive are fully redacted; every string leaf
    is scrubbed for secret-looking content. Redaction happens on the parsed
    structure (never on serialized text), so the result still serializes to
    valid JSON.
    """
    if isinstance(value, dict):
        return {
            key: (REDACTED if _is_sensitive_key(key) else redact_sensitive_value(item))
            for key, item in value.items()
        }
    if isinstance(value, (list, tuple)):
        return [redact_sensitive_value(item) for item in value]
    if isinstance(value, str):
        return redact_sensitive_text(value)
    return value


def _is_sensitive_key(key: Any) -> bool:
    lowered = str(key).lower()
    return any(marker in lowered for marker in SENSITIVE_KEY_MARKERS)
