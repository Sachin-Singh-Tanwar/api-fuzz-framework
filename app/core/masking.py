"""Secret masking applied before any write to DB, log, evidence or report."""
from __future__ import annotations

import re
from typing import Any

REDACTED = "***REDACTED***"
SENSITIVE_KEYS = {
    "authorization", "proxy_authorization", "cookie", "set_cookie", "x_api_key",
    "api_key", "apikey", "password", "passwd", "secret", "token", "access_token",
    "refresh_token", "id_token", "client_secret",
}
SENSITIVE_SUFFIXES = ("_token", "_secret", "_password")
BEARER = re.compile(r"(?i)\b(bearer|basic)\s+[A-Za-z0-9\-._~+/]+=*")
JWT = re.compile(r"\beyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]*")


def is_sensitive_key(key: str) -> bool:
    norm = key.lower().replace("-", "_")
    return norm in SENSITIVE_KEYS or norm.endswith(SENSITIVE_SUFFIXES)


def mask_secret(value: str, visible: int = 4) -> str:
    value = str(value)
    return REDACTED if len(value) < 12 else "****" + value[-visible:]


def mask_text(text: str) -> str:
    text = BEARER.sub(lambda m: f"{m.group(1)} {REDACTED}", str(text))
    return JWT.sub(REDACTED, text)


def mask_data(obj: Any) -> Any:
    """Deep copy with sensitive values redacted. Never mutates the input."""
    if isinstance(obj, dict):
        return {
            k: (REDACTED if isinstance(k, str) and is_sensitive_key(k) else mask_data(v))
            for k, v in obj.items()
        }
    if isinstance(obj, list):
        return [mask_data(v) for v in obj]
    if isinstance(obj, str):
        return mask_text(obj)
    return obj
