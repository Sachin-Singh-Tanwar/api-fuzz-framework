"""Authentication profiles. Secrets are read from env; only names are stored."""
from __future__ import annotations

import os

from app.core.masking import mask_data


def load_profiles() -> dict[str, dict[str, str]]:
    return {
        "alice": {"type": "bearer", "token": os.getenv("AUTH_ALICE_TOKEN", "demo-alice")},
        "bob": {"type": "bearer", "token": os.getenv("AUTH_BOB_TOKEN", "demo-bob")},
        "admin": {"type": "bearer", "token": os.getenv("AUTH_ADMIN_TOKEN", "demo-admin")},
    }


def apply_auth(headers: dict[str, str], profile: str | None, profiles: dict[str, dict[str, str]]) -> dict[str, str]:
    out = dict(headers)
    if profile and profile in profiles:
        cfg = profiles[profile]
        if cfg["type"] == "bearer":
            out["Authorization"] = f"Bearer {cfg['token']}"
        elif cfg["type"] == "api_key":
            out["X-API-Key"] = cfg["token"]
    return out


def public_profiles(profiles: dict[str, dict[str, str]]) -> dict:
    return mask_data(profiles)
