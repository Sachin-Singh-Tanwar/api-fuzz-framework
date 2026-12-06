"""Endpoint normalization and deduplication."""
from __future__ import annotations

from app.core.domain import Endpoint

PROTECTED_HINTS = ("admin", "users", "orders", "me")


def map_endpoints(endpoints: list[Endpoint]) -> dict[str, Endpoint]:
    result: dict[str, Endpoint] = {}
    for ep in endpoints:
        if any(hint in ep.path for hint in PROTECTED_HINTS):
            ep.auth_required = True
        result.setdefault(ep.key, ep)
    return dict(sorted(result.items()))
