"""M7: controlled request execution. Every call goes through ScopeGuard."""
from __future__ import annotations

import hashlib
import json
import time

import httpx

from app.auth.profiles import apply_auth
from app.core.config import Settings
from app.core.domain import ExecutionRecord, TestCase
from app.core.masking import mask_text
from app.core.scope_guard import ScopeGuard, ScopeViolation


class RateLimiter:
    def __init__(self, rps: float):
        self.interval = 1.0 / max(rps, 0.1)
        self.last = 0.0

    def wait(self) -> None:
        delta = time.monotonic() - self.last
        if delta < self.interval:
            time.sleep(self.interval - delta)
        self.last = time.monotonic()


def signature(record: ExecutionRecord) -> str:
    raw = f"{record.status_code}|{record.response_size // 100}|{record.body_excerpt[:80]}"
    return hashlib.sha1(raw.encode("utf-8", "ignore")).hexdigest()[:12]


def execute(tc: TestCase, base_url: str, profiles: dict, guard: ScopeGuard,
            settings: Settings, limiter: RateLimiter) -> ExecutionRecord:
    req = tc.request
    url = base_url.rstrip("/") + req.path
    guard.check(url)  # no bypass, ever
    limiter.wait()
    headers = apply_auth(dict(req.headers), req.auth_profile, profiles)
    headers.setdefault("Origin", base_url)  # makes CORS behaviour observable
    started = time.perf_counter()
    try:
        # Explicit lab targets must never be routed through ambient HTTP proxies.
        with httpx.Client(
            timeout=settings.request_timeout_s,
            follow_redirects=False,
            trust_env=False,
        ) as client:
            response = client.request(
                req.method.value, url, params=req.query, headers=headers, json=req.json_body
            )
        record = ExecutionRecord(
            status_code=response.status_code,
            response_size=len(response.content),
            latency_ms=round((time.perf_counter() - started) * 1000, 2),
            response_headers={k: v for k, v in response.headers.items()
                              if k.lower() not in ("authorization", "cookie", "set-cookie")},
            body_excerpt=mask_text(response.text[:2000]),
        )
    except Exception as exc:  # network error is data, not a crash
        record = ExecutionRecord(error=f"{type(exc).__name__}: {exc}"[:300], latency_ms=0.0)
    record.signature = signature(record)
    return record
