"""M8: rule-based observations. Observations are signals, never verdicts."""
from __future__ import annotations

from app.core.domain import ExecutionRecord, MutationType, Observation, TestCase


def _observation(rule_id: str, ep: str, summary: str, evidence: dict) -> Observation:
    return Observation(rule_id=rule_id, endpoint_key=ep, summary=summary, evidence=evidence)


def analyze(tc: TestCase, record: ExecutionRecord, baseline: ExecutionRecord | None) -> list[Observation]:
    out: list[Observation] = []
    body = record.body_excerpt.lower()
    ep = tc.endpoint_key
    evidence = {
        "status": record.status_code,
        "response_size": record.response_size,
        "signature": record.signature,
        "mutation": tc.mutation_type.value,
        "excerpt": record.body_excerpt[:300],
    }

    if (
        tc.mutation_type == MutationType.OBJECT_ID_SWAP
        and record.status_code == 200
        and ("@" in body or "email" in body or tc.request.method.value == "DELETE")
    ):
        out.append(_observation("R-BOLA", ep, "Another user's object accepted with caller's token", evidence))

    if tc.mutation_type == MutationType.AUTH_VARIANT and record.status_code == 200:
        out.append(_observation("R-AUTHBYPASS", ep, "Protected operation succeeded without authentication", evidence))

    if tc.mutation_type == MutationType.EXTRA_FIELD and "admin" in body:
        out.append(_observation("R-MASSASSIGN", ep, "Undeclared role property was accepted", evidence))

    if "traceback" in body or "/home/" in body:
        out.append(_observation("R-LEAK", ep, "Stack trace or internal path exposed", evidence))

    if record.status_code is not None and record.status_code >= 500:
        out.append(_observation("R-5XX", ep, "Server error on mutated request", evidence))

    if "password" in body or "password_hash" in body:
        out.append(_observation("R-SENSITIVE", ep, "Password material present in response", evidence))

    if "/login" in ep and record.status_code == 401:
        out.append(_observation("R-RATELIMIT", ep, "Repeated failed login accepted without 429/lockout", evidence))

    if tc.mutation_type == MutationType.BASELINE:
        headers = {k.lower(): v for k, v in record.response_headers.items()}
        if headers.get("access-control-allow-origin") == "*" or "x-content-type-options" not in headers:
            out.append(_observation("R-HEADERS", ep, "Permissive or missing security headers", evidence))

    if not out and baseline and record.status_code and baseline.status_code and record.status_code != baseline.status_code:
        out.append(_observation("R-CONSISTENCY", ep, "Response differs from baseline", evidence))
    return out
