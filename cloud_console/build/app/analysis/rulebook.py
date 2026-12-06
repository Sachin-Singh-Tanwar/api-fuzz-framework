"""Single source of truth for detection rules, mapping and confidence."""
from __future__ import annotations

from dataclasses import dataclass

from app.core.domain import Severity


@dataclass(frozen=True)
class RuleMeta:
    rule_id: str
    name: str
    owasp: str
    cwe: str
    severity: Severity
    confidence: str
    title: str
    remediation: str


RULES: tuple[RuleMeta, ...] = (
    RuleMeta(
        "R-BOLA", "Object-level authorization", "API1:2023 Broken Object Level Authorization",
        "CWE-639", Severity.HIGH, "high",
        "Object-level authorization missing",
        "Enforce per-object ownership checks on every request.",
    ),
    RuleMeta(
        "R-AUTHBYPASS", "Authentication enforcement", "API2:2023 Broken Authentication",
        "CWE-306", Severity.CRITICAL, "high",
        "Authentication bypass on protected operation",
        "Require and validate a bearer token on this operation.",
    ),
    RuleMeta(
        "R-MASSASSIGN", "Property authorization", "API3:2023 Broken Object Property Level Authorization",
        "CWE-915", Severity.HIGH, "medium",
        "Mass assignment of privileged property",
        "Allow-list writable fields; ignore client-supplied role.",
    ),
    RuleMeta(
        "R-RATELIMIT", "Resource consumption", "API4:2023 Unrestricted Resource Consumption",
        "CWE-307", Severity.MEDIUM, "medium",
        "No login throttling observed",
        "Add per-account and per-IP rate limiting with lockout.",
    ),
    RuleMeta(
        "R-LEAK", "Error disclosure", "API8:2023 Security Misconfiguration",
        "CWE-209", Severity.HIGH, "high",
        "Stack trace or internal path disclosed",
        "Disable debug tracebacks and return generic error bodies.",
    ),
    RuleMeta(
        "R-5XX", "Unhandled server error", "API8:2023 Security Misconfiguration",
        "CWE-703", Severity.MEDIUM, "medium",
        "Unhandled server error on mutated input",
        "Validate input and handle errors without 500 responses.",
    ),
    RuleMeta(
        "R-SENSITIVE", "Sensitive field exposure", "API3:2023 Broken Object Property Level Authorization",
        "CWE-200", Severity.HIGH, "high",
        "Password material exposed in response",
        "Remove password/hash fields from all API responses.",
    ),
    RuleMeta(
        "R-HEADERS", "Response header hardening", "API8:2023 Security Misconfiguration",
        "CWE-693", Severity.LOW, "medium",
        "Weak HTTP security headers",
        "Set restrictive CORS and standard security headers.",
    ),
    RuleMeta(
        "R-CONSISTENCY", "Contract consistency", "API9:2023 Improper Inventory Management",
        "CWE-1059", Severity.LOW, "low",
        "Inconsistent response versus baseline",
        "Review undocumented or context-dependent behaviour.",
    ),
)

BY_ID = {rule.rule_id: rule for rule in RULES}


def get(rule_id: str) -> RuleMeta:
    return BY_ID.get(rule_id, RuleMeta(
        rule_id, "Unclassified", "Unclassified", "N/A", Severity.INFO, "low",
        "Unclassified observation", "Review manually.",
    ))
