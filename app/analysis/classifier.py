"""M9: observation -> classified finding metadata, driven by the rulebook."""
from __future__ import annotations

from app.analysis.rulebook import get


def classify(rule_id: str):
    rule = get(rule_id)
    return rule.owasp, rule.severity, rule.title, rule.remediation
