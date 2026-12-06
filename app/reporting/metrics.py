"""Evidence-derived metrics. No number is hard-coded in reports or slides."""
from __future__ import annotations

import re
from collections import Counter
from pathlib import Path

from sqlalchemy import func, select

from app.analysis.rulebook import RULES
from app.db.models import Endpoint, Execution, Finding, Observation, Project, TestCase, TestRun


def _parse_bugs(path: str) -> list[dict]:
    text = Path(path).read_text(encoding="utf-8")
    rows = []
    for line in text.splitlines():
        if not line.startswith("| VL-"):
            continue
        cells = [c.strip() for c in line.strip("|").split("|")]
        if len(cells) < 4:
            continue
        expected = cells[3]
        detected = "expected miss" not in expected.lower()
        rule_match = re.search(r"R-[A-Z0-9]+", expected)
        rows.append({
            "id": cells[0],
            "name": cells[1],
            "location": cells[2],
            "expected_rule": rule_match.group(0) if rule_match and detected else None,
            "detected": detected,
        })
    return rows


def collect(session, bugs_path: str = "lab/BUGS.md") -> dict:
    project = session.scalar(select(Project).order_by(Project.id.desc()).limit(1))
    if not project:
        raise RuntimeError("No project row found; run a scan first.")
    run = session.scalar(select(TestRun).order_by(TestRun.id.desc()).limit(1))

    endpoints = session.scalar(
        select(func.count()).select_from(Endpoint).where(Endpoint.project_id == project.id)
    ) or 0
    cases = session.scalar(select(func.count()).select_from(TestCase)) or 0
    executions = session.scalar(select(func.count()).select_from(Execution)) or 0
    observations = session.scalar(select(func.count()).select_from(Observation)) or 0
    findings = session.scalars(select(Finding).where(Finding.project_id == project.id)).all()
    rule_counts = Counter(f.rule_id for f in findings)
    severity = Counter(f.severity for f in findings)
    confidence = Counter((f.confidence or "low").lower() for f in findings)

    bugs = _parse_bugs(bugs_path)
    detected_ids, missed_ids = [], []
    for bug in bugs:
        if not bug["detected"]:
            missed_ids.append(bug["id"])
        elif bug["expected_rule"] in rule_counts:
            detected_ids.append(bug["id"])
        else:
            missed_ids.append(bug["id"])

    return {
        "project": project.name,
        "target": project.base_url,
        "mode": run.mode if run else "unknown",
        "endpoints": endpoints,
        "cases": cases,
        "executions": executions,
        "observations": observations,
        "findings": len(findings),
        "severity": {k: severity[k] for k in ("critical", "high", "medium", "low", "info")},
        "confidence": {k: confidence[k] for k in ("high", "medium", "low")},
        "rule_counts": dict(sorted(rule_counts.items())),
        "rulebook_rules": len(RULES),
        "cwe_ids": sorted({f.cwe for f in findings if f.cwe}),
        "planted_bugs": len(bugs),
        "true_positives": len(detected_ids),
        "false_negatives": len(missed_ids),
        "detected_ids": detected_ids,
        "missed_ids": missed_ids,
        "recall": round(len(detected_ids) / len(bugs), 3) if bugs else 0.0,
        "run_config": run.config_json if run else None,
    }
