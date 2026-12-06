"""Export masked, auditable evidence artifacts from a scan database."""
from __future__ import annotations

import csv
import hashlib
import json
import os
import shutil
from datetime import UTC, datetime
from pathlib import Path

from sqlalchemy import func, select

from app.analysis.rulebook import RULES
from app.db.models import Endpoint, Finding, Observation, Project, TestRun
from app.db.repositories import make_session
from app.reporting.metrics import collect

EXPORT_VERSION = "1.0"


def sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _finding_rows(session, project_id: int) -> list[dict]:
    rows = []
    for f in session.scalars(
        select(Finding).where(Finding.project_id == project_id).order_by(Finding.id)
    ).all():
        ep = session.get(Endpoint, f.endpoint_id)
        count = session.scalar(
            select(func.count()).select_from(Observation).where(Observation.finding_id == f.id)
        ) or 0
        rows.append({
            "id": f.id,
            "rule_id": f.rule_id,
            "endpoint": f"{ep.method} {ep.path}" if ep else "unknown",
            "title": f.title,
            "owasp_category": f.owasp_category,
            "cwe": f.cwe or "N/A",
            "confidence": f.confidence or "low",
            "severity": f.severity,
            "status": f.status,
            "observation_count": count,
        })
    return rows


def export(
    db_path: str,
    bugs_path: str = "lab/BUGS.md",
    public_url: str | None = None,
) -> dict:
    db_file = Path(db_path).resolve()
    evidence_dir = db_file.parent
    export_dir = evidence_dir / "export"
    export_dir.mkdir(parents=True, exist_ok=True)

    session = make_session(str(db_file))()
    try:
        project = session.scalar(select(Project).order_by(Project.id.desc()).limit(1))
        if not project:
            raise RuntimeError("No project row found; run a scan first.")
        run = session.scalar(select(TestRun).order_by(TestRun.id.desc()).limit(1))
        metrics = collect(session, bugs_path)
        findings = _finding_rows(session, project.id)
        run_config = run.config_json if run else None
    finally:
        session.close()

    findings_json = export_dir / "findings.json"
    findings_csv = export_dir / "findings.csv"
    config_json = export_dir / "scan_config.json"

    findings_json.write_text(json.dumps(findings, indent=2), encoding="utf-8")
    with findings_csv.open("w", newline="", encoding="utf-8") as fh:
        writer = csv.DictWriter(fh, fieldnames=list(findings[0].keys()) if findings else [
            "id", "rule_id", "endpoint", "title", "owasp_category", "cwe",
            "confidence", "severity", "status", "observation_count",
        ])
        writer.writeheader()
        writer.writerows(findings)
    config_json.write_text(json.dumps(run_config or {}, indent=2), encoding="utf-8")

    audit_source = evidence_dir / f"audit_{metrics['mode']}.jsonl"
    audit_copy = export_dir / "audit_events.jsonl"
    if audit_source.exists():
        shutil.copyfile(audit_source, audit_copy)

    tracked = [
        db_file,
        evidence_dir / f"metrics_{metrics['mode']}.json",
        evidence_dir / f"security_report_{metrics['mode']}.html",
        evidence_dir / f"scan_{metrics['mode']}.log",
        audit_source,
        findings_json,
        findings_csv,
        config_json,
    ]
    files = []
    for path in tracked:
        if path.exists():
            files.append({
                "path": path.name,
                "size_bytes": path.stat().st_size,
                "sha256": sha256(path),
            })

    manifest = {
        "schema_version": EXPORT_VERSION,
        "generated_at": datetime.now(UTC).isoformat(),
        "source_database": db_file.name,
        "source_sha256": sha256(db_file),
        "public_dashboard_url": public_url or os.getenv("PUBLIC_DASHBOARD_URL", ""),
        "safety": {
            "target": metrics["target"],
            "scope": "loopback-only",
            "secret_handling": "masked before persistence",
            "finding_status": "needs_review",
        },
        "rulebook": [
            {"rule_id": r.rule_id, "cwe": r.cwe, "severity": r.severity.value,
             "confidence": r.confidence}
            for r in RULES
        ],
        "metrics": metrics,
        "files": files,
    }
    manifest_path = export_dir / "manifest.json"
    manifest_path.write_text(json.dumps(manifest, indent=2), encoding="utf-8")

    return {
        "export_dir": str(export_dir),
        "manifest": str(manifest_path),
        "findings": len(findings),
        "files": len(files),
    }


if __name__ == "__main__":
    import argparse

    parser = argparse.ArgumentParser(description="Export masked evidence artifacts")
    parser.add_argument("--db", default="evidence/feedback_driven.db")
    parser.add_argument("--bugs", default="lab/BUGS.md")
    parser.add_argument("--public-url", default=None)
    args = parser.parse_args()
    print(json.dumps(export(args.db, args.bugs, args.public_url), indent=2))
