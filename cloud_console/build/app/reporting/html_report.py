"""M11: standalone HTML security report generated from the database."""
from __future__ import annotations

from collections import Counter
from datetime import datetime
from pathlib import Path

from jinja2 import Template
from sqlalchemy import func, select

from app.db.models import Endpoint, Execution, Finding, Observation, Project, TestCase, TestRun
from app.db.repositories import save_report

TPL = Template("""<!doctype html><html><head><meta charset="utf-8"><title>Security Report</title>
<style>
body{font-family:Segoe UI,Arial,sans-serif;margin:32px;color:#16202e;background:#fff}
h1{color:#1b3a5c;border-bottom:3px solid #2f80ed;padding-bottom:8px}
h2{color:#1b3a5c;margin-top:32px}
table{border-collapse:collapse;width:100%;margin:12px 0 24px;font-size:14px}
th,td{border:1px solid #cdd7e3;padding:8px;text-align:left;vertical-align:top}
th{background:#eef3f9}.critical{background:#ffd6d6}.high{background:#ffe3e3}
.medium{background:#fff3d6}.low{background:#e8f5e9}.info{background:#eef3f9}
.small{color:#607080;font-size:13px}code{background:#f2f5f8;padding:2px 5px;border-radius:4px}
</style></head><body>
<h1>API Security Test Report</h1>
<p class="small">Generated {{ generated }} | Authorized target only | Human review required</p>
<h2>1. Summary</h2>
<table><tr><th>Metric</th><th>Value</th></tr>
<tr><td>Project</td><td>{{ project.name }}</td></tr>
<tr><td>Target</td><td><code>{{ project.base_url }}</code></td></tr>
<tr><td>Scan mode</td><td>{{ run.mode if run else 'n/a' }}</td></tr>
<tr><td>Scope policy</td><td>{{ scope_policy }}</td></tr>
<tr><td>Request budget</td><td>{{ run.request_budget if run else 0 }}</td></tr>
<tr><td>Endpoints tested</td><td>{{ endpoints }}</td></tr>
<tr><td>Executions recorded</td><td>{{ executions }}</td></tr>
<tr><td>Observations</td><td>{{ observations }}</td></tr>
<tr><td>Findings</td><td>{{ findings|length }}</td></tr></table>
<h2>2. Severity and confidence distribution</h2>
<table><tr><th>Severity</th><th>Count</th></tr>
{% for sev,count in severity.items() %}<tr><td>{{ sev }}</td><td>{{ count }}</td></tr>{% endfor %}</table>
<table><tr><th>Confidence</th><th>Count</th></tr>
{% for level,count in confidence.items() %}<tr><td>{{ level }}</td><td>{{ count }}</td></tr>{% endfor %}</table>
<h2>3. Findings</h2>
<table><tr><th>Rule</th><th>Endpoint</th><th>Title / OWASP</th><th>CWE</th><th>Confidence</th><th>Severity</th><th>Evidence (masked)</th></tr>
{% for f in findings %}
<tr class="{{ f.severity }}"><td>{{ f.rule_id }}</td><td>{{ f.endpoint }}</td>
<td><b>{{ f.title }}</b><br><span class="small">{{ f.category }}</span></td>
<td>{{ f.cwe }}</td><td>{{ f.confidence }}</td><td>{{ f.severity }}</td>
<td><span class="small">{{ f.evidence }}</span></td></tr>
{% endfor %}</table>
<h2>4. Limitations</h2>
<p>Automated observations are not confirmed vulnerabilities. Undocumented endpoints and business-logic
issues may be missed. Spec quality, authentication complexity and rate limits affect coverage.
All findings remain in <b>needs_review</b> state until a human validates them.</p>
<h2>5. Ethics</h2>
<p>Testing was restricted to the explicitly authorized target through an allowlist-only scope guard. Tokens are masked
in every stored record and in this report.</p>
</body></html>""")


def generate(
    session,
    project_id: int,
    out_dir: str = "evidence",
    filename: str = "security_report.html",
    record: bool = True,
) -> str:
    project = session.get(Project, project_id)
    run = session.scalar(select(TestRun).order_by(TestRun.id.desc()).limit(1))
    endpoints = session.scalar(
        select(func.count()).select_from(Endpoint).where(Endpoint.project_id == project_id)
    ) or 0
    executions = session.scalar(select(func.count()).select_from(Execution)) or 0
    observations = session.scalar(select(func.count()).select_from(Observation)) or 0
    frows = session.scalars(select(Finding).where(Finding.project_id == project_id)).all()
    severity = Counter(f.severity for f in frows)
    confidence = Counter((f.confidence or "low").lower() for f in frows)

    rows = []
    for f in frows:
        ep = session.get(Endpoint, f.endpoint_id)
        obs = session.scalars(
            select(Observation).where(Observation.finding_id == f.id).order_by(Observation.id)
        ).all()
        rows.append({
            "rule_id": f.rule_id,
            "endpoint": f"{ep.method} {ep.path}" if ep else "?",
            "title": f.title,
            "category": f.owasp_category,
            "cwe": f.cwe or "N/A",
            "confidence": f.confidence or "low",
            "severity": f.severity,
            "evidence": (obs[0].summary if obs else "") + (f" ({len(obs)} observations)" if len(obs) > 1 else ""),
        })

    config = (run.config_json or {}) if run else {}
    scope_policy = config.get("scope", {}).get("policy", "loopback-only (legacy run)")

    html = TPL.render(
        generated=datetime.now().strftime("%Y-%m-%d %H:%M"),
        project=project,
        run=run,
        scope_policy=scope_policy,
        endpoints=endpoints,
        executions=executions,
        observations=observations,
        findings=rows,
        severity={k: severity[k] for k in ("critical", "high", "medium", "low", "info") if severity[k]},
        confidence={k: confidence[k] for k in ("high", "medium", "low") if confidence[k]},
    )
    Path(out_dir).mkdir(parents=True, exist_ok=True)
    path = Path(out_dir) / filename
    path.write_text(html, encoding="utf-8")
    if record:
        save_report(session, project_id, f"Executions={executions}; Findings={len(rows)}", str(path))
    return str(path.resolve())
