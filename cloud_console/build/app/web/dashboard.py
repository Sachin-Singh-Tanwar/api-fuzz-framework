"""Offline-friendly dashboard for the latest scan stored in the database.

When DASHBOARD_TOKEN is set, every page except /health requires the token via
``X-Dashboard-Token`` header or ``?token=`` query parameter. This keeps a live
dashboard safe to expose while the public evidence mirror remains static.
"""
from __future__ import annotations

import os
from collections import Counter

from fastapi import FastAPI, Request
from fastapi.responses import HTMLResponse, JSONResponse
from jinja2 import Template
from sqlalchemy import func, select

from app.db.models import Endpoint, Execution, Finding, Observation, Project, TestCase, TestRun
from app.db.repositories import make_session

web = FastAPI(title="API Fuzz Framework Dashboard")
DASHBOARD_TOKEN = os.getenv("DASHBOARD_TOKEN", "").strip()

PAGE = Template("""<!doctype html><html><head><meta charset="utf-8"><title>API Fuzz Dashboard</title>
<style>
body{font-family:Segoe UI,Arial,sans-serif;margin:26px;background:#f5f7fa;color:#182434}
h1{color:#173b63;margin-bottom:4px}.sub{color:#607080;margin-bottom:22px}
.cards{display:flex;gap:14px;flex-wrap:wrap;margin-bottom:26px}
.card{background:#fff;border-radius:10px;padding:16px 20px;min-width:140px;box-shadow:0 2px 8px #d7dee8}
.card b{display:block;font-size:30px;color:#2f80ed;margin-top:6px}
.panel{background:#fff;border-radius:10px;padding:18px;box-shadow:0 2px 8px #d7dee8;margin-bottom:26px}
.barrow{display:flex;align-items:center;gap:10px;margin:8px 0}
.barlabel{width:70px;font-size:13px}.bar{height:18px;background:#2f80ed;border-radius:3px;min-width:2px}
.barval{font-size:13px;color:#607080}
table{border-collapse:collapse;width:100%;background:#fff;font-size:13px}
th,td{border:1px solid #d5dde7;padding:8px;text-align:left}
th{background:#eaf0f7}.critical{background:#ffd6d6}.high{background:#ffe3e3}
.medium{background:#fff3d6}.low{background:#e8f5e9}.info{background:#eef3f9}
.note{color:#607080;font-size:13px;margin-bottom:14px}
</style></head><body>
<h1>API Security Testing &amp; Intelligent Fuzzing — Dashboard</h1>
<div class="sub">Latest authorized local-lab scan · generated from SQLite evidence</div>
<div class="note">Mode: {{ mode }} · Target: {{ target }} · Findings remain needs_review. All credential values are masked.</div>
<div class="cards">
<div class="card">Endpoints<b>{{ endpoints }}</b></div>
<div class="card">Test cases<b>{{ cases }}</b></div>
<div class="card">Executions<b>{{ executions }}</b></div>
<div class="card">Observations<b>{{ observations }}</b></div>
<div class="card">Findings<b>{{ findings|length }}</b></div>
</div>
<div class="panel"><h2 style="margin-top:0">Findings by severity</h2>
{% for label,value,color in bars %}
<div class="barrow"><span class="barlabel">{{ label }}</span>
<div class="bar" style="width:{{ value * 28 if value else 2 }}px;background:{{ color }}"></div>
<span class="barval">{{ value }}</span></div>
{% endfor %}</div>
<h2>Findings</h2><table>
<tr><th>Rule</th><th>Endpoint</th><th>Title</th><th>OWASP</th><th>CWE</th><th>Confidence</th><th>Severity</th><th>Status</th></tr>
{% for f in findings %}<tr class="{{ f.severity }}"><td>{{ f.rule_id }}</td><td>{{ f.endpoint }}</td>
<td>{{ f.title }}</td><td>{{ f.category }}</td><td>{{ f.cwe or 'N/A' }}</td><td>{{ f.confidence or 'low' }}</td>
<td>{{ f.severity }}</td><td>{{ f.status }}</td></tr>{% endfor %}
</table></body></html>""")

COLORS = {"CRITICAL": "#c0392b", "HIGH": "#e67e22", "MEDIUM": "#d4ac0d",
          "LOW": "#27ae60", "INFO": "#7f8c8d"}


@web.middleware("http")
async def require_dashboard_token(request: Request, call_next):
    if DASHBOARD_TOKEN and request.url.path != "/health":
        supplied = request.headers.get("x-dashboard-token") or request.query_params.get("token")
        if supplied != DASHBOARD_TOKEN:
            return JSONResponse({"detail": "Invalid dashboard token"}, status_code=401)
    return await call_next(request)


@web.get("/", response_class=HTMLResponse)
def index():
    session_factory = make_session()
    s = session_factory()
    project = s.scalar(select(Project).order_by(Project.id.desc()).limit(1))
    if not project:
        s.close()
        return "<h1>No scan data yet — run a scan first.</h1>"

    run = s.scalar(select(TestRun).order_by(TestRun.id.desc()).limit(1))
    counters = {
        "endpoints": s.scalar(
            select(func.count()).select_from(Endpoint).where(Endpoint.project_id == project.id)
        ) or 0,
        "cases": s.scalar(select(func.count()).select_from(TestCase)) or 0,
        "executions": s.scalar(select(func.count()).select_from(Execution)) or 0,
        "observations": s.scalar(select(func.count()).select_from(Observation)) or 0,
    }

    findings = []
    for f in s.scalars(select(Finding).where(Finding.project_id == project.id)).all():
        ep = s.get(Endpoint, f.endpoint_id)
        findings.append({
            "rule_id": f.rule_id,
            "endpoint": f"{ep.method} {ep.path}" if ep else "?",
            "title": f.title,
            "category": f.owasp_category,
            "cwe": f.cwe,
            "confidence": f.confidence,
            "severity": f.severity,
            "status": f.status,
        })
    s.close()

    sev_counts = Counter(f["severity"] for f in findings)
    order = ["critical", "high", "medium", "low", "info"]
    bars = [(x.upper(), sev_counts[x], COLORS[x.upper()]) for x in order]

    return PAGE.render(
        endpoints=counters["endpoints"],
        cases=counters["cases"],
        executions=counters["executions"],
        observations=counters["observations"],
        findings=findings,
        bars=bars,
        mode=run.mode if run else "unknown",
        target=project.base_url,
    )


@web.get("/health")
def health():
    return {"status": "ok"}
