"""Authorization-gated hosted console for the API fuzzing framework.

Targets are never accepted as raw URLs by /scan. A caller registers a host it
controls, proves ownership with a well-known file or DNS TXT record, and only
then can run the real framework pipeline against the verified origin.
"""
from __future__ import annotations

import fnmatch
import hashlib
import hmac
import json
import os
import posixpath
import secrets
import tempfile
import time
import uuid
from collections import Counter
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Literal
from urllib.parse import urlsplit

import httpx
import yaml
from fastapi import FastAPI, HTTPException, Query
from fastapi.responses import HTMLResponse, JSONResponse
from mangum import Mangum
from pydantic import BaseModel, Field
from sqlalchemy import func, select

from app.analysis.rulebook import RULES
from app.core.scope_guard import AuthorizedTargetGuard
from app.db.models import Endpoint, Execution, Finding, Observation, TestCase
from app.db.repositories import make_session
from app.pipeline import run_scan
try:  # Works as ``cloud_console.api.index`` and as Vercel's ``api.index``.
    from .practice_catalog import BY_ID as PRACTICE_BY_ID
    from .practice_catalog import public_entries as practice_entries
    from .state_store import EXTERNAL_TARGETS, MANAGED_TARGETS, REFERENCE_TARGET_ID, StateStore
except ImportError:  # Fallback for loaders that treat the entrypoint as top level.
    from api.practice_catalog import BY_ID as PRACTICE_BY_ID
    from api.practice_catalog import public_entries as practice_entries
    from api.state_store import EXTERNAL_TARGETS, MANAGED_TARGETS, REFERENCE_TARGET_ID, StateStore

PUBLIC_REFERENCE_URL = "https://api-fuzz-demo-lab.vercel.app"
DASHBOARD_URL = "https://api-fuzz-evidence-dashboard.vercel.app"
CONSOLE_URL = "https://api-fuzz-console.vercel.app"
DASHBOARD_ORIGIN = "https://api-fuzz-evidence-dashboard.vercel.app"

REFERENCE_URL = os.getenv("REFERENCE_TARGET_URL", PUBLIC_REFERENCE_URL)
if REFERENCE_URL != PUBLIC_REFERENCE_URL and os.getenv("ALLOW_LOCAL_REFERENCE") != "1":
    raise RuntimeError("REFERENCE_TARGET_URL override is disabled outside local verification")

# Synthetic identities used only by the managed reference environment.
os.environ.setdefault("AUTH_ALICE_TOKEN", "demo-alice")
os.environ.setdefault("AUTH_BOB_TOKEN", "demo-bob")
os.environ.setdefault("AUTH_ADMIN_TOKEN", "demo-admin")

RATE_LIMIT_RPS = 10.0
MAX_BUDGET = 30  # legacy local CLI ceiling; hosted scans are time-limited
DURATION_PRESETS = {"basic": 30, "normal": 60, "advanced": 120}
FIXED_MODE = "feedback-driven"
MAX_SEED_PATHS = 40
AUTHORIZATION_DAYS = 30
PROOF_PATH = "/.well-known/api-fuzz-ownership.txt"
TMP_ROOT = Path(os.getenv("CONSOLE_TMP_DIR", tempfile.gettempdir())) / "api-fuzz-console"
TMP_ROOT.mkdir(parents=True, exist_ok=True)
STORE = StateStore()

app = FastAPI(
    title="API Security Testing & Intelligent Fuzzing Framework",
    version="2.0.0",
    description="Authorization-gated fuzzing console backed by the real framework pipeline.",
)


@app.middleware("http")
async def security_headers(request, call_next):
    response = await call_next(request)
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "no-referrer"
    response.headers["Content-Security-Policy"] = (
        "default-src 'self'; style-src 'self' 'unsafe-inline'; "
        "script-src 'self' 'unsafe-inline'; img-src 'self' data:; "
        "connect-src 'self' https://api-fuzz-evidence-dashboard.vercel.app"
    )
    if request.url.path == "/live-data":
        response.headers["Access-Control-Allow-Origin"] = DASHBOARD_ORIGIN
        response.headers["Vary"] = "Origin"
    return response


class TargetRegister(BaseModel):
    label: str = Field(min_length=2, max_length=80)
    base_url: str = Field(max_length=300)
    proof_method: Literal["well-known", "dns"]
    authorization_note: str = Field(min_length=10, max_length=300)
    catalog_id: str | None = Field(default=None, max_length=40)


class VerifyRequest(BaseModel):
    proof_token: str = Field(min_length=16, max_length=200)


class ScanRequest(BaseModel):
    target_id: str = Field(default=REFERENCE_TARGET_ID, max_length=80)
    duration_preset: Literal["basic", "normal", "advanced"] = "normal"
    mode: Literal["random", "spec-aware", "feedback-driven"] = "feedback-driven"
    budget: int | None = Field(default=None, ge=1, le=MAX_BUDGET)


class ExternalConfigureRequest(BaseModel):
    target_id: str = Field(max_length=80)
    exact_host: str = Field(min_length=4, max_length=200)
    seed_paths: list[str] = Field(default_factory=list, max_length=MAX_SEED_PATHS)
    attestation: str = Field(min_length=10, max_length=400)


def now_iso() -> str:
    return datetime.now(UTC).isoformat(timespec="seconds").replace("+00:00", "Z")


def proof_digest(token: str) -> str:
    return hashlib.sha256(token.strip().encode("utf-8")).hexdigest()


def normalize_origin(raw: str) -> dict[str, str | int]:
    parts = urlsplit(raw.strip())
    if parts.scheme not in ("http", "https") or not parts.hostname:
        raise HTTPException(422, "base_url must be an http(s) origin")
    if parts.path not in ("", "/") or parts.query or parts.fragment:
        raise HTTPException(422, "base_url must be a bare origin without path or query")
    if parts.username or parts.password:
        raise HTTPException(422, "base_url must not contain credentials")
    host = parts.hostname.rstrip(".").lower()
    try:
        port = parts.port or (443 if parts.scheme == "https" else 80)
    except ValueError as exc:
        raise HTTPException(422, "Invalid port in base_url") from exc
    loopback = host == "localhost" or host.startswith("127.") or host.startswith("[::1")
    if parts.scheme == "http" and not loopback:
        raise HTTPException(422, "External targets must use HTTPS")
    return {
        "scheme": parts.scheme,
        "host": host,
        "port": port,
        "base_url": f"{parts.scheme}://{host}" + (f":{port}" if port not in (80, 443) else ""),
    }


def safe_target(row: dict) -> dict:
    keys = (
        "id", "label", "base_url", "host", "port", "scheme", "status",
        "proof_method", "authorization_note", "authorized_at", "expires_at",
        "is_reference", "is_managed", "focus", "vulnerability_classes",
        "catalog_id", "spec_format",
    )
    view = {key: row.get(key) for key in keys}
    if row.get("is_external"):
        # Alias-only public view. Exact host, allowlist and attestation are never
        # exposed through registry or evidence endpoints.
        return {
            "id": view["id"],
            "label": row.get("label") or "Authorized program",
            "status": view["status"],
            "proof_method": view["proof_method"],
            "is_external": True,
            "focus": view["focus"],
            "scope_patterns": row.get("scope_patterns", []),
            "rules_url": row.get("rules_url"),
            "rps": row.get("rps"),
            "attested_at": row.get("attested_at"),
            "expires_at": view["expires_at"],
            "default_host": row.get("default_host"),
            "host_suggestions": row.get("host_suggestions", []),
            "default_seed_paths": row.get("default_seed_paths", []),
            "attestation_template": row.get("attestation_template", ""),
        }
    view["is_external"] = False
    return view


def is_expired(row: dict) -> bool:
    raw = row.get("expires_at")
    if not raw:
        return False
    try:
        expiry = datetime.fromisoformat(str(raw).replace("Z", "+00:00"))
    except ValueError:
        return True
    return datetime.now(UTC) > expiry


def host_in_scope(host: str, patterns: list[str], excluded: list[str] | None = None) -> bool:
    host = host.rstrip(".").lower()
    if not host or any(ch in host for ch in "/?@:"):
        return False
    for pattern in excluded or []:
        if fnmatch.fnmatch(host, pattern.rstrip(".").lower()):
            return False
    for pattern in patterns:
        cleaned = pattern.rstrip(".").lower()
        if fnmatch.fnmatch(host, cleaned):
            return True
        if cleaned.startswith("*.") and host == cleaned[2:]:
            return True
    return False


def normalize_seed_paths(entries: list[str]) -> list[str]:
    """Normalize an operator-supplied path allowlist. No traversal is accepted.

    Supports exact paths and '*' wildcards (e.g. GET /v1/*, ANY /api/*).
    """
    result: list[str] = []
    for raw in entries:
        parts = raw.strip().split(" ", 1)
        if len(parts) != 2:
            raise HTTPException(422, "Each path must be 'METHOD /path'")
        method, path = parts[0].upper(), parts[1].strip()
        if method not in {"GET", "POST", "PUT", "PATCH", "DELETE", "ANY"}:
            raise HTTPException(422, f"Unsupported method in path allowlist: {method}")
        if not path.startswith("/") or "?" in path or "#" in path:
            raise HTTPException(422, "Path allowlist entries must be bare paths")
        normalized = posixpath.normpath(path)
        if normalized == ".":
            normalized = "/"
        if ".." in normalized.split("/") or not normalized.startswith("/"):
            raise HTTPException(422, "Path traversal is not allowed in the allowlist")
        # keep wildcard suffix if normpath stripped meaningfully
        if path.endswith("/*") and not normalized.endswith("/*"):
            normalized = normalized.rstrip("/") + "/*"
        item = f"{method} {normalized}"
        if item not in result:
            result.append(item)
    if not result:
        raise HTTPException(422, "At least one allowlisted path is required")
    return result


def verify_well_known(base_url: str, token: str) -> bool:
    url = base_url.rstrip("/") + PROOF_PATH
    response = httpx.get(url, timeout=8.0, follow_redirects=False, headers={"Accept": "text/plain"})
    if response.status_code != 200:
        return False
    if len(response.content) > 8192:
        return False
    return hmac.compare_digest(response.text.strip(), token.strip())


def verify_dns(host: str, token: str) -> bool:
    record = f"_api-fuzz.{host}"
    response = httpx.get(
        "https://cloudflare-dns.com/dns-query",
        params={"name": record, "type": "TXT"},
        headers={"accept": "application/dns-json"},
        timeout=8.0,
        follow_redirects=False,
    )
    if response.status_code != 200:
        return False
    for answer in response.json().get("Answer", []):
        value = str(answer.get("data", "")).strip().strip('"')
        if hmac.compare_digest(value, token.strip()):
            return True
    return False


def ensure_spec(target: dict, work_dir: Path) -> Path:
    origin = str(target["base_url"])
    spec_url = str(target.get("spec_url") or (origin + "/openapi.json"))
    response = httpx.get(
        spec_url,
        timeout=12.0,
        follow_redirects=False,
        headers={"Accept": "application/json, application/yaml, text/yaml"},
    )
    if response.status_code != 200 or len(response.content) > 2_000_000:
        raise HTTPException(422, "The selected API contract could not be fetched")
    declared_format = str(target.get("spec_format") or "").lower()
    text = response.text
    content_type = response.headers.get("content-type", "").lower()
    body = None
    formats = [declared_format] if declared_format in ("json", "yaml") else []
    if "yaml" in content_type or spec_url.endswith((".yml", ".yaml")):
        formats.append("yaml")
    if "json" in content_type or spec_url.endswith(".json"):
        formats.append("json")
    formats.extend(["json", "yaml"])
    for fmt in dict.fromkeys(formats):
        try:
            parsed = json.loads(text) if fmt == "json" else yaml.safe_load(text)
        except (ValueError, yaml.YAMLError):
            continue
        if isinstance(parsed, dict) and isinstance(parsed.get("paths"), dict):
            body = parsed
            break
    if body is None:
        raise HTTPException(422, "The selected API contract is not a valid OpenAPI document")

    prefix = ""
    for server in body.get("servers", []):
        if not isinstance(server, dict):
            continue
        raw = str(server.get("url", "")).strip()
        parts = urlsplit(raw)
        if parts.scheme or parts.netloc or not parts.path or parts.path == "/":
            continue
        prefix = "/" + parts.path.strip("/")
        break
    if not prefix and body.get("basePath"):
        prefix = "/" + str(body["basePath"]).strip("/")
    if prefix:
        body["paths"] = {
            path if path.startswith(prefix + "/") else prefix + path.rstrip("/"): item
            for path, item in body["paths"].items()
        }

    spec_path = work_dir / "openapi.json"
    spec_path.write_text(json.dumps(body), encoding="utf-8")
    return spec_path


def public_snapshot(run_id: str | None = None) -> dict:
    state, _ = STORE.load()
    targets = [safe_target(row) for row in state.get("targets", {}).values()]
    all_runs = state.get("runs", [])
    all_findings = state.get("findings", [])
    available_runs = [
        {
            "id": row.get("id"),
            "label": (
                f"{row.get('target_label', 'Target')} - "
                f"{row.get('duration_preset', 'scan')} - {row.get('finished_at', '')}"
            ),
        }
        for row in reversed(all_runs)
    ]
    if run_id:
        runs = [row for row in all_runs if row.get("id") == run_id]
    else:
        runs = all_runs[-1:] if all_runs else []
    selected_ids = {row.get("id") for row in runs}
    findings = [row for row in all_findings if row.get("run_id") in selected_ids]
    finding_severity = Counter(f.get("severity", "info") for f in findings)
    return {
        "generated_at": now_iso(),
        "service": "api-security-testing-workspace",
        "authorization_model": "well-known or DNS TXT proof",
        "targets": targets,
        "summary": {
            "authorized_targets": sum(1 for t in targets if t.get("status") == "authorized"),
            "pending_targets": sum(1 for t in targets if t.get("status") == "pending"),
            "runs": len(runs),
            "all_runs": len(all_runs),
            "completed_runs": sum(1 for r in runs if r.get("status") == "completed"),
            "total_findings": len(findings),
            "severity": {key: finding_severity[key] for key in ("critical", "high", "medium", "low", "info") if finding_severity[key]},
        },
        "selected_run_id": runs[-1].get("id") if runs else None,
        "available_runs": available_runs,
        "runs": runs,
        "findings": findings[-120:],
        "requests": [
            row for row in state.get("requests", []) if row.get("run_id") in selected_ids
        ][-1200:],
        "review_state": "needs_review",
    }


SETUP_HTML = """<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Flow-B setup - API Security Testing &amp; Intelligent Fuzzing Framework</title>
<style>
:root{--ink:#12202f;--ink-2:#3f5267;--muted:#718298;--line:#d9e2ec;--bg:#f4f7fa;--navy:#102a43;--teal:#0f766e}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--ink);font:15px/1.6 "Segoe UI",system-ui,Arial,sans-serif}
.wrap{width:min(960px,calc(100% - 40px));margin:0 auto;padding:34px 0 64px}
.topbar{background:var(--navy);color:#fff;padding:18px 0}.topbar .wrap{padding:0}
a{color:var(--teal)}h1{font-size:30px;line-height:1.2;margin:0 0 10px}
.panel{background:#fff;border:1px solid var(--line);border-radius:12px;padding:24px 26px;box-shadow:0 12px 32px rgba(16,42,67,.06)}
ol{padding-left:22px}li{margin:0 0 16px}code,pre{font:13px/1.5 ui-monospace,Consolas,monospace;background:#eef3f8;border-radius:6px;padding:2px 6px}
pre{padding:14px;overflow:auto;white-space:pre-wrap}.note{background:#fff8e6;border-left:4px solid #c98a00;padding:12px 14px;border-radius:6px}
.muted{color:var(--muted)}.pill{display:inline-block;background:#e7f4f2;color:var(--teal);border-radius:999px;padding:3px 10px;font-size:12px}
</style></head><body>
<div class="topbar"><div class="wrap"><strong>API Security Testing &amp; Intelligent Fuzzing Framework</strong></div></div>
<main class="wrap">
  <span class="pill">Flow-B - self-hosted range</span>
  <h1>Test a vulnerable API you host yourself</h1>
  <p class="muted">The console never accepts an arbitrary URL for scanning. You register an origin you control, publish a one-time ownership proof, and only then can a run start. Public hosted instances are not authorized targets.</p>
  <section class="panel" style="margin-top:22px">
    <ol>
      <li><strong>Start a range locally.</strong> Pick one and run it on your machine:
        <pre>docker run -d --name vampi -p 5000:5000 erev0s/vampi
# or
docker run -d --name juice-shop -p 3000:3000 bkimminich/juice-shop</pre>
        For crAPI use its official <code>docker-compose.yml</code> from the source link in the console.
      </li>
      <li><strong>Confirm the published contract is reachable.</strong> VAmPI: <code>curl http://127.0.0.1:5000/openapi.json</code>. Juice Shop: <code>curl http://127.0.0.1:3000/swagger.json</code>.</li>
      <li><strong>Expose it over HTTPS on a hostname you control.</strong> Example with Cloudflare Tunnel and your own domain:
        <pre>cloudflared tunnel login
cloudflared tunnel create api-fuzz-range
cloudflared tunnel route dns api-fuzz-range vampi.yourdomain.com
cloudflared tunnel run --hostname vampi.yourdomain.com http://127.0.0.1:5000</pre>
        Your registration <code>base_url</code> becomes <code>https://vampi.yourdomain.com</code>.
      </li>
      <li><strong>Register in the console.</strong> Open <a href="/">the workspace</a>, click <em>Use this range</em> on the matching catalog card, keep the prefilled label and note, paste your HTTPS origin, choose <code>dns</code> as proof method, then click <strong>Register target</strong>.</li>
      <li><strong>Copy the one-time proof value.</strong> It is shown only at registration and stored only as a digest.</li>
      <li><strong>Publish the proof.</strong> Create a TXT record named <code>_api-fuzz.vampi.yourdomain.com</code> whose value is exactly the copied proof value. Wait for propagation; check with <code>dig +short TXT _api-fuzz.vampi.yourdomain.com</code>.</li>
      <li><strong>Verify ownership.</strong> Back in the console, paste the same value into the proof field and click <strong>Verify proof</strong>. The target becomes authorized with an expiry date.</li>
      <li><strong>Run the scan.</strong> Go to <em>Scan</em>, select your authorized target, choose mode and budget, then click <strong>Start authorized scan</strong>.</li>
      <li><strong>Read the evidence.</strong> <em>Live evidence</em> shows one scan at a time; choose it from the <em>Scan</em> dropdown. The evidence dashboard refreshes automatically every 5 seconds.</li>
    </ol>
    <p class="note">Well-known alternative: instead of DNS, choose <code>well-known</code> and serve the proof value at <code>https://your-origin/.well-known/api-fuzz-ownership.txt</code> through a reverse proxy such as Caddy or nginx. Only scan origins you own or are explicitly authorized to test.</p>
  </section>
  <p class="muted" style="margin-top:18px"><a href="/"><- Back to console</a></p>
</main></body></html>""".replace("__DASHBOARD__", DASHBOARD_URL)


HOME_HTML = """<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="description" content="Authorization-gated API security testing workspace with live scan evidence.">
<link rel="icon" href="data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 32 32'%3E%3Crect width='32' height='32' rx='7' fill='%23102a43'/%3E%3Ctext x='16' y='21' text-anchor='middle' font-family='monospace' font-size='13' fill='%239ee6d7'%3EAF%3C/text%3E%3C/svg%3E">
<title>API Security Testing &amp; Intelligent Fuzzing Framework</title>
<style>
:root{--ink:#12202f;--ink-2:#3f5267;--muted:#718298;--line:#d9e2ec;--bg:#f4f7fa;--surface:#ffffff;--navy:#102a43;--teal:#0f766e;--teal-dark:#0b5b56;--amber:#a15c00;--red:#b42318;--green:#157347;--shadow:0 1px 2px rgba(16,42,67,.06),0 12px 32px rgba(16,42,67,.06)}
*{box-sizing:border-box}
html{scroll-behavior:smooth}
body{margin:0;background:var(--bg);color:var(--ink);font:15px/1.55 "Segoe UI",system-ui,-apple-system,Arial,sans-serif}
a{color:var(--teal-dark)}
a:hover{color:var(--ink)}
button,input,select{font:inherit}
.wrap{width:min(1180px,calc(100% - 40px));margin:0 auto}
.topbar{background:var(--navy);color:#fff;border-bottom:1px solid rgba(255,255,255,.1)}
.topbar .wrap{display:flex;align-items:center;justify-content:space-between;gap:24px;min-height:68px}
.brand{display:flex;align-items:center;gap:12px;font-weight:650;letter-spacing:.01em}
.mark{width:30px;height:30px;border:1px solid rgba(255,255,255,.4);border-radius:7px;display:grid;place-items:center;font:600 12px/1 ui-monospace,SFMono-Regular,Menlo,monospace;color:#9ee6d7}
.nav{display:flex;align-items:center;gap:20px;font-size:13px}
.nav a{color:#c9d8e7;text-decoration:none}
.nav a:hover{color:#fff}
.live-dot{display:inline-block;width:7px;height:7px;border-radius:50%;background:#5ee0c0;margin-right:7px;box-shadow:0 0 0 4px rgba(94,224,192,.12)}
.hero{background:#fff;border-bottom:1px solid var(--line)}
.hero .wrap{display:grid;grid-template-columns:1.15fr .85fr;gap:48px;padding:52px 0 46px;align-items:end}
.eyebrow{margin:0 0 12px;color:var(--teal-dark);font:600 12px/1 ui-monospace,SFMono-Regular,Menlo,monospace;letter-spacing:.14em;text-transform:uppercase}
h1{margin:0;font-size:clamp(30px,4vw,46px);line-height:1.08;letter-spacing:-.025em;max-width:15ch}
.lede{margin:18px 0 0;color:var(--ink-2);max-width:64ch;font-size:17px}
.factline{display:flex;gap:22px;flex-wrap:wrap;margin-top:24px;padding-top:20px;border-top:1px solid var(--line)}
.fact{min-width:110px}
.fact span{display:block;color:var(--muted);font-size:12px;text-transform:uppercase;letter-spacing:.08em}
.fact strong{display:block;font-size:24px;line-height:1.2;margin-top:3px;font-variant-numeric:tabular-nums}
.status-card{background:var(--navy);color:#fff;border-radius:12px;padding:20px 22px;box-shadow:var(--shadow)}
.status-card h2{font-size:14px;margin:0 0 14px;color:#a9c1d8;text-transform:uppercase;letter-spacing:.1em}
.status-row{display:flex;justify-content:space-between;gap:16px;padding:9px 0;border-bottom:1px solid rgba(255,255,255,.1);font-size:14px}
.status-row:last-child{border-bottom:0}
.status-row span{color:#b7cadc}
.status-row strong{font-weight:600;text-align:right}
main{padding:34px 0 64px}
section{margin-bottom:28px}
.section-head{display:flex;align-items:baseline;justify-content:space-between;gap:20px;margin-bottom:14px}
h2.section{font-size:21px;letter-spacing:-.015em;margin:0}
h3{margin:0 0 12px;font-size:16px}
.muted{color:var(--muted);font-size:13px;margin:0}
.panel{background:var(--surface);border:1px solid var(--line);border-radius:12px;padding:22px;box-shadow:var(--shadow)}
.catalog-grid{display:grid;grid-template-columns:repeat(3,1fr);gap:16px}
.catalog-card{background:var(--surface);border:1px solid var(--line);border-radius:11px;padding:18px;box-shadow:var(--shadow);display:flex;flex-direction:column;gap:10px;transition:border-color .14s ease,transform .14s ease}
.catalog-card:hover{border-color:#9ab8cb;transform:translateY(-2px)}
.catalog-card h3{font-size:15px;margin:0}
.catalog-card p{margin:0;color:var(--ink-2);font-size:13px}
.catalog-meta{display:flex;gap:8px;flex-wrap:wrap;margin-top:auto;padding-top:6px}
.catalog-links{display:flex;gap:14px;font-size:12px;margin-top:2px}
.grid-2{display:grid;grid-template-columns:1fr 1fr;gap:20px}
.grid-3{display:grid;grid-template-columns:repeat(3,1fr);gap:20px}
label{display:block;font-size:13px;font-weight:600;margin:12px 0 6px;color:var(--ink-2)}
input,select{width:100%;padding:10px 12px;border:1px solid #c6d2df;border-radius:7px;background:#fff;color:var(--ink)}
input:focus,select:focus{outline:2px solid rgba(15,118,110,.25);outline-offset:1px;border-color:var(--teal)}
button{border:1px solid transparent;border-radius:7px;padding:10px 14px;font-weight:650;cursor:pointer;background:var(--teal);color:#fff;transition:transform .12s ease,background .12s ease}
button:hover{background:var(--teal-dark);transform:translateY(-1px)}
button:active{transform:translateY(1px)}
button.secondary{background:#fff;color:var(--ink);border-color:#c6d2df}
button.secondary:hover{background:#f1f5f9}
button:disabled{opacity:.55;cursor:wait;transform:none}
.actions{display:flex;gap:10px;align-items:center;margin-top:18px;flex-wrap:wrap}
.note{border-left:3px solid var(--teal);background:#eef8f5;padding:11px 14px;color:#264b48;font-size:13px;margin:0 0 18px;border-radius:0 6px 6px 0}
.note.warn{border-color:var(--amber);background:#fff8ea;color:#5c4117}
.pill{display:inline-block;border-radius:999px;padding:2px 9px;font-size:11px;font-weight:700;letter-spacing:.04em;text-transform:uppercase}
.pill.ok{background:#e6f4ea;color:var(--green)}
.pill.pending{background:#fff3d6;color:var(--amber)}
.pill.neutral{background:#edf2f7;color:var(--ink-2)}
.pill.high{background:#fdecea;color:var(--red)}
.pill.medium{background:#fff3d6;color:var(--amber)}
.pill.low{background:#e8f2ff;color:#174ea6}
table{width:100%;border-collapse:collapse;font-size:13px}
th{text-align:left;color:var(--muted);font-weight:600;font-size:11px;letter-spacing:.07em;text-transform:uppercase;padding:9px 10px;border-bottom:1px solid var(--line)}
td{padding:10px;border-bottom:1px solid #edf1f5;vertical-align:top}
tbody tr:last-child td{border-bottom:0}
code{font:12px/1.4 ui-monospace,SFMono-Regular,Menlo,monospace;background:#edf2f7;border-radius:4px;padding:2px 5px;word-break:break-all}
.secret{background:#102a43;color:#9ee6d7;padding:10px 12px;border-radius:7px;word-break:break-all}
.error{color:var(--red);font-size:13px;min-height:20px;margin-top:10px}
.empty{color:var(--muted);font-size:13px;padding:18px 10px;text-align:center}
footer{border-top:1px solid var(--line);color:var(--muted);font-size:12px;padding:20px 0 30px}
@media(max-width:900px){.hero .wrap{grid-template-columns:1fr;gap:28px}.grid-2,.grid-3,.catalog-grid{grid-template-columns:1fr}.nav{display:none}}
@media(max-width:520px){.wrap{width:calc(100% - 24px)}.hero .wrap{padding:34px 0}.panel{padding:16px}.factline{gap:14px}.fact strong{font-size:20px}button{width:100%}}
</style></head><body>
<header class="topbar"><div class="wrap">
  <div class="brand"><span class="mark">AF</span><span>API Security Testing &amp; Intelligent Fuzzing Framework</span></div>
  <nav class="nav"><a href="#environments">Environments</a><a href="#workspace">Scan</a><a href="#evidence">Evidence</a><a href="__DASHBOARD__">Dashboard</a><a href="/openapi.json">API</a></nav>
</div></header>
<div class="hero"><div class="wrap">
  <div>
    <p class="eyebrow">Managed vulnerable test environments</p>
    <h1>Pick a target. Run a scan. Review the evidence.</h1>
    <p class="lede">Four project-owned environments are ready to scan immediately.</p>
    <div class="factline">
      <div class="fact"><span>Authorized targets</span><strong id="fact-targets">-</strong></div>
      <div class="fact"><span>Recorded runs</span><strong id="fact-runs">-</strong></div>
      <div class="fact"><span>Findings</span><strong id="fact-findings">-</strong></div>
      <div class="fact"><span>Review state</span><strong>manual</strong></div>
    </div>
  </div>
  <aside class="status-card" aria-label="Workspace status">
    <h2>Workspace status</h2>
    <div class="status-row"><span>Scope model</span><strong>project-owned origin</strong></div>
    <div class="status-row"><span>Ready environments</span><strong>__MANAGED__</strong></div>
    <div class="status-row"><span>Request control</span><strong>per-target rps cap</strong></div>
    <div class="status-row"><span>Findings</span><strong>needs_review</strong></div>
    <div class="status-row"><span>Pipeline</span><strong>app.pipeline.run_scan</strong></div>
  </aside>
</div></div>
<main class="wrap">
  <section id="environments">
    <div class="section-head"><h2 class="section">Managed test environments</h2><span class="muted">Pre-authorized - no setup needed</span></div>
    <p class="muted" style="margin-bottom:14px">Choose an environment, click <strong>Select and scan</strong>, then press <strong>Start authorized scan</strong>.</p>
    <div id="environmentCards" class="catalog-grid"></div>
  </section>

  <section id="external" class="panel">
    <div class="section-head"><h2 class="section">Public-scope programs</h2><span class="muted">attestation + exact allowlist required</span></div>
    <p class="muted" style="margin-bottom:14px">Add exact host and allowlisted paths only after you have authority for that public scope. Host and paths are not shown in public evidence.</p>
    <div class="grid-3">
      <div><label for="ext_target">Program</label><select id="ext_target"></select></div>
      <div><label for="ext_host_pick">Exact host</label><select id="ext_host_pick"></select><input id="ext_host" placeholder="or type exact host" style="margin-top:6px"></div>
      <div><label for="ext_attestation">Attestation</label><input id="ext_attestation" placeholder="I am authorized under the published rules"></div>
    </div>
    <p class="muted" id="ext_scope" style="margin:8px 0 0"></p>
    <label for="ext_paths" style="margin-top:12px">Allowlisted paths (one per line, <code>METHOD /path</code> or <code>ANY /prefix/*</code>)</label>
    <textarea id="ext_paths" rows="5" style="width:100%;padding:10px 12px;border:1px solid #c6d2df;border-radius:7px;font:13px ui-monospace,Consolas,monospace"></textarea>
    <div class="actions"><button type="button" id="extConfigureBtn">Record scope and enable scan</button></div>
    <p class="error" id="extError"></p>
  </section>

  <details id="advanced">
    <summary style="cursor:pointer;font-weight:650;margin-bottom:14px">Advanced - register an origin you control (well-known file or DNS TXT proof)</summary>
    <p class="muted" style="margin:10px 0 14px">For a range you host yourself. See the <a href="/setup">self-hosted setup guide</a> for Docker, HTTPS tunnel and DNS proof steps. No third-party hosted instance is accepted.</p>
  <section id="targets" class="grid-2">
    <div class="panel">
      <div class="section-head"><h2 class="section">Register a target</h2><span class="muted">Step 1</span></div>
      <form id="targetForm">
        <label for="label">Target label</label><input id="label" required maxlength="80" placeholder="My self-hosted range">
        <label for="base_url">Origin</label><input id="base_url" required placeholder="https://staging.example.com">
        <label for="proof_method">Ownership proof</label>
        <select id="proof_method"><option value="well-known">Well-known file</option><option value="dns">DNS TXT record</option></select>
        <label for="authorization_note">Authorization note</label>
        <input id="authorization_note" required minlength="10" maxlength="300" placeholder="Owned staging environment; written approval on file">
        <div class="actions"><button type="submit">Create pending target</button></div>
      </form>
      <div id="proofBox" hidden>
        <h3 style="margin-top:22px">Publish this proof value</h3>
        <p class="muted" id="proofInstruction"></p>
        <div class="secret" id="proofToken"></div>
        <label for="verifyId">Target ID</label><input id="verifyId">
        <label for="proofTokenInput">Proof value</label><input id="proofTokenInput" placeholder="Paste the same value you published">
        <div class="actions"><button id="verifyBtn" type="button">Verify ownership</button></div>
      </div>
      <p class="error" id="targetError"></p>
    </div>
    <div class="panel">
      <div class="section-head"><h2 class="section">Target registry</h2><span class="muted">No proof values shown</span></div>
      <table><thead><tr><th>Target</th><th>Origin</th><th>Status</th><th>Proof</th></tr></thead><tbody id="targetRows"></tbody></table>
      <p class="muted" style="margin-top:12px">Authorizations expire after __DAYS__ days and can be revoked from the registry.</p>
    </div>
  </section>
  </details>

  <section id="workspace" class="panel">
    <div class="section-head"><h2 class="section">Run a scan</h2><span class="muted">Real pipeline - time-limited - per-target rate cap</span></div>
    <form id="scanForm" class="grid-3">
      <div><label for="target_id">Authorized target</label><select id="target_id"></select></div>
      <div><label for="duration_preset">Scan time</label><select id="duration_preset"><option value="basic">Basic - 30s</option><option value="normal" selected>Normal - 60s</option><option value="advanced">Advanced - 120s</option></select></div>
      <div><label for="mode">Fuzzing mode</label><select id="mode"><option value="random">Random</option><option value="spec-aware">Spec-aware</option><option value="feedback-driven" selected>Feedback-driven</option></select></div>
      <div class="actions" style="grid-column:1/-1"><button id="runBtn" type="submit">Start authorized scan</button></div>
    </form>
    <p class="error" id="scanError"></p>
    <div id="scanResult"></div>
  </section>

  <section id="evidence" class="panel">
    <div class="section-head"><h2 class="section">Live evidence</h2><span class="muted">One scan at a time - auto-refresh 5s</span></div>
    <p style="margin:0 0 12px"><button type="button" class="secondary" id="refreshEvidence">Refresh now</button></p>
    <p class="muted" style="margin:0 0 12px"><label for="evidenceRun">Scan</label> <select id="evidenceRun" style="margin-left:8px"><option value="">Latest scan</option></select></p>
    <table><thead><tr><th>Run</th><th>Target</th><th>Mode</th><th>Executed</th><th>Findings</th><th>Duration</th><th>State</th></tr></thead><tbody id="runRows"></tbody></table>
    <h3 style="margin-top:24px">Latest classified observations</h3>
    <table><thead><tr><th>Run</th><th>Rule</th><th>Endpoint</th><th>Severity</th><th>Confidence</th><th>Review</th></tr></thead><tbody id="findingRows"></tbody></table>
    <div class="section-head" style="margin-top:24px"><h3>Requests in this scan</h3>
      <label for="requestPerPage" style="margin:0">Rows per page
        <select id="requestPerPage" style="width:auto;display:inline-block;margin-left:6px"><option>10</option><option selected>25</option><option>50</option><option>100</option></select>
      </label>
    </div>
    <p class="muted" id="requestPageInfo" style="margin:0 0 10px"></p>
    <table><thead><tr><th>#</th><th>Time</th><th>Method</th><th>Path</th><th>Test</th><th>Status</th><th>Observations</th></tr></thead><tbody id="requestRows"></tbody></table>
  </section>
</main>
<footer class="wrap"><span>Generated from authorized scans. Stored credentials are masked; findings require human validation.</span></footer>
<script>
const esc=(v)=>String(v??'').replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
const cell=(v)=>`<td>${esc(v)}</td>`;
function selectEnvironment(id){
  const select=document.getElementById('target_id');
  select.value=id;
  document.getElementById('scanError').textContent='';
  document.getElementById('workspace').scrollIntoView({behavior:'smooth',block:'start'});
  document.getElementById('duration_preset').focus({preventScroll:true});
}
function renderEnvironments(items){
  document.getElementById('environmentCards').innerHTML=items.map(e=>`<article class="catalog-card">
    <h3>${esc(e.label)}</h3>
    <p>${esc(e.focus)}</p>
    <p class="muted">${esc((e.vulnerability_classes||[]).join(' - '))}</p>
    <div class="catalog-links"><a href="${esc(e.base_url)}" target="_blank" rel="noreferrer">Target</a><a href="${esc(e.base_url)}/openapi.json" target="_blank" rel="noreferrer">Contract</a></div>
    <div class="catalog-meta"><button type="button" data-env="${esc(e.id)}">Select and scan</button><code>${esc(e.host)}</code></div>
  </article>`).join('');
  document.querySelectorAll('[data-env]').forEach(btn=>btn.addEventListener('click',()=>selectEnvironment(btn.dataset.env)));
}
async function loadEnvironments(){renderEnvironments(await api('/managed-environments'));}
let EXT_ROWS=[];
function fillExternal(id){
  const r=EXT_ROWS.find(x=>x.id===id); if(!r) return;
  const suggestions=r.host_suggestions||[];
  const pick=document.getElementById('ext_host_pick');
  pick.innerHTML=suggestions.map(h=>`<option value="${esc(h)}">${esc(h)}</option>`).join('')+'<option value="__custom__">Custom host...</option>';
  pick.value=suggestions[0]||'__custom__';
  const host=pick.value==='__custom__'?'':pick.value;
  document.getElementById('ext_host').value=host;
  const tmpl=r.attestation_template||'I am authorized to test {host} under the published program rules at {rules_url}.';
  document.getElementById('ext_attestation').value=tmpl.replace('{host}',host||r.default_host||'').replace('{rules_url}',r.rules_url||'');
  document.getElementById('ext_paths').value=(r.default_seed_paths||[]).join('\\n');
  document.getElementById('ext_scope').innerHTML=`Scope: <code>${esc((r.scope_patterns||[]).join(', '))}</code> ? <a href="${esc(r.rules_url||'#')}" target="_blank" rel="noopener">rules</a> ? ${esc(r.rps)} rps cap`;
}
async function loadExternal(){
  EXT_ROWS=await api('/external-targets');
  document.getElementById('ext_target').innerHTML=EXT_ROWS.map(r=>`<option value="${esc(r.id)}">${esc(r.label)} ? ${esc(r.rps)} rps ? ${esc(r.status)}</option>`).join('');
  fillExternal(document.getElementById('ext_target').value);
}
document.getElementById('ext_target').addEventListener('change',e=>fillExternal(e.target.value));
document.getElementById('ext_host_pick').addEventListener('change',e=>{
  const v=e.target.value; const input=document.getElementById('ext_host');
  if(v==='__custom__'){ input.value=''; input.focus(); } else { input.value=v; }
  input.dispatchEvent(new Event('input'));
});
document.getElementById('ext_host').addEventListener('input',e=>{
  const r=EXT_ROWS.find(x=>x.id===document.getElementById('ext_target').value); if(!r) return;
  const tmpl=r.attestation_template||'I am authorized to test {host} under the published program rules at {rules_url}.';
  document.getElementById('ext_attestation').value=tmpl.replace('{host}',e.target.value||r.default_host||'').replace('{rules_url}',r.rules_url||'');
});
document.getElementById('extConfigureBtn').addEventListener('click',async()=>{
  const err=document.getElementById('extError');err.textContent='';
  try{
    const paths=document.getElementById('ext_paths').value.split('\\n').map(s=>s.trim()).filter(Boolean);
    const body={target_id:document.getElementById('ext_target').value,exact_host:document.getElementById('ext_host').value.trim(),seed_paths:paths,attestation:document.getElementById('ext_attestation').value.trim()};
    const d=await api('/external-targets/configure',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(body)});
    err.style.color='var(--green)';err.textContent=`${d.target.label} ready - ${d.path_count} paths`;setTimeout(()=>{err.style.color='';},5000);
    await loadExternal();await refresh();
  }catch(ex){err.textContent=ex.message;}
});
const statusPill=(s)=>`<span class="pill ${s==='authorized'?'ok':s==='pending'?'pending':'neutral'}">${esc(s)}</span>`;
const sevPill=(s)=>`<span class="pill ${esc(String(s).toLowerCase())}">${esc(s)}</span>`;
async function api(path,options){const r=await fetch(path,options);const d=await r.json().catch(()=>({detail:'Invalid response'}));if(!r.ok)throw new Error(d.detail||`HTTP ${r.status}`);return d;}
async function refresh(runId){
  const evidenceSelect=document.getElementById('evidenceRun');
  const selected=runId??evidenceSelect.value;
  const data=await api(selected?`/live-data?run_id=${encodeURIComponent(selected)}`:'/live-data');
  document.getElementById('fact-targets').textContent=data.summary.authorized_targets;
  document.getElementById('fact-runs').textContent=data.summary.runs;
  document.getElementById('fact-findings').textContent=data.summary.total_findings;
  evidenceSelect.innerHTML='<option value="">Latest scan</option>'+data.available_runs.map(r=>`<option value="${esc(r.id)}">${esc(r.label)}</option>`).join('');
  evidenceSelect.value=selected||'';
  document.getElementById('targetRows').innerHTML=data.targets.length?data.targets.map(t=>`<tr><td><strong>${esc(t.label)}</strong></td><td><code>${esc(t.is_external ? 'alias-only' : `${t.host}:${t.port}`)}</code></td><td>${statusPill(t.status)}</td><td>${esc(t.proof_method)}</td></tr>`).join(''):'<tr><td colspan="4" class="empty">No targets registered.</td></tr>';
  const select=document.getElementById('target_id');const previous=select.value;
  select.innerHTML=data.targets.filter(t=>t.status==='authorized').map(t=>`<option value="${esc(t.id)}">${esc(t.label)} - ${esc(t.is_external ? 'public-scope' : t.host)} - ${esc(t.rps || 10)} rps</option>`).join('');
  if(previous&&[...select.options].some(o=>o.value===previous))select.value=previous;
  document.getElementById('runRows').innerHTML=data.runs.length?data.runs.slice().reverse().map(r=>`<tr><td><code>${esc(r.id)}</code></td><td>${esc(r.target_label)}</td><td>${esc(r.duration_preset || r.mode)}</td><td>${esc(r.executed)}</td><td>${esc(r.finding_count)}</td><td>${esc(r.duration_ms)} ms</td><td><span class="pill ok">${esc(r.status)}</span></td></tr>`).join(''):'<tr><td colspan="7" class="empty">No scans recorded yet.</td></tr>';
  document.getElementById('findingRows').innerHTML=data.findings.length?data.findings.slice().reverse().map(f=>`<tr><td><code>${esc(f.run_id)}</code></td><td>${esc(f.rule_id)}</td><td>${esc(f.endpoint)}</td><td>${sevPill(f.severity)}</td><td>${esc(f.confidence)}</td><td>${esc(f.status)}</td></tr>`).join(''):'<tr><td colspan="6" class="empty">No classified observations yet.</td></tr>';
  const reqRows = (data.requests||[]);
  const per = Number(document.getElementById('requestPerPage').value || 25);
  const pages = Math.max(1, Math.ceil(reqRows.length / per));
  if (!window.__reqPage) window.__reqPage = 1;
  window.__reqPage = Math.min(window.__reqPage, pages);
  const start = (window.__reqPage - 1) * per;
  const shown = reqRows.slice(start, start + per);
  document.getElementById('requestPageInfo').textContent = reqRows.length ? `Showing ${start + 1}-${start + shown.length} of ${reqRows.length} requests - page ${window.__reqPage}/${pages}` : 'No requests recorded for this scan yet.';
  document.getElementById('requestRows').innerHTML = shown.length ? shown.map(r=>`<tr><td>${esc(r.sequence)}</td><td>${esc(r.at)}</td><td><code>${esc(r.method)}</code></td><td><code>${esc(r.path)}</code></td><td>${esc(r.test_id)}</td><td>${esc(r.status_code ?? r.error ?? '')}</td><td>${esc(r.observations)}</td></tr>`).join('') : '<tr><td colspan="7" class="empty">No requests recorded for this scan yet.</td></tr>';
}
document.getElementById('evidenceRun').addEventListener('change',()=>{window.__reqPage=1;refresh();});
document.getElementById('requestPerPage').addEventListener('change',()=>{window.__reqPage=1;refresh();});
document.getElementById('targetForm').addEventListener('submit',async(e)=>{
  e.preventDefault();const err=document.getElementById('targetError');err.textContent='';
  try{
    const body={label:document.getElementById('label').value.trim(),base_url:document.getElementById('base_url').value.trim(),proof_method:document.getElementById('proof_method').value,authorization_note:document.getElementById('authorization_note').value.trim(),catalog_id:null};
    const d=await api('/targets',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(body)});
    document.getElementById('proofBox').hidden=false;
    document.getElementById('proofInstruction').textContent=d.instructions;
    document.getElementById('proofToken').textContent=d.proof_token;
    document.getElementById('verifyId').value=d.target.id;
    await refresh();
  }catch(ex){err.textContent=ex.message;}
});
document.getElementById('verifyBtn').addEventListener('click',async()=>{
  const err=document.getElementById('targetError');err.textContent='';
  try{
    const body={proof_token:document.getElementById('proofTokenInput').value.trim()};
    const id=document.getElementById('verifyId').value.trim();
    const d=await api(`/targets/${encodeURIComponent(id)}/verify`,{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(body)});
    err.style.color='var(--green)';err.textContent=`${d.target.label} is authorized through ${d.target.expires_at}.`;
    setTimeout(()=>{err.style.color='';err.textContent='';},6000);
    await refresh();
  }catch(ex){err.textContent=ex.message;}
});
document.getElementById('scanForm').addEventListener('submit',async(e)=>{
  e.preventDefault();const err=document.getElementById('scanError'),out=document.getElementById('scanResult'),btn=document.getElementById('runBtn');
  err.textContent='';out.innerHTML='';btn.disabled=true;btn.textContent='Running...';
  try{
    const body={target_id:document.getElementById('target_id').value,duration_preset:document.getElementById('duration_preset').value,mode:document.getElementById('mode').value};
    const d=await api('/scan',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(body)});
    out.innerHTML=`<div class="note" style="margin-top:20px"><strong>Run ${esc(d.run_id)} complete.</strong> ${esc(d.executed)} requests executed against ${esc(d.target_label)}. ${esc(d.findings)} observations require review.</div>
      <table><thead><tr><th>Field</th><th>Value</th></tr></thead><tbody>
      <tr><td>Scope policy</td><td><code>${esc(d.scope_policy)}</code></td></tr>
      <tr><td>Origin</td><td><code>${esc(d.allowed)}</code></td></tr>
      <tr><td>Scan time</td><td>${esc(d.duration_preset)} - ${esc(d.time_limit_s)}s - ${esc(d.rps)} rps</td></tr>
      <tr><td>Endpoints</td><td>${esc(d.endpoints)}</td></tr>
      <tr><td>Severity</td><td>${esc(Object.entries(d.severity).map(([k,v])=>k+': '+v).join(', ')||'none')}</td></tr>
      <tr><td>Duration</td><td>${esc(d.duration_ms)} ms</td></tr>
      <tr><td>Review state</td><td>${esc(d.review_state)}</td></tr>
      <tr><td>Report</td><td><code>${esc(d.report_file)}</code></td></tr></tbody></table>`;
    await refresh(d.run_id);
  }catch(ex){err.textContent=ex.message;}
  finally{btn.disabled=false;btn.textContent='Start authorized scan';}
});
document.getElementById('refreshEvidence').addEventListener('click',()=>refresh());
setInterval(()=>{if(!document.hidden)refresh();},5000);
document.addEventListener('visibilitychange',()=>{if(!document.hidden)refresh();});
loadEnvironments().catch(e=>{document.getElementById('environmentCards').innerHTML=`<p class="error">${esc(e.message)}</p>`;});
loadExternal().catch(e=>{document.getElementById('extError').textContent=e.message;});
refresh().catch(e=>{document.getElementById('fact-targets').textContent='-';document.getElementById('scanError').textContent=e.message;});
</script>
</body></html>""".replace("__DASHBOARD__", DASHBOARD_URL).replace(
    "__RPS__", str(int(RATE_LIMIT_RPS))
).replace("__DAYS__", str(AUTHORIZATION_DAYS)).replace("__MAX__", str(MAX_BUDGET)).replace(
    "__MANAGED__", str(len(MANAGED_TARGETS))
)


@app.get("/", response_class=HTMLResponse, include_in_schema=False)
def home() -> HTMLResponse:
    return HTMLResponse(HOME_HTML)


@app.get("/setup", response_class=HTMLResponse, include_in_schema=False)
def setup_guide() -> HTMLResponse:
    return HTMLResponse(SETUP_HTML)


@app.get("/health", tags=["workspace"])
def health() -> dict:
    return {
        "status": "ok",
        "service": "api-security-testing-workspace",
        "version": "2.0.0",
        "authorization_model": "well-known or DNS TXT proof",
        "proof_path": PROOF_PATH,
        "authorization_days": AUTHORIZATION_DAYS,
        "mode_choices": ["random", "spec-aware", "feedback-driven"],
        "duration_presets": DURATION_PRESETS,
        "managed_environments": len(MANAGED_TARGETS),
        "practice_ranges": len(PRACTICE_BY_ID),
        "external_templates": len(EXTERNAL_TARGETS),
        "managed_rate_limit_rps": RATE_LIMIT_RPS,
        "pipeline": "app.pipeline.run_scan",
        "human_review_required": True,
        "state_backend": "vercel-blob-private" if STORE.token else "local-file",
    }


@app.get("/managed-environments", tags=["targets"])
def managed_environments() -> JSONResponse:
    """Pre-authorized, project-owned targets that can be scanned directly."""
    state, _ = STORE.load()
    rows = [
        safe_target(row)
        for row in state.get("targets", {}).values()
        if (row.get("is_managed") or row.get("id") == REFERENCE_TARGET_ID)
        and row.get("status") == "authorized" and not is_expired(row)
    ]
    rows.sort(key=lambda row: row.get("id") != REFERENCE_TARGET_ID)
    return JSONResponse(rows, headers={"Cache-Control": "no-store"})


@app.get("/practice-targets", tags=["targets"])
def practice_targets() -> JSONResponse:
    return JSONResponse(practice_entries(), headers={"Cache-Control": "no-store"})


@app.get("/targets", tags=["targets"])
def list_targets() -> JSONResponse:
    state, _ = STORE.load()
    return JSONResponse([safe_target(row) for row in state.get("targets", {}).values()], headers={"Cache-Control": "no-store"})


@app.post("/targets", tags=["targets"], status_code=201)
def register_target(req: TargetRegister) -> JSONResponse:
    origin = normalize_origin(req.base_url)
    catalog = PRACTICE_BY_ID.get(str(req.catalog_id or "").strip())
    if req.catalog_id and catalog is None:
        raise HTTPException(422, "Unknown practice range catalog entry")
    proof_token = secrets.token_urlsafe(28)

    def operation(state: dict):
        targets = state.setdefault("targets", {})
        pending = sum(1 for row in targets.values() if row.get("status") == "pending")
        if pending >= 25:
            raise HTTPException(429, "Pending target queue is full")
        for row in targets.values():
            if row.get("host") == origin["host"] and row.get("port") == origin["port"]:
                raise HTTPException(409, "That origin is already registered")
        target_id = "tgt-" + uuid.uuid4().hex[:12]
        row = {
            "id": target_id,
            "label": req.label.strip(),
            "base_url": origin["base_url"],
            "scheme": origin["scheme"],
            "host": origin["host"],
            "port": origin["port"],
            "status": "pending",
            "proof_method": req.proof_method,
            "proof_hash": proof_digest(proof_token),
            "authorization_note": req.authorization_note.strip(),
            "authorized_at": None,
            "expires_at": None,
            "is_reference": False,
            "catalog_id": catalog["id"] if catalog else None,
            "spec_url": catalog["spec_url"] if catalog else None,
            "spec_format": catalog["spec_format"] if catalog else "json",
            "created_at": now_iso(),
        }
        targets[target_id] = row
        state.setdefault("audit_events", []).append({
            "at": now_iso(), "event": "target_registered", "target_id": target_id,
            "host": row["host"], "status": "pending",
        })
        return row

    row = STORE.mutate(operation)
    if req.proof_method == "well-known":
        instructions = f"Host {PROOF_PATH} at {origin['base_url']} containing exactly this value."
    else:
        instructions = f"Create TXT record _api-fuzz.{origin['host']} containing exactly this value."
    return JSONResponse({
        "target": safe_target(row),
        "proof_token": proof_token,
        "instructions": instructions,
        "note": "The proof value is returned once. It is stored only as a SHA-256 digest.",
        "verify_url": f"/targets/{row['id']}/verify",
    }, status_code=201, headers={"Cache-Control": "no-store"})


@app.post("/targets/{target_id}/verify", tags=["targets"])
def verify_target(target_id: str, req: VerifyRequest) -> JSONResponse:
    state, _ = STORE.load()
    row = state.get("targets", {}).get(target_id)
    if not row:
        raise HTTPException(404, "Unknown target")
    if row.get("status") == "authorized":
        return JSONResponse({"target": safe_target(row), "message": "Target is already authorized"})

    token = req.proof_token.strip()
    if not hmac.compare_digest(row.get("proof_hash", ""), proof_digest(token)):
        raise HTTPException(403, "Proof value does not match the registration record")

    if row["proof_method"] == "well-known":
        ok = verify_well_known(str(row["base_url"]), token)
    else:
        ok = verify_dns(str(row["host"]), token)
    if not ok:
        raise HTTPException(422, "Ownership proof could not be verified")

    def operation(current: dict):
        target = current["targets"][target_id]
        target["status"] = "authorized"
        target["authorized_at"] = now_iso()
        target["expires_at"] = (datetime.now(UTC) + timedelta(days=AUTHORIZATION_DAYS)).isoformat(timespec="seconds").replace("+00:00", "Z")
        target["proof_hash"] = ""
        current.setdefault("audit_events", []).append({
            "at": now_iso(), "event": "target_authorized", "target_id": target_id,
            "host": target["host"], "proof": target["proof_method"],
        })
        return target

    updated = STORE.mutate(operation)
    return JSONResponse({"target": safe_target(updated), "message": "Ownership verified; target authorized"}, headers={"Cache-Control": "no-store"})


@app.post("/targets/{target_id}/revoke", tags=["targets"])
def revoke_target(target_id: str) -> JSONResponse:
    def operation(current: dict):
        target = current.get("targets", {}).get(target_id)
        if not target:
            raise HTTPException(404, "Unknown target")
        if target.get("is_reference"):
            raise HTTPException(400, "Managed reference target cannot be revoked")
        target["status"] = "revoked"
        target["expires_at"] = now_iso()
        current.setdefault("audit_events", []).append({
            "at": now_iso(), "event": "target_revoked", "target_id": target_id, "host": target["host"],
        })
        return target

    return JSONResponse({"target": safe_target(STORE.mutate(operation))}, headers={"Cache-Control": "no-store"})


@app.get("/external-targets", tags=["targets"])
def external_targets() -> JSONResponse:
    """Public-scope program templates. These are not authorized yet."""
    state, _ = STORE.load()
    rows = [
        safe_target(row)
        for row in state.get("targets", {}).values()
        if row.get("is_external")
    ]
    return JSONResponse(rows, headers={"Cache-Control": "no-store"})


@app.post("/external-targets/configure", tags=["targets"])
def configure_external_target(req: ExternalConfigureRequest) -> JSONResponse:
    """Record exact scope and operator attestation for one public-scope program.

    Admin access alone is not authorization. The submitted host must match the
    program's published scope and the submitted paths become the complete fuzz
    allowlist. No raw attestation text is persisted or returned.
    """
    state, _ = STORE.load()
    row = state.get("targets", {}).get(req.target_id)
    if not row or not row.get("is_external"):
        raise HTTPException(404, "Unknown public-scope program")
    host = req.exact_host.strip().rstrip(".").lower()
    if not host_in_scope(
        host,
        list(row.get("scope_patterns", [])),
        list(row.get("out_of_scope_patterns", [])),
    ):
        raise HTTPException(422, "Exact host is outside the published program scope")
    paths = normalize_seed_paths(req.seed_paths)

    def operation(current: dict):
        target = current["targets"][req.target_id]
        target["exact_host"] = host
        target["seed_paths"] = paths
        target["status"] = "authorized"
        target["attested_at"] = now_iso()
        target["expires_at"] = (datetime.now(UTC) + timedelta(days=AUTHORIZATION_DAYS)).isoformat(
            timespec="seconds"
        ).replace("+00:00", "Z")
        current.setdefault("audit_events", []).append({
            "at": now_iso(),
            "event": "external_scope_attested",
            "target_id": req.target_id,
            "host": host,
            "path_count": len(paths),
            "basis": "published program rules",
        })
        return target

    updated = STORE.mutate(operation)
    return JSONResponse({
        "target": safe_target(updated),
        "message": "Exact scope recorded; program is ready for a bounded scan",
        "path_count": len(paths),
    }, headers={"Cache-Control": "no-store"})


@app.get("/live-data", tags=["evidence"])
def live_data(run_id: str | None = Query(default=None, max_length=80)) -> JSONResponse:
    return JSONResponse(public_snapshot(run_id), headers={"Cache-Control": "no-store"})


@app.post("/scan", tags=["workspace"])
def scan(req: ScanRequest) -> JSONResponse:
    started = time.perf_counter()
    state, _ = STORE.load()
    target = state.get("targets", {}).get(req.target_id)
    if not target:
        raise HTTPException(404, "Unknown target")
    if target.get("status") != "authorized" or is_expired(target):
        raise HTTPException(403, "Target authorization is missing or expired")

    time_limit_s = DURATION_PRESETS[req.duration_preset]
    mode = req.mode
    rps = float(target.get("rps") or RATE_LIMIT_RPS)
    run_id = "run-" + uuid.uuid4().hex[:12]
    work_dir = TMP_ROOT / run_id
    work_dir.mkdir(parents=True, exist_ok=True)

    if target.get("is_external"):
        exact_host = str(target.get("exact_host") or "").strip().lower()
        seed_paths = list(target.get("seed_paths") or [])
        if not exact_host or not seed_paths:
            raise HTTPException(422, "External target must be configured with exact host and path allowlist")
        base_url = f"https://{exact_host}"
        guard = AuthorizedTargetGuard(base_url, policy="public-scope-attested", allow_http=False)
        spec_path = "allowlist://external"
        scan_kwargs = {"seed_paths": seed_paths}
        authorization_note = f"Public-scope attestation for {target.get('rules_url', 'published rules')}"
    else:
        spec_path = str(ensure_spec(target, work_dir))
        guard = AuthorizedTargetGuard(
            str(target["base_url"]),
            policy="verified-authorized-origin",
            allow_http=os.getenv("ALLOW_LOCAL_TARGETS") == "1",
        )
        scan_kwargs = {}
        authorization_note = str(target.get("authorization_note", "Authorized target"))
        base_url = str(target["base_url"])

    db_url = f"sqlite:///{work_dir / 'scan.db'}"
    result = run_scan(
        base_url=base_url,
        spec_path=spec_path,
        mode=mode,
        budget=None,
        db_url=db_url,
        seed_value=7,
        rps=rps,
        verbose=False,
        scope_guard=guard,
        report_dir=str(work_dir),
        allowed_hosts=[guard.host],
        authorization_note=authorization_note,
        max_seconds=time_limit_s,
        **scan_kwargs,
    )

    session_factory = make_session(db_url)
    session = session_factory()
    try:
        finding_rows = session.scalars(select(Finding).order_by(Finding.id)).all()
        severity = Counter(f.severity for f in finding_rows)
        observations = session.scalar(select(func.count()).select_from(Observation)) or 0
        findings = []
        for finding in finding_rows:
            endpoint = session.get(Endpoint, finding.endpoint_id)
            findings.append({
                "rule_id": finding.rule_id,
                "endpoint": f"{endpoint.method} {endpoint.path}" if endpoint else "unknown",
                "title": finding.title,
                "severity": finding.severity,
                "confidence": finding.confidence or "low",
                "cwe": finding.cwe or "N/A",
                "status": finding.status,
            })
        request_rows = []
        executions = session.scalars(select(Execution).order_by(Execution.id)).all()
        for seq, execution in enumerate(executions, start=1):
            tc = session.get(TestCase, execution.test_case_id)
            endpoint = session.get(Endpoint, tc.endpoint_id) if tc else None
            obs_count = session.scalar(
                select(func.count()).select_from(Observation).where(Observation.execution_id == execution.id)
            ) or 0
            request_rows.append({
                "run_id": run_id,
                "sequence": seq,
                "at": execution.executed_at.isoformat(timespec="seconds").replace("+00:00", "Z") if execution.executed_at else now_iso(),
                "method": endpoint.method if endpoint else "?",
                "path": endpoint.path if endpoint else "?",
                "test_id": tc.mutation_type if tc else "unknown",
                "status_code": execution.status_code,
                "error": execution.error,
                "observations": obs_count,
            })
    finally:
        session.close()

    duration_ms = round((time.perf_counter() - started) * 1000, 1)
    finished_at = now_iso()
    severity_view = {k: severity[k] for k in ("critical", "high", "medium", "low", "info") if severity[k]}
    run_record = {
        "id": run_id,
        "target_id": req.target_id,
        "target_label": target["label"],
        "target_host": "alias-only" if target.get("is_external") else target.get("host"),
        "mode": mode,
        "duration_preset": req.duration_preset,
        "time_limit_s": time_limit_s,
        "rps": rps,
        "budget": result["executed"],
        "executed": result["executed"],
        "endpoint_count": result["endpoints"],
        "observation_count": observations,
        "finding_count": len(findings),
        "severity": severity_view,
        "duration_ms": duration_ms,
        "status": "completed",
        "review_state": "needs_review",
        "started_at": finished_at,
        "finished_at": finished_at,
        "report_file": Path(result["report"]).name,
        "scope_policy": guard.policy,
    }

    def persist(current: dict):
        current.setdefault("runs", []).append(run_record)
        current.setdefault("findings", []).extend({**f, "run_id": run_id, "target_id": req.target_id} for f in findings)
        current.setdefault("requests", []).extend(request_rows)
        current.setdefault("audit_events", []).append({
            "at": finished_at, "event": "scan_completed", "run_id": run_id,
            "target_id": req.target_id, "mode": mode, "executed": result["executed"],
            "duration_preset": req.duration_preset, "rps": rps,
            "findings": len(findings), "status": "needs_review",
        })

    STORE.mutate(persist)
    return JSONResponse({
        **run_record,
        "run_id": run_id,
        "allowed": "alias-only" if target.get("is_external") else f"{guard.host}:{guard.port}",
        "rules": findings,
        "request_count": len(request_rows),
        "rulebook_size": len(RULES),
        "dashboard_url": DASHBOARD_URL,
        "ethics": "Verified/attested scope only; findings remain needs_review.",
    }, headers={"Cache-Control": "no-store"})


handler = Mangum(app, lifespan="off")
