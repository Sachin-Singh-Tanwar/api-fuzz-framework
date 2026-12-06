"""Tests for the industry-hardening enhancements."""
from __future__ import annotations

import json
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from app.analysis.classifier import classify
from app.analysis.rulebook import RULES, get
from app.core.config import Settings
from app.core.logging import event
from app.core.scope_guard import ScopeGuard, ScopeViolation
from app.db.models import Endpoint, Finding, Project, TestRun as ScanRun, User
from app.db.repositories import make_session
from app.reporting.evidence_export import export, sha256

ROOT = Path(__file__).resolve().parent.parent


def test_config_validation_rejects_unsafe_values(monkeypatch):
    monkeypatch.setenv("RATE_LIMIT_RPS", "0")
    with pytest.raises(ValueError, match="RATE_LIMIT_RPS"):
        Settings.from_env()

    monkeypatch.setenv("RATE_LIMIT_RPS", "5")
    monkeypatch.setenv("MAX_TESTS", "-1")
    with pytest.raises(ValueError, match="MAX_TESTS"):
        Settings.from_env()

    monkeypatch.setenv("MAX_TESTS", "60")
    monkeypatch.setenv("LOG_LEVEL", "TRACE")
    with pytest.raises(ValueError, match="LOG_LEVEL"):
        Settings.from_env()


def test_scope_guard_rejects_non_loopback_allowlist(monkeypatch):
    with pytest.raises(ValueError, match="Non-loopback"):
        ScopeGuard(["example.com:80"])
    with pytest.raises(ValueError, match="Base URL"):
        ScopeGuard.from_base_url("https://api.example.com")
    guard = ScopeGuard.from_base_url("http://localhost:8001")
    assert guard.is_allowed("http://127.0.0.1:8001/orders") is False
    with pytest.raises(ScopeViolation):
        guard.check("http://localhost:9999/orders")


def test_rulebook_supplies_cwe_and_confidence():
    meta = get("R-BOLA")
    assert meta.cwe == "CWE-639"
    assert meta.confidence == "high"
    assert len(RULES) >= 9
    assert classify("R-UNKNOWN")[0] == "Unclassified"


def test_structured_events_are_valid_jsonl(tmp_path: Path):
    path = tmp_path / "audit.jsonl"
    event(str(path), "scan_started", mode="spec-aware", budget=3)
    event(str(path), "request_executed", sequence=1, status_code=200)
    rows = [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()]
    assert [row["event"] for row in rows] == ["scan_started", "request_executed"]
    assert "ts" in rows[0]


def test_dashboard_token_protects_pages(monkeypatch, tmp_path: Path):
    from app.web import dashboard

    monkeypatch.setenv("DATABASE_URL", f"sqlite:///{tmp_path / 'dash.db'}")
    monkeypatch.setattr(dashboard, "DASHBOARD_TOKEN", "test-secret")
    client = TestClient(dashboard.web)
    assert client.get("/health").status_code == 200
    assert client.get("/").status_code == 401
    assert client.get("/", params={"token": "wrong"}).status_code == 401
    ok = client.get("/", params={"token": "test-secret"})
    assert ok.status_code == 200
    assert "No scan data yet" in ok.text


def test_evidence_export_contains_masked_findings_and_manifest(tmp_path: Path):
    db = tmp_path / "scan.db"
    session = make_session(f"sqlite:///{db}")()
    user = User(name="Tester", email="export@lab.test", role="tester")
    session.add(user)
    session.flush()
    project = Project(name="Export Lab", base_url="http://127.0.0.1:8001",
                      allowed_hosts=["127.0.0.1"], user_id=user.id)
    session.add(project)
    session.flush()
    ep = Endpoint(project_id=project.id, path="/users/{user_id}", method="GET",
                  auth_required=True, parameters=[], body_schema={})
    session.add(ep)
    session.flush()
    run = ScanRun(project_id=project.id, mode="spec-aware", request_budget=1, seed=1,
                  status="finished", config_json={"marker": "validated-config"})
    session.add(run)
    session.flush()
    session.add(Finding(project_id=project.id, endpoint_id=ep.id, rule_id="R-BOLA",
                        owasp_category="API1:2023 Broken Object Level Authorization",
                        cwe="CWE-639", confidence="high", severity="HIGH",
                        title="Object-level authorization missing", status="needs_review"))
    session.commit()
    session.close()

    result = export(str(db), str(ROOT / "lab" / "BUGS.md"), "https://example.invalid/dashboard")
    manifest = json.loads((Path(result["export_dir"]) / "manifest.json").read_text(encoding="utf-8"))
    cfg = json.loads((Path(result["export_dir"]) / "scan_config.json").read_text(encoding="utf-8"))
    assert cfg["marker"] == "validated-config"
    assert manifest["public_dashboard_url"] == "https://example.invalid/dashboard"
    assert manifest["source_sha256"] == sha256(db)
    assert "CWE-639" in (Path(result["export_dir"]) / "findings.csv").read_text(encoding="utf-8")
