"""End-to-end checks for the authorization-gated hosted console API."""
from __future__ import annotations

import os
import tempfile
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

# Force local-file state for tests. Never touch the hosted Blob document.
os.environ.pop("BLOB_READ_WRITE_TOKEN", None)
os.environ["CONSOLE_STATE_FILE"] = os.path.join(
    tempfile.mkdtemp(prefix="api-fuzz-console-test-"), "state.json"
)

from fastapi.testclient import TestClient  # noqa: E402

from cloud_console.api import index  # noqa: E402


class ProofHandler(BaseHTTPRequestHandler):
    proof_token = ""

    def do_GET(self) -> None:  # noqa: N802
        if self.path == index.PROOF_PATH:
            body = self.proof_token.encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "text/plain; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        else:
            self.send_error(404)

    def log_message(self, *_args) -> None:
        return


def test_target_authorization_lifecycle_blocks_early_scan():
    server = ThreadingHTTPServer(("127.0.0.1", 0), ProofHandler)
    ProofHandler.proof_token = ""
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    client = TestClient(index.app)
    try:
        registered = client.post(
            "/targets",
            json={
                "label": "Local proof target",
                "base_url": f"http://127.0.0.1:{server.server_address[1]}",
                "proof_method": "well-known",
                "authorization_note": "Local target created only for the automated test.",
            },
        )
        assert registered.status_code == 201, registered.text
        payload = registered.json()
        target_id = payload["target"]["id"]
        proof_token = payload["proof_token"]
        assert payload["target"]["status"] == "pending"
        assert "proof_hash" not in payload["target"]
        assert len(proof_token) >= 16

        early = client.post(
            "/scan", json={"target_id": target_id, "duration_preset": "basic"}
        )
        assert early.status_code == 403
        assert "authorization" in early.json()["detail"].lower()

        ProofHandler.proof_token = proof_token
        verified = client.post(
            f"/targets/{target_id}/verify", json={"proof_token": proof_token}
        )
        assert verified.status_code == 200, verified.text
        assert verified.json()["target"]["status"] == "authorized"
        assert verified.json()["target"]["expires_at"]

        snapshot = client.get("/live-data").json()
        serialized = str(snapshot)
        assert proof_token not in serialized
        assert "proof_hash" not in serialized
        assert snapshot["summary"]["authorized_targets"] >= 2

        revoked = client.post(f"/targets/{target_id}/revoke")
        assert revoked.status_code == 200
        assert revoked.json()["target"]["status"] == "revoked"

        after = client.post(
            "/scan", json={"target_id": target_id, "duration_preset": "basic"}
        )
        assert after.status_code == 403
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)


def test_registration_rejects_external_plaintext_http():
    client = TestClient(index.app)
    response = client.post(
        "/targets",
        json={
            "label": "Unsafe origin",
            "base_url": "http://staging.example.com",
            "proof_method": "dns",
            "authorization_note": "This request must be rejected before any proof is issued.",
        },
    )
    assert response.status_code == 422
    assert "https" in response.json()["detail"].lower()


def test_self_hosted_setup_guide_is_published():
    client = TestClient(index.app)
    response = client.get("/setup")
    assert response.status_code == 200
    body = response.text
    assert "Flow-B" in body
    assert "cloudflared tunnel" in body
    assert "_api-fuzz." in body
    assert "docker run" in body


def test_practice_target_catalog_is_published_and_validated():
    client = TestClient(index.app)
    response = client.get("/practice-targets")
    assert response.status_code == 200
    entries = response.json()
    assert {entry["id"] for entry in entries} == {"crapi", "vampi", "juice-shop"}
    assert all("self-host" in entry["authorization_basis"].lower() or
               "origin you control" in entry["authorization_basis"].lower()
               for entry in entries)
    assert all("proof_token" not in entry for entry in entries)

    unknown = client.post(
        "/targets",
        json={
            "label": "Unknown range",
            "base_url": "https://example.com",
            "proof_method": "dns",
            "authorization_note": "Unknown catalog entries must be rejected before registration.",
            "catalog_id": "does-not-exist",
        },
    )
    assert unknown.status_code == 422
    assert "catalog" in unknown.json()["detail"].lower()


class CatalogHandler(BaseHTTPRequestHandler):
    proof_token = ""
    spec_yaml = ""

    def do_GET(self) -> None:  # noqa: N802
        if self.path == index.PROOF_PATH:
            body = self.proof_token.encode("utf-8")
            content_type = "text/plain; charset=utf-8"
        elif self.path == "/spec.yml":
            body = self.spec_yaml.encode("utf-8")
            content_type = "application/yaml"
        elif self.path == "/ping":
            body = b'{"ok": true}'
            content_type = "application/json"
        else:
            self.send_error(404)
            return
        self.send_response(200)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *_args) -> None:
        return


def test_catalog_target_verifies_and_scans_with_published_contract(monkeypatch):
    server = ThreadingHTTPServer(("127.0.0.1", 0), CatalogHandler)
    CatalogHandler.proof_token = ""
    CatalogHandler.spec_yaml = """openapi: 3.0.0
info:
  title: Self-hosted practice API
  version: '1'
paths:
  /ping:
    get:
      operationId: ping
      responses:
        '200':
          description: ok
"""
    origin = f"http://127.0.0.1:{server.server_address[1]}"
    entry = index.PRACTICE_BY_ID["vampi"]
    monkeypatch.setitem(entry, "spec_url", origin + "/spec.yml")
    monkeypatch.setitem(entry, "spec_format", "yaml")
    monkeypatch.setenv("ALLOW_LOCAL_TARGETS", "1")
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    client = TestClient(index.app)
    try:
        registered = client.post(
            "/targets",
            json={
                "label": "Local VAmPI practice range",
                "base_url": origin,
                "proof_method": "well-known",
                "authorization_note": "Self-hosted practice range operated only for this test.",
                "catalog_id": "vampi",
            },
        )
        assert registered.status_code == 201, registered.text
        payload = registered.json()
        target_id = payload["target"]["id"]
        proof_token = payload["proof_token"]
        assert payload["target"]["catalog_id"] == "vampi"
        assert payload["target"]["spec_format"] == "yaml"

        CatalogHandler.proof_token = proof_token
        verified = client.post(
            f"/targets/{target_id}/verify", json={"proof_token": proof_token}
        )
        assert verified.status_code == 200, verified.text

        result = client.post(
            "/scan", json={"target_id": target_id, "duration_preset": "basic"}
        )
        assert result.status_code == 200, result.text
        body = result.json()
        assert body["status"] == "completed"
        assert body["executed"] >= 1
        assert body["review_state"] == "needs_review"
        assert body["endpoint_count"] >= 1
        assert body["duration_preset"] == "basic"
        assert body["time_limit_s"] == 30

        snapshot = client.get("/live-data").json()
        row = next(target for target in snapshot["targets"] if target["id"] == target_id)
        assert row["catalog_id"] == "vampi"
        assert proof_token not in str(snapshot)
        assert snapshot["summary"]["runs"] == 1
        assert snapshot["summary"]["all_runs"] >= 1
        assert [r["id"] for r in snapshot["available_runs"]] == [body["run_id"]]

        selected = client.get(f"/live-data?run_id={body['run_id']}").json()
        assert selected["selected_run_id"] == body["run_id"]
        assert [r["id"] for r in selected["runs"]] == [body["run_id"]]
        assert all(f["run_id"] == body["run_id"] for f in selected["findings"])
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)
