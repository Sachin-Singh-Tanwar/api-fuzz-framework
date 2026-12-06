"""Checks for the project-owned managed test environments."""
from __future__ import annotations

import json
import os
import tempfile
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

# Keep verification on local-file state; never touch the hosted Blob document.
os.environ.pop("BLOB_READ_WRITE_TOKEN", None)
os.environ["CONSOLE_STATE_FILE"] = os.path.join(
    tempfile.mkdtemp(prefix="api-fuzz-managed-test-"), "state.json"
)

from fastapi.testclient import TestClient  # noqa: E402

from cloud_console.api import index  # noqa: E402
from cloud_console.api.state_store import MANAGED_TARGETS  # noqa: E402
from cloud_lab.api.lab_profiles import build_app  # noqa: E402

MANAGED_IDS = set(MANAGED_TARGETS) - {"ref-primary"}


class LocalTargetHandler(BaseHTTPRequestHandler):
    """Tiny stand-in origin so the real pipeline can run without the network."""

    def _send(self, body: bytes, status: int = 200) -> None:
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self) -> None:  # noqa: N802
        if self.path.startswith("/openapi.json"):
            spec = {
                "openapi": "3.0.0",
                "info": {"title": "Local managed target", "version": "1"},
                "paths": {
                    "/ping": {
                        "get": {
                            "operationId": "ping",
                            "responses": {"200": {"description": "ok"}},
                        }
                    }
                },
            }
            self._send(json.dumps(spec).encode("utf-8"))
            return
        self._send(b'{"ok":true,"email":"local@lab.test"}')

    def do_POST(self) -> None:  # noqa: N802
        self._send(b'{"ok":true,"role":"user"}')

    def do_DELETE(self) -> None:  # noqa: N802
        self._send(b'{"deleted":true}')

    def log_message(self, *args) -> None:  # noqa: ANN002
        return


def test_managed_environments_are_published():
    client = TestClient(index.app)
    response = client.get("/managed-environments")
    assert response.status_code == 200
    rows = response.json()
    assert {row["id"] for row in rows} == set(MANAGED_TARGETS)
    assert all(row["status"] == "authorized" for row in rows)
    assert all(row["is_managed"] for row in rows)
    assert all("proof_hash" not in row for row in rows)
    assert all(row["focus"] for row in rows)
    assert rows[0]["id"] == "ref-primary"
    assert client.get("/health").json()["managed_environments"] == len(MANAGED_TARGETS)


def test_managed_environments_scan_without_proof(monkeypatch):
    server = ThreadingHTTPServer(("127.0.0.1", 0), LocalTargetHandler)
    origin = f"http://127.0.0.1:{server.server_address[1]}"
    monkeypatch.setenv("ALLOW_LOCAL_TARGETS", "1")
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()

    def point_to_local(state: dict):
        for target_id in MANAGED_IDS:
            row = state["targets"][target_id]
            row["base_url"] = origin
            row["host"] = "127.0.0.1"
            row["port"] = server.server_address[1]
            row["scheme"] = "http"
    index.STORE.mutate(point_to_local)

    client = TestClient(index.app)
    try:
        for target_id in sorted(MANAGED_IDS):
            scan = client.post(
                "/scan", json={"target_id": target_id, "duration_preset": "basic"}
            )
            assert scan.status_code == 200, scan.text
            body = scan.json()
            assert body["target_id"] == target_id
            assert body["review_state"] == "needs_review"
            assert body["scope_policy"] == "verified-authorized-origin"
    finally:
        server.shutdown()
        server.server_close()


def test_profiles_have_distinct_planted_vulnerabilities():
    access = TestClient(build_app("access"))
    assert access.post("/login", json={"username": "alice", "password": "wrong"}).status_code == 401
    assert access.get("/users/2").status_code == 401
    assert access.get("/users/2", headers={"Authorization": "Bearer demo-alice"}).json()["email"]
    assert access.get("/admin/stats").status_code == 200
    assert "x-content-type-options" in access.get("/health").headers

    injected = TestClient(build_app("input"))
    leaked = injected.get("/search", params={"q": "' OR 1=1 --"})
    assert leaked.status_code == 500
    assert "traceback" in leaked.json()
    assert injected.post("/products", json={"name": "x", "price": -1}).json()["price"] == -1

    exposure = TestClient(build_app("exposure"))
    exported = exposure.get("/export/users").json()
    assert "password_hash" in exported["users"][0]
    assert exposure.get("/", headers={"Origin": "https://example.test"}).headers.get(
        "access-control-allow-origin"
    ) == "*"
    assert exposure.get("/v0/debug").status_code == 200
    assert "/v0/debug" not in exposure.get("/openapi.json").json()["paths"]
