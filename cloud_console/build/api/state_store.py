"""Serverless-safe state store for the hosted console.

Production uses a private Vercel Blob document with optimistic concurrency.
Local verification falls back to a JSON file under the console temp directory.
No proof token, credential value, or raw lab token is ever written here.
"""
from __future__ import annotations

import copy
import json
import os
import threading
import time
from pathlib import Path
from typing import Any, Callable, TypeVar

import httpx

REFERENCE_TARGET_ID = "ref-primary"
REFERENCE_TARGET_URL = "https://api-fuzz-demo-lab.vercel.app"

# Project-owned, explicitly authorized test environments. These are the only
# origins that can be scanned without a DNS TXT or well-known proof. Every entry
# is a synthetic target operated by this project; no third-party host is
# pre-authorized.
MANAGED_TARGETS: dict[str, dict[str, Any]] = {
    REFERENCE_TARGET_ID: {
        "id": REFERENCE_TARGET_ID,
        "label": "Reference test environment",
        "base_url": REFERENCE_TARGET_URL,
        "scheme": "https",
        "host": "api-fuzz-demo-lab.vercel.app",
        "port": 443,
        "status": "authorized",
        "proof_method": "managed",
        "proof_hash": "",
        "authorization_note": "Project-owned test environment with written authorization for this evaluation.",
        "authorized_at": "2026-01-01T00:00:00Z",
        "expires_at": None,
        "is_reference": True,
        "is_managed": True,
        "focus": "Mixed baseline",
        "vulnerability_classes": [
            "broken access control", "injection handling", "verbose errors",
            "mass assignment", "security misconfiguration", "hidden endpoints",
        ],
    },
    "range-access-control": {
        "id": "range-access-control",
        "label": "Access-control test environment",
        "base_url": "https://api-fuzz-access-lab.vercel.app",
        "scheme": "https",
        "host": "api-fuzz-access-lab.vercel.app",
        "port": 443,
        "status": "authorized",
        "proof_method": "managed",
        "proof_hash": "",
        "authorization_note": "Project-owned intentionally vulnerable target; written authorization for this evaluation.",
        "authorized_at": "2026-01-01T00:00:00Z",
        "expires_at": None,
        "is_reference": False,
        "is_managed": True,
        "focus": "Broken object and function level authorization",
        "vulnerability_classes": [
            "BOLA / IDOR on user and order objects",
            "missing role check on administrator statistics",
            "mass assignment of the role property",
            "unthrottled failed login attempts",
        ],
    },
    "range-input-handling": {
        "id": "range-input-handling",
        "label": "Input-handling test environment",
        "base_url": "https://api-fuzz-input-lab.vercel.app",
        "scheme": "https",
        "host": "api-fuzz-input-lab.vercel.app",
        "port": 443,
        "status": "authorized",
        "proof_method": "managed",
        "proof_hash": "",
        "authorization_note": "Project-owned intentionally vulnerable target; written authorization for this evaluation.",
        "authorized_at": "2026-01-01T00:00:00Z",
        "expires_at": None,
        "is_reference": False,
        "is_managed": True,
        "focus": "Injection and invalid input handling",
        "vulnerability_classes": [
            "SQL-style probe values returning stack traces",
            "unvalidated numeric and type inputs",
            "negative price accepted on product creation",
            "inconsistent responses after mutation",
        ],
    },
    "range-data-exposure": {
        "id": "range-data-exposure",
        "label": "Data-exposure test environment",
        "base_url": "https://api-fuzz-exposure-lab.vercel.app",
        "scheme": "https",
        "host": "api-fuzz-exposure-lab.vercel.app",
        "port": 443,
        "status": "authorized",
        "proof_method": "managed",
        "proof_hash": "",
        "authorization_note": "Project-owned intentionally vulnerable target; written authorization for this evaluation.",
        "authorized_at": "2026-01-01T00:00:00Z",
        "expires_at": None,
        "is_reference": False,
        "is_managed": True,
        "focus": "Security misconfiguration and sensitive data exposure",
        "vulnerability_classes": [
            "permissive CORS and missing security headers",
            "password digests returned by an export endpoint",
            "debug configuration exposed",
            "undocumented debug route absent from the contract",
        ],
    },
}

BLOB_PATH = "api-fuzz-console/state.json"
BLOB_API = "https://vercel.com/api/blob/"
MAX_RUNS = 100
MAX_FINDINGS = 2000
MAX_EVENTS = 3000

T = TypeVar("T")


class StateConflict(Exception):
    """Raised when a concurrent write changes the state document."""


def default_state() -> dict[str, Any]:
    return {
        "version": 1,
        "targets": copy.deepcopy(MANAGED_TARGETS),
        "runs": [],
        "findings": [],
        "audit_events": [],
    }


def ensure_managed_targets(state: dict[str, Any]) -> dict[str, Any]:
    """Add and refresh catalog metadata for project-owned environments.

    Authorization history is preserved. Only missing display and classification
    fields are filled in, so older state documents show the same target cards
    as a fresh deployment.
    """
    targets = state.setdefault("targets", {})
    for target_id, catalog in MANAGED_TARGETS.items():
        current = targets.get(target_id)
        if current is None:
            targets[target_id] = copy.deepcopy(catalog)
            continue
        for key, value in catalog.items():
            if key not in ("status", "authorized_at", "expires_at", "proof_hash"):
                current.setdefault(key, copy.deepcopy(value))
    return state


def _trim(state: dict[str, Any]) -> dict[str, Any]:
    state["runs"] = state.get("runs", [])[-MAX_RUNS:]
    state["findings"] = state.get("findings", [])[-MAX_FINDINGS:]
    state["audit_events"] = state.get("audit_events", [])[-MAX_EVENTS:]
    return state


class StateStore:
    """Load/save the console state document with ETag-based concurrency control."""

    def __init__(self) -> None:
        self.token = os.getenv("BLOB_READ_WRITE_TOKEN", "").strip()
        self.store_id = self._store_id(self.token) if self.token else ""
        self.local_path = Path(
            os.getenv(
                "CONSOLE_STATE_FILE",
                str(Path(os.getenv("CONSOLE_TMP_DIR", "/tmp")) / "api-fuzz-console" / "state.json"),
            )
        )
        self._lock = threading.Lock()

    @staticmethod
    def _store_id(token: str) -> str:
        parts = token.split("_")
        if len(parts) < 4 or not parts[3]:
            raise RuntimeError("BLOB_READ_WRITE_TOKEN has an unexpected format")
        return parts[3]

    def _blob_get_url(self) -> str:
        return f"https://{self.store_id}.private.blob.vercel-storage.com/{BLOB_PATH}?cache=0"

    def _blob_etag(self) -> str | None:
        """Return the canonical blob ETag from the Blob metadata API.

        The ETag exposed as an HTTP header by the private blob CDN is not the
        value accepted by ``x-if-match``. The SDK's ``head()`` reads it from
        the Blob API JSON instead, so conditional writes must do the same.
        """
        response = httpx.get(
            BLOB_API,
            params={"url": BLOB_PATH},
            headers=self._headers(),
            timeout=10.0,
            follow_redirects=False,
        )
        if response.status_code == 404:
            return None
        response.raise_for_status()
        body = response.json() if response.content else {}
        return body.get("etag")

    def _headers(self, etag: str | None = None) -> dict[str, str]:
        headers = {
            "authorization": f"Bearer {self.token}",
            "x-vercel-blob-store-id": self.store_id,
            "x-api-version": "13",
        }
        if etag:
            headers["x-if-match"] = etag
        return headers

    def load(self) -> tuple[dict[str, Any], str | None]:
        if not self.token:
            with self._lock:
                if not self.local_path.exists():
                    return default_state(), None
                try:
                    state = json.loads(self.local_path.read_text(encoding="utf-8"))
                except (OSError, ValueError):
                    return default_state(), None
            return _trim(ensure_managed_targets(state)), str(self.local_path.stat().st_mtime_ns)

        response = httpx.get(
            self._blob_get_url(),
            headers=self._headers(),
            timeout=10.0,
            follow_redirects=False,
        )
        if response.status_code == 404:
            return default_state(), None
        response.raise_for_status()
        state = json.loads(response.text)
        if not isinstance(state, dict) or state.get("version") != 1:
            return default_state(), self._blob_etag()
        return _trim(ensure_managed_targets(state)), self._blob_etag()

    def save(self, state: dict[str, Any], etag: str | None) -> str | None:
        payload = json.dumps(_trim(state), separators=(",", ":"), ensure_ascii=False)
        if not self.token:
            with self._lock:
                self.local_path.parent.mkdir(parents=True, exist_ok=True)
                self.local_path.write_text(payload, encoding="utf-8")
            return str(self.local_path.stat().st_mtime_ns)

        headers = self._headers(etag)
        headers.update(
            {
                "x-vercel-blob-access": "private",
                "x-allow-overwrite": "1",
                "x-content-type": "application/json",
                "x-cache-control-max-age": "1",
            }
        )
        response = httpx.put(
            BLOB_API,
            params={"pathname": BLOB_PATH},
            content=payload.encode("utf-8"),
            headers=headers,
            timeout=15.0,
            follow_redirects=False,
        )
        if response.status_code in (409, 412, 428):
            raise StateConflict(response.text[:200])
        response.raise_for_status()
        body = response.json() if response.content else {}
        return body.get("etag") or response.headers.get("etag")

    def mutate(self, operation: Callable[[dict[str, Any]], T]) -> T:
        for attempt in range(6):
            state, etag = self.load()
            staged = copy.deepcopy(state)
            result = operation(staged)
            try:
                self.save(staged, etag)
            except StateConflict:
                if attempt == 5:
                    raise
                time.sleep(0.05 * (attempt + 1))
                continue
            return result
        raise RuntimeError("State update could not be committed")
