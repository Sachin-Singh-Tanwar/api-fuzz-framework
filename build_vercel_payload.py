"""Temporary helper: build SHA-1/base64 payloads for Vercel MCP uploads."""
from __future__ import annotations

import base64
import hashlib
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parent

lab_files = [
    "cloud_lab/api/index.py",
    "cloud_lab/requirements.txt",
    "cloud_lab/vercel.json",
]

console_files = [
    "cloud_console/api/__init__.py",
    "cloud_console/api/index.py",
    "cloud_console/api/practice_catalog.py",
    "cloud_console/api/state_store.py",
    "cloud_console/requirements.txt",
    "cloud_console/vercel.json",
    "app/__init__.py",
    "app/pipeline.py",
    "app/core/__init__.py",
    "app/core/config.py",
    "app/core/domain.py",
    "app/core/logging.py",
    "app/core/masking.py",
    "app/core/scope_guard.py",
    "app/spec/__init__.py",
    "app/spec/loader.py",
    "app/spec/openapi.py",
    "app/modeling/__init__.py",
    "app/modeling/mapper.py",
    "app/generation/__init__.py",
    "app/generation/baseline.py",
    "app/generation/mutations.py",
    "app/generation/values.py",
    "app/auth/__init__.py",
    "app/auth/profiles.py",
    "app/execution/__init__.py",
    "app/execution/client.py",
    "app/fuzzing/__init__.py",
    "app/fuzzing/engine.py",
    "app/analysis/__init__.py",
    "app/analysis/rules.py",
    "app/analysis/rulebook.py",
    "app/analysis/classifier.py",
    "app/db/__init__.py",
    "app/db/models.py",
    "app/db/repositories.py",
    "app/reporting/__init__.py",
    "app/reporting/html_report.py",
    "lab/spec.json",
]


def strip_prefix(path: str, prefix: str) -> str:
    return path[len(prefix):] if path.startswith(prefix) else path


def build(paths: list[str], prefix: str) -> list[dict]:
    out = []
    for p in paths:
        raw = (ROOT / p).read_bytes()
        out.append({
            "file": strip_prefix(p, prefix),
            "sha": hashlib.sha1(raw).hexdigest(),
            "size": len(raw),
            "b64": base64.b64encode(raw).decode("ascii"),
        })
    return out


managed_files = [
    ("cloud_lab/api/managed_index.py", "api/index.py"),
    ("cloud_lab/api/lab_profiles.py", "api/lab_profiles.py"),
    ("cloud_lab/requirements.txt", "requirements.txt"),
    ("cloud_lab/vercel.json", "vercel.json"),
]


def build_named(pairs: list[tuple[str, str]]) -> list[dict]:
    out = []
    for source, destination in pairs:
        raw = (ROOT / source).read_bytes()
        out.append({
            "file": destination,
            "sha": hashlib.sha1(raw).hexdigest(),
            "size": len(raw),
            "b64": base64.b64encode(raw).decode("ascii"),
        })
    return out


payload = {
    "lab": build(lab_files, "cloud_lab/"),
    "console": build(console_files, "cloud_console/"),
    "managed": build_named(managed_files),
}
target = ROOT / "vercel_uploads.json"
target.write_text(json.dumps(payload), encoding="utf-8")
print(json.dumps({
    "lab_files": len(payload["lab"]),
    "console_files": len(payload["console"]),
    "managed_files": len(payload["managed"]),
    "lab_bytes": sum(x["size"] for x in payload["lab"]),
    "console_bytes": sum(x["size"] for x in payload["console"]),
    "managed_bytes": sum(x["size"] for x in payload["managed"]),
    "out": str(target),
}, indent=2))
