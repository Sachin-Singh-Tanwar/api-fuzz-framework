"""Build SHA-1/base64 upload payload for the static dashboard deployment."""
from __future__ import annotations

import base64
import hashlib
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parent
FILES = [
    "index.html",
    "styles.css",
    "app.js",
    "vercel.json",
]

out = []
for name in FILES:
    raw = (ROOT / "public_dashboard" / name).read_bytes()
    out.append({
        "file": name,
        "sha": hashlib.sha1(raw).hexdigest(),
        "size": len(raw),
        "b64": base64.b64encode(raw).decode("ascii"),
    })

target = ROOT / "dashboard_uploads.json"
target.write_text(json.dumps(out), encoding="utf-8")
print(json.dumps({
    "files": len(out),
    "bytes": sum(x["size"] for x in out),
    "out": str(target),
}, indent=2))
