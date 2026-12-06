"""Generate lab/spec.json from the lab app. No hand-written endpoint list."""
from __future__ import annotations

import json
from pathlib import Path

from lab.app import app


def build() -> dict:
    schema = app.openapi()
    schema.setdefault("components", {}).setdefault("securitySchemes", {})["BearerAuth"] = {
        "type": "http",
        "scheme": "bearer",
        "description": "Local lab tokens: lab-alice, lab-bob, lab-admin",
    }
    return schema


def main() -> None:
    out = Path(__file__).with_name("spec.json")
    out.write_text(json.dumps(build(), indent=2), encoding="utf-8")
    print(f"wrote {out.resolve()}")


if __name__ == "__main__":
    main()
