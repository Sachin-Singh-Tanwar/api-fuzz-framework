"""OpenAPI/Swagger file loading (JSON or YAML)."""
from __future__ import annotations

import json
from pathlib import Path

import yaml


class SpecError(Exception):
    pass


def load_spec(path: str) -> dict:
    p = Path(path)
    if not p.is_file():
        raise SpecError(f"Spec file not found: {path}")
    try:
        text = p.read_text(encoding="utf-8")
        data = json.loads(text) if p.suffix.lower() == ".json" else yaml.safe_load(text)
    except Exception as exc:
        raise SpecError(f"Cannot read spec {path}: {exc}") from exc
    if not isinstance(data, dict) or "paths" not in data:
        raise SpecError("Spec must be an object containing 'paths'")
    return data
