"""Schema-compatible value helpers."""
from __future__ import annotations

from typing import Any


def safe_value(schema: dict[str, Any] | None, name: str = "") -> Any:
    schema = schema or {}
    if "example" in schema:
        return schema["example"]
    if "default" in schema:
        return schema["default"]
    if schema.get("enum"):
        return schema["enum"][0]
    if name.lower() in ("id", "user_id", "order_id") or name.endswith("_id"):
        return 1
    kind = schema.get("type", "string")
    return {
        "integer": 1,
        "number": 1.0,
        "boolean": True,
        "array": [],
        "object": {},
        "string": "test",
    }.get(kind, "test")


def body_from_schema(schema: dict[str, Any] | None) -> dict[str, Any]:
    schema = schema or {}
    props = schema.get("properties", {})
    required = schema.get("required", [])
    return {name: safe_value(sub, name) for name, sub in props.items() if name in required or len(props) <= 4}
