"""OpenAPI -> Endpoint domain objects."""
from __future__ import annotations

from typing import Any

from app.core.domain import Endpoint, HttpMethod, Parameter, ParamLocation

METHODS = {"get", "post", "put", "patch", "delete"}


def _resolve(spec: dict, obj: Any, depth: int = 0) -> Any:
    if depth > 8 or not isinstance(obj, dict):
        return obj
    if "$ref" in obj:
        ref = obj["$ref"].split("/")[-1]
        target = spec.get("components", {}).get("schemas", {}).get(
            ref, spec.get("definitions", {}).get(ref, {})
        )
        return _resolve(spec, target, depth + 1)
    return {k: _resolve(spec, v, depth + 1) for k, v in obj.items()}


def parse_spec(spec: dict) -> list[Endpoint]:
    endpoints: list[Endpoint] = []
    for path, path_item in spec.get("paths", {}).items():
        if not isinstance(path_item, dict):
            continue
        common_params = path_item.get("parameters", [])
        for method, raw in path_item.items():
            if method.lower() not in METHODS or not isinstance(raw, dict):
                continue
            op = _resolve(spec, raw)
            params: list[Parameter] = []
            for p in list(common_params) + list(op.get("parameters", [])):
                p = _resolve(spec, p)
                loc = p.get("in", "query")
                if loc not in ("path", "query", "header"):
                    continue
                params.append(
                    Parameter(
                        name=p.get("name", ""),
                        location=ParamLocation(loc),
                        required=bool(p.get("required", loc == "path")),
                        param_schema=p.get("schema", {}) or {},
                    )
                )
            body = op.get("requestBody", {})
            content = body.get("content", {})
            ctype = next(iter(content), None)
            body_schema = content.get(ctype, {}).get("schema") if ctype else None
            endpoints.append(
                Endpoint(
                    path=path,
                    method=HttpMethod(method.upper()),
                    operation_id=op.get("operationId"),
                    summary=op.get("summary"),
                    parameters=params,
                    body_schema=_resolve(spec, body_schema) if body_schema else None,
                    body_required=bool(body.get("required", False)),
                    content_type=ctype,
                    security_schemes=[k for s in op.get("security", []) for k in s],
                    auth_required=bool(op.get("security")),
                )
            )
    return endpoints
