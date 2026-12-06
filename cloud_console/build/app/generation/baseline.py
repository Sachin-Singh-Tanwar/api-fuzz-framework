"""M3: valid baseline requests from endpoint models."""
from __future__ import annotations

from app.core.domain import Endpoint, HttpMethod, MutationType, ParamLocation, RequestSpec, TestCase
from app.generation.values import body_from_schema, safe_value


def build_baseline(ep: Endpoint) -> TestCase:
    path = ep.path
    query: dict[str, object] = {}
    headers: dict[str, str] = {}
    for p in ep.parameters:
        value = safe_value(p.param_schema, p.name)
        if p.location == ParamLocation.PATH:
            path = path.replace("{" + p.name + "}", str(value))
        elif p.location == ParamLocation.QUERY:
            query[p.name] = value
        elif p.location == ParamLocation.HEADER:
            headers[p.name] = str(value)
    body = body_from_schema(ep.body_schema) if ep.body_schema else None
    return TestCase(
        endpoint_key=ep.key,
        mutation_type=MutationType.BASELINE,
        description="Valid baseline request from OpenAPI schema",
        request=RequestSpec(
            method=ep.method,
            path=path,
            query=query,
            headers=headers,
            json_body=body,
            auth_profile="alice" if ep.auth_required else None,
        ),
    )
