"""M4: nine controlled mutation families."""
from __future__ import annotations

from copy import deepcopy

from app.core.domain import Endpoint, HttpMethod, MutationType, ParamLocation, TestCase
from app.generation.baseline import build_baseline


def _clone(base: TestCase, family: MutationType, field: str | None, description: str) -> TestCase:
    item = deepcopy(base)
    item.mutation_type = family
    item.mutated_field = field
    item.description = description
    return item


def _first_param(ep: Endpoint, location: ParamLocation | None = None):
    for p in ep.parameters:
        if location is None or p.location == location:
            return p
    return None


def generate_mutations(ep: Endpoint, base: TestCase | None = None) -> list[TestCase]:
    base = base or build_baseline(ep)
    out: list[TestCase] = []
    qparam = _first_param(ep, ParamLocation.QUERY)
    pathparam = _first_param(ep, ParamLocation.PATH)
    body_key = next(iter((base.request.json_body or {}).keys()), None)

    # 1 type confusion
    if qparam:
        c = _clone(base, MutationType.TYPE_CONFUSION, qparam.name, "String sent where scalar expected")
        c.request.query[qparam.name] = "abc"
        out.append(c)
    # 2 boundary
    if qparam or pathparam:
        target = qparam or pathparam
        c = _clone(base, MutationType.BOUNDARY, target.name, "Negative boundary value")
        if target.location == ParamLocation.PATH:
            c.request.path = c.request.path.replace(str(base.request.path.split("/")[-1]), "-1")
        else:
            c.request.query[target.name] = -1
        out.append(c)
    # 3 missing field
    if qparam or body_key:
        c = _clone(base, MutationType.MISSING_FIELD, (qparam.name if qparam else body_key), "Required field removed")
        if qparam:
            c.request.query.pop(qparam.name, None)
        else:
            c.request.json_body.pop(body_key, None)
        out.append(c)
    # 4 extra field
    if isinstance(base.request.json_body, dict):
        c = _clone(base, MutationType.EXTRA_FIELD, "role", "Undeclared property added")
        c.request.json_body["role"] = "admin"
        out.append(c)
        numeric_key = next(
            (k for k, v in base.request.json_body.items() if isinstance(v, (int, float)) and not isinstance(v, bool)),
            None,
        )
        if numeric_key:
            c = _clone(base, MutationType.BOUNDARY, numeric_key, "Negative numeric boundary in body")
            c.request.json_body[numeric_key] = -1
            out.append(c)
    # 5 format violation
    if qparam:
        c = _clone(base, MutationType.FORMAT_VIOLATION, qparam.name, "Overlong string value")
        c.request.query[qparam.name] = "A" * 5000
        out.append(c)
    # 6 injection probe
    if qparam:
        c = _clone(base, MutationType.INJECTION_PROBE, qparam.name, "SQL-style probe")
        c.request.query[qparam.name] = "' OR 1=1 --"
        out.append(c)
    # 7 auth removed
    if base.request.auth_profile:
        c = _clone(base, MutationType.AUTH_VARIANT, "authorization", "Authentication header removed")
        c.request.auth_profile = None
        out.append(c)
    # 8 object id swap
    if pathparam:
        c = _clone(base, MutationType.OBJECT_ID_SWAP, pathparam.name, "Another user's object id")
        old = str(base.request.path.rsplit("/", 1)[-1])
        c.request.path = c.request.path.replace(old, "2", 1)
        out.append(c)
    # 9 method switch
    c = _clone(base, MutationType.METHOD_SWITCH, "method", "Unexpected HTTP method")
    c.request.method = HttpMethod.POST if base.request.method == HttpMethod.GET else HttpMethod.GET
    out.append(c)
    return out
