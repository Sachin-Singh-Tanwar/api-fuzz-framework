from pathlib import Path

from app.analysis.rules import analyze
from app.core.domain import (
    ExecutionRecord, HttpMethod, MutationType, ParamLocation, Parameter,
    RequestSpec, TestCase,
)
from app.generation.baseline import build_baseline
from app.generation.mutations import generate_mutations
from app.spec.loader import load_spec
from app.spec.openapi import parse_spec
from app.modeling.mapper import map_endpoints


ROOT = Path(__file__).resolve().parent.parent
SPEC = ROOT / "lab" / "spec.json"


def test_spec_parses_all_documented_operations():
    endpoints = map_endpoints(parse_spec(load_spec(str(SPEC))))
    assert len(endpoints) == 11
    assert "GET /users/{user_id}" in endpoints
    assert endpoints["GET /orders"].auth_required is True


def test_mutations_include_nine_families():
    endpoints = map_endpoints(parse_spec(load_spec(str(SPEC))))
    cases = []
    for ep in endpoints.values():
        base = build_baseline(ep)
        cases.append(base)
        cases.extend(generate_mutations(ep, base))
    families = {c.mutation_type.value for c in cases}
    assert "baseline" in families
    assert {"type_confusion", "boundary", "missing_field", "extra_field",
            "format_violation", "injection_probe", "auth_variant",
            "object_id_swap", "method_switch"}.issubset(families)
    assert any(c.mutation_type.value == "boundary" and "price" in (c.mutated_field or "") for c in cases)


def _case(family: MutationType, ep: str = "GET /orders", method: HttpMethod = HttpMethod.GET) -> TestCase:
    return TestCase(
        endpoint_key=ep,
        mutation_type=family,
        description="unit test",
        request=RequestSpec(method=method, path="/orders"),
    )


def _record(status: int, body: str = "") -> ExecutionRecord:
    return ExecutionRecord(status_code=status, body_excerpt=body, response_size=len(body))


def test_rules_detect_auth_bypass_and_traceback():
    assert any(o.rule_id == "R-AUTHBYPASS" for o in analyze(
        _case(MutationType.AUTH_VARIANT, "GET /admin/stats"), _record(200, '{"role":"admin"}'), None
    ))
    obs = analyze(_case(MutationType.TYPE_CONFUSION), _record(500, "Traceback /home/lab/app.py"), None)
    rules = {o.rule_id for o in obs}
    assert "R-LEAK" in rules and "R-5XX" in rules


def test_rules_detect_rate_limit_and_bola():
    assert any(o.rule_id == "R-RATELIMIT" for o in analyze(
        _case(MutationType.AUTH_VARIANT, "POST /login"), _record(401, "invalid credentials"), None
    ))
    assert any(o.rule_id == "R-BOLA" for o in analyze(
        _case(MutationType.OBJECT_ID_SWAP, "GET /users/{user_id}"),
        _record(200, "bob@lab.test password_hash"), None,
    ))
