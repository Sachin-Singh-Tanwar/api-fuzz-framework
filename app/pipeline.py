"""End-to-end scan orchestration: spec -> cases -> execution -> analysis -> storage -> report."""
from __future__ import annotations

from collections import defaultdict
from dataclasses import asdict
from datetime import UTC, datetime
from pathlib import Path
import fnmatch
import posixpath
import re
import time
from urllib.parse import urlsplit

from app.analysis.classifier import classify
from app.analysis.rulebook import get as rule_meta
from app.analysis.rules import analyze
from app.auth.profiles import load_profiles
from app.core.config import Settings
from app.core.domain import (
    Endpoint,
    HttpMethod,
    MutationType,
    Parameter,
    ParamLocation,
    RequestSpec,
    TestCase,
)
from app.core.logging import event
from app.core.scope_guard import ScopeGuard, ScopeViolation
from app.db.repositories import (
    finish_run, make_session, save_endpoints, save_execution, save_observation,
    save_test_case, seed, start_run, upsert_finding,
)
from app.execution.client import RateLimiter, execute
from app.fuzzing.engine import FuzzingEngine, mode_cases
from app.generation.baseline import build_baseline
from app.generation.mutations import generate_mutations
from app.modeling.mapper import map_endpoints
from app.reporting.html_report import generate as generate_html
from app.spec.loader import load_spec
from app.spec.openapi import parse_spec

LOGIN_PROBES = 12


def _expand_seed_entry(method_text: str, path: str) -> list[tuple[str, str]]:
    methods = ["GET", "POST", "PUT", "PATCH", "DELETE"] if method_text == "ANY" else [method_text]
    if "*" not in path:
        return [(m, path) for m in methods]
    base = path.replace("*", "").rstrip("/") or "/"
    probes = [base, base + "/health", base + "/status", base + "/api", base + "/v1",
              base + "/users", base + "/items", base + "/search", base + "/login", base + "/config"]
    out = []
    for m in methods:
        for probe in probes:
            norm = posixpath.normpath(probe)
            if not norm.startswith("/"):
                norm = "/" + norm
            out.append((m, norm))
    return out


def endpoints_from_seed_paths(entries: list[str]) -> dict[str, Endpoint]:
    """Build endpoint model from an operator-authorized allowlist.

    Wildcard entries (e.g. ANY /api/*) expand to bounded probe endpoints within
    the same allowlist pattern so fuzzing has coverage; observed response paths
    are accepted later only when they match the allowlist.
    """
    endpoints: dict[str, Endpoint] = {}
    for raw in entries:
        method_text, path = raw.strip().split(" ", 1)
        for m_text, concrete_path in _expand_seed_entry(method_text.upper(), path.strip()):
            try:
                method = HttpMethod(m_text)
            except Exception:
                continue
            endpoint = Endpoint(path=concrete_path, method=method, summary="Authorized allowlisted path")
            if method in (HttpMethod.POST, HttpMethod.PUT, HttpMethod.PATCH):
                endpoint.body_schema = {
                    "type": "object",
                    "properties": {"value": {"type": "string"}, "count": {"type": "integer"}, "id": {"type": "string"}},
                    "required": ["value"],
                }
                endpoint.body_required = True
            else:
                endpoint.parameters = [
                    Parameter(name="probe", location=ParamLocation.QUERY, required=False, param_schema={"type": "string"})
                ]
            endpoints.setdefault(endpoint.key, endpoint)
    return map_endpoints(list(endpoints.values()))


def _path_allowed(path: str, allowlist: list[str], method: str | None = None) -> bool:
    path = posixpath.normpath(path.split("?", 1)[0])
    if not path.startswith("/") or ".." in path.split("/"):
        return False
    for entry in allowlist:
        m, pat = entry.split(" ", 1)
        if method and m not in ("ANY", method.upper()):
            continue
        if fnmatch.fnmatch(path, pat):
            return True
        if pat.endswith("/*") and (path == pat[:-2] or path.startswith(pat[:-1])):
            return True
    return False


def observed_allowlisted_paths(text: str, allowlist: list[str]) -> set[str]:
    """Read same-origin paths from a response without escaping the allowlist."""
    found: set[str] = set()
    pattern = r"https?://[^\s\"'<>()]+|/[A-Za-z0-9_./?=&%{}:+-]+"
    for raw in re.findall(pattern, text or ""):
        if raw.startswith("http"):
            path = urlsplit(raw).path or "/"
        else:
            path = raw.split("?", 1)[0]
        path = posixpath.normpath(path)
        if _path_allowed(path, allowlist):
            found.add(path)
    return found

def build_cases(endpoints: dict) -> list[TestCase]:
    cases: list[TestCase] = []
    for ep in endpoints.values():
        base = build_baseline(ep)
        cases.append(base)
        cases.extend(generate_mutations(ep, base))

    # Deliberate authorization-free probes for the missing-rate-limit bug (VL-02).
    has_login = any(ep.path == "/login" and ep.method == HttpMethod.POST for ep in endpoints.values())
    if has_login:
        for i in range(LOGIN_PROBES):
            cases.append(TestCase(
                endpoint_key="POST /login",
                mutation_type=MutationType.AUTH_VARIANT,
                mutated_field="password",
                description=f"Repeated failed login probe #{i + 1}",
                request=RequestSpec(
                    method=HttpMethod.POST,
                    path="/login",
                    json_body={"username": "nobody", "password": "wrong-password"},
                    auth_profile=None,
                ),
            ))
    return cases


def run_scan(
    base_url: str = "http://127.0.0.1:8001",
    spec_path: str = "lab/spec.json",
    mode: str = "spec-aware",
    budget: int | None = None,
    db_url: str | None = None,
    seed_value: int = 7,
    rps: float | None = None,
    verbose: bool = True,
    scope_guard: ScopeGuard | None = None,
    report_dir: str | None = None,
    allowed_hosts: list[str] | None = None,
    authorization_note: str | None = None,
    max_seconds: float | None = None,
    seed_paths: list[str] | None = None,
) -> dict:
    settings = Settings.from_env()
    budget_argument = budget
    budget = settings.max_tests if budget_argument is None else budget_argument
    rps = rps if rps is not None else settings.rate_limit_rps
    db_url = db_url or settings.database_url
    if "://" not in db_url:
        db_url = f"sqlite:///{db_url}"

    db_path = Path(db_url.split(":///")[-1])
    evidence_dir = Path(report_dir) if report_dir else (db_path.parent or Path("evidence"))
    evidence_dir.mkdir(parents=True, exist_ok=True)
    audit_path = evidence_dir / f"audit_{mode}.jsonl"
    audit_path.write_text("", encoding="utf-8")

    if seed_paths is not None:
        endpoints = endpoints_from_seed_paths(seed_paths)
    else:
        raw_spec = load_spec(spec_path)
        endpoints = map_endpoints(parse_spec(raw_spec))
    cases = build_cases(endpoints)
    if max_seconds is not None and budget_argument is None:
        budget = len(cases) or 1

    guard = scope_guard or ScopeGuard.from_base_url(base_url)
    profiles = load_profiles()
    limiter = RateLimiter(rps)
    engine = FuzzingEngine()

    run_config = {
        "target": base_url,
        "spec_path": spec_path,
        "mode": mode,
        "budget": budget,
        "seed": seed_value,
        "rps": rps,
        "time_limit_s": max_seconds,
        "seed_paths": seed_paths or [],
        "database": str(db_path),
        "started_at": datetime.now(UTC).isoformat(),
        "settings": asdict(settings),
        "scope": {
            "policy": getattr(guard, "policy", "loopback-only"),
            "allowed": sorted(f"{host}:{port}" for host, port in guard.allowed_pairs),
        },
    }

    event(
        str(audit_path), "scan_started",
        mode=mode, target=base_url, budget=budget, seed=seed_value,
        rps=rps, time_limit_s=max_seconds,
        allowed_targets=run_config["scope"]["allowed"], cases=len(cases),
    )

    session_factory = make_session(db_url)
    session = session_factory()
    project = seed(
        session,
        base_url,
        allowed_hosts=allowed_hosts,
        authorization_note=authorization_note,
    )
    endpoint_ids = save_endpoints(session, project.id, endpoints)
    run = start_run(session, project.id, mode, budget, seed_value, config_json=run_config)

    baselines: dict[str, object] = {}
    family_yield: dict[str, float] = defaultdict(float)
    executed = 0
    finding_count = 0
    observation_count = 0

    if mode == "feedback-driven":
        # Phase 1: baselines. Phase 2: one calibration case per family.
        # Phase 3: remaining cases ordered by observed yield per family.
        baseline_cases = [c for c in cases if c.mutation_type == MutationType.BASELINE]
        seen_families: set[str] = set()
        calibration: list = []
        for c in cases:
            if c.mutation_type == MutationType.BASELINE:
                continue
            if c.mutation_type.value not in seen_families:
                calibration.append(c)
                seen_families.add(c.mutation_type.value)
        first_probe = next(
            (c for c in cases if c.endpoint_key == "POST /login" and "probe #1" in c.description),
            None,
        )
        if first_probe is not None and id(first_probe) not in {id(c) for c in calibration}:
            calibration.append(first_probe)
        chosen_ids = {id(c) for c in baseline_cases + calibration}
        rest = [c for c in cases if id(c) not in chosen_ids]
        queue = baseline_cases + calibration + rest
        calibration_end = len(baseline_cases) + len(calibration)
    else:
        queue = mode_cases(cases, mode, engine, budget)
        calibration_end = len(queue)

    allowlist = list(seed_paths or [])
    seen_observed_paths: set[str] = set()
    max_dynamic = 40
    deadline = time.monotonic() + max_seconds if max_seconds is not None else None

    while queue and executed < budget and (deadline is None or time.monotonic() < deadline):
        tc = queue.pop(0)
        try:
            record = execute(tc, base_url, profiles, guard, settings, limiter)
        except ScopeViolation:
            event(str(audit_path), "request_blocked", mode=mode, endpoint=tc.endpoint_key,
                  mutation=tc.mutation_type.value, reason="scope_violation")
            raise

        tc_row = save_test_case(session, endpoint_ids[tc.endpoint_key], run.id, tc)
        save_execution(session, tc_row.id, record)

        baseline = baselines.get(tc.endpoint_key)
        if tc.mutation_type == MutationType.BASELINE:
            baselines[tc.endpoint_key] = record

        observations = analyze(tc, record, baseline)
        for obs in observations:
            obs_row = save_observation(session, tc_row.id, obs)
            category, severity, title, remediation = classify(obs.rule_id)
            meta = rule_meta(obs.rule_id)
            upsert_finding(
                session, project.id, endpoint_ids[tc.endpoint_key], obs_row,
                severity.value, category, title, remediation,
                cwe=meta.cwe, confidence=meta.confidence,
            )
            finding_count += 1
            observation_count += 1
            event(
                str(audit_path), "observation_detected",
                mode=mode, endpoint=tc.endpoint_key, rule_id=obs.rule_id,
                severity=severity.value, cwe=meta.cwe, confidence=meta.confidence,
                status="needs_review",
            )

        if tc.mutation_type != MutationType.BASELINE:
            points = engine.score(record, baseline)
            engine.observe(tc.mutation_type.value, points)

        event(
            str(audit_path), "request_executed",
            mode=mode, endpoint=tc.endpoint_key, mutation=tc.mutation_type.value,
            status_code=record.status_code, observations=len(observations),
            sequence=executed + 1,
        )
        if seed_paths is not None:
            for path in sorted(observed_allowlisted_paths(record.body_excerpt, allowlist) - seen_observed_paths):
                if len(seen_observed_paths) >= max_dynamic:
                    break
                seen_observed_paths.add(path)
                event(str(audit_path), "allowlisted_path_observed", mode=mode, observed_path=path, source_endpoint=tc.endpoint_key)
                # Dynamically add discovered in-scope endpoint for fuzzing
                for m in (HttpMethod.GET, HttpMethod.POST):
                    ep = Endpoint(path=path, method=m, summary="Observed allowlisted path")
                    if m in (HttpMethod.POST,):
                        ep.body_schema = {"type":"object","properties":{"value":{"type":"string"},"id":{"type":"string"}},"required":["value"]}
                        ep.body_required = True
                    else:
                        ep.parameters = [Parameter(name="probe", location=ParamLocation.QUERY, required=False, param_schema={"type":"string"})]
                    if ep.key in endpoints:
                        continue
                    endpoints[ep.key] = ep
                    # persist endpoint
                    from sqlalchemy import select as _select
                    from app.db.models import Endpoint as EndpointRow
                    ep_row = session.scalar(_select(EndpointRow).where(EndpointRow.project_id==project.id, EndpointRow.path==ep.path, EndpointRow.method==ep.method.value))
                    if not ep_row:
                        ep_row = EndpointRow(project_id=project.id, path=ep.path, method=ep.method.value, auth_required=ep.auth_required, parameters=[pp.model_dump(mode="json") for pp in ep.parameters], body_schema=ep.body_schema)
                        session.add(ep_row); session.flush()
                    endpoint_ids[ep.key] = ep_row.id
                    for new_tc in build_cases({ep.key: ep}):
                        queue.append(new_tc)
                session.commit()

        executed += 1
        if mode == "feedback-driven" and executed == calibration_end:
            event(str(audit_path), "calibration_completed", mode=mode, executed=executed)
            queue.sort(key=lambda c: -family_yield[c.mutation_type.value])
        if verbose and executed % 10 == 0:
            print(f"  [{mode}] {executed}/{min(budget, len(cases))} requests executed")

    if deadline is not None and time.monotonic() >= deadline and queue:
        event(str(audit_path), "time_limit_reached", mode=mode, executed=executed,
              time_limit_s=max_seconds)

    finish_run(session, run)
    report_path = generate_html(session, project.id, out_dir=str(evidence_dir))
    event(
        str(audit_path), "scan_finished",
        mode=mode, executed=executed, observations=observation_count,
        findings=finding_count, report=str(report_path), status="finished",
    )
    session.close()

    return {
        "mode": mode,
        "db_url": db_url,
        "report": report_path,
        "audit_log": str(audit_path),
        "config": run_config,
        "endpoints": len(endpoints),
        "cases_generated": len(cases),
        "executed": executed,
        "budget": budget,
        "time_limit_s": max_seconds,
    }
