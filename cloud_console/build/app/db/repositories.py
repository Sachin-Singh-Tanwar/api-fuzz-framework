"""Database repositories with masked writes."""
from __future__ import annotations

from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from sqlalchemy import create_engine, select
from sqlalchemy.orm import Session, sessionmaker

from app.core.masking import mask_data
from app.db.models import Base, Endpoint, Execution, Finding, Observation, Project, Report, TestCase, TestRun, User, utcnow


def make_session(db_url: str | None = None) -> sessionmaker[Session]:
    from app.core.config import Settings
    db_url = db_url or Settings.from_env().database_url
    if "://" not in db_url:
        db_url = f"sqlite:///{db_url}"
    Path(Path(db_url.split(":///")[-1]).parent).mkdir(parents=True, exist_ok=True)
    try:
        Path("evidence").mkdir(exist_ok=True)
    except OSError:
        # Read-only serverless filesystem: callers pass a path under /tmp instead.
        pass
    engine = create_engine(db_url, connect_args={"check_same_thread": False})
    Base.metadata.create_all(engine)
    return sessionmaker(bind=engine, expire_on_commit=False)


def seed(
    session: Session,
    base_url: str,
    allowed_hosts: list[str] | None = None,
    authorization_note: str | None = None,
) -> Project:
    user = session.scalar(select(User).where(User.email == "demo@lab.test"))
    if not user:
        user = User(name="Demo Tester", email="demo@lab.test", role="tester")
        session.add(user)
        session.flush()
    project = session.scalar(select(Project).where(Project.base_url == base_url))
    if not project:
        project = Project(
            name="Local Lab Demo",
            base_url=base_url,
            allowed_hosts=allowed_hosts or ["127.0.0.1", "localhost"],
            authorization_note=authorization_note or "Owned local lab API; explicitly authorized for this academic project.",
            user_id=user.id,
        )
        session.add(project)
        session.flush()
    session.commit()
    return project


def save_endpoints(session: Session, project_id: int, endpoints: dict) -> dict[str, int]:
    ids: dict[str, int] = {}
    for key, ep in endpoints.items():
        row = session.scalar(
            select(Endpoint).where(Endpoint.project_id == project_id, Endpoint.path == ep.path, Endpoint.method == ep.method.value)
        )
        if not row:
            row = Endpoint(
                project_id=project_id,
                path=ep.path,
                method=ep.method.value,
                auth_required=ep.auth_required,
                parameters=[p.model_dump(mode="json") for p in ep.parameters],
                body_schema=ep.body_schema,
            )
            session.add(row)
            session.flush()
        ids[key] = row.id
    session.commit()
    return ids


def start_run(
    session: Session,
    project_id: int,
    mode: str,
    budget: int,
    seed_value: int,
    config_json: dict[str, Any] | None = None,
) -> TestRun:
    run = TestRun(
        project_id=project_id,
        mode=mode,
        request_budget=budget,
        seed=seed_value,
        status="running",
        config_json=config_json,
        started_at=datetime.now(UTC),
    )
    session.add(run)
    session.commit()
    return run


def finish_run(session: Session, run: TestRun) -> None:
    run.status = "finished"
    run.finished_at = datetime.now(UTC)
    session.commit()


def save_test_case(session: Session, endpoint_id: int, run_id: int, tc) -> TestCase:
    row = TestCase(
        endpoint_id=endpoint_id,
        test_run_id=run_id,
        mutation_type=tc.mutation_type.value,
        mutated_field=tc.mutated_field,
        request=mask_data(tc.request.model_dump(mode="json")),
        is_baseline=tc.mutation_type.value == "baseline",
    )
    session.add(row)
    session.flush()
    return row


def save_execution(session: Session, test_case_id: int, record) -> Execution:
    row = Execution(
        test_case_id=test_case_id,
        status_code=record.status_code,
        response_size=record.response_size,
        latency_ms=record.latency_ms,
        signature=record.signature,
        response_excerpt=mask_data(record.body_excerpt),
        error=record.error,
        executed_at=record.executed_at,
    )
    session.add(row)
    session.flush()
    return row


def save_observation(session: Session, execution_id: int, obs) -> Observation:
    row = Observation(
        execution_id=execution_id,
        rule_id=obs.rule_id,
        summary=obs.summary,
        evidence=mask_data(obs.evidence),
    )
    session.add(row)
    session.flush()
    return row


def upsert_finding(
    session: Session,
    project_id: int,
    endpoint_id: int,
    observation_row: Observation,
    severity: str,
    category: str,
    title: str,
    remediation: str,
    cwe: str | None = None,
    confidence: str | None = None,
) -> Finding:
    row = session.scalar(
        select(Finding).where(
            Finding.project_id == project_id,
            Finding.endpoint_id == endpoint_id,
            Finding.rule_id == observation_row.rule_id,
        )
    )
    if not row:
        row = Finding(
            project_id=project_id,
            endpoint_id=endpoint_id,
            rule_id=observation_row.rule_id,
            owasp_category=category,
            cwe=cwe,
            confidence=confidence,
            severity=severity,
            title=title,
            remediation=remediation,
            status="needs_review",
        )
        session.add(row)
        session.flush()
    else:
        # Rulebook metadata is refreshed on every scan without duplicating findings.
        row.cwe = cwe
        row.confidence = confidence
        row.owasp_category = category
        row.severity = severity
        row.title = title
        row.remediation = remediation
    if observation_row.finding_id != row.id:
        observation_row.finding_id = row.id
    session.commit()
    return row


def save_report(session: Session, project_id: int, summary: str, path: str) -> Report:
    row = Report(project_id=project_id, summary=summary, file_path=path)
    session.add(row)
    session.commit()
    return row
