"""SQLAlchemy 2.0 schema. Traceability:
User -> Project -> Endpoint -> TestCase -> Execution -> Observation -> Finding -> Report.
A Finding groups many Observations (observation.finding_id).
"""
from __future__ import annotations

from datetime import UTC, datetime
from typing import Any

from sqlalchemy import JSON, Boolean, DateTime, Float, ForeignKey, Integer, String, Text
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, relationship


def utcnow() -> datetime:
    return datetime.now(UTC)


class Base(DeclarativeBase):
    pass


class User(Base):
    __tablename__ = "user"
    id: Mapped[int] = mapped_column(primary_key=True)
    name: Mapped[str] = mapped_column(String(100))
    email: Mapped[str] = mapped_column(String(200), unique=True)
    role: Mapped[str] = mapped_column(String(30), default="tester")
    projects: Mapped[list[Project]] = relationship(back_populates="owner")


class Project(Base):
    __tablename__ = "project"
    id: Mapped[int] = mapped_column(primary_key=True)
    name: Mapped[str] = mapped_column(String(150))
    base_url: Mapped[str] = mapped_column(String(300))
    allowed_hosts: Mapped[list[str]] = mapped_column(JSON, default=list)
    authorization_note: Mapped[str | None] = mapped_column(Text)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    user_id: Mapped[int] = mapped_column(ForeignKey("user.id"))
    owner: Mapped[User] = relationship(back_populates="projects")
    endpoints: Mapped[list[Endpoint]] = relationship(back_populates="project")


class Endpoint(Base):
    __tablename__ = "endpoint"
    id: Mapped[int] = mapped_column(primary_key=True)
    project_id: Mapped[int] = mapped_column(ForeignKey("project.id"))
    path: Mapped[str] = mapped_column(String(300))
    method: Mapped[str] = mapped_column(String(10))
    auth_required: Mapped[bool] = mapped_column(Boolean, default=False)
    parameters: Mapped[list[Any]] = mapped_column(JSON, default=list)
    body_schema: Mapped[dict[str, Any] | None] = mapped_column(JSON)
    project: Mapped[Project] = relationship(back_populates="endpoints")
    test_cases: Mapped[list[TestCase]] = relationship(back_populates="endpoint")


class AuthProfile(Base):
    __tablename__ = "auth_profile"
    id: Mapped[int] = mapped_column(primary_key=True)
    project_id: Mapped[int] = mapped_column(ForeignKey("project.id"))
    name: Mapped[str] = mapped_column(String(80))
    role_label: Mapped[str] = mapped_column(String(50), default="user")
    auth_type: Mapped[str] = mapped_column(String(30))
    secret_ref: Mapped[str | None] = mapped_column(String(100))


class TestRun(Base):
    __tablename__ = "test_run"
    id: Mapped[int] = mapped_column(primary_key=True)
    project_id: Mapped[int] = mapped_column(ForeignKey("project.id"))
    mode: Mapped[str] = mapped_column(String(30))
    request_budget: Mapped[int] = mapped_column(Integer)
    seed: Mapped[int | None] = mapped_column(Integer)
    status: Mapped[str] = mapped_column(String(20), default="pending")
    config_json: Mapped[dict[str, Any] | None] = mapped_column(JSON)
    started_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    finished_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))


class TestCase(Base):
    __tablename__ = "test_case"
    id: Mapped[int] = mapped_column(primary_key=True)
    endpoint_id: Mapped[int] = mapped_column(ForeignKey("endpoint.id"))
    test_run_id: Mapped[int | None] = mapped_column(ForeignKey("test_run.id"))
    mutation_type: Mapped[str] = mapped_column(String(40))
    mutated_field: Mapped[str | None] = mapped_column(String(200))
    request: Mapped[dict[str, Any]] = mapped_column(JSON)
    is_baseline: Mapped[bool] = mapped_column(Boolean, default=False)
    endpoint: Mapped[Endpoint] = relationship(back_populates="test_cases")
    executions: Mapped[list[Execution]] = relationship(back_populates="test_case")


class Execution(Base):
    __tablename__ = "execution"
    id: Mapped[int] = mapped_column(primary_key=True)
    test_case_id: Mapped[int] = mapped_column(ForeignKey("test_case.id"))
    status_code: Mapped[int | None] = mapped_column(Integer)
    response_size: Mapped[int] = mapped_column(Integer, default=0)
    latency_ms: Mapped[float] = mapped_column(Float, default=0.0)
    signature: Mapped[str | None] = mapped_column(String(200))
    response_excerpt: Mapped[str | None] = mapped_column(Text)
    error: Mapped[str | None] = mapped_column(Text)
    executed_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    test_case: Mapped[TestCase] = relationship(back_populates="executions")
    observations: Mapped[list[Observation]] = relationship(back_populates="execution")


class Finding(Base):
    __tablename__ = "finding"
    id: Mapped[int] = mapped_column(primary_key=True)
    project_id: Mapped[int] = mapped_column(ForeignKey("project.id"))
    endpoint_id: Mapped[int] = mapped_column(ForeignKey("endpoint.id"))
    rule_id: Mapped[str] = mapped_column(String(40))
    owasp_category: Mapped[str] = mapped_column(String(80))
    cwe: Mapped[str | None] = mapped_column(String(30))
    confidence: Mapped[str | None] = mapped_column(String(10))
    severity: Mapped[str] = mapped_column(String(10))
    status: Mapped[str] = mapped_column(String(20), default="new")
    title: Mapped[str] = mapped_column(String(250))
    remediation: Mapped[str | None] = mapped_column(Text)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    observations: Mapped[list[Observation]] = relationship(back_populates="finding")


class Observation(Base):
    __tablename__ = "observation"
    id: Mapped[int] = mapped_column(primary_key=True)
    execution_id: Mapped[int] = mapped_column(ForeignKey("execution.id"))
    finding_id: Mapped[int | None] = mapped_column(ForeignKey("finding.id"))
    rule_id: Mapped[str] = mapped_column(String(40))
    summary: Mapped[str] = mapped_column(Text)
    evidence: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict)
    execution: Mapped[Execution] = relationship(back_populates="observations")
    finding: Mapped[Finding | None] = relationship(back_populates="observations")


class Report(Base):
    __tablename__ = "report"
    id: Mapped[int] = mapped_column(primary_key=True)
    project_id: Mapped[int] = mapped_column(ForeignKey("project.id"))
    generated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    summary: Mapped[str] = mapped_column(Text, default="")
    file_path: Mapped[str | None] = mapped_column(String(400))
