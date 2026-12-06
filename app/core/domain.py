"""In-memory objects passed between pipeline modules."""
from __future__ import annotations

from datetime import UTC, datetime
from enum import Enum
from typing import Any

from pydantic import BaseModel, Field


def utcnow() -> datetime:
    return datetime.now(UTC)


class HttpMethod(str, Enum):
    GET = "GET"
    POST = "POST"
    PUT = "PUT"
    PATCH = "PATCH"
    DELETE = "DELETE"


class ParamLocation(str, Enum):
    PATH = "path"
    QUERY = "query"
    HEADER = "header"


class Severity(str, Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


class ReviewStatus(str, Enum):
    NEW = "new"
    NEEDS_REVIEW = "needs_review"
    VALIDATED = "validated"
    FALSE_POSITIVE = "false_positive"


class MutationType(str, Enum):
    BASELINE = "baseline"
    TYPE_CONFUSION = "type_confusion"
    BOUNDARY = "boundary"
    MISSING_FIELD = "missing_field"
    EXTRA_FIELD = "extra_field"
    FORMAT_VIOLATION = "format_violation"
    INJECTION_PROBE = "injection_probe"
    AUTH_VARIANT = "auth_variant"
    METHOD_SWITCH = "method_switch"
    OBJECT_ID_SWAP = "object_id_swap"


class Parameter(BaseModel):
    name: str
    location: ParamLocation
    required: bool = False
    param_schema: dict[str, Any] = Field(default_factory=dict)


class Endpoint(BaseModel):
    path: str
    method: HttpMethod
    operation_id: str | None = None
    summary: str | None = None
    parameters: list[Parameter] = Field(default_factory=list)
    body_schema: dict[str, Any] | None = None
    body_required: bool = False
    content_type: str | None = None
    auth_required: bool = False
    security_schemes: list[str] = Field(default_factory=list)

    @property
    def key(self) -> str:
        return f"{self.method.value} {self.path}"


class RequestSpec(BaseModel):
    method: HttpMethod
    path: str
    query: dict[str, Any] = Field(default_factory=dict)
    headers: dict[str, str] = Field(default_factory=dict)
    json_body: Any | None = None
    auth_profile: str | None = None


class TestCase(BaseModel):
    __test__ = False
    endpoint_key: str
    mutation_type: MutationType
    mutated_field: str | None = None
    description: str = ""
    request: RequestSpec


class ExecutionRecord(BaseModel):
    status_code: int | None = None
    response_size: int = 0
    latency_ms: float = 0.0
    response_headers: dict[str, str] = Field(default_factory=dict)
    body_excerpt: str = ""
    error: str | None = None
    signature: str | None = None
    executed_at: datetime = Field(default_factory=utcnow)


class Observation(BaseModel):
    rule_id: str
    endpoint_key: str
    summary: str
    evidence: dict[str, Any] = Field(default_factory=dict)


class Finding(BaseModel):
    rule_id: str
    endpoint_key: str
    title: str
    owasp_category: str
    severity: Severity
    status: ReviewStatus = ReviewStatus.NEEDS_REVIEW
    observation_count: int = 1
    remediation: str = ""
