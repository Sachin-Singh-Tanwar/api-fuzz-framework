"""Curated intentionally vulnerable APIs that may be scanned only on authorized instances.

These are upstream open-source projects with publicly published API contracts. The
console never treats a catalog entry as pre-authorized: the operator still has to
host an instance they control and publish an ownership proof before scanning.
"""
from __future__ import annotations

PRACTICE_TARGETS = [
    {
        "id": "crapi",
        "name": "OWASP crAPI",
        "summary": "Microservice API built around the OWASP API Security Top 10.",
        "project_url": "https://github.com/OWASP/crAPI",
        "spec_url": "https://raw.githubusercontent.com/OWASP/crAPI/develop/openapi-spec/crapi-openapi-spec.json",
        "spec_format": "json",
        "authorization_basis": "Run locally or on an origin you control, then verify ownership.",
        "default_note": "Self-hosted OWASP crAPI instance operated by me for authorized testing.",
    },
    {
        "id": "vampi",
        "name": "VAmPI",
        "summary": "Deliberately vulnerable Flask API with an explicit OpenAPI 3 contract.",
        "project_url": "https://github.com/erev0s/VAmPI",
        "spec_url": "https://raw.githubusercontent.com/erev0s/VAmPI/master/openapi_specs/openapi3.yml",
        "spec_format": "yaml",
        "authorization_basis": "Run locally or on an origin you control, then verify ownership.",
        "default_note": "Self-hosted VAmPI instance operated by me for authorized testing.",
    },
    {
        "id": "juice-shop",
        "name": "OWASP Juice Shop",
        "summary": "Flagship insecure training application with a documented B2B REST API.",
        "project_url": "https://github.com/juice-shop/juice-shop",
        "spec_url": "https://raw.githubusercontent.com/juice-shop/juice-shop/master/swagger.yml",
        "spec_format": "yaml",
        "authorization_basis": "Self-host only. The upstream hosted instance is a deployment check, not a scanning range.",
        "default_note": "Self-hosted OWASP Juice Shop instance operated by me for authorized testing.",
    },
]

BY_ID = {entry["id"]: entry for entry in PRACTICE_TARGETS}


def public_entries() -> list[dict[str, str]]:
    return [
        {
            "id": entry["id"],
            "name": entry["name"],
            "summary": entry["summary"],
            "project_url": entry["project_url"],
            "authorization_basis": entry["authorization_basis"],
            "default_note": entry["default_note"],
            "spec_url": entry["spec_url"],
            "spec_format": entry["spec_format"],
        }
        for entry in PRACTICE_TARGETS
    ]
