# Security and Ethics - API Security Testing & Intelligent Fuzzing Framework

**Document version:** 1.0.0  
**Applies to:** local lab, reference test environment, authorization-gated hosted console, static evidence dashboard, report and presentation.

---

## 1. Authorized-use boundary

Testing is permitted only against:

- owned APIs,
- locally hosted APIs,
- intentionally vulnerable APIs created for this project,
- four project-owned managed environments pre-authorized for this evaluation,
- self-hosted practice ranges for which the operator proves control,
- systems for which explicit written authorization exists.

All four managed environments are project-owned and authorized for this MINOR PROJECT evaluation. Every custom origin requires a published ownership proof before scanning.

The project does not perform internet-wide discovery, mass scanning, credential spraying against third parties, or exploitation of systems outside the defined scope.

---

## 2. Synopsis alignment

The synopsis defines the same boundary. The implementation follows it in code:

| Synopsis expectation | Implemented control |
|---|---|
| Authorized local laboratory target | Loopback-only CLI default |
| Explicit scope | `ScopeGuard` allowlist and verified-origin guard |
| Controlled request generation | Deterministic mutation families |
| Safe testing assumptions | Rate limit, budget cap, no redirect following |
| Protection of credentials | Environment variables and recursive masking |
| Human validation | Every finding starts as `needs_review` |
| Honest evaluation | Deliberate false negatives retained |

---

## 3. Scope control

### 3.1 Local CLI

`ScopeGuard` derives an allowlist of `(host, port)` pairs from the configured base URL. Before every request:

1. the URL is parsed,
2. the scheme is checked,
3. embedded credentials are rejected,
4. the `(host, port)` pair is compared against the allowlist,
5. a violation raises `ScopeViolation` before network I/O.

The default target is `http://127.0.0.1:8001`.

### 3.2 Hosted console

The hosted console uses an authorization-gated flow:

1. register a bare http(s) origin with a label, proof method and authorization note,
2. receive a one-time proof value,
3. publish it at `/.well-known/api-fuzz-ownership.txt` or in the `_api-fuzz.<host>` DNS TXT record,
4. verify ownership to move the target from `pending` to `authorized`,
5. scan only by `target_id`,
6. optionally revoke the target.

`AuthorizedTargetGuard` derives an allowlist from the verified origin. `/scan` does not accept a raw target URL, host or scope field. Pending, expired and revoked targets are rejected before any request is sent. The managed environments (`ref-primary`, `range-access-control`, `range-input-handling`, `range-data-exposure`) are already authorized for this evaluation.

### 3.3 Practice ranges

`/practice-targets` is a curated catalog of intentionally vulnerable third-party APIs: OWASP crAPI, VAmPI and OWASP Juice Shop. Each entry supplies its upstream contract URL and is never pre-authorized. Selecting an entry prefills the contract and authorization note; the operator must host their own instance and verify ownership before scanning. The official OWASP Juice Shop hosted instance is not a scanning target, and no earlier crAPI URL is treated as a live authorized origin.

---

## 4. Rate and budget control

- Local evidence runs use 50 rps for fast, reproducible execution.
- Framework default is a conservative 5 rps.
- Hosted console uses 10 rps.
- Hosted console budget is limited to 30 requests.
- Redirects are not followed.

These controls reduce load and keep generated traffic bounded.

---

## 5. Secret handling

- Controlled identities are used only in the reference environment.
- Local tokens are read from environment variables, not source-controlled evidence.
- `mask_data()` recursively redacts keys such as `authorization`, `cookie`, `password`, `token` and `api_key`.
- Bearer/JWT-like patterns embedded in text are redacted.
- No raw credential value is written to the database, HTML report, static dashboard, DOCX, PPTX or public documentation.
- The one-time proof value is displayed only in the registration response, stored as a digest, and never returned by `/health`, `/targets`, `/practice-targets`, `/scan` or `/live-data`.
- Console state is a private Vercel Blob JSON document with ETag optimistic concurrency; the local JSON file fallback exists only for tests.
- Authorization, revocation and scan events are recorded in the private state without exposing proof values.

---

## 6. Finding lifecycle

```text
Authorized target -> Generated request -> Execution -> Observation -> Rule match -> Finding(needs_review)
```

An automated rule never marks a finding as confirmed. Severity and confidence are prioritization aids, not proof of exploitability. Human review must confirm impact, reproducibility and scope before any remediation claim is made.

---

## 7. Known false negatives

Two planted defects are intentionally not detected:

| ID | Reason |
|---|---|
| VL-12 | Undocumented endpoint is absent from the OpenAPI contract; a contract-driven generator cannot create a case for it. |
| VL-13 | Negative price is a business-rule violation that looks structurally valid; no domain constraint exists in the schema. |

They are reported honestly in the evidence and final report. Hiding them would overstate the framework's capability.

---

## 8. Hosted reference environment ethics

The managed reference environment exists to make evaluation laptop-independent. It contains controlled records and planted defects. It is not a production service, is not connected to real users, and is not a target for unrestricted testing. Users must not submit real credentials or personal data.

---

## 9. Review checklist before sharing evidence

- Confirm the current test suite result is `20 passed, 1 warning`.
- Confirm no raw credential or one-time proof value appears in generated files.
- Confirm all findings are `needs_review`.
- Confirm report and presentation numbers match evidence files.
- Confirm hosted `/health` reports `service=api-security-testing-workspace`, `version=2.0.0`, `managed_environments=4`, `practice_ranges=3`, `max_budget=30`, `rate_limit_rps=10.0`, `human_review_required=true` and `state_backend=vercel-blob-private`.
- Confirm `/managed-environments` contains four project-owned targets and `/practice-targets` contains only self-host-only catalog entries.
- Confirm a scan request uses a verified `target_id` and contains no raw URL field.
- Confirm `/live-data` persists runs and findings without proof values.

---

## 10. Non-goals

The framework does not:

- exploit confirmed vulnerabilities,
- bypass authentication to access real systems,
- perform denial-of-service testing,
- scan arbitrary hosts,
- treat a practice-range catalog entry as authorization,
- claim learned or AI-based vulnerability confirmation,
- replace a professional security assessment.
