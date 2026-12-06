# Team Guide — Developer and Maintenance Handbook

**Version:** 1.0.0  
**Audience:** project team, maintainers, evaluators reviewing implementation ownership

---

## 1. Purpose

This guide documents how the implemented system maps to the synopsis modules, who owns which path, how to reproduce evidence, and how to verify and redeploy the three hosted components. The hosted console scans four pre-authorized managed environments by `target_id`; advanced custom origins still require registration and verified ownership proof. It is intentionally separate from `USER_GUIDE.md`, which is written for operators and evaluators.

---

## 2. Team ownership

| Member | Primary implementation ownership | Report / PPT ownership |
|---|---|---|
| Sachin Singh Tanwar | Integration, CLI, auth profiles, safety controls, scope guard, audit events | Abstract, conclusion, proofreading |
| Yash Agarwal | OpenAPI parser, endpoint model, baselines, mutation families | Introduction, literature review |
| Ashwani Kanwadiya | Fuzzing engine, executor, analyzer, rulebook, lab design | Design, methodology |
| Vikash Sharma | Database, metrics, reports, dashboard, tests, evidence export | Results, presentation |

Guide: **Ms. Himani Rajpurohit**, Associate Professor, Department of Computer Science & Engineering, Poornima University, Jaipur.

All members participate in testing, documentation and the final evaluation walkthrough.

---

## 3. Synopsis-to-implementation map

| Synopsis section | Implemented as |
|---|---|
| 7.1 API Specification Parser | `app/spec/loader.py`, `app/spec/openapi.py` |
| 7.2 API Endpoint Mapper | `app/modeling/mapper.py`, `app/core/domain.py` |
| 7.3 Baseline Request Generator | `app/generation/baseline.py`, `app/generation/values.py` |
| 7.4 Payload / Test-Case Generator | `app/generation/mutations.py` |
| 7.5 Intelligent Fuzzing Engine | `app/fuzzing/engine.py` |
| 7.6 Authentication Handler | `app/auth/profiles.py`, `app/core/masking.py` |
| 7.7 Request Execution Module | `app/execution/client.py`, rate limiter, scope guard |
| 7.8 Response Analyzer | `app/analysis/rules.py` |
| 7.9 Finding Classifier | `app/analysis/rulebook.py`, `app/analysis/classifier.py` |
| 7.10 Database / Result Store | `app/db/models.py`, `app/db/repositories.py` |
| 7.11 Reporting Engine and Dashboard | `app/reporting/*`, `app/web/dashboard.py`, `public_dashboard/` |
| 10.4 Security and Operational Assumptions | allowlist guard, verified-origin authorization proof, masked secrets, rate control, review state |
| 11.6 Validation Strategy | `tests/`, `evidence/pytest.log`, mode comparison |
| 12.4 Testing and Evaluation Plan | `evidence/metrics_*.json`, `mode_comparison.json` |
| 13.5 Future Enhancements | documented enhancements with synopsis-aligned framing |

---

## 4. Local development setup

```bash
pip install -r requirements.txt
python -m lab.generate_spec
python -m uvicorn lab.app:app --host 127.0.0.1 --port 8001
```

In a second terminal:

```bash
python -m app.cli scan --mode feedback-driven --budget 80 --db evidence/feedback_driven.db
python -m app.cli metrics --db evidence/feedback_driven.db
python -m pytest -q
```

The local lab remains loopback-only. The hosted reference environment under `cloud_lab/` is a separate controlled copy with controlled identities for authorized scenarios.

---

## 5. Enhancement set and rationale

| Enhancement | Files | Synopsis alignment |
|---|---|---|
| Validated configuration | `app/core/config.py` | 10.4, 11.6 |
| Loopback-only scope hardening | `app/core/scope_guard.py`, `app/execution/client.py` | 4.2, 10.4, 12.4 |
| Shared OWASP/CWE rulebook with confidence | `app/analysis/rulebook.py` | 7.9, 11.4 |
| JSONL audit events | `app/core/logging.py`, `app/pipeline.py` | 7.10, 10.5 |
| Run configuration persistence | `app/db/models.py`, `app/db/repositories.py` | 7.10, 11.5 |
| Evidence export with SHA-256 manifest | `app/reporting/evidence_export.py` | 12.4, 13.2 |
| Optional dashboard token | `app/web/dashboard.py` | 10.5 |
| Cloud static dashboard | `public_dashboard/` | 7.11, 10.3 |
| Hosted reference environment | `cloud_lab/` | 4.2, 10.3 |
| Authorization-gated console | `cloud_console/` | 7.11, 12.0 |
| Self-host-only practice catalog | `cloud_console/api/practice_catalog.py` | 4.2, 10.4 |
| Private state with optimistic concurrency | `cloud_console/api/state_store.py` | 7.10, 10.5 |

These are deployment, safety and evidence-quality improvements to the same synopsis pipeline; they do not introduce an unauthorized scanning capability.

---

## 6. Hosted components

| Component | Local source | Vercel project |
|---|---|---|
| Evidence dashboard | `public_dashboard/` | `api-fuzz-evidence-dashboard` |
| Reference test environment | `cloud_lab/` | `api-fuzz-demo-lab` |
| Access-control test environment | `cloud_lab/api/lab_profiles.py` | `api-fuzz-access-lab` |
| Input-handling test environment | `cloud_lab/api/lab_profiles.py` | `api-fuzz-input-lab` |
| Data-exposure test environment | `cloud_lab/api/lab_profiles.py` | `api-fuzz-exposure-lab` |
| Live fuzzer console | `cloud_console/` + `app/` + `lab/spec.json` | `api-fuzz-console` |

See `DEPLOYMENT.md` for exact deployment IDs, environment assumptions and verification steps.

---

## 7. Safety invariants — do not remove

1. `ScopeGuard` is allowlist-only; no target arrives from an untrusted caller in the CLI.
2. The hosted console requires ownership proof for every custom target and derives its allowlist from the verified origin; the four managed environments are pre-authorized.
3. `/scan` resolves a registered `target_id`; pending, expired and revoked targets are rejected before HTTP requests.
4. Every outbound request passes through `guard.check(url)` before network I/O.
5. Redirects are not followed.
6. One-time proof values are shown only at registration, stored as digests, and never exposed by registry or live-data endpoints.
7. Secrets are read from environment variables and masked before persistence.
8. Every finding is created with `needs_review`; no auto-confirmation.
9. Rate control is always enabled; budget is capped in the hosted console.
10. Undocumented endpoint and negative-price behaviours remain intentional false negatives.

---

## 8. Test strategy

| Layer | Command | What it protects |
|---|---|---|
| Unit | `python -m pytest -q` | parser, mutations, rules, guard, masking, enhancements |
| Integration | CLI scan against local lab | module-to-module contracts |
| End-to-end | three modes, full budget | evidence chain and metrics |
| Hosted smoke | `/health`, `/openapi.json`, `/targets`, `/practice-targets`, authorized reference `/scan`, `/live-data` | deployment correctness and proof-gated flow |
| Evidence integrity | `evidence/export/manifest.json` | SHA-256 traceability |

`tests/test_enhancements.py` includes a `ScanRun as TestRun` alias so historical column naming stays compatible.

---

## 9. Regenerating evidence

```bash
python -m app.cli scan --mode random --budget 80 --db evidence/scan_random.db
python -m app.cli scan --mode spec-aware --budget 80 --db evidence/scan_spec_aware.db
python -m app.cli scan --mode feedback-driven --budget 80 --db evidence/feedback_driven.db
python evidence/refresh_evidence_json.py
python -m app.cli export --db evidence/feedback_driven.db --public-url https://api-fuzz-evidence-dashboard.vercel.app
python docs/generate_public_dashboard.py
python docs/generate_report.py
python docs/generate_presentation.py
python -m pytest -q 2>&1 | Tee-Object -FilePath evidence/pytest.log
```

Never hand-edit report or PPT numbers. Both generators read evidence files.

---

## 10. Code conventions

- Keep modules single-purpose and aligned with synopsis module names.
- Use Pydantic/dataclasses for structured objects; avoid loose dictionaries in new core code.
- All response text written to storage goes through masking helpers.
- New rules must be added to the rulebook with OWASP category, CWE, severity, confidence and remediation.
- New mutation families must be deterministic under a fixed seed.
- Do not accept a raw target URL in `/scan`; scans must resolve a verified `target_id`.

---

## 11. Definition of done for a change

- Tests pass and `evidence/pytest.log` is refreshed when behaviour changes.
- A scan against the authorized lab completes.
- Dashboard/report/deck generators still run.
- No raw token or one-time proof value appears in `evidence/`, `public_dashboard/`, report, PPT or docs.
- Hosted health, registry, catalog, scan and live-data checks pass after deployment.
- `Final_Report.docx` and `Presentation.pptx` are regenerated if numbers or URLs change.
