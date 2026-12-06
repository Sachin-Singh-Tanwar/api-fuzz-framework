# Release Notes - Version 1.0.0

**Project:** API Security Testing & Intelligent Fuzzing Framework  
**Release type:** final MINOR PROJECT submission  
**Hosted console service version:** 2.0.0  
**Scope:** synopsis-aligned implementation, evidence, hosting and documentation.

---

## 1. Release summary

Version 1.0.0 is the final submission release. It contains the complete framework, authorized reference test environment, evidence set, diagrams, report, presentation, user documentation, team documentation and three independent hosted URLs.

The hosted console offers four project-owned environments that can be scanned immediately by `target_id`: `ref-primary`, `range-access-control`, `range-input-handling` and `range-data-exposure`. Advanced custom origins still require registration, ownership proof, verification and optional revocation. Third-party practice ranges are self-host-only and never pre-authorized.

The release is intentionally conservative: it generates review candidates and never claims automatic vulnerability confirmation.

---

## 2. Implemented capabilities

- OpenAPI JSON/YAML parsing into normalized endpoint objects.
- Schema-valid baseline generation.
- Nine controlled mutation families.
- Three scan modes: `random`, `spec-aware`, `feedback-driven`.
- Transparent response-signal scoring for feedback ordering.
- Allowlist-only scope guard before every outbound request.
- Environment-based controlled auth profiles and recursive secret masking.
- Rule-based observations mapped to OWASP API 2023 and CWE identifiers.
- Ten-table SQLite evidence chain.
- HTML security report, local dashboard and static public dashboard.
- Evidence-derived metrics and SHA-256 manifest export.
- Hosted reference environment and authorization-gated live console.
- Four project-owned managed environments with distinct vulnerability classes.
- Target registry with self-host-only practice catalog, one-time ownership proof, verification and revocation for advanced custom origins.
- Private Blob-backed console state with ETag optimistic concurrency and no-store live evidence.

---

## 3. Engineering hardening added

| Enhancement | Benefit |
|---|---|
| Validated configuration | Safe defaults and explicit startup errors |
| Loopback-only scope policy | Prevents accidental external scans |
| Authorization-gated target flow | Console scans only verified origins selected by `target_id` |
| One-time proof handling | Proof value shown once and stored only as a digest |
| Shared rulebook with confidence | Consistent OWASP/CWE/remediation metadata |
| JSONL audit events | Stage-level traceability |
| Run configuration persistence | Reproducible scan parameters |
| Evidence export manifest | Integrity verification through SHA-256 |
| Optional dashboard token | Protection for any live dashboard deployment |
| Static cloud dashboard | Laptop-independent evidence viewing |
| Hosted reference environment and console | Laptop-independent evaluation path |

These enhancements support the synopsis modules and safety assumptions; they do not introduce a separate product.

---

## 4. Verified evidence

The full-budget evidence records 11 endpoints and 59 executions in each mode. Random recorded 55 observations and 29 findings; spec-aware and feedback-driven each recorded 62 observations and 33 findings. The final feedback-driven set records 11 true positives against 13 planted defects, 2 false negatives and recall 0.846. The two misses are intentional and documented.

The constrained 30-request comparison records 18 findings / 10 true positives / recall 0.769 for random, 22 / 9 / 0.692 for spec-aware and 25 / 10 / 0.769 for feedback-driven. The current test suite result is 20 passed, 1 warning.

Hosted health and scan checks are documented in `DEPLOYMENT.md` and `OPERATIONS_RUNBOOK.md`.

---

## 5. Known limitations

- Undocumented routes are outside a spec-driven generator's view.
- Business-rule violations require domain constraints.
- Complex authentication flows need richer session handling.
- Deterministic rules produce candidates, not proof of exploitability.

---

## 6. Hosted URLs

- Dashboard: <https://api-fuzz-evidence-dashboard.vercel.app>
- Reference test environment: <https://api-fuzz-demo-lab.vercel.app>
- Access-control test environment: <https://api-fuzz-access-lab.vercel.app>
- Input-handling test environment: <https://api-fuzz-input-lab.vercel.app>
- Data-exposure test environment: <https://api-fuzz-exposure-lab.vercel.app>
- Live console: <https://api-fuzz-console.vercel.app>

---

## 7. Upgrade path

Future versions may add route discovery, authenticated role matrices, differential testing, CI integration, a human-validation workflow and broader contract formats. Any future capability must preserve the authorized-scope, masking and human-review rules defined in `SECURITY_AND_ETHICS.md`.
