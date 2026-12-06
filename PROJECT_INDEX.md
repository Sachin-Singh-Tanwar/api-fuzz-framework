# Project Index -" API Security Testing & Intelligent Fuzzing Framework

**Project type:** MINOR PROJECT  
**Institution:** Poornima University, Jaipur  
**Department:** Computer Science & Engineering  
**Specialization:** Cyber Security  
**Team:** Sachin Singh Tanwar, Yash Agarwal, Ashwani Kanwadiya, Vikash Sharma  
**Guide:** Ms. Himani Rajpurohit, Associate Professor, Department of Computer Science & Engineering, Poornima University, Jaipur

This index covers the framework folder. The parent [PROJECT_INDEX.md](../PROJECT_INDEX.md) indexes the final submission files.

---

## 1. Hosted components

| Component | URL | Role |
|---|---|---|
| Evidence dashboard | <https://api-fuzz-evidence-dashboard.vercel.app> | Live, read-only per-scan view |
| Reference test environment | <https://api-fuzz-demo-lab.vercel.app> | Mixed-baseline project-owned target |
| Access-control test environment | <https://api-fuzz-access-lab.vercel.app> | BOLA/IDOR, missing role check, mass assignment, unthrottled login |
| Input-handling test environment | <https://api-fuzz-input-lab.vercel.app> | Verbose errors, invalid numeric/type inputs, negative price |
| Data-exposure test environment | <https://api-fuzz-exposure-lab.vercel.app> | Permissive CORS, sensitive export, debug config, hidden route |
| Live fuzzer console | <https://api-fuzz-console.vercel.app> | Authorization-gated hosted console running the real pipeline |

The hosted console and dashboard deployments are `READY` with production aliases; the reference environment health check returns `200`.

---

## 2. Hosted access flow

1. Register a target origin with a label, proof method and authorization note.
2. Select one of the four managed environments and click **Select and scan**; no proof is needed. For an advanced custom origin, publish the one-time ownership proof at `/.well-known/api-fuzz-ownership.txt` or in the `_api-fuzz.<host>` DNS TXT record.
3. Verify ownership to move the target from `pending` to `authorized`.
4. Scan by `target_id` only, with bounded mode and budget.
5. Inspect persisted runs and findings through `/live-data`.
6. Revoke access when it is no longer needed.

`/managed-environments` returns four project-owned targets ready to scan: `ref-primary`, `range-access-control`, `range-input-handling` and `range-data-exposure`. `/practice-targets` remains a curated self-host-only catalog for advanced use and is never pre-authorized.

---

## 3. Documentation index

| Document | Purpose |
|---|---|
| [README.md](README.md) | Setup, commands, folder layout and evidence summary |
| [USER_GUIDE.md](USER_GUIDE.md) | Five-minute walkthrough and result interpretation |
| [TEAM_GUIDE.md](TEAM_GUIDE.md) | Ownership, synopsis mapping and maintenance |
| [DEPLOYMENT.md](DEPLOYMENT.md) | Hosted architecture and redeployment checks |
| [API_REFERENCE.md](API_REFERENCE.md) | Hosted, CLI and dashboard contracts |
| [SECURITY_AND_ETHICS.md](SECURITY_AND_ETHICS.md) | Scope, proof, masking and review controls |
| [OPERATIONS_RUNBOOK.md](OPERATIONS_RUNBOOK.md) | Walkthrough, health checks and incidents |
| [EVIDENCE_INDEX.md](EVIDENCE_INDEX.md) | Evidence-to-claim mapping |
| [RELEASE_NOTES.md](RELEASE_NOTES.md) | Final release summary |

---

## 4. Evidence summary

The full-budget evidence records 11 endpoints and 59 executions for each mode. Random recorded 55 observations and 29 findings; spec-aware and feedback-driven each recorded 62 observations and 33 findings. The final feedback-driven set records 11 true positives against 13 planted defects, 2 false negatives and recall 0.846.

The constrained 30-request comparison records 18 findings / 10 true positives / recall 0.769 for random, 22 / 9 / 0.692 for spec-aware and 25 / 10 / 0.769 for feedback-driven. The current test suite result is 20 passed, 1 warning.

---

## 5. Safety statement

Scope is allowlist-only. Redirects are not followed. Rate limiting and budget caps are always active. Secrets are masked before persistence. Every finding remains `needs_review`; no vulnerability is auto-confirmed. Every custom target requires ownership proof; the four managed environments are pre-authorized and third-party practice ranges remain self-host-only.
