# API Security Testing & Intelligent Fuzzing Framework

MINOR PROJECT — B.Tech VII Semester, Specialization: Cyber Security, Department of Computer Science & Engineering, Poornima University, Jaipur.

This repository contains a complete, runnable framework that:

1. reads a generated OpenAPI document,
2. builds valid baselines and nine controlled mutation families,
3. executes tests only against an explicitly authorized laboratory API,
4. scores responses and reorders remaining cases,
5. converts observations into OWASP-mapped findings,
6. stores the whole evidence chain in SQLite,
7. renders an HTML report, a local dashboard and a static public dashboard.

---

## Hosted URLs

The hosted evaluation path is laptop-independent. Three separate public URLs are available:

| Component | URL | Purpose |
|---|---|---|
| Evidence dashboard | <https://api-fuzz-evidence-dashboard.vercel.app> | Read-only evidence from complete scans |
| Reference test environment | <https://api-fuzz-demo-lab.vercel.app> | Mixed-baseline project-owned target |
| Access-control test environment | <https://api-fuzz-access-lab.vercel.app> | BOLA/IDOR, missing role check, mass assignment, unthrottled login |
| Input-handling test environment | <https://api-fuzz-input-lab.vercel.app> | Verbose errors, invalid numeric/type inputs, negative price |
| Data-exposure test environment | <https://api-fuzz-exposure-lab.vercel.app> | Permissive CORS, sensitive export, debug config, hidden route |
| Live fuzzer console | <https://api-fuzz-console.vercel.app> | Authorization-gated console running the real framework pipeline |

The hosted console publishes four project-owned environments ready for scanning by `target_id`: `ref-primary`, `range-access-control`, `range-input-handling` and `range-data-exposure`. No proof is needed for them. Advanced custom origins still require registration, published ownership proof and verification. A raw target URL is never accepted by `/scan`. Practice ranges are self-host-only and are never pre-authorized.

---

## Documentation index

| Document | Purpose |
|---|---|
| [USER_GUIDE.md](USER_GUIDE.md) | Five-minute walkthrough and result interpretation |
| [TEAM_GUIDE.md](TEAM_GUIDE.md) | Ownership, synopsis mapping and maintenance |
| [PROJECT_INDEX.md](PROJECT_INDEX.md) | Framework-local index of docs, hosted flow and evidence |
| [DEPLOYMENT.md](DEPLOYMENT.md) | Hosted architecture and redeployment |
| [API_REFERENCE.md](API_REFERENCE.md) | Hosted, CLI and dashboard contracts |
| [SECURITY_AND_ETHICS.md](SECURITY_AND_ETHICS.md) | Scope, masking and review controls |
| [OPERATIONS_RUNBOOK.md](OPERATIONS_RUNBOOK.md) | Health checks, incidents and evidence refresh |
| [EVIDENCE_INDEX.md](EVIDENCE_INDEX.md) | Evidence-to-claim mapping |
| [RELEASE_NOTES.md](RELEASE_NOTES.md) | Final release summary |
| [LaTeX / Overleaf source](../latex/README.md) | Optional PDF export path for the report and slides |
| [LaTeX archive](../LaTeX_Overleaf_Source.zip) | Uploadable Overleaf project |

Parent folder index: [PROJECT_INDEX.md](../PROJECT_INDEX.md). The canonical submission files `Final_Report.docx` and `Presentation.pptx`, the `latex/` source folder and the Overleaf archive live in that parent folder.

---

## Team

| Member | Roll No. | Contribution |
|---|---|---|
| Sachin Singh Tanwar | 2023/15588 | Integration, CLI, auth, safety; abstract, conclusion, proofread |
| Yash Agarwal | 2023/13763 | Parser, model, baselines, mutations; introduction, literature |
| Ashwani Kanwadiya | 2023/15362 | Fuzzing, executor, analyzer, lab; design, methodology |
| Vikash Sharma | 2023/15880 | Database, reports, dashboard, tests; results, presentation |

Guide: Ms. Himani Rajpurohit, Associate Professor, Department of Computer Science & Engineering, Poornima University, Jaipur.

---

## Requirements

- Python 3.11+ (tested on Python 3.14)
- Windows, Linux or macOS

Install:

```bash
pip install -r requirements.txt
```

---

## Quick start (local evidence reproduction)

### 1. Generate the lab OpenAPI spec

```bash
python -m lab.generate_spec
```

### 2. Start the intentionally vulnerable lab

```bash
python -m uvicorn lab.app:app --host 127.0.0.1 --port 8001
```

Keep this terminal running.

### 3. Run a scan in a second terminal

```bash
python -m app.cli scan --mode feedback-driven --budget 80 --db evidence/feedback_driven.db
```

Other modes:

```bash
python -m app.cli scan --mode spec-aware --budget 80 --db evidence/scan_spec_aware.db
python -m app.cli scan --mode random --budget 80 --db evidence/scan_random.db
```

### 4. View the local dashboard

```bash
python -m app.cli dashboard --db evidence/feedback_driven.db --port 8002
```

Open <http://127.0.0.1:8002/>. The static public dashboard is available without this step.

### 5. Print evidence-derived metrics

```bash
python -m app.cli metrics --db evidence/feedback_driven.db
```

### 6. Run tests

```bash
python -m pytest -q
```

---

## Command reference

| Command | Purpose |
|---|---|
| `python -m lab.generate_spec` | Generate `lab/spec.json` from the lab app |
| `python -m uvicorn lab.app:app --port 8001` | Start the authorized local lab |
| `python -m app.cli scan ...` | Run a scan and write an HTML report |
| `python -m app.cli dashboard ...` | Start the local dashboard |
| `python -m app.cli metrics ...` | Print metrics computed from the database and `lab/BUGS.md` |
| `python -m app.cli export ...` | Export masked findings and a SHA-256 manifest |
| `python docs/generate_figures.py` | Regenerate diagrams in `docs/figures/` |
| `python docs/generate_public_dashboard.py` | Regenerate `public_dashboard/` |
| `python docs/generate_report.py` | Regenerate `Final_Report.docx` in the parent folder |
| `python docs/generate_presentation.py` | Regenerate `Presentation.pptx` in the parent folder |
| `python docs/generate_latex.py` | Regenerate `latex/` and `LaTeX_Overleaf_Source.zip` from the Office files |
| `python evidence/refresh_evidence_json.py` | Refresh all metrics JSON files from scan databases |

---

## Folder layout

```text
api-fuzz-framework/
├── app/
│   ├── core/         config, domain, ScopeGuard, masking, audit events
│   ├── spec/         OpenAPI loader and parser
│   ├── modeling/     endpoint normalization
│   ├── generation/   baseline + 9 mutation families
│   ├── auth/         bearer profiles from environment variables
│   ├── execution/    HTTPX client, limiter, signatures
│   ├── fuzzing/      feedback scoring and case ordering
│   ├── analysis/     rules, shared rulebook and OWASP/CWE classifier
│   ├── db/           SQLAlchemy models and repositories
│   ├── reporting/    HTML report, metrics and evidence export
│   ├── web/          local dashboard
│   ├── pipeline.py   end-to-end orchestration
│   └── cli.py        command line entry point
├── lab/
│   ├── app.py        intentionally vulnerable local API
│   ├── BUGS.md       13 planted bugs — ground truth
│   └── spec.json     generated OpenAPI document
├── cloud_lab/        hosted reference environment source
├── cloud_console/    hosted authorization-gated console source
├── public_dashboard/ static evidence dashboard source
├── tests/            pytest suite
├── docs/             diagram/report/deck generators and figures
├── evidence/         databases, logs, metrics, screenshots and reports
└── README.md
```

The parent folder also contains the canonical Office deliverables, `PROJECT_INDEX.md`,
`latex/` and `LaTeX_Overleaf_Source.zip`.

---

## Mutation families

| Family | Example |
|---|---|
| Baseline | Valid request from schema |
| Type confusion | Integer query parameter replaced by string |
| Boundary | Negative value in query, path or JSON body |
| Missing field | Required field removed |
| Extra field | Undeclared `role=admin` added |
| Format violation | Overlong string |
| Injection probe | SQL-style probe in query |
| Auth variant | Bearer removed; repeated failed login probes |
| Object id swap | Another user's object id |
| Method switch | GET changed to POST or vice versa |

---

## Evidence and results

The submitted `evidence/` folder contains real outputs from executed scans:

- `feedback_driven.db`, `scan_random.db`, `scan_spec_aware.db` — full-budget scans
- `early_*.db` — 30-request constrained-budget scans
- `metrics_*.json`, `mode_comparison.json`, `early_mode_comparison.json`
- `security_report.html`, `dashboard.png`, `html_report.png`
- `pytest.log`, `scan_*.log`, `audit_*.jsonl`
- `export/manifest.json` with SHA-256 integrity data

The full-budget evidence records 11 endpoints and 59 executions for each mode. Random recorded 55 observations and 29 findings; spec-aware and feedback-driven each recorded 62 observations and 33 findings. The final feedback-driven set records 11 true positives against 13 planted defects, 2 false negatives and recall 0.846.

The constrained 30-request evidence records 18 findings / 10 true positives / recall 0.769 for random, 22 / 9 / 0.692 for spec-aware and 25 / 10 / 0.769 for feedback-driven. The current test suite result is 20 passed, 1 warning.

Those numbers are read from the evidence files by the report, presentation and dashboard generators.

---

## Safety notes

- The local target allowlist is derived from `--base-url`; only that host:port pair is contacted.
- A failed scope check raises `ScopeViolation` before any network request.
- The hosted console scans only verified `target_id` values and does not accept a raw target URL.
- Every custom target requires ownership proof; four managed environments are pre-authorized and practice ranges are self-hosted.
- Tokens are read from environment variables; only controlled identities are used in the reference environment.
- One-time proof values are shown once and are never returned by `/live-data`, `/targets` or `/practice-targets`.
- Masked placeholders are written instead of secrets in every database/log/report value.
- Findings remain `needs_review`; no automatic exploitation or auto-confirmation is performed.
- The two false negatives (`/v0/debug` and negative price) are intentionally retained.
- See [SECURITY_AND_ETHICS.md](SECURITY_AND_ETHICS.md) for the full control set.
