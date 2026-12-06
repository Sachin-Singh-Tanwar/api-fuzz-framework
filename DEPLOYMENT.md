# Deployment Guide - API Security Testing & Intelligent Fuzzing Framework

**Document version:** 1.0.0  
**Audience:** team members, evaluators, maintainers  
**Purpose:** explain the hosted architecture and how each public component is reproduced or verified.

---

## 1. Hosted components

The submitted product has three separated public URLs. None depends on a student laptop being powered on.

| Component | Public URL | Backend source | Role |
|---|---|---|---|
| Evidence dashboard | <https://api-fuzz-evidence-dashboard.vercel.app> | `public_dashboard/` | Live, read-only per-scan view |
| Reference test environment | <https://api-fuzz-demo-lab.vercel.app> | `cloud_lab/` | Mixed-baseline project-owned target |
| Access-control test environment | <https://api-fuzz-access-lab.vercel.app> | `cloud_lab/api/lab_profiles.py` | BOLA/IDOR, role check, mass assignment, unthrottled login |
| Input-handling test environment | <https://api-fuzz-input-lab.vercel.app> | `cloud_lab/api/lab_profiles.py` | Verbose errors, invalid inputs, negative price |
| Data-exposure test environment | <https://api-fuzz-exposure-lab.vercel.app> | `cloud_lab/api/lab_profiles.py` | CORS, sensitive export, debug config, hidden route |
| Live fuzzer console | <https://api-fuzz-console.vercel.app> | `cloud_console/` + `app/` + `lab/spec.json` | Authorization-gated real pipeline |

The dashboard, reference environment and console are separate Vercel projects. This separation lets an evaluator inspect evidence, probe the controlled API manually, and run a bounded scan without starting any local service for the managed path.

---

## 2. Deployment model

```text
Browser
  |-- Evidence dashboard (static HTML/CSS/JS)
  |-- Four managed test environments (FastAPI on Vercel serverless)
  `-- Live fuzzer console (FastAPI on Vercel serverless)
        |-- select managed environment -> scan by target_id
        |-- scan by target_id -> verified-origin guard
        `-- app.pipeline.run_scan()
              |-- OpenAPI parser
              |-- baseline + mutation generation
              |-- feedback-driven ordering
              |-- rate-limited HTTPX executor
              |-- analyzer + rulebook
              `-- temporary DB + HTML report
```

`/scan` does not accept a raw target URL. Four managed targets are pre-authorized: `ref-primary`, `range-access-control`, `range-input-handling` and `range-data-exposure`. Custom targets and practice ranges become authorized only after a published ownership proof is verified. Console state is a private Vercel Blob JSON document with ETag optimistic concurrency; a local JSON file fallback exists only for tests.

---

## 3. Local verification before deployment

### 3.1 Local reference environment

```bash
python -m pip install -r requirements.txt
python -m uvicorn api.index:app --app-dir cloud_lab --host 127.0.0.1 --port 8011
```

Verify:

```bash
curl http://127.0.0.1:8011/health
```

### 3.2 Local console

Use the local reference override only for developer verification:

```powershell
$env:REFERENCE_TARGET_URL = "http://127.0.0.1:8011"
$env:ALLOW_LOCAL_REFERENCE = "1"
python -m uvicorn api.index:app --app-dir cloud_console --host 127.0.0.1 --port 8012
```

Verify:

```powershell
Invoke-RestMethod http://127.0.0.1:8012/health
Invoke-RestMethod http://127.0.0.1:8012/practice-targets
Invoke-RestMethod http://127.0.0.1:8012/targets
Invoke-RestMethod -Method Post http://127.0.0.1:8012/scan -ContentType "application/json" -Body '{"target_id":"ref-primary","mode":"feedback-driven","budget":18}'
Invoke-RestMethod http://127.0.0.1:8012/live-data
```

Expected local health fields include `service=api-security-testing-workspace`, `version=2.0.0`, `managed_environments=4`, `practice_ranges=3`, `max_budget=30`, `rate_limit_rps=10.0`, `human_review_required=true` and `state_backend=local-file`. Production uses `state_backend=vercel-blob-private`; configure the private Blob access value in the Vercel project settings, never in documentation.

---

## 4. Vercel deployment workflow

The deployment uses SHA-1 content references through the Vercel MCP. Inline file data is not used for final deployments.

1. Generate upload descriptors:

   ```bash
   python build_vercel_payload.py
   ```

   This writes `vercel_uploads.json` with file path, SHA-1 digest, byte size and base64 content for the reference environment and console.

2. Upload each file with `tools.vercel.upload_file`, passing:
   - `teamId`: `team_nDCGVQTZ2RxNpPB1ghKqFxSL`
   - `xVercelDigest`: the file SHA-1
   - `contentLength`: the file byte size
   - `requestBody`: the base64 content

3. Call `tools.vercel.create_deployment` with file entries of the form:

   ```json
   { "file": "api/index.py", "sha": "...", "size": 1234 }
   ```

4. Use `target: "production"` and the corresponding project name:
   - `api-fuzz-evidence-dashboard`
   - `api-fuzz-demo-lab`
   - `api-fuzz-console`

5. Confirm the deployment state is `READY` using `tools.vercel.get_deployment`.

6. Confirm the production alias contains the public URL.

---

## 5. Project settings

| Setting | Dashboard | Reference environment | Console |
|---|---|---|---|
| Framework | static | `fastapi` | `fastapi` |
| Install command | none | `pip install -r requirements.txt` | `pip install -r requirements.txt` |
| Build command | none | none | none |
| Output directory | none | none | none |
| Function duration | not applicable | default | `maxDuration: 60` |
| Region | global static | `iad1` | `iad1` |

The console bundles the same `app/` modules used by the local CLI. It does not call a stub scanner and does not return hard-coded findings.

---

## 6. Post-deployment verification

Current status: hosted console deployment is `READY` and aliased, dashboard deployment is `READY` and aliased, and the reference environment health check is `200`.

Run all of the following:

```text
GET  https://api-fuzz-evidence-dashboard.vercel.app/          -> 200
GET  https://api-fuzz-demo-lab.vercel.app/health              -> 200
GET  https://api-fuzz-demo-lab.vercel.app/openapi.json        -> 10 paths / 11 operations
GET  https://api-fuzz-demo-lab.vercel.app/docs                -> 200
GET  https://api-fuzz-console.vercel.app/health               -> 200
GET  https://api-fuzz-console.vercel.app/managed-environments -> four project-owned targets
GET  https://api-fuzz-console.vercel.app/practice-targets     -> curated self-host-only catalog
GET  https://api-fuzz-console.vercel.app/targets              -> includes ref-primary; no proof values
POST https://api-fuzz-console.vercel.app/scan                 -> 200 with real executed count
GET  https://api-fuzz-console.vercel.app/live-data            -> persisted runs and findings; no proof values
```

The console `/scan` request body is:

```json
{ "target_id": "ref-primary", "mode": "feedback-driven", "budget": 18 }
```

Expected console `/health` fields are `service=api-security-testing-workspace`, `version=2.0.0`, `managed_environments=4`, `proof_path=/.well-known/api-fuzz-ownership.txt`, `practice_ranges=3`, `max_budget=30`, `rate_limit_rps=10.0`, `pipeline=app.pipeline.run_scan`, `human_review_required=true` and `state_backend=vercel-blob-private`.

Expected scan response fields include `status=completed`, `scope_policy=verified-authorized-origin`, `target_label=Reference test environment`, `executed`, `observations`, `findings`, `severity`, `rulebook_size`, `run_id` and `review_state=needs_review`.

Formal report numbers come from the full-budget local evidence set, not the shorter hosted run.

---

## 7. Static dashboard refresh

```bash
python evidence/refresh_evidence_json.py
python -m app.cli export --db evidence/feedback_driven.db --public-url https://api-fuzz-evidence-dashboard.vercel.app
python docs/generate_public_dashboard.py
```

Then upload and deploy the files under `public_dashboard/`. The dashboard reads `data.json`; all cards, bars and tables are generated from evidence files.

---

## 8. Safety assumptions

- The reference environment contains controlled records only.
- The console scans only verified `target_id` values and does not accept a raw target URL.
- Every custom target requires ownership proof; four managed environments are pre-authorized and practice ranges are self-host-only.
- Every outbound request passes a scope check before network I/O.
- Redirects are disabled.
- Request budget is capped at 30 in the hosted console.
- Rate control is enabled in the real pipeline.
- One-time proof values are never returned by registry or live-data endpoints.
- Findings remain `needs_review`.
- No raw credential value is stored in evidence or returned by any hosted endpoint.

See `SECURITY_AND_ETHICS.md` for the full control set.
