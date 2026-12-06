# Operations Runbook - API Security Testing & Intelligent Fuzzing Framework

**Document version:** 1.0.0  
**Audience:** operator, maintainer, evaluator.

---

## 1. Hosted walkthrough (no laptop dependency)

1. Open the evidence dashboard: <https://api-fuzz-evidence-dashboard.vercel.app>.
2. Open the live console: <https://api-fuzz-console.vercel.app>.
3. Inspect **Managed test environments**. Confirm four ready targets: `ref-primary`, `range-access-control`, `range-input-handling` and `range-data-exposure`.
4. Click **Select and scan** on the desired environment; the scan form is prefilled. No registration or proof is needed.
5. For an advanced custom target only, register the origin, publish the one-time proof value at `/.well-known/api-fuzz-ownership.txt` or in the `_api-fuzz.<host>` DNS TXT record, then verify ownership.
6. Run a bounded scan: select an authorized target, `feedback-driven` mode and budget `18`. The maximum is `30`.
7. Confirm the result shows:
   - scope policy `verified-authorized-origin`,
   - allowed origin from the verified target,
   - non-zero executed count,
   - persisted findings with `needs_review`.
8. Refresh `/live-data` and confirm the run appears in the persisted history. Confirm no one-time proof value or credential is returned by `/live-data`, `/targets` or `/practice-targets`.
9. Use the dashboard to show the selected hosted scan and its persisted findings.
10. Use the reference environment `/openapi.json` to show the contract that drives generation for the managed target.

If a hosted component is unavailable, use `DEPLOYMENT.md` verification checks and report the failing URL; do not substitute an arbitrary public target.

---

## 2. Local evidence regeneration runbook

Start the local lab:

```bash
python -m lab.generate_spec
python -m uvicorn lab.app:app --host 127.0.0.1 --port 8001
```

In separate terminals, run:

```bash
python -m app.cli scan --mode random --budget 80 --db evidence/scan_random.db
python -m app.cli scan --mode spec-aware --budget 80 --db evidence/scan_spec_aware.db
python -m app.cli scan --mode feedback-driven --budget 80 --db evidence/feedback_driven.db
```

For constrained-budget evidence:

```bash
python -m app.cli scan --mode random --budget 30 --db evidence/early_random.db
python -m app.cli scan --mode spec-aware --budget 30 --db evidence/early_spec_aware.db
python -m app.cli scan --mode feedback-driven --budget 30 --db evidence/early_feedback_driven.db
```

Refresh derived files:

```bash
python evidence/refresh_evidence_json.py
python -m app.cli export --db evidence/feedback_driven.db --public-url https://api-fuzz-evidence-dashboard.vercel.app
python docs/generate_public_dashboard.py
python docs/generate_report.py
python docs/generate_presentation.py
python -m pytest -q 2>&1 | Tee-Object -FilePath evidence/pytest.log
```

The current test suite result is `20 passed, 1 warning`.

---

## 3. Health checks

Hosted console and dashboard deployments are `READY` with production aliases in place. The reference environment health endpoint returns `200`.

| Component | Check | Expected |
|---|---|---|
| Local lab | `GET http://127.0.0.1:8001/health` | `200` |
| Reference environment | `GET https://api-fuzz-demo-lab.vercel.app/health` | `200` |
| Reference environment | `GET https://api-fuzz-demo-lab.vercel.app/openapi.json` | `10` paths |
| Hosted console | `GET https://api-fuzz-console.vercel.app/health` | `service=api-security-testing-workspace`, `version=2.0.0`, `managed_environments=4`, `practice_ranges=3`, `max_budget=30`, `rate_limit_rps=10.0`, `human_review_required=true`, `state_backend=vercel-blob-private` |
| Hosted console | `GET https://api-fuzz-console.vercel.app/managed-environments` | four project-owned targets, no proof values |
| Hosted console | `GET https://api-fuzz-console.vercel.app/practice-targets` | curated self-host-only catalog with three entries |
| Hosted console | `GET https://api-fuzz-console.vercel.app/targets` | includes `ref-primary`; no proof values |
| Hosted console | `POST /scan` with `target_id=range-access-control` (or another managed id), budget `18` | `status=completed`, real executed count |
| Hosted console | `GET /live-data` | persisted runs and findings; no proof values |
| Dashboard | `GET https://api-fuzz-evidence-dashboard.vercel.app/` | `200` |

---

## 4. Common incidents

| Symptom | Likely cause | Action |
|---|---|---|
| Console scan times out | Reference environment cold start or upstream slowness | Retry once; check the reference environment `/health`. |
| Target remains pending | Published proof missing or mismatched | Confirm the exact one-time value at the configured path or DNS record, then retry verification. |
| Scan rejects a target | Pending, expired or revoked authorization | Verify ownership again or select the managed reference target. |
| Contract fetch fails | Selected managed environment contract is unreachable, or a custom target does not serve a valid `/openapi.json` | Check the selected target and its contract link. |
| State write conflict | Concurrent console update | Retry the operation; the private Blob state uses ETag optimistic concurrency. |
| Dashboard stale | Evidence JSON/dashboard not regenerated | Run refresh commands in section 2 and redeploy static files. |
| Report numbers mismatch | Generator not rerun after evidence refresh | Regenerate the report and presentation. |
| Hosted scan returns fewer findings | Small budget | Expected; increase budget up to 30 or use the dashboard full evidence. |

---

## 5. Safety stop conditions

Stop immediately if:

- a request is about to leave the verified authorized origin,
- an ownership proof value has been exposed outside its one-time display,
- real credentials have been entered,
- a finding is about to be presented as confirmed,
- rate or budget controls are disabled,
- public evidence contains an unmasked secret.

After a stop, review `SECURITY_AND_ETHICS.md` and rerun the secret-leak check.

---

## 6. Secret-leak check

```powershell
$roots = @("evidence", "public_dashboard", "docs", "cloud_lab", "cloud_console", "README.md", "USER_GUIDE.md", "TEAM_GUIDE.md")
$files = Get-ChildItem $roots -Recurse -File | ForEach-Object FullName
$unmaskedBearer = 'Bearer\s+(?!\*\*\*REDACTED\*\*\*)[A-Za-z0-9._-]{6,}'
Select-String -Path $files -Pattern $unmaskedBearer
```

No result is expected. Controlled identities in source code are acceptable only when they are not raw secret values and are never returned by hosted endpoints. Do not copy any one-time proof value or legacy credential into public documentation.

---

## 7. Evidence integrity check

Inspect `evidence/export/manifest.json`:

- source database should be `feedback_driven.db`,
- SHA-256 must match the current database,
- public dashboard URL must be the final dashboard URL,
- exported finding count must match final metrics.

Regenerate with:

```bash
python -m app.cli export --db evidence/feedback_driven.db --public-url https://api-fuzz-evidence-dashboard.vercel.app
```
