# API Reference — API Security Testing & Intelligent Fuzzing Framework

**Document version:** 1.0.0  
**Hosted console service version:** 2.0.0  
**Scope:** hosted reference test environment, authorization-gated hosted console, local CLI and local dashboard.

---

## 1. Hosted reference test environment

Base URL: <https://api-fuzz-demo-lab.vercel.app>

This is one of four managed, project-owned environments. The reference target is `ref-primary` (`Reference test environment`); the focused targets are `range-access-control`, `range-input-handling` and `range-data-exposure`. All are intentionally vulnerable and authorized for this MINOR PROJECT evaluation. They contain controlled records only and must not be used with real credentials or real personal data.

| Method | Path | Purpose | Auth |
|---|---|---|---|
| GET | `/health` | Liveness check | none |
| GET | `/openapi.json` | Generated OpenAPI contract | none |
| GET | `/docs` | Interactive API documentation | none |
| POST | `/login` | Controlled login scenario | none |
| GET | `/users/me` | Current controlled identity | bearer |
| GET | `/users/{user_id}` | Fetch controlled user object | bearer |
| POST | `/users` | Create controlled user | bearer |
| DELETE | `/users/{user_id}` | Delete controlled user | bearer |
| GET | `/orders` | List controlled orders | bearer |
| GET | `/orders/{order_id}` | Fetch controlled order | bearer |
| POST | `/products` | Create controlled product | bearer |
| GET | `/admin/stats` | Controlled admin summary | admin bearer |
| GET | `/config` | Deliberate configuration signal | none |
| GET | `/v0/debug` | Undocumented route used for a known false-negative discussion | none |

---

## 2. Hosted console

Base URL: <https://api-fuzz-console.vercel.app>

The console scans four pre-authorized managed environments immediately by `target_id`. For any other origin, a caller registers a host it controls, publishes a one-time ownership proof, verifies it, and only then scans by `target_id`. A raw target URL is never accepted by `/scan`.

| Method | Path | Purpose |
|---|---|---|
| GET | `/health` | Service metadata and safety defaults |
| GET | `/openapi.json` | Console API contract |
| GET | `/targets` | Safe target registry metadata; no proof values |
| GET | `/managed-environments` | Four pre-authorized project-owned test environments |
| GET | `/practice-targets` | Curated self-host-only practice-range catalog |
| POST | `/targets` | Register a pending target and receive the one-time proof value |
| POST | `/targets/{target_id}/verify` | Verify ownership and authorize the target |
| POST | `/targets/{target_id}/revoke` | Revoke authorization for a registered target |
| POST | `/scan` | Run the framework pipeline against an authorized `target_id` |
| GET | `/live-data` | Single-scan evidence snapshot; optional `?run_id=` selects a stored scan; no proof values |
| GET | `/setup` | Advanced guide for self-hosting a range and publishing ownership proof |

### 2.1 `GET /health`

Important fields:

```json
{
  "status": "ok",
  "service": "api-security-testing-workspace",
  "version": "2.0.0",
  "authorization_model": "project-owned managed environments; well-known or DNS TXT proof for custom origins",
  "managed_environments": 4,
  "proof_path": "/.well-known/api-fuzz-ownership.txt",
  "practice_ranges": 3,
  "max_budget": 30,
  "rate_limit_rps": 10.0,
  "pipeline": "app.pipeline.run_scan",
  "human_review_required": true,
  "state_backend": "vercel-blob-private"
}
```

The state backend is a private Vercel Blob JSON document with ETag optimistic concurrency. A local JSON file fallback exists only for tests.

### 2.2 `GET /targets`

Returns safe metadata for registered targets: `id`, `label`, `base_url`, `host`, `port`, `scheme`, `status`, `proof_method`, `authorization_note`, `authorized_at`, `expires_at`, `is_reference`, `catalog_id` and `spec_format`.

The managed entry is:

| Field | Value |
|---|---|
| `id` | `ref-primary` |
| `label` | `Reference test environment` |
| URL | `https://api-fuzz-demo-lab.vercel.app` |
| Status | authorized for this evaluation |

No one-time proof value is returned by this endpoint.

### 2.3 `GET /practice-targets`

Returns four project-owned environments ready for scanning without registration: `ref-primary`, `range-access-control`, `range-input-handling` and `range-data-exposure`. Each response includes `id`, `label`, `base_url`, `focus` and `vulnerability_classes`; no proof value is returned.

| Catalog id | Name | Upstream contract URL |
|---|---|---|
| `crapi` | OWASP crAPI | `https://raw.githubusercontent.com/OWASP/crAPI/develop/openapi-spec/crapi-openapi-spec.json` |
| `vampi` | VAmPI | `https://raw.githubusercontent.com/erev0s/VAmPI/master/openapi_specs/openapi3.yml` |
| `juice-shop` | OWASP Juice Shop | `https://raw.githubusercontent.com/juice-shop/juice-shop/master/swagger.yml` |

### 2.4 `POST /targets`

Registers a pending target. Request fields:

| Field | Type | Constraint | Meaning |
|---|---|---|---|
| `label` | string | 2–80 characters | Operator-facing target name |
| `base_url` | string | bare http(s) origin | Host and port to register; no path, query or credentials |
| `proof_method` | string | `well-known` or `dns` | Ownership challenge method |
| `authorization_note` | string | 10–300 characters | Operator's authorization basis |
| `catalog_id` | string or null | optional catalog id | Advanced self-host path only |

For `well-known`, publish the one-time value at `/.well-known/api-fuzz-ownership.txt` on the registered origin. For `dns`, publish it in a TXT record named `_api-fuzz.<host>`.

The response returns the pending target and the one-time proof value. That value is shown only at registration, is stored only as a digest, and is never exposed by `/targets`, `/practice-targets` or `/live-data`.

### 2.5 `POST /targets/{target_id}/verify`

The request body carries the one-time proof value returned at registration. Verification compares it with the stored digest and then checks the published file or DNS TXT record. A successful response changes the target status to `authorized` and returns a safe target record with authorization timestamps. The managed reference target is already authorized and does not use this step.

### 2.6 `POST /targets/{target_id}/revoke`

Revokes a registered target. The managed reference target cannot be revoked. Revocation and authorization events are recorded in the private console state.

### 2.7 `POST /scan`

Runs the real framework pipeline against an authorized target selected by `target_id`.

Request body:

```json
{
  "target_id": "ref-primary",
  "mode": "feedback-driven",
  "budget": 18
}
```

| Field | Type | Constraint | Meaning |
|---|---|---|---|
| `target_id` | string | managed or registered target id | Target to scan; defaults to `ref-primary` |
| `mode` | string | `random`, `spec-aware`, `feedback-driven` | Case-selection strategy |
| `budget` | integer | 1–30 | Maximum generated requests |

Response fields:

| Field | Meaning |
|---|---|
| `run_id` | Identifier for the persisted run |
| `target_id` | Authorized target used for the run |
| `target_label` | Safe label from the registry |
| `scope_policy` | `verified-authorized-origin` |
| `allowed` | Allowed host and port |
| `mode` | Executed mode |
| `requested_budget` | Caller budget |
| `executed` | Actual requests sent |
| `endpoints` | Operations parsed from the selected contract |
| `observations` | Raw response signals |
| `findings` | Grouped, classified observations |
| `severity` | Counts by severity |
| `rules` | Rule-level finding metadata |
| `review_state` | Always `needs_review` |
| `rulebook_size` | Number of shared rulebook entries |
| `duration_ms` | Server-side scan duration |
| `report_file` | Generated HTML report filename |
| `dashboard_url` | Evidence dashboard URL |

A raw `target`, `url`, `host` or `scope` field is not accepted. Pending, expired or revoked targets are rejected before any request is sent.

### 2.8 `GET /live-data`

Returns a no-store snapshot with safe target metadata, summary counts, one persisted run and its classified findings. By default the most recent scan is shown; pass `?run_id=<id>` to inspect an earlier scan. `available_runs` lists selectable scan IDs. Review state is `needs_review`. The snapshot confirms that a scan persisted without exposing any one-time proof value or credential.

---

## 3. Local command line

| Command | Purpose |
|---|---|
| `python -m lab.generate_spec` | Generate `lab/spec.json` from the lab app |
| `python -m app.cli scan --mode ... --budget ... --db ...` | Run a scan against the loopback lab |
| `python -m app.cli metrics --db ...` | Print evidence-derived metrics |
| `python -m app.cli dashboard --db ... --port 8002` | Start the local dashboard |
| `python -m app.cli export --db ... --public-url ...` | Export masked findings and SHA-256 manifest |

### 3.1 `scan`

Defaults:

| Option | Default |
|---|---|
| `--base-url` | `http://127.0.0.1:8001` |
| `--spec` | `lab/spec.json` |
| `--mode` | `spec-aware` |
| `--budget` | all generated cases when omitted |
| `--db` | `evidence/fuzz.db` |
| `--seed` | `7` |
| `--rps` | framework default unless supplied |

The local CLI uses `ScopeGuard` with a loopback allowlist. It cannot scan an arbitrary public URL without a code-level scope change.

---

## 4. Local dashboard

Start:

```bash
python -m app.cli dashboard --db evidence/feedback_driven.db --port 8002
```

Open <http://127.0.0.1:8002/>.

Optional access token:

```powershell
$env:DASHBOARD_TOKEN = "<choose-a-local-review-token>"
```

When set, the dashboard requires an Authorization header or browser prompt. This control is intended for any non-public deployment of the live dashboard. The static public dashboard is read-only and has no live target.

---

## 5. Error semantics

| Condition | Result |
|---|---|
| Out-of-scope URL | `ScopeViolation` before HTTP request |
| Unknown `target_id` | `404` before HTTP request |
| Pending, expired or revoked target | `403` before HTTP request |
| Proof value mismatch | `403` during verification |
| Published proof not found | `422` during verification |
| Invalid hosted console mode | Pydantic validation error |
| Budget above 30 | Pydantic validation error |
| Redirect response | Not followed; recorded as response evidence |
| Raw secret in response text | Masked before persistence |
| No finding for a signal | Observation may still be stored with rule context |
| Human validation absent | Finding status remains `needs_review` |

---

## 6. Evidence contracts

The canonical evidence files are:

- `evidence/mode_comparison.json`
- `evidence/early_mode_comparison.json`
- `evidence/metrics_feedback-driven.json`
- `evidence/feedback_driven.db`
- `evidence/export/manifest.json`

`Final_Report.docx`, `Presentation.pptx` and the public dashboard are generated from these files. They must be regenerated after any scan or evidence change.
