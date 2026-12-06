# User Guide — API Security Testing & Intelligent Fuzzing Framework

**Document version:** 1.0.0  
**Audience:** evaluators, operators, students and reviewers  
**Project:** MINOR PROJECT, B.Tech VII Semester, Specialization: Cyber Security, Department of Computer Science & Engineering, Poornima University, Jaipur

---

## 1. Purpose

This guide explains how to use the hosted project without installing Python or starting a laptop server. The four hosted components are separate public URLs:

| Component | URL | What it does |
|---|---|---|
| Evidence dashboard | <https://api-fuzz-evidence-dashboard.vercel.app> | Live, read-only view of the selected hosted scan |
| Reference test environment | <https://api-fuzz-demo-lab.vercel.app> | Mixed-baseline project-owned target |
| Access-control test environment | <https://api-fuzz-access-lab.vercel.app> | BOLA/IDOR, missing role check, mass assignment, unthrottled login |
| Input-handling test environment | <https://api-fuzz-input-lab.vercel.app> | Verbose errors, invalid numeric/type inputs, negative price |
| Data-exposure test environment | <https://api-fuzz-exposure-lab.vercel.app> | Permissive CORS, sensitive export, debug config, hidden route |
| Live fuzzer console | <https://api-fuzz-console.vercel.app> | Authorization-gated console that runs the real framework pipeline |

The console publishes four project-owned environments that can be scanned immediately by `target_id`. No registration, tunnel or proof is needed for them. Registering any other origin still requires a published ownership proof before scanning.

> All four environments contain planted defects and controlled records only. They are not production services and must not be used for unauthorized testing.

---

## 2. Five-minute walkthrough

1. Open the **Evidence dashboard**: <https://api-fuzz-evidence-dashboard.vercel.app>. It loads the latest hosted scan automatically.
2. Open the **Live fuzzer console**: <https://api-fuzz-console.vercel.app> in a second tab.
3. In **Managed test environments**, review the four ready targets. Each card shows its focus, vulnerability classes, target URL and contract link.
4. Click **Select and scan** on one environment. This prefills the scan form with its `target_id`; no registration is needed.
5. In **Run a scan**, keep the selected target, choose `spec-aware` mode and budget `18` (maximum `30`), then click **Start authorized scan**.
6. Read the result table:
   - `Executed` proves how many real requests were sent.
   - `Observations` are raw response signals.
   - `Findings` are classified observations with OWASP/CWE metadata.
   - `Severity` and `Confidence` help prioritization; they are **not** proof of exploitation.
   - `Review state` is always `needs_review`.
7. In **Live evidence**, use the **Scan** selector to view one scan at a time (latest scan is selected by default). Auto-refresh runs every five seconds; use **Refresh now** immediately after a scan. Confirm the run and its findings persisted.
8. Repeat steps 4–7 for another environment. The dashboard follows the latest scan; use its **Scan** selector to revisit any earlier run.

The managed path needs no local process, tunnel, VPN or laptop-hosted port. Advanced self-hosting remains optional: expand **Advanced** in the console and follow [`SELF_HOSTED_RANGE_SETUP.md`](SELF_HOSTED_RANGE_SETUP.md) and the **Setup** page for Docker, HTTPS tunnel and DNS proof steps.

---

## 3. Understanding the result fields

| Field | Meaning |
|---|---|
| Run | Identifier for the persisted scan |
| Target | Safe label and host of the authorized target |
| Scope policy | `verified-authorized-origin` |
| Allowed origin | Host and port the request guard permitted |
| Rule | Internal rule identifier such as `R-BOLA` or `R-LEAK` |
| Endpoint | Contract-derived method and path that produced the observation |
| Title | Human-readable description of the suspicious behaviour |
| Severity | Project-defined priority: critical / high / medium / low / info |
| Confidence | Rule confidence: high / medium / low |
| CWE | Related Common Weakness Enumeration identifier |
| Review state | Always `needs_review` until a human validates the evidence |

Automated output is deliberately conservative: the framework highlights behaviour for review and never declares a confirmed vulnerability by itself.

---

## 4. Fuzzing modes

| Mode | How it selects cases | Best use |
|---|---|---|
| `random` | Seeded shuffle of generated cases | Compare against unstructured testing |
| `spec-aware` | Declared order from parsed contract operations | Show contract-driven coverage |
| `feedback-driven` | Baselines, family calibration, then reordering by observed response score | Show intelligent prioritization |

The same parser, mutation families, rate limiter, analyzer, rulebook and database are used in every mode.

---

## 5. Safety rules for users

- Register only an origin you own or are explicitly authorized to test.
- Scan only the four managed environments or an origin you control and have verified.
- Publish any ownership proof for an advanced self-hosted target exactly as instructed; do not paste it into notes, reports or screenshots.
- Do not enter real credentials anywhere in the reference environment.
- Treat every result as `needs_review`; no finding is auto-confirmed.
- Do not copy raw tokens into reports, screenshots or shared notes.
- Do not attempt to overload a target; budget is capped and rate control is enabled.
- Revoke access you no longer need from the target registry.

Authorized scope is limited to owned, locally hosted, intentionally vulnerable, or explicitly authorized APIs, exactly as defined in the synopsis.

---

## 6. Manual exploration of the reference environment

Open <https://api-fuzz-demo-lab.vercel.app/docs> for the generated interactive API documentation and <https://api-fuzz-demo-lab.vercel.app/openapi.json> for the machine-readable contract.

The console injects controlled identities only for authorized scenarios in the managed reference environment. Manual users should use only the controlled identities provided for this environment and must not substitute real credentials.

Useful read-only checks:

- `GET /health` — liveness
- `GET /openapi.json` — specification
- `GET /config` — deliberately exposed configuration observation
- `GET /v0/debug` — undocumented endpoint illustrating a known false-negative class

---

## 7. Dashboard reading guide

The evidence dashboard presents one hosted scan at a time:

- cards for the selected run, target, mode, executed requests, findings and review state,
- the selected scan row from persisted state,
- the findings recorded for that selected scan only,
- a scan selector and five-second auto-refresh.

The dashboard reads the console's `/live-data` endpoint. Every displayed value comes from the persisted scan state; the dashboard writes nothing and contains no fixed evidence tables.

---

## 8. Troubleshooting

| Symptom | Action |
|---|---|
| Target status stays `pending` | Confirm the published file or DNS TXT record contains the exact one-time value, then retry verification. |
| Verification says the proof value does not match | Confirm the exact value shown at registration. If it was lost, ask a maintainer to reset the pending record; the old value is not reusable. |
| Scan form has no target available | Check that the target is `authorized` and not expired or revoked. |
| Contract cannot be fetched | Every managed environment serves `/openapi.json`; a registered origin must also serve one. Check the selected target and origin. |
| Scan returns no findings | Increase budget slightly or try `feedback-driven`; small budgets may stop before interesting mutations. |
| Reference environment `/docs` fails | Check `GET /health`; if unavailable, wait and retry. |
| Dashboard does not show a new run | Refresh the dashboard or select the new run; it reads hosted scan state and auto-refreshes every five seconds. |
| Browser blocks the request | Use a current Chrome, Edge or Firefox build; the console uses same-origin `fetch`. |

---

## 9. Relationship to the report

`Final_Report.docx` follows the synopsis chapter structure and explains architecture, methodology, evidence and limitations. `Presentation.pptx` is the evaluation deck. This guide is the operational companion for anyone who needs to run and interpret the system.

---

## 10. Accessibility and browser support

The console uses semantic HTML, visible labels, sufficient contrast, keyboard-accessible controls and responsive layout. No third-party tracking, analytics, fonts or scripts are loaded.
