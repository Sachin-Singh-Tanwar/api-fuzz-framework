"""Generate the fully live evidence dashboard shell for cloud hosting."""
from __future__ import annotations

import json
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
OUT = ROOT / "public_dashboard"

HTML = """<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <meta name="description" content="Live per-scan evidence for the API security testing workspace.">
  <link rel="icon" href="data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 32 32'%3E%3Crect width='32' height='32' rx='7' fill='%23102a43'/%3E%3Cpath d='M9 16.5l4.5 4.5L23 11' fill='none' stroke='%239ee6d7' stroke-width='3' stroke-linecap='round' stroke-linejoin='round'/%3E%3C/svg%3E">
  <title>API Security Testing &amp; Intelligent Fuzzing Framework - Live Dashboard</title>
  <link rel="stylesheet" href="styles.css">
</head>
<body>
  <header class="topbar">
    <div class="wrap topbar-inner">
      <div>
        <p class="eyebrow">B.Tech Minor Project - Poornima University</p>
        <h1>API Security Testing &amp; Intelligent Fuzzing Framework</h1>
      </div>
      <span class="badge">Live scans - auto-refresh 5s</span>
    </div>
  </header>

  <main class="wrap">
    <section class="panel" aria-labelledby="live-title">
      <div class="section-head">
        <h2 id="live-title">Live scan evidence</h2>
        <p id="live-status" class="muted">Loading...</p>
      </div>
      <div class="controls">
        <label for="live-run">Scan</label>
        <select id="live-run"><option value="">Latest scan</option></select>
        <button type="button" id="live-refresh">Refresh now</button>
      </div>
      <div id="live-cards" class="cards" aria-live="polite"></div>
      <div class="table-scroll">
        <table>
          <caption class="sr-only">Selected scan</caption>
          <thead><tr><th>Run</th><th>Target</th><th>Preset</th><th>Executed</th><th>Findings</th><th>State</th><th>Started</th></tr></thead>
          <tbody id="live-runs"></tbody>
        </table>
      </div>
      <h3>Findings in this scan</h3>
      <div class="table-scroll">
        <table>
          <caption class="sr-only">Findings for the selected scan</caption>
          <thead><tr><th>Rule</th><th>Endpoint</th><th>Title</th><th>CWE</th><th>Confidence</th><th>Severity</th><th>Status</th></tr></thead>
          <tbody id="live-findings"></tbody>
        </table>
      </div>
      <div class="section-head" style="margin-top:24px"><h3>Requests in this scan</h3>
        <label for="requestPerPage">Rows/page <select id="requestPerPage"><option>10</option><option selected>25</option><option>50</option><option>100</option></select></label>
      </div>
      <p id="requestPageInfo" class="muted" style="margin:0 0 10px"></p>
      <div class="table-scroll">
        <table>
          <caption class="sr-only">Requests for the selected scan</caption>
          <thead><tr><th>#</th><th>Time</th><th>Method</th><th>Path</th><th>Test</th><th>Status</th><th>Obs</th></tr></thead>
          <tbody id="live-requests"></tbody>
        </table>
      </div>
    </section>
  </main>

  <script src="app.js" defer></script>
</body>
</html>
"""

CSS = """:root{--navy:#173b63;--teal:#9ee6d7;--ink:#182434;--muted:#607080;--line:#d7dee8;--bg:#f5f7fa;--white:#fff}
*{box-sizing:border-box}
body{margin:0;background:var(--bg);color:var(--ink);font:16px/1.5 "Segoe UI",Arial,sans-serif}
.wrap{width:min(1180px,calc(100% - 32px));margin:0 auto}
.topbar{background:linear-gradient(120deg,#173b63,#245b96);color:#fff;padding:34px 0 30px}
.topbar-inner{display:flex;gap:24px;align-items:flex-start;justify-content:space-between}
.eyebrow{margin:0 0 8px;color:var(--teal);font:600 12px/1 ui-monospace,SFMono-Regular,Menlo,monospace;letter-spacing:.12em;text-transform:uppercase}
h1{margin:0;font-size:clamp(26px,3.4vw,40px);line-height:1.15;letter-spacing:-.02em;max-width:24ch}
.badge{align-self:center;white-space:nowrap;background:#ffffff1f;border:1px solid #ffffff4d;border-radius:999px;padding:9px 16px;font:600 13px/1 ui-monospace,SFMono-Regular,Menlo,monospace}
main{padding:26px 0 48px}
.panel{background:var(--white);border:1px solid var(--line);border-radius:14px;padding:22px;box-shadow:0 10px 30px #173b6314}
.section-head{display:flex;justify-content:space-between;gap:16px;align-items:baseline;margin-bottom:16px}
h2{margin:0;font-size:22px}
h3{margin:24px 0 10px;font-size:16px}
.muted{color:var(--muted);font-size:13px;margin:0}
.controls{display:flex;gap:10px;align-items:center;flex-wrap:wrap;margin-bottom:16px}
label{font-weight:650}
select,button{font:inherit;border:1px solid var(--line);border-radius:8px;padding:8px 12px;background:#fff;color:var(--ink)}
button{cursor:pointer;background:var(--navy);border-color:var(--navy);color:#fff;font-weight:650}
.cards{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:12px;margin-bottom:18px}
.card{border:1px solid var(--line);border-radius:10px;padding:14px;background:#fbfcfe}
.card span{display:block;color:var(--muted);font-size:12px;text-transform:uppercase;letter-spacing:.06em}
.card strong{display:block;margin-top:4px;font-size:21px;font-variant-numeric:tabular-nums;word-break:break-word}
.table-scroll{overflow-x:auto}
table{width:100%;border-collapse:collapse;font-size:14px}
th,td{text-align:left;padding:10px 8px;border-bottom:1px solid var(--line);vertical-align:top}
th{color:var(--muted);font-size:12px;text-transform:uppercase;letter-spacing:.06em}
code{font:13px ui-monospace,SFMono-Regular,Menlo,monospace}
.pill{display:inline-block;border-radius:999px;padding:3px 9px;font-size:12px;background:#e8f3ff;color:#1c5c9e}
.pill.review{background:#fff4dc;color:#8a5a00}
@media(max-width:720px){.topbar-inner{display:block}.badge{display:inline-block;margin-top:16px}.section-head{display:block}.section-head .muted{margin-top:6px}}
"""

JS = """const DATA_URL = "https://api-fuzz-console.vercel.app/live-data";
const esc = (v) => String(v ?? "").replace(/[&<>"']/g,(c)=>({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c]));
const cell = (v) => `<td>${esc(v)}</td>`;
const selector = document.getElementById("live-run");
const status = document.getElementById("live-status");

async function loadLive(runId) {
  const selected = runId ?? selector.value;
  try {
    const url = selected ? `${DATA_URL}?run_id=${encodeURIComponent(selected)}` : DATA_URL;
    const response = await fetch(url, { cache: "no-store" });
    if (!response.ok) throw new Error(`workspace ${response.status}`);
    const live = await response.json();
    const run = (live.runs || [])[0] || {};
    const findings = live.findings || [];
    selector.innerHTML = '<option value="">Latest scan</option>' + (live.available_runs || []).map((r) =>
      `<option value="${esc(r.id)}">${esc(r.label)}</option>`).join("");
    selector.value = selected || "";
    document.getElementById("live-cards").innerHTML = [
      ["Selected run", live.selected_run_id],
      ["Target", run.target_label],
      ["Preset", run.duration_preset || run.mode],
      ["Executed", run.executed],
      ["Findings", findings.length],
      ["Review", run.review_state]
    ].map(([k,v]) => `<article class="card"><span>${esc(k)}</span><strong>${esc(v)}</strong></article>`).join("");
    document.getElementById("live-runs").innerHTML = run.id
      ? `<tr><td><code>${esc(run.id)}</code></td>${cell(run.target_label)}${cell(run.mode)}${cell(run.executed)}${cell(findings.length)}<td><span class="pill">${esc(run.status)}</span></td>${cell(run.started_at)}</tr>`
      : '<tr><td colspan="7" class="muted">No scan recorded yet. Start one from the testing workspace.</td></tr>';
    document.getElementById("live-findings").innerHTML = findings.length
      ? findings.map((f) => `<tr>${cell(f.rule_id)}${cell(f.endpoint)}${cell(f.title)}${cell(f.cwe)}${cell(f.confidence)}${cell(f.severity)}<td><span class="pill review">${esc(f.status)}</span></td></tr>`).join("")
      : '<tr><td colspan="7" class="muted">No findings in this scan.</td></tr>';
    const reqRows = live.requests || [];
    const per = Number(document.getElementById("requestPerPage").value || 25);
    const pages = Math.max(1, Math.ceil(reqRows.length / per));
    if (!window.__reqPage) window.__reqPage = 1;
    window.__reqPage = Math.min(window.__reqPage, pages);
    const start = (window.__reqPage - 1) * per;
    const shown = reqRows.slice(start, start + per);
    document.getElementById("requestPageInfo").textContent = reqRows.length
      ? `Showing ${start + 1}-${start + shown.length} of ${reqRows.length} requests - page ${window.__reqPage}/${pages}`
      : "No requests recorded for this scan yet.";
    document.getElementById("live-requests").innerHTML = shown.length
      ? shown.map((r) => `<tr>${cell(r.sequence)}${cell(r.at)}${cell(r.method)}${cell(r.path)}${cell(r.test_id)}${cell(r.status_code ?? r.error ?? "")}${cell(r.observations)}</tr>`).join("")
      : '<tr><td colspan="7" class="muted">No requests recorded for this scan yet.</td></tr>';
    status.textContent = `Updated ${live.generated_at} - one scan at a time`;
  } catch (error) {
    status.textContent = "Live records are temporarily unavailable.";
    document.getElementById("live-cards").innerHTML = "";
    document.getElementById("live-runs").innerHTML = '<tr><td colspan="7" class="muted">Live records could not be loaded.</td></tr>';
    document.getElementById("live-findings").innerHTML = '<tr><td colspan="7" class="muted">Live records could not be loaded.</td></tr>';
    document.getElementById("live-requests").innerHTML = '<tr><td colspan="7" class="muted">Live records could not be loaded.</td></tr>';
  }
}

selector.addEventListener("change", () => { window.__reqPage = 1; loadLive(); });
document.getElementById("requestPerPage").addEventListener("change", () => { window.__reqPage = 1; loadLive(); });
document.getElementById("live-refresh").addEventListener("click", () => loadLive());
setInterval(() => { if (!document.hidden) loadLive(); }, 5000);
document.addEventListener("visibilitychange", () => { if (!document.hidden) loadLive(); });
loadLive();
"""

VERCEL = {"cleanUrls": True}


def main() -> None:
    OUT.mkdir(parents=True, exist_ok=True)
    (OUT / "index.html").write_text(HTML, encoding="utf-8")
    (OUT / "styles.css").write_text(CSS, encoding="utf-8")
    (OUT / "app.js").write_text(JS, encoding="utf-8")
    (OUT / "vercel.json").write_text(json.dumps(VERCEL, indent=2), encoding="utf-8")
    print(f"wrote live dashboard to {OUT}")


if __name__ == "__main__":
    main()
