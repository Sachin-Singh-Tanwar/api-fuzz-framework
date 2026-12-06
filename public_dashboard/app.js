const DATA_URL = "https://api-fuzz-console.vercel.app/live-data";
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
      ? `Showing ${start + 1}-${start + shown.length} of ${reqRows.length} requests · page ${window.__reqPage}/${pages}`
      : "No requests recorded for this scan yet.";
    document.getElementById("live-requests").innerHTML = shown.length
      ? shown.map((r) => `<tr>${cell(r.sequence)}${cell(r.at)}${cell(r.method)}${cell(r.path)}${cell(r.test_id)}${cell(r.status_code ?? r.error ?? "")}${cell(r.observations)}</tr>`).join("")
      : '<tr><td colspan="7" class="muted">No requests recorded for this scan yet.</td></tr>';
    status.textContent = `Updated ${live.generated_at} · one scan at a time`;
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
