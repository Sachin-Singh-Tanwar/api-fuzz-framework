"""Build Presentation.pptx from verified evidence and synopsis chapter headings."""
from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from PIL import Image
from pptx import Presentation
from pptx.dml.color import RGBColor
from pptx.enum.shapes import MSO_SHAPE
from pptx.enum.text import PP_ALIGN
from pptx.util import Inches, Pt

OUT = ROOT.parent / "Presentation.pptx"
EVIDENCE = ROOT / "evidence"
FIG = ROOT / "docs" / "figures"

DASHBOARD_URL = "https://api-fuzz-evidence-dashboard.vercel.app"
LAB_URL = "https://api-fuzz-demo-lab.vercel.app"
CONSOLE_URL = "https://api-fuzz-console.vercel.app"

METRICS = json.loads((EVIDENCE / "metrics_feedback-driven.json").read_text(encoding="utf-8"))
EARLY_LIST = json.loads((EVIDENCE / "early_mode_comparison.json").read_text(encoding="utf-8"))
FULL = json.loads((EVIDENCE / "mode_comparison.json").read_text(encoding="utf-8"))
EARLY = {m["mode"]: m for m in EARLY_LIST}

NAVY = RGBColor(23, 59, 99)
BLUE = RGBColor(47, 128, 237)
GREY = RGBColor(96, 112, 128)
LIGHT = RGBColor(234, 241, 248)
WHITE = RGBColor(255, 255, 255)
GREEN = RGBColor(39, 174, 96)
ORANGE = RGBColor(230, 126, 34)
RED = RGBColor(192, 57, 43)

prs = Presentation()
prs.slide_width = Inches(13.333)
prs.slide_height = Inches(7.5)
BLANK = prs.slide_layouts[6]
SLIDE_NO = 0


def _textbox(slide, x, y, w, h, text, size=18, bold=False, color=NAVY,
             align=PP_ALIGN.LEFT, font="Segoe UI"):
    box = slide.shapes.add_textbox(Inches(x), Inches(y), Inches(w), Inches(h))
    tf = box.text_frame
    tf.word_wrap = True
    p = tf.paragraphs[0]
    p.alignment = align
    r = p.add_run()
    r.text = text
    r.font.name = font
    r.font.size = Pt(size)
    r.font.bold = bold
    r.font.color.rgb = color
    return box


def bullets(slide, items, x=0.8, y=1.6, w=11.7, h=5.0, size=18):
    box = slide.shapes.add_textbox(Inches(x), Inches(y), Inches(w), Inches(h))
    tf = box.text_frame
    tf.word_wrap = True
    for i, item in enumerate(items):
        p = tf.paragraphs[0] if i == 0 else tf.add_paragraph()
        p.text = "• " + item
        p.font.size = Pt(size)
        p.font.name = "Segoe UI"
        p.font.color.rgb = NAVY
        p.space_after = Pt(9)
    return box


def base_slide(title: str, subtitle: str = ""):
    global SLIDE_NO
    SLIDE_NO += 1
    s = prs.slides.add_slide(BLANK)
    bg = s.background.fill
    bg.solid()
    bg.fore_color.rgb = WHITE
    bar = s.shapes.add_shape(MSO_SHAPE.RECTANGLE, 0, 0, prs.slide_width, Inches(0.16))
    bar.fill.solid()
    bar.fill.fore_color.rgb = BLUE
    bar.line.fill.background()
    _textbox(s, 0.65, 0.35, 11.5, 0.7, title, 26, True, NAVY)
    if subtitle:
        _textbox(s, 0.67, 1.02, 11.5, 0.42, subtitle, 13, False, GREY)
    logo = FIG / "logo.png"
    if logo.exists():
        s.shapes.add_picture(str(logo), Inches(12.15), Inches(0.28), width=Inches(0.65))
    _textbox(s, 12.1, 7.0, 0.8, 0.3, str(SLIDE_NO), 11, False, GREY, PP_ALIGN.RIGHT)
    _textbox(s, 0.65, 7.0, 10.5, 0.3, "API SECURITY TESTING & INTELLIGENT FUZZING FRAMEWORK — MINOR PROJECT", 9, False, GREY)
    return s


def fit_picture(slide, path: Path, x, y, max_w, max_h):
    if not path.exists():
        _textbox(slide, x, y, max_w, 0.5, f"[Missing figure: {path.name}]", 12, False, GREY)
        return
    with Image.open(path) as im:
        iw, ih = im.size
    ratio = min(max_w / iw, max_h / ih)
    w, h = iw * ratio, ih * ratio
    px = x + (max_w - w) / 2
    py = y + (max_h - h) / 2
    slide.shapes.add_picture(str(path), Inches(px), Inches(py), width=Inches(w), height=Inches(h))


def table(slide, headers, rows, x=0.7, y=1.6, w=11.9, h=None, font_size=13):
    shape = slide.shapes.add_table(len(rows) + 1, len(headers), Inches(x), Inches(y), Inches(w),
                                   Inches(h or (0.42 * (len(rows) + 1))))
    tbl = shape.table
    for i, head in enumerate(headers):
        cell = tbl.cell(0, i)
        cell.text = head
        cell.fill.solid()
        cell.fill.fore_color.rgb = NAVY
        for p in cell.text_frame.paragraphs:
            for r in p.runs:
                r.font.size = Pt(font_size)
                r.font.bold = True
                r.font.color.rgb = WHITE
                r.font.name = "Segoe UI"
    for ri, row in enumerate(rows, start=1):
        for ci, val in enumerate(row):
            cell = tbl.cell(ri, ci)
            cell.text = str(val)
            cell.fill.solid()
            cell.fill.fore_color.rgb = LIGHT if ri % 2 == 0 else WHITE
            for p in cell.text_frame.paragraphs:
                for r in p.runs:
                    r.font.size = Pt(font_size)
                    r.font.color.rgb = NAVY
                    r.font.name = "Segoe UI"
    return tbl


def sev(values: dict) -> str:
    return ", ".join(f"{k}={v}" for k, v in values.items() if v)


def build():
    global SLIDE_NO

    # 1 — title
    s = prs.slides.add_slide(BLANK)
    SLIDE_NO = 1
    bg = s.background.fill
    bg.solid()
    bg.fore_color.rgb = NAVY
    fit_picture(s, FIG / "logo.png", 5.8, 0.45, 1.7, 1.7)
    _textbox(s, 0.8, 2.05, 11.7, 0.6, "MINOR PROJECT", 22, True, RGBColor(191, 215, 245), PP_ALIGN.CENTER)
    _textbox(s, 0.8, 2.65, 11.7, 1.0, "API SECURITY TESTING &", 36, True, WHITE, PP_ALIGN.CENTER)
    _textbox(s, 0.8, 3.55, 11.7, 1.0, "INTELLIGENT FUZZING FRAMEWORK", 34, True, WHITE, PP_ALIGN.CENTER)
    _textbox(s, 0.8, 4.65, 11.7, 0.5,
             "B.Tech VII Semester | Specialization: Cyber Security | Poornima University, Jaipur",
             16, False, RGBColor(191, 215, 245), PP_ALIGN.CENTER)
    _textbox(s, 0.8, 5.35, 11.7, 0.5,
             "Sachin Singh Tanwar | Yash Agarwal | Ashwani Kanwadiya | Vikash Sharma", 15,
             False, WHITE, PP_ALIGN.CENTER)
    _textbox(s, 0.8, 5.95, 11.7, 0.5, "Guide: Ms. Himani Rajpurohit, Associate Professor", 14, False,
             RGBColor(191, 215, 245), PP_ALIGN.CENTER)
    _textbox(s, 0.8, 6.75, 11.7, 0.4, "Department of Computer Science & Engineering", 12, False,
             RGBColor(191, 215, 245), PP_ALIGN.CENTER)

    # 2 — hosted components
    s = base_slide("HOSTED COMPONENTS", "Separate hosted URLs — no laptop dependency")
    table(s, ["Component", "URL", "Role"], [
        ["Evidence dashboard", DASHBOARD_URL, "Read-only full-budget evidence"],
        ["Reference test environment", LAB_URL, "Mixed-baseline planted defects"],
        ["Access-control test environment", "https://api-fuzz-access-lab.vercel.app", "BOLA/IDOR and role checks"],
        ["Input-handling test environment", "https://api-fuzz-input-lab.vercel.app", "Verbose errors and invalid inputs"],
        ["Data-exposure test environment", "https://api-fuzz-exposure-lab.vercel.app", "CORS, export and debug surface"],
        ["Hosted workspace", CONSOLE_URL, "Managed-origin real pipeline"],
    ], 0.7, 1.7, 11.9, 1.8, 14)
    bullets(s, [
        "Four managed test environments can be scanned immediately without registration.",
        "Scanning is addressed by target_id; no raw target URL is accepted by /scan.",
        "Dashboard, four managed environments and workspace are separate deployed projects.",
        "Formal numbers in this deck come from full-budget local evidence, not the hosted snapshot.",
    ], 0.9, 4.0, 11.5, 2.5, 16)

    # 3 — authorization flow
    s = base_slide("HOSTED WORKSPACE: SCAN FLOW", "Managed-origin access to the real pipeline")
    bullets(s, [
        "Open Managed test environments and select one of four project-owned targets.",
        "The scan form is prefilled with the managed target identifier.",
        "Choose a mode and a bounded request budget, then start the scan.",
        "Inspect one selected run at a time through /live-data.",
        "Advanced custom origins still require a published proof and verification.",
        "All findings remain needs_review; no vulnerability is auto-confirmed.",
    ], 0.8, 1.6, 11.7, 4.6, 17)
    _textbox(s, 0.9, 6.25, 11.5, 0.5,
             "Managed origins are pre-authorized; custom origins are verified before any outbound request.",
             15, True, BLUE, PP_ALIGN.CENTER)

    # 4 — API surface
    s = base_slide("CONSOLE API SURFACE", "Explicit endpoints for registration, verification, scanning and evidence")
    table(s, ["Endpoint", "Purpose"], [
        ["GET /health", "Service identity, authorization model and operating limits"],
        ["GET /openapi.json", "Generated contract for the workspace API"],
        ["GET /managed-environments", "Four project-owned targets ready to scan"],
        ["GET /targets", "Registered targets with status and proof method"],
        ["GET /practice-targets", "Self-hosted range catalog and published contracts"],
        ["POST /targets", "Register an origin; return a one-time proof value"],
        ["POST /targets/{target_id}/verify", "Verify the published proof and authorize"],
        ["POST /targets/{target_id}/revoke", "End authorization after testing"],
        ["POST /scan", "Real pipeline for managed or verified target_id"],
        ["GET /live-data", "Persisted runs, findings, targets and review state"],
    ], 0.8, 1.55, 11.7, 4.9, 12)

    # 5 — practice ranges
    s = base_slide("MANAGED ENVIRONMENTS", "Project-owned targets with distinct planted vulnerabilities")
    table(s, ["Environment", "Focus", "Condition"], [
        ["Reference test environment", "Mixed baseline", "Pre-authorized"],
        ["Access-control test environment", "BOLA/IDOR, role check, mass assignment", "Pre-authorized"],
        ["Input-handling test environment", "Verbose errors and invalid inputs", "Pre-authorized"],
        ["Data-exposure test environment", "CORS, export and debug surface", "Pre-authorized"],
    ], 0.7, 1.6, 11.9, 2.6, 12)
    bullets(s, [
        "Managed environments publish their own contracts and need no setup.",
        "Each environment exposes a different vulnerability class for comparison.",
        "Third-party ranges remain self-hosted and are never pre-authorized.",
        "Every finding remains needs_review; severity is prioritization only.",
    ], 0.9, 4.3, 11.5, 2.1, 16)

    # 6 — health and safety
    s = base_slide("WORKSPACE HEALTH & SAFETY", "Published limits and enforced controls")
    table(s, ["Health field", "Value"], [
        ["service", "api-security-testing-workspace"],
        ["version", "2.0.0"],
        ["managed_environments", "4"],
        ["practice_ranges", "3"],
        ["max_budget", "30"],
        ["rate_limit_rps", "10.0"],
        ["human_review_required", "true"],
        ["state_backend", "vercel-blob-private"],
    ], 0.7, 1.6, 6.1, 4.7, 12)
    bullets(s, [
        "Allowlist ScopeGuard and no redirect following.",
        "Rate control at 10 rps with a 30-request budget cap.",
        "Managed origins pre-authorized; custom proof values shown once.",
        "Private Blob JSON state with ETag concurrency; local file only for tests.",
        "Masked outputs and needs_review findings.",
        "Four managed environments are pre-authorized; practice ranges are self-hosted.",
    ], 7.0, 1.7, 5.5, 4.8, 14)

    # 3 — chapter 1
    s = base_slide("1. ABSTRACT", "What was built and what was measured")
    bullets(s, [
        "Implemented a complete authorized REST API security testing framework.",
        "OpenAPI contract → baselines + nine mutation families → guarded execution → rulebook findings.",
        f"Final scan: {METRICS['executions']} executions, {METRICS['observations']} observations, {METRICS['findings']} findings.",
        f"Ground truth: {METRICS['true_positives']}/{METRICS['planted_bugs']} planted defects detected; {METRICS['false_negatives']} honest misses.",
        f"Recall: {METRICS['recall']:.3f}. All findings remain needs_review.",
        "Hosted dashboard, four managed environments and workspace remove laptop dependency.",
        "Public snapshots contain masked evidence; findings remain needs_review.",
    ])

    # 4 — chapter 2
    s = base_slide("2. INTRODUCTION", "2.1 Background · 2.2 Terminology · 2.3 Rationale")
    bullets(s, [
        "APIs connect web, mobile and cloud systems through structured operations.",
        "OpenAPI is both a developer contract and a testing grammar.",
        "Security testing must consider authorization, authentication, input validation and configuration.",
        "Baseline, mutation, feedback, observation, finding and ground truth are the core terms.",
        "“Intelligent” means explainable response-signal prioritization, not learned confirmation.",
        "The four managed environments extend the same authorized synopsis scope.",
    ], size=17)

    # 5 — chapter 3
    s = base_slide("3. PROBLEM STATEMENT", "3.1 Identified Research and Practical Gaps")
    table(s, ["Gap", "Effect", "Project response"], [
        ["Random volume", "Low relevance", "Schema-aware controlled cases"],
        ["Schema blindness", "Invalid requests", "OpenAPI parser and mapper"],
        ["Auth complexity", "Protected routes untested", "Environment-backed bearer profiles"],
        ["Weak oracle", "Signals missed", "Response-signal scoring"],
        ["Poor traceability", "Numbers unverifiable", "SQLite chain + SHA-256 manifest"],
        ["Unverified target", "Third-party risk", "Managed allowlist and verified-origin gate"],
    ], 0.7, 1.65, 11.9, 3.6, 14)
    _textbox(s, 0.9, 5.6, 11.5, 0.9,
             "Core question: bounded, repeatable negative testing with auditable evidence and mandatory human review.",
             17, True, BLUE)

    # 6 — chapter 4
    s = base_slide("4. OBJECTIVES & SCOPE", "4.1 Project Objectives · 4.2 Scope of the Proposed Work")
    bullets(s, [
        "Parse OpenAPI and model endpoints, parameters, bodies and security requirements.",
        "Generate baselines and controlled mutated test cases.",
        "Prioritize cases with transparent feedback signals.",
        "Enforce scope, masking, rate control and needs_review.",
        "Persist and report evidence derived only from stored rows.",
        "Included: owned, local, intentionally vulnerable or explicitly authorized APIs.",
        "Excluded: unverified origins, upstream hosted practice-range instances and exploitation.",
    ], size=17)

    # 7 — chapter 5 part 1
    s = base_slide("5. LITERATURE REVIEW", "5.1 OWASP · 5.2 RESTler · 5.3 Intelligent Data Fuzzing · 5.4 Test-Case Generation")
    bullets(s, [
        "OWASP API Security Top 10 (2023) supplies the risk vocabulary.",
        "RESTler contributes specification-as-grammar and stateful sequence awareness.",
        "Intelligent data fuzzing contributes feedback-guided input selection.",
        "Automated test generation contributes valid baselines and schema constraints.",
        "This project keeps the implementation lightweight, explicit and auditable.",
    ], size=17)

    # 8 — chapter 5 part 2
    s = base_slide("5. LITERATURE REVIEW", "5.5 Schema/Property Testing · 5.6 Survey · 5.7–5.9 Comparison and Gap")
    table(s, ["Approach", "Strength", "Limitation", "Adopted here"], [
        ["Manual", "Expert judgement", "Does not scale", "Human review"],
        ["Random fuzz", "Broad", "Low relevance", "Seeded baseline"],
        ["Spec-driven", "Valid cases", "No hidden routes", "Core strategy"],
        ["Feedback-guided", "Early signals", "Oracle hard", "Visible score"],
        ["Enterprise tools", "Wide coverage", "Opaque/heavy", "Transparent rulebook"],
    ], 0.7, 1.65, 11.9, 3.4, 13)
    _textbox(s, 0.9, 5.45, 11.5, 1.1,
             "Research gap: a lightweight, transparent academic pipeline that keeps safety and evidence on the execution path.",
             16, True, BLUE)

    # 9 — chapter 6
    s = base_slide("6. FEASIBILITY STUDY", "6.1 Purpose · 6.2 Technical · 6.3 Economic · 6.4 Operational · 6.5 Schedule · 6.6 Need")
    fit_picture(s, FIG / "gantt.png", 0.6, 1.55, 7.0, 4.9)
    bullets(s, [
        "Technical: open-source Python stack.",
        "Economic: no paid service required.",
        "Operational: CLI + automated tests + hosted URLs.",
        "Schedule: phased and traceable.",
        "Significance: responsible, reproducible security practice.",
    ], 7.9, 1.7, 4.5, 4.7, 15)

    # 10 — chapter 7 part 1
    s = base_slide("7. MODULES IN PROPOSED PROJECT", "7.1–7.7 Contract, generation, auth and execution")
    table(s, ["Module", "Responsibility", "Key file"], [
        ["7.1 Specification Parser", "Load OpenAPI JSON/YAML", "app/spec/openapi.py"],
        ["7.2 Endpoint Mapper", "Normalize operations", "app/modeling/mapper.py"],
        ["7.3 Baseline Generator", "Schema-valid requests", "app/generation/baseline.py"],
        ["7.4 Case Generator", "Nine mutation families", "app/generation/mutations.py"],
        ["7.5 Fuzzing Engine", "Feedback reordering", "app/fuzzing/engine.py"],
        ["7.6 Auth Handler", "Environment-backed bearer profiles", "app/auth/profiles.py"],
        ["7.7 Execution Module", "Guarded HTTPX requests", "app/execution/client.py"],
    ], 0.7, 1.55, 11.9, 4.8, 12)

    # 11 — chapter 7 part 2 + enhancements
    s = base_slide("7. MODULES IN PROPOSED PROJECT", "7.8–7.13 Analysis, storage and lifecycle · 7.14 Synopsis-aligned enhancements")
    bullets(s, [
        "7.8 Response Analyzer → 7.9 Classifier → 7.10 Result Store.",
        "7.11 Reporting/Dashboard → 7.12 Architecture role → 7.13 Data lifecycle.",
        "Enhancements: validated settings, scope hardening, shared rulebook, JSONL audit events.",
        "Enhancements: run config persistence, SHA-256 export, optional dashboard token.",
        "Enhancements: hosted dashboard, four managed environments and hosted workspace.",
        "All enhancements strengthen synopsis modules; none adds unauthorized scanning.",
    ], size=16)
    fit_picture(s, FIG / "architecture.png", 7.9, 2.0, 4.4, 4.2)

    # 12 — chapter 8
    s = base_slide("8. DATA FLOW DIAGRAM (DFD)", "8.1 Purpose · 8.2 Level-0 Explanation · 8.3 Level-0 Diagram")
    fit_picture(s, FIG / "dfd_level0.png", 0.55, 1.55, 6.0, 3.2)
    fit_picture(s, FIG / "dfd_level1.png", 6.75, 1.55, 6.0, 3.2)
    _textbox(s, 0.9, 5.15, 11.5, 1.3,
             "The scope gate sits on the only path that can create network traffic. Storage and reporting are downstream of guarded execution.",
             16, False, NAVY)

    # 13 — chapter 9
    s = base_slide("9. ENTITY-RELATIONSHIP (ER) DIAGRAM", "9.1 Purpose · 9.2 Proposed Entities · 9.3 Proposed ER Diagram")
    fit_picture(s, FIG / "er_diagram.png", 0.55, 1.5, 12.1, 4.7)
    _textbox(s, 0.9, 6.35, 11.5, 0.5,
             "Project → Endpoint → TestCase → Execution → Observation → Finding → Report",
             15, True, BLUE, PP_ALIGN.CENTER)

    # 14 — chapter 10 part 1
    s = base_slide("10. TECHNICAL DETAILS", "10.1 Software · 10.2 Hardware · 10.3 Development and Deployment Platform")
    table(s, ["Layer", "Technology / platform"], [
        ["Language", "Python 3.11+ (tested on 3.14)"],
        ["API/HTTP", "FastAPI, Uvicorn, HTTPX, Pydantic v2"],
        ["Spec/template", "PyYAML, Jinja2"],
        ["Storage", "SQLite with SQLAlchemy 2.0"],
        ["Testing/artifacts", "pytest, python-docx, python-pptx, Pillow"],
        ["Evidence dashboard", DASHBOARD_URL],
        ["Reference environment", LAB_URL],
        ["Access-control environment", "https://api-fuzz-access-lab.vercel.app"],
        ["Input-handling environment", "https://api-fuzz-input-lab.vercel.app"],
        ["Data-exposure environment", "https://api-fuzz-exposure-lab.vercel.app"],
        ["Hosted workspace", CONSOLE_URL],
    ], 0.8, 1.55, 11.7, 4.9, 13)

    # 15 — chapter 10 part 2
    s = base_slide("10. TECHNICAL DETAILS", "10.4 Security and Operational Assumptions · 10.5 Data Protection and Safety")
    bullets(s, [
        "Owned/local/vulnerable/explicitly authorized APIs only.",
        "CLI derives an allowlist; the workspace scans managed or verified target identifiers.",
        "A published well-known file or DNS TXT record must be verified before scanning.",
        "Every outbound request passes a scope check; redirects are not followed.",
        "Rate control at 10 rps; hosted budget capped at 30 requests.",
        "Credential references come from environment variables; masking precedes persistence.",
        "Private Blob state with ETag concurrency; local JSON only for tests.",
        "JSONL audit events, SHA-256 manifest and needs_review findings support review.",
    ], size=16)
    fit_picture(s, EVIDENCE / "public_dashboard_preview.png", 8.3, 2.0, 4.0, 4.3)

    # 16 — chapter 11 part 1
    s = base_slide("11. METHODOLOGY", "11.1 Definition · 11.2 Purpose · 11.3 Development Approach · 11.4 Techniques")
    table(s, ["Family", "Applied change", "Example signal"], [
        ["Baseline", "Schema-valid request", "Reference response"],
        ["Type/boundary", "String or negative value", "500 or accepted negative price"],
        ["Missing/extra", "Field removed / role added", "Status change or echoed role"],
        ["Format/injection", "Overlong / SQL-style value", "Consistency or traceback"],
        ["Auth/object/method", "Token removed, id swapped, GET↔POST", "Bypass, BOLA or 405"],
    ], 0.7, 1.6, 11.9, 3.4, 14)
    _textbox(s, 0.9, 5.35, 11.5, 1.2,
             "Feedback score: +3 5xx · +2 status change · +2 size delta · +2 new signature · +1 latency doubling · +2 leak words",
             15, True, BLUE)

    # 17 — chapter 11 part 2
    s = base_slide("11. METHODOLOGY", "11.5 Sequential Steps (Part I and Part II)")
    fit_picture(s, FIG / "workflow.png", 0.55, 1.5, 7.2, 4.8)
    bullets(s, [
        "1. Authorized target and spec",
        "2. Parse and model endpoints",
        "3. Build baselines and mutations",
        "4. Apply auth and masking",
        "5. Check scope before HTTP",
        "6. Execute with rate control",
        "7. Score and reorder",
        "8. Analyze and classify",
        "9. Persist evidence",
        "10. Generate outputs",
    ], 7.9, 1.5, 4.6, 5.0, 15)

    # 18 — chapter 11 part 3
    s = base_slide("11. METHODOLOGY", "11.6 Development Risk Management and Validation Strategy")
    fit_picture(s, FIG / "activity.png", 0.6, 1.6, 5.3, 4.8)
    table(s, ["Risk", "Mitigation", "Validation"], [
        ["Unauthorized target", "Scope guard", "Guard tests + hosted health"],
        ["Secret leakage", "Masking", "Masking tests + leak check"],
        ["Spec drift", "Generated spec", "11-operation assertion"],
        ["Overclaim", "needs_review", "Rule tests + wording"],
        ["Number drift", "Derived generators", "Manifest comparison"],
    ], 6.2, 1.65, 6.4, 4.5, 12)

    # 19 — chapter 12 part 1
    s = base_slide("12. PROPOSED WORK FLOW", "12.0 Controlled End-to-End Workflow · 12.1 Workflow Diagram · 12.2–12.3 Schedule")
    fit_picture(s, FIG / "sequence.png", 0.55, 1.5, 6.0, 4.7)
    fit_picture(s, FIG / "lifecycle.png", 6.75, 1.5, 6.0, 4.7)
    _textbox(s, 0.9, 6.35, 11.5, 0.5,
             "A scope violation stops the lifecycle before any network call.",
             15, True, ORANGE, PP_ALIGN.CENTER)

    # 20 — chapter 12 part 2
    s = base_slide("12.4 TESTING AND EVALUATION PLAN", "Automated tests, full-budget scans, constrained scans and hosted smoke checks")
    bullets(s, [
        "Unit tests: parser, mutations, masking, scope guard, rules and enhancements.",
        "Integration: each mode executed against the authorized local laboratory.",
        "Full budget: all 59 generated cases executed in each mode.",
        "Constrained budget: 30 requests per mode.",
        "Ground truth: 13 pre-authored planted defects in lab/BUGS.md.",
        "Hosted smoke: dashboard, four managed environments and workspace verified independently.",
    ], size=17)
    fit_picture(s, FIG / "use_case.png", 8.2, 2.2, 4.2, 4.0)

    # 21 — full comparison
    s = base_slide("MODE COMPARISON — FULL BUDGET", "All modes executed the same generated cases")
    table(s, ["Mode", "Exec", "Obs", "Findings", "TP", "FN", "Recall"],
          [[m["mode"], m["executions"], m["observations"], m["findings"], m["true_positives"],
            m["false_negatives"], f"{m['recall']:.3f}"] for m in FULL],
          0.8, 1.7, 11.7, 2.2, 15)
    bullets(s, [
        f"All modes reached the same {METRICS['true_positives']} detectable planted defects.",
        f"Spec-aware and feedback-driven produced {FULL[1]['findings']} grouped findings vs {FULL[0]['findings']} random.",
        "Feedback’s main benefit appears when the request budget is constrained.",
    ], 0.9, 4.4, 11.5, 2.0, 17)

    # 22 — early comparison
    s = base_slide("MODE COMPARISON — 30 REQUESTS", "Feedback-driven prioritization finds more signals earlier")
    table(s, ["Mode", "Exec", "Findings", "TP", "Recall"],
          [[m["mode"], m["executions"], m["findings"], m["true_positives"], f"{m['recall']:.3f}"] for m in EARLY_LIST],
          1.0, 1.8, 11.3, 2.1, 15)
    bullets(s, [
        f"Feedback-driven: {EARLY['feedback-driven']['findings']} findings, {EARLY['feedback-driven']['true_positives']} true positives.",
        f"Spec-aware: {EARLY['spec-aware']['findings']} findings, {EARLY['spec-aware']['true_positives']} true positives.",
        f"Random: {EARLY['random']['findings']} findings, {EARLY['random']['true_positives']} true positives.",
        "The engine reorders after one calibration case per family.",
    ], 1.0, 4.4, 11.3, 2.0, 17)

    # 23 — final metrics
    s = base_slide("FINAL SCAN METRICS", "Numbers read from metrics_feedback-driven.json")
    table(s, ["Metric", "Value"], [
        ["Endpoints", METRICS["endpoints"]],
        ["Test cases", METRICS["cases"]],
        ["Executions", METRICS["executions"]],
        ["Observations", METRICS["observations"]],
        ["Findings", METRICS["findings"]],
        ["Severity", sev(METRICS["severity"])],
        ["Confidence", sev(METRICS["confidence"])],
        ["Rulebook rules / CWE IDs", f"{METRICS['rulebook_rules']} / {len(METRICS['cwe_ids'])}"],
        ["True positives / false negatives", f"{METRICS['true_positives']} / {METRICS['false_negatives']}"],
        ["Recall", f"{METRICS['recall']:.3f}"],
    ], 0.9, 1.55, 11.5, 5.0, 14)

    # 24 — findings and ground truth
    s = base_slide("FINDINGS AND GROUND TRUTH", "Grouped observations and honest misses")
    items = list(METRICS["rule_counts"].items())
    rows = [items[i:i + 3] for i in range(0, len(items), 3)]
    flat = []
    for chunk in rows:
        while len(chunk) < 3:
            chunk.append(["", ""])
        flat.append([f"{chunk[j][0]}: {chunk[j][1]}" for j in range(3)])
    table(s, ["Rule / count", "Rule / count", "Rule / count"], flat, 0.8, 1.55, 11.7, 2.3, 14)
    bullets(s, [
        f"Detected: {', '.join(METRICS['detected_ids'])}",
        f"Missed: {', '.join(METRICS['missed_ids'])} — undocumented route and business-rule defect.",
        "Every finding remains needs_review; severity is prioritization, not proof.",
    ], 0.9, 4.25, 11.5, 2.2, 16)

    # 25 — chapter 12.5
    s = base_slide("12.5 EXPECTED TEST CASE CATEGORIES", "What the generated cases cover")
    table(s, ["Category", "Expected cases"], [
        ["Valid baseline", "One schema-valid request per applicable operation"],
        ["Input validation", "Type, boundary, missing, extra and overlong values"],
        ["Authorization", "Missing bearer header and object-id substitution"],
        ["Authentication", "Repeated failed login probes"],
        ["Configuration", "Security-header and error-disclosure observations"],
        ["Business-rule gap", "Negative price retained as known limitation"],
    ], 0.8, 1.7, 11.7, 4.5, 14)
    fit_picture(s, EVIDENCE / "html_report.png", 8.2, 2.0, 4.0, 4.2)

    # 26 — chapter 13
    s = base_slide("13. CONCLUSION / EXPECTED OUTCOME", "The brief was delivered as a working, evidenced MINOR PROJECT")
    bullets(s, [
        "Fresh, complete implementation aligned to the synopsis chapters.",
        f"{METRICS['executions']} controlled requests, {METRICS['observations']} observations, {METRICS['findings']} findings.",
        f"{METRICS['true_positives']}/{METRICS['planted_bugs']} planted defects detected; two misses disclosed.",
        "Feedback ordering improved constrained-budget discovery.",
        "Scope, masking, rate control and human review are built into the execution path.",
        "Hosted components remove laptop dependency for evaluation.",
    ], size=17)

    # 27 — benefits
    s = base_slide("13.1–13.4 BENEFITS", "Society · Academics · College · Industry")
    table(s, ["Stakeholder", "Benefit"], [
        ["Society", "Responsible authorized testing habits and reduced harm"],
        ["Academics", "Reproducible platform for API security and evidence modeling"],
        ["College", "Hosted evaluation without laptop setup"],
        ["Industry", "Contract-driven testing, scope control, structured evidence, review workflow"],
    ], 0.8, 1.7, 11.7, 3.5, 15)
    _textbox(s, 0.9, 5.5, 11.5, 1.0,
             "The framework is a lightweight complement to professional tools, not a replacement.",
             17, True, BLUE)

    # 28 — enhancements / limitations
    s = base_slide("13.5 FUTURE ENHANCEMENTS", "13.6 Expected Limitations and Measurable Success Criteria")
    bullets(s, [
        "Implemented: validated settings, scope hardening, shared rulebook, audit events.",
        "Implemented: run config persistence, SHA-256 export, managed workspace and self-hosted practice catalog.",
        "Future: route discovery, business-rule constraints, role matrices, stateful flows.",
        "Future: differential testing, CI integration and human-validation closure workflow.",
        "Limitations: undocumented routes, business rules, complex auth, candidates not proof.",
        "Success: needs_review=100%, no secret leakage, consistent evidence numbers.",
    ], size=16)

    # 29 — team
    s = base_slide("14. TEAM MEMBERS", "Ownership of implementation and submission artefacts")
    table(s, ["Member", "Roll No.", "Implementation", "Report / deck"], [
        ["Sachin Singh Tanwar", "2023/15588", "Integration, CLI, auth, safety", "Abstract, conclusion, proofread"],
        ["Yash Agarwal", "2023/13763", "Parser, model, baselines, mutations", "Introduction, literature"],
        ["Ashwani Kanwadiya", "2023/15362", "Fuzzing, executor, analyzer, lab", "Design, methodology"],
        ["Vikash Sharma", "2023/15880", "Database, reports, dashboard, tests", "Results, presentation"],
    ], 0.7, 1.7, 11.9, 4.0, 13)

    # 30 — guide
    s = base_slide("15. GUIDE DETAILS", "Project supervision")
    table(s, ["Field", "Detail"], [
        ["Name", "Ms. Himani Rajpurohit"],
        ["Designation", "Associate Professor"],
        ["Department", "Computer Science & Engineering"],
        ["Faculty", "Faculty of Computer Science and Engineering"],
        ["Institution", "Poornima University, Jaipur"],
    ], 1.0, 1.8, 11.3, 3.8, 16)

    # 31 — bibliography + docs
    s = base_slide("16. BIBLIOGRAPHY", "Standards, documentation and project artefacts")
    bullets(s, [
        "OWASP API Security Top 10 — 2023",
        "OpenAPI Specification 3.x",
        "FastAPI, HTTPX, Pydantic, SQLAlchemy, Jinja2 and pytest documentation",
        "Vercel deployment documentation",
        "Source, evidence and docs: api-fuzz-framework/",
        "USER_GUIDE · TEAM_GUIDE · DEPLOYMENT · API_REFERENCE · SECURITY_AND_ETHICS",
        "OPERATIONS_RUNBOOK · EVIDENCE_INDEX · RELEASE_NOTES · PROJECT_INDEX",
    ], size=16)

    # 32 — docs index
    s = base_slide("DOCUMENTATION INDEX", "Professional handover set")
    table(s, ["Document", "Audience", "Purpose"], [
        ["USER_GUIDE.md", "Evaluator/operator", "Hosted workspace walkthrough and result interpretation"],
        ["TEAM_GUIDE.md", "Team/maintainer", "Ownership, synopsis map, reproduction"],
        ["DEPLOYMENT.md", "Maintainer", "Three hosted components and redeploy"],
        ["API_REFERENCE.md", "Developer", "lab/console/CLI contracts"],
        ["SECURITY_AND_ETHICS.md", "Everyone", "Scope, masking, review"],
        ["OPERATIONS_RUNBOOK.md", "Operator", "Health checks and incidents"],
        ["EVIDENCE_INDEX.md", "Evaluator", "Evidence-to-claim mapping"],
        ["RELEASE_NOTES.md", "Everyone", "Final release summary"],
    ], 0.7, 1.55, 11.9, 5.0, 12)

    # 33 — hosted verification
    s = base_slide("HOSTED VERIFICATION", "What was checked after deployment")
    table(s, ["Check", "Expected result"], [
        ["Dashboard GET /", "200 static evidence page"],
        ["Reference GET /health", "200 status ok"],
        ["Reference GET /openapi.json", "10 paths / 11 operations"],
        ["Workspace GET /health", "managed_environments: 4"],
        ["Workspace POST /targets", "pending target with one-time proof value"],
        ["Workspace POST /targets/{id}/verify", "authorized only after published proof matches"],
        ["Workspace POST /scan", "completed run for managed or verified target_id"],
        ["Workspace GET /live-data", "persisted runs, findings and needs_review state"],
    ], 0.9, 1.65, 11.5, 3.8, 13)
    bullets(s, [
        "Formal report numbers come from full-budget evidence, not the hosted snapshot.",
        "The workspace runs app.pipeline.run_scan; it is not a documentation-only page.",
    ], 0.9, 5.65, 11.5, 1.1, 15)

    # 34 — closing
    s = prs.slides.add_slide(BLANK)
    SLIDE_NO += 1
    bg = s.background.fill
    bg.solid()
    bg.fore_color.rgb = NAVY
    fit_picture(s, FIG / "logo.png", 5.8, 0.85, 1.7, 1.7)
    _textbox(s, 0.8, 2.85, 11.7, 0.8, "Thank You", 40, True, WHITE, PP_ALIGN.CENTER)
    _textbox(s, 0.8, 3.85, 11.7, 0.6, "Questions & guided walkthrough", 22, False,
             RGBColor(191, 215, 245), PP_ALIGN.CENTER)
    _textbox(s, 0.8, 4.75, 11.7, 0.5,
             "Dashboard: " + DASHBOARD_URL, 13, False, WHITE, PP_ALIGN.CENTER)
    _textbox(s, 0.8, 5.2, 11.7, 0.5,
             "Reference environment: " + LAB_URL, 13, False, WHITE, PP_ALIGN.CENTER)
    _textbox(s, 0.8, 5.65, 11.7, 0.5,
             "Workspace: " + CONSOLE_URL, 13, False, WHITE, PP_ALIGN.CENTER)
    _textbox(s, 0.8, 6.75, 11.7, 0.4, "MINOR PROJECT — Poornima University, Jaipur", 12, False,
             RGBColor(191, 215, 245), PP_ALIGN.CENTER)

    prs.core_properties.title = "API Security Testing & Intelligent Fuzzing Framework"
    prs.core_properties.subject = "MINOR PROJECT"
    prs.core_properties.author = "Sachin, Yash, Ashwani, Vikash"
    prs.save(OUT)
    print(f"wrote {OUT} ({len(prs.slides)} slides)")


if __name__ == "__main__":
    build()
