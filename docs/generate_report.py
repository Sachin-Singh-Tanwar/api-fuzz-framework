"""Build Final_Report.docx from verified evidence files and synopsis headings."""
from __future__ import annotations

import json
import sys
from datetime import datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from docx import Document
from docx.enum.table import WD_TABLE_ALIGNMENT
from docx.enum.text import WD_ALIGN_PARAGRAPH
from docx.oxml import OxmlElement
from docx.oxml.ns import qn
from docx.shared import Inches, Pt, RGBColor
from sqlalchemy import select

from app.db.models import Endpoint, Finding, Observation
from app.db.repositories import make_session

OUT = ROOT.parent / "Final_Report.docx"
EVIDENCE = ROOT / "evidence"
FIGURES = ROOT / "docs" / "figures"

DASHBOARD_URL = "https://api-fuzz-evidence-dashboard.vercel.app"
LAB_URL = "https://api-fuzz-demo-lab.vercel.app"
CONSOLE_URL = "https://api-fuzz-console.vercel.app"

NAVY = RGBColor(23, 59, 99)
BLUE = RGBColor(47, 128, 237)
GREY = RGBColor(96, 112, 128)

METRICS = json.loads((EVIDENCE / "metrics_feedback-driven.json").read_text(encoding="utf-8"))
EARLY = json.loads((EVIDENCE / "early_mode_comparison.json").read_text(encoding="utf-8"))
FULL = json.loads((EVIDENCE / "mode_comparison.json").read_text(encoding="utf-8"))
MANIFEST_PATH = EVIDENCE / "export" / "manifest.json"
MANIFEST = json.loads(MANIFEST_PATH.read_text(encoding="utf-8")) if MANIFEST_PATH.exists() else {}

FIG_NO = 0
TAB_NO = 0


def _font(run, size=11, bold=False, color=None):
    run.font.name = "Segoe UI"
    run.font.size = Pt(size)
    run.font.bold = bold
    if color is not None:
        run.font.color.rgb = color


def para(doc, text="", size=11, bold=False, italic=False, color=None, align=None):
    p = doc.add_paragraph()
    if align is not None:
        p.alignment = align
    r = p.add_run(text)
    _font(r, size, bold, color)
    r.italic = italic
    return p


def heading(doc, text: str, level: int = 1):
    h = doc.add_heading(text, level=level)
    for r in h.runs:
        _font(r, 16 if level == 1 else 13, True, NAVY)
    return h


def bullets(doc, items: list[str], numbered: bool = False):
    style = "List Number" if numbered else "List Bullet"
    for item in items:
        p = doc.add_paragraph(style=style)
        r = p.add_run(item)
        _font(r, 11)


def table(doc, headers: list[str], rows: list[list], widths: list[float] | None = None):
    global TAB_NO
    TAB_NO += 1
    t = doc.add_table(rows=1, cols=len(headers))
    t.style = "Light Grid Accent 1"
    t.alignment = WD_TABLE_ALIGNMENT.CENTER
    hdr = t.rows[0].cells
    for i, h in enumerate(headers):
        hdr[i].text = ""
        r = hdr[i].paragraphs[0].add_run(h)
        _font(r, 10, True)
    for row in rows:
        cells = t.add_row().cells
        for i, val in enumerate(row):
            cells[i].text = ""
            r = cells[i].paragraphs[0].add_run(str(val))
            _font(r, 9)
    if widths:
        for row in t.rows:
            for i, w in enumerate(widths):
                row.cells[i].width = Inches(w)
    para(doc, f"Table {TAB_NO}: {headers[0]} summary", 9, italic=True, color=GREY)
    return t


def figure(doc, path: Path, caption: str, width: float = 6.1):
    global FIG_NO
    FIG_NO += 1
    if not path.exists():
        para(doc, f"[Missing figure: {path.name}]", 9, italic=True, color=GREY)
        return
    p = doc.add_paragraph()
    p.alignment = WD_ALIGN_PARAGRAPH.CENTER
    p.add_run().add_picture(str(path), width=Inches(width))
    para(doc, f"Figure {FIG_NO}. {caption}", 9, italic=True, color=GREY,
         align=WD_ALIGN_PARAGRAPH.CENTER)


def code(doc, text: str):
    p = doc.add_paragraph()
    p.paragraph_format.left_indent = Inches(0.25)
    p.paragraph_format.space_after = Pt(8)
    r = p.add_run(text)
    r.font.name = "Consolas"
    r.font.size = Pt(9)
    r.font.color.rgb = RGBColor(40, 50, 65)
    return p


def add_page_number(paragraph):
    paragraph.alignment = WD_ALIGN_PARAGRAPH.RIGHT
    run = paragraph.add_run("Page ")
    _font(run, 9, color=GREY)
    fld = OxmlElement("w:fldSimple")
    fld.set(qn("w:instr"), "PAGE")
    paragraph._p.append(fld)


def findings_rows():
    s = make_session(str(EVIDENCE / "feedback_driven.db"))()
    rows = []
    counts = {}
    for row in s.execute(select(Observation.finding_id)).all():
        fid = row[0]
        counts[fid] = counts.get(fid, 0) + 1
    for f in s.scalars(select(Finding).order_by(Finding.id)).all():
        ep = s.get(Endpoint, f.endpoint_id)
        rows.append([
            f.rule_id,
            f"{ep.method} {ep.path}" if ep else "?",
            f.title,
            f.owasp_category.replace("2023 ", ""),
            f.severity.upper(),
            counts.get(f.id, 0),
            f.status,
        ])
    s.close()
    return rows


def bug_rows():
    lines = (ROOT / "lab" / "BUGS.md").read_text(encoding="utf-8").splitlines()
    out = []
    for line in lines:
        if line.startswith("| VL-"):
            cells = [c.strip() for c in line.strip("|").split("|")]
            if len(cells) >= 4:
                out.append(cells[:4])
    return out


def pytest_summary():
    path = EVIDENCE / "pytest.log"
    if not path.exists():
        return "pytest summary unavailable"
    raw = path.read_bytes()
    if raw.startswith((b"\xff\xfe", b"\xfe\xff")):
        text = raw.decode("utf-16", errors="ignore")
    else:
        text = raw.decode("utf-8", errors="ignore")
    lines = ["".join(ch for ch in line if ord(ch) >= 32) for line in text.splitlines()]
    lines = [line.strip() for line in lines if line.strip()]
    return next((line for line in lines if "passed" in line and "warning" in line),
                lines[-1] if lines else "pytest summary unavailable")


def sev(conf: dict) -> str:
    return ", ".join(f"{k}={v}" for k, v in conf.items() if v)


def build():
    doc = Document()
    sec = doc.sections[0]
    sec.top_margin = Inches(0.8)
    sec.bottom_margin = Inches(0.8)
    sec.left_margin = Inches(0.85)
    sec.right_margin = Inches(0.85)
    styles = doc.styles
    styles["Normal"].font.name = "Segoe UI"
    styles["Normal"].font.size = Pt(11)
    for name in ("Heading 1", "Heading 2", "Heading 3"):
        styles[name].font.name = "Segoe UI"
        styles[name].font.color.rgb = NAVY

    hp = sec.header.paragraphs[0]
    _font(hp.add_run("API SECURITY TESTING & INTELLIGENT FUZZING FRAMEWORK — MINOR PROJECT"), 9, color=GREY)
    add_page_number(sec.footer.paragraphs[0])

    # ---------------- Title page ----------------
    logo = FIGURES / "logo.png"
    if logo.exists():
        p = doc.add_paragraph()
        p.alignment = WD_ALIGN_PARAGRAPH.CENTER
        p.add_run().add_picture(str(logo), width=Inches(1.25))
    para(doc, "POORNIMA UNIVERSITY, JAIPUR", 14, True, color=NAVY, align=WD_ALIGN_PARAGRAPH.CENTER)
    para(doc, "Department of Computer Science & Engineering", 12, align=WD_ALIGN_PARAGRAPH.CENTER)
    para(doc, "Faculty of Computer Science and Engineering", 11, align=WD_ALIGN_PARAGRAPH.CENTER)
    para(doc, "B.Tech VII Semester | Specialization: Cyber Security", 11, align=WD_ALIGN_PARAGRAPH.CENTER)
    para(doc, "", 14)
    para(doc, "MINOR PROJECT", 18, True, color=BLUE, align=WD_ALIGN_PARAGRAPH.CENTER)
    para(doc, "API SECURITY TESTING &", 25, True, color=NAVY, align=WD_ALIGN_PARAGRAPH.CENTER)
    para(doc, "INTELLIGENT FUZZING FRAMEWORK", 25, True, color=NAVY, align=WD_ALIGN_PARAGRAPH.CENTER)
    para(doc, "An Automated, Specification-Aware Framework for Authorized REST API Security Testing",
         12, italic=True, color=GREY, align=WD_ALIGN_PARAGRAPH.CENTER)
    para(doc, "", 12)
    table(doc, ["Member", "Roll No.", "Contribution"], [
        ["Sachin Singh Tanwar", "2023/15588", "Integration, CLI, auth, safety; abstract, conclusion, proofread"],
        ["Yash Agarwal", "2023/13763", "Parser, model, baselines, mutations; introduction, literature"],
        ["Ashwani Kanwadiya", "2023/15362", "Fuzzing, executor, analyzer, lab; design, methodology"],
        ["Vikash Sharma", "2023/15880", "Database, reports, dashboard, tests; results, presentation"],
    ], [1.7, 1.1, 3.7])
    para(doc, "", 8)
    para(doc, "Guide: Ms. Himani Rajpurohit, Associate Professor", 11, True, align=WD_ALIGN_PARAGRAPH.CENTER)
    para(doc, "Academic Session: 2026-27", 10, align=WD_ALIGN_PARAGRAPH.CENTER)
    para(doc, f"Submitted in {datetime.now().strftime('%B %Y')}", 10, align=WD_ALIGN_PARAGRAPH.CENTER)
    doc.add_page_break()

    # ---------------- Contents ----------------
    heading(doc, "TABLE OF CONTENTS", 1)
    toc = [
        "1. Abstract", "2. Introduction", "3. Problem Statement", "4. Objectives & Scope",
        "5. Literature Review", "6. Feasibility Study", "7. Modules in Proposed Project",
        "8. Data Flow Diagram (DFD)", "9. Entity-Relationship (ER) Diagram",
        "10. Technical Details", "11. Methodology", "12. Proposed Work Flow",
        "13. Conclusion / Expected Outcome", "14. Team Members", "15. Guide Details",
        "16. Bibliography",
    ]
    bullets(doc, toc, numbered=True)
    para(doc, "Supporting documents: USER_GUIDE.md, TEAM_GUIDE.md, DEPLOYMENT.md, API_REFERENCE.md, "
              "SECURITY_AND_ETHICS.md, OPERATIONS_RUNBOOK.md, EVIDENCE_INDEX.md, RELEASE_NOTES.md and PROJECT_INDEX.md.",
         10, italic=True, color=GREY)
    doc.add_page_break()

    # ---------------- 1. Abstract ----------------
    heading(doc, "1. ABSTRACT", 1)
    para(doc,
         "Modern software systems increasingly depend on Application Programming Interfaces (APIs) to connect "
         "web applications, mobile applications, cloud services and partner systems. Because APIs expose "
         "structured operations directly, defects in authorization, input validation, authentication and "
         "configuration can have a disproportionate impact. Manual testing alone does not scale across a "
         "realistic contract, while unstructured random fuzzing often produces noise without explaining "
         "which API rule was violated.")
    para(doc,
         "This project designed and implemented an API security testing and intelligent fuzzing framework "
         "that converts an OpenAPI document into valid baselines and nine controlled mutation families, "
         "executes them through an allowlist-only guarded client, scores response signals, and converts "
         "interesting observations into reviewable findings mapped to OWASP API Security Top 10 (2023) and "
         "CWE. The framework stores the complete evidence chain in SQLite, renders an HTML report and a "
         "dashboard, and exports a SHA-256 evidence manifest. Operationally, the project also provides a "
         "four project-owned test environments, a hosted workspace and a public "
         "static evidence dashboard, so evaluation does not depend on any student laptop.")
    para(doc,
         f"Three modes — random, spec-aware and feedback-driven — were executed over {METRICS['endpoints']} "
         f"documented operations. The final feedback-driven run recorded {METRICS['executions']} executions, "
         f"{METRICS['observations']} observations and {METRICS['findings']} findings. Against "
         f"{METRICS['planted_bugs']} planted laboratory defects, it achieved {METRICS['true_positives']} true "
         f"positives and {METRICS['false_negatives']} deliberately retained false negatives, a recall of "
         f"{METRICS['recall']:.3f}. Every finding remained in the needs_review state. No raw credential was "
         "stored in evidence or published in the report, presentation, dashboard or documentation.")
    bullets(doc, [
        "Implemented a reproducible pipeline: contract → endpoint model → controlled cases → guarded execution → analysis → report.",
        "Implemented explainable feedback scoring rather than claiming learned or AI-based confirmation.",
        "Enforced scope checks before every outbound request and masked secrets before every persistence step.",
        "Generated evidence from real scans: SQLite databases, JSONL audit events, metrics, reports and screenshots.",
        "Delivered four project-owned test environments, a hosted workspace and a static evidence dashboard, with documentation for users and maintainers.",
    ])

    # ---------------- 2. Introduction ----------------
    heading(doc, "2. INTRODUCTION", 1)
    heading(doc, "2.1 Background of the Project", 2)
    para(doc,
         "API-driven architecture is now the default integration style for web, mobile and cloud systems. "
         "The contract of a REST API is commonly described with OpenAPI, which lists paths, operations, "
         "parameters, request bodies, response schemas and security requirements. This contract is both a "
         "developer artifact and a useful testing grammar: it tells a tester which requests are structurally "
         "valid before any negative variation is introduced.")
    para(doc,
         "Security testing of an API is more than checking whether an endpoint returns a 200 response. A "
         "reviewer must consider object-level authorization, missing authentication, mass assignment, "
         "information disclosure, inconsistent error handling, resource consumption and security headers. "
         "The project therefore uses the contract to generate a valid baseline and then applies controlled "
         "mutations one dimension at a time, so that a response change can be attributed to a specific "
         "contract violation.")
    heading(doc, "2.2 Field of the Project and Technical Terminology", 2)
    para(doc,
         "The project belongs to Cyber Security and Application Security, with a strong Software "
         "Engineering component because it turns a machine-readable contract into executable test cases. "
         "Key terms are: baseline request (a schema-valid starting point), mutation (a deliberate single "
         "change to that request), fuzzing (automated generation and execution of varied inputs), feedback "
         "(a response signal used to reorder later cases), observation (raw detected signal), finding "
         "(classified observation with OWASP/CWE metadata) and ground truth (the pre-authored list of "
         "planted defects in the laboratory).")
    para(doc,
         "The framework deliberately uses the phrase “intelligent fuzzing” in the bounded academic sense: "
         "feedback-driven ordering using explainable response signals. It does not claim a learned model, "
         "autonomous exploit development or automatic confirmation of vulnerabilities.")
    heading(doc, "2.3 Rationale and Justification", 2)
    para(doc,
         "The rationale is to combine specification parsing, request generation, mutation, execution, "
         "response scoring, classification and evidence storage in one transparent pipeline. A single "
         "integrated framework is easier to reproduce, audit and demonstrate than a collection of "
         "unrelated scripts. The hosted components extend the same synopsis scope to make the project "
         "laptop-independent without changing the authorization boundary.")
    table(doc, ["Justification", "Implementation response"], [
        ["Repeatability", "Fixed seed, generated spec and stored run configuration"],
        ["Auditability", "SQLite evidence chain, JSONL audit events and SHA-256 manifest"],
        ["Safety", "Allowlist scope guard, verified-origin gate, no redirects and a request-budget cap"],
        ["Explainability", "Deterministic mutation families and visible scoring formula"],
        ["Evaluation access", "Separate hosted dashboard, four managed test environments and workspace URLs"],
    ], [1.8, 4.5])

    # ---------------- 3. Problem Statement ----------------
    heading(doc, "3. PROBLEM STATEMENT", 1)
    para(doc,
         "The problem addressed is: given a documented REST API and explicit authorization to test it, how "
         "can a lightweight framework generate repeatable negative tests, stay inside a strict safety "
         "boundary, and produce evidence-backed findings that a reviewer can audit without treating "
         "automated signals as confirmed vulnerabilities?")
    heading(doc, "3.1 Identified Research and Practical Gaps", 2)
    table(doc, ["Gap", "Effect", "Response in this project"], [
        ["Volume without relevance", "Random requests waste budget", "Schema-valid baselines and controlled families"],
        ["Schema blindness", "Invalid requests dominate results", "OpenAPI parser and endpoint mapper"],
        ["Auth complexity", "Protected operations are untestable", "Environment-backed bearer profiles"],
        ["Response interpretation", "Interesting signals are missed", "Status, size, signature, latency and leak scoring"],
        ["Weak evidence trail", "Numbers cannot be verified", "Ten-table SQLite store and manifest export"],
        ["Unverified target", "A caller could point the tool at a system they do not control", "Allowlist plus verified-origin authorization gate"],
        ["Automation overclaim", "Candidates reported as confirmed", "Every finding starts as needs_review"],
    ], [1.7, 2.0, 2.6])

    # ---------------- 4. Objectives & Scope ----------------
    heading(doc, "4. OBJECTIVES & SCOPE", 1)
    heading(doc, "4.1 Project Objectives", 2)
    bullets(doc, [
        "Design and develop a framework for automated and authorized REST API security testing.",
        "Parse OpenAPI/Swagger specifications and model endpoints, methods, parameters, bodies and security requirements.",
        "Generate valid baseline requests and controlled mutated or fuzzed security test cases.",
        "Implement a feedback-driven engine that reorders remaining cases using observed response signals.",
        "Apply rate control, scope validation, secret masking and human-review status to the execution path.",
        "Persist the full evidence chain and derive all reported numbers from stored rows.",
        "Compare random, spec-aware and feedback-driven modes under equal and constrained budgets.",
        "Provide a hosted dashboard, four project-owned test environments and a hosted workspace for laptop-independent evaluation.",
        "Support four managed environments with distinct vulnerability classes and keep advanced practice ranges self-hosted.",
        "Document the system for operators, team members, maintainers and evaluators.",
    ])
    heading(doc, "4.2 Scope of the Proposed Work", 2)
    table(doc, ["Included", "Excluded"], [
        ["Owned, locally hosted, intentionally vulnerable or explicitly authorized APIs",
         "Unauthorized internet-wide discovery or scanning"],
        ["OpenAPI JSON/YAML parsing and endpoint modeling", "Closed-source protocol reverse engineering"],
        ["Controlled negative test generation and response analysis", "Automatic exploitation or proof-of-concept generation"],
        ["SQLite evidence, HTML report, dashboard and manifest", "Real user data or production credentials"],
        ["Four project-owned managed environments and a hosted workspace", "Unverified origins and scanning of upstream hosted practice-range instances"],
    ], [3.1, 3.2])
    para(doc,
         "The scope is identical to the synopsis: authorized testing with human validation. The managed "
         "managed environments are project-owned test environments containing controlled "
         "records and planted defects for evaluation. It is not a production system, and it does not grant "
         "authority to scan any other origin.")

    # ---------------- 5. Literature Review ----------------
    heading(doc, "5. LITERATURE REVIEW", 1)
    heading(doc, "5.1 OWASP API Security Top 10", 2)
    para(doc,
         "The OWASP API Security Top 10 (2023) provides the risk vocabulary used by the classifier. The "
         "project maps observations to API1 Broken Object Level Authorization, API2 Broken Authentication, "
         "API3 Broken Object Property Level Authorization, API4 Unrestricted Resource Consumption and "
         "API8 Security Misconfiguration. Each rule also carries a CWE identifier and a remediation note.")
    heading(doc, "5.2 RESTler — Stateful REST API Fuzzing", 2)
    para(doc,
         "RESTler-style testing treats the API specification as a stateful grammar and checks for failures "
         "while generating sequences of requests. This project adopted the specification-as-grammar idea "
         "but kept the laboratory stateless and explainable; each mutation is intentionally attributable "
         "to one changed field or header.")
    heading(doc, "5.3 Intelligent REST API Data Fuzzing", 2)
    para(doc,
         "Intelligent data-fuzzing research explores how input generation can be guided by feedback. The "
         "project implements a modest, transparent version: response scores are aggregated per mutation "
         "family and the remaining queue is reordered. No neural network or learned vulnerability oracle "
         "is claimed.")
    heading(doc, "5.4 Automated REST API Test-Case Generation", 2)
    para(doc,
         "Automated generation research emphasizes valid baselines, parameter dependencies and schema "
         "constraints. The framework builds baselines from declared types and examples, then applies "
         "type confusion, boundary, missing field, extra field, format violation, injection, auth-variant, "
         "object-id and method-switch families.")
    heading(doc, "5.5 Schema-Based and Property-Based Testing", 2)
    para(doc,
         "Schema-based testing checks conformance to a declared contract; property-based testing checks "
         "invariants across generated inputs. This project uses the schema to construct valid requests and "
         "uses response-change signals as lightweight properties worth investigating, not as formal "
         "correctness proofs.")
    heading(doc, "5.6 Survey of REST API Testing", 2)
    para(doc,
         "Surveys of REST API testing identify recurring challenges: parameter dependencies, authentication "
         "state, oracle construction and test-result interpretability. The architecture addresses these "
         "through endpoint modeling, auth profiles, observable response signals and a rulebook-backed "
         "finding schema.")
    heading(doc, "5.7 Comparative Literature Review", 2)
    table(doc, ["Approach", "Strength", "Limitation", "Adopted here"], [
        ["Manual testing", "Expert judgement", "Does not scale", "Human review retained"],
        ["Random fuzzing", "Simple and broad", "Low relevance", "Seeded baseline mode"],
        ["Spec-driven generation", "Valid structural cases", "Cannot see undocumented routes", "Core generation strategy"],
        ["Feedback-guided fuzzing", "Finds signals earlier", "Oracle is difficult", "Explainable response score"],
        ["Enterprise scanners", "Broad rule coverage", "Opaque and heavyweight", "Transparent local rulebook"],
    ], [1.5, 1.6, 1.8, 1.6])
    heading(doc, "5.8 Literature Review Summary and Research Gap", 2)
    para(doc,
         "The literature shows strong support for specification-driven generation and feedback-guided "
         "prioritization, but also a gap in lightweight, auditable academic implementations that keep "
         "safety and evidence traceability on the execution path. This project addresses that gap.")
    heading(doc, "5.9 Detailed Comparison of Existing Approaches", 2)
    table(doc, ["Dimension", "Pure random", "Pure spec", "This framework"], [
        ["Valid request rate", "Low", "High", "High"],
        ["Budget efficiency", "Low", "Medium", "Higher under constrained budget"],
        ["Explainability", "Low", "Medium", "High: named families and visible score"],
        ["Safety controls", "Tool-dependent", "Tool-dependent", "Scope guard, masking, rate control"],
        ["Evidence traceability", "Often weak", "Medium", "Full chain plus manifest"],
        ["Human review", "Varies", "Varies", "Mandatory needs_review state"],
    ], [1.5, 1.5, 1.5, 2.0])

    # ---------------- 6. Feasibility Study ----------------
    heading(doc, "6. FEASIBILITY STUDY", 1)
    heading(doc, "6.1 Purpose of the Feasibility Study", 2)
    para(doc,
         "The feasibility study checks whether the proposed framework can be implemented and demonstrated "
         "with available skills, open-source tooling, modest hardware and an ethical test boundary.")
    heading(doc, "6.2 Technical Feasibility", 2)
    para(doc,
         "Python, FastAPI, HTTPX, Pydantic, PyYAML, SQLAlchemy, Jinja2, pytest, python-docx and python-pptx "
         "are sufficient for the complete pipeline. The laboratory itself is a FastAPI application, so its "
         "OpenAPI document is generated rather than hand-maintained. The hosted components use the same "
         "pipeline with thin serverless adapters and a verified-origin authorization layer.")
    heading(doc, "6.3 Economic Feasibility", 2)
    para(doc,
         "All libraries are open source. The local evidence pipeline requires no paid service. The public "
         "hosting uses free static and serverless deployment tiers; the demonstration does not depend on "
         "paid API access or external data feeds.")
    heading(doc, "6.4 Operational Feasibility", 2)
    para(doc,
         "The CLI reproduces every scan, tests are automated, and the documentation separates operator, "
         "team and maintainer responsibilities. The three hosted URLs remove setup friction during "
         "evaluation.")
    heading(doc, "6.5 Schedule Feasibility", 2)
    figure(doc, FIGURES / "gantt.png", "Phase and duration plan used for implementation and submission")
    heading(doc, "6.6 Need and Significance", 2)
    bullets(doc, [
        "Students and reviewers need a bounded laboratory instead of arbitrary live targets.",
        "Evidence-backed numbers are more defensible than illustrative examples.",
        "A visible safety gate teaches responsible security-testing practice.",
        "Hosted components make the evaluation independent of a particular laptop.",
    ])
    doc.add_page_break()

    # ---------------- 7. Modules ----------------
    heading(doc, "7. MODULES IN PROPOSED PROJECT", 1)
    module_rows = [
        ["7.1 Module 1: API Specification Parser", "Loads OpenAPI JSON/YAML and extracts operations, parameters and schemas.", "app/spec/loader.py, app/spec/openapi.py"],
        ["7.2 Module 2: API Endpoint Mapper", "Normalizes parsed operations into endpoint objects with auth metadata.", "app/modeling/mapper.py, app/core/domain.py"],
        ["7.3 Module 3: Baseline Request Generator", "Builds schema-valid requests from declared types and examples.", "app/generation/baseline.py, app/generation/values.py"],
        ["7.4 Module 4: Payload and Test-Case Generator", "Applies nine controlled mutation families to create negative cases.", "app/generation/mutations.py"],
        ["7.5 Module 5: Intelligent Fuzzing Engine", "Scores responses and reorders the remaining queue by family yield.", "app/fuzzing/engine.py"],
        ["7.6 Module 6: Authentication Handler", "Loads synthetic bearer profiles from environment variables and masks them.", "app/auth/profiles.py, app/core/masking.py"],
        ["7.7 Module 7: Request Execution Module", "Executes HTTPX requests with rate control, redirects disabled and scope checks.", "app/execution/client.py, app/core/scope_guard.py"],
        ["7.8 Module 8: Response Analyzer", "Turns status, size, latency, signature and leak signals into observations.", "app/analysis/rules.py"],
        ["7.9 Module 9: Finding / Vulnerability Classifier", "Maps observations to OWASP, CWE, severity, confidence and remediation.", "app/analysis/rulebook.py, app/analysis/classifier.py"],
        ["7.10 Module 10: Database / Result Store", "Persists projects, endpoints, cases, executions, observations, findings and runs.", "app/db/models.py, app/db/repositories.py"],
        ["7.11 Module 11: Reporting Engine and Web Dashboard", "Renders HTML reports, metrics, local dashboard, hosted live-data views and the static evidence mirror.", "app/reporting/*, app/web/dashboard.py, public_dashboard/, cloud_console/api/"],
        ["7.12 Role of Modules in Overall Architecture", "Connects the modules in a single guarded pipeline.", "app/pipeline.py"],
        ["7.13 Data Handling and Finding Lifecycle", "Defines masking, observation grouping and needs_review status.", "app/core/masking.py, app/db/models.py"],
    ]
    for title, desc, files in module_rows:
        heading(doc, title, 2)
        para(doc, f"{desc} Key files: {files}.")
    heading(doc, "7.14 Synopsis-Aligned Engineering Enhancements", 2)
    para(doc,
         "The following enhancements strengthen the same synopsis modules. They are deployment, safety "
         "and evidence-quality improvements; they do not add an unrelated scanning capability.")
    table(doc, ["Enhancement", "Synopsis alignment", "Benefit"], [
        ["Validated settings", "10.4, 11.6", "Safe defaults and explicit startup validation"],
        ["Allowlist and verified-origin scope hardening", "4.2, 10.4, 7.7", "No request leaves an authorized origin"],
        ["Shared OWASP/CWE rulebook with confidence", "7.9, 11.4", "Consistent classification and remediation"],
        ["JSONL audit events", "7.10, 10.5", "Stage-level traceability"],
        ["Run configuration persistence", "7.10, 11.5", "Reproducible scan parameters"],
        ["Evidence export and SHA-256 manifest", "12.4, 13.2", "Integrity verification"],
        ["Optional dashboard token", "10.5", "Protection for any live dashboard deployment"],
        ["Managed environments and ownership-proof registration", "4.2, 10.3, 10.4", "Managed targets scan directly; custom targets require verification"],
        ["Hosted dashboard, four managed environments and workspace", "7.11, 10.3, 12.0", "Laptop-independent evaluation"],
    ], [2.1, 1.3, 2.9])
    doc.add_page_break()

    # ---------------- 8. DFD ----------------
    heading(doc, "8. DATA FLOW DIAGRAM (DFD)", 1)
    heading(doc, "8.1 Purpose of the DFD", 2)
    para(doc,
         "The DFD shows where data enters the system, where it is transformed, and where evidence leaves "
         "the system. The critical boundary is the request execution path: every generated request must "
         "pass the scope gate before it can reach the laboratory.")
    heading(doc, "8.2 Level-0 DFD Explanation", 2)
    para(doc,
         "At Level 0, the evaluator selects a managed environment or, for an advanced custom origin, registers it, publishes an ownership proof and verifies it before "
         "supplying a target identifier, mode and budget. The framework fetches the contract, produces test "
         "cases, executes them against that verified origin and emits a report, dashboard and metrics. The "
         "managed environments return HTTP responses only; no unverified target is contacted.")
    figure(doc, FIGURES / "dfd_level0.png", "Level-0 data flow diagram")
    figure(doc, FIGURES / "dfd_level1.png", "Level-1 data flow inside the framework")
    heading(doc, "8.3 Level-0 DFD — Diagram", 2)
    para(doc,
         "The diagram and its Level-1 decomposition confirm that authorization precedes contract retrieval "
         "and that storage and reporting are downstream of guarded execution. Logs and audit events record "
         "the same chain without storing raw credential values.")

    # ---------------- 9. ER ----------------
    heading(doc, "9. ENTITY-RELATIONSHIP (ER) DIAGRAM", 1)
    heading(doc, "9.1 Purpose of the ER Diagram", 2)
    para(doc,
         "The ER diagram documents the evidence schema. It makes the traceability chain explicit: a "
         "finding is not a free-standing claim but is linked through an observation to an execution, a test "
         "case, an endpoint and a project.")
    heading(doc, "9.2 Proposed Entities", 2)
    table(doc, ["Entity", "Role"], [
        ["Project / TestRun", "Scan context and persisted run configuration"],
        ["Endpoint", "Normalized operation from the OpenAPI document"],
        ["TestCase", "Baseline or mutation generated for an endpoint"],
        ["Execution", "Request and masked response metadata"],
        ["Observation", "Rule signal produced from an execution"],
        ["Finding", "Grouped classified observation with OWASP/CWE and status"],
        ["AuthProfile / Report", "Environment-backed identity references and rendered evidence output"],
        ["Hosted Target", "Registered origin, verification status and authorization window"],
        ["Scan Run / AuditEvent", "Persisted hosted run metadata and lifecycle events"],
    ], [1.8, 4.5])
    heading(doc, "9.3 Proposed ER Diagram — Figure", 2)
    figure(doc, FIGURES / "er_diagram.png", "Entity–relationship diagram of the evidence store")
    doc.add_page_break()

    # ---------------- 10. Technical Details ----------------
    heading(doc, "10. TECHNICAL DETAILS", 1)
    heading(doc, "10.1 Software Requirements", 2)
    table(doc, ["Layer", "Technology"], [
        ["Language", "Python 3.11+ (tested on 3.14)"],
        ["API and hosting adapter", "FastAPI, Uvicorn, Mangum"],
        ["HTTP and validation", "HTTPX, Pydantic v2"],
        ["Specification and templating", "PyYAML, Jinja2"],
        ["Storage", "SQLite through SQLAlchemy 2.0"],
        ["Testing and artifacts", "pytest, python-docx, python-pptx, Pillow"],
        ["Deployment", "Vercel static hosting and serverless functions"],
    ], [2.0, 4.3])
    heading(doc, "10.2 Hardware Requirements", 2)
    para(doc,
         "Local reproduction requires only a standard laptop with 4 GB RAM and internet access for initial "
         "dependency installation. Evaluation of the final deliverable requires only a modern browser and "
         "internet access, because the dashboard, laboratory and console are hosted.")
    heading(doc, "10.3 Development and Deployment Platform", 2)
    table(doc, ["Component", "URL", "Platform role"], [
        ["Evidence dashboard", DASHBOARD_URL, "Static read-only evidence mirror"],
        ["Reference test environment", LAB_URL, "Mixed-baseline FastAPI environment with planted defects"],
        ["Hosted workspace", CONSOLE_URL, "Authorization-gated scans through the real pipeline"],
    ], [1.4, 3.0, 1.9])
    para(doc,
         "The local CLI and the hosted workspace call the same app.pipeline.run_scan function. The "
         "workspace accepts a verified target identifier, mode and request budget, then injects a "
         "verified-origin guard and an isolated report directory. The pipeline itself is unchanged, "
         "so hosted behaviour stays aligned with the locally reproduced evidence.")
    figure(doc, EVIDENCE / "public_dashboard_preview.png", "Public static evidence dashboard")
    heading(doc, "10.4 Security and Operational Assumptions", 2)
    bullets(doc, [
        "The target is owned, locally hosted, intentionally vulnerable or explicitly authorized.",
        "The CLI allowlist is derived from the configured base URL; the workspace scans managed or verified target identifiers.",
        "Four managed targets are pre-authorized; registration of a custom target creates a pending target that needs a published well-known file or DNS TXT proof.",
        "All outbound requests pass a scope check before network I/O; redirects are not followed.",
        "Rate limiting is active at 10 requests per second and the hosted request budget is capped at 30.",
        "Report values are masked; credential references come from environment variables.",
        "Findings are candidates for human review, not confirmed vulnerabilities.",
        "Managed environments are hosted by this project; advanced practice ranges are self-hosted and their upstream instances are never scanning targets.",
    ])
    code(doc,
         "def check(self, url: str) -> None:\n"
         "    parts = urlsplit(url)\n"
         "    if parts.scheme != self.scheme:\n"
         "        raise ScopeViolation(...)\n"
         "    if (host.lower(), port) not in self.allowed_pairs:\n"
         "        raise ScopeViolation(f'Out of scope: {host}:{port}')")
    heading(doc, "10.5 Data Protection, Logging and Operational Safety", 2)
    para(doc,
         "Masking is recursive and is applied before persistence. Sensitive keys and bearer/JWT patterns "
         "are replaced with a redaction marker. Structured JSONL audit events record scan, request and "
         "observation stages without raw credential values. Hosted state is a private JSON document in "
         "Vercel Blob protected by ETag optimistic concurrency; a local JSON file exists only as a test "
         "fallback. Ownership proof values are shown once during registration, retained only as a SHA-256 "
         "digest until verification and never exposed in public snapshots. The public static dashboard "
         "exposes only pre-generated masked evidence.")
    table(doc, ["Control", "Evidence"], [
        ["Masking", "No raw credential in database, HTML report, dashboard or docs"],
        ["Audit events", "audit_*.jsonl files under evidence/ and hosted run/authorization events"],
        ["Hosted state", "Private Blob JSON document with ETag concurrency; local JSON only for tests"],
        ["Integrity", MANIFEST.get("source_sha256", "see evidence/export/manifest.json")],
        ["Review state", "All findings use needs_review"],
    ], [1.7, 4.6])

    heading(doc, "10.6 Hosted Workspace API and Managed Environments", 2)
    para(doc,
         "The hosted workspace exposes a small, explicit API surface. Four managed environments are "
         "pre-authorized; custom-origin registration, verification and revocation remain available for "
         "advanced use. Scanning is addressed by target_id, so the scan endpoint does not accept a raw "
         "target URL. Public snapshots contain masked run and finding metadata only.")
    table(doc, ["Endpoint", "Purpose"], [
        ["GET /health", "Service identity, authorization model and operating limits"],
        ["GET /openapi.json", "Generated contract for the hosted workspace API"],
        ["GET /managed-environments", "List four project-owned targets ready to scan"],
        ["GET /targets", "List registered targets with status and proof method"],
        ["GET /practice-targets", "Self-hosted range catalog with upstream contract URLs"],
        ["POST /targets", "Register an origin and receive a one-time ownership proof value"],
        ["POST /targets/{target_id}/verify", "Check the published proof and authorize the origin"],
        ["POST /targets/{target_id}/revoke", "End authorization when testing is complete"],
        ["POST /scan", "Run the real pipeline for a managed or verified target_id"],
        ["GET /live-data", "Persisted runs, findings, targets and review state"],
    ], [2.5, 3.8])
    para(doc,
         "Managed environments are listed by GET /managed-environments and can be scanned immediately. "
         "They are ref-primary, range-access-control, range-input-handling and range-data-exposure. Each "
         "publishes its own contract and contains controlled records and planted defects. A custom "
         "origin still requires a proof at /.well-known/api-fuzz-ownership.txt or in a DNS TXT record.")
    table(doc, ["Health field", "Published value"], [
        ["service", "api-security-testing-workspace"],
        ["version", "2.0.0"],
        ["managed_environments", "4"],
        ["practice_ranges", "3"],
        ["max_budget", "30"],
        ["rate_limit_rps", "10.0"],
        ["human_review_required", "true"],
        ["state_backend", "vercel-blob-private"],
    ], [2.4, 3.9])
    para(doc,
         "The advanced practice catalog contains OWASP crAPI, VAmPI and OWASP Juice Shop. Each entry "
         "links to an upstream contract. These are self-hosted ranges: a range selection prefills "
         "registration, but the operator must still host the instance and prove control.")
    table(doc, ["Managed environment", "Focus"], [
        ["Reference test environment", "Mixed baseline"],
        ["Access-control test environment", "BOLA/IDOR, role check, mass assignment, unthrottled login"],
        ["Input-handling test environment", "Verbose errors, invalid numeric/type inputs, negative price"],
        ["Data-exposure test environment", "CORS, sensitive export, debug config, hidden route"],
    ], [2.0, 4.3])
    para(doc,
         "The hosted live-data view shows one selected run at a time, with a run selector for older "
         "evidence and a five-second refresh. Every finding remains needs_review. Hosted counters are "
         "kept separate from the full-budget laboratory metrics in Chapter 12.")

    # ---------------- 11. Methodology ----------------
    heading(doc, "11. METHODOLOGY", 1)
    heading(doc, "11.1 Definition", 2)
    para(doc,
         "The methodology is an iterative, specification-driven security testing process: parse the "
         "contract, model endpoints, generate valid and mutated requests, execute them safely, score "
         "responses, classify observations and store auditable evidence.")
    heading(doc, "11.2 Purpose", 2)
    para(doc,
         "The purpose is to make testing repeatable and explainable while keeping automation inside a "
         "strict authorization boundary. The method is designed for academic evaluation and responsible "
         "demonstration, not unauthorized penetration testing.")
    heading(doc, "11.3 Proposed Development Approach", 2)
    bullets(doc, [
        "Build the vulnerable laboratory and ground-truth list before writing detection rules.",
        "Generate the OpenAPI contract from the laboratory to avoid specification drift.",
        "Implement modules in the order given in Chapter 7 and integrate them through one pipeline.",
        "Execute full-budget and constrained-budget comparisons with a fixed seed.",
        "Derive report, deck and dashboard numbers only from stored evidence.",
    ])
    heading(doc, "11.4 Techniques", 2)
    table(doc, ["Family", "Mutation applied", "Example signal"], [
        ["Baseline", "Schema-valid request", "Reference status, size and signature"],
        ["Type confusion", "Scalar replaced by string", "500 and traceback on /orders"],
        ["Boundary", "Negative value in query/path/body", "500 or accepted negative price"],
        ["Missing field", "Required field removed", "Change from baseline or 4xx"],
        ["Extra field", "Undeclared role added", "Role echoed in response"],
        ["Format violation", "Overlong string", "Consistency signal"],
        ["Injection probe", "SQL-style probe in query", "500 and traceback"],
        ["Auth variant", "Bearer removed / login probe", "Bypass or missing rate limit"],
        ["Object id swap", "Another synthetic user id", "Other object returned"],
        ["Method switch", "GET ↔ POST", "405 or response change"],
    ], [1.3, 2.3, 2.7])
    para(doc, "The feedback score is deliberately simple and auditable:")
    code(doc,
         "score = 0\n"
         "if status >= 500: score += 3\n"
         "if status != baseline.status: score += 2\n"
         "if size_delta > 0.3: score += 2\n"
         "if signature not seen: score += 2\n"
         "if latency > 2 * baseline.latency: score += 1\n"
         "if any(leak_word in body): score += 2")
    heading(doc, "11.5 Methodology — Sequential Steps (Part I)", 2)
    figure(doc, FIGURES / "workflow.png", "Ten-stage scan workflow")
    bullets(doc, [
        "Verify target ownership and accept only an authorized target identifier and contract.",
        "Parse and normalize endpoints.",
        "Build baselines and mutation cases.",
        "Apply auth profiles and mask all sensitive values.",
        "Check scope before every request.",
    ], numbered=True)
    heading(doc, "11.5 Methodology — Sequential Steps (Part II)", 2)
    bullets(doc, [
        "Execute with rate control and no redirect following.",
        "Score responses and reorder remaining cases in feedback mode.",
        "Analyze responses and attach OWASP/CWE metadata.",
        "Persist the complete evidence chain and audit events.",
        "Generate reports, dashboard data and metrics from stored rows.",
    ], numbered=True)
    figure(doc, FIGURES / "lifecycle.png", "Lifecycle of a generated test case")
    heading(doc, "11.6 Development Risk Management and Validation Strategy", 2)
    table(doc, ["Risk", "Mitigation", "Validation"], [
        ["Unauthorized target", "Allowlist / verified-origin guard", "ScopeGuard tests and hosted health metadata"],
        ["Secret leakage", "Environment profiles and masking", "Masking tests and secret-leak check"],
        ["Specification drift", "Spec generated from lab app", "Parser tests and 11-operation assertion"],
        ["Unstable ordering", "Fixed seed", "Repeated scans with seed 7"],
        ["Overclaimed results", "needs_review status", "Rule tests and report wording review"],
        ["Number inconsistency", "Evidence-derived generators", "Manifest and cross-artefact comparison"],
    ], [1.6, 2.4, 2.3])

    # ---------------- 12. Proposed Work Flow ----------------
    heading(doc, "12. PROPOSED WORK FLOW", 1)
    heading(doc, "12.0 Example of a Controlled End-to-End Workflow", 2)
    para(doc,
         "A hosted walkthrough begins by opening Managed test environments and selecting one of the four "
         "project-owned targets. The evaluator then chooses a mode and a bounded request budget. Advanced "
         "custom origins still require a published ownership proof before scanning. The workspace calls the "
         "real pipeline against the selected origin. A scope violation stops execution before network I/O; successful "
         "runs produce observations, findings, persisted audit events and a temporary HTML report. Formal "
         "evaluation numbers in this report come from the separate full-budget local evidence set, not "
         "from the shorter hosted run.")
    table(doc, ["Stage", "Input", "Output"], [
        ["1–3", "Target, spec, auth references", "Parsed endpoint model"],
        ["4–5", "Endpoint model", "Baseline and mutation cases"],
        ["6–8", "Cases and feedback", "Ordered guarded executions"],
        ["9–11", "Responses", "Observations, findings, reports and dashboard"],
    ], [1.0, 2.5, 2.8])
    heading(doc, "12.1 Proposed Workflow Diagram", 2)
    figure(doc, FIGURES / "use_case.png", "Use case view of tester, console, pipeline and laboratory")
    figure(doc, FIGURES / "sequence.png", "Sequence diagram of one scan execution")
    heading(doc, "12.2 Proposed Phase and Duration Chart", 2)
    para(doc,
         "The implementation was organized into contract and laboratory setup, core module development, "
         "evidence execution, hardening and hosting, and finally documentation and submission. The Gantt "
         "diagram in Chapter 6 records the phase plan.")
    heading(doc, "12.3 Schedule of the Project — Gantt Chart", 2)
    figure(doc, FIGURES / "gantt.png", "Project schedule and submission phases")
    heading(doc, "12.4 TESTING AND EVALUATION PLAN", 2)
    para(doc, f"Automated test execution completed with: {pytest_summary()}.")
    bullets(doc, [
        "Unit tests cover parser, mutation families, masking, scope guard, rules and enhancements.",
        "Integration runs execute each mode against the authorized laboratory.",
        "Full-budget runs use all generated cases; constrained runs use 30 requests.",
        "Ground truth is the pre-authored BUGS.md list of 13 planted defects.",
        "Hosted smoke checks verify the dashboard, four managed environments and workspace independently.",
    ])
    heading(doc, "12.4.1 Full-Budget Mode Comparison", 3)
    table(doc, ["Mode", "Exec", "Obs", "Findings", "TP", "FN", "Recall"],
          [[m["mode"], m["executions"], m["observations"], m["findings"],
            m["true_positives"], m["false_negatives"], f"{m['recall']:.3f}"] for m in FULL],
          [1.4, 0.8, 0.8, 0.9, 0.6, 0.6, 0.8])
    para(doc,
         f"With the full budget, all modes executed the same {METRICS['cases']} cases and reached the same "
         f"{METRICS['true_positives']} detectable defects. Spec-aware and feedback-driven produced "
         f"{FULL[1]['findings']} grouped findings compared with {FULL[0]['findings']} for random.")
    heading(doc, "12.4.2 Constrained-Budget Mode Comparison", 3)
    table(doc, ["Mode (30 requests)", "Exec", "Findings", "TP", "Recall"],
          [[m["mode"], m["executions"], m["findings"], m["true_positives"], f"{m['recall']:.3f}"] for m in EARLY],
          [2.0, 0.9, 1.0, 0.8, 0.9])
    para(doc,
         f"At 30 requests, feedback-driven produced {EARLY[2]['findings']} findings and "
         f"{EARLY[2]['true_positives']} true positives, compared with {EARLY[1]['findings']} and "
         f"{EARLY[1]['true_positives']} for spec-aware ordering. This is the intended benefit of the "
         "intelligent engine: more signals earlier, not a different final capability.")
    heading(doc, "12.4.3 Final Scan Metrics", 3)
    table(doc, ["Metric", "Value"], [
        ["Endpoints parsed", METRICS["endpoints"]],
        ["Test cases generated", METRICS["cases"]],
        ["Executions recorded", METRICS["executions"]],
        ["Observations recorded", METRICS["observations"]],
        ["Findings grouped", METRICS["findings"]],
        ["Severity distribution", sev(METRICS["severity"])],
        ["Confidence distribution", sev(METRICS["confidence"])],
        ["Rulebook rules", METRICS["rulebook_rules"]],
        ["CWE identifiers", ", ".join(METRICS["cwe_ids"])],
        ["True positives", METRICS["true_positives"]],
        ["False negatives", METRICS["false_negatives"]],
        ["Recall", f"{METRICS['recall']:.3f}"],
        ["Detected IDs", ", ".join(METRICS["detected_ids"])],
        ["Missed IDs", ", ".join(METRICS["missed_ids"])],
    ], [2.0, 4.3])
    figure(doc, EVIDENCE / "dashboard.png", "Local dashboard generated from the final database")
    figure(doc, EVIDENCE / "html_report.png", "HTML security report generated from the final database")
    heading(doc, "12.4.4 Finding Register", 3)
    table(doc, ["Rule", "Endpoint", "Title", "OWASP", "Sev", "Obs", "Status"], findings_rows(),
          [0.8, 1.3, 1.6, 1.1, 0.6, 0.4, 0.8])
    para(doc,
         "Repeated R-HEADERS findings reflect one baseline observation per endpoint, not eleven independent "
         "root causes. Ground-truth evaluation counts each planted bug once.")
    heading(doc, "12.4.5 Ground-Truth Evaluation", 3)
    table(doc, ["ID", "Planted bug", "Location", "Expected"], bug_rows(), [0.7, 2.4, 1.9, 1.3])
    para(doc,
         "VL-12 is an undocumented route excluded from the generated specification, so a spec-driven "
         "generator has no contract from which to create a case. VL-13 is a business-rule defect: a "
         "negative price is structurally valid and needs a domain constraint. Both misses are retained "
         "honestly in the evidence.")
    heading(doc, "12.5 EXPECTED TEST CASE CATEGORIES", 2)
    table(doc, ["Category", "Expected cases"], [
        ["Valid baseline", "One schema-valid request per applicable operation"],
        ["Input validation", "Type, boundary, missing, extra and overlong values"],
        ["Authorization", "Missing bearer header and object-id substitution"],
        ["Authentication", "Repeated failed login probes"],
        ["Configuration", "Security-header and error-disclosure observations"],
        ["Business-rule gap", "Negative price retained as a known limitation"],
    ], [1.9, 4.4])
    doc.add_page_break()

    # ---------------- 13. Conclusion ----------------
    heading(doc, "13. CONCLUSION / EXPECTED OUTCOME", 1)
    para(doc,
         "The framework met the brief as a working, evidenced MINOR PROJECT. It parsed a real generated "
         f"OpenAPI document, exercised {METRICS['executions']} controlled requests against an authorized "
         f"laboratory, and stored {METRICS['observations']} observations that became {METRICS['findings']} "
         f"reviewable findings. It detected {METRICS['true_positives']} of {METRICS['planted_bugs']} planted "
         "defects and openly reported the two misses. Feedback-driven ordering improved discovery under a "
         "constrained budget. The hosted workspace extends the same pipeline behind an ownership-proof "
         "gate, and the practice catalog keeps third-party ranges self-hosted and unverified until "
         "proved. Safety and traceability were implemented on the execution path, not merely described "
         "in prose.")
    heading(doc, "13.1 Benefits to Society", 2)
    para(doc,
         "The project encourages responsible security testing: explicit authorization, bounded traffic, "
         "masked credentials and human validation. These habits reduce harm when students move into "
         "professional security roles.")
    heading(doc, "13.2 Benefits to Academics", 2)
    para(doc,
         "The framework provides a reproducible teaching platform for OpenAPI parsing, fuzzing, response "
         "analysis, evidence modeling and ethical reporting. Generated numbers can be traced to database "
         "rows, which supports honest academic evaluation.")
    heading(doc, "13.3 Benefits to College", 2)
    para(doc,
         "The hosted URLs allow faculty and reviewers to evaluate the work without laptop setup. The "
         "documentation split supports both demonstration and technical maintenance.")
    heading(doc, "13.4 Benefits to Industry", 2)
    para(doc,
         "The design mirrors industry expectations: contract-driven testing, rate control, scope "
         "enforcement, structured evidence, confidence metadata, review workflow and reproducible "
         "deployment. It is a lightweight complement, not a replacement, for professional security tools.")
    heading(doc, "13.5 Future Enhancements", 2)
    para(doc, "Implemented enhancements already aligned with the synopsis are recorded in Section 7.14. Future work may add:")
    bullets(doc, [
        "route discovery and traffic capture for undocumented endpoints,",
        "domain constraint inference for business-rule defects such as negative price,",
        "authenticated role matrices and stateful multi-request flows,",
        "differential testing across API versions,",
        "CI integration with gated release checks,",
        "a human-validation workflow with reviewer decisions and closure evidence.",
    ])
    heading(doc, "13.6 Expected Limitations and Measurable Success Criteria", 2)
    table(doc, ["Limitation", "Measurable criterion / response"], [
        ["Undocumented routes invisible", "Known false negative VL-12 documented and counted"],
        ["Business-rule defects need domain constraints", "Known false negative VL-13 documented and counted"],
        ["Rules produce candidates", "100% of findings remain needs_review"],
        ["Secrets must not leak", "No unmasked bearer value in generated artefacts"],
        ["Hosted workspace must stay bounded", "Verified-origin gate and 30-request cap published in /health"],
        ["Numbers must be consistent", "Report, deck and dashboard read the same evidence JSON"],
    ], [2.2, 4.1])

    # ---------------- 14-16 ----------------
    heading(doc, "14. TEAM MEMBERS", 1)
    table(doc, ["Member", "Roll No.", "Implementation responsibility", "Report / deck responsibility"], [
        ["Sachin Singh Tanwar", "2023/15588", "Integration, CLI, auth, safety", "Abstract, conclusion, proofread"],
        ["Yash Agarwal", "2023/13763", "Parser, model, baselines, mutations", "Introduction, literature"],
        ["Ashwani Kanwadiya", "2023/15362", "Fuzzing, executor, analyzer, lab", "Design, methodology"],
        ["Vikash Sharma", "2023/15880", "Database, reports, dashboard, tests", "Results, presentation"],
    ], [1.5, 1.0, 2.1, 1.8])
    para(doc, "All members participated in testing, documentation and the final hosted demonstration.")

    heading(doc, "15. GUIDE DETAILS", 1)
    table(doc, ["Field", "Detail"], [
        ["Name", "Ms. Himani Rajpurohit"],
        ["Designation", "Associate Professor"],
        ["Department", "Computer Science & Engineering"],
        ["Faculty", "Faculty of Computer Science and Engineering"],
        ["Institution", "Poornima University, Jaipur"],
    ], [1.8, 4.5])

    heading(doc, "16. BIBLIOGRAPHY", 1)
    bullets(doc, [
        "OWASP. OWASP API Security Top 10 — 2023. https://owasp.org/API-Security/",
        "OpenAPI Initiative. OpenAPI Specification 3.x. https://spec.openapis.org/oas/latest.html",
        "FastAPI documentation. https://fastapi.tiangolo.com/",
        "SQLAlchemy 2.0 documentation. https://docs.sqlalchemy.org/",
        "HTTPX documentation. https://www.python-httpx.org/",
        "Pydantic documentation. https://docs.pydantic.dev/",
        "Jinja2 documentation. https://jinja.palletsprojects.com/",
        "pytest documentation. https://docs.pytest.org/",
        "Vercel documentation. https://vercel.com/docs",
        "OWASP crAPI project. https://github.com/OWASP/crAPI",
        "VAmPI project. https://github.com/erev0s/VAmPI",
        "OWASP Juice Shop project. https://github.com/juice-shop/juice-shop",
        "Project source, evidence and documentation: api-fuzz-framework/ in the submitted folder.",
    ])
    para(doc,
         "Complete supporting documents are indexed in PROJECT_INDEX.md and under api-fuzz-framework/: "
         "USER_GUIDE.md, TEAM_GUIDE.md, DEPLOYMENT.md, API_REFERENCE.md, SECURITY_AND_ETHICS.md, "
         "OPERATIONS_RUNBOOK.md, EVIDENCE_INDEX.md and RELEASE_NOTES.md.",
         10, italic=True, color=GREY)

    doc.core_properties.title = "API Security Testing & Intelligent Fuzzing Framework"
    doc.core_properties.subject = "MINOR PROJECT — Final Report"
    doc.core_properties.author = "Sachin, Yash, Ashwani, Vikash"
    doc.save(OUT)
    print(f"wrote {OUT}")


if __name__ == "__main__":
    build()
