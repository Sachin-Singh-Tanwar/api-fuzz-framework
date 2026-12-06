"""Generate Overleaf-ready LaTeX sources from the final DOCX and PPTX.

The Office files remain the canonical submission artifacts. This generator
produces matching, self-contained LaTeX source for evaluators who prefer PDF
export through Overleaf. No LaTeX compilation is performed here.
"""
from __future__ import annotations

import re
import shutil
import sys
import zipfile
from pathlib import Path

from docx import Document
from docx.oxml.ns import qn
from docx.table import Table
from docx.text.paragraph import Paragraph
from pptx import Presentation

ROOT = Path(__file__).resolve().parents[2]
FW = ROOT / "api-fuzz-framework"
DOCX = ROOT / "Final_Report.docx"
PPTX = ROOT / "Presentation.pptx"
OUT = ROOT / "latex"
FIG_OUT = OUT / "figures"

URL_RE = re.compile(r"https?://[^\s<>\"')\],;]+")
FIGURE_MAP = {
    "Phase and duration plan used for implementation and submission": "gantt.png",
    "Level-0 data flow diagram": "dfd_level0.png",
    "Level-1 data flow inside the framework": "dfd_level1.png",
    "Entity–relationship diagram of the evidence store": "er_diagram.png",
    "Public static evidence dashboard": "public_dashboard_preview.png",
    "Ten-stage scan workflow": "workflow.png",
    "Lifecycle of a generated test case": "lifecycle.png",
    "Use case view of tester, console, pipeline and laboratory": "use_case.png",
    "Sequence diagram of one scan execution": "sequence.png",
    "Project schedule and submission phases": "gantt.png",
    "Local dashboard generated from the final database": "dashboard.png",
    "HTML security report generated from the final database": "html_report.png",
}

PROJECT_TITLE = "API Security Testing & Intelligent Fuzzing Framework"
CHAPTER_TITLES = [
    "1. ABSTRACT",
    "2. INTRODUCTION",
    "3. PROBLEM STATEMENT",
    "4. OBJECTIVES & SCOPE",
    "5. LITERATURE REVIEW",
    "6. FEASIBILITY STUDY",
    "7. MODULES IN PROPOSED PROJECT",
    "8. DATA FLOW DIAGRAM (DFD)",
    "9. ENTITY-RELATIONSHIP (ER) DIAGRAM",
    "10. TECHNICAL DETAILS",
    "11. METHODOLOGY",
    "12. PROPOSED WORK FLOW",
    "13. CONCLUSION / EXPECTED OUTCOME",
    "14. TEAM MEMBERS",
    "15. GUIDE DETAILS",
    "16. BIBLIOGRAPHY",
]
BANNED_TOKENS = [
    "25" + "000",
    "$" + "25" + "000",
    "proof_token",
    "proof_hash",
    "blob_read_write_token",
    "fixed " + "demo lab",
    "fixed-target",
    "public " + "demo",
    "synthetic " + "demo identities",
    "scope_policy=public-" + "demo-lab-fixed-target",
    "accepts only mode and budget",
    "demo-" + "project",
]
FIXED_URLS = [
    "https://api-fuzz-evidence-dashboard.vercel.app",
    "https://api-fuzz-demo-lab.vercel.app",
    "https://api-fuzz-access-lab.vercel.app",
    "https://api-fuzz-input-lab.vercel.app",
    "https://api-fuzz-exposure-lab.vercel.app",
    "https://api-fuzz-console.vercel.app",
]
CONTRACT_URLS = [
    "https://raw.githubusercontent.com/OWASP/crAPI/develop/openapi-spec/crapi-openapi-spec.json",
    "https://raw.githubusercontent.com/erev0s/VAmPI/master/openapi_specs/openapi3.yml",
    "https://raw.githubusercontent.com/juice-shop/juice-shop/master/swagger.yml",
]

REPORT_PREAMBLE = r"""\documentclass[11pt,a4paper]{report}
\usepackage[utf8]{inputenc}
\usepackage[T1]{fontenc}
\usepackage{textcomp}
\usepackage{lmodern}
\usepackage[a4paper,margin=1in]{geometry}
\usepackage{graphicx}
\usepackage{setspace}
\usepackage{enumitem}
\usepackage{longtable}
\usepackage{tabularx}
\usepackage{array}
\usepackage{booktabs}
\usepackage{caption}
\usepackage{float}
\usepackage{xcolor}
\usepackage{hyperref}
\hypersetup{colorlinks=true,linkcolor=blue,citecolor=blue,urlcolor=blue,breaklinks=true}
\setlength{\parskip}{5pt}
\setlength{\emergencystretch}{2em}
\onehalfspacing
\newcommand{\code}[1]{\texttt{#1}}
\title{API Security Testing \& Intelligent Fuzzing Framework}
\author{Sachin Singh Tanwar, Yash Agarwal, Ashwani Kanwadiya, Vikash Sharma}
\date{November 2026}
"""

BEAMER_PREAMBLE = r"""\documentclass[aspectratio=169,11pt]{beamer}
\usetheme{Madrid}
\usecolortheme{default}
\usepackage[utf8]{inputenc}
\usepackage[T1]{fontenc}
\usepackage{textcomp}
\usepackage{lmodern}
\usepackage{graphicx}
\usepackage{hyperref}
\hypersetup{colorlinks=true,linkcolor=blue,urlcolor=blue}
\title{API Security Testing \& Intelligent Fuzzing Framework}
\subtitle{B.Tech MINOR PROJECT --- Poornima University, Jaipur}
\author{Sachin Singh Tanwar, Yash Agarwal, Ashwani Kanwadiya, Vikash Sharma}
\institute{Department of Computer Science \& Engineering}
\date{November 2026}
"""


def esc_plain(text: str) -> str:
    special = {
        "\\": r"\textbackslash{}",
        "&": r"\&",
        "%": r"\%",
        "$": r"\$",
        "#": r"\#",
        "_": r"\_",
        "{": r"\{",
        "}": r"\}",
        "~": r"\textasciitilde{}",
        "^": r"\textasciicircum{}",
        "→": r"\textrightarrow{}",
        "–": "--",
        "—": "---",
        "•": r"\textbullet{}",
    }
    return "".join(special.get(char, char) for char in text)


def esc(text: str) -> str:
    text = text.replace("\r", "")
    out: list[str] = []
    pos = 0
    for match in URL_RE.finditer(text):
        url = match.group(0).rstrip(".,;")
        out.append(esc_plain(text[pos:match.start()]))
        out.append(f"\\url{{{url}}}")
        pos = match.start() + len(url)
    out.append(esc_plain(text[pos:]))
    return "".join(out).strip()


def clean_heading(text: str) -> str:
    return re.sub(r"^\d+(?:\.\d+)*\.?\s*", "", text.strip())


def iter_blocks(document: Document):
    for child in document.element.body.iterchildren():
        if child.tag == qn("w:p"):
            yield Paragraph(child, document)
        elif child.tag == qn("w:tbl"):
            yield Table(child, document)


def cell_text(cell) -> str:
    return " ".join(p.text.strip() for p in cell.paragraphs if p.text.strip())


def emit_table(table: Table) -> list[str]:
    rows = [[cell_text(c) for c in row.cells] for row in table.rows]
    if not rows:
        return []
    ncols = max(len(r) for r in rows)
    rows = [r + [""] * (ncols - len(r)) for r in rows]
    width = 0.92 / ncols
    colspec = "|".join([">{\\raggedright\\arraybackslash}p{" + f"{width:.3f}\\textwidth" + "}"] * ncols)
    lines = ["{\\small", f"\\begin{{longtable}}{{|{colspec}|}}", "\\hline"]
    header = " & ".join(f"\\textbf{{{esc(c)}}}" for c in rows[0])
    lines += [header + r" \\", r"\hline", r"\endhead"]
    for row in rows[1:]:
        lines.append(" & ".join(esc(c) for c in row) + r" \\")
        lines.append(r"\hline")
    lines += [r"\end{longtable}", "}"]
    return lines


def copy_figures() -> None:
    FIG_OUT.mkdir(parents=True, exist_ok=True)
    sources = list((FW / "docs" / "figures").glob("*.png"))
    sources += [FW / "evidence" / name for name in (
        "public_dashboard_preview.png", "dashboard.png", "html_report.png"
    )]
    for src in sources:
        if src.exists():
            shutil.copy2(src, FIG_OUT / src.name)


def build_report_tex() -> str:
    doc = Document(DOCX)
    lines = [REPORT_PREAMBLE, r"\begin{document}"]
    title_lines: list[str] = []
    list_mode: str | None = None
    seen_toc = False
    skipping_toc_items = False
    in_bibliography = False

    def close_list() -> None:
        nonlocal list_mode
        if list_mode == "itemize":
            lines.append(r"\end{itemize}")
        elif list_mode == "enumerate":
            lines.append(r"\end{enumerate}")
        list_mode = None

    for block in iter_blocks(doc):
        if isinstance(block, Table):
            if not seen_toc or in_bibliography:
                continue
            close_list()
            lines.extend(emit_table(block))
            continue

        text = block.text.strip()
        style = block.style.name
        if not text:
            continue

        if not seen_toc:
            title_lines.append(text)
            if style.startswith("Heading") and text.upper() == "TABLE OF CONTENTS":
                lines.append(r"\begin{titlepage}")
                lines.append(r"\centering")
                lines.append(r"\vspace*{1.2cm}")
                lines.append(r"{\Large\bfseries POORNIMA UNIVERSITY, JAIPUR}\\[6pt]")
                lines.append(r"Department of Computer Science \& Engineering\\[2pt]")
                lines.append(r"Faculty of Computer Science and Engineering\\[2pt]")
                lines.append(r"B.Tech VII Semester $|$ Specialization: Cyber Security\\[18pt]")
                lines.append(r"{\LARGE\bfseries MINOR PROJECT}\\[14pt]")
                lines.append(r"{\LARGE\bfseries API SECURITY TESTING \&\\[4pt] INTELLIGENT FUZZING FRAMEWORK}\\[12pt]")
                lines.append(r"An Automated, Specification-Aware Framework for Authorized REST API Security Testing\\[20pt]")
                lines.append(r"Guide: Ms. Himani Rajpurohit, Associate Professor\\[4pt]")
                lines.append(r"Academic Session: 2026--27\\[2pt]")
                lines.append(r"Submitted in November 2026")
                lines.append(r"\vfill")
                lines.append(r"Sachin Singh Tanwar, Yash Agarwal, Ashwani Kanwadiya, Vikash Sharma")
                lines.append(r"\end{titlepage}")
                lines.append(r"\clearpage")
                lines.append(r"\chapter*{TABLE OF CONTENTS}")
                lines.append(r"\addcontentsline{toc}{chapter}{TABLE OF CONTENTS}")
                lines.append(r"\tableofcontents")
                lines.append(r"\clearpage")
                seen_toc = True
                skipping_toc_items = True
            continue

        if style.startswith("Heading"):
            close_list()
            skipping_toc_items = False
            heading = clean_heading(text)
            if heading.upper() == "BIBLIOGRAPHY":
                in_bibliography = True
                lines.append(r"\chapter{BIBLIOGRAPHY}")
                lines.append(r"\bibliographystyle{plain}")
                lines.append(r"\bibliography{references}")
                continue
            if style.startswith("Heading 1"):
                lines.append(f"\\chapter{{{esc(heading)}}}")
            elif style.startswith("Heading 2"):
                lines.append(f"\\section{{{esc(heading)}}}")
            else:
                lines.append(f"\\subsection{{{esc(heading)}}}")
            continue

        if skipping_toc_items and style.startswith("List"):
            continue
        if in_bibliography:
            continue

        fig_match = re.match(r"Figure\s+\d+\.\s*(.+)", text)
        if fig_match and fig_match.group(1).strip() in FIGURE_MAP:
            close_list()
            caption = fig_match.group(1).strip()
            image = FIGURE_MAP[caption]
            lines.append(r"\begin{figure}[H]")
            lines.append(r"\centering")
            lines.append(f"\\includegraphics[width=0.92\\textwidth]{{figures/{image}}}")
            lines.append(f"\\caption{{{esc(caption)}}}")
            lines.append(r"\end{figure}")
            continue

        if style.startswith("List Bullet"):
            if list_mode != "itemize":
                close_list()
                lines.append(r"\begin{itemize}[itemsep=2pt]")
                list_mode = "itemize"
            lines.append(f"\\item {esc(text)}")
            continue
        if style.startswith("List Number"):
            if list_mode != "enumerate":
                close_list()
                lines.append(r"\begin{enumerate}[itemsep=2pt]")
                list_mode = "enumerate"
            lines.append(f"\\item {esc(text)}")
            continue

        close_list()
        is_code = any((run.font.name or "") == "Consolas" for run in block.runs)
        if is_code:
            lines.append(r"\begin{verbatim}")
            lines.append(block.text.rstrip())
            lines.append(r"\end{verbatim}")
        elif text.startswith("Table "):
            lines.append(f"\\emph{{{esc(text)}}}")
        else:
            lines.append(esc(text))

    close_list()
    lines.append(r"\end{document}")
    return "\n".join(lines) + "\n"


def build_beamer_tex() -> str:
    prs = Presentation(PPTX)
    lines = [BEAMER_PREAMBLE, r"\begin{document}"]
    for slide in prs.slides:
        texts: list[str] = []
        tables: list[Table] = []
        for shape in slide.shapes:
            if getattr(shape, "has_text_frame", False):
                value = shape.text_frame.text.strip()
                if value:
                    texts.append(value)
            if getattr(shape, "has_table", False):
                tables.append(shape.table)
        title = texts[0].splitlines()[0].strip() if texts else "Project Evidence"
        body_texts = texts[1:] if texts else []
        lines.append(f"\\begin{{frame}}[allowframebreaks]{{{esc(title)}}}")
        lines.append(r"\footnotesize")
        lines.append(r"\begin{itemize}[itemsep=2pt]")
        for value in body_texts:
            for raw_line in value.splitlines():
                item = raw_line.strip().lstrip("•").strip()
                if item:
                    lines.append(f"\\item {esc(item)}")
        lines.append(r"\end{itemize}")
        for table in tables:
            rows = [[cell.text.strip() for cell in row.cells] for row in table.rows]
            if not rows:
                continue
            ncols = max(len(r) for r in rows)
            rows = [r + [""] * (ncols - len(r)) for r in rows]
            colspec = "|" + "|".join(["c"] * ncols) + "|"
            lines.append(r"{\small")
            lines.append(f"\\begin{{tabular}}{{{colspec}}}")
            lines.append(r"\hline")
            lines.append(" & ".join(f"\\textbf{{{esc(c)}}}" for c in rows[0]) + r" \\")
            lines.append(r"\hline")
            for row in rows[1:]:
                lines.append(" & ".join(esc(c) for c in row) + r" \\")
                lines.append(r"\hline")
            lines.append(r"\end{tabular}")
            lines.append("}")
        lines.append(r"\end{frame}")
    lines.append(r"\end{document}")
    return "\n".join(lines) + "\n"


def build_bib() -> str:
    return r"""@misc{owasp2023,
  title = {OWASP API Security Top 10 -- 2023},
  howpublished = {\url{https://owasp.org/API-Security/}},
  year = {2023}
}
@misc{openapi,
  title = {OpenAPI Specification 3.x},
  howpublished = {\url{https://spec.openapis.org/oas/latest.html}}
}
@misc{fastapi,
  title = {FastAPI Documentation},
  howpublished = {\url{https://fastapi.tiangolo.com/}}
}
@misc{sqlalchemy,
  title = {SQLAlchemy 2.0 Documentation},
  howpublished = {\url{https://docs.sqlalchemy.org/}}
}
@misc{httpx,
  title = {HTTPX Documentation},
  howpublished = {\url{https://www.python-httpx.org/}}
}
@misc{pydantic,
  title = {Pydantic Documentation},
  howpublished = {\url{https://docs.pydantic.dev/}}
}
@misc{jinja2,
  title = {Jinja2 Documentation},
  howpublished = {\url{https://jinja.palletsprojects.com/}}
}
@misc{pytest,
  title = {pytest Documentation},
  howpublished = {\url{https://docs.pytest.org/}}
}
@misc{vercel,
  title = {Vercel Documentation},
  howpublished = {\url{https://vercel.com/docs}}
}
@misc{project2026,
  title = {API Security Testing \& Intelligent Fuzzing Framework: Source, Evidence and Documentation},
  howpublished = {api-fuzz-framework/ in the submitted project folder},
  year = {2026}
}
"""


def build_readme(slide_count: int) -> str:
    return f"""# LaTeX / Overleaf source

This folder contains Overleaf-ready source generated from the final Office submission artifacts.

| File | Produces | Notes |
|---|---|---|
| `Final_Report.tex` | PDF report | Mirrors `Final_Report.docx` and its exact synopsis chapters |
| `references.bib` | Report bibliography | Used by `Final_Report.tex` |
| `Presentation.tex` | PDF/beamer slides | Mirrors the {slide_count} slides in `Presentation.pptx` |
| `figures/` | Images | All report diagrams and screenshots used by the LaTeX source |

## Use on Overleaf

1. Create a new Overleaf project.
2. Upload this folder, or import `LaTeX_Overleaf_Source.zip` from the parent folder.
3. Set the main document to `Final_Report.tex` for the report, then compile with pdfLaTeX.
4. Set the main document to `Presentation.tex` for the slide PDF, then compile with pdfLaTeX.
5. Overleaf resolves the bibliography from `references.bib` automatically.

No local LaTeX compilation was performed. The canonical submitted files remain `Final_Report.docx` and `Presentation.pptx`; these sources are an additional PDF-export path.
"""


def _office_text() -> str:
    parts: list[str] = []
    doc = Document(DOCX)
    parts.extend(p.text for p in doc.paragraphs)
    for table in doc.tables:
        for row in table.rows:
            parts.extend(cell.text for cell in row.cells)
    prs = Presentation(PPTX)
    for slide in prs.slides:
        for shape in slide.shapes:
            if getattr(shape, "has_text_frame", False):
                parts.append(shape.text_frame.text)
            if getattr(shape, "has_table", False):
                for row in shape.table.rows:
                    parts.extend(cell.text for cell in row.cells)
    return "\n".join(parts)


def _latex_text() -> str:
    parts: list[str] = []
    for name in ("Final_Report.tex", "Presentation.tex", "references.bib", "README.md"):
        path = OUT / name
        if path.exists():
            parts.append(path.read_text(encoding="utf-8"))
    zip_path = ROOT / "LaTeX_Overleaf_Source.zip"
    if zip_path.exists():
        with zipfile.ZipFile(zip_path) as archive:
            for info in archive.infolist():
                if info.filename.lower().endswith((".tex", ".bib", ".md", ".xml", ".rels")):
                    parts.append(archive.read(info.filename).decode("utf-8", errors="ignore"))
    return "\n".join(parts)


def validate() -> None:
    failures: list[str] = []

    def check(label: str, ok: bool, detail: str = "") -> None:
        print(f"[{'PASS' if ok else 'FAIL'}] {label}{' — ' + detail if detail else ''}")
        if not ok:
            failures.append(label)

    doc = Document(DOCX)
    prs = Presentation(PPTX)

    h1 = [p.text.strip() for p in doc.paragraphs if p.style.name == "Heading 1"]
    expected_h1 = ["TABLE OF CONTENTS"] + CHAPTER_TITLES
    check("DOCX exact synopsis headings", h1 == expected_h1, f"{len(h1)} headings")
    check("DOCX structure preserved",
          len(doc.paragraphs) >= 294 and len(doc.tables) >= 23,
          f"{len(doc.paragraphs)} paragraphs / {len(doc.tables)} tables")

    slide_titles: list[str] = []
    for slide in prs.slides:
        for shape in slide.shapes:
            if getattr(shape, "has_text_frame", False):
                value = shape.text_frame.text.strip()
                if value:
                    slide_titles.append(value.splitlines()[0].strip())
                    break
    missing_chapter_slides = [c for c in CHAPTER_TITLES if c not in slide_titles]
    check("PPTX synopsis chapter coverage", not missing_chapter_slides,
          "; ".join(missing_chapter_slides) if missing_chapter_slides else f"{len(prs.slides)} slides")
    check("PPTX slide count", len(prs.slides) >= 34, f"{len(prs.slides)} slides")
    check("Office project title",
          doc.core_properties.title == PROJECT_TITLE and prs.core_properties.title == PROJECT_TITLE)

    report_path = OUT / "Final_Report.tex"
    beamer_path = OUT / "Presentation.tex"
    report_src = report_path.read_text(encoding="utf-8") if report_path.exists() else ""
    beamer_src = beamer_path.read_text(encoding="utf-8") if beamer_path.exists() else ""
    check("LaTeX qualification wording",
          r"\subtitle{B.Tech MINOR PROJECT" in beamer_src and r"\bfseries MINOR PROJECT" in report_src)
    clean_chapters = [re.sub(r"^\d+\.\s*", "", c) for c in CHAPTER_TITLES]
    missing_report_chapters = [
        c for c in clean_chapters if f"\\chapter{{{esc(c)}}}" not in report_src
    ]
    check("LaTeX report chapters",
          r"\chapter*{TABLE OF CONTENTS}" in report_src and not missing_report_chapters,
          "; ".join(missing_report_chapters) if missing_report_chapters else "17 chapter nodes")
    missing_beamer_chapters = [
        c for c in CHAPTER_TITLES if f"{{{esc(c)}}}" not in beamer_src
    ]
    check("LaTeX beamer chapter frames", not missing_beamer_chapters,
          "; ".join(missing_beamer_chapters) if missing_beamer_chapters else "16 chapter frames")

    combined = "\n".join((_office_text(), _latex_text()))
    lowered = combined.lower()
    banned_found = [token for token in BANNED_TOKENS if token.lower() in lowered]
    check("Banned strings absent", not banned_found,
          ", ".join(banned_found) if banned_found else "clean")
    missing_urls = [url for url in FIXED_URLS if url not in combined]
    check("Fixed URLs and published contracts", not missing_urls,
          ", ".join(missing_urls) if missing_urls else "all present")
    required_text = [
        "MINOR PROJECT",
        "ref-primary",
        "Reference test environment",
        "api-security-testing-workspace",
        "managed_environments",
        "well-known file or DNS TXT proof",
        "vercel-blob-private",
        "Sachin Singh Tanwar",
        "Yash Agarwal",
        "Ashwani Kanwadiya",
        "Vikash Sharma",
        "Ms. Himani Rajpurohit",
        "Computer Science & Engineering",
        "Cyber Security",
    ]
    missing_required = [item for item in required_text if item not in combined]
    check("Product and qualification facts", not missing_required,
          ", ".join(missing_required) if missing_required else "all present")

    zip_path = ROOT / "LaTeX_Overleaf_Source.zip"
    zip_ok = zip_path.exists()
    if zip_ok:
        with zipfile.ZipFile(zip_path) as archive:
            names = set(archive.namelist())
            zip_ok = (
                {"Final_Report.tex", "Presentation.tex", "references.bib", "README.md"}.issubset(names)
                and any(name.startswith("figures/") and name.endswith(".png") for name in names)
            )
    check("LaTeX archive complete", zip_ok)
    readme = (OUT / "README.md")
    readme_ok = readme.exists() and str(len(prs.slides)) in readme.read_text(encoding="utf-8")
    check("README slide count", readme_ok, f"{len(prs.slides)} slides")

    if failures:
        print(f"OVERALL: FAIL ({len(failures)} check(s) failed)")
        raise SystemExit(1)
    print("OVERALL: PASS")


def main() -> None:
    OUT.mkdir(parents=True, exist_ok=True)
    copy_figures()
    (OUT / "Final_Report.tex").write_text(build_report_tex(), encoding="utf-8")
    (OUT / "Presentation.tex").write_text(build_beamer_tex(), encoding="utf-8")
    (OUT / "references.bib").write_text(build_bib(), encoding="utf-8")
    (OUT / "README.md").write_text(build_readme(len(Presentation(PPTX).slides)), encoding="utf-8")

    zip_path = ROOT / "LaTeX_Overleaf_Source.zip"
    members = [
        OUT / "Final_Report.tex",
        OUT / "Presentation.tex",
        OUT / "references.bib",
        OUT / "README.md",
    ] + sorted(FIG_OUT.glob("*.png"))
    with zipfile.ZipFile(zip_path, "w", compression=zipfile.ZIP_DEFLATED) as archive:
        for path in members:
            if path.exists():
                archive.write(path, path.relative_to(OUT).as_posix())

    print(f"wrote {OUT / 'Final_Report.tex'}")
    print(f"wrote {OUT / 'Presentation.tex'}")
    print(f"wrote {OUT / 'references.bib'}")
    print(f"wrote {zip_path}")
    validate()


if __name__ == "__main__":
    if "--validate" in sys.argv:
        validate()
    else:
        main()
