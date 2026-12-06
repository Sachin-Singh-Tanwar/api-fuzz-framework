"""Generate all report/presentation diagrams as PNG files using Pillow."""
from __future__ import annotations

from pathlib import Path

from PIL import Image, ImageDraw, ImageFont

OUT = Path(__file__).resolve().parent / "figures"
OUT.mkdir(parents=True, exist_ok=True)
W, H = 1600, 1000

FONT_REG = "C:/Windows/Fonts/segoeui.ttf"
FONT_BOLD = "C:/Windows/Fonts/segoeuib.ttf"

NAVY = "#173B63"
BLUE = "#2F80ED"
LIGHT = "#EAF1F8"
BORDER = "#B8C9DA"
GREEN = "#27AE60"
ORANGE = "#E67E22"
RED = "#C0392B"
GREY = "#607080"
PURPLE = "#7E57C2"


def font(size: int, bold: bool = False) -> ImageFont.FreeTypeFont:
    path = FONT_BOLD if bold else FONT_REG
    try:
        return ImageFont.truetype(path, size)
    except OSError:
        return ImageFont.load_default()


def canvas(title: str, subtitle: str = "") -> tuple[Image.Image, ImageDraw.ImageDraw]:
    img = Image.new("RGB", (W, H), "#FFFFFF")
    d = ImageDraw.Draw(img)
    d.rectangle((0, 0, W, 10), fill=BLUE)
    d.text((48, 30), title, font=font(38, True), fill=NAVY)
    if subtitle:
        d.text((48, 82), subtitle, font=font(20), fill=GREY)
    for x in range(0, W, 80):
        d.line((x, 120, x, H), fill="#F3F6FA", width=1)
    for y in range(120, H, 80):
        d.line((0, y, W, y), fill="#F3F6FA", width=1)
    return img, d


def wrap(d: ImageDraw.ImageDraw, text: str, f: ImageFont.FreeTypeFont, max_w: int) -> list[str]:
    words = text.split()
    lines, cur = [], ""
    for w in words:
        trial = f"{cur} {w}".strip()
        if d.textlength(trial, font=f) <= max_w or not cur:
            cur = trial
        else:
            lines.append(cur)
            cur = w
    if cur:
        lines.append(cur)
    return lines


def box(d: ImageDraw.ImageDraw, xy, text: str, fill: str = LIGHT, outline: str = BLUE,
        size: int = 22, bold: bool = False, radius: int = 14):
    x1, y1, x2, y2 = xy
    d.rounded_rectangle(xy, radius=radius, fill=fill, outline=outline, width=3)
    f = font(size, bold)
    lines = wrap(d, text, f, x2 - x1 - 28)
    lh = f.size + 8
    total = len(lines) * lh
    y = (y1 + y2 - total) / 2
    for line in lines:
        tw = d.textlength(line, font=f)
        d.text((x1 + (x2 - x1 - tw) / 2, y), line, font=f, fill=NAVY)
        y += lh


def diamond(d: ImageDraw.ImageDraw, cx: int, cy: int, w: int, h: int, text: str,
            fill: str = "#FFF3D6", outline: str = ORANGE):
    pts = [(cx, cy - h // 2), (cx + w // 2, cy), (cx, cy + h // 2), (cx - w // 2, cy)]
    d.polygon(pts, fill=fill, outline=outline)
    d.line(pts + [pts[0]], fill=outline, width=3)
    f = font(19, True)
    lines = wrap(d, text, f, w - 40)
    lh = f.size + 6
    y = cy - len(lines) * lh / 2
    for line in lines:
        tw = d.textlength(line, font=f)
        d.text((cx - tw / 2, y), line, font=f, fill=NAVY)
        y += lh


def arrow(d: ImageDraw.ImageDraw, p1, p2, color: str = BLUE, label: str = "", width: int = 3):
    d.line((*p1, *p2), fill=color, width=width)
    import math
    ang = math.atan2(p2[1] - p1[1], p2[0] - p1[0])
    a = 12
    p3 = (p2[0] - a * math.cos(ang - 0.5), p2[1] - a * math.sin(ang - 0.5))
    p4 = (p2[0] - a * math.cos(ang + 0.5), p2[1] - a * math.sin(ang + 0.5))
    d.polygon([p2, p3, p4], fill=color)
    if label:
        mx, my = (p1[0] + p2[0]) / 2, (p1[1] + p2[1]) / 2
        f = font(16)
        tw = d.textlength(label, font=f)
        d.rectangle((mx - tw / 2 - 4, my - 12, mx + tw / 2 + 4, my + 10), fill="#FFFFFF")
        d.text((mx - tw / 2, my - 11), label, font=f, fill=GREY)


def save(img: Image.Image, name: str) -> None:
    img.save(OUT / name, "PNG")


def architecture():
    img, d = canvas("Layered Architecture", "Authorized local fuzzing framework — data flows left to right, safety wraps every request")
    box(d, (40, 160, 250, 260), "OpenAPI\nspec.json", LIGHT, BLUE)
    box(d, (40, 290, 250, 390), "Auth profiles\n(env vars)", LIGHT, BLUE)
    box(d, (40, 420, 250, 520), "Scope allowlist\n(127.0.0.1:8001)", "#FDEDEC", RED)
    box(d, (320, 160, 560, 260), "Spec loader\n& parser", LIGHT, BLUE)
    box(d, (320, 290, 560, 390), "Endpoint model\n& mapper", LIGHT, BLUE)
    box(d, (320, 420, 560, 520), "Case generator\n(9 mutations)", LIGHT, BLUE)
    box(d, (630, 160, 870, 260), "Feedback-driven\nfuzzing engine", "#E8F8F5", GREEN)
    box(d, (630, 300, 870, 400), "HTTPX executor\n+ rate limiter", LIGHT, BLUE)
    box(d, (630, 440, 870, 540), "ScopeGuard\n+ masking", "#FDEDEC", RED)
    box(d, (940, 160, 1180, 260), "Rule analyzer\n& classifier", LIGHT, BLUE)
    box(d, (940, 300, 1180, 400), "SQLite evidence\n(10 tables)", "#F4ECFB", PURPLE)
    box(d, (940, 440, 1180, 540), "HTML report\n& dashboard", LIGHT, BLUE)
    box(d, (1280, 270, 1540, 430), "Local vulnerable\nlab API\n(FastAPI :8001)", "#FDF2E9", ORANGE, 24, True)
    for y in (210, 340, 470):
        arrow(d, (250, y), (320, y))
    arrow(d, (560, 210), (630, 210))
    arrow(d, (560, 470), (630, 350))
    arrow(d, (870, 210), (940, 210))
    arrow(d, (870, 350), (940, 350))
    arrow(d, (870, 490), (940, 490))
    arrow(d, (1180, 350), (1280, 350), ORANGE, "HTTP only")
    arrow(d, (1280, 400), (870, 490), RED, "guarded")
    d.text((48, 600), "Design rule: no target outside the allowlist is ever contacted. Secrets are masked before every database, log and report write.",
           font=font(21), fill=NAVY)
    box(d, (48, 660, 1552, 780), "Observability: scan logs · metrics JSON · screenshots · reproducible SQLite databases", "#F7FAFD", BORDER, 22)
    save(img, "architecture.png")


def dfd_level0():
    img, d = canvas("Data Flow Diagram — Level 0", "External entities and top-level data stores")
    box(d, (60, 300, 280, 440), "Tester /\nProject guide", LIGHT, BLUE, 24, True)
    box(d, (620, 270, 980, 470), "API Security\nTesting Framework", "#E8F8F5", GREEN, 28, True)
    box(d, (1320, 300, 1540, 440), "Local lab\nAPI", "#FDF2E9", ORANGE, 24, True)
    box(d, (620, 640, 980, 760), "Evidence DB\n+ report files", "#F4ECFB", PURPLE, 22)
    arrow(d, (280, 350), (620, 330), BLUE, "spec, auth refs, scope")
    arrow(d, (620, 410), (1320, 350), ORANGE, "test requests")
    arrow(d, (1320, 400), (980, 410), ORANGE, "HTTP responses")
    arrow(d, (800, 470), (800, 640), PURPLE, "findings, metrics")
    arrow(d, (980, 700), (280, 430), BLUE, "dashboard, report")
    save(img, "dfd_level0.png")


def dfd_level1():
    img, d = canvas("Data Flow Diagram — Level 1", "Framework decomposed into processes and data stores")
    box(d, (40, 180, 230, 280), "OpenAPI spec", LIGHT, BLUE, 20)
    box(d, (40, 330, 230, 430), "Auth + scope config", "#FDEDEC", RED, 20)
    box(d, (300, 170, 520, 290), "1. Parse & model", LIGHT, BLUE, 21)
    box(d, (300, 330, 520, 450), "2. Generate cases", LIGHT, BLUE, 21)
    box(d, (580, 170, 800, 290), "3. Fuzz engine", "#E8F8F5", GREEN, 21)
    box(d, (580, 330, 800, 450), "4. Guarded executor", "#FDEDEC", RED, 21)
    box(d, (860, 170, 1080, 290), "5. Rule analyzer", LIGHT, BLUE, 21)
    box(d, (860, 330, 1080, 450), "6. Classifier", LIGHT, BLUE, 21)
    box(d, (1180, 230, 1380, 350), "Evidence store", "#F4ECFB", PURPLE, 21)
    box(d, (1420, 230, 1560, 350), "Report /\nDashboard", LIGHT, BLUE, 20)
    arrow(d, (230, 220), (300, 220))
    arrow(d, (230, 380), (300, 380))
    arrow(d, (520, 230), (580, 230))
    arrow(d, (520, 390), (580, 390))
    arrow(d, (800, 230), (860, 230))
    arrow(d, (800, 390), (1080, 390))
    arrow(d, (1080, 230), (1180, 280))
    arrow(d, (1080, 390), (1180, 300))
    arrow(d, (1380, 290), (1420, 290))
    box(d, (300, 560, 1080, 680), "D1: endpoints · D2: test cases · D3: executions · D4: observations · D5: findings", "#F7FAFD", BORDER, 21)
    save(img, "dfd_level1.png")


def er_diagram():
    img, d = canvas("Entity–Relationship Diagram", "SQLAlchemy schema — traceability from project to finding")
    nodes = [
        (40, 180, 220, 270, "USER", LIGHT, BLUE),
        (300, 180, 500, 270, "PROJECT", LIGHT, BLUE),
        (570, 180, 770, 270, "ENDPOINT", LIGHT, BLUE),
        (840, 180, 1040, 270, "TEST_CASE", LIGHT, BLUE),
        (1110, 180, 1310, 270, "EXECUTION", LIGHT, BLUE),
        (1110, 430, 1310, 520, "OBSERVATION", LIGHT, BLUE),
        (840, 430, 1040, 520, "FINDING", "#FDEDEC", RED),
        (570, 430, 770, 520, "TEST_RUN", LIGHT, BLUE),
        (300, 430, 500, 520, "AUTH_PROFILE", LIGHT, BLUE),
        (40, 430, 220, 520, "REPORT", "#F4ECFB", PURPLE),
    ]
    for x1, y1, x2, y2, label, fill, outline in nodes:
        box(d, (x1, y1, x2, y2), label, fill, outline, 20, True)
    for a, b in [((220, 225), (300, 225)), ((500, 225), (570, 225)), ((770, 225), (840, 225)),
                 ((1040, 225), (1110, 225)), ((1210, 270), (1210, 430)), ((1110, 475), (1040, 475)),
                 ((840, 475), (770, 475)), ((500, 475), (300, 475)), ((300, 475), (220, 475))]:
        arrow(d, a, b, BLUE)
    arrow(d, (670, 270), (670, 430), GREEN, "1 : many")
    d.text((48, 620), "Cardinality: one project has many endpoints; one test case has many executions; one finding groups many observations.",
           font=font(21), fill=NAVY)
    box(d, (48, 680, 1552, 810), "All stored request/response fields pass through mask_data() before INSERT. No raw bearer token is persisted.", "#F7FAFD", BORDER, 21)
    save(img, "er_diagram.png")


def workflow():
    img, d = canvas("Scan Workflow", "Ten deterministic stages from authorized target to reviewed report")
    boxes = [
        (40, 180, 280, 280, "1. Load spec\n& allowlist"),
        (340, 180, 580, 280, "2. Parse endpoints\n& auth needs"),
        (640, 180, 880, 280, "3. Build baselines\n+ mutations"),
        (940, 180, 1180, 280, "4. Select mode\n& request budget"),
        (1280, 180, 1560, 280, "5. ScopeGuard\ncheck"),
        (1280, 430, 1560, 530, "6. Execute\nHTTP request"),
        (940, 430, 1180, 530, "7. Analyze\nobservations"),
        (640, 430, 880, 530, "8. Classify\n& store evidence"),
        (340, 430, 580, 530, "9. Generate\nHTML report"),
        (40, 430, 280, 530, "10. Human\nreview"),
    ]
    for x1, y1, x2, y2, label in boxes:
        box(d, (x1, y1, x2, y2), label, LIGHT, BLUE, 20)
    for i in range(4):
        arrow(d, (boxes[i][2], 230), (boxes[i + 1][0], 230))
    arrow(d, (1420, 280), (1420, 430))
    for i in range(5, 9):
        arrow(d, (boxes[i][0], 480), (boxes[i - 1][2], 480))
    arrow(d, (280, 480), (160, 480))
    d.text((48, 650), "Feedback loop: after calibration, remaining cases are re-ordered by the observations produced per mutation family.",
           font=font(21), fill=NAVY)
    save(img, "workflow.png")


def lifecycle():
    img, d = canvas("Test Case Lifecycle", "State transitions of one generated request")
    states = [
        (120, 220, 380, 340, "GENERATED", LIGHT, BLUE),
        (620, 220, 880, 340, "SCOPE-CHECKED", "#FDEDEC", RED),
        (1120, 220, 1380, 340, "EXECUTED", LIGHT, BLUE),
        (1120, 560, 1380, 680, "OBSERVED", LIGHT, BLUE),
        (620, 560, 880, 680, "CLASSIFIED", "#E8F8F5", GREEN),
        (120, 560, 380, 680, "NEEDS_REVIEW", "#FFF3D6", ORANGE),
    ]
    for x1, y1, x2, y2, label, fill, outline in states:
        box(d, (x1, y1, x2, y2), label, fill, outline, 22, True)
    arrow(d, (380, 280), (620, 280), BLUE, "allow")
    arrow(d, (880, 280), (1120, 280), BLUE, "HTTP")
    arrow(d, (1250, 340), (1250, 560))
    arrow(d, (1120, 620), (880, 620))
    arrow(d, (620, 620), (380, 620))
    arrow(d, (250, 340), (250, 560), RED, "deny → stop")
    diamond(d, 250, 450, 190, 110, "In scope?", "#FDEDEC", RED)
    d.text((48, 780), "A scope violation raises ScopeViolation and no network request is made. Findings never auto-close: a human validates them.",
           font=font(21), fill=NAVY)
    save(img, "lifecycle.png")


def gantt():
    img, d = canvas("Two-Day Execution Plan", "Day 1: build + evidence · Day 2: report + presentation")
    tasks = [
        ("Setup, packages, folders", 0, 1, BLUE),
        ("Core safety: scope + masking", 1, 2, RED),
        ("Spec parser + endpoint model", 2, 3, BLUE),
        ("Baseline + 9 mutations", 3, 4, BLUE),
        ("Vulnerable lab + BUGS.md", 4, 5, ORANGE),
        ("Executor + feedback engine", 5, 6, GREEN),
        ("Analyzer + classifier", 6, 7, BLUE),
        ("DB + report + dashboard", 7, 8, PURPLE),
        ("CLI + three-mode scans", 8, 9, GREEN),
        ("pytest + masking audit", 9, 10, GREEN),
        ("Freeze metrics from DB", 10, 11, PURPLE),
        ("Diagrams (10 PNG)", 11, 12, PURPLE),
        ("Report chapters 1–5", 12, 13, BLUE),
        ("Report chapters 6–10", 13, 14, BLUE),
        ("Report chapters 11–14", 14, 15, BLUE),
        ("Presentation (~20 slides)", 15, 16, ORANGE),
        ("Cross-check + rehearsal", 16, 17, GREEN),
    ]
    x0, y0, slot = 420, 180, 64
    d.text((60, 150), "Task", font=font(20, True), fill=NAVY)
    d.text((x0, 150), "Day 1", font=font(20, True), fill=NAVY)
    d.text((x0 + 9 * slot, 150), "Day 2", font=font(20, True), fill=NAVY)
    d.line((x0 + 9 * slot, 140, x0 + 9 * slot, 950), fill=BORDER, width=3)
    for i, (name, start, end, color) in enumerate(tasks):
        y = y0 + i * 44
        d.text((60, y + 6), name, font=font(18), fill=NAVY)
        d.rounded_rectangle((x0 + start * slot, y, x0 + end * slot - 6, y + 30), radius=6, fill=color)
        d.text((x0 + start * slot + 8, y + 6), f"{start + 1}", font=font(15, True), fill="#FFFFFF")
    save(img, "gantt.png")


def use_case():
    img, d = canvas("Use Case Diagram", "Primary actor: tester / student reviewer")
    d.ellipse((60, 170, 130, 240), outline=BLUE, width=3)
    d.line((95, 240, 95, 420), fill=BLUE, width=3)
    d.line((95, 280, 50, 340), fill=BLUE, width=3)
    d.line((95, 280, 140, 340), fill=BLUE, width=3)
    d.line((95, 420, 55, 490), fill=BLUE, width=3)
    d.line((95, 420, 135, 490), fill=BLUE, width=3)
    d.text((45, 520), "Tester", font=font(22, True), fill=NAVY)
    d.ellipse((340, 160, 1250, 800), outline=BORDER, width=3)
    cases = [
        (430, 220, 700, 300, "Run authorized scan"),
        (760, 220, 1030, 300, "Configure auth profiles"),
        (430, 390, 700, 470, "View findings dashboard"),
        (760, 390, 1030, 470, "Export HTML report"),
        (430, 560, 700, 640, "Review evidence"),
        (760, 560, 1030, 640, "Compare scan modes"),
    ]
    for x1, y1, x2, y2, label in cases:
        d.ellipse((x1, y1, x2, y2), outline=BLUE, width=3, fill=LIGHT)
        f = font(19, True)
        lines = wrap(d, label, f, x2 - x1 - 40)
        yy = (y1 + y2 - len(lines) * 25) / 2
        for ln in lines:
            tw = d.textlength(ln, font=f)
            d.text((x1 + (x2 - x1 - tw) / 2, yy), ln, font=f, fill=NAVY)
            yy += 25
    for _, y1, _, y2, _ in cases:
        cy = (y1 + y2) / 2
        arrow(d, (130, 330), (430, cy), BLUE)
    d.ellipse((1320, 180, 1390, 250), outline=GREEN, width=3)
    d.line((1355, 250, 1355, 380), fill=GREEN, width=3)
    d.text((1300, 410), "Reviewer", font=font(20, True), fill=NAVY)
    arrow(d, (1320, 300), (1030, 430), GREEN, "validate")
    save(img, "use_case.png")


def sequence():
    img, d = canvas("Sequence Diagram", "One scan execution, from CLI invocation to dashboard display")
    actors = ["Tester", "CLI", "Pipeline", "Generator", "Executor", "Lab API", "Analyzer", "DB"]
    xs = [90 + i * 200 for i in range(8)]
    for i, x in enumerate(xs):
        box(d, (x - 70, 160, x + 70, 230), actors[i], LIGHT, BLUE, 19, True)
        d.line((x, 230, x, 900), fill=BORDER, width=2)
    steps = [
        (0, 1, "scan --mode"), (1, 2, "run_scan()"), (2, 3, "build cases"),
        (3, 2, "TestCase list"), (2, 4, "execute(tc)"), (4, 5, "HTTP + token"),
        (5, 4, "response"), (4, 6, "ExecutionRecord"), (6, 7, "observations/findings"),
        (7, 2, "persisted"), (2, 1, "metrics + report"), (1, 0, "dashboard URL"),
    ]
    y = 280
    for a, b, label in steps:
        arrow(d, (xs[a], y), (xs[b], y), BLUE, label, 2)
        y += 52
    save(img, "sequence.png")


def activity():
    img, d = canvas("Activity Diagram", "Execution decision path with safety gate")
    box(d, (620, 150, 980, 230), "Start scan", "#E8F8F5", GREEN, 22, True)
    box(d, (620, 270, 980, 350), "Generate baseline + mutations", LIGHT, BLUE, 21)
    diamond(d, 800, 450, 260, 140, "Target in allowlist?")
    box(d, (1180, 400, 1480, 500), "Block & log\nScopeViolation", "#FDEDEC", RED, 21)
    box(d, (620, 550, 980, 630), "Send HTTP request", LIGHT, BLUE, 21)
    diamond(d, 800, 730, 260, 140, "Signal found?")
    box(d, (1180, 690, 1480, 790), "Create observation\n+ finding", "#FFF3D6", ORANGE, 21)
    box(d, (300, 690, 560, 790), "Record execution\nonly", LIGHT, BLUE, 21)
    box(d, (620, 880, 980, 950), "Store evidence → report", "#F4ECFB", PURPLE, 21)
    arrow(d, (800, 230), (800, 270))
    arrow(d, (800, 350), (800, 380))
    arrow(d, (930, 450), (1180, 450), RED, "no")
    arrow(d, (800, 520), (800, 550), GREEN, "yes")
    arrow(d, (980, 590), (1180, 730), GREEN)
    arrow(d, (670, 730), (560, 730), GREY, "no")
    arrow(d, (1330, 790), (900, 880), ORANGE)
    arrow(d, (430, 790), (700, 880), BLUE)
    save(img, "activity.png")


def logo():
    img = Image.new("RGB", (512, 512), "#FFFFFF")
    d = ImageDraw.Draw(img)
    d.rounded_rectangle((40, 40, 472, 472), radius=70, fill=NAVY)
    d.polygon([(256, 90), (410, 150), (390, 320), (256, 430), (122, 320), (102, 150)], fill=BLUE)
    d.line([(256, 90), (410, 150), (390, 320), (256, 430), (122, 320), (102, 150), (256, 90)], fill="#FFFFFF", width=8)
    d.text((170, 190), "API", font=font(72, True), fill="#FFFFFF")
    d.text((135, 270), "FUZZ", font=font(64, True), fill="#FFFFFF")
    d.text((165, 350), "LAB", font=font(44, True), fill="#BFD7F5")
    img.save(OUT / "logo.png", "PNG")


if __name__ == "__main__":
    for fn in (architecture, dfd_level0, dfd_level1, er_diagram, workflow, lifecycle,
               gantt, use_case, sequence, activity, logo):
        fn()
    print(f"generated {len(list(OUT.glob('*.png')))} PNG files in {OUT}")
