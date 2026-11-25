"""Builds the viva presentation (16:9), structured as BITS WILP asks.  python make_viva_deck.py"""
import os

from PIL import Image
from pptx import Presentation
from pptx.dml.color import RGBColor
from pptx.enum.shapes import MSO_SHAPE
from pptx.enum.text import PP_ALIGN, MSO_ANCHOR
from pptx.util import Inches, Pt

HERE = os.path.dirname(os.path.abspath(__file__))
FIG = os.path.join(HERE, "..", "report-figures")
OUT = os.path.join(HERE, "API_Security_Platform_Viva.pptx")

NAVY = RGBColor(0x1A, 0x23, 0x7E)
BLUE = RGBColor(0x15, 0x65, 0xC0)
LIGHT = RGBColor(0xE3, 0xF2, 0xFD)
GREY = RGBColor(0x45, 0x5A, 0x64)
WHITE = RGBColor(0xFF, 0xFF, 0xFF)
GREEN = RGBColor(0x2E, 0x7D, 0x32)
FONT = "Segoe UI"
W, H = Inches(13.333), Inches(7.5)

prs = Presentation()
prs.slide_width, prs.slide_height = W, H
BLANK = prs.slide_layouts[6]
slide_no = 0


def text(slide, x, y, w, h, value, size=18, bold=False, color=GREY, align=PP_ALIGN.LEFT, anchor=MSO_ANCHOR.TOP):
    box = slide.shapes.add_textbox(x, y, w, h)
    tf = box.text_frame
    tf.word_wrap = True
    tf.vertical_anchor = anchor
    lines = value if isinstance(value, list) else [value]
    for i, line in enumerate(lines):
        p = tf.paragraphs[0] if i == 0 else tf.add_paragraph()
        p.alignment = align
        run = p.add_run()
        run.text = line
        run.font.name, run.font.size, run.font.bold, run.font.color.rgb = FONT, Pt(size), bold, color
    return box


def rect(slide, x, y, w, h, fill, shape=MSO_SHAPE.RECTANGLE):
    s = slide.shapes.add_shape(shape, x, y, w, h)
    s.fill.solid()
    s.fill.fore_color.rgb = fill
    s.line.fill.background()
    s.shadow.inherit = False
    return s


def new_slide(title, notes="", section=""):
    global slide_no
    slide_no += 1
    s = prs.slides.add_slide(BLANK)
    rect(s, 0, 0, W, Inches(1.05), NAVY)
    text(s, Inches(0.5), Inches(0.12), Inches(11.5), Inches(0.85), title, size=28, bold=True, color=WHITE,
         anchor=MSO_ANCHOR.MIDDLE)
    rect(s, 0, Inches(1.05), W, Inches(0.06), BLUE)
    if section:
        text(s, Inches(9.3), Inches(0.12), Inches(3.8), Inches(0.85), section, size=13, bold=True,
             color=RGBColor(0xBB, 0xDE, 0xFB), align=PP_ALIGN.RIGHT, anchor=MSO_ANCHOR.MIDDLE)
    text(s, Inches(0.5), Inches(7.05), Inches(9), Inches(0.35),
         "Muskan Sabharwal · 2024TM93561 · API Security Testing Platform", size=10)
    text(s, Inches(12.0), Inches(7.05), Inches(0.9), Inches(0.35), str(slide_no), size=10, align=PP_ALIGN.RIGHT)
    if notes:
        s.notes_slide.notes_text_frame.text = notes
    return s


def bullets(slide, items, x=Inches(0.6), y=Inches(1.45), w=Inches(12.1), h=Inches(5.4), size=20):
    """Items may contain 'normal |bold| normal'."""
    box = slide.shapes.add_textbox(x, y, w, h)
    tf = box.text_frame
    tf.word_wrap = True
    for i, item in enumerate(items):
        p = tf.paragraphs[0] if i == 0 else tf.add_paragraph()
        p.space_after = Pt(10)
        b = p.add_run()
        b.text = "■  "
        b.font.size, b.font.color.rgb, b.font.name = Pt(size - 6), BLUE, FONT
        for j, part in enumerate(item.split("|")):
            if not part:
                continue
            r = p.add_run()
            r.text = part
            r.font.name, r.font.size = FONT, Pt(size)
            r.font.bold = j % 2 == 1
            r.font.color.rgb = NAVY if j % 2 == 1 else GREY
    return box


def picture(slide, name, x, y, max_w, max_h):
    path = os.path.join(FIG, name)
    iw, ih = Image.open(path).size
    scale = min(max_w / iw, max_h / ih)
    w, h = int(iw * scale), int(ih * scale)
    pic = slide.shapes.add_picture(path, x + (max_w - w) // 2, y + (max_h - h) // 2, w, h)
    pic.line.color.rgb = RGBColor(0xCF, 0xD8, 0xDC)
    return pic


def stat(slide, x, y, value, label, color=NAVY, w=Inches(2.85)):
    rect(slide, x, y, w, Inches(1.45), LIGHT, MSO_SHAPE.ROUNDED_RECTANGLE)
    text(slide, x, y + Inches(0.08), w, Inches(0.8), value, size=34, bold=True, color=color, align=PP_ALIGN.CENTER)
    text(slide, x, y + Inches(0.88), w, Inches(0.5), label, size=13, align=PP_ALIGN.CENTER)



def card(slide, x, y, w, h, title, body, size=14):
    rect(slide, x, y, w, h, LIGHT, MSO_SHAPE.ROUNDED_RECTANGLE)
    text(slide, x + Inches(0.15), y + Inches(0.1), w - Inches(0.3), Inches(0.5), title, size=17, bold=True, color=NAVY)
    lines = ["• " + b for b in body] if isinstance(body, list) else body
    text(slide, x + Inches(0.15), y + Inches(0.6), w - Inches(0.3), h - Inches(0.7), lines, size=size)


SECTIONS = ["Introduction", "Literature Review", "Research Methodology", "Data Collection",
            "Calculations / Results", "Conclusion", "Demo", "Feedback & Learnings"]

# 1 Title
s = prs.slides.add_slide(BLANK)
slide_no += 1
rect(s, 0, 0, W, H, NAVY)
rect(s, 0, Inches(5.1), W, Inches(0.08), BLUE)
text(s, Inches(0.8), Inches(1.0), Inches(11.7), Inches(2.4),
     ["Cloud-Based Automated API Security Testing", "and Vulnerability Detection Platform"],
     size=38, bold=True, color=WHITE)
text(s, Inches(0.8), Inches(3.25), Inches(11.7), Inches(0.6), "using OWASP API Security Standards",
     size=24, color=RGBColor(0xBB, 0xDE, 0xFB))
text(s, Inches(0.8), Inches(4.1), Inches(11.7), Inches(0.6),
     "Final Semester Viva · M.Tech. Software Engineering · SE ZG628T Dissertation · BITS Pilani WILP",
     size=16, color=WHITE)
text(s, Inches(0.8), Inches(5.45), Inches(6), Inches(1.4),
     ["Muskan Sabharwal", "BITS ID 2024TM93561 · Thales, Bangalore"], size=18, color=WHITE)
text(s, Inches(7.0), Inches(5.45), Inches(5.6), Inches(1.4),
     ["Supervisor: Vishal (Microsoft, Bangalore)", "Additional Examiner: Abhishek Singh (Thales, Bangalore)"],
     size=15, color=WHITE, align=PP_ALIGN.RIGHT)
s.notes_slide.notes_text_frame.text = (
    "One line: a cloud platform that reads an API's OpenAPI file, automatically tests the running API for OWASP "
    "security weaknesses on every build, and tells developers exactly what to fix.")

# 2 Agenda
s = new_slide("Agenda", "Follows the structure requested for the viva.")
for i, name in enumerate(SECTIONS):
    x, y = Inches(0.8) + (i % 2) * Inches(6.1), Inches(1.5) + (i // 2) * Inches(1.3)
    rect(s, x, y, Inches(0.9), Inches(0.9), BLUE, MSO_SHAPE.OVAL)
    text(s, x, y, Inches(0.9), Inches(0.9), str(i + 1), size=24, bold=True, color=WHITE, align=PP_ALIGN.CENTER,
         anchor=MSO_ANCHOR.MIDDLE)
    text(s, x + Inches(1.1), y, Inches(4.8), Inches(0.9), name, size=24, bold=True, color=NAVY,
         anchor=MSO_ANCHOR.MIDDLE)

# 3 Introduction – problem
sec = "1 · Introduction"
s = new_slide("Introduction: the problem", "APIs connect apps to data; one mistake exposes everything. "
              "Security testing is usually manual and late. My goal: make it automatic and part of every build.",
              sec)
bullets(s, [
    "APIs power almost every app – they give |direct access to business data|",
    "Most API attacks follow the |OWASP API Security Top 10| (e.g. reading another user's data by changing an ID)",
    "Security testing is usually |manual, expensive and done late| – after release",
    "Developers get long reports that are |hard to act on|",
], w=Inches(7.4), size=19)
rect(s, Inches(8.4), Inches(1.6), Inches(4.4), Inches(4.9), LIGHT, MSO_SHAPE.ROUNDED_RECTANGLE)
text(s, Inches(8.65), Inches(1.8), Inches(3.9), Inches(0.6), "My solution", size=22, bold=True, color=NAVY)
text(s, Inches(8.65), Inches(2.5), Inches(3.9), Inches(3.9),
     ["A cloud platform that:", "", "• reads the API's OpenAPI file", "• creates security tests automatically",
      "• runs on every Jenkins build", "• stops risky releases", "• explains how to fix each issue",
      "• serves many teams safely"], size=17)

# 4 Objectives
s = new_slide("Objectives", "Seven objectives, all achieved. Evidence on the results slides.", sec)
rows = [("O1", "Study OWASP, NIST and existing tools; find the gaps"),
        ("O2", "Generate security tests automatically from OpenAPI 3 / Swagger 2"),
        ("O3", "Build detectors for OWASP API1, API2, API3, API4 and API8"),
        ("O4", "Web dashboard + PDF / HTML / JSON / JUnit reports"),
        ("O5", "Jenkins integration with an automatic pass/fail quality gate"),
        ("O6", "Deploy on Microsoft Azure; support many organizations securely"),
        ("O7", "Measure accuracy: precision ≥ 0.90, recall ≥ 0.75")]
for i, (k, v) in enumerate(rows):
    y = Inches(1.45) + i * Inches(0.75)
    rect(s, Inches(0.7), y, Inches(0.9), Inches(0.6), BLUE, MSO_SHAPE.ROUNDED_RECTANGLE)
    text(s, Inches(0.7), y, Inches(0.9), Inches(0.6), k, size=18, bold=True, color=WHITE, align=PP_ALIGN.CENTER,
         anchor=MSO_ANCHOR.MIDDLE)
    text(s, Inches(1.8), y, Inches(9.4), Inches(0.6), v, size=19, anchor=MSO_ANCHOR.MIDDLE)
    text(s, Inches(11.2), y, Inches(1.6), Inches(0.6), "✔ Achieved", size=14, bold=True, color=GREEN,
         anchor=MSO_ANCHOR.MIDDLE)

# 5 Literature – sources
sec = "2 · Literature Review"
s = new_slide("Literature review: what already exists",
              "Standards tell us WHAT to test; research tools find crashes, not security issues; commercial tools "
              "are manual, generic or paid.", sec)
card(s, Inches(0.5), Inches(1.4), Inches(4.0), Inches(2.6), "Standards",
     ["OWASP API Security Top 10 (2019, 2023)", "NIST SP 800-115 (security testing)", "OWASP Web Security Testing Guide"],
     size=17)
card(s, Inches(4.65), Inches(1.4), Inches(4.0), Inches(2.6), "Research",
     ["RESTler (Microsoft), EvoMaster", "Generate API requests from specs", "Good at crashes, weak at security checks"],
     size=17)
card(s, Inches(8.8), Inches(1.4), Inches(4.0), Inches(2.6), "Tools (8 compared)",
     ["Burp Suite, OWASP ZAP, Postman, SoapUI", "Acunetix, Checkmarx, 42Crunch, StackHawk"], size=17)
text(s, Inches(0.5), Inches(4.3), Inches(12.3), Inches(0.5), "Gaps found", size=22, bold=True, color=NAVY)
gaps = [("Automation", "Tests not created from the API spec"), ("CI/CD", "No built-in pass/fail gate for builds"),
        ("Reporting", "Reports not developer-friendly"), ("Access & cost", "Manual, desktop-only or paid")]
for i, (g, d) in enumerate(gaps):
    x = Inches(0.5) + i * Inches(3.1)
    rect(s, x, Inches(4.9), Inches(2.95), Inches(1.8), NAVY, MSO_SHAPE.ROUNDED_RECTANGLE)
    text(s, x + Inches(0.15), Inches(5.0), Inches(2.65), Inches(0.5), g, size=18, bold=True, color=WHITE)
    text(s, x + Inches(0.15), Inches(5.55), Inches(2.65), Inches(1.1), d, size=15, color=WHITE)

# 6 Literature – comparison
s = new_slide("Comparison with existing tools",
              "Others are manual, generic web scanners, or paid. Ours is automatic, API-focused, built into Jenkins "
              "and free to host.", sec)
hdr = ["Tool", "Type", "Automatic in CI", "API-specific checks", "Free / self-host"]
data = [("Burp Suite", "Manual expert tool", "✗", "Partly", "✗"),
        ("OWASP ZAP", "Web scanner", "✔", "✗", "✔"),
        ("Postman", "API testing", "Partly", "Scripted by hand", "Partly"),
        ("42Crunch", "API security", "✔", "✔ (spec audit)", "✗"),
        ("StackHawk", "Dev scanner (ZAP)", "✔", "Partly", "✗"),
        ("This project", "API security platform", "✔", "✔ (6 detectors)", "✔")]
tbl = s.shapes.add_table(len(data) + 1, len(hdr), Inches(0.6), Inches(1.5), Inches(12.1), Inches(4.6)).table
for c, h in enumerate(hdr):
    cell = tbl.cell(0, c); cell.text = h
    cell.fill.solid(); cell.fill.fore_color.rgb = NAVY
    r = cell.text_frame.paragraphs[0].runs[0]; r.font.size, r.font.bold, r.font.color.rgb, r.font.name = Pt(16), True, WHITE, FONT
for i, row in enumerate(data, start=1):
    for c, v in enumerate(row):
        cell = tbl.cell(i, c); cell.text = v
        cell.fill.solid(); cell.fill.fore_color.rgb = LIGHT if i == len(data) else WHITE
        r = cell.text_frame.paragraphs[0].runs[0]
        r.font.size, r.font.name = Pt(15), FONT
        r.font.bold = i == len(data)
        r.font.color.rgb = NAVY if i == len(data) else GREY
text(s, Inches(0.6), Inches(6.3), Inches(12.1), Inches(0.6),
     "Unique mix: spec-driven tests + API-specific checks + Jenkins quality gate + multi-tenant cloud + verified targets.",
     size=15, bold=True, color=NAVY)

# 7 Methodology – approach
sec = "3 · Research Methodology"
s = new_slide("Research methodology: approach",
              "Design-and-build research: study, design, build, evaluate, improve. Each cycle was checked against "
              "a test API with known answers.", sec)
steps = [("1. Study", "OWASP Top 10, NIST, papers, 8 tools → gaps"),
         ("2. Design", "Architecture, detectors, data model, cloud setup"),
         ("3. Build", "Backend, dashboard, detectors, Jenkins, Azure"),
         ("4. Evaluate", "Benchmark with known vulnerabilities, live Azure runs"),
         ("5. Improve", "Fix false alarms, add checks, re-measure")]
for i, (t, d) in enumerate(steps):
    x = Inches(0.4) + i * Inches(2.55)
    rect(s, x, Inches(1.5), Inches(2.35), Inches(2.3), NAVY if i % 2 == 0 else BLUE, MSO_SHAPE.ROUNDED_RECTANGLE)
    text(s, x + Inches(0.1), Inches(1.6), Inches(2.15), Inches(0.5), t, size=19, bold=True, color=WHITE,
         align=PP_ALIGN.CENTER)
    text(s, x + Inches(0.1), Inches(2.2), Inches(2.15), Inches(1.5), d, size=14, color=WHITE, align=PP_ALIGN.CENTER)
picture(s, "fig_gantt.png", Inches(0.5), Inches(4.0), Inches(12.3), Inches(2.95))

# 8 Methodology – architecture
s = new_slide("System design and architecture", "Seven layers; same container images on the laptop and in Azure.", sec)
picture(s, "fig_architecture_layers.png", Inches(0.5), Inches(1.3), Inches(8.2), Inches(5.6))
bullets(s, ["Python 3.12 · FastAPI backend", "React 18 dashboard", "PostgreSQL database",
            "6 security detectors", "PDF, HTML, JSON, JUnit reports", "Containers (Podman locally)"],
        x=Inches(9.0), y=Inches(1.6), w=Inches(4.0), size=17)

# 9 Methodology – how a scan works
s = new_slide("How a scan works", "Same steps whether started from the dashboard, Jenkins, a webhook or the CLI. "
              "Tests are fixed templates applied to every endpoint in the YAML.", sec)
picture(s, "fig_scan_flow.png", Inches(0.4), Inches(1.35), Inches(12.5), Inches(2.9))
det = [("API1 · BOLA", "Change the ID → see someone else's data?"),
       ("API2 · Auth", "Missing / fake / unsigned token accepted?"),
       ("API3 · Data", "Passwords, SSN, cards in answers? Mass assignment?"),
       ("API4 · Limits", "No rate limit, page-size or body-size limit?"),
       ("API8 · Misconfig", "Open CORS, missing headers, debug data?"),
       ("API8 · Injection", "SQL / NoSQL / command injection?")]
for i, (n, d) in enumerate(det):
    x, y = Inches(0.5) + (i % 3) * Inches(4.15), Inches(4.45) + (i // 3) * Inches(1.25)
    rect(s, x, y, Inches(4.0), Inches(1.1), LIGHT, MSO_SHAPE.ROUNDED_RECTANGLE)
    text(s, x + Inches(0.15), y + Inches(0.05), Inches(3.7), Inches(0.45), n, size=16, bold=True, color=NAVY)
    text(s, x + Inches(0.15), y + Inches(0.5), Inches(3.7), Inches(0.6), d, size=13)

# 10 Methodology – cloud & CI/CD
s = new_slide("Cloud deployment and CI/CD",
              "Everything on Azure is created by Terraform. Jenkins logs in with a managed identity (no passwords). "
              "Every push: build → deploy → scan → pass/fail.", sec)
picture(s, "fig_azure_deployment.png", Inches(0.4), Inches(1.3), Inches(6.3), Inches(3.9))
picture(s, "fig_cicd_pipelines.png", Inches(6.9), Inches(1.3), Inches(6.0), Inches(3.9))
bullets(s, ["Azure Container Apps, Container Registry, PostgreSQL – all created with |Terraform|",
            "Jenkins logs in with a |Managed Identity| – no stored passwords",
            "Serious findings → Jenkins build |UNSTABLE|; findings shown as Jenkins test results"],
        y=Inches(5.35), h=Inches(1.6), size=16)

# 11 Data collection
sec = "4 · Data Collection"
s = new_slide("Data collection", "Ground truth was written by reading the test API's source code, so every "
              "scanner answer can be marked right or wrong.", sec)
card(s, Inches(0.5), Inches(1.4), Inches(6.0), Inches(2.6), "Test API with known answers",
     ["Small API written with intentional vulnerabilities", "10 endpoints, incl. 1 correctly secured 'control'",
      "31 labelled vulnerabilities (ground truth file)"], size=19)
card(s, Inches(6.8), Inches(1.4), Inches(6.0), Inches(2.6), "How scans were run",
     ["2 scenarios: one test user, two test users", "3 repeated runs each – results identical",
      "Also live scans on Azure via Jenkins"], size=19)
card(s, Inches(0.5), Inches(4.2), Inches(6.0), Inches(2.6), "What was recorded",
     ["Every finding: category, endpoint, severity, evidence", "Requests sent, scan time, report time",
      "Before / after fixing the test API"], size=19)
card(s, Inches(6.8), Inches(4.2), Inches(6.0), Inches(2.6), "How it was scored",
     ["Compared per (OWASP category, method, endpoint)", "TP = found real issue · FP = false alarm",
      "FN = real issue missed"], size=19)

# 12 Calculations
sec = "5 · Calculations / Results"
s = new_slide("Calculations: precision, recall, F1",
              "29 alarms, 28 correct. 31 real issues, 28 found. Precision 28/29, recall 28/31.", sec)
stat(s, Inches(0.5), Inches(1.4), "28", "True positives (correct)", GREEN)
stat(s, Inches(3.55), Inches(1.4), "1", "False positive (false alarm)")
stat(s, Inches(6.6), Inches(1.4), "3", "False negatives (missed)")
stat(s, Inches(9.65), Inches(1.4), "31", "Real vulnerabilities")
rect(s, Inches(0.5), Inches(3.3), Inches(12.3), Inches(3.3), RGBColor(0x26, 0x32, 0x38), MSO_SHAPE.ROUNDED_RECTANGLE)
text(s, Inches(0.9), Inches(3.55), Inches(11.5), Inches(3.0), [
    "Precision = TP / (TP + FP) = 28 / 29 = 0.966  → its alarms are right 97% of the time",
    "",
    "Recall = TP / (TP + FN) = 28 / 31 = 0.903  → it finds 90% of the real problems",
    "",
    "F1 = 2 × P × R / (P + R) = 2 × 0.966 × 0.903 / 1.869 = 0.933  → overall score",
], size=21, color=RGBColor(0xC8, 0xE6, 0xC9))

# 13 Results – per category
s = new_slide("Results: detection quality per category",
              "Targets met. The one false alarm is /status (intentionally public). The 3 misses need knowledge of "
              "the app (fake admin header, weak login design).", sec)
stat(s, Inches(0.5), Inches(1.4), "0.966", "Precision (target ≥ 0.90)", GREEN)
stat(s, Inches(3.55), Inches(1.4), "0.903", "Recall (target ≥ 0.75)", GREEN)
stat(s, Inches(6.6), Inches(1.4), "0.933", "F1 score")
stat(s, Inches(9.65), Inches(1.4), "~5 s", "Scan: 10 endpoints, ~370 requests")
picture(s, "fig_benchmark.png", Inches(0.4), Inches(3.05), Inches(8.0), Inches(3.85))
bullets(s, ["Secure control endpoint: |0 findings|", "Same result in every run", "Reports in < 1 second",
            "153 backend + 19 frontend tests before every deploy"],
        x=Inches(8.7), y=Inches(3.2), w=Inches(4.3), size=16)

# 14 Results – remediation
s = new_slide("Results: fixing and rescanning on Azure",
              "Fixed SQL injection, data exposure and BOLA in the test API, pushed; Jenkins redeployed and rescanned "
              "automatically. Comparison: 17 fixed, 0 new.", sec)
picture(s, "fig_before_after.png", Inches(0.4), Inches(1.3), Inches(6.2), Inches(3.4))
picture(s, "ui_results_after.png", Inches(6.9), Inches(1.3), Inches(6.0), Inches(3.4))
stat(s, Inches(0.5), Inches(5.0), "32 → 15", "Total findings", GREEN, w=Inches(2.95))
stat(s, Inches(3.6), Inches(5.0), "5 → 0", "Critical findings", GREEN, w=Inches(2.95))
text(s, Inches(6.9), Inches(4.95), Inches(6.0), Inches(1.9),
     ["Scan comparison (History tab):", "Security IMPROVED – 17 fixed, 0 new",
      "Developers see the effect of their fix on the next build"], size=15, color=NAVY)

# 15 Results – OWASP coverage
s = new_slide("Results: OWASP API Top 10 (2023) coverage",
              "5 of 10 categories with all their main black-box checks. API6 and API10 need human/business knowledge; "
              "API5, API7, API9 are future work.", sec)
cats = [("API1", "Broken Object Level Authorization", "full"), ("API2", "Broken Authentication", "full"),
        ("API3", "Object Property Level Auth.", "full"), ("API4", "Unrestricted Resource Consumption", "full"),
        ("API5", "Broken Function Level Authorization", "no"), ("API6", "Sensitive Business Flows", "no"),
        ("API7", "Server Side Request Forgery", "no"), ("API8", "Security Misconfiguration", "full"),
        ("API9", "Improper Inventory Management", "no"), ("API10", "Unsafe Consumption of APIs", "no")]
cmap = {"full": (GREEN, "Covered"), "no": (RGBColor(0x90, 0xA4, 0xAE), "Future work")}
for i, (cid, name, cov) in enumerate(cats):
    x, y = Inches(0.6) + (i % 2) * Inches(6.2), Inches(1.4) + (i // 2) * Inches(0.95)
    c, label = cmap[cov]
    rect(s, x, y, Inches(1.1), Inches(0.75), c, MSO_SHAPE.ROUNDED_RECTANGLE)
    text(s, x, y, Inches(1.1), Inches(0.75), cid, size=16, bold=True, color=WHITE, align=PP_ALIGN.CENTER,
         anchor=MSO_ANCHOR.MIDDLE)
    text(s, x + Inches(1.2), y, Inches(3.5), Inches(0.75), name, size=15, anchor=MSO_ANCHOR.MIDDLE)
    text(s, x + Inches(4.7), y, Inches(1.4), Inches(0.75), label, size=13, bold=True, color=c,
         anchor=MSO_ANCHOR.MIDDLE)
text(s, Inches(0.6), Inches(6.2), Inches(12), Inches(0.7),
     "Covered = all main checks that can be tested from outside the API (black-box). Injection is reported under "
     "API8 with CWE-89/943/78.", size=14)

# 16 Conclusion
sec = "6 · Conclusion"
s = new_slide("Conclusion", "All objectives met. Be honest about limitations.", sec)
text(s, Inches(0.6), Inches(1.4), Inches(6), Inches(0.6), "What was achieved", size=22, bold=True, color=NAVY)
bullets(s, ["Security tests generated automatically from the API spec",
            "6 detectors covering 5 OWASP categories", "Build → deploy → scan with a pass/fail gate in Jenkins",
            "Live on Azure; many organizations, safely separated",
            "Precision 0.966 · Recall 0.903 · F1 0.933"],
        y=Inches(2.0), w=Inches(6.0), size=17)
text(s, Inches(6.9), Inches(1.4), Inches(6), Inches(0.6), "Limitations", size=22, bold=True, color=NAVY)
bullets(s, ["Tested on one small API I wrote", "5 of 10 OWASP categories", "No business-logic testing",
            "Needs an OpenAPI file (no GraphQL)", "Supports, does not replace, a human pentest"],
        x=Inches(6.9), y=Inches(2.0), w=Inches(6.0), size=17)

# 17 Future work
s = new_slide("Future work", "Next steps in priority order.", sec)
fw = [("More OWASP checks", "API5 (admin functions) and API7 (SSRF)"),
      ("Multi-step tests", "Create → read → update → delete chains"),
      ("Smarter ranking", "Machine learning to reduce false alarms"),
      ("More API types", "GraphQL; discover APIs from traffic"),
      ("Team tools", "Jira / GitHub issues, Slack alerts, SSO"),
      ("Wider evaluation", "Public test APIs: OWASP crAPI, VAmPI")]
for i, (t, d) in enumerate(fw):
    card(s, Inches(0.5) + (i % 3) * Inches(4.15), Inches(1.5) + (i // 3) * Inches(2.7), Inches(4.0), Inches(2.4),
         t, d, size=19)

# 18 Demo
sec = "7 · Demo"
s = new_slide("Live demo", "Keep it to 5 minutes. Have the dashboard logged in and a scan already completed as backup.",
              sec)
demo = ["|Dashboard → New Scan|: upload openapi.yaml, target http://vulnerable-api, two test tokens, start",
        "|Results|: severity counts, open a finding → evidence and how to fix",
        "|Mark as false positive| on a finding → counts update",
        "|History|: compare scans before and after a fix",
        "|Jenkins|: push → build → deploy → scan → UNSTABLE with test results",
        "|Projects|: organization, roles, API key, verified target"]
bullets(s, demo, w=Inches(8.2), size=18)
picture(s, "ui_new_scan.png", Inches(9.0), Inches(1.5), Inches(4.0), Inches(5.3))

# 19 Feedback & learnings
sec = "8 · Feedback & Learnings"
s = new_slide("Changes after feedback and key learnings",
              "Mention feedback changes first, then 2 learnings as short stories: I didn't know X, I did Y, now I "
              "understand Z.", sec)
text(s, Inches(0.6), Inches(1.4), Inches(6), Inches(0.6), "Changes made", size=22, bold=True, color=NAVY)
bullets(s, ["Estimated accuracy replaced by a |measured benchmark|",
            "API3, API4, API8 upgraded from 'partly' to |full main checks|",
            "|Mark as false positive| button added",
            "Report and slides aligned with the 2023 OWASP list"],
        y=Inches(2.0), w=Inches(6.0), size=16)
text(s, Inches(6.9), Inches(1.4), Inches(6), Inches(0.6), "What I learned", size=22, bold=True, color=NAVY)
bullets(s, ["Azure cloud services – learned from zero, one service at a time",
            "Infrastructure as code with Terraform", "CI/CD with Jenkins in the cloud",
            "Thinking like an attacker (OWASP)", "Trust matters more than finding everything"],
        x=Inches(6.9), y=Inches(2.0), w=Inches(6.0), size=16)

# 20 Thank you
s = prs.slides.add_slide(BLANK)
slide_no += 1
rect(s, 0, 0, W, H, NAVY)
text(s, 0, Inches(2.6), W, Inches(1.2), "Thank you", size=54, bold=True, color=WHITE, align=PP_ALIGN.CENTER)
text(s, 0, Inches(3.9), W, Inches(0.8), "Questions?", size=30, color=RGBColor(0xBB, 0xDE, 0xFB), align=PP_ALIGN.CENTER)
text(s, 0, Inches(5.6), W, Inches(0.6), "Muskan Sabharwal · 2024TM93561 · BITS Pilani WILP", size=16, color=WHITE,
     align=PP_ALIGN.CENTER)

prs.save(OUT)
print("saved", OUT, "slides:", len(prs.slides))
