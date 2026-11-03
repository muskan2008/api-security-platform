"""Builds the dissertation presentation (16:9) from docs/report-figures.  python make_deck.py"""
import os

from PIL import Image
from pptx import Presentation
from pptx.dml.color import RGBColor
from pptx.enum.shapes import MSO_SHAPE
from pptx.enum.text import PP_ALIGN, MSO_ANCHOR
from pptx.util import Inches, Pt

HERE = os.path.dirname(os.path.abspath(__file__))
FIG = os.path.join(HERE, "..", "report-figures")
OUT = os.path.join(HERE, "API_Security_Platform_Presentation.pptx")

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


def new_slide(title, notes=""):
    global slide_no
    slide_no += 1
    s = prs.slides.add_slide(BLANK)
    rect(s, 0, 0, W, Inches(1.05), NAVY)
    text(s, Inches(0.5), Inches(0.12), Inches(11.5), Inches(0.85), title, size=28, bold=True, color=WHITE,
         anchor=MSO_ANCHOR.MIDDLE)
    rect(s, 0, Inches(1.05), W, Inches(0.06), BLUE)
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


# 1 Title
s = prs.slides.add_slide(BLANK)
slide_no += 1
rect(s, 0, 0, W, H, NAVY)
rect(s, 0, Inches(5.1), W, Inches(0.08), BLUE)
text(s, Inches(0.8), Inches(1.1), Inches(11.7), Inches(2.4),
     ["Cloud-Based Automated API Security Testing", "and Vulnerability Detection Platform"],
     size=38, bold=True, color=WHITE)
text(s, Inches(0.8), Inches(3.35), Inches(11.7), Inches(0.6), "using OWASP API Security Standards",
     size=24, color=RGBColor(0xBB, 0xDE, 0xFB))
text(s, Inches(0.8), Inches(4.2), Inches(11.7), Inches(0.6),
     "M.Tech. Software Engineering · SE ZG628T Dissertation · BITS Pilani WILP", size=16, color=WHITE)
text(s, Inches(0.8), Inches(5.45), Inches(6), Inches(1.4),
     ["Muskan Sabharwal", "BITS ID 2024TM93561 · Thales, Bangalore"], size=18, color=WHITE)
text(s, Inches(7.0), Inches(5.45), Inches(5.6), Inches(1.4),
     ["Supervisor: Vishal (Microsoft, Bangalore)", "Additional Examiner: Abhishek Singh (Thales, Bangalore)"],
     size=15, color=WHITE, align=PP_ALIGN.RIGHT)
s.notes_slide.notes_text_frame.text = (
    "Introduce yourself and the idea in one line: a cloud platform that reads an API's OpenAPI file, tests the "
    "deployed API with OWASP-aligned checks on every build, and tells developers what to fix.")

# 2 Problem
s = new_slide("The problem", "APIs expose objects directly; the OWASP API Top 10 lists the common failures. "
              "Testing is manual, late and outside the pipeline. Goal: automate it from the spec, on every build.")
bullets(s, [
    "APIs expose business data directly — every endpoint must get authorization, authentication, "
    "data minimization, rate limits and input handling right",
    "Most API breaches follow the |OWASP API Security Top 10|",
    "Security testing is still |manual, late and outside CI/CD|",
    "Generic scanners ignore the API specification; reports are hard for developers to act on",
], w=Inches(7.4))
rect(s, Inches(8.4), Inches(1.6), Inches(4.4), Inches(4.9), LIGHT, MSO_SHAPE.ROUNDED_RECTANGLE)
text(s, Inches(8.65), Inches(1.8), Inches(3.9), Inches(0.6), "Goal", size=22, bold=True, color=NAVY)
text(s, Inches(8.65), Inches(2.5), Inches(3.9), Inches(3.9),
     ["Automated, specification-driven API security testing that:", "",
      "• runs on every build", "• stops risky releases", "• gives actionable reports",
      "• serves many teams from the cloud", "• only scans systems you own"], size=17)

# 3 Objectives
s = new_slide("Objectives", "Seven SMART objectives; all achieved — evidence on the results slides.")
rows = [("O1", "Review OWASP, NIST and 8 tools; identify gaps"),
        ("O2", "Generate security tests from OpenAPI 3 / Swagger 2"),
        ("O3", "Five detectors: BOLA, Auth, Data exposure, Rate limiting, Injection"),
        ("O4", "Dashboard + PDF / HTML / JSON / JUnit reports"),
        ("O5", "Jenkins integration with automatic quality gate"),
        ("O6", "Deploy on Microsoft Azure; multi-tenant and secure"),
        ("O7", "Measure accuracy: precision ≥ 0.90, recall ≥ 0.75")]
for i, (k, v) in enumerate(rows):
    y = Inches(1.45) + i * Inches(0.75)
    rect(s, Inches(0.7), y, Inches(0.9), Inches(0.6), BLUE, MSO_SHAPE.ROUNDED_RECTANGLE)
    text(s, Inches(0.7), y, Inches(0.9), Inches(0.6), k, size=18, bold=True, color=WHITE, align=PP_ALIGN.CENTER,
         anchor=MSO_ANCHOR.MIDDLE)
    text(s, Inches(1.8), y, Inches(9.4), Inches(0.6), v, size=19, anchor=MSO_ANCHOR.MIDDLE)
    text(s, Inches(11.2), y, Inches(1.6), Inches(0.6), "✔ Achieved", size=14, bold=True, color=GREEN,
         anchor=MSO_ANCHOR.MIDDLE)

# 4 Literature
s = new_slide("Literature review and research gaps",
              "OWASP API Top 10 2023 and NIST SP 800-115 as baseline. RESTler and EvoMaster target crashes, not "
              "security oracles. Eight tools compared; four gaps.")
bullets(s, [
    "Standards: |OWASP API Security Top 10 (2019, 2023)|, NIST SP 800-115, OWASP WSTG",
    "Research: RESTler, EvoMaster — strong at finding crashes, weak security-specific checks",
    "Tools: Burp Suite, OWASP ZAP, Postman, SoapUI, Acunetix, Checkmarx, 42Crunch, StackHawk",
], h=Inches(2.5), size=18)
gaps = [("Automation", "Tests derived directly from the API specification"),
        ("CI/CD", "Native quality gate and JUnit results"),
        ("Reporting", "Endpoint, OWASP, CWE, evidence, fix"),
        ("Cloud access", "Hosted, multi-tenant service")]
for i, (g, d) in enumerate(gaps):
    x = Inches(0.6) + i * Inches(3.1)
    rect(s, x, Inches(4.2), Inches(2.9), Inches(2.4), LIGHT, MSO_SHAPE.ROUNDED_RECTANGLE)
    text(s, x + Inches(0.15), Inches(4.35), Inches(2.6), Inches(0.6), f"{g} gap", size=19, bold=True, color=NAVY)
    text(s, x + Inches(0.15), Inches(5.0), Inches(2.6), Inches(1.5), d, size=15)

# 5 Scope
s = new_slide("Scope: OWASP API Security Top 10 (2023)",
              "Five of ten categories, three partly. Injection was API8 in 2019; in 2023 API8 is Security "
              "Misconfiguration — we name CWEs so coverage is not overstated.")
cats = [("API1", "Broken Object Level Authorization", "full"), ("API2", "Broken Authentication", "full"),
        ("API3", "Broken Object Property Level Auth.", "part"), ("API4", "Unrestricted Resource Consumption", "part"),
        ("API5", "Broken Function Level Authorization", "no"), ("API6", "Sensitive Business Flows", "no"),
        ("API7", "Server Side Request Forgery", "no"), ("API8", "Security Misconfiguration", "part"),
        ("API9", "Improper Inventory Management", "no"), ("API10", "Unsafe Consumption of APIs", "no")]
cmap = {"full": (GREEN, "Covered"), "part": (BLUE, "Partly"), "no": (RGBColor(0x90, 0xA4, 0xAE), "Future work")}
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
     "Injection (SQL / NoSQL / OS command, CWE-89/943/78) was API8 in the 2019 list; findings keep the API8 label. "
     "Out of scope: GraphQL, APIs without a specification, business logic.", size=14)

# 6 Architecture
s = new_slide("System architecture", "Seven layers; same container images locally (Podman) and in Azure.")
picture(s, "fig_architecture_layers.png", Inches(0.5), Inches(1.3), Inches(8.2), Inches(5.6))
bullets(s, ["Python 3.12 · FastAPI", "React 18 · Material-UI", "PostgreSQL 16 · Alembic",
            "PDF, HTML, JSON, JUnit reports", "Podman (OCI) containers", "~50 REST operations"],
        x=Inches(9.0), y=Inches(1.6), w=Inches(4.0), size=17)

# 7 Azure
s = new_slide("Cloud deployment on Microsoft Azure",
              "Everything is Terraform. Jenkins signs in with a managed identity — no stored cloud secrets. "
              "The vulnerable test API is internal only.")
picture(s, "fig_azure_deployment.png", Inches(0.4), Inches(1.3), Inches(8.6), Inches(5.6))
bullets(s, ["Azure Container Apps: platform, test API, Jenkins", "Container Registry builds the images",
            "Azure Database for PostgreSQL", "|Terraform| infrastructure as code",
            "|Managed identity|: no stored cloud passwords"],
        x=Inches(9.2), y=Inches(1.6), w=Inches(3.9), size=16)

# 8 Scan workflow
s = new_slide("How a scan works", "Same seven steps from the dashboard, a webhook or Jenkins.")
picture(s, "fig_scan_flow.png", Inches(0.4), Inches(1.4), Inches(12.5), Inches(3.3))
bullets(s, ["Input: OpenAPI/Swagger file + target URL (dashboard, Jenkins, webhook or CLI)",
            "Authorize: allow-list + |verified target| + monthly quota",
            "Execute: async probes, concurrency 5, 30 s timeouts → normalized findings (OWASP, CWE, evidence, fix)"],
        y=Inches(4.9), h=Inches(2.0), size=16)

# 9 Detectors
s = new_slide("The five detectors", "Each detector has an explicit security check. Injection compares with a "
              "benign baseline — the main reason for few false positives.")
det = [("BOLA · API1", "Object returned without auth · changed ID returns another object · user B reads user A's object", "CWE-306/639"),
       ("Authentication · API2", "Missing/invalid token accepted · unsigned JWT (alg=none) · bypass headers · weak credentials", "CWE-287/347"),
       ("Data exposure · API3", "Passwords, SSNs, cards, keys, personal data, verbose errors — evidence redacted", "CWE-200/359"),
       ("Rate limiting · API4", "Burst of 20 requests never throttled · no rate-limit headers", "CWE-770"),
       ("Injection · API8 label", "SQL, NoSQL, OS command — compared with a benign baseline response", "CWE-89/943/78")]
for i, (n, d, c) in enumerate(det):
    y = Inches(1.4) + i * Inches(1.08)
    rect(s, Inches(0.5), y, Inches(3.3), Inches(0.92), NAVY, MSO_SHAPE.ROUNDED_RECTANGLE)
    text(s, Inches(0.5), y, Inches(3.3), Inches(0.92), n, size=16, bold=True, color=WHITE, align=PP_ALIGN.CENTER,
         anchor=MSO_ANCHOR.MIDDLE)
    rect(s, Inches(3.9), y, Inches(9.0), Inches(0.92), LIGHT, MSO_SHAPE.ROUNDED_RECTANGLE)
    text(s, Inches(4.05), y, Inches(6.9), Inches(0.92), d, size=14, anchor=MSO_ANCHOR.MIDDLE)
    text(s, Inches(10.9), y, Inches(1.9), Inches(0.92), c, size=12, bold=True, color=BLUE, align=PP_ALIGN.RIGHT,
         anchor=MSO_ANCHOR.MIDDLE)

# 10 CI/CD
s = new_slide("CI/CD: build → deploy → scan on every push",
              "Two Jenkins pipelines. Developer project: build, deploy to test, scan, JUnit, gate. "
              "The platform itself: tests, terraform plan/apply, smoke test.")
picture(s, "fig_cicd_pipelines.png", Inches(0.4), Inches(1.3), Inches(7.6), Inches(3.4))
rect(s, Inches(8.2), Inches(1.35), Inches(4.75), Inches(3.3), RGBColor(0x26, 0x32, 0x38), MSO_SHAPE.ROUNDED_RECTANGLE)
text(s, Inches(8.4), Inches(1.5), Inches(4.4), Inches(3.1),
     ["Started by an SCM change", "[Deploy to test]", "Deployed: http://vulnerable-api", "[API Security Scan]",
      "Findings: 15 (crit 0, high 4)", "Quality gate: FAILED (high)", "Finished: UNSTABLE"],
     size=13, color=RGBColor(0xC8, 0xE6, 0xC9))
bullets(s, ["Project API key → upload OpenAPI → poll → result, JUnit XML and reports",
            "Findings ≥ threshold → build |UNSTABLE|; scan error → build |FAILED|",
            "Findings appear in Jenkins |Test Results| next to unit tests"],
        y=Inches(4.95), h=Inches(2.0), size=16)

# 11 Dashboard
s = new_slide("Web dashboard and reports", "Results with severity counts and evidence; downloads in four formats.")
picture(s, "ui_results_before.png", Inches(0.4), Inches(1.3), Inches(7.9), Inches(5.6))
picture(s, "report_pdf_p1.png", Inches(8.6), Inches(1.3), Inches(4.3), Inches(5.6))

# 12 Multi-tenancy
s = new_slide("Multi-tenancy and platform security",
              "Organizations, roles, projects. Keys shown once and hashed. Verified targets prevent scanning "
              "systems you don't own.")
picture(s, "ui_projects.png", Inches(0.4), Inches(1.25), Inches(5.6), Inches(5.7))
bullets(s, ["Organizations with roles: owner, admin, member, viewer",
            "Projects with their own quality-gate threshold",
            "Project API keys: shown once, |SHA-256 hashed|, revocable",
            "|Verified scan targets|: DNS TXT or HTTP file proves ownership",
            "JWT sessions, login throttling, evidence redaction, quotas"],
        x=Inches(6.3), y=Inches(1.5), w=Inches(6.7), size=17)

# 13 Results
s = new_slide("Results: measured detection quality",
              "23 labelled vulnerabilities, 9 endpoints, 3 runs, 2 scenarios, deterministic. One FP on the public "
              "/status endpoint; four FNs need application knowledge.")
stat(s, Inches(0.5), Inches(1.4), "0.950", "Precision (target ≥ 0.90)", GREEN)
stat(s, Inches(3.55), Inches(1.4), "0.826", "Recall (target ≥ 0.75)", GREEN)
stat(s, Inches(6.6), Inches(1.4), "0.884", "F1 score")
stat(s, Inches(9.65), Inches(1.4), "5–6 s", "Scan: 9 endpoints, ~290 requests")
picture(s, "fig_benchmark.png", Inches(0.4), Inches(3.05), Inches(8.0), Inches(3.85))
bullets(s, ["19 TP · 1 FP · 4 FN", "Secure control endpoint: |0 findings|", "Reports in < 1 s",
            "149 backend + 18 frontend tests, run before every deploy"],
        x=Inches(8.7), y=Inches(3.2), w=Inches(4.3), size=16)

# 14 Remediation
s = new_slide("Remediation cycle on Azure",
              "Fixed SQL injection, data exposure and BOLA in the test API and pushed; Jenkins redeployed and "
              "rescanned automatically: 17 fixed, 0 new.")
picture(s, "fig_before_after.png", Inches(0.4), Inches(1.3), Inches(6.2), Inches(3.4))
picture(s, "ui_results_after.png", Inches(6.9), Inches(1.3), Inches(6.0), Inches(3.4))
text(s, Inches(6.9), Inches(4.85), Inches(6.0), Inches(1.9), ["Scan comparison (History tab):", "Security IMPROVED: 0 new, 17 fixed, 15 unchanged", "Remaining 15 = flaws intentionally left; gate (high) still fails correctly"], size=15, color=NAVY)
stat(s, Inches(0.5), Inches(5.0), "32 → 15", "Total findings", GREEN, w=Inches(2.95))
stat(s, Inches(3.6), Inches(5.0), "5 → 0", "Critical findings", GREEN, w=Inches(2.95))

# 15 Conclusion
s = new_slide("Conclusion and future work",
              "All objectives met within scope. Limitations: one synthetic benchmark; 5 of 10 categories. Then questions.")
text(s, Inches(0.6), Inches(1.4), Inches(6), Inches(0.6), "Achieved", size=22, bold=True, color=NAVY)
bullets(s, ["Automated, spec-driven API security testing", "Five OWASP-aligned detectors, 4 report formats",
            "Build → deploy → scan with quality gate", "Live on Azure; multi-tenant and secure",
            "Precision 0.950 · Recall 0.826 · F1 0.884"],
        y=Inches(2.0), w=Inches(6.0), size=17)
text(s, Inches(6.9), Inches(1.4), Inches(6), Inches(0.6), "Future work", size=22, bold=True, color=NAVY)
bullets(s, ["API5 (function-level auth) and API7 (SSRF)", "Stateful CRUD test sequences",
            "ML-based finding prioritization", "GraphQL and API discovery", "Jira / GitHub Issues, SSO, audit logs"],
        x=Inches(6.9), y=Inches(2.0), w=Inches(6.0), size=17)
rect(s, Inches(0.6), Inches(5.9), Inches(12.1), Inches(0.85), NAVY, MSO_SHAPE.ROUNDED_RECTANGLE)
text(s, Inches(0.6), Inches(5.9), Inches(12.1), Inches(0.85), "Thank you — Questions?", size=26, bold=True,
     color=WHITE, align=PP_ALIGN.CENTER, anchor=MSO_ANCHOR.MIDDLE)

prs.save(OUT)
print("saved", OUT, "slides:", len(prs.slides))
