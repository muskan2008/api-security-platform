"""Front matter: title page, acknowledgements, abstract, project abstract form, contents."""
from docx.enum.text import WD_ALIGN_PARAGRAPH
from docx.shared import Pt

TITLE = ("Design and Development of a Cloud-Based Automated API Security Testing and "
         "Vulnerability Detection Platform Using OWASP API Security Standards")
SEMESTER = "First Semester 2026-2027"
SUBMISSION = "November 2026"


def title_page(r):
    r.center("", space_after=30)
    r.center(TITLE.upper(), size=18, bold=True, space_after=24)
    r.center("Course No.: SE ZG628T", size=13)
    r.center("Course Title: Dissertation", size=13, space_after=18)
    r.center("FINAL PROJECT REPORT", size=15, bold=True, space_after=18)
    for line in ("Student Name: Muskan Sabharwal", "BITS ID: 2024TM93561",
                 "Programme: M.Tech. in Software Engineering",
                 "Project Area: Cyber Security / Application Security",
                 "Dissertation / Project Work carried out at: Thales, Bangalore"):
        r.center(line, size=12.5, space_after=4)
    r.center("", space_after=40)
    r.center("Work Integrated Learning Programmes Division (WILPD)", size=12, bold=True, space_after=2)
    r.center("BIRLA INSTITUTE OF TECHNOLOGY & SCIENCE, PILANI", size=13, bold=True, space_after=2)
    r.center("VIDYA VIHAR, PILANI, RAJASTHAN – 333031", size=12, space_after=12)
    r.center(SUBMISSION, size=12.5, bold=True)


def acknowledgements(r):
    r.h1("ACKNOWLEDGEMENTS")
    r.p("I would like to express my sincere gratitude to [[Name and designation of the head of the "
        "organization / reporting manager at Thales, Bangalore]] for permitting me to carry out this "
        "dissertation alongside my professional responsibilities and for encouraging work that connects "
        "academic learning with practical cybersecurity needs.")
    r.p("I am deeply thankful to my supervisor, **Mr. Vishal**, Software Engineer 2, Microsoft, Bangalore, "
        "for his continuous guidance, technical reviews and patient feedback throughout the project. His "
        "suggestions on scoping the work, on measuring detection quality honestly and on cloud deployment "
        "shaped many of the decisions described in this report. I am equally grateful to my additional "
        "examiner, **Mr. Abhishek Singh**, Senior Technical Lead, Thales, Bangalore, for reviewing the project "
        "outline and progress and for his practical advice on security testing in an industrial setting.")
    r.p("I thank my faculty mentor, [[Name and designation of the BITS faculty mentor]], and the Work "
        "Integrated Learning Programmes Division of Birla Institute of Technology and Science, Pilani, for "
        "providing the opportunity, the structure and the academic support to undertake this project as part "
        "of the M.Tech. programme.")
    r.p("I also thank my colleagues at Thales who shared feedback, technical insights and encouragement "
        "during the development and testing of the platform. Finally, I am grateful to my family for their "
        "patience, understanding and support throughout this work.")
    r.p("**Muskan Sabharwal**", align=WD_ALIGN_PARAGRAPH.RIGHT)


ABSTRACT = (
    "Application Programming Interfaces (APIs) carry a large share of modern application traffic and are a "
    "frequent source of security incidents such as broken object-level authorization, weak authentication, "
    "excessive data exposure, missing rate limiting and injection. Development teams change APIs many times "
    "a week, but API security testing is still often manual, late in the release cycle and disconnected from "
    "the build pipeline. This project designed, implemented, deployed and evaluated a cloud-based platform "
    "that automates API security testing from an OpenAPI/Swagger specification. The platform parses the "
    "specification, generates security test cases for every endpoint and runs five detectors aligned with "
    "the OWASP API Security Top 10: broken object-level authorization (API1), broken authentication (API2), "
    "excessive data exposure (API3), unrestricted resource consumption/rate limiting (API4) and SQL, NoSQL "
    "and OS-command injection. Findings are normalized with severity, OWASP category, CWE identifier, "
    "evidence and remediation advice, and are presented in a React web dashboard with history, trends and "
    "scan comparison, and in PDF, HTML, JSON and JUnit XML reports. The platform is implemented with "
    "Python/FastAPI, PostgreSQL and React, packaged as OCI containers with Podman, provisioned on Microsoft "
    "Azure Container Apps with Terraform and delivered automatically by Jenkins: every code change to a "
    "tested application is built, deployed to a test environment and scanned, and the build is marked "
    "unstable when findings at or above a configured severity exist. The platform supports several "
    "organizations with role-based access, project API keys and verified scan targets. On a labelled "
    "benchmark of 23 known vulnerabilities, the platform achieved a precision of 0.950, a recall of 0.826 "
    "and an F1 score of 0.884, with no findings on a correctly secured control endpoint; a scan of nine "
    "endpoints (about 290 HTTP requests) took 5–6 seconds. After remediation of the test API, the automated "
    "pipeline showed a reduction from 32 to 15 findings and from 5 to 0 critical findings. The results show "
    "that specification-driven API security testing can be automated and embedded in continuous delivery "
    "with useful accuracy, while the remaining OWASP categories and business-logic flaws still need expert "
    "review.")
AREAS = "Cyber Security; Application Security; DevSecOps; Cloud Computing"
KEYWORDS = ("API security, OWASP API Security Top 10, OpenAPI, automated security testing, BOLA, "
            "vulnerability detection, CI/CD, Jenkins, DevSecOps, Microsoft Azure, Terraform")


def abstract(r):
    r.h1("ABSTRACT")
    r.p(ABSTRACT)
    r.p(f"**Project Areas:** {AREAS}")
    r.p(f"**Keywords:** {KEYWORDS}")


def abstract_form(r):
    r.h1("PROJECT ABSTRACT")
    r.center("BIRLA INSTITUTE OF TECHNOLOGY & SCIENCE, PILANI", size=12, bold=True, space_after=0)
    r.center("Work Integrated Learning Programmes Division (WILPD)", size=11.5, space_after=8)
    rows = [
        ("Student ID", "2024TM93561"),
        ("Student Name", "Muskan Sabharwal"),
        ("Student E-mail Address", "muskanbuzo@gmail.com"),
        ("Employing Organization and Location", "Thales, Bangalore"),
        ("Programme Name", "M.Tech. in Software Engineering"),
        ("Semester", SEMESTER),
        ("Project Title", TITLE),
        ("Organization Supervisor Name & Designation", "Vishal, Software Engineer 2, Microsoft, Bangalore"),
        ("Additional Examiner Name & Designation", "Abhishek Singh, Senior Technical Lead, Thales, Bangalore"),
        ("Faculty Mentor Name & Designation", "[[Faculty Mentor name and designation]]"),
        ("Submission Date", "[[Submission date]]"),
    ]
    r.table(["Particular", "Details"], rows, widths=[6.0, 10.0], size=9)
    short = ("APIs are a major attack surface, yet their security testing is often manual and late. This project "
             "built a cloud platform that reads an OpenAPI/Swagger specification, generates and runs security "
             "tests for five OWASP API Security Top 10 risk areas (BOLA, authentication, data exposure, rate "
             "limiting, injection) and reports normalized findings in a web dashboard and in PDF, HTML, JSON and "
             "JUnit formats. It runs on Microsoft Azure, is delivered by Jenkins and Terraform, and is embedded "
             "in a build–deploy–scan pipeline with an automatic quality gate. It supports multiple organizations "
             "with project API keys and verified scan targets. On a labelled benchmark it reached precision "
             "0.950, recall 0.826 and F1 0.884; a remediation cycle on Azure reduced findings from 32 to 15.")
    r.p(f"**Abstract:** {short}", size=10.5, spacing=1.15, space_after=3)
    r.p(f"**Project Areas:** {AREAS}", size=10.5, spacing=1.15, space_after=3)
    r.p(f"**Key Words:** {KEYWORDS}", size=10.5, spacing=1.15, space_after=3)
    sig = r.doc.add_table(rows=2, cols=3)
    for i, label in enumerate(("Signature of Student", "Signature of Supervisor", "Signature of Additional Examiner")):
        sig.rows[0].cells[i].text = "\n\n" + label
        sig.rows[1].cells[i].text = "Name: " + ("Muskan Sabharwal", "Vishal", "Abhishek Singh")[i]
        for row in sig.rows:
            for para in row.cells[i].paragraphs:
                para.alignment = WD_ALIGN_PARAGRAPH.CENTER
                for run in para.runs:
                    run.font.size = Pt(10.5)


def contents(r):
    r.toc("TABLE OF CONTENTS", 'TOC \\o "1-2" \\h \\z \\u')
    r.toc("LIST OF FIGURES", 'TOC \\h \\z \\c "Figure"')
    r.toc("LIST OF TABLES", 'TOC \\h \\z \\c "Table"')


def build(r):
    title_page(r)
    acknowledgements(r)
    abstract(r)
    abstract_form(r)
    contents(r)
