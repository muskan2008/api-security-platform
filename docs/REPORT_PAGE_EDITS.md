# Report edits, page by page (for Word Copilot)

Source: `Muskan_Sabharwal_Final_Project_Report_WITH_SIGNATURES (1).pdf` (24 pages).
The report has not been submitted, so every page can be changed. Page numbers refer to the current PDF.
Collect the signatures again after the edits.

**Prompt to give Word Copilot first:**

> I will give you a list of edits for this dissertation report, grouped by page. For each item, find
> the quoted "Current" text (or the named section) and replace it with the "Replace with" text. Keep
> the existing formatting, heading styles and table layout. After all edits, update the table of contents
> and renumber headings, list items, tables and references sequentially.

---

## All pages – header

**Current:** "SOCIAL INFORMATION" at the top of every page.

**Change:** Delete it, unless Thales requires this classification label on documents.

## Page 1 – Title page

1. "Cloud-based" in the title is now accurate (the platform runs on Microsoft Azure); keep the title.
2. **Current:** "October 2026" → **Replace with:** the submission month, e.g. "November 2026".
3. Template order is: Project Title, Course No., Course Title, "Final Project Report", student details.
   Move "FINAL PROJECT REPORT" from above the title to below "Course Title: Dissertation".

## Page 2 – Outline form (student and supervisor)

**Current:** "SECOND SEMESTER OF ACADEMIC YEAR 2026–2027"

**Replace with:** the correct semester for an October/November 2026 submission (normally "FIRST SEMESTER
2026–2027"); confirm with WILP.

## Pages 2–3 – Outline forms (placement)

These outline pages belong to the Project Outline submission. The final-report template instead has a
**"Particulars of Student / Supervisor / Additional Examiner + Remarks of the Supervisor"** page at the
end of the report. Either keep them as they are, or move the supervisor/examiner particulars (page 4) and
remarks (page 5) to the end of the report as that page.

## Page 4 – Particulars of supervisor and examiner

**Current:** "Current implementation status note: The signed supervisor remarks reflect the review at the
time of signing. The project has subsequently progressed to 100% implementation completion, and the body of
this report reflects the updated status"

**Change:** Delete the whole note. It is not needed because the remarks will be signed on the final version.

## Page 5 – Remarks of the supervisor

**Current:** "…historical scan tracking, and Docker-based deployment. The project outcomes and validation
evidence are documented in the final report."

**Replace with (for the supervisor to approve and sign):** "The student has completed the project as per
the agreed objectives. The platform parses API specifications, runs five OWASP-aligned detectors, produces
PDF, HTML, JSON and JUnit reports, and is deployed on Microsoft Azure with an automated Jenkins
build–deploy–scan pipeline. Detection quality was measured on a labelled benchmark. I have reviewed the
Final Project Report and recommend it for evaluation."

## Page 6 – Acknowledgements

The template asks to thank, in this order: head of the organization, supervisor and additional examiner,
faculty mentor, others. **Replace the first paragraph with:**

> I would like to express my sincere gratitude to [name and designation of the head of the organization /
> manager at Thales, Bangalore] for permitting me to carry out this project alongside my professional
> responsibilities. I am deeply thankful to my supervisor, Mr. Vishal, Software Engineer 2, Microsoft,
> Bangalore, and my additional examiner, Mr. Abhishek Singh, Senior Technical Lead, Thales, Bangalore, for
> their guidance, reviews and feedback. I also thank my faculty mentor, [name], for academic guidance.

Keep the remaining paragraphs.

## New pages after page 6 – Abstract (required by the template, currently missing)

**Insert a page titled "ABSTRACT"** (one page maximum) before the table of contents:

> APIs carry a large share of modern application traffic and are a frequent source of security incidents.
> API security testing is often manual, late and disconnected from the build pipeline. This project
> designed, implemented, deployed and evaluated a cloud-based platform that automates API security testing
> from an OpenAPI/Swagger specification. It generates tests for every endpoint and runs six detectors
> aligned with the OWASP API Security Top 10: BOLA (API1), broken authentication (API2), excessive data
> exposure and mass assignment (API3), missing rate, page-size and request-size limits (API4), security
> misconfiguration such as permissive CORS, missing security headers and debug data (API8), and
> SQL/NoSQL/command injection. Findings are normalized
> with severity, OWASP category, CWE, evidence and remediation and are shown in a React dashboard and in
> PDF, HTML, JSON and JUnit XML reports. The platform runs on Microsoft Azure, is provisioned with Terraform
> and delivered by Jenkins; every code change of a tested application is built, deployed and scanned, and
> the build is marked unstable when serious findings exist. It supports several organizations with
> project API keys and verified scan targets. On a labelled benchmark it achieved precision 0.966, recall
> 0.903 and F1 0.933; after remediation of the test API, findings fell from 32 to 15 (critical 5 → 0).
>
> **Project Areas:** Cyber Security; Application Security; DevSecOps; Cloud Computing
>
> **Keywords:** API security, OWASP API Security Top 10, OpenAPI, automated security testing, BOLA, CI/CD,
> Jenkins, DevSecOps, Microsoft Azure, Terraform

The template also has a one-page **"PROJECT ABSTRACT" form** (student ID, name, e-mail, organization,
programme, semester, title, supervisor, additional examiner, faculty mentor, submission date, abstract,
project areas, keywords, three signatures). Add it after the abstract if WILP requires it.

## Page 7 – Table of contents

0. Add "Abstract" at the top, add "Summary of how the feedback for the Project Outline and Mid-Semester
   Report has been addressed" at the end (template item), and optionally add "List of Figures" and
   "List of Tables" pages after the contents.

1. Fill in the page numbers (Word: References > Update Table > Entire table).
2. Make the list match the actual headings: 1–10, then 11 Annexure-1, 12 Annexure-2, 13 Annexure-3,
   14 References, 15 Glossary, 16 Summary.
3. Annexure-1 (Survey Questionnaire): add a heading "11. ANNEXURE-1: SURVEY QUESTIONNAIRE" before
   Annexure-2 with the text "Not applicable – no survey was conducted for this project." (or delete the
   row from the table of contents).

## Page 7 – Section 1, Requirement statement / problem statement

**Current:** the whole paragraph starting "The supplied report does not contain a separately labelled
Requirement Statement…"

**Replace with:**

> APIs are now the main way applications exchange data, and they are a frequent source of security
> incidents: broken object-level authorization, weak authentication, excessive data exposure, missing
> rate limiting and injection flaws. Development teams release API changes many times a week, but
> security testing is often manual, performed late by specialists, and not connected to the build
> pipeline. General web scanners do not use the API specification, so they miss API-specific flaws,
> and their reports are hard for developers to act on.
>
> The problem addressed by this project is the lack of an automated, specification-driven API security
> testing service that (a) generates and runs OWASP API Security Top 10 checks directly from an
> OpenAPI/Swagger specification, (b) runs inside the CI/CD pipeline and can stop a release when serious
> findings exist, (c) gives developers actionable reports, and (d) is available centrally in the cloud
> for multiple teams without local installation.

## Page 7 – Section 2, Project objectives

**Current:** the paragraph starting "The supplied report discusses objectives and objective traceability
in Section 5.1…"

**Replace with:**

> 1. Review API security risks, the OWASP API Security Top 10 (2023), NIST SP 800-115 and eight existing
>    tools, and identify the gaps a new platform should address.
> 2. Design a modular platform that parses OpenAPI 3 / Swagger 2 specifications and generates security
>    test cases from them.
> 3. Implement detectors for five OWASP API Security risk areas: BOLA (API1), broken authentication (API2),
>    excessive data exposure (API3), missing rate limiting (API4) and injection.
> 4. Produce developer-oriented reports (PDF, HTML, JSON, and JUnit XML for CI tools) and a web dashboard
>    with scan history, trends and scan comparison.
> 5. Integrate the platform into CI/CD (Jenkins, GitHub, GitLab) with an automatic quality gate.
> 6. Deploy the platform to the cloud (Microsoft Azure) with automated, repeatable delivery, and support
>    several organizations and projects securely.
> 7. Validate detection quality and performance against an intentionally vulnerable API with labelled
>    ground truth.

## Page 7 – Section 3, Project scope

**Current:** "The supplied report describes scope across the selected OWASP API Security categories and
project implementation. A separately labelled Project Scope section was not present in the supplied report."

**Replace with:**

> **In scope:** REST APIs described by OpenAPI 3 or Swagger 2 specifications; six detectors (BOLA,
> authentication, data exposure and mass assignment, resource limits, security misconfiguration, injection); web dashboard, reports and history;
> CI/CD integration with Jenkins (primary), GitHub and GitLab webhooks and a command-line client;
> multi-tenant organizations, projects and project API keys; deployment on Microsoft Azure;
> validation against an intentionally vulnerable test API.
>
> **Out of scope:** the remaining five OWASP API Top 10 categories (API5, API6, API7, API9, API10),
> GraphQL/gRPC/SOAP APIs, APIs without a specification, and testing of any system without the owner's
> authorization. Findings are heuristic security checks, not a certification that an API is secure.

## Page 7 – Section 4, Methodology (intro)

**Current:** "All phases have been completed successfully."

**Replace with:** "All phases have been completed."

## Page 7 – Phase 1

**Current:** "Status: Completed – 100%" (all occurrences on pages 7–8)

**Replace with:** "Status: Completed"

## Page 8 – Phase 3, Implementation and integration (bullet list)

**Current bullet:** "• CI/CD webhook integration (GitHub, GitLab, Jenkins)"
**Replace with:** "• CI/CD integration: Jenkins pipeline stage, GitHub and GitLab webhooks, command-line client"

**Current bullet:** "• Docker containerization with docker-compose"
**Replace with:** "• Containerization with Podman (OCI Containerfiles, compose file) and deployment to Microsoft Azure Container Apps using Terraform"

**Add bullets after the last one:**
- "• Multi-tenant organizations, projects, role-based access and project API keys"
- "• JUnit XML test results so CI tools display findings as test results"
- "• Automated delivery with Jenkins: the platform and the tested application are deployed on every code change"

## Page 8 – Phase 4, Testing and validation (bullet list)

**Current bullet:** "• Performance testing under controlled conditions"
**Replace with:** "• Performance measurement under controlled conditions (Section 6.40)"

**Current bullet:** "• User acceptance testing of the web interface"
**Replace with:** "• Automated frontend component tests and manual testing of the web interface"

**Current bullet:** "• CI/CD pipeline integration verification"
**Replace with:** "• End-to-end CI/CD verification on Azure: Jenkins builds, deploys and scans the test API on every push"

**Add bullet:** "• 149 automated backend tests and 18 frontend tests, run automatically in the Jenkins pipeline"

## Page 9 – Section 5, Plan vs progress (table)

**Current:** "Completed — 100%" (every row)
**Replace with:** "Completed"

**Current (intro):** "All project phases have been completed successfully."
**Replace with:** "All project phases have been completed."

**Add a row at the end:**

| Milestone / Activity | Planned Timeline | Deliverable / Work | Current Status |
|---|---|---|---|
| Cloud deployment & CI/CD | Oct 2026 | Azure deployment with Terraform; Jenkins pipelines for automatic build, deploy and scan; multi-tenancy | Completed |

## Page 10 – Section 5.1, Objective traceability (table)

| Row | Current | Replace with |
|---|---|---|
| OWASP API Security Focus | "Five OWASP categories implemented (API1, API2, API3, API4, API8)" | "Six detectors implemented: API1 BOLA, API2 authentication, API3 data exposure and mass assignment, API4 rate/page-size/request-size limits, API8 misconfiguration (CORS, headers, debug data), and injection (CWE-89/943/78)" |
| CI/CD Integration | "GitHub, GitLab, and Jenkins webhooks implemented" / "Webhook endpoint tests" | "Jenkins pipeline stage with quality gate, GitHub/GitLab webhooks, CLI" / "Automated tests; live Jenkins builds on Azure" |
| Docker Deployment | "Docker Deployment" / "Full containerization with docker-compose deployment" / "Docker deployment validation" | "Cloud Deployment" / "Podman containers; Azure Container Apps, Azure PostgreSQL, Azure Container Registry, provisioned with Terraform" / "Live deployment; automatic deploys by Jenkins" |

**Add rows:**

| Objective | Phase / Status | Work Completed | Evidence |
|---|---|---|---|
| Multi-tenancy | Completed | Organizations, roles, projects, project API keys, verified scan targets, monthly quotas | Tenancy tests; dashboard Projects tab |
| Validation | Completed | Labelled benchmark: precision 0.966, recall 0.903, F1 0.933 | `benchmarks/` results (Section 6.40) |

## Page 11 – Section 6.2, OWASP as the security baseline

**Current bullet:** "• API8 addresses unsafe input handling and injection."

**Replace with:** "• Injection (SQL, NoSQL and OS command injection; CWE-89, CWE-943, CWE-78) addresses unsafe input
handling. Injection was category API8 in the 2019 OWASP API list; in the 2023 list API8 is Security
Misconfiguration, and injection is covered indirectly. The platform keeps the API8 label for compatibility."

**Add bullet:** "• API8 Security Misconfiguration is tested by a dedicated detector: permissive CORS (CWE-942),
missing security headers (CWE-693) and exposed debug or configuration data (CWE-215)."

**Add after the bullet list:** "The six detectors therefore cover five of the ten OWASP API Security Top
10 (2023) risk areas, each with its main black-box checks; checks that need server access (for example
billing limits or patch levels) and the remaining five categories are future work."

## Page 12 – Section 6.9–6.13, Gap analysis

**Current:** "Cloud Accessibility Gap: Centralized platform access without local installation"

**Replace with:** "• Cloud Accessibility Gap: Centralized, multi-tenant platform hosted on Microsoft Azure; teams use it
through a browser and their CI pipeline without local installation"

## Page 12 – Section 6.14, Requirements traceability (last row)

**Current:** "• Cloud accessibility | Docker deployment | docker-compose working"

**Replace with:** "• Cloud accessibility | Azure Container Apps + Terraform + Jenkins delivery | Live Azure deployment; automatic deploy on every push"

**Also current:** "• CI/CD support | REST/webhook layer | Webhook endpoints tested"
**Replace with:** "• CI/CD support | Jenkins stage, webhooks, CLI, JUnit results | Jenkins pipeline runs on Azure; automated tests"

## Page 12 – Section 6.15–6.20, System architecture

**Add these bullets to "Architecture Components":**
- "• Tenancy Layer: organizations, projects, roles and project API keys"
- "• Delivery Layer: Jenkins pipelines; Terraform; Azure Container Registry builds"
- "• Hosting: Microsoft Azure Container Apps (dashboard + API, test API, Jenkins) and Azure Database for PostgreSQL"

**Add a figure here:** the architecture diagram (GitHub → Jenkins → Azure Container Registry → Azure
Container Apps → platform API → PostgreSQL; the platform scans the deployed test API).

## Page 13 – Section 6.21–6.26, Rate limiting detector

**Current heading text:** "Rate Limiting Detector (API4:2023)" … "Lack of Resources and Rate Limiting testing"

**Replace with:** "Unrestricted Resource Consumption testing (API4:2023; called "Lack of Resources and Rate
Limiting" in 2019)"

## Page 14 – Injection detector

**Current heading:** "Injection Detector (API8:2023)"

**Replace with:** "Injection Detector (CWE-89/943/78; labelled API8 as in the 2019 list)"

**Add at the end:** "• Reports verbose database errors as evidence"

## Page 14 – Section 6.27–6.29, Reporting architecture

**Add a fourth format after "JSON Reports":**

> **JUnit XML Results**
> • One test suite per OWASP category, one test case per endpoint
> • Findings appear as failed tests in Jenkins and other CI tools
> • Lets the pipeline show security results next to unit-test results

## Page 14 – Section 6.30, REST API contract (table)

**Add rows:**

| Endpoint | Method | Description |
|---|---|---|
| /api/v1/webhook/jenkins/upload | POST | Jenkins stage: upload the OpenAPI file and scan; returns dashboard and test-result links |
| /api/v1/webhook/status/{id}, /webhook/result/{id} | GET | CI polling and result with quality-gate verdict |
| /api/v1/webhook/report/{id}/{format} | GET | Reports for CI, including `junit` |
| /api/v1/history/compare/{a}/{b} | GET | Compare two scans (new, fixed, unchanged findings) |
| /api/v1/orgs, /orgs/{id}/projects, /projects/{id}/keys | GET/POST | Organizations, projects and project API keys |
| /api/v1/orgs/{id}/targets, /targets/{id}/verify | GET/POST | Register and verify authorized scan targets |

**Add under the table:** "The API exposes about 50 operations in total; the complete contract is
published as OpenAPI at `/docs`."

## Page 14 – Section 6.31–6.35, Technology selection (table)

Replace the version and technology lists with:

| Technology | Purpose | Version |
|---|---|---|
| Python | Backend language | 3.12 |
| FastAPI | REST API framework | 0.143 |
| SQLAlchemy | ORM | 2.1 |
| Alembic | Database migrations | 1.18 |
| Pydantic | Data validation | 2.14 |
| HTTPX | Async HTTP client | 0.28 |
| ReportLab | PDF generation | 5.0 |
| PyJWT | JWT handling | 2.15 |
| bcrypt | Password hashing | 5.0 |
| React.js + Material-UI | Web interface | 18 / 5 |
| PostgreSQL | Database | 16 (Azure Database for PostgreSQL) |
| Nginx | Serves the UI and proxies the API | 1.x |
| Podman / OCI Containerfiles | Containers | – |
| Microsoft Azure Container Apps, Container Registry | Cloud hosting and image builds | – |
| Terraform | Infrastructure as code | 1.13 |
| Jenkins | CI/CD pipelines | 2.580 LTS |

**Delete:** "python-jose", "passlib", "Docker", "docker-compose", "Redis Caching (optional)" (not used).

## Page 15 – Section 6.38, Implementation status

**Current heading:** "6.38 IMPLEMENTATION STATUS – 100% COMPLETE"
**Replace with:** "6.38 IMPLEMENTATION STATUS – COMPLETED"

**Current:** "Implementation has been fully completed. All planned components have been developed,
integrated and tested."
**Replace with:** "All planned components have been developed, integrated, tested and deployed to Microsoft Azure."

**Current (Infrastructure):** "• Docker containerization / docker-compose multi-service setup / Nginx reverse
proxy configuration / Intentionally vulnerable test API"
**Replace with:** "• Podman/OCI containers and compose file for local use • Azure Container Apps deployment with Terraform
• Jenkins pipelines: Build → Deploy → Security scan for the tested application; Test → Deploy → Smoke
test for the platform itself • Nginx reverse proxy • Intentionally vulnerable test API with a switch
that turns on fixes for SQL injection, data exposure and BOLA"

**Add to the frontend list:** "Projects view (organizations, projects, API keys, scan targets, members)"

**Current statistics:** "Total Python modules 25+ Total React components 15+ API endpoints 30+ Security
test types 50+ Report templates 3 formats"
**Replace with:** "Python modules (backend): 42 • React components: 8 • API operations: about 50 •
Detectors: 5 • Report formats: 4 (PDF, HTML, JSON, JUnit XML) • Automated tests: 149 backend + 18 frontend"

## Page 15 – Section 6.40, Testing and validation

**Current:** the "Validation Results" table (BOLA 8/10 80%, Authentication 6/7 86%, Data Exposure 12/14 86%,
Rate Limiting 4/5 80%, Injection 5/6 83%) and the "Performance Metrics" lines.

**Replace with:**

> **Validation method.** The scanner was run against the intentionally vulnerable test API, and its
> findings were compared with a labelled ground truth (31 known vulnerabilities across 9 endpoints, plus
> one correctly secured control endpoint). A result counts as a true positive (TP) when a labelled
> vulnerability is reported, a false positive (FP) when something is reported that is not labelled, and a
> false negative (FN) when a labelled vulnerability is missed. Each scenario was run three times, with one
> and with two test identities; results were identical across runs.
>
> | Category | TP | FP | FN | Precision | Recall | F1 |
> |---|---:|---:|---:|---:|---:|---:|
> | API1 BOLA | 2 | 0 | 0 | 1.000 | 1.000 | 1.000 |
> | API2 Authentication | 4 | 1 | 2 | 0.800 | 0.667 | 0.727 |
> | API3 Data exposure + mass assignment | 4 | 0 | 1 | 1.000 | 0.800 | 0.889 |
> | API4 Resource limits | 9 | 0 | 0 | 1.000 | 1.000 | 1.000 |
> | API8 Misconfiguration + injection | 9 | 0 | 0 | 1.000 | 1.000 | 1.000 |
> | **Overall** | **28** | **1** | **3** | **0.966** | **0.903** | **0.933** |
>
> (Two-identity scenario. With one identity the scanner cannot authenticate, so mass assignment is not
> tested: 27 TP, F1 0.915.)
>
> The secure control endpoint produced no findings. Known false positive: authentication finding on the
> public `GET /api/status`. Known misses: authentication on login/admin endpoints and data exposure behind the
> admin header. Precision = TP/(TP+FP), recall = TP/(TP+FN), F1 is
> their harmonic mean. This is one synthetic test API, so the figures are indicative rather than general.
>
> **Performance (measured, local machine, 3 runs):** about 370–380 HTTP requests per scan of 10 endpoints;
> mean scan time about 5 seconds; report generation under 1 second; concurrency configurable (default 5).
>
> **Remediation check on Azure:** after fixing SQL injection, data exposure and BOLA in the test API, the
> automatic Jenkins pipeline rescanned it: findings fell from 32 to 15 and critical findings from 5 to 0.
> The scan comparison reported 17 fixed, 0 new and 15 unchanged findings.
>
> **Automated tests:** 149 backend tests (parser, detectors, persistence, reports, webhooks, tenancy,
> migrations, CLI) and 18 frontend tests; the backend suite runs in the Jenkins platform pipeline before
> every deployment.

## Page 15 – Section 7, Resource requirements

**Current:** "Python 3.9+ with FastAPI, SQLAlchemy, ReportLab" → **Replace with:** "Python 3.12 with FastAPI, SQLAlchemy, Alembic, ReportLab"

**Current:** "Redis for caching (optional)" → **Delete.**

**Add:** "• Microsoft Azure subscription: Container Apps, Container Registry, Database for PostgreSQL, Storage
• Jenkins (on Azure) • Terraform • GitHub repository"

## Page 16 – Section 7 (continued)

**Current:** "Docker and docker-compose for containerization" → **Replace with:** "Podman (OCI containers) locally; Azure Container Apps in the cloud"

**Current:** "Local development completed successfully / Docker-based deployment tested" → **Replace with:**
"Local development with Podman; production deployment on Microsoft Azure (Central India), delivered
automatically by Jenkins"

## Pages 16–17 – Section 8, Risks and mitigations

**Current:** "All identified risks have been addressed during implementation:" → **Replace with:**
"Risks identified during the project and how they were handled:"

**Add rows:**

| Risk | Mitigation Applied | Status |
|---|---|---|
| Platform misused to scan systems the user does not own | Target allow-list; organizations must verify host ownership (DNS TXT or HTTP file) before project keys can scan it | Mitigated |
| Leaked CI credentials | Project API keys stored only as hashes, shown once, revocable; Jenkins uses an Azure managed identity instead of stored cloud secrets | Mitigated |
| One tenant seeing another's results | Per-project key scoping; organization membership checks; tests for isolation | Mitigated |

## Page 17 – Section 9, Issues and resolutions

**Current row:** "Python version compatibility | Tested on Python 3.8 and 3.9, documented requirements"
**Replace with:** "Python version compatibility | Standardized on Python 3.12 in containers and CI; requirements pinned"

**Add rows:**

| Issue | Resolution |
|---|---|
| Docker not available on the development machine | Used Podman with OCI Containerfiles; images built in Azure Container Registry |
| Jenkins file permissions on the Azure file share | Mount options set; builds run in a local-disk workspace |
| Estimated accuracy figures in the earlier draft | Replaced with a labelled, reproducible benchmark (Section 6.40) |

## Page 18 – Section 10, Conclusions and recommendations

**Current:** "The project has been successfully completed. All planned objectives have been achieved."
**Replace with:** "The project has been completed and its objectives have been met within the stated scope."

**Current deliverable 6:** "CI/CD Integration - Webhook endpoints for GitHub, GitLab, and Jenkins"
**Replace with:** "CI/CD Integration – Jenkins pipeline (build → deploy → security scan with quality gate and JUnit
results), GitHub/GitLab webhooks and a command-line client"

**Current deliverable 9:** "Docker Deployment - Complete containerization"
**Replace with:** "Cloud Deployment – Podman containers and Microsoft Azure Container Apps, provisioned with Terraform
and delivered automatically by Jenkins"

**Current deliverable 10:** "Validation - Testing completed against vulnerable APIs"
**Replace with:** "Validation – Labelled benchmark (precision 0.966, recall 0.903, F1 0.933) and before/after
remediation check (32 → 15 findings)"

**Add deliverable 11:** "Multi-tenancy – Organizations, roles, projects, project API keys, verified scan targets and quotas"

**Section 10.1 table:** "Completed – 100%" (every row) → "Completed"

## Page 19 – Section 10 (continued), Recommendations for future enhancement

**Current:** "Enhance reporting with trend visualization dashboards"
**Replace with:** "Richer dashboards (a basic trend chart and scan comparison already exist)"

**Add:** "• Single sign-on (SAML/OIDC) and audit logging for enterprise customers
• Notifications (e-mail, Slack, Teams) and pull-request comments"

## Pages 19–22 – Section 12, Annexure-2: Computer programs / code

Replace the three tables with:

**Backend (`backend/app/`)**

| File/Module | Description | Lines |
|---|---|---|
| main.py | FastAPI application entry point | ~145 |
| api/routes.py | Scan API endpoints | ~250 |
| api/auth_routes.py | Authentication endpoints | ~195 |
| api/webhook_routes.py | CI/CD endpoints (Jenkins upload, webhooks, reports) | ~450 |
| api/history_routes.py | History, trends and comparison | ~240 |
| api/tenancy_routes.py | Organizations, projects, keys, targets | ~205 |
| scanner/scanner.py | Scan engine | ~225 |
| detectors/bola_detector.py | BOLA detector | ~235 |
| detectors/auth_detector.py | Authentication detector | ~290 |
| detectors/data_exposure_detector.py | Data exposure detector | ~300 |
| detectors/rate_limit_detector.py | Rate limiting detector | ~200 |
| detectors/injection_detector.py | Injection detector | ~370 |
| parsers/openapi_parser.py | OpenAPI/Swagger parser | ~275 |
| reporters/report_generator.py | HTML/JSON reports | ~205 |
| reporters/pdf_generator.py | PDF reports | ~255 |
| reporters/junit.py | JUnit XML results for CI | ~85 |
| auth/auth.py | JWT authentication | ~220 |
| services/scan_service.py, job_service.py, tenancy.py | Scan persistence, durable jobs, tenancy rules | ~770 |
| migrate.py + migrations/ | Database migrations (Alembic) | ~125 + 3 revisions |

**Frontend (`frontend/src/`)**: App.js; components/ScanForm.js, ScanResults.js, ScanList.js, ScanHistory.js,
Projects.js, Login.js, PasswordChange.js; services/api.js.

**Infrastructure and delivery**

| File | Description |
|---|---|
| Containerfile | Backend container image |
| frontend/Containerfile | Frontend image (React build served by Nginx) |
| compose.yaml | Local multi-service setup (Podman) |
| vulnerable-api/app.py, openapi.yaml | Intentionally vulnerable test API and its specification |
| Jenkinsfile | Test-application pipeline: Build → Deploy to test → API Security Scan |
| infra/platform/main.tf, Jenkinsfile | Azure platform infrastructure and its delivery pipeline |
| infra/jenkins/main.tf, image/Containerfile | Jenkins on Azure (with Azure CLI and Terraform) |
| cli/asp.py | Command-line client for any CI system |
| benchmarks/run_benchmark.py | Labelled accuracy benchmark |

**Current totals (page 22):** "Backend: ~3,500+ lines of Python / Frontend: ~1,500+ lines / Infrastructure: ~300+ lines of Docker/YAML"
**Replace with:** "Backend: ~6,000 lines of Python (+ ~2,000 lines of tests) • Frontend: ~1,850 lines of JavaScript/React •
Infrastructure and pipelines: ~1,000 lines (Terraform, Jenkinsfiles, Containerfiles, compose)"

**Delete:** ".github/workflows/security-scan.yml – GitHub Actions workflow" (not part of the delivered repository).

## Page 22 – Section 13, Annexure-3: Detailed workings

1. Renumber the workflow list 1–8 (it currently starts at 11).
2. **Current:** "1. Specification Upload: User uploads OpenAPI/Swagger specification via web interface or API"
   **Replace with:** "1. Specification Upload: the user uploads the specification in the dashboard, or the Jenkins
   pipeline uploads it from the repository after deploying the application"
3. **Add step 9:** "9. Quality gate: the CI pipeline marks the build unstable when findings at or above the
   configured severity exist, and shows the findings as JUnit test results"
4. **Current (Test environment):** "Isolated Docker environment"
   **Replace with:** "Isolated environment: local Podman containers, and an internal-only Azure Container App with no public access"

## Pages 22–23 – Section 14, References

1. Renumber 1–N sequentially (it currently jumps 19, 20, 21, 4, 5, 22…).
2. **Current:** "Amazon Web Services. AWS Architecture Documentation."
   **Replace with:** "Microsoft. Azure Container Apps Documentation. https://learn.microsoft.com/azure/container-apps/"
3. **Add:**
   - "HashiCorp. Terraform Documentation. https://developer.hashicorp.com/terraform/docs"
   - "Jenkins Project. Jenkins User Documentation. https://www.jenkins.io/doc/"
   - "Podman Project. Podman Documentation. https://docs.podman.io/"
   - "OWASP Foundation. (2019). OWASP API Security Top 10 – 2019 (for the earlier API8 Injection category)."

## Pages 23–24 – Section 15, Glossary

**Current:** "AWS – Amazon Web Services, a cloud-computing platform"
**Replace with:** "Azure – Microsoft Azure, the cloud platform used to host the system"

**Add terms:**

| Term | Definition |
|---|---|
| Container App | Azure service that runs containers without managing servers |
| Podman | Daemonless container engine compatible with OCI/Docker images |
| Terraform | Infrastructure-as-code tool used to create the Azure resources |
| Jenkins | CI/CD automation server running the build, deploy and scan pipelines |
| JUnit XML | Test-result format understood by CI tools |
| Quality gate | Rule that marks a build failed/unstable when serious findings exist |
| Managed identity | Azure identity that lets Jenkins deploy without stored passwords |
| Precision / Recall / F1 | Detection-quality metrics (Section 6.40) |
| Tenant / Organization | A customer company using the platform, with its own projects and keys |

## Page 24 – Section 16, Summary

(Apply these wording fixes to the summary text, then move it as described in the next item.)

**Current bullet:** "Complete Docker-based deployment solution"
**Replace with:** "Cloud deployment on Microsoft Azure with automatic delivery through Jenkins"

**Add bullets:**
- "Measured detection quality on a labelled benchmark (precision 0.966, recall 0.903, F1 0.933)"
- "Multi-tenant use by several organizations and projects"

**Current:** "All planned objectives have been achieved, and the platform is ready for use in authorized
security testing environments."
**Replace with:** "The objectives have been met within the stated scope. The platform is deployed and
suitable for authorized security testing; its findings support, but do not replace, expert security review."

---

## Page 24 – Section 16, "Summary" (template item is different)

The template's last item is **"Summary of how the feedback for the Project Outline and Mid-Semester
Report have been addressed"**, not a general summary. Rename the heading to that and replace the content
with a table:

| Stage | Feedback received | How it was addressed | Section |
|---|---|---|---|
| Project Outline | [comment] | [action] | [section] |
| Mid-Semester Report | [comment] | [action] | [section] |

If no feedback was received, write that. You can keep the current summary text as the closing part of
Section 10 (Conclusions).

## Whole report – length and format (template rules)

- The template requires **at least 50 pages** with 1.5 line spacing; the report has 24. The edits above
  add some length. To reach 50 without padding, expand Section 6 with: an architecture diagram, an Azure
  deployment diagram, one subsection per detector (what it sends, what it checks, severity, CWE), the
  multi-tenancy and platform security controls, the Jenkins pipelines, dashboard and report screenshots,
  the benchmark table and the before/after remediation result.
- Use 1.5 line spacing throughout; keep text as text (not images); PDF under 10 MB.
- References must be in **APA style** and every reference must be cited in the text with its number.
  Add citations such as [1] where OWASP, NIST, tools and technologies are mentioned.
- Number every figure and table and refer to them in the text.

## Screenshots to insert (suggested places)

| Where | Screenshot | Ready-made file in `docs/report-figures/` |
|---|---|---|
| Section 6.15 (architecture) | Architecture and Azure deployment diagrams | `fig_architecture_layers.png`, `fig_azure_deployment.png` |
| Section 6.27 (reporting) | One page of the PDF report, the HTML report, and the Jenkins "Test Results" page | `report_pdf_p1.png`, `report_html.png` (Jenkins: take it yourself) |
| Section 6.38 | Dashboard: new scan, results and the Projects tab | `ui_new_scan.png`, `ui_results_before.png`, `ui_projects.png` |
| Section 6.40 | Benchmark chart; before/after comparison (32 → 15 findings) | `fig_benchmark.png`, `ui_compare.png`, `fig_before_after.png` |
| Section 5 | Gantt chart | `fig_gantt.png` |
| Annexure-3 | Jenkins pipeline stage view: Build → Deploy to test → API Security Scan | `fig_cicd_pipelines.png` (Jenkins screenshot: take it yourself) |

Do not include passwords, API keys or the Azure subscription ID in screenshots.
