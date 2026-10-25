"""Sections 7-10, annexures, references, glossary, feedback summary and supervisor particulars."""
from docx.enum.text import WD_ALIGN_PARAGRAPH
from docx.shared import Pt

REFERENCES = {
    "owasp2023": "OWASP Foundation. (2023). *OWASP API Security Top 10 – 2023*. "
                 "https://owasp.org/API-Security/editions/2023/en/0x11-t10/",
    "owasp2019": "OWASP Foundation. (2019). *OWASP API Security Top 10 – 2019*. "
                 "https://owasp.org/API-Security/editions/2019/en/0x11-t10/",
    "nist800115": "Scarfone, K., Souppaya, M., Cody, A., & Orebaugh, A. (2008). *Technical guide to information "
                  "security testing and assessment* (NIST Special Publication 800-115). National Institute of "
                  "Standards and Technology. https://doi.org/10.6028/NIST.SP.800-115",
    "owaspwstg": "OWASP Foundation. (2020). *OWASP Web Security Testing Guide* (Version 4.2). "
                 "https://owasp.org/www-project-web-security-testing-guide/",
    "nistssdf": "Souppaya, M., Scarfone, K., & Dodson, D. (2022). *Secure Software Development Framework (SSDF) "
                "version 1.1* (NIST Special Publication 800-218). National Institute of Standards and Technology. "
                "https://doi.org/10.6028/NIST.SP.800-218",
    "powers2011": "Powers, D. M. W. (2011). Evaluation: From precision, recall and F-measure to ROC, informedness, "
                  "markedness and correlation. *Journal of Machine Learning Technologies, 2*(1), 37–63.",
    "podman": "Podman Project. (n.d.). *Podman documentation*. Retrieved October 2026, from https://docs.podman.io/",
    "azurecontainerapps": "Microsoft. (n.d.). *Azure Container Apps documentation*. Retrieved October 2026, from "
                          "https://learn.microsoft.com/azure/container-apps/",
    "fielding2000": "Fielding, R. T. (2000). *Architectural styles and the design of network-based software "
                    "architectures* (Doctoral dissertation). University of California, Irvine.",
    "openapi": "OpenAPI Initiative. (2021). *OpenAPI Specification* (Version 3.1.0). "
               "https://spec.openapis.org/oas/v3.1.0",
    "cwe": "The MITRE Corporation. (n.d.). *CWE – Common Weakness Enumeration*. Retrieved October 2026, from "
           "https://cwe.mitre.org/",
    "restler": "Atlidakis, V., Godefroid, P., & Polishchuk, M. (2019). RESTler: Stateful REST API fuzzing. In "
               "*Proceedings of the 41st International Conference on Software Engineering (ICSE 2019)* "
               "(pp. 748–758). IEEE. https://doi.org/10.1109/ICSE.2019.00083",
    "evomaster": "Arcuri, A. (2019). RESTful API automated test case generation with EvoMaster. *ACM Transactions on "
                 "Software Engineering and Methodology, 28*(1), Article 3. https://doi.org/10.1145/3293455",
    "golmohammadi2023": "Golmohammadi, A., Zhang, M., & Arcuri, A. (2023). Testing RESTful APIs: A survey. *ACM "
                        "Transactions on Software Engineering and Methodology, 33*(1), Article 27. "
                        "https://doi.org/10.1145/3617175",
    "cvss31": "FIRST. (2019). *Common Vulnerability Scoring System v3.1: Specification document*. "
              "https://www.first.org/cvss/v3.1/specification-document",
    "burp": "PortSwigger. (n.d.). *Burp Suite documentation*. Retrieved August 2026, from "
            "https://portswigger.net/burp/documentation",
    "zap": "ZAP Project. (n.d.). *ZAP documentation*. Retrieved August 2026, from https://www.zaproxy.org/docs/",
    "postman": "Postman. (n.d.). *Postman learning center*. Retrieved August 2026, from https://learning.postman.com/docs/",
    "soapui": "SmartBear. (n.d.). *SoapUI documentation*. Retrieved August 2026, from https://www.soapui.org/docs/",
    "acunetix": "Acunetix. (n.d.). *Acunetix documentation*. Retrieved August 2026, from "
                "https://www.acunetix.com/support/docs/",
    "checkmarx": "Checkmarx. (n.d.). *Checkmarx documentation*. Retrieved August 2026, from https://docs.checkmarx.com/",
    "crunch42": "42Crunch. (n.d.). *42Crunch API security platform documentation*. Retrieved August 2026, from "
                "https://docs.42crunch.com/",
    "stackhawk": "StackHawk. (n.d.). *StackHawk documentation*. Retrieved August 2026, from https://docs.stackhawk.com/",
    "fastapi": "Ramírez, S. (n.d.). *FastAPI documentation*. Retrieved October 2026, from https://fastapi.tiangolo.com/",
    "postgresql": "The PostgreSQL Global Development Group. (2023). *PostgreSQL 16 documentation*. "
                  "https://www.postgresql.org/docs/16/",
    "sqlalchemy": "SQLAlchemy Project. (n.d.). *SQLAlchemy 2 documentation*. Retrieved October 2026, from "
                  "https://docs.sqlalchemy.org/",
    "alembic": "SQLAlchemy Project. (n.d.). *Alembic documentation*. Retrieved October 2026, from "
               "https://alembic.sqlalchemy.org/",
    "rfc7519": "Jones, M., Bradley, J., & Sakimura, N. (2015). *JSON Web Token (JWT)* (RFC 7519). Internet "
               "Engineering Task Force. https://doi.org/10.17487/RFC7519",
    "rfc8725": "Sheffer, Y., Hardt, D., & Jones, M. (2020). *JSON Web Token best current practices* (RFC 8725). "
               "Internet Engineering Task Force. https://doi.org/10.17487/RFC8725",
    "react": "Meta Open Source. (n.d.). *React documentation*. Retrieved October 2026, from https://react.dev/",
    "junitplugin": "Jenkins Project. (n.d.). *JUnit plugin*. Retrieved October 2026, from https://plugins.jenkins.io/junit/",
    "managedidentity": "Microsoft. (n.d.). *What are managed identities for Azure resources?* Retrieved October 2026, "
                       "from https://learn.microsoft.com/entra/identity/managed-identities-azure-resources/overview",
    "humble2010": "Humble, J., & Farley, D. (2010). *Continuous delivery: Reliable software releases through build, "
                  "test, and deployment automation*. Addison-Wesley.",
    "kim2016": "Kim, G., Humble, J., Debois, P., & Willis, J. (2016). *The DevOps handbook: How to create world-class "
               "agility, reliability, and security in technology organizations*. IT Revolution Press.",
    "jenkins": "Jenkins Project. (n.d.). *Pipeline*. In *Jenkins user documentation*. Retrieved October 2026, from "
               "https://www.jenkins.io/doc/book/pipeline/",
    "terraform": "HashiCorp. (n.d.). *Terraform documentation*. Retrieved October 2026, from "
                 "https://developer.hashicorp.com/terraform/docs",
    "rahman2019": "Rahman, A., Parnin, C., & Williams, L. (2019). The seven sins: Security smells in infrastructure "
                  "as code scripts. In *Proceedings of the 41st International Conference on Software Engineering "
                  "(ICSE 2019)* (pp. 164–175). IEEE. https://doi.org/10.1109/ICSE.2019.00033",
    "python": "Python Software Foundation. (n.d.). *Python 3.12 documentation*. Retrieved October 2026, from "
              "https://docs.python.org/3.12/",
}


def resources(r):
    r.h1("7. RESOURCE REQUIREMENTS AND THEIR AVAILABILITY")
    r.table(
        ["Resource type", "Required", "Availability vs plan"],
        [
            ["Human", "Student (design, development, testing, documentation); supervisor and additional examiner "
                      "(reviews)", "Available as planned; work done alongside full-time employment"],
            ["Hardware", "Development laptop (Windows)", "Available"],
            ["Software – development", "Python 3.12 {cite:python}, FastAPI, SQLAlchemy, Alembic, ReportLab, pytest; "
                                       "Node.js 20, React 18, Material-UI, Jest; Git, VS Code",
             "Available (open source)"],
            ["Software – containers", "Container engine for local runs", "Docker Desktop not available → Podman used"],
            ["Cloud", "Microsoft Azure subscription: Container Apps, Container Registry (Basic), Database for "
                      "PostgreSQL Flexible Server (B1ms), Storage account", "Available (Visual Studio subscription)"],
            ["CI/CD", "Jenkins 2.580 LTS, Terraform 1.13, GitHub repository", "Jenkins self-hosted on Azure; GitHub free"],
            ["Data / information", "OWASP, NIST and research literature; vendor documentation", "Publicly available"],
            ["Test target", "An API with known vulnerabilities and a secure control endpoint",
             "Written for this project (no third-party systems tested)"],
            ["Licences", "None required", "All components open source or covered by the subscription"],
        ],
        caption="Resource requirements and availability", widths=[3.2, 7.4, 5.6], size=9.5)
    r.p("The only resource that was not available as planned was Docker Desktop. This was handled by switching "
        "to Podman and by building cloud images remotely in Azure Container Registry, so the project schedule was "
        "not affected.")


def risks(r):
    r.h1("8. RISKS AND MITIGATIONS")
    r.table(
        ["Risk (incl. dependencies)", "Mitigation", "Materialized? / handling"],
        [
            ["False positives would break builds and erode trust", "Baseline comparison, evidence checks, secure "
             "control endpoint, measured precision", "Partly: 1 FP in benchmark; reported with medium severity"],
            ["Scans overload the target", "Bounded concurrency, timeouts, small configurable bursts", "No"],
            ["Platform misused to attack third parties", "Allow-list; verified targets (DNS/HTTP/admin)", "No"],
            ["Sensitive data captured as evidence", "Redaction before storage; encrypted job payloads", "No"],
            ["Leaked CI credentials", "Hashed, revocable, project-scoped keys; managed identity for Azure", "No"],
            ["Tenant data visible to other tenants", "Membership checks; 404 for foreign objects; isolation tests", "No"],
            ["Dependency on Docker", "OCI Containerfiles portable to Podman", "Yes – Podman used"],
            ["Cloud configuration drift or loss", "Terraform with remote state; images tagged by source hash", "No"],
            ["Database schema changes on a live system", "Alembic migrations applied on start; adoption of existing "
             "schemas", "Handled – existing Azure database upgraded without data loss"],
            ["Limited time alongside employment", "Iterative increments; core objectives first, extensions later", "No"],
        ],
        caption="Risks and mitigations", widths=[4.6, 6.6, 5.0], size=9.5)


def issues(r):
    r.h1("9. ISSUES AND RESOLUTIONS")
    r.table(
        ["Issue faced", "How it was handled"],
        [
            ["API security is a broad field", "Scope narrowed to five OWASP-aligned detection areas; the rest is future work"],
            ["Tools differ widely in capabilities", "Structured eight-tool comparison and gap analysis"],
            ["Inconsistent findings between detectors", "Common finding structure (category, severity, CWE, evidence, remediation)"],
            ["Injection probes rejected by request validation", "Schema-shaped request bodies with one field carrying the payload"],
            ["Injection false positives on normal error responses", "Benign baseline response compared with each payload"],
            ["Docker not available on the development machine", "Podman with OCI Containerfiles; remote image builds in Azure"],
            ["Container image log streaming failed on the Windows console", "Builds run without log streaming; status checked afterwards"],
            ["Jenkins on an Azure file share: script and SSH key permissions", "Mount options for owner-only, executable files; builds run in a local-disk workspace"],
            ["Database created before migrations existed", "Migration tool detects the matching schema revision and upgrades in place"],
            ["Estimated accuracy figures in an earlier draft", "Replaced by a reproducible, labelled benchmark"],
        ],
        caption="Issues and resolutions", widths=[6.4, 9.8], size=9.5)


def conclusions(r):
    r.h1("10. CONCLUSIONS AND RECOMMENDATIONS")
    r.h2("10.1 Conclusions")
    r.p("The project designed, implemented, deployed and evaluated a cloud-based platform that automates API "
        "security testing from OpenAPI/Swagger specifications. All seven objectives were achieved within the "
        "stated scope:")
    r.table(
        ["Objective", "Benefit achieved"],
        [
            ["O1 Literature and gap analysis", "Four gaps identified (automation, CI/CD, reporting, cloud access) and addressed"],
            ["O2 Specification-driven design", "No manual test scripts: tests are generated from OpenAPI 3/Swagger 2"],
            ["O3 Five detectors", "BOLA, authentication, data exposure, rate limiting and injection checks with CWE mapping"],
            ["O4 Results for developers", "Dashboard with history, trends, comparison; PDF, HTML, JSON and JUnit reports"],
            ["O5 CI/CD with quality gate", "Every push is built, deployed and scanned; builds become unstable on high findings"],
            ["O6 Cloud and multi-tenancy", "Running on Azure via Terraform and Jenkins; organizations, roles, keys, verified targets"],
            ["O7 Measured quality", "Precision 0.950, recall 0.826, F1 0.884; scans in 5–6 s; 17 of 32 findings fixed in the remediation cycle"],
        ],
        caption="Benefits achieved against the objectives", widths=[5.0, 11.2], size=9.5)
    r.p("Quantitatively, the platform found 19 of 23 labelled vulnerabilities with one false positive and no "
        "findings on the secure control endpoint, completes a scan of nine operations in about five seconds, and "
        "showed the effect of a fix within one pipeline run (32 → 15 findings, 5 → 0 critical). Qualitatively, "
        "it moves API security testing from a late, manual activity to routine feedback in the delivery pipeline, "
        "in a form developers already use (test results, links to evidence and remediation).")
    r.h2("10.2 Recommendations and future work")
    r.bullets([
        "Extend coverage to the remaining OWASP API Security Top 10 (2023) categories, starting with API5 "
        "(broken function level authorization) and API7 (server-side request forgery).",
        "Add stateful test sequences (create–read–update–delete chains) inspired by RESTler to improve BOLA and "
        "business-flow testing.",
        "Use machine-learning techniques to prioritize findings and further reduce false positives.",
        "Support API discovery from traffic for APIs without specifications, and GraphQL APIs.",
        "Integrate with issue trackers (Jira, GitHub Issues), pull-request comments and notifications.",
        "Add enterprise features: single sign-on (SAML/OIDC), audit logs and per-tenant usage reports; extend the "
        "existing trend chart into richer dashboards.",
        "Validate detection quality on additional, independently labelled APIs.",
    ])


def annexures(r):
    r.h1("ANNEXURE-1: SURVEY QUESTIONNAIRE")
    r.p("Not applicable. No survey was conducted in this project; the evaluation is experimental (Section 4.2).")

    r.h1("ANNEXURE-2: COMPUTER PROGRAMS / CODE")
    r.p("The source code is maintained in a private Git repository (`github.com/muskan2008/api-security-platform`) "
        "and can be made available to the examiners on request. The main components are listed below with "
        "approximate line counts.")
    r.table(
        ["File / module (backend/app)", "Description", "Lines"],
        [
            ["main.py", "FastAPI application entry point", "~145"],
            ["api/routes.py", "Scan API endpoints", "~250"],
            ["api/auth_routes.py", "Authentication endpoints", "~195"],
            ["api/webhook_routes.py", "CI/CD endpoints: Jenkins upload, webhooks, CI reports", "~450"],
            ["api/history_routes.py", "History, trends and comparison", "~240"],
            ["api/tenancy_routes.py", "Organizations, projects, API keys, targets", "~205"],
            ["parsers/openapi_parser.py", "OpenAPI 3 / Swagger 2 parser", "~275"],
            ["scanner/scanner.py", "Asynchronous scan engine", "~225"],
            ["detectors/bola_detector.py", "BOLA detector", "~235"],
            ["detectors/auth_detector.py", "Authentication detector", "~290"],
            ["detectors/data_exposure_detector.py", "Data exposure detector", "~300"],
            ["detectors/rate_limit_detector.py", "Rate limiting detector", "~200"],
            ["detectors/injection_detector.py", "Injection detector", "~370"],
            ["reporters/report_generator.py, pdf_generator.py, junit.py", "HTML/JSON, PDF and JUnit reports", "~545"],
            ["auth/auth.py, core/security.py", "JWT authentication, sessions, throttling, security helpers", "~335"],
            ["services/scan_service.py, job_service.py, tenancy.py", "Scan persistence, durable jobs, tenancy rules", "~765"],
            ["migrate.py, migrations/", "Database migrations (Alembic, 3 revisions)", "~125 + revisions"],
        ],
        caption="Backend modules", widths=[6.0, 8.0, 2.2], size=9)
    r.table(
        ["File", "Description"],
        [
            ["frontend/src/App.js, components/*.js, services/api.js", "React dashboard (8 components) and API client"],
            ["Containerfile, frontend/Containerfile, compose.yaml", "Container images and local multi-service setup (Podman)"],
            ["vulnerable-api/app.py, openapi.yaml", "Intentionally vulnerable test API and its specification"],
            ["Jenkinsfile", "Application pipeline: Build → Deploy to test → API Security Scan"],
            ["infra/platform/main.tf, Jenkinsfile", "Azure platform infrastructure and its delivery pipeline"],
            ["infra/jenkins/main.tf, image/Containerfile", "Jenkins on Azure with Azure CLI and Terraform"],
            ["cli/asp.py", "Command-line client for any CI system"],
            ["benchmarks/run_benchmark.py, ground_truth/", "Labelled detection-quality benchmark"],
            ["backend/tests/, frontend/src/*.test.js", "149 backend and 18 frontend automated tests"],
        ],
        caption="Frontend, infrastructure, pipeline and test files", widths=[7.0, 9.2], size=9)
    r.p("In total the implementation comprises about 6,000 lines of Python in the backend (plus about 2,000 lines "
        "of tests), about 1,850 lines of JavaScript/React, and about 1,000 lines of Terraform, Jenkinsfiles, "
        "Containerfiles and compose configuration. Figure 24 shows the core of the Jenkins scan stage.")
    r.code('''stage('API Security Scan') {
    steps {
        withCredentials([string(credentialsId: 'asp-ci-api-key', variable: 'ASP_API_KEY')]) {
            sh \'\'\'
                curl -sS --fail-with-body -H "X-API-Key: $ASP_API_KEY" \\
                  -F "spec_file=@$SPEC_FILE" -F "target_url=$TARGET_URL" \\
                  -F "fail_on_severity=$FAIL_ON_SEVERITY" -F "job_name=$JOB_NAME" \\
                  "$PLATFORM_URL/api/v1/webhook/jenkins/upload" -o security-results/queued.json
            \'\'\'
            // poll links.status until completed, then download result, JUnit XML and reports
        }
        script {
            def result = readJSON(file: 'security-results/result.json')
            if (!result.gate.passed) {
                unstable('API security quality gate failed: see Test Results and the dashboard.')
            }
        }
    }
}''', caption="Core of the Jenkins API Security Scan stage (abridged)")

    r.h1("ANNEXURE-3: DETAILED WORKINGS")
    r.h2("A3.1 Benchmark ground truth")
    r.p("The benchmark ground truth labels 23 vulnerabilities in the test API by OWASP category, method and path. "
        "Table 21 lists the operations and their labelled categories.")
    r.table(
        ["Operation", "Labelled categories", "Detected"],
        [
            ["POST /api/auth/login", "API2, API4, API8 (SQL injection)", "API4, API8 (API2 missed)"],
            ["GET /api/users/{user_id}", "API1, API2, API3, API4", "All"],
            ["GET /api/orders/{order_id}", "API1, API2, API4", "All"],
            ["GET /api/users", "API2, API3, API4", "All"],
            ["POST /api/search", "API4, API8 (SQL injection)", "All"],
            ["GET /api/status", "API4", "API4 (+1 false positive: API2)"],
            ["GET /api/debug", "API2, API3, API4, API8 (debug exposure)", "API2, API3, API4 (API8 missed)"],
            ["GET /api/admin/users", "API2, API3, API4", "API4 (API2, API3 missed)"],
            ["GET /api/secure/orders/{order_id}", "None (secure control)", "No findings"],
        ],
        caption="Benchmark operations and labelled categories", widths=[5.4, 5.6, 5.2], size=9)
    r.p("Note: the table is a readable summary of the ground-truth file `benchmarks/ground_truth/vulnerable-api.yaml`; "
        "the exact tuple-level results are in `benchmarks/results/benchmark_summary.json` and can be reproduced with "
        "`python benchmarks/run_benchmark.py --runs 3`.")
    r.h2("A3.2 Metric calculation (overall)")
    r.p("Precision = 19 / (19 + 1) = 0.950. Recall = 19 / (19 + 4) = 0.826. F1 = 2 × 0.950 × 0.826 / (0.950 + 0.826) "
        "= 0.884.")
    r.h2("A3.3 Test environment")
    r.bullets([
        "Local: Podman containers (API, dashboard, PostgreSQL, test API) on a Windows laptop; test API bound to loopback.",
        "Cloud: Azure Container Apps environment in Central India; test API with internal-only ingress; platform "
        "with HTTPS ingress; PostgreSQL Flexible Server with TLS.",
        "Test identities: two users of the test API (identity A owns orders 1 and 2; identity B owns order 3).",
    ])
    r.h2("A3.4 Quality-gate rule")
    r.p("For a threshold t ∈ {critical, high, medium, low}, the number of blocking findings is the sum of the "
        "finding counts at severity rank ≥ rank(t). The gate passes when the scan completed without execution "
        "errors and the number of blocking findings is zero. With threshold high, the after-remediation scan had "
        "0 critical + 4 high = 4 blocking findings, so the gate failed.")

    r.h1("ANNEXURE-4: USER GUIDE (SUMMARY)")
    r.numbered([
        "Sign in to the dashboard with the account provided by the platform administrator.",
        "Projects tab: create an organization (or ask its owner to add you), then create a project and choose the "
        "fail threshold.",
        "Add the host of your test environment under Scan targets and verify it (DNS TXT record or HTTP file), "
        "or ask the platform administrator to approve an internal host.",
        "Create a project API key and store it in Jenkins as a Secret text credential named `asp-ci-api-key`.",
        "Add the API Security Scan stage (Annexure-2) to your Jenkinsfile, with PLATFORM_URL, TARGET_URL and "
        "SPEC_FILE parameters. Other CI systems can use `cli/asp.py`.",
        "After a build, follow the Dashboard link printed in the console, or open Test Results in Jenkins; use the "
        "History tab to compare scans after fixes.",
    ])


def back_matter(r):
    r.h1("REFERENCES")
    r.references()

    r.h1("GLOSSARY")
    r.table(
        ["Term", "Meaning"],
        [
            ["API", "Application Programming Interface: a defined way for software systems to communicate"],
            ["REST", "Representational State Transfer, an architectural style for web APIs"],
            ["OpenAPI / Swagger", "Machine-readable specification format describing REST APIs (Swagger is the former name)"],
            ["OWASP", "Open Worldwide Application Security Project, which publishes application-security guidance"],
            ["BOLA", "Broken Object Level Authorization: a user can access objects that belong to another user"],
            ["IDOR", "Insecure Direct Object Reference, an older name for BOLA-type flaws"],
            ["CWE", "Common Weakness Enumeration, a catalogue of software weakness types"],
            ["CVSS", "Common Vulnerability Scoring System, used to express severity"],
            ["JWT", "JSON Web Token, a signed token used for authentication"],
            ["DAST", "Dynamic Application Security Testing: testing a running application from outside"],
            ["CI/CD", "Continuous Integration and Continuous Delivery/Deployment"],
            ["DevSecOps", "Integration of security practices into DevOps pipelines"],
            ["Quality gate", "Rule that marks a build unstable or failed when serious findings exist"],
            ["JUnit XML", "Test-result file format understood by CI servers"],
            ["Jenkins", "Open-source automation server used for the CI/CD pipelines"],
            ["Terraform", "Infrastructure-as-code tool used to create the Azure resources"],
            ["Infrastructure as code", "Managing infrastructure through versioned configuration files"],
            ["Container / OCI image", "Packaged application with its dependencies, runnable by Podman or Docker"],
            ["Podman", "Daemonless container engine compatible with OCI/Docker images"],
            ["Azure Container Apps", "Microsoft Azure service that runs containers without managing servers"],
            ["Managed identity", "Azure identity that lets a service access other Azure resources without stored passwords"],
            ["Tenant / organization", "A customer company using the platform with its own users, projects and keys"],
            ["Verified target", "A host whose ownership an organization has proven; only these may be scanned with project keys"],
            ["Precision / Recall / F1", "Detection-quality metrics: share of reported findings that are real; share of real "
                                        "vulnerabilities found; their harmonic mean"],
            ["TP / FP / FN", "True positive, false positive, false negative"],
        ],
        caption="Glossary of terms", widths=[4.2, 12.0], size=9.5)

    r.h1("SUMMARY OF HOW THE FEEDBACK FOR THE PROJECT OUTLINE AND MID-SEMESTER REPORT HAS BEEN ADDRESSED")
    r.p("[[Replace the rows below with the actual comments received from the Faculty Examiner/Mentor on the Project "
        "Outline and the Mid-Semester Report. If no comments were received, state that here.]]")
    r.table(
        ["Stage", "Feedback received", "How it was addressed", "Where in this report"],
        [
            ["Project Outline", "[[Feedback point 1]]", "[[Action taken]]", "[[Section]]"],
            ["Project Outline", "[[Feedback point 2]]", "[[Action taken]]", "[[Section]]"],
            ["Mid-Semester Report", "[[Feedback point 1]]", "[[Action taken]]", "[[Section]]"],
            ["Mid-Semester Report", "[[Feedback point 2]]", "[[Action taken]]", "[[Section]]"],
        ],
        caption="Feedback and how it was addressed", widths=[3.2, 4.6, 5.2, 3.2], size=9.5)
    r.p("In addition, the following improvements were made after the mid-semester review: the deployment target "
        "was concretized (Microsoft Azure with Terraform and Jenkins); estimated accuracy was replaced by a "
        "measured, reproducible benchmark; OWASP 2019 and 2023 terminology was clarified (Section 6.2); and the "
        "scope, objectives and limitations were stated explicitly (Sections 2 and 3).")


def particulars(r):
    r.h1("PARTICULARS OF THE STUDENT, SUPERVISOR AND ADDITIONAL EXAMINER")
    r.center("BIRLA INSTITUTE OF TECHNOLOGY & SCIENCE, PILANI", size=12, bold=True, space_after=0)
    r.center("Work Integrated Learning Programmes Division (WILPD)", size=11.5, space_after=8)
    r.p("**Particulars of Student**", keep=True)
    r.table(["Particular", "Details"], [
        ("Student ID", "2024TM93561"),
        ("Student Name", "Muskan Sabharwal"),
        ("Student E-mail Address", "muskanbuzo@gmail.com"),
        ("Employing Organization and Location", "Thales, Bangalore"),
        ("Programme Name", "M.Tech. in Software Engineering"),
        ("Semester", "First Semester 2026-2027"),
        ("Project Title", "Design and Development of a Cloud-Based Automated API Security Testing and "
                          "Vulnerability Detection Platform Using OWASP API Security Standards"),
    ], widths=[6.0, 10.2], size=9)
    r.p("**Particulars of the Supervisor and Additional Examiner**", keep=True)
    r.table(["Particular", "Supervisor", "Additional Examiner"], [
        ("Name", "Vishal", "Abhishek Singh"),
        ("Qualification", "B.Tech.", "M.Tech."),
        ("Designation", "Software Engineer 2", "Senior Technical Lead"),
        ("Employing Organization and Location", "Microsoft, Bangalore", "Thales, Bangalore"),
        ("Phone No. (with STD code)", "7015657118", "9035593309"),
        ("E-mail Address", "vishalturan192@gmail.com", "abhishek06091991@gmail.com"),
    ], widths=[5.4, 5.4, 5.4], size=9)
    r.p("**Remarks of the Supervisor on the Final Project Report**", keep=True)
    r.p("[[To be written by the supervisor after reviewing this final report, for example: The student has "
        "completed the project as per the agreed objectives. The platform parses API specifications, runs five "
        "OWASP-aligned detectors, produces reports and is deployed on Microsoft Azure with an automated Jenkins "
        "build–deploy–scan pipeline. Detection quality was measured on a labelled benchmark. I have reviewed the "
        "Final Project Report and recommend it for evaluation.]]", size=10.5, spacing=1.15)
    sig = r.doc.add_table(rows=2, cols=3)
    for i, label in enumerate(("Signature of Student", "Signature of Supervisor", "Signature of Additional Examiner")):
        sig.rows[0].cells[i].text = "\n\n" + label
        sig.rows[1].cells[i].text = "Name: " + ("Muskan Sabharwal", "Vishal", "Abhishek Singh")[i]
        for row in sig.rows:
            for para in row.cells[i].paragraphs:
                para.alignment = WD_ALIGN_PARAGRAPH.CENTER
                para.paragraph_format.line_spacing = 1.0
                for run in para.runs:
                    run.font.size = Pt(10.5)
    r.p("Place: Bangalore          Date: [[date]]")


def build(r):
    resources(r)
    risks(r)
    issues(r)
    conclusions(r)
    annexures(r)
    back_matter(r)
    particulars(r)
