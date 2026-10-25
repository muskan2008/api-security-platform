"""Sections 1-5 and Chapter 6 part 1 (literature review, research gaps, requirements, design)."""


def problem(r):
    r.h1("1. REQUIREMENT STATEMENT / PROBLEM STATEMENT")
    r.p("APIs have become the main way in which web, mobile and partner applications exchange data. Each "
        "endpoint exposes business objects and operations directly, so authorization, authentication, data "
        "minimization, resource limits and input handling must be correct for every operation. The OWASP API "
        "Security Top 10 {cite:owasp2023} documents that the most common API weaknesses are not exotic: an "
        "attacker changes an object identifier and receives another customer's record, uses a missing or weak "
        "authentication check, reads fields the client never needed, sends unlimited requests, or injects a "
        "query into an input field.")
    r.p("In most development teams, including the environment in which this project was carried out, API "
        "security testing has three practical problems. First, it is largely **manual**: a security specialist "
        "explores the API with an interception proxy late in the release cycle. Second, it is **disconnected from "
        "the delivery pipeline**: APIs change many times a week, but security tests do not run on each change "
        "and cannot stop a release automatically. Third, results are **hard for developers to act on**: generic "
        "web scanners do not understand the API specification, produce findings without endpoint context, and "
        "rarely provide remediation advice in the developer's vocabulary.")
    r.p("**Problem statement.** There is a need for an automated, specification-driven API security testing "
        "service that (a) generates and executes OWASP-aligned security tests directly from an OpenAPI/Swagger "
        "specification, (b) runs inside the CI/CD pipeline and can block a release when serious findings exist, "
        "(c) gives developers actionable, evidence-based reports, and (d) is available centrally in the cloud "
        "for several teams and organizations without local installation, while only testing systems that the "
        "requester is authorized to test.")


def objectives(r):
    r.h1("2. PROJECT OBJECTIVES")
    r.p("The objectives were defined at the outline stage and refined after the literature review. They are "
        "stated in SMART form (specific, measurable, achievable, relevant and time-bound); each objective is "
        "traced to its evidence in Section 5.2.")
    r.table(
        ["No.", "Objective", "Measure of success", "Target date"],
        [
            ["O1", "Review API security risks, the OWASP API Security Top 10, NIST SP 800-115 and at least eight "
                   "existing tools, and identify the gaps a new platform should address",
             "Tool comparison and gap analysis documented", "20 Aug 2026"],
            ["O2", "Design a modular platform that parses OpenAPI 3 and Swagger 2 specifications and generates "
                   "security test cases from them",
             "Architecture, data model and API contract documented; parser handles both formats",
             "10 Sep 2026"],
            ["O3", "Implement detectors for five OWASP API risk areas: BOLA (API1), authentication (API2), data "
                   "exposure (API3), rate limiting (API4) and injection",
             "Five detectors run against a test API and produce normalized findings", "15 Oct 2026"],
            ["O4", "Provide developer-oriented results: web dashboard with history, trends and comparison, and "
                   "PDF, HTML, JSON and JUnit XML reports",
             "All views and four report formats available and tested", "15 Oct 2026"],
            ["O5", "Integrate the platform into CI/CD with an automatic quality gate",
             "Jenkins pipeline scans on every push and marks the build unstable on blocking findings; GitHub/"
             "GitLab webhooks and a CLI available", "25 Oct 2026"],
            ["O6", "Deploy the platform on a public cloud with repeatable, automated delivery and secure use by "
                   "several organizations",
             "Running on Microsoft Azure via Terraform and Jenkins; organizations, roles, project keys and "
             "verified targets enforced", "25 Oct 2026"],
            ["O7", "Measure detection quality and performance against a labelled test API",
             "Precision, recall and F1 per category; scan and report times; target precision ≥ 0.90 and "
             "recall ≥ 0.75", "22 Oct 2026"],
        ],
        caption="Project objectives", widths=[1.2, 6.8, 5.8, 2.2], size=9.5)


def scope(r):
    r.h1("3. PROJECT SCOPE")
    r.h2("3.1 In scope")
    r.bullets([
        "REST/HTTP APIs that are described by an OpenAPI 3.x or Swagger 2.0 specification in YAML or JSON.",
        "Five detection areas: broken object-level authorization (API1:2023), broken authentication (API2:2023), "
        "excessive data exposure as part of broken object property level authorization (API3:2023), missing or "
        "weak rate limiting as part of unrestricted resource consumption (API4:2023), and SQL, NoSQL and "
        "OS-command injection (CWE-89, CWE-943, CWE-78).",
        "A web dashboard (scan configuration, results, history, trends, comparison, projects) and reports in "
        "PDF, HTML, JSON and JUnit XML.",
        "CI/CD integration: a Jenkins pipeline stage with a quality gate (primary), GitHub and GitLab webhooks, a "
        "generic webhook and a command-line client.",
        "Multi-tenancy: organizations, members with roles, projects, project API keys, verified scan targets and "
        "monthly quotas.",
        "Deployment on Microsoft Azure (Container Apps, Container Registry, Database for PostgreSQL, Storage), "
        "provisioned with Terraform and delivered by Jenkins; local execution with Podman.",
        "Validation against an intentionally vulnerable test API with labelled ground truth.",
    ])
    r.h2("3.2 Out of scope")
    r.bullets([
        "The other five OWASP API Security Top 10 (2023) categories: API5 broken function level authorization, "
        "API6 unrestricted access to sensitive business flows, API7 server-side request forgery, API8 security "
        "misconfiguration (beyond verbose errors and debug data) and API9/API10 inventory and unsafe consumption "
        "of APIs.",
        "GraphQL, gRPC and SOAP APIs, and APIs without a machine-readable specification (API discovery).",
        "Business-logic flaws that require understanding of the application's domain.",
        "Testing any system without the explicit authorization of its owner; production traffic or production "
        "data of real customers.",
    ])
    r.h2("3.3 Limitations")
    r.bullets([
        "Findings are heuristic security checks, not a certification that an API is secure. A clean scan means "
        "that the implemented checks found nothing, not that no vulnerability exists.",
        "Detection quality was measured on one synthetic, intentionally vulnerable API; the figures are "
        "indicative and are not a statistically representative measure across real-world APIs.",
        "BOLA testing between two identities assumes that object 1 belongs to the first test identity; on other "
        "APIs, object ownership has to be established by the tester.",
        "The platform does not use a public dataset; all measurements come from the project's own test API and "
        "deployment.",
    ])


def methodology(r):
    r.h1("4. METHODOLOGY")
    r.p("The project followed a **software product development** methodology combined with an **experimental "
        "evaluation**. Development was iterative: each increment added a capability (parsing, a detector, "
        "reporting, CI integration, cloud deployment, multi-tenancy), was covered by automated tests and was "
        "demonstrated end to end before the next increment started. The security-testing approach follows the "
        "planning, execution and reporting phases recommended by NIST SP 800-115 {cite:nist800115} and the OWASP "
        "Web Security Testing Guide {cite:owaspwstg}, and the development practices follow the NIST Secure "
        "Software Development Framework {cite:nistssdf}.")
    r.h2("4.1 Phases")
    r.numbered([
        "**Literature review and outline (1–20 Aug 2026).** Study of API security risks, the OWASP API Security "
        "Top 10 (2019 and 2023 editions), NIST SP 800-115, research on automated REST API testing, and eight "
        "existing tools; gap analysis; definition of objectives and scope.",
        "**System design (21 Aug–10 Sep 2026).** Architecture, module boundaries, API data model, test-case "
        "generation flow, scanner execution model, finding structure, reporting, database design and technology "
        "selection.",
        "**Implementation and integration (Sep–Oct 2026).** Backend, detectors, reports, dashboard, "
        "authentication, history, webhooks; then integration, defect fixing and hardening.",
        "**Testing and validation (Oct 2026).** Automated unit and integration tests; a labelled benchmark "
        "measuring precision, recall and F1; performance measurement.",
        "**Cloud deployment and CI/CD (Oct 2026).** Terraform provisioning on Microsoft Azure, Jenkins pipelines "
        "for build–deploy–scan and for delivery of the platform itself, multi-tenancy and the command-line client.",
        "**Documentation (Oct–Nov 2026).** User and API documentation, architecture documentation and this report.",
    ])
    r.h2("4.2 Evaluation method")
    r.p("The evaluation is experimental. The population is the set of API operations of an intentionally "
        "vulnerable test API written for this project (nine operations with known weaknesses and one correctly "
        "secured control operation). A ground-truth file lists 23 labelled vulnerabilities as tuples of OWASP "
        "category, HTTP method and path. The platform is run three times in two scenarios (one test identity and "
        "two test identities) and its findings are compared with the ground truth. Standard information-retrieval "
        "metrics are used {cite:powers2011}: precision = TP/(TP+FP), recall = TP/(TP+FN) and F1, their harmonic "
        "mean. Performance is measured as the number of HTTP requests, scan duration and report generation time. "
        "A second, practical evaluation uses the deployed system: the test API is remediated, redeployed by the "
        "pipeline and rescanned, and the before/after findings are compared.")
    r.h2("4.3 Tools")
    r.p("Python 3.12, FastAPI, SQLAlchemy, Alembic and ReportLab for the backend; React 18 and Material-UI for "
        "the dashboard; PostgreSQL 16; pytest and Jest for automated tests; Podman for local containers; "
        "Terraform, Microsoft Azure and Jenkins for deployment and delivery; Git and GitHub for version control.")
    r.h2("4.4 Ethical and legal controls")
    r.p("Security testing sends attack-like traffic. All testing was performed only against the project's own "
        "intentionally vulnerable API, in an isolated local environment and an internal-only Azure environment. "
        "The platform itself enforces this rule: targets must be on an allow-list, and organizations must prove "
        "ownership of a host before their API keys may scan it (Section 6.11).")


def plan_vs_progress(r):
    r.h1("5. PLAN VS PROGRESS")
    r.h2("5.1 Milestones")
    r.table(
        ["Milestone / Activity", "Planned timeline", "Deliverable", "Status"],
        [
            ["Literature review & outline", "01–20 Aug 2026",
             "OWASP/NIST study, eight-tool comparison, gap analysis, objectives and scope", "Completed"],
            ["System design", "21 Aug–10 Sep 2026",
             "Architecture, module specifications, parser/scanner flow, database and API design", "Completed"],
            ["Core implementation", "Sep–mid Oct 2026",
             "Backend, parser, scanner, five detectors, reports, dashboard, authentication, history", "Completed"],
            ["Integration & hardening", "late Sep–Oct 2026",
             "Webhooks, persistence and migrations, security controls, defect fixing", "Completed"],
            ["Testing & validation", "Oct 2026",
             "149 backend and 18 frontend tests; labelled benchmark; performance figures", "Completed"],
            ["Cloud deployment & CI/CD (scope extension)", "20–25 Oct 2026",
             "Azure via Terraform; Jenkins build–deploy–scan and platform delivery pipelines", "Completed"],
            ["Multi-tenancy & CLI (scope extension)", "22–24 Oct 2026",
             "Organizations, roles, project keys, verified targets, quotas, command-line client", "Completed"],
            ["Final documentation", "Oct–Nov 2026", "Documentation and final report", "Completed"],
        ],
        caption="Milestones, timelines and status", widths=[4.5, 3.2, 6.5, 2.0], size=9.5)
    r.figure("fig_gantt.png", "Project schedule (Gantt chart); orange bars are scope extensions", width_cm=16)
    r.h2("5.2 Objective traceability")
    r.table(
        ["Objective", "Status", "Evidence"],
        [
            ["O1 Literature review and gap analysis", "Achieved", "Sections 6.1–6.4"],
            ["O2 Specification-driven design", "Achieved", "Sections 6.5–6.7; parser supports OpenAPI 3 and Swagger 2"],
            ["O3 Five detectors", "Achieved", "Section 6.8; detector tests; benchmark (Section 6.13)"],
            ["O4 Dashboard and four report formats", "Achieved", "Sections 6.9 and 6.10; Figures 6–13"],
            ["O5 CI/CD with quality gate", "Achieved", "Section 6.12; Jenkins console evidence (Figures 17 and 20)"],
            ["O6 Cloud deployment and multi-tenancy", "Achieved", "Sections 6.11 and 6.12; live Azure deployment"],
            ["O7 Measured detection quality", "Achieved (precision 0.950 ≥ 0.90; recall 0.826 ≥ 0.75)",
             "Section 6.13; benchmark results"],
        ],
        caption="Objective traceability", widths=[5.5, 4.0, 6.7], size=9.5)
    r.h2("5.3 Deviations from the plan and their reasons")
    r.bullets([
        "**Container engine.** The plan assumed Docker and docker-compose. Docker Desktop was not available on "
        "the development machine, so the project uses Podman with standard OCI Containerfiles and a compose "
        "file, which also run unchanged with Docker {cite:podman}. Container images for the cloud are built "
        "remotely by Azure Container Registry, so no local container engine is required for deployment.",
        "**Cloud provider.** The outline referred to a generic cloud and listed AWS documentation. The platform "
        "was deployed on Microsoft Azure because an Azure subscription was available to the project; Azure "
        "Container Apps provides managed HTTPS ingress and scale settings without managing virtual machines "
        "{cite:azurecontainerapps}.",
        "**Measured instead of estimated accuracy.** An earlier draft reported estimated detection accuracy per "
        "detector. These estimates were replaced by a reproducible, labelled benchmark (Section 6.13).",
        "**Scope extensions.** Automated delivery with Jenkins and Terraform, multi-tenancy and the command-line "
        "client were added in the last two weeks after the core objectives were met, to make the platform usable "
        "by more than one team and to demonstrate the complete build–deploy–scan loop.",
    ])


def literature(r):
    r.h1("6. DETAILED DESCRIPTION OF THE PROJECT")
    r.p("This chapter presents the literature review and research gaps (6.1–6.4), the requirements and design "
        "(6.5–6.7), the implementation (6.8–6.12), and the evaluation results and discussion (6.13–6.15).")
    r.h2("6.1 Literature review: why APIs need dedicated security testing")
    r.p("An API exposes application functionality as explicit operations with parameters, object identifiers "
        "and structured responses. REST, the dominant architectural style for web APIs {cite:fielding2000}, "
        "makes resources directly addressable, for example `GET /api/orders/{order_id}`. This is convenient for "
        "clients, but it also means that every request must be authorized for the specific object, that "
        "responses must not expose more properties than the client needs, and that inputs reach back-end "
        "queries. Traditional web vulnerability scanners crawl HTML pages and forms; they do not know which "
        "operations an API offers, which parameters are object identifiers or which security scheme protects "
        "an endpoint. API-specific testing therefore needs the API description as input.")
    r.p("The OpenAPI Specification {cite:openapi} provides this description in a machine-readable form: paths, "
        "methods, parameters, request bodies, response schemas and security schemes. Because most API teams "
        "already maintain an OpenAPI document for documentation and client generation, it is a natural, "
        "low-effort input for automated security testing.")
    r.h2("6.2 Literature review: OWASP API Security Top 10 as the baseline")
    r.p("The OWASP API Security Top 10 is the most widely used taxonomy of API risks. The 2023 edition "
        "{cite:owasp2023} revised the 2019 edition {cite:owasp2019}. Table 4 summarizes the 2023 categories and "
        "how this project covers them.")
    r.table(
        ["ID (2023)", "Category", "Coverage in this project"],
        [
            ["API1", "Broken Object Level Authorization", "BOLA detector: unauthenticated access, ID manipulation, cross-user access"],
            ["API2", "Broken Authentication", "Authentication detector: missing/invalid tokens, alg=none, bypass headers, weak credentials"],
            ["API3", "Broken Object Property Level Authorization", "Partly: excessive data exposure of sensitive properties"],
            ["API4", "Unrestricted Resource Consumption", "Partly: missing/weak rate limiting and rate-limit headers"],
            ["API5", "Broken Function Level Authorization", "Not covered (future work)"],
            ["API6", "Unrestricted Access to Sensitive Business Flows", "Not covered (business logic)"],
            ["API7", "Server Side Request Forgery", "Not covered (future work)"],
            ["API8", "Security Misconfiguration", "Partly: verbose error messages; injection findings carry the API8 label"],
            ["API9", "Improper Inventory Management", "Not covered"],
            ["API10", "Unsafe Consumption of APIs", "Not covered"],
        ],
        caption="OWASP API Security Top 10 (2023) and project coverage", widths=[1.8, 5.7, 8.7], size=9.5)
    r.p("An important terminology point is that **injection was category API8 in the 2019 list** (\"Injection\"), "
        "while in the 2023 list API8 is \"Security Misconfiguration\" and injection is no longer a separate "
        "category {cite:owasp2019,owasp2023}. The platform's injection detector targets SQL, NoSQL and OS-command "
        "injection, identified by CWE-89, CWE-943 and CWE-78 {cite:cwe}. For continuity with the project "
        "outline, its findings keep the API8 label, and this report always names the CWE identifiers so that the "
        "coverage is not overstated. In total, the five detectors address five of the ten 2023 categories, three "
        "of them only partially.")
    r.h2("6.3 Literature review: testing methodology and automated REST API testing")
    r.p("NIST SP 800-115 {cite:nist800115} describes security testing as a planned activity with defined "
        "objectives, rules of engagement, controlled execution and documented results. The OWASP Web Security "
        "Testing Guide {cite:owaspwstg} provides detailed test procedures for authentication, authorization and "
        "input validation that are directly applicable to APIs. Two consequences shaped this project: tests are "
        "run only against authorized targets, and evidence and remediation advice are a first-class part of "
        "each finding.")
    r.p("Academic research on automated REST API testing has mostly focused on functional fault finding. "
        "RESTler {cite:restler} infers dependencies between operations from the OpenAPI specification and "
        "generates stateful request sequences to find server errors. EvoMaster {cite:evomaster} uses "
        "search-based test generation to maximize code coverage and fault detection. A recent survey "
        "{cite:golmohammadi2023} shows that most REST testing tools detect crashes (HTTP 500 responses) and "
        "schema violations, and that security-specific oracles—for example, \"user B can read user A's "
        "object\"—are much less developed. This project complements that work: it uses simpler, targeted "
        "request generation, but each detector has an explicit security oracle tied to an OWASP category and "
        "a CWE.")
    r.p("Severity is expressed in four levels (critical, high, medium, low) that are aligned with the "
        "qualitative bands of CVSS v3.1 {cite:cvss31}; each finding also carries an indicative CVSS base score "
        "and a CWE identifier so that it can be compared with findings from other tools.")
    r.h2("6.4 Existing tools and research gaps")
    r.p("Eight tools were compared to understand what existing products offer and where a new platform adds "
        "value. Table 5 summarizes the comparison.")
    r.table(
        ["Tool", "Type", "API specification input", "CI/CD integration", "Observation for this project"],
        [
            ["Burp Suite {cite:burp}", "Commercial proxy and scanner", "Import via extension", "Enterprise edition",
             "Very powerful manual testing; expert-driven"],
            ["OWASP ZAP {cite:zap}", "Open-source DAST", "OpenAPI add-on", "Docker/CLI scans",
             "Good automation reference; generic web rules"],
            ["Postman {cite:postman}", "API development platform", "Native", "Newman CLI",
             "Functional testing; security checks must be scripted"],
            ["SoapUI {cite:soapui}", "API functional testing", "Native", "CLI runner",
             "Structured test execution; limited security scans"],
            ["Acunetix {cite:acunetix}", "Commercial DAST", "OpenAPI import", "Yes",
             "Broad web coverage; commercial licence"],
            ["Checkmarx {cite:checkmarx}", "Enterprise AppSec suite", "Yes (DAST/API)", "Yes",
             "Enterprise integration; heavy for small teams"],
            ["42Crunch {cite:crunch42}", "API security platform", "Native (audit + scan)", "Yes",
             "API-specific; strong contract audit"],
            ["StackHawk {cite:stackhawk}", "Developer-centric DAST", "OpenAPI", "Native",
             "CI-first design; based on ZAP engine"],
        ],
        caption="Comparison of existing API security testing tools", widths=[2.9, 3.0, 2.9, 2.6, 4.8], size=9)
    r.p("The comparison identified four gaps that the platform addresses:")
    r.bullets([
        "**Automation gap.** Open-source options require manual configuration or scripting to test API-specific "
        "risks such as BOLA; the platform derives tests directly from the specification.",
        "**CI/CD gap.** Many tools can be run in a pipeline, but returning a clear pass/fail decision with "
        "findings shown as test results needs extra glue code; the platform provides a quality gate and JUnit "
        "output natively.",
        "**Reporting gap.** Generic scanners report URLs and payloads; developers need the operation, the OWASP "
        "category, the evidence and the fix. The platform normalizes every finding to this structure.",
        "**Cloud-accessibility gap.** Commercial API security platforms are hosted but licensed per seat; "
        "open-source tools are installed locally. The platform is a hosted, multi-tenant service that teams use "
        "through a browser and their CI pipeline.",
    ])
    r.h3("Research questions")
    r.numbered([
        "Can OWASP-aligned API security tests be generated automatically from an OpenAPI specification without "
        "manual test scripting?",
        "What detection quality (precision and recall) can such specification-driven detectors achieve on an API "
        "with known vulnerabilities?",
        "Can the testing be embedded in a build–deploy–scan pipeline so that each change is scanned and serious "
        "findings stop the release automatically?",
        "Can one hosted platform serve several organizations securely, including ensuring that each organization "
        "only scans systems it owns?",
    ])


def requirements_and_design(r):
    r.h2("6.5 Requirements")
    r.table(
        ["ID", "Functional requirement"],
        [
            ["FR1", "Accept an OpenAPI 3 or Swagger 2 specification (file upload, URL or CI upload) and a target URL"],
            ["FR2", "Generate and execute security tests for each operation with the selected detectors"],
            ["FR3", "Normalize findings (severity, OWASP category, CWE, CVSS, endpoint, evidence, remediation)"],
            ["FR4", "Show results, history, trends and before/after comparison in a web dashboard"],
            ["FR5", "Produce PDF, HTML, JSON and JUnit XML reports"],
            ["FR6", "Authenticate users (JWT) and restrict each user to scans they own or share through an organization"],
            ["FR7", "Integrate with Jenkins, GitHub, GitLab and generic CI; return a quality-gate decision"],
            ["FR8", "Support organizations, roles, projects, project API keys, verified targets and quotas"],
        ],
        caption="Functional requirements", widths=[1.5, 14.7], size=9.5)
    r.table(
        ["ID", "Non-functional requirement", "How it is met"],
        [
            ["NFR1", "Only authorized targets are tested", "Host allow-list; verified targets for project keys; URL validation"],
            ["NFR2", "Bounded load on the target", "Configurable concurrency (default 5), timeouts, limited burst size"],
            ["NFR3", "Sensitive evidence is minimized", "Passwords, tokens, SSNs and card numbers are redacted before storage"],
            ["NFR4", "Credentials are protected", "bcrypt password hashes; hashed API keys; managed identity for cloud access"],
            ["NFR5", "Reproducible deployment", "Infrastructure as code (Terraform); versioned database migrations"],
            ["NFR6", "Maintainability", "Modular layers; 149 backend and 18 frontend automated tests"],
            ["NFR7", "Usability for developers", "Findings with evidence and remediation; links from CI to the dashboard"],
            ["NFR8", "Performance", "A scan of about ten operations completes in seconds"],
        ],
        caption="Non-functional requirements", widths=[1.6, 5.4, 9.2], size=9.5)
    r.h2("6.6 System architecture")
    r.p("The platform uses a layered architecture (Figure 2) so that each layer can change without redesigning "
        "the others. The presentation layer is a single-page React application. The API layer is a FastAPI "
        "application {cite:fastapi} exposing a versioned REST API under `/api/v1`; its OpenAPI description "
        "(about 50 operations) is generated automatically. The service layer contains the scan service, a "
        "durable job queue, and the tenancy rules. The parsing layer converts a specification into an internal "
        "endpoint model; the scanner executes detector test cases concurrently; the reporting layer renders "
        "results; and the data layer persists everything in PostgreSQL {cite:postgresql} through SQLAlchemy "
        "{cite:sqlalchemy}, with schema changes managed by Alembic migrations {cite:alembic}.")
    r.figure("fig_architecture_layers.png", "Layered architecture of the platform", width_cm=15)
    r.p("The same container images run locally and in the cloud. Locally, a compose file starts four "
        "containers: the API, the dashboard (nginx serving the React build and proxying `/api` to the API), "
        "PostgreSQL and the intentionally vulnerable test API. In Azure, the dashboard and API run as two "
        "containers of one Container App, and the test API runs as a separate, internal-only Container App "
        "(Figure 3).")
    r.figure("fig_azure_deployment.png", "Deployment architecture on Microsoft Azure", width_cm=16)
    r.h2("6.7 Data model and scan workflow")
    r.p("Figure 4 shows the main tables. A **scan** belongs to the user who started it and optionally to a "
        "**project**; it references the parsed **specification** and its **endpoints**, and owns its "
        "**vulnerabilities** and generated **reports**. In durable mode, each scan has a **scan job** whose "
        "payload (configuration and specification) is encrypted at rest. The tenancy tables—**organizations**, "
        "**memberships**, **projects**, **project API keys** and **verified targets**—are described in Section "
        "6.11. Authentication state (revocable sessions and login attempts) is also stored in the database so "
        "that several API instances share it.")
    r.figure("fig_data_model.png", "Main entities of the data model", width_cm=15.5)
    r.p("Every scan follows the same seven steps (Figure 5), whether it is started from the dashboard, a "
        "webhook or the Jenkins pipeline:")
    r.figure("fig_scan_flow.png", "Scan workflow from input to report", width_cm=16)
    r.numbered([
        "**Input.** The specification (file, URL or CI upload) and the base URL of the deployed API are received.",
        "**Authorize.** The target host must be on the allow-list; for project API keys it must also be verified "
        "for the organization, and the monthly quota must not be exhausted.",
        "**Parse.** The parser extracts operations, parameters (path, query, header, body), request-body schemas "
        "and security requirements; Swagger 2 documents are normalized to the same model.",
        "**Generate.** For each operation and each enabled detector a test context is created, containing the "
        "operation, the base URL, the optional test identities and limits.",
        "**Execute.** Detectors send HTTP probes asynchronously; a semaphore bounds the number of operations "
        "tested concurrently, and every request has a timeout.",
        "**Detect.** Each detector analyses responses with its oracle and creates normalized findings.",
        "**Report.** Findings are stored with severity counts; reports are generated; the CI quality gate is "
        "evaluated; and an optional callback is sent.",
    ])


def build(r):
    problem(r)
    objectives(r)
    scope(r)
    methodology(r)
    plan_vs_progress(r)
    literature(r)
    requirements_and_design(r)
