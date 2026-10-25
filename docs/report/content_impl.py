"""Chapter 6 part 2: implementation, security, CI/CD and cloud, evaluation results and discussion."""


def detectors(r):
    r.h2("6.8 Implementation of the security detectors")
    r.p("All detectors implement a common interface: they receive a test context and return a list of "
        "findings. A shared base class provides the HTTP client, URL building with path-parameter substitution "
        "and a factory that creates normalized findings. Table 8 lists the checks of each detector with the "
        "severity, CWE and OWASP label it reports.")
    r.table(
        ["Detector", "Check", "Severity", "CWE"],
        [
            ["BOLA (API1)", "Protected object returned without any credentials", "High", "CWE-306"],
            ["", "Object identifier changed with identity A's token returns another object", "Critical", "CWE-639"],
            ["", "Identity B's token reads identity A's object (two-identity mode)", "Critical", "CWE-639"],
            ["Authentication (API2)", "Endpoint accessible without authentication", "High if declared protected, else Medium", "CWE-306"],
            ["", "Unsigned JWT (alg = none) accepted", "Critical", "CWE-347"],
            ["", "Malformed or invalid token accepted", "Critical", "CWE-287"],
            ["", "Authentication bypass through special headers", "High", "CWE-290"],
            ["", "Login endpoint accepts common weak credentials", "Critical", "CWE-521"],
            ["Data exposure (API3)", "Highly sensitive fields (passwords, SSNs, card numbers, keys)", "High", "CWE-200"],
            ["", "Personal data fields (e-mail, phone, address, date of birth, salary, bank account)", "Medium", "CWE-359"],
            ["", "Sensitive value patterns in responses (SSN, card number, tokens)", "High/Medium", "CWE-200"],
            ["", "Verbose error messages (stack traces, SQL text)", "Medium", "CWE-209"],
            ["Rate limiting (API4)", "Burst of requests (default 20) never throttled", "High", "CWE-770"],
            ["", "Throttling only after an excessive number of requests", "Medium", "CWE-770"],
            ["", "No rate-limit headers advertised", "Low", "CWE-770"],
            ["Injection (API8 label)", "SQL injection: database errors or boolean-based response difference", "Critical", "CWE-89"],
            ["", "NoSQL injection: operator payload returns more data than a benign value", "Critical", "CWE-943"],
            ["", "OS command injection: arithmetic marker evaluated by a shell", "Critical", "CWE-78"],
        ],
        caption="Checks implemented by the five detectors", widths=[3.3, 7.6, 3.2, 2.1], size=9)
    r.h3("6.8.1 BOLA detector")
    r.p("The detector identifies object-identifier parameters in the path (for example `{user_id}` or "
        "`{order_id}`). It first requests the object without credentials: a successful response for an endpoint "
        "that returns user-specific data indicates unauthenticated access. With a test identity it then changes "
        "the identifier to other plausible values and checks whether different objects are returned. When two "
        "identities are configured, it requests identity A's object with identity B's token; a successful "
        "response with object data is a strong BOLA signal. The response analysis compares status codes and "
        "bodies to avoid reporting generic or empty responses.")
    r.h3("6.8.2 Authentication detector")
    r.p("The detector reads the security requirements declared in the specification. It sends requests with no "
        "credentials, with malformed tokens and with an unsigned JSON Web Token whose header specifies "
        "`alg: none`—a known class of JWT implementation errors {cite:rfc7519,rfc8725}. It also tries headers "
        "that some gateways trust for internal routing, and, for endpoints that look like login operations, a "
        "short list of weak credentials. An endpoint declared as protected that responds successfully without "
        "valid credentials is reported with high severity; an undeclared endpoint returning data without "
        "authentication is reported with medium severity, because it may be intentionally public.")
    r.h3("6.8.3 Data exposure detector")
    r.p("The detector inspects successful JSON responses for property names that indicate secrets or personal "
        "data and for value patterns such as social security numbers, payment card numbers and bearer tokens. "
        "It also provokes error responses and reports stack traces or database messages. To avoid creating a "
        "new data leak, all evidence is redacted before it is stored: values of sensitive properties, bearer "
        "tokens, SSN-like and card-like values are replaced with a placeholder.")
    r.h3("6.8.4 Rate limiting detector")
    r.p("The detector sends a bounded burst of requests (20 by default) to an operation and observes whether "
        "the API starts returning HTTP 429 or similar throttling responses, and whether it advertises "
        "rate-limit headers. The burst size is deliberately small and configurable so that the test does not "
        "become a denial-of-service attack; the result is therefore an indicator of missing controls, not a "
        "resilience test.")
    r.h3("6.8.5 Injection detector")
    r.p("The detector identifies injectable inputs—query and path parameters and fields of JSON request "
        "bodies—and builds complete, schema-shaped request bodies in which one field at a time carries the "
        "payload, so that probes are not rejected by request validation before reaching the handler. For every "
        "input it first records a **baseline** response for a benign value. SQL injection is reported when a "
        "payload produces a database error or a boolean-based difference from the baseline; NoSQL injection when "
        "an operator payload returns data where the benign value did not, or more data; and OS command "
        "injection when the result of an arithmetic expression (48271 × 3) appears in the response, which only "
        "happens if a shell evaluated the payload. The baseline comparison is the main mechanism that keeps the "
        "false-positive rate low.")
    r.h3("6.8.6 Scanner engine and finding normalization")
    r.p("The scanner parses the specification once, creates one asynchronous task per operation and limits "
        "concurrency with a semaphore (default 5, maximum 10). All outbound requests use an HTTP client with "
        "timeouts (30 seconds by default), and the number of requests is recorded. Detector exceptions are "
        "captured as scan errors instead of aborting the scan, so that a partially failed scan is visible as "
        "such. Each finding contains: detector, OWASP category, severity, title, description, endpoint and "
        "method, redacted evidence, remediation, CWE identifier, an indicative CVSS score, a confidence level and "
        "a timestamp. Figure 6 shows how findings appear in the dashboard.")
    r.figure("ui_results_findings.png", "Normalized findings in the dashboard (scan of the vulnerable API)", width_cm=16)


def dashboard_and_reports(r):
    r.h2("6.9 Web dashboard")
    r.p("The dashboard is a React 18 single-page application {cite:react} built with Material-UI components. "
        "After login (JWT), users see five tabs. **New Scan** (Figure 7) accepts a specification file, the "
        "target URL, optional test identities for BOLA testing, the detectors to run and advanced options. "
        "**Scans** lists the user's scans with their status. **Results** (Figure 8) shows severity counts, the "
        "findings table with details, and report downloads. **History** (Figure 9) shows aggregate statistics, a "
        "vulnerability trend chart and the scan history, and can compare two scans (Figure 10). **Projects** "
        "manages organizations, projects, API keys, scan targets and members (Section 6.11).")
    r.figure("ui_new_scan.png", "New Scan: specification upload, target and detector selection", width_cm=15)
    r.figure("ui_results_before.png", "Results view with severity summary and report downloads", width_cm=15.5)
    r.figure("ui_history.png", "History and trends: statistics, trend chart and scan history", width_cm=15.5)
    r.p("The comparison view classifies findings of two scans of the same target as **new**, **fixed** or "
        "**unchanged** by matching OWASP category, endpoint and finding type. This turns the platform into a "
        "regression tool: a developer can see immediately whether a change fixed a vulnerability or introduced "
        "a new one. Figure 10 shows the comparison of the scans before and after remediation of the test API.")
    r.figure("ui_compare.png", "Scan comparison: 17 findings fixed, 0 new, 15 unchanged", width_cm=14)
    r.h2("6.10 Reports")
    r.p("Four report formats serve different audiences:")
    r.bullets([
        "**PDF** (ReportLab): scan information, executive summary with severity counts and percentages, OWASP "
        "coverage table and detailed findings with evidence and remediation—suitable for audit records "
        "(Figure 11).",
        "**HTML**: the same content with colour-coded severities, a navigable table of contents and collapsible "
        "findings—suitable for developers (Figure 12).",
        "**JSON**: the complete machine-readable result for integration with other tools.",
        "**JUnit XML**: one test suite per OWASP category and one test case per operation; a test case fails "
        "when the detector reported findings for that operation. CI servers such as Jenkins display these as "
        "test results {cite:junitplugin}, so security findings appear next to unit-test results. Execution "
        "errors are reported as JUnit errors so that an incomplete scan never looks like a clean pass "
        "(Figure 13).",
    ])
    r.figure("report_pdf_p1.png", "First page of the PDF report", width_cm=11)
    r.figure("report_html.png", "HTML report with navigation and severity summary", width_cm=15.5)
    r.code('''<?xml version='1.0' encoding='utf-8'?>
<testsuites name="API security scan 16c5fb1cce82" tests="45" failures="..." errors="0">
  <testsuite name="API1:2023 bola" tests="9" failures="2" errors="0">
    <testcase classname="api-security.bola" name="GET /api/orders/{order_id}">
      <failure type="critical" message="2 finding(s): [CRITICAL] Potential BOLA - Object ID Manipulation">
[CRITICAL] Potential BOLA - Object ID Manipulation (confidence: medium, CWE-639)
...
Remediation: Enforce object-level authorization checks for every request ...
      </failure>
    </testcase>
    <testcase classname="api-security.bola" name="GET /api/secure/orders/{order_id}" />
    ...
  </testsuite>
  <testsuite name="API8:2023 injection" tests="9" failures="2" errors="0"> ... </testsuite>
</testsuites>''', caption="Structure of the JUnit XML results (abridged)")


def tenancy_and_security(r):
    r.h2("6.11 Multi-tenancy and security of the platform")
    r.p("A hosted security testing service must itself be secure, and it must not become a tool for attacking "
        "third parties. This section describes the multi-tenant model and the security controls of the platform.")
    r.h3("6.11.1 Organizations, projects and project API keys")
    r.p("Each customer company is an **organization** (Figure 14). Users are **members** of an organization with "
        "one of four roles: owner, admin (manage projects, keys, targets and members), member, or viewer "
        "(read-only). Members see every scan of their organization's projects; users outside the organization "
        "receive \"not found\" for its scans, so even scan identifiers are not disclosed. Each application or "
        "pipeline is a **project** with its own default quality-gate threshold.")
    r.figure("fig_tenancy.png", "Multi-tenant model: organizations, projects, keys and verified targets", width_cm=15)
    r.p("CI systems authenticate with **project API keys** of the form `asp_<prefix>_<secret>`. The full key is "
        "shown once when it is created; the platform stores only its SHA-256 hash and compares hashes in "
        "constant time. Keys can be revoked at any time, and the time of last use is recorded. A project key "
        "can only create scans for its project and only read that project's scans. Figure 15 shows the "
        "Projects view with the project's scans, keys, verified targets and members.")
    r.figure("ui_projects.png", "Projects view: scans, API keys, scan targets and members of a project", width_cm=13.5)
    r.h3("6.11.2 Verified scan targets")
    r.p("Without a restriction, any customer could use the platform to send attack traffic to systems they do "
        "not own. The platform therefore requires each organization to **verify** a host before its project "
        "keys may scan it, following the domain-verification pattern used by web search and certificate "
        "services. When a host is added, the platform generates a random token. The organization proves "
        "control of the host either by publishing the token as a DNS TXT record "
        "`_asp-verification.<host>` or by serving it at `https://<host>/.well-known/asp-verification.txt`. "
        "Internal hosts without public DNS, such as the test environment in this project, can be approved by a "
        "platform administrator. In addition, every scan—from any key—must target a host on the server-wide "
        "allow-list.")
    r.h3("6.11.3 Other security controls")
    r.table(
        ["Area", "Control"],
        [
            ["User authentication", "JWT access tokens (60 minutes) bound to server-side sessions that can be revoked; "
                                    "passwords hashed with bcrypt; minimum length policy"],
            ["Brute-force protection", "Login throttling: 5 failed attempts per 5-minute window, shared through the database"],
            ["Authorization", "Per-user scan ownership; organization roles; project-scoped API keys; 404 for foreign objects"],
            ["Outbound requests", "Only http(s) URLs without embedded credentials or fragments; allow-listed hosts and "
                                  "ports; optional IP-range pinning in hardened mode"],
            ["Evidence handling", "Sensitive values redacted before storage; specifications of durable jobs encrypted at rest"],
            ["Input limits", "Maximum request size 6 MB and specification size 5 MB"],
            ["Webhooks", "GitHub HMAC-SHA256 signature verification; GitLab secret token; constant-time comparison"],
            ["Cloud access", "Jenkins uses an Azure managed identity {cite:managedidentity}—no cloud passwords are stored; "
                             "its rights are limited to the platform's resource group, the Container Apps environment "
                             "and the Terraform state"],
            ["Network", "Test API reachable only inside the Container Apps environment; HTTPS ingress for the dashboard; "
                        "TLS to PostgreSQL"],
        ],
        caption="Security controls of the platform", widths=[3.6, 12.6], size=9.5)


def cicd(r):
    r.h2("6.12 CI/CD integration and cloud delivery")
    r.p("Continuous delivery practice {cite:humble2010} and DevSecOps {cite:kim2016} recommend that every change "
        "passes through an automated pipeline that builds, deploys and verifies it. The platform implements "
        "this for both the applications it tests and for itself (Figure 16).")
    r.figure("fig_cicd_pipelines.png", "The two Jenkins pipelines", width_cm=16)
    r.h3("6.12.1 Security scan stage for application pipelines")
    r.p("The application pipeline is defined in a declarative Jenkinsfile {cite:jenkins} that needs only `curl` "
        "on the build agent. Jenkins polls the GitHub repository and starts on every change. After the build, "
        "the **Deploy to test** stage builds the application's container image in Azure Container Registry, "
        "tagged with the content hash of the application folder, and updates the test environment's Container "
        "App if the image changed; it then waits until the new revision is ready. The **API Security Scan** stage "
        "uploads the OpenAPI file and target URL to `/api/v1/webhook/jenkins/upload` with the project API key, "
        "polls the scan status, downloads the result, the JUnit XML and the reports, and evaluates the quality "
        "gate: if findings at or above the configured severity exist, the build is marked **UNSTABLE**; if the "
        "scan cannot run, the build **FAILS**. The console prints links to the dashboard and test results "
        "(Figure 17), and Jenkins shows the findings on its Test Results page.")
    r.code('''Started by an SCM change
[Pipeline] { (Build)
Build OK; API specification: vulnerable-api/openapi.yaml
[Pipeline] { (Deploy to test)
Image aspplatform859b7e.azurecr.io/asp-vulnerable-api:586a13adfc82 already built
Deployed: http://vulnerable-api runs aspplatform859b7e.azurecr.io/asp-vulnerable-api:586a13adfc82
[Pipeline] { (API Security Scan)
===== API Security Scan =====
Scan ID:       de1dfccedf67
Status:        completed
Findings:      15 (critical 0, high 4, medium 3, low 8)
Quality gate:  FAILED (threshold high, 4 blocking findings)
Dashboard:     https://aspplatform-app.<environment>.centralindia.azurecontainerapps.io/?scan=de1dfccedf67
Test results:  https://aspplatform-app.<environment>.../api/v1/webhook/report/de1dfccedf67/junit
=============================
WARNING: API security quality gate failed: see Test Results and the dashboard.
Recording test results
Finished: UNSTABLE''', caption="Jenkins console output of the developer project pipeline (build #9, abridged)")
    r.placeholder_figure("Jenkins stage view of the developer project pipeline",
                         "Jenkins > developer-api-project > Stage View showing Build, Deploy to test and API "
                         "Security Scan")
    r.placeholder_figure("Security findings on the Jenkins Test Results page",
                         "Jenkins > developer-api-project > last build > Test Results, expanded to show the "
                         "failing OWASP suites")
    r.p("Other CI systems are supported through a GitHub webhook (HMAC-signed push and pull-request events), a "
        "GitLab webhook, a generic trigger endpoint, and a single-file command-line client written with the "
        "Python standard library only. The client uploads the specification, waits for the result, writes JUnit "
        "XML and exits with code 0 (gate passed), 2 (gate failed) or 1 (error), which any CI system can "
        "interpret.")
    r.h3("6.12.2 Delivery of the platform itself")
    r.p("All Azure resources are described in Terraform {cite:terraform}, so the environment can be recreated "
        "from code. Two configurations are used: one for Jenkins (custom Jenkins image with the Azure CLI and "
        "Terraform, file share for Jenkins data, storage container for Terraform state, managed identity and "
        "role assignments) and one for the platform (container registry, PostgreSQL, the platform app and the "
        "test environment). The platform's Terraform state is stored in Azure Storage with Azure AD "
        "authentication, so Jenkins and an administrator work on the same state.")
    r.p("A second Jenkins pipeline delivers the platform. On every change it runs the 149 backend tests, then "
        "`terraform plan` and `terraform apply`. Container images are tagged with a hash of their source files, "
        "so only changed components are rebuilt (by Azure Container Registry) and redeployed. When the API "
        "container starts, it applies pending database migrations, including adoption of databases that were "
        "created before migrations were introduced. A smoke test finally checks the readiness endpoint and the "
        "dashboard. Infrastructure-as-code scripts can themselves contain security weaknesses "
        "{cite:rahman2019}; the configuration therefore avoids hard-coded secrets (secrets are generated by "
        "Terraform and stored as Container App secrets) and uses least-privilege identities.")
    r.code('''[Pipeline] { (Test)
........................................................................ [ 46%]
...........................................sssssss...................... [ 92%]
............                                                             [100%]
[Pipeline] { (Plan)
Plan: 3 to add, 1 to change, 3 to destroy.
[Pipeline] { (Deploy)
Apply complete! Resources: 3 added, 1 changed, 3 destroyed.
[Pipeline] { (Smoke test)
Platform is up: https://aspplatform-app.<environment>.centralindia.azurecontainerapps.io
Finished: SUCCESS''', caption="Jenkins console output of the platform delivery pipeline (build #1, abridged)")


def evaluation(r):
    r.h2("6.13 Testing and validation results")
    r.h3("6.13.1 Automated tests")
    r.p("The backend has 149 automated pytest tests (plus 7 tests that run only against a live PostgreSQL "
        "server) covering the parser, security helpers, each detector, the scanner, persistence and ownership, "
        "report generation (including JUnit), webhooks and CI endpoints, history and comparison, authentication "
        "life cycle, database migrations, durable scan jobs, multi-tenancy isolation and the command-line "
        "client. The frontend has 18 Jest tests for the main views. The backend suite runs automatically in the "
        "platform delivery pipeline before every deployment, so a failing test prevents deployment.")
    r.table(
        ["Area", "Examples of what is verified"],
        [
            ["Parser", "OpenAPI 3 and Swagger 2 documents; invalid documents rejected; size limits"],
            ["Detectors", "Each detector reports the known vulnerabilities and nothing on the secure control endpoint"],
            ["Persistence & ownership", "Users only see their own scans; other users' scan IDs return 404"],
            ["Reports", "PDF, HTML, JSON and JUnit generation; control characters escaped in XML"],
            ["CI endpoints", "Upload, poll, result and report downloads; API key required; quality gate"],
            ["Multi-tenancy", "Roles, keys shown once and revocable, unverified target rejected, quota, isolation"],
            ["Migrations", "Fresh database, idempotent upgrades, adoption of unversioned databases"],
            ["CLI", "Exit codes 0/1/2 and JUnit output against a real HTTP server"],
        ],
        caption="Coverage of the automated test suite", widths=[4.0, 12.2], size=9.5)
    r.h3("6.13.2 Detection quality on a labelled benchmark")
    r.p("The benchmark followed the method in Section 4.2. Both scenarios produced identical category/endpoint "
        "results in all three runs (deterministic=true), and no execution errors occurred. Table 11 and "
        "Figure 21 show the results.")
    r.table(
        ["Category", "TP", "FP", "FN", "Precision", "Recall", "F1"],
        [
            ["API1 BOLA", "2", "0", "0", "1.000", "1.000", "1.000"],
            ["API2 Authentication", "4", "1", "2", "0.800", "0.667", "0.727"],
            ["API3 Data exposure", "3", "0", "1", "1.000", "0.750", "0.857"],
            ["API4 Rate limiting", "8", "0", "0", "1.000", "1.000", "1.000"],
            ["Injection (API8 label)", "2", "0", "1", "1.000", "0.667", "0.800"],
            ["**Overall**", "**19**", "**1**", "**4**", "**0.950**", "**0.826**", "**0.884**"],
        ],
        caption="Detection quality on the labelled benchmark (23 labelled vulnerabilities, 9 endpoints)",
        widths=[4.6, 1.4, 1.4, 1.4, 2.4, 2.4, 2.4], size=10)
    r.figure("fig_benchmark.png", "Precision, recall and F1 per category", width_cm=15.5)
    r.p("The secure control endpoint `GET /api/secure/orders/{order_id}`—which enforces authentication, "
        "ownership, minimal responses and rate limiting—produced **no findings**, which supports the precision "
        "result. The single false positive is an authentication finding on the intentionally public "
        "`GET /api/status`; it is reported with medium severity because the operation declares no security "
        "requirement. The four false negatives are: authentication weaknesses on the login and admin endpoints "
        "(the admin endpoint only checks for the presence of a header, which the detector does not exercise), "
        "data exposure behind that admin header, and the debug-configuration endpoint, which is a security "
        "misconfiguration rather than injection. The raw scan produced 32 findings; several findings can map to "
        "the same category/endpoint tuple, so the raw count is larger than the number of true positives.")
    r.h3("6.13.3 Performance")
    r.table(
        ["Scenario", "Endpoints", "HTTP requests", "Mean scan time", "Max scan time", "Mean report time", "Runs"],
        [
            ["Single identity", "9", "291", "5.21 s", "5.47 s", "0.68 s", "3"],
            ["Two identities", "9", "285", "5.80 s", "7.78 s", "0.28 s", "3"],
            ["Azure deployment (scan 16c5fb1cce82)", "9", "291", "4.78 s", "–", "–", "1"],
        ],
        caption="Performance measurements", widths=[4.4, 1.7, 2.0, 2.2, 2.0, 2.3, 1.2], size=9.5)
    r.p("A complete scan of nine operations with all five detectors sends about 290 HTTP requests and takes about "
        "five to six seconds with the default concurrency of five; reports are generated in under one second. "
        "Most requests come from the rate-limiting detector's bursts. These are measurements on one test API and "
        "one machine or deployment; they are not a throughput benchmark of the platform.")
    r.h3("6.13.4 Remediation cycle on Azure")
    r.p("To evaluate the platform as developers would use it, three classes of vulnerabilities in the test API "
        "were fixed: SQL injection (parameterized queries), excessive data exposure (only non-sensitive fields "
        "returned) and BOLA (authentication and ownership checks). The change was pushed to the repository; the "
        "Jenkins pipeline built and deployed the new version and scanned it automatically. Table 13 and Figure "
        "22 compare the scans before and after the fix; the before scan is shown in Figure 8 and the after scan "
        "in Figure 23.")
    r.table(
        ["Severity", "Before fixes (scan 16c5fb1cce82)", "After fixes (scan 217f26399f96)", "Change"],
        [
            ["Critical", "5", "0", "−5"],
            ["High", "12", "4", "−8"],
            ["Medium", "7", "3", "−4"],
            ["Low", "8", "8", "0"],
            ["**Total**", "**32**", "**15**", "**−17 (17 fixed, 0 new, 15 unchanged)**"],
        ],
        caption="Findings before and after remediation of the test API", widths=[2.8, 4.5, 4.5, 4.4], size=10)
    r.figure("fig_before_after.png", "Findings by severity before and after remediation", width_cm=13)
    r.figure("ui_results_after.png", "Results of the scan after remediation", width_cm=15.5)
    r.p("The remaining 15 findings correspond to vulnerabilities that were intentionally left in place (rate "
        "limiting, the unauthenticated user list, the debug endpoint and the weak admin check). The quality gate "
        "(threshold high) therefore still failed, which is the correct behaviour: four high-severity findings "
        "remained.")


def discussion(r):
    r.h2("6.14 Discussion")
    r.p("**Research question 1** (automatic test generation): yes. All tests are derived from the "
        "specification; no test scripts were written for the test API. The specification supplies the "
        "operations, the identifier parameters for BOLA, the security requirements for authentication tests "
        "and the body schemas for injection probes. The quality of the specification matters: undeclared "
        "security requirements reduce severity, and missing schemas reduce injection coverage.")
    r.p("**Research question 2** (detection quality): on the benchmark, precision was 0.950 and recall 0.826, "
        "above the targets of 0.90 and 0.75. High precision is important for adoption in CI, because false "
        "positives that break builds quickly erode developer trust; the baseline comparison in the injection "
        "detector and the evidence checks in the BOLA detector were the main contributors. Recall was lowest "
        "for authentication and injection, mainly for weaknesses that require application knowledge (a "
        "header-presence admin check) or belong to another category (debug configuration).")
    r.p("**Research question 3** (pipeline integration): yes. Every push builds, deploys and scans the test "
        "application, and the gate marks the build unstable when blocking findings exist. Showing findings as "
        "JUnit test results let developers use the familiar Jenkins test view, and the remediation cycle "
        "demonstrated the intended feedback loop from a code change to a measured security improvement within "
        "minutes.")
    r.p("**Research question 4** (multi-organization use): yes, within the implemented controls. Organization "
        "membership, project-scoped keys and verified targets isolate tenants and prevent scanning of foreign "
        "systems; these rules are covered by automated tests. A production SaaS would additionally need single "
        "sign-on, audit logs, per-tenant rate limits on the API itself and a formal security review.")
    r.p("**Threats to validity.** The benchmark API was written by the author, so it may be easier for the "
        "detectors than real-world APIs; real APIs have more complex authorization models and stateful flows. "
        "The sample of 23 labelled vulnerabilities is small, and there is no measured population of true "
        "negatives, so an overall \"accuracy\" percentage cannot be stated. Performance was measured on a single "
        "small API. These limitations are why the results are described as indicative.")
    r.h2("6.15 Inferences, recommendations and implementation strategy")
    r.h3("Inferences")
    r.bullets([
        "Specification-driven testing finds the most common API vulnerabilities (BOLA, missing authentication, "
        "data exposure, missing rate limiting, injection) automatically and with few false positives.",
        "Embedding the scan in the delivery pipeline, with a quality gate and familiar JUnit results, turns "
        "security testing from a late, manual activity into routine feedback on every change.",
        "A hosted, multi-tenant service is feasible on a managed container platform at small scale, provided "
        "that target ownership is verified.",
    ])
    r.h3("Recommendations for adoption at Thales or a similar organization")
    r.bullets([
        "Start with one team: create an organization and a project per API, verify the test environments, and add "
        "the scan stage to the existing Jenkins pipeline with a threshold of **critical** at first; tighten to "
        "**high** once existing findings are triaged.",
        "Keep OpenAPI specifications complete—especially security requirements and request schemas—because they "
        "drive test generation.",
        "Use the platform as a complement to, not a replacement for, expert penetration testing of business "
        "logic and the uncovered OWASP categories.",
    ])
    r.h3("Implementation strategy")
    r.table(
        ["Step", "Activity", "Resources", "Duration"],
        [
            ["1", "Approval from the engineering manager and the product security team; agree on test "
                  "environments to verify", "Manager, security lead", "1 week"],
            ["2", "Deploy the platform in the organization's Azure subscription with the provided Terraform", "1 DevOps engineer", "1–2 days"],
            ["3", "Pilot with one API team: project, key, verified target, Jenkins stage", "1 developer, platform admin", "2 weeks"],
            ["4", "Triage pilot findings; tune thresholds; document the process", "Pilot team, security lead", "2 weeks"],
            ["5", "Roll out to further teams; add single sign-on and audit logging", "Platform owner", "1–2 months"],
        ],
        caption="Implementation strategy for adoption", widths=[1.2, 8.3, 4.3, 2.4], size=9.5)
    r.p("The running cost is small because the platform uses consumption-based Container Apps, a Basic container "
        "registry and the smallest burstable PostgreSQL tier; the main investment is the effort of the pilot team "
        "and the triage of initial findings.")


def build(r):
    detectors(r)
    dashboard_and_reports(r)
    tenancy_and_security(r)
    cicd(r)
    evaluation(r)
    discussion(r)
