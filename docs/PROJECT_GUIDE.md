# Project Guide – API Security Testing Platform (in simple words)

A study guide for the viva and interviews. It explains what the project does, how each part works, why
each decision was made, and the questions you are likely to be asked, with answers.

---

## 1. The project in one minute

**What is it?** A website (platform) that automatically checks APIs for security holes.

**How does it work?** A developer gives the platform two things:
1. The API's **OpenAPI/Swagger file** – a document that lists every endpoint of the API
   (for example `GET /api/users/{id}`), its inputs and whether it needs a login.
2. The **address of the running API** (for example `http://vulnerable-api`).

The platform reads the file, creates attack-style tests for every endpoint, sends them to the running API,
looks at the answers, and reports what is vulnerable, how serious it is, and how to fix it.

**Where does it run?** On Microsoft Azure (cloud). Jenkins runs it automatically on every code change:
*build → deploy → security scan*. If serious problems are found, the build is marked **UNSTABLE**.

**Key results:** precision **0.966**, recall **0.903**, F1 **0.933** on a test API with 31 known
vulnerabilities. A scan of 10 endpoints takes about **5 seconds**. After fixing the test API, findings
dropped from **32 to 15** and critical findings from **5 to 0**.

**Elevator pitch (say this first):**
> "APIs are the main target of attackers today, but security testing of APIs is usually manual and late.
> I built a cloud platform that reads an API's OpenAPI file, automatically tests it for the most common
> OWASP API vulnerabilities on every build, and gives developers a clear report and a pass/fail decision
> in Jenkins."

---

## 2. Basic concepts (know these definitions)

| Term | Simple meaning |
|---|---|
| **API** | A way for programs to talk to each other. A mobile app asks the server's API for data. |
| **REST API** | The most common API style. Uses URLs (`/api/orders/5`) and HTTP methods (GET, POST, PUT, DELETE). |
| **Endpoint** | One URL + method of an API, e.g. `GET /api/users/{id}`. |
| **OpenAPI / Swagger** | A YAML/JSON file describing all endpoints, parameters, request bodies and security of an API. Swagger is the old name (version 2); OpenAPI is version 3. |
| **OWASP** | Open Worldwide Application Security Project – a non-profit that publishes security guidance. |
| **OWASP API Security Top 10** | The list of the 10 most common API security risks. Latest edition: 2023. |
| **Vulnerability** | A weakness an attacker can use. |
| **Finding** | One vulnerability reported by the scanner. |
| **Severity** | How serious a finding is: critical, high, medium, low. |
| **CWE** | Common Weakness Enumeration – a standard ID for each type of weakness (e.g. CWE-89 = SQL injection). |
| **CVSS** | Common Vulnerability Scoring System – a score from 0 to 10 for severity. |
| **DAST** | Dynamic Application Security Testing – testing a *running* app from outside, like an attacker. This project is DAST. |
| **SAST** | Static testing – reading source code without running it. This project is *not* SAST. |
| **JWT** | JSON Web Token – a signed token that proves who you are after login. |
| **CI/CD** | Continuous Integration / Continuous Delivery – automatically build, test and deploy on every code change. |
| **DevSecOps** | Adding security checks into the CI/CD pipeline. |
| **Quality gate** | A rule that fails the build when serious findings exist. |
| **Container** | A packaged app with everything it needs, so it runs the same everywhere. |
| **Podman** | A tool to build and run containers (like Docker, but no background daemon). |
| **Terraform** | Infrastructure as code – you describe cloud resources in files and Terraform creates them. |
| **Jenkins** | An automation server that runs pipelines (build, test, deploy). |
| **False positive (FP)** | The tool says "vulnerable" but it is not. |
| **False negative (FN)** | The tool misses a real vulnerability. |
| **True positive (TP)** | The tool correctly reports a real vulnerability. |

---

## 3. The problem and why it matters

- Modern apps (mobile, web, partner integrations) all talk through APIs. Each endpoint exposes real data.
- Most API breaches are simple mistakes from the OWASP list – e.g. changing `/orders/5` to `/orders/6`
  and seeing someone else's order.
- In most companies:
  1. Security testing is **manual** (a specialist uses Burp Suite).
  2. It happens **late**, just before release, and not on every change.
  3. Generic scanners don't read the API spec, and their reports are hard for developers to understand.
- **Goal of the project:** automatic, spec-driven API security testing on every build, with clear reports,
  available in the cloud for many teams, and only allowed against systems you own.

---

## 4. Objectives (O1–O7)

| # | Objective | Achieved? |
|---|---|---|
| O1 | Study OWASP, NIST and 8 existing tools; find gaps | Yes |
| O2 | Generate security tests from OpenAPI 3 / Swagger 2 files | Yes |
| O3 | Build detectors: BOLA, Authentication, Data exposure, Rate limiting, Injection (+ Misconfiguration added later) | Yes |
| O4 | Dashboard + PDF/HTML/JSON/JUnit reports | Yes |
| O5 | Jenkins integration with an automatic quality gate | Yes |
| O6 | Deploy on Azure, support many organizations securely | Yes |
| O7 | Measure accuracy: precision ≥ 0.90, recall ≥ 0.75 | Yes (0.966 / 0.903) |

---

## 5. OWASP API Security Top 10 (2023) and what we cover

| ID | Name | Simple meaning | Our coverage |
|---|---|---|---|
| API1 | Broken Object Level Authorization (BOLA) | You can read someone else's object by changing its ID | **Covered** |
| API2 | Broken Authentication | Login/tokens can be bypassed or are weak | **Covered** |
| API3 | Broken Object Property Level Authorization | API returns (or lets you change) fields you shouldn't see/change | **Covered (main checks)** – sensitive data in responses **and** mass assignment |
| API4 | Unrestricted Resource Consumption | No limits on requests, sizes, cost | **Covered (main checks)** – rate limiting, maximum page size, maximum request size |
| API5 | Broken Function Level Authorization | Normal user can call admin functions | Not covered (future) |
| API6 | Unrestricted Access to Sensitive Business Flows | Abusing business flows, e.g. bots buying all tickets | Not covered |
| API7 | Server Side Request Forgery (SSRF) | Making the server call internal URLs | Not covered (future) |
| API8 | Security Misconfiguration | Bad settings, verbose errors, missing headers | **Covered (main checks)** – CORS, security headers, debug/config data, verbose errors (+ injection) |
| API9 | Improper Inventory Management | Old/forgotten API versions | Not covered |
| API10 | Unsafe Consumption of APIs | Trusting third-party APIs blindly | Not covered |

**Important trick question – "Why is injection labelled API8?"**
In the **2019** OWASP list, API8 was **Injection**. In the **2023** list, API8 is **Security
Misconfiguration** and injection is no longer its own category. Our injection detector keeps the API8 label
for continuity, and we always name the CWE IDs (CWE-89 SQL, CWE-943 NoSQL, CWE-78 OS command) so we don't
overclaim.

**"Why 'main checks' and not simply 'fully'?"** API3, API4 and API8 used to be "Partly" because we
tested only one weakness of each. Now each one tests all of its main black-box checks (see below). Some
parts still need a human or access to the server (for example billing limits for API4, or patch levels and
TLS settings for API8), so "fully" means "all the checks a black-box scanner can do".

| Category | Before | Added |
|---|---|---|
| API3 | Sensitive data in responses | **Mass assignment** test (write → read back → undo) |
| API4 | Rate limiting only | **No maximum page size** (`?limit=100000`) and **no request size limit** (1 MB body) |
| API8 | Verbose errors only | New **Misconfiguration detector**: permissive **CORS**, missing **security headers**, exposed **debug/config data** |

**What is "mass assignment"?**

API3 has two sides:
- **Reading** fields you shouldn't see (excessive data exposure). **We test this.**
- **Writing** fields you shouldn't be allowed to change. This is **mass assignment**. **We test this too.**

Mass assignment happens when the API takes *all* the fields a user sends and saves them straight into the
database, without checking which fields the user is allowed to change.

*Example.* A "update my profile" endpoint expects:

```json
PUT /api/users/5
{ "name": "Muskan", "email": "muskan@example.com" }
```

An attacker adds extra fields that only an admin should control:

```json
PUT /api/users/5
{ "name": "Muskan", "email": "muskan@example.com", "role": "admin", "is_verified": true, "balance": 100000 }
```

If the server copies every field into the user record, the attacker just made themselves an **admin**,
**verified** their account and gave themselves **money**, without hacking anything.

*How to prevent it:* the server should accept only an **allow-list** of fields (e.g. only `name` and
`email`) and ignore or reject everything else.

*How we test it safely* (on PUT/PATCH endpoints, with a login token):
1. **Read** the object first (`GET /api/users/1`) and remember its values.
2. **Write** it back with its current values **plus extra protected fields** that are *not* in the OpenAPI
   body, e.g. `role: "superuser"`, `salary: 100001`, `is_admin`, `balance`.
3. **Read again.** If a protected field changed → "Mass Assignment of Privileged Properties" (High, CWE-915).
4. **Undo:** write the original values back, so the test leaves no damage.

In the test API, `PUT /api/users/{id}` should allow only `email` and `phone`, but it saves `role` and
`salary` too, so the scanner finds it.

**Viva answer:** "API3 has two parts: reading fields you shouldn't see and writing fields you shouldn't
change. We detect both: sensitive data in responses, and mass assignment by writing an extra field like
`role`, reading the object back, and then restoring the original values."

---

## 6. Architecture (how the system is built)

```
 Browser (React dashboard)            Jenkins / CLI / GitHub / GitLab
            │                                     │
            └──────────── HTTPS ──────────────────┘
                              │
                     FastAPI backend (/api/v1)
       ┌──────────┬──────────┼───────────┬───────────┐
     Auth      Scans      Webhooks     History     Tenancy (orgs, projects, keys)
                              │
                OpenAPI parser → Scanner → 6 Detectors
                              │
                Reports (PDF, HTML, JSON, JUnit XML)
                              │
                     PostgreSQL database
```

**Layers (top to bottom):**
1. **Presentation** – React 18 + Material-UI web dashboard.
2. **API** – FastAPI (Python) REST API, about 50 operations, under `/api/v1`.
3. **Services** – scan service, job queue, tenancy rules (roles, keys, quotas, verified targets).
4. **Parser** – reads OpenAPI 3 / Swagger 2 and builds a list of endpoints.
5. **Scanner + detectors** – sends test requests and analyses answers.
6. **Reporting** – PDF, HTML, JSON, JUnit XML.
7. **Data** – PostgreSQL 16 through SQLAlchemy; schema changes with Alembic migrations.

**Technology choices and why:**

| Technology | Why |
|---|---|
| Python + FastAPI | Fast to develop, async (can send many requests at once), auto-generates its own OpenAPI docs |
| httpx (async HTTP) | Sends many test requests in parallel without blocking |
| PostgreSQL | Reliable, free, managed version on Azure |
| SQLAlchemy + Alembic | Database access + safe, versioned schema upgrades |
| React + Material-UI | Popular, component-based UI; ready-made professional components |
| ReportLab | Generates PDF reports in Python |
| Podman | Docker was not available; Podman runs the same container files |
| Azure Container Apps | Runs containers without managing servers; HTTPS built in |
| Terraform | Whole cloud setup is code – can be recreated any time |
| Jenkins | Widely used CI server; common in companies like Thales |

---

## 7. How one scan works (step by step)

First, the two "machines" involved – this is where people get confused:

| Word | What it means in this project | Example |
|---|---|---|
| **Our platform** | The security scanner we built (dashboard + API on Azure). It *sends* the attacks. | `aspplatform-app...azurecontainerapps.io` |
| **Target API** | The developer's API that is being tested. It *receives* the attacks. | `http://vulnerable-api` |
| **Host** | Just the *name* (address) of the target API, without the path. | in `http://vulnerable-api/api/users/1` the host is `vulnerable-api` |

Think of it like a **home inspector**: our platform is the inspector, the target API is the house, and the
host is the house's address.

**The 7 steps:**

1. **Input** – Someone gives our platform two things: the API's OpenAPI file and the address of the
   target API. (They can do this from the dashboard, Jenkins, a webhook or the CLI.)

2. **Permission check** – Before attacking anything, our platform checks it is *allowed* to:
   - the target's address must be on our platform's **approved list** (set by us, the platform owner);
   - if a Jenkins/project key is used, the company must have **proved it owns** that address
     ("verified target");
   - the company must not have used up its **monthly scan limit** (500 scans).

   *Why:* so nobody can use our scanner to attack a website they don't own.

3. **Read the file** – The platform reads the OpenAPI file and makes a list of every endpoint, for example
   `GET /api/users/{id}`, what inputs it takes, and whether it needs a login.

4. **Plan the tests** – For each endpoint, it decides which of the 6 detectors to run on it.

5. **Send the tests** – The detectors send test requests to the target API. To be gentle, it tests at most
   5 endpoints at the same time, and gives up on a request after 30 seconds.

6. **Check the answers** – Each detector looks at what the target API replied. If the reply shows a problem
   (e.g. it returned another user's data), it records a **finding**.

7. **Report** – The findings are saved and counted by severity, reports (PDF/HTML/JSON/JUnit) are created,
   the pass/fail **quality gate** is decided, and everything shows up in the dashboard (and in Jenkins).

**What one finding contains:** which detector found it, OWASP category, severity (critical/high/medium/low),
title and description, which endpoint, proof (with passwords and tokens hidden), how to fix it, CWE ID,
CVSS score, how confident we are, and the time.

---

## 8. The six detectors (what they actually do)

### 8.1 BOLA detector (API1)
*Problem:* user A can see user B's data by changing an ID in the URL.

What it does:
1. Finds ID parameters in the path, like `{user_id}` or `{order_id}`.
2. Calls the endpoint **without any login** → if data comes back, "Unauthenticated access" (High, CWE-306).
3. With user A's token, **changes the ID** (1 → 2, 3 …) → if other objects come back, "Potential BOLA"
   (Critical, CWE-639).
4. With **two identities**: asks for A's object using **B's token** → if it works, "Cross-user access"
   (Critical, CWE-639).

*Example:* `GET /api/orders/3` returned John's order to Admin → BOLA.

### 8.2 Authentication detector (API2)
1. Calls protected endpoints with **no token** → should get 401.
2. Sends **invalid/garbage tokens** → should get 401 (CWE-287).
3. Sends a JWT with **`alg: none`** (unsigned token) → a known attack; must be rejected (CWE-347).
4. Tries **bypass headers** like `X-Forwarded-For: 127.0.0.1`, `X-Original-URL: /admin` (CWE-290).
5. On login endpoints, tries **weak passwords** like `admin/admin123` (CWE-521).

Endpoint declared as protected but open → **High**. Not declared → **Medium** (may be intentionally public).

### 8.3 Data exposure detector (API3)
1. Looks at JSON responses for **sensitive field names**: password, secret, api_key, token, credit_card,
   cvv, ssn (High), email, phone, address, date_of_birth, salary, bank_account (Medium).
2. Looks for **sensitive value patterns** using regex: credit-card numbers, SSN `123-45-6789`, JWTs,
   long API keys.
3. Triggers errors to find **verbose error messages** – stack traces, SQL text (CWE-209).
4. **Mass assignment** on PUT/PATCH: read → write extra protected fields (`role`, `salary` …) → read
   again → restore (High, CWE-915). See section 5.
5. **Redacts** (hides) the sensitive values before saving evidence, so the report itself doesn't leak data.

### 8.4 Rate limiting detector (API4)
1. Sends a **burst of 20 requests** quickly.
2. If none is blocked (no HTTP 429 "Too Many Requests") → "Missing rate limiting" (High, CWE-770).
3. If blocking happens only very late → "Weak rate limiting" (Medium).
4. If no `X-RateLimit-*` headers → "Missing rate limit headers" (Low).
5. **Page size:** on GET endpoints with a `limit`, `size`, `page_size`, `per_page`… parameter, asks for
   `100000` items. If accepted → "No Maximum Page Size" (Medium, CWE-770).
6. **Request size:** on POST/PUT/PATCH, sends a **1 MB** body that contains only a padding field (so no data
   changes). If the server reads it instead of answering **413 Payload Too Large** → "No Request Size Limit"
   (Medium, CWE-770).

It is deliberately small – it checks that limits exist; it is **not** a DoS/load test.

### 8.5 Injection detector (labelled API8)
1. Finds inputs: query/path parameters and fields of JSON bodies.
2. Builds a **complete valid request body** with only one field replaced by the attack payload, so the
   request isn't rejected by validation before reaching the code.
3. First sends a **normal (benign) value** to get a **baseline** answer.
4. Then sends payloads:
   - **SQL injection** (`' OR '1'='1`, `'`) → reported if the response shows a database error or behaves
     differently from the baseline (CWE-89).
   - **NoSQL injection** (`{"$ne": null}`) → reported if more data comes back than the baseline (CWE-943).
   - **Command injection** (`; echo $((48271*3))`) → reported if `144813` appears in the answer, which can
     only happen if a shell ran the command (CWE-78).
5. The **baseline comparison** is the main reason false positives are low.

### 8.6 Misconfiguration detector (API8)
Sends **one** request per endpoint with a fake `Origin: https://asp-cors-probe.invalid` header and checks:
1. **CORS** (which websites may call the API from a browser):
   - the API echoes back our fake origin → "CORS Reflects Any Origin" (High with credentials, else Medium);
   - `Access-Control-Allow-Origin: *` together with `Allow-Credentials: true` → Medium (CWE-942).
2. **Security headers** (Low, CWE-693): `X-Content-Type-Options: nosniff` missing; `Cache-Control: no-store`
   missing on endpoints that need login; `Strict-Transport-Security` missing on HTTPS.
3. **Debug / configuration data** in a successful answer, e.g. keys like `secret_key`, `debug`,
   `database_url`, `env` → "Debug or Configuration Data Exposed" (High, CWE-215).

*Simple meaning of CORS:* a browser normally blocks website A from reading answers from API B. CORS headers
are API B saying "website A is allowed". Echoing **any** website with credentials lets a malicious site read
a logged-in user's data.

---

## 9. The test API (vulnerable-api)

A small FastAPI app written for this project with **intentional** vulnerabilities, so we know the correct
answers in advance:

| Endpoint | Vulnerability |
|---|---|
| `POST /api/auth/login` | SQL injection, no rate limit, predictable tokens |
| `PUT /api/users/{id}` | Mass assignment (saves `role`, `salary`), no request size limit |
| `GET /api/users/{id}` | BOLA, returns password, SSN, credit card |
| `GET /api/orders/{id}` | BOLA |
| `GET /api/users` | No login needed, exposes SSN, no maximum `limit` |
| `POST /api/search` | SQL injection + verbose DB error |
| `GET /api/status` | No rate limit |
| `GET /api/debug` | Exposes secret key and config |
| `GET /api/admin/users` | Any value of admin header accepted, returns passwords |
| `GET /api/secure/orders/{id}` | **Correctly secured** – used as a "control"; any finding here is a false positive |

All endpoints except the secure one also have **permissive CORS** and no security headers (API8).

A setting `FIXED_VULNERABILITIES` turns on fixes, used to demonstrate the before/after improvement:
`sqli`, `data_exposure`, `bola`, `mass_assignment`, `cors`, `rate_limit`, `debug`, or `all`. Azure runs with
`sqli,data_exposure,bola`; tests and the benchmark use the vulnerable version. With `all`, no high or critical
findings remain, so a Jenkins build **passes** the quality gate. The same fixes can be shipped as a code change
(`FIXES_IN_CODE = "all"` in `vulnerable-api/app.py`); the demo video shows build #27 failing (UNSTABLE) and,
after the fix is pushed, build #28 passing (SUCCESS).

---

## 10. Reports

| Format | Who uses it | Contents |
|---|---|---|
| **PDF** | Managers, auditors | Scan info, executive summary, OWASP coverage, findings with evidence and fixes |
| **HTML** | Developers | Same, with colours, navigation, collapsible findings |
| **JSON** | Other tools | Full machine-readable result |
| **JUnit XML** | Jenkins / CI | One test suite per OWASP category, one test case per endpoint; a finding = failed test. Shows in Jenkins "Test Results" like unit tests. |

---

## 11. Dashboard (web UI)

Five tabs:
1. **New Scan** – upload spec, enter target URL, optional test tokens (identity A/B), choose detectors.
2. **Scans** – list of your scans with status.
3. **Results** – severity counts, findings table, details, download reports.
4. **History** – statistics, trend chart, list; select two scans and **Compare** → shows **new / fixed /
   unchanged** findings (matched by OWASP category + endpoint + title).
5. **Projects** – organizations, projects, API keys, scan targets, members.

Login is with email/password → JWT token (valid 60 minutes).

---

## 12. Multi-tenancy (many companies on one platform)

**Idea in one line:** many companies share one platform, like tenants in one office building, but each
company sees only its own work.

| Term | Simple meaning | Example |
|---|---|---|
| **Organization** | One company using the platform | "Demo Company" |
| **Role** | What a person may do inside that company | see below |
| **Project** | One app of that company, with its own "fail the build if…" rule | "Payments API" fails on *high* |
| **Project API key** | Jenkins' password for one project | `asp_ab12cd_9fK...` |
| **Verified target** | A website the company has proved it owns, so it may scan it | `api.demo.com` |
| **Monthly quota** | Maximum scans per month (500) | 501st scan → "429 Too Many Requests" |

**Roles (like office access cards):**
- **Owner / Admin** – the manager: creates projects, keys, targets, adds people.
- **Member** – normal employee: sees the company's scans.
- **Viewer** – visitor: can only look.

(Every user also has a personal **New Scan** space; roles only control what they can do *inside the company*.)

**Project API key – 4 facts:**
1. An owner/admin creates it in **Projects → API keys** and sees it **only once**.
2. It is saved in **Jenkins credentials** (`asp-ci-api-key`); Jenkins sends it as `X-API-Key` with each scan.
3. The platform stores only its **hash** (scrambled fingerprint), so the real key can't be read from the database.
4. It works only for **its own project** and can be **revoked** any time.

**Verified targets – "prove you own the house before testing its locks":**
A scanner sends attack-like requests, so a company may only scan websites it owns. The platform gives a
secret code, and the company proves ownership in one of three ways:
1. **DNS record** – add the code as a TXT record named `_asp-verification.<host>` in the domain's DNS
   settings. Only the domain owner can change DNS.
2. **Website file** – put the code in a file at `https://<host>/.well-known/asp-verification.txt`. Only the
   site owner can upload files there.
3. **Admin approval** – for internal test hosts such as `vulnerable-api`, which have no public DNS.

The platform then checks that the code is really there and marks the target **Verified**.

**Privacy rule:** if another company opens your scan, it gets **"404 Not Found"** instead of "403 Forbidden",
so it can't even learn that the scan exists.

---

## 13. Security of the platform itself

| Area | What we do |
|---|---|
| Passwords | Hashed with **bcrypt** |
| Login | JWT tokens (60 min) linked to server sessions that can be revoked |
| Brute force | Max **5 failed logins per 5 minutes** |
| Authorization | Users see only their scans / their organization's scans |
| Outbound safety | Only http/https, no credentials in URLs, only allow-listed hosts/ports |
| Evidence | Secrets redacted before saving; queued job data encrypted at rest |
| Input limits | Max request 6 MB, spec file 5 MB |
| Webhooks | GitHub HMAC-SHA256 signature, GitLab secret token, constant-time comparison |
| Cloud access | Jenkins uses an **Azure managed identity** – no passwords stored; least privilege |
| Network | Test API is internal-only; HTTPS for the dashboard; TLS to the database |

---

## 14. CI/CD with Jenkins

### Pipeline 1 – Developer project (`Jenkinsfile`), runs on every push
1. **Checkout** from GitHub (Jenkins polls every 5 minutes).
2. **Build** – (in the demo, checks the spec file exists).
3. **Deploy to test** – builds the app's container image in **Azure Container Registry** (tag = hash of the
   code, so unchanged code isn't rebuilt), updates the Container App, waits until the new version answers.
4. **API Security Scan** – uploads the OpenAPI file with the **project API key** using `curl`, polls status,
   downloads result + JUnit + reports.
5. **Quality gate** – findings at/above threshold (default high) → **UNSTABLE**; scan couldn't run → **FAILED**.
6. Publishes **JUnit Test Results** and archives reports; prints the dashboard link.

### Pipeline 2 – Platform itself (`infra/platform/Jenkinsfile`)
1. **Test** – runs the 152 backend tests (pytest). Fail → no deploy.
2. **Plan** – `terraform plan` (shows what will change).
3. **Deploy** – `terraform apply`; only changed images are rebuilt; the API runs database migrations when it starts.
4. **Smoke test** – checks `/api/v1/ready` and the dashboard.

**Other CI options:** GitHub webhook, GitLab webhook, generic webhook, and a Python CLI
(`cli/asp.py`) with exit codes **0 = pass, 2 = gate failed, 1 = error**.

---

## 15. Cloud deployment (Azure)

| Resource | Purpose |
|---|---|
| Azure Container Apps – `aspplatform-app` | Dashboard (nginx + React) and API (FastAPI) – two containers |
| Azure Container Apps – `vulnerable-api` | Test application, internal only |
| Azure Container Apps – `aspjenkins-app` | Jenkins (custom image with Azure CLI + Terraform) |
| Azure Container Registry | Stores container images; builds them in the cloud |
| Azure Database for PostgreSQL (B1ms) | Platform data |
| Storage account | Jenkins home (file share) + Terraform state |
| Managed identity | Jenkins' Azure login, no secrets |

- Everything is written in **Terraform** (`infra/jenkins`, `infra/platform`).
- Terraform **state** is kept in Azure Storage so Jenkins and a person can both run it.
- **Pause/resume** to save money: stop the container apps and the database (see README). PostgreSQL
  auto-starts after 7 days.

---

## 16. Testing and results

### Automated tests
- **152 backend tests** (pytest) + 7 extra PostgreSQL-only tests; **18 frontend tests** (Jest).
- Cover parser, detectors, ownership, reports, CI endpoints, tenancy isolation, migrations, CLI.

### Benchmark (how accuracy was measured)
- Test API with **31 labelled vulnerabilities** on 9 endpoints + 1 secure control endpoint.
- Run **3 times × 2 scenarios** (one identity, two identities) – results identical each time.
- A result is counted per (OWASP category, method, path).

| Category | TP | FP | FN | Precision | Recall | F1 |
|---|---|---|---|---|---|---|
| API1 BOLA | 2 | 0 | 0 | 1.000 | 1.000 | 1.000 |
| API2 Auth | 4 | 1 | 2 | 0.800 | 0.667 | 0.727 |
| API3 Data + mass assignment | 4 | 0 | 1 | 1.000 | 0.800 | 0.889 |
| API4 Resource limits | 9 | 0 | 0 | 1.000 | 1.000 | 1.000 |
| API8 Misconfig + injection | 9 | 0 | 0 | 1.000 | 1.000 | 1.000 |
| **Overall** | **28** | **1** | **3** | **0.966** | **0.903** | **0.933** |

(Two-identity scan. With only one identity the scanner cannot log in, so it can't test mass assignment:
28→27 TP, overall F1 0.915.)

*Before the API3/API4/API8 upgrade* (23 labels): precision 0.950, recall 0.826, F1 0.884.

### Precision, recall and F1 explained simply

We already knew the **31 real vulnerabilities** in the test API, so we could check the scanner's answers:

| Result | Count | Meaning |
|---|---|---|
| ✅ True positives (TP) | **28** | Real vulnerabilities the scanner correctly found |
| ❌ False positives (FP) | **1** | The scanner raised an alarm, but it was not a real problem |
| ⚠️ False negatives (FN) | **3** | Real vulnerabilities the scanner missed |

So the scanner raised **29 alarms** (28 correct + 1 wrong), and there were **31 real problems**
(28 found + 3 missed).

**1. Precision = 0.966 (97%) – "When it raises an alarm, how often is it right?"**

```
Precision = TP / (TP + FP) = 28 / (28 + 1) = 28 / 29 = 0.966
```

Out of 29 alarms, 28 were real. When the scanner says "this is vulnerable", you can trust it about 97% of the time.
This matters in Jenkins: a false alarm fails a build for no reason, and too many of them make developers stop
trusting the tool.
The 1 false alarm: `GET /api/status` was reported as "no login needed", but it is intentionally public.

**2. Recall = 0.903 (90%) – "Of all the real problems, how many did it find?"**

```
Recall = TP / (TP + FN) = 28 / (28 + 3) = 28 / 31 = 0.903
```

There were 31 real vulnerabilities and it found 28, so it catches about 90% of the real problems.
The 3 misses:
- weak authentication on the login endpoint
- the admin endpoint accepts any value in its admin header (our detector doesn't try fake admin headers)
- the data that admin endpoint exposes

(The debug endpoint's configuration leak used to be a miss; the new misconfiguration detector finds it.)

**3. F1 = 0.933 (93%) – one number that combines both**

```
F1 = 2 × Precision × Recall / (Precision + Recall)
   = 2 × 0.966 × 0.903 / (0.966 + 0.903)
   = 1.7446 / 1.869
   = 0.933
```

F1 is a kind of average that **punishes imbalance**: a tool can't score well by being good at only one of
the two. For example, a tool that flags everything has 100% recall but very low precision, so its F1 is low.

**Simple analogy – an airport metal detector:**
- *Precision:* when it beeps, is there really metal? (Few false beeps = high precision.)
- *Recall:* of everyone carrying metal, how many made it beep? (Few missed = high recall.)
- *F1:* an overall score for how good the detector is.

**Secure control endpoint:** 0 findings on the correctly secured endpoint, which supports the high precision.

**Targets:** precision ≥ 0.90 and recall ≥ 0.75. Both were met.

**How to say it in the viva:**
> "Precision 0.97 means 97% of what we report is a real vulnerability, so builds don't fail for nothing.
> Recall 0.90 means we find 90% of the real vulnerabilities. F1 0.93 combines both."

**Why no "accuracy %"?** Accuracy also needs the number of "correctly said safe" cases (true negatives),
which we didn't measure as a separate group. For detection tools, precision and recall are the standard measures.

### Performance
- About **370 HTTP requests** per scan of 10 endpoints, **about 5 seconds**, reports **< 1 second**.
- Most requests come from the rate-limit bursts.

### Remediation demo on Azure
| Severity | Before | After |
|---|---|---|
| Critical | 5 | 0 |
| High | 12 | 4 |
| Medium | 7 | 3 |
| Low | 8 | 8 |
| **Total** | **32** | **15** |

Comparison: **17 fixed, 0 new, 15 unchanged.** The gate still failed (4 high remaining) – correct, because
some flaws were intentionally left.

---

## 17. Challenges faced and what I learned

Most challenges were about **learning new things**, not about code. Each row: the challenge → what I did → what I learned.

| # | Challenge | What I did | What I learned |
|---|---|---|---|
| 1 | **Azure was completely new to me.** I didn't know which cloud services were needed or how they fit together. | First made everything work on my laptop, then moved it to Azure **one piece at a time**, checking each step with the Microsoft Learn guides. | How a real cloud application is put together: hosting, database, storage, and secure logins between services. |
| 2 | **Infrastructure as Code (Terraform) was new.** Clicking around the Azure portal was slow and hard to repeat. | Learned Terraform and described the whole setup in files. | The whole platform can be created, changed or deleted with one command – and it's repeatable and reviewable like code. |
| 3 | **CI/CD with Jenkins in the cloud was new.** I had used Jenkins only as a user, never set it up. | Set up Jenkins on Azure with two pipelines: one for the app being tested, one for the platform itself. | How companies automate "build → deploy → test" on every code change, and how security fits into that flow. |
| 4 | **Understanding API security deeply.** I knew the OWASP names, but not how attacks really work. | Studied OWASP API Top 10 and wrote a small "intentionally vulnerable" API to practise on. | Thinking like an attacker – and why each weakness happens in real code. |
| 5 | **Making results trustworthy.** Early versions raised false alarms, and a tool that cries wolf gets ignored. | Changed the checks to compare against a normal response first, and kept a "secure" endpoint that must show zero findings. | In security tools, **trust matters more than finding everything** – developers must believe the alarms. |
| 6 | **Proving the tool works.** At first I only had estimated accuracy numbers. | Built a test with known answers and measured precision, recall and F1. | How to evaluate a tool honestly with real, repeatable numbers instead of guesses. |
| 7 | **Thinking about many customers (multi-tenancy) and safety.** A scanner could be misused to attack other people's websites. | Added organizations, roles, per-project keys, and "prove you own the website before scanning". | Designing for security and privacy from the start, not as an afterthought. |
| 8 | **Cloud cost and outages outside my control.** Azure costs money even when idle, and once Jenkins could not reach the Python package site. | Wrote pause/resume steps to stop costs, and found a safe workaround to still deploy. | Real projects need planning for cost and for things going wrong – not just working code. |

**Viva tip:** pick 2–3 rows and tell them as a short story: *"I didn't know X → I did Y → now I understand Z."*
Interviewers care more about **how you learn and solve problems** than about tool names.

---

## 18. Limitations (be honest – interviewers like this)

What the project **cannot** do (yet), in simple words:

1. **Covers 5 of the 10 OWASP risks.** And only what can be tested from outside – not things like server
   patch levels or billing limits.
2. **Tested on one small API that I wrote.** The accuracy numbers are a good sign, but not proof for every API.
3. **Doesn't understand business rules.** E.g. it can't know that "a coupon should only be used once".
4. **Needs an OpenAPI (YAML/JSON) file.** It can't test GraphQL, gRPC or SOAP APIs.
5. **Simple guess in the two-user BOLA test:** it assumes object 1 belongs to user A.
6. **Rate-limit check is small** (about 20 quick requests). It is not a load / stress test.
7. **"No findings" ≠ "100% secure".** It helps developers find common problems early; it does not replace a
   human penetration tester.
8. **Some false alarms can still happen.** The user can click **Mark as false positive** on a finding. It is
   then greyed out and no longer fails the build or counts in reports. This applies to that one scan only.

**Viva tip:** say limitations calmly and add the plan from section 19 – e.g. "Only 5 categories today;
API5 and API7 are next."

---

## 19. Future work

What I would add next, and why:

| Idea | Simple meaning | Why it helps |
|---|---|---|
| **API5 and API7 checks** | API5: can a normal user call admin functions? API7 (SSRF): can the server be tricked into calling internal URLs? | Covers 7 of 10 OWASP risks. |
| **Multi-step tests** | Create → read → update → delete an object in a chain, like the tool RESTler. | Finds bugs that only appear after several steps. |
| **Smarter ranking** | Use machine learning to sort findings by how likely they are real. | Fewer false alarms reach developers. |
| **More API types** | Support GraphQL; discover APIs from real traffic. | Not every API has an OpenAPI file. |
| **Team integrations** | Auto-create Jira / GitHub issues, Slack / Teams alerts, company login (SSO), audit logs. | Fits how real companies work. |
| **Test on more APIs** | Public practice APIs like OWASP crAPI and VAmPI. | Makes the accuracy numbers more convincing. |

---

## 20. Comparison with existing tools

**Short answer:** other tools are either **manual** (an expert must drive them), **general web scanners**
(not built for APIs), or **paid**. Ours is **automatic, API-focused, built into Jenkins, and free to host**.

| Tool | What it is (simple) | How ours is different |
|---|---|---|
| **Burp Suite** | A tool where a security expert manually intercepts and changes requests | Ours runs **automatically** on every build, no expert needed |
| **OWASP ZAP** | A free general website scanner | Ours has **API-specific** checks like BOLA and mass assignment |
| **Postman** | A tool to send and test API requests | Security tests must be **written by hand**; ours generates them |
| **SoapUI** | API functional testing tool | Very few security checks |
| **Acunetix** | Paid website scanner | **Paid**; focuses on websites, not APIs |
| **Checkmarx** | Large enterprise security suite | **Expensive and heavy** for small teams |
| **42Crunch** | Paid API security platform | Mainly checks the spec file; **paid** |
| **StackHawk** | Paid developer scanner built on ZAP | **Paid**; ours is open and self-hosted |

**What makes ours special (in one breath):** it reads the OpenAPI file, generates API-specific tests,
fails the Jenkins build on serious findings, gives JUnit results and reports, supports many companies
safely, only scans websites you have proved you own, and anyone can host it.

---

## 21. Likely interview / viva questions with answers

### About the idea
**Q: What problem does your project solve?**
API security testing is manual and late. My platform automates it from the OpenAPI file and runs it on every
build with a pass/fail gate.

**Q: Why APIs and not normal websites?**
APIs expose data and actions directly; most modern breaches are API flaws like BOLA, which generic web
scanners don't detect.

**Q: Who would use it?**
Development teams (in CI), security teams (dashboard and reports), managers/auditors (PDF reports).

**Q: Is this DAST or SAST?**
DAST – it tests the running API from outside, like an attacker, without reading the source code.

### OWASP
**Q: What is BOLA? Give an example.**
Broken Object Level Authorization – the API doesn't check that the object belongs to the user.
Example: `GET /api/orders/6` returns another customer's order just by changing the ID.

**Q: How do you detect BOLA?**
Call without token; change the ID with user A's token; and with two users, ask for A's object using B's token.
If data comes back where it shouldn't → BOLA.

**Q: What is the difference between BOLA (API1) and BFLA (API5)?**
BOLA = wrong *object* (other user's order). BFLA = wrong *function* (normal user calls an admin endpoint).
We cover BOLA; BFLA is future work.

**Q: Why is injection API8 in your project?**
API8 was Injection in OWASP 2019. In 2023 API8 is Security Misconfiguration. We keep the label for
continuity but report CWE-89/943/78 to be precise.

**Q: What is the `alg: none` attack?**
A JWT normally has a signature. If the header says `alg: none`, a badly written server accepts it without
checking the signature – an attacker can create any token. We send such a token and expect rejection.

**Q: How do you avoid false positives in injection?**
We first send a normal value (baseline), then the payload. Only a clear difference (DB error, extra data,
or the math result 144813 for command injection) is reported.

### Design / technology
**Q: Why FastAPI?**
Async support (many parallel requests), fast, automatic OpenAPI docs, data validation with Pydantic.

**Q: Why async?**
Scans send hundreds of HTTP requests; async lets many wait at the same time instead of one by one, so a
scan finishes in seconds.

**Q: How do you avoid overloading the target API?**
Limited concurrency (5 endpoints at once, max 10), 30-second timeouts, only 20-request bursts for rate tests.

**Q: Why PostgreSQL?**
Reliable relational DB, good for scans–findings relationships, managed service on Azure, free.

**Q: What are database migrations?**
Versioned scripts (Alembic) that change the database structure safely. The API runs them automatically
when it starts.

**Q: Why Podman instead of Docker?**
Docker Desktop wasn't available on my machine. Podman uses the same container format (OCI), so the same
files work with Docker too.

**Q: Why Azure?**
A subscription was available; Container Apps gives HTTPS, scaling and no servers to manage.

**Q: What is Terraform and why use it?**
Infrastructure as code. All cloud resources are in files, so the setup is repeatable, reviewable in Git,
and can be recreated if deleted.

**Q: What is a managed identity?**
An Azure identity given to Jenkins itself. Jenkins logs in to Azure without any stored password, and it only
has rights on the platform's resources (least privilege).

### CI/CD
**Q: How does Jenkins know a scan failed?**
The platform returns a `gate.passed` value. If false, the pipeline calls `unstable(...)`. JUnit XML shows
each finding as a failed test.

**Q: What's the difference between UNSTABLE and FAILED?**
UNSTABLE = scan ran and found serious issues. FAILED = scan could not run (error).

**Q: Why build the image in Azure and not on Jenkins?**
No Docker/Podman needed on Jenkins; Azure Container Registry builds it close to where it runs.

**Q: How do you avoid rebuilding when nothing changed?**
The image tag is a hash of the source files. Same code → same tag → skip build and deploy.

**Q: Can other CI tools use it?**
Yes – GitHub/GitLab webhooks, a generic webhook, and a Python CLI with exit codes 0/1/2.

### Security of the platform
**Q: How do you stop someone from using your scanner to attack other websites?**
Server allow-list + verified targets: an organization must prove ownership through DNS TXT or an HTTP file
before its keys can scan that host.

**Q: How are API keys stored?**
Only their SHA-256 hash is stored. The key is shown once; if lost, create a new one and revoke the old.

**Q: Why return 404 instead of 403 for other users' scans?**
403 confirms the scan exists; 404 reveals nothing, so attackers can't discover scan IDs.

**Q: How are passwords stored?**
bcrypt hashes, plus login throttling (5 failures per 5 minutes).

**Q: Doesn't the report itself leak secrets?**
No – evidence is redacted (passwords, tokens, SSNs, card numbers hidden) before saving.

### Results
**Q: What is precision, recall and F1? Calculate them.**
Precision = 28/29 = 0.966; Recall = 28/31 = 0.903; F1 = 0.933.

**Q: Why is precision more important in CI?**
False positives break builds for no reason; developers stop trusting the tool. So we tuned for few false
positives. If one still appears, it can be marked as a false positive in the dashboard so it no longer
counts against that scan's quality gate (the mark is per scan; a new scan reports it again).

**Q: Why is recall lower?**
The 3 misses need app knowledge: the admin endpoint accepts a fake admin header (and so leaks its data),
and the login's weak token design. A generic scanner can't guess those.

**Q: Are your results generalizable?**
Not fully – one synthetic API, 31 labels. They are indicative. Testing on more APIs is future work.

**Q: How fast is it?**
About 5 seconds for 10 endpoints (~370 requests); reports under 1 second.

**Q: How did you show it helps developers?**
Fixed 3 vulnerability types, pushed, Jenkins redeployed and rescanned automatically: 32 → 15 findings,
critical 5 → 0, comparison showed 17 fixed and 0 new.

### General
**Q: What was the hardest part?**
Reducing false positives in injection (baseline comparison) and getting the full cloud CI/CD working
(Jenkins permissions on Azure file share, managed identity, Terraform remote state).

**Q: What would you do differently?**
Start with a larger, independent benchmark (e.g. crAPI) and add stateful test sequences earlier.

**Q: How is this useful to Thales/your organization?**
Teams can add one Jenkins stage and get automatic API security checks with a gate, reducing manual
pentest load and catching common flaws before release.

**Q: Is the tool production-ready?**
It's a working, tested, deployed prototype. For a commercial product it would need SSO, audit logs, more
categories and an independent security review.

---

## 22. Key numbers to remember

| Item | Value |
|---|---|
| Detectors | 5 |
| OWASP categories covered | 5 of 10 (main black-box checks of each) |
| Benchmark labels | 31 vulnerabilities, 9 endpoints + 1 secure control |
| Precision / Recall / F1 | 0.966 / 0.903 / 0.933 |
| TP / FP / FN | 28 / 1 / 3 |
| Scan time | ~5 s, ~370 requests |
| Report time | < 1 s |
| Remediation | 32 → 15 findings, critical 5 → 0, 17 fixed |
| Tests | 152 backend + 18 frontend |
| API operations | ~50 |
| Report formats | 4 (PDF, HTML, JSON, JUnit) |
| Concurrency / timeout | 5 (max 10) / 30 s |
| Rate-limit burst | 20 requests |
| Login throttling | 5 failures / 5 min |
| JWT lifetime | 60 min |
| Monthly scan quota | 500 per organization |
| Max spec size | 5 MB |

## 23. Where things are in the code

| Folder / file | What it contains |
|---|---|
| `backend/app/main.py` | Starts the FastAPI app |
| `backend/app/api/` | REST endpoints (scans, auth, webhooks, history, tenancy) |
| `backend/app/parsers/openapi_parser.py` | Reads OpenAPI/Swagger |
| `backend/app/scanner/scanner.py` | Runs the detectors in parallel |
| `backend/app/detectors/` | The 6 detectors |
| `backend/app/reporters/` | PDF, HTML/JSON, JUnit reports |
| `backend/app/services/` | Scan saving, job queue, tenancy rules |
| `backend/tests/` | 152 automated tests |
| `frontend/src/` | React dashboard |
| `vulnerable-api/` | Intentionally vulnerable test API |
| `Jenkinsfile` | Build → Deploy → Scan pipeline |
| `infra/platform/`, `infra/jenkins/` | Terraform for Azure + platform pipeline |
| `cli/asp.py` | Command-line client |
| `benchmarks/` | Accuracy benchmark and results |
