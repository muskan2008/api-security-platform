# Dissertation corrections and implementation evidence

These notes accompany the signed dissertation; they do not modify or replace the
signed PDF. Apply editorial changes to an unsigned source copy and obtain any
required academic approval before issuing a revised signed document.

## 1. Replace implementation and deployment claims

Describe the delivered system as a tested academic prototype with:

- FastAPI, SQLAlchemy persistence, PostgreSQL in containers and SQLite locally.
- React/MUI UI with JWT login, scan configuration/results, history/comparison and
  JSON/HTML/PDF downloads.
- OpenAPI 3 / Swagger 2 parsing, bounded asynchronous probes and five detectors.
- Authenticated webhooks, severity quality gates and CI workflow definitions.
- **Podman** Containerfiles/Compose deployment; no Docker daemon is required.

Remove stale "~70% complete" wording, but do not replace it with an unqualified
"100% secure", "all OWASP vulnerabilities detected" or "production ready".
Separate feature delivery from empirical effectiveness.

The local runtime is Python 3.14; container/CI configuration targets Python 3.12
and Node 20. Do not claim verified support for Python 3.8/3.9. The Jenkins pipelines
(build → deploy → scan, and platform test → deploy) run on Azure from the GitHub repository.

## 2. Correct OWASP terminology

| Detector | Accurate scope |
|---|---|
| BOLA | API1:2023 Broken Object Level Authorization probes |
| Authentication | Selected API2:2023 Broken Authentication checks |
| Data exposure | Sensitive response-field checks related to API3:2023 Broken Object Property Level Authorization; not complete property-level authorization testing |
| Rate limiting | Bounded burst checks related to API4:2023 Unrestricted Resource Consumption; not a DoS-resilience certification |
| Injection | SQL/NoSQL/command probes (CWE-89/943/78); legacy API8-labelled findings |

**API8:2023 is Security Misconfiguration, not Injection.** Injection was API8 in
the 2019 API list. The implementation retains the API8 label for compatibility;
do not describe injection-only coverage as complete API8:2023 coverage.
Do not imply that five detector classes cover all ten 2023 categories.

## 3. Replace estimated accuracy with measured results

Evidence: [benchmark runner](../benchmarks/run_benchmark.py),
[ground truth](../benchmarks/ground_truth/vulnerable-api.yaml),
[raw summary](../benchmarks/results/benchmark_summary.json) and
[CSV metrics](../benchmarks/results/metrics_two_identities.csv).

The unit is a unique `(OWASP-labelled category, HTTP method, OpenAPI path)` tuple.
There are **23 positive labels across 9 endpoints**, plus a secure control endpoint.
Run three times with one identity and three times with two identities:

```powershell
python benchmarks\run_benchmark.py --runs 3
```

| Category label | TP | FP | FN | Precision | Recall | F1 |
|---|---:|---:|---:|---:|---:|---:|
| API1 | 2 | 0 | 0 | 1.000 | 1.000 | 1.000 |
| API2 | 4 | 1 | 2 | 0.800 | 0.667 | 0.727 |
| API3 | 3 | 0 | 1 | 1.000 | 0.750 | 0.857 |
| API4 | 8 | 0 | 0 | 1.000 | 1.000 | 1.000 |
| API8-labelled injection | 2 | 0 | 1 | 1.000 | 0.667 | 0.800 |
| **Overall** | **19** | **1** | **4** | **0.950** | **0.826** | **0.884** |

Both scenarios produced the same category/endpoint scoring. Raw finding count was
32, which is not TP count; multiple findings may map to the same scoring tuple.
Precision = TP/(TP+FP), recall = TP/(TP+FN), F1 is their harmonic mean.
There is no measured true-negative population supporting a general "accuracy"
percentage. Do not reuse estimates computed as `min(found, expected)`.

Known false positive: API2 on public `GET /api/status`.
Known false negatives: API2 on login/admin, API3 behind the admin header, and
API8-labelled debug/config exposure. Secure control
`GET /api/secure/orders/{order_id}` produced **zero findings**.
This is one synthetic fixture, not a representative production dataset;
VAmPI/crAPI scripts do not establish labelled precision/recall.

## 4. Replace performance claims with reproducible scope

Latest in-process measurements on the local machine:

| Scenario | HTTP probes | Mean scan | Mean reports | Runs |
|---|---:|---:|---:|---:|
| Single identity | 291 | 5.214 s | 0.682 s | 3 |
| Two identities | 285 | 5.802 s | 0.275 s | 3 |

Category/endpoint results were deterministic across these runs; execution errors
were zero. `total_tests` counts HTTP requests, not independent logical cases.
Do not extrapolate these timings into production throughput or scalability
claims. Report hardware, interpreter, transport, concurrency, sample size and
variance when expanding the experimental evaluation.

## 5. Testing and deployment evidence

- Backend: **149 passing pytest tests**, including parser, security helpers,
  detectors, persistence/ownership, reports, webhooks, history, migrations, auth
  lifecycle, resource/network policy, Jenkins publishing/report downloads and
  error paths. Seven additional live
  PostgreSQL worker/concurrency tests passed separately.
- Frontend: **18 passing Jest tests** and a successful container production build.
  This is limited component coverage, not exhaustive UI/browser testing.
- Podman: four services (API, frontend, database, intentionally vulnerable target).
  Deployed smoke test checks the nginx proxy, login, real network scans, reports,
  history/compare and CI quality gate. See the [README](../README.md) for the current deployment.
- Persistence must be evidenced across container recreation, not just separate
  SQLAlchemy sessions. PostgreSQL/report volumes retain completed records.
- Invalid bootstrap configuration is logged without seed inputs; database errors
  are not ignored. Report failures are explicit. Demo SQL errors return verbose
  HTTP 500 intentionally without losing subsequent pooled HTTP requests.

## 6. Scope and deployment caveats to include

The demo API is intentionally vulnerable and must not be publicly exposed.
Default port binding is loopback. The Windows/WSL workaround uses wildcard binding
and the VM IP; firewall controls are required because reachability may extend
beyond the local PC. Podman cgroup workarounds are machine-specific, not standard
installation requirements.

The demo and production profiles must be distinguished. The hardened profile
adds DNS/IP pinning, persisted revocable sessions, shared login throttling,
encrypted durable scan jobs and explicit versioned migrations. Demo-mode
background scans still do not resume automatically. `create_all` is still not a
migration mechanism. See the [README](../README.md) (Azure deployment and CI/CD) for implemented
controls and the real-host acceptance requirements; do not claim those operational
requirements are fulfilled by local development tests.

Two-token BOLA testing assumes object sample 1 belongs to identity A; actual object
ownership must be established on other APIs. Single-token ID manipulation is a
heuristic. These qualifications belong in methodology and limitations, not only
in footnotes.

## 7. Editorial checklist for the unsigned source

- Replace placeholder material previously identified in introductory/research
  sections with actual objectives, reviewed literature and methodology.
- Reconcile section numbering, table/figure numbering and the table of contents.
- Distinguish planned architecture from implemented and tested behavior.
- Replace old endpoint counts, deployment commands, credential examples and
  accuracy tables with the current README and measured benchmark.
- Update screenshots with actual UI/report outputs; never include local secrets.
- Cross-check all statements against an executed test, a measured result or a
  cited source. Do not invent outcomes for external benchmarks or remote CI.
- Keep the original signed PDF intact and follow the institution's revision rules.
