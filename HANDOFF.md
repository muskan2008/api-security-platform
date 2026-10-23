# Handoff: API Security Testing Platform

Use this file to continue in a different chat. Last updated: 2026-10-22.

## User requirement

Complete the missing dissertation implementation in phases and use **Podman, not
Docker**. Workspace: `C:\Users\vishalvishal\Documents\api-security-platform`.
This folder is not a Git repository; no commits or remote CI runs were made.
Do not alter the signed dissertation PDF.

## Implementation status

| Phase | Status |
|---|---|
| Dependencies, configuration, authentication | Implemented and tested |
| Database persistence and owner isolation | Implemented and tested |
| Scanner, five detectors, reporting, history and webhooks | Implemented and tested |
| React login, scan form/results, history and downloads | Implemented; 2 Jest tests passed |
| Unit/integration tests and labelled benchmark | 50 pytest tests passed; benchmark refreshed |
| Podman stack and CI definition | Rebuilt stack E2E and persistence checks passed; remote CI not run |
| README and dissertation corrections | Updated with measured results and limitations |

See [README.md](README.md) for setup, configuration, API table and limitations.
[REPORT_CORRECTIONS.md](docs/REPORT_CORRECTIONS.md) contains measured report updates.

## Current machine

- Podman 6.1.3, WSL `podman-machine-default`, rootful.
- Application containers: `asp-db`, `asp-api`, `asp-vulnerable-api`, `asp-frontend`.
- An unrelated `grx-cosmos` container exists: **do not modify it**.
- Local `.env` contains generated secrets, seeded admin, CI owner/key, MCR image
  overrides and `BIND_ADDRESS=0.0.0.0`. Do not print secrets.
- Current reachable UI: `http://172.24.7.250:3000`; API docs use port 8000.
  Windows localhost forwarding is unreliable on this machine. The VM IP can change:
  `podman machine ssh "ip -4 -o addr show eth0"`.
- Wildcard binding can expose the intentionally vulnerable service to other hosts;
  use firewall restrictions and trusted networks, or restore loopback binding when
  forwarding is repaired. Do not claim VM IP access is inherently private to this PC.
- Platform login email: `admin@example.com`; password is `SEED_ADMIN_PASSWORD` in
  local `.env`. Scan target from UI: `http://vulnerable-api:8001`.
- Docker Hub pulls time out here; local overrides use MCR Azure Linux Python 3.12,
  Node 20, nginx 1 and postgres 16 tags. Check actual PostgreSQL server version before
  changing images on an existing volume (the alternative tag may not match it).
- Missing cgroup pids controller workaround already applied in
  `/etc/containers/containers.conf.d/90-pids-limit.conf` (`pids_limit=0`).
  `scripts/podman-up.ps1 -FixPidsLimit` offers this opt-in machine-wide workaround.
- `compose.yaml` uses `x-podman.in_pod: false` to avoid pod-cgroup startup failures.
- Use application-scoped Compose operations only. **Never run global pod/container/
  volume deletion.** Do not delete existing databases or reports as cleanup.

## Commands on this machine

There is no `python` command on PATH. Use `py -3.14`, or the existing test venv:

```powershell
$venv = 'C:\Users\vishalvishal\.copilot\session-state\996a18f5-6fe4-45e9-9fcf-30443a8f1cf8\files\venv\Scripts'
$env:PATH = "$venv;$env:PATH"
$env:PYTHONDONTWRITEBYTECODE = '1'
$env:PYTHONIOENCODING = 'utf-8'
.\scripts\podman-up.ps1 -NoBuild
& "$venv\python.exe" scripts\smoke_test_stack.py --ui http://172.24.7.250:3000
& "$venv\python.exe" benchmarks\run_benchmark.py --runs 3
Set-Location backend
& "$venv\python.exe" -m pytest
```

This venv contains runtime dependencies, pytest and podman-compose 1.6.0.
Use the README to create a project-local environment on another machine.
Frontend Jest is slow on this machine (~14 minutes for 2 tests); it previously
passed and the image production build passed. No frontend code changed in the
final reliability pass. Node is 24/npm 11 locally but Node 20/npm 10 in the image.
If regenerating the lock, preserve npm 10 compatibility.

## Latest fixes and evidence

- API startup catches only bootstrap validation/HTTP 400 errors, rolls back and
  logs without seed inputs. Database failures still fail startup.
- Real uvicorn logs proved malformed SQL login payloads raised unhandled SQLite
  exceptions, closing pooled HTTP connections. The demo now returns explicit
  verbose HTTP 500 errors and always closes SQLite; SQL injection remains
  intentionally exploitable. Regression test covers error, bypass and normal login.
- All report formats are mandatory: PDF generation errors propagate and are recorded
  in scan errors; failed regeneration returns an explicit HTTP 500, not a missing key.
- CI-fetched specifications now persist Endpoint rows through the same builder
  as uploaded specifications.
- Unix startup fails readiness timeout instead of printing success.
- Windows startup explicitly rejects missing/unstartable machines.
- CI checks readiness after polling and explicitly rejects failed/timed-out scans.
- Smoke test now requires zero execution errors for both user and CI scans.
- Backend: **50 passed**, one Starlette TestClient deprecation warning.
- Benchmark: 3 runs per identity scenario, TP19 / FP1 / FN4, precision .950,
  recall .826, F1 .884; zero secure-control findings and execution errors.
  Mean scan 5.214 / 5.802 seconds; 291 / 285 HTTP requests; reports .682 / .275 seconds.
  Raw findings 32, not 19: scoring deduplicates category/method/path.
- Known FP: API2 `/api/status`. FN: API2 login/admin, API3 admin, API8 debug.
  Do not change truth labels to inflate scores.

## Final deployed verification

- Rebuilt and recreated application containers (including the database) without
  deleting volumes: the account, two existing scans, findings and all three report
  formats survived, with stored result equality verified.
- Deployed smoke test passed after rebuild: real 9-endpoint scan, 285 HTTP requests,
  32 findings (critical 5 / high 12 / medium 7 / low 8), **zero execution errors**.
- JSON/HTML/PDF downloads, history, compare, trends, missing-key rejection and a
  CI scan passed. CI detected 10 findings with no execution errors and correctly
  failed the critical-severity gate.
- Compose includes explicit API/frontend healthchecks because Podman's default
  OCI builds ignore Containerfile HEALTHCHECK instructions.
- CI and Compose YAML parse; PowerShell startup syntax parses. Remote GitHub
  Actions execution is not verified without a repository/workflow run.
- Windows startup succeeded and printed the reachable VM URLs. Unix startup
  success/timeout branches passed with mocked command responses; the checked-in
  script uses LF line endings. All CI shell snippets parse as Bash.
- Final API, frontend and database container healthchecks passed. A second full
  smoke run after the final frontend deployment passed, including comparison of
  identical scans (0 new, 0 fixed, 32 unchanged).
- Integrated browser verification exercised registration, a real uploaded-spec
  scan, result details and history/trends. A test account
  `browser-check-20261022@example.com` and its completed scan remain as verification
  data; it is not the seeded admin. The external Google Fonts dependency was
  removed to honor CSP and allow offline styling; the rebuilt frontend compiled.

## Important boundaries

- Five detector areas are not full OWASP Top 10 coverage; legacy API8 injection
  labels are documented, not presented as official 2023 injection classification.
- Demo mode uses host authorization only; hardened production additionally pins
  DNS answers and enforces approved networks/ports. BOLA still assumes sample ownership.
- Demo background scans do not resume. Hardened production uses encrypted leased
  jobs with bounded retries; external side effects are at-least-once.
- `create_all` is not migration. Explicit versioned migrations and strict baseline
  compatibility checks now exist; old databases still require backup and review.
- Do not claim production readiness, perfect accuracy or verified VAmPI/crAPI
  precision. Use the checked-in labelled benchmark evidence.

## Production hardening request (2026-10-22)

The user subsequently requested production readiness. With the user unavailable
for deployment decisions, implementation targets a **private single-organization
Linux/Podman service**, not a public multi-tenant platform.

### Delivered production controls

- Separate `compose.production.yaml`, file-mounted generated secrets and HTTPS-only
  nginx ingress; no demo target or published API/database ports.
- Private data/application networks, separate worker egress and gateway edge bridge.
- Read-only application containers, dropped capabilities, no-new-privileges,
  CPU/memory/PID restrictions, resource bounds and readiness checks.
- `APP_ENV=production` enables hardening by default; the demo explicitly opts out.
- Closed enrollment, admin provisioning, DB-shared throttle, persisted JWT sessions
  and server-side logout revocation. Password changes rotate sessions, admin reset/
  deactivation revoke regular-user sessions, and a password dialog is in the UI.
- Encrypted durable jobs with atomic admission limits, PostgreSQL-safe claims,
  heartbeat/lease recovery, fenced publication, timeouts and terminal credential scrubbing.
- Host, IP/CIDR and port authorization, DNS pinning with original TLS SNI, no
  redirects/proxy inheritance, bounded responses, request/spec limits and YAML alias rejection.
- Production HTTP methods require explicit approval; defaults GET/HEAD/OPTIONS.
  Write-method scanning can mutate real data even with benign injection payloads.
- Frozen Alembic revisions `0001`/`0002`, explicit upgrades, schema drift tests and
  guarded adoption of a compatible unversioned schema.
- Production startup, backup/restore, secret generation and HTTPS verification tools.
- CI now defines live PostgreSQL worker tests launched using Podman.

See [PRODUCTION.md](docs/PRODUCTION.md) for operator commands and acceptance gates.

### Actual verification so far

- Complete backend suite passed: **137 tests**, 7 PostgreSQL tests skipped in the
  Windows run. The seven PostgreSQL tests then **all passed** against the isolated
  Podman PostgreSQL server, including admission concurrency, SKIP LOCKED, lease
  recovery, stale-worker fencing and credential cleanup.
- Thirteen frontend tests across two suites passed, with no failures or skips.
- Trusted HTTPS verification passed with a short-lived test certificate, closed
  registration, real durable network scan, zero scan errors, all three report
  downloads and revoked-token rejection.
- Quiesced PostgreSQL/report backup and actual restore passed on task-owned test
  volumes. The original account, scan and report downloads were verified afterward;
  another durable scan also succeeded after recovery.
- Startup success/migration-failure/readiness-timeout/HTTPS-required branches passed
  in a Bash harness. CI Bash, production shell/Python syntax and YAML validated.
- Method-policy and hardened-default changes passed targeted tests. Both legacy
  baseline and current unversioned development-schema adoption preserve data;
  migration drift checks pass. Final release images built and passed trusted-HTTPS
  durable scan/report tests and the full real account lifecycle.
- The active local demo was refreshed with the final application/frontend images;
  its complete smoke test passed (9 endpoints, 285 probes, 32 findings, no errors).
  Original PostgreSQL/report volumes were preserved. This remains demonstration
  mode at `http://172.24.7.250:3000`, not the production deployment.
- The temporary production-control test stack, test volumes, short-lived TLS keys,
  generated test secrets and backup dumps were removed after verification. No
  production listener or credentials were left behind. Only the normal demo stack
  remains running; unrelated containers were not modified.

### Host-specific blocker: do not claim live production approval

The current Windows/WSL machine lacks working cgroup PID **and memory** controllers.
The checked-in production limits correctly fail on this host. A temporary,
session-only override disabled these controls solely to test application behavior;
**the production profile was not weakened**. Test TLS is not a real deployed
certificate, and no production hostname, Linux host, alert destination or approved
network configuration was supplied.

Actual go-live requires a suitable Linux host, real DNS/TLS, firewall/egress rules,
resource-limit checks, off-host backup/recovery acceptance, monitoring/alerts and
an executed remote CI release. These are not satisfied by the local test stack.
The old demonstration stack remains separate and must not be mistaken for production.

## Azure + Jenkins workflow request

The user now wants the platform on Azure, a vulnerable project executed by Jenkins,
and a findings dashboard shown to the Jenkins user. With deployment choices
unavailable, the selected first demo uses the bundled vulnerable API on a private
Azure Linux Podman agent, a separate scanner VM, and an existing Jenkins controller.

- [Jenkinsfile](Jenkinsfile): fresh trusted checkout, serialized target access,
  builds/runs the vulnerable fixture on the agent's private port 8001, waits for
  readiness, triggers an Azure scan, publishes an **API Security Dashboard** build
  link and archives JSON/HTML/PDF. Scoped container-ID cleanup always runs.
- [jenkins_scan.py](scripts/jenkins_scan.py): verified HTTPS/CA, CI key from masked
  environment, bounded downloads, polling deadline, escaped script-free dashboard,
  platform link and fail-closed findings/execution handling.
- `GET /api/v1/webhook/report/{id}/{format}` permits report collection with the
  existing privileged CI key; regular JWT report ownership is unchanged. Both
  routes share report lookup/regeneration. Invalid Jenkins severity is rejected.
- Findings at/above threshold yield **UNSTABLE** (expected for this vulnerable
  fixture); execution/report failures yield **FAILURE**. Reports publish before
  the finding gate is reflected in build status. The pipeline never disables
  Jenkins CSP or embeds authenticated platform pages.
- Required agent label: `asp-podman`; credentials: `asp-ci-api-key` secret text and
  `asp-ca-pem` trusted CA secret file. Jenkins requires Pipeline, Git, Credentials
  Binding, HTML Publisher, Timestamper and Lockable Resources plugins.
- Tests: **157 backend tests passed**, seven PostgreSQL tests skipped locally
  (those seven passed independently in the earlier live PostgreSQL verification).
  New Jenkins publisher/API tests include the complete publisher-to-real-scanner
  API path, malicious-evidence escaping, stale-success removal, report failures,
  timeouts, authentication and invalid gates. Embedded pipeline Bash syntax passes.
  All 20 Jenkins publisher/API cases passed. Six Azure topology tests and the
  offline template validator passed; Azure provider/policy/quota validation has
  not been performed. The pipeline itself still requires validation on Jenkins.

Azure infrastructure assets/setup are in [main.json](deploy/azure/main.json),
[parameters.example.json](deploy/azure/parameters.example.json) and
[AZURE_JENKINS.md](docs/AZURE_JENKINS.md). Two private Ubuntu VM roles, restrictive
NSGs, explicit NAT and optional admin access are defined; no Jenkins controller is
automatically provisioned. They still require provider validation/deployment
on the approved subscription and actual Jenkins controller.
Azure CLI is authenticated to an existing organizational nonproduction subscription,
but no resources were created: authentication does not establish approval to spend
or to deploy an intentionally vulnerable project there. Need explicit subscription/
resource group/region, SSH key/admin CIDR, real TLS/DNS and Jenkins details first.
There is no Git repository/SCM remote in this workspace, so Jenkins SCM setup also
requires a user-owned repository. Do not claim an actual Azure/Jenkins run occurred.
A Jenkins-style dashboard preview was generated from an existing real local scan
and registered next to chat, with working local report links. It is a preview, not
evidence of an Azure deployment or a Jenkins build.

## Terraform Jenkins-first deployment

The user requested Terraform rather than manually creating Jenkins infrastructure.
Added `deploy/terraform/jenkins` as a separate controller-only root module:

- Explicit subscription ID, region, public SSH key and administrator IPv4 /32.
- Resource group, VNet/subnet, Standard static public IP, restricted SSH NSG,
  Ubuntu 24.04 VM, Trusted Launch and 64 GiB persistent Jenkins-home disk.
- Cloud-init installs Java 21 and Jenkins LTS, waits for LUN0, safely mounts ext4,
  requires persistent storage before Jenkins start, binds web port to loopback,
  sets controller executors to zero and disables TCP agent listening.
- Keeps the Jenkins setup wizard enabled; no generated password enters Terraform
  state/custom-data. Plugins/admin setup remain deliberate post-deployment steps.
- Data disk has `prevent_destroy`; documented backup, state management and costs.
- Four mocked Terraform tests passed, Azure provider-schema validation passed,
  rendered cloud-init YAML decoded and bootstrap Bash syntax passed.
- Validated with Terraform 1.13.5 and AzureRM 4.81.0; provider lock checked in.
  No Azure deployment, provider registration, login change or billable action.

Use `deploy/terraform/jenkins/README.md` from Cloud Shell in the approved account.
This root uses 10.43.0.0/16 and does not connect automatically to the existing
scanner/agent ARM root (10.42.0.0/16). No claim of live Jenkins/bootstrap acceptance.

## Local end-to-end Jenkins demo (verified)

Requested flow: developer Jenkins build → stage sends YAML to backend → backend scans and
returns dashboard + test-result URLs. Guide: [demo/jenkins/README.md](demo/jenkins/README.md).

- Backend: `POST /api/v1/webhook/jenkins/upload` (multipart YAML, X-API-Key) validates the
  spec before queuing and returns absolute `links` (dashboard `/?scan=<id>`, JUnit test
  results, HTML/PDF/JSON, status, result). Status/result/trigger responses include links.
  `PUBLIC_BASE_URL` sets the link origin (HTTPS enforced in hardened mode).
- `GET /api/v1/webhook/report/{id}/junit`: JUnit XML, one suite per enabled detector/OWASP
  category, one case per stored endpoint; execution errors are JUnit errors.
- Frontend: `/?scan=<id>` opens the scan after login; malformed IDs ignored.
- `scripts/jenkins_scan.py --spec-file` uploads YAML, prints the links, downloads junit.xml
  and reports, writes links.txt; `--allow-local-http` only for localhost/private-IP demos.
- `demo/jenkins/Jenkinsfile` (Checkout → Build → API Security Scan; sh/bat), JUnit publishing
  with gate-controlled UNSTABLE, HTML dashboard, artifacts, build description.
- `scripts/demo-jenkins.ps1`: Jenkins LTS WAR + plugins (SHA-256 verified, via Jenkins Maven
  repo), admin with generated password, asp-ci-api-key from .env inside Jenkins, job created.
- Verified live on this laptop: Jenkins 2.580.1 build #2 → UNSTABLE, scan 8c5fe58fc07a,
  32 findings (17 blocking), Test Results 25 passed/20 failed across 5 OWASP suites,
  dashboard + all artifacts published, CI key absent from console, anonymous access denied.
  First build exposed a Windows cp1252 YAML read bug, fixed (UTF-8).
- Tests: backend 160 passed (7 PostgreSQL skipped locally); frontend 15 passed.
- Running now: platform at http://172.24.7.250:3000, Jenkins at http://localhost:8080
  (`scripts\demo-jenkins.ps1 -Stop` to stop). Builds run on the built-in node (demo only).

## Azure production — single Terraform apply (current)

User asked to productionize and then required **platform-independent, execute-only infrastructure**
(no laptop shell/PowerShell scripts). Superseded and removed: `deploy/azure` (ARM),
`deploy/terraform/jenkins`, `docs/AZURE_JENKINS.md`, `scripts/azure-*.ps1`, `deploy/platform`.

- Guide: [docs/AZURE_PRODUCTION.md](docs/AZURE_PRODUCTION.md); module:
  `deploy/terraform/production` (operator runs only `terraform init/test/plan/apply/output`).
- Creates VNet (10.50/16), platform/ci/agent subnets with deny-by-default NSGs (443/22 only from
  `admin_cidrs`, 80 for Let's Encrypt, agent: 22 from ci, 8001 from platform), NAT for the agent,
  3 Ubuntu 24.04 Trusted Launch VMs, persistent data disks (`prevent_destroy`), DNS names, optional
  VM backup and alerts.
- Terraform generates secrets (random/tls) and delivers them only via Run Command protected
  parameters; **state contains secrets → secure remote backend required** (`backend.tf.example`).
- Release: whitelisted platform files zipped by Terraform (LF-normalised, deterministic), uploaded to a
  private blob, short-lived SAS; code change + apply = new release. Platform run command: secrets,
  Let's Encrypt, build, migrate, start, readiness, boot service. Jenkins: pinned 2.580.1 + 13 pinned
  top-level plugins ([plugins.txt](deploy/jenkins/plugins.txt)), JCasC ([jenkins.yaml](deploy/jenkins/jenkins.yaml)),
  TLS, agent SSH launch with pinned host key, CI key credential; apply fails if agent not online.
- Production [Jenkinsfile](Jenkinsfile): Checkout → Build → Deploy test env (agent, private :8001)
  → API Security Scan (upload YAML) → Test Results/dashboard/artifacts.
- Verified offline: terraform fmt/validate + **10/10 terraform tests** (azurerm mocked);
  VM scripts bash -n; functional harnesses for platform/agent/Jenkins run-command scripts in disposable
  containers; JCasC loaded on a temporary real Jenkins 2.580.1 (agent/credentials/job/security checked,
  linter validated Jenkinsfile).
- **Not yet done:** an actual `terraform apply` in the user's Azure account (needs their login,
  approval for cost). Real-host items unverified until then: Let's Encrypt issuance, image builds on the
  VM, agent online in real Jenkins. Expect 30–60 min first apply.
