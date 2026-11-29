# API Security Testing Platform

BITS Pilani MTech dissertation project — Muskan Sabharwal (2024TM93561).

Scans an API from its OpenAPI/Swagger YAML for five OWASP API Security risk areas (BOLA, broken
authentication, data exposure and mass assignment, rate/size limits, security misconfiguration and
injection) and produces a dashboard plus
JSON/HTML/PDF reports. A Jenkins pipeline stage sends the YAML to the platform and gets back the
dashboard and test-result URLs.

```text
Jenkins: Checkout → Build → Deploy to test → API Security Scan
                                               │ POST /api/v1/webhook/jenkins/upload  (YAML + target URL + API key)
                                               ▼
                                      Platform scans the deployed API
                                               │ returns links.dashboard and links.test_results
                                               ▼
                 Jenkins prints the URLs, shows "Test Results", archives the reports
```

## 1. Run the platform (containers)

Podman is used instead of Docker (`compose.yaml` and `Containerfile` work with Docker too).

```bash
cp .env.example .env        # set SECRET_KEY, POSTGRES_PASSWORD, CI_API_KEYS,
                            # SEED_ADMIN_EMAIL/SEED_ADMIN_PASSWORD, PUBLIC_BASE_URL
podman-compose up -d --build
```

| Service | URL |
|---|---|
| Dashboard (UI) | http://localhost:3000 |
| API docs | http://localhost:8000/docs |
| Sample vulnerable API (the "developer project") | http://localhost:8001 |

`PUBLIC_BASE_URL` is the address users open in a browser; it is used to build the dashboard links
returned to Jenkins.

## 2. Jenkins pipeline

Use [Jenkinsfile](Jenkinsfile) as a Pipeline job (script from SCM). The stage only uses `curl`;
Jenkins needs the plugins Pipeline, Pipeline Utility Steps, JUnit, HTML Publisher, Credentials
Binding and Timestamper.

1. Add a **Secret text** credential with ID `asp-ci-api-key` = a **project API key** (`asp_...`,
   see section 3) or, for single-team setups, a value from `CI_API_KEYS`.
2. Build with parameters:
   - `PLATFORM_URL` — the platform address (e.g. `https://security.example.com`)
   - `TARGET_URL` — the deployed API to scan, as reachable from the platform
     (sample: `http://vulnerable-api:8001`)
   - `SPEC_FILE` — the OpenAPI YAML in the repository (sample: `vulnerable-api/openapi.yaml`)
3. The **API Security Scan** stage prints:

   ```text
   Dashboard:     http://<platform>/?scan=<id>
   Test results:  http://<platform>/api/v1/webhook/report/<id>/junit
   ```

   and the build shows **Test Results** (one suite per OWASP category), an **API Security
   Dashboard** page and the HTML/PDF/JSON reports. The build is **UNSTABLE** when findings at or
   above `FAIL_ON_SEVERITY` exist (the sample API is intentionally vulnerable), **FAILURE** if the
   scan could not run.

The core call of the stage:

```bash
curl -H "X-API-Key: $ASP_API_KEY" -F spec_file=@openapi.yaml -F target_url=http://vulnerable-api:8001 \
     $PLATFORM_URL/api/v1/webhook/jenkins/upload
```

## Azure deployment and CI/CD

Everything runs on Azure Container Apps (Central India) and is described in Terraform:

| Folder | Creates |
|---|---|
| [infra/jenkins](infra/jenkins) | Jenkins (image with Azure CLI + Terraform, [image/Containerfile](infra/jenkins/image/Containerfile)), its file share, a managed identity with deploy rights, and the storage container holding the platform's Terraform state |
| [infra/platform](infra/platform) | Container registry, PostgreSQL, the platform app (dashboard + API) and the `vulnerable-api` test environment |

Initial setup (once, from a PC with Azure CLI + Terraform): `terraform apply` in `infra/platform`,
then in `infra/jenkins`. After that, **every push to `main` deploys automatically** (Jenkins polls
GitHub every 5 minutes):

| Jenkins job | Pipeline | Stages |
|---|---|---|
| `platform-deploy` | [infra/platform/Jenkinsfile](infra/platform/Jenkinsfile) | backend tests → `terraform plan` → `terraform apply` (changed images are rebuilt in Azure, the API migrates the database on start) → smoke test |
| `developer-api-project` | [Jenkinsfile](Jenkinsfile) | build → deploy the developer project to its test environment (`az acr build` + `az containerapp update`) → API security scan |

Jenkins signs in to Azure with its managed identity (`az login --identity`), so no cloud secrets are
stored in Jenkins. The identity may only change the platform resource group, the Container Apps
environment and the Terraform state. Images are tagged with a hash of their source, so unchanged
code is neither rebuilt nor redeployed. To run Terraform locally use the same commands; state is
shared through Azure Storage (Azure AD login).

### Pause and resume (stop Azure costs without losing data)

Stopped container apps and a stopped database cost nothing for compute; storage, the database disk and
the two Basic container registries still cost a few dollars a month. Run these with the Azure CLI.

```powershell
$sub = az account show --query id -o tsv
function Set-App($rg, $app, $action) {
  az rest --method post -o none --url "https://management.azure.com/subscriptions/$sub/resourceGroups/$rg/providers/Microsoft.App/containerApps/$app/${action}?api-version=2024-03-01"
}

# Pause: Jenkins first (so it cannot redeploy), then the apps, then the database
Set-App aspjenkins-rg aspjenkins-app stop
Set-App aspplatform-rg aspplatform-app stop
Set-App aspplatform-rg vulnerable-api stop
az postgres flexible-server stop -g aspplatform-rg -n aspplatform-db-859b7e

# Resume: database first (the API runs migrations on start), then the apps, Jenkins last
az postgres flexible-server start -g aspplatform-rg -n aspplatform-db-859b7e
Set-App aspplatform-rg aspplatform-app start
Set-App aspplatform-rg vulnerable-api start
Set-App aspjenkins-rg aspjenkins-app start
```

Azure starts a stopped PostgreSQL server again automatically after **7 days**; if the pause is longer,
run the `az postgres flexible-server stop` line again each week.

## 3. Organizations, projects and API keys

The platform is multi-tenant. In the dashboard's **Projects** tab:

1. **Create an organization** (you become its owner) and add members by email with a role:
   `owner`, `admin` (manage projects, keys, targets, members), `member` or `viewer` (read only).
   Members see every scan of their organization's projects.
2. **Create a project** per application/pipeline and choose its default quality gate
   (`fail_on_severity`).
3. **Create an API key** for the project. The full key is shown once; only a hash is stored.
   Put it in Jenkins as the `asp-ci-api-key` credential. Keys can be revoked at any time.
4. **Verify scan targets.** A project key can only scan hosts its organization has proven it
   controls: publish the shown token as a DNS TXT record `_asp-verification.<host>` or at
   `https://<host>/.well-known/asp-verification.txt`, then press **Verify**. Platform admins can
   approve internal hosts that have no public DNS.

Each organization has a monthly scan limit (default 500; HTTP 429 when reached). A project key
only sees its own project's scans. The legacy `CI_API_KEYS` keep working and are not tied to a
project; `ALLOWED_TARGET_HOSTS` still applies to every scan.

### Any CI system: `cli/asp.py`

A single-file, standard-library-only client (Python 3.8+) for GitHub Actions, GitLab CI, Azure
Pipelines, etc.:

```bash
export ASP_API_KEY=asp_...
python3 cli/asp.py scan --url https://security.example.com --spec openapi.yaml \
    --target https://staging-api.example.com --junit security-tests.xml
```

Exit code `0` = gate passed, `2` = findings at or above the gate, `1` = error.

## API

All paths are under `/api/v1`; full schemas at `/docs`.

| Endpoint | Purpose |
|---|---|
| `POST /auth/register`, `POST /auth/login` | Users and JWT login |
| `POST /scans`, `GET /scans`, `GET /scans/{id}` | Start / list / view scans (UI) |
| `GET /scans/{id}/report/{json\|html\|pdf}` | Download reports |
| `GET /history`, `/history/trends`, `/history/compare/{a}/{b}` | History and comparison |
| `POST /webhook/jenkins/upload` | **Jenkins: upload YAML, returns dashboard/test-result links** |
| `POST /webhook/jenkins`, `/webhook/trigger`, `/webhook/github`, `/webhook/gitlab` | Other CI webhooks |
| `GET /webhook/status/{id}`, `/webhook/result/{id}`, `/webhook/report/{id}/{format\|junit}` | CI polling, results, reports |
| `GET/POST /orgs`, `/orgs/{id}/members`, `/orgs/{id}/usage` | Organizations, members, monthly usage |
| `GET/POST /orgs/{id}/projects`, `PATCH /projects/{id}`, `GET /projects/{id}/scans` | Projects |
| `GET/POST /projects/{id}/keys`, `DELETE /projects/{id}/keys/{key_id}` | Project API keys |
| `GET/POST /orgs/{id}/targets`, `POST /targets/{id}/verify\|approve`, `DELETE /targets/{id}` | Verified scan targets |

Webhook endpoints require the `X-API-Key` header: a project key or one of `CI_API_KEYS`.

Schema changes are applied with `python -m app.migrate upgrade` (the Azure deployment runs it on
start, adopting databases created before migrations with `--baseline-existing`).

## Tests

```bash
cd backend && python -m pytest          # backend
cd frontend && npm ci && npm test       # frontend
```

## Notes

- Only scan APIs you are authorised to test; scan targets must be listed in `ALLOWED_TARGET_HOSTS`
  and, for project keys, verified by the organization.
- The demo target can show remediation: `FIXED_VULNERABILITIES=sqli,data_exposure,bola` (also `mass_assignment`,
  `cors`, `rate_limit`, `debug`, or `all`, which passes the CI quality gate) fixes those flaws in `vulnerable-api`. It is unset locally/in tests and set by default on Azure
  (`fixed_vulnerabilities` Terraform variable; set it to `""` for the fully vulnerable version).
- Findings are heuristic security checks, not a certification. Measured accuracy and corrections to
  the dissertation report are in [docs/REPORT_CORRECTIONS.md](docs/REPORT_CORRECTIONS.md).
