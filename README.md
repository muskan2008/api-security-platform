# API Security Testing Platform

BITS Pilani MTech dissertation project — Muskan Sabharwal (2024TM93561).

Scans an API from its OpenAPI/Swagger YAML for five OWASP API Security risks (BOLA, broken
authentication, data exposure, rate limiting, injection) and produces a dashboard plus
JSON/HTML/PDF reports. A Jenkins pipeline stage sends the YAML to the platform and gets back the
dashboard and test-result URLs.

```text
Jenkins: Checkout → Build → API Security Scan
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

Use [Jenkinsfile](Jenkinsfile) as a Pipeline job (script from SCM). Jenkins needs Python 3 and the
plugins Pipeline, JUnit, HTML Publisher, Credentials Binding and Timestamper.

1. Add a **Secret text** credential with ID `asp-ci-api-key` = a value from `CI_API_KEYS` in `.env`.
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

The stage runs [scripts/jenkins_scan.py](scripts/jenkins_scan.py). The same call with curl:

```bash
curl -H "X-API-Key: $ASP_API_KEY" -F spec_file=@openapi.yaml -F target_url=http://vulnerable-api:8001 \
     $PLATFORM_URL/api/v1/webhook/jenkins/upload
```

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

Webhook endpoints require the `X-API-Key` header (one of `CI_API_KEYS`).

## Tests

```bash
cd backend && python -m pytest          # backend
cd frontend && npm ci && npm test       # frontend
```

## Notes

- Only scan APIs you are authorised to test; scan targets must be listed in `ALLOWED_TARGET_HOSTS`.
- Findings are heuristic security checks, not a certification. Measured accuracy and corrections to
  the dissertation report are in [docs/REPORT_CORRECTIONS.md](docs/REPORT_CORRECTIONS.md).
