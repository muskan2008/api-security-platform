#!/usr/bin/env python3
"""asp - run an API security scan from any CI system (standard library only).

    export ASP_API_KEY=asp_...            # project key from the dashboard (Projects > API keys)
    python3 asp.py scan --url https://security.example.com \\
        --spec openapi.yaml --target https://staging-api.example.com --junit security-tests.xml

Exit codes: 0 gate passed, 2 gate failed (findings at/above the threshold), 1 error.
"""
import argparse
import json
import os
import sys
import time
import urllib.error
import urllib.request
import uuid


class ApiError(Exception):
    pass


def _request(url, key, data=None, content_type=None):
    headers = {"X-API-Key": key, "Accept": "application/json"}
    if content_type:
        headers["Content-Type"] = content_type
    request = urllib.request.Request(url, data=data, headers=headers, method="POST" if data else "GET")
    try:
        with urllib.request.urlopen(request, timeout=60) as response:
            return response.read()
    except urllib.error.HTTPError as e:
        try:
            detail = json.loads(e.read()).get("detail")
        except Exception:
            detail = e.reason
        raise ApiError(f"HTTP {e.code}: {detail}") from None
    except urllib.error.URLError as e:
        raise ApiError(f"Cannot reach {url}: {e.reason}") from None


def _multipart(fields, file_field, filename, content):
    boundary = uuid.uuid4().hex
    parts = []
    for name, value in fields.items():
        if value is not None:
            parts.append(f'--{boundary}\r\nContent-Disposition: form-data; name="{name}"\r\n\r\n{value}\r\n'.encode())
    parts.append(f'--{boundary}\r\nContent-Disposition: form-data; name="{file_field}"; filename="{filename}"\r\n'
                 f"Content-Type: application/yaml\r\n\r\n".encode() + content + b"\r\n")
    parts.append(f"--{boundary}--\r\n".encode())
    return b"".join(parts), f"multipart/form-data; boundary={boundary}"


def scan(args):
    key = os.environ.get("ASP_API_KEY")
    if not key:
        raise ApiError("Set the ASP_API_KEY environment variable to a project API key")
    base = args.url.rstrip("/") + "/api/v1/webhook"
    with open(args.spec, "rb") as f:
        content = f.read()
    fields = {"target_url": args.target, "fail_on_severity": args.fail_on, "detectors": args.detectors,
              "job_name": args.name or os.environ.get("JOB_NAME") or os.environ.get("GITHUB_REPOSITORY"),
              "build_number": os.environ.get("BUILD_NUMBER") or os.environ.get("GITHUB_RUN_NUMBER")
              or os.environ.get("CI_PIPELINE_ID"),
              "build_url": os.environ.get("BUILD_URL")}
    body, content_type = _multipart(fields, "spec_file", os.path.basename(args.spec), content)
    queued = json.loads(_request(f"{base}/jenkins/upload", key, body, content_type))
    scan_id = queued["scan_id"]
    print(f"Scan {scan_id} queued ({queued.get('endpoints', '?')} endpoints)")
    print(f"Dashboard: {queued['links']['dashboard']}")

    deadline = time.time() + args.timeout
    while True:
        status = json.loads(_request(f"{base}/status/{scan_id}", key))["status"]
        if status in ("completed", "failed"):
            break
        if time.time() > deadline:
            raise ApiError(f"Scan still {status} after {args.timeout}s")
        time.sleep(args.poll)

    result = json.loads(_request(f"{base}/result/{scan_id}", key))
    if args.junit:
        with open(args.junit, "wb") as f:
            f.write(_request(f"{base}/report/{scan_id}/junit", key))
        print(f"JUnit report: {args.junit}")
    print("Findings: " + ", ".join(f"{result.get(f'{sev}_count', 0)} {sev}"
                                   for sev in ("critical", "high", "medium", "low")))
    gate = result["gate"]
    print(f"Gate ({gate['threshold'] or 'scan completes'}): {'PASSED' if gate['passed'] else 'FAILED'}")
    return 0 if gate["passed"] else 2


def main(argv=None):
    parser = argparse.ArgumentParser(prog="asp", description="API Security Testing Platform CLI")
    sub = parser.add_subparsers(dest="command", required=True)
    s = sub.add_parser("scan", help="Upload an OpenAPI spec, scan the target and apply the quality gate")
    s.add_argument("--url", default=os.environ.get("ASP_URL"), required=not os.environ.get("ASP_URL"),
                   help="Platform URL (or ASP_URL)")
    s.add_argument("--spec", required=True, help="OpenAPI/Swagger YAML or JSON file")
    s.add_argument("--target", required=True, help="Base URL of the deployed API to test")
    s.add_argument("--fail-on", choices=["critical", "high", "medium", "low"],
                   help="Gate threshold (default: the project's setting)")
    s.add_argument("--detectors", default="bola,auth,data_exposure,rate_limit,injection,misconfig")
    s.add_argument("--junit", help="Write JUnit XML test results to this file")
    s.add_argument("--name", help="Pipeline/job name shown in the dashboard")
    s.add_argument("--timeout", type=int, default=900, help="Seconds to wait for the scan")
    s.add_argument("--poll", type=float, default=5, help=argparse.SUPPRESS)
    args = parser.parse_args(argv)
    try:
        return scan(args)
    except (ApiError, OSError) as e:
        print(f"asp: error: {e}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
