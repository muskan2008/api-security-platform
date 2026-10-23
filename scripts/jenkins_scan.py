"""Jenkins stage: send the project's OpenAPI YAML to the scanner, wait, and publish results.

Prints the dashboard and test-result URLs returned by the backend and writes:
dashboard.html (script-free build dashboard), junit.xml (Jenkins "Test Results"),
report.html/pdf/json, result.json and links.txt.
"""
import argparse
import html
import ipaddress
import json
import os
from pathlib import Path
import re
import ssl
import sys
import time
from urllib.parse import urlsplit

import httpx


def platform_origin(value, allow_local_http=False):
    parsed = urlsplit(value)
    scheme_ok = parsed.scheme == "https" or (allow_local_http and parsed.scheme == "http" and _local_host(parsed.hostname))
    if (not scheme_ok or not parsed.hostname or parsed.username is not None
            or parsed.password is not None or parsed.query or parsed.fragment
            or parsed.path not in ("", "/")):
        raise ValueError("Platform URL must be an HTTPS origin without credentials, path or query "
                         "(HTTP is accepted only for a localhost/private-IP demo with --allow-local-http)")
    return value.rstrip("/")


def _local_host(host):
    if not host:
        return False
    if host == "localhost":
        return True
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        return False
    return address.is_loopback or address.is_private


def _safe_links(value):
    if not isinstance(value, dict):
        return {}
    return {key: link for key, link in value.items()
            if isinstance(key, str) and isinstance(link, str) and re.match(r"^https?://", link)}


def dashboard(result, origin, links=None):
    """Plain HTML tables work with Jenkins' default restrictive report CSP."""
    def escape(value):
        return html.escape(str(value), quote=True)

    links = links or {}
    data = result["results"]
    counts = data["summary"]
    gate = result["gate"]
    passed, _ = gate_decision(result, gate["threshold"])
    rows = "".join(
        "<tr>" + "".join(f"<td>{escape(finding.get(key, ''))}</td>"
                         for key in ("severity", "owasp_category", "title", "endpoint", "confidence"))
        + "</tr>" for finding in data["vulnerabilities"]
    )
    errors = "".join(f"<li>{escape(error)}</li>" for error in data["errors"])
    summary = "".join(f"<th>{escape(key.title())}</th><td>{escape(counts[key])}</td>"
                      for key in ("critical", "high", "medium", "low"))
    platform = links.get("dashboard") or origin
    return f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><title>API Security Dashboard</title></head>
<body><h1>API Security Dashboard</h1>
<h2>Quality gate: {"PASSED" if passed else "FAILED"}</h2>
<p>Scan {escape(result["scan_id"])} | Status: {escape(result["status"])}</p>
<p>Target: {escape(result["target_url"])}</p>
<p>Endpoints: {escape(result["total_endpoints"])} | HTTP probes: {escape(result["total_tests"])}</p>
<table border="1"><caption>Severity totals</caption><tr>{summary}</tr></table>
<p>Threshold: {escape(gate["threshold"])} | Blocking findings: {escape(gate["blocking_findings"])}</p>
<p><a href="report.html">Full HTML report</a> |
<a href="report.pdf">PDF</a> | <a href="report.json">JSON</a> | <a href="junit.xml">JUnit test results</a> |
<a href="{escape(platform)}" rel="noopener noreferrer">Open scan in platform dashboard (login required)</a></p>
<h2>Execution errors</h2><ul>{errors or "<li>None</li>"}</ul>
<h2>Findings</h2><table border="1"><thead><tr>
<th>Severity</th><th>Category</th><th>Finding</th><th>Endpoint</th><th>Confidence</th>
</tr></thead><tbody>{rows}</tbody></table>
<p>Results are heuristic security findings, not a certification. Restrict build/report access.</p>
</body></html>"""


def gate_decision(result, threshold):
    ranks = ["low", "medium", "high", "critical"]
    blocking = sum(result["results"]["summary"][severity] for severity in ranks[ranks.index(threshold):])
    passed = (result["status"] == "completed" and not result["results"]["errors"]
              and result["gate"]["passed"] is True and blocking == 0)
    return passed, blocking


def require_result(body, scan_id):
    if not isinstance(body, dict) or body.get("scan_id") != scan_id:
        raise ValueError("Scanner returned a mismatched result")
    if body.get("status") not in ("completed", "failed"):
        raise ValueError("Scanner result is not terminal")
    results, gate = body.get("results"), body.get("gate")
    if not isinstance(results, dict) or not isinstance(gate, dict):
        raise ValueError("Scanner result is missing findings or a quality gate")
    if not isinstance(results.get("errors"), list) or not isinstance(results.get("vulnerabilities"), list):
        raise ValueError("Scanner result has invalid findings/errors")
    if any(not isinstance(item, dict) for item in results["vulnerabilities"]):
        raise ValueError("Scanner result has invalid finding records")
    summary = results.get("summary", {})
    if not isinstance(summary, dict) or any(
        type(summary.get(key)) is not int or summary[key] < 0
        for key in ("critical", "high", "medium", "low", "total_vulnerabilities")
    ):
        raise ValueError("Scanner result has invalid severity counts")
    if type(gate.get("passed")) is not bool or type(gate.get("blocking_findings")) is not int:
        raise ValueError("Scanner result has an invalid quality gate")
    for key in ("target_url", "total_endpoints", "total_tests"):
        if key not in body:
            raise ValueError("Scanner result is missing scan metadata")
    if not isinstance(body["target_url"], str) or any(
        type(body[key]) is not int or body[key] < 0 for key in ("total_endpoints", "total_tests")
    ):
        raise ValueError("Scanner result has invalid scan metadata")
    return body


def bounded_get(client, url, limit):
    with client.stream("GET", url) as response:
        response.raise_for_status()
        content = bytearray()
        for chunk in response.iter_bytes():
            content.extend(chunk)
            if len(content) > limit:
                raise ValueError("Scanner artifact exceeded download size limit")
        return bytes(content)


def run_scan(client, *, origin, target, spec=None, spec_file=None, output, threshold="high", timeout=900,
             poll_interval=2, clock=time.monotonic, sleep=time.sleep):
    api = origin + "/api/v1/webhook"
    build = {
        "job_name": os.environ.get("JOB_NAME", "manual-jenkins-verification"),
        "build_number": os.environ.get("BUILD_NUMBER"),
        "build_url": os.environ.get("BUILD_URL"),
    }
    if spec_file is not None:
        # Send the YAML from the build workspace; the scanner never needs to fetch it.
        with open(spec_file, "rb") as stream:
            response = client.post(api + "/jenkins/upload", files={"spec_file": (Path(spec_file).name, stream, "application/yaml")},
                                   data={**{k: v for k, v in build.items() if v}, "target_url": target,
                                         "fail_on_severity": threshold})
    else:
        response = client.post(api + "/jenkins", json={**build, "target_url": target, "spec_url": spec,
                                                       "fail_on_severity": threshold})
    if response.status_code == 400:
        raise ValueError("Scanner rejected the request (invalid specification, detectors or gate)")
    response.raise_for_status()
    queued = response.json()
    if not isinstance(queued, dict):
        raise ValueError("Scanner returned an invalid queue response")
    scan_id = queued.get("scan_id")
    if not isinstance(scan_id, str) or not re.fullmatch(r"[a-f0-9]{12,36}", scan_id):
        raise ValueError("Scanner returned an invalid scan ID")
    links = _safe_links(queued.get("links"))
    print(f"Queued security scan {scan_id}", flush=True)
    if links.get("dashboard"):
        print(f"Dashboard (live): {links['dashboard']}", flush=True)
    deadline = clock() + timeout
    while clock() < deadline:
        status_response = client.get(f"{api}/status/{scan_id}")
        status_response.raise_for_status()
        status = status_response.json()
        if not isinstance(status, dict) or status.get("scan_id") != scan_id:
            raise ValueError("Scanner returned a mismatched scan status")
        if status.get("status") in ("completed", "failed"):
            break
        if status.get("status") not in ("pending", "running"):
            raise ValueError("Scanner returned an unknown scan state")
        sleep(min(poll_interval, max(0, deadline - clock())))
    else:
        raise TimeoutError("Timed out waiting for security scan; server job may still be running")
    result = require_result(json.loads(bounded_get(client, f"{api}/result/{scan_id}", 16 * 1024 * 1024)), scan_id)
    if result["gate"].get("threshold") != threshold:
        raise ValueError("Scanner quality-gate threshold did not match the requested threshold")
    links = {**links, **_safe_links(result.get("links"))}
    output.mkdir(parents=True, exist_ok=True)
    (output / "result.json").write_text(json.dumps(result, indent=2), encoding="utf-8")
    for format_, magic in (("json", b"{"), ("html", b"<!DOCTYPE"), ("pdf", b"%PDF")):
        content = bounded_get(client, f"{api}/report/{scan_id}/{format_}", 32 * 1024 * 1024)
        if not content.lstrip().startswith(magic):
            raise ValueError(f"Scanner returned an invalid {format_} report")
        (output / f"report.{format_}").write_bytes(content)
    junit = bounded_get(client, f"{api}/report/{scan_id}/junit", 32 * 1024 * 1024)
    if not junit.lstrip().startswith(b"<?xml"):
        raise ValueError("Scanner returned invalid JUnit test results")
    (output / "junit.xml").write_bytes(junit)
    # Written last: a success dashboard exists only after every artifact was collected.
    (output / "dashboard.html").write_text(dashboard(result, origin, links), encoding="utf-8")
    # Recompute the decision rather than trusting a success-shaped server gate alone.
    passed, blocking = gate_decision(result, threshold)
    summary = result["results"]["summary"]
    lines = [
        f"Scan ID:       {scan_id}",
        f"Quality gate:  {'PASSED' if passed else 'FAILED'} (threshold {threshold}, {blocking} blocking findings)",
        f"Findings:      {summary['total_vulnerabilities']} (critical {summary['critical']}, high {summary['high']}, "
        f"medium {summary['medium']}, low {summary['low']})",
        f"Dashboard:     {links.get('dashboard', origin)}",
        f"Test results:  {links.get('test_results', 'junit.xml in build artifacts')}",
        f"HTML report:   {links.get('report_html', 'report.html in build artifacts')}",
    ]
    (output / "links.txt").write_text("\n".join(lines) + "\n", encoding="utf-8")
    print("\n===== API Security Scan =====\n" + "\n".join(lines) + "\n=============================", flush=True)
    return 0 if passed else 2


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--platform-url", required=True)
    parser.add_argument("--target-url", required=True, help="Deployed test environment, as reachable from the scanner")
    spec = parser.add_mutually_exclusive_group(required=True)
    spec.add_argument("--spec-file", type=Path, help="OpenAPI YAML/JSON in the build workspace (uploaded)")
    spec.add_argument("--spec-url", help="OpenAPI URL the scanner fetches itself")
    parser.add_argument("--output", type=Path, default=Path("security-results"))
    parser.add_argument("--fail-on-severity", choices=["critical", "high", "medium", "low"], default="high")
    parser.add_argument("--timeout", type=int, default=900)
    parser.add_argument("--allow-local-http", action="store_true",
                        help="Local demo only: allow http:// for localhost/private-IP platform URLs")
    args = parser.parse_args(argv)
    # Fail early on stale output: never publish last build's success after this build fails.
    args.output.mkdir(parents=True, exist_ok=True)
    for name in ("dashboard.html", "result.json", "report.json", "report.html", "report.pdf",
                 "junit.xml", "links.txt", "scan-error.txt"):
        (args.output / name).unlink(missing_ok=True)
    try:
        origin = platform_origin(args.platform_url, args.allow_local_http)
        key = os.environ.get("ASP_API_KEY", "")
        if not key or args.timeout <= 0:
            raise ValueError("ASP_API_KEY and a positive timeout are required")
        if args.spec_file is not None and not args.spec_file.is_file():
            raise ValueError("Specification file not found in the workspace")
        context = ssl.create_default_context(cafile=os.environ.get("ASP_CA_FILE") or None)
        with httpx.Client(verify=context, timeout=30, trust_env=False, follow_redirects=False,
                          headers={"X-API-Key": key, "Accept-Encoding": "identity"}) as client:
            return run_scan(client, origin=origin, target=args.target_url, spec=args.spec_url,
                            spec_file=args.spec_file, output=args.output,
                            threshold=args.fail_on_severity, timeout=args.timeout)
    except (ValueError, KeyError, TypeError, OSError, httpx.HTTPError) as exc:
        # Response bodies/URLs may contain credentials or target evidence; do not echo them.
        detail = str(exc) if isinstance(exc, ValueError) else ""
        message = (f"Security scan integration failed ({type(exc).__name__}{': ' + detail if detail else ''}). "
                   "Check service health, trust, authorization and network policy.")
        (args.output / "scan-error.txt").write_text(message, encoding="utf-8")
        path = args.output / "dashboard.html"
        path.write_text("<!DOCTYPE html><html lang=\"en\"><head><meta charset=\"utf-8\">"
                        "<title>API Security Dashboard</title></head><body><h1>SCAN ERROR</h1><p>"
                        + html.escape(message) + "</p><p>Scan or report collection did not complete. "
                        "Any available artifacts are partial; this build must not pass.</p></body></html>",
                        encoding="utf-8")
        print(message, file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
