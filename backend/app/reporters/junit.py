"""JUnit XML view of a scan, so CI servers (Jenkins "Test Results") can display findings natively.

Each enabled detector is a test suite. With stored endpoint metadata, every endpoint is a
test case that fails when the detector reported findings for it. When the specification is
not stored (durable mode keeps it only encrypted), test cases are the endpoints that had
findings, plus one explicit "no findings" case. Execution errors are reported as JUnit errors
so an incomplete scan never looks like a clean pass.
"""
import re
import xml.etree.ElementTree as ET
from collections import defaultdict
from typing import Dict, List, Tuple

from ..models.models import Scan

DETECTOR_CATEGORIES = {
    "bola": "API1:2023",
    "auth": "API2:2023",
    "data_exposure": "API3:2023",
    "rate_limit": "API4:2023",
    "injection": "API8:2023",
}

# Characters that are not allowed in XML 1.0 documents.
_INVALID_XML = re.compile("[\x00-\x08\x0b\x0c\x0e-\x1f\ufffe\uffff]")


def _text(value) -> str:
    return _INVALID_XML.sub("?", str(value if value is not None else ""))


def build_junit(scan: Scan) -> bytes:
    detectors = [d for d in (scan.config or {}).get("enabled_detectors") or DETECTOR_CATEGORIES
                 if d in DETECTOR_CATEGORIES]
    findings: Dict[Tuple[str, str], List] = defaultdict(list)
    for vuln in scan.vulnerabilities:
        if vuln.is_false_positive:
            continue
        endpoint = f"{vuln.endpoint_method or ''} {vuln.endpoint_path or ''}".strip()
        findings[(vuln.owasp_category.split(" ")[0], endpoint)].append(vuln)

    spec = scan.specification
    endpoints = sorted({f"{e.method} {e.path}" for e in spec.endpoints}) if spec and spec.endpoints else []

    root = ET.Element("testsuites", name=_text(f"API security scan {scan.id}"))
    totals = {"tests": 0, "failures": 0, "errors": 0}

    def add_suite(name: str) -> ET.Element:
        return ET.SubElement(root, "testsuite", name=_text(name))

    def close_suite(suite: ET.Element, tests: int, failures: int, errors: int) -> None:
        suite.set("tests", str(tests))
        suite.set("failures", str(failures))
        suite.set("errors", str(errors))
        totals["tests"] += tests
        totals["failures"] += failures
        totals["errors"] += errors

    for detector in detectors:
        category = DETECTOR_CATEGORIES[detector]
        suite = add_suite(f"{category} {detector}")
        cases = endpoints or sorted({endpoint for (cat, endpoint) in findings if cat == category})
        failures = 0
        for endpoint in cases:
            case = ET.SubElement(suite, "testcase", classname=_text(f"api-security.{detector}"),
                                 name=_text(endpoint))
            hits = findings.get((category, endpoint), [])
            if hits:
                failures += 1
                worst = sorted(hits, key=lambda v: ["critical", "high", "medium", "low", "info"].index(
                    v.severity if v.severity in ("critical", "high", "medium", "low", "info") else "info"))[0]
                failure = ET.SubElement(
                    case, "failure", type=_text(worst.severity),
                    message=_text(f"{len(hits)} finding(s): [{worst.severity.upper()}] {worst.title}"),
                )
                failure.text = _text("\n\n".join(
                    f"[{v.severity.upper()}] {v.title} (confidence: {v.confidence or 'n/a'}, {v.cwe_id or 'no CWE'})\n"
                    f"{v.description}\nRemediation: {v.remediation or 'n/a'}"
                    for v in hits
                ))
        if not cases:
            ET.SubElement(suite, "testcase", classname=_text(f"api-security.{detector}"),
                          name="no findings reported")
            close_suite(suite, 1, 0, 0)
        else:
            close_suite(suite, len(cases), failures, 0)

    errors = list(scan.errors or [])
    if scan.status != "completed" and not errors:
        errors = [f"Scan finished with status '{scan.status}'"]
    if errors:
        suite = add_suite("scan-execution")
        for index, error in enumerate(errors, 1):
            case = ET.SubElement(suite, "testcase", classname="api-security.execution", name=f"execution error {index}")
            ET.SubElement(case, "error", message=_text(error)[:500]).text = _text(error)
        close_suite(suite, len(errors), 0, len(errors))

    for key, value in totals.items():
        root.set(key, str(value))
    return ET.tostring(root, encoding="utf-8", xml_declaration=True)
