"""
Report Generator - Generates security scan reports in JSON, HTML and PDF formats.
"""
import json
import os
from datetime import datetime
from typing import Dict, Optional

from jinja2 import Environment, select_autoescape

from ..core.config import settings
from ..scanner.scanner import ScanResult

SEVERITY_ORDER = ["critical", "high", "medium", "low", "info"]

OWASP_COVERAGE = [
    ("API1:2023", "Broken Object Level Authorization", "BOLA Detector"),
    ("API2:2023", "Broken Authentication", "Authentication Detector"),
    ("API3:2023", "Broken Object Property Level Authorization", "Data Exposure Detector"),
    ("API4:2023", "Unrestricted Resource Consumption", "Rate Limit Detector"),
    ("API8:2023", "Security Misconfiguration (CORS, headers, debug data, injection)",
     "Misconfiguration + Injection Detectors"),
]

_env = Environment(autoescape=select_autoescape(default=True, default_for_string=True))
_env.filters["tojson_pretty"] = lambda v: json.dumps(v, indent=2, default=str)


class ReportGenerator:
    """Generates security scan reports in JSON, HTML, and PDF formats."""

    def __init__(self, output_dir: Optional[str] = None):
        self.output_dir = output_dir or settings.REPORTS_DIR
        os.makedirs(self.output_dir, exist_ok=True)

    def _path(self, result: ScanResult, ext: str, filename: Optional[str]) -> str:
        return os.path.join(self.output_dir, filename or f"report_{result.scan_id}.{ext}")

    def generate_json(self, result: ScanResult, filename: Optional[str] = None) -> str:
        """Generate a machine-readable JSON report."""
        filepath = self._path(result, "json", filename)
        report_data = result.to_dict()
        report_data["report_generated_at"] = datetime.utcnow().isoformat()
        report_data["report_format"] = "json"
        report_data["owasp_coverage"] = self._coverage(result)
        with open(filepath, "w", encoding="utf-8") as f:
            json.dump(report_data, f, indent=2, default=str)
        return filepath

    def generate_html(self, result: ScanResult, filename: Optional[str] = None) -> str:
        """Generate a self-contained HTML report."""
        filepath = self._path(result, "html", filename)
        with open(filepath, "w", encoding="utf-8") as f:
            f.write(self.render_html(result))
        return filepath

    def generate_pdf(self, result: ScanResult, filename: Optional[str] = None) -> str:
        """Generate a PDF report using ReportLab."""
        from .pdf_generator import PDFReportGenerator

        return PDFReportGenerator(output_dir=self.output_dir).generate(result, filename)

    def generate_all(self, result: ScanResult) -> Dict[str, str]:
        """Generate every required format, propagating failures to the caller."""
        return {
            "json": self.generate_json(result),
            "html": self.generate_html(result),
            "pdf": self.generate_pdf(result),
        }

    @staticmethod
    def _coverage(result: ScanResult):
        rows = []
        for owasp_id, name, detector in OWASP_COVERAGE:
            count = sum(1 for v in result.vulnerabilities if v.owasp_category.startswith(owasp_id))
            rows.append({"id": owasp_id, "name": name, "detector": detector, "findings": count})
        return rows

    def render_html(self, result: ScanResult) -> str:
        grouped = {sev: [] for sev in SEVERITY_ORDER}
        for vuln in result.vulnerabilities:
            grouped.setdefault(vuln.severity.lower(), []).append(vuln)

        return _env.from_string(HTML_TEMPLATE).render(
            r=result,
            started_at=result.started_at.strftime("%Y-%m-%d %H:%M:%S UTC"),
            completed_at=result.completed_at.strftime("%Y-%m-%d %H:%M:%S UTC") if result.completed_at else "N/A",
            grouped=grouped,
            severities=[s for s in SEVERITY_ORDER if grouped.get(s)],
            coverage=self._coverage(result),
            generated_at=datetime.utcnow().strftime("%Y-%m-%d %H:%M:%S UTC"),
        )


HTML_TEMPLATE = """<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; img-src data:;">
<title>API Security Scan Report - {{ r.scan_id }}</title>
<style>
* { box-sizing: border-box; }
body { margin: 0; font-family: -apple-system, 'Segoe UI', Roboto, sans-serif; line-height: 1.6; color: #333; background: #f5f5f5; }
.layout { display: flex; max-width: 1300px; margin: 0 auto; gap: 20px; padding: 20px; }
nav { position: sticky; top: 20px; align-self: flex-start; width: 240px; flex-shrink: 0; background: #fff; border-radius: 8px; padding: 16px; box-shadow: 0 2px 4px rgba(0,0,0,.1); max-height: calc(100vh - 40px); overflow-y: auto; }
nav h3 { margin: 0 0 8px; color: #1a237e; font-size: 1em; }
nav a { display: block; color: #0d47a1; text-decoration: none; padding: 3px 0; font-size: .9em; }
nav a.sub { padding-left: 12px; color: #555; font-size: .82em; white-space: nowrap; overflow: hidden; text-overflow: ellipsis; }
main { flex: 1; min-width: 0; }
.header { background: linear-gradient(135deg, #1a237e 0%, #0d47a1 100%); color: #fff; padding: 32px 24px; border-radius: 8px; margin-bottom: 20px; }
.header h1 { margin: 0 0 6px; }
.cards { display: grid; grid-template-columns: repeat(auto-fit, minmax(150px, 1fr)); gap: 16px; margin-bottom: 20px; }
.card { background: #fff; border-radius: 8px; padding: 16px; box-shadow: 0 2px 4px rgba(0,0,0,.1); }
.card h3 { margin: 0; color: #666; font-size: .8em; text-transform: uppercase; }
.card .value { font-size: 2em; font-weight: bold; }
.critical .value, .badge.critical { color: #c62828; } .high .value, .badge.high { color: #ef6c00; }
.medium .value, .badge.medium { color: #f9a825; } .low .value, .badge.low { color: #2e7d32; }
.section { background: #fff; border-radius: 8px; padding: 20px; margin-bottom: 20px; box-shadow: 0 2px 4px rgba(0,0,0,.1); }
.section h2 { margin-top: 0; color: #1a237e; border-bottom: 2px solid #e0e0e0; padding-bottom: 8px; }
table { width: 100%; border-collapse: collapse; }
td, th { padding: 8px; border-bottom: 1px solid #e0e0e0; text-align: left; vertical-align: top; }
th { background: #e3f2fd; }
details.finding { border-left: 4px solid #ccc; background: #fafafa; border-radius: 0 8px 8px 0; margin-bottom: 12px; }
details.finding.critical { border-left-color: #d32f2f; } details.finding.high { border-left-color: #f57c00; }
details.finding.medium { border-left-color: #fbc02d; } details.finding.low { border-left-color: #388e3c; }
details.finding summary { cursor: pointer; padding: 12px 15px; font-weight: 600; list-style: none; }
details.finding summary::before { content: '\\25B6'; display: inline-block; margin-right: 8px; transition: transform .2s; font-size: .8em; }
details.finding[open] summary::before { transform: rotate(90deg); }
.finding .body { padding: 0 15px 15px; }
.meta { font-size: .9em; color: #666; margin-bottom: 8px; }
.remediation { background: #e3f2fd; padding: 10px; border-radius: 4px; white-space: pre-line; }
.badge { display: inline-block; padding: 1px 8px; border-radius: 4px; font-size: .75em; font-weight: bold; text-transform: uppercase; background: #eee; margin-left: 6px; }
pre { background: #263238; color: #eceff1; padding: 10px; border-radius: 4px; overflow-x: auto; font-size: .8em; white-space: pre-wrap; word-break: break-word; }
.controls { margin-bottom: 12px; } .controls a { margin-right: 12px; font-size: .9em; }
.footer { text-align: center; color: #666; font-size: .9em; padding: 16px; }
.errors li { color: #b71c1c; font-size: .9em; }
@media (max-width: 900px) { .layout { flex-direction: column; } nav { position: static; width: auto; } }
@media print { nav { display: none; } details.finding { break-inside: avoid; } }
</style>
</head>
<body>
<div class="layout">
<nav aria-label="Report navigation">
  <h3>Contents</h3>
  <a href="#summary">Summary</a>
  <a href="#scan-info">Scan information</a>
  <a href="#coverage">OWASP coverage</a>
  {% for sev in severities %}
  <a href="#sev-{{ sev }}">{{ sev|capitalize }} ({{ grouped[sev]|length }})</a>
  {% for v in grouped[sev] %}<a class="sub" href="#finding-{{ sev }}-{{ loop.index }}" title="{{ v.title }}">{{ v.title }}</a>{% endfor %}
  {% endfor %}
  {% if r.errors %}<a href="#errors">Scan errors ({{ r.errors|length }})</a>{% endif %}
</nav>
<main>
  <div class="header" id="summary">
    <h1>API Security Scan Report</h1>
    <div>Scan ID: {{ r.scan_id }} | Target: {{ r.target_url }} | Generated: {{ generated_at }}</div>
  </div>

  <div class="cards">
    <div class="card critical"><h3>Critical</h3><div class="value">{{ r.critical_count }}</div></div>
    <div class="card high"><h3>High</h3><div class="value">{{ r.high_count }}</div></div>
    <div class="card medium"><h3>Medium</h3><div class="value">{{ r.medium_count }}</div></div>
    <div class="card low"><h3>Low</h3><div class="value">{{ r.low_count }}</div></div>
    <div class="card"><h3>Total</h3><div class="value">{{ r.vulnerability_count }}</div></div>
  </div>

  <div class="section" id="scan-info">
    <h2>Scan Information</h2>
    <table>
      <tr><th>Target URL</th><td>{{ r.target_url }}</td></tr>
      <tr><th>Status</th><td>{{ r.status }}</td></tr>
      <tr><th>Started</th><td>{{ started_at }}</td></tr>
      <tr><th>Completed</th><td>{{ completed_at }}</td></tr>
      <tr><th>Duration</th><td>{{ r.duration_seconds if r.duration_seconds is not none else 'N/A' }} s</td></tr>
      <tr><th>Endpoints scanned</th><td>{{ r.total_endpoints }}</td></tr>
      <tr><th>HTTP test requests</th><td>{{ r.total_tests }}</td></tr>
    </table>
  </div>

  <div class="section" id="coverage">
    <h2>OWASP API Security Top 10 (2023) Coverage</h2>
    <table>
      <tr><th>ID</th><th>Category</th><th>Detector</th><th>Findings</th></tr>
      {% for c in coverage %}<tr><td>{{ c.id }}</td><td>{{ c.name }}</td><td>{{ c.detector }}</td><td>{{ c.findings }}</td></tr>{% endfor %}
    </table>
  </div>

  {% if r.vulnerability_count == 0 %}
  <div class="section"><h2>No Vulnerabilities Found</h2><p>The scan completed without detecting any security issues.</p></div>
  {% endif %}

  {% for sev in severities %}
  <div class="section" id="sev-{{ sev }}">
    <h2>{{ sev|capitalize }} Severity Findings ({{ grouped[sev]|length }})</h2>
    <div class="controls">Click a finding to expand its details, evidence and remediation.</div>
    {% for v in grouped[sev] %}
    <details class="finding {{ sev }}" id="finding-{{ sev }}-{{ loop.index }}"{% if sev == 'critical' %} open{% endif %}>
      <summary>{{ v.title }}<span class="badge {{ sev }}">{{ sev }}</span> &mdash; <code>{{ v.endpoint_method }} {{ v.endpoint_path }}</code></summary>
      <div class="body">
        <div class="meta">
          <strong>OWASP:</strong> {{ v.owasp_category }}
          {% if v.cwe_id %} | <strong>CWE:</strong> {{ v.cwe_id }}{% endif %}
          {% if v.cvss_score %} | <strong>CVSS:</strong> {{ v.cvss_score }}{% endif %}
          | <strong>Confidence:</strong> {{ v.confidence }} | <strong>Detector:</strong> {{ v.detector_name }}
        </div>
        <p>{{ v.description }}</p>
        <div class="remediation"><strong>Remediation:</strong> {{ v.remediation }}</div>
        {% if v.evidence %}
        <details><summary>Evidence (sensitive values redacted)</summary><pre>{{ v.evidence|tojson_pretty }}</pre></details>
        {% endif %}
      </div>
    </details>
    {% endfor %}
  </div>
  {% endfor %}

  {% if r.errors %}
  <div class="section" id="errors">
    <h2>Scan Errors</h2>
    <ul class="errors">{% for e in r.errors %}<li>{{ e }}</li>{% endfor %}</ul>
  </div>
  {% endif %}

  <div class="footer">
    <p>Report generated by API Security Testing Platform. Findings from automated testing should be verified before remediation.</p>
    <p>BITS Pilani MTech Dissertation Project - Muskan Sabharwal (2024TM93561)</p>
  </div>
</main>
</div>
</body>
</html>"""
