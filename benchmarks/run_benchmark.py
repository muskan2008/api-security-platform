#!/usr/bin/env python3
"""
Ground-truth benchmark: precision / recall per OWASP category and scan performance.

Runs the scanner against the bundled vulnerable API (in-process by default, or a live
URL with --target) and scores findings against benchmarks/ground_truth/vulnerable-api.yaml.

Unit of scoring: one (OWASP category, METHOD, path) pair.
  TP = labelled vulnerable and reported
  FP = reported but not labelled vulnerable (incl. any finding on the secure control endpoint)
  FN = labelled vulnerable but not reported

Usage:
  python benchmarks/run_benchmark.py                  # in-process, writes benchmarks/results/
  python benchmarks/run_benchmark.py --runs 5         # repeat for timing statistics
  python benchmarks/run_benchmark.py --target http://localhost:8001
"""
import argparse
import asyncio
import csv
import importlib.util
import json
import os
import statistics
import sys
import tempfile
import time
from datetime import datetime, timezone

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
os.environ.setdefault("REPORTS_DIR", tempfile.mkdtemp(prefix="asp-bench-"))
os.environ.setdefault("DATABASE_URL", "sqlite://")
os.environ.setdefault("VULN_DB_PATH", os.path.join(tempfile.mkdtemp(prefix="asp-vuln-"), "vulnerable.db"))
sys.path.insert(0, os.path.join(ROOT, "backend"))

import httpx  # noqa: E402
import yaml  # noqa: E402

from app.reporters import ReportGenerator  # noqa: E402
from app.scanner import ScanConfig, SecurityScanner  # noqa: E402

CATEGORIES = ["API1:2023", "API2:2023", "API3:2023", "API4:2023", "API8:2023"]
GROUND_TRUTH = os.path.join(ROOT, "benchmarks", "ground_truth", "vulnerable-api.yaml")


def load_truth():
    with open(GROUND_TRUTH, encoding="utf-8") as f:
        data = yaml.safe_load(f)
    truth = {(cat, m.upper(), p) for cat, items in data["vulnerable"].items() for m, p in items}
    controls = {(m.upper(), p) for m, p in data.get("secure_controls", [])}
    return truth, controls, os.path.join(ROOT, data["spec"])


def in_process_transport():
    spec = importlib.util.spec_from_file_location("vuln_app", os.path.join(ROOT, "vulnerable-api", "app.py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return httpx.ASGITransport(app=module.app, client=("10.9.8.7", 5555))


def score(reported, truth):
    rows = []
    for cat in CATEGORIES + ["ALL"]:
        t = {k for k in truth if cat == "ALL" or k[0] == cat}
        r = {k for k in reported if cat == "ALL" or k[0] == cat}
        tp, fp, fn = len(t & r), len(r - t), len(t - r)
        precision = tp / (tp + fp) if tp + fp else 1.0
        recall = tp / (tp + fn) if tp + fn else 1.0
        f1 = 2 * precision * recall / (precision + recall) if precision + recall else 0.0
        rows.append({"category": cat, "tp": tp, "fp": fp, "fn": fn,
                     "precision": round(precision, 3), "recall": round(recall, 3), "f1": round(f1, 3)})
    return rows


async def run_once(spec_text, target, transport, scenario):
    cfg = ScanConfig(target_url=target, transport=transport, max_concurrent=5)
    if scenario == "two_identities":
        cfg.auth_token, cfg.auth_token_secondary = "token_1_admin", "token_2_john"
    start = time.perf_counter()
    result = await SecurityScanner().scan(spec_text, cfg)
    scan_seconds = time.perf_counter() - start
    start = time.perf_counter()
    ReportGenerator().generate_all(result)
    report_seconds = time.perf_counter() - start
    return result, scan_seconds, report_seconds


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--target", help="Scan a live vulnerable-api URL instead of the in-process app")
    ap.add_argument("--runs", type=int, default=3)
    ap.add_argument("--out", default=os.path.join(ROOT, "benchmarks", "results"))
    args = ap.parse_args()

    truth, controls, spec_path = load_truth()
    with open(spec_path, encoding="utf-8") as f:
        spec_text = f.read()
    os.makedirs(args.out, exist_ok=True)

    summary = {"generated_at": datetime.now(timezone.utc).isoformat(), "mode": "live" if args.target else "in-process",
               "target": args.target or "vulnerable-api (ASGI in-process)", "ground_truth_items": len(truth),
               "scenarios": {}}

    for scenario in ("single_identity", "two_identities"):
        timings, report_timings, reported_sets, last = [], [], [], None
        for _ in range(args.runs):
            transport = None if args.target else in_process_transport()
            result, secs, rsecs = asyncio.run(run_once(spec_text, args.target or "http://vuln.test", transport, scenario))
            timings.append(secs)
            report_timings.append(rsecs)
            reported_sets.append({(v.owasp_category.split(" ")[0], v.endpoint_method.upper(), v.endpoint_path)
                                  for v in result.vulnerabilities})
            last = result
        reported = reported_sets[-1]
        control_fps = sorted(k for k in reported if (k[1], k[2]) in controls)
        rows = score(reported, truth)
        summary["scenarios"][scenario] = {
            "metrics": rows,
            "deterministic_across_runs": all(s == reported_sets[0] for s in reported_sets),
            "false_positives": sorted(map(list, reported - truth)),
            "false_negatives": sorted(map(list, truth - reported)),
            "secure_control_findings": [list(k) for k in control_fps],
            "performance": {
                "endpoints": last.total_endpoints,
                "http_requests": last.total_tests,
                "raw_findings": last.vulnerability_count,
                "scan_seconds_mean": round(statistics.mean(timings), 3),
                "scan_seconds_max": round(max(timings), 3),
                "report_generation_seconds_mean": round(statistics.mean(report_timings), 3),
                "runs": args.runs,
            },
            "errors": last.errors,
        }
        with open(os.path.join(args.out, f"metrics_{scenario}.csv"), "w", newline="", encoding="utf-8") as f:
            w = csv.DictWriter(f, fieldnames=list(rows[0].keys()))
            w.writeheader()
            w.writerows(rows)

    with open(os.path.join(args.out, "benchmark_summary.json"), "w", encoding="utf-8") as f:
        json.dump(summary, f, indent=2)

    for scenario, data in summary["scenarios"].items():
        print(f"\n== {scenario} ==  ({data['performance']['endpoints']} endpoints, "
              f"{data['performance']['http_requests']} requests, mean scan {data['performance']['scan_seconds_mean']} s, "
              f"reports {data['performance']['report_generation_seconds_mean']} s, deterministic={data['deterministic_across_runs']})")
        print(f"{'category':<10} {'TP':>3} {'FP':>3} {'FN':>3} {'precision':>9} {'recall':>7} {'F1':>6}")
        for r in data["metrics"]:
            print(f"{r['category']:<10} {r['tp']:>3} {r['fp']:>3} {r['fn']:>3} {r['precision']:>9.3f} {r['recall']:>7.3f} {r['f1']:>6.3f}")
        if data["false_positives"]:
            print("  FP:", data["false_positives"])
        if data["false_negatives"]:
            print("  FN:", data["false_negatives"])
        print("  secure control findings:", data["secure_control_findings"] or "none")
    print(f"\nResults written to {args.out}")


if __name__ == "__main__":
    main()
