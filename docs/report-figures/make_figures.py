"""Diagrams and charts for the dissertation report (matplotlib only)."""
import os
import sys

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt
from matplotlib.patches import FancyArrowPatch, FancyBboxPatch

OUT = sys.argv[1] if len(sys.argv) > 1 else os.path.join(os.path.dirname(__file__), "figures")
os.makedirs(OUT, exist_ok=True)
plt.rcParams.update({"font.family": "DejaVu Sans", "font.size": 10})

NAVY, BLUE, LIGHT, GREY, GREEN, ORANGE, RED, YELLOW = (
    "#1a237e", "#1565c0", "#e3f2fd", "#eceff1", "#2e7d32", "#ef6c00", "#c62828", "#f9a825")


def box(ax, x, y, w, h, text, fc=LIGHT, ec=BLUE, size=9, bold=False):
    ax.add_patch(FancyBboxPatch((x, y), w, h, boxstyle="round,pad=0.02,rounding_size=0.08",
                                fc=fc, ec=ec, lw=1.4))
    ax.text(x + w / 2, y + h / 2, text, ha="center", va="center", fontsize=size,
            fontweight="bold" if bold else "normal", wrap=True)


def arrow(ax, x1, y1, x2, y2, text=None, color="#37474f", style="-|>", dy=0.12, size=8):
    ax.add_patch(FancyArrowPatch((x1, y1), (x2, y2), arrowstyle=style, mutation_scale=13,
                                 color=color, lw=1.3))
    if text:
        ax.text((x1 + x2) / 2, (y1 + y2) / 2 + dy, text, ha="center", va="bottom", fontsize=size,
                color="#263238")


def canvas(w, h):
    fig, ax = plt.subplots(figsize=(w, h))
    ax.set_xlim(0, w)
    ax.set_ylim(0, h)
    ax.axis("off")
    return fig, ax


def save(fig, name):
    fig.savefig(os.path.join(OUT, name), dpi=200, bbox_inches="tight", facecolor="white")
    plt.close(fig)
    print("saved", name)


def layered_architecture():
    fig, ax = canvas(10, 7.2)
    layers = [
        ("Presentation layer", "React 18 + Material-UI dashboard: New Scan, Scans, Results, History, Projects", 6.1),
        ("API layer", "FastAPI REST API (/api/v1): scans, reports, auth (JWT), history, webhooks, tenancy", 5.1),
        ("Service layer", "Scan service, durable job queue, tenancy rules (roles, keys, quotas, target verification)", 4.1),
        ("Parsing & test generation", "OpenAPI 3 / Swagger 2 parser  →  endpoint model  →  detector test contexts", 3.1),
        ("Scanner & detectors", "Async scanner (bounded concurrency) + 6 detectors: BOLA, Auth, Data, Rate, Injection, Misconfig", 2.1),
        ("Reporting", "PDF (ReportLab) · HTML · JSON · JUnit XML for CI", 1.1),
        ("Data layer", "PostgreSQL 16 via SQLAlchemy 2 + Alembic migrations", 0.1),
    ]
    for title, desc, y in layers:
        box(ax, 0.1, y, 2.5, 0.8, title, fc=NAVY, ec=NAVY, size=9, bold=True)
        ax.texts[-1].set_color("white")
        box(ax, 2.75, y, 7.1, 0.8, desc, size=9)
    ax.text(5, 7.05, "Figure: Layered architecture of the platform", ha="center", fontsize=1, color="white")
    save(fig, "fig_architecture_layers.png")


def azure_deployment():
    fig, ax = canvas(11, 7.0)
    box(ax, 0.1, 5.9, 1.9, 0.9, "Developer\n(git push)", fc=GREY, ec="#546e7a")
    box(ax, 2.6, 5.9, 2.4, 0.9, "GitHub repository", fc=GREY, ec="#546e7a", size=8.5)
    box(ax, 8.4, 5.9, 2.4, 0.9, "Analyst / developer\n(web browser)", fc=GREY, ec="#546e7a", size=8.5)
    ax.add_patch(FancyBboxPatch((0.1, 0.1), 10.8, 5.2, boxstyle="round,pad=0.02,rounding_size=0.1",
                                fc="#f5f9ff", ec=BLUE, lw=1.6, ls="--"))
    ax.text(0.35, 4.95, "Microsoft Azure (Central India) - Container Apps environment", fontsize=9,
            color=BLUE, fontweight="bold")
    box(ax, 0.5, 3.0, 2.6, 1.4, "Jenkins\n(Azure CLI + Terraform)\nmanaged identity", size=8.5)
    box(ax, 4.3, 3.0, 2.6, 1.4, "Azure Container\nRegistry (images)", size=8.5)
    box(ax, 8.1, 3.0, 2.6, 1.4, "Platform app\nweb: nginx + React\napi: FastAPI", size=8.5)
    box(ax, 0.5, 0.4, 2.6, 1.3, "Storage account\nJenkins home +\nTerraform state", size=8.5)
    box(ax, 4.3, 0.4, 2.6, 1.3, "vulnerable-api\n(test environment,\ninternal only)", size=8.5)
    box(ax, 8.1, 0.4, 2.6, 1.3, "Azure Database for\nPostgreSQL 16", size=8.5)
    arrow(ax, 2.0, 6.35, 2.6, 6.35)
    arrow(ax, 3.8, 5.9, 1.8, 4.4)
    ax.text(1.0, 5.45, "poll + checkout", fontsize=8)
    arrow(ax, 9.6, 5.9, 9.6, 4.4)
    ax.text(9.7, 5.45, "HTTPS", fontsize=8)
    arrow(ax, 3.1, 3.95, 4.3, 3.95)
    ax.text(3.15, 4.05, "az acr build", fontsize=7.5)
    arrow(ax, 6.9, 3.95, 8.1, 3.95)
    ax.text(7.5, 4.55, "deploy: terraform apply /\naz containerapp update", ha="center", fontsize=7.5)
    arrow(ax, 1.8, 3.0, 1.8, 1.7)
    ax.text(1.9, 2.25, "state", fontsize=7.5)
    arrow(ax, 5.6, 3.0, 5.6, 1.7)
    ax.text(5.7, 2.25, "pull", fontsize=7.5)
    arrow(ax, 8.4, 3.0, 6.9, 1.4)
    ax.text(7.05, 2.0, "scan (HTTP)", fontsize=7.5)
    arrow(ax, 9.4, 3.0, 9.4, 1.7)
    ax.text(9.5, 2.25, "SQL (TLS)", fontsize=7.5)
    save(fig, "fig_azure_deployment.png")


def cicd_flow():
    fig, ax = canvas(11, 4.6)
    ax.text(0.1, 4.3, "A. Developer project pipeline (Jenkinsfile) – every push to main", fontsize=10,
            fontweight="bold", color=NAVY)
    steps = ["Checkout\n(GitHub)", "Build", "Deploy to test\naz acr build +\ncontainerapp update",
             "API Security Scan\nupload OpenAPI,\npoll, results", "Publish\nJUnit + reports\nquality gate"]
    for i, s in enumerate(steps):
        box(ax, 0.1 + i * 2.2, 2.55, 1.9, 1.35, s, size=8.5)
        if i:
            arrow(ax, i * 2.2, 3.22, 0.1 + i * 2.2, 3.22)
    ax.text(0.1, 1.95, "B. Platform pipeline (infra/platform/Jenkinsfile) – every push to main", fontsize=10,
            fontweight="bold", color=NAVY)
    steps = ["Checkout\n(GitHub)", "Test\n149 backend tests\n(pytest)", "Plan\nterraform plan\n(remote state)",
             "Deploy\nterraform apply\nimages rebuilt", "Smoke test\n/api/v1/ready\n+ dashboard"]
    for i, s in enumerate(steps):
        box(ax, 0.1 + i * 2.2, 0.2, 1.9, 1.35, s, fc="#e8f5e9", ec=GREEN, size=8.5)
        if i:
            arrow(ax, i * 2.2, 0.87, 0.1 + i * 2.2, 0.87)
    save(fig, "fig_cicd_pipelines.png")


def scan_flow():
    fig, ax = canvas(11, 3.4)
    steps = [("1. Input", "OpenAPI/Swagger\nfile or URL +\ntarget URL"),
             ("2. Authorize", "allow-list +\nverified target\n+ quota"),
             ("3. Parse", "endpoints,\nparameters,\nsecurity schemes"),
             ("4. Generate", "per-endpoint\ntest context for\neach detector"),
             ("5. Execute", "async HTTP probes,\nbounded\nconcurrency"),
             ("6. Detect", "analyse responses,\nnormalise findings\n(OWASP, CWE)"),
             ("7. Report", "store, dashboard,\nPDF/HTML/JSON/\nJUnit, gate")]
    for i, (t, d) in enumerate(steps):
        x = 0.1 + i * 1.57
        box(ax, x, 1.75, 1.35, 0.75, t, fc=NAVY, ec=NAVY, size=9, bold=True)
        ax.texts[-1].set_color("white")
        box(ax, x, 0.2, 1.35, 1.35, d, size=8)
        if i:
            arrow(ax, x - 0.22, 2.12, x, 2.12)
    save(fig, "fig_scan_flow.png")


def data_model():
    fig, ax = canvas(11, 6.8)
    c1, c2, c3, w, h = 0.2, 4.0, 7.8, 3.0, 1.15
    entities = [
        (c1, 5.5, "users\nid, email, hashed_password,\nfull_name, is_admin"),
        (c2, 5.5, "memberships\norganization_id, user_id, role"),
        (c3, 5.5, "organizations\nid, name, slug,\nmonthly_scan_limit"),
        (c1, 3.7, "scans\nid, user_id, project_id, status,\ntarget_url, severity counts"),
        (c2, 3.7, "projects\nid, organization_id, name,\nfail_on_severity"),
        (c3, 3.7, "verified_targets\norganization_id, host,\ntoken, verified_at"),
        (c1, 1.9, "vulnerabilities\nscan_id, detector, severity,\nowasp_category, cwe_id"),
        (c2, 1.9, "reports / scan_jobs\nscan_id, format / encrypted\njob payload, status"),
        (c3, 1.9, "project_api_keys\nproject_id, prefix,\nkey_hash, revoked_at"),
        (c2, 0.1, "api_specifications / endpoints\nspecification content,\npaths, methods"),
    ]
    for x, y, t in entities:
        box(ax, x, y, w, h, t, size=8)
    links = [((c1 + w, 6.07), (c2, 6.07)), ((c2 + w, 6.07), (c3, 6.07)), ((c1 + w / 2, 5.5), (c1 + w / 2, 4.85)),
             ((c1 + w, 4.27), (c2, 4.27)), ((c3, 5.55), (c2 + w, 4.85)), ((c3 + w / 2, 5.5), (c3 + w / 2, 4.85)),
             ((c2 + w, 3.75), (c3, 3.0)), ((c1 + w / 2, 3.7), (c1 + w / 2, 3.05)), ((c1 + w, 3.85), (c2, 2.6)),
             ((c1 + w, 3.75), (c2, 0.7))]
    for a, b in links:
        arrow(ax, a[0], a[1], b[0], b[1], style="-")
    save(fig, "fig_data_model.png")


def gantt():
    import datetime as dt
    tasks = [("Literature review & outline", "2026-08-01", "2026-08-20", "plan"),
             ("System design", "2026-08-21", "2026-09-10", "plan"),
             ("Core implementation", "2026-09-01", "2026-10-15", "plan"),
             ("Integration & hardening", "2026-09-20", "2026-10-20", "plan"),
             ("Testing & validation (benchmark)", "2026-10-05", "2026-10-22", "plan"),
             ("Cloud deployment (Azure) & Jenkins CI/CD", "2026-10-20", "2026-10-25", "added"),
             ("Multi-tenancy & CLI", "2026-10-22", "2026-10-24", "added"),
             ("Final documentation", "2026-10-15", "2026-11-10", "plan")]
    fig, ax = plt.subplots(figsize=(10, 4.2))
    for i, (name, s, e, kind) in enumerate(reversed(tasks)):
        start, end = dt.date.fromisoformat(s), dt.date.fromisoformat(e)
        ax.barh(i, (end - start).days + 1, left=start.toordinal(), color=BLUE if kind == "plan" else ORANGE,
                edgecolor="white")
    ax.set_yticks(range(len(tasks)))
    ax.set_yticklabels([t[0] for t in reversed(tasks)], fontsize=9)
    months = [dt.date(2026, m, 1) for m in (8, 9, 10, 11)] + [dt.date(2026, 11, 15)]
    ax.set_xticks([m.toordinal() for m in months])
    ax.set_xticklabels([m.strftime("%d %b %Y") for m in months], fontsize=8)
    ax.grid(axis="x", ls=":", color="#90a4ae")
    from matplotlib.patches import Patch
    ax.legend(handles=[Patch(color=BLUE, label="Planned activity"), Patch(color=ORANGE, label="Scope extension")],
              loc="lower right", fontsize=8)
    save(fig, "fig_gantt.png")


def benchmark_chart():
    cats = ["API1\nBOLA", "API2\nAuth", "API3\nData exp. +\nmass assign.", "API4\nResource\nlimits",
            "API8\nMisconfig +\ninjection", "Overall"]
    p = [1.0, 0.8, 1.0, 1.0, 1.0, 0.966]
    r = [1.0, 0.667, 0.8, 1.0, 1.0, 0.903]
    f = [1.0, 0.727, 0.889, 1.0, 1.0, 0.933]
    import numpy as np
    x = np.arange(len(cats))
    fig, ax = plt.subplots(figsize=(10, 4))
    for i, (vals, lab, c) in enumerate(((p, "Precision", NAVY), (r, "Recall", ORANGE), (f, "F1", GREEN))):
        bars = ax.bar(x + (i - 1) * 0.26, vals, 0.26, label=lab, color=c)
        for b, v in zip(bars, vals):
            ax.text(b.get_x() + b.get_width() / 2, v + 0.01, f"{v:.2f}", ha="center", fontsize=7)
    ax.set_xticks(x)
    ax.set_xticklabels(cats, fontsize=9)
    ax.set_ylim(0, 1.12)
    ax.set_ylabel("Score")
    ax.legend(fontsize=8, ncol=3, loc="upper center")
    ax.grid(axis="y", ls=":", color="#b0bec5")
    save(fig, "fig_benchmark.png")


def before_after():
    sev = ["Critical", "High", "Medium", "Low"]
    before, after = [5, 12, 7, 8], [0, 4, 3, 8]
    import numpy as np
    x = np.arange(4)
    fig, ax = plt.subplots(figsize=(8, 3.6))
    b1 = ax.bar(x - 0.2, before, 0.4, label="Before fixes (scan 16c5fb1cce82, 32 findings)", color=RED)
    b2 = ax.bar(x + 0.2, after, 0.4, label="After fixes (scan 217f26399f96, 15 findings)", color=GREEN)
    for bars in (b1, b2):
        for b in bars:
            ax.text(b.get_x() + b.get_width() / 2, b.get_height() + 0.2, str(int(b.get_height())), ha="center",
                    fontsize=8)
    ax.set_xticks(x)
    ax.set_xticklabels(sev)
    ax.set_ylabel("Findings")
    ax.legend(fontsize=8)
    ax.grid(axis="y", ls=":", color="#b0bec5")
    save(fig, "fig_before_after.png")


def tenancy_model():
    fig, ax = canvas(10, 4.2)
    box(ax, 0.2, 2.9, 2.6, 1.0, "Organization\n(customer company)\nmonthly scan quota", fc=NAVY, ec=NAVY, bold=True)
    ax.texts[-1].set_color("white")
    box(ax, 3.6, 3.2, 2.7, 0.8, "Members & roles\nowner · admin · member · viewer", size=8.5)
    box(ax, 3.6, 1.9, 2.7, 0.8, "Projects\n(one per application / pipeline)", size=8.5)
    box(ax, 3.6, 0.5, 2.7, 0.9, "Verified scan targets\nDNS TXT / HTTP file /\nadmin approval", size=8.5)
    box(ax, 7.1, 1.9, 2.7, 0.8, "Project API keys\nasp_<prefix>_<secret>, hashed", size=8.5)
    box(ax, 7.1, 0.5, 2.7, 0.9, "Scans of the project\n(visible to all members)", size=8.5)
    arrow(ax, 2.8, 3.5, 3.6, 3.6)
    arrow(ax, 2.8, 3.2, 3.6, 2.3)
    arrow(ax, 2.8, 3.0, 3.6, 0.95)
    arrow(ax, 6.3, 2.3, 7.1, 2.3)
    arrow(ax, 8.45, 1.9, 8.45, 1.4, "CI scans", dy=-0.05)
    arrow(ax, 7.1, 0.95, 6.3, 0.95)
    ax.text(6.7, 0.55, "host must match", ha="center", fontsize=8)
    save(fig, "fig_tenancy.png")


if __name__ == "__main__":
    layered_architecture()
    azure_deployment()
    cicd_flow()
    scan_flow()
    data_model()
    gantt()
    benchmark_chart()
    before_after()
    tenancy_model()
