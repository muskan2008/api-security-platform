"""The stdlib CLI against a real HTTP server: upload, poll, gate exit codes and JUnit output."""
import importlib.util
import os
import socket
import threading
import time

import pytest
import uvicorn

from .conftest import ROOT, SPEC_PATH
from .test_tenancy import tenant  # noqa: F401  (fixture)


def _load_cli():
    spec = importlib.util.spec_from_file_location("asp_cli", os.path.join(ROOT, "cli", "asp.py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


@pytest.fixture
def server_url(client):
    from app.main import app

    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    server = uvicorn.Server(uvicorn.Config(app, host="127.0.0.1", port=port, log_level="warning", lifespan="off"))
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()
    for _ in range(100):
        if server.started:
            break
        time.sleep(0.05)
    yield f"http://127.0.0.1:{port}"
    server.should_exit = True
    thread.join(timeout=10)


def test_cli_scan_exit_codes_and_junit(server_url, tenant, tmp_path, monkeypatch, capsys):  # noqa: F811
    cli = _load_cli()
    monkeypatch.setenv("ASP_API_KEY", tenant["key"]["X-API-Key"])
    junit = tmp_path / "results.xml"
    base = ["scan", "--url", server_url, "--spec", SPEC_PATH, "--target", "http://vuln.test",
            "--detectors", "injection", "--poll", "0.1"]

    assert cli.main(base + ["--fail-on", "high", "--junit", str(junit)]) == 2  # the sample API is vulnerable
    out = capsys.readouterr().out
    assert "Gate (high): FAILED" in out and "/?scan=" in out
    assert junit.read_bytes().startswith(b"<?xml")

    monkeypatch.setenv("ASP_API_KEY", "asp_bad_key")
    assert cli.main(base) == 1
    assert "HTTP 401" in capsys.readouterr().err
