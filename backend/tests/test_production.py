"""Production boundary checks without external network access."""
import asyncio
import socket

import httpx
import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from app.core.config import Settings, settings, validate_production_settings
from app.core.middleware import RequestSizeLimit
from app.core.outbound import ResponseLimitExceeded, outbound_client, permitted_address
from app.core.security import TargetNotAllowedError, validate_outbound_url
from app.parsers import OpenAPIParser


def test_request_limit_without_content_length():
    app = FastAPI()
    app.add_middleware(RequestSizeLimit, limit=8)

    @app.post("/")
    async def endpoint():
        return {"ok": True}

    with TestClient(app) as client:
        assert client.post("/", content=b"x" * 9).status_code == 413
        assert client.post("/", content=b"x" * 8).status_code == 200


def test_hardened_configuration_rejects_demo_defaults(monkeypatch):
    monkeypatch.setattr(settings, "HARDENED_DEPLOYMENT", True)
    with pytest.raises(RuntimeError, match="Unsafe production configuration"):
        validate_production_settings()


def test_production_environment_is_hardened_unless_explicit_demo_mode():
    assert Settings(APP_ENV="production", _env_file=None).HARDENED_DEPLOYMENT is True
    assert Settings(APP_ENV="development", _env_file=None).HARDENED_DEPLOYMENT is False
    assert Settings(APP_ENV="production", HARDENED_DEPLOYMENT=False, _env_file=None).HARDENED_DEPLOYMENT is False


@pytest.mark.parametrize("url", [
    "http://user:pass@localhost/api", "http://localhost/api#secret",
    "http://localhost:99999/api",
])
def test_outbound_url_rejects_ambiguous_authority(url):
    with pytest.raises(TargetNotAllowedError):
        validate_outbound_url(url)


def test_production_allowed_port(monkeypatch):
    monkeypatch.setattr(settings, "OUTBOUND_POLICY_ENFORCED", True)
    monkeypatch.setattr(settings, "OUTBOUND_ALLOWED_PORTS", "443")
    with pytest.raises(TargetNotAllowedError, match="port"):
        validate_outbound_url("http://localhost")


def test_egress_network_policy(monkeypatch):
    monkeypatch.setattr(settings, "OUTBOUND_ALLOWED_CIDRS", "10.20.30.0/24,169.254.0.0/16")
    assert permitted_address("10.20.30.4")
    assert not permitted_address("10.20.31.4")
    assert not permitted_address("169.254.169.254")
    assert not permitted_address("::ffff:169.254.169.254")


def test_dns_rebinding_is_pinned_and_authority_preserved(monkeypatch):
    monkeypatch.setattr(settings, "OUTBOUND_POLICY_ENFORCED", True)
    monkeypatch.setattr(settings, "OUTBOUND_ALLOWED_CIDRS", "10.20.30.0/24")
    monkeypatch.setattr(settings, "OUTBOUND_ALLOWED_PORTS", "443")
    monkeypatch.setattr(settings, "ALLOWED_TARGET_HOSTS", "api.internal.test")
    requests = []

    def handler(request):
        requests.append(request)
        return httpx.Response(200, content=b"ok")

    async def exercise():
        async def resolve(*args, **kwargs):
            return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("10.20.30.4", 443))]

        monkeypatch.setattr(asyncio.get_running_loop(), "getaddrinfo", resolve)
        async with outbound_client(transport=httpx.MockTransport(handler)) as client:
            response = await client.get("https://api.internal.test/path")
            assert response.status_code == 200
        assert requests[0].url.host == "10.20.30.4"
        assert requests[0].headers["Host"] == "api.internal.test"
        assert requests[0].extensions["sni_hostname"] == "api.internal.test"

    asyncio.run(exercise())


def test_mixed_dns_answers_fail_closed(monkeypatch):
    monkeypatch.setattr(settings, "OUTBOUND_POLICY_ENFORCED", True)
    monkeypatch.setattr(settings, "OUTBOUND_ALLOWED_CIDRS", "10.20.30.0/24")
    monkeypatch.setattr(settings, "OUTBOUND_ALLOWED_PORTS", "443")
    monkeypatch.setattr(settings, "ALLOWED_TARGET_HOSTS", "api.internal.test")

    async def exercise():
        async def resolve(*args, **kwargs):
            return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (ip, 443))
                    for ip in ("10.20.30.4", "169.254.169.254")]

        monkeypatch.setattr(asyncio.get_running_loop(), "getaddrinfo", resolve)
        async with outbound_client(transport=httpx.MockTransport(lambda req: httpx.Response(200))) as client:
            with pytest.raises(httpx.ConnectError, match="outside"):
                await client.get("https://api.internal.test")

    asyncio.run(exercise())


def test_outbound_responses_are_bounded(monkeypatch):
    monkeypatch.setattr(settings, "MAX_RESPONSE_BYTES", 5)

    async def exercise():
        async with outbound_client(transport=httpx.MockTransport(
            lambda req: httpx.Response(200, content=b"123456")
        )) as client:
            with pytest.raises(ResponseLimitExceeded):
                await client.get("http://vuln.test")

    asyncio.run(exercise())


@pytest.mark.parametrize("document", [
    "hello", "[]", "openapi: 3.0.0\npaths: []",
    "openapi: 3.0.0\npaths: {//evil.test/path: {get: {}}}",
    "openapi: 3.0.0\ninfo: &a {title: x}\npaths: *a",
])
def test_spec_rejects_invalid_structures_and_aliases(document):
    with pytest.raises(ValueError):
        OpenAPIParser().parse(document)


def test_spec_operation_limit(monkeypatch):
    monkeypatch.setattr(settings, "MAX_ENDPOINTS", 1)
    with pytest.raises(ValueError, match="MAX_ENDPOINTS"):
        OpenAPIParser().parse('{"openapi":"3.0.0","paths":{"/a":{"get":{},"post":{}}}}')


def test_production_write_probes_require_explicit_method_authorization(monkeypatch):
    monkeypatch.setattr(settings, "HARDENED_DEPLOYMENT", True)
    monkeypatch.setattr(settings, "SCAN_ALLOWED_METHODS", "GET,HEAD,OPTIONS")
    document = '{"openapi":"3.0.0","paths":{"/a":{"post":{"responses":{}}}}}'
    with pytest.raises(ValueError, match="SCAN_ALLOWED_METHODS"):
        OpenAPIParser().parse(document)
    monkeypatch.setattr(settings, "SCAN_ALLOWED_METHODS", "GET,POST")
    assert len(OpenAPIParser().parse(document).endpoints) == 1


def test_detector_cannot_bypass_production_method_policy(monkeypatch):
    from app.detectors.injection_detector import InjectionDetector

    monkeypatch.setattr(settings, "HARDENED_DEPLOYMENT", True)
    monkeypatch.setattr(settings, "SCAN_ALLOWED_METHODS", "GET")
    requests = []
    transport = httpx.MockTransport(lambda request: requests.append(request) or httpx.Response(200))

    async def exercise():
        async with InjectionDetector().configure(1, True, transport) as detector:
            with pytest.raises(ConnectionError, match="not authorized"):
                await detector.make_request("DELETE", "http://vuln.test/api/users/1")
            assert detector.request_count == 0
            assert detector.errors

    asyncio.run(exercise())
    assert not requests


def test_real_tls_pinning_verifies_original_hostname(monkeypatch, tmp_path):
    import ssl
    from datetime import datetime, timedelta, timezone
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.x509.oid import NameOID

    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "api.internal.test")])
    cert = (x509.CertificateBuilder().subject_name(subject).issuer_name(subject)
            .public_key(key.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(datetime.now(timezone.utc) - timedelta(minutes=1))
            .not_valid_after(datetime.now(timezone.utc) + timedelta(days=1))
            .add_extension(x509.SubjectAlternativeName([x509.DNSName("api.internal.test")]), False)
            .sign(key, hashes.SHA256()))
    cert_path, key_path = tmp_path / "cert.pem", tmp_path / "key.pem"
    cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    key_path.write_bytes(key.private_bytes(serialization.Encoding.PEM,
                                         serialization.PrivateFormat.PKCS8,
                                         serialization.NoEncryption()))
    server_context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    server_context.load_cert_chain(cert_path, key_path)
    client_context = ssl.create_default_context(cafile=str(cert_path))
    monkeypatch.setattr(settings, "OUTBOUND_POLICY_ENFORCED", True)
    monkeypatch.setattr(settings, "OUTBOUND_ALLOWED_CIDRS", "127.0.0.1/32")
    monkeypatch.setattr(settings, "ALLOWED_TARGET_HOSTS", "api.internal.test")

    async def exercise():
        observed = []

        async def serve(reader, writer):
            observed.append(await reader.readuntil(b"\r\n\r\n"))
            writer.write(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
            await writer.drain()
            writer.close()
            await writer.wait_closed()

        server = await asyncio.start_server(serve, "127.0.0.1", 0, ssl=server_context)
        port = server.sockets[0].getsockname()[1]
        monkeypatch.setattr(settings, "OUTBOUND_ALLOWED_PORTS", str(port))
        original_resolve = asyncio.get_running_loop().getaddrinfo

        async def resolve(host, requested_port, **kwargs):
            return await original_resolve("127.0.0.1" if host == "api.internal.test" else host,
                                          requested_port, **kwargs)

        monkeypatch.setattr(asyncio.get_running_loop(), "getaddrinfo", resolve)
        try:
            async with outbound_client(verify=client_context) as client:
                response = await client.get(f"https://api.internal.test:{port}/")
                assert response.text == "ok"
            assert f"Host: api.internal.test:{port}".encode() in observed[0]
        finally:
            server.close()
            await server.wait_closed()

    asyncio.run(exercise())
