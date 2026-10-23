"""Bounded outbound HTTP with optional address-pinned production egress policy."""
import asyncio
import ipaddress
import socket

import httpx

from .config import settings
from .security import TargetNotAllowedError, validate_outbound_url


class ResponseLimitExceeded(httpx.RequestError):
    pass


class LimitedStream(httpx.AsyncByteStream):
    def __init__(self, stream: httpx.AsyncByteStream, limit: int):
        self.stream = stream
        self.limit = limit

    async def __aiter__(self):
        total = 0
        async for chunk in self.stream:
            total += len(chunk)
            if total > self.limit:
                raise ResponseLimitExceeded("Outbound response exceeded MAX_RESPONSE_BYTES")
            yield chunk

    async def aclose(self):
        await self.stream.aclose()


def permitted_address(address: str) -> bool:
    ip = ipaddress.ip_address(address)
    if ip.is_link_local or ip.is_multicast or ip.is_unspecified:
        return False
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped:
        ip = ip.ipv4_mapped
        if ip.is_link_local or ip.is_multicast or ip.is_unspecified:
            return False
    return any(ip in ipaddress.ip_network(cidr.strip(), strict=True)
               for cidr in settings.OUTBOUND_ALLOWED_CIDRS.split(",") if cidr.strip())


class PolicyTransport(httpx.AsyncBaseTransport):
    def __init__(self, verify: bool = True, transport=None):
        self.inner = transport or httpx.AsyncHTTPTransport(verify=verify, retries=0)

    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        if settings.OUTBOUND_POLICY_ENFORCED:
            try:
                validate_outbound_url(str(request.url))
            except TargetNotAllowedError as exc:
                raise httpx.ConnectError(str(exc), request=request) from exc
            host = request.url.host
            port = request.url.port or (443 if request.url.scheme == "https" else 80)
            try:
                answers = await asyncio.wait_for(
                    asyncio.get_running_loop().getaddrinfo(host, port, type=socket.SOCK_STREAM),
                    timeout=settings.REQUEST_TIMEOUT,
                )
            except (OSError, TimeoutError) as exc:
                raise httpx.ConnectError("Outbound DNS resolution failed", request=request) from exc
            addresses = sorted({answer[4][0] for answer in answers})
            if not addresses or not all(permitted_address(address) for address in addresses):
                raise httpx.ConnectError("Resolved outbound address is outside OUTBOUND_ALLOWED_CIDRS", request=request)
            # Connect to the validated IP, preserving HTTP authority and TLS SNI.
            headers = request.headers.copy()
            headers["Host"] = request.url.netloc.decode("ascii")
            request = httpx.Request(
                request.method, request.url.copy_with(host=addresses[0]), headers=headers,
                stream=request.stream,
                extensions={**request.extensions, "sni_hostname": host},
            )
        response = await self.inner.handle_async_request(request)
        if response.is_stream_consumed and len(response.content) > settings.MAX_RESPONSE_BYTES:
            await response.aclose()
            raise ResponseLimitExceeded("Outbound response exceeded MAX_RESPONSE_BYTES", request=request)
        if response.headers.get("Content-Encoding", "identity").lower() != "identity":
            await response.aclose()
            raise ResponseLimitExceeded("Compressed outbound responses are not accepted", request=request)
        response.stream = LimitedStream(response.stream, settings.MAX_RESPONSE_BYTES)
        return response

    async def aclose(self):
        await self.inner.aclose()


def outbound_client(*, timeout=30, verify=True, transport=None) -> httpx.AsyncClient:
    return httpx.AsyncClient(
        timeout=timeout, transport=PolicyTransport(verify=verify, transport=transport),
        follow_redirects=False, trust_env=False,
        headers={"Accept-Encoding": "identity"},
    )
