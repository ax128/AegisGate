"""Pinned HTTP transport shared by Provider probes and adapters."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Mapping
from urllib.parse import urlparse

import httpx

from aegisgate.util.ip_safety import (
    bound_connect_url,
    request_host_header,
    resolve_all_ips,
    resolve_public_ips,
)


@dataclass(frozen=True, slots=True)
class ProbeResult:
    reachable: bool
    status_code: int | None
    elapsed_ms: int
    reason: str


class PinnedTransport:
    """Resolve once, connect to the verified address, and preserve Host/SNI."""

    async def _resolve(
        self, parsed, *, allow_private: bool
    ) -> tuple[tuple[str, ...], str]:
        hostname = (parsed.hostname or "").strip()
        if not hostname:
            raise ValueError("invalid_upstream_host")
        resolved, error = await resolve_public_ips(hostname)
        if error is None:
            return tuple(bound_connect_url(parsed, addr) for addr in resolved), request_host_header(parsed)
        if not allow_private:
            raise ValueError("target url points to an internal/private address (SSRF protection)")
        # Explicitly authorised private targets still use the same pinned path.
        resolved, resolve_error = await resolve_all_ips(hostname)
        if resolve_error is not None or not resolved:
            raise ValueError(resolve_error or "upstream_dns_failed")
        return tuple(bound_connect_url(parsed, addr) for addr in resolved), request_host_header(parsed)

    async def request(
        self,
        method: str,
        url: str,
        *,
        headers: Mapping[str, str] | None = None,
        content: bytes | None = None,
        timeout_seconds: float = 10.0,
        allow_private: bool = False,
    ) -> httpx.Response:
        parsed = urlparse(url)
        if parsed.scheme not in {"http", "https"} or not parsed.hostname:
            raise ValueError("invalid_upstream_url")
        connect_urls, host_header = await self._resolve(parsed, allow_private=allow_private)
        request_headers = dict(headers or {})
        request_headers["Host"] = host_header
        last_error: Exception | None = None
        for connect_url in connect_urls:
            try:
                async with httpx.AsyncClient(
                    follow_redirects=False,
                    timeout=httpx.Timeout(timeout_seconds),
                    limits=httpx.Limits(max_connections=1, max_keepalive_connections=0),
                ) as client:
                    return await client.request(
                        method,
                        connect_url,
                        headers=request_headers,
                        content=content,
                        extensions={"sni_hostname": parsed.hostname},
                    )
            except httpx.HTTPError as exc:
                last_error = exc
        raise RuntimeError("upstream_unreachable") from last_error

    async def probe(
        self,
        url: str,
        *,
        headers: Mapping[str, str] | None = None,
        allow_private: bool = False,
        timeout_seconds: float = 5.0,
    ) -> ProbeResult:
        """Probe status only; never read or return the upstream response body."""
        import time

        started = time.perf_counter()
        try:
            parsed = urlparse(url)
            connect_urls, host_header = await self._resolve(parsed, allow_private=allow_private)
            request_headers = dict(headers or {})
            request_headers["Host"] = host_header
            status_code: int | None = None
            for method in ("HEAD", "GET"):
                for connect_url in connect_urls:
                    async with httpx.AsyncClient(
                        follow_redirects=False,
                        timeout=httpx.Timeout(timeout_seconds),
                        limits=httpx.Limits(max_connections=1, max_keepalive_connections=0),
                    ) as client:
                        async with client.stream(
                            method,
                            connect_url,
                            headers=request_headers,
                            extensions={"sni_hostname": parsed.hostname},
                        ) as response:
                            status_code = response.status_code
                if status_code != 405:
                    break
            if status_code is None:
                raise RuntimeError("upstream_unreachable")
            return ProbeResult(
                reachable=status_code < 500,
                status_code=status_code,
                elapsed_ms=int((time.perf_counter() - started) * 1000),
                reason="ok" if status_code < 500 else "http_error",
            )
        except (ValueError, RuntimeError, httpx.HTTPError) as exc:
            reason = "timeout" if isinstance(exc, httpx.TimeoutException) else "connect_error"
            return ProbeResult(
                reachable=False,
                status_code=None,
                elapsed_ms=int((time.perf_counter() - started) * 1000),
                reason=reason,
            )
