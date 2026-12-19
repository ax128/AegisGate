"""Focused resource-boundary tests for the generic V2 proxy."""

from __future__ import annotations

import json
from collections.abc import AsyncIterator

import httpx
import pytest
from fastapi.responses import JSONResponse
from starlette.requests import Request

from aegisgate.adapters.v2_proxy import router as v2_router
from aegisgate.config.settings import settings
from aegisgate.core.request_limits import (
    RequestBodyLimitError,
    read_request_body_limited,
)


def _request(
    method: str,
    *,
    body_chunks: list[bytes],
    content_length: str | None = None,
    path: str = "/v2/proxy",
) -> Request:
    raw_headers = [(b"x-target-url", b"https://upstream.example.com/data")]
    if content_length is not None:
        raw_headers.append((b"content-length", content_length.encode("ascii")))
    sent = False

    async def receive() -> dict[str, object]:
        nonlocal sent
        if sent:
            return {"type": "http.request", "body": b"", "more_body": False}
        sent = True
        return {
            "type": "http.request",
            "body": b"".join(body_chunks),
            "more_body": False,
        }

    scope = {
        "type": "http",
        "asgi": {"version": "3.0"},
        "http_version": "1.1",
        "method": method,
        "scheme": "http",
        "path": path,
        "raw_path": path.encode(),
        "query_string": b"",
        "headers": raw_headers,
        "client": ("127.0.0.1", 1234),
        "server": ("127.0.0.1", 18080),
    }
    return Request(scope, receive)


@pytest.mark.asyncio
@pytest.mark.parametrize("method", ["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"])
async def test_bounded_reader_applies_to_every_v2_method(method: str) -> None:
    request = _request(method, body_chunks=[b"123", b"456"])
    body, size = await read_request_body_limited(request, max_bytes=6)
    assert body == b"123456"
    assert size == 6


@pytest.mark.asyncio
@pytest.mark.parametrize("method", ["GET", "DELETE", "HEAD", "OPTIONS"])
async def test_bounded_reader_stops_chunked_body_at_cap(method: str) -> None:
    request = _request(method, body_chunks=[b"12", b"345"])
    with pytest.raises(RequestBodyLimitError) as caught:
        await read_request_body_limited(request, max_bytes=4)
    assert caught.value.code == "request_body_too_large"
    assert caught.value.total_size == 5


@pytest.mark.asyncio
async def test_bounded_reader_rejects_invalid_declared_length() -> None:
    request = _request("GET", body_chunks=[b"{}"], content_length="not-a-number")
    with pytest.raises(RequestBodyLimitError) as caught:
        await read_request_body_limited(request, max_bytes=100)
    assert caught.value.code == "invalid_content_length"


@pytest.mark.asyncio
async def test_proxy_returns_stable_request_limit_error_for_get(monkeypatch) -> None:
    monkeypatch.setattr(settings, "v2_max_request_body_bytes", 4)
    monkeypatch.setattr(
        v2_router,
        "_extract_target_url",
        lambda _request: _async_value(
            (v2_router._V2ValidatedTarget("https://upstream.example.com/data", (), "upstream.example.com", None), None)
        ),
    )
    response = await v2_router.proxy_v2(
        _request("GET", body_chunks=[b"123", b"45"])
    )
    assert isinstance(response, JSONResponse)
    assert response.status_code == 413
    assert json.loads(bytes(response.body))['error']['code'] == 'request_body_too_large'


async def _async_value(value):
    return value


class _FakeStreamResponse:
    status_code = 200
    headers = httpx.Headers({"content-type": "text/plain", "content-length": "5"})
    request = httpx.Request("GET", "https://upstream.example.com/data")
    extensions: dict[str, object] = {}

    async def aiter_bytes(self) -> AsyncIterator[bytes]:
        yield b"12345"


class _FakeStreamContext:
    def __init__(self, response: _FakeStreamResponse) -> None:
        self.response = response

    async def __aenter__(self) -> _FakeStreamResponse:
        return self.response

    async def __aexit__(self, *_args: object) -> None:
        return None


class _FakeClient:
    def stream(self, *_args: object, **_kwargs: object) -> _FakeStreamContext:
        return _FakeStreamContext(_FakeStreamResponse())


@pytest.mark.asyncio
async def test_non_stream_upstream_response_size_is_capped(monkeypatch) -> None:
    monkeypatch.setattr(settings, "max_response_length", 4)
    target = v2_router._V2ValidatedTarget(
        "https://upstream.example.com/data",
        ("https://upstream.example.com/data",),
        "upstream.example.com",
        None,
    )
    with pytest.raises(v2_router._V2UpstreamResponseTooLarge):
        await v2_router._request_v2_upstream(
            client=_FakeClient(),
            method="GET",
            target=target,
            headers={},
            content=b"",
        )


def test_v2_response_filter_scans_only_unicode_prefix(monkeypatch) -> None:
    monkeypatch.setattr(settings, "v2_response_filter_obvious_only", False)
    body = ("safe🙂" * 3 + " prefix ").encode() + b"<script>alert(1)</script>"
    clean, replacements, matches = v2_router._sanitize_v2_response_body(
        body,
        "text/plain",
        max_chars=8,
    )
    assert replacements == 0
    assert matches == []
    assert clean == body
