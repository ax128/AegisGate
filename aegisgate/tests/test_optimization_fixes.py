"""Regression tests for the optimization-PR safety and runtime contracts."""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any, cast

import pytest
from fastapi.responses import JSONResponse
from starlette.requests import Request

from aegisgate.adapters.v2_proxy import router as v2_router
from aegisgate.config.security_rules import merged_builtin_rule_section
from aegisgate.config.settings import settings
from aegisgate.core import forward_routes, gateway, hot_reload
from aegisgate.storage.redis_store import RedisKVStore
from aegisgate.util.masking import redact_payload_for_log, safe_url_for_log
from aegisgate.util.request_body import read_request_body_limited


async def _allow_next(_request: Request) -> JSONResponse:
    return JSONResponse(status_code=200, content={"ok": True})


@pytest.mark.asyncio
async def test_forward_boundary_leaves_known_length_body_streaming(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(gateway.settings, "enable_request_hmac_auth", False)
    chunks = [b"123", b"456"]
    receives = 0
    scope = {
        "type": "http",
        "method": "POST",
        "path": "/__fwd__/upload",
        "raw_path": b"/__fwd__/upload",
        "headers": [
            (b"content-type", b"application/octet-stream"),
            (b"content-length", b"6"),
        ],
        "query_string": b"",
        "client": ("127.0.0.1", 1),
        "server": ("localhost", 80),
        "scheme": "http",
        "aegis_forward_rule": SimpleNamespace(
            host="api.example.test", filters_mode="baseline"
        ),
        "aegis_forward_path": "/upload",
    }

    async def receive() -> dict[str, object]:
        nonlocal receives
        receives += 1
        chunk = chunks.pop(0) if chunks else b""
        return {"type": "http.request", "body": chunk, "more_body": bool(chunks)}

    request = Request(scope, receive)
    response = await gateway.security_boundary_middleware(request, _allow_next)

    assert response.status_code == 200
    assert receives == 0
    assert request.state.security_boundary["request_body_size"] == 6
    assert not hasattr(request, "_body")


@pytest.mark.asyncio
async def test_forward_stream_rejects_actual_body_over_cap() -> None:
    chunks = [b"123", b"456"]
    scope = {
        "type": "http",
        "method": "POST",
        "path": "/__fwd__/upload",
        "headers": [(b"content-length", b"3")],
        "query_string": b"",
        "client": ("127.0.0.1", 1),
        "server": ("localhost", 80),
        "scheme": "http",
    }

    async def receive() -> dict[str, object]:
        chunk = chunks.pop(0) if chunks else b""
        return {"type": "http.request", "body": chunk, "more_body": bool(chunks)}

    request = Request(scope, receive)
    request.state.security_boundary = {"max_request_body_bytes": 3}
    content, headers, rejected = await forward_routes._request_content(request)
    assert rejected is None
    assert headers["Content-Length"] == "3"

    with pytest.raises(forward_routes._RequestBodyTooLarge):
        async for _chunk in content:
            pass


@pytest.mark.asyncio
async def test_shared_body_reader_caps_all_methods() -> None:
    chunks = [b"123", b"456", b""]
    scope = {
        "type": "http",
        "method": "DELETE",
        "path": "/v2",
        "headers": [],
        "query_string": b"",
        "client": ("127.0.0.1", 1),
        "server": ("localhost", 80),
        "scheme": "http",
    }

    async def receive() -> dict[str, object]:
        chunk = chunks.pop(0)
        return {"type": "http.request", "body": chunk, "more_body": bool(chunks)}

    body, total, exceeded = await read_request_body_limited(
        Request(scope, receive), max_bytes=5
    )

    assert body == b""
    assert total == 6
    assert exceeded is True


@pytest.mark.asyncio
async def test_shared_body_reader_stops_after_first_oversize_chunk() -> None:
    chunks = [b"123", b"456", b"789"]
    receives = 0
    scope = {
        "type": "http",
        "method": "POST",
        "path": "/v2",
        "headers": [],
        "query_string": b"",
        "client": ("127.0.0.1", 1),
        "server": ("localhost", 80),
        "scheme": "http",
    }

    async def receive() -> dict[str, object]:
        nonlocal receives
        receives += 1
        chunk = chunks.pop(0)
        return {"type": "http.request", "body": chunk, "more_body": bool(chunks)}

    _body, total, exceeded = await read_request_body_limited(
        Request(scope, receive), max_bytes=5
    )

    assert total == 6
    assert exceeded is True
    assert receives == 2


def test_safe_url_and_payload_logs_do_not_echo_credentials() -> None:
    logged_url = safe_url_for_log(
        "https://user:password@example.com/v1?api_key=secret&model=gpt-4#fragment"
    )
    assert "user" not in logged_url
    assert "password" not in logged_url
    assert "secret" not in logged_url
    assert "fragment" not in logged_url

    logged_payload = redact_payload_for_log(
        {
            "password": "secret",
            "authorization": "Basic dXNlcjpwYXNz",
            "content": "Bearer abc sk-abcdefghijk",
        }
    )
    assert logged_payload["password"] == "***"
    assert logged_payload["authorization"] == "***"
    assert "abc" not in logged_payload["content"]
    assert "sk-abcdefghijk" not in logged_payload["content"]


def test_legacy_rule_documents_get_missing_v2_guard_defaults() -> None:
    guard = merged_builtin_rule_section({}, "v2_response_guard")

    assert "web_http_smuggling_cl_te" in guard["obvious_only_rule_ids"]
    assert guard["xss_high_confidence_patterns"]


def test_audit_rotation_accounts_for_incoming_record(monkeypatch, tmp_path) -> None:
    path = tmp_path / "audit.jsonl"
    path.write_text("123456", encoding="utf-8")
    monkeypatch.setattr(settings, "audit_log_max_bytes", 10)

    from aegisgate.core import audit

    audit._rotate_audit_file_if_needed(path, incoming_bytes=5)

    assert not path.exists()
    assert list(tmp_path.glob("audit-*.jsonl"))


def test_v2_pool_timeout_is_independent_from_read_timeout(monkeypatch) -> None:
    monkeypatch.setattr(settings, "upstream_timeout_seconds", 600.0)
    monkeypatch.setattr(settings, "v2_pool_timeout_seconds", 7.0)

    timeout = v2_router._v2_http_timeout()

    assert timeout.read == 600.0
    assert timeout.pool == 7.0


@pytest.mark.asyncio
async def test_v2_non_stream_response_is_bounded(monkeypatch) -> None:
    class UpstreamResponse:
        status_code = 200
        headers = {"content-type": "text/plain"}
        request = None
        extensions: dict[str, object] = {}

        async def aiter_bytes(self):
            yield b"123"
            yield b"456"

    class StreamContext:
        async def __aenter__(self):
            return UpstreamResponse()

        async def __aexit__(self, *args: object) -> None:
            return None

    class Client:
        def stream(self, *args: object, **kwargs: object) -> StreamContext:
            return StreamContext()

    monkeypatch.setattr(settings, "v2_max_response_body_bytes", 5)
    target = v2_router._V2ValidatedTarget(
        original_url="https://example.com/v1",
        connect_urls=("https://example.com/v1",),
        request_host="example.com",
        sni_hostname=None,
    )

    with pytest.raises(v2_router._V2UpstreamResponseTooLarge):
        await v2_router._request_v2_upstream(
            client=cast(Any, Client()),
            method="GET",
            target=target,
            headers={},
            content=b"",
        )


def test_hot_reload_marks_startup_topology_fields_immutable() -> None:
    required = {
        "enable_v2_proxy",
        "enable_relay_endpoint",
        "enable_mapping_prune_task",
        "enable_builtin_compat_tokens",
        "docker_upstreams",
        "compat_model_map_path",
        "gw_tokens_path",
        "gw_forwards_path",
        "security_rules_path",
    }
    assert required <= hot_reload._IMMUTABLE_FIELDS


def test_redis_getdel_unknown_command_uses_lua(monkeypatch) -> None:
    store = RedisKVStore.__new__(RedisKVStore)

    class Client:
        def getdel(self, key: str) -> bytes:
            raise RuntimeError("unknown command 'GETDEL'")

        def register_script(self, source: str):
            assert "redis.call('GET'" in source
            return lambda **kwargs: b"payload"

    store.client = Client()
    store.key_prefix = "aegisgate"
    monkeypatch.setattr(
        "aegisgate.storage.redis_store.decrypt_mapping",
        lambda value: {"payload": value},
    )

    assert store.consume_mapping("session", "request") == {"payload": "payload"}
