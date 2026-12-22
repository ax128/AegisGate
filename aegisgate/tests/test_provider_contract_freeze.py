"""Provider/legacy compatibility contract tests.

PR-0 deliberately only freezes the contract. Provider runtime code is added in
later stacked PRs; these tests protect the legacy gateway surface meanwhile.
"""

from __future__ import annotations

from pathlib import Path

from starlette.requests import Request

from aegisgate.core.gateway_auth import _gateway_token_base_url
from aegisgate.core.gateway import _observability_route_label

_ROOT = Path(__file__).resolve().parents[2]
_CONTRACT = _ROOT / "WEBUI-API-CONTRACT.md"
_PLAN = _ROOT / "PROVIDER_WEBUI_OPTIMIZATION_PLAN.md"


def test_provider_contract_freezes_legacy_route_and_control_store_boundary() -> None:
    text = _CONTRACT.read_text(encoding="utf-8")
    required = (
        "/v1/__gw__/t/<token>",
        "不复用 `KVStore`",
        "Provider RouteBinding → legacy Token → legacy Host Forward → 默认上游",
        "provider_managed",
        "legacy_passthrough",
        "no_auth",
        "etag_mismatch",
        "AEGIS_ENABLE_PROVIDER_REGISTRY=false",
        "Secret",
        "不接受任意 Header JSON",
    )
    assert [item for item in required if item not in text] == []
    assert "/__ui__/api/providers" in text
    assert "/__ui__/api/routes" in text


def test_revision_plan_is_checked_in_with_pr0() -> None:
    text = _PLAN.read_text(encoding="utf-8")
    assert "单一真源和写入边界" in text
    assert "RouteResolver" in text
    assert "不自动改写" not in text or "legacy" in text


def test_legacy_gateway_base_url_is_byte_stable() -> None:
    request = Request(
        {
            "type": "http",
            "scheme": "https",
            "server": ("gateway.example", 443),
            "client": ("127.0.0.1", 1234),
            "path": "/",
            "raw_path": b"/",
            "query_string": b"",
            "headers": [(b"host", b"gateway.example")],
        }
    )
    first = _gateway_token_base_url(request, "LegacyToken123")
    second = _gateway_token_base_url(request, "LegacyToken123")
    assert first == second == "https://gateway.example/v1/__gw__/t/LegacyToken123"
    assert _observability_route_label("/v1/__gw__/t/LegacyToken123/chat") == "token_v1"
    assert "LegacyToken123" not in _observability_route_label(
        "/v1/__gw__/t/LegacyToken123/chat"
    )
