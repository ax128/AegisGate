"""Pin the stage-0 WebUI contract freeze against current observability labels.

PR-UI-0 does not change runtime behaviour. These tests stop later PRs from
silently renaming the closed Token route labels or dropping the frozen
compatibility exceptions.
"""

from __future__ import annotations

import hashlib
from pathlib import Path

from aegisgate.core.gateway import _observability_route_label
from aegisgate.core.gateway_ui_routes import register_ui_routes

_REPO_ROOT = Path(__file__).resolve().parents[2]
_CONTRACT = _REPO_ROOT / "WEBUI-API-CONTRACT.md"


def test_contract_document_freezes_stage_zero_gates() -> None:
    text = _CONTRACT.read_text(encoding="utf-8")
    required = (
        "token_v1",
        "token_v2",
        "source_conflict",
        "invalid_boolean",
        "sha256(key)[:16]",
        "/__ui__/api/",
        "gw_tokens.json",
        "process_env",
        "pending_restart",
        "feature_not_ready",
        "F-01 / F-02 v2 资源边界",
        "不引入 `token_id`",
    )
    missing = [item for item in required if item not in text]
    assert missing == [], f"contract freeze is missing: {missing}"
    assert "v1_token" not in text
    assert "v2_token" not in text
    assert "阶段 0–4 已合入" in text
    assert "ui.config.rollback" in text
    assert "/__ui__/api/config/history" in text
    assert "不得表现为可用。现行" in text


def test_token_observability_labels_stay_closed() -> None:
    assert _observability_route_label("/v1/__gw__/t/super-secret-token/chat") == "token_v1"
    assert _observability_route_label("/v2/__gw__/t/super-secret-token/proxy") == "token_v2"
    assert "super-secret-token" not in _observability_route_label(
        "/v1/__gw__/t/super-secret-token/chat"
    )


def test_legacy_key_fingerprint_exception_is_sha256_prefix() -> None:
    """The freeze keeps the existing key-audit fingerprint; later PRs must not widen it."""
    sample = "gateway-key-example"
    expected = hashlib.sha256(sample.encode("utf-8")).hexdigest()[:16]
    source = Path(register_ui_routes.__code__.co_filename).read_text(encoding="utf-8")
    assert "hashlib.sha256(value.encode(\"utf-8\")).hexdigest()[:16]" in source
    assert expected == hashlib.sha256(sample.encode("utf-8")).hexdigest()[:16]
