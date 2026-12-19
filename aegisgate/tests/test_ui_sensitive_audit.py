"""Stage-0 sensitive display, token compatibility, and control-plane audit."""

from __future__ import annotations

from pathlib import Path

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from aegisgate.core import gateway_ui_config, gateway_ui_routes, hot_reload
from aegisgate.core.gateway import _observability_route_label
from aegisgate.core.ui_safe_values import safe_ui_url
from aegisgate.util.safe_logging import safe_path_for_log


def test_safe_path_redacts_raw_tokens() -> None:
    secret = "superSecretTokenValue"
    assert secret not in safe_path_for_log(f"/v1/__gw__/t/{secret}/chat/completions")
    assert "token_v1" in safe_path_for_log(f"/v1/__gw__/t/{secret}/chat/completions")
    assert secret not in safe_path_for_log(f"/v2/__gw__/t/{secret}__pass/proxy")
    assert "token_v2" in safe_path_for_log(f"/v2/__gw__/t/{secret}/proxy")
    assert secret not in safe_path_for_log(f"/__ui__/api/tokens/{secret}")
    assert "{token_compat}" in safe_path_for_log(f"/__ui__/api/tokens/{secret}")
    assert safe_path_for_log("/__ui__/api/tokens/probe") == "/__ui__/api/tokens/probe"


def test_observability_labels_remain_closed() -> None:
    assert _observability_route_label("/v1/__gw__/t/abc/chat") == "token_v1"
    assert _observability_route_label("/v2/__gw__/t/abc/proxy") == "token_v2"


def test_safe_ui_url_strips_userinfo_and_query_values() -> None:
    masked = safe_ui_url("https://user:pass@example.com/v1?api_key=secret&mode=fast")
    assert "user" not in masked
    assert "pass" not in masked
    assert "secret" not in masked
    assert "example.com" in masked


@pytest.fixture()
def client(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    env_path = tmp_path / ".env"
    env_path.write_text(
        "AEGIS_LOG_LEVEL=info\n"
        "AEGIS_UPSTREAM_BASE_URL=https://user:pass@upstream.example/v1?api_key=sekrit\n",
        encoding="utf-8",
    )
    tokens_path = tmp_path / "gw_tokens.json"
    tokens_path.write_text('{"tokens":{}}', encoding="utf-8")
    monkeypatch.setattr(gateway_ui_config, "_ENV_PATH", env_path)
    monkeypatch.setattr(gateway_ui_config.settings, "upstream_base_url",
                        "https://user:pass@upstream.example/v1?api_key=sekrit", raising=False)
    monkeypatch.setattr(gateway_ui_routes.settings, "gw_tokens_path", str(tokens_path), raising=False)
    from aegisgate.config.settings import settings as runtime_settings
    from aegisgate.core import gw_tokens

    monkeypatch.setattr(runtime_settings, "gw_tokens_path", str(tokens_path), raising=False)
    gw_tokens.load(replace=True)
    monkeypatch.setattr(
        hot_reload,
        "reload_settings",
        lambda: hot_reload.ReloadSettingsResult(True, {"settings": "ok"}),
    )
    audits: list[dict] = []
    monkeypatch.setattr(gateway_ui_routes, "write_audit", lambda payload: audits.append(payload))
    monkeypatch.setattr(
        "aegisgate.core.ui_control_audit.write_audit",
        lambda payload: audits.append(payload),
    )
    app = FastAPI()
    gateway_ui_routes.register_ui_routes(app)
    with TestClient(app) as test_client:
        test_client.env_path = env_path  # type: ignore[attr-defined]
        test_client.audits = audits  # type: ignore[attr-defined]
        yield test_client


def test_config_payload_masks_credential_urls(client: TestClient) -> None:
    payload = client.get("/__ui__/api/config").json()
    item = next(entry for entry in payload["items"] if entry["field"] == "upstream_base_url")
    dumped = str(item)
    assert "sekrit" not in dumped
    assert "pass" not in dumped
    assert item["value_masked"] is True
    bootstrap = client.get("/__ui__/api/bootstrap").json()
    assert "sekrit" not in str(bootstrap)
    assert "pass@" not in str(bootstrap)


def test_saving_other_fields_does_not_write_masked_url(client: TestClient) -> None:
    before = client.env_path.read_text(encoding="utf-8")
    response = client.post(
        "/__ui__/api/config", json={"values": {"log_level": "debug"}}
    )
    assert response.status_code == 200
    after = client.env_path.read_text(encoding="utf-8")
    assert "user:pass@" in after
    assert "api_key=sekrit" in after
    assert "AEGIS_LOG_LEVEL=debug" in after
    assert "***" not in after
    assert before.split("AEGIS_UPSTREAM_BASE_URL=", 1)[1] in after


def test_submitting_masked_url_does_not_overwrite_secret(client: TestClient) -> None:
    item = next(
        entry
        for entry in client.get("/__ui__/api/config").json()["items"]
        if entry["field"] == "upstream_base_url"
    )
    response = client.post(
        "/__ui__/api/config",
        json={"values": {"upstream_base_url": item["value"]}},
    )
    assert response.status_code == 200
    text = client.env_path.read_text(encoding="utf-8")
    assert "api_key=sekrit" in text
    assert "***" not in text


def test_token_body_update_and_delete_stay_under_ui_api(client: TestClient) -> None:
    created = client.post(
        "/__ui__/api/tokens",
        json={"upstream_base": "http://127.0.0.1:9/v1"},
    )
    assert created.status_code in {200, 201}
    token = created.json()["token"]
    updated = client.patch(
        "/__ui__/api/tokens",
        json={"token": token, "upstream_base": "http://127.0.0.1:9/v1"},
    )
    assert updated.status_code == 200
    deleted = client.request(
        "DELETE",
        "/__ui__/api/tokens",
        json={"token": token},
    )
    assert deleted.status_code == 200
    events = [item.get("event") for item in client.audits]
    assert "ui.token.create" in events
    assert "ui.token.update" in events
    assert "ui.token.delete" in events
    dumped = str(client.audits)
    assert token not in dumped

    created_legacy = client.post(
        "/__ui__/api/tokens",
        json={"upstream_base": "http://127.0.0.1:9/v1"},
    )
    legacy_token = created_legacy.json()["token"]
    legacy_updated = client.patch(
        f"/__ui__/api/tokens/{legacy_token}",
        json={"upstream_base": "http://127.0.0.1:9/v1"},
    )
    assert legacy_updated.status_code == 200
    legacy_deleted = client.delete(f"/__ui__/api/tokens/{legacy_token}")
    assert legacy_deleted.status_code == 200
    dumped_legacy = str(client.audits)
    assert legacy_token not in dumped_legacy
    assert any("{token_compat}" in str(item.get("route") or "") for item in client.audits)


def test_empty_url_keeps_secret_and_clear_removes_it(client: TestClient) -> None:
    kept = client.post(
        "/__ui__/api/config", json={"values": {"upstream_base_url": ""}}
    )
    assert kept.status_code == 200
    assert "api_key=sekrit" in client.env_path.read_text(encoding="utf-8")
    cleared = client.post(
        "/__ui__/api/config",
        json={"values": {"upstream_base_url": {"clear": True}}},
    )
    assert cleared.status_code == 200
    text = client.env_path.read_text(encoding="utf-8")
    assert "api_key=sekrit" not in text
    assert "AEGIS_UPSTREAM_BASE_URL=" in text


def test_audit_query_redacts_token_route_and_maps_legacy_event(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from aegisgate.core.audit_query import AuditFilter, query_log

    audit_path = tmp_path / "audit.jsonl"
    secret = "legacyRawTokenValue"
    audit_path.write_text(
        '{"event":"config_updated","route":"/__ui__/api/tokens/'
        + secret
        + '"}\n',
        encoding="utf-8",
    )
    result = query_log(audit_path, AuditFilter(event="ui.config."))
    assert result.items
    dumped = str(result.items)
    assert secret not in dumped
    assert result.items[0]["canonical_event"] == "ui.config.update"
    assert "{token_compat}" in str(result.items[0]["route"])


def test_stats_clear_is_audited(client: TestClient) -> None:
    response = client.delete("/__ui__/api/stats")
    assert response.status_code == 200
    assert any(item.get("event") == "ui.stats.clear" for item in client.audits)
