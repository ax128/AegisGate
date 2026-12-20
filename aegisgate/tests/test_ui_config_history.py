"""Config history stores safe summaries and rollback keeps the current file on failure."""

from __future__ import annotations

from pathlib import Path

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from aegisgate.core import gateway_ui_config, gateway_ui_routes, hot_reload
from aegisgate.core.ui_etag import etag_for_file


@pytest.fixture()
def client(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setenv("AEGIS_CONFIG_DIR", str(tmp_path))
    monkeypatch.chdir(tmp_path)
    env_path = tmp_path / ".env"
    env_path.write_text("AEGIS_LOG_LEVEL=info\n", encoding="utf-8")
    monkeypatch.setattr(gateway_ui_config, "_ENV_PATH", env_path)
    monkeypatch.setattr(
        hot_reload,
        "reload_settings",
        lambda: hot_reload.ReloadSettingsResult(True, {"settings": "ok"}),
    )
    monkeypatch.setattr(gateway_ui_routes, "write_audit", lambda payload: None)
    monkeypatch.setattr(
        "aegisgate.core.ui_control_audit.write_audit", lambda payload: None
    )
    app = FastAPI()
    gateway_ui_routes.register_ui_routes(app)
    with TestClient(app) as test_client:
        test_client.env_path = env_path  # type: ignore[attr-defined]
        yield test_client


def test_history_omits_secret_values(client: TestClient) -> None:
    saved = client.post(
        "/__ui__/api/config",
        json={"values": {"request_hmac_secret": "super-secret-hmac"}},
    )
    assert saved.status_code == 200
    history = client.get("/__ui__/api/config/history")
    assert history.status_code == 200
    dumped = history.text
    assert "super-secret-hmac" not in dumped
    items = history.json()["items"]
    assert items
    assert items[0]["fields"][0]["field"] == "request_hmac_secret"
    assert "sha256" not in dumped


def test_rollback_restores_previous_bytes(client: TestClient) -> None:
    first = client.post("/__ui__/api/config", json={"values": {"log_level": "debug"}})
    assert first.status_code == 200
    second = client.post("/__ui__/api/config", json={"values": {"log_level": "warning"}})
    assert second.status_code == 200
    version = client.get("/__ui__/api/config/history").json()["items"][0]["version"]
    etag = etag_for_file(client.env_path)
    rolled = client.post(
        "/__ui__/api/config/rollback",
        json={"version": version},
        headers={"If-Match": etag},
    )
    assert rolled.status_code == 200, rolled.text
    assert "AEGIS_LOG_LEVEL=debug" in client.env_path.read_text(encoding="utf-8")
    assert rolled.json()["status"] == "applied"
    assert rolled.json()["transaction_id"].startswith("ui-rollback-")


def test_history_key_persists_under_config_dir(client: TestClient, tmp_path: Path) -> None:
    client.post("/__ui__/api/config", json={"values": {"log_level": "debug"}})
    key_path = tmp_path / ".ui_keys" / "config_history.key"
    assert key_path.is_file()
    assert oct(key_path.stat().st_mode & 0o777) == "0o600"
    history = client.get("/__ui__/api/config/history")
    assert "config_history.key" not in history.text


def test_rollback_restart_field_reports_pending_restart(client: TestClient) -> None:
    first = client.post("/__ui__/api/config", json={"values": {"security_level": "high"}})
    assert first.status_code == 200
    version = client.get("/__ui__/api/config/history").json()["items"][0]["version"]
    etag = etag_for_file(client.env_path)
    rolled = client.post(
        "/__ui__/api/config/rollback",
        json={"version": version},
        headers={"If-Match": etag},
    )
    assert rolled.status_code == 200, rolled.text
    assert rolled.json()["status"] == "pending_restart"
    assert "security_level" in rolled.json()["restart_required"]
    assert rolled.json()["commit_state"] == "disk_committed"


def test_rollback_requires_if_match(client: TestClient) -> None:
    client.post("/__ui__/api/config", json={"values": {"log_level": "debug"}})
    version = client.get("/__ui__/api/config/history").json()["items"][0]["version"]
    response = client.post("/__ui__/api/config/rollback", json={"version": version})
    assert response.status_code == 409
