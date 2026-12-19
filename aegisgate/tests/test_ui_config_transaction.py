"""Stage-0 config transaction: source conflict, If-Match, rollback, Compose empty env."""

from __future__ import annotations

from pathlib import Path

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from aegisgate.core import gateway_ui_config, gateway_ui_routes, hot_reload
from aegisgate.core.ui_etag import etag_for_file


@pytest.fixture()
def client(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    env_path = tmp_path / ".env"
    env_path.write_text("AEGIS_LOG_LEVEL=info\n", encoding="utf-8")
    monkeypatch.setattr(gateway_ui_config, "_ENV_PATH", env_path)
    monkeypatch.setattr(
        hot_reload,
        "reload_settings",
        lambda: hot_reload.ReloadSettingsResult(True, {"settings": "ok"}),
    )
    audits: list[dict] = []
    monkeypatch.setattr(gateway_ui_routes, "write_audit", lambda payload: audits.append(payload))
    app = FastAPI()
    gateway_ui_routes.register_ui_routes(app)
    with TestClient(app) as test_client:
        test_client.env_path = env_path  # type: ignore[attr-defined]
        test_client.audits = audits  # type: ignore[attr-defined]
        yield test_client


def test_unknown_boolean_returns_invalid_boolean(client: TestClient) -> None:
    before = client.env_path.read_bytes()
    response = client.post(
        "/__ui__/api/config", json={"values": {"enable_redaction": "maybe"}}
    )
    assert response.status_code == 400
    body = response.json()
    assert body["ok"] is False
    assert body["status"] == "rejected"
    assert body["commit_state"] == "none"
    assert body["error"] == "invalid_boolean"
    assert client.env_path.read_bytes() == before


def test_apply_requires_concrete_if_match(client: TestClient) -> None:
    response = client.post(
        "/__ui__/api/config/apply", json={"values": {"log_level": "debug"}}
    )
    assert response.status_code == 409
    assert response.json()["error"] == "if_match_required"
    assert "AEGIS_LOG_LEVEL=info" in client.env_path.read_text(encoding="utf-8")


def test_validate_does_not_write(client: TestClient) -> None:
    etag = client.get("/__ui__/api/config").headers["etag"]
    before = client.env_path.read_bytes()
    response = client.post(
        "/__ui__/api/config/validate",
        json={"values": {"log_level": "debug"}},
        headers={"If-Match": etag},
    )
    assert response.status_code == 200
    assert response.json()["commit_state"] == "none"
    assert client.env_path.read_bytes() == before


def test_source_conflict_does_not_write(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("AEGIS_LOG_LEVEL", "warning")
    etag = client.get("/__ui__/api/config").headers["etag"]
    before = client.env_path.read_bytes()
    response = client.post(
        "/__ui__/api/config",
        json={"values": {"log_level": "debug"}},
        headers={"If-Match": etag},
    )
    assert response.status_code == 409
    body = response.json()
    assert body["status"] == "source_conflict"
    assert body["commit_state"] == "none"
    assert "log_level" in body["blocked_by_environment"]
    assert client.env_path.read_bytes() == before


def test_uninjected_field_saves_when_other_keys_are_in_process_env(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("AEGIS_UPSTREAM_BASE_URL", "")
    monkeypatch.setenv("AEGIS_DOCKER_UPSTREAMS", "")
    response = client.post(
        "/__ui__/api/config", json={"values": {"log_level": "debug"}}
    )
    assert response.status_code == 200
    body = response.json()
    assert body["ok"] is True
    assert body["status"] in {"applied", "pending_restart"}
    assert "AEGIS_LOG_LEVEL=debug" in client.env_path.read_text(encoding="utf-8")


def test_legacy_config_post_still_allows_missing_if_match(client: TestClient) -> None:
    response = client.post(
        "/__ui__/api/config", json={"values": {"log_level": "debug"}}
    )
    assert response.status_code == 200
    assert response.json()["ok"] is True


def test_reload_failure_restores_original_bytes(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    original = client.env_path.read_bytes()
    calls = {"n": 0}

    def _failing_then_restore():
        calls["n"] += 1
        if calls["n"] == 1:
            return hot_reload.ReloadSettingsResult(
                False, {"settings": "ok"}, error="boom"
            )
        return hot_reload.ReloadSettingsResult(True, {"settings": "restored"})

    monkeypatch.setattr(hot_reload, "reload_settings", _failing_then_restore)
    response = client.post(
        "/__ui__/api/config", json={"values": {"log_level": "debug"}}
    )
    assert response.status_code in {409, 500, 503}
    body = response.json()
    assert body["ok"] is False
    assert body["status"] in {"rejected", "degraded"}
    if body["status"] == "rejected":
        assert client.env_path.read_bytes() == original
        assert body["commit_state"] == "none"


def test_config_payload_reports_source_and_compose_empty_override(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("AEGIS_UPSTREAM_BASE_URL", "")
    payload = client.get("/__ui__/api/config").json()
    item = next(entry for entry in payload["items"] if entry["field"] == "upstream_base_url")
    assert item["source"] == "process_env"
    assert item["blocked_by_environment"] is True
    assert payload["env_path"] == str(client.env_path)
    assert payload["config_dir"] == str(client.env_path.parent)


def test_apply_success_reports_truth_table_fields(client: TestClient) -> None:
    etag = etag_for_file(client.env_path)
    response = client.post(
        "/__ui__/api/config/apply",
        json={"values": {"log_level": "debug"}},
        headers={"If-Match": etag},
    )
    assert response.status_code == 200
    body = response.json()
    assert body["ok"] is True
    assert body["status"] == "applied"
    assert body["commit_state"] == "disk_and_runtime_committed"
    assert body["transaction_id"].startswith("ui-config-")
    assert any(item.get("event") == "ui.config.update" for item in client.audits)
    success = next(item for item in client.audits if item.get("event") == "ui.config.update")
    assert success.get("control_request_id", "").startswith("ui-ctrl-")
    assert "session_fingerprint" in success


def test_reload_none_is_not_treated_as_success(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    original = client.env_path.read_bytes()
    monkeypatch.setattr(hot_reload, "reload_settings", lambda: None)
    response = client.post("/__ui__/api/config", json={"values": {"log_level": "debug"}})
    assert response.status_code in {409, 500, 503}
    assert response.json()["ok"] is False
    assert client.env_path.read_bytes() == original


def test_leftover_transaction_backup_is_removed_on_next_apply(client: TestClient) -> None:
    leftover = client.env_path.with_name(client.env_path.name + ".txn-backup")
    leftover.write_text("stale-backup\n", encoding="utf-8")
    response = client.post("/__ui__/api/config", json={"values": {"log_level": "debug"}})
    assert response.status_code == 200
    assert not leftover.exists()


def test_failed_apply_is_audited(client: TestClient, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("AEGIS_LOG_LEVEL", "warning")
    response = client.post(
        "/__ui__/api/config", json={"values": {"log_level": "debug"}}
    )
    assert response.status_code == 409
    failed = [item for item in client.audits if item.get("event") == "ui.config.update"]
    assert failed
    assert failed[-1]["result"] == "source_conflict"
    assert failed[-1]["control_request_id"].startswith("ui-ctrl-")
