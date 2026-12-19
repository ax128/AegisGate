"""Stage-0 console smoke: login, CSRF, save, conflicts, masks, restart, logout.

This repository has no browser runner in CI. The smoke follows the same HTTP
sequence the console uses, then asserts the front-end hooks that drive that
sequence. That is the established substitute used by the other UI tests.
"""

from __future__ import annotations

from pathlib import Path

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from aegisgate.config.settings import settings
from aegisgate.core import gateway, gateway_keys, gateway_ui_config, gateway_ui_routes, hot_reload

_FAKE_GATEWAY_KEY = "fake-ui-stage0-smoke-key"
_USER_AGENT = "stage0-smoke"
_WWW = Path(__file__).resolve().parents[2] / "www" / "assets"


def _ui_app() -> FastAPI:
    app = FastAPI()
    gateway_ui_routes.register_ui_routes(app)
    app.middleware("http")(gateway.security_boundary_middleware)
    return app


@pytest.fixture()
def client(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    env_path = tmp_path / ".env"
    env_path.write_text(
        "AEGIS_LOG_LEVEL=info\n"
        "AEGIS_UPSTREAM_BASE_URL=https://user:pass@upstream.example/v1?api_key=sekrit\n",
        encoding="utf-8",
    )
    monkeypatch.setattr(settings, "gateway_key", _FAKE_GATEWAY_KEY)
    monkeypatch.setattr(gateway_keys, "_gateway_key_cached", _FAKE_GATEWAY_KEY)
    monkeypatch.setattr(settings, "local_ui_secure_cookie", False)
    monkeypatch.setattr(gateway_ui_config, "_ENV_PATH", env_path)
    monkeypatch.setattr(
        gateway_ui_config.settings,
        "upstream_base_url",
        "https://user:pass@upstream.example/v1?api_key=sekrit",
        raising=False,
    )
    monkeypatch.setattr(
        hot_reload,
        "reload_settings",
        lambda: hot_reload.ReloadSettingsResult(True, {"settings": "ok"}),
    )
    monkeypatch.setattr(gateway_ui_routes, "write_audit", lambda payload: None)
    monkeypatch.setattr(
        gateway,
        "_UI_LOGIN_RATE_LIMITER",
        gateway._AdminRateLimiter(max_per_minute=20),
    )
    with TestClient(_ui_app(), client=("127.0.0.1", 50000)) as test_client:
        test_client.env_path = env_path  # type: ignore[attr-defined]
        yield test_client


def _login(client: TestClient) -> str:
    response = client.post(
        "/__ui__/api/login",
        json={"password": _FAKE_GATEWAY_KEY},
        headers={"user-agent": _USER_AGENT},
    )
    assert response.status_code == 200, response.text
    bootstrap = client.get("/__ui__/api/bootstrap", headers={"user-agent": _USER_AGENT})
    assert bootstrap.status_code == 200, bootstrap.text
    csrf = bootstrap.json()["ui"]["csrf_token"]
    assert csrf
    return csrf


def test_stage0_console_smoke_login_save_conflict_mask_restart_logout(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    unauth = client.get("/__ui__/api/config")
    assert unauth.status_code in {303, 401}

    csrf = _login(client)
    headers = {"user-agent": _USER_AGENT, "x-aegis-ui-csrf": csrf}

    missing_csrf = client.post(
        "/__ui__/api/config",
        json={"values": {"log_level": "debug"}},
        headers={"user-agent": _USER_AGENT},
    )
    assert missing_csrf.status_code == 403
    assert missing_csrf.json()["error"] == "ui_csrf_invalid"

    config = client.get("/__ui__/api/config", headers={"user-agent": _USER_AGENT})
    assert config.status_code == 200
    etag = config.headers["etag"]
    upstream = next(
        item for item in config.json()["items"] if item["field"] == "upstream_base_url"
    )
    assert "sekrit" not in str(upstream)
    assert upstream.get("value_masked") is True
    assert config.json()["env_path"] == str(client.env_path)
    assert config.json()["config_dir"] == str(client.env_path.parent)

    saved = client.post(
        "/__ui__/api/config",
        json={"values": {"log_level": "debug"}},
        headers={**headers, "If-Match": etag},
    )
    assert saved.status_code == 200, saved.text
    assert saved.json()["ok"] is True
    assert "AEGIS_LOG_LEVEL=debug" in client.env_path.read_text(encoding="utf-8")
    assert "api_key=sekrit" in client.env_path.read_text(encoding="utf-8")

    stale = client.post(
        "/__ui__/api/config",
        json={"values": {"log_level": "warning"}},
        headers={**headers, "If-Match": etag},
    )
    assert stale.status_code == 409
    assert stale.json()["error"] == "etag_mismatch"

    monkeypatch.setenv("AEGIS_PORT", "18080")
    fresh = client.get("/__ui__/api/config", headers={"user-agent": _USER_AGENT})
    conflict = client.post(
        "/__ui__/api/config",
        json={"values": {"port": 18081}},
        headers={**headers, "If-Match": fresh.headers["etag"]},
    )
    assert conflict.status_code == 409
    assert conflict.json()["status"] == "source_conflict"
    assert "AEGIS_PORT=18081" not in client.env_path.read_text(encoding="utf-8")

    keep = client.post(
        "/__ui__/api/config",
        json={"values": {"upstream_base_url": ""}},
        headers={**headers, "If-Match": fresh.headers["etag"]},
    )
    assert keep.status_code == 200, keep.text
    assert "api_key=sekrit" in client.env_path.read_text(encoding="utf-8")

    cleared = client.post(
        "/__ui__/api/config",
        json={"values": {"upstream_base_url": {"clear": True}}},
        headers={**headers, "If-Match": keep.headers["etag"]},
    )
    assert cleared.status_code == 200, cleared.text
    assert "api_key=sekrit" not in client.env_path.read_text(encoding="utf-8")

    after_clear = client.get("/__ui__/api/config", headers={"user-agent": _USER_AGENT})
    restart = client.post(
        "/__ui__/api/config",
        json={"values": {"security_level": "high"}},
        headers={**headers, "If-Match": after_clear.headers["etag"]},
    )
    assert restart.status_code == 200, restart.text
    assert "security_level" in restart.json()["restart_required"]
    assert restart.json()["status"] == "pending_restart"

    logout = client.post("/__ui__/api/logout", headers=headers)
    assert logout.status_code == 200
    after = client.get("/__ui__/api/config", headers={"user-agent": _USER_AGENT})
    assert after.status_code in {303, 401}


def test_stage0_frontend_hooks_cover_smoke_path() -> None:
    source = "\n".join((_WWW / name).read_text(encoding="utf-8") for name in ("app.js", "config.js", "overview.js", "boot.js"))
    required = (
        "dirtyFields.has(item.field)",
        "source_conflict",
        "value_masked",
        "pending_restart",
        "blocked_by_environment",
        "/__ui__/api/config",
        "x-aegis-ui-csrf",
        "config-dir-note",
        "clearUrl",
        "transaction_id",
        "degraded",
    )
    missing = [item for item in required if item not in source]
    assert missing == [], missing
