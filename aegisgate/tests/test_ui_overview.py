"""Overview and /ready share one runtime snapshot and stay free of secrets."""

from __future__ import annotations

from fastapi import FastAPI
from fastapi.testclient import TestClient

from aegisgate.config.settings import settings
from aegisgate.core import gateway, gateway_keys, gateway_ui_routes
from aegisgate.core.runtime_status import collect_readiness_snapshot, overview_from_snapshot

_FAKE_GATEWAY_KEY = "fake-ui-overview-key"
_USER_AGENT = "overview-test"


def test_ready_starting_keeps_legacy_probe_body() -> None:
    snapshot = collect_readiness_snapshot(ready=False, hot_reloader=None)
    body = {
        key: value
        for key, value in snapshot.items()
        if key not in {"http_status", "snapshot_id"}
    }
    assert body["status"] == "starting"
    assert "checks" not in body
    assert "degraded_checks" not in body
    assert "audit" not in body


def test_overview_and_ready_share_snapshot_shape() -> None:
    snapshot = collect_readiness_snapshot(ready=True, hot_reloader=None)
    overview = overview_from_snapshot(snapshot)
    assert overview["snapshot_id"] == snapshot["snapshot_id"]
    assert overview["readiness"]["snapshot_id"] == snapshot["snapshot_id"]
    assert set(overview["readiness"]["checks"]) == set(snapshot["checks"])
    dumped = str(overview)
    assert "Authorization" not in dumped
    assert "postgres://" not in dumped


def test_overview_route_requires_ui_session(monkeypatch) -> None:
    monkeypatch.setattr(settings, "gateway_key", _FAKE_GATEWAY_KEY)
    monkeypatch.setattr(gateway_keys, "_gateway_key_cached", _FAKE_GATEWAY_KEY)
    monkeypatch.setattr(settings, "local_ui_secure_cookie", False)
    app = FastAPI()
    gateway_ui_routes.register_ui_routes(app)
    app.middleware("http")(gateway.security_boundary_middleware)
    with TestClient(app, client=("127.0.0.1", 50000)) as client:
        denied = client.get("/__ui__/api/overview", headers={"user-agent": _USER_AGENT})
        assert denied.status_code in {303, 401}
        login = client.post(
            "/__ui__/api/login",
            json={"password": _FAKE_GATEWAY_KEY},
            headers={"user-agent": _USER_AGENT},
        )
        assert login.status_code == 200, login.text
        response = client.get("/__ui__/api/overview", headers={"user-agent": _USER_AGENT})
        assert response.status_code == 200
        body = response.json()
        assert "health" in body
        assert "readiness" in body
        assert "config_state" in body
        assert "rule_state" in body
        assert "token" not in str(body).lower() or "token" not in body


def test_overview_frontend_reads_runtime_endpoint() -> None:
    from pathlib import Path

    source = (Path(__file__).resolve().parents[2] / "www" / "assets" / "overview.js").read_text(
        encoding="utf-8"
    )
    html = (Path(__file__).resolve().parents[2] / "www" / "index.html").read_text(
        encoding="utf-8"
    )
    assert "/__ui__/api/overview" in source
    assert "overview-runtime" in html
    assert "overview-alerts" in html
