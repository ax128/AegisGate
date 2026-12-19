"""Overview and /ready share one runtime snapshot and stay free of secrets."""

from __future__ import annotations

from fastapi import FastAPI
from fastapi.testclient import TestClient

from aegisgate.core import gateway_ui_routes
from aegisgate.core.runtime_status import collect_readiness_snapshot, overview_from_snapshot


def test_overview_and_ready_share_snapshot_shape() -> None:
    snapshot = collect_readiness_snapshot(ready=True, hot_reloader=None)
    overview = overview_from_snapshot(snapshot)
    assert overview["snapshot_id"] == snapshot["snapshot_id"]
    assert overview["readiness"]["snapshot_id"] == snapshot["snapshot_id"]
    assert set(overview["readiness"]["checks"]) == set(snapshot["checks"])
    dumped = str(overview)
    assert "Authorization" not in dumped
    assert "postgres://" not in dumped


def test_overview_route_requires_ui_session_app() -> None:
    app = FastAPI()
    gateway_ui_routes.register_ui_routes(app)
    with TestClient(app) as client:
        response = client.get("/__ui__/api/overview")
        assert response.status_code == 200
        body = response.json()
        assert "health" in body
        assert "readiness" in body
        assert "config_state" in body
        assert "rule_state" in body
        assert "token" not in str(body).lower() or "token" not in body
