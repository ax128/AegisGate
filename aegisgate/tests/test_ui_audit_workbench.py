"""Audit workbench: request_id list filter, facets, and timeline."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from aegisgate.core import gateway_ui_routes


@pytest.fixture()
def client(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    audit_path = tmp_path / "audit.jsonl"
    rows = [
        {"ts": "2026-08-01T00:00:00+00:00", "control_request_id": "ui-ctrl-1", "event": "ui.config.update", "route": "/__ui__/api/config"},
        {"ts": "2026-08-01T00:01:00+00:00", "request_id": "req-2", "event": "request", "route": "/v1/chat/completions"},
        {"ts": "2026-08-01T00:02:00+00:00", "request_id": "req-1", "event": "response", "route": "/v1/chat/completions"},
    ]
    audit_path.write_text("".join(json.dumps(row) + "\n" for row in rows), encoding="utf-8")
    monkeypatch.setattr(gateway_ui_routes.settings, "audit_log_path", str(audit_path), raising=False)
    app = FastAPI()
    gateway_ui_routes.register_ui_routes(app)
    with TestClient(app) as test_client:
        yield test_client


def test_list_filters_by_request_id_and_event_prefix(client: TestClient) -> None:
    by_id = client.get("/__ui__/api/audit?request_id=req-1")
    assert by_id.status_code == 200
    ids = {item["request_id"] for item in by_id.json()["items"]}
    assert ids == {"req-1"}
    by_event = client.get("/__ui__/api/audit?event=ui.config.")
    assert {item["event"] for item in by_event.json()["items"]} == {"ui.config.update"}


def test_facets_and_timeline_are_bounded(client: TestClient) -> None:
    facets = client.get("/__ui__/api/audit/facets")
    assert facets.status_code == 200
    assert facets.json()["timezone"] == "UTC"
    assert len(facets.json()["events"]) <= 20
    timeline = client.get("/__ui__/api/audit/timeline/req-1")
    assert timeline.status_code == 200
    kinds = {item["kind"] for item in timeline.json()["items"]}
    assert "business" in kinds
    control = client.get("/__ui__/api/audit/timeline/ui-ctrl-1")
    assert control.status_code == 200
    assert {item["kind"] for item in control.json()["items"]} == {"control"}


def test_frontend_exposes_event_and_request_id_filters() -> None:
    html = (Path(__file__).resolve().parents[2] / "www" / "index.html").read_text(encoding="utf-8")
    js = (Path(__file__).resolve().parents[2] / "www" / "assets" / "audit.js").read_text(encoding="utf-8")
    assert 'id="audit-event"' in html
    assert 'id="audit-request-id"' in html
    assert "request_id" in js
    assert "确认导出审计" in js
    assert "audit-facets" in html
    assert "audit-timeline" in html
    assert "/__ui__/api/audit/facets" in js
    assert "/__ui__/api/audit/timeline/" in js
    assert 'key === "q"' in js
