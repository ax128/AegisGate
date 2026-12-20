"""Low-cardinality stats: closed enums, legacy totals, and window contracts."""

from __future__ import annotations

from pathlib import Path

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from aegisgate.core import stats as stats_mod
from aegisgate.core.gateway import _observability_route_label
from aegisgate.core.stats import StatsCollector, route_group_for_label


@pytest.fixture()
def collector(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> StatsCollector:
    persist = tmp_path / "stats.json"
    monkeypatch.setattr(stats_mod, "_STATS_FILE", persist)
    monkeypatch.setattr(stats_mod, "_STATS_FALLBACK", tmp_path / "stats-fallback.json")
    item = StatsCollector()
    item._persist_path = persist
    item._persist_atexit_registered = True
    return item


def test_legacy_snapshot_fields_remain(collector: StatsCollector) -> None:
    snap = collector.snapshot()
    assert set(snap["totals"]) >= {
        "requests",
        "redactions",
        "dangerous_replaced",
        "blocked",
        "passthrough",
    }
    assert snap["schema_version"] == 2


def test_closed_observe_rejects_high_cardinality_keys(collector: StatsCollector) -> None:
    collector.observe_closed(
        route_group="v1_chat",
        status_code=200,
        latency_seconds=0.02,
        disposition="allow",
        error_code="none",
    )
    collector.observe_closed(
        route_group="tenant-raw-value",
        status_code=200,
        latency_seconds=0.02,
    )
    closed = collector.snapshot()["closed"]
    assert closed["route_group"]["v1_chat"] == 1
    assert "tenant-raw-value" not in closed["route_group"]
    assert "request_id" not in str(closed)


def test_summary_marks_p95_as_bucket_estimate(collector: StatsCollector) -> None:
    collector.observe_closed(
        route_group="v2", status_code=503, latency_seconds=1.2, error_code="upstream_error"
    )
    summary = collector.summary("15m")
    assert summary["p95_note"] == "bucket estimate"
    assert summary["complete"] is False
    assert summary["requests"] == 1
    assert collector.summary("24h")["complete"] is True
    collector._closed_hourly["2000-01-01T00"] = collector._empty_closed()
    collector._closed_hourly["2000-01-01T00"]["requests"] = 9
    assert collector.summary("1h")["requests"] == 1
    series = collector.series("1h", "1h")
    assert all(str(item.get("hour") or "") >= "2000-01-01T00" for item in series["items"])
    assert sum(int(item.get("requests") or 0) for item in series["items"]) == 1
    assert all("disposition" in item for item in series["items"])


def test_closed_disposition_keeps_sanitize_and_review(collector: StatsCollector) -> None:
    collector.observe_closed(
        route_group="v1_chat",
        status_code=200,
        latency_seconds=0.01,
        disposition="sanitize",
    )
    collector.observe_closed(
        route_group="v1_chat",
        status_code=200,
        latency_seconds=0.01,
        disposition="review",
    )
    closed = collector.snapshot()["closed"]
    assert closed["disposition"]["sanitize"] == 1
    assert closed["disposition"]["review"] == 1


def test_token_route_labels_stay_closed() -> None:
    assert _observability_route_label("/v1/__gw__/t/secret/chat") == "token_v1"
    assert _observability_route_label("/v2/__gw__/t/secret/proxy") == "token_v2"
    assert route_group_for_label("token_v1") == "v1_generic"
    assert route_group_for_label("token_v2") == "v2"


def test_closed_disposition_crosses_middleware_task_boundary() -> None:
    import asyncio

    from aegisgate.core.stats import (
        bind_closed_disposition_scope,
        remember_closed_disposition_value,
        take_closed_disposition,
    )

    async def _run() -> str | None:
        scope: dict = {"state": {}}
        bind_closed_disposition_scope(scope)

        async def _route() -> None:
            remember_closed_disposition_value("sanitize")

        await asyncio.create_task(_route())
        return take_closed_disposition()

    assert asyncio.run(_run()) == "sanitize"


def test_closed_stats_wait_until_stream_body_finishes() -> None:
    import asyncio

    from fastapi.responses import StreamingResponse

    from aegisgate.core.gateway import _defer_closed_stats
    from aegisgate.core.stats import remember_closed_disposition_value, snapshot

    before = int(snapshot()["closed"]["requests"])

    async def _body():
        remember_closed_disposition_value("sanitize")
        yield b"ok"

    response = StreamingResponse(_body())
    wrapped = _defer_closed_stats(
        response,
        route_label="v1_chat_completions",
        started_at=0.0,
        reject_reason=None,
    )
    assert int(snapshot()["closed"]["requests"]) == before

    async def _consume() -> None:
        async for _chunk in wrapped.body_iterator:
            pass

    asyncio.run(_consume())
    closed = snapshot()["closed"]
    assert int(closed["requests"]) == before + 1
    assert int(closed["disposition"].get("sanitize") or 0) >= 1


def test_observability_api_rejects_unknown_window() -> None:
    from aegisgate.core import gateway_ui_routes

    app = FastAPI()
    gateway_ui_routes.register_ui_routes(app)
    with TestClient(app) as client:
        bad = client.get("/__ui__/api/observability/summary?window=3m")
        assert bad.status_code == 400
        ok = client.get("/__ui__/api/observability/summary?window=1h")
        assert ok.status_code == 200
        assert ok.json()["p95_note"] == "bucket estimate"
        facets = client.get("/__ui__/api/observability/facets?window=24h")
        assert facets.status_code == 200
        series = client.get("/__ui__/api/observability/timeseries?window=24h&bucket=1h")
        assert series.status_code == 200
