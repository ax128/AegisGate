"""Frontend split keeps shared helpers and stage-0 hooks available."""

from __future__ import annotations

from pathlib import Path

_WWW = Path(__file__).resolve().parents[2] / "www"
_MODULES = (
    "app.js",
    "config.js",
    "overview.js",
    "observability.js",
    "rules.js",
    "resources.js",
    "audit.js",
    "boot.js",
)


def _combined() -> str:
    assets = _WWW / "assets"
    return "\n".join((assets / name).read_text(encoding="utf-8") for name in _MODULES)


def test_index_loads_split_modules_in_order() -> None:
    html = (_WWW / "index.html").read_text(encoding="utf-8")
    positions = [html.index(f"/__ui__/assets/{name}") for name in _MODULES]
    assert positions == sorted(positions)
    assert html.index("/__ui__/assets/ui-kit.js") < positions[0]


def test_shared_helpers_stay_in_app_js() -> None:
    app = (_WWW / "assets" / "app.js").read_text(encoding="utf-8")
    for name in ("function fetchJson", "function escapeHtml", "x-aegis-ui-csrf", "If-Match"):
        assert name in app


def test_split_modules_keep_stage0_and_csp_hooks() -> None:
    combined = _combined()
    for name in (
        "dirtyFields.has(item.field)",
        "source_conflict",
        "value_masked",
        "function saveSection",
        "function loadTokens",
        "function bootLazyPanels",
    ):
        assert name in combined
    css = (_WWW / "assets" / "app.css").read_text(encoding="utf-8")
    assert "prefers-reduced-motion" in css
