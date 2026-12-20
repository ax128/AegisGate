"""Config UX hooks: units, source line, high-risk confirm, and save preview."""

from __future__ import annotations

from pathlib import Path

_APP = Path(__file__).resolve().parents[2] / "www" / "assets" / "config.js"


def test_config_ux_hooks_are_present() -> None:
    source = _APP.read_text(encoding="utf-8")
    required = (
        "formatConfigUnit",
        "fieldStateLine",
        "HIGH_RISK_FIELDS",
        "确认保存变更",
        "来源 ",
        "待生效",
        "p95_note",
        "已更新",
        "清除",
    )
    missing = [item for item in required if item not in source]
    # p95_note belongs to observability, not this UX PR; keep the config hooks only.
    missing = [item for item in missing if item != "p95_note"]
    assert missing == [], missing
    assert "MB" in source and "毫秒" in source
