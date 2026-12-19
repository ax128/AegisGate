"""The V2 response guard must consume the shared security-rules document."""

from __future__ import annotations

from pathlib import Path

import yaml

from aegisgate.adapters.v2_proxy import router as v2_router
from aegisgate.config.security_rules import _DEFAULT_RULES


_REPO_ROOT = Path(__file__).resolve().parents[2]
_RULE_FILE = _REPO_ROOT / "aegisgate" / "policies" / "rules" / "security_filters.yaml"


def test_sanitizer_command_patterns_have_one_shipped_definition() -> None:
    shipped = yaml.safe_load(_RULE_FILE.read_text(encoding="utf-8"))
    shipped_patterns = {
        item["id"]: item["regex"]
        for item in shipped["sanitizer"]["command_patterns"]
        if isinstance(item, dict) and str(item.get("id", "")).startswith("web_")
    }
    default_patterns = {
        item["id"]: item["regex"]
        for item in _DEFAULT_RULES["sanitizer"]["command_patterns"]
        if isinstance(item, dict) and str(item.get("id", "")).startswith("web_")
    }
    assert shipped_patterns == default_patterns


def test_v2_dangerous_patterns_are_loaded_from_security_rules(monkeypatch) -> None:
    custom_rules = {
        "sanitizer": {
            "command_patterns": [{"id": "operator_rule", "regex": r"\boperator-only\b"}]
        }
    }
    monkeypatch.setattr(v2_router, "load_security_rules", lambda: custom_rules)
    v2_router._v2_dangerous_command_patterns.cache_clear()
    try:
        assert [rule_id for rule_id, _ in v2_router._v2_dangerous_command_patterns()] == [
            "operator_rule"
        ]
    finally:
        v2_router._v2_dangerous_command_patterns.cache_clear()


def test_v2_response_guard_policy_is_configurable(monkeypatch) -> None:
    custom_rules = {
        "sanitizer": {
            "command_patterns": [
                {"id": "operator_xss", "regex": r"<custom-script>"},
                {"id": "operator_protocol", "regex": r"protocol-danger"},
            ]
        },
        "v2_response_guard": {
            "xss_rule_id_hints": ["xss"],
            "xss_high_confidence_patterns": [
                {"id": "custom_xss", "regex": r"<custom-script>"}
            ],
            "obvious_only_rule_ids": ["operator_protocol"],
        },
    }
    monkeypatch.setattr(v2_router, "load_security_rules", lambda: custom_rules)
    monkeypatch.setattr(v2_router.settings, "v2_response_filter_obvious_only", False)
    for name in (
        "_v2_dangerous_command_patterns",
        "_v2_response_guard_rules",
        "_v2_xss_high_confidence_patterns",
    ):
        getattr(v2_router, name).cache_clear()
    try:
        assert v2_router._detect_dangerous_commands("<custom-script>") == ["operator_xss"]
        assert v2_router._detect_dangerous_commands("protocol-danger") == ["operator_protocol"]
        monkeypatch.setattr(v2_router.settings, "v2_response_filter_obvious_only", True)
        assert v2_router._detect_dangerous_commands("<custom-script>") == []
        assert v2_router._detect_dangerous_commands("protocol-danger") == ["operator_protocol"]
    finally:
        for name in (
            "_v2_dangerous_command_patterns",
            "_v2_response_guard_rules",
            "_v2_xss_high_confidence_patterns",
        ):
            getattr(v2_router, name).cache_clear()
