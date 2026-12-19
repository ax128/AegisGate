"""Architecture boundary and dependency-injection pilot checks."""

from __future__ import annotations

from aegisgate.core.process_identity import process_identity_payload
from aegisgate.filters.restoration import RestorationFilter
from scripts.check_architecture_boundaries import find_violations


def test_documented_package_boundaries_have_no_forbidden_imports() -> None:
    assert find_violations() == []


def test_health_identity_declares_the_single_process_contract() -> None:
    assert process_identity_payload()["deployment_mode"] == "single_process"


def test_restoration_filter_accepts_a_rules_provider() -> None:
    rules = {
        "restoration": {
            "placeholder_regex": r"\[CUSTOM\]",
            "restore_policy": {"restore_ttl_seconds": 17},
        },
        "action_map": {"restoration": {"suspicious_context": "block"}},
    }

    restoration = RestorationFilter(object(), rules_loader=lambda: rules)  # type: ignore[arg-type]

    assert restoration._placeholder_re.fullmatch("[CUSTOM]")
    assert restoration._restore_ttl_seconds == 17
    assert restoration._action_map["suspicious_context"] == "block"
