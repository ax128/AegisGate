"""Startup-only configuration contract tests."""

from aegisgate.core.gateway_ui_config import _restart_required_fields
from aegisgate.core.hot_reload import _IMMUTABLE_FIELDS


def test_startup_only_topology_and_paths_are_pinned() -> None:
    expected = {
        "enable_v2_proxy",
        "enable_relay_endpoint",
        "enable_mapping_prune_task",
        "enable_builtin_compat_tokens",
        "docker_upstreams",
        "enable_local_port_routing",
        "compat_model_map_path",
        "gw_tokens_path",
        "gw_forwards_path",
        "security_rules_path",
    }
    assert expected <= _IMMUTABLE_FIELDS


def test_ui_restart_badge_reads_the_runtime_contract() -> None:
    assert _restart_required_fields() == frozenset(_IMMUTABLE_FIELDS)
