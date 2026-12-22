from __future__ import annotations

import json
from pathlib import Path

from aegisgate.config import settings as settings_module
from aegisgate.core import gw_tokens
from aegisgate.providers.migration import check_legacy_sources, migrate_legacy_token
from aegisgate.providers.models import ProviderProfile
from aegisgate.providers.store import ControlStore


def _provider() -> ProviderProfile:
    return ProviderProfile(
        id="provider-migration",
        name="Migrated provider",
        adapter_type="openai_compatible",
        origin="https://provider.example.test",
        path_prefix="/v1",
    )


def test_docker_upstreams_are_runtime_only(tmp_path: Path, monkeypatch) -> None:
    token_path = tmp_path / "tokens.json"
    token_path.write_text(json.dumps({"gw_tokens": {"old": {"upstream_base": "https://old/v1"}}}), encoding="utf-8")
    monkeypatch.setattr(settings_module.settings, "gw_tokens_path", str(token_path), raising=False)
    monkeypatch.setattr(settings_module.settings, "docker_upstreams", "8317:cli-proxy-api", raising=False)
    gw_tokens.load(replace=True)
    before = token_path.read_bytes()
    assert gw_tokens.inject_docker_upstreams() == 1
    assert gw_tokens.get("8317")["upstream_base"] == "http://cli-proxy-api:8317/v1"
    assert token_path.read_bytes() == before


def test_missing_forward_file_is_a_valid_no_rules_state(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setattr(settings_module.settings, "gw_tokens_path", str(tmp_path / "missing-tokens.json"), raising=False)
    monkeypatch.setattr(settings_module.settings, "gw_forwards_path", str(tmp_path / "missing-forwards.json"), raising=False)
    monkeypatch.setattr(settings_module.settings, "docker_upstreams", "", raising=False)
    report = check_legacy_sources()
    assert report.can_migrate is True
    assert report.legacy_forwards == ()
    assert next(item for item in report.checks if item.source == "gw_forwards.json").status == "absent"


def test_explicit_migration_preserves_token_and_does_not_write_legacy_file(tmp_path: Path, monkeypatch) -> None:
    token_path = tmp_path / "tokens.json"
    token_path.write_text(
        json.dumps({"tokens": {"legacy-token": {"upstream_base": "https://legacy/v1", "model_map": {"fast": "real"}}}}),
        encoding="utf-8",
    )
    monkeypatch.setattr(settings_module.settings, "gw_tokens_path", str(token_path), raising=False)
    control = ControlStore(tmp_path / "control.db")
    result = migrate_legacy_token(token="legacy-token", provider=_provider(), control_store=control)
    assert result.value.client_token == "legacy-token"
    assert result.value.auth_mode.value == "legacy_passthrough"
    assert token_path.read_text(encoding="utf-8").find("legacy-token") >= 0
