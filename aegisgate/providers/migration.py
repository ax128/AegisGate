"""Explicit legacy-to-Provider migration checks and rollback-safe imports."""

from __future__ import annotations

import json
import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from aegisgate.config.settings import settings
from aegisgate.providers.models import AuthMode, ModelPolicy, ProviderProfile, RouteBinding
from aegisgate.providers.store import ControlStore, StoredRecord


@dataclass(frozen=True, slots=True)
class MigrationCheck:
    source: str
    status: str
    detail: str
    count: int = 0


@dataclass(frozen=True, slots=True)
class MigrationReport:
    checks: tuple[MigrationCheck, ...]
    can_migrate: bool
    legacy_tokens: tuple[str, ...] = ()
    legacy_forwards: tuple[str, ...] = ()
    environment_overrides: tuple[str, ...] = ()

    def to_payload(self) -> dict[str, Any]:
        return {
            "can_migrate": self.can_migrate,
            "checks": [check.__dict__ for check in self.checks],
            "legacy_tokens": list(self.legacy_tokens),
            "legacy_forwards": list(self.legacy_forwards),
            "environment_overrides": list(self.environment_overrides),
        }


def _read_tokens(path: Path) -> dict[str, dict[str, Any]]:
    if not path.is_file():
        return {}
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    payload = raw.get("tokens", raw) if isinstance(raw, dict) else {}
    return payload if isinstance(payload, dict) else {}


def _read_forwards(path: Path) -> dict[str, Any]:
    if not path.is_file():
        return {}
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    payload = raw.get("forwards", {}) if isinstance(raw, dict) else {}
    return payload if isinstance(payload, dict) else {}


def check_legacy_sources() -> MigrationReport:
    token_path = Path(settings.gw_tokens_path)
    forward_path = Path(settings.gw_forwards_path)
    tokens = _read_tokens(token_path)
    forwards = _read_forwards(forward_path)
    env_keys = tuple(sorted(
        key for key in os.environ
        if key.startswith("AEGIS_") and key in {
            "AEGIS_UPSTREAM_BASE_URL",
            "AEGIS_DOCKER_UPSTREAMS",
            "AEGIS_PROVIDER_CONTROL_DB_PATH",
        }
    ))
    checks = [
        MigrationCheck("gw_tokens.json", "ok" if token_path.is_file() else "absent", "legacy tokens are read-only during Provider migration", len(tokens)),
        MigrationCheck("gw_forwards.json", "ok" if forward_path.is_file() else "absent", "missing forward file means no legacy forward rules", len(forwards)),
        MigrationCheck("AEGIS_DOCKER_UPSTREAMS", "environment_only", "Docker routes are not written back to gw_tokens.json", 1 if settings.docker_upstreams else 0),
        MigrationCheck("environment", "source_conflict" if env_keys else "none", "process environment has precedence over .env", len(env_keys)),
    ]
    return MigrationReport(
        checks=tuple(checks),
        can_migrate=not any(check.status == "invalid" for check in checks),
        legacy_tokens=tuple(sorted(str(key) for key in tokens)),
        legacy_forwards=tuple(sorted(str(key) for key in forwards)),
        environment_overrides=env_keys,
    )


def migrate_legacy_token(
    *,
    token: str,
    provider: ProviderProfile,
    control_store: ControlStore,
    security_profile_id: str = "balanced",
) -> StoredRecord[RouteBinding]:
    """Create an explicit Provider binding without touching legacy files.

    ``legacy_passthrough`` is deliberate: importing a legacy token cannot infer
    or silently replace its client-side credential semantics.
    """
    legacy = _read_tokens(Path(settings.gw_tokens_path))
    if token not in legacy:
        raise ValueError("legacy token not found")
    if control_store.get_provider(provider.id) is None:
        control_store.create_provider(provider)
    route = RouteBinding(
        id=f"legacy-{token[:32]}",
        client_token=token,
        provider_id=provider.id,
        auth_mode=AuthMode.LEGACY_PASSTHROUGH,
        security_profile_id=security_profile_id,
        model_policy=ModelPolicy(
            default_model=legacy[token].get("default_model") if isinstance(legacy[token], dict) else None,
            aliases=legacy[token].get("model_map", {}) if isinstance(legacy[token], dict) else {},
        ),
    )
    return control_store.create_route(route)
