from __future__ import annotations

import sqlite3
from pathlib import Path

import pytest

from aegisgate.providers.models import (
    AuthMode,
    ModelPolicy,
    ProviderProfile,
    ProviderValidationError,
    RouteBinding,
    SecurityProfile,
)
from aegisgate.providers.store import ControlStore, ControlStoreConflict
from aegisgate.storage import crypto
from aegisgate.storage.kv import KVStore
from aegisgate.storage.secret_store import SecretStore


def _provider() -> ProviderProfile:
    return ProviderProfile(
        id="provider-a",
        name="Provider A",
        adapter_type="openai_compatible",
        origin="https://api.example.test/",
        path_prefix="/v1",
        credential_ref="secret-provider-a",
        default_model="gpt-default",
        model_aliases={"fast": "gpt-fast"},
        allowed_models=("gpt-fast", "gpt-default"),
        security_profile_id="balanced",
    )


def test_provider_url_is_canonical_and_rejects_credentials() -> None:
    provider = _provider()
    assert provider.base_url == "https://api.example.test/v1"
    with pytest.raises(ProviderValidationError):
        ProviderProfile("bad", "Bad", "openai_compatible", "https://user:pass@example.test")
    with pytest.raises(ProviderValidationError):
        ProviderProfile("bad", "Bad", "openai_compatible", "https://example.test/v1/")


def test_control_store_is_not_the_redaction_kv_store(tmp_path: Path) -> None:
    store = ControlStore(tmp_path / "control.db")
    assert not isinstance(store, KVStore)
    created = store.create_provider(_provider())
    assert created.value.version == 1
    assert created.etag.startswith('"')
    assert store.get_provider("provider-a").value.base_url == "https://api.example.test/v1"


def test_control_store_cas_prevents_lost_update(tmp_path: Path) -> None:
    store = ControlStore(tmp_path / "control.db")
    first = store.create_provider(_provider())
    changed = ProviderProfile.from_payload({**first.value.to_payload(), "name": "Changed"})
    updated = store.update_provider(changed, expected_version=1)
    assert updated.value.version == 2
    stale = ProviderProfile.from_payload({**first.value.to_payload(), "name": "Stale"})
    with pytest.raises(ControlStoreConflict):
        store.update_provider(stale, expected_version=1)
    assert store.get_provider("provider-a").value.name == "Changed"


def test_route_and_security_profile_are_independent_records(tmp_path: Path) -> None:
    store = ControlStore(tmp_path / "control.db")
    store.create_provider(_provider())
    profile = store.create_security_profile(SecurityProfile(id="balanced"))
    route = store.create_route(
        RouteBinding(
            id="route-a",
            client_token="client-token-a",
            provider_id="provider-a",
            auth_mode=AuthMode.PROVIDER_MANAGED,
            security_profile_id=profile.value.id,
            model_policy=ModelPolicy(aliases={"fast": "gpt-fast"}),
        )
    )
    assert route.value.model_policy.map_model("fast") == "gpt-fast"
    assert store.get_route_by_token("client-token-a").value.id == "route-a"


def test_secret_store_encrypts_redacts_and_rotates(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("AEGIS_CONFIG_DIR", str(tmp_path / "config"))
    crypto._fernet_instance = None
    control = ControlStore(tmp_path / "control.db")
    secrets = SecretStore(control)

    first = secrets.set(secret_ref="secret-a", scheme="bearer", value="super-secret", expected_version=None)
    assert first.version == 1
    assert secrets.metadata("secret-a").to_payload() == {
        "secret_ref": "secret-a",
        "scheme": "bearer",
        "version": 1,
        "configured": True,
        "revoked": False,
    }
    stored = control.get_secret("secret-a")
    assert stored is not None
    assert "super-secret" not in stored.ciphertext
    assert secrets.get_value("secret-a").value == "super-secret"

    second = secrets.rotate(
        secret_ref="secret-a", scheme="bearer", value="new-secret", expected_version=1
    )
    assert second.version == 2
    assert secrets.get_value("secret-a").value == "new-secret"
    assert secrets.get_value("secret-a", version=1).value == "super-secret"
    with pytest.raises(ControlStoreConflict):
        secrets.rotate(secret_ref="secret-a", scheme="bearer", value="stale", expected_version=1)


def test_secret_scheme_is_restricted(tmp_path: Path) -> None:
    control = ControlStore(tmp_path / "control.db")
    secrets = SecretStore(control)
    with pytest.raises(ProviderValidationError):
        secrets.set(secret_ref="secret-a", scheme="x-any-header", value="value")


def test_secret_can_be_rewritten_after_revoke(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("AEGIS_CONFIG_DIR", str(tmp_path / "config"))
    crypto._fernet_instance = None
    control = ControlStore(tmp_path / "control.db")
    secrets = SecretStore(control)
    first = secrets.set(secret_ref="secret-a", scheme="bearer", value="one", expected_version=None)
    assert first.version == 1
    assert secrets.revoke("secret-a") is True
    assert secrets.metadata("secret-a") is None
    second = secrets.set(secret_ref="secret-a", scheme="bearer", value="two", expected_version=None)
    assert second.version == 2
    assert secrets.get_value("secret-a").value == "two"
    assert secrets.get_value("secret-a", version=1) is None


def test_secret_decrypt_fails_closed_with_wrong_key(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from cryptography.fernet import Fernet, InvalidToken

    config_dir = tmp_path / "config"
    config_dir.mkdir()
    monkeypatch.setenv("AEGIS_CONFIG_DIR", str(config_dir))
    crypto._fernet_instance = None
    control = ControlStore(tmp_path / "control.db")
    secrets = SecretStore(control)
    secrets.set(secret_ref="secret-a", scheme="bearer", value="super-secret")
    (config_dir / "aegis_fernet.key").write_text(Fernet.generate_key().decode("utf-8"), encoding="utf-8")
    crypto._fernet_instance = None
    with pytest.raises(InvalidToken):
        secrets.get_value("secret-a")


def test_control_store_backup_restore_and_owner_only_mode(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("AEGIS_CONFIG_DIR", str(tmp_path / "config"))
    crypto._fernet_instance = None
    source = tmp_path / "control.db"
    control = ControlStore(source)
    SecretStore(control).set(secret_ref="secret-a", scheme="bearer", value="super-secret")
    control.create_provider(_provider())
    assert source.stat().st_mode & 0o777 == 0o600
    with sqlite3.connect(source) as conn:
        conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")
    backup = tmp_path / "control.backup.db"
    backup.write_bytes(source.read_bytes())
    restored = ControlStore(backup)
    assert restored.get_provider("provider-a") is not None
    assert SecretStore(restored).get_value("secret-a").value == "super-secret"


def test_relative_control_db_path_honours_config_dir(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    config_dir = tmp_path / "runtime-config"
    monkeypatch.setenv("AEGIS_CONFIG_DIR", str(config_dir))
    monkeypatch.setattr(
        "aegisgate.providers.store.settings.provider_control_db_path",
        "config/aegisgate-control.db",
        raising=False,
    )
    store = ControlStore()
    assert store.db_path == (config_dir / "aegisgate-control.db").resolve()
    assert store.db_path.is_file()
