from __future__ import annotations

from pathlib import Path

import pytest

from aegisgate.adapters.openai_compat.upstream import _build_upstream_url
from aegisgate.providers.adapters import OpenAICompatibleAdapter
from aegisgate.providers.models import AuthMode, ProviderProfile, ProviderValidationError
from aegisgate.providers.store import ControlStore
from aegisgate.providers.resolver import RouteResolver
from aegisgate.storage.crypto import _get_fernet
from aegisgate.storage import crypto
from aegisgate.storage.secret_store import SecretStore
from aegisgate.providers.models import RouteBinding


def _profile() -> ProviderProfile:
    return ProviderProfile(
        id="p1",
        name="Provider",
        adapter_type="openai_compatible",
        origin="https://provider.example.test",
        path_prefix="/v1",
        credential_ref="secret-p1",
    )


def test_upstream_url_does_not_duplicate_v1() -> None:
    assert _build_upstream_url("/v1/chat/completions", "https://provider.test/v1") == "https://provider.test/v1/chat/completions"
    assert _build_upstream_url("/v1/chat/completions", "https://provider.test") == "https://provider.test/chat/completions"
    assert _build_upstream_url("/v1/chat/completions?x=1", "https://provider.test/v1") == "https://provider.test/v1/chat/completions?x=1"


def test_provider_adapter_removes_client_auth_and_injects_secret() -> None:
    adapter = OpenAICompatibleAdapter()
    headers = adapter.build_headers(
        _profile(),
        auth_mode=AuthMode.PROVIDER_MANAGED,
        secret_scheme="bearer",
        secret_value="provider-secret",
        client_headers={"Authorization": "Bearer client-secret", "X-API-Key": "client-key", "X-Test": "ok"},
    )
    assert headers["Authorization"] == "Bearer provider-secret"
    assert "X-API-Key" not in headers
    assert headers["X-Test"] == "ok"
    assert adapter.build_target(_profile(), "/v1/models") == "https://provider.example.test/v1/models"
    root = ProviderProfile("root", "Root", "openai_compatible", "https://root.example.test")
    assert adapter.build_target(root, "/v1/models") == "https://root.example.test/v1/models"


def test_no_auth_drops_client_credentials() -> None:
    headers = OpenAICompatibleAdapter().build_headers(
        _profile(),
        auth_mode=AuthMode.NO_AUTH,
        secret_scheme=None,
        secret_value=None,
        client_headers={"authorization": "Bearer client", "X-Test": "ok"},
    )
    assert "authorization" not in headers
    assert headers["X-Test"] == "ok"


def test_legacy_passthrough_keeps_client_credentials() -> None:
    headers = OpenAICompatibleAdapter().build_headers(
        _profile(),
        auth_mode=AuthMode.LEGACY_PASSTHROUGH,
        secret_scheme=None,
        secret_value=None,
        client_headers={"authorization": "Bearer client"},
    )
    assert headers["authorization"] == "Bearer client"


def test_route_resolver_is_provider_first_and_requires_secret(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("AEGIS_CONFIG_DIR", str(tmp_path / "config"))
    crypto._fernet_instance = None
    store = ControlStore(tmp_path / "control.db")
    store.create_provider(_profile())
    store.create_route(RouteBinding(id="r1", client_token="token-1", provider_id="p1"))
    resolver = RouteResolver(store, SecretStore(store), enabled=True)
    with pytest.raises(Exception) as missing:
        resolver.resolve_token("token-1")
    assert getattr(missing.value, "code", None) == "credential_missing"
    SecretStore(store).set(secret_ref="secret-p1", scheme="x-api-key", value="secret")
    resolved = resolver.resolve_token("token-1")
    assert resolved is not None
    assert resolved.upstream_base == "https://provider.example.test/v1"
    assert resolver.outbound_headers("r1", {"Authorization": "Bearer client"})["X-API-Key"] == "secret"
