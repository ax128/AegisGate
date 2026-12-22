from __future__ import annotations

from pathlib import Path

import pytest
from starlette.requests import Request

from aegisgate.adapters.openai_compat import router as openai_router
from aegisgate.adapters.openai_compat.upstream import _build_upstream_url
from aegisgate.providers.adapters import OpenAICompatibleAdapter
from aegisgate.providers.models import (
    AuthMode,
    ModelPolicy,
    ProviderProfile,
    ProviderValidationError,
    SecurityProfile,
)
from aegisgate.providers.store import ControlStore
from aegisgate.providers.resolver import RouteResolver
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


def test_route_resolver_applies_model_aliases_and_allowed_models(
    tmp_path: Path,
) -> None:
    store = ControlStore(tmp_path / "control.db")
    profile = ProviderProfile(
        id="models",
        name="Models",
        adapter_type="openai_compatible",
        origin="https://provider.example.test",
        model_aliases={"provider-alias": "provider-real"},
        allowed_models=("provider-real",),
    )
    store.create_provider(profile)
    store.create_route(
        RouteBinding(
            id="model-route",
            client_token="model-token",
            provider_id="models",
            model_policy=ModelPolicy(
                aliases={"client-alias": "provider-alias"}
            ),
        )
    )
    resolver = RouteResolver(store, enabled=True)
    assert resolver.model_for("model-route", "client-alias") == "provider-real"
    with pytest.raises(ProviderValidationError, match="not allowed"):
        resolver.model_for("model-route", "unapproved")


@pytest.mark.parametrize(
    "changes",
    [
        {"request_redaction": False},
        {"response_filtering": False},
        {"filter_overrides": {"redaction": False}},
    ],
)
def test_provider_security_profile_cannot_disable_baseline(changes: dict) -> None:
    with pytest.raises(ProviderValidationError, match="cannot disable"):
        SecurityProfile(id="safe", **changes)


def test_gateway_applies_provider_model_policy_once(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    store = ControlStore(tmp_path / "control.db")
    store.create_provider(
        ProviderProfile(
            id="models",
            name="Models",
            adapter_type="openai_compatible",
            origin="https://provider.example.test",
            model_aliases={"provider-alias": "provider-real"},
            allowed_models=("provider-real",),
        )
    )
    store.create_route(
        RouteBinding(
            id="model-route",
            client_token="model-token",
            provider_id="models",
            model_policy=ModelPolicy(aliases={"client-alias": "provider-alias"}),
        )
    )
    resolver = RouteResolver(store, enabled=True)
    monkeypatch.setattr(openai_router, "get_provider_resolver", lambda: resolver)
    request = Request({"type": "http", "path": "/v1/chat/completions"})
    request.scope["aegis_provider_route_id"] = "model-route"

    mapped = openai_router._apply_provider_model_policy(
        {"model": "client-alias", "messages": []}, request
    )
    assert isinstance(mapped, dict)
    assert mapped["model"] == "provider-real"
    assert request.scope["aegis_provider_model_applied"] is True

    rejected_request = Request({"type": "http", "path": "/v1/chat/completions"})
    rejected_request.scope["aegis_provider_route_id"] = "model-route"
    rejected = openai_router._apply_provider_model_policy(
        {"model": "unapproved", "messages": []}, rejected_request
    )
    assert getattr(rejected, "status_code", None) == 400

    default_request = Request({"type": "http", "path": "/v1/embeddings"})
    default_request.scope["aegis_provider_route_id"] = "model-route"
    defaulted = openai_router._apply_provider_model_policy(
        {"model": "provider-alias", "input": "hi"}, default_request
    )
    assert isinstance(defaulted, dict)
    assert defaulted["model"] == "provider-real"

    generic_request = Request({"type": "http", "path": "/v1/embeddings"})
    generic_request.scope["aegis_provider_route_id"] = "model-route"
    blocked = openai_router._apply_provider_model_policy(
        {"model": "unapproved", "input": "hi"}, generic_request
    )
    assert getattr(blocked, "status_code", None) == 400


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


def test_model_for_uses_default_model_when_request_omits_model(tmp_path: Path) -> None:
    store = ControlStore(tmp_path / "control.db")
    store.create_provider(
        ProviderProfile(
            id="models",
            name="Models",
            adapter_type="openai_compatible",
            origin="https://provider.example.test",
            default_model="provider-real",
            allowed_models=("provider-real",),
        )
    )
    store.create_route(
        RouteBinding(
            id="model-route",
            client_token="model-token",
            provider_id="models",
        )
    )
    resolver = RouteResolver(store, enabled=True)
    assert resolver.model_for("model-route", None) == "provider-real"
    store.create_provider(
        ProviderProfile(
            id="strict-models",
            name="Strict",
            adapter_type="openai_compatible",
            origin="https://provider.example.test",
            allowed_models=("provider-real",),
        )
    )
    store.create_route(
        RouteBinding(
            id="strict-route",
            client_token="strict-token",
            provider_id="strict-models",
        )
    )
    with pytest.raises(ProviderValidationError, match="required"):
        resolver.model_for("strict-route", None)
