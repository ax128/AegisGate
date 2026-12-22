from __future__ import annotations

from pathlib import Path

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from aegisgate.config import settings as settings_module
from aegisgate.providers import api as provider_api
from aegisgate.providers.resolver import reset_provider_resolver


@pytest.fixture()
def client(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setattr(settings_module.settings, "provider_control_db_path", str(tmp_path / "control.db"), raising=False)
    monkeypatch.setattr(settings_module.settings, "enable_provider_registry", True, raising=False)
    reset_provider_resolver()
    audits: list[dict] = []
    monkeypatch.setattr(provider_api, "write_control_audit", lambda *args, **kwargs: audits.append(kwargs))
    app = FastAPI()
    provider_api.register_provider_routes(app)
    with TestClient(app) as test_client:
        test_client.audits = audits  # type: ignore[attr-defined]
        yield test_client
    reset_provider_resolver()


def test_provider_crud_masks_secret_and_uses_collection_cas(client: TestClient) -> None:
    first = client.get("/__ui__/api/providers")
    assert first.status_code == 200
    collection_etag = first.headers["etag"]
    created = client.post(
        "/__ui__/api/providers",
        headers={"If-Match": collection_etag},
        json={
            "id": "provider-a",
            "name": "Provider A",
            "adapter_type": "openai_compatible",
            "origin": "https://api.example.test",
            "path_prefix": "/v1",
        },
    )
    assert created.status_code == 201, created.text
    provider = created.json()["provider"]
    assert provider["credential"]["configured"] is False
    assert provider["origin"] == "https://api.example.test"
    assert provider["path_prefix"] == "/v1"
    assert "secret" not in created.text.lower()
    assert "super-secret" not in created.text

    secret_tag = '"absent"'
    credential = client.put(
        "/__ui__/api/providers/provider-a/credential",
        headers={"If-Match": secret_tag},
        json={"scheme": "bearer", "value": "super-secret-value"},
    )
    assert credential.status_code == 200, credential.text
    assert credential.json()["credential"]["configured"] is True
    assert "super-secret-value" not in credential.text

    listed = client.get("/__ui__/api/providers")
    item = listed.json()["items"][0]
    assert item["credential"]["configured"] is True
    assert item["origin"] == "https://api.example.test"
    assert "super-secret-value" not in listed.text
    assert client.audits  # type: ignore[attr-defined]
    assert all("super-secret-value" not in str(event) for event in client.audits)  # type: ignore[attr-defined]


def test_credential_delete_returns_absent_etag(client: TestClient) -> None:
    provider_tag = client.get("/__ui__/api/providers").headers["etag"]
    assert client.post(
        "/__ui__/api/providers",
        headers={"If-Match": provider_tag},
        json={"id": "provider-a", "name": "Provider A", "adapter_type": "openai_compatible", "origin": "https://api.example.test"},
    ).status_code == 201
    assert client.put(
        "/__ui__/api/providers/provider-a/credential",
        headers={"If-Match": '"absent"'},
        json={"scheme": "bearer", "value": "secret-value"},
    ).status_code == 200
    current = client.get("/__ui__/api/providers").json()["items"][0]["credential"]["etag"]
    deleted = client.delete("/__ui__/api/providers/provider-a/credential", headers={"If-Match": current})
    assert deleted.status_code == 200
    assert deleted.headers["etag"] == '"absent"'
    assert client.get("/__ui__/api/providers").json()["items"][0]["credential"]["configured"] is False


def test_route_model_policy_uses_route_cas(client: TestClient) -> None:
    provider_tag = client.get("/__ui__/api/providers").headers["etag"]
    assert client.post(
        "/__ui__/api/providers",
        headers={"If-Match": provider_tag},
        json={"id": "provider-a", "name": "Provider A", "adapter_type": "openai_compatible", "origin": "https://api.example.test"},
    ).status_code == 201
    route_tag = client.get("/__ui__/api/routes").headers["etag"]
    assert client.post(
        "/__ui__/api/routes",
        headers={"If-Match": route_tag},
        json={"id": "route-a", "token": "stable-token", "provider_id": "provider-a", "auth_mode": "no_auth"},
    ).status_code == 201
    current = client.get("/__ui__/api/routes/route-a/models")
    assert current.status_code == 200
    updated = client.put(
        "/__ui__/api/routes/route-a/models",
        headers={"If-Match": current.headers["etag"]},
        json={"default_model": "fast", "aliases": {"friendly": "upstream-fast"}, "allowed_models": ["upstream-fast"]},
    )
    assert updated.status_code == 200, updated.text
    assert client.get("/__ui__/api/routes/route-a/models").json()["aliases"] == {"friendly": "upstream-fast"}


def test_provider_update_rejects_stale_etag(client: TestClient) -> None:
    tag = client.get("/__ui__/api/providers").headers["etag"]
    assert client.post(
        "/__ui__/api/providers",
        headers={"If-Match": tag},
        json={"id": "provider-a", "name": "Provider A", "adapter_type": "openai_compatible", "origin": "https://api.example.test"},
    ).status_code == 201
    current = client.get("/__ui__/api/providers").json()["items"][0]["etag"]
    assert client.patch(
        "/__ui__/api/providers/provider-a",
        headers={"If-Match": current},
        json={"name": "Changed"},
    ).status_code == 200
    stale = client.patch(
        "/__ui__/api/providers/provider-a",
        headers={"If-Match": current},
        json={"name": "Stale"},
    )
    assert stale.status_code == 409
    assert stale.json()["error"] == "etag_mismatch"


def test_route_returns_only_gateway_base_url_and_preserves_token(client: TestClient) -> None:
    providers_tag = client.get("/__ui__/api/providers").headers["etag"]
    assert client.post(
        "/__ui__/api/providers",
        headers={"If-Match": providers_tag},
        json={"id": "provider-a", "name": "Provider A", "adapter_type": "openai_compatible", "origin": "https://upstream.example.test", "path_prefix": "/v1"},
    ).status_code == 201
    routes_tag = client.get("/__ui__/api/routes").headers["etag"]
    response = client.post(
        "/__ui__/api/routes",
        headers={"If-Match": routes_tag},
        json={"id": "route-a", "token": "stable-token", "provider_id": "provider-a", "auth_mode": "no_auth"},
    )
    assert response.status_code == 201, response.text
    body = response.json()
    assert body["base_url"].endswith("/v1/__gw__/t/stable-token")
    assert "upstream.example.test" not in body["base_url"]
    assert body["token"] == "stable-token"


def test_migration_check_serializes_slot_dataclasses(client: TestClient) -> None:
    response = client.get("/__ui__/api/provider-migration/check")
    assert response.status_code == 200, response.text
    assert isinstance(response.json()["checks"], list)
    assert all("source" in check and "count" in check for check in response.json()["checks"])


def test_provider_probe_does_not_allow_private_target_by_default(client: TestClient) -> None:
    tag = client.get("/__ui__/api/providers").headers["etag"]
    assert client.post(
        "/__ui__/api/providers",
        headers={"If-Match": tag},
        json={"id": "private", "name": "Private", "adapter_type": "openai_compatible", "origin": "http://127.0.0.1:1"},
    ).status_code == 201
    provider_etag = client.get("/__ui__/api/providers").json()["items"][0]["etag"]
    missing = client.post("/__ui__/api/providers/private/probe")
    assert missing.status_code == 409
    result = client.post("/__ui__/api/providers/private/probe", headers={"If-Match": provider_etag})
    assert result.status_code == 200
    assert result.json()["reachable"] is False


def test_credential_can_be_reset_after_delete(client: TestClient) -> None:
    tag = client.get("/__ui__/api/providers").headers["etag"]
    assert client.post(
        "/__ui__/api/providers",
        headers={"If-Match": tag},
        json={"id": "provider-a", "name": "Provider A", "adapter_type": "openai_compatible", "origin": "https://api.example.test"},
    ).status_code == 201
    assert client.put(
        "/__ui__/api/providers/provider-a/credential",
        headers={"If-Match": '"absent"'},
        json={"scheme": "bearer", "value": "secret-one"},
    ).status_code == 200
    current = client.get("/__ui__/api/providers").json()["items"][0]["credential"]["etag"]
    deleted = client.delete("/__ui__/api/providers/provider-a/credential", headers={"If-Match": current})
    assert deleted.status_code == 200
    reset = client.put(
        "/__ui__/api/providers/provider-a/credential",
        headers={"If-Match": deleted.headers["etag"]},
        json={"scheme": "bearer", "value": "secret-two"},
    )
    assert reset.status_code == 200, reset.text
    assert reset.json()["credential"]["configured"] is True
    assert "secret-two" not in reset.text


def test_provider_create_can_store_secret_in_one_request(client: TestClient) -> None:
    tag = client.get("/__ui__/api/providers").headers["etag"]
    created = client.post(
        "/__ui__/api/providers",
        headers={"If-Match": tag},
        json={
            "id": "provider-a",
            "name": "Provider A",
            "adapter_type": "openai_compatible",
            "origin": "https://api.example.test",
            "secret": "super-secret-value",
            "scheme": "bearer",
        },
    )
    assert created.status_code == 201, created.text
    assert created.json()["provider"]["credential"]["configured"] is True
    assert "super-secret-value" not in created.text


def test_provider_update_can_change_origin(client: TestClient) -> None:
    tag = client.get("/__ui__/api/providers").headers["etag"]
    assert client.post(
        "/__ui__/api/providers",
        headers={"If-Match": tag},
        json={"id": "provider-a", "name": "Provider A", "adapter_type": "openai_compatible", "origin": "https://api.example.test"},
    ).status_code == 201
    current = client.get("/__ui__/api/providers").json()["items"][0]["etag"]
    updated = client.patch(
        "/__ui__/api/providers/provider-a",
        headers={"If-Match": current},
        json={"origin": "https://api.changed.test", "path_prefix": "/v1"},
    )
    assert updated.status_code == 200, updated.text
    assert updated.json()["provider"]["origin"] == "https://api.changed.test"
    assert updated.json()["provider"]["path_prefix"] == "/v1"


def test_migration_apply_preserves_legacy_token(client: TestClient, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    import json

    token_path = tmp_path / "tokens.json"
    token_path.write_text(json.dumps({"tokens": {"legacy-token": {"upstream_base": "https://legacy/v1"}}}), encoding="utf-8")
    monkeypatch.setattr(settings_module.settings, "gw_tokens_path", str(token_path), raising=False)
    provider_tag = client.get("/__ui__/api/providers").headers["etag"]
    assert client.post(
        "/__ui__/api/providers",
        headers={"If-Match": provider_tag},
        json={"id": "provider-a", "name": "Provider A", "adapter_type": "openai_compatible", "origin": "https://api.example.test", "path_prefix": "/v1"},
    ).status_code == 201
    route_tag = client.get("/__ui__/api/routes").headers["etag"]
    applied = client.post(
        "/__ui__/api/provider-migration/apply",
        headers={"If-Match": route_tag},
        json={"token": "legacy-token", "provider_id": "provider-a"},
    )
    assert applied.status_code == 201, applied.text
    body = applied.json()
    assert body["token"] == "legacy-token"
    assert body["auth_mode"] == "legacy_passthrough"
    assert body["base_url"].endswith("/v1/__gw__/t/legacy-token")
    assert token_path.read_text(encoding="utf-8").find("legacy-token") >= 0
