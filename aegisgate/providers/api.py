"""Authenticated WebUI Provider/Route administration endpoints."""

from __future__ import annotations

import secrets
from dataclasses import replace
from typing import Any

from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse

from aegisgate.core.gateway_auth import _gateway_token_base_url
from aegisgate.core.ui_control_audit import write_control_audit
from aegisgate.core.ui_etag import ABSENT_ETAG, etag_for_bytes, etag_conflict_response, if_match_is_specific
from aegisgate.providers.adapters import adapter_registry
from aegisgate.providers.migration import check_legacy_sources, migrate_legacy_token
from aegisgate.providers.models import (
    AuthMode,
    ModelPolicy,
    ProviderProfile,
    ProviderValidationError,
    RouteBinding,
    SecurityProfile,
)
from aegisgate.providers.resolver import get_provider_resolver
from aegisgate.providers.store import (
    ControlStoreConflict,
    ControlStoreInUse,
    ControlStoreNotFound,
    StoredRecord,
)
from aegisgate.storage.secret_store import SecretStore
from aegisgate.providers.transport import PinnedTransport, ProbeResult


def _transaction_id() -> str:
    return f"provider-{secrets.token_hex(8)}"


def _collection_etag(records: list[StoredRecord[Any]]) -> str:
    payload = "|".join(f"{record.etag}:{getattr(record.value, 'id', '')}" for record in records)
    return etag_for_bytes(payload.encode("utf-8"))


def _secret_etag(secret_ref: str | None, metadata: Any | None) -> str:
    if not secret_ref or metadata is None:
        return ABSENT_ETAG
    return etag_for_bytes(f"{secret_ref}:{metadata.version}".encode())


def _if_match_or_error(request: Request, current_etag: str) -> JSONResponse | None:
    header = request.headers.get("if-match")
    if not if_match_is_specific(header):
        return JSONResponse(status_code=409, content={"error": "if_match_required", "current_etag": current_etag})
    candidates = {part.strip().removeprefix("W/").strip() for part in str(header).split(",")}
    normalized = current_etag.strip()
    if not any(candidate.strip('"') == normalized.strip('"') for candidate in candidates):
        return etag_conflict_response(current_etag)
    return None


def _safe_provider(record: StoredRecord[ProviderProfile], secrets_store: SecretStore) -> dict[str, Any]:
    profile = record.value
    metadata = secrets_store.metadata(profile.credential_ref) if profile.credential_ref else None
    return {
        "id": profile.id,
        "name": profile.name,
        "adapter_type": profile.adapter_type,
        "origin": profile.origin,
        "path_prefix": profile.path_prefix,
        "enabled": profile.enabled,
        "default_model": profile.default_model,
        "model_count": len(profile.allowed_models),
        "security_profile_id": profile.security_profile_id,
        "credential": {
            **SecretStore.public_metadata(metadata),
            "etag": _secret_etag(profile.credential_ref, metadata),
        },
        "version": profile.version,
        "etag": record.etag,
    }


def _safe_route(record: StoredRecord[RouteBinding], request: Request) -> dict[str, Any]:
    route = record.value
    return {
        "id": route.id,
        "token": route.client_token,
        "base_url": _gateway_token_base_url(request, route.client_token),
        "provider_id": route.provider_id,
        "protocol": route.protocol,
        "auth_mode": route.auth_mode.value,
        "security_profile_id": route.security_profile_id,
        "model_policy": route.model_policy.to_payload(),
        "enabled": route.enabled,
        "version": route.version,
        "etag": record.etag,
    }


def _error_from_store(exc: Exception) -> JSONResponse:
    if isinstance(exc, ControlStoreConflict):
        return JSONResponse(status_code=409, content={"error": "etag_mismatch", "current_etag": exc.current_etag})
    if isinstance(exc, ControlStoreNotFound):
        return JSONResponse(status_code=404, content={"error": "not_found"})
    if isinstance(exc, ControlStoreInUse):
        return JSONResponse(status_code=409, content={"error": "resource_in_use"})
    if isinstance(exc, ProviderValidationError):
        return JSONResponse(status_code=400, content={"error": "invalid_provider", "detail": str(exc)})
    return JSONResponse(status_code=500, content={"error": "control_store_failed"})


def register_provider_routes(app: FastAPI) -> None:
    store = get_provider_resolver().control_store
    secret_store = SecretStore(store)

    @app.get("/__ui__/api/providers")
    async def providers_list() -> JSONResponse:
        records = store.list_providers()
        response = JSONResponse(content={"items": [_safe_provider(record, secret_store) for record in records]})
        response.headers["ETag"] = _collection_etag(records)
        return response

    @app.post("/__ui__/api/providers")
    async def providers_create(request: Request) -> JSONResponse:
        records = store.list_providers()
        conflict = _if_match_or_error(request, _collection_etag(records))
        if conflict is not None:
            return conflict
        try:
            body = await request.json()
            if not isinstance(body, dict):
                return JSONResponse(status_code=400, content={"error": "invalid_json"})
            provider_id = str(body.get("id") or f"provider-{secrets.token_hex(8)}")
            profile = ProviderProfile(
                id=provider_id,
                name=body.get("name", ""),
                adapter_type=body.get("adapter_type", "openai_compatible"),
                origin=body.get("origin", ""),
                path_prefix=body.get("path_prefix", ""),
                credential_ref=body.get("credential_ref") or f"secret-{provider_id}",
                default_model=body.get("default_model"),
                model_aliases=body.get("model_aliases", {}),
                allowed_models=tuple(body.get("allowed_models", ())),
                timeout_seconds=float(body.get("timeout_seconds", 60.0)),
                retry_policy=body.get("retry_policy", {}),
                enabled=bool(body.get("enabled", True)),
                security_profile_id=str(body.get("security_profile_id", "balanced")),
            )
            if profile.adapter_type not in adapter_registry.supported():
                return JSONResponse(status_code=400, content={"error": "adapter_not_enabled"})
            if store.get_security_profile(profile.security_profile_id) is None:
                store.create_security_profile(SecurityProfile(id=profile.security_profile_id))
            created = store.create_provider(profile)
            secret_value = body.get("secret")
            if secret_value:
                try:
                    secret_store.set(
                        secret_ref=created.value.credential_ref or f"secret-{created.value.id}",
                        scheme=str(body.get("scheme", "bearer")),
                        value=str(secret_value),
                        expected_version=None,
                    )
                except Exception:
                    store.delete_provider(created.value.id, expected_version=created.value.version)
                    raise
                created = store.get_provider(created.value.id) or created
        except Exception as exc:
            return _error_from_store(exc)
        write_control_audit(request, event="ui.provider.create", resource="provider", operation="create", result="ok", new_etag=created.etag, extra={"provider_id": created.value.id})
        collection_etag = _collection_etag(store.list_providers())
        return JSONResponse(status_code=201, content={"ok": True, "status": "applied", "transaction_id": _transaction_id(), "provider": _safe_provider(created, secret_store)}, headers={"ETag": collection_etag})

    @app.patch("/__ui__/api/providers/{provider_id}")
    async def providers_update(provider_id: str, request: Request) -> JSONResponse:
        current = store.get_provider(provider_id)
        if current is None:
            return JSONResponse(status_code=404, content={"error": "not_found"})
        conflict = _if_match_or_error(request, current.etag)
        if conflict is not None:
            return conflict
        try:
            body = await request.json()
            if not isinstance(body, dict):
                return JSONResponse(status_code=400, content={"error": "invalid_json"})
            merged = {**current.value.to_payload(), **body, "id": provider_id, "version": current.value.version}
            updated = store.update_provider(ProviderProfile.from_payload(merged), expected_version=current.value.version)
        except Exception as exc:
            return _error_from_store(exc)
        write_control_audit(request, event="ui.provider.update", resource="provider", operation="update", result="ok", old_etag=current.etag, new_etag=updated.etag, extra={"provider_id": provider_id})
        return JSONResponse(content={"ok": True, "status": "applied", "transaction_id": _transaction_id(), "provider": _safe_provider(updated, secret_store)}, headers={"ETag": updated.etag})

    @app.delete("/__ui__/api/providers/{provider_id}")
    async def providers_delete(provider_id: str, request: Request) -> JSONResponse:
        current = store.get_provider(provider_id)
        if current is None:
            return JSONResponse(status_code=404, content={"error": "not_found"})
        conflict = _if_match_or_error(request, current.etag)
        if conflict is not None:
            return conflict
        try:
            store.delete_provider(provider_id, expected_version=current.value.version)
        except Exception as exc:
            return _error_from_store(exc)
        write_control_audit(request, event="ui.provider.delete", resource="provider", operation="delete", result="ok", old_etag=current.etag, extra={"provider_id": provider_id})
        return JSONResponse(content={"ok": True, "status": "applied", "transaction_id": _transaction_id()})

    @app.put("/__ui__/api/providers/{provider_id}/credential")
    async def providers_credential_put(provider_id: str, request: Request) -> JSONResponse:
        current = store.get_provider(provider_id)
        if current is None:
            return JSONResponse(status_code=404, content={"error": "not_found"})
        secret_ref = current.value.credential_ref or f"secret-{provider_id}"
        current_secret = secret_store.metadata(secret_ref)
        current_etag = _secret_etag(secret_ref, current_secret)
        conflict = _if_match_or_error(request, current_etag)
        if conflict is not None:
            return conflict
        try:
            body = await request.json()
            if not isinstance(body, dict) or not body.get("value"):
                return JSONResponse(status_code=400, content={"error": "secret_required"})
            metadata = secret_store.set(secret_ref=secret_ref, scheme=str(body.get("scheme", "bearer")), value=str(body["value"]), expected_version=current_secret.version if current_secret else None)
            if current.value.credential_ref != secret_ref:
                updated = store.update_provider(replace(current.value, credential_ref=secret_ref), expected_version=current.value.version)
                provider_etag = updated.etag
            else:
                provider_etag = current.etag
        except Exception as exc:
            return _error_from_store(exc)
        write_control_audit(request, event="ui.provider.credential.set", resource="provider_secret", operation="set", result="ok", extra={"provider_id": provider_id, "secret_ref": secret_ref, "version": metadata.version})
        secret_etag = etag_for_bytes(f"{secret_ref}:{metadata.version}".encode())
        return JSONResponse(content={"ok": True, "status": "applied", "credential": SecretStore.public_metadata(metadata), "transaction_id": _transaction_id(), "provider_etag": provider_etag}, headers={"ETag": secret_etag})

    @app.delete("/__ui__/api/providers/{provider_id}/credential")
    async def providers_credential_delete(provider_id: str, request: Request) -> JSONResponse:
        current = store.get_provider(provider_id)
        if current is None:
            return JSONResponse(status_code=404, content={"error": "not_found"})
        secret_ref = current.value.credential_ref
        if not secret_ref:
            return JSONResponse(content={"ok": True, "status": "applied", "configured": False})
        current_secret = secret_store.metadata(secret_ref)
        current_etag = _secret_etag(secret_ref, current_secret)
        conflict = _if_match_or_error(request, current_etag)
        if conflict is not None:
            return conflict
        secret_store.revoke(secret_ref)
        write_control_audit(request, event="ui.provider.credential.delete", resource="provider_secret", operation="delete", result="ok", extra={"provider_id": provider_id, "secret_ref": secret_ref})
        return JSONResponse(content={"ok": True, "status": "applied", "configured": False}, headers={"ETag": ABSENT_ETAG})

    @app.post("/__ui__/api/providers/{provider_id}/probe")
    async def providers_probe(provider_id: str, request: Request) -> JSONResponse:
        current = store.get_provider(provider_id)
        if current is None:
            return JSONResponse(status_code=404, content={"error": "not_found"})
        conflict = _if_match_or_error(request, current.etag)
        if conflict is not None:
            return conflict
        profile = current.value
        security = store.get_security_profile(profile.security_profile_id)
        security_profile = security.value if security else SecurityProfile(id=profile.security_profile_id)
        secret = secret_store.get_value(profile.credential_ref) if profile.credential_ref else None
        try:
            adapter = adapter_registry.get(profile.adapter_type)
            headers = adapter.build_headers(
                profile,
                auth_mode=AuthMode.PROVIDER_MANAGED if secret else AuthMode.NO_AUTH,
                secret_scheme=secret.metadata.scheme if secret else None,
                secret_value=secret.value if secret else None,
                client_headers={},
            )
            result = await PinnedTransport().probe(
                profile.base_url,
                headers=headers,
                allow_private=security_profile.allow_private_target,
                timeout_seconds=min(profile.timeout_seconds, 10.0),
            )
        except Exception:
            result = ProbeResult(False, None, 0, "invalid_target")
        payload = {"ok": True, "reachable": result.reachable, "status_code": result.status_code, "elapsed_ms": result.elapsed_ms, "reason": result.reason}
        write_control_audit(request, event="ui.provider.probe", resource="provider", operation="probe", result="success" if result.reachable else result.reason, extra={"provider_id": provider_id, "status_code": result.status_code})
        return JSONResponse(content=payload)

    @app.get("/__ui__/api/routes")
    async def routes_list(request: Request) -> JSONResponse:
        records = store.list_routes()
        response = JSONResponse(content={"items": [_safe_route(record, request) for record in records]})
        response.headers["ETag"] = _collection_etag(records)
        return response

    @app.post("/__ui__/api/routes")
    async def routes_create(request: Request) -> JSONResponse:
        records = store.list_routes()
        conflict = _if_match_or_error(request, _collection_etag(records))
        if conflict is not None:
            return conflict
        try:
            body = await request.json()
            if not isinstance(body, dict):
                return JSONResponse(status_code=400, content={"error": "invalid_json"})
            provider_id = str(body.get("provider_id", ""))
            if store.get_provider(provider_id) is None:
                return JSONResponse(status_code=400, content={"error": "provider_not_found"})
            token = str(body.get("token") or secrets.token_urlsafe(18).replace("-", "").replace("_", ""))
            route = RouteBinding(
                id=str(body.get("id") or f"route-{secrets.token_hex(8)}"),
                client_token=token,
                provider_id=provider_id,
                protocol=str(body.get("protocol", "openai")),
                auth_mode=AuthMode(str(body.get("auth_mode", AuthMode.PROVIDER_MANAGED.value))),
                security_profile_id=str(body.get("security_profile_id", "balanced")),
                model_policy=ModelPolicy.from_payload(body.get("model_policy", {})),
                enabled=bool(body.get("enabled", True)),
            )
            created = store.create_route(route)
        except Exception as exc:
            return _error_from_store(exc)
        write_control_audit(request, event="ui.route.create", resource="route", operation="create", result="ok", new_etag=created.etag, extra={"route_id": created.value.id, "provider_id": created.value.provider_id})
        collection_etag = _collection_etag(store.list_routes())
        return JSONResponse(status_code=201, content={"ok": True, "status": "applied", "transaction_id": _transaction_id(), **_safe_route(created, request)}, headers={"ETag": collection_etag})

    @app.patch("/__ui__/api/routes/{route_id}")
    async def routes_update(route_id: str, request: Request) -> JSONResponse:
        current = store.get_route(route_id)
        if current is None:
            return JSONResponse(status_code=404, content={"error": "not_found"})
        conflict = _if_match_or_error(request, current.etag)
        if conflict is not None:
            return conflict
        try:
            body = await request.json()
            merged = {**current.value.to_payload(), **body, "id": route_id, "version": current.value.version}
            updated = store.update_route(RouteBinding.from_payload(merged), expected_version=current.value.version)
        except Exception as exc:
            return _error_from_store(exc)
        write_control_audit(request, event="ui.route.update", resource="route", operation="update", result="ok", old_etag=current.etag, new_etag=updated.etag, extra={"route_id": route_id})
        return JSONResponse(content={"ok": True, "status": "applied", "transaction_id": _transaction_id(), **_safe_route(updated, request)}, headers={"ETag": updated.etag})

    @app.delete("/__ui__/api/routes/{route_id}")
    async def routes_delete(route_id: str, request: Request) -> JSONResponse:
        current = store.get_route(route_id)
        if current is None:
            return JSONResponse(status_code=404, content={"error": "not_found"})
        conflict = _if_match_or_error(request, current.etag)
        if conflict is not None:
            return conflict
        try:
            store.delete_route(route_id, expected_version=current.value.version)
        except Exception as exc:
            return _error_from_store(exc)
        write_control_audit(request, event="ui.route.delete", resource="route", operation="delete", result="ok", old_etag=current.etag, extra={"route_id": route_id})
        return JSONResponse(content={"ok": True, "status": "applied", "transaction_id": _transaction_id()})

    @app.get("/__ui__/api/routes/{route_id}/models")
    async def route_models_get(route_id: str) -> JSONResponse:
        record = store.get_route(route_id)
        if record is None:
            return JSONResponse(status_code=404, content={"error": "not_found"})
        response = JSONResponse(content=record.value.model_policy.to_payload())
        response.headers["ETag"] = record.etag
        return response

    @app.put("/__ui__/api/routes/{route_id}/models")
    async def route_models_put(route_id: str, request: Request) -> JSONResponse:
        record = store.get_route(route_id)
        if record is None:
            return JSONResponse(status_code=404, content={"error": "not_found"})
        conflict = _if_match_or_error(request, record.etag)
        if conflict is not None:
            return conflict
        try:
            body = await request.json()
            policy = ModelPolicy.from_payload(body)
            updated = store.update_route(replace(record.value, model_policy=policy), expected_version=record.value.version)
        except Exception as exc:
            return _error_from_store(exc)
        write_control_audit(request, event="ui.route.models.update", resource="route", operation="models_update", result="ok", old_etag=record.etag, new_etag=updated.etag, extra={"route_id": route_id})
        response = JSONResponse(content={"ok": True, "status": "applied", "model_policy": updated.value.model_policy.to_payload()})
        response.headers["ETag"] = updated.etag
        return response

    @app.get("/__ui__/api/provider-migration/check")
    async def provider_migration_check() -> JSONResponse:
        return JSONResponse(content=check_legacy_sources().to_payload())

    @app.post("/__ui__/api/provider-migration/apply")
    async def provider_migration_apply(request: Request) -> JSONResponse:
        records = store.list_routes()
        conflict = _if_match_or_error(request, _collection_etag(records))
        if conflict is not None:
            return conflict
        try:
            body = await request.json()
            if not isinstance(body, dict):
                return JSONResponse(status_code=400, content={"error": "invalid_json"})
            token = str(body.get("token") or "").strip()
            provider_id = str(body.get("provider_id") or "").strip()
            provider = store.get_provider(provider_id)
            if not token or provider is None:
                return JSONResponse(status_code=400, content={"error": "invalid_migration"})
            created = migrate_legacy_token(
                token=token,
                provider=provider.value,
                control_store=store,
            )
        except ValueError as exc:
            return JSONResponse(status_code=400, content={"error": "invalid_migration", "detail": str(exc)})
        except Exception as exc:
            return _error_from_store(exc)
        write_control_audit(
            request,
            event="ui.provider.migration.apply",
            resource="route",
            operation="migrate",
            result="ok",
            new_etag=created.etag,
            extra={"route_id": created.value.id, "provider_id": created.value.provider_id},
        )
        collection_etag = _collection_etag(store.list_routes())
        return JSONResponse(
            status_code=201,
            content={"ok": True, "status": "applied", "transaction_id": _transaction_id(), **_safe_route(created, request)},
            headers={"ETag": collection_etag},
        )
