"""Provider-first route resolution with an explicit legacy fallback boundary."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Mapping

from aegisgate.config.settings import settings
from aegisgate.providers.adapters import adapter_registry
from aegisgate.providers.models import (
    AuthMode,
    ProviderProfile,
    ProviderValidationError,
    RouteBinding,
    SecurityProfile,
)
from aegisgate.providers.store import ControlStore
from aegisgate.storage.secret_store import SecretStore


class ProviderRouteError(RuntimeError):
    def __init__(self, code: str, detail: str = "provider route unavailable") -> None:
        self.code = code
        super().__init__(detail)


@dataclass(frozen=True, slots=True)
class ResolvedProviderRoute:
    route: RouteBinding
    provider: ProviderProfile
    security_profile: SecurityProfile
    secret_scheme: str | None
    secret_value: str | None

    @property
    def upstream_base(self) -> str:
        # The OpenAI-compatible handler already addresses /v1/* and the legacy
        # transport expects an API base. A Provider entered as an origin gets
        # the adapter's conventional /v1 prefix exactly once.
        if self.provider.adapter_type == "openai_compatible" and not self.provider.path_prefix:
            return f"{self.provider.base_url}/v1"
        return self.provider.base_url

    @property
    def model_map(self) -> dict[str, str]:
        mapping = dict(self.provider.model_aliases)
        mapping.update(self.route.model_policy.aliases)
        return mapping


class RouteResolver:
    def __init__(
        self,
        control_store: ControlStore,
        secret_store: SecretStore | None = None,
        *,
        enabled: bool | None = None,
    ) -> None:
        self.control_store = control_store
        self.secret_store = secret_store or SecretStore(control_store)
        self.enabled = settings.enable_provider_registry if enabled is None else bool(enabled)

    def resolve_token(self, token: str) -> ResolvedProviderRoute | None:
        if not self.enabled:
            return None
        record = self.control_store.get_route_by_token(str(token))
        if record is None:
            return None
        route = record.value
        if not route.enabled:
            raise ProviderRouteError("route_disabled")
        provider_record = self.control_store.get_provider(route.provider_id)
        if provider_record is None:
            raise ProviderRouteError("provider_not_found")
        provider = provider_record.value
        if not provider.enabled:
            raise ProviderRouteError("provider_disabled")
        security_record = self.control_store.get_security_profile(route.security_profile_id)
        security = security_record.value if security_record else SecurityProfile(id=route.security_profile_id)
        secret_scheme: str | None = None
        secret_value: str | None = None
        if route.auth_mode is AuthMode.PROVIDER_MANAGED:
            if not provider.credential_ref:
                raise ProviderRouteError("credential_missing")
            secret = self.secret_store.get_value(provider.credential_ref)
            if secret is None:
                raise ProviderRouteError("credential_missing")
            secret_scheme = secret.metadata.scheme
            secret_value = secret.value
        adapter_registry.get(provider.adapter_type).validate_profile(provider)
        return ResolvedProviderRoute(route, provider, security, secret_scheme, secret_value)

    def outbound_headers(
        self,
        route_id: str,
        client_headers: Mapping[str, str],
    ) -> dict[str, str]:
        if not self.enabled:
            return dict(client_headers)
        record = self.control_store.get_route(route_id)
        if record is None:
            raise ProviderRouteError("route_not_found")
        resolved = self.resolve_token(record.value.client_token)
        if resolved is None:
            raise ProviderRouteError("route_not_found")
        adapter = adapter_registry.get(resolved.provider.adapter_type)
        return adapter.build_headers(
            resolved.provider,
            auth_mode=resolved.route.auth_mode,
            secret_scheme=resolved.secret_scheme,
            secret_value=resolved.secret_value,
            client_headers=client_headers,
        )

    def model_for(self, route_id: str, model: str | None) -> str:
        record = self.control_store.get_route(route_id)
        if record is None:
            raise ProviderRouteError("route_not_found")
        provider = self.control_store.get_provider(record.value.provider_id)
        if provider is None:
            raise ProviderRouteError("provider_not_found")
        requested = str(model or "").strip()
        if not requested:
            requested = str(
                record.value.model_policy.default_model
                or provider.value.default_model
                or ""
            ).strip()
        if not requested:
            if record.value.model_policy.allowed_models or provider.value.allowed_models:
                raise ProviderValidationError("model is required by the route policy")
            return ""
        route_model = record.value.model_policy.map_model(requested)
        return provider.value.model_policy().map_model(route_model)


_default_resolver: RouteResolver | None = None
_default_path: str | None = None


def get_provider_resolver() -> RouteResolver:
    """Return a lazy process-local resolver, so disabled deployments create no DB at import."""
    global _default_resolver, _default_path
    path = str(settings.provider_control_db_path)
    if _default_resolver is None or _default_path != path:
        store = ControlStore(path)
        _default_resolver = RouteResolver(store, enabled=settings.enable_provider_registry)
        _default_path = path
    else:
        _default_resolver.enabled = bool(settings.enable_provider_registry)
    return _default_resolver


def reset_provider_resolver() -> None:
    global _default_resolver, _default_path
    _default_resolver = None
    _default_path = None
