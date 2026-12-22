"""Provider adapter registry and controlled outbound header handling."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Mapping, Protocol
from urllib.parse import urlparse

from aegisgate.providers.models import AuthMode, ProviderProfile, ProviderValidationError
from aegisgate.providers.transport import PinnedTransport, ProbeResult

_AUTH_HEADERS = frozenset(
    {
        "authorization",
        "api-key",
        "x-api-key",
        "proxy-authorization",
        "proxy-auth",
        "x-proxy-api-key",
        "x-goog-api-key",
    }
)


class ProviderAdapter(Protocol):
    @property
    def adapter_type(self) -> str: ...

    def validate_profile(self, profile: ProviderProfile) -> None: ...

    def build_target(self, profile: ProviderProfile, request_path: str) -> str: ...

    def build_headers(
        self,
        profile: ProviderProfile,
        *,
        auth_mode: AuthMode,
        secret_scheme: str | None,
        secret_value: str | None,
        client_headers: Mapping[str, str],
    ) -> dict[str, str]: ...

    def map_model(self, profile: ProviderProfile, model: str) -> str: ...

    async def health_check(
        self, profile: ProviderProfile, *, secret_scheme: str | None, secret_value: str | None
    ) -> ProbeResult: ...


@dataclass(frozen=True, slots=True)
class OpenAICompatibleAdapter:
    adapter_type: str = "openai_compatible"

    def validate_profile(self, profile: ProviderProfile) -> None:
        if profile.adapter_type != self.adapter_type:
            raise ProviderValidationError("profile adapter does not match OpenAI adapter")
        parsed = urlparse(profile.base_url)
        if parsed.scheme not in {"http", "https"} or not parsed.hostname:
            raise ProviderValidationError("provider origin is invalid")

    def build_target(self, profile: ProviderProfile, request_path: str) -> str:
        self.validate_profile(profile)
        path = str(request_path or "/")
        if "?" in path:
            raw_path, query = path.split("?", 1)
            suffix = f"?{query}"
        else:
            raw_path, suffix = path, ""
        if not raw_path.startswith("/"):
            raw_path = "/" + raw_path
        base = profile.base_url.rstrip("/")
        if not profile.path_prefix:
            base = f"{base}/v1"
        prefix = urlparse(base).path.rstrip("/")
        # Existing handlers address /v1/*; a provider path_prefix of /v1 must
        # not turn that into /v1/v1/*.  Keep arbitrary prefixes intact.
        if prefix and raw_path == prefix:
            raw_path = "/"
        elif prefix and raw_path.startswith(prefix + "/"):
            raw_path = raw_path[len(prefix):]
        return f"{base}{raw_path}{suffix}"

    def build_headers(
        self,
        profile: ProviderProfile,
        *,
        auth_mode: AuthMode,
        secret_scheme: str | None,
        secret_value: str | None,
        client_headers: Mapping[str, str],
    ) -> dict[str, str]:
        self.validate_profile(profile)
        headers = {str(key): str(value) for key, value in client_headers.items()}
        if auth_mode in {AuthMode.PROVIDER_MANAGED, AuthMode.NO_AUTH}:
            headers = {
                key: value for key, value in headers.items() if key.lower() not in _AUTH_HEADERS
            }
        if auth_mode is AuthMode.PROVIDER_MANAGED:
            if not secret_scheme or secret_value is None:
                raise ProviderValidationError("provider-managed route has no configured secret")
            if secret_scheme == "bearer":
                headers["Authorization"] = f"Bearer {secret_value}"
            elif secret_scheme == "x-api-key":
                headers["X-API-Key"] = secret_value
            elif secret_scheme == "api-key":
                headers["api-key"] = secret_value
            else:
                raise ProviderValidationError("unsupported secret scheme")
        return headers

    def map_model(self, profile: ProviderProfile, model: str) -> str:
        return profile.model_policy().map_model(model)

    async def health_check(
        self, profile: ProviderProfile, *, secret_scheme: str | None, secret_value: str | None
    ) -> ProbeResult:
        headers = self.build_headers(
            profile,
            auth_mode=AuthMode.PROVIDER_MANAGED if secret_value is not None else AuthMode.NO_AUTH,
            secret_scheme=secret_scheme,
            secret_value=secret_value,
            client_headers={},
        )
        return await PinnedTransport().probe(
            profile.base_url,
            headers=headers,
            allow_private=False,
            timeout_seconds=min(profile.timeout_seconds, 10.0),
        )


class AdapterRegistry:
    def __init__(self) -> None:
        self._adapters: dict[str, ProviderAdapter] = {
            "openai_compatible": OpenAICompatibleAdapter(),
        }

    def get(self, adapter_type: str) -> ProviderAdapter:
        try:
            return self._adapters[adapter_type]
        except KeyError as exc:
            raise ProviderValidationError(
                f"provider adapter {adapter_type!r} is not enabled"
            ) from exc

    def supported(self) -> tuple[str, ...]:
        return tuple(sorted(self._adapters))


adapter_registry = AdapterRegistry()
