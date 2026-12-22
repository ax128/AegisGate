"""Typed provider control-plane models and URL canonicalisation."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from enum import Enum
from typing import Any, Literal
from urllib.parse import urlparse, urlunparse


class ProviderValidationError(ValueError):
    """Raised when a provider control-plane value is unsafe or malformed."""


class AuthMode(str, Enum):
    PROVIDER_MANAGED = "provider_managed"
    LEGACY_PASSTHROUGH = "legacy_passthrough"
    NO_AUTH = "no_auth"


_ALLOWED_ADAPTERS = {"openai_compatible", "anthropic_compatible", "relay_compatible"}
_ALLOWED_SECRET_SCHEMES = {"bearer", "x-api-key", "api-key"}
_ALLOWED_PRESETS = {"strict", "balanced", "internal_service", "compatibility"}


def normalize_origin(value: str) -> str:
    """Return an origin without path, credentials, query, or fragment."""
    raw = str(value or "").strip().rstrip("/")
    parsed = urlparse(raw)
    if parsed.scheme.lower() not in {"http", "https"}:
        raise ProviderValidationError("origin must use http or https")
    if not parsed.hostname or parsed.username is not None or parsed.password is not None:
        raise ProviderValidationError("origin must not contain userinfo")
    if parsed.query or parsed.fragment:
        raise ProviderValidationError("origin must not contain query or fragment")
    if parsed.path not in {"", "/"}:
        raise ProviderValidationError("origin must not contain a path; use path_prefix")
    # urlparse keeps IPv6 brackets in netloc; reconstructing from hostname would
    # lose port and bracket details, so use the validated netloc as supplied.
    netloc = parsed.netloc
    if not netloc:
        raise ProviderValidationError("origin must contain a host")
    return urlunparse((parsed.scheme.lower(), netloc, "", "", "", ""))


def normalize_path_prefix(value: str | None) -> str:
    raw = str(value or "").strip()
    if not raw or raw == "/":
        return ""
    if not raw.startswith("/") or raw.endswith("/"):
        raise ProviderValidationError("path_prefix must start with / and not end with /")
    if "?" in raw or "#" in raw or any(part in {".", ".."} for part in raw.split("/")):
        raise ProviderValidationError("path_prefix contains an unsafe path segment")
    return raw


def canonical_provider_base(origin: str, path_prefix: str = "") -> str:
    return f"{normalize_origin(origin)}{normalize_path_prefix(path_prefix)}"


def _clean_id(value: str, label: str) -> str:
    result = str(value or "").strip()
    if not result or len(result) > 160 or any(ch in result for ch in "\r\n"):
        raise ProviderValidationError(f"{label} is invalid")
    return result


@dataclass(frozen=True, slots=True)
class ModelPolicy:
    default_model: str | None = None
    aliases: dict[str, str] = field(default_factory=dict)
    allowed_models: tuple[str, ...] = ()
    version: int = 1

    def __post_init__(self) -> None:
        if self.default_model is not None and not str(self.default_model).strip():
            object.__setattr__(self, "default_model", None)
        aliases = {
            str(key).strip(): str(value).strip()
            for key, value in dict(self.aliases).items()
            if str(key).strip() and str(value).strip()
        }
        allowed = tuple(sorted({str(item).strip() for item in self.allowed_models if str(item).strip()}))
        object.__setattr__(self, "aliases", aliases)
        object.__setattr__(self, "allowed_models", allowed)
        if self.version < 1:
            raise ProviderValidationError("model policy version must be positive")

    def map_model(self, model: str) -> str:
        requested = str(model or "").strip()
        mapped = self.aliases.get(requested, requested)
        if self.allowed_models and mapped not in self.allowed_models:
            raise ProviderValidationError("model is not allowed by the route policy")
        return mapped

    def to_payload(self) -> dict[str, Any]:
        return {
            "default_model": self.default_model,
            "aliases": dict(self.aliases),
            "allowed_models": list(self.allowed_models),
            "version": self.version,
        }

    @classmethod
    def from_payload(cls, payload: object) -> "ModelPolicy":
        if not isinstance(payload, dict):
            raise ProviderValidationError("model_policy must be an object")
        return cls(
            default_model=payload.get("default_model"),
            aliases=payload.get("aliases", {}),
            allowed_models=tuple(payload.get("allowed_models", ())),
            version=int(payload.get("version", 1)),
        )


@dataclass(frozen=True, slots=True)
class SecurityProfile:
    id: str
    preset: Literal["strict", "balanced", "internal_service", "compatibility"] = "balanced"
    filter_overrides: dict[str, bool] = field(default_factory=dict)
    request_redaction: bool = True
    response_filtering: bool = True
    max_request_bytes: int = 12_000_000
    max_response_bytes: int = 2_000_000
    allow_private_target: bool = False
    public_exposure: Literal["internal", "public"] = "internal"
    audit_mode: str = "standard"
    version: int = 1

    def __post_init__(self) -> None:
        object.__setattr__(self, "id", _clean_id(self.id, "security profile id"))
        if self.preset not in _ALLOWED_PRESETS:
            raise ProviderValidationError("unsupported security profile preset")
        if self.public_exposure not in {"internal", "public"}:
            raise ProviderValidationError("public_exposure must be internal or public")
        if self.max_request_bytes <= 0 or self.max_response_bytes <= 0:
            raise ProviderValidationError("security profile byte limits must be positive")
        overrides = {
            str(key): bool(value) for key, value in dict(self.filter_overrides).items()
        }
        if not self.request_redaction or not self.response_filtering:
            raise ProviderValidationError(
                "Provider security profiles cannot disable baseline filtering"
            )
        if any(not value for value in overrides.values()):
            raise ProviderValidationError(
                "Provider security profiles cannot disable individual filters"
            )
        object.__setattr__(self, "filter_overrides", overrides)

    def to_payload(self) -> dict[str, Any]:
        payload = asdict(self)
        return payload

    @classmethod
    def from_payload(cls, payload: object) -> "SecurityProfile":
        if not isinstance(payload, dict):
            raise ProviderValidationError("security_profile must be an object")
        return cls(**payload)


@dataclass(frozen=True, slots=True)
class ProviderProfile:
    id: str
    name: str
    adapter_type: str
    origin: str
    path_prefix: str = ""
    credential_ref: str | None = None
    default_model: str | None = None
    model_aliases: dict[str, str] = field(default_factory=dict)
    allowed_models: tuple[str, ...] = ()
    timeout_seconds: float = 60.0
    retry_policy: dict[str, Any] = field(default_factory=dict)
    enabled: bool = True
    security_profile_id: str = "balanced"
    version: int = 1

    def __post_init__(self) -> None:
        object.__setattr__(self, "id", _clean_id(self.id, "provider id"))
        name = str(self.name or "").strip()
        if not name or len(name) > 200:
            raise ProviderValidationError("provider name is invalid")
        object.__setattr__(self, "name", name)
        if self.adapter_type not in _ALLOWED_ADAPTERS:
            raise ProviderValidationError("unsupported provider adapter")
        object.__setattr__(self, "origin", normalize_origin(self.origin))
        object.__setattr__(self, "path_prefix", normalize_path_prefix(self.path_prefix))
        if self.timeout_seconds <= 0 or self.timeout_seconds > 3600:
            raise ProviderValidationError("timeout_seconds must be between 0 and 3600")
        object.__setattr__(self, "credential_ref", str(self.credential_ref).strip() if self.credential_ref else None)
        object.__setattr__(self, "model_aliases", {
            str(key).strip(): str(value).strip()
            for key, value in dict(self.model_aliases).items()
            if str(key).strip() and str(value).strip()
        })
        object.__setattr__(self, "allowed_models", tuple(sorted({
            str(item).strip() for item in self.allowed_models if str(item).strip()
        })))
        object.__setattr__(self, "retry_policy", dict(self.retry_policy))
        if self.version < 1:
            raise ProviderValidationError("provider version must be positive")

    @property
    def base_url(self) -> str:
        return canonical_provider_base(self.origin, self.path_prefix)

    def model_policy(self) -> ModelPolicy:
        return ModelPolicy(
            default_model=self.default_model,
            aliases=self.model_aliases,
            allowed_models=self.allowed_models,
            version=self.version,
        )

    def to_payload(self) -> dict[str, Any]:
        payload = asdict(self)
        payload["allowed_models"] = list(self.allowed_models)
        return payload

    @classmethod
    def from_payload(cls, payload: object) -> "ProviderProfile":
        if not isinstance(payload, dict):
            raise ProviderValidationError("provider must be an object")
        return cls(
            **{
                **payload,
                "allowed_models": tuple(payload.get("allowed_models", ())),
            }
        )


@dataclass(frozen=True, slots=True)
class RouteBinding:
    id: str
    client_token: str
    provider_id: str
    protocol: str = "openai"
    auth_mode: AuthMode = AuthMode.PROVIDER_MANAGED
    security_profile_id: str = "balanced"
    model_policy: ModelPolicy = field(default_factory=ModelPolicy)
    enabled: bool = True
    version: int = 1

    def __post_init__(self) -> None:
        object.__setattr__(self, "id", _clean_id(self.id, "route id"))
        token = str(self.client_token or "").strip()
        if not token or len(token) > 512 or any(ch in token for ch in "/?#\r\n"):
            raise ProviderValidationError("client_token is invalid")
        object.__setattr__(self, "client_token", token)
        object.__setattr__(self, "provider_id", _clean_id(self.provider_id, "provider id"))
        if self.protocol not in {"openai", "openai_compatible"}:
            raise ProviderValidationError("only the OpenAI-compatible protocol is enabled")
        mode = self.auth_mode if isinstance(self.auth_mode, AuthMode) else AuthMode(str(self.auth_mode))
        object.__setattr__(self, "auth_mode", mode)
        if self.version < 1:
            raise ProviderValidationError("route version must be positive")

    def to_payload(self) -> dict[str, Any]:
        payload = asdict(self)
        payload["auth_mode"] = self.auth_mode.value
        payload["model_policy"] = self.model_policy.to_payload()
        return payload

    @classmethod
    def from_payload(cls, payload: object) -> "RouteBinding":
        if not isinstance(payload, dict):
            raise ProviderValidationError("route must be an object")
        return cls(
            **{
                **payload,
                "auth_mode": AuthMode(payload.get("auth_mode", AuthMode.PROVIDER_MANAGED)),
                "model_policy": ModelPolicy.from_payload(payload.get("model_policy", {})),
            }
        )


@dataclass(frozen=True, slots=True)
class SecretMetadata:
    secret_ref: str
    scheme: str
    version: int
    configured: bool = True
    revoked: bool = False

    def __post_init__(self) -> None:
        object.__setattr__(self, "secret_ref", _clean_id(self.secret_ref, "secret ref"))
        if self.scheme not in _ALLOWED_SECRET_SCHEMES:
            raise ProviderValidationError("unsupported secret scheme")
        if self.version < 1:
            raise ProviderValidationError("secret version must be positive")

    def to_payload(self) -> dict[str, Any]:
        return {
            "secret_ref": self.secret_ref,
            "scheme": self.scheme,
            "version": self.version,
            "configured": self.configured,
            "revoked": self.revoked,
        }


def validate_secret_scheme(scheme: str) -> str:
    value = str(scheme or "").strip().lower()
    if value not in _ALLOWED_SECRET_SCHEMES:
        raise ProviderValidationError("scheme must be bearer, x-api-key, or api-key")
    return value
