"""Gateway key and proxy token file management."""

from __future__ import annotations

import os
import secrets
import tempfile
import threading
from pathlib import Path

from aegisgate.config.paths import config_dir
from aegisgate.config.settings import settings
from aegisgate.util.logger import logger
from aegisgate.util.redaction_whitelist import normalize_whitelist_keys


def _key_file(name: str) -> Path:
    """Where a key file lives — the same resolver the console and crypto use.

    These two keys used to resolve ``<cwd>/config`` unconditionally while
    ``storage/crypto`` honoured ``AEGIS_CONFIG_DIR``. Leaving them behind while
    the console moved onto the shared resolver would just relocate the split:
    the console would read and rotate a gateway key that this module never
    looks at.
    """
    return config_dir() / name


def _legacy_key_file(name: str) -> Path:
    """The pre-convergence location, still read so an upgrade cannot lock you out.

    Under an ``AEGIS_CONFIG_DIR`` layout the file is where the old resolver put
    it. Without this fallback, ``_ensure_gateway_key`` would find nothing at the
    new path and cheerfully *generate a new key* — silently invalidating every
    admin credential and the console password on upgrade.
    """
    return (Path.cwd() / "config" / name).resolve()


def _read_key_file(name: str) -> tuple[str, Path] | None:
    """First existing, non-empty copy of *name*, with its path."""
    primary = _key_file(name)
    legacy = _legacy_key_file(name)
    for candidate in (primary, legacy) if primary != legacy else (primary,):
        try:
            if not candidate.is_file():
                continue
            stored = candidate.read_text(encoding="utf-8").strip()
        except OSError:
            continue
        if not stored:
            continue
        if candidate != primary:
            logger.warning(
                "%s read from the legacy path %s; AEGIS_CONFIG_DIR now resolves it to "
                "%s. Move the file so rotation from the console takes effect.",
                name,
                candidate,
                primary,
            )
        return stored, candidate
    return None


# ---------------------------------------------------------------------------
# Gateway key  (file-based)
# ---------------------------------------------------------------------------
_GATEWAY_KEY_FILE = "aegis_gateway.key"

_gateway_key_cached: str | None = None
_gateway_key_lock = threading.Lock()


def _atomic_write_key(path: Path, value: str) -> None:
    """Write a key as a complete 0600 file and atomically replace the target."""
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp_path: Path | None = None
    try:
        with tempfile.NamedTemporaryFile(
            "wb", delete=False, dir=str(path.parent), prefix=f".{path.name}.", suffix=".tmp"
        ) as tmp:
            tmp_path = Path(tmp.name)
            payload = value.encode("utf-8")
            view = memoryview(payload)
            while view:
                view = view[tmp.write(view):]
            tmp.flush()
            os.fsync(tmp.fileno())
        os.chmod(tmp_path, 0o600)
        os.replace(tmp_path, path)
        try:
            directory_fd = os.open(str(path.parent), os.O_RDONLY)
            try:
                os.fsync(directory_fd)
            finally:
                os.close(directory_fd)
        except OSError:
            pass
    except Exception:
        if tmp_path is not None:
            try:
                tmp_path.unlink(missing_ok=True)
            except OSError:
                pass
        raise


def _ensure_gateway_key() -> str:
    """Return the gateway key from config/aegis_gateway.key (auto-created on first run)."""
    global _gateway_key_cached

    with _gateway_key_lock:
        # If settings.gateway_key was set externally (e.g. tests / monkeypatch), honour it.
        current = (settings.gateway_key or "").strip()
        if current and current != _gateway_key_cached:
            _gateway_key_cached = current
            return current
        if _gateway_key_cached:
            return _gateway_key_cached

        existing = _read_key_file(_GATEWAY_KEY_FILE)
        if existing is not None:
            stored, source = existing
            settings.gateway_key = stored
            _gateway_key_cached = stored
            logger.info("gateway_key loaded from %s", source)
            return stored

        # Auto-generate and persist (first run). Writes always go to the primary
        # path, never the legacy one — a rotation must land where the console
        # and this module both read.
        key_path = _key_file(_GATEWAY_KEY_FILE)
        new_key = secrets.token_urlsafe(32)
        try:
            _atomic_write_key(key_path, new_key)
            logger.info("gateway_key auto-generated and saved to %s", key_path)
        except PermissionError as exc:
            raise RuntimeError(
                f"gateway_key: could not write required key file at {key_path}; refusing insecure fallback"
            ) from exc
        settings.gateway_key = new_key
        _gateway_key_cached = new_key
        return new_key


# ---------------------------------------------------------------------------
# Internal proxy token auto-generation (Caddy ↔ AegisGate auto-pairing)
# ---------------------------------------------------------------------------
_PROXY_TOKEN_FILE = "aegis_proxy_token.key"
_PROXY_TOKEN_HEADER = "x-aegis-proxy-token"
_proxy_token_value: str = ""
_proxy_token_lock = threading.Lock()


def _ensure_proxy_token() -> str:
    """Auto-generate an internal proxy token for Caddy ↔ AegisGate trust."""
    global _proxy_token_value

    with _proxy_token_lock:
        key_path = _key_file(_PROXY_TOKEN_FILE)
        existing = _read_key_file(_PROXY_TOKEN_FILE)
        if existing is not None:
            stored, source = existing
            _proxy_token_value = stored
            logger.info("proxy_token loaded from %s", source)
            return stored

        new_token = secrets.token_urlsafe(32)
        try:
            _atomic_write_key(key_path, new_token)
            logger.info("proxy_token auto-generated and saved to %s", key_path)
        except PermissionError as exc:
            raise RuntimeError(
                f"proxy_token: could not write required token file at {key_path}; refusing insecure fallback"
            ) from exc
        _proxy_token_value = new_token
        return new_token


def get_proxy_token_value() -> str:
    """Return the current proxy token value."""
    with _proxy_token_lock:
        return _proxy_token_value


def set_proxy_token_value(new: str) -> None:
    """Install *new* as the proxy token enforced by this process.

    Console rotation writes ``aegis_proxy_token.key`` and then calls this.
    ``get_proxy_token_value`` reads the cache filled at startup, so a file-only
    rotation left the previous token valid until the process restarted.
    """
    global _proxy_token_value

    with _proxy_token_lock:
        _proxy_token_value = new


# ---------------------------------------------------------------------------
# Shared validation constants (used by gateway.py and gateway_ui_routes.py)
# ---------------------------------------------------------------------------
_FORBIDDEN_UPSTREAM_BASE_EXAMPLES = frozenset(
    u.rstrip("/").lower()
    for u in (
        "https://your-upstream.example.com/v1",
        "http://your-upstream.example.com/v1",
    )
)


def _normalize_input_upstream_base(value: object) -> str:
    return value.strip().rstrip("/") if isinstance(value, str) else ""


def _is_forbidden_upstream_base_example(value: object) -> bool:
    normalized = _normalize_input_upstream_base(value).lower()
    return bool(normalized) and normalized in _FORBIDDEN_UPSTREAM_BASE_EXAMPLES


# The forwarder already refuses a malformed upstream — but only at request time,
# via adapters.openai_compat.upstream._normalize_upstream_base. Registering one
# through the console therefore "succeeded" and then failed on the first real
# request with nothing in the UI to explain it. These messages are checked
# against that same function rather than restating its rules, so the console can
# never accept a base the forwarder will refuse.
_UPSTREAM_BASE_ERRORS: dict[str, str] = {
    "invalid_upstream_scheme": "上游地址必须以 http:// 或 https:// 开头",
    "invalid_upstream_host": "上游地址缺少主机名",
    "invalid_upstream_query_fragment": "上游地址不能带查询参数或 # 片段",
}


def upstream_base_error(value: object) -> str | None:
    """Return why *value* is unusable as an upstream base, or ``None`` if it is fine."""
    candidate = _normalize_input_upstream_base(value)
    if not candidate:
        return "上游地址为必填"
    # Imported here: the adapter package pulls in the forwarding stack, which
    # imports this module back.
    from urllib.parse import urlparse

    from aegisgate.adapters.openai_compat.upstream import _normalize_upstream_base

    try:
        _normalize_upstream_base(candidate)
    except ValueError as exc:
        return _UPSTREAM_BASE_ERRORS.get(str(exc), f"上游地址无效：{exc}")
    # Stricter than the forwarder on purpose: credentials in the URL end up in
    # every log line that records the upstream, and an upstream key belongs in a
    # header. Refusing them here narrows what can be stored, never widens it.
    if "@" in urlparse(candidate).netloc:
        return "上游地址不能包含用户名或密码，请改用请求头传递凭据"
    return None


def _normalize_required_whitelist_list(value: object) -> list[str] | None:
    if not isinstance(value, list):
        return None
    return normalize_whitelist_keys(value)
