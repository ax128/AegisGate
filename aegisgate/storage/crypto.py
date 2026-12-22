"""Reversible encryption for redaction mappings using Fernet (AES-128-CBC + HMAC).

Encryption key is loaded from AEGIS_ENCRYPTION_KEY env var.  When absent the
module auto-generates a persistent key file at ``<config_dir>/aegis_fernet.key``
on first use.  The key file is created with owner-only permissions (0o600).

Key rotation is supported via MultiFernet: the previous key is kept in
``<config_dir>/aegis_fernet_prev.key`` so that existing ciphertext encrypted
with the old key remains decodable during the transition window.
"""

from __future__ import annotations

import json
import os
import tempfile
import threading
from pathlib import Path

from cryptography.fernet import Fernet, InvalidToken, MultiFernet

from aegisgate.config.paths import config_dir
from aegisgate.util.logger import logger

# _fernet_instance may be a bare Fernet or a MultiFernet (key rotation window).
_fernet_instance: Fernet | MultiFernet | None = None
_fernet_lock = threading.Lock()
_FERNET_KEY_FILE = "aegis_fernet.key"
_FERNET_PREV_KEY_FILE = "aegis_fernet_prev.key"


def _config_dir() -> Path:
    """Resolve the runtime config directory.

    Shared with the console's key-management page, which writes the files this
    module reads: a second copy of this rule is how a rotation once landed
    somewhere ``crypto`` never looks.
    """
    return config_dir()


def encryption_key_from_env() -> str:
    """Non-empty ``AEGIS_ENCRYPTION_KEY``, or ``""`` when the key file is used.

    The same strip decides both "crypto will ignore the file" and "the console
    must refuse to rotate that file". A whitespace-only value is unset.
    """
    return os.environ.get("AEGIS_ENCRYPTION_KEY", "").strip()


def _atomic_write_text(path: Path, value: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp_path: Path | None = None
    try:
        with tempfile.NamedTemporaryFile(
            "w", encoding="utf-8", delete=False, dir=str(path.parent), prefix=f".{path.name}.", suffix=".tmp"
        ) as tmp:
            tmp_path = Path(tmp.name)
            tmp.write(value)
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


def _load_or_generate_key() -> bytes:
    """Return Fernet key bytes, creating a new key file if needed."""
    # 1. Prefer explicit env var
    env_key = encryption_key_from_env()
    if env_key:
        return env_key.encode("utf-8")

    primary_path = _config_dir() / _FERNET_KEY_FILE
    if primary_path.is_file():
        raw = primary_path.read_text(encoding="utf-8").strip()
        if raw:
            logger.info("crypto: loaded Fernet key from %s", primary_path)
            return raw.encode("utf-8")

    # 3. Auto-generate
    key = Fernet.generate_key()
    primary_path.parent.mkdir(parents=True, exist_ok=True)
    try:
        _atomic_write_text(primary_path, key.decode("utf-8"))
        logger.info("crypto: generated new Fernet key at %s", primary_path)
    except PermissionError as exc:
        raise RuntimeError(
            "crypto: could not write Fernet key file at "
            f"{primary_path}; refusing insecure fallback and requiring a writable config dir or explicit AEGIS_ENCRYPTION_KEY"
        ) from exc
    return key


def _get_fernet() -> Fernet | MultiFernet:
    global _fernet_instance
    if _fernet_instance is None:
        with _fernet_lock:
            if _fernet_instance is None:
                current = Fernet(_load_or_generate_key())
                prev_raw = _load_prev_key()
                if prev_raw:
                    try:
                        _fernet_instance = MultiFernet([current, Fernet(prev_raw)])
                        logger.info("crypto: MultiFernet initialized (current + prev key)")
                    except Exception:
                        logger.warning("crypto: failed to load prev key for MultiFernet; falling back to single key")
                        _fernet_instance = current
                else:
                    _fernet_instance = current
    return _fernet_instance


def _load_prev_key() -> bytes | None:
    """Load the previous Fernet key (kept for rotation window decryption)."""
    prev_path = _config_dir() / _FERNET_PREV_KEY_FILE
    if prev_path.is_file():
        raw = prev_path.read_text(encoding="utf-8").strip()
        if raw:
            return raw.encode("utf-8")
    return None


def save_prev_key(key_bytes: bytes) -> None:
    """Persist the current key as the previous key before rotation.

    Called by the UI key-rotation endpoint before writing the new key.
    Failures propagate. Swallowing them used to let rotation replace the
    current key anyway, so ciphertext from the previous key would no longer
    open.
    """
    prev_path = _config_dir() / _FERNET_PREV_KEY_FILE
    try:
        _atomic_write_text(prev_path, key_bytes.decode("utf-8"))
        logger.info("crypto: saved previous Fernet key to %s", prev_path)
    except Exception as exc:
        logger.warning("crypto: failed to save previous key: %s", exc)
        raise


def ensure_key() -> None:
    """Eagerly load or generate the Fernet key. Call at startup to surface errors early."""
    _get_fernet()


def encrypt_mapping(mapping: dict[str, str]) -> str:
    raw = json.dumps(mapping, ensure_ascii=False).encode("utf-8")
    return _get_fernet().encrypt(raw).decode("utf-8")


def decrypt_mapping(payload: str) -> dict[str, str]:
    try:
        raw = _get_fernet().decrypt(payload.encode("utf-8"))
        return json.loads(raw.decode("utf-8"))
    except InvalidToken:
        logger.warning(
            "crypto: decrypt_mapping failed with InvalidToken; "
            "rejecting payload (base64 plaintext fallback removed for security)"
        )
        raise


_WHITELIST_KEY_PREFIX = "encwk:v1:"
_SECRET_PREFIX = "encsec:v1:"


def encrypt_secret(value: str) -> str:
    """Encrypt a Provider secret without exposing it through the KV mapping API."""
    if not value:
        raise ValueError("secret value cannot be empty")
    token = _get_fernet().encrypt(value.encode("utf-8")).decode("utf-8")
    return f"{_SECRET_PREFIX}{token}"


def decrypt_secret(value: str) -> str:
    if not value or not value.startswith(_SECRET_PREFIX):
        raise InvalidToken
    token = value[len(_SECRET_PREFIX):]
    return _get_fernet().decrypt(token.encode("utf-8")).decode("utf-8")


def encrypt_whitelist_key(value: str) -> str:
    if not value:
        return value
    token = _get_fernet().encrypt(value.encode("utf-8")).decode("utf-8")
    return f"{_WHITELIST_KEY_PREFIX}{token}"


def decrypt_whitelist_key(value: str) -> str:
    if not value or not value.startswith(_WHITELIST_KEY_PREFIX):
        return value
    token = value[len(_WHITELIST_KEY_PREFIX):]
    try:
        return _get_fernet().decrypt(token.encode("utf-8")).decode("utf-8")
    except InvalidToken:
        logger.warning("crypto: decrypt_whitelist_key failed with InvalidToken")
        return ""

