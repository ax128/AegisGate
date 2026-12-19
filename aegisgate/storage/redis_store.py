"""Redis-backed mapping and pending-confirmation store."""

from __future__ import annotations

from typing import Any, Callable, cast

from aegisgate.storage._helpers import MIN_MAPPING_TTL_SECONDS
from aegisgate.storage.crypto import (
    decrypt_mapping,
    encrypt_mapping,
)
from aegisgate.storage.kv import KVStore

try:
    import redis as redis_module  # type: ignore[import-not-found, reportMissingImports]
except ImportError:  # pragma: no cover - optional dependency
    redis_module = None


def _to_str(value: Any) -> str:
    if isinstance(value, bytes):
        return value.decode("utf-8", errors="replace")
    return str(value)


def _is_getdel_unsupported(exc: BaseException) -> bool:
    message = str(exc).lower()
    if "unknown command" in message or "wrong number of arguments" in message:
        return True
    return False


class RedisKVStore(KVStore):
    def __init__(self, *, redis_url: str, key_prefix: str = "aegisgate") -> None:
        if redis_module is None:  # pragma: no cover - depends on optional package
            raise RuntimeError(
                "redis package is not installed, cannot use RedisKVStore"
            )
        self.client: Any = redis_module.Redis.from_url(
            redis_url, decode_responses=False
        )
        self.key_prefix = key_prefix.strip() or "aegisgate"

    def close(self) -> None:
        # Hot-reload can swap Redis backends repeatedly; close pooled sockets
        # so old clients do not accumulate across reloads or shutdown.
        close_method = getattr(self.client, "close", None)
        if callable(close_method):
            close_method()
        connection_pool = getattr(self.client, "connection_pool", None)
        disconnect = getattr(connection_pool, "disconnect", None)
        if callable(disconnect):
            disconnect()

    def _mapping_key(self, session_id: str, request_id: str) -> str:
        return f"{self.key_prefix}:mapping:{session_id}:{request_id}"

    def set_mapping(
        self, session_id: str, request_id: str, mapping: dict[str, str]
    ) -> None:
        from aegisgate.config.settings import settings as _settings
        payload = encrypt_mapping(mapping)
        # C-03/H-19: Always set a TTL so redaction mappings cannot accumulate
        # indefinitely in Redis memory.  Use pending_data_ttl_seconds with a
        # small safety buffer so in-flight restorations are not cut short.
        ttl = max(3600, int(_settings.pending_data_ttl_seconds) + MIN_MAPPING_TTL_SECONDS)
        self.client.set(self._mapping_key(session_id, request_id), payload, ex=ttl)

    def get_mapping(self, session_id: str, request_id: str) -> dict[str, str]:
        payload = self.client.get(self._mapping_key(session_id, request_id))
        if not payload:
            return {}
        return decrypt_mapping(_to_str(payload))

    def consume_mapping(self, session_id: str, request_id: str) -> dict[str, str]:
        """Consume a mapping with one atomic Redis operation.

        GETDEL is preferred on modern Redis. ``register_script`` provides the
        same atomic read/delete semantics on older Redis versions. A WATCH
        conflict is fail-closed; there is deliberately no GET+DELETE fallback
        that could let two consumers restore the same secret.
        """
        key = self._mapping_key(session_id, request_id)
        getdel = getattr(self.client, "getdel", None)
        if callable(getdel):
            try:
                payload = getdel(key)
            except Exception as exc:
                # redis-py exposes getdel even when the server is older than
                # Redis 6.2. Only that capability error may fall back; network,
                # auth and data errors must remain visible to the caller.
                if not _is_getdel_unsupported(exc):
                    raise
                payload = self._consume_with_lua_or_watch(key)
        else:
            payload = self._consume_with_lua_or_watch(key)
        if not payload:
            return {}
        return decrypt_mapping(_to_str(payload))

    def _consume_with_lua_or_watch(self, key: str) -> Any:
        register_script = getattr(self.client, "register_script", None)
        if callable(register_script):
            script = register_script(
                "local value = redis.call('GET', KEYS[1]); "
                "if value then redis.call('DEL', KEYS[1]); end; "
                "return value"
            )
            return cast(Callable[..., Any], script)(keys=[key])

        pipe = self.client.pipeline()
        try:
            pipe.watch(key)
            payload = pipe.get(key)
            pipe.multi()
            pipe.delete(key)
            pipe.execute()
            return payload
        except Exception as exc:
            watch_error = getattr(redis_module, "WatchError", None)
            if watch_error is not None and isinstance(exc, watch_error):
                raise RuntimeError(
                    "atomic Redis mapping consume failed after WATCH conflict"
                ) from exc
            raise
        finally:
            pipe.reset()
