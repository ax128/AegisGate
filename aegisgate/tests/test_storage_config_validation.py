"""Fail-fast backend configuration and one-shot Redis consumption tests."""

from __future__ import annotations

from types import SimpleNamespace

import pytest
from pydantic import ValidationError

from aegisgate.config.settings import Settings
from aegisgate.storage.redis_store import RedisKVStore


def test_unknown_storage_backend_fails_fast() -> None:
    with pytest.raises(ValidationError, match="storage_backend"):
        Settings(_env_file=None, storage_backend="cassandra")


def test_postgresql_compatibility_alias_normalizes(monkeypatch) -> None:
    monkeypatch.setattr(
        "aegisgate.config.settings.importlib.util.find_spec",
        lambda name: SimpleNamespace(name=name),
    )
    configured = Settings(
        _env_file=None,
        storage_backend="postgresql",
        postgres_dsn="postgresql://gateway@db/aegis",
    )
    assert configured.storage_backend == "postgres"


def test_redis_watch_conflict_fails_closed(monkeypatch) -> None:
    class WatchError(Exception):
        pass

    class Pipe:
        def watch(self, _key: str) -> None:
            raise WatchError("conflict")

        def reset(self) -> None:
            return None

    store = RedisKVStore.__new__(RedisKVStore)
    store.client = type("Client", (), {"pipeline": lambda self: Pipe()})()
    store.key_prefix = "aegisgate"
    import aegisgate.storage.redis_store as redis_store

    monkeypatch.setattr(redis_store, "redis_module", SimpleNamespace(WatchError=WatchError))
    with pytest.raises(RuntimeError, match="atomic Redis mapping consume failed"):
        store.consume_mapping("session", "request")


def test_redis_getdel_is_used_for_atomic_consume(monkeypatch) -> None:
    store = RedisKVStore.__new__(RedisKVStore)
    calls: list[str] = []

    class Client:
        def getdel(self, key: str) -> bytes:
            calls.append(key)
            return b"not-a-valid-encrypted-mapping"

    store.client = Client()
    store.key_prefix = "aegisgate"
    monkeypatch.setattr(
        "aegisgate.storage.redis_store.decrypt_mapping",
        lambda value: {"payload": value},
    )
    assert store.consume_mapping("session", "request") == {
        "payload": "not-a-valid-encrypted-mapping"
    }
    assert calls == ["aegisgate:mapping:session:request"]
