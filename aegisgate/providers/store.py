"""Independent SQLite control store for Provider configuration.

This store is intentionally not a ``KVStore`` implementation.  KVStore is the
redaction mapping abstraction; Provider records need multi-entity transactions,
CAS versions, and a stable control-plane database.
"""

from __future__ import annotations

import hashlib
import json
import os
import sqlite3
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Generic, TypeVar

from aegisgate.config.paths import config_dir
from aegisgate.config.settings import settings
from aegisgate.providers.models import (
    ModelPolicy,
    ProviderProfile,
    RouteBinding,
    SecurityProfile,
    SecretMetadata,
    validate_secret_scheme,
)

T = TypeVar("T")


def _resolve_control_db_path(configured: str | Path) -> Path:
    """Resolve the control DB beside runtime config, honouring AEGIS_CONFIG_DIR."""
    path = Path(configured).expanduser()
    if path.is_absolute():
        return path
    parts = path.parts
    if parts and parts[0] == "config":
        relative = Path(*parts[1:]) if len(parts) > 1 else Path()
        return (config_dir() / relative).resolve()
    return (config_dir() / path).resolve()


class ControlStoreError(RuntimeError):
    """Base class for control-plane persistence failures."""


class ControlStoreConflict(ControlStoreError):
    def __init__(self, resource: str, resource_id: str, current_etag: str | None = None):
        self.resource = resource
        self.resource_id = resource_id
        self.current_etag = current_etag
        super().__init__(f"{resource} {resource_id} changed concurrently")


class ControlStoreNotFound(ControlStoreError):
    pass


class ControlStoreInUse(ControlStoreError):
    pass


@dataclass(frozen=True, slots=True)
class StoredRecord(Generic[T]):
    value: T
    etag: str


@dataclass(frozen=True, slots=True)
class StoredSecret:
    metadata: SecretMetadata
    ciphertext: str
    key_version: str


class ControlStore:
    """Transactional control-plane store backed by its own SQLite database."""

    def __init__(self, db_path: str | Path | None = None) -> None:
        configured = db_path if db_path is not None else settings.provider_control_db_path
        self.db_path = _resolve_control_db_path(configured)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        self._init_db()
        self._restrict_db_files()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self.db_path), timeout=5.0)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA busy_timeout=5000")
        conn.execute("PRAGMA journal_mode=WAL")
        conn.execute("PRAGMA synchronous=FULL")
        self._restrict_db_files()
        return conn

    def _restrict_db_files(self) -> None:
        for candidate in (
            self.db_path,
            Path(f"{self.db_path}-wal"),
            Path(f"{self.db_path}-shm"),
        ):
            try:
                if candidate.exists():
                    os.chmod(candidate, 0o600)
            except OSError:
                pass

    def _init_db(self) -> None:
        with self._lock, self._connect() as conn:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS provider_profiles (
                    id TEXT PRIMARY KEY,
                    payload TEXT NOT NULL,
                    version INTEGER NOT NULL,
                    etag TEXT NOT NULL,
                    updated_at INTEGER NOT NULL
                );
                CREATE TABLE IF NOT EXISTS route_bindings (
                    id TEXT PRIMARY KEY,
                    client_token TEXT NOT NULL UNIQUE,
                    payload TEXT NOT NULL,
                    version INTEGER NOT NULL,
                    etag TEXT NOT NULL,
                    updated_at INTEGER NOT NULL
                );
                CREATE TABLE IF NOT EXISTS security_profiles (
                    id TEXT PRIMARY KEY,
                    payload TEXT NOT NULL,
                    version INTEGER NOT NULL,
                    etag TEXT NOT NULL,
                    updated_at INTEGER NOT NULL
                );
                CREATE TABLE IF NOT EXISTS secret_versions (
                    secret_ref TEXT NOT NULL,
                    version INTEGER NOT NULL,
                    scheme TEXT NOT NULL,
                    ciphertext TEXT NOT NULL,
                    key_version TEXT NOT NULL,
                    created_at INTEGER NOT NULL,
                    revoked_at INTEGER,
                    PRIMARY KEY (secret_ref, version)
                );
                CREATE INDEX IF NOT EXISTS idx_secret_versions_active
                    ON secret_versions(secret_ref, revoked_at, version DESC);
                """
            )

    @staticmethod
    def _etag(payload: dict[str, Any], version: int) -> str:
        raw = json.dumps(
            {"version": version, "payload": payload},
            sort_keys=True,
            ensure_ascii=False,
            separators=(",", ":"),
        ).encode("utf-8")
        return '"' + hashlib.sha256(raw).hexdigest()[:32] + '"'

    @staticmethod
    def _decode(row: sqlite3.Row) -> dict[str, Any]:
        try:
            payload = json.loads(str(row["payload"]))
        except (TypeError, ValueError) as exc:
            raise ControlStoreError("control store payload is corrupted") from exc
        if not isinstance(payload, dict):
            raise ControlStoreError("control store payload is not an object")
        return payload

    @staticmethod
    def _check_expected(
        *, resource: str, resource_id: str, current: sqlite3.Row | None, expected_version: int | None
    ) -> None:
        if expected_version is None:
            return
        if current is None or int(current["version"]) != expected_version:
            raise ControlStoreConflict(
                resource,
                resource_id,
                str(current["etag"]) if current is not None else None,
            )

    def _record(self, row: sqlite3.Row, factory) -> StoredRecord[Any]:
        return StoredRecord(factory(self._decode(row)), str(row["etag"]))

    def _get_row(self, table: str, resource_id: str) -> sqlite3.Row | None:
        if table not in {"provider_profiles", "route_bindings", "security_profiles"}:
            raise ValueError("invalid control store table")
        with self._lock, self._connect() as conn:
            return conn.execute(f"SELECT * FROM {table} WHERE id = ?", (resource_id,)).fetchone()

    def get_provider(self, provider_id: str) -> StoredRecord[ProviderProfile] | None:
        row = self._get_row("provider_profiles", provider_id)
        return self._record(row, ProviderProfile.from_payload) if row else None

    def list_providers(self) -> list[StoredRecord[ProviderProfile]]:
        with self._lock, self._connect() as conn:
            rows = conn.execute("SELECT * FROM provider_profiles ORDER BY id").fetchall()
        return [self._record(row, ProviderProfile.from_payload) for row in rows]

    def create_provider(self, provider: ProviderProfile) -> StoredRecord[ProviderProfile]:
        payload = provider.to_payload()
        now = int(time.time())
        etag = self._etag(payload, 1)
        with self._lock, self._connect() as conn:
            try:
                conn.execute(
                    "INSERT INTO provider_profiles(id,payload,version,etag,updated_at) VALUES(?,?,?,?,?)",
                    (provider.id, json.dumps(payload, ensure_ascii=False, sort_keys=True), 1, etag, now),
                )
            except sqlite3.IntegrityError as exc:
                raise ControlStoreConflict("provider", provider.id) from exc
        return StoredRecord(ProviderProfile.from_payload({**payload, "version": 1}), etag)

    def update_provider(self, provider: ProviderProfile, expected_version: int) -> StoredRecord[ProviderProfile]:
        return self._update_record(
            table="provider_profiles",
            resource="provider",
            resource_id=provider.id,
            payload=provider.to_payload(),
            expected_version=expected_version,
            factory=ProviderProfile.from_payload,
        )

    def delete_provider(self, provider_id: str, expected_version: int) -> None:
        with self._lock, self._connect() as conn:
            conn.execute("BEGIN IMMEDIATE")
            row = conn.execute("SELECT * FROM provider_profiles WHERE id = ?", (provider_id,)).fetchone()
            self._check_expected(resource="provider", resource_id=provider_id, current=row, expected_version=expected_version)
            if row is None:
                raise ControlStoreNotFound(provider_id)
            route = conn.execute(
                "SELECT 1 FROM route_bindings WHERE json_extract(payload, '$.provider_id') = ? LIMIT 1",
                (provider_id,),
            ).fetchone()
            if route is not None:
                raise ControlStoreInUse(f"provider {provider_id} has route bindings")
            conn.execute("DELETE FROM provider_profiles WHERE id = ?", (provider_id,))

    def get_route(self, route_id: str) -> StoredRecord[RouteBinding] | None:
        row = self._get_row("route_bindings", route_id)
        return self._record(row, RouteBinding.from_payload) if row else None

    def get_route_by_token(self, client_token: str) -> StoredRecord[RouteBinding] | None:
        with self._lock, self._connect() as conn:
            row = conn.execute("SELECT * FROM route_bindings WHERE client_token = ?", (client_token,)).fetchone()
        return self._record(row, RouteBinding.from_payload) if row else None

    def list_routes(self) -> list[StoredRecord[RouteBinding]]:
        with self._lock, self._connect() as conn:
            rows = conn.execute("SELECT * FROM route_bindings ORDER BY id").fetchall()
        return [self._record(row, RouteBinding.from_payload) for row in rows]

    def create_route(self, route: RouteBinding) -> StoredRecord[RouteBinding]:
        payload = route.to_payload()
        now = int(time.time())
        etag = self._etag(payload, 1)
        with self._lock, self._connect() as conn:
            try:
                conn.execute(
                    "INSERT INTO route_bindings(id,client_token,payload,version,etag,updated_at) VALUES(?,?,?,?,?,?)",
                    (
                        route.id,
                        route.client_token,
                        json.dumps(payload, ensure_ascii=False, sort_keys=True),
                        1,
                        etag,
                        now,
                    ),
                )
            except sqlite3.IntegrityError as exc:
                raise ControlStoreConflict("route", route.id) from exc
        return StoredRecord(RouteBinding.from_payload({**payload, "version": 1}), etag)

    def update_route(self, route: RouteBinding, expected_version: int) -> StoredRecord[RouteBinding]:
        with self._lock, self._connect() as conn:
            conn.execute("BEGIN IMMEDIATE")
            current = conn.execute("SELECT * FROM route_bindings WHERE id = ?", (route.id,)).fetchone()
            self._check_expected(resource="route", resource_id=route.id, current=current, expected_version=expected_version)
            if current is None:
                raise ControlStoreNotFound(route.id)
            version = int(current["version"]) + 1
            payload = route.to_payload()
            payload["version"] = version
            etag = self._etag(payload, version)
            try:
                conn.execute(
                    "UPDATE route_bindings SET client_token=?,payload=?,version=?,etag=?,updated_at=? WHERE id=?",
                    (route.client_token, json.dumps(payload, ensure_ascii=False, sort_keys=True), version, etag, int(time.time()), route.id),
                )
            except sqlite3.IntegrityError as exc:
                raise ControlStoreConflict("route", route.id) from exc
        return StoredRecord(RouteBinding.from_payload(payload), etag)

    def delete_route(self, route_id: str, expected_version: int) -> None:
        with self._lock, self._connect() as conn:
            conn.execute("BEGIN IMMEDIATE")
            row = conn.execute("SELECT * FROM route_bindings WHERE id = ?", (route_id,)).fetchone()
            self._check_expected(resource="route", resource_id=route_id, current=row, expected_version=expected_version)
            if row is None:
                raise ControlStoreNotFound(route_id)
            conn.execute("DELETE FROM route_bindings WHERE id = ?", (route_id,))

    def get_security_profile(self, profile_id: str) -> StoredRecord[SecurityProfile] | None:
        row = self._get_row("security_profiles", profile_id)
        return self._record(row, SecurityProfile.from_payload) if row else None

    def list_security_profiles(self) -> list[StoredRecord[SecurityProfile]]:
        with self._lock, self._connect() as conn:
            rows = conn.execute("SELECT * FROM security_profiles ORDER BY id").fetchall()
        return [self._record(row, SecurityProfile.from_payload) for row in rows]

    def create_security_profile(self, profile: SecurityProfile) -> StoredRecord[SecurityProfile]:
        payload = profile.to_payload()
        etag = self._etag(payload, 1)
        with self._lock, self._connect() as conn:
            try:
                conn.execute(
                    "INSERT INTO security_profiles(id,payload,version,etag,updated_at) VALUES(?,?,?,?,?)",
                    (profile.id, json.dumps(payload, ensure_ascii=False, sort_keys=True), 1, etag, int(time.time())),
                )
            except sqlite3.IntegrityError as exc:
                raise ControlStoreConflict("security_profile", profile.id) from exc
        return StoredRecord(SecurityProfile.from_payload({**payload, "version": 1}), etag)

    def update_security_profile(self, profile: SecurityProfile, expected_version: int) -> StoredRecord[SecurityProfile]:
        return self._update_record(
            table="security_profiles",
            resource="security_profile",
            resource_id=profile.id,
            payload=profile.to_payload(),
            expected_version=expected_version,
            factory=SecurityProfile.from_payload,
        )

    def _update_record(self, *, table: str, resource: str, resource_id: str, payload: dict[str, Any], expected_version: int, factory) -> StoredRecord[Any]:
        with self._lock, self._connect() as conn:
            conn.execute("BEGIN IMMEDIATE")
            current = conn.execute(f"SELECT * FROM {table} WHERE id = ?", (resource_id,)).fetchone()
            self._check_expected(resource=resource, resource_id=resource_id, current=current, expected_version=expected_version)
            if current is None:
                raise ControlStoreNotFound(resource_id)
            version = int(current["version"]) + 1
            payload = dict(payload)
            payload["version"] = version
            etag = self._etag(payload, version)
            conn.execute(
                f"UPDATE {table} SET payload=?,version=?,etag=?,updated_at=? WHERE id=?",
                (json.dumps(payload, ensure_ascii=False, sort_keys=True), version, etag, int(time.time()), resource_id),
            )
        return StoredRecord(factory(payload), etag)

    def put_secret(
        self,
        *,
        secret_ref: str,
        scheme: str,
        ciphertext: str,
        key_version: str,
        expected_version: int | None = None,
    ) -> StoredSecret:
        scheme = validate_secret_scheme(scheme)
        if not ciphertext:
            raise ControlStoreError("secret ciphertext cannot be empty")
        with self._lock, self._connect() as conn:
            conn.execute("BEGIN IMMEDIATE")
            active = conn.execute(
                "SELECT version FROM secret_versions WHERE secret_ref=? AND revoked_at IS NULL ORDER BY version DESC LIMIT 1",
                (secret_ref,),
            ).fetchone()
            active_version = int(active["version"]) if active else 0
            if expected_version is not None and active_version != expected_version:
                raise ControlStoreConflict("secret", secret_ref)
            # Version numbers stay monotonic across revoke so a later write
            # cannot collide with a retained historical row.
            historical = conn.execute(
                "SELECT COALESCE(MAX(version), 0) AS version FROM secret_versions WHERE secret_ref=?",
                (secret_ref,),
            ).fetchone()
            version = int(historical["version"]) + 1
            conn.execute(
                "INSERT INTO secret_versions(secret_ref,version,scheme,ciphertext,key_version,created_at,revoked_at) VALUES(?,?,?,?,?,?,NULL)",
                (secret_ref, version, scheme, ciphertext, key_version, int(time.time())),
            )
        return StoredSecret(SecretMetadata(secret_ref, scheme, version), ciphertext, key_version)

    def get_secret(self, secret_ref: str, version: int | None = None) -> StoredSecret | None:
        with self._lock, self._connect() as conn:
            if version is None:
                row = conn.execute(
                    "SELECT * FROM secret_versions WHERE secret_ref=? AND revoked_at IS NULL ORDER BY version DESC LIMIT 1",
                    (secret_ref,),
                ).fetchone()
            else:
                row = conn.execute(
                    "SELECT * FROM secret_versions WHERE secret_ref=? AND version=?",
                    (secret_ref, version),
                ).fetchone()
        if row is None:
            return None
        return StoredSecret(
            SecretMetadata(
                secret_ref=str(row["secret_ref"]),
                scheme=str(row["scheme"]),
                version=int(row["version"]),
                revoked=row["revoked_at"] is not None,
            ),
            str(row["ciphertext"]),
            str(row["key_version"]),
        )

    def revoke_secret(self, secret_ref: str, version: int | None = None) -> bool:
        with self._lock, self._connect() as conn:
            conn.execute("BEGIN IMMEDIATE")
            if version is None:
                cursor = conn.execute(
                    "UPDATE secret_versions SET revoked_at=? WHERE secret_ref=? AND revoked_at IS NULL",
                    (int(time.time()), secret_ref),
                )
            else:
                cursor = conn.execute(
                    "UPDATE secret_versions SET revoked_at=? WHERE secret_ref=? AND version=? AND revoked_at IS NULL",
                    (int(time.time()), secret_ref, version),
                )
            return bool(cursor.rowcount)

    def health(self) -> dict[str, Any]:
        try:
            with self._lock, self._connect() as conn:
                conn.execute("SELECT 1").fetchone()
            return {"ok": True, "path": str(self.db_path), "backend": "sqlite"}
        except (OSError, sqlite3.Error):
            return {"ok": False, "path": str(self.db_path), "backend": "sqlite"}

    def close(self) -> None:
        # Connections are short-lived and closed by context managers.
        return None
