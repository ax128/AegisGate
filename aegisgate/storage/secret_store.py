"""Encrypted Provider Secret storage.

Secrets are stored only as Fernet ciphertext in the independent Provider
control database.  The public metadata methods never return plaintext.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from aegisgate.providers.models import SecretMetadata, validate_secret_scheme
from aegisgate.providers.store import ControlStore, StoredSecret
from aegisgate.storage.crypto import decrypt_secret, encrypt_secret


@dataclass(frozen=True, slots=True)
class SecretValue:
    metadata: SecretMetadata
    value: str


class SecretStore:
    """Secret facade over ControlStore with explicit metadata/plaintext methods."""

    def __init__(self, control_store: ControlStore) -> None:
        self.control_store = control_store

    def metadata(self, secret_ref: str) -> SecretMetadata | None:
        record = self.control_store.get_secret(secret_ref)
        return record.metadata if record else None

    def set(
        self,
        *,
        secret_ref: str,
        scheme: str,
        value: str,
        expected_version: int | None = None,
    ) -> SecretMetadata:
        scheme = validate_secret_scheme(scheme)
        encrypted = encrypt_secret(value)
        record = self.control_store.put_secret(
            secret_ref=secret_ref,
            scheme=scheme,
            ciphertext=encrypted,
            key_version="fernet-current",
            expected_version=expected_version,
        )
        return record.metadata

    def get_value(self, secret_ref: str, version: int | None = None) -> SecretValue | None:
        record = self.control_store.get_secret(secret_ref, version=version)
        if record is None or record.metadata.revoked:
            return None
        return SecretValue(record.metadata, decrypt_secret(record.ciphertext))

    def rotate(
        self,
        *,
        secret_ref: str,
        scheme: str,
        value: str,
        expected_version: int | None = None,
    ) -> SecretMetadata:
        """Write a new version while retaining old versions for in-flight requests."""
        return self.set(
            secret_ref=secret_ref,
            scheme=scheme,
            value=value,
            expected_version=expected_version,
        )

    def revoke(self, secret_ref: str, version: int | None = None) -> bool:
        return self.control_store.revoke_secret(secret_ref, version=version)

    @staticmethod
    def public_metadata(metadata: SecretMetadata | None) -> dict[str, Any]:
        if metadata is None:
            return {"configured": False, "scheme": None, "version": None, "revoked": False}
        return {
            "configured": bool(metadata.configured and not metadata.revoked),
            "scheme": metadata.scheme,
            "version": metadata.version,
            "revoked": metadata.revoked,
        }
