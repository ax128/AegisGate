"""Security logging and audit sink contract tests."""

from __future__ import annotations

import json
from pathlib import Path

from aegisgate.config.settings import settings
from aegisgate.core import audit
from aegisgate.util.safe_logging import (
    safe_body_for_log,
    safe_error_detail,
    safe_payload_for_log,
    safe_url_for_log,
)


def test_safe_url_removes_userinfo_and_all_query_values() -> None:
    value = safe_url_for_log(
        "https://user:password@example.com/v1?api_key=supersecret&mode=fast#fragment"
    )
    assert value == "https://example.com/v1?api_key=%2A%2A%2A&mode=%2A%2A%2A"
    assert "password" not in value
    assert "supersecret" not in value


def test_safe_payload_and_body_mask_common_credentials() -> None:
    payload = {"api_key": "supersecret", "nested": {"password": "hunter2"}}
    assert safe_payload_for_log(payload) == {
        "api_key": "***",
        "nested": {"password": "***"},
    }
    body = safe_body_for_log(
        json.dumps({"access_token": "token-value", "message": "hello"}).encode(),
        "application/json",
    )
    assert "token-value" not in body
    assert '"access_token": "***"' in body


def test_safe_error_detail_masks_url_and_assignments() -> None:
    detail = safe_error_detail(
        "request failed https://user:password@example.com?a=secret password=cleartext"
    )
    assert "password=***" in detail
    assert "cleartext" not in detail
    assert "secret" not in detail


def test_audit_sink_rotates_owner_only_files(tmp_path: Path, monkeypatch) -> None:
    path = tmp_path / "audit.jsonl"
    monkeypatch.setattr(settings, "audit_log_path", str(path))
    monkeypatch.setattr(settings, "audit_max_bytes", 40)
    monkeypatch.setattr(settings, "audit_backup_count", 2)

    audit._append_payload({"message": "first"})
    audit._append_payload({"message": "second"})

    assert path.is_file()
    assert path.with_name("audit.jsonl.1").is_file()
    assert path.stat().st_mode & 0o777 == 0o600
    assert path.with_name("audit.jsonl.1").stat().st_mode & 0o777 == 0o600
    assert audit.audit_sink_status()["status"] == "ok"
