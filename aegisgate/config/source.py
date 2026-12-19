"""Resolve where a runtime setting actually comes from.

Startup and hot reload share one priority:

    process environment > env file > Settings default

A process-environment key counts even when Compose interpolated it to an empty
string. The console may write the env file, but it cannot override a key that
already exists in the process environment.
"""

from __future__ import annotations

import os
from pathlib import Path

from aegisgate.config.paths import runtime_env_path

SOURCE_PROCESS_ENV = "process_env"
SOURCE_ENV_FILE = "env_file"
SOURCE_DEFAULT = "default"
PERSISTED_SOURCES = frozenset({SOURCE_PROCESS_ENV, SOURCE_ENV_FILE, SOURCE_DEFAULT})


def env_var_name(field_name: str) -> str:
    return f"AEGIS_{field_name.upper()}"


def process_env_has(env_name: str) -> bool:
    """True when the process environment defines *env_name*, including empty."""
    return env_name in os.environ


def process_env_value(env_name: str) -> str | None:
    if env_name not in os.environ:
        return None
    return os.environ.get(env_name, "")


def parse_env_file(path: Path | None = None) -> dict[str, str]:
    env_path = path if path is not None else runtime_env_path()
    values: dict[str, str] = {}
    if not env_path.exists():
        return values
    try:
        lines = env_path.read_text(encoding="utf-8").splitlines()
    except OSError:
        return values
    for raw_line in lines:
        line = raw_line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, _, value = raw_line.partition("=")
        key = key.strip()
        if key.startswith("export "):
            key = key[len("export ") :].strip()
        if not key:
            continue
        value = value.strip()
        if len(value) >= 2 and value[0] == value[-1] and value[0] in {"'", '"'}:
            value = value[1:-1]
        values[key] = value
    return values


def field_source(field_name: str, env_values: dict[str, str] | None = None) -> str:
    env_name = env_var_name(field_name)
    if process_env_has(env_name):
        return SOURCE_PROCESS_ENV
    values = env_values if env_values is not None else parse_env_file()
    if env_name in values:
        return SOURCE_ENV_FILE
    return SOURCE_DEFAULT


def blocked_by_environment(field_name: str) -> bool:
    return process_env_has(env_var_name(field_name))
