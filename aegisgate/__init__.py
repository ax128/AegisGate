"""AegisGate package."""

from __future__ import annotations

from importlib.metadata import PackageNotFoundError, version
from pathlib import Path

import tomllib

__all__ = ["__version__"]


def _package_version() -> str:
    try:
        return version("aegisgate")
    except PackageNotFoundError:
        # Source checkouts are not necessarily installed. Keep pyproject.toml
        # as the only version source instead of duplicating a literal here.
        pyproject = Path(__file__).resolve().parent.parent / "pyproject.toml"
        try:
            project = tomllib.loads(pyproject.read_text(encoding="utf-8"))
            return str(project["project"]["version"])
        except (OSError, KeyError, TypeError, ValueError):
            return "unknown"


__version__ = _package_version()
