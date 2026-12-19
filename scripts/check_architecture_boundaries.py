"""Reject imports that cross the documented package boundaries."""

from __future__ import annotations

import ast
from pathlib import Path


_ROOT = Path(__file__).resolve().parents[1]
_RULES: dict[str, tuple[str, ...]] = {
    "aegisgate/config": ("aegisgate.adapters", "aegisgate.filters"),
    "aegisgate/filters": ("aegisgate.adapters", "aegisgate.core.gateway"),
    "aegisgate/storage": ("aegisgate.adapters", "aegisgate.core"),
    "aegisgate/util": ("aegisgate.adapters", "aegisgate.core", "aegisgate.filters", "aegisgate.storage"),
}


def _imported_modules(tree: ast.AST) -> list[tuple[int, str]]:
    imports: list[tuple[int, str]] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            imports.extend((node.lineno, alias.name) for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
            imports.append((node.lineno, node.module))
    return imports


def find_violations() -> list[str]:
    violations: list[str] = []
    for directory, forbidden in _RULES.items():
        root = _ROOT / directory
        for path in sorted(root.rglob("*.py")):
            try:
                tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
            except SyntaxError as exc:  # pragma: no cover - syntax is another gate
                violations.append(f"{path.relative_to(_ROOT)}:{exc.lineno}: syntax error: {exc.msg}")
                continue
            for line, module in _imported_modules(tree):
                if any(module == item or module.startswith(f"{item}.") for item in forbidden):
                    violations.append(
                        f"{path.relative_to(_ROOT)}:{line}: forbidden import {module}"
                    )
    return violations


def main() -> int:
    violations = find_violations()
    if violations:
        print("Architecture boundary violations:")
        print("\n".join(f"- {item}" for item in violations))
        return 1
    print("Architecture boundaries: passed")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
