"""Finds imports that agent code must not have.

This catches mistakes. It cannot stop code that is written to get around it.
"""

import ast
from pathlib import Path

# Agents may import these parts of GuardedSOC, and nothing else of it.
ALLOWED = ("app.agents", "app.schemas", "app.llm", "app.mcp_gateway.handles")
# Direct ways to the database, the network or to modules by name.
FORBIDDEN = {"sqlalchemy", "psycopg", "httpx", "socket", "urllib", "subprocess", "importlib"}
DYNAMIC = {"__import__", "eval", "exec"}


def _is_allowed(module: str) -> bool:
    if module.split(".")[0] in FORBIDDEN:
        return False
    if module.split(".")[0] != "app":
        return True
    return any(module == name or module.startswith(f"{name}.") for name in ALLOWED)


def _imported(node: ast.AST, package: str) -> list[str]:
    """Full names of everything that a statement imports."""
    if isinstance(node, ast.Import):
        return [alias.name for alias in node.names]
    if isinstance(node, ast.ImportFrom):
        base = node.module or ""
        if node.level:
            parents = package.split(".")[: len(package.split(".")) - node.level + 1]
            base = ".".join([*parents, *([node.module] if node.module else [])])
        return [f"{base}.{alias.name}" for alias in node.names]
    if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id in DYNAMIC:
        return [f"app.<{node.func.id}>"]
    return []


def violations(file: Path, package: str) -> list[str]:
    tree = ast.parse(file.read_text("utf-8"))
    return [
        f"{file.name}:{node.lineno} {name}"
        for node in ast.walk(tree)
        for name in _imported(node, package)
        if not _is_allowed(name)
    ]
