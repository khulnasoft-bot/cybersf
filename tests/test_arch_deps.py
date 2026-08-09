"""Architecture dependency rules.

Plugins, skills and workflows are content, not framework code. They must only
reach the public SDK surface and may never import core internals, otherwise a
malicious or buggy plugin could bypass the safety pipeline.
"""
import ast
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[1]

FORBIDDEN = (
    "pentest.core",
    "pentest.contracts",
    "pentest.policy",
    "pentest.scope.resolver",
    "pentest.provenance",
    "pentest.execution",
    "pentest.storage",
)

PUBLIC_SURFACE = (
    "pentest.sdk",  # adapters, context, net
    "pentest.models.events",  # EventType constants used to emit structured events
)


def _python_files(root: Path) -> list[Path]:
    return list(root.rglob("*.py"))


def _imports_in(path: Path) -> list[str]:
    tree = ast.parse(path.read_text(encoding="utf-8"))
    imports: list[str] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            imports.extend(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module:
            imports.append(node.module)
    return imports


@pytest.mark.parametrize(
    "root",
    [
        REPO / "plugins",
        REPO / "skills",
        REPO / "workflows",
    ],
    ids=["plugins", "skills", "workflows"],
)
def test_content_dirs_never_import_core_internals(root):
    for path in _python_files(root):
        for module in _imports_in(path):
            assert not module.startswith(FORBIDDEN), (
                f"{path.name} imports forbidden module '{module}'"
            )


def test_plugins_only_reach_public_sdk():
    plugin_root = REPO / "plugins"
    for path in _python_files(plugin_root):
        for module in _imports_in(path):
            if module.startswith("pentest"):
                assert module.startswith(PUBLIC_SURFACE), (
                    f"{path.name} imports non-SDK module '{module}'"
                )
