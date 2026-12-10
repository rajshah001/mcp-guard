"""File discovery and classification."""

from __future__ import annotations

import fnmatch
import os
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path

IGNORED_DIRECTORIES = frozenset(
    {
        ".git",
        "node_modules",
        ".venv",
        "venv",
        "__pycache__",
        ".tox",
        ".mypy_cache",
        ".pytest_cache",
        ".ruff_cache",
        ".eggs",
        "site-packages",
        "dist",
        "build",
        ".next",
        ".nuxt",
        ".turbo",
    }
)
"""Directories that are never walked."""

IGNORED_FILES = frozenset(
    {
        "package-lock.json",
        "npm-shrinkwrap.json",
        "pnpm-lock.yaml",
        "yarn.lock",
        "bun.lock",
        "bun.lockb",
        "uv.lock",
        "poetry.lock",
        "Pipfile.lock",
        "Cargo.lock",
        "go.sum",
        "composer.lock",
        "Gemfile.lock",
        "flake.lock",
        "packages.lock.json",
        "gradle.lockfile",
    }
)
"""Machine-generated lock files: full of hashes, never hand-edited."""

CONFIG_SUFFIXES = {"json": (".json", ".jsonc"), "yaml": (".yaml", ".yml"), "toml": (".toml",)}
PYTHON_SUFFIXES = frozenset({".py", ".pyi"})
JAVASCRIPT_SUFFIXES = frozenset({".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx", ".mts", ".cts"})
SCANNABLE_SUFFIXES = (
    frozenset().union(*CONFIG_SUFFIXES.values()) | PYTHON_SUFFIXES | JAVASCRIPT_SUFFIXES
)


@dataclass(frozen=True)
class Target:
    """One file to scan."""

    path: Path
    rel: str
    """Path shown in reports: relative to the scanned directory when possible."""
    kind: str
    """``config``, ``python``, ``javascript`` or ``text``."""
    fmt: str | None = None
    """Config format (``json``, ``yaml``, ``toml``) for ``config`` targets."""


def classify(name: str) -> tuple[str, str | None]:
    """Input kind and config format of a file name."""
    suffix = Path(name).suffix.lower()
    for fmt, suffixes in CONFIG_SUFFIXES.items():
        if suffix in suffixes:
            return "config", fmt
    if suffix in PYTHON_SUFFIXES:
        return "python", None
    if suffix in JAVASCRIPT_SUFFIXES:
        return "javascript", None
    return "text", None


def discover(target: Path, excludes: Sequence[str] = ()) -> list[Target]:
    """List the scannable files under ``target`` (or ``target`` itself when it is a file).

    Directory walks skip :data:`IGNORED_DIRECTORIES`, :data:`IGNORED_FILES`,
    unknown file types and anything matching ``excludes``. An explicitly named
    file is always scanned, even with an unknown extension (as plain text).
    """
    if target.is_file():
        kind, fmt = classify(target.name)
        return [Target(target, _display(target), kind, fmt)]
    targets: list[Target] = []
    for root, directories, files in os.walk(target):
        directories[:] = sorted(
            name
            for name in directories
            if name not in IGNORED_DIRECTORIES
            and not _excluded((Path(root, name).relative_to(target).as_posix()), excludes, True)
        )
        for name in sorted(files):
            if name in IGNORED_FILES or Path(name).suffix.lower() not in SCANNABLE_SUFFIXES:
                continue
            path = Path(root, name)
            rel = path.relative_to(target).as_posix()
            if _excluded(rel, excludes, False):
                continue
            kind, fmt = classify(name)
            targets.append(Target(path, rel, kind, fmt))
    return targets


def _excluded(rel: str, excludes: Sequence[str], directory: bool) -> bool:
    """True when the path ``rel`` matches one of ``excludes``.

    A pattern is matched against the whole path. For a directory it is also
    matched against every component of the path, so ``--exclude fixtures``
    skips that directory wherever it sits.
    """
    parts = rel.split("/")
    return any(
        fnmatch.fnmatchcase(rel, pattern)
        or (directory and any(fnmatch.fnmatchcase(part, pattern) for part in parts))
        for pattern in excludes
    )


def _display(path: Path) -> str:
    try:
        return path.resolve().relative_to(Path.cwd().resolve()).as_posix()
    except ValueError:
        return str(path)
