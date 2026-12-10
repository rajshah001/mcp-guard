"""Load MCP/agent config files (JSON, JSONC, YAML, TOML) into scannable trees."""

from __future__ import annotations

import json
import re
import tomllib
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path

from mcp_guard.config.jsonc import strip_jsonc
from mcp_guard.config.position import Segment, locate
from mcp_guard.config.yamlmini import YamlError, parse_yaml

FORMAT_SUFFIXES = {
    ".json": "json",
    ".jsonc": "json",
    ".yaml": "yaml",
    ".yml": "yaml",
    ".toml": "toml",
}


class ConfigParseError(ValueError):
    """A config file could not be parsed; only text-level rules can run on it."""

    def __init__(self, fmt: str, reason: str) -> None:
        super().__init__(f"invalid {fmt.upper()}: {reason}")
        self.fmt = fmt
        self.reason = reason


@dataclass(frozen=True)
class Leaf:
    """A scalar value in the config tree."""

    path: tuple[Segment, ...]
    key: str | None
    """Key the value is stored under; ``None`` for list elements."""
    value: object
    obj: dict | None
    """Nearest enclosing mapping (e.g. one server entry)."""


@dataclass(frozen=True)
class DictNode:
    """A mapping in the config tree."""

    path: tuple[Segment, ...]
    value: dict
    key: str | None
    """Key of this mapping inside its parent, e.g. the server name."""


def parse_config(text: str, fmt: str) -> object:
    """Parse ``text`` as ``fmt`` and return plain Python data."""
    if fmt == "json":
        try:
            return json.loads(text)
        except json.JSONDecodeError:
            pass
        try:
            return json.loads(strip_jsonc(text))
        except json.JSONDecodeError as exc:
            raise ConfigParseError("json", f"line {exc.lineno}: {exc.msg}") from None
    if fmt == "yaml":
        try:
            return parse_yaml(text)
        except YamlError as exc:
            raise ConfigParseError("yaml", str(exc)) from None
    if fmt == "toml":
        try:
            return tomllib.loads(text)
        except tomllib.TOMLDecodeError as exc:
            raise ConfigParseError("toml", str(exc)) from None
    raise ValueError(f"unsupported config format: {fmt}")


def walk(
    node: object, path: tuple[Segment, ...] = (), key: str | None = None, obj: dict | None = None
) -> Iterator[Leaf]:
    """Yield every scalar leaf in ``node`` along with its path and enclosing mapping."""
    if isinstance(node, dict):
        for name, value in node.items():
            yield from walk(value, (*path, name), str(name), node)
    elif isinstance(node, list):
        for index, value in enumerate(node):
            yield from walk(value, (*path, index), None, obj)
    else:
        yield Leaf(path, key, node, obj)


def walk_dicts(
    node: object, path: tuple[Segment, ...] = (), key: str | None = None
) -> Iterator[DictNode]:
    """Yield every mapping in ``node``, outermost first."""
    if isinstance(node, dict):
        yield DictNode(path, node, key)
        for name, value in node.items():
            yield from walk_dicts(value, (*path, name), str(name))
    elif isinstance(node, list):
        for index, value in enumerate(node):
            yield from walk_dicts(value, (*path, index), None)


def norm(key: object) -> str:
    """Normalise a config key: lowercase, without separators (``base_url`` -> ``baseurl``).

    Keys are usually strings, but YAML also allows booleans and numbers
    (``on:`` in every GitHub Actions workflow, ``1:``), so anything is accepted.
    """
    return re.sub(r"[^a-z0-9]", "", str(key).lower())


def camel(key: object) -> str:
    """Normalise an identifier: camelCase and separators folded to snake_case."""
    split = re.sub(r"(?<=[a-z0-9])(?=[A-Z])", "_", str(key)).lower()
    return re.sub(r"[^a-z0-9]+", "_", split).strip("_")


@dataclass
class ConfigContext:
    """A parsed config file plus indexes used by the config detectors."""

    path: Path
    rel: str
    fmt: str
    text: str
    root: object
    leaves: list[Leaf]
    dicts: list[DictNode]

    def locate(self, path: tuple[Segment, ...], value: object = None) -> tuple[int, int]:
        """Return the 1-based ``(line, column)`` of ``value`` stored at ``path``."""
        return locate(self.text, path, value, fmt=self.fmt)


def load_config(path: Path, rel: str, text: str, fmt: str) -> ConfigContext:
    """Parse a config file and index its leaves and mappings."""
    root = parse_config(text, fmt)
    leaves = list(walk(root))
    dicts = list(walk_dicts(root))
    return ConfigContext(
        path=path, rel=rel, fmt=fmt, text=text, root=root, leaves=leaves, dicts=dicts
    )
