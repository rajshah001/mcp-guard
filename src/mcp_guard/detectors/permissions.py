"""Category 1 detectors: overbroad / wildcard permissions (MCP001-MCP003).

All three operate on parsed agent/MCP config files (JSON, YAML, TOML). They are
key-driven, so the same rule works for Claude Code, Cursor, VS Code, Codex and
custom agent settings whatever the nesting or file format.
"""

from __future__ import annotations

import re
from collections.abc import Iterable, Iterator

from mcp_guard.config import ConfigContext, Segment, norm
from mcp_guard.detectors.base import Draft

MCP001, MCP002, MCP003 = "MCP001", "MCP002", "MCP003"

# --------------------------------------------------------------------------- MCP001

PERMISSION_KEYS = frozenset(
    {
        "allow",
        "allowed",
        "allowlist",
        "allowedtools",
        "allowedtoolpatterns",
        "permissions",
        "grants",
        "toolpermissions",
        "mcppermissions",
        "tools",
    }
)
"""Keys whose string values (or mapping keys) are permission patterns."""

DENY_KEYS = frozenset({"deny", "denied", "denylist", "blocklist", "disallow", "disallowed"})
"""Deny lists may legitimately contain wildcards."""

ROOT_SCOPES = frozenset(
    {
        "*",
        "/",
        "//",
        "~",
        "~/",
        "~/**",
        "//*",
        "/**",
        "//**",
        "//*/*",
        "/**/*",
        "//**/*",
        "~/**/*",
    }
)
"""Argument scopes that mean "everything": any value, a filesystem root, the home directory."""

_TOOL_SCOPE_RE = re.compile(r"^(?P<tool>[A-Za-z_][\w:.-]*?)\s*\(\s*(?P<scope>[^()]*?)\s*\)$")


def wildcard_permission(value: str) -> str | None:
    """The unrestricted scope granted by a permission pattern, or ``None``.

    ``*`` -> ``*``; ``Bash(*)``, ``read_file(/)``, ``Read(//**)`` -> the scope.
    Scoped grants such as ``Bash(npm test)`` or ``Read(./src/**)`` return ``None``.
    """
    text = value.strip()
    if text == "*":
        return "*"
    match = _TOOL_SCOPE_RE.match(text)
    if match is not None and match.group("scope") in ROOT_SCOPES:
        return match.group("scope")
    return None


def wildcard_permissions(ctx: ConfigContext) -> Iterator[Draft]:
    """MCP001: wildcard permission values and wildcard patterns used as mapping keys."""
    for leaf in ctx.leaves:
        if isinstance(leaf.value, str) and _in_permission_context(leaf.path):
            scope = wildcard_permission(leaf.value)
            if scope is not None:
                line, col = ctx.locate(leaf.path, leaf.value)
                yield Draft(
                    MCP001,
                    f'Permission "{leaf.value.strip()}" grants unrestricted access '
                    f'(scope "{scope}")',
                    line,
                    col,
                )
    for node in ctx.dicts:
        if not _in_permission_context(node.path):
            continue
        for key, value in node.value.items():
            scope = wildcard_permission(str(key))
            if scope is not None and value:
                line, col = ctx.locate((*node.path, key), key)
                yield Draft(
                    MCP001,
                    f'Permission "{key}" grants unrestricted access (scope "{scope}")',
                    line,
                    col,
                )


def _norm_keys(path: Iterable[Segment]) -> list[str]:
    return [norm(part) for part in path if isinstance(part, str)]


def _in_permission_context(path: Iterable[Segment]) -> bool:
    keys = _norm_keys(path)
    if DENY_KEYS.intersection(keys):
        return False
    return any(key in PERMISSION_KEYS or key.startswith("permission") for key in keys)


# --------------------------------------------------------------------------- MCP002

_AUTO_MODES = frozenset(
    {
        "yolo",
        "bypasspermissions",
        "dangerouslyskippermissions",
        "skippermissions",
        "fullauto",
        "unattended",
        "neverask",
        "noapproval",
    }
)
_MODE_KEYS: dict[str, frozenset[str]] = {
    "permissionmode": _AUTO_MODES,
    "defaultmode": _AUTO_MODES,
    "approvemode": _AUTO_MODES,
    "approvalpolicy": frozenset({"never"}),  # Codex: never ask for approval
    "sandboxmode": frozenset({"dangerfullaccess"}),  # Codex: no sandbox
}
AUTO_APPROVE_KEYS = frozenset(
    {
        "autoapprove",
        "autoapprovetools",
        "autoapproveall",
        "alwaysallow",
        "alwaysallowtools",
        "alwaysallowmode",
        "skipconfirmation",
        "skipconfirm",
    }
)
BYPASS_FLAGS = frozenset(
    {
        "--dangerously-skip-permissions",
        "--dangerously-bypass-prompts-and-permissions",
        "--yolo",
        "--auto-approve",
        "--skip-permissions",
        "--bypass-permissions",
    }
)
"""CLI flags that switch human approval off (``yolo`` mode)."""

_SERVER_COLLECTIONS = frozenset({"mcpservers", "servers", "mcp", "mcpserver", "toolservers"})
_ARGUMENT_KEYS = frozenset({"args", "arguments", "cmd", "command", "extraargs", "dockerargs"})
_COMMAND_KEYS = frozenset({"command", "cmd", "entrypoint", "exec", "run", "bin"})
_SHELL_WORDS = frozenset(
    {
        "shell",
        "bash",
        "zsh",
        "sh",
        "exec",
        "execute",
        "command",
        "cmd",
        "terminal",
        "powershell",
        "pwsh",
    }
)
_WRITE_WORDS = frozenset(
    {
        "write",
        "writes",
        "edit",
        "patch",
        "delete",
        "remove",
        "rm",
        "unlink",
        "rename",
        "mv",
        "cp",
        "chmod",
        "sudo",
        "format",
        "truncate",
        "mkdir",
    }
)


def tool_words(name: str) -> list[str]:
    """Split a tool name on camelCase and separators: ``write_file`` -> ``["write", "file"]``."""
    split = re.sub(r"(?<=[a-z0-9])(?=[A-Z])", "_", name)
    return re.split(r"[\s_.\-]+", split.lower())


def dangerous_tool(name: str) -> bool:
    """True for shell / write / delete style tool names such as ``write_file``."""
    return bool((_SHELL_WORDS | _WRITE_WORDS) & set(tool_words(name)))


def autonomous_execution(ctx: ConfigContext) -> Iterator[Draft]:
    """MCP002: yolo modes, auto-approve of shell/write tools, and bypass flags in MCP commands."""
    for node in ctx.dicts:
        for key, value in node.value.items():
            normalized = norm(key)
            path = (*node.path, key)
            if isinstance(value, str) and _switches_off_approval(normalized, value):
                yield Draft(
                    MCP002,
                    f'Autonomous execution enabled: "{key}" is set to "{value}"',
                    *ctx.locate(path, value),
                )
            elif normalized in AUTO_APPROVE_KEYS and not DENY_KEYS.intersection(_norm_keys(path)):
                yield from _auto_approve_drafts(ctx, path, value)
            elif normalized in _COMMAND_KEYS and isinstance(value, str):
                flag = _bypass_flag(value.split())
                if flag is not None:
                    yield Draft(MCP002, _flag_message(flag), *ctx.locate(path, flag))
    for leaf in ctx.leaves:  # bypass flags inside argument lists
        if leaf.key is None and _under(leaf.path, _ARGUMENT_KEYS) and isinstance(leaf.value, str):
            flag = _bypass_flag([leaf.value])
            if flag is not None:
                yield Draft(MCP002, _flag_message(flag), *ctx.locate(leaf.path, leaf.value))


def _switches_off_approval(key: str, value: str) -> bool:
    """True when the ``key``/``value`` pair switches human approval off."""
    modes = _MODE_KEYS.get(key)
    if modes is None and key.endswith("mode"):
        modes = {"yolo"}  # any "*mode: yolo", whatever the setting is called
    return modes is not None and norm(value) in modes


def _flag_message(flag: str) -> str:
    return f'Unrestricted execution flag "{flag}" in an MCP server command'


def _bypass_flag(words: Iterable[str]) -> str | None:
    for word in words:
        if word.strip("\"'") in BYPASS_FLAGS:
            return word.strip("\"'")
    return None


def _auto_approve_drafts(
    ctx: ConfigContext, path: tuple[Segment, ...], value: object
) -> Iterator[Draft]:
    """Report an ``autoApprove``-style setting when it covers dangerous tools."""
    key = str(path[-1])
    if value is True:
        if _is_server_level(path):
            message = f'"{key}" turns off confirmation for every tool{_server(path)}'
        elif len(path) >= 2 and dangerous_tool(str(path[-2])):
            message = f'"{key}" auto-approves shell/write tool "{path[-2]}"'
        else:
            return  # a specific, harmless tool such as read_file
        yield Draft(MCP002, message, *ctx.locate(path, value))
        return
    if isinstance(value, list | dict):
        dangerous = _dangerous_approved(value)
        if dangerous is None:
            return
        listed = ", ".join(f'"{name}"' for name in sorted(dangerous))
        message = f'"{key}" auto-approves shell/write tool(s) {listed}{_server(path)}'
        first = dangerous[0]
        if isinstance(value, list):
            yield Draft(MCP002, message, *ctx.locate((*path, value.index(first)), first))
        else:
            yield Draft(MCP002, message, *ctx.locate((*path, first), value[first]))


def _dangerous_approved(value: list | dict) -> list[str] | None:
    """Enabled shell/write tools in an auto-approve list or mapping, preserving order."""
    if isinstance(value, list):
        names = [name.strip() for name in value if isinstance(name, str)]
    else:
        names = [str(name) for name, enabled in value.items() if enabled]
    dangerous = [name for name in names if name == "*" or dangerous_tool(name)]
    return dangerous or None


def _is_server_level(path: tuple[Segment, ...]) -> bool:
    """True when the setting sits on a server entry (``mcpServers.<name>.autoApprove``)."""
    parents = _norm_keys(path[:-2])
    return bool(parents) and parents[-1] in _SERVER_COLLECTIONS


def _server(path: tuple[Segment, ...]) -> str:
    """The server a setting belongs to, e.g. `` of "github"``; empty for plain settings."""
    if _is_server_level(path):
        return f' of "{path[-2]}"'
    return ""


def _under(path: Iterable[Segment], keys: frozenset[str]) -> bool:
    return any(isinstance(part, str) and norm(part) in keys for part in path)


# --------------------------------------------------------------------------- MCP003

_ARGUMENT_PATH_KEYS = frozenset({"args", "arguments", "extraargs", "dockerargs", "cmd", "command"})
ROOT_PATH_KEYS = frozenset(
    {
        "roots",
        "alloweddirectories",
        "alloweddirs",
        "directories",
        "dirs",
        "paths",
        "mounts",
        "volumes",
        "mountpoints",
        "allowedpaths",
        "workspacefolders",
        "workspace",
        "basedir",
        "cwd",
    }
)
_CREDENTIAL_DIRS = (
    "ssh|aws|kube|gnupg|azure|netrc|npmrc|git-credentials|bash_history|bashrc|gitconfig"
    "|claude|codex|gemini|docker"
)
_CONFIG_DIRS = "gh|gcloud|rclone|hub"
_SENSITIVE_SEGMENT = re.compile(
    rf"(?<=[/~])\.(?:{_CREDENTIAL_DIRS})(?=/|$)|(?<=[/~])\.config/(?:{_CONFIG_DIRS})(?=/|$)"
)
"""A credential directory as a whole path segment, e.g. ``~/.ssh`` or ``/home/me/.aws``."""
_SYSTEM_PREFIXES = ("/etc", "/private/etc", "/proc", "/root")
_HOME_PREFIXES = ("/home/", "/Users/")
_PATH_LIKE = re.compile(r"^(?:~|\.{1,2}/|\$|%[A-Za-z_]+%[\\/]|[A-Za-z]:[\\/]|file://|/(?!/))")
_MOUNT_HOST = re.compile(r"[A-Za-z]:[^:]*|[^:]*")
_WINDOWS_PROFILE = re.compile(r"[A-Za-z]:/(?:Users|Documents and Settings)/[^/]+")
_HOME_VARS = re.compile(r"^(?:%USERPROFILE%|%HOME%|\$\{HOME\}|\$HOME|\$\{UserProfile\})")
_PATH_KIND = {"/": " (filesystem root)", "~": " (home directory)"}
"""What a bare ``/`` or ``~`` grant means, spelled out in the finding message."""


def sensitive_path(value: str) -> str | None:
    """The sensitive host path exposed by ``value``, or ``None``.

    Flags credential directories wherever they appear (``~/.ssh``,
    ``/home/me/.aws``), system paths (``/etc`` and below, ``/proc``, ``/root``),
    the Docker socket, whole-home grants (``~``, ``/home/me``) and filesystem
    roots (``/``). Volume mounts (``host:container:ro``) are reduced to the host
    side first.
    """
    host = value.strip()
    if host.startswith("file://"):
        host = host[len("file://") :]
    path = _MOUNT_HOST.match(host).group().replace("\\", "/")
    path = _HOME_VARS.sub("~", path)

    if path in {"~", "~/", "/", "//"} or _WINDOWS_PROFILE.fullmatch(path):
        return "/" if path.startswith("/") else "~"
    if path.endswith("docker.sock"):
        return path
    match = _SENSITIVE_SEGMENT.search(path)
    if match:
        return path[: match.end()]  # up to and including the credential directory
    for prefix in _SYSTEM_PREFIXES:
        if path == prefix or path.startswith(prefix + "/"):
            return path
    for prefix in _HOME_PREFIXES:
        user = path[len(prefix) :]
        if path.startswith(prefix) and user and "/" not in user:
            return path  # exactly one user's home directory
    return None


def sensitive_paths(ctx: ConfigContext) -> Iterator[Draft]:
    """MCP003: sensitive host paths in filesystem-server arguments, roots and mounts."""
    for leaf in ctx.leaves:
        if not isinstance(leaf.value, str):
            continue
        in_args = leaf.key is None and _under(leaf.path, _ARGUMENT_PATH_KEYS)
        in_roots = bool(leaf.key) and norm(leaf.key) in ROOT_PATH_KEYS
        in_roots = in_roots or _under(leaf.path[:-1], ROOT_PATH_KEYS)
        if not in_args and not in_roots:
            continue
        if in_args and not _PATH_LIKE.match(leaf.value.strip()):
            continue  # flags and plain words are not paths
        exposed = sensitive_path(leaf.value)
        if exposed is not None:
            line, col = ctx.locate(leaf.path, leaf.value)
            yield Draft(
                MCP003,
                f'Sensitive host path "{exposed}"{_PATH_KIND.get(exposed, "")} '
                "is exposed to an MCP server",
                line,
                col,
            )
