"""Category 3 detectors: insecure transport and unpinned supply chain (MCP007-MCP009).

MCP008 is pure argv analysis (:func:`unpinned_runner`) so it can be unit-tested
without a config file. MCP007 runs on configs and on source code (where it only
fires for URLs stored under a URL-like name). MCP009 is config-only.
"""

from __future__ import annotations

import ipaddress
import re
import shlex
from collections.abc import Iterator, Sequence
from dataclasses import dataclass
from urllib.parse import urlsplit

from mcp_guard.analysis.js import JsContext, value_key
from mcp_guard.analysis.python import PyContext
from mcp_guard.config import ConfigContext, DictNode, Leaf, norm
from mcp_guard.detectors.base import Draft
from mcp_guard.detectors.secrets import is_string, keyed_python_strings, string_tokens

MCP007, MCP008, MCP009 = "MCP007", "MCP008", "MCP009"

# --------------------------------------------------------------------------- MCP007

_INSECURE_SCHEMES = ("http://", "ws://")
_URL_KEYS = frozenset(
    {
        "url",
        "uri",
        "endpoint",
        "baseurl",
        "serverurl",
        "mcpurl",
        "sseurl",
        "apiurl",
        "hosturl",
        "remoteurl",
    }
)
_LOCAL_HOSTS = frozenset(
    {"0.0.0.0", "::", "::1", "host.docker.internal", "host.containers.internal"}
)


def is_url_key(key: str | None) -> bool:
    """True for keys that hold an endpoint: ``url``, ``baseUrl``, ``sse_endpoint``, ..."""
    normalized = norm(key or "")
    return normalized in _URL_KEYS or (
        normalized.endswith(("url", "uri", "endpoint")) and normalized != "curl"
    )


def insecure_transport(value: str) -> str | None:
    """The remote host of a plaintext ``http://``/``ws://`` URL, or ``None``.

    Localhost in all its spellings (``localhost``, ``127.0.0.0/8``, ``::1``,
    ``*.localhost``) is not reported.
    """
    text = value.strip()
    if not text.lower().startswith(_INSECURE_SCHEMES):
        return None
    try:
        host = urlsplit(text).hostname
    except ValueError:
        return None
    if host is None or _is_local_host(host):
        return None
    return host


def _is_local_host(host: str) -> bool:
    host = host.strip("[]").rstrip(".").lower()
    if host == "localhost" or host.endswith(".localhost") or host in _LOCAL_HOSTS:
        return True
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        return False
    return address.is_loopback or address.is_unspecified


def insecure_transport_in_config(ctx: ConfigContext) -> Iterator[Draft]:
    """MCP007: plaintext remote endpoints in URL-like config keys."""
    for leaf in ctx.leaves:
        if isinstance(leaf.value, str) and is_url_key(leaf.key):
            host = insecure_transport(leaf.value)
            if host is not None:
                yield Draft(MCP007, _message(leaf.value, host), *ctx.locate(leaf.path, leaf.value))


def insecure_transport_in_python(ctx: PyContext) -> Iterator[Draft]:
    """MCP007: plaintext remote URLs assigned to URL-like names in Python source."""
    for key, node in keyed_python_strings(ctx.tree):
        if is_string(node) and is_url_key(key):
            host = insecure_transport(node.value)
            if host is not None:
                yield Draft(MCP007, _message(node.value, host), node.lineno, node.col_offset + 1)


def insecure_transport_in_js(ctx: JsContext) -> Iterator[Draft]:
    """MCP007: plaintext remote URLs assigned to URL-like names in JS/TS source."""
    for index, token in string_tokens(ctx.tokens):
        name, _ = value_key(ctx.tokens, index)
        host = insecure_transport(token.value)
        if host is not None and is_url_key(name):
            yield Draft(MCP007, _message(token.value, host), token.line, token.col + 1)


def _message(value: str, host: str) -> str:
    scheme = value.strip().split("://", 1)[0].lower()
    return (
        f'Non-TLS remote MCP endpoint "{scheme}://{host}": '
        "traffic, including tokens, is sent in plaintext"
    )


# --------------------------------------------------------------------------- MCP008


@dataclass(frozen=True)
class Unpinned:
    """A package runner invocation that does not pin an exact version."""

    runner: str
    package: str
    reason: str


@dataclass(frozen=True)
class _Runner:
    style: str
    """``npm`` (``pkg@1.2.3``) or ``python`` (``pkg==1.2.3``)."""
    value_flags: frozenset[str]
    package_flags: frozenset[str]


_NPM_VALUE_FLAGS = frozenset(
    {
        "-p",
        "--package",
        "-c",
        "--call",
        "-w",
        "--workspace",
        "-s",
        "--shell",
        "--loglevel",
        "--userconfig",
        "--prefix",
        "--cache",
        "--node-options",
        "--script-shell",
    }
)
_PYTHON_VALUE_FLAGS = frozenset(
    {
        "--from",
        "--with",
        "--with-editable",
        "--with-requirements",
        "-p",
        "--python",
        "--index",
        "--default-index",
        "--extra-index-url",
        "--find-links",
        "-i",
        "--index-strategy",
        "--exclude-newer",
        "--resolver",
        "--config-file",
        "--cache-dir",
        "--python-platform",
        "--python-version",
        "--tls-strategy",
        "--keyring-provider",
        "--allow-insecure-host",
        "--spec",
        "--pypiserver",
        "--index-url",
    }
)
_NPM = _Runner("npm", _NPM_VALUE_FLAGS, frozenset({"-p", "--package"}))
_BUN = _Runner("npm", frozenset({"--cwd", "--cache-dir", "--install"}), frozenset())
_DLX = _Runner(
    "npm",
    frozenset({"--package", "-p", "--reporter", "--loglevel"}),
    frozenset({"--package", "-p"}),
)
_UVX = _Runner("python", _PYTHON_VALUE_FLAGS, frozenset({"--from"}))
_PIPX = _Runner("python", _PYTHON_VALUE_FLAGS, frozenset({"--spec"}))

_RUNNERS: dict[str, _Runner] = {
    "npx": _NPM,
    "bunx": _BUN,
    "pnpm": _DLX,
    "yarn": _DLX,
    "uvx": _UVX,
    "uv": _UVX,  # `uv tool run`
    "pipx": _PIPX,
}
_SUBCOMMANDS: dict[str, tuple[str, ...]] = {
    "bun": ("x",),
    "pnpm": ("dlx",),
    "yarn": ("dlx",),
    "uv": ("tool", "run"),
    "pipx": ("run",),
}
_SHELLS = frozenset({"sh", "bash", "zsh", "dash", "ksh"})
_SHELL_COMMAND_FLAGS = ("-c", "-lc", "-ic", "-ec")
_WINDOWS_SHELLS = frozenset({"cmd", "powershell", "pwsh"})
_NPM_PIN = re.compile(r"^(?:npm:)?(?:@[\w.-]+/)?[\w.+-]+@v?\d+\.\d+\.\d+(?:[-+][\w.-]+)?$")
_PY_PIN = re.compile(
    r"^([A-Za-z0-9][A-Za-z0-9._-]*)(?:\[[^\]]*\])?(?:(==|===|@|~=|>=|<=|!=|=|>|<)\s*([^,;\s]+))?"
)
_MAX_UNWRAP = 3


def unpinned_runner(argv: Sequence[str]) -> Unpinned | None:
    """Analyse a command line and return the first unpinned package runner invocation.

    ``npx -y pkg``, ``bunx pkg``, ``uvx pkg``, ``pnpm dlx pkg``, ``uv tool run pkg``
    and ``pipx run pkg`` are checked for an exact version pin. Shell wrappers
    (``sh -c "npx ..."``) and ``env`` prefixes are unwrapped first. Returns
    ``None`` when no known runner is used or every package is pinned.
    """
    words = _unwrap([word for word in argv if word], depth=0)
    if not words:
        return None
    runner = _runner_name(words[0])
    rest = words[1:]
    subcommand = _SUBCOMMANDS.get(runner)
    if subcommand is not None:
        index = 0
        while index < len(rest) and rest[index].startswith("-"):
            index += 1  # runner-global flags such as `uv --quiet`
        if tuple(rest[index : index + len(subcommand)]) != subcommand:
            return None
        rest = rest[index + len(subcommand) :]
    spec = _RUNNERS.get(runner)
    if spec is None:
        return None
    return _check(rest, runner, spec)


def _runner_name(command: str) -> str:
    name = re.split(r"[\\/]", command)[-1].lower()
    return re.sub(r"\.(cmd|exe|bat|ps1)$", "", name)


def _unwrap(words: list[str], depth: int) -> list[str]:
    if depth >= _MAX_UNWRAP or not words:
        return words
    head = _runner_name(words[0])
    if head == "env":
        rest = [word for word in words[1:] if "=" not in word and not word.startswith("-")]
        return _unwrap(rest, depth + 1)
    if head in _SHELLS:
        for index, word in enumerate(words[1:], start=1):
            if word in _SHELL_COMMAND_FLAGS and index + 1 < len(words):
                return _unwrap(_split(words[index + 1]), depth + 1)
        return []
    if head in _WINDOWS_SHELLS:
        rest = [word for word in words[1:] if not word.startswith(("-", "/"))]
        return _unwrap(_split(rest[0]) if len(rest) == 1 else rest, depth + 1)
    return words


def _split(command: str) -> list[str]:
    if " " not in command.strip():
        return [command.strip()] if command.strip() else []
    try:
        return shlex.split(command)
    except ValueError:
        return command.split()


def _check(rest: list[str], runner: str, spec: _Runner) -> Unpinned | None:
    explicit: list[str] = []
    package: str | None = None
    index = 0
    while index < len(rest):
        word = rest[index]
        if word == "--":
            index += 1
            package = rest[index] if index < len(rest) else None
            break
        if word.startswith("-") and word != "-":
            name, equals, inline = word.partition("=")
            if equals:
                if name in spec.package_flags:
                    explicit.append(inline)
            elif name in spec.package_flags:
                if index + 1 < len(rest):
                    explicit.append(rest[index + 1])
                    index += 1
            elif name in spec.value_flags:
                index += 1
            elif (
                name.startswith("--")
                and index + 1 < len(rest)
                and not rest[index + 1].startswith("-")
            ):
                index += 1  # unknown long flag: treat the next word as its value
            index += 1
            continue
        package = word  # the first positional; everything after belongs to the package
        break
    candidates = explicit or [package]
    for candidate in candidates:
        if candidate is None:
            continue
        pinned, reason = _pin_status(candidate, spec.style)
        if not pinned:
            return Unpinned(runner, candidate, reason)
    return None


def _npm_version(spec: str) -> str:
    """The version part of an npm spec; ``@scope/name`` alone has none."""
    if spec.startswith("@"):  # "@scope/name@1.2.3": the first ``@`` is the scope
        return spec.split("@", 2)[2] if spec.count("@") >= 2 else ""
    return spec.partition("@")[2]


def _pin_status(spec: str, style: str) -> tuple[bool, str]:
    if spec.startswith(
        (".", "/", "file:", "http:", "https:", "git", "github:", "bitbucket:", "link:")
    ):
        return True, "explicit source"
    if style == "npm":
        if "#" in spec:
            return True, "commit reference"
        if _NPM_PIN.match(spec):
            return True, "exact version"
        version = _npm_version(spec)
        if version:
            return False, f"a floating version spec (@{version})"
        return False, "no version pin"
    match = _PY_PIN.match(spec)
    if match is None:
        return True, "explicit source"
    _, operator, version = match.groups()
    if operator is None:
        return False, "no version pin"
    if operator in ("==", "===", "@") and not re.search(r"[*!]", version):
        return True, "exact version"
    return False, f"a version constraint ({operator}{version})"


_COMMAND_KEYS = frozenset({"command", "cmd", "entrypoint", "exec", "run", "bin"})
_ARGUMENT_KEYS = frozenset({"args", "arguments", "extraargs", "dockerargs"})


def unpinned_runners(ctx: ConfigContext) -> Iterator[Draft]:
    """MCP008: unpinned package runners in MCP server commands."""
    for node in ctx.dicts:
        argv = _argv(node.value)
        if not argv:
            continue
        hit = unpinned_runner(argv)
        if hit is None:
            continue
        leaf = _argument_leaf(ctx.leaves, node, hit.package)
        line, col = ctx.locate(leaf.path, leaf.value) if leaf else (0, 0)
        yield Draft(
            MCP008,
            f'Unpinned package runner "{hit.runner}": "{hit.package}" has {hit.reason}; '
            "the latest version is executed at install time",
            line,
            col,
        )


def _argv(mapping: dict) -> list[str]:
    command = next(
        (value for key, value in mapping.items() if norm(str(key)) in _COMMAND_KEYS), None
    )
    if command is None:
        return []
    arguments = next(
        (value for key, value in mapping.items() if norm(str(key)) in _ARGUMENT_KEYS), None
    )
    head = _split(command) if isinstance(command, str) else [str(word) for word in command]
    if isinstance(arguments, list):
        tail = [str(word) for word in arguments]
    elif isinstance(arguments, str):
        tail = _split(arguments)
    else:
        tail = []
    return [*head, *tail]


def _argument_leaf(leaves: Sequence[Leaf], node: DictNode, package: str) -> Leaf | None:
    """The leaf holding ``package`` among the arguments of the ``node`` mapping."""
    prefix = node.path
    return next(
        (leaf for leaf in leaves if leaf.value == package and leaf.path[: len(prefix)] == prefix),
        None,
    )


# --------------------------------------------------------------------------- MCP009

_AUTH_HEADERS = frozenset(
    {
        "authorization",
        "proxyauthorization",
        "xapikey",
        "apikey",
        "xauthtoken",
        "xtoken",
        "xaccesstoken",
        "privatetoken",
        "xauthorization",
        "cookie",
    }
)
_AUTH_KEYS = frozenset(
    {
        "auth",
        "oauth",
        "authentication",
        "authtype",
        "authprovider",
        "bearertoken",
        "bearertokenenvvar",
        "token",
        "apikey",
        "accesstoken",
        "authorization",
        "clientid",
        "clientsecret",
    }
)
_ALLOWLIST_KEYS = frozenset(
    {
        "allowedhosts",
        "alloweddomains",
        "allowedorigins",
        "allowlist",
        "trustedhosts",
        "trusteddomains",
        "allowedhostpatterns",
        "domainallowlist",
        "networkallowlist",
    }
)
_AUTH_OFF = {"none", "disabled", "off", "false", "no"}
_SERVER_CONTAINERS = frozenset(
    {"mcp", "mcps", "mcpserver", "mcpservers", "mcpsservers", "remoteservers", "servers"}
)
"""Tables whose entries each define one server, e.g. ``mcpServers`` in Claude Desktop."""
_TRANSPORT_KEYS = frozenset({"protocol", "transport", "type"})
_REMOTE_TRANSPORTS = frozenset(
    {"http", "https", "sse", "streamable-http", "streamablehttp", "websocket", "ws", "wss"}
)


def remote_endpoint(value: str) -> str | None:
    """The non-local host of a remote ``http(s)://``/``ws(s)://`` MCP URL, or ``None``."""
    text = value.strip()
    if not re.match(r"^(?:wss?|https?)://", text, re.I):
        return None
    try:
        host = urlsplit(text).hostname
    except ValueError:
        return None
    if host is None or _is_local_host(host):
        return None
    return host


def unauthenticated_server(entry: dict) -> bool:
    """True when a remote server mapping declares neither auth nor a domain allowlist."""
    if not any(
        isinstance(value, str) and remote_endpoint(value) and is_url_key(key)
        for key, value in entry.items()
    ):
        return False
    return not (_has_auth(entry) or _has_allowlist(entry))


def _is_server_entry(node: DictNode) -> bool:
    """True for mappings that define one MCP server.

    Either the mapping is an entry of a ``mcpServers``-style table, or it
    declares a remote MCP transport itself. Any other mapping with a ``url``
    (an author table, a proxy setting) is not an MCP server.
    """
    containers = [
        index
        for index, segment in enumerate(node.path)
        if isinstance(segment, str) and norm(segment) in _SERVER_CONTAINERS
    ]
    if containers:
        below = node.path[containers[-1] + 1 :]
        names = [segment for segment in below if isinstance(segment, str)]
        return len(names) <= 1 and all(isinstance(segment, int) for segment in below[1:])
    return any(
        norm(str(key)) in _TRANSPORT_KEYS
        and isinstance(value, str)
        and value.strip().lower() in _REMOTE_TRANSPORTS
        for key, value in node.value.items()
    )


def _has_auth(entry: dict) -> bool:
    for key, value in entry.items():
        normalized = norm(str(key))
        if normalized in _AUTH_HEADERS:
            return True
        if normalized in _AUTH_KEYS:
            if isinstance(value, str) and value.strip().lower() in _AUTH_OFF:
                continue
            if value is False or value is None:
                continue
            return True
        if (
            normalized == "headers"
            and isinstance(value, dict)
            and any(norm(str(name)) in _AUTH_HEADERS for name in value)
        ):
            return True
    return False


def _has_allowlist(entry: dict) -> bool:
    return any(norm(str(key)) in _ALLOWLIST_KEYS for key in entry)


def unauthenticated_servers(ctx: ConfigContext) -> Iterator[Draft]:
    """MCP009: remote MCP server entries without auth headers or a domain allowlist."""
    for node in ctx.dicts:
        if not _is_server_entry(node) or not unauthenticated_server(node.value):
            continue
        name = node.key or str(node.value.get("name") or "server")
        url_key, url = next(
            (key, value)
            for key, value in node.value.items()
            if isinstance(value, str) and remote_endpoint(value) and is_url_key(key)
        )
        yield Draft(
            MCP009,
            f'Remote MCP server "{name}" declares no auth headers and no domain allowlist',
            *ctx.locate((*node.path, url_key), url),
        )
