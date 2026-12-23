"""Shared secret heuristics and the MCP004-MCP006 detectors.

MCP004 (known token formats) is reported once per occurrence by the raw-text
layer, which also covers comments. The structured layers call
:func:`classify_secret` on every string they see; it yields the single most
specific finding for that value, so one leaked key does not produce four rows.
"""

from __future__ import annotations

import ast
import base64
import binascii
import math
import re
from collections import Counter
from collections.abc import Iterator
from dataclasses import dataclass

from mcp_guard.analysis.js import JsContext, is_module_specifier, value_key
from mcp_guard.analysis.jstokens import STR, TMPL, Token
from mcp_guard.analysis.python import PyContext, call_trail, string_constants
from mcp_guard.config import ConfigContext, camel
from mcp_guard.detectors.base import Draft

MCP004, MCP005, MCP006, MCP015 = "MCP004", "MCP005", "MCP006", "MCP015"

# --------------------------------------------------------------------------- known token formats

# Two prefixes are written in pieces joined with ``+``, so that a scan of this file
# finds no token. Adjacent literals would not do: ``ruff format`` merges them.
TOKEN_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("AWS access key ID", re.compile(r"(?<![A-Z0-9])AKIA[0-9A-Z]{16}(?![A-Z0-9])")),
    ("GitHub token", re.compile(r"(?<![\w-])gh[pousr]_[A-Za-z0-9]{36,}(?![A-Za-z0-9])")),
    (
        "GitHub fine-grained token",
        re.compile(r"(?<![\w-])" + "github" + "_pat_" + r"[A-Za-z0-9_]{22,}(?![A-Za-z0-9_])"),
    ),
    ("Slack token", re.compile(r"(?<![\w-])xox[abposr]-[A-Za-z0-9-]{10,}(?![A-Za-z0-9-])")),
    ("Slack app token", re.compile(r"(?<![\w-])xapp-\d-[A-Za-z0-9-]{10,}(?![A-Za-z0-9-])")),
    (
        "Slack webhook URL",
        re.compile(r"https://hooks\.slack\.com/services/T[A-Za-z0-9]+/B[A-Za-z0-9]+/[A-Za-z0-9]+"),
    ),
    (
        "Stripe API key",
        # sk_live_/sk_test_ (secret), pk_live_/pk_test_ (publishable), rk_live_ (restricted)
        re.compile(r"(?<![\w-])[psr]k_(?:live|test)_[A-Za-z0-9]{16,}(?![A-Za-z0-9])"),
    ),
    (
        "OpenAI/Anthropic API key",
        re.compile(r"(?<![\w-])sk-[A-Za-z0-9_-]{20,}(?![A-Za-z0-9_-])"),
    ),
    (
        "Google API key",
        re.compile(r"(?<![\w-])" + "AI" + "za" + r"[0-9A-Za-z_-]{35}(?![0-9A-Za-z_-])"),
    ),
    (
        "GitLab personal access token",
        re.compile(r"(?<![\w-])glpat-[A-Za-z0-9_-]{20,}(?![A-Za-z0-9_-])"),
    ),
    ("npm access token", re.compile(r"(?<![\w-])npm_[A-Za-z0-9]{36}(?![A-Za-z0-9])")),
    ("Hugging Face token", re.compile(r"(?<![\w-])hf_[A-Za-z0-9]{30,}(?![A-Za-z0-9])")),
    (
        "private key block",
        re.compile(
            r"-----BEGIN(?: [A-Z0-9]+){0,3} PRIVATE KEY(?: BLOCK)?-----"
            r"|\bBEGIN(?: [A-Z0-9]+){0,3} PRIVATE KEY(?: BLOCK)?\b"
        ),
    ),
)
"""Known credential formats as ``(label, pattern)`` pairs. Listed in the README."""


@dataclass(frozen=True)
class TokenHit:
    """One occurrence of a known credential format."""

    label: str
    text: str
    start: int
    """0-based column of the occurrence."""


def find_known_tokens(text: str) -> list[TokenHit]:
    """Every known credential format present in ``text``, in document order."""
    hits: list[TokenHit] = []
    for label, pattern in TOKEN_PATTERNS:
        for match in pattern.finditer(text):
            token = match.group()
            if label.startswith("OpenAI") and not _looks_like_api_key(token):
                continue
            hits.append(TokenHit(label, token, match.start()))
    return sorted(hits, key=lambda hit: hit.start)


def _looks_like_api_key(token: str) -> bool:
    """Reject kebab-case identifiers that merely start with ``sk-``."""
    digits = sum(character.isdigit() for character in token)
    words = re.findall(r"[A-Za-z]{3,}", token)
    return digits >= 3 or (digits >= 1 and len(words) < 2)


# --------------------------------------------------------------------------- credential keys

_CREDENTIAL_RE = re.compile(
    r"^(?:[a-z0-9]+_)*(?P<word>api_key|apikey|authorization|proxy_authorization"
    r"|secret(?:_access_key|_key)?|access_key(?:_id)?|access_token|auth_token|auth_key|token|password"
    r"|passwd|pwd|private_key|client_secret|credentials?|bearer_token|refresh_token"
    r"|session_token|id_token|private_token|signing_secret|shared_key|encryption_key"
    r"|webhook_secret)$"
)
_REFERENCE_SUFFIXES = (
    "_env",
    "_env_var",
    "_envvar",
    "_variable",
    "_var",
    "_file",
    "_path",
    "_name",
    "_ref",
    "_url",
    "_uri",
    "_cmd",
    "_command",
    "_source",
    "_from",
    "_provider",
)


def credential_key(key: str | None) -> str | None:
    """The credential word in ``key`` (``GITHUB_TOKEN`` -> ``token``), or ``None``.

    The whole key must be built from credential words: ``DB_PASSWORD`` and
    ``apiKey`` match, while ``token_endpoint``, ``max_tokens`` and ``tokenizer`` do not.
    """
    if not key:
        return None
    match = _CREDENTIAL_RE.match(camel(key))
    return match.group("word") if match is not None else None


def is_reference_key(key: str | None) -> bool:
    """True for keys that *name* a credential source rather than hold a credential."""
    words = camel(key or "")
    return words.endswith(_REFERENCE_SUFFIXES)


# --------------------------------------------------------------------------- placeholders

_PLACEHOLDER_RE = re.compile(
    r"""(?x)
      \$\{[^{}]+\}                 # ${VAR}, ${VAR:-default}
    | \{\{[^{}]+\}\}               # {{VAR}}
    | %[A-Z][A-Z0-9_]*%            # %VAR%
    | <[^<>\s]{1,64}>              # <your-api-key>
    | \b(?:op|secret|sm|vault)://  # secret-manager URIs
    """
)
_PLACEHOLDER_PREFIXES = (
    "process.env.",
    "import.meta.env.",
    "os.environ",
    "os.getenv(",
    "Deno.env.",
    "Bun.env.",
    "settings.",
    "config.",
    "$env:",
    "env.",
)
_DUMMY_VALUES = frozenset(
    {
        "changeme",
        "change_me",
        "change-me",
        "placeholder",
        "dummy",
        "example",
        "sample",
        "redacted",
        "notreal",
        "not_real",
        "todo",
        "tbd",
        "your_api_key",
        "your_token",
        "your_password",
        "your-api-key",
        "your-token",
        "your-password",
        "your-api-key-here",
        "your_api_key_here",
        "insert_key_here",
        "not-a-secret",
        "notasecret",
    }
)
_ENV_NAME_RE = re.compile(r"[A-Z][A-Z0-9]*(?:_[A-Z0-9]+)+")
_DEFAULT_RE = re.compile(r"\$\{[A-Za-z_]\w*(?::[-?](.*))?\}")


def hardcoded_default(value: str) -> str | None:
    """The literal fallback in ``${VAR:-literal}``, when it is not itself a reference."""
    for match in _DEFAULT_RE.finditer(value):
        fallback = match.group(1)
        if fallback and not is_placeholder(fallback):
            return fallback
    return None


def is_placeholder(value: str) -> bool:
    """True when ``value`` refers to a credential instead of containing one."""
    text = value.strip()
    if not text or set(text) <= set("*xX-_"):
        return True
    if text.lower() in _DUMMY_VALUES or text.startswith(_PLACEHOLDER_PREFIXES):
        return True
    if hardcoded_default(text) is not None:
        return False
    if _PLACEHOLDER_RE.search(text):
        return True
    # A bare SCREAMING_SNAKE name that itself names a credential, e.g. the value
    # "OPENAI_API_KEY" of a `token_env` style key.
    return _ENV_NAME_RE.fullmatch(text) is not None and credential_key(text) is not None


_PATH_ROOT_RE = re.compile(r"^(?:[A-Za-z]:|%[A-Za-z_]\w*%|\$\{?\w+\}?)$")
_SYSTEM_DIRS = frozenset(
    {
        "app",
        "config",
        "data",
        "etc",
        "home",
        "mnt",
        "opt",
        "private",
        "proc",
        "root",
        "run",
        "secrets",
        "srv",
        "sys",
        "tmp",
        "usr",
        "users",
        "var",
    }
)
_CONFIG_FILE_SUFFIXES = (
    ".conf",
    ".config",
    ".crt",
    ".csv",
    ".db",
    ".env",
    ".ini",
    ".json",
    ".key",
    ".p12",
    ".pem",
    ".pfx",
    ".sqlite",
    ".toml",
    ".txt",
    ".xml",
    ".yaml",
    ".yml",
)
_PATH_SEGMENT_RE = re.compile(r"[A-Za-z0-9 ._~-]+")


def is_file_path(value: str) -> bool:
    """True for values that are filesystem paths rather than secrets.

    A ``credentials`` key often names the file a credential is read from
    (``~/.aws/credentials``, ``/run/secrets/token``). Only locations that are
    clearly paths count: a path root, at least two readable segments and a
    hidden or system directory or a config-file extension among them.
    """
    root, *rest = value.strip().replace("\\", "/").split("/")
    if len(rest) < 2 or not all(_PATH_SEGMENT_RE.fullmatch(piece) for piece in rest):
        return False
    rooted = root in {"~", ".", "..", ""} or root.lower() in _SYSTEM_DIRS
    if not rooted and not _PATH_ROOT_RE.fullmatch(root):
        return False
    return (
        any(piece.startswith(".") for piece in rest)
        or rest[0].lower() in _SYSTEM_DIRS
        or rest[-1].lower().endswith(_CONFIG_FILE_SUFFIXES)
    )


# --------------------------------------------------------------------------- entropy

_HEX_RE = re.compile(r"[0-9a-fA-F]{32,}")
_UUID_RE = re.compile(
    r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}"
)
_VOWELS = frozenset("aeiouAEIOU")
_WORD_PART = re.compile(r"[A-Za-z]{3,}")
_HASH_KEY_RE = re.compile(
    r"(?:^|_)(?:sha\d*|md5|blake2\w*|hash|checksum|digest|commit|revision|fingerprint"
    r"|etag|integrity|hmac|uuid|guid|shasum)(?:_|$)"
)
_ID_KEY_RE = re.compile(r"(?:^|_)id$")


def shannon_entropy(text: str) -> float:
    """Shannon entropy of ``text`` in bits per character."""
    if not text:
        return 0.0
    total = len(text)
    return -sum((count / total) * math.log2(count / total) for count in Counter(text).values())


def high_entropy_secret(value: str, key: str | None = None) -> str | None:
    """Why ``value`` looks like a credential, or ``None`` when it does not.

    A value qualifies when it is a 128-bit+ hex string, or a random-looking
    mixed string: at least 20 ASCII characters without whitespace, three
    character classes including a digit, entropy of 3.5 bits/char or more, and
    none of the traits of an identifier (natural vowel ratio, camelCase casing,
    snake/kebab/dotted word structure). URLs, UUIDs and values stored under
    checksum/identifier keys are excluded.
    """
    if len(value) < 20 or not value.isascii() or any(ch.isspace() for ch in value):
        return None
    if "://" in value or value.startswith("data:"):
        return None
    if _UUID_RE.fullmatch(value):
        return None
    if key and (_HASH_KEY_RE.search(camel(key)) or _ID_KEY_RE.search(camel(key))):
        return None
    if _HEX_RE.fullmatch(value) and re.search(r"[a-fA-F]", value):
        return "128-bit+ hex string"
    classes = (
        any(ch.islower() for ch in value),
        any(ch.isupper() for ch in value),
        any(ch.isdigit() for ch in value),
        any(not ch.isalnum() for ch in value),
    )
    if sum(classes) < 3 or not any(ch.isdigit() for ch in value):
        return None
    if shannon_entropy(value) < 3.5:
        return None
    if _looks_like_identifier(value):
        return None
    return "high-entropy string"


def _looks_like_identifier(value: str) -> bool:
    """True for strings with the shape of a camelCase, snake_case, dotted or kebab-case name."""
    letters = [ch for ch in value if ch.isalpha()]
    if not letters:
        return False
    vowels = sum(ch in _VOWELS for ch in letters) / len(letters)
    uppercase = sum(ch.isupper() for ch in letters) / len(letters)
    if vowels >= 0.36 or (vowels >= 0.30 and uppercase <= 0.45):
        return True  # natural language keeps a high vowel ratio
    if re.search(r"[^A-Za-z0-9]", value):
        # Three or more plain words -> a package spec or identifier such as
        # `mcp-server-fetch==2025.4.7`, not a random string.
        parts = re.split(r"[^A-Za-z0-9]+", value)
        return sum(1 for part in parts if _WORD_PART.fullmatch(part)) >= 3
    # No separators: PascalCase/camelCase names capitalise roughly one letter per
    # word (15-25% of letters); random strings sit near 50%. Only meaningful for
    # longer strings, where the share is stable.
    return len(value) >= 24 and uppercase <= 0.30 and sum(ch.isupper() for ch in letters) >= 3


# --------------------------------------------------------------------------- hidden payloads

ZERO_WIDTH = "\u200b\u200c\u2060\ufeff\u00ad\u202a\u202b\u202c\u202d\u202e\u2066\u2067\u2068\u2069"
ZERO_WIDTH_NAMES = {
    "\u200b": "U+200B zero-width space",
    "\u200c": "U+200C zero-width non-joiner",
    "\u2060": "U+2060 word joiner",
    "\ufeff": "U+FEFF zero-width no-break space",
    "\u00ad": "U+00AD soft hyphen",
    "\u202a": "U+202A left-to-right embedding",
    "\u202b": "U+202B right-to-left embedding",
    "\u202c": "U+202C pop directional formatting",
    "\u202d": "U+202D left-to-right override",
    "\u202e": "U+202E right-to-left override",
    "\u2066": "U+2066 left-to-right isolate",
    "\u2067": "U+2067 right-to-left isolate",
    "\u2068": "U+2068 first strong isolate",
    "\u2069": "U+2069 pop directional isolate",
}
_B64_RE = re.compile(r"(?<![A-Za-z0-9+/_=.\-])[A-Za-z0-9+/]{40,}={0,2}(?![A-Za-z0-9+/=.\-])")


def zero_width_chars(text: str) -> list[str]:
    """Distinct zero-width/bidi control characters present in ``text``, in order."""
    return list(dict.fromkeys(ch for ch in text if ch in ZERO_WIDTH))


def hidden_base64(text: str) -> str | None:
    """Preview of an inline base64 blob that decodes to readable text, if there is one."""
    if text.startswith(("data:", "http://", "https://")):
        return None
    for match in _B64_RE.finditer(text):
        blob = match.group()
        if len(blob) % 4:
            continue
        try:
            decoded = base64.b64decode(blob, validate=True)
        except (binascii.Error, ValueError):
            continue
        if not decoded:
            continue
        printable = sum(32 <= byte <= 126 or byte in (9, 10, 13) for byte in decoded)
        if printable / len(decoded) < 0.9:
            continue
        preview = decoded.decode("utf-8", errors="replace")
        return "".join(ch if ch.isprintable() else " " for ch in preview)[:60].strip()
    return None


# --------------------------------------------------------------------------- classification


@dataclass(frozen=True)
class SecretHit:
    """The most specific secret finding for one string value."""

    rule_id: str
    message: str
    secret: str | None = None


def mask(secret: str) -> str:
    """Redacted form of a secret that is safe to print: prefix, ellipsis, last four."""
    text = secret.strip()
    if not text:
        return "<empty>"
    if "PRIVATE KEY" in text:
        return text.splitlines()[0].rstrip("-")
    if len(text) <= 8:
        return "*" * len(text)
    head = re.match(r"[A-Za-z0-9]{1,10}?[_-](?:[a-z]{1,8}[_-])?", text)
    return f"{head.group() if head else text[:4]}\u2026{text[-4:]}"


def classify_secret(key: str | None, value: str) -> SecretHit | None:
    """The single most specific secret finding for ``value``, or ``None``.

    Precedence: known token format (left to the raw-text MCP004 layer), plaintext
    credential key, hidden base64 payload, high-entropy string.
    """
    if find_known_tokens(value):
        return None
    if credential_key(key) and not is_reference_key(key):
        if is_placeholder(value) or is_file_path(value):
            return None
        fallback = hardcoded_default(value)
        if fallback is not None:
            return SecretHit(
                MCP005,
                f'Credential "{key}" falls back to a hardcoded literal ({mask(fallback)})',
                fallback,
            )
        return SecretHit(
            MCP005, f'Plaintext value assigned to credential key "{key}" ({mask(value)})', value
        )
    preview = hidden_base64(value)
    if preview is not None:
        return SecretHit(
            MCP015, f'Inline base64 payload decodes to hidden text: "{preview}"', value
        )
    reason = high_entropy_secret(value, key)
    if reason is not None:
        return SecretHit(MCP006, f"Secret-like {reason} ({mask(value)})", value)
    return None


# --------------------------------------------------------------------------- config detector


def secrets_in_config(ctx: ConfigContext) -> Iterator[Draft]:
    """MCP005/MCP006 and inline base64 payloads in a parsed config file."""
    for leaf in ctx.leaves:
        key = leaf.key
        if isinstance(leaf.value, bool) or leaf.value is None:
            continue
        if isinstance(leaf.value, int | float):
            if credential_key(key) and not is_reference_key(key):
                line, col = ctx.locate(leaf.path, leaf.value)
                yield Draft(
                    MCP005,
                    f'Plaintext numeric value assigned to credential key "{key}"',
                    line,
                    col,
                )
            continue
        hit = classify_secret(key, leaf.value)
        if hit is not None:
            line, col = ctx.locate(leaf.path, leaf.value)
            yield Draft(hit.rule_id, hit.message, line, col, hit.secret)


# --------------------------------------------------------------------------- python detector


def secrets_in_python(ctx: PyContext) -> Iterator[Draft]:
    """MCP005/MCP006 and inline base64 payloads in Python string literals."""
    keyed: set[int] = set()
    for key, node in keyed_python_strings(ctx.tree):
        if not is_string(node):
            continue
        keyed.add(id(node))
        hit = classify_secret(key, node.value)
        if hit is not None:
            yield Draft(hit.rule_id, hit.message, node.lineno, node.col_offset + 1, hit.secret)
    for node in string_constants(ctx.tree):  # skips f-string fragments
        if id(node) in keyed:
            continue
        hit = classify_secret(None, node.value)
        if hit is not None and hit.rule_id in (MCP006, MCP015):
            yield Draft(hit.rule_id, hit.message, node.lineno, node.col_offset + 1, hit.secret)


def is_string(node: ast.AST) -> bool:
    return isinstance(node, ast.Constant) and isinstance(node.value, str)


def keyed_python_strings(tree: ast.Module) -> Iterator[tuple[str | None, ast.expr]]:
    """Values stored under a name: assignments, keyword arguments, dict values, defaults."""
    for node in ast.walk(tree):
        if isinstance(node, ast.Assign):
            for target in node.targets:
                yield _python_target_key(target), node.value
        elif isinstance(node, ast.AnnAssign):
            yield _python_target_key(node.target), node.value
        elif isinstance(node, ast.Call):
            for keyword in node.keywords:
                if keyword.arg:
                    yield keyword.arg, keyword.value
            yield from _credential_fallbacks(node)
        elif isinstance(node, ast.Dict):
            for dict_key, value in zip(node.keys, node.values, strict=False):
                if is_string(dict_key) and _is_name(dict_key.value):
                    yield dict_key.value, value
        elif isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef):
            arguments = node.args
            positional = arguments.args[len(arguments.args) - len(arguments.defaults) :]
            defaults = [*zip(positional, arguments.defaults, strict=True)]
            defaults += [*zip(arguments.kwonlyargs, arguments.kw_defaults, strict=True)]
            for arg, default in defaults:
                if default is not None:
                    yield arg.arg, default


_SETTING_NAME_RE = re.compile(r"[A-Za-z_][\w.\- ]*")


def _is_name(key: str) -> bool:
    """True for a dict key that names a setting; paths and URLs are values, not names."""
    return _SETTING_NAME_RE.fullmatch(key) is not None


def _python_target_key(target: ast.AST) -> str | None:
    """Name a value is assigned to: ``API_KEY``, ``self.token``, ``os.environ["API_KEY"]``."""
    if isinstance(target, ast.Name):
        return target.id
    if isinstance(target, ast.Attribute):
        return target.attr
    if isinstance(target, ast.Subscript) and is_string(target.slice):
        return target.slice.value
    return None


def _credential_fallbacks(call: ast.Call) -> Iterator[tuple[str, ast.expr]]:
    """``os.getenv("API_KEY", "literal")`` style lookups with a literal default."""
    if call_trail(call.func) not in {"getenv", "get", "setdefault"} or len(call.args) < 2:
        return
    name, default = call.args[0], call.args[1]
    if is_string(name) and credential_key(name.value) and not is_reference_key(name.value):
        yield name.value, default


# --------------------------------------------------------------------------- js detector


def secrets_in_js(ctx: JsContext) -> Iterator[Draft]:
    """MCP005/MCP006 and inline base64 payloads in JS/TS string literals."""
    keyed: set[int] = set()
    for index, token in string_tokens(ctx.tokens):
        name, _ = value_key(ctx.tokens, index)
        if name is None:
            continue
        keyed.add(index)
        hit = classify_secret(name, token.value)
        if hit is not None:
            yield Draft(hit.rule_id, hit.message, token.line, token.col + 1, hit.secret)
    for index, token in string_tokens(ctx.tokens):
        if index in keyed:
            continue
        hit = classify_secret(None, token.value)
        if hit is not None:
            yield Draft(hit.rule_id, hit.message, token.line, token.col + 1, hit.secret)


def string_tokens(tokens: list[Token]) -> Iterator[tuple[int, Token]]:
    """Non-empty, non-interpolated string literals that are not module specifiers."""
    for index, token in enumerate(tokens):
        if token.kind not in (STR, TMPL) or token.interp or not token.value:
            continue
        if is_module_specifier(tokens, index):
            continue
        yield index, token
