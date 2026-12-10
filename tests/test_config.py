"""Config loaders: JSON/JSONC, the YAML subset, TOML, and locating values in the source."""

from __future__ import annotations

import pytest

from mcp_guard.config import (
    ConfigParseError,
    camel,
    locate,
    norm,
    parse_config,
    walk,
    walk_dicts,
)
from mcp_guard.config.jsonc import strip_jsonc
from mcp_guard.config.yamlmini import YamlError, parse_yaml

# --------------------------------------------------------------------------- JSON / JSONC


def test_json_is_parsed_by_the_standard_library() -> None:
    assert parse_config('{"a": [1, 2.5, true, null], "b": {"c": "x"}}', "json") == {
        "a": [1, 2.5, True, None],
        "b": {"c": "x"},
    }


def test_jsonc_comments_and_trailing_commas_are_tolerated() -> None:
    text = """{
  // written for VS Code / Cursor
  "mcpServers": {
    "fs": {"command": "npx", "args": ["-y", "pkg",],},
  },
  /* block
     comment */ "n": 1,
}"""
    assert parse_config(text, "json") == {
        "mcpServers": {"fs": {"command": "npx", "args": ["-y", "pkg"]}},
        "n": 1,
    }


def test_strip_jsonc_preserves_line_and_column_positions() -> None:
    text = '{\n  // a comment\n  "a": "x // not a comment", /* c */ "b": "/* neither */"\n}'
    stripped = strip_jsonc(text)
    assert len(stripped.split("\n")) == len(text.split("\n"))
    assert len(stripped) == len(text)
    assert '"x // not a comment"' in stripped
    assert '"/* neither */"' in stripped
    assert parse_config(stripped, "json") == {"a": "x // not a comment", "b": "/* neither */"}


def test_urls_inside_strings_are_not_treated_as_comments() -> None:
    text = '{"url": "http://example.com/a", "path": "/* literal */"}'
    assert strip_jsonc(text) == text


def test_broken_json_is_reported_as_a_config_error() -> None:
    with pytest.raises(ConfigParseError, match="invalid JSON: line"):
        parse_config('{\n  "a": "b"\n  "c": "d"\n}', "json")


def test_an_unsupported_format_is_rejected() -> None:
    with pytest.raises(ValueError, match="unsupported config format"):
        parse_config("<config/>", "xml")


# --------------------------------------------------------------------------- YAML subset


YAML = """# MCP servers
mcpServers:
  fs:
    command: npx
    args:
      - -y
      - "@scope/pkg@1.2.3"
    env: { GITHUB_TOKEN: "${TOKEN}", DEBUG: true }
  remote:
    url: https://mcp.example.com/mcp
    description: |
      Line one
      line two
    notes: >
      folded
      text
    retries: 3  # three attempts
    timeout: 1.5
    enabled: yes
    missing: ~
    quoted: "a\\tb"
"""


def test_yaml_subset_parses_mcp_style_configs() -> None:
    assert parse_yaml(YAML) == {
        "mcpServers": {
            "fs": {
                "command": "npx",
                "args": ["-y", "@scope/pkg@1.2.3"],
                "env": {"GITHUB_TOKEN": "${TOKEN}", "DEBUG": True},
            },
            "remote": {
                "url": "https://mcp.example.com/mcp",
                "description": "Line one\nline two\n",
                "notes": "folded text\n",
                "retries": 3,
                "timeout": 1.5,
                "enabled": True,
                "missing": None,
                "quoted": "a\tb",
            },
        }
    }


def test_yaml_subset_reads_top_level_sequences_and_empty_values() -> None:
    assert parse_yaml("- a\n- 'b: c'\n- 3\n") == ["a", "b: c", 3]
    assert parse_yaml("a:\n") == {"a": None}


def test_yaml_subset_accepts_keys_that_are_not_strings() -> None:
    """Every GitHub Actions workflow starts with ``on:``, which YAML 1.1 reads as ``True``."""
    assert parse_yaml("on:\n  push:\n  pull_request:\n2: two\n~: null\n") == {
        True: {"push": None, "pull_request": None},
        2: "two",
        None: None,
    }


@pytest.mark.parametrize(
    ("text", "reason"),
    [
        ("a: &anchor 1\nb: *anchor", "'&' indicators"),
        ("a: 1\nb: *missing", "'*' indicators"),
        ("---\na: 1\n---\nb: 2", "multi-document"),
        ("a: !!str 1", "'!' indicators"),
        ("\ta: 1", "tab indentation"),
        ("a: [1, 2", "unterminated flow collection"),
        ("? complex\n: value", "complex mapping keys"),
        ("a: 1\n b: 2", "unexpected content at line 2"),
        ("a: 'unterminated", "unterminated quoted scalar"),
        ("a: [1, 2] extra", "unexpected content after flow collection"),
    ],
)
def test_unsupported_yaml_is_refused_rather_than_guessed(text: str, reason: str) -> None:
    with pytest.raises(YamlError, match=reason):
        parse_yaml(text)


def test_a_yaml_error_is_reported_as_a_config_error() -> None:
    with pytest.raises(ConfigParseError, match="invalid YAML: multi-document"):
        parse_config("---\na: 1\n---\nb: 2", "yaml")


# --------------------------------------------------------------------------- TOML


TOML = """[mcp_servers.fetch]
command = "uvx"
args = ["mcp-server-fetch==2025.4.7"]

[mcp_servers.fetch.env]
TOKEN = "x"
"""


def test_toml_is_parsed_by_the_standard_library() -> None:
    assert parse_config(TOML, "toml") == {
        "mcp_servers": {
            "fetch": {
                "command": "uvx",
                "args": ["mcp-server-fetch==2025.4.7"],
                "env": {"TOKEN": "x"},
            }
        }
    }


def test_broken_toml_is_reported_as_a_config_error() -> None:
    with pytest.raises(ConfigParseError, match="invalid TOML"):
        parse_config("a = =", "toml")


# --------------------------------------------------------------------------- walking the tree


def test_walk_yields_every_scalar_with_its_path_and_enclosing_mapping() -> None:
    leaves = list(walk({"a": 1, "b": {"c": [2, {"d": 3}]}}))
    assert [(leaf.path, leaf.key, leaf.value) for leaf in leaves] == [
        (("a",), "a", 1),
        (("b", "c", 0), None, 2),
        (("b", "c", 1, "d"), "d", 3),
    ]
    assert leaves[0].obj == {"a": 1, "b": {"c": [2, {"d": 3}]}}
    assert leaves[1].obj == {"c": [2, {"d": 3}]}, "list elements keep the enclosing mapping"


def test_walk_dicts_yields_every_mapping_outermost_first() -> None:
    # The list under "list" is not a mapping: only the mapping inside it is yielded.
    nodes = list(walk_dicts({"a": {"b": 1}, "list": [{"c": 2}]}))
    assert [(node.path, node.key, node.value) for node in nodes] == [
        ((), None, {"a": {"b": 1}, "list": [{"c": 2}]}),
        (("a",), "a", {"b": 1}),
        (("list", 0), None, {"c": 2}),
    ]


@pytest.mark.parametrize(
    ("key", "normalized", "snake"),
    [
        ("baseUrl", "baseurl", "base_url"),
        ("baseURL", "baseurl", "base_url"),
        ("mcp-servers", "mcpservers", "mcp_servers"),
        ("x-api-key", "xapikey", "x_api_key"),
        ("HTTPServer", "httpserver", "httpserver"),
        ("  A  ", "a", "a"),
    ],
)
def test_key_normalisers(key: str, normalized: str, snake: str) -> None:
    assert norm(key) == normalized
    assert camel(key) == snake


@pytest.mark.parametrize(
    ("key", "normalized", "snake"),
    [(True, "true", "true"), (False, "false", "false"), (7, "7", "7"), (None, "none", "none")],
)
def test_key_normalisers_accept_what_yaml_allows_as_a_key(
    key: object, normalized: str, snake: str
) -> None:
    """YAML mappings may be keyed by booleans, numbers and null; none of them may crash a scan."""
    assert norm(key) == normalized
    assert camel(key) == snake


# --------------------------------------------------------------------------- locating values


JSON = """{
  "mcpServers": {
    "fs": {
      "args": ["-y", "pkg", "~/.ssh"],
      "url": "http://a.example.com",
      "env": {
        "TOKEN": "t"
      }
    }
  }
}"""


@pytest.mark.parametrize(
    ("path", "value", "line"),
    [
        (("mcpServers", "fs", "args", 2), "~/.ssh", 4),
        (("mcpServers", "fs", "url"), "http://a.example.com", 5),
        (("mcpServers", "fs", "env", "TOKEN"), "t", 7),
    ],
)
def test_locate_finds_values_in_json(path: tuple, value: str, line: int) -> None:
    first_character = JSON.split("\n")[line - 1].index(value) + 1
    assert locate(JSON, path, value, fmt="json") == (line, first_character)


def test_locate_finds_a_value_written_below_its_key() -> None:
    text = '{\n  "a":\n     "value"\n}'
    assert locate(text, ("a",), "value", fmt="json") == (3, text.split("\n")[2].index("value") + 1)


YAML_NESTED = """mcp_servers:
  remote:
    url: https://mcp.example.com
    headers:
      Authorization: Bearer ${TOKEN}
    args:
      - -y
      - "@scope/pkg@1.2.3"
    inline: [a, "~/.ssh"]
"""


@pytest.mark.parametrize(
    ("path", "value", "line"),
    [
        (("mcp_servers", "remote", "url"), "https://mcp.example.com", 3),
        (("mcp_servers", "remote", "headers", "Authorization"), "Bearer ${TOKEN}", 5),
        (("mcp_servers", "remote", "args", 1), "@scope/pkg@1.2.3", 8),
        (("mcp_servers", "remote", "inline", 1), "~/.ssh", 9),
    ],
)
def test_locate_finds_values_in_yaml(path: tuple, value: str, line: int) -> None:
    first_character = YAML_NESTED.split("\n")[line - 1].index(value) + 1
    assert locate(YAML_NESTED, path, value, fmt="yaml") == (line, first_character)


TOML_NESTED = """[mcp_servers.remote]
url = "https://mcp.example.com/mcp"
args = [ "-y", "pkg" ]
"""


def test_locate_finds_values_in_toml_including_table_headers() -> None:
    url = "https://mcp.example.com/mcp"
    assert locate(TOML_NESTED, ("mcp_servers", "remote", "url"), url, fmt="toml") == (
        2,
        TOML_NESTED.split("\n")[1].index(url) + 1,
    )
    assert locate(TOML_NESTED, ("mcp_servers", "remote", "args", 1), "pkg", fmt="toml") == (
        3,
        TOML_NESTED.split("\n")[2].index("pkg") + 1,
    )


def test_locate_counts_utf16_code_units_as_sarif_expects() -> None:
    text = '{"k": "é", "j": "x", "e": "😀", "z": "w"}'

    def utf16_column(needle: str) -> int:
        return len(text[: text.index(needle)].encode("utf-16-le")) // 2 + 1

    assert utf16_column("w") == text.index("w") + 2, "the emoji counts as two code units"
    assert locate(text, ("j",), "x", fmt="json") == (1, utf16_column("x"))
    assert locate(text, ("z",), "w", fmt="json") == (1, utf16_column("w"))


def test_locate_of_empty_text_is_zero_zero() -> None:
    assert locate("", ("a",), "x") == (0, 0)
