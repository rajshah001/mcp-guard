"""MCP007-MCP009: insecure transport and unpinned supply chain (category 3)."""

from __future__ import annotations

import pytest

from mcp_guard.detectors import transport
from tests.helpers import config, finding_at, findings, javascript, located, location_at, python

MCP007, MCP008, MCP009 = "MCP007", "MCP008", "MCP009"

# --------------------------------------------------------------------------- MCP007


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        ("http://mcp.internal.example.com/sse", "mcp.internal.example.com"),
        ("http://192.168.1.20:8080/mcp", "192.168.1.20"),
        ("http://[::1]:8000/mcp", None),
        ("http://localhost:3333/sse", None),
        ("http://127.0.0.1:8080", None),
        ("http://sub.localhost/mcp", None),
        ("https://mcp.example.com/sse", None),
        ("ws://mcp.example.com/socket", "mcp.example.com"),
        ("wss://mcp.example.com/socket", None),
        ("http://host.docker.internal:8080/mcp", None),
        ("http://0.0.0.0:8000", None),
        ("${MCP_URL}", None),
        ("http://user:pass@mcp.example.com/x", "mcp.example.com"),
        ("HTTP://MCP.EXAMPLE.COM", "mcp.example.com"),
    ],
)
def test_insecure_transport_reports_remote_plaintext_hosts_only(
    value: str, expected: str | None
) -> None:
    assert transport.insecure_transport(value) == expected


TRANSPORT_CONFIG = """{
  "mcpServers": {
    "remote": {"type": "sse", "url": "http://mcp.internal.example.com:8080/sse"},
    "secure": {"type": "http", "url": "https://mcp.example.com/mcp",
               "headers": {"Authorization": "Bearer ${TOKEN}"}},
    "allowlisted": {"url": "https://mcp.example.com/mcp", "allowedHosts": ["mcp.example.com"]},
    "local": {"url": "http://localhost:8000/mcp"},
    "pinned": {"command": "npx", "args": ["-y", "@scope/pkg@1.2.3"]},
    "loose": {"command": "npx", "args": ["-y", "@modelcontextprotocol/server-filesystem", "~/docs"]},
    "uv": {"command": "uvx", "args": ["mcp-server-fetch"]},
    "website": {"homepage": "http://example.com", "description": "see http://example.com/docs"}
  }
}"""


def test_mcp007_in_config_points_at_the_plaintext_url() -> None:
    found = findings(transport.insecure_transport_in_config, config(TRANSPORT_CONFIG))
    assert located(found) == sorted([location_at(TRANSPORT_CONFIG, MCP007, 3, "http://mcp")])


def test_mcp007_message_names_scheme_and_host() -> None:
    rule, _, _, message = findings(
        transport.insecure_transport_in_config, config(TRANSPORT_CONFIG)
    )[0]
    assert rule == MCP007
    assert message == (
        'Non-TLS remote MCP endpoint "http://mcp.internal.example.com": traffic, '
        "including tokens, is sent in plaintext"
    )


def test_mcp007_reads_yaml_and_toml() -> None:
    yaml = (
        "mcp_servers:\n  remote:\n    url: http://mcp.internal.example.com/sse\n"
        "  secure:\n    url: https://mcp.example.com/mcp\n"
    )
    found = findings(transport.insecure_transport_in_config, config(yaml, "yaml"))
    assert located(found) == [location_at(yaml, MCP007, 3, "http://mcp.internal")]

    toml = (
        "[mcp_servers.remote]\n"
        'url = "http://mcp.internal.example.com/sse"\n'
        "\n[mcp_servers.local]\n"
        'url = "http://localhost:8000/mcp"\n'
    )
    found = findings(transport.insecure_transport_in_config, config(toml, "toml"))
    assert located(found) == [location_at(toml, MCP007, 2, "http://mcp.internal")]


def test_mcp007_in_python_only_fires_for_url_like_names() -> None:
    source = """MCP_URL = "http://mcp.internal.example.com/sse"
BASE_ENDPOINT = "https://safe.example.com"
NS = {"gml": "http://www.opengis.net/gml"}
DOCS = "http://example.com/docs"
local = "http://localhost:8000/mcp"
client = Client(url="http://api.internal.example.com/mcp")
template = f"http://{host}/mcp"
"""
    found = findings(transport.insecure_transport_in_python, python(source))
    assert located(found) == sorted(
        [
            location_at(source, MCP007, 1, '"http://mcp.internal'),
            location_at(source, MCP007, 6, '"http://api.internal'),
        ]
    )


def test_mcp007_in_javascript_only_fires_for_url_like_names() -> None:
    source = """const MCP_URL = "http://mcp.internal.example.com/sse";
const BASE_URL = "https://safe.example.com";
const NS = { gml: "http://www.opengis.net/gml" };
const DOCS = "http://example.com/docs";
const local = "http://localhost:8000/mcp";
let endpoint: string = "http://api.internal.example.com/mcp";
client({ url: "http://other.internal.example.com/mcp" });
const tpl = `http://${host}/mcp`;
"""
    found = findings(transport.insecure_transport_in_js, javascript(source))
    assert located(found) == sorted(
        [
            location_at(source, MCP007, 1, '"http://mcp.internal'),
            location_at(source, MCP007, 6, '"http://api.internal'),
            location_at(source, MCP007, 7, '"http://other.internal'),
        ]
    )


# --------------------------------------------------------------------------- MCP008


@pytest.mark.parametrize(
    ("argv", "expected"),
    [
        (
            ("npx", "-y", "@modelcontextprotocol/server-filesystem"),
            ("npx", "@modelcontextprotocol/server-filesystem", "no version pin"),
        ),
        (("npx", "@modelcontextprotocol/server-filesystem@2025.7.13"), None),
        (("npx", "-y", "@scope/pkg@1.2.3"), None),
        (("npx", "-y", "pkg@latest"), ("npx", "pkg@latest", "a floating version spec (@latest)")),
        (("npx", "-y", "pkg@^1.2.3"), ("npx", "pkg@^1.2.3", "a floating version spec (@^1.2.3)")),
        (
            ("npx", "-y", "@scope/pkg@~2.0.0"),
            ("npx", "@scope/pkg@~2.0.0", "a floating version spec (@~2.0.0)"),
        ),
        (("npx.cmd", "-y", "pkg"), ("npx", "pkg", "no version pin")),
        (("npx", "--yes", "--package", "pkg@1.0.0", "bin"), None),
        (("npx", "-p", "pkg", "bin"), ("npx", "pkg", "no version pin")),
        (("npx", "--package=pkg@2.0.1", "bin"), None),
        (("npx", "--loglevel", "silent", "pkg@1.0.0"), None),
        (("npx", "-y", "pkg@1.2.3-beta.1"), None),
        (("npx", "-y", "user/repo"), ("npx", "user/repo", "no version pin")),
        (("npx", "github:user/repo#abcdef1234567890abcdef1234567890abcdef12"), None),
        (("bunx", "pkg"), ("bunx", "pkg", "no version pin")),
        (("bun", "x", "pkg@1.0.0"), None),
        (("pnpm", "dlx", "pkg"), ("pnpm", "pkg", "no version pin")),
        (("yarn", "dlx", "pkg"), ("yarn", "pkg", "no version pin")),
        (("uvx", "mcp-server-fetch"), ("uvx", "mcp-server-fetch", "no version pin")),
        (("uvx", "mcp-server-fetch==2025.4.7"), None),
        (("uvx", "--from", "mcp[cli]==1.9.4", "mcp", "run", "server.py"), None),
        (("uvx", "mcp@1.9.4"), None),
        (("uvx", "mcp>=1.0"), ("uvx", "mcp>=1.0", "a version constraint (>=1.0)")),
        (("uvx", "-p", "3.12", "mcp==1.9.4"), None),
        (("uv", "--quiet", "tool", "run", "mcp==1.9.4"), None),
        (("uv", "tool", "run", "ruff"), ("uv", "ruff", "no version pin")),
        (("pipx", "run", "some-tool"), ("pipx", "some-tool", "no version pin")),
        (("pipx", "run", "--spec", "some-tool==1.0", "some-tool"), None),
        (("sh", "-c", "npx -y @scope/pkg"), ("npx", "@scope/pkg", "no version pin")),
        (("bash", "-lc", "uvx mcp==1.0"), None),
        (("env", "FOO=bar", "npx", "-y", "pkg"), ("npx", "pkg", "no version pin")),
        (("node", "server.js"), None),
        (("python", "-m", "my_server"), None),
        (("docker", "run", "-i", "--rm", "ghcr.io/x/y:latest"), None),
        (("npx",), None),
        ((), None),
    ],
)
def test_unpinned_runner(argv: tuple[str, ...], expected: tuple[str, str, str] | None) -> None:
    hit = transport.unpinned_runner(argv)
    got = (hit.runner, hit.package, hit.reason) if hit else None
    assert got == expected


def test_mcp008_in_config_points_at_the_unpinned_package() -> None:
    found = findings(transport.unpinned_runners, config(TRANSPORT_CONFIG))
    assert located(found) == sorted(
        [
            location_at(TRANSPORT_CONFIG, MCP008, 9, "@modelcontextprotocol/server-filesystem"),
            location_at(TRANSPORT_CONFIG, MCP008, 10, "mcp-server-fetch"),
        ]
    )
    assert found[0][3] == (
        'Unpinned package runner "npx": "@modelcontextprotocol/server-filesystem" '
        "has no version pin; the latest version is executed at install time"
    )


def test_mcp008_reads_yaml() -> None:
    yaml = """mcp_servers:
  remote:
    url: http://mcp.internal.example.com/sse
  secure:
    url: https://mcp.example.com/mcp
    headers:
      Authorization: Bearer ${TOKEN}
  loose:
    command: npx
    args:
      - -y
      - "@modelcontextprotocol/server-filesystem"
"""
    found = findings(transport.unpinned_runners, config(yaml, "yaml"))
    assert located(found) == [location_at(yaml, MCP008, 12, "@modelcontextprotocol")]


# --------------------------------------------------------------------------- MCP009


@pytest.mark.parametrize(
    ("entry", "expected"),
    [
        ({"url": "https://mcp.example.com/mcp"}, True),
        (
            {"url": "https://mcp.example.com/mcp", "headers": {"Authorization": "Bearer ${TOKEN}"}},
            False,
        ),
        ({"url": "https://mcp.example.com/mcp", "headers": {"X-Api-Key": "${KEY}"}}, False),
        ({"url": "https://mcp.example.com/mcp", "auth": {"type": "oauth"}}, False),
        ({"url": "https://mcp.example.com/mcp", "auth": "none"}, True),
        ({"url": "https://mcp.example.com/mcp", "auth": False}, True),
        ({"url": "https://mcp.example.com/mcp", "bearerTokenEnvVar": "TOKEN"}, False),
        ({"url": "https://mcp.example.com/mcp", "allowedHosts": ["mcp.example.com"]}, False),
        ({"url": "https://mcp.example.com/mcp", "type": "sse"}, True),
        ({"url": "http://localhost:8000/mcp"}, False),
        ({"url": "${MCP_URL}"}, False),
        ({}, False),
        ({"command": "npx", "args": ["-y", "pkg"]}, False),
    ],
)
def test_unauthenticated_server(entry: dict, expected: bool) -> None:
    assert transport.unauthenticated_server(entry) is expected


NO_AUTH_MESSAGE = 'Remote MCP server "{}" declares no auth headers and no domain allowlist'


def test_mcp009_in_config_points_at_the_url() -> None:
    found = findings(transport.unauthenticated_servers, config(TRANSPORT_CONFIG))
    assert found == [
        finding_at(
            TRANSPORT_CONFIG, MCP009, 3, "http://mcp.internal", NO_AUTH_MESSAGE.format("remote")
        )
    ]


@pytest.mark.parametrize(
    "text",
    [
        '{"authors": [{"name": "Raj Shah", "url": "https://github.com/rajshah001"}]}',
        '{"environment": {"API_URL": "http://api.internal:8080"}}',
        '{"api": {"url": "https://x.example.com"}}',
        '{"servers": {"us-east": {"url": "https://x.example.com", "headers": '
        '{"Authorization": "Bearer t"}}}}',
    ],
)
def test_mcp009_ignores_mappings_that_are_not_mcp_servers(text: str) -> None:
    assert findings(transport.unauthenticated_servers, config(text)) == []


def test_mcp009_reports_a_server_once_however_deeply_its_url_sits() -> None:
    text = '{"mcpServers": {"a": {"url": "https://x.example.com", "options": {"url": "https://y.example.com"}}}}'
    assert findings(transport.unauthenticated_servers, config(text)) == [
        finding_at(text, MCP009, 1, "https://x", NO_AUTH_MESSAGE.format("a"))
    ]


@pytest.mark.parametrize(
    ("text", "name"),
    [
        ('{"servers": {"remote": {"url": "https://mcp.example.com/sse"}}}', "remote"),
        ('{"servers": [{"name": "us-east", "url": "https://x.example.com"}]}', "us-east"),
        ('{"api": {"type": "http", "url": "https://x.example.com"}}', "api"),
    ],
)
def test_mcp009_accepts_the_common_server_table_shapes(text: str, name: str) -> None:
    assert findings(transport.unauthenticated_servers, config(text)) == [
        finding_at(text, MCP009, 1, "https://", NO_AUTH_MESSAGE.format(name))
    ]


def test_mcp009_reads_toml() -> None:
    toml = '[mcp_servers.remote]\nurl = "https://mcp.example.com/mcp"\n'
    found = findings(transport.unauthenticated_servers, config(toml, "toml"))
    assert found == [(MCP009, 2, 8, NO_AUTH_MESSAGE.format("remote"))]
