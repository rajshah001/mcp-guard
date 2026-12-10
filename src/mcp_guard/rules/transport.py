"""Category 3: insecure transport and unpinned supply chain (MCP007-MCP009)."""

from mcp_guard.models import Rule, Severity

MCP007 = Rule(
    id="MCP007",
    name="InsecureTransport",
    severity=Severity.HIGH,
    category="Transport & supply chain",
    title="Non-TLS remote MCP endpoint",
    description=(
        "A remote MCP server URL uses `http://` or `ws://` with a non-localhost host, so traffic "
        "(including tokens) travels in plaintext."
    ),
    remediation=(
        "Use `https://` / `wss://` for remote MCP servers, or keep plain HTTP on localhost only."
    ),
)

MCP008 = Rule(
    id="MCP008",
    name="UnpinnedDependency",
    severity=Severity.MEDIUM,
    category="Transport & supply chain",
    title="Unpinned package runner invocation",
    description=(
        "`npx -y <pkg>`, `uvx <pkg>` (or a similar runner) resolves the latest version at install "
        "time, so a compromised upstream release runs automatically."
    ),
    remediation=(
        "Pin an exact version (`npx -y pkg@1.2.3`, `uvx pkg==1.2.3`) "
        "or verify a lockfile or digest."
    ),
)

MCP009 = Rule(
    id="MCP009",
    name="RemoteEndpointWithoutAuth",
    severity=Severity.LOW,
    category="Transport & supply chain",
    title="Remote MCP server without auth headers or allowlist",
    description=(
        "A remote SSE/HTTP MCP server entry declares no auth headers and no domain allowlist."
    ),
    remediation=(
        "Send an auth header (`Authorization: Bearer ${TOKEN}`) and restrict the server to an "
        "allowlisted domain."
    ),
)
