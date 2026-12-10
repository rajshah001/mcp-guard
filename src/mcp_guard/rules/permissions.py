"""Category 1: overbroad / wildcard permissions (MCP001-MCP003)."""

from mcp_guard.models import Rule, Severity

MCP001 = Rule(
    id="MCP001",
    name="WildcardPermissions",
    severity=Severity.HIGH,
    category="Permissions",
    title="Wildcard or unrestricted permission grant",
    description=(
        "An agent or MCP config grants `*`, `tool(*)` or filesystem-root scopes such as "
        "`Read(//**)` instead of least-privilege access."
    ),
    remediation=(
        "Scope the grant to what the agent needs, e.g. `Read(./src/**)` or `Bash(npm test)`, "
        "and remove bare `*`."
    ),
)

MCP002 = Rule(
    id="MCP002",
    name="AutonomousExecution",
    severity=Severity.HIGH,
    category="Permissions",
    title="Autonomous execution mode enabled",
    description=(
        "A config or CLI manifest disables human approval "
        "(`yolo`, `--dangerously-skip-permissions`, "
        "`bypassPermissions`) or auto-approves shell/write tools."
    ),
    remediation=(
        "Remove the bypass flag and keep human approval on for shell, write and delete tools."
    ),
)

MCP003 = Rule(
    id="MCP003",
    name="SensitiveHostPath",
    severity=Severity.HIGH,
    category="Permissions",
    title="Sensitive host path exposed to an MCP server",
    description=(
        "A filesystem server argument or mount exposes sensitive host paths such as `~/.ssh`, "
        "`~/.aws`, `~/.kube`, `/etc`, `/` or the whole home directory."
    ),
    remediation=(
        "Expose a dedicated project directory only; never mount credential directories, `/etc` "
        "or a filesystem root."
    ),
)
