"""Category 4: dangerous execution sinks in MCP server code (MCP010-MCP012)."""

from mcp_guard.models import Rule, Severity

MCP010 = Rule(
    id="MCP010",
    name="PythonCommandInjection",
    severity=Severity.CRITICAL,
    category="Execution sinks",
    title="Python command injection sink",
    description=(
        "`subprocess` with `shell=True`, `os.system()`, `eval()` or `exec()` in MCP server code "
        "executes strings that tool input can influence."
    ),
    remediation=(
        "Pass an argument list without `shell=True`, avoid `eval`/`exec`, "
        "and validate or allowlist tool input."
    ),
)

MCP011 = Rule(
    id="MCP011",
    name="JsCommandInjection",
    severity=Severity.CRITICAL,
    category="Execution sinks",
    title="JavaScript/TypeScript command injection sink",
    description=(
        "`child_process.exec()` / `execSync()` (or `spawn` with `shell: true`) is called with a "
        "template literal or a dynamic value."
    ),
    remediation=(
        "Use `execFile`/`spawn` with an argument array and no shell, and validate or allowlist "
        "tool input."
    ),
)

MCP012 = Rule(
    id="MCP012",
    name="PathTraversal",
    severity=Severity.HIGH,
    category="Execution sinks",
    title="Unvalidated path in file-handling tool",
    description=(
        "A tool-handler parameter is passed straight to `open()` / `fs.readFile()` without "
        "resolving against a root or checking containment, which allows `../` traversal."
    ),
    remediation=(
        "Resolve against a fixed root and reject anything outside it "
        "(`Path.resolve()` + `is_relative_to()`)."
    ),
)
