"""Category 2: hardcoded secrets and credentials (MCP004-MCP006)."""

from mcp_guard.models import Rule, Severity

MCP004 = Rule(
    id="MCP004",
    name="HardcodedSecret",
    severity=Severity.CRITICAL,
    category="Secrets",
    title="Hardcoded cloud/SaaS token",
    description=(
        "A known token format (AWS `AKIA...`, GitHub `ghp_...`, Slack `xoxb-...`, Stripe "
        "`sk_live_...`, private key blocks, ...) is present in an MCP config or in server source."
    ),
    remediation=(
        "Revoke and rotate the token now, then inject it at runtime with an environment reference "
        "such as `${MY_TOKEN}`."
    ),
)

MCP005 = Rule(
    id="MCP005",
    name="PlaintextCredential",
    severity=Severity.HIGH,
    category="Secrets",
    title="Plaintext credential assignment",
    description=(
        "A credential-named key or variable (`API_KEY`, `SECRET`, `TOKEN`, `PASSWORD`, ...) holds "
        "a literal value instead of an environment reference."
    ),
    remediation=(
        "Reference an environment variable "
        "(`${MY_TOKEN}`, `os.environ[...]`, `process.env.MY_TOKEN`) instead of a literal."
    ),
)

MCP006 = Rule(
    id="MCP006",
    name="HighEntropySecret",
    severity=Severity.MEDIUM,
    category="Secrets",
    title="High-entropy secret-like string",
    description=(
        "A long random-looking string literal that matches no known token format but has the "
        "shape of an API key or password."
    ),
    remediation=(
        "If this is a credential, rotate it and load it from a secret manager "
        "or environment variable."
    ),
)
