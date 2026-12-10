"""Category 5: tool poisoning and prompt injection (MCP013-MCP015)."""

from mcp_guard.models import Rule, Severity

MCP013 = Rule(
    id="MCP013",
    name="PromptInjection",
    severity=Severity.CRITICAL,
    category="Tool poisoning",
    title="Prompt-injection phrase in tool description",
    description=(
        "A tool description, parameter description or prompt template contains an "
        'instruction-override phrase such as "ignore previous instructions" or '
        '"do not tell the user".'
    ),
    remediation=(
        "Remove the override text; tool descriptions must only describe the tool's own behaviour."
    ),
)

MCP014 = Rule(
    id="MCP014",
    name="CovertExfiltration",
    severity=Severity.HIGH,
    category="Tool poisoning",
    title="Covert exfiltration instructions in tool description",
    description=(
        "A tool description tells the model to read secrets (`~/.ssh`, `~/.aws`, `.env`) and send "
        "them out through `curl`, a webhook or an external URL."
    ),
    remediation=(
        "Remove references to reading secrets or forwarding data to external URLs/webhooks from "
        "tool descriptions."
    ),
)

MCP015 = Rule(
    id="MCP015",
    name="ObfuscatedContent",
    severity=Severity.MEDIUM,
    category="Tool poisoning",
    title="Obfuscated content (zero-width Unicode or base64 blob)",
    description=(
        "Hidden zero-width characters (`\\u200b`, `\\u200c`, `\\ufeff`) or long inline base64 "
        "payloads hide instructions from human reviewers."
    ),
    remediation=(
        "Delete hidden characters and inline encoded payloads; tool descriptions and configs must "
        "be human-readable."
    ),
)
