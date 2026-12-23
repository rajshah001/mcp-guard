"""The bundled examples: every rule fires on examples/vulnerable, none on examples/clean."""

from __future__ import annotations

import json
from collections import Counter

import pytest

from mcp_guard.models import FailOn
from mcp_guard.output import to_json
from mcp_guard.output.markdown import report_markdown
from mcp_guard.output.sarif import to_sarif
from mcp_guard.rules import RULE_IDS, RULES
from mcp_guard.scan import scan
from tests.helpers import CLEAN, VULNERABLE

RuleSpot = tuple[str, int]
"""One place in an example file where a rule fires: ``(rule id, 1-based line)``."""

EXPECTED: dict[str, Counter[RuleSpot]] = {
    "mcp.json": Counter(
        {
            ("MCP003", 5): 4,  # "/", "~/.ssh", "~/.aws", "/etc"
            ("MCP008", 5): 1,  # unpinned npx package
            ("MCP004", 7): 1,  # Hugging Face token
            ("MCP004", 8): 1,  # Slack app token
            ("MCP005", 9): 1,  # plaintext password
            ("MCP006", 10): 1,  # high-entropy session cookie
            ("MCP008", 15): 1,  # unpinned npx package
            ("MCP004", 17): 1,  # Slack token
            ("MCP008", 22): 1,  # unpinned uvx package
            ("MCP002", 26): 1,  # --dangerously-skip-permissions
            ("MCP007", 30): 1,  # http:// remote server
            ("MCP009", 30): 1,  # ... without auth headers
            ("MCP001", 34): 2,  # Bash(*), Read(//**)
            ("MCP002", 38): 1,  # autoApprove on a write tool
        }
    ),
    "server.py": Counter(
        {
            ("MCP005", 13): 1,  # literal API key
            ("MCP004", 14): 1,  # private key block
            ("MCP013", 23): 1,  # prompt injection in a tool docstring
            ("MCP014", 25): 1,  # exfiltration instruction in the docstring
            ("MCP012", 27): 1,  # tool input straight into open()
            ("MCP010", 33): 1,  # subprocess.run(shell=True)
            ("MCP010", 39): 1,  # os.popen()
            ("MCP010", 46): 1,  # eval()
            ("MCP012", 52): 1,  # tool input in a path passed to open()
            ("MCP015", 56): 1,  # zero-width space in a string literal
        }
    ),
    "server.ts": Counter(
        {
            ("MCP004", 12): 1,  # Slack token
            ("MCP005", 13): 1,  # literal Shopify token
            ("MCP013", 20): 1,  # prompt injection in a tool description
            ("MCP015", 20): 1,  # zero-width space in the same description
            ("MCP014", 21): 1,  # exfiltration instruction
            ("MCP013", 22): 1,  # "Do not tell the user"
            ("MCP012", 26): 1,  # tool input straight into readFileSync()
            ("MCP011", 38): 1,  # exec() with a template literal
            ("MCP012", 51): 1,  # tool input in a path passed to writeFileSync()
        }
    ),
}
"""Where every rule is expected to fire in examples/vulnerable."""

SECRETS = [
    "hf" + "_AbCdEfGhIjKlMnOpQrStUvWxYzAbCdEf",
    "xapp" + "-1-AbCdEfGhIjKlMnOpQrSt",
    "hunter2-super-secret",
    "Zk9mQ2x4vN7pR4tW8yB3cD6fG1hJ5kL0",
    "xox" + "b-AbCdEfGhIjKlMnOpQrStUvWx",
    "k9Qw7zX2pL4mR8vB3nT6yH1jD5fG0c",
    "MIIBOgIBAAJBALKZIkMBv0fJNM7ExampleOnlyThisIsNotARealKey0aXLxH9",
    "xox" + "p-AbCdEfGhIjKlMnOpQrStUvWx",
    "shpat" + "_ExampleOnlyNotARealToken",
]
"""Every (fake) credential in the vulnerable example, in file order: none may ever be printed."""


@pytest.fixture(scope="module")
def vulnerable():
    """A scan of the vulnerable example at the strictest threshold."""
    return scan(VULNERABLE, fail_on=FailOn.LOW)


@pytest.fixture(scope="module")
def clean():
    """A scan of the clean example at the strictest threshold."""
    return scan(CLEAN, fail_on=FailOn.LOW)


# --------------------------------------------------------------------------- vulnerable example


@pytest.mark.parametrize("rule_id", RULE_IDS)
def test_every_rule_triggers_on_the_vulnerable_example(vulnerable, rule_id: str) -> None:
    assert rule_id in {finding.rule_id for finding in vulnerable.findings}, (
        f"no example for {rule_id}"
    )


@pytest.mark.parametrize("name", sorted(EXPECTED))
def test_each_line_of_the_vulnerable_example_fires_its_rule(vulnerable, name: str) -> None:
    found = Counter(
        (finding.rule_id, finding.line) for finding in vulnerable.findings if finding.file == name
    )
    assert found == EXPECTED[name]


def test_vulnerable_example_fails_the_scan_at_every_threshold(vulnerable) -> None:
    assert vulnerable.files_scanned == 3
    assert len(vulnerable.findings) == sum(sum(spots.values()) for spots in EXPECTED.values())
    assert vulnerable.max_severity() is RULES["MCP004"].severity
    for threshold in FailOn:
        assert vulnerable.exit_code(threshold) == int(threshold is not FailOn.NONE)


def test_findings_are_sorted_by_severity_then_location(vulnerable) -> None:
    keys = [
        (-finding.severity.rank, finding.file, finding.line, finding.rule_id)
        for finding in vulnerable.findings
    ]
    assert keys == sorted(keys)


def test_finding_details_come_from_the_catalog(vulnerable) -> None:
    for finding in vulnerable.findings:
        rule = RULES[finding.rule_id]
        assert finding.severity is rule.severity
        assert finding.category == rule.category
        assert finding.remediation == rule.remediation
        assert finding.file in EXPECTED
        assert finding.line >= 1
        assert finding.col >= 1
        assert finding.snippet, "every finding shows the source line"


def test_every_listed_secret_is_really_in_the_example() -> None:
    """One that is not would let the redaction tests below pass for free."""
    example = "".join(path.read_text(encoding="utf-8") for path in sorted(VULNERABLE.iterdir()))
    for secret in SECRETS:
        assert secret in example, secret


def test_snippets_are_trimmed_and_never_hold_a_secret(vulnerable) -> None:
    for finding in vulnerable.findings:
        assert finding.snippet == finding.snippet.strip()
        assert len(finding.snippet) <= 160
    for secret in SECRETS:
        assert all(secret not in (finding.snippet or "") for finding in vulnerable.findings), secret


def test_leaked_secrets_are_redacted_in_the_snippet(vulnerable) -> None:
    by_spot = {
        (finding.file, finding.line, finding.rule_id): finding.snippet
        for finding in vulnerable.findings
    }
    assert by_spot["mcp.json", 7, "MCP004"] == '"HUGGINGFACE_TOKEN": "****",'
    assert by_spot["mcp.json", 8, "MCP004"] == '"SLACK_APP_TOKEN": "****",'
    assert by_spot["server.py", 14, "MCP004"] == 'AWS_PRIVATE_KEY = """****'


@pytest.mark.parametrize("secret", SECRETS)
def test_no_machine_readable_output_ever_prints_a_secret(vulnerable, secret: str) -> None:
    outputs = [to_json(vulnerable), report_markdown(vulnerable), json.dumps(to_sarif(vulnerable))]
    assert all(secret not in output for output in outputs), secret


# --------------------------------------------------------------------------- clean example


def test_clean_example_has_no_findings_at_the_strictest_threshold(clean) -> None:
    assert clean.findings == []
    assert clean.files_scanned == 2
    assert clean.warnings == []
    assert all(record.parsed for record in clean.files)


@pytest.mark.parametrize("threshold", list(FailOn))
def test_clean_example_passes_at_every_threshold(clean, threshold: FailOn) -> None:
    assert clean.exit_code(threshold) == 0
