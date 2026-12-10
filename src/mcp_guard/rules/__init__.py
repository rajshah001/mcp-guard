"""Built-in rule catalog.

The catalog is purely declarative; the implementations live in :mod:`mcp_guard.detectors`.
"""

from __future__ import annotations

from collections.abc import Mapping

from mcp_guard.models import Rule
from mcp_guard.rules.permissions import MCP001, MCP002, MCP003
from mcp_guard.rules.poisoning import MCP013, MCP014, MCP015
from mcp_guard.rules.secrets import MCP004, MCP005, MCP006
from mcp_guard.rules.sinks import MCP010, MCP011, MCP012
from mcp_guard.rules.transport import MCP007, MCP008, MCP009

_RULES = (
    MCP001,
    MCP002,
    MCP003,
    MCP004,
    MCP005,
    MCP006,
    MCP007,
    MCP008,
    MCP009,
    MCP010,
    MCP011,
    MCP012,
    MCP013,
    MCP014,
    MCP015,
)

RULES: Mapping[str, Rule] = {rule.id: rule for rule in _RULES}
"""All built-in rules keyed by rule id, in numeric order."""

RULE_IDS: tuple[str, ...] = tuple(RULES)
CATEGORIES: tuple[str, ...] = tuple(dict.fromkeys(rule.category for rule in _RULES))
"""Rule categories in catalog order."""


def get_rule(rule_id: str) -> Rule:
    """Return the rule with ``rule_id`` or raise ``KeyError``."""
    return RULES[rule_id]


def parse_rule_ids(value: str) -> list[str]:
    """Parse a comma-separated rule list (case-insensitive) and validate every id."""
    ids: list[str] = []
    for raw in value.split(","):
        wanted = raw.strip().upper()
        if not wanted:
            continue
        if wanted not in RULES:
            raise ValueError(
                f"unknown rule '{raw.strip()}' (valid: {', '.join(RULE_IDS)})"
            ) from None
        if wanted not in ids:
            ids.append(wanted)
    return ids


__all__ = ["CATEGORIES", "RULES", "RULE_IDS", "Rule", "get_rule", "parse_rule_ids"]
