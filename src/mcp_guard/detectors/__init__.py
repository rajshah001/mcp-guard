"""Detector registry: which detectors run for which kind of input.

A detector declares the analysis context it needs (``text``, ``config``,
``python`` or ``javascript``) and the rules it can report. The scanner builds
each context at most once per file and skips only the detectors whose context
failed to build, so an unparsable config still gets the raw-text rules.
"""

from __future__ import annotations

from collections.abc import Callable, Iterable
from dataclasses import dataclass
from typing import Any

from mcp_guard.detectors import permissions, poisoning, secrets, sinks, text, transport
from mcp_guard.detectors.base import Draft

TEXT, CONFIG, PYTHON, JAVASCRIPT = "text", "config", "python", "javascript"


@dataclass(frozen=True)
class Detector:
    """One detector: the context it needs, its rules and the function to call."""

    needs: str
    rules: frozenset[str]
    run: Callable[[Any], Iterable[Draft]]


def _layer(
    needs: str, rules: str, *functions: Callable[..., Iterable[Draft]]
) -> tuple[Detector, ...]:
    return tuple(Detector(needs, frozenset(rules.split()), function) for function in functions)


DETECTORS: dict[str, tuple[Detector, ...]] = {
    TEXT: _layer(TEXT, "MCP004", text.known_tokens_in_text),
    CONFIG: (
        *_layer(TEXT, "MCP004 MCP015", text.known_tokens_in_text, text.zero_width_in_text),
        *_layer(
            CONFIG,
            "MCP001 MCP002 MCP003",
            permissions.wildcard_permissions,
            permissions.autonomous_execution,
            permissions.sensitive_paths,
        ),
        *_layer(
            CONFIG,
            "MCP007 MCP008 MCP009",
            transport.insecure_transport_in_config,
            transport.unpinned_runners,
            transport.unauthenticated_servers,
        ),
        *_layer(CONFIG, "MCP005 MCP006 MCP015", secrets.secrets_in_config),
        *_layer(CONFIG, "MCP013 MCP014 MCP015", poisoning.poisoning_in_config),
    ),
    PYTHON: (
        *_layer(TEXT, "MCP004", text.known_tokens_in_text),
        *_layer(PYTHON, "MCP005 MCP006 MCP015", secrets.secrets_in_python),
        *_layer(PYTHON, "MCP007", transport.insecure_transport_in_python),
        *_layer(
            PYTHON, "MCP010 MCP012", sinks.python_command_injection, sinks.python_path_traversal
        ),
        *_layer(PYTHON, "MCP013 MCP014 MCP015", poisoning.poisoning_in_python),
    ),
    JAVASCRIPT: (
        *_layer(TEXT, "MCP004", text.known_tokens_in_text),
        *_layer(JAVASCRIPT, "MCP005 MCP006 MCP015", secrets.secrets_in_js),
        *_layer(JAVASCRIPT, "MCP007", transport.insecure_transport_in_js),
        *_layer(JAVASCRIPT, "MCP011 MCP012", sinks.js_command_injection, sinks.js_path_traversal),
        *_layer(JAVASCRIPT, "MCP013 MCP014 MCP015", poisoning.poisoning_in_js),
    ),
}
"""Detectors per input kind, in execution order."""


def rule_coverage(rule_id: str) -> tuple[str, ...]:
    """Input kinds a rule applies to, e.g. ``("config", "python", "javascript")``."""
    return tuple(
        kind
        for kind in (CONFIG, PYTHON, JAVASCRIPT, TEXT)
        if any(rule_id in detector.rules for detector in DETECTORS[kind])
    )
