"""Scan orchestration: discover files, build analysis contexts, run detectors."""

from __future__ import annotations

import json
from collections.abc import Iterable, Sequence
from pathlib import Path

from mcp_guard.analysis import build_js, parse_python
from mcp_guard.config import ConfigParseError, load_config
from mcp_guard.detectors import CONFIG, DETECTORS, JAVASCRIPT, PYTHON, TEXT, Detector
from mcp_guard.detectors.base import Draft
from mcp_guard.models import FailOn, FileRecord, Finding, ScanReport
from mcp_guard.rules import RULE_IDS, RULES
from mcp_guard.scan.discovery import Target, discover

MAX_FILE_BYTES = 2 * 1024 * 1024
"""Files larger than this are skipped (reported as a warning)."""
_SNIPPET_WIDTH = 160


def scan(
    target: Path,
    *,
    excludes: Sequence[str] = (),
    rules: Iterable[str] | None = None,
    fail_on: FailOn = FailOn.HIGH,
) -> ScanReport:
    """Scan a file or directory and return a report with findings sorted by severity.

    ``rules`` restricts the run to those rule ids (default: all built-in rules).
    """
    enabled = frozenset(rules) if rules is not None else frozenset(RULE_IDS)
    targets = discover(target, excludes)
    report = ScanReport(
        target=str(target),
        files_scanned=len(targets),
        fail_on=fail_on,
        rule_ids=[rule_id for rule_id in RULE_IDS if rule_id in enabled],
    )
    for item in targets:
        _scan_file(item, report, enabled)
    report.findings = report.sorted_findings()
    return report


def _scan_file(item: Target, report: ScanReport, enabled: frozenset[str]) -> None:
    try:
        raw = item.path.read_bytes()
    except OSError as exc:
        report.files_scanned -= 1
        report.warnings.append(f"{item.rel}: skipped, cannot read file ({exc.strerror or exc})")
        return
    if b"\x00" in raw[:8192] or len(raw) > MAX_FILE_BYTES:
        report.files_scanned -= 1
        limit = MAX_FILE_BYTES // (1024 * 1024)
        reason = "binary file" if b"\x00" in raw[:8192] else f"larger than {limit} MB"
        report.warnings.append(f"{item.rel}: skipped ({reason})")
        return
    text = raw.decode("utf-8-sig", errors="replace")
    record = FileRecord(path=item.rel, kind=item.kind, size=len(raw))
    report.files.append(record)

    contexts: dict[str, object | Exception] = {}
    reported: set[str] = set()
    drafts: list[Draft] = []
    secrets: set[str] = set()
    for detector in DETECTORS[item.kind]:
        context = _context(detector, item, text, contexts)
        if isinstance(context, Exception):
            record.parsed = False
            record.detail = str(context)
            if detector.needs not in reported:  # once per file and analysis, not per detector
                reported.add(detector.needs)
                report.warnings.append(
                    f"{item.rel}: could not analyze as {detector.needs} ({context}); "
                    "only text-level rules were applied to it"
                )
            continue
        for draft in detector.run(context):
            if draft.rule_id in enabled:
                drafts.append(draft)
                if draft.secret:
                    secrets.add(draft.secret)
    seen: set[tuple[str, int, int, str]] = set()
    lines = text.splitlines()
    for draft in drafts:
        key = (draft.rule_id, draft.line, draft.col, draft.message)
        if key in seen:
            continue
        seen.add(key)
        rule = RULES[draft.rule_id]
        report.findings.append(
            Finding(
                rule_id=rule.id,
                severity=rule.severity,
                category=rule.category,
                message=draft.message,
                file=item.rel,
                line=draft.line,
                col=draft.col,
                snippet=_snippet(lines, draft.line, secrets),
                remediation=rule.remediation,
            )
        )


def _context(
    detector: Detector, item: Target, text: str, cache: dict[str, object | Exception]
) -> object:
    """Build (once per file) the analysis context a detector needs."""
    if detector.needs in cache:
        return cache[detector.needs]
    try:
        if detector.needs == TEXT:
            context: object = text
        elif detector.needs == CONFIG:
            context = load_config(item.path, item.rel, text, item.fmt or "json")
        elif detector.needs == PYTHON:
            context = parse_python(item.path, item.rel, text)
        elif detector.needs == JAVASCRIPT:
            context = build_js(item.path, item.rel, text)
        else:
            raise ValueError(f"unknown analysis context: {detector.needs}")
    except (ConfigParseError, SyntaxError) as exc:
        context = exc
    cache[detector.needs] = context
    return context


def _snippet(lines: list[str], line: int, secrets: set[str]) -> str | None:
    """Trimmed source line with every detected secret replaced by ``****``."""
    if line < 1 or line > len(lines):
        return None
    snippet = lines[line - 1].strip()
    if len(snippet) > _SNIPPET_WIDTH:
        snippet = snippet[: _SNIPPET_WIDTH - 3] + "..."
    if any(len(secret) < 6 for secret in secrets):
        return "[redacted]"  # too short to replace safely without mangling the line
    for secret in sorted(secrets, key=len, reverse=True):
        # Config files may store the value with JSON escapes; redact both forms.
        for form in {secret, json.dumps(secret, ensure_ascii=False)[1:-1]}:
            snippet = snippet.replace(form, "****")
    return snippet
