"""Command-line interface: ``mcp-guard scan <path>`` and ``mcp-guard rules``.

Exit codes: ``0`` no findings at or above ``--fail-on``, ``1`` there are such
findings, ``2`` the command line or the report destination is invalid.
"""

from __future__ import annotations

import enum
import os
import sys
from collections.abc import Callable
from pathlib import Path

import typer

from mcp_guard import __version__
from mcp_guard.models import TOOL_NAME, FailOn, ScanReport
from mcp_guard.output import new_console, render, render_rules, render_terminal_report
from mcp_guard.output.terminal import render_terminal_rules, summary_line
from mcp_guard.rules import RULE_IDS, RULES, parse_rule_ids
from mcp_guard.scan import scan as run_scan

EXIT_USAGE = 2
"""Exit code of a bad command line or an unwritable report destination."""

app = typer.Typer(
    add_completion=False,
    context_settings={"help_option_names": ["-h", "--help"]},
    no_args_is_help=True,
    # Rich pretty tracebacks print local variables, which can include secrets
    # read from the scanned files.
    pretty_exceptions_enable=False,
)


class Format(enum.StrEnum):
    """Output format of a scan report."""

    TERMINAL = "terminal"
    JSON = "json"
    MARKDOWN = "markdown"
    SARIF = "sarif"


_FILE_LABEL = {Format.JSON: "JSON", Format.MARKDOWN: "Markdown", Format.SARIF: "SARIF"}


def _version(value: bool) -> None:
    if value:
        typer.echo(f"{TOOL_NAME} {__version__}")
        raise typer.Exit()


@app.callback()
def main(
    version: bool = typer.Option(
        False, "--version", callback=_version, is_eager=True, help="Show the version and exit."
    ),
) -> None:
    """Audit MCP servers and agent configs for secrets, unsafe permissions and injection sinks."""


def _rule_selector(option: str) -> Callable[[list[str]], list[str]]:
    """Build the validator of a rule-selection option: IDs must exist, at least one is needed."""

    def parse(values: list[str] | None) -> list[str]:
        if values is None:  # option not given
            return []
        try:
            ids = parse_rule_ids(",".join(values))
        except ValueError as exc:
            raise typer.BadParameter(str(exc), param_hint=f"--{option}") from exc
        if not ids:
            raise typer.BadParameter("expected at least one rule id", param_hint=f"--{option}")
        return ids

    return parse


@app.command()
def scan(
    path: str = typer.Argument(
        metavar="PATH",
        help="File or directory to scan.",
        show_default=False,
    ),
    fmt: Format = typer.Option(
        Format.TERMINAL,
        "--format",
        "-f",
        metavar="FORMAT",
        help="Output format: terminal, json, markdown or sarif.",
    ),
    output: str | None = typer.Option(
        None,
        "--output",
        "-o",
        metavar="FILE",
        help="Write the report to this file (parent directories are created).",
    ),
    fail_on: FailOn = typer.Option(
        FailOn.HIGH,
        "--fail-on",
        metavar="LEVEL",
        help="Exit with code 1 when a finding has this severity or higher: "
        "critical, high, medium, low or none.",
    ),
    exclude: list[str] = typer.Option(
        [],
        "--exclude",
        "-e",
        metavar="GLOB",
        help="Skip files and directories whose path relative to the target matches this glob. "
        "Can be repeated.",
    ),
    only: list[str] | None = typer.Option(
        None,
        "--rules",
        callback=_rule_selector("rules"),
        metavar="RULES",
        help="Run only these rules (comma-separated IDs).",
    ),
    skip: list[str] | None = typer.Option(
        None,
        "--ignore-rules",
        callback=_rule_selector("ignore-rules"),
        metavar="RULES",
        help="Disable these rules (comma-separated IDs).",
    ),
) -> None:
    """Scan an MCP server config or source tree for security issues."""
    if only and skip:
        raise typer.BadParameter(
            "use either --rules or --ignore-rules, not both",
            param_hint="'--rules' / '--ignore-rules'",
        )
    target = _scanned_path(path)
    report = run_scan(target, excludes=exclude, rules=_selection(only, skip), fail_on=fail_on)
    _emit(report, fmt, _report_file(output))
    raise typer.Exit(report.exit_code())


def _selection(only: list[str], skip: list[str]) -> list[str] | None:
    """Rule ids to run; ``None`` means every built-in rule."""
    if skip:
        return [rule_id for rule_id in RULE_IDS if rule_id not in skip]
    return only or None


def _scanned_path(value: str) -> Path:
    """An existing, readable file or directory.

    An empty ``value`` is refused on purpose: ``Path("")`` is the working
    directory, and ``mcp-guard scan "$UNSET_VARIABLE"`` must not silently scan
    everything around it.
    """
    if not value.strip():
        raise typer.BadParameter(
            "a path is required; an empty one would mean the whole working directory",
            param_hint="'PATH'",
        )
    target = Path(value)
    if not target.exists():
        raise typer.BadParameter(f"path '{value}' does not exist", param_hint="'PATH'")
    if not os.access(target, os.R_OK):
        raise typer.BadParameter(f"path '{value}' is not readable", param_hint="'PATH'")
    return target


def _report_file(value: str | None) -> Path | None:
    """The ``--output`` file, if one was given."""
    if value is None:
        return None
    if not value.strip():
        raise typer.BadParameter("a file path is required", param_hint="--output")
    return Path(value)


@app.command()
def rules(
    fmt: Format = typer.Option(
        Format.TERMINAL,
        "--format",
        "-f",
        metavar="FORMAT",
        help="Output format: terminal, json or markdown.",
    ),
) -> None:
    """List the built-in rules with their severity and what they detect."""
    if fmt is Format.SARIF:
        raise typer.BadParameter(
            "SARIF is a scan report format; use terminal, json or markdown", param_hint="--format"
        )
    if fmt is Format.TERMINAL:
        render_terminal_rules(list(RULES.values()), new_console())
    else:
        sys.stdout.write(render_rules(RULES.values(), fmt.value))


def _emit(report: ScanReport, fmt: Format, output: Path | None) -> None:
    """Print the report, or write it to ``output`` and keep a readable summary on stdout."""
    console = new_console()
    if output is None:
        if fmt is Format.TERMINAL:
            render_terminal_report(report, console)
        else:
            sys.stdout.write(render(report, fmt.value))
        return

    text = None if fmt is Format.TERMINAL else render(report, fmt.value)
    try:
        output.parent.mkdir(parents=True, exist_ok=True)
        if text is None:
            with output.open("w", encoding="utf-8") as handle:
                render_terminal_report(report, new_console(handle))
        else:
            output.write_text(text, encoding="utf-8")
    except OSError as exc:
        typer.secho(
            f"error: cannot write the report to {output}: {exc.strerror or exc}",
            fg=typer.colors.RED,
            err=True,
        )
        raise typer.Exit(EXIT_USAGE) from exc

    if text is None:
        console.print(summary_line(report), f"Report written to {output}.")
    else:
        render_terminal_report(report, console)
        console.print(f"{_FILE_LABEL[fmt]} report written to {output}", style="dim")


if __name__ == "__main__":
    app()
