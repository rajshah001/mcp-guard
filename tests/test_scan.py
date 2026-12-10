"""File discovery and the scan pipeline: what gets scanned, and what happens when things fail."""

from __future__ import annotations

import datetime
import os
from pathlib import Path

import pytest

from mcp_guard import __version__
from mcp_guard.models import FailOn
from mcp_guard.scan import classify, discover, scan
from mcp_guard.scan.scanner import MAX_FILE_BYTES
from tests.helpers import ROOT


def write(root: Path, relative: str, content: str = "x = 1\n") -> Path:
    """Create ``root / relative`` with ``content`` and return its path."""
    path = root / relative
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")
    return path


# --------------------------------------------------------------------------- discovery


def test_discover_lists_scannable_files_sorted_and_classified(tmp_path: Path) -> None:
    for name in (
        "b.yaml",
        "a.json",
        "c.yml",
        "d.toml",
        "e.py",
        "f.ts",
        "g.js",
        "h.tsx",
        "i.mjs",
        "j.pyi",
        "k.jsonc",
        "l.cts",
    ):
        write(tmp_path, name)
    assert [(target.rel, target.kind, target.fmt) for target in discover(tmp_path)] == [
        ("a.json", "config", "json"),
        ("b.yaml", "config", "yaml"),
        ("c.yml", "config", "yaml"),
        ("d.toml", "config", "toml"),
        ("e.py", "python", None),
        ("f.ts", "javascript", None),
        ("g.js", "javascript", None),
        ("h.tsx", "javascript", None),
        ("i.mjs", "javascript", None),
        ("j.pyi", "python", None),
        ("k.jsonc", "config", "json"),
        ("l.cts", "javascript", None),
    ]


def test_discover_walks_depth_first_with_siblings_in_name_order(tmp_path: Path) -> None:
    for name in ("z.json", "sub/x.py", "another/y.ts", "sub/deep/w.toml"):
        write(tmp_path, name)
    # The files of a directory come before those of its subdirectories.
    assert [target.rel for target in discover(tmp_path)] == [
        "z.json",
        "another/y.ts",
        "sub/x.py",
        "sub/deep/w.toml",
    ]


def test_discover_skips_ignored_directories_lock_files_and_unknown_types(tmp_path: Path) -> None:
    for name in (
        ".git/config.json",
        "node_modules/pkg/index.json",
        ".venv/lib/site.py",
        "__pycache__/x.py",
        "sub/package-lock.json",
        "sub/uv.lock",
        "sub/notes.txt",
        "sub/image.png",
        "sub/data.yaml",
    ):
        write(tmp_path, name)
    assert [target.rel for target in discover(tmp_path)] == ["sub/data.yaml"]


def test_discover_scans_a_single_file_even_with_an_unknown_suffix(tmp_path: Path) -> None:
    path = write(tmp_path, "notes.txt", "AWS_ACCESS_KEY_ID = AKIAIOSFODNN7EXAMPLE\n")
    targets = discover(path)
    assert [(target.path, target.kind) for target in targets] == [(path, "text")]
    report = scan(path)
    assert [finding.rule_id for finding in report.findings] == ["MCP004"]


def test_discover_honours_excludes(tmp_path: Path) -> None:
    for name in (
        "keep.py",
        "skip.test.ts",
        "fixtures/a.py",
        "generated/b.py",
        "deep/fixtures/c.py",
    ):
        write(tmp_path, name)

    def names(*excludes: str) -> list[str]:
        return [target.rel for target in discover(tmp_path, excludes)]

    assert names() == [
        "keep.py",
        "skip.test.ts",
        "deep/fixtures/c.py",
        "fixtures/a.py",
        "generated/b.py",
    ]
    assert names("*.test.ts") == [
        "keep.py",
        "deep/fixtures/c.py",
        "fixtures/a.py",
        "generated/b.py",
    ]
    assert names("fixtures/*") == [
        "keep.py",
        "skip.test.ts",
        "deep/fixtures/c.py",
        "generated/b.py",
    ]
    assert names("fixtures") == ["keep.py", "skip.test.ts", "generated/b.py"], (
        "a directory name excludes the tree"
    )


@pytest.mark.parametrize(
    ("name", "expected"),
    [
        ("mcp.json", ("config", "json")),
        ("settings.JSON", ("config", "json")),
        ("mcp.jsonc", ("config", "json")),
        ("settings.yaml", ("config", "yaml")),
        ("mcp.yml", ("config", "yaml")),
        ("pyproject.toml", ("config", "toml")),
        ("server.py", ("python", None)),
        ("types.pyi", ("python", None)),
        ("server.ts", ("javascript", None)),
        ("component.tsx", ("javascript", None)),
        ("app.mjs", ("javascript", None)),
        ("README.md", ("text", None)),
        ("Makefile", ("text", None)),
    ],
)
def test_classify(name: str, expected: tuple[str, str | None]) -> None:
    assert classify(name) == expected


def test_the_sensible_ignore_defaults_named_in_the_brief() -> None:
    for directory in (".git", "node_modules", ".venv", "__pycache__"):
        assert directory not in {target.rel for target in discover(ROOT)}


# --------------------------------------------------------------------------- scan


def test_scan_reports_findings_with_paths_relative_to_the_target(tmp_path: Path) -> None:
    write(tmp_path, "cfg/mcp.json", '{"permissions": {"allow": ["*"]}}')
    write(tmp_path, "src/server.py", "API_KEY = 'k9Qw7zX2pL4mR8vB3nT6yH1jD5fG0c'\n")
    report = scan(tmp_path)
    assert report.target == str(tmp_path)
    assert [(f.file, f.line, f.rule_id) for f in report.findings] == [
        ("cfg/mcp.json", 1, "MCP001"),
        ("src/server.py", 1, "MCP005"),
    ]
    assert [(record.path, record.kind, record.parsed) for record in report.files] == [
        ("cfg/mcp.json", "config", True),
        ("src/server.py", "python", True),
    ]
    assert report.files_scanned == 2
    assert report.exit_code() == 1


def test_scan_of_a_single_file(tmp_path: Path) -> None:
    path = write(tmp_path, "config.json", '{"permissions": {"allow": ["*"]}}')
    report = scan(path)
    assert report.files_scanned == 1
    assert [(finding.file, finding.rule_id) for finding in report.findings] == [
        (str(path), "MCP001")
    ]


def test_scan_of_an_empty_directory_is_clean(tmp_path: Path) -> None:
    report = scan(tmp_path)
    assert (report.files_scanned, report.findings, report.warnings, report.exit_code()) == (
        0,
        [],
        [],
        0,
    )


def test_rules_argument_restricts_the_run(tmp_path: Path) -> None:
    config_text = '{"permissions": {"allow": ["*"]}, "mcpServers": {"a": {"command": "npx", '
    write(tmp_path, "mcp.json", config_text + '"args": ["-y", "pkg"]}}}')
    report = scan(tmp_path, rules=["MCP008", "MCP001"])
    assert report.rule_ids == ["MCP001", "MCP008"], "enabled rules are listed in catalog order"
    assert sorted(finding.rule_id for finding in report.findings) == ["MCP001", "MCP008"]
    report = scan(tmp_path, rules=[])
    assert (report.rule_ids, report.findings) == ([], [])


def test_report_metadata(tmp_path: Path) -> None:
    report = scan(tmp_path, fail_on=FailOn.MEDIUM)
    assert report.tool == "mcp-guard"
    assert report.version == __version__
    assert report.fail_on is FailOn.MEDIUM
    assert datetime.datetime.fromisoformat(report.generated_at).utcoffset() == datetime.timedelta(0)
    assert report.target == str(tmp_path)


def test_a_leading_byte_order_mark_does_not_break_parsing(tmp_path: Path) -> None:
    (tmp_path / "mcp.json").write_bytes(b'\xef\xbb\xbf{"permissions": {"allow": ["*"]}}')
    report = scan(tmp_path)
    assert report.files[0].parsed
    assert [finding.rule_id for finding in report.findings] == ["MCP001"]


def test_an_unparsable_config_is_reported_and_still_gets_the_text_rules(tmp_path: Path) -> None:
    write(
        tmp_path, "broken.json", '{\n  "AWS_ACCESS_KEY_ID": "AKIAIOSFODNN7EXAMPLE",,\n  "x": ,\n}\n'
    )
    report = scan(tmp_path)
    record = report.files[0]
    assert record.parsed is False
    assert "invalid JSON" in record.detail
    assert [finding.rule_id for finding in report.findings] == ["MCP004"], (
        "MCP001 needs the parsed tree"
    )
    [warning] = report.warnings
    assert warning.startswith("broken.json: could not analyze as config (invalid JSON")
    assert warning.endswith("; only text-level rules were applied to it")


def test_python_with_a_syntax_error_still_gets_the_text_rules(tmp_path: Path) -> None:
    write(
        tmp_path,
        "broken.py",
        'API_KEY = "k9Qw7zX2pL4mR8vB3nT6yH1jD5fG0c"\nAWS = "AKIAIOSFODNN7EXAMPLE"\ndef broken(:\n',
    )
    report = scan(tmp_path)
    assert report.files[0].parsed is False
    assert [finding.rule_id for finding in report.findings] == ["MCP004"], (
        "MCP005 needs the syntax tree"
    )
    assert any("could not analyze as python" in warning for warning in report.warnings)


def test_binary_and_oversized_files_are_skipped_with_a_warning(tmp_path: Path) -> None:
    (tmp_path / "blob.py").write_bytes(b"\x00\x01\x02" + b"A" * 100)
    (tmp_path / "huge.py").write_text("x = 1  # " + "a" * MAX_FILE_BYTES + "\n")
    write(tmp_path, "small.py")
    report = scan(tmp_path)
    assert [record.path for record in report.files] == ["small.py"]
    assert report.files_scanned == 1
    assert sorted(report.warnings) == [
        "blob.py: skipped (binary file)",
        "huge.py: skipped (larger than 2 MB)",
    ]


@pytest.mark.skipif(os.name == "nt" or os.geteuid() == 0, reason="file permissions do not apply")
def test_an_unreadable_file_is_skipped_with_a_warning(tmp_path: Path) -> None:
    path = write(tmp_path, "secret.py", "API_KEY = 'hunter2-super-secret'\n")
    path.chmod(0)
    try:
        report = scan(tmp_path)
    finally:
        path.chmod(0o644)
    assert (report.files, report.findings, report.files_scanned) == ([], [], 0)
    assert [warning.rsplit(": ", 1)[0] for warning in report.warnings] == ["secret.py"]
    assert "skipped, cannot read file" in report.warnings[0]


def test_long_source_lines_are_truncated_in_snippets(tmp_path: Path) -> None:
    write(tmp_path, "server.py", "API_KEY = 'hunter2-super-secret'  # " + "x" * 300 + "\n")
    snippet = scan(tmp_path).findings[0].snippet
    assert snippet is not None
    assert snippet.endswith("...") and len(snippet) <= 160
    assert "hunter2-super-secret" not in snippet and "****" in snippet


def test_yaml_keys_that_are_not_strings_do_not_crash_the_scan(tmp_path: Path) -> None:
    """YAML 1.1 reads ``on:``, the trigger key of every GitHub Actions workflow, as ``True``."""
    write(
        tmp_path,
        ".github/workflows/ci.yml",
        """name: CI
on:
  push:
    branches: [main]
  pull_request:
jobs:
  test:
    strategy:
      matrix:
        python-version: ["3.11", "3.12"]
    steps:
      - run: echo "${{ matrix.python-version }}"
      - run: |
          first line
          second line
        env:
          DEBUG: yes
""",
    )
    write(tmp_path, "odd.yml", "2: npx\ntrue:\n  command: npx\n  args: [-y, pkg]\n~: null\n")
    report = scan(tmp_path)
    assert sorted((Path(record.path).name, record.parsed) for record in report.files) == [
        ("ci.yml", True),
        ("odd.yml", True),
    ]
    assert not [finding for finding in report.findings if finding.file.endswith("ci.yml")]
    # The unpinned runner below a boolean key is reported like any other.
    assert [(finding.rule_id, Path(finding.file).name) for finding in report.findings] == [
        ("MCP008", "odd.yml")
    ]
