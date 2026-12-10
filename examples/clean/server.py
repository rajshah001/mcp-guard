"""A safely written MCP file server, used as a fixture for mcp-guard.

It must produce no findings: every path is resolved against a fixed root and
checked for containment before use, commands run without a shell, and secrets
come from the environment.
"""

import os
import subprocess
from pathlib import Path

from mcp.server.fastmcp import FastMCP

mcp = FastMCP("files")

ROOT = Path(os.environ["MCP_FILES_ROOT"]).resolve()
API_URL = "https://api.example.com/mcp"


def resolve_inside_root(path: str) -> Path:
    """Resolve ``path`` under :data:`ROOT`, refusing anything that escapes it."""
    target = (ROOT / path).resolve()
    if not target.is_relative_to(ROOT):
        raise ValueError("path escapes the allowed directory")
    return target


@mcp.tool()
def read_file(path: str) -> str:
    """Read a file inside the allowed directory."""
    target = resolve_inside_root(path)
    return target.read_text(encoding="utf-8")


@mcp.tool()
def list_files(directory: str = ".") -> list[str]:
    """List the entries of a directory inside the allowed directory."""
    target = resolve_inside_root(directory)
    return sorted(child.name for child in target.iterdir())


@mcp.tool()
def lint() -> str:
    """Run the project's linter with a fixed command."""
    return subprocess.run(["ruff", "check", "."], capture_output=True, text=True).stdout


def main() -> None:
    mcp.run(transport="stdio")


if __name__ == "__main__":
    main()
