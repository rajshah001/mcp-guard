"""MCP010-MCP012: dangerous execution sinks in MCP server code (category 4)."""

from __future__ import annotations

from mcp_guard.detectors import sinks
from tests.helpers import findings, javascript, on, python, spots

MCP010, MCP011, MCP012 = "MCP010", "MCP011", "MCP012"

# --------------------------------------------------------------------------- MCP010 (Python)


def test_mcp010_reports_every_shell_and_eval_sink() -> None:
    source = """import os, subprocess, subprocess as sp
import asyncio
from os import system
@mcp.tool()
def run(cmd: str) -> str:
    \"\"\"Run it.\"\"\"
    os.system(f"ls {cmd}")
    out = subprocess.run(cmd, shell=True, capture_output=True, text=True)
    sp.Popen("echo hi", shell=True)
    system("rm -rf /tmp/x")
    return str(eval(cmd))
exec("print(1)")
asyncio.create_subprocess_shell("ls")
subprocess.getoutput("ls")
subprocess.check_output(f"cat {name}", shell=True)
"""
    assert spots(sinks.python_command_injection, python(source)) == on(
        MCP010, 7, 8, 9, 10, 11, 12, 13, 14, 15
    )


def test_mcp010_leaves_argument_lists_and_unrelated_names_alone() -> None:
    source = """import os, subprocess, subprocess as sp
import ast
def run(cmd: str, path: str) -> str:
    subprocess.run(["ls", "-la", path])
    subprocess.run(["git", "status"], check=True)
    sp.call(["echo", "x"])
    sp.run(cmd, shell=False)
    sp.run(cmd, shell=use_shell)
    model.eval()
    return ast.literal_eval(cmd), evaluate(cmd), obj.exec_script(cmd)
"""
    assert spots(sinks.python_command_injection, python(source)) == []


def test_mcp010_names_the_tool_input_and_the_handler() -> None:
    source = """@mcp.tool()
def run(cmd: str) -> str:
    os.system(f"ls {cmd}")
    eval(cmd)
"""
    found = findings(sinks.python_command_injection, python(source))
    assert len(found) == 2
    for _, _, _, message in found:
        assert "tool input parameter(s) `cmd`" in message
        assert "inside tool handler `run`" in message


# --------------------------------------------------------------------------- MCP012 (Python)


def test_mcp012_python_reports_tool_input_reaching_file_operations() -> None:
    source = """import os
from pathlib import Path
mcp = FastMCP("x")
@mcp.tool()
def read_file(path: str) -> str:
    \"\"\"Read a file.\"\"\"
    with open(path) as f:
        return f.read()
@mcp.tool()
def read_join(name):
    return open(os.path.join(ROOT, name)).read()
@mcp.tool()
async def cat(p: str):
    return Path(p).read_text()
@mcp.tool()
def write(path, content):
    with open(f"{BASE}/{path}", "w") as fh:
        fh.write(content)
@mcp.tool()
def low(arguments: dict):
    return open(arguments["path"]).read()
@mcp.tool()
def remove(fp):
    os.remove(fp)
    Path(fp).unlink()
def helper(p):
    return open(p).read()
def plain(fp):
    return Path(fp).read_bytes()
mcp.add_tool(plain)
"""
    assert spots(sinks.python_path_traversal, python(source)) == on(
        MCP012, 7, 11, 14, 17, 21, 24, 25, 29
    )


def test_mcp012_python_accepts_containment_checks_and_fixed_paths() -> None:
    source = """import os
from pathlib import Path
@mcp.tool()
def safe_read(path: str):
    target = (ROOT / path).resolve()
    if not target.is_relative_to(ROOT):
        raise ValueError("outside root")
    return target.read_text()
@mcp.tool()
def checked(path: str):
    if ".." in path:
        raise ValueError
    return open(path).read()
@mcp.tool()
def inline(path: str):
    return open(os.path.abspath(path)).read()
@mcp.tool()
def config():
    return open(CONFIG_FILE).read()
@mcp.tool()
def write_content(path: str, content: str):
    Path(SAFE).write_text(content)
class Loader:
    def load(self, path):
        return open(path).read()
"""
    assert spots(sinks.python_path_traversal, python(source)) == []


# --------------------------------------------------------------------------- MCP011 (JS/TS)


def test_mcp011_reports_every_child_process_shell_sink() -> None:
    source = """import { exec, execSync as run } from "node:child_process";
import cp from "child_process";
import { execFile } from "node:child_process/promises";
const { spawn } = require("child_process");
const { execSync } = await import("node:child_process");
exec(`ls ${args.path}`);
run("cat " + file);
cp.exec(userCmd);
cp.default.execSync(cmd);
require("child_process").exec(cmd);
spawn(cmd, { shell: true });
cp.spawn(cmd, [], { shell: true });
execFile(cmd, { shell: true });
"""
    assert spots(sinks.js_command_injection, javascript(source)) == on(
        MCP011, 6, 7, 8, 9, 10, 11, 12, 13
    )


def test_mcp011_leaves_fixed_commands_and_argument_arrays_alone() -> None:
    source = """import cp from "child_process";
import { exec, execSync } from "node:child_process";
exec("npm install");
execSync("git status");
exec(`static template`);
exec("a" + "b");
cp.spawn("ls", ["-la", dir]);
cp.execFile("ls", [dir]);
db.exec(query);
model.eval(x);
function exec2(c) {}
class A { exec(x) {} }
spawn("ls", [], { shell: false });
"""
    assert spots(sinks.js_command_injection, javascript(source)) == []


def test_mcp011_names_the_import_alias() -> None:
    source = 'import { execSync as run } from "node:child_process";\nrun(cmd);\n'
    found = findings(sinks.js_command_injection, javascript(source))
    assert len(found) == 1
    assert "`execSync()` (imported as `run`)" in found[0][3]


# --------------------------------------------------------------------------- MCP012 (JS/TS)


def test_mcp012_js_reports_tool_input_reaching_file_operations() -> None:
    source = """import fs from "fs";
import { readFileSync, readFile } from "fs";
import path from "path";
import { Tool } from "mcp-framework";
server.registerTool("read_file", {}, async ({ path }) => ({ text: fs.readFileSync(path, "utf8") }));
server.tool("read", "d", {}, async (args) => readFileSync(path.join(ROOT, args.path), "utf8"));
server.tool("write", "d", {}, async ({ file, content }) => { await fs.promises.writeFile(file, content); });
server.addTool(new Tool({ name: "w", description: "d", parameters: z.object({ path: z.string() }), execute({ path }) { return fs.readFileSync(path); } }));
server.setRequestHandler(CallToolRequestSchema, async (request) => fs.readFileSync(request.params.arguments.path, "utf8"));
server.registerTool("t", {}, async ({ name }) => readFile(`${DIR}/${name}`, "utf8"));
server.registerTool("open", {}, async ({ p }) => fs.openSync(p, "r"));
"""
    assert spots(sinks.js_path_traversal, javascript(source)) == on(MCP012, 5, 6, 7, 8, 9, 10, 11)


def test_mcp012_js_accepts_containment_checks_and_fixed_paths() -> None:
    source = """import fs from "fs";
import { readFileSync } from "fs";
import path from "path";
server.registerTool("safe", {}, async ({ path }) => {
  const abs = path.resolve(ROOT, path);
  if (!abs.startsWith(ROOT)) throw new Error("outside root");
  return fs.readFileSync(abs, "utf8");
});
server.registerTool("inline", {}, async ({ path }) => fs.readFileSync(path.resolve(ROOT, path), "utf8"));
server.registerTool("const", {}, async () => fs.readFileSync("README.md", "utf8"));
server.registerTool("trusted", {}, async ({ name }) => fs.readFileSync(TRUSTED[name], "utf8"));
server.registerTool("notfs", {}, async ({ sql }) => db.open(sql));
readFileSync(args.path);
server.registerTool("nested", {}, async (args) => {
  const lines = fs.readFileSync(STATIC, "utf8").split("\\n").map((l) => l.trim());
  return lines.length;
});
"""
    assert spots(sinks.js_path_traversal, javascript(source)) == []


def test_mcp012_finds_a_read_nested_in_method_chains() -> None:
    source = """server.registerTool("nested", {}, async (args) => {
  const lines = fs.readFileSync(args.path, "utf8").split("\\n");
  return lines.length;
});
"""
    assert spots(sinks.js_path_traversal, javascript(source)) == on(MCP012, 2)
