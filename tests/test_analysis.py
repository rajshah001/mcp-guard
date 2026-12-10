"""Building blocks of the source analysis: JS/TS tokenizer, its helpers, Python AST helpers."""

from __future__ import annotations

import ast

import pytest

from mcp_guard.analysis import call_trail
from mcp_guard.analysis.js import (
    call_open,
    is_module_specifier,
    member_chain,
    module_bindings,
    value_key,
)
from mcp_guard.analysis.jstokens import IDENT, NUM, PUNCT, REGEX, STR, TMPL, tokenize
from mcp_guard.analysis.python import is_guard_call
from tests.helpers import javascript, python

# --------------------------------------------------------------------------- tokenizer


def test_tokens_carry_their_kind_decoded_value_and_position() -> None:
    source = 'const url = "http://x";\nlet re = /a+b/g;\nconst n = 1.5;\n'
    tokens = tokenize(source)
    assert [(token.kind, token.value) for token in tokens] == [
        (IDENT, "const"),
        (IDENT, "url"),
        (PUNCT, "="),
        (STR, "http://x"),
        (PUNCT, ";"),
        (IDENT, "let"),
        (IDENT, "re"),
        (PUNCT, "="),
        (REGEX, "/a+b/g"),
        (PUNCT, ";"),
        (IDENT, "const"),
        (IDENT, "n"),
        (PUNCT, "="),
        (NUM, "1.5"),
        (PUNCT, ";"),
    ]
    lines = source.split("\n")
    assert (tokens[3].line, tokens[3].col) == (1, lines[0].index('"http://x"'))
    assert (tokens[8].line, tokens[8].col) == (2, lines[1].index("/a+b/g"))
    assert (tokens[13].line, tokens[13].col) == (3, lines[2].index("1.5"))


def test_comments_and_whitespace_are_dropped() -> None:
    tokens = tokenize("const a = 1; // trailing\n/* multi\n   line */ const b = 2;\n")
    assert [token.value for token in tokens] == [
        "const",
        "a",
        "=",
        "1",
        ";",
        "const",
        "b",
        "=",
        "2",
        ";",
    ]
    assert tokens[5].line == 3, "the token after the block comment is on the third line"


def test_string_escapes_are_decoded() -> None:
    assert tokenize('"a\\tb\\u0041\\x42"')[0].value == "a\tbAB"
    assert tokenize("'single\\nquote'")[0].value == "single\nquote"


def test_template_literals_record_interpolation() -> None:
    plain = tokenize("`plain text`")[0]
    nested = tokenize("`a ${ `b ${c}` } d`")[0]
    assert (plain.kind, plain.interp) == (TMPL, False)
    assert (nested.kind, nested.interp, nested.value) == (TMPL, True, "a ${ `b ${c}` } d")


def test_division_is_not_read_as_a_regex() -> None:
    tokens = tokenize("const a = b / c / d;")
    assert [token.kind for token in tokens if token.value == "/"] == [PUNCT, PUNCT]


@pytest.mark.parametrize(
    "source",
    [
        "if (x) /re/.test(y)",
        "const r = /https?:\\/\\//;",
        "return /^a|b$/g;",
        "const { a } = x; /re/.exec(s);",
    ],
)
def test_regexes_are_single_tokens(source: str) -> None:
    kinds = [token.kind for token in tokenize(source)]
    assert kinds.count(REGEX) == 1, source


def test_closing_parenthesis_remembers_what_precedes_its_open() -> None:
    tokens = tokenize("if (x) run(); (a + b);")
    assert (tokens[3].value, tokens[3].head) == (")", "if")
    assert (tokens[6].value, tokens[6].head) == (")", "run")
    assert (tokens[-2].value, tokens[-2].head) == (")", ";"), (
        "the head is any token, not only a name"
    )


def test_typescript_syntax_is_tokenized() -> None:
    tokens = tokenize("let endpoint: string = 'x'; obj?.a ?? b; run<string>(x);")
    assert [token.value for token in tokens] == [
        "let",
        "endpoint",
        ":",
        "string",
        "=",
        "x",
        ";",
        "obj",
        "?.",
        "a",
        "??",
        "b",
        ";",
        "run",
        "<",
        "string",
        ">",
        "(",
        "x",
        ")",
        ";",
    ]


# --------------------------------------------------------------------------- JS helpers


def test_brackets_are_paired_both_ways() -> None:
    ctx = javascript("f(a, [b, {c: d}], g);")
    assert [(ctx.tokens[i].value, ctx.tokens[j].value) for i, j in ctx.pairs.items()] == [
        ("{", "}"),
        ("}", "{"),
        ("[", "]"),
        ("]", "["),
        ("(", ")"),
        (")", "("),
    ]
    opener = next(index for index, token in enumerate(ctx.tokens) if token.value == "(")
    assert ctx.tokens[ctx.close(opener)].value == ")"
    assert ctx.close(ctx.close(opener)) == opener
    assert ctx.close(0) is None, "the identifier f is not a bracket"


def test_call_open_finds_the_parenthesis_after_a_callee() -> None:
    ctx = javascript("run<string>(x); plain(y); value;")
    token_index = {token.value: index for index, token in enumerate(ctx.tokens)}
    for callee in ("run", "plain"):  # TypeScript type arguments are skipped
        opener = call_open(ctx.tokens, token_index[callee])
        assert opener is not None and ctx.tokens[opener].value == "("
    assert call_open(ctx.tokens, token_index["value"]) is None
    assert ctx.position(token_index["run"]) == (1, 1)


def test_member_chain_walks_back_to_the_root() -> None:
    ctx = javascript("require('child_process').exec(cmd); cp.spawn(ls);")
    index = {token.value: i for i, token in enumerate(ctx.tokens)}
    # A call expression is the root of `require("m").exec`: the chain is the leaf alone.
    root, chain, expression = member_chain(ctx.tokens, index["exec"])
    assert (ctx.tokens[root].value, chain, expression) == (")", ["exec"], True)
    root, chain, expression = member_chain(ctx.tokens, index["spawn"])
    assert (ctx.tokens[root].value, chain, expression) == ("cp", ["cp", "spawn"], False)


def test_module_bindings_cover_every_import_style() -> None:
    source = """import { exec, execSync as run } from "node:child_process";
import cp from "child_process";
import * as nodefs from "fs";
const { spawn } = require("child_process");
const { readFileSync: rf } = await import("node:fs");
import type { Tool } from "typed-only";
"""
    assert module_bindings(tokenize(source)) == {
        "exec": "node:child_process#exec",
        "run": "node:child_process#execSync",
        "cp": "child_process",
        "nodefs": "fs",
        "spawn": "child_process#spawn",
        "rf": "node:fs#readFileSync",
    }, "type-only imports bind nothing"


def test_value_key_names_what_a_string_literal_is_stored_under() -> None:
    source = 'const KEY = "x";\nprocess.env.TOKEN = "y";\nconst o = { apiKey: "z" };\n'
    source += (
        'const t = process.env.TOKEN || "w";\nconst u = c ? name : "v";\n'
        'let endpoint: string = "e";\nf("g");\n'
    )
    ctx = javascript(source)
    named = {
        token.value: value_key(ctx.tokens, index)
        for index, token in enumerate(ctx.tokens)
        if token.kind == STR
    }
    assert named == {
        "x": ("KEY", "assign"),
        "y": ("TOKEN", "assign"),
        "z": ("apiKey", "prop"),
        "w": ("TOKEN", "fallback"),
        "v": (None, None),  # a ternary branch is not a name
        "e": ("endpoint", "assign"),  # TypeScript annotation stepped over
        "g": (None, None),
    }


def test_module_specifiers_are_recognised() -> None:
    ctx = javascript(
        'import x from "mod"; const y = require("mod2"); const z = await import("mod3");'
    )
    specifiers = [
        token.value
        for index, token in enumerate(ctx.tokens)
        if token.kind == STR and is_module_specifier(ctx.tokens, index)
    ]
    assert specifiers == ["mod", "mod2", "mod3"]


def test_token_positions_are_one_based() -> None:
    ctx = javascript('const a = "x";\n  const b = "y";\n')
    assert [ctx.position(index) for index, token in enumerate(ctx.tokens) if token.kind == STR] == [
        (1, 11),
        (2, 13),
    ]
    assert ctx.rel == "server.ts" and ctx.text.startswith("const a")


# --------------------------------------------------------------------------- Python helpers


def test_call_trail_is_the_last_component() -> None:
    tree = ast.parse("os.path.join(a)\neval(b)\nfactory().run(c)\ncalls[0]()\n")
    callees = [node.func for node in ast.walk(tree) if isinstance(node, ast.Call)]
    # ``factory()`` is a call of its own; ``calls[0]()`` has no dotted name at all.
    assert sorted(call_trail(callee) or "" for callee in callees) == [
        "",
        "eval",
        "factory",
        "join",
        "run",
    ]


@pytest.mark.parametrize(
    "trail",
    [
        "resolve",
        "is_relative_to",
        "abspath",
        "validate_path",
        "resolve_inside_root",
        "assert_in_root",
        "safe_join",
        "ensure_within_root",
        "check",
        "_check_path",
        "sanitize_filename",
    ],
)
def test_guard_calls(trail: str) -> None:
    assert is_guard_call(trail), trail


@pytest.mark.parametrize("trail", ["join", "open", "read_text", "resolver", "checked", "", None])
def test_calls_that_are_not_guards(trail: str | None) -> None:
    assert not is_guard_call(trail), trail


PYTHON = """import subprocess as sp
from os import system
import os.path

mcp = FastMCP("x")

@mcp.tool()
def read_file(path: str, encoding: str = "utf-8") -> str:
    return sp.run([path]).stdout

async def plain(query: str):
    return system(query)

mcp.add_tool(plain)

@mcp.tool()
async def list_files(directory: str):
    return os.path.join(directory, "x")
"""


def test_handlers_are_decorated_or_registered_tools_with_their_parameters() -> None:
    ctx = python(PYTHON)
    assert [(handler.label, sorted(handler.params)) for handler in ctx.handlers] == [
        ("read_file", ["encoding", "path"]),
        ("plain", ["query"]),
        ("list_files", ["directory"]),
    ]


def test_dotted_resolves_import_aliases() -> None:
    ctx = python(PYTHON)
    calls = [node for node in ast.walk(ctx.tree) if isinstance(node, ast.Call)]
    dotted = sorted(filter(None, (ctx.dotted(call.func) for call in calls)))
    assert dotted == [
        "FastMCP",
        "mcp.add_tool",
        "mcp.tool",
        "mcp.tool",  # one call per @mcp.tool() decorator
        "os.path.join",
        "os.system",  # from os import system
        "subprocess.run",  # import subprocess as sp
    ]


def test_handler_for_and_params_in_scope() -> None:
    ctx = python(PYTHON)
    run_call = next(
        node
        for node in ast.walk(ctx.tree)
        if isinstance(node, ast.Call) and ctx.dotted(node.func) == "subprocess.run"
    )
    handler = ctx.handler_for(run_call)
    assert handler is not None and handler.label == "read_file"
    assert ctx.params_in_scope(run_call) == {"path", "encoding"}
    assert ctx.handler_for(ctx.tree.body[0]) is None, "module-level code belongs to no handler"
