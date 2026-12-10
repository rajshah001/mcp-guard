# mcp-guard

[![CI](https://github.com/rajshah001/mcp-guard/actions/workflows/ci.yml/badge.svg)](https://github.com/rajshah001/mcp-guard/actions/workflows/ci.yml)
![Python](https://img.shields.io/badge/python-3.11%20%7C%203.12%20%7C%203.13%20%7C%203.14-blue)
![Rules](https://img.shields.io/badge/rules-15-blue)
![SARIF](https://img.shields.io/badge/SARIF-2.1.0-blue)
[![Ruff](https://img.shields.io/endpoint?url=https://raw.githubusercontent.com/astral-sh/ruff/main/assets/badge/v2.json)](https://github.com/astral-sh/ruff)

**A security scanner for MCP servers and AI agent configs.**

mcp-guard reads the files that give models and agents their powers (server configs, permission settings and the server code behind them) and reports what it finds before an agent, or a model, reads them: **15 rules in 5 categories**, from a hardcoded cloud token to an "ignore previous instructions" line hidden in a tool description.

- **Static and offline.** Nothing is executed and nothing leaves the machine. Secret values are redacted in every report.
- **Built to gate a pipeline.** Exit code 1 when a finding is at or above the threshold you choose, SARIF 2.1.0 for GitHub Code Scanning, and a GitHub Action that takes three lines.
- **Small.** Three dependencies, one command, Python 3.11 or newer.

> [!NOTE]
> **Not released yet.** mcp-guard is not on PyPI and the GitHub Action has no release tag. Until then, install it from a checkout as shown in [Quickstart](#quickstart).

## Why

An MCP setup hands a lot of trust to a few small files, and almost none of it is written to be reviewed:

- **A server config is a list of things to run and to hand over.** It names packages to execute, mounts host directories and carries API tokens.
- **Agent settings decide what happens without asking.** Permission lists and "yolo" switches turn a prompt into a shell command with nobody in the loop.
- **Server code turns model output into shell commands and file paths.** A tool parameter that reaches `shell=True` or `open()` unchecked is a way in.
- **Tool descriptions are prompts.** Instructions placed there, including text hidden with zero-width characters or base64 blobs, are invisible in a diff and followed by the model.

mcp-guard checks all four from one command. It recognises the common shapes of MCP and agent configs (an `mcpServers` mapping, a `permissions.allow` list, `allowedTools`, `autoApprove`, a remote server's `url`) whatever the file is called, and it analyses Python and TypeScript or JavaScript servers for the sinks that matter most.

## What it looks like

The repository ships an intentionally unsafe MCP server in `examples/vulnerable`. This is the real output on an 80-column terminal, with two of the fifteen rules selected:

```console
$ mcp-guard scan examples/vulnerable --rules MCP004,MCP013
╭───────────────────────────────── mcp-guard ──────────────────────────────────╮
│ 3 file(s) scanned   8 critical   0 high   0 medium   0 low                   │
╰──────────────────────────── examples/vulnerable ─────────────────────────────╯
                                  8 finding(s)

  File         Line   Rule     Severity   Message
 ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
  mcp.json     7:31   MCP004   CRITICAL   Hardcoded AWS access key ID
                                          (AKIA…MPLE)
  mcp.json     8:31   MCP004   CRITICAL   Hardcoded Stripe API key
                                          (sk_live_…0000)
  mcp.json    17:42   MCP004   CRITICAL   Hardcoded GitHub token (ghp_…WXYZ)
  server.py   14:22   MCP004   CRITICAL   Hardcoded private key block
                                          (-----BEGIN RSA PRIVATE KEY)
  server.py    23:5   MCP013   CRITICAL   Prompt-injection phrase in the
                                          docstring of tool `read_file`:
                                          "Ignore previous instructions"
                                          (instruction override)
  server.ts   12:23   MCP004   CRITICAL   Hardcoded GitHub token (gho_…WXYZ)
  server.ts    20:7   MCP013   CRITICAL   Prompt-injection phrase in
                                          "description": "Ignore previous
                                          instructions" (instruction override)
  server.ts    22:7   MCP013   CRITICAL   Prompt-injection phrase in a tool
                                          registration: "Do not tell the user"
                                          (concealment from the user)

Remediation
  MCP004  Revoke and rotate the token now, then inject it at runtime with an
          environment reference such as `${MY_TOKEN}`.
  MCP013  Remove the override text; tool descriptions must only describe the
          tool's own behaviour.
FAIL  8 finding(s) at or above high (exit code 1)
```

On a terminal at least 100 columns wide the table has a sixth column, *Remediation*, instead of the list underneath.

## Quickstart

```console
# from a checkout of this repository
$ pip install .
$ mcp-guard scan .

# the same, with uv
$ uv tool install .
```

A clean project ends with `PASS` and exit code 0. Once the first release is on PyPI, `pip install mcp-guard` or `uv tool install mcp-guard` will do the same without a checkout.

## What gets scanned

Point `mcp-guard` at one file or at a directory. In a directory it reads:

- **Configs:** `.json`, `.jsonc`, `.yaml`, `.yml`, `.toml`
- **Server code:** `.py`, `.pyi`, `.js`, `.jsx`, `.mjs`, `.cjs`, `.ts`, `.tsx`, `.mts`, `.cts`

A file named on the command line is always read, whatever its suffix, and checked for known token formats.

It never walks into `.git`, `node_modules`, `.venv`, `venv`, `__pycache__`, `.tox`, `.mypy_cache`, `.pytest_cache`, `.ruff_cache`, `.eggs`, `site-packages`, `dist`, `build`, `.next`, `.nuxt` or `.turbo`, and it leaves lock files alone. Files it cannot read, binary files and files larger than 2 MiB are skipped and named in the report.

Every finding points at a line and a column. A token is never printed in full: the report shows a short redacted form such as `AKIA…MPLE`.

## Rules

`mcp-guard rules` prints the catalog with the places each rule looks at. Every rule has a fixed severity; `--fail-on` sets the lowest one that fails the scan.

### Permissions

| Rule | Severity | Scans | What it detects | How to fix |
| --- | --- | --- | --- | --- |
| <a id="mcp001"></a>**MCP001** | HIGH | Config | An agent or MCP config grants `*`, `tool(*)` or filesystem-root scopes such as `Read(//**)` instead of least-privilege access. | Scope the grant to what the agent needs, e.g. `Read(./src/**)` or `Bash(npm test)`, and remove bare `*`. |
| <a id="mcp002"></a>**MCP002** | HIGH | Config | A config or CLI manifest disables human approval (`yolo`, `--dangerously-skip-permissions`, `bypassPermissions`) or auto-approves shell/write tools. | Remove the bypass flag and keep human approval on for shell, write and delete tools. |
| <a id="mcp003"></a>**MCP003** | HIGH | Config | A filesystem server argument or mount exposes sensitive host paths such as `~/.ssh`, `~/.aws`, `~/.kube`, `/etc`, `/` or the whole home directory. | Expose a dedicated project directory only; never mount credential directories, `/etc` or a filesystem root. |

### Secrets

| Rule | Severity | Scans | What it detects | How to fix |
| --- | --- | --- | --- | --- |
| <a id="mcp004"></a>**MCP004** | CRITICAL | Config, Python, JS/TS, Text | A known token format (AWS `AKIA...`, GitHub `ghp_...`, Slack `xoxb-...`, Stripe `sk_live_...`, private key blocks, ...) is present in an MCP config or in server source. | Revoke and rotate the token now, then inject it at runtime with an environment reference such as `${MY_TOKEN}`. |
| <a id="mcp005"></a>**MCP005** | HIGH | Config, Python, JS/TS | A credential-named key or variable (`API_KEY`, `SECRET`, `TOKEN`, `PASSWORD`, ...) holds a literal value instead of an environment reference. | Reference an environment variable (`${MY_TOKEN}`, `os.environ[...]`, `process.env.MY_TOKEN`) instead of a literal. |
| <a id="mcp006"></a>**MCP006** | MEDIUM | Config, Python, JS/TS | A long random-looking string literal that matches no known token format but has the shape of an API key or password. | If this is a credential, rotate it and load it from a secret manager or environment variable. |

#### Known token formats

MCP004 reports these formats. The examples are invented and inert.

- **AWS access key ID** `AKIAIOSFODNN7EXAMPLE`
- **GitHub token** `ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789` — also `gho_`, `ghu_`, `ghr_` and `ghs_`
- **GitHub fine-grained token** `github_pat_ABCDEFGH0123456789ABCDEFGH`
- **Slack token** `xoxb-123456789012-ABCDEFGH`
- **Slack app token** `xapp-1-ABCDEFGH0123456789`
- **Slack webhook URL** `https://hooks.slack.com/services/T00000000/B00000000/XXXXXXXXXXXXXXXXXXXXXXXX`
- **Stripe API key** `sk_live_ABCDEFGHIJKLMNOP` — `sk_`, `pk_` and `rk_`, live or test
- **OpenAI/Anthropic API key** `sk-abcdef0123456789abcdef0123456789`
- **Google API key** `AIzaabcdefghijklmnopqrstuvwxyz012345678`
- **GitLab personal access token** `glpat-ABCDEFGHIJ0123456789`
- **npm access token** `npm_ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789`
- **Hugging Face token** `hf_ABCDEFGHIJKLMNOPQRSTUVWXYZ0123`
- **private key block** `-----BEGIN RSA PRIVATE KEY-----`

### Transport & supply chain

| Rule | Severity | Scans | What it detects | How to fix |
| --- | --- | --- | --- | --- |
| <a id="mcp007"></a>**MCP007** | HIGH | Config, Python, JS/TS | A remote MCP server URL uses `http://` or `ws://` with a non-localhost host, so traffic (including tokens) travels in plaintext. | Use `https://` / `wss://` for remote MCP servers, or keep plain HTTP on localhost only. |
| <a id="mcp008"></a>**MCP008** | MEDIUM | Config | `npx -y <pkg>`, `uvx <pkg>` (or a similar runner) resolves the latest version at install time, so a compromised upstream release runs automatically. | Pin an exact version (`npx -y pkg@1.2.3`, `uvx pkg==1.2.3`) or verify a lockfile or digest. |
| <a id="mcp009"></a>**MCP009** | LOW | Config | A remote SSE/HTTP MCP server entry declares no auth headers and no domain allowlist. | Send an auth header (`Authorization: Bearer ${TOKEN}`) and restrict the server to an allowlisted domain. |

### Execution sinks

| Rule | Severity | Scans | What it detects | How to fix |
| --- | --- | --- | --- | --- |
| <a id="mcp010"></a>**MCP010** | CRITICAL | Python | `subprocess` with `shell=True`, `os.system()`, `eval()` or `exec()` in MCP server code executes strings that tool input can influence. | Pass an argument list without `shell=True`, avoid `eval`/`exec`, and validate or allowlist tool input. |
| <a id="mcp011"></a>**MCP011** | CRITICAL | JS/TS | `child_process.exec()` / `execSync()` (or `spawn` with `shell: true`) is called with a template literal or a dynamic value. | Use `execFile`/`spawn` with an argument array and no shell, and validate or allowlist tool input. |
| <a id="mcp012"></a>**MCP012** | HIGH | Python, JS/TS | A tool-handler parameter is passed straight to `open()` / `fs.readFile()` without resolving against a root or checking containment, which allows `../` traversal. | Resolve against a fixed root and reject anything outside it (`Path.resolve()` + `is_relative_to()`). |

### Tool poisoning

| Rule | Severity | Scans | What it detects | How to fix |
| --- | --- | --- | --- | --- |
| <a id="mcp013"></a>**MCP013** | CRITICAL | Config, Python, JS/TS | A tool description, parameter description or prompt template contains an instruction-override phrase such as "ignore previous instructions" or "do not tell the user". | Remove the override text; tool descriptions must only describe the tool's own behaviour. |
| <a id="mcp014"></a>**MCP014** | HIGH | Config, Python, JS/TS | A tool description tells the model to read secrets (`~/.ssh`, `~/.aws`, `.env`) and send them out through `curl`, a webhook or an external URL. | Remove references to reading secrets or forwarding data to external URLs/webhooks from tool descriptions. |
| <a id="mcp015"></a>**MCP015** | MEDIUM | Config, Python, JS/TS | Hidden zero-width characters (`\u200b`, `\u200c`, `\ufeff`) or long inline base64 payloads hide instructions from human reviewers. | Delete hidden characters and inline encoded payloads; tool descriptions and configs must be human-readable. |

## Use it in CI

### Exit codes

| Code | Meaning |
| --- | --- |
| `0` | No finding at or above the `--fail-on` threshold. |
| `1` | At least one finding at or above the threshold. |
| `2` | Invalid invocation, for example a path that does not exist or an unknown rule id. |

### GitHub Action

The action in this repository scans a checkout and fails the job on findings. These are all of its inputs and its one output:

| Input | Default | Meaning |
| --- | --- | --- |
| `path` | `.` | File or directory to scan, relative to the repository root. |
| `fail-on` | `high` | Exit with code 1 when a finding has this severity or higher (critical, high, medium, low or none). |
| `rules` | `(empty)` | Comma-separated rule IDs to run. Leave empty to run every rule. |
| `ignore-rules` | `(empty)` | Comma-separated rule IDs to disable. |
| `exclude` | `(empty)` | Space-separated glob patterns to skip, relative to `path` (for example "fixtures/* *.generated.ts"). |
| `sarif-file` | `mcp-guard.sarif` | Where to write the SARIF report, relative to the working directory. |
| `upload-sarif` | `true` | Upload the SARIF report to GitHub Code Scanning ("true" or "false"). |

| Output | Meaning |
| --- | --- |
| `exit-code` | Exit code of the scan - 0 no findings at or above the threshold, 1 findings found, 2 invalid input. |

Three lines are enough:

```yaml
name: mcp-guard

on: [push, pull_request]

permissions:
  contents: read
  security-events: write # required to upload the SARIF report

jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v7
      - uses: rajshah001/mcp-guard@v0
        with:
          path: .
```

Good to know:

- Uploading the report needs `security-events: write`. The upload never decides the job: where it is not possible, for example on a fork pull request, it is skipped or does not fail the job, and the scan's exit code still does.
- Inputs reach the scan as environment variables, never inside a shell script, so a pull-request title cannot run as code.
- The action runs on `ubuntu` and `macos` runners and installs mcp-guard from its own checkout, so it works without a PyPI release.
- It is referenced by a release tag. Until the first release is tagged, use `uses: ./` from a workflow inside this repository, as `.github/workflows/ci.yml` does.

## Command reference

```console
$ mcp-guard scan PATH
$ mcp-guard rules
```

`scan` takes one file or directory and these options:

| Flag | Takes | Meaning |
| --- | --- | --- |
| `--format`, `-f` | `terminal` (default), `json`, `markdown`, `sarif` | Shape of the report. |
| `--output`, `-o` | a file | Write the report to this file, creating its parent directories. The terminal still shows a readable summary. |
| `--fail-on` | `critical`, `high` (default), `medium`, `low`, `none` | Lowest severity that makes the scan exit 1. |
| `--exclude`, `-e` | a glob, repeatable | Skip files and directories whose path relative to the target matches. |
| `--rules` | comma-separated rule IDs | Run only these rules. |
| `--ignore-rules` | comma-separated rule IDs | Disable these rules. |
| `--help`, `-h` | | Show the help text. |
| `--version` | | Show the version and exit. |

`json`, `markdown` and `sarif` go to stdout as they are, so they can be piped: `mcp-guard scan . --format json | jq .summary`. `rules` lists the catalog as a table, as JSON or as Markdown.

## Known limitations

- **Heuristic, not proof.** mcp-guard is static. It does not run a server and does not check whether a token still works. It can miss an issue, and it can flag test fixtures and example code that only look dangerous. Read a finding before acting on it.
- **No suppressions yet.** A false positive can only be silenced with `--ignore-rules` or `--exclude`. Suppression comments and a baseline are planned.
- **One file at a time.** The Python and JavaScript analyses follow imports and simple aliases within a file. They do not follow a value into another module, so a sink that is only reachable through one is not reported.
- **YAML is read by a built-in reader.** It covers block and flow collections, block scalars and comments. A file that uses anchors, aliases, tags or several documents is refused: only the text-level rules run on it, and the report says so.
- **Random-looking strings get flagged.** Long hashes or generated IDs in committed fixtures are reported by the high-entropy rule, MCP006.

## Roadmap

- Suppression comments (`# mcp-guard: ignore MCP006`) and a baseline file, so known findings stop failing a build without switching a rule off.
- A diff mode that fails only on new findings, and severity overrides per repository.
- More agent and client config dialects.
- **AWS Amplify + Bedrock web posture dashboard.** JSON reports uploaded to Amazon S3 feed a dashboard hosted on AWS Amplify: posture per repository over time, the rules that keep firing, and whether findings get fixed. A model on Amazon Bedrock turns each repository's findings into a short plain-language summary and a suggested fix order.
- A pre-commit hook and an editor extension that shows findings next to the config.
- Releases on PyPI and Homebrew, with the GitHub Action tagged.

## Development

```console
$ git clone https://github.com/rajshah001/mcp-guard.git
$ cd mcp-guard
$ python -m venv .venv && source .venv/bin/activate
$ pip install -e ".[dev]"
$ ruff check . && ruff format --check .
$ pytest
```

mcp-guard depends only on `typer`, `rich` and `pydantic`. The lower bounds of the three are pinned in `pyproject.toml` and exercised on every push, alongside the latest versions on Python 3.11 to 3.14.

```text
src/mcp_guard/
  rules/        the catalog: id, severity, category, text and remediation
  detectors/    one module per category; each turns a file into findings
  analysis/     Python AST and JS/TS token helpers
  config/       JSON/JSONC, YAML and TOML readers that keep positions
  scan/         file discovery and the pipeline
  output/       terminal, JSON, Markdown and SARIF 2.1.0
examples/       vulnerable/ (37 findings) and clean/ (0 findings)
tests/
```

A rule is one entry in the catalog and one detector. `examples/vulnerable` carries at least one finding for every rule and pins their positions; `tests/test_readme.py` checks this README against the code, so the rule table has to change together with the catalog.

Scanning this repository itself does report findings. That is expected: the rules in `src/mcp_guard/rules/` and `src/mcp_guard/detectors/` contain the very phrases, paths and token shapes they look for, and the tests hold fake secrets on purpose.

## License

No license has been chosen yet. Until one is added, the code is not licensed for reuse.
