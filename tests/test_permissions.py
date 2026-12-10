"""MCP001-MCP003: overbroad / wildcard permissions (category 1)."""

from __future__ import annotations

import pytest

from mcp_guard.detectors import permissions
from tests.helpers import config, finding_at, findings

MCP001, MCP002, MCP003 = "MCP001", "MCP002", "MCP003"

# --------------------------------------------------------------------------- MCP001


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        ("*", "*"),
        (" * ", "*"),
        ("Bash(*)", "*"),
        ("command(*)", "*"),
        ("read_file(*)", "*"),
        ("write_file(*)", "*"),
        ("mcp(*)", "*"),
        ("allow(*)", "*"),
        ("read_file(/)", "/"),
        ("Read(//**)", "//**"),
        ("Read(//)", "//"),
        ("Edit(~/**)", "~/**"),
        ("WebFetch(*)", "*"),
        ("Bash(npm test)", None),
        ("Bash(ls:*)", None),
        ("Read(./src/**)", None),
        ("mcp__github", None),
        ("Read", None),
        ("", None),
        ("(*)", None),
        ("Bash()", None),
    ],
)
def test_wildcard_permission_reads_the_unrestricted_scope(value: str, expected: str | None) -> None:
    assert permissions.wildcard_permission(value) == expected


WILDCARD_CONFIG = """{
  "permissions": {"allow": ["Bash(*)", "Read(//**)", "Bash(npm test)"]},
  "permissionsRules": {"mcp(*)": true},
  "tools": {"*": {"access": "read"}},
  "mcpServers": {"fs": {"args": ["~", "*", "-y"]}}
}"""


def test_mcp001_reports_every_unrestricted_grant() -> None:
    found = findings(permissions.wildcard_permissions, config(WILDCARD_CONFIG))
    assert found == sorted(
        [
            finding_at(
                WILDCARD_CONFIG,
                MCP001,
                2,
                "Bash(*)",
                'Permission "Bash(*)" grants unrestricted access (scope "*")',
            ),
            finding_at(
                WILDCARD_CONFIG,
                MCP001,
                2,
                "Read(//**)",
                'Permission "Read(//**)" grants unrestricted access (scope "//**")',
            ),
            finding_at(
                WILDCARD_CONFIG,
                MCP001,
                3,
                "mcp(*)",
                'Permission "mcp(*)" grants unrestricted access (scope "*")',
            ),
            finding_at(
                WILDCARD_CONFIG,
                MCP001,
                4,
                "*",
                'Permission "*" grants unrestricted access (scope "*")',
            ),
        ]
    )


SCOPED_CONFIG = """{
  "permissions": {"allow": ["Read(./src/**)", "Bash(npm run lint)", "mcp__github"],
                  "deny": ["Bash(*)", "*"]},
  "description": "Supports glob patterns like * for all files"
}"""


def test_mcp001_leaves_scoped_grants_deny_lists_and_prose_alone() -> None:
    assert findings(permissions.wildcard_permissions, config(SCOPED_CONFIG)) == []


def test_mcp001_reads_yaml() -> None:
    text = 'permissions:\n  allow:\n    - "Bash(*)"\n    - Read(~/**)\n'
    found = findings(permissions.wildcard_permissions, config(text, "yaml"))
    assert found == sorted(
        [
            finding_at(
                text,
                MCP001,
                3,
                "Bash(*)",
                'Permission "Bash(*)" grants unrestricted access (scope "*")',
            ),
            finding_at(
                text,
                MCP001,
                4,
                "Read(~/**)",
                'Permission "Read(~/**)" grants unrestricted access (scope "~/**")',
            ),
        ]
    )


# --------------------------------------------------------------------------- MCP002


@pytest.mark.parametrize(
    ("name", "expected"),
    [
        ("write_file", True),
        ("Bash", True),
        ("editDocument", True),
        ("rm_tree", True),
        ("read_file", False),
    ],
)
def test_dangerous_tool_names(name: str, expected: bool) -> None:
    assert permissions.dangerous_tool(name) is expected


YOLO_CONFIG = """{
  "permissionMode": "yolo",
  "permissions": {"defaultMode": "bypassPermissions"},
  "approval_policy": "never",
  "sandbox_mode": "danger-full-access",
  "mcpServers": {
    "claude": {"command": "claude", "args": ["mcp", "serve", "--dangerously-skip-permissions"]},
    "all": {"autoApprove": true},
    "writer": {"autoApprove": ["write_file", "read_file", "*"]},
    "runner": {"command": "codex --yolo mcp serve"}
  },
  "tools": {"write_file": {"autoApprove": true}},
  "actions": {"autoApprove": {"writeFiles": true, "executeCommands": true, "readFiles": true}}
}"""

YOLO_EXPECTATIONS = [
    finding_at(
        YOLO_CONFIG,
        MCP002,
        2,
        "yolo",
        'Autonomous execution enabled: "permissionMode" is set to "yolo"',
    ),
    finding_at(
        YOLO_CONFIG,
        MCP002,
        3,
        "bypassPermissions",
        'Autonomous execution enabled: "defaultMode" is set to "bypassPermissions"',
    ),
    finding_at(
        YOLO_CONFIG,
        MCP002,
        4,
        "never",
        'Autonomous execution enabled: "approval_policy" is set to "never"',
    ),
    finding_at(
        YOLO_CONFIG,
        MCP002,
        5,
        "danger-full-access",
        'Autonomous execution enabled: "sandbox_mode" is set to "danger-full-access"',
    ),
    finding_at(
        YOLO_CONFIG,
        MCP002,
        7,
        "--dangerously",
        'Unrestricted execution flag "--dangerously-skip-permissions" in an MCP server command',
    ),
    finding_at(
        YOLO_CONFIG,
        MCP002,
        8,
        "true",
        '"autoApprove" turns off confirmation for every tool of "all"',
    ),
    finding_at(
        YOLO_CONFIG,
        MCP002,
        9,
        "write_file",
        '"autoApprove" auto-approves shell/write tool(s) "*", "write_file" of "writer"',
    ),
    finding_at(
        YOLO_CONFIG,
        MCP002,
        10,
        "--yolo",
        'Unrestricted execution flag "--yolo" in an MCP server command',
    ),
    finding_at(
        YOLO_CONFIG, MCP002, 12, "true", '"autoApprove" auto-approves shell/write tool "write_file"'
    ),
    finding_at(
        YOLO_CONFIG,
        MCP002,
        13,
        "true",
        '"autoApprove" auto-approves shell/write tool(s) "executeCommands", "writeFiles"',
    ),
]


def test_mcp002_reports_every_autonomous_execution_switch() -> None:
    assert findings(permissions.autonomous_execution, config(YOLO_CONFIG)) == sorted(
        YOLO_EXPECTATIONS
    )


APPROVED_CONFIG = """{
  "permissionMode": "default",
  "permissions": {"defaultMode": "acceptEdits", "approvalPolicy": "on-request",
                  "allow": ["Bash(npm test)"]},
  "sandbox_mode": "workspace-write",
  "mcpServers": {"fs": {"command": "npx", "args": ["-y", "@scope/pkg@1.2.3"]}},
  "tools": {"read_file": {"autoApprove": true}},
  "theme": "yolo", "token_endpoint": "never"
}"""


def test_mcp002_leaves_supervised_settings_alone() -> None:
    assert findings(permissions.autonomous_execution, config(APPROVED_CONFIG)) == []


def test_mcp002_reads_yaml() -> None:
    text = "mode: YOLO\nagent:\n  approvalPolicy: never\n"
    found = findings(permissions.autonomous_execution, config(text, "yaml"))
    assert found == [
        finding_at(
            text, MCP002, 1, "YOLO", 'Autonomous execution enabled: "mode" is set to "YOLO"'
        ),
        finding_at(
            text,
            MCP002,
            3,
            "never",
            'Autonomous execution enabled: "approvalPolicy" is set to "never"',
        ),
    ]


# --------------------------------------------------------------------------- MCP003


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        ("~/.ssh", "~/.ssh"),
        ("~/.ssh/id_rsa", "~/.ssh"),
        ("~/.aws", "~/.aws"),
        ("~/.aws/credentials", "~/.aws"),
        ("~/.kube/config", "~/.kube"),
        ("/etc", "/etc"),
        ("/etc/nginx/nginx.conf", "/etc/nginx/nginx.conf"),
        ("/", "/"),
        ("~", "~"),
        ("~/", "~"),
        ("/home/alice", "/home/alice"),
        ("/Users/raj", "/Users/raj"),
        ("/root", "/root"),
        ("/root/x", "/root/x"),
        ("/var/run/docker.sock", "/var/run/docker.sock"),
        ("$HOME/.ssh", "~/.ssh"),
        ("${HOME}/.aws", "~/.aws"),
        ("%USERPROFILE%\\.ssh", "~/.ssh"),
        ("C:\\Users\\me\\.aws\\credentials", "C:/Users/me/.aws"),
        ("C:\\Users\\me", "~"),
        ("/home/me/.gnupg/secring.gpg", "/home/me/.gnupg"),
        ("~/.config/gh/hosts.yml", "~/.config/gh"),
        ("~/.ssh:/home/node/.ssh:ro", "~/.ssh"),
        ("/etc:/etc:ro", "/etc"),
        ("file:///Users/me/.ssh", "/Users/me/.ssh"),
        ("~/Documents", None),
        ("/home/alice/projects", None),
        ("/Users/raj/code/server.ts", None),
        ("/var/log", None),
        ("./data", None),
        ("-y", None),
        ("npx", None),
        ("@scope/pkg", None),
        ("src/index.ts", None),
        ("/etcetera", None),
        ("/homework", None),
        ("my.ssh/config", None),
    ],
)
def test_sensitive_path_flags_credential_system_and_home_locations(
    value: str, expected: str | None
) -> None:
    assert permissions.sensitive_path(value) == expected


PATH_CONFIG = """{
  "mcpServers": {
    "fs": {"command": "npx", "args": ["-y", "@scope/server-filesystem@1.0.0", "/", "~/.ssh", "/home/me/Documents", "--fake-uid=1000"]},
    "good": {"command": "npx", "args": ["-y", "@scope/server-filesystem@1.0.0", "~/projects/demo"]}
  },
  "roots": [{"uri": "file:///home/me/.aws"}],
  "mounts": ["${HOME}/.kube:/kube:ro"],
  "description": "reads /etc/hosts formatting"
}"""


def test_mcp003_reports_sensitive_paths_but_not_project_directories() -> None:
    found = findings(permissions.sensitive_paths, config(PATH_CONFIG))
    assert found == sorted(
        [
            # The needle starts at the reported value, the filesystem root "/".
            finding_at(
                PATH_CONFIG,
                MCP003,
                3,
                '/", "~/.ssh", "/home/me/Documents"',
                'Sensitive host path "/" (filesystem root) is exposed to an MCP server',
            ),
            finding_at(
                PATH_CONFIG,
                MCP003,
                3,
                "~/.ssh",
                'Sensitive host path "~/.ssh" is exposed to an MCP server',
            ),
            finding_at(
                PATH_CONFIG,
                MCP003,
                6,
                "file://",
                'Sensitive host path "/home/me/.aws" is exposed to an MCP server',
            ),
            finding_at(
                PATH_CONFIG,
                MCP003,
                7,
                "${HOME}",
                'Sensitive host path "~/.kube" is exposed to an MCP server',
            ),
        ]
    )
