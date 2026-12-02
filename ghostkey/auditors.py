from __future__ import annotations

import base64
import json
import os
import re
import stat
from pathlib import Path

from .rules import Finding, Severity, shannon_entropy, is_likely_placeholder

BROAD_PATHS = {"/", "C:\\", "C:/", "/home", "/Users", "/etc", "/var", "/root"}


def _is_openssh_key_unencrypted(raw_text: str) -> bool:
    """Parse OpenSSH private key binary header to check if ciphername is 'none'."""
    lines = [
        line.strip()
        for line in raw_text.splitlines()
        if line.strip() and not line.startswith("-----")
    ]
    if not lines:
        return False
    try:
        blob = base64.b64decode("".join(lines))
        magic = b"openssh-key-v1\x00"
        if not blob.startswith(magic):
            return False
        offset = len(magic)
        cipher_len = int.from_bytes(blob[offset : offset + 4], "big")
        offset += 4
        cipher_name = blob[offset : offset + cipher_len].decode("utf-8", errors="ignore")
        return cipher_name == "none"
    except Exception:
        return False


def audit_ssh_directory(home_dir: Path) -> list[Finding]:
    """Audit ~/.ssh for unencrypted private keys and overly permissive file modes."""
    findings: list[Finding] = []
    ssh_dir = home_dir / ".ssh"
    if not ssh_dir.is_dir():
        return findings

    for entry in ssh_dir.iterdir():
        if not entry.is_file() or entry.suffix == ".pub" or entry.name in {"known_hosts", "authorized_keys", "config"}:
            continue

        try:
            content = entry.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue

        if "PRIVATE KEY-----" not in content:
            continue

        # Check POSIX file permissions (group/world readable)
        if os.name != "nt":
            mode = entry.stat().st_mode
            if mode & (stat.S_IRWXG | stat.S_IRWXO):
                findings.append(
                    Finding(
                        severity=Severity.HIGH,
                        category="SSH & Crypto",
                        title=f"Overly permissive SSH private key permissions ({oct(mode & 0o777)})",
                        file_path=str(entry),
                        line_number=1,
                        matched_value=entry.name,
                        remediation=f"Run: chmod 600 {entry}",
                    )
                )

        # Check passphrase protection
        unencrypted_pem = "BEGIN RSA PRIVATE KEY" in content and "ENCRYPTED" not in content
        unencrypted_openssh = "BEGIN OPENSSH PRIVATE KEY" in content and _is_openssh_key_unencrypted(content)

        if unencrypted_pem or unencrypted_openssh:
            findings.append(
                Finding(
                    severity=Severity.HIGH,
                    category="SSH & Crypto",
                    title="Unencrypted SSH private key (no passphrase)",
                    file_path=str(entry),
                    line_number=1,
                    matched_value=entry.name,
                    remediation=f"Add a passphrase with: ssh-keygen -p -f {entry}",
                )
            )

    return findings


def audit_mcp_config_file(config_path: Path, home_dir: Path) -> list[Finding]:
    """Inspect AI Agent / MCP JSON configs for plaintext keys and risky filesystem mounts."""
    findings: list[Finding] = []
    try:
        raw = config_path.read_text(encoding="utf-8")
        data = json.loads(raw)
    except Exception:
        return findings

    if not isinstance(data, dict):
        return findings

    servers = data.get("mcpServers") or data.get("servers")
    if not isinstance(servers, dict):
        return findings

    home_str = str(home_dir.resolve())

    for server_name, cfg in servers.items():
        if not isinstance(cfg, dict):
            continue

        # 1. Check hardcoded secrets in MCP server 'env' block
        env_block = cfg.get("env")
        if isinstance(env_block, dict):
            for env_key, env_val in env_block.items():
                if not isinstance(env_val, str) or not env_val:
                    continue
                if env_val.startswith("${") or env_val.startswith("$"):
                    continue
                if not is_likely_placeholder(env_val) and (
                    len(env_val) >= 16 and shannon_entropy(env_val) >= 3.3
                ):
                    findings.append(
                        Finding(
                            severity=Severity.CRITICAL,
                            category="AI / MCP Config",
                            title=f"Plaintext secret in MCP server '{server_name}' ({env_key})",
                            file_path=str(config_path),
                            line_number=1,
                            matched_value=env_val,
                            remediation="Reference OS environment variables instead of hardcoding tokens in MCP JSON.",
                        )
                    )

        # 2. Check overly broad filesystem or shell permissions in MCP args
        command = str(cfg.get("command", ""))
        args = cfg.get("args", [])
        if isinstance(args, list):
            joined = f"{command} {' '.join(str(a) for a in args)}".lower()
            for arg in args:
                arg_str = str(arg).strip()
                if arg_str in BROAD_PATHS or arg_str.rstrip("/\\") == home_str.rstrip("/\\"):
                    findings.append(
                        Finding(
                            severity=Severity.HIGH,
                            category="AI / MCP Config",
                            title=f"MCP server '{server_name}' granted broad filesystem root access ({arg_str})",
                            file_path=str(config_path),
                            line_number=1,
                            matched_value=arg_str,
                            remediation="Restrict MCP filesystem server scope to a dedicated project directory.",
                        )
                    )

            if any(tok in joined for tok in ("server-shell", "mcp-shell", "mcp-terminal")):
                findings.append(
                    Finding(
                        severity=Severity.MEDIUM,
                        category="AI / MCP Config",
                        title=f"Unrestricted shell-execution MCP server enabled ('{server_name}')",
                        file_path=str(config_path),
                        line_number=1,
                        matched_value=command,
                        remediation="Ensure human-in-the-loop approval is enforced for every shell tool call.",
                    )
                )

    return findings


def get_global_ai_config_paths(home_dir: Path) -> list[Path]:
    """Return standard locations for Claude Desktop, Cursor, Cline, and Windsurf MCP configs."""
    candidates = [
        home_dir / ".cursor" / "mcp.json",
        home_dir / ".codeium" / "windsurf" / "mcp_config.json",
        home_dir / ".config" / "Claude" / "claude_desktop_config.json",
        home_dir / "Library" / "Application Support" / "Claude" / "claude_desktop_config.json",
        home_dir / "AppData" / "Roaming" / "Claude" / "claude_desktop_config.json",
    ]
    return [p for p in candidates if p.is_file()]


HISTORY_SECRET_PATTERNS = [
    (
        "Exported API Key / Token in Shell History",
        re.compile(r"(?i)\bexport\s+[A-Z0-9_]*(?:KEY|TOKEN|SECRET|PASS)[A-Z0-9_]*=['\"]?([^\s'\"]{12,})"),
    ),
    (
        "Bearer / Basic Auth Header in Shell History",
        re.compile(r"(?i)-H\s+['\"]Authorization:\s*(?:Bearer|Basic)\s+([^\s'\"]{12,})"),
    ),
    (
        "Inline Password Flag in Shell History",
        re.compile(r"(?i)\b(?:sshpass\s+-p|mysql\s+.*-p)\s*['\"]?([^\s'\"]{6,})"),
    ),
]


def audit_shell_history(home_dir: Path) -> list[Finding]:
    """Scan local shell history files for leaked inline credentials."""
    findings: list[Finding] = []
    history_files = [
        home_dir / ".bash_history",
        home_dir / ".zsh_history",
        home_dir / "AppData" / "Roaming" / "Microsoft" / "Windows" / "PowerShell" / "PSReadLine" / "ConsoleHost_history.txt",
    ]

    for hfile in history_files:
        if not hfile.is_file():
            continue
        try:
            lines = hfile.read_text(encoding="utf-8", errors="ignore").splitlines()
        except OSError:
            continue

        for idx, line in enumerate(lines, start=1):
            for title, pattern in HISTORY_SECRET_PATTERNS:
                match = pattern.search(line)
                if match:
                    secret = match.group(1)
                    if not is_likely_placeholder(secret):
                        findings.append(
                            Finding(
                                severity=Severity.HIGH,
                                category="Shell History",
                                title=title,
                                file_path=str(hfile),
                                line_number=idx,
                                matched_value=secret,
                                remediation="Purge sensitive lines from shell history and rotate the exposed credential.",
                            )
                        )
    return findings
