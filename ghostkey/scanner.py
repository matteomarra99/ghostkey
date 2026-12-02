from __future__ import annotations

import os
import time
from dataclasses import dataclass
from pathlib import Path

from .auditors import (
    audit_mcp_config_file,
    audit_shell_history,
    audit_ssh_directory,
    get_global_ai_config_paths,
)
from .rules import (
    Finding,
    SECRET_SIGNATURES,
    Severity,
    is_likely_placeholder,
    shannon_entropy,
)

IGNORED_DIRS = {
    ".git",
    "node_modules",
    ".venv",
    "venv",
    "__pycache__",
    ".pytest_cache",
    ".mypy_cache",
    ".cache",
    "dist",
    "build",
    ".next",
    ".terraform",
}

TARGET_EXTENSIONS = {
    ".env",
    ".json",
    ".yaml",
    ".yml",
    ".toml",
    ".ini",
    ".cfg",
    ".conf",
    ".py",
    ".js",
    ".ts",
    ".sh",
    ".bash",
    ".zsh",
    ".ps1",
    ".xml",
    ".properties",
}

TARGET_FILENAMES = {
    ".env",
    ".env.local",
    ".env.development",
    ".env.production",
    ".env.staging",
    ".env.example-vuln",
    "docker-compose.yml",
    "docker-compose.yaml",
    "credentials",
    "config",
}

MAX_FILE_SIZE_BYTES = 1_048_576  # 1 MB


@dataclass
class ScanResult:
    findings: list[Finding]
    files_scanned: int
    elapsed_seconds: float


def _should_scan_file(path: Path) -> bool:
    name_lower = path.name.lower()
    if name_lower.startswith(".env") or name_lower in TARGET_FILENAMES:
        return True
    return path.suffix.lower() in TARGET_EXTENSIONS


def scan_file_for_secrets(file_path: Path) -> list[Finding]:
    findings: list[Finding] = []
    try:
        if file_path.stat().st_size > MAX_FILE_SIZE_BYTES:
            return findings
        content = file_path.read_text(encoding="utf-8", errors="ignore")
    except OSError:
        return findings

    for line_num, line in enumerate(content.splitlines(), start=1):
        stripped = line.strip()
        if not stripped or stripped.startswith("#") or stripped.startswith("//"):
            continue

        for title, severity, pattern, min_entropy, remediation in SECRET_SIGNATURES:
            for match in pattern.finditer(line):
                secret = match.group(1) if match.lastindex else match.group(0)
                if is_likely_placeholder(secret):
                    continue
                if min_entropy is not None and shannon_entropy(secret) < min_entropy:
                    continue

                findings.append(
                    Finding(
                        severity=severity,
                        category="Secret Leak",
                        title=title,
                        file_path=str(file_path),
                        line_number=line_num,
                        matched_value=secret,
                        remediation=remediation,
                    )
                )
                break  # Avoid duplicate hits on the same line

    return findings


def run_audit(
    target_path: Path,
    include_home: bool = False,
    min_severity: Severity = Severity.LOW,
) -> ScanResult:
    start = time.perf_counter()
    findings: list[Finding] = []
    files_scanned = 0
    home_dir = Path.home()
    audited_mcp_paths: set[Path] = set()

    if target_path.is_file():
        files_scanned += 1
        findings.extend(scan_file_for_secrets(target_path))
        if target_path.name in {"mcp.json", ".mcp.json", "claude_desktop_config.json"}:
            findings.extend(audit_mcp_config_file(target_path, home_dir))
            audited_mcp_paths.add(target_path.resolve())
    elif target_path.is_dir():
        for root, dirs, files in os.walk(target_path):
            dirs[:] = [d for d in dirs if d not in IGNORED_DIRS]
            root_path = Path(root)

            for fname in files:
                fpath = root_path / fname
                if fname in {"mcp.json", ".mcp.json", "claude_desktop_config.json"}:
                    resolved = fpath.resolve()
                    if resolved not in audited_mcp_paths:
                        findings.extend(audit_mcp_config_file(fpath, home_dir))
                        audited_mcp_paths.add(resolved)

                if not _should_scan_file(fpath):
                    continue

                files_scanned += 1
                findings.extend(scan_file_for_secrets(fpath))

    if include_home:
        findings.extend(audit_ssh_directory(home_dir))
        findings.extend(audit_shell_history(home_dir))

        aws_creds = home_dir / ".aws" / "credentials"
        if aws_creds.is_file():
            files_scanned += 1
            findings.extend(scan_file_for_secrets(aws_creds))

        for ai_cfg in get_global_ai_config_paths(home_dir):
            resolved = ai_cfg.resolve()
            if resolved not in audited_mcp_paths:
                files_scanned += 1
                findings.extend(audit_mcp_config_file(ai_cfg, home_dir))
                audited_mcp_paths.add(resolved)

    filtered = [f for f in findings if f.severity >= min_severity]
    filtered.sort(key=lambda x: (-int(x.severity), x.file_path, x.line_number))

    elapsed = time.perf_counter() - start
    return ScanResult(findings=filtered, files_scanned=files_scanned, elapsed_seconds=elapsed)
