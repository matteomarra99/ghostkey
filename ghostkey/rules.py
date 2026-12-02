from __future__ import annotations

import math
import re
from dataclasses import dataclass, asdict
from enum import IntEnum


class Severity(IntEnum):
    LOW = 1
    MEDIUM = 2
    HIGH = 3
    CRITICAL = 4

    @property
    def label(self) -> str:
        return self.name


@dataclass
class Finding:
    severity: Severity
    category: str
    title: str
    file_path: str
    line_number: int
    matched_value: str
    remediation: str

    def to_dict(self, reveal: bool = False) -> dict:
        data = asdict(self)
        data["severity"] = self.severity.label
        if not reveal:
            data["matched_value"] = redact_value(self.matched_value)
        return data


def redact_value(value: str) -> str:
    """Safely mask secrets so terminal output can be shared in screenshots."""
    clean = value.strip()
    if len(clean) <= 10:
        return "*" * len(clean)
    return f"{clean[:5]}{'•' * 8}{clean[-4:]}"


def shannon_entropy(text: str) -> float:
    """Calculate Shannon entropy to distinguish real secrets from placeholders."""
    if not text:
        return 0.0
    freq = {ch: text.count(ch) / len(text) for ch in set(text)}
    return -sum(p * math.log2(p) for p in freq.values())


PLACEHOLDER_HINTS = (
    "example",
    "changeme",
    "replace",
    "your_",
    "your-",
    "dummy",
    "test_",
    "sample",
    "placeholder",
    "xxxxxxxx",
    "12345678",
)


def is_likely_placeholder(value: str) -> bool:
    low = value.lower()
    if any(hint in low for hint in PLACEHOLDER_HINTS):
        return True
    if len(set(value)) <= 4:
        return True
    return False


# Tuple format: (Title, Severity, Compiled Regex, Min Entropy or None, Remediation)
SECRET_SIGNATURES: list[tuple[str, Severity, re.Pattern[str], float | None, str]] = [
    (
        "OpenAI API Key",
        Severity.CRITICAL,
        re.compile(r"\b(sk-(?:proj-|svcacct-)?[A-Za-z0-9_-]{24,})\b"),
        3.5,
        "Revoke key in OpenAI dashboard and load via OS keychain or runtime env.",
    ),
    (
        "Anthropic API Key",
        Severity.CRITICAL,
        re.compile(r"\b(sk-ant-api03-[A-Za-z0-9_-]{24,})\b"),
        3.5,
        "Revoke key in Anthropic Console and remove from plaintext files.",
    ),
    (
        "AWS Access Key ID",
        Severity.CRITICAL,
        re.compile(r"\b((?:A3T[A-Z0-9]|AKIA|AGPA|AIDA|AROA|AIPA|ANPA|ANVA|ASIA)[A-Z0-9]{16})\b"),
        None,
        "Rotate IAM credentials immediately and migrate to AWS SSO / short-lived tokens.",
    ),
    (
        "GitHub Personal Access Token",
        Severity.CRITICAL,
        re.compile(r"\b((?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36}|github_pat_[A-Za-z0-9_]{22,})\b"),
        3.5,
        "Revoke token in GitHub Developer Settings and use 'gh auth login' keyring storage.",
    ),
    (
        "Google Cloud / Firebase API Key",
        Severity.HIGH,
        re.compile(r"\b(AIza[0-9A-Za-z\-_]{35})\b"),
        3.5,
        "Restrict key by HTTP referrer/IP or rotate in Google Cloud Console.",
    ),
    (
        "Stripe Live Secret Key",
        Severity.CRITICAL,
        re.compile(r"\b((?:sk|rk)_live_[0-9a-zA-Z]{24,})\b"),
        3.5,
        "Roll key immediately in Stripe Dashboard; never store live keys in local files.",
    ),
    (
        "Discord Webhook URL",
        Severity.HIGH,
        re.compile(r"(https://discord(?:app)?\.com/api/webhooks/[0-9]{17,20}/[A-Za-z0-9_-]{60,})"),
        None,
        "Regenerate webhook URL in Discord channel settings.",
    ),
    (
        "Telegram Bot Token",
        Severity.HIGH,
        re.compile(r"\b([0-9]{8,10}:[A-Za-z0-9_-]{35})\b"),
        3.5,
        "Revoke token via @BotFather (/revoke) and store in an encrypted vault.",
    ),
    (
        "Private Cryptographic Key Block",
        Severity.CRITICAL,
        re.compile(r"(-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----)"),
        None,
        "Remove private keys from repositories/project folders and protect with a passphrase.",
    ),
    (
        "Hardcoded Secret / Password Assignment",
        Severity.MEDIUM,
        re.compile(
            r"""(?i)\b(?:api[_-]?key|secret[_-]?key|access[_-]?token|auth[_-]?token|client[_-]?secret|db[_-]?pass(?:word)?|password|passwd)\b\s*[:=]\s*["']?([A-Za-z0-9/+=_.-]{16,})["']?"""
        ),
        3.6,
        "Move credential to an OS keyring or secret manager instead of hardcoding.",
    ),
]
