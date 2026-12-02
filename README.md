# 👻 ghostkey

<img width="1089" height="319" alt="ghostkey_screen" src="https://github.com/user-attachments/assets/a615bee9-345f-4a38-9d93-0811a5b765f3" />


[Python 3.10+](https://www.python.org/downloads/) [License: MIT](https://opensource.org/licenses/MIT) [Zero Cloud](#)

**Ultra-fast local secrets, unencrypted SSH key, and AI-agent (MCP) configuration auditor.**

Developers now run local AI agents, MCP servers, Docker stacks, and multiple cloud CLIs on a single workstation. `ghostkey` scans your machine and repositories in milliseconds to uncover exposed API keys, passphrase-less SSH keys, shell history leaks, and overly permissive AI-agent configurations—**100% offline, zero telemetry.**

---

## ✨ Key Features

- **High-Signal Secret Detection:** Combines curated regex signatures (OpenAI, Anthropic, AWS, GitHub, Google Cloud, Stripe, Discord, Telegram) with **Shannon Entropy filtering** to eliminate placeholder noise.
- **AI-Agent \& MCP Config Auditor:** Inspects `claude_desktop_config.json`, `.cursor/mcp.json`, and Windsurf configs for hardcoded tokens inside `env` blocks and dangerous root/home filesystem mounts (`/` or `~`).
- **Binary OpenSSH Key Inspection:** Parses `OPENSSH PRIVATE KEY` headers directly to detect keys using the `none` cipher (missing passphrase) and insecure POSIX file permissions (`chmod 600` check).
- **Screenshot-Safe Redaction:** Masks detected secrets by default (`sk-pr••••••••AbCd`) so you can share terminal outputs safely without leaking credentials.
- **CI/CD Ready:** Structured `--json` output and standard exit codes (`1` on `HIGH`/`CRITICAL` findings).

---

## 🚀 Quickstart

### Install locally

```
git clone https://github.com/matteomarra99/ghostkey.git
cd ghostkey
pip install .
```

### Run your first scan (using included test fixtures)

```
ghostkey ./examples
```

### Full workstation security audit (Home + SSH + Shell History + MCP Configs)

```
ghostkey . --home
```

### Run via Docker (Zero Python setup)

```
docker build -t ghostkey .
docker run --rm -v "$(pwd):/scan:ro" ghostkey /scan
```

---

## 🛠️ CLI Options

| Flag | Description |
| --- | --- |
| `path` | Target file or directory to scan (defaults to `.`) |
| `--home` | Audit `~/.ssh` keys, shell history, `~/.aws/credentials`, and global MCP configs |
| `--reveal` | Print full unmasked secrets (disabled by default for screenshot safety) |
| `--json` | Output machine-readable JSON summary and findings |
| `--min-severity` | Filter results (`LOW`, `MEDIUM`, `HIGH`, `CRITICAL`) |

---

## 🔒 Privacy Guarantee

`ghostkey` makes **zero network requests**. All file parsing, entropy calculations, and binary header checks happen locally in memory.

## 📄 License

MIT
