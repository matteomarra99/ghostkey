from __future__ import annotations

import json
from rich.console import Console
from rich.panel import Panel
from rich.table import Table
from rich.text import Text

from . import __version__
from .rules import Severity, redact_value
from .scanner import ScanResult

SEVERITY_STYLES = {
    Severity.CRITICAL: "bold white on red",
    Severity.HIGH: "bold red",
    Severity.MEDIUM: "bold yellow",
    Severity.LOW: "bold cyan",
}


def render_json_report(result: ScanResult, reveal: bool = False) -> None:
    payload = {
        "tool": "ghostkey",
        "version": __version__,
        "summary": {
            "files_scanned": result.files_scanned,
            "elapsed_seconds": round(result.elapsed_seconds, 4),
            "total_findings": len(result.findings),
            "critical": sum(1 for f in result.findings if f.severity == Severity.CRITICAL),
            "high": sum(1 for f in result.findings if f.severity == Severity.HIGH),
            "medium": sum(1 for f in result.findings if f.severity == Severity.MEDIUM),
            "low": sum(1 for f in result.findings if f.severity == Severity.LOW),
        },
        "findings": [f.to_dict(reveal=reveal) for f in result.findings],
    }
    print(json.dumps(payload, indent=2))


def render_terminal_report(result: ScanResult, target: str, reveal: bool = False) -> None:
    console = Console()

    header = Text()
    header.append("👻 GHOSTKEY ", style="bold cyan")
    header.append(f"v{__version__}", style="dim")
    header.append("  |  Local Secrets & AI-Agent Config Auditor\n", style="white")
    header.append("Target: ", style="dim")
    header.append(f"{target}", style="bold white")
    header.append(f"  •  Scanned {result.files_scanned} files in {result.elapsed_seconds:.2f}s", style="dim")

    console.print(Panel(header, border_style="cyan", expand=False))

    if not result.findings:
        console.print(
            Panel(
                "[bold green]✔ Clean sweep![/bold green] No exposed secrets or risky AI-agent configs found.",
                border_style="green",
                expand=False,
            )
        )
        return

    table = Table(show_header=True, header_style="bold magenta", border_style="bright_black", expand=True)
    table.add_column("Severity", width=10, justify="center")
    table.add_column("Category", width=16)
    table.add_column("Finding", ratio=2)
    table.add_column("Location", ratio=2)
    table.add_column("Detected Value", ratio=2)

    for item in result.findings:
        sev_badge = Text(f" {item.severity.label} ", style=SEVERITY_STYLES[item.severity])
        display_val = item.matched_value if reveal else redact_value(item.matched_value)
        location = f"{item.file_path}:{item.line_number}"

        table.add_row(
            sev_badge,
            item.category,
            f"[bold]{item.title}[/bold]\n[dim]↳ Fix: {item.remediation}[/dim]",
            location,
            f"[yellow]{display_val}[/yellow]",
        )

    console.print(table)

    crit = sum(1 for f in result.findings if f.severity == Severity.CRITICAL)
    high = sum(1 for f in result.findings if f.severity == Severity.HIGH)
    med = sum(1 for f in result.findings if f.severity == Severity.MEDIUM)

    footer_msg = (
        f"[bold red]CRITICAL: {crit}[/bold red]   "
        f"[red]HIGH: {high}[/red]   "
        f"[yellow]MEDIUM: {med}[/yellow]"
    )
    if not reveal:
        footer_msg += "   [dim](Secrets masked by default; pass --reveal to inspect)[/dim]"

    console.print(Panel(footer_msg, title="Audit Summary", border_style="red" if crit else "yellow", expand=False))
