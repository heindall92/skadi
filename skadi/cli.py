"""Typer CLI. Business logic lives in ``skadi.engine``."""

from __future__ import annotations

from enum import Enum
from pathlib import Path
from typing import Optional

import typer
from rich.console import Console
from rich.table import Table

from skadi import __version__
from skadi.config import load_settings
from skadi.engine import ScanOptions, run_scan
from skadi.notifications.webhook import send_webhook
from skadi.reporters.text import (
    print_rich,
    render_csv,
    render_json,
    timestamped_name,
    write_report,
)
from skadi.scanners.apt import AptScanner
from skadi.scanners.pacman import PacmanScanner
from skadi.scanners.python import PythonScanner
from skadi.scanners.rpm import RpmScanner
from skadi.utils.commands import CommandRunner
from skadi.utils.logging import setup_logging
from skadi.utils.platform import detect_system
from skadi.vulnerability.database import VulnerabilityDatabase

app = typer.Typer(
    add_completion=False,
    no_args_is_help=True,
    help="SKADI — local software vulnerability scanner for Kali and other Linux systems.",
)
console = Console()


class OutputFormat(str, Enum):
    text = "text"
    json = "json"
    csv = "csv"


class SeverityFilter(str, Enum):
    critical = "CRITICAL"
    high = "HIGH"
    medium = "MEDIUM"
    low = "LOW"
    unknown = "UNKNOWN"


def _version_callback(value: bool) -> None:
    if value:
        console.print(f"skadi {__version__}")
        raise typer.Exit()


@app.callback()
def main(
    version: bool = typer.Option(
        False,
        "--version",
        callback=_version_callback,
        is_eager=True,
        help="Show Skadi version and exit.",
    ),
) -> None:
    """SKADI vulnerability scanner."""


@app.command()
def scan(
    python: bool = typer.Option(False, "--python", help="Scan only Python packages."),
    system: bool = typer.Option(False, "--system", help="Scan only system packages."),
    local_only: bool = typer.Option(False, "--local-only", help="Use only the local CVE database."),
    no_network: bool = typer.Option(False, "--no-network", help="Disable NVD and pip-audit."),
    output_format: OutputFormat = typer.Option(OutputFormat.text, "--format", help="Report format."),
    output: Optional[Path] = typer.Option(None, "--output", "-o", help="Write the report to this file."),
    severity: SeverityFilter = typer.Option(SeverityFilter.low, "--severity", help="Minimum severity to report."),
    verbose: bool = typer.Option(False, "--verbose", "-v", help="Debug logging."),
    quiet: bool = typer.Option(False, "--quiet", "-q", help="Warnings and errors only."),
) -> None:
    """Enumerate local packages and match them against known vulnerabilities."""
    setup_logging(verbose=verbose, quiet=quiet)
    include_python = python or not system
    include_system = system or not python
    if python and system:
        include_python = True
        include_system = True
    options = ScanOptions(
        include_python=include_python,
        include_system=include_system,
        allow_network=not (local_only or no_network),
        min_severity=severity.value,
        query_nvd=not (local_only or no_network),
    )
    result = run_scan(options)
    settings = load_settings()
    settings.reports_dir.mkdir(parents=True, exist_ok=True)

    suffix = {"text": "txt", "json": "json", "csv": "csv"}[output_format.value]
    auto_path = settings.reports_dir / timestamped_name(result, suffix)
    target = output or auto_path
    write_report(result, output_format.value, target)

    if output_format is OutputFormat.json:
        typer.echo(render_json(result), nl=False)
    elif output_format is OutputFormat.csv:
        typer.echo(render_csv(result), nl=False)
    elif not quiet:
        print_rich(result, console=console)
        console.print(f"\nReport written to {target}")

    if settings.webhook_url and options.allow_network:
        send_webhook(
            result,
            settings.webhook_url,
            include_high=settings.webhook_on_high,
            timeout=settings.http_timeout,
        )


@app.command()
def packages(
    python: bool = typer.Option(False, "--python"),
    system: bool = typer.Option(False, "--system"),
) -> None:
    """List installed packages discovered on this host."""
    info = detect_system()
    runner = CommandRunner()
    include_python = python or not system
    include_system = system or not python
    scanners = []
    if include_python:
        scanners.append(PythonScanner(runner=runner))
    if include_system:
        scanners.extend([AptScanner(runner=runner), RpmScanner(runner=runner), PacmanScanner(runner=runner)])
    table = Table(title="Installed packages")
    table.add_column("Name")
    table.add_column("Version")
    table.add_column("Manager")
    table.add_column("Ecosystem")
    count = 0
    for scanner in scanners:
        if not scanner.is_available(info):
            continue
        for package in scanner.collect():
            table.add_row(package.name, package.version, package.package_manager, package.ecosystem)
            count += 1
    console.print(table)
    console.print(f"{count} packages")


@app.command()
def vulnerabilities() -> None:
    """Show records loaded from the local vulnerability database."""
    settings = load_settings()
    database = VulnerabilityDatabase(settings.local_database_path)
    database.load()
    table = Table(title=f"Local database ({database.path})")
    table.add_column("ID")
    table.add_column("Package")
    table.add_column("Ecosystem")
    table.add_column("Severity")
    table.add_column("Example")
    for item in database.all():
        table.add_row(
            item.id,
            item.package,
            item.ecosystem,
            item.severity,
            "yes" if item.example else "",
        )
    console.print(table)
    console.print(f"{database.count} records, updated {database.updated or 'unknown'}")


@app.command("system-info")
def system_info() -> None:
    """Show operating system and package-manager detection."""
    info = detect_system()
    runner = CommandRunner()
    console.print(f"OS: {info.pretty}")
    console.print(f"ID: {info.distro_id}  like={','.join(info.like) or '-'}")
    console.print(f"Family: {info.family}")
    console.print(f"Hostname: {info.hostname}")
    console.print(f"Architecture: {info.architecture}")
    console.print(f"Python: {info.python_version}")
    for name, present in (
        ("dpkg-query", runner.which("dpkg-query")),
        ("rpm", runner.which("rpm")),
        ("pacman", runner.which("pacman")),
        ("pip-audit", runner.which("pip-audit")),
    ):
        console.print(f"{name}: {'yes' if present else 'no'}")


@app.command("update-db")
def update_db(
    local_only: bool = typer.Option(False, "--local-only"),
) -> None:
    """Validate the local database. Network refresh uses NVD cache only when enabled."""
    settings = load_settings()
    database = VulnerabilityDatabase(settings.local_database_path)
    database.load()
    console.print(f"Local database OK: {database.count} records at {database.path}")
    if local_only:
        return
    console.print(
        "Live NVD synchronization of the full catalog is not performed automatically. "
        "Skadi caches per-package NVD lookups during `skadi scan` when the network is enabled."
    )


@app.command()
def version() -> None:
    """Print the Skadi version."""
    console.print(f"skadi {__version__}")
