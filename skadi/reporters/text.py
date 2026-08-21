"""Text / JSON / CSV report writers."""

from __future__ import annotations

import csv
import io
import json
from pathlib import Path

from rich.console import Console
from rich.table import Table
from rich.text import Text

from skadi.models.report import ScanResult

SEVERITY_STYLE = {
    "CRITICAL": "bold magenta",
    "HIGH": "bold red",
    "MEDIUM": "yellow",
    "LOW": "cyan",
    "UNKNOWN": "dim",
}


def timestamped_name(result: ScanResult, suffix: str) -> str:
    stamp = result.timestamp.replace(":", "").replace("-", "").replace("T", "_")[:15]
    return f"scan_{stamp}.{suffix}"


def render_text(result: ScanResult) -> str:
    lines = [
        "SKADI Vulnerability Scanner",
        "===========================",
        "",
        f"System: {result.operating_system}",
        f"Hostname: {result.hostname}",
        f"Architecture: {result.architecture}",
        "",
        f"Scan started: {result.timestamp}",
        f"Scan id: {result.scan_id}",
        "",
        f"Packages discovered: {result.packages_scanned}",
        f"Packages analyzed:   {result.packages_scanned}",
        "",
        "Vulnerabilities",
        "----------------",
        f"CRITICAL: {result.critical_count}",
        f"HIGH:     {result.high_count}",
        f"MEDIUM:   {result.medium_count}",
        f"LOW:      {result.low_count}",
        f"UNKNOWN:  {result.unknown_count}",
        "",
        f"Risk Score: {result.risk_score}/100",
        "",
    ]
    if result.warnings:
        lines.append("Warnings")
        lines.append("--------")
        lines.extend(f"- {item}" for item in result.warnings)
        lines.append("")
    if not result.findings:
        lines.append("No matched vulnerabilities in the configured sources.")
        lines.append("")
        return "\n".join(lines)

    lines.append(
        f"{'PACKAGE':<22} {'VERSION':<16} {'CVE':<18} {'CVSS':<6} {'SEVERITY'}"
    )
    lines.append("-" * 78)
    for finding in result.findings:
        cvss = f"{finding.cvss_score:.1f}" if finding.cvss_score is not None else "-"
        lines.append(
            f"{finding.package.name[:21]:<22} {finding.installed_version[:15]:<16} "
            f"{finding.cve_id[:17]:<18} {cvss:<6} {finding.severity}"
        )
    lines.append("")
    for finding in result.findings:
        lines.append(f"[{finding.severity}] {finding.cve_id} — {finding.package.name} {finding.installed_version}")
        lines.append(f"  {finding.recommendation}")
        if finding.remediation_command:
            lines.append(f"  Command (not executed): {finding.remediation_command}")
        lines.append("")
    return "\n".join(lines)


def render_json(result: ScanResult) -> str:
    payload = {
        "metadata": {
            "scan_id": result.scan_id,
            "timestamp": result.timestamp,
            "hostname": result.hostname,
            "operating_system": result.operating_system,
            "architecture": result.architecture,
            "scanner_version": result.scanner_version,
            "python_version": result.python_version,
            "duration": result.duration,
            "sources_used": result.sources_used,
            "sources_failed": result.sources_failed,
        },
        "summary": result.summary().model_dump(),
        "warnings": result.warnings,
        "findings": [
            {
                "package": finding.package.name,
                "ecosystem": finding.package.ecosystem,
                "package_manager": finding.package.package_manager,
                "installed_version": finding.installed_version,
                "cve": finding.cve_id,
                "cvss": finding.cvss_score,
                "severity": finding.severity,
                "fixed_version": finding.fixed_version,
                "risk_score": finding.risk_score,
                "recommendation": finding.recommendation,
                "remediation_command": finding.remediation_command,
                "description": finding.vulnerability.description,
                "references": finding.vulnerability.references,
                "sources": finding.sources,
                "example": finding.vulnerability.example,
            }
            for finding in result.findings
        ],
    }
    return json.dumps(payload, indent=2, ensure_ascii=False) + "\n"


def render_csv(result: ScanResult) -> str:
    buffer = io.StringIO()
    writer = csv.DictWriter(
        buffer,
        fieldnames=[
            "timestamp",
            "hostname",
            "os",
            "package",
            "installed_version",
            "cve",
            "cvss",
            "severity",
            "fixed_version",
            "recommendation",
            "remediation_command",
        ],
    )
    writer.writeheader()
    for finding in result.findings:
        writer.writerow(
            {
                "timestamp": result.timestamp,
                "hostname": result.hostname,
                "os": result.operating_system,
                "package": finding.package.name,
                "installed_version": finding.installed_version,
                "cve": finding.cve_id,
                "cvss": finding.cvss_score if finding.cvss_score is not None else "",
                "severity": finding.severity,
                "fixed_version": finding.fixed_version or "",
                "recommendation": finding.recommendation,
                "remediation_command": finding.remediation_command or "",
            }
        )
    return buffer.getvalue()


def write_report(result: ScanResult, fmt: str, path: Path) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    if fmt == "json":
        path.write_text(render_json(result), encoding="utf-8")
    elif fmt == "csv":
        path.write_text(render_csv(result), encoding="utf-8")
    else:
        path.write_text(render_text(result), encoding="utf-8")


def print_rich(result: ScanResult, console: Console | None = None) -> None:
    console = console or Console()
    console.print()
    console.print(Text("SKADI Vulnerability Scanner", style="bold"))
    console.print("===========================")
    console.print(f"System: {result.operating_system}")
    console.print(f"Hostname: {result.hostname}")
    console.print(f"Architecture: {result.architecture}")
    console.print()
    console.print(f"Scan started: {result.timestamp}")
    console.print()
    console.print(f"Packages discovered: {result.packages_scanned}")
    console.print(f"Packages analyzed:   {result.packages_scanned}")
    console.print()
    console.print("Vulnerabilities")
    console.print("----------------")
    for label, count in (
        ("CRITICAL", result.critical_count),
        ("HIGH", result.high_count),
        ("MEDIUM", result.medium_count),
        ("LOW", result.low_count),
        ("UNKNOWN", result.unknown_count),
    ):
        console.print(f"{label + ':':<10} {count}", style=SEVERITY_STYLE.get(label))
    console.print()
    console.print(f"Risk Score: {result.risk_score}/100")
    if result.warnings:
        console.print()
        for warning in result.warnings:
            console.print(f"[yellow]warning[/yellow] {warning}")
    if not result.findings:
        console.print()
        console.print("No matched vulnerabilities in the configured sources.")
        return

    table = Table(show_header=True, header_style="bold")
    table.add_column("PACKAGE")
    table.add_column("VERSION")
    table.add_column("CVE")
    table.add_column("CVSS", justify="right")
    table.add_column("SEVERITY")
    for finding in result.findings:
        cvss = f"{finding.cvss_score:.1f}" if finding.cvss_score is not None else "-"
        table.add_row(
            finding.package.name,
            finding.installed_version,
            finding.cve_id,
            cvss,
            Text(finding.severity, style=SEVERITY_STYLE.get(finding.severity, "")),
        )
    console.print()
    console.print(table)
