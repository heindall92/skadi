"""Scan orchestration: discovery → matching → risk → remediation."""

from __future__ import annotations

import logging
import time
import uuid
from dataclasses import dataclass, field
from datetime import UTC, datetime

from skadi import __version__
from skadi.analysis.risk import enrich_finding_risk, scan_risk_score
from skadi.config import Settings
from skadi.constants import SEVERITY_RANK
from skadi.models.package import Package
from skadi.models.report import Finding, ScanResult
from skadi.models.vulnerability import Vulnerability
from skadi.remediation.advisor import recommendation, remediation_command
from skadi.scanners.apt import AptScanner
from skadi.scanners.base import PackageScanner
from skadi.scanners.pacman import PacmanScanner
from skadi.scanners.python import PythonScanner
from skadi.scanners.rpm import RpmScanner
from skadi.utils.commands import CommandRunner
from skadi.utils.platform import SystemInfo, detect_system
from skadi.vulnerability.database import VulnerabilityDatabase
from skadi.vulnerability.matcher import is_vulnerable
from skadi.vulnerability.nvd import NvdProvider
from skadi.vulnerability.pip_audit import PipAuditScanner
from skadi.vulnerability.severity import apply_severity

logger = logging.getLogger(__name__)


@dataclass
class ScanOptions:
    include_python: bool = True
    include_system: bool = True
    allow_network: bool = True
    min_severity: str = "LOW"
    query_nvd: bool = True


@dataclass
class EngineContext:
    settings: Settings
    system: SystemInfo
    runner: CommandRunner = field(default_factory=CommandRunner)
    python_packages: list[Package] | None = None
    database: VulnerabilityDatabase | None = None
    nvd: NvdProvider | None = None
    pip_audit: PipAuditScanner | None = None


def _utc_now() -> str:
    return datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def _default_scanners(include_python: bool, include_system: bool, runner: CommandRunner) -> list[PackageScanner]:
    scanners: list[PackageScanner] = []
    if include_python:
        scanners.append(PythonScanner(runner=runner))
    if include_system:
        scanners.extend(
            [
                AptScanner(runner=runner),
                RpmScanner(runner=runner),
                PacmanScanner(runner=runner),
            ]
        )
    return scanners


def collect_packages(
    system: SystemInfo,
    scanners: list[PackageScanner],
) -> tuple[list[Package], list[str], list[str]]:
    packages: list[Package] = []
    used: list[str] = []
    failed: list[str] = []
    for scanner in scanners:
        try:
            available = scanner.is_available(system)
        except Exception as exc:
            logger.warning("Scanner %s availability check failed: %s", scanner.name, exc)
            failed.append(scanner.name)
            continue
        if not available:
            logger.debug("Scanner %s is not available on this host", scanner.name)
            continue
        try:
            found = scanner.collect()
        except Exception as exc:
            logger.warning("Scanner %s failed: %s", scanner.name, exc)
            failed.append(scanner.name)
            continue
        used.append(scanner.name)
        packages.extend(found)
    return packages, used, failed


def _lookup_names(package: Package) -> list[str]:
    names = [package.normalized_name, package.name]
    lowered = (package.normalized_name or package.name).lower()
    if package.ecosystem.lower() == "debian":
        for prefix in ("python3-", "python-"):
            if lowered.startswith(prefix):
                names.append(lowered[len(prefix) :])
    return list(dict.fromkeys(item for item in names if item))


def match_local(packages: list[Package], database: VulnerabilityDatabase) -> list[Finding]:
    findings: list[Finding] = []
    for package in packages:
        ecosystems = [package.ecosystem]
        if package.ecosystem.lower() == "debian":
            ecosystems.append("PyPI")
        seen: set[str] = set()
        for name in _lookup_names(package):
            for ecosystem in ecosystems:
                for vuln in database.for_package(name, ecosystem):
                    if vuln.example or vuln.id in seen:
                        continue
                    if not is_vulnerable(package.version, vuln.affected_versions):
                        continue
                    seen.add(vuln.id)
                    findings.append(_finding(package, vuln, sources=["local-db"]))
    return findings


def match_nvd(packages: list[Package], provider: NvdProvider) -> list[Finding]:
    findings: list[Finding] = []
    # Live NVD keyword search is reserved for Python packages to avoid mass 429s
    # against thousands of Kali/Debian system packages.
    targets = [item for item in packages if item.ecosystem == "PyPI"]
    for package in targets:
        try:
            vulns = provider.fetch(package)
        except Exception as exc:
            logger.warning("NVD provider error for %s: %s", package.name, exc)
            continue
        for vuln in vulns:
            if not is_vulnerable(package.version, vuln.affected_versions):
                continue
            findings.append(_finding(package, vuln, sources=["nvd"]))
    return findings


def _finding(package: Package, vuln: Vulnerability, sources: list[str]) -> Finding:
    vuln.severity = apply_severity(vuln)
    finding = Finding(
        package=package,
        installed_version=package.version,
        vulnerability=vuln,
        cvss_score=vuln.cvss_score,
        severity=vuln.severity,
        fixed_version=vuln.fixed_version,
        recommendation=recommendation(package, vuln),
        remediation_command=remediation_command(package, vuln),
        sources=sources,
    )
    return enrich_finding_risk(finding)


def deduplicate(findings: list[Finding]) -> list[Finding]:
    merged: dict[tuple[str, str], Finding] = {}
    for finding in findings:
        key = (finding.package.normalized_name, finding.cve_id)
        existing = merged.get(key)
        if existing is None:
            merged[key] = finding
            continue
        sources = list(dict.fromkeys([*existing.sources, *finding.sources]))
        existing.sources = sources
        if existing.cvss_score is None and finding.cvss_score is not None:
            existing.cvss_score = finding.cvss_score
            existing.severity = finding.severity
            existing.vulnerability.cvss_score = finding.cvss_score
            existing.vulnerability.severity = finding.severity
        if not existing.fixed_version and finding.fixed_version:
            existing.fixed_version = finding.fixed_version
            existing.vulnerability.fixed_version = finding.fixed_version
        if finding.vulnerability.description and (
            len(finding.vulnerability.description) > len(existing.vulnerability.description)
        ):
            existing.vulnerability.description = finding.vulnerability.description
        refs = list(dict.fromkeys([*existing.vulnerability.references, *finding.vulnerability.references]))
        existing.vulnerability.references = refs
        existing.recommendation = recommendation(existing.package, existing.vulnerability)
        existing.remediation_command = remediation_command(existing.package, existing.vulnerability)
        enrich_finding_risk(existing)
    return list(merged.values())


def _count(findings: list[Finding], severity: str) -> int:
    return sum(1 for item in findings if item.severity == severity)


def filter_severity(findings: list[Finding], minimum: str) -> list[Finding]:
    threshold = SEVERITY_RANK.get(minimum.upper(), SEVERITY_RANK["LOW"])
    return [
        item
        for item in findings
        if SEVERITY_RANK.get(item.severity, 0) >= threshold
    ]


def sort_findings(findings: list[Finding]) -> list[Finding]:
    return sorted(
        findings,
        key=lambda item: (
            -SEVERITY_RANK.get(item.severity, 0),
            -(item.cvss_score or 0),
            item.package.normalized_name,
            item.cve_id,
        ),
    )


def run_scan(options: ScanOptions, context: EngineContext | None = None) -> ScanResult:
    started = time.perf_counter()
    context = context or EngineContext(settings=Settings(), system=detect_system())
    settings = context.settings
    system = context.system
    warnings: list[str] = []
    sources_used = ["local-db"]
    sources_failed: list[str] = []

    scanners = _default_scanners(options.include_python, options.include_system, context.runner)
    if context.python_packages is not None:
        packages = list(context.python_packages)
        collector_used: list[str] = ["python"]
        collector_failed: list[str] = []
        if options.include_system:
            extra, extra_used, extra_failed = collect_packages(
                system,
                [item for item in scanners if item.name != "python"],
            )
            packages.extend(extra)
            collector_used.extend(extra_used)
            collector_failed.extend(extra_failed)
    else:
        packages, collector_used, collector_failed = collect_packages(system, scanners)
    sources_failed.extend(collector_failed)

    database = context.database or VulnerabilityDatabase(settings.local_database_path)
    if context.database is None:
        database.load()

    findings = match_local(packages, database)

    if options.allow_network:
        pip_audit = context.pip_audit or PipAuditScanner(runner=context.runner)
        try:
            rows = pip_audit.collect()
            if pip_audit.warning:
                warnings.append(pip_audit.warning)
                if "not installed" not in (pip_audit.warning or ""):
                    sources_failed.append("pip-audit")
            elif pip_audit.is_available():
                sources_used.append("pip-audit")
            for package, vuln in rows:
                findings.append(_finding(package, vuln, sources=["pip-audit"]))
        except Exception as exc:
            message = f"pip-audit failed: {exc}"
            logger.warning(message)
            warnings.append(message)
            sources_failed.append("pip-audit")

        if options.query_nvd:
            nvd = context.nvd or NvdProvider(
                cache_dir=settings.nvd_cache_dir,
                api_key=settings.nvd_api_key,
                timeout=settings.http_timeout,
            )
            if settings.nvd_api_key:
                logger.info("NVD requests will use an API key from the environment")
            try:
                nvd_findings = match_nvd(packages, nvd)
                findings.extend(nvd_findings)
                warnings.extend(nvd.warnings)
                if nvd.warnings:
                    sources_failed.append("nvd")
                else:
                    sources_used.append("nvd")
            except Exception as exc:
                message = f"NVD provider failed: {exc}"
                logger.warning(message)
                warnings.append(message)
                sources_failed.append("nvd")
    else:
        warnings.append("Network sources disabled (--local-only / --no-network)")

    findings = sort_findings(filter_severity(deduplicate(findings), options.min_severity))
    result = ScanResult(
        scan_id=str(uuid.uuid4()),
        timestamp=_utc_now(),
        hostname=system.hostname,
        operating_system=system.pretty,
        architecture=system.architecture,
        scanner_version=__version__,
        python_version=system.python_version,
        packages_scanned=len(packages),
        vulnerabilities_found=len(findings),
        critical_count=_count(findings, "CRITICAL"),
        high_count=_count(findings, "HIGH"),
        medium_count=_count(findings, "MEDIUM"),
        low_count=_count(findings, "LOW"),
        unknown_count=_count(findings, "UNKNOWN"),
        findings=findings,
        duration=round(time.perf_counter() - started, 3),
        warnings=list(dict.fromkeys(warnings)),
        sources_used=list(dict.fromkeys(sources_used + collector_used)),
        sources_failed=list(dict.fromkeys(sources_failed)),
    )
    result.risk_score = scan_risk_score(result)
    logger.info(
        "Scan complete: %s packages, %s findings, risk %s",
        result.packages_scanned,
        result.vulnerabilities_found,
        result.risk_score,
    )
    return result
