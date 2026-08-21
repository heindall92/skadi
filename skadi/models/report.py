"""Scan result and finding models."""

from __future__ import annotations

from pydantic import BaseModel, Field

from skadi.models.package import Package
from skadi.models.vulnerability import Vulnerability


class Finding(BaseModel):
    """A vulnerability matched against an installed package."""

    package: Package
    installed_version: str
    vulnerability: Vulnerability
    cvss_score: float | None = None
    severity: str = "UNKNOWN"
    fixed_version: str | None = None
    recommendation: str = ""
    remediation_command: str | None = None
    risk_score: int = 0
    sources: list[str] = Field(default_factory=list)

    @property
    def cve_id(self) -> str:
        return self.vulnerability.id


class ScanSummary(BaseModel):
    packages_scanned: int = 0
    vulnerabilities_found: int = 0
    critical_count: int = 0
    high_count: int = 0
    medium_count: int = 0
    low_count: int = 0
    unknown_count: int = 0
    risk_score: int = 0


class ScanResult(BaseModel):
    """Complete output of one Skadi scan."""

    scan_id: str
    timestamp: str
    hostname: str
    operating_system: str
    architecture: str
    scanner_version: str
    python_version: str
    packages_scanned: int
    vulnerabilities_found: int
    critical_count: int
    high_count: int
    medium_count: int
    low_count: int
    unknown_count: int = 0
    findings: list[Finding] = Field(default_factory=list)
    duration: float = 0.0
    risk_score: int = 0
    warnings: list[str] = Field(default_factory=list)
    sources_used: list[str] = Field(default_factory=list)
    sources_failed: list[str] = Field(default_factory=list)

    def summary(self) -> ScanSummary:
        return ScanSummary(
            packages_scanned=self.packages_scanned,
            vulnerabilities_found=self.vulnerabilities_found,
            critical_count=self.critical_count,
            high_count=self.high_count,
            medium_count=self.medium_count,
            low_count=self.low_count,
            unknown_count=self.unknown_count,
            risk_score=self.risk_score,
        )
