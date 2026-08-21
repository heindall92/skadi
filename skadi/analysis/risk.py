"""Transparent finding and scan risk scores.

CVSS is technical severity. The Skadi risk score is only a prioritization
aid for the analyst; it is not a business-risk assessment.

Finding risk (0-100)
--------------------
    base       = CVSS * 8                         # 0-80
    unpatched  = 12 if no known fixed version else 0
    age        = 8 if published more than 365 days ago else 0
    finding    = min(100, round(base + unpatched + age))

Scan risk (0-100)
-----------------
    volume     = critical*20 + high*10 + medium*4 + low*1
    scan       = min(100, round(0.55 * max_finding + 0.45 * min(100, volume)))
"""

from __future__ import annotations

from datetime import UTC, datetime

from skadi.models.report import Finding, ScanResult
from skadi.vulnerability.severity import severity_from_cvss

_AGE_DAYS = 365


def _parse_date(value: str | None) -> datetime | None:
    if not value:
        return None
    try:
        return datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        try:
            return datetime.strptime(value[:10], "%Y-%m-%d").replace(tzinfo=UTC)
        except ValueError:
            return None


def finding_risk_score(
    cvss_score: float | None,
    fixed_version: str | None,
    published: str | None,
    now: datetime | None = None,
) -> int:
    base = (cvss_score or 0.0) * 8.0
    unpatched = 12 if not fixed_version else 0
    age = 0
    published_at = _parse_date(published)
    if published_at is not None:
        current = now or datetime.now(UTC)
        if published_at.tzinfo is None:
            published_at = published_at.replace(tzinfo=UTC)
        if (current - published_at).days > _AGE_DAYS:
            age = 8
    return min(100, round(base + unpatched + age))


def scan_risk_score(result: ScanResult) -> int:
    max_finding = max((item.risk_score for item in result.findings), default=0)
    volume = (
        result.critical_count * 20
        + result.high_count * 10
        + result.medium_count * 4
        + result.low_count * 1
    )
    return min(100, round(0.55 * max_finding + 0.45 * min(100, volume)))


def enrich_finding_risk(finding: Finding) -> Finding:
    finding.cvss_score = finding.vulnerability.cvss_score
    if finding.severity == "UNKNOWN":
        finding.severity = severity_from_cvss(finding.cvss_score)
    finding.risk_score = finding_risk_score(
        finding.cvss_score,
        finding.fixed_version,
        finding.vulnerability.published,
    )
    return finding
