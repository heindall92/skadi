"""Generic webhook notifier. Failures must never drop the scan report."""

from __future__ import annotations

import logging

import requests

from skadi.constants import DEFAULT_HTTP_TIMEOUT
from skadi.models.report import ScanResult

logger = logging.getLogger(__name__)


def should_notify(result: ScanResult, *, include_high: bool = False) -> bool:
    if result.critical_count > 0:
        return True
    return include_high and result.high_count > 0


def build_payload(result: ScanResult) -> dict:
    priority = [
        finding
        for finding in result.findings
        if finding.severity in {"CRITICAL", "HIGH"}
    ][:20]
    return {
        "source": "skadi",
        "scan_id": result.scan_id,
        "timestamp": result.timestamp,
        "hostname": result.hostname,
        "operating_system": result.operating_system,
        "critical_count": result.critical_count,
        "high_count": result.high_count,
        "medium_count": result.medium_count,
        "low_count": result.low_count,
        "risk_score": result.risk_score,
        "findings": [
            {
                "package": item.package.name,
                "installed_version": item.installed_version,
                "cve": item.cve_id,
                "cvss": item.cvss_score,
                "severity": item.severity,
            }
            for item in priority
        ],
    }


def send_webhook(
    result: ScanResult,
    url: str,
    *,
    include_high: bool = False,
    timeout: int = DEFAULT_HTTP_TIMEOUT,
    session: requests.Session | None = None,
) -> bool:
    if not url:
        return False
    if not should_notify(result, include_high=include_high):
        logger.info("Webhook skipped: no CRITICAL/HIGH findings")
        return False
    client = session or requests.Session()
    try:
        response = client.post(url, json=build_payload(result), timeout=timeout)
        response.raise_for_status()
    except requests.RequestException as exc:
        logger.error("Webhook delivery failed: %s", exc)
        return False
    logger.info("Webhook delivered with status %s", response.status_code)
    return True
