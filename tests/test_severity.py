from __future__ import annotations

from skadi.vulnerability.severity import severity_from_cvss


def test_cvss_bands() -> None:
    assert severity_from_cvss(9.8) == "CRITICAL"
    assert severity_from_cvss(9.0) == "CRITICAL"
    assert severity_from_cvss(8.9) == "HIGH"
    assert severity_from_cvss(7.0) == "HIGH"
    assert severity_from_cvss(6.9) == "MEDIUM"
    assert severity_from_cvss(4.0) == "MEDIUM"
    assert severity_from_cvss(3.9) == "LOW"
    assert severity_from_cvss(0.1) == "LOW"
    assert severity_from_cvss(None) == "UNKNOWN"
    assert severity_from_cvss(0) == "NONE"
