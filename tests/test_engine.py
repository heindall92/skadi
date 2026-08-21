from __future__ import annotations

from datetime import UTC, datetime

from skadi.analysis.risk import finding_risk_score, scan_risk_score
from skadi.models.report import ScanResult
from skadi.notifications.webhook import build_payload, should_notify
from skadi.remediation.advisor import MAJOR_UPGRADE, NO_FIX, recommendation, remediation_command
from skadi.models.package import Package
from skadi.models.vulnerability import Vulnerability
from skadi.utils.platform import detect_system


def test_finding_risk_formula() -> None:
    now = datetime(2026, 8, 21, tzinfo=UTC)
    patched = finding_risk_score(9.8, "2.0.0", "2026-01-01", now=now)
    unpatched_old = finding_risk_score(9.8, None, "2024-01-01", now=now)
    assert patched == round(9.8 * 8)
    assert unpatched_old == min(100, round(9.8 * 8 + 12 + 8))
    assert unpatched_old > patched


def test_scan_risk_uses_counts() -> None:
    result = ScanResult(
        scan_id="x",
        timestamp="2026-08-21T00:00:00Z",
        hostname="host",
        operating_system="Kali",
        architecture="x86_64",
        scanner_version="0.1.0",
        python_version="3.12",
        packages_scanned=10,
        vulnerabilities_found=1,
        critical_count=1,
        high_count=0,
        medium_count=0,
        low_count=0,
        findings=[],
        risk_score=0,
    )
    # no findings → max finding is 0, volume = 20
    assert scan_risk_score(result) == round(0.45 * 20)


def test_remediation_commands() -> None:
    apt_pkg = Package(name="curl", version="1.0", ecosystem="Debian", package_manager="apt", source="t")
    pip_pkg = Package(name="requests", version="2.0.0", ecosystem="PyPI", package_manager="pip", source="t")
    vuln = Vulnerability(
        id="TEST-CVE-0001",
        package="requests",
        ecosystem="PyPI",
        fixed_version="3.0.0",
        affected_versions=["<3.0.0"],
    )
    assert "apt install --only-upgrade curl" in (remediation_command(apt_pkg, vuln) or "")
    command = remediation_command(pip_pkg, vuln)
    assert command is not None and "pip install --upgrade requests==3.0.0" in command
    text = recommendation(pip_pkg, vuln)
    assert MAJOR_UPGRADE in text
    none = Vulnerability(id="TEST-CVE-0001", package="requests", ecosystem="PyPI")
    assert NO_FIX in recommendation(pip_pkg, none)


def test_kali_is_debian_family(tmp_path) -> None:
    os_release = tmp_path / "os-release"
    os_release.write_text(
        'PRETTY_NAME="Kali GNU/Linux Rolling"\nNAME="Kali GNU/Linux"\nID=kali\nID_LIKE=debian\n',
        encoding="utf-8",
    )
    info = detect_system(os_release)
    assert info.family == "debian"
    assert info.distro_id == "kali"
    assert "Kali" in info.pretty


def test_webhook_payload_omits_secrets() -> None:
    result = ScanResult(
        scan_id="abc",
        timestamp="2026-08-21T00:00:00Z",
        hostname="kali",
        operating_system="Kali GNU/Linux Rolling",
        architecture="x86_64",
        scanner_version="0.1.0",
        python_version="3.12",
        packages_scanned=1,
        vulnerabilities_found=1,
        critical_count=1,
        high_count=0,
        medium_count=0,
        low_count=0,
        findings=[],
    )
    assert should_notify(result) is True
    payload = build_payload(result)
    blob = str(payload).lower()
    assert "nvd_api_key" not in blob
    assert "password" not in blob
    assert payload["source"] == "skadi"
