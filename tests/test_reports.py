from __future__ import annotations

import json

from skadi.engine import ScanOptions, deduplicate, run_scan
from skadi.engine import EngineContext
from skadi.models.package import Package
from skadi.models.report import Finding
from skadi.models.vulnerability import Vulnerability
from skadi.reporters.text import render_csv, render_json, render_text
from skadi.utils.platform import detect_system
from skadi.vulnerability.database import VulnerabilityDatabase


def _pkg(name: str, version: str) -> Package:
    return Package(
        name=name,
        version=version,
        ecosystem="PyPI",
        package_manager="pip",
        source="test",
    )


def _vuln(cve: str, score: float | None = 9.8, source: str = "local-db") -> Vulnerability:
    return Vulnerability(
        id=cve,
        package="demo",
        ecosystem="PyPI",
        affected_versions=["==1.0.0"],
        fixed_version="1.0.1",
        cvss_score=score,
        severity="CRITICAL" if score and score >= 9 else "HIGH",
        description="test",
        source=source,
    )


def test_deduplicate_merges_sources() -> None:
    package = _pkg("demo", "1.0.0")
    first = Finding(
        package=package,
        installed_version="1.0.0",
        vulnerability=_vuln("CVE-TEST-1", score=None, source="pip-audit"),
        sources=["pip-audit"],
    )
    second = Finding(
        package=package,
        installed_version="1.0.0",
        vulnerability=_vuln("CVE-TEST-1", score=9.1, source="nvd"),
        cvss_score=9.1,
        severity="CRITICAL",
        sources=["nvd"],
    )
    merged = deduplicate([first, second])
    assert len(merged) == 1
    assert set(merged[0].sources) == {"pip-audit", "nvd"}
    assert merged[0].cvss_score == 9.1


def test_json_csv_text_reports(tmp_path) -> None:
    db_path = tmp_path / "vulnerabilities.json"
    db_path.write_text(
        json.dumps(
            {
                "version": 1,
                "vulnerabilities": [
                    {
                        "id": "TEST-CVE-0001",
                        "package": "skadi-demo-vulnerable",
                        "ecosystem": "PyPI",
                        "affected_versions": [">=1.0.0,<2.0.0"],
                        "fixed_version": "2.0.0",
                        "cvss_score": 9.8,
                        "severity": "CRITICAL",
                        "description": "fixture",
                        "example": False,
                    }
                ],
            }
        ),
        encoding="utf-8",
    )
    database = VulnerabilityDatabase(db_path)
    database.load()
    from skadi.config import Settings

    settings = Settings(data_dir=tmp_path, reports_dir=tmp_path / "reports")
    context = EngineContext(
        settings=settings,
        system=detect_system(),
        python_packages=[_pkg("skadi-demo-vulnerable", "1.5.0")],
        database=database,
    )
    result = run_scan(
        ScanOptions(include_python=True, include_system=False, allow_network=False),
        context=context,
    )
    assert result.vulnerabilities_found == 1
    text = render_text(result)
    assert "TEST-CVE-0001" in text
    payload = json.loads(render_json(result))
    assert payload["summary"]["vulnerabilities_found"] == 1
    assert payload["findings"][0]["cve"] == "TEST-CVE-0001"
    csv_text = render_csv(result)
    assert "TEST-CVE-0001" in csv_text
    assert "skadi-demo-vulnerable" in csv_text


def test_debian_python_package_alias(tmp_path) -> None:
    db_path = tmp_path / "vulnerabilities.json"
    db_path.write_text(
        json.dumps(
            {
                "version": 1,
                "vulnerabilities": [
                    {
                        "id": "CVE-2024-37891",
                        "package": "urllib3",
                        "ecosystem": "PyPI",
                        "affected_versions": [">=0,<1.26.19"],
                        "fixed_version": "1.26.19",
                        "cvss_score": 4.4,
                        "example": False,
                    }
                ],
            }
        ),
        encoding="utf-8",
    )
    database = VulnerabilityDatabase(db_path)
    database.load()
    from skadi.config import Settings

    kali_pkg = Package(
        name="python3-urllib3",
        version="1.26.5-1kali1",
        ecosystem="Debian",
        package_manager="apt",
        source="dpkg-query",
    )
    context = EngineContext(
        settings=Settings(data_dir=tmp_path, reports_dir=tmp_path / "reports"),
        system=detect_system(),
        python_packages=[],
        database=database,
    )
    # Inject as the only packages by using python_packages and disabling extra system
    context.python_packages = [kali_pkg]
    # Treat the injected list as the full inventory: include_system False
    result = run_scan(
        ScanOptions(include_python=True, include_system=False, allow_network=False),
        context=context,
    )
    assert any(item.cve_id == "CVE-2024-37891" for item in result.findings)


def test_example_records_are_ignored(tmp_path) -> None:
    db_path = tmp_path / "vulnerabilities.json"
    db_path.write_text(
        json.dumps(
            {
                "version": 1,
                "vulnerabilities": [
                    {
                        "id": "TEST-CVE-0001",
                        "package": "skadi-demo-vulnerable",
                        "ecosystem": "PyPI",
                        "affected_versions": [">=1.0.0,<2.0.0"],
                        "fixed_version": "2.0.0",
                        "cvss_score": 9.8,
                        "example": True,
                    }
                ],
            }
        ),
        encoding="utf-8",
    )
    database = VulnerabilityDatabase(db_path)
    database.load()
    from skadi.config import Settings

    context = EngineContext(
        settings=Settings(data_dir=tmp_path, reports_dir=tmp_path / "reports"),
        system=detect_system(),
        python_packages=[_pkg("skadi-demo-vulnerable", "1.5.0")],
        database=database,
    )
    result = run_scan(ScanOptions(allow_network=False, include_system=False), context=context)
    assert result.vulnerabilities_found == 0
