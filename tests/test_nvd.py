from __future__ import annotations

from unittest.mock import MagicMock

import requests

from skadi.models.package import Package
from skadi.vulnerability.nvd import NvdProvider


def _package() -> Package:
    return Package(
        name="urllib3",
        version="1.26.4",
        ecosystem="PyPI",
        package_manager="pip",
        source="test",
    )


def test_nvd_timeout(tmp_path) -> None:
    session = MagicMock()
    session.get.side_effect = requests.Timeout("nvd timeout")
    provider = NvdProvider(cache_dir=tmp_path, session=session, timeout=1)
    assert provider.fetch(_package()) == []
    assert provider.warnings
    assert "timeout" in provider.warnings[0]


def test_nvd_http_429_disables_provider(tmp_path) -> None:
    session = MagicMock()
    response = MagicMock()
    response.status_code = 429
    response.headers = {"Retry-After": "30"}
    session.get.return_value = response
    provider = NvdProvider(cache_dir=tmp_path, session=session)
    first = provider.fetch(_package())
    second = provider.fetch(_package())
    assert first == []
    assert second == []
    assert provider.disabled is True
    assert session.get.call_count == 1


def test_nvd_invalid_json(tmp_path) -> None:
    session = MagicMock()
    response = MagicMock()
    response.status_code = 200
    response.json.side_effect = ValueError("nope")
    session.get.return_value = response
    provider = NvdProvider(cache_dir=tmp_path, session=session)
    assert provider.fetch(_package()) == []


def test_nvd_parses_cpe_ranges(tmp_path) -> None:
    session = MagicMock()
    response = MagicMock()
    response.status_code = 200
    response.json.return_value = {
        "vulnerabilities": [
            {
                "cve": {
                    "id": "CVE-2024-37891",
                    "published": "2024-06-17T00:00:00.000",
                    "descriptions": [{"lang": "en", "value": "proxy header issue"}],
                    "metrics": {
                        "cvssMetricV31": [{"cvssData": {"baseScore": 4.4, "baseSeverity": "MEDIUM"}}]
                    },
                    "references": [{"url": "https://nvd.nist.gov/vuln/detail/CVE-2024-37891"}],
                    "configurations": [
                        {
                            "nodes": [
                                {
                                    "cpeMatch": [
                                        {
                                            "vulnerable": True,
                                            "criteria": "cpe:2.3:a:python:urllib3:*:*:*:*:*:*:*:*",
                                            "versionEndExcluding": "1.26.19",
                                        }
                                    ]
                                }
                            ]
                        }
                    ],
                }
            }
        ]
    }
    session.get.return_value = response
    provider = NvdProvider(cache_dir=tmp_path, session=session)
    vulns = provider.fetch(_package())
    assert len(vulns) == 1
    assert vulns[0].id == "CVE-2024-37891"
    assert vulns[0].affected_versions == ["<1.26.19"]
    assert vulns[0].cvss_score == 4.4
