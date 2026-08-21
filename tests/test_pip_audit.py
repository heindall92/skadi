from __future__ import annotations

from skadi.vulnerability.pip_audit import _parse_pip_audit


def test_parse_pip_audit_json() -> None:
    payload = {
        "dependencies": [
            {
                "name": "requests",
                "version": "2.25.1",
                "vulns": [
                    {
                        "id": "PYSEC-2023-74",
                        "aliases": ["CVE-2023-32681"],
                        "fix_versions": ["2.31.0"],
                        "description": "proxy header leak",
                    }
                ],
            }
        ]
    }
    rows = _parse_pip_audit(payload)
    assert len(rows) == 1
    package, vuln = rows[0]
    assert package.name == "requests"
    assert vuln.id == "CVE-2023-32681"
    assert vuln.fixed_version == "2.31.0"
    assert vuln.source == "pip-audit"
