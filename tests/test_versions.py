from __future__ import annotations

from skadi.vulnerability.matcher import compare, parse_version, version_matches


def test_pep440_ordering() -> None:
    assert compare("1.2.3", "<", "1.10.0") is True
    assert compare("1.10.0", ">", "1.2.3") is True
    assert compare("2.0", "==", "2.0.0") is True
    assert compare("1.2.3rc1", "<", "1.2.3") is True
    assert compare("1.2.3.post1", ">", "1.2.3") is True
    assert compare("1.2.3.dev1", "<", "1.2.3") is True
    assert compare("1.2.3", "!=", "1.2.4") is True
    assert compare("1.2.3", ">=", "1.2.3") is True
    assert compare("1.2.3", "<=", "1.2.3") is True


def test_parse_debian_and_rpm_versions() -> None:
    parsed = parse_version("1:2.31.0-1kali1")
    assert parsed is not None
    assert str(parsed) == "2.31.0"
    parsed_rpm = parse_version("2.4.1-5.el8")
    assert parsed_rpm is not None
    assert str(parsed_rpm) == "2.4.1"


def test_unparseable_version_returns_none() -> None:
    assert parse_version("totally broken version!!!") is None
    assert version_matches("totally broken version!!!", ">=1.0") is None
