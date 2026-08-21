from __future__ import annotations

from skadi.vulnerability.matcher import is_vulnerable, version_matches


def test_simple_operators() -> None:
    assert version_matches("1.2.3", "<2.0.0") is True
    assert version_matches("2.0.0", "<2.0.0") is False
    assert version_matches("1.5.3", "==1.5.3") is True
    assert version_matches("1.5.4", "==1.5.3") is False
    assert version_matches("3.2.0", ">=3.0,<3.2") is False
    assert version_matches("3.1.9", ">=3.0,<3.2") is True


def test_inclusive_ranges() -> None:
    assert is_vulnerable("1.5.0", [">=1.0.0,<2.0.0"]) is True
    assert is_vulnerable("2.0.0", [">=1.0.0,<2.0.0"]) is False
    assert is_vulnerable("0.9.0", [">=1.0.0,<2.0.0"]) is False


def test_multiple_ranges() -> None:
    ranges = [">=0,<1.26.19", ">=2.0.0,<2.0.7"]
    assert is_vulnerable("1.26.4", ranges) is True
    assert is_vulnerable("1.26.19", ranges) is False
    assert is_vulnerable("2.0.6", ranges) is True
    assert is_vulnerable("2.0.7", ranges) is False


def test_invalid_specifier_does_not_match() -> None:
    assert version_matches("1.0.0", "not a range") is None
    assert is_vulnerable("1.0.0", ["not a range"]) is False
