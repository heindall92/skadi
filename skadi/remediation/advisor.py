"""Remediation advice. Commands are suggestions only and are never executed."""

from __future__ import annotations

from packaging.version import Version

from skadi.models.package import Package
from skadi.models.vulnerability import Vulnerability
from skadi.vulnerability.matcher import parse_version

MAJOR_UPGRADE = "Major upgrade may be required."
NO_FIX = "No known fixed version available."


def _major(version: Version | None) -> int | None:
    if version is None:
        return None
    return int(version.release[0]) if version.release else None


def remediation_command(package: Package, vulnerability: Vulnerability) -> str | None:
    name = package.name
    manager = package.package_manager
    if manager in {"apt", "dpkg"}:
        return f"sudo apt update && sudo apt install --only-upgrade {name}"
    if manager in {"dnf"}:
        return f"sudo dnf upgrade {name}"
    if manager in {"yum"}:
        return f"sudo yum update {name}"
    if manager in {"rpm"}:
        return f"sudo dnf upgrade {name}"
    if manager == "pacman":
        return f"sudo pacman -Syu {name}"
    if manager in {"pip", "python"} or package.ecosystem == "PyPI":
        target = vulnerability.fixed_version or name
        if vulnerability.fixed_version:
            return f"python -m pip install --upgrade {name}=={vulnerability.fixed_version}"
        return f"python -m pip install --upgrade {name}"
    return None


def recommendation(package: Package, vulnerability: Vulnerability) -> str:
    installed = parse_version(package.version)
    fixed = parse_version(vulnerability.fixed_version or "")
    command = remediation_command(package, vulnerability)

    if not vulnerability.fixed_version:
        text = (
            f"{package.name} {package.version} is affected by {vulnerability.id}. {NO_FIX} "
            "Monitor the vendor advisory and restrict exposure until a patch exists."
        )
    else:
        text = (
            f"Upgrade {package.name} from {package.version} to {vulnerability.fixed_version} "
            f"or later to remediate {vulnerability.id}."
        )
        if (
            installed is not None
            and fixed is not None
            and _major(fixed) is not None
            and _major(installed) is not None
            and _major(fixed) > _major(installed)
        ):
            text += f" {MAJOR_UPGRADE}"
    if command:
        text += f" Suggested command (not executed by Skadi): {command}"
    return text
