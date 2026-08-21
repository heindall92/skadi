"""Host and distribution detection. Kali is treated as a Debian-family system."""

from __future__ import annotations

import os
import platform
import socket
from dataclasses import dataclass, field
from pathlib import Path


@dataclass(frozen=True)
class SystemInfo:
    os_name: str
    distro: str
    distro_id: str
    version: str
    like: tuple[str, ...] = ()
    hostname: str = ""
    architecture: str = ""
    python_version: str = ""
    family: str = "unknown"

    @property
    def pretty(self) -> str:
        if self.version:
            return f"{self.distro} {self.version}".strip()
        return self.distro or self.os_name


def _parse_os_release(path: Path) -> dict[str, str]:
    data: dict[str, str] = {}
    if not path.is_file():
        return data
    try:
        text = path.read_text(encoding="utf-8")
    except OSError:
        return data
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        data[key] = value.strip().strip('"').strip("'")
    return data


def _family_from(distro_id: str, like: tuple[str, ...]) -> str:
    tokens = {distro_id.lower(), *[item.lower() for item in like]}
    if tokens & {"kali", "debian", "ubuntu", "linuxmint", "raspbian", "pop"}:
        return "debian"
    if tokens & {"fedora", "rhel", "centos", "rocky", "almalinux", "ol"}:
        return "rpm"
    if tokens & {"arch", "manjaro", "endeavouros"}:
        return "arch"
    return "unknown"


def detect_system(os_release_path: Path | None = None) -> SystemInfo:
    """Detect the current operating system without assuming a package manager."""
    release = _parse_os_release(os_release_path or Path("/etc/os-release"))
    distro_id = release.get("ID", platform.system().lower())
    like = tuple(
        part for part in release.get("ID_LIKE", "").replace(",", " ").split() if part
    )
    return SystemInfo(
        os_name=platform.system(),
        distro=release.get("PRETTY_NAME") or release.get("NAME") or platform.system(),
        distro_id=distro_id,
        version=release.get("VERSION_ID") or release.get("VERSION") or "",
        like=like,
        hostname=socket.gethostname(),
        architecture=platform.machine(),
        python_version=platform.python_version(),
        family=_family_from(distro_id, like),
    )


def current_python_version() -> str:
    return platform.python_version()


def current_hostname() -> str:
    return os.uname().nodename if hasattr(os, "uname") else socket.gethostname()
