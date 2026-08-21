"""dpkg/apt collector for Debian, Ubuntu, Mint and Kali."""

from __future__ import annotations

import logging

from skadi.models.package import Package
from skadi.scanners.base import PackageScanner
from skadi.utils.platform import SystemInfo

logger = logging.getLogger(__name__)

QUERY_FORMAT = "${binary:Package}\\t${Version}\\t${Architecture}\\n"


class AptScanner(PackageScanner):
    name = "apt"
    ecosystem = "Debian"

    def is_available(self, system: SystemInfo) -> bool:
        if self.runner.which("dpkg-query") is None:
            return False
        return system.family == "debian" or system.distro_id in {
            "kali",
            "debian",
            "ubuntu",
            "linuxmint",
        }

    def collect(self) -> list[Package]:
        result = self.runner.run("dpkg-query", ["-W", "-f", QUERY_FORMAT])
        if result.not_found:
            logger.warning("dpkg-query is not available; skipping APT collector")
            return []
        if result.timed_out:
            logger.warning("dpkg-query timed out; skipping APT collector")
            return []
        if not result.ok:
            logger.warning("dpkg-query failed (rc=%s): %s", result.returncode, result.stderr.strip())
            return []

        packages: list[Package] = []
        for line in result.stdout.splitlines():
            parts = line.split("\t")
            if len(parts) < 2 or not parts[0] or not parts[1]:
                continue
            name = parts[0].strip()
            version = parts[1].strip()
            architecture = parts[2].strip() if len(parts) > 2 else None
            packages.append(
                Package(
                    name=name,
                    version=version,
                    ecosystem=self.ecosystem,
                    package_manager="apt",
                    architecture=architecture or None,
                    source="dpkg-query",
                    normalized_name=name.lower(),
                )
            )
        logger.info("APT collector found %s packages", len(packages))
        return packages
