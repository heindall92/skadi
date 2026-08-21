"""Pacman collector for Arch Linux and derivatives."""

from __future__ import annotations

import logging

from skadi.models.package import Package
from skadi.scanners.base import PackageScanner
from skadi.utils.platform import SystemInfo

logger = logging.getLogger(__name__)


class PacmanScanner(PackageScanner):
    name = "pacman"
    ecosystem = "Arch"

    def is_available(self, system: SystemInfo) -> bool:
        if self.runner.which("pacman") is None:
            return False
        return system.family == "arch" or system.distro_id in {"arch", "manjaro"}

    def collect(self) -> list[Package]:
        result = self.runner.run("pacman", ["-Q"])
        if result.not_found:
            logger.warning("pacman is not available; skipping Pacman collector")
            return []
        if result.timed_out:
            logger.warning("pacman timed out; skipping Pacman collector")
            return []
        if not result.ok:
            logger.warning("pacman failed (rc=%s): %s", result.returncode, result.stderr.strip())
            return []

        packages: list[Package] = []
        for line in result.stdout.splitlines():
            parts = line.split()
            if len(parts) < 2:
                continue
            name, version = parts[0].strip(), parts[1].strip()
            packages.append(
                Package(
                    name=name,
                    version=version,
                    ecosystem=self.ecosystem,
                    package_manager="pacman",
                    architecture=None,
                    source="pacman",
                    normalized_name=name.lower(),
                )
            )
        logger.info("Pacman collector found %s packages", len(packages))
        return packages
