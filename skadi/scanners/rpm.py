"""RPM collector for Fedora, RHEL, CentOS and compatible systems."""

from __future__ import annotations

import logging

from skadi.models.package import Package
from skadi.scanners.base import PackageScanner
from skadi.utils.platform import SystemInfo

logger = logging.getLogger(__name__)

QUERY_FORMAT = "%{NAME}\\t%{VERSION}\\t%{RELEASE}\\t%{ARCH}\\n"


class RpmScanner(PackageScanner):
    name = "rpm"
    ecosystem = "RPM"

    def is_available(self, system: SystemInfo) -> bool:
        if self.runner.which("rpm") is None:
            return False
        return system.family == "rpm" or system.distro_id in {
            "fedora",
            "rhel",
            "centos",
            "rocky",
            "almalinux",
        }

    def collect(self) -> list[Package]:
        result = self.runner.run("rpm", ["-qa", "--qf", QUERY_FORMAT])
        if result.not_found:
            logger.warning("rpm is not available; skipping RPM collector")
            return []
        if result.timed_out:
            logger.warning("rpm timed out; skipping RPM collector")
            return []
        if not result.ok:
            logger.warning("rpm failed (rc=%s): %s", result.returncode, result.stderr.strip())
            return []

        packages: list[Package] = []
        for line in result.stdout.splitlines():
            parts = line.split("\t")
            if len(parts) < 2 or not parts[0] or not parts[1]:
                continue
            name = parts[0].strip()
            version = parts[1].strip()
            release = parts[2].strip() if len(parts) > 2 else ""
            architecture = parts[3].strip() if len(parts) > 3 else None
            full_version = f"{version}-{release}" if release else version
            packages.append(
                Package(
                    name=name,
                    version=full_version,
                    ecosystem=self.ecosystem,
                    package_manager="rpm",
                    architecture=architecture or None,
                    source="rpm",
                    normalized_name=name.lower(),
                )
            )
        logger.info("RPM collector found %s packages", len(packages))
        return packages
