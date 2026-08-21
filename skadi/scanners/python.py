"""Python package collector using importlib.metadata."""

from __future__ import annotations

import logging
from importlib import metadata

from packaging.utils import canonicalize_name

from skadi.models.package import Package
from skadi.scanners.base import PackageScanner
from skadi.utils.platform import SystemInfo

logger = logging.getLogger(__name__)


class PythonScanner(PackageScanner):
    name = "python"
    ecosystem = "PyPI"

    def is_available(self, system: SystemInfo) -> bool:
        return True

    def collect(self) -> list[Package]:
        packages: list[Package] = []
        seen: set[str] = set()
        try:
            distributions = list(metadata.distributions())
        except Exception as exc:  # pragma: no cover - extremely rare
            logger.warning("Python package enumeration failed: %s", exc)
            return []

        for dist in distributions:
            name = dist.metadata.get("Name") or dist.metadata.get("Summary") or ""
            version = dist.version or ""
            if not name or not version:
                continue
            try:
                normalized = canonicalize_name(name)
            except Exception:
                normalized = name.lower()
            if normalized in seen:
                continue
            seen.add(normalized)
            packages.append(
                Package(
                    name=name,
                    version=version,
                    ecosystem=self.ecosystem,
                    package_manager="pip",
                    architecture=None,
                    source="importlib.metadata",
                    distribution=dist.metadata.get("Home-page"),
                    normalized_name=normalized,
                )
            )
        packages.sort(key=lambda item: item.normalized_name)
        logger.info("Python collector found %s distributions", len(packages))
        return packages
