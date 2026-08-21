"""Package scanner interface."""

from __future__ import annotations

from abc import ABC, abstractmethod

from skadi.models.package import Package
from skadi.utils.commands import CommandRunner
from skadi.utils.platform import SystemInfo


class PackageScanner(ABC):
    """Collect installed packages from one package manager."""

    name: str
    ecosystem: str

    def __init__(self, runner: CommandRunner | None = None) -> None:
        self.runner = runner or CommandRunner()

    @abstractmethod
    def is_available(self, system: SystemInfo) -> bool:
        """Return True when this scanner can run on the current host."""

    @abstractmethod
    def collect(self) -> list[Package]:
        """Enumerate installed packages. Must not modify the system."""
