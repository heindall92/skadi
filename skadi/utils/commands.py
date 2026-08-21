"""Safe subprocess helpers. Never uses a shell and never runs destructive commands."""

from __future__ import annotations

import shutil
import subprocess
from dataclasses import dataclass
from collections.abc import Sequence

from skadi.constants import DEFAULT_COMMAND_TIMEOUT


@dataclass(frozen=True)
class CommandResult:
    executable: str
    args: tuple[str, ...]
    returncode: int | None
    stdout: str
    stderr: str
    timed_out: bool = False
    not_found: bool = False

    @property
    def ok(self) -> bool:
        return not self.not_found and not self.timed_out and self.returncode == 0


class CommandRunner:
    """Thin wrapper around ``subprocess.run`` so scanners stay testable."""

    def which(self, executable: str) -> str | None:
        return shutil.which(executable)

    def run(
        self,
        executable: str,
        args: Sequence[str] = (),
        timeout: int = DEFAULT_COMMAND_TIMEOUT,
    ) -> CommandResult:
        resolved = self.which(executable)
        if resolved is None:
            return CommandResult(
                executable=executable,
                args=tuple(args),
                returncode=None,
                stdout="",
                stderr=f"{executable} not found on PATH",
                not_found=True,
            )
        try:
            completed = subprocess.run(
                [resolved, *args],
                capture_output=True,
                text=True,
                timeout=timeout,
                check=False,
                shell=False,
            )
        except subprocess.TimeoutExpired as exc:
            stdout = exc.stdout.decode("utf-8", errors="replace") if isinstance(exc.stdout, bytes) else (exc.stdout or "")
            stderr = exc.stderr.decode("utf-8", errors="replace") if isinstance(exc.stderr, bytes) else (exc.stderr or "")
            return CommandResult(
                executable=resolved,
                args=tuple(args),
                returncode=None,
                stdout=stdout,
                stderr=stderr or f"timed out after {timeout}s",
                timed_out=True,
            )
        except OSError as exc:
            return CommandResult(
                executable=resolved,
                args=tuple(args),
                returncode=None,
                stdout="",
                stderr=str(exc),
                not_found=True,
            )
        return CommandResult(
            executable=resolved,
            args=tuple(args),
            returncode=completed.returncode,
            stdout=completed.stdout or "",
            stderr=completed.stderr or "",
        )
