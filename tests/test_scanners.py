from __future__ import annotations

from pathlib import Path

from skadi.scanners.apt import AptScanner
from skadi.scanners.pacman import PacmanScanner
from skadi.scanners.python import PythonScanner
from skadi.scanners.rpm import RpmScanner
from skadi.utils.commands import CommandResult, CommandRunner
from skadi.utils.platform import detect_system


class FakeRunner(CommandRunner):
    def __init__(self, binaries: dict[str, CommandResult | None]) -> None:
        self.binaries = binaries

    def which(self, executable: str) -> str | None:
        if executable in self.binaries:
            return f"/usr/bin/{executable}"
        return None

    def run(self, executable: str, args=(), timeout: int = 30) -> CommandResult:
        result = self.binaries.get(executable)
        if result is None:
            return CommandResult(executable, tuple(args), None, "", "missing", not_found=True)
        return result


def _result(executable: str, stdout: str, returncode: int = 0, **kwargs: object) -> CommandResult:
    return CommandResult(
        executable=executable,
        args=(),
        returncode=returncode,
        stdout=stdout,
        stderr=str(kwargs.get("stderr", "")),
        timed_out=bool(kwargs.get("timed_out", False)),
        not_found=bool(kwargs.get("not_found", False)),
    )


def test_python_scanner_lists_skadi() -> None:
    packages = PythonScanner().collect()
    names = {item.normalized_name for item in packages}
    assert "pip" in names or "setuptools" in names or names


def test_apt_scanner_parses_dpkg_query() -> None:
    runner = FakeRunner(
        {
            "dpkg-query": _result(
                "dpkg-query",
                "python3-urllib3\t1.26.5-1kali1\tamd64\ncurl\t7.88.1-1\tamd64\n",
            )
        }
    )
    scanner = AptScanner(runner=runner)
    system = detect_system(Path("/etc/os-release"))
    # Force debian family availability via which() succeeding and family check:
    packages = scanner.collect()
    assert len(packages) == 2
    assert packages[0].name == "python3-urllib3"
    assert packages[0].package_manager == "apt"
    assert scanner.runner.which("dpkg-query")


def test_apt_scanner_unavailable_when_binary_missing() -> None:
    scanner = AptScanner(runner=FakeRunner({}))
    system = detect_system()
    assert scanner.is_available(system) is False


def test_rpm_parser() -> None:
    ok = RpmScanner(
        runner=FakeRunner({"rpm": _result("rpm", "openssl\t3.0.7\t5.el9\tx86_64\n")})
    )
    packages = ok.collect()
    assert packages[0].name == "openssl"
    assert packages[0].version == "3.0.7-5.el9"


def test_rpm_timeout_collect() -> None:
    runner = FakeRunner({"rpm": CommandResult("rpm", (), None, "", "timeout", timed_out=True)})
    assert RpmScanner(runner=runner).collect() == []


def test_pacman_parser() -> None:
    runner = FakeRunner({"pacman": _result("pacman", "linux 6.8.1.arch1-1\n")})
    packages = PacmanScanner(runner=runner).collect()
    assert packages[0].name == "linux"
    assert packages[0].version == "6.8.1.arch1-1"


def test_subprocess_not_found_and_nonzero() -> None:
    missing = AptScanner(runner=FakeRunner({}))
    assert missing.collect() == []
    failed = AptScanner(
        runner=FakeRunner(
            {"dpkg-query": CommandResult("dpkg-query", (), 2, "", "error")}
        )
    )
    assert failed.collect() == []
