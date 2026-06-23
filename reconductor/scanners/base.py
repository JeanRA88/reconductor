"""Scanner protocol and nmap detection helpers."""

from __future__ import annotations

import shutil
import subprocess
from typing import Protocol, runtime_checkable

from ..config import Config
from ..models import Host


@runtime_checkable
class Scanner(Protocol):
    """The contract every port-scan backend implements.

    A scanner takes a list of target specs and returns one :class:`Host` per
    target that is up. How it gets there — shelling out to nmap or using the
    builtin async scanner — is an implementation detail the engine never sees.
    """

    name: str

    async def scan(self, targets: list[str], config: Config) -> list[Host]:
        ...


def nmap_available() -> bool:
    """True if an ``nmap`` binary is on PATH."""

    return shutil.which("nmap") is not None


def nmap_version() -> str:
    """Best-effort nmap version string, or empty if it cannot be determined."""

    if not nmap_available():
        return ""
    try:
        out = subprocess.run(
            ["nmap", "--version"],
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return ""
    first_line = out.stdout.splitlines()[0] if out.stdout else ""
    return first_line.strip()
