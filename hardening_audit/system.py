"""Read-only access to a system. A different root allows auditing a mounted image, and testing."""

from __future__ import annotations

import stat
from pathlib import Path


class System:
    def __init__(self, root: Path = Path("/")) -> None:
        self.root = root

    def path(self, name: str) -> Path:
        return self.root / name.lstrip("/")

    def read(self, name: str) -> str | None:
        try:
            return self.path(name).read_text(encoding="utf-8", errors="replace")
        except OSError:
            return None

    def glob(self, pattern: str) -> list[str]:
        try:
            return sorted("/" + p.relative_to(self.root).as_posix() for p in self.root.glob(pattern.lstrip("/")))
        except OSError:
            return []

    def mode(self, name: str) -> int | None:
        try:
            return stat.S_IMODE(self.path(name).stat().st_mode)
        except OSError:
            return None

    def sysctl(self, key: str) -> str | None:
        value = self.read("/proc/sys/" + key.replace(".", "/"))
        return value.strip() if value is not None else None
