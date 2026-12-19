"""C6: ReplayWindow — experimental functionality (Week 2). Interface only in Week 1.

Spec: docs/requirements.md, Section 5 (rules R1–R10).
"""
from __future__ import annotations


class StateCorruptedError(Exception):
    """Saved window state cannot be read or fails its checksum."""


class ReplayWindow:
    def __init__(self, size: int = 64) -> None:
        self.size = size

    def check(self, source: str, epoch: int, seq: int) -> str:
        """Return 'NEW', 'DUPLICATE' or 'TOO_OLD'. Never changes state."""
        raise NotImplementedError

    def mark(self, source: str, epoch: int, seq: int) -> None:
        """Record an accepted frame. ValueError if check() would return TOO_OLD."""
        raise NotImplementedError

    def save(self, path: str) -> None:
        """Atomic write (temp file + os.replace); file carries a SHA-256 checksum."""
        raise NotImplementedError

    @classmethod
    def load(cls, path: str, size: int = 64) -> "ReplayWindow":
        """StateCorruptedError if the file is unreadable or its checksum fails."""
        raise NotImplementedError

    @classmethod
    def from_records(cls, rows, size: int = 64) -> "ReplayWindow":
        """Rebuild from (source, epoch, seq) rows of the records table."""
        raise NotImplementedError

    def state_size_bytes(self) -> int:
        raise NotImplementedError
