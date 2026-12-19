# Experiment A — response of Claude Sonnet 5.5 (prompt_A_minimal.md attached, sent 2026-12-19 16:39, finished ~16:41)

New incognito chat, first answer only. The answer consisted of one Python code block (saved unchanged as `solution_A_original.py`).

```python
"""owtel/replay_window.py

Bounded-memory replay window, kept per source.

Per source the state is: current epoch, highest accepted sequence number
(max) and a W-bit bitmap covering [max - W + 1, max]. Bit i (0-based) of the
bitmap stands for sequence number (max - i). The state size does not depend
on the length of the stream.
"""

from __future__ import annotations

import hashlib
import json
import os
import tempfile

__all__ = ["StateCorruptedError", "ReplayWindow"]

_MAX_EPOCH = 1 << 32
_MAX_SEQ = 1 << 64
_MAX_SOURCE_BYTES = 255
_FORMAT_VERSION = 1


class StateCorruptedError(Exception):
    """Raised when a saved window file is unreadable or fails its checksum."""


class ReplayWindow:
    def __init__(self, size: int = 64) -> None:
        if isinstance(size, bool) or not isinstance(size, int) or size < 1:
            raise ValueError("size must be a positive integer")
        self._size = size
        self._mask = (1 << size) - 1
        # source -> [epoch, max, bitmap]
        self._state: dict[str, list[int]] = {}

    # ------------------------------------------------------------------ #
    # validation
    # ------------------------------------------------------------------ #
    @staticmethod
    def _validate(source, epoch, seq) -> None:
        if not isinstance(source, str) or not source:
            raise ValueError("source must be a non-empty string")
        try:
            encoded = source.encode("utf-8")
        except UnicodeEncodeError as exc:  # e.g. lone surrogates
            raise ValueError("source is not valid UTF-8") from exc
        if len(encoded) > _MAX_SOURCE_BYTES:
            raise ValueError("source longer than 255 UTF-8 bytes")
        if isinstance(epoch, bool) or not isinstance(epoch, int):
            raise ValueError("epoch must be an integer")
        if isinstance(seq, bool) or not isinstance(seq, int):
            raise ValueError("seq must be an integer")
        if not (0 <= epoch < _MAX_EPOCH):
            raise ValueError("epoch out of range")
        if not (0 <= seq < _MAX_SEQ):
            raise ValueError("seq out of range")

    # ------------------------------------------------------------------ #
    # decision logic (pure)
    # ------------------------------------------------------------------ #
    def _decide(self, source: str, epoch: int, seq: int) -> str:
        entry = self._state.get(source)
        if entry is None:                       # R2
            return "NEW"
        cur_epoch, cur_max, bitmap = entry
        if epoch > cur_epoch:                   # R3
            return "NEW"
        if epoch < cur_epoch:
            return "TOO_OLD"
        if seq > cur_max:                       # R4
            return "NEW"
        if seq <= cur_max - self._size:         # R5
            return "TOO_OLD"
        # R6
        if (bitmap >> (cur_max - seq)) & 1:
            return "DUPLICATE"
        return "NEW"

    def check(self, source: str, epoch: int, seq: int) -> str:
        """Return 'NEW', 'DUPLICATE' or 'TOO_OLD'. Never changes state."""
        self._validate(source, epoch, seq)      # R1
        return self._decide(source, epoch, seq)

    # ------------------------------------------------------------------ #
    # mutation
    # ------------------------------------------------------------------ #
    def mark(self, source: str, epoch: int, seq: int) -> None:
        """Record an accepted frame. ValueError if check() would return TOO_OLD."""
        self._validate(source, epoch, seq)
        if self._decide(source, epoch, seq) == "TOO_OLD":   # R8
            raise ValueError("frame is TOO_OLD")

        entry = self._state.get(source)
        if entry is None or epoch > entry[0]:
            # new source or new epoch: the window restarts at this frame
            self._state[source] = [epoch, seq, 1]
            return

        cur_max = entry[1]
        if seq > cur_max:
            shift = seq - cur_max
            if shift >= self._size:
                entry[2] = 1
            else:
                entry[2] = ((entry[2] << shift) | 1) & self._mask
            entry[1] = seq
        else:
            entry[2] |= 1 << (cur_max - seq)

    # ------------------------------------------------------------------ #
    # persistence
    # ------------------------------------------------------------------ #
    def _payload(self) -> dict:
        return {
            "version": _FORMAT_VERSION,
            "size": self._size,
            "sources": {
                src: [e[0], e[1], format(e[2], "x")]
                for src, e in sorted(self._state.items())
            },
        }

    @staticmethod
    def _canonical(payload: dict) -> bytes:
        return json.dumps(
            payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True
        ).encode("ascii")

    def save(self, path: str) -> None:
        """Atomic write (temp file + os.replace); file carries a SHA-256 checksum."""
        path = os.fspath(path)
        payload = self._payload()
        body = self._canonical(payload)
        digest = hashlib.sha256(body).hexdigest()
        document = json.dumps(
            {"sha256": digest, "payload": payload},
            sort_keys=True, separators=(",", ":"), ensure_ascii=True,
        ).encode("ascii")

        directory = os.path.dirname(os.path.abspath(path))
        fd, tmp_path = tempfile.mkstemp(
            dir=directory, prefix=".replay_window.", suffix=".tmp"
        )
        try:
            with os.fdopen(fd, "wb") as fh:
                fh.write(document)
                fh.flush()
                os.fsync(fh.fileno())
            os.replace(tmp_path, path)
        except BaseException:
            try:
                os.unlink(tmp_path)
            except OSError:
                pass
            raise
        # best effort: make the rename durable
        try:
            dir_fd = os.open(directory, os.O_RDONLY)
            try:
                os.fsync(dir_fd)
            finally:
                os.close(dir_fd)
        except (OSError, AttributeError):
            pass

    @classmethod
    def load(cls, path: str, size: int = 64) -> "ReplayWindow":
        """StateCorruptedError if the file is unreadable or its checksum fails."""
        try:
            with open(os.fspath(path), "rb") as fh:
                raw = fh.read()
            document = json.loads(raw.decode("ascii"))
            if not isinstance(document, dict):
                raise ValueError("bad document")
            digest = document["sha256"]
            payload = document["payload"]
            if not isinstance(digest, str) or not isinstance(payload, dict):
                raise ValueError("bad document")
            if hashlib.sha256(cls._canonical(payload)).hexdigest() != digest:
                raise ValueError("checksum mismatch")
            if payload.get("version") != _FORMAT_VERSION:
                raise ValueError("unsupported version")
            stored_size = payload["size"]
            if isinstance(stored_size, bool) or not isinstance(stored_size, int):
                raise ValueError("bad size")
            if stored_size != size:
                raise ValueError("window size mismatch")

            window = cls(size)
            sources = payload["sources"]
            if not isinstance(sources, dict):
                raise ValueError("bad sources")
            for src, item in sources.items():
                if not isinstance(item, list) or len(item) != 3:
                    raise ValueError("bad entry")
                epoch, mx, bits_hex = item
                if not isinstance(bits_hex, str):
                    raise ValueError("bad bitmap")
                bitmap = int(bits_hex, 16)
                cls._validate(src, epoch, mx)
                if bitmap < 0 or bitmap > window._mask:
                    raise ValueError("bitmap too wide")
                if not (bitmap & 1):
                    raise ValueError("bit for max must be set")
                if mx < size - 1 and (bitmap >> (mx + 1)) != 0:
                    raise ValueError("bits below sequence 0")
                window._state[src] = [epoch, mx, bitmap]
            return window
        except StateCorruptedError:
            raise
        except Exception as exc:  # OSError, ValueError, KeyError, TypeError, ...
            raise StateCorruptedError(f"cannot load state from {path!r}: {exc}") from exc

    @classmethod
    def from_records(cls, rows, size: int = 64) -> "ReplayWindow":
        """Rebuild from (source, epoch, seq) rows of the records table.

        Equivalent to marking the rows in order; rows that would be TOO_OLD
        at that point (stale epoch or fallen out of the window) are skipped,
        since they cannot influence the window.
        """
        window = cls(size)
        for source, epoch, seq in rows:
            window._validate(source, epoch, seq)
            if window._decide(source, epoch, seq) == "TOO_OLD":
                continue
            window.mark(source, epoch, seq)
        return window

    # ------------------------------------------------------------------ #
    # introspection
    # ------------------------------------------------------------------ #
    def state_size_bytes(self) -> int:
        """Size of the logical state, independent of stream length.

        Per source: UTF-8 length of the source name, 4 bytes epoch,
        8 bytes max, ceil(W / 8) bytes bitmap. At W = 64 and a source name
        of at most 255 bytes this is at most 275 bytes per source, within
        the 300-byte bound of AC-12 (for realistic names far less).
        """
        bitmap_bytes = (self._size + 7) // 8
        total = 0
        for source in self._state:
            total += len(source.encode("utf-8")) + 4 + 8 + bitmap_bytes
        return total
```
