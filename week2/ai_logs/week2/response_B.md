# Experiment B — response of Claude Sonnet 5.5 (prompt_B_extended.md attached, sent 2026-12-19 16:43, finished ~16:44)

New incognito chat, first answer only. The code block is saved unchanged as `solution_B_original.py`.

```python
"""C6: ReplayWindow, a bounded-memory replay window (requirements section 5).

Per source the window keeps: current epoch, highest accepted sequence number
(`max`) and a W-bit bitmap. Bit i of the bitmap (i = 0..W-1) stands for
sequence number `max - i`; bit 0 is `max` itself. The window therefore covers
[max - W + 1, max]. State size depends only on the number of sources and W,
never on the length of the stream.

Rules R1-R10 of the specification are implemented as follows:
  R1  check() validates its input and raises ValueError.
  R2-R6  decided in exactly that order inside check().
  R7  check() is read-only.
  R8  mark() calls check() first and raises ValueError on TOO_OLD, before
      touching any state.
  R9  save()/load() round-trip the full state; any damage gives
      StateCorruptedError.
  R10 from_records() is "mark the rows in order"; rows that are already
      TOO_OLD at that point (older than the window) would not change the
      window and are skipped instead of raising.

Standard library only.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import os
import tempfile
import threading
from typing import Iterable

NEW = "NEW"
DUPLICATE = "DUPLICATE"
TOO_OLD = "TOO_OLD"

_MAX_SOURCE_BYTES = 255
_EPOCH_LIMIT = 2 ** 32
_SEQ_LIMIT = 2 ** 64

_FILE_MAGIC = b"OWTEL-REPLAYWINDOW-1"
_FORMAT_VERSION = 1


class StateCorruptedError(Exception):
    """Saved window state cannot be read or fails its checksum."""


def _validate_size(size: int) -> int:
    if isinstance(size, bool) or not isinstance(size, int) or size < 1:
        raise ValueError("size must be a positive integer")
    return size


def _validate(source: str, epoch: int, seq: int) -> None:
    """R1: raise ValueError on invalid input."""
    if not isinstance(source, str):
        raise ValueError("source must be a string")
    try:
        encoded = source.encode("utf-8")
    except UnicodeEncodeError as exc:  # e.g. lone surrogates
        raise ValueError("source is not valid UTF-8") from exc
    if not 1 <= len(encoded) <= _MAX_SOURCE_BYTES:
        raise ValueError("source must be 1..255 UTF-8 bytes")
    if isinstance(epoch, bool) or not isinstance(epoch, int) \
            or not 0 <= epoch < _EPOCH_LIMIT:
        raise ValueError("epoch must satisfy 0 <= epoch < 2**32")
    if isinstance(seq, bool) or not isinstance(seq, int) \
            or not 0 <= seq < _SEQ_LIMIT:
        raise ValueError("seq must satisfy 0 <= seq < 2**64")


class ReplayWindow:
    """Per-source sliding replay window with persistence."""

    def __init__(self, size: int = 64) -> None:
        self.size = _validate_size(size)
        self._mask = (1 << self.size) - 1
        # source -> [epoch, max, bitmap]
        self._state: dict[str, list[int]] = {}
        self._lock = threading.RLock()

    # ------------------------------------------------------------ check/mark

    def check(self, source: str, epoch: int, seq: int) -> str:
        """Return 'NEW', 'DUPLICATE' or 'TOO_OLD'. Never changes state."""
        _validate(source, epoch, seq)
        with self._lock:
            st = self._state.get(source)
            if st is None:                          # R2
                return NEW
            cur_epoch, top, bitmap = st
            if epoch > cur_epoch:                   # R3
                return NEW
            if epoch < cur_epoch:
                return TOO_OLD
            if seq > top:                           # R4
                return NEW
            if seq <= top - self.size:              # R5
                return TOO_OLD
            if (bitmap >> (top - seq)) & 1:         # R6
                return DUPLICATE
            return NEW

    def mark(self, source: str, epoch: int, seq: int) -> None:
        """Record an accepted frame. ValueError if check() would return TOO_OLD."""
        with self._lock:
            verdict = self.check(source, epoch, seq)   # also validates (R1)
            if verdict == TOO_OLD:                     # R8: nothing changes
                raise ValueError("frame is too old for the replay window")
            st = self._state.get(source)
            if st is None or epoch > st[0]:
                # unknown source or newer epoch: start a fresh window
                self._state[source] = [epoch, seq, 1]
                return
            top = st[1]
            if seq > top:
                shift = seq - top
                if shift >= self.size:
                    st[2] = 1
                else:
                    st[2] = ((st[2] << shift) | 1) & self._mask
                st[1] = seq
            else:
                st[2] |= 1 << (top - seq)              # no-op if DUPLICATE

    # ----------------------------------------------------------- persistence

    def _to_body(self) -> bytes:
        with self._lock:
            sources = {
                src: [st[0], st[1], format(st[2], "x")]
                for src, st in self._state.items()
            }
        body = {"version": _FORMAT_VERSION, "size": self.size, "sources": sources}
        return json.dumps(body, sort_keys=True, separators=(",", ":")).encode("utf-8")

    def save(self, path: str) -> None:
        """Atomic write (temp file + os.replace); file carries a SHA-256 checksum."""
        body = self._to_body()
        digest = hashlib.sha256(body).hexdigest().encode("ascii")
        blob = _FILE_MAGIC + b"\n" + digest + b"\n" + body

        path = os.fspath(path)
        directory = os.path.dirname(os.path.abspath(path))
        fd, tmp = tempfile.mkstemp(dir=directory, prefix=".replay-", suffix=".tmp")
        try:
            with os.fdopen(fd, "wb") as fh:
                fh.write(blob)
                fh.flush()
                os.fsync(fh.fileno())
            os.replace(tmp, path)
        except BaseException:
            try:
                os.unlink(tmp)
            except OSError:
                pass
            raise
        # Best effort: persist the directory entry too (not possible everywhere).
        try:
            dfd = os.open(directory, os.O_RDONLY)
            try:
                os.fsync(dfd)
            finally:
                os.close(dfd)
        except (OSError, AttributeError):
            pass

    @classmethod
    def load(cls, path: str, size: int = 64) -> "ReplayWindow":
        """StateCorruptedError if the file is unreadable or its checksum fails."""
        _validate_size(size)
        try:
            with open(os.fspath(path), "rb") as fh:
                data = fh.read()
        except OSError as exc:
            raise StateCorruptedError(f"cannot read state file: {exc}") from exc

        try:
            magic, digest, body = data.split(b"\n", 2)
            if magic != _FILE_MAGIC:
                raise ValueError("bad magic")
            expected = hashlib.sha256(body).hexdigest().encode("ascii")
            if not hmac.compare_digest(digest, expected):
                raise ValueError("checksum mismatch")
            doc = json.loads(body.decode("utf-8"))
            return cls._from_document(doc, size)
        except StateCorruptedError:
            raise
        except Exception as exc:
            raise StateCorruptedError(f"state file is damaged: {exc}") from exc

    @classmethod
    def _from_document(cls, doc: object, size: int) -> "ReplayWindow":
        if not isinstance(doc, dict) or doc.get("version") != _FORMAT_VERSION:
            raise ValueError("unsupported document")
        saved_size = doc.get("size")
        sources = doc.get("sources")
        if isinstance(saved_size, bool) or not isinstance(saved_size, int) \
                or saved_size < 1 or not isinstance(sources, dict):
            raise ValueError("malformed document")

        win = cls(size)
        for src, entry in sources.items():
            if not isinstance(entry, list) or len(entry) != 3:
                raise ValueError("malformed entry")
            epoch, top, hexmap = entry
            _validate(src, epoch, top)
            if not isinstance(hexmap, str):
                raise ValueError("malformed bitmap")
            bitmap = int(hexmap, 16)
            if bitmap < 0 or bitmap >> saved_size:
                raise ValueError("bitmap wider than window")
            if not bitmap & 1:
                raise ValueError("highest sequence number must be marked")

            if saved_size > size:
                bitmap &= win._mask                    # shrink window
            elif saved_size < size:
                # Bits for older numbers were never recorded: treat them as
                # already seen (conservative; DUPLICATE leads to a DB lookup).
                for i in range(saved_size, size):
                    if top - i >= 0:
                        bitmap |= 1 << i
            win._state[src] = [epoch, top, bitmap]
        return win

    # --------------------------------------------------------------- rebuild

    @classmethod
    def from_records(cls, rows: Iterable, size: int = 64) -> "ReplayWindow":
        """Rebuild from (source, epoch, seq) rows of the records table.

        Equivalent to marking the rows in the given order. Rows may be
        tuples/lists or mappings with 'source', 'epoch' and 'seq' keys (such as
        Store.records()). Rows already older than the window are ignored, as
        they would not change it.
        """
        win = cls(size)
        for row in rows:
            if isinstance(row, dict):
                source, epoch, seq = row["source"], row["epoch"], row["seq"]
            else:
                source, epoch, seq = row[0], row[1], row[2]
            if win.check(source, epoch, seq) != TOO_OLD:
                win.mark(source, epoch, seq)
        return win

    # ------------------------------------------------------------ accounting

    def state_size_bytes(self) -> int:
        """Logical size of the state, independent of stream length.

        Per source: UTF-8 source id + 4 bytes epoch + 8 bytes max
        + ceil(W / 8) bytes bitmap. At W = 64 this is at most 275 bytes per
        source (<= 300), and it only changes when sources are added.
        """
        bitmap_bytes = (self.size + 7) // 8
        with self._lock:
            return sum(len(src.encode("utf-8")) + 4 + 8 + bitmap_bytes
                       for src in self._state)
```

I did not run this against the tests. Two things the spec left open:

* Size accounting: `state_size_bytes()` counts logical bytes per source rather than using `sys.getsizeof`. That keeps the value exactly equal across stream lengths for AC-12.
* Changed `size` on load: if the saved window size differs from the `size` passed to `load`, the window is shrunk by masking. When it is enlarged, the older numbers that were never recorded are treated as already seen. That choice errs toward DUPLICATE, which just triggers a database lookup.

Remember to remove the module-level `xfail` marker from `tests/dev/test_replay_window_dev.py`.
