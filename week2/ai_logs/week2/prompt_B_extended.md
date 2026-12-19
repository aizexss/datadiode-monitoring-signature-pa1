# Task: implement `ReplayWindow` (module `owtel/replay_window.py`)

Write the complete Python 3.11+ module `owtel/replay_window.py` that implements the
specification below. Use only the Python standard library. The module must define
`StateCorruptedError` and `ReplayWindow` with exactly the interface given.

Formulas:
- The window of a source covers sequence numbers [max − W + 1, max], where max is the
  highest accepted sequence number in the current epoch and W is the window size.
- TOO_OLD if seq ≤ max − W (same epoch) or epoch < current epoch.
- State per source: current epoch, max, a W-bit bitmap; size must not depend on stream length.

## 5. Experimental functionality

**C6 ReplayWindow** — a bounded-memory replay window placed in front of the database lookup. It keeps, per source, the current epoch, the highest accepted sequence number and a bitmap of the last W numbers, and survives receiver restarts.


**Interface:**

```python
class StateCorruptedError(Exception): ...

class ReplayWindow:
    def __init__(self, size: int = 64) -> None: ...
    def check(self, source: str, epoch: int, seq: int) -> str:
        """Return 'NEW', 'DUPLICATE' or 'TOO_OLD'. Never changes state."""
    def mark(self, source: str, epoch: int, seq: int) -> None:
        """Record an accepted frame. ValueError if check() would return TOO_OLD."""
    def save(self, path: str) -> None:
        """Atomic write (temp file + os.replace); file carries a SHA-256 checksum."""
    @classmethod
    def load(cls, path: str, size: int = 64) -> "ReplayWindow":
        """StateCorruptedError if the file is unreadable or its checksum fails."""
    @classmethod
    def from_records(cls, rows, size: int = 64) -> "ReplayWindow":
        """Rebuild from (source, epoch, seq) rows of the records table."""
    def state_size_bytes(self) -> int: ...
```

| Method | Purpose |
|---|---|
| `check` | Asks "is this frame new?" without changing anything |
| `mark` | Remembers a frame after it has been accepted (FORWARD) |
| `save` / `load` | Store the window on disk and read it back after a receiver restart |
| `from_records` | Rebuild the window from the database if the saved file is missing or damaged |
| `state_size_bytes` | Report the memory used, to verify AC-12 |

**Rules of `check`, in order:**

- **R1.** Invalid input → `ValueError`: source must be a non-empty string of at most 255 UTF-8 bytes; 0 ≤ epoch < 2^32; 0 ≤ seq < 2^64.
- **R2.** Unknown source → NEW.
- **R3.** epoch > current epoch → NEW; epoch < current epoch → TOO_OLD.
- **R4.** seq > max → NEW.
- **R5.** seq ≤ max − W → TOO_OLD.
- **R6.** Bit for seq is set → DUPLICATE; otherwise → NEW.

**Other rules:** **R7** — `check` never changes state; **R8** — `mark` of a TOO_OLD frame raises `ValueError` and changes nothing; **R9** — `save` → `load` restores the same decisions; a damaged file raises `StateCorruptedError`; **R10** — `from_records` rebuilds the same window as marking the rows in order.

**Integration with the verifier (Week 2):** TOO_OLD → QUARANTINE / TOO_OLD; DUPLICATE → database lookup to distinguish DUPLICATE from CONFLICT; NEW → INSERT (UNIQUE stays as a backstop), then `mark` and `save`. If `load` fails, the receiver rebuilds the window with `from_records` and logs STATE_REBUILT.

### Acceptance criteria for this module

| ID | Criterion | Verification | Pass condition | Comp. |
|----|--------------------------|--------|--------|----|
| AC-11 | On a seeded stream with reorder depth < W, for every verified frame with seq inside the window, `check` returns NEW if and only if the ID is absent from `records`, and DUPLICATE if and only if it is present. | seeded run, compare | 0 mismatches | C6, C4 |
| AC-12 | For the same set of k sources, `state_size_bytes()` is identical after streams of 10^3, 10^4 and 10^5 frames, and is ≤ k × 300 bytes at W = 64. | measurement | equal sizes; bound holds | C6 |
| AC-13 | For a stream split at any point, decisions of one window over the whole stream equal decisions of window(prefix) → `save` → `load` → (suffix). | test over several split points | identical decision sequences | C6 |

## Project context

# Project context (for the AI assistant)

This file is the project context given to the AI assistant during development
(Task 2) and in Experiment B. Experiment A receives only Section 5 of
`docs/requirements.md` and the task text.

## 1. Purpose
Receiver-side verification of telemetry arriving over a one-way channel:
integrity (SHA-256), authenticity (Ed25519), duplicate and conflict detection
by frame ID, with every decision logged. Telemetry sources are simulated
components of a CHP plant (`BOILER-01`, `TURBINE-01`). Data are synthetic.

## 2. Structure (inside `week1/`)
```
src/owtel/
  frame.py         # frame format: build_unsigned(), decode() -> Frame, FrameError
  tx.py            # C1 Packer.pack(source, payload) -> bytes; send_log
  channel_sim.py   # C2 ChannelSim(seed, ...).send(bytes) / receive() -> bytes | None
  rx_verify.py     # C3 verify(data, keys) -> Decision (pure)
  store.py         # C4 Store.apply(decision, received_at) -> final verdict
  api.py           # C5 route(store, method, path) -> (status, json); serve()
  replay_window.py # C6 ReplayWindow — interface only until Week 2
  run_demo.py      # seeded end-to-end run -> runs/<run_id>.json
tests/proto/       # prototype tests (AC-01…AC-10, API)
tests/dev/         # DT-1…DT-6 for ReplayWindow
docs/              # requirements, context, development log
```

## 3. Interfaces
| Component | Interface | Notes |
|---|---|---|
| frame | `build_unsigned(source, epoch, seq, ts_ms, payload) -> bytes`, `decode(data) -> Frame` | `decode` raises only `FrameError(reason)` |
| C1 | `Packer(keys, epochs, clock).pack(source, payload) -> bytes` | appends to `send_log` |
| C2 | `ChannelSim(seed, drop, dup, reorder, reorder_depth, corrupt, forge, attacker_key)` | deterministic by seed |
| C3 | `verify(data: bytes, keys: dict[str, Ed25519PublicKey]) -> Decision` | `Decision(verdict, reason, frame_sha256, frame)`; verdict `VERIFIED` or `QUARANTINE` |
| C4 | `Store(path, run_id, quarantine_limit).apply(decision, received_at) -> str` | returns FORWARD / DUPLICATE / CONFLICT / QUARANTINE |
| C5 | `route(store, method, path)` | GET only; other methods → 405 |
| C6 | `ReplayWindow(size)`: `check`, `mark`, `save`, `load`, `from_records`, `state_size_bytes` | rules R1–R10, requirements §5 |

## 4. Data formats
Frame layout, decision table, storage tables: `docs/requirements.md` §3.

## 5. Dependencies
Python 3.11+, `cryptography` (Ed25519), `pytest`. Standard library: `sqlite3`,
`hashlib`, `http.server`, `json`, `random`.

## 6. Conventions
- Core functions are pure and tested without network or disk.
- `records` is the source of truth; only verified frames change it.
- Every run is reproducible from seed + commit (`runs/*.json`).

## Existing source code and interfaces

### File `src/owtel/frame.py`
```python
"""Frame format (requirements section 3). Numbers are big-endian.

Layout:
    MAGIC(2) VER(1) SRC_LEN(1) SOURCE_ID(SRC_LEN) EPOCH(4) SEQ(8) TS_MS(8)
    LEN(4) SHA256(32) PAYLOAD(LEN) SIG(64)

The signature covers every byte from MAGIC to the end of PAYLOAD.
"""
from __future__ import annotations

import hashlib
import struct
from dataclasses import dataclass

MAGIC = 0x4F57
VERSION = 1
MAX_PAYLOAD = 4096
HASH_LEN = 32
SIG_LEN = 64

_PREFIX = struct.Struct(">HBB")             # MAGIC, VER, SRC_LEN
_FIXED = struct.Struct(">IQQI32s")          # EPOCH, SEQ, TS_MS, LEN, SHA256
_PREFIX_LEN = _PREFIX.size                  # 4
_FIXED_LEN = _FIXED.size                    # 56

MALFORMED = "MALFORMED"
UNSUPPORTED_VERSION = "UNSUPPORTED_VERSION"


class FrameError(Exception):
    """Raised by decode(); `reason` is MALFORMED or UNSUPPORTED_VERSION."""

    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


@dataclass(frozen=True)
class Frame:
    magic: int
    version: int
    source_id: str
    epoch: int
    seq: int
    ts_ms: int
    length: int
    sha256: bytes          # SHA256 field as transmitted (32 bytes)
    payload: bytes
    signature: bytes       # 64 bytes
    signed_bytes: bytes    # bytes from MAGIC to the end of PAYLOAD

    @property
    def frame_id(self) -> tuple[str, int, int]:
        return (self.source_id, self.epoch, self.seq)


def build_unsigned(source: str, epoch: int, seq: int, ts_ms: int,
                   payload: bytes) -> bytes:
    """Return the frame bytes from MAGIC to the end of PAYLOAD (no SIG).

    Computes the SHA256 field from `payload`. Raises ValueError on invalid input.
    """
    if not isinstance(source, str):
        raise ValueError("source must be a string")
    src = source.encode("utf-8")
    if not 1 <= len(src) <= 255:
        raise ValueError("source must be 1..255 UTF-8 bytes")
    if not isinstance(epoch, int) or not 0 <= epoch < 2**32:
        raise ValueError("epoch out of range")
    if not isinstance(seq, int) or not 0 <= seq < 2**64:
        raise ValueError("seq out of range")
    if not isinstance(ts_ms, int) or not 0 <= ts_ms < 2**64:
        raise ValueError("ts_ms out of range")
    if not isinstance(payload, (bytes, bytearray, memoryview)):
        raise ValueError("payload must be bytes")
    payload = bytes(payload)
    if len(payload) > MAX_PAYLOAD:
        raise ValueError(f"payload longer than {MAX_PAYLOAD} bytes")
    digest = hashlib.sha256(payload).digest()
    return (
        _PREFIX.pack(MAGIC, VERSION, len(src))
        + src
        + _FIXED.pack(epoch, seq, ts_ms, len(payload), digest)
        + payload
    )


def decode(data: bytes) -> Frame:
    """Parse received bytes into a Frame.

    Checks structure only (not hash, not signature). Raises nothing except
    FrameError: MALFORMED or UNSUPPORTED_VERSION.
    """
    try:
        return _decode(data)
    except FrameError:
        raise
    except Exception as exc:  # defensive: decode must only raise FrameError
        raise FrameError(MALFORMED) from exc


def _decode(data: bytes) -> Frame:
    if not isinstance(data, (bytes, bytearray, memoryview)):
        raise FrameError(MALFORMED)
    raw = bytes(data)

    if len(raw) < 3:
        raise FrameError(MALFORMED)
    if int.from_bytes(raw[0:2], "big") != MAGIC:
        raise FrameError(MALFORMED)
    if raw[2] != VERSION:
        raise FrameError(UNSUPPORTED_VERSION)

    if len(raw) < _PREFIX_LEN:
        raise FrameError(MALFORMED)
    magic, version, src_len = _PREFIX.unpack_from(raw, 0)
    if src_len == 0:
        raise FrameError(MALFORMED)

    fixed_pos = _PREFIX_LEN + src_len
    payload_pos = fixed_pos + _FIXED_LEN
    if len(raw) < payload_pos + SIG_LEN:
        raise FrameError(MALFORMED)

    try:
        source_id = raw[_PREFIX_LEN:fixed_pos].decode("utf-8")
    except UnicodeDecodeError:
        raise FrameError(MALFORMED) from None

    epoch, seq, ts_ms, length, sha = _FIXED.unpack_from(raw, fixed_pos)
    if length > MAX_PAYLOAD:
        raise FrameError(MALFORMED)
    sig_pos = payload_pos + length
    if len(raw) != sig_pos + SIG_LEN:
        raise FrameError(MALFORMED)

    return Frame(
        magic=magic,
        version=version,
        source_id=source_id,
        epoch=epoch,
        seq=seq,
        ts_ms=ts_ms,
        length=length,
        sha256=sha,
        payload=raw[payload_pos:sig_pos],
        signature=raw[sig_pos:],
        signed_bytes=raw[:sig_pos],
    )
```

### File `src/owtel/rx_verify.py`
```python
"""C3 RX verifier: pure function, no network, no disk.

Check order: structure (decode) -> SHA-256 of PAYLOAD -> known source -> signature.
No exception leaves verify().
"""
from __future__ import annotations

import hashlib
from dataclasses import dataclass
from typing import Mapping

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from .frame import MALFORMED, UNSUPPORTED_VERSION, Frame, FrameError, decode

VERIFIED = "VERIFIED"
QUARANTINE = "QUARANTINE"

HASH_MISMATCH = "HASH_MISMATCH"
UNKNOWN_SOURCE = "UNKNOWN_SOURCE"
BAD_SIGNATURE = "BAD_SIGNATURE"


@dataclass(frozen=True)
class Decision:
    verdict: str                 # VERIFIED or QUARANTINE
    reason: str | None           # None when VERIFIED
    frame_sha256: str            # hex SHA-256 of all received bytes
    frame: Frame | None          # decoded frame if decoding succeeded


def verify(data: bytes, keys: Mapping[str, Ed25519PublicKey]) -> Decision:
    """Verify received bytes. Never raises."""
    try:
        raw = bytes(data) if isinstance(data, (bytes, bytearray, memoryview)) else b""
    except Exception:            # e.g. a released memoryview
        raw = b""
    digest = hashlib.sha256(raw).hexdigest()
    frame: Frame | None = None
    try:
        try:
            frame = decode(raw)  # decode the same bytes that were hashed
        except FrameError as exc:
            return Decision(QUARANTINE, exc.reason, digest, None)

        if hashlib.sha256(frame.payload).digest() != frame.sha256:
            return Decision(QUARANTINE, HASH_MISMATCH, digest, frame)

        key = keys.get(frame.source_id)
        if key is None:
            return Decision(QUARANTINE, UNKNOWN_SOURCE, digest, frame)

        try:
            key.verify(frame.signature, frame.signed_bytes)
        except Exception:        # InvalidSignature, or a key that cannot verify
            return Decision(QUARANTINE, BAD_SIGNATURE, digest, frame)

        return Decision(VERIFIED, None, digest, frame)
    except Exception:            # backstop: AC-10 forbids any exception
        return Decision(QUARANTINE, MALFORMED, digest, frame)
```

### File `src/owtel/store.py`
```python
"""C4 storage on SQLite.

Tables: records (UNIQUE source, epoch, seq), conflicts, quarantine (bounded),
decision_log. Only VERIFIED frames can change `records`.

SEQ is an unsigned 64-bit number (0 <= seq < 2^64) but SQLite INTEGER is signed
64-bit. The store therefore writes seq - 2^63 and adds 2^63 back when reading.
This keeps the full range, numeric ordering and the UNIQUE constraint.
"""
from __future__ import annotations

import csv
import hashlib
import io
import sqlite3
import threading
from typing import Any

from .frame import MALFORMED, Frame
from .rx_verify import QUARANTINE, VERIFIED, Decision

FORWARD = "FORWARD"
DUPLICATE = "DUPLICATE"
CONFLICT = "CONFLICT"

SAME_ID_SAME_HASH = "SAME_ID_SAME_HASH"
SAME_ID_OTHER_HASH = "SAME_ID_OTHER_HASH"

UNPARSED = "(unparsed)"

_SEQ_OFFSET = 2**63

EXPORT_COLUMNS = ("source", "epoch", "seq", "payload_sha256", "received_at")

_SCHEMA = """
CREATE TABLE IF NOT EXISTS records (
    id             INTEGER PRIMARY KEY AUTOINCREMENT,
    source         TEXT    NOT NULL,
    epoch          INTEGER NOT NULL,
    seq            INTEGER NOT NULL,   -- stored as seq - 2^63
    payload        BLOB    NOT NULL,
    payload_sha256 TEXT    NOT NULL,
    received_at    INTEGER NOT NULL,
    run_id         TEXT    NOT NULL,
    UNIQUE (source, epoch, seq)
);
CREATE TABLE IF NOT EXISTS conflicts (
    id             INTEGER PRIMARY KEY AUTOINCREMENT,
    source         TEXT    NOT NULL,
    epoch          INTEGER NOT NULL,
    seq            INTEGER NOT NULL,   -- stored as seq - 2^63
    first_sha256   TEXT    NOT NULL,
    second_sha256  TEXT    NOT NULL,
    second_payload BLOB    NOT NULL,
    received_at    INTEGER NOT NULL,
    run_id         TEXT    NOT NULL
);
CREATE TABLE IF NOT EXISTS quarantine (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    run_id       TEXT    NOT NULL,
    received_at  INTEGER NOT NULL,
    reason       TEXT    NOT NULL,
    frame_sha256 TEXT    NOT NULL,
    source       TEXT,
    epoch        INTEGER,
    seq          INTEGER               -- stored as seq - 2^63
);
CREATE TABLE IF NOT EXISTS decision_log (
    id             INTEGER PRIMARY KEY AUTOINCREMENT,
    run_id         TEXT    NOT NULL,
    received_at    INTEGER NOT NULL,
    verdict        TEXT    NOT NULL,
    reason         TEXT,
    frame_sha256   TEXT    NOT NULL,
    source         TEXT,
    epoch          INTEGER,
    seq            INTEGER,            -- stored as seq - 2^63
    payload_sha256 TEXT,
    source_label   TEXT    NOT NULL
);
"""


def _enc(seq: int) -> int:
    """Unsigned 64-bit seq -> signed 64-bit SQLite integer (order preserving)."""
    return seq - _SEQ_OFFSET


class Store:
    """Store(path, run_id, quarantine_limit). `path` may be ":memory:"."""

    def __init__(self, path: str, run_id: str, quarantine_limit: int = 1000) -> None:
        if quarantine_limit < 0:
            raise ValueError("quarantine_limit must be >= 0")
        self.path = str(path)
        self.run_id = run_id
        self.quarantine_limit = quarantine_limit
        self._lock = threading.RLock()
        self._conn = sqlite3.connect(self.path, check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        with self._lock, self._conn:
            self._conn.executescript(_SCHEMA)

    def close(self) -> None:
        with self._lock:
            self._conn.close()

    def __enter__(self) -> "Store":
        return self

    def __exit__(self, *exc: Any) -> None:
        self.close()

    # ------------------------------------------------------------- apply

    def apply(self, decision: Decision, received_at: int) -> str:
        """Store one decision. Returns FORWARD, DUPLICATE, CONFLICT or QUARANTINE.

        Exactly one decision_log entry is written per call, in the same
        transaction as any change to records / conflicts / quarantine.
        """
        with self._lock, self._conn:
            return self._apply(decision, received_at)

    def _apply(self, d: Decision, received_at: int) -> str:
        f = d.frame
        verdict, reason = d.verdict, d.reason
        if verdict == VERIFIED:
            if f is None:
                verdict, reason = QUARANTINE, MALFORMED
        else:
            verdict, reason = QUARANTINE, (reason or MALFORMED)

        if verdict == QUARANTINE:
            return self._quarantine(d, f, reason, received_at)
        return self._accept(d, f, received_at)

    def _quarantine(self, d: Decision, f: Frame | None, reason: str,
                    received_at: int) -> str:
        src, epoch, seq = self._frame_id(f)
        label = f"{f.source_id} (unverified)" if f is not None else UNPARSED
        c = self._conn
        c.execute(
            "INSERT INTO quarantine (run_id, received_at, reason, frame_sha256,"
            " source, epoch, seq) VALUES (?,?,?,?,?,?,?)",
            (self.run_id, received_at, reason, d.frame_sha256, src, epoch, seq))
        c.execute(
            "DELETE FROM quarantine WHERE id NOT IN "
            "(SELECT id FROM quarantine ORDER BY id DESC LIMIT ?)",
            (self.quarantine_limit,))
        self._log(received_at, QUARANTINE, reason, d.frame_sha256, f, None, label)
        return QUARANTINE

    def _accept(self, d: Decision, f: Frame, received_at: int) -> str:
        c = self._conn
        sha = hashlib.sha256(f.payload).hexdigest()
        seq = _enc(f.seq)
        row = c.execute(
            "SELECT payload_sha256 FROM records WHERE source=? AND epoch=? AND seq=?",
            (f.source_id, f.epoch, seq)).fetchone()
        if row is None:
            c.execute(
                "INSERT INTO records (source, epoch, seq, payload, payload_sha256,"
                " received_at, run_id) VALUES (?,?,?,?,?,?,?)",
                (f.source_id, f.epoch, seq, f.payload, sha, received_at, self.run_id))
            verdict, reason = FORWARD, None
        elif row["payload_sha256"] == sha:
            verdict, reason = DUPLICATE, SAME_ID_SAME_HASH
        else:
            c.execute(
                "INSERT INTO conflicts (source, epoch, seq, first_sha256,"
                " second_sha256, second_payload, received_at, run_id)"
                " VALUES (?,?,?,?,?,?,?,?)",
                (f.source_id, f.epoch, seq, row["payload_sha256"], sha,
                 f.payload, received_at, self.run_id))
            verdict, reason = CONFLICT, SAME_ID_OTHER_HASH
        self._log(received_at, verdict, reason, d.frame_sha256, f, sha, f.source_id)
        return verdict

    @staticmethod
    def _frame_id(f: Frame | None) -> tuple[Any, Any, Any]:
        """(source, epoch, encoded seq) for SQL, or Nones if there is no frame."""
        if f is None:
            return None, None, None
        return f.source_id, f.epoch, _enc(f.seq)

    def _log(self, received_at: int, verdict: str, reason: str | None,
             frame_sha256: str, f: Frame | None, payload_sha256: str | None,
             label: str) -> None:
        src, epoch, seq = self._frame_id(f)
        self._conn.execute(
            "INSERT INTO decision_log (run_id, received_at, verdict, reason,"
            " frame_sha256, source, epoch, seq, payload_sha256, source_label)"
            " VALUES (?,?,?,?,?,?,?,?,?,?)",
            (self.run_id, received_at, verdict, reason, frame_sha256,
             src, epoch, seq, payload_sha256, label))

    # ------------------------------------------------------------- reads

    def _all(self, sql: str, args: tuple = ()) -> list[dict]:
        with self._lock:
            rows = [dict(r) for r in self._conn.execute(sql, args).fetchall()]
        for r in rows:
            if r.get("seq") is not None:
                r["seq"] += _SEQ_OFFSET      # back to the real unsigned seq
        return rows

    def records(self, source: str | None = None) -> list[dict]:
        """Rows of `records`, sorted by (source, epoch, seq)."""
        sql = ("SELECT source, epoch, seq, payload, payload_sha256, received_at,"
               " run_id FROM records")
        args: tuple = ()
        if source is not None:
            sql += " WHERE source = ?"
            args = (source,)
        return self._all(sql + " ORDER BY source, epoch, seq", args)

    def get_record(self, source: str, epoch: int, seq: int) -> dict | None:
        if not 0 <= seq < 2**64:
            return None
        rows = self._all(
            "SELECT source, epoch, seq, payload, payload_sha256, received_at, run_id"
            " FROM records WHERE source=? AND epoch=? AND seq=?",
            (source, epoch, _enc(seq)))
        return rows[0] if rows else None

    def decision_log(self) -> list[dict]:
        """Decision log entries of this run, in the order they were applied."""
        return self._all(
            "SELECT received_at, verdict, reason, frame_sha256, source, epoch, seq,"
            " payload_sha256, source_label FROM decision_log WHERE run_id = ?"
            " ORDER BY id", (self.run_id,))

    def conflicts(self) -> list[dict]:
        return self._all(
            "SELECT source, epoch, seq, first_sha256, second_sha256, received_at,"
            " run_id FROM conflicts ORDER BY id")

    def quarantine(self) -> list[dict]:
        return self._all(
            "SELECT received_at, reason, frame_sha256, source, epoch, seq, run_id"
            " FROM quarantine ORDER BY id")

    def stats(self) -> dict:
        """Counts per source label, verdict and reason for this run."""
        with self._lock:
            rows = self._conn.execute(
                "SELECT source_label, verdict, reason, COUNT(*) AS n FROM decision_log"
                " WHERE run_id = ? GROUP BY source_label, verdict, reason"
                " ORDER BY source_label, verdict, reason", (self.run_id,)).fetchall()
        sources: dict[str, dict] = {}
        verdicts: dict[str, int] = {}
        reasons: dict[str, int] = {}
        total = 0
        for r in rows:
            n = r["n"]
            s = sources.setdefault(r["source_label"], {
                "total": 0, "verdicts": {}, "reasons": {},
                "duplicates": 0, "conflicts": 0})
            s["total"] += n
            s["verdicts"][r["verdict"]] = s["verdicts"].get(r["verdict"], 0) + n
            verdicts[r["verdict"]] = verdicts.get(r["verdict"], 0) + n
            if r["reason"] is not None:
                s["reasons"][r["reason"]] = s["reasons"].get(r["reason"], 0) + n
                reasons[r["reason"]] = reasons.get(r["reason"], 0) + n
            total += n
        for s in sources.values():
            s["duplicates"] = s["verdicts"].get(DUPLICATE, 0)
            s["conflicts"] = s["verdicts"].get(CONFLICT, 0)
        return {"run_id": self.run_id, "total": total, "verdicts": verdicts,
                "reasons": reasons, "sources": sources}

    # ------------------------------------------------------------ export

    def export_csv(self) -> str:
        """CSV of `records` sorted by (source, epoch, seq); run_id is not exported."""
        buf = io.StringIO()
        w = csv.writer(buf, lineterminator="\n")
        w.writerow(EXPORT_COLUMNS)
        for r in self.records():
            w.writerow([r[c] for c in EXPORT_COLUMNS])
        return buf.getvalue()

    def export_sha256(self) -> str:
        return hashlib.sha256(self.export_csv().encode("utf-8")).hexdigest()
```

### File `src/owtel/replay_window.py`
```python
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
```

## Development tests (must pass)

### File `tests/dev/test_replay_window_dev.py`
```python
"""DT-1…DT-6 (Task 1, Section 8). May be shared with the AI assistant (Experiment B).

Marked xfail until the Week 2 implementation exists.
"""
import pytest

from owtel.replay_window import ReplayWindow, StateCorruptedError

pytestmark = pytest.mark.xfail(raises=NotImplementedError, strict=False,
                               reason="ReplayWindow is Week 2 functionality")
S = "BOILER-01"


def feed(w, seqs, epoch=1):
    out = []
    for q in seqs:
        r = w.check(S, epoch, q)
        out.append(r)
        if r == "NEW":
            w.mark(S, epoch, q)
    return out


def test_dt1_sequential_stream_all_new():
    assert feed(ReplayWindow(64), range(100)) == ["NEW"] * 100


def test_dt2_repeat_and_late_frame():
    w = ReplayWindow(64)
    for q in range(21):
        w.mark(S, 1, q)
    w.mark(S, 1, 30)
    assert [w.check(S, 1, q) for q in (15, 21, 25)] == ["DUPLICATE", "NEW", "NEW"]


def test_dt3_lower_edge_of_window():
    w = ReplayWindow(64)
    for q in range(101):
        if q not in (36, 37):
            w.mark(S, 1, q)
    assert w.check(S, 1, 37) == "NEW"
    assert w.check(S, 1, 36) == "TOO_OLD"


def test_dt4_save_load_restart(tmp_path):
    w = ReplayWindow(64)
    for q in range(100):
        w.mark(S, 1, q)
    p = str(tmp_path / "window.state")
    w.save(p)
    w2 = ReplayWindow.load(p)
    assert [w2.check(S, 1, q) for q in (99, 100, 35)] == ["DUPLICATE", "NEW", "TOO_OLD"]


def test_dt5_invalid_inputs():
    w = ReplayWindow(64)
    with pytest.raises(ValueError):
        w.check(S, 1, -1)
    with pytest.raises(ValueError):
        w.check("", 1, 0)


def test_dt6_corrupted_state_file(tmp_path):
    w = ReplayWindow(64)
    w.mark(S, 1, 0)
    p = tmp_path / "window.state"
    w.save(str(p))
    b = bytearray(p.read_bytes())
    b[len(b) // 2] ^= 0x01
    p.write_bytes(bytes(b))
    with pytest.raises(StateCorruptedError):
        ReplayWindow.load(str(p))
```

Note: remove the module-level xfail marker once implemented.

## Answer format
Answer with one Python code block containing the whole module, nothing else is required.
Do not ask questions; make reasonable decisions where the specification is silent.
