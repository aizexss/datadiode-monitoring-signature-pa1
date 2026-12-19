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
