"""C7a GapReader: read-only access to the receiver database for gap accounting (ADR-001).

    read_snapshot(db_path) -> Snapshot(records, too_old)
    read_quality_snapshot(db_path) -> QualitySnapshot(samples, too_old)   (C7d, PA2 v1.1)

Opens SQLite with mode=ro, so this component cannot change the receiver's data (NFR-4,
threat T4). Returns only identifiers of
  * stored records (they passed hash + signature verification and were accepted), and
  * decision_log entries QUARANTINE/TOO_OLD whose source label is the verified source id
    (frames that failed verification carry the label "<source> (unverified)" and are ignored:
    their identifiers are not trusted, threat T1).
Undoes the store's seq encoding (seq - 2^63). Values are not validated here: GapAnalyzer
validates every row (FR-9).
"""
from __future__ import annotations

import sqlite3
from contextlib import closing
from dataclasses import dataclass
from pathlib import Path

_SEQ_OFFSET = 2 ** 63


@dataclass(frozen=True)
class Snapshot:
    records: list[tuple]
    too_old: list[tuple]


def _connect_ro(db_path: str | Path) -> sqlite3.Connection:
    path = Path(db_path)
    if not path.is_file():
        raise FileNotFoundError(f"receiver database not found: {path}")
    resolved = path.resolve()
    uri = resolved.as_uri()
    if uri.startswith("file://") and not uri.startswith("file:///"):
        # Windows UNC path (\\server\share\db): SQLite rejects a URI authority, so the
        # host goes into the path instead (file:////server/share/db). Not tested on Windows.
        uri = "file:////" + uri[len("file://"):]
    return sqlite3.connect(uri + "?mode=ro", uri=True)


def read_snapshot(db_path: str | Path) -> Snapshot:
    """Identifiers of stored records and authentic TOO_OLD rejections, in one read transaction."""
    with closing(_connect_ro(db_path)) as conn:
        conn.execute("BEGIN")                 # one consistent snapshot for both queries
        records = [(s, e, q + _SEQ_OFFSET if isinstance(q, int) else q)
                   for s, e, q in conn.execute("SELECT source, epoch, seq FROM records")]
        too_old = [(s, e, q + _SEQ_OFFSET if isinstance(q, int) else q)
                   for s, e, q in conn.execute(
                       "SELECT source, epoch, seq FROM decision_log"
                       " WHERE verdict = 'QUARANTINE' AND reason = 'TOO_OLD'"
                       " AND source IS NOT NULL AND source_label = source")]
        conn.rollback()
    return Snapshot(records, too_old)


@dataclass(frozen=True)
class QualitySnapshot:
    samples: list[tuple]
    too_old: list[tuple]
    rejected: dict = None      # (verdict, reason) -> count of non-FORWARD decisions (FR-18)


def read_quality_snapshot(db_path: str | Path) -> QualitySnapshot:
    """Stored records with receive time and payload (C7d), plus authentic TOO_OLD rejections,
    in one read transaction. Same trust rule as read_snapshot (threat T1)."""
    with closing(_connect_ro(db_path)) as conn:
        conn.execute("BEGIN")
        samples = [(s, e, q + _SEQ_OFFSET if isinstance(q, int) else q, r, p)
                   for s, e, q, r, p in conn.execute(
                       "SELECT source, epoch, seq, received_at, payload FROM records")]
        too_old = [(s, e, q + _SEQ_OFFSET if isinstance(q, int) else q)
                   for s, e, q in conn.execute(
                       "SELECT source, epoch, seq FROM decision_log"
                       " WHERE verdict = 'QUARANTINE' AND reason = 'TOO_OLD'"
                       " AND source IS NOT NULL AND source_label = source")]
        rejected = {(v, r): n for v, r, n in conn.execute(
            "SELECT verdict, reason, COUNT(*) FROM decision_log WHERE verdict != 'FORWARD'"
            " GROUP BY verdict, reason")}
        conn.rollback()
    return QualitySnapshot(samples, too_old, rejected)
