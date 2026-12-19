# C4 fix — response of Claude Sonnet 5.5 (prompt 4b, sent 2026-12-19 15:50, finished ~15:51)

`store.py` now keeps the full seq everywhere. I haven't run the tests, since this conversation has no shell.
The fix. SQLite integers are signed 64-bit, so the store writes `seq - 2^63` and adds `2^63` back on every read. This fits 0 ≤ seq < 2^64 exactly and keeps numeric order, so `ORDER BY seq` and the UNIQUE constraint behave as before.

* Writes: `_enc()` replaces `_sql_int()` in `_frame_id`, `_accept` and `get_record`.
* Reads: `_all()` decodes `seq`, so `records()`, `get_record()`, `decision_log()`, `conflicts()` and `quarantine()` return real seq values. The CSV export is unchanged.
* Behaviour change: a verified frame with seq ≥ 2^63 is no longer turned into MALFORMED. It is FORWARD, DUPLICATE or CONFLICT like any other.
* Existing database files: files written by the previous `store.py` use raw seq values and are not compatible. That only matters if you kept one.

Test changes

* `test_ac05_one_log_entry_per_received_frame` is unchanged.
* `test_seq_beyond_sqlite_integer_is_quarantined` relied on the old behaviour (seq 2^63 → QUARANTINE / MALFORMED, seq NULL). I replaced it with `test_seq_above_2_63_is_kept_in_full`, which uses seq = 2^64 − 1.
* `test_unique_constraint_is_a_backstop` inserted a raw `seq = 0`, which no longer collides with the stored row. It now inserts the encoded value (`0 - 2**63`).

`src/owtel/store.py`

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

`tests/proto/test_store.py`

```python
import hashlib
import json
import sqlite3
from collections import Counter

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from owtel.channel_sim import ChannelSim
from owtel.frame import build_unsigned
from owtel.rx_verify import verify
from owtel.store import Store
from owtel.tx import Packer

SRC = "BOILER-01"
TURBINE = "TURBINE-01"
PAYLOAD = b'{"component":"BOILER-01","parameter":"drum_pressure","value":12.6,"unit":"MPa"}'
PAYLOAD2 = b'{"component":"BOILER-01","parameter":"drum_pressure","value":99.9,"unit":"MPa"}'

EPOCH_OFF = 4 + len(SRC)
SEQ_OFF = EPOCH_OFF + 4
TS_OFF = SEQ_OFF + 8


def key(name):
    """Deterministic Ed25519 key, so seeded runs are reproducible."""
    return Ed25519PrivateKey.from_private_bytes(hashlib.sha256(name.encode()).digest())


PRIV = {SRC: key(SRC), TURBINE: key(TURBINE)}
PUB = {s: k.public_key() for s, k in PRIV.items()}


def sha(b):
    return hashlib.sha256(b).hexdigest()


def packer():
    return Packer(PRIV, {}, lambda: 0)


def feed(store, data, t=0):
    return store.apply(verify(data, PUB), t)


def flip(data, pos, mask=0x01):
    b = bytearray(data)
    b[pos] ^= mask
    return bytes(b)


@pytest.fixture
def store(tmp_path):
    s = Store(str(tmp_path / "t.db"), "run-test", 100)
    yield s
    s.close()


def run_stream(store, seed=42, n=300):
    """Pack -> ChannelSim (demo profile) -> verify -> store. Returns (send_log, received)."""
    attacker = key("ATTACKER")
    pk = Packer(PRIV, {}, lambda: 1_700_000_000_000)
    sim = ChannelSim(seed, 0.05, 0.10, 0.10, 16, 0.05, 0.05, attacker)
    received = []

    def drain():
        while (r := sim.receive()) is not None:
            received.append(r)

    for i in range(n):
        for s in (SRC, TURBINE):
            payload = json.dumps({"component": s, "parameter": "p", "value": i}).encode()
            sim.send(pk.pack(s, payload))
            drain()
    sim.flush()
    drain()
    for t, data in enumerate(received):
        store.apply(verify(data, PUB), t)
    return pk.send_log, received


# ------------------------------------------------------------------ AC-01

def test_ac01_altered_payload_leaves_records_unchanged(store):
    good = packer().pack(SRC, PAYLOAD)
    assert feed(store, good, 1) == "FORWARD"
    before = store.records()
    start = len(good) - 64 - len(PAYLOAD)
    for k in range(len(PAYLOAD)):
        assert feed(store, flip(good, start + k), 10 + k) == "QUARANTINE", k
        assert store.records() == before, k          # row count delta = 0
    log = store.decision_log()[1:]
    assert len(log) == len(PAYLOAD)
    assert all((e["verdict"], e["reason"]) == ("QUARANTINE", "HASH_MISMATCH") for e in log)
    assert len(store.quarantine()) == len(PAYLOAD)


def test_ac01_altered_frame_arriving_first_stores_nothing(store):
    good = packer().pack(SRC, PAYLOAD)
    start = len(good) - 64 - len(PAYLOAD)
    assert feed(store, flip(good, start), 1) == "QUARANTINE"
    assert store.records() == []
    assert feed(store, good, 2) == "FORWARD"         # the real frame still goes through
    assert len(store.records()) == 1


# ------------------------------------------------------------------ AC-02

def _ac02_cases():
    good = packer().pack(SRC, PAYLOAD)
    unknown = Packer({"UNKNOWN-01": key("UNKNOWN-01")}, {}, lambda: 0).pack("UNKNOWN-01", PAYLOAD)
    other_key = Packer({SRC: key("OTHER")}, {}, lambda: 0).pack(SRC, PAYLOAD)
    cases = [("unknown_source", unknown, "UNKNOWN_SOURCE"),
             ("other_key", other_key, "BAD_SIGNATURE")]
    for name, off, size in (("epoch", EPOCH_OFF, 4), ("seq", SEQ_OFF, 8), ("ts_ms", TS_OFF, 8)):
        for k in range(size):
            cases.append((f"{name}_{k}", flip(good, off + k), "BAD_SIGNATURE"))
    for k in (0, 31, 63):
        cases.append((f"sig_{k}", flip(good, len(good) - 64 + k), "BAD_SIGNATURE"))
    return cases


AC02 = _ac02_cases()


@pytest.mark.parametrize("name,data,reason", AC02, ids=[c[0] for c in AC02])
def test_ac02_rejected_and_records_unchanged(store, name, data, reason):
    assert feed(store, packer().pack(SRC, PAYLOAD), 1) == "FORWARD"
    before = store.records()
    assert feed(store, data, 2) == "QUARANTINE"
    e = store.decision_log()[-1]
    assert (e["verdict"], e["reason"]) == ("QUARANTINE", reason)
    assert store.records() == before                 # row count delta = 0
    assert store.conflicts() == []


# ------------------------------------------------------------------ AC-03

def test_ac03_duplicate(store):
    frame = packer().pack(SRC, PAYLOAD)
    assert feed(store, frame, 1) == "FORWARD"
    assert store.stats()["sources"][SRC]["duplicates"] == 0
    assert feed(store, frame, 2) == "DUPLICATE"
    assert len(store.records()) == 1
    assert store.records()[0]["received_at"] == 1    # first version untouched
    assert store.stats()["sources"][SRC]["duplicates"] == 1
    assert feed(store, frame, 3) == "DUPLICATE"
    assert len(store.records()) == 1
    assert store.stats()["sources"][SRC]["duplicates"] == 2
    assert [(e["verdict"], e["reason"]) for e in store.decision_log()] == [
        ("FORWARD", None),
        ("DUPLICATE", "SAME_ID_SAME_HASH"),
        ("DUPLICATE", "SAME_ID_SAME_HASH")]


# ------------------------------------------------------------------ AC-04

def test_ac04_conflict(store):
    a = packer().pack(SRC, PAYLOAD)
    b = packer().pack(SRC, PAYLOAD2)                 # same ID (SRC, 1, 0), other payload
    assert verify(a, PUB).frame.frame_id == verify(b, PUB).frame.frame_id
    assert feed(store, a, 1) == "FORWARD"
    before = store.records()
    assert feed(store, b, 2) == "CONFLICT"

    assert store.records() == before                 # first version unchanged
    assert before[0]["payload"] == PAYLOAD
    assert before[0]["payload_sha256"] == sha(PAYLOAD)

    conflicts = store.conflicts()
    assert len(conflicts) == 1
    c = conflicts[0]
    assert (c["source"], c["epoch"], c["seq"]) == (SRC, 1, 0)
    assert c["first_sha256"] == sha(PAYLOAD)
    assert c["second_sha256"] == sha(PAYLOAD2)

    assert store.stats()["sources"][SRC]["conflicts"] == 1   # the figure /stats will serve
    e = store.decision_log()[-1]
    assert (e["verdict"], e["reason"]) == ("CONFLICT", "SAME_ID_OTHER_HASH")

    assert feed(store, a, 3) == "DUPLICATE"          # the original still matches
    assert len(store.records()) == 1


# ------------------------------------------------------------------ AC-05

def test_ac05_one_log_entry_per_received_frame(store):
    _, received = run_stream(store)
    log = store.decision_log()
    assert len(log) == len(received) > 0
    kinds = {"FORWARD", "DUPLICATE", "CONFLICT", "QUARANTINE"}
    for i, (e, data) in enumerate(zip(log, received)):
        assert e["received_at"] == i
        assert e["verdict"] in kinds
        assert e["frame_sha256"] == sha(data)
        if e["reason"] not in ("MALFORMED", "UNSUPPORTED_VERSION"):
            assert None not in (e["source"], e["epoch"], e["seq"])
    seen = {e["verdict"] for e in log}
    assert {"FORWARD", "DUPLICATE", "QUARANTINE"} <= seen


def test_ac05_undecodable_input_is_logged(store):
    assert feed(store, b"garbage", 7) == "QUARANTINE"
    log = store.decision_log()
    assert len(log) == 1
    e = log[0]
    assert (e["verdict"], e["reason"]) == ("QUARANTINE", "MALFORMED")
    assert e["received_at"] == 7
    assert e["frame_sha256"] == sha(b"garbage")
    assert (e["source"], e["epoch"], e["seq"]) == (None, None, None)
    assert len(store.records()) == 0


# ------------------------------------------------------------------ AC-06

def test_ac06_records_match_decision_log_and_send_log(store):
    send_log, _ = run_stream(store)
    rows = store.records()
    assert len(rows) > 0

    forward = Counter((e["source"], e["epoch"], e["seq"], e["payload_sha256"])
                      for e in store.decision_log() if e["verdict"] == "FORWARD")
    sent = Counter((e.source, e.epoch, e.seq, e.payload_sha256) for e in send_log)

    for r in rows:
        ident = (r["source"], r["epoch"], r["seq"], r["payload_sha256"])
        assert r["run_id"] == "run-test"
        assert r["received_at"] is not None
        assert r["payload_sha256"] == sha(r["payload"])
        assert forward[ident] == 1                   # exactly one FORWARD entry
        assert sent[ident] == 1                      # exactly one TX entry
    assert sum(forward.values()) == len(rows)


# ------------------------------------------------------------------ AC-08

def test_ac08_nothing_outside_the_send_log_is_stored(store):
    send_log, _ = run_stream(store)
    sent = {(e.source, e.epoch, e.seq, e.payload_sha256) for e in send_log}
    stray = [r for r in store.records()
             if (r["source"], r["epoch"], r["seq"], r["payload_sha256"]) not in sent]
    assert stray == []
    assert store.conflicts() == []                   # a forger without the key cannot cause CONFLICT


# ------------------------------------------------------- stats and labels

def test_stats_labels_and_totals(store):
    feed(store, packer().pack(SRC, PAYLOAD), 0)
    forged = Packer({SRC: key("ATTACKER")}, {}, lambda: 0).pack(SRC, PAYLOAD2)
    feed(store, forged, 1)
    feed(store, b"garbage", 2)
    st = store.stats()
    unverified = f"{SRC} (unverified)"
    assert set(st["sources"]) == {SRC, unverified, "(unparsed)"}
    assert st["sources"][SRC]["verdicts"] == {"FORWARD": 1}
    assert st["sources"][unverified]["reasons"] == {"BAD_SIGNATURE": 1}
    assert st["sources"]["(unparsed)"]["reasons"] == {"MALFORMED": 1}
    assert st["total"] == 3 == len(store.decision_log())


def test_stats_total_equals_decision_log_in_seeded_run(store):
    run_stream(store)
    st = store.stats()
    assert st["total"] == len(store.decision_log())
    assert sum(s["total"] for s in st["sources"].values()) == st["total"]
    assert sum(st["verdicts"].values()) == st["total"]
    for s in st["sources"].values():
        assert sum(s["verdicts"].values()) == s["total"]


# ---------------------------------------------------------- quarantine

def test_quarantine_is_bounded_oldest_removed(tmp_path):
    s = Store(str(tmp_path / "q.db"), "r", 5)
    for t in range(12):
        s.apply(verify(b"junk%d" % t, PUB), t)
    assert [r["received_at"] for r in s.quarantine()] == list(range(7, 12))
    assert len(s.decision_log()) == 12               # the log is not bounded
    s.close()


def test_quarantine_limit_validation(tmp_path):
    with pytest.raises(ValueError):
        Store(str(tmp_path / "x.db"), "r", -1)


# --------------------------------------------------------- schema / misc

def test_unique_constraint_is_a_backstop(store, tmp_path):
    feed(store, packer().pack(SRC, PAYLOAD), 1)
    con = sqlite3.connect(str(tmp_path / "t.db"))
    with pytest.raises(sqlite3.IntegrityError):
        # seq is stored as seq - 2^63, so seq 0 is -2^63 in the table
        con.execute("INSERT INTO records (source, epoch, seq, payload, payload_sha256,"
                    " received_at, run_id) VALUES (?,?,?,?,?,?,?)",
                    (SRC, 1, 0 - 2**63, b"x", sha(b"x"), 0, "r"))
    con.close()


def test_data_persists_across_reopen(tmp_path):
    path = str(tmp_path / "p.db")
    frame = packer().pack(SRC, PAYLOAD)
    s1 = Store(path, "r1", 10)
    assert feed(s1, frame, 1) == "FORWARD"
    s1.close()
    s2 = Store(path, "r2", 10)
    assert len(s2.records()) == 1 and s2.records()[0]["run_id"] == "r1"
    assert feed(s2, frame, 5) == "DUPLICATE"
    assert s2.stats()["total"] == 1                  # stats cover this run only
    s2.close()


def test_seq_above_2_63_is_kept_in_full(store):
    top = 2**64 - 1

    def signed(seq, priv=PRIV[SRC]):
        unsigned = build_unsigned(SRC, 1, seq, 0, PAYLOAD)
        return unsigned + priv.sign(unsigned)

    assert feed(store, signed(top), 1) == "FORWARD"
    assert feed(store, signed(top), 2) == "DUPLICATE"
    assert feed(store, signed(5), 3) == "FORWARD"
    assert feed(store, signed(top - 1, key("ATTACKER")), 4) == "QUARANTINE"

    assert [r["seq"] for r in store.records()] == [5, top]       # numeric order kept
    assert store.get_record(SRC, 1, top)["payload"] == PAYLOAD
    assert store.get_record(SRC, 1, 2**63) is None
    assert store.get_record(SRC, 1, 2**64) is None

    log = store.decision_log()
    assert [(e["verdict"], e["seq"]) for e in log] == [
        ("FORWARD", top), ("DUPLICATE", top), ("FORWARD", 5), ("QUARANTINE", top - 1)]
    q = store.quarantine()
    assert [(r["source"], r["epoch"], r["seq"]) for r in q] == [(SRC, 1, top - 1)]
    assert f"{SRC},1,{top}," in store.export_csv()


def test_get_record(store):
    feed(store, packer().pack(SRC, PAYLOAD), 4)
    r = store.get_record(SRC, 1, 0)
    assert r["payload"] == PAYLOAD and r["received_at"] == 4
    assert store.get_record(SRC, 1, 1) is None
    assert store.get_record("NOPE", 1, 0) is None


# ------------------------------------------------------------ export

def test_export_empty(store):
    assert store.export_csv() == "source,epoch,seq,payload_sha256,received_at\n"
    assert store.export_sha256() == sha(store.export_csv().encode())


def test_export_is_sorted_by_id(store):
    feed(store, packer().pack(TURBINE, PAYLOAD), 5)   # applied first
    feed(store, packer().pack(SRC, PAYLOAD), 6)
    lines = store.export_csv().splitlines()
    assert lines[0] == "source,epoch,seq,payload_sha256,received_at"
    assert lines[1] == f"{SRC},1,0,{sha(PAYLOAD)},6"
    assert lines[2] == f"{TURBINE},1,0,{sha(PAYLOAD)},5"
    assert len(lines) == 3


def test_export_hash_is_reproducible_and_run_id_independent(tmp_path):
    a = Store(str(tmp_path / "a.db"), "run-a", 100)
    b = Store(str(tmp_path / "b.db"), "run-b", 100)
    c = Store(str(tmp_path / "c.db"), "run-c", 100)
    run_stream(a, seed=42)
    run_stream(b, seed=42)
    run_stream(c, seed=43)
    assert a.export_sha256() == b.export_sha256()
    assert a.stats()["verdicts"] == b.stats()["verdicts"]
    assert a.export_sha256() != c.export_sha256()
    assert a.export_sha256() == sha(a.export_csv().encode("utf-8"))
    for s in (a, b, c):
        s.close()
```

Run the tests with `pytest tests/proto/test_store.py`, with `src` on the path as before.
