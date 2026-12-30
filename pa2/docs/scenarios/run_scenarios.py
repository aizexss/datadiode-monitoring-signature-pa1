"""Runs every frame scenario through the real PA1/PA2 code and writes scenarios.json.

    cd pa2 && PYTHONPATH=src python docs/scenarios/run_scenarios.py

Keys are the demo keys (derived from seed 42). Each scenario uses a fresh temporary database.
"""
from __future__ import annotations

import hashlib
import json
import tempfile
from pathlib import Path

from owtel import run_demo as demo
from owtel.frame import build_unsigned, decode
from owtel.gap_analyzer import analyze
from owtel.gap_reader import read_quality_snapshot, read_snapshot
from owtel.quality_analyzer import analyze_quality
from owtel.rx_verify import verify
from owtel.store import Store
from owtel.tx import Packer

OUT = Path(__file__).resolve().parent / "scenarios.json"
SEED = 42
SRC = "BOILER-01"
PRIV = {s: demo.derive_key(SEED, s) for s in demo.SOURCES}
PUB = {s: k.public_key() for s, k in PRIV.items()}          # installed on the receiver in advance
ATTACKER = demo.derive_key(SEED, "ATTACKER")
STRANGER = demo.derive_key(SEED, "BOILER-99")
TS0 = 1_767_000_000_000


def payload(value, parameter="steam_temperature", quality=None):
    rec = {"component": SRC, "parameter": parameter, "value": value, "unit": "C"}
    if quality:
        rec["quality"] = quality
    return json.dumps(rec, separators=(",", ":")).encode()


class Rig:
    """Packer (TX gateway) + verify (C3) + Store with replay window (C4/C6) on a temp database."""

    def __init__(self):
        self.dir = tempfile.TemporaryDirectory()
        self.db = Path(self.dir.name) / "s.db"
        self.store = Store(str(self.db), "scenario", window_path=str(self.db) + ".window",
                           window_size=64)
        ticks = iter(range(10 ** 6))
        self.packer = Packer(PRIV, {}, lambda: TS0 + 100 * next(ticks))
        self.rx = 0

    def pack(self, value=540.0, **kw):
        return self.packer.pack(SRC, payload(value, **kw))

    def receive(self, data):
        d = verify(data, PUB)
        stored = self.store.apply(d, self.rx)
        self.rx += 1
        return d, stored

    def gaps(self):
        snap = read_snapshot(self.db)
        return analyze(snap.records, snap.too_old, window=64)["sources"].get(SRC)

    def quality(self, **kw):
        snap = read_quality_snapshot(self.db)
        return analyze_quality(snap.samples, snap.too_old, rejected=snap.rejected, **kw)

    def close(self):
        self.store.close()
        self.dir.cleanup()


def describe(data: bytes, d, stored) -> dict:
    """What the receiver saw and decided, with real values."""
    out = {"bytes": len(data), "verdict_c3": d.verdict, "reason": d.reason, "stored": stored}
    f = d.frame
    if f is not None:
        out.update({"source": f.source_id, "epoch": f.epoch, "seq": f.seq,
                    "payload": f.payload.decode("utf-8", "replace"),
                    "hash_in_frame": f.sha256.hex()[:16],
                    "hash_recomputed": hashlib.sha256(f.payload).hexdigest()[:16],
                    "signature": f.signature.hex()[:16],
                    "key_known": f.source_id in PUB})
        if f.source_id in PUB and f.sha256 == hashlib.sha256(f.payload).digest():
            try:
                PUB[f.source_id].verify(f.signature, f.signed_bytes)
                out["signature_ok"] = True
            except Exception:
                out["signature_ok"] = False
    return out


def gap_view(g):
    if g is None:
        return None
    ep = g["epochs"][-1]
    return {"highest_seq": ep["highest_seq"], "lost": ep["lost"], "pending": ep["pending"],
            "too_old_arrivals": ep["too_old_arrivals"],
            "gaps": [[x["first"], x["last"], x["state"]] for x in ep["gaps"]]}


scenarios = []

# 1 normal
r = Rig(); fr = r.pack(540.2); d, st = r.receive(fr)
scenarios.append({"id": 1, "name": "normal", "frame": describe(fr, d, st), "gaps": gap_view(r.gaps())}); r.close()

# 2 corruption in the channel: one byte of the data changes, hash and signature untouched
r = Rig(); fr = bytearray(r.pack(540.2)); i = fr.find(b"540.2"); fr[i + 2] = ord("9")
d, st = r.receive(bytes(fr))
scenarios.append({"id": 2, "name": "corrupted", "changed": "540.2 → 549.2 (one byte)",
                  "frame": describe(bytes(fr), d, st)}); r.close()

# 3 substitution: attacker changes the value AND recomputes the hash, keeps the old signature
r = Rig(); orig = decode(r.pack(540.2))
unsigned = build_unsigned(orig.source_id, orig.epoch, orig.seq, orig.ts_ms, payload(580.0))
fr = unsigned + orig.signature
d, st = r.receive(fr)
scenarios.append({"id": 3, "name": "substituted", "changed": "540.2 → 580.0, hash recomputed",
                  "frame": describe(fr, d, st)}); r.close()

# 4 foreign key: attacker builds a frame for BOILER-01 and signs it with his own key
r = Rig(); unsigned = build_unsigned(SRC, 1, 0, TS0, payload(540.2)); fr = unsigned + ATTACKER.sign(unsigned)
d, st = r.receive(fr)
scenarios.append({"id": 4, "name": "foreign_key", "frame": describe(fr, d, st)}); r.close()

# 5 unknown source: a correctly signed frame from a source whose public key is not installed
r = Rig(); unsigned = build_unsigned("BOILER-99", 1, 0, TS0, payload(540.2))
fr = unsigned + STRANGER.sign(unsigned); d, st = r.receive(fr)
scenarios.append({"id": 5, "name": "unknown_source", "frame": describe(fr, d, st)}); r.close()

# 6 malformed: the frame is cut short in the channel
r = Rig(); full = r.pack(540.2); fr = full[:60]; d, st = r.receive(fr)
scenarios.append({"id": 6, "name": "malformed", "changed": f"{len(full)} → 60 bytes",
                  "frame": describe(fr, d, st)}); r.close()

# 7 duplicate: the channel delivers the same frame twice
r = Rig(); fr = r.pack(540.2); d1, s1 = r.receive(fr); d2, s2 = r.receive(fr)
scenarios.append({"id": 7, "name": "duplicate", "first": describe(fr, d1, s1),
                  "frame": describe(fr, d2, s2),
                  "reason_store": r.store.stats()["reasons"]}); r.close()

# 8 late but inside the window: seq 5 arrives after 6..20
r = Rig(); frames = [r.pack(540 + i / 10) for i in range(21)]
for i, f in enumerate(frames):
    if i != 5:
        r.receive(f)
before = gap_view(r.gaps()); d, st = r.receive(frames[5]); after = gap_view(r.gaps())
scenarios.append({"id": 8, "name": "late_in_window", "frame": describe(frames[5], d, st),
                  "before": before, "after": after}); r.close()

# 9 too old: seq 2 arrives when the top is 80 (2 <= 80 - 64)
r = Rig(); frames = [r.pack(540 + i / 100) for i in range(81)]
for i, f in enumerate(frames):
    if i != 2:
        r.receive(f)
before = gap_view(r.gaps()); d, st = r.receive(frames[2]); after = gap_view(r.gaps())
scenarios.append({"id": 9, "name": "too_old", "frame": describe(frames[2], d, st),
                  "before": before, "after": after}); r.close()

# 10 lost: seq 10 never arrives; PENDING until the top reaches 74, then LOST
r = Rig(); frames = [r.pack(540 + i / 100) for i in range(75)]
for i in range(74):
    if i != 10:
        r.receive(frames[i])
at73 = gap_view(r.gaps()); r.receive(frames[74]); at74 = gap_view(r.gaps())
scenarios.append({"id": 10, "name": "lost", "at_73": at73, "at_74": at74}); r.close()

# 11 authentic but implausible: value 900 and a value the sensor flags BAD
r = Rig(); vals = [540.1, 540.3, 900.0, 540.2]
for v in vals:
    d, st = r.receive(r.pack(v))
fb = r.pack(540.4, quality="BAD"); dbad, sbad = r.receive(fb)
q = r.quality()["sources"][SRC]
scenarios.append({"id": 11, "name": "implausible", "stored_900": st,
                  "frame": describe(fb, dbad, sbad),
                  "findings": [[x["kind"], x["seq"], x["value"]] for x in q["plausibility"]["findings"]],
                  "verdict": q["verdict"], "reasons": [x["code"] for x in q["reasons"]]}); r.close()

# 12 source goes silent: BOILER-01 stops at receive 20, TURBINE-01 keeps sending
r = Rig(); tp = Packer({"TURBINE-01": PRIV["TURBINE-01"]}, {}, lambda: TS0)
for i in range(200):
    if i < 20:
        r.receive(r.pack(540 + i / 10))
    r.receive(tp.pack("TURBINE-01", json.dumps({"component": "TURBINE-01", "parameter": "shaft_speed",
                                                "value": 3000 + (i % 7) / 10, "unit": "rpm"}).encode()))
qs = r.quality()["sources"]
silent_all = r.quality(now=r.rx + 500)["sources"]
scenarios.append({"id": 12, "name": "silent_source",
                  "boiler": {"silence": qs[SRC]["freshness"]["silence"], "stale": qs[SRC]["freshness"]["stale"],
                             "verdict": qs[SRC]["verdict"]},
                  "turbine": {"silence": qs["TURBINE-01"]["freshness"]["silence"],
                              "stale": qs["TURBINE-01"]["freshness"]["stale"],
                              "verdict": qs["TURBINE-01"]["verdict"]},
                  "whole_channel_silent_default_now": "now = latest receive time: nobody looks stale",
                  "whole_channel_silent_now_given": {s: v["freshness"]["stale"] for s, v in silent_all.items()}})
r.close()

OUT.write_text(json.dumps(scenarios, indent=1, ensure_ascii=False) + "\n", encoding="utf-8")
print(json.dumps(scenarios, indent=1, ensure_ascii=False))
