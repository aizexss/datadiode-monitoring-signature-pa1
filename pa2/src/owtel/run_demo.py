"""Seeded end-to-end demo: Packer -> ChannelSim -> verify -> Store.

    python -m owtel.run_demo --seed 42 --n 1500 --db runs/demo.db

Writes <runs-dir>/<run_id>.json (run_id = seed<seed>-n<n>[-restart-<source>-<i>]).
PA2 options: --restart SOURCE:I (sender restart), --gaps (C7 gap report <run_id>-gaps.json). An existing database file at --db is
deleted first, so every run starts from an empty database (needed for AC-09).
"""
from __future__ import annotations

import argparse
import hashlib
import itertools
import json
import platform
import random
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from .channel_sim import ChannelSim
from .rx_verify import verify
from .store import Store
from .tx import Packer, SendLogEntry

SOURCES = ("BOILER-01", "TURBINE-01")

# Requirements section 4: default channel profile.
CHANNEL_PROFILE = {"drop": 0.05, "dup": 0.10, "reorder": 0.10,
                   "reorder_depth": 16, "corrupt": 0.05, "forge": 0.05}

BASE_TS_MS = 1_700_000_000_000
TICK_MS = 1000
QUARANTINE_LIMIT = 1000
WINDOW_SIZE = 64          # Week 2: C6 ReplayWindow in front of the database

# (parameter, unit, mean, sigma) per simulated plant component
SIGNALS = {
    "BOILER-01": (("drum_pressure", "MPa", 12.6, 0.15),
                  ("steam_temperature", "C", 540.0, 3.0),
                  ("feedwater_flow", "t/h", 210.0, 4.0)),
    "TURBINE-01": (("shaft_speed", "rpm", 3000.0, 6.0),
                   ("bearing_temperature", "C", 72.0, 1.5),
                   ("vibration", "mm/s", 2.4, 0.2)),
}


@dataclass(frozen=True)
class DemoResult:
    log: dict
    send_log: list[SendLogEntry]
    log_path: Path
    db_path: Path


def derive_key(seed: int, name: str) -> Ed25519PrivateKey:
    """Deterministic Ed25519 key from the seed (prototype only)."""
    material = hashlib.sha256(f"owtel-demo-key|{seed}|{name}".encode("utf-8")).digest()
    return Ed25519PrivateKey.from_private_bytes(material)


def make_payload(rng: random.Random, source: str, i: int) -> bytes:
    parameter, unit, mean, sigma = SIGNALS[source][i % len(SIGNALS[source])]
    record = {"component": source, "parameter": parameter,
              "value": round(rng.gauss(mean, sigma), 3), "unit": unit}
    return json.dumps(record, separators=(",", ":")).encode("utf-8")


def git_commit() -> str:
    try:
        out = subprocess.run(["git", "rev-parse", "HEAD"],
                             cwd=Path(__file__).resolve().parent,
                             capture_output=True, text=True, timeout=10, check=False)
    except (OSError, subprocess.SubprocessError):
        return "unknown"
    commit = out.stdout.strip()
    return commit if out.returncode == 0 and commit else "unknown"


def run_demo(seed: int, n: int, db_path, runs_dir="runs",
             profile: dict | None = None,
             restart_at: dict[str, int] | None = None) -> DemoResult:
    """restart_at (PA2): {source: i} restarts that sender (epoch + 1, seq 0) before record i.
    Without it the run is identical to PA1."""
    if n < 1:
        raise ValueError("n must be >= 1")
    profile = dict(CHANNEL_PROFILE if profile is None else profile)
    restart_at = dict(restart_at or {})
    run_id = f"seed{seed}-n{n}" + "".join(f"-restart-{s}-{i}" for s, i in sorted(restart_at.items()))
    db_path, runs_dir = Path(db_path), Path(runs_dir)
    db_path.parent.mkdir(parents=True, exist_ok=True)
    runs_dir.mkdir(parents=True, exist_ok=True)
    for suffix in ("", "-journal", "-wal", "-shm", ".window.state"):
        Path(str(db_path) + suffix).unlink(missing_ok=True)

    priv = {s: derive_key(seed, s) for s in SOURCES}
    pub = {s: k.public_key() for s, k in priv.items()}
    attacker = derive_key(seed, "ATTACKER")

    ticks = itertools.count()
    packer = Packer(priv, {}, lambda: BASE_TS_MS + TICK_MS * next(ticks))
    sim = ChannelSim(seed, attacker_key=attacker, **profile)
    telemetry = random.Random(f"owtel-telemetry|{seed}")   # separate from the channel's stream

    received = 0
    with Store(str(db_path), run_id, QUARANTINE_LIMIT,
               window_path=str(db_path) + ".window.state", window_size=WINDOW_SIZE) as store:

        def drain() -> None:
            nonlocal received
            while (data := sim.receive()) is not None:
                store.apply(verify(data, pub), received)   # received_at = receive counter
                received += 1

        for i in range(n):
            for source in SOURCES:
                if restart_at.get(source) == i:
                    packer.restart(source)
                sim.send(packer.pack(source, make_payload(telemetry, source, i)))
                drain()
        sim.flush()
        drain()

        stats = store.stats()
        log = {
            "run_id": run_id,
            "seed": seed,
            "n": n,
            "git_commit": git_commit(),
            "python_version": platform.python_version(),
            "channel_profile": profile,
            "frames_sent": len(packer.send_log),
            "frames_received": received,
            "verdicts": stats["verdicts"],
            "reasons": stats["reasons"],
            "records": len(store.records()),
            "window_size": WINDOW_SIZE,
            "window_state_bytes": store.window.state_size_bytes(),
            **({"restart_at": restart_at} if restart_at else {}),
            "export_sha256": store.export_sha256(),
        }

    log_path = runs_dir / f"{run_id}.json"
    log_path.write_text(json.dumps(log, indent=2, sort_keys=True) + "\n",
                        encoding="utf-8")
    return DemoResult(log, list(packer.send_log), log_path, db_path)


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(
        prog="python -m owtel.run_demo",
        description="Seeded run: Packer -> ChannelSim -> verify -> Store.")
    p.add_argument("--seed", type=int, default=42)
    p.add_argument("--n", type=int, default=1500, help="records per source")
    p.add_argument("--db", default="runs/demo.db")
    p.add_argument("--runs-dir", default="runs")
    p.add_argument("--restart", action="append", default=[], metavar="SOURCE:I",
                   help="PA2: restart SOURCE before record I (epoch + 1)")
    p.add_argument("--gaps", action="store_true",
                   help="PA2: also write the C7 gap report <run_id>-gaps.json")
    args = p.parse_args(argv)
    if args.n < 1:
        p.error("--n must be at least 1")
    restart_at: dict[str, int] = {}
    for item in args.restart:
        src, _, idx = item.rpartition(":")
        if src not in SOURCES or not idx.isdigit():
            p.error(f"--restart expects SOURCE:I with SOURCE in {SOURCES}")
        restart_at[src] = int(idx)

    result = run_demo(args.seed, args.n, args.db, args.runs_dir, restart_at=restart_at)
    log = result.log
    print(f"run {log['run_id']}  (commit {log['git_commit'][:12]}, "
          f"Python {log['python_version']})")
    print(f"frames sent {log['frames_sent']}, received {log['frames_received']}")
    print("verdicts: " + ", ".join(f"{k}={v}" for k, v in sorted(log["verdicts"].items())))
    print("reasons:  " + ", ".join(f"{k}={v}" for k, v in sorted(log["reasons"].items())))
    print(f"records {log['records']}, export sha256 {log['export_sha256']}")
    print(f"run log: {result.log_path}   database: {result.db_path}")
    if args.gaps:
        from .gap_analyzer import analyze
        from .gap_reader import read_snapshot
        snap = read_snapshot(result.db_path)
        report = analyze(snap.records, snap.too_old, window=WINDOW_SIZE)
        gaps_path = result.log_path.with_name(result.log_path.stem + "-gaps.json")
        gaps_path.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n",
                             encoding="utf-8")
        for src, rep in report["sources"].items():
            print(f"gaps {src}: lost {rep['lost']}, pending {rep['pending']}, "
                  f"expected {rep['expected']}, loss ratio {rep['loss_ratio']}, "
                  f"epochs {[e['epoch'] for e in rep['epochs']]}")
        print(f"gap report: {gaps_path}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
