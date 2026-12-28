"""Seeded end-to-end demo: Packer -> ChannelSim -> verify -> Store.

    python -m owtel.run_demo --seed 42 --n 1500 --db runs/demo.db

Writes <runs-dir>/<run_id>.json (run_id = seed<seed>-n<n>[-restart-<source>-<i>]).
PA2 options: --restart SOURCE:I (sender restart), --gaps (C7 gap report <run_id>-gaps.json).
PA2 v1.1 (data quality, ground truth for AC-19): --spike SOURCE:I (value of record I far out of
range), --stuck SOURCE:I (the parameter of record I keeps the same value for STUCK_LENGTH of its
samples), --stop SOURCE:I (SOURCE sends nothing from record I on), --bad SOURCE:I (records I ...
I + BAD_LENGTH - 1 of SOURCE carry the sensor flag "quality": "BAD"), --sensor-quality (every
record carries "quality": "GOOD", record format v2; implied by --bad), --quality (C7 quality report
<run_id>-quality.json). Injected faults are listed in the run log ("faults"). Without these options
the run is identical to PA1. An existing database file at --db is deleted first, so every run
starts from an empty database (needed for AC-09).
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
SPIKE_SIGMAS = 40         # PA2 v1.1: --spike puts the value 40 sigma above the mean
STUCK_LENGTH = 10         # PA2 v1.1: --stuck repeats one value for 10 samples of the parameter
BAD_LENGTH = 5            # PA2 v1.2: --bad marks 5 consecutive records of the source BAD
FAULT_KINDS = ("spike", "stuck", "stop", "bad")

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
             restart_at: dict[str, int] | None = None,
             faults: dict[str, dict[str, int]] | None = None,
             sensor_quality: bool = False) -> DemoResult:
    """restart_at (PA2): {source: i} restarts that sender (epoch + 1, seq 0) before record i.
    faults (PA2 v1.1): {"spike"|"stuck"|"stop"|"bad": {source: i}}, see the module docstring.
    sensor_quality (PA2 v1.2): every record carries "quality" (format v2); implied by a "bad" fault.
    Without them the run is identical to PA1."""
    if n < 1:
        raise ValueError("n must be >= 1")
    profile = dict(CHANNEL_PROFILE if profile is None else profile)
    restart_at = dict(restart_at or {})
    faults = {k: dict(v) for k, v in (faults or {}).items() if v}
    if set(faults) - set(FAULT_KINDS):
        raise ValueError(f"fault kinds are {FAULT_KINDS}")
    run_id = f"seed{seed}-n{n}" + "".join(f"-restart-{s}-{i}" for s, i in sorted(restart_at.items()))
    run_id += "".join(f"-{k}-{s}-{i}" for k in FAULT_KINDS
                      for s, i in sorted(faults.get(k, {}).items()))
    sensor_quality = sensor_quality or "bad" in faults
    if sensor_quality and "bad" not in faults:
        run_id += "-sq"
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

    injected: list[dict] = []
    stuck_value: dict[str, tuple[int, float]] = {}   # source -> (parameter index, value)

    def payload_for(source: str, i: int) -> bytes:
        payload = make_payload(telemetry, source, i)   # always consume the same randomness
        signals = SIGNALS[source]
        k = i % len(signals)
        parameter, _unit, mean, sigma = signals[k]
        value = None
        if faults.get("spike", {}).get(source) == i:
            value, kind = round(mean + SPIKE_SIGMAS * sigma, 3), "spike"
        start = faults.get("stuck", {}).get(source)
        if start is not None and start <= i and k == start % len(signals) \
                and (i - start) // len(signals) < STUCK_LENGTH:
            if i == start:
                stuck_value[source] = (k, json.loads(payload)["value"])
            value, kind = stuck_value[source][1], "stuck"
        bad_start = faults.get("bad", {}).get(source)
        bad = bad_start is not None and bad_start <= i < bad_start + BAD_LENGTH
        if value is None and not sensor_quality:
            return payload
        record = json.loads(payload)
        if value is not None:
            record["value"] = value
            injected.append({"kind": kind, "source": source, "i": i, "parameter": parameter,
                             "value": value})
        if sensor_quality:
            record["quality"] = "BAD" if bad else "GOOD"
            if bad:
                injected.append({"kind": "bad", "source": source, "i": i,
                                 "parameter": parameter, "value": record["value"]})
        return json.dumps(record, separators=(",", ":")).encode("utf-8")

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
                stop = faults.get("stop", {}).get(source)
                if stop is not None and i >= stop:
                    make_payload(telemetry, source, i)     # keep the other source's values
                    continue
                n_injected = len(injected)
                frame = packer.pack(source, payload_for(source, i))
                for item in injected[n_injected:]:
                    item["epoch"], item["seq"] = packer.send_log[-1].epoch, packer.send_log[-1].seq
                sim.send(frame)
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
            **({"faults": {"requested": faults, "injected": injected}} if faults else {}),
            **({"record_format": "v2 (with quality)"} if sensor_quality else {}),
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
    for kind, text in (("spike", "value of record I far out of range"),
                       ("stuck", f"parameter of record I frozen for {STUCK_LENGTH} samples"),
                       ("stop", "SOURCE sends nothing from record I on"),
                       ("bad", f"records I..I+{BAD_LENGTH - 1} of SOURCE flagged quality BAD")):
        p.add_argument(f"--{kind}", action="append", default=[], metavar="SOURCE:I",
                       help=f"PA2 v1.1 fault: {text}")
    p.add_argument("--sensor-quality", action="store_true",
                   help='PA2 v1.2: every record carries "quality": "GOOD" (format v2)')
    p.add_argument("--quality", action="store_true",
                   help="PA2 v1.1: also write the C7 quality report <run_id>-quality.json")
    args = p.parse_args(argv)
    if args.n < 1:
        p.error("--n must be at least 1")
    restart_at: dict[str, int] = {}
    for item in args.restart:
        src, _, idx = item.rpartition(":")
        if src not in SOURCES or not idx.isdigit():
            p.error(f"--restart expects SOURCE:I with SOURCE in {SOURCES}")
        restart_at[src] = int(idx)
    faults: dict[str, dict[str, int]] = {}
    for kind in FAULT_KINDS:
        for item in getattr(args, kind):
            src, _, idx = item.rpartition(":")
            if src not in SOURCES or not idx.isdigit():
                p.error(f"--{kind} expects SOURCE:I with SOURCE in {SOURCES}")
            faults.setdefault(kind, {})[src] = int(idx)

    result = run_demo(args.seed, args.n, args.db, args.runs_dir, restart_at=restart_at,
                      faults=faults, sensor_quality=args.sensor_quality)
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
    if args.quality:
        from .gap_reader import read_quality_snapshot
        from .quality_analyzer import analyze_quality
        snap = read_quality_snapshot(result.db_path)
        report = analyze_quality(snap.samples, snap.too_old, window=WINDOW_SIZE,
                                 rejected=snap.rejected)
        q_path = result.log_path.with_name(result.log_path.stem + "-quality.json")
        q_path.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        for src, rep in report["sources"].items():
            kinds = sorted({f["kind"] for f in rep["plausibility"]["findings"]})
            print(f"quality {src}: {rep['verdict']}  reasons "
                  f"{[r['code'] for r in rep['reasons']]}, silence "
                  f"{rep['freshness']['silence']}, findings {rep['plausibility']['findings_total']}"
                  f" {kinds}")
        print(f"quality report: {q_path}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
