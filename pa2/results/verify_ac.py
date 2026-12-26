"""Stage 6: run every acceptance check AC-01..AC-14 and record input, expected, actual, status.

    python results/verify_ac.py          # writes results/ac_results.md and results/ac_results.json

Independent of pytest (the same checks exist as tests in tests/pa2/). Exit code 0 only if all pass.
"""
from __future__ import annotations

import hashlib
import json
import platform
import random
import sqlite3
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from owtel import run_demo as demo                       # noqa: E402
from owtel.api import route                              # noqa: E402
from owtel.gap_analyzer import GapInputError, analyze    # noqa: E402
from owtel.gap_reader import read_snapshot               # noqa: E402
from owtel.store import Store                            # noqa: E402

S = "S"
TOP = 2 ** 64 - 1
PA1_EXPORT = "19b35d6b5d26635ab959977b6822c9815da4466d53c71ba243552494647665f6"
results: list[dict] = []


def rows(*parts, epoch=1):
    out = []
    for r in parts:
        out += [(S, epoch, s) for s in (r if isinstance(r, range) else [r])]
    return out


def ep(report, epoch=1, source=S):
    return next(e for e in report["sources"][source]["epochs"] if e["epoch"] == epoch)


def g(e):
    return [[x["first"], x["last"], x["count"], x["state"]] for x in e["gaps"]]


def check(ac, inp, expected, actual):
    results.append({"ac": ac, "input": inp, "expected": expected, "actual": actual,
                    "status": "PASS" if expected == actual else "FAIL"})


def main() -> int:
    t_start = time.perf_counter()
    # AC-01
    e = ep(analyze(rows(range(0, 10))))
    check("AC-01 No loss", "records 0..9",
          {"gaps": [], "lost": 0, "pending": 0, "expected": 10, "loss_ratio": 0.0, "tail_unknown": True},
          {"gaps": g(e), "lost": e["lost"], "pending": e["pending"], "expected": e["expected"],
           "loss_ratio": e["loss_ratio"], "tail_unknown": e["tail_unknown"]})
    # AC-02
    e = ep(analyze(rows(range(0, 5), range(6, 101))))
    check("AC-02 Final gap", "records 0..4, 6..100",
          {"gaps": [[5, 5, 1, "LOST"]], "lost": 1, "expected": 101, "loss_ratio": 0.009901},
          {"gaps": g(e), "lost": e["lost"], "expected": e["expected"], "loss_ratio": e["loss_ratio"]})
    # AC-03
    a = ep(analyze(rows(range(0, 10), range(11, 75))))
    b = ep(analyze(rows(range(0, 10), range(11, 74))))
    check("AC-03 Pending vs lost", "(a) 0..9, 11..74; (b) 0..9, 11..73; W = 64",
          {"a": [[10, 10, 1, "LOST"]], "a_lost_pending": [1, 0],
           "b": [[10, 10, 1, "PENDING"]], "b_lost_pending": [0, 1]},
          {"a": g(a), "a_lost_pending": [a["lost"], a["pending"]],
           "b": g(b), "b_lost_pending": [b["lost"], b["pending"]]})
    # AC-04
    check("AC-04 First frames missing", "records 3..80",
          {"gaps": [[0, 2, 3, "LOST"]]}, {"gaps": g(ep(analyze(rows(range(3, 81)))))})
    # AC-05
    r = analyze(rows(0, 1, 2, range(5, 10), epoch=1) + rows(range(0, 10), epoch=2))
    s = r["sources"][S]
    check("AC-05 Epoch change", "epoch 1: 0,1,2,5..9; epoch 2: 0..9",
          {"epoch1": [[3, 4, 2, "LOST"]], "epoch2": [], "lost": 2, "expected": 20, "loss_ratio": 0.1},
          {"epoch1": g(ep(r, 1)), "epoch2": g(ep(r, 2)), "lost": s["lost"],
           "expected": s["expected"], "loss_ratio": s["loss_ratio"]})
    # AC-06
    s = analyze(rows(range(0, 5), epoch=1) + rows(range(0, 5), epoch=3))["sources"][S]
    s2 = analyze(rows(0, epoch=0) + rows(0, epoch=2 ** 32 - 1), max_gaps=3)["sources"][S]
    check("AC-06 Missing epoch", "(a) epoch 1: 0..4; epoch 3: 0..4; (b) epochs 0 and 2^32-1, max_gaps 3",
          {"a_missing_epochs": [2], "a_total": 1, "a_expected": 10, "a_lost": 0,
           "b_missing_epochs": [1, 2, 3], "b_total": 2 ** 32 - 2, "b_truncated": True},
          {"a_missing_epochs": s["missing_epochs"], "a_total": s["missing_epochs_total"],
           "a_expected": s["expected"], "a_lost": s["lost"],
           "b_missing_epochs": s2["missing_epochs"], "b_total": s2["missing_epochs_total"],
           "b_truncated": s2["missing_epochs_truncated"]})
    # AC-07
    e = ep(analyze(rows(range(0, 3), range(4, 81)), too_old=[(S, 1, 3)]))
    check("AC-07 Arrived too late", "records 0..2, 4..80; TOO_OLD (S,1,3)",
          {"gaps": [[3, 3, 1, "LOST"]], "too_old_arrivals": 1},
          {"gaps": g(e), "too_old_arrivals": e["too_old_arrivals"]})
    # AC-08
    t0 = time.perf_counter()
    e = ep(analyze(rows(0, TOP)))
    dt = time.perf_counter() - t0
    b4096 = {x["suspicious"] for x in ep(analyze(rows(0, 4097)))["gaps"]}
    b4097 = {x["suspicious"] for x in ep(analyze(rows(0, 4098)))["gaps"]}
    check("AC-08 Huge jump", "(a) records 0 and 2^64-1; (b) missing ranges of 4096 and 4097 values, jump_alert 4096",
          {"gaps": [[1, TOP - 64, TOP - 64, "LOST"], [TOP - 63, TOP - 1, 63, "PENDING"]],
           "suspicious": [True, True], "lost": 2 ** 64 - 65, "pending": 63, "under_1s": True,
           "b_4096_suspicious": [False], "b_4097_suspicious": [True]},
          {"gaps": g(e), "suspicious": [x["suspicious"] for x in e["gaps"]],
           "lost": e["lost"], "pending": e["pending"], "under_1s": dt < 1.0,
           "b_4096_suspicious": sorted(b4096), "b_4097_suspicious": sorted(b4097)})
    # AC-09
    e = ep(analyze(rows(range(0, 4001, 2)), max_gaps=100))
    check("AC-09 Bounded output", "records 0,2,...,4000; max_gaps 100",
          {"listed": 100, "first": [1, 1], "last": [199, 199], "gaps_total": 2000,
           "gaps_truncated": True, "lost_plus_pending": 2000},
          {"listed": len(e["gaps"]), "first": g(e)[0][:2], "last": g(e)[-1][:2],
           "gaps_total": e["gaps_total"], "gaps_truncated": e["gaps_truncated"],
           "lost_plus_pending": e["lost"] + e["pending"]})
    # AC-10
    base = rows(0, 1, 2, range(5, 10), epoch=1) + rows(range(0, 10), epoch=2)
    ref = json.dumps(analyze(sorted(base)), sort_keys=True)
    rng = random.Random(7)
    same = []
    for _ in range(5):
        x = base + [base[3]]
        rng.shuffle(x)
        same.append(json.dumps(analyze(x), sort_keys=True) == ref)
    check("AC-10 Reproducibility", "AC-05 rows in 5 random orders + 1 duplicate row",
          {"identical_reports": [True] * 5}, {"identical_reports": same})
    # AC-11
    outcomes = {}
    for name, bad in (("seq -1", (S, 1, -1)), ("seq 2^64", (S, 1, 2 ** 64)),
                      ("epoch 2^32", (S, 2 ** 32, 0)), ("source ''", ("", 1, 0)),
                      ("seq '5'", (S, 1, "5"))):
        try:
            analyze(rows(0, 1) + [bad])
            outcomes[name] = "report produced"
        except GapInputError as exc:
            outcomes[name] = f"GapInputError row #{exc.index}"
    try:
        analyze(rows(0), window=0)
        outcomes["W = 0"] = "report produced"
    except ValueError:
        outcomes["W = 0"] = "ValueError"
    check("AC-11 Invalid input", "(a)-(e) one bad row at position 2; (f) W = 0",
          {**{k: "GapInputError row #2" for k in ("seq -1", "seq 2^64", "epoch 2^32",
                                                   "source ''", "seq '5'")}, "W = 0": "ValueError"},
          outcomes)

    tmp = Path(tempfile.mkdtemp())
    plain = demo.run_demo(42, 1500, tmp / "plain.db", tmp)
    restart = demo.run_demo(42, 1500, tmp / "restart.db", tmp, restart_at={"BOILER-01": 750})
    # AC-12
    with Store(str(plain.db_path), "verify") as st:
        codes = {p: route(st, "GET", p)[0] for p in (
            "/gaps", "/gaps?source=BOILER-01", "/gaps?source=NOPE", "/gaps?max_gaps=0",
            "/gaps?max_gaps=abc", "/gaps?max_gaps=1001")}
        codes["POST /gaps"] = route(st, "POST", "/gaps")[0]
        only = list(route(st, "GET", "/gaps?source=BOILER-01")[1]["sources"])
        everything = sorted(route(st, "GET", "/gaps")[1]["sources"])
    bad_db = tmp / "tampered.db"
    with Store(str(bad_db), "verify"):
        pass
    conn = sqlite3.connect(bad_db)
    conn.execute("INSERT INTO records (source, epoch, seq, payload, payload_sha256, received_at,"
                 " run_id) VALUES ('S', 1, 'oops', x'00', 'h', 0, 'x')")
    conn.commit()
    conn.close()
    with Store(str(bad_db), "verify") as st:
        codes["/gaps on tampered DB"] = route(st, "GET", "/gaps")[0]
    check("AC-12 API", "demo database (seed 42, n 1500)",
          {"/gaps": 200, "/gaps?source=BOILER-01": 200, "/gaps?source=NOPE": 404,
           "/gaps?max_gaps=0": 400, "/gaps?max_gaps=abc": 400, "/gaps?max_gaps=1001": 400,
           "POST /gaps": 405, "/gaps on tampered DB": 500,
           "all_sources": ["BOILER-01", "TURBINE-01"], "filtered_sources": ["BOILER-01"]},
          {**codes, "all_sources": everything, "filtered_sources": only})
    # AC-13
    gt = {}
    t0 = time.perf_counter()
    snap0 = read_snapshot(plain.db_path)
    analyze(snap0.records, snap0.too_old, window=demo.WINDOW_SIZE)
    demo_report_ms = round((time.perf_counter() - t0) * 1000, 1)
    for name, res in (("plain", plain), ("restart BOILER-01:750", restart)):
        snap = read_snapshot(res.db_path)
        rep = analyze(snap.records, snap.too_old, window=demo.WINDOW_SIZE, max_gaps=10_000)
        stored = set(snap.records)
        high: dict = {}
        for s_, e_, q in stored:
            high[(s_, e_)] = max(high.get((s_, e_), -1), q)
        truth = {f"{k[0]}/{k[1]}": 0 for k in high}
        undetectable_tail = 0
        for x in res.send_log:
            k = (x.source, x.epoch)
            if (x.source, x.epoch, x.seq) in stored:
                continue
            if k in high and x.seq <= high[k]:
                truth[f"{k[0]}/{k[1]}"] += 1
            else:
                undetectable_tail += 1
        reported = {}
        match = True
        for src, sr in rep["sources"].items():
            for e in sr["epochs"]:
                key = f"{src}/{e['epoch']}"
                ids = {q for x in e["gaps"] for q in range(x["first"], x["last"] + 1)}
                reported[key] = len(ids)
                true_ids = {x.seq for x in res.send_log if (x.source, x.epoch) == (src, e["epoch"])
                            and (src, e["epoch"], x.seq) not in stored and x.seq <= e["highest_seq"]}
                match &= ids == true_ids
        gt[name] = {"reported_missing": reported, "true_missing": truth, "sets_equal": match,
                    "undetectable_tail": undetectable_tail, "too_old_entries": len(snap.too_old)}
    check("AC-13 Ground truth", "demo seed 42 n 1500, and with BOILER-01 restart before record 750; "
          "send log as truth",
          {**{k: True for k in gt}, "demo_report_under_1s": True},
          {**{k: v["sets_equal"] for k, v in gt.items()}, "demo_report_under_1s": demo_report_ms < 1000})
    # AC-14
    pytest_out = subprocess.run([sys.executable, "-m", "pytest", "-q", "tests/proto", "tests/dev",
                                 "tests/eval", "-p", "no:cacheprovider"],
                                cwd=ROOT, capture_output=True, text=True)
    last = pytest_out.stdout.strip().splitlines()[-1] if pytest_out.stdout.strip() else ""
    pa1_passed = last.split(" passed")[0].split()[-1] if " passed" in last else "0"
    before = hashlib.sha256(plain.db_path.read_bytes()).hexdigest()
    with Store(str(plain.db_path), "verify") as st:
        route(st, "GET", "/gaps")
    after = hashlib.sha256(plain.db_path.read_bytes()).hexdigest()
    check("AC-14 PA1 unchanged", "PA1 tests (proto, dev, eval); demo export; DB file before/after report",
          {"pa1_tests_passed": "193", "pa1_failed": False, "export_sha256": PA1_EXPORT,
           "db_file_unchanged": True},
          {"pa1_tests_passed": pa1_passed, "pa1_failed": "failed" in last,
           "export_sha256": plain.log["export_sha256"], "db_file_unchanged": before == after})

    try:
        commit = subprocess.run(["git", "rev-parse", "--short", "HEAD"], cwd=ROOT,
                                capture_output=True, text=True).stdout.strip() or "unknown"
    except OSError:
        commit = "unknown"
    meta = {"commit": commit, "python": platform.python_version(), "platform": platform.system(),
            "seconds": round(time.perf_counter() - t_start, 1),
            "passed": sum(r["status"] == "PASS" for r in results), "total": len(results),
            "ground_truth": gt, "demo_report_ms": demo_report_ms,
            "demo_plain": {k: plain.log[k] for k in ("frames_sent", "records", "export_sha256")},
            "demo_restart": {k: restart.log[k] for k in ("frames_sent", "records", "export_sha256",
                                                         "verdicts")}}
    (ROOT / "results" / "ac_results.json").write_text(
        json.dumps({"meta": meta, "results": results}, indent=2, sort_keys=True, default=str) + "\n",
        encoding="utf-8")

    def short(v):
        text = json.dumps(v, sort_keys=True, default=str)
        return text.replace("|", "\\|")

    lines = ["# PA2 verification results (AC-01…AC-14)", "",
             f"Generated by `python results/verify_ac.py` — commit `{commit}`, Python {meta['python']}, "
             f"{meta['platform']}; {meta['passed']}/{meta['total']} PASS in {meta['seconds']} s. "
             f"Gap report on the demo database (read + analyse, NFR-2): {demo_report_ms} ms.", "",
             "| Criterion | Input | Expected | Actual | Status |", "|---|---|---|---|---|"]
    for r in results:
        lines.append(f"| {r['ac']} | {r['input']} | `{short(r['expected'])}` | `{short(r['actual'])}` | "
                     f"**{r['status']}** |")
    lines += ["", "## AC-13 detail (send log vs. report)", "",
              "| Run | Source/epoch | True missing (seq ≤ H) | Reported LOST+PENDING | Undetectable tail | TOO_OLD entries |",
              "|---|---|---|---|---|---|"]
    for name, v in gt.items():
        for key in sorted(v["true_missing"]):
            lines.append(f"| {name} | {key} | {v['true_missing'][key]} | {v['reported_missing'].get(key)} | "
                         f"{v['undetectable_tail']} | {v['too_old_entries']} |")
    (ROOT / "results" / "ac_results.md").write_text("\n".join(lines) + "\n", encoding="utf-8")
    for r in results:
        print(f"{r['status']}  {r['ac']}")
    print(f"{meta['passed']}/{meta['total']} PASS  -> results/ac_results.md")
    return 0 if meta["passed"] == meta["total"] else 1


if __name__ == "__main__":
    sys.exit(main())
