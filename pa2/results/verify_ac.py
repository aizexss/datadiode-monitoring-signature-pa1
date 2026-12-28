"""Stage 6: run every acceptance check AC-01..AC-29 and record input, expected, actual, status.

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
from owtel.gap_reader import read_quality_snapshot, read_snapshot  # noqa: E402
from owtel.quality_analyzer import (DEFAULT_LIMITS, FINDING_KINDS, REASON_CODES,  # noqa: E402
                                    analyze_quality)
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


def qpay(parameter, value, source=S):
    return json.dumps({"component": source, "parameter": parameter, "value": value}).encode()


def steam(values, epoch=1, start=0, source=S):
    return [(source, epoch, start + i, start + i, qpay("steam_temperature", v, source))
            for i, v in enumerate(values)]


def qf(report, source=S):
    return [[f["kind"], f["seq"], f["last_seq"], f["count"]]
            for f in report["sources"][source]["plausibility"]["findings"]]


def rs(report, source=S):
    """AC-16: range and step findings only (SUSPECT_RANGE since v1.3 is checked by AC-26)."""
    return [f for f in qf(report, source) if f[0] in ("OUT_OF_RANGE", "STEP")]


def verdict(report, source=S):
    v = report["sources"][source]
    return [v["verdict"], [r["code"] for r in v["reasons"]]]


def quality_checks(tmp: Path, plain) -> None:
    """AC-15..AC-22 (PA2 v1.1, data quality)."""
    ex = ROOT / "examples"

    def from_file(name):
        data = json.loads((ex / name).read_text(encoding="utf-8"))
        samples = [tuple(r[:4]) + ((r[4] if isinstance(r[4], str) else
                                    json.dumps(r[4], separators=(",", ":"))).encode(),)
                   for r in data["samples"]]
        kw = {k: data[k] for k in ("now", "stale_after", "stuck_tolerance") if k in data}
        return analyze_quality(samples, **kw)

    r = from_file("ac15_out_of_range.json")
    bad = [b"[1, 2]", b'{"parameter": "steam_temperature"}',
           b'{"parameter": "steam_temperature", "value": true}',
           b'{"parameter": "steam_temperature", "value": NaN}',
           b'{"parameter": "steam_temperature", "value": "540"}', b"\xff\xfe"]
    unparse = all(qf(analyze_quality([(S, 1, 0, 0, b)]))[0][0] == "UNPARSEABLE" for b in bad)
    pl = r["sources"]["BOILER-01"]["plausibility"]
    check("AC-15 Out of range, unparseable", "examples/ac15_out_of_range.json; 6 unusable payloads",
          {"findings": [["OUT_OF_RANGE", 2, 2, 1], ["UNPARSEABLE", 4, 4, 1]], "checked": 4,
           "unchecked": 1, "unusable_payloads_unparseable": True},
          {"findings": qf(r, "BOILER-01"), "checked": pl["checked"], "unchecked": pl["unchecked"],
           "unusable_payloads_unparseable": unparse})
    check("AC-16 Step", "examples/ac16a, ac16b; 540 (epoch 1) then 569 (epoch 2)",
          {"a": [["OUT_OF_RANGE", 2, 2, 1], ["STEP", 4, 4, 1]], "b": [], "c": []},
          {"a": rs(from_file("ac16a_step_reference.json"), "BOILER-01"),
           "b": rs(from_file("ac16b_step_boundary.json"), "BOILER-01"),
           "c": rs(analyze_quality(steam([540], epoch=1) + steam([569], epoch=2)))})
    check("AC-17 Stuck", "examples/ac17a (6 stored equal values), ac17b (5)",
          {"a": [["STUCK", 1, 7, 6]], "b": []},
          {"a": qf(from_file("ac17a_stuck.json"), "BOILER-01"),
           "b": qf(from_file("ac17b_not_stuck.json"), "BOILER-01")})
    r = from_file("ac18_freshness.json")
    r2 = analyze_quality(steam([540, 541]) + [("T", 1, 0, 500, qpay("shaft_speed", 3000, "T"))])
    check("AC-18 Freshness", "examples/ac18_freshness.json (now 250, stale_after 100); now not given",
          {"BOILER-01": [150, True], "TURBINE-01": [100, False], "default_now": 500},
          {"BOILER-01": [r["sources"]["BOILER-01"]["freshness"]["silence"],
                         r["sources"]["BOILER-01"]["freshness"]["stale"]],
           "TURBINE-01": [r["sources"]["TURBINE-01"]["freshness"]["silence"],
                          r["sources"]["TURBINE-01"]["freshness"]["stale"]],
           "default_now": r2["now"]})

    def lossy(k, n=100):
        return steam([540 + (i % 7) / 10 for i in range(n)])[k:]
    one = steam([540 + (i % 7) / 10 for i in range(200)])
    one[50] = (S, 1, 50, 50, qpay("steam_temperature", 900))
    three = list(one)
    three[60] = (S, 1, 60, 60, qpay("steam_temperature", 900))
    three[70] = (S, 1, 70, 70, qpay("steam_temperature", 900))
    stale = steam([540 + i / 10 for i in range(20)]) + [("T", 1, 0, 300, qpay("shaft_speed", 3000, "T"))]
    check("AC-19 Verdict", "clean; 5/100 LOST; 30/100 LOST; stale; 1/200 and 3/200 out of range; missing epoch",
          {"a": ["GOOD", []], "b": ["DEGRADED", ["LOSS"]], "c": ["POOR", ["LOSS_HIGH"]],
           "d": ["POOR", ["STALE"]], "e": ["DEGRADED", ["IMPLAUSIBLE"]],
           "f": ["POOR", ["IMPLAUSIBLE_HIGH"]], "g": ["DEGRADED", ["MISSING_EPOCHS"]]},
          {"a": verdict(analyze_quality(steam([540 + i / 10 for i in range(20)]))),
           "b": verdict(analyze_quality(lossy(5))), "c": verdict(analyze_quality(lossy(30))),
           "d": verdict(analyze_quality(stale)), "e": verdict(analyze_quality(one)),
           "f": verdict(analyze_quality(three)),
           "g": verdict(analyze_quality(steam([540, 540.1], epoch=1) + steam([540.2, 540.3], epoch=3)))})

    # AC-20 ground truth: faults injected by the demo, listed in its run log
    snap = read_quality_snapshot(plain.db_path)
    t0 = time.perf_counter()
    clean = analyze_quality(snap.samples, snap.too_old)
    quality_ms = round((time.perf_counter() - t0) * 1000, 1)
    faults = {"spike": {"BOILER-01": 500}, "stuck": {"TURBINE-01": 900}, "stop": {"BOILER-01": 1300}}
    run = demo.run_demo(42, 1500, tmp / "faulty.db", tmp, faults=faults)
    conn = sqlite3.connect(run.db_path)
    stored = {(s_, e_, q + 2 ** 63) for s_, e_, q in conn.execute("SELECT source, epoch, seq FROM records")}
    conn.close()
    inj = run.log["faults"]["injected"]
    spike = [[ "OUT_OF_RANGE", x["seq"], x["seq"], 1] for x in inj
             if x["kind"] == "spike" and (x["source"], x["epoch"], x["seq"]) in stored]
    stuck = sorted(x["seq"] for x in inj if x["kind"] == "stuck"
                   and (x["source"], x["epoch"], x["seq"]) in stored)
    fsnap = read_quality_snapshot(run.db_path)
    fr = analyze_quality(fsnap.samples, fsnap.too_old)
    QUALITY_GT.update({"injected": len(inj), "spike_stored": len(spike), "stuck_stored": stuck,
                       "boiler_silence": fr["sources"]["BOILER-01"]["freshness"]["silence"],
                       "quality_report_ms": quality_ms})
    check("AC-20 Ground truth (quality)", "demo seed 42 n 1500: (a) no faults; (b) --spike BOILER-01:500 "
          "--stuck TURBINE-01:900 --stop BOILER-01:1300, run log as truth",
          {"a_findings": 0, "a_stale": [False, False], "a_verdicts": ["DEGRADED", "DEGRADED"],
           "a_under_1s": True, "a_export_sha256": PA1_EXPORT,
           "b_BOILER-01": spike, "b_TURBINE-01": [["STUCK", stuck[0], stuck[-1], len(stuck)]],
           "b_stale": [True, False], "b_verdicts": ["POOR", "DEGRADED"]},
          {"a_findings": sum(v["plausibility"]["findings_total"] for v in clean["sources"].values()),
           "a_stale": [clean["sources"][x]["freshness"]["stale"] for x in ("BOILER-01", "TURBINE-01")],
           "a_verdicts": [clean["sources"][x]["verdict"] for x in ("BOILER-01", "TURBINE-01")],
           "a_under_1s": quality_ms < 1000, "a_export_sha256": plain.log["export_sha256"],
           "b_BOILER-01": qf(fr, "BOILER-01"), "b_TURBINE-01": qf(fr, "TURBINE-01"),
           "b_stale": [fr["sources"][x]["freshness"]["stale"] for x in ("BOILER-01", "TURBINE-01")],
           "b_verdicts": [fr["sources"][x]["verdict"] for x in ("BOILER-01", "TURBINE-01")]})

    # AC-21 API and CLI
    codes = {}
    with Store(str(run.db_path), "verify") as st:
        for q in ("", "?source=TURBINE-01", "?source=NOPE", "?max_findings=0", "?max_findings=abc",
                  "?max_findings=1001", "?max_findings=1&max_findings=2"):
            codes["GET /quality" + q] = route(st, "GET", "/quality" + q, gap_window=64)[0]
        codes["POST /quality"] = route(st, "POST", "/quality")[0]
    with Store(":memory:", "mem") as st:
        codes[":memory:"] = route(st, "GET", "/quality")[0]
    bad_db = tmp / "tampered_q.db"
    with Store(str(bad_db), "x"):
        pass
    conn = sqlite3.connect(bad_db)
    conn.execute("INSERT INTO records (source, epoch, seq, payload, payload_sha256, received_at,"
                 " run_id) VALUES ('S', 1, 0, x'00', 'h', -5, 'x')")
    conn.commit()
    conn.close()
    with Store(str(bad_db), "x") as st:
        codes["tampered"] = route(st, "GET", "/quality")[0]
    cli = []
    for f in sorted(ex.glob("ac*.json")):
        if "samples" in json.loads(f.read_text(encoding="utf-8")):
            cli.append(subprocess.run([sys.executable, "-m", "owtel.quality_report", "--input", str(f)],
                                      cwd=ROOT, env={**__import__("os").environ, "PYTHONPATH": str(ROOT / "src")},
                                      capture_output=True).returncode)
    check("AC-21 Quality API and CLI", "faulty demo DB; 8 requests; :memory:; tampered row; CLI on every quality example",
          {"GET /quality": 200, "GET /quality?source=TURBINE-01": 200, "GET /quality?source=NOPE": 404,
           "GET /quality?max_findings=0": 400, "GET /quality?max_findings=abc": 400,
           "GET /quality?max_findings=1001": 400, "GET /quality?max_findings=1&max_findings=2": 400,
           "POST /quality": 405, ":memory:": 503, "tampered": 500, "cli_exit_codes_all_0": True},
          {**codes, "cli_exit_codes_all_0": bool(cli) and all(c == 0 for c in cli)})

    rows_ = steam([540, 541, 600, 542, 569]) + steam([545.5] * 7, start=5) + \
        [("T", 2, 3, 40, qpay("shaft_speed", 3001, "T"))]
    ref = json.dumps(analyze_quality(rows_), sort_keys=True)
    rng = random.Random(7)
    same = []
    for _ in range(5):
        x = rows_[:] + [rows_[3]]
        rng.shuffle(x)
        same.append(json.dumps(analyze_quality(x), sort_keys=True) == ref)
    check("AC-22 Reproducibility (quality)", "AC-16/AC-17 rows + another source, 5 random orders + duplicate",
          {"identical": [True] * 5}, {"identical": same})


    # AC-23 sensor quality flag (v1.2)
    r23 = from_file("ac23_sensor_quality.json")
    p23 = r23["sources"]["BOILER-01"]["plausibility"]

    def qrow(i, v, q):
        rec = {"component": S, "parameter": "steam_temperature", "value": v}
        if q:
            rec["quality"] = q
        return (S, 1, i, i, json.dumps(rec).encode())

    def bad_verdict(k):
        return verdict(analyze_quality([qrow(i, 540 + i / 10, "BAD" if i < k else "GOOD")
                                        for i in range(100)]))
    good_claim = qf(analyze_quality([qrow(0, 540, "GOOD"), qrow(1, 900, "GOOD")]))
    brun = demo.run_demo(42, 1500, tmp / "bad.db", tmp, faults={"bad": {"TURBINE-01": 200}})
    conn = sqlite3.connect(brun.db_path)
    bstored = {(s_, e_, q + 2 ** 63) for s_, e_, q in conn.execute("SELECT source, epoch, seq FROM records")}
    conn.close()
    bexp = [["SENSOR_BAD", x["seq"], x["seq"], 1] for x in brun.log["faults"]["injected"]
            if x["kind"] == "bad" and (x["source"], x["epoch"], x["seq"]) in bstored]
    bsnap = read_quality_snapshot(brun.db_path)
    br = analyze_quality(bsnap.samples, bsnap.too_old)
    QUALITY_GT["bad_stored"] = [b[1] for b in bexp]
    csq = [clean["sources"][x]["plausibility"]["sensor_quality"]["not_given"] ==
           clean["sources"][x]["plausibility"]["records"] for x in ("BOILER-01", "TURBINE-01")]
    check("AC-23 Sensor quality flag", "examples/ac23_sensor_quality.json; 1 and 5 BAD of 100; "
          "GOOD flag on 900; demo --bad TURBINE-01:200 (run log as truth); PA1 demo without flag",
          {"a_findings": [["SENSOR_BAD", 2, 2, 1], ["UNPARSEABLE", 4, 4, 1]],
           "a_counts": {"GOOD": 1, "UNCERTAIN": 1, "BAD": 1, "not_given": 1},
           "b_1_of_100": ["DEGRADED", ["SENSOR_BAD"]], "b_5_of_100": ["POOR", ["SENSOR_BAD_HIGH"]],
           "c_good_claim": [["OUT_OF_RANGE", 1, 1, 1]], "d_TURBINE-01": bexp, "d_BOILER-01": [],
           "e_v1_records_accepted": [True, True]},
          {"a_findings": qf(r23, "BOILER-01"), "a_counts": p23["sensor_quality"],
           "b_1_of_100": list(bad_verdict(1)), "b_5_of_100": list(bad_verdict(5)),
           "c_good_claim": good_claim, "d_TURBINE-01": qf(br, "TURBINE-01"),
           "d_BOILER-01": qf(br, "BOILER-01"), "e_v1_records_accepted": csq})

    # v1.3 (review against industry practice): AC-24..AC-29
    LIM = {"steam_temperature": (0.0, 1000.0, 10.0)}

    def at(pairs, **kw):
        return analyze_quality([(S, 1, q, q, qpay("steam_temperature", v)) for q, v in pairs],
                               limits=LIM, **kw)
    check("AC-24 Step over lost frames", "examples/ac24_step_after_gap.json; (0,100),(1,105),(4,135),(5,150); "
          "(0,100),(1,105),(4,136); period 3: (0,100),(3,105),(9,125); limits (0, 1000, step 10)",
          {"example": [["STEP", 5, 5, 1]], "boundary_30_of_3x10": [["STEP", 5, 5, 1]],
           "31_over_3x10": [["STEP", 4, 4, 1]], "period_3": []},
          {"example": qf(from_file("ac24_step_after_gap.json"), "BOILER-01"),
           "boundary_30_of_3x10": qf(at([(0, 100), (1, 105), (4, 135), (5, 150)])),
           "31_over_3x10": qf(at([(0, 100), (1, 105), (4, 136)])),
           "period_3": qf(at([(0, 100), (3, 105), (9, 125)]))})
    noisy = [(i, 545.5 + (0.04 if i % 2 else -0.04)) for i in range(8)]
    check("AC-25 Stuck with tolerance", "examples/ac25_stuck_with_noise.json (tolerance 0.1); 8 values 545.5 ± 0.04 "
          "with tolerance 0 / 0.1; first 5 of them with 0.1",
          {"example": [["STUCK", 1, 7, 7]], "tol_0": [], "tol_0.1": [["STUCK", 0, 7, 8]], "five": []},
          {"example": qf(from_file("ac25_stuck_with_noise.json"), "BOILER-01"),
           "tol_0": qf(at(noisy)), "tol_0.1": qf(at(noisy, stuck_tolerance=0.1)),
           "five": qf(at(noisy[:5], stuck_tolerance=0.1))})
    three = {"steam_temperature": DEFAULT_LIMITS["steam_temperature"][:3]}
    try:
        analyze_quality(steam([540]), limits={"steam_temperature": (510.0, 570.0, 26.0, 500.0, 558.0)})
        bad_limits = "accepted"
    except ValueError:
        bad_limits = "ValueError"
    check("AC-26 Suspect range", "examples/ac26_suspect_range.json; 99 normal values + 560; 3-tuple limits; "
          "suspect_min below min",
          {"example": [["SUSPECT_RANGE", 1, 1, 1], ["OUT_OF_RANGE", 2, 2, 1]],
           "one_suspect": ["DEGRADED", ["SUSPECT"]], "no_suspect_range": [], "invalid": "ValueError"},
          {"example": qf(from_file("ac26_suspect_range.json"), "BOILER-01"),
           "one_suspect": verdict(analyze_quality(steam([540 + i / 10 for i in range(99)] + [560]))),
           "no_suspect_range": qf(analyze_quality(steam([540, 560]), limits=three)),
           "invalid": bad_limits})
    rf = analyze_quality(snap.samples, snap.too_old, rejected=snap.rejected)["rejected_frames"]
    by_reason: dict = {}
    for key, n in rf["by_verdict_reason"].items():
        by_reason[key.split("/", 1)[1]] = by_reason.get(key.split("/", 1)[1], 0) + n
    check("AC-27 Rejected frames", "demo seed 42 n 1500 (no faults); run log counters as truth",
          {"quarantined": plain.log["verdicts"]["QUARANTINE"], "duplicates": plain.log["verdicts"]["DUPLICATE"],
           "by_reason": plain.log["reasons"], "attributed_to_sources": False},
          {"quarantined": rf["quarantined_total"], "duplicates": rf["duplicates_total"],
           "by_reason": by_reason, "attributed_to_sources": rf["attributed_to_sources"]})
    rng = random.Random(20261228)
    prop_ok = 0
    for _ in range(300):
        rows_ = []
        for src in ("A", "B"):
            for epoch in range(1, rng.randint(1, 3) + 1):
                n = rng.randint(1, 120)
                for q in sorted(rng.sample(range(n), rng.randint(1, n))):
                    rows_.append((src, epoch, q, q + 1000 * epoch,
                                  qpay("steam_temperature", round(rng.uniform(530, 550), 2), src)))
        base = analyze_quality(rows_)
        sh = rows_[:] + [rng.choice(rows_)]
        rng.shuffle(sh)
        same_ = analyze_quality(sh) == base
        ident = True
        for src, rep in analyze([r[:3] for r in rows_])["sources"].items():
            for ep_ in rep["epochs"]:
                stored = {r[2] for r in rows_ if r[0] == src and r[1] == ep_["epoch"]}
                miss = set()
                for g_ in ep_["gaps"]:
                    miss |= set(range(g_["first"], g_["last"] + 1))
                ident &= miss == set(range(ep_["highest_seq"] + 1)) - stored
        prop_ok += same_ and ident
    wal = tmp / "wal.db"
    st = Store(str(wal), "wal")
    st._conn.execute("PRAGMA journal_mode=WAL")
    st._conn.execute("INSERT INTO records (source, epoch, seq, payload, payload_sha256, received_at, run_id)"
                     " VALUES ('S', 1, ?, ?, 'x', 0, 'wal')", (-2 ** 63, qpay("steam_temperature", 540)))
    st._conn.commit()
    wal_rows = [list(r[:3]) for r in read_quality_snapshot(wal).samples]
    st.close()
    check("AC-28 Properties and WAL", "300 seeded random inputs (2 sources, 1–3 epochs, up to 120 seq): shuffled + "
          "duplicate; gap identity; SQLite in WAL mode with the writer open",
          {"properties_hold": 300, "wal_rows": [["S", 1, 0]]},
          {"properties_hold": prop_ok, "wal_rows": wal_rows})
    mapping = (ROOT / "docs" / "quality_mapping.md").read_text(encoding="utf-8")
    adr2 = (ROOT / "docs" / "adr" / "ADR-002-verdict-and-thresholds.md").read_text(encoding="utf-8")
    params = ["window", "max_gaps", "jump_alert", "stale_after", "stuck_count", "stuck_tolerance",
              "max_findings", "limits", "degraded_loss", "poor_loss", "poor_violation"]
    check("AC-29 Codes mapped, thresholds justified", "every finding kind and reason code of the analyzer; every "
          "report parameter", {"unmapped_codes": [], "unjustified_parameters": []},
          {"unmapped_codes": [c for c in FINDING_KINDS + REASON_CODES if f"`{c}`" not in mapping],
           "unjustified_parameters": [x for x in params if f"`{x}`" not in adr2]})

QUALITY_GT: dict = {}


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

    quality_checks(tmp, plain)

    try:
        commit = subprocess.run(["git", "rev-parse", "--short", "HEAD"], cwd=ROOT,
                                capture_output=True, text=True).stdout.strip() or "unknown"
    except OSError:
        commit = "unknown"
    meta = {"commit": commit, "python": platform.python_version(), "platform": platform.system(),
            "seconds": round(time.perf_counter() - t_start, 1),
            "passed": sum(r["status"] == "PASS" for r in results), "total": len(results),
            "ground_truth": gt, "demo_report_ms": demo_report_ms, "quality_ground_truth": QUALITY_GT,
            "demo_plain": {k: plain.log[k] for k in ("frames_sent", "records", "export_sha256")},
            "demo_restart": {k: restart.log[k] for k in ("frames_sent", "records", "export_sha256",
                                                         "verdicts")}}
    (ROOT / "results" / "ac_results.json").write_text(
        json.dumps({"meta": meta, "results": results}, indent=2, sort_keys=True, default=str) + "\n",
        encoding="utf-8")

    def short(v):
        text = json.dumps(v, sort_keys=True, default=str)
        return text.replace("|", "\\|")

    lines = ["# PA2 verification results (AC-01…AC-29)", "",
             f"Generated by `python results/verify_ac.py` — commit `{commit}`, Python {meta['python']}, "
             f"{meta['platform']}; {meta['passed']}/{meta['total']} PASS in {meta['seconds']} s. "
             f"Gap report on the demo database (read + analyse, NFR-2): {demo_report_ms} ms; "
             f"quality report (analyse): {QUALITY_GT.get('quality_report_ms')} ms.", "",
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
    q = QUALITY_GT
    lines += ["", "## AC-20 detail (faults injected by the demo vs. findings)", "",
              f"Injected samples: {q.get('injected')}; spike stored: {q.get('spike_stored')}; "
              f"stuck samples stored (seq): {q.get('stuck_stored')}; BOILER-01 silence after --stop: "
              f"{q.get('boiler_silence')} (stale_after 100)."]
    (ROOT / "results" / "ac_results.md").write_text("\n".join(lines) + "\n", encoding="utf-8")
    for r in results:
        print(f"{r['status']}  {r['ac']}")
    print(f"{meta['passed']}/{meta['total']} PASS  -> results/ac_results.md")
    return 0 if meta["passed"] == meta["total"] else 1


if __name__ == "__main__":
    sys.exit(main())
