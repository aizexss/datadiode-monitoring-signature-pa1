"""PA2 data quality (C7d): AC-15..AC-23 and threats T9..T12."""
import json
import random
import sqlite3
import time
from pathlib import Path

import pytest

from owtel import run_demo as demo
from owtel.api import route
from owtel.gap_analyzer import GapInputError, analyze
from owtel.gap_reader import read_quality_snapshot
from owtel.quality_analyzer import (DEFAULT_LIMITS, DEGRADED, GOOD, OUT_OF_RANGE, POOR,
                                    SENSOR_BAD, STEP, STUCK, UNPARSEABLE, analyze_quality)
from owtel.quality_report import main as quality_main
from owtel.store import Store

EX = Path(__file__).resolve().parents[2] / "examples"
QUALITY_EXAMPLES = sorted(p.name for p in EX.glob("ac*.json")
                          if "samples" in json.loads(p.read_text(encoding="utf-8")))


def payload(parameter, value, source="S"):
    return json.dumps({"component": source, "parameter": parameter, "value": value}).encode()


def steam(values, source="S", epoch=1, start=0):
    """Samples with seq = received_at = position."""
    return [(source, epoch, start + i, start + i, payload("steam_temperature", v, source))
            for i, v in enumerate(values)]


def findings(report, source="S"):
    return [(f["kind"], f["seq"], f["last_seq"], f["count"])
            for f in report["sources"][source]["plausibility"]["findings"]]


def from_example(capsys, name):
    code = quality_main(["--input", str(EX / name)])
    out = capsys.readouterr().out
    assert code == 0
    return json.loads(out)


# ---------------------------------------------------------------- AC-15 .. AC-18 (unit)

def test_ac15_out_of_range_unparseable_unchecked(capsys):
    rep = from_example(capsys, "ac15_out_of_range.json")
    src = rep["sources"]["BOILER-01"]["plausibility"]
    assert findings(rep, "BOILER-01") == [(OUT_OF_RANGE, 2, 2, 1), (UNPARSEABLE, 4, 4, 1)]
    assert src["unchecked"] == 1 and src["checked"] == 4 and src["records"] == 6


@pytest.mark.parametrize("text", [b"[1, 2]", b'{"parameter": "steam_temperature"}',
                                  b'{"parameter": "steam_temperature", "value": true}',
                                  b'{"parameter": "steam_temperature", "value": NaN}',
                                  b'{"parameter": "steam_temperature", "value": "540"}',
                                  b"\xff\xfe", b'{"parameter": 5, "value": 1}'])
def test_ac15_unusable_payloads_are_unparseable(text):
    rep = analyze_quality([("S", 1, 0, 0, text)])
    assert findings(rep) == [(UNPARSEABLE, 0, 0, 1)]


def range_step(rep, source="S"):
    """AC-16 looks at range and step findings only; SUSPECT_RANGE (v1.3) is AC-26."""
    return [f for f in findings(rep, source) if f[0] in (OUT_OF_RANGE, STEP)]


def test_ac16_step_uses_last_in_range_value(capsys):
    rep = from_example(capsys, "ac16a_step_reference.json")
    assert range_step(rep, "BOILER-01") == [(OUT_OF_RANGE, 2, 2, 1), (STEP, 4, 4, 1)]
    rep = from_example(capsys, "ac16b_step_boundary.json")
    assert range_step(rep, "BOILER-01") == []


def test_ac16_step_does_not_cross_epochs():
    rep = analyze_quality(steam([540], epoch=1) + steam([569], epoch=2, start=0))
    assert range_step(rep) == []


def test_ac17_stuck_run(capsys):
    rep = from_example(capsys, "ac17a_stuck.json")
    assert findings(rep, "BOILER-01") == [(STUCK, 1, 7, 6)]
    rep = from_example(capsys, "ac17b_not_stuck.json")
    assert findings(rep, "BOILER-01") == []


def test_ac18_freshness(capsys):
    rep = from_example(capsys, "ac18_freshness.json")
    b, t = rep["sources"]["BOILER-01"]["freshness"], rep["sources"]["TURBINE-01"]["freshness"]
    assert (b["silence"], b["stale"]) == (150, True)
    assert (t["silence"], t["stale"]) == (100, False)          # boundary: > stale_after only
    assert rep["now"] == 250 and rep["stale_after"] == 100


def test_ac18_now_defaults_to_latest_receive_time():
    rep = analyze_quality(steam([540, 541]) + [("T", 1, 0, 500, payload("shaft_speed", 3000, "T"))])
    assert rep["now"] == 500 and rep["sources"]["S"]["freshness"]["silence"] == 499


# ---------------------------------------------------------------- AC-19 verdict

def lossy(n_lost, n=100):
    """Seq 0..n-1 of one source with the first n_lost missing (all LOST while n_lost <= n - 64)."""
    return steam([540 + (i % 7) / 10 for i in range(n)])[n_lost:]


def verdict(rep, source="S"):
    v = rep["sources"][source]
    return v["verdict"], [r["code"] for r in v["reasons"]]


def test_ac19_verdict_levels():
    assert verdict(analyze_quality(steam([540 + i / 10 for i in range(20)]))) == (GOOD, [])
    assert verdict(analyze_quality(lossy(5))) == (DEGRADED, ["LOSS"])       # 5/100 > 0.01
    assert verdict(analyze_quality(lossy(30))) == (POOR, ["LOSS_HIGH"])     # 30/100 > 0.2
    stale = steam([540 + i / 10 for i in range(20)]) + \
        [("T", 1, 0, 300, payload("shaft_speed", 3000, "T"))]
    assert verdict(analyze_quality(stale)) == (POOR, ["STALE"])
    one_bad = steam([540 + (i % 7) / 10 for i in range(200)])
    one_bad[50] = ("S", 1, 50, 50, payload("steam_temperature", 900))      # 1/200 = 0.005
    assert verdict(analyze_quality(one_bad)) == (DEGRADED, ["IMPLAUSIBLE"])
    one_bad[60] = ("S", 1, 60, 60, payload("steam_temperature", 900))
    one_bad[70] = ("S", 1, 70, 70, payload("steam_temperature", 900))      # 3/200 > 0.01
    assert verdict(analyze_quality(one_bad)) == (POOR, ["IMPLAUSIBLE_HIGH"])
    gap_epoch = steam([540, 540.1], epoch=1) + steam([540.2, 540.3], epoch=3)
    assert verdict(analyze_quality(gap_epoch)) == (DEGRADED, ["MISSING_EPOCHS"])


# ---------------------------------------------------------------- AC-20 ground truth (system)

@pytest.fixture(scope="module")
def faulty(tmp_path_factory):
    d = tmp_path_factory.mktemp("quality")
    plain = demo.run_demo(42, 1500, d / "plain.db", d)
    faults = {"spike": {"BOILER-01": 500}, "stuck": {"TURBINE-01": 900},
              "stop": {"BOILER-01": 1300}}
    bad = demo.run_demo(42, 1500, d / "faulty.db", d, faults=faults)
    return {"plain": plain, "faulty": bad}


def stored_ids(db):
    conn = sqlite3.connect(db)
    try:
        return {(s, e, q + 2 ** 63) for s, e, q in conn.execute("SELECT source, epoch, seq FROM records")}
    finally:
        conn.close()


def test_ac20_no_false_findings_on_clean_demo(faulty):
    snap = read_quality_snapshot(faulty["plain"].db_path)
    t0 = time.perf_counter()
    rep = analyze_quality(snap.samples, snap.too_old)
    assert time.perf_counter() - t0 < 1.0                               # NFR-2
    for src, v in rep["sources"].items():
        assert v["plausibility"]["findings_total"] == 0, src
        assert v["freshness"]["stale"] is False
        assert v["verdict"] == DEGRADED and [r["code"] for r in v["reasons"]] == ["LOSS"]


def test_ac20_injected_faults_are_found_exactly(faulty):
    run = faulty["faulty"]
    injected = run.log["faults"]["injected"]
    stored = stored_ids(run.db_path)
    snap = read_quality_snapshot(run.db_path)
    rep = analyze_quality(snap.samples, snap.too_old)
    # expected findings from the run log: injected faults that reached the database
    spike = [(x["source"], x["epoch"], x["seq"]) for x in injected if x["kind"] == "spike"]
    stuck = sorted(x["seq"] for x in injected if x["kind"] == "stuck"
                   and ("TURBINE-01", x["epoch"], x["seq"]) in stored)
    expected = {"BOILER-01": [(OUT_OF_RANGE, s[2], s[2], 1) for s in spike if s in stored],
                "TURBINE-01": [(STUCK, stuck[0], stuck[-1], len(stuck))]}
    assert len(stuck) >= rep["stuck_count"]
    for src in expected:
        assert findings(rep, src) == expected[src]
    assert rep["sources"]["BOILER-01"]["freshness"]["stale"] is True
    assert rep["sources"]["TURBINE-01"]["freshness"]["stale"] is False
    assert rep["sources"]["BOILER-01"]["verdict"] == POOR
    assert rep["sources"]["TURBINE-01"]["verdict"] == DEGRADED


def test_ac20_default_demo_unchanged(faulty):
    """NFR-4: without fault options the demo is byte-for-byte the PA1 run."""
    assert faulty["plain"].log["export_sha256"] == \
        "19b35d6b5d26635ab959977b6822c9815da4466d53c71ba243552494647665f6"
    assert "faults" not in faulty["plain"].log


# ---------------------------------------------------------------- AC-21 API and CLI

def call(store, path, method="GET"):
    return route(store, method, path, gap_window=64)


def test_ac21_quality_api(faulty, tmp_path):
    with Store(str(faulty["faulty"].db_path), "api") as st:
        status, body = call(st, "/quality")
        assert status == 200 and set(body["sources"]) == {"BOILER-01", "TURBINE-01"}
        status, body = call(st, "/quality?source=TURBINE-01")
        assert status == 200 and list(body["sources"]) == ["TURBINE-01"]
        assert call(st, "/quality?source=NOPE")[0] == 404
        for q in ("max_findings=0", "max_findings=abc", "max_findings=1001",
                  "max_findings=1&max_findings=2"):
            assert call(st, "/quality?" + q)[0] == 400, q
        assert call(st, "/quality", "POST")[0] == 405
        status, body = call(st, "/quality?max_findings=1")
        assert status == 200 and body["max_findings"] == 1 and body["window"] == 64
    with Store(":memory:", "mem") as st:
        assert call(st, "/quality")[0] == 503
    db = tmp_path / "tampered.db"
    with Store(str(db), "x"):
        pass
    conn = sqlite3.connect(db)
    conn.execute("INSERT INTO records (source, epoch, seq, payload, payload_sha256, received_at,"
                 " run_id) VALUES ('S', 1, 0, x'00', 'h', -5, 'x')")
    conn.commit()
    conn.close()
    with Store(str(db), "x") as st:
        status, body = call(st, "/quality")
    assert status == 500 and body["error"] == "invalid stored record"


@pytest.mark.parametrize("name", QUALITY_EXAMPLES)
def test_ac21_every_quality_example_runs(capsys, name):
    assert quality_main(["--input", str(EX / name)]) == 0


def test_ac21_cli_errors(capsys, faulty):
    assert quality_main(["--db", str(faulty["plain"].db_path), "--source", "NOPE"]) == 3
    with pytest.raises(SystemExit) as exc:
        quality_main(["--input", str(EX / "ac15_out_of_range.json"), "--stale-after", "0"])
    assert exc.value.code == 2


# ---------------------------------------------------------------- AC-22 reproducibility

def test_ac22_same_snapshot_same_report():
    rows = steam([540, 541, 600, 542, 569]) + steam([545.5] * 7, start=5) + \
        [("T", 2, 3, 40, payload("shaft_speed", 3001, "T"))]
    ref = json.dumps(analyze_quality(rows), sort_keys=True)
    rng = random.Random(7)
    for _ in range(5):
        shuffled = rows[:] + [rows[3]]
        rng.shuffle(shuffled)
        assert json.dumps(analyze_quality(shuffled), sort_keys=True) == ref


# ---------------------------------------------------------------- threats T9..T11, validation

def test_t9_limits_and_thresholds_are_echoed():
    """T9: a wrong limits table would hide or invent findings, so the report shows what it used."""
    rep = analyze_quality(steam([540]))
    assert rep["limits"]["steam_temperature"] == list(DEFAULT_LIMITS["steam_temperature"])
    assert rep["thresholds"] == {"degraded_loss": 0.01, "poor_loss": 0.2, "poor_violation": 0.01}
    with pytest.raises(ValueError):
        analyze_quality(steam([540]), limits={"steam_temperature": (570, 510, 26)})


def test_t10_freshness_ignores_sender_timestamps():
    """T10: a sender cannot look fresh by writing a new timestamp into its data."""
    rows = [("S", 1, i, i, json.dumps({"parameter": "steam_temperature", "value": 540,
                                       "ts": 10 ** 12}).encode()) for i in range(3)]
    rows.append(("T", 1, 0, 1000, payload("shaft_speed", 3000, "T")))
    assert analyze_quality(rows)["sources"]["S"]["freshness"]["stale"] is True


def test_t11_findings_are_bounded():
    """T11: many implausible values do not make the report unbounded."""
    rows = steam([900] * 2000)
    rep = analyze_quality(rows, max_findings=10)
    p = rep["sources"]["S"]["plausibility"]
    assert len(p["findings"]) == 10
    assert p["findings_total"] == 2001             # 2 000 OUT_OF_RANGE + one STUCK run
    assert p["findings_truncated"] is True


@pytest.mark.parametrize("row", [("S", 1, 0, -1, b"{}"), ("S", 1, 0, True, b"{}"),
                                 ("S", 1, 0, "5", b"{}"), ("S", 1, 0, 5)])
def test_invalid_rows_fail_closed(row):
    with pytest.raises(GapInputError):
        analyze_quality([row])


@pytest.mark.parametrize("kw", [{"stale_after": 0}, {"stuck_count": 1}, {"max_findings": 0},
                                {"now": -1}, {"degraded_loss": 0.5, "poor_loss": 0.1},
                                {"poor_violation": 2}])
def test_invalid_parameters(kw):
    with pytest.raises(ValueError):
        analyze_quality(steam([540]), **kw)


# ---------------------------------------------------------------- AC-23 sensor quality flag (v1.2)

def qpayload(value, quality=None, source="S"):
    rec = {"component": source, "parameter": "steam_temperature", "value": value}
    if quality is not None:
        rec["quality"] = quality
    return json.dumps(rec).encode()


def test_ac23_sensor_quality_flag(capsys):
    rep = from_example(capsys, "ac23_sensor_quality.json")
    pl = rep["sources"]["BOILER-01"]["plausibility"]
    assert findings(rep, "BOILER-01") == [(SENSOR_BAD, 2, 2, 1), (UNPARSEABLE, 4, 4, 1)]
    assert pl["sensor_quality"] == {"GOOD": 1, "UNCERTAIN": 1, "BAD": 1, "not_given": 1}
    assert pl["checked"] == 3                      # GOOD, UNCERTAIN and the record without a flag


def test_ac23_bad_values_are_not_step_reference_or_stuck():
    rows = [("S", 1, i, i, qpayload(v, q)) for i, (v, q) in
            enumerate([(540, "GOOD"), (700, "BAD"), (541, "GOOD")] +
                      [(545.5, "BAD")] * 7 + [(542, "GOOD")])]
    assert findings(analyze_quality(rows)) == [(SENSOR_BAD, i, i, 1) for i in [1] + list(range(3, 10))]


def test_ac23_verdict():
    def run(n_bad):
        rows = [("S", 1, i, i, qpayload(540 + i / 10, "BAD" if i < n_bad else "GOOD"))
                for i in range(100)]
        return verdict(analyze_quality(rows))
    assert run(1) == (DEGRADED, ["SENSOR_BAD"])          # 1 % is not above 1 %
    assert run(5) == (POOR, ["SENSOR_BAD_HIGH"])
    assert run(0) == (GOOD, [])


def test_ac23_demo_bad_flags_found_exactly(tmp_path):
    run = demo.run_demo(42, 1500, tmp_path / "bad.db", tmp_path, faults={"bad": {"TURBINE-01": 200}})
    stored = stored_ids(run.db_path)
    expected = sorted(x["seq"] for x in run.log["faults"]["injected"]
                      if x["kind"] == "bad" and (x["source"], x["epoch"], x["seq"]) in stored)
    assert len(expected) >= 1 and run.log["record_format"].startswith("v2")
    snap = read_quality_snapshot(run.db_path)
    rep = analyze_quality(snap.samples, snap.too_old)
    assert findings(rep, "TURBINE-01") == [(SENSOR_BAD, q, q, 1) for q in expected]
    assert findings(rep, "BOILER-01") == []
    assert rep["sources"]["TURBINE-01"]["plausibility"]["sensor_quality"]["BAD"] == len(expected)
    assert rep["sources"]["BOILER-01"]["plausibility"]["sensor_quality"]["not_given"] == 0


def test_ac23_format_v1_records_still_accepted(faulty):
    snap = read_quality_snapshot(faulty["plain"].db_path)
    rep = analyze_quality(snap.samples, snap.too_old)
    for v in rep["sources"].values():
        sq = v["plausibility"]["sensor_quality"]
        assert sq["not_given"] == v["plausibility"]["records"] and sq["BAD"] == 0


def test_t12_good_flag_does_not_hide_a_wrong_value():
    """T12: a GOOD flag is the sender's claim; range, step and stuck checks still run."""
    rows = [("S", 1, 0, 0, qpayload(540, "GOOD")), ("S", 1, 1, 1, qpayload(900, "GOOD"))]
    assert findings(analyze_quality(rows)) == [(OUT_OF_RANGE, 1, 1, 1)]


# ---------------------------------------------------------------- v1.3 (review against industry practice)

from owtel.quality_analyzer import FINDING_KINDS, REASON_CODES, SUSPECT_RANGE  # noqa: E402

LIM = {"steam_temperature": (0.0, 1000.0, 10.0)}


def series_at(pairs, source="S", epoch=1):
    """[(seq, value)] -> samples with received_at = seq."""
    return [(source, epoch, q, q, payload("steam_temperature", v, source)) for q, v in pairs]


def test_ac24_step_allows_change_over_lost_frames(capsys):
    rep = from_example(capsys, "ac24_step_after_gap.json")
    assert findings(rep, "BOILER-01") == [(STEP, 5, 5, 1)]
    # period 1: 100 -> 130 over 3 periods (30 = 3 x 10, boundary) is no STEP; 130 -> 145 is
    rep = analyze_quality(series_at([(0, 100), (1, 105), (4, 135), (5, 150)]), limits=LIM)
    assert findings(rep) == [(STEP, 5, 5, 1)]
    rep = analyze_quality(series_at([(0, 100), (1, 105), (4, 136)]), limits=LIM)
    assert findings(rep) == [(STEP, 4, 4, 1)]          # 31 > 30
    # the period is the parameter's own spacing (3 in the demo, three signals per source)
    rep = analyze_quality(series_at([(0, 100), (3, 105), (9, 125)]), limits=LIM)
    assert findings(rep) == []                          # 20 <= 2 periods x 10


def test_ac25_stuck_with_tolerance(capsys):
    rep = from_example(capsys, "ac25_stuck_with_noise.json")
    assert findings(rep, "BOILER-01") == [(STUCK, 1, 7, 7)]
    noisy = series_at([(i, 545.5 + (0.04 if i % 2 else -0.04)) for i in range(8)])
    assert findings(analyze_quality(noisy, limits=LIM)) == []                     # tolerance 0
    assert findings(analyze_quality(noisy, limits=LIM, stuck_tolerance=0.1)) == [(STUCK, 0, 7, 8)]
    assert findings(analyze_quality(noisy[:5], limits=LIM, stuck_tolerance=0.1)) == []
    with pytest.raises(ValueError):
        analyze_quality(noisy, stuck_tolerance=-1)


def test_ac26_suspect_range(capsys):
    rep = from_example(capsys, "ac26_suspect_range.json")
    assert findings(rep, "BOILER-01") == [(SUSPECT_RANGE, 1, 1, 1), (OUT_OF_RANGE, 2, 2, 1)]
    one = steam([540 + i / 10 for i in range(99)] + [560])
    assert verdict(analyze_quality(one)) == (DEGRADED, ["SUSPECT"])     # suspect alone: DEGRADED
    three = {"steam_temperature": DEFAULT_LIMITS["steam_temperature"][:3]}
    assert findings(analyze_quality(steam([540, 560]), limits=three)) == []   # no suspect range
    for bad in [(510.0, 570.0, 26.0, 500.0, 558.0), (510.0, 570.0, 26.0, 560.0, 550.0),
                (510.0, 570.0, 26.0, 522.0)]:
        with pytest.raises(ValueError):
            analyze_quality(steam([540]), limits={"steam_temperature": bad})


def test_ac27_rejected_frames_summary(faulty, tmp_path):
    run = faulty["plain"]
    snap = read_quality_snapshot(run.db_path)
    rep = analyze_quality(snap.samples, snap.too_old, rejected=snap.rejected)
    rf = rep["rejected_frames"]
    assert rf["quarantined_total"] == run.log["verdicts"]["QUARANTINE"] == 316
    assert rf["duplicates_total"] == run.log["verdicts"]["DUPLICATE"] == 265
    by_reason = {}
    for key, n in rf["by_verdict_reason"].items():
        by_reason[key.split("/", 1)[1]] = by_reason.get(key.split("/", 1)[1], 0) + n
    assert by_reason == run.log["reasons"]
    assert rf["attributed_to_sources"] is False
    store = Store(str(run.db_path), "api-test")
    try:
        status, body = call(store, "/quality")
    finally:
        store.close()
    assert status == 200 and body["rejected_frames"] == rf
    assert "rejected_frames" not in analyze_quality(snap.samples)      # only when given


def test_ac28_properties_random_inputs():
    """Order, duplicates and the gap identity on 300 seeded random inputs (stdlib random)."""
    rng = random.Random(20261228)
    for case in range(300):
        rows = []
        for src in ("A", "B"):
            for epoch in range(1, rng.randint(1, 3) + 1):
                n = rng.randint(1, 120)
                kept = sorted(rng.sample(range(n), rng.randint(1, n)))
                rows += [(src, epoch, q, q + 1000 * epoch,
                          payload("steam_temperature", round(rng.uniform(530, 550), 2), src))
                         for q in kept]
        base = analyze_quality(rows)
        shuffled = rows[:] + [rng.choice(rows)]
        rng.shuffle(shuffled)
        assert analyze_quality(shuffled) == base, case                   # NFR-1
        gaps = analyze([r[:3] for r in rows])
        for src, rep in gaps["sources"].items():
            for ep in rep["epochs"]:
                stored = {r[2] for r in rows if r[0] == src and r[1] == ep["epoch"]}
                missing = set()
                for g in ep["gaps"]:
                    missing |= set(range(g["first"], g["last"] + 1))
                assert missing == set(range(ep["highest_seq"] + 1)) - stored, case
                assert ep["lost"] + ep["pending"] == len(missing)


def test_ac28_reader_on_wal_database(tmp_path):
    db = tmp_path / "wal.db"
    store = Store(str(db), "wal")
    try:
        store._conn.execute("PRAGMA journal_mode=WAL")
        store._conn.execute(
            "INSERT INTO records (source, epoch, seq, payload, payload_sha256, received_at, run_id)"
            " VALUES ('S', 1, ?, ?, 'x', 0, 'wal')", (0 - 2 ** 63, payload("steam_temperature", 540)))
        store._conn.commit()
        snap = read_quality_snapshot(db)             # writer still open, WAL file present
        assert [(s, e, q) for s, e, q, _, _ in snap.samples] == [("S", 1, 0)]
    finally:
        store.close()


def test_ac29_every_code_is_mapped_and_every_threshold_justified():
    docs = Path(__file__).resolve().parents[2] / "docs"
    mapping = (docs / "quality_mapping.md").read_text(encoding="utf-8")
    for code in FINDING_KINDS + REASON_CODES:
        assert f"`{code}`" in mapping, code
    adr = (docs / "adr" / "ADR-002-verdict-and-thresholds.md").read_text(encoding="utf-8")
    rep = analyze_quality(steam([540]))
    names = ["stale_after", "stuck_count", "stuck_tolerance", "max_findings", "window",
             "max_gaps", "jump_alert"] + list(rep["thresholds"]) + ["limits"]
    for name in names:
        assert f"`{name}`" in adr, name
