"""Writes the prepared inputs for AC-15..AC-18 (PA2 v1.1). Run: python examples/make_quality_examples.py"""
import json, pathlib
ex = pathlib.Path(__file__).resolve().parent
def P(param, v): return {"component": "BOILER-01", "parameter": param, "value": v, "unit": "C"}
def series(src, vals, param="steam_temperature", start_rat=0):
    return [[src, 1, i, start_rat + i, P(param, v) if not isinstance(v, (str, dict)) else v] for i, v in enumerate(vals)]
files = {
 "ac15_out_of_range.json": {"_doc": "AC-15: seq 2 out of range (600 > 570); seq 4 payload is not JSON; seq 5 parameter without limits (unchecked)",
     "samples": series("BOILER-01", [540, 541, 600, 542, "not json", {"parameter": "unknown_param", "value": 1}])},
 "ac16a_step_reference.json": {"_doc": "AC-16 (a): 600 is OUT_OF_RANGE and is not the step reference, so 542 is not a STEP; 569 is a STEP (27 > 26)",
     "samples": series("BOILER-01", [540, 541, 600, 542, 569])},
 "ac16b_step_boundary.json": {"_doc": "AC-16 (b): a change of exactly 26 (the limit) is not a STEP",
     "samples": series("BOILER-01", [540, 566])},
 "ac17a_stuck.json": {"_doc": "AC-17 (a): value 545.5 at seq 1..7, seq 4 not stored -> stored run of 6 equal values -> one STUCK finding seq 1..7, count 6",
     "samples": [s for s in series("BOILER-01", [540, 545.5, 545.5, 545.5, 545.5, 545.5, 545.5, 545.5, 541]) if s[2] != 4]},
 "ac17b_not_stuck.json": {"_doc": "AC-17 (b): five equal values -> no finding (stuck_count 6)",
     "samples": series("BOILER-01", [540, 545.5, 545.5, 545.5, 545.5, 545.5, 541])},
 "ac18_freshness.json": {"_doc": "AC-18: now 250, stale_after 100: BOILER-01 last at 100 -> silence 150, stale; TURBINE-01 last at 150 -> silence 100, not stale (boundary)",
     "now": 250, "stale_after": 100,
     "samples": [["BOILER-01", 1, i, 90 + i, P("steam_temperature", 540 + i / 10)] for i in range(11)] +
                [["TURBINE-01", 1, i, 140 + i, {"component": "TURBINE-01", "parameter": "shaft_speed", "value": 3000 + i, "unit": "rpm"}] for i in range(11)]},
 "ac23_sensor_quality.json": {"_doc": "AC-23 (v1.2): sensor quality flag. seq 0 GOOD, seq 1 UNCERTAIN (checked as usual), seq 2 BAD 900 -> SENSOR_BAD only (not OUT_OF_RANGE, not a step reference), seq 3 no flag (format v1), seq 4 unknown flag 'OK' -> UNPARSEABLE",
     "samples": [["BOILER-01", 1, i, i, r] for i, r in enumerate([dict(P("steam_temperature", 540), quality="GOOD"), dict(P("steam_temperature", 541), quality="UNCERTAIN"), dict(P("steam_temperature", 900), quality="BAD"), P("steam_temperature", 542), dict(P("steam_temperature", 543), quality="OK")])]},
}
for name, data in files.items():
    (ex / name).write_text(json.dumps(data, indent=1) + "\n", encoding="utf-8")
print("ok")
