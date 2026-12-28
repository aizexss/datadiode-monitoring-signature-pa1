"""C7d QualityAnalyzer: data quality report on top of gap accounting (PA2 v1.1, FR-11..FR-15).

    analyze_quality(samples, too_old=(), *, window=64, max_gaps=100, jump_alert=4096,
                    now=None, stale_after=100, stuck_count=6, max_findings=100,
                    limits=DEFAULT_LIMITS, degraded_loss=0.01, poor_loss=0.2,
                    poor_violation=0.01) -> dict

A pure function, like GapAnalyzer: the same snapshot and parameters give the same report.
samples: rows (source, epoch, seq, received_at, payload) of stored (verified) records.
Four parts per source:
  completeness  - from analyze() (FR-1..FR-9), unchanged;
  freshness     - silence = now - last received_at; stale if silence > stale_after (FR-12);
  plausibility  - per parameter, in (epoch, seq) order: OUT_OF_RANGE, STEP, STUCK,
                  UNPARSEABLE (FR-13); sensor quality flag BAD -> SENSOR_BAD (FR-16);
  verdict       - GOOD / DEGRADED / POOR with the reasons (FR-14).
Time is the receiver's received_at, never the sender's timestamp (threat T10).
"""
from __future__ import annotations

import json
import math
from collections import defaultdict

from .gap_analyzer import GapInputError, analyze

# Plausible limits of the simulated plant signals (run_demo.SIGNALS), see ADR-002:
# (min, max, max_step, suspect_min, suspect_max). Hard range about mean +- 10 sigma (FAIL /
# "impossible"), suspect range mean +- 6 sigma (SUSPECT / "unusual", v1.3), step about 6 sigma of
# the difference of two consecutive values. A 3-tuple (min, max, max_step) has no suspect range.
DEFAULT_LIMITS: dict[str, tuple[float, ...]] = {
    "drum_pressure": (11.0, 14.2, 1.3, 11.7, 13.5),
    "steam_temperature": (510.0, 570.0, 26.0, 522.0, 558.0),
    "feedwater_flow": (170.0, 250.0, 35.0, 186.0, 234.0),
    "shaft_speed": (2940.0, 3060.0, 52.0, 2964.0, 3036.0),
    "bearing_temperature": (57.0, 87.0, 13.0, 63.0, 81.0),
    "vibration": (0.0, 4.4, 1.7, 1.2, 3.6),
}

GOOD, DEGRADED, POOR = "GOOD", "DEGRADED", "POOR"
OUT_OF_RANGE, STEP, STUCK, UNPARSEABLE = "OUT_OF_RANGE", "STEP", "STUCK", "UNPARSEABLE"
SENSOR_BAD, SUSPECT_RANGE = "SENSOR_BAD", "SUSPECT_RANGE"
_KIND_ORDER = {UNPARSEABLE: 0, SENSOR_BAD: 1, OUT_OF_RANGE: 2, SUSPECT_RANGE: 3, STEP: 4,
               STUCK: 5}
FINDING_KINDS = tuple(_KIND_ORDER)
REASON_CODES = ("STALE", "LOSS_HIGH", "LOSS", "IMPLAUSIBLE_HIGH", "IMPLAUSIBLE", "SUSPECT",
                "SENSOR_BAD_HIGH", "SENSOR_BAD", "MISSING_EPOCHS", "SUSPICIOUS_GAP")
# FR-16: optional "quality" of the reading, as the sensor or gateway reports it (the same three
# classes as OPC UA status codes and the IEC 104 quality descriptor are mapped to).
SENSOR_QUALITIES = ("GOOD", "UNCERTAIN", "BAD")


def _reject_constant(name: str):
    raise ValueError(f"non-finite number {name}")


def _parse(payload) -> tuple[str, float, str | None] | None:
    """(parameter, value, quality) or None when the payload is not a usable telemetry record.
    quality is None when the record has no "quality" field (records of format v1)."""
    try:
        text = payload.decode("utf-8") if isinstance(payload, (bytes, bytearray)) else payload
        obj = json.loads(text, parse_constant=_reject_constant)
    except (ValueError, TypeError, UnicodeDecodeError, RecursionError):
        return None
    if not isinstance(obj, dict):
        return None
    parameter, value = obj.get("parameter"), obj.get("value")
    if not isinstance(parameter, str) or not parameter:
        return None
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    value = float(value) if isinstance(value, int) and abs(value) < 2 ** 53 else value
    if isinstance(value, float) and not math.isfinite(value):
        return None
    quality = obj.get("quality")
    if quality is not None and quality not in SENSOR_QUALITIES:
        return None
    return parameter, value, quality


def _check_params(now, stale_after, stuck_count, max_findings, limits,
                  degraded_loss, poor_loss, poor_violation, stuck_tolerance=0.0) -> None:
    if isinstance(stuck_tolerance, bool) or not isinstance(stuck_tolerance, (int, float)) \
            or not math.isfinite(stuck_tolerance) or stuck_tolerance < 0:
        raise ValueError("stuck_tolerance must be a finite number >= 0")
    for name, v in (("stale_after", stale_after), ("stuck_count", stuck_count),
                    ("max_findings", max_findings)):
        if isinstance(v, bool) or not isinstance(v, int) or v < 1:
            raise ValueError(f"{name} must be an integer >= 1")
    if stuck_count < 2:
        raise ValueError("stuck_count must be >= 2")
    if now is not None and (isinstance(now, bool) or not isinstance(now, int) or now < 0):
        raise ValueError("now must be an integer >= 0")
    for name, v in (("degraded_loss", degraded_loss), ("poor_loss", poor_loss),
                    ("poor_violation", poor_violation)):
        if isinstance(v, bool) or not isinstance(v, (int, float)) or not 0 <= v <= 1:
            raise ValueError(f"{name} must be a number in [0, 1]")
    if degraded_loss > poor_loss:
        raise ValueError("degraded_loss must not exceed poor_loss")
    for p, lim in limits.items():
        if not (isinstance(p, str) and isinstance(lim, (tuple, list)) and len(lim) in (3, 5)
                and all(isinstance(x, (int, float)) and not isinstance(x, bool)
                        and math.isfinite(x) for x in lim)
                and lim[0] <= lim[1] and lim[2] > 0
                and (len(lim) == 3 or lim[0] <= lim[3] <= lim[4] <= lim[1])):
            raise ValueError(f"invalid limits for parameter {p!r}: need (min <= max, step > 0"
                             f"[, min <= suspect_min <= suspect_max <= max])")


def _finding(kind, epoch, first, last, count, parameter, value) -> dict:
    return {"kind": kind, "epoch": epoch, "seq": first, "last_seq": last, "count": count,
            "parameter": parameter, "value": value}


def _plausibility(rows: list[tuple], limits, stuck_count: int,
                  stuck_tolerance: float = 0.0) -> tuple[list[dict], int, int, dict]:
    """rows: (epoch, seq, payload) of one source, sorted.
    Returns (findings, checked, unchecked, sensor quality counts)."""
    findings: list[dict] = []
    series: dict[tuple, list[tuple]] = defaultdict(list)   # (epoch, parameter) -> [(seq, v)]
    checked = unchecked = 0
    sensor = {"GOOD": 0, "UNCERTAIN": 0, "BAD": 0, "not_given": 0}
    for epoch, seq, payload in rows:
        parsed = _parse(payload)
        if parsed is None:
            findings.append(_finding(UNPARSEABLE, epoch, seq, seq, 1, None, None))
            continue
        parameter, value, quality = parsed
        sensor[quality or "not_given"] += 1
        if quality == "BAD":                   # FR-16: the sensor itself says the value is bad;
            findings.append(_finding(SENSOR_BAD, epoch, seq, seq, 1, parameter, value))
            continue                           # it is not used for range, step or stuck checks
        if parameter not in limits:
            unchecked += 1
            continue
        checked += 1
        series[(epoch, parameter)].append((seq, value))
    for (epoch, parameter), values in series.items():
        lim = limits[parameter]
        lo, hi, step = lim[0], lim[1], lim[2]
        s_lo, s_hi = (lim[3], lim[4]) if len(lim) == 5 else (lo, hi)
        # FR-13b (v1.3): the allowed step grows with the number of sample periods since the
        # reference, so values around lost frames are not flagged (rate of change, as QARTOD).
        # Sample period = smallest seq distance between two samples of this parameter and epoch.
        period = min((b[0] - a[0] for a, b in zip(values, values[1:])), default=1) or 1
        reference = None                       # (seq, value) of the last in-range value
        for seq, v in values:
            if not lo <= v <= hi:
                findings.append(_finding(OUT_OF_RANGE, epoch, seq, seq, 1, parameter, v))
                continue
            if not s_lo <= v <= s_hi:          # FR-17: unusual but possible
                findings.append(_finding(SUSPECT_RANGE, epoch, seq, seq, 1, parameter, v))
            if reference is not None:
                periods = -(-(seq - reference[0]) // period)       # ceil
                if abs(v - reference[1]) > step * periods:
                    findings.append(_finding(STEP, epoch, seq, seq, 1, parameter, v))
            reference = (seq, v)
        # FR-13c (v1.3): a run of consecutive values whose spread (max - min) is within
        # stuck_tolerance; tolerance 0 means exactly equal values.
        run_start, run_lo, run_hi = 0, None, None
        for i in range(len(values) + 1):
            if i < len(values):
                v = values[i][1]
                lo_i = v if run_lo is None else min(run_lo, v)
                hi_i = v if run_hi is None else max(run_hi, v)
                if hi_i - lo_i <= stuck_tolerance:
                    run_lo, run_hi = lo_i, hi_i
                    continue
            length = i - run_start
            if length >= stuck_count:
                findings.append(_finding(STUCK, epoch, values[run_start][0], values[i - 1][0],
                                         length, parameter, values[run_start][1]))
            if i < len(values):
                run_start, run_lo, run_hi = i, values[i][1], values[i][1]
    findings.sort(key=lambda f: (f["epoch"], f["seq"], _KIND_ORDER[f["kind"]],
                                 f["parameter"] or ""))
    return findings, checked, unchecked, sensor


def analyze_quality(samples, too_old=(), *, window: int = 64, max_gaps: int = 100,
                    jump_alert: int = 4096, now: int | None = None, stale_after: int = 100,
                    stuck_count: int = 6, max_findings: int = 100, limits=None,
                    degraded_loss: float = 0.01, poor_loss: float = 0.2,
                    poor_violation: float = 0.01, stuck_tolerance: float = 0.0,
                    rejected: dict | None = None) -> dict:
    limits = DEFAULT_LIMITS if limits is None else limits
    _check_params(now, stale_after, stuck_count, max_findings, limits,
                  degraded_loss, poor_loss, poor_violation, stuck_tolerance)
    samples = list(samples)
    for i, row in enumerate(samples):
        if not isinstance(row, (tuple, list)) or len(row) != 5:
            raise GapInputError("sample", i, row, "expected (source, epoch, seq, received_at, payload)")
        rat = row[3]
        if isinstance(rat, bool) or not isinstance(rat, int) or rat < 0:
            raise GapInputError("sample", i, row, "received_at must be an integer >= 0")
    gaps = analyze([tuple(r[:3]) for r in samples], too_old, window=window,
                   max_gaps=max_gaps, jump_alert=jump_alert)      # validates ids (FR-9)

    # Deduplicate by id (FR-9: duplicate rows count once); keep the earliest received copy.
    by_id: dict[tuple, tuple] = {}
    for s, e, q, rat, payload in samples:
        key = (s, e, q)
        if key not in by_id or rat < by_id[key][0]:
            by_id[key] = (rat, payload)
    if now is None:
        now = max((v[0] for v in by_id.values()), default=0)
    per_source: dict[str, list[tuple]] = defaultdict(list)
    last_seen: dict[str, int] = {}
    for (s, e, q), (rat, payload) in by_id.items():
        per_source[s].append((e, q, payload))
        last_seen[s] = max(last_seen.get(s, rat), rat)

    sources = {}
    for source, gap in gaps["sources"].items():
        rows = sorted(per_source[source], key=lambda r: (r[0], r[1]))
        findings, checked, unchecked, sensor = _plausibility(rows, limits, stuck_count,
                                                             stuck_tolerance)
        flagged = sum(f["count"] for f in findings if f["kind"] not in (SENSOR_BAD, SUSPECT_RANGE))
        suspect = sum(1 for f in findings if f["kind"] == SUSPECT_RANGE)
        violation_ratio = round(flagged / len(rows), 6)
        sensor_bad_ratio = round(sensor["BAD"] / len(rows), 6)
        silence = max(0, now - last_seen[source])
        stale = silence > stale_after
        suspicious = sum(1 for ep in gap["epochs"] for g in ep["gaps"] if g["suspicious"])
        reasons = []
        if stale:
            reasons.append({"code": "STALE", "value": silence, "limit": stale_after})
        if gap["loss_ratio"] > poor_loss:
            reasons.append({"code": "LOSS_HIGH", "value": gap["loss_ratio"], "limit": poor_loss})
        elif gap["loss_ratio"] > degraded_loss:
            reasons.append({"code": "LOSS", "value": gap["loss_ratio"], "limit": degraded_loss})
        if violation_ratio > poor_violation:
            reasons.append({"code": "IMPLAUSIBLE_HIGH", "value": violation_ratio,
                            "limit": poor_violation})
        elif flagged:
            reasons.append({"code": "IMPLAUSIBLE", "value": violation_ratio, "limit": 0})
        if suspect:                               # FR-17: unusual values lower the verdict only
            reasons.append({"code": "SUSPECT", "value": suspect, "limit": 0})   # to DEGRADED
        if sensor_bad_ratio > poor_violation:     # FR-16: the sensor itself reports BAD values
            reasons.append({"code": "SENSOR_BAD_HIGH", "value": sensor_bad_ratio,
                            "limit": poor_violation})
        elif sensor_bad_ratio > 0:
            reasons.append({"code": "SENSOR_BAD", "value": sensor_bad_ratio, "limit": 0})
        if gap["missing_epochs_total"]:
            reasons.append({"code": "MISSING_EPOCHS", "value": gap["missing_epochs_total"],
                            "limit": 0})
        if suspicious:
            reasons.append({"code": "SUSPICIOUS_GAP", "value": suspicious, "limit": 0})
        poor_codes = {"STALE", "LOSS_HIGH", "IMPLAUSIBLE_HIGH", "SENSOR_BAD_HIGH"}
        if any(r["code"] in poor_codes for r in reasons):
            verdict = POOR
        elif reasons:
            verdict = DEGRADED
        else:
            verdict = GOOD
        sources[source] = {
            "completeness": {k: gap[k] for k in ("lost", "pending", "expected", "loss_ratio",
                                                 "missing_epochs_total")}
                            | {"suspicious_gaps": suspicious},
            "freshness": {"last_received_at": last_seen[source], "silence": silence,
                          "stale": stale},
            "plausibility": {"records": len(rows), "checked": checked, "unchecked": unchecked,
                             "sensor_quality": sensor,
                             "flagged_values": flagged, "violation_ratio": violation_ratio,
                             "findings": findings[:max_findings],
                             "findings_total": len(findings),
                             "findings_truncated": len(findings) > max_findings},
            "verdict": verdict,
            "reasons": reasons,
        }
    return {
        "window": window, "max_gaps": max_gaps, "jump_alert": jump_alert, "now": now,
        "stale_after": stale_after, "stuck_count": stuck_count, "stuck_tolerance": stuck_tolerance,
        "max_findings": max_findings,
        "limits": {p: list(v) for p, v in sorted(limits.items())},
        "thresholds": {"degraded_loss": degraded_loss, "poor_loss": poor_loss,
                       "poor_violation": poor_violation},
        "sources": sources,
        **({"rejected_frames": _rejected_summary(rejected)} if rejected is not None else {}),
    }


def _rejected_summary(rejected: dict) -> dict:
    """FR-18 (v1.3): frames the receiver rejected, by verdict and reason, from decision_log.
    Not attributed to sources: the source id of a rejected frame is not authenticated (T1)."""
    by = {}
    for key, n in rejected.items():
        if not (isinstance(key, (tuple, list)) and len(key) == 2 and all(isinstance(k, str) or k is None for k in key)
                and isinstance(n, int) and not isinstance(n, bool) and n >= 0):
            raise GapInputError("rejected", 0, (key, n), "expected (verdict, reason) -> count")
        by[f"{key[0]}/{key[1] or '-'}"] = n
    total = sum(n for k, n in by.items() if k.startswith("QUARANTINE/"))
    return {"quarantined_total": total,
            "duplicates_total": sum(n for k, n in by.items() if k.startswith("DUPLICATE/")),
            "by_verdict_reason": dict(sorted(by.items())),
            "attributed_to_sources": False}
