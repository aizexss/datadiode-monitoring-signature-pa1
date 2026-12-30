# PA2 defence script (7–10 min, one working scenario)

Scenario: BOILER-01 restarts during the run; the receiver must tell which records never arrived.
Prepare before the defence (in `pa2/`): `pip install -r requirements.txt`; open `docs/img/fig_architecture.svg`,
`src/owtel/gap_analyzer.py`, `results/ac_results.md`.

## 1. Prototype result that shaped the requirements (1 min)
- PA1 demo, seed 42: 3 000 frames sent, 2 720 stored. `/stats` shows only counts.
- `python results/observation.py` → 280 missing: 155 dropped, 125 corrupted; BOILER-01 is missing seq 0.
- A diode has no back channel, so only the receiver can tell the operator what to recover and whether a gap is final.

## 2. One requirement before and after AI clarification (1.5 min)
- Draft: “Late frames must not be reported as lost.”
- Sonnet 5.5 review (`ai_logs/pa2/clarification_response.md`, A1): for `0, 1, 3..40` seq 2 is *lost* if “late” means
  more than 16 behind the top (the reorder bound), but *pending* if it means “the window can still accept it” (W = 64).
- Clarified FR-2: PENDING while `seq > H − W`, LOST when `seq ≤ H − W` or in an older epoch. Show AC-03: 0..9, 11..74 → LOST;
  0..9, 11..73 → PENDING. One value of H changes the expected result.
- Why W = 64: the RFC 4303 default replay window (minimum 32); the channel delays a frame by at most 16 positions, so a late
  frame is still inside the window and is shown PENDING, not LOST.

## 3. Two architecture options (1.5 min)
- A: tracker inside `Store.apply()` (real-time, but changes the verified receive path and needs its own state file).
- B (chosen): read-only GapReader + pure GapAnalyzer + `/gaps` route. Deciding criteria: NFR-4 (PA1 path unchanged) and
  NFR-1 (report = function of the DB snapshot). Limitation: rescan per report, no push alerts.
- A becomes better with retention (deleted records would look missing), very large DBs, or alarm requirements.

## 4. Trace input → output on the diagram and in code; one threat (2 min)
- Source (left of TB1, simulated in the demo): PLC/RTU → SCADA / historian; the TX gateway (C1) at the edge of the OT network
  reads the values, computes SHA-256 and signs each frame with its private key (the key never leaves the gateway).
- TB1: raw frame bytes → `rx_verify.verify()` (hash and signature checked with public keys installed offline) →
  `Store.apply()` + `ReplayWindow` → `records`, `decision_log`.
- C7a `gap_reader.read_snapshot()` (SQLite `mode=ro`) → C7b `gap_analyzer.analyze()` (`_missing_ranges`, `_split` at H − W)
  → C7c `api._gaps()` → operator (TB2).
- Threat T1 (T1–T13 in `docs/threat_model.md`): a forged frame with seq 2^64 − 1 would create a false gap of 2^64. Control: C7a uses only stored (verified)
  records and TOO_OLD entries with the verified label. Show `python -m pytest tests/pa2 -k t1 -v` (two tests: forged huge-seq frame; unverified TOO_OLD label ignored). This control goes to PA5.

## 5. Live run and comparison with a Week 3 criterion (2 min)
```bash
export PYTHONPATH=src            # Windows: set PYTHONPATH=src
python -m owtel.gap_report --input examples/ac03_boundary_pending.json   # AC-03 (b): [10,10] PENDING
python -m owtel.gap_report --input examples/ac03_boundary_lost.json      # AC-03 (a): [10,10] LOST
python -m owtel.run_demo --seed 42 --n 1500 --db runs/restart.db --restart BOILER-01:750 --gaps
```
- Expected output: BOILER-01 lost 135, pending 4, epochs [1, 2]; TURBINE-01 lost 137, pending 5.
- Open `runs/seed42-n1500-restart-BOILER-01-750-gaps.json`: epoch 1 has only LOST gaps and `too_old_arrivals` 1 → AC-05/AC-07.
- `python results/verify_ac.py` → 29/29 PASS; AC-13: reported missing = sender's send log, per source and epoch.
- Data quality (v1.1, if asked or time allows):
  `python -m owtel.run_demo --seed 42 --n 1500 --db runs/faulty.db --spike BOILER-01:500 --stuck TURBINE-01:900 --stop BOILER-01:1300 --quality`
  → BOILER-01 POOR (STALE, one OUT_OF_RANGE at seq 500), TURBINE-01 DEGRADED (one STUCK run); AC-20: findings = injected faults that reached the database.
- Defects: D1 (found by AC-08, fix `_split()`) and D2 (found by the independent review: `suspicious` decided before the split); limitations: tail loss and lost epochs only signalled; no API auth;
  software channel, synthetic data.

## Likely questions (short answers)
1. *Requirement vs acceptance criterion?* FR-2 says how a gap is classified; AC-03 fixes concrete input (0..9, 11..74) and the
   observable result (`[10,10]` LOST).
2. *Where is a trust boundary, what crosses it?* TB1: raw frame bytes from the channel; TB2: HTTP query strings.
3. *How do you know the control works?* Test T1 sends a forged huge-seq frame; it is quarantined and no gap appears.
4. *When would option A win?* Retention, scale beyond NFR-2, need for real-time alarms.
5. *What did verification reveal?* D1 (range crossing H − W); requirement changes FR-5, FR-8 (kept in spec §8).
6. *Why loss accounting and not data analysis?* It is the first part of data analysis: completeness. Since v1.1 the same
   read-only design adds freshness, plausibility and a verdict per source (FR-11…FR-15, AC-15…AC-22).
7. *Which data format, and is it fit for production?* One JSON record per frame (about 220 bytes): a lost frame loses one
   reading, not a file. Since v1.2 each record may carry `quality` (GOOD / UNCERTAIN / BAD), like the status that OPC UA and
   IEC 104 send with every value; BAD values give `SENSOR_BAD` and lower the verdict (FR-16, AC-23). Files (CSV archives) are
   a separate transfer: if one frame of a file is lost, the whole file fails its hash.
8. *Does it follow industry practice?* The transfer part does: a signature on every frame and replay protection (ANSSI,
   NCSC), window 64 (RFC 4303 default), rejected frames logged and counted. The checks follow QARTOD and OPC UA since v1.3:
   step per elapsed period, flat line with tolerance, two range levels; every threshold is justified in ADR-002 and every
   code mapped in `docs/quality_mapping.md`. Delivery (heartbeat, FEC, resend) is left to the product by the standards and is
   listed as a limitation.
9. *With what does the receiver compare the hash and signature?* Not with an original file: it checks the signature with the
   TX gateway's public key, installed in advance. Only the holder of the private key can make a valid signature, and the hash
   is inside the signed data, so a frame changed or replaced after signing is quarantined (HASH_MISMATCH, BAD_SIGNATURE,
   UNKNOWN_SOURCE). Data altered before signing (a compromised SCADA or a stolen key) passes; this is outside C7, listed as a
   limitation, and only partly caught by the plausibility checks.
