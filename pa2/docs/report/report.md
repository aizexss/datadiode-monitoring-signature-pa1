<div class="titlepage">
<p class="tp-course">AI-Assisted Software Development</p>
<p class="tp-kind">Practical Assignment 2<br>Specification-Driven Software Development: Architecture Design, Threat Modeling, and Implementation of the Research Module</p>
<p class="tp-title">Data Quality Analysis at the Receiving Side of a One-Way Telemetry Channel: Gap Accounting, Freshness and Plausibility</p>
<p class="tp-sub">Report on module C7 of the project “Duplicate Detection and Authenticity Verification of Telemetry at the Receiving Side of a One-Way Channel”</p>
<table class="tp-meta">
<tr><td>Student</td><td>Aibar Ibragimov</td></tr>
<tr><td>Group</td><td>SSE-2601M</td></tr>
<tr><td>Git repository</td><td><a href="https://github.com/aizexss/datadiode-monitoring-signature-pa1/tree/main/pa2">https://github.com/aizexss/datadiode-monitoring-signature-pa1/tree/main/pa2</a></td></tr>
<tr><td>AI assistant (requirement review)</td><td>Claude Sonnet 5.5 (Anthropic); full list of AI use in §5.4 and the Development Log</td></tr>
<tr><td>Date</td><td>26 December 2026; version 1.3 of 28 December 2026</td></tr>
</table>
</div>

## 1. Project and Module Description

**Project objective (from PA1).** A receiver at the end of a one-way channel (data diode) verifies signed telemetry frames of simulated plant components (`BOILER-01`, `TURBINE-01`), removes duplicates with a bounded replay window (W = 64) and stores verified records with provenance. The channel can lose, duplicate, reorder, corrupt and forge frames; there is no retransmission and no feedback to the sender. **Where the data comes from (Fig. 1).** In a plant, controllers (PLC/RTU) feed SCADA and the historian; a TX gateway at the edge of the OT network reads (polls) the values, hashes and signs each record with a private key that never leaves it. The hash and the signature travel inside the frame; the receiver recomputes the hash and checks the signature with public keys installed offline, so a frame changed or replaced after signing is rejected (Fig. 2, Appendix B). In the project the plant and SCADA are simulated by seeded signals (`run_demo`).

**Observation from PA1 that defines the module.** In the seeded PA1 demo (seed 42, 1 500 records per source) the sender produced 3 000 frames and the receiver stored 2 720 records (FORWARD 2 720, DUPLICATE 265, QUARANTINE 316). The receiver reports how many frames it accepted and rejected, but not **which** records never arrived: the send log shows 280 missing (155 dropped, 125 corrupted without a clean copy; `results/observation.py`). With no back channel, only the receiver can tell the operator which data must be recovered by other means and whether a gap is final.

**Module purpose.** C7 *Gap Accounting* produces, on request, a report per source and epoch: missing sequence numbers as ranges, the state of each range (`PENDING`: the replay window can still accept the frame; `LOST`: it never can), the loss ratio, frames that arrived too late, and signals for what cannot be measured (tail loss, missing epochs). Input: a read-only snapshot of the receiver database. Output: JSON via `GET /gaps` and `run_demo --gaps`.

**Version 1.1 (after the preliminary review).** C7 became a data quality analysis: gap accounting stays the first part, and C7 adds **freshness** (receiver time), **plausibility** (range, step, frozen sensor, unusable payload) and a **verdict** per source (GOOD / DEGRADED / POOR): `GET /quality`. **Version 1.2** adds the sensor's own status of each value (`quality`: GOOD / UNCERTAIN / BAD) to the record format (§2.3). **Version 1.3** applies a review against industry practice (§6): checks refined as in QARTOD and OPC UA, every threshold justified (ADR-002).

**How this report answers the assessment criteria.**

<div class="wrapfirst">

| Assessment indicator | Where | What shows it |
|---|---|---|
| 1. Testable requirements and acceptance criteria | §2 | 18 FR as rules with exact outputs; ambiguities removed with an AI review (§2.1); 29 AC with exact expected values for normal, boundary and invalid inputs (§2.2) |
| 2. Architecture options compared with justified criteria | §3 | two options, criteria taken from NFR-1, NFR-2, NFR-4 and the AC; decision, benefit, limitation, when the other option wins; ADR-002 justifies every threshold |
| 3. Diagram consistent with the code | §3 Fig. 1, §5.1 | every box → file → function → test; two working scenarios traced through the components |
| 4. Threat → component → control | §4 | T1–T13, each with the affected component, consequence, control and a dedicated test |
| 5. Verification against the specification | §5.2, §5.3, §6 | 29/29 AC PASS (input, expected, actual); exact match with the sender's send log and with the injected faults; 2 defects found, fixed, re-checked |

</div>

## 2. Specification and Acceptance Criteria

Full text: `docs/specification.md`. Draft before AI review: `docs/spec_draft_v0.md`.

**Inputs.** Verified stored records `(source, epoch, seq, received_at, payload)`, authentic `TOO_OLD` rejections, rejection counts, parameters (W = 64 and those of ADR-002). **Output:** JSON per source and epoch (gaps, counts, ratios, flags; quality parts and verdict).

**Functional requirements** (H = highest stored seq of the source and epoch):

| ID | Requirement (short form) |
|---|---|
| FR-1 | Missing seq in `[0, H]` per source and epoch as sorted inclusive ranges; numbering starts at 0 in every epoch |
| FR-2 | Latest epoch: `PENDING` if `seq > H − W`, `LOST` if `seq ≤ H − W`; older epoch: all `LOST`; a range never mixes states |
| FR-3 | Loss ratio = lost / (H + 1) per epoch, pooled per source; pending not counted; 6 decimals |
| FR-4 | Seq after H is unobservable: `tail_unknown: true`; counts are a lower bound |
| FR-5 | Absent epochs between stored ones listed in `missing_epochs` (≤ `max_gaps`) with exact `missing_epochs_total` and a truncation flag; not counted |
| FR-6 | Missing seq with an authentic `TOO_OLD` rejection stays missing, counted in `too_old_arrivals`; unverified frames never used |
| FR-7 | A missing range (before the FR-2 split) longer than `jump_alert` is marked `suspicious` on all its parts, still reported and counted |
| FR-8 | At most `max_gaps` ranges per epoch; counts always exact; `gaps_truncated` flag |
| FR-9 | Invalid stored row → `GapInputError` naming the row, no partial report; invalid parameters → `ValueError`; duplicate rows counted once |
| FR-10 | `GET /gaps` 200; `?source=X` only X, 404 if unknown; `max_gaps` not 1…1000 → 400; other methods 405; invalid stored data → 500; no DB file → 503; W configured and echoed |
| FR-11 | Quality report per source: completeness (FR-1…FR-9), freshness, plausibility, verdict + reasons; all parameters echoed |
| FR-12 | Freshness by the receiver's `received_at` only: silence = now − last receive; stale if silence > `stale_after` (100) |
| FR-13 | Per parameter with limits (min, max, max_step): `OUT_OF_RANGE`; `STEP` if the change from the last in-range value exceeds max_step × sample periods since it (v1.3); `STUCK` for ≥ 6 consecutive values with spread ≤ `stuck_tolerance` (default 0); `UNPARSEABLE` payload; ≤ `max_findings` listed |
| FR-14 | POOR if stale, loss > 0.2 or flagged values > 1 %; DEGRADED if loss > 0.01, any flagged value, a missing epoch or a suspicious gap; else GOOD |
| FR-15 | `GET /quality` and `owtel.quality_report`, same error rules as FR-10 |
| FR-16 | Optional `quality` per record (GOOD / UNCERTAIN / BAD, else `UNPARSEABLE`; no field = format v1, accepted): BAD → `SENSOR_BAD`, not range/step/stuck-checked; GOOD and UNCERTAIN still checked; BAD share > 1 % → POOR, any BAD → DEGRADED |
| FR-17 | Optional suspect range inside [min, max]: `SUSPECT_RANGE`, reason `SUSPECT` → DEGRADED only (v1.3) |
| FR-18 | `rejected_frames`: counts of rejected frames by verdict and reason, not attributed to sources (v1.3) |

**Why W = 64.** It is the RFC 4303 default replay window (minimum 32) used by the receiver since PA1; the simulated channel delays a frame by at most 16 positions, so a late frame is still inside the window and is shown PENDING, not LOST. W is a parameter, echoed in every report (T8).

**Non-functional requirements.** NFR-1 *Reproducibility*: same snapshot and parameters → byte-identical JSON (gap and quality report), independent of row order. NFR-2 *Performance*: < 1 s for each report on the demo database (3 000 records) and for one gap of 2^64 − 2 values. NFR-3 *Bounded output*: ≤ `max_gaps` ranges per epoch, ≤ `max_findings` findings per source. NFR-4 *PA1 unchanged*: C7 only reads; 193 PA1 tests pass; demo export SHA-256 stays `19b35d6b…665f6`; the database file does not change.

### 2.1 AI-assisted clarification

The draft (module description + FR/NFR) was given to **Claude Sonnet 5.5** as a fresh agent with no project context, with the instruction to find statements that can be read in different ways, give concrete inputs where readings differ, and list the questions to resolve, without code or architecture (`ai_logs/pa2/clarification_prompt.md`). The answer (kept verbatim, `clarification_response.md`) listed 8 ambiguities and 14 questions; all were decided (`decisions.md`). The most important one:

<div class="wrapfirst">

| Original statement | Question identified during review | Clarified requirement |
|---|---|---|
| “Late frames must not be reported as lost” (draft FR-3) | For `e0: 0, 1, 3..40` seq 2 is 38 behind the top. Reading R2 (reorder bound 16) gives *lost*; reading R3 (window 64) gives *pending*. The expected result changes. | FR-2: `PENDING` while `seq > H − W`, `LOST` when `seq ≤ H − W` or in an older epoch, because only then can the replay window never accept the frame. For this input with W = 64: seq 2 is PENDING, lost 0. |

</div>

Two more examples (counting from seq 0 vs from the first stored seq; per-epoch accounting vs merging epochs, “2 lost” or “0 lost” for the same data) are in `decisions.md`. The reviewer's question 14 (“against what will the figure be checked?”) led to AC-13 (comparison with the sender's send log).

### 2.2 Acceptance criteria (AC-01…AC-14 fixed before implementation, commit `9bb29be`; AC-15…AC-22 added with v1.1, AC-23 with v1.2, AC-24…AC-29 with v1.3, each before its code)

Default: one source, epoch 1, W = 64; `a..b` = every seq from a to b.

| ID | Type | Input or condition | Expected result |
|---|---|---|---|
| AC-01 | normal | records 0..9 | no gaps; lost 0, pending 0, expected 10, ratio 0.0, `tail_unknown` |
| AC-02 | normal | 0..4, 6..100 | `[5,5]` LOST; lost 1, expected 101, ratio 0.009901 |
| AC-03 | boundary | (a) 0..9, 11..74; (b) 0..9, 11..73 | (a) `[10,10]` LOST; (b) `[10,10]` PENDING |
| AC-04 | boundary | 3..80 | `[0,2]` LOST, count 3 |
| AC-05 | normal | epoch 1: 0,1,2,5..9; epoch 2: 0..9 | epoch 1 `[3,4]` LOST; epoch 2 none; lost 2/20, ratio 0.1 |
| AC-06 | boundary | (a) epoch 1: 0..4; epoch 3: 0..4; (b) epochs 0 and 2^32 − 1, `max_gaps` 3 | (a) `missing_epochs` [2], expected 10; (b) [1, 2, 3], total 2^32 − 2, truncated |
| AC-07 | normal | 0..2, 4..80 + TOO_OLD (S,1,3) | `[3,3]` LOST; `too_old_arrivals` 1 |
| AC-08 | boundary | (a) 0 and 2^64 − 1; (b) missing ranges of 4 096 and 4 097 values | (a) `[1, 2^64−65]` LOST + `[2^64−64, 2^64−2]` PENDING, both suspicious; < 1 s; (b) not suspicious / suspicious |
| AC-09 | boundary | 0, 2, …, 4000; `max_gaps` 100 | 100 ranges listed, `gaps_total` 2000, truncated |
| AC-10 | NFR | AC-05 rows in 5 random orders + a duplicate | 5 byte-identical reports |
| AC-11 | invalid | seq −1, seq 2^64, epoch 2^32, empty source, seq as text `"5"`; W = 0 | `GapInputError` naming the row; `ValueError` |
| AC-12 | invalid/normal | `/gaps`, `?source=BOILER-01`, `?source=NOPE`, `max_gaps` 0 / abc / 1001, POST; tampered DB | 200, 200, 404, 400, 400, 400, 405; 500 |
| AC-13 | system | demo seed 42 n 1500, also with BOILER-01 restart before record 750 | reported LOST ∪ PENDING = (sent − stored) with seq ≤ H, per source and epoch; report < 1 s |
| AC-14 | NFR | PA1 suite; demo; DB file before/after a report | 193 pass; export `19b35d6b…`; file SHA-256 unchanged |
| AC-15…18 | invalid / boundary | (15) steam 540, 541, 600, 542, payload `not json`, unknown parameter; (16) 540, 541, 600, 542, 569 and 540, 566; (17) 6 vs 5 equal values; (18) now 250, last receive 100 / 150 | (15) `OUT_OF_RANGE` 2, `UNPARSEABLE` 4, 1 unchecked; (16) `STEP` only at 569, none at exactly 26; (17) one `STUCK` run / none; (18) silence 150 stale / 100 not stale |
| AC-19 | normal | clean; 5 % and 30 % LOST; stale; 1 and 3 of 200 bad; missing epoch | GOOD; DEGRADED; POOR; POOR; DEGRADED; POOR; DEGRADED |
| AC-20 | system | demo without faults; with `--spike BOILER-01:500 --stuck TURBINE-01:900 --stop BOILER-01:1300` | no finding; findings = injected faults stored; BOILER-01 stale, POOR |
| AC-21 | invalid/normal | `/quality` queries as AC-12, `:memory:`, tampered row; CLI on examples | 200, 200, 404, 400 ×4, 405, 503, 500; exit 0 |
| AC-22 | NFR | quality rows in 5 orders + a duplicate | 5 identical reports |
| AC-23 | normal / invalid / system | flags GOOD, UNCERTAIN, BAD 900, none, `OK`; 1 and 5 BAD of 100; 900 flagged GOOD; demo `--bad TURBINE-01:200` | `SENSOR_BAD` (not `OUT_OF_RANGE`), `UNPARSEABLE`; DEGRADED / POOR; `OUT_OF_RANGE`; findings = stored BAD records |
| AC-24…26 | boundary | (24) 524 → 556 over 3 sample periods, step 26; 30 vs 31 over 3 × 10; (25) values 545.5 ± 0.04, tolerance 0 / 0.1; (26) 560 (suspect), 571 | (24) no `STEP` / `STEP` at 31 only; (25) none / one `STUCK`; (26) `SUSPECT_RANGE`, `OUT_OF_RANGE`; one suspect value → DEGRADED |
| AC-27…29 | system / NFR / document | (27) demo, run log; (28) 300 random inputs shuffled + duplicate, WAL database; (29) all codes and parameters | (27) quarantined 316, duplicates 265, per reason = log; (28) identical reports, gap identity, row read; (29) every code mapped, every threshold justified |

### 2.3 Record format (v1.2): one JSON record per frame, with the sensor's quality

`{"component": "TURBINE-01", "parameter": "shaft_speed", "value": 3001.2, "unit": "rpm", "quality": "GOOD"}`; source, epoch, seq and time are in the signed frame header. **Why one record per frame:** a lost frame loses one reading, not a file (about 220 bytes, below a 1 500-byte MTU); a file split over many frames (CSV, XML, Parquet) is usable only if all frames arrive, and a diode cannot ask for the missing one. **Why `quality`:** industrial protocols send a status with every value (OPC UA status codes: Good, Uncertain, Bad, OPC 10000-4 §7.38; IEC 60870-5-104 quality descriptor: invalid, not topical, substituted, blocked, overflow), so the receiver can tell a broken sensor from a working one. Records without the field (format v1) are still accepted.

## 3. Architecture Decision

ADR: `docs/adr/ADR-001-gap-accounting-architecture.md`. **Context:** the data path is controllers → SCADA / historian → TX gateway (C1: reads, hashes, signs) → diode channel (C2) → receiver (C3 verify, C4/C6 store) → database → C7. C7 sits at the end and sees only what passed verification.

**Option A — incremental tracker inside the receive path.** A `GapTracker` called by `Store.apply()` after each FORWARD (like the C6 window) keeps open gap ranges per source and epoch, saves its state to a file and serves it via `/gaps`. **Option B — separate read-side component.** C7a `GapReader` opens the database read-only and returns identifiers; C7b `GapAnalyzer` is a pure function from those identifiers to the report; C7c, the `/gaps` route, validates the query and calls both.

<div class="wrapfirst">

| Criterion (requirement) | Option A | Option B |
|---|---|---|
| PA1 receive path unchanged (NFR-4) | `Store.apply()` changes; a tracker fault can stop the receiver | no line of the receive path changes; read-only connection |
| Same snapshot → same report (NFR-1) | same gaps, but kept in a second state file that can disagree with the DB after a crash | pure function of the snapshot, order-independent |
| Survives receiver restart | needs save/load, checksum, rebuild (as C6 in PA1) | nothing to restore: the DB is the single source of truth |
| Verifying rules AC-01…AC-11 | logic testable alone; persistence and integration need signed frames and a DB | small in-memory lists, no DB, no keys |
| Cost per report | O(1) | O(N log N); about 3 ms for 2 720 records (NFR-2 allows 1 s) |
| Push alert when a gap becomes LOST | natural | not available (operator polls) |

</div>

**Decision: Option B.** NFR-4 and NFR-1 are weighted highest and decide: the verified PA1 path keeps its behaviour byte-for-byte, and every acceptance check is a deterministic test on a small list. **Benefit:** a defect in C7 can at worst produce a wrong or refused report, never a lost or forged record. **Accepted limitation:** every report rescans the stored identifiers, there are no push alerts, and the report is a snapshot. **Option A would become preferable** if the receiver deleted old records (retention would make deleted records look missing), if the database grew so large that a full scan broke NFR-2, or if operators needed an alarm at the moment a gap becomes LOST.

**Addendum for v1.1 (ADR-001).** The extension to data quality was re-checked: Option B takes it without new risk (receive time and payload are read in the same read-only transaction; a new pure function C7d `analyze_quality()` builds on `analyze()`; PA1 unchanged), while Option A would need per-parameter state in a second file. New limitation: checks run on request, so faults are reported, not alarmed. **ADR-002 (v1.3)** gives every threshold a reason and an analogue (e.g. suspect range ± 6 σ ≈ Uncertain_EngineeringUnitsExceeded, stale ≈ IEC 104 NT) and records one deliberate deviation: a silent source is POOR, stricter than OPC UA's Uncertain_LastUsableValue, because without a heartbeat silence cannot be told from a cut link.

<div class="figland">

<figure><img src="img/fig_architecture.svg" alt="Architecture"><figcaption>Fig. 1. Data source (plant and SCADA, simulated), TX gateway where frames are signed, recipients, components, labelled data flows and trust boundaries TB1 (channel → verifier) and TB2 (operator network → API). Green: C7 (PA2; C7d quality since v1.1). Blue: PA1 receive path, unchanged. Grey dashed: local CLI on the receiver host that calls C7a and C7b without HTTP (it does not cross TB2). Receiver = the whole receiver host, C3 is its entry; signing and checks: Fig. 2 (Appendix B).</figcaption></figure>

</div>

## 4. Threat Model

Full table: `docs/threat_model.md`. Trust boundaries: **TB1**, where untrusted frame bytes enter C3 (after hash, signature and replay checks a stored record is authentic and accepted); **TB2**, where untrusted HTTP requests enter the `/gaps` and `/quality` routes. Database rows are still validated, because the file can be damaged or edited outside the receiver.

| ID | Threat | Component | Consequence | Control | Verification |
|---|---|---|---|---|---|
| T1 | Forged or corrupted frame with huge seq / foreign source | C7a (input) | false gap of ~2^64, false LOST alarm | only `records` and TOO_OLD entries with the verified source label are read | `test_t1…` (attacker-signed seq 2^64−1 → quarantined, no gap; unverified TOO_OLD label ignored); AC-13 with 5 % forgeries |
| T2 | Many gaps or one enormous gap | C7b, C7c | memory/CPU exhaustion, huge response | ranges never enumerated; ≤ `max_gaps` (≤ 1000) per epoch; `suspicious` flag | AC-08 (< 1 s), AC-09, `test_t2…` |
| T3 | Malformed query (`max_gaps=10^9`, repeated params, odd `source`) | C7c | oversized response, exception | strict 1…1000; each param once; `source` never in SQL | AC-12; `test_t3…` (SQL-like, NUL, 5 000-char source → 404) |
| T4 | Report path writes to or locks the DB | C7a | loss of records that a diode cannot resend | SQLite `mode=ro`, `SELECT` only, one read transaction | `test_t4…` (DELETE → error); AC-14 file hash unchanged |
| T5 | Tampered or damaged rows | C7b | misleading report | row validation, fail closed (`GapInputError` → HTTP 500) | AC-11, AC-12 (tampered DB → 500); `test_t5…` |
| T6 | Replay of older-epoch frames to “fill” gaps | C6, C7b | hidden loss | C6 rejects as TOO_OLD; C7b counts them, keeps LOST | `test_t6…`; AC-05, AC-07 |
| T7 | Anyone reads the report | API server | loss patterns disclosed | binds 127.0.0.1 by default; GET only | `test_t7…` |
| T8 | W differs from the receiver window | C7c → C7b | wrong PENDING/LOST | W set for the server, echoed | `test_t8…` |
| T9–T13 | Wrong limits; sender writes fresh-looking times; flood of bad values; false sensor flag; rejected frames blamed on a claimed source | C7d, C7c | faults hidden or false alarms; silent source looks alive; oversized response; wrong value trusted; false picture of attacks | limits validated, justified (ADR-002), echoed; freshness by receiver `received_at`; ≤ `max_findings`; a flag never switches checks off; rejected frames counted by reason only | `test_t9…`…`test_t12…`, AC-23, AC-26, AC-27 |

Residual risks: no API authentication; ranges are bounded per epoch, not per response, and parallel requests are not rate-limited; a plausible but false row inserted by someone with file access is not detected (would need signed records or a hash chain); tail loss is not measured (since v1.1 a stopped source becomes stale); wrong but plausible values from an authentic sender are not detected. **Before TB1 (outside C7):** a compromised SCADA or TX gateway, or a stolen private key, produces correctly signed false data; this needs protection in the OT network (key in an HSM/TPM, offline key rotation) and is only partly caught by the plausibility checks. **Control carried into PA5:** T1, “only authenticated identifiers enter gap accounting”.

## 5. Implementation and Verification

### 5.1 Diagram components → code

<div class="wrapfirst">

| Diagram element | Code | Checked by |
|---|---|---|
| C7a GapReader | `src/owtel/gap_reader.py`: `read_snapshot()`, `_connect_ro()` (URI `mode=ro`; undoes the store's `seq − 2^63` encoding) | T1, T4, AC-13 |
| C7b GapAnalyzer | `src/owtel/gap_analyzer.py`: `analyze()` → `_check_row()` (FR-9), `_missing_ranges()` (FR-1), `_split()` at `H − W` (FR-2), `_epoch_report()` (FR-3…FR-8) | AC-01…AC-11, T2, T5 |
| C7d QualityAnalyzer (v1.1–v1.3) | `src/owtel/quality_analyzer.py`: `analyze_quality()` → `analyze()` (completeness), `_plausibility()` (range, suspect, step per period, stuck with tolerance), `_parse()`, `_rejected_summary()`; reader `read_quality_snapshot()` | AC-15…AC-29, T9–T13 |
| C7c `/gaps`, `/quality` routes | `src/owtel/api.py`: `_route()` → `_gaps()` (query validation, source filter, error mapping) | AC-12, AC-21, T3 |
| C3, C4 + C6, DB (PA1) | `rx_verify.py`, `store.py`, `replay_window.py`, unchanged | PA1 suite, AC-14 |
| Command line | `gap_report.py`, `quality_report.py`: `--db` (read-only) or `--input examples/…json` | `test_gap_cli.py`, `test_quality.py` |
| Demo scenario | `run_demo.py`: `--restart`, `--gaps`; faults `--spike`, `--stuck`, `--stop`, `--bad`; `--sensor-quality` (format v2), `--quality` (default run identical to PA1) | AC-13, AC-14, AC-20, AC-23 |

</div>

**Working scenario.** `run_demo --seed 42 --n 1500 --restart BOILER-01:750 --gaps`: C1 (TX gateway) takes the simulated SCADA values and signs 3 000 frames and BOILER-01 restarts (epoch 1 → 2); C2 distorts the stream; C3/C4/C6 store 2 719 records and reject one authentic epoch-1 frame as TOO_OLD; C7a reads the identifiers and that one TOO_OLD entry; for BOILER-01, C7b reports 68 LOST values in epoch 1 (`too_old_arrivals` 1), and 67 LOST and 4 PENDING values in epoch 2 (source ratio 0.09); C7c returns the JSON. **Quality scenario (v1.1):** with `--spike BOILER-01:500 --stuck TURBINE-01:900 --stop BOILER-01:1300`, C7d finds the spike, the frozen run (6 of 10 samples reached the database) and the silent BOILER-01 (POOR); see AC-20. With `--bad TURBINE-01:200` the sender flags 5 records BAD and C7d reports `SENSOR_BAD` at exactly those seq (AC-23).

### 5.2 Verification results

All checks: `python results/verify_ac.py` (Python 3.13.18; commit in `results/ac_results.md`) → `results/ac_results.md` with input, expected, actual and status for every criterion; the same checks are pytest tests in `tests/pa2/`. Full suite: **321 passed** (193 PA1 + 128 PA2); **29/29 PASS**.

| AC | Actual result (short) | Status |
|---|---|---|
| AC-01…AC-07 | every gap range, count, ratio, `missing_epochs` and `too_old_arrivals` exactly as expected (e.g. AC-02 `[5,5]` LOST, 1/101, 0.009901; AC-05 epoch 1 `[3,4]` LOST, 2/20) | PASS |
| AC-08…AC-12 | (a) two ranges, both `suspicious`, < 1 s, (b) 4 096 / 4 097 → false / true; 100 listed of 2 000, truncated; 5 / 5 identical; five `GapInputError row #2`, W = 0 → `ValueError`; 200, 200, 404, 400 ×3, 405, tampered DB 500 | PASS |
| AC-13 | plain run: BOILER-01 138 = 138, TURBINE-01 142 = 142; restart run: BOILER-01/1 68 = 68, BOILER-01/2 71 = 71, TURBINE-01 142 = 142; sets equal; undetectable tail 0; demo report 3.1 ms | PASS |
| AC-14 | 193 PA1 tests passed; export `19b35d6b…665f6`; DB file unchanged | PASS |
| AC-15…AC-19 | every finding, silence and verdict exactly as expected (detail in `results/ac_results.md`) | PASS |
| AC-20 | clean demo: 0 findings, not stale, export unchanged; faults: `OUT_OF_RANGE` BOILER-01 500, `STUCK` TURBINE-01 903…927 count 6 (= stored injected samples), BOILER-01 silence 214 stale POOR | PASS |
| AC-21, AC-22 | 200, 200, 404, 400 ×4, 405, 503, 500, CLI exit 0; 5 / 5 identical | PASS |
| AC-23 | `SENSOR_BAD` 2, `UNPARSEABLE` 4, counts 1/1/1/1; DEGRADED [SENSOR_BAD], POOR [SENSOR_BAD_HIGH]; GOOD 900 → `OUT_OF_RANGE`; demo: `SENSOR_BAD` TURBINE-01 200…204 = the 5 injected; PA1 records all without flag | PASS |
| AC-24…AC-29 | `STEP` only where the change exceeds max_step × periods; `STUCK` only with tolerance 0.1; `SUSPECT_RANGE` / `OUT_OF_RANGE` as expected; rejected 316 / 265, per reason = run log; 300 / 300 random inputs hold; WAL read; 0 unmapped codes, 0 unjustified thresholds; AC-20 unchanged | PASS |

All 13 threat controls have dedicated tests (`test_gap_system.py`: T1–T8; `test_quality.py`: T9–T13). The prepared inputs in `examples/` (AC-01…AC-11, AC-15…AC-18, AC-23…AC-26) reproduce those criteria through `gap_report` / `quality_report --input …`; every file is run by the tests.

### 5.3 Defects and corrections

**D1 (found by AC-08).** The Week 3 analyzer (`764e5d6`) classified a missing range by its last value: records 0 and 2^64 − 1 gave `[1, 2^64−2]` PENDING instead of LOST up to `2^64−65`. Fix: `_split()` at `H − W` (`aba48d3`); AC-08 PASS. The demo runs were not affected, so AC-13 alone would not have revealed it: this justifies the boundary criterion (`results/defects.md`).

**D2 (found by the independent review).** `suspicious` (FR-7) was decided on each part after the split at `H − W`: records 0 and 4102 leave a missing range of 4 101 values (> 4 096), split into LOST 4 038 and PENDING 63, and neither part was flagged. Correction: the flag is computed before `_split()`; AC-08 (b) added for 4 096 / 4 097; AC-08 PASS.

**Requirement changes during development** (original wording kept in `specification.md` §8): FR-5 bounded with an exact total (epochs 0 and 2^32 − 1 would list 4.29 billion entries); FR-8 echoes all parameters; FR-10 gained 503 and an explicit W; AC-06, AC-08, AC-12, AC-13 extended where reviews found requirements without a check. **v1.1:** scope extended to data quality (FR-11…FR-15, AC-15…AC-22) after the preliminary review; **v1.2:** optional `quality` in the record (FR-16, AC-23, T12) after the question which data format fits production; **v1.3:** review against industry practice (§6); AC-16 now compares only range and step findings. FR-1…FR-10 and AC-01…AC-14 unchanged.

### 5.4 Use of AI and Development Log

The Development Log (`docs/devlog.md`, rows 15–28, Appendix A) records task, criteria, model, context, times, defects and decision. Stage 2 used Claude Sonnet 5.5 as an independent reviewer with only the prompt as context; at the author's request specification, code, tests, documents and the v1.3 practice review were prepared with Claude Opus 5.5. All results are actual runs from the repository.

## 6. Comparison with Industry Practice and Limitations

A review against public standards and guidance (full text with sources in the project files) compared 32 practices: 11 met, 9 partly, 12 missing. **Met:** a signature on every frame and replay protection (ANSSI R.171/R.206, NCSC “Safely Exporting Data”), a window of 64 (RFC 4303 default, moved only after verification), logging of rejected frames (ANSSI R.149), signing without encryption (OPC UA “Sign” mode; NIST SP 800-82 ranks integrity before confidentiality). **Fixed in v1.3:** STEP per elapsed sample periods and STUCK with a tolerance (QARTOD rate of change and flat line), two range levels (OPC UA EURange/InstrumentRange, QARTOD suspect/fail), written reasons for thresholds (ISA-18.2), rejected-frame counts. Every code is mapped in `docs/quality_mapping.md`:

<div class="wrapfirst">

| Our code | OPC UA | IEC 104 / IEC 61850 | QARTOD | ISO/IEC 25012 |
|---|---|---|---|---|
| `OUT_OF_RANGE` / `SUSPECT_RANGE` | Bad / Uncertain_EngineeringUnitsExceeded | IV, OV / outOfRange | FAIL / SUSPECT | accuracy |
| `STEP`, `STUCK` | Uncertain | — / questionable | SUSPECT (rate of change, flat line) | accuracy |
| `SENSOR_BAD` | Bad_SensorFailure | IV / failure | FAIL | credibility |
| `STALE` | Uncertain_LastUsableValue (ours: POOR, ADR-002) | NT / oldData | MISSING | currentness |
| `LOSS` | Bad_NoCommunication (missing values) | — | MISSING | completeness |

</div>

**Limitations kept out of scope** (the standards leave delivery to the product; each is recorded with its reference): no signed heartbeat, so silence and a cut link look the same; no redundancy, FEC or resend (the LOST list is the input for a manual resend); independent losses in the simulator (no bursts, no overloaded receiver); the PA1 receiver does not store the sender's time, so latency and clock checks would change PA1 (NFR-4); no spike, drift or cross-parameter checks; demo keys without rotation; stored rows not tamper-evident; API without authentication (loopback only); values altered inside the OT network before signing (e.g. a compromised SCADA) pass the signature and can only be caught by the plausibility checks.

## 7. Conclusions

**Requirements met.** C7 tells the operator which records never arrived and whether each gap is final: on the PA1 demo it matches the sender's send log exactly, also with a sender restart (AC-13). Since v1.1 it also tells whether the received data can be trusted: on the demo with injected faults the findings equal exactly the faults that reached the database, with none on the clean demo (AC-20); since v1.2 it also uses the sensor's own status (AC-23), and since v1.3 its checks follow QARTOD and OPC UA practice (AC-24…AC-29). All 29 criteria pass, PA1 is unchanged (AC-14), and every threat control has a test.

**How requirements shaped the architecture.** The clarified rule “LOST exactly when the replay window can no longer accept the frame” ties C7 to the receiver's stored state, not to assumptions about the channel. With NFR-4 and NFR-1 this made the read-only reader plus pure analyzer (Option B) preferable to a tracker in the receive path. Limitations are listed in §6; the most important for a plant is the missing heartbeat.

## References

1. Hilburn, T. B., Towhidnejad, M. *Software Engineering Practice: A Case Study Approach.* CRC Press, 2021.
2. Richards, M., Ford, N. *Fundamentals of Software Architecture: An Engineering Approach.* O'Reilly, 2020.
3. Shostack, A. *Threat Modeling: Designing for Security.* Wiley, 2014.
4. Kent, S. *IP Encapsulating Security Payload (ESP).* RFC 4303, IETF, 2005 (anti-replay window, §3.4.3).
5. SQLite. *URI filenames, `mode=ro`.* https://www.sqlite.org/uri.html
6. OPC Foundation. *OPC 10000-4 (StatusCode §7.38, timestamps §7.11) and OPC 10000-8 (EURange §5.3.2, status codes §7.3).* https://reference.opcfoundation.org/
7. IEC 60870-5-104 quality descriptor (IV, NT, SB, BL, OV), vendor documentation: https://infosys.beckhoff.com/content/1033/tf6500_tc3_iec60870_5_10x/983977995.html
8. IOOS. *QARTOD tests in ioos_qc (gross range, rate of change, flat line).* https://ioos.github.io/ioos_qc/
9. ANSSI. *Cybersecurity for Industrial Control Systems: Detailed Measures*, 2014 (R.149, R.171, R.206).
10. NCSC. *Safely Exporting Data* (pattern), 2019. https://www.ncsc.gov.uk/
11. ISA-18.2 / IEC 62682 alarm management, summary by Siemens: https://support.industry.siemens.com/cs/attachments/109772836/WP_Alarm_Management_ISA_18.pdf

<div class="pb"></div>
<div class="devlog-wrap">

## Appendix A. Development Log, PA2 rows (from `docs/devlog.md`)

<div class="devlog">

DEVLOG_ROWS

</div>
</div>

<div class="figland">

## Appendix B. Where a Frame Is Signed and How It Is Checked

<figure><img src="img/fig_signing.svg" alt="Signing and verification"><figcaption>Fig. 2. The TX gateway reads the value from SCADA, computes SHA-256 of the payload and signs header + SHA-256 + payload with its private key; the frame carries data, hash and signature together. The receiver's entry C3 checks in order structure, recomputed hash, known source key (installed offline) and signature; the first failure quarantines the frame with its reason, otherwise C4 and the replay window decide FORWARD, DUPLICATE, CONFLICT or TOO_OLD. Values are from a real run (scenario 1 in <code>docs/scenarios/</code>, where all 12 frame scenarios are shown).</figcaption></figure>

</div>
