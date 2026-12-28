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
<tr><td>Date</td><td>26 December 2026; version 1.2 of 28 December 2026</td></tr>
</table>
</div>

## 1. Project and Module Description

**Project objective (from PA1).** A receiver at the end of a one-way channel (data diode) verifies signed telemetry frames of simulated plant components (`BOILER-01`, `TURBINE-01`), removes duplicates with a bounded replay window (W = 64) and stores verified records with provenance. The channel can lose, duplicate, reorder, corrupt and forge frames; there is no retransmission and no feedback to the sender.

**Observation from PA1 that defines the module.** In the seeded PA1 demo (seed 42, 1 500 records per source) the sender produced 3 000 frames and the receiver stored 2 720 records (FORWARD 2 720, DUPLICATE 265, QUARANTINE 316). The receiver reports how many frames it accepted and rejected, but not **which** records never arrived. Comparing the sender's send log with the database (`results/observation.py`) shows 280 missing records: 155 dropped by the channel and 125 corrupted with no clean copy; BOILER-01 misses 138 (the first is seq 0), TURBINE-01 misses 142. Because a diode has no back channel, only the receiver can tell the operator which data must be recovered by other means (e.g. from the plant historian), and whether a gap is final or the frame may still arrive.

**Module purpose.** C7 *Gap Accounting* produces, on request, a report per source and epoch: missing sequence numbers as ranges, the state of each range (`PENDING`: the replay window can still accept the frame; `LOST`: it never can), the loss ratio, frames that arrived too late, and signals for what cannot be measured (tail loss, missing epochs). Input: a read-only snapshot of the receiver database. Output: JSON via `GET /gaps` and `run_demo --gaps`.

**Version 1.1 (after the preliminary review).** At the teacher's suggestion C7 became a data quality analysis: gap accounting stays the first part (analysis of values misleads when data is missing), and C7 adds **freshness** (by receiver time), **plausibility** (out of range, step, frozen sensor, unusable payload) and a **verdict** per source (GOOD / DEGRADED / POOR): `GET /quality`, `run_demo --quality`. **Version 1.2** adds the sensor's own status of each value (`quality`: GOOD / UNCERTAIN / BAD) to the record format (§2.3).

**How this report answers the assessment criteria.**

<div class="wrapfirst">

| Assessment indicator | Where | What shows it |
|---|---|---|
| 1. Testable requirements and acceptance criteria | §2 | 16 FR as rules with exact outputs; ambiguities removed with an AI review (§2.1); 23 AC with exact expected values for normal, boundary and invalid inputs (§2.2) |
| 2. Architecture options compared with justified criteria | §3 | two options, criteria taken from NFR-1, NFR-2, NFR-4 and the AC; decision, benefit, limitation, when the other option wins |
| 3. Diagram consistent with the code | §3 Fig. 1, §5.1 | every box → file → function → test; two working scenarios traced through the components |
| 4. Threat → component → control | §4 | T1–T12, each with the affected component, consequence, control and a dedicated test |
| 5. Verification against the specification | §5.2, §5.3 | 23/23 AC PASS (input, expected, actual); exact match with the sender's send log and with the injected faults; 2 defects found, fixed, re-checked |

</div>

## 2. Specification and Acceptance Criteria

Full text: `docs/specification.md`. Draft before AI review: `docs/spec_draft_v0.md`.

**Inputs.** (1) Stored records `(source, epoch, seq)`: only frames that passed hash and Ed25519 verification and were accepted; (2) authentic frames rejected as `TOO_OLD` by the replay window; (3) parameters `W` (= receiver window, 64), `max_gaps` (default 100, API 1…1000), `jump_alert` (4 096). **Output:** JSON with per-source totals and per-epoch `highest_seq`, `received`, `expected`, `lost`, `pending`, `loss_ratio`, `too_old_arrivals`, `tail_unknown`, `gaps[]`, `gaps_total`, `gaps_truncated`, plus `missing_epochs`.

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
| FR-13 | Per parameter with limits (min, max, max_step): `OUT_OF_RANGE`; `STEP` against the last in-range value; `STUCK` for ≥ 6 equal consecutive values; `UNPARSEABLE` payload; ≤ `max_findings` listed |
| FR-14 | POOR if stale, loss > 0.2 or flagged values > 1 %; DEGRADED if loss > 0.01, any flagged value, a missing epoch or a suspicious gap; else GOOD |
| FR-15 | `GET /quality` and `owtel.quality_report`, same error rules as FR-10 |
| FR-16 | Optional `quality` per record (GOOD / UNCERTAIN / BAD, else `UNPARSEABLE`; no field = format v1, accepted): BAD → `SENSOR_BAD`, not range/step/stuck-checked; GOOD and UNCERTAIN still checked; BAD share > 1 % → POOR, any BAD → DEGRADED |

**Non-functional requirements.** NFR-1 *Reproducibility*: same snapshot and parameters → byte-identical JSON (gap and quality report), independent of row order. NFR-2 *Performance*: < 1 s for each report on the demo database (3 000 records) and for one gap of 2^64 − 2 values. NFR-3 *Bounded output*: ≤ `max_gaps` ranges per epoch, ≤ `max_findings` findings per source. NFR-4 *PA1 unchanged*: C7 only reads; 193 PA1 tests pass; demo export SHA-256 stays `19b35d6b…665f6`; the database file does not change.

### 2.1 AI-assisted clarification

The draft (module description + FR/NFR) was given to **Claude Sonnet 5.5** as a fresh agent with no project context, with the instruction to find statements that can be read in different ways, give concrete inputs where readings differ, and list the questions to resolve, without code or architecture (`ai_logs/pa2/clarification_prompt.md`). The answer (kept verbatim, `clarification_response.md`) listed 8 ambiguities and 14 questions; all were decided (`decisions.md`). The most important one:

<div class="wrapfirst">

| Original statement | Question identified during review | Clarified requirement |
|---|---|---|
| “Late frames must not be reported as lost” (draft FR-3) | For `e0: 0, 1, 3..40` seq 2 is 38 behind the top. Reading R2 (reorder bound 16) gives *lost*; reading R3 (window 64) gives *pending*. The expected result changes. | FR-2: `PENDING` while `seq > H − W`, `LOST` when `seq ≤ H − W` or in an older epoch, because only then can the replay window never accept the frame. For this input with W = 64: seq 2 is PENDING, lost 0. |
| “reports the missing sequence numbers” (draft FR-1) | For `e0: 3, 4, 5`: counting from 0 gives 3 missing (50 %), from the first stored seq 0 missing. For `e0: 0, 1000000` a flat list has 999 999 entries. | Count from seq 0 in each epoch (the sender resets to 0); report ranges; tail unknown (FR-4); bounded list (FR-8). |
| “handles the new epoch correctly” (draft FR-4) | For `e0: 0,1,2,5..9; e1: 0..9` per-epoch accounting gives 2 lost; merging by seq gives 0. | Per-epoch accounting; every gap of an older epoch is final (FR-2); absent epochs listed, not counted (FR-5). |

</div>

The wording changes the expected result: under the draft an operator could get “2 lost” or “0 lost” for the same data. The reviewer's question 14 (“against what will the figure be checked?”) led to AC-13 (comparison with the sender's send log).

### 2.2 Acceptance criteria (AC-01…AC-14 fixed before implementation, commit `9bb29be`; AC-15…AC-22 added with v1.1 and AC-23 with v1.2, each before its code)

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

### 2.3 Record format (v1.2): one JSON record per frame, with the sensor's quality

`{"component": "TURBINE-01", "parameter": "shaft_speed", "value": 3001.2, "unit": "rpm", "quality": "GOOD"}`; source, epoch, seq and time are in the signed frame header. **Why one record per frame:** a lost frame loses one reading, not a file (about 220 bytes, below a 1 500-byte MTU); a file split over many frames (CSV, XML, Parquet) is usable only if all frames arrive, and a diode cannot ask for the missing one. **Why `quality`:** industrial protocols send a status with every value (OPC UA status codes: Good, Uncertain, Bad, OPC 10000-4 §7.38; IEC 60870-5-104 quality descriptor: invalid, not topical, substituted, blocked, overflow), so the receiver can tell a broken sensor from a working one. Records without the field (format v1) are still accepted.

## 3. Architecture Decision

ADR: `docs/adr/ADR-001-gap-accounting-architecture.md`.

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

**Addendum for v1.1 (ADR-001).** The extension to data quality was re-checked: Option B takes it without new risk (receive time and payload are read in the same read-only transaction; a new pure function C7d `analyze_quality()` builds on `analyze()`; PA1 unchanged), while Option A would need per-parameter state in a second file. New limitation: checks run on request, so faults are reported, not alarmed.

<div class="figland">

<figure><img src="img/fig_architecture.svg" alt="Architecture"><figcaption>Fig. 1. Data sources and recipients, components, labelled data flows and trust boundaries TB1 (channel → verifier) and TB2 (operator network → API). Green: C7 (PA2; C7d quality since v1.1). Blue: PA1 receive path, unchanged. Dashed: local CLI that calls C7a and C7b without HTTP.</figcaption></figure>

</div>

## 4. Threat Model

Full table: `docs/threat_model.md`. Trust boundaries: **TB1**, where untrusted frame bytes enter C3 (after hash, signature and replay checks a stored record is authentic and accepted); **TB2**, where untrusted HTTP requests enter the `/gaps` and `/quality` routes. Database rows are still validated, because the file can be damaged or edited outside the receiver.

| ID | Threat | Component | Consequence | Control | Verification |
|---|---|---|---|---|---|
| T1 | Forged or corrupted frame with huge seq / foreign source | C7a (input) | false gap of ~2^64, false LOST alarm, wrong ratio | C7a reads only `records` and TOO_OLD entries with the verified source label; quarantined frames never used | `test_t1…`: frame with seq 2^64−1 signed by attacker → quarantined, `highest_seq` 9, no gaps; `test_t1_unverified_too_old…`: TOO_OLD rows labelled “(unverified)” are not read (fails without the filter); AC-13 with 5 % forgeries |
| T2 | Many gaps or one enormous gap | C7b, C7c | memory/CPU exhaustion, huge response | ranges never enumerated; ≤ `max_gaps` (≤ 1000) per epoch; `suspicious` flag | AC-08 (< 1 s), AC-09, `test_t2…` |
| T3 | Malformed query (`max_gaps=10^9`, repeated params, odd `source` text) | C7c | oversized response, exception | strict `[0-9]{1,4}` and 1…1000; each param once; `source` only compared, never in SQL | AC-12; `test_t3…` (SQL-like, NUL, 5 000-char source → 404, DB unchanged) |
| T4 | Report path writes to or locks the DB | C7a | loss of records that a diode cannot resend | SQLite `mode=ro`, `SELECT` only, one read transaction | `test_t4…` (DELETE → error); AC-14 file hash unchanged |
| T5 | Tampered or damaged rows | C7b | misleading report | row validation, fail closed (`GapInputError` → HTTP 500) | AC-11, AC-12 (tampered DB → 500); `test_t5…` |
| T6 | Replay of captured older-epoch frames to “fill” gaps | C6, C7b | hidden loss | C6 rejects as TOO_OLD; C7b counts `too_old_arrivals`, keeps LOST | `test_t6…`: withheld epoch-1 frame replayed after epoch 2 → TOO_OLD, `[2,2]` stays LOST; AC-05, AC-07 |
| T7 | Anyone reads the report | API server | loss patterns disclosed | binds 127.0.0.1 by default; GET only | `test_t7…` |
| T8 | W differs from the receiver's window (misconfiguration) | C7c → C7b | wrong PENDING/LOST states | W set explicitly for the server (`gap_window`), echoed in every report | `test_t8…`: W 64 / 8 echoed; W 8 gives fewer PENDING |
| T9–T12 | Wrong limits table; sender writes fresh-looking times; flood of implausible values; false sensor flag (wrong value marked GOOD) | C7d, C7c | faults hidden or false alarms; silent source looks alive; oversized response; wrong value trusted | limits validated and echoed; freshness only by receiver `received_at`; ≤ `max_findings`; a flag never switches checks off | `test_t9…`…`test_t12…` (900 flagged GOOD → `OUT_OF_RANGE`); AC-23 |

Residual risks: no API authentication; ranges are bounded per epoch, not per response, and parallel requests are not rate-limited; a plausible but false row inserted by someone with file access is not detected (would need signed records or a hash chain); tail loss is not measured (since v1.1 a stopped source becomes stale); wrong but plausible values from an authentic sender are not detected. **Control carried into PA5:** T1, “only authenticated identifiers enter gap accounting”.

## 5. Implementation and Verification

### 5.1 Diagram components → code

<div class="wrapfirst">

| Diagram element | Code | Checked by |
|---|---|---|
| C7a GapReader | `src/owtel/gap_reader.py`: `read_snapshot()`, `_connect_ro()` (URI `mode=ro`; undoes the store's `seq − 2^63` encoding) | T1, T4, AC-13 |
| C7b GapAnalyzer | `src/owtel/gap_analyzer.py`: `analyze()` → `_check_row()` (FR-9), `_missing_ranges()` (FR-1), `_split()` at `H − W` (FR-2), `_epoch_report()` (FR-3…FR-8) | AC-01…AC-11, T2, T5 |
| C7d QualityAnalyzer (v1.1, v1.2) | `src/owtel/quality_analyzer.py`: `analyze_quality()` → `analyze()` (completeness), `_plausibility()`, `_parse()` (incl. `quality` flag); reader `read_quality_snapshot()` | AC-15…AC-20, AC-22, AC-23, T9–T12 |
| C7c `/gaps`, `/quality` routes | `src/owtel/api.py`: `_route()` → `_gaps()` (query validation, source filter, error mapping) | AC-12, AC-21, T3 |
| C3, C4 + C6, DB (PA1) | `rx_verify.py`, `store.py`, `replay_window.py`, unchanged | PA1 suite, AC-14 |
| Command line | `gap_report.py`, `quality_report.py`: `--db` (read-only) or `--input examples/…json` | `test_gap_cli.py`, `test_quality.py` |
| Demo scenario | `run_demo.py`: `--restart`, `--gaps`; faults `--spike`, `--stuck`, `--stop`, `--bad`; `--sensor-quality` (format v2), `--quality` (default run identical to PA1) | AC-13, AC-14, AC-20, AC-23 |

</div>

**Working scenario.** `run_demo --seed 42 --n 1500 --restart BOILER-01:750 --gaps`: C1 signs 3 000 frames and BOILER-01 restarts (epoch 1 → 2); C2 distorts the stream; C3/C4/C6 store 2 719 records and reject one authentic epoch-1 frame as TOO_OLD; C7a reads the identifiers and that one TOO_OLD entry; for BOILER-01, C7b reports 68 LOST values in epoch 1 (`too_old_arrivals` 1), and 67 LOST and 4 PENDING values in epoch 2 (source ratio 0.09); C7c returns the JSON. **Quality scenario (v1.1):** with `--spike BOILER-01:500 --stuck TURBINE-01:900 --stop BOILER-01:1300`, C7d finds the spike, the frozen run (6 of 10 samples reached the database) and the silent BOILER-01 (POOR); see AC-20. With `--bad TURBINE-01:200` the sender flags 5 records BAD and C7d reports `SENSOR_BAD` at exactly those seq (AC-23).

### 5.2 Verification results

All checks: `python results/verify_ac.py` (Python 3.13.18; commit in `results/ac_results.md`) → `results/ac_results.md` with input, expected, actual and status for every criterion; the same checks are pytest tests in `tests/pa2/`. Full suite: **311 passed** (193 PA1 + 118 PA2); **23/23 PASS**.

| AC | Actual result (short) | Status |
|---|---|---|
| AC-01…AC-04 | no gaps, 0/0/10, 0.0, tail_unknown; `[5,5]` LOST, 1/101, 0.009901; (a) LOST 1/0, (b) PENDING 0/1; `[0,2]` LOST, 3 | PASS |
| AC-05…AC-07 | epoch 1 `[3,4]` LOST, epoch 2 none, 2/20, 0.1; (a) [2], total 1, expected 10, (b) [1, 2, 3], total 2^32 − 2, truncated; `[3,3]` LOST, too_old_arrivals 1 | PASS |
| AC-08 | (a) two ranges as specified, `suspicious` [true, true], under 1 s; (b) 4 096 → false, 4 097 → true | PASS |
| AC-09 | 100 listed, gaps_total 2000, truncated | PASS |
| AC-10 | 5 / 5 identical | PASS |
| AC-11 | five `GapInputError row #2`; W = 0 → `ValueError` | PASS |
| AC-12 | 200 (both sources), 200 (only BOILER-01), 404, 400, 400, 400, 405; tampered DB 500 | PASS |
| AC-13 | plain run: BOILER-01 138 = 138, TURBINE-01 142 = 142; restart run: BOILER-01/1 68 = 68, BOILER-01/2 71 = 71, TURBINE-01 142 = 142; sets equal; undetectable tail 0; demo report 3.1 ms | PASS |
| AC-14 | 193 PA1 tests passed; export `19b35d6b…665f6`; DB file unchanged | PASS |
| AC-15…AC-19 | every finding, silence and verdict exactly as expected (detail in `results/ac_results.md`) | PASS |
| AC-20 | clean demo: 0 findings, not stale, export unchanged; faults: `OUT_OF_RANGE` BOILER-01 500, `STUCK` TURBINE-01 903…927 count 6 (= stored injected samples), BOILER-01 silence 214 stale POOR | PASS |
| AC-21, AC-22 | 200, 200, 404, 400 ×4, 405, 503, 500, CLI exit 0; 5 / 5 identical | PASS |
| AC-23 | `SENSOR_BAD` 2, `UNPARSEABLE` 4, counts 1/1/1/1; DEGRADED [SENSOR_BAD], POOR [SENSOR_BAD_HIGH]; GOOD 900 → `OUT_OF_RANGE`; demo: `SENSOR_BAD` TURBINE-01 200…204 = the 5 injected; PA1 records all without flag | PASS |

All 12 threat controls have dedicated tests (`test_gap_system.py`: T1–T8; `test_quality.py`: T9–T12). The prepared inputs in `examples/` (AC-01…AC-11, AC-15…AC-18, AC-23) reproduce those criteria through `gap_report` / `quality_report --input …`; every file is run by the tests.

### 5.3 Defects and corrections

**D1 (found by AC-08).** The Week 3 analyzer (commit `764e5d6`) classified a missing range only by its last value. For records 0 and 2^64 − 1 it returned one range `[1, 2^64−2]` PENDING with lost 0, where FR-2 requires `[1, 2^64−65]` LOST and `[2^64−64, 2^64−2]` PENDING. Correction: `_split()` cuts every range at `H − W` (commit `aba48d3`); repeated check AC-08 PASS. The demo runs were not affected, so AC-13 alone would not have revealed it: this justifies the boundary criterion (`results/defects.md`).

**D2 (found by the independent review).** `suspicious` (FR-7) was decided on each part after the split at `H − W`: records 0 and 4102 leave a missing range of 4 101 values (> 4 096), split into LOST 4 038 and PENDING 63, and neither part was flagged. Correction: the flag is computed before `_split()`; AC-08 (b) added for 4 096 / 4 097; AC-08 PASS.

**Requirement changes during development** (original wording kept in `specification.md` §8): FR-5 bounded with an exact total (epochs 0 and 2^32 − 1 would list 4.29 billion entries); FR-8 echoes all parameters; FR-10 gained 503 and an explicit W; AC-06, AC-08, AC-12, AC-13 extended where reviews found requirements without a check. **v1.1:** scope extended to data quality (FR-11…FR-15, AC-15…AC-22) after the preliminary review; **v1.2:** optional `quality` in the record (FR-16, AC-23, T12) after the question which data format fits production; FR-1…FR-10 and AC-01…AC-14 unchanged.

### 5.4 Use of AI and Development Log

The Development Log continues PA1 (`docs/devlog.md`, rows 15–27, Appendix A: task, criteria, model, context, times for implementation, verification and correction, defects, decision). Stage 2 used Claude Sonnet 5.5 as an independent reviewer with only the prompt as context. At the author's request the specification text, code, tests and documents were prepared with Claude Opus 5.5 (logged with session wall-clock times). All results above are actual runs from the repository.

## 6. Conclusions

**Requirements met.** C7 tells the operator which records never arrived and whether each gap is final: on the PA1 demo it matches the sender's send log exactly, also with a sender restart (AC-13). Since v1.1 it also tells whether the received data can be trusted: on the demo with injected faults the findings equal exactly the faults that reached the database, with none on the clean demo (AC-20); since v1.2 it also uses the sensor's own status (AC-23). All 23 criteria pass, PA1 is unchanged (AC-14), and every threat control has a test.

**How requirements shaped the architecture.** The clarified rule “LOST exactly when the replay window can no longer accept the frame” ties C7 to the receiver's stored state, not to assumptions about the channel. Together with NFR-4 (the verified receive path stays as it is) and NFR-1 (reproducibility) this made the read-only reader plus pure analyzer (Option B) preferable to a tracker inside the receive path.

**Remaining limitations.** Tail loss and lost epochs are only signalled (a heartbeat with the last sent seq would be needed; since v1.1 a stopped source at least becomes stale). Each report rescans the database; no push alert, no API authentication (loopback only). Limits fit the simulated signals; wrong but plausible values are not detected. Software channel and synthetic data, not hardware.

## References

1. Hilburn, T. B., Towhidnejad, M. *Software Engineering Practice: A Case Study Approach.* CRC Press, 2021.
2. Richards, M., Ford, N. *Fundamentals of Software Architecture: An Engineering Approach.* O'Reilly, 2020.
3. Shostack, A. *Threat Modeling: Designing for Security.* Wiley, 2014.
4. Kent, S. *IP Encapsulating Security Payload (ESP).* RFC 4303, IETF, 2005 (anti-replay window, §3.4.3).
5. SQLite. *URI filenames, `mode=ro`.* https://www.sqlite.org/uri.html

<div class="pb"></div>
<div class="devlog-wrap">

## Appendix A. Development Log, PA2 rows (from `docs/devlog.md`)

<div class="devlog">

DEVLOG_ROWS

</div>
</div>

