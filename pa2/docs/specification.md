# PA2 — Specification of the research module C7 “Data Quality Analysis” (gap accounting first)

Project: *Duplicate Detection and Authenticity Verification of Telemetry at the Receiving Side of a
One-Way Channel* (PA1). Module added in PA2: **C7 Data Quality Analysis** for the receiving side.
Its first part is **gap accounting** (completeness, FR-1…FR-10, version 1.0); version 1.1 adds
freshness, plausibility of values and a verdict per source (FR-11…FR-15), after the preliminary
review of 28 December 2026 (see §8); version 1.2 (same day) adds the sensor's own quality flag
in the record (FR-16, §2.1); version 1.3 (same day) applies a review against industry practice
(QARTOD, OPC UA, IEC 104/61850, ISA-18.2): FR-13 (b), (c) refined, FR-17, FR-18, ADR-002, AC-24…AC-29. Version 1.3. The draft before clarification is kept unchanged in
[`spec_draft_v0.md`](spec_draft_v0.md); the AI review is in
[`../ai_logs/pa2/`](../ai_logs/pa2/).

## 1. Prototype observation (Stage 1)

| | |
|---|---|
| Input | PA1 demo `python -m owtel.run_demo --seed 42 --n 1500`: sources BOILER-01 and TURBINE-01, 1 500 records each; channel profile drop 5 %, corrupt 5 %, dup 10 %, reorder 10 % (depth 16), forge 5 % (`week2/runs/seed42-n1500.json`) |
| Actual behaviour | 3 000 frames sent, 3 301 received; verdicts FORWARD 2 720, DUPLICATE 265, QUARANTINE 316; 2 720 records stored. `GET /stats` shows counts of accepted and rejected frames only |
| What the result does not show | **which** records never arrived. 280 records are missing (BOILER-01 138, the first one is seq 0; TURBINE-01 142). They were found only by comparing the sender's send log with the database by hand (`results/observation.txt`) |
| Decision to be made | A one-way channel has no retransmission and no feedback, so only the receiver can tell the operator which records are missing and whether a gap is final. The operator then recovers the data by other means (e.g. from the plant historian) |

## 2. Purpose, inputs and outputs

C7 produces, on request, a **gap report**: per source and epoch, which sequence numbers are
missing, whether each gap is still *pending* (the frame can still be accepted) or *lost* (it can
no longer be accepted), and the loss ratio.

**Inputs** (a snapshot of the receiver database, read only):

1. stored records `(source, epoch, seq)` — only frames that passed hash and signature
   verification and were accepted (verdict FORWARD);
2. authentic frames rejected as `TOO_OLD` by the replay window `(source, epoch, seq)`
   (`decision_log`, reason `TOO_OLD`);
3. parameters: replay window size `W` (the same value as the receiver, default 64),
   `max_gaps` (listed gap ranges per epoch, default 100), `jump_alert` (default 4 096).

**Output**: a JSON object (`GET /gaps`, `GET /gaps?source=<id>`), see FR-8.

**Version 1.1, data quality report** (`GET /quality`, `python -m owtel.quality_report`). Additional
inputs from the same read-only snapshot: the receive time `received_at` and the payload of every
stored record (JSON `{"component", "parameter", "value", "unit"}`); parameters `now` (default: the
latest `received_at` in the snapshot), `stale_after` (default 100), `stuck_count` (default 6),
`max_findings` (default 100), the limits table (FR-13) and the verdict thresholds (FR-14). Output:
per source `completeness`, `freshness`, `plausibility`, `verdict`, `reasons` (FR-11).

### 2.1 Record format (version 1.2, chosen for production use)

One telemetry record is one JSON object in one frame (about 220 bytes in the demo):

```json
{"component": "TURBINE-01", "parameter": "shaft_speed", "value": 3001.2, "unit": "rpm", "quality": "GOOD"}
```

| Field | Meaning | Required |
|---|---|---|
| `component`, `parameter`, `unit` | which plant component and which measurement | `parameter` yes |
| `value` | the measured number | yes |
| `quality` | the sensor's or gateway's own status of this value: `GOOD`, `UNCERTAIN` or `BAD` | no (format v1 records have none) |

The source id, epoch, sequence number and timestamp are in the signed frame header, not in the JSON.
Why this format: every frame is useful on its own, so one lost frame loses one reading, not a
whole file; people and programs read it. Why `quality`: industrial protocols carry a status with
every value. OPC UA status codes have the severities Good, Uncertain and Bad (OPC 10000-4 §7.38),
and IEC 60870-5-104 values carry a quality descriptor with the bits IV (invalid), NT (not topical),
SB (substituted), BL (blocked) and OV (overflow). A gateway maps them to the three classes above
(for example IV set → `BAD`; NT or SB set → `UNCERTAIN`). Without this field the receiver cannot tell
a working sensor from one that sends garbage. Files (CSV archives, reports) are a different case:
they are sent whole, and if part is missing the whole file fails its hash; this module analyses
telemetry records only.

## 3. Functional requirements (clarified)

Notation: for a source and epoch, `H` = highest stored seq; *missing* = a seq in `[0, H]` that has
no stored record.

| ID | Requirement |
|---|---|
| FR-1 | For every source that has at least one stored record and every stored epoch of that source, C7 reports the missing seq values in `[0, H]` as sorted, non-overlapping, inclusive ranges `[first, last]`. Expected numbering starts at seq 0 in every epoch (the sender resets seq to 0 at each epoch). |
| FR-2 | Each missing seq has a state. In the **latest** stored epoch of the source: `PENDING` if `seq > H − W` (the replay window would still accept it), `LOST` if `seq ≤ H − W`. In any **older** epoch every missing seq is `LOST` (the window rejects older epochs). A range never mixes states; a range crossing `H − W` is split. |
| FR-3 | Loss ratio per epoch = `lost / (H + 1)`; per source = sum of `lost` / sum of `(H + 1)` over its epochs. Pending seq values are not counted as lost. Ratios are rounded to 6 decimals. |
| FR-4 | Seq values after `H` cannot be observed (tail loss). Every epoch carries `tail_unknown: true`; the loss counts are a lower bound. |
| FR-5 | Epoch numbers between the lowest and the highest stored epoch of a source that have no stored record are listed in `missing_epochs` (lowest first, at most `max_gaps`), with the exact number in `missing_epochs_total` and `missing_epochs_truncated: true` when the list is shorter; their size is unknown and they are not counted in any ratio. |
| FR-6 | A missing seq for which an authentic `TOO_OLD` rejection exists is still missing (it was not accepted); C7 counts such seq values per epoch in `too_old_arrivals`, so the operator can tell "arrived too late" from "never arrived". Frames that failed verification are not used: their identifiers are not trusted. |
| FR-7 | A missing range (as defined in FR-1, before the split of FR-2) with more than `jump_alert` seq values is marked `suspicious: true` on every part it is split into (possible sequence jump or sender fault). It is still reported and counted. |
| FR-8 | Report format: `{"window": W, "max_gaps", "jump_alert", "sources": {<source>: {"lost", "pending", "expected", "loss_ratio", "missing_epochs", "missing_epochs_total", "missing_epochs_truncated", "epochs": [{"epoch", "highest_seq", "received", "expected", "lost", "pending", "loss_ratio", "too_old_arrivals", "tail_unknown", "gaps": [{"first", "last", "count", "state", "suspicious"}], "gaps_total", "gaps_truncated"}]}}}`. At most `max_gaps` ranges are listed per epoch (lowest first); `gaps_total` and all counts are always exact; `gaps_truncated` is `true` when ranges were omitted. |
| FR-9 | Invalid stored data (source not a non-empty string of at most 255 UTF-8 bytes; epoch not an integer in `[0, 2^32)`; seq not an integer in `[0, 2^64)`) makes C7 raise `GapInputError` naming the faulty row; no partial report is produced. `W < 1`, `max_gaps < 1` or `jump_alert < 1` raise `ValueError`. Duplicate rows are counted once. |
| FR-10 | API: `GET /gaps` returns 200 and the report for all sources; `GET /gaps?source=X` returns only X, 404 if X has no stored record; `max_gaps` query value must be an integer 1…1000, otherwise 400; other methods give 405; a `GapInputError` gives 500 with `{"error": "invalid stored record", ...}`; a store without a database file gives 503. W is the value configured for the server (`make_server(..., gap_window=W)`), else the store's replay window, else 64, and is echoed in the report. |
| FR-11 | Data quality report: for every source with at least one stored record, four parts: `completeness` (lost, pending, expected, loss_ratio, missing_epochs_total from FR-1…FR-9, unchanged, plus `suspicious_gaps`), `freshness` (FR-12), `plausibility` (FR-13) and `verdict` with `reasons` (FR-14). Every parameter that affects the result is echoed (`window`, `max_gaps`, `jump_alert`, `now`, `stale_after`, `stuck_count`, `max_findings`, `limits`, `thresholds`). |
| FR-12 | Freshness uses the **receiver's** time `received_at`, never a time written by the sender. `silence = now − last received_at of the source`; the source is `stale` when `silence > stale_after`. In the demo one unit of `received_at` is one received frame. |
| FR-13 | Plausibility, per source, epoch and parameter, in seq order, with a limits table `(min, max, max_step)` per parameter (defaults for the six simulated signals in `quality_analyzer.DEFAULT_LIMITS`): (a) `OUT_OF_RANGE` if `value < min` or `value > max`; (b) `STEP` if `|value − reference| > max_step`, where the reference is the last **in-range** value of the same parameter in the same epoch; (c) `STUCK` for a run of at least `stuck_count` equal consecutive stored values (one finding per run, with first and last seq and the count); (d) `UNPARSEABLE` if the payload is not a JSON object with a non-empty string `parameter` and a finite number `value`. A parameter without limits is counted as `unchecked`. Findings are sorted by (epoch, seq, kind); at most `max_findings` are listed, with `findings_total` and `findings_truncated`. |
| FR-13 v1.3 | Refinements of FR-13 (the row above keeps the v1.1 wording): (b) the allowed step is `max_step × periods`, where `periods = ceil((seq − reference seq) / sample period)` and the sample period is the smallest seq distance between two values of the same parameter and epoch, so values around lost frames are not flagged (QARTOD rate of change); (c) a run is STUCK when the spread `max − min` of at least `stuck_count` consecutive values is `≤ stuck_tolerance` (default 0 = exactly equal; QARTOD flat line). |
| FR-17 | Two-level limits (v1.3): a limits entry may be `(min, max, max_step, suspect_min, suspect_max)` with `min ≤ suspect_min ≤ suspect_max ≤ max`. A value inside `[min, max]` but outside `[suspect_min, suspect_max]` gives `SUSPECT_RANGE` (unusual but possible; OPC UA EURange vs InstrumentRange, QARTOD suspect vs fail span); it stays a step reference and gives reason `SUSPECT` (DEGRADED only). Defaults: suspect range about mean ± 6 σ of the demo signals. |
| FR-18 | Rejected frames (v1.3): with a database, the quality report contains `rejected_frames` = counts of non-FORWARD decisions by verdict and reason from `decision_log` (`quarantined_total`, `duplicates_total`, `by_verdict_reason`), marked `attributed_to_sources: false` because the source id of a rejected frame is not authenticated (T1). Monitoring of rejected traffic follows ANSSI R.149. Informational, no effect on verdicts. |
| FR-14 | Verdict per source with reasons: **POOR** if stale, or `loss_ratio > poor_loss` (0.2), or the share of flagged values `> poor_violation` (0.01); otherwise **DEGRADED** if `loss_ratio > degraded_loss` (0.01), or any flagged value, or a missing epoch, or a suspicious gap; otherwise **GOOD**. |
| FR-16 | Sensor quality flag (v1.2): the optional `quality` field must be `GOOD`, `UNCERTAIN` or `BAD`; any other value makes the record `UNPARSEABLE`; a record without the field (format v1) is accepted. A `BAD` value gives one `SENSOR_BAD` finding and is **not** used for range, step or stuck checks (it is not trusted, also not as a step reference). `GOOD` and `UNCERTAIN` values are checked as usual (the flag is the sender's claim). The report counts per source `sensor_quality` = {GOOD, UNCERTAIN, BAD, not_given}. Verdict: share of `BAD` values `> poor_violation` → POOR (reason `SENSOR_BAD_HIGH`), any `BAD` → DEGRADED (`SENSOR_BAD`). |
| FR-15 | API `GET /quality[?source=X&max_findings=N]` and CLI `python -m owtel.quality_report`: the same rules as FR-10 (200, 404 unknown source, 400 when `max_findings` is not an integer 1…1000 or is repeated, 405 other methods, 500 invalid stored record, 503 no database file); W as in FR-10. |

## 4. Non-functional requirements (clarified)

| ID | Requirement |
|---|---|
| NFR-1 Reproducibility | For the same database snapshot and parameters the gap report and the quality report are byte-identical (JSON with sorted keys, no timestamps), regardless of the order of input rows. |
| NFR-2 Performance | On the demo database (3 000 records) the gap report and the quality report are each produced in under 1 s; a single range of 2^64 − 2 values is processed in under 1 s (ranges are computed arithmetically, never enumerated). |
| NFR-3 Bounded output | The report lists at most `max_gaps` ranges per epoch and at most `max_findings` findings per source, whatever the number of gaps or findings. |
| NFR-4 PA1 unchanged | C7 only reads. No change to the receiver's tables, verdicts or export: all 193 PA1 tests pass and the seed 42 / n 1500 demo keeps export SHA-256 `19b35d6b…665f6`; computing a report does not change the database file. Version 1.1 adds no table or column; the demo fault options are off by default. Version 1.2: format v2 records (with `quality`) are
produced only with the demo options `--sensor-quality` or `--bad`; the default run stays format v1. |

## 5. Example of AI-assisted clarification (Stage 2)

Tool: Claude Sonnet 5.5, fresh agent with no project context; prompt
[`clarification_prompt.md`](../ai_logs/pa2/clarification_prompt.md), response saved verbatim
[`clarification_response.md`](../ai_logs/pa2/clarification_response.md). Decisions:
[`decisions.md`](../ai_logs/pa2/decisions.md).

| Original statement | Question identified during review (AI example) | Clarified requirement |
|---|---|---|
| FR-3 (draft) “Late frames must not be reported as lost” | A1: for `e0: 0,1, 3..40` seq 2 is 38 behind the top. Reading R2 (reorder bound 16) gives *lost*, reading R3 (window 64) gives *pending*. The expected result differs. | FR-2: in the latest epoch a missing seq is `PENDING` while `seq > H − W` and `LOST` when `seq ≤ H − W`, because only then the replay window can never accept it. For `e0: 0,1, 3..40` with W = 64: seq 2 is PENDING, lost 0. |
| FR-1 (draft) “reports the missing sequence numbers” | A3: for `e0: 3,4,5`, counting from 0 gives 3 missing (50 %), counting from the first stored seq gives 0. A7: for `e0: 0, 1000000` a flat list has 999 999 entries. | FR-1: counting starts at seq 0 of every epoch; missing values are reported as ranges. FR-4: tail after `H` is unknown. FR-8: at most `max_gaps` ranges, exact counts. |
| FR-4 (draft) “handles the new epoch correctly” | A4: for `e0: 0,1,2,5..9; e1: 0..9` per-epoch accounting gives 2 lost, merging by seq gives 0. | FR-1/FR-2: accounting per epoch; every gap of an older epoch is LOST. FR-5: absent epochs are listed, not counted. |

## 6. Acceptance criteria (written before implementation)

Unless stated otherwise: one source `S`, epoch 1, `W = 64`, `max_gaps = 100`, `jump_alert = 4096`;
`a..b` means every seq from a to b.

| ID | Requirement | Input or condition | Expected result |
|---|---|---|---|
| AC-01 Normal: no loss | FR-1, FR-3, FR-4 | records 0..9 | `gaps` empty; lost 0, pending 0, expected 10, loss_ratio 0.0; `tail_unknown` true |
| AC-02 Normal: final gap | FR-1, FR-2, FR-3 | records 0..4, 6..100 | one range `[5,5]`, count 1, LOST; lost 1, expected 101, loss_ratio 0.009901 |
| AC-03 Boundary: pending vs lost | FR-2 | (a) records 0..9, 11..74 (H − W = 10); (b) records 0..9, 11..73 (H − W = 9) | (a) `[10,10]` LOST, lost 1, pending 0; (b) `[10,10]` PENDING, lost 0, pending 1 |
| AC-04 Boundary: first frames missing | FR-1, FR-2 | records 3..80 | `[0,2]` LOST, count 3 (numbering starts at 0) |
| AC-05 Epoch change | FR-1, FR-2, FR-3 | epoch 1: 0,1,2, 5..9; epoch 2: 0..9 | epoch 1: `[3,4]` LOST (older epoch, although within W); epoch 2: no gaps; source lost 2, expected 20, loss_ratio 0.1 |
| AC-06 Missing epoch | FR-5 | (a) epoch 1: 0..4; epoch 3: 0..4; (b) epochs 0 and 2^32 − 1 (one record each), `max_gaps` 3 | (a) `missing_epochs` = [2], total 1; source expected 10, lost 0; (b) `missing_epochs` = [1, 2, 3], `missing_epochs_total` 2^32 − 2, truncated |
| AC-07 Arrived too late | FR-6 | records 0..2, 4..80; TOO_OLD rejection (S, 1, 3) | `[3,3]` LOST; `too_old_arrivals` 1 |
| AC-08 Boundary: huge jump | FR-2, FR-7, NFR-2 | (a) records 0 and 2^64 − 1; (b) records 0, 4097 and 0, 4098 (missing ranges of 4 096 and 4 097 values) | (a) two ranges: `[1, 2^64−65]` LOST and `[2^64−64, 2^64−2]` PENDING, both `suspicious` (one missing range); lost 2^64 − 65, pending 63; time < 1 s; (b) 4 096 values: not suspicious; 4 097: suspicious |
| AC-09 Bounded output | FR-8, NFR-3 | records 0, 2, 4, …, 4000 (2 000 one-value gaps), `max_gaps` 100 | 100 ranges listed (`[1,1]` … `[199,199]`), `gaps_total` 2000, `gaps_truncated` true, lost + pending = 2000 |
| AC-10 Reproducibility | NFR-1, FR-9 | the rows of AC-05 in 5 random orders, plus one duplicated row | 5 byte-identical JSON reports, equal to the report for sorted rows |
| AC-11 Invalid input | FR-9 | a row with (a) seq −1, (b) seq 2^64, (c) epoch 2^32, (d) source "", (e) seq "5"; (f) W = 0 | (a)–(e) `GapInputError` naming the row, no report; (f) `ValueError` |
| AC-12 API | FR-10 | demo database; requests `GET /gaps`, `GET /gaps?source=BOILER-01`, `GET /gaps?source=NOPE`, `GET /gaps?max_gaps=0`, `?max_gaps=abc`, `?max_gaps=1001`, `POST /gaps`; `GET /gaps` on a database with a tampered row | 200 (both sources); 200 (only BOILER-01); 404; 400; 400; 400; 405; 500 |
| AC-13 Ground truth | FR-1, FR-2, NFR-2 | demo seed 42, n 1500, compared with the sender's send log | for each source and epoch: the set of reported missing seq (LOST ∪ PENDING) equals (sent ids − stored ids) with seq ≤ H; also for the restart scenario (BOILER-01 restarts before its record 750, i.e. after 750 records of epoch 1); the report on the demo database takes < 1 s |
| AC-14 PA1 unchanged | NFR-4 | PA1 test suite; demo seed 42 n 1500; database file before and after a report | 193 PA1 tests pass; export SHA-256 `19b35d6b5d26635ab959977b6822c9815da4466d53c71ba243552494647665f6`; SHA-256 of the database file unchanged |
| AC-15 Out of range, unparseable | FR-13 (a), (d) | BOILER-01 `steam_temperature` 540, 541, 600, 542; seq 4 payload `not json`; seq 5 parameter `unknown_param` (`examples/ac15_out_of_range.json`); and payloads `[1,2]`, no value, `true`, `NaN`, `"540"`, invalid UTF-8 | `OUT_OF_RANGE` seq 2, `UNPARSEABLE` seq 4; checked 4, unchecked 1; each listed payload gives `UNPARSEABLE` |
| AC-16 Step | FR-13 (b) | (a) 540, 541, 600, 542, 569; (b) 540, 566 (change = max_step 26); (c) 540 in epoch 1, 569 in epoch 2 | (a) `OUT_OF_RANGE` seq 2, `STEP` seq 4 only (542 is compared with 541, not with 600); (b) no finding; (c) no finding. Since v1.3 only range and step findings are compared (569 and 566 also give `SUSPECT_RANGE`, checked by AC-26) |
| AC-17 Stuck | FR-13 (c) | (a) 545.5 at seq 1…7 with seq 4 not stored (6 stored equal values); (b) 5 equal values | (a) one `STUCK` finding seq 1…7, count 6; (b) no finding |
| AC-18 Freshness | FR-12 | now 250, stale_after 100; BOILER-01 last at 100, TURBINE-01 last at 150; and `now` not given | BOILER-01 silence 150, stale; TURBINE-01 silence 100, not stale (boundary); without `now` it is the latest `received_at` |
| AC-19 Verdict | FR-14 | (a) clean; (b) seq 0…99 with 0…4 missing (5 of 100 LOST); (c) 0…29 missing (30 of 100 LOST); (d) stale; (e) 1 of 200 values out of range; (f) 3 of 200; (g) a missing epoch | (a) GOOD; (b) DEGRADED [LOSS]; (c) POOR [LOSS_HIGH]; (d) POOR [STALE]; (e) DEGRADED [IMPLAUSIBLE]; (f) POOR [IMPLAUSIBLE_HIGH]; (g) DEGRADED [MISSING_EPOCHS] |
| AC-20 Ground truth (quality) | FR-12, FR-13, FR-14, NFR-2, NFR-4 | demo seed 42, n 1500: (a) without faults; (b) `--spike BOILER-01:500 --stuck TURBINE-01:900 --stop BOILER-01:1300`, compared with the faults listed in the run log | (a) no finding, no source stale, both DEGRADED [LOSS] (the channel loses about 9 %), report < 1 s, export SHA-256 as AC-14; (b) findings are exactly the injected faults that reached the database: one `OUT_OF_RANGE` at the spike's seq (BOILER-01) and one `STUCK` run covering exactly the stored stuck samples (TURBINE-01); BOILER-01 stale and POOR, TURBINE-01 not stale, DEGRADED |
| AC-21 Quality API and CLI | FR-15 | database of AC-20 (b); `GET /quality`, `?source=TURBINE-01`, `?source=NOPE`, `?max_findings=0`, `abc`, `1001`, repeated, `POST`; `:memory:` store; a row with `received_at` −5; every prepared input in `examples/` | 200; 200 (one source); 404; 400 ×4; 405; 503; 500; CLI exit 0 for each input, 3 for an unknown source, 2 for `--stale-after 0` |
| AC-22 Reproducibility (quality) | NFR-1 | rows of AC-16 (a) and AC-17 plus another source, in 5 random orders with one duplicated row | 5 byte-identical JSON reports |
| AC-23 Sensor quality flag | FR-16, NFR-4 | (a) `examples/ac23_sensor_quality.json`: seq 0 GOOD 540, seq 1 UNCERTAIN 541, seq 2 BAD 900, seq 3 no flag 542, seq 4 flag `OK`; (b) 100 values, 1 or 5 of them BAD; (c) value 900 flagged GOOD; (d) demo seed 42 n 1500 `--bad TURBINE-01:200` (5 records BAD), run log as truth; (e) PA1 demo without flags | (a) `SENSOR_BAD` seq 2 (no `OUT_OF_RANGE`), `UNPARSEABLE` seq 4, counts GOOD 1 / UNCERTAIN 1 / BAD 1 / not_given 1; (b) DEGRADED [SENSOR_BAD]; POOR [SENSOR_BAD_HIGH]; (c) `OUT_OF_RANGE`; (d) `SENSOR_BAD` exactly at the stored BAD records, nothing on BOILER-01; (e) every record `not_given`, export SHA-256 as AC-14 |
| AC-24 Step over lost frames | FR-13 v1.3 (b) | `examples/ac24_step_after_gap.json` (523, 524, seq 2–3 not stored, 556, 524); limits (0, 1000, step 10): (0,100),(1,105),(4,135),(5,150); (0,100),(1,105),(4,136); spacing 3: (0,100),(3,105),(9,125) | `STEP` seq 5 only; `STEP` seq 5 only (30 = 3 × 10 is allowed); `STEP` seq 4 (31 > 30); none (20 ≤ 2 × 10) |
| AC-25 Stuck with tolerance | FR-13 v1.3 (c) | `examples/ac25_stuck_with_noise.json` (tolerance 0.1); 8 values 545.5 ± 0.04 with tolerance 0 and 0.1; 5 of them with 0.1; tolerance −1 | one `STUCK` seq 1…7 count 7; none / one `STUCK` 0…7 count 8; none; `ValueError` |
| AC-26 Suspect range | FR-17 | `examples/ac26_suspect_range.json` (540, 560, 571, 541); 99 normal values + 560; 3-tuple limits; `suspect_min` < `min` | `SUSPECT_RANGE` seq 1, `OUT_OF_RANGE` seq 2; DEGRADED [SUSPECT]; no finding; `ValueError` |
| AC-27 Rejected frames | FR-18 | demo seed 42 n 1500; `GET /quality` | `quarantined_total` 316, `duplicates_total` 265, counts per reason equal to the run log; same block in the API answer; not attributed to sources |
| AC-28 Properties and WAL | NFR-1, FR-1, T4 | 300 seeded random inputs (2 sources, 1–3 epochs, up to 120 seq) shuffled with a duplicate; SQLite in WAL mode with the writer open | identical reports; missing ranges = `[0, H]` minus stored seq for every epoch; the read-only reader returns the committed row |
| AC-29 Codes mapped, thresholds justified | ADR-002 | every finding kind and reason code; every report parameter | each code appears in `docs/quality_mapping.md`; each parameter has a reason in ADR-002 |

## 7. Out of scope and assumptions

- Records are never deleted from the receiver database (no retention in PA1/PA2). With retention,
  the report would show deleted records as missing (see ADR-001, consequences).
- Tail loss and loss of whole epochs cannot be measured from received identifiers; they are only
  signalled (FR-4, FR-5). A heartbeat with the last sent seq would be needed (future work).
- The report is a snapshot; PENDING values may become LOST or be filled later.
- Version 1.1: the default limits fit the six simulated signals of the demo (about mean ± 10 σ,
  step about 6 σ of the difference of two values). A real plant needs its own limits table.
  Freshness partly covers the tail loss of FR-4: a source that stops sending becomes stale.
- Version 1.3, limits found in the review against industry practice and kept out of scope (see
  `docs/quality_mapping.md` and ADR-002): no signed heartbeat (silence and a cut link look the
  same); no redundancy, FEC or resend of lost frames (the LOST list is the input for a manual
  resend); the channel simulator loses frames independently (no bursts, no overloaded receiver);
  the sender's timestamp is not stored by the PA1 receiver, so latency and clock checks would need
  a PA1 schema change (NFR-4); no spike, drift or cross-parameter checks, no substituted/test
  flags; one stale threshold for all sources and no verdict hysteresis; no encryption (integrity
  before confidentiality in OT, OPC UA "Sign" mode); demo keys derived from a seed, no rotation;
  stored rows are not tamper-evident; the API has no authentication (loopback only).

## 8. Changes during development (original wording kept)

| Item | Original wording (commit `9bb29be`) | Changed to | Why |
|---|---|---|---|
| FR-5 | “… that have no stored record are listed in `missing_epochs`; their size is unknown …” | “… are listed in `missing_epochs` (lowest first, at most `max_gaps`), with the exact number in `missing_epochs_total` and `missing_epochs_truncated` …” | While implementing the T2 control it turned out that epochs 0 and 2^32 − 1 would make the list 4 294 967 294 entries long, so the list got the same bound as gap ranges. The second review (2026-12-26) found that the bounded list hid the real number; total and flag were added (AC-06 (b)). |
| FR-8 | `{"window": W, "sources": …}` | `{"window": W, "max_gaps", "jump_alert", "sources": …}`, plus `missing_epochs_total`, `missing_epochs_truncated` per source | The report echoes every parameter that affects it, so a saved report can be reproduced (NFR-1); FR-5 change. |
| FR-10 | (no statement for a store without a database file; W “the same value as the receiver” without saying where it comes from) | 503 for a store opened as `:memory:`; W configured for the server and echoed | C7a reads the file through a separate read-only connection, so an in-memory database has no file. A W that silently differs from the receiver's gives wrong states (threat T8). Both were found in the quality reviews of 2026-12-26. |
| FR-7 | “A missing range with more than `jump_alert` seq values is marked `suspicious: true`” | “A missing range (as defined in FR-1, before the split of FR-2) … is marked … on every part it is split into” | Defect D2: the implementation flagged each part after the split, so a 4 101-value range split into 4 038 + 63 was not flagged. The intended meaning (the whole missing range) is now explicit; AC-08 (a) expects `[true, true]` instead of `[true, false]`, and AC-08 (b) checks the boundary. |
| AC-06, AC-12, AC-13 | AC-06 (a) only; AC-12 without the 500 case; AC-13 without a time limit | AC-06 (b); AC-12 tampered database → 500; AC-13 “report < 1 s” | NFR-2 (demo database) and FR-10 (500) had no acceptance check; found in the second review. |
| AC-13 wording | “also for the restart scenario (BOILER-01 restarts after record 750)” | “… restarts before its record 750, i.e. after 750 records of epoch 1” | “after record 750” could mean after seq 750; the run restarts before index 750 (`run_demo --restart BOILER-01:750`). |
| Review against practice (v1.3, 28.12) | STEP against the last in-range value; STUCK = exactly equal values; one range per parameter; thresholds without written reasons | STEP per sample period; STUCK with tolerance; suspect range (FR-17); rejected-frame counts (FR-18); ADR-002 and the code mapping; AC-24…AC-29; AC-16 compares range and step findings only | The author asked for a deep review against industry practice. QARTOD computes rate of change per elapsed time and flat line with a tolerance; OPC UA and QARTOD use two range levels; ISA-18.2 asks for a reason behind every limit; ANSSI R.149 asks to log and watch rejected flows. |
| Record format (v1.2, 28.12) | Payload `{"component","parameter","value","unit"}` | Optional `quality` (GOOD / UNCERTAIN / BAD) added; FR-16, AC-23, threat T12 | After the review the author asked which data format fits production. One JSON record per frame is kept; the status that OPC UA and IEC 104 send with each value was missing, so the receiver could not tell a broken sensor from a working one. |
| Module scope (v1.1, 28.12) | “C7 Gap Accounting”: a loss report only (FR-1…FR-10) | “C7 Data Quality Analysis”: gap accounting stays the first part, unchanged; added FR-11…FR-15, NFR-1…NFR-3 extended, AC-15…AC-22 | Preliminary review: the teacher suggested data analysis instead of loss accounting only. Completeness is the first condition of any analysis (an average over data with 9 % missing can mislead), so it is kept and freshness, plausibility and a verdict are built on the same read-only design (ADR-001, addendum). |

