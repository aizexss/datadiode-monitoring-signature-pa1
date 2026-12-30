<header>
<p class="tp-course" style="text-align:left;margin-bottom:4px">AI-Assisted Software Development · Practical Assignment 2 · Aibar Ibragimov, SSE-2601M</p>
<h1 class="title">Duplicate Detection and Authenticity Verification of Telemetry at the Receiving Side of a One-Way Channel</h1>
<p class="subtitle">Practical Assignment 2, stage by stage, for our project: design part for preliminary review. Module C7 “Data Quality Analysis”: specification, architecture, threat model, verification method.</p>
<p class="date">Repository: <a href="https://github.com/aizexss/datadiode-monitoring-signature-pa1/tree/main/pa2">github.com/aizexss/datadiode-monitoring-signature-pa1/tree/main/pa2</a> · 26 December 2026</p>
</header>

## 0. Objective and General Task

**Module.** The PA1 prototype receives signed telemetry from simulated plant components (`BOILER-01`, `TURBINE-01`) at the end of a one-way channel (data diode). It checks SHA-256 and the Ed25519 signature, removes replays with a window of W = 64, stores verified records in SQLite and serves them through a read-only API. **C7 Data Quality Analysis** tells the operator whether the received data can be trusted. Its first part is **gap accounting** (completeness): for each source and epoch, which sequence numbers never reached the receiver, whether each gap is still *pending* (the replay window can still accept the frame) or already *lost* (it never can), and the loss ratio. On top of it, C7 checks **freshness** (a source that went silent), **plausibility** of the values (out of range, sudden step, frozen sensor, unusable data) and gives a **verdict** per source: GOOD, DEGRADED or POOR, with the reasons. Completeness comes first because any analysis of values can mislead when part of the data is missing.

**Where the data comes from.** In a plant, controllers (PLC/RTU) feed SCADA and the historian. A TX gateway at the edge of the OT network reads (polls) the values, computes SHA-256 and signs each record with a private key that never leaves the gateway. The receiver verifies the signature with the public keys installed offline, so a frame that was changed or replaced after signing is rejected. In the project the plant and SCADA are simulated by seeded signals.

**Record format (chosen for production use).** One telemetry record is one JSON object in one signed frame: `{"component": "TURBINE-01", "parameter": "shaft_speed", "value": 3001.2, "unit": "rpm", "quality": "GOOD"}`. A lost frame loses one reading, not a whole file. The optional `quality` (GOOD / UNCERTAIN / BAD) is the sensor's own status of the value, as industrial protocols send it with every value (OPC UA status codes: Good, Uncertain, Bad; IEC 60870-5-104 quality descriptor: invalid, not topical, substituted, blocked, overflow). Records without it are still accepted.

| Requirement | Our project | |
|---|---|---|
| Module with identifiable **inputs** | of verified records: identifiers `(source, epoch, seq)`, receive time, telemetry value; authentic TOO_OLD rejections; parameters W, `max_gaps`, `jump_alert`, `stale_after`, limits table | ✓ |
| … identifiable **outputs** | JSON gap report (LOST/PENDING ranges, lost, pending, loss ratio, `missing_epochs`) and quality report (completeness, freshness, plausibility findings, verdict with reasons) | ✓ |
| … and a **method of verification** | 29 acceptance criteria with exact expected values; comparison with the sender's send log and with faults injected by the demo (ground truth); one check per threat control (Stage 6) | ✓ |
| **Main question:** how do the requirements influence the architecture? | three requirements decide it: the verified receive path must not change (NFR-4), the same data must give the same report (NFR-1), and LOST must mean exactly “the replay window can no longer accept the frame” (FR-2). They lead to a read-only, separate module (Stage 4) | ✓ |
| … and which results show compliance? | AC-01…AC-29, above all AC-13 (reported gaps = records sent but not stored) and AC-20 (findings = faults injected into the demo) | ✓ |

## Stage 1. Analyze the Prototype Test Results

| Requirement of the assignment | Our project | Where | |
|---|---|---|---|
| Select a PA1 result that helps define the requirements | PA1 demo run, seed 42, 1 500 records per source | `runs/seed42-n1500.json` | ✓ |
| Describe the input data | 2 sources × 1 500 records; channel: drop 5 %, corrupt 5 %, duplicate 10 %, reorder 10 % (up to 16 positions), forged 5 % | `docs/specification.md` §1 | ✓ |
| Describe the actual behaviour of the prototype | see the observation below | `results/observation.txt` | ✓ |
| Describe the decision that must be made | which data must be recovered by other means, and whether a gap is final or the frame can still arrive | spec §1 | ✓ |
| Module purpose, inputs, outputs | see Section 0 | spec §2 | ✓ |
| Functional requirements: operations, results, special cases | FR-1…FR-18 (table below) | spec §3 | ✓ |
| Verifiable non-functional requirements | NFR-1…NFR-4 (table below) | spec §4 | ✓ |
| **Deliverable:** observation + draft specification | draft before the AI review | `docs/spec_draft_v0.md` | ✓ |

**Observation.** 3 000 records were sent and 2 720 were stored. The receiver decided on more frames than were sent, because the channel adds duplicates and forged frames: 2 720 forwarded, 265 duplicates, 316 quarantined. 280 records never reached the database: 155 were dropped by the channel and 125 were corrupted. The prototype shows only counters; it does not say *which* records are missing. A data diode has no feedback and no retransmission, so only the receiver can tell the operator what is missing.

**Functional requirements (short form).**

| ID | Requirement |
|---|---|
| FR-1 | Per source and epoch, count from seq 0 to the highest received seq H; report missing numbers as ranges `[first, last]` |
| FR-2 | A missing seq is PENDING while `seq > H − W`; LOST when `seq ≤ H − W` or when it belongs to an older epoch |
| FR-3 | Per epoch and per source: lost, pending, expected = H + 1, loss ratio = lost / expected (6 decimals) |
| FR-4 | Numbers after H are unknown (tail loss): the report says so and does not count them |
| FR-5 | Epochs between the lowest and the highest stored epoch that have no records at all are listed (`missing_epochs`), not counted: their size is unknown |
| FR-6 | Frames rejected as TOO_OLD are counted as `too_old_arrivals`; the gap stays LOST |
| FR-7 | A missing range longer than `jump_alert` (4 096) is marked suspicious |
| FR-8 | At most `max_gaps` ranges are listed; counts stay exact; truncation is flagged |
| FR-9 | Invalid input (seq outside 0…2^64−1, epoch outside 0…2^32−1, empty source, wrong type) is rejected with the row named |
| FR-10 | `GET /gaps` with optional `source` and `max_gaps` (1…1 000); errors: 400 bad query, 404 unknown source, 405 other method, 500 invalid stored record, 503 no database file |
| FR-11 | Quality report per source: completeness (from FR-1…FR-9), freshness, plausibility, verdict with reasons; every parameter echoed |
| FR-12 | Freshness by the **receiver's** time: silence = now − last receive time; stale if silence > `stale_after` (100) |
| FR-13 | Plausibility per parameter with limits (min, max, max_step): OUT_OF_RANGE; STEP if the change from the last in-range value exceeds max_step × the number of sample periods since it (so values around lost frames are not flagged); STUCK for at least 6 consecutive values whose spread is within a tolerance (default 0); UNPARSEABLE |
| FR-14 | Verdict: POOR if stale, loss > 20 % or flagged values > 1 %; DEGRADED if loss > 1 %, any flagged value, a missing epoch or a suspicious gap; otherwise GOOD |
| FR-15 | `GET /quality` and CLI with the same error rules as FR-10 |
| FR-16 | Optional sensor flag `quality` (GOOD / UNCERTAIN / BAD; other value → UNPARSEABLE): a BAD value is reported as SENSOR_BAD and not used for range, step or stuck checks; GOOD and UNCERTAIN values are still checked; BAD share > 1 % → POOR, any BAD → DEGRADED |
| FR-17 | Optional second, narrower “suspect” range per parameter: a value outside it but inside [min, max] is SUSPECT_RANGE (unusual but possible) and lowers the verdict only to DEGRADED |
| FR-18 | The quality report counts rejected frames by verdict and reason; they are not attributed to sources, because the source id of a rejected frame is not authenticated |

**Non-functional requirements.**

| ID | Requirement | How it is measured |
|---|---|---|
| NFR-1 | Same data → byte-identical gap and quality report, whatever the row order | compare JSON of shuffled inputs |
| NFR-2 | Each report in < 1 s for the demo database (3 000 records); gap report < 1 s for one gap of 2^64 − 2 values | measured time |
| NFR-3 | Output size bounded by `max_gaps` and `max_findings` | count listed ranges and findings |
| NFR-4 | PA1 behaviour unchanged | 193 PA1 tests, export SHA-256, database file hash before and after a report |

## Stage 2. Clarify the Requirements with an AI Assistant

| Requirement of the assignment | Our project | Where | |
|---|---|---|---|
| Give an AI assistant the module description and draft requirements | Claude Sonnet 5.5, a fresh session without project context | `ai_logs/pa2/clarification_prompt.md` | ✓ |
| Ask it to find statements with different interpretations | 8 ambiguities, 3 problems in NFRs, 14 questions; saved verbatim | `ai_logs/pa2/clarification_response.md` | ✓ |
| Examine concrete examples for significant ambiguities | three examples in the table below | response A1, A3, A4 | ✓ |
| Decide how the module behaves in our project | all 14 questions answered, each linked to an FR/NFR and an AC | `ai_logs/pa2/decisions.md` | ✓ |
| Include at least one clarification example in the specification | three examples | spec §5 | ✓ |

| Original statement | Question found during review | Clarified requirement |
|---|---|---|
| “Late frames must not be reported as lost” | received `0, 1, 3..40`: is seq 2 lost (it is more than 16 behind, the reorder bound) or pending (the window of 64 can still accept it)? | FR-2: PENDING while `seq > H − W`. Here seq 2 is PENDING, lost = 0 |
| “The module reports the missing sequence numbers” | received `3, 4, 5`: are 0–2 missing? received `0, 1000000`: a list of 999 999 numbers? | FR-1: count from seq 0, report ranges; FR-4: tail unknown; FR-8: at most `max_gaps` ranges, exact counts |
| “The module handles the new epoch correctly” | epoch 0: `0,1,2,5..9`, epoch 1: `0..9`: 2 lost, or 0 if epochs are merged by seq? | count per epoch; gaps of an older epoch are LOST; absent epochs are listed (FR-5) |

## Stage 3. Define Acceptance Criteria

| Requirement of the assignment | Our project | Where | |
|---|---|---|---|
| For each significant requirement: conditions of the check and expected result | 29 criteria, each with the requirements it checks, the input and an exact expected value | spec §6 | ✓ |
| Normal inputs | AC-01, AC-02, AC-05, AC-07, AC-13, AC-20 | spec §6 | ✓ |
| Boundary inputs | AC-03 (exactly `H − W`), AC-04 (seq 0 missing), AC-06 (missing epochs), AC-08 (2^64 jump; 4 096 vs 4 097), AC-09 (2 000 gaps), AC-16 (step exactly at the limit), AC-17 (5 vs 6 equal values), AC-18 (silence exactly at the limit) | spec §6 | ✓ |
| Invalid inputs | AC-11 (bad rows, W = 0), AC-12 and AC-21 (bad queries, unknown source, POST, damaged database), AC-15 (unusable data), AC-23 (unknown sensor flag) | spec §6 | ✓ |
| Save the specification and the criteria | committed as the Week 3 version of the specification | `docs/specification.md` | ✓ |
| Prepared input data for the checks | one input file per criterion | `examples/` | ✓ |

| Criterion | Checks | Input (W = 64) | Expected result |
|---|---|---|---|
| AC-01 No loss | FR-1, 3, 4 | 0..9 | no gaps; expected 10; ratio 0.0; tail unknown |
| AC-02 Final gap | FR-1, 2, 3 | 0..4, 6..100 | `[5,5]` LOST; lost 1 of 101; ratio 0.009901 |
| AC-03 Pending vs lost | FR-2 | (a) 0..9, 11..74; (b) 0..9, 11..73 | (a) `[10,10]` LOST; (b) `[10,10]` PENDING |
| AC-04 First frames missing | FR-1, 2 | 3..80 | `[0,2]` LOST |
| AC-05 Epoch change | FR-1, 2, 3 | e1: 0,1,2,5..9; e2: 0..9 | e1 `[3,4]` LOST; ratio 2/20 = 0.1 |
| AC-06 Missing epoch | FR-5 | e1 and e3 present | `missing_epochs` = [2] |
| AC-07 Arrived too late | FR-6 | 0..2, 4..80 + TOO_OLD for seq 3 | `[3,3]` LOST; `too_old_arrivals` 1 |
| AC-08 Huge jump | FR-2, 7, NFR-2 | 0 and 2^64 − 1 | one LOST and one PENDING range, suspicious; < 1 s |
| AC-09 Bounded output | FR-8, NFR-3 | 2 000 one-value gaps, `max_gaps` 100 | 100 ranges listed, truncated; 2 000 gaps in total = 1 968 LOST + 32 PENDING |
| AC-10 Reproducibility | NFR-1, FR-9 | AC-05 rows in 5 orders + a duplicate | 5 identical reports |
| AC-11 Invalid input | FR-9 | seq −1, 2^64, epoch 2^32, empty source, seq "5"; W = 0 | error naming the row |
| AC-12 API | FR-10 | `GET /gaps` with good and bad queries, POST | 200 / 400 / 404 / 405; damaged database → 500 |
| AC-13 Ground truth | FR-1, 2, NFR-2 | demo run, also with a sender restart | reported LOST ∪ PENDING = sent − stored |
| AC-14 PA1 unchanged | NFR-4 | PA1 tests, demo export, DB file | 193 pass; same SHA-256; DB unchanged |
| AC-15 Out of range, bad data | FR-13 | steam 540, 541, 600, 542; data `not json`; unknown parameter | OUT_OF_RANGE seq 2, UNPARSEABLE seq 4, 1 unchecked |
| AC-16 Step | FR-13 | (a) 540, 541, 600, 542, 569; (b) 540, 566 | (a) STEP only at 569 (542 compared with 541, not 600); (b) none |
| AC-17 Frozen sensor | FR-13 | (a) 6 equal values (one missing in between); (b) 5 | (a) one STUCK run, count 6; (b) none |
| AC-18 Freshness | FR-12 | now 250: source A last at 100, B at 150 | A silence 150, stale; B 100, not stale |
| AC-19 Verdict | FR-14 | clean; 5 % lost; 30 % lost; stale; 1 and 3 of 200 values bad; missing epoch | GOOD; DEGRADED; POOR; POOR; DEGRADED; POOR; DEGRADED |
| AC-20 Ground truth (quality) | FR-12…14 | demo with an injected spike, a frozen sensor and a source that stops | findings = injected faults that reached the database; stopped source stale and POOR; clean demo: 0 findings |
| AC-21 Quality API | FR-15 | `GET /quality` with good and bad queries, POST | 200 / 400 / 404 / 405; damaged database → 500 |
| AC-22 Reproducibility | NFR-1 | quality rows in 5 orders + a duplicate | 5 identical reports |
| AC-23 Sensor quality flag | FR-16 | flags GOOD, UNCERTAIN, BAD (value 900), none, `OK`; 1 and 5 BAD of 100; 900 flagged GOOD; demo with 5 records flagged BAD | SENSOR_BAD (not OUT_OF_RANGE), UNPARSEABLE; DEGRADED / POOR; OUT_OF_RANGE; findings = the stored BAD records |
| AC-24 Step over lost frames | FR-13 | 524 → 556 over 3 sample periods (step 26); 30 vs 31 over 3 × 10 | no STEP; STEP only at 31 |
| AC-25 Stuck with tolerance | FR-13 | 8 values 545.5 ± 0.04, tolerance 0 / 0.1; 5 values | none / one STUCK; none |
| AC-26 Suspect range | FR-17 | 560 (suspect), 571 (out of range); one suspect value in 100 | SUSPECT_RANGE, OUT_OF_RANGE; DEGRADED |
| AC-27 Rejected frames | FR-18 | demo run; run log as truth | counts per reason equal the run log, not attributed to sources |
| AC-28 Properties | NFR-1, FR-1 | 300 random inputs shuffled with a duplicate; database in WAL mode | identical reports; missing = [0, H] minus stored; rows read |
| AC-29 Codes and thresholds | ADR-002 | every finding and reason code; every parameter | each code mapped to OPC UA / IEC 104 / IEC 61850 / QARTOD; each threshold justified |

## Stage 4. Compare Two Architecture Options

| Requirement of the assignment | Our project | Where | |
|---|---|---|---|
| Two feasible ways to structure the module | A: counter inside the receiver's store step, with its own state file. B: separate read-only module (read → analyze → report) | `docs/adr/ADR-001-…md` | ✓ |
| Components and responsibilities of each | in the table and in ADR-001 | ADR-001 | ✓ |
| Compare using criteria derived from the requirements | criteria come from NFR-4, NFR-1, FR-2 and NFR-2 | table below | ✓ |
| Justify the choice for our project | B: on a diode, records lost by a receiver fault cannot be resent, so the verified path must not change; a report that cannot be reproduced cannot be checked | ADR-001 “Decision” | ✓ |
| ADR: problem, both options, criteria, choice, consequences | all five parts | ADR-001 | ✓ |
| A benefit and an accepted limitation | benefit: a fault in C7 cannot change verdicts or records. Limitation: the database is read again for each report; no instant alarm | ADR-001 “Consequences” | ✓ |

| Criterion (from requirement) | Option A. Counter in the store step | Option B. Separate read-only module |
|---|---|---|
| PA1 path unchanged (NFR-4) | changes the verified path; a fault can stop the receiver | no change; database opened read-only |
| Same data → same report (NFR-1) | the second state file can disagree with the database after a crash | the report is a pure function of the data |
| Receiver restart | state must be saved, loaded, rebuilt | nothing to restore |
| Checking the rules (FR-1…FR-9) | needs signed frames and a database | small lists of numbers |
| Cost per report (NFR-2) | constant | grows with the number of records (about 3 ms for the demo) |
| Instant alarm when a gap becomes LOST | possible | not available |

**When A would be better:** if old records were deleted, if the database grew too large to read per report, or if a real-time alarm were required.

**Verdict policy and thresholds (ADR-002).** Every threshold has a written reason and an analogue in practice (suspect range ≈ OPC UA EURange and QARTOD suspect span; stale ≈ IEC 104 NT, OPC UA Uncertain_LastUsableValue). One deliberate deviation: a silent source is POOR, stricter than OPC UA, because over a diode without a heartbeat silence cannot be told from a cut link. Our codes are mapped to OPC UA, IEC 60870-5-104, IEC 61850, QARTOD and ISO/IEC 25012 in `docs/quality_mapping.md`.

**Extension to data quality (ADR-001 addendum).** After the preliminary review the module grew from gap accounting to data quality analysis. Option B takes this without new risk: the receive time and the values are already in the database, the reader takes them in the same read-only snapshot, and a new pure function builds freshness, plausibility and the verdict on top of the gap report. Option A would now need to keep the last value, the reference value and the run length of every parameter in a second state file.

## Stage 5. Architecture Diagram and Threat Model

| Requirement of the assignment | Our project | Where | |
|---|---|---|---|
| Sources of input data and recipients of output | sender → channel → receiver → database → C7 → operator | Fig. 1 | ✓ |
| Components and responsibilities | each box states what it does | Fig. 1 | ✓ |
| Direction of data flows | arrows labelled with the data | Fig. 1 | ✓ |
| Trust boundaries | TB1: channel → receiver (raw bytes). TB2: operator network → report (queries) | Fig. 1 | ✓ |
| For each threat: component, consequence, control, how the control is verified | T1–T13 | `docs/threat_model.md`; table below | ✓ |
| Control to evaluate in PA5 | T1: only authenticated identifiers enter gap accounting | threat model | ✓ |

<figure class="figschem">
<img src="../img/fig_schematic.svg" alt="Architecture">
<figcaption>Fig. 1. Architecture of C7 Data Quality Analysis within the receiver. Detailed version: <code>docs/img/fig_architecture.svg</code>.</figcaption>
</figure>

| Threat | Component | Consequence | Control | How the control is verified |
|---|---|---|---|---|
| T1 Forged frame with seq 2^64 − 1 | 1. Read | false gap of 2^64, false alarm | only verified records and TOO_OLD rows of the verified source are read | forged frame → quarantined, no gap; the check fails if the filter is removed |
| T2 Flood of gaps, one huge gap | 2. Analyze, 3. Report | memory or CPU exhausted | ranges, never single numbers; `max_gaps` ≤ 1 000 | AC-08, AC-09 |
| T3 Malformed query | 3. Report | huge response, crash | strict parsing; 400/404/405 | AC-12 |
| T4 Report path writes to the database | 1. Read | records lost that cannot be resent | read-only connection | DELETE fails; DB hash unchanged (AC-14) |
| T5 Damaged database rows | 2. Analyze | wrong report or crash | every row validated | AC-11; damaged DB → 500 |
| T6 Old frames replayed to “fill” gaps | Receiver, 2. Analyze | loss hidden | window rejects TOO_OLD; gap stays LOST | injected replay; AC-07 |
| T7 Report read by anyone on the network | Report server | plant and channel weaknesses revealed | binds to localhost by default | server address check |
| T8 Wrong W | 3. Report → 2. Analyze | wrong PENDING/LOST | W set explicitly and printed in every report | report shows the receiver's W |
| T9 Wrong limits table | 2. Analyze (quality) | real faults hidden or false alarms | limits validated and printed in every report | report shows the limits used |
| T10 Sender writes fresh-looking times | 2. Analyze (freshness) | a silent source looks alive | only the receiver's own receive time is used | sender time in the data is ignored |
| T11 Flood of bad values | 2. Analyze, 3. Report | huge response | at most `max_findings` findings, exact total | 2 000 bad values → 10 listed |
| T12 False sensor flag | 2. Analyze | wrong value trusted, or data hidden as “bad sensor” | a flag never switches checks off; BAD reported and counted in the verdict | value 900 flagged GOOD → OUT_OF_RANGE |
| T13 Rejected frames blamed on a claimed source | 1. Read, 3. Report | false picture of which source is attacked | rejected frames counted by reason only, never per source | demo: counts equal the run log, no per-source split |

## Stage 6. Verification Method

| Requirement of the assignment | Our project | Where | |
|---|---|---|---|
| Plan a check for every acceptance criterion of Week 3 | each criterion has a check and a prepared input file; mapping below | `examples/`; spec §6 | ✓ |
| Data and instructions to repeat the checks | commands, pinned versions, seeds | `README.md`; `requirements-lock.txt` | ✓ |
| Development Log: AI use, decisions, time | continued for PA2 | `docs/devlog.md` | ✓ |

**How each requirement is checked.**

| Requirement | Checked by | Kind of check |
|---|---|---|
| FR-1, FR-3, FR-4 | AC-01, AC-02, AC-04 | fixed input, exact output |
| FR-2 (pending vs lost) | AC-03 (boundary `H − W`), AC-05 | fixed input, exact output |
| FR-5, FR-6, FR-7, FR-8 | AC-06, AC-07, AC-08, AC-09 | boundary inputs |
| FR-9, FR-10 | AC-11, AC-10 (duplicates), AC-12 | invalid inputs, duplicate rows, HTTP status codes |
| FR-11…FR-13 | AC-15, AC-16, AC-17, AC-18 | fixed input, exact findings |
| FR-14 | AC-19 | each verdict level and reason |
| FR-15 | AC-21 | HTTP status codes, CLI |
| FR-16 | AC-23 | each flag, verdict levels, demo ground truth |
| FR-13 (step, stuck), FR-17, FR-18 | AC-24, AC-25, AC-26, AC-27 | fixed input, exact findings; run log |
| NFR-1, thresholds | AC-28, AC-29 | random inputs; documents checked by a test |
| NFR-1 | AC-10, AC-22 | same data in 5 orders → identical JSON |
| NFR-2, NFR-3 | AC-08, AC-09, AC-13, AC-20 | measured time, output size |
| NFR-4 | AC-14 | PA1 tests, export hash, database hash |
| Whole module | AC-13, AC-20 | ground truth: send log; faults injected by the demo |
| Threat controls | T1–T13 | one check per control (Stage 5) |

**Ground truth (AC-13).** The channel simulator is seeded, so the sender's log says exactly which records were sent. For every source and epoch, *sent − stored* (up to H) must equal *LOST ∪ PENDING* in the report, number by number. This is the strongest check because it does not depend on how the module itself computes gaps.

**Ground truth for quality (AC-20).** The demo can inject faults: a value far out of range (`--spike`), a frozen sensor (`--stuck`) and a source that stops sending (`--stop`). They are listed in the run log. The quality report must find exactly the injected faults that reached the database (the channel may lose some of them), and nothing on the clean demo.

## References

**Course reading used:** Hilburn and Towhidnejad, *Software Engineering Practice* (Stages 1–3); Richards and Ford, *Fundamentals of Software Architecture* (Stage 4); Shostack, *Threat Modeling* (Stage 5).
