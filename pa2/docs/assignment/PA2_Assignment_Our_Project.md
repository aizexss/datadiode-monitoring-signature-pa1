<header>
<p class="tp-course" style="text-align:left;margin-bottom:4px">AI-Assisted Software Development · Practical Assignment 2 · Aibar Ibragimov, SSE-2601M</p>
<h1 class="title">Duplicate Detection and Authenticity Verification of Telemetry at the Receiving Side of a One-Way Channel</h1>
<p class="subtitle">Practical Assignment 2, stage by stage, for our project: design part for preliminary review. Module C7 “Gap Accounting”: specification, architecture, threat model, verification method.</p>
<p class="date">Repository: <a href="https://github.com/aizexss/datadiode-monitoring-signature-pa1/tree/main/pa2">github.com/aizexss/datadiode-monitoring-signature-pa1/tree/main/pa2</a> · 26 December 2026</p>
</header>

How to read: the sections follow the stages of the assignment. Each stage starts with a table **Requirement of the assignment → Our project → Where (file in `pa2/`)**, followed by the content itself. ✓ = covered. The last section maps the work to the five assessment indicators.

| Report section (assignment §6) | Where it is in this document |
|---|---|
| 1. Project and module description: objective, module purpose, PA1 observation | Section 0; Stage 1 |
| 2. Specification and acceptance criteria: inputs/outputs, FR/NFR, AI clarification example, AC | Section 0; Stages 1–3 |
| 3. Architecture decision: two options, criteria, justification, consequences, diagram | Stage 4; Stage 5 (Fig. 1) |
| 4. Threat model: threats, affected components, consequences, security controls | Stage 5 |
| How the module will be verified | Stage 6 |

## 0. Objective and General Task

**Module.** The PA1 prototype receives signed telemetry from simulated plant components (`BOILER-01`, `TURBINE-01`) at the end of a one-way channel (data diode). It checks SHA-256 and the Ed25519 signature, removes replays with a window of W = 64, stores verified records in SQLite and serves them through a read-only API. **C7 Gap Accounting** reports, for each source and epoch, which sequence numbers never reached the receiver, whether each gap is still *pending* (the replay window can still accept the frame) or already *lost* (it never can), and the loss ratio.

| Requirement | Our project | |
|---|---|---|
| Module with identifiable **inputs** | identifiers `(source, epoch, seq)` of verified records; authentic TOO_OLD rejections; parameters W, `max_gaps`, `jump_alert` | ✓ |
| … identifiable **outputs** | JSON gap report: LOST/PENDING ranges, lost, pending, expected, loss ratio, `too_old_arrivals`, `missing_epochs` | ✓ |
| … and a **method of verification** | 14 acceptance criteria with exact expected values; comparison with the sender's send log (ground truth); one check per threat control (Stage 6) | ✓ |
| **Main question:** how do the requirements influence the architecture? | three requirements decide it: the verified receive path must not change (NFR-4), the same data must give the same report (NFR-1), and LOST must mean exactly “the replay window can no longer accept the frame” (FR-2). They lead to a read-only, separate module (Stage 4) | ✓ |
| … and which results show compliance? | AC-01…AC-14, above all AC-13: the reported gaps must equal the records the sender sent and the receiver does not hold | ✓ |

## Stage 1. Analyze the Prototype Test Results

| Requirement of the assignment | Our project | Where | |
|---|---|---|---|
| Select a PA1 result that helps define the requirements | PA1 demo run, seed 42, 1 500 records per source | `runs/seed42-n1500.json` | ✓ |
| Describe the input data | 2 sources × 1 500 records; channel: drop 5 %, corrupt 5 %, duplicate 10 %, reorder 10 % (up to 16 positions), forged 5 % | `docs/specification.md` §1 | ✓ |
| Describe the actual behaviour of the prototype | see the observation below | `results/observation.txt` | ✓ |
| Describe the decision that must be made | which data must be recovered by other means, and whether a gap is final or the frame can still arrive | spec §1 | ✓ |
| Module purpose, inputs, outputs | see Section 0 | spec §2 | ✓ |
| Functional requirements: operations, results, special cases | FR-1…FR-10 (table below) | spec §3 | ✓ |
| Verifiable non-functional requirements | NFR-1…NFR-4 (table below) | spec §4 | ✓ |
| **Deliverable:** observation + draft specification | draft before the AI review | `docs/spec_draft_v0.md` | ✓ |

**Observation.** 3 000 records were sent, 2 720 were stored (2 720 forwarded, 265 duplicates, 316 quarantined). 280 records never reached the database: 155 were dropped by the channel and 125 were corrupted. The prototype shows only counters; it does not say *which* records are missing. A data diode has no feedback and no retransmission, so only the receiver can tell the operator what is missing.

**Functional requirements (short form).**

| ID | Requirement |
|---|---|
| FR-1 | Per source and epoch, count from seq 0 to the highest received seq H; report missing numbers as ranges `[first, last]` |
| FR-2 | A missing seq is PENDING while `seq > H − W`; LOST when `seq ≤ H − W` or when it belongs to an older epoch |
| FR-3 | Per epoch and per source: lost, pending, expected = H + 1, loss ratio = lost / expected (6 decimals) |
| FR-4 | Numbers after H are unknown (tail loss): the report says so and does not count them |
| FR-5 | Epochs with no records at all are listed, not counted |
| FR-6 | Frames rejected as TOO_OLD are counted as `too_old_arrivals`; the gap stays LOST |
| FR-7 | A missing range longer than `jump_alert` (4 096) is marked suspicious |
| FR-8 | At most `max_gaps` ranges are listed; counts stay exact; truncation is flagged |
| FR-9 | Invalid input (seq outside 0…2^64−1, epoch outside 0…2^32−1, empty source, wrong type) is rejected with the row named |
| FR-10 | `GET /gaps` with optional `source` and `max_gaps`; clear errors (400, 404, 405) |

**Non-functional requirements.**

| ID | Requirement | How it is measured |
|---|---|---|
| NFR-1 | Same data → byte-identical report, whatever the row order | compare JSON of shuffled inputs |
| NFR-2 | Report in < 1 s for the demo database and for a 2^64 gap | measured time |
| NFR-3 | Output size bounded by `max_gaps` | count listed ranges |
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
| For each significant requirement: conditions of the check and expected result | 14 criteria, each with the requirements it checks, the input and an exact expected value | spec §6 | ✓ |
| Normal inputs | AC-01, AC-02, AC-05, AC-07, AC-13 | spec §6 | ✓ |
| Boundary inputs | AC-03 (exactly `H − W`), AC-04 (seq 0 missing), AC-06 (missing epochs), AC-08 (2^64 jump; 4 096 vs 4 097), AC-09 (2 000 gaps) | spec §6 | ✓ |
| Invalid inputs | AC-11 (bad rows, W = 0), AC-12 (bad queries, unknown source, POST, damaged database) | spec §6 | ✓ |
| Save the specification and the criteria | committed as the Week 3 version of the specification | `docs/specification.md` | ✓ |
| Prepared input data for the checks | one input file per criterion | `examples/` | ✓ |

| Criterion | Checks | Input (W = 64) | Expected result |
|---|---|---|---|
| AC-01 No loss | FR-1, 3, 4 | 0..9 | no gaps; expected 10; ratio 0.0; tail unknown |
| AC-02 Final gap | FR-1, 2, 3 | 0..4, 6..100 | `[5,5]` LOST; lost 1 of 101; ratio 0.009901 |
| AC-03 Pending vs lost | FR-2 | (a) 0..9, 11..74; (b) 0..9, 11..73 | (a) `[10,10]` LOST; (b) `[10,10]` PENDING |
| AC-04 First frames missing | FR-1 | 3..80 | `[0,2]` LOST |
| AC-05 Epoch change | FR-1, 2, 3 | e1: 0,1,2,5..9; e2: 0..9 | e1 `[3,4]` LOST; ratio 2/20 = 0.1 |
| AC-06 Missing epoch | FR-5 | e1 and e3 present | `missing_epochs` = [2] |
| AC-07 Arrived too late | FR-6 | 0..2, 4..80 + TOO_OLD for seq 3 | `[3,3]` LOST; `too_old_arrivals` 1 |
| AC-08 Huge jump | FR-2, 7, NFR-2 | 0 and 2^64 − 1 | one LOST and one PENDING range, suspicious; < 1 s |
| AC-09 Bounded output | FR-8, NFR-3 | 2 000 one-value gaps, `max_gaps` 100 | 100 ranges listed, truncated; 2 000 gaps in total = 1 968 LOST + 32 PENDING |
| AC-10 Reproducibility | NFR-1 | AC-05 rows in 5 orders + a duplicate | 5 identical reports |
| AC-11 Invalid input | FR-9 | seq −1, 2^64, epoch 2^32, empty source, seq "5"; W = 0 | error naming the row |
| AC-12 API | FR-10 | `GET /gaps` with good and bad queries, POST | 200 / 400 / 404 / 405 as specified |
| AC-13 Ground truth | FR-1, 2 | demo run, also with a sender restart | reported LOST ∪ PENDING = sent − stored |
| AC-14 PA1 unchanged | NFR-4 | PA1 tests, demo export, DB file | 193 pass; same SHA-256; DB unchanged |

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
| Cost per report (NFR-2) | constant | proportional to the number of records |
| Instant alarm when a gap becomes LOST | possible | not available |

**When A would be better:** if old records were deleted, if the database grew too large to read per report, or if a real-time alarm were required.

## Stage 5. Architecture Diagram and Threat Model

| Requirement of the assignment | Our project | Where | |
|---|---|---|---|
| Sources of input data and recipients of output | sender → channel → receiver → database → C7 → operator | Fig. 1 | ✓ |
| Components and responsibilities | each box states what it does | Fig. 1 | ✓ |
| Direction of data flows | arrows labelled with the data | Fig. 1 | ✓ |
| Trust boundaries | TB1: channel → receiver (raw bytes). TB2: operator network → report (queries) | Fig. 1 | ✓ |
| For each threat: component, consequence, control, how the control is verified | T1–T8 | `docs/threat_model.md`; table below | ✓ |
| Control to evaluate in PA5 | T1: only authenticated identifiers enter gap accounting | threat model | ✓ |

<figure class="figschem">
<img src="../img/fig_schematic.svg" alt="Architecture">
<figcaption>Fig. 1. Architecture of C7 Gap Accounting within the receiver. Detailed version: <code>docs/img/fig_architecture.svg</code>.</figcaption>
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
| FR-9, FR-10 | AC-11, AC-12 | invalid inputs, HTTP status codes |
| NFR-1 | AC-10 | same data in 5 orders → identical JSON |
| NFR-2, NFR-3 | AC-08, AC-09, AC-13 | measured time, output size |
| NFR-4 | AC-14 | PA1 tests, export hash, database hash |
| Whole module | AC-13 | ground truth: compare with the sender's send log |
| Threat controls | T1–T8 | one check per control (Stage 5) |

**Ground truth (AC-13).** The channel simulator is seeded, so the sender's log says exactly which records were sent. For every source and epoch, *sent − stored* (up to H) must equal *LOST ∪ PENDING* in the report, number by number. This is the strongest check because it does not depend on how the module itself computes gaps.

## Assessment Criteria

| Indicator | “Excellent (90–100)” requires | How our work meets it | Where |
|---|---|---|---|
| 1. Testability of requirements and acceptance criteria | unambiguous, testable requirements | each FR is a rule with a formula or exact output; ambiguities removed with the AI review; 14 criteria with exact expected values for normal, boundary and invalid input | Stages 1–3 |
| 2. Comparison and justification of architecture options | options compared with justified criteria | two feasible options; each criterion taken from a requirement; choice justified for a one-way channel; limitation and the case where A wins stated | Stage 4 |
| 3. Consistency between the diagram and the code | diagram elements map to code components in a working scenario | each box of Fig. 1 is one component with one responsibility and one place in the data flow; working scenario traced along the arrows: frame → TB1 → receiver → database → read → analyze → report → TB2 → operator | Fig. 1 |
| 4. Links between threats, components and controls | each threat linked to a component and a control | T1–T8: component, consequence, control and how the control is verified; PA5 control chosen | Stage 5 |
| 5. Verification results against the specification | results confirm the specification | every requirement mapped to at least one criterion with an exact expected value; independent ground truth from the send log | Stages 3, 6 |

**Course reading used:** Hilburn and Towhidnejad, *Software Engineering Practice* (Stages 1–3); Richards and Ford, *Fundamentals of Software Architecture* (Stage 4); Shostack, *Threat Modeling* (Stage 5).
