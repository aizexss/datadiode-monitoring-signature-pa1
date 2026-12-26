<header>
<p class="tp-course" style="text-align:left;margin-bottom:4px">AI-Assisted Software Development · Practical Assignment 2 · Aibar Ibragimov, SSE-2601M</p>
<h1 class="title">Duplicate Detection and Authenticity Verification of Telemetry at the Receiving Side of a One-Way Channel</h1>
<p class="subtitle">Practical Assignment 2 applied to the project: module C7 “Gap Accounting”. Specification-Driven Software Development: Architecture Design, Threat Modeling, and Implementation of the Research Module</p>
<p class="date">Repository: <a href="https://github.com/aizexss/datadiode-monitoring-signature-pa1/tree/main/pa2">github.com/aizexss/datadiode-monitoring-signature-pa1/tree/main/pa2</a> · 26 December 2026</p>
</header>

This document follows the structure of the assignment. Under each heading, **Assignment** repeats the task in short, and **Our project** states what belongs to our project and what was done, with the file where it is kept (paths relative to `pa2/`). The full report is `docs/report/PA2_Report.pdf`.

## 1. Objective

**Assignment.** Develop a research module from a specification and demonstrate that its behaviour meets the stated requirements, using the prototype results of Practical Assignment 1.

**Our project.** The PA1 prototype is a receiver for signed telemetry (simulated plant components `BOILER-01`, `TURBINE-01`) at the end of a one-way channel (data diode): verification (SHA-256, Ed25519), replay window (W = 64), SQLite storage, read-only API. The PA2 module is **C7 Gap Accounting**: per source and epoch it reports which sequence numbers never reached the receiver, whether each gap is still *pending* (the replay window can still accept the frame) or *lost* (it never can), and the loss ratio.

## 2. General Task Description

**Assignment.** Continue the PA1 project; select one module with identifiable inputs, outputs and a verification method; specify, justify, implement and verify it. Main question: *How do the requirements of a research module influence its architecture, and what verification results demonstrate that the implementation meets those requirements?*

**Our project.**

| | C7 Gap Accounting |
|---|---|
| Inputs | identifiers `(source, epoch, seq)` of stored (verified, accepted) records; authentic frames rejected as TOO_OLD; parameters W, `max_gaps`, `jump_alert` |
| Outputs | JSON gap report: ranges with state LOST / PENDING, lost, pending, expected, loss ratio, `too_old_arrivals`, `missing_epochs` (`GET /gaps`, `python -m owtel.gap_report`, `run_demo --gaps`) |
| Verification | 14 acceptance criteria, comparison with the sender's send log on the seeded demo, threat-control tests |
| Question resolved in the specification | When is a missing frame *lost* and when only *late*? |
| Answer to the main question | The rule “LOST exactly when the replay window can no longer accept the frame” ties C7 to the receiver's stored state; together with “the PA1 receive path must not change” and “same snapshot → same report” it led to a read-only reader + pure analyzer (option B). AC-13 (report = send-log truth) and AC-01…AC-14 (14/14 PASS) show that the implementation meets the specification. |

## 3. Assignment Procedure

### Week 3. Module Specification and Initial Implementation

#### Stage 1. Analyze the Prototype Test Results

**Assignment.** Select a PA1 result that helps define the module requirements; describe the input data, the prototype's actual behaviour and the decision to be made; describe purpose, inputs and outputs; define functional and non-functional requirements.

**Our project.**

- *Input data:* PA1 demo `python -m owtel.run_demo --seed 42 --n 1500`: 2 sources × 1 500 records; channel drop 5 %, corrupt 5 %, dup 10 %, reorder 10 % (depth 16), forge 5 %.
- *Actual behaviour:* 3 000 frames sent, 2 720 records stored (FORWARD 2 720, DUPLICATE 265, QUARANTINE 316). `GET /stats` shows only counts. Comparing the send log with the database (`results/observation.py` → `results/observation.txt`) shows **280 missing records**: 155 dropped by the channel, 125 corrupted with no clean copy; BOILER-01 misses 138 (the first is seq 0), TURBINE-01 misses 142.
- *Decision to be made:* a diode has no retransmission and no feedback, so only the receiver can tell the operator which records to recover by other means and whether a gap is final.
- *Requirements:* draft before clarification in `docs/spec_draft_v0.md`; clarified FR-1…FR-10 and NFR-1…NFR-4 in `docs/specification.md` §3–4 (e.g. NFR-1: same database snapshot → byte-identical report; NFR-4: PA1 receive path unchanged, demo export SHA-256 `19b35d6b…665f6`).

**Stage deliverable:** `results/observation.txt`, `docs/spec_draft_v0.md` (commit `d146080`).

#### Stage 2. Clarify the Requirements with an AI Assistant

**Assignment.** Give an AI assistant the module description and draft requirements; ask it to find statements with different interpretations; examine concrete examples; decide the behaviour; include at least one clarification example.

**Our project.** Claude Sonnet 5.5 (fresh agent, no project context) received `ai_logs/pa2/clarification_prompt.md` and returned 8 ambiguities and 14 questions (`clarification_response.md`, verbatim). Decisions: `ai_logs/pa2/decisions.md`.

| Original statement | Question identified during review | Clarified requirement |
|---|---|---|
| “Late frames must not be reported as lost” | For received `0, 1, 3..40` seq 2 is 38 behind the top: *lost* if “late” means more than 16 behind (reorder bound), *pending* if it means the window (64) can still accept it | FR-2: PENDING while `seq > H − W`; LOST when `seq ≤ H − W` or in an older epoch. For this input: seq 2 PENDING, lost 0 |
| “The module reports the missing sequence numbers” | For `3, 4, 5`: counting from 0 gives 3 missing, from the first stored 0; for `0, 1000000` a flat list has 999 999 entries | FR-1: count from seq 0 in each epoch, report ranges; FR-4: tail after H is unknown; FR-8: at most `max_gaps` ranges, exact counts |
| “The module handles the new epoch correctly” | For `e0: 0,1,2,5..9; e1: 0..9` per-epoch accounting gives 2 lost, merging by seq gives 0 | Per-epoch accounting; all gaps of an older epoch are LOST; absent epochs listed, not counted (FR-5) |

**Stage deliverable:** prompt, verbatim answer, decisions; clarified specification (commit `9bb29be`).

#### Stage 3. Define Acceptance Criteria and Begin Implementation

**Assignment.** For each significant requirement specify the check conditions and the expected result, with normal, boundary and invalid inputs; save the specification; begin implementation with the main scenario.

**Our project.** AC-01…AC-14 in `docs/specification.md` §6 (committed in `9bb29be`, before any code). Examples (W = 64):

| Criterion | Input or condition | Expected result |
|---|---|---|
| AC-02 Final gap (normal) | records 0..4, 6..100 | `[5,5]` LOST; lost 1, expected 101, loss ratio 0.009901 |
| AC-03 Pending vs lost (boundary) | (a) 0..9, 11..74; (b) 0..9, 11..73 | (a) `[10,10]` LOST; (b) `[10,10]` PENDING |
| AC-05 Epoch change (normal) | epoch 1: 0,1,2,5..9; epoch 2: 0..9 | epoch 1 `[3,4]` LOST; source lost 2 of 20, ratio 0.1 |
| AC-08 Huge jump (boundary) | records 0 and 2^64 − 1 | `[1, 2^64−65]` LOST + `[2^64−64, 2^64−2]` PENDING, both suspicious; < 1 s |
| AC-10 Reproducibility | same rows in 5 random orders + a duplicate | 5 byte-identical reports |
| AC-11 Invalid input | seq −1, seq 2^64, epoch 2^32, empty source, seq as text; W = 0 | `GapInputError` naming the row; `ValueError` |
| AC-13 Ground truth (system) | demo seed 42, also with BOILER-01 restart before record 750 | reported LOST ∪ PENDING = sent − stored (seq ≤ H), per source and epoch |
| AC-14 PA1 unchanged | PA1 tests, demo, DB file before/after | 193 pass; export hash unchanged; DB file unchanged |

Initial implementation: `src/owtel/gap_analyzer.py`, main scenario (one source, ranges, LOST/PENDING, ratio), checks AC-01…AC-04 (commit `764e5d6`). Prepared input data: `examples/` (files for AC-01…AC-11).

**Week 3 deliverables:** specification, acceptance criteria, clarification example, initial implementation.

### Week 4. Architecture, Threat Model, and Module Completion

#### Stage 4. Compare Two Architecture Options

**Assignment.** Propose two feasible structures, compare them with criteria derived from the requirements, implement the selected one, document the decision in an ADR with a benefit and an accepted limitation.

**Our project.** `docs/adr/ADR-001-gap-accounting-architecture.md` (commit `9ae7cd1`).

| Criterion | Option A. Tracker inside `Store.apply()` | Option B. Read-only GapReader + pure GapAnalyzer + `/gaps` route |
|---|---|---|
| NFR-4: PA1 receive path unchanged | changes the verified receive path; a tracker fault can stop the receiver | no change; SQLite `mode=ro` |
| NFR-1: same snapshot → same report | second state file can disagree with the DB after a crash | pure function of the snapshot |
| Restart of the receiver | needs save/load/rebuild | nothing to restore |
| Verification of rules | persistence and integration need signed frames and a DB | small in-memory lists |
| Cost per report | O(1) | O(N log N), about 3 ms for 2 720 records |
| Push alert when a gap becomes LOST | possible | not available |

**Decision: option B** (NFR-4 and NFR-1 weighted highest). Benefit: a defect in C7 cannot change verdicts or records. Accepted limitation: rescan per report, no push alerts. Option A would be preferable with record retention, very large databases or a real-time alarm requirement.

#### Stage 5. Create an Architecture Diagram and Threat Model

**Assignment.** Diagram with data sources and recipients, components and responsibilities, labelled data flows and trust boundaries; for each threat: affected component, consequence, security control and its verification; one control is used in PA5.

**Our project.** Diagram `docs/img/fig_architecture.svg` (mapping to code in `docs/architecture.md`): Sender (C1) → one-way channel (C2) → **TB1** → C3 Verifier → C4 Store + C6 window → SQLite → C7a GapReader → C7b GapAnalyzer → C7c `/gaps` → **TB2** → Operator; plus the local CLI. Threat model `docs/threat_model.md`, T1–T8, for example:

| Threat | Affected component | Possible consequence | Security control and verification |
|---|---|---|---|
| T1 Forged frame with seq 2^64 − 1 | C7a GapReader (input) | false gap of ~2^64, false LOST alarm | only stored (verified) records and TOO_OLD entries with the verified label are read; tests: forged frame quarantined, no gap; unverified TOO_OLD rows ignored |
| T4 Report path writes to the DB | C7a | records lost that a diode cannot resend | SQLite `mode=ro`; test: DELETE fails; DB file hash unchanged |
| T6 Replay of an old-epoch frame to “fill” a gap | C6, C7b | loss hidden | C6 rejects TOO_OLD, C7b keeps the gap LOST; test with an injected replay |
| T8 Wrong W | C7c → C7b | wrong PENDING/LOST states | W set explicitly (`gap_window`) and echoed in every report |

**Control kept for PA5:** T1, “only authenticated identifiers enter gap accounting”.

#### Stage 6. Complete the Implementation and Verify the Module

**Assignment.** Complete the module; run the Week 3 checks recording input, expected, actual and status; give data and instructions to repeat; describe defects, corrections and repeated checks; keep original wording of changed requirements; continue the Development Log.

**Our project.**

- Implementation: `src/owtel/gap_reader.py`, `gap_analyzer.py`, `api.py` (`_gaps`), `gap_report.py`, `run_demo.py --restart/--gaps` (commits `aba48d3`, `0fe2845`).
- Verification: `python results/verify_ac.py` → `results/ac_results.md` (input, expected, actual, status): **14/14 PASS**; full test suite **265 passed** (193 PA1 + 72 PA2). AC-13: plain run BOILER-01 138 = 138, TURBINE-01 142 = 142; restart run BOILER-01 68 = 68 (epoch 1) and 71 = 71 (epoch 2).
- Defects (`results/defects.md`): **D1** found by AC-08: a range crossing `H − W` was classified by its last value (lost 0 instead of 2^64 − 65), fixed by `_split()`. **D2** found in the review: the `suspicious` flag was set per part after the split, fixed to the whole missing range.
- Changed requirements with original wording: `docs/specification.md` §8 (FR-5, FR-7, FR-8, FR-10, AC-06, AC-08, AC-12, AC-13).
- Development Log: `docs/devlog.md`, rows 15–25.
- Repeat: commands in `README.md`.

**Week 4 deliverables:** working module, ADR, diagram, threat model, verification results, updated Development Log.

## 4. Assignment Schedule

| Week | Main activities | Our deliverables |
|---|---|---|
| 3 | prototype analysis, scope, AI clarification, acceptance criteria, start of implementation | observation, draft v0, prompt + answer + decisions, specification with AC-01…AC-14, analyzer main scenario (`d146080`, `9bb29be`, `764e5d6`) |
| 4 | architecture options, ADR, diagram and threat model, completion and verification | ADR-001, diagram + mapping, threat model T1–T8, complete C7, 14/14 PASS, defects D1/D2, report, defence script |

## 5. Report Requirements

| No. | Section | Where in `docs/report/PA2_Report.pdf` |
|---|---|---|
| 1 | Project and Module Description | §1: objective, module purpose, 280 missing records from PA1 |
| 2 | Specification and Acceptance Criteria | §2: inputs/outputs, FR/NFR, AI clarification (§2.1), AC (§2.2) |
| 3 | Architecture Decision | §3: options A/B, criteria, choice, consequences, Fig. 1 |
| 4 | Threat Model | §4: T1–T8 with component, consequence, control, verification |
| 5 | Implementation and Verification | §5: diagram → code, verification table, D1/D2, AI use |
| 6 | Conclusions | §6: requirements met, influence on the architecture, limitations |

## 6. Submission Requirements

| Required | Our file |
|---|---|
| Report in PDF | `docs/report/PA2_Report.pdf` |
| Git repository: source code, tests or reproducible checks, example input data | `src/owtel/`, `tests/pa2/`, `results/verify_ac.py`, `examples/`, `runs/` |
| Specification, ADR, diagram, threat model, verification results | `docs/specification.md`, `docs/adr/`, `docs/img/fig_architecture.svg`, `docs/threat_model.md`, `results/ac_results.md` |
| Significant AI prompts with decisions | `ai_logs/pa2/` |
| Updated Development Log | `docs/devlog.md` (rows 15–25) |
| README with versions, configuration and commands | `README.md`, `requirements-lock.txt` |

## 7. Assessment Criteria

| Indicator | How our project addresses it |
|---|---|
| 1. Testability of requirements and acceptance criteria | FR-1…FR-10 with exact rules (H − W, ratios, limits); AC-01…AC-14 with normal, boundary and invalid inputs and concrete expected values |
| 2. Comparison and justification of architecture options | ADR-001: two feasible options, six criteria from NFR-1/NFR-4/NFR-2, weighted decision, benefit, limitation, when option A wins |
| 3. Consistency between diagram and code | every diagram element has a file and function in `docs/architecture.md` / report §5.1 |
| 4. Links between threats, components and controls | T1–T8, each with component, consequence, control and a dedicated test |
| 5. Verification results against the specification | `results/ac_results.md` 14/14 PASS; send-log comparison (AC-13); defects D1, D2 with repeated checks |

## 8. Individual Defense

**Our working scenario:** `python -m owtel.run_demo --seed 42 --n 1500 --db runs/restart.db --restart BOILER-01:750 --gaps` (script: `docs/report/PA2_Defence_Script.pdf`).

1. Prototype result: 280 missing records that the PA1 receiver did not show.
2. Requirement before/after AI clarification: “late frames must not be reported as lost” → PENDING while `seq > H − W`; AC-03 shows how one value of H changes the result.
3. Options A and B; B chosen because of NFR-4 and NFR-1.
4. Data from input to output on the diagram and in code; threat T1 and its tests.
5. Live run on prepared data (`python -m owtel.gap_report --input examples/ac03_boundary_pending.json`) compared with AC-03, then the demo run and `results/verify_ac.py`; limitations.

## 9. Review Questions (answers for our project)

1. *How did the prototype results define the requirements?* 280 records were missing without any signal, BOILER-01 lost seq 0, and frames were reordered by up to 16 positions. This gave FR-1 (count from 0), FR-2 (pending/lost) and AC-13 (comparison with the send log).
2. *Requirement vs acceptance criterion?* FR-2 states the rule (`seq ≤ H − W` → LOST); AC-03 fixes the input 0..9, 11..74 and the observable result `[10,10]` LOST.
3. *Which example exposed an ambiguity?* Received `0, 1, 3..40`: seq 2 is lost under the reorder-bound reading and pending under the window reading.
4. *When would the other option be preferable?* With record retention, a database too large for a rescan per request, or a real-time alarm requirement.
5. *Where is a trust boundary, what crosses it?* TB1: raw frame bytes from the channel into C3; TB2: HTTP query strings into `/gaps`.
6. *How do you verify a control works?* T1: a frame with seq 2^64 − 1 signed by an attacker key is quarantined and the report shows no gap; a TOO_OLD row with an unverified label is ignored, and the test fails if the filter is removed.
7. *Which results show compliance, which limitations remain?* 14/14 AC PASS, exact match with the send log, PA1 unchanged. Limits: tail loss and lost epochs are only signalled; no API authentication; software channel with synthetic data.

## 10. Academic Integrity and Use of AI

**Our project.** Tools and models: Claude Sonnet 5.5 for the requirement review (Stage 2) and Claude Opus 5.5 for the specification text, code, tests and documents, at the author's request. Prompts are kept in `ai_logs/pa2/`; the suggestions that influenced decisions are listed in `decisions.md`. Actual run results are in `results/`; times and the role of each tool are in `docs/devlog.md` (rows 15–25). Reused components: the PA1 code (`week2/`). Data are synthetic, so no confidential research data was given to an AI assistant.

## 11. Recommended Reading

- [2] Hilburn, T. B., and Towhidnejad, M. *Software Engineering Practice: A Case Study Approach.* CRC Press, 2021. Used for Week 3: requirements and specifications.
- [3] Richards, M., and Ford, N. *Fundamentals of Software Architecture: An Engineering Approach.* O'Reilly, 2020. Used for Week 4: ADR-001.
- [6] Shostack, A. *Threat Modeling: Designing for Security.* Wiley, 2014. Used for Week 4: trust boundaries TB1/TB2 and threats T1–T8.
