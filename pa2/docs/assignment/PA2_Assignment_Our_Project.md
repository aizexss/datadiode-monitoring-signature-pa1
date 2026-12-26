<header>
<p class="tp-course" style="text-align:left;margin-bottom:4px">AI-Assisted Software Development · Practical Assignment 2 · Aibar Ibragimov, SSE-2601M</p>
<h1 class="title">Duplicate Detection and Authenticity Verification of Telemetry at the Receiving Side of a One-Way Channel</h1>
<p class="subtitle">Practical Assignment 2, requirement by requirement, for our project. Module C7 “Gap Accounting”.</p>
<p class="date">Repository: <a href="https://github.com/aizexss/datadiode-monitoring-signature-pa1/tree/main/pa2">github.com/aizexss/datadiode-monitoring-signature-pa1/tree/main/pa2</a> · 26 December 2026 · full report: <code>docs/report/PA2_Report.pdf</code></p>
</header>

How to read: the document follows the assignment. Every requirement of the assignment is one row: **Requirement** (the assignment's wording, shortened), **Our project** (what was done), **Evidence** (file or commit in `pa2/`, or the report section). ✓ = met. Section 7 maps our work to the five assessment indicators and the “Excellent (90–100)” description.

**Project in one paragraph.** The PA1 prototype receives signed telemetry of simulated plant components (`BOILER-01`, `TURBINE-01`) at the end of a one-way channel (data diode): it verifies SHA-256 and Ed25519, removes replays with a window of W = 64, stores records in SQLite and serves them through a read-only API. The PA2 module **C7 Gap Accounting** reports, per source and epoch, which sequence numbers never reached the receiver, whether each gap is still *pending* (the replay window can still accept the frame) or *lost* (it never can), and the loss ratio.

## 1. Objective and General Task

| # | Requirement | Our project | Evidence | |
|---|---|---|---|---|
| 1.1 | Continue the PA1 project | `pa2/` starts as a copy of the final PA1 code (`week2/`); PA1 behaviour kept unchanged | commit `3edc171`; AC-14 | ✓ |
| 1.2 | One module with identifiable inputs | identifiers `(source, epoch, seq)` of stored records; authentic TOO_OLD rejections; W, `max_gaps`, `jump_alert` | `docs/specification.md` §2 | ✓ |
| 1.3 | … identifiable outputs | JSON gap report: LOST/PENDING ranges, lost, pending, expected, loss ratio, `too_old_arrivals`, `missing_epochs` | spec FR-8; `GET /gaps`; `python -m owtel.gap_report` | ✓ |
| 1.4 | … and a method of verification | 14 acceptance criteria; comparison with the sender's send log; threat-control tests | `results/verify_ac.py`, `tests/pa2/` | ✓ |
| 1.5 | Answer the main question: how requirements influence the architecture, and which results show compliance | the rule “LOST exactly when the replay window can no longer accept the frame”, “PA1 path unchanged” (NFR-4) and “same snapshot → same report” (NFR-1) led to option B; AC-01…AC-14 14/14 PASS and AC-13 (exact match with the send log) show compliance | ADR-001; report §6 | ✓ |

## 2. Week 3. Specification and Initial Implementation

### Stage 1. Analyze the Prototype Test Results

| # | Requirement | Our project | Evidence | |
|---|---|---|---|---|
| S1.1 | Select a PA1 result that helps define the requirements | PA1 demo run, seed 42, n 1 500 | `week2/runs/seed42-n1500.json` (repo root); `pa2/runs/seed42-n1500.json` | ✓ |
| S1.2 | Describe the input data | 2 sources × 1 500 records; channel drop 5 %, corrupt 5 %, dup 10 %, reorder 10 % (depth 16), forge 5 % | `docs/specification.md` §1 | ✓ |
| S1.3 | Describe the prototype's actual behaviour | 3 000 sent, 2 720 stored (FORWARD 2 720, DUPLICATE 265, QUARANTINE 316); `/stats` shows only counts; 280 records missing without any signal (155 dropped, 125 corrupted; BOILER-01 138, first is seq 0; TURBINE-01 142) | `results/observation.py` → `results/observation.txt` | ✓ |
| S1.4 | Describe the decision that must be made | a diode has no retransmission and no feedback: only the receiver can tell which records to recover elsewhere and whether a gap is final | spec §1 | ✓ |
| S1.5 | Describe module purpose, inputs, outputs | see 1.2–1.3 | spec §2 | ✓ |
| S1.6 | Functional requirements: operations, results, special cases | FR-1…FR-10; special cases: first frames missing (FR-1), epoch change (FR-2), tail loss (FR-4), missing epochs (FR-5), TOO_OLD (FR-6), huge jump (FR-7), invalid rows (FR-9) | spec §3 | ✓ |
| S1.7 | Verifiable non-functional requirements (e.g. conditions for reproducibility) | NFR-1 same snapshot → byte-identical report, any row order; NFR-2 < 1 s on the demo DB and for a 2^64 gap; NFR-3 ≤ `max_gaps` ranges; NFR-4 PA1 unchanged (193 tests, export SHA-256 `19b35d6b…`, DB file unchanged) | spec §4 | ✓ |
| | **Deliverable:** observation + draft specification | | `docs/spec_draft_v0.md`, commit `d146080` | ✓ |

### Stage 2. Clarify the Requirements with an AI Assistant

| # | Requirement | Our project | Evidence | |
|---|---|---|---|---|
| S2.1 | Give an AI assistant the module description and draft requirements | Claude Sonnet 5.5, fresh agent without project context | `ai_logs/pa2/clarification_prompt.md` | ✓ |
| S2.2 | Ask it to identify statements with different interpretations | answer: 8 ambiguities (A1–A8), 3 NFR issues, 14 questions; saved verbatim | `ai_logs/pa2/clarification_response.md` | ✓ |
| S2.3 | Examine concrete examples for significant ambiguities | e.g. received `0, 1, 3..40`; `3, 4, 5`; `e0: 0,1,2,5..9; e1: 0..9` (table below) | response A1, A3, A4 | ✓ |
| S2.4 | Decide how the module behaves in our project | all 14 questions decided, each linked to an FR/NFR and an AC | `ai_logs/pa2/decisions.md` | ✓ |
| S2.5 | Include at least one clarification example in the specification | three examples | spec §5; report §2.1 | ✓ |
| | **Deliverable:** clarified requirements + example of how the AI discussion informed a decision | | spec §3–5, commit `9bb29be` | ✓ |

| Original statement | Question identified during review | Clarified requirement |
|---|---|---|
| “Late frames must not be reported as lost” | received `0, 1, 3..40`: seq 2 is *lost* if “late” means more than 16 behind the top (reorder bound), *pending* if it means the window (64) can still accept it | FR-2: PENDING while `seq > H − W`; LOST when `seq ≤ H − W` or in an older epoch. Here: seq 2 PENDING, lost 0 |
| “The module reports the missing sequence numbers” | `3, 4, 5`: 3 missing if counted from 0, none if counted from the first stored; `0, 1000000`: a flat list has 999 999 entries | FR-1 count from seq 0, ranges; FR-4 tail after H unknown; FR-8 at most `max_gaps` ranges, exact counts |
| “The module handles the new epoch correctly” | `e0: 0,1,2,5..9; e1: 0..9`: 2 lost per epoch, 0 if merged by seq | per-epoch accounting; gaps of older epochs are LOST; absent epochs listed, not counted (FR-5) |

### Stage 3. Define Acceptance Criteria and Begin Implementation

| # | Requirement | Our project | Evidence | |
|---|---|---|---|---|
| S3.1 | For each significant requirement: conditions of the check and expected result | AC-01…AC-14, each with requirement IDs, input and an exact expected value | spec §6 | ✓ |
| S3.2 | Normal inputs | AC-01, AC-02, AC-05, AC-07, AC-13 | spec §6 | ✓ |
| S3.3 | Boundary inputs | AC-03 (`H − W` exactly), AC-04 (seq 0 missing), AC-06 (missing epochs, 2^32 bound), AC-08 (2^64 jump, `jump_alert` 4 096/4 097), AC-09 (2 000 gaps) | spec §6 | ✓ |
| S3.4 | Invalid inputs | AC-11 (seq −1, 2^64, epoch 2^32, empty source, seq as text, W = 0), AC-12 (bad `max_gaps`, unknown source, POST, tampered DB) | spec §6 | ✓ |
| S3.5 | Save the specification and its acceptance criteria (before implementation) | committed before any C7 code | commit `9bb29be` (code starts at `764e5d6`) | ✓ |
| S3.6 | Begin implementation: prepare the input data | prepared input files for AC-01…AC-11 | `examples/` | ✓ |
| S3.7 | … and complete the main scenario | one source, ranges, LOST/PENDING, ratio; AC-01…AC-04 pass | `src/owtel/gap_analyzer.py`, commit `764e5d6` | ✓ |
| | **Week 3 deliverables:** specification, AC, clarification example, initial implementation | | as above | ✓ |

| Criterion | Input or condition (W = 64) | Expected result |
|---|---|---|
| AC-02 Final gap (normal) | records 0..4, 6..100 | `[5,5]` LOST; lost 1, expected 101, ratio 0.009901 |
| AC-03 Pending vs lost (boundary) | (a) 0..9, 11..74; (b) 0..9, 11..73 | (a) `[10,10]` LOST; (b) `[10,10]` PENDING |
| AC-05 Epoch change (normal) | epoch 1: 0,1,2,5..9; epoch 2: 0..9 | epoch 1 `[3,4]` LOST; lost 2 of 20, ratio 0.1 |
| AC-08 Huge jump (boundary) | records 0 and 2^64 − 1 | `[1, 2^64−65]` LOST + `[2^64−64, 2^64−2]` PENDING, both suspicious; < 1 s |
| AC-11 Invalid input | seq −1 / 2^64, epoch 2^32, empty source, seq as text; W = 0 | `GapInputError` naming the row; `ValueError` |
| AC-13 Ground truth (system) | demo seed 42, also with a BOILER-01 restart | reported LOST ∪ PENDING = sent − stored (seq ≤ H); report < 1 s |

## 3. Week 4. Architecture, Threat Model, Completion

### Stage 4. Compare Two Architecture Options

| # | Requirement | Our project | Evidence | |
|---|---|---|---|---|
| S4.1 | Two feasible ways to structure the same module | A: tracker inside `Store.apply()` with its own state file; B: read-only GapReader + pure GapAnalyzer + `/gaps` route | ADR-001 “Options” | ✓ |
| S4.2 | Components and responsibilities in each option | listed per option | ADR-001 “Options” | ✓ |
| S4.3 | Compare with criteria derived from the requirements | NFR-4, NFR-1, restart, verification of rules (AC-01…AC-11), cost (NFR-2), push alerts, effort | ADR-001 table; table below | ✓ |
| S4.4 | Justify the choice in relation to the project | NFR-4 and NFR-1 weighted highest: the verified receive path must not change; a non-reproducible report cannot be checked | ADR-001 “Decision” | ✓ |
| S4.5 | Implement the selected option | B: `gap_reader.py`, `gap_analyzer.py`, `api.py` `_gaps` | commit `aba48d3` | ✓ |
| S4.6 | ADR with problem, both options, criteria, selected option, consequences | all five parts | `docs/adr/ADR-001-gap-accounting-architecture.md` | ✓ |
| S4.7 | State a benefit and an accepted limitation | benefit: a C7 defect cannot change verdicts or records; limitation: rescan per report, no push alerts; A preferable with retention, very large DB, real-time alarms | ADR-001 “Consequences” | ✓ |

| Criterion | Option A. Tracker in `Store.apply()` | Option B. Reader + pure analyzer + route |
|---|---|---|
| NFR-4 PA1 path unchanged | changes the verified path; a tracker fault can stop the receiver | no change; SQLite `mode=ro` |
| NFR-1 same snapshot → same report | second state file can disagree with the DB after a crash | pure function of the snapshot |
| Receiver restart | needs save/load/rebuild | nothing to restore |
| Verifying the rules | persistence and integration need signed frames and a DB | small in-memory lists |
| Cost per report (NFR-2) | O(1) | O(N log N), about 3 ms for 2 720 records |
| Push alert when a gap becomes LOST | possible | not available |

### Stage 5. Architecture Diagram and Threat Model

| # | Requirement | Our project | Evidence | |
|---|---|---|---|---|
| S5.1 | Diagram: sources of input data and recipients of output | Sender (C1), channel (C2); Operator (HTTP) and Operator CLI | `docs/img/fig_architecture.svg`; report Fig. 1 | ✓ |
| S5.2 | Components and their responsibilities | C3, C4 + C6, SQLite, C7a GapReader, C7b GapAnalyzer, C7c `/gaps`; each box names its function in code | SVG; `docs/architecture.md` | ✓ |
| S5.3 | Direction of data flows with labels of the data | arrows labelled: signed frames, raw UDP bytes, Decision, FORWARD record, SELECT ids, Snapshot, report dict, W/max_gaps, GET query, JSON report | SVG | ✓ |
| S5.4 | Trust boundaries | TB1 channel → C3 (raw bytes), TB2 operator network → `/gaps` (HTTP queries) | SVG; `docs/threat_model.md` | ✓ |
| S5.5 | For each threat: affected component, consequence, security control | T1–T8, all columns filled | `docs/threat_model.md` | ✓ |
| S5.6 | … and how the control is verified | each threat has a dedicated test (T1 two) plus acceptance checks | `tests/pa2/test_gap_system.py` | ✓ |
| S5.7 | Threats related to actual data sources and components | forged frames from the channel, gap floods, query strings, DB access, tampered rows, replays, disclosure, wrong W | threat model | ✓ |
| S5.8 | Keep the threat model; one control for PA5 | kept in the repository; PA5 control: T1 “only authenticated identifiers enter gap accounting” | threat model, last line | ✓ |

| Threat | Component | Consequence | Control and verification |
|---|---|---|---|
| T1 Forged frame with seq 2^64 − 1 | C7a (input) | false gap of ~2^64, false LOST alarm | only stored (verified) records and TOO_OLD rows with the verified label are read; tests: forged frame quarantined, no gap; unverified TOO_OLD rows ignored (test fails if the filter is removed) |
| T4 Report path writes to the DB | C7a | records lost that a diode cannot resend | SQLite `mode=ro`; test: DELETE fails; DB file hash unchanged (AC-14) |
| T6 Old-epoch frame replayed to “fill” a gap | C6, C7b | loss hidden | C6 rejects TOO_OLD, C7b keeps the gap LOST; test with an injected replay |
| T8 Wrong W | C7c → C7b | wrong PENDING/LOST states | W set explicitly (`gap_window`) and echoed in every report; test |

### Stage 6. Complete the Implementation and Verify the Module

| # | Requirement | Our project | Evidence | |
|---|---|---|---|---|
| S6.1 | Complete the module according to the selected architecture | C7a, C7b, C7c, CLI, demo options | `src/owtel/gap_*.py`, `api.py`; commits `aba48d3`, `0fe2845` | ✓ |
| S6.2 | Run the checks of the Week 3 acceptance criteria | all 14 | `python results/verify_ac.py`: 14/14 PASS | ✓ |
| S6.3 | Record input, expected, actual result and status for each check | table with all four columns | `results/ac_results.md`, `ac_results.json`; report §5.2 | ✓ |
| S6.4 | Provide data and instructions to repeat the checks | commands, versions, seeds, prepared inputs | `README.md`, `requirements-lock.txt`, `examples/`; full suite 265 passed | ✓ |
| S6.5 | Defect: describe correction and repeated check | D1 (found by AC-08, fix `_split()`), D2 (found in review, `suspicious` per missing range); both re-checked | `results/defects.md`; report §5.3 | ✓ |
| S6.6 | Requirement only partly met: identify the differing case | none partly met; limits that cannot be measured are requirements themselves (FR-4 tail loss, FR-5 missing epochs) | spec §3, §7 | ✓ |
| S6.7 | Requirement clarified during development: keep original wording, explain why | FR-5, FR-7, FR-8, FR-10, AC-06, AC-08, AC-12, AC-13 with original wording and reason | spec §8 | ✓ |
| S6.8 | Continue the Development Log: AI use, decision, time for implementation, verification, correction, defects | rows 15–25 | `docs/devlog.md`; report Appendix A | ✓ |
| | **Week 4 deliverables:** module, ADR, diagram, threat model, verification results, Development Log | | as above | ✓ |

## 4. Report Requirements

| No. | Required section and content | Our report `docs/report/PA2_Report.pdf` | |
|---|---|---|---|
| 1 | Project and module description: objective, module purpose, PA1 observation | §1 (280 missing records) | ✓ |
| 2 | Specification and AC: inputs/outputs, FR/NFR, AI clarification example, AC | §2, §2.1, §2.2 | ✓ |
| 3 | Architecture decision: two options, criteria, justification, consequences, diagram | §3, Fig. 1 | ✓ |
| 4 | Threat model: threats, components, consequences, controls | §4, T1–T8 | ✓ |
| 5 | Implementation and verification: diagram → code, expected vs actual, defects, corrections | §5.1–5.3 | ✓ |
| 6 | Conclusions: requirements met, supporting results, limitations | §6 | ✓ |
| — | Length 5–8 pages without title, references, appendices | 7 pages (incl. one landscape page with Fig. 1) | ✓ |
| — | Code, data, run results in the repository, referenced from the report | paths given in every section | ✓ |

## 5. Submission Requirements

| Required | Our file | |
|---|---|---|
| Report in PDF | `docs/report/PA2_Report.pdf` | ✓ |
| Git link: source code, tests or reproducible checks, example input data | `src/owtel/`, `tests/pa2/`, `results/verify_ac.py`, `examples/`, `runs/` | ✓ |
| Module specification | `docs/specification.md` | ✓ |
| ADR | `docs/adr/ADR-001-gap-accounting-architecture.md` | ✓ |
| Architecture diagram | `docs/img/fig_architecture.svg`, `docs/architecture.md` | ✓ |
| Threat model | `docs/threat_model.md` | ✓ |
| Verification results | `results/ac_results.md`, `results/defects.md` | ✓ |
| Significant AI prompts with decisions | `ai_logs/pa2/` | ✓ |
| Updated Development Log | `docs/devlog.md` | ✓ |
| README: versions, configuration, commands for module and checks | `README.md` (Python 3.13.18, `requirements-lock.txt`, commands) | ✓ |

## 6. Individual Defense (7–10 min, one working scenario)

| # | Required step | Our scenario | Evidence |
|---|---|---|---|
| D1 | Which prototype result influenced the requirements | 280 missing records not shown by PA1 | `results/observation.txt` |
| D2 | One requirement before/after AI clarification, with an example where the wording changes the result | “late ≠ lost” → PENDING while `seq > H − W`; input `0, 1, 3..40` | spec §5; AC-03 |
| D3 | Two options and why the selected one fits | A vs B; NFR-4, NFR-1 | ADR-001 |
| D4 | Trace data input → output on the diagram, show code, one threat and its control | TB1 → C3 → C4/C6 → DB → C7a → C7b → C7c → TB2; T1 with `pytest -k t1` | Fig. 1; `docs/architecture.md` |
| D5 | Run on prepared data, compare with a Week 3 AC; remaining results and limitations | `gap_report --input examples/ac03_boundary_pending.json` vs AC-03; `run_demo --restart BOILER-01:750 --gaps`; `verify_ac.py` 14/14 | `docs/report/PA2_Defence_Script.pdf` |

## 7. Assessment Criteria

::: {.assess}
| Indicator | “Excellent (90–100)” requires | How our work meets it | Evidence |
|---|---|---|---|
| 1. Testability of requirements and acceptance criteria | requirements are unambiguous and testable | each FR is a rule with a formula or exact output (e.g. `seq ≤ H − W` → LOST, ratio `lost/(H+1)`, 6 decimals); ambiguities removed with an AI review; 14 AC with exact expected values for normal, boundary and invalid inputs | spec §3–6; `decisions.md` |
| 2. Comparison and justification of architecture options | options are compared using justified criteria | 2 feasible options, 7 criteria taken from NFR-1/2/4 and the AC; weighting stated; benefit, limitation and the conditions under which A wins | ADR-001 |
| 3. Consistency between the architecture diagram and the code | using a working scenario, the student shows how diagram elements map to code components and how they interact | every box names its function; table element → file → function → test; restart scenario traced step by step | Fig. 1; `docs/architecture.md`; report §5.1 |
| 4. Links between threats, components and security controls | each identified threat is linked to an affected component and a security control | T1–T8: component, consequence, control and a dedicated test for every threat; PA5 control chosen | `docs/threat_model.md`; `test_gap_system.py` |
| 5. Module verification results against the specification | verification results confirm that the module meets its specification | 14/14 AC PASS with input, expected, actual; exact match with the sender's send log in two runs; PA1 unchanged; 2 defects found, fixed, re-checked; 265 tests pass | `results/ac_results.md`; `results/defects.md` |
:::

## 8. Review Questions (our answers)

1. *How did the prototype results define the requirements?* 280 records were missing without a signal, BOILER-01 lost seq 0 and frames were reordered by up to 16 positions: this gave FR-1 (count from 0), FR-2 (pending/lost) and AC-13 (comparison with the send log).
2. *Requirement vs acceptance criterion?* FR-2 states the rule `seq ≤ H − W` → LOST; AC-03 fixes the input 0..9, 11..74 and the observable result `[10,10]` LOST.
3. *Which example exposed an ambiguity?* Received `0, 1, 3..40`: seq 2 is lost under the reorder-bound reading and pending under the window reading.
4. *When would the other option be preferable?* With record retention, a database too large for a rescan per request, or a real-time alarm requirement.
5. *Where is a trust boundary and what crosses it?* TB1: raw frame bytes from the channel into C3. TB2: HTTP query strings into `/gaps`.
6. *How do you verify that a control works?* T1: a frame with seq 2^64 − 1 signed by an attacker key is quarantined and no gap appears; a TOO_OLD row with an unverified label is ignored, and the test fails if the filter is removed.
7. *Which results show compliance and which limitations remain?* 14/14 AC PASS, exact match with the send log, PA1 unchanged. Limits: tail loss and lost epochs are only signalled; no API authentication; software channel with synthetic data.

## 9. Academic Integrity and Use of AI

| Requirement | Our project | Evidence | |
|---|---|---|---|
| Identify the tools and models used | Claude Sonnet 5.5 (requirement review); Claude Opus 5.5 (specification text, code, tests, documents, at the author's request) | devlog rows 15–25; report §5.4 | ✓ |
| Retain significant prompts | clarification prompt and verbatim answer | `ai_logs/pa2/` | ✓ |
| Explain which suggestions influenced decisions | each of the 14 AI questions → decision → FR/AC | `ai_logs/pa2/decisions.md` | ✓ |
| Report actual run results and time spent | results generated by scripts; times per phase in the log | `results/`; devlog | ✓ |
| Identify external sources and reused components | PA1 code (`week2/`); `cryptography`, `pytest`; course reading [2], [3], [6] | README; report references | ✓ |
| Follow confidentiality requirements | only synthetic data was given to AI assistants | report §6; `docs/requirements_pa1.md` | ✓ |

**Recommended reading used:** [2] Hilburn and Towhidnejad, *Software Engineering Practice* (Week 3: specification); [3] Richards and Ford, *Fundamentals of Software Architecture* (Week 4: ADR-001); [6] Shostack, *Threat Modeling* (Week 4: TB1/TB2, T1–T8).
