<div class="titlepage">
<p class="tp-course">AI-Assisted Software Development</p>
<p class="tp-kind">Practical Assignment 1<br>Context Engineering and AI-Assisted Development</p>
<p class="tp-title">Duplicate Detection and Authenticity Verification of Telemetry at the Receiving Side of a One-Way Channel</p>
<p class="tp-sub">Report</p>
<table class="tp-meta">
<tr><td>Student</td><td>Aibar Ibragimov</td></tr>
<tr><td>Group</td><td>SSE-2601M</td></tr>
<tr><td>Git repository</td><td><a href="https://github.com/aizexss/datadiode-monitoring-signature-pa1">https://github.com/aizexss/datadiode-monitoring-signature-pa1</a><br>tags <code>v0.1-week1</code> (Week 1), <code>v1.0-week2</code> (final)</td></tr>
<tr><td>AI assistant (development, experiments)</td><td>Claude Sonnet 5.5 (Anthropic), claude.ai, incognito chats</td></tr>
<tr><td>Date</td><td>19 December 2026</td></tr>
</table>
</div>

## 1. Project Description

A receiver at the end of a one-way channel cannot ask the sender to repeat or confirm anything. It must decide on its own, frame by frame, whether to accept incoming data. The channel can lose, duplicate, reorder and corrupt frames, and an attacker on the channel can inject forged frames.

**Research problem.** Build a receiver that, for every received byte string, gives one reproducible decision: accept the record, recognise it as a duplicate or a conflicting version, or quarantine it with a reason. Use this receiver to study how the amount of project context given to an AI assistant affects the correctness of the code it generates.

**Development objective.** A research prototype that (1) packs telemetry of simulated components of a combined heat and power plant (`BOILER-01`, `TURBINE-01`) into signed frames, (2) passes them through a seeded channel simulation, (3) verifies every frame, (4) stores verified records with full provenance and (5) serves them through a read-only API. The experimental component (6) is a bounded-memory replay window that survives receiver restarts.

![Fig. 1. Components and data flow (C6, the replay window, is added inside C4 in Week 2, in front of the database lookup)](img/fig1_en.svg)

The sender (C1) packs each record into a frame with an ID (source, epoch, sequence number), a SHA-256 of the payload and an Ed25519 signature over all preceding bytes of the frame. A seeded software channel (C2, external test environment) distorts the stream. The verifier (C3) checks structure, hash, source key and signature. Storage (C4) decides FORWARD, DUPLICATE or CONFLICT by the frame ID and keeps a decision log. A read-only API (C5) serves verified data. Component C6, the replay window, was generated in Week 2 under two context configurations.

## 2. Requirements and Acceptance Criteria


**Functional requirements.** FR-1 pack records into signed frames (layout in Appendix A); FR-2 pass them through a seeded channel simulation; FR-3 verify every frame and return a verdict with a reason; FR-4 store verified records in SQLite with provenance; FR-5 expose them through a read-only HTTP API; FR-6 (experimental) filter replays with a window of bounded memory that survives restarts. Every run is reproducible from a seed and a Git commit.

**Input and output.** Input: telemetry records (JSON, UTF-8, ≤ 4096 bytes). Output: one decision per received byte string, the `records`, `conflicts`, `quarantine` and `decision_log` tables, JSON from the API and a run log (seed, commit, profile, counters, SHA-256 of the sorted export of `records`).

| Verdict | Reason | When |
|---|---|---|
| FORWARD | — | valid frame, new ID; stored in `records` |
| DUPLICATE | SAME_ID_SAME_HASH | valid frame, same ID and same data as an accepted one |
| CONFLICT | SAME_ID_OTHER_HASH | valid frame, same ID, other data; first version kept, second in `conflicts` |
| QUARANTINE | MALFORMED / UNSUPPORTED_VERSION | bytes cannot be parsed / VER is not 1 |
| QUARANTINE | HASH_MISMATCH | SHA-256 of PAYLOAD differs from the SHA256 field |
| QUARANTINE | UNKNOWN_SOURCE / BAD_SIGNATURE | no trusted key / signature does not match |
| QUARANTINE | TOO_OLD (Week 2) | number is below the replay window |

**Technologies and constraints.** Python 3.11+, `cryptography` (Ed25519), standard library (`sqlite3`, `hashlib`, `http.server`), `pytest`, Git. Synthetic data only; the channel is simulated in software. Known techniques are used (Ed25519 [3], SHA-256 [5], an anti-replay window as in IPsec [4]).

**Acceptance criteria.** Fixed in commit `3c22c80` (approved by the instructor on 17 December 2026), before any AI-assisted coding.

| ID | Criterion (short form; full text in `docs/requirements.md`) | Pass condition | Comp. |
|----|--------------------------|--------|----|
| AC-01 | A validly signed frame with a PAYLOAD byte altered after signing → QUARANTINE / HASH_MISMATCH; `records` unchanged | verdict, reason; Δrows = 0 | C3, C4 |
| AC-02 | Unknown source → UNKNOWN_SOURCE; other key, altered EPOCH/SEQ/TS_MS or signature byte → BAD_SIGNATURE; `records` unchanged | verdicts, reasons; Δrows = 0 | C3, C4 |
| AC-03 | Byte-identical repeat → DUPLICATE; one row for the ID; duplicate counter +1 | all three hold | C3, C4 |
| AC-04 | Same ID, other PAYLOAD → CONFLICT; first version unchanged; one `conflicts` row with both hashes; `/stats` shows 1 conflict | all four hold | C3–C5 |
| AC-05 | Every received byte string gives exactly one `decision_log` entry (time, verdict, reason, frame SHA-256, ID if decodable) | entries = frames received | C3, C4 |
| AC-06 | Every `records` row matches one FORWARD log entry and one TX send-log entry with the same ID and payload hash | 100% matched | C1, C4 |
| AC-07 | `GET /stats` counts per source, verdict and reason; total = `decision_log` entries | totals equal | C5 |
| AC-08 | After a run with corruption and forgery, no `records` row whose (ID, payload hash) is absent from the send log | 0 rows | C3, C4 |
| AC-09 | Same seed, commit and configuration → identical counters and export hash | equal | all |
| AC-10 | Empty, too short, wrong LEN, wrong MAGIC, LEN > 4096 → MALFORMED; unknown VER → UNSUPPORTED_VERSION; no exception escapes | verdicts; no exception | C3 |
| AC-11 | Seeded stream, reorder depth < W: `check` returns NEW iff the ID is absent from `records`, DUPLICATE iff present | 0 mismatches | C6, C4 |
| AC-12 | `state_size_bytes()` equal after 10³, 10⁴, 10⁵ frames for the same k sources, and ≤ k × 300 B at W = 64 | equal; bound holds | C6 |
| AC-13 | Decisions over a whole stream = decisions of prefix → `save` → `load` → suffix, for any split point | identical sequences | C6 |

**Rules of the experimental component** (`ReplayWindow`, W = 64). **R1** invalid input → `ValueError` (source 1…255 UTF-8 bytes; 0 ≤ epoch < 2³²; 0 ≤ seq < 2⁶⁴). **R2** unknown source → NEW. **R3** newer epoch → NEW; older epoch → TOO_OLD. **R4** seq > max → NEW. **R5** seq ≤ max − W → TOO_OLD. **R6** bit for seq set → DUPLICATE, else NEW. **R7** `check` never changes state. **R8** `mark` of a TOO_OLD frame → `ValueError`, nothing changes. **R9** `save`/`load` restore the same decisions; a damaged file → `StateCorruptedError`. **R10** `from_records` rebuilds the same window as marking the rows in order.

**Development test cases** (may be shared with the assistant; given in Experiment B only):

| ID | Category | Input | Expected result | Covers |
|---|----|--------------|----------|---|
| DT-1 | typical | feed seq 0…99 in order | all 100 `check` calls return NEW | R2, R4 |
| DT-2 | typical | mark 0…20 and 30; check 15, 21, 25 | DUPLICATE; NEW; NEW (late frame) | R6 |
| DT-3 | boundary | mark 0…100 except 36, 37; check 37, 36 | 37 → NEW (lower edge); 36 → TOO_OLD | R5, R6 |
| DT-4 | boundary | mark 0…99; `save`; `load`; check 99, 100, 35 | DUPLICATE; NEW; TOO_OLD | R9 |
| DT-5 | invalid | `check(S, 1, −1)`; `check("", 1, 0)` | `ValueError` in both calls | R1 |
| DT-6 | invalid | save state, flip one byte, `load` | `StateCorruptedError` | R9 |

**Evaluation test cases** (never shown to the assistant; kept outside the repository until both solutions were evaluated; SHA-256 of `eval_tests.py` recorded in commit `64a4ee9`: `10da54d8…17c0e3`):

| ID | Category | Setup and actions | Expected result | Covers |
|---|----|--------------|---------|---|
| ET-1 | typical | mark BOILER-01 seq 0…10; check TURBINE-01 seq 5, BOILER-01 seq 5 | NEW; DUPLICATE | R2, R6 |
| ET-2 | typical | mark seq 0…10; check 200 (no mark), 5, 200 | NEW; DUPLICATE; NEW | R7 |
| ET-3 | boundary | mark epoch 1 seq 0…99; check+mark epoch 2 seq 0; check epoch 1 seq 99; epoch 2 seq 0 | NEW; TOO_OLD; DUPLICATE | R3 |
| ET-4 | boundary | `from_records` seq 0…99 except 40; check 40, 99, 35 | NEW; DUPLICATE; TOO_OLD | R5, R10 |
| ET-5 | invalid | mark 0…100; mark 10 | `ValueError`; then 100 → DUPLICATE, 101 → NEW | R8 |
| ET-6 | invalid | check seq 2⁶⁴; check a 256-byte source | `ValueError` in both calls | R1 |

Together DT and ET cover R1–R10, and no ET situation repeats a DT situation. Prototype behaviour (AC-01…AC-10) is checked by 170 separate prototype tests written by the assistant together with the code.

## 3. Project Context and Prototype

**Prepared context (Task 2).** `README.md` (purpose, quick start, structure), `docs/requirements.md` (Section 2 of this report in full), `docs/context.md` (module structure, interfaces, data formats, dependencies and conventions), the C6 interface stub and the development tests DT-1…DT-6. The requirements and context were the first message of the development chat with Claude Sonnet 5.5 (commit `28df51b`).

| Component | File | Interface |
|---|---|---|
| C1 packer | `frame.py`, `tx.py` | `Packer(keys, epochs, clock).pack(source, payload) -> bytes`, `send_log` |
| C2 channel | `channel_sim.py` | `send(bytes)`, `receive() -> bytes or None`, `flush()` |
| C3 verifier | `rx_verify.py` | `verify(data, keys) -> Decision` (pure function, never raises) |
| C4 storage | `store.py` | `Store(path, run_id, quarantine_limit).apply(decision, received_at) -> verdict`; Week 2 adds `window_path`, `window_size` |
| C5 API | `api.py`, `run_demo.py` | `GET /records`, `/records/{source}/{epoch}/{seq}`, `/stats`; seeded demo run |
| C6 window | `replay_window.py` | `check`, `mark`, `save`, `load`, `from_records`, `state_size_bytes` |

**Development with the assistant (Week 1).** C1–C5 were generated one component per prompt in a single chat (approach: **Code Generation**, prompts 1–5). Every answer was saved verbatim in `ai_logs/`, transferred into the repository without edits and checked with `pytest`. The assistant then reviewed C3 and C4 against the requirements (approach: **Code Review**, prompt 6). Two defects were found and fixed:

| ID | Found by | Defect | AC | Fix |
|---|---|---|---|---|
| D-W1-1 | the model's own C4 test | SQLite stores signed 64-bit integers; a frame whose SEQ became ≥ 2⁶³ after a channel bit flip was logged with seq = NULL, so its ID was incomplete | AC-05 | follow-up prompt 4b: seq stored as seq − 2⁶³ (order-preserving), full 0…2⁶⁴−1 range |
| D-W1-2 | Code Review | `bytes(data)` ran outside the `try` block, so a released `memoryview` raised `ValueError` out of `verify()` | AC-10 | diff and test proposed by the review, applied unchanged |

The review also listed seven observations that are not AC violations (e.g. a repeated conflicting frame counted twice, `/stats` labels growing with forged source names, VER checked before length); they are recorded in the log as known limitations.

**Initial version.** Prototype commit `b099f2e`, demo run log in `e3f37ff`, tagged `v0.1-week1`. At this tag 170 prototype tests pass and DT-1…DT-6 are marked `xfail` (C6 is a stub).

**Demo run** (seed 42, 2 sources × 1500 records, channel: drop 5%, duplicate 10%, reorder 10% with depth ≤ 16, corrupt 5%, forge 5%):

| Sent | Received | FORWARD | DUPLICATE | CONFLICT | QUARANTINE | of which: HASH / SIG / MALFORMED / UNKNOWN |
|---|---|---|---|---|---|---|
| 3000 | 3301 | 2720 | 265 | 0 | 316 | 78 / 230 / 5 / 3 |

AC-05 and AC-07 hold, AC-08 finds 0 foreign rows, and a repeated run gives an identical run log with export hash `19b35d6b…647665f6` (AC-09). CONFLICT is 0 because a forger without the key can only cause BAD_SIGNATURE; AC-04 is covered by unit tests.

## 4. Experimental Setup

**Research question.** How does additional project context affect the correctness of AI-generated source code for component C6?

**Hypothesis.** The solution generated with extended context (B) passes more evaluation tests and has fewer defects than the solution generated with minimal context (A).

| Variable | Definition in this study |
|--|----------|
| Independent | Context configuration: **A** = task text, formulas, requirements §5 (rules R1–R10, interface, integration rule), AC-11…AC-13 (71 lines, 4.3 KB). **B** = A + `docs/context.md`, source of `frame.py`, `rx_verify.py`, `store.py`, the C6 stub and DT-1…DT-6 (755 lines, 28.1 KB) |
| Dependent | TPR = N_passed / N_total × 100% on ET-1…ET-6; ND = number of distinct root causes of failures; TDT = T_implementation + T_verification + T_correction, min |
| Controlled | Same model and setting (Claude Sonnet 5.5, "Medium"); same start commit (`v0.1-week1`); a new incognito chat for each experiment (no project, no history, no memory); the prompt file as the only attachment with the same one-line instruction; first response only; same evaluation tests, checks and Python environment |

![Fig. 2. Experimental procedure](img/fig3_procedure.svg){width=88%}

**Procedure.** (1) Both prompts were generated by `make_prompts.py` from the project files of `v0.1-week1` and committed before the runs (`60cc77f`); the script stops if an evaluation test appears in a prompt. (2) Each prompt was sent in a new incognito chat; the time of sending and of the complete answer was noted. (3) The first answer was saved unchanged (`solution_A_original.py` in `254294b`, `solution_B_original.py` in `bf8b7fa`) before any test was run. (4) Only then were the evaluation tests copied into `tests/eval` (SHA-256 checked against the value recorded in Week 1), and both originals were evaluated by the same script `results/evaluate_original.py` (bash variant `.sh`) on the start version: ET-1…ET-6 for TPR, then DT-1…DT-6, AC-11…AC-13, a differential test against an exact oracle and a state-file corruption test. (5) Defects would have been corrected separately in each solution with the time recorded; none were found.

## 5. Results and Discussion

| Metric | Exp. A | Exp. B |
|------|--|--|
| Total evaluation tests | 6 | 6 |
| Number of passed tests | 6 | 6 |
| Number of failed tests | 0 | 0 |
| Test Pass Rate, % | 100 | 100 |
| Number of identified defects | 0 | 0 |
| Implementation time, min | 2 | 1 |
| Verification time, min | 1 | 1 |
| Correction time, min | 0 | 0 |
| Total Development Time, min | 3 | 2 |

![Fig. 3. Comparison of the two context configurations](img/fig2_results.svg){width=96%}

| Additional check (same for A and B) | Exp. A | Exp. B |
|------|--|--|
| DT-1…DT-6 | 6 / 6 | 6 / 6 |
| AC-11: mismatches, seed-42 stream (2985 authenticated frames: FORWARD + DUPLICATE) | 0 | 0 |
| AC-12: state size after 10³ / 10⁴ / 10⁵ frames, 2 sources (bound 600 B) | 59 B, constant | 59 B, constant |
| AC-13: four split points, `save` → `load` | identical | identical |
| Differential test vs exact oracle (W = 1, 8, 64, 100; 400 streams; seq near 2⁶⁴) | 0 mismatches | 0 mismatches |
| Single-bit changes of a saved state file | 396 / 396 rejected | 392 / 392 rejected |
| Size of generated module | 248 lines | 261 lines |

**(1) How did context affect correctness?** In this run it did not. Both solutions reached TPR = 100% and ND = 0 and passed every additional check. The hypothesis is not confirmed. The ordered rules R1–R10, the formulas and the exact interface in the task text were enough for the model to produce a correct module without the project source.

**(2) What defects appeared in each solution?** None in either generated module. The Week 1 defects (D-W1-1, D-W1-2) concerned C3/C4, not C6. The integration code around C6 (in `store.py`) passed its 11 new integration tests and the full suite.

**(3) Which required less time?** B: 2 min against 3 min, the difference coming from implementation time (1 against 2 min). The times were noted at minute resolution and there is one trial per configuration, so a one-minute difference is within the measurement error and is not evidence of an effect.

**(4) Which context elements influenced the results?** Correctness depended on the rule list, which both prompts contained. The extra context of B changed how the code fits the project: B kept the `size` attribute of the stub, let `from_records` accept the dict rows returned by `Store.records()` and added a lock like `Store` (the API shares one store between threads); it also reminded to remove the `xfail` marker from DT-1…DT-6, which it could see only in B. A was stricter where the specification is silent (a state file saved with another window size is rejected), while B added unrequested resizing on `load`. The development tests in B did not change correctness, because A already satisfied them.

**(5) What are the limitations?** One trial per configuration, so no variance estimate. A strong model and a precise rule-based specification produce a ceiling effect: both reach 100%, and six evaluation tests cannot separate them. Times were noted by hand at minute resolution. In Week 1 the Code Review was done in the same chat that generated the code (a self-review). The same model family helped write the specification. Telemetry is synthetic and the channel is a software simulation, not plant equipment.

**Choice and integration.** Solution B was selected: correctness is equal, and B works directly with `Store.records()` rows and with the multi-threaded API. `replay_window.py` is solution B unchanged. It was integrated into C4 in front of the database lookup exactly as required in §5: TOO_OLD → QUARANTINE / TOO_OLD (counted under the authenticated source); DUPLICATE → database lookup to tell DUPLICATE from CONFLICT; NEW → INSERT (UNIQUE as backstop), then `mark` and `save` after the commit; a damaged or missing state file → rebuild from `records`, logged as STATE_REBUILT. All tests were re-run: 170 prototype, 11 integration, 6 development and 6 evaluation tests pass (193). The seed-42 demo gives the same counters and export hash with and without the window (TOO_OLD = 0, as the reorder depth 16 is below W = 64). Final version: `56f6199`, tag `v1.0-week2`.

## 6. Conclusion

The prototype meets AC-01…AC-13 in software tests: 193 automated tests pass, and seeded runs are reproducible. Two defects were found during development, one by the assistant's own tests and one by its Code Review, and both were fixed. In the experiment, extended context did not improve correctness: both configurations produced correct code (TPR 100%, ND 0). Extended context did improve how well the code fits the existing project. For a component with a precise, rule-based specification, the quality of the specification mattered more than additional source files. This is a valid outcome, but it rests on a single trial per configuration.

**Further development.** Repeat each configuration at least five times and with a weaker model to escape the ceiling effect; use a less complete specification to test whether code context compensates for missing rules; do the Code Review in a separate chat; add accounting of lost frames; run the channel as separate processes over UDP. The development log continues for Practical Assignment 5.

<div class="pb"></div>

## References


1. T. Taulli, *AI-Assisted Programming: Better Planning, Coding, Testing, and Deployment*. O'Reilly Media, 2024.
2. G. Mohan, *Full Stack Testing: A Practical Guide for Delivering High Quality Software*. O'Reilly Media, 2022.
3. S. Josefsson and I. Liusvaara, "Edwards-Curve Digital Signature Algorithm (EdDSA)," RFC 8032, IETF, 2017.
4. S. Kent, "IP Encapsulating Security Payload (ESP)," RFC 4303, IETF, 2005 (Section 3.4.3, sequence number verification).
5. NIST, "Secure Hash Standard (SHS)," FIPS PUB 180-4, 2015.

## Appendix A. Frame layout


Fields in this order; numbers in big-endian byte order.

| Field | Bytes | Meaning |
|---|---|---|
| MAGIC | 2 | fixed marker `OW` (`0x4F57`); other bytes are rejected at once |
| VER | 1 | format version, currently 1 |
| SRC_LEN | 1 | length of SOURCE_ID in bytes |
| SOURCE_ID | 1…255 | name of the plant component, e.g. `BOILER-01` (UTF-8) |
| EPOCH | 4 | sender restart counter |
| SEQ | 8 | frame number within the epoch, from 0 |
| TS_MS | 8 | sender time in milliseconds; informational |
| LEN | 4 | length of PAYLOAD (≤ 4096) |
| SHA256 | 32 | SHA-256 of PAYLOAD (integrity) |
| PAYLOAD | LEN | telemetry record (JSON) |
| SIG | 64 | Ed25519 signature over all bytes from MAGIC to the end of PAYLOAD (authenticity) |

## Appendix B. Content of the two prompts


| Block of the prompt | A | B |
|---|---|---|
| Task statement, Python version, standard library only | ✓ | ✓ |
| Formulas (window range, TOO_OLD condition, state per source) | ✓ | ✓ |
| Section 5 of the requirements: rules R1–R10, interface, integration rule | ✓ | ✓ |
| AC-11…AC-13 | ✓ | ✓ |
| `docs/context.md` (structure, interfaces, formats, conventions) | — | ✓ |
| Source of `frame.py`, `rx_verify.py`, `store.py` | — | ✓ |
| C6 stub `replay_window.py` | — | ✓ |
| Development tests DT-1…DT-6 | — | ✓ |
| Answer format: one Python code block, no questions | ✓ | ✓ |
| Evaluation tests ET-1…ET-6 | — | — |

Full prompts and the original responses are in `ai_logs/week2/`.

## Appendix C. Repository and reproduction

GitHub: <https://github.com/aizexss/datadiode-monitoring-signature-pa1> (tags `v0.1-week1`, `v1.0-week2`).

| Path | Content |
|---|---|
| `week1/` | Week 1 project (Task 1, Task 2): prototype C1–C5, C6 stub |
| `week2/` | complete project: copy of `v0.1-week1` + experiment, integration, results |
| `docs/requirements.md`, `docs/context.md` | Task 1 requirements; Task 2 context |
| `docs/devlog.md` | Task 5 development log (Code Generation and Code Review, rows 1–14) |
| `ai_logs/` | prompts exactly as sent and all answers verbatim; `ai_logs/week2/`: prompts A, B and original answers |
| `tests/proto`, `tests/dev`, `tests/eval` | prototype and integration, development and evaluation tests |
| `results/` | results table, evaluation logs, additional checks, `EVAL_SHA256` |
| `runs/` | run logs of seeded demo runs |

| Commit / tag | Content |
|---|---|
| `3c22c80`, `7d48027`, `64a4ee9` | requirements and AC; DT and C6 stub; devlog with SHA-256 of the eval tests |
| `28df51b` | context for the assistant |
| `c41274a`, `9676d0a`, `52096d0`, `287c805`, `a714903`, `8f568f7` | C1, C2, C3, C4 (as generated), C4 fix, C5 |
| `b099f2e`, `e3f37ff` = `v0.1-week1` | Code Review fix; demo run log (start of both experiments) |
| `60cc77f`, `254294b`, `bf8b7fa` | prompts A and B; original answers A and B |
| `d420cce`, `a0fb0b7`, `56f6199` = `v1.0-week2` | evaluation; integration of B; results and devlog |

```
cd week2
pip install -r requirements.txt
python -m pytest -q                              # 193 passed
sha256sum -c results/EVAL_SHA256                 # eval tests unchanged since Week 1
python results/evaluate_original.py A           # re-evaluate an original answer (A or B)
PYTHONPATH=src python -m owtel.run_demo --seed 42 --n 1500 --db runs/demo.db
```


<div class="devlog-wrap">

## Appendix D. Development log (Task 5)

Copy of `week2/docs/devlog.md` (the same log is kept in `week1/docs/devlog.md` for rows 1–9). Times in minutes. Online: <https://github.com/aizexss/datadiode-monitoring-signature-pa1/blob/main/week2/docs/devlog.md>

<div class="devlog">

AI assistant: Claude (Anthropic), model Claude Sonnet 5.5 (`claude-sonnet-5-5`), used in separate sessions without access to other projects.
Approaches compared later (PA5): **Code Generation** (AI writes code) and **Code Review** (AI analyses existing code).
Times: own wall-clock minutes, measured per phase (implementation, verification, correction).
Operator: rows 1–7 — the author sent the prompts; files were transferred from the answers by Claude Opus 5.5 without edits. From 2026-12-19 16:02 (after C5), at the author's request, Claude Opus 5.5 also transferred the answers, ran the tests and made the commits; the author kept sending every prompt himself (prompt 6, experiments A and B) and reviews the results.


| # | Date | Task | Acceptance criteria | AI tool / model | Approach | Context given to AI | T impl | T verif | T corr | Defects found | Decision & verification |
|---|---|---|---|---|---|---|---|---|---|---|---|
| 1 | 2026-12-12 | Task 1: research problem, requirements, AC-01…AC-13, DT-1…DT-6, ET-1…ET-6 | ≥ 8 verifiable AC; 6 DT + 6 ET with expected results | Claude Opus 5.5 (discussion; drafts of AC proposed, confirmed and edited by the author) | — (planning, no code) | assignment PDF, thesis topic | — | — | — | — | Requirements fixed in commit 1. ET kept outside the repository; SHA-256 of `eval_tests.py` = `10da54d870ba9d4bb986b81d0e5edbd449a85d1dbcbd56fd3a5bb5d42617c0e3`. Instructor confirmed the direction on 2026-12-17 |
| 2 | 2026-12-19 | Task 2: project context (`docs/context.md`) and prompts for the prototype | AC-01…AC-13 | Claude Opus 5.5 (drafts), reviewed by the author | — (context preparation) | requirements.md | — | — | — | — | Context committed in `28df51b`; prompts kept with the AI logs |
| 3 | 2026-12-19 | C1 frame format + packer (`frame.py`, `tx.py`, `tests/proto/test_frame_tx.py`) | AC-10 | Claude Sonnet 5.5 | Code Generation | requirements.md, context.md, prompt 1 | 2 | 6 | 0 | 0 | First answer used unchanged (files transferred from the answer by Claude Opus 5.5 without edits); pytest: 29 passed, 6 xfailed (C6 not implemented). Response in `ai_logs/c1_response.md` |
| 4 | 2026-12-19 | C2 channel simulation (`channel_sim.py`, `tests/proto/test_channel_sim.py`) | — (external test environment; determinism for AC-09) | Claude Sonnet 5.5 | Code Generation | requirements.md, context.md, prompt 2 (same chat) | 2 | 2 | 0 | 0 | First answer used unchanged (files transferred by Claude Opus 5.5 without edits). Model added `flush()` to release frames held for reordering at end of stream; accepted. pytest: 44 passed, 6 xfailed. Response in `ai_logs/c2_response.md` |
| 5 | 2026-12-19 | C3 verifier (`rx_verify.py`, `tests/proto/test_verify.py`) | AC-01, AC-02 (verdicts and reasons), AC-10 | Claude Sonnet 5.5 | Code Generation | requirements.md, context.md, prompt 3 (same chat) | 1 | 2 | 0 | 0 | First answer used unchanged (files transferred by Claude Opus 5.5 without edits). Pure function, check order decode → hash → source → signature. Model noted that "records unchanged" of AC-01/AC-02 needs the store → moved to C4 tests (prompt 4). pytest: 72 passed, 6 xfailed. Response in `ai_logs/c3_response.md` |
| 6 | 2026-12-19 | C4 storage (`store.py`, `tests/proto/test_store.py`) | AC-01, AC-02 (records unchanged), AC-03, AC-04, AC-05, AC-06, AC-08 | Claude Sonnet 5.5 | Code Generation | requirements.md, context.md, prompt 4 (same chat); fix prompt 4b | 3 | 8 | 1 | 1 | First answer: 1 failed, 115 passed, 6 xfailed. Defect: SQLite INTEGER is signed 64-bit, so the store wrote seq ≥ 2^63 as NULL; a channel bit flip in SEQ (seed 42, received_at 46, BAD_SIGNATURE) produced a decodable frame without full ID in `decision_log` → AC-05 violated (caught by the model's own test). Original committed as generated; fix requested with prompt 4b: seq stored as seq − 2^63 and restored on read; model replaced 1 test that relied on the old behaviour and adjusted the UNIQUE backstop test. Re-run of the fix by Claude Opus 5.5 on identical files: 116 passed, 6 xfailed. Files transferred without edits. Model additions accepted: `(unparsed)` label, `get_record`, `decision_log`, `conflicts`, `quarantine`, `close`, lock for the API. Responses in `ai_logs/c4_response.md`, `ai_logs/c4b_response.md` |
| 7 | 2026-12-19 | C5 API and demo run (`api.py`, `run_demo.py`, `tests/proto/test_api_demo.py`) | AC-07, AC-08, AC-09 | Claude Sonnet 5.5 | Code Generation | requirements.md, context.md, prompt 5 (same chat) | 3 | 2 | 0 | 0 | First answer used unchanged (files transferred by Claude Opus 5.5 without edits). pytest: 169 passed, 6 xfailed. Demo seed 42, n 1500 run twice: identical counters and export hash. Model additions accepted: `make_server`, `payload_encoding`, demo deletes its own DB before a run. The author's first local run showed 3 failures because the C4 fix was not yet copied in (not a C5 defect). Response in `ai_logs/c5_response.md` |
| 8 | 2026-12-19 | Code Review of C3 `rx_verify.py` and C4 `store.py` against requirements §3–4 | AC-01…AC-10 | Claude Sonnet 5.5 | Code Review | requirements.md, context.md, frame.py, rx_verify.py, store.py as one attached file, prompt 6 (same chat, so the model reviewed its own code) | 2 | 3 | 1 | 1 | Model reported 1 defect and 7 observations. D1 (AC-10): `bytes(data)` ran outside `try`, so a released `memoryview` raised `ValueError` out of `verify()`; confirmed by the model's proposed test failing on the old code; diff applied verbatim and test added → 170 passed, 6 xfailed. Observations not fixed in Week 1: (1) repeated conflicting frame counted twice, (2) `/stats` labels grow with forged source names, (4) VER checked before length, (5) `apply` can raise on out-of-range inputs, (6)–(7) catch-all and trust in `Decision` — documented as known limitations; (3) `apply(decision, frame)` in requirements §4 vs `apply(decision, received_at)` in context.md and code — Task 1 document kept as approved, code follows context.md. Response in `ai_logs/c6_review_response.md` |
| 9 | 2026-12-19 | Task 2 complete: prototype C1–C5, demo run, README | AC-01…AC-10 (C6 / AC-11…AC-13 not implemented) | — | — (verification and records) | — | — | 2 | — | — | Prototype commit `b099f2e`; full suite 170 passed, 6 xfailed (DT-1…DT-6, C6 stub). Demo seed 42, n 1500 at `b099f2e`: FORWARD 2720, DUPLICATE 265, QUARANTINE 316, CONFLICT 0; export SHA-256 `19b35d6b…647665f6`; second run identical (AC-09). Run by Claude Opus 5.5. Week 1 closed with tag `v0.1-week1` |
| 10 | 2026-12-19 | Task 3: experiment prompts A (minimal) and B (extended) for C6 | AC-11…AC-13 | — | — (prompt preparation) | requirements §5, AC-11…13; B also context.md, frame.py, rx_verify.py, store.py, C6 stub, DT | — | — | — | — | Both prompts generated by `make_prompts.py` from the project files at `v0.1-week1` and committed before the runs (`60cc77f`); script checks that no ET appears. A: 71 lines / 4.3 KB, B: 755 lines / 28.1 KB |
| 11 | 2026-12-19 | Experiment A: C6 `ReplayWindow` with minimal context | AC-11…AC-13 (ET-1…ET-6) | Claude Sonnet 5.5 (new incognito chat, Medium) | Code Generation | `prompt_A_minimal.md` only | 2 | 1 | 0 | 0 | First answer saved unchanged (`254294b`) before testing. ET 6/6 (TPR 100%), DT 6/6, AC-11 0 mismatches, AC-12 59 B constant, AC-13 identical, differential test 0 mismatches. Prompt sent by the author; evaluation run by Claude Opus 5.5 |
| 12 | 2026-12-19 | Experiment B: C6 `ReplayWindow` with extended context | AC-11…AC-13 (ET-1…ET-6) | Claude Sonnet 5.5 (new incognito chat, Medium) | Code Generation | `prompt_B_extended.md` only | 1 | 1 | 0 | 0 | First answer saved unchanged (`bf8b7fa`) before testing. ET 6/6 (TPR 100%), DT 6/6, AC-11 0, AC-12 59 B constant, AC-13 identical, differential 0. Used project conventions from its context (stub's `size`, dict rows of `Store.records()`, lock) |
| 13 | 2026-12-19 | Task 4: evaluation and comparison of A and B | AC-11…AC-13 | — | — (evaluation) | — | — | 2 | — | — | Eval tests added to `tests/eval` only after both answers were saved; SHA-256 matches row 1. `results/evaluate_original.sh`, `results/week2_results.md`. Hypothesis (B passes more ET / fewer defects) not confirmed: both 100%, ND 0 (ceiling effect). B chosen for integration |
| 14 | 2026-12-19 | Integration of solution B into C4 store and demo run | AC-11…AC-13, AC-05, AC-07 | Claude Opus 5.5 (integration code and tests, at the author's request) | — (manual integration, not part of the A/B metrics) | requirements §5 integration rule | 2 | 1 | 0 | 0 | `replay_window.py` = solution B unchanged. Store: TOO_OLD → QUARANTINE/TOO_OLD under the real source; NEW → INSERT (UNIQUE backstop); DUPLICATE → lookup; mark+save after commit; STATE_REBUILT on damaged/missing state. 11 new integration tests; full suite 193 passed (`a0fb0b7`). Demo seed 42: same counters and export hash as Week 1 |

</div>

</div>
