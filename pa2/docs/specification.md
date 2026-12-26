# PA2 — Specification of the research module C7 “Gap Accounting”

Project: *Duplicate Detection and Authenticity Verification of Telemetry at the Receiving Side of a
One-Way Channel* (PA1). Module added in PA2: **C7 Gap Accounting**, a loss report for the
receiving side. Version 1.0 (clarified). The draft before clarification is kept unchanged in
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

## 4. Non-functional requirements (clarified)

| ID | Requirement |
|---|---|
| NFR-1 Reproducibility | For the same database snapshot and parameters the report is byte-identical (JSON with sorted keys, no timestamps), regardless of the order of input rows. |
| NFR-2 Performance | On the demo database (3 000 records) the report is produced in under 1 s; a single range of 2^64 − 2 values is processed in under 1 s (ranges are computed arithmetically, never enumerated). |
| NFR-3 Bounded output | The report lists at most `max_gaps` ranges per epoch, whatever the number of gaps. |
| NFR-4 PA1 unchanged | C7 only reads. No change to the receiver's tables, verdicts or export: all 193 PA1 tests pass and the seed 42 / n 1500 demo keeps export SHA-256 `19b35d6b…665f6`; computing a report does not change the database file. |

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

## 7. Out of scope and assumptions

- Records are never deleted from the receiver database (no retention in PA1/PA2). With retention,
  the report would show deleted records as missing (see ADR-001, consequences).
- Tail loss and loss of whole epochs cannot be measured from received identifiers; they are only
  signalled (FR-4, FR-5). A heartbeat with the last sent seq would be needed (future work).
- The report is a snapshot; PENDING values may become LOST or be filled later.

## 8. Changes during development (original wording kept)

| Item | Original wording (commit `9bb29be`) | Changed to | Why |
|---|---|---|---|
| FR-5 | “… that have no stored record are listed in `missing_epochs`; their size is unknown …” | “… are listed in `missing_epochs` (lowest first, at most `max_gaps`), with the exact number in `missing_epochs_total` and `missing_epochs_truncated` …” | While implementing the T2 control it turned out that epochs 0 and 2^32 − 1 would make the list 4 294 967 294 entries long, so the list got the same bound as gap ranges. The second review (2026-12-26) found that the bounded list hid the real number; total and flag were added (AC-06 (b)). |
| FR-8 | `{"window": W, "sources": …}` | `{"window": W, "max_gaps", "jump_alert", "sources": …}`, plus `missing_epochs_total`, `missing_epochs_truncated` per source | The report echoes every parameter that affects it, so a saved report can be reproduced (NFR-1); FR-5 change. |
| FR-10 | (no statement for a store without a database file; W “the same value as the receiver” without saying where it comes from) | 503 for a store opened as `:memory:`; W configured for the server and echoed | C7a reads the file through a separate read-only connection, so an in-memory database has no file. A W that silently differs from the receiver's gives wrong states (threat T8). Both were found in the quality reviews of 2026-12-26. |
| FR-7 | “A missing range with more than `jump_alert` seq values is marked `suspicious: true`” | “A missing range (as defined in FR-1, before the split of FR-2) … is marked … on every part it is split into” | Defect D2: the implementation flagged each part after the split, so a 4 101-value range split into 4 038 + 63 was not flagged. The intended meaning (the whole missing range) is now explicit; AC-08 (a) expects `[true, true]` instead of `[true, false]`, and AC-08 (b) checks the boundary. |
| AC-06, AC-12, AC-13 | AC-06 (a) only; AC-12 without the 500 case; AC-13 without a time limit | AC-06 (b); AC-12 tampered database → 500; AC-13 “report < 1 s” | NFR-2 (demo database) and FR-10 (500) had no acceptance check; found in the second review. |
| AC-13 wording | “also for the restart scenario (BOILER-01 restarts after record 750)” | “… restarts before its record 750, i.e. after 750 records of epoch 1” | “after record 750” could mean after seq 750; the run restarts before index 750 (`run_demo --restart BOILER-01:750`). |

