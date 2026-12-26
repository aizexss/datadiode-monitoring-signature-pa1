# PA2 — Module specification, DRAFT v0 (before AI-assisted clarification)

Kept unchanged as the starting point of Stage 2. The clarified version is `specification.md`.

## 1. Prototype observation (Stage 1)

Input: the PA1 demo run `python -m owtel.run_demo --seed 42 --n 1500`
(two sources BOILER-01 and TURBINE-01, 1 500 records each, channel profile drop 5 %, corrupt 5 %,
dup 10 %, reorder 10 % with depth 16, forge 5 %). Run log: `runs/seed42-n1500.json` in `week2/`.

Actual behaviour: the sender produced 3 000 frames; the receiver stored 2 720 records
(verdicts FORWARD 2720, DUPLICATE 265, QUARANTINE 316). The receiver shows how many frames it
accepted and rejected, but not which sequence numbers never arrived. 280 records are missing and
the operator cannot see which ones: BOILER-01 misses 138 (the first is seq 0), TURBINE-01 misses
142. The only way to find them was to compare the sender's send log with the database by hand.

Decision to be made: in a one-way channel there is no retransmission and no feedback to the
sender, so the receiver itself must report which records are missing, so that the operator can
decide how to obtain the data by other means (e.g. read it from the source historian).

## 2. Module purpose, inputs and outputs

Module: **loss accounting** (gap report) for the receiving side.

- Input: the records stored by the receiver (source, epoch, seq).
- Output: for every source, the missing sequence numbers and the loss rate, available to the
  operator through the read-only API.

## 3. Functional requirements (draft)

- FR-1. The module reports the missing sequence numbers for each source.
- FR-2. The module reports the loss rate for each source.
- FR-3. Late frames must not be reported as lost.
- FR-4. When the sender restarts, the module handles the new epoch correctly.
- FR-5. The report is available through the API.
- FR-6. Invalid input is rejected.

## 4. Non-functional requirements (draft)

- NFR-1. Reproducibility: the same input gives the same report.
- NFR-2. The module must be fast enough for the demo run.
- NFR-3. The module must not use too much memory.
- NFR-4. The module must not change the behaviour of the PA1 receiver (verdicts, records, export).
