I am specifying a research module for a receiver of signed telemetry frames that arrive over a one-way (data diode) channel. The channel can lose, duplicate, reorder (up to 16 positions) and corrupt frames; there is no retransmission and no feedback to the sender. Every frame carries (source, epoch, seq): seq starts at 0 and grows by 1 per frame of a source; after a sender restart the epoch grows by 1 and seq starts again from 0. The receiver verifies hash and Ed25519 signature, drops duplicates with a replay window of W = 64 sequence numbers per source (anything older than the window, or from an older epoch, is rejected as TOO_OLD), and stores accepted records in SQLite.

Below is my draft specification of a loss-accounting module. Identify statements that could reasonably be interpreted in different ways. For each significant ambiguity give concrete input data (sequences of received seq/epoch values) for which two readings give different expected results, and list the questions I must resolve before implementation. Do not write code and do not propose an architecture; focus on the requirements.

---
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
