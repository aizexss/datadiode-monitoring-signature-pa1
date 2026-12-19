# Task 1 — Requirements Definition

**Project:** Duplicate Detection and Authenticity Verification of Telemetry at the Receiving Side of a One-Way Channel

## 1. Research problem

A receiver at the end of a one-way channel cannot request retransmission or confirm anything with the sender. For every incoming frame it must decide on its own whether to accept it. The channel may lose, duplicate, reorder or corrupt frames, and an attacker on the channel may inject forged frames. Accepting a wrong frame puts corrupted or forged telemetry into monitoring; rejecting a valid frame loses data.

**Telemetry source.** A telemetry source is a physical component of a combined heat and power (CHP) plant whose state is collected and sent to the monitoring network, for example a boiler, a steam turbine, a feedwater pump or a generator. In this project the sources are simulated: telemetry values are generated synthetically on the sending side, and no measurements from a real plant are used.

The project studies receiver-side verification of telemetry: integrity, authenticity, duplicate and conflict detection, with every decision logged and traceable.

## 2. Development objective

Build a research prototype that:

1. packs telemetry records into signed frames;
2. passes them through a seeded software simulation of a one-way channel;
3. verifies each frame on the receiving side and returns FORWARD / DUPLICATE / CONFLICT / QUARANTINE with a reason;
4. stores verified records in SQLite with full provenance;
5. exposes them through a read-only HTTP API.

Every run is reproducible from a seed and a Git commit.

![Fig. 1. Components and data flow](img/fig1_en.svg)

## 3. Input and output data

| Data | Format |
|------|------------------|
| Telemetry record (input of C1) | JSON, UTF-8, ≤ 4096 bytes; one state reading of a plant component, e.g. `{"component":"BOILER-01","parameter":"drum_pressure","value":12.6,"unit":"MPa"}` |
| Telemetry source ID (SOURCE_ID) | identifier of a simulated plant component, e.g. `BOILER-01`, `TURBINE-01` |
| Frame | binary envelope, fields listed below |
| Frame ID | (SOURCE_ID, EPOCH, SEQ) |
| Decision (output of C3) | verdict + reason (table below), frame ID if the frame could be parsed, SHA-256 of all received bytes |
| Storage (C4) | SQLite tables `records` (UNIQUE on frame ID), `conflicts`, `quarantine` (bounded), `decision_log` |
| API (C5) | `GET /records`, `GET /records/{source}/{epoch}/{seq}`, `GET /stats`; JSON; other methods → 405 |
| Run log | `runs/<run_id>.json`: seed, Git commit, Python version, channel profile, verdict counters, SHA-256 of sorted CSV export of `records` |

**Frame layout** (fields in this order; numbers in big-endian byte order):

| Field | Bytes | Meaning |
|---|---|---|
| MAGIC | 2 | fixed marker of this format (e.g. `0x4F57`); bytes that do not start with it are rejected at once |
| VER | 1 | format version, currently 1; lets the format change later without confusing old receivers |
| SRC_LEN | 1 | length of SOURCE_ID in bytes, so the receiver knows where the name ends |
| SOURCE_ID | 1…255 | name of the plant component, e.g. `BOILER-01` (UTF-8) |
| EPOCH | 4 | sender restart counter; grows by 1 each time the sender restarts |
| SEQ | 8 | frame number within the epoch, starting from 0 |
| TS_MS | 8 | sender time in milliseconds; informational, not used in decisions |
| LEN | 4 | length of PAYLOAD in bytes (≤ 4096) |
| SHA256 | 32 | SHA-256 hash of PAYLOAD (integrity check) |
| PAYLOAD | LEN | the telemetry record itself (JSON) |
| SIG | 64 | Ed25519 signature over all bytes from MAGIC to the end of PAYLOAD (authenticity) |

**Decisions of the verifier:**

| Verdict | Reason | When | What happens |
|---|---|---|---|
| FORWARD | — | frame is valid and its ID is new | stored in `records` |
| DUPLICATE | SAME_ID_SAME_HASH | valid frame, same ID and same data as an accepted one | not stored again; duplicate counter +1 |
| CONFLICT | SAME_ID_OTHER_HASH | valid frame, same ID but different data | first version kept; second written to `conflicts` |
| QUARANTINE | MALFORMED | bytes cannot be parsed (too short, wrong length, wrong MAGIC) | not stored; reason logged |
| QUARANTINE | UNSUPPORTED_VERSION | VER is not 1 | not stored; reason logged |
| QUARANTINE | HASH_MISMATCH | SHA-256 of PAYLOAD differs from the SHA256 field (data damaged) | not stored; reason logged |
| QUARANTINE | UNKNOWN_SOURCE | no trusted key for SOURCE_ID | not stored; reason logged |
| QUARANTINE | BAD_SIGNATURE | signature does not match (forged or altered frame) | not stored; reason logged |
| QUARANTINE | TOO_OLD (Week 2) | number is below the replay window | not stored; reason logged |

## 4. Initial functionality (Week 1)

- C1 packer: assigns epoch and sequence number, computes SHA-256, signs with Ed25519, writes a send log.
- C2 channel simulation (prepared with AI assistance; external environment, not evaluated): seeded loss, duplication, reordering, corruption, forgery behind `send(bytes)` / `receive() -> bytes | None`.
- C3 verifier: checks in order structure → hash → known source → signature → ID lookup; pure functions, testable without network or disk.
- C4 storage: duplicates and conflicts detected by an exact lookup in SQLite; only verified frames change `records`.
- C5 read-only API.
- Demo run: 2 simulated plant components (`BOILER-01`, `TURBINE-01`) × 1500 records, deterministic clock, run log. Default channel profile: loss 5%, duplication 10%, reordering 10% (depth ≤ 16), corruption 5%, forgery 5%; seed 42.

**Component interfaces:**

| Component | Interface | Input → output |
|---|---|---|
| C1 TX packer | `pack(source: str, payload: bytes) -> bytes` | telemetry record → signed frame; entry in send log |
| C2 channel simulation | `send(frame: bytes)`, `receive() -> bytes` or `None` | frames → distorted frame stream (seeded) |
| C3 RX verifier | `decode(data: bytes) -> Frame`, `verify(data: bytes, keys) -> Decision` | received bytes → decision; pure functions |
| C4 storage | `apply(decision, frame) -> str` | decision → `records` / `conflicts` / `quarantine` / `decision_log` |
| C5 API | `GET /records`, `GET /records/{source}/{epoch}/{seq}`, `GET /stats` | database → JSON (read-only) |
| C6 replay window (Week 2) | Section 5 | frame ID → NEW / DUPLICATE / TOO_OLD |

## 5. Experimental functionality

**C6 ReplayWindow** — a bounded-memory replay window placed in front of the database lookup. It keeps, per source, the current epoch, the highest accepted sequence number and a bitmap of the last W numbers, and survives receiver restarts.

![Fig. 2. Replay window (illustration)](img/fig8_en.svg)

**Interface:**

```python
class StateCorruptedError(Exception): ...

class ReplayWindow:
    def __init__(self, size: int = 64) -> None: ...
    def check(self, source: str, epoch: int, seq: int) -> str:
        """Return 'NEW', 'DUPLICATE' or 'TOO_OLD'. Never changes state."""
    def mark(self, source: str, epoch: int, seq: int) -> None:
        """Record an accepted frame. ValueError if check() would return TOO_OLD."""
    def save(self, path: str) -> None:
        """Atomic write (temp file + os.replace); file carries a SHA-256 checksum."""
    @classmethod
    def load(cls, path: str, size: int = 64) -> "ReplayWindow":
        """StateCorruptedError if the file is unreadable or its checksum fails."""
    @classmethod
    def from_records(cls, rows, size: int = 64) -> "ReplayWindow":
        """Rebuild from (source, epoch, seq) rows of the records table."""
    def state_size_bytes(self) -> int: ...
```

| Method | Purpose |
|---|---|
| `check` | Asks "is this frame new?" without changing anything |
| `mark` | Remembers a frame after it has been accepted (FORWARD) |
| `save` / `load` | Store the window on disk and read it back after a receiver restart |
| `from_records` | Rebuild the window from the database if the saved file is missing or damaged |
| `state_size_bytes` | Report the memory used, to verify AC-12 |

**Rules of `check`, in order:**

- **R1.** Invalid input → `ValueError`: source must be a non-empty string of at most 255 UTF-8 bytes; 0 ≤ epoch < 2^32; 0 ≤ seq < 2^64.
- **R2.** Unknown source → NEW.
- **R3.** epoch > current epoch → NEW; epoch < current epoch → TOO_OLD.
- **R4.** seq > max → NEW.
- **R5.** seq ≤ max − W → TOO_OLD.
- **R6.** Bit for seq is set → DUPLICATE; otherwise → NEW.

**Other rules:** **R7** — `check` never changes state; **R8** — `mark` of a TOO_OLD frame raises `ValueError` and changes nothing; **R9** — `save` → `load` restores the same decisions; a damaged file raises `StateCorruptedError`; **R10** — `from_records` rebuilds the same window as marking the rows in order.

**Integration with the verifier (Week 2):** TOO_OLD → QUARANTINE / TOO_OLD; DUPLICATE → database lookup to distinguish DUPLICATE from CONFLICT; NEW → INSERT (UNIQUE stays as a backstop), then `mark` and `save`. If `load` fails, the receiver rebuilds the window with `from_records` and logs STATE_REBUILT.

## 6. Technologies and constraints

- Python 3.11+, `cryptography` (Ed25519), standard library `sqlite3`, `hashlib`, `http.server`, `json`; `pytest`; Git.
- AI assistant for development and Experiments A/B: Claude (Anthropic), model Claude Sonnet 5.5 (`claude-sonnet-5-5`), the same in both weeks; Experiments A and B run in fresh sessions without access to project files or earlier conversations.
- The channel is a software simulation on one machine, not a physical one-way link; results are software tests, not hardware measurements.
- Telemetry sources and values are synthetic; the prototype is not connected to real plant equipment.
- Keys are stored in local files (prototype); key management is out of scope.
- Losses are not detected in Week 1 (a signed heartbeat from the sender is future work).
- Late frames of a previous epoch are rejected as TOO_OLD (accepted limitation).
- Known techniques are used: Ed25519, SHA-256 and the sliding anti-replay window (RFC 4303).

## 7. Acceptance criteria

| ID | Criterion | Verification | Pass condition | Comp. |
|----|--------------------------|--------|--------|----|
| AC-01 | A validly signed frame in which at least one PAYLOAD byte was altered after signing gets QUARANTINE / HASH_MISMATCH, and `records` is unchanged. | unit test, temp DB | verdict and reason match; row count delta = 0 | C3, C4 |
| AC-02 | A frame whose SOURCE_ID has no trusted key gets QUARANTINE / UNKNOWN_SOURCE. A frame from a known source signed with another key, or with an altered EPOCH, SEQ or TS_MS field, or an altered signature byte, gets QUARANTINE / BAD_SIGNATURE. `records` is unchanged in all cases. | unit test, temp DB | verdicts and reasons match; row count delta = 0 | C3, C4 |
| AC-03 | A byte-identical repeat of an accepted frame gets DUPLICATE; `records` keeps exactly one row for that ID; the source's duplicate counter grows by 1. | unit test | verdict; 1 row; counter +1 | C3, C4 |
| AC-04 | A validly signed frame with the ID of an accepted frame but a different PAYLOAD gets CONFLICT; the first version in `records` is unchanged; `conflicts` gets one row with both SHA-256 values; `/stats` shows 1 conflict for the source. | unit test + API call | all four conditions hold | C3, C4, C5 |
| AC-05 | Every byte string returned by `receive()` produces exactly one `decision_log` entry with receive time, verdict, reason, frame SHA-256 and, if decodable, the frame ID. | seeded run | entries = frames received | C3, C4 |
| AC-06 | Every row in `records` holds source, epoch, seq, payload SHA-256, receive time and run ID, and matches exactly one FORWARD entry in `decision_log` and one entry in the TX send log with the same ID and payload SHA-256. | seeded run + cross-check | 100% of rows matched | C1, C4 |
| AC-07 | `GET /stats` returns counts per source, verdict and reason; their total equals the number of `decision_log` entries of the run. | seeded run + API call | totals equal | C5 |
| AC-08 | After a seeded run with corruption and forgery enabled, `records` contains no row whose (ID, payload SHA-256) is absent from the TX send log. | seeded run + cross-check | 0 such rows | C3, C4 |
| AC-09 | Two runs with the same seed, commit and configuration give identical verdict counters and an identical SHA-256 of the sorted CSV export of `records`. | two runs, compare run logs | counters and hash equal | all |
| AC-10 | Empty input, input shorter than the header, LEN not matching the actual length, wrong MAGIC, LEN > 4096 → QUARANTINE / MALFORMED; unknown VER → QUARANTINE / UNSUPPORTED_VERSION; no exception leaves the verifier. | unit test | verdicts and reasons match; no exception | C3 |
| AC-11 | On a seeded stream with reorder depth < W, for every verified frame with seq inside the window, `check` returns NEW if and only if the ID is absent from `records`, and DUPLICATE if and only if it is present. | seeded run, compare | 0 mismatches | C6, C4 |
| AC-12 | For the same set of k sources, `state_size_bytes()` is identical after streams of 10^3, 10^4 and 10^5 frames, and is ≤ k × 300 bytes at W = 64. | measurement | equal sizes; bound holds | C6 |
| AC-13 | For a stream split at any point, decisions of one window over the whole stream equal decisions of window(prefix) → `save` → `load` → (suffix). | test over several split points | identical decision sequences | C6 |

AC-01…AC-10 cover the Week 1 prototype; AC-11…AC-13 specify the experimental functionality.

## 8. Development test cases

All for `ReplayWindow`, W = 64, source `BOILER-01`, epoch 1 unless stated. "Feed" means: `check`, then `mark` if NEW. "Covers" refers to the rules in Section 5 and the acceptance criteria in Section 7.

| ID | Category | Input | Expected result | Covers |
|---|----|--------------|----------|---|
| DT-1 | typical | feed seq 0…99 in order | all 100 `check` calls return NEW | R2, R4 |
| DT-2 | typical | mark 0…20, then mark 30; check 15, 21, 25 | 15 → DUPLICATE; 21 → NEW; 25 → NEW (late frame) | R6 |
| DT-3 | boundary | mark 0…100 except 36 and 37; check 37, 36 | 37 → NEW (lower edge); 36 → TOO_OLD (= max − W) | R5, R6 |
| DT-4 | boundary | mark 0…99; `save(p)`; `w2 = load(p)`; check 99, 100, 35 on `w2` | 99 → DUPLICATE; 100 → NEW; 35 → TOO_OLD | R9, AC-13 |
| DT-5 | invalid | `check("BOILER-01", 1, -1)`; `check("", 1, 0)` | `ValueError` in both calls | R1 |
| DT-6 | invalid | save a state file, flip one byte, `load` it | `StateCorruptedError` | R9 |


## 9. Evaluation test cases

| ID | Category | Status |
|---|---|---|
| ET-1, ET-2 | typical | withheld |
| ET-3, ET-4 | boundary | withheld |
| ET-5, ET-6 | invalid | withheld |

