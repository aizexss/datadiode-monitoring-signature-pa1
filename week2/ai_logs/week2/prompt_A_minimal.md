# Task: implement `ReplayWindow` (module `owtel/replay_window.py`)

Write the complete Python 3.11+ module `owtel/replay_window.py` that implements the
specification below. Use only the Python standard library. The module must define
`StateCorruptedError` and `ReplayWindow` with exactly the interface given.

Formulas:
- The window of a source covers sequence numbers [max − W + 1, max], where max is the
  highest accepted sequence number in the current epoch and W is the window size.
- TOO_OLD if seq ≤ max − W (same epoch) or epoch < current epoch.
- State per source: current epoch, max, a W-bit bitmap; size must not depend on stream length.

## 5. Experimental functionality

**C6 ReplayWindow** — a bounded-memory replay window placed in front of the database lookup. It keeps, per source, the current epoch, the highest accepted sequence number and a bitmap of the last W numbers, and survives receiver restarts.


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

### Acceptance criteria for this module

| ID | Criterion | Verification | Pass condition | Comp. |
|----|--------------------------|--------|--------|----|
| AC-11 | On a seeded stream with reorder depth < W, for every verified frame with seq inside the window, `check` returns NEW if and only if the ID is absent from `records`, and DUPLICATE if and only if it is present. | seeded run, compare | 0 mismatches | C6, C4 |
| AC-12 | For the same set of k sources, `state_size_bytes()` is identical after streams of 10^3, 10^4 and 10^5 frames, and is ≤ k × 300 bytes at W = 64. | measurement | equal sizes; bound holds | C6 |
| AC-13 | For a stream split at any point, decisions of one window over the whole stream equal decisions of window(prefix) → `save` → `load` → (suffix). | test over several split points | identical decision sequences | C6 |

## Answer format
Answer with one Python code block containing the whole module, nothing else is required.
Do not ask questions; make reasonable decisions where the specification is silent.
