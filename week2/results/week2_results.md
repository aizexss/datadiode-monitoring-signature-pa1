# Week 2 — comparative experiment results

Model: Claude Sonnet 5.5 on claude.ai, a **new incognito chat** for each experiment (no project, no
history, no other files), same "Medium" setting, first answer only. The prompt file was attached with
the single line `Do the task described in the attached file.`
Start version: tag `v0.1-week1` (`e3f37ff`). Prompts committed before the runs (`60cc77f`);
original answers committed before any test was run (`254294b`, `bf8b7fa`).
Re-run of the evaluation: `results/evaluate_original.sh A|B` (logs `eval_A_original.txt`, `eval_B_original.txt`).

| Metric | Exp. A (minimal) | Exp. B (extended) |
|---|---|---|
| Prompt size | 71 lines / 4.3 KB | 755 lines / 28.1 KB |
| Generated module | 248 lines | 261 lines |
| Total evaluation tests | 6 | 6 |
| Number of passed tests | 6 | 6 |
| Number of failed tests | 0 | 0 |
| Test Pass Rate (TPR), % | 100 | 100 |
| Number of identified defects (ND) | 0 | 0 |
| Implementation time, min (sent → answer complete) | 2 (16:39 → 16:41) | 1 (16:43 → 16:44) |
| Verification time, min | 1 | 1 |
| Correction time, min | 0 | 0 |
| Total Development Time (TDT), min | 3 | 2 |

Times are wall-clock minutes noted by the author at minute resolution (implementation) and the
duration of the automated evaluation run (verification, rounded up to 1 min). A difference of one
minute is below the resolution of the measurement.

Additional checks (same for A and B, `results/acchecks.py`, output in `acchecks_original.txt`):

| Check | Exp. A | Exp. B |
|---|---|---|
| DT-1…DT-6 | 6 / 6 | 6 / 6 |
| AC-11: mismatches against `records`, seed-42 stream (2985 accepted frames) | 0 | 0 |
| AC-12: state size after 10³ / 10⁴ / 10⁵ frames, 2 sources (bound 600 B) | 59 B, constant | 59 B, constant |
| AC-13: four split points, `save` → `load` | identical | identical |
| Differential test vs exact oracle (W = 1, 8, 64, 100; 400 streams; seq near 2⁶⁴) | 0 mismatches | 0 mismatches |
| `mark` of a TOO_OLD frame | always `ValueError` | always `ValueError` |
| Every single-bit change (bits 0 and 7) of a saved state file | 396 / 396 rejected | 392 / 392 rejected |

Qualitative differences:
- B used what its context showed: the `self.size` attribute of the stub, `from_records` that also accepts
  the dict rows returned by `Store.records()`, a lock like `Store` (the API shares one store between
  threads), and it reminded to remove the `xfail` marker from DT-1…DT-6.
- B added a behaviour the specification does not ask for: `load` with a different `size` shrinks or
  enlarges the window (enlarging treats unrecorded older numbers as already seen → DUPLICATE → database lookup).
- A rejects a state file saved with another window size, and additionally checks that no bit lies below
  sequence number 0. A has no lock; `from_records` accepts tuples only.
- Both chose a JSON state file with a SHA-256 checksum and an atomic temp-file + `os.replace` write.

Decision: **solution B integrated** (equal correctness; works directly with `Store.records()` rows and with
the multi-threaded API without extra glue). Integration and tests: `a0fb0b7`, 193 passed.
Demo run seed 42 with the window: identical counters and export hash as in Week 1
(`19b35d6b…647665f6`), TOO_OLD = 0 (reorder depth 16 < W = 64).
