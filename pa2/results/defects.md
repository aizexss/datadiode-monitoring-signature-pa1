# Defects found during PA2 verification

## D1 — a missing range that crosses `H − W` was reported with one state (FR-2)

- Found by: AC-08 (records 0 and 2^64 − 1), when the Week 3 analyzer (commit `764e5d6`) was run
  against the full Week 4 acceptance checks.
- Expected (FR-2): `[1, 2^64−65]` LOST and `[2^64−64, 2^64−2]` PENDING; lost 2^64 − 65, pending 63.
- Actual (Week 3): one range `[1, 2^64−2]` PENDING; lost 0, pending 2^64 − 2. The range was
  classified only by its last value, so any gap that started below the threshold and ended above it
  was counted as pending, and the loss ratio was too low.
- Reproduce:
  ```bash
  mkdir -p /tmp/w3/owtel && touch /tmp/w3/owtel/__init__.py
  git show 764e5d6:pa2/src/owtel/gap_analyzer.py > /tmp/w3/owtel/gap_analyzer.py
  python -I -c "import sys; sys.path.insert(0,'/tmp/w3'); from owtel.gap_analyzer import analyze; \
  e=analyze([('S',1,0),('S',1,2**64-1)])['sources']['S']['epochs'][0]; print(e['gaps'], e['lost'], e['pending'])"
  # -> [{'first': 1, 'last': 18446744073709551614, 'count': 18446744073709551614, 'state': 'PENDING'}] 0 18446744073709551614
  ```
- Correction: `_split()` in `src/owtel/gap_analyzer.py` cuts a range at `H − W` (commit `aba48d3`).
- Repeated check: AC-08 PASS (`results/ac_results.md`); the demo runs were not affected (no gap
  crossed the threshold there), which is why AC-13 alone would not have found it.

## D2 — `suspicious` was decided on each part after the split, not on the missing range (FR-7)

- Found by: the independent review of 2026-12-26 (probe: records 0 and 4102, `jump_alert` 4096).
- Expected (FR-7, the missing range is defined by FR-1 before the split): the range `[1, 4101]` has
  4 101 values > 4 096, so both parts are `suspicious`.
- Actual (before the fix): parts LOST 4 038 and PENDING 63, both `suspicious: false`; for AC-08 the
  PENDING part of a 2^64 range was also `false`.
- Correction: `_epoch_report()` computes `suspicious` once per missing range before calling `_split()`.
  FR-7 wording made explicit and AC-08 extended with the boundary 4 096 / 4 097 (specification §8).
- Repeated check: `test_ac08b_jump_alert_boundary`, `test_ac08b_suspicious_decided_before_split`,
  AC-08 PASS in `results/ac_results.md`.

## Other findings of the reviews (no wrong numbers in the demo runs)

- `missing_epochs` was truncated without a total or flag → `missing_epochs_total`, `missing_epochs_truncated` (FR-5, AC-06 (b)).
- `/gaps` took W from the store or silently used 64 → explicit `gap_window` for the server, echoed in the report (FR-10, threat T8).
- CLI showed a traceback for a file that is not a database → exit code 2 with a message; unknown `--source` → exit code 3.
- The reader filter on verified TOO_OLD labels had no test that would fail without it → `test_t1_unverified_too_old_label_is_ignored`.

AC-01…AC-14 passed on the first run of the Week 4 code; D2 was not covered by the original AC-08 expectation.
