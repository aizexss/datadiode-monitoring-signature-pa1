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

No other defects: AC-01…AC-14 passed on the first run of the Week 4 code (`results/ac_results.md`).
