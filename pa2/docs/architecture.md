# Architecture of C7 and mapping to code

![Architecture](img/fig_architecture.svg)

Decision: [ADR-001](adr/ADR-001-gap-accounting-architecture.md) (option B). Threats:
[threat_model.md](threat_model.md).

## Diagram elements → code

| Diagram element | Responsibility | Code | Checked by |
|---|---|---|---|
| Sender (TX), C1 Packer | signs frames, assigns epoch/seq, `restart()` = epoch + 1, seq 0 | `src/owtel/tx.py` `Packer` (PA1) | PA1 tests |
| One-way channel, C2 | seeded loss, dup, reorder, corruption, forgery | `src/owtel/channel_sim.py` (PA1) | PA1 tests |
| TB1 → C3 Verifier | structure, SHA-256, known source, Ed25519 | `src/owtel/rx_verify.py` `verify()` (PA1) | PA1 tests |
| C4 Store + C6 Window | FORWARD / DUPLICATE / QUARANTINE (incl. TOO_OLD), `records`, `decision_log` | `src/owtel/store.py` `Store.apply()`, `src/owtel/replay_window.py` (PA1, unchanged) | PA1 tests, AC-14 |
| SQLite database | single source of truth | tables `records`, `decision_log` (`store.py` `_SCHEMA`) | AC-14 |
| C7a GapReader | read-only snapshot of ids; verified TOO_OLD only; undo `seq − 2^63` | `src/owtel/gap_reader.py` `read_snapshot()`, `_connect_ro()` | T1, T4, AC-13 |
| C7b GapAnalyzer | validation, ranges, LOST/PENDING split at `H − W`, ratios, truncation | `src/owtel/gap_analyzer.py` `analyze()`, `_check_row()`, `_missing_ranges()`, `_split()`, `_epoch_report()` | AC-01…AC-11, T2, T5 |
| TB2 → C7c `/gaps` route | query validation, source filter, error mapping, W from `gap_window` | `src/owtel/api.py` `_route()` → `_gaps()`, `make_server(..., gap_window=W)` | AC-12, T3, T5, T8 |
| Operator | reads JSON report | `make_server()` (127.0.0.1), `python -m owtel.gap_report --db … / --input examples/…`, or `python -m owtel.run_demo --gaps` | T7, `tests/pa2/test_gap_cli.py` |

## One working scenario (used in the defence)

`python -m owtel.run_demo --seed 42 --n 1500 --restart BOILER-01:750 --gaps`

1. C1 signs 3 000 frames; BOILER-01 restarts before its record 750 (epoch 1 → 2).
2. C2 drops, corrupts, duplicates, reorders and forges frames (seed 42).
3. C3 verifies each received frame; C4/C6 store 2 719 records; one authentic epoch-1 frame of
   BOILER-01 arrives after the restart and is rejected as TOO_OLD.
4. C7a reads `(source, epoch, seq)` of the records and the one verified TOO_OLD entry.
5. C7b reports BOILER-01 epoch 1: all gaps LOST (older epoch), `too_old_arrivals` 1; epoch 2: gaps
   near the top are PENDING; source lost 135, pending 4, loss ratio 0.09.
6. C7c / `--gaps` returns the JSON report (`runs/…-gaps.json`).
