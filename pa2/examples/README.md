# Prepared input data for C7

Each file is a snapshot in the input format of `python -m owtel.gap_report --input` (JSON:
`window`, `records`, optional `too_old`) and belongs to one acceptance criterion of
`docs/specification.md` §6. AC-12…AC-14 need the demo database instead (see `../README.md`).
Run from `pa2/` with `PYTHONPATH=src`; every file is also run by `tests/pa2/test_gap_cli.py`.

| File | Criterion | Expected result |
|---|---|---|
| `ac01_no_loss.json` | AC-01 | no gaps; lost 0, pending 0, expected 10 |
| `ac02_final_gap.json` | AC-02 | `[5,5]` LOST, loss_ratio 0.009901 |
| `ac03_boundary_lost.json` | AC-03 (a) | `[10,10]` LOST |
| `ac03_boundary_pending.json` | AC-03 (b) | `[10,10]` PENDING |
| `ac04_first_missing.json` | AC-04 | `[0,2]` LOST |
| `ac05_epoch_change.json` | AC-05 | epoch 1 `[3,4]` LOST; source loss_ratio 0.1 |
| `ac06_missing_epoch.json` | AC-06 (a) | `missing_epochs` [2], total 1 |
| `ac07_too_old.json` | AC-07 | `[3,3]` LOST, too_old_arrivals 1 |
| `ac08_huge_jump.json` | AC-08 (a) | `[1, 2^64−65]` LOST + `[2^64−64, 2^64−2]` PENDING, both `suspicious` |
| `ac09_many_gaps.json` | AC-09 | with `--max-gaps 100`: 100 ranges listed, gaps_total 2000, truncated |
| `ac10_shuffled_with_duplicate.json` | AC-10 | same report as `ac05_epoch_change.json` |
| `ac11a_negative_seq.json` … `ac11e_seq_as_text.json` | AC-11 (a)–(e) | exit code 1, `invalid stored record: invalid record row #2 …` |

```bash
python -m owtel.gap_report --input examples/ac05_epoch_change.json
python -m owtel.gap_report --input examples/ac09_many_gaps.json --max-gaps 100
```
