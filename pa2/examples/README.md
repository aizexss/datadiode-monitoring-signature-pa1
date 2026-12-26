# Prepared input data for C7

Each file is a snapshot in the format of `python -m owtel.gap_report --input` and corresponds to one
acceptance criterion of `docs/specification.md` §6. Run from `pa2/` with `PYTHONPATH=src`:

| File | Criterion | Expected result |
|---|---|---|
| `ac02_final_gap.json` | AC-02 | `[5,5]` LOST, loss_ratio 0.009901 |
| `ac03_boundary_lost.json` | AC-03 (a) | `[10,10]` LOST |
| `ac03_boundary_pending.json` | AC-03 (b) | `[10,10]` PENDING |
| `ac05_epoch_change.json` | AC-05 | epoch 1 `[3,4]` LOST; source loss_ratio 0.1 |
| `ac07_too_old.json` | AC-07 | `[3,3]` LOST, too_old_arrivals 1 |
| `ac08_huge_jump.json` | AC-08 | `[1, 2^64−65]` LOST (suspicious) + `[2^64−64, 2^64−2]` PENDING |
| `ac11_invalid_row.json` | AC-11 | exit code 1, `invalid stored record: invalid record row #2 …` |

```bash
python -m owtel.gap_report --input examples/ac05_epoch_change.json
```
The demo databases (`runs/*.db`) are created by `python -m owtel.run_demo … --gaps` and can be read with
`python -m owtel.gap_report --db runs/demo.db --source BOILER-01 --max-gaps 5`.
