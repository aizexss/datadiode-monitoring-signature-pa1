# Week 1 — owtel: telemetry verification at the receiving side of a one-way channel

Research prototype for Practical Assignment 1 (AI-Assisted Software Development).
A sender packs telemetry of simulated CHP plant components (`BOILER-01`, `TURBINE-01`)
into signed frames, a seeded software channel distorts them, and the receiver decides
for every frame: FORWARD, DUPLICATE, CONFLICT or QUARANTINE (with a reason).

## Status
- **Task 1:** requirements, acceptance criteria AC-01…AC-13, development tests DT-1…DT-6,
  interface of the experimental component C6 (`ReplayWindow`, stub). Evaluation tests are kept
  outside the repository; their SHA-256 is recorded in `docs/devlog.md`.
- **Task 2 (done, tag `v0.1-week1`):** context for the AI assistant (`docs/context.md`) and the
  prototype C1–C5, generated with Claude Sonnet 5.5 (Code Generation, prompts 1–5) and checked
  with a Code Review (prompt 6). Prototype commit: `b099f2e`. The experimental component C6 is
  **not** implemented: `replay_window.py` is a stub and DT-1…DT-6 are expected failures (xfail).
- Week 2 experiment (C6, contexts A and B): in `../week2/`.

| Component | File | Role |
|---|---|---|
| C1 | `src/owtel/frame.py`, `src/owtel/tx.py` | frame format, packer with Ed25519 signature and send log |
| C2 | `src/owtel/channel_sim.py` | seeded one-way channel: loss, duplication, reordering, corruption, forgery (external test environment) |
| C3 | `src/owtel/rx_verify.py` | pure verifier: decode → SHA-256 → known source → signature |
| C4 | `src/owtel/store.py` | SQLite store: FORWARD / DUPLICATE / CONFLICT / QUARANTINE, decision log, stats, CSV export hash |
| C5 | `src/owtel/api.py`, `src/owtel/run_demo.py` | read-only HTTP API (`GET /records`, `/records/{source}/{epoch}/{seq}`, `/stats`) and seeded demo run |
| C6 | `src/owtel/replay_window.py` | stub only (Week 2) |

Tests: `170 passed, 6 xfailed` (prototype tests in `tests/proto/`, DT in `tests/dev/`).

Demo run at `b099f2e` (`runs/seed42-n1500.json`), seed 42, 2 sources × 1500 records:
3000 frames sent, 3301 received; FORWARD 2720, DUPLICATE 265, QUARANTINE 316
(BAD_SIGNATURE 230, HASH_MISMATCH 78, MALFORMED 5, UNKNOWN_SOURCE 3); CONFLICT 0.
Export SHA-256 `19b35d6b5d26635ab959977b6822c9815da4466d53c71ba243552494647665f6`.
A second run with the same seed gave an identical run log (AC-09).

## Quick start (run inside `week1/`)
```bash
cd week1
python -m venv .venv
.venv\Scripts\activate          # Windows; on Linux/macOS: . .venv/bin/activate
pip install -r requirements.txt
python -m pytest -q tests        # 170 passed, 6 xfailed (C6 is not implemented yet)
set PYTHONPATH=src               # Linux/macOS: export PYTHONPATH=src
python -m owtel.run_demo --seed 42 --n 1500 --db runs/demo.db
```

## Documents
- `docs/requirements.md` — Task 1: problem, objective, data, components, AC, DT, ET (withheld)
- `docs/devlog.md` — development log (Task 5)
- `docs/context.md` — context given to the AI assistant (Task 2)
- `ai_logs/` — prompts exactly as sent and the assistant's answers, verbatim
- `runs/` — run logs of seeded demo runs
