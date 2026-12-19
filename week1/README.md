# Week 1 — owtel: telemetry verification at the receiving side of a one-way channel

Research prototype for Practical Assignment 1 (AI-Assisted Software Development).
A sender packs telemetry of simulated CHP plant components (`BOILER-01`, `TURBINE-01`)
into signed frames, a seeded software channel distorts them, and the receiver decides
for every frame: FORWARD, DUPLICATE, CONFLICT or QUARANTINE (with a reason).

## Status
- **Task 1 (this commit):** requirements, acceptance criteria AC-01…AC-13, development
  tests DT-1…DT-6, interface of the experimental component C6 (`ReplayWindow`, stub).
  Evaluation tests are kept outside the repository; their SHA-256 is recorded in
  `docs/devlog.md`.
- Week 1 prototype (C1–C5): in progress.
- Week 2 experiment (C6, contexts A and B): not started.

## Quick start (run inside `week1/`)
```bash
cd week1
python -m venv .venv
.venv\Scripts\activate          # Windows; on Linux/macOS: . .venv/bin/activate
pip install -r requirements.txt
python -m pytest -q tests        # now: 6 xfailed (C6 is not implemented yet)
```

## Documents
- `docs/requirements.md` — Task 1: problem, objective, data, components, AC, DT, ET (withheld)
- `docs/devlog.md` — development log (Task 5)
