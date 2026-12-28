# PA2 — Specification-Driven Development of C7 “Data Quality Analysis” (gap accounting first)

Practical Assignment 2 (AI-Assisted Software Development, weeks 3–4). Student: Aibar Ibragimov, SSE-2601M.
Continues the PA1 project *Duplicate Detection and Authenticity Verification of Telemetry at the Receiving Side
of a One-Way Channel*. `pa2/` starts as a copy of the final PA1 code (`week2/`, tag `v1.0-week2` + report fixes).

**Module C7** reports, per source and epoch, which sequence numbers never reached the receiver, whether each gap is
still *pending* (the replay window can still accept the frame) or *lost*, and the loss ratio. PA1 showed only counts:
3 000 frames sent, 2 720 stored, and no way to see which 280 were missing.

**Version 1.1 (28.12, after the preliminary review):** gap accounting stays the first part (completeness) and C7 adds
freshness (a source that went silent, by receiver time), plausibility of values (out of range, sudden step, frozen
sensor, unusable payload) and a verdict per source (GOOD / DEGRADED / POOR with reasons): FR-11…FR-15, AC-15…AC-22.

**Version 1.2 (28.12):** the record format gets the sensor's own status `quality` (GOOD / UNCERTAIN / BAD, as OPC UA
and IEC 104 send with each value); BAD values are reported as `SENSOR_BAD` and count in the verdict: FR-16, AC-23, T12.
Records without the field (PA1 format) are still accepted.

**Version 1.3 (28.12, review against industry practice):** STEP allows larger changes over lost frames (rate of change,
as QARTOD), STUCK accepts a noise tolerance, a second "suspect" range per parameter (OPC UA EURange / QARTOD), counts of
rejected frames in the quality report (ANSSI R.149); every threshold justified in
[ADR-002](docs/adr/ADR-002-verdict-and-thresholds.md), every code mapped to OPC UA / IEC 104 / IEC 61850 / QARTOD /
ISO/IEC 25012 in [`docs/quality_mapping.md`](docs/quality_mapping.md): FR-17, FR-18, AC-24…AC-29, T13.

## Materials

| Deliverable | Location |
|---|---|
| Report (PDF) | [`docs/report/PA2_Report.pdf`](docs/report/PA2_Report.pdf) |
| Assignment structure applied to this project (stage by stage) | [`docs/assignment/PA2_Assignment_Our_Project.pdf`](docs/assignment/PA2_Assignment_Our_Project.pdf) |
| Prototype observation | [`results/observation.txt`](results/observation.txt) (`results/observation.py`) |
| Draft specification (before AI review) | [`docs/spec_draft_v0.md`](docs/spec_draft_v0.md) |
| AI-assisted clarification: prompt, verbatim answer, decisions | [`ai_logs/pa2/`](ai_logs/pa2/) |
| Specification, acceptance criteria AC-01…AC-29 | [`docs/specification.md`](docs/specification.md) |
| ADR | [`docs/adr/ADR-001-gap-accounting-architecture.md`](docs/adr/ADR-001-gap-accounting-architecture.md) |
| Architecture diagram + diagram-to-code mapping | [`docs/img/fig_architecture.svg`](docs/img/fig_architecture.svg), [`docs/architecture.md`](docs/architecture.md) |
| Threat model (T1–T8; T1 is used in PA5) | [`docs/threat_model.md`](docs/threat_model.md) |
| Verification results (input, expected, actual, status) | [`results/ac_results.md`](results/ac_results.md), [`results/ac_results.json`](results/ac_results.json) |
| Defects and corrections | [`results/defects.md`](results/defects.md) |
| Development Log (rows 15–25 for PA2) | [`docs/devlog.md`](docs/devlog.md) |
| Defence script | [`docs/report/PA2_Defence_Script.pdf`](docs/report/PA2_Defence_Script.pdf) (source `.md`) |
| Prepared input data (one file per criterion) | [`examples/`](examples/) |
| Demo runs and gap reports | [`runs/`](runs/) |

## Code

| Component | File |
|---|---|
| C7a GapReader (read-only snapshot) | `src/owtel/gap_reader.py` |
| C7b GapAnalyzer (pure function) | `src/owtel/gap_analyzer.py` |
| C7d QualityAnalyzer (pure function, v1.1) | `src/owtel/quality_analyzer.py`, reader `gap_reader.read_quality_snapshot()` |
| C7c `GET /gaps` and `GET /quality` routes | `src/owtel/api.py` (`_gaps`) |
| Command line `python -m owtel.gap_report`, `python -m owtel.quality_report` | `src/owtel/gap_report.py`, `src/owtel/quality_report.py` |
| Demo options `--restart`, `--gaps` | `src/owtel/run_demo.py` |
| Acceptance and threat-control tests | `tests/pa2/test_gap_analyzer.py`, `tests/pa2/test_gap_system.py`, `tests/pa2/test_gap_cli.py` |

## Reproduce

Tested with Python 3.13.18, cryptography 50.0.1, pytest 9.1.1 (Linux); exact versions in `requirements-lock.txt`
(`requirements.txt` gives the minimum versions). The commands work on Windows `cmd` with `set PYTHONPATH=src`
instead of the `export` line.

```bash
cd pa2
python -m venv .venv && . .venv/bin/activate        # Windows: .venv\Scripts\activate
pip install -r requirements-lock.txt               # or requirements.txt (minimum versions)
python -m pytest -q                                   # 321 passed (193 PA1 + 128 PA2)
python -m pytest -q tests/pa2 -v                      # PA2 checks only
python results/verify_ac.py                           # AC-01..AC-29 table -> results/ac_results.md (29/29 PASS)
python results/observation.py                         # Stage 1 observation -> results/observation.txt
export PYTHONPATH=src
python -m owtel.run_demo --seed 42 --n 1500 --db runs/demo.db --gaps
python -m owtel.run_demo --seed 42 --n 1500 --db runs/restart.db --restart BOILER-01:750 --gaps
python -m owtel.gap_report --input examples/ac05_epoch_change.json     # module on prepared data
python -m owtel.gap_report --db runs/demo.db --source BOILER-01 --max-gaps 5
python -m owtel.quality_report --input examples/ac16a_step_reference.json   # quality on prepared data
python -m owtel.run_demo --seed 42 --n 1500 --db runs/faulty.db --spike BOILER-01:500 --stuck TURBINE-01:900 --stop BOILER-01:1300 --quality
python -m owtel.quality_report --input examples/ac23_sensor_quality.json    # sensor quality flag (v1.2)
python -m owtel.run_demo --seed 42 --n 1500 --db runs/bad.db --bad TURBINE-01:200 --quality
```

Gap report over HTTP (read-only API, 127.0.0.1; `gap_window` must equal the receiver's replay window, 64 in `run_demo`):

```bash
python -c "from owtel.store import Store; from owtel.api import serve; serve(Store('runs/demo.db','api'), gap_window=64)"
# in another terminal:
curl "http://127.0.0.1:8000/gaps?source=BOILER-01&max_gaps=5"
```

## Use of AI

Stage 2 (requirement clarification) used Claude Sonnet 5.5 as a separate reviewer with no project context; the prompt
and the answer are kept verbatim. At the author's request the rest of PA2 (specification text, code, tests,
documents) was prepared with Claude Opus 5.5; details and times are in the Development Log, rows 15–25.
